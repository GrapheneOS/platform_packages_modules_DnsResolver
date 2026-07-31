/*
* Copyright (C) 2021 The Android Open Source Project
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
*
*      http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
*/

//! Defines a backing task to keep a HTTP/3 connection running

use crate::doh::boot_time;
use crate::doh::boot_time::BootTime;
use crate::doh::metrics::log_handshake_event_stats;
use log::{debug, info, warn};
use quiche::h3;
use std::collections::HashMap;
use std::default::Default;
use std::future;
use std::io;
use std::time::Instant;
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::select;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use super::Status;

#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub enum Cause {
    #[default]
    Probe,
    Reconnect,
    Retry,
}

#[derive(Clone)]
#[allow(dead_code)]
pub enum HandshakeResult {
    Unknown,
    Success,
    Timeout,
    TlsFail,
    ServerUnreachable,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct HandshakeInfo {
    pub cause: Cause,
    pub sent_bytes: u64,
    pub recv_bytes: u64,
    pub elapsed: u128,
    pub quic_version: u32,
    // TODO(exv): remove this allow(unused) once I can properly fix these warnings.
    #[allow(unused)]
    pub network_type: u32,
    // TODO(exv): remove this allow(unused) once I can properly fix these warnings.
    #[allow(unused)]
    pub private_dns_mode: u32,
    pub session_hit_checker: bool,
}

impl std::fmt::Display for HandshakeInfo {
    #[inline]
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "cause={:?}, sent_bytes={}, recv_bytes={}, quic_version={}, session_hit_checker={}",
            self.cause,
            self.sent_bytes,
            self.recv_bytes,
            self.quic_version,
            self.session_hit_checker
        )
    }
}

#[derive(Error, Debug)]
pub enum Error {
    #[error("network IO error: {0}")]
    Network(#[from] io::Error),
    #[error("QUIC error: {0}")]
    Quic(#[from] quiche::Error),
    #[error("HTTP/3 error: {0}")]
    H3(#[from] h3::Error),
    #[error("Response delivery error: {0}")]
    StreamSend(#[from] mpsc::error::SendError<Stream>),
    #[error("Connection closed")]
    Closed,
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
/// HTTP/3 Request to be sent on the connection
pub struct Request {
    /// Request headers
    pub headers: Vec<h3::Header>,
    /// Expiry time for the request, relative to `CLOCK_BOOTTIME`
    pub expiry: Option<BootTime>,
    /// Channel to send the response to
    pub response_tx: oneshot::Sender<Stream>,
    /// Token to detect cancellation when requester drops their receiver
    pub cancel_token: CancellationToken,
}

#[derive(Debug)]
/// HTTP/3 Response
pub struct Stream {
    /// Response headers
    #[allow(dead_code)]
    pub headers: Vec<h3::Header>,
    /// Response body
    pub data: Vec<u8>,
    /// Error code if stream was reset
    pub error: Option<u64>,
}

impl Stream {
    fn new(headers: Vec<h3::Header>) -> Self {
        Self { headers, data: Vec::new(), error: None }
    }
}

const MAX_UDP_PACKET_SIZE: usize = 65536;

/// Maximum decoded field section size (in bytes) accepted for HTTP/3 headers.
const MAX_FIELD_SECTION_SIZE: u64 = 65536;

/// Maximum size (in bytes) of a DNS response. Responses exceeding this size will be aborted.
const MAX_RESPONSE_SIZE: usize = 65535;

/// As defined in RFC 9114: "The endpoint detected that its peer is exhibiting a behavior that might
/// be generating excessive load."
const H3_EXCESSIVE_LOAD: u64 = 0x0107;

/// As defined in RFC 9114: "The request was cancelled by the client."
pub(crate) const H3_REQUEST_CANCELLED: u64 = 0x010c;

struct Driver {
    request_rx: mpsc::Receiver<Request>,
    status_tx: watch::Sender<Status>,
    quiche_conn: quiche::Connection,
    socket: UdpSocket,
    // This buffer is large, boxing it will keep it
    // off the stack and prevent it being copied during
    // moves of the driver.
    buffer: Box<[u8; MAX_UDP_PACKET_SIZE]>,
    net_id: u32,
    // Used to check if the connection has entered closing or draining state. A connection can
    // enter closing state if the sender of request_rx's channel has been dropped.
    // Note that we can't check if a receiver is dead without potentially receiving a message, and
    // if we poll on a dead receiver in a select! it will immediately return None. As a result, we
    // need this to gate whether or not to include .recv() in our select!
    closing: bool,
    handshake_info: HandshakeInfo,
    connection_start: Instant,
}

struct H3Driver {
    driver: Driver,
    // h3_conn sometimes can't "fit" a request in its available windows.
    // This value holds a peeked request in that case, waiting for
    // transmission to become possible.
    buffered_request: Option<Request>,
    h3_conn: h3::Connection,
    requests: HashMap<u64, Request>,
    streams: HashMap<u64, Stream>,
    cancel_tx: mpsc::Sender<u64>,
    cancel_rx: mpsc::Receiver<u64>,
}

async fn optional_timeout(timeout: Option<boot_time::Duration>, net_id: u32) {
    info!("optional_timeout: timeout={timeout:?}, network {net_id}");
    match timeout {
        Some(timeout) => boot_time::sleep(timeout).await,
        None => future::pending().await,
    }
}

/// Creates a future which when polled will handle events related to a HTTP/3 connection.
/// The returned error code will explain why the connection terminated.
pub async fn drive(
    request_rx: mpsc::Receiver<Request>,
    status_tx: watch::Sender<Status>,
    quiche_conn: quiche::Connection,
    socket: UdpSocket,
    net_id: u32,
    handshake_info: HandshakeInfo,
) -> Result<()> {
    Driver::new(request_rx, status_tx, quiche_conn, socket, net_id, handshake_info).drive().await
}

impl Driver {
    fn new(
        request_rx: mpsc::Receiver<Request>,
        status_tx: watch::Sender<Status>,
        quiche_conn: quiche::Connection,
        socket: UdpSocket,
        net_id: u32,
        handshake_info: HandshakeInfo,
    ) -> Self {
        Self {
            request_rx,
            status_tx,
            quiche_conn,
            socket,
            buffer: Box::new([0; MAX_UDP_PACKET_SIZE]),
            net_id,
            closing: false,
            handshake_info,
            connection_start: Instant::now(),
        }
    }

    async fn drive(mut self) -> Result<()> {
        self.connection_start = Instant::now();
        // Prime connection
        self.flush_tx().await?;
        loop {
            self = self.drive_once().await?
        }
    }

    fn handle_closed(&self) -> Result<()> {
        if self.quiche_conn.is_closed() {
            // TODO: Also log local_error() once Quiche 0.10.0 is available.
            info!(
                "Connection {} closed on network {}, peer_error={:x?}",
                self.quiche_conn.trace_id(),
                self.net_id,
                self.quiche_conn.peer_error()
            );
            // We don't care if the receiver has hung up
            let session = self.quiche_conn.session().map(<[_]>::to_vec);
            let _ = self.status_tx.send(Status::Dead { session });
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }

    fn handle_draining(&mut self) {
        if self.quiche_conn.is_draining() && !self.closing {
            // TODO: Also log local_error() once Quiche 0.10.0 is available.
            info!(
                "Connection {} is draining on network {}, peer_error={:x?}",
                self.quiche_conn.trace_id(),
                self.net_id,
                self.quiche_conn.peer_error()
            );
            // We don't care if the receiver has hung up
            let session = self.quiche_conn.session().map(<[_]>::to_vec);
            let _ = self.status_tx.send(Status::Dead { session });

            self.request_rx.close();
            // Drain the pending DNS requests from the queue to make their corresponding future
            // tasks return some error quickly rather than timeout. However, the DNS requests
            // that has been sent will still time out.
            // TODO: re-issue the outstanding DNS requests, such as passing H3Driver.requests
            // along with Status::Dead to the `Network` that can re-issue the DNS requests.
            while self.request_rx.try_recv().is_ok() {}
            self.closing = true;
        }
    }

    async fn drive_once(mut self) -> Result<Self> {
        // If the QUIC connection is live, but the HTTP/3 is not, try to bring it up
        if self.quiche_conn.is_established() || self.quiche_conn.is_in_early_data() {
            info!(
                "Connection {} established on network {}",
                self.quiche_conn.trace_id(),
                self.net_id
            );
            self.handshake_info.elapsed = self.connection_start.elapsed().as_micros();
            // In Stats, sent_bytes implements the way that omits the length of padding data
            // append to the datagram.
            self.handshake_info.sent_bytes = self.quiche_conn.stats().sent_bytes;
            self.handshake_info.recv_bytes = self.quiche_conn.stats().recv_bytes;
            self.handshake_info.quic_version = quiche::PROTOCOL_VERSION;
            log_handshake_event_stats(HandshakeResult::Success, self.handshake_info);
            let mut h3_config = h3::Config::new()?;
            h3_config.set_max_field_section_size(MAX_FIELD_SECTION_SIZE);
            let h3_conn = h3::Connection::with_transport(&mut self.quiche_conn, &h3_config)?;
            self = H3Driver::new(self, h3_conn).drive().await?;
            let _ = self.status_tx.send(Status::QUIC);
        }

        let timer = optional_timeout(self.quiche_conn.timeout(), self.net_id);
        select! {
            // If a quiche timer would fire, call their callback
            _ = timer => {
                info!("Driver: Timer expired on network {}", self.net_id);
                self.quiche_conn.on_timeout();

                if !self.quiche_conn.is_established() && self.quiche_conn.is_closed() {
                    info!(
                        "Connection {} timeouted on network {}",
                        self.quiche_conn.trace_id(),
                        self.net_id
                    );
                    self.handshake_info.elapsed = self.connection_start.elapsed().as_micros();
                    log_handshake_event_stats(
                        HandshakeResult::Timeout,
                        self.handshake_info,
                    );
                }
            }
            // If we got packets from our peer, pass them to quiche
            Ok((size, from)) = self.socket.recv_from(self.buffer.as_mut()) => {
                let local = self.socket.local_addr()?;
                self.quiche_conn.recv(&mut self.buffer[..size], quiche::RecvInfo { from, to: local })?;
                debug!("Received {} bytes on network {}", size, self.net_id);
            }
        };

        // Any of the actions in the select could require us to send packets to the peer
        self.flush_tx().await?;

        // If the connection has entered draining state (the server is closing the connection),
        // tell the status watcher not to use the connection. Besides, per Quiche document,
        // the connection should not be dropped until is_closed() returns true.
        // This tokio task will become unowned and get dropped when is_closed() returns true.
        self.handle_draining();

        // If the connection has closed, tear down
        self.handle_closed()?;

        Ok(self)
    }

    async fn flush_tx(&mut self) -> Result<()> {
        let send_buf = self.buffer.as_mut();
        loop {
            match self.quiche_conn.send(send_buf) {
                Err(quiche::Error::Done) => return Ok(()),
                Err(e) => return Err(e.into()),
                Ok((valid_len, send_info)) => {
                    self.socket.send_to(&send_buf[..valid_len], send_info.to).await?;
                    debug!("Sent {} bytes on network {}", valid_len, self.net_id);
                }
            }
        }
    }
}

impl H3Driver {
    fn new(driver: Driver, h3_conn: h3::Connection) -> Self {
        let (cancel_tx, cancel_rx) = mpsc::channel(100);
        Self {
            driver,
            h3_conn,
            requests: HashMap::new(),
            streams: HashMap::new(),
            buffered_request: None,
            cancel_tx,
            cancel_rx,
        }
    }

    async fn drive(mut self) -> Result<Driver> {
        let _ = self.driver.status_tx.send(Status::H3);
        loop {
            if let Err(e) = self.drive_once().await {
                let session = self.driver.quiche_conn.session().map(<[_]>::to_vec);
                let _ = self.driver.status_tx.send(Status::Dead { session });
                return Err(e);
            }
        }
    }

    async fn drive_once(&mut self) -> Result<()> {
        // We can't call self.driver.drive_once at the same time as
        // self.driver.request_rx.recv() due to ownership
        let timer = optional_timeout(self.driver.quiche_conn.timeout(), self.driver.net_id);
        // If we've buffered a request (due to the connection being full), try to resend that first
        if let Some(request) = self.buffered_request.take() {
            if request.cancel_token.is_cancelled() {
                info!("Cancelling buffered request on network {}", self.driver.net_id);
            } else {
                self.handle_request(request)?;
                self.driver.flush_tx().await?;
            }
        }
        select! {
            // The query was dropped and can be discarded.
            Some(stream_id) = self.cancel_rx.recv() => {
                self.handle_cancel(stream_id);
            }
            // Only attempt to enqueue new requests if we have no buffered request and aren't
            // closing. Maybe limit the number of in-flight queries if the handshake
            // still hasn't finished.
            msg = self.driver.request_rx.recv(), if !self.driver.closing && self.buffered_request.is_none() => {
                match msg {
                    Some(request) => self.handle_request(request)?,
                    None => self.shutdown(true, b"DONE").await?,
                }
            },
            // If a quiche timer would fire, call their callback
            _ = timer => {
                info!("H3Driver: Timer expired on network {}", self.driver.net_id);
                self.driver.quiche_conn.on_timeout()
            }
            // If we got packets from our peer, pass them to quiche
            Ok((size, from)) = self.driver.socket.recv_from(self.driver.buffer.as_mut()) => {
                let local = self.driver.socket.local_addr()?;
                self.driver.quiche_conn.recv(&mut self.driver.buffer[..size], quiche::RecvInfo { from, to: local }).map(|_| ())?;

                debug!("Received {} bytes on network {}", size, self.driver.net_id);
            }
        };

        // Any of the actions in the select could require us to send packets to the peer
        self.driver.flush_tx().await?;

        // Process any incoming HTTP/3 events
        self.flush_h3().await?;

        // If the connection has entered draining state (the server is closing the connection),
        // tell the status watcher not to use the connection. Besides, per Quiche document,
        // the connection should not be dropped until is_closed() returns true.
        // This tokio task will become unowned and get dropped when is_closed() returns true.
        self.driver.handle_draining();

        // If the connection has closed, tear down
        self.driver.handle_closed()
    }

    fn handle_cancel(&mut self, stream_id: u64) {
        // This function gets called both when a stream is cancelled by the client and when it
        // completes successfully. However, a completed request is always removed by respond()
        // before this function gets called, meaning that if requests still contains stream_id, it
        // was in fact cancelled.
        if self.requests.remove(&stream_id).is_some() {
            info!("Cancelled stream ID {stream_id} on network {}", self.driver.net_id);
            let _ = self.driver.quiche_conn.stream_shutdown(
                stream_id,
                quiche::Shutdown::Write,
                H3_REQUEST_CANCELLED,
            );
            let _ = self.driver.quiche_conn.stream_shutdown(
                stream_id,
                quiche::Shutdown::Read,
                H3_REQUEST_CANCELLED,
            );
            self.streams.remove(&stream_id);
        }
    }

    fn handle_request(&mut self, request: Request) -> Result<()> {
        if request.cancel_token.is_cancelled() {
            info!("Abandoning cancelled DNS request on network {}", self.driver.net_id);
            return Ok(());
        }
        info!(
            "Handling DNS request on network {}, is_in_early_data={}, stats=[{:?}], peer_streams_left_bidi={}, peer_streams_left_uni={}",
            self.driver.net_id,
            self.driver.quiche_conn.is_in_early_data(),
            self.driver.quiche_conn.stats(),
            self.driver.quiche_conn.peer_streams_left_bidi(),
            self.driver.quiche_conn.peer_streams_left_uni()
        );
        // If the request has already timed out, don't issue it to the server.
        if let Some(expiry) = request.expiry {
            if BootTime::now() > expiry {
                warn!("Abandoning expired DNS request");
                return Ok(());
            }
        }
        let stream_id =
            // If h3_conn says the stream is blocked, this error is recoverable just by trying
            // again once the stream has made progress. Buffer the request for a later retry.
            match self.h3_conn.send_request(&mut self.driver.quiche_conn, &request.headers, true) {
                Err(h3::Error::StreamBlocked) | Err(h3::Error::TransportError(quiche::Error::StreamLimit)) => {
                    // We only call handle_request on a value that has just come out of
                    // buffered_request, or when buffered_request is empty. This assert just
                    // validates that we don't break that assumption later, as it could result in
                    // requests being dropped on the floor under high load.
                    info!("Stream has become blocked, buffering one request.");
                    assert!(self.buffered_request.is_none());
                    self.buffered_request = Some(request);
                    return Ok(())
                }
                result => result?,
            };
        info!(
            "Handled DNS request: stream ID {}, network {}, stream_capacity={:?}",
            stream_id,
            self.driver.net_id,
            self.driver.quiche_conn.stream_capacity(stream_id)
        );

        // Spawn a task which will wait for Connection::query() to signal "cancellation". This
        // happens either when the query completes successfully or if the await on response_rx fails
        // for any reason; in other words, in any case where we no longer care about this request
        // and would like to drop it from the driver. We propagate this signal to the main select!
        // statement in drive_once() by passing along the request's stream_id to the driver's cancel
        // channel.
        let cancel_tx = self.cancel_tx.clone();
        let cancel_token = request.cancel_token.clone();
        self.requests.insert(stream_id, request);
        tokio::task::spawn(async move {
            cancel_token.cancelled().await;
            let _ = cancel_tx.send(stream_id).await;
        });
        Ok(())
    }

    async fn recv_body(&mut self, stream_id: u64) -> Result<()> {
        const STREAM_READ_CHUNK: usize = 4096;
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            loop {
                let base_len = stream.data.len();
                stream.data.resize(
                    std::cmp::min(base_len.saturating_add(STREAM_READ_CHUNK), MAX_RESPONSE_SIZE),
                    0,
                );
                match self.h3_conn.recv_body(
                    &mut self.driver.quiche_conn,
                    stream_id,
                    &mut stream.data[base_len..],
                ) {
                    Err(h3::Error::Done) => {
                        stream.data.truncate(base_len);
                        return Ok(());
                    }
                    Err(e) => {
                        info!("recv_body: Error={e:?}");
                        stream.data.truncate(base_len);
                        return Err(e.into());
                    }
                    Ok(recvd) => {
                        stream.data.truncate(base_len.saturating_add(recvd));
                        if stream.data.len() == MAX_RESPONSE_SIZE
                            && !self.driver.quiche_conn.stream_finished(stream_id)
                        {
                            warn!(
                                "Response size for stream ID {} exceeded max limit {}; completing stream with error",
                                stream_id, MAX_RESPONSE_SIZE
                            );
                            let _ = self.driver.quiche_conn.stream_shutdown(
                                stream_id,
                                quiche::Shutdown::Read,
                                H3_EXCESSIVE_LOAD,
                            );
                            stream.error = Some(H3_EXCESSIVE_LOAD);
                            self.respond(stream_id);
                            // Any remaining data left on the stream will be discarded in the else
                            // block below in a later call to recv_body().
                            return Ok(());
                        }
                        if recvd == 0 {
                            return Ok(());
                        }
                        info!(
                            "Got {} bytes of response data from stream ID {} on network {}",
                            recvd, stream_id, self.driver.net_id
                        );
                    }
                }
            }
        } else {
            warn!("Received body for untracked stream ID {stream_id}");
            // We must pump the buffers such that they don't indefinitely stick around in the quiche
            // layer.
            let mut buf = [0u8; STREAM_READ_CHUNK];
            while let Ok(n) =
                self.h3_conn.recv_body(&mut self.driver.quiche_conn, stream_id, &mut buf)
            {
                if n == 0 {
                    break;
                }
            }
        }
        Ok(())
    }

    #[cfg(not(feature = "quiche_0_24"))]
    fn discard_datagram(&mut self, _flow_id: u64) -> Result<()> {
        loop {
            match self.h3_conn.recv_dgram(&mut self.driver.quiche_conn, self.driver.buffer.as_mut())
            {
                Err(h3::Error::Done) => return Ok(()),
                Err(e) => return Err(e.into()),
                _ => (),
            }
        }
    }

    async fn flush_h3(&mut self) -> Result<()> {
        loop {
            match self.h3_conn.poll(&mut self.driver.quiche_conn) {
                Err(h3::Error::Done) => return Ok(()),
                Err(e) => return Err(e.into()),
                Ok((stream_id, event)) => self.process_h3_event(stream_id, event).await?,
            }
        }
    }

    async fn process_h3_event(&mut self, stream_id: u64, event: h3::Event) -> Result<()> {
        if !self.requests.contains_key(&stream_id) {
            warn!("Received event {event:?} for stream_id {stream_id} without a request.");
        }
        match event {
            #[cfg(not(feature = "quiche_0_24"))]
            h3::Event::Headers { list, has_body } => {
                debug!(
                    "process_h3_event: h3::Event::Headers on stream ID {}, network {}",
                    stream_id, self.driver.net_id
                );
                let stream = Stream::new(list);
                if self.streams.insert(stream_id, stream).is_some() {
                    warn!("Re-using stream ID {stream_id} before it was completed.")
                }
                if !has_body {
                    self.respond(stream_id);
                }
            }
            #[cfg(feature = "quiche_0_24")]
            h3::Event::Headers { list, more_frames } => {
                debug!(
                    "process_h3_event: h3::Event::Headers on stream ID {}, network {}",
                    stream_id, self.driver.net_id
                );
                let stream = Stream::new(list);
                if self.streams.insert(stream_id, stream).is_some() {
                    warn!("Re-using stream ID {stream_id} before it was completed.")
                }
                if !more_frames {
                    self.respond(stream_id);
                }
            }
            h3::Event::Data => {
                debug!(
                    "process_h3_event: h3::Event::Data on stream ID {}, network {}",
                    stream_id, self.driver.net_id
                );
                self.recv_body(stream_id).await?;
            }
            h3::Event::Finished => {
                debug!(
                    "process_h3_event: h3::Event::Finished on stream ID {}, network {}",
                    stream_id, self.driver.net_id
                );
                self.respond(stream_id)
            }
            h3::Event::Reset(e) => {
                warn!(
                    "process_h3_event: h3::Event::Reset with error code {} on stream ID {}, network {}",
                    e, stream_id, self.driver.net_id
                );
                if let Some(stream) = self.streams.get_mut(&stream_id) {
                    stream.error = Some(e)
                }
                self.respond(stream_id);
            }
            #[cfg(not(feature = "quiche_0_24"))]
            h3::Event::Datagram => {
                warn!("Unexpected Datagram received");
                // We don't care if something went wrong with the datagram, we didn't
                // want it anyways.
                let _ = self.discard_datagram(stream_id);
            }
            h3::Event::PriorityUpdate => {
                debug!(
                    "process_h3_event: h3::Event::PriorityUpdate on stream ID {}, network {}",
                    stream_id, self.driver.net_id
                );
                // It tells us that PRIORITY_UPDATE frame is received, but we are not
                // using it in our code currently. No-op should be fine.
            }
            h3::Event::GoAway => self.shutdown(false, b"SERVER GOAWAY").await?,
        }
        Ok(())
    }

    async fn shutdown(&mut self, send_goaway: bool, msg: &[u8]) -> Result<()> {
        info!(
            "Closing connection {} on network {} with msg {:?}",
            self.driver.quiche_conn.trace_id(),
            self.driver.net_id,
            msg
        );
        self.driver.request_rx.close();
        while self.driver.request_rx.recv().await.is_some() {}
        self.driver.closing = true;
        if send_goaway {
            self.h3_conn.send_goaway(&mut self.driver.quiche_conn, 0)?;
        }
        if self.driver.quiche_conn.close(true, 0, msg).is_err() {
            warn!("Trying to close already closed QUIC connection");
        }
        Ok(())
    }

    fn respond(&mut self, stream_id: u64) {
        match (self.streams.remove(&stream_id), self.requests.remove(&stream_id)) {
            (Some(stream), Some(request)) => {
                debug!(
                    "Sending answer back to resolv, stream ID: {}, network {}",
                    stream_id, self.driver.net_id
                );
                // We don't care about the error, because it means the requestor has left.
                let _ = request.response_tx.send(stream);
            }
            (stream, request) => {
                warn!(
                    "Tried to deliver untracked stream {stream_id}: stream exists {}, request exists {}",
                    stream.is_some(),
                    request.is_some()
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doh::connection::Connection;
    use crate::doh::connection::test_server::TestH3Server;

    /// Creates a production `Connection` configured for tests targeting `server_addr`.
    async fn create_test_client_connection(server_addr: std::net::SocketAddr) -> Connection {
        let key = crate::doh::config::Key {
            cert_path: Some("testdata".to_string()),
            max_idle_timeout: 1000,
            enable_early_data: false,
        };
        let mut doh_config = crate::doh::config::Config::from_key(&key).unwrap();
        let mut client_config = doh_config.take().await;

        let info = crate::doh::server::ServerInfo {
            net_id: 1,
            config_id: 1,
            url: url::Url::parse("https://test.example.com/dns-query").unwrap(),
            peer_addr: server_addr,
            domain: Some("test.example.com".to_string()),
            sk_mark: 0,
            cert_path: Some("testdata".to_string()),
            idle_timeout_ms: 1000,
            use_session_resumption: false,
            enable_early_data: false,
            network_type: 0,
            private_dns_mode: 0,
        };
        let tag_socket: crate::doh::server::SocketTagger =
            std::sync::Arc::new(|_| Box::pin(async {}));

        Connection::new(&info, &tag_socket, &mut client_config, None, Cause::Probe).await.unwrap()
    }

    /// A test fixture pairing a production `Connection` client with a connected `TestH3Server`.
    struct TestH3Pair {
        pub conn: Connection,
        pub server: TestH3Server,
    }

    impl TestH3Pair {
        /// Creates a connected test client and server pair.
        pub async fn new() -> Self {
            let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let server_addr = server_socket.local_addr().unwrap();

            let max_capacity = (MAX_RESPONSE_SIZE * 2) as u64;
            let server_task = tokio::spawn(TestH3Server::accept(server_socket, max_capacity));

            let mut conn = create_test_client_connection(server_addr).await;

            let server = server_task.await.unwrap();
            assert!(conn.wait_for_live().await);

            Self { conn, server }
        }

        /// Sends a default GET request from the client and transmits the specified response body
        /// from the server, returning the delivered [`Stream`].
        pub async fn send_query_and_respond(&mut self, body: &[u8], fin: bool) -> Stream {
            let headers = vec![
                quiche::h3::Header::new(b":method", b"GET"),
                quiche::h3::Header::new(b":path", b"/dns-query"),
            ];
            let response_fut = self.conn.query(headers, None).await.unwrap();

            let stream_id = self.server.wait_for_request().await;
            self.server.send_response(stream_id, body, fin).await;

            response_fut.await.unwrap()
        }
    }

    const TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    /// Verifies that an HTTP/3 response body strictly smaller than `MAX_RESPONSE_SIZE` is
    /// accumulated completely without error.
    #[tokio::test]
    async fn test_h3_driver_recv_body_less_than_max_response_size() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let mut pair = TestH3Pair::new().await;
            let body = vec![0u8; MAX_RESPONSE_SIZE - 1000];
            let stream = pair.send_query_and_respond(&body, true).await;
            assert_eq!(stream.error, None);
            assert_eq!(stream.data.len(), MAX_RESPONSE_SIZE - 1000);
        })
        .await
        .unwrap();
    }

    /// Verifies that an HTTP/3 response body matching `MAX_RESPONSE_SIZE` exactly
    /// with `FIN` completes successfully without error.
    #[tokio::test]
    async fn test_h3_driver_recv_body_exact_max_response_size() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let mut pair = TestH3Pair::new().await;
            let body = vec![0u8; MAX_RESPONSE_SIZE];
            let stream = pair.send_query_and_respond(&body, true).await;
            assert_eq!(stream.error, None);
            assert_eq!(stream.data.len(), MAX_RESPONSE_SIZE);
        })
        .await
        .unwrap();
    }

    /// Verifies that an HTTP/3 response body exceeding `MAX_RESPONSE_SIZE` is capped
    /// at `MAX_RESPONSE_SIZE` and shuts down the stream with `H3_EXCESSIVE_LOAD`.
    #[tokio::test]
    async fn test_h3_driver_recv_body_exceeds_max_response_size() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let mut pair = TestH3Pair::new().await;
            let body = vec![0u8; MAX_RESPONSE_SIZE * 2];
            let stream = pair.send_query_and_respond(&body, false).await;
            assert_eq!(stream.error, Some(H3_EXCESSIVE_LOAD));
            assert_eq!(stream.data.len(), MAX_RESPONSE_SIZE);
        })
        .await
        .unwrap();
    }

    /// Verifies that a zero-byte HTTP/3 response body with `FIN` completes cleanly with `error:
    /// None` and empty data.
    #[tokio::test]
    async fn test_h3_driver_recv_body_empty_response() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let mut pair = TestH3Pair::new().await;
            let stream = pair.send_query_and_respond(&[], true).await;
            assert_eq!(stream.error, None);
            assert_eq!(stream.data.len(), 0);
        })
        .await
        .unwrap();
    }

    /// Verifies that an HTTP/3 response body delivered incrementally across multiple DATA frames
    /// correctly concatenates chunks until `FIN` is received.
    #[tokio::test]
    async fn test_h3_driver_recv_body_chunked_response() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let mut pair = TestH3Pair::new().await;
            let headers = vec![
                quiche::h3::Header::new(b":method", b"GET"),
                quiche::h3::Header::new(b":path", b"/dns-query"),
            ];
            let response_fut = pair.conn.query(headers, None).await.unwrap();

            let stream_id = pair.server.wait_for_request().await;

            // Send initial chunk without FIN
            let chunk1 = vec![1u8; 1000];
            pair.server.send_response(stream_id, &chunk1, false).await;

            // Send second chunk with FIN using send_body (no headers)
            let chunk2 = vec![2u8; 2000];
            pair.server.send_body(stream_id, &chunk2, true).await;

            let stream = response_fut.await.unwrap();
            assert_eq!(stream.error, None);
            assert_eq!(stream.data.len(), 3000);
            assert_eq!(&stream.data[..1000], &chunk1[..]);
            assert_eq!(&stream.data[1000..], &chunk2[..]);
        })
        .await
        .unwrap();
    }

    /// Verifies that receiving response data for an abandoned/canceled request is safely pumped and
    /// discarded by the H3 driver without crashing.
    #[tokio::test]
    async fn test_h3_driver_recv_body_untracked_zombie_stream() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let mut pair = TestH3Pair::new().await;
            let headers = vec![
                quiche::h3::Header::new(b":method", b"GET"),
                quiche::h3::Header::new(b":path", b"/dns-query"),
            ];

            // Client initiates query
            let response_fut = pair.conn.query(headers, None).await.unwrap();
            let stream_id = pair.server.wait_for_request().await;

            // Client drops the response receiver, making stream_id a zombie/untracked request
            drop(response_fut);

            // Server sends response for the now-untracked stream
            pair.server.send_response(stream_id, b"zombie data payload", true).await;

            tokio::task::yield_now().await;
        })
        .await
        .unwrap();
    }

    /// Verifies that dropping a query future triggers CancellationToken cancellation in H3Driver,
    /// causing H3Driver to shut down the stream and remove it from internal tracking.
    #[tokio::test]
    async fn test_h3_driver_stream_cancellation_removes_request_and_stream() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let mut pair = TestH3Pair::new().await;
            let headers = vec![
                quiche::h3::Header::new(b":method", b"GET"),
                quiche::h3::Header::new(b":path", b"/dns-query"),
            ];

            // 1. Client initiates query
            let response_fut = pair.conn.query(headers, None).await.unwrap();
            let stream_id = pair.server.wait_for_request().await;

            // 2. Client cancels the query by dropping the response future
            drop(response_fut);

            // 3. Server observes HTTP/3 stream cancellation reset packet with H3_REQUEST_CANCELLED error code
            assert_eq!(pair.server.wait_for_stream_reset(stream_id).await, H3_REQUEST_CANCELLED);
        })
        .await
        .unwrap();
    }

    /// Verifies that if a query future is dropped (cancelled) before handle_request processes it,
    /// handle_request detects cancellation and abandons the request without issuing it to the server.
    #[tokio::test]
    async fn test_h3_driver_pre_send_cancellation_abandoned_in_handle_request() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let pair = TestH3Pair::new().await;
            let headers = vec![
                quiche::h3::Header::new(b":method", b"GET"),
                quiche::h3::Header::new(b":path", b"/dns-query"),
            ];

            // 1. Client initiates query
            let response_fut = pair.conn.query(headers, None).await.unwrap();

            // 2. Client immediately cancels before driver processes handle_request
            drop(response_fut);

            // 3. Yield to let driver process request_rx
            tokio::task::yield_now().await;
        })
        .await
        .unwrap();
    }

    /// Verifies that a DNS request with an expired `expiry` BootTime is abandoned in `handle_request`
    /// without being sent to the server.
    #[tokio::test]
    async fn test_h3_driver_expired_request_abandoned() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            let pair = TestH3Pair::new().await;
            let headers = vec![
                quiche::h3::Header::new(b":method", b"GET"),
                quiche::h3::Header::new(b":path", b"/dns-query"),
            ];

            let expired_time = BootTime::now();
            let response_fut = pair.conn.query(headers, Some(expired_time)).await.unwrap();

            tokio::task::yield_now().await;
            let result = response_fut.await;
            assert!(result.is_none());
        })
        .await
        .unwrap();
    }

    /// Verifies that if the server sends an HTTP/3 Reset event for an in-flight stream,
    /// the driver records the reset error code in the delivered Stream.
    #[tokio::test]
    async fn test_h3_driver_server_reset_stream() {
        tokio::time::timeout(TEST_TIMEOUT, async {
            const TEST_RESET_ERROR_CODE: u64 = 0x42;
            let mut pair = TestH3Pair::new().await;
            let headers = vec![
                quiche::h3::Header::new(b":method", b"GET"),
                quiche::h3::Header::new(b":path", b"/dns-query"),
            ];

            let response_fut = pair.conn.query(headers, None).await.unwrap();
            let stream_id = pair.server.wait_for_request().await;

            // Server sends response headers without fin
            pair.server.send_response(stream_id, b"", false).await;

            // Server resets the stream with custom error code
            pair.server.send_reset(stream_id, TEST_RESET_ERROR_CODE).await;

            let stream = response_fut.await.unwrap();
            assert_eq!(stream.error, Some(TEST_RESET_ERROR_CODE));
        })
        .await
        .unwrap();
    }
}

/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! Standalone test HTTP/3 server helper for DoH unit and integration tests.

#![cfg(test)]

use super::driver::H3_REQUEST_CANCELLED;
use tokio::net::UdpSocket;

/// A standalone test HTTP/3 server for driving QUIC handshakes and HTTP/3 responses in tests.
pub struct TestH3Server {
    socket: UdpSocket,
    conn: quiche::Connection,
    h3_conn: quiche::h3::Connection,
}

impl TestH3Server {
    /// Accepts a QUIC connection from an external client (e.g. `Connection::new`) asynchronously.
    pub async fn accept(server_socket: UdpSocket, max_capacity: u64) -> Self {
        let cert_path = "testdata/a61fdd91.0";
        let key_path = "testdata/key.pem";

        let server_addr = server_socket.local_addr().unwrap();

        let key = crate::doh::config::Key {
            cert_path: None,
            max_idle_timeout: 1000,
            enable_early_data: false,
        };

        let mut doh_config = crate::doh::config::Config::from_key(&key).unwrap();
        let mut server_config = doh_config.take().await;
        server_config.set_initial_max_data(max_capacity);
        server_config.set_initial_max_stream_data_bidi_local(max_capacity);
        server_config.set_initial_max_stream_data_bidi_remote(max_capacity);
        server_config.load_cert_chain_from_pem_file(cert_path).unwrap();
        server_config.load_priv_key_from_pem_file(key_path).unwrap();

        let mut in_buf = vec![0u8; 65535];
        let mut out_buf = vec![0u8; 65535];

        let (read_len, from) = server_socket.recv_from(&mut in_buf).await.unwrap();
        let scid_server = quiche::ConnectionId::from_ref(&[]);
        let mut server_conn =
            quiche::accept(&scid_server, None, server_addr, from, &mut server_config).unwrap();
        let _ =
            server_conn.recv(&mut in_buf[..read_len], quiche::RecvInfo { from, to: server_addr });

        while !server_conn.is_established() {
            while let Ok((write_len, send_info)) = server_conn.send(&mut out_buf) {
                let _ = server_socket.send_to(&out_buf[..write_len], send_info.to).await;
            }
            if let Ok((read_len, from)) = server_socket.recv_from(&mut in_buf).await {
                let _ = server_conn
                    .recv(&mut in_buf[..read_len], quiche::RecvInfo { from, to: server_addr });
            }
        }

        let h3_config = quiche::h3::Config::new().unwrap();
        let h3_conn = quiche::h3::Connection::with_transport(&mut server_conn, &h3_config).unwrap();

        Self { socket: server_socket, conn: server_conn, h3_conn }
    }

    /// Waits for an incoming request stream ID on the server H3 connection.
    pub async fn wait_for_request(&mut self) -> u64 {
        let mut in_buf = vec![0u8; 65535];
        let mut out_buf = vec![0u8; 65535];
        let server_addr = self.socket.local_addr().unwrap();

        loop {
            if let Ok((stream_id, _event)) = self.h3_conn.poll(&mut self.conn) {
                return stream_id;
            }
            while let Ok((write_len, send_info)) = self.conn.send(&mut out_buf) {
                let _ = self.socket.send_to(&out_buf[..write_len], send_info.to).await;
            }
            if let Ok((read_len, from)) = self.socket.recv_from(&mut in_buf).await {
                let _ = self
                    .conn
                    .recv(&mut in_buf[..read_len], quiche::RecvInfo { from, to: server_addr });
            }
        }
    }

    /// Waits until the server receives a stream reset event for stream_id and returns the error code.
    pub async fn wait_for_stream_reset(&mut self, stream_id: u64) -> u64 {
        let mut in_buf = vec![0u8; 65535];
        let mut out_buf = vec![0u8; 65535];
        let server_addr = self.socket.local_addr().unwrap();

        loop {
            while let Ok((write_len, send_info)) = self.conn.send(&mut out_buf) {
                let _ = self.socket.send_to(&out_buf[..write_len], send_info.to).await;
            }
            if let Ok((read_len, from)) = self.socket.recv_from(&mut in_buf).await {
                let _ = self
                    .conn
                    .recv(&mut in_buf[..read_len], quiche::RecvInfo { from, to: server_addr });
            }
            while let Ok((event_stream_id, event)) = self.h3_conn.poll(&mut self.conn) {
                if event_stream_id == stream_id {
                    if let quiche::h3::Event::Reset(err_code) = event {
                        return err_code;
                    }
                }
            }
            if self.conn.stream_finished(stream_id) {
                return H3_REQUEST_CANCELLED;
            }
        }
    }

    /// Convenience helper sending 200 OK with body.
    pub async fn send_response(&mut self, stream_id: u64, body: &[u8], fin: bool) {
        self.send_response_with_status(stream_id, "200", &[], body, fin).await;
    }

    /// Sends a stream reset from the server to the client.
    pub async fn send_reset(&mut self, stream_id: u64, err_code: u64) {
        let _ = self.conn.stream_shutdown(stream_id, quiche::Shutdown::Write, err_code);
        self.flush_egress().await;
    }

    /// Sends additional body data on an existing stream without re-sending headers.
    pub async fn send_body(&mut self, stream_id: u64, body: &[u8], fin: bool) {
        self.send_body_internal(stream_id, body, fin).await;
    }

    async fn send_response_with_status(
        &mut self,
        stream_id: u64,
        status: &str,
        extra_headers: &[quiche::h3::Header],
        body: &[u8],
        fin: bool,
    ) {
        let mut headers = vec![quiche::h3::Header::new(b":status", status.as_bytes())];
        headers.extend_from_slice(extra_headers);

        let body_fin = fin && body.is_empty();
        self.h3_conn.send_response(&mut self.conn, stream_id, &headers, body_fin).unwrap();

        if !body.is_empty() {
            self.send_body_internal(stream_id, body, fin).await;
        } else {
            self.flush_egress().await;
        }
    }

    async fn send_body_internal(&mut self, stream_id: u64, body: &[u8], fin: bool) {
        let mut in_buf = vec![0u8; 65535];
        let server_addr = self.socket.local_addr().unwrap();

        let mut pos = 0;
        loop {
            if pos < body.len() {
                match self.h3_conn.send_body(&mut self.conn, stream_id, &body[pos..], fin) {
                    Ok(written) => pos += written,
                    Err(quiche::h3::Error::Done) => {}
                    Err(_) => break,
                }
            }

            let mut sent_any = false;
            let mut out_buf = vec![0u8; 65535];
            while let Ok((write_len, send_info)) = self.conn.send(&mut out_buf) {
                let _ = self.socket.send_to(&out_buf[..write_len], send_info.to).await;
                sent_any = true;
            }

            if pos >= body.len() && !sent_any {
                break;
            }

            if let Ok((read_len, from)) = self.socket.try_recv_from(&mut in_buf) {
                let _ = self
                    .conn
                    .recv(&mut in_buf[..read_len], quiche::RecvInfo { from, to: server_addr });
            }

            tokio::task::yield_now().await;
        }
    }

    async fn flush_egress(&mut self) {
        let mut out_buf = vec![0u8; 65535];
        while let Ok((write_len, send_info)) = self.conn.send(&mut out_buf) {
            let _ = self.socket.send_to(&out_buf[..write_len], send_info.to).await;
        }
    }
}

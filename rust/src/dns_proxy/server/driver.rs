/*
 * Copyright (C) 2025 The Android Open Source Project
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

//! Provides a backing task to implement a Server

use crate::dns_proxy::packet::DnsPacket;
use crate::dns_proxy::sys::{UDP_BPF_DROP_FILTER, attach_filter, detach_filter, get_mark};

use super::{Command, CppCallbacks, UpstreamConfig};
use anyhow::Context;
use anyhow::Result;
use nix::libc::in6_pktinfo;
use rand::rngs::ThreadRng;
use socket2::Domain;
use socket2::Socket;
use socket2::Type;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::net::SocketAddrV6;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

mod socket;
use socket::UdpServerSocket;

const LISTEN_BACKLOG: i32 = 128;

struct UdpQueryTask {
    packet: DnsPacket,
    upstream_socket: UdpSocket,
    /// The (remote) address of the DNS client.
    client_addr: SocketAddrV6,
    /// pktinfo containing local address and interface information.
    pktinfo: in6_pktinfo,
    downstream_socket: Arc<UdpServerSocket>,
}

impl UdpQueryTask {
    pub fn new(
        packet: DnsPacket,
        upstream_socket: UdpSocket,
        client_addr: SocketAddrV6,
        pktinfo: in6_pktinfo,
        downstream_socket: Arc<UdpServerSocket>,
    ) -> Self {
        Self { packet, upstream_socket, client_addr, pktinfo, downstream_socket }
    }

    pub fn run(self) -> JoinHandle<Result<()>> {
        // TODO: add a timeout.
        tokio::spawn(async move {
            let res = async {
                self.upstream_socket.send(self.packet.as_bytes()).await?;

                // TODO: support receiving arbitrarily sized buffer.
                let mut buf = vec![0u8; 1500];
                let size = self.upstream_socket.recv(&mut buf).await?;
                buf.truncate(size);

                self.downstream_socket
                    .send_to_with_pktinfo(&buf, self.client_addr, self.pktinfo)
                    .await?;
                Ok(())
            }
            .await;
            if let Err(ref e) = res {
                log::error!("UdpQueryTask failed: {e:#}");
            }
            res
        })
    }
}

enum TcpSocket {
    NotListening(Socket),
    Listening(TcpListener),
}

pub struct Driver<T: CppCallbacks> {
    command_rx: mpsc::Receiver<Command>,
    downstream_udp_socket: Option<Arc<UdpServerSocket>>,
    downstream_tcp_socket: Option<TcpSocket>,
    /// Maps downstream ifindex to upstream config
    upstream_config_map: HashMap<u32, UpstreamConfig>,
    cpp_callbacks: T,
    rng: ThreadRng,
}

#[derive(Eq, PartialEq)]
enum LoopStatus {
    Continue,
    Break,
}

impl<T: CppCallbacks> Driver<T> {
    pub fn new(
        command_rx: mpsc::Receiver<Command>,
        udp_socket: Socket,
        tcp_socket: Socket,
        cpp_callbacks: T,
    ) -> Result<Self> {
        let downstream_udp_socket = Some(Arc::new(UdpServerSocket::new(udp_socket.into())?));
        let downstream_tcp_socket = Some(TcpSocket::NotListening(tcp_socket));
        let upstream_config_map = HashMap::new();
        let rng = rand::rng();
        Ok(Self {
            command_rx,
            downstream_udp_socket,
            downstream_tcp_socket,
            upstream_config_map,
            cpp_callbacks,
            rng,
        })
    }

    // In the functions below, whenever we encounter a failure state when transitioning between
    // an active and inactive socket, we report the error back to the caller and close the socket
    // permanently. This allows drive_once() to continue executing.

    fn activate_tcp(&mut self) -> Result<()> {
        match self.downstream_tcp_socket.take() {
            Some(TcpSocket::NotListening(raw_socket)) => {
                raw_socket.listen(LISTEN_BACKLOG).context("listening to TCP socket")?;
                let tokio_listener = TcpListener::from_std(raw_socket.into())
                    .context("creating Tokio TcpListener")?;
                self.downstream_tcp_socket = Some(TcpSocket::Listening(tokio_listener));
                Ok(())
            }
            Some(TcpSocket::Listening(_)) => {
                // This can only happen if we failed to call shutdown() due to a programming
                // mistake. Even a failed call to shutdown() should guarantee this branch is not
                // entered.
                panic!("Attempted to listen on an already-listening TCP socket")
            }
            // This can only happen if a previous call to configure_forwarding() or
            // stop_forwarding() failed. We already signalled an error to the caller.
            None => Ok(()),
        }
    }

    fn deactivate_tcp(&mut self) -> Result<()> {
        match self.downstream_tcp_socket.take() {
            Some(TcpSocket::Listening(tokio_listener)) => {
                let std_tcp =
                    tokio_listener.into_std().context("converting Tokio TcpListener into std")?;
                let raw_socket = Socket::from(std_tcp);
                raw_socket
                    .shutdown(std::net::Shutdown::Read)
                    .context("shutting down the TCP socket")?;
                self.downstream_tcp_socket = Some(TcpSocket::NotListening(raw_socket));
                Ok(())
            }
            Some(TcpSocket::NotListening(_)) => {
                // This can only happen if we failed to call listen() due to a programming mistake.
                // Even a failed call to listen() should guarantee this branch is not entered.
                panic!("Attempted to shutdown an already-shutdown TCP socket")
            }
            // This can only happen if a previous call to configure_forwarding() or
            // stop_forwarding() failed. We already signalled an error to the caller.
            None => Ok(()),
        }
    }

    fn activate_udp(&mut self) -> Result<()> {
        match &self.downstream_udp_socket {
            Some(socket) => match detach_filter(socket) {
                Ok(()) => Ok(()),
                Err(nix::errno::Errno::ENOENT) => {
                    panic!("Attempted to activate an already-active UDP socket")
                }
                Err(e) => {
                    self.downstream_udp_socket = None;
                    Err(anyhow::Error::from(e)).context("detaching drop filter from UDP socket")
                }
            },
            None => Ok(()),
        }
    }

    fn deactivate_udp(&mut self) -> Result<()> {
        match &self.downstream_udp_socket {
            Some(socket) => {
                if let Err(e) = attach_filter(socket, &UDP_BPF_DROP_FILTER) {
                    self.downstream_udp_socket = None;
                    return Err(anyhow::Error::from(e))
                        .context("attaching drop filter to UDP socket");
                }
                Ok(())
            }
            None => Ok(()),
        }
    }

    fn configure_forwarding(&mut self, ifindex: u32, netid: u32, uid: u32) -> Result<()> {
        if self.upstream_config_map.is_empty() {
            collate_results(self.activate_tcp(), self.activate_udp())?;
        }
        // Insert or update the configuration for ifindex.
        self.upstream_config_map.insert(ifindex, UpstreamConfig { netid, uid });
        Ok(())
    }

    // Note that stop_forwarding does not affect any in-progress requests.
    fn stop_forwarding(&mut self, ifindex: u32) -> Result<()> {
        if !self.upstream_config_map.is_empty() {
            let _ = self.upstream_config_map.remove(&ifindex);
            if self.upstream_config_map.is_empty() {
                collate_results(self.deactivate_tcp(), self.deactivate_udp())?;
            }
        }
        Ok(())
    }

    // Required because in6_pktinfo.ipi6_ifindex is not consistently defined for different
    // linux-like platforms. In particular, the Linux host vs Android variants are different for
    // some reason (i32 vs u32).
    #[allow(clippy::unnecessary_cast)]
    fn forward_udp(
        &mut self,
        bytes: Vec<u8>,
        from: SocketAddrV6,
        pktinfo: in6_pktinfo,
    ) -> Result<()> {
        // Some "linux-like" architecture variants of the nix library define ipi6_ifindex as i32
        // requiring an explicit cast.
        let ifindex = pktinfo.ipi6_ifindex as u32;
        let upstream_config = self.upstream_config_map.get(&ifindex).with_context(|| {
            format!("DNS forwarding is not configured for downstream ifindex {ifindex}")
        })?;

        let packet = DnsPacket::try_from(bytes).context("not a DNS packet")?;

        let nameservers = self.cpp_callbacks.get_name_servers(upstream_config);
        // TODO(b/500252905): This is probably wrong. How does dnsmasq choose a server?
        use rand::seq::IndexedRandom as _;
        let server = nameservers.choose(&mut self.rng).with_context(|| {
            format!("no nameservers configured for network {upstream_config:?}")
        })?;
        let server_sock_addr = SocketAddr::new(*server, 53);

        // Create a sync socket and convert it to tokio::net::UdpSocket later, so this method does
        // not become async. Additonally, use socket2::Socket, because std::net::UdpSocket does not
        // support setting the mark.
        let sock = Socket::new(Domain::IPV6, Type::DGRAM.nonblocking().cloexec(), None)
            .context("failed to open upstream socket")?;

        let somark = self.cpp_callbacks.get_dns_mark(upstream_config);
        sock.set_mark(somark).context("failed to set SO_MARK")?;

        sock.connect(&server_sock_addr.into()).context("failed to connect upstream socket")?;

        let upstream_socket = UdpSocket::from_std(sock.into())
            .context("failed to convert std socket into tokio socket")?;
        let downstream_socket = self
            .downstream_udp_socket
            .clone()
            .context("downstream_udp_socket is None during forward_udp")?;
        let query_task =
            UdpQueryTask::new(packet, upstream_socket, from, pktinfo, downstream_socket);
        // TODO: keep track of JoinHandles and abort running tasks when the driver exits.
        query_task.run();
        Ok(())
    }

    fn accept_tcp(&mut self, stream: TcpStream) -> Result<()> {
        let mark = get_mark(&stream).context("failed to get SO_MARK")?;
        let net_id = mark & 0xFFFF;
        log::debug!("TCP connection on net ID {net_id}");
        Ok(())
    }

    pub async fn drive(mut self) {
        while self.drive_once().await == LoopStatus::Continue {}
    }

    async fn drive_once(&mut self) -> LoopStatus {
        // std::future::pending().await is a lightweight way to avoid ever waking up these two
        // branches in the case that our socket is ever None (i.e. there was a failure in
        // configure_forwarding() or stop_forwarding() which required us to close the sockets)
        let tcp_accept = async {
            match &self.downstream_tcp_socket {
                Some(TcpSocket::Listening(listener)) => listener.accept().await,
                Some(TcpSocket::NotListening(_)) => std::future::pending().await,
                None => std::future::pending().await,
            }
        };
        let udp_recv = async {
            match &self.downstream_udp_socket {
                Some(socket) => socket.recv_from_with_pktinfo().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            res = self.command_rx.recv() => {
                match res {
                    Some(cmd) => {
                        match cmd {
                            // Ignore the results of the send() operations as they return Result<(),
                            // T> and cannot be handled with `?`. However if it fails, it likely
                            // means the reader end is dead, in which case command_rx.recv() will
                            // bail on the next iteration of the loop.
                            #[cfg(any(test, feature = "ffi-test-only"))]
                            Command::PanicForTest { .. } => {
                                panic!("explicit test panic in driver thread");
                            }
                            #[cfg(test)]
                            Command::DeadlockForTest { entered_barrier, unblock_rx, .. } => {
                                entered_barrier.wait();
                                let _ = unblock_rx.recv();
                            }
                            Command::ConfigureForwarding { ifindex, netid, uid, status_tx } => {
                                let res = self.configure_forwarding(ifindex, netid, uid);
                                let _ = status_tx.send(res);
                            }
                            Command::StopForwarding { ifindex, status_tx } => {
                                let res = self.stop_forwarding(ifindex);
                                let _ = status_tx.send(res);
                            }
                        }
                        LoopStatus::Continue
                    }
                    None => LoopStatus::Break
                }
            }
            res = udp_recv => {
                match res {
                    Ok((packet, from, pktinfo)) => if let Err(e) = self.forward_udp(packet, from, pktinfo) {
                        log::error!("UDP failure: {e:#}");
                    },
                    Err(e) => log::error!("Failed to recv UDP packet: {e:#}"),
                }
                LoopStatus::Continue
            }
            res = tcp_accept => {
                match res {
                    Ok((socket, _addr)) => if let Err(e) = self.accept_tcp(socket) {
                        log::error!("TCP failure: {e:#}");
                    },
                    Err(e) => log::error!("Failed to accept TCP connection: {e:#}"),
                }
                LoopStatus::Continue
            }
        }
    }
}

fn collate_results(tcp_result: Result<()>, udp_result: Result<()>) -> Result<()> {
    if tcp_result.is_err() {
        if let Err(e) = udp_result {
            log::error!("While encountering TCP error, encountered UDP error: {e:#}");
        }
        tcp_result
    } else {
        udp_result
    }
}

#[cfg(test)]
mod tests {
    use crate::dns_proxy::packet::tests::TEST_VALID_DNS_QUERY;
    use crate::dns_proxy::server::MockCppCallbacks;

    use super::*;
    use nix::libc::in6_addr;
    use std::net::{Ipv6Addr, SocketAddr};

    pub const DNS_REPLY: [u8; 42] = [
        // Header
        0x12, 0x34, // Transaction ID
        0x81, 0x80, // Flags: Standard query response, no error
        0x00, 0x01, // Questions: 1
        0x00, 0x01, // Answer RRs: 1
        0x00, 0x00, // Authority RRs: 0
        0x00, 0x00, // Additional RRs: 0
        // Question
        0x04, b't', b'e', b's', b't', // "test"
        0x03, b'c', b'o', b'm', // "com"
        0x00, // Null terminator
        0x00, 0x01, // Type: A
        0x00, 0x01, // Class: IN
        // Answer
        0xc0, 0x0c, // Pointer to the name in the question section
        0x00, 0x01, // Type: A
        0x00, 0x01, // Class: IN
        0x00, 0x00, 0x00, 0x3c, // TTL: 60 seconds
        0x00, 0x04, // Data length: 4
        0x08, 0x08, 0x08, 0x08, // IP Address: 8.8.8.8
    ];

    #[tokio::test]
    async fn test_driver_new() {
        let (_command_tx, command_rx) = mpsc::channel(1);
        let udp_socket = std::net::UdpSocket::bind("[::]:0").unwrap();
        let tcp_socket = std::net::TcpListener::bind("[::]:0").unwrap();
        tcp_socket.set_nonblocking(true).unwrap();
        let cpp_callbacks = MockCppCallbacks::new();
        assert!(
            Driver::new(command_rx, udp_socket.into(), tcp_socket.into(), cpp_callbacks).is_ok()
        );
    }

    #[tokio::test]
    async fn test_driver_new_panic() {
        let (_command_tx, command_rx) = mpsc::channel(1);
        let udp_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tcp_socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        tcp_socket.set_nonblocking(true).unwrap();
        let cpp_callbacks = MockCppCallbacks::new();
        assert!(
            Driver::new(command_rx, udp_socket.into(), tcp_socket.into(), cpp_callbacks).is_err()
        );
    }

    #[tokio::test]
    async fn test_udp_query_task() {
        let client_side_socket = UdpSocket::bind("[::1]:0").await.unwrap();
        let server_side_socket = UdpSocket::bind("[::1]:0").await.unwrap();

        let packet = DnsPacket::try_from(TEST_VALID_DNS_QUERY.to_vec()).unwrap();
        let upstream_socket = UdpSocket::bind("[::]:0").await.unwrap();
        upstream_socket.connect(server_side_socket.local_addr().unwrap()).await.unwrap();

        let Ok(SocketAddr::V6(client_addr)) = client_side_socket.local_addr() else {
            panic!("local address is not a V6 address");
        };

        let lo_index = 1;
        let lo_addr = in6_addr { s6_addr: Ipv6Addr::LOCALHOST.octets() };
        let pktinfo = in6_pktinfo { ipi6_addr: lo_addr, ipi6_ifindex: lo_index };

        let std_socket = std::net::UdpSocket::bind("[::]:0").unwrap();
        let downstream_socket = Arc::new(UdpServerSocket::new(std_socket).unwrap());

        let task =
            UdpQueryTask::new(packet, upstream_socket, client_addr, pktinfo, downstream_socket);
        let handle = task.run();

        let mut buf = vec![0u8; 1500];
        let (size, srcaddr) = server_side_socket.recv_from(&mut buf).await.unwrap();
        buf.truncate(size);
        assert_eq!(buf, TEST_VALID_DNS_QUERY);
        server_side_socket.send_to(&DNS_REPLY, srcaddr).await.unwrap();

        let _ = handle.await.unwrap();

        let mut buf = vec![0u8; 1500];
        let size = client_side_socket.recv(&mut buf).await.unwrap();
        buf.truncate(size);

        assert_eq!(buf, DNS_REPLY);
    }

    #[tokio::test]
    async fn test_driver_bpf_filter_lifecycle() {
        let (_command_tx, command_rx) = mpsc::channel(1);
        let udp_socket = std::net::UdpSocket::bind("[::]:0").unwrap();
        attach_filter(&udp_socket, &UDP_BPF_DROP_FILTER).unwrap();
        let tcp_socket = std::net::TcpListener::bind("[::]:0").unwrap();
        tcp_socket.set_nonblocking(true).unwrap();
        let cpp_callbacks = MockCppCallbacks::new();

        let mut driver =
            Driver::new(command_rx, udp_socket.into(), tcp_socket.into(), cpp_callbacks).unwrap();

        let udp_socket = driver.downstream_udp_socket.as_ref().unwrap().clone();

        // 1. configure_forwarding detaches filter (0 -> 1 forwarders).
        driver.configure_forwarding(1, 1000, 100).unwrap();
        // Filter is detached: detaching again should fail with Err.
        assert!(detach_filter(&udp_socket).is_err());

        // 2. stop_forwarding re-attaches filter (1 -> 0 forwarders).
        driver.stop_forwarding(1).unwrap();
        // Filter is re-attached: detaching should succeed.
        assert!(detach_filter(&udp_socket).is_ok());
    }
}

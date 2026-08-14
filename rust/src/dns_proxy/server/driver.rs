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

use super::{Command, NetworkContext, UpstreamConfig};
use anyhow::Context;
use anyhow::Result;
use nix::errno::Errno;
use nix::libc::in6_pktinfo;
use rand::rngs::ThreadRng;
use socket2::Domain;
use socket2::Socket;
use socket2::Type;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::net::SocketAddrV6;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

mod socket;
use socket::UdpServerSocket;

/// A BPF program which drops all incoming UDP packets.
const UDP_BPF_DROP_FILTER: [libc::sock_filter; 1] = [libc::sock_filter {
    code: 6, // BPF_RET | BPF_K
    jt: 0,
    jf: 0,
    k: 0,
}];

// NOTE: we can't use nix::sys::sock::getsockopt() because sockopt::Mark is not defined on Android.
// Otherwise this function could be replaced with getsockopt(&stream, sockopt::Mark).
fn get_mark<T: AsRawFd>(stream: &T) -> std::result::Result<u32, Errno> {
    type R = u32;
    const EXPECTED_LEN: libc::socklen_t = std::mem::size_of::<R>() as libc::socklen_t;
    let mut optval: R = 0;
    let mut optlen = EXPECTED_LEN;
    // SAFETY: We check for success after this call with Errno::result().
    let res = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mut optval as *mut R as *mut libc::c_void,
            &mut optlen,
        )
    };
    Errno::result(res)?;
    debug_assert_eq!(optlen, EXPECTED_LEN);
    Ok(optval)
}

fn attach_filter<T: AsRawFd>(
    socket: &T,
    filter: &[libc::sock_filter],
) -> std::result::Result<(), Errno> {
    let filter_len = u16::try_from(filter.len()).map_err(|_| Errno::EINVAL)?;
    let prog = libc::sock_fprog { len: filter_len, filter: filter.as_ptr() as *mut _ };
    // SAFETY:
    // 1. `filter` is a valid slice reference, so `filter.as_ptr()` and `filter.len()` describe a
    //    valid contiguous buffer of `sock_filter` instructions. `prog` is stack-allocated and
    //    remains valid for the duration of the `setsockopt` syscall.
    // 2. If `filter` contains an invalid BPF program, the Linux kernel's BPF verifier rejects it
    //    and returns an error (e.g. EINVAL/EFAULT) rather than causing undefined behavior or memory
    //    unsoundness.
    // 3. We check the return value with `Errno::result(res)`.
    let res = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            &prog as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    Errno::result(res)?;
    Ok(())
}

fn detach_filter<T: AsRawFd>(socket: &T) -> std::result::Result<(), Errno> {
    let optval: libc::c_int = 0;
    // SAFETY: We check for success after this call with Errno::result(). According to the
    // setsockopt manpage, option_value is ignored, but we pass an int initialized to 0 here anyway.
    let res = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_DETACH_FILTER,
            &optval as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    Errno::result(res)?;
    Ok(())
}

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
            self.upstream_socket.send(self.packet.as_bytes()).await?;

            // TODO: support receiving arbitrarily sized buffer.
            let mut buf = vec![0u8; 1500];
            let size = self.upstream_socket.recv(&mut buf).await?;
            buf.truncate(size);

            self.downstream_socket
                .send_to_with_pktinfo(&buf, self.client_addr, self.pktinfo)
                .await?;
            Ok(())
        })
    }
}

pub struct Driver<T: NetworkContext> {
    command_rx: mpsc::Receiver<Command>,
    downstream_udp_socket: Arc<UdpServerSocket>,
    /// Maps downstream ifindex to upstream config
    upstream_config_map: HashMap<u32, UpstreamConfig>,
    network_context: T,
    rng: ThreadRng,
}

enum LoopStatus {
    Continue,
    Break,
}

impl<T: NetworkContext> Driver<T> {
    pub fn new(
        command_rx: mpsc::Receiver<Command>,
        udp_socket: std::net::UdpSocket,
        network_context: T,
    ) -> Result<Self> {
        let downstream_udp_socket = Arc::new(UdpServerSocket::new(udp_socket)?);
        let upstream_config_map = HashMap::new();
        let rng = rand::rng();
        Ok(Self { command_rx, downstream_udp_socket, upstream_config_map, network_context, rng })
    }

    fn configure_forwarding(&mut self, ifindex: u32, uid: u32, netid: u32) -> Result<()> {
        // Insert or update the configuration for ifindex.
        self.upstream_config_map.insert(ifindex, UpstreamConfig { uid, netid });
        Ok(())
    }

    // Note that stop_forwarding does not affect any in-progress requests.
    fn stop_forwarding(&mut self, ifindex: u32) -> Result<()> {
        let _ = self.upstream_config_map.remove(&ifindex);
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

        let nameservers = self.network_context.get_name_servers(upstream_config);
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

        let somark = self.network_context.get_dns_mark(upstream_config);
        sock.set_mark(somark).context("failed to set SO_MARK")?;

        sock.connect(&server_sock_addr.into()).context("failed to connect upstream socket")?;

        let upstream_socket = UdpSocket::from_std(sock.into())
            .context("failed to convert std socket into tokio socket")?;
        let downstream_socket = self.downstream_udp_socket.clone();
        let query_task =
            UdpQueryTask::new(packet, upstream_socket, from, pktinfo, downstream_socket);
        // TODO: keep track of JoinHandles and abort running tasks when the driver exits.
        query_task.run();
        Ok(())
    }

    pub async fn drive(mut self) {
        while let LoopStatus::Continue = self.drive_once().await {}
    }

    async fn drive_once(&mut self) -> LoopStatus {
        tokio::select! {
            res = self.command_rx.recv() => {
                match res {
                    Some(cmd) => {
                        match cmd {
                            Command::ConfigureForwarding { ifindex, uid, netid, status_tx } => {
                                let res = self.configure_forwarding(ifindex, uid, netid);
                                // Ignore the result of the send() operation as it returns
                                // Result<(), T> and cannot be handled with `?`. However if it
                                // fails, it likely means the reader end is dead, in which case
                                // command_rx.recv() will bail on the next iteration of the loop.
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
            res = self.downstream_udp_socket.recv_from_with_pktinfo() => {
                match res {
                    Ok((packet, from, pktinfo)) => if let Err(e) = self.forward_udp(packet, from, pktinfo) {
                        log::error!("UDP failure: {e}");
                    },
                    Err(e) => log::error!("Failed to recv UDP packet: {e}"),
                }
                LoopStatus::Continue
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::dns_proxy::packet::tests::TEST_VALID_DNS_QUERY;
    use crate::dns_proxy::server::MockNetworkContext;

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
        assert!(Driver::new(command_rx, udp_socket, MockNetworkContext::new()).is_ok());
    }

    #[tokio::test]
    async fn test_driver_new_panic() {
        let (_command_tx, command_rx) = mpsc::channel(1);
        let udp_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(Driver::new(command_rx, udp_socket, MockNetworkContext::new()).is_err());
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

    #[test]
    fn test_bpf_filter() {
        let server_socket = std::net::UdpSocket::bind("[::1]:0").unwrap();
        server_socket.set_read_timeout(Some(std::time::Duration::from_millis(100))).unwrap();
        let server_addr = server_socket.local_addr().unwrap();

        let client_socket = std::net::UdpSocket::bind("[::1]:0").unwrap();

        // 1. Without filter: sending a packet should be receivable.
        client_socket.send_to(b"hello unfiltered", server_addr).unwrap();
        let mut buf = [0u8; 128];
        let (len, _) = server_socket.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"hello unfiltered");

        // 2. Attach drop filter: sending a packet should be dropped by kernel.
        assert!(attach_filter(&server_socket, &UDP_BPF_DROP_FILTER).is_ok());
        client_socket.send_to(b"hello dropped", server_addr).unwrap();
        let err = server_socket.recv_from(&mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);

        // 3. Detach filter: sending a packet should be received again.
        assert!(detach_filter(&server_socket).is_ok());
        client_socket.send_to(b"hello restored", server_addr).unwrap();
        let (len, _) = server_socket.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"hello restored");

        // 4. Detaching when no filter is attached should fail with ENOENT.
        assert_eq!(detach_filter(&server_socket), Err(Errno::ENOENT));
    }

    #[test]
    fn test_bpf_invalid_filter() {
        let socket = std::net::UdpSocket::bind("[::]:0").unwrap();

        // 1. Invalid BPF opcode (0xFFFF).
        let invalid_opcode_filter = [libc::sock_filter { code: 0xFFFF, jt: 0, jf: 0, k: 0 }];
        assert_eq!(attach_filter(&socket, &invalid_opcode_filter), Err(Errno::EINVAL));

        // 2. Out-of-bounds jump offset
        let invalid_jump_filter = [libc::sock_filter {
            code: 5, // BPF_JMP | BPF_K
            jt: 255,
            jf: 255,
            k: 0,
        }];
        assert_eq!(attach_filter(&socket, &invalid_jump_filter), Err(Errno::EINVAL));
    }
}

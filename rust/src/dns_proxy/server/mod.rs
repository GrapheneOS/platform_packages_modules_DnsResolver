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

use anyhow::{Context, Result};
use socket2::{Domain, Socket, Type};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddrV6, UdpSocket};
use std::thread;
use tokio::runtime;
use tokio::sync::{mpsc, oneshot};

mod driver;
use driver::Driver;

#[derive(Debug)]
pub struct UpstreamConfig {
    pub uid: u32,
    pub netid: u32,
}

#[cfg_attr(test, mockall::automock)]
pub trait NetworkContext: Send {
    fn get_name_servers(&self, upstream: &UpstreamConfig) -> Vec<IpAddr>;
    fn get_dns_mark(&self, upstream: &UpstreamConfig) -> u32;
}

pub enum Command {
    ConfigureForwarding {
        /// The ifindex of the downstream interface.
        ifindex: u32,
        /// The upstream netid.
        netid: u32,
        /// The uid on behalf to forward.
        uid: u32,
        /// oneshot::Sender to block the calling/binder thread until the command has been processed.
        status_tx: oneshot::Sender<Result<()>>,
    },
    StopForwarding {
        ifindex: u32,
        /// oneshot::Sender to block the calling/binder thread until the command has been processed.
        status_tx: oneshot::Sender<Result<()>>,
    },
}

struct UnprivilegedPortHackGuard {
    file: File,
    original_content: Vec<u8>,
}

impl UnprivilegedPortHackGuard {
    fn open() -> std::io::Result<UnprivilegedPortHackGuard> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/proc/sys/net/ipv4/ip_unprivileged_port_start")?;
        let mut original_content = vec![];
        file.read_to_end(&mut original_content)?;
        // If we panic in drop() and netd is killed and restarted, original_content may still be 0.
        // If we detect this case, override this to 1024.
        if original_content == b"0" || original_content == b"0\n" {
            original_content.clear();
            original_content.extend_from_slice(b"1024\n");
        } else {
            file.rewind()?;
            file.write_all(b"0\n")?;
        }
        Ok(UnprivilegedPortHackGuard { file, original_content })
    }
}

impl Drop for UnprivilegedPortHackGuard {
    fn drop(&mut self) {
        // Panic here if we somehow fail to write back the original value, since it's dangerous to
        // leave this number at 0.
        self.file.rewind().unwrap();
        self.file.write_all(&self.original_content).unwrap();
    }
}

pub struct Server {
    command_tx: mpsc::Sender<Command>,
    join_handle: thread::JoinHandle<()>,
}

impl Server {
    /// Opens a server, binding sockets.
    pub fn open(network_context: impl NetworkContext + 'static) -> Result<Server> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;

        // Bind sockets to port 53.
        let addr = SocketAddrV6::new(
            Ipv6Addr::UNSPECIFIED,
            53, /*port*/
            0,  /*flowinfo*/
            0,  /*scope*/
        );

        let make_socket = |ty: Type| -> Result<Socket> {
            let socket = Socket::new(Domain::IPV6, ty.nonblocking().cloexec(), None)?;
            socket.set_only_v6(false)?;
            socket.set_reuse_address(true)?;
            socket.bind(&addr.into())?;
            Ok(socket)
        };

        let udp_socket = match make_socket(Type::DGRAM) {
            Ok(it) => it,
            Err(e) => {
                log::debug!("Using ip_unprivileged_port_start workaround due to: {e}");
                // Try again with the unprivileged port hack.
                let _guard = UnprivilegedPortHackGuard::open()
                    .context("writing to ip_unprivileged_port_start")?;
                make_socket(Type::DGRAM).context("opening UDP socket")?
            }
        };

        Ok(Server::new(runtime, udp_socket.into(), network_context))
    }

    /// Creates a server running a current thread runtime.
    fn new(
        runtime: runtime::Runtime,
        downstream_udp_socket: UdpSocket,
        network_context: impl NetworkContext + 'static,
    ) -> Server {
        let (command_tx, command_rx) = mpsc::channel::<Command>(100 /*capacity*/);
        let join_handle = thread::spawn(move || {
            runtime.block_on(async {
                match Driver::new(command_rx, downstream_udp_socket, network_context) {
                    Err(e) => log::error!("Server failed to start due to {e:?}"),
                    Ok(driver) => driver.drive().await,
                }
            });
        });
        Server { command_tx, join_handle }
    }

    pub fn send_command(&self, command: Command) -> Result<()> {
        self.command_tx.blocking_send(command)?;
        Ok(())
    }

    pub fn configure_dns_forwarding(&self, ifindex: u32, netid: u32, uid: u32) -> Result<()> {
        // These methods are called from a synchronous AIDL interface, so they must block the
        // calling thread until completion.
        let (status_tx, status_rx) = oneshot::channel();
        let cmd = Command::ConfigureForwarding { ifindex, netid, uid, status_tx };
        self.command_tx.blocking_send(cmd)?;
        status_rx.blocking_recv()?
    }

    pub fn stop_forwarding(&self, ifindex: u32) -> Result<()> {
        let (status_tx, status_rx) = oneshot::channel();
        let cmd = Command::StopForwarding { ifindex, status_tx };
        self.command_tx.blocking_send(cmd)?;
        status_rx.blocking_recv()?
    }

    // TODO: consider calling stop() in a Drop trait impl; however, joining threads inside drop()
    // is generally considered bad practice.
    pub fn stop(self) {
        // Dropping command_tx causes command_rx.recv() to fail and subsequently causes termination
        // of the driver.
        drop(self.command_tx);
        let _ = self.join_handle.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_start_stop() {
        let udp_sock = std::net::UdpSocket::bind("[::]:0").unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let server = Server::new(runtime, udp_sock, MockNetworkContext::new());
        server.stop();
    }
}

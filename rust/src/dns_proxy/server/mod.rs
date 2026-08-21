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

use crate::dns_proxy::sys::{UDP_BPF_DROP_FILTER, attach_filter};

use anyhow::{Context, Result};
use nix::errno::Errno;
use socket2::{Domain, Socket, Type};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddrV6};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tokio::sync::mpsc;

#[cfg(not(test))]
const CHANNEL_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(test)]
const CHANNEL_TIMEOUT: Duration = Duration::from_secs(1);
const RETRY_DURATION: Duration = Duration::from_millis(10);

mod driver;
use driver::Driver;

#[derive(Debug)]
pub struct UpstreamConfig {
    pub netid: u32,
    pub uid: u32,
}

#[cfg_attr(test, mockall::automock)]
pub trait CppCallbacks:
    'static + Send + Sync + std::panic::UnwindSafe + std::panic::RefUnwindSafe
{
    fn get_name_servers(&self, upstream: &UpstreamConfig) -> Vec<IpAddr>;
    fn get_dns_mark(&self, upstream: &UpstreamConfig) -> u32;
}

impl<T: CppCallbacks + ?Sized> CppCallbacks for Arc<T> {
    fn get_name_servers(&self, upstream: &UpstreamConfig) -> Vec<IpAddr> {
        (**self).get_name_servers(upstream)
    }
    fn get_dns_mark(&self, upstream: &UpstreamConfig) -> u32 {
        (**self).get_dns_mark(upstream)
    }
}

#[derive(Debug)]
pub enum Command {
    ConfigureForwarding {
        /// The ifindex of the downstream interface.
        ifindex: u32,
        /// The upstream netid.
        netid: u32,
        /// The uid on behalf to forward.
        uid: u32,
        /// Sender to block the calling/binder thread until the command has been processed.
        status_tx: std::sync::mpsc::SyncSender<Result<()>>,
    },
    StopForwarding {
        /// The ifindex of the downstream interface.
        ifindex: u32,
        /// Sender to block the calling/binder thread until the command has been processed.
        status_tx: std::sync::mpsc::SyncSender<Result<()>>,
    },
    #[cfg(any(test, feature = "ffi-test-only"))]
    /// Cause driver thread to panic (for testing).
    PanicForTest {
        /// Sender to block the calling thread until the command has been processed.
        status_tx: std::sync::mpsc::SyncSender<Result<()>>,
    },
    #[cfg(test)]
    /// Cause driver thread to block until unblocked (for testing).
    DeadlockForTest {
        /// Barrier signaled when the driver thread has entered the deadlocked state.
        entered_barrier: std::sync::Arc<std::sync::Barrier>,
        /// Receiver to unblock the deadlock when tests are done.
        unblock_rx: std::sync::mpsc::Receiver<()>,
        /// Sender to block the calling thread until the command has been processed.
        status_tx: std::sync::mpsc::SyncSender<Result<()>>,
    },
}

struct UnprivilegedPortHackGuard {
    file: File,
    original_content: Vec<u8>,
}

impl UnprivilegedPortHackGuard {
    /// Temporarily write to `ip_unprivileged_port_start` so that we can open port 53.
    ///
    /// NOTE: This is only safe to call once during boot when no user processes are running. It's
    /// also potentially called by test runners running as root.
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

fn make_sockets(port: u16) -> Result<(Socket, Socket)> {
    let addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);

    let make_socket = |ty: Type| -> Result<Socket> {
        let socket = Socket::new(Domain::IPV6, ty.nonblocking().cloexec(), None)?;
        socket.set_only_v6(false)?;
        socket.set_reuse_address(true)?;
        socket.bind(&addr.into())?;
        Ok(socket)
    };

    let udp_socket = make_socket(Type::DGRAM).context("creating UDP socket")?;
    attach_filter(&udp_socket, &UDP_BPF_DROP_FILTER)
        .context("attaching BPF drop filter to UDP socket")?;

    let tcp_socket = make_socket(Type::STREAM).context("creating TCP socket")?;

    Ok((udp_socket, tcp_socket))
}

#[derive(Debug)]
struct ServerRuntimeState {
    command_tx: mpsc::Sender<Command>,
    join_handle: thread::JoinHandle<()>,
}

pub trait JoinHandleExt {
    fn join_timeout(self, timeout: Duration) -> Result<()>;
}

impl<T> JoinHandleExt for thread::JoinHandle<T> {
    fn join_timeout(self, timeout: Duration) -> Result<()> {
        let start = std::time::Instant::now();
        while !self.is_finished() {
            if start.elapsed() >= timeout {
                anyhow::bail!("timed out waiting for thread to join");
            }
            thread::sleep(RETRY_DURATION);
        }
        let _ = self.join();
        Ok(())
    }
}

/// Manages the lifetime of and communication with the executor thread which owns `Driver`.
#[derive(Debug)]
pub struct ServerRuntime {
    state: Option<ServerRuntimeState>,
}

impl ServerRuntime {
    /// Creates a server running a current thread runtime.
    ///
    /// In normal Android operation, this is called once on boot in
    /// `IDnsResolverUnstable.initialize()`. During tests, it may be called by
    /// `IDnsResolverUnstable.enableProxy()`.
    pub fn new(cpp_callbacks: impl CppCallbacks, port: u16) -> Result<Self> {
        let (udp_socket, tcp_socket) = match make_sockets(port) {
            Ok(sockets) => sockets,
            Err(e) => {
                log::warn!(
                    "Failed to bind sockets without unprivileged port hack: {e}; retrying with hack"
                );
                let _guard = UnprivilegedPortHackGuard::open()
                    .context("writing to ip_unprivileged_port_start")?;
                make_sockets(port)?
            }
        };

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;

        let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<()>>(1);
        let (command_tx, command_rx) = mpsc::channel::<Command>(1);

        let join_handle =
            thread::Builder::new().name("dns_proxy".to_string()).spawn(move || {
                runtime.block_on(async move {
                    match Driver::new(command_rx, udp_socket, tcp_socket, cpp_callbacks) {
                        Ok(driver) => {
                            let _ = init_tx.send(Ok(()));
                            driver.drive().await;
                        }
                        Err(e) => {
                            let _ = init_tx.send(Err(e));
                        }
                    }
                });
            })?;
        let status = init_rx
            .recv_timeout(CHANNEL_TIMEOUT)
            .expect("timed out waiting for server thread initialization");
        if let Err(e) = status {
            join_handle.join_timeout(CHANNEL_TIMEOUT).unwrap();
            return Err(e).context("initializing server thread");
        }
        Ok(Self { state: Some(ServerRuntimeState { command_tx, join_handle }) })
    }

    #[cfg(any(test, feature = "ffi-test-only"))]
    /// Cause driver thread to panic (for testing).
    pub fn panic_for_test(&mut self) -> Result<()> {
        self.send_command(|status_tx| Command::PanicForTest { status_tx }).context("panic_for_test")
    }

    #[cfg(test)]
    /// Cause driver thread to block until unblocked (for testing).
    pub fn deadlock_for_test(
        &mut self,
        entered_barrier: std::sync::Arc<std::sync::Barrier>,
        unblock_rx: std::sync::mpsc::Receiver<()>,
    ) -> Result<()> {
        self.send_command(|status_tx| Command::DeadlockForTest {
            entered_barrier,
            unblock_rx,
            status_tx,
        })
        .context("deadlock_for_test")
    }

    pub fn configure_forwarding(&mut self, ifindex: u32, netid: u32, uid: u32) -> Result<()> {
        self.send_command(|status_tx| Command::ConfigureForwarding {
            ifindex,
            netid,
            uid,
            status_tx,
        })
        .context("configure_forwarding")
    }

    pub fn stop_forwarding(&mut self, ifindex: u32) -> Result<()> {
        self.send_command(|status_tx| Command::StopForwarding { ifindex, status_tx })
            .context("stop_forwarding")
    }

    fn send_command(
        &mut self,
        make_cmd: impl FnOnce(std::sync::mpsc::SyncSender<Result<()>>) -> Command,
    ) -> Result<()> {
        // expect instead of returning an error because state should only be None when dropping.
        let state = self.state.as_ref().expect("sent a command while server was dropped");
        let (status_tx, status_rx) = std::sync::mpsc::sync_channel(1);
        let cmd = make_cmd(status_tx);
        state.command_tx.try_send(cmd).expect("failed to send command to server thread");
        status_rx
            .recv_timeout(CHANNEL_TIMEOUT)
            .expect("failed to receive response from server thread")
    }
}

impl Drop for ServerRuntime {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            drop(state.command_tx);
            state.join_handle.join_timeout(CHANNEL_TIMEOUT).unwrap();
        }
    }
}

pub trait IntoErrorCode {
    fn into_error_code(self) -> i32;
}

impl<T> IntoErrorCode for Result<T> {
    fn into_error_code(self) -> i32 {
        match self {
            Ok(_) => 0,
            Err(err) => {
                for cause in err.chain() {
                    if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
                        if let Some(code) = io_err.raw_os_error() {
                            return -code;
                        }
                    }
                    if let Some(errno) = cause.downcast_ref::<Errno>() {
                        return -(*errno as i32);
                    }
                }
                -libc::ENOTRECOVERABLE
            }
        }
    }
}

/// A lazy wrapper around a `ServerRuntime`.
///
/// This interface implements the behavior specified in `IDnsResolverUnstable`. It is designed such
/// that C++ code can own a `Box` of this class (via `FfiServer` on Android) without worrying about
/// managing the lifetime of the server internals. Instead of allocating and deallocating a
/// `ServerRuntime` directly, clients of this class call `enable()` and `disable()` to start and
/// stop the server thread, bind the ports, etc. Most functions return C-compatible errno values.
#[derive(Debug)]
pub struct Server<C: CppCallbacks> {
    callbacks: Arc<C>,
    runtime: Option<ServerRuntime>,
    is_enabled: bool,
    port: u16,
}

impl<C: CppCallbacks> Server<C> {
    pub fn new(callbacks: C, port: u16) -> Self {
        Self { callbacks: Arc::new(callbacks), runtime: None, is_enabled: false, port }
    }

    pub fn enable(&mut self) -> i32 {
        self.is_enabled = true;
        let res = match &self.runtime {
            Some(_) => Ok(()),
            None => ServerRuntime::new(self.callbacks.clone(), self.port).map(|s| {
                self.runtime = Some(s);
            }),
        };
        if let Err(e) = &res {
            log::error!("Server::enable(): {e:#}");
        }
        res.into_error_code()
    }

    pub fn disable(&mut self) -> i32 {
        self.is_enabled = false;
        self.runtime = None;
        // TODO: change return type to void?
        0
    }

    pub fn is_enabled(&self) -> bool {
        self.is_enabled
    }

    #[cfg(any(test, feature = "ffi-test-only"))]
    pub fn panic_for_test(&mut self) -> i32 {
        self.with_runtime(|| "panic_for_test()", |runtime| runtime.panic_for_test())
    }

    pub fn configure_forwarding(&mut self, ifindex: u32, netid: u32, uid: u32) -> i32 {
        self.with_runtime(
            || format!("configure_forwarding(ifindex={ifindex}, netid={netid}, uid={uid})"),
            |runtime| runtime.configure_forwarding(ifindex, netid, uid),
        )
    }

    pub fn stop_forwarding(&mut self, ifindex: u32) -> i32 {
        self.with_runtime(
            || format!("stop_forwarding(ifindex={ifindex})"),
            |runtime| runtime.stop_forwarding(ifindex),
        )
    }

    fn with_runtime<Log, Display, Operation>(&mut self, fn_name: Log, f: Operation) -> i32
    where
        Log: FnOnce() -> Display,
        Display: std::fmt::Display,
        Operation: FnOnce(&mut ServerRuntime) -> Result<()>,
    {
        let res = match &mut self.runtime {
            Some(runtime) => f(runtime),
            None => Err(anyhow::Error::from(Errno::ENETDOWN)).context("Server not enabled"),
        };
        if let Err(e) = &res {
            let fn_name = fn_name();
            log::error!("Server::{fn_name}: {e:#}");
        }
        res.into_error_code()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // NOTE: This test would theoretically fail on a device which we have access to port 53 on.
    #[test]
    fn test_cannot_open_at_will() {
        let err = ServerRuntime::new(MockCppCallbacks::new(), 53).unwrap_err();
        let _ = err.downcast_ref::<std::io::Error>();
    }

    #[test]
    fn test_server_try_one_config() {
        let mut server = ServerRuntime::new(MockCppCallbacks::new(), 0).unwrap();

        server.configure_forwarding(1, 100, 1000).unwrap();
        server.stop_forwarding(1).unwrap();
    }

    #[test]
    fn test_server_try_two_configs() {
        let mut server = ServerRuntime::new(MockCppCallbacks::new(), 0).unwrap();

        server.configure_forwarding(1, 100, 1000).unwrap();
        server.configure_forwarding(2, 100, 1000).unwrap();

        server.stop_forwarding(2).unwrap();
        server.stop_forwarding(1).unwrap();
    }

    #[test]
    fn test_server_try_removing_bad_ifindex() {
        let mut server = ServerRuntime::new(MockCppCallbacks::new(), 0).unwrap();

        server.configure_forwarding(1, 100, 1000).unwrap();

        // Removing a bad ifindex doesn't crash or return an error.
        server.stop_forwarding(2).unwrap();
    }

    #[test]
    fn test_server_enable_disable() {
        let mut server = Server::new(MockCppCallbacks::new(), 0);
        assert!(!server.is_enabled());

        // First enable/disable cycle
        server.enable();
        assert!(server.is_enabled());

        assert_eq!(server.configure_forwarding(1, 100, 1000), 0);
        assert_eq!(server.stop_forwarding(1), 0);

        server.disable();
        assert!(!server.is_enabled());

        // Second enable/disable cycle (verifies callbacks can be re-enabled via internal Arc)
        server.enable();
        assert!(server.is_enabled());
        server.disable();
        assert!(!server.is_enabled());
    }

    #[test]
    fn test_into_error_code() {
        let ok_res: Result<()> = Ok(());
        assert_eq!(ok_res.into_error_code(), 0);

        let io_err_res: Result<()> =
            Err(anyhow::anyhow!(std::io::Error::from_raw_os_error(libc::EACCES)))
                .context("context wrapper");
        assert_eq!(io_err_res.into_error_code(), -libc::EACCES);

        let nix_err_res: Result<()> =
            Err(anyhow::anyhow!(nix::errno::Errno::EPERM)).context("context wrapper");
        assert_eq!(nix_err_res.into_error_code(), -1);

        let generic_err_res: Result<()> = Err(anyhow::anyhow!("generic failure"));
        assert_eq!(generic_err_res.into_error_code(), -libc::ENOTRECOVERABLE);
    }

    // Android enforces that panics abort the process rather than unwind the stack, but `cargo test`
    // enforces the opposite. The following unit tests are sufficient for testing that we correctly
    // panic when detecting a deadlock, but they cannot enforce that the process aborts in the way
    // they would running in production on Android. DnsProxyTest in dns_proxy_unit_test.cpp is
    // responsible for testing thread panic behavior.

    #[test]
    #[cfg(not(target_os = "android"))]
    #[should_panic(expected = "timed out waiting for thread to join")]
    fn test_server_deadlock_drop() {
        let (_unblock_tx, unblock_rx) = std::sync::mpsc::sync_channel(0);
        let mut server = ServerRuntime::new(MockCppCallbacks::new(), 0).unwrap();
        let entered_barrier = std::sync::Arc::new(std::sync::Barrier::new(1));
        // Catch the initial panic from deadlock_for_test() (which panics on command timeout) so
        // that execution can reach drop(server), verifying that dropping a deadlocked runtime
        // times out waiting to join the driver thread and panics.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = server.deadlock_for_test(entered_barrier, unblock_rx);
        }));
        drop(server);
    }

    #[test]
    #[should_panic(expected = "failed to receive response from server thread")]
    fn test_server_deadlock() {
        let mut server = ServerRuntime::new(MockCppCallbacks::new(), 0).unwrap();
        let (_unblock_tx, unblock_rx) = std::sync::mpsc::sync_channel(0);
        let entered_barrier = std::sync::Arc::new(std::sync::Barrier::new(1));
        let _ = server.deadlock_for_test(entered_barrier, unblock_rx);
    }
}

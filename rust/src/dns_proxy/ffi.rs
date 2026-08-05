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

//! DNS Proxy C FFI.

use crate::dns_proxy::server::{NetworkContext, Server, UpstreamConfig};
use cxx::UniquePtr;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

#[cxx::bridge(namespace = "android::net::dns_proxy_ffi")]
#[allow(clippy::needless_maybe_sized)]
mod cpp2rust {
    unsafe extern "C++" {
        include!("rust/src/dns_proxy/net_context_client.h");

        type GetDnsMarkCallback;
        type GetNameServersCallback;

        /// Gets the DNS mark given the net_id of the DNS and uid of the requesting app.
        fn get_dns_mark(callback: &GetDnsMarkCallback, net_id: u32, uid: u32) -> u32;

        /// Gets the nameservers given the net_id of the DNS.
        ///
        /// Returns the vector of IP address literals (e.g.: {"8.8.8.8"})
        /// return value wrapped in UniquePtr since rust cannot obtain a C++ vector by value.
        fn get_name_servers(
            callback: &GetNameServersCallback,
            net_id: u32,
        ) -> UniquePtr<CxxVector<CxxString>>;
    }
    extern "Rust" {
        type OpaqueServer;

        fn ffi_proxy_server_new(
            get_dns_mark_cb: UniquePtr<GetDnsMarkCallback>,
            get_name_servers_cb: UniquePtr<GetNameServersCallback>,
        ) -> Box<OpaqueServer>;

        fn enable(self: &mut OpaqueServer) -> i32;
        fn disable(self: &mut OpaqueServer) -> i32;
        fn is_enabled(self: &OpaqueServer) -> bool;
        fn configure_forwarding(self: &OpaqueServer, ifindex: u32, netid: u32, uid: u32) -> i32;
        fn stop_forwarding(self: &OpaqueServer, ifindex: u32) -> i32;
    }
}

// Safety: The C++ code which constructs the callback must guarantee that it can be moved across
// threads: no usage of thread-local resources.
unsafe impl Send for cpp2rust::GetDnsMarkCallback {}
// Safety: The C++ code which constructs the callback must guarantee that it can be called across
// threads: no usage of thread-local resources.
unsafe impl Sync for cpp2rust::GetDnsMarkCallback {}
// Safety: The C++ code which constructs the callback must guarantee that it can be moved across
// threads: no usage of thread-local resources.
unsafe impl Send for cpp2rust::GetNameServersCallback {}
// Safety: The C++ code which constructs the callback must guarantee that it can be called across
// threads: no usage of thread-local resources.
unsafe impl Sync for cpp2rust::GetNameServersCallback {}

struct ResolverCallbacks {
    get_dns_mark_cb: UniquePtr<cpp2rust::GetDnsMarkCallback>,
    get_name_servers_cb: UniquePtr<cpp2rust::GetNameServersCallback>,
}

impl ResolverCallbacks {
    fn new(
        get_dns_mark_cb: UniquePtr<cpp2rust::GetDnsMarkCallback>,
        get_name_servers_cb: UniquePtr<cpp2rust::GetNameServersCallback>,
    ) -> Self {
        assert!(get_dns_mark_cb.as_ref().is_some(), "GetDnsMarkCallback is null");
        assert!(get_name_servers_cb.as_ref().is_some(), "GetNameServersCallback is null");
        Self { get_dns_mark_cb, get_name_servers_cb }
    }
}

impl NetworkContext for ResolverCallbacks {
    fn get_dns_mark(&self, upstream: &UpstreamConfig) -> u32 {
        let cb = self.get_dns_mark_cb.as_ref().unwrap();
        cpp2rust::get_dns_mark(cb, upstream.netid, upstream.uid)
    }

    fn get_name_servers(&self, upstream: &UpstreamConfig) -> Vec<IpAddr> {
        let cb = self.get_name_servers_cb.as_ref().unwrap();
        // Parse the resulting vector<string> and skip invalid IP address entries.
        // TODO: the result should always be valid; consider panicking if parsing fails.
        cpp2rust::get_name_servers(cb, upstream.netid)
            .into_iter()
            .filter_map(|ns| {
                // If invalid string -> skip
                ns.to_str()
                    .ok()
                    // Elif invalid IpAddr -> skip
                    .and_then(|s| s.parse::<IpAddr>().ok())
            })
            .collect()
    }
}

impl NetworkContext for Arc<ResolverCallbacks> {
    fn get_dns_mark(&self, upstream: &UpstreamConfig) -> u32 {
        self.as_ref().get_dns_mark(upstream)
    }

    fn get_name_servers(&self, upstream: &UpstreamConfig) -> Vec<IpAddr> {
        self.as_ref().get_name_servers(upstream)
    }
}

pub trait IntoErrorCode {
    fn into_error_code(self) -> i32;
}

impl<T> IntoErrorCode for anyhow::Result<T> {
    fn into_error_code(self) -> i32 {
        match self {
            Ok(_) => 0,
            Err(_) => -121, // EREMOTEIO
        }
    }
}

#[derive(Default)]
struct ServerState {
    server: Option<Server>,
    is_enabled: bool,
}

struct OpaqueServer {
    callbacks: Arc<ResolverCallbacks>,
    state: Mutex<ServerState>,
}

fn ffi_proxy_server_new(
    get_dns_mark_cb: UniquePtr<cpp2rust::GetDnsMarkCallback>,
    get_name_servers_cb: UniquePtr<cpp2rust::GetNameServersCallback>,
) -> Box<OpaqueServer> {
    let callbacks = Arc::new(ResolverCallbacks::new(get_dns_mark_cb, get_name_servers_cb));
    Box::new(OpaqueServer { callbacks, state: Mutex::new(ServerState::default()) })
}

impl OpaqueServer {
    fn enable(&mut self) -> i32 {
        let mut state = self.state.lock().unwrap();
        state.is_enabled = true;
        let res: anyhow::Result<()> = if state.server.is_none() {
            match Server::open(self.callbacks.clone()) {
                Ok(server) => {
                    state.server = Some(server);
                    Ok(())
                }
                Err(e) => Err(e),
            }
        } else {
            Ok(())
        };
        if let Err(e) = &res {
            log::error!("ffi_enable(): {e}");
        }
        res.into_error_code()
    }

    fn disable(&mut self) -> i32 {
        let mut state = self.state.lock().unwrap();
        state.is_enabled = false;
        if let Some(server) = state.server.take() {
            server.stop();
        }
        0
    }

    fn is_enabled(&self) -> bool {
        self.state.lock().unwrap().is_enabled
    }

    fn configure_forwarding(&self, ifindex: u32, netid: u32, uid: u32) -> i32 {
        let state = self.state.lock().unwrap();
        let res = match state.server.as_ref() {
            Some(server) => server.configure_dns_forwarding(ifindex, netid, uid),
            None => Err(anyhow::anyhow!("server not bound")),
        };
        if let Err(e) = &res {
            log::error!(
                "ffi_configure_forwarding(ifindex={ifindex}, netid={netid}, uid={uid}): {e}"
            );
        }
        res.into_error_code()
    }

    fn stop_forwarding(&self, ifindex: u32) -> i32 {
        let state = self.state.lock().unwrap();
        let res = match state.server.as_ref() {
            Some(server) => server.stop_forwarding(ifindex),
            None => Err(anyhow::anyhow!("server not bound")),
        };
        if let Err(e) = &res {
            log::error!("ffi_stop_forwarding(ifindex={ifindex}): {e}");
        }
        res.into_error_code()
    }
}

impl Drop for OpaqueServer {
    fn drop(&mut self) {
        self.disable();
    }
}

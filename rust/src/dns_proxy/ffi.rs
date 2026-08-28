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

use crate::dns_proxy::server::{CppCallbacks, Server, UpstreamConfig};
use cxx::UniquePtr;
use std::net::IpAddr;
use std::sync::Mutex;

#[cxx::bridge(namespace = "android::net::dns_proxy_ffi")]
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
        type FfiServer;

        fn ffi_proxy_server_new(
            get_dns_mark_cb: UniquePtr<GetDnsMarkCallback>,
            get_name_servers_cb: UniquePtr<GetNameServersCallback>,
            port: u16,
        ) -> Box<FfiServer>;

        fn enable(self: &FfiServer) -> i32;
        fn disable(self: &FfiServer) -> i32;
        fn is_enabled(self: &FfiServer) -> bool;
        fn configure_forwarding(self: &FfiServer, ifindex: u32, netid: u32, uid: u32) -> i32;
        fn stop_forwarding(self: &FfiServer, ifindex: u32) -> i32;
        #[cfg(feature = "ffi-test-only")]
        fn panic_for_test(self: &FfiServer) -> i32;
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

struct FfiCppCallbacks {
    get_dns_mark_cb: UniquePtr<cpp2rust::GetDnsMarkCallback>,
    get_name_servers_cb: UniquePtr<cpp2rust::GetNameServersCallback>,
}

impl FfiCppCallbacks {
    fn new(
        get_dns_mark_cb: UniquePtr<cpp2rust::GetDnsMarkCallback>,
        get_name_servers_cb: UniquePtr<cpp2rust::GetNameServersCallback>,
    ) -> Self {
        assert!(get_dns_mark_cb.as_ref().is_some(), "GetDnsMarkCallback is null");
        assert!(get_name_servers_cb.as_ref().is_some(), "GetNameServersCallback is null");
        Self { get_dns_mark_cb, get_name_servers_cb }
    }
}

impl CppCallbacks for FfiCppCallbacks {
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

/// A concrete instance of `Server` specific to Android's DnsResolver.
///
/// Because we expect methods to be called over a binder thread pool, we have to ensure that access
/// to this struct is thread-safe, so we wrap access to `Server` in a `Mutex`.
struct FfiServer {
    server: Mutex<Server<FfiCppCallbacks>>,
}

fn ffi_proxy_server_new(
    get_dns_mark_cb: UniquePtr<cpp2rust::GetDnsMarkCallback>,
    get_name_servers_cb: UniquePtr<cpp2rust::GetNameServersCallback>,
    port: u16,
) -> Box<FfiServer> {
    let callbacks = FfiCppCallbacks::new(get_dns_mark_cb, get_name_servers_cb);
    Box::new(FfiServer { server: Mutex::new(Server::new(callbacks, port)) })
}

impl FfiServer {
    fn enable(&self) -> i32 {
        self.server.lock().unwrap().enable()
    }

    fn disable(&self) -> i32 {
        self.server.lock().unwrap().disable()
    }

    fn is_enabled(&self) -> bool {
        self.server.lock().unwrap().is_enabled()
    }

    fn configure_forwarding(&self, ifindex: u32, netid: u32, uid: u32) -> i32 {
        self.server.lock().unwrap().configure_forwarding(ifindex, netid, uid)
    }

    fn stop_forwarding(&self, ifindex: u32) -> i32 {
        self.server.lock().unwrap().stop_forwarding(ifindex)
    }

    #[cfg(feature = "ffi-test-only")]
    fn panic_for_test(&self) -> i32 {
        self.server.lock().unwrap().panic_for_test()
    }
}

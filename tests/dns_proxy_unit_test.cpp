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

#include "DnsProxy.h"

#include <gtest/gtest.h>

namespace android::net::dns_proxy_ffi {

TEST(DnsProxyTest, BasicLifecycle) {
    DnsProxy proxy(0);
    EXPECT_FALSE(proxy.isProxyEnabled());
    EXPECT_EQ(proxy.enable(), 0);
    EXPECT_TRUE(proxy.isProxyEnabled());
    EXPECT_EQ(proxy.disable(), 0);
    EXPECT_FALSE(proxy.isProxyEnabled());
}

TEST(DnsProxyTest, PanicAbortsProcess) {
    // In Rust, panic can be configured to either unwind the stack (like a C++ exception) or abort
    // the process instantly. This is a compile-time option which is enforced by the Android build
    // system. This test exists to explicitly guarantee that panics in the server thread will bring
    // down the entire process.
    ASSERT_DEATH(
            {
                DnsProxy proxy(0);
                ASSERT_EQ(proxy.enable(), 0);
                proxy.panicForTest();
            },
            "thread 'dns_proxy'.*explicit test panic in driver thread");
}

}  // namespace android::net::dns_proxy_ffi

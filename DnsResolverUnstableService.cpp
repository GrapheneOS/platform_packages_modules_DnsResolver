/**
 * Copyright (c) 2026, The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#define LOG_TAG "resolv"

#include "DnsResolverUnstableService.h"

#include <android/binder_process.h>
#include <private/android_filesystem_config.h>

#include "DnsResolver.h"
#include "binder_util.h"

namespace android {
namespace net {

using aidl::android::net::resolv::unstable::DnsForwardingParamsParcel;

namespace {

#define ENFORCE_SYSTEM()                                             \
    do {                                                             \
        if (AIBinder_getCallingUid() == AID_SYSTEM) break;           \
        return ::ndk::ScopedAStatus::fromExceptionCode(EX_SECURITY); \
    } while (0)

}  // namespace

::ndk::ScopedAStatus DnsResolverUnstableService::isAlive(bool* alive) {
    *alive = true;
    return ::ndk::ScopedAStatus::ok();
}

::ndk::ScopedAStatus DnsResolverUnstableService::setDnsForwarding(
        int32_t downstreamIfIndex,
        const std::optional<DnsForwardingParamsParcel>& forwardingParams) {
    ENFORCE_SYSTEM();

    int res;
    if (forwardingParams.has_value()) {
        const auto& params = forwardingParams.value();
        res = gDnsResolv->resolverCtrl.configureDnsForwarding(downstreamIfIndex, params.netId,
                                                              params.uid);
    } else {
        res = gDnsResolv->resolverCtrl.stopDnsForwarding(downstreamIfIndex);
    }

    return statusFromErrcode(res);
}

}  // namespace net
}  // namespace android

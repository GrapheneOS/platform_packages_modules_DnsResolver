#pragma once

#include <aidl/android/net/resolv/unstable/BnDnsResolverUnstable.h>

namespace android {
namespace net {

class DnsResolverUnstableService
    : public aidl::android::net::resolv::unstable::BnDnsResolverUnstable {
  public:
    ::ndk::ScopedAStatus isAlive(bool* alive) override;

    ::ndk::ScopedAStatus setDnsForwarding(
            int32_t downstreamIfIndex,
            const std::optional<aidl::android::net::resolv::unstable::DnsForwardingParamsParcel>&
                    forwardingParams) override;
    ::ndk::ScopedAStatus forceBindProxy() override;
    ::ndk::ScopedAStatus forceUnbindProxy() override;
    ::ndk::ScopedAStatus canBindProxy(bool* _aidl_return) override;

    static DnsResolverUnstableService& getInstance();
};

}  // namespace net
}  // namespace android

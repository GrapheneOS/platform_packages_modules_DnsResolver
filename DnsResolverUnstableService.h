#pragma once

#include <aidl/android/net/resolv/unstable/BnDnsResolverUnstable.h>
#include <aidl/android/net/resolv/unstable/IDnsResolverUnstableCallback.h>
#include <memory>
#include <mutex>

namespace android {
namespace net {

class DnsResolverUnstableService
    : public aidl::android::net::resolv::unstable::BnDnsResolverUnstable {
  public:
    ::ndk::ScopedAStatus isAlive(bool* alive) override;

    ::ndk::ScopedAStatus setDnsResolverUnstableCallback(
            const std::shared_ptr<
                    aidl::android::net::resolv::unstable::IDnsResolverUnstableCallback>& callback)
            override;

    ::ndk::ScopedAStatus setDnsForwarding(
            int32_t downstreamIfIndex,
            const std::optional<aidl::android::net::resolv::unstable::DnsForwardingParamsParcel>&
                    forwardingParams) override;
    ::ndk::ScopedAStatus forceBindProxy() override;
    ::ndk::ScopedAStatus forceUnbindProxy() override;
    ::ndk::ScopedAStatus canBindProxy(bool* _aidl_return) override;

    static DnsResolverUnstableService& getInstance();

    std::shared_ptr<aidl::android::net::resolv::unstable::IDnsResolverUnstableCallback>
    getCallback();

  private:
    std::mutex mCallbackMutex;
    std::shared_ptr<aidl::android::net::resolv::unstable::IDnsResolverUnstableCallback> mCallback;
};

}  // namespace net
}  // namespace android

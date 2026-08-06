#pragma once

#include <aidl/android/net/resolv/unstable/BnDnsResolverUnstable.h>
#include <aidl/android/net/resolv/unstable/IDnsResolverUnstableCallback.h>
#include <aidl/android/net/resolv/unstable/QueryParamsParcel.h>
#include <aidl/android/net/resolv/unstable/ResolverParamsParcel.h>
#include <memory>
#include <mutex>

#include <android-base/thread_annotations.h>

namespace android {
namespace net {

class DnsResolverUnstableService
    : public aidl::android::net::resolv::unstable::BnDnsResolverUnstable {
  public:
    ::ndk::ScopedAStatus isAlive(bool* alive) override;

    ::ndk::ScopedAStatus initialize(
            const std::shared_ptr<
                    aidl::android::net::resolv::unstable::IDnsResolverUnstableCallback>& callback,
            const std::string& dohLibName, bool useNewDnsProxy) override;

    ::ndk::ScopedAStatus setDnsForwarding(
            int32_t downstreamIfIndex,
            const std::optional<aidl::android::net::resolv::unstable::DnsForwardingParamsParcel>&
                    forwardingParams) override;
    ::ndk::ScopedAStatus enableProxyForTest() override;
    ::ndk::ScopedAStatus disableProxyForTest() override;
    ::ndk::ScopedAStatus isProxyEnabled(bool* _aidl_return) override;
    ::ndk::ScopedAStatus setQueryParamsListForNetwork(
            int32_t netId,
            const ::aidl::android::net::resolv::unstable::ResolverParamsParcel& resolverParams,
            const std::vector<::aidl::android::net::resolv::unstable::QueryParamsParcel>&
                    queryParamsList) override;
    ::ndk::ScopedAStatus setQueryParamsAssignmentsForNetwork(
            int32_t netId,
            const std::vector<aidl::android::net::resolv::unstable::QueryParamsAssignmentParcel>&
                    assignments) override;

    bool isInitialized() const;
    void initializeForTest();
    std::shared_ptr<aidl::android::net::resolv::unstable::IDnsResolverUnstableCallback>
    getCallback();

  private:
    mutable std::mutex mInitializeMutex;
    std::shared_ptr<aidl::android::net::resolv::unstable::IDnsResolverUnstableCallback> mCallback
            GUARDED_BY(mInitializeMutex);
    bool mInitialized GUARDED_BY(mInitializeMutex) = false;
};

}  // namespace net
}  // namespace android

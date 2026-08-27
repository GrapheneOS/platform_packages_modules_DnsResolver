/*
 * Copyright (C) 2020 The Android Open Source Project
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

#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <netdutils/NetNativeTestBase.h>
#include <resolv_stats_test_utils.h>
#include <sys/system_properties.h>
#include "tests/resolv_test_callbacks.h"

#include "PrivateDnsConfiguration.h"
#include "resolv_cache.h"
#include "tests/dns_responder/dns_responder.h"
#include "tests/dns_responder/dns_tls_frontend.h"
#include "tests/resolv_test_utils.h"

namespace android::net {

using namespace std::chrono_literals;

class PrivateDnsConfigurationTest : public NetNativeTestBase,
                                    public testing::WithParamInterface<bool> {
  public:
    using ServerIdentity = PrivateDnsConfiguration::ServerIdentity;
    using ConfigPriority = aidl::android::net::resolv::unstable::ConfigPriority;
    using QueryParamsAssignmentParcel =
            aidl::android::net::resolv::unstable::QueryParamsAssignmentParcel;

    class WrappedPrivateDnsConfiguration : public PrivateDnsConfiguration {
      public:
        int set(int32_t netId, uint32_t mark, const std::vector<std::string>& unencryptedServers,
                const std::vector<std::string>& encryptedServers) {
            // TODO(b/240259333): Add test coverage for dohParamsParcel.
            return PrivateDnsConfiguration::set(netId, mark, unencryptedServers, encryptedServers,
                                                {} /* name */, {} /* caCert */,
                                                std::nullopt /* dohParamsParcel */);
        }
    };

    static void SetUpTestSuite() {
        // Set log levels to DEBUG to get more log outputs.
        setLogLevelsToDebug();
    }

    void SetUp() {
        // Call this method for every test case since some tests cases may stop servers and fail
        // without restarting them.
        startServersIfNotRunning();

        // Increment the netId to avoid conflict with previous tests.
        mNetId++;

        // Expect any validation state updates on netIds other than the current one.
        // This is because the same mPdc static instance is used for every test, if validation was
        // still running when the previous test finished, its result may be reported in the next
        // test observer when setObserver is called. Therefore, adding this expectation to prevent
        /// the next test from being interrupted by these unexpected calls.
        // Note that this expectation needs to be set up before calling `mPdc.setObserver()`, as
        // unexpected calls from previous tests can occur at any time.
        EXPECT_CALL(mObserver, onValidationStateUpdate(testing::_, testing::_, testing::Ne(mNetId)))
                .Times(testing::AnyNumber());

        resetDnsResolverCallbacks();
        loadDohLib(GetParam() ? "libresolvrs_doh_ffi_q24_for_resolv_unit_test.so"
                              : "libresolvrs_doh_ffi_for_resolv_unit_test.so");
        doh_init_logger(DOH_LOG_LEVEL_DEBUG);
        mPdc.setObserver(&mObserver);
        mPdc.initDoh();
        mPdc.mBackoffBuilder.withInitialRetransmissionTime(std::chrono::seconds(1))
                .withMaximumRetransmissionTime(std::chrono::seconds(1));

        // The default and sole action when the observer is notified of onValidationStateUpdate.
        // Don't override the action. In other words, don't use WillOnce() or WillRepeatedly()
        // when mObserver.onValidationStateUpdate is expected to be called, like:
        //
        //   EXPECT_CALL(mObserver, onValidationStateUpdate).WillOnce(Return());
        //
        // This is to ensure that tests can monitor how many validation threads are running. Tests
        // must wait until every validation thread finishes.
        ON_CALL(mObserver, onValidationStateUpdate)
                .WillByDefault(
                        [&](const std::string& server, Validation validation, uint32_t netId) {
                            // Do not update the state of mObserver if it is not for the current
                            // netId. This case may happen when the validation is still running from
                            // previous tests while the current test is running.
                            if (netId != mNetId) {
                                LOG(WARNING) << "NetId mismatch: " << netId << " != " << mNetId;
                                return;
                            }

                            std::lock_guard guard(mObserver.lock);
                            if (validation == Validation::in_process) {
                                auto it = mObserver.serverStateMap.find(server);
                                if (it == mObserver.serverStateMap.end() ||
                                    it->second != Validation::in_process) {
                                    // Increment runningThreads only when receive the first
                                    // in_process notification. The rest of the continuous
                                    // in_process notifications are due to probe retry which runs on
                                    // the same thread.
                                    // TODO: consider adding onValidationThreadStart() and
                                    // onValidationThreadEnd() callbacks.
                                    mObserver.runningThreads++;
                                }
                            } else if (validation == Validation::success ||
                                       validation == Validation::fail) {
                                mObserver.runningThreads--;
                            }
                            mObserver.serverStateMap[server] = validation;
                        });

        // Create a NetConfig for stats.
        EXPECT_EQ(0, resolv_create_cache_for_net(mNetId));
    }

    void TearDown() {
        // Reset the state for the next test.
        resetDnsResolverCallbacks();
        resolv_delete_cache_for_net(mNetId);
        mPdc.set(mNetId, kMark, {}, {});
        mPdc.setObserver(nullptr);
    }

    static void TearDownTestSuite() {
        // Reset the log levels to the original values.
        resetLogLevels();
    }

  protected:
    class MockObserver : public PrivateDnsValidationObserver {
      public:
        MOCK_METHOD(void, onValidationStateUpdate,
                    (const std::string& serverIp, Validation validation, uint32_t netId),
                    (override));

        std::map<std::string, Validation> getServerStateMap() const {
            std::lock_guard guard(lock);
            return serverStateMap;
        }

        void removeFromServerStateMap(const std::string& server) {
            std::lock_guard guard(lock);
            if (const auto it = serverStateMap.find(server); it != serverStateMap.end())
                serverStateMap.erase(it);
        }

        // The current number of validation threads running.
        std::atomic<int> runningThreads = 0;

        mutable std::mutex lock;
        std::map<std::string, Validation> serverStateMap GUARDED_BY(lock);
    };

    void expectPrivateDnsStatus(PrivateDnsMode mode) {
        // Use PollForCondition because mObserver is notified asynchronously.
        EXPECT_TRUE(PollForCondition([&]() { return checkPrivateDnsStatus(mode); }));
    }

    bool checkPrivateDnsStatus(PrivateDnsMode mode) {
        const PrivateDnsStatus status = mPdc.getStatus(mNetId, kLegacyConfigId);
        if (status.mode != mode) return false;

        std::map<std::string, Validation> serverStateMap;
        for (const auto& [server, validation] : status.dotServersMap) {
            serverStateMap[ToString(&server.ss)] = validation;
        }
        return (serverStateMap == mObserver.getServerStateMap());
    }

    bool hasPrivateDnsServer(const ServerIdentity& identity, unsigned netId,
                             unsigned configId = kLegacyConfigId) {
        return mPdc.getDotServer(identity, netId, configId).ok();
    }

    std::vector<aidl::android::net::resolv::unstable::QueryParamsAssignmentParcel>
    getQueryParamsAssignments(unsigned netId) {
        std::lock_guard guard(mPdc.mPrivateDnsLock);
        if (const auto it = mPdc.mQueryParamsAssignments.find(netId);
            it != mPdc.mQueryParamsAssignments.end()) {
            return it->second;
        }
        return {};
    }

    static void setLogLevelsToDebug() {
        __system_property_get(kResolvTag, logLevelResolv);
        __system_property_get(kDnsResponderTag, logLevelDnsResponder);
        __system_property_get(kDnsTlsFrontendTag, logLevelDnsTlsFrontend);

        __system_property_set(kResolvTag, kLogLevelDebug);
        __system_property_set(kDnsResponderTag, kLogLevelDebug);
        __system_property_set(kDnsTlsFrontendTag, kLogLevelDebug);
    }

    static void resetLogLevels() {
        __system_property_set(kResolvTag, logLevelResolv);
        __system_property_set(kDnsResponderTag, logLevelDnsResponder);
        __system_property_set(kDnsTlsFrontendTag, logLevelDnsTlsFrontend);
    }

    static void startServersIfNotRunning() {
        if (!tls1.running()) {
            ASSERT_TRUE(tls1.startServer());
        }
        if (!tls2.running()) {
            ASSERT_TRUE(tls2.startServer());
        }
        if (!backend.running()) {
            ASSERT_TRUE(backend.startServer());
        }
        if (!backend1ForUdpProbe.running()) {
            ASSERT_TRUE(backend1ForUdpProbe.startServer());
        }
        if (!backend2ForUdpProbe.running()) {
            ASSERT_TRUE(backend2ForUdpProbe.startServer());
        }
    }

    static constexpr uint32_t kMark = 30;
    static constexpr char kBackend[] = "127.0.2.1";
    static constexpr char kServer1[] = "127.0.2.2";
    static constexpr char kServer2[] = "127.0.2.3";

    static constexpr char kResolvTag[] = "log.tag.resolv";
    static constexpr char kDnsResponderTag[] = "log.tag.dnsResponder";
    static constexpr char kDnsTlsFrontendTag[] = "log.tag.dnsTlsFrontend";
    static constexpr char kLogLevelDebug[] = "DEBUG";

    MockObserver mObserver;
    inline static WrappedPrivateDnsConfiguration mPdc;
    inline static uint32_t mNetId = 0;

    // TODO: Because incorrect CAs result in validation failed in strict mode, have
    // PrivateDnsConfiguration run mocked code rather than DnsTlsTransport::validate().
    inline static test::DnsTlsFrontend tls1{kServer1, "853", kBackend, "53"};
    inline static test::DnsTlsFrontend tls2{kServer2, "853", kBackend, "53"};
    inline static test::DNSResponder backend{kBackend, "53"};
    inline static test::DNSResponder backend1ForUdpProbe{kServer1, "53"};
    inline static test::DNSResponder backend2ForUdpProbe{kServer2, "53"};

    inline static char logLevelResolv[10];
    inline static char logLevelDnsResponder[10];
    inline static char logLevelDnsTlsFrontend[10];
};

INSTANTIATE_TEST_SUITE_P(PrivateDnsConfigurationTest, PrivateDnsConfigurationTest, testing::Bool(),
                         [](const testing::TestParamInfo<bool>& info) {
                             return info.param ? "Quiche_0_24" : "Quiche_0_17";
                         });

TEST_P(PrivateDnsConfigurationTest, ValidationSuccess) {
    testing::InSequence seq;
    EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::in_process, mNetId));
    EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::success, mNetId));

    EXPECT_EQ(mPdc.set(mNetId, kMark, {}, {kServer1}), 0);
    expectPrivateDnsStatus(PrivateDnsMode::OPPORTUNISTIC);

    ASSERT_TRUE(PollForCondition([&]() { return mObserver.runningThreads == 0; }));
}

TEST_P(PrivateDnsConfigurationTest, ValidationFail_Opportunistic) {
    ASSERT_TRUE(backend.stopServer());

    testing::InSequence seq;
    EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::in_process, mNetId));
    EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::fail, mNetId));

    EXPECT_EQ(mPdc.set(mNetId, kMark, {}, {kServer1}), 0);
    expectPrivateDnsStatus(PrivateDnsMode::OPPORTUNISTIC);

    // Strictly wait for all of the validation finish; otherwise, the test can crash somehow.
    ASSERT_TRUE(PollForCondition([&]() { return mObserver.runningThreads == 0; }));
    ASSERT_TRUE(backend.startServer());
}

TEST_P(PrivateDnsConfigurationTest, Revalidation_Opportunistic) {
    const DnsTlsServer server(netdutils::IPSockAddr::toIPSockAddr(kServer1, 853));

    // Step 1: Set up and wait for validation complete.
    testing::InSequence seq;
    EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::in_process, mNetId));
    EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::success, mNetId));

    EXPECT_EQ(mPdc.set(mNetId, kMark, {}, {kServer1}), 0);
    expectPrivateDnsStatus(PrivateDnsMode::OPPORTUNISTIC);

    ASSERT_TRUE(PollForCondition([&]() { return mObserver.runningThreads == 0; }));

    // Step 2: Simulate the DNS is temporarily broken, and then request a validation.
    // Expect the validation to run as follows:
    //   1. DnsResolver notifies of Validation::in_process when the validation is about to run.
    //   2. The first probing fails. DnsResolver notifies of Validation::in_process.
    //   3. One second later, the second probing begins and succeeds. DnsResolver notifies of
    //      Validation::success.
    EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::in_process, mNetId))
            .Times(2);
    EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::success, mNetId));

    std::thread t([] {
        std::this_thread::sleep_for(1000ms);
        backend.startServer();
    });
    backend.stopServer();
    EXPECT_TRUE(
            mPdc.requestDotValidation(mNetId, kLegacyConfigId, ServerIdentity(server), kMark).ok());

    t.join();
    expectPrivateDnsStatus(PrivateDnsMode::OPPORTUNISTIC);
    ASSERT_TRUE(PollForCondition([&]() { return mObserver.runningThreads == 0; }, 5000ms));
}

TEST_P(PrivateDnsConfigurationTest, ValidationBlock) {
    backend.setDeferredResp(true);

    // onValidationStateUpdate() is called in sequence.
    {
        testing::InSequence seq;
        EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::in_process, mNetId));
        EXPECT_EQ(mPdc.set(mNetId, kMark, {}, {kServer1}), 0);
        ASSERT_TRUE(PollForCondition([&]() { return mObserver.runningThreads == 1; }));
        expectPrivateDnsStatus(PrivateDnsMode::OPPORTUNISTIC);

        EXPECT_CALL(mObserver, onValidationStateUpdate(kServer2, Validation::in_process, mNetId));
        EXPECT_EQ(mPdc.set(mNetId, kMark, {}, {kServer2}), 0);
        ASSERT_TRUE(PollForCondition([&]() { return mObserver.runningThreads == 2; }));
        mObserver.removeFromServerStateMap(kServer1);
        expectPrivateDnsStatus(PrivateDnsMode::OPPORTUNISTIC);

        // No duplicate validation as long as not in OFF mode; otherwise, an unexpected
        // onValidationStateUpdate() will be caught.
        EXPECT_EQ(mPdc.set(mNetId, kMark, {}, {kServer1}), 0);
        EXPECT_EQ(mPdc.set(mNetId, kMark, {}, {kServer1, kServer2}), 0);
        EXPECT_EQ(mPdc.set(mNetId, kMark, {}, {kServer2}), 0);
        expectPrivateDnsStatus(PrivateDnsMode::OPPORTUNISTIC);

        // The status keeps unchanged if pass invalid arguments.
        EXPECT_EQ(mPdc.set(mNetId, kMark, {}, {"invalid_addr"}), -EINVAL);
        expectPrivateDnsStatus(PrivateDnsMode::OPPORTUNISTIC);
    }

    // The update for |kServer1| will be Validation::fail because |kServer1| is not an expected
    // server for the network.
    EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::fail, mNetId));
    EXPECT_CALL(mObserver, onValidationStateUpdate(kServer2, Validation::success, mNetId));
    backend.setDeferredResp(false);

    ASSERT_TRUE(PollForCondition([&]() { return mObserver.runningThreads == 0; }));

    // kServer1 is not a present server and thus should not be available from
    // PrivateDnsConfiguration::getStatus().
    mObserver.removeFromServerStateMap(kServer1);

    expectPrivateDnsStatus(PrivateDnsMode::OPPORTUNISTIC);
}

TEST_P(PrivateDnsConfigurationTest, Validation_NetworkDestroyedOrOffMode) {
    for (const std::string_view config : {"OFF", "NETWORK_DESTROYED"}) {
        SCOPED_TRACE(config);
        backend.setDeferredResp(true);

        testing::InSequence seq;
        EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::in_process, mNetId));
        EXPECT_EQ(mPdc.set(mNetId, kMark, {}, {kServer1}), 0);
        ASSERT_TRUE(PollForCondition([&]() { return mObserver.runningThreads == 1; }));
        expectPrivateDnsStatus(PrivateDnsMode::OPPORTUNISTIC);

        if (config == "OFF") {
            EXPECT_EQ(mPdc.set(mNetId, kMark, {}, {}), 0);
        } else if (config == "NETWORK_DESTROYED") {
            mPdc.clear(mNetId);
        }

        EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::fail, mNetId));
        backend.setDeferredResp(false);

        ASSERT_TRUE(PollForCondition([&]() { return mObserver.runningThreads == 0; }));
        mObserver.removeFromServerStateMap(kServer1);
        expectPrivateDnsStatus(PrivateDnsMode::OFF);
    }
}

TEST_P(PrivateDnsConfigurationTest, NoValidation) {
    // If onValidationStateUpdate() is called, the test will fail with uninteresting mock
    // function calls in the end of the test.

    const auto expectStatus = [&]() {
        const PrivateDnsStatus status = mPdc.getStatus(mNetId, kLegacyConfigId);
        EXPECT_EQ(status.mode, PrivateDnsMode::OFF);
        EXPECT_THAT(status.dotServersMap, testing::IsEmpty());
    };

    EXPECT_EQ(mPdc.set(mNetId, kMark, {}, {"invalid_addr"}), -EINVAL);
    expectStatus();

    EXPECT_EQ(mPdc.set(mNetId, kMark, {}, {}), 0);
    expectStatus();
}

TEST_P(PrivateDnsConfigurationTest, ServerIdentity_Comparison) {
    DnsTlsServer server(netdutils::IPSockAddr::toIPSockAddr("127.0.0.1", 853));
    server.name = "dns.example.com";

    // Different socket address.
    DnsTlsServer other = server;
    EXPECT_EQ(ServerIdentity(server), ServerIdentity(other));
    other.ss = netdutils::IPSockAddr::toIPSockAddr("127.0.0.1", 5353);
    EXPECT_NE(ServerIdentity(server), ServerIdentity(other));
    other.ss = netdutils::IPSockAddr::toIPSockAddr("127.0.0.2", 853);
    EXPECT_NE(ServerIdentity(server), ServerIdentity(other));

    // Different provider hostname.
    other = server;
    EXPECT_EQ(ServerIdentity(server), ServerIdentity(other));
    other.name = "other.example.com";
    EXPECT_NE(ServerIdentity(server), ServerIdentity(other));
    other.name = "";
    EXPECT_NE(ServerIdentity(server), ServerIdentity(other));
}

TEST_P(PrivateDnsConfigurationTest, RequestValidation) {
    const DnsTlsServer server(netdutils::IPSockAddr::toIPSockAddr(kServer1, 853));
    const ServerIdentity identity(server);

    testing::InSequence seq;

    for (const std::string_view config : {"SUCCESS", "IN_PROGRESS", "FAIL"}) {
        SCOPED_TRACE(config);

        EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::in_process, mNetId));
        if (config == "SUCCESS") {
            EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::success, mNetId));
        } else if (config == "IN_PROGRESS") {
            backend.setDeferredResp(true);
        } else {
            // config = "FAIL"
            ASSERT_TRUE(backend.stopServer());
            EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::fail, mNetId));
        }
        EXPECT_EQ(mPdc.set(mNetId, kMark, {}, {kServer1}), 0);
        expectPrivateDnsStatus(PrivateDnsMode::OPPORTUNISTIC);

        // Wait until the validation state is transitioned.
        const int runningThreads = (config == "IN_PROGRESS") ? 1 : 0;
        ASSERT_TRUE(PollForCondition([&]() { return mObserver.runningThreads == runningThreads; }));

        if (config == "SUCCESS") {
            EXPECT_CALL(mObserver,
                        onValidationStateUpdate(kServer1, Validation::in_process, mNetId));
            EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::success, mNetId));
            EXPECT_TRUE(mPdc.requestDotValidation(mNetId, kLegacyConfigId, identity, kMark).ok());
        } else if (config == "IN_PROGRESS") {
            EXPECT_CALL(mObserver, onValidationStateUpdate(kServer1, Validation::success, mNetId));
            EXPECT_FALSE(mPdc.requestDotValidation(mNetId, kLegacyConfigId, identity, kMark).ok());
        } else if (config == "FAIL") {
            EXPECT_FALSE(mPdc.requestDotValidation(mNetId, kLegacyConfigId, identity, kMark).ok());
        }

        // Resending the same request or requesting nonexistent servers are denied.
        EXPECT_FALSE(mPdc.requestDotValidation(mNetId, kLegacyConfigId, identity, kMark).ok());
        EXPECT_FALSE(mPdc.requestDotValidation(mNetId, kLegacyConfigId, identity, kMark + 1).ok());
        EXPECT_FALSE(mPdc.requestDotValidation(mNetId + 1, kLegacyConfigId, identity, kMark).ok());

        // Reset the test state.
        backend.setDeferredResp(false);
        backend.startServer();

        // Ensure the status of mObserver is synced.
        expectPrivateDnsStatus(PrivateDnsMode::OPPORTUNISTIC);

        ASSERT_TRUE(PollForCondition([&]() { return mObserver.runningThreads == 0; }));
        mPdc.clear(mNetId);
    }
}

TEST_P(PrivateDnsConfigurationTest, GetPrivateDns) {
    const DnsTlsServer server1(netdutils::IPSockAddr::toIPSockAddr(kServer1, 853));
    const DnsTlsServer server2(netdutils::IPSockAddr::toIPSockAddr(kServer2, 853));

    EXPECT_FALSE(hasPrivateDnsServer(ServerIdentity(server1), mNetId));
    EXPECT_FALSE(hasPrivateDnsServer(ServerIdentity(server2), mNetId));

    // Suppress the warning.
    EXPECT_CALL(mObserver, onValidationStateUpdate(testing::_, testing::_, testing::Eq(mNetId)))
            .Times(2);

    EXPECT_EQ(mPdc.set(mNetId, kMark, {}, {kServer1}), 0);
    expectPrivateDnsStatus(PrivateDnsMode::OPPORTUNISTIC);

    EXPECT_TRUE(hasPrivateDnsServer(ServerIdentity(server1), mNetId));
    EXPECT_FALSE(hasPrivateDnsServer(ServerIdentity(server2), mNetId));
    EXPECT_FALSE(hasPrivateDnsServer(ServerIdentity(server1), mNetId + 1));

    ASSERT_TRUE(PollForCondition([&]() { return mObserver.runningThreads == 0; }));
}

// Tests that getStatusForMetrics() returns the correct data.
TEST_P(PrivateDnsConfigurationTest, GetStatusForMetrics) {
    tls2.stopServer();
    const DnsTlsServer server1(netdutils::IPSockAddr::toIPSockAddr(kServer1, 853));
    const DnsTlsServer server2(netdutils::IPSockAddr::toIPSockAddr(kServer2, 853));

    // Suppress the warning.
    EXPECT_CALL(mObserver, onValidationStateUpdate(testing::_, testing::_, testing::Eq(mNetId)))
            .Times(4);

    // Set 1 unencrypted server and 2 encrypted servers (one will pass DoT validation; the other
    // will fail. Both of them don't support DoH).
    EXPECT_EQ(mPdc.set(mNetId, kMark, {kServer2}, {kServer1, kServer2}), 0);
    expectPrivateDnsStatus(PrivateDnsMode::OPPORTUNISTIC);
    ASSERT_TRUE(PollForCondition([&]() { return mObserver.runningThreads == 0; }));

    // Get the metric before call clear().
    NetworkDnsServerSupportReported event = mPdc.getStatusForMetrics(mNetId, kLegacyConfigId);
    NetworkDnsServerSupportReported expectedEvent;
    // It's NT_UNKNOWN because this test didn't call resolv_set_nameservers() to set
    // the network type.
    expectedEvent.set_network_type(NetworkType::NT_UNKNOWN);
    expectedEvent.set_private_dns_modes(PrivateDnsModes::PDM_OPPORTUNISTIC);
    Server* server = expectedEvent.mutable_servers()->add_server();
    server->set_protocol(PROTO_UDP);  // kServer2
    server->set_index(0);
    server->set_validated(false);
    server = expectedEvent.mutable_servers()->add_server();
    server->set_protocol(PROTO_DOT);  // kServer1
    server->set_index(0);
    server->set_validated(true);
    server = expectedEvent.mutable_servers()->add_server();
    server->set_protocol(PROTO_DOT);  // kServer2
    server->set_index(1);
    server->set_validated(false);
    server = expectedEvent.mutable_servers()->add_server();
    server->set_protocol(PROTO_DOH);  // kServer1
    server->set_index(0);
    server->set_validated(false);
    server = expectedEvent.mutable_servers()->add_server();
    server->set_protocol(PROTO_DOH);  // kServer2
    server->set_index(1);
    server->set_validated(false);
    EXPECT_THAT(event, NetworkDnsServerSupportEq(expectedEvent));

    // Get the metric after call clear().
    mPdc.clear(mNetId);
    event = mPdc.getStatusForMetrics(mNetId, kLegacyConfigId);
    expectedEvent.Clear();
    expectedEvent.set_network_type(NetworkType::NT_UNKNOWN);
    expectedEvent.set_private_dns_modes(PrivateDnsModes::PDM_UNKNOWN);
    EXPECT_THAT(event, NetworkDnsServerSupportEq(expectedEvent));

    tls2.startServer();
}

TEST_P(PrivateDnsConfigurationTest, SetQueryParamsAssignments) {
    const std::vector<QueryParamsAssignmentParcel>& assignments = {
            {.startUid = 1000,
             .endUid = 2000,
             .priority = ConfigPriority::PRIORITY_USER,
             .configId = 1},
            {.startUid = 3000,
             .endUid = 4000,
             .priority = ConfigPriority::PRIORITY_APP,
             .configId = 2}};

    EXPECT_EQ(mPdc.setQueryParamsAssignmentsForNetwork(mNetId, assignments), 0);

    auto storedAssignments = getQueryParamsAssignments(mNetId);
    ASSERT_EQ(storedAssignments.size(), 2U);
    for (int i = 0; i < 2; ++i) {
        EXPECT_EQ(storedAssignments[i].startUid, assignments[i].startUid);
        EXPECT_EQ(storedAssignments[i].endUid, assignments[i].endUid);
        EXPECT_EQ(storedAssignments[i].priority, assignments[i].priority);
        EXPECT_EQ(storedAssignments[i].configId, assignments[i].configId);
    }

    // Clear and verify
    mPdc.clear(mNetId);
    storedAssignments = getQueryParamsAssignments(mNetId);
    EXPECT_TRUE(storedAssignments.empty());
}

TEST_P(PrivateDnsConfigurationTest, GetConfigIds_DefaultAndCleared) {
    // When no query params assignments are configured in the system, returns kLegacyConfigId.
    EXPECT_EQ(mPdc.getConfigIds(mNetId, /*uid=*/1500), std::vector<unsigned>{kLegacyConfigId});

    const std::vector<QueryParamsAssignmentParcel>& assignments = {
            {.startUid = 1000,
             .endUid = 2000,
             .priority = ConfigPriority::PRIORITY_USER,
             .configId = 1}};
    EXPECT_EQ(mPdc.setQueryParamsAssignmentsForNetwork(mNetId, assignments), 0);
    EXPECT_EQ(mPdc.getConfigIds(mNetId, /*uid=*/1500), std::vector<unsigned>{1});

    // When network assignments are cleared, returns kLegacyConfigId if mQueryParamsAssignments
    // becomes empty.
    mPdc.clear(mNetId);
    EXPECT_EQ(mPdc.getConfigIds(mNetId, /*uid=*/1500), std::vector<unsigned>{kLegacyConfigId});
}

TEST_P(PrivateDnsConfigurationTest, GetConfigIds_UidMatching) {
    const std::vector<QueryParamsAssignmentParcel>& assignments = {
            {.startUid = 1000,
             .endUid = 2000,
             .priority = ConfigPriority::PRIORITY_USER,
             .configId = 1},
            {.startUid = 3000,
             .endUid = 4000,
             .priority = ConfigPriority::PRIORITY_APP,
             .configId = 2}};
    EXPECT_EQ(mPdc.setQueryParamsAssignmentsForNetwork(mNetId, assignments), 0);

    // UID 1500 matches configId 1
    EXPECT_EQ(mPdc.getConfigIds(mNetId, /*uid=*/1500), std::vector<unsigned>{1});

    // UID 3500 matches configId 2
    EXPECT_EQ(mPdc.getConfigIds(mNetId, /*uid=*/3500), std::vector<unsigned>{2});

    // Unmatched UID 5000 returns empty vector in multi-configuration flow
    EXPECT_EQ(mPdc.getConfigIds(mNetId, /*uid=*/5000), std::vector<unsigned>{});
}

TEST_P(PrivateDnsConfigurationTest, GetConfigIds_PriorityOrder) {
    // Overlapping assignments with different priorities:
    // PRIORITY_USER (1000-2000) overrides PRIORITY_DEVICE (0-99999) for UID 1500.
    // UID 5000 falls back to PRIORITY_DEVICE.
    const std::vector<QueryParamsAssignmentParcel>& overlappingAssignments = {
            {.startUid = 1000,
             .endUid = 2000,
             .priority = ConfigPriority::PRIORITY_USER,
             .configId = 1},
            {.startUid = 0,
             .endUid = 99999,
             .priority = ConfigPriority::PRIORITY_DEVICE,
             .configId = 2}};
    EXPECT_EQ(mPdc.setQueryParamsAssignmentsForNetwork(mNetId, overlappingAssignments), 0);
    EXPECT_EQ(mPdc.getConfigIds(mNetId, /*uid=*/1500), std::vector<unsigned>{1});
    EXPECT_EQ(mPdc.getConfigIds(mNetId, /*uid=*/5000), std::vector<unsigned>{2});
}

TEST_P(PrivateDnsConfigurationTest, GetConfigIds_MultipleConfigsSamePriority) {
    // Multiple configs matched with the same highest priority:
    const std::vector<QueryParamsAssignmentParcel>& multiConfigAssignments = {
            {.startUid = 1000,
             .endUid = 2000,
             .priority = ConfigPriority::PRIORITY_USER,
             .configId = 1},
            {.startUid = 1000,
             .endUid = 2000,
             .priority = ConfigPriority::PRIORITY_USER,
             .configId = 2},
            {.startUid = 0,
             .endUid = 99999,
             .priority = ConfigPriority::PRIORITY_DEVICE,
             .configId = 3}};
    EXPECT_EQ(mPdc.setQueryParamsAssignmentsForNetwork(mNetId, multiConfigAssignments), 0);
    EXPECT_EQ(mPdc.getConfigIds(mNetId, /*uid=*/1500), (std::vector<unsigned>{1, 2}));
    EXPECT_EQ(mPdc.getConfigIds(mNetId, /*uid=*/5000), std::vector<unsigned>{3});
}

TEST_P(PrivateDnsConfigurationTest, GetConfigIds_DeduplicateConfigIds) {
    // Duplicate configId should be deduplicated:
    const std::vector<QueryParamsAssignmentParcel>& duplicateAssignments = {
            {.startUid = 1000,
             .endUid = 2000,
             .priority = ConfigPriority::PRIORITY_USER,
             .configId = 1},
            {.startUid = 1500,
             .endUid = 2500,
             .priority = ConfigPriority::PRIORITY_USER,
             .configId = 1}};
    EXPECT_EQ(mPdc.setQueryParamsAssignmentsForNetwork(mNetId, duplicateAssignments), 0);
    EXPECT_EQ(mPdc.getConfigIds(mNetId, /*uid=*/1500), std::vector<unsigned>{1});
}

// TODO: add ValidationFail_Strict test.

}  // namespace android::net

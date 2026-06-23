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

package android.net.resolv.unstable;

/**
 * Per-network DNS resolver parameters.
 *
 * @hide
 */
@JavaDerive(equals=true, toString=true)
@JavaOnlyImmutable
parcelable ResolverParamsParcel {
    /** Sample lifetime in seconds. */
    int sampleValiditySeconds;

    /**
     * Success rate percentage threshold (from 0 to 100).
     * If the percentage of successful DNS queries on a name server falls below this value over
     * the valid sample window, the server is considered broken and deprioritized.
     */
    int successThreshold;

    /**
     * Minimum number of DNS query result samples required before calculating the server's
     * success rate and evaluating it against successThreshold.
     */
    int minSamples;

    /**
     * Maximum number of DNS query result samples to store in the ring buffer for calculating
     * the server's success rate.
     */
    int maxSamples;

    /** Retransmission interval in milliseconds. */
    int baseTimeoutMsec;

    /** Number of retries. */
    int retryCount;

    /** The search domains to configure. */
    @utf8InCpp String[] domains = {};

    /** The interface names associated with the network. */
    @utf8InCpp String[] interfaceNames = {};

    /** The transport types associated with the network. */
    int[] transportTypes = {};

    /** Whether the network is metered or not. */
    boolean meteredNetwork = false;
}

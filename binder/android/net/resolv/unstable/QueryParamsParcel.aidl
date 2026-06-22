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
 * Query parameters for a single Private DNS configuration.
 *
 * @hide
 */
@JavaDerive(equals=true, toString=true)
@JavaOnlyImmutable
parcelable QueryParamsParcel {
    /** The configuration ID associated with these query parameters. */
    int configId;

    /** The DNS server host name, or empty if there is none. */
    @utf8InCpp String serverName = "";

    /** The DNS server IP addresses. */
    @utf8InCpp String[] ips = {};

    /**
     * Certificate authority that signed the certificate; only used by DoT.
     */
    @utf8InCpp String caCertificate = "";

    /**
     * A part of the URI template used to construct the URL for DNS resolution;
     * only used by DoH.
     */
    @utf8InCpp String dohpath = "";

    /** The port used to reach the servers; only used by DoH. */
    int port = -1;
}

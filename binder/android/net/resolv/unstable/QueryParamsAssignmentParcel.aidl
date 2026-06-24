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

import android.net.resolv.unstable.ConfigPriority;

/**
 * Mapping of UID range to Private DNS configuration with a priority.
 *
 * @hide
 */
@JavaDerive(equals=true, toString=true)
@JavaOnlyImmutable
parcelable QueryParamsAssignmentParcel {
    /** The start of the UID Range, inclusive. */
    int startUid;

    /** The end of the UID Range, inclusive. */
    int endUid;

    /**
     * The priority of this configuration assignment for the specified UID range.
     * Multiple assignments may overlap (collapse) on UID ranges. In such cases, the assignment
     * with the highest priority level (as defined by ConfigPriority) is selected for the
     * overlapping UIDs.
     */
    ConfigPriority priority;

    /** The configId associated with this assignment. */
    int configId;
}

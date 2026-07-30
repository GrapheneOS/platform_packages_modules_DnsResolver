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

#include "doh.h"
#include <android-base/logging.h>
#include <dlfcn.h>
#include <libgen.h>
#include <unistd.h>
#include <cstring>

extern "C" {

void (*doh_init_logger)(uint32_t level) = nullptr;
void (*doh_set_log_level)(uint32_t level) = nullptr;
DohDispatcher* (*doh_dispatcher_new)(ValidationCallback validation_fn,
                                     TagSocketCallback tag_socket_fn) = nullptr;
void (*doh_dispatcher_delete)(DohDispatcher* doh) = nullptr;
int32_t (*doh_server_new)(DohDispatcher* doh, uint32_t net_id, uint32_t config_id, const char* url,
                          const char* domain, const char* ip_addr, uint32_t sk_mark,
                          const char* cert_path, const FeatureFlags* flags, uint32_t network_type,
                          uint32_t private_dns_mode) = nullptr;
ssize_t (*doh_query)(DohDispatcher* doh, uint32_t net_id, uint32_t config_id, uint8_t* dns_query,
                     size_t dns_query_len, uint8_t* response, size_t response_len,
                     uint64_t timeout_ms) = nullptr;
void (*doh_server_delete)(DohDispatcher* doh, uint32_t net_id, uint32_t config_id) = nullptr;

}  // extern "C"

void loadDohLib(const char* libName) {
    static void* handle = nullptr;
    if (handle) {
        if (getuid() == 0 && strcmp(basename(getprogname()), "netd") == 0) {
            LOG(ERROR) << "loadDohLib called more than once in netd";
            return;
        }
        dlclose(handle);
    }
    handle = dlopen(libName, RTLD_NOW);
    if (!handle) {
        LOG(FATAL) << "Failed to load " << libName << ": " << dlerror();
    }

#define LOAD_SYMBOL(name)                                                        \
    name = (decltype(name))dlsym(handle, #name);                                 \
    if (!name) {                                                                 \
        LOG(FATAL) << "Failed to resolve symbol " << #name << " in " << libName; \
    }

    LOAD_SYMBOL(doh_init_logger);
    LOAD_SYMBOL(doh_set_log_level);
    LOAD_SYMBOL(doh_dispatcher_new);
    LOAD_SYMBOL(doh_dispatcher_delete);
    LOAD_SYMBOL(doh_server_new);
    LOAD_SYMBOL(doh_query);
    LOAD_SYMBOL(doh_server_delete);

#undef LOAD_SYMBOL
}

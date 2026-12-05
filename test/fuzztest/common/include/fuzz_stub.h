/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#ifndef FORM_FWK_FUZZ_STUB_H
#define FORM_FWK_FUZZ_STUB_H

#include <cstdlib>

#include "ffrt.h"

// Shared fuzz stubs for form_fwk fuzzers.
// Interpose subsystems that spawn background threads or register parameter-watch
// callbacks, which otherwise race static teardown at process exit and surface as
// UAF/deadlock under libFuzzer. Definitions are inline so each translation unit
// supplies a strong symbol that preempts the shared-library definition.

extern "C" {

inline void* ffrt_alloc_auto_managed_function_storage_base(ffrt_function_kind_t kind)
{
    return malloc(ffrt_auto_managed_function_storage_size);
}

// The stub allocator does not return storage inside a real ffrt task, so
// ffrt_submit_base must be stubbed as well to avoid heap corruption.
inline void ffrt_submit_base(ffrt_function_header_t* f, const ffrt_deps_t* inDeps,
    const ffrt_deps_t* outDeps, const ffrt_task_attr_t* attr)
{
    if (f != nullptr) {
        if (f->destroy != nullptr) {
            f->destroy(f);
        }
        free(f);
    }
}

inline ffrt_task_handle_t ffrt_queue_submit_h(
    ffrt_queue_t queue, ffrt_function_header_t* f, const ffrt_task_attr_t* attr)
{
    if (f != nullptr) {
        if (f->destroy != nullptr) {
            f->destroy(f);
        }
        free(f);
    }
    return nullptr;
}

inline int WatchParameter(const char *, void (*)(const char *, const char *, void *), void *)
{
    return 0;
}

} // extern "C"

#endif // FORM_FWK_FUZZ_STUB_H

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

#ifndef OHOS_FORM_FWK_FORM_ENTRY_TEMPLATE_H
#define OHOS_FORM_FWK_FORM_ENTRY_TEMPLATE_H

#include <cstdint>
#include <memory>
#include <utility>

namespace OHOS {
namespace AppExecFwk {

// Entry dispatch policy — thread placement is frozen:
//   ASYNC_WORKER  → worker thread (NapiAsyncTask execute callback)
//   ASYNC_INLINE  → JS thread (NapiAsyncTask complete callback, execute=nullptr)
enum class EntryPolicy : uint8_t {
    ASYNC_WORKER,
    ASYNC_INLINE
};

// One static instance per entry point. scheduleTag is the verbatim NapiAsyncTask
// trace string (e.g. "JsFormHost::OnDeleteForm") for DFX byte-identity.
struct MethodSpec {
    const char* scheduleTag;
    EntryPolicy policy;
};

// Service call result slot shared between worker execute and JS complete callbacks.
struct EntryOutcome {
    int32_t errCode = 0;
};

// Packages a service call as (shared outcome slot, execute lambda) for the
// worker→JS handoff: both execute and complete capture the same slot.
// No virtual dispatch — CFI-clean.
template<typename ServiceFn>
inline auto MakeSharedEntry(ServiceFn&& fn)
{
    auto slot = std::make_shared<EntryOutcome>();
    auto execute = [slot, fn = std::forward<ServiceFn>(fn)]() {
        slot->errCode = fn();
    };
    return std::make_pair(slot, std::move(execute));
}

// Step contract for entry methods: argc guard, param parsing and VM type
// checks stay in side files (they need VM type introspection); the hook owns
// service-call placement, error tail, and result building. The hook emits no
// logs (scheduleTag is forwarded to NapiAsyncTask for DFX) and never inspects argc.

} // namespace AppExecFwk
} // namespace OHOS

#endif // OHOS_FORM_FWK_FORM_ENTRY_TEMPLATE_H

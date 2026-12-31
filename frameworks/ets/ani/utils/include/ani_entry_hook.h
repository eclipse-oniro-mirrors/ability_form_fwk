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

#ifndef OHOS_FORM_FWK_ANI_ENTRY_HOOK_H
#define OHOS_FORM_FWK_ANI_ENTRY_HOOK_H

#include <cstdint>
#include "ani_form_common_util.h"

namespace OHOS {
namespace AbilityRuntime {

// ANI-side entry flow helpers: absorb the inline-call + error-tail boilerplate
// for paradigms C1/C2. Runs entirely on the VM thread.
// Exception: the AsyncCallback + EtsFormErrorUtil::CreateError* tail (e.g.
// GetFormRect) is not absorbed; such entries stay verbatim.
namespace AniEntryFlow {

// Paradigm C1 — inline service call + InvokeAsyncWithBusinessError dual-branch.
// ServiceFn: () -> int32_t; ResultBuilder: (ani_env*) -> ani_object.
// Returns the service errCode; a nullptr payload maps to
// ERR_APPEXECFWK_FORM_COMMON_CODE (matches the legacy error tails).
template<typename ServiceFn, typename ResultBuilder>
inline int32_t SyncCallback(
    ani_env *env,
    ani_object callback,
    ServiceFn&& serviceCall,
    ResultBuilder&& buildResult)
{
    int32_t ret = serviceCall();
    ani_object payload = (ret == 0) ? buildResult(env) : nullptr;
    return FormAniUtil::DispatchSyncCallbackResult(env, callback, ret, payload);
}

// Paradigm C1 overload — no result payload (callback receives nullptr on success).
template<typename ServiceFn>
inline int32_t SyncCallback(
    ani_env *env,
    ani_object callback,
    ServiceFn&& serviceCall)
{
    int32_t ret = serviceCall();
    FormAniUtil::InvokeAsyncWithBusinessError(env, callback, ret, nullptr);
    return ret;
}

// Paradigm C2 — inline service call + PrepareExceptionAndThrow on failure.
// Returns 0 on success; non-zero never returns (it throws).
template<typename ServiceFn>
inline int32_t SyncThrow(
    ani_env *env,
    ServiceFn&& serviceCall)
{
    int32_t ret = serviceCall();
    if (ret != 0) {
        FormAniUtil::PrepareExceptionAndThrow(env, ret);
    }
    return ret;
}

} // namespace AniEntryFlow

} // namespace AbilityRuntime
} // namespace OHOS

#endif // OHOS_FORM_FWK_ANI_ENTRY_HOOK_H

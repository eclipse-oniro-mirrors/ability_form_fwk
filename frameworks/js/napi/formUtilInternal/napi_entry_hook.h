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

#ifndef OHOS_FORM_FWK_NAPI_ENTRY_HOOK_H
#define OHOS_FORM_FWK_NAPI_ENTRY_HOOK_H

#include "form_entry_template.h"
#include "napi_form_util.h"
#include "form_mgr_errors.h"

namespace OHOS {
namespace AbilityRuntime {

// NAPI-side entry flow helpers: absorb the async boilerplate (shared slot →
// execute/complete lambdas → ScheduleWithDefaultQos) for paradigms A/B.
// Error path is hard-wired to CreateErrorByInternalErrorCode + task.Reject; a
// nullptr builder result rejects with ERR_APPEXECFWK_FORM_COMMON_CODE (legacy
// error-tail parity, mirrors AniEntryFlow::SyncCallback). scheduleTag is
// forwarded verbatim to NapiAsyncTask for DFX tracing.
namespace NapiEntryFlow {

// Paradigm A — service call on worker thread, resolve/reject on JS thread
// (shared slot filled in execute, checked in complete).
template<typename ServiceFn, typename ResultBuilder>
inline napi_value AsyncWorker(
    const AppExecFwk::MethodSpec& spec,
    napi_env env,
    napi_value lastParam,
    ServiceFn&& serviceCall,
    ResultBuilder&& buildResult)
{
    auto entry = AppExecFwk::MakeSharedEntry(std::forward<ServiceFn>(serviceCall));

    NapiAsyncTask::CompleteCallback complete = [slot = entry.first, builder = std::forward<ResultBuilder>(buildResult)](
        napi_env env, NapiAsyncTask &task, int32_t /*status*/) {
        napi_value result = slot->errCode == 0 ? builder(env) : nullptr;
        NapiFormUtil::CompleteAsyncInlineResult(env, task, slot->errCode, result);
    };

    napi_value result = nullptr;
    NapiAsyncTask::ScheduleWithDefaultQos(spec.scheduleTag,
        env, CreateAsyncTaskWithLastParam(env, lastParam, std::move(entry.second), std::move(complete), &result));
    return result;
}

// Paradigm A overload — default result builder (resolve undefined).
template<typename ServiceFn>
inline napi_value AsyncWorker(
    const AppExecFwk::MethodSpec& spec,
    napi_env env,
    napi_value lastParam,
    ServiceFn&& serviceCall)
{
    return AsyncWorker(spec, env, lastParam, std::forward<ServiceFn>(serviceCall),
        [](napi_env env) -> napi_value { return CreateJsUndefined(env); });
}

// Paradigm B — service call inline in the complete callback (JS thread).
template<typename ServiceFn, typename ResultBuilder>
inline napi_value AsyncInline(
    const AppExecFwk::MethodSpec& spec,
    napi_env env,
    napi_value lastParam,
    ServiceFn&& serviceCall,
    ResultBuilder&& buildResult)
{
    NapiAsyncTask::CompleteCallback complete = [fn = std::forward<ServiceFn>(serviceCall),
        builder = std::forward<ResultBuilder>(buildResult)](
        napi_env env, NapiAsyncTask &task, int32_t /*status*/) {
        int32_t ret = fn();
        NapiFormUtil::CompleteAsyncInlineResult(env, task, ret, ret == 0 ? builder(env) : nullptr);
    };
    return NapiFormUtil::ScheduleAsyncInline(spec.scheduleTag, env, lastParam, std::move(complete));
}

// Paradigm B overload — default result builder (resolve undefined).
template<typename ServiceFn>
inline napi_value AsyncInline(
    const AppExecFwk::MethodSpec& spec,
    napi_env env,
    napi_value lastParam,
    ServiceFn&& serviceCall)
{
    return AsyncInline(spec, env, lastParam, std::forward<ServiceFn>(serviceCall),
        [](napi_env env) -> napi_value { return CreateJsUndefined(env); });
}

} // namespace NapiEntryFlow

} // namespace AbilityRuntime
} // namespace OHOS

#endif // OHOS_FORM_FWK_NAPI_ENTRY_HOOK_H

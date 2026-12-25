/*
 * Copyright (c) 2024-2026 Huawei Device Co., Ltd.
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

#include "js_form_edit_extension_context.h"
#include "hilog_tag_wrapper.h"
#include "fms_log_wrapper.h"
#include "form_histogram_utils.h"
#include "hitrace_meter.h"
#include "js_extension_context.h"
#include "js_runtime.h"
#include "js_runtime_utils.h"
#include "napi_common_util.h"
#include "napi_common_want.h"
#include "form_constants.h"
#include "form_errors.h"
#include "element_name.h"
#include "js_error_utils.h"

namespace OHOS {
namespace AbilityRuntime {
namespace {
constexpr size_t ARGC_ONE = 1;
constexpr size_t ARGC_TWO = 2;
constexpr int32_t INDEX_ZERO = 0;
constexpr const char *ERR_MSG_PARAMS_ERROR = "Parameter error. The parameter count is incorrect.";
constexpr const char *ERR_MSG_INVALID_COLOR_VALUE = "Invalid color value";
constexpr const char *ERR_MSG_INTERNAL_ERROR = "Internal error";
constexpr const char *ERR_MSG_IPC_ERROR = "An IPC connection error happened.";
constexpr const char *ERR_MSG_CONTEXT_RELEASED = "context has released";
constexpr const char *ERR_MSG_PARSE_WANT_FAILED = "Parameter error. Parse param want failed, want must be Want";
constexpr int32_t INDEX_ONE = 1;
constexpr bool HISTOGRAM_BOOLEAN_SAMPLE = true;
constexpr size_t COLOR_LEN_RGB = 7;
constexpr size_t COLOR_LEN_ARGB = 9;

bool IsValidColorFormat(const std::string &color)
{
    if (color.size() != COLOR_LEN_RGB && color.size() != COLOR_LEN_ARGB) {
        return false;
    }
    if (color[0] != '#') {
        return false;
    }
    for (size_t i = 1; i < color.size(); i++) {
        char c = color[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}
} // namespace
using namespace OHOS::AppExecFwk;

void JsFormEditExtensionContext::Finalizer(napi_env env, void *data, void *hint)
{
    TAG_LOGD(AAFwkTag::UI_EXT, "called");
    std::unique_ptr<JsFormEditExtensionContext>(static_cast<JsFormEditExtensionContext *>(data));
}

napi_value JsFormEditExtensionContext::CreateJsFormEditExtensionContext(
    napi_env env, std::shared_ptr<FormEditExtensionContext> context)
{
    TAG_LOGD(AAFwkTag::UI_EXT, "begin");
    std::shared_ptr<OHOS::AppExecFwk::AbilityInfo> abilityInfo = nullptr;
    if (context) {
        abilityInfo = context->GetAbilityInfo();
    }

    napi_value objValue = CreateJsExtensionContext(env, context, abilityInfo);
    std::unique_ptr<JsFormEditExtensionContext> jsContext = std::make_unique<JsFormEditExtensionContext>(context);
    napi_status status = napi_wrap(env, objValue, jsContext.get(), Finalizer, nullptr, nullptr);
    if (status != napi_ok) {
        TAG_LOGE(AAFwkTag::UI_EXT, "Failed to do napi wrap:%{public}d", status);
        return nullptr;
    }
    jsContext.release();

    const char *moduleName = "JsFormEditExtensionContext";
    BindNativeFunction(env, objValue, "startSecondPage", moduleName, StartSecondPage);
    BindNativeFunction(env, objValue, "startUIAbility", moduleName, StartUIAbility);
    BindNativeFunction(env, objValue, "setWindowBackgroundColor", moduleName, SetWindowBackgroundColor);

    return objValue;
}

napi_value JsFormEditExtensionContext::StartSecondPage(napi_env env, napi_callback_info info)
{
    TAG_LOGI(AAFwkTag::UI_EXT, "called");
    GET_NAPI_INFO_AND_CALL(env, info, JsFormEditExtensionContext, OnStartSecondPage);
}

napi_value JsFormEditExtensionContext::StartUIAbility(napi_env env, napi_callback_info info)
{
    TAG_LOGI(AAFwkTag::UI_EXT, "StartUIAbility called");
    GET_NAPI_INFO_AND_CALL(env, info, JsFormEditExtensionContext, OnStartUIAbility);
}

napi_value JsFormEditExtensionContext::SetWindowBackgroundColor(napi_env env, napi_callback_info info)
{
    HILOG_DEBUG("called");
    GET_NAPI_INFO_AND_CALL(env, info, JsFormEditExtensionContext, OnSetWindowBackgroundColor);
}

napi_value JsFormEditExtensionContext::OnStartSecondPage(napi_env env, NapiCallbackInfo &info)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.EditExtensionContext.startSecondPage", HISTOGRAM_BOOLEAN_SAMPLE);
    TAG_LOGD(AAFwkTag::UI_EXT, "called: param size: %{public}d", static_cast<int32_t>(info.argc));
    if (info.argc != ARGC_TWO) {
        ThrowError(env, static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_PARAM_ERROR), ERR_MSG_PARAMS_ERROR);
        return CreateJsUndefined(env);
    }

    auto context = context_.lock();
    if (context == nullptr) {
        TAG_LOGE(AAFwkTag::UI_EXT, "Context is released");
        ThrowError(env, static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_INTERNAL_ERROR), ERR_MSG_INTERNAL_ERROR);
        return CreateJsUndefined(env);
    }

    AAFwk::Want want;
    if (!AppExecFwk::UnwrapWant(env, info.argv[INDEX_ZERO], want)) {
        TAG_LOGE(AAFwkTag::UI_EXT, "Parse param want failed");
        ThrowError(env, static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_PARAM_ERROR), ERR_MSG_PARSE_WANT_FAILED);
        return CreateJsUndefined(env);
    }
    NapiAsyncTask::CompleteCallback complete = [weak = context_, want](napi_env env, NapiAsyncTask &task,
                                                                      int32_t status) {
        TAG_LOGD(AAFwkTag::UI_EXT, "OnStartSecondPage begin");
        auto context = weak.lock();
        if (!context) {
            TAG_LOGE(AAFwkTag::UI_EXT, "Context is released");
            task.Reject(env, CreateJsError(env, static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_INTERNAL_ERROR)));
            return;
        }

        ErrCode errCode = context->OpenFormEditSecondPage(want);
        napi_value abilityResult = AppExecFwk::WrapAbilityResult(env, static_cast<int>(errCode), want);
        if (abilityResult == nullptr) {
            TAG_LOGE(AAFwkTag::UI_EXT, "Wrap abilityResult failed");
            task.Reject(env, CreateJsError(env, static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_INTERNAL_ERROR)));
            return;
        }

        task.Resolve(env, abilityResult);
    };

    napi_value lastParam = (info.argc > INDEX_ONE) ? info.argv[INDEX_ONE] : nullptr;
    napi_value result = nullptr;
    NapiAsyncTask::ScheduleHighQos("JsFormEditExtensionContext OnStartSecondPage", env,
        CreateAsyncTaskWithLastParam(env, lastParam, nullptr, std::move(complete), &result));
    return result;
}

napi_value JsFormEditExtensionContext::OnStartUIAbility(napi_env env, NapiCallbackInfo &info)
{
    HITRACE_METER_NAME(HITRACE_TAG_ABILITY_MANAGER, __PRETTY_FUNCTION__);
    TAG_LOGD(AAFwkTag::UI_EXT, "called");
    if (info.argc != ARGC_TWO) {
        TAG_LOGE(AAFwkTag::UI_EXT, "invalid argc");
        ThrowError(env, static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_PARAM_ERROR), ERR_MSG_PARAMS_ERROR);
        return CreateJsUndefined(env);
    }

    AAFwk::Want want;
    if (!AppExecFwk::UnwrapWant(env, info.argv[INDEX_ZERO], want)) {
        ThrowError(env, static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_PARAM_ERROR), ERR_MSG_PARSE_WANT_FAILED);
        return CreateJsUndefined(env);
    }

    auto context = context_.lock();
    if (context == nullptr) {
        TAG_LOGE(AAFwkTag::UI_EXT, "Context is released");
        ThrowError(env, static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_INTERNAL_ERROR), ERR_MSG_CONTEXT_RELEASED);
        return CreateJsUndefined(env);
    }

    NapiAsyncTask::CompleteCallback complete =
        [weak = context_, want](napi_env env, NapiAsyncTask &task, int32_t status) {
            auto context = weak.lock();
            TAG_LOGD(AAFwkTag::UI_EXT, "OnStartUIAbility begin");
            if (!context) {
                TAG_LOGE(AAFwkTag::UI_EXT, "Context is released");
                task.Reject(env,
                    CreateJsError(env,
                        static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_INTERNAL_ERROR),
                        ERR_MSG_CONTEXT_RELEASED));
                return;
            }
            auto innerErrCode = context->StartUIAbilityByFms(want);
            if (innerErrCode == ERR_OK) {
                task.Resolve(env, CreateJsUndefined(env));
                return;
            }
            auto externalErrCode = FormErrors::GetInstance().QueryExternalErrorCode(innerErrCode);
            auto errorMsg = FormErrors::GetInstance().QueryExternalErrorMessage(innerErrCode, externalErrCode);
            task.Reject(env, CreateJsError(env, externalErrCode, errorMsg));
        };

    napi_value lastParam = (info.argc > ARGC_ONE) ? info.argv[INDEX_ONE] : nullptr;
    napi_value result = nullptr;
    NapiAsyncTask::ScheduleHighQos("JsFormEditExtensionContext OnStartUIAbility",
        env, CreateAsyncTaskWithLastParam(env, lastParam, nullptr, std::move(complete), &result));
    return result;
}

napi_value JsFormEditExtensionContext::OnSetWindowBackgroundColor(napi_env env, NapiCallbackInfo &info)
{
    HILOG_DEBUG("OnSetWindowBackgroundColor begin");
    if (info.argc < ARGC_ONE) {
        ThrowError(env, static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_INVALID_COLOR_VALUE),
            ERR_MSG_INVALID_COLOR_VALUE);
        return CreateJsUndefined(env);
    }
    std::string color;
    if (!ConvertFromJsValue(env, info.argv[INDEX_ZERO], color)) {
        HILOG_ERROR("Parse color failed");
        ThrowError(env, static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_INVALID_COLOR_VALUE),
            ERR_MSG_INVALID_COLOR_VALUE);
        return CreateJsUndefined(env);
    }
    if (!IsValidColorFormat(color)) {
        HILOG_ERROR("Invalid color format:%{public}s", color.c_str());
        ThrowError(env, static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_INVALID_COLOR_VALUE),
            ERR_MSG_INVALID_COLOR_VALUE);
        return CreateJsUndefined(env);
    }
    NapiAsyncTask::CompleteCallback complete =
        [weak = context_, color](napi_env env, NapiAsyncTask &task, int32_t status) {
            HILOG_DEBUG("OnSetWindowBackgroundColor complete begin");
            auto context = weak.lock();
            if (!context) {
                HILOG_ERROR("null context");
                task.Reject(env, CreateJsError(env,
                    static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_IPC_ERROR), ERR_MSG_IPC_ERROR));
                return;
            }

            bool isSuccess = context->SetWindowBackgroundColor(color);
            if (!isSuccess) {
                HILOG_ERROR("SetWindowBackgroundColor failed");
                task.Reject(env, CreateJsError(env,
                    static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_IPC_ERROR), ERR_MSG_IPC_ERROR));
                return;
            }

            task.ResolveWithNoError(env, CreateJsUndefined(env));
        };

    napi_value result = nullptr;
    NapiAsyncTask::ScheduleHighQos("JsFormEditExtensionContext OnSetWindowBackgroundColor", env,
        CreateAsyncTaskWithLastParam(env, nullptr, nullptr, std::move(complete), &result));
    return result;
}
} // namespace AbilityRuntime
} // namespace OHOS
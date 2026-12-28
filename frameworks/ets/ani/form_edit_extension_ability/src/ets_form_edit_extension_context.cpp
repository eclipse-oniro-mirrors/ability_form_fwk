/*
 * Copyright (c) 2025-2026 Huawei Device Co., Ltd.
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

#include "ani_form_error_util.h"
#include "ani_form_common_util.h"
#include "ets_form_edit_extension_context.h"
#include "fms_log_wrapper.h"
#include "ets_ui_extension_context.h"
#include "ets_runtime.h"
#include "ani_common_ability_result.h"
#include "ani_common_util.h"
#include "ani_common_want.h"
#include "form_constants.h"
#include "element_name.h"
#include "ets_error_utils.h"
#include "ets_context_utils.h"
#include "ets_extension_context.h"
#include "form_histogram_utils.h"
#include "event_handler.h"
#include "form_mgr_errors.h"

namespace OHOS {
namespace AbilityRuntime {
namespace {
constexpr const char *FORM_EDIT_EXTENSION_CONTEXT = "application.FormEditExtensionContext.FormEditExtensionContext";
constexpr const char *UI_EXTENSION_CONTEXT_CLEANER_CLASS_NAME = "application.UIExtensionContext.Cleaner";
constexpr const char *AGENT_CLASSNAME_ASYNC_CALLBACK_WRAPPER =
    "application.FormEditExtensionContext.AsyncCallbackWrapper";
constexpr const char *ERR_MSG_INTERNAL_ERROR = "Internal error";
constexpr const char *ERR_MSG_IPC_ERROR = "An IPC connection error happened.";
constexpr bool HISTOGRAM_BOOLEAN_SAMPLE = true;
} // namespace
using namespace OHOS::AppExecFwk;

EtsFormEditExtensionContext* EtsFormEditExtensionContext::GetEtsFormEditExtensionContext(ani_env *env, ani_object obj)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return nullptr;
    }

    EtsFormEditExtensionContext *etsContext = nullptr;
    ani_status status = ANI_ERROR;
    ani_long etsContextLong = 0;
    if ((status = env->Object_GetFieldByName_Long(obj, "nativeExtensionContext", &etsContextLong)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]status:%{public}d", __FUNCTION__, status);
        return nullptr;
    }
    etsContext = reinterpret_cast<EtsFormEditExtensionContext *>(etsContextLong);
    if (etsContext == nullptr) {
        HILOG_ERROR("etsContext null");
        return nullptr;
    }
    return etsContext;
}

ani_object EtsFormEditExtensionContext::CreateEtsFormEditExtensionContext(
    ani_env *env, std::shared_ptr<FormEditExtensionContext> context)
{
    HILOG_DEBUG("[%{public}s]called", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return nullptr;
    }

    if (context == nullptr) {
        HILOG_ERROR("null context");
        return nullptr;
    }

    ani_class cls = nullptr;
    ani_status status = ANI_ERROR;
    ani_method method = nullptr;
    ani_object contextObj = nullptr;
    if ((status = env->FindClass(FORM_EDIT_EXTENSION_CONTEXT, &cls)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]status:%{public}d", __FUNCTION__, status);
        return nullptr;
    }
    if ((status = env->Class_FindMethod(cls, "<ctor>", "l:", &method)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]status:%{public}d", __FUNCTION__, status);
        return nullptr;
    }
    std::unique_ptr<EtsFormEditExtensionContext> etsContext = std::make_unique<EtsFormEditExtensionContext>(context);
    ani_long nativePtr = reinterpret_cast<ani_long>(etsContext.release());
    if ((status = env->Object_New(cls, method, &contextObj, nativePtr)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]status:%{public}d", __FUNCTION__, status);
        // Do not delete nativePtr here: the constructor may already have run and registered
        // it with the finalizer, which would free it again.
        return nullptr;
    }

    std::array functions = {
        ani_native_function { "nativeStartSecondPage", nullptr,
            reinterpret_cast<void *>(EtsFormEditExtensionContext::StartSecondPage) },
        ani_native_function { "nativeStartUIAbility", nullptr,
            reinterpret_cast<void *>(EtsFormEditExtensionContext::StartUIAbility) },
        ani_native_function { "nativeSetWindowBackgroundColor", "C{std.core.String}:",
            reinterpret_cast<void *>(EtsFormEditExtensionContext::SetWindowBackgroundColor) },
    };
    if ((status = env->Class_BindNativeMethods(cls, functions.data(), functions.size())) != ANI_OK
        && status != ANI_ALREADY_BINDED) {
        HILOG_ERROR("[%{public}s]status:%{public}d", __FUNCTION__, status);
        return nullptr;
    }

    auto workContext = new (std::nothrow)
        std::weak_ptr<AbilityRuntime::UIExtensionContext>(context);
    if (workContext == nullptr) {
        HILOG_ERROR("null workContext");
        return nullptr;
    }
    if (!ContextUtil::SetNativeContextLong(env, contextObj, (ani_long)workContext)) {
        HILOG_ERROR("SetNativeContextLong failed");
        delete workContext;
        return nullptr;
    }
    if (!EtsFormEditExtensionContext::BindNativePtrCleaner(env)) {
        HILOG_ERROR("[%{public}s]status:%{public}d", __FUNCTION__, status);
        delete workContext;
        return nullptr;
    }
    OHOS::AbilityRuntime::ContextUtil::CreateEtsBaseContext(env, cls, contextObj, context);
    OHOS::AbilityRuntime::CreateEtsExtensionContext(env, cls, contextObj, context, context->GetAbilityInfo());
    ani_ref *contextGlobalRef = new (std::nothrow) ani_ref;
    if (contextGlobalRef == nullptr) {
        HILOG_ERROR("new contextGlobalRef failed");
        delete workContext;
        return nullptr;
    }
    if ((status = env->GlobalReference_Create(contextObj, contextGlobalRef)) != ANI_OK) {
        HILOG_ERROR("GlobalReference_Create failed status:%{public}d", status);
        delete contextGlobalRef;
        delete workContext;
        return nullptr;
    }
    context->Bind(contextGlobalRef);
    return contextObj;
}

bool EtsFormEditExtensionContext::BindNativePtrCleaner(ani_env *env)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]nullptr env", __FUNCTION__);
        return false;
    }
    ani_class cleanerCls;
    ani_status status = env->FindClass(UI_EXTENSION_CONTEXT_CLEANER_CLASS_NAME, &cleanerCls);
    if (ANI_OK != status) {
        HILOG_ERROR("Not found Cleaner.status:%{public}d", status);
        return false;
    }
    std::array methods = {
        ani_native_function { "clean", nullptr, reinterpret_cast<void *>(EtsFormEditExtensionContext::Clean) },
    };
    if ((status = env->Class_BindNativeMethods(cleanerCls, methods.data(), methods.size())) != ANI_OK
        && status != ANI_ALREADY_BINDED) {
        HILOG_ERROR("[%{public}s]status:%{public}d", __FUNCTION__, status);
        return false;
    }
    return true;
}

void EtsFormEditExtensionContext::Clean(ani_env *env, ani_object object)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]nullptr env", __FUNCTION__);
        return;
    }

    ani_long ptr = 0;
    if (ANI_OK != env->Object_GetFieldByName_Long(object, "nativeExtensionContext", &ptr)) {
        return;
    }

    if (ptr != 0) {
        delete reinterpret_cast<EtsFormEditExtensionContext*>(ptr);
        ptr = 0;
    }
}

void EtsFormEditExtensionContext::StartSecondPage(ani_env *env, ani_object aniObj,
    ani_object aniWant, ani_object callback)
{
    FormHistogramUtils::ReportHistogramBoolean(
        "Form.EditExtensionContext.startSecondPage", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_INFO("[%{public}s]called", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return;
    }

    auto etsContext = GetEtsFormEditExtensionContext(env, aniObj);
    if (etsContext == nullptr) {
        HILOG_ERROR("[%{public}s]null etsContext", __FUNCTION__);
        return;
    }
    etsContext->OnStartSecondPage(env, aniWant, callback);
    return;
}

void EtsFormEditExtensionContext::OnStartSecondPage(ani_env *env, ani_object aniWant, ani_object callback)
{
    HILOG_INFO("[%{public}s]called", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return;
    }

    if (context_.lock() == nullptr) {
        HILOG_ERROR("[%{public}s]Context is released", __FUNCTION__);
        EtsErrorUtil::ThrowError(env,
            static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_INTERNAL_ERROR), ERR_MSG_INTERNAL_ERROR);
        return;
    }
    AAFwk::Want want;
    AppExecFwk::UnwrapWant(env, aniWant, want);

    auto contextPtr = context_.lock();
    if (!contextPtr) {
        HILOG_ERROR("[%{public}s]Context is released", __FUNCTION__);
        AsyncCallback(env, callback,
            EtsFormErrorUtil::CreateError(env, static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_INTERNAL_ERROR)),
            nullptr);
        return;
    }
    ErrCode errCode = contextPtr->OpenFormEditSecondPage(want);
    int resultCode = 0;
    ani_object abilityResult = AppExecFwk::WrapAbilityResult(env, resultCode, want);
    if (abilityResult == nullptr) {
        HILOG_ERROR("[%{public}s]Wrap abilityResult failed", __FUNCTION__);
        AsyncCallback(env, callback,
            EtsFormErrorUtil::CreateError(env, static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_INTERNAL_ERROR)),
            nullptr);
        return;
    }
    AsyncCallback(env, callback, EtsFormErrorUtil::CreateError(env, errCode),
        abilityResult);
    return;
}

void EtsFormEditExtensionContext::StartUIAbility(ani_env *env, ani_object aniObj,
    ani_object aniWant, ani_object callback)
{
    HILOG_INFO("[%{public}s]called", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return;
    }

    auto etsContext = GetEtsFormEditExtensionContext(env, aniObj);
    if (etsContext == nullptr) {
        HILOG_ERROR("[%{public}s]null etsContext", __FUNCTION__);
        return;
    }
    etsContext->OnStartUIAbility(env, aniWant, callback);
}

void EtsFormEditExtensionContext::OnStartUIAbility(ani_env *env, ani_object aniWant, ani_object callback)
{
    HILOG_INFO("[%{public}s]called", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return;
    }

    if (context_.lock() == nullptr) {
        HILOG_ERROR("[%{public}s]Context is released", __FUNCTION__);
        EtsErrorUtil::ThrowError(env,
            static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_INTERNAL_ERROR), ERR_MSG_INTERNAL_ERROR);
        return;
    }
    AAFwk::Want want;
    AppExecFwk::UnwrapWant(env, aniWant, want);

    auto contextPtr = context_.lock();
    if (!contextPtr) {
        HILOG_ERROR("[%{public}s]Context is released", __FUNCTION__);
        AsyncCallback(env, callback,
            EtsFormErrorUtil::CreateError(env, static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_INTERNAL_ERROR)),
            nullptr);
        return;
    }
    ErrCode errCode = contextPtr->StartUIAbilityByFms(want);
    int resultCode = 0;
    ani_object abilityResult = AppExecFwk::WrapAbilityResult(env, resultCode, want);
    if (abilityResult == nullptr) {
        HILOG_ERROR("[%{public}s]Wrap abilityResult failed", __FUNCTION__);
        AsyncCallback(env, callback,
            EtsFormErrorUtil::CreateError(env, static_cast<int32_t>(FormEditErrorCode::ERROR_CODE_INTERNAL_ERROR)),
            nullptr);
        return;
    }
    AsyncCallback(env, callback, EtsFormErrorUtil::CreateErrorByInternalErrorCode(env, errCode),
        abilityResult);
    return;
}

bool EtsFormEditExtensionContext::AsyncCallback(ani_env *env, ani_object call, ani_object error, ani_object result)
{
    // Use the unified implementation from EtsFormErrorUtil
    return FormAniUtil::AsyncCallback(env, AGENT_CLASSNAME_ASYNC_CALLBACK_WRAPPER, call, error, result);
}

void EtsFormEditExtensionContext::SetWindowBackgroundColor(ani_env *env, ani_object aniObj, ani_string color)
{
    HILOG_INFO("[%{public}s]called", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]errorCode: %{public}d, errorMsg: %{public}s: null env",
            __FUNCTION__, static_cast<int32_t>(ERR_FORM_EXTERNAL_IPC_ERROR), ERR_MSG_IPC_ERROR);
        EtsErrorUtil::ThrowError(env, static_cast<int32_t>(ERR_FORM_EXTERNAL_IPC_ERROR), ERR_MSG_IPC_ERROR);
        return;
    }

    auto etsContext = GetEtsFormEditExtensionContext(env, aniObj);
    if (etsContext == nullptr) {
        HILOG_ERROR("[%{public}s]errorCode: %{public}d, errorMsg: %{public}s: null etsContext",
            __FUNCTION__, static_cast<int32_t>(ERR_FORM_EXTERNAL_IPC_ERROR), ERR_MSG_IPC_ERROR);
        EtsErrorUtil::ThrowError(env, static_cast<int32_t>(ERR_FORM_EXTERNAL_IPC_ERROR), ERR_MSG_IPC_ERROR);
        return;
    }
    std::string colorStr = FormAniUtil::AniStringToStdString(env, color);
    etsContext->OnSetWindowBackgroundColor(env, colorStr);
}

void EtsFormEditExtensionContext::OnSetWindowBackgroundColor(ani_env *env, const std::string &color)
{
    HILOG_INFO("[%{public}s]called", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]errorCode: %{public}d, errorMsg: %{public}s: null env",
            __FUNCTION__, static_cast<int32_t>(ERR_FORM_EXTERNAL_IPC_ERROR), ERR_MSG_IPC_ERROR);
        EtsErrorUtil::ThrowError(env, static_cast<int32_t>(ERR_FORM_EXTERNAL_IPC_ERROR), ERR_MSG_IPC_ERROR);
        return;
    }
    auto contextPtr = context_.lock();
    if (!contextPtr) {
        HILOG_ERROR("[%{public}s]errorCode: %{public}d, errorMsg: %{public}s: Context is released",
            __FUNCTION__, static_cast<int32_t>(ERR_FORM_EXTERNAL_IPC_ERROR), ERR_MSG_IPC_ERROR);
        EtsErrorUtil::ThrowError(env, static_cast<int32_t>(ERR_FORM_EXTERNAL_IPC_ERROR), ERR_MSG_IPC_ERROR);
        return;
    }
    auto runner = AppExecFwk::EventRunner::GetMainEventRunner();
    if (runner == nullptr) {
        HILOG_ERROR("errorCode: %{public}d, errorMsg: %{public}s: GetMainEventRunner returned nullptr",
            static_cast<int32_t>(ERR_FORM_EXTERNAL_IPC_ERROR), ERR_MSG_IPC_ERROR);
        EtsErrorUtil::ThrowError(env, static_cast<int32_t>(ERR_FORM_EXTERNAL_IPC_ERROR), ERR_MSG_IPC_ERROR);
        return;
    }
    auto mainHandler = std::make_shared<AppExecFwk::EventHandler>(runner);
    bool isSuccess = false;
    std::function<void()> executeFunc = [contextPtr, color, &isSuccess]() {
        isSuccess = contextPtr->SetWindowBackgroundColor(color);
    };
    mainHandler->PostSyncTask(executeFunc, "EtsFormEditExtensionContext::OnSetWindowBackgroundColor");
    if (!isSuccess) {
        HILOG_ERROR("errorCode: %{public}d, errorMsg: %{public}s: SetWindowBackgroundColor failed",
            static_cast<int32_t>(ERR_FORM_EXTERNAL_IPC_ERROR), ERR_MSG_IPC_ERROR);
        EtsErrorUtil::ThrowError(env, static_cast<int32_t>(ERR_FORM_EXTERNAL_IPC_ERROR), ERR_MSG_IPC_ERROR);
    }
}
} // namespace AbilityRuntime
} // namespace OHOS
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


#include "fms_log_wrapper.h"
#include "form_mgr.h"
#include "form_mgr_errors.h"
#include "form_error_catalog.h"

using namespace OHOS;
using namespace OHOS::AAFwk;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace AbilityRuntime {
namespace {
constexpr const char *BUSINESS_ERROR_CLASS = "@ohos.base.BusinessError";
constexpr const char *ERROR_CLASS_NAME = "escompat.Error";

std::string CreateParamTypeErrorMessage(const std::string &paramName, const std::string &type)
{
    return FormErrorCatalog::CreateTypeErrorMessage(paramName, type);
}

bool Throw(ani_env *env, int32_t errCode, const std::string &errMessage)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return false;
    }
    ani_object err = EtsFormErrorUtil::CreateError(env, errCode, errMessage);
    if (err == nullptr) {
        HILOG_ERROR("null err");
        return false;
    }
    env->ThrowError(static_cast<ani_error>(err));
    return true;
}

ani_object WrapError(ani_env *env, const std::string &msg)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return nullptr;
    }
    ani_status status = ANI_ERROR;
    ani_string aniMsg = nullptr;
    if ((status = env->String_NewUTF8(msg.c_str(), msg.size(), &aniMsg)) != ANI_OK) {
        HILOG_ERROR("String_NewUTF8 failed %{public}d", status);
        return nullptr;
    }
    ani_ref undefRef;
    if ((status = env->GetUndefined(&undefRef)) != ANI_OK) {
        HILOG_ERROR("GetUndefined failed %{public}d", status);
        return nullptr;
    }
    ani_class cls = nullptr;
    if ((status = env->FindClass(ERROR_CLASS_NAME, &cls)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]FindClass failed %{public}d", __FUNCTION__, status);
        return nullptr;
    }
    ani_method method = nullptr;
    if ((status = env->Class_FindMethod(cls, "<ctor>", "C{std.core.String}C{escompat.ErrorOptions}:", &method)) !=
        ANI_OK) {
        HILOG_ERROR("[%{public}s]Class_FindMethod failed %{public}d", __FUNCTION__, status);
        return nullptr;
    }
    ani_object obj = nullptr;
    if ((status = env->Object_New(cls, method, &obj, aniMsg, undefRef)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]Object_New failed %{public}d", __FUNCTION__, status);
        return nullptr;
    }
    return obj;
}
} // anonymous namespace

bool EtsFormErrorUtil::ThrowParamError(ani_env *env, const std::string &extraMessage)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return false;
    }
    std::string errorMessage = "Parameter error. " + extraMessage;
    return Throw(env, ERR_FORM_EXTERNAL_PARAM_INVALID, errorMessage);
}

bool EtsFormErrorUtil::ThrowByInternalErrorCode(ani_env *env, int32_t internalErrorCode)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return false;
    }
    int32_t externalErrorCode = 0;
    std::string externalErrorMessage;
    FormMgr::GetInstance().GetExternalError(internalErrorCode, externalErrorCode, externalErrorMessage);
    return Throw(env, externalErrorCode, externalErrorMessage);
}

bool EtsFormErrorUtil::ThrowByExternalErrorCode(ani_env *env, int32_t externalErrorCode)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return false;
    }
    std::string externalErrorMessage = FormMgr::GetInstance().GetErrorMsgByExternalErrorCode(externalErrorCode);
    return Throw(env, externalErrorCode, externalErrorMessage);
}

bool EtsFormErrorUtil::ThrowParamTypeError(ani_env *env, const std::string &paramName, const std::string &type)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return false;
    }
    return Throw(env, ERR_FORM_EXTERNAL_PARAM_INVALID, CreateParamTypeErrorMessage(paramName, type));
}

ani_object EtsFormErrorUtil::CreateErrorByInternalErrorCode(ani_env *env, int32_t internalErrorCode)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return nullptr;
    }
    int32_t externalErrorCode = 0;
    std::string externalErrorMessage;
    FormMgr::GetInstance().GetExternalError(internalErrorCode, externalErrorCode, externalErrorMessage);
    return CreateError(env, externalErrorCode, externalErrorMessage);
}

ani_object EtsFormErrorUtil::CreateError(ani_env *env, ani_int code, const std::string &msg)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return nullptr;
    }
    ani_status status = ANI_ERROR;
    ani_class cls = nullptr;
    if ((status = env->FindClass(BUSINESS_ERROR_CLASS, &cls)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]FindClass failed %{public}d", __FUNCTION__, status);
        return nullptr;
    }
    ani_method method = nullptr;
    if ((status = env->Class_FindMethod(cls, "<ctor>", "iC{escompat.Error}:", &method)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]Class_FindMethod failed %{public}d", __FUNCTION__, status);
        return nullptr;
    }
    ani_object error = WrapError(env, msg);
    if (error == nullptr) {
        HILOG_ERROR("error nulll");
        return nullptr;
    }
    ani_object obj = nullptr;
    if ((status = env->Object_New(cls, method, &obj, code, error)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]Object_New failed %{public}d", __FUNCTION__, status);
        return nullptr;
    }
    return obj;
}

ani_object EtsFormErrorUtil::CreateError(ani_env *env, const ErrCode &err)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return nullptr;
    }
    return CreateError(env, static_cast<int32_t>(err), FormErrorCatalog::GetLegacyErrorMsg(err));
}

} // namespace AbilityRuntime
} // namespace OHOS

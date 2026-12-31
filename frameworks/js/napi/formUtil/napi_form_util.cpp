/*
 * Copyright (c) 2021-2026 Huawei Device Co., Ltd.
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

#include "napi_form_util.h"

#include "form_info_fields.h"
#include "form_instance_fields.h"
#include "running_form_info_fields.h"

#include <memory>
#include <cerrno>
#include <cstdlib>
#include <vector>

#include "fms_log_wrapper.h"
#include "form_error_catalog.h"
#include "form_value_marshaller.h"
#include "form_param_validator.h"
#include "form_mgr.h"
#include "form_mgr_errors.h"
#include "napi/native_api.h"
#include "napi/native_node_api.h"
#include "running_form_info.h"

using namespace OHOS;
using namespace OHOS::AAFwk;
using namespace OHOS::AppExecFwk;
namespace OHOS {
namespace AppExecFwk {
struct NapiFormInfoHooks {
    static void HookFormInfoType(Writer &w, const FormInfo &fi, const char *key);
    static void HookFormInfoCustomizeData(Writer &w, const FormInfo &fi, const char *key);
    static void HookFormInfoFunInteractionParams(Writer &w, const FormInfo &fi, const char *key);
    static void HookFormInfoSceneAnimationParams(Writer &w, const FormInfo &fi, const char *key);
    static void HookFormInfoPreviewImages(Writer &w, const FormInfo &fi, const char *key);
    static void HookSceneAnimationTriggerTypes(Writer &w, const FormSceneAnimationParams &p, const char *key);
};
} // namespace AppExecFwk
} // namespace OHOS

namespace OHOS {
namespace AbilityRuntime {

static_assert(ERR_COMMON == AppExecFwk::ERR_COMMON, "ERR_COMMON mismatch");
static_assert(ERR_PERMISSION_DENY == AppExecFwk::ERR_PERMISSION_DENY, "ERR_PERMISSION_DENY mismatch");
static_assert(ERR_GET_INFO_FAILED == AppExecFwk::ERR_GET_INFO_FAILED, "ERR_GET_INFO_FAILED mismatch");
static_assert(ERR_GET_BUNDLE_FAILED == AppExecFwk::ERR_GET_BUNDLE_FAILED, "ERR_GET_BUNDLE_FAILED mismatch");
static_assert(ERR_GET_LAYOUT_FAILED == AppExecFwk::ERR_GET_LAYOUT_FAILED, "ERR_GET_LAYOUT_FAILED mismatch");
static_assert(ERR_ADD_INVALID_PARAM == AppExecFwk::ERR_ADD_INVALID_PARAM, "ERR_ADD_INVALID_PARAM mismatch");
static_assert(ERR_CFG_NOT_MATCH_ID == AppExecFwk::ERR_CFG_NOT_MATCH_ID, "ERR_CFG_NOT_MATCH_ID mismatch");
static_assert(ERR_NOT_EXIST_ID == AppExecFwk::ERR_NOT_EXIST_ID, "ERR_NOT_EXIST_ID mismatch");
static_assert(ERR_BIND_PROVIDER_FAILED == AppExecFwk::ERR_BIND_PROVIDER_FAILED, "ERR_BIND_PROVIDER_FAILED mismatch");
static_assert(ERR_MAX_SYSTEM_FORMS == AppExecFwk::ERR_MAX_SYSTEM_FORMS, "ERR_MAX_SYSTEM_FORMS mismatch");
static_assert(ERR_MAX_INSTANCES_PER_FORM == AppExecFwk::ERR_MAX_INSTANCES_PER_FORM,
    "ERR_MAX_INSTANCES_PER_FORM mismatch");
static_assert(ERR_OPERATION_FORM_NOT_SELF == AppExecFwk::ERR_OPERATION_FORM_NOT_SELF,
    "ERR_OPERATION_FORM_NOT_SELF mismatch");
static_assert(ERR_PROVIDER_DEL_FAIL == AppExecFwk::ERR_PROVIDER_DEL_FAIL, "ERR_PROVIDER_DEL_FAIL mismatch");
static_assert(ERR_MAX_FORMS_PER_CLIENT == AppExecFwk::ERR_MAX_FORMS_PER_CLIENT, "ERR_MAX_FORMS_PER_CLIENT mismatch");
static_assert(ERR_MAX_SYSTEM_TEMP_FORMS == AppExecFwk::ERR_MAX_SYSTEM_TEMP_FORMS, "ERR_MAX_SYSTEM_TEMP_FORMS mismatch");
static_assert(ERR_FORM_NO_SUCH_MODULE == AppExecFwk::ERR_FORM_NO_SUCH_MODULE, "ERR_FORM_NO_SUCH_MODULE mismatch");
static_assert(ERR_FORM_NO_SUCH_ABILITY == AppExecFwk::ERR_FORM_NO_SUCH_ABILITY, "ERR_FORM_NO_SUCH_ABILITY mismatch");
static_assert(ERR_FORM_NO_SUCH_DIMENSION == AppExecFwk::ERR_FORM_NO_SUCH_DIMENSION,
    "ERR_FORM_NO_SUCH_DIMENSION mismatch");
static_assert(ERR_FORM_FA_NOT_INSTALLED == AppExecFwk::ERR_FORM_FA_NOT_INSTALLED, "ERR_FORM_FA_NOT_INSTALLED mismatch");
static_assert(ERR_SYSTEM_RESPONSES_FAILED == AppExecFwk::ERR_SYSTEM_RESPONSES_FAILED,
    "ERR_SYSTEM_RESPONSES_FAILED mismatch");
static_assert(ERR_FORM_DUPLICATE_ADDED == AppExecFwk::ERR_FORM_DUPLICATE_ADDED, "ERR_FORM_DUPLICATE_ADDED mismatch");
static_assert(ERR_IN_RECOVERY == AppExecFwk::ERR_IN_RECOVERY, "ERR_IN_RECOVERY mismatch");
static_assert(ERR_DISTRIBUTED_SCHEDULE_FAILED == AppExecFwk::ERR_DISTRIBUTED_SCHEDULE_FAILED,
    "ERR_DISTRIBUTED_SCHEDULE_FAILED mismatch");

// NAPI-side concrete Writer for FormValueMarshaller; private to this library.
class NapiFormUtilWriter : public AppExecFwk::Writer {
public:
    NapiFormUtilWriter(napi_env env, napi_value target);
    ~NapiFormUtilWriter() override = default;

    AppExecFwk::WriterSide Side() const override;
    void SetString(const char *key, const std::string &value) override;
    void SetInt32(const char *key, int32_t value) override;
    void SetDouble(const char *key, double value) override;
    void SetBool(const char *key, bool value) override;
    void SetBoolBoxed(const char *key, bool value) override;
    void SetArrayInt32(const char *key, const std::vector<int32_t> &value) override;
    void SetEnumRef(const char *key, int32_t rawEnum, const char *enumName) override;

    // Accessors for table-driven hooks that need env/target directly.
    napi_env Env() const { return env_; }
    napi_value Target() const { return target_; }

private:
    napi_env env_;
    napi_value target_;
};

bool NapiFormUtil::Throw(napi_env env, int32_t errCode, const std::string &errMessage)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return false;
    }
    napi_value error = CreateJsError(env, errCode, errMessage);
    if (error == nullptr) {
        HILOG_ERROR("CreateJsError failed");
        return false;
    }
    napi_throw(env, error);
    return true;
}

bool NapiFormUtil::ThrowByInternalErrorCode(napi_env env, int32_t internalErrorCode)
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

bool NapiFormUtil::ThrowByExternalErrorCode(napi_env env, int32_t externalErrorCode)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return false;
    }
    std::string externalErrorMessage = FormMgr::GetInstance().GetErrorMsgByExternalErrorCode(externalErrorCode);
    return Throw(env, externalErrorCode, externalErrorMessage);
}

napi_value NapiFormUtil::CreateErrorByInternalErrorCode(napi_env env, int32_t internalErrorCode)
{
    int32_t externalErrorCode = 0;
    std::string externalErrorMessage;
    FormMgr::GetInstance().GetExternalError(internalErrorCode, externalErrorCode, externalErrorMessage);
    return CreateJsError(env, externalErrorCode, externalErrorMessage);
}

napi_value NapiFormUtil::CreateErrorByExternalErrorCode(napi_env env, int32_t externalErrorCode)
{
    std::string externalErrorMessage = FormMgr::GetInstance().GetErrorMsgByExternalErrorCode(externalErrorCode);
    return CreateJsError(env, externalErrorCode, externalErrorMessage);
}

int32_t NapiFormUtil::NormalizeIpcErrorCode(int32_t errCode)
{
    // Keep d.ts-declared permission denials; other transport failures converge to
    // TEMPLATE_FORM_IPC_CONNECTION_FAILED, which maps to the declared 16500050.
    if (errCode == ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS ||
        errCode == ERR_APPEXECFWK_FORM_PERMISSION_DENY ||
        errCode == ERR_APPEXECFWK_FORM_PERMISSION_DENY_BUNDLE) {
        return errCode;
    }
    return ERR_APPEXECFWK_TEMPLATE_FORM_IPC_CONNECTION_FAILED;
}

bool NapiFormUtil::ThrowParamTypeError(napi_env env, const std::string &paramName, const std::string &type)
{
    return Throw(env, ERR_FORM_EXTERNAL_PARAM_INVALID, CreateParamTypeErrorMessage(paramName, type));
}

bool NapiFormUtil::ThrowParamNumError(napi_env env, const std::string &gotNum, const std::string &expectedNum)
{
    std::string errorMessage = "Parameter error. Got " + gotNum + ", expected " + expectedNum;
    return Throw(env, ERR_FORM_EXTERNAL_PARAM_INVALID, errorMessage);
}

bool NapiFormUtil::ThrowParamError(napi_env env, const std::string &extraMessage)
{
    std::string errorMessage = "Parameter error. " + extraMessage;
    return Throw(env, ERR_FORM_EXTERNAL_PARAM_INVALID, errorMessage);
}

std::string NapiFormUtil::CreateParamTypeErrorMessage(const std::string &paramName, const std::string &type)
{
    return FormErrorCatalog::CreateTypeErrorMessage(paramName, type);
}

// Legacy formhost_napi / formprovider_napi helpers; error mapping delegates to
// FormErrorCatalog (single source of truth); the rest is byte-frozen.
namespace {
constexpr int CALLBACK_FLG = 1;
constexpr size_t ARGS_SIZE_TWO = 2;
constexpr int REF_COUNT = 1;
}

std::string QueryRetMsg(int32_t errorCode)
{
    return FormErrorCatalog::GetLegacyErrorMsg(errorCode);
}

int32_t QueryRetCode(int32_t innerErrorCode)
{
    return FormErrorCatalog::MapInternalToExternal(innerErrorCode);
}

napi_value NapiGetResult(napi_env env, int iResult)
{
    napi_value result;
    NAPI_CALL(env, napi_create_int32(env, iResult, &result));
    return result;
}

void InnerCreateCallbackRetMsg(napi_env env, int32_t code, napi_value (&result)[CALLBACK_RETURN_MSG_SIZE])
{
    HILOG_DEBUG("[%{public}s]code:%{public}d", __FUNCTION__, code);
    napi_value error = nullptr;
    if (napi_create_object(env, &error) != napi_ok || error == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_object failed", __FUNCTION__);
        napi_get_undefined(env, &result[0]);
        napi_get_undefined(env, &result[1]);
        return;
    }

    auto retCode = QueryRetCode(code);
    auto retMsg = QueryRetMsg(retCode);

    napi_value errCode = nullptr;
    napi_create_int32(env, retCode, &errCode);
    napi_set_named_property(env, error, "code", errCode);

    napi_value errMsg = nullptr;
    napi_create_string_utf8(env, retMsg.c_str(), NAPI_AUTO_LENGTH, &errMsg);
    napi_set_named_property(env, error, "message", errMsg);

    result[0] = error;
    napi_get_undefined(env, &result[1]);
    HILOG_DEBUG("[%{public}s]end", __FUNCTION__);
}

void InnerCreatePromiseRetMsg(napi_env env, int32_t code, napi_value* result)
{
    HILOG_DEBUG("[%{public}s]code:%{public}d", __FUNCTION__, code);
    if (code == ERR_OK) {
        napi_get_undefined(env, result);
        return;
    }
    napi_value errInfo = nullptr;
    if (napi_create_object(env, &errInfo) != napi_ok || errInfo == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_object failed", __FUNCTION__);
        napi_get_undefined(env, result);
        return;
    }

    auto retCode = QueryRetCode(code);
    auto retMsg = QueryRetMsg(retCode);

    napi_value errCode = nullptr;
    napi_create_int32(env, retCode, &errCode);
    napi_set_named_property(env, errInfo, "code", errCode);

    napi_value errMsg = nullptr;
    napi_create_string_utf8(env, retMsg.c_str(), NAPI_AUTO_LENGTH, &errMsg);
    napi_set_named_property(env, errInfo, "message", errMsg);

    *result = errInfo;
    HILOG_DEBUG("[%{public}s]end", __FUNCTION__);
}

napi_value RetErrMsg(AsyncErrMsgCallbackInfo* asyncCallbackInfo)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (asyncCallbackInfo == nullptr) {
        HILOG_ERROR("null asyncCallback");
        return nullptr;
    }
    if (asyncCallbackInfo->type == CALLBACK_FLG) {
        return RetErrMsgForCallback(asyncCallbackInfo);
    }
    return RetErrMsgForPromise(asyncCallbackInfo);
}

napi_value RetErrMsgForCallback(AsyncErrMsgCallbackInfo *rawCallbackInfo)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);

    // Take ownership so all failure paths below release automatically.
    std::unique_ptr<AsyncErrMsgCallbackInfo> asyncCallbackInfo(rawCallbackInfo);

    napi_env env = asyncCallbackInfo->env;
    napi_value value = asyncCallbackInfo->callbackValue;

    // Check the value type of the arguments
    napi_valuetype valueType = napi_undefined;
    NAPI_CALL(env, napi_typeof(env, value, &valueType));
    NAPI_ASSERT(env, valueType == napi_function, "The arguments[1] type of deleteForm is incorrect,\
        expected type is function.");

    napi_create_reference(env, value, REF_COUNT, &asyncCallbackInfo->callback);

    napi_value resourceName;
    napi_create_string_latin1(env, __func__, NAPI_AUTO_LENGTH, &resourceName);
    napi_create_async_work(
        env, nullptr, resourceName,
        [](napi_env env, void *data) {},
        [](napi_env env, napi_status status, void *data) {
            // Take ownership of the object transferred by RetErrMsgForCallback.
            std::unique_ptr<AsyncErrMsgCallbackInfo> callbackInfo(static_cast<AsyncErrMsgCallbackInfo*>(data));
            HILOG_INFO("complete");
            if (callbackInfo->callback != nullptr) {
                napi_value callback;
                napi_value undefined;
                napi_value result[ARGS_SIZE_TWO] = {0};
                InnerCreateCallbackRetMsg(env, callbackInfo->code, result);
                napi_get_undefined(env, &undefined);
                napi_get_reference_value(env, callbackInfo->callback, &callback);
                napi_value callResult;
                napi_call_function(env, undefined, callback, ARGS_SIZE_TWO, result, &callResult);
                napi_delete_reference(env, callbackInfo->callback);
            }
            if (callbackInfo->asyncWork != nullptr) {
                napi_delete_async_work(env, callbackInfo->asyncWork);
            }
        },
        asyncCallbackInfo.get(), &asyncCallbackInfo->asyncWork);
    napi_status status = napi_queue_async_work_with_qos(env, asyncCallbackInfo->asyncWork, napi_qos_default);
    if (status != napi_ok) {
        HILOG_ERROR("[%{public}s]async work failed", __FUNCTION__);
        if (asyncCallbackInfo->asyncWork != nullptr) {
            napi_delete_async_work(env, asyncCallbackInfo->asyncWork);
        }
        if (asyncCallbackInfo->callback != nullptr) {
            napi_delete_reference(env, asyncCallbackInfo->callback);
        }
        return nullptr;
    }
    // Transfer ownership to the complete callback, which always runs after queue succeeds.
    asyncCallbackInfo.release();
    return NapiGetResult(env, 1);
}

napi_value RetErrMsgForPromise(AsyncErrMsgCallbackInfo* asyncCallbackInfo)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);

    napi_env env = asyncCallbackInfo->env;
    napi_deferred deferred;
    napi_value promise;
    if (napi_create_promise(env, &deferred, &promise) != napi_ok) {
        HILOG_ERROR("[%{public}s]create promise failed", __FUNCTION__);
        delete asyncCallbackInfo;
        GET_AND_THROW_LAST_ERROR(env);
        return nullptr;
    }
    asyncCallbackInfo->deferred = deferred;

    napi_value resourceName;
    napi_create_string_latin1(env, __func__, NAPI_AUTO_LENGTH, &resourceName);
    napi_create_async_work(
        env,
        nullptr,
        resourceName,
        [](napi_env env, void *data) {},
        [](napi_env env, napi_status status, void *data) {
            HILOG_INFO("promise complete");
            AsyncErrMsgCallbackInfo *callbackInfo = static_cast<AsyncErrMsgCallbackInfo*>(data);
            napi_value result;
            InnerCreatePromiseRetMsg(env, callbackInfo->code, &result);
            napi_reject_deferred(env, callbackInfo->deferred, result);
            if (callbackInfo->asyncWork != nullptr) {
                napi_delete_async_work(env, callbackInfo->asyncWork);
            }
            delete callbackInfo;
        },
        static_cast<void *>(asyncCallbackInfo),
        &asyncCallbackInfo->asyncWork);
    napi_status status = napi_queue_async_work_with_qos(env, asyncCallbackInfo->asyncWork, napi_qos_default);
    if (status != napi_ok) {
        HILOG_ERROR("[%{public}s]async work failed", __FUNCTION__);
        if (asyncCallbackInfo->asyncWork != nullptr) {
            napi_delete_async_work(env, asyncCallbackInfo->asyncWork);
        }
        delete asyncCallbackInfo;
        return nullptr;
    }
    return promise;
}

AsyncErrMsgCallbackInfo *InitErrMsg(napi_env env, int32_t code, int32_t type, napi_value callbackValue)
{
    auto *asyncErrorInfo = new (std::nothrow) AsyncErrMsgCallbackInfo {
        .env = env,
        .asyncWork = nullptr,
        .deferred = nullptr,
        .callback = nullptr,
        .callbackValue = callbackValue,
        .code = code,
        .type = type
    };
    return asyncErrorInfo;
}

void NapiFormUtil::RejectCurrentTask(napi_env env, NapiAsyncTask &task, int32_t errCode)
{
    if (errCode == ERR_OK) {
        return;
    }
    auto code = QueryRetCode(errCode);
    task.Reject(env, CreateJsError(env, code, QueryRetMsg(code)));
}

void NapiFormUtil::CompleteAsyncInlineResult(napi_env env, NapiAsyncTask &task, int32_t ret, napi_value result)
{
    if (ret == 0) {
        if (result == nullptr) {
            // Builder failed (OOM-level); reject as ERR_APPEXECFWK_FORM_COMMON_CODE
            // (external ERR_FORM_EXTERNAL_FUNCTIONAL_ERROR).
            task.Reject(env, CreateErrorByInternalErrorCode(env,
                static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE)));
        } else {
            task.ResolveWithNoError(env, result);
        }
    } else {
        task.Reject(env, CreateErrorByInternalErrorCode(env, ret));
    }
}

napi_value NapiFormUtil::ScheduleAsyncInline(const char *scheduleTag, napi_env env, napi_value lastParam,
    NapiAsyncTask::CompleteCallback complete)
{
    napi_value result = nullptr;
    NapiAsyncTask::ScheduleWithDefaultQos(scheduleTag,
        env, CreateAsyncTaskWithLastParam(env, lastParam, nullptr, std::move(complete), &result));
    return result;
}

napi_value NapiFormUtil::ArgcGuardFail(napi_env env, size_t argc, const char *spec)
{
    ThrowParamNumError(env, std::to_string(argc), spec);
    return CreateJsUndefined(env);
}

/**
 * @brief Convert string to int64_t
 *
 * @param[in] strInfo The string information, allowed to be empty, if it is empty, `int64Value` returns 0
 * @param[out] int64Value Convert string to int64_t
 *
 * @return Return the convert result
 */
// delegates to FormParamValidator::ParseFormId; semantics byte-frozen.
bool ConvertStringToInt64(const std::string &strInfo, int64_t &int64Value)
{
    return FormParamValidator::ParseFormId(strInfo, int64Value);
}

int NapiFormUtil::ConvertStringToInt(const std::string &strInfo, int radix)
{
    if (strInfo.empty()) {
        return 0;
    }
    char *endPtr = nullptr;
    errno = 0;
    long result = strtol(strInfo.c_str(), &endPtr, radix);
    if (endPtr == strInfo.c_str() || *endPtr != '\0' || errno == ERANGE) {
        HILOG_ERROR("strtol conversion failed");
        return 0;
    }
    return static_cast<int>(result);
}

long long NapiFormUtil::ConvertStringToLongLong(const std::string &strInfo, int radix)
{
    return static_cast<long long>(strtoll(strInfo.c_str(), nullptr, radix));
}

bool ConvertFormId(napi_env env, napi_value jsValue, int64_t &formId)
{
    std::string strFormId;
    if (!ConvertFromJsValue(env, jsValue, strFormId)) {
        HILOG_ERROR("convert strFormId failed");
        return false;
    }
    if (!ConvertStringToInt64(strFormId, formId)) {
        HILOG_ERROR("convert string formId to int64 failed");
        return false;
    }
    return true;
}

void ParseRunningFormInfoIntoNapi(napi_env env, const RunningFormInfo &runningFormInfo, napi_value &result)
{
    if (napi_create_object(env, &result) != napi_ok || result == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_object failed", __FUNCTION__);
        return;
    }
    NapiFormUtilWriter writer(env, result);
    FormValueMarshaller<RunningFormInfo>::Marshall(
        writer, runningFormInfo, RUNNING_FORM_INFO_FIELDS,
        RUNNING_FORM_INFO_FIELDS_COUNT);
}

inline FormType GetFormType(const FormInfo &formInfo)
{
    if (formInfo.uiSyntax == FormType::ETS) {
        return FormType::ETS;
    }
    return formInfo.type;
}

napi_value CreateFormInfos(napi_env env, const std::vector<FormInfo> &formInfos)
{
    napi_value arrayValue = nullptr;
    napi_status status = napi_create_array_with_length(env, formInfos.size(), &arrayValue);
    if (status != napi_ok || arrayValue == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_array_with_length failed", __FUNCTION__);
        return nullptr;
    }
    uint32_t index = 0;
    for (const auto &formInfo : formInfos) {
        napi_value element = CreateFormInfo(env, formInfo);
        if (element == nullptr) {
            HILOG_ERROR("CreateFormInfo returned nullptr");
            napi_get_undefined(env, &element);
        }
        status = napi_set_element(env, arrayValue, index, element);
        if (status != napi_ok) {
            HILOG_ERROR("[%{public}s]napi_set_element failed,index:%{public}u", __FUNCTION__, index);
        }
        index++;
    }
    return arrayValue;
}

napi_value CreateFormInfo(napi_env env, const FormInfo &formInfo)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    napi_value objContext = nullptr;
    if (napi_create_object(env, &objContext) != napi_ok || objContext == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_object failed", __FUNCTION__);
        return nullptr;
    }
    NapiFormUtilWriter writer(env, objContext);
    FormValueMarshaller<FormInfo>::Marshall(writer, formInfo, FORM_INFO_FIELDS<NapiFormInfoHooks>,
        FORM_INFO_FIELDS_COUNT<NapiFormInfoHooks>);

    return objContext;
}

napi_value CreateRunningFormInfos(napi_env env, const std::vector<RunningFormInfo> &runningFormInfos)
{
    napi_value arrayValue = nullptr;
    napi_status status = napi_create_array_with_length(env, runningFormInfos.size(), &arrayValue);
    if (status != napi_ok || arrayValue == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_array_with_length failed", __FUNCTION__);
        return nullptr;
    }
    uint32_t index = 0;
    for (const auto &runningFormInfo : runningFormInfos) {
        napi_value element = CreateRunningFormInfo(env, runningFormInfo);
        if (element == nullptr) {
            HILOG_ERROR("CreateRunningFormInfo returned nullptr");
            napi_get_undefined(env, &element);
        }
        status = napi_set_element(env, arrayValue, index, element);
        if (status != napi_ok) {
            HILOG_ERROR("[%{public}s]napi_set_element failed,index:%{public}u", __FUNCTION__, index);
        }
        index++;
    }
    return arrayValue;
}

napi_value CreateRunningFormInfo(napi_env env, const RunningFormInfo &runningFormInfo)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    napi_value objContext = nullptr;
    if (napi_create_object(env, &objContext) != napi_ok || objContext == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_object failed", __FUNCTION__);
        return nullptr;
    }

    std::string formStr = std::to_string(runningFormInfo.formId);
    napi_set_named_property(env, objContext, "formId", CreateJsValue(env, formStr));
    napi_set_named_property(env, objContext, "bundleName", CreateJsValue(env, runningFormInfo.bundleName));
    napi_set_named_property(env, objContext, "hostBundleName", CreateJsValue(env, runningFormInfo.hostBundleName));
    napi_set_named_property(env, objContext, "visibilityType", CreateJsValue(env, runningFormInfo.formVisiblity));
    napi_set_named_property(env, objContext, "moduleName", CreateJsValue(env, runningFormInfo.moduleName));
    napi_set_named_property(env, objContext, "abilityName", CreateJsValue(env, runningFormInfo.abilityName));
    napi_set_named_property(env, objContext, "formName", CreateJsValue(env, runningFormInfo.formName));
    napi_set_named_property(env, objContext, "dimension", CreateJsValue(env, runningFormInfo.dimension));
    napi_set_named_property(env, objContext, "formUsageState", CreateJsValue(env, runningFormInfo.formUsageState));
    napi_set_named_property(env, objContext, "formDescription", CreateJsValue(env, runningFormInfo.description));
    napi_set_named_property(env, objContext, "formLocation", CreateJsValue(env,
        static_cast<int32_t>(runningFormInfo.formLocation)));
    napi_set_named_property(env, objContext, "isColorModeRefreshEnabled",
        CreateJsValue(env, runningFormInfo.isColorModeRefreshEnabled));

    return objContext;
}

napi_value CreateNewRunningFormInfos(napi_env env, const std::vector<RunningFormInfo> &runningFormInfos)
{
    napi_value arrayValue = nullptr;
    napi_status status = napi_create_array_with_length(env, runningFormInfos.size(), &arrayValue);
    if (status != napi_ok || arrayValue == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_array_with_length failed", __FUNCTION__);
        return nullptr;
    }
    uint32_t index = 0;
    for (const auto &runningFormInfo : runningFormInfos) {
        napi_value element = CreateNewRunningFormInfo(env, runningFormInfo);
        if (element == nullptr) {
            HILOG_ERROR("CreateNewRunningFormInfo returned nullptr");
            napi_get_undefined(env, &element);
        }
        status = napi_set_element(env, arrayValue, index, element);
        if (status != napi_ok) {
            HILOG_ERROR("[%{public}s]napi_set_element failed,index:%{public}u", __FUNCTION__, index);
        }
        index++;
    }
    return arrayValue;
}

napi_value CreateNewRunningFormInfo(napi_env env, const RunningFormInfo &runningFormInfo)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    napi_value objContext = nullptr;
    if (napi_create_object(env, &objContext) != napi_ok || objContext == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_object failed", __FUNCTION__);
        return nullptr;
    }

    std::string formStr = std::to_string(runningFormInfo.formId);
    napi_set_named_property(env, objContext, "formId", CreateJsValue(env, formStr));
    napi_set_named_property(env, objContext, "bundleName", CreateJsValue(env, runningFormInfo.bundleName));
    napi_set_named_property(env, objContext, "moduleName", CreateJsValue(env, runningFormInfo.moduleName));
    napi_set_named_property(env, objContext, "abilityName", CreateJsValue(env, runningFormInfo.abilityName));
    napi_set_named_property(env, objContext, "formName", CreateJsValue(env, runningFormInfo.formName));
    napi_set_named_property(env, objContext, "dimension", CreateJsValue(env, runningFormInfo.dimension));
    napi_set_named_property(env, objContext, "formLocation", CreateJsValue(env,
        static_cast<int32_t>(runningFormInfo.formLocation)));
    napi_set_named_property(env, objContext, "isColorModeRefreshEnabled",
        CreateJsValue(env, runningFormInfo.isColorModeRefreshEnabled));

    return objContext;
}

napi_value CreateFormCustomizeDatas(napi_env env, const std::vector<FormCustomizeData> &customizeDatas)
{
    napi_value objContext = nullptr;
    if (napi_create_object(env, &objContext) != napi_ok || objContext == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_object failed", __FUNCTION__);
        return nullptr;
    }

    for (const auto& data : customizeDatas) {
        napi_set_named_property(env, objContext, data.name.c_str(), CreateJsValue(env, data.value));
    }

    return objContext;
}

napi_value CreateFunInteractionParamsDatas(napi_env env, const FormFunInteractionParams &funInteractionParamsDatas)
{
    napi_value objContext = nullptr;
    if (napi_create_object(env, &objContext) != napi_ok || objContext == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_object failed", __FUNCTION__);
        return nullptr;
    }
    NapiFormUtilWriter writer(env, objContext);
    FormValueMarshaller<FormFunInteractionParams>::Marshall(
        writer, funInteractionParamsDatas,
        FORM_FUN_INTERACTION_FIELDS, FORM_FUN_INTERACTION_FIELDS_COUNT);
    return objContext;
}

napi_value CreateSceneAnimationParamsDatas(napi_env env, const FormSceneAnimationParams &sceneAnimationParamsDatas)
{
    napi_value objContext = nullptr;
    if (napi_create_object(env, &objContext) != napi_ok || objContext == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_object failed", __FUNCTION__);
        return nullptr;
    }
    NapiFormUtilWriter writer(env, objContext);
    FormValueMarshaller<FormSceneAnimationParams>::Marshall(
        writer, sceneAnimationParamsDatas,
        FORM_SCENE_ANIMATION_FIELDS<NapiFormInfoHooks>, FORM_SCENE_ANIMATION_FIELDS_COUNT<NapiFormInfoHooks>);
    return objContext;
}

bool ParseParam(napi_env env, napi_value args, FormInstancesFilter &filter)
{
    napi_valuetype valueType;
    NAPI_CALL_BASE(env, napi_typeof(env, args, &valueType), false);
    if (valueType != napi_object) {
        HILOG_ERROR("args not object type");
        return false;
    }
    napi_value prop = nullptr;
    napi_status status = napi_get_named_property(env, args, "bundleName", &prop);
    if (status != napi_ok || prop == nullptr) {
        HILOG_ERROR("ParseParam,get property value fail,propertyName:bundleName");
        return false;
    }
    napi_typeof(env, prop, &valueType);
    if (valueType != napi_string) {
        HILOG_ERROR("input bundleName not string");
        return false;
    }
    filter.bundleName = GetStringFromNapi(env, prop);
    if (filter.bundleName.empty()) {
        HILOG_ERROR("empty inputBundleName");
        return false;
    }
    if (!GetStringPropFromNapi(env, args, "formName", filter.formName) ||
        !GetStringPropFromNapi(env, args, "moduleName", filter.moduleName) ||
        !GetStringPropFromNapi(env, args, "abilityName", filter.abilityName)) {
        return false;
    }
    bool hasIsUnusedIncluded = false;
    napi_has_named_property(env, args, "isUnusedIncluded", &hasIsUnusedIncluded);
    if (hasIsUnusedIncluded) {
        prop = nullptr;
        status = napi_get_named_property(env, args, "isUnusedIncluded", &prop);
        if (status != napi_ok || prop == nullptr) {
            HILOG_ERROR("ParseParam,get property value fail,propertyName:isUnusedIncluded");
            return false;
        }
        if (napi_get_value_bool(env, prop, &filter.isUnusedIncluded) != napi_ok) {
            return false;
        }
    }
    return true;
}

bool GetStringPropFromNapi(napi_env env, napi_value args, const char *name, std::string &out)
{
    napi_value prop = nullptr;
    napi_status status = napi_get_named_property(env, args, name, &prop);
    if (status != napi_ok || prop == nullptr) {
        HILOG_ERROR("GetStringPropFromNapi,get property value fail,propertyName:%{public}s",
            name);
        return false;
    }
    out = GetStringFromNapi(env, prop);
    return true;
}

std::string GetStringFromNapi(napi_env env, napi_value value)
{
    size_t need = 0;
    if (napi_get_value_string_utf8(env, value, nullptr, 0, &need) != napi_ok) {
        HILOG_ERROR("can't get stringSize");
        return "";
    }
    if (need == 0) {
        HILOG_WARN("args size is zero");
        return "";
    }
    if (need >= SIZE_MAX - 1) {
        HILOG_ERROR("string size too large");
        return "";
    }

    std::string result;
    result.resize(need + 1);
    size_t written = 0;
    if (napi_get_value_string_utf8(env, value, result.data(), (need + 1), &written) != napi_ok) {
        HILOG_ERROR("can't get string value");
        return "";
    }

    result.resize(written);
    return result;
}

NapiFormUtilWriter::NapiFormUtilWriter(napi_env env, napi_value target)
    : env_(env), target_(target) {}

WriterSide NapiFormUtilWriter::Side() const
{
    return WriterSide::NAPI;
}

void NapiFormUtilWriter::SetString(const char *key, const std::string &value)
{
    if (napi_set_named_property(env_, target_, key, CreateJsValue(env_, value)) != napi_ok) {
        HILOG_ERROR("napi_set_named_property failed for key %{public}s", key);
    }
}

void NapiFormUtilWriter::SetInt32(const char *key, int32_t value)
{
    if (napi_set_named_property(env_, target_, key, CreateJsValue(env_, value)) != napi_ok) {
        HILOG_ERROR("napi_set_named_property failed for key %{public}s", key);
    }
}

void NapiFormUtilWriter::SetDouble(const char *key, double value)
{
    if (napi_set_named_property(env_, target_, key, CreateJsValue(env_, value)) != napi_ok) {
        HILOG_ERROR("napi_set_named_property failed for key %{public}s", key);
    }
}

void NapiFormUtilWriter::SetBool(const char *key, bool value)
{
    if (napi_set_named_property(env_, target_, key, CreateJsValue(env_, value)) != napi_ok) {
        HILOG_ERROR("napi_set_named_property failed for key %{public}s", key);
    }
}

void NapiFormUtilWriter::SetBoolBoxed(const char *key, bool value)
{
    // NAPI does not box booleans; emit plain bool.
    SetBool(key, value);
}

void NapiFormUtilWriter::SetArrayInt32(const char *key, const std::vector<int32_t> &value)
{
    napi_value array = nullptr;
    napi_status status = napi_create_array_with_length(env_, value.size(), &array);
    if (status != napi_ok || array == nullptr) {
        HILOG_ERROR("napi_create_array_with_length failed for %{public}s", key);
        // Legacy parity (GetValidArray): keep the property set with an empty array.
        if (napi_create_array(env_, &array) != napi_ok || array == nullptr) {
            HILOG_ERROR("napi_create_array failed");
            return;
        }
        status = napi_set_named_property(env_, target_, key, array);
        if (status != napi_ok) {
            HILOG_ERROR("napi_set_named_property failed for %{public}s, status:%{public}d", key, status);
        }
        return;
    }
    for (size_t i = 0; i < value.size(); ++i) {
        napi_value element = CreateJsValue(env_, value[i]);
        status = napi_set_element(env_, array, static_cast<uint32_t>(i), element);
        if (status != napi_ok) {
            HILOG_ERROR("napi_set_element failed, index:%{public}u", static_cast<uint32_t>(i));
        }
    }
    status = napi_set_named_property(env_, target_, key, array);
    if (status != napi_ok) {
        HILOG_ERROR("napi_set_named_property failed for %{public}s, status:%{public}d", key, status);
    }
}

void NapiFormUtilWriter::SetEnumRef(const char *key, int32_t rawEnum, const char *enumName)
{
    (void)enumName;
    // NAPI treats enum as plain int32 (kind=INT32, setter=CreateJsValue).
    SetInt32(key, rawEnum);
}

napi_value CreateFormInstances(napi_env env, const std::vector<FormInstance> &formInstances)
{
    napi_value arrayValue = nullptr;
    napi_status status = napi_create_array_with_length(env, formInstances.size(), &arrayValue);
    if (status != napi_ok || arrayValue == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_array_with_length failed", __FUNCTION__);
        return nullptr;
    }
    uint32_t index = 0;
    for (const auto &formInstance : formInstances) {
        napi_value element = CreateFormInstance(env, formInstance);
        if (element == nullptr) {
            HILOG_ERROR("CreateFormInstance returned nullptr");
            napi_get_undefined(env, &element);
        }
        status = napi_set_element(env, arrayValue, index, element);
        if (status != napi_ok) {
            HILOG_ERROR("[%{public}s]napi_set_element failed,index:%{public}u", __FUNCTION__, index);
        }
        index++;
    }
    return arrayValue;
}

napi_value CreateFormInstance(napi_env env, const FormInstance &formInstance)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    napi_value objContext = nullptr;
    if (napi_create_object(env, &objContext) != napi_ok || objContext == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_object failed", __FUNCTION__);
        return nullptr;
    }

    NapiFormUtilWriter writer(env, objContext);
    FormValueMarshaller<FormInstance>::Marshall(
        writer, formInstance, FORM_INSTANCE_FIELDS, FORM_INSTANCE_FIELDS_COUNT);
    return objContext;
}

// Service discovery
napi_value CreatePeerFormHostServiceInfos(napi_env env,
    const std::vector<AppExecFwk::PeerFormHostServiceInfo> &services)
{
    napi_value arrayValue = nullptr;
    napi_status status = napi_create_array_with_length(env, services.size(), &arrayValue);
    if (status != napi_ok || arrayValue == nullptr) {
        HILOG_ERROR("failed to create array");
        return nullptr;
    }
    uint32_t index = 0;
    for (const auto &service : services) {
        napi_value element = CreatePeerFormHostServiceInfo(env, service);
        if (element == nullptr) {
            HILOG_ERROR("failed to create PeerFormHostServiceInfo at index %{public}u", index);
            index++;
            continue;
        }
        status = napi_set_element(env, arrayValue, index, element);
        if (status != napi_ok) {
            HILOG_ERROR("failed to set array element at index %{public}u", index);
            return nullptr;
        }
        index++;
    }
    return arrayValue;
}

napi_value CreatePeerFormHostServiceInfo(napi_env env, const AppExecFwk::PeerFormHostServiceInfo &service)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    napi_value objContext = nullptr;
    napi_create_object(env, &objContext);
    napi_set_named_property(env, objContext, "serviceName", CreateJsValue(env, service.serviceName));
    napi_set_named_property(env, objContext, "serviceDisplayName", CreateJsValue(env, service.serviceDisplayName));
    napi_set_named_property(env, objContext, "displayId", CreateJsValue(env, service.displayId));
    napi_set_named_property(env, objContext, "customData", CreateJsValue(env, service.customData));
    napi_set_named_property(env, objContext, "deviceId", CreateJsValue(env, service.deviceId));
    napi_set_named_property(env, objContext, "networkId", CreateJsValue(env, service.networkId));
    napi_set_named_property(env, objContext, "serviceId", CreateJsValue(env, service.serviceId));
    return objContext;
}

static bool GetOptionalString(napi_env env, napi_value obj, const char *key, std::string &out)
{
    bool has = false;
    napi_has_named_property(env, obj, key, &has);
    if (!has) {
        return true;
    }
    napi_value prop = nullptr;
    napi_get_named_property(env, obj, key, &prop);
    napi_valuetype type = napi_undefined;
    napi_typeof(env, prop, &type);
    if (type != napi_string) {
        return true;
    }
    out = GetStringFromNapi(env, prop);
    return true;
}

bool ParsePeerFormHostServiceInfo(napi_env env, napi_value value, AppExecFwk::PeerFormHostServiceInfo &service)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    napi_valuetype valueType = napi_undefined;
    NAPI_CALL_BASE(env, napi_typeof(env, value, &valueType), false);
    if (valueType != napi_object) {
        HILOG_ERROR("PeerFormHostServiceInfo not object type");
        return false;
    }
    // serviceName is required
    napi_value prop = nullptr;
    napi_get_named_property(env, value, "serviceName", &prop);
    napi_typeof(env, prop, &valueType);
    if (valueType != napi_string) {
        HILOG_ERROR("[%{public}s]serviceName missing or not string", __FUNCTION__);
        return false;
    }
    service.serviceName = GetStringFromNapi(env, prop);
    if (service.serviceName.empty()) {
        HILOG_ERROR("[%{public}s]empty serviceName", __FUNCTION__);
        return false;
    }
    GetOptionalString(env, value, "serviceDisplayName", service.serviceDisplayName);
    GetOptionalString(env, value, "displayId", service.displayId);
    GetOptionalString(env, value, "customData", service.customData);
    GetOptionalString(env, value, "deviceId", service.deviceId);
    GetOptionalString(env, value, "networkId", service.networkId);
    GetOptionalString(env, value, "serviceId", service.serviceId);
    return true;
}

bool ParseFormHostServiceInfo(napi_env env, napi_value value, AppExecFwk::FormHostServiceInfo &service)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    napi_valuetype valueType = napi_undefined;
    NAPI_CALL_BASE(env, napi_typeof(env, value, &valueType), false);
    if (valueType != napi_object) {
        HILOG_ERROR("FormHostServiceInfo not object type");
        return false;
    }
    // serviceName is required
    napi_value prop = nullptr;
    napi_get_named_property(env, value, "serviceName", &prop);
    napi_typeof(env, prop, &valueType);
    if (valueType != napi_string) {
        HILOG_ERROR("[%{public}s]serviceName missing or not string", __FUNCTION__);
        return false;
    }
    service.serviceName = GetStringFromNapi(env, prop);
    if (service.serviceName.empty()) {
        HILOG_ERROR("[%{public}s]empty serviceName", __FUNCTION__);
        return false;
    }
    GetOptionalString(env, value, "serviceDisplayName", service.serviceDisplayName);
    GetOptionalString(env, value, "displayId", service.displayId);
    GetOptionalString(env, value, "customData", service.customData);
    return true;
}

bool ConvertFormInfoFilter(napi_env env, napi_value value, AppExecFwk::FormInfoFilter &formInfoFilter)
{
    napi_valuetype type = napi_undefined;
    napi_typeof(env, value, &type);
    if (type != napi_object) {
        HILOG_ERROR("type not napi_object");
        return false;
    }

    napi_value nativeDataValue = nullptr;
    napi_status status = napi_get_named_property(env, value, "moduleName", &nativeDataValue);
    if (status != napi_ok) {
        HILOG_ERROR("ConvertFormInfoFilter,get property value fail,propertyName:moduleName");
        return false;
    }
    napi_valuetype nativeDataValueType = napi_undefined;
    napi_typeof(env, nativeDataValue, &nativeDataValueType);
    if (nativeDataValue == nullptr || (nativeDataValueType != napi_undefined &&
        !ConvertFromJsValue(env, nativeDataValue, formInfoFilter.moduleName))) {
        HILOG_ERROR("convert nativeDataValue failed");
        return false;
    }
    HILOG_INFO("module:%{public}s", formInfoFilter.moduleName.c_str());

    return true;
}

bool GetPropertyValueByPropertyName(napi_env env, napi_value value, const char *propertyName, double &result)
{
    napi_value propertyValue;
    napi_status status = napi_get_named_property(env, value, propertyName, &propertyValue);
    if (status != napi_ok) {
        HILOG_ERROR("GetPropertyValueByPropertyName,get property value fail,propertyName:%{public}s",
            propertyName);
        return false;
    }
    if (!ConvertFromJsValue(env, propertyValue, result)) {
        HILOG_ERROR("GetPropertyValueByPropertyName,convertFromJsValue property fail,propertyName:%{public}s",
            propertyName);
        return false;
    }
    return true;
}
 
bool CreateFormRectInfo(napi_env env, napi_value value, AppExecFwk::Rect &rect)
{
    double rectLeft;
    if (!GetPropertyValueByPropertyName(env, value, "left", rectLeft)) {
        return false;
    }
    double rectTop;
    if (!GetPropertyValueByPropertyName(env, value, "top", rectTop)) {
        return false;
    }
    double rectWidth;
    if (!GetPropertyValueByPropertyName(env, value, "width", rectWidth)) {
        return false;
    }
    double rectHeight;
    if (!GetPropertyValueByPropertyName(env, value, "height", rectHeight)) {
        return false;
    }
    if (!std::isfinite(rectLeft) || !std::isfinite(rectTop) ||
        !std::isfinite(rectWidth) || !std::isfinite(rectHeight) ||
        rectWidth < 0 || rectHeight < 0) {
        HILOG_ERROR("invalid rect values:left=%{public}f,top=%{public}f,width=%{public}f,height=%{public}f",
            rectLeft, rectTop, rectWidth, rectHeight);
        return false;
    }
    rect.left = rectLeft;
    rect.top = rectTop;
    rect.width = rectWidth;
    rect.height = rectHeight;

    return true;
}

// C++ Rect -> JS {left, top, width, height}; inverse of CreateFormRectInfo above.
napi_value CreateFormRect(napi_env env, const AppExecFwk::Rect &rect)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    napi_value objContext = nullptr;
    if (napi_create_object(env, &objContext) != napi_ok || objContext == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_object failed", __FUNCTION__);
        return nullptr;
    }
    napi_set_named_property(env, objContext, "left", CreateJsValue(env, rect.left));
    napi_set_named_property(env, objContext, "top", CreateJsValue(env, rect.top));
    napi_set_named_property(env, objContext, "width", CreateJsValue(env, rect.width));
    napi_set_named_property(env, objContext, "height", CreateJsValue(env, rect.height));
    return objContext;
}

int NapiFormUtil::CatchErrorCode(napi_env env)
{
    napi_value errResult;
    if (napi_get_and_clear_last_exception(env, &errResult) == napi_ok) {
        napi_value errCode = nullptr;
        napi_status status = napi_get_named_property(env, errResult, "code", &errCode);
        if (status != napi_ok || errCode == nullptr) {
            HILOG_ERROR("CatchErrorCode,get property value fail,propertyName:code");
            return ERR_APPEXECFWK_FORM_COMMON_CODE;
        }
        napi_valuetype errCodeType;
        if (napi_typeof(env, errCode, &errCodeType) != napi_ok) {
            HILOG_ERROR("CatchErrorCode,typeof failed");
            return ERR_APPEXECFWK_FORM_COMMON_CODE;
        }
        if (errCodeType == napi_number) {
            int32_t errCodeInt = 0;
            if (napi_get_value_int32(env, errCode, &errCodeInt) == napi_ok) {
                return errCodeInt;
            }
        }
    }
    return ERR_APPEXECFWK_FORM_COMMON_CODE;
}

// Single stringify impl shared by formBindingData/jsFormBindingData/formAgent.
napi_value NapiFormUtil::StringifyJsObject(napi_env env, napi_value obj)
{
    napi_value globalValue = nullptr;
    napi_status status = napi_get_global(env, &globalValue);
    if (status != napi_ok || globalValue == nullptr) {
        HILOG_ERROR("[%{public}s]Failed to get global object", __FUNCTION__);
        return nullptr;
    }
    napi_value jsonValue = nullptr;
    status = napi_get_named_property(env, globalValue, "JSON", &jsonValue);
    if (status != napi_ok || jsonValue == nullptr) {
        HILOG_ERROR("[%{public}s]Failed to get JSON property", __FUNCTION__);
        return nullptr;
    }
    napi_value stringifyValue = nullptr;
    status = napi_get_named_property(env, jsonValue, "stringify", &stringifyValue);
    if (status != napi_ok || stringifyValue == nullptr) {
        HILOG_ERROR("[%{public}s]Failed to get stringify property", __FUNCTION__);
        return nullptr;
    }
    napi_value transValue = nullptr;
    status = napi_call_function(env, jsonValue, stringifyValue, 1, &obj, &transValue);
    if (status != napi_ok || transValue == nullptr) {
        HILOG_ERROR("[%{public}s]Failed to call JSON.stringify", __FUNCTION__);
        return nullptr;
    }
    return transValue;
}

napi_value GetValidArray(napi_env env, napi_value value, const char *name)
{
    if (value != nullptr) {
        return value;
    }
    HILOG_ERROR("CreateNativeArray failed for %{public}s", name);
    napi_value emptyArray = nullptr;
    if (napi_create_array(env, &emptyArray) != napi_ok || emptyArray == nullptr) {
        HILOG_ERROR("napi_create_array failed");
    }
    return emptyArray;
}
}  // namespace AbilityRuntime
}  // namespace OHOS

// FormInfo side-specific hook provider for form_info_fields.h.
namespace OHOS {
namespace AppExecFwk {

void NapiFormInfoHooks::HookFormInfoType(Writer &w, const FormInfo &fi, const char *key)
{
    // NAPI: GetFormType() returns ETS when uiSyntax == ETS, else fi.type.
    w.SetInt32(key, static_cast<int32_t>(AbilityRuntime::GetFormType(fi)));
}

void NapiFormInfoHooks::HookFormInfoCustomizeData(Writer &w, const FormInfo &fi, const char *key)
{
    auto &nw = static_cast<AbilityRuntime::NapiFormUtilWriter &>(w);
    napi_value val = AbilityRuntime::GetValidArray(nw.Env(),
        AbilityRuntime::CreateFormCustomizeDatas(nw.Env(), fi.customizeDatas), key);
    napi_set_named_property(nw.Env(), nw.Target(), key, val);
}

void NapiFormInfoHooks::HookFormInfoFunInteractionParams(Writer &w, const FormInfo &fi, const char *key)
{
    auto &nw = static_cast<AbilityRuntime::NapiFormUtilWriter &>(w);
    napi_value val = AbilityRuntime::GetValidArray(nw.Env(),
        AbilityRuntime::CreateFunInteractionParamsDatas(nw.Env(), fi.funInteractionParams), key);
    napi_set_named_property(nw.Env(), nw.Target(), key, val);
}

void NapiFormInfoHooks::HookFormInfoSceneAnimationParams(Writer &w, const FormInfo &fi, const char *key)
{
    auto &nw = static_cast<AbilityRuntime::NapiFormUtilWriter &>(w);
    napi_value val = AbilityRuntime::GetValidArray(nw.Env(),
        AbilityRuntime::CreateSceneAnimationParamsDatas(nw.Env(), fi.sceneAnimationParams), key);
    napi_set_named_property(nw.Env(), nw.Target(), key, val);
}

void NapiFormInfoHooks::HookFormInfoPreviewImages(Writer &w, const FormInfo &fi, const char *key)
{
    auto &nw = static_cast<AbilityRuntime::NapiFormUtilWriter &>(w);
    napi_value val = AbilityRuntime::GetValidArray(nw.Env(),
        AbilityRuntime::CreateNativeArray(nw.Env(), fi.formPreviewImages), key);
    napi_set_named_property(nw.Env(), nw.Target(), key, val);
}

void NapiFormInfoHooks::HookSceneAnimationTriggerTypes(Writer &w, const FormSceneAnimationParams &p, const char *key)
{
    auto &nw = static_cast<AbilityRuntime::NapiFormUtilWriter &>(w);
    napi_value val = AbilityRuntime::GetValidArray(nw.Env(),
        AbilityRuntime::CreateNativeArray(nw.Env(), p.triggerTypes), key);
    napi_set_named_property(nw.Env(), nw.Target(), key, val);
}

} // namespace AppExecFwk
} // namespace OHOS

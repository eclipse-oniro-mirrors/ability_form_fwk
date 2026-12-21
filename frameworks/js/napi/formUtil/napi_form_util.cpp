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

#include <cinttypes>
#include <cerrno>
#include <climits>
#include <cmath>
#include <memory>
#include <regex>
#include <uv.h>
#include <vector>

#include "fms_log_wrapper.h"
#include "form_mgr.h"
#include "form_mgr_errors.h"
#include "napi/native_api.h"
#include "napi/native_node_api.h"
#include "running_form_info.h"
#include "runtime.h"

using namespace OHOS;
using namespace OHOS::AAFwk;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace AbilityRuntime {
namespace {
constexpr size_t ARGS_SIZE_TWO = 2;
constexpr int INT_64_LENGTH = 19;
constexpr int ZERO_VALUE = 0;
constexpr int REF_COUNT = 1;
constexpr int BASE_NUMBER = 9;
constexpr int CALLBACK_FLG = 1;
constexpr int64_t HEAD_BIT_NUM = 9000000000000000000;
const std::map<int32_t, int32_t> ERROR_CODE_MAP = {
    { ERR_OK,                                             ERR_OK },
    { ERR_APPEXECFWK_FORM_COMMON_CODE,                    ERR_COMMON },
    { ERR_APPEXECFWK_FORM_PERMISSION_DENY,                ERR_PERMISSION_DENY },
    { ERR_APPEXECFWK_FORM_PERMISSION_DENY_BUNDLE,         ERR_PERMISSION_DENY },
    { ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS,            ERR_PERMISSION_DENY },
    { ERR_APPEXECFWK_FORM_GET_INFO_FAILED,                ERR_GET_INFO_FAILED },
    { ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED,              ERR_GET_BUNDLE_FAILED },
    { ERR_APPEXECFWK_FORM_INVALID_PARAM,                  ERR_ADD_INVALID_PARAM },
    { ERR_APPEXECFWK_FORM_INVALID_FORM_ID,                ERR_ADD_INVALID_PARAM },
    { ERR_APPEXECFWK_FORM_FORM_ID_NUM_ERR,                ERR_ADD_INVALID_PARAM },
    { ERR_APPEXECFWK_FORM_FORM_ARRAY_ERR,                 ERR_ADD_INVALID_PARAM },
    { ERR_APPEXECFWK_FORM_RELEASE_FLG_ERR,                ERR_COMMON },
    { ERR_APPEXECFWK_FORM_REFRESH_TIME_NUM_ERR,           ERR_COMMON },
    { ERR_APPEXECFWK_FORM_INVALID_BUNDLENAME,             ERR_ADD_INVALID_PARAM },
    { ERR_APPEXECFWK_FORM_INVALID_MODULENAME,             ERR_ADD_INVALID_PARAM },
    { ERR_APPEXECFWK_FORM_INVALID_PROVIDER_DATA,          ERR_ADD_INVALID_PARAM },
    { ERR_APPEXECFWK_FORM_INVALID_REFRESH_TIME,           ERR_ADD_INVALID_PARAM },
    { ERR_APPEXECFWK_FORM_FORM_ID_ARRAY_ERR,              ERR_ADD_INVALID_PARAM },
    { ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR,              ERR_COMMON },
    { ERR_APPEXECFWK_FORM_CFG_NOT_MATCH_ID,               ERR_CFG_NOT_MATCH_ID },
    { ERR_APPEXECFWK_FORM_NOT_EXIST_ID,                   ERR_NOT_EXIST_ID },
    { ERR_APPEXECFWK_FORM_PROVIDER_DATA_EMPTY,            ERR_ADD_INVALID_PARAM },
    { ERR_APPEXECFWK_FORM_BIND_PROVIDER_FAILED,           ERR_BIND_PROVIDER_FAILED },
    { ERR_APPEXECFWK_FORM_MAX_SYSTEM_FORMS,               ERR_MAX_SYSTEM_FORMS },
    { ERR_APPEXECFWK_FORM_EXCEED_INSTANCES_PER_FORM,      ERR_MAX_INSTANCES_PER_FORM },
    { ERR_APPEXECFWK_FORM_OPERATION_NOT_SELF,             ERR_OPERATION_FORM_NOT_SELF },
    { ERR_APPEXECFWK_FORM_PROVIDER_DEL_FAIL,              ERR_PROVIDER_DEL_FAIL },
    { ERR_APPEXECFWK_FORM_MAX_FORMS_PER_CLIENT,           ERR_MAX_FORMS_PER_CLIENT },
    { ERR_APPEXECFWK_FORM_MAX_SYSTEM_TEMP_FORMS,          ERR_MAX_SYSTEM_TEMP_FORMS },
    { ERR_APPEXECFWK_FORM_NO_SUCH_MODULE,                 ERR_FORM_NO_SUCH_MODULE },
    { ERR_APPEXECFWK_FORM_NO_SUCH_ABILITY,                ERR_FORM_NO_SUCH_ABILITY },
    { ERR_APPEXECFWK_FORM_NO_SUCH_DIMENSION,              ERR_FORM_NO_SUCH_DIMENSION },
    { ERR_APPEXECFWK_FORM_FA_NOT_INSTALLED,               ERR_FORM_FA_NOT_INSTALLED },
    { ERR_APPEXECFWK_FORM_MAX_REQUEST,                    ERR_MAX_SYSTEM_FORMS },
    { ERR_APPEXECFWK_FORM_MAX_REFRESH,                    ERR_MAX_SYSTEM_FORMS },
    { ERR_APPEXECFWK_FORM_GET_BMS_FAILED,                 ERR_COMMON },
    { ERR_APPEXECFWK_FORM_GET_HOST_FAILED,                ERR_COMMON },
    { ERR_APPEXECFWK_FORM_GET_FMS_FAILED,                 ERR_COMMON },
    { ERR_APPEXECFWK_FORM_SEND_FMS_MSG,                   ERR_COMMON },
    { ERR_APPEXECFWK_FORM_FORM_DUPLICATE_ADDED,           ERR_FORM_DUPLICATE_ADDED },
    { ERR_APPEXECFWK_FORM_IN_RECOVER,                     ERR_IN_RECOVERY },
    { ERR_APPEXECFWK_FORM_DISTRIBUTED_SCHEDULE_FAILED,    ERR_DISTRIBUTED_SCHEDULE_FAILED },
    { ERR_APPEXECFWK_FORM_GET_SYSMGR_FAILED,              ERR_SYSTEM_RESPONSES_FAILED }
};
const std::map<int32_t, std::string> CODE_MSG_MAP = {
    { ERR_OK, "success" },
    { ERR_COMMON, "internal error" },
    { ERR_PERMISSION_DENY, "does not have permission to use forms" },
    { ERR_GET_INFO_FAILED, "failed to obtain the configuration information" },
    { ERR_GET_BUNDLE_FAILED, "failed to obtain the bundle information" },
    { ERR_GET_LAYOUT_FAILED, "failed to initialize the form layout" },
    { ERR_ADD_INVALID_PARAM, "invalid input parameter during form operation" },
    { ERR_CFG_NOT_MATCH_ID, "the form id is different from that obtained for the first time" },
    { ERR_NOT_EXIST_ID, "the ID of the form to be operated does not exist" },
    { ERR_BIND_PROVIDER_FAILED, "failed to bind the Form Manager Service to the provider service" },
    { ERR_MAX_SYSTEM_FORMS, "the total number of added forms exceeds the maximum allowed by the system" },
    { ERR_MAX_INSTANCES_PER_FORM, "the number of form instances exceeds the maximum allowed by the system" },
    { ERR_OPERATION_FORM_NOT_SELF, "can not be operated by the current application" },
    { ERR_PROVIDER_DEL_FAIL, "failed to instruct the form provider to delete the form" },
    { ERR_MAX_FORMS_PER_CLIENT, "the total number of added forms exceeds the maximum per client" },
    { ERR_MAX_SYSTEM_TEMP_FORMS, "the total number of added temp forms exceeds the maximum in system" },
    { ERR_FORM_NO_SUCH_MODULE, "the module can not be find in system" },
    { ERR_FORM_NO_SUCH_ABILITY, "the ability can not be find in system" },
    { ERR_FORM_NO_SUCH_DIMENSION, "the dimension is not exist in the form" },
    { ERR_FORM_FA_NOT_INSTALLED, "the ability is not installed" },
    { ERR_SYSTEM_RESPONSES_FAILED, "failed to obtain the RPC object" },
    { ERR_FORM_DUPLICATE_ADDED, "failed to obtain the form requested by the client" },
    { ERR_DISTRIBUTED_SCHEDULE_FAILED, "failed to distributed schedule" },
    { ERR_IN_RECOVERY, "the form is being restored" }
};
}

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
    std::string errorMessage = "Parameter error.";
    if (paramName.empty()) {
        // Parameter error.
        return errorMessage;
    }
    errorMessage += " The type of \"" + paramName + "\"";
    if (type.empty()) {
        errorMessage += " is invalid.";
        // Parameter error. The type of "paramName" is invalid.
        return errorMessage;
    }
    errorMessage += " must be " + type + ".";
    // Parameter error. The type of "${paramName}" must be ${type}.
    return errorMessage;
}

/**
 * @brief query the error message by error code
 *
 * @param[in] errorCode the error code return by form JS API.
 *
 * @return the error detail message
 */
std::string QueryRetMsg(int32_t errorCode)
{
    auto iter = CODE_MSG_MAP.find(errorCode);
    if (iter != CODE_MSG_MAP.end()) {
        return iter->second;
    } else {
        return CODE_MSG_MAP.at(ERR_COMMON);
    }
}

/**
 * @brief query the error code by FMS errcode
 *
 * @param[in] innerErrorCode the error code return by form native API.
 *
 * @return the error detail message
 */
int32_t QueryRetCode(int32_t innerErrorCode)
{
    auto iter = ERROR_CODE_MAP.find(innerErrorCode);
    if (iter != ERROR_CODE_MAP.end()) {
        return iter->second;
    } else {
        return ERR_COMMON;
    }
}

/**
 * @brief NapiGetResult
 *
 * @param[in] env The environment that the Node-API call is invoked under
 *
 * @return napi_value
 */
napi_value NapiGetResult(napi_env env, int iResult)
{
    napi_value result;
    NAPI_CALL(env, napi_create_int32(env, iResult, &result));
    return result;
}

/**
 * @brief Convert string to int64_t
 *
 * @param[in] strInfo The string information, allowed to be empty, if it is empty, `int64Value` returns 0
 * @param[out] int64Value Convert string to int64_t
 *
 * @return Return the convert result
 */
bool ConvertStringToInt64(const std::string &strInfo, int64_t &int64Value)
{
    size_t strLength = strInfo.size();
    if (strLength == ZERO_VALUE) {
        int64Value = ZERO_VALUE;
        return true;
    }
    std::regex pattern("^0|-?[1-9][0-9]{0,18}$"); // "^-?[0-9]{1,19}$"
    std::smatch match;
    if (regex_match(strInfo, match, pattern)) {
        HILOG_DEBUG("regex_match successed");
        if (strInfo.substr(ZERO_VALUE, ZERO_VALUE + 1) != "-") { // maximum: 9223372036854775807
            if (strLength < INT_64_LENGTH) {
                int64Value = static_cast<int64_t>(NapiFormUtil::ConvertStringToLongLong(strInfo));
                return true;
            }
            int maxSubValue = NapiFormUtil::ConvertStringToInt(strInfo.substr(ZERO_VALUE, ZERO_VALUE + 1));
            if (strLength == INT_64_LENGTH && maxSubValue < BASE_NUMBER) {
                int64Value = static_cast<int64_t>(NapiFormUtil::ConvertStringToLongLong(strInfo));
                return true;
            }
            // Means 0x7FFFFFFFFFFFFFFF remove the first number:(2^63 - 1 - 9 * 10 ^ 19)
            int64_t subValue = static_cast<int64_t>(NapiFormUtil::ConvertStringToLongLong(strInfo.substr(ZERO_VALUE + 1,
                INT_64_LENGTH - 1)));
            if (strLength == INT_64_LENGTH && subValue <= (INT64_MAX - HEAD_BIT_NUM)) {
                int64Value = static_cast<int64_t>(NapiFormUtil::ConvertStringToLongLong(strInfo));
                return true;
            }
            return false;
        }
        if (strLength < INT_64_LENGTH + 1) { // The minimum value: -9223372036854775808
            int64Value = static_cast<int64_t>(NapiFormUtil::ConvertStringToLongLong(strInfo));
            return true;
        }
        if (strLength == INT_64_LENGTH + 1) {
            int minSubValue = NapiFormUtil::ConvertStringToInt(strInfo.substr(1, 1));
            if (minSubValue < BASE_NUMBER) {
                int64Value = static_cast<int64_t>(NapiFormUtil::ConvertStringToLongLong(strInfo));
                return true;
            }

            // Means 0x8000000000000000 remove the first number:-(2^63 - 9 * 10 ^ 19)
            int64_t subValue = static_cast<int64_t>(NapiFormUtil::ConvertStringToLongLong(strInfo.substr(ZERO_VALUE + 2,
                INT_64_LENGTH - 1)));
            if (subValue <= (INT64_MAX - HEAD_BIT_NUM + 1)) {
                int64Value = static_cast<int64_t>(NapiFormUtil::ConvertStringToLongLong(strInfo));
                return true;
            }
        }
    }
    HILOG_DEBUG("regex_match failed");
    return false;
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

/**
 * @brief Create return message(callback)
 *
 * @param[in] env The environment that the Node-API call is invoked under
 * @param[in] code result code
 * @param[out] result result message
 *
 * @return void
 */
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

/**
 * @brief Create return message(promise)
 *
 * @param[in] env The environment that the Node-API call is invoked under
 * @param[in] code result code
 * @param[out] result result message
 *
 * @return void
 */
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

/**
 * @brief Send error message.
 *
 * @param[in] env The environment that the Node-API call is invoked under
 * @param[in] asyncCallbackInfo Reference, callback info via Node-API
 * @param[out] result result message
 *
 * @return void
 */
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

void ParseRunningFormInfoIntoNapi(napi_env env, const RunningFormInfo &runningFormInfo, napi_value &result)
{
    if (napi_create_object(env, &result) != napi_ok || result == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_object failed", __FUNCTION__);
        return;
    }

    napi_set_named_property(env, result, "formId", CreateJsValue(env, std::to_string(runningFormInfo.formId)));
    napi_set_named_property(env, result, "bundleName", CreateJsValue(env, runningFormInfo.bundleName));
    napi_set_named_property(env, result, "hostBundleName", CreateJsValue(env, runningFormInfo.hostBundleName));
    napi_set_named_property(env, result, "visibilityType", CreateJsValue(env,
        static_cast<int32_t>(runningFormInfo.formVisiblity)));
    napi_set_named_property(env, result, "moduleName", CreateJsValue(env, runningFormInfo.moduleName));
    napi_set_named_property(env, result, "abilityName", CreateJsValue(env, runningFormInfo.abilityName));
    napi_set_named_property(env, result, "formName", CreateJsValue(env, runningFormInfo.formName));
    napi_set_named_property(env, result, "dimension", CreateJsValue(env, runningFormInfo.dimension));
    napi_set_named_property(env, result, "formUsageState", CreateJsValue(env, runningFormInfo.formUsageState));
    napi_set_named_property(env, result, "formDescription", CreateJsValue(env, runningFormInfo.description));
    napi_set_named_property(env, result, "formLocation", CreateJsValue(env,
        static_cast<int32_t>(runningFormInfo.formLocation)));
    napi_set_named_property(env, result, "isColorModeRefreshEnabled",
        CreateJsValue(env, runningFormInfo.isColorModeRefreshEnabled));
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

    napi_set_named_property(env, objContext, "bundleName", CreateJsValue(env, formInfo.bundleName));
    napi_set_named_property(env, objContext, "moduleName", CreateJsValue(env, formInfo.moduleName));
    napi_set_named_property(env, objContext, "abilityName", CreateJsValue(env, formInfo.abilityName));
    napi_set_named_property(env, objContext, "name", CreateJsValue(env, formInfo.name));
    napi_set_named_property(env, objContext, "displayName", CreateJsValue(env, formInfo.displayName));
    napi_set_named_property(env, objContext, "displayNameId", CreateJsValue(env, formInfo.displayNameId));
    napi_set_named_property(env, objContext, "description", CreateJsValue(env, formInfo.description));
    napi_set_named_property(env, objContext, "descriptionId", CreateJsValue(env, formInfo.descriptionId));
    napi_set_named_property(env, objContext, "type", CreateJsValue(env, GetFormType(formInfo)));
    napi_set_named_property(env, objContext, "jsComponentName", CreateJsValue(env, formInfo.jsComponentName));
    napi_set_named_property(env, objContext, "colorMode", CreateJsValue(env, formInfo.colorMode));
    napi_set_named_property(env, objContext, "isDefault", CreateJsValue(env, formInfo.defaultFlag));
    napi_set_named_property(env, objContext, "updateEnabled", CreateJsValue(env, formInfo.updateEnabled));
    napi_set_named_property(env, objContext, "formVisibleNotify", CreateJsValue(env, formInfo.formVisibleNotify));
    napi_set_named_property(env, objContext, "formConfigAbility", CreateJsValue(env, formInfo.formConfigAbility));
    napi_set_named_property(env, objContext, "updateDuration", CreateJsValue(env, formInfo.updateDuration));
    napi_set_named_property(env, objContext, "scheduledUpdateTime", CreateJsValue(env, formInfo.scheduledUpdateTime));
    napi_set_named_property(env, objContext, "defaultDimension", CreateJsValue(env, formInfo.defaultDimension));
    napi_set_named_property(env, objContext, "relatedBundleName", CreateJsValue(env, formInfo.relatedBundleName));
    napi_set_named_property(env, objContext, "supportDimensions",
        GetValidArray(env, CreateNativeArray(env, formInfo.supportDimensions), "supportDimensions"));
    napi_set_named_property(env, objContext, "customizeData",
        GetValidArray(env, CreateFormCustomizeDatas(env, formInfo.customizeDatas), "customizeData"));
    napi_set_named_property(env, objContext, "isDynamic", CreateJsValue(env, formInfo.isDynamic));
    napi_set_named_property(env, objContext, "transparencyEnabled", CreateJsValue(env, formInfo.transparencyEnabled));
    napi_set_named_property(env, objContext, "isFontScaleFollowSystem",
        CreateJsValue(env, formInfo.fontScaleFollowSystem));
    napi_set_named_property(env, objContext, "supportedShapes",
        GetValidArray(env, CreateNativeArray(env, formInfo.supportShapes), "supportedShapes"));
    napi_set_named_property(env, objContext, "previewImages",
        GetValidArray(env, CreateNativeArray(env, formInfo.formPreviewImages), "previewImages"));
    napi_set_named_property(env, objContext, "renderingMode", CreateJsValue(env, formInfo.renderingMode));
    napi_set_named_property(env, objContext, "enableBlurBackground", CreateJsValue(env, formInfo.enableBlurBackground));
    napi_set_named_property(env, objContext, "funInteractionParams",
        GetValidArray(env, CreateFunInteractionParamsDatas(env, formInfo.funInteractionParams),
        "funInteractionParams"));
    napi_set_named_property(env, objContext, "sceneAnimationParams",
        GetValidArray(env, CreateSceneAnimationParamsDatas(env, formInfo.sceneAnimationParams),
        "sceneAnimationParams"));
    napi_set_named_property(env, objContext, "resizable", CreateJsValue(env, formInfo.resizable));
    napi_set_named_property(env, objContext, "groupId", CreateJsValue(env, formInfo.groupId));
    napi_set_named_property(env, objContext, "isStandbySupported", CreateJsValue(env, formInfo.standby.isSupported));
    napi_set_named_property(env, objContext, "isStandbyAdapted", CreateJsValue(env, formInfo.standby.isAdapted));
    napi_set_named_property(env, objContext, "isPrivacySensitive",
        CreateJsValue(env, formInfo.standby.isPrivacySensitive));
    napi_set_named_property(env, objContext, "isTemplateForm", CreateJsValue(env, formInfo.isTemplateForm));
    napi_set_named_property(env, objContext, "isColorModeRefreshEnabled",
        CreateJsValue(env, formInfo.isColorModeRefreshEnabled));
    if (formInfo.enableTint != BoolEnum::BOOL_UNSPECIFIED) {
        napi_set_named_property(env, objContext, "enableTint",
            CreateJsValue(env, formInfo.enableTint == BoolEnum::BOOL_TRUE));
    }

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
    napi_set_named_property(env, objContext, "abilityName", CreateJsValue(env, funInteractionParamsDatas.abilityName));
    napi_set_named_property(env, objContext, "targetBundleName",
        CreateJsValue(env, funInteractionParamsDatas.targetBundleName));
    napi_set_named_property(env, objContext, "subBundleName",
        CreateJsValue(env, funInteractionParamsDatas.subBundleName));
    napi_set_named_property(env, objContext, "keepStateDuration",
        CreateJsValue(env, funInteractionParamsDatas.keepStateDuration));
    return objContext;
}

napi_value CreateSceneAnimationParamsDatas(napi_env env, const FormSceneAnimationParams &sceneAnimationParamsDatas)
{
    napi_value objContext = nullptr;
    if (napi_create_object(env, &objContext) != napi_ok || objContext == nullptr) {
        HILOG_ERROR("[%{public}s]napi_create_object failed", __FUNCTION__);
        return nullptr;
    }
    napi_set_named_property(env, objContext, "abilityName", CreateJsValue(env, sceneAnimationParamsDatas.abilityName));
    napi_set_named_property(env, objContext, "disabledDesktopBehaviors",
        CreateJsValue(env, sceneAnimationParamsDatas.disabledDesktopBehaviors));
    napi_set_named_property(env, objContext, "triggerTypes",
        CreateNativeArray(env, sceneAnimationParamsDatas.triggerTypes));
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

    std::string formStr = std::to_string(formInstance.formId);
    napi_set_named_property(env, objContext, "formId", CreateJsValue(env, formStr));
    napi_set_named_property(env, objContext, "hostBundleName", CreateJsValue(env, formInstance.formHostName));
    napi_set_named_property(env, objContext, "visibilityType", CreateJsValue(env, formInstance.formVisiblity));
    napi_set_named_property(env, objContext, "dimension", CreateJsValue(env, formInstance.specification));
    napi_set_named_property(env, objContext, "bundleName", CreateJsValue(env, formInstance.bundleName));
    napi_set_named_property(env, objContext, "moduleName", CreateJsValue(env, formInstance.moduleName));
    napi_set_named_property(env, objContext, "abilityName", CreateJsValue(env, formInstance.abilityName));
    napi_set_named_property(env, objContext, "formName", CreateJsValue(env, formInstance.formName));
    napi_set_named_property(env, objContext, "formUsageState", CreateJsValue(env, formInstance.formUsageState));
    napi_set_named_property(env, objContext, "formDescription", CreateJsValue(env, formInstance.description));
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

void NapiFormUtil::RejectCurrentTask(napi_env env, NapiAsyncTask &task, int32_t errCode)
{
    if (errCode == ERR_OK) {
        return;
    }
    auto code = QueryRetCode(errCode);
    task.Reject(env, CreateJsError(env, code, QueryRetMsg(code)));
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

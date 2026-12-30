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

#ifndef OHOS_FORM_FWK_NAPI_FORM_UTIL_H
#define OHOS_FORM_FWK_NAPI_FORM_UTIL_H

#include <string>
#include <vector>

#include "form_info.h"
#include "form_info_filter.h"
#include "form_instance.h"
#include "form_instances_filter.h"
#include "form_service_info.h"
#include "peer_form_service_info.h"
#include "js_runtime_utils.h"
#include "napi/native_api.h"
#include "napi/native_common.h"
#include "napi/native_node_api.h"
#include "running_form_info.h"

namespace OHOS {
namespace AbilityRuntime {
// Frozen copies keep this inner header self-contained for external consumers;
// napi_form_util.cpp static_asserts parity with form_error_catalog.h.
const int32_t ERR_COMMON = 1;
const int32_t ERR_PERMISSION_DENY = 2;
const int32_t ERR_GET_INFO_FAILED = 4;
const int32_t ERR_GET_BUNDLE_FAILED = 5;
const int32_t ERR_GET_LAYOUT_FAILED = 6;
const int32_t ERR_ADD_INVALID_PARAM = 7;
const int32_t ERR_CFG_NOT_MATCH_ID = 8;
const int32_t ERR_NOT_EXIST_ID = 9;
const int32_t ERR_BIND_PROVIDER_FAILED = 10;
const int32_t ERR_MAX_SYSTEM_FORMS = 11;
const int32_t ERR_MAX_INSTANCES_PER_FORM = 12;
const int32_t ERR_OPERATION_FORM_NOT_SELF = 13;
const int32_t ERR_PROVIDER_DEL_FAIL = 14;
const int32_t ERR_MAX_FORMS_PER_CLIENT = 15;
const int32_t ERR_MAX_SYSTEM_TEMP_FORMS = 16;
const int32_t ERR_FORM_NO_SUCH_MODULE = 17;
const int32_t ERR_FORM_NO_SUCH_ABILITY = 18;
const int32_t ERR_FORM_NO_SUCH_DIMENSION = 19;
const int32_t ERR_FORM_FA_NOT_INSTALLED = 20;
const int32_t ERR_SYSTEM_RESPONSES_FAILED = 30;
const int32_t ERR_FORM_DUPLICATE_ADDED = 31;
const int32_t ERR_IN_RECOVERY = 36;
const int32_t ERR_DISTRIBUTED_SCHEDULE_FAILED = 37;

const int32_t CALLBACK_RETURN_MSG_SIZE = 2;
constexpr int BASE_REQUEST_CODE_NUM = 10;

struct AsyncCallbackInfoBase {
    napi_env env = nullptr;
    napi_async_work asyncWork = nullptr;
    napi_deferred deferred = nullptr;
    napi_ref callback = nullptr;

    explicit AsyncCallbackInfoBase(napi_env env) : env(env) {};
    virtual ~AsyncCallbackInfoBase() = default;;
};

struct AsyncErrMsgCallbackInfo {
    napi_env env;
    napi_async_work asyncWork;
    napi_deferred deferred;
    napi_ref callback;
    napi_value callbackValue;
    int code;
    int type;
};

struct NapiParamPackage {
    napi_env env;
    size_t argc;
    napi_value* argv;

    NapiParamPackage(napi_env env, size_t argc, napi_value* argv)
    {
        this->env = env;
        this->argc = argc;
        this->argv = argv;
    }
};

struct PropertyMap {
    const char* inputKey;
    // String is set as a reference so that the content of outPutKey can be modified.
    std::string& outPutKey;
};

class NapiFormUtil {
public:
    static bool Throw(napi_env env, int32_t errCode, const std::string &errMessage);

    static bool ThrowByInternalErrorCode(napi_env env, int32_t internalErrorCode);

    static bool ThrowByExternalErrorCode(napi_env env, int32_t externalErrorCode);

    static napi_value CreateErrorByInternalErrorCode(napi_env env, int32_t internalErrorCode);

    static napi_value CreateErrorByExternalErrorCode(napi_env env, int32_t externalErrorCode);

    static bool ThrowParamTypeError(napi_env env, const std::string &paramName, const std::string &type);

    static bool ThrowParamNumError(napi_env env, const std::string &gotNum, const std::string &expectedNum);

    static bool ThrowParamError(napi_env env, const std::string &extraMessage);

    static int ConvertStringToInt(const std::string &strInfo, int radix = BASE_REQUEST_CODE_NUM);

    static long long ConvertStringToLongLong(const std::string &strInfo, int radix = BASE_REQUEST_CODE_NUM);

    static void RejectCurrentTask(napi_env env, NapiAsyncTask &task, int32_t errCode);

    static int CatchErrorCode(napi_env env);

    // Keep d.ts-declared permission denials; converge other transport failures to the
    // TEMPLATE_FORM_IPC_CONNECTION_FAILED carrier (maps to the declared 16500050).
    static int32_t NormalizeIpcErrorCode(int32_t errCode);

    static napi_value StringifyJsObject(napi_env env, napi_value obj);

    // Paradigm B (ASYNC_INLINE) result tail: reject/resolve by (ret, result).
    static void CompleteAsyncInlineResult(napi_env env, NapiAsyncTask &task, int32_t ret, napi_value result);

    // Paradigm B (ASYNC_INLINE) scheduling: shared slot + worker/JS handoff.
    static napi_value ScheduleAsyncInline(const char *scheduleTag, napi_env env, napi_value lastParam,
        NapiAsyncTask::CompleteCallback complete);

    // argc guard tail: throw the param-num error, then return undefined.
    // The "[%{public}s]invalid argc" log stays at the call site so __FUNCTION__
    // and the FMS log tag keep resolving to the caller.
    static napi_value ArgcGuardFail(napi_env env, size_t argc, const char *spec);
private:
    static std::string CreateParamTypeErrorMessage(const std::string &paramName, const std::string &type);
};

// Legacy formhost_napi / formprovider_napi helpers.
std::string QueryRetMsg(int32_t errorCode);
int32_t QueryRetCode(int32_t innerErrorCode);
napi_value NapiGetResult(napi_env env, int iResult);
bool ConvertStringToInt64(const std::string &strInfo, int64_t &int64Value);
bool ConvertFormId(napi_env env, napi_value jsValue, int64_t &formId);
void InnerCreateCallbackRetMsg(napi_env env, int32_t code, napi_value (&result)[CALLBACK_RETURN_MSG_SIZE]);
void InnerCreatePromiseRetMsg(napi_env env, int32_t code, napi_value* result);
napi_value RetErrMsg(AsyncErrMsgCallbackInfo* asyncCallbackInfo);
napi_value RetErrMsgForCallback(AsyncErrMsgCallbackInfo *rawCallbackInfo);
napi_value RetErrMsgForPromise(AsyncErrMsgCallbackInfo* asyncCallbackInfo);
void ParseRunningFormInfoIntoNapi(napi_env env, const AppExecFwk::RunningFormInfo &runningFormInfo, napi_value &result);
AsyncErrMsgCallbackInfo *InitErrMsg(napi_env env, int32_t code, int32_t type, napi_value callbackValue);
napi_value CreateFormInfos(napi_env env, const std::vector<OHOS::AppExecFwk::FormInfo> &formInfos);
napi_value CreateRunningFormInfos(napi_env env,
    const std::vector<AppExecFwk::RunningFormInfo> &runningFormInfos);
napi_value CreateRunningFormInfo(napi_env env, const AppExecFwk::RunningFormInfo &runningFormInfo);
napi_value CreateFormInfo(napi_env env, const OHOS::AppExecFwk::FormInfo &formInfo);
napi_value CreateFormCustomizeDatas(
    napi_env env, const std::vector<OHOS::AppExecFwk::FormCustomizeData> &customizeDatas);
bool GetStringPropFromNapi(napi_env env, napi_value args, const char *name, std::string &out);
bool ParseParam(napi_env env, napi_value args, AppExecFwk::FormInstancesFilter &filter);
std::string GetStringFromNapi(napi_env env, napi_value value);
napi_value CreateFormInstances(napi_env env, const std::vector<AppExecFwk::FormInstance> &formInstances);
napi_value CreateFormInstance(napi_env env, const AppExecFwk::FormInstance &formInstance);


// Service discovery
napi_value CreatePeerFormHostServiceInfos(napi_env env,
    const std::vector<AppExecFwk::PeerFormHostServiceInfo> &services);
napi_value CreatePeerFormHostServiceInfo(napi_env env, const AppExecFwk::PeerFormHostServiceInfo &service);
bool ParsePeerFormHostServiceInfo(napi_env env, napi_value value, AppExecFwk::PeerFormHostServiceInfo &service);
bool ParseFormHostServiceInfo(napi_env env, napi_value value, AppExecFwk::FormHostServiceInfo &service);
bool ConvertFormInfoFilter(napi_env env, napi_value value, AppExecFwk::FormInfoFilter &formInfoFilter);
napi_value CreateFunInteractionParamsDatas(napi_env env,
    const OHOS::AppExecFwk::FormFunInteractionParams &funInteractionParamsDatas);
napi_value CreateSceneAnimationParamsDatas(napi_env env,
    const OHOS::AppExecFwk::FormSceneAnimationParams &sceneAnimationParamsDatas);
bool CreateFormRectInfo(napi_env env, napi_value value, AppExecFwk::Rect &rect);
// C++ Rect -> JS {left, top, width, height}; inverse of CreateFormRectInfo above.
napi_value CreateFormRect(napi_env env, const AppExecFwk::Rect &rect);
napi_value CreateNewRunningFormInfos(napi_env env,
    const std::vector<AppExecFwk::RunningFormInfo> &runningFormInfos);
napi_value CreateNewRunningFormInfo(napi_env env, const AppExecFwk::RunningFormInfo &runningFormInfo);
napi_value GetValidArray(napi_env env, napi_value value, const char *name);
}  // namespace AbilityRuntime
}  // namespace OHOS

#endif /* OHOS_FORM_FWK_NAPI_FORM_UTIL_H */

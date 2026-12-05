/*
 * Copyright (c) 2023-2026 Huawei Device Co., Ltd.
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

#include "js_form_agent.h"

#include <cinttypes>
#include <vector>

#include "fms_log_wrapper.h"
#include "form_constants.h"
#include "form_mgr_errors.h"
#include "form_mgr.h"
#include "form_histogram_utils.h"
#include "ipc_skeleton.h"
#include "js_runtime_utils.h"
#include "napi_common_util.h"
#include "napi_common_want.h"
#include "napi_form_util.h"
#include "napi/native_api.h"
#include "napi/native_node_api.h"
#include "runtime.h"
#include "form_cross_device_request.h"
#include "form_cross_device_publish_callback_stub.h"
#include "peer_form_service_info.h"

namespace OHOS {
namespace AbilityRuntime {
using namespace OHOS;
using namespace OHOS::AAFwk;
using namespace OHOS::AppExecFwk;
namespace {
constexpr size_t ARGS_SIZE_ZERO = 0;
constexpr size_t ARGS_SIZE_ONE = 1;
constexpr size_t ARGS_SIZE_TWO = 2;
constexpr size_t ARGS_SIZE_THREE = 3;
constexpr int32_t PARAM_INDEX_ZERO = 0;
constexpr int32_t PARAM_INDEX_ONE = 1;
constexpr int32_t PARAM_INDEX_TWO = 2;
constexpr bool HISTOGRAM_BOOLEAN_SAMPLE = true;
const std::string IS_FORM_AGENT = "isFormAgent";

bool UnwrapFormBindingData(napi_env env, napi_value value, std::string &out)
{
    napi_valuetype type = napi_undefined;
    napi_typeof(env, value, &type);
    if (type == napi_string) {
        return ConvertFromJsValue(env, value, out);
    }
    if (type != napi_object) {
        return false;
    }
    napi_value dataValue = nullptr;
    napi_get_named_property(env, value, "data", &dataValue);
    napi_valuetype dataType = napi_undefined;
    if (dataValue != nullptr) {
        napi_typeof(env, dataValue, &dataType);
    }
    if (dataType == napi_string) {
        return ConvertFromJsValue(env, dataValue, out);
    }
    if (dataType == napi_object) {
        napi_value globalValue = nullptr;
        napi_get_global(env, &globalValue);
        napi_value jsonValue = nullptr;
        napi_get_named_property(env, globalValue, "JSON", &jsonValue);
        napi_value stringifyValue = nullptr;
        napi_get_named_property(env, jsonValue, "stringify", &stringifyValue);
        if (stringifyValue == nullptr) {
            HILOG_ERROR("stringifyValue is nullptr");
            return false;
        }
        napi_value funcArgv[1] = { dataValue };
        napi_value transValue = nullptr;
        napi_call_function(env, jsonValue, stringifyValue, 1, funcArgv, &transValue);
        if (transValue == nullptr) {
            HILOG_ERROR("transValue is nullptr");
            return false;
        }
        return ConvertFromJsValue(env, transValue, out);
    }
    return false;
}
}

napi_value CreateCrossDeviceResultJsObject(napi_env env, const PublishFormCrossDeviceResult &result)
{
    napi_value obj = nullptr;
    napi_create_object(env, &obj);
    napi_set_named_property(env, obj, "formId", CreateJsValue(env, std::to_string(result.formId)));
    return obj;
}

// IPC callback stub: FMS pushes OnResult, PostTask dispatches to main thread for Promise resolve/reject.
// Holds a self-reference (selfRef_) to prevent premature destruction when the caller's sptr goes out
// of scope before the async IPC callback arrives. Released after OnResult completes on the main thread.
class JsFormCrossDevicePublishCallback : public FormCrossDevicePublishCallbackStub {
public:
    JsFormCrossDevicePublishCallback(napi_env env, napi_deferred deferred) : env_(env), deferred_(deferred) {}
    ~JsFormCrossDevicePublishCallback() override = default;

    void HoldSelfRef(const sptr<IRemoteObject> &ref)
    {
        selfRef_ = ref;
    }

    void ReleaseSelfRef()
    {
        selfRef_ = nullptr;
    }

    void OnResult(const PublishFormCrossDeviceResult &result) override
    {
        bool expected = false;
        if (!done_.compare_exchange_strong(expected, true)) {
            return; // prevent duplicate callback
        }
        auto resultPtr = std::make_shared<PublishFormCrossDeviceResult>(result);
        auto mainHandler = std::make_shared<EventHandler>(EventRunner::GetMainEventRunner());
        mainHandler->PostTask([this, resultPtr, mainHandler]() {
            if (env_ == nullptr) {
                selfRef_ = nullptr;
                return;
            }
            napi_handle_scope scope = nullptr;
            napi_open_handle_scope(env_, &scope);
            if (resultPtr->errCode == ERR_OK) {
                napi_resolve_deferred(env_, deferred_, CreateCrossDeviceResultJsObject(env_, *resultPtr));
            } else {
                napi_reject_deferred(env_, deferred_,
                    NapiFormUtil::CreateErrorByInternalErrorCode(env_, resultPtr->errCode));
            }
            if (scope != nullptr) {
                napi_close_handle_scope(env_, scope);
            }
            selfRef_ = nullptr; // release self-reference after Promise settled
            },
            "JsFormCrossDevicePublishCallback::OnResult");
    }

private:
    napi_env env_ = nullptr;
    napi_deferred deferred_ = nullptr;
    std::atomic<bool> done_{false};
    sptr<IRemoteObject> selfRef_;
};

void JsFormAgent::Finalizer(napi_env env, void *data, void *hint)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::unique_ptr<JsFormAgent>(static_cast<JsFormAgent *>(data));
}

napi_value JsFormAgent::RequestPublishForm(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormAgent, OnRequestPublishForm);
}

napi_value JsFormAgent::OnRequestPublishForm(napi_env env, size_t argc, napi_value* argv)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.Agent.requestPublishForm", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (env == nullptr || argc < ARGS_SIZE_ONE || argc > ARGS_SIZE_TWO) {
        HILOG_ERROR("[%{public}s]invalid argc", __FUNCTION__);
        NapiFormUtil::ThrowParamNumError(env, std::to_string(argc), "1 or 2");
        return CreateJsUndefined(env);
    }

    auto asyncCallbackInfo = std::make_shared<RequestPublishFormCallbackInfo>();
    decltype(argc) convertArgc = 0;
    napi_valuetype paramZeroType = napi_undefined;
    napi_typeof(env, argv[0], &paramZeroType);
    if (paramZeroType != napi_object) {
        HILOG_ERROR("formId not napi_object");
        NapiFormUtil::ThrowParamTypeError(env, "want", "Want");
        return CreateJsUndefined(env);
    }

    if (!AppExecFwk::UnwrapWant(env, argv[PARAM_INDEX_ZERO], asyncCallbackInfo->want)) {
        HILOG_ERROR("fail convert want");
        NapiFormUtil::ThrowParamError(env, "Failed to convert want.");
        return CreateJsUndefined(env);
    }

    convertArgc++;
    auto apiResult = std::make_shared<int32_t>();
    auto formId = std::make_shared<int64_t>();
    NapiAsyncTask::ExecuteCallback execute = [asyncCallbackInfo, cardId = formId, ret = apiResult]() {
        asyncCallbackInfo->want.SetParam(IS_FORM_AGENT, true);
        *ret = FormMgr::GetInstance().RequestPublishForm(asyncCallbackInfo->want, false,
            asyncCallbackInfo->formProviderData, *cardId, asyncCallbackInfo->formDataProxies);
        if (*ret != ERR_OK) {
            HILOG_ERROR("fail RequestPublishForm startAbility");
            return;
        }
        *ret = FormMgr::GetInstance().AcquireAddFormResult(*cardId);
    };

    NapiAsyncTask::CompleteCallback complete =
        [formId, ret = apiResult](napi_env env, NapiAsyncTask &task, int32_t status) {
        if (*ret == ERR_OK) {
            HILOG_INFO("Sucess");
            task.ResolveWithNoError(env, CreateJsValue(env, std::to_string(*formId)));
        } else {
            HILOG_ERROR("fail");
            task.Reject(env, NapiFormUtil::CreateErrorByInternalErrorCode(env, *ret));
        }
    };
    napi_value lastParam = (argc <= convertArgc) ? nullptr : argv[convertArgc];
    napi_value result = nullptr;
    NapiAsyncTask::ScheduleWithDefaultQos("JsFormAgent::OnRequestPublishForm",
        env, CreateAsyncTaskWithLastParam(env, lastParam, std::move(execute), std::move(complete), &result));
    return result;
}

napi_value JsFormAgent::GetAvailableFormHostServices(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormAgent, OnGetAvailableFormHostServices);
}

napi_value JsFormAgent::RequestDeleteForms(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormAgent, OnRequestDeleteForms);
}

bool JsFormAgent::ParseRequestDeleteFormsParams(napi_env env, size_t argc, napi_value* argv,
    std::vector<int64_t> &formIdList)
{
    if (env == nullptr || argc < ARGS_SIZE_ONE || argc > ARGS_SIZE_TWO) {
        HILOG_ERROR("[%{public}s]invalid argc", __FUNCTION__);
        NapiFormUtil::ThrowParamNumError(env, std::to_string(argc), "1 or 2");
        return false;
    }
    bool isArray = false;
    napi_is_array(env, argv[PARAM_INDEX_ZERO], &isArray);
    if (!isArray) {
        HILOG_ERROR("[%{public}s]formIds is not array", __FUNCTION__);
        NapiFormUtil::ThrowParamTypeError(env, "formIds", "Array<string>");
        return false;
    }
    uint32_t arrayLength = 0;
    napi_get_array_length(env, argv[PARAM_INDEX_ZERO], &arrayLength);
    if (arrayLength == 0) {
        HILOG_ERROR("[%{public}s]formIds is empty", __FUNCTION__);
        NapiFormUtil::ThrowParamError(env, "The formIds is empty.");
        return false;
    }
    for (uint32_t i = 0; i < arrayLength; i++) {
        napi_value element = nullptr;
        napi_get_element(env, argv[PARAM_INDEX_ZERO], i, &element);
        std::string formIdStr;
        int64_t parsedFormId = 0;
        if (!ConvertFromJsValue(env, element, formIdStr) || formIdStr.empty() ||
            !ConvertStringToInt64(formIdStr, parsedFormId)) {
            HILOG_ERROR("[%{public}s]parse formId failed, index %{public}u", __FUNCTION__, i);
            NapiFormUtil::ThrowParamTypeError(env, "formIds", "Array<string>");
            return false;
        }
        formIdList.push_back(parsedFormId);
    }
    return true;
}

napi_value JsFormAgent::OnRequestDeleteForms(napi_env env, size_t argc, napi_value* argv)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.Agent.requestDeleteForms", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::vector<int64_t> formIdList;
    if (!ParseRequestDeleteFormsParams(env, argc, argv, formIdList)) {
        return CreateJsUndefined(env);
    }

    auto apiResult = std::make_shared<int32_t>();
    auto successCount = std::make_shared<int32_t>();
    NapiAsyncTask::ExecuteCallback execute = [formIdList, ret = apiResult, count = successCount]() {
        *ret = FormMgr::GetInstance().RequestDeleteForms(formIdList, *count);
        if (*ret != ERR_OK) {
            HILOG_ERROR("fail RequestDeleteForms, errCode %{public}d", *ret);
        }
    };

    NapiAsyncTask::CompleteCallback complete =
        [ret = apiResult, count = successCount](napi_env env, NapiAsyncTask &task, int32_t status) {
        if (*ret != ERR_OK) {
            task.Reject(env, NapiFormUtil::CreateErrorByInternalErrorCode(env, *ret));
            return;
        }
        napi_value jsResult = nullptr;
        napi_create_uint32(env, static_cast<uint32_t>(*count), &jsResult);
        task.ResolveWithNoError(env, jsResult);
    };
    napi_value lastParam = (argc <= ARGS_SIZE_ONE) ? nullptr : argv[PARAM_INDEX_ONE];
    napi_value result = nullptr;
    NapiAsyncTask::ScheduleWithDefaultQos("JsFormAgent::OnRequestDeleteForms",
        env, CreateAsyncTaskWithLastParam(env, lastParam, std::move(execute), std::move(complete), &result));
    return result;
}

napi_value JsFormAgent::RequestPublishFormCrossDevice(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormAgent, OnRequestPublishFormCrossDevice);
}

napi_value JsFormAgent::OnGetAvailableFormHostServices(napi_env env, size_t argc, napi_value *argv)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (argc > ARGS_SIZE_ZERO) {
        HILOG_ERROR("invalid argc %{public}zu", argc);
        NapiFormUtil::ThrowParamNumError(env, std::to_string(argc), "0");
        return CreateJsUndefined(env);
    }
    auto services = std::make_shared<std::vector<PeerFormHostServiceInfo>>();
    auto retCode = std::make_shared<int32_t>();
    NapiAsyncTask::ExecuteCallback execute = [services, retCode]() {
        *retCode = FormMgr::GetInstance().GetAvailableFormHostServices(*services);
    };
    NapiAsyncTask::CompleteCallback complete = [services, retCode](napi_env env, NapiAsyncTask &task, int32_t status) {
        if (*retCode == ERR_OK) {
            task.ResolveWithNoError(env, CreatePeerFormHostServiceInfos(env, *services));
        } else {
            task.Reject(env, NapiFormUtil::CreateErrorByInternalErrorCode(env, *retCode));
        }
    };
    napi_value result = nullptr;
    NapiAsyncTask::ScheduleWithDefaultQos("JsFormAgent::OnGetAvailableFormHostServices",
        env, CreateAsyncTaskWithLastParam(env, nullptr, std::move(execute), std::move(complete), &result));
    return result;
}

napi_value JsFormAgent::OnRequestPublishFormCrossDevice(napi_env env, size_t argc, napi_value *argv)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (argc < ARGS_SIZE_TWO) {
        NapiFormUtil::ThrowParamNumError(env, std::to_string(argc), "2");
        return CreateJsUndefined(env);
    }
    AppExecFwk::PeerFormHostServiceInfo peerServiceInfo;
    if (!ParsePeerFormHostServiceInfo(env, argv[PARAM_INDEX_ZERO], peerServiceInfo)) {
        NapiFormUtil::ThrowParamTypeError(env, "peerServiceInfo", "PeerFormHostServiceInfo");
        return CreateJsUndefined(env);
    }
    Want want;
    if (!AppExecFwk::UnwrapWant(env, argv[PARAM_INDEX_ONE], want)) {
        NapiFormUtil::ThrowParamTypeError(env, "want", "Want");
        return CreateJsUndefined(env);
    }
    std::string formProviderDataStr;
    if (argc >= ARGS_SIZE_THREE) {
        if (!UnwrapFormBindingData(env, argv[PARAM_INDEX_TWO], formProviderDataStr)) {
            NapiFormUtil::ThrowParamTypeError(env, "formBindingData", "FormBindingData");
            return CreateJsUndefined(env);
        }
    }
    FormCrossDeviceRequest req;
    req.peerNetworkId = peerServiceInfo.networkId;
    if (!ConvertStringToInt64(peerServiceInfo.serviceId, req.peerServiceId)) {
        NapiFormUtil::ThrowParamTypeError(env, "peerServiceId", "number");
        return CreateJsUndefined(env);
    }
    req.want = want;
    req.formProviderData = formProviderDataStr;

    napi_deferred deferred = nullptr;
    napi_value promise = nullptr;
    napi_create_promise(env, &deferred, &promise);
    sptr<JsFormCrossDevicePublishCallback> cb = new (std::nothrow) JsFormCrossDevicePublishCallback(env, deferred);
    if (cb == nullptr) {
        napi_reject_deferred(env, deferred,
            NapiFormUtil::CreateErrorByInternalErrorCode(env, ERR_APPEXECFWK_FORM_COMMON_CODE));
        return promise;
    }
    cb->HoldSelfRef(cb);
    sptr<IRemoteObject> callerToken = IPCSkeleton::GetContextObject();
    ErrCode ret = FormMgr::GetInstance().RequestPublishFormCrossDevice(req, callerToken, cb);
    if (ret != ERR_OK) {
        napi_reject_deferred(env, deferred, NapiFormUtil::CreateErrorByInternalErrorCode(env, ret));
        cb->ReleaseSelfRef();
    }
    return promise;
}

napi_value JsFormAgent::GetVisibleFormRect(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormAgent, OnGetVisibleFormRect);
}

napi_value JsFormAgent::OnGetVisibleFormRect(napi_env env, size_t argc, napi_value* argv)
{
    if (argc != ARGS_SIZE_ONE) {
        HILOG_ERROR("wrong number of arguments");
        NapiFormUtil::ThrowParamNumError(env, std::to_string(argc), "1");
        return CreateJsUndefined(env);
    }

    int64_t formId = 0;
    if (!ConvertFormId(env, argv[PARAM_INDEX_ZERO], formId)) {
        HILOG_ERROR("convert formId failed");
        NapiFormUtil::ThrowParamError(env, "The formId is invalid");
        return CreateJsUndefined(env);
    }

    auto rect = std::make_shared<Rect>();
    auto errCode = std::make_shared<int32_t>();
    NapiAsyncTask::ExecuteCallback execute = [formId, rect, errCode]() {
        *errCode = FormMgr::GetInstance().GetVisibleFormRect(formId, *rect);
    };

    NapiAsyncTask::CompleteCallback complete =
        [rect, errCode](napi_env env, NapiAsyncTask &task, int32_t status) {
            // Any failure is uniformly mapped by the error table; codes outside the
            // d.ts contract (proxy miss / IPC send / parcel) converge to 16500050.
            if (errCode == nullptr || rect == nullptr || *errCode != ERR_OK) {
                int32_t code = (errCode == nullptr) ? ERR_APPEXECFWK_FORM_GET_INFO_FAILED : *errCode;
                if (code == ERR_APPEXECFWK_FORM_COMMON_CODE || code == ERR_APPEXECFWK_FORM_SEND_FMS_MSG ||
                    code == ERR_APPEXECFWK_PARCEL_ERROR) {
                    code = ERR_APPEXECFWK_TEMPLATE_FORM_IPC_CONNECTION_FAILED;
                }
                task.Reject(env, NapiFormUtil::CreateErrorByInternalErrorCode(env, code));
                return;
            }
            napi_handle_scope scope = nullptr;
            napi_open_handle_scope(env, &scope);
            if (scope == nullptr) {
                task.Reject(env, NapiFormUtil::CreateErrorByInternalErrorCode(
                    env, ERR_APPEXECFWK_FORM_GET_INFO_FAILED));
                return;
            }
            task.ResolveWithNoError(env, CreateFormRect(env, *rect));
            napi_close_handle_scope(env, scope);
        };

    napi_value result = nullptr;
    NapiAsyncTask::ScheduleWithDefaultQos("JsFormAgent::OnGetVisibleFormRect",
        env, CreateAsyncTaskWithLastParam(env, nullptr, std::move(execute), std::move(complete), &result));
    return result;
}

napi_value JsFormAgent::UpdateFormCrossBundle(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormAgent, OnUpdateFormCrossBundle);
}

bool JsFormAgent::ParseUpdateFormCrossBundleParams(napi_env env, size_t argc, napi_value *argv,
    std::shared_ptr<UpdateFormCrossBundleCallbackInfo> &callbackInfo, napi_value &lastParam)
{
    if (env == nullptr || argc < ARGS_SIZE_TWO) {
        HILOG_ERROR("[%{public}s]invalid argc", __FUNCTION__);
        NapiFormUtil::ThrowParamNumError(env, std::to_string(argc), "2");
        return false;
    }

    std::string formIdStr;
    if (!ConvertFromJsValue(env, argv[0], formIdStr) || formIdStr.empty()) {
        HILOG_ERROR("formId is invalid");
        NapiFormUtil::ThrowParamError(env, "formId is invalid");
        return false;
    }

    std::string formDataStr;
    if (!UnwrapFormBindingData(env, argv[1], formDataStr)) {
        NapiFormUtil::ThrowParamError(env, "formBindingData is invalid");
        return false;
    }

    callbackInfo = std::make_shared<UpdateFormCrossBundleCallbackInfo>();
    if (!ConvertStringToInt64(formIdStr, callbackInfo->formId)) {
        HILOG_ERROR("formId ConvertStringToInt64 failed");
        NapiFormUtil::ThrowParamError(env, "formId is invalid");
        return false;
    }
    callbackInfo->formBindingData = std::make_shared<OHOS::AppExecFwk::FormProviderData>(formDataStr);

    lastParam = (argc <= ARGS_SIZE_TWO) ? nullptr : argv[ARGS_SIZE_TWO];
    return true;
}

napi_value JsFormAgent::OnUpdateFormCrossBundle(napi_env env, size_t argc, napi_value *argv)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.Agent.updateFormCrossBundle", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_INFO("[%{public}s]call", __FUNCTION__);

    std::shared_ptr<UpdateFormCrossBundleCallbackInfo> asyncCallbackInfo;
    napi_value lastParam = nullptr;
    if (!ParseUpdateFormCrossBundleParams(env, argc, argv, asyncCallbackInfo, lastParam)) {
        return CreateJsUndefined(env);
    }

    auto apiResult = std::make_shared<int32_t>();
    NapiAsyncTask::ExecuteCallback execute = [asyncCallbackInfo, ret = apiResult]() {
        *ret = FormMgr::GetInstance().UpdateFormCrossBundle(
            asyncCallbackInfo->formId, *asyncCallbackInfo->formBindingData);
    };

    NapiAsyncTask::CompleteCallback complete =
        [ret = apiResult](napi_env env, NapiAsyncTask &task, int32_t /*status*/) {
        napi_handle_scope scope = nullptr;
        napi_open_handle_scope(env, &scope);
        if (scope == nullptr) {
            HILOG_ERROR("null scope");
            return;
        }
        if (*ret == ERR_OK) {
            task.ResolveWithNoError(env, CreateJsUndefined(env));
        } else {
            task.Reject(env, NapiFormUtil::CreateErrorByInternalErrorCode(env, *ret));
        }
        napi_close_handle_scope(env, scope);
    };

    napi_value result = nullptr;
    NapiAsyncTask::ScheduleWithDefaultQos("JsFormAgent::OnUpdateFormCrossBundle",
        env, CreateAsyncTaskWithLastParam(env, lastParam, std::move(execute), std::move(complete), &result));
    return result;
}
}  // namespace AbilityRuntime
}  // namespace OHOS

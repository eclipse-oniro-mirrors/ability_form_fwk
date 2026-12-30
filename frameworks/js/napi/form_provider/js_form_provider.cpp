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

#include "js_form_provider.h"

#include <cinttypes>
#include <vector>

#include "fms_log_wrapper.h"
#include "form_constants.h"
#ifdef NO_RUNTIME_EMULATOR
#include "form_event_hiappevent.h"
#endif
#include "form_instance.h"
#include "form_mgr_errors.h"
#include "form_mgr.h"
#include "form_histogram_utils.h"
#include "running_form_info.h"
#include "js_runtime_utils.h"
#include "ipc_skeleton.h"
#include "napi_base_context.h"
#include "napi_common_util.h"
#include "napi_common_want.h"
#include "napi_form_util.h"
#include "napi_entry_hook.h"
#include "napi/native_api.h"
#include "napi/native_node_api.h"
#include "tokenid_kit.h"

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
constexpr size_t ARGS_SIZE_FOUR = 4;
constexpr int REF_COUNT = 1;
constexpr bool HISTOGRAM_BOOLEAN_SAMPLE = true;
const std::string IS_FORM_AGENT = "isFormAgent";
enum class ActivationState : int32_t {
    Deactivated = 0,
    Activated = 1
};

bool CheckParamNum(napi_env env, size_t argc, size_t minParamNum, size_t maxParamNum)
{
    HILOG_DEBUG("argc is %{public}zu,param range is [%{public}zu,%{public}zu]", argc, minParamNum, maxParamNum);
    if (argc > maxParamNum || argc < minParamNum) {
        HILOG_ERROR("invalid param number %{public}zu", argc);
        std::string errMsg = "[" + std::to_string(minParamNum) + ", " + std::to_string(maxParamNum) + "]";
        NapiFormUtil::ThrowParamNumError(env, std::to_string(argc), errMsg);
        return false;
    }
    return true;
}

static bool ConvertFormInfoFilterThrow(napi_env env, napi_value jsValue, AppExecFwk::FormInfoFilter &formInfoFilter)
{
    napi_valuetype jsValueType = napi_undefined;
    napi_typeof(env, jsValue, &jsValueType);
    if (jsValueType != napi_object) {
        HILOG_ERROR("an object is expected,but an argument of different type is passed in");
        NapiFormUtil::ThrowParamTypeError(env, "filter", "formInfo.FormInfoFilter");
        return false;
    }

    napi_value nativeDataValue = nullptr;
    napi_status ret = napi_get_named_property(env, jsValue, "moduleName", &nativeDataValue);
    if (ret != napi_ok) {
        HILOG_ERROR("get property failed");
        NapiFormUtil::ThrowParamError(env, "Failed to get property.");
        return false;
    }
    napi_valuetype nativeDataValueType = napi_undefined;
    napi_typeof(env, nativeDataValue, &nativeDataValueType);
    if (nativeDataValue == nullptr || (nativeDataValueType != napi_undefined &&
        !ConvertFromJsValue(env, nativeDataValue, formInfoFilter.moduleName))) {
        HILOG_ERROR("convert nativeDataValue failed");
        NapiFormUtil::ThrowParamError(env, "Failed to convert FormInfoFilter.");
        return false;
    }

    HILOG_INFO("module:%{public}s", formInfoFilter.moduleName.c_str());

    return true;
}

bool CheckUIAbilityContext(napi_env env, napi_value jsContextValue)
{
    bool stageMode = false;
    napi_status status = OHOS::AbilityRuntime::IsStageContext(env, jsContextValue, stageMode);
    if (status != napi_ok || !stageMode) {
        NapiFormUtil::ThrowParamError(env, "Parse param context failed, must be a context of stageMode.");
        return false;
    }

    auto context = OHOS::AbilityRuntime::GetStageModeContext(env, jsContextValue);
    if (context == nullptr) {
        NapiFormUtil::ThrowParamError(env, "Parse param context failed, must not be nullptr.");
        return false;
    }

    auto abilityContext = AbilityRuntime::Context::ConvertTo<AbilityRuntime::AbilityContext>(context);
    if (abilityContext == nullptr) {
        NapiFormUtil::ThrowParamError(env, "The context is not ability context.");
        return false;
    }
    return true;
}
}

static std::string GetStringByProp(napi_env env, napi_value value, const std::string &prop)
{
    HILOG_DEBUG("GetStringByProp start");
    std::string result;
    bool propExist = false;
    napi_value propValue = nullptr;
    napi_valuetype valueType = napi_undefined;
    napi_has_named_property(env, value, prop.c_str(), &propExist);
    if (!propExist) {
        HILOG_ERROR("prop[%{public}s]absent", prop.c_str());
        return result;
    }
    napi_get_named_property(env, value, prop.c_str(), &propValue);
    if (propValue == nullptr) {
        HILOG_ERROR("prop[%{public}s]get error", prop.c_str());
        return result;
    }
    napi_typeof(env, propValue, &valueType);
    if (valueType != napi_string) {
        HILOG_ERROR("prop[%{public}s]not string", prop.c_str());
        return result;
    }
    size_t size = 0;
    if (napi_get_value_string_utf8(env, propValue, nullptr, 0, &size) != napi_ok) {
        HILOG_ERROR("prop[%{public}s]get size error", prop.c_str());
        return result;
    }
    if (size > static_cast<size_t>(AppExecFwk::Constants::MAX_FORM_PROVIDER_DATA_BUFFER_SIZE)) {
        HILOG_ERROR("prop[%{public}s]size exceed limit", prop.c_str());
        return "";
    }
    result.resize(size + 1);
    if (napi_get_value_string_utf8(env, propValue, result.data(), (size + 1), &size) != napi_ok) {
        HILOG_ERROR("prop[%{public}s]get value error", prop.c_str());
        return "";
    }
    return result;
}

void JsFormProvider::Finalizer(napi_env env, void *data, void *hint)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::unique_ptr<JsFormProvider>(static_cast<JsFormProvider *>(data));
}

napi_value JsFormProvider::GetFormsInfo(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnGetFormsInfo);
}

bool JsFormProvider::OnGetFormsInfoParseParam(NapiParamPackage &napiParam,
    size_t &convertArgc, bool &isPromise, AppExecFwk::FormInfoFilter &formInfoFilter)
{
    napi_env env = napiParam.env;
    size_t argc  = napiParam.argc;
    napi_value* argv = napiParam.argv;
    // GetformsInfo()
    if (argc == ARGS_SIZE_ZERO) {
        isPromise = true;
    }
    if (argc == ARGS_SIZE_ONE) {
        napi_valuetype argvZeroType = napi_undefined;
        napi_typeof(env, argv[PARAM0], &argvZeroType);
        if (argvZeroType != napi_undefined) {
            // GetformsInfo(*)
            if (argvZeroType == napi_function) {
                // GetformsInfo(callback)
                isPromise = false;
            } else {
                // GetformsInfo(*);GetformsInfo(fliter)
                if (ConvertFormInfoFilterThrow(env, argv[PARAM0], formInfoFilter)) {
                    convertArgc++;
                    isPromise = true;
                } else {
                    // no default value
                    return false;
                }
            }
        } else {
            isPromise = true;
        }
    }

    if (argc >= ARGS_SIZE_TWO) {
        napi_valuetype argvType = napi_undefined;
        napi_typeof(env, argv[PARAM0], &argvType);
        if (argvType != napi_undefined) {
            if (argvType == napi_function) {
                // GetformsInfo(callback, *)
                isPromise = false;
            } else {
                // GetformsInfo(fliter, *) || GetformsInfo(fliter, callback)
                if (ConvertFormInfoFilterThrow(env, argv[PARAM0], formInfoFilter)) {
                    convertArgc++;
                    // GetformsInfo(fliter, callback)
                    napi_valuetype paramTwoType = napi_undefined;
                    napi_typeof(env, argv[PARAM1], &paramTwoType);
                    isPromise = paramTwoType != napi_function;
                } else {
                    HILOG_ERROR("convert form info filter failed");
                    return false;
                }
            }
        } else {
            isPromise = true;
        }
    }
    return true;
}

static constexpr AppExecFwk::MethodSpec kGetFormsInfoSpec = {
    "JsFormProvider::OnGetFormsInfo",
    AppExecFwk::EntryPolicy::ASYNC_INLINE
};

napi_value JsFormProvider::OnGetFormsInfo(napi_env env, size_t argc, napi_value* argv)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    size_t convertArgc = 0;
    bool isPromise = false;
    FormInfoFilter formInfoFilter;

    NapiParamPackage napiParam(env, argc, argv);

    if (!OnGetFormsInfoParseParam(napiParam, convertArgc, isPromise, formInfoFilter)) {
        HILOG_ERROR("[%{public}s]parse param failed", __FUNCTION__);
        return CreateJsUndefined(env);
    }

    auto formInfos = std::make_shared<std::vector<FormInfo>>();
    napi_value lastParam = isPromise ? nullptr : argv[convertArgc];
    return NapiEntryFlow::AsyncInline(kGetFormsInfoSpec, env, lastParam,
        [formInfoFilter, formInfos]() {
            return FormMgr::GetInstance().GetFormsInfo(formInfoFilter, *formInfos);
        },
        [formInfos](napi_env env) -> napi_value {
            return CreateFormInfos(env, *formInfos);
        });
}

napi_value JsFormProvider::GetPublishedFormInfoById(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnGetPublishedFormInfoById);
}

static constexpr AppExecFwk::MethodSpec kGetPublishedFormInfoByIdSpec = {
    "JsFormProvider::OnGetPublishedFormInfoById",
    AppExecFwk::EntryPolicy::ASYNC_INLINE
};

napi_value JsFormProvider::OnGetPublishedFormInfoById(napi_env env, size_t argc, napi_value* argv)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.Provider.getPublishedFormInfoById", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (CheckParamNum(env, argc, ARGS_SIZE_ONE, ARGS_SIZE_TWO) == false) {
        return CreateJsUndefined(env);
    }
    napi_valuetype paramZeroType = napi_undefined;
    napi_typeof(env, argv[PARAM0], &paramZeroType);
    if (paramZeroType != napi_string) {
        NapiFormUtil::ThrowParamTypeError(env, "formId", "string");
        return CreateJsUndefined(env);
    }
    int64_t formId = 0;
    std::string strFormId;
    if (!ConvertFromJsValue(env, argv[PARAM0], strFormId)) {
        HILOG_ERROR("[%{public}s]ConvertFromJsValue failed", __FUNCTION__);
        NapiFormUtil::ThrowParamTypeError(env, "formId", "string");
        return CreateJsUndefined(env);
    }
    if (!ConvertStringToInt64(strFormId, formId)) {
        HILOG_ERROR("[%{public}s]convert form string failed", __FUNCTION__);
        NapiFormUtil::ThrowParamError(env, "Failed to convert formId.");
        return CreateJsUndefined(env);
    }

    HILOG_INFO("before GetPublishedFormInfoById,formId:%{public}" PRId64, formId);
    auto formInfo = std::make_shared<RunningFormInfo>();
    napi_value lastParam = (argc == ARGS_SIZE_TWO) ? argv[PARAM1] : nullptr;
    return NapiEntryFlow::AsyncInline(kGetPublishedFormInfoByIdSpec, env, lastParam,
        [formId, formInfo]() {
            return FormMgr::GetInstance().GetPublishedFormInfoById(formId, *formInfo);
        },
        [formInfo](napi_env env) -> napi_value {
            return CreateRunningFormInfo(env, *formInfo);
        });
}

napi_value JsFormProvider::GetPublishedFormInfos(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnGetPublishedFormInfos);
}

static constexpr AppExecFwk::MethodSpec kGetPublishedFormInfosSpec = {
    "JsFormProvider::OnGetPublishedFormInfos",
    AppExecFwk::EntryPolicy::ASYNC_INLINE
};

napi_value JsFormProvider::OnGetPublishedFormInfos(napi_env env, size_t argc, napi_value* argv)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.Provider.getPublishedFormInfos", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    auto formInfos = std::make_shared<std::vector<RunningFormInfo>>();
    return NapiEntryFlow::AsyncInline(kGetPublishedFormInfosSpec, env, nullptr,
        [formInfos]() {
            return FormMgr::GetInstance().GetPublishedFormInfos(*formInfos);
        },
        [formInfos](napi_env env) -> napi_value {
            return CreateRunningFormInfos(env, *formInfos);
        });
}
napi_value JsFormProvider::OpenFormManager(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnOpenFormManager);
}

napi_value JsFormProvider::OnOpenFormManager(napi_env env, size_t argc, napi_value* argv)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.Provider.openFormManager", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    Want want;
    if (!AppExecFwk::UnwrapWant(env, argv[PARAM0], want)) {
        HILOG_ERROR("[%{public}s]fail convert want", __FUNCTION__);
        NapiFormUtil::ThrowParamError(env, "Failed to convert want.");
        return CreateJsUndefined(env);
    }

    const std::string bundleName = want.GetBundle();
    const std::string abilityName = want.GetElement().GetAbilityName();
    want.SetElementName(bundleName, abilityName);

#ifdef NO_RUNTIME_EMULATOR
    time_t beginTime = time(nullptr);
    PublishFormData publishFormData = {want.GetBundle(), want.GetElement().GetAbilityName(),
        want.GetIntParam(Constants::PARAM_FORM_DIMENSION_KEY, -1),
        want.GetStringParam(Constants::PARAM_MODULE_NAME_KEY),
        want.GetStringParam(Constants::PARAM_FORM_NAME_KEY)};
#endif
    auto ret = FormMgr::GetInstance().OpenFormManagePage(want);
#ifdef NO_RUNTIME_EMULATOR
    std::thread([ret, beginTime, publishFormData]() {
        int64_t processorId = FormEventHiAppEvent::AddProcessor();
        HILOG_INFO("[%{public}s]Add processor begin.Processor id is %{public}" PRId64, __FUNCTION__, processorId);
        FormEventHiAppEvent::WriteAppFormEndEvent(ret, beginTime, "OpenFormManager", publishFormData,
            processorId);
    }).detach();
#endif
    if (ret != ERR_OK) {
        if (ret == ERR_APPEXECFWK_FORM_INVALID_BUNDLENAME) {
            ret = ERR_APPEXECFWK_FORM_OPEN_MANAGER_BUNDLE_MISMATCH;
        } else if (ret == ERR_APPEXECFWK_FORM_NOT_TRUST) {
            ret = ERR_APPEXECFWK_FORM_OPEN_MANAGER_NOT_FOREGROUND;
        }
        int32_t externalErrorCode = 0;
        std::string errorMessage;
        FormMgr::GetInstance().GetExternalError(ret, externalErrorCode, errorMessage);
        HILOG_ERROR("fail to OpenFormManagePage, errorCode:%{public}d, errorMessage:%{public}s",
            externalErrorCode, errorMessage.c_str());
        NapiFormUtil::Throw(env, externalErrorCode, errorMessage);
    }
    return CreateJsUndefined(env);
}

napi_value JsFormProvider::OpenFormManagerCrossBundle(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnOpenFormManagerCrossBundle);
}

napi_value JsFormProvider::OnOpenFormManagerCrossBundle(napi_env env, size_t argc, napi_value* argv)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.Provider.openFormManagerCrossBundle", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    Want want;
    if (!AppExecFwk::UnwrapWant(env, argv[PARAM0], want)) {
        HILOG_ERROR("[%{public}s]fail convert want", __FUNCTION__);
        NapiFormUtil::ThrowParamError(env, "Failed to convert want.");
        return CreateJsUndefined(env);
    }

    const std::string bundleName = want.GetBundle();
    const std::string abilityName = want.GetElement().GetAbilityName();
    want.SetElementName(bundleName, abilityName);

#ifdef NO_RUNTIME_EMULATOR
    time_t beginTime = time(nullptr);
    PublishFormData publishFormData = {want.GetBundle(), want.GetElement().GetAbilityName(),
        want.GetIntParam(Constants::PARAM_FORM_DIMENSION_KEY, -1),
        want.GetStringParam(Constants::PARAM_MODULE_NAME_KEY),
        want.GetStringParam(Constants::PARAM_FORM_NAME_KEY)};
#endif
    auto ret = FormMgr::GetInstance().StartAbilityByCrossBundle(want);
#ifdef NO_RUNTIME_EMULATOR
    std::thread([ret, beginTime, publishFormData]() {
        int64_t processorId = FormEventHiAppEvent::AddProcessor();
        HILOG_INFO("[%{public}s]Add processor begin.Processor id is %{public}" PRId64, __FUNCTION__, processorId);
        FormEventHiAppEvent::WriteAppFormEndEvent(ret, beginTime, "OpenFormManagerCrossBundle", publishFormData,
            processorId);
    }).detach();
#endif
    if (ret != ERR_OK) {
        NapiFormUtil::ThrowByInternalErrorCode(env, ret);
    }
    return CreateJsUndefined(env);
}

napi_value JsFormProvider::SetFormNextRefreshTime(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnSetFormNextRefreshTime);
}

static constexpr AppExecFwk::MethodSpec kSetFormNextRefreshTimeSpec = {
    "JsFormProvider::OnSetFormNextRefreshTime",
    AppExecFwk::EntryPolicy::ASYNC_INLINE
};

napi_value JsFormProvider::OnSetFormNextRefreshTime(napi_env env, size_t argc, napi_value* argv)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (CheckParamNum(env, argc, ARGS_SIZE_TWO, ARGS_SIZE_THREE) == false) {
        return CreateJsUndefined(env);
    }
    napi_valuetype paramZeroType = napi_undefined;
    napi_typeof(env, argv[PARAM0], &paramZeroType);
    if (paramZeroType != napi_string) {
        NapiFormUtil::ThrowParamTypeError(env, "formId", "string");
        return CreateJsUndefined(env);
    }
    int64_t formId = 0;
    std::string strFormId;
    if (!ConvertFromJsValue(env, argv[PARAM0], strFormId)) {
        HILOG_ERROR("[%{public}s]ConvertFromJsValue failed", __FUNCTION__);
        NapiFormUtil::ThrowParamTypeError(env, "formId", "string");
        return CreateJsUndefined(env);
    }
    if (!ConvertStringToInt64(strFormId, formId)) {
        HILOG_ERROR("[%{public}s]convert form string failed", __FUNCTION__);
        NapiFormUtil::ThrowParamError(env, "Failed to convert formId.");
        return CreateJsUndefined(env);
    }
    napi_valuetype paramOneType = napi_undefined;
    napi_typeof(env, argv[PARAM1], &paramOneType);
    if (paramOneType != napi_number) {
        NapiFormUtil::ThrowParamTypeError(env, "minute", "number");
        return CreateJsUndefined(env);
    }
    int32_t time;
    if (!ConvertFromJsValue(env, argv[PARAM1], time)) {
        NapiFormUtil::ThrowParamTypeError(env, "minute", "number");
        return CreateJsUndefined(env);
    }
    napi_value lastParam = (argc == ARGS_SIZE_THREE) ? argv[PARAM2] : nullptr;
    return NapiEntryFlow::AsyncInline(kSetFormNextRefreshTimeSpec, env, lastParam,
        [formId, time]() {
            return FormMgr::GetInstance().SetNextRefreshTime(formId, time);
        });
}

napi_value JsFormProvider::UpdateForm(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnUpdateForm);
}

napi_value JsFormProvider::OnUpdateFormParseParam(napi_env env, size_t argc, napi_value* argv, int64_t &formId)
{
    if (CheckParamNum(env, argc, ARGS_SIZE_TWO, ARGS_SIZE_THREE) == false) {
        return CreateJsUndefined(env);
    }
    if (!ConvertFormId(env, argv[PARAM0], formId)) {
        HILOG_ERROR("[%{public}s]convert form string failed", __FUNCTION__);
        NapiFormUtil::ThrowParamError(env, "Failed to convert formId.");
        return CreateJsUndefined(env);
    }
    napi_valuetype paramOneType = napi_undefined;
    napi_typeof(env, argv[PARAM1], &paramOneType);
    if (paramOneType != napi_object) {
        HILOG_ERROR("[%{public}s]formBindingData not napi_object", __FUNCTION__);
        NapiFormUtil::ThrowParamTypeError(env, "formBindingData", "formBindingData.FormBindingData");
        return CreateJsUndefined(env);
    }
    return nullptr;
}

// Synchronous IPC to FMS must run on the worker thread, not the JS thread.
static constexpr AppExecFwk::MethodSpec kUpdateFormSpec = {
    "JsFormProvider::OnUpdateForm",
    AppExecFwk::EntryPolicy::ASYNC_WORKER
};

napi_value JsFormProvider::OnUpdateForm(napi_env env, size_t argc, napi_value* argv)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    int64_t formId = 0;
    napi_value parseResult = OnUpdateFormParseParam(env, argc, argv, formId);
    if (parseResult != nullptr) {
        HILOG_ERROR("[%{public}s]parse param failed", __FUNCTION__);
        return parseResult;
    }

    auto formProviderData = std::make_shared<OHOS::AppExecFwk::FormProviderData>();
    std::string formDataStr = GetStringByProp(env, argv[PARAM1], "data");
    formProviderData->SetDataString(formDataStr);

    bool isSupportMoreImages = false;
    napi_value supportValue = nullptr;
    napi_status status = napi_get_named_property(env, argv[PARAM1], "isSupportMoreImages", &supportValue);
    if (status == napi_ok && supportValue != nullptr) {
        napi_valuetype valType = napi_undefined;
        if (napi_typeof(env, supportValue, &valType) == napi_ok && valType == napi_boolean) {
            if (napi_get_value_bool(env, supportValue, &isSupportMoreImages) != napi_ok) {
                HILOG_ERROR("Failed to get isSupportMoreImages value");
                isSupportMoreImages = false;
            }
        }
    }

    formProviderData->ParseImagesData();

    std::vector<AppExecFwk::FormDataProxy> formDataProxies;
    napi_value nativeProxies = nullptr;
    napi_get_named_property(env, argv[PARAM1], "proxies", &nativeProxies);
    if (nativeProxies != nullptr) {
        ConvertFromDataProxies(env, nativeProxies, formDataProxies);
    }

    napi_value lastParam = (argc == ARGS_SIZE_THREE) ? argv[PARAM2] : nullptr;
    return NapiEntryFlow::AsyncWorker(kUpdateFormSpec, env, lastParam,
        [formId, data = formProviderData, isSupportMoreImages, formDataProxies]() {
            OHOS::AppExecFwk::FormProviderInfo formProviderInfo;
            formProviderInfo.SetFormData(*data);
            formProviderInfo.SetSupportMoreImages(isSupportMoreImages);
            formProviderInfo.SetFormDataProxies(formDataProxies);
            return FormMgr::GetInstance().UpdateForm(formId, formProviderInfo);
        });
}

napi_value JsFormProvider::IsRequestPublishFormSupported(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnIsRequestPublishFormSupported);
}

static constexpr AppExecFwk::MethodSpec kIsRequestPublishFormSupportedSpec = {
    "JsFormProvider::OnIsRequestPublishFormSupported",
    AppExecFwk::EntryPolicy::ASYNC_INLINE
};

napi_value JsFormProvider::OnIsRequestPublishFormSupported(napi_env env, size_t argc, napi_value* argv)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (CheckParamNum(env, argc, ARGS_SIZE_ZERO, ARGS_SIZE_ONE) == false) {
        return CreateJsUndefined(env);
    }

    auto selfToken = IPCSkeleton::GetSelfTokenID();
    if (!Security::AccessToken::TokenIdKit::IsSystemAppByFullTokenID(selfToken)) {
        HILOG_ERROR("[%{public}s]The application not system-app,can't use system-api", __FUNCTION__);
        NapiFormUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
        return CreateJsUndefined(env);
    }

    auto boolResult = std::make_shared<bool>(false);
    napi_value lastParam = (argc == ARGS_SIZE_ONE) ? argv[PARAM0] : nullptr;
    return NapiEntryFlow::AsyncInline(kIsRequestPublishFormSupportedSpec, env, lastParam,
        [boolResult]() {
            *boolResult = FormMgr::GetInstance().IsRequestPublishFormSupported();
            return ERR_OK;
        },
        [boolResult](napi_env env) -> napi_value {
            napi_value jsValue = nullptr;
            napi_get_boolean(env, *boolResult, &jsValue);
            return jsValue;
        });
}

napi_value JsFormProvider::RequestPublishForm(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnRequestPublishForm);
}

static constexpr AppExecFwk::MethodSpec kRequestPublishFormSpec = {
    "JsFormProvider::OnRequestPublishForm",
    AppExecFwk::EntryPolicy::ASYNC_INLINE
};

napi_value JsFormProvider::OnRequestPublishForm(napi_env env, size_t argc, napi_value* argv)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.Provider.requestPublishForm", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (CheckParamNum(env, argc, ARGS_SIZE_ONE, ARGS_SIZE_THREE) == false) {
        return CreateJsUndefined(env);
    }

    auto asyncCallbackInfo = std::make_shared<RequestPublishFormCallbackInfo>();
    decltype(argc) convertArgc = 0;
    napi_valuetype paramZeroType = napi_undefined;
    napi_typeof(env, argv[PARAM0], &paramZeroType);
    if (paramZeroType != napi_object) {
        HILOG_ERROR("formId not napi_object");
        NapiFormUtil::ThrowParamTypeError(env, "want", "Want");
        return CreateJsUndefined(env);
    }
    if (!AppExecFwk::UnwrapWant(env, argv[PARAM0], asyncCallbackInfo->want)) {
        HILOG_ERROR("[%{public}s]fail convert want", __FUNCTION__);
        NapiFormUtil::ThrowParamError(env, "Failed to convert want.");
        return CreateJsUndefined(env);
    }
    convertArgc++;

    if (argc > ARGS_SIZE_ONE) {
        napi_valuetype paramOneType = napi_undefined;
        napi_typeof(env, argv[PARAM1], &paramOneType);
        if (paramOneType == napi_object) {
            asyncCallbackInfo->withFormBindingData = true;
            auto formProviderData = std::make_unique<FormProviderData>();
            std::string formDataStr = GetStringByProp(env, argv[PARAM1], "data");
            formProviderData->SetDataString(formDataStr);
            formProviderData->ParseImagesData();
            asyncCallbackInfo->formProviderData = std::move(formProviderData);

            napi_value nativeProxies = nullptr;
            napi_get_named_property(env, argv[PARAM1], "proxies", &nativeProxies);
            if (nativeProxies != nullptr) {
                ConvertFromDataProxies(env, nativeProxies, asyncCallbackInfo->formDataProxies);
            }
            convertArgc++;
        } else if (paramOneType == napi_function) {
            asyncCallbackInfo->withFormBindingData = false;
        } else {
            HILOG_ERROR("[%{public}s]formBindingData not napi_object", __FUNCTION__);
            NapiFormUtil::ThrowParamTypeError(env, "formBindingData", "formBindingData.FormBindingData");
            return CreateJsUndefined(env);
        }
    }

    auto formIdOut = std::make_shared<int64_t>(0);
    napi_value lastParam = (argc <= convertArgc) ? nullptr : argv[convertArgc];
    return NapiEntryFlow::AsyncInline(kRequestPublishFormSpec, env, lastParam,
        [asyncCallbackInfo, formIdOut]() {
            asyncCallbackInfo->want.SetParam(IS_FORM_AGENT, false);
            return FormMgr::GetInstance().RequestPublishForm(asyncCallbackInfo->want,
                asyncCallbackInfo->withFormBindingData, asyncCallbackInfo->formProviderData,
                *formIdOut, asyncCallbackInfo->formDataProxies);
        },
        [formIdOut](napi_env env) -> napi_value {
            std::string formIdStr = std::to_string(*formIdOut);
            napi_value result = nullptr;
            napi_create_string_utf8(env, formIdStr.c_str(), formIdStr.size(), &result);
            return result;
        });
}

bool JsFormProvider::ConvertFromDataProxies(napi_env env, napi_value value,
    std::vector<AppExecFwk::FormDataProxy> &formDataProxies)
{
    bool result = false;
    napi_is_array(env, value, &result);
    if (value == nullptr || !result) {
        HILOG_WARN("null jsValue not array");
        return false;
    }

    uint32_t length = 0;
    napi_get_array_length(env, value, &length);
    napi_value element = nullptr;
    for (uint32_t i = 0; i < length; i++) {
        AppExecFwk::FormDataProxy formDataProxy("", "");
        napi_get_element(env, value, i, &element);
        if (!ConvertFormDataProxy(env, element, formDataProxy)) {
            HILOG_ERROR("GetElement from array [%{public}u] error", i);
            continue;
        }
        formDataProxies.push_back(formDataProxy);
    }
    return true;
}

bool JsFormProvider::ConvertFormDataProxy(napi_env env, napi_value value,
    AppExecFwk::FormDataProxy &formDataProxy)
{
    napi_valuetype valueType = napi_undefined;
    if (value == nullptr) {
        HILOG_WARN("[%{public}s]null jsValue,not object", __FUNCTION__);
        return false;
    }
    napi_typeof(env, value, &valueType);
    if (valueType != napi_object) {
        HILOG_WARN("[%{public}s]null jsValue,not object", __FUNCTION__);
        return false;
    }

    napi_value key = nullptr;
    napi_get_named_property(env, value, "key", &key);
    if (!ConvertFromJsValue(env, key, formDataProxy.key)) {
        HILOG_ERROR("Parse key error");
        return false;
    }

    napi_value subscribeId = nullptr;
    napi_get_named_property(env, value, "subscriberId", &subscribeId);
    if (subscribeId != nullptr && !ConvertFromJsValue(env, subscribeId, formDataProxy.subscribeId)) {
        HILOG_WARN("Parse subscribeId failed,use empty as default value");
        formDataProxy.subscribeId = "";
    }
    HILOG_INFO("key:%{public}s,subscribeId:%{public}s", formDataProxy.key.c_str(),
        formDataProxy.subscribeId.c_str());
    return true;
}

napi_value JsFormProvider::OpenFormEditAbility(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnOpenFormEditAbility);
}

napi_value JsFormProvider::OnOpenFormEditAbility(napi_env env, size_t argc, napi_value* argv)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.Provider.openFormEditAbility", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (!CheckParamNum(env, argc, ARGS_SIZE_TWO, ARGS_SIZE_THREE)) {
        NapiFormUtil::ThrowParamNumError(env, std::to_string(argc), "2 or 3");
        return CreateJsUndefined(env);
    }
    std::string abilityName;
    if (!ConvertFromJsValue(env, argv[PARAM0], abilityName)) {
        HILOG_ERROR("[%{public}s]ConvertFromJsValue failed", __FUNCTION__);
        NapiFormUtil::ThrowParamTypeError(env, "abilityName", "string");
        return CreateJsUndefined(env);
    }

    int64_t formId = 0;
    if (!ConvertFormId(env, argv[PARAM1], formId)) {
        HILOG_ERROR("ConvertFromJsValue");
        NapiFormUtil::ThrowParamTypeError(env, "formId", "string");
        return CreateJsUndefined(env);
    }

    bool isMainPage = true;
    if (argc == ARGS_SIZE_THREE) {
        if (!ConvertFromJsValue(env, argv[PARAM2], isMainPage)) {
            isMainPage = true;
        }
    }
    HILOG_INFO("OnOpenFormEditAbility abilityName:%{public}s,formId:%{public}" PRId64 "isMainPage: %{public}s",
        abilityName.c_str(), formId, isMainPage ? "true" : "false");
    auto ret = FormMgr::GetInstance().OpenFormEditAbility(abilityName, formId, isMainPage);
    if (ret != ERR_OK) {
        NapiFormUtil::ThrowByInternalErrorCode(env, ret);
    }
    return CreateJsUndefined(env);
}

napi_value JsFormProvider::CloseFormEditAbility(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnCloseFormEditAbility);
}

napi_value JsFormProvider::OnCloseFormEditAbility(napi_env env, size_t argc, napi_value* argv)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (!CheckParamNum(env, argc, ARGS_SIZE_ZERO, ARGS_SIZE_ONE)) {
        NapiFormUtil::ThrowParamNumError(env, std::to_string(argc), "0 or 1");
        return CreateJsUndefined(env);
    }

    bool isMainPage = true;
    if (argc == ARGS_SIZE_ONE) {
        if (!ConvertFromJsValue(env, argv[PARAM0], isMainPage)) {
            NapiFormUtil::ThrowParamError(env, "The isMainPage is invalid");
            return CreateJsUndefined(env);
        }
    }
    HILOG_INFO("OnCloseFormEditAbility isMainPage:%{public}s", isMainPage ? "true" : "false");
    auto ret = FormMgr::GetInstance().CloseFormEditAbility(isMainPage);
    if (ret != ERR_OK) {
        NapiFormUtil::ThrowByInternalErrorCode(env, ret);
    }
    return CreateJsUndefined(env);
}

napi_value JsFormProvider::RequestOverflow(napi_env env, napi_callback_info info)
{
    HILOG_INFO("[%{public}s]Call", __FUNCTION__);
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnRequestOverflow);
}

static constexpr AppExecFwk::MethodSpec kRequestOverflowSpec = {
    "JsFormProvider::OnRequestOverflow",
    AppExecFwk::EntryPolicy::ASYNC_INLINE
};

napi_value JsFormProvider::OnRequestOverflow(napi_env env, size_t argc, napi_value* argv)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.Provider.requestOverflow", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_INFO("[%{public}s]Call", __FUNCTION__);
    if (argc != ARGS_SIZE_TWO) {
        HILOG_ERROR("[%{public}s]invalid argc", __FUNCTION__);
        return NapiFormUtil::ArgcGuardFail(env, argc, "2");
    }

    int64_t formId = 0;
    if (!ConvertFormId(env, argv[PARAM0], formId)) {
        HILOG_ERROR("[%{public}s]Convert formId failed,formId:%{public}" PRId64 ".", __FUNCTION__, formId);
        NapiFormUtil::ThrowParamError(env, "The formId is invalid");
        return CreateJsUndefined(env);
    }

    std::shared_ptr<AppExecFwk::OverflowInfo> overflowInfo = std::make_shared<AppExecFwk::OverflowInfo>();
    if (!ConvertFormOverflowInfo(env, argv[PARAM1], overflowInfo)) {
        HILOG_ERROR("convert overflowInfo failed");
        NapiFormUtil::ThrowParamError(env, "The overflowInfo is invalid");
        return CreateJsUndefined(env);
    }

    return NapiEntryFlow::AsyncInline(kRequestOverflowSpec, env, nullptr,
        [formId, overflowInfo]() {
            return FormMgr::GetInstance().RequestOverflow(formId, *overflowInfo, true);
        });
}

napi_value JsFormProvider::CancelOverflow(napi_env env, napi_callback_info info)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnCancelOverflow);
}

napi_value JsFormProvider::OnCancelOverflow(napi_env env, size_t argc, napi_value* argv)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.Provider.cancelOverflow", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (argc != ARGS_SIZE_ONE) {
        HILOG_ERROR("[%{public}s]invalid argc", __FUNCTION__);
        return NapiFormUtil::ArgcGuardFail(env, argc, "1");
    }

    int64_t formId = 0;
    if (!ConvertFormId(env, argv[PARAM0], formId)) {
        HILOG_ERROR("[%{public}s]convert formId failed,formId:%{public}" PRId64 ".", __FUNCTION__, formId);
        NapiFormUtil::ThrowParamError(env, "The formId is invalid");
        return CreateJsUndefined(env);
    }

    NapiAsyncTask::CompleteCallback complete =
        [formId](napi_env env, NapiAsyncTask &task, int32_t status) {
            HILOG_INFO("complete");
            std::shared_ptr<AppExecFwk::OverflowInfo> overflowInfo = std::make_shared<AppExecFwk::OverflowInfo>();
            if (overflowInfo == nullptr) {
                HILOG_ERROR("Failed to new overflowInfo");
                task.Reject(env, NapiFormUtil::CreateErrorByInternalErrorCode(env, ERR_APPEXECFWK_FORM_COMMON_CODE));
                return;
            }
            ErrCode ret = FormMgr::GetInstance().RequestOverflow(formId, *overflowInfo, false);
            if (ret != ERR_OK) {
                HILOG_ERROR("RequestOverflow failed,formId:%{public}" PRId64 ", errCode: %{public}d", formId, ret);
            }
            // Do not reject: historically no error codes were thrown to JS, keep for compatibility.
            task.ResolveWithNoError(env, CreateJsUndefined(env));
        };
    napi_value result = nullptr;
    NapiAsyncTask::ScheduleWithDefaultQos("JsFormProvider::OnCancelOverflow",
        env, CreateAsyncTaskWithLastParam(env, nullptr, nullptr, std::move(complete), &result));
    HILOG_INFO("call end");
    return result;
}

napi_value JsFormProvider::ActivateSceneAnimation(napi_env env, napi_callback_info info)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnActivateSceneAnimation);
}

static constexpr AppExecFwk::MethodSpec kActivateSceneAnimationSpec = {
    "JsFormProvider::OnActivateSceneAnimation",
    AppExecFwk::EntryPolicy::ASYNC_INLINE
};

napi_value JsFormProvider::OnActivateSceneAnimation(napi_env env, size_t argc, napi_value* argv)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.Provider.activateSceneAnimation", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (argc != ARGS_SIZE_ONE) {
        HILOG_ERROR("[%{public}s]invalid argc", __FUNCTION__);
        return NapiFormUtil::ArgcGuardFail(env, argc, "1");
    }

    int64_t formId = 0;
    if (!ConvertFormId(env, argv[PARAM0], formId)) {
        HILOG_ERROR("[%{public}s]Convert formId failed", __FUNCTION__);
        NapiFormUtil::ThrowParamError(env, "The formId is invalid");
        return CreateJsUndefined(env);
    }

    return NapiEntryFlow::AsyncInline(kActivateSceneAnimationSpec, env, nullptr,
        [formId]() {
            auto selfToken = IPCSkeleton::GetSelfTokenID();
            if (!Security::AccessToken::TokenIdKit::IsSystemAppByFullTokenID(selfToken)) {
                HILOG_ERROR("[%{public}s]The application not system-app,can't use system-api", __FUNCTION__);
                return static_cast<int32_t>(ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS);
            }
            return static_cast<int32_t>(FormMgr::GetInstance().ChangeSceneAnimationState(formId,
                static_cast<int32_t>(ActivationState::Activated)));
        });
}

napi_value JsFormProvider::DeactivateSceneAnimation(napi_env env, napi_callback_info info)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnDeactivateSceneAnimation);
}

static constexpr AppExecFwk::MethodSpec kDeactivateSceneAnimationSpec = {
    "JsFormProvider::OnDeactivateSceneAnimation",
    AppExecFwk::EntryPolicy::ASYNC_INLINE
};

napi_value JsFormProvider::OnDeactivateSceneAnimation(napi_env env, size_t argc, napi_value* argv)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.Provider.deactivateSceneAnimation", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (argc != ARGS_SIZE_ONE) {
        HILOG_ERROR("[%{public}s]invalid argc", __FUNCTION__);
        return NapiFormUtil::ArgcGuardFail(env, argc, "1");
    }

    int64_t formId = 0;
    if (!ConvertFormId(env, argv[PARAM0], formId)) {
        HILOG_ERROR("[%{public}s]Convert formId failed", __FUNCTION__);
        NapiFormUtil::ThrowParamError(env, "The formId is invalid");
        return CreateJsUndefined(env);
    }

    return NapiEntryFlow::AsyncInline(kDeactivateSceneAnimationSpec, env, nullptr,
        [formId]() {
            auto selfToken = IPCSkeleton::GetSelfTokenID();
            if (!Security::AccessToken::TokenIdKit::IsSystemAppByFullTokenID(selfToken)) {
                HILOG_ERROR("[%{public}s]The application not system-app,can't use system-api", __FUNCTION__);
                return static_cast<int32_t>(ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS);
            }
            return static_cast<int32_t>(FormMgr::GetInstance().ChangeSceneAnimationState(formId,
                static_cast<int32_t>(ActivationState::Deactivated)));
        });
}

bool JsFormProvider::ConvertFormOverflowInfo(
    napi_env env, napi_value argv, const std::shared_ptr<AppExecFwk::OverflowInfo> &overflowInfo)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    napi_valuetype type = napi_undefined;
    napi_typeof(env, argv, &type);
    if (type != napi_object) {
        HILOG_ERROR("not napi_object");
        return false;
    }
    napi_value rangeArea = nullptr;
    napi_status areaRet = napi_get_named_property(env, argv, "area", &rangeArea);
    if (areaRet != napi_ok) {
        HILOG_ERROR("[%{public}s]get overflowInfo area failed", __FUNCTION__);
        return false;
    }
    napi_value rangeDuration;
    napi_status durationRet = napi_get_named_property(env, argv, "duration", &rangeDuration);
    int32_t duration = -1;
    if (durationRet != napi_ok) {
        HILOG_WARN("get overflowInfo duration failed");
        return false;
    }
    if (!ConvertFromJsValue(env, rangeDuration, duration)) {
        HILOG_ERROR("ConvertFromJsValue duration failed");
        return false;
    }
    overflowInfo->duration = duration;
    HILOG_INFO("ConvertFormOverflowInfo duration:%{public}d", duration);

    napi_value defaultAnimateNapiVal;
    napi_status defaultAnimateRet = napi_get_named_property(env, argv, "useDefaultAnimation", &defaultAnimateNapiVal);
    bool defaultAnimation = true;
    if (defaultAnimateRet == napi_ok) {
        if (!ConvertFromJsValue(env, defaultAnimateNapiVal, defaultAnimation)) {
            HILOG_ERROR("ConvertFormOverflowInfo defaultAnimation:failed");
        }
    } else {
        HILOG_WARN("get overflowInfo defaultAnimation failed");
    }
    overflowInfo->useDefaultAnimation = defaultAnimation;
    HILOG_INFO("ConvertFormOverflowInfo defaultAnimation:%{public}d", defaultAnimation);

    AppExecFwk::Rect area;
    if (!ConvertOverflowInfoArea(env, rangeArea, area)) {
        HILOG_ERROR("[%{public}s]get overflowInfo area failed", __FUNCTION__);
        return false;
    }
    overflowInfo->area = area;
    HILOG_INFO("ConvertFormOverflowInfo rect:%{public}f,%{public}f,%{public}f,%{public}f",
        area.left, area.top, area.width, area.height);
    return true;
}

bool JsFormProvider::GetAndConvertProperty(napi_env env, napi_value object, const char* propertyName, double& outValue)
{
    napi_value propertyValue;
    napi_status status = napi_get_named_property(env, object, propertyName, &propertyValue);
    if (status != napi_ok) {
        HILOG_ERROR("Failed to get property:%{public}s", propertyName);
        return false;
    }
    if (!ConvertFromJsValue(env, propertyValue, outValue)) {
        HILOG_ERROR("ConvertFromJsValue %{public}s failed", propertyName);
        return false;
    }
    return true;
}

bool JsFormProvider::ConvertOverflowInfoArea(napi_env env, napi_value rangeArea, AppExecFwk::Rect &area)
{
    napi_valuetype type = napi_undefined;
    napi_typeof(env, rangeArea, &type);
    if (type == napi_undefined || type == napi_null) {
        HILOG_ERROR("input rangeArea is undefined or null");
        return false;
    }
    if (!GetAndConvertProperty(env, rangeArea, "left", area.left) ||
        !GetAndConvertProperty(env, rangeArea, "top", area.top) ||
        !GetAndConvertProperty(env, rangeArea, "width", area.width) ||
        !GetAndConvertProperty(env, rangeArea, "height", area.height)) {
        return false;
    }
    return true;
}

napi_value JsFormProvider::GetFormRect(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnGetFormRect);
}

static constexpr AppExecFwk::MethodSpec kGetFormRectSpec = {
    "JsFormProvider::OnGetFormRect",
    AppExecFwk::EntryPolicy::ASYNC_INLINE
};

napi_value JsFormProvider::OnGetFormRect(napi_env env, size_t argc, napi_value* argv)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (argc != ARGS_SIZE_ONE) {
        HILOG_ERROR("[%{public}s]invalid argc", __FUNCTION__);
        return NapiFormUtil::ArgcGuardFail(env, argc, "1");
    }

    int64_t formId;
    if (!ConvertFormId(env, argv[PARAM0], formId)) {
        HILOG_ERROR("OnGetFormRect convert formId failed");
        NapiFormUtil::ThrowParamError(env, "The formId is invalid");
        return CreateJsUndefined(env);
    }

    auto item = std::make_shared<AppExecFwk::Rect>();
    return NapiEntryFlow::AsyncInline(kGetFormRectSpec, env, nullptr,
        [formId, item]() {
            HILOG_INFO("OnGetFormRect start");
            auto ret = FormMgr::GetInstance().GetFormRect(formId, *item);
            if (ret != ERR_OK) {
                HILOG_INFO("OnGetFormRect failed,code:%{public}d", ret);
            }
            return ret;
        },
        [item](napi_env env) -> napi_value {
            return CreateFormRect(env, *item);
        });
}

napi_value JsFormProvider::GetPublishedRunningFormInfos(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnGetPublishedRunningFormInfos);
}

static constexpr AppExecFwk::MethodSpec kGetPublishedRunningFormInfosSpec = {
    "JsFormProvider::OnGetPublishedRunningFormInfos",
    AppExecFwk::EntryPolicy::ASYNC_INLINE
};

napi_value JsFormProvider::OnGetPublishedRunningFormInfos(napi_env env, size_t argc, napi_value* argv)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    auto runningFormInfos = std::make_shared<std::vector<RunningFormInfo>>();
    return NapiEntryFlow::AsyncInline(kGetPublishedRunningFormInfosSpec, env, nullptr,
        [runningFormInfos]() {
            return FormMgr::GetInstance().GetPublishedFormInfos(*runningFormInfos);
        },
        [runningFormInfos](napi_env env) -> napi_value {
            return CreateNewRunningFormInfos(env, *runningFormInfos);
        });
}

napi_value JsFormProvider::GetPublishedRunningFormInfoById(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnGetPublishedRunningFormInfoById);
}

static constexpr AppExecFwk::MethodSpec kGetPublishedRunningFormInfoByIdSpec = {
    "JsFormProvider::OnGetPublishedRunningFormInfoById",
    AppExecFwk::EntryPolicy::ASYNC_INLINE
};

napi_value JsFormProvider::OnGetPublishedRunningFormInfoById(napi_env env, size_t argc, napi_value* argv)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (CheckParamNum(env, argc, ARGS_SIZE_ONE, ARGS_SIZE_TWO) == false) {
        return CreateJsUndefined(env);
    }
    napi_valuetype paramZeroType = napi_undefined;
    napi_typeof(env, argv[PARAM0], &paramZeroType);
    if (paramZeroType != napi_string) {
        NapiFormUtil::ThrowParamTypeError(env, "formId", "string");
        return CreateJsUndefined(env);
    }
    int64_t formId = 0;
    std::string strFormId;
    if (!ConvertFromJsValue(env, argv[PARAM0], strFormId)) {
        HILOG_ERROR("[%{public}s]ConvertFromJsValue failed", __FUNCTION__);
        NapiFormUtil::ThrowParamTypeError(env, "formId", "string");
        return CreateJsUndefined(env);
    }
    if (!ConvertStringToInt64(strFormId, formId)) {
        HILOG_ERROR("[%{public}s]convert form string failed", __FUNCTION__);
        NapiFormUtil::ThrowParamError(env, "Failed to convert formId.");
        return CreateJsUndefined(env);
    }

    HILOG_INFO("before GetPublishedRunningFormInfoById,formId:%{public}" PRId64, formId);
    auto runningFormInfo = std::make_shared<RunningFormInfo>();
    napi_value lastParam = (argc == ARGS_SIZE_TWO) ? argv[PARAM1] : nullptr;
    return NapiEntryFlow::AsyncInline(kGetPublishedRunningFormInfoByIdSpec, env, lastParam,
        [formId, runningFormInfo]() {
            return FormMgr::GetInstance().GetPublishedFormInfoById(formId, *runningFormInfo);
        },
        [runningFormInfo](napi_env env) -> napi_value {
            return CreateNewRunningFormInfo(env, *runningFormInfo);
        });
}

napi_value JsFormProvider::ReloadForms(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnReloadForms);
}

static constexpr AppExecFwk::MethodSpec kReloadFormsSpec = {
    "JsFormProvider::OnReloadForms",
    AppExecFwk::EntryPolicy::ASYNC_INLINE
};

napi_value JsFormProvider::OnReloadForms(napi_env env, size_t argc, napi_value* argv)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (!CheckParamNum(env, argc, ARGS_SIZE_FOUR, ARGS_SIZE_FOUR)) {
        return CreateJsUndefined(env);
    }
    if (!CheckUIAbilityContext(env, argv[PARAM0])) {
        return CreateJsUndefined(env);
    }
    std::string moduleName;
    if (!ConvertFromJsValue(env, argv[PARAM1], moduleName)) {
        HILOG_ERROR("[%{public}s]ConvertFromJsValue failed", __FUNCTION__);
        NapiFormUtil::ThrowParamTypeError(env, "moduleName", "string");
        return CreateJsUndefined(env);
    }
    std::string abilityName;
    if (!ConvertFromJsValue(env, argv[PARAM2], abilityName)) {
        HILOG_ERROR("[%{public}s]ConvertFromJsValue failed", __FUNCTION__);
        NapiFormUtil::ThrowParamTypeError(env, "abilityName", "string");
        return CreateJsUndefined(env);
    }
    std::string formName;
    if (!ConvertFromJsValue(env, argv[PARAM3], formName)) {
        HILOG_ERROR("[%{public}s]ConvertFromJsValue failed", __FUNCTION__);
        NapiFormUtil::ThrowParamTypeError(env, "formName", "string");
        return CreateJsUndefined(env);
    }

    auto reloadNum = std::make_shared<int32_t>(0);
    return NapiEntryFlow::AsyncInline(kReloadFormsSpec, env, nullptr,
        [moduleName, abilityName, formName, reloadNum]() {
            return FormMgr::GetInstance().ReloadForms(*reloadNum, moduleName, abilityName, formName);
        },
        [reloadNum](napi_env env) -> napi_value {
            napi_value jsReloadNum = nullptr;
            napi_create_int32(env, *reloadNum, &jsReloadNum);
            return jsReloadNum;
        });
}

napi_value JsFormProvider::ReloadAllForms(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnReloadAllForms);
}

static constexpr AppExecFwk::MethodSpec kReloadAllFormsSpec = {
    "JsFormProvider::OnReloadAllForms",
    AppExecFwk::EntryPolicy::ASYNC_INLINE
};

napi_value JsFormProvider::OnReloadAllForms(napi_env env, size_t argc, napi_value* argv)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (!CheckParamNum(env, argc, ARGS_SIZE_ONE, ARGS_SIZE_ONE)) {
        return CreateJsUndefined(env);
    }
    if (!CheckUIAbilityContext(env, argv[PARAM0])) {
        return CreateJsUndefined(env);
    }

    auto reloadNum = std::make_shared<int32_t>(0);
    return NapiEntryFlow::AsyncInline(kReloadAllFormsSpec, env, nullptr,
        [reloadNum]() {
            return FormMgr::GetInstance().ReloadAllForms(*reloadNum);
        },
        [reloadNum](napi_env env) -> napi_value {
            napi_value jsReloadNum = nullptr;
            napi_create_int32(env, *reloadNum, &jsReloadNum);
            return jsReloadNum;
        });
}

bool JsFormProvider::CheckCallerIsSystemApp()
{
    auto selfToken = IPCSkeleton::GetSelfTokenID();
    return Security::AccessToken::TokenIdKit::IsSystemAppByFullTokenID(selfToken);
}

napi_value JsFormProvider::RegisterPublishFormCrossBundleControl(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnRegisterPublishFormCrossBundleControl);
}

napi_value JsFormProvider::OnRegisterPublishFormCrossBundleControl(napi_env env, size_t argc, napi_value* argv)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (!CheckCallerIsSystemApp()) {
        HILOG_ERROR("[%{public}s]the app not system-app,can't use system-api", __FUNCTION__);
        NapiFormUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
        return CreateJsUndefined(env);
    }

    if (argc != ARGS_ONE) {
        HILOG_ERROR("[%{public}s]invalid argc", __FUNCTION__);
        return NapiFormUtil::ArgcGuardFail(env, argc, "1");
    }

    if (!IsTypeForNapiValue(env, argv[PARAM0], napi_function)) {
        HILOG_ERROR("invalid param0");
        NapiFormUtil::ThrowParamTypeError(env, "callback", "Callback<PublishFormCrossBundleControlCallback>");
        return CreateJsUndefined(env);
    }
    napi_value callback = argv[PARAM0];
    napi_ref callbackRef = nullptr;
    napi_status refStatus = napi_create_reference(env, callback, REF_COUNT, &callbackRef);
    if (refStatus != napi_ok || callbackRef == nullptr) {
        HILOG_ERROR("create reference failed");
        NapiFormUtil::ThrowByInternalErrorCode(env, ERR_APPEXECFWK_FORM_COMMON_CODE);
        return CreateJsUndefined(env);
    }

    ErrCode result = FormMgr::GetInstance().RegisterPublishFormCrossBundleControl(
        JsFormProviderProxyMgr::GetInstance());
    if (result != ERR_OK) {
        napi_delete_reference(env, callbackRef);
        if (result != ERR_APPEXECFWK_FORM_PERMISSION_DENY && result != ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS) {
            result = ERR_APPEXECFWK_TEMPLATE_FORM_IPC_CONNECTION_FAILED;
        }
        NapiFormUtil::ThrowByInternalErrorCode(env, result);
        return CreateJsUndefined(env);
    }
    result = JsFormProviderProxyMgr::GetInstance()->RegisterPublishFormCrossBundleControl(
        env, callbackRef);
    return CreateJsValue(env, result);
}

napi_value JsFormProvider::UnregisterPublishFormCrossBundleControl(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnUnregisterPublishFormCrossBundleControl);
}

napi_value JsFormProvider::OnUnregisterPublishFormCrossBundleControl(napi_env env, size_t argc, napi_value* argv)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (!CheckCallerIsSystemApp()) {
        HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
        NapiFormUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
        return CreateJsUndefined(env);
    }
    ErrCode result = FormMgr::GetInstance().UnregisterPublishFormCrossBundleControl();
    if (result != ERR_OK) {
        if (result != ERR_APPEXECFWK_FORM_PERMISSION_DENY && result != ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS) {
            result = ERR_APPEXECFWK_TEMPLATE_FORM_IPC_CONNECTION_FAILED;
        }
        NapiFormUtil::ThrowByInternalErrorCode(env, result);
        return CreateJsUndefined(env);
    }
    result = JsFormProviderProxyMgr::GetInstance()->UnregisterPublishFormCrossBundleControl();
    return CreateJsValue(env, result);
}

JsFormProviderProxyMgr::~JsFormProviderProxyMgr()
{
    std::lock_guard<std::mutex> lock(crossBundleControlMutex_);
    if (crossBundleControlCallback_ != nullptr && crossBundleControlEnv_ != nullptr) {
        napi_delete_reference(crossBundleControlEnv_, crossBundleControlCallback_);
        crossBundleControlCallback_ = nullptr;
    }
    crossBundleControlEnv_ = nullptr;
}

sptr<JsFormProviderProxyMgr> JsFormProviderProxyMgr::GetInstance()
{
    static sptr<JsFormProviderProxyMgr> instance(new JsFormProviderProxyMgr());
    return instance;
}

bool JsFormProviderProxyMgr::RegisterPublishFormCrossBundleControl(napi_env env, napi_ref callbackRef)
{
    std::lock_guard<std::mutex> lock(crossBundleControlMutex_);
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (callbackRef == nullptr) {
        HILOG_ERROR("invalid callback reference");
        return false;
    }
    if (crossBundleControlCallback_ != nullptr) {
        // Delete with the saved env: the old reference may come from a different napi_env.
        napi_delete_reference(crossBundleControlEnv_, crossBundleControlCallback_);
        crossBundleControlCallback_ = nullptr;
    }
    crossBundleControlCallback_ = callbackRef;
    crossBundleControlEnv_ = env;
    napi_value callback = nullptr;
    napi_valuetype valueType = napi_undefined;
    if (napi_get_reference_value(env, callbackRef, &callback) != napi_ok || callback == nullptr ||
        napi_typeof(env, callback, &valueType) != napi_ok) {
        HILOG_ERROR("resolve callback failed");
        napi_delete_reference(env, crossBundleControlCallback_);
        crossBundleControlCallback_ = nullptr;
        crossBundleControlEnv_ = nullptr;
        return false;
    }
    if (valueType != napi_function) {
        HILOG_ERROR("callback is not a function");
        napi_delete_reference(env, crossBundleControlCallback_);
        crossBundleControlCallback_ = nullptr;
        crossBundleControlEnv_ = nullptr;
        return false;
    }
    return true;
}

bool JsFormProviderProxyMgr::UnregisterPublishFormCrossBundleControl()
{
    std::lock_guard<std::mutex> lock(crossBundleControlMutex_);
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (crossBundleControlCallback_) {
        napi_delete_reference(crossBundleControlEnv_, crossBundleControlCallback_);
        crossBundleControlCallback_ = nullptr;
    }
    crossBundleControlEnv_ = nullptr;
    return true;
}

ErrCode JsFormProviderProxyMgr::PublishFormCrossBundleControl(
    const AppExecFwk::PublishFormCrossBundleInfo &bundleInfo, bool &isCanOpen)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::shared_ptr<PublishFormCrossBundleControlParam> dataParam =
        std::make_shared<PublishFormCrossBundleControlParam>();
    dataParam->bundleInfo = bundleInfo;
    dataParam->isCanOpen = isCanOpen;
    std::shared_ptr<EventHandler> mainHandler = std::make_shared<EventHandler>(EventRunner::GetMainEventRunner());
    std::function<void()> executeCrossBundleControlFunc = [dataParam]() {
        JsFormProviderProxyMgr::GetInstance()->PublishFormCrossBundleControlInner(dataParam);
    };
    mainHandler->PostSyncTask(executeCrossBundleControlFunc, "JsFormProviderProxyMgr::PublishFormCrossBundleControl");
    isCanOpen = dataParam->isCanOpen;
    return ERR_OK;
}

void JsFormProviderProxyMgr::PublishFormCrossBundleControlInner(
    std::shared_ptr<PublishFormCrossBundleControlParam> dataParam)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (crossBundleControlEnv_ == nullptr || crossBundleControlCallback_ == nullptr) {
        HILOG_ERROR("crossBundle control not registered");
        dataParam->isCanOpen = false;
        return;
    }
    napi_handle_scope scope = nullptr;
    napi_open_handle_scope(crossBundleControlEnv_, &scope);
    if (scope == nullptr) {
        HILOG_ERROR("scope is null");
        return;
    }
    napi_value requestObj;
    napi_create_object(crossBundleControlEnv_, &requestObj);
    ConvertParamToNapiValue(dataParam, requestObj);
    napi_value callback = nullptr;
    {
        std::lock_guard<std::mutex> lock(crossBundleControlMutex_);
        napi_get_reference_value(crossBundleControlEnv_, crossBundleControlCallback_, &callback);
    }
    napi_valuetype valueType;
    napi_typeof(crossBundleControlEnv_, callback, &valueType);
    if (valueType != napi_function) {
        dataParam->isCanOpen = false;
        napi_close_handle_scope(crossBundleControlEnv_, scope);
        HILOG_ERROR("callback is not function");
        return;
    }
    napi_value args[] = { requestObj };
    napi_value callResult = nullptr;
    napi_status status = napi_call_function(crossBundleControlEnv_, nullptr, callback, ARGS_ONE, args, &callResult);
    if (status != napi_ok) {
        dataParam->isCanOpen = false;
        napi_close_handle_scope(crossBundleControlEnv_, scope);
        HILOG_ERROR("callback error");
        return;
    }
    napi_valuetype returnType;
    napi_typeof(crossBundleControlEnv_, callResult, &returnType);
    if (returnType == napi_undefined) {
        dataParam->isCanOpen = false;
        napi_close_handle_scope(crossBundleControlEnv_, scope);
        HILOG_ERROR("result is undefined");
        return;
    }
    if (napi_get_value_bool(crossBundleControlEnv_, callResult, &dataParam->isCanOpen) != napi_ok) {
        HILOG_ERROR("get value bool error");
        dataParam->isCanOpen = false;
    }
    napi_close_handle_scope(crossBundleControlEnv_, scope);
    return;
}

void JsFormProviderProxyMgr::ConvertParamToNapiValue(std::shared_ptr<PublishFormCrossBundleControlParam> dataParam,
    napi_value requestObj)
{
    napi_value callerBundleNameValue;
    napi_create_string_utf8(crossBundleControlEnv_, dataParam->bundleInfo.callerBundleName.c_str(),
        NAPI_AUTO_LENGTH, &callerBundleNameValue);
    napi_set_named_property(crossBundleControlEnv_, requestObj, "callerBundleName", callerBundleNameValue);

    napi_value targetBundleNameValue;
    napi_create_string_utf8(crossBundleControlEnv_, dataParam->bundleInfo.targetBundleName.c_str(),
        NAPI_AUTO_LENGTH, &targetBundleNameValue);
    napi_set_named_property(crossBundleControlEnv_, requestObj, "targetBundleName", targetBundleNameValue);

    napi_value targetTemplateFormDetailIdValue;
    napi_create_string_utf8(crossBundleControlEnv_, dataParam->bundleInfo.targetTemplateFormDetailId.c_str(),
        NAPI_AUTO_LENGTH, &targetTemplateFormDetailIdValue);
    napi_set_named_property(crossBundleControlEnv_, requestObj,
        "targetTemplateFormDetailId", targetTemplateFormDetailIdValue);
}

napi_value JsFormProvider::UpdateTemplateFormDetailInfo(napi_env env, napi_callback_info info)
{
    GET_CB_INFO_AND_CALL(env, info, JsFormProvider, OnUpdateTemplateFormDetailInfo);
}

static constexpr AppExecFwk::MethodSpec kUpdateTemplateFormDetailInfoSpec = {
    "JsFormProvider::OnUpdateTemplateFormDetailInfo",
    AppExecFwk::EntryPolicy::ASYNC_INLINE
};

napi_value JsFormProvider::OnUpdateTemplateFormDetailInfo(napi_env env, size_t argc, napi_value* argv)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    if (!CheckParamNum(env, argc, ARGS_SIZE_ONE, ARGS_SIZE_ONE)) {
        NapiFormUtil::ThrowParamNumError(env, std::to_string(argc), "1");
        return CreateJsUndefined(env);
    }

    std::vector<TemplateFormDetailInfo> templateFormInfo;
    if (!ConvertTemplateFormInfo(env, argv[PARAM0], templateFormInfo)) {
        NapiFormUtil::ThrowParamTypeError(env, "templateFormInfo", "");
        return CreateJsUndefined(env);
    }

    return NapiEntryFlow::AsyncInline(kUpdateTemplateFormDetailInfoSpec, env, nullptr,
        [templateFormInfo]() {
            auto ret = FormMgr::GetInstance().UpdateTemplateFormDetailInfo(templateFormInfo);
            if (ret != ERR_OK) {
                if (ret != ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS &&
                    ret != ERR_APPEXECFWK_TEMPLATE_UNSUPPORTED_OPERATION) {
                    ret = ERR_APPEXECFWK_TEMPLATE_FORM_IPC_CONNECTION_FAILED;
                }
            }
            return ret;
        });
}

bool JsFormProvider::ConvertTemplateFormInfo(napi_env env, napi_value value,
    std::vector<AppExecFwk::TemplateFormDetailInfo> &templateFormInfo)
{
    bool result = false;
    napi_is_array(env, value, &result);
    if (value == nullptr || !result) {
        HILOG_WARN("jsValue is not array");
        return false;
    }

    uint32_t length = 0;
    napi_get_array_length(env, value, &length);
    if (length > AppExecFwk::Constants::TEMPLATE_FORM_MAX_SIZE) {
        HILOG_ERROR("size limit");
        return false;
    }
    napi_value element = nullptr;
    for (uint32_t i = 0; i < length; i++) {
        AppExecFwk::TemplateFormDetailInfo templateFormDetailInfo;
        napi_get_element(env, value, i, &element);
        if (!ConvertTemplateFormDetailInfo(env, element, templateFormDetailInfo)) {
            HILOG_ERROR("get element from array [%{public}u] error", i);
            return false;
        }
        templateFormInfo.push_back(templateFormDetailInfo);
    }
    return true;
}

bool JsFormProvider::ConvertTemplateFormDetailInfo(napi_env env, napi_value value,
    AppExecFwk::TemplateFormDetailInfo &templateFormDetailInfo)
{
    napi_valuetype valueType = napi_undefined;
    napi_typeof(env, value, &valueType);
    if (value == nullptr || valueType != napi_object) {
        HILOG_WARN("[%{public}s]null jsValue,not object", __FUNCTION__);
        return false;
    }

    PropertyMap properties[] = {
        {"bundleName", templateFormDetailInfo.bundleName},
        {"moduleName", templateFormDetailInfo.moduleName},
        {"abilityName", templateFormDetailInfo.abilityName},
        {"formName", templateFormDetailInfo.formName},
        {"detailId", templateFormDetailInfo.detailId},
        {"displayName", templateFormDetailInfo.displayName},
        {"description", templateFormDetailInfo.description},
    };

    for (const auto& prop : properties) {
        napi_value propertyValue = nullptr;
        napi_status status = napi_get_named_property(env, value, prop.inputKey, &propertyValue);
        if (status != napi_status::napi_ok) {
            HILOG_ERROR("get property %{public}s error", prop.inputKey);
            return false;
        }
        if (!ConvertFromJsValue(env, propertyValue, prop.outPutKey)) {
            HILOG_ERROR("parse %{public}s error", prop.inputKey);
            return false;
        }
    }
    napi_value propertyValue = nullptr;
    napi_status status = napi_get_named_property(env, value, "dimension", &propertyValue);
    if (status != napi_status::napi_ok) {
        HILOG_ERROR("get property dimension error");
        return false;
    }
    if (!ConvertFromJsValue(env, propertyValue, templateFormDetailInfo.dimension)) {
        HILOG_WARN("parse dimension error");
        return false;
    }
    return true;
}
}  // namespace AbilityRuntime
}  // namespace OHOS

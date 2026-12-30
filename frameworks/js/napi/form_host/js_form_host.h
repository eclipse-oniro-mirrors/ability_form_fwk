/*
 * Copyright (c) 2022-2026 Huawei Device Co., Ltd.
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

#ifndef OHOS_FORM_FWK_JS_FORM_HOST_H
#define OHOS_FORM_FWK_JS_FORM_HOST_H

#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "event_handler.h"
#include "form_host_delegate_stub.h"
#include "napi/native_api.h"
#include "napi/native_common.h"
#include "napi/native_node_api.h"
#include "napi_common_want.h"
#include "form_info.h"
#include "form_instance.h"
#include "form_async_callback.h"
#include "form_custom_config.h"
#include "form_mgr_errors.h"
#include "napi_env_adapter.h"
#include "want.h"

namespace OHOS {
namespace AbilityRuntime {

napi_value JsFormHostInit(napi_env env, napi_value exportObj);

class FormRouterProxyCallbackClient : public AppExecFwk::FormCallbackClient<NapiEnvAdapter> {
public:
    FormRouterProxyCallbackClient(NapiEnvAdapter adapter, napi_ref callbackRef)
        : AppExecFwk::FormCallbackClient<NapiEnvAdapter>(std::move(adapter)),
          callbackRef_(callbackRef) {}

    ~FormRouterProxyCallbackClient();

    void ProcessFormRouterProxy(const OHOS::AAFwk::Want &want);

private:
    napi_ref callbackRef_ = nullptr;
    void InvokeWith(const OHOS::AAFwk::Want &want);
};

class JsFormRouterProxyMgr : public AppExecFwk::FormHostDelegateStub {
public:
    JsFormRouterProxyMgr() = default;

    virtual ~JsFormRouterProxyMgr() = default;

    static sptr<JsFormRouterProxyMgr> GetInstance();

    void AddFormRouterProxyCallback(napi_env env, napi_value callback, const std::vector<int64_t> &formIds);

    void RemoveFormRouterProxyCallback(const std::vector<int64_t> &formIds);

    ErrCode RouterEvent(const int64_t formId, const OHOS::AAFwk::Want &want);
    
    bool RegisterOverflowListener(napi_env env, napi_ref callback);

    bool UnregisterOverflowListener();
    
    bool RegisterChangeSceneAnimationStateListener(napi_env env, napi_ref callback);

    bool UnregisterChangeSceneAnimationStateListener();

    bool RegisterGetFormRectListener(napi_env env, napi_ref callback);

    bool RemoveGetFormRectListener(napi_env env, napi_value callback);

    bool HasGetFormRectListener();

    bool UnregisterGetFormRectListener();

    bool RegisterGetVisibleFormRectListener(napi_env env, napi_ref callback);

    bool RemoveGetVisibleFormRectListener(napi_env env, napi_value callback);

    bool HasGetVisibleFormRectListener();

    bool UnregisterGetVisibleFormRectListener();

    bool RegisterGetLiveFormStatusListener(napi_env env, napi_ref callback);

    bool UnregisterGetLiveFormStatusListener();

    bool RegisterTemplateFormDetailInfoChange(napi_env env, napi_ref callback);

    bool UnregisterTemplateFormDetailInfoChange();

    void RegisterUpdateFormsConfigCallback(napi_env env, napi_ref callback);

    void UnregisterUpdateFormsConfigCallback();

    void RegisterDeleteFormsCallback(napi_env env, napi_ref callback);

    void UnregisterDeleteFormsCallback();

    void RegisterFormWantCallbackListener(napi_env env, napi_ref callback);

    void UnregisterFormWantCallbackListener();

private:
    mutable std::mutex formRouterProxyCallbackMutex_;

    std::map<int64_t, std::shared_ptr<FormRouterProxyCallbackClient>> formRouterProxyCallbackMap_;
    std::shared_ptr<AppExecFwk::EventHandler> handler_ = nullptr;
    DISALLOW_COPY_AND_MOVE(JsFormRouterProxyMgr);
    napi_ref overflowRegisterCallback_ = nullptr;
    napi_env overflowEnv_ = nullptr;
    napi_ref changeSceneAnimationStateRigisterCallback_ = nullptr;
    napi_env changeSceneAnimationStateEnv_ = nullptr;
    ErrCode RequestOverflow(const int64_t formId, const AppExecFwk::OverflowInfo &overflowInfo, bool isOverflow = true);
    void CreateFormOverflowInfo(napi_env env, AppExecFwk::OverflowInfo &overflowInfo, napi_value* result);
    void RequestOverflowInner(std::shared_ptr<LiveFormInterfaceParam> dataParam);
    napi_value CreateRequestOverflowObj(napi_env env, std::shared_ptr<LiveFormInterfaceParam> dataParam);
    // Takes ownership of scope; closes it on all paths.
    void InvokeOverflowCallback(napi_env env, napi_value callback, napi_value requestObj,
        std::shared_ptr<LiveFormInterfaceParam> dataParam, napi_handle_scope scope);
    ErrCode ChangeSceneAnimationState(const int64_t formId, int32_t state);
    void ChangeSceneAnimationStateInner(std::shared_ptr<LiveFormInterfaceParam> dataParam);
    std::vector<std::pair<napi_env, napi_ref>> getFormRectCallbacks_; // (env, ref), registration order
    bool getFormRectDispatchActive_ = false;
    // Refs removed during dispatch; deleted after it ends to keep the snapshot valid.
    std::vector<std::pair<napi_env, napi_ref>> getFormRectPendingDeleteRefs_;
    ErrCode GetFormRect(const int64_t formId, AppExecFwk::Rect &rect);
    void GetFormRectInner(std::shared_ptr<LiveFormInterfaceParam> dataParam);
    bool InvokeGetFormRectCallback(napi_env env, napi_ref callbackRef,
        std::shared_ptr<LiveFormInterfaceParam> dataParam);
    void CallPromise(napi_env env, napi_value funcResult,
        std::shared_ptr<LiveFormInterfaceParam> liveFormInterfaceParam);
    static napi_value PromiseCallback(napi_env env, napi_callback_info info);
    static bool ConvertFunctionResult(napi_env env, napi_value funcResult, AppExecFwk::Rect &rect);
    std::vector<std::pair<napi_env, napi_ref>> getVisibleFormRectCallbacks_;
    bool getVisibleFormRectDispatchActive_ = false;
    // Refs removed during dispatch; deleted after it ends to keep the snapshot valid.
    std::vector<std::pair<napi_env, napi_ref>> getVisibleFormRectPendingDeleteRefs_;
    // GetVisibleFormRect: reverse-IPC receiver for host-side visibility query.
    ErrCode GetVisibleFormRect(const int64_t formId, AppExecFwk::Rect &rect);
    void GetVisibleFormRectInner(std::shared_ptr<FormRectParam> dataParam);
    // Returns true when this callback synchronously supplies a valid Rect (chain stops);
    // promise is a miss (settlement lands in dataParam at the microtask checkpoint).
    bool InvokeGetVisibleFormRectCallback(napi_env env, napi_ref callbackRef,
        std::shared_ptr<FormRectParam> dataParam);
    void CallVisibleFormRectPromise(napi_env env, napi_value funcResult,
        std::shared_ptr<FormRectParam> dataParam);
    static napi_value VisibleFormRectResolveCallback(napi_env env, napi_callback_info info);
    static napi_value VisibleFormRectRejectCallback(napi_env env, napi_callback_info info);

    napi_ref getLiveFormStatusCallbackRef_ = nullptr;
    napi_env getLiveFormStatusEnv_ = nullptr;
    ErrCode GetLiveFormStatus(std::unordered_map<std::string, std::string> &liveFormStatusMap);
    void GetLiveFormStatusInner(LiveFormInterfaceParam *dataParam);
    bool InvokeGetLiveFormStatusCallback(napi_env env, napi_ref callbackRef, napi_value &callResult);
    bool ConvertNapiValueToMap(napi_env env, napi_value value, std::unordered_map<std::string, std::string> &uMap);
    void InsertMapEntry(napi_env env, napi_value obj, napi_value propNames, uint32_t index,
        std::unordered_map<std::string, std::string> &uMap);

    napi_ref templateFormDetailInfoChangeCallbackRef_ = nullptr;
    napi_env templateFormDetailInfoChangeEnv_ = nullptr;
    ErrCode TemplateFormDetailInfoChange(const std::vector<AppExecFwk::TemplateFormDetailInfo> &templateFormInfo);
    bool TemplateFormDetailInfoChangeInner(const std::vector<AppExecFwk::TemplateFormDetailInfo> &templateFormInfo);
    void GetTemplateFormInfoArray(const std::vector<AppExecFwk::TemplateFormDetailInfo> &templateFormInfo,
        napi_value &templateFormInfoArray);

    napi_ref updateFormsConfigCallbackRef_ = nullptr;
    napi_env updateFormsConfigEnv_ = nullptr;
    ErrCode UpdateFormsConfigCallback(const std::vector<AppExecFwk::FormCustomConfig> &configs);
    bool UpdateFormsConfigCallbackInner(const std::vector<AppExecFwk::FormCustomConfig> &configs);
    bool GetFormCustomConfigArray(const std::vector<AppExecFwk::FormCustomConfig> &configs,
        napi_value &configArray);

    napi_ref deleteFormsCallbackRef_ = nullptr;
    napi_env deleteFormsCallbackEnv_ = nullptr;
    ErrCode DeleteFormsCallback(const std::vector<std::string> &formIds);
    bool DeleteFormsCallbackInner(const std::vector<std::string> &formIds);
    bool AcquireDeleteFormsCallback(napi_env &env, napi_ref &ref);
    bool CreateStringArray(const std::vector<std::string> &strings, napi_value &array);
    static bool GetValidCallback(napi_env env, napi_ref callbackRef, napi_value &callback);

    napi_ref formWantCallbackRef_ = nullptr;
    napi_env formWantCallbackEnv_ = nullptr;
    ErrCode RequestFormWants(const std::vector<AppExecFwk::FormInfo> &formInfos,
        std::vector<AAFwk::WantParams> &wantParamsList);
    bool RequestFormWantsInner(const std::vector<AppExecFwk::FormInfo> &formInfos,
        std::vector<AAFwk::WantParams> &wantParamsList);
    bool InvokeFormWantCallback(napi_env env, napi_ref callbackRef,
        const std::vector<AppExecFwk::FormInfo> &formInfos, napi_value &callResult);
    bool ParseWantParamsArray(napi_env env, napi_value funcResult, std::vector<AAFwk::WantParams> &wantParamsList);

    mutable std::mutex registerOverflowProxyMutex_;
    mutable std::mutex registerChangeSceneAnimationStateProxyMutex_;
    mutable std::mutex registerGetFormRectProxyMutex_;
    mutable std::mutex registerGetVisibleFormRectProxyMutex_;
    mutable std::mutex registerGetLiveFormStatusProxyMutex_;
    mutable std::mutex registerTemplateFormDetailInfoChangeMutex_;
    mutable std::mutex registerUpdateFormsConfigMutex_;
    mutable std::mutex registerDeleteFormsMutex_;
    mutable std::mutex registerFormWantCallbackMutex_;
};

class PromiseCallbackInfo {
public:
    static PromiseCallbackInfo* Create(std::shared_ptr<LiveFormInterfaceParam> liveFormInterfaceParam);
 
    static void Destroy(PromiseCallbackInfo* callbackInfo);
 
    std::shared_ptr<LiveFormInterfaceParam> GetJsCallBackParam();
 
private:
    explicit PromiseCallbackInfo(std::shared_ptr<LiveFormInterfaceParam> liveFormInterfaceParam);
 
    ~PromiseCallbackInfo();
 
    std::shared_ptr<LiveFormInterfaceParam> liveFormInterfaceParam_;
};

// Generic callback info bridging a ParamT across the promise settlement boundary.
// Owns a shared_ptr so both resolve/reject callbacks (and the PostSyncTask lambda)
// keep the underlying storage alive until all consumers are done.
// Owns the napi_ref (if any) and releases it on destruction.
template <typename ParamT>
class PromiseCallbackInfoT {
public:
    static PromiseCallbackInfoT* Create(napi_env env, napi_ref ref, std::shared_ptr<ParamT> param)
    {
        return new (std::nothrow) PromiseCallbackInfoT(env, ref, param);
    }

    static void Destroy(PromiseCallbackInfoT *callbackInfo)
    {
        if (callbackInfo == nullptr) {
            return;
        }
        delete callbackInfo;
    }

    napi_ref GetRef() const
    {
        return ref_;
    }

    ParamT* GetParam() const
    {
        return param_.get();
    }

private:
    PromiseCallbackInfoT(napi_env env, napi_ref ref, std::shared_ptr<ParamT> param)
        : env_(env), ref_(ref), param_(param) {}

    ~PromiseCallbackInfoT()
    {
        if (ref_ != nullptr && env_ != nullptr) {
            napi_delete_reference(env_, ref_);
        }
    }

    napi_env env_ {nullptr};
    napi_ref ref_ {nullptr};
    std::shared_ptr<ParamT> param_;
};
} // namespace AbilityRuntime
} // namespace OHOS
#endif /* OHOS_FORM_FWK_JS_FORM_HOST_H */


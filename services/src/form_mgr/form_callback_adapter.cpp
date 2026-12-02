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

#include "form_mgr/form_callback_adapter.h"

#include "app_mgr_interface.h"
#include "app_state_data.h"
#include "form_info.h"
#include "iform_host_delegate.h"
#include "iform_provider_delegate.h"
#include "in_process_call_wrapper.h"
#include "ipc_skeleton.h"
#include "iservice_registry.h"
#include "system_ability_definition.h"

#include "ams_mgr/form_ams_helper.h"
#include "bms_mgr/form_bms_helper.h"
#include "common/util/form_util.h"
#include "data_center/form_cust_config_mgr.h"
#include "data_center/form_data_mgr.h"
#include "data_center/form_record/form_record.h"
#include "feature/bundle_lock/form_bundle_lock_mgr.h"
#include "feature/route_proxy/form_router_proxy_mgr.h"
#include "form_mgr/form_common_adapter.h"
#include "form_mgr/form_publish_adapter.h"
#include "form_constants_util.h"
#include "form_mgr_errors.h"
#include "form_event_report.h"
#include "fms_log_wrapper.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr int32_t SCENE_ANIMATION_DEACTIVATED = 0;
}

FormCallbackAdapter::FormCallbackAdapter()
{
    HILOG_DEBUG("FormCallbackAdapter created");
}

FormCallbackAdapter::~FormCallbackAdapter()
{
}

ErrCode FormCallbackAdapter::RegisterFormRouterProxy(const std::vector<int64_t> &formIds,
    const sptr<IRemoteObject> &callerToken)
{
#ifndef WATCH_API_DISABLE
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (callerToken == nullptr) {
        HILOG_ERROR("null callerToken");
        return ERR_APPEXECFWK_FORM_INVALID_PARAM;
    }

    std::vector<int64_t> matchedFormIds {};
    std::vector<int64_t> hostOwnFormIds {};
    auto uid = IPCSkeleton::GetCallingUid();
    int32_t userId = FormUtil::GetCallerUserId(uid);
    FormRecord record;
    for (int64_t formId : formIds) {
        if (formId <= 0) {
            HILOG_WARN("[%{public}s]FormId %{public}" PRId64 " is less than 0", __FUNCTION__, formId);
            continue;
        }
        auto matchedFormId = FormDataMgr::GetInstance().FindMatchedFormId(formId);
        if (!FormDataMgr::GetInstance().GetFormRecord(matchedFormId, record)) {
            HILOG_ERROR("[%{public}s]No matching formRecord was found for formId:%{public}" PRId64 "",
                __FUNCTION__, formId);
            continue;
        }
        matchedFormIds.push_back(formId);

        if (record.providerUserId != userId) {
            HILOG_ERROR("formId:%{public}" PRId64" correspond to a card is not for the currently active user.", formId);
            continue;
        } else if (std::find(record.formUserUids.begin(),
            record.formUserUids.end(), uid) == record.formUserUids.end()) {
            HILOG_ERROR("[%{public}s]The formId:%{public}" PRId64 " owned by other formHost", __FUNCTION__, formId);
            continue;
        } else {
            HILOG_DEBUG("[%{public}s]The setup was successful,matchedFormIds:%{public}" PRId64 "",
                __FUNCTION__, formId);
            hostOwnFormIds.push_back(formId);
        }
    }
    if (matchedFormIds.empty()) {
        HILOG_ERROR("[%{public}s]invalid formIds", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_PARAM;
    }

    if (hostOwnFormIds.empty()) {
        HILOG_ERROR("[%{public}s]All formIds were not set by self", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_OPERATION_NOT_SELF;
    }

    return FormRouterProxyMgr::GetInstance().SetFormRouterProxy(hostOwnFormIds, callerToken);
#else
    return ERR_OK;
#endif
}

ErrCode FormCallbackAdapter::UnregisterFormRouterProxy(const std::vector<int64_t> &formIds)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    std::vector<int64_t> matchedFormIds {};
    std::vector<int64_t> hostOwnFormIds {};
    auto uid = IPCSkeleton::GetCallingUid();
    int32_t userId = FormUtil::GetCallerUserId(uid);
    FormRecord record;
    for (int64_t formId : formIds) {
        if (formId <= 0) {
            HILOG_WARN("[%{public}s]FormId %{public}" PRId64 " is less than 0", __FUNCTION__, formId);
            continue;
        }
        auto matchedFormId = FormDataMgr::GetInstance().FindMatchedFormId(formId);
        if (!FormDataMgr::GetInstance().GetFormRecord(matchedFormId, record)) {
            HILOG_ERROR("[%{public}s]No matching formRecord was found for formId:%{public}" PRId64 "",
                __FUNCTION__, formId);
            continue;
        }
        matchedFormIds.push_back(formId);

        if (record.providerUserId != userId) {
            HILOG_ERROR("[%{public}s]The formId:%{public}" PRId64
                        " corresponds to a card that is not for the currently active user.", __FUNCTION__, formId);
            continue;
        } else if (std::find(record.formUserUids.begin(),
            record.formUserUids.end(), uid) == record.formUserUids.end()) {
            HILOG_ERROR("[%{public}s]The formId:%{public}" PRId64 " owned by other formHost", __FUNCTION__, formId);
            continue;
        } else {
            HILOG_DEBUG("[%{public}s]The setup was successful,matchedFormIds:%{public}" PRId64 "",
                __FUNCTION__, formId);
            hostOwnFormIds.push_back(formId);
        }
    }
    if (matchedFormIds.empty()) {
        HILOG_ERROR("[%{public}s]invalid formIds", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_PARAM;
    }

    if (hostOwnFormIds.empty()) {
        HILOG_ERROR("[%{public}s]All formIds were not set by self", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_OPERATION_NOT_SELF;
    }

    return FormRouterProxyMgr::GetInstance().RemoveFormRouterProxy(hostOwnFormIds);
}

ErrCode FormCallbackAdapter::RegisterPublishFormInterceptor(
    const sptr<IRemoteObject> &interceptorCallback)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (interceptorCallback == nullptr) {
        HILOG_ERROR("[%{public}s]null interceptorCallback", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_PARAM;
    }
    auto interceptor = iface_cast<AppExecFwk::IFormPublishInterceptor>(interceptorCallback);
    if (interceptor == nullptr) {
        HILOG_ERROR("RegisterPublishFormInterceptor failed");
        return ERR_APPEXECFWK_FORM_INVALID_PARAM;
    }
    std::lock_guard<std::mutex> lock(formPublishInterceptorMutex_);
    formPublishInterceptor_ = interceptor;
    return ERR_OK;
}

ErrCode FormCallbackAdapter::UnregisterPublishFormInterceptor(
    const sptr<IRemoteObject> &interceptorCallback)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (interceptorCallback == nullptr) {
        HILOG_ERROR("[%{public}s]null interceptorCallback", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_PARAM;
    }
    auto interceptor = iface_cast<AppExecFwk::IFormPublishInterceptor>(interceptorCallback);
    if (interceptor == nullptr) {
        HILOG_ERROR("UnregisterPublishFormInterceptor failed");
        return ERR_APPEXECFWK_FORM_INVALID_PARAM;
    }
    std::lock_guard<std::mutex> lock(formPublishInterceptorMutex_);
    if (formPublishInterceptor_ == interceptor) {
        HILOG_DEBUG("UnregisterPublishFormInterceptor success");
        formPublishInterceptor_ = nullptr;
        return ERR_OK;
    }
    HILOG_ERROR("the param not equal to current interceptor");
    return ERR_APPEXECFWK_FORM_INVALID_PARAM;
}

ErrCode FormCallbackAdapter::RegisterOverflowProxy(const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return overflowRegistry_->Register(callingUid, callerToken);
}

ErrCode FormCallbackAdapter::UnregisterOverflowProxy()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return overflowRegistry_->Unregister(callingUid);
}

ErrCode FormCallbackAdapter::RequestOverflow(const int64_t formId, const int32_t callingUid,
    const OverflowInfo &overflowInfo, bool isOverflow)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode checkResult = SceneAnimationCheck(formId, callingUid);
#if defined(IS_EMULATOR)
    // Emulator build only: when scene animation is not supported by CCM config,
    // return the dedicated internal code mapped to external error 804 instead
    // of the generic SYSTEMCAP_ERROR (801). If CCM enables support later, the
    // check passes and requestOverflow works normally on the emulator.
    if (checkResult == ERR_APPEXECFWK_SYSTEMCAP_ERROR) {
        HILOG_ERROR("requestOverflow is not supported on the emulator at this time");
        return ERR_APPEXECFWK_FORM_EMULATOR_NOT_SUPPORTED;
    }
#endif
    if (checkResult != ERR_OK) {
        return checkResult;
    }
    int64_t matchedFormId = FormDataMgr::GetInstance().FindMatchedFormId(formId);
    FormRecord formRecord;
    if (!FormDataMgr::GetInstance().GetFormRecord(matchedFormId, formRecord)) {
        HILOG_ERROR("[%{public}s]not exist such form:%{public}" PRId64, __FUNCTION__, matchedFormId);
        return ERR_APPEXECFWK_FORM_NOT_EXIST_ID;
    }
    ErrCode result = ERR_APPEXECFWK_FORM_GET_HOST_FAILED;
    for (int uid : formRecord.formUserUids) {
        sptr<IRemoteObject> callerToken;
        if (overflowRegistry_->Get(uid, callerToken) != ERR_OK) {
            continue;
        }
        sptr<IFormHostDelegate> proxy = iface_cast<IFormHostDelegate>(callerToken);
        if (proxy == nullptr) {
            continue;
        }
        result = proxy->RequestOverflow(formId, overflowInfo, isOverflow);
    }
    HILOG_INFO("RequestOverflow result:%{public}d", result);
    return result;
}

ErrCode FormCallbackAdapter::RegisterChangeSceneAnimationStateProxy(
    const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return sceneAnimationRegistry_->Register(callingUid, callerToken);
}

ErrCode FormCallbackAdapter::UnregisterChangeSceneAnimationStateProxy()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return sceneAnimationRegistry_->Unregister(callingUid);
}

ErrCode FormCallbackAdapter::ChangeSceneAnimationState(const int64_t formId,
    const int32_t callingUid, int32_t state)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode checkResult = SceneAnimationCheck(formId, callingUid);
    if (checkResult != ERR_OK) {
        return checkResult;
    }
    int64_t matchedFormId = FormDataMgr::GetInstance().FindMatchedFormId(formId);
    FormRecord formRecord;
    if (!FormDataMgr::GetInstance().GetFormRecord(matchedFormId, formRecord)) {
        HILOG_ERROR("[%{public}s]not exist such form:%{public}" PRId64, __FUNCTION__, matchedFormId);
        return ERR_APPEXECFWK_FORM_NOT_EXIST_ID;
    }
    ErrCode result = ERR_APPEXECFWK_FORM_GET_HOST_FAILED;
    for (int uid : formRecord.formUserUids) {
        sptr<IRemoteObject> callerToken;
        if (sceneAnimationRegistry_->Get(uid, callerToken) != ERR_OK) {
            continue;
        }
        sptr<IFormHostDelegate> proxy = iface_cast<IFormHostDelegate>(callerToken);
        if (proxy == nullptr) {
            continue;
        }
        result = proxy->ChangeSceneAnimationState(formId, state);
        if (result == ERR_OK) {
            break;
        }
    }
    HILOG_INFO("ChangeSceneAnimationState result:%{public}d", result);
    return result;
}

ErrCode FormCallbackAdapter::RegisterGetFormRectProxy(const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return formRectRegistry_->Register(callingUid, callerToken);
}

ErrCode FormCallbackAdapter::UnregisterGetFormRectProxy()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return formRectRegistry_->Unregister(callingUid);
}

ErrCode FormCallbackAdapter::GetFormRect(const int64_t formId,
    const int32_t callingUid, Rect &rect)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode checkResult = CallerCheck(formId, callingUid);
    if (checkResult != ERR_OK) {
        return checkResult;
    }
    int64_t matchedFormId = FormDataMgr::GetInstance().FindMatchedFormId(formId);
    FormRecord formRecord;
    if (!FormDataMgr::GetInstance().GetFormRecord(matchedFormId, formRecord)) {
        HILOG_ERROR("[%{public}s]not exist such form:%{public}" PRId64, __FUNCTION__, matchedFormId);
        return ERR_APPEXECFWK_FORM_NOT_EXIST_ID;
    }
    ErrCode result = ERR_APPEXECFWK_FORM_GET_HOST_FAILED;
    for (int uid : formRecord.formUserUids) {
        sptr<IRemoteObject> callerToken;
        if (formRectRegistry_->Get(uid, callerToken) != ERR_OK) {
            continue;
        }
        sptr<IFormHostDelegate> proxy = iface_cast<IFormHostDelegate>(callerToken);
        if (proxy == nullptr) {
            continue;
        }
        result = proxy->GetFormRect(formId, rect);
        if (result == ERR_OK) {
            break;
        }
    }
    HILOG_DEBUG("GetFormRect,result:%{public}d", result);
    return result;
}

ErrCode FormCallbackAdapter::RegisterGetVisibleFormRectProxy(const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return visibleFormRectRegistry_->Register(callingUid, callerToken);
}

ErrCode FormCallbackAdapter::UnregisterGetVisibleFormRectProxy()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return visibleFormRectRegistry_->Unregister(callingUid);
}

ErrCode FormCallbackAdapter::GetVisibleFormRect(const int64_t formId,
    const int32_t callingUid, Rect &rect)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    // Inline caller checks (mirrors CallerCheck semantics/order) 鈥?avoids
    // duplicate FindMatchedFormId + GetFormRecord lookups.
    if (formId <= 0) {
        HILOG_ERROR("[%{public}s]invalid formId", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_NOT_EXIST_ID;
    }
    int64_t matchedFormId = FormDataMgr::GetInstance().FindMatchedFormId(formId);
    FormRecord formRecord;
    if (!FormDataMgr::GetInstance().GetFormRecord(matchedFormId, formRecord)) {
        HILOG_ERROR("[%{public}s]not exist such form:%{public}" PRId64 ".", __FUNCTION__, matchedFormId);
        return ERR_APPEXECFWK_FORM_NOT_EXIST_ID;
    }
    if (formRecord.uid != callingUid) {
        HILOG_ERROR("[%{public}s]not match providerUid:%{public}d and callingUid:%{public}d", __FUNCTION__,
            formRecord.uid, callingUid);
        return ERR_APPEXECFWK_FORM_OPERATION_NOT_SELF;
    }
    // Miss sentinel: no host answer is a "failed to obtain" result (16500100).
    ErrCode result = ERR_APPEXECFWK_FORM_GET_INFO_FAILED;
    for (int uid : formRecord.formUserUids) {
        sptr<IRemoteObject> callerToken;
        if (visibleFormRectRegistry_->Get(uid, callerToken) != ERR_OK) {
            continue;
        }
        sptr<IFormHostDelegate> proxy = iface_cast<IFormHostDelegate>(callerToken);
        if (proxy == nullptr) {
            continue;
        }
        result = proxy->GetVisibleFormRect(formId, rect);
        // Only ERR_OK terminates; other results fall through to next host.
        if (result == ERR_OK) {
            break;
        }
    }
    HILOG_DEBUG("GetVisibleFormRect,result:%{public}d", result);
    // Only ERR_OK exits the loop early; any other result (no host answered, or a
    // host-side IPC failure) settles as the declared 16500100.
    return (result == ERR_OK) ? result : ERR_APPEXECFWK_FORM_GET_INFO_FAILED;
}

ErrCode FormCallbackAdapter::RegisterGetLiveFormStatusProxy(const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return liveFormStatusRegistry_->Register(callingUid, callerToken);
}

ErrCode FormCallbackAdapter::UnregisterGetLiveFormStatusProxy()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return liveFormStatusRegistry_->Unregister(callingUid);
}

ErrCode FormCallbackAdapter::GetLiveFormStatus(
    std::unordered_map<std::string, std::string> &liveFormStatusMap)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::vector<sptr<IRemoteObject>> callerTokens;
    ErrCode ret = liveFormStatusRegistry_->GetAll(callerTokens);
    if (ret != ERR_OK) {
        return ret;
    }
    ErrCode result = ERR_APPEXECFWK_FORM_GET_HOST_FAILED;
    for (const auto &callerToken : callerTokens) {
        sptr<IFormHostDelegate> proxy = iface_cast<IFormHostDelegate>(callerToken);
        if (proxy == nullptr) {
            continue;
        }
        std::unordered_map<std::string, std::string> partialMap;
        ErrCode proxyResult = proxy->GetLiveFormStatus(partialMap);
        if (proxyResult == ERR_OK) {
            result = ERR_OK;
            liveFormStatusMap.insert(partialMap.begin(), partialMap.end());
        }
    }
    HILOG_INFO("GetLiveFormStatus,result:%{public}d", result);
    return result;
}

ErrCode FormCallbackAdapter::RegisterPublishFormCrossBundleControl(
    const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return crossBundleControlRegistry_->Register(callingUid, callerToken);
}

ErrCode FormCallbackAdapter::UnregisterPublishFormCrossBundleControl()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return crossBundleControlRegistry_->Unregister(callingUid);
}

bool FormCallbackAdapter::PublishFormCrossBundleControl(const PublishFormCrossBundleInfo &bundleInfo)
{
    HILOG_INFO("call,callerBundleName:%{public}s,targetBundleName:%{public}s,targetTemplateFormDetailId:%{public}s",
        bundleInfo.callerBundleName.c_str(), bundleInfo.targetBundleName.c_str(),
        bundleInfo.targetTemplateFormDetailId.c_str());
    int32_t userId = FormUtil::GetCallerUserId(IPCSkeleton::GetCallingUid());
    std::vector<sptr<IRemoteObject>> callerTokens;
    ErrCode ret = crossBundleControlRegistry_->GetByUserId(userId, callerTokens);
    if (ret != ERR_OK) {
        return false;
    }
    // All proxies must approve for cross-bundle control to pass
    for (const auto &callerToken : callerTokens) {
        sptr<IFormProviderDelegate> remoteFormProviderDelegateProxy =
            iface_cast<IFormProviderDelegate>(callerToken);
        if (remoteFormProviderDelegateProxy == nullptr) {
            HILOG_ERROR("Failed to cast IFormProviderDelegate");
            return false;
        }
        bool isCanOpen = false;
        ErrCode result = remoteFormProviderDelegateProxy->PublishFormCrossBundleControl(bundleInfo, isCanOpen);
        HILOG_INFO("result:%{public}d,isCanOpen:%{public}d", result, isCanOpen);
        if (result != ERR_OK || !isCanOpen) {
            return false;
        }
    }
    return true;
}

ErrCode FormCallbackAdapter::RegisterTemplateFormDetailInfoChange(
    const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return templateFormDetailInfoRegistry_->Register(callingUid, callerToken);
}

ErrCode FormCallbackAdapter::UnregisterTemplateFormDetailInfoChange()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return templateFormDetailInfoRegistry_->Unregister(callingUid);
}

ErrCode FormCallbackAdapter::UpdateTemplateFormDetailInfo(
    const std::vector<TemplateFormDetailInfo> &templateFormInfo)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int32_t userId = FormUtil::GetCallerUserId(IPCSkeleton::GetCallingUid());
    std::vector<sptr<IRemoteObject>> callerTokens;
    ErrCode ret = templateFormDetailInfoRegistry_->GetByUserId(userId, callerTokens);
    if (ret != ERR_OK) {
        return ERR_APPEXECFWK_TEMPLATE_UNSUPPORTED_OPERATION;
    }
    ErrCode result = ERR_APPEXECFWK_TEMPLATE_UNSUPPORTED_OPERATION;
    for (const auto &callerToken : callerTokens) {
        sptr<IFormHostDelegate> remoteFormHostDelegateProxy =
            iface_cast<IFormHostDelegate>(callerToken);
        if (remoteFormHostDelegateProxy == nullptr) {
            HILOG_ERROR("failed,remoteFormHostDelegateProxy is nullptr");
            continue;
        }
        ErrCode ret = remoteFormHostDelegateProxy->TemplateFormDetailInfoChange(templateFormInfo);
        HILOG_DEBUG("update result:%{public}d", ret);
        if (ret == ERR_OK) {
            result = ERR_OK;
        }
    }
    return result;
}

ErrCode FormCallbackAdapter::RegisterUpdateFormsConfigCallback(const sptr<IRemoteObject> &callerToken)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    ErrCode result = updateFormsConfigRegistry_->Register(callingUid, callerToken);
    if (result == ERR_OK) {
        NotifyCachedFormConfigs(callerToken);
    }
    return result;
}

ErrCode FormCallbackAdapter::UnregisterUpdateFormsConfigCallback()
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return updateFormsConfigRegistry_->Unregister(callingUid);
}

ErrCode FormCallbackAdapter::UpdateFormsConfig(const std::vector<FormCustomConfig> &configs)
{
    HILOG_INFO("call,config size:%{public}zu", configs.size());
    {
        std::lock_guard<std::mutex> lock(formCustomConfigCacheMutex_);
        formCustomConfigCache_ = configs;
    }
    FormInfoMgr::GetInstance().UpdateFormShowConfigs(configs);
    return NotifyAllHosts(*updateFormsConfigRegistry_, "UpdateFormsConfig",
        [&configs](const sptr<IFormHostDelegate> &proxy) {
            return proxy->UpdateFormsConfigCallback(configs);
        });
}

ErrCode FormCallbackAdapter::RegisterDeleteFormsCallback(const sptr<IRemoteObject> &callerToken)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return deleteFormsRegistry_->Register(callingUid, callerToken);
}

ErrCode FormCallbackAdapter::UnregisterDeleteFormsCallback()
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return deleteFormsRegistry_->Unregister(callingUid);
}

ErrCode FormCallbackAdapter::DeleteForms(const std::vector<FormRecordFilter> &filters)
{
    HILOG_INFO("call,filter size:%{public}zu", filters.size());
    std::vector<std::string> matchedFormIds;
    GetMatchedFormIds(filters, matchedFormIds);
    if (matchedFormIds.empty()) {
        HILOG_INFO("no forms matched");
        return ERR_OK;
    }
    return NotifyAllHosts(*deleteFormsRegistry_, "DeleteForms",
        [&matchedFormIds](const sptr<IFormHostDelegate> &proxy) {
            return proxy->DeleteFormsCallback(matchedFormIds);
        });
}

void FormCallbackAdapter::GetMatchedFormIds(
    const std::vector<FormRecordFilter> &filters, std::vector<std::string> &formIds)
{
    for (const auto &filter : filters) {
        std::vector<FormRecord> records;
        FormDataMgr::GetInstance().GetFormRecord(filter.bundleName, records);
        for (const auto &record : records) {
            if (record.moduleName == filter.moduleName &&
                record.abilityName == filter.abilityName &&
                record.formName == filter.formName) {
                formIds.push_back(std::to_string(record.formId));
            }
        }
    }
}

ErrCode FormCallbackAdapter::NotifyAllHosts(FormProxyRegistry &registry, const std::string &tag,
    const std::function<ErrCode(const sptr<IFormHostDelegate> &)> &callback)
{
    std::vector<std::pair<int32_t, sptr<IRemoteObject>>> entries;
    ErrCode ret = registry.GetAllWithKeys(entries);
    if (ret != ERR_OK) {
        HILOG_WARN("no host registered for %{public}s", tag.c_str());
        return ERR_APPEXECFWK_FORM_GET_HOST_FAILED;
    }
    ErrCode result = ERR_OK;
    for (const auto &[callingUid, callerToken] : entries) {
        int32_t userId = FormUtil::GetCallerUserId(callingUid);
        std::string bundleName;
        if (FormBmsHelper::GetInstance().GetBundleNameByUid(callingUid, bundleName) != ERR_OK) {
            HILOG_WARN("get bundleName failed,%{public}s,uid=%{public}d", tag.c_str(), callingUid);
        }
        sptr<IFormHostDelegate> proxy = iface_cast<IFormHostDelegate>(callerToken);
        if (proxy == nullptr) {
            HILOG_ERROR("iface_cast failed,%{public}s,userId=%{public}d,bundleName=%{public}s",
                tag.c_str(), userId, bundleName.c_str());
            result = ERR_APPEXECFWK_FORM_GET_HOST_FAILED;
            continue;
        }
        ErrCode notifyRet = callback(proxy);
        if (notifyRet != ERR_OK) {
            HILOG_ERROR("notify failed,%{public}s,userId=%{public}d,bundleName=%{public}s,ret=%{public}d",
                tag.c_str(), userId, bundleName.c_str(), notifyRet);
            result = notifyRet;
        }
    }
    HILOG_INFO("%{public}s notified %{public}zu hosts,result=%{public}d", tag.c_str(), entries.size(), result);
    return result;
}

ErrCode FormCallbackAdapter::CallerCheck(const int64_t formId, const int32_t callingUid)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (formId <= 0) {
        HILOG_ERROR("[%{public}s]invalid formId", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_PARAM;
    }
    int64_t matchedFormId = FormDataMgr::GetInstance().FindMatchedFormId(formId);
    FormRecord formRecord;
    if (!FormDataMgr::GetInstance().GetFormRecord(matchedFormId, formRecord)) {
        HILOG_ERROR("[%{public}s]not exist such form:%{public}" PRId64 ".", __FUNCTION__, matchedFormId);
        return ERR_APPEXECFWK_FORM_NOT_EXIST_ID;
    }
    if (formRecord.uid != callingUid) {
        HILOG_ERROR("[%{public}s]not match providerUid:%{public}d and callingUid:%{public}d",
            __FUNCTION__, formRecord.uid, callingUid);
        return ERR_APPEXECFWK_FORM_OPERATION_NOT_SELF;
    }
    return ERR_OK;
}

ErrCode FormCallbackAdapter::SceneAnimationCheck(const int64_t formId, const int32_t callingUid)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode checkResult = CallerCheck(formId, callingUid);
    if (checkResult != ERR_OK) {
        return checkResult;
    }
    if (!FormCustConfigMgr::GetInstance().IsSupportSceneAnimation()) {
        HILOG_ERROR("fms not support sceneAnimation of live form");
        return ERR_APPEXECFWK_SYSTEMCAP_ERROR;
    }
    int64_t matchedFormId = FormDataMgr::GetInstance().FindMatchedFormId(formId);
    FormRecord formRecord;
    if (!FormDataMgr::GetInstance().GetFormRecord(matchedFormId, formRecord)) {
        HILOG_ERROR("[%{public}s]not exist such form:%{public}" PRId64 ".", __FUNCTION__, matchedFormId);
        return ERR_APPEXECFWK_FORM_NOT_EXIST_ID;
    }
    int32_t userId = FormUtil::GetCallerUserId(callingUid);
    bool isBundleProtect = FormBundleLockMgr::GetInstance().IsBundleProtect(formRecord.bundleName, userId, formId);
    if (isBundleProtect) {
        HILOG_ERROR("Failed,application is locked");
        return ERR_APPEXECFWK_FORM_LIVE_OP_UNSUPPORTED;
    }
    Want want;
    want.SetElementName(formRecord.bundleName, formRecord.abilityName);
    want.SetParam(Constants::PARAM_MODULE_NAME_KEY, formRecord.moduleName);
    want.SetParam(Constants::PARAM_FORM_NAME_KEY, formRecord.formName);
    FormInfo formInfo;
    ErrCode errCode = FormCommonAdapter::GetInstance().GetFormInfo(want, formInfo);
    if (errCode != ERR_OK) {
        HILOG_ERROR("Get target form info failed");
        return errCode;
    }
    if (formInfo.sceneAnimationParams.abilityName.empty()) {
        HILOG_ERROR("SceneAnimationParams abilityName is empty");
        return ERR_APPEXECFWK_FORM_LIVE_OP_UNSUPPORTED;
    }
    return ERR_OK;
}

void FormCallbackAdapter::SetFormPublishInterceptor(const sptr<IFormPublishInterceptor> &interceptor)
{
    std::lock_guard<std::mutex> lock(formPublishInterceptorMutex_);
    formPublishInterceptor_ = interceptor;
}

sptr<IFormPublishInterceptor> FormCallbackAdapter::GetFormPublishInterceptor()
{
    std::lock_guard<std::mutex> lock(formPublishInterceptorMutex_);
    return formPublishInterceptor_;
}

ErrCode FormCallbackAdapter::StartAbilityByFms(const Want &want)
{
    Want wantToHost(want);
    int callingUid = IPCSkeleton::GetCallingUid();
    int32_t userId = FormUtil::GetCallerUserId(callingUid);
    wantToHost.SetParam(Constants::PARAM_FORM_USER_ID, userId);

    int32_t pageRouterServiceCode = want.GetIntParam(Constants::PARAM_PAGE_ROUTER_SERVICE_CODE, -1);
    HILOG_DEBUG("StartAbilityByFms pageRouterServiceCode:%{public}" PRId32, pageRouterServiceCode);
    if (pageRouterServiceCode == Constants::PAGE_ROUTER_SERVICE_CODE_FORM_MANAGE) {
        HILOG_DEBUG("StartAbilityByFms getForegroundApplications begin");
        bool isForeground = IsForegroundApp();
        if (!isForeground) {
            HILOG_ERROR("This application is not a foreground program");
            return ERR_APPEXECFWK_FORM_NOT_TRUST;
        }
        HILOG_DEBUG("This application is a foreground program");
    } else if (pageRouterServiceCode == Constants::PAGE_ROUTER_SERVICE_CODE_LIVE_FORM) {
        HILOG_DEBUG("support launcher check start");
        std::unordered_map<std::string, std::string> liveFormStatusMap;
        GetLiveFormStatus(liveFormStatusMap);
        const std::string formId = want.GetStringParam(Constants::PARAM_LIVE_FORM_ID_KEY);
        auto it = liveFormStatusMap.find(formId);
        if (it == liveFormStatusMap.end()) {
            HILOG_ERROR("This live form is non-existent,formId:%{public}s", formId.c_str());
            return ERR_APPEXECFWK_FORM_LIVE_OP_UNSUPPORTED;
        }
        std::string status = it->second;
        if (!FormConstantsUtil::IsLiveFormSupportLauncher(status)) {
            HILOG_ERROR("This live form is not support launcher,status:%{public}s", status.c_str());
            return ERR_APPEXECFWK_FORM_LIVE_OP_UNSUPPORTED;
        }
        HILOG_DEBUG("support launcher check success");
    }

    ElementName elementName = want.GetElement();
    std::string dstBundleName = elementName.GetBundleName();
    std::string dstAbilityName = elementName.GetAbilityName();
    wantToHost.SetParam(Constants::PARAM_BUNDLE_NAME_KEY, dstBundleName);
    wantToHost.SetParam(Constants::PARAM_ABILITY_NAME_KEY, dstAbilityName);

    HILOG_INFO("dstBundleName:%{public}s,dstAbilityName:%{public}s",
        dstBundleName.c_str(), dstAbilityName.c_str());

    // Query ability info by action
    std::string action = Constants::FORM_PUBLISH_ACTION;
    if (!wantToHost.GetAction().empty()) {
        action = wantToHost.GetAction();
        HILOG_INFO("GetAction:%{public}s", action.c_str());
    }

    if (!FormPublishAdapter::GetInstance().IsActionAllowToPublish(action)) {
        HILOG_ERROR("action is not allowed to publish:%{public}s", action.c_str());
        return ERR_APPEXECFWK_FORM_INVALID_PARAM;
    }

    AppExecFwk::AbilityInfo abilityInfo;
    AppExecFwk::ExtensionAbilityInfo extensionAbilityInfo;
    if (!FormBmsHelper::GetInstance().GetAbilityInfoByAction(
        action, userId, abilityInfo, extensionAbilityInfo)) {
        HILOG_ERROR("fail ImplicitQueryInfoByPriority for publishing form");
        if (want.GetStringParam(Constants::PARMA_REQUEST_METHOD) == Constants::OPEN_FORM_MANAGE_VIEW) {
            FormEventReport::SendRequestPublicFormEvent(dstBundleName, "",
                RequestFormType::OPEN_FORM_MANAGER);
        }
        return ERR_APPEXECFWK_FORM_GET_HOST_FAILED;
    }

    if (!abilityInfo.name.empty()) {
        HILOG_DEBUG("Query highest priority ability success.bundleName:%{public}s,ability:%{public}s",
            abilityInfo.bundleName.c_str(), abilityInfo.name.c_str());
        wantToHost.SetElementName(abilityInfo.bundleName, abilityInfo.name);
    } else if (!extensionAbilityInfo.name.empty()) {
        HILOG_DEBUG("Query highest priority extension ability success.bundleName:%{public}s,ability:%{public}s",
            extensionAbilityInfo.bundleName.c_str(), extensionAbilityInfo.name.c_str());
        wantToHost.SetElementName(extensionAbilityInfo.bundleName, extensionAbilityInfo.name);
    } else {
        HILOG_ERROR("Query highest priority ability failed,no form host ability found");
        if (want.GetStringParam(Constants::PARMA_REQUEST_METHOD) == Constants::OPEN_FORM_MANAGE_VIEW) {
            FormEventReport::SendRequestPublicFormEvent(dstBundleName, "",
                RequestFormType::OPEN_FORM_MANAGER);
        }
        return ERR_APPEXECFWK_FORM_GET_HOST_FAILED;
    }

    HILOG_INFO("StartAbility wantToHost:%{public}s", wantToHost.ToString().c_str());
    return FormAmsHelper::GetInstance().StartAbility(wantToHost, userId);
}

ErrCode FormCallbackAdapter::OpenFormManagePage(const Want &want)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::string callerName;
    ErrCode ret = CheckDestinationIsCaller(want, callerName);
    if (ret != ERR_OK) {
        return ret;
    }
    if (!IsForegroundApp()) {
        HILOG_ERROR("This application is not a foreground program");
        return ERR_APPEXECFWK_FORM_NOT_TRUST;
    }
    return StartFormHostPage(want, Constants::PAGE_ROUTER_SERVICE_CODE_FORM_MANAGE,
        Constants::OPEN_FORM_MANAGE_VIEW);
}

ErrCode FormCallbackAdapter::OpenFormEditSecondPage(const Want &want)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::string callerName;
    ErrCode ret = CheckDestinationIsCaller(want, callerName);
    if (ret != ERR_OK) {
        return ret;
    }

    return StartFormHostPage(want, Constants::PAGE_ROUTER_SERVICE_CODE_FORM_EDIT,
        Constants::PARAM_OPEN_FORM_EDIT_SEC_PAGE_VIEW);
}

ErrCode FormCallbackAdapter::OpenLiveFormPage(const Want &want, const std::string &formId)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::string callerName;
    ErrCode ret = CheckDestinationIsCaller(want, callerName);
    if (ret != ERR_OK) {
        return ret;
    }
    int64_t liveFormId = 0;
    if (!FormUtil::ConvertStringToInt64(formId, liveFormId)) {
        HILOG_ERROR("invalid live formId:%{public}s", formId.c_str());
        return ERR_APPEXECFWK_FORM_INVALID_PARAM;
    }
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    ret = CallerCheck(liveFormId, callingUid);
    if (ret != ERR_OK) {
        return ret;
    }
    HILOG_DEBUG("support launcher check start");
    std::unordered_map<std::string, std::string> liveFormStatusMap;
    GetLiveFormStatus(liveFormStatusMap);
    auto it = liveFormStatusMap.find(formId);
    if (it == liveFormStatusMap.end()) {
        HILOG_ERROR("This live form is non-existent, formId:%{public}s", formId.c_str());
        return ERR_APPEXECFWK_FORM_LIVE_OP_UNSUPPORTED;
    }
    std::string status = it->second;
    if (!FormConstantsUtil::IsLiveFormSupportLauncher(status)) {
        HILOG_ERROR("This live form is not support launcher, status:%{public}s", status.c_str());
        return ERR_APPEXECFWK_FORM_LIVE_OP_UNSUPPORTED;
    }
    HILOG_DEBUG("support launcher check success");
    Want liveWant(want);
    // The formId from the explicit IPC argument is pinned into the Want sent to the host.
    liveWant.SetParam(Constants::PARAM_LIVE_FORM_ID_KEY, formId);
    return StartFormHostPage(liveWant, Constants::PAGE_ROUTER_SERVICE_CODE_LIVE_FORM,
        Constants::START_ABILITY_BY_LIVE_FORM);
}

ErrCode FormCallbackAdapter::StartFormHostPage(const Want &want, int32_t routerCode,
    const std::string &requestMethod)
{
    Want wantToHost(want);
    int callingUid = IPCSkeleton::GetCallingUid();
    int32_t userId = FormUtil::GetCallerUserId(callingUid);
    wantToHost.SetParam(Constants::PARAM_FORM_USER_ID, userId);

    wantToHost.SetAction(Constants::FORM_PAGE_ACTION);
    if (routerCode >= 0) {
        wantToHost.SetParam(Constants::PARAM_PAGE_ROUTER_SERVICE_CODE, routerCode);
    }
    if (!requestMethod.empty()) {
        wantToHost.SetParam(Constants::PARMA_REQUEST_METHOD, requestMethod);
    }

    ElementName elementName = want.GetElement();
    std::string dstBundleName = elementName.GetBundleName();
    std::string dstAbilityName = elementName.GetAbilityName();
    wantToHost.SetParam(Constants::PARAM_BUNDLE_NAME_KEY, dstBundleName);
    wantToHost.SetParam(Constants::PARAM_ABILITY_NAME_KEY, dstAbilityName);

    HILOG_INFO("[%{public}s]dstBundleName:%{public}s, dstAbilityName:%{public}s", __FUNCTION__,
        dstBundleName.c_str(), dstAbilityName.c_str());

    AppExecFwk::AbilityInfo abilityInfo;
    AppExecFwk::ExtensionAbilityInfo extensionAbilityInfo;
    if (!FormBmsHelper::GetInstance().GetAbilityInfoByAction(
        Constants::FORM_PAGE_ACTION, userId, abilityInfo, extensionAbilityInfo)) {
        HILOG_ERROR("fail ImplicitQueryInfoByPriority for publishing form");
        if (requestMethod == Constants::OPEN_FORM_MANAGE_VIEW) {
            FormEventReport::SendRequestPublicFormEvent(dstBundleName, "",
                RequestFormType::OPEN_FORM_MANAGER);
        }
        return ERR_APPEXECFWK_FORM_GET_HOST_FAILED;
    }

    if (!abilityInfo.name.empty()) {
        HILOG_DEBUG("Query highest priority ability success. bundleName:%{public}s, ability:%{public}s",
            abilityInfo.bundleName.c_str(), abilityInfo.name.c_str());
        wantToHost.SetElementName(abilityInfo.bundleName, abilityInfo.name);
    } else if (!extensionAbilityInfo.name.empty()) {
        HILOG_DEBUG("Query highest priority extension ability success. bundleName:%{public}s, ability:%{public}s",
            extensionAbilityInfo.bundleName.c_str(), extensionAbilityInfo.name.c_str());
        wantToHost.SetElementName(extensionAbilityInfo.bundleName, extensionAbilityInfo.name);
    } else {
        HILOG_ERROR("Query highest priority ability failed, no form host ability found");
        if (requestMethod == Constants::OPEN_FORM_MANAGE_VIEW) {
            FormEventReport::SendRequestPublicFormEvent(dstBundleName, "",
                RequestFormType::OPEN_FORM_MANAGER);
        }
        return ERR_APPEXECFWK_FORM_GET_HOST_FAILED;
    }

    HILOG_INFO("[%{public}s]StartAbility wantToHost:%{public}s", __FUNCTION__, wantToHost.ToString().c_str());
    return FormAmsHelper::GetInstance().StartAbility(wantToHost, userId);
}

ErrCode FormCallbackAdapter::CheckDestinationIsCaller(const Want &want, std::string &callerName)
{
    std::string dstBundleName = want.GetElement().GetBundleName();
    auto ret = FormBmsHelper::GetInstance().GetCallerBundleName(callerName);
    if (ret != ERR_OK) {
        HILOG_ERROR("get BundleName failed");
        return ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED;
    }
    if (dstBundleName != callerName) {
        HILOG_ERROR("dstBundleName not self");
        return ERR_APPEXECFWK_FORM_INVALID_BUNDLENAME;
    }
    return ERR_OK;
}

bool FormCallbackAdapter::IsForegroundApp()
{
    bool checkFlag = false;
    std::string bundleName;
    auto ret = FormBmsHelper::GetInstance().GetCallerBundleName(bundleName);
    if (ret != ERR_OK) {
        HILOG_ERROR("get BundleName failed");
        return false;
    }
    auto appMgrProxy = FormCommonAdapter::GetInstance().GetAppMgr();
    if (!appMgrProxy) {
        HILOG_ERROR("Get app mgr failed");
        return false;
    }
    std::vector<AppExecFwk::AppStateData> curForegroundApps;
    IN_PROCESS_CALL_WITHOUT_RET(appMgrProxy->GetForegroundApplications(curForegroundApps));
    for (auto &appData : curForegroundApps) {
        HILOG_DEBUG("appData.bundleName:%{public}s", appData.bundleName.c_str());
        if (appData.bundleName == bundleName) {
            checkFlag = true;
            break;
        }
    }
    return checkFlag;
}

void FormCallbackAdapter::NotifyCachedFormConfigs(const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::vector<FormCustomConfig> cached;
    {
        std::lock_guard<std::mutex> lock(formCustomConfigCacheMutex_);
        if (formCustomConfigCache_.empty()) {
            HILOG_INFO("no cached form configs");
            return;
        }
        cached = formCustomConfigCache_;
    }
    sptr<IFormHostDelegate> remoteFormHostDelegateProxy = iface_cast<IFormHostDelegate>(callerToken);
    if (remoteFormHostDelegateProxy == nullptr) {
        HILOG_ERROR("remoteFormHostDelegateProxy is nullptr");
        return;
    }
    ErrCode ret = remoteFormHostDelegateProxy->UpdateFormsConfigCallback(cached);
    HILOG_INFO("notify cached configs result:%{public}d", ret);
}

ErrCode FormCallbackAdapter::RegisterFormWantCallback(int32_t callingUid, const sptr<IRemoteObject> &callerToken)
{
    return wantCallbackRegistry_->Register(callingUid, callerToken);
}

ErrCode FormCallbackAdapter::UnregisterFormWantCallback(int32_t callingUid)
{
    return wantCallbackRegistry_->Unregister(callingUid);
}

ErrCode FormCallbackAdapter::GetWantCallbackProxy(int32_t callingUid, sptr<IRemoteObject> &proxy)
{
    return wantCallbackRegistry_->Get(callingUid, proxy);
}

void FormCallbackAdapter::CancelSceneEffects(const int64_t formId)
{
    // Caller ensures the form is an active live form.
    FormRecord formRecord;
    if (!FormDataMgr::GetInstance().GetFormRecord(formId, formRecord)) {
        HILOG_ERROR("[%{public}s]not exist such form:%{public}" PRId64, __FUNCTION__, formId);
        return;
    }
    for (int uid : formRecord.formUserUids) {
        ErrCode overflowRet = ERR_OK;
        sptr<IRemoteObject> overflowToken;
        if (overflowRegistry_->Get(uid, overflowToken) == ERR_OK) {
            sptr<IFormHostDelegate> overflowProxy = iface_cast<IFormHostDelegate>(overflowToken);
            if (overflowProxy != nullptr) {
                OverflowInfo overflowInfo;
                overflowRet = overflowProxy->RequestOverflow(formId, overflowInfo, false);
            }
        }
        ErrCode sceneRet = ERR_OK;
        sptr<IRemoteObject> sceneToken;
        if (sceneAnimationRegistry_->Get(uid, sceneToken) == ERR_OK) {
            sptr<IFormHostDelegate> sceneProxy = iface_cast<IFormHostDelegate>(sceneToken);
            if (sceneProxy != nullptr) {
                sceneRet = sceneProxy->ChangeSceneAnimationState(formId, SCENE_ANIMATION_DEACTIVATED);
            }
        }
        HILOG_INFO("CancelSceneEffects formId:%{public}" PRId64 ", overflowRet:%{public}d, sceneRet:%{public}d",
            formId, overflowRet, sceneRet);
    }
}
} // namespace AppExecFwk
} // namespace OHOS

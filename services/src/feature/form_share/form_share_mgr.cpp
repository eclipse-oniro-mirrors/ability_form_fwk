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
#include "feature/form_share/form_share_mgr.h"
#include "ams_mgr/form_ams_helper.h"
#include "bms_mgr/form_bms_helper.h"
#include "form_constants.h"
#include "data_center/form_data_mgr.h"
#include "common/event/form_event_handler.h"
#include "form_mgr_errors.h"
#include "form_host/form_host_record.h"
#include "form_host_interface.h"
#include "form_provider_interface.h"
#include "common/util/form_serial_queue.h"
#include "feature/form_share/form_share_connection.h"
#include "form_provider/form_supply_callback.h"
#include "common/util/form_util.h"
#include "in_process_call_wrapper.h"
#include "nlohmann/json.hpp"
#include "string_wrapper.h"
#include "remote_object_wrapper.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr int64_t FORM_SHARE_INFO_DELAY_TIMER = 50000;
constexpr int64_t FORM_PACKAGE_FREE_INSTALL_TIMER = 40000;
constexpr int64_t FORM_SHARE_INFO_MAX_SIZE = 32;
constexpr const char* ACTION_SHARE_FORM = "action.form.share";

std::string BuildFormShareInfoKey(const std::string &bundleName, const std::string &moduleName,
    const std::string &abilityName, const std::string &formName)
{
    // Length-prefixed encoding prevents collisions from concatenation without separators.
    std::string key;
    key.append(std::to_string(bundleName.length())).append(":").append(bundleName);
    key.append(std::to_string(moduleName.length())).append(":").append(moduleName);
    key.append(std::to_string(abilityName.length())).append(":").append(abilityName);
    key.append(std::to_string(formName.length())).append(":").append(formName);
    return key;
}
}

FormShareMgr::FormShareMgr()
{
    HILOG_DEBUG("FormShareMgr is created");
};

FormShareMgr::~FormShareMgr()
{
    HILOG_DEBUG("FormShareMgr is destroyed");
};

int32_t FormShareMgr::ShareForm(int64_t formId, const std::string &deviceId, const sptr<IRemoteObject> &callerToken,
    int64_t requestCode)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    FormRecord formRecord;
    bool isFormRecExist = FormDataMgr::GetInstance().GetFormRecord(formId, formRecord);
    if (!isFormRecExist) {
        HILOG_ERROR("[%{public}s]form share info get formRecord failed", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_GET_INFO_FAILED;
    }

    FormHostRecord formHostRecord;
    if (!FormDataMgr::GetInstance().GetMatchedHostClient(callerToken, formHostRecord)) {
        HILOG_ERROR("form share info get matched host client failed");
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }

    sptr<FormShareConnection> formShareConnection = new (std::nothrow) FormShareConnection(
        formId, formRecord.bundleName, formRecord.abilityName, deviceId, requestCode, formRecord.providerUserId);
    if (formShareConnection == nullptr) {
        HILOG_ERROR("create formShareConnection failed");
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    {
        std::unique_lock<std::shared_mutex> guard(requestMapMutex_);
        requestMap_.emplace(requestCode, callerToken);
    }
    Want want;
    want.SetElementName(formRecord.bundleName, formRecord.abilityName);
    want.AddFlags(Want::FLAG_ABILITY_FORM_ENABLED);
    if (!formRecord.moduleName.empty()) {
        want.SetModuleName(formRecord.moduleName);
    }
    ErrCode errorCode = FormAmsHelper::GetInstance().ConnectServiceAbility(want, formShareConnection);
    if (errorCode != ERR_OK) {
        HILOG_ERROR("ConnectServiceAbility failed");
        std::unique_lock<std::shared_mutex> guard(requestMapMutex_);
        requestMap_.erase(requestCode);
        return ERR_APPEXECFWK_FORM_BIND_PROVIDER_FAILED;
    }

    return ERR_OK;
}

int32_t FormShareMgr::RecvFormShareInfoFromRemote(const FormShareInfo &info, const int32_t userId)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    if (serialQueue_ == nullptr) {
        HILOG_ERROR("[%{public}s]null serialQueue_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }

    auto task = [info, userId]() {
        DelayedSingleton<FormShareMgr>::GetInstance()->HandleRecvFormShareInfoFromRemoteTask(info, userId);
    };
    serialQueue_->ScheduleTask(0, task);

    return ERR_OK;
}

int32_t FormShareMgr::HandleRecvFormShareInfoFromRemoteTask(const FormShareInfo &info, const int32_t userId)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    if (!CheckFormShareInfo(info)) {
        HILOG_ERROR("form share info check failed");
        return ERR_APPEXECFWK_FORM_SHARE_INFO_CHECK_FAILED;
    }

    AbilityInfo abilityInfo;
    ExtensionAbilityInfo extensionAbilityInfo;
    if (!FormBmsHelper::GetInstance().GetAbilityInfoByAction(
        ACTION_SHARE_FORM, userId, abilityInfo, extensionAbilityInfo)) {
        HILOG_ERROR("[%{public}s]get ability info by action failed", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_FORM_USER_NOT_EXIST;
    }
    if (abilityInfo.name.empty() && extensionAbilityInfo.name.empty()) {
        HILOG_ERROR("[%{public}s]formUser not exist", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_FORM_USER_NOT_EXIST;
    }

    auto formShareInfoKey = MakeFormShareInfoKey(info);
    {
        std::unique_lock<std::shared_mutex> guard(shareInfoMapMutex_);
        if (shareInfo_.find(formShareInfoKey) != shareInfo_.end()) {
            HILOG_ERROR("form is sharing");
            return ERR_APPEXECFWK_FORM_SHARING;
        }
        if (shareInfo_.size() > FORM_SHARE_INFO_MAX_SIZE) {
            HILOG_ERROR("The maximum number of shared cards has been reached");
            return ERR_APPEXECFWK_FORM_SHARING_MAX_SIZE;
        }

        shareInfo_.emplace(formShareInfoKey, info);
    }
    std::shared_ptr<FormEventHandler> handler;
    int64_t eventId = 0;
    {
        std::unique_lock<std::shared_mutex> guard(eventMapMutex_);
        eventId = FormEventHandler::GetEventId();
        eventMap_.emplace(eventId, formShareInfoKey);
        handler = eventHandler_;
    }
    if (handler != nullptr) {
        handler->ProcessEvent(MSG::FORM_SHARE_INFO_DELAY_MSG, eventId, FORM_SHARE_INFO_DELAY_TIMER);
    }
    auto ret = CheckFormPackage(info, formShareInfoKey, userId);
    if (ret == ERR_APPEXECFWK_FORM_FREE_INSTALLATION) {
        return ERR_OK;
    }
    if (ret != ERR_OK) {
        return ret;
    }
    StartFormUser(info, userId);
    return ERR_OK;
}

int32_t FormShareMgr::CheckFormPackage(const FormShareInfo &info, const std::string &formShareInfoKey,
    const int32_t userId)
{
    if (IsExistFormPackage(info.bundleName, info.moduleName, userId)) {
        return ERR_OK;
    }

    if (serialQueue_ == nullptr) {
        HILOG_ERROR("[%{public}s]null serialQueue_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }

    std::shared_ptr<FormEventHandler> handler;
    {
        std::lock_guard<std::shared_mutex> guard(eventMapMutex_);
        handler = eventHandler_;
    }
    if (handler == nullptr) {
        HILOG_ERROR("null eventHandler_");
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }

    std::shared_ptr<FormFreeInstallOperator> freeInstallOperator =
        std::make_shared<FormFreeInstallOperator>(formShareInfoKey, serialQueue_);
    auto eventId = FormEventHandler::GetEventId();
    HILOG_DEBUG("free install operator send event,eventId:%{public}" PRId64 ", key:%{public}s",
        eventId, formShareInfoKey.c_str());
    handler->ProcessEvent(
        MSG::FORM_PACKAGE_FREE_INSTALL_DELAY_MSG, eventId, FORM_PACKAGE_FREE_INSTALL_TIMER);

    {
        std::unique_lock<std::shared_mutex> guard(freeInstallMapMutex_);
        freeInstallOperatorMap_.emplace(eventId, freeInstallOperator);
    }

    auto ret = freeInstallOperator->StartFreeInstall(info.bundleName, info.moduleName, info.abilityName, userId);
    if (ret != ERR_OK) {
        HILOG_ERROR("[%{public}s]free install failed", __FUNCTION__);
        RemoveFormShareInfo(formShareInfoKey);
        FinishFreeInstallTask(freeInstallOperator);
        return ERR_APPEXECFWK_FORM_FREE_INSTALL_FAILED;
    }
    return ERR_APPEXECFWK_FORM_FREE_INSTALLATION;
}

bool FormShareMgr::CheckFormShareInfo(const FormShareInfo &info)
{
    if (info.bundleName.empty() || info.moduleName.empty() ||
        info.abilityName.empty() || info.formName.empty() || info.deviceId.empty()) {
        return false;
    }
    if (info.bundleName.length() > Constants::MAX_BUNDLE_NAME_LENGTH ||
        info.moduleName.length() > Constants::MAX_MODULE_NAME_LENGTH ||
        info.abilityName.length() > Constants::MAX_ABILITY_NAME_LENGTH ||
        info.formName.length() > Constants::MAX_FORM_NAME_LENGTH) {
        HILOG_ERROR("form share info field length exceeds limit");
        return false;
    }
    if (info.providerShareData.Size() > FORM_SHARE_INFO_MAX_SIZE) {
        HILOG_ERROR("providerShareData too many keys:%{public}d", info.providerShareData.Size());
        return false;
    }
    const auto &params = info.providerShareData.GetParams();
    for (const auto &item : params) {
        if (AAFwk::IRemoteObjectWrap::Query(item.second.GetRefPtr()) != nullptr) {
            HILOG_ERROR("providerShareData contains IRemoteObject,key:%{public}s", item.first.c_str());
            return false;
        }
    }
    return true;
}

std::string FormShareMgr::MakeFormShareInfoKey(const FormShareInfo &info)
{
    return BuildFormShareInfoKey(info.bundleName, info.moduleName, info.abilityName, info.formName);
}

std::string FormShareMgr::MakeFormShareInfoKey(const Want &want)
{
    std::string bundleName = want.GetElement().GetBundleName();
    std::string abilityName = want.GetElement().GetAbilityName();
    std::string moduleName = want.GetStringParam(Constants::PARAM_MODULE_NAME_KEY);
    std::string formName = want.GetStringParam(Constants::PARAM_FORM_NAME_KEY);
    return BuildFormShareInfoKey(bundleName, moduleName, abilityName, formName);
}

void FormShareMgr::StartFormUser(const FormShareInfo &info, const int32_t userId)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    AbilityInfo abilityInfo;
    ExtensionAbilityInfo extensionAbilityInfo;
    if (!FormBmsHelper::GetInstance().GetAbilityInfoByAction(
        ACTION_SHARE_FORM, userId, abilityInfo, extensionAbilityInfo)) {
        HILOG_ERROR("[%{public}s]get ability info by action failed", __FUNCTION__);
        return;
    }

    Want want;
    if (!abilityInfo.name.empty()) {
        want.SetElementName(abilityInfo.bundleName, abilityInfo.name);
    } else if (!extensionAbilityInfo.name.empty()) {
        want.SetElementName(extensionAbilityInfo.bundleName, extensionAbilityInfo.name);
    } else {
        HILOG_ERROR("[%{public}s]formUser not exist", __FUNCTION__);
        return;
    }

    want.SetAction(ACTION_SHARE_FORM);
    want.SetParam(Constants::PARAM_BUNDLE_NAME_KEY, info.bundleName);
    want.SetParam(Constants::PARAM_MODULE_NAME_KEY, info.moduleName);
    want.SetParam(Constants::PARAM_ABILITY_NAME_KEY, info.abilityName);
    want.SetParam(Constants::PARAM_FORM_NAME_KEY, info.formName);
    want.SetParam(Constants::PARAM_FORM_TEMPORARY_KEY, info.formTempFlag);
    want.SetParam(Constants::PARAM_FORM_DIMENSION_KEY, info.dimensionId);

    auto errorCode = FormAmsHelper::GetInstance().StartAbility(want, userId);
    if (errorCode != ERR_OK) {
        HILOG_ERROR("start ability failed");
        RemoveFormShareInfo(MakeFormShareInfoKey(info));
    }
}

bool FormShareMgr::IsExistFormPackage(const std::string &bundleName, const std::string &moduleName,
    const int32_t userId)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    BundleInfo bundleInfo;
    if (!FormBmsHelper::GetInstance().GetBundleInfo(bundleName, userId, bundleInfo)) {
        HILOG_ERROR("get bundle info failed");
        return false;
    }

    for (const auto &moduleInfo : bundleInfo.moduleNames) {
        if (moduleInfo.compare(moduleName) == 0) {
            HILOG_DEBUG("module name is exist,moduleName:%{public}s", moduleInfo.c_str());
            return true;
        }
    }

    HILOG_ERROR("moduleName:%{public}s not exist", moduleName.c_str());
    return false;
}

void FormShareMgr::RemoveFormShareInfo(const std::string &formShareInfoKey)
{
    HILOG_DEBUG("call");
    // Hold both locks so the {eventMap_, shareInfo_} removal is atomic: a concurrent
    // OnInstallFinished must not read a shareInfo_ entry that this removal is about to
    // delete. Lock order (shareInfoMapMutex_ then eventMapMutex_) matches
    // HandleRecvFormShareInfoFromRemoteTask to avoid deadlock.
    std::unique_lock<std::shared_mutex> shareGuard(shareInfoMapMutex_);
    std::unique_lock<std::shared_mutex> eventGuard(eventMapMutex_);

    int64_t eventId = 0;
    for (auto iter = eventMap_.begin(); iter != eventMap_.end(); iter++) {
        if (iter->second == formShareInfoKey) {
            eventId = iter->first;
            break;
        }
    }

    if (eventId != 0) {
        eventMap_.erase(eventId);
        if (serialQueue_ != nullptr) {
            serialQueue_->CancelDelayTask(std::make_pair(MSG::FORM_SHARE_INFO_DELAY_MSG, eventId));
        }
    }
    shareInfo_.erase(formShareInfoKey);
}

void FormShareMgr::FinishFreeInstallTask(const std::shared_ptr<FormFreeInstallOperator> &freeInstallOperator)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    std::unique_lock<std::shared_mutex> guard(freeInstallMapMutex_);

    int64_t eventId = 0;
    for (auto iter = freeInstallOperatorMap_.begin(); iter != freeInstallOperatorMap_.end(); iter++) {
        if (iter->second == freeInstallOperator) {
            eventId = iter->first;
            break;
        }
    }

    if (eventId != 0) {
        freeInstallOperatorMap_.erase(eventId);
        if (serialQueue_ != nullptr) {
            serialQueue_->CancelDelayTask(std::make_pair(MSG::FORM_PACKAGE_FREE_INSTALL_DELAY_MSG, eventId));
        }
    }
}

void FormShareMgr::OnInstallFinished(const std::shared_ptr<FormFreeInstallOperator> &freeInstallOperator,
    int32_t resultCode, const std::string &formShareInfoKey, const int32_t userId)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    FinishFreeInstallTask(freeInstallOperator);

    if (resultCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]free install failed", __FUNCTION__);
        RemoveFormShareInfo(formShareInfoKey);
        return;
    }

    FormShareInfo info;
    {
        // Writing isFreeInstall needs exclusive access, not shared.
        std::unique_lock<std::shared_mutex> guard(shareInfoMapMutex_);
        auto it = shareInfo_.find(formShareInfoKey);
        if (it == shareInfo_.end()) {
            HILOG_ERROR("invalid formShareInfo");
            return;
        }

        it->second.isFreeInstall = true;
        info = it->second;
    }

    StartFormUser(info, userId);
}

void FormShareMgr::HandleFormShareInfoTimeout(int64_t eventId)
{
    HILOG_DEBUG("[%{public}s]eventId:%{public}" PRId64 "", __FUNCTION__, eventId);

    std::string formShareInfoKey;
    {
        std::unique_lock<std::shared_mutex> guard(eventMapMutex_);
        auto it = eventMap_.find(eventId);
        if (it == eventMap_.end()) {
            HILOG_ERROR("eventId not find");
            return;
        }
        formShareInfoKey = it->second;
        eventMap_.erase(eventId);
    }
    HILOG_DEBUG("form share info timeout,key:%{public}s", formShareInfoKey.c_str());

    RemoveFormShareInfo(formShareInfoKey);
}

void FormShareMgr::HandleFreeInstallTimeout(int64_t eventId)
{
    HILOG_DEBUG("[%{public}s]eventId:%{public}" PRId64 "", __FUNCTION__, eventId);
    std::string formShareInfoKey;
    {
        std::unique_lock<std::shared_mutex> guard(freeInstallMapMutex_);
        auto it = freeInstallOperatorMap_.find(eventId);
        if (it != freeInstallOperatorMap_.end()) {
            if (it->second) {
                formShareInfoKey = it->second->GetFormShareInfoKey();
            }
            freeInstallOperatorMap_.erase(eventId);
        }
        if (serialQueue_ != nullptr) {
            serialQueue_->CancelDelayTask(std::make_pair(MSG::FORM_PACKAGE_FREE_INSTALL_DELAY_MSG, eventId));
        }
    }
    if (!formShareInfoKey.empty()) {
        RemoveFormShareInfo(formShareInfoKey);
    }
}

void FormShareMgr::AddProviderData(const Want &want, WantParams &wantParams)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    auto formShareInfoKey = MakeFormShareInfoKey(want);
    std::string deviceId;
    std::string bundleName;
    std::string moduleName;
    bool isFreeInstall = false;
    std::map<std::string, sptr<IInterface>> providerWantParams;
    {
        std::shared_lock<std::shared_mutex> guard(shareInfoMapMutex_);
        auto it = shareInfo_.find(formShareInfoKey);
        if (it == shareInfo_.end()) {
            HILOG_DEBUG("No sharedProviderData");
            return;
        }

        providerWantParams = it->second.providerShareData.GetParams();
        deviceId = it->second.deviceId;
        bundleName = it->second.bundleName;
        moduleName = it->second.moduleName;
        isFreeInstall = it->second.isFreeInstall;
    }

    if (!wantParams.HasParam(Constants::PARAM_DEVICE_ID_KEY)) {
        wantParams.SetParam(Constants::PARAM_DEVICE_ID_KEY, AAFwk::String::Box(deviceId));
    }
    for (auto iter = providerWantParams.begin(); iter != providerWantParams.end(); iter++) {
        wantParams.SetParam(iter->first, iter->second);
    }

    if (isFreeInstall) {
        FormBmsHelper::GetInstance().NotifyModuleNotRemovable(bundleName, moduleName);
        HILOG_INFO("notify module not removable,bundleName:%{public}s,moduleName:%{public}s",
            bundleName.c_str(), moduleName.c_str());
    }

    RemoveFormShareInfo(formShareInfoKey);
}

void FormShareMgr::AcquireShareFormData(int64_t formId, const std::string &remoteDeviceId,
    const Want &want, const sptr<IRemoteObject> &remoteObject)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int64_t requestCode = static_cast<int64_t>(want.GetLongParam(Constants::FORM_SHARE_REQUEST_CODE, 0));
    auto connectId = want.GetIntParam(Constants::FORM_CONNECT_ID, 0);
    sptr<IFormProvider> formProviderProxy = iface_cast<IFormProvider>(remoteObject);

    if (formProviderProxy == nullptr) {
        FormSupplyCallback::GetInstance()->RemoveConnection(connectId);
        SendResponse(requestCode, ERR_APPEXECFWK_FORM_COMMON_CODE);
        HILOG_ERROR("get formProviderProxy failed");
        return;
    }

    int32_t error = formProviderProxy->AcquireShareFormData(formId, remoteDeviceId,
        FormSupplyCallback::GetInstance(), requestCode);
    if (error != ERR_OK) {
        SendResponse(requestCode, error);
        HILOG_ERROR("acquire providerFormInfo failed");
    }

    FormSupplyCallback::GetInstance()->RemoveConnection(connectId);
}

void FormShareMgr::HandleProviderShareData(int64_t formId, const std::string &remoteDeviceId,
    const AAFwk::WantParams &wantParams, int64_t requestCode, const bool &result)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    FormRecord formRecord;
    bool isFormRecExist = FormDataMgr::GetInstance().GetFormRecord(formId, formRecord);
    if (!isFormRecExist) {
        HILOG_ERROR("[%{public}s]form share info get formRecord failed", __FUNCTION__);
        SendResponse(requestCode, ERR_APPEXECFWK_FORM_GET_INFO_FAILED);
        return;
    }

    if (!result) {
        HILOG_ERROR("fail parse shared data");
        SendResponse(requestCode, ERR_APPEXECFWK_FORM_COMMON_CODE);
        return;
    }

    FormShareInfo formShareInfo;
    formShareInfo.formId = formRecord.formId;
    formShareInfo.formName = formRecord.formName;
    formShareInfo.bundleName = formRecord.bundleName;
    formShareInfo.moduleName = formRecord.moduleName;
    formShareInfo.abilityName = formRecord.abilityName;
    formShareInfo.formTempFlag = formRecord.formTempFlag;
    formShareInfo.dimensionId = formRecord.specification;
    formShareInfo.providerShareData = wantParams;

    std::call_once(formDmsClientInitFlag_, [this]() {
        if (formDmsClient_ == nullptr) {
            formDmsClient_ = std::make_unique<FormDistributedClient>();
        }
    });
    int32_t retval = formDmsClient_->ShareForm(remoteDeviceId, formShareInfo);
    if (retval != ERR_OK) {
        HILOG_ERROR("fail share form from DMS retval = %{public}d", retval);
        SendResponse(requestCode, ERR_APPEXECFWK_FORM_DISTRIBUTED_SCHEDULE_FAILED);
        return;
    }
    SendResponse(requestCode, ERR_OK);
}

void FormShareMgr::SendResponse(int64_t requestCode, int32_t result)
{
    HILOG_DEBUG("FormMgrService SendResponse call,requestCode:%{public}" PRId64 " result:%{public}d",
        requestCode, result);
    sptr<IFormHost> remoteFormHost;
    {
        std::unique_lock<std::shared_mutex> guard(requestMapMutex_);
        auto iter = requestMap_.find(requestCode);
        if (iter == requestMap_.end()) {
            HILOG_DEBUG("No form shared request");
            return;
        }
        remoteFormHost = iface_cast<IFormHost>(iter->second);
        requestMap_.erase(requestCode);
    }
    if (remoteFormHost == nullptr) {
        HILOG_ERROR("get formHostProxy failed");
        return;
    }
    // TF_SYNC IPC; must stay outside requestMapMutex_ or a blocked host pins the lock.
    remoteFormHost->OnShareFormResponse(requestCode, result);
}

bool FormShareMgr::IsShareForm(const Want &want)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    auto formShareInfoKey = MakeFormShareInfoKey(want);
    HILOG_DEBUG("formShareInfoKey:%{public}s", formShareInfoKey.c_str());

    std::shared_lock<std::shared_mutex> guard(shareInfoMapMutex_);
    auto it = shareInfo_.find(formShareInfoKey);
    if (it == shareInfo_.end()) {
        HILOG_DEBUG("The form not sharedForm");
        return false;
    }
    return true;
}

void FormShareMgr::OnEventTimeoutResponse(int64_t msg, int64_t eventId)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    switch (msg) {
        case MSG::FORM_SHARE_INFO_DELAY_MSG: {
            HandleFormShareInfoTimeout(eventId);
            break;
        }
        case MSG::FORM_PACKAGE_FREE_INSTALL_DELAY_MSG: {
            HandleFreeInstallTimeout(eventId);
            break;
        }
        default: {
            break;
        }
    }
}

void FormShareMgr::Initialize(const std::shared_ptr<FormEventHandler> &handler,
    const std::shared_ptr<FormSerialQueue> &serialQueue)
{
    if (handler == nullptr || serialQueue == nullptr) {
        HILOG_ERROR("FormShareMgr::Initialize null handler or serialQueue,skip");
        return;
    }
    std::call_once(initOnce_, [this, handler, serialQueue]() {
        serialQueue_ = serialQueue;
        eventHandler_ = handler;
        eventHandler_->RegisterEventTimeoutObserver(shared_from_this());
    });
}
} // namespace AppExecFwk
} // namespace OHOS

/*
 * Copyright (c) 2021-2023 Huawei Device Co., Ltd.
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

#include "bms_mgr/form_bms_helper.h"

#include "ability_manager_interface.h"
#include "fms_log_wrapper.h"
#include "form_mgr_errors.h"
#include "if_system_ability_manager.h"
#include "in_process_call_wrapper.h"
#include "ipc_skeleton.h"
#include "iservice_registry.h"
#include "system_ability_definition.h"
#include "parameter.h"
#include <cstring>

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr const char *PARAM_PC_MODE = "persist.sceneboard.ispcmode";
constexpr const char *DUAL_MODE_MAINMODE_PARAM_KEY = "const.sceneboard.mainmode";
class BundleMgrDeathRecipient : public IRemoteObject::DeathRecipient {
public:
    void OnRemoteDied(const wptr<IRemoteObject> &object) override
    {
        (void)object;
        HILOG_ERROR("BundleMgr died");
        FormBmsHelper::GetInstance().ClearBundleManager();
    }
};
}

FormBmsHelper::FormBmsHelper()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
}

FormBmsHelper::~FormBmsHelper()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::lock_guard<std::mutex> lock(ibundleMutex_);
    if (iBundleMgr_ != nullptr && bundleMgrDeath_ != nullptr) {
        iBundleMgr_->AsObject()->RemoveDeathRecipient(bundleMgrDeath_);
    }
}

bool FormBmsHelper::IsBundleMgrValid()
{
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    return iBundleMgr != nullptr;
}

sptr<IBundleMgr> FormBmsHelper::GetBundleMgr()
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    {
        std::lock_guard<std::mutex> lock(ibundleMutex_);
        if (iBundleMgr_ != nullptr) {
            return iBundleMgr_;
        }
    }
    // Query samgr without holding the lock to avoid blocking concurrent callers.
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (systemAbilityManager == nullptr) {
        HILOG_ERROR("fail get system ability manager");
        return nullptr;
    }
    auto remoteObject = systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    if (remoteObject == nullptr) {
        HILOG_ERROR("[%{public}s]fail get bundle manager service", __FUNCTION__);
        return nullptr;
    }
    sptr<IBundleMgr> iBundleMgr = iface_cast<IBundleMgr>(remoteObject);
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]fail get bundle manager service", __FUNCTION__);
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(ibundleMutex_);
    if (iBundleMgr_ != nullptr) {
        return iBundleMgr_;
    }
    iBundleMgr_ = iBundleMgr;
    bundleMgrDeath_ = new (std::nothrow) BundleMgrDeathRecipient();
    if (bundleMgrDeath_ == nullptr) {
        HILOG_ERROR("Create BundleMgrDeathRecipient failed");
        iBundleMgr_ = nullptr;
        return nullptr;
    }
    if (!iBundleMgr_->AsObject()->AddDeathRecipient(bundleMgrDeath_)) {
        HILOG_ERROR("AddDeathRecipient failed");
        iBundleMgr_ = nullptr;
        bundleMgrDeath_ = nullptr;
        return nullptr;
    }
    return iBundleMgr_;
}

void FormBmsHelper::ClearBundleManager()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    {
        std::lock_guard<std::mutex> lock(ibundleMutex_);
        iBundleMgr_ = nullptr;
        bundleMgrDeath_ = nullptr;
    }
    {
        std::lock_guard<std::mutex> lock(iBundleInstallerMutex_);
        bundleInstallerProxy_ = nullptr;
    }
    {
        std::lock_guard<std::mutex> lock(registerMutex_);
        formBundleEventCallback_ = nullptr;
        hasRegisterBundleEvent_ = false;
    }
}

sptr<IBundleInstaller> FormBmsHelper::GetBundleInstaller()
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    std::lock_guard<std::mutex> lock(iBundleInstallerMutex_);
    if (bundleInstallerProxy_ == nullptr) {
        sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
        if (iBundleMgr != nullptr) {
            bundleInstallerProxy_ = iBundleMgr->GetBundleInstaller();
        }
    }
    return bundleInstallerProxy_;
}


void FormBmsHelper::SetBundleManager(const sptr<IBundleMgr> &bundleManager)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    std::lock_guard<std::mutex> lock(ibundleMutex_);
    iBundleMgr_ = bundleManager;
}

/**
 * @brief Notify module removable.
 * @param bundleName Provider ability bundleName.
 * @param moduleName Provider ability moduleName.
 */
void FormBmsHelper::NotifyModuleRemovable(const std::string &bundleName, const std::string &moduleName)
{
    HILOG_DEBUG("notify module removable,bundleName:%{public}s,moduleName:%{public}s",
        bundleName.c_str(), moduleName.c_str());
    if (bundleName.empty() || moduleName.empty()) {
        return;
    }

    std::string key = GenerateModuleKey(bundleName, moduleName);
    HILOG_DEBUG("begin to notify %{public}s removable", key.c_str());
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]get IBundleMgr failed", __FUNCTION__);
        return;
    }

    std::string originId = IPCSkeleton::ResetCallingIdentity();

    IPCSkeleton::SetCallingIdentity(originId);
}
/**
 * @brief Notify module not removable.
 * @param bundleName Provider ability bundleName.
 * @param moduleName Provider ability moduleName.
 */
void FormBmsHelper::NotifyModuleNotRemovable(const std::string &bundleName, const std::string &moduleName)
{
    HILOG_INFO("bundleName:%{public}s,moduleName:%{public}s",
        bundleName.c_str(), moduleName.c_str());
    if (bundleName.empty() || moduleName.empty()) {
        return;
    }
    std::string key = GenerateModuleKey(bundleName, moduleName);
    HILOG_DEBUG("begin to notify %{public}s not removable", key.c_str());
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]get IBundleMgr failed", __FUNCTION__);
        return;
    }

    if (!IN_PROCESS_CALL(iBundleMgr->SetModuleRemovable(bundleName, moduleName, false))) {
        HILOG_ERROR("set not removable failed");
        return;
    }
    return;
}

std::string FormBmsHelper::GenerateModuleKey(const std::string &bundleName, const std::string &moduleName) const
{
    return bundleName + "#" + moduleName;
}

bool FormBmsHelper::GetBundlePackInfo(const std::string &bundleName, const int32_t userId,
    BundlePackInfo &bundlePackInfo)
{
    HILOG_INFO("bundleName:%{public}s", bundleName.c_str());
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]get IBundleMgr failed", __FUNCTION__);
        return false;
    }

    if (IN_PROCESS_CALL(iBundleMgr->GetBundlePackInfo(bundleName, GET_PACK_INFO_ALL, bundlePackInfo, userId))
        != ERR_OK) {
        HILOG_ERROR("fail get bundle pack info");
        return false;
    }

    HILOG_DEBUG("get bundle pack info success");
    return true;
}

bool FormBmsHelper::GetAbilityInfo(const AAFwk::Want &want, int32_t userId, AbilityInfo &abilityInfo)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    std::string abilityName = element.GetAbilityName();
    if (bundleName.empty() || abilityName.empty()) {
        HILOG_ERROR("invalid want in explicit query ability info");
        return false;
    }

    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return false;
    }

    int32_t flags = AbilityInfoFlag::GET_ABILITY_INFO_DEFAULT | AbilityInfoFlag::GET_ABILITY_INFO_EXCLUDE_EXT;
    return IN_PROCESS_CALL(iBundleMgr->QueryAbilityInfo(want, flags, userId, abilityInfo));
}

bool FormBmsHelper::ImplicitQueryInfos(const AAFwk::Want &want, int32_t userId, bool withDefault,
    std::vector<AbilityInfo> &abilityInfos, std::vector<ExtensionAbilityInfo> &extensionInfos,
    bool &findDefaultApp)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return false;
    }
    int32_t flags = AbilityInfoFlag::GET_ABILITY_INFO_DEFAULT
        | AbilityInfoFlag::GET_ABILITY_INFO_WITH_SKILL_URI
        | AbilityInfoFlag::GET_ABILITY_INFO_WITH_APPLICATION;
    return IN_PROCESS_CALL(iBundleMgr->ImplicitQueryInfos(want, flags, userId, withDefault,
        abilityInfos, extensionInfos, findDefaultApp));
}

bool FormBmsHelper::GetAbilityInfoByAction(const std::string &action, int32_t userId,
    AbilityInfo &abilityInfo, ExtensionAbilityInfo &extensionAbilityInfo)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (action.empty()) {
        HILOG_ERROR("input parasm error");
        return false;
    }

    Want wantAction;
    wantAction.SetAction(action);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return false;
    }

    return (IN_PROCESS_CALL(iBundleMgr->ImplicitQueryInfoByPriority(wantAction,
        AbilityInfoFlag::GET_ABILITY_INFO_DEFAULT, userId, abilityInfo, extensionAbilityInfo)));
}

bool FormBmsHelper::GetBundleInfo(const std::string &bundleName, int32_t userId, BundleInfo &bundleInfo)
{
    // Caller only needs moduleNames.
    return GetBundleInfoByFlags(bundleName,
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_DEFAULT), userId, bundleInfo);
}

bool FormBmsHelper::GetBundleInfoWithPermission(const std::string &bundleName, int32_t userId, BundleInfo &bundleInfo)
{
    return GetBundleInfoByFlags(bundleName,
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_REQUESTED_PERMISSION),
        userId, bundleInfo);
}

bool FormBmsHelper::GetBundleInfoDefault(const std::string& bundleName, int32_t userId, BundleInfo &bundleInfo)
{
    return GetBundleInfoByFlags(bundleName,
        (static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION) |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE)),
        userId, bundleInfo);
}

bool FormBmsHelper::GetBundleInfoByFlags(const std::string& bundleName, int32_t flags, int32_t userId,
    BundleInfo &bundleInfo)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return false;
    }
    uint32_t v9Flag = static_cast<uint32_t>(flags) |
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE) |
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_EXCLUDE_EXT);
    ErrCode ret = IN_PROCESS_CALL(iBundleMgr->GetBundleInfoV9(
        bundleName, static_cast<int32_t>(v9Flag), bundleInfo, userId));
    return ret == ERR_OK;
}

ErrCode FormBmsHelper::GetBundleInfoV9(const std::string& bundleName, int32_t userId, BundleInfo &bundleInfo)
{
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]get IBundleMgr failed", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
    }

    if (IN_PROCESS_CALL(iBundleMgr->GetBundleInfoV9(bundleName,
        (static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE) +
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY) +
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION) +
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE) +
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SIGNATURE_INFO) +
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_EXTENSION_ABILITY) +
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_EXCLUDE_EXT) +
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_METADATA)),
        bundleInfo, userId)) != ERR_OK) {
        HILOG_ERROR("get bundleInfo failed");
        return ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED;
    }
    return ERR_OK;
}

int32_t FormBmsHelper::GetCallerBundleName(std::string &callerBundleName)
{
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]get IBundleMgr failed", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
    }
    auto callingUid = IPCSkeleton::GetCallingUid();
    if (IN_PROCESS_CALL(iBundleMgr->GetNameForUid(callingUid, callerBundleName)) != ERR_OK) {
        HILOG_ERROR("fail get bundleName");
        return ERR_APPEXECFWK_FORM_GET_INFO_FAILED;
    }
    return ERR_OK;
}

int32_t FormBmsHelper::GetCallerBundleNameAndAppIndex(std::string &callerBundleName, int32_t &appIndex)
{
    // BMS may populate both out-params before failing, so reset them to avoid leaking partial data.
    callerBundleName.clear();
    appIndex = Constants::MAIN_APP_INDEX;
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]get IBundleMgr failed", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
    }
    auto callingUid = IPCSkeleton::GetCallingUid();
    // Resolves the caller's own index from its uid, so it holds even if that instance is disabled.
    if (IN_PROCESS_CALL(iBundleMgr->GetNameAndIndexForUid(callingUid, callerBundleName, appIndex)) != ERR_OK) {
        HILOG_ERROR("fail get caller bundleName and appIndex,uid:%{public}d", callingUid);
        return ERR_APPEXECFWK_FORM_GET_INFO_FAILED;
    }
    return ERR_OK;
}

int32_t FormBmsHelper::GetBundleNameByUid(const int32_t uid, std::string &bundleName)
{
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]get IBundleMgr failed", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
    }

    if (IN_PROCESS_CALL(iBundleMgr->GetNameForUid(uid, bundleName)) != ERR_OK) {
        HILOG_ERROR("fail get bundle name by uid");
        return ERR_APPEXECFWK_FORM_GET_INFO_FAILED;
    }
    return ERR_OK;
}

int32_t FormBmsHelper::GetUidByBundleName(const std::string &bundleName, const int32_t userId)
{
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]get IBundleMgr failed", __FUNCTION__);
        return INVALID_UID;
    }
    return IN_PROCESS_CALL(iBundleMgr->GetUidByBundleName(bundleName, userId));
}

int32_t FormBmsHelper::GetUidByBundleName(const std::string &bundleName, const int32_t userId,
    const int32_t appIndex)
{
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]get IBundleMgr failed", __FUNCTION__);
        return INVALID_UID;
    }
    // The two-arg overload takes no appIndex and always resolves to the main app.
    return IN_PROCESS_CALL(iBundleMgr->GetUidByBundleName(bundleName, userId, appIndex));
}

bool FormBmsHelper::GetCompileMode(const std::string &bundleName, const std::string &moduleName,
    int32_t userId, int32_t &compileMode)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    BundleInfo bundleInfo;
    if (!GetBundleInfoDefault(bundleName, userId, bundleInfo)) {
        HILOG_ERROR("Get bundle info failed");
        return false;
    }

    for (const auto &hapModuleInfo : bundleInfo.hapModuleInfos) {
        if (!moduleName.empty() && hapModuleInfo.moduleName != moduleName) {
            continue;
        }
        compileMode = static_cast<int32_t>(hapModuleInfo.compileMode);
        return true;
    }

    HILOG_ERROR("Get compile mode failed");
    return false;
}

ErrCode FormBmsHelper::GetProxyDataInfos(const std::string &bundleName, const std::string &moduleName,
    int32_t userId, std::vector<ProxyData> &proxyData)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
    }

    return IN_PROCESS_CALL(iBundleMgr->GetProxyDataInfos(bundleName, moduleName, proxyData, userId));
}

ErrCode FormBmsHelper::GetAllProxyDataInfos(int32_t userId, std::vector<ProxyData> &proxyData)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
    }

    return IN_PROCESS_CALL(iBundleMgr->GetAllProxyDataInfos(proxyData, userId));
}

ErrCode FormBmsHelper::GetApplicationInfo(const std::string &bundleName, int32_t userId, ApplicationInfo &appInfo)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
    }

    int32_t flag = static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_DEFAULT) |
        static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE);
    return IN_PROCESS_CALL(iBundleMgr->GetApplicationInfoV9(bundleName, flag, userId, appInfo));
}

ErrCode FormBmsHelper::RegisterBundleEventCallback()
{
    std::lock_guard<std::mutex> lock(registerMutex_);
    if (!hasRegisterBundleEvent_) {
        HILOG_INFO("[%{public}s]call", __FUNCTION__);
        sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
        if (iBundleMgr == nullptr) {
            return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
        }
        formBundleEventCallback_ = new (std::nothrow) FormBundleEventCallback();
        if (formBundleEventCallback_ == nullptr) {
            HILOG_ERROR("allocate formBundleEventCallback_ failed");
            return ERR_APPEXECFWK_FORM_COMMON_CODE;
        }
        if (!iBundleMgr->RegisterBundleEventCallback(formBundleEventCallback_)) {
            HILOG_ERROR("[%{public}s]RegisterBundleEventCallback failed", __FUNCTION__);
            return ERR_APPEXECFWK_FORM_COMMON_CODE;
        }
        hasRegisterBundleEvent_ = true;
    }
    return ERR_OK;
}

ErrCode FormBmsHelper::UnregisterBundleEventCallback()
{
    std::lock_guard<std::mutex> lock(registerMutex_);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
    }
    if (!iBundleMgr->UnregisterBundleEventCallback(formBundleEventCallback_)) {
        HILOG_ERROR("[%{public}s]RegisterBundleEventCallback failed", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    formBundleEventCallback_ = nullptr;
    hasRegisterBundleEvent_ = false;
    return ERR_OK;
}

bool FormBmsHelper::CheckIsSystemAppByUid(int32_t uid)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return false;
    }
    return IN_PROCESS_CALL(iBundleMgr->CheckIsSystemAppByUid(uid));
}

bool FormBmsHelper::GetApplicationInfoByFlag(const std::string &bundleName, int32_t flag,
    int32_t userId, ApplicationInfo &appInfo)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return false;
    }
    return IN_PROCESS_CALL(iBundleMgr->GetApplicationInfo(bundleName, flag, userId, appInfo));
}

ErrCode FormBmsHelper::GetAdditionalInfo(const std::string &bundleName, std::string &additionalInfo)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
    }
    return IN_PROCESS_CALL(iBundleMgr->GetAdditionalInfo(bundleName, additionalInfo));
}

bool FormBmsHelper::QueryAbilityInfoWithCallback(const Want &want, int32_t flag, int32_t userId,
    AbilityInfo &abilityInfo, const sptr<IRemoteObject> &callback)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return false;
    }
    return iBundleMgr->QueryAbilityInfo(want, flag, userId, abilityInfo, callback);
}

ErrCode FormBmsHelper::GetSandboxBundleInfo(const std::string &bundleName, int32_t appIndex,
    int32_t userId, BundleInfo &info)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
    }
    std::string identity = IPCSkeleton::ResetCallingIdentity();
    ErrCode ret = iBundleMgr->GetSandboxBundleInfo(bundleName, appIndex, userId, info);
    IPCSkeleton::SetCallingIdentity(identity);
    return ret;
}

bool FormBmsHelper::QueryExtensionAbilityInfosByType(ExtensionAbilityType type, int32_t userId,
    std::vector<ExtensionAbilityInfo> &infos)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return false;
    }
    return IN_PROCESS_CALL(iBundleMgr->QueryExtensionAbilityInfos(type, userId, infos));
}

ErrCode FormBmsHelper::BatchGetBundleInfo(const std::vector<std::string> &bundleNames, int32_t flag,
    std::vector<BundleInfo> &bundleInfos, int32_t userId)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
    }
    return IN_PROCESS_CALL(iBundleMgr->BatchGetBundleInfo(bundleNames, flag, bundleInfos, userId));
}

bool FormBmsHelper::GetFormsInfoByModule(const std::string &bundleName, const std::string &moduleName,
    std::vector<FormInfo> &formInfos)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return false;
    }
    return IN_PROCESS_CALL(iBundleMgr->GetFormsInfoByModule(bundleName, moduleName, formInfos));
}

ErrCode FormBmsHelper::GetAppProvisionInfo(const std::string &bundleName, int32_t userId,
    AppProvisionInfo &appProvisionInfo)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
    }
    return IN_PROCESS_CALL(iBundleMgr->GetAppProvisionInfo(bundleName, userId, appProvisionInfo));
}

bool FormBmsHelper::GetBundleInfos(int32_t flag, std::vector<BundleInfo> &bundleInfos, int32_t userId)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("[%{public}s]null iBundleMgr", __FUNCTION__);
        return false;
    }
    return IN_PROCESS_CALL(iBundleMgr->GetBundleInfos(flag, bundleInfos, userId));
}

ErrCode FormBmsHelper::GetEnabledCloneIndex(int32_t userId, const std::string &bundleName,
    int32_t &appIndex)
{
    HILOG_DEBUG("userId:%{public}d,bundleName:%{public}s", userId, bundleName.c_str());
    appIndex = Constants::MAIN_APP_INDEX;
    sptr<IBundleMgr> iBundleMgr = GetBundleMgr();
    if (iBundleMgr == nullptr) {
        HILOG_ERROR("GetBundleMgr failed");
        return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
    }

    // IN_PROCESS_CALL is mandatory: BMS gates this API on IsSystemApp() && GET_BUNDLE_INFO_PRIVILEGED.
    std::vector<BundleInfo> bundleInfos;
    ErrCode ret = IN_PROCESS_CALL(iBundleMgr->GetMainAndCloneBundleInfo(bundleName,
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_DEFAULT), userId, bundleInfos));
    // BMS returns ERR_OK only with at least one enabled instance; empty means failure.
    if (ret != ERR_OK || bundleInfos.empty()) {
        HILOG_ERROR("GetMainAndCloneBundleInfo failed,bundleName:%{public}s,ret:%{public}d",
            bundleName.c_str(), ret);
        return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
    }
    // Prefer the main app; fall back to the first enabled clone if not present.
    for (const auto &info : bundleInfos) {
        if (info.appIndex == Constants::MAIN_APP_INDEX) {
            appIndex = info.appIndex;
            return ERR_OK;
        }
    }
    appIndex = bundleInfos.front().appIndex;
    return ERR_OK;
}

void FormBmsHelper::UpdateDeviceMode()
{
    constexpr int pcModeValueLen = 6; // strlen of false + 1
    constexpr int pcModeKeyValueLen = 2; // strlen of "0" + 1
    constexpr const char *PAD_MODE = "0"; // PAD mode
    constexpr const char *PC_MODE = "1"; // PC mode
    char value[pcModeValueLen] = {0};
    GetParameter(PARAM_PC_MODE, "false", value, sizeof(value));
    char dualMode[pcModeKeyValueLen] = {0};
    GetParameter(DUAL_MODE_MAINMODE_PARAM_KEY, PAD_MODE, dualMode, sizeof(dualMode));
    std::lock_guard<std::mutex> lock(deviceModeMutex_);
    std::string currentMode = (strcmp(value, "true") == 0) ? PC_MODE : PAD_MODE;
    isSecondMode_ = (currentMode != dualMode);
    HILOG_INFO("UpdateDeviceMode currentMode:%{public}s", isSecondMode_ ? "secondMode" : "mainMode");
}

bool FormBmsHelper::IsSecondMode()
{
    std::lock_guard<std::mutex> lock(deviceModeMutex_);
    return isSecondMode_;
}
} // namespace AppExecFwk
} // namespace OHOS

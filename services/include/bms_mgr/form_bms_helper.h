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

#ifndef OHOS_FORM_FWK_FORM_BMS_HELPER_H
#define OHOS_FORM_FWK_FORM_BMS_HELPER_H

#include <singleton.h>
#include "ability_manager_interface.h"
#include "bundle_mgr_interface.h"
#include "bundle_installer_interface.h"
#include "bms_mgr/form_bundle_event_callback.h"
#include "form_info.h"
#include "want.h"

namespace OHOS {
namespace AppExecFwk {
using Want = OHOS::AAFwk::Want;

/**
 * @class FormBmsHelper
 * Bms helpler.
 */
class FormBmsHelper final : public DelayedRefSingleton<FormBmsHelper> {
    DECLARE_DELAYED_REF_SINGLETON(FormBmsHelper)

public:
    DISALLOW_COPY_AND_MOVE(FormBmsHelper);

    /**
     * @brief Check whether the cached bundle manager proxy is valid.
     * @return Returns true if iBundleMgr_ is not null, false otherwise.
     */
    bool IsBundleMgrValid();

    /**
     * @brief Notify module removable.
     * @param bundleName Provider ability bundleName.
     * @param moduleName Provider ability moduleName.
     */
    void NotifyModuleRemovable(const std::string &bundleName, const std::string &moduleName);
    /**
     * @brief Notify module not removable.
     * @param bundleName Provider ability bundleName.
     * @param moduleName Provider ability moduleName.
     */
    void NotifyModuleNotRemovable(const std::string &bundleName, const std::string &moduleName);

    /**
     * @brief Acquire a bundle install manager, if it not existed,
     * @return returns the bundle manager ipc object, or nullptr for failed.
     */
    sptr<IBundleInstaller> GetBundleInstaller();

    /**
     * @brief Clear the bundle manager instance when BMS died.
     */
    void ClearBundleManager();

    /**
     * @brief Get bundle package info.
     * @param bundleName Indicates the bundle name.
     * @param userId Indicates the user ID.
     * @param bundlePackInfo Indicates the obtained BundlePackInfo object.
     * @return Returns true on success, false on failure.
     */
    bool GetBundlePackInfo(const std::string &bundleName, int32_t userId, BundlePackInfo &bundlePackInfo);

    /**
     * @brief Get ability info
     * @param want The desired action to look for.
     * @param userId Indicates the user ID.
     * @param abilityInfo Indicates the obtained AbilityInfo object.
     * @return Returns true on success, false on failure.
     */
    bool GetAbilityInfo(const Want &want, int32_t userId, AbilityInfo &abilityInfo);

    /**
     * @brief Get ability info by action
     * @param action The desired action to look for.
     * @param userId Indicates the user ID.
     * @param abilityInfo Indicates the obtained AbilityInfo object.
     * @param extensionAbilityInfo Indicates the obtained extension.
     * @return Returns true on success, false on failure.
     */
    bool GetAbilityInfoByAction(const std::string &action, int32_t userId, AbilityInfo &abilityInfo,
        ExtensionAbilityInfo &extensionAbilityInfo);

    /**
     * @brief Obtains the BundleInfo with abilities based on a given bundle name.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param userId Indicates the user ID.
     * @param bundleInfo Indicates the obtained BundleInfo object.
     * @return Returns true if the BundleInfo is successfully obtained; returns false otherwise.
     */
    bool GetBundleInfo(const std::string &bundleName, int32_t userId, BundleInfo &bundleInfo);

    /**
     * @brief Query all ability and extension infos implicitly matching the want (e.g. by uri).
     * @param want The want containing uri to look for.
     * @param userId Indicates the user ID.
     * @param withDefault Whether to query the default application first.
     * @param abilityInfos Indicates the obtained AbilityInfo vector.
     * @param extensionInfos Indicates the obtained ExtensionAbilityInfo vector.
     * @param findDefaultApp Indicates whether a default application is found.
     * @return Returns true on success, false on failure.
     */
    bool ImplicitQueryInfos(const Want &want, int32_t userId, bool withDefault,
        std::vector<AbilityInfo> &abilityInfos, std::vector<ExtensionAbilityInfo> &extensionInfos,
        bool &findDefaultApp);

    /**
     * @brief Obtains the BundleInfo with Permission based on a given bundle name.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param userId Indicates the user ID.
     * @param bundleInfo Indicates the obtained BundleInfo object.
     * @return Returns true if the BundleInfo is successfully obtained; returns false otherwise.
     */
    bool GetBundleInfoWithPermission(const std::string &bundleName, int32_t userId, BundleInfo &bundleInfo);

    /**
     * @brief Obtains the BundleInfo with default info based on a given bundle name.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param userId Indicates the user ID.
     * @param bundleInfo Indicates the obtained BundleInfo object.
     * @return Returns true if the BundleInfo is successfully obtained; returns false otherwise.
     */
    bool GetBundleInfoDefault(const std::string& bundleName, int32_t userId, BundleInfo &bundleInfo);

    /**
     * @brief Obtains the BundleInfo by flags based on a given bundle name.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param flags Indicates the flags.
     * @param userId Indicates the user ID.
     * @param bundleInfo Indicates the obtained BundleInfo object.
     * @return Returns true if the BundleInfo is successfully obtained; returns false otherwise.
     */
    bool GetBundleInfoByFlags(const std::string& bundleName, int32_t flags, int32_t userId, BundleInfo &bundleInfo);

    /**
     * @brief Obtains the BundleInfo based on a given bundle name.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param userId Indicates the user ID.
     * @param bundleInfo Indicates the obtained BundleInfo object.
     * @return Returns ERR_OK if the BundleInfo is successfully obtained.
     */
    ErrCode GetBundleInfoV9(const std::string& bundleName, int32_t userId, BundleInfo &bundleInfo);

    /**
     * @brief Get caller bundle name.
     * @param callerBundleName Indicates the caller bundle name.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t GetCallerBundleName(std::string &callerBundleName);

    /**
     * @brief Get caller bundle name and its app clone index, resolved from the calling uid.
     * @param callerBundleName Indicates the caller bundle name. Cleared on failure.
     * @param appIndex Output: the caller's own app index, MAIN_APP_INDEX on failure.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t GetCallerBundleNameAndAppIndex(std::string &callerBundleName, int32_t &appIndex);

    /**
     * @brief Obtains the application UID based on the given bundle name and user ID.
     * @param bundleName Indicates the bundle name of the application.
     * @param userId Indicates the user ID.
     * @return Returns the uid if successfully obtained; returns -1 otherwise.
     */
    int32_t GetUidByBundleName(const std::string &bundleName, int32_t userId);

    /**
     * @brief Obtains the application UID of a specific app clone instance.
     * @param bundleName Indicates the bundle name of the application.
     * @param userId Indicates the user ID.
     * @param appIndex Indicates the app clone index.
     * @return Returns the uid if successfully obtained; returns -1 otherwise.
     */
    int32_t GetUidByBundleName(const std::string &bundleName, int32_t userId, int32_t appIndex);

    bool GetCompileMode(const std::string &bundleName, const std::string &moduleName,
        int32_t userId, int32_t &compileMode);

    int32_t GetBundleNameByUid(const int32_t uid, std::string &bundleName);

    ErrCode GetProxyDataInfos(const std::string &bundleName, const std::string &moduleName,
        int32_t userId, std::vector<ProxyData> &proxyData);

    ErrCode GetAllProxyDataInfos(int32_t userId, std::vector<ProxyData> &proxyData);

    ErrCode GetApplicationInfo(const std::string &bundleName, int32_t userId, ApplicationInfo &appInfo);

    /**
     * @brief Get the enabled instance index for a given bundle. The main app and its clones are
     *        never enabled at the same time, so the single enabled instance is the active one.
     * @param userId Indicates the user ID.
     * @param bundleName Indicates the bundle name.
     * @param appIndex Output: the enabled app index. Left as MAIN_APP_INDEX on failure.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetEnabledCloneIndex(int32_t userId, const std::string &bundleName,
        int32_t &appIndex);

    ErrCode RegisterBundleEventCallback();
    ErrCode UnregisterBundleEventCallback();

    /**
     * @brief Check whether the specified uid belongs to a system app.
     * @param uid Indicates the uid to check.
     * @return Returns true if the uid belongs to a system app, false otherwise or on BMS failure.
     */
    bool CheckIsSystemAppByUid(int32_t uid);

    /**
     * @brief Get application info by application flag.
     * @param bundleName Indicates the bundle name.
     * @param flag Indicates the application flag.
     * @param userId Indicates the user ID.
     * @param appInfo Indicates the obtained ApplicationInfo object.
     * @return Returns true on success, false on failure.
     */
    bool GetApplicationInfoByFlag(const std::string &bundleName, int32_t flag,
        int32_t userId, ApplicationInfo &appInfo);

    /**
     * @brief Get additional info of a bundle.
     * @param bundleName Indicates the bundle name.
     * @param additionalInfo Indicates the obtained additional info string.
     * @return Returns ERR_OK on success, error code on failure.
     */
    ErrCode GetAdditionalInfo(const std::string &bundleName, std::string &additionalInfo);

    /**
     * @brief Query ability info with install callback.
     * @param want Indicates the want containing ability info to query.
     * @param flag Indicates the ability info flag.
     * @param userId Indicates the user ID.
     * @param abilityInfo Indicates the obtained AbilityInfo object.
     * @param callback Indicates the install callback.
     * @return Returns true on success, false on failure.
     */
    bool QueryAbilityInfoWithCallback(const Want &want, int32_t flag, int32_t userId,
        AbilityInfo &abilityInfo, const sptr<IRemoteObject> &callback);

    /**
     * @brief Get sandbox bundle info.
     * @param bundleName Indicates the bundle name.
     * @param appIndex Indicates the app index.
     * @param userId Indicates the user ID.
     * @param info Indicates the obtained BundleInfo object.
     * @return Returns ERR_OK on success, error code on failure.
     */
    ErrCode GetSandboxBundleInfo(const std::string &bundleName, int32_t appIndex,
        int32_t userId, BundleInfo &info);

    /**
     * @brief Query extension ability infos by type.
     * @param type Indicates the extension ability type.
     * @param userId Indicates the user ID.
     * @param infos Indicates the obtained ExtensionAbilityInfo vector.
     * @return Returns true on success, false on failure.
     */
    bool QueryExtensionAbilityInfosByType(ExtensionAbilityType type, int32_t userId,
        std::vector<ExtensionAbilityInfo> &infos);

    /**
     * @brief Batch get bundle info for multiple bundles.
     * @param bundleNames Indicates the bundle names to query.
     * @param flag Indicates the bundle info flag.
     * @param bundleInfos Indicates the obtained BundleInfo vector.
     * @param userId Indicates the user ID.
     * @return Returns ERR_OK on success, error code on failure.
     */
    ErrCode BatchGetBundleInfo(const std::vector<std::string> &bundleNames, int32_t flag,
        std::vector<BundleInfo> &bundleInfos, int32_t userId);

    /**
     * @brief Get forms info by module.
     * @param bundleName Indicates the bundle name.
     * @param moduleName Indicates the module name.
     * @param formInfos Indicates the obtained FormInfo vector.
     * @return Returns true on success, false on failure.
     */
    bool GetFormsInfoByModule(const std::string &bundleName, const std::string &moduleName,
        std::vector<FormInfo> &formInfos);

    /**
     * @brief Get app provision info.
     * @param bundleName Indicates the bundle name.
     * @param userId Indicates the user ID.
     * @param appProvisionInfo Indicates the obtained AppProvisionInfo object.
     * @return Returns ERR_OK on success, error code on failure.
     */
    ErrCode GetAppProvisionInfo(const std::string &bundleName, int32_t userId,
        AppProvisionInfo &appProvisionInfo);

    /**
     * @brief Get bundle infos by flag.
     * @param flag Indicates the bundle info flag.
     * @param bundleInfos Indicates the obtained BundleInfo vector.
     * @param userId Indicates the user ID.
     * @return Returns true on success, false on failure.
     */
    bool GetBundleInfos(int32_t flag, std::vector<BundleInfo> &bundleInfos, int32_t userId);

    /**
     * @brief Update device mode flag. Compares the current device mode (PC/PAD)
     *        with the preset dual mode, and updates the internal second mode flag.
     */
    void UpdateDeviceMode();

    /**
     * @brief Check whether the device is currently in second mode (the current
     *        device mode differs from the preset dual mode).
     * @return Returns true if in secondary mode, false main mode.
     */
    bool IsSecondaryMode();
    static constexpr int64_t INVALID_UID = -1;
    static constexpr int32_t SECOND_MODE_INDEX = 10000;
private:
    /**
     * @brief Generate module key.
     * @param bundleName Provider ability bundleName.
     * @param moduleName Provider ability moduleName.
     * @return Module key.
     */
    std::string GenerateModuleKey(const std::string &bundleName, const std::string &moduleName) const;

    sptr<IBundleMgr> GetBundleMgr();

    void SetBundleManager(const sptr<IBundleMgr> &bundleManager);

private:
    sptr<IBundleMgr> iBundleMgr_ = nullptr;
    sptr<IBundleInstaller> bundleInstallerProxy_ = nullptr;
    sptr<FormBundleEventCallback> formBundleEventCallback_ = nullptr;
    sptr<IRemoteObject::DeathRecipient> bundleMgrDeath_ = nullptr;
    std::mutex ibundleMutex_;
    std::mutex registerMutex_;
    std::mutex iBundleInstallerMutex_;
    bool hasRegisterBundleEvent_ = false;
    std::mutex deviceModeMutex_;
    // false if device mode is main mode
    bool isSecondaryMode_ = false;
};
}  // namespace AppExecFwk
}  // namespace OHOS

#endif // OHOS_FORM_FWK_FORM_BMS_HELPER_H

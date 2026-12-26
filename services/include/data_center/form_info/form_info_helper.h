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

#ifndef OHOS_FORM_FWK_FORM_INFO_HELPER_H
#define OHOS_FORM_FWK_FORM_INFO_HELPER_H

#include <shared_mutex>
#include <singleton.h>
#include <unordered_map>

#include "appexecfwk_errors.h"
#include "bundle_info.h"
#include "form_constants.h"
#include "form_info.h"
#include "resource_manager.h"
#include "bundle_form_info.h"

namespace OHOS {
namespace AppExecFwk {
class BundleMgrClient;

struct ExtraFormInfo {
    bool isDistributedForm = false;
    std::string moduleName = "";
    bool isTemplateForm = false;
};

class FormInfoHelper {
public:
    static ErrCode LoadFormConfigInfoByBundleNames(const std::vector<std::string> &bundleNames, int32_t userId,
        std::unordered_map<std::string, FormInfoByAppIndex> &formInfosMap);

    static ErrCode LoadStageFormConfigInfo(
        const BundleInfo &bundleInfo, std::vector<FormInfo> &formInfos, int32_t userId = Constants::INVALID_USER_ID);

    static void ResolveEnableTint(FormInfo &formInfo, bool isSystemApp,
        const std::vector<FormCustomizeData> &metadata);

private:
    static bool IsAccountMetadataEnabled(const BundleInfo &bundleInfo,
        const std::vector<FormCustomizeData> &customizeDatas);

    static ErrCode LoadAbilityFormConfigInfo(const BundleInfo &bundleInfo, std::vector<FormInfo> &formInfos);

    static std::shared_ptr<Global::Resource::ResourceManager> GetResourceManager(const BundleInfo &bundleInfo);

    static ErrCode GetFormInfoDescription(std::shared_ptr<Global::Resource::ResourceManager> &resourceManager,
        FormInfo &formInfo);

    static ErrCode GetFormInfoDisplayName(std::shared_ptr<Global::Resource::ResourceManager> &resourceManager,
        FormInfo &formInfo);

    static bool LoadSharedModuleInfo(const BundleInfo &bundleInfo, HapModuleInfo &shared);

    static void LoadFormsForExtension(const std::shared_ptr<BundleMgrClient> &client,
        const BundleInfo &bundleInfo, const ExtensionAbilityInfo &extensionInfo, int32_t userId,
        std::vector<FormInfo> &formInfos,
        std::unordered_map<std::string, std::shared_ptr<Global::Resource::ResourceManager>> &resMgrCache);

    static void LoadFormInfos(std::vector<FormInfo> &formInfos, const BundleInfo &bundleInfo,
        const ExtensionAbilityInfo &extensionInfo, const std::string &profileInfo,
        const ExtraFormInfo &extraFormInfo);

    static void PrintLoadStageFormConfigInfo(const FormInfo &formInfo, bool hasDistributedForm);

    static void SetDistributedBundleStatus(int32_t userId, const std::string &entryModule, const std::string &uiModule,
        const std::string &bundleInfoName, bool hasDistributedForm, int32_t appIndex);

    static void LoadProfileFormInfos(std::vector<FormInfo> &formInfos, const BundleInfo &bundleInfo,
        const ExtensionAbilityInfo &extensionInfo, const std::vector<std::string> &profileInfos,
        const ExtraFormInfo &extraFormInfo);

    static void UpdateFormInfoByAppServicesCapability(const BundleInfo &bundleInfo, int32_t userId,
        std::vector<FormInfo> &formInfos);

    static void UpdateFormInfoTransparencyEnabled(const BundleInfo &bundleInfo,
        std::vector<FormInfo> &formInfos, bool isTransparencyEnabled);

    static void UpdateFormInfoFormStandby(const BundleInfo &bundleInfo,
        std::vector<FormInfo> &formInfos, bool isStandbyEnabled);

    // Fetches the app provision once and checks both capability keys against it,
    // replacing the previous per-consumer fetch (two IPCs per bundle).
    static bool CheckAppServicesCapabilities(int32_t userId, const std::string &bundleName,
        const std::string &transparencyCapabilityKey, const std::string &standbyCapabilityKey,
        bool &isTransparencyEnabled, bool &isStandbyEnabled);

    static std::shared_ptr<Global::Resource::ResourceManager> GetResMgr(
        std::unordered_map<std::string, std::shared_ptr<Global::Resource::ResourceManager>> &resMgrCache,
        const ExtensionAbilityInfo &extensionInfo);

    static bool GetProfilesByResMgr(const std::shared_ptr<Global::Resource::ResourceManager> &resMgr,
        const ExtensionAbilityInfo &extensionInfo, const std::string &metadataName,
        std::vector<std::string> &profileInfos);

    static bool GetCompressedProfile(const std::shared_ptr<Global::Resource::ResourceManager> &resMgr,
        const std::string &profileName, std::string &profile);

    static bool GetRawFileProfile(const std::shared_ptr<Global::Resource::ResourceManager> &resMgr,
        const std::string &profileName, std::string &profile);
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif // OHOS_FORM_FWK_FORM_INFO_HELPER_H

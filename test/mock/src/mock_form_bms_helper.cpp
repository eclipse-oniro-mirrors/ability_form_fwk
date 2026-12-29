/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "mock_form_bms_helper.h"
#include <gtest/gtest.h>

#include "fms_log_wrapper.h"
#include "bms_mgr/form_bms_helper.h"
#include "form_mgr_errors.h"
#include "ability_info.h"

namespace OHOS {
namespace AppExecFwk {
std::shared_ptr<MockFormBmsHelper> MockFormBmsHelper::obj = nullptr;

sptr<IBundleMgr> FormBmsHelper::GetBundleMgr()
{
    GTEST_LOG_(INFO) << "GetBundleMgr called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        return AppExecFwk::MockFormBmsHelper::obj->GetBundleMgr();
    }
    return nullptr;
}

bool FormBmsHelper::IsBundleMgrValid()
{
    GTEST_LOG_(INFO) << "IsBundleMgrValid called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        return AppExecFwk::MockFormBmsHelper::obj->IsBundleMgrValid();
    }
    return false;
}

ErrCode FormBmsHelper::GetBundleInfoV9(const std::string &bundleName, int32_t userId, BundleInfo &bundleInfo)
{
    GTEST_LOG_(INFO) << "GetBundleInfoV9 called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        return AppExecFwk::MockFormBmsHelper::obj->GetBundleInfoV9(bundleName, userId, bundleInfo);
    }
    return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
}

int32_t FormBmsHelper::GetCallerBundleName(std::string &callerBundleName)
{
    GTEST_LOG_(INFO) << "GetCallerBundleName called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        return AppExecFwk::MockFormBmsHelper::obj->GetCallerBundleName(callerBundleName);
    }
    return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
}

ErrCode FormBmsHelper::GetApplicationInfo(const std::string &bundleName, int32_t userId, ApplicationInfo &appInfo)
{
    GTEST_LOG_(INFO) << "GetApplicationInfo called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        return AppExecFwk::MockFormBmsHelper::obj->GetApplicationInfo(bundleName, userId, appInfo);
    }
    return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
}

bool FormBmsHelper::GetAbilityInfoByAction(const std::string &action, int32_t userId,
    AbilityInfo &abilityInfo, ExtensionAbilityInfo &extensionAbilityInfo)
{
    GTEST_LOG_(INFO) << "GetAbilityInfoByAction called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        return AppExecFwk::MockFormBmsHelper::obj->GetAbilityInfoByAction(action, userId,
            abilityInfo, extensionAbilityInfo);
    }
    return false;
}

bool FormBmsHelper::GetBundleInfoWithPermission(const std::string &bundleName, int32_t userId,
    BundleInfo &bundleInfo)
{
    GTEST_LOG_(INFO) << "GetBundleInfoWithPermission called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        return AppExecFwk::MockFormBmsHelper::obj->GetBundleInfoWithPermission(bundleName, userId, bundleInfo);
    }
    return false;
}

ErrCode FormBmsHelper::GetEnabledCloneIndex(int32_t userId, const std::string &bundleName, int32_t &appIndex)
{
    GTEST_LOG_(INFO) << "GetEnabledCloneIndex called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        return AppExecFwk::MockFormBmsHelper::obj->GetEnabledCloneIndex(userId, bundleName, appIndex);
    }
    return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
}

int32_t FormBmsHelper::GetUidByBundleName(const std::string &bundleName, int32_t userId, int32_t appIndex)
{
    GTEST_LOG_(INFO) << "GetUidByBundleName called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        return AppExecFwk::MockFormBmsHelper::obj->GetUidByBundleName(bundleName, userId, appIndex);
    }
    return static_cast<int32_t>(INVALID_UID);
}

bool FormBmsHelper::QueryExtensionAbilityInfosByType(ExtensionAbilityType type, int32_t userId,
    std::vector<ExtensionAbilityInfo> &infos)
{
    GTEST_LOG_(INFO) << "QueryExtensionAbilityInfosByType called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        return AppExecFwk::MockFormBmsHelper::obj->QueryExtensionAbilityInfosByType(type, userId, infos);
    }
    return false;
}

bool FormBmsHelper::GetBundleInfos(int32_t flag, std::vector<BundleInfo> &bundleInfos, int32_t userId)
{
    GTEST_LOG_(INFO) << "GetBundleInfos called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        return AppExecFwk::MockFormBmsHelper::obj->GetBundleInfos(flag, bundleInfos, userId);
    }
    return false;
}

bool FormBmsHelper::GetBundleInfoByFlags(const std::string &bundleName, int32_t flags,
    int32_t userId, BundleInfo &bundleInfo)
{
    GTEST_LOG_(INFO) << "GetBundleInfoByFlags called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        return AppExecFwk::MockFormBmsHelper::obj->GetBundleInfoByFlags(bundleName, flags, userId, bundleInfo);
    }
    return false;
}

ErrCode FormBmsHelper::BatchGetBundleInfo(const std::vector<std::string> &bundleNames, int32_t flag,
    std::vector<BundleInfo> &bundleInfos, int32_t userId)
{
    GTEST_LOG_(INFO) << "BatchGetBundleInfo called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        return AppExecFwk::MockFormBmsHelper::obj->BatchGetBundleInfo(bundleNames, flag, bundleInfos, userId);
    }
    return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
}

bool FormBmsHelper::GetFormsInfoByModule(const std::string &bundleName, const std::string &moduleName,
    std::vector<FormInfo> &formInfos)
{
    GTEST_LOG_(INFO) << "GetFormsInfoByModule called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        return AppExecFwk::MockFormBmsHelper::obj->GetFormsInfoByModule(bundleName, moduleName, formInfos);
    }
    return false;
}

ErrCode FormBmsHelper::GetAppProvisionInfo(const std::string &bundleName, int32_t userId,
    AppProvisionInfo &appProvisionInfo)
{
    GTEST_LOG_(INFO) << "GetAppProvisionInfo called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        return AppExecFwk::MockFormBmsHelper::obj->GetAppProvisionInfo(bundleName, userId, appProvisionInfo);
    }
    return ERR_APPEXECFWK_FORM_GET_BMS_FAILED;
}

void FormBmsHelper::UpdateDeviceMode()
{
    GTEST_LOG_(INFO) << "UpdateDeviceMode called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        AppExecFwk::MockFormBmsHelper::obj->UpdateDeviceMode();
    }
}

bool FormBmsHelper::IsSecondaryMode()
{
    GTEST_LOG_(INFO) << "IsSecondaryMode called";
    if (AppExecFwk::MockFormBmsHelper::obj) {
        return AppExecFwk::MockFormBmsHelper::obj->IsSecondaryMode();
    }
    return false;
}
}  // namespace AppExecFwk
}  // namespace OHOS

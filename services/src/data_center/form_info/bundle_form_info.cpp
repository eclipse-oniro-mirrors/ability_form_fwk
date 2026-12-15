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

#include "data_center/form_info/bundle_form_info.h"

#include "bms_mgr/form_bms_helper.h"
#include "data_center/database/form_db_cache.h"
#include "data_center/form_info/form_info_helper.h"
#include "feature/bundle_distributed/form_distributed_mgr.h"
#include "fms_log_wrapper.h"
#include "form_mgr_errors.h"
#include "in_process_call_wrapper.h"
#include "json_util_form.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
const std::uint32_t ERR_VERSION_CODE = 0;
constexpr int DISTRIBUTED_BUNDLE_MODULE_LENGTH = 2;
}

BundleFormInfo::BundleFormInfo(const std::string &bundleName) : bundleName_(bundleName)
{
}

ErrCode BundleFormInfo::InitFromJson(const std::string &formInfoStoragesJson)
{
    nlohmann::json jsonObject = SafeJsonParse(formInfoStoragesJson);
    if (jsonObject.is_discarded() || !jsonObject.is_array()) {
        HILOG_ERROR("bad profile");
        return ERR_APPEXECFWK_PARSE_BAD_PROFILE;
    }
    std::unique_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    auto formInfoStorages = jsonObject.get<std::vector<AAFwk::FormInfoStorage>>();
    isDifferentPackage_ = false;
    for (auto &parentItem : formInfoStorages) {
        if (parentItem.appIndex == FormBmsHelper::SECOND_MODE_INDEX) {
            isDifferentPackage_ = true;
        }
        for (auto &childItem : parentItem.formInfos) {
            bool isBundleDistributed = FormDistributedMgr::GetInstance().IsBundleDistributed(
                bundleName_, parentItem.userId, parentItem.appIndex);
            if (isBundleDistributed) {
                std::string uiModuleName = FormDistributedMgr::GetInstance().GetUiModuleName(
                    bundleName_, parentItem.userId, parentItem.appIndex);
                childItem.customizeDatas.push_back({ Constants::DISTRIBUTE_FORM_MODULE, uiModuleName });
            }
        }
    }
    formInfoStorages_.insert(formInfoStorages_.end(), formInfoStorages.begin(), formInfoStorages.end());
    return ERR_OK;
}

ErrCode BundleFormInfo::MergeStaticFormInfosLocked(FormInfoByAppIndex &formInfos, int32_t userId)
{
    if (!formInfos.second.empty()) {
        std::vector<FormDBInfo> formDBInfos;
        std::vector<FormInfo> finalFormInfos;
        FormDbCache::GetInstance().GetAllFormDBInfoByBundleName(bundleName_, userId, formDBInfos, formInfos.first);
        HandleFormInfosMaxLimit(formInfos.second, finalFormInfos, formDBInfos);
        bool findUser = false;
        for (auto item = formInfoStorages_.begin(); item != formInfoStorages_.end(); ++item) {
            // Update the storage matching both userId and appIndex; other instances stay intact.
            HILOG_DEBUG("Update formInfos, user:%{public}d, appIndex:%{public}d", item->userId, item->appIndex);
            if (item->appIndex == formInfos.first && item->userId == userId) {
                item->formInfos = finalFormInfos;
                findUser = true;
            }
        }
        if (!findUser) {
            HILOG_DEBUG("Add new userId, user:%{public}d, appIndex:%{public}d", userId, formInfos.first);
            formInfoStorages_.emplace_back(userId, finalFormInfos, formInfos.first);
        }
        return ERR_OK;
    }

    bool isBundleDistributed = FormDistributedMgr::GetInstance().IsBundleDistributed(
        bundleName_, userId, formInfos.first);
    HILOG_INFO("The new package of %{public}s does not contain a card, isBundleDistributed:%{public}d.",
        bundleName_.c_str(), isBundleDistributed);
    if (IsBundleDistributed) {
        ClearDistributedFormInfos(userId, formInfos.first);
    } else {
        // New version has no forms: drop only this instance's storage, keep other instances.
        HILOG_INFO("clear normal app formInfos, bundleName: %{public}s, appIndex: %{public}d",
            bundleName_.c_str(), formInfos.first);
        for (auto item = formInfoStorages_.begin(); item != formInfoStorages_.end();) {
            if (item->userId == userId && item->appIndex == formInfos.first) {
                item = formInfoStorages_.erase(item);
            } else {
                ++item;
            }
        }
    }
    return ERR_OK;
}

ErrCode BundleFormInfo::UpdateStaticFormInfos(FormInfoByAppIndex &formInfos, int32_t userId)
{
    HILOG_INFO("[%{public}s]userId is %{public}d", __FUNCTION__, userId);
    std::unique_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    ErrCode errCode = MergeStaticFormInfosLocked(formInfos, userId);
    if (errCode != ERR_OK) {
        return errCode;
    }
    return UpdateFormInfoStorageLocked();
}

ErrCode BundleFormInfo::UpdateStaticFormInfosBatch(FormInfoByAppIndex &formInfos, int32_t userId,
    std::string &formInfoStoragesJson, bool &needRemoveStorage)
{
    HILOG_INFO("[%{public}s]userId is %{public}d", __FUNCTION__, userId);
    std::unique_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    ErrCode errCode = MergeStaticFormInfosLocked(formInfos, userId);
    if (errCode != ERR_OK) {
        return errCode;
    }
    needRemoveStorage = formInfoStorages_.empty();
    if (needRemoveStorage) {
        formInfoStoragesJson.clear();
        return ERR_OK;
    }
    nlohmann::json jsonObject = formInfoStorages_;
    if (jsonObject.is_discarded()) {
        HILOG_ERROR("[%{public}s]bad form infos", __FUNCTION__);
        return ERR_APPEXECFWK_PARSE_BAD_PROFILE;
    }
    formInfoStoragesJson = jsonObject.dump(Constants::DUMP_INDENT);
    return ERR_OK;
}

ErrCode BundleFormInfo::Remove(int32_t userId, int32_t appIndex)
{
    HILOG_INFO("[%{public}s]userId is %{public}d", __FUNCTION__, userId);
    std::unique_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    for (auto item = formInfoStorages_.begin(); item != formInfoStorages_.end();) {
        if (item->userId == userId && item->appIndex == appIndex) {
            item = formInfoStorages_.erase(item);
        } else {
            ++item;
        }
    }
    return UpdateFormInfoStorageLocked();
}

ErrCode BundleFormInfo::AddDynamicFormInfo(const FormInfo &formInfo, int32_t userId)
{
    int32_t appIndex = GetCurrentAppIndex();
    HILOG_INFO("[%{public}s]userId is %{public}d, appIndex:%{public}d", __FUNCTION__, userId, appIndex);
    std::unique_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    for (auto &formInfoStorage : formInfoStorages_) {
        if (formInfoStorage.userId != userId || formInfoStorage.appIndex != appIndex) {
            continue;
        }
        bool isSame = false;
        for (const auto &item : formInfoStorage.formInfos) {
            if (item.name == formInfo.name && item.moduleName == formInfo.moduleName) {
                isSame = true;
                break;
            }
        }

        if (isSame) {
            HILOG_ERROR("The same form already exists");
            return ERR_APPEXECFWK_FORM_INVALID_PARAM;
        }
        formInfoStorage.formInfos.push_back(formInfo);
        return UpdateFormInfoStorageLocked();
    }
    // no match user id
    std::vector<FormInfo> formInfos;
    formInfos.push_back(formInfo);
    formInfoStorages_.emplace_back(userId, formInfos, appIndex);
    return UpdateFormInfoStorageLocked();
}

ErrCode BundleFormInfo::RemoveDynamicFormInfo(const std::string &moduleName, const std::string &formName,
                                              int32_t userId)
{
    HILOG_INFO("[%{public}s]userId is %{public}d", __FUNCTION__, userId);
    std::unique_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    int32_t appIndex = GetCurrentAppIndex();
    for (auto &formInfoStorage : formInfoStorages_) {
        if (formInfoStorage.userId != userId || formInfoStorage.appIndex != appIndex) {
            continue;
        }
        for (auto item = formInfoStorage.formInfos.begin(); item != formInfoStorage.formInfos.end();) {
            if (item->name != formName || item->moduleName != moduleName) {
                ++item;
                continue;
            }
            // form found
            if (item->isStatic) {
                HILOG_ERROR("the specifiedFormInfo is static,can't be removed");
                return ERR_APPEXECFWK_FORM_INVALID_PARAM;
            }
            item = formInfoStorage.formInfos.erase(item);
            return UpdateFormInfoStorageLocked();
        }
    }
    return ERR_APPEXECFWK_FORM_INVALID_PARAM;
}

ErrCode BundleFormInfo::RemoveAllDynamicFormsInfo(int32_t userId)
{
    HILOG_INFO("[%{public}s]userId is %{public}d", __FUNCTION__, userId);
    int32_t appIndex = GetCurrentAppIndex();
    std::unique_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    int32_t numRemoved = 0;
    for (auto &formInfoStorage : formInfoStorages_) {
        if (formInfoStorage.userId != userId || formInfoStorage.appIndex != appIndex) {
            continue;
        }
        for (auto item = formInfoStorage.formInfos.begin(); item != formInfoStorage.formInfos.end();) {
            if (!item->isStatic) {
                ++numRemoved;
                item = formInfoStorage.formInfos.erase(item);
            } else {
                ++item;
            }
        }
        break;
    }
    if (numRemoved > 0) {
        HILOG_ERROR("%{public}d dynamic forms info removed", numRemoved);
        return UpdateFormInfoStorageLocked();
    }
    return ERR_OK;
}

bool BundleFormInfo::Empty() const
{
    std::shared_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    return formInfoStorages_.empty();
}

ErrCode BundleFormInfo::GetAllFormsInfo(std::vector<FormInfo> &formInfos, int32_t userId)
{
    int32_t appIndex = GetCurrentAppIndex();
    HILOG_DEBUG("[%{public}s]begin,bundleName:%{public}s, currentAppIndex:%{public}d",
        __FUNCTION__, bundleName_.c_str(), appIndex);
    std::shared_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    for (const auto &item : formInfoStorages_) {
        if (item.appIndex != appIndex) {
            continue;
        }
        item.GetAllFormsInfo(userId, formInfos);
    }
    return ERR_OK;
}

ErrCode BundleFormInfo::GetAllTemplateFormsInfo(std::vector<FormInfo> &formInfos, int32_t userId)
{
    int32_t appIndex = GetCurrentAppIndex();
    HILOG_DEBUG("[%{public}s]begin,currentAppIndex:%{public}d", __FUNCTION__, appIndex);
    HILOG_DEBUG("[%{public}s]begin,bundleName:%{public}s, currentAppIndex:%{public}d",
        __FUNCTION__, bundleName_.c_str(), appIndex);

    std::shared_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    for (const auto &item : formInfoStorages_) {
        if (item.appIndex != appIndex) {
            continue;
        }
        item.GetAllTemplateFormsInfo(userId, formInfos);
    }
    return ERR_OK;
}

uint32_t BundleFormInfo::GetVersionCode(int32_t userId, int32_t appIndex)
{
    HILOG_DEBUG("[%{public}s]begin", __FUNCTION__);
    std::vector<FormInfo> formInfos;
    std::shared_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    for (const auto &item : formInfoStorages_) {
        if (item.appIndex != appIndex) {
            continue;
        }
        item.GetAllFormsInfo(userId, formInfos);
        for (const auto &info : formInfos) {
            if (info.versionCode != ERR_VERSION_CODE) {
                return info.versionCode;
            }
        }
    }
    return ERR_VERSION_CODE;
}

ErrCode BundleFormInfo::GetFormsInfoByModule(const std::string &moduleName, std::vector<FormInfo> &formInfos,
    int32_t userId)
{
    int32_t appIndex = GetCurrentAppIndex();
    std::shared_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    for (const auto &item : formInfoStorages_) {
        if (item.appIndex != appIndex) {
            continue;
        }
        item.GetFormsInfoByModule(userId, moduleName, formInfos);
    }
    return ERR_OK;
}

ErrCode BundleFormInfo::GetTemplateFormsInfoByModule(const std::string &moduleName, std::vector<FormInfo> &formInfos,
    int32_t userId)
{
    int32_t appIndex = GetCurrentAppIndex();
    std::shared_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    for (const auto &item : formInfoStorages_) {
        if (item.appIndex != appIndex) {
            continue;
        }
        item.GetTemplateFormsInfoByModule(userId, moduleName, formInfos);
    }
    return ERR_OK;
}

ErrCode BundleFormInfo::GetFormsInfoByFilter(
    const FormInfoFilter &filter, std::vector<FormInfo> &formInfos, int32_t userId)
{
    HILOG_DEBUG("[%{public}s]begin", __FUNCTION__);
    int32_t appIndex = GetCurrentAppIndex();
    std::shared_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    for (const auto &item : formInfoStorages_) {
        if (item.appIndex != appIndex) {
            continue;
        }
        item.GetFormsInfoByFilter(userId, filter, formInfos);
    }
    return ERR_OK;
}

ErrCode BundleFormInfo::UpdateFormInfoStorageLocked()
{
    ErrCode errCode;
    if (formInfoStorages_.empty()) {
        errCode = FormInfoRdbStorageMgr::GetInstance().RemoveBundleFormInfos(bundleName_);
    } else {
        nlohmann::json jsonObject = formInfoStorages_;
        if (jsonObject.is_discarded()) {
            HILOG_ERROR("[%{public}s]bad form infos", __FUNCTION__);
            return ERR_APPEXECFWK_PARSE_BAD_PROFILE;
        }
        std::string formInfoStoragesStr = jsonObject.dump(Constants::DUMP_INDENT);
        errCode = FormInfoRdbStorageMgr::GetInstance().UpdateBundleFormInfos(bundleName_, formInfoStoragesStr);
    }
    return errCode;
}

void BundleFormInfo::HandleFormInfosMaxLimit(std::vector<FormInfo> &inFormInfos,
    std::vector<FormInfo> &outFormInfos, const std::vector<FormDBInfo> &formDBInfos)
{
    HILOG_INFO("formInfo num:%{public}zu,formDBInfo num:%{public}zu",
        inFormInfos.size(), formDBInfos.size());
    std::set<std::string> formDBNames;
    GetAllUsedFormName(formDBInfos, inFormInfos, formDBNames);
    if (formDBNames.empty() || inFormInfos.size() <= Constants::FORM_INFO_MAX_NUM) {
        if (inFormInfos.size() > Constants::FORM_INFO_MAX_NUM) {
            inFormInfos.resize(Constants::FORM_INFO_MAX_NUM);
        }
        outFormInfos = inFormInfos;
        return;
    }
    // compatibility: if db already holds more used forms than the limit, outFormInfos may exceed FORM_INFO_MAX_NUM
    int32_t addFormNum = 0;
    unsigned int formNum = formDBNames.size();
    if (formDBNames.size() < Constants::FORM_INFO_MAX_NUM) {
        addFormNum = Constants::FORM_INFO_MAX_NUM - static_cast<int32_t>(formDBNames.size());
        formNum = Constants::FORM_INFO_MAX_NUM;
    }
    for (const auto &formInfo : inFormInfos) {
        bool isUsed = formDBNames.find(formInfo.name) != formDBNames.end();
        if (isUsed) {
            outFormInfos.push_back(formInfo);
        } else if (!isUsed && addFormNum > 0) {
            outFormInfos.push_back(formInfo);
            addFormNum--;
        }
        if (outFormInfos.size() == formNum) {
            break;
        }
    }
}

void BundleFormInfo::GetAllUsedFormName(const std::vector<FormDBInfo> &formDBInfos,
    const std::vector<FormInfo> &formInfos, std::set<std::string> &formDBNames)
{
    if (formDBInfos.empty() || formInfos.empty()) {
        return;
    }
    for (const auto &formDBInfo : formDBInfos) {
        if (formDBNames.count(formDBInfo.formName) > 0) {
            continue;
        }
        for (const auto &formInfo : formInfos) {
            if (formInfo.name == formDBInfo.formName) {
                formDBNames.insert(formDBInfo.formName);
                break;
            }
        }
    }
    HILOG_INFO("used form num:%{public}zu", formDBNames.size());
}

void BundleFormInfo::ClearDistributedFormInfos(int32_t userId, int32_t appIndex)
{
    BundleInfo bundleInfo;
    int32_t flag = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE);
    if (!FormBmsHelper::GetInstance().GetBundleInfoByFlags(bundleName_, flag, userId, bundleInfo)) {
        HILOG_ERROR("get bundleInfo failed");
        return;
    }

    if (bundleInfo.hapModuleInfos.size() < DISTRIBUTED_BUNDLE_MODULE_LENGTH) {
        // install a part of distributed app package, do not clear for now
        return;
    }
    HILOG_INFO("clear distributed app formInfos, bundleName:%{public}s, appIndex:%{public}d",
        bundleName_.c_str(), appIndex);
    for (auto item = formInfoStorages_.begin(); item != formInfoStorages_.end();) {
        if (item->userId == userId && item->appIndex == appIndex) {
            item = formInfoStorages_.erase(item);
        } else {
            ++item;
        }
    }
}

bool BundleFormInfo::IsFormInfoMatched(const FormInfo &formInfo, const FormCustomConfig &config) const
{
    return formInfo.moduleName == config.moduleName &&
        formInfo.abilityName == config.abilityName &&
        formInfo.name == config.formName;
}

void BundleFormInfo::UpdateFormShowConfigInCustomizeDatas(FormInfo &formInfo, bool isShow)
{
    std::string value = isShow ? "true" : "false";
    for (auto &data : formInfo.customizeDatas) {
        if (data.name == Constants::IS_SHOW_IN_FORM_CENTER) {
            data.value = value;
            return;
        }
    }
    formInfo.customizeDatas.push_back({Constants::IS_SHOW_IN_FORM_CENTER, value});
}

bool BundleFormInfo::ApplyConfigToStorages(const FormCustomConfig &config)
{
    std::unique_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    bool matched = false;
    for (auto &storage : formInfoStorages_) {
        for (auto &formInfo : storage.formInfos) {
            if (IsFormInfoMatched(formInfo, config)) {
                UpdateFormShowConfigInCustomizeDatas(formInfo, config.isShowInFormCenter);
                matched = true;
                break;
            }
        }
    }
    return matched;
}

void BundleFormInfo::UpdateFormShowConfigs(const std::vector<FormCustomConfig> &configs)
{
    HILOG_DEBUG("call,bundleName:%{public}s", bundleName_.c_str());
    int32_t matchedCount = 0;
    for (const auto &config : configs) {
        if (ApplyConfigToStorages(config)) {
            ++matchedCount;
        }
    }
    HILOG_INFO("bundleName:%{public}s,config size:%{public}zu,matched config num:%{public}d",
        bundleName_.c_str(), configs.size(), matchedCount);
}

void BundleFormInfo::SetDifferentPackage(bool diffPackage)
{
    std::unique_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    if (!isDifferentPackage_ && diffPackage) {
        isDifferentPackage_ = diffPackage;
    }
}

int32_t BundleFormInfo::GetCurrentAppIndex()
{
    std::shared_lock<std::shared_timed_mutex> guard(formInfosMutex_);
    bool isSecondaryMode = FormBmsHelper::GetInstance().IsSecondaryMode();
    int32_t appIndex = 0;
    if (isSecondaryMode && isDifferentPackage_) {
        appIndex = FormBmsHelper::SECOND_MODE_INDEX;
    }
    return appIndex;
}
}  // namespace AppExecFwk
}  // namespace OHOS
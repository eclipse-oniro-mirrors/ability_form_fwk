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
#include "feature/bundle_distributed/form_distributed_mgr.h"

#include <unordered_map>

#include "fms_log_wrapper.h"
#include "form_mgr_errors.h"
#include "common/util/scope_guard.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
const std::string DISTRIBUTED_FORM_BUNDLE_TABLE = "distributed_form_bundle_table";
constexpr int32_t KEY_INDEX = 0;
constexpr int32_t USERID_INDEX = 1;
constexpr int32_t ENTRYMODULE_INDEX = 2;
constexpr int32_t UIMODULE_INDEX = 3;
constexpr int32_t VALUE_INDEX = 4;
constexpr const char* KEY = "KEY"; // KEY = BUNDLENAME + USERID [+ APPINDEX when non-zero]
constexpr const char* USERID = "USERID";
constexpr const char* ENTRYMODULE = "ENTRYMODULE";
constexpr const char* UIMODULE = "UIMODULE";
constexpr const char* VALUE = "VALUE";
const std::unordered_map<std::string, std::string> TABLE_EXTRA_COLUMNS = {
    { USERID, "INTEGER" },
    { ENTRYMODULE, "TEXT" },
    { UIMODULE, "TEXT" },
    { VALUE, "TEXT" },
};

// Dual-mode/clone instances share bundleName; appIndex keeps their records apart.
// Main instance (appIndex 0) intentionally uses the pre-appIndex key format so
// records written by old versions remain valid without any migration.
std::string MakeMapKey(const std::string &bundleName, int32_t userId, int32_t appIndex = 0)
{
    if (appIndex == 0) {
        return bundleName + std::to_string(userId);
    }
    return bundleName + std::to_string(userId) + "_" + std::to_string(appIndex);
}

bool ReadDistributedModuleFromResultSet(const std::shared_ptr<NativeRdb::AbsSharedResultSet> &resultSet,
    std::string &key, DistributedModule &module)
{
    int32_t ret = resultSet->GetString(KEY_INDEX, key);
    if (ret != NativeRdb::E_OK) {
        HILOG_ERROR("GetString key failed");
        return false;
    }
    ret = resultSet->GetInt(USERID_INDEX, module.userId);
    if (ret != NativeRdb::E_OK) {
        HILOG_ERROR("GetInt userId failed");
        return false;
    }
    ret = resultSet->GetString(ENTRYMODULE_INDEX, module.entryModule);
    if (ret != NativeRdb::E_OK) {
        HILOG_ERROR("GetString entryModule failed");
        return false;
    }
    ret = resultSet->GetString(UIMODULE_INDEX, module.uiModule);
    if (ret != NativeRdb::E_OK) {
        HILOG_ERROR("GetString uiModule failed");
        return false;
    }
    ret = resultSet->GetString(VALUE_INDEX, module.extraValue);
    if (ret != NativeRdb::E_OK) {
        HILOG_ERROR("GetString extraValue failed");
        return false;
    }
    return true;
}
}

FormDistributedMgr::FormDistributedMgr()
{
    HILOG_INFO("Create");
}

FormDistributedMgr::~FormDistributedMgr()
{
    HILOG_INFO("Destroy");
}

void FormDistributedMgr::Start()
{
    HILOG_INFO("Start");
    Init();
}

bool FormDistributedMgr::Init()
{
    FormRdbTableConfig formRdbTableConfig;
    formRdbTableConfig.tableName = DISTRIBUTED_FORM_BUNDLE_TABLE;
    formRdbTableConfig.createTableSql = "CREATE TABLE IF NOT EXISTS " + formRdbTableConfig.tableName
        + " (KEY TEXT NOT NULL PRIMARY KEY, USERID INTEGER, ENTRYMODULE TEXT, UIMODULE TEXT, VALUE TEXT);";
    if (FormRdbDataMgr::GetInstance().InitFormRdbTable(formRdbTableConfig) != ERR_OK) {
        HILOG_ERROR("Form bundle distributed mgr init form rdb table fail");
        return false;
    }

    AlterTableAddColumn();

    LoadDataFromDb();

    isInitialized_.store(true, std::memory_order_release);
    HILOG_INFO("initialized");
    return true;
}

bool FormDistributedMgr::IsBundleDistributed(const std::string &bundleName, int32_t userId, int32_t appIndex)
{
    if (bundleName.empty() || userId == Constants::INVALID_USER_ID) {
        HILOG_ERROR("[%{public}s]invalid bundleName or userId,userId:%{public}d", __FUNCTION__, userId);
        return false;
    }

    if (!IsBundleDistributedInit()) {
        HILOG_ERROR("distributed mgr init failed,get status error");
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleDistributedMapMutex_);
    auto iter = distributedBundleMap_.find(MakeMapKey(bundleName, userId, appIndex));
    return iter != distributedBundleMap_.end();
}

void FormDistributedMgr::SetBundleDistributedStatus(
    const std::string &bundleName, bool isDistributed, const DistributedModule &distributedModule, int32_t appIndex)
{
    if (bundleName.empty()) {
        HILOG_ERROR("invalid bundleName");
        return;
    }

    if (!isInitialized_.load(std::memory_order_acquire) && !Init()) {
        HILOG_ERROR("[%{public}s]Form bundle distributed mgr not init", __FUNCTION__);
        return;
    }

    std::unique_lock<std::shared_mutex> lock(bundleDistributedMapMutex_);
    HILOG_INFO("set bundle:%{public}s distributed status:%{public}d,userId:%{public}d,appIndex:%{public}d",
        bundleName.c_str(), isDistributed, distributedModule.userId, appIndex);
    std::string key = MakeMapKey(bundleName, distributedModule.userId, appIndex);
    auto iter = distributedBundleMap_.find(key);
    if (isDistributed && distributedModule.userId != Constants::INVALID_USER_ID) {
        distributedBundleMap_[key] = distributedModule;
        SaveDataToDb(bundleName, distributedModule, appIndex);
    } else if (!isDistributed && iter != distributedBundleMap_.end()) {
        distributedBundleMap_.erase(key);
        DeleteDataInDb(key);
    }
}

bool FormDistributedMgr::IsBundleDistributedInit()
{
    std::unique_lock<std::shared_mutex> lock(bundleDistributedMapMutex_);
    if (!isInitialized_.load(std::memory_order_acquire) && !Init()) {
        HILOG_ERROR("[%{public}s]Form bundle distributed mgr not init", __FUNCTION__);
        return false;
    }
    return true;
}

void FormDistributedMgr::AlterTableAddColumn()
{
    static const std::vector<std::string> columns = { USERID, ENTRYMODULE, UIMODULE, VALUE };
    std::string sql;
    for (const auto &iter : columns) {
        auto it = TABLE_EXTRA_COLUMNS.find(iter);
        if (it == TABLE_EXTRA_COLUMNS.end()) {
            return;
        }
        sql = "ALTER TABLE " + DISTRIBUTED_FORM_BUNDLE_TABLE + " ADD COLUMN " + it->first + " " + it->second;
        FormRdbDataMgr::GetInstance().ExecuteSql(sql);
    }
}

std::string FormDistributedMgr::GetUiModuleName(const std::string &bundleName, int32_t userId, int32_t appIndex)
{
    if (bundleName.empty() || userId == Constants::INVALID_USER_ID) {
        HILOG_ERROR("[%{public}s]invalid bundleName or userId,userId:%{public}d", __FUNCTION__, userId);
        return "";
    }

    if (!IsBundleDistributedInit()) {
        HILOG_ERROR("distributed mgr init failed,get uiModuleName error");
        return "";
    }

    std::shared_lock<std::shared_mutex> lock(bundleDistributedMapMutex_);
    auto iter = distributedBundleMap_.find(MakeMapKey(bundleName, userId, appIndex));
    return iter != distributedBundleMap_.end() ? iter->second.uiModule : "";
}

void FormDistributedMgr::LoadDataFromDb()
{
    NativeRdb::AbsRdbPredicates absRdbPredicates(DISTRIBUTED_FORM_BUNDLE_TABLE);
    auto absSharedResultSet = FormRdbDataMgr::GetInstance().QueryData(absRdbPredicates);
    if (absSharedResultSet == nullptr) {
        HILOG_ERROR("get distributed db data failed");
        return;
    }

    ScopeGuard stateGuard([absSharedResultSet] {
        if (absSharedResultSet) {
            absSharedResultSet->Close();
        }
    });
    if (!absSharedResultSet->HasBlock()) {
        HILOG_ERROR("absSharedResultSet has no block");
        return;
    }

    int32_t ret = absSharedResultSet->GoToFirstRow();
    if (ret == NativeRdb::E_OK) {
        do {
            std::string key;
            DistributedModule distributedModule;
            if (!ReadDistributedModuleFromResultSet(absSharedResultSet, key, distributedModule)) {
                break;
            }
            distributedBundleMap_[key] = distributedModule;
        } while (absSharedResultSet->GoToNextRow() == NativeRdb::E_OK);
    }

    HILOG_INFO("init distributed data size:%{public}zu", distributedBundleMap_.size());
}

void FormDistributedMgr::SaveDataToDb(const std::string &bundleName, const DistributedModule &distributedModule,
    int32_t appIndex)
{
    NativeRdb::ValuesBucket valuesBucket;
    valuesBucket.PutString(KEY, MakeMapKey(bundleName, distributedModule.userId, appIndex));
    valuesBucket.PutInt(USERID, distributedModule.userId);
    valuesBucket.PutString(ENTRYMODULE, distributedModule.entryModule);
    valuesBucket.PutString(UIMODULE, distributedModule.uiModule);
    valuesBucket.PutString(VALUE, distributedModule.extraValue);
    int64_t rowId;
    bool ret = FormRdbDataMgr::GetInstance().InsertData(DISTRIBUTED_FORM_BUNDLE_TABLE, valuesBucket, rowId);
    HILOG_INFO("insert data ret:%{public}d,bundleName:%{public}s,userId:%{public}d,appIndex:%{public}d",
        ret, bundleName.c_str(), distributedModule.userId, appIndex);
}

void FormDistributedMgr::DeleteDataInDb(const std::string &key)
{
    NativeRdb::AbsRdbPredicates absRdbPredicates(DISTRIBUTED_FORM_BUNDLE_TABLE);
    absRdbPredicates.EqualTo(KEY, key);
    bool ret = FormRdbDataMgr::GetInstance().DeleteData(absRdbPredicates);
    HILOG_INFO("delete data ret:%{public}d,key:%{public}s", ret, key.c_str());
}
}  // namespace AppExecFwk
}  // namespace OHOS
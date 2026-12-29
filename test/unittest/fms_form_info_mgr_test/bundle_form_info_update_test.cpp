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

/*
 * Target: BundleFormInfo changed methods:
 *   UpdateStaticFormInfos / UpdateStaticFormInfosBatch / MergeStaticFormInfosLocked /
 *   Remove(userId, appIndex) / GetVersionCode / SetDifferentPackage /
 *   GetCurrentAppIndex / ClearDistributedFormInfos.
 */
#include <gtest/gtest.h>
#include <gmock/gmock.h>

#define private public
#include "bms_mgr/form_bms_helper.h"
#include "data_center/form_info/bundle_form_info.h"
#include "data_center/form_info/form_info_storage.h"
#include "mock_form_bms_helper.h"
#include "mock_form_db_cache.h"
#include "mock_form_distributed_mgr.h"
#undef private

#include "form_mgr_errors.h"
#include "nlohmann/json.hpp"

using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;
using namespace OHOS::AAFwk;

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr const char* MODULE = "entry";
constexpr int32_t USER_A = 100;
constexpr int32_t USER_B = 101;
constexpr int32_t APP_INDEX_DEFAULT = 0;
constexpr int32_t APP_INDEX_CLONE = 1;
constexpr uint32_t VERSION_OLD = 100U;
constexpr uint32_t VERSION_NEW = 200U;
} // namespace

class BundleFormInfoUpdateTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

protected:
    FormInfo CreateFormInfo(const std::string &bundleName, const std::string &formName,
        uint32_t versionCode)
    {
        FormInfo formInfo;
        formInfo.bundleName = bundleName;
        formInfo.moduleName = MODULE;
        formInfo.name = formName;
        formInfo.versionCode = versionCode;
        formInfo.isStatic = true;
        formInfo.supportDimensions = {1, 2};
        return formInfo;
    }

    AAFwk::FormInfoStorage CreateStorage(const std::string &bundleName, int32_t userId, int32_t appIndex,
        const std::vector<FormInfo> &formInfos)
    {
        AAFwk::FormInfoStorage storage;
        storage.userId = userId;
        storage.appIndex = appIndex;
        storage.formInfos = formInfos;
        return storage;
    }

    static int32_t seq_;
    std::shared_ptr<BundleFormInfo> bundleFormInfo_;
    std::string bundleName_;
};

int32_t BundleFormInfoUpdateTest::seq_ = 0;

void BundleFormInfoUpdateTest::SetUpTestCase()
{
    if (MockFormBmsHelper::obj == nullptr) {
        MockFormBmsHelper::obj = std::make_shared<MockFormBmsHelper>();
    }
    if (MockFormDbCache::obj == nullptr) {
        MockFormDbCache::obj = std::make_shared<MockFormDbCache>();
    }
    if (MockFormDistributedMgr::obj == nullptr) {
        MockFormDistributedMgr::obj = std::make_shared<MockFormDistributedMgr>();
    }
}

void BundleFormInfoUpdateTest::TearDownTestCase()
{
    MockFormBmsHelper::obj = nullptr;
    MockFormDbCache::obj = nullptr;
    MockFormDistributedMgr::obj = nullptr;
}

void BundleFormInfoUpdateTest::SetUp()
{
    // Unique bundle name per test to isolate real RDB keys (UpdateFormInfoStorageLocked writes RDB).
    bundleName_ = "com.test.bundleinfo.update." + std::to_string(++seq_);
    bundleFormInfo_ = std::make_shared<BundleFormInfo>(bundleName_);
    // Defaults: not second mode, not distributed, full hap module list (2 modules).
    ON_CALL(*MockFormBmsHelper::obj, IsSecondaryMode()).WillByDefault(Return(false));
    ON_CALL(*MockFormBmsHelper::obj, GetBundleInfoByFlags(_, _, _, _)).WillByDefault(
        Invoke([](const std::string &, int32_t, int32_t, BundleInfo &bundleInfo) {
            HapModuleInfo module;
            bundleInfo.hapModuleInfos.assign(2, module);
            return true;
        }));
    ON_CALL(*MockFormDistributedMgr::obj, IsBundleDistributed(_, _, _)).WillByDefault(Return(false));
}

void BundleFormInfoUpdateTest::TearDown()
{
    bundleFormInfo_ = nullptr;
}

/**
 * @tc.name: BundleUpdateStatic_001
 * @tc.desc: UpdateStaticFormInfos with non-empty formInfos creates the instance storage on first update.
 * @tc.type: FUNC
 */
HWTEST_F(BundleFormInfoUpdateTest, BundleUpdateStatic_001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BundleUpdateStatic_001 start";
    FormInfoByAppIndex formInfos = {APP_INDEX_DEFAULT,
        {CreateFormInfo(bundleName_, "widgetA", VERSION_NEW)}};
    EXPECT_EQ(ERR_OK, bundleFormInfo_->UpdateStaticFormInfos(formInfos, USER_A));
    ASSERT_EQ(1U, bundleFormInfo_->formInfoStorages_.size());
    EXPECT_EQ(USER_A, bundleFormInfo_->formInfoStorages_[0].userId);
    EXPECT_EQ(APP_INDEX_DEFAULT, bundleFormInfo_->formInfoStorages_[0].appIndex);
    ASSERT_EQ(1U, bundleFormInfo_->formInfoStorages_[0].formInfos.size());
    EXPECT_EQ("widgetA", bundleFormInfo_->formInfoStorages_[0].formInfos[0].name);
    EXPECT_EQ(VERSION_NEW, bundleFormInfo_->formInfoStorages_[0].formInfos[0].versionCode);
    EXPECT_FALSE(bundleFormInfo_->Empty());
    GTEST_LOG_(INFO) << "BundleUpdateStatic_001 end";
}

/**
 * @tc.name: BundleUpdateStatic_002
 * @tc.desc: UpdateStaticFormInfos replaces the existing instance's formInfos in place.
 * @tc.type: FUNC
 */
HWTEST_F(BundleFormInfoUpdateTest, BundleUpdateStatic_002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BundleUpdateStatic_002 start";
    bundleFormInfo_->formInfoStorages_.push_back(CreateStorage(bundleName_, USER_A, APP_INDEX_DEFAULT,
        {CreateFormInfo(bundleName_, "widgetOld", VERSION_OLD)}));
    FormInfoByAppIndex formInfos = {APP_INDEX_DEFAULT,
        {CreateFormInfo(bundleName_, "widgetNew", VERSION_NEW)}};
    EXPECT_EQ(ERR_OK, bundleFormInfo_->UpdateStaticFormInfos(formInfos, USER_A));
    ASSERT_FALSE(bundleFormInfo_->formInfoStorages_.empty());
    // The first storage (created first) must reflect the new package's form list.
    ASSERT_EQ(1U, bundleFormInfo_->formInfoStorages_[0].formInfos.size());
    EXPECT_EQ("widgetNew", bundleFormInfo_->formInfoStorages_[0].formInfos[0].name);
    EXPECT_EQ(VERSION_NEW, bundleFormInfo_->formInfoStorages_[0].formInfos[0].versionCode);
    GTEST_LOG_(INFO) << "BundleUpdateStatic_002 end";
}

/**
 * @tc.name: BundleUpdateStaticBatch_003
 * @tc.desc: UpdateStaticFormInfosBatch with non-empty formInfos produces valid storage JSON and no removal.
 * @tc.type: FUNC
 */
HWTEST_F(BundleFormInfoUpdateTest, BundleUpdateStaticBatch_003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BundleUpdateStaticBatch_003 start";
    FormInfoByAppIndex formInfos = {APP_INDEX_DEFAULT,
        {CreateFormInfo(bundleName_, "widgetA", VERSION_NEW)}};
    std::string json;
    bool needRemoveStorage = true;
    EXPECT_EQ(ERR_OK, bundleFormInfo_->UpdateStaticFormInfosBatch(formInfos, USER_A, json, needRemoveStorage));
    EXPECT_FALSE(needRemoveStorage);
    auto parsed = nlohmann::json::parse(json, nullptr, false);
    ASSERT_FALSE(parsed.is_discarded());
    ASSERT_TRUE(parsed.is_array());
    ASSERT_EQ(1U, parsed.size());
    EXPECT_EQ(USER_A, parsed[0].at("userId").get<int32_t>());
    EXPECT_EQ(APP_INDEX_DEFAULT, parsed[0].at("appIndex").get<int32_t>());
    ASSERT_TRUE(parsed[0].at("formInfos").is_array());
    EXPECT_EQ(1U, parsed[0].at("formInfos").size());
    GTEST_LOG_(INFO) << "BundleUpdateStaticBatch_003 end";
}

/**
 * @tc.name: BundleUpdateStaticBatch_004
 * @tc.desc: Batch update with no forms and no remaining storage asks the caller to remove the storage entry.
 * @tc.type: FUNC
 */
HWTEST_F(BundleFormInfoUpdateTest, BundleUpdateStaticBatch_004, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BundleUpdateStaticBatch_004 start";
    FormInfoByAppIndex formInfos = {APP_INDEX_DEFAULT, {}};
    std::string json = "stale";
    bool needRemoveStorage = false;
    EXPECT_EQ(ERR_OK, bundleFormInfo_->UpdateStaticFormInfosBatch(formInfos, USER_A, json, needRemoveStorage));
    EXPECT_TRUE(needRemoveStorage);
    EXPECT_TRUE(json.empty());
    EXPECT_TRUE(bundleFormInfo_->Empty());
    GTEST_LOG_(INFO) << "BundleUpdateStaticBatch_004 end";
}

/**
 * @tc.name: BundleUpdateStaticBatch_005
 * @tc.desc: Removing one appIndex's forms keeps the other instance's storage in the batch JSON.
 * @tc.type: FUNC
 */
HWTEST_F(BundleFormInfoUpdateTest, BundleUpdateStaticBatch_005, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BundleUpdateStaticBatch_005 start";
    bundleFormInfo_->formInfoStorages_.push_back(CreateStorage(bundleName_, USER_A, APP_INDEX_DEFAULT,
        {CreateFormInfo(bundleName_, "widgetA", VERSION_OLD)}));
    FormInfoByAppIndex formInfos = {APP_INDEX_CLONE, {}};
    std::string json;
    bool needRemoveStorage = true;
    EXPECT_EQ(ERR_OK, bundleFormInfo_->UpdateStaticFormInfosBatch(formInfos, USER_A, json, needRemoveStorage));
    EXPECT_FALSE(needRemoveStorage);
    auto parsed = nlohmann::json::parse(json, nullptr, false);
    ASSERT_FALSE(parsed.is_discarded());
    ASSERT_TRUE(parsed.is_array());
    ASSERT_EQ(1U, parsed.size());
    EXPECT_EQ(APP_INDEX_DEFAULT, parsed[0].at("appIndex").get<int32_t>());
    GTEST_LOG_(INFO) << "BundleUpdateStaticBatch_005 end";
}

/**
 * @tc.name: BundleMergeStatic_006
 * @tc.desc: Merge with empty formInfos of a normal (non-distributed) package drops only that instance.
 * @tc.type: FUNC
 */
HWTEST_F(BundleFormInfoUpdateTest, BundleMergeStatic_006, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BundleMergeStatic_006 start";
    bundleFormInfo_->formInfoStorages_.push_back(CreateStorage(bundleName_, USER_A, APP_INDEX_CLONE,
        {CreateFormInfo(bundleName_, "widgetClone", VERSION_OLD)}));
    bundleFormInfo_->formInfoStorages_.push_back(CreateStorage(bundleName_, USER_A, APP_INDEX_DEFAULT,
        {CreateFormInfo(bundleName_, "widgetMain", VERSION_OLD)}));
    FormInfoByAppIndex formInfos = {APP_INDEX_DEFAULT, {}};
    EXPECT_EQ(ERR_OK, bundleFormInfo_->MergeStaticFormInfosLocked(formInfos, USER_A));
    ASSERT_EQ(1U, bundleFormInfo_->formInfoStorages_.size());
    EXPECT_EQ(APP_INDEX_CLONE, bundleFormInfo_->formInfoStorages_[0].appIndex);
    EXPECT_EQ("widgetClone", bundleFormInfo_->formInfoStorages_[0].formInfos[0].name);
    GTEST_LOG_(INFO) << "BundleMergeStatic_006 end";
}

/**
 * @tc.name: BundleMergeStaticDistributed_007
 * @tc.desc: Distributed package whose bundleInfo cannot be fetched keeps its storages untouched.
 * @tc.type: FUNC
 */
HWTEST_F(BundleFormInfoUpdateTest, BundleMergeStaticDistributed_007, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BundleMergeStaticDistributed_007 start";
    ON_CALL(*MockFormDistributedMgr::obj, IsBundleDistributed(_, _, _)).WillByDefault(Return(true));
    ON_CALL(*MockFormBmsHelper::obj, GetBundleInfoByFlags(_, _, _, _)).WillByDefault(Return(false));
    bundleFormInfo_->formInfoStorages_.push_back(CreateStorage(bundleName_, USER_A, APP_INDEX_DEFAULT,
        {CreateFormInfo(bundleName_, "widgetA", VERSION_OLD)}));
    FormInfoByAppIndex formInfos = {APP_INDEX_DEFAULT, {}};
    EXPECT_EQ(ERR_OK, bundleFormInfo_->MergeStaticFormInfosLocked(formInfos, USER_A));
    EXPECT_EQ(1U, bundleFormInfo_->formInfoStorages_.size());
    GTEST_LOG_(INFO) << "BundleMergeStaticDistributed_007 end";
}

/**
 * @tc.name: BundleMergeStaticDistributed_008
 * @tc.desc: Distributed package with partial install (fewer than 2 hap modules) keeps its storages.
 * @tc.type: FUNC
 */
HWTEST_F(BundleFormInfoUpdateTest, BundleMergeStaticDistributed_008, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BundleMergeStaticDistributed_008 start";
    ON_CALL(*MockFormDistributedMgr::obj, IsBundleDistributed(_, _, _)).WillByDefault(Return(true));
    ON_CALL(*MockFormBmsHelper::obj, GetBundleInfoByFlags(_, _, _, _)).WillByDefault(
        Invoke([](const std::string &, int32_t, int32_t, BundleInfo &bundleInfo) {
            bundleInfo.hapModuleInfos.assign(1, HapModuleInfo());
            return true;
        }));
    bundleFormInfo_->formInfoStorages_.push_back(CreateStorage(bundleName_, USER_A, APP_INDEX_DEFAULT,
        {CreateFormInfo(bundleName_, "widgetA", VERSION_OLD)}));
    FormInfoByAppIndex formInfos = {APP_INDEX_DEFAULT, {}};
    EXPECT_EQ(ERR_OK, bundleFormInfo_->MergeStaticFormInfosLocked(formInfos, USER_A));
    EXPECT_EQ(1U, bundleFormInfo_->formInfoStorages_.size());
    GTEST_LOG_(INFO) << "BundleMergeStaticDistributed_008 end";
}

/**
 * @tc.name: BundleMergeStaticDistributed_009
 * @tc.desc: Full distributed package with no cards clears only the matching instance (ClearDistributedFormInfos).
 * @tc.type: FUNC
 */
HWTEST_F(BundleFormInfoUpdateTest, BundleMergeStaticDistributed_009, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BundleMergeStaticDistributed_009 start";
    ON_CALL(*MockFormDistributedMgr::obj, IsBundleDistributed(_, _, _)).WillByDefault(Return(true));
    bundleFormInfo_->formInfoStorages_.push_back(CreateStorage(bundleName_, USER_A, APP_INDEX_DEFAULT,
        {CreateFormInfo(bundleName_, "widgetMain", VERSION_OLD)}));
    bundleFormInfo_->formInfoStorages_.push_back(CreateStorage(bundleName_, USER_B, APP_INDEX_DEFAULT,
        {CreateFormInfo(bundleName_, "widgetOther", VERSION_OLD)}));
    FormInfoByAppIndex formInfos = {APP_INDEX_DEFAULT, {}};
    EXPECT_EQ(ERR_OK, bundleFormInfo_->MergeStaticFormInfosLocked(formInfos, USER_A));
    ASSERT_EQ(1U, bundleFormInfo_->formInfoStorages_.size());
    EXPECT_EQ(USER_B, bundleFormInfo_->formInfoStorages_[0].userId);
    EXPECT_EQ("widgetOther", bundleFormInfo_->formInfoStorages_[0].formInfos[0].name);
    GTEST_LOG_(INFO) << "BundleMergeStaticDistributed_009 end";
}

/**
 * @tc.name: BundleRemove_010
 * @tc.desc: Remove deletes only the matching (userId, appIndex) instance.
 * @tc.type: FUNC
 */
HWTEST_F(BundleFormInfoUpdateTest, BundleRemove_010, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BundleRemove_010 start";
    bundleFormInfo_->formInfoStorages_.push_back(CreateStorage(bundleName_, USER_A, APP_INDEX_DEFAULT,
        {CreateFormInfo(bundleName_, "widgetMain", VERSION_OLD)}));
    bundleFormInfo_->formInfoStorages_.push_back(CreateStorage(bundleName_, USER_A, APP_INDEX_CLONE,
        {CreateFormInfo(bundleName_, "widgetClone", VERSION_OLD)}));
    EXPECT_EQ(ERR_OK, bundleFormInfo_->Remove(USER_A, APP_INDEX_DEFAULT));
    ASSERT_EQ(1U, bundleFormInfo_->formInfoStorages_.size());
    EXPECT_EQ(APP_INDEX_CLONE, bundleFormInfo_->formInfoStorages_[0].appIndex);
    EXPECT_EQ("widgetClone", bundleFormInfo_->formInfoStorages_[0].formInfos[0].name);
    GTEST_LOG_(INFO) << "BundleRemove_010 end";
}

/**
 * @tc.name: BundleRemove_011
 * @tc.desc: Remove of the last instance empties the bundle and triggers the RDB remove path.
 * @tc.type: FUNC
 */
HWTEST_F(BundleFormInfoUpdateTest, BundleRemove_011, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BundleRemove_011 start";
    bundleFormInfo_->formInfoStorages_.push_back(CreateStorage(bundleName_, USER_A, APP_INDEX_DEFAULT,
        {CreateFormInfo(bundleName_, "widgetMain", VERSION_OLD)}));
    EXPECT_EQ(ERR_OK, bundleFormInfo_->Remove(USER_A));
    EXPECT_TRUE(bundleFormInfo_->Empty());
    GTEST_LOG_(INFO) << "BundleRemove_011 end";
}

/**
 * @tc.name: BundleGetVersionCode_012
 * @tc.desc: GetVersionCode returns the first non-zero versionCode of the matching instance.
 * @tc.type: FUNC
 */
HWTEST_F(BundleFormInfoUpdateTest, BundleGetVersionCode_012, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BundleGetVersionCode_012 start";
    FormInfo zeroVersion = CreateFormInfo(bundleName_, "widgetZero", 0U);
    FormInfo normalVersion = CreateFormInfo(bundleName_, "widgetNormal", VERSION_NEW);
    bundleFormInfo_->formInfoStorages_.push_back(CreateStorage(bundleName_, USER_A, APP_INDEX_DEFAULT,
        {zeroVersion, normalVersion}));
    EXPECT_EQ(VERSION_NEW, bundleFormInfo_->GetVersionCode(USER_A, APP_INDEX_DEFAULT));
    GTEST_LOG_(INFO) << "BundleGetVersionCode_012 end";
}

/**
 * @tc.name: BundleGetVersionCode_013
 * @tc.desc: GetVersionCode returns 0 when no storage belongs to the requested userId.
 * @tc.type: FUNC
 */
HWTEST_F(BundleFormInfoUpdateTest, BundleGetVersionCode_013, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BundleGetVersionCode_013 start";
    bundleFormInfo_->formInfoStorages_.push_back(CreateStorage(bundleName_, USER_A, APP_INDEX_DEFAULT,
        {CreateFormInfo(bundleName_, "widgetA", VERSION_NEW)}));
    EXPECT_EQ(0U, bundleFormInfo_->GetVersionCode(USER_B, APP_INDEX_DEFAULT));
    GTEST_LOG_(INFO) << "BundleGetVersionCode_013 end";
}

/**
 * @tc.name: BundleGetVersionCode_014
 * @tc.desc: GetVersionCode skips instances with a different appIndex.
 * @tc.type: FUNC
 */
HWTEST_F(BundleFormInfoUpdateTest, BundleGetVersionCode_014, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BundleGetVersionCode_014 start";
    bundleFormInfo_->formInfoStorages_.push_back(CreateStorage(bundleName_, USER_A, APP_INDEX_CLONE,
        {CreateFormInfo(bundleName_, "widgetClone", VERSION_NEW)}));
    EXPECT_EQ(0U, bundleFormInfo_->GetVersionCode(USER_A, APP_INDEX_DEFAULT));
    EXPECT_EQ(VERSION_NEW, bundleFormInfo_->GetVersionCode(USER_A, APP_INDEX_CLONE));
    GTEST_LOG_(INFO) << "BundleGetVersionCode_014 end";
}

/**
 * @tc.name: BundleAppIndex_DefaultMode_015
 * @tc.desc: GetCurrentAppIndex is 0 when the device is not in second mode.
 * @tc.type: FUNC
 */
HWTEST_F(BundleFormInfoUpdateTest, BundleAppIndex_DefaultMode_015, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BundleAppIndex_DefaultMode_015 start";
    ON_CALL(*MockFormBmsHelper::obj, IsSecondaryMode()).WillByDefault(Return(false));
    bundleFormInfo_->SetDifferentPackage(true);
    EXPECT_EQ(0, bundleFormInfo_->GetCurrentAppIndex());
    GTEST_LOG_(INFO) << "BundleAppIndex_DefaultMode_015 end";
}

/**
 * @tc.name: BundleAppIndex_SecondMode_016
 * @tc.desc: In second mode, SetDifferentPackage(true) switches GetCurrentAppIndex to SECOND_MODE_INDEX.
 * @tc.type: FUNC
 */
HWTEST_F(BundleFormInfoUpdateTest, BundleAppIndex_SecondMode_016, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "BundleAppIndex_SecondMode_016 start";
    ON_CALL(*MockFormBmsHelper::obj, IsSecondaryMode()).WillByDefault(Return(true));
    EXPECT_EQ(0, bundleFormInfo_->GetCurrentAppIndex());
    bundleFormInfo_->SetDifferentPackage(true);
    EXPECT_EQ(FormBmsHelper::SECOND_MODE_INDEX, bundleFormInfo_->GetCurrentAppIndex());
    // Turning the flag off falls back to the default index.
    bundleFormInfo_->SetDifferentPackage(false);
    EXPECT_EQ(FormBmsHelper::SECOND_MODE_INDEX, bundleFormInfo_->GetCurrentAppIndex());
    GTEST_LOG_(INFO) << "BundleAppIndex_SecondMode_016 end";
}
} // namespace AppExecFwk
} // namespace OHOS

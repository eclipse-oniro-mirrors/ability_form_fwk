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

#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include <nlohmann/json.hpp>

#define private public
#include "bms_mgr/form_bms_helper.h"
#include "data_center/form_info/form_info_mgr.h"
#include "data_center/form_info/form_info_helper.h"
#include "data_center/form_info/bundle_form_info.h"
#include "data_center/form_data_mgr.h"
#include "mock_form_bms_helper.h"
#include "mock_form_data_mgr.h"
#include "mock_form_db_cache.h"
#include "mock_form_distributed_mgr.h"
#undef private
#include "form_mgr_errors.h"
#include "ipc_skeleton.h"
#include "inner/mock_form_util.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;
using namespace OHOS::AAFwk;

namespace OHOS {
namespace AppExecFwk {
namespace {
const std::string REMOVE_TEST_BUNDLE = "com.test.infomgr.remove";
const std::string REMOVE_TEST_FORM_NAME = "com.test.infomgr.remove.widget";
constexpr int32_t REMOVE_TEST_USER = 100;
constexpr int32_t APP_INDEX_DEFAULT = 0;

FormInfo BuildRemoveTestFormInfo()
{
    FormInfo formInfo;
    formInfo.bundleName = REMOVE_TEST_BUNDLE;
    formInfo.abilityName = REMOVE_TEST_BUNDLE + ".MainAbility";
    formInfo.moduleName = "entry";
    formInfo.name = REMOVE_TEST_FORM_NAME;
    formInfo.isStatic = true;
    formInfo.updateEnabled = true;
    formInfo.updateDuration = 1;
    formInfo.scheduledUpdateTime = "06:06";
    formInfo.supportDimensions = {1, 2};
    formInfo.defaultDimension = 1;
    return formInfo;
}

FormInfoStorage BuildStorage(int32_t userId, int32_t appIndex)
{
    FormInfoStorage storage;
    storage.userId = userId;
    storage.appIndex = appIndex;
    storage.formInfos.push_back(BuildRemoveTestFormInfo());
    return storage;
}
} // namespace

class FormInfoMgrRemoveAppIndexTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
protected:
    // Insert a bundle with normal (appIndex=0) and/or clone (SECOND_MODE_INDEX) instance storages.
    std::shared_ptr<BundleFormInfo> InsertBundle(const std::vector<FormInfoStorage> &storages);
};

void FormInfoMgrRemoveAppIndexTest::SetUpTestCase(void)
{
    if (MockFormBmsHelper::obj == nullptr) {
        MockFormBmsHelper::obj = std::make_shared<MockFormBmsHelper>();
    }
    if (MockFormDataMgr::obj == nullptr) {
        MockFormDataMgr::obj = std::make_shared<MockFormDataMgr>();
    }
    if (MockFormDbCache::obj == nullptr) {
        MockFormDbCache::obj = std::make_shared<MockFormDbCache>();
    }
    if (MockFormDistributedMgr::obj == nullptr) {
        MockFormDistributedMgr::obj = std::make_shared<MockFormDistributedMgr>();
    }
}

void FormInfoMgrRemoveAppIndexTest::TearDownTestCase(void)
{
    MockFormBmsHelper::obj = nullptr;
    MockFormDataMgr::obj = nullptr;
    MockFormDbCache::obj = nullptr;
    MockFormDistributedMgr::obj = nullptr;
}

void FormInfoMgrRemoveAppIndexTest::SetUp(void)
{
    auto &mgr = FormInfoMgr::GetInstance();
    mgr.Start();
    mgr.bundleFormInfoMap_.clear();
    // Reset singleton reload/dedup state so other fixtures' tests cannot leak in.
    mgr.reloadUserIds_.clear();
    mgr.secondReloadUserIds_.clear();
    mgr.reloadingCtxs_.clear();
    mgr.isSecondaryMode_ = false;
    // Defaults: BMS valid, not second mode, not distributed.
    ON_CALL(*MockFormBmsHelper::obj, IsBundleMgrValid()).WillByDefault(Return(true));
    ON_CALL(*MockFormBmsHelper::obj, IsSecondaryMode()).WillByDefault(Return(false));
    ON_CALL(*MockFormBmsHelper::obj, GetBundleInfoByFlags(_, _, _, _)).WillByDefault(Return(true));
    ON_CALL(*MockFormDistributedMgr::obj, IsBundleDistributed(_, _, _)).WillByDefault(Return(false));
}

void FormInfoMgrRemoveAppIndexTest::TearDown(void)
{}

std::shared_ptr<BundleFormInfo> FormInfoMgrRemoveAppIndexTest::InsertBundle(
    const std::vector<FormInfoStorage> &storages)
{
    auto bundleFormInfo = std::make_shared<BundleFormInfo>(REMOVE_TEST_BUNDLE);
    for (const auto &storage : storages) {
        bundleFormInfo->formInfoStorages_.emplace_back(storage);
    }
    FormInfoMgr::GetInstance().bundleFormInfoMap_[REMOVE_TEST_BUNDLE] = bundleFormInfo;
    return bundleFormInfo;
}

/**
 * @tc.name: FormInfoMgr_Remove_AppIndex_0100
 * @tc.desc: Remove with empty bundleName returns ERR_APPEXECFWK_FORM_INVALID_PARAM.
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoMgrRemoveAppIndexTest, FormInfoMgr_Remove_AppIndex_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormInfoMgr_Remove_AppIndex_0100 start";
    EXPECT_EQ(ERR_APPEXECFWK_FORM_INVALID_PARAM,
        FormInfoMgr::GetInstance().Remove("", REMOVE_TEST_USER));
    EXPECT_EQ(ERR_APPEXECFWK_FORM_INVALID_PARAM,
        FormInfoMgr::GetInstance().Remove("", REMOVE_TEST_USER, FormBmsHelper::SECOND_MODE_INDEX));
    GTEST_LOG_(INFO) << "FormInfoMgr_Remove_AppIndex_0100 end";
}

/**
 * @tc.name: FormInfoMgr_Remove_AppIndex_0200
 * @tc.desc: Remove on a bundle absent from the map returns ERR_OK and does not create entries.
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoMgrRemoveAppIndexTest, FormInfoMgr_Remove_AppIndex_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormInfoMgr_Remove_AppIndex_0200 start";
    EXPECT_EQ(0, static_cast<int>(FormInfoMgr::GetInstance().bundleFormInfoMap_.size()));
    EXPECT_EQ(ERR_OK, FormInfoMgr::GetInstance().Remove(REMOVE_TEST_BUNDLE, REMOVE_TEST_USER));
    EXPECT_EQ(ERR_OK, FormInfoMgr::GetInstance().Remove(
        REMOVE_TEST_BUNDLE, REMOVE_TEST_USER, FormBmsHelper::SECOND_MODE_INDEX));
    EXPECT_EQ(0, static_cast<int>(FormInfoMgr::GetInstance().bundleFormInfoMap_.size()));
    GTEST_LOG_(INFO) << "FormInfoMgr_Remove_AppIndex_0200 end";
}

/**
 * @tc.name: FormInfoMgr_Remove_AppIndex_0300
 * @tc.desc: Remove with default appIndex drops only the (userId, 0) instance; clone instance stays.
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoMgrRemoveAppIndexTest, FormInfoMgr_Remove_AppIndex_0300, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "FormInfoMgr_Remove_AppIndex_0300 start";
    auto bundleFormInfo = InsertBundle({
        BuildStorage(REMOVE_TEST_USER, APP_INDEX_DEFAULT),
        BuildStorage(REMOVE_TEST_USER, FormBmsHelper::SECOND_MODE_INDEX)});

    EXPECT_EQ(ERR_OK, FormInfoMgr::GetInstance().Remove(REMOVE_TEST_BUNDLE, REMOVE_TEST_USER));

    // Clone instance intact, bundle kept in the map (not empty).
    auto it = FormInfoMgr::GetInstance().bundleFormInfoMap_.find(REMOVE_TEST_BUNDLE);
    ASSERT_TRUE(it != FormInfoMgr::GetInstance().bundleFormInfoMap_.end());
    EXPECT_EQ(1, static_cast<int>(it->second->formInfoStorages_.size()));
    EXPECT_EQ(FormBmsHelper::SECOND_MODE_INDEX, it->second->formInfoStorages_[0].appIndex);
    EXPECT_EQ(REMOVE_TEST_USER, it->second->formInfoStorages_[0].userId);
    GTEST_LOG_(INFO) << "FormInfoMgr_Remove_AppIndex_0300 end";
}

/**
 * @tc.name: FormInfoMgr_Remove_AppIndex_0400
 * @tc.desc: Remove with SECOND_MODE_INDEX drops only the clone instance; normal instance stays.
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoMgrRemoveAppIndexTest, FormInfoMgr_Remove_AppIndex_0400, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "FormInfoMgr_Remove_AppIndex_0400 start";
    auto bundleFormInfo = InsertBundle({
        BuildStorage(REMOVE_TEST_USER, APP_INDEX_DEFAULT),
        BuildStorage(REMOVE_TEST_USER, FormBmsHelper::SECOND_MODE_INDEX)});

    EXPECT_EQ(ERR_OK, FormInfoMgr::GetInstance().Remove(
        REMOVE_TEST_BUNDLE, REMOVE_TEST_USER, FormBmsHelper::SECOND_MODE_INDEX));

    auto it = FormInfoMgr::GetInstance().bundleFormInfoMap_.find(REMOVE_TEST_BUNDLE);
    ASSERT_TRUE(it != FormInfoMgr::GetInstance().bundleFormInfoMap_.end());
    ASSERT_EQ(1, static_cast<int>(it->second->formInfoStorages_.size()));
    EXPECT_EQ(APP_INDEX_DEFAULT, it->second->formInfoStorages_[0].appIndex);
    EXPECT_EQ(REMOVE_TEST_USER, it->second->formInfoStorages_[0].userId);
    // Removing again with the same clone appIndex is a no-op on the remaining instance.
    EXPECT_EQ(ERR_OK, FormInfoMgr::GetInstance().Remove(
        REMOVE_TEST_BUNDLE, REMOVE_TEST_USER, FormBmsHelper::SECOND_MODE_INDEX));
    EXPECT_EQ(1, static_cast<int>(it->second->formInfoStorages_.size()));
    GTEST_LOG_(INFO) << "FormInfoMgr_Remove_AppIndex_0400 end";
}

/**
 * @tc.name: FormInfoMgr_Remove_AppIndex_0500
 * @tc.desc: Remove erases the map entry when the last instance is removed.
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoMgrRemoveAppIndexTest, FormInfoMgr_Remove_AppIndex_0500, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormInfoMgr_Remove_AppIndex_0500 start";
    InsertBundle({BuildStorage(REMOVE_TEST_USER, FormBmsHelper::SECOND_MODE_INDEX)});

    EXPECT_EQ(ERR_OK, FormInfoMgr::GetInstance().Remove(
        REMOVE_TEST_BUNDLE, REMOVE_TEST_USER, FormBmsHelper::SECOND_MODE_INDEX));

    EXPECT_EQ(0, static_cast<int>(FormInfoMgr::GetInstance().bundleFormInfoMap_.count(REMOVE_TEST_BUNDLE)));
    GTEST_LOG_(INFO) << "FormInfoMgr_Remove_AppIndex_0500 end";
}

/**
 * @tc.name: FormInfoMgr_GetBundleAppIndex_0100
 * @tc.desc: GetBundleAppIndex returns 0 for a bundle absent from the map.
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoMgrRemoveAppIndexTest, FormInfoMgr_GetBundleAppIndex_0100, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormInfoMgr_GetBundleAppIndex_0100 start";
    EXPECT_EQ(0, FormInfoMgr::GetInstance().GetBundleAppIndex(REMOVE_TEST_BUNDLE));
    GTEST_LOG_(INFO) << "FormInfoMgr_GetBundleAppIndex_0100 end";
}

/**
 * @tc.name: FormInfoMgr_GetBundleAppIndex_0200
 * @tc.desc: GetBundleAppIndex returns SECOND_MODE_INDEX only in second mode with different package.
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoMgrRemoveAppIndexTest, FormInfoMgr_GetBundleAppIndex_0200, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "FormInfoMgr_GetBundleAppIndex_0200 start";
    auto bundleFormInfo = InsertBundle({BuildStorage(REMOVE_TEST_USER, APP_INDEX_DEFAULT)});
    // Second mode off: different-package flag is not even kept.
    ON_CALL(*MockFormBmsHelper::obj, IsSecondaryMode()).WillByDefault(Return(false));
    bundleFormInfo->SetDifferentPackage(true);
    EXPECT_EQ(APP_INDEX_DEFAULT, FormInfoMgr::GetInstance().GetBundleAppIndex(REMOVE_TEST_BUNDLE));

    // Second mode on: flag sticks and GetCurrentAppIndex reports the clone appIndex.
    ON_CALL(*MockFormBmsHelper::obj, IsSecondaryMode()).WillByDefault(Return(true));
    bundleFormInfo->SetDifferentPackage(true);
    EXPECT_EQ(FormBmsHelper::SECOND_MODE_INDEX, FormInfoMgr::GetInstance().GetBundleAppIndex(REMOVE_TEST_BUNDLE));
    GTEST_LOG_(INFO) << "FormInfoMgr_GetBundleAppIndex_0200 end";
}

/**
 * @tc.name: FormInfoMgr_UpdateBundleAppIndex_0100
 * @tc.desc: UpdateBundleAppIndex flags mapped clone bundles and skips unmapped ones.
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoMgrRemoveAppIndexTest, FormInfoMgr_UpdateBundleAppIndex_0100, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "FormInfoMgr_UpdateBundleAppIndex_0100 start";
    const std::string normalBundle = "com.test.infomgr.update.normal";
    const std::string cloneBundle = "com.test.infomgr.update.clone";
    auto normalPtr = std::make_shared<BundleFormInfo>(normalBundle);
    normalPtr->formInfoStorages_.emplace_back(BuildStorage(REMOVE_TEST_USER, APP_INDEX_DEFAULT));
    auto clonePtr = std::make_shared<BundleFormInfo>(cloneBundle);
    clonePtr->formInfoStorages_.emplace_back(BuildStorage(REMOVE_TEST_USER, APP_INDEX_DEFAULT));
    FormInfoMgr::GetInstance().bundleFormInfoMap_[normalBundle] = normalPtr;
    FormInfoMgr::GetInstance().bundleFormInfoMap_[cloneBundle] = clonePtr;
    ON_CALL(*MockFormBmsHelper::obj, IsSecondaryMode()).WillByDefault(Return(true));

    // cloneBundle mapped to SECOND_MODE_INDEX, normalBundle mapped to 0, absent bundle ignored.
    std::unordered_map<std::string, std::pair<int32_t, std::uint32_t>> bundleVersionMap = {
        {normalBundle, {APP_INDEX_DEFAULT, 1}},
        {cloneBundle, {FormBmsHelper::SECOND_MODE_INDEX, 1}},
        {"com.test.infomgr.update.absent", {FormBmsHelper::SECOND_MODE_INDEX, 1}}};
    FormInfoMgr::GetInstance().UpdateBundleAppIndex(bundleVersionMap);

    EXPECT_EQ(APP_INDEX_DEFAULT, FormInfoMgr::GetInstance().GetBundleAppIndex(normalBundle));
    EXPECT_EQ(FormBmsHelper::SECOND_MODE_INDEX, FormInfoMgr::GetInstance().GetBundleAppIndex(cloneBundle));
    // Absent bundle still resolves to 0 without side effects.
    EXPECT_EQ(0, FormInfoMgr::GetInstance().GetBundleAppIndex("com.test.infomgr.update.absent"));
    GTEST_LOG_(INFO) << "FormInfoMgr_UpdateBundleAppIndex_0100 end";
}

/**
 * @tc.name: FormInfoMgr_MergeBundleBatch_AppIndex_0100
 * @tc.desc: MergeBundleBatch creates a clone-instance bundle with the different-package flag.
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoMgrRemoveAppIndexTest, FormInfoMgr_MergeBundleBatch_AppIndex_0100, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "FormInfoMgr_MergeBundleBatch_AppIndex_0100 start";
    ON_CALL(*MockFormBmsHelper::obj, IsSecondaryMode()).WillByDefault(Return(true));
    std::unordered_map<std::string, FormInfoByAppIndex> formInfosMap = {
        {REMOVE_TEST_BUNDLE, {FormBmsHelper::SECOND_MODE_INDEX, {BuildRemoveTestFormInfo()}}}};
    std::vector<std::pair<std::string, std::string>> dirtyStorages;
    std::vector<std::string> removedStorages;

    FormInfoMgr::GetInstance().MergeBundleBatch(formInfosMap, REMOVE_TEST_USER, dirtyStorages, removedStorages);

    ASSERT_EQ(1, static_cast<int>(FormInfoMgr::GetInstance().bundleFormInfoMap_.count(REMOVE_TEST_BUNDLE)));
    EXPECT_EQ(FormBmsHelper::SECOND_MODE_INDEX,
        FormInfoMgr::GetInstance().GetBundleAppIndex(REMOVE_TEST_BUNDLE));
    ASSERT_EQ(1, static_cast<int>(dirtyStorages.size()));
    EXPECT_EQ(REMOVE_TEST_BUNDLE, dirtyStorages[0].first);
    EXPECT_EQ(0, static_cast<int>(removedStorages.size()));
    // Serialized storage records the clone appIndex.
    auto jsonObject = nlohmann::json::parse(dirtyStorages[0].second, nullptr, false);
    ASSERT_FALSE(jsonObject.is_discarded());
    ASSERT_TRUE(jsonObject.is_array());
    ASSERT_EQ(1, static_cast<int>(jsonObject.size()));
    EXPECT_EQ(FormBmsHelper::SECOND_MODE_INDEX, jsonObject[0].at("appIndex").get<int32_t>());
    EXPECT_EQ(REMOVE_TEST_USER, jsonObject[0].at("userId").get<int32_t>());
    GTEST_LOG_(INFO) << "FormInfoMgr_MergeBundleBatch_AppIndex_0100 end";
}

/**
 * @tc.name: FormInfoMgr_MergeBundleBatch_AppIndex_0200
 * @tc.desc: MergeBundleBatch updates an existing bundle (no duplicate entry) and skips empty bundleName.
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoMgrRemoveAppIndexTest, FormInfoMgr_MergeBundleBatch_AppIndex_0200, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormInfoMgr_MergeBundleBatch_AppIndex_0200 start";
    auto bundleFormInfo = InsertBundle({
        BuildStorage(REMOVE_TEST_USER, APP_INDEX_DEFAULT),
        BuildStorage(REMOVE_TEST_USER, FormBmsHelper::SECOND_MODE_INDEX)});
    std::unordered_map<std::string, FormInfoByAppIndex> formInfosMap = {
        {"", {APP_INDEX_DEFAULT, {BuildRemoveTestFormInfo()}}}, // skipped: empty bundleName
        {REMOVE_TEST_BUNDLE, {FormBmsHelper::SECOND_MODE_INDEX, {BuildRemoveTestFormInfo()}}}};
    std::vector<std::pair<std::string, std::string>> dirtyStorages;
    std::vector<std::string> removedStorages;

    FormInfoMgr::GetInstance().MergeBundleBatch(formInfosMap, REMOVE_TEST_USER, dirtyStorages, removedStorages);

    ASSERT_EQ(1, static_cast<int>(FormInfoMgr::GetInstance().bundleFormInfoMap_.size()));
    auto it = FormInfoMgr::GetInstance().bundleFormInfoMap_.find(REMOVE_TEST_BUNDLE);
    ASSERT_TRUE(it != FormInfoMgr::GetInstance().bundleFormInfoMap_.end());
    EXPECT_EQ(bundleFormInfo, it->second); // reused, not duplicated
    ASSERT_EQ(1, static_cast<int>(dirtyStorages.size()));
    EXPECT_EQ(REMOVE_TEST_BUNDLE, dirtyStorages[0].first);
    EXPECT_EQ(0, static_cast<int>(removedStorages.size()));
    GTEST_LOG_(INFO) << "FormInfoMgr_MergeBundleBatch_AppIndex_0200 end";
}

/**
 * @tc.name: FormInfoMgr_MergeBundleBatch_AppIndex_0300
 * @tc.desc: MergeBundleBatch with empty formInfos drops the only matching instance into removedStorages.
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoMgrRemoveAppIndexTest, FormInfoMgr_MergeBundleBatch_AppIndex_0300, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "FormInfoMgr_MergeBundleBatch_AppIndex_0300 start";
    auto bundleFormInfo = InsertBundle({BuildStorage(REMOVE_TEST_USER, FormBmsHelper::SECOND_MODE_INDEX)});
    // Empty form infos for the clone appIndex: the only instance is dropped, storage must be removed.
    std::unordered_map<std::string, FormInfoByAppIndex> formInfosMap = {
        {REMOVE_TEST_BUNDLE, {FormBmsHelper::SECOND_MODE_INDEX, {}}}};
    std::vector<std::pair<std::string, std::string>> dirtyStorages;
    std::vector<std::string> removedStorages;

    FormInfoMgr::GetInstance().MergeBundleBatch(formInfosMap, REMOVE_TEST_USER, dirtyStorages, removedStorages);

    EXPECT_TRUE(bundleFormInfo->formInfoStorages_.empty());
    ASSERT_EQ(1, static_cast<int>(removedStorages.size()));
    EXPECT_EQ(REMOVE_TEST_BUNDLE, removedStorages[0]);
    EXPECT_EQ(0, static_cast<int>(dirtyStorages.size()));
    // The emptied bundle stays in the map; reclamation is RemoveUninstalledBundles/user removal's job.
    EXPECT_EQ(1, static_cast<int>(FormInfoMgr::GetInstance().bundleFormInfoMap_.count(REMOVE_TEST_BUNDLE)));
    GTEST_LOG_(INFO) << "FormInfoMgr_MergeBundleBatch_AppIndex_0300 end";
}

}  // namespace AppExecFwk
}  // namespace OHOS

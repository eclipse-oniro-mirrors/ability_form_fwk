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

#include "bms_mgr/form_bms_helper.h"
#include "data_center/form_info/form_info_helper.h"
#include "data_center/form_data_mgr.h"
#include "feature/bundle_distributed/form_distributed_mgr.h"
#include "mock_form_bms_helper.h"
#include "mock_form_data_mgr.h"
#include "mock_form_distributed_mgr.h"
#include "form_mgr_errors.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace AppExecFwk {
namespace {
const std::string BUNDLE_NAME = "com.example.appindex";
const std::string MODULE_NAME = "entry";
const int32_t USER_ID = 100;
constexpr int32_t SECOND_MODE_INDEX = 10000;  // equals FormBmsHelper::SECOND_MODE_INDEX

// Build a minimal BundleInfo whose hapModuleInfos is non-empty so the
// load loop does not `continue`, with no ability/extension infos so both the
// FA and Stage loaders run without touching IPC-bound resources.
BundleInfo MakeBundleInfo(int32_t appIndex)
{
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.appIndex = appIndex;
    HapModuleInfo hapModuleInfo;
    hapModuleInfo.moduleName = MODULE_NAME;
    bundleInfo.hapModuleInfos.emplace_back(hapModuleInfo);
    return bundleInfo;
}
}  // namespace

class FormInfoHelperAppIndexTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void FormInfoHelperAppIndexTest::SetUpTestCase(void)
{
    MockFormBmsHelper::obj = std::make_shared<MockFormBmsHelper>();
    MockFormDataMgr::obj = std::make_shared<MockFormDataMgr>();
    MockFormDistributedMgr::obj = std::make_shared<MockFormDistributedMgr>();
}

void FormInfoHelperAppIndexTest::TearDownTestCase(void)
{
    MockFormBmsHelper::obj = nullptr;
    MockFormDataMgr::obj = nullptr;
    MockFormDistributedMgr::obj = nullptr;
}

void FormInfoHelperAppIndexTest::SetUp(void)
{
    ON_CALL(*MockFormBmsHelper::obj, IsBundleMgrValid()).WillByDefault(Return(true));
    // LoadStageFormConfigInfo ends with UpdateFormInfoByAppServicesCapability;
    // capability keys must return a stable empty string by reference.
    static const std::string emptyKey;
    ON_CALL(*MockFormDataMgr::obj, GetTransparencyFormCapabilityKey()).WillByDefault(ReturnRef(emptyKey));
    ON_CALL(*MockFormDataMgr::obj, GetFormStandbyCapabilityKey()).WillByDefault(ReturnRef(emptyKey));
    ON_CALL(*MockFormBmsHelper::obj, GetFormsInfoByModule(_, _, _)).WillByDefault(Return(false));
}

void FormInfoHelperAppIndexTest::TearDown(void) {}

/**
 * @tc.name: FormInfoHelper_LoadFormConfigInfoByBundleNames_InvalidParam_0100
 * @tc.desc: empty bundleNames returns ERR_APPEXECFWK_FORM_INVALID_PARAM and leaves map empty
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoHelperAppIndexTest, FormInfoHelper_LoadFormConfigInfoByBundleNames_InvalidParam_0100,
    TestSize.Level1)
{
    std::unordered_map<std::string, FormInfoByAppIndex> formInfosMap;
    EXPECT_EQ(ERR_APPEXECFWK_FORM_INVALID_PARAM,
        FormInfoHelper::LoadFormConfigInfoByBundleNames({}, USER_ID, formInfosMap));
    EXPECT_TRUE(formInfosMap.empty());
}

/**
 * @tc.name: FormInfoHelper_LoadFormConfigInfoByBundleNames_BmsInvalid_0100
 * @tc.desc: BMS unavailable returns ERR_APPEXECFWK_FORM_GET_BMS_FAILED and leaves map empty
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoHelperAppIndexTest, FormInfoHelper_LoadFormConfigInfoByBundleNames_BmsInvalid_0100, TestSize.Level1)
{
    // ON_CALL override (no cardinality), robust against extra validity checks.
    ON_CALL(*MockFormBmsHelper::obj, IsBundleMgrValid()).WillByDefault(Return(false));
    std::unordered_map<std::string, FormInfoByAppIndex> formInfosMap;
    std::vector<std::string> bundleNames = {BUNDLE_NAME};
    EXPECT_EQ(ERR_APPEXECFWK_FORM_GET_BMS_FAILED,
        FormInfoHelper::LoadFormConfigInfoByBundleNames(bundleNames, USER_ID, formInfosMap));
    EXPECT_TRUE(formInfosMap.empty());
}

/**
 * @tc.name: FormInfoHelper_LoadFormConfigInfoByBundleNames_BatchFailed_0100
 * @tc.desc: BatchGetBundleInfo failure returns ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED and leaves map empty
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoHelperAppIndexTest, FormInfoHelper_LoadFormConfigInfoByBundleNames_BatchFailed_0100, TestSize.Level1)
{
    // AtLeast(1): tolerate retries/extra calls; any non-OK result maps to the same error.
    EXPECT_CALL(*MockFormBmsHelper::obj, BatchGetBundleInfo(_, _, _, _))
        .Times(AtLeast(1))
        .WillRepeatedly(Return(ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED));
    std::unordered_map<std::string, FormInfoByAppIndex> formInfosMap;
    std::vector<std::string> bundleNames = {BUNDLE_NAME};
    EXPECT_EQ(ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED,
        FormInfoHelper::LoadFormConfigInfoByBundleNames(bundleNames, USER_ID, formInfosMap));
    EXPECT_TRUE(formInfosMap.empty());
}

/**
 * @tc.name: FormInfoHelper_LoadFormConfigInfoByBundleNames_AppIndex_0100
 * @tc.desc: appIndex below SECOND_MODE_INDEX is normalized to 0 in the map value pair
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoHelperAppIndexTest, FormInfoHelper_LoadFormConfigInfoByBundleNames_AppIndex_0100, TestSize.Level1)
{
    BundleInfo bundleInfo = MakeBundleInfo(0);
    EXPECT_CALL(*MockFormBmsHelper::obj, BatchGetBundleInfo(_, _, _, _))
        .WillOnce(DoAll(SetArgReferee<2>(std::vector<BundleInfo>{bundleInfo}), Return(ERR_OK)));
    std::unordered_map<std::string, FormInfoByAppIndex> formInfosMap;
    std::vector<std::string> bundleNames = {BUNDLE_NAME};
    EXPECT_EQ(ERR_OK, FormInfoHelper::LoadFormConfigInfoByBundleNames(bundleNames, USER_ID, formInfosMap));
    ASSERT_EQ(1, static_cast<int>(formInfosMap.size()));
    auto it = formInfosMap.find(BUNDLE_NAME);
    ASSERT_TRUE(it != formInfosMap.end());
    EXPECT_EQ(0, it->second.first);
    EXPECT_TRUE(it->second.second.empty());
}

/**
 * @tc.name: FormInfoHelper_LoadFormConfigInfoByBundleNames_AppIndex_0200
 * @tc.desc: boundary appIndex = SECOND_MODE_INDEX - 1 still normalized to 0
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoHelperAppIndexTest, FormInfoHelper_LoadFormConfigInfoByBundleNames_AppIndex_0200, TestSize.Level1)
{
    BundleInfo bundleInfo = MakeBundleInfo(SECOND_MODE_INDEX - 1);
    EXPECT_CALL(*MockFormBmsHelper::obj, BatchGetBundleInfo(_, _, _, _))
        .WillOnce(DoAll(SetArgReferee<2>(std::vector<BundleInfo>{bundleInfo}), Return(ERR_OK)));
    std::unordered_map<std::string, FormInfoByAppIndex> formInfosMap;
    std::vector<std::string> bundleNames = {BUNDLE_NAME};
    EXPECT_EQ(ERR_OK, FormInfoHelper::LoadFormConfigInfoByBundleNames(bundleNames, USER_ID, formInfosMap));
    auto it = formInfosMap.find(BUNDLE_NAME);
    ASSERT_TRUE(it != formInfosMap.end());
    EXPECT_EQ(0, it->second.first);
}

/**
 * @tc.name: FormInfoHelper_LoadFormConfigInfoByBundleNames_AppIndex_0300
 * @tc.desc: boundary appIndex = SECOND_MODE_INDEX maps to SECOND_MODE_INDEX (second mode)
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoHelperAppIndexTest, FormInfoHelper_LoadFormConfigInfoByBundleNames_AppIndex_0300, TestSize.Level1)
{
    BundleInfo bundleInfo = MakeBundleInfo(SECOND_MODE_INDEX);
    EXPECT_CALL(*MockFormBmsHelper::obj, BatchGetBundleInfo(_, _, _, _))
        .WillOnce(DoAll(SetArgReferee<2>(std::vector<BundleInfo>{bundleInfo}), Return(ERR_OK)));
    std::unordered_map<std::string, FormInfoByAppIndex> formInfosMap;
    std::vector<std::string> bundleNames = {BUNDLE_NAME};
    EXPECT_EQ(ERR_OK, FormInfoHelper::LoadFormConfigInfoByBundleNames(bundleNames, USER_ID, formInfosMap));
    auto it = formInfosMap.find(BUNDLE_NAME);
    ASSERT_TRUE(it != formInfosMap.end());
    EXPECT_EQ(SECOND_MODE_INDEX, it->second.first);
}

/**
 * @tc.name: FormInfoHelper_LoadFormConfigInfoByBundleNames_AppIndex_0400
 * @tc.desc: appIndex above SECOND_MODE_INDEX is clamped to SECOND_MODE_INDEX, not the raw appIndex
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoHelperAppIndexTest, FormInfoHelper_LoadFormConfigInfoByBundleNames_AppIndex_0400, TestSize.Level1)
{
    BundleInfo bundleInfo = MakeBundleInfo(SECOND_MODE_INDEX + 5);
    EXPECT_CALL(*MockFormBmsHelper::obj, BatchGetBundleInfo(_, _, _, _))
        .WillOnce(DoAll(SetArgReferee<2>(std::vector<BundleInfo>{bundleInfo}), Return(ERR_OK)));
    std::unordered_map<std::string, FormInfoByAppIndex> formInfosMap;
    std::vector<std::string> bundleNames = {BUNDLE_NAME};
    EXPECT_EQ(ERR_OK, FormInfoHelper::LoadFormConfigInfoByBundleNames(bundleNames, USER_ID, formInfosMap));
    auto it = formInfosMap.find(BUNDLE_NAME);
    ASSERT_TRUE(it != formInfosMap.end());
    EXPECT_EQ(SECOND_MODE_INDEX, it->second.first);
    EXPECT_NE(SECOND_MODE_INDEX + 5, it->second.first);
}

/**
 * @tc.name: FormInfoHelper_LoadFormConfigInfoByBundleNames_AppIndex_0500
 * @tc.desc: bundle with empty hapModuleInfos is skipped and does not appear in the map
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoHelperAppIndexTest, FormInfoHelper_LoadFormConfigInfoByBundleNames_SkipEmptyModules_0100,
    TestSize.Level1)
{
    BundleInfo bundleInfo = MakeBundleInfo(0);
    bundleInfo.hapModuleInfos.clear();
    EXPECT_CALL(*MockFormBmsHelper::obj, BatchGetBundleInfo(_, _, _, _))
        .WillOnce(DoAll(SetArgReferee<2>(std::vector<BundleInfo>{bundleInfo}), Return(ERR_OK)));
    std::unordered_map<std::string, FormInfoByAppIndex> formInfosMap;
    std::vector<std::string> bundleNames = {BUNDLE_NAME};
    EXPECT_EQ(ERR_OK, FormInfoHelper::LoadFormConfigInfoByBundleNames(bundleNames, USER_ID, formInfosMap));
    EXPECT_TRUE(formInfosMap.empty());
}

/**
 * @tc.name: FormInfoHelper_SetDistributedBundleStatus_AppIndex_0100
 * @tc.desc: LoadStageFormConfigInfo forwards bundleInfo.appIndex to
 *           FormDistributedMgr::SetBundleDistributedStatus with the new appIndex parameter
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoHelperAppIndexTest, FormInfoHelper_SetDistributedBundleStatus_AppIndex_0100, TestSize.Level1)
{
    BundleInfo bundleInfo = MakeBundleInfo(SECOND_MODE_INDEX);
    HapModuleInfo &hapModuleInfo = bundleInfo.hapModuleInfos[0];
    ExtensionAbilityInfo extensionInfo;
    extensionInfo.type = ExtensionAbilityType::FORM;
    extensionInfo.bundleName = BUNDLE_NAME;
    // Empty metadata: SetDistributedBundleStatus runs before profile fetch, so the
    // distributed-status call is verified even though profile loading is skipped.
    hapModuleInfo.extensionInfos.emplace_back(extensionInfo);

    DistributedModule capturedModule;
    int32_t capturedAppIndex = -1;
    std::string capturedBundleName;
    bool capturedIsDistributed = true;
    EXPECT_CALL(*MockFormDistributedMgr::obj, SetBundleDistributedStatus(_, false, _, _))
        .WillOnce(Invoke([&](const std::string &bundleName, bool isDistributed,
                          const DistributedModule &distributedModule, int32_t appIndex) {
            capturedBundleName = bundleName;
            capturedIsDistributed = isDistributed;
            capturedModule = distributedModule;
            capturedAppIndex = appIndex;
        }));
    std::vector<FormInfo> formInfos;
    EXPECT_EQ(ERR_OK, FormInfoHelper::LoadStageFormConfigInfo(bundleInfo, formInfos, USER_ID));
    EXPECT_EQ(BUNDLE_NAME, capturedBundleName);
    EXPECT_FALSE(capturedIsDistributed);
    EXPECT_EQ(SECOND_MODE_INDEX, capturedAppIndex);
    EXPECT_EQ(USER_ID, capturedModule.userId);
}

/**
 * @tc.name: FormInfoHelper_SetDistributedBundleStatus_AppIndex_0200
 * @tc.desc: main-instance bundle (appIndex = 0) keeps appIndex 0 in the forwarded call
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoHelperAppIndexTest, FormInfoHelper_SetDistributedBundleStatus_AppIndex_0200, TestSize.Level1)
{
    BundleInfo bundleInfo = MakeBundleInfo(0);
    HapModuleInfo &hapModuleInfo = bundleInfo.hapModuleInfos[0];
    ExtensionAbilityInfo extensionInfo;
    extensionInfo.type = ExtensionAbilityType::FORM;
    extensionInfo.bundleName = BUNDLE_NAME;
    hapModuleInfo.extensionInfos.emplace_back(extensionInfo);

    int32_t capturedAppIndex = -1;
    EXPECT_CALL(*MockFormDistributedMgr::obj, SetBundleDistributedStatus(_, _, _, _))
        .WillOnce(Invoke([&](const std::string &, bool, const DistributedModule &, int32_t appIndex) {
            capturedAppIndex = appIndex;
        }));
    std::vector<FormInfo> formInfos;
    EXPECT_EQ(ERR_OK, FormInfoHelper::LoadStageFormConfigInfo(bundleInfo, formInfos, USER_ID));
    EXPECT_EQ(0, capturedAppIndex);
}
}  // namespace AppExecFwk
}  // namespace OHOS

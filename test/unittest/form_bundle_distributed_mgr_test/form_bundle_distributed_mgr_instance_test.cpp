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
#include "feature/bundle_distributed/form_distributed_mgr.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;
namespace {
const std::string BUNDLE_NAME = "com.example.instance";
const std::string ENTRY_MODULE = "entry";
const std::string UI_MODULE_MAIN = "uiMain";
const std::string UI_MODULE_CLONE = "uiClone";
constexpr int32_t USER_ID = 100;
constexpr int32_t USER_ID_OTHER = 101;
constexpr int32_t APP_INDEX_MAIN = 0;
constexpr int32_t APP_INDEX_CLONE = 1;
constexpr int32_t APP_INDEX_CLONE_OTHER = 2;
}

class FormBundleDistributedMgrInstanceTest : public testing::Test {
public:
    void SetUp() override;
    void TearDown() override;
    FormDistributedMgr& bundleDistributedMgr_ = FormDistributedMgr::GetInstance();

    DistributedModule MakeModule(int32_t userId, const std::string &uiModule);
    void CleanRecord(const std::string &bundleName, int32_t userId, int32_t appIndex);
};

DistributedModule FormBundleDistributedMgrInstanceTest::MakeModule(int32_t userId, const std::string &uiModule)
{
    DistributedModule module;
    module.userId = userId;
    module.entryModule = ENTRY_MODULE;
    module.uiModule = uiModule;
    module.extraValue = "extra";
    return module;
}

void FormBundleDistributedMgrInstanceTest::CleanRecord(
    const std::string &bundleName, int32_t userId, int32_t appIndex)
{
    DistributedModule module;
    module.userId = userId;
    bundleDistributedMgr_.SetBundleDistributedStatus(bundleName, false, module, appIndex);
}

void FormBundleDistributedMgrInstanceTest::SetUp() {}

void FormBundleDistributedMgrInstanceTest::TearDown()
{
    // Remove every record created by these cases to keep the singleton map clean.
    CleanRecord(BUNDLE_NAME, USER_ID, APP_INDEX_MAIN);
    CleanRecord(BUNDLE_NAME, USER_ID, APP_INDEX_CLONE);
    CleanRecord(BUNDLE_NAME, USER_ID, APP_INDEX_CLONE_OTHER);
    CleanRecord(BUNDLE_NAME, USER_ID_OTHER, APP_INDEX_CLONE);
}

/**
 * @tc.name: bundleDistributedInstance_001
 * @tc.desc: appIndex keeps records of the same bundleName+userId apart.
 * @tc.type: FUNC
 */
HWTEST_F(FormBundleDistributedMgrInstanceTest, bundleDistributedInstance_001, TestSize.Level1)
{
    bundleDistributedMgr_.SetBundleDistributedStatus(
        BUNDLE_NAME, true, MakeModule(USER_ID, UI_MODULE_MAIN), APP_INDEX_MAIN);
    bundleDistributedMgr_.SetBundleDistributedStatus(
        BUNDLE_NAME, true, MakeModule(USER_ID, UI_MODULE_CLONE), APP_INDEX_CLONE);

    EXPECT_TRUE(bundleDistributedMgr_.IsBundleDistributed(BUNDLE_NAME, USER_ID, APP_INDEX_MAIN));
    EXPECT_TRUE(bundleDistributedMgr_.IsBundleDistributed(BUNDLE_NAME, USER_ID, APP_INDEX_CLONE));
    // Another appIndex has its own record space.
    EXPECT_FALSE(bundleDistributedMgr_.IsBundleDistributed(BUNDLE_NAME, USER_ID, APP_INDEX_CLONE_OTHER));
}

/**
 * @tc.name: bundleDistributedInstance_002
 * @tc.desc: main instance keeps the legacy key: default appIndex equals explicit 0.
 * @tc.type: FUNC
 */
HWTEST_F(FormBundleDistributedMgrInstanceTest, bundleDistributedInstance_002, TestSize.Level1)
{
    // Written without appIndex (default 0) ...
    bundleDistributedMgr_.SetBundleDistributedStatus(BUNDLE_NAME, true, MakeModule(USER_ID, UI_MODULE_MAIN));
    // ... readable with explicit appIndex 0, same legacy key.
    EXPECT_TRUE(bundleDistributedMgr_.IsBundleDistributed(BUNDLE_NAME, USER_ID, APP_INDEX_MAIN));
    EXPECT_EQ(bundleDistributedMgr_.GetUiModuleName(BUNDLE_NAME, USER_ID, APP_INDEX_MAIN), UI_MODULE_MAIN);

    // Erasing with explicit 0 removes the record written by the default call.
    bundleDistributedMgr_.SetBundleDistributedStatus(
        BUNDLE_NAME, false, MakeModule(USER_ID, ""), APP_INDEX_MAIN);
    EXPECT_FALSE(bundleDistributedMgr_.IsBundleDistributed(BUNDLE_NAME, USER_ID));
}

/**
 * @tc.name: bundleDistributedInstance_003
 * @tc.desc: GetUiModuleName returns the uiModule of the exact appIndex record.
 * @tc.type: FUNC
 */
HWTEST_F(FormBundleDistributedMgrInstanceTest, bundleDistributedInstance_003, TestSize.Level1)
{
    bundleDistributedMgr_.SetBundleDistributedStatus(
        BUNDLE_NAME, true, MakeModule(USER_ID, UI_MODULE_MAIN), APP_INDEX_MAIN);
    bundleDistributedMgr_.SetBundleDistributedStatus(
        BUNDLE_NAME, true, MakeModule(USER_ID, UI_MODULE_CLONE), APP_INDEX_CLONE);

    EXPECT_EQ(bundleDistributedMgr_.GetUiModuleName(BUNDLE_NAME, USER_ID, APP_INDEX_MAIN), UI_MODULE_MAIN);
    EXPECT_EQ(bundleDistributedMgr_.GetUiModuleName(BUNDLE_NAME, USER_ID, APP_INDEX_CLONE), UI_MODULE_CLONE);
    EXPECT_EQ(bundleDistributedMgr_.GetUiModuleName(BUNDLE_NAME, USER_ID, APP_INDEX_CLONE_OTHER), "");
    // No appIndex (default 0) must not read the clone record.
    EXPECT_EQ(bundleDistributedMgr_.GetUiModuleName(BUNDLE_NAME, USER_ID), UI_MODULE_MAIN);
}

/**
 * @tc.name: bundleDistributedInstance_004
 * @tc.desc: invalid parameters are rejected by every changed API.
 * @tc.type: FUNC
 */
HWTEST_F(FormBundleDistributedMgrInstanceTest, bundleDistributedInstance_004, TestSize.Level1)
{
    const int32_t invalidUserId = -1;
    EXPECT_FALSE(bundleDistributedMgr_.IsBundleDistributed("", USER_ID, APP_INDEX_CLONE));
    EXPECT_FALSE(bundleDistributedMgr_.IsBundleDistributed(BUNDLE_NAME, invalidUserId, APP_INDEX_CLONE));
    EXPECT_EQ(bundleDistributedMgr_.GetUiModuleName("", USER_ID, APP_INDEX_CLONE), "");
    EXPECT_EQ(bundleDistributedMgr_.GetUiModuleName(BUNDLE_NAME, invalidUserId, APP_INDEX_CLONE), "");

    // Empty bundleName is rejected by Set, no record is created for any key.
    bundleDistributedMgr_.SetBundleDistributedStatus("", true, MakeModule(USER_ID, UI_MODULE_CLONE), APP_INDEX_CLONE);
    EXPECT_FALSE(bundleDistributedMgr_.IsBundleDistributed(BUNDLE_NAME, USER_ID, APP_INDEX_CLONE));

    // Invalid userId in the module is not persisted even when isDistributed is true.
    bundleDistributedMgr_.SetBundleDistributedStatus(
        BUNDLE_NAME, true, MakeModule(invalidUserId, UI_MODULE_CLONE), APP_INDEX_CLONE);
    EXPECT_FALSE(bundleDistributedMgr_.IsBundleDistributed(BUNDLE_NAME, invalidUserId, APP_INDEX_CLONE));
}

/**
 * @tc.name: bundleDistributedInstance_005
 * @tc.desc: erase of one appIndex record leaves the other records untouched.
 * @tc.type: FUNC
 */
HWTEST_F(FormBundleDistributedMgrInstanceTest, bundleDistributedInstance_005, TestSize.Level1)
{
    bundleDistributedMgr_.SetBundleDistributedStatus(
        BUNDLE_NAME, true, MakeModule(USER_ID, UI_MODULE_MAIN), APP_INDEX_MAIN);
    bundleDistributedMgr_.SetBundleDistributedStatus(
        BUNDLE_NAME, true, MakeModule(USER_ID, UI_MODULE_CLONE), APP_INDEX_CLONE);
    bundleDistributedMgr_.SetBundleDistributedStatus(
        BUNDLE_NAME, true, MakeModule(USER_ID_OTHER, UI_MODULE_CLONE), APP_INDEX_CLONE);

    // Remove only the clone record of USER_ID.
    bundleDistributedMgr_.SetBundleDistributedStatus(
        BUNDLE_NAME, false, MakeModule(USER_ID, ""), APP_INDEX_CLONE);
    EXPECT_FALSE(bundleDistributedMgr_.IsBundleDistributed(BUNDLE_NAME, USER_ID, APP_INDEX_CLONE));
    EXPECT_EQ(bundleDistributedMgr_.GetUiModuleName(BUNDLE_NAME, USER_ID, APP_INDEX_CLONE), "");
    // Main instance record of the same user survives.
    EXPECT_TRUE(bundleDistributedMgr_.IsBundleDistributed(BUNDLE_NAME, USER_ID, APP_INDEX_MAIN));
    // Clone record of another user survives.
    EXPECT_TRUE(bundleDistributedMgr_.IsBundleDistributed(BUNDLE_NAME, USER_ID_OTHER, APP_INDEX_CLONE));

    // Erasing a non-existent clone key does not throw and changes nothing.
    bundleDistributedMgr_.SetBundleDistributedStatus(
        BUNDLE_NAME, false, MakeModule(USER_ID, ""), APP_INDEX_CLONE);
    EXPECT_TRUE(bundleDistributedMgr_.IsBundleDistributed(BUNDLE_NAME, USER_ID_OTHER, APP_INDEX_CLONE));
}

/**
 * @tc.name: bundleDistributedInstance_006
 * @tc.desc: records of the same user across two appIndexes are updated independently.
 * @tc.type: FUNC
 */
HWTEST_F(FormBundleDistributedMgrInstanceTest, bundleDistributedInstance_006, TestSize.Level1)
{
    bundleDistributedMgr_.SetBundleDistributedStatus(
        BUNDLE_NAME, true, MakeModule(USER_ID, UI_MODULE_CLONE), APP_INDEX_CLONE);
    // Overwrite the same clone key with a different module.
    const std::string updatedModule = "uiCloneUpdated";
    bundleDistributedMgr_.SetBundleDistributedStatus(
        BUNDLE_NAME, true, MakeModule(USER_ID, updatedModule), APP_INDEX_CLONE);
    EXPECT_EQ(bundleDistributedMgr_.GetUiModuleName(BUNDLE_NAME, USER_ID, APP_INDEX_CLONE), updatedModule);
    // Main instance was never written.
    EXPECT_FALSE(bundleDistributedMgr_.IsBundleDistributed(BUNDLE_NAME, USER_ID, APP_INDEX_MAIN));
}

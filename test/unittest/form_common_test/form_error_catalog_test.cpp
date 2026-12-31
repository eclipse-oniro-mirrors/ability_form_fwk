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

#include "form_error_catalog.h"
#include "form_mgr_errors.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;

namespace {

class FmsFormErrorCatalogTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void FmsFormErrorCatalogTest::SetUpTestCase() {}
void FmsFormErrorCatalogTest::TearDownTestCase() {}
void FmsFormErrorCatalogTest::SetUp() {}
void FmsFormErrorCatalogTest::TearDown() {}

/**
 * @tc.name: G1MapInternalToExternal_FullTable_001
 * @tc.desc: All 43 G1 internal-to-external mappings (table-driven, no sampling).
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormErrorCatalogTest, G1MapInternalToExternal_FullTable_001, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "G1MapInternalToExternal_FullTable_001 start";

    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_OK), ERR_OK);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_COMMON_CODE), ERR_COMMON);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_PERMISSION_DENY), ERR_PERMISSION_DENY);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_PERMISSION_DENY_BUNDLE), ERR_PERMISSION_DENY);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS), ERR_PERMISSION_DENY);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_GET_INFO_FAILED), ERR_GET_INFO_FAILED);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED), ERR_GET_BUNDLE_FAILED);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_INVALID_PARAM), ERR_ADD_INVALID_PARAM);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_INVALID_FORM_ID), ERR_ADD_INVALID_PARAM);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_FORM_ID_NUM_ERR), ERR_ADD_INVALID_PARAM);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_FORM_ARRAY_ERR), ERR_ADD_INVALID_PARAM);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_RELEASE_FLG_ERR), ERR_COMMON);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_REFRESH_TIME_NUM_ERR), ERR_COMMON);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_INVALID_BUNDLENAME), ERR_ADD_INVALID_PARAM);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_INVALID_MODULENAME), ERR_ADD_INVALID_PARAM);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_INVALID_PROVIDER_DATA),
        ERR_ADD_INVALID_PARAM);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_INVALID_REFRESH_TIME), ERR_ADD_INVALID_PARAM);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_FORM_ID_ARRAY_ERR), ERR_ADD_INVALID_PARAM);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR), ERR_COMMON);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_CFG_NOT_MATCH_ID), ERR_CFG_NOT_MATCH_ID);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_NOT_EXIST_ID), ERR_NOT_EXIST_ID);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_PROVIDER_DATA_EMPTY), ERR_ADD_INVALID_PARAM);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_BIND_PROVIDER_FAILED),
        ERR_BIND_PROVIDER_FAILED);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_MAX_SYSTEM_FORMS), ERR_MAX_SYSTEM_FORMS);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_EXCEED_INSTANCES_PER_FORM),
        ERR_MAX_INSTANCES_PER_FORM);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_OPERATION_NOT_SELF),
        ERR_OPERATION_FORM_NOT_SELF);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_PROVIDER_DEL_FAIL), ERR_PROVIDER_DEL_FAIL);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_MAX_FORMS_PER_CLIENT),
        ERR_MAX_FORMS_PER_CLIENT);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_MAX_SYSTEM_TEMP_FORMS),
        ERR_MAX_SYSTEM_TEMP_FORMS);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_NO_SUCH_MODULE), ERR_FORM_NO_SUCH_MODULE);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_NO_SUCH_ABILITY), ERR_FORM_NO_SUCH_ABILITY);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_NO_SUCH_DIMENSION),
        ERR_FORM_NO_SUCH_DIMENSION);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_FA_NOT_INSTALLED), ERR_FORM_FA_NOT_INSTALLED);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_MAX_REQUEST), ERR_MAX_SYSTEM_FORMS);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_MAX_REFRESH), ERR_MAX_SYSTEM_FORMS);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_GET_BMS_FAILED), ERR_COMMON);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_GET_HOST_FAILED), ERR_COMMON);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_GET_FMS_FAILED), ERR_COMMON);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_SEND_FMS_MSG), ERR_COMMON);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_FORM_DUPLICATE_ADDED),
        ERR_FORM_DUPLICATE_ADDED);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_IN_RECOVER), ERR_IN_RECOVERY);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_DISTRIBUTED_SCHEDULE_FAILED),
        ERR_DISTRIBUTED_SCHEDULE_FAILED);
    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(ERR_APPEXECFWK_FORM_GET_SYSMGR_FAILED),
        ERR_SYSTEM_RESPONSES_FAILED);

    GTEST_LOG_(INFO) << "G1MapInternalToExternal_FullTable_001 end";
}

/**
 * @tc.name: G1MapInternalToExternal_Fallback_002
 * @tc.desc: Unmapped internal code falls back to ERR_COMMON (1).
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormErrorCatalogTest, G1MapInternalToExternal_Fallback_002, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "G1MapInternalToExternal_Fallback_002 start";

    EXPECT_EQ(FormErrorCatalog::MapInternalToExternal(12345), ERR_COMMON);

    GTEST_LOG_(INFO) << "G1MapInternalToExternal_Fallback_002 end";
}

/**
 * @tc.name: G2LegacyErrorMsg_FullTable_003
 * @tc.desc: All 24 G2 legacy code-to-message mappings (byte-exact).
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormErrorCatalogTest, G2LegacyErrorMsg_FullTable_003, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "G2LegacyErrorMsg_FullTable_003 start";

    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_OK), "success");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_COMMON), "internal error");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_PERMISSION_DENY), "does not have permission to use forms");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_GET_INFO_FAILED),
        "failed to obtain the configuration information");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_GET_BUNDLE_FAILED), "failed to obtain the bundle information");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_GET_LAYOUT_FAILED), "failed to initialize the form layout");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_ADD_INVALID_PARAM),
        "invalid input parameter during form operation");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_CFG_NOT_MATCH_ID),
        "the form id is different from that obtained for the first time");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_NOT_EXIST_ID),
        "the ID of the form to be operated does not exist");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_BIND_PROVIDER_FAILED),
        "failed to bind the Form Manager Service to the provider service");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_MAX_SYSTEM_FORMS),
        "the total number of added forms exceeds the maximum allowed by the system");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_MAX_INSTANCES_PER_FORM),
        "the number of form instances exceeds the maximum allowed by the system");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_OPERATION_FORM_NOT_SELF),
        "can not be operated by the current application");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_PROVIDER_DEL_FAIL),
        "failed to instruct the form provider to delete the form");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_MAX_FORMS_PER_CLIENT),
        "the total number of added forms exceeds the maximum per client");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_MAX_SYSTEM_TEMP_FORMS),
        "the total number of added temp forms exceeds the maximum in system");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_FORM_NO_SUCH_MODULE), "the module can not be find in system");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_FORM_NO_SUCH_ABILITY),
        "the ability can not be find in system");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_FORM_NO_SUCH_DIMENSION),
        "the dimension is not exist in the form");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_FORM_FA_NOT_INSTALLED), "the ability is not installed");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_SYSTEM_RESPONSES_FAILED), "failed to obtain the RPC object");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_FORM_DUPLICATE_ADDED),
        "failed to obtain the form requested by the client");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_DISTRIBUTED_SCHEDULE_FAILED),
        "failed to distributed schedule");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(ERR_IN_RECOVERY), "the form is being restored");

    GTEST_LOG_(INFO) << "G2LegacyErrorMsg_FullTable_003 end";
}

/**
 * @tc.name: G2LegacyErrorMsg_Fallback_004
 * @tc.desc: Unmapped legacy code falls back to "internal error".
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormErrorCatalogTest, G2LegacyErrorMsg_Fallback_004, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "G2LegacyErrorMsg_Fallback_004 start";

    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(12345), "internal error");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(-1), "internal error");
    EXPECT_STREQ(FormErrorCatalog::GetLegacyErrorMsg(999), "internal error");

    GTEST_LOG_(INFO) << "G2LegacyErrorMsg_Fallback_004 end";
}

/**
 * @tc.name: G5CreateTypeErrorMessage_Branches_005
 * @tc.desc: All three branches of CreateTypeErrorMessage (G5 format).
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormErrorCatalogTest, G5CreateTypeErrorMessage_Branches_005, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "G5CreateTypeErrorMessage_Branches_005 start";

    EXPECT_EQ(FormErrorCatalog::CreateTypeErrorMessage("", "string"), std::string("Parameter error."));
    EXPECT_EQ(FormErrorCatalog::CreateTypeErrorMessage("", ""), std::string("Parameter error."));

    EXPECT_EQ(FormErrorCatalog::CreateTypeErrorMessage("formId", ""),
        std::string("Parameter error. The type of \"formId\" is invalid."));

    EXPECT_EQ(FormErrorCatalog::CreateTypeErrorMessage("formId", "number"),
        std::string("Parameter error. The type of \"formId\" must be number."));

    GTEST_LOG_(INFO) << "G5CreateTypeErrorMessage_Branches_005 end";
}

/**
 * @tc.name: G5CreateTypeErrorMessage_EdgeCases_006
 * @tc.desc: Edge cases for CreateTypeErrorMessage (spaces, special chars, long strings).
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormErrorCatalogTest, G5CreateTypeErrorMessage_EdgeCases_006, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "G5CreateTypeErrorMessage_EdgeCases_006 start";

    EXPECT_EQ(FormErrorCatalog::CreateTypeErrorMessage("form id", "string type"),
        std::string("Parameter error. The type of \"form id\" must be string type."));

    EXPECT_EQ(FormErrorCatalog::CreateTypeErrorMessage("param@#$", "boolean"),
        std::string("Parameter error. The type of \"param@#$\" must be boolean."));

    std::string longName(200, 'a');
    std::string longType(200, 'b');
    std::string expected = "Parameter error. The type of \"" + longName + "\" must be " + longType + ".";
    EXPECT_EQ(FormErrorCatalog::CreateTypeErrorMessage(longName, longType), expected);

    // Single character param name and type
    EXPECT_EQ(FormErrorCatalog::CreateTypeErrorMessage("x", "y"),
        std::string("Parameter error. The type of \"x\" must be y."));

    GTEST_LOG_(INFO) << "G5CreateTypeErrorMessage_EdgeCases_006 end";
}

} // namespace

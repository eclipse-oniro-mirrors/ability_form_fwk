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
 * Target: FormInfoStorage appIndex support (constructor default/explicit appIndex,
 * to_json/from_json round-trip and type-guarded deserialization).
 */
#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include "data_center/form_info/form_info_storage.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;
using namespace OHOS::AAFwk;

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr const char* BUNDLE = "com.test.storageappindex";
constexpr const char* MODULE = "entry";
constexpr const char* FORM = "widget";
constexpr int32_t USER_ID = 100;
constexpr int32_t SECOND_MODE_INDEX = 10000;

FormInfo MakeFormInfo()
{
    FormInfo formInfo;
    formInfo.bundleName = BUNDLE;
    formInfo.moduleName = MODULE;
    formInfo.name = FORM;
    formInfo.versionCode = 100;
    formInfo.supportDimensions = {1, 2};
    return formInfo;
}
}  // namespace

class FormInfoStorageAppIndexTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void FormInfoStorageAppIndexTest::SetUpTestCase()
{}

void FormInfoStorageAppIndexTest::TearDownTestCase()
{}

void FormInfoStorageAppIndexTest::SetUp()
{}

void FormInfoStorageAppIndexTest::TearDown()
{}

/**
 * @tc.name: FormInfoStorage_DefaultConstructor_AppIndex_001
 * @tc.desc: default-constructed FormInfoStorage carries appIndex default 0, not an uninitialized value
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoStorageAppIndexTest, FormInfoStorage_DefaultConstructor_AppIndex_001, TestSize.Level1)
{
    FormInfoStorage storage;
    EXPECT_EQ(storage.appIndex, 0);
    EXPECT_EQ(storage.userId, -1);
    EXPECT_TRUE(storage.formInfos.empty());
}

/**
 * @tc.name: FormInfoStorage_Constructor_DefaultAppIndex_002
 * @tc.desc: two-argument constructor call uses the default appIndex = 0
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoStorageAppIndexTest, FormInfoStorage_Constructor_DefaultAppIndex_002, TestSize.Level1)
{
    std::vector<FormInfo> formInfos = {MakeFormInfo()};
    FormInfoStorage storage(USER_ID, formInfos);
    EXPECT_EQ(storage.appIndex, 0);
    EXPECT_EQ(storage.userId, USER_ID);
    ASSERT_EQ(storage.formInfos.size(), 1U);
    EXPECT_EQ(storage.formInfos[0].bundleName, BUNDLE);
}

/**
 * @tc.name: FormInfoStorage_Constructor_ExplicitAppIndex_003
 * @tc.desc: constructor stores the explicit appIndex (second mode instance)
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoStorageAppIndexTest, FormInfoStorage_Constructor_ExplicitAppIndex_003, TestSize.Level1)
{
    std::vector<FormInfo> formInfos = {MakeFormInfo()};
    FormInfoStorage storage(USER_ID, formInfos, SECOND_MODE_INDEX);
    EXPECT_EQ(storage.appIndex, SECOND_MODE_INDEX);
    EXPECT_EQ(storage.userId, USER_ID);
    ASSERT_EQ(storage.formInfos.size(), 1U);
    EXPECT_EQ(storage.formInfos[0].name, FORM);
}

/**
 * @tc.name: FormInfoStorage_ToJson_AppIndex_004
 * @tc.desc: to_json emits the appIndex key with the stored value
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoStorageAppIndexTest, FormInfoStorage_ToJson_AppIndex_004, TestSize.Level1)
{
    FormInfoStorage storage(USER_ID, {MakeFormInfo()}, SECOND_MODE_INDEX);
    nlohmann::json jsonObject = storage;
    ASSERT_TRUE(jsonObject.contains("appIndex"));
    ASSERT_TRUE(jsonObject.at("appIndex").is_number_integer());
    EXPECT_EQ(jsonObject.at("appIndex").get<int32_t>(), SECOND_MODE_INDEX);
    EXPECT_EQ(jsonObject.at("userId").get<int32_t>(), USER_ID);
}

/**
 * @tc.name: FormInfoStorage_ToJson_DefaultAppIndex_005
 * @tc.desc: a default-constructed storage serializes appIndex as 0
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoStorageAppIndexTest, FormInfoStorage_ToJson_DefaultAppIndex_005, TestSize.Level1)
{
    FormInfoStorage storage;
    nlohmann::json jsonObject = storage;
    ASSERT_TRUE(jsonObject.contains("appIndex"));
    EXPECT_EQ(jsonObject.at("appIndex").get<int32_t>(), 0);
}

/**
 * @tc.name: FormInfoStorage_FromJson_AppIndex_006
 * @tc.desc: from_json reads a positive appIndex from persisted content
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoStorageAppIndexTest, FormInfoStorage_FromJson_AppIndex_006, TestSize.Level1)
{
    nlohmann::json jsonObject = nlohmann::json::parse(R"({"userId":100,"appIndex":10000,"formInfos":[]})");
    FormInfoStorage storage = jsonObject.get<FormInfoStorage>();
    EXPECT_EQ(storage.appIndex, SECOND_MODE_INDEX);
    EXPECT_EQ(storage.userId, USER_ID);
    EXPECT_TRUE(storage.formInfos.empty());
}

/**
 * @tc.name: FormInfoStorage_FromJson_ZeroAppIndex_007
 * @tc.desc: from_json reads appIndex 0 for the main instance
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoStorageAppIndexTest, FormInfoStorage_FromJson_ZeroAppIndex_007, TestSize.Level1)
{
    nlohmann::json jsonObject = nlohmann::json::parse(R"({"userId":100,"appIndex":0})");
    FormInfoStorage storage = jsonObject.get<FormInfoStorage>();
    EXPECT_EQ(storage.appIndex, 0);
    EXPECT_EQ(storage.userId, USER_ID);
}

/**
 * @tc.name: FormInfoStorage_FromJson_MissingAppIndex_008
 * @tc.desc: legacy persisted content without an appIndex key keeps the default 0
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoStorageAppIndexTest, FormInfoStorage_FromJson_MissingAppIndex_008, TestSize.Level1)
{
    nlohmann::json jsonObject = nlohmann::json::parse(R"({"userId":100,"formInfos":[]})");
    ASSERT_FALSE(jsonObject.contains("appIndex"));
    FormInfoStorage storage = jsonObject.get<FormInfoStorage>();
    EXPECT_EQ(storage.appIndex, 0);
    EXPECT_EQ(storage.userId, USER_ID);
}

/**
 * @tc.name: FormInfoStorage_FromJson_NullAppIndex_009
 * @tc.desc: a null appIndex value is skipped and the default 0 is kept
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoStorageAppIndexTest, FormInfoStorage_FromJson_NullAppIndex_009, TestSize.Level1)
{
    nlohmann::json jsonObject = nlohmann::json::parse(R"({"userId":100,"appIndex":null})");
    FormInfoStorage storage = jsonObject.get<FormInfoStorage>();
    EXPECT_EQ(storage.appIndex, 0);
    EXPECT_EQ(storage.userId, USER_ID);
}

/**
 * @tc.name: FormInfoStorage_FromJson_InvalidTypeAppIndex_010
 * @tc.desc: a non-integer appIndex value (string) is skipped and the default 0 is kept
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoStorageAppIndexTest, FormInfoStorage_FromJson_InvalidTypeAppIndex_010, TestSize.Level1)
{
    nlohmann::json jsonObject = nlohmann::json::parse(R"({"userId":100,"appIndex":"10000"})");
    FormInfoStorage storage = jsonObject.get<FormInfoStorage>();
    EXPECT_EQ(storage.appIndex, 0);
    EXPECT_EQ(storage.userId, USER_ID);
}

/**
 * @tc.name: FormInfoStorage_RoundTrip_AppIndex_011
 * @tc.desc: serialize-then-deserialize preserves a non-zero appIndex
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoStorageAppIndexTest, FormInfoStorage_RoundTrip_AppIndex_011, TestSize.Level1)
{
    FormInfoStorage original(USER_ID, {MakeFormInfo()}, SECOND_MODE_INDEX);

    nlohmann::json jsonObject = original;
    FormInfoStorage restored = jsonObject.get<FormInfoStorage>();
    EXPECT_EQ(restored.appIndex, SECOND_MODE_INDEX);
    EXPECT_EQ(restored.userId, USER_ID);
    ASSERT_EQ(restored.formInfos.size(), 1U);
    EXPECT_EQ(restored.formInfos[0].bundleName, BUNDLE);
}

/**
 * @tc.name: FormInfoStorage_RoundTrip_MainInstance_012
 * @tc.desc: serialize-then-deserialize preserves appIndex 0 for the main instance
 * @tc.type: FUNC
 */
HWTEST_F(FormInfoStorageAppIndexTest, FormInfoStorage_RoundTrip_MainInstance_012, TestSize.Level1)
{
    FormInfoStorage original(USER_ID, {MakeFormInfo()});
    nlohmann::json jsonObject = original;
    FormInfoStorage restored = jsonObject.get<FormInfoStorage>();
    EXPECT_EQ(restored.appIndex, 0);
    EXPECT_EQ(restored.userId, USER_ID);
}
}  // namespace AppExecFwk
}  // namespace OHOS

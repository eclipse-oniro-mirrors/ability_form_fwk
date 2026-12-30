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

#include <string>
#include <vector>

#include "form_value_marshaller.h"
#include "running_form_info_fields.h"
#include "form_info_fields.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace AppExecFwk {

// The real out-of-line hook definitions live in napi/ani binding modules, which
// this test binary does not link; define a test hook provider for the tables.
struct TestFormInfoHooks {
    static void HookFormInfoType(Writer &, const FormInfo &, const char *) {}
    static void HookFormInfoCustomizeData(Writer &, const FormInfo &, const char *) {}
    static void HookFormInfoFunInteractionParams(Writer &, const FormInfo &, const char *) {}
    static void HookFormInfoSceneAnimationParams(Writer &, const FormInfo &, const char *) {}
    static void HookFormInfoPreviewImages(Writer &, const FormInfo &, const char *) {}
    static void HookSceneAnimationTriggerTypes(Writer &w, const FormSceneAnimationParams &, const char *key)
    {
        w.SetString("__trigger_types_hook__", key);
    }
};

} // namespace AppExecFwk
} // namespace OHOS

namespace {

struct TestFormInfo {
    std::string name;
    std::string bundleName;
    int32_t dimension;
    int64_t formId;
    double updateRate;
    bool isDynamic;
    bool isDefault;
    std::vector<int32_t> scheduleIds;

    // Side-only fields.
    std::string napiOnlyField;
    std::string aniOnlyField;
};

// Mock Writer — records every call as a comparable string.
class MockWriter : public Writer {
public:
    explicit MockWriter(WriterSide side) : side_(side) {}

    WriterSide Side() const override { return side_; }

    void SetString(const char *key, const std::string &value) override
    {
        calls_.emplace_back(std::string("SetString:") + key + "=" + value);
    }

    void SetInt32(const char *key, int32_t value) override
    {
        calls_.emplace_back(std::string("SetInt32:") + key + "=" + std::to_string(value));
    }

    void SetDouble(const char *key, double value) override
    {
        calls_.emplace_back(std::string("SetDouble:") + key + "=" + std::to_string(value));
    }

    void SetBool(const char *key, bool value) override
    {
        calls_.emplace_back(std::string("SetBool:") + key + "=" + (value ? "true" : "false"));
    }

    void SetBoolBoxed(const char *key, bool value) override
    {
        calls_.emplace_back(std::string("SetBoolBoxed:") + key + "=" + (value ? "true" : "false"));
    }

    void SetArrayInt32(const char *key, const std::vector<int32_t> &value) override
    {
        std::string s = "SetArrayInt32:" + std::string(key) + "=[";
        for (size_t i = 0; i < value.size(); ++i) {
            s += std::to_string(value[i]);
            if (i + 1 < value.size()) s += ",";
        }
        s += "]";
        calls_.emplace_back(std::move(s));
    }

    void SetEnumRef(const char *key, int32_t rawEnum, const char *) override
    {
        calls_.emplace_back(std::string("SetEnumRef:") + key + "=" + std::to_string(rawEnum));
    }

    const std::vector<std::string> &GetCalls() const { return calls_; }
    size_t CallCount() const { return calls_.size(); }
    bool HasCall(const std::string &pattern) const
    {
        for (const auto &c : calls_) {
            if (c.find(pattern) != std::string::npos) return true;
        }
        return false;
    }

private:
    WriterSide side_;
    std::vector<std::string> calls_;
};

void MockObjectHook(Writer &writer, const TestFormInfo &, const char *jsKey)
{
    // Observable for OBJECT entries so dispatch regressions fail tests.
    writer.SetString("__object_hook__", jsKey);
}

void MockEnumHook(Writer &writer, const TestFormInfo &, const char *jsKey)
{
    writer.SetEnumRef(jsKey, 42);
}

static const FieldSpec<TestFormInfo> TEST_FORM_INFO_FIELDS[] = {
    { "name",       &TestFormInfo::name,       FieldKind::STRING },
    { "bundleName", &TestFormInfo::bundleName, FieldKind::STRING },
    { "dimension",  &TestFormInfo::dimension,  FieldKind::INT32 },
    { "formId",     &TestFormInfo::formId,     FieldKind::INT64_STR },
    { "updateRate", &TestFormInfo::updateRate, FieldKind::DOUBLE },
    { "isDynamic",  &TestFormInfo::isDynamic,  FieldKind::BOOL },
    { "isDefault",  &TestFormInfo::isDefault,  FieldKind::BOOL_BOXED },
    { "scheduleIds", &TestFormInfo::scheduleIds, FieldKind::ARRAY_INT32 },

    // Side-only fields.
    { "napiOnlyField", &TestFormInfo::napiOnlyField, FieldKind::STRING, false, true },
    { "aniOnlyField",  &TestFormInfo::aniOnlyField,  FieldKind::STRING, true, false },

    // Hook-based kinds.
    { "nestedObject", FieldKind::OBJECT, MockObjectHook },
    { "enumValue",    FieldKind::ENUM_REF, MockEnumHook },
};

class FmsFormValueMarshallerTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void FmsFormValueMarshallerTest::SetUpTestCase() {}
void FmsFormValueMarshallerTest::TearDownTestCase() {}
void FmsFormValueMarshallerTest::SetUp() {}
void FmsFormValueMarshallerTest::TearDown() {}

/**
 * @tc.name: Marshall_AllFieldKinds_001
 * @tc.desc: All value kinds (STRING/INT32/INT64_STR/DOUBLE/BOOL/BOOL_BOXED/ARRAY_*) dispatch correctly.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormValueMarshallerTest, Marshall_AllFieldKinds_001, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "Marshall_AllFieldKinds_001 start";

    TestFormInfo info;
    info.name = "weather";
    info.bundleName = "com.example.weather";
    info.dimension = 2;
    info.formId = 1234567890LL;
    info.updateRate = 1.5;
    info.isDynamic = true;
    info.isDefault = false;
    info.scheduleIds = {1, 2, 3};
    info.napiOnlyField = "napi_val";
    info.aniOnlyField = "ani_val";

    MockWriter writer(WriterSide::NAPI);
    FormValueMarshaller<TestFormInfo>::Marshall(writer, info, TEST_FORM_INFO_FIELDS);

    EXPECT_TRUE(writer.HasCall("SetString:name=weather"));
    EXPECT_TRUE(writer.HasCall("SetString:bundleName=com.example.weather"));
    EXPECT_TRUE(writer.HasCall("SetInt32:dimension=2"));
    EXPECT_TRUE(writer.HasCall("SetString:formId=1234567890"));
    EXPECT_TRUE(writer.HasCall("SetDouble:updateRate="));
    EXPECT_TRUE(writer.HasCall("SetBool:isDynamic=true"));
    EXPECT_TRUE(writer.HasCall("SetBoolBoxed:isDefault=false"));
    EXPECT_TRUE(writer.HasCall("SetArrayInt32:scheduleIds=[1,2,3]"));

    EXPECT_TRUE(writer.HasCall("SetEnumRef:enumValue=42"));

    GTEST_LOG_(INFO) << "Marshall_AllFieldKinds_001 end";
}

/**
 * @tc.name: Marshall_SideOnlySkip_NapiOnly_002
 * @tc.desc: napiOnly fields are skipped on ANI side.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormValueMarshallerTest, Marshall_SideOnlySkip_NapiOnly_002, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "Marshall_SideOnlySkip_NapiOnly_002 start";

    TestFormInfo info;
    info.name = "test";
    info.napiOnlyField = "napi_val";
    info.aniOnlyField = "ani_val";

    MockWriter writer(WriterSide::ANI);
    FormValueMarshaller<TestFormInfo>::Marshall(writer, info, TEST_FORM_INFO_FIELDS);

    EXPECT_FALSE(writer.HasCall("SetString:napiOnlyField="));

    EXPECT_TRUE(writer.HasCall("SetString:aniOnlyField=ani_val"));

    GTEST_LOG_(INFO) << "Marshall_SideOnlySkip_NapiOnly_002 end";
}

/**
 * @tc.name: Marshall_SideOnlySkip_AniOnly_003
 * @tc.desc: aniOnly fields are skipped on NAPI side.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormValueMarshallerTest, Marshall_SideOnlySkip_AniOnly_003, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "Marshall_SideOnlySkip_AniOnly_003 start";

    TestFormInfo info;
    info.name = "test";
    info.napiOnlyField = "napi_val";
    info.aniOnlyField = "ani_val";

    MockWriter writer(WriterSide::NAPI);
    FormValueMarshaller<TestFormInfo>::Marshall(writer, info, TEST_FORM_INFO_FIELDS);

    EXPECT_FALSE(writer.HasCall("SetString:aniOnlyField="));

    EXPECT_TRUE(writer.HasCall("SetString:napiOnlyField=napi_val"));

    GTEST_LOG_(INFO) << "Marshall_SideOnlySkip_AniOnly_003 end";
}

/**
 * @tc.name: Marshall_ObjectHook_004
 * @tc.desc: OBJECT kind invokes custom hook.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormValueMarshallerTest, Marshall_ObjectHook_004, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "Marshall_ObjectHook_004 start";

    TestFormInfo info;
    info.name = "test";

    MockWriter writer(WriterSide::NAPI);
    FormValueMarshaller<TestFormInfo>::Marshall(writer, info, TEST_FORM_INFO_FIELDS);

    EXPECT_TRUE(writer.HasCall("SetString:__object_hook__=nestedObject"));

    GTEST_LOG_(INFO) << "Marshall_ObjectHook_004 end";
}

/**
 * @tc.name: Marshall_EnumRefHook_005
 * @tc.desc: ENUM_REF kind invokes custom hook and calls SetEnumRef.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormValueMarshallerTest, Marshall_EnumRefHook_005, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "Marshall_EnumRefHook_005 start";

    TestFormInfo info;
    info.name = "test";

    MockWriter writer(WriterSide::ANI);
    FormValueMarshaller<TestFormInfo>::Marshall(writer, info, TEST_FORM_INFO_FIELDS);

    EXPECT_TRUE(writer.HasCall("SetEnumRef:enumValue=42"));

    GTEST_LOG_(INFO) << "Marshall_EnumRefHook_005 end";
}

/**
 * @tc.name: Marshall_EmptyArrays_006
 * @tc.desc: Empty arrays are marshalled correctly.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormValueMarshallerTest, Marshall_EmptyArrays_006, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "Marshall_EmptyArrays_006 start";

    TestFormInfo info;
    info.name = "test";
    info.scheduleIds = {};

    MockWriter writer(WriterSide::NAPI);
    FormValueMarshaller<TestFormInfo>::Marshall(writer, info, TEST_FORM_INFO_FIELDS);

    EXPECT_TRUE(writer.HasCall("SetArrayInt32:scheduleIds=[]"));

    GTEST_LOG_(INFO) << "Marshall_EmptyArrays_006 end";
}

/**
 * @tc.name: Marshall_FixedSizeArrayOverload_007
 * @tc.desc: Fixed-size array overload of Marshall works correctly.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormValueMarshallerTest, Marshall_FixedSizeArrayOverload_007, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "Marshall_FixedSizeArrayOverload_007 start";

    TestFormInfo info;
    info.name = "test";
    info.dimension = 5;

    MockWriter writer(WriterSide::NAPI);
    FormValueMarshaller<TestFormInfo>::Marshall(writer, info, TEST_FORM_INFO_FIELDS);

    EXPECT_TRUE(writer.HasCall("SetString:name=test"));
    EXPECT_TRUE(writer.HasCall("SetInt32:dimension=5"));

    GTEST_LOG_(INFO) << "Marshall_FixedSizeArrayOverload_007 end";
}

/**
 * @tc.name: Marshall_PointerCountOverload_008
 * @tc.desc: Pointer+count overload of Marshall works correctly.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormValueMarshallerTest, Marshall_PointerCountOverload_008, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "Marshall_PointerCountOverload_008 start";

    TestFormInfo info;
    info.name = "test";
    info.dimension = 10;

    MockWriter writer(WriterSide::NAPI);
    constexpr size_t kPartialCount = 3; // Only first 3 fields.
    FormValueMarshaller<TestFormInfo>::Marshall(writer, info, TEST_FORM_INFO_FIELDS, kPartialCount);

    EXPECT_TRUE(writer.HasCall("SetString:name=test"));
    EXPECT_TRUE(writer.HasCall("SetString:bundleName="));
    EXPECT_TRUE(writer.HasCall("SetInt32:dimension=10"));

    // Fields beyond index 2 should not be marshalled.
    EXPECT_FALSE(writer.HasCall("SetString:formId="));
    EXPECT_FALSE(writer.HasCall("SetDouble:updateRate="));

    GTEST_LOG_(INFO) << "Marshall_PointerCountOverload_008 end";
}

// Key insertion order of RUNNING_FORM_INFO_FIELDS (JS-observable: Object.keys / JSON.stringify).
static const std::vector<std::string> RUNNING_FORM_INFO_KEY_ORDER = {
    "SetString:formId",
    "SetString:bundleName",
    "SetString:hostBundleName",
    "SetInt32:visibilityType",
    "SetString:moduleName",
    "SetString:abilityName",
    "SetString:formName",
    "SetInt32:dimension",
    "SetInt32:formUsageState",
    "SetString:formDescription",
    "SetInt32:formLocation",
    "SetBoolBoxed:isColorModeRefreshEnabled",
};

static std::string KeyOf(const std::string &call)
{
    return call.substr(0, call.find('='));
}

/**
 * @tc.name: Marshall_RunningFormInfo_Napi_009
 * @tc.desc: RunningFormInfo table marshalls 12 fields on the NAPI side, enums as int32, key order pinned.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormValueMarshallerTest, Marshall_RunningFormInfo_Napi_009, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "Marshall_RunningFormInfo_Napi_009 start";

    RunningFormInfo info;
    info.formId = 123456789LL;
    info.bundleName = "com.example.app";
    info.hostBundleName = "com.example.host";
    info.moduleName = "entry";
    info.abilityName = "MainAbility";
    info.formName = "weather";
    info.description = "Weather widget";
    info.dimension = 2;
    info.formVisiblity = FormVisibilityType::VISIBLE;
    info.formUsageState = FormUsageState::USED;
    info.formLocation = Constants::FormLocation::DESKTOP;
    info.isColorModeRefreshEnabled = true;

    MockWriter writer(WriterSide::NAPI);
    FormValueMarshaller<RunningFormInfo>::Marshall(
        writer, info, RUNNING_FORM_INFO_FIELDS,
        RUNNING_FORM_INFO_FIELDS_COUNT);

    EXPECT_EQ(writer.CallCount(), 12);
    EXPECT_TRUE(writer.HasCall("SetString:formId=123456789"));
    EXPECT_TRUE(writer.HasCall("SetString:bundleName=com.example.app"));
    EXPECT_TRUE(writer.HasCall("SetString:hostBundleName=com.example.host"));
    EXPECT_TRUE(writer.HasCall("SetString:moduleName=entry"));
    EXPECT_TRUE(writer.HasCall("SetString:abilityName=MainAbility"));
    EXPECT_TRUE(writer.HasCall("SetString:formName=weather"));
    EXPECT_TRUE(writer.HasCall("SetString:formDescription=Weather widget"));
    EXPECT_TRUE(writer.HasCall("SetInt32:dimension=2"));
    // Enums emitted as int32 on NAPI side.
    EXPECT_TRUE(writer.HasCall("SetInt32:visibilityType="));
    EXPECT_TRUE(writer.HasCall("SetInt32:formUsageState="));
    EXPECT_TRUE(writer.HasCall("SetInt32:formLocation="));
    EXPECT_TRUE(writer.HasCall("SetBoolBoxed:isColorModeRefreshEnabled=true"));

    // Key insertion order is JS-observable and must match on both sides.
    ASSERT_EQ(writer.GetCalls().size(), RUNNING_FORM_INFO_KEY_ORDER.size());
    for (size_t i = 0; i < RUNNING_FORM_INFO_KEY_ORDER.size(); ++i) {
        EXPECT_EQ(KeyOf(writer.GetCalls()[i]), RUNNING_FORM_INFO_KEY_ORDER[i]) << "index " << i;
    }

    GTEST_LOG_(INFO) << "Marshall_RunningFormInfo_Napi_009 end";
}

/**
 * @tc.name: Marshall_RunningFormInfo_Ani_010
 * @tc.desc: RunningFormInfo table marshalls 12 fields on the ANI side, enums as int32, key order pinned.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormValueMarshallerTest, Marshall_RunningFormInfo_Ani_010, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "Marshall_RunningFormInfo_Ani_010 start";

    RunningFormInfo info;
    info.formId = 77LL;
    info.formName = "card2";
    info.bundleName = "com.x";
    info.moduleName = "mod2";
    info.abilityName = "ab2";
    info.description = "d2";
    info.hostBundleName = "host2";
    info.dimension = 4;
    info.formLocation = Constants::FormLocation::DESKTOP;
    info.formUsageState = FormUsageState::USED;
    info.formVisiblity = FormVisibilityType::VISIBLE;
    info.isColorModeRefreshEnabled = true;

    MockWriter writer(WriterSide::ANI);
    FormValueMarshaller<RunningFormInfo>::Marshall(
        writer, info, RUNNING_FORM_INFO_FIELDS,
        RUNNING_FORM_INFO_FIELDS_COUNT);

    EXPECT_EQ(writer.CallCount(), 12);
    EXPECT_TRUE(writer.HasCall("SetString:formId=77"));
    EXPECT_TRUE(writer.HasCall("SetString:formName=card2"));
    EXPECT_TRUE(writer.HasCall("SetString:bundleName=com.x"));
    EXPECT_TRUE(writer.HasCall("SetString:moduleName=mod2"));
    EXPECT_TRUE(writer.HasCall("SetString:abilityName=ab2"));
    EXPECT_TRUE(writer.HasCall("SetString:formDescription=d2"));
    EXPECT_TRUE(writer.HasCall("SetString:hostBundleName=host2"));
    EXPECT_TRUE(writer.HasCall("SetInt32:dimension=4"));
    // Enums emitted as plain int32 (NOT enum ref) on the ANI side.
    EXPECT_TRUE(writer.HasCall("SetInt32:formLocation="));
    EXPECT_TRUE(writer.HasCall("SetInt32:formUsageState="));
    EXPECT_TRUE(writer.HasCall("SetInt32:visibilityType="));
    EXPECT_TRUE(writer.HasCall("SetBoolBoxed:isColorModeRefreshEnabled=true"));

    // Key insertion order is JS-observable and must match on both sides.
    ASSERT_EQ(writer.GetCalls().size(), RUNNING_FORM_INFO_KEY_ORDER.size());
    for (size_t i = 0; i < RUNNING_FORM_INFO_KEY_ORDER.size(); ++i) {
        EXPECT_EQ(KeyOf(writer.GetCalls()[i]), RUNNING_FORM_INFO_KEY_ORDER[i]) << "index " << i;
    }

    GTEST_LOG_(INFO) << "Marshall_RunningFormInfo_Ani_010 end";
}

/**
 * @tc.name: Marshall_SceneAnimationDisabledDesktopBehaviors_011
 * @tc.desc: Regression guard: FORM_SCENE_ANIMATION_FIELDS must label disabledDesktopBehaviors
 *           STRING, because the member is a std::string. A BOOL label makes Dispatch pull a
 *           bool member pointer out of the std::string alternative, so std::bad_variant_access
 *           aborts the process under -fno-exceptions instead of failing an assertion.
 * @tc.type: FUNC
 * @tc.level: Level0
 */
HWTEST_F(FmsFormValueMarshallerTest, Marshall_SceneAnimationDisabledDesktopBehaviors_011, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "Marshall_SceneAnimationDisabledDesktopBehaviors_011 start";

    FormSceneAnimationParams params;
    params.abilityName = "entry";
    params.disabledDesktopBehaviors = "ringtone";

    MockWriter writer(WriterSide::NAPI);
    FormValueMarshaller<FormSceneAnimationParams>::Marshall(
        writer, params, FORM_SCENE_ANIMATION_FIELDS<TestFormInfoHooks>);

    // triggerTypes carries an ARRAY_OBJECT hook; the test provider emits an observable marker.
    EXPECT_EQ(writer.CallCount(), 3);
    EXPECT_TRUE(writer.HasCall("SetString:abilityName=entry"));
    EXPECT_TRUE(writer.HasCall("SetString:disabledDesktopBehaviors=ringtone"));
    EXPECT_TRUE(writer.HasCall("SetString:__trigger_types_hook__=triggerTypes"));

    GTEST_LOG_(INFO) << "Marshall_SceneAnimationDisabledDesktopBehaviors_011 end";
}

static const FieldSpec<TestFormInfo> TEST_NULL_HOOK_FIELDS[] = {
    { "missingObjectHook",      FieldKind::OBJECT,       static_cast<MarshalHook<TestFormInfo>>(nullptr) },
    { "missingArrayObjectHook", FieldKind::ARRAY_OBJECT, static_cast<MarshalHook<TestFormInfo>>(nullptr) },
    { "missingEnumRefHook",     FieldKind::ENUM_REF,     static_cast<MarshalHook<TestFormInfo>>(nullptr) }
};

/**
 * @tc.name: Marshall_MissingHook_DropsWithoutCrash_012
 * @tc.desc: Hook-only kinds with null hook log error and drop fields without writer calls.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormValueMarshallerTest, Marshall_MissingHook_DropsWithoutCrash_012, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "Marshall_MissingHook_DropsWithoutCrash_012 start";

    TestFormInfo info;
    MockWriter writer(WriterSide::NAPI);
    FormValueMarshaller<TestFormInfo>::Marshall(writer, info, TEST_NULL_HOOK_FIELDS);

    EXPECT_EQ(writer.CallCount(), 0);

    GTEST_LOG_(INFO) << "Marshall_MissingHook_DropsWithoutCrash_012 end";
}
} // namespace

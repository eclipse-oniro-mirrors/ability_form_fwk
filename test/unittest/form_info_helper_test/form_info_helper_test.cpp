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

#include "data_center/form_info/form_info_helper.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace AppExecFwk {
namespace {
class FormInfoHelperTest : public testing::Test {
protected:
    static FormInfo CreateFormInfo(const std::string &name)
    {
        FormInfo formInfo;
        formInfo.bundleName = "com.test.form.info.helper";
        formInfo.moduleName = "entry";
        formInfo.name = name;
        return formInfo;
    }

    static FormCustomizeData MakeTintMetadata(const std::string &value)
    {
        FormCustomizeData metadata;
        metadata.name = "ohos.extension.form.enableTint";
        metadata.value = value;
        return metadata;
    }
};
}

HWTEST_F(FormInfoHelperTest, ResolveEnableTint_001, TestSize.Level1)
{
    FormInfo formInfo = CreateFormInfo("tint_001");
    formInfo.enableTint = BoolEnum::BOOL_UNSPECIFIED;
    std::vector<FormCustomizeData> metadata = {MakeTintMetadata("false")};
    FormInfoHelper::ResolveEnableTint(formInfo, true, metadata);
    EXPECT_EQ(formInfo.enableTint, BoolEnum::BOOL_FALSE);
}

HWTEST_F(FormInfoHelperTest, ResolveEnableTint_002, TestSize.Level1)
{
    FormInfo formInfo = CreateFormInfo("tint_002");
    formInfo.enableTint = BoolEnum::BOOL_UNSPECIFIED;
    std::vector<FormCustomizeData> metadata = {MakeTintMetadata("true")};
    FormInfoHelper::ResolveEnableTint(formInfo, true, metadata);
    EXPECT_EQ(formInfo.enableTint, BoolEnum::BOOL_TRUE);
}

HWTEST_F(FormInfoHelperTest, ResolveEnableTint_003, TestSize.Level1)
{
    FormInfo formInfo = CreateFormInfo("tint_003");
    formInfo.enableTint = BoolEnum::BOOL_UNSPECIFIED;
    std::vector<FormCustomizeData> metadata;
    FormInfoHelper::ResolveEnableTint(formInfo, true, metadata);
    EXPECT_EQ(formInfo.enableTint, BoolEnum::BOOL_TRUE);
}

HWTEST_F(FormInfoHelperTest, ResolveEnableTint_004, TestSize.Level1)
{
    FormInfo formInfo = CreateFormInfo("tint_004");
    formInfo.enableTint = BoolEnum::BOOL_UNSPECIFIED;
    std::vector<FormCustomizeData> metadata = {MakeTintMetadata("yes")};
    FormInfoHelper::ResolveEnableTint(formInfo, true, metadata);
    EXPECT_EQ(formInfo.enableTint, BoolEnum::BOOL_TRUE);
}

HWTEST_F(FormInfoHelperTest, ResolveEnableTint_005, TestSize.Level1)
{
    FormInfo formInfo = CreateFormInfo("tint_005");
    formInfo.enableTint = BoolEnum::BOOL_TRUE;
    std::vector<FormCustomizeData> metadata = {MakeTintMetadata("false")};
    FormInfoHelper::ResolveEnableTint(formInfo, true, metadata);
    EXPECT_EQ(formInfo.enableTint, BoolEnum::BOOL_TRUE);

    formInfo.enableTint = BoolEnum::BOOL_FALSE;
    metadata = {MakeTintMetadata("true")};
    FormInfoHelper::ResolveEnableTint(formInfo, true, metadata);
    EXPECT_EQ(formInfo.enableTint, BoolEnum::BOOL_FALSE);
}

HWTEST_F(FormInfoHelperTest, ResolveEnableTint_006, TestSize.Level1)
{
    FormInfo formInfo = CreateFormInfo("tint_006");
    formInfo.enableTint = BoolEnum::BOOL_UNSPECIFIED;
    std::vector<FormCustomizeData> metadata = {MakeTintMetadata("true")};
    FormInfoHelper::ResolveEnableTint(formInfo, false, metadata);
    EXPECT_EQ(formInfo.enableTint, BoolEnum::BOOL_FALSE);
}
} // namespace AppExecFwk
} // namespace OHOS

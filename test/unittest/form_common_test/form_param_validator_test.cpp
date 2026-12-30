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

#include "form_param_validator.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;

namespace {

class FmsFormParamValidatorTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void FmsFormParamValidatorTest::SetUpTestCase() {}
void FmsFormParamValidatorTest::TearDownTestCase() {}
void FmsFormParamValidatorTest::SetUp() {}
void FmsFormParamValidatorTest::TearDown() {}

/**
 * @tc.name: CheckArraySize_Boundary_001
 * @tc.desc: Array boundary: 1023 pass, 1024 pass, 1025 fail (MAX_FORM_IDS_SIZE = 1024).
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormParamValidatorTest, CheckArraySize_Boundary_001, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "CheckArraySize_Boundary_001 start";

    EXPECT_TRUE(FormParamValidator::CheckArraySize(0));
    EXPECT_TRUE(FormParamValidator::CheckArraySize(1023));
    EXPECT_TRUE(FormParamValidator::CheckArraySize(1024));
    EXPECT_FALSE(FormParamValidator::CheckArraySize(1025));
    EXPECT_FALSE(FormParamValidator::CheckArraySize(2048));

    GTEST_LOG_(INFO) << "CheckArraySize_Boundary_001 end";
}

/**
 * @tc.name: ParseFormId_Parity_001
 * @tc.desc: Legacy-parity formId parse: full contract verification.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormParamValidatorTest, ParseFormId_Parity_001, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "ParseFormId_Parity_001 start";

    int64_t value = -1;

    // Accept cases with value assertions
    EXPECT_TRUE(FormParamValidator::ParseFormId("", value));
    EXPECT_EQ(value, 0);

    EXPECT_TRUE(FormParamValidator::ParseFormId("0", value));
    EXPECT_EQ(value, 0);

    EXPECT_TRUE(FormParamValidator::ParseFormId("-5", value));
    EXPECT_EQ(value, -5);

    EXPECT_TRUE(FormParamValidator::ParseFormId("9223372036854775807", value));
    EXPECT_EQ(value, INT64_MAX);

    EXPECT_TRUE(FormParamValidator::ParseFormId("-9223372036854775808", value));
    EXPECT_EQ(value, INT64_MIN);

    // Reject cases
    EXPECT_FALSE(FormParamValidator::ParseFormId("007", value));         // leading zero
    EXPECT_FALSE(FormParamValidator::ParseFormId("-0", value));          // negative zero
    EXPECT_FALSE(FormParamValidator::ParseFormId("12a", value));         // non-digit
    EXPECT_FALSE(FormParamValidator::ParseFormId("+5", value));          // explicit plus
    EXPECT_FALSE(FormParamValidator::ParseFormId("12345678901234567890", value)); // 20 digits
    EXPECT_FALSE(FormParamValidator::ParseFormId("9223372036854775808", value));   // INT64_MAX + 1
    EXPECT_FALSE(FormParamValidator::ParseFormId("-9223372036854775809", value));  // INT64_MIN - 1

    GTEST_LOG_(INFO) << "ParseFormId_Parity_001 end";
}

/**
 * @tc.name: ParseFormId_Boundary_001
 * @tc.desc: Legacy-parity formId parse: int64 boundary verification.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormParamValidatorTest, ParseFormId_Boundary_001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "ParseFormId_Boundary_001 start";

    int64_t value = 0;

    // 18 digits: within safe range
    EXPECT_TRUE(FormParamValidator::ParseFormId("922337203685477580", value));

    // 19 digits: INT64_MAX
    EXPECT_TRUE(FormParamValidator::ParseFormId("9223372036854775807", value));

    // 19 digits: INT64_MAX + 1 (overflow)
    EXPECT_FALSE(FormParamValidator::ParseFormId("9223372036854775808", value));

    // 20 digits with minus: INT64_MIN
    EXPECT_TRUE(FormParamValidator::ParseFormId("-9223372036854775808", value));

    // 20 digits with minus: INT64_MIN - 1 (overflow)
    EXPECT_FALSE(FormParamValidator::ParseFormId("-9223372036854775809", value));

    GTEST_LOG_(INFO) << "ParseFormId_Boundary_001 end";
}

} // namespace

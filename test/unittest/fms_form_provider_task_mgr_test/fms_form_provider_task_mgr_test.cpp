/*
 * Copyright (c) 2024-2026 Huawei Device Co., Ltd.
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

#include "appexecfwk_errors.h"
// access private members (AcquireFormData, formAcquireDataRecord_ maps)
#define private public
#include "data_center/form_data_mgr.h"
#include "form_provider/form_provider_task_mgr.h"
#undef private
#include "form_constants.h"
#include "form_mgr_errors.h"
#include "mock_form_host_client.h"
#include "mock_form_provider_client.h"
#include "want.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace AppExecFwk {
namespace {
const int64_t FORM_ID = 1L;
const int64_t REQUEST_CODE_NULL_PROXY = 400;
const int64_t REQUEST_CODE_RPC_ERROR = 401;
const int64_t REQUEST_CODE_RPC_OK = 402;
const std::string PROVIDER_BUNDLE_NAME = "com.test.provider";

class FormProviderTaskMgrTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

protected:
    // Create one in-flight acquire record on behalf of the given host,
    // emulating CreateFormAcquireDataRecord done before posting the task.
    bool CreatePendingRecord(int64_t requestCode, const sptr<IRemoteObject> &hostClient, int callingUid);
    void MakeAcquireWant(Want &want, int64_t requestCode);
    FormDataMgr &formDataMgr_ = FormDataMgr::GetInstance();
};

void FormProviderTaskMgrTest::SetUpTestCase()
{}

void FormProviderTaskMgrTest::TearDownTestCase()
{}

void FormProviderTaskMgrTest::SetUp()
{
    formDataMgr_.formAcquireDataRecord_.clear();
    formDataMgr_.formAcquireDataProvider_.clear();
}

void FormProviderTaskMgrTest::TearDown()
{
    formDataMgr_.formAcquireDataRecord_.clear();
    formDataMgr_.formAcquireDataProvider_.clear();
}

bool FormProviderTaskMgrTest::CreatePendingRecord(int64_t requestCode, const sptr<IRemoteObject> &hostClient,
    int callingUid)
{
    FormItemInfo info;
    info.SetFormId(FORM_ID);
    return formDataMgr_.CreateFormAcquireDataRecord(requestCode, info, hostClient, callingUid,
        PROVIDER_BUNDLE_NAME);
}

void FormProviderTaskMgrTest::MakeAcquireWant(Want &want, int64_t requestCode)
{
    want.SetParam(Constants::FORM_CONNECT_ID, 0);
    want.SetParam(Constants::FORM_ACQUIRE_DATA_REQUEST_CODE, static_cast<long long>(requestCode));
}

// Local stub of IFormProvider with a configurable AcquireFormData return value,
// used to drive both the RPC failure and the RPC success branches.
class TestFormProviderStub : public MockFormProviderClient {
public:
    explicit TestFormProviderStub(int32_t acquireFormDataError) : acquireFormDataError_(acquireFormDataError) {}
    ~TestFormProviderStub() override = default;

    int32_t AcquireFormData(int64_t formId, const sptr<IRemoteObject> &formSupplyCallback,
        int64_t requestCode) override
    {
        return acquireFormDataError_;
    }

private:
    int32_t acquireFormDataError_;
};

/**
 * @tc.number: FormProviderTaskMgrTest_AcquireFormData_ProxyNull_001
 * @tc.name: AcquireFormData
 * @tc.desc: Verify that when the form provider proxy cannot be constructed, the
 *           in-flight acquire record is reclaimed from both maps.
 */
HWTEST_F(FormProviderTaskMgrTest, FormProviderTaskMgrTest_AcquireFormData_ProxyNull_001, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "FormProviderTaskMgrTest_AcquireFormData_ProxyNull_001 start";
    sptr<OHOS::AppExecFwk::MockFormHostClient> hostClient = new (std::nothrow) OHOS::AppExecFwk::MockFormHostClient();
    ASSERT_NE(hostClient, nullptr);
    ASSERT_TRUE(CreatePendingRecord(REQUEST_CODE_NULL_PROXY, hostClient, 100));
    ASSERT_EQ(formDataMgr_.formAcquireDataRecord_.size(), 1u);
    ASSERT_EQ(formDataMgr_.formAcquireDataProvider_.size(), 1u);

    Want want;
    MakeAcquireWant(want, REQUEST_CODE_NULL_PROXY);
    // remote object does not implement IFormProvider: iface_cast fails
    FormProviderTaskMgr::GetInstance().AcquireFormData(
        FORM_ID, want, new (std::nothrow) OHOS::AppExecFwk::MockFormHostClient());

    EXPECT_TRUE(formDataMgr_.formAcquireDataRecord_.empty());
    EXPECT_TRUE(formDataMgr_.formAcquireDataProvider_.empty());
    GTEST_LOG_(INFO) << "FormProviderTaskMgrTest_AcquireFormData_ProxyNull_001 end";
}

/**
 * @tc.number: FormProviderTaskMgrTest_AcquireFormData_RpcError_002
 * @tc.name: AcquireFormData
 * @tc.desc: Verify that when the provider RPC returns an error, the in-flight acquire
 *           record is reclaimed from both maps.
 */
HWTEST_F(FormProviderTaskMgrTest, FormProviderTaskMgrTest_AcquireFormData_RpcError_002, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "FormProviderTaskMgrTest_AcquireFormData_RpcError_002 start";
    sptr<OHOS::AppExecFwk::MockFormHostClient> hostClient = new (std::nothrow) OHOS::AppExecFwk::MockFormHostClient();
    ASSERT_NE(hostClient, nullptr);
    ASSERT_TRUE(CreatePendingRecord(REQUEST_CODE_RPC_ERROR, hostClient, 100));
    ASSERT_EQ(formDataMgr_.formAcquireDataRecord_.size(), 1u);
    ASSERT_EQ(formDataMgr_.formAcquireDataProvider_.size(), 1u);

    Want want;
    MakeAcquireWant(want, REQUEST_CODE_RPC_ERROR);
    sptr<TestFormProviderStub> providerStub = new (std::nothrow) TestFormProviderStub(
        ERR_APPEXECFWK_FORM_BIND_PROVIDER_FAILED);
    ASSERT_NE(providerStub, nullptr);
    FormProviderTaskMgr::GetInstance().AcquireFormData(FORM_ID, want, providerStub);

    EXPECT_TRUE(formDataMgr_.formAcquireDataRecord_.empty());
    EXPECT_TRUE(formDataMgr_.formAcquireDataProvider_.empty());
    GTEST_LOG_(INFO) << "FormProviderTaskMgrTest_AcquireFormData_RpcError_002 end";
}

/**
 * @tc.number: FormProviderTaskMgrTest_AcquireFormData_RpcSuccess_003
 * @tc.name: AcquireFormData
 * @tc.desc: Verify that a successful provider RPC keeps the in-flight record, and the
 *           later normal completion (AcquireFormDataBack) reclaims both maps.
 */
HWTEST_F(FormProviderTaskMgrTest, FormProviderTaskMgrTest_AcquireFormData_RpcSuccess_003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormProviderTaskMgrTest_AcquireFormData_RpcSuccess_003 start";
    sptr<OHOS::AppExecFwk::MockFormHostClient> hostClient = new (std::nothrow) OHOS::AppExecFwk::MockFormHostClient();
    ASSERT_NE(hostClient, nullptr);
    ASSERT_TRUE(CreatePendingRecord(REQUEST_CODE_RPC_OK, hostClient, 100));
    ASSERT_EQ(formDataMgr_.formAcquireDataRecord_.size(), 1u);
    ASSERT_EQ(formDataMgr_.formAcquireDataProvider_.size(), 1u);

    Want want;
    MakeAcquireWant(want, REQUEST_CODE_RPC_OK);
    sptr<TestFormProviderStub> providerStub = new (std::nothrow) TestFormProviderStub(ERR_OK);
    ASSERT_NE(providerStub, nullptr);
    FormProviderTaskMgr::GetInstance().AcquireFormData(FORM_ID, want, providerStub);

    // success branch must keep the in-flight record for the later callback
    EXPECT_EQ(formDataMgr_.formAcquireDataRecord_.size(), 1u);
    EXPECT_EQ(formDataMgr_.formAcquireDataProvider_.size(), 1u);
    EXPECT_TRUE(formDataMgr_.CheckAcquireDataProvider(REQUEST_CODE_RPC_OK, PROVIDER_BUNDLE_NAME));

    // provider completes normally: both maps return to the pre-request level
    AAFwk::WantParams wantParams;
    EXPECT_EQ(formDataMgr_.AcquireFormDataBack(wantParams, REQUEST_CODE_RPC_OK), ERR_OK);
    EXPECT_TRUE(formDataMgr_.formAcquireDataRecord_.empty());
    EXPECT_TRUE(formDataMgr_.formAcquireDataProvider_.empty());
    GTEST_LOG_(INFO) << "FormProviderTaskMgrTest_AcquireFormData_RpcSuccess_003 end";
}
} // namespace
} // namespace AppExecFwk
} // namespace OHOS

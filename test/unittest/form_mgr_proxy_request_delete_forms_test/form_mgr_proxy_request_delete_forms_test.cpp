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

#include "form_mgr_proxy.h"
#include "gmock/gmock.h"
#include "mock_i_remote_object.h"
#include "form_mgr_errors.h"
#include "form_constants.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;

using ::testing::Return;
using ::testing::_;
using ::testing::DoAll;

class FormMgrProxyRequestDeleteFormsTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() {}
    void TearDown() {}
};

namespace {
/**
 * @tc.number: FormMgrProxyRequestDeleteFormsTest_001
 * @tc.name: Verify RequestDeleteForms rejects an oversized formIds vector.
 * @tc.desc: test that formIds exceeding MAX_FORM_IDS_SIZE fails with
 *           ERR_APPEXECFWK_FORM_COMMON_CODE before any IPC is sent.
 */
HWTEST_F(FormMgrProxyRequestDeleteFormsTest, FormMgrProxyRequestDeleteFormsTest_001, TestSize.Level1) {
    GTEST_LOG_(INFO) << "FormMgrProxyRequestDeleteFormsTest_001 starts";
    std::vector<int64_t> formIds(Constants::MAX_FORM_IDS_SIZE + 1, 1);
    int32_t successCount = -1;
    sptr<MockIRemoteObject> remote = new (std::nothrow) MockIRemoteObject();
    ASSERT_NE(remote, nullptr);
    EXPECT_CALL(*remote, SendRequest(_, _, _, _)).Times(0);
    sptr<FormMgrProxy> proxy = new (std::nothrow) FormMgrProxy(remote);
    ASSERT_NE(proxy, nullptr);
    EXPECT_EQ(proxy->RequestDeleteForms(formIds, successCount),
        ERR_APPEXECFWK_FORM_COMMON_CODE);
    GTEST_LOG_(INFO) << "FormMgrProxyRequestDeleteFormsTest_001 ends";
}

/**
 * @tc.number: FormMgrProxyRequestDeleteFormsTest_002
 * @tc.name: Verify RequestDeleteForms success round-trip.
 * @tc.desc: test that an ERR_OK reply is returned together with the successCount
 *           read from the reply, and the formIds survive the outgoing parcel.
 */
HWTEST_F(FormMgrProxyRequestDeleteFormsTest, FormMgrProxyRequestDeleteFormsTest_002, TestSize.Level1) {
    GTEST_LOG_(INFO) << "FormMgrProxyRequestDeleteFormsTest_002 starts";
    std::vector<int64_t> formIds = {1, 2};
    int32_t successCount = -1;
    std::vector<int64_t> readBackFormIds;
    // Reply is authored directly: the proxy's parcel write / reply read path is
    // exercised without depending on the stub's dispatch-table checker state.
    sptr<MockIRemoteObject> remote = new (std::nothrow) MockIRemoteObject();
    ASSERT_NE(remote, nullptr);
    EXPECT_CALL(*remote, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(DoAll(testing::Invoke([&readBackFormIds](uint32_t code, MessageParcel &data,
            MessageParcel &reply, MessageOption &option) -> int {
            data.ReadInterfaceToken();
            data.ReadInt64Vector(&readBackFormIds);
            reply.WriteInt32(ERR_OK);
            reply.WriteInt32(2);
            return NO_ERROR;
        }), Return(NO_ERROR)));
    sptr<FormMgrProxy> proxy = new (std::nothrow) FormMgrProxy(remote);
    ASSERT_NE(proxy, nullptr);
    auto result = proxy->RequestDeleteForms(formIds, successCount);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_EQ(successCount, 2);
    EXPECT_EQ(readBackFormIds, formIds);
    GTEST_LOG_(INFO) << "FormMgrProxyRequestDeleteFormsTest_002 ends";
}

/**
 * @tc.number: FormMgrProxyRequestDeleteFormsTest_003
 * @tc.name: Verify RequestDeleteForms propagates a non-OK reply result.
 * @tc.desc: test that the reply's leading error code is surfaced unchanged to callers.
 */
HWTEST_F(FormMgrProxyRequestDeleteFormsTest, FormMgrProxyRequestDeleteFormsTest_003, TestSize.Level1) {
    GTEST_LOG_(INFO) << "FormMgrProxyRequestDeleteFormsTest_003 starts";
    std::vector<int64_t> formIds = {1};
    int32_t successCount = -1;
    sptr<MockIRemoteObject> remote = new (std::nothrow) MockIRemoteObject();
    ASSERT_NE(remote, nullptr);
    EXPECT_CALL(*remote, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(DoAll(testing::Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            reply.WriteInt32(ERR_APPEXECFWK_FORM_NOT_EXIST_ID);
            return NO_ERROR;
        }), Return(NO_ERROR)));
    sptr<FormMgrProxy> proxy = new (std::nothrow) FormMgrProxy(remote);
    ASSERT_NE(proxy, nullptr);
    auto result = proxy->RequestDeleteForms(formIds, successCount);
    EXPECT_EQ(result, ERR_APPEXECFWK_FORM_NOT_EXIST_ID);
    GTEST_LOG_(INFO) << "FormMgrProxyRequestDeleteFormsTest_003 ends";
}

/**
 * @tc.number: FormMgrProxyRequestDeleteFormsTest_004
 * @tc.name: Verify RequestDeleteForms returns SEND_FMS_MSG when SendTransactCmd fails.
 * @tc.desc: test that an IPC send failure maps to ERR_APPEXECFWK_FORM_SEND_FMS_MSG.
 */
HWTEST_F(FormMgrProxyRequestDeleteFormsTest, FormMgrProxyRequestDeleteFormsTest_004, TestSize.Level1) {
    GTEST_LOG_(INFO) << "FormMgrProxyRequestDeleteFormsTest_004 starts";
    sptr<MockIRemoteObject> failRemote = new (std::nothrow) MockIRemoteObject();
    ASSERT_NE(failRemote, nullptr);
    EXPECT_CALL(*failRemote, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Return(ERR_APPEXECFWK_FORM_SEND_FMS_MSG));
    sptr<FormMgrProxy> failProxy = new (std::nothrow) FormMgrProxy(failRemote);
    ASSERT_NE(failProxy, nullptr);
    std::vector<int64_t> formIds = {1};
    int32_t successCount = -1;
    auto result = failProxy->RequestDeleteForms(formIds, successCount);
    EXPECT_EQ(result, ERR_APPEXECFWK_FORM_SEND_FMS_MSG);
    GTEST_LOG_(INFO) << "FormMgrProxyRequestDeleteFormsTest_004 ends";
}

/**
 * @tc.number: FormMgrProxyRequestDeleteFormsTest_005
 * @tc.name: Verify RequestDeleteForms rejects a reply that lacks successCount.
 * @tc.desc: test that a reply carrying only the error code (missing the
 *           successCount field) maps to ERR_APPEXECFWK_PARCEL_ERROR.
 */
HWTEST_F(FormMgrProxyRequestDeleteFormsTest, FormMgrProxyRequestDeleteFormsTest_005, TestSize.Level1) {
    GTEST_LOG_(INFO) << "FormMgrProxyRequestDeleteFormsTest_005 starts";
    std::vector<int64_t> formIds = {1};
    int32_t successCount = -1;
    sptr<MockIRemoteObject> remote = new (std::nothrow) MockIRemoteObject();
    ASSERT_NE(remote, nullptr);
    EXPECT_CALL(*remote, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(DoAll(testing::Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            // Reply is truncated: only the leading result, no successCount.
            reply.WriteInt32(ERR_OK);
            return NO_ERROR;
        }), Return(NO_ERROR)));
    sptr<FormMgrProxy> proxy = new (std::nothrow) FormMgrProxy(remote);
    ASSERT_NE(proxy, nullptr);
    auto result = proxy->RequestDeleteForms(formIds, successCount);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    GTEST_LOG_(INFO) << "FormMgrProxyRequestDeleteFormsTest_005 ends";
}

/**
 * @tc.number: FormMgrProxyRequestDeleteFormsTest_006
 * @tc.name: Verify RequestDeleteForms rejects an empty reply.
 * @tc.desc: test that a reply with no payload at all fails the read of the
 *           leading result and maps to ERR_APPEXECFWK_PARCEL_ERROR.
 */
HWTEST_F(FormMgrProxyRequestDeleteFormsTest, FormMgrProxyRequestDeleteFormsTest_006, TestSize.Level1) {
    GTEST_LOG_(INFO) << "FormMgrProxyRequestDeleteFormsTest_006 starts";
    std::vector<int64_t> formIds = {1};
    int32_t successCount = -1;
    sptr<MockIRemoteObject> remote = new (std::nothrow) MockIRemoteObject();
    ASSERT_NE(remote, nullptr);
    EXPECT_CALL(*remote, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(DoAll(testing::Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            // Reply stays empty: reading the leading result must fail.
            return NO_ERROR;
        }), Return(NO_ERROR)));
    sptr<FormMgrProxy> proxy = new (std::nothrow) FormMgrProxy(remote);
    ASSERT_NE(proxy, nullptr);
    auto result = proxy->RequestDeleteForms(formIds, successCount);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    GTEST_LOG_(INFO) << "FormMgrProxyRequestDeleteFormsTest_006 ends";
}
} // namespace

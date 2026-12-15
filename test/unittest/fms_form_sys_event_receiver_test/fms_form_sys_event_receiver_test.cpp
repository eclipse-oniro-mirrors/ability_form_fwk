/*
 * Copyright (c) 2021-2023 Huawei Device Co., Ltd.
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

#include "accesstoken_kit.h"
#include "common_event_manager.h"
#include "common_event_data.h"
#include "common_event_support.h"
#include "ams_mgr/form_ams_helper.h"
#include "form_constants.h"
#define private public
#include "bms_mgr/form_bms_helper.h"
#include "data_center/form_data_mgr.h"
#include "data_center/database/form_db_cache.h"
#include "form_host_interface.h"
#include "data_center/form_info/form_info_mgr.h"
#include "data_center/form_info/bundle_form_info.h"
#include "data_center/form_info/form_info_storage.h"
#include "form_mgr.h"
#include "common/event/system_event/form_sys_event_receiver.h"
#undef private
#include "form_mgr_errors.h"
#include "form_mgr/form_mgr_service.h"
#include "common/util/form_util.h"
#include <chrono>
#include <thread>
#include "common/timer_mgr/form_refresh_limiter.h"
#include "common/event/system_event/form_sys_event_receiver.h"
#include "if_system_ability_manager.h"
#include "ipc_skeleton.h"
#include "iservice_registry.h"

#include "mock_ability_manager.h"
#include "mock_bundle_manager.h"
#include "mock_form_host_client.h"
#include "running_process_info.h"
#include "system_ability_definition.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;
using namespace OHOS::Security;

namespace {
const std::string PERMISSION_NAME_REQUIRE_FORM = "ohos.permission.REQUIRE_FORM";
const std::string PARAM_PROVIDER_PACKAGE_NAME = "com.form.provider.app.test.ability";
const std::string FORM_PROVIDER_BUNDLE_NAME = "com.form.provider.service";
const std::string FORM_PROVIDER_BUNDLE_NAME_1 = "com.form.provider.service1";
const std::string PARAM_PROVIDER_MODULE_NAME = "com.form.provider.app.test.ability";
const std::string FORM_PROVIDER_ABILITY_NAME = "com.form.provider.app.test.ability";
const std::string PARAM_FORM_NAME = "com.form.name.test";

const std::string FORM_JS_COMPONENT_NAME = "jsComponentName";
const std::string FORM_PROVIDER_MODULE_SOURCE_DIR = "";

const std::string FORM_HOST_BUNDLE_NAME = "com.form.host.app";

const int32_t PARAM_FORM_DIMENSION_VALUE = 1;

const std::string KEY_UID = "uid";
const std::string KEY_USER_ID = "userId";
const std::string KEY_BUNDLE_NAME = "bundleName";
const std::string DEVICE_ID = "ohos-phone1";
const std::string DEF_LABEL1 = "PermissionFormRequireGrant";
const int32_t MAIN_USER_ID = 100;

class FmsFormSysEventReceiverTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
    void CreateEventData(std::string bundle, int64_t formId,
        int callingUid, std::string actionType, EventFwk::CommonEventData &eventData);
    void CreateEventData(std::string bundle, int64_t formId,
        int callingUid, int32_t userId, std::string actionType, EventFwk::CommonEventData &eventData);
    void CreateFormRecordAndFormInfo(std::string bundle, int64_t formId, int callingUid);
    void ClearFormRecord(int64_t formId);
    void CreateProviderData() const;
protected:
    sptr<MockFormHostClient> token_;
};

void FmsFormSysEventReceiverTest::SetUpTestCase()
{
    FormBmsHelper::GetInstance().SetBundleManager(new BundleMgrService());
    FormAmsHelper::GetInstance().SetAbilityManager(new MockAbilityMgrService());
}

void FmsFormSysEventReceiverTest::TearDownTestCase()
{
}

void FmsFormSysEventReceiverTest::SetUp()
{
    token_ = new (std::nothrow) MockFormHostClient();

    // Permission install
    int userId = 0;
    auto tokenId = AccessToken::AccessTokenKit::GetHapTokenID(userId, FORM_PROVIDER_BUNDLE_NAME, 0);
    auto flag = OHOS::Security::AccessToken::PERMISSION_USER_FIXED;
    AccessToken::AccessTokenKit::GrantPermission(tokenId, PERMISSION_NAME_REQUIRE_FORM, flag);
}

void FmsFormSysEventReceiverTest::TearDown()
{}

void FmsFormSysEventReceiverTest::CreateProviderData() const
{
    std::unordered_map<std::string, std::shared_ptr<BundleFormInfo>> bundleFormInfoMap;
    std::shared_ptr<BundleFormInfo> bundleFormInfo = std::make_shared<BundleFormInfo>(FORM_PROVIDER_BUNDLE_NAME);
    std::vector<FormInfoStorage> formInfoStorages;
    FormInfo formInfo;
    formInfo.bundleName = FORM_PROVIDER_BUNDLE_NAME;
    formInfo.abilityName = FORM_PROVIDER_ABILITY_NAME;
    formInfo.moduleName = PARAM_PROVIDER_MODULE_NAME;
    formInfo.name = PARAM_FORM_NAME;
    formInfo.updateEnabled = true;
    formInfo.updateDuration = 1;
    formInfo.scheduledUpdateTime = "06:06";
    formInfo.jsComponentName = FORM_JS_COMPONENT_NAME;
    formInfo.formVisibleNotify = true;
    formInfo.supportDimensions = {1, 2};
    formInfo.defaultDimension = 1;
    FormInfoStorage formInfoStorage;
    formInfoStorage.userId = 0;
    formInfoStorage.formInfos.push_back(formInfo);
    bundleFormInfo->formInfoStorages_.emplace_back(formInfoStorage);
    bundleFormInfoMap.emplace(FORM_PROVIDER_BUNDLE_NAME, bundleFormInfo);

    FormInfoMgr::GetInstance().bundleFormInfoMap_ = bundleFormInfoMap;
}

void FmsFormSysEventReceiverTest::CreateEventData(std::string bundle, int64_t formId,
    int callingUid, std::string actionType, EventFwk::CommonEventData &eventData)
{
    Want want;
    want.SetAction(actionType);
    want.SetBundle(bundle);
    want.SetParam(KEY_UID, callingUid);
    eventData.SetWant(want);
}
void FmsFormSysEventReceiverTest::CreateEventData(std::string bundle, int64_t formId,
    int callingUid, int32_t userId, std::string actionType, EventFwk::CommonEventData &eventData)
{
    Want want;
    want.SetAction(actionType);
    want.SetBundle(bundle);
    want.SetParam(KEY_UID, callingUid);
    want.SetParam(KEY_USER_ID, userId);
    eventData.SetWant(want);
}
void FmsFormSysEventReceiverTest::CreateFormRecordAndFormInfo(std::string bundle, int64_t formId, int callingUid)
{
    FormItemInfo record;
    record.SetFormId(formId);
    record.SetProviderBundleName(bundle);
    record.SetModuleName(PARAM_FORM_NAME);
    record.SetAbilityName(FORM_PROVIDER_ABILITY_NAME);
    record.SetFormName(PARAM_FORM_NAME);
    record.SetSpecificationId(PARAM_FORM_DIMENSION_VALUE);
    record.SetTemporaryFlag(true);

    FormDataMgr::GetInstance().AllotFormRecord(record, callingUid);

    FormRecord realFormRecord;
    FormDataMgr::GetInstance().GetFormRecord(formId, realFormRecord);

    FormDBInfo formDBInfo(formId, realFormRecord);
    FormDbCache::GetInstance().SaveFormInfo(formDBInfo);

    FormDataMgr::GetInstance().AllotFormHostRecord(record, token_, formId, callingUid);
}

void FmsFormSysEventReceiverTest::ClearFormRecord(int64_t formId)
{
    FormDataMgr::GetInstance().DeleteFormRecord(formId);
    FormDbCache::GetInstance().DeleteFormInfo(formId);
    FormDataMgr::GetInstance().DeleteHostRecord(token_, formId);
}

/*
 * Feature: FormMgrService
 * Function: FormMgr
 * SubFunction: OnReceiveEvent Functions
 * FunctionPoints: FormMgr OnReceiveEvent interface
 * EnvConditions: Mobile that can run ohos test framework
 * CaseDescription: Verify if  HandleProviderRemoved works.
 */

HWTEST_F(FmsFormSysEventReceiverTest, OnReceiveEvent_001, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "fms_form_sys_event_receiver_test_001 start";
    std::string bundle = FORM_PROVIDER_BUNDLE_NAME;
    int64_t formId = 0x0ffabcff00000000;
    int callingUid {0};

    FormItemInfo record;
    record.SetFormId(formId);
    record.SetProviderBundleName(bundle);
    record.SetModuleName(PARAM_PROVIDER_MODULE_NAME);
    record.SetAbilityName(FORM_PROVIDER_ABILITY_NAME);
    record.SetFormName(PARAM_FORM_NAME);
    record.SetSpecificationId(PARAM_FORM_DIMENSION_VALUE);
    record.SetTemporaryFlag(false);
    Want want;
    want.SetAction(EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_REMOVED);
    want.SetBundle(bundle);
    FormRecord realFormRecord = FormDataMgr::GetInstance().AllotFormRecord(record, callingUid);
    // Set database info
    FormDBInfo formDBInfo(formId, realFormRecord);
    std::vector<FormDBInfo> allFormInfo;
    FormDbCache::GetInstance().SaveFormInfo(formDBInfo);
    // Set form host record
    FormItemInfo info;
    FormDataMgr::GetInstance().AllotFormHostRecord(info, token_, formId, callingUid);
    EventFwk::CommonEventData eventData;
    eventData.SetWant(want);
    auto testCase = std::make_shared<FormSysEventReceiver>();
    testCase->OnReceiveEvent(eventData);
    FormDbCache::GetInstance().GetAllFormInfo(allFormInfo);
    FormDBInfo tempFormDBInfo;
    EXPECT_NE(ERR_APPEXECFWK_FORM_NOT_EXIST_ID, FormDbCache::GetInstance().GetDBRecord(formId, tempFormDBInfo));
    FormDataMgr::GetInstance().DeleteFormRecord(formId);
    FormDbCache::GetInstance().DeleteFormInfo(formId);
    FormDataMgr::GetInstance().DeleteHostRecord(token_, formId);
    GTEST_LOG_(INFO) << "fms_form_sys_event_receiver_test_001 end";
}

/*
 * Feature: FormMgrService
 * Function: FormMgr
 * SubFunction: OnReceiveEvent Functions
 * FunctionPoints: FormMgr OnReceiveEvent interface
 * EnvConditions: Mobile that can run ohos test framework
 * CaseDescription: Verify if  HandleBundleDataCleared works.
 * [COMMON_EVENT_PACKAGE_DATA_CLEARED] want's uid is 0.  formrecord's uid is 15.
 */

HWTEST_F(FmsFormSysEventReceiverTest, OnReceiveEvent_002, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "fms_form_sys_event_receiver_test_002 start";
    std::string bundle = FORM_PROVIDER_BUNDLE_NAME;
    int64_t formId = 0x0ffabcff00000000;
    int callingUid {15};
    std::string actionType = EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_DATA_CLEARED;
    EventFwk::CommonEventData eventData;
    int callingUidForWant = 0;
    CreateEventData(bundle, formId, callingUidForWant, actionType, eventData);
    CreateFormRecordAndFormInfo(bundle, formId, callingUid);

    auto testCase = std::make_shared<FormSysEventReceiver>();
    testCase->OnReceiveEvent(eventData);

    FormRecord tempFormRecord;
    ASSERT_TRUE(FormDataMgr::GetInstance().GetFormRecord(formId, tempFormRecord));

    ClearFormRecord(formId);
    GTEST_LOG_(INFO) << "fms_form_sys_event_receiver_test_002 end";
}

/*
 * Feature: FormMgrService
 * Function: FormMgr
 * SubFunction: OnReceiveEvent Functions
 * FunctionPoints: FormMgr OnReceiveEvent interface
 * EnvConditions: Mobile that can run ohos test framework
 * CaseDescription: Verify if  HandleBundleDataCleared works.
 * [COMMON_EVENT_PACKAGE_DATA_CLEARED] want's uid and formrecord's and hostrecord's uid is 15.
 */

HWTEST_F(FmsFormSysEventReceiverTest, OnReceiveEvent_003, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "fms_form_sys_event_receiver_test_003 start";

    std::string bundle = FORM_PROVIDER_BUNDLE_NAME;
    std::string bundle1 = FORM_PROVIDER_BUNDLE_NAME_1;
    int64_t formId = 0x0ffabcdf00000000;
    int callingUid {15};
    std::string actionType = EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_DATA_CLEARED;
    EventFwk::CommonEventData eventData;
    CreateEventData(bundle1, formId, callingUid, actionType, eventData);
    CreateFormRecordAndFormInfo(bundle, formId, callingUid);

    FormRecord tempFormRecord;
    ASSERT_TRUE(FormDataMgr::GetInstance().GetFormRecord(formId, tempFormRecord));

    auto testCase = std::make_shared<FormSysEventReceiver>();
    testCase->OnReceiveEvent(eventData);

    ASSERT_TRUE(FormDataMgr::GetInstance().GetFormRecord(formId, tempFormRecord));

    ClearFormRecord(formId);

    GTEST_LOG_(INFO) << "fms_form_sys_event_receiver_test_003 end";
}

/*
 * Feature: FormMgrService
 * Function: FormMgr
 * SubFunction: OnReceiveEvent Functions
 * FunctionPoints: FormMgr OnReceiveEvent interface
 * EnvConditions: Mobile that can run ohos test framework
 * CaseDescription: Verify if  HandleBundleDataCleared works.
 * [COMMON_EVENT_PACKAGE_DATA_CLEARED] There is 2 callingUids.
 */
HWTEST_F(FmsFormSysEventReceiverTest, OnReceiveEvent_006, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "fms_form_sys_event_receiver_test_006 start";

    std::string bundle = FORM_PROVIDER_BUNDLE_NAME;
    int64_t formId = 0x0ffabcdf00000000;
    int callingUid {15};
    std::string actionType = EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_DATA_CLEARED;
    EventFwk::CommonEventData eventData;
    CreateEventData(bundle, formId, callingUid, actionType, eventData);

    // CreateFormRecordAndFormInfo
    FormItemInfo record;
    record.SetFormId(formId);
    record.SetProviderBundleName(bundle);
    record.SetModuleName(PARAM_FORM_NAME);
    record.SetAbilityName(FORM_PROVIDER_ABILITY_NAME);
    record.SetFormName(PARAM_FORM_NAME);
    record.SetSpecificationId(PARAM_FORM_DIMENSION_VALUE);
    record.SetTemporaryFlag(true);
    FormDataMgr::GetInstance().AllotFormRecord(record, callingUid);
    // AddFormUserUid
    int new_callingUid = 150;
    FormDataMgr::GetInstance().AddFormUserUid(formId, new_callingUid);
    FormRecord realFormRecord;
    FormDataMgr::GetInstance().GetFormRecord(formId, realFormRecord);
    FormDBInfo formDBInfo(formId, realFormRecord);
    FormDbCache::GetInstance().SaveFormInfo(formDBInfo);
    FormDataMgr::GetInstance().AllotFormHostRecord(record, token_, formId, callingUid);

    FormRecord tempFormRecord;
    ASSERT_TRUE(FormDataMgr::GetInstance().GetFormRecord(formId, tempFormRecord));

    auto testCase = std::make_shared<FormSysEventReceiver>();
    testCase->OnReceiveEvent(eventData);

    ASSERT_TRUE(FormDataMgr::GetInstance().GetFormRecord(formId, tempFormRecord));

    ClearFormRecord(formId);

    GTEST_LOG_(INFO) << "fms_form_sys_event_receiver_test_006 end";
}

/*
 * Feature: FormMgrService
 * Function: FormMgr
 * SubFunction: OnReceiveEvent Functions
 * FunctionPoints: FormMgr OnReceiveEvent interface
 * EnvConditions: Mobile that can run ohos test framework
 * CaseDescription: Verify if HandleProviderUpdated works.
 * [COMMON_EVENT_ABILITY_UPDATED] ProviderFormUpdated return false. delete formrecord.
 */

HWTEST_F(FmsFormSysEventReceiverTest, OnReceiveEvent_007, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "fms_form_sys_event_receiver_test_007 start";

    std::string bundle = FORM_PROVIDER_BUNDLE_NAME;
    int64_t formId = 0x0ffabcdf00000000;
    int callingUid {0};
    std::string actionType = EventFwk::CommonEventSupport::COMMON_EVENT_ABILITY_UPDATED;
    EventFwk::CommonEventData eventData;
    CreateEventData(bundle, formId, callingUid, actionType, eventData);
    CreateFormRecordAndFormInfo(bundle, formId, callingUid);

    FormRecord tempFormRecord;
    ASSERT_TRUE(FormDataMgr::GetInstance().GetFormRecord(formId, tempFormRecord));

    auto testCase = std::make_shared<FormSysEventReceiver>();
    testCase->OnReceiveEvent(eventData);

    ASSERT_TRUE(FormDataMgr::GetInstance().GetFormRecord(formId, tempFormRecord));

    ClearFormRecord(formId);

    GTEST_LOG_(INFO) << "fms_form_sys_event_receiver_test_007 end";
}

/*
 * Feature: FormMgrService
 * Function: FormMgr
 * SubFunction: OnReceiveEvent Functions
 * FunctionPoints: FormMgr OnReceiveEvent interface
 * EnvConditions: Mobile that can run ohos test framework
 * CaseDescription: Verify if HandleProviderUpdated works.
 * [COMMON_EVENT_ABILITY_UPDATED] ProviderFormUpdated return true. refresh form.
 */

HWTEST_F(FmsFormSysEventReceiverTest, OnReceiveEvent_008, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "fms_form_sys_event_receiver_test_008 start";

    std::string bundle = FORM_PROVIDER_BUNDLE_NAME;
    int64_t formId = 0x0ffabcdf00000000;
    int callingUid {15};
    std::string actionType = EventFwk::CommonEventSupport::COMMON_EVENT_ABILITY_UPDATED;
    EventFwk::CommonEventData eventData;
    CreateEventData(bundle, formId, callingUid, actionType, eventData);

    // CreateFormRecordAndFormInfo
    FormItemInfo record;
    record.SetFormId(formId);
    record.SetProviderBundleName(bundle);
    record.SetModuleName(PARAM_PROVIDER_MODULE_NAME); // model name
    record.SetAbilityName(FORM_PROVIDER_ABILITY_NAME); // ability name
    record.SetFormName(PARAM_FORM_NAME); // form name
    record.SetSpecificationId(PARAM_FORM_DIMENSION_VALUE);
    record.SetTemporaryFlag(true);

    FormDataMgr::GetInstance().AllotFormRecord(record, callingUid);
    FormRecord realFormRecord;
    FormDataMgr::GetInstance().GetFormRecord(formId, realFormRecord);
    FormDBInfo formDBInfo(formId, realFormRecord);
    FormDbCache::GetInstance().SaveFormInfo(formDBInfo);
    FormDataMgr::GetInstance().AllotFormHostRecord(record, token_, formId, callingUid);

    FormRecord tempFormRecord;
    ASSERT_TRUE(FormDataMgr::GetInstance().GetFormRecord(formId, tempFormRecord));

    auto testCase = std::make_shared<FormSysEventReceiver>();
    testCase->OnReceiveEvent(eventData);

    ASSERT_TRUE(FormDataMgr::GetInstance().GetFormRecord(formId, tempFormRecord));

    ClearFormRecord(formId);

    GTEST_LOG_(INFO) << "fms_form_sys_event_receiver_test_008 end";
}

/*
 * Feature: FormMgrService
 * Function: FormMgr
 * SubFunction: OnReceiveEvent Functions
 * FunctionPoints: FormMgr OnReceiveEvent interface
 * EnvConditions: Mobile that can run ohos test framework
 * CaseDescription: Verify if HandleProviderUpdated works.
 * [COMMON_EVENT_PACKAGE_CHANGED] ProviderFormUpdated return false. delete formRecord.
 */
HWTEST_F(FmsFormSysEventReceiverTest, OnReceiveEvent_009, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "fms_form_sys_event_receiver_test_009 start";

    std::string bundle = FORM_PROVIDER_BUNDLE_NAME;
    int64_t formId = 0x0ffabcdf00000000;
    int callingUid {0};
    CreateProviderData();
    std::string actionType = EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED;
    EventFwk::CommonEventData eventData;
    CreateEventData(bundle, formId, callingUid, actionType, eventData);
    CreateFormRecordAndFormInfo(bundle, formId, callingUid);

    FormRecord tempFormRecord;
    ASSERT_TRUE(FormDataMgr::GetInstance().GetFormRecord(formId, tempFormRecord));

    auto testCase = std::make_shared<FormSysEventReceiver>();
    testCase->OnReceiveEvent(eventData);

    ASSERT_TRUE(FormDataMgr::GetInstance().GetFormRecord(formId, tempFormRecord));

    ClearFormRecord(formId);

    // clear provider data
    FormInfoMgr::GetInstance().bundleFormInfoMap_.clear();
    GTEST_LOG_(INFO) << "fms_form_sys_event_receiver_test_009 end";
}

/*
 * Feature: FormMgrService
 * Function: FormMgr
 * SubFunction: OnReceiveEvent Functions
 * FunctionPoints: FormMgr OnReceiveEvent interface
 * EnvConditions: Mobile that can run ohos test framework
 * CaseDescription: Verify if HandleProviderUpdated works.
 * [COMMON_EVENT_PACKAGE_CHANGED] ProviderFormUpdated return true. refresh form.
 */
HWTEST_F(FmsFormSysEventReceiverTest, OnReceiveEvent_0010, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "fms_form_sys_event_receiver_test_0010 start";

    std::string bundle = FORM_PROVIDER_BUNDLE_NAME;
    int64_t formId = 0x0ffabcdf00000000;
    int callingUid {0};
    std::string actionType = EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED;
    EventFwk::CommonEventData eventData;
    CreateEventData(bundle, formId, callingUid, actionType, eventData);
    CreateFormRecordAndFormInfo(bundle, formId, callingUid);

    FormRecord tempFormRecord;
    ASSERT_TRUE(FormDataMgr::GetInstance().GetFormRecord(formId, tempFormRecord));

    auto testCase = std::make_shared<FormSysEventReceiver>();
    testCase->OnReceiveEvent(eventData);

    ASSERT_TRUE(FormDataMgr::GetInstance().GetFormRecord(formId, tempFormRecord));

    ClearFormRecord(formId);

    GTEST_LOG_(INFO) << "fms_form_sys_event_receiver_test_0010 end";
}

namespace {
constexpr const char *CUSTOM_HYBRID_DEVICE_MODE_CHANGE_ACTION = "CUSTOM_HYBRID_PAD_MODE_CHANGE";
constexpr int32_t DEVICE_MODE_MAIN_USER_ID = 100;
constexpr int32_t RELOAD_POLL_INTERVAL_MS = 20;
constexpr int32_t RELOAD_POLL_TIMEOUT_MS = 5000;

// Expected target user of HandleDeviceModeChange: active user if reported, otherwise fallback 100.
int32_t GetExpectedReloadUserId()
{
    std::vector<int32_t> activeUsers;
    FormUtil::GetActiveUsers(activeUsers);
    return activeUsers.empty() ? DEVICE_MODE_MAIN_USER_ID : activeUsers.front();
}

// True once the reload chain for userId is registered in-flight or already finished (per mode).
bool IsReloadTriggered(int32_t userId)
{
    auto &infoMgr = FormInfoMgr::GetInstance();
    std::shared_lock<std::shared_mutex> lock(infoMgr.reloadUserIdsMutex_);
    if (infoMgr.reloadUserIds_.count(userId) != 0 || infoMgr.secondReloadUserIds_.count(userId) != 0) {
        return true;
    }
    return infoMgr.reloadingCtxs_.find(userId) != infoMgr.reloadingCtxs_.end();
}

// Poll the queued HandleDeviceModeChange task until the reload chain is observable.
::testing::AssertionResult WaitReloadTriggered(int32_t userId)
{
    for (int32_t waited = 0; waited < RELOAD_POLL_TIMEOUT_MS; waited += RELOAD_POLL_INTERVAL_MS) {
        if (IsReloadTriggered(userId)) {
            return ::testing::AssertionSuccess();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(RELOAD_POLL_INTERVAL_MS));
    }
    return ::testing::AssertionFailure() << "reload for userId " << userId << " not triggered in time";
}

void ClearReloadBookkeeping(int32_t userId)
{
    auto &infoMgr = FormInfoMgr::GetInstance();
    std::unique_lock<std::shared_mutex> lock(infoMgr.reloadUserIdsMutex_);
    infoMgr.reloadUserIds_.erase(userId);
    infoMgr.secondReloadUserIds_.erase(userId);
    infoMgr.reloadingCtxs_.erase(userId);
}
} // namespace

/*
 * Feature: FormSysEventReceiver
 * Function: HandleDeviceModeChange
 * SubFunction: Device mode change reload
 * FunctionPoints: HandleDeviceModeChange schedules ReloadFormInfos
 * EnvConditions: ohos test framework
 * CaseDescription: HandleDeviceModeChange schedules a delayed queue task which triggers
 * FormInfoMgr::ReloadFormInfos for the active user (fallback MAIN_USER_ID 100 when
 * no active user is reported).
 */
HWTEST_F(FmsFormSysEventReceiverTest, HandleDeviceModeChange_001, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "handle_device_mode_change_001 start";
    auto testCase = std::make_shared<FormSysEventReceiver>();
    int32_t expectedUserId = GetExpectedReloadUserId();
    ClearReloadBookkeeping(expectedUserId);

    testCase->HandleDeviceModeChange();
    EXPECT_TRUE(WaitReloadTriggered(expectedUserId))
        << "HandleDeviceModeChange should trigger ReloadFormInfos for userId " << expectedUserId;

    ClearReloadBookkeeping(expectedUserId);
    GTEST_LOG_(INFO) << "handle_device_mode_change_001 end";
}

/*
 * Feature: FormSysEventReceiver
 * Function: OnReceiveEvent
 * SubFunction: device mode change reload
 * FunctionPoints: OnReceiveEvent dispatches CUSTOM_HYBRID_PAD_MODE_CHANGE to HandleDeviceModeChange
 * EnvConditions: ohos test framework
 * CaseDescription: A common event with action CUSTOM_HYBRID_PAD_MODE_CHANGE and empty bundle
 * passes the actionSet gate and reaches HandleDeviceModeChange, triggering the reload chain.
 */
HWTEST_F(FmsFormSysEventReceiverTest, OnReceiveEvent_DeviceModeChange_002, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "on_receive_event_device_mode_change_002 start";
    int32_t expectedUserId = GetExpectedReloadUserId();
    ClearReloadBookkeeping(expectedUserId);

    Want want;
    want.SetAction(CUSTOM_HYBRID_DEVICE_MODE_CHANGE_ACTION);
    EventFwk::CommonEventData eventData;
    eventData.SetWant(want);

    auto testCase = std::make_shared<FormSysEventReceiver>();
    EXPECT_NO_FATAL_FAILURE(testCase->OnReceiveEvent(eventData));
    EXPECT_TRUE(WaitReloadTriggered(expectedUserId))
        << "device mode change event should be dispatched to HandleDeviceModeChange for userId " << expectedUserId;

    ClearReloadBookkeeping(expectedUserId);
    GTEST_LOG_(INFO) << "on_receive_event_device_mode_change_002 end";
}

/*
 * Feature: FormSysEventReceiver
 * Function: OnReceiveEvent
 * SubFunction: Invalid param gate
 * FunctionPoints: Empty action is rejected before dispatch
 * EnvConditions: ohos test framework
 * CaseDescription: An event with empty action and empty bundle returns early and must not
 * trigger any reload chain.
 */
HWTEST_F(FmsFormSysEventReceiverTest, OnReceiveEvent_DeviceModeChange_003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "on_receive_event_device_mode_change_003 start";
    int32_t expectedUserId = GetExpectedReloadUserId();
    ClearReloadBookkeeping(expectedUserId);

    Want want; // empty action, empty bundle
    EventFwk::CommonEventData eventData;
    eventData.SetWant(want);

    auto testCase = std::make_shared<FormSysEventReceiver>();
    EXPECT_NO_FATAL_FAILURE(testCase->OnReceiveEvent(eventData));
    // Early return happens on the calling thread; give the queue a window to prove no task leaked.
    std::this_thread::sleep_for(std::chrono::milliseconds(RELOAD_POLL_INTERVAL_MS));
    EXPECT_FALSE(IsReloadTriggered(expectedUserId))
        << "empty-action event must not trigger any reload chain";

    GTEST_LOG_(INFO) << "on_receive_event_device_mode_change_003 end";
}

}
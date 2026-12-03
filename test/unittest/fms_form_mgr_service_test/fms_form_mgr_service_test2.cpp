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

#include <chrono>
#include <cstdint>
#include <dirent.h>
#include <fstream>
#include <gtest/gtest.h>
#include <string>
#include <thread>

#include "access_token.h"
#include "form_constants.h"
#include "form_mgr_errors.h"
#define private public
#include "bms_mgr/form_bms_helper.h"
#include "data_center/form_data_mgr.h"
#include "common/event/form_event_util.h"
#include "form_mgr/form_mgr_service.h"
#include "tokenid_kit.h"
#include "data_center/form_info/form_info_mgr.h"
#undef private
#include "mock_form_provider_client.h"
#include "ipc_types.h"
#include "fms_log_wrapper.h"
#include "accesstoken_kit.h"
#include "ams_mgr/form_ams_helper.h"
#include "ability_info.h"
#include "bundle_mgr_interface.h"
#include "gmock/gmock.h"
#include "mock_ability_manager.h"
#include "mock_form_params.h"
#include "system_ability_definition.h"
#include "inner/mock_form_mgr_service.h"
#include "inner/mock_form_util.h"
#include "inner/mock_form_bms_helper.h"
#include "inner/mock_form_mgr_adapter_facade.h"
#include "inner/mock_form_data_mgr.h"
#include "form_instance.h"
#include "template_form_detail_info.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;
using namespace OHOS::Security::AccessToken;
using namespace OHOS::AAFwk;

extern void MockCheckAcrossLocalAccountsPermission(bool mockRet);
extern void MockCheckInvalidForm(int32_t mockRet);
extern void MockVerifyCallingPermission(bool mockRet);
extern void MockIsSystemAppByFullTokenID(bool mockRet);
extern void MockGetAbilityManager(sptr<AAFwk::IAbilityManager> abilityManager);
#ifdef THEME_MGR_ENABLE
extern void MockSetThemeManagerAddFormResult(int mockRet);
#endif

namespace {
const std::string NAME_FORM_MGR_SERVICE = "FormMgrService";
const int32_t APP_600 = 600;
using BundleInfoMap = std::unordered_map<std::string, std::shared_ptr<BundleFormInfo>>;
const std::string BUNDLE_NAME = "bundleName";
const std::string MODULE_NAME = "moduleName";
const std::string ABILITY_NAME = "abilityName";
const std::string FORM_NAME = "formName";

const BundleInfoMap CreateBundleFormInfoMapWithTemplateForm(bool isTemplateForm = false)
{
    std::unordered_map<std::string, std::shared_ptr<BundleFormInfo>> bundleFormInfoMap;
    std::shared_ptr<BundleFormInfo> bundleFormInfo = std::make_shared<BundleFormInfo>(BUNDLE_NAME);
    FormInfo formInfo;
    formInfo.bundleName = BUNDLE_NAME;
    formInfo.abilityName = ABILITY_NAME;
    formInfo.moduleName = MODULE_NAME;
    formInfo.name = FORM_NAME;
    formInfo.updateEnabled = true;
    formInfo.updateDuration = 1;
    formInfo.scheduledUpdateTime = "06:06";
    formInfo.formVisibleNotify = true;
    formInfo.supportDimensions = {
        static_cast<int32_t>(Constants::Dimension::DIMENSION_1_2),
        static_cast<int32_t>(Constants::Dimension::DIMENSION_2_2),
        static_cast<int32_t>(Constants::Dimension::DIMENSION_2_1),
        static_cast<int32_t>(Constants::Dimension::DIMENSION_6_4)
    };
    formInfo.defaultDimension = 1;
    formInfo.supportShapes = {1};
    formInfo.isTemplateForm = isTemplateForm;
    FormInfoStorage formInfoStorage;
    formInfoStorage.userId = 0;
    formInfoStorage.formInfos.push_back(formInfo);
    bundleFormInfo->formInfoStorages_.emplace_back(formInfoStorage);
    bundleFormInfoMap.emplace(BUNDLE_NAME, bundleFormInfo);
    return bundleFormInfoMap;
}

class MockBundleMgrProxy : public IRemoteProxy<IBundleMgr> {
public:
    explicit MockBundleMgrProxy(const sptr<IRemoteObject> &impl) : IRemoteProxy<IBundleMgr>(impl)
    {}
    virtual ~MockBundleMgrProxy()
    {}

    MOCK_METHOD5(QueryAbilityInfo, bool(const Want &want, int32_t flags, int32_t userId, AbilityInfo &abilityInfo,
        const sptr<IRemoteObject> &callBack));
    bool QueryAbilityInfo(const AAFwk::Want &want, AbilityInfo &abilityInfo) override
    {
        return true;
    }

    std::string GetAppType(const std::string &bundleName) override
    {
        return "system";
    }

    int GetUidByBundleName(const std::string &bundleName, const int userId) override
    {
        if (bundleName.compare("com.form.host.app600") == 0) {
            return APP_600;
        }
        return 0;
    }

    bool GetBundleNameForUid(const int uid, std::string &bundleName) override
    {
        bundleName = "com.form.service";
        return true;
    }

    int32_t GetNameForUid(const int uid, std::string &bundleName) override
    {
        return GetNameForUid_;
    };

    bool GetFormsInfoByApp(const std::string &bundleName, std::vector<FormInfo> &formInfo) override
    {
        return false;
    };
    bool GetFormsInfoByModule(const std::string &bundleName, const std::string &moduleName,
    std::vector<FormInfo> &formInfo) override
    {
        return false;
    };

    ErrCode GetBundlePackInfo(const std::string &bundleName, int32_t flags,
        BundlePackInfo &bundlePackInfo, int32_t userId = Constants::UNSPECIFIED_USERID) override
    {
        GTEST_LOG_(INFO) << "GetBundlePackInfo int32_t";
        return GetBundlePackInfo_;
    }

    ErrCode GetBundlePackInfo(const std::string &bundleName, const BundlePackFlag flag,
        BundlePackInfo &bundlePackInfo, int32_t userId = Constants::UNSPECIFIED_USERID) override
    {
        GTEST_LOG_(INFO) << "GetBundlePackInfo BundlePackFlag";
        return GetBundlePackInfo_;
    }

    bool SetModuleRemovable(
        const std::string &bundleName, const std::string &moduleName, bool isEnable) override
    {
        return setModuleRemovable_;
    }

    sptr<IBundleInstaller> GetBundleInstaller() override
    {
        return nullptr;
    }

    ErrCode GetBundlePackInfo_ = ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    bool setModuleRemovable_ = false;
    int32_t GetNameForUid_ = ERR_OK;
};

class FmsFormMgrServiceTest2 : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void FmsFormMgrServiceTest2::SetUpTestCase()
{}

void FmsFormMgrServiceTest2::TearDownTestCase()
{}

void FmsFormMgrServiceTest2::SetUp()
{}

void FmsFormMgrServiceTest2::TearDown()
{}

/**
 * @tc.number: FormMgrService_0081
 * @tc.name: test UpdateProxyForm function.
 * @tc.desc: Verify that the UpdateProxyForm interface is called normally
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0081, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0081 start";
    FormMgrService formMgrService;
    int64_t formId = 1;
    const FormProviderData formBindingData;
    const std::vector<FormDataProxy> formDataProxies;
    ErrCode ret = formMgrService.UpdateProxyForm(formId, formBindingData, formDataProxies);
    EXPECT_EQ(ERR_OK, ret);
    GTEST_LOG_(INFO) << "FormMgrService_0081 end";
}

/**
 * @tc.number: FormMgrService_0082
 * @tc.name: test RegisterRemoveObserver function.
 * @tc.desc: Verify that the RegisterRemoveObserver interface delegates to facade and returns OK.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0082, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0082 start";
    FormMgrService formMgrService;
    std::string bundleName = "bundleName";
    const sptr<IRemoteObject> callerToken = nullptr;
    ErrCode ret = formMgrService.RegisterRemoveObserver(bundleName, callerToken);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_0082 end";
}

/**
 * @tc.number: FormMgrService_0083
 * @tc.name: test RequestPublishProxyForm function.
 * @tc.desc: Verify that the RequestPublishProxyForm interface delegates to facade and returns OK.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0083, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0083 start";
    FormMgrService formMgrService;
    Want want;
    bool withFormBindingData = true;
    std::unique_ptr<FormProviderData> formBindingData;
    int64_t formId = 1;
    const std::vector<FormDataProxy> formDataProxies;
    ErrCode ret = formMgrService.RequestPublishProxyForm(want, withFormBindingData, formBindingData,
        formId, formDataProxies);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_0083 end";
}

/**
 * @tc.number: FormMgrService_0085
 * @tc.name: test BackgroundEvent function.
 * @tc.desc: Verify that the BackgroundEvent interface delegates to facade, with CheckInvalidForm gating.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0085, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0085 start";
    FormMgrService formMgrService;
    int64_t formId = 1;
    Want want;
    const sptr<IRemoteObject> callerToken = nullptr;
    MockCheckInvalidForm(ERR_APPEXECFWK_FORM_COMMON_CODE);
    int ret = formMgrService.BackgroundEvent(formId, want, callerToken);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_COMMON_CODE);

    MockCheckInvalidForm(ERR_OK);
    ret = formMgrService.BackgroundEvent(formId, want, callerToken);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_0085 end";
}

/**
 * @tc.number: FormMgrService_0086
 * @tc.name: test RegisterFormRouterProxy function.
 * @tc.desc: Verify that the RegisterFormRouterProxy interface delegates to facade and returns OK.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0086, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0086 start";
    FormMgrService formMgrService;
    int64_t formId = 1;
    std::vector<int64_t> formIds;
    formIds.emplace_back(formId);
    const sptr<IRemoteObject> callerToken = new (std::nothrow) MockFormProviderClient();
    int ret = formMgrService.RegisterFormRouterProxy(formIds, callerToken);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_0086 end";
}

/**
 * @tc.number: FormMgrService_0087
 * @tc.name: test UnregisterFormRouterProxy function.
 * @tc.desc: Verify that the UnregisterFormRouterProxy interface delegates to facade and returns OK.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0087, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0087 start";
    FormMgrService formMgrService;
    int64_t formId = 1;
    std::vector<int64_t> formIds;
    formIds.emplace_back(formId);
    int ret = formMgrService.UnregisterFormRouterProxy(formIds);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_0087 end";
}

/**
 * @tc.number: FormMgrService_0090
 * @tc.name: test GetFormInstancesByFilter function.
 * @tc.desc: Verify that the GetFormInstancesByFilter interface is called normally
 * and the return value is ERR_APPEXECFWK_FORM_INVALID_PARAM.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0090, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0090 start";
    MockIsSACall(true);
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    FormMgrService formMgrService;
    FormInstancesFilter formInstancesFilter;
    std::vector<FormInstance> formInstances;
    EXPECT_EQ(ERR_APPEXECFWK_FORM_INVALID_PARAM,
        formMgrService.GetFormInstancesByFilter(formInstancesFilter, formInstances));
    GTEST_LOG_(INFO) << "FormMgrService_0090 end";
}

/**
 * @tc.number: FormMgrService_0093
 * @tc.name: test GetFormInstanceById function.
 * @tc.desc: Verify that the GetFormInstanceById interface is called normally
 * and the return value is ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0093, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0093 start";
    MockIsSACall(true);
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    FormMgrService formMgrService;
    int64_t formId = 800;
    FormInstance formInstance;
    EXPECT_EQ(ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED, formMgrService.GetFormInstanceById(formId, formInstance));
    GTEST_LOG_(INFO) << "FormMgrService_0093 end";
}

/**
 * @tc.number: FormMgrService_0096
 * @tc.name: test HasFormVisible function.
 * @tc.desc: Verify that the HasFormVisible interface is called normally and return value is true.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0096, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0096 start";
    FormMgrService formMgrService;
    uint32_t tokenId = 1;
    MockIsSACall(true);
    MockHasFormVisible(true);
    EXPECT_TRUE(formMgrService.HasFormVisible(tokenId));
    GTEST_LOG_(INFO) << "FormMgrService_0096 end";
}

/**
 * @tc.number: FormMgrService_0098
 * @tc.name: test StartAbility function.
 * @tc.desc: Verify that the StartAbility interface is called normally
 * and the return value is ERR_OK.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0098, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0098 start";
    MockIsSACall(true);
    MockIsSystemAppByFullTokenID(true);
    FormMgrService formMgrService;
    std::string str = "aa";
    Want want;
    want.SetElementName("", "");
    want.SetParam(Constants::PARAM_MODULE_NAME_KEY, str);
    const sptr<IRemoteObject> callerToken = nullptr;
    MockGetAbilityManager(new MockAbilityMgrService());
    EXPECT_EQ(formMgrService.StartAbility(want, callerToken), ERR_APPEXECFWK_FORM_NO_SUCH_ABILITY);

    want.SetElementName("bundleName", "abilityName");
    MockGetAbilityManager(nullptr);
    EXPECT_EQ(formMgrService.StartAbility(want, callerToken), ERR_APPEXECFWK_FORM_COMMON_CODE);

    MockGetAbilityManager(new MockAbilityMgrService());
    EXPECT_EQ(formMgrService.StartAbility(want, callerToken), ERR_OK);
    MockIsSACall(false);

    GTEST_LOG_(INFO) << "FormMgrService_0098 end";
}

/**
 * @tc.number: FormMgrService_0101
 * @tc.name: test UpdateFormLocation function.
 * @tc.desc: Verify that the UpdateFormLocation interface is called normally
 * and the return value is ERR_OK.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0101, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0101 start";
    MockIsSACall(true);
    FormMgrService formMgrService;
    int64_t formId = 1;
    int32_t formLocation = 1;
    EXPECT_EQ(ERR_OK, formMgrService.UpdateFormLocation(formId, formLocation));
    GTEST_LOG_(INFO) << "FormMgrService_0101 end";
}

/**
 * @tc.number: FormMgrService_0102
 * @tc.name: test RegisterPublishFormInterceptor function.
 * @tc.desc: Verify that the RegisterPublishFormInterceptor interface is called normally
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0102, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0102 start";
    FormMgrService formMgrService;
    const sptr<IRemoteObject> callerToken = nullptr;
    const sptr<IRemoteObject> impl;
    const sptr<IBundleMgr> bundleManager = new (std::nothrow) MockBundleMgrProxy(impl);
    FormBmsHelper::GetInstance().SetBundleManager(bundleManager);
    EXPECT_EQ(formMgrService.RegisterPublishFormInterceptor(callerToken), ERR_APPEXECFWK_FORM_PERMISSION_DENY);

    GTEST_LOG_(INFO) << "FormMgrService_0102 end";
}

/**
 * @tc.number: FormMgrService_0103
 * @tc.name: test UnregisterPublishFormInterceptor function.
 * @tc.desc: Verify that the UnregisterPublishFormInterceptor interface is called normally
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0103, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0103 start";
    FormMgrService formMgrService;
    const sptr<IRemoteObject> callerToken = nullptr;
    const sptr<IRemoteObject> impl;
    const sptr<IBundleMgr> bundleManager = new (std::nothrow) MockBundleMgrProxy(impl);
    FormBmsHelper::GetInstance().SetBundleManager(bundleManager);
    EXPECT_EQ(formMgrService.UnregisterPublishFormInterceptor(callerToken), ERR_APPEXECFWK_FORM_PERMISSION_DENY);

    GTEST_LOG_(INFO) << "FormMgrService_0103 end";
}

/**
 * @tc.number: FormMgrService_0106
 * @tc.name: test GetCurrentDateTime function.
 * @tc.desc: Verify that the GetCurrentDateTime interface is called normally
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0106, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0106 start";
    FormMgrService formMgrService;
    std::vector<int64_t> formIds;
    Want want;
    MockIsSACall(true);
    ErrCode ret = formMgrService.RecoverForms(formIds, want);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_INVALID_PARAM);

    GTEST_LOG_(INFO) << "FormMgrService_0106 end";
}

/**
 * @tc.number: FormMgrService_0107
 * @tc.name: test GetFormsCount function.
 * @tc.desc: Direct service-layer call delegates to the adapter facade (mock returns ERR_OK);
 *           the system-app gate is enforced by the IPC dispatch policy, not here.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0107, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0107 start";
    FormMgrService formMgrService;
    bool isTempFormFlag = true;
    int32_t formCount;
    EXPECT_EQ(formMgrService.GetFormsCount(isTempFormFlag, formCount), ERR_OK);

    GTEST_LOG_(INFO) << "FormMgrService_0107 end";
}

/**
 * @tc.number: FormMgrService_0108
 * @tc.name: test GetHostFormsCount function.
 * @tc.desc: Direct service-layer call delegates to the adapter facade (mock returns ERR_OK);
 *           the system-app gate is enforced by the IPC dispatch policy, not here.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0108, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0108 start";
    FormMgrService formMgrService;
    std::string bundleName = "bundleName";
    int32_t formCount;
    EXPECT_EQ(formMgrService.GetHostFormsCount(bundleName, formCount), ERR_OK);

    GTEST_LOG_(INFO) << "FormMgrService_0108 end";
}

/**
 * @tc.number: FormMgrService_0109
 * @tc.name: test GetFormInstanceById function.
 * @tc.desc: Verify that the GetFormInstanceById interface is called normally
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0109, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0109 start";
    FormMgrService formMgrService;
    const int64_t formId = 1;
    FormInstance formInstance;
    bool isUnusedInclude = false;
    ErrCode ret = formMgrService.GetFormInstanceById(formId, isUnusedInclude, formInstance);
    EXPECT_EQ(ret, ERR_OK);
    // The facade leaves the out-param untouched on the normal path; pin the default value.
    EXPECT_EQ(formInstance.formId, 0);
    GTEST_LOG_(INFO) << "FormMgrService_0109 end";
}

/**
 * @tc.number: FormMgrService_0110
 * @tc.name: test RegisterClickEventObserver function.
 * @tc.desc: Verify that the RegisterClickEventObserver interface is called normally
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0110, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0110 start";
    FormMgrService formMgrService;
    const sptr<IRemoteObject> callerToken = new (std::nothrow) MockFormProviderClient();
    const std::string bundleName = "";
    const std::string formEventType = "";

    ErrCode ret = formMgrService.RegisterClickEventObserver(bundleName, formEventType, nullptr);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_INVALID_PARAM);
    MockIsSACall(true);
    ret = formMgrService.RegisterClickEventObserver(bundleName, formEventType, callerToken);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_0110 end";
}

/**
 * @tc.number: FormMgrService_0111
 * @tc.name: test UnregisterClickEventObserver function.
 * @tc.desc: Verify that the UnregisterClickEventObserver interface is called normally
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0111, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0111 start";
    FormMgrService formMgrService;
    const sptr<IRemoteObject> callerToken = new (std::nothrow) MockFormProviderClient();
    const std::string bundleName = "";
    const std::string formEventType = "";

    ErrCode ret = formMgrService.UnregisterClickEventObserver(bundleName, formEventType, nullptr);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_INVALID_PARAM);
    MockIsSACall(true);
    ret = formMgrService.UnregisterClickEventObserver(bundleName, formEventType, callerToken);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_0111 end";
}

/**
 * @tc.number: FormMgrService_0112
 * @tc.name: test SetFormsRecyclable function.
 * @tc.desc: Verify that the SetFormsRecyclable interface is called normally
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0112, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0112 start";
    FormMgrService formMgrService;
    std::vector<int64_t> formIds;
    MockIsSACall(true);
    ErrCode ret = formMgrService.SetFormsRecyclable(formIds);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_INVALID_PARAM);
    MockIsSACall(true);
    ret = formMgrService.SetFormsRecyclable(formIds);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_INVALID_PARAM);
    GTEST_LOG_(INFO) << "FormMgrService_0112 end";
}

/**
 * @tc.number: FormMgrService_0113
 * @tc.name: test RecycleForms function.
 * @tc.desc: Verify that the RecycleForms interface is called normally
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0113, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0113 start";
    FormMgrService formMgrService;
    std::vector<int64_t> formIds;
    Want want;
    MockIsSACall(true);
    ErrCode ret = formMgrService.RecycleForms(formIds, want);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_INVALID_PARAM);
    MockIsSACall(true);
    ret = formMgrService.RecycleForms(formIds, want);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_INVALID_PARAM);
    GTEST_LOG_(INFO) << "FormMgrService_0113 end";
}

/**
 * @tc.number: FormMgrService_0114
 * @tc.name: test updateForm function.
 * @tc.desc: Verify that the UpdateForm interface is called normally
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0114, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0114 start";
    FormMgrService formMgrService;
    const int64_t formId = 1;
    FormProviderData formProviderData;
    EXPECT_EQ(formMgrService.UpdateForm(formId, formProviderData), ERR_OK);

    GTEST_LOG_(INFO) << "FormMgrService_0114 end";
}

/**
 * @tc.number: FormMgrService_0115
 * @tc.name: test DumpFormTimerByFormId function.
 * @tc.desc: Verify that the DumpFormTimerByFormId interface is called normally
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0115, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0115 start";
    FormMgrService formMgrService;
    const int64_t formId = 1;
    std::string isTimingService;
    MockIsSACall(true);
    EXPECT_EQ(formMgrService.DumpFormTimerByFormId(formId, isTimingService), ERR_OK);

    GTEST_LOG_(INFO) << "FormMgrService_0115 end";
}

/**
 * @tc.number: FormMgrService_0116
 * @tc.name: test RecvFormShareInfoFromRemote function.
 * @tc.desc: Verify that the RecvFormShareInfoFromRemote interface is called normally
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0116, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0116 start";
    FormMgrService formMgrService;
    FormShareInfo formShareInfo;
    MockIsSACall(true);
    EXPECT_EQ(formMgrService.RecvFormShareInfoFromRemote(formShareInfo), ERR_OK);

    GTEST_LOG_(INFO) << "FormMgrService_0116 end";
}

/**
 * @tc.number: FormMgrService_0117
 * @tc.name: test CreateForm function.
 * @tc.desc: Verify that the CreateForm interface is called normally and the return value is ERR_OK.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0117, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0117 start";
    FormMgrService formMgrService;
    Want want;
    RunningFormInfo runningFormInfo;
    // Service delegates CreateForm to facade without perm check;
    // empty want/runningFormInfo reaches facade validation -> INVALID_PARAM.
    EXPECT_EQ(ERR_APPEXECFWK_FORM_INVALID_PARAM, formMgrService.CreateForm(want, runningFormInfo));
    GTEST_LOG_(INFO) << "FormMgrService_0117 end";
}

/**
 * @tc.number: FormMgrService_0118
 * @tc.name: test CreateForm function.
 * @tc.desc: Verify that the CreateForm interface is called normally and the return value is ERR_OK.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0118, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0118 start";
    FormMgrService formMgrService;
    Want want;
    want.SetParam(AppExecFwk::Constants::PARAM_THEME_KEY, true);
    RunningFormInfo runningFormInfo;
#ifdef THEME_MGR_ENABLE
    GTEST_LOG_(INFO) << "FormMgrService_0118 THEME_MGR_ENABLE defined";
    MockSetThemeManagerAddFormResult(ERR_OK);
    EXPECT_EQ(ERR_OK, formMgrService.CreateForm(want, runningFormInfo));
#else
    GTEST_LOG_(INFO) << "FormMgrService_0118 THEME_MGR_ENABLE undefined";
    EXPECT_EQ(ERR_APPEXECFWK_FORM_GET_SYSMGR_FAILED, formMgrService.CreateForm(want, runningFormInfo));
#endif

    GTEST_LOG_(INFO) << "FormMgrService_0118 end";
}

/**
 * @tc.number: FormMgrService_0120
 * @tc.name: test SetPublishFormResult function.
 * @tc.desc: Verify that the SetPublishFormResult interface is called normally and the return value is ERR_OK.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0120, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0120 start";
    MockIsSACall(true);
    FormMgrService formMgrService;
    int64_t formId = 1;
    Constants::PublishFormResult result {Constants::PublishFormErrorCode::SUCCESS, ""};
    EXPECT_EQ(formMgrService.SetPublishFormResult(formId, result), ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_0120 end";
}

/**
 * @tc.number: FormMgrService_0121
 * @tc.name: test AcquireAddFormResult function.
 * @tc.desc: Verify that the AcquireAddFormResult interface is called normally and the return value is ERR_OK.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0121, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0121 start";
    MockIsSACall(true);
    FormMgrService formMgrService;
    int64_t formId = 1;
    EXPECT_EQ(formMgrService.AcquireAddFormResult(formId), ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_0121 end";
}

/**
 * @tc.number: FormMgrService_0124
 * @tc.name: test BatchRefreshForms function.
 * @tc.desc: Verify that the BatchRefreshForms interface is called normally.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0124, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0124 start";
    FormMgrService formMgrService;
    MockIsSACall(true);
    int32_t formRefreshType = Constants::REFRESH_ALL_FORM;
    EXPECT_EQ(ERR_OK, formMgrService.BatchRefreshForms(formRefreshType));
    GTEST_LOG_(INFO) << "FormMgrService_0124 end";
}

/**
 * @tc.number: FormMgrService_0126
 * @tc.name: test IsFormBundleForbidden function.
 * @tc.desc: Verify that the IsFormBundleForbidden interface is called normally.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0126, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0126 start";
    FormMgrService formMgrService;
    MockIsSACall(true);
    std::string bundleName = "";
    EXPECT_FALSE(formMgrService.IsFormBundleForbidden(bundleName));
    GTEST_LOG_(INFO) << "FormMgrService_0126 end";
}

/**
 * @tc.number: FormMgrService_0127
 * @tc.name: test EnableForms function.
 * @tc.desc: Verify that the EnableForms interface is called normally.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0127, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0127 start";
    FormMgrService formMgrService;
    MockIsSACall(true);
    std::string bundleName = "bundleName";
    int32_t userId = 100;
    MockEnableForms(ERR_OK);
    EXPECT_EQ(formMgrService.EnableForms(bundleName, userId, true), ERR_OK);
}

/**
 * @tc.number: FormMgrService_0128
 * @tc.name: test RequestPublishFormWithSnapshot function.
 * @tc.desc: Verify that the RequestPublishFormWithSnapshot interface is called normally
 * and the return value is ERR_OK.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0128, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0128 start";
    FormMgrService formMgrService;
    Want want;
    bool withFormBindingData = true;
    std::unique_ptr<FormProviderData> formBindingData;
    int64_t formId = 1;
    std::string bundleName = "ohos.samples.FormApplication";
    want.SetParam(Constants::PARAM_BUNDLE_NAME_KEY, bundleName);
    MockIsSACall(false);
    ErrCode ret = formMgrService.RequestPublishFormWithSnapshot(want, withFormBindingData, formBindingData, formId);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_0128 end";
}

/**
 * @tc.number: FormMgrService_0130
 * @tc.name: test GetFormsInfoByFilter function.
 * @tc.desc: Verify that the GetFormsInfoByFilter interface the caller is a system app
 *           and permit Across Local Accounts Permission, the return value is ERR_OK.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0130, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0130 start";
    FormMgrService formMgrService;
    std::vector<FormInfo> formInfos;
    FormInfoFilter filter;
    MockIsSACall(true);
    MockCheckAcrossLocalAccountsPermission(true);
    EXPECT_EQ(ERR_OK, formMgrService.GetFormsInfoByFilter(filter, formInfos));
    GTEST_LOG_(INFO) << "FormMgrService_0130 end";
}

/**
 * @tc.number: FormMgrService_0135
 * @tc.name: test IsSystemAppForm function.
 * @tc.desc: !formRecords.empty()
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0135, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0135 start";
    FormMgrService formMgrService;
    std::string bundleName = "bundleName";
    EXPECT_FALSE(formMgrService.IsSystemAppForm(bundleName));
    GTEST_LOG_(INFO) << "FormMgrService_0135 end";
}

/**
 * @tc.number: FormMgrService_0137
 * @tc.name: test HasFormVisible function.
 * @tc.desc: formRecords.empty()
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0137, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0137 start";
    FormMgrService formMgrService;
    uint32_t tokenId = 1;
    MockHasFormVisible(false);
    EXPECT_FALSE(formMgrService.HasFormVisible(tokenId));
    GTEST_LOG_(INFO) << "FormMgrService_0137 end";
}

/**
 * @tc.number: FormMgrService_0139
 * @tc.name: test RegisterPublishFormInterceptor function.
 * @tc.desc: Verify that the RegisterPublishFormInterceptor interface is called normally
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0139, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0139 start";
    FormMgrService formMgrService;
    const sptr<IRemoteObject> callerToken = nullptr;
    EXPECT_EQ(formMgrService.RegisterPublishFormInterceptor(callerToken), ERR_APPEXECFWK_FORM_PERMISSION_DENY);
    EXPECT_EQ(formMgrService.UnregisterPublishFormInterceptor(callerToken), ERR_APPEXECFWK_FORM_PERMISSION_DENY);
    GTEST_LOG_(INFO) << "FormMgrService_0139 end";
}

/**
 * @tc.number: FormMgrService_0140
 * @tc.name: test RequestOverflow function.
 * @tc.desc: Verify that the RequestOverflow interface is called normally
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0140, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0140 start";
    FormMgrService formMgrService;
    const int64_t formId = 1;
    OverflowInfo overflowInfo;
    bool isOverflow = true;
    EXPECT_EQ(formMgrService.RequestOverflow(formId, overflowInfo, isOverflow), ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_0140 end";
}

/**
 * @tc.number: FormMgrService_0142
 * @tc.name: test RequestOverflow function.
 * @tc.desc: Verify that the RequestOverflow interface is called normally
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_0142, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_0142 start";
    FormMgrService formMgrService;
    const int64_t formId = 1;
    Rect rect;
    EXPECT_EQ(formMgrService.GetFormRect(formId, rect), ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_0142 end";
}

/**
 * @tc.number: FormMgrService_ChangeSceneAnimationState_0002
 * @tc.name: test ChangeSceneAnimationState system app success.
 * @tc.desc: Verify that ChangeSceneAnimationState returns success when caller is system app.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_ChangeSceneAnimationState_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_ChangeSceneAnimationState_0002 start";
    FormMgrService formMgrService;
    const int64_t formId = 1;
    int32_t state = 1;
    MockIsSACall(true);
    MockIsSystemAppByFullTokenID(true);
    EXPECT_EQ(formMgrService.ChangeSceneAnimationState(formId, state), ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_ChangeSceneAnimationState_0002 end";
}

/**
 * @tc.name: FormMgrService_ReloadForms_0001
 * @tc.desc: Verify ReloadForms
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_ReloadForms_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_ReloadForms_0001 start";
    FormMgrService formMgrService;
    int32_t reloadNum = 0;
    std::string moduleName = "testModule";
    std::string abilityName = "testAbility";
    std::string formName = "testForm";
    ErrCode ret = formMgrService.ReloadForms(reloadNum, moduleName, abilityName, formName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_CALLING_NOT_UI_ABILITY);
    GTEST_LOG_(INFO) << "FormMgrService_ReloadForms_0001 end";
}

/**
 * @tc.name: FormMgrService_ReloadAllForms_0001
 * @tc.desc: Verify ReloadForms
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_ReloadAllForms_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_ReloadAllForms_0001 start";
    FormMgrService formMgrService;
    int32_t reloadNum = 0;
    ErrCode ret = formMgrService.ReloadAllForms(reloadNum);
    EXPECT_EQ(ret, ERR_APPEXECFWK_CALLING_NOT_UI_ABILITY);
    GTEST_LOG_(INFO) << "FormMgrService_ReloadAllForms_0001 end";
}

/**
 * @tc.name: FormMgrService_IsFormDueControl_0001
 * @tc.desc: Verify IsFormDueControl
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_IsFormDueControl_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_IsFormDueControl_0001 start";
    FormMgrService formMgrService;
    FormMajorInfo formMajorInfo;
    bool ret = formMgrService.IsFormDueControl(formMajorInfo, true);
    EXPECT_FALSE(ret);
    GTEST_LOG_(INFO) << "FormMgrService_IsFormDueControl_0001 end";
}

/**
 * @tc.name: FormMgrService_SendNonTransparencyRatio_0001
 * @tc.desc: Verify SendNonTransparencyRatio
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_SendNonTransparencyRatio_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_SendNonTransparencyRatio_0001 start";
    FormMgrService formMgrService;
    int64_t formId = 10;
    int32_t ratio = 0;
    MockIsSACall(true);
    auto ret = formMgrService.SendNonTransparencyRatio(formId, ratio);
    EXPECT_EQ(ret, ERR_OK);

    // Service delegates directly without perm check; always returns ERR_OK.
    GTEST_LOG_(INFO) << "FormMgrService_SendNonTransparencyRatio_0001 end";
}

/**
 * @tc.name: FormMgrService_GetAllTemplateFormsInfo_0001
 * @tc.desc: Verify GetAllTemplateFormsInfo
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_GetAllTemplateFormsInfo_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_GetAllTemplateFormsInfo_0001 start";
    FormMgrService formMgrService;
    // FormInfoMgr is a process-wide singleton: isolate its map from prior test cases,
    // and clear the output vector between calls because production appends to it.
    FormInfoMgr::GetInstance().bundleFormInfoMap_.clear();
    std::vector<FormInfo> formInfos;

    // no SA call and no GET_BUNDLE_INFO_PRIVILEGED permission: denied
    MockIsSACall(false);
    MockVerifyCallingPermission(false);
    auto ret = formMgrService.GetAllTemplateFormsInfo(formInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_PERMISSION_DENY_BUNDLE);
    EXPECT_EQ(0, formInfos.size());

    // permission granted, empty map: no template form info
    MockIsSACall(true);
    formInfos.clear();
    ret = formMgrService.GetAllTemplateFormsInfo(formInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(0, formInfos.size());

    // only a normal form exists: still no template form info
    FormInfoMgr::GetInstance().bundleFormInfoMap_ = CreateBundleFormInfoMapWithTemplateForm();
    formInfos.clear();
    ret = formMgrService.GetAllTemplateFormsInfo(formInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(0, formInfos.size());

    // one template form exists: exactly one entry
    FormInfoMgr::GetInstance().bundleFormInfoMap_ = CreateBundleFormInfoMapWithTemplateForm(true);
    formInfos.clear();
    ret = formMgrService.GetAllTemplateFormsInfo(formInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(1, formInfos.size());

    GTEST_LOG_(INFO) << "FormMgrService_GetAllTemplateFormsInfo_0001 end";
}

/**
 * @tc.name: FormMgrService_GetTemplateFormsInfoByApp_0001
 * @tc.desc: Verify GetTemplateFormsInfoByApp
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_GetTemplateFormsInfoByApp_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_GetTemplateFormsInfoByApp_0001 start";
    FormMgrService formMgrService;
    // FormInfoMgr is a process-wide singleton: isolate its map from prior test cases,
    // and clear the output vector between calls because production appends to it.
    FormInfoMgr::GetInstance().bundleFormInfoMap_.clear();
    std::vector<FormInfo> formInfos;

    // empty bundle name is rejected before any lookup
    auto ret = formMgrService.GetTemplateFormsInfoByApp("", formInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_INVALID_PARAM);
    EXPECT_EQ(0, formInfos.size());

    // bundle missing from the map
    MockIsSACall(true);
    formInfos.clear();
    ret = formMgrService.GetTemplateFormsInfoByApp(BUNDLE_NAME, formInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED);
    EXPECT_EQ(0, formInfos.size());

    // only a normal form exists: no template form info
    FormInfoMgr::GetInstance().bundleFormInfoMap_ = CreateBundleFormInfoMapWithTemplateForm();
    formInfos.clear();
    ret = formMgrService.GetTemplateFormsInfoByApp(BUNDLE_NAME, formInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(0, formInfos.size());

    // one template form exists: exactly one entry
    FormInfoMgr::GetInstance().bundleFormInfoMap_ = CreateBundleFormInfoMapWithTemplateForm(true);
    formInfos.clear();
    ret = formMgrService.GetTemplateFormsInfoByApp(BUNDLE_NAME, formInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(1, formInfos.size());

    GTEST_LOG_(INFO) << "FormMgrService_GetTemplateFormsInfoByApp_0001 end";
}

/**
 * @tc.name: FormMgrService_GetTemplateFormsInfoByModule_0001
 * @tc.desc: Verify GetTemplateFormsInfoByModule
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_GetTemplateFormsInfoByModule_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_GetTemplateFormsInfoByModule_0001 start";
    FormMgrService formMgrService;
    // FormInfoMgr is a process-wide singleton: isolate its map from prior test cases,
    // and clear the output vector between calls because production appends to it.
    FormInfoMgr::GetInstance().bundleFormInfoMap_.clear();
    std::vector<FormInfo> formInfos;

    // empty bundle name is rejected before any lookup
    auto ret = formMgrService.GetTemplateFormsInfoByModule("", MODULE_NAME, formInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_INVALID_PARAM);
    EXPECT_EQ(0, formInfos.size());

    // bundle missing from the map
    MockIsSACall(true);
    formInfos.clear();
    ret = formMgrService.GetTemplateFormsInfoByModule(BUNDLE_NAME, MODULE_NAME, formInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED);
    EXPECT_EQ(0, formInfos.size());

    // only a normal form exists: no template form info
    FormInfoMgr::GetInstance().bundleFormInfoMap_ = CreateBundleFormInfoMapWithTemplateForm();
    formInfos.clear();
    ret = formMgrService.GetTemplateFormsInfoByModule(BUNDLE_NAME, MODULE_NAME, formInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(0, formInfos.size());

    // one template form exists: exactly one entry
    FormInfoMgr::GetInstance().bundleFormInfoMap_ = CreateBundleFormInfoMapWithTemplateForm(true);
    formInfos.clear();
    ret = formMgrService.GetTemplateFormsInfoByModule(BUNDLE_NAME, MODULE_NAME, formInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(1, formInfos.size());

    GTEST_LOG_(INFO) << "FormMgrService_GetTemplateFormsInfoByModule_0001 end";
}

/**
 * @tc.name: FormMgrService_GetFormIdsByFormLocation_003
 * @tc.desc: Verify GetFormIdsByFormLocation with invalid location (< OTHER)
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_GetFormIdsByFormLocation_003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_GetFormIdsByFormLocation_003 start";
    MockIsSACall(true);
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    FormMgrService formMgrService;
    int32_t formLocation = static_cast<int32_t>(Constants::FormLocation::OTHER) - 1;
    std::vector<std::string> formIds;
    EXPECT_EQ(ERR_APPEXECFWK_FORM_LOCATION_INVALID, formMgrService.GetFormIdsByFormLocation(formLocation, formIds));
    GTEST_LOG_(INFO) << "FormMgrService_GetFormIdsByFormLocation_003 end";
}

/**
 * @tc.name: FormMgrService_GetFormIdsByFormLocation_004
 * @tc.desc: Verify GetFormIdsByFormLocation with invalid location (FORM_LOCATION_END)
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_GetFormIdsByFormLocation_004, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_GetFormIdsByFormLocation_004 start";
    MockIsSACall(true);
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    FormMgrService formMgrService;
    int32_t formLocation = static_cast<int32_t>(Constants::FormLocation::FORM_LOCATION_END);
    std::vector<std::string> formIds;
    EXPECT_EQ(ERR_APPEXECFWK_FORM_LOCATION_INVALID, formMgrService.GetFormIdsByFormLocation(formLocation, formIds));
    GTEST_LOG_(INFO) << "FormMgrService_GetFormIdsByFormLocation_004 end";
}

/**
 * @tc.name: FormMgrService_GetFormIdsByFormLocation_005
 * @tc.desc: Verify GetFormIdsByFormLocation with DESKTOP location
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_GetFormIdsByFormLocation_005, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_GetFormIdsByFormLocation_005 start";
    MockIsSACall(true);
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    FormMgrService formMgrService;
    int32_t formLocation = static_cast<int32_t>(Constants::FormLocation::DESKTOP);
    std::vector<std::string> formIds;
    EXPECT_EQ(ERR_OK, formMgrService.GetFormIdsByFormLocation(formLocation, formIds));
    GTEST_LOG_(INFO) << "FormMgrService_GetFormIdsByFormLocation_005 end";
}

/**
 * @tc.number: FormMgrService_GetPublishedFormInfoById_0001
 * @tc.name: test GetPublishedFormInfoById success.
 * @tc.desc: Verify that GetPublishedFormInfoById returns success.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_GetPublishedFormInfoById_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_GetPublishedFormInfoById_0001 start";
    FormMgrService formMgrService;
    int64_t formId = 1;
    RunningFormInfo formInfo;
    MockGetCallerBundleName(ERR_OK);
    MockFormDataMgrGetPublishedFormInfoById(ERR_OK);
    int32_t ret = formMgrService.GetPublishedFormInfoById(formId, formInfo);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_GetPublishedFormInfoById_0001 end";
}

/**
 * @tc.number: FormMgrService_GetPublishedFormInfoById_0002
 * @tc.name: test GetPublishedFormInfoById failed.
 * @tc.desc: Verify that GetPublishedFormInfoById returns error when GetCallerBundleName fails.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_GetPublishedFormInfoById_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_GetPublishedFormInfoById_0002 start";
    FormMgrService formMgrService;
    int64_t formId = 1;
    RunningFormInfo formInfo;
    MockGetCallerBundleName(ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED);
    int32_t ret = formMgrService.GetPublishedFormInfoById(formId, formInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED);
    GTEST_LOG_(INFO) << "FormMgrService_GetPublishedFormInfoById_0002 end";
}

/**
 * @tc.number: FormMgrService_GetPublishedFormInfos_0001
 * @tc.name: test GetPublishedFormInfos success.
 * @tc.desc: Verify that GetPublishedFormInfos returns success.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_GetPublishedFormInfos_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_GetPublishedFormInfos_0001 start";
    FormMgrService formMgrService;
    std::vector<RunningFormInfo> formInfos;
    MockGetCallerBundleName(ERR_OK);
    MockFormDataMgrGetPublishedFormInfos(ERR_OK);
    int32_t ret = formMgrService.GetPublishedFormInfos(formInfos);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_GetPublishedFormInfos_0001 end";
}

/**
 * @tc.number: FormMgrService_GetPublishedFormInfos_0002
 * @tc.name: test GetPublishedFormInfos failed.
 * @tc.desc: Verify that GetPublishedFormInfos returns error when GetCallerBundleName fails.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_GetPublishedFormInfos_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_GetPublishedFormInfos_0002 start";
    FormMgrService formMgrService;
    std::vector<RunningFormInfo> formInfos;
    MockGetCallerBundleName(ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED);
    int32_t ret = formMgrService.GetPublishedFormInfos(formInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED);
    GTEST_LOG_(INFO) << "FormMgrService_GetPublishedFormInfos_0002 end";
}

/**
 * @tc.number: FormMgrService_StartAbilityByCrossBundle_0003
 * @tc.name: test StartAbilityByCrossBundle PublishFormCrossBundleControl failed.
 * @tc.desc: Verify that StartAbilityByCrossBundle returns error when PublishFormCrossBundleControl fails.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_StartAbilityByCrossBundle_0003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_StartAbilityByCrossBundle_0003 start";
    FormMgrService formMgrService;
    Want want;
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    want.SetParam(Constants::FORM_MANAGER_SHOW_SINGLE_FORM_KEY, true);
    MockGetCallerBundleName(ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED);
    int32_t ret = formMgrService.StartAbilityByCrossBundle(want);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_INVALID_BUNDLENAME);
    GTEST_LOG_(INFO) << "FormMgrService_StartAbilityByCrossBundle_0003 end";
}

/**
 * @tc.number: FormMgrService_StartAbilityByCrossBundle_0004
 * @tc.name: test StartAbilityByCrossBundle foreground app success.
 * @tc.desc: Verify that StartAbilityByCrossBundle returns success when caller is system app,
 *           want has SHOW_SINGLE_FORM_KEY, caller bundle resolves, app is foreground, and
 *           StartFormHostPage succeeds.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_StartAbilityByCrossBundle_0004, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_StartAbilityByCrossBundle_0004 start";
    FormMgrService formMgrService;
    Want want;
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    want.SetParam(Constants::FORM_MANAGER_SHOW_SINGLE_FORM_KEY, true);
    MockGetCallerBundleName(ERR_OK);
    MockFormMgrAdapterFacadeIsForegroundApp(true);
    MockFormMgrAdapterFacadeStartFormHostPage(ERR_OK);
    int32_t ret = formMgrService.StartAbilityByCrossBundle(want);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_StartAbilityByCrossBundle_0004 end";
}

/**
 * @tc.number: FormMgrService_StartAbilityByCrossBundle_0005
 * @tc.name: test StartAbilityByCrossBundle non-foreground trust check.
 * @tc.desc: Verify that StartAbilityByCrossBundle returns NOT_TRUST when the caller is
 *           system app but the app is not in the foreground (foreground trust branch).
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_StartAbilityByCrossBundle_0005, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_StartAbilityByCrossBundle_0005 start";
    FormMgrService formMgrService;
    Want want;
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    want.SetParam(Constants::FORM_MANAGER_SHOW_SINGLE_FORM_KEY, true);
    MockGetCallerBundleName(ERR_OK);
    MockFormMgrAdapterFacadeIsForegroundApp(false);
    int32_t ret = formMgrService.StartAbilityByCrossBundle(want);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_NOT_TRUST);
    GTEST_LOG_(INFO) << "FormMgrService_StartAbilityByCrossBundle_0005 end";
}

/**
 * @tc.number: FormMgrService_CheckAcrossLocalAccountsPermission_0001
 * @tc.name: test CheckAcrossLocalAccountsPermission same user.
 * @tc.desc: Verify that CheckAcrossLocalAccountsPermission returns true for same user.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_CheckAcrossLocalAccountsPermission_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_CheckAcrossLocalAccountsPermission_0001 start";
    FormMgrService formMgrService;
    MockGetCallerUserId(100);
    MockGetCurrentAccountIdRet(100);
    bool result = formMgrService.CheckAcrossLocalAccountsPermission();
    EXPECT_TRUE(result);
    GTEST_LOG_(INFO) << "FormMgrService_CheckAcrossLocalAccountsPermission_0001 end";
}

/**
 * @tc.number: FormMgrService_CheckAcrossLocalAccountsPermission_0002
 * @tc.name: test CheckAcrossLocalAccountsPermission with permission.
 * @tc.desc: Verify that CheckAcrossLocalAccountsPermission returns true with permission.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_CheckAcrossLocalAccountsPermission_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_CheckAcrossLocalAccountsPermission_0002 start";
    FormMgrService formMgrService;
    MockGetCallerUserId(100);
    MockGetCurrentAccountIdRet(200);
    MockVerifyCallingPermission(true);
    bool result = formMgrService.CheckAcrossLocalAccountsPermission();
    EXPECT_TRUE(result);
    GTEST_LOG_(INFO) << "FormMgrService_CheckAcrossLocalAccountsPermission_0002 end";
}

/**
 * @tc.number: FormMgrService_IsFormBundleDebugSignature_0001
 * @tc.name: test IsFormBundleDebugSignature permission denied.
 * @tc.desc: Verify that IsFormBundleDebugSignature returns false when permission denied.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_IsFormBundleDebugSignature_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_IsFormBundleDebugSignature_0001 start";
    FormMgrService formMgrService;
    std::string bundleName = "com.example.test";
    MockIsSACall(false);
    MockIsSystemAppByFullTokenID(false);
    bool result = formMgrService.IsFormBundleDebugSignature(bundleName);
    EXPECT_FALSE(result);
    GTEST_LOG_(INFO) << "FormMgrService_IsFormBundleDebugSignature_0001 end";
}

/**
 * @tc.number: FormMgrService_IsFormBundleDebugSignature_0002
 * @tc.name: test IsFormBundleDebugSignature GetBundleInfo failed.
 * @tc.desc: Verify that IsFormBundleDebugSignature returns false when GetBundleInfo fails.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_IsFormBundleDebugSignature_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_IsFormBundleDebugSignature_0002 start";
    FormMgrService formMgrService;
    std::string bundleName = "com.example.test";
    MockIsSACall(true);
    MockFormBmsHelperGetBundleInfoByFlags(false);
    bool result = formMgrService.IsFormBundleDebugSignature(bundleName);
    EXPECT_FALSE(result);
    GTEST_LOG_(INFO) << "FormMgrService_IsFormBundleDebugSignature_0002 end";
}

/**
 * @tc.number: FormMgrService_IsFormBundleDebugSignature_0003
 * @tc.name: test IsFormBundleDebugSignature debug type.
 * @tc.desc: Verify that IsFormBundleDebugSignature returns true for debug type.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_IsFormBundleDebugSignature_0003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_IsFormBundleDebugSignature_0003 start";
    FormMgrService formMgrService;
    std::string bundleName = "com.example.test";
    MockIsSACall(true);
    MockFormBmsHelperGetBundleInfoByFlags(true, "debug");
    bool result = formMgrService.IsFormBundleDebugSignature(bundleName);
    EXPECT_TRUE(result);
    GTEST_LOG_(INFO) << "FormMgrService_IsFormBundleDebugSignature_0003 end";
}

/**
 * @tc.number: FormMgrService_IsFormBundleDebugSignature_0004
 * @tc.name: test IsFormBundleDebugSignature release type.
 * @tc.desc: Verify that IsFormBundleDebugSignature returns false for release type.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_IsFormBundleDebugSignature_0004, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_IsFormBundleDebugSignature_0004 start";
    FormMgrService formMgrService;
    std::string bundleName = "com.example.test";
    MockIsSACall(true);
    MockFormBmsHelperGetBundleInfoByFlags(true, "release");
    bool result = formMgrService.IsFormBundleDebugSignature(bundleName);
    EXPECT_FALSE(result);
    GTEST_LOG_(INFO) << "FormMgrService_IsFormBundleDebugSignature_0004 end";
}

/**
 * @tc.number: FormMgrService_OpenFormEditAbility_0001
 * @tc.name: test OpenFormEditAbility GetBundleName failed.
 * @tc.desc: Verify that OpenFormEditAbility returns error when GetBundleName fails.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_OpenFormEditAbility_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormEditAbility_0001 start";
    FormMgrService formMgrService;
    std::string abilityName = "EditAbility";
    int64_t formId = 1;
    bool isMainPage = true;
    MockFormBmsHelperGetBundleNameByUid(ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED);
    ErrCode ret = formMgrService.OpenFormEditAbility(abilityName, formId, isMainPage);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED);
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormEditAbility_0001 end";
}

/**
 * @tc.number: FormMgrService_OpenFormEditAbility_0002
 * @tc.name: test OpenFormEditAbility GetRunningFormInfo failed.
 * @tc.desc: Verify that OpenFormEditAbility returns error when GetRunningFormInfo fails.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_OpenFormEditAbility_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormEditAbility_0002 start";
    FormMgrService formMgrService;
    std::string abilityName = "EditAbility";
    int64_t formId = 1;
    bool isMainPage = true;
    MockFormBmsHelperGetBundleNameByUid(ERR_OK, "caller");
    MockFormDataMgrGetRunningFormInfosByFormId(ERR_APPEXECFWK_FORM_NO_SUCH_ABILITY);
    ErrCode ret = formMgrService.OpenFormEditAbility(abilityName, formId, isMainPage);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_NO_SUCH_ABILITY);
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormEditAbility_0002 end";
}

/**
 * @tc.number: FormMgrService_OpenFormEditAbility_0003
 * @tc.name: test OpenFormEditAbility BundleName mismatch.
 * @tc.desc: Verify that OpenFormEditAbility returns error when BundleName mismatches.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_OpenFormEditAbility_0003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormEditAbility_0003 start";
    FormMgrService formMgrService;
    std::string abilityName = "EditAbility";
    int64_t formId = 1;
    bool isMainPage = true;
    MockFormBmsHelperGetBundleNameByUid(ERR_OK, "caller1");
    MockFormDataMgrGetRunningFormInfosByFormId(ERR_OK, "caller2");
    ErrCode ret = formMgrService.OpenFormEditAbility(abilityName, formId, isMainPage);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_OPERATION_NOT_SELF);
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormEditAbility_0003 end";
}

/**
 * @tc.number: FormMgrService_OpenFormEditAbility_0004
 * @tc.name: test OpenFormEditAbility form invisible.
 * @tc.desc: Verify that OpenFormEditAbility returns error when form is invisible.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_OpenFormEditAbility_0004, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormEditAbility_0004 start";
    FormMgrService formMgrService;
    std::string abilityName = "EditAbility";
    int64_t formId = 1;
    bool isMainPage = true;
    MockFormBmsHelperGetBundleNameByUid(ERR_OK, "caller");
    MockFormDataMgrGetRunningFormInfosByFormId(ERR_OK, "caller", FormVisibilityType::INVISIBLE);
    ErrCode ret = formMgrService.OpenFormEditAbility(abilityName, formId, isMainPage);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_NOT_TRUST);
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormEditAbility_0004 end";
}

/**
 * @tc.number: FormMgrService_OpenFormEditAbility_0005
 * @tc.name: test OpenFormEditAbility success isMainPage=true.
 * @tc.desc: Verify that OpenFormEditAbility returns success.
.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_OpenFormEditAbility_0005, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormEditAbility_0005 start";
    FormMgrService formMgrService;
    std::string abilityName = "EditAbility";
    int64_t formId = 1;
    bool isMainPage = true;
    MockFormBmsHelperGetBundleNameByUid(ERR_OK, "caller");
    MockFormDataMgrGetRunningFormInfosByFormId(ERR_OK, "caller", FormVisibilityType::VISIBLE);
    MockFormMgrAdapterFacadeStartFormHostPage(ERR_OK);
    ErrCode ret = formMgrService.OpenFormEditAbility(abilityName, formId, isMainPage);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormEditAbility_0005 end";
}

/**
 * @tc.number: FormMgrService_OpenFormEditAbility_0006
 * @tc.name: test OpenFormEditAbility success isMainPage=false.
 * @tc.desc: Verify that OpenFormEditAbility returns success.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_OpenFormEditAbility_0006, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormEditAbility_0006 start";
    FormMgrService formMgrService;
    std::string abilityName = "EditAbility";
    int64_t formId = 1;
    bool isMainPage = false;
    MockFormBmsHelperGetBundleNameByUid(ERR_OK, "caller");
    MockFormDataMgrGetRunningFormInfosByFormId(ERR_OK, "caller", FormVisibilityType::VISIBLE);
    MockFormMgrAdapterFacadeStartFormHostPage(ERR_OK);
    ErrCode ret = formMgrService.OpenFormEditAbility(abilityName, formId, isMainPage);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormEditAbility_0006 end";
}

/**
 * @tc.number: FormMgrService_RegisterChangeSceneAnimationStateProxy_0002
 * @tc.name: test RegisterChangeSceneAnimationStateProxy success.
 * @tc.desc: Verify that RegisterChangeSceneAnimationStateProxy returns success.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_RegisterChangeSceneAnimationStateProxy_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_RegisterChangeSceneAnimationStateProxy_0002 start";
    FormMgrService formMgrService;
    sptr<IRemoteObject> callerToken = nullptr;
    MockIsSystemAppByFullTokenID(true);
    MockFormMgrAdapterFacadeRegisterChangeSceneAnimationStateProxy(ERR_OK);
    ErrCode ret = formMgrService.RegisterChangeSceneAnimationStateProxy(callerToken);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_RegisterChangeSceneAnimationStateProxy_0002 end";
}

/**
 * @tc.number: FormMgrService_RegisterOverflowProxy_0002
 * @tc.name: test RegisterOverflowProxy success.
 * @tc.desc: Verify that RegisterOverflowProxy returns success.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_RegisterOverflowProxy_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_RegisterOverflowProxy_0002 start";
    FormMgrService formMgrService;
    sptr<IRemoteObject> callerToken = nullptr;
    MockIsSystemAppByFullTokenID(true);
    MockFormMgrAdapterFacadeRegisterOverflowProxy(ERR_OK);
    ErrCode ret = formMgrService.RegisterOverflowProxy(callerToken);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_RegisterOverflowProxy_0002 end";
}

/**
 * @tc.number: FormMgrService_RegisterGetFormRectProxy_0002
 * @tc.name: test RegisterGetFormRectProxy success.
 * @tc.desc: Verify that RegisterGetFormRectProxy returns success.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_RegisterGetFormRectProxy_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_RegisterGetFormRectProxy_0002 start";
    FormMgrService formMgrService;
    sptr<IRemoteObject> callerToken = nullptr;
    MockIsSystemAppByFullTokenID(true);
    MockFormMgrAdapterFacadeRegisterGetFormRectProxy(ERR_OK);
    ErrCode ret = formMgrService.RegisterGetFormRectProxy(callerToken);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_RegisterGetFormRectProxy_0002 end";
}

/**
 * @tc.number: FormMgrService_RegisterGetLiveFormStatusProxy_0002
 * @tc.name: test RegisterGetLiveFormStatusProxy success.
 * @tc.desc: Verify that RegisterGetLiveFormStatusProxy returns success.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_RegisterGetLiveFormStatusProxy_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_RegisterGetLiveFormStatusProxy_0002 start";
    FormMgrService formMgrService;
    sptr<IRemoteObject> callerToken = nullptr;
    MockIsSystemAppByFullTokenID(true);
    MockFormMgrAdapterFacadeRegisterGetLiveFormStatusProxy(ERR_OK);
    ErrCode ret = formMgrService.RegisterGetLiveFormStatusProxy(callerToken);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_RegisterGetLiveFormStatusProxy_0002 end";
}

/**
 * @tc.number: FormMgrService_UnregisterGetLiveFormStatusProxy_0002
 * @tc.name: test UnregisterGetLiveFormStatusProxy success.
 * @tc.desc: Verify that UnregisterGetLiveFormStatusProxy returns success.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_UnregisterGetLiveFormStatusProxy_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterGetLiveFormStatusProxy_0002 start";
    FormMgrService formMgrService;
    MockIsSystemAppByFullTokenID(true);
    MockFormMgrAdapterFacadeUnregisterGetLiveFormStatusProxy(ERR_OK);
    ErrCode ret = formMgrService.UnregisterGetLiveFormStatusProxy();
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterGetLiveFormStatusProxy_0002 end";
}

/**
 * @tc.number: FormMgrService_UpdateFormSize_0002
 * @tc.name: test UpdateFormSize success.
 * @tc.desc: Verify that UpdateFormSize returns success.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_UpdateFormSize_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_UpdateFormSize_0002 start";
    FormMgrService formMgrService;
    int64_t formId = 1;
    float width = 100.0f;
    float height = 200.0f;
    float borderWidth = 10.0f;
    float formViewScale = 1.0f;
    MockIsSACall(true);
    ErrCode ret = formMgrService.UpdateFormSize(formId, width, height, borderWidth, formViewScale);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_UpdateFormSize_0002 end";
}

/**
 * @tc.number: FormMgrService_RegisterTemplateFormDetailInfoChange_0004
 * @tc.name: test RegisterTemplateFormDetailInfoChange success.
 * @tc.desc: Verify that RegisterTemplateFormDetailInfoChange returns success.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_RegisterTemplateFormDetailInfoChange_0004, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_RegisterTemplateFormDetailInfoChange_0004 start";
    FormMgrService formMgrService;
    sptr<IRemoteObject> callerToken = nullptr;
    MockIsSystemAppByFullTokenID(true);
    MockCheckAcrossLocalAccountsPermission(true);
    MockVerifyCallingPermission(true);
    MockFormMgrAdapterFacadeRegisterTemplateFormDetailInfoChange(ERR_OK);
    ErrCode ret = formMgrService.RegisterTemplateFormDetailInfoChange(callerToken);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_RegisterTemplateFormDetailInfoChange_0004 end";
}

/**
 * @tc.number: FormMgrService_UnregisterTemplateFormDetailInfoChange_0004
 * @tc.name: test UnregisterTemplateFormDetailInfoChange success.
 * @tc.desc: Verify that UnregisterTemplateFormDetailInfoChange returns success.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_UnregisterTemplateFormDetailInfoChange_0004, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterTemplateFormDetailInfoChange_0004 start";
    FormMgrService formMgrService;
    MockIsSystemAppByFullTokenID(true);
    MockCheckAcrossLocalAccountsPermission(true);
    MockVerifyCallingPermission(true);
    MockFormMgrAdapterFacadeUnregisterTemplateFormDetailInfoChange(ERR_OK);
    ErrCode ret = formMgrService.UnregisterTemplateFormDetailInfoChange();
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterTemplateFormDetailInfoChange_0004 end";
}

/**
 * @tc.number: FormMgrService_UpdateTemplateFormDetailInfo_0002
 * @tc.name: test UpdateTemplateFormDetailInfo success.
 * @tc.desc: Verify that UpdateTemplateFormDetailInfo returns success.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_UpdateTemplateFormDetailInfo_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_UpdateTemplateFormDetailInfo_0002 start";
    FormMgrService formMgrService;
    std::vector<TemplateFormDetailInfo> templateFormInfo;
    MockIsSystemAppByFullTokenID(true);
    MockFormMgrAdapterFacadeUpdateTemplateFormDetailInfo(ERR_OK);
    ErrCode ret = formMgrService.UpdateTemplateFormDetailInfo(templateFormInfo);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_UpdateTemplateFormDetailInfo_0002 end";
}

/**
 * @tc.number: FormMgrService_UnregisterPublishFormCrossBundleControl_0003
 * @tc.name: test UnregisterPublishFormCrossBundleControl success.
 * @tc.desc: Verify that UnregisterPublishFormCrossBundleControl returns success.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_UnregisterPublishFormCrossBundleControl_0003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterPublishFormCrossBundleControl_0003 start";
    FormMgrService formMgrService;
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    MockFormMgrAdapterFacadeUnregisterPublishFormCrossBundleControl(ERR_OK);
    ErrCode ret = formMgrService.UnregisterPublishFormCrossBundleControl();
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterPublishFormCrossBundleControl_0003 end";
}

/**
 * @tc.number: FormMgrService_PublishFormCrossBundleControl_0001
 * @tc.name: test PublishFormCrossBundleControl isShowSingleForm=false.
 * @tc.desc: Verify that PublishFormCrossBundleControl returns true when isShowSingleForm is false.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_PublishFormCrossBundleControl_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_PublishFormCrossBundleControl_0001 start";
    FormMgrService formMgrService;
    Want want;
    bool result = formMgrService.PublishFormCrossBundleControl(want);
    EXPECT_TRUE(result);
    GTEST_LOG_(INFO) << "FormMgrService_PublishFormCrossBundleControl_0001 end";
}

/**
 * @tc.number: FormMgrService_PublishFormCrossBundleControl_0002
 * @tc.name: test PublishFormCrossBundleControl GetCallerBundleName failed.
 * @tc.desc: Verify that PublishFormCrossBundleControl returns false when GetCallerBundleName fails.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_PublishFormCrossBundleControl_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_PublishFormCrossBundleControl_0002 start";
    FormMgrService formMgrService;
    Want want;
    want.SetParam(Constants::FORM_MANAGER_SHOW_SINGLE_FORM_KEY, true);
    MockGetCallerBundleName(ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED);
    bool result = formMgrService.PublishFormCrossBundleControl(want);
    EXPECT_FALSE(result);
    GTEST_LOG_(INFO) << "FormMgrService_PublishFormCrossBundleControl_0002 end";
}

/**
 * @tc.number: FormMgrService_PublishFormCrossBundleControl_0003
 * @tc.name: test PublishFormCrossBundleControl success.
 * @tc.desc: Verify that PublishFormCrossBundleControl returns true.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_PublishFormCrossBundleControl_0003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_PublishFormCrossBundleControl_0003 start";
    FormMgrService formMgrService;
    Want want;
    want.SetParam(Constants::FORM_MANAGER_SHOW_SINGLE_FORM_KEY, true);
    MockGetCallerBundleName(ERR_OK);
    MockFormMgrAdapterFacadePublishFormCrossBundleControl(true);
    bool result = formMgrService.PublishFormCrossBundleControl(want);
    EXPECT_TRUE(result);
    GTEST_LOG_(INFO) << "FormMgrService_PublishFormCrossBundleControl_0003 end";
}

/**
 * @tc.number: FormMgrService_RegisterFormWantCallback_003
 * @tc.name: test RegisterFormWantCallback function.
 * @tc.desc: Verify that the RegisterFormWantCallback returns ERR_OK on success.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_RegisterFormWantCallback_003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_RegisterFormWantCallback_003 start";
    FormMgrService formMgrService;
    sptr<IRemoteObject> callerToken = new (std::nothrow) MockFormProviderClient();
    MockIsSACall(true);
    MockVerifyCallingPermission(true);
    MockRegisterFormWantCallback(ERR_OK);
    ErrCode ret = formMgrService.RegisterFormWantCallback(callerToken);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_RegisterFormWantCallback_003 end";
}

/**
 * @tc.number: FormMgrService_UnregisterFormWantCallback_003
 * @tc.name: test UnregisterFormWantCallback function.
 * @tc.desc: Verify that the UnregisterFormWantCallback returns ERR_OK on success.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_UnregisterFormWantCallback_003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterFormWantCallback_003 start";
    FormMgrService formMgrService;
    MockIsSACall(true);
    MockVerifyCallingPermission(true);
    MockUnregisterFormWantCallback(ERR_OK);
    ErrCode ret = formMgrService.UnregisterFormWantCallback();
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterFormWantCallback_003 end";
}

/**
 * @tc.number: FormMgrService_RegisterFormWantCallback_004
 * @tc.name: test RegisterFormWantCallback function.
 * @tc.desc: Verify that the RegisterFormWantCallback returns ERR_OK when permission check passes.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_RegisterFormWantCallback_004, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_RegisterFormWantCallback_004 start";
    FormMgrService formMgrService;
    sptr<IRemoteObject> callerToken = new (std::nothrow) MockFormProviderClient();
    MockIsSACall(false);
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    MockRegisterFormWantCallback(ERR_OK);
    ErrCode ret = formMgrService.RegisterFormWantCallback(callerToken);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_RegisterFormWantCallback_004 end";
}

/**
 * @tc.number: FormMgrService_UnregisterFormWantCallback_004
 * @tc.name: test UnregisterFormWantCallback function.
 * @tc.desc: Verify that the UnregisterFormWantCallback returns ERR_OK when permission check passes.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_UnregisterFormWantCallback_004, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterFormWantCallback_004 start";
    FormMgrService formMgrService;
    MockIsSACall(false);
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    MockUnregisterFormWantCallback(ERR_OK);
    ErrCode ret = formMgrService.UnregisterFormWantCallback();
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterFormWantCallback_004 end";
}

/**
 * @tc.number: FormMgrService_RegisterDeleteFormsCallback_003
 * @tc.name: test RegisterDeleteFormsCallback function.
 * @tc.desc: Verify that the RegisterDeleteFormsCallback returns ERR_OK when permission check passes.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_RegisterDeleteFormsCallback_003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_RegisterDeleteFormsCallback_003 start";
    FormMgrService formMgrService;
    sptr<IRemoteObject> callerToken = new (std::nothrow) MockFormProviderClient();
    MockIsSACall(false);
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    MockRegisterDeleteFormsCallback(ERR_OK);
    ErrCode ret = formMgrService.RegisterDeleteFormsCallback(callerToken);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_RegisterDeleteFormsCallback_003 end";
}

/**
 * @tc.number: FormMgrService_UnregisterDeleteFormsCallback_003
 * @tc.name: test UnregisterDeleteFormsCallback function.
 * @tc.desc: Verify that the UnregisterDeleteFormsCallback returns ERR_OK when permission check passes.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_UnregisterDeleteFormsCallback_003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterDeleteFormsCallback_003 start";
    FormMgrService formMgrService;
    MockIsSACall(false);
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    MockUnregisterDeleteFormsCallback(ERR_OK);
    ErrCode ret = formMgrService.UnregisterDeleteFormsCallback();
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterDeleteFormsCallback_003 end";
}

/**
 * @tc.number: FormMgrService_DeleteForms_003
 * @tc.name: test DeleteForms function.
 * @tc.desc: Verify that the DeleteForms returns ERR_OK when permission check passes.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_DeleteForms_003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_DeleteForms_003 start";
    FormMgrService formMgrService;
    std::vector<FormRecordFilter> filters;
    FormRecordFilter filter;
    filter.bundleName = "com.test.bundle";
    filters.push_back(filter);
    MockIsSACall(false);
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    MockDeleteForms(ERR_OK);
    ErrCode ret = formMgrService.DeleteForms(filters);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_DeleteForms_003 end";
}

/**
 * @tc.number: FormMgrService_UnregisterFormHostService_001
 * @tc.name: test UnregisterFormHostService function.
 * @tc.desc: Verify that the invalid serviceId sentinel -1 is rejected with INVALID_PARAM.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_UnregisterFormHostService_001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterFormHostService_001 start";
    FormMgrService formMgrService;
    MockIsSACall(false);
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    ErrCode ret = formMgrService.UnregisterFormHostService(-1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_INVALID_PARAM);
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterFormHostService_001 end";
}

/**
 * @tc.number: FormMgrService_UnregisterFormHostService_002
 * @tc.name: test UnregisterFormHostService function.
 * @tc.desc: Verify that INT64_MIN serviceId is rejected with INVALID_PARAM.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_UnregisterFormHostService_002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterFormHostService_002 start";
    FormMgrService formMgrService;
    MockIsSACall(false);
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    ErrCode ret = formMgrService.UnregisterFormHostService(INT64_MIN);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_INVALID_PARAM);
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterFormHostService_002 end";
}

// Non-system caller and permission-denied cases are enforced by the IPC dispatch policy
// (FORM_MGR_UNREGISTER_FORM_HOST_SERVICE: SystemCaller+Permission with
// PERMISSION_GET_BUNDLE_INFO_PRIVILEGED), so the service layer here only exercises
// the parameter gate and the facade delegation path.

/**
 * @tc.number: FormMgrService_UnregisterFormHostService_005
 * @tc.name: test UnregisterFormHostService function.
 * @tc.desc: Verify that a non-negative serviceId passes the param gate and reaches the
 *           discovery layer. DISTRIBUTED_FORM_SUPPORTED defined → SERVICE_NOT_EXIST;
 *           undefined → COMMON_CODE.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_UnregisterFormHostService_005, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterFormHostService_005 start";
    FormMgrService formMgrService;
    MockIsSACall(false);
    MockIsSystemAppByFullTokenID(true);
    MockVerifyCallingPermission(true);
    MockGetCallerBundleName(ERR_OK, "com.example.helloworld");
    ErrCode ret = formMgrService.UnregisterFormHostService(100);
#ifdef DISTRIBUTED_FORM_SUPPORTED
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_SERVICE_NOT_EXIST);
#else
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_COMMON_CODE);
#endif
    MockGetCallerBundleName(ERR_OK, "");
    GTEST_LOG_(INFO) << "FormMgrService_UnregisterFormHostService_005 end";
}

/**
 * @tc.name: FormMgrService_GetVisibleFormRect_Svc002
 * @tc.desc: Verify formId <= 0 is forwarded to adapter facade (pass-through, no Service intercept).
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_GetVisibleFormRect_Svc002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_GetVisibleFormRect_Svc002 start";
    FormMgrService formMgrService;
    const int64_t formId = 0;
    Rect rect;
    MockIsSACall(true);
    // Service forwards to adapter facade; adapter returns NOT_EXIST_ID for formId <= 0.
    MockFormMgrAdapterFacadeGetVisibleFormRect(ERR_APPEXECFWK_FORM_NOT_EXIST_ID);
    ErrCode ret = formMgrService.GetVisibleFormRect(formId, rect);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_NOT_EXIST_ID);
    MockFormMgrAdapterFacadeGetVisibleFormRect(ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_GetVisibleFormRect_Svc002 end";
}

/**
 * @tc.number: FormMgrService_StartAbilityByFms_0001
 * @tc.name: test StartAbilityByFms non-system app rejected.
 * @tc.desc: Verify that StartAbilityByFms returns ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS when
 *           the caller is neither a SA nor a system app (new system-app gate).
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_StartAbilityByFms_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_StartAbilityByFms_0001 start";
    FormMgrService formMgrService;
    Want want;
    want.SetElementName("com.form.dst", "DstAbility");
    MockIsSACall(false);
    MockIsSystemAppByFullTokenID(false);
    // Facade must not be reached: pin its return to a distinct error to prove rejection happens before forwarding.
    MockFormMgrAdapterFacadeStartAbilityByFms(ERR_APPEXECFWK_FORM_NOT_TRUST);
    int32_t ret = formMgrService.StartAbilityByFms(want);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS);
    MockFormMgrAdapterFacadeStartAbilityByFms(ERR_OK);
    MockIsSACall(true);
    MockIsSystemAppByFullTokenID(true);
    GTEST_LOG_(INFO) << "FormMgrService_StartAbilityByFms_0001 end";
}

/**
 * @tc.number: FormMgrService_StartAbilityByFms_0002
 * @tc.name: test StartAbilityByFms system app but get bundle failed.
 * @tc.desc: Verify that StartAbilityByFms returns ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED when
 *           the caller is a system app but GetCallerBundleName fails.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_StartAbilityByFms_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_StartAbilityByFms_0002 start";
    FormMgrService formMgrService;
    Want want;
    want.SetElementName("com.form.dst", "DstAbility");
    MockIsSACall(true);
    MockIsSystemAppByFullTokenID(true);
    MockGetCallerBundleName(ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED);
    int32_t ret = formMgrService.StartAbilityByFms(want);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_GET_BUNDLE_FAILED);
    MockGetCallerBundleName(ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_StartAbilityByFms_0002 end";
}

/**
 * @tc.number: FormMgrService_StartAbilityByFms_0003
 * @tc.name: test StartAbilityByFms destination bundle not caller.
 * @tc.desc: Verify that StartAbilityByFms returns ERR_APPEXECFWK_FORM_INVALID_BUNDLENAME when
 *           the destination bundle name differs from the caller bundle name.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_StartAbilityByFms_0003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_StartAbilityByFms_0003 start";
    FormMgrService formMgrService;
    Want want;
    want.SetElementName("com.form.dst", "DstAbility");
    MockIsSACall(true);
    MockIsSystemAppByFullTokenID(true);
    MockGetCallerBundleName(ERR_OK, "com.form.caller");
    int32_t ret = formMgrService.StartAbilityByFms(want);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_INVALID_BUNDLENAME);
    MockGetCallerBundleName(ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_StartAbilityByFms_0003 end";
}

/**
 * @tc.number: FormMgrService_StartAbilityByFms_0004
 * @tc.name: test StartAbilityByFms success forwards to facade.
 * @tc.desc: Verify that StartAbilityByFms returns ERR_OK when the caller is a system app,
 *           destination bundle equals caller bundle, and the facade succeeds.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_StartAbilityByFms_0004, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_StartAbilityByFms_0004 start";
    FormMgrService formMgrService;
    Want want;
    want.SetElementName("com.form.self", "DstAbility");
    MockIsSACall(true);
    MockIsSystemAppByFullTokenID(true);
    MockGetCallerBundleName(ERR_OK, "com.form.self");
    MockFormMgrAdapterFacadeStartAbilityByFms(ERR_OK);
    int32_t ret = formMgrService.StartAbilityByFms(want);
    EXPECT_EQ(ret, ERR_OK);
    MockGetCallerBundleName(ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_StartAbilityByFms_0004 end";
}

/**
 * @tc.number: FormMgrService_StartAbilityByFms_0005
 * @tc.name: test StartAbilityByFms propagates facade error.
 * @tc.desc: Verify that StartAbilityByFms returns the facade error code when forwarding fails.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_StartAbilityByFms_0005, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_StartAbilityByFms_0005 start";
    FormMgrService formMgrService;
    Want want;
    want.SetElementName("com.form.self", "DstAbility");
    MockIsSACall(true);
    MockIsSystemAppByFullTokenID(true);
    MockGetCallerBundleName(ERR_OK, "com.form.self");
    MockFormMgrAdapterFacadeStartAbilityByFms(ERR_APPEXECFWK_FORM_NOT_TRUST);
    int32_t ret = formMgrService.StartAbilityByFms(want);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_NOT_TRUST);
    MockFormMgrAdapterFacadeStartAbilityByFms(ERR_OK);
    MockGetCallerBundleName(ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_StartAbilityByFms_0005 end";
}

/**
 * @tc.number: FormMgrService_OpenFormManagePage_0001
 * @tc.name: test OpenFormManagePage success.
 * @tc.desc: Verify that OpenFormManagePage returns ERR_OK when the facade succeeds.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_OpenFormManagePage_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormManagePage_0001 start";
    FormMgrService formMgrService;
    Want want;
    want.SetElementName("com.form.host", "ManageAbility");
    MockFormMgrAdapterFacadeOpenFormManagePage(ERR_OK);
    int32_t ret = formMgrService.OpenFormManagePage(want);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormManagePage_0001 end";
}

/**
 * @tc.number: FormMgrService_OpenFormManagePage_0002
 * @tc.name: test OpenFormManagePage propagates facade error.
 * @tc.desc: Verify that OpenFormManagePage returns the facade error code when opening fails.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_OpenFormManagePage_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormManagePage_0002 start";
    FormMgrService formMgrService;
    Want want;
    want.SetElementName("com.form.host", "ManageAbility");
    MockFormMgrAdapterFacadeOpenFormManagePage(ERR_APPEXECFWK_FORM_GET_HOST_FAILED);
    int32_t ret = formMgrService.OpenFormManagePage(want);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_GET_HOST_FAILED);
    MockFormMgrAdapterFacadeOpenFormManagePage(ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormManagePage_0002 end";
}

/**
 * @tc.number: FormMgrService_OpenFormEditSecondPage_0001
 * @tc.name: test OpenFormEditSecondPage success.
 * @tc.desc: Verify that OpenFormEditSecondPage returns ERR_OK when the facade succeeds.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_OpenFormEditSecondPage_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormEditSecondPage_0001 start";
    FormMgrService formMgrService;
    Want want;
    want.SetElementName("com.form.host", "EditAbility");
    MockFormMgrAdapterFacadeOpenFormEditSecondPage(ERR_OK);
    int32_t ret = formMgrService.OpenFormEditSecondPage(want);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormEditSecondPage_0001 end";
}

/**
 * @tc.number: FormMgrService_OpenFormEditSecondPage_0002
 * @tc.name: test OpenFormEditSecondPage propagates facade error.
 * @tc.desc: Verify that OpenFormEditSecondPage returns the facade error code when opening fails.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_OpenFormEditSecondPage_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormEditSecondPage_0002 start";
    FormMgrService formMgrService;
    Want want;
    want.SetElementName("com.form.host", "EditAbility");
    MockFormMgrAdapterFacadeOpenFormEditSecondPage(ERR_APPEXECFWK_FORM_GET_HOST_FAILED);
    int32_t ret = formMgrService.OpenFormEditSecondPage(want);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_GET_HOST_FAILED);
    MockFormMgrAdapterFacadeOpenFormEditSecondPage(ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_OpenFormEditSecondPage_0002 end";
}

/**
 * @tc.number: FormMgrService_OpenLiveFormPage_0001
 * @tc.name: test OpenLiveFormPage success.
 * @tc.desc: Verify that OpenLiveFormPage returns ERR_OK when the facade succeeds.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_OpenLiveFormPage_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_OpenLiveFormPage_0001 start";
    FormMgrService formMgrService;
    Want want;
    want.SetElementName("com.form.host", "LiveFormAbility");
    const std::string formId = "123456789";
    MockFormMgrAdapterFacadeOpenLiveFormPage(ERR_OK);
    int32_t ret = formMgrService.OpenLiveFormPage(want, formId);
    EXPECT_EQ(ret, ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_OpenLiveFormPage_0001 end";
}

/**
 * @tc.number: FormMgrService_OpenLiveFormPage_0002
 * @tc.name: test OpenLiveFormPage propagates facade error.
 * @tc.desc: Verify that OpenLiveFormPage returns the facade error code when the page
 *           cannot be opened (e.g. CallerCheck ownership failure inside the adapter).
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_OpenLiveFormPage_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_OpenLiveFormPage_0002 start";
    FormMgrService formMgrService;
    Want want;
    want.SetElementName("com.form.host", "LiveFormAbility");
    const std::string formId = "123456789";
    MockFormMgrAdapterFacadeOpenLiveFormPage(ERR_APPEXECFWK_FORM_OPERATION_NOT_SELF);
    int32_t ret = formMgrService.OpenLiveFormPage(want, formId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_FORM_OPERATION_NOT_SELF);
    MockFormMgrAdapterFacadeOpenLiveFormPage(ERR_OK);
    GTEST_LOG_(INFO) << "FormMgrService_OpenLiveFormPage_0002 end";
}
}
/**
 * @tc.number: FormMgrService_RequestDeleteForms_0001
 * @tc.name: test RequestDeleteForms function.
 * @tc.desc: Verify that RequestDeleteForms returns ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS
 *           when the caller is not a system app.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_RequestDeleteForms_0001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_RequestDeleteForms_0001 start";
    FormMgrService formMgrService;
    std::vector<int64_t> formIds = {1};
    int32_t successCount = 0;
    MockIsSACall(false);
    MockIsSystemAppByFullTokenID(false);
    ErrCode denyRet = formMgrService.RequestDeleteForms(formIds, successCount);
    EXPECT_EQ(denyRet, ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS);
    EXPECT_EQ(successCount, 0);
    GTEST_LOG_(INFO) << "FormMgrService_RequestDeleteForms_0001 end";
}

/**
 * @tc.number: FormMgrService_RequestDeleteForms_0002
 * @tc.name: test RequestDeleteForms function.
 * @tc.desc: Verify that RequestDeleteForms propagates the adapter facade error code
 *           (permission gate removed; system-app identity is the only caller check).
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_RequestDeleteForms_0002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_RequestDeleteForms_0002 start";
    FormMgrService formMgrService;
    std::vector<int64_t> formIds = {1};
    int32_t successCount = 0;
    MockIsSACall(false);
    MockIsSystemAppByFullTokenID(true);
    MockRequestDeleteForms(ERR_APPEXECFWK_FORM_GET_BMS_FAILED, 0);
    ErrCode facadeRet = formMgrService.RequestDeleteForms(formIds, successCount);
    EXPECT_EQ(facadeRet, ERR_APPEXECFWK_FORM_GET_BMS_FAILED);
    EXPECT_EQ(successCount, 0);
    MockRequestDeleteForms(ERR_OK, 0);
    GTEST_LOG_(INFO) << "FormMgrService_RequestDeleteForms_0002 end";
}

/**
 * @tc.number: FormMgrService_RequestDeleteForms_0003
 * @tc.name: test RequestDeleteForms function.
 * @tc.desc: Verify that RequestDeleteForms delegates to the adapter facade and returns
 *           ERR_OK with the facade-provided successCount when the caller passes all checks.
 */
HWTEST_F(FmsFormMgrServiceTest2, FormMgrService_RequestDeleteForms_0003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "FormMgrService_RequestDeleteForms_0003 start";
    FormMgrService formMgrService;
    std::vector<int64_t> formIds = {1, 2};
    int32_t successCount = 0;
    MockIsSACall(false);
    MockIsSystemAppByFullTokenID(true);
    MockRequestDeleteForms(ERR_OK, 2);
    ErrCode delegateRet = formMgrService.RequestDeleteForms(formIds, successCount);
    EXPECT_EQ(delegateRet, ERR_OK);
    EXPECT_EQ(successCount, 2);
    GTEST_LOG_(INFO) << "FormMgrService_RequestDeleteForms_0003 end";
}


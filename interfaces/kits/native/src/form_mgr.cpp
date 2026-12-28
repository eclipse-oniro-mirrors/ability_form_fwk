/*
 * Copyright (c) 2021-2026 Huawei Device Co., Ltd.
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

#include "form_mgr.h"

#include "appexecfwk_errors.h"
#include "fms_log_wrapper.h"
#include "form_caller_mgr.h"
#ifdef NO_RUNTIME_EMULATOR
#include "form_event_hiappevent.h"
#endif
#include "form_errors.h"
#include "form_event_report.h"
#include "form_mgr_errors.h"
#include "running_form_info.h"
#include "if_system_ability_manager.h"
#include "ipc_skeleton.h"
#include "iservice_registry.h"
#include "string_ex.h"
#include "system_ability_definition.h"
#include "system_ability_load_callback_stub.h"

namespace OHOS {
namespace AppExecFwk {
class FormMgr::FmsLoadCallback : public SystemAbilityLoadCallbackStub {
public:
    void OnLoadSystemAbilitySuccess(int32_t systemAbilityId, const sptr<IRemoteObject> &remoteObject) override;
    void OnLoadSystemAbilityFail(int32_t systemAbilityId) override;
};

std::atomic<int> FormMgr::recoverStatus_ = Constants::NOT_IN_RECOVERY;

// Do not inherit DelayedRefSingleton: it splits the registry across so files.
FormMgr& FormMgr::GetInstance()
{
    static FormMgr* instance = new FormMgr();
    return *instance;
}

FormMgr::FormMgr()
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
}

FormMgr::~FormMgr()
{
    // Never destroyed: the death recipient is removed in ResetProxy.
}

/**
 * @brief Get the error message by error code.
 * @param errorCode the error code return form fms.
 * @return Returns the error message detail.
 */
std::string FormMgr::GetErrorMsg(int errorCode)
{
    return "unknown error";
}

/**
 * @brief Add form with want, send want to form manager service.
 * @param formId The Id of the forms to add.
 * @param want The want of the form to add.
 * @param callerToken Caller ability token.
 * @param formInfo Form info.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::AddForm(
    const int64_t formId,
    const Want &want,
    const sptr<IRemoteObject> &callerToken,
    FormJsInfo &formInfo)
{
    HILOG_INFO("[%{public}s]formId:%{public}" PRId64, __FUNCTION__, formId);
    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    // Perform read lock control. Do not assign a value to remoteProxy_ in subsequent operations.
    std::shared_lock<std::shared_mutex> lock(connectMutex_);

    // To prevent the obtained value of remoteProxy_ from being null,
    // the system checks whether the value of remoteProxy_ is null.
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }

    errCode = remoteProxy_->AddForm(formId, want, callerToken, formInfo);
    if (errCode != ERR_OK && errCode != ERR_APPEXECFWK_FORM_MAX_SYSTEM_FORMS &&
        errCode != ERR_APPEXECFWK_FORM_MAX_SYSTEM_TEMP_FORMS) {
        std::string eventBundleName = want.GetElement().GetBundleName();
        std::string eventFormName = want.GetStringParam(Constants::PARAM_FORM_NAME_KEY);
        // The fault of card quantity exceeds the limit is not reported here
        FormEventReport::SendFormFailedEvent(FormEventName::ADD_FORM_FAILED,
            formId, eventBundleName, eventFormName,
            static_cast<int32_t>(AddFormFailedErrorType::ADD_FORM_FAILED),
            errCode);
    }
    return errCode;
}

/**
 * @brief Add form with want, send want to form manager service.
 * @param want The want of the form to add.
 * @param runningFormInfo Running form info.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::CreateForm(const Want &want, RunningFormInfo &runningFormInfo)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int resultCode = Connect();
    if (resultCode != ERR_OK) {
        HILOG_ERROR("Connect failed errCode:%{public}d", resultCode);
        return resultCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    resultCode = remoteProxy_->CreateForm(want, runningFormInfo);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("createForm failed,errorCode is %{public}d", resultCode);
    }
    HILOG_INFO("formId:%{public}s", std::to_string(runningFormInfo.formId).c_str());
    return resultCode;
}

/**
 * @brief Delete forms with formIds, send formIds to form manager service.
 * @param formId The Id of the forms to delete.
 * @param callerToken Caller ability token.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::DeleteForm(const int64_t formId, const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]formId:%{public}" PRId64, __FUNCTION__, formId);
    // check fms recover status
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("delete form failed,form in recover status,can't do action on form");
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    // check formId
    if (formId <= 0) {
        HILOG_ERROR("delete form failed,the passed in formId can't be negative or zero");
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    FormCallerMgr::GetInstance().RemoveFormHostCaller(formId);
    return remoteProxy_->DeleteForm(formId, callerToken);
}

/**
 * @brief Stop rendering form.
 * @param formId The Id of the forms to delete.
 * @param compId The compId of the forms to delete.
 * @return Returns ERR_OK on success, others on failure.
*/
int FormMgr::StopRenderingForm(const int64_t formId, const std::string &compId)
{
    HILOG_INFO("[%{public}s]formId:%{public}" PRId64, __FUNCTION__, formId);
    // check fms recover status
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    // check formId
    if (formId <= 0 || compId.empty()) {
        HILOG_ERROR("[%{public}s]invalid formId or empty compId", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->StopRenderingForm(formId, compId);
}

/**
 * @brief Release forms with formIds, send formIds to form manager service.
 * @param formId The Id of the forms to release.
 * @param callerToken Caller ability token.
 * @param delCache Delete Cache or not.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::ReleaseForm(const int64_t formId, const sptr<IRemoteObject> &callerToken, const bool delCache)
{
    HILOG_INFO("[%{public}s]formId:%{public}" PRId64 ", delCache:%{public}d", __FUNCTION__, formId, delCache);
    // check fms recover status
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    // check formId
    if (formId <= 0) {
        HILOG_ERROR("the passed in formId can't be negative or zero");
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    FormCallerMgr::GetInstance().RemoveFormHostCaller(formId);
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->ReleaseForm(formId, callerToken, delCache);
}

/**
 * @brief Update form with formId, send formId to form manager service.
 * @param formId The Id of the form to update.
 * @param formBindingData Form binding data.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::UpdateForm(const int64_t formId, const FormProviderData &formBindingData,
    const std::vector<FormDataProxy> &formDataProxies)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]Failed,form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    if (formId <= 0) {
        HILOG_ERROR("[%{public}s]Failed,the passed in formId can't be negative or zero", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }

    // check formBindingData
    if (formBindingData.GetDataString().empty() && formDataProxies.empty()) {
        HILOG_ERROR("[%{public}s]Failed,null formProviderData", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_PROVIDER_DATA_EMPTY;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }

    auto hostCaller = FormCallerMgr::GetInstance().GetFormHostCaller(formId);
    if (hostCaller != nullptr) {
        hostCaller->UpdateForm(formId, formBindingData);
    } else {
        std::vector<std::shared_ptr<FormProviderCaller>> formProviderCallers;
        FormCallerMgr::GetInstance().GetFormProviderCaller(formId, formProviderCallers);
        for (const auto &formProviderCaller : formProviderCallers) {
            formProviderCaller->UpdateForm(formId, formBindingData);
        }
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    if (formDataProxies.empty()) {
        return remoteProxy_->UpdateForm(formId, formBindingData);
    }
    return remoteProxy_->UpdateProxyForm(formId, formBindingData, formDataProxies);
}

int FormMgr::UpdateForm(const int64_t formId, const FormProviderInfo &formProviderInfo)
{
    HILOG_DEBUG("UpdateForm with FormProviderInfo call");
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]Failed,form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    if (formId <= 0) {
        HILOG_ERROR("[%{public}s]Failed,the passed in formId can't be negative or zero", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }

    const auto &formBindingData = formProviderInfo.GetFormData();
    const auto &formDataProxies = formProviderInfo.GetFormProxies();
    if (formBindingData.GetDataString().empty() && formDataProxies.empty()) {
        HILOG_ERROR("[%{public}s]Failed,null formProviderData", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_PROVIDER_DATA_EMPTY;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }

    auto hostCaller = FormCallerMgr::GetInstance().GetFormHostCaller(formId);
    if (hostCaller != nullptr) {
        hostCaller->UpdateForm(formId, formBindingData);
    } else {
        std::vector<std::shared_ptr<FormProviderCaller>> formProviderCallers;
        FormCallerMgr::GetInstance().GetFormProviderCaller(formId, formProviderCallers);
        for (const auto &formProviderCaller : formProviderCallers) {
            formProviderCaller->UpdateForm(formId, formBindingData);
        }
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UpdateForm(formId, formProviderInfo);
}

/**
 * @brief Update form with formId by cross bundle, restricted to system apps with UPDATE_FORM_CROSS_BUNDLE.
 * @param formId The Id of the form to update.
 * @param formBindingData Form binding data.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::UpdateFormCrossBundle(const int64_t formId, const FormProviderData &formBindingData)
{
    HILOG_INFO("call,formId:%{public}" PRId64, formId);
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("UpdateFormCrossBundle failed,form is in recover status");
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    if (formId <= 0) {
        HILOG_ERROR("UpdateFormCrossBundle failed,formId invalid");
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }

    if (formBindingData.GetDataString().empty()) {
        HILOG_ERROR("UpdateFormCrossBundle failed,null formProviderData");
        return ERR_APPEXECFWK_FORM_PROVIDER_DATA_EMPTY;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }

    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UpdateFormCrossBundle(formId, formBindingData);
}

/**
 * @brief Release renderer.
 * @param formId The Id of the forms to release.
 * @param compId The compId of the forms to release.
 * @return Returns ERR_OK on success, others on failure.
*/
int FormMgr::ReleaseRenderer(const int64_t formId, const std::string &compId)
{
    HILOG_INFO("[%{public}s]formId:%{public}" PRId64, __FUNCTION__, formId);
    // check fms recover status
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    // check formId and compId
    if (formId <= 0 || compId.empty()) {
        HILOG_ERROR("[%{public}s]invalid formId or empty compId", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->ReleaseRenderer(formId, compId);
}

/**
 * @brief Notify the form service that the form user's lifecycle is updated.
 *
 * This should be called when form user request form.
 *
 * @param formId Indicates the unique id of form.
 * @param callerToken Indicates the callback remote object of specified form user.
 * @param want information passed to supplier.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::RequestForm(const int64_t formId, const sptr<IRemoteObject> &callerToken, const Want &want)
{
    HILOG_INFO("[%{public}s]formId:%{public}" PRId64, __FUNCTION__, formId);
    if (formId <= 0) {
        HILOG_ERROR("[%{public}s]invalid formId", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }
    if (GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    auto hostCaller = FormCallerMgr::GetInstance().GetFormHostCaller(formId);
    if (hostCaller != nullptr) {
        HILOG_INFO("request by host caller");
        return hostCaller->RequestForm(formId, callerToken, want);
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    ErrCode resultCode = remoteProxy_->RequestForm(formId, callerToken, want);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail notify the form service that the form user's lifecycle is updated"
            "code is %{public}d", resultCode);
    }
    return resultCode;
}

/**
 * @brief Form visible/invisible notify, send formIds to form manager service.
 * @param formIds The Id list of the forms to notify.
 * @param callerToken Caller ability token.
 * @param formVisibleType The form visible type, including FORM_VISIBLE and FORM_INVISIBLE.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::NotifyWhetherVisibleForms(
    const std::vector<int64_t> &formIds,
    const sptr<IRemoteObject> &callerToken,
    const int32_t formVisibleType)
{
    HILOG_DEBUG("formVisibleType is %{public}d", formVisibleType);

    if (formIds.empty() || formIds.size() > Constants::MAX_VISIBLE_NOTIFY_LIST) {
        HILOG_ERROR("empty formIds or exceed 32");
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }

    if (GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    // IPC entry
    ErrCode resultCode = remoteProxy_->NotifyWhetherVisibleForms(formIds, callerToken, formVisibleType);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("internal error occurs,errCode:%{public}d", resultCode);
    }
    return resultCode;
}

/**
 * @brief Query whether has visible form by tokenId.
 * @param tokenId Unique identification of application.
 * @return Returns true if has visible form, false otherwise.
 */
bool FormMgr::HasFormVisible(const uint32_t tokenId)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return false;
    }
    return remoteProxy_->HasFormVisible(tokenId);
}

/**
 * @brief temp form to normal form.
 * @param formId The Id of the form.
 * @param callerToken Caller ability token.
 * @return None.
 */
int FormMgr::CastTempForm(const int64_t formId, const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]formId:%{public}" PRId64, __FUNCTION__, formId);
    if (formId <= 0) {
        HILOG_ERROR("passing in form id can't be negative");
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }
    if (callerToken == nullptr) {
        HILOG_ERROR("callerToken is null");
        return ERR_INVALID_VALUE;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->CastTempForm(formId, callerToken);
}

/**
 * @brief Dump all of form storage infos.
 * @param formInfos All of form storage infos.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::DumpStorageFormInfos(std::string &formInfos)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->DumpStorageFormInfos(formInfos);
}
/**
 * @brief Dump form info by a bundle name.
 * @param bundleName The bundle name of form provider.
 * @param formInfos Form infos.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::DumpFormInfoByBundleName(const std::string bundleName, std::string &formInfos)
{
    HILOG_INFO("[%{public}s]bundleName is %{public}s", __FUNCTION__, bundleName.c_str());
    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->DumpFormInfoByBundleName(bundleName, formInfos);
}
/**
 * @brief Dump form info by a bundle name.
 * @param formId The id of the form.
 * @param formInfo Form info.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::DumpFormInfoByFormId(const std::int64_t formId, std::string &formInfo)
{
    HILOG_INFO("[%{public}s]formId:%{public}" PRId64, __FUNCTION__, formId);
    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->DumpFormInfoByFormId(formId, formInfo);
}
/**
 * @brief Dump form timer by form id.
 * @param formId The id of the form.
 * @param formInfo Form timer.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::DumpFormTimerByFormId(const std::int64_t formId, std::string &isTimingService)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->DumpFormTimerByFormId(formId, isTimingService);
}
/**
 * @brief Process js message event.
 * @param formId Indicates the unique id of form.
 * @param want information passed to supplier.
 * @param callerToken Caller ability token.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::MessageEvent(const int64_t formId, const Want &want, const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    auto hostCaller = FormCallerMgr::GetInstance().GetFormHostCaller(formId);
    if (hostCaller != nullptr) {
        HILOG_DEBUG("send message by host caller");
        return hostCaller->MessageEvent(formId, want, callerToken);
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->MessageEvent(formId, want, callerToken);
}

/**
 * @brief Process js router event.
 * @param formId Indicates the unique id of form.
 * @param want the want of the ability to start.
 * @param callerToken Caller ability token.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::RouterEvent(const int64_t formId, Want &want, const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RouterEvent(formId, want, callerToken);
}

/**
 * @brief Process js insight intent event, launch the target ability by insight intent.
 * @param formId Indicates the unique id of form.
 * @param want the want which carries the insight intent execute param.
 * @param callerToken Caller ability token.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::InsightIntentEvent(const int64_t formId, Want &want, const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->InsightIntentEvent(formId, want, callerToken);
}

/**
 * @brief Process Background event.
 * @param formId Indicates the unique id of form.
 * @param want the want of the ability to start.
 * @param callerToken Caller ability token.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::BackgroundEvent(const int64_t formId, Want &want, const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    int errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->BackgroundEvent(formId, want, callerToken);
}

/**
 * @brief Set next refresh time.
 * @param formId The id of the form.
 * @param nextTime Next refresh time.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::SetNextRefreshTime(const int64_t formId, const int64_t nextTime)
{
    HILOG_INFO("call,nextTime:%{public}" PRId64 ", formId:%{public}" PRId64, nextTime, formId);

    if (GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("formManager is in recovering");
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->SetNextRefreshTime(formId, nextTime);
}

ErrCode FormMgr::RequestPublishFormCrossUser(Want &want, int32_t userId, int64_t &formId)
{
    HILOG_INFO("call,userId:%{public}d", userId);
    std::string bundleName = want.GetElement().GetBundleName();
    std::string abilityName = want.GetElement().GetAbilityName();
    if (bundleName.empty() || abilityName.empty()) {
        HILOG_ERROR("Param invalid,bundleName:%{public}s,abilityName:%{public}s",
            bundleName.c_str(), abilityName.c_str());
        return ERR_APPEXECFWK_FORM_INVALID_PARAM;
    }
    std::string formName = want.GetStringParam(AppExecFwk::Constants::PARAM_FORM_NAME_KEY);
    std::string moduleName = want.GetStringParam(Constants::PARAM_MODULE_NAME_KEY);
    int32_t dimensionId = want.GetIntParam(Constants::PARAM_FORM_DIMENSION_KEY, 0);
    if (formName.empty() || moduleName.empty() || dimensionId == 0) {
        HILOG_ERROR("Param invalid,formName:%{public}s,moduleName:%{public}s,dimensionId:%{public}d",
            formName.c_str(), moduleName.c_str(), dimensionId);
        return ERR_APPEXECFWK_FORM_INVALID_PARAM;
    }
    if (userId == Constants::INVALID_USER_ID) {
        HILOG_ERROR("Param invalid,userId:%{public}d", userId);
        return ERR_APPEXECFWK_FORM_INVALID_PARAM;
    }

    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RequestPublishFormCrossUser(want, userId, formId);
}

ErrCode FormMgr::RequestPublishForm(Want &want, bool withFormBindingData,
    std::unique_ptr<FormProviderData> &formBindingData, int64_t &formId,
    const std::vector<FormDataProxy> &formDataProxies)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
#ifdef NO_RUNTIME_EMULATOR
    int64_t processorId = FormEventHiAppEvent::AddProcessor();
    HILOG_INFO("[%{public}s]Add processor begin.Processor id is %{public}" PRId64, __FUNCTION__, processorId);
    time_t beginTime = time(nullptr);
#endif
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    if (formDataProxies.empty()) {
        return remoteProxy_->RequestPublishForm(want, withFormBindingData, formBindingData, formId);
    }
    ErrCode ret = remoteProxy_->RequestPublishProxyForm(want, withFormBindingData, formBindingData,
        formId, formDataProxies);
#ifdef NO_RUNTIME_EMULATOR
    PublishFormData publishFormData = {
    want.GetElement().GetBundleName(),
    want.GetElement().GetAbilityName(),
    want.GetIntParam(Constants::PARAM_FORM_DIMENSION_KEY, -1),
    want.GetStringParam(Constants::PARAM_MODULE_NAME_KEY),
    want.GetStringParam(Constants::PARAM_FORM_NAME_KEY)};
    FormEventHiAppEvent::WriteAppFormEndEvent(ret, beginTime, "RequestPublishForm", publishFormData, processorId);
#endif
    return ret;
}

/**
 * @brief Ask the forms service to remove the caller-added forms.
 * @param formIds The id array of the target forms to remove.
 * @param successCount Outputs how many forms were notified successfully.
 * @return Returns ERR_OK on success, others on failure.
 */
ErrCode FormMgr::RequestDeleteForms(const std::vector<int64_t> &formIds, int32_t &successCount)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode connectRet = Connect();
    if (connectRet != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect failed, ret:%{public}d", __FUNCTION__, connectRet);
        return connectRet;
    }
    std::shared_lock<std::shared_mutex> connGuard(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RequestDeleteForms(formIds, successCount);
}
ErrCode FormMgr::SetPublishFormResult(const int64_t formId, Constants::PublishFormResult &errorCodeInfo)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (formId <= 0) {
        HILOG_ERROR("errCode:%{public}." PRId64, formId);
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->SetPublishFormResult(formId, errorCodeInfo);
}

ErrCode FormMgr::AcquireAddFormResult(const int64_t formId)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (formId <= 0) {
        HILOG_ERROR("errCode:%{public}" PRId64, formId);
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->AcquireAddFormResult(formId);
}

int FormMgr::LifecycleUpdate(
    const std::vector<int64_t> &formIds,
    const sptr<IRemoteObject> &callerToken,
    bool updateType)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);

    if (GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->LifecycleUpdate(formIds, callerToken, updateType);
}
/**
 * @brief Get fms recoverStatus.
 *
 * @return The current recover status.
 */
int FormMgr::GetRecoverStatus()
{
    HILOG_DEBUG("get recover status");
    return recoverStatus_.load();
}

/**
 * @brief Set fms recoverStatus.
 *
 * @param recoverStatus The recover status.
 */
void FormMgr::SetRecoverStatus(int recoverStatus)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    recoverStatus_.store(recoverStatus);
}

/**
 * @brief Get the error message content.
 *
 * @param errCode Error code.
 * @return Message content.
 */
std::string FormMgr::GetErrorMessage(int errCode)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    return FormErrors::GetInstance().GetErrorMessage(errCode);
}

/**
 * @brief Register death callback.
 *
 * @param deathCallback Death callback.
 */
void FormMgr::RegisterDeathCallback(const std::shared_ptr<FormCallbackInterface> &formDeathCallback)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (formDeathCallback == nullptr) {
        HILOG_ERROR("[%{public}s]null formDeathCallback", __FUNCTION__);
        return;
    }
    std::unique_lock<std::shared_mutex> lock(formDeathCallbacksMutex_);
    formDeathCallbacks_.emplace_back(formDeathCallback);
}

/**
 * @brief UnRegister death callback.
 *
 * @param deathCallback Death callback.
 */
void FormMgr::UnRegisterDeathCallback(const std::shared_ptr<FormCallbackInterface> &formDeathCallback)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (formDeathCallback == nullptr) {
        HILOG_ERROR("[%{public}s]null formDeathCallback", __FUNCTION__);
        return;
    }

    std::unique_lock<std::shared_mutex> lock(formDeathCallbacksMutex_);
    auto iter = std::find(formDeathCallbacks_.begin(), formDeathCallbacks_.end(), formDeathCallback);
    if (iter != formDeathCallbacks_.end()) {
        formDeathCallbacks_.erase(iter);
    }
    HILOG_INFO("end");
}

/**
 * @brief Get death recipient.
 * @return deathRecipient_.
 */
sptr<IRemoteObject::DeathRecipient> FormMgr::GetDeathRecipient() const
{
    return deathRecipient_;
}

/**
 * @brief Check whether the specified death callback is registered in form mgr.
 * @param formDeathCallback The specified death callback for checking.
 * @return Return true on success, false on failure.
 */
bool FormMgr::CheckIsDeathCallbackRegistered(const std::shared_ptr<FormCallbackInterface> &formDeathCallback)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::shared_lock<std::shared_mutex> lock(formDeathCallbacksMutex_);
    auto iter = std::find(formDeathCallbacks_.begin(), formDeathCallbacks_.end(), formDeathCallback);
    if (iter != formDeathCallbacks_.end()) {
        return true;
    }
    return false;
}

/**
 * @brief Notices IRemoteBroker died.
 * @param remote remote object.
 */
void FormMgr::FormMgrDeathRecipient::OnRemoteDied(const wptr<IRemoteObject> &remote)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (remote == nullptr) {
        HILOG_ERROR("null remote");
        return;
    }

    int expected = Constants::NOT_IN_RECOVERY;
    if (!recoverStatus_.compare_exchange_strong(expected, Constants::IN_RECOVERING)) {
        HILOG_WARN("fms in recovering, another thread owns the recover token");
        return;
    }
    // Reset proxy
    FormMgr::GetInstance().ResetProxy(remote);

    FormMgr::GetInstance().Reconnect();
}

void FormMgr::NotifyDeathCallbacks()
{
    std::vector<std::shared_ptr<FormCallbackInterface>> callbacksSnapshot;
    {
        std::shared_lock<std::shared_mutex> lock(formDeathCallbacksMutex_);
        callbacksSnapshot = formDeathCallbacks_;
    }
    for (auto &deathCallback : callbacksSnapshot) {
        deathCallback->OnDeathReceived();
    }
}

void FormMgr::Reconnect()
{
    HILOG_INFO("request fms on-demand load");
    auto systemManager = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (systemManager == nullptr) {
        HILOG_ERROR("get system ability manager failed");
        FormMgr::SetRecoverStatus(Constants::NOT_IN_RECOVERY);
        return;
    }
    if (loadCallback_ == nullptr) {
        loadCallback_ = sptr<ISystemAbilityLoadCallback>(new (std::nothrow) FmsLoadCallback());
    }
    if (loadCallback_ == nullptr) {
        HILOG_ERROR("null loadCallback_");
        FormMgr::SetRecoverStatus(Constants::NOT_IN_RECOVERY);
        return;
    }
    int32_t ret = systemManager->LoadSystemAbility(FORM_MGR_SERVICE_ID, loadCallback_);
    if (ret != ERR_OK) {
        HILOG_ERROR("request fms load failed, ret:%{public}d", ret);
        FormMgr::SetRecoverStatus(Constants::NOT_IN_RECOVERY);
    }
}

void FormMgr::FmsLoadCallback::OnLoadSystemAbilitySuccess(
    int32_t systemAbilityId, const sptr<IRemoteObject> &remoteObject)
{
    if (systemAbilityId != FORM_MGR_SERVICE_ID) {
        return;
    }
    FormMgr::GetInstance().OnFmsLoaded(remoteObject);
}

void FormMgr::FmsLoadCallback::OnLoadSystemAbilityFail(int32_t systemAbilityId)
{
    if (systemAbilityId != FORM_MGR_SERVICE_ID) {
        return;
    }
    FormMgr::GetInstance().OnFmsLoadFail();
}

void FormMgr::OnFmsLoaded(const sptr<IRemoteObject> &remoteObject)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (remoteObject == nullptr || remoteObject->IsObjectDead()) {
        OnFmsLoadFail();
        return;
    }
    if (Connect(remoteObject) == ERR_OK) {
        NotifyDeathCallbacks();
        FormMgr::SetRecoverStatus(Constants::NOT_IN_RECOVERY);
    } else {
        OnFmsLoadFail();
    }
}

void FormMgr::OnFmsLoadFail()
{
    HILOG_ERROR("load fms failed");
    FormMgr::SetRecoverStatus(Constants::NOT_IN_RECOVERY);
}

bool FormMgr::IsRemoteProxyValid()
{
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr || resetFlag_) {
        return false;
    }
    auto remoteObject = remoteProxy_->AsObject();
    if (remoteObject == nullptr) {
        return false;
    }
    if (remoteObject->IsObjectDead()) {
        HILOG_WARN("remote proxy is dead");
        remoteObject->RemoveDeathRecipient(deathRecipient_);
        return false;
    }
    return true;
}

/**
 * @brief Connect form manager service.
 * @return Returns ERR_OK on success, others on failure.
 */
ErrCode FormMgr::Connect(const sptr<IRemoteObject> &remoteObject)
{
    if (IsRemoteProxyValid()) {
        return ERR_OK;
    }

    std::lock_guard<std::shared_mutex> lock(connectMutex_);
    sptr<IRemoteObject> remote = remoteObject;
    if (remote == nullptr) {
        sptr<ISystemAbilityManager> systemManager =
            SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
        if (systemManager == nullptr) {
            HILOG_ERROR("get registry failed");
            return ERR_APPEXECFWK_FORM_GET_SYSMGR_FAILED;
        }
        remote = systemManager->GetSystemAbility(FORM_MGR_SERVICE_ID);
        if (remote == nullptr || remote->IsObjectDead()) {
            HILOG_ERROR("connect FormMgrService failed");
            return ERR_APPEXECFWK_FORM_GET_FMS_FAILED;
        }
    }
    if (deathRecipient_ == nullptr) {
        deathRecipient_ = sptr<IRemoteObject::DeathRecipient>(new (std::nothrow) FormMgrDeathRecipient());
    }
    if (deathRecipient_ == nullptr) {
        HILOG_ERROR("null deathRecipient_");
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    if ((remote->IsProxyObject()) && (!remote->AddDeathRecipient(deathRecipient_))) {
        HILOG_ERROR("fail add death recipient to FormMgrService");
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }

    remoteProxy_ = iface_cast<IFormMgr>(remote);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    HILOG_DEBUG("Connecting FormMgrService success");
    return ERR_OK;
}

/**
 * @brief Reset proxy.
 * @param remote remote object.
 */
void FormMgr::ResetProxy(const wptr<IRemoteObject> &remote)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    std::lock_guard<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("null remoteProxy_");
        FormMgr::SetRecoverStatus(Constants::NOT_IN_RECOVERY);
        return;
    }

    // remove the death recipient
    auto serviceRemote = remoteProxy_->AsObject();
    if ((serviceRemote != nullptr) && (serviceRemote == remote.promote())) {
        serviceRemote->RemoveDeathRecipient(deathRecipient_);
        // clearn the remote proxy
        remoteProxy_ = nullptr;
    }
}

/**
 * @brief Set form mgr service for test.
 */
void FormMgr::SetFormMgrService(sptr<IFormMgr> formMgrService)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    std::lock_guard<std::shared_mutex> lock(connectMutex_);
    remoteProxy_ = formMgrService;
}

/**
 * @brief Delete the invalid forms.
 * @param formIds Indicates the ID of the valid forms.
 * @param callerToken Host client.
 * @param numFormsDeleted Returns the number of the deleted forms.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::DeleteInvalidForms(const std::vector<int64_t> &formIds, const sptr<IRemoteObject> &callerToken,
                                int32_t &numFormsDeleted)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    int resultCode = remoteProxy_->DeleteInvalidForms(formIds, callerToken, numFormsDeleted);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail DeleteInvalidForms,errCode %{public}d", resultCode);
    }
    return resultCode;
}

/**
 * @brief Acquire form state info by passing a set of parameters (using Want) to the form provider.
 * @param want Indicates a set of parameters to be transparently passed to the form provider.
 * @param callerToken Host client.
 * @param stateInfo Returns the form's state info of the specify.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::AcquireFormState(const Want &want, const sptr<IRemoteObject> &callerToken, FormStateInfo &stateInfo)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    int resultCode = remoteProxy_->AcquireFormState(want, callerToken, stateInfo);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail AcquireFormState,errCode %{public}d", resultCode);
    }
    return resultCode;
}

/**
 * @brief Notify the form is visible or not.
 * @param formIds Indicates the ID of the forms.
 * @param isVisible Visible or not.
 * @param callerToken Host client.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::NotifyFormsVisible(const std::vector<int64_t> &formIds, bool isVisible,
                                const sptr<IRemoteObject> &callerToken)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    int resultCode = remoteProxy_->NotifyFormsVisible(formIds, isVisible, callerToken);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail NotifyFormsVisible,errCode %{public}d", resultCode);
    }
    return resultCode;
}

int FormMgr::NotifyFormsPrivacyProtected(const std::vector<int64_t> &formIds, bool isProtected,
                                         const sptr<IRemoteObject> &callerToken)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    int resultCode = remoteProxy_->NotifyFormsPrivacyProtected(formIds, isProtected, callerToken);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail NotifyFormsPrivacyProtected,errCode %{public}d", resultCode);
    }
    return resultCode;
}

/**
 * @brief Notify the form is enable to be updated or not.
 * @param formIds Indicates the ID of the forms.
 * @param isEnableUpdate enable update or not.
 * @param callerToken Host client.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::NotifyFormsEnableUpdate(const std::vector<int64_t> &formIds, bool isEnableUpdate,
                                     const sptr<IRemoteObject> &callerToken)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    int resultCode = remoteProxy_->NotifyFormsEnableUpdate(formIds, isEnableUpdate, callerToken);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail NotifyFormsEnableUpdate,errCode %{public}d", resultCode);
    }
    return resultCode;
}

/**
 * @brief Get All FormsInfo.
 * @param formInfos Return all forms provided excluding template card.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::GetAllFormsInfo(std::vector<FormInfo> &formInfos)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::vector<FormInfo> inputFormInfos;
    int resultCode = remoteProxy_->GetAllFormsInfo(inputFormInfos);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail GetAllFormsInfo,errCode %{public}d", resultCode);
    } else {
        FilterTemplateForm(inputFormInfos, formInfos);
    }
    return resultCode;
}

/**
 * @brief Get All TemplateFormsInfo.
 * @param formInfos Return the form information of all forms provided.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::GetAllTemplateFormsInfo(std::vector<FormInfo> &formInfos)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    int resultCode = remoteProxy_->GetAllTemplateFormsInfo(formInfos);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail GetAllTemplateFormsInfo,errCode %{public}d", resultCode);
    }
    return resultCode;
}

/**
 * @brief Get forms info by bundle name .
 * @param bundleName Application name.
 * @param formInfos Return the form information of the specify application name.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::GetFormsInfoByApp(std::string &bundleName, std::vector<FormInfo> &formInfos)
{
    HILOG_INFO("bundleName:%{public}s", bundleName.c_str());
    if (bundleName.empty()) {
        HILOG_WARN("[%{public}s]fail Get forms info,because empty bundle name", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_BUNDLENAME;
    }

    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }

    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::vector<FormInfo> inputFormInfos;
    int resultCode = remoteProxy_->GetFormsInfoByApp(bundleName, inputFormInfos);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("Failed,errCode %{public}d", resultCode);
    } else {
        FilterTemplateForm(inputFormInfos, formInfos);
    }
    return resultCode;
}

/**
 * @brief Get template forms info by bundle name .
 * @param bundleName Application name.
 * @param formInfos Return the form information of the specify application name.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::GetTemplateFormsInfoByApp(const std::string &bundleName, std::vector<FormInfo> &formInfos)
{
    HILOG_INFO("[%{public}s]bundleName is %{public}s", __FUNCTION__, bundleName.c_str());
    if (bundleName.empty()) {
        HILOG_WARN("[%{public}s]fail Get forms info,because empty bundle name", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_BUNDLENAME;
    }

    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }

    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    int resultCode = remoteProxy_->GetTemplateFormsInfoByApp(bundleName, formInfos);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail GetTemplateFormsInfoByApp,errCode %{public}d", resultCode);
    }
    return resultCode;
}

/**
 * @brief Get forms info by bundle name and module name.
 * @param bundleName bundle name.
 * @param moduleName Module name of hap.
 * @param formInfos Return the form information containing template cards in the specified bundle name and module name.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::GetFullFormsInfoByModule(std::string &bundleName, std::string &moduleName,
    std::vector<FormInfo> &formInfos)
{
    HILOG_INFO("bundleName:%{public}s,moduleName:%{public}s", bundleName.c_str(), moduleName.c_str());
    if (bundleName.empty()) {
        HILOG_WARN("[%{public}s]fail Get forms info,because empty bundleName", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_BUNDLENAME;
    }

    if (moduleName.empty()) {
        HILOG_WARN("[%{public}s]fail Get forms info,because empty moduleName", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_MODULENAME;
    }

    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }

    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    int resultCode = remoteProxy_->GetFormsInfoByModule(bundleName, moduleName, formInfos);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail GetFormsInfoByModule,errCode %{public}d", resultCode);
    }
    return resultCode;
}

/**
 * @brief Get forms info by bundle name and module name.
 * @param bundleName bundle name.
 * @param moduleName Module name of hap.
 * @param formInfos Return the forms' information of the specify bundle name and module name.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::GetFormsInfoByModule(std::string &bundleName, std::string &moduleName,
    std::vector<FormInfo> &formInfos)
{
    std::vector<FormInfo> inputFormInfos;
    int resultCode = GetFullFormsInfoByModule(bundleName, moduleName, inputFormInfos);
    if (resultCode == ERR_OK) {
        FilterTemplateForm(inputFormInfos, formInfos);
    }
    return resultCode;
}

/**
 * @brief Get template forms info by bundle name and module name.
 * @param bundleName bundle name.
 * @param moduleName Module name of hap.
 * @param formInfos Return the form information of the specify bundle name and module name.
 * @return Returns ERR_OK on success, others on failure.
 */
int FormMgr::GetTemplateFormsInfoByModule(const std::string &bundleName, const std::string &moduleName,
    std::vector<FormInfo> &formInfos)
{
    HILOG_INFO("bundleName is %{public}s,moduleName is %{public}s", bundleName.c_str(), moduleName.c_str());
    if (bundleName.empty()) {
        HILOG_WARN("[%{public}s]fail Get forms info,because empty bundleName", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_BUNDLENAME;
    }

    if (moduleName.empty()) {
        HILOG_WARN("[%{public}s]fail Get forms info,because empty moduleName", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_MODULENAME;
    }

    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }

    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    int resultCode = remoteProxy_->GetTemplateFormsInfoByModule(bundleName, moduleName, formInfos);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail GetTemplateFormsInfoByModule,errCode %{public}d", resultCode);
    }
    return resultCode;
}

int FormMgr::GetFormsInfoByFilter(const FormInfoFilter &filter, std::vector<FormInfo> &formInfos)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::vector<FormInfo> inputFormInfos;
    int resultCode = remoteProxy_->GetFormsInfoByFilter(filter, inputFormInfos);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail GetFormsInfoByFilter,errCode %{public}d", resultCode);
    } else {
        FilterTemplateForm(inputFormInfos, formInfos);
    }
    return resultCode;
}

int32_t FormMgr::GetFormsInfo(const FormInfoFilter &filter, std::vector<FormInfo> &formInfos)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::vector<FormInfo> inputFormInfos;
    int32_t resultCode = remoteProxy_->GetFormsInfo(filter, inputFormInfos);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail GetFormsInfo,errCode %{public}d", resultCode);
    } else {
        FilterTemplateForm(inputFormInfos, formInfos);
    }
    return resultCode;
}

int32_t FormMgr::GetPublishedFormInfoById(const int64_t formId, RunningFormInfo &formInfo)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->GetPublishedFormInfoById(formId, formInfo);
}

int32_t FormMgr::GetPublishedFormInfos(std::vector<RunningFormInfo> &formInfos)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->GetPublishedFormInfos(formInfos);
}

bool FormMgr::IsRequestPublishFormSupported()
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int errCode = Connect();
    if (errCode != ERR_OK) {
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return false;
    }
    return remoteProxy_->IsRequestPublishFormSupported();
}

int32_t FormMgr::StartAbility(const Want &want, const sptr<IRemoteObject> &callerToken)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int32_t errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->StartAbility(want, callerToken);
}

int32_t FormMgr::StartAbilityByFms(const Want &want)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int32_t errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->StartAbilityByFms(want);
}

int32_t FormMgr::OpenFormManagePage(const Want &want)
{
    HILOG_DEBUG("call");
    int32_t errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("null remoteProxy_");
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->OpenFormManagePage(want);
}

int32_t FormMgr::OpenFormEditSecondPage(const Want &want)
{
    HILOG_DEBUG("call");
    int32_t errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("null remoteProxy_");
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->OpenFormEditSecondPage(want);
}

int32_t FormMgr::OpenLiveFormPage(const Want &want, const std::string &formId)
{
    HILOG_DEBUG("call");
    int32_t errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("null remoteProxy_");
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->OpenLiveFormPage(want, formId);
}

ErrCode FormMgr::StartUIAbilityByFms(const Want &want)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("connect fms failed");
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->StartUIAbilityByFms(want);
}

int32_t FormMgr::StartAbilityByCrossBundle(const Want &want)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int32_t errCode = Connect();
    if (errCode != ERR_OK) {
        return ERR_APPEXECFWK_FORM_GET_SYSMGR_FAILED;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_GET_SYSMGR_FAILED;
    }
    auto ret = remoteProxy_->StartAbilityByCrossBundle(want);
    if (ret == ERR_APPEXECFWK_FORM_NOT_TRUST) {
        return ERR_FORM_EXTERNAL_PERMISSION_DENIED;
    } else if (ret == ERR_APPEXECFWK_FORM_GET_HOST_FAILED || ret == ERR_APPEXECFWK_FORM_COMMON_CODE) {
        return ERR_APPEXECFWK_FORM_GET_SYSMGR_FAILED;
    }
    return ret;
}

int32_t FormMgr::ShareForm(int64_t formId, const std::string &remoteDeviceId,
    const sptr<IRemoteObject> &callerToken, int64_t requestCode)
{
    HILOG_INFO("[%{public}s]formId:%{public}" PRId64, __FUNCTION__, formId);
    int32_t errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->ShareForm(formId, remoteDeviceId, callerToken, requestCode);
}

int32_t FormMgr::AcquireFormData(int64_t formId, int64_t requestCode, const sptr<IRemoteObject> &callerToken,
    AAFwk::WantParams &formData)
{
    HILOG_INFO("[%{public}s]formId:%{public}" PRId64, __FUNCTION__, formId);
    int32_t errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->AcquireFormData(formId, requestCode, callerToken, formData);
}

int32_t FormMgr::CheckFMSReady()
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int32_t errCode = Connect();
    if (errCode != ERR_OK) {
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    int32_t resultCode = remoteProxy_->CheckFMSReady();
    if (resultCode != ERR_OK) {
        HILOG_ERROR("resultCode:%{public}d", resultCode);
    }
    return resultCode;
}

bool FormMgr::IsSystemAppForm(const std::string &bundleName)
{
    HILOG_DEBUG("check %{public}s is system form", bundleName.c_str());
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return false;
    }
    return remoteProxy_->IsSystemAppForm(bundleName);
}

int32_t FormMgr::RegisterPublishFormInterceptor(const sptr<IRemoteObject> &interceptorCallback)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int32_t errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("register publish form failed,errCode:%{public}d", errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterPublishFormInterceptor(interceptorCallback);
}

int32_t FormMgr::UnregisterPublishFormInterceptor(const sptr<IRemoteObject> &interceptorCallback)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int32_t errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UnregisterPublishFormInterceptor(interceptorCallback);
}

void FormMgr::GetExternalError(int32_t innerErrorCode, int32_t &externalErrorCode, std::string &errorMsg)
{
    externalErrorCode = FormErrors::GetInstance().QueryExternalErrorCode(innerErrorCode);
    errorMsg = FormErrors::GetInstance().QueryExternalErrorMessage(innerErrorCode, externalErrorCode);
    HILOG_DEBUG("innerErrorCode:%{public}d,externalErrorCode:%{public}d,errorMsg:%{public}s",
        innerErrorCode, externalErrorCode, errorMsg.c_str());
}

std::string FormMgr::GetErrorMsgByExternalErrorCode(int32_t externalErrorCode)
{
    return FormErrors::GetInstance().GetErrorMsgByExternalErrorCode(externalErrorCode);
}

ErrCode FormMgr::GetRunningFormInfos(bool isUnusedIncluded, std::vector<RunningFormInfo> &runningFormInfos)
{
    HILOG_INFO("isUnusedIncluded is %{public}d", isUnusedIncluded);
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    ErrCode resultCode = remoteProxy_->GetRunningFormInfos(isUnusedIncluded, runningFormInfos);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail GetRunningFormInfos,errCode %{public}d", resultCode);
    }
    return resultCode;
}

ErrCode FormMgr::GetRunningFormInfosByBundleName(
    const std::string &bundleName, bool isUnusedIncluded, std::vector<RunningFormInfo> &runningFormInfos)
{
    HILOG_DEBUG("[%{public}s]bundleName is %{public}s", __FUNCTION__, bundleName.c_str());
    if (bundleName.empty()) {
        HILOG_WARN("fail Get running form infos,because empty bundleName");
        return ERR_APPEXECFWK_FORM_INVALID_BUNDLENAME;
    }
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }

    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    ErrCode resultCode = remoteProxy_->GetRunningFormInfosByBundleName(
        bundleName, isUnusedIncluded, runningFormInfos);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail GetRunningFormInfosByBundleName,errCode %{public}d", resultCode);
    }
    return resultCode;
}

ErrCode FormMgr::RegisterFormAddObserverByBundle(const std::string bundleName,
    const sptr<IRemoteObject> &callerToken)
{
    HILOG_DEBUG("[%{public}s]bundleName is %{public}s", __FUNCTION__, bundleName.c_str());
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterFormAddObserverByBundle(bundleName, callerToken);
}

ErrCode FormMgr::RegisterFormRemoveObserverByBundle(const std::string bundleName,
    const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]bundleName is %{public}s", __FUNCTION__, bundleName.c_str());
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterFormRemoveObserverByBundle(bundleName, callerToken);
}

int32_t FormMgr::GetFormsCount(bool isTempFormFlag, int32_t &formCount)
{
    HILOG_INFO("isTempFormFlag is %{public}d", isTempFormFlag);

    if (GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    int32_t errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    int32_t resultCode = remoteProxy_->GetFormsCount(isTempFormFlag, formCount);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]fail GetFormsCount,errCode %{public}d", __FUNCTION__, resultCode);
    }
    return resultCode;
}

int32_t FormMgr::GetHostFormsCount(std::string &bundleName, int32_t &formCount)
{
    HILOG_DEBUG("[%{public}s]bundleName is %{public}s", __FUNCTION__, bundleName.c_str());

    if (GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    if (bundleName.empty()) {
        HILOG_WARN("fail Get host forms count,because empty bundleName");
        return ERR_APPEXECFWK_FORM_INVALID_BUNDLENAME;
    }

    int32_t errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    int32_t resultCode = remoteProxy_->GetHostFormsCount(bundleName, formCount);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]fail GetFormsCount,errCode %{public}d", __FUNCTION__, resultCode);
    }
    return resultCode;
}

ErrCode FormMgr::GetFormInstancesByFilter(const FormInstancesFilter &formInstancesFilter,
    std::vector<FormInstance> &formInstances)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    auto errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->GetFormInstancesByFilter(formInstancesFilter, formInstances);
}

ErrCode FormMgr::GetFormInstanceById(const int64_t formId, FormInstance &formInstance)
{
    HILOG_DEBUG("[%{public}s]formId is %{public}" PRId64, __FUNCTION__, formId);
    auto errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->GetFormInstanceById(formId, formInstance);
}

ErrCode FormMgr::GetFormInstanceById(const int64_t formId, bool isUnusedIncluded, FormInstance &formInstance)
{
    HILOG_DEBUG("[%{public}s]formId is %{public}" PRId64, __FUNCTION__, formId);
    auto errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->GetFormInstanceById(formId, isUnusedIncluded, formInstance);
}

ErrCode FormMgr::RegisterAddObserver(const std::string &bundleName, const sptr<IRemoteObject> &callerToken)
{
    HILOG_DEBUG("[%{public}s]bundleName is %{public}s", __FUNCTION__, bundleName.c_str());
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    auto errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterAddObserver(bundleName, callerToken);
}

ErrCode FormMgr::RegisterRemoveObserver(const std::string &bundleName, const sptr<IRemoteObject> &callerToken)
{
    HILOG_DEBUG("[%{public}s]bundleName is %{public}s", __FUNCTION__, bundleName.c_str());
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    auto errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterRemoveObserver(bundleName, callerToken);
}

ErrCode FormMgr::RegisterClickEventObserver(
    const std::string &bundleName, const std::string &formEventType, const sptr<IRemoteObject> &observer)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (observer == nullptr) {
        HILOG_ERROR("[%{public}s]empty callerTokenParameter", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_PARAM;
    }
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    int errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterClickEventObserver(bundleName, formEventType, observer);
}

ErrCode FormMgr::UnregisterClickEventObserver(
    const std::string &bundleName, const std::string &formEventType, const sptr<IRemoteObject> &observer)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (observer == nullptr) {
        HILOG_ERROR("[%{public}s]empty callerTokenParameter", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_PARAM;
    }
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    int errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UnregisterClickEventObserver(bundleName, formEventType, observer);
}

int FormMgr::RegisterFormRouterProxy(const std::vector<int64_t> &formIds, const sptr<IRemoteObject> &callerToken)
{
#ifndef WATCH_API_DISABLE
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    auto errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterFormRouterProxy(formIds, callerToken);
#else
    return ERR_OK;
#endif
}

int FormMgr::UnregisterFormRouterProxy(const std::vector<int64_t> &formIds)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    auto errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UnregisterFormRouterProxy(formIds);
}

int32_t FormMgr::SetFormsRecyclable(const std::vector<int64_t> &formIds)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    if (formIds.empty()) {
        HILOG_ERROR("[%{public}s]empty formIds", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }
    auto errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->SetFormsRecyclable(formIds);
}

int32_t FormMgr::RecycleForms(const std::vector<int64_t> &formIds, const Want &want)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    if (formIds.empty()) {
        HILOG_ERROR("[%{public}s]empty formIds", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }
    auto errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RecycleForms(formIds, want);
}

int32_t FormMgr::RecoverForms(const std::vector<int64_t> &formIds, const Want &want)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    if (formIds.empty()) {
        HILOG_ERROR("[%{public}s]empty formIds", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }
    auto errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RecoverForms(formIds, want);
}

ErrCode FormMgr::UpdateFormLocation(const int64_t &formId, const int32_t &formLocation)
{
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }
    if (formLocation < static_cast<int32_t>(Constants::FormLocation::OTHER) ||
        formLocation >= static_cast<int32_t>(Constants::FormLocation::FORM_LOCATION_END)) {
        HILOG_ERROR("invalid formLocation:%{public}d", formLocation);
        return ERR_APPEXECFWK_FORM_LOCATION_INVALID;
    }

    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    ErrCode resultCode = remoteProxy_->UpdateFormLocation(formId, formLocation);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail UpdateFormLocation,errCode %{public}d", resultCode);
    }
    return resultCode;
}

ErrCode FormMgr::RequestPublishFormWithSnapshot(Want &want, bool withFormBindingData,
    std::unique_ptr<FormProviderData> &formBindingData, int64_t &formId,
    const std::vector<FormDataProxy> &formDataProxies)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
#ifdef NO_RUNTIME_EMULATOR
    int64_t processorId = FormEventHiAppEvent::AddProcessor();
    HILOG_INFO("[%{public}s]Add processor begin.Processor id is %{public}" PRId64, __FUNCTION__, processorId);
    time_t beginTime = time(nullptr);
#endif
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    ErrCode ret = remoteProxy_->RequestPublishFormWithSnapshot(want, withFormBindingData,
        formBindingData, formId);
#ifdef NO_RUNTIME_EMULATOR
    PublishFormData publishFormData = {
    want.GetElement().GetBundleName(),
    want.GetElement().GetAbilityName(),
    want.GetIntParam(Constants::PARAM_FORM_DIMENSION_KEY, -1),
    want.GetStringParam(Constants::PARAM_MODULE_NAME_KEY),
    want.GetStringParam(Constants::PARAM_FORM_NAME_KEY)};
    FormEventHiAppEvent::WriteAppFormEndEvent(ret, beginTime, "RequestPublishFormWithSnapshot",
        publishFormData, processorId);
#endif
    if (ret == ERR_APPEXECFWK_PARCEL_ERROR) {
        return ERR_FORM_EXTERNAL_IPC_ERROR;
    }
    return ret;
}

int32_t FormMgr::BatchRefreshForms(const int32_t formRefreshType)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("BatchRefreshForms failed,form is in recover status,can't do action on form");
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    if (formRefreshType < Constants::REFRESH_ALL_FORM || formRefreshType > Constants::REFRESH_ATOMIC_FORM) {
        HILOG_ERROR("BatchRefreshForms failed,invalid formRefreshType %{public}d", formRefreshType);
        return ERR_APPEXECFWK_FORM_INVALID_PARAM;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->BatchRefreshForms(formRefreshType);
}

bool FormMgr::IsFormBundleForbidden(const std::string &bundleName)
{
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return false;
    }
    return remoteProxy_->IsFormBundleForbidden(bundleName);
}

bool FormMgr::IsFormBundleProtected(const std::string &bundleName, int64_t formId)
{
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return false;
    }
    return remoteProxy_->IsFormBundleProtected(bundleName, formId);
}

bool FormMgr::IsFormBundleDebugSignature(const std::string &bundleName)
{
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return false;
    }
    return remoteProxy_->IsFormBundleDebugSignature(bundleName);
}

bool FormMgr::IsFormBundleExempt(int64_t formId)
{
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return false;
    }
    return remoteProxy_->IsFormBundleExempt(formId);
}

ErrCode FormMgr::UpdateFormSize(const int64_t formId, float width, float height, float borderWidth,
    float formViewScale)
{
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    ErrCode resultCode = remoteProxy_->UpdateFormSize(formId, width, height, borderWidth, formViewScale);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]fail UpdateFormSize,errCode %{public}d", __FUNCTION__, resultCode);
    }
    return resultCode;
}

int32_t FormMgr::NotifyFormLocked(const int64_t &formId, bool isLocked)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (FormMgr::GetRecoverStatus() == Constants::IN_RECOVERING) {
        HILOG_ERROR("[%{public}s]form is in recover status,can't do action on form", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_SERVER_STATUS_ERR;
    }

    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    int resultCode = remoteProxy_->NotifyFormLocked(formId, isLocked);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail NotifyFormLocked,errCode %{public}d", resultCode);
    }
    return resultCode;
}

ErrCode FormMgr::OpenFormEditAbility(const std::string &abilityName, const int64_t &formId, bool isMainPage)
{
    HILOG_INFO("abilityName:%{public}s,formId:%{public}" PRId64 ", isMainPage: %{public}s",
        abilityName.c_str(), formId, isMainPage ? "true" : "false");
    ErrCode resultCode = Connect();
    if (resultCode != ERR_OK) {
        return resultCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    resultCode = remoteProxy_->OpenFormEditAbility(abilityName, formId, isMainPage);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail OpenFormEditAbility,errCode %{public}d", resultCode);
    }
    return resultCode;
}

ErrCode FormMgr::CloseFormEditAbility(bool isMainPage)
{
    HILOG_INFO("isMainPage:%{public}s", isMainPage ? "true" : "false");
    ErrCode resultCode = Connect();
    if (resultCode != ERR_OK) {
        return resultCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    resultCode = remoteProxy_->CloseFormEditAbility(isMainPage);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail CloseFormEditAbility,errCode %{public}d", resultCode);
    }
    return resultCode;
}

ErrCode FormMgr::RegisterOverflowProxy(const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]Call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]Connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterOverflowProxy(callerToken);
}

ErrCode FormMgr::UnregisterOverflowProxy()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UnregisterOverflowProxy();
}

ErrCode FormMgr::RequestOverflow(const int64_t formId, const OverflowInfo &overflowInfo, bool isOverflow)
{
    HILOG_INFO("[%{public}s]Call", __FUNCTION__);
    if (formId <= 0) {
        HILOG_ERROR("[%{public}s]RequestOverflow failed,formId is invalid", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }
    if (isOverflow && overflowInfo.duration <= 0) {
        HILOG_ERROR("RequestOverflow failed,duration is invalid");
        return ERR_APPEXECFWK_FORM_INVALID_OVERFLOW_DURATION;
    }
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]Connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return errCode;
    }

    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("remoteProxy_ is invalid");
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }

    ErrCode result = remoteProxy_->RequestOverflow(formId, overflowInfo, isOverflow);
    HILOG_INFO("RequestOverflow result:%{public}d", result);
    return result;
}

ErrCode FormMgr::RegisterChangeSceneAnimationStateProxy(const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterChangeSceneAnimationStateProxy(callerToken);
}

ErrCode FormMgr::UnregisterChangeSceneAnimationStateProxy()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UnregisterChangeSceneAnimationStateProxy();
}

ErrCode FormMgr::ChangeSceneAnimationState(const int64_t formId, int32_t state)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (formId <= 0) {
        HILOG_ERROR("[%{public}s]RequestOverflow failed,formId is invalid", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return errCode;
    }

    // check remoteProxy_
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }

    ErrCode result = remoteProxy_->ChangeSceneAnimationState(formId, state);
    HILOG_INFO("ChangeSceneAnimationState result:%{public}d", result);
    return result;
}

ErrCode FormMgr::RegisterGetFormRectProxy(const sptr<IRemoteObject> &callerToken)
{
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterGetFormRectProxy(callerToken);
}

ErrCode FormMgr::UnregisterGetFormRectProxy()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UnregisterGetFormRectProxy();
}

ErrCode FormMgr::GetFormRect(const int64_t formId, Rect &rect)
{
    if (formId <= 0) {
        HILOG_ERROR("empty formId");
        return ERR_APPEXECFWK_FORM_INVALID_FORM_ID;
    }
    int errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->GetFormRect(formId, rect);
}

ErrCode FormMgr::RegisterGetVisibleFormRectProxy(const sptr<IRemoteObject> &callerToken)
{
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterGetVisibleFormRectProxy(callerToken);
}

ErrCode FormMgr::UnregisterGetVisibleFormRectProxy()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UnregisterGetVisibleFormRectProxy();
}

ErrCode FormMgr::GetVisibleFormRect(const int64_t formId, Rect &rect)
{
    if (formId <= 0) {
        HILOG_ERROR("[%{public}s]invalid formId", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_NOT_EXIST_ID;
    }
    int errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->GetVisibleFormRect(formId, rect);
}

ErrCode FormMgr::UpdateFormSize(const int64_t formId, const int32_t newDimension, const Rect &newRect)
{
    HILOG_INFO("UpdateFormSize formid:%{public}" PRId64, formId);
    if (formId <= 0) {
        HILOG_ERROR("UpdateFormSize failed,formId is invalid");
        return ERR_APPEXECFWK_FORM_NOT_EXIST_ID;
    }
    ErrCode resultCode = Connect();
    if (resultCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, resultCode);
        return resultCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    resultCode = remoteProxy_->UpdateFormSize(formId, newDimension, newRect);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]fail UpdateFormSize,errCode %{public}d", __FUNCTION__, resultCode);
    }
    return resultCode;
}

ErrCode FormMgr::RegisterGetLiveFormStatusProxy(const sptr<IRemoteObject> &callerToken)
{
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterGetLiveFormStatusProxy(callerToken);
}

ErrCode FormMgr::UnregisterGetLiveFormStatusProxy()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UnregisterGetLiveFormStatusProxy();
}

ErrCode FormMgr::ReloadForms(int32_t &reloadNum, const std::string &moduleName, const std::string &abilityName,
    const std::string &formName)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    ErrCode resultCode = Connect();
    if (resultCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, resultCode);
        return resultCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    resultCode = remoteProxy_->ReloadForms(reloadNum, moduleName, abilityName, formName);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail ReloadForms,errCode %{public}d", resultCode);
    }
    return resultCode;
}

ErrCode FormMgr::ReloadAllForms(int32_t &reloadNum)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    ErrCode resultCode = Connect();
    if (resultCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, resultCode);
        return resultCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    resultCode = remoteProxy_->ReloadAllForms(reloadNum);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail ReloadAllForms,errCode %{public}d", resultCode);
    }
    return resultCode;
}

bool FormMgr::IsFormDueControl(const FormMajorInfo &formMajorInfo, const bool isDisablePolicy)
{
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return false;
    }
    return remoteProxy_->IsFormDueControl(formMajorInfo, isDisablePolicy);
}

ErrCode FormMgr::SendNonTransparencyRatio(int64_t formId, int32_t ratio)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return errCode;
    }

    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->SendNonTransparencyRatio(formId, ratio);
}

void FormMgr::FilterTemplateForm(const std::vector<FormInfo> &inputFormInfos,
    std::vector<FormInfo> &filteredFormInfos)
{
    filteredFormInfos.clear();
    filteredFormInfos.reserve(inputFormInfos.size());

    std::copy_if(inputFormInfos.begin(), inputFormInfos.end(),
                 std::back_inserter(filteredFormInfos),
                 [](const FormInfo &item) { return !item.isTemplateForm; });
}

ErrCode FormMgr::RegisterPublishFormCrossBundleControl(const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterPublishFormCrossBundleControl(callerToken);
}

ErrCode FormMgr::UnregisterPublishFormCrossBundleControl()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UnregisterPublishFormCrossBundleControl();
}

ErrCode FormMgr::RegisterTemplateFormDetailInfoChange(const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterTemplateFormDetailInfoChange(callerToken);
}

ErrCode FormMgr::UnregisterTemplateFormDetailInfoChange()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UnregisterTemplateFormDetailInfoChange();
}

ErrCode FormMgr::UpdateTemplateFormDetailInfo(
    const std::vector<TemplateFormDetailInfo> &templateFormInfo)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UpdateTemplateFormDetailInfo(templateFormInfo);
}

ErrCode FormMgr::GetFormIdsByFormLocation(int32_t formLocation, std::vector<std::string> &formIds)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
 
    int errCode = Connect();
    if (errCode != ERR_OK) {
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
 
    int resultCode = remoteProxy_->GetFormIdsByFormLocation(formLocation, formIds);
    if (resultCode != ERR_OK) {
        HILOG_ERROR("fail GetFormIdsByFormLocation,errCode %{public}d", resultCode);
    }
 
    return resultCode;
}

ErrCode FormMgr::RegisterUpdateFormsConfigCallback(const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterUpdateFormsConfigCallback(callerToken);
}

ErrCode FormMgr::UnregisterUpdateFormsConfigCallback()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UnregisterUpdateFormsConfigCallback();
}

ErrCode FormMgr::UpdateFormsConfig(const std::vector<FormCustomConfig> &configs)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect failed,errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]remoteProxy_ is nullptr", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UpdateFormsConfig(configs);
}

ErrCode FormMgr::RegisterDeleteFormsCallback(const sptr<IRemoteObject> &callerToken)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect failed,errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]remoteProxy_ is nullptr", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterDeleteFormsCallback(callerToken);
}

ErrCode FormMgr::UnregisterDeleteFormsCallback()
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect failed,errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]remoteProxy_ is nullptr", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UnregisterDeleteFormsCallback();
}

ErrCode FormMgr::DeleteForms(const std::vector<FormRecordFilter> &filters)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect failed,errCode:%{public}d", __FUNCTION__, errCode);
        return errCode;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]remoteProxy_ is nullptr", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->DeleteForms(filters);
}

ErrCode FormMgr::RegisterFormWantCallback(const sptr<IRemoteObject> &callerToken)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterFormWantCallback(callerToken);
}

ErrCode FormMgr::UnregisterFormWantCallback()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("[%{public}s]connect form mgr service failed,errCode %{public}d", __FUNCTION__, errCode);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UnregisterFormWantCallback();
}

ErrCode FormMgr::RegisterFormHostService(const FormHostServiceInfo &serviceInfo, int64_t &serviceId)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        HILOG_ERROR("connect failed,errCode %{public}d", errCode);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        HILOG_ERROR("[%{public}s]null remoteProxy_", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RegisterFormHostService(serviceInfo, serviceId);
}

ErrCode FormMgr::UnregisterFormHostService(int64_t serviceId)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->UnregisterFormHostService(serviceId);
}

ErrCode FormMgr::GetAvailableFormHostServices(std::vector<PeerFormHostServiceInfo> &services)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->GetAvailableFormHostServices(services);
}

ErrCode FormMgr::RequestPublishFormCrossDevice(const FormCrossDeviceRequest &request,
    const sptr<IRemoteObject> &callerToken, const sptr<IRemoteObject> &callback)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    ErrCode errCode = Connect();
    if (errCode != ERR_OK) {
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    if (remoteProxy_ == nullptr) {
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    return remoteProxy_->RequestPublishFormCrossDevice(request, callerToken, callback);
}
}  // namespace AppExecFwk
}  // namespace OHOS

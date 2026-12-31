/*
 * Copyright (c) 2025-2026 Huawei Device Co., Ltd.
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

#include "form_provider/form_provider_task_mgr.h"
#include "form_provider_interface.h"
#include "fms_log_wrapper.h"
#include "form_mgr/form_mgr_adapter_facade.h"
#include "form_provider/error_handler/provider_error_handler_factory.h"
#include "form_provider/form_supply_callback.h"
#include "form_provider/form_provider_queue.h"
#include "data_center/form_data_mgr.h"
#include "common/util/form_report.h"
#include "common/util/form_util.h"

namespace OHOS {
namespace AppExecFwk {
FormProviderTaskMgr::FormProviderTaskMgr() {}

FormProviderTaskMgr::~FormProviderTaskMgr() {}

void FormProviderTaskMgr::ScheduleProviderTask(const Want &want, std::function<void()> task)
{
    if (!FormProviderQueue::GetInstance().ScheduleTask(FORM_TASK_DELAY_TIME, task)) {
        // The task will never run, so remove the connection directly to avoid leaking it.
        auto connectId = want.GetIntParam(Constants::FORM_CONNECT_ID, 0);
        HILOG_ERROR("ScheduleTask failed, remove connection directly, connectId:%{public}d", connectId);
        RemoveConnection(connectId);
    }
}

/**
 * @brief Acquire form data from form provider(task).
 * @param formId The Id of the form.
 * @param want The want of the request.
 * @param remoteObject Form provider proxy object.
 */
void FormProviderTaskMgr::PostAcquireTask(const int64_t formId, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    auto acquireProviderFormInfoFunc = [formId, want, remoteObject]() {
        FormProviderTaskMgr::GetInstance().AcquireProviderFormInfo(formId, want, remoteObject);
    };
    ScheduleProviderTask(want, acquireProviderFormInfoFunc);
}

/**
 * @brief Refresh form location data from form provider(task).
 *
 * @param formId The Id of the form.
 * @param want The want of the form.
 * @param remoteObject Form provider proxy object.
 * @return none.
 */
void FormProviderTaskMgr::PostRefreshLocationTask(const int64_t formId, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    auto notifyFormLocationUpdateFunc = [formId, want, remoteObject]() {
        FormProviderTaskMgr::GetInstance().NotifyFormLocationUpdate(formId, want, remoteObject);
    };
    ScheduleProviderTask(want, notifyFormLocationUpdateFunc);
}

/**
 * @brief Refresh form data from form provider(task).
 *
 * @param formId The Id of the form.
 * @param want The want of the form.
 * @param remoteObject Form provider proxy object.
 * @return none.
 */
void FormProviderTaskMgr::PostRefreshTask(const int64_t formId, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    HILOG_INFO("[%{public}s]call,formId:%{public}" PRId64, __FUNCTION__, formId);

    auto notifyFormUpdateFunc = [formId, want, remoteObject]() {
        FormProviderTaskMgr::GetInstance().NotifyFormUpdate(formId, want, remoteObject);
    };
    ScheduleProviderTask(want, notifyFormUpdateFunc);
}

/**
 * @brief Delete form data from form provider(task).
 * @param formId The Id of the form.
 * @param want The want of the request.
 * @param remoteObject Form provider proxy object.
 */
void FormProviderTaskMgr::PostDeleteTask(const int64_t formId, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    auto notifyFormDeleteFunc = [formId, want, remoteObject]() {
        FormProviderTaskMgr::GetInstance().NotifyFormDelete(formId, want, remoteObject);
    };
    ScheduleProviderTask(want, notifyFormDeleteFunc);
}

/**
 * @brief Post provider batch delete.
 * @param formIds The Id list.
 * @param want The want of the request.
 * @param remoteObject Form provider proxy object.
 */
void FormProviderTaskMgr::PostProviderBatchDeleteTask(std::set<int64_t> &formIds, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    auto batchDeleteFunc = [formIds, want, remoteObject]() {
        FormProviderTaskMgr::GetInstance().ProviderBatchDelete(formIds, want, remoteObject);
    };
    ScheduleProviderTask(want, batchDeleteFunc);
}

/**
 * @brief Cast temp form data from form provider(task).
 *
 * @param formId The Id of the form.
 * @param want The want of the form.
 * @param remoteObject Form provider proxy object.
 * @return none.
 */
void FormProviderTaskMgr::PostCastTempTask(const int64_t formId, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    auto notifyCastTempFunc = [formId, want, remoteObject]() {
        FormProviderTaskMgr::GetInstance().NotifyCastTemp(formId, want, remoteObject);
    };
    ScheduleProviderTask(want, notifyCastTempFunc);
}

/**
* @brief Post acquire state to form provider.
* @param wantArg The want of onAcquireFormState.
* @param provider The provider info.
* @param want The want of the request.
* @param remoteObject Form provider proxy object.
*/
void FormProviderTaskMgr::PostAcquireStateTask(const Want &wantArg, const std::string &provider, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    auto acquireStateFunc = [wantArg, provider, want, remoteObject]() {
        FormProviderTaskMgr::GetInstance().AcquireState(wantArg, provider, want, remoteObject);
    };
    ScheduleProviderTask(want, acquireStateFunc);
}

/**
* @brief Post acquire data to form provider.
* @param formId The Id of the from.
* @param want The want of the request.
* @param remoteObject Form provider proxy object.
*/
void FormProviderTaskMgr::PostAcquireDataTask(const int64_t formId, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    auto acquireDataFunc = [formId, want, remoteObject]() {
        FormProviderTaskMgr::GetInstance().AcquireFormData(formId, want, remoteObject);
    };
    ScheduleProviderTask(want, acquireDataFunc);
}

/**
 * @brief Post message event to form provider.
 * @param formId The Id of the from.
 * @param message Event message.
 * @param want The want of the request.
 * @param remoteObject Form provider proxy object.
 */
void FormProviderTaskMgr::PostFormEventTask(const int64_t formId, const std::string &message,
    const Want &want, const sptr<IRemoteObject> &remoteObject)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    auto formEventFunc = [formId, message, want, remoteObject]() {
        FormProviderTaskMgr::GetInstance().FireFormEvent(formId, message, want, remoteObject);
    };
    ScheduleProviderTask(want, formEventFunc);
}

/**
 * @brief Post event notify to form provider.
 * @param formEvent The vector of form ids.
 * @param formVisibleType The form visible type, including FORM_VISIBLE and FORM_INVISIBLE.
 * @param want The want of the form.
 * @param remoteObject The form provider proxy object.
 */
void FormProviderTaskMgr::PostEventNotifyTask(const std::vector<int64_t> &formEvent, const int32_t formVisibleType,
    const Want &want, const sptr<IRemoteObject> &remoteObject)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);

    auto eventNotifyFunc = [formEvent, formVisibleType, want, remoteObject]() {
        FormProviderTaskMgr::GetInstance().EventNotify(formEvent, formVisibleType, want, remoteObject);
    };
    ScheduleProviderTask(want, eventNotifyFunc);
}

/**
 * @brief Post size changed to form provider.
 * @param formId The Id of the form to update.
 * @param newDimension The dimension value to be updated.
 * @param newRect The rect value to be updated.
 * @param want The want of the form.
 * @param remoteObject Form provider proxy object.
 * @return none.
 */
void FormProviderTaskMgr::PostSizeChangedTask(const int64_t formId, const int32_t newDimension,
    const Rect &newRect, const Want &want, const sptr<IRemoteObject> &remoteObject)
{
    HILOG_INFO("[%{public}s]Call", __FUNCTION__);
    auto sizeChangedFunc = [formId, newDimension, newRect, want, remoteObject]() {
        FormProviderTaskMgr::GetInstance().NotifySizeChanged(formId, newDimension, newRect, want, remoteObject);
    };
    ScheduleProviderTask(want, sizeChangedFunc);
}

/**
 * @brief Acquire provider formInfo.
 * @param formId The Id of the from.
 * @param want The want of the form.
 * @param remoteObject Form provider proxy object.
 * @return none.
 */
void FormProviderTaskMgr::AcquireProviderFormInfo(const int64_t formId, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    auto connectId = want.GetIntParam(Constants::FORM_CONNECT_ID, 0);
    sptr<IFormProvider> formProviderProxy = iface_cast<IFormProvider>(remoteObject);
    if (formProviderProxy == nullptr) {
        RemoveConnection(connectId);
        HILOG_ERROR("[%{public}s]get formProviderProxy failed", __FUNCTION__);
        return;
    }
    FormRecord formRecord;
    if (!FormDataMgr::GetInstance().GetFormRecord(formId, formRecord)) {
        HILOG_ERROR("get formRecord failed,formId:%{public}" PRId64, formId);
        RemoveConnection(connectId);
        return;
    }
    FormJsInfo formJsInfo;
    FormDataMgr::GetInstance().CreateFormJsInfo(formId, formRecord, formJsInfo);
    int error = formProviderProxy->AcquireProviderFormInfo(formJsInfo, want, FormSupplyCallback::GetInstance());
    if (error == ERR_OK) {
        // Register the callback wait so a lost OnAcquire (SendRequest returned OK,
        // provider died before answering) still retries.
        FormProviderErrorHandlerFactory::GetAcquireHandler()->StartCallbackPending(formId, connectId);
        DelayedFormExitDetect(connectId);
        FormReport::GetInstance().SetEndGetTime(formId, FormUtil::GetCurrentSteadyClockMillseconds());
        return;
    }
    HILOG_ERROR("fail acquire providerFormInfo,error:%{public}d", error);
    bool handled = FormProviderErrorHandlerFactory::GetAcquireHandler()
        ->HandleSendRequestFailed(formId, error, want);
    if (!handled) {
        RemoveConnection(connectId);
    }
    FormReport::GetInstance().SetEndGetTime(formId, FormUtil::GetCurrentSteadyClockMillseconds());
}

/**
 * @brief Notify form provider for updating form.
 *
 * @param formId The Id of the from.
 * @param want The want of the form.
 * @param remoteObject Form provider proxy object.
 * @return none.
 */
void FormProviderTaskMgr::NotifyFormUpdate(const int64_t formId, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    auto connectId = want.GetIntParam(Constants::FORM_CONNECT_ID, 0);
    HILOG_INFO("[%{public}s]call,formId:%{public}" PRId64", connectId:%{public}d", __FUNCTION__, formId, connectId);
    sptr<IFormProvider> formProviderProxy = iface_cast<IFormProvider>(remoteObject);
    if (formProviderProxy == nullptr) {
        RemoveConnection(connectId);
        HILOG_ERROR("[%{public}s]get formProviderProxy failed", __FUNCTION__);
        return;
    }
    int error = formProviderProxy->NotifyFormUpdate(formId, want, FormSupplyCallback::GetInstance());
    if (error == ERR_OK) {
        FormProviderErrorHandlerFactory::GetRefreshHandler()->RemoveRetryPolicy(formId);
        DelayedFormExitDetect(connectId);
        return;
    }
    HILOG_ERROR("fail notify form update,error:%{public}d", error);
    bool handled = FormProviderErrorHandlerFactory::GetRefreshHandler()
        ->HandleSendRequestFailed(formId, error, want);
    if (!handled) {
        RemoveConnection(connectId);
    }
}

/**
 * @brief Post provider delete.
 * @param formIds The Id list.
 * @param want The want of the request.
 * @param remoteObject Form provider proxy object.
 */
void FormProviderTaskMgr::NotifyFormDelete(const int64_t formId, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);

    auto connectId = want.GetIntParam(Constants::FORM_CONNECT_ID, 0);
    sptr<IFormProvider> formProviderProxy = iface_cast<IFormProvider>(remoteObject);
    if (formProviderProxy == nullptr) {
        HILOG_ERROR("[%{public}s]get formProviderProxy failed", __FUNCTION__);
        RemoveConnection(connectId);
        return;
    }
    int error = formProviderProxy->NotifyFormDelete(formId, want, FormSupplyCallback::GetInstance());
    if (error != ERR_OK) {
        HILOG_ERROR("fail NotifyFormDelete");
        RemoveConnection(connectId);
        return;
    }

    DelayedFormExitDetect(connectId);
}

/**
 * @brief Post provider batch delete.
 * @param formIds The Id list.
 * @param want The want of the request.
 * @param remoteObject Form provider proxy object.
 */
void FormProviderTaskMgr::ProviderBatchDelete(std::set<int64_t> formIds, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);

    if (formIds.empty()) {
        HILOG_ERROR("FormIds is empty");
        return;
    }
    auto connectId = want.GetIntParam(Constants::FORM_CONNECT_ID, 0);
    sptr<IFormProvider> formProviderProxy = iface_cast<IFormProvider>(remoteObject);
    if (formProviderProxy == nullptr) {
        RemoveConnection(connectId);
        HILOG_ERROR("Failed to get formProviderProxy");
        return;
    }
    std::vector<int64_t> vFormIds;
    vFormIds.assign(formIds.begin(), formIds.end());
    int error = formProviderProxy->NotifyFormsDelete(vFormIds, want, FormSupplyCallback::GetInstance());
    if (error != ERR_OK) {
        RemoveConnection(connectId);
        HILOG_ERROR("fail");
    }
}

/**
 * @brief Notify form provider for cast temp form.
 *
 * @param formId The Id of the from.
 * @param want The want of the form.
 * @param remoteObject Form provider proxy object.
 * @return none.
 */
void FormProviderTaskMgr::NotifyCastTemp(const int64_t formId, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);

    auto connectId = want.GetIntParam(Constants::FORM_CONNECT_ID, 0);
    sptr<IFormProvider> formProviderProxy = iface_cast<IFormProvider>(remoteObject);
    if (formProviderProxy == nullptr) {
        RemoveConnection(connectId);
        HILOG_ERROR("[%{public}s]get formProviderProxy failed", __FUNCTION__);
        return;
    }

    int error = formProviderProxy->NotifyFormCastTempForm(formId, want, FormSupplyCallback::GetInstance());
    if (error != ERR_OK) {
        RemoveConnection(connectId);
        HILOG_ERROR("[%{public}s]acquire providerFormInfo failed", __FUNCTION__);
        return;
    }

    DelayedFormExitDetect(connectId);
}

/**
 * @brief Acquire form state to form provider.
 * @param wantArg The want of onAcquireFormState.
 * @param provider The provider info.
 * @param want The want of the request.
 * @param remoteObject Form provider proxy object.
 */
void FormProviderTaskMgr::AcquireState(const Want &wantArg, const std::string &provider, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    HILOG_INFO("[%{public}s]start", __FUNCTION__);

    auto connectId = want.GetIntParam(Constants::FORM_CONNECT_ID, 0);
    sptr<IFormProvider> formProviderProxy = iface_cast<IFormProvider>(remoteObject);
    if (formProviderProxy == nullptr) {
        RemoveConnection(connectId);
        HILOG_ERROR("[%{public}s]get formProviderProxy failed", __FUNCTION__);
        return;
    }

    int error = formProviderProxy->AcquireState(wantArg, provider, want, FormSupplyCallback::GetInstance());
    if (error != ERR_OK) {
        RemoveConnection(connectId);
        HILOG_ERROR("acquire formState failed");
        return;
    }

    DelayedFormExitDetect(connectId);
    HILOG_INFO("[%{public}s]end", __FUNCTION__);
}

/**
 * @brief Acquire form data to form provider.
 * @param formId The Id of the form.
 * @param want The want of the request.
 * @param remoteObject Form provider proxy object.
 */
void FormProviderTaskMgr::AcquireFormData(const int64_t formId, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    HILOG_INFO("[%{public}s]start", __FUNCTION__);

    auto connectId = want.GetIntParam(Constants::FORM_CONNECT_ID, 0);
    int64_t requestCode = static_cast<int64_t>(want.GetLongParam(Constants::FORM_ACQUIRE_DATA_REQUEST_CODE, 0));
    sptr<IFormProvider> formProviderProxy = iface_cast<IFormProvider>(remoteObject);
    if (formProviderProxy == nullptr) {
        RemoveConnection(connectId);
        // Provider proxy is invalid, no response will arrive; reclaim the in-flight acquire record.
        FormDataMgr::GetInstance().RemoveFormAcquireDataRecord(requestCode);
        HILOG_ERROR("null formProviderProxy");
        return;
    }

    int error = formProviderProxy->AcquireFormData(formId, FormSupplyCallback::GetInstance(), requestCode);
    if (error != ERR_OK) {
        RemoveConnection(connectId);
        // Provider rejected the request, no response will arrive; reclaim the in-flight acquire record.
        FormDataMgr::GetInstance().RemoveFormAcquireDataRecord(requestCode);
        HILOG_ERROR("fail acquire formStateToFormProvider");
        return;
    }
    RemoveConnection(connectId);
    HILOG_INFO("[%{public}s]end", __FUNCTION__);
}

/**
 * @brief Fire message event to form provider.
 * @param formId The Id of the from.
 * @param message Event message.
 * @param want The want of the request.
 * @param remoteObject Form provider proxy object.
 */
void FormProviderTaskMgr::FireFormEvent(const int64_t formId, const std::string &message, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    HILOG_INFO("[%{public}s]start", __FUNCTION__);

    auto connectId = want.GetIntParam(Constants::FORM_CONNECT_ID, 0);
    sptr<IFormProvider> formProviderProxy = iface_cast<IFormProvider>(remoteObject);
    if (formProviderProxy == nullptr) {
        RemoveConnection(connectId);
        HILOG_ERROR("[%{public}s]get formProviderProxy failed", __FUNCTION__);
        return;
    }

    int error = formProviderProxy->FireFormEvent(formId, message, want, FormSupplyCallback::GetInstance());
    if (error != ERR_OK) {
        RemoveConnection(connectId);
        HILOG_ERROR("fire messageEvent to formProvider failed");
        return;
    }

    DelayedFormExitDetect(connectId);
}

/**
 * @brief Event notify to form provider.
 * @param formEvents The vector of form ids.
 * @param formVisibleType The form visible type, including FORM_VISIBLE and FORM_INVISIBLE.
 * @param want The want of the form.
 * @param remoteObject The form provider proxy object.
 */
void FormProviderTaskMgr::EventNotify(const std::vector<int64_t> &formEvents, const int32_t formVisibleType,
    const Want &want, const sptr<IRemoteObject> &remoteObject)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);

    auto connectId = want.GetIntParam(Constants::FORM_CONNECT_ID, 0);
    sptr<IFormProvider> formProviderProxy = iface_cast<IFormProvider>(remoteObject);
    if (formProviderProxy == nullptr) {
        RemoveConnection(connectId);
        HILOG_ERROR("[%{public}s]get formProviderProxy failed", __FUNCTION__);
        return;
    }

    int error = formProviderProxy->EventNotify(formEvents, formVisibleType, want, FormSupplyCallback::GetInstance());
    if (error != ERR_OK) {
        RemoveConnection(connectId);
        HILOG_ERROR("fail send event notify");
        return;
    }

    DelayedFormExitDetect(connectId);
}

void FormProviderTaskMgr::RemoveConnection(int32_t connectId)
{
    auto formSupplyCallback = FormSupplyCallback::GetInstance();
    if (formSupplyCallback == nullptr) {
        HILOG_ERROR("formSupplyCallback is nullptr");
        return;
    }
    formSupplyCallback->RemoveConnection(connectId);
}

void FormProviderTaskMgr::NotifyConfigurationUpdate(const AppExecFwk::Configuration& configuration,
    const Want &want, const sptr<IRemoteObject> &remoteObject)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);

    auto connectId = want.GetIntParam(Constants::FORM_CONNECT_ID, 0);
    sptr<IFormProvider> formProviderProxy = iface_cast<IFormProvider>(remoteObject);
    if (formProviderProxy == nullptr) {
        RemoveConnection(connectId);
        HILOG_ERROR("[%{public}s]get formProviderProxy failed", __FUNCTION__);
        return;
    }

    int error = formProviderProxy->NotifyConfigurationUpdate(configuration, want, FormSupplyCallback::GetInstance());
    if (error != ERR_OK) {
        RemoveConnection(connectId);
        HILOG_ERROR("[%{public}s]acquire providerFormInfo failed", __FUNCTION__);
        return;
    }

    DelayedFormExitDetect(connectId);
}

void FormProviderTaskMgr::NotifyFormLocationUpdate(const int64_t formId, const Want &want,
    const sptr<IRemoteObject> &remoteObject)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    auto connectId = want.GetIntParam(Constants::FORM_CONNECT_ID, 0);
    sptr<IFormProvider> formProviderProxy = iface_cast<IFormProvider>(remoteObject);
    if (formProviderProxy == nullptr) {
        RemoveConnection(connectId);
        HILOG_ERROR("[%{public}s]get formProviderProxy failed", __FUNCTION__);
        return;
    }
    int error = formProviderProxy->NotifyFormLocationUpdate(formId, want, FormSupplyCallback::GetInstance());
    if (error != ERR_OK) {
        RemoveConnection(connectId);
        HILOG_ERROR("[%{public}s]fail notify form update", __FUNCTION__);
        return;
    }

    DelayedFormExitDetect(connectId);
}

void FormProviderTaskMgr::NotifySizeChanged(const int64_t formId, const int32_t newDimension,
    const Rect &newRect, const Want &want, const sptr<IRemoteObject> &remoteObject)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    auto connectId = want.GetIntParam(Constants::FORM_CONNECT_ID, 0);
    sptr<IFormProvider> formProviderProxy = iface_cast<IFormProvider>(remoteObject);
    if (formProviderProxy == nullptr) {
        RemoveConnection(connectId);
        HILOG_ERROR("[%{public}s]get formProviderProxy failed", __FUNCTION__);
        return;
    }
    int error = formProviderProxy->NotifySizeChanged(formId, newDimension, newRect,
        want, FormSupplyCallback::GetInstance());
    if (error != ERR_OK) {
        RemoveConnection(connectId);
        HILOG_ERROR("[%{public}s]fail notify form update", __FUNCTION__);
        return;
    }

    DelayedFormExitDetect(connectId);
}

void FormProviderTaskMgr::DelayedFormExitDetect(int32_t connectId)
{
    auto detectFunc = [connectId]() {
        HILOG_INFO("form exit timeout,handle it.connectId:%{public}d", connectId);
        FormProviderTaskMgr::GetInstance().RemoveConnection(connectId);
    };
    FormProviderQueue::GetInstance().ScheduleDelayTask(
        std::make_pair(static_cast<int64_t>(Constants::DETECT_FORM_EXIT_DELAY_TASK), static_cast<int64_t>(connectId)),
        Constants::DETECT_FORM_EXIT_TIMEOUT_DELAY, detectFunc);
}
} // namespace AppExecFwk
} // namespace OHOS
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

#ifndef OHOS_FORM_FWK_FORM_MGR_SERVICE_H
#define OHOS_FORM_FWK_FORM_MGR_SERVICE_H

#include <string_view>

#include <singleton.h>
#include <system_ability.h>

#include "common/event/form_event_handler.h"
#include "form_instance.h"
#include "form_instances_filter.h"
#include "form_mgr_stub.h"
#include "form_provider_data.h"
#include "common/util/form_serial_queue.h"
#include "common/event/system_event/form_sys_event_receiver.h"
#include "common/event/system_event/form_os_account_subscriber.h"
#include "common/util/mem_status_listener.h"
#include "running_form_info.h"
#include "template_form_detail_info.h"
#include "iremote_object.h"
#include "form_service_info.h"
#include "peer_form_service_info.h"
#include "form_cross_device_request.h"

namespace OHOS {
namespace AppExecFwk {
enum class ServiceRunningState {
    STATE_NOT_START,
    STATE_RUNNING,
};

enum class ConNetStatus {
    DIS_CONNECT_NETWORK = 0,
    CONNECT_NETWORK,
    PRE_CONNECT_NETWORK,
    PRE_DISCONNECT_NETWORK,
};

/**
 * @class FormMgrService
 * FormMgrService provides a facility for managing form life cycle.
 */
class FormMgrService : public SystemAbility,
                       public FormMgrStub,
                       public std::enable_shared_from_this<FormMgrService> {
    DECLARE_DELAYED_SINGLETON(FormMgrService);
    DECLEAR_SYSTEM_ABILITY(FormMgrService);
public:
    /**
     * @brief Start event for the form manager service.
     */
    void OnStart() override;
    /**
     * @brief Stop event for the form manager service.
     */
    void OnStop() override;

    /**
     * @brief Add form with want, send want to form manager service.
     * @param formId The Id of the forms to add.
     * @param want The want of the form to add.
     * @param callerToken Caller ability token.
     * @param formInfo Form info.
     * @return Returns ERR_OK on success, others on failure.
     */
    int AddForm(const int64_t formId, const Want &want, const sptr<IRemoteObject> &callerToken,
        FormJsInfo &formInfo) override;

    /**
     * @brief Add form with want, send want to form manager service.
     * @param want The want of the form to add.
     * @param runningFormInfo Running form info.
     * @return Returns ERR_OK on success, others on failure.
     */
    int CreateForm(const Want &want, RunningFormInfo &runningFormInfo) override;

    /**
     * @brief Delete forms with formIds, send formIds to form manager service.
     * @param formId The Id of the forms to delete.
     * @param callerToken Caller ability token.
     * @return Returns ERR_OK on success, others on failure.
     */
    int DeleteForm(const int64_t formId, const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Stop rendering form.
     * @param formId The Id of the forms to delete.
     * @param compId The compId of the forms to delete.
     * @return Returns ERR_OK on success, others on failure.
     */
    int StopRenderingForm(const int64_t formId, const std::string &compId) override;

    /**
     * @brief Release forms with formIds, send formIds to form manager service.
     * @param formId The Id of the forms to release.
     * @param callerToken Caller ability token.
     * @param delCache Delete Cache or not.
     * @return Returns ERR_OK on success, others on failure.
     */
    int ReleaseForm(const int64_t formId, const sptr<IRemoteObject> &callerToken, const bool delCache) override;

    /**
     * @brief Update form with formId, send formId to form manager service.
     * @param formId The Id of the form to update.
     * @param bundleName Provider ability bundleName.
     * @param FormProviderData Form binding data.
     * @return Returns ERR_OK on success, others on failure.
     */
    int UpdateForm(const int64_t formId, const FormProviderData &FormProviderData) override;

    /**
     * @brief Update form with formId and FormProviderInfo.
     * @param formId The Id of the form to update.
     * @param formProviderInfo Form provider info including isSupportMoreImages.
     * @return Returns ERR_OK on success, others on failure.
     */
    int UpdateForm(const int64_t formId, const FormProviderInfo &formProviderInfo) override;

    /**
     * @brief Update form by cross bundle, restricted to system apps with UPDATE_FORM_CROSS_BUNDLE permission.
     * @param formId The Id of the form to update.
     * @param FormProviderData Form binding data.
     * @return Returns ERR_OK on success, others on failure.
     */
    int UpdateFormCrossBundle(const int64_t formId, const FormProviderData &FormProviderData) override;

    /**
     * @brief Refresh all forms of the specified bundle/user triggered by reminder agent.
     * @param bundleName The bundle name of form provider to refresh.
     * @param userId The user id of forms to refresh.
     * @param want The want carrying reminder agent context to provider.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t UpdateFormsWithReminderAgent(
        const std::string &bundleName, const int32_t userId, const Want &want) override;

    /**
     * @brief set next refresh time.
     * @param formId The id of the form.
     * @param nextTime next refresh time.
     * @return Returns ERR_OK on success, others on failure.
     */
    int SetNextRefreshTime(const int64_t formId, const int64_t nextTime) override;

    /**
     * @brief Release renderer.
     * @param formId The Id of the forms to release.
     * @param compId The compId of the forms to release.
     * @return Returns ERR_OK on success, others on failure.
     */
    int ReleaseRenderer(int64_t formId, const std::string &compId) override;

    /**
     * @brief Request to publish a form to the form host.
     *
     * @param want The want of the form to publish.
     * @param withFormBindingData Indicates whether the formBindingData is carried with.
     * @param formBindingData Indicates the form data.
     * @param formId Return the form id to be published.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RequestPublishForm(Want &want, bool withFormBindingData,
        std::unique_ptr<FormProviderData> &formBindingData, int64_t &formId) override;

    /**
    * @brief Request to publish a form to the form host with specific userId.
    *
    * @param want The want of the form to publish.
     * @param userId User ID.
    * @param formId Return the form id to be published.
    * @return Returns ERR_OK on success, others on failure.
    */
    ErrCode RequestPublishFormCrossUser(Want &want, int32_t userId, int64_t &formId) override;

    ErrCode SetPublishFormResult(const int64_t formId, Constants::PublishFormResult &errorCodeInfo) override;

    ErrCode AcquireAddFormResult(const int64_t formId) override;

    /**
     * @brief Request to publish a form to the form host for normal authority.
     *
     * @param want The want of the form to publish.
     * @param withFormBindingData Indicates whether the formBindingData is carried with.
     * @param formBindingData Indicates the form data.
     * @param formId Return the form id to be published.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RequestPublishFormWithSnapshot(Want &want, bool withFormBindingData,
        std::unique_ptr<FormProviderData> &formBindingData, int64_t &formId) override;
    /**
     * @brief lifecycle update.
     * @param formIds formIds of host client.
     * @param callerToken Caller ability token.
     * @param updateType update type, enable if true and disable if false.
     * @return Returns true on success, false on failure.
     */
    int LifecycleUpdate(const std::vector<int64_t> &formIds, const sptr<IRemoteObject> &callerToken,
        bool updateType) override;

    /**
     * @brief Request form with formId and want, send formId and want to form manager service.
     * @param formId The Id of the form to update.
     * @param callerToken Caller ability token.
     * @param want The want of the form to add.
     * @return Returns ERR_OK on success, others on failure.
     */
    int RequestForm(const int64_t formId, const sptr<IRemoteObject> &callerToken, const Want &want) override;

    /**
     * @brief Form visible/invisible notify, send formIds to form manager service.
     * @param formIds The Id list of the forms to notify.
     * @param callerToken Caller ability token.
     * @param formVisibleType The form visible type, including FORM_VISIBLE and FORM_INVISIBLE.
     * @return Returns ERR_OK on success, others on failure.
     */
    int NotifyWhetherVisibleForms(const std::vector<int64_t> &formIds, const sptr<IRemoteObject> &callerToken,
        const int32_t formVisibleType) override;

    /**
     * @brief temp form to normal form.
     * @param formId The Id of the form.
     * @param callerToken Caller ability token.
     * @return Returns ERR_OK on success, others on failure.
     */
    int CastTempForm(const int64_t formId, const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Query whether has visible form by tokenId.
     * @param tokenId Unique identification of application.
     * @return Returns true if has visible form, false otherwise.
     */
    bool HasFormVisible(const uint32_t tokenId) override;

    /**
     * @brief Dump all of form storage infos.
     * @param formInfos All of form storage infos.
     * @return Returns ERR_OK on success, others on failure.
     */
    int DumpStorageFormInfos(std::string &formInfos) override;
    /**
     * @brief Dump form info by a bundle name.
     * @param bundleName The bundle name of form provider.
     * @param formInfos Form infos.
     * @return Returns ERR_OK on success, others on failure.
     */
    int DumpFormInfoByBundleName(const std::string &bundleName, std::string &formInfos) override;
    /**
     * @brief Dump form info by a bundle name.
     * @param formId The id of the form.
     * @param formInfo Form info.
     * @return Returns ERR_OK on success, others on failure.
     */
    int DumpFormInfoByFormId(const std::int64_t formId, std::string &formInfo) override;
    /**
     * @brief Dump form timer by form id.
     * @param formId The id of the form.
     * @param formInfo Form info.
     * @return Returns ERR_OK on success, others on failure.
     */
    int DumpFormTimerByFormId(const std::int64_t formId, std::string &isTimingService) override;
    /**
     * @brief Process js message event.
     * @param formId Indicates the unique id of form.
     * @param want information passed to supplier.
     * @param callerToken Caller ability token.
     * @return Returns ERR_OK on success, others on failure.
     */
    int MessageEvent(const int64_t formId, const Want &want, const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Process js router event.
     * @param formId Indicates the unique id of form.
     * @param want the want of the ability to start.
     * @param callerToken Caller ability token.
     * @return Returns ERR_OK on success, others on failure.
     */
    int RouterEvent(const int64_t formId, Want &want, const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Process Background event.
     * @param formId Indicates the unique id of form.
     * @param want the want of the ability to start.
     * @param callerToken Caller ability token.
     * @return Returns ERR_OK on success, others on failure.
     */
    int BackgroundEvent(const int64_t formId, Want &want, const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Process js insight intent event, launch the target ability by insight intent.
     * @param formId Indicates the unique id of form.
     * @param want the want which carries the insight intent execute param.
     * @param callerToken Caller ability token.
     * @return Returns ERR_OK on success, others on failure.
     */
    int InsightIntentEvent(const int64_t formId, Want &want, const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Delete the invalid forms.
     * @param formIds Indicates the ID of the valid forms.
     * @param callerToken Caller ability token.
     * @param numFormsDeleted Returns the number of the deleted forms.
     * @return Returns ERR_OK on success, others on failure.
     */
    virtual int DeleteInvalidForms(const std::vector<int64_t> &formIds, const sptr<IRemoteObject> &callerToken,
                                   int32_t &numFormsDeleted) override;

    /**
     * @brief Ask the caller-added forms to remove themselves (notify-only, best-effort).
     * @param formIds Indicates the id list of the target forms to remove.
     * @param successCount Outputs how many forms were notified successfully.
     * @return Returns ERR_OK on success, others on failure.
     */
    virtual int32_t RequestDeleteForms(const std::vector<int64_t> &formIds, int32_t &successCount) override;

    /**
     * @brief Acquire form state info by passing a set of parameters (using Want) to the form provider.
     * @param want Indicates a set of parameters to be transparently passed to the form provider.
     * @param callerToken Caller ability token.
     * @param stateInfo Returns the form's state info of the specify.
     * @return Returns ERR_OK on success, others on failure.
     */
    virtual int AcquireFormState(const Want &want, const sptr<IRemoteObject> &callerToken,
                                 FormStateInfo &stateInfo) override;

    /**
     * @brief Register form router event proxy.
     * @param formIds Indicates the ID of the forms.
     * @param callerToken Host client.
     * @return Returns ERR_OK on success, others on failure.
     */
    virtual ErrCode RegisterFormRouterProxy(const std::vector<int64_t> &formIds,
                                            const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Unregister form router event proxy.
     * @param formIds Indicates the ID of the forms.
     * @return Returns ERR_OK on success, others on failure.
     */
    virtual ErrCode UnregisterFormRouterProxy(const std::vector<int64_t> &formIds) override;

    /**
     * @brief Notify the form is visible or not.
     * @param formIds Indicates the ID of the forms.
     * @param isVisible Visible or not.
     * @param callerToken Host client.
     * @return Returns ERR_OK on success, others on failure.
     */
    virtual int NotifyFormsVisible(const std::vector<int64_t> &formIds, bool isVisible,
                                   const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Notify the form is privacy protected or not.
     * @param formIds Indicates the ID of the forms.
     * @param isProtected isProtected or not.
     * @param callerToken Host client.
     * @return Returns ERR_OK on success, others on failure.
     */
    int NotifyFormsPrivacyProtected(const std::vector<int64_t> &formIds, bool isProtected,
                                            const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Notify the form is enable to be updated or not.
     * @param formIds Indicates the ID of the forms.
     * @param isEnableUpdate enable update or not.
     * @param callerToken Host client.
     * @return Returns ERR_OK on success, others on failure.
     */
    virtual int NotifyFormsEnableUpdate(const std::vector<int64_t> &formIds, bool isEnableUpdate,
                                        const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Get All FormsInfo.
     * @param formInfos Return the form information of all forms provided.
     * @return Returns ERR_OK on success, others on failure.
     */
    int GetAllFormsInfo(std::vector<FormInfo> &formInfos) override;

    /**
     * @brief Get All TemplateFormsInfo.
     * @param formInfos Return the form information of all forms provided.
     * @return Returns ERR_OK on success, others on failure.
     */
    int GetAllTemplateFormsInfo(std::vector<FormInfo> &formInfos) override;

    /**
     * @brief Get forms info by bundle name .
     * @param bundleName Application name.
     * @param formInfos Return the form information of the specify application name.
     * @return Returns ERR_OK on success, others on failure.
     */
    int GetFormsInfoByApp(std::string &bundleName, std::vector<FormInfo> &formInfos) override;

    /**
     * @brief Get template forms info by bundle name .
     * @param bundleName Application name.
     * @param formInfos Return the form information of the specify application name.
     * @return Returns ERR_OK on success, others on failure.
     */
    int GetTemplateFormsInfoByApp(const std::string &bundleName, std::vector<FormInfo> &formInfos) override;

    /**
     * @brief Get forms info by bundle name and module name.
     * @param bundleName bundle name.
     * @param moduleName Module name of hap.
     * @param formInfos Return the form information of the specify bundle name and module name.
     * @return Returns ERR_OK on success, others on failure.
     */
    int GetFormsInfoByModule(std::string &bundleName, std::string &moduleName,
                             std::vector<FormInfo> &formInfos) override;

    /**
     * @brief Get template forms info by bundle name and module name.
     * @param bundleName bundle name.
     * @param moduleName Module name of hap.
     * @param formInfos Return the form information of the specify bundle name and module name.
     * @return Returns ERR_OK on success, others on failure.
     */
    int GetTemplateFormsInfoByModule(const std::string &bundleName, const std::string &moduleName,
                                     std::vector<FormInfo> &formInfos) override;

    /**
    * @brief This function is called by host and gets formsInfos info specifild by filter.
    * @param filter Filter that contains necessary conditions, such as bundle name, module name, dimensions.
    * @param formInfos Return the form information specified by filter.
    * @return Returns ERR_OK on success, others on failure.
    */
    int GetFormsInfoByFilter(const FormInfoFilter &filter, std::vector<FormInfo> &formInfos) override;

    /**
    * @brief This function is called by formProvider and gets forms info by the bundle name of the calling ability.
    *        The bundle name will be retrieved here.
    * @param filter Filter that contains attributes that the formInfos have to have.
    * @param formInfos Return the form information of the calling bundle name
    * @return Returns ERR_OK on success, others on failure.
    */
    int32_t GetFormsInfo(const FormInfoFilter &filter, std::vector<FormInfo> &formInfos) override;

    /**
    * @brief This function is called by formProvider and gets forms info by the formId of the calling ability.
    *        The formId will be retrieved here.
    * @param formId Filter that contains attributes that the formInfos have to have.
    * @param formInfo Return the form information of the calling formId
    * @return Returns ERR_OK on success, others on failure.
    */
    int32_t GetPublishedFormInfoById(const int64_t formId, RunningFormInfo &formInfo) override;

    /**
    * @brief This function is called by formProvider and gets forms info by the bundle name of the calling ability.
    *        The bundle name will be retrieved here.
    * @param filter Filter that contains attributes that the formInfos have to have.
    * @param formInfos Return the form information of the calling bundle name
    * @return Returns ERR_OK on success, others on failure.
    */
    int32_t GetPublishedFormInfos(std::vector<RunningFormInfo> &formInfos) override;

    /**
     * @brief Acquire form data by formId.
     * @param formId The Id of the form to acquire data.
     * @param callerToken Indicates the host client.
     * @param requestCode The request code of this acquire form.
     * @param formData Return the form information of customization
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t AcquireFormData(int64_t formId, int64_t requestCode, const sptr<IRemoteObject> &callerToken,
        AAFwk::WantParams &formData) override;

    /**
     * @brief Check if the request of publishing a form is supported by the host.
     * @return Returns true if the request is supported and false otherwise.
     */
    bool IsRequestPublishFormSupported() override;

    /**
     * @brief Start an ability. This function can only be called by a form extension of a system app.
     * @param want includes ability name, parameters and related info sending to an ability.
     * @param callerToken token of the ability that initially calls this function.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t StartAbility(const Want &want, const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Start an ability by form manager service.
     * @param want includes ability name, parameters and related info sending to an ability.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t StartAbilityByFms(const Want &want) override;

    /**
     * @brief Start a ui ability by form manager service.
     * @param want includes ability name, parameters and related info sending to an ability.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode StartUIAbilityByFms(const Want &want) override;

    /**
     * @brief Start an ability by cross bundle.
     * @param want includes ability name, parameters and related info sending to an ability.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t StartAbilityByCrossBundle(const Want &want) override;

    /**
     * @brief Open the form manage page by form manager service. Thin split router
     *        entry; the page logic and authorization live in FormCallbackAdapter.
     * @param want includes ability name, parameters and related info sending to an ability.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t OpenFormManagePage(const Want &want) override;

    /**
     * @brief Open the form edit page by form manager service. Thin split router
     *        entry; the page logic and authorization live in FormCallbackAdapter.
     * @param want includes ability name, parameters and related info sending to an ability.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t OpenFormEditSecondPage(const Want &want) override;

    /**
     * @brief Open the live form page by form manager service. Thin split router
     *        entry; the formId validation and page logic live in FormCallbackAdapter.
     * @param want includes ability name, parameters and related info sending to an ability.
     * @param formId Indicates the unique id of the live form owned by the caller.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t OpenLiveFormPage(const Want &want, const std::string &formId) override;

    /**
     * @brief Share form by formID and deviceID.
     * @param formId Indicates the unique id of form.
     * @param deviceId Indicates the remote device ID.
     * @param callerToken Indicates the host client.
     * @param requestCode The request code of this share form.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t ShareForm(int64_t formId, const std::string &deviceId,
        const sptr<IRemoteObject> &callerToken, int64_t requestCode) override;

    /**
     * @brief Receive form sharing information from remote.
     * @param info Indicates form sharing information.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t RecvFormShareInfoFromRemote(const FormShareInfo &info) override;

    /**
     * @brief Dump form.
     * @param fd Indicates the file descriptor for result.
     * @param args Indicates the input arguments.
     * @return Returns ERR_OK on success, others on failure.
     */
    int Dump(int fd, const std::vector<std::u16string> &args) override;

    /**
     * @brief Register form add observer by bundle.
     * @param bundleName BundleName of the form host
     * @param callerToken Caller ability token.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RegisterFormAddObserverByBundle(const std::string bundleName,
        const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Register form remove observer by bundle.
     * @param bundleName BundleName of the form host
     * @param callerToken Caller ability token.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RegisterFormRemoveObserverByBundle(const std::string bundleName,
        const sptr<IRemoteObject> &callerToken) override;

    /**
    * @brief Check form manager service ready.
    * @return Returns ERR_OK if form manager service Ready, other values otherwise.
    */
    int32_t CheckFMSReady() override;

    /**
     * @brief Check whether the form is system app.
     * @param bundleName The bundleName of the form.
     * @return Returns true if the form app is system, others false.
     */
    bool IsSystemAppForm(const std::string &bundleName) override;

    /**
     * @brief The Call Event triggers the callee method.
     * @param funcName function name which is used by callee.
     * @param params parameter which is used by callee.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t SetBackgroundFunction(const std::string funcName, const std::string params) override
    {
        return ERR_OK;
    }
    /**
    * @brief get forms count.
    * @param isTempFormFlag Indicates temp form or not.
    * @param formCount Returns the number of the cast or temp form.
    * @return Returns ERR_OK on success, others on failure.
    */
    int32_t GetFormsCount(bool isTempFormFlag, int32_t &formCount) override;

    /**
    * @brief get host forms count.
    * @param bundleName Indicates form host bundleName.
    * @param formCount Returns the number of the host form.
    * @return Returns ERR_OK on success, others on failure.
    */
    int32_t GetHostFormsCount(std::string &bundleName, int32_t &formCount) override;

    /**
     * @brief Get all running form infos.
     * @param isUnusedIncluded Indicates whether to include unused forms.
     * @param runningFormInfos Return the running form infos currently.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetRunningFormInfos(bool isUnusedIncluded, std::vector<RunningFormInfo> &runningFormInfos) override;

    /**
     * @brief Get the running form infos by bundle name.
     * @param bundleName Application name.
     * @param isUnusedIncluded Indicates whether to include unused forms.
     * @param runningFormInfos Return the running form infos of the specify application name.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetRunningFormInfosByBundleName(
        const std::string &bundleName, bool isUnusedIncluded, std::vector<RunningFormInfo> &runningFormInfos) override;

    /**
     * @brief Get form instances by filter info.
     * @param formInstancesFilter include bundleName, moduleName, formName, abilityName to get formInstances.
     * @param formInstances return formInstances
     * @return return ERR_OK on get info success,other on failure.
     */
    ErrCode GetFormInstancesByFilter(const FormInstancesFilter &formInstancesFilter,
        std::vector<FormInstance> &formInstances) override;

    /**
     * @brief Get form instances by formId.
     * @param formId formId Indicates the unique id of form.
     * @param formInstance return formInstance
     * @return return ERR_OK on get info success, others on failure.
     */
    ErrCode GetFormInstanceById(const int64_t formId, FormInstance &formInstance) override;

    /**
     * @brief Get form instance by formId, include form store in DB.
     * @param formId formId Indicates the unique id of form.
     * @param isUnusedIncluded Indicates whether to include unused form instances.
     * @param formInstance return formInstance
     * @return return ERR_OK on get info success, others on failure.
     */
    ErrCode GetFormInstanceById(const int64_t formId, bool isUnusedIncluded, FormInstance &formInstance) override;

    /**
     * @brief Register form add observer.
     * @param bundleName BundleName of the form host
     * @param callerToken Caller ability token.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RegisterAddObserver(const std::string &bundleName, const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Register form remove observer.
     * @param bundleName BundleName of the form host
     * @param callerToken Caller ability token.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RegisterRemoveObserver(const std::string &bundleName, const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Update proxy form with formId.
     * @param formId The Id of the form to update.
     * @param FormProviderData Form binding data.
     * @param std::vector<FormDataProxy> Form proxy vector.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode UpdateProxyForm(int64_t formId, const FormProviderData &FormProviderData,
        const std::vector<FormDataProxy> &formDataProxies) override;

    /**
     * @brief Request to publish a proxy form to the form host.
     * @param want The want of the form to publish.
     * @param withFormBindingData Indicates whether the formBindingData is carried with.
     * @param formBindingData Indicates the form data.
     * @param formId Return the form id to be published.
     * @param std::vector<FormDataProxy> Form proxy vector.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RequestPublishProxyForm(Want &want, bool withFormBindingData,
        std::unique_ptr<FormProviderData> &formBindingData, int64_t &formId,
        const std::vector<FormDataProxy> &formDataProxies) override;

    /**
     * @brief Read the form_config.xml.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode ReadFormConfigXML();

    /**
     * @brief Registers the callback for publish form. The callback is used to process the publish form request
     * when the system handler is not found.
     * @param interceptorCallback The injected callback, should implementation IFormPublishInterceptor.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t RegisterPublishFormInterceptor(const sptr<IRemoteObject> &interceptorCallback) override;

    /**
     * @brief Unregisters the callback for publish form. The callback is used to process the publish form request
     * when the system handler is not found.
     * @param interceptorCallback The injected callback, should implementation IFormPublishInterceptor.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t UnregisterPublishFormInterceptor(const sptr<IRemoteObject> &interceptorCallback) override;

    /**
     * @brief Register click callback observer.
     * @param observer Form click event callback listener.
     * @param bundleName BundleName of the form host.
     * @param formEventType Form event type.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RegisterClickEventObserver(
        const std::string &bundleName, const std::string &formEventType, const sptr<IRemoteObject> &observer) override;

    /**
     * @brief Unregister click callback observer.
     * @param bundleName BundleName of the form host.
     * @param formEventType Form event type.
     * @param observer Form click event callback listener.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode UnregisterClickEventObserver(
        const std::string &bundleName, const std::string &formEventType, const sptr<IRemoteObject> &observer) override;

    /**
     * @brief Set forms recyclable
     * @param formIds Indicates the id of the forms.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t SetFormsRecyclable(const std::vector<int64_t> &formIds) override;

    /**
     * @brief Recycle forms
     * @param formIds Indicates the id of the forms.
     * @param want The want of forms to be recycled.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t RecycleForms(const std::vector<int64_t> &formIds, const Want &want) override;

    /**
     * @brief Recover recycled forms
     * @param formIds Indicates the id of the forms.
     * @param want The want of forms to be recovered.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t RecoverForms(const std::vector<int64_t> &formIds, const Want &want) override;

    /**
     * @brief Update formLocation with formId.
     * @param formId The Id of the form to update.
     * @param formLocation The FormLocation.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode UpdateFormLocation(const int64_t &formId, const int32_t &formLocation) override;

    /**
     * @brief Update form with formRefreshType, send to form manager service.
     * @param formRefreshType The type of the form to refresh, 0: AllForm 1: 2: AppForm 2: AtomicServiceForm
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode BatchRefreshForms(const int32_t formRefreshType) override;

#ifdef RES_SCHEDULE_ENABLE
    /**
     * @brief Update refresh_Timer_task_needed_flag depend on the systemload level.
     * @param level The value of the systemload level.
     */
    void OnSystemloadLevel(int32_t level);
#endif // RES_SCHEDULE_ENABLE

    /**
     * @brief enable/disable form update.
     * @param bundleName BundleName of the form host.
     * @param enable True for enable form, false for disable form.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t EnableForms(const std::string bundleName, const int32_t userId, const bool enable) override;

    /**
     * @brief Check form bundle is controlled.
     * @param bundleName The bundle name of form to be check.
     * @return Returns true for form bundle is controlled.
     */
    bool IsFormBundleForbidden(const std::string &bundleName) override;

    /**
     * @brief lock/unlock form update.
     * @param formLockInfos Indicates the lockForm data.
     * @param type Indicates the Lock Type.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t LockForms(const std::vector<FormLockInfo> &formLockInfos, LockChangeType type) override;

    /**
     * @brief Check form bundle is lock.
     * @param bundleName The bundle name of form to be check.
     * @param formId The Id of the form to query.
     * @return Returns true for form bundle is lock.
     */
    bool IsFormBundleProtected(const std::string &bundleName, int64_t formId) override;

    /**
     * @brief Check form bundle signature is debug.
     * @param bundleName The bundle name of form to be check.
     * @return Returns true for form bundle signature is debug.
     */
    bool IsFormBundleDebugSignature(const std::string &bundleName) override;

    /**
     * @brief Check form bundle is exempt.
     * @param formId The Id of the form to query.
     * @return Returns true for form bundle is exempt.
     */
    bool IsFormBundleExempt(int64_t formId) override;

    /**
     * @brief Notify the form is locked or not.
     * @param formId Indicates the ID of the form.
     * @param isLocked locked or not.
     * @return Returns ERR_OK on success, others on failure.
     */
    int32_t NotifyFormLocked(const int64_t &formId, bool isLocked) override;

    /**
     * @brief Update form size.
     * @param formId The Id of the form to update.
     * @param width The width value to be updated.
     * @param height The height value to be updated.
     * @param borderWidth The borderWidth value to be updated.
     * @param formViewScale the formViewScale value to be updated.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode UpdateFormSize(const int64_t &formId, float width, float height, float borderWidth,
        float formViewScale) override;

    /**
     * @brief Handle open form edit ability.
     * @param abilityName The form edit ability name.
     * @param formId The edit form ID.
     * @param isMainPage Open the main edit page.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode OpenFormEditAbility(const std::string &abilityName, const int64_t &formId, bool isMainPage) override;

    /**
     * @brief Close the form edit ability.
     * @param isMainPage Close the main edit page.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode CloseFormEditAbility(bool isMainPage) override;

    /**
     * @brief Register overflow proxy
     * @param callerToken The form host proxy
     * @return Return ERR_OK on success, others on failure.
     */
    ErrCode RegisterOverflowProxy(const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Unregister overflow proxy
     * @return Return ERR_OK on success, others on failure.
     */
    ErrCode UnregisterOverflowProxy() override;

    /**
     * @brief Request overflow with specific range
     * @param formId The id of the form to request overflow
     * @param overflowInfo The overflowInfo to explict overflow area and duration
     * @param isOverflow True for request overflow, false for cancel overflow, default value is true
     * @return Return ERR_OK on success, others on failure
     */
    ErrCode RequestOverflow(const int64_t formId, const OverflowInfo &overflowInfo, bool isOverflow = true) override;

    /**
     * @brief Register change sceneAnimation state proxy.
     * @param callerToken The form host proxy.
     * @return Returns ERR_OK on success, others on failure
     */
    ErrCode RegisterChangeSceneAnimationStateProxy(const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Unregister change sceneAnimation state proxy.
     * @return Returns ERR_OK on success, others on failure
     */
    ErrCode UnregisterChangeSceneAnimationStateProxy() override;

    /**
     * @brief Change SceneAnimation State.
     * @param formId The formId.
     * @param state 1 for activate SceneAnimation, 0 for deactivate SceneAnimation
     * @return Return ERR_OK on success, others on failure
     */
    ErrCode ChangeSceneAnimationState(const int64_t formId, int32_t state) override;

    /**
     * @brief Register getFormRect proxy in fms.
     * @param callerToken The form host proxy.
     * @return Returns ERR_OK on success, others on failure
     */
    ErrCode RegisterGetFormRectProxy(const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Unregister get form rect proxy in fms
     * @return Return ERR_OK on success, others on failure
     */
    ErrCode UnregisterGetFormRectProxy() override;

    /**
     * @brief Get the form rect.
     * @param formId The formId.
     * @param rect The desktop's rect related to the specified formId.
     * @return Returns error code of method execute, which ERR_OK represents success.
     */
    ErrCode GetFormRect(const int64_t formId, Rect &rect) override;

    /**
     * @brief Register get visible form rect proxy in fms.
     * @param callerToken The form host proxy.
     * @return Returns ERR_OK on success, others on failure
     */
    ErrCode RegisterGetVisibleFormRectProxy(const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Unregister get visible form rect proxy in fms.
     * @return Return ERR_OK on success, others on failure
     */
    ErrCode UnregisterGetVisibleFormRectProxy() override;

    /**
     * @brief Get the rect of the visible form.
     * @param formId The formId.
     * @param rect The rect of the visible form related to the specified formId.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetVisibleFormRect(const int64_t formId, Rect &rect) override;

    /**
     * @brief Update form size.
     * @param formId The Id of the form to update.
     * @param newDimension The dimension value to be updated.
     * @param newRect The rect value to be updated.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode UpdateFormSize(const int64_t formId, const int32_t newDimension, const Rect &newRect) override;

    /**
     * @brief Register getLiveFormStatus proxy in fms.
     * @param callerToken The form host proxy.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RegisterGetLiveFormStatusProxy(const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Unregister get live form status proxy in fms
     * @return Return ERR_OK on success, others on failure.
     */
    ErrCode UnregisterGetLiveFormStatusProxy() override;

    /**
    * @brief Reload specified forms of application.
    * @param reloadNum The number of forms to be updated.
    * @param moduleName The name of the application module to which this form belongs.
    * @param abilityName The class name of the ability to which this form belongs.
    * @param formName The name of this form.
    * @return Returns ERR_OK on success, others on failure.
    */
    ErrCode ReloadForms(int32_t &reloadNum, const std::string &moduleName, const std::string &abilityName,
        const std::string &formName) override;

    /**
     * @brief Reload all forms of application.
     * @param reloadNum The number of forms to be updated.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode ReloadAllForms(int32_t &reloadNum) override;

    /**
     * @brief Check form is due control.
     * @param formMajorInfo form major info.
     * @param isDisablePolicy True is disable form, false is remove form.
     * @return Returns true for form is due controlled.
     */
    bool IsFormDueControl(const FormMajorInfo &formMajorInfo, const bool isDisablePolicy) override;

    /**
     * @brief Send non-transparent ratio.
     * @param formId The Id of the form to update.
     * @param ratio Percentage value of non-transparent areas on the form.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode SendNonTransparencyRatio(int64_t formId, int32_t ratio) override;

    /**
     * @brief Register publish form cross bundle control in fms.
     * @param callerToken The form provider proxy.
     * @return Returns ERR_OK on success, others on failure
     */
    ErrCode RegisterPublishFormCrossBundleControl(const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Unregister publish form cross bundle control in fms
     * @return Return ERR_OK on success, others on failure
     */
    ErrCode UnregisterPublishFormCrossBundleControl() override;

    /**
     * @brief Register template from detail info change.
     * @param callerToken The form host proxy.
     * @return Return ERR_OK on success, others on failure
     */
    ErrCode RegisterTemplateFormDetailInfoChange(const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief UnRegister template from detail info change.
     * @return Return ERR_OK on success, others on failure
     */
    ErrCode UnregisterTemplateFormDetailInfoChange() override;

    /**
     * @brief Update template form detail info.
     * @param templateFormInfo The template form info to be updated.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode UpdateTemplateFormDetailInfo(
        const std::vector<TemplateFormDetailInfo> &templateFormInfo) override;

    /**
     * @brief Get formIds by form location.
     * @param formLocation Indicate the location of the form.
     * @param formIds [out] The formIds of the form location to be returned.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetFormIdsByFormLocation(int32_t formLocation, std::vector<std::string> &formIds) override;

    ErrCode RegisterFormWantCallback(const sptr<IRemoteObject> &callerToken) override;
    ErrCode UnregisterFormWantCallback() override;

    /**
     * @brief Register local form host service info to FMS for cross-device discovery.
     * @param serviceInfo The form host service info including serviceName, displayId, customData, etc.
     * @param serviceId Return the allocated service ID.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RegisterFormHostService(const FormHostServiceInfo &serviceInfo, int64_t &serviceId) override;

    /**
     * @brief Unregister local form host service from FMS.
     * @param serviceId The service ID returned by RegisterFormHostService.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode UnregisterFormHostService(int64_t serviceId) override;

    /**
     * @brief Get available peer form host services discovered via DM.
     * @param services Return the list of peer form host service info.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode GetAvailableFormHostServices(std::vector<PeerFormHostServiceInfo> &services) override;

    /**
     * @brief Request to publish a form to a cross-device target.
     * @param request The cross-device publish request containing peerNetworkId, peerServiceId, want, etc.
     * @param callerToken Caller ability token.
     * @param callback The callback for receiving publish result asynchronously.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RequestPublishFormCrossDevice(const FormCrossDeviceRequest &request,
        const sptr<IRemoteObject> &callerToken, const sptr<IRemoteObject> &callback) override;

    /**
     * @brief Register update form config callback.
     * @param callerToken The caller token.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RegisterUpdateFormsConfigCallback(const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Unregister update form config callback.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode UnregisterUpdateFormsConfigCallback() override;

    /**
     * @brief Update form config.
     * @param configs The form custom configs to be updated.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode UpdateFormsConfig(const std::vector<FormCustomConfig> &configs) override;

    /**
     * @brief Register delete forms callback.
     * @param callerToken The caller token.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode RegisterDeleteFormsCallback(const sptr<IRemoteObject> &callerToken) override;

    /**
     * @brief Unregister delete forms callback.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode UnregisterDeleteFormsCallback() override;

    /**
     * @brief Delete forms by filters.
     * @param filters The form record filters.
     * @return Returns ERR_OK on success, others on failure.
     */
    ErrCode DeleteForms(const std::vector<FormRecordFilter> &filters) override;

private:
    /**
     * OnAddSystemAbility, OnAddSystemAbility will be called when the listening SA starts.
     *
     * @param systemAbilityId, The said being listened to.
     * @param deviceId, deviceId is empty.
     * @return void.
     */
    virtual void OnAddSystemAbility(int32_t systemAbilityId, const std::string& deviceId) override;

    /**
     * @brief initialization of form manager service.
     */
    ErrCode Init();

    ErrCode CheckFormPermission(
        std::string_view permission = AppExecFwk::Constants::PERMISSION_REQUIRE_FORM, bool checkSA = false);

    bool CheckAcrossLocalAccountsPermission() const;

    void InitFormShareMgrSerialQueue();

    bool CheckCallerIsSystemApp() const;
    static std::string GetCurrentDateTime();
    bool PublishFormCrossBundleControl(const Want &want);
    void SetOnKvDataServiceAddTime(const std::string &time);
    std::string GetOnKvDataServiceAddTime() const;

private:
    std::shared_ptr<FormOsAccountSubscriber> osAccountSubscriber_;
    std::mutex snapshotSetMutex_;
    static const int32_t ENABLE_FORM_UPDATE = 5;
    std::string onStartBeginTime_;
    std::string onStartPublishTime_;
    std::string onStartEndTime_;
    std::string onKvDataServiceAddTime_;
    mutable std::mutex onKvDataServiceAddTimeMutex_;
    ServiceRunningState state_ = ServiceRunningState::STATE_NOT_START;
    std::shared_ptr<FormEventHandler> handler_ = nullptr;
    std::shared_ptr<FormSerialQueue> serialQueue_ = nullptr;
    std::shared_ptr<FormSysEventReceiver> formSysEventReceiver_ = nullptr;
    // Guards subscription state below; retry may run on SA ready callback threads.
    mutable std::mutex sysEventSubscribeMutex_;
    bool isCesSubscribed_ = false;
    bool isOsAccountSubscribed_ = false;
    uint32_t NetSceneCallbackId_ = 0;
    std::set<int64_t> requestPublishFormWithSnapshotSet_;
    mutable std::mutex instanceMutex_;
    DISALLOW_COPY_AND_MOVE(FormMgrService);
#ifdef MEM_MGR_ENABLE
    std::shared_ptr<MemStatusListener> memStatusListener_ = nullptr;
#endif
    // Subscribe CES system events and OsAccount state; idempotent, safe to retry on SA ready callback.
    void SubscribeSystemEvents();
    void UnsubscribeSystemEvents();
    void RegisterSystemAbilityListener();

    /**
     * @brief report add form event
     * @param formId Indicates the id of form.
     * @param want The want of form.
     */
    void ReportAddFormEvent(const int64_t formId, const Want &want);

    sptr<IRemoteObject> overflowCallerToken_;

    sptr<IRemoteObject> sceneanimationCallerToken_;
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // OHOS_FORM_FWK_FORM_MGR_SERVICE_H

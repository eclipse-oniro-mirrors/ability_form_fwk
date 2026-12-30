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

#include "ets_form_host.h"

#include <vector>
#include <cinttypes>
#include <memory>
#include <mutex>
#include <utility>
#include "form_callback_interface.h"
#include "form_custom_config.h"
#include "event_handler.h"
#include "form_host_client.h"
#include "form_info.h"
#include "form_info_filter.h"
#include "form_instance.h"
#include "form_errors.h"
#include "form_mgr.h"
#include "form_mgr_errors.h"
#include "form_histogram_utils.h"
#include "fms_log_wrapper.h"
#include "ani_entry_hook.h"
#include "form_async_callback.h"
#include "ani_env_adapter.h"

namespace OHOS {
namespace AbilityRuntime {
using namespace OHOS;
using namespace OHOS::AAFwk;
using namespace OHOS::AppExecFwk;
using namespace OHOS::AppExecFwk::Constants;
using namespace OHOS::AbilityRuntime::FormAniUtil;
namespace {
constexpr ani_size REFERENCES_PER_CUSTOM_CONFIG = 8;
constexpr ani_size REFERENCES_PER_FORM_ID = 2;
// Extra scope slots for RequestOverflowInner: the request object, formId string and
// CreateFormOverflowInfo's objects, plus margin; update when OverflowInfo/OverflowRequest gains fields.
constexpr ani_size REFERENCES_PER_OVERFLOW_INFO = 8;
constexpr size_t UPDATE_FORMS_CONFIG_MAX_NUM = 1024;
constexpr size_t DELETE_FORM_MAX_NUM = 1024;
constexpr const char *ETS_FORM_HOST_NAME = "@ohos.app.form.formHost.formHost";
constexpr const char *ETS_OVERFLOWREQUEST_NAME = "@ohos.app.form.formInfo.formInfo.OverflowRequestInner";
constexpr const char *ETS_TEMPLATEFORMDETAILINFO_NAME = "@ohos.app.form.formInfo.formInfo.TemplateFormDetailInfoInner";
constexpr const char *ETS_CHANGESCENEANIMATIONSTATEQUEST_NAME =
    "@ohos.app.form.formInfo.formInfo.ChangeSceneAnimationStateRequestInner";
constexpr const char *ETS_TEMPLATEFORMDETAILINFO_CALLBACK =
    "@ohos.app.form.formHost.formHost.TemplateFormDetailInfoChangeCallbackWrapper";
constexpr const char *ETS_RECT_NAME = "@ohos.app.form.formInfo.formInfo.RectInner";
constexpr const char *ETS_OVERFLOWINFO_NAME = "@ohos.app.form.formInfo.formInfo.OverflowInfoInner";
constexpr const char *CLASSNAME_CALLBACK_WRAPPER = "@ohos.app.form.formHost.CallbackWrapper";
constexpr const char *ETS_FORM_RECT_INFO_CALLBACK = "@ohos.app.form.formHost.formHost.GetFormRectInfoCallbackWrapper";
constexpr const char *ETS_LIVE_FORM_STATUS_CALLBACK =
    "@ohos.app.form.formHost.formHost.GetLiveFormStatusCallbackWrapper";
constexpr const char *ETS_UPDATE_FORMS_CONFIG_CALLBACK =
    "@ohos.app.form.formHost.formHost.UpdateFormsConfigCallbackWrapper";
constexpr const char *ETS_DELETE_FORMS_CALLBACK =
    "@ohos.app.form.formHost.formHost.DeleteFormsCallbackWrapper";
constexpr const char *CHECK_PROMISE_SIGNATURE = "Y:z";
constexpr const char *CALL_PROMISE_SIGNATURE = "C{std.core.Promise}:";
constexpr const char *FORM_HOST_FORMINFO_FORMID = "formId";
constexpr const char *FORM_HOST_FORMINFO_STATE = "state";
constexpr const char *FORM_HOST_FORMRECT_LIVEFORMINTERFACEPARAM = "liveFormInterfaceParam";
constexpr const char *FORM_HOST_WRAPPER_ID = "wrapperId";
constexpr const char *FORM_HOST_INVOKE = "invoke";
constexpr const char *FORM_HOST_CHECKPROMISE = "checkPromise";
constexpr const char *FORM_HOST_CALLPROMISE = "callPromise";
constexpr const char *FORM_HOST_OVERFLOWREQUEST_ISOVERFLOW = "isOverflow";
constexpr const char *FORM_HOST_OVERFLOWREQUEST_OVERFLOWINFO = "overflowInfo";
constexpr const char *FORM_HOST_RECT_LEFT = "left";
constexpr const char *FORM_HOST_RECT_TOP = "top";
constexpr const char *FORM_HOST_RECT_WIDTH = "width";
constexpr const char *FORM_HOST_RECT_HEIGHT = "height";
constexpr const char *FORM_HOST_OVERFLOWINFO_AREA = "area";
constexpr const char *FORM_HOST_OVERFLOWINFO_DURATION = "duration";
constexpr const char *FORM_HOST_OVERFLOWINFO_USEDEFAULTANIMATION = "useDefaultAnimation";
constexpr const char *FORM_HOST_UPDATEFORMSIZE =
    "C{std.core.String}C{@ohos.app.form.formInfo.formInfo.FormDimension}C{@ohos.app.form.formInfo.formInfo.Rect}:";
constexpr bool HISTOGRAM_BOOLEAN_SAMPLE = true;

bool DeleteGlobalReference(ani_env *env, ani_ref &callbackRef)
{
    if (callbackRef == nullptr) {
        return true;
    }
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return false;
    }
    ani_status status = env->GlobalReference_Delete(callbackRef);
    if (status != ANI_OK) {
        HILOG_ERROR("[%{public}s]GlobalReference_Delete failed status:%{public}d", __FUNCTION__, status);
        return false;
    }
    callbackRef = nullptr;
    return true;
}

void CallBackReturn(const Rect &item, LiveFormInterfaceParam* liveFormInterfaceParam, bool ret)
{
    if (liveFormInterfaceParam == nullptr) {
        HILOG_INFO("getFormRect callback param has been released");
        return;
    }
    liveFormInterfaceParam->result = ret;
    liveFormInterfaceParam->formRect = item;
    HILOG_INFO("getFormRect end");
}
}

class EtsFormHost {
public:
    EtsFormHost() = default;
    ~EtsFormHost() = default;

    static void OnRegisterOverflowListener(ani_env *env, ani_object callback)
    {
        HILOG_INFO("OnRegisterOverflowListener Call");
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
            return;
        }
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }

        ErrCode result = AppExecFwk::FormMgr::GetInstance().RegisterOverflowProxy(EtsFormRouterProxyMgr::GetInstance());
        if (result != ERR_OK) {
            HILOG_ERROR("[%{public}s]RegisterOverflowProxy failed", __FUNCTION__);
            EtsFormErrorUtil::ThrowByInternalErrorCode(env, result);
            return;
        }
        ani_vm *aniVM = nullptr;
        if (env->GetVM(&aniVM) != ANI_OK) {
            HILOG_ERROR("[%{public}s]get aniVM failed", __FUNCTION__);
            return;
        }
        EtsFormRouterProxyMgr::GetInstance()->RegisterOverflowListener(aniVM, callback);
    }

    static void OffRegisterOverflowListener(ani_env *env, ani_object callback)
    {
        HILOG_INFO("OffRegisterOverflowListener Call");
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
            return;
        }
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }
        ErrCode result = AppExecFwk::FormMgr::GetInstance().UnregisterOverflowProxy();
        if (result != ERR_OK) {
            HILOG_ERROR("[%{public}s]UnregisterOverflowProxy failed", __FUNCTION__);
            EtsFormErrorUtil::ThrowByInternalErrorCode(env, result);
            return;
        }
        EtsFormRouterProxyMgr::GetInstance()->UnregisterOverflowListener();
    }
    static void OnRegisterTemplateFormDetailInfoChange(ani_env *env, ani_object callback)
    {
        FormHistogramUtils::ReportHistogramBoolean(
            "Form.Host.onTemplateFormDetailInfoChange", HISTOGRAM_BOOLEAN_SAMPLE);
        HILOG_INFO("OnRegisterTemplateFormDetailInfoChange Call");
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
            return;
        }
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }
        ErrCode result = AppExecFwk::FormMgr::GetInstance().RegisterTemplateFormDetailInfoChange(
            EtsFormRouterProxyMgr::GetInstance());
        if (result != ERR_OK) {
            HILOG_ERROR("RegisterTemplateFormDetailInfoChange failed");
            EtsFormErrorUtil::ThrowByInternalErrorCode(env, result);
            return;
        }
        ani_vm *aniVM = nullptr;
        if (env->GetVM(&aniVM) != ANI_OK) {
            HILOG_ERROR("[%{public}s]get aniVM failed", __FUNCTION__);
            return;
        }
        EtsFormRouterProxyMgr::GetInstance()->RegisterTemplateFormDetailInfoChange(aniVM, callback);
    }

    static void OffRegisterTemplateFormDetailInfoChange(ani_env *env, ani_object callback)
    {
        FormHistogramUtils::ReportHistogramBoolean(
            "Form.Host.offTemplateFormDetailInfoChange", HISTOGRAM_BOOLEAN_SAMPLE);
        HILOG_INFO("OffRegisterTemplateFormDetailInfoChange Call");
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }
        ErrCode result = AppExecFwk::FormMgr::GetInstance().UnregisterTemplateFormDetailInfoChange();
        if (result != ERR_OK) {
            HILOG_ERROR("UnregisterTemplateFormDetailInfoChange failed");
            EtsFormErrorUtil::ThrowByInternalErrorCode(env, result);
            return;
        }
        EtsFormRouterProxyMgr::GetInstance()->UnregisterTemplateFormDetailInfoChange();
    }

    static void OnRegisterGetWantParamsCallback(ani_env *env, ani_object callback)
    {
        HILOG_INFO("OnRegisterGetWantParamsCallback Call");
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
            return;
        }
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }
        ani_vm *aniVM = nullptr;
        if (env->GetVM(&aniVM) != ANI_OK) {
            HILOG_ERROR("[%{public}s]get aniVM failed", __FUNCTION__);
            return;
        }
        ErrCode result = AppExecFwk::FormMgr::GetInstance().RegisterFormWantCallback(
            EtsFormRouterProxyMgr::GetInstance());
        if (result != ERR_OK) {
            HILOG_ERROR("RegisterFormWantCallback failed");
            EtsFormErrorUtil::ThrowByInternalErrorCode(env, result);
            return;
        }
        EtsFormRouterProxyMgr::GetInstance()->RegisterFormWantCallbackListener(aniVM, callback);
    }

    static void OffRegisterGetWantParamsCallback(ani_env *env, ani_object callback)
    {
        HILOG_INFO("OffRegisterGetWantParamsCallback Call");
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
            return;
        }
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }
        ErrCode result = AppExecFwk::FormMgr::GetInstance().UnregisterFormWantCallback();
        if (result != ERR_OK) {
            HILOG_ERROR("UnregisterFormWantCallback failed");
            EtsFormErrorUtil::ThrowByInternalErrorCode(env, result);
            return;
        }
        EtsFormRouterProxyMgr::GetInstance()->UnregisterFormWantCallbackListener();
    }

    static void OnRegisterUpdateFormsConfigCallback(ani_env *env, ani_object callback)
    {
        HILOG_INFO("OnRegisterUpdateFormsConfigCallback Call");
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
            return;
        }
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }
        ani_vm *aniVM = nullptr;
        if (env->GetVM(&aniVM) != ANI_OK) {
            HILOG_ERROR("[%{public}s]get aniVM failed", __FUNCTION__);
            return;
        }
        if (!EtsFormRouterProxyMgr::GetInstance()->RegisterUpdateFormsConfigCallbackListener(aniVM, callback)) {
            HILOG_ERROR("RegisterUpdateFormsConfigCallbackListener failed");
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_IPC_ERROR);
            return;
        }
        ErrCode result = AppExecFwk::FormMgr::GetInstance().RegisterUpdateFormsConfigCallback(
            EtsFormRouterProxyMgr::GetInstance());
        if (result != ERR_OK) {
            EtsFormRouterProxyMgr::GetInstance()->UnregisterUpdateFormsConfigCallbackListener();
            if (result == ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS ||
                result == ERR_APPEXECFWK_FORM_PERMISSION_DENY_BUNDLE) {
                EtsFormErrorUtil::ThrowByInternalErrorCode(env, result);
            } else {
                EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_IPC_ERROR);
            }
        }
    }

    static void OffRegisterUpdateFormsConfigCallback(ani_env *env, ani_object callback)
    {
        HILOG_INFO("OffRegisterUpdateFormsConfigCallback Call");
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
            return;
        }
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }
        ErrCode result = AppExecFwk::FormMgr::GetInstance().UnregisterUpdateFormsConfigCallback();
        if (result != ERR_OK) {
            if (result == ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS ||
                result == ERR_APPEXECFWK_FORM_PERMISSION_DENY_BUNDLE) {
                EtsFormErrorUtil::ThrowByInternalErrorCode(env, result);
            } else {
                EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_IPC_ERROR);
            }
            return;
        }
        EtsFormRouterProxyMgr::GetInstance()->UnregisterUpdateFormsConfigCallbackListener();
    }

    static void OnRegisterDeleteFormsCallback(ani_env *env, ani_object callback)
    {
        HILOG_INFO("OnRegisterDeleteFormsCallback Call");
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
            return;
        }
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }
        ani_vm *aniVM = nullptr;
        if (env->GetVM(&aniVM) != ANI_OK) {
            HILOG_ERROR("[%{public}s]get aniVM failed", __FUNCTION__);
            return;
        }
        // GetInstance() may return nullptr only on the first call
        // once created, later calls are guaranteed non-null
        auto proxy = EtsFormRouterProxyMgr::GetInstance();
        if (proxy == nullptr) {
            HILOG_ERROR("EtsFormRouterProxyMgr is nullptr");
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_IPC_ERROR);
            return;
        }
        if (!proxy->RegisterDeleteFormsCallbackListener(aniVM, callback)) {
            HILOG_ERROR("RegisterDeleteFormsCallbackListener failed");
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_IPC_ERROR);
            return;
        }
        ErrCode result = AppExecFwk::FormMgr::GetInstance().RegisterDeleteFormsCallback(proxy);
        if (result != ERR_OK) {
            proxy->UnregisterDeleteFormsCallbackListener();
            if (result == ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS ||
                result == ERR_APPEXECFWK_FORM_PERMISSION_DENY_BUNDLE) {
                EtsFormErrorUtil::ThrowByInternalErrorCode(env, result);
            } else {
                EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_IPC_ERROR);
            }
        }
    }

    static void OffRegisterDeleteFormsCallback(ani_env *env, ani_object callback)
    {
        HILOG_INFO("OffRegisterDeleteFormsCallback Call");
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
            return;
        }
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }
        ErrCode result = AppExecFwk::FormMgr::GetInstance().UnregisterDeleteFormsCallback();
        if (result != ERR_OK) {
            if (result == ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS ||
                result == ERR_APPEXECFWK_FORM_PERMISSION_DENY_BUNDLE) {
                EtsFormErrorUtil::ThrowByInternalErrorCode(env, result);
            } else {
                EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_IPC_ERROR);
            }
            return;
        }
        EtsFormRouterProxyMgr::GetInstance()->UnregisterDeleteFormsCallbackListener();
    }

    static void OnRegisterChangeSceneAnimationStateListener(ani_env *env, ani_object callback)
    {
        HILOG_INFO("OnRegisterChangeSceneAnimationStateListener Call");
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
            return;
        }
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }

        ErrCode result = AppExecFwk::FormMgr::GetInstance().RegisterChangeSceneAnimationStateProxy(
            EtsFormRouterProxyMgr::GetInstance());
        if (result != ERR_OK) {
            HILOG_ERROR("[%{public}s]RegisterOverflowProxy failed", __FUNCTION__);
            EtsFormErrorUtil::ThrowByInternalErrorCode(env, result);
            return;
        }
        ani_vm *aniVM = nullptr;
        if (env->GetVM(&aniVM) != ANI_OK) {
            HILOG_ERROR("[%{public}s]get aniVM failed", __FUNCTION__);
            return;
        }
        EtsFormRouterProxyMgr::GetInstance()->RegisterChangeSceneAnimationStateListener(aniVM, callback);
    }

    static void OffRegisterChangeSceneAnimationStateListener(ani_env *env, ani_object callback)
    {
        HILOG_INFO("OffRegisterChangeSceneAnimationStateListener Call");
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
            return;
        }
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }
        ErrCode result = AppExecFwk::FormMgr::GetInstance().UnregisterChangeSceneAnimationStateProxy();
        if (result != ERR_OK) {
            HILOG_ERROR("[%{public}s]UnregisterOverflowProxy failed", __FUNCTION__);
            EtsFormErrorUtil::ThrowByInternalErrorCode(env, result);
            return;
        }
        EtsFormRouterProxyMgr::GetInstance()->UnregisterChangeSceneAnimationStateListener();
    }

    static void OnRegisterGetFormRectListener(ani_env *env, ani_object callback)
    {
        HILOG_INFO("OnRegisterGetFormRectListener Call");
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
            return;
        }
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }

        ErrCode result = AppExecFwk::FormMgr::GetInstance().RegisterGetFormRectProxy(
            EtsFormRouterProxyMgr::GetInstance());
        if (result != ERR_OK) {
            HILOG_ERROR("RegisterGetFormRectListener failed");
            EtsFormErrorUtil::ThrowByInternalErrorCode(env, result);
            return;
        }
        ani_vm *aniVM = nullptr;
        if (env->GetVM(&aniVM) != ANI_OK) {
            HILOG_ERROR("[%{public}s]get aniVM failed", __FUNCTION__);
            return;
        }
        EtsFormRouterProxyMgr::GetInstance()->RegisterGetFormRectListener(aniVM, callback);
    }

    static void OffRegisterGetFormRectListener(ani_env *env, ani_object callback)
    {
        HILOG_INFO("OffRegisterGetFormRectListener Call");
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
            return;
        }
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }
        // Selective deregistration per d.ts: remove only the matching callback;
        // unregister the fms proxy only when the last local listener is gone.
        bool removed = EtsFormRouterProxyMgr::GetInstance()->RemoveGetFormRectListener(env, callback);
        if (removed && !EtsFormRouterProxyMgr::GetInstance()->HasGetFormRectListener()) {
            ErrCode result = AppExecFwk::FormMgr::GetInstance().UnregisterGetFormRectProxy();
            if (result != ERR_OK) {
                HILOG_ERROR("[%{public}s]UnRegisterGetFormRectListener failed", __FUNCTION__);
                EtsFormErrorUtil::ThrowByInternalErrorCode(env, result);
                return;
            }
            EtsFormRouterProxyMgr::GetInstance()->UnregisterGetFormRectListener();
        }
    }

    static void OffRegisterGetFormRectAll(ani_env *env)
    {
        HILOG_INFO("OffRegisterGetFormRectAll Call");
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
            return;
        }
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }
        ErrCode result = AppExecFwk::FormMgr::GetInstance().UnregisterGetFormRectProxy();
        if (result != ERR_OK) {
            HILOG_ERROR("[%{public}s]UnRegisterGetFormRectListener failed", __FUNCTION__);
            EtsFormErrorUtil::ThrowByInternalErrorCode(env, result);
            return;
        }
        EtsFormRouterProxyMgr::GetInstance()->UnregisterGetFormRectListener();
    }

    static void OnRegisterGetLiveFormStatusListener(ani_env *env, ani_object callback)
    {
        HILOG_INFO("OnRegisterGetLiveFormStatusListener Call");
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
            return;
        }
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }

        auto result = AppExecFwk::FormMgr::GetInstance().RegisterGetLiveFormStatusProxy(
            EtsFormRouterProxyMgr::GetInstance());
        if (result != ERR_OK) {
            HILOG_ERROR("RegisterGetLiveFormStatusProxy failed,retcode:%{public}d", result);
            return;
        }
        ani_vm *aniVM = nullptr;
        if (env->GetVM(&aniVM) != ANI_OK) {
            HILOG_ERROR("[%{public}s]get aniVM failed", __FUNCTION__);
            return;
        }
        EtsFormRouterProxyMgr::GetInstance()->RegisterGetLiveFormStatusListener(aniVM, callback);
    }

    static void OffRegisterGetLiveFormStatusListener(ani_env *env, ani_object callback)
    {
        HILOG_INFO("OffRegisterGetLiveFormStatusListener Call");
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
            return;
        }
        if (!FormAniUtil::CheckCallerIsSystemApp()) {
            HILOG_ERROR("[%{public}s]The app not system-app,can't use system-api", __FUNCTION__);
            EtsFormErrorUtil::ThrowByExternalErrorCode(env, ERR_FORM_EXTERNAL_NOT_SYSTEM_APP);
            return;
        }
        auto result = AppExecFwk::FormMgr::GetInstance().UnregisterGetLiveFormStatusProxy();
        if (result != ERR_OK) {
            HILOG_ERROR("UnregisterGetLiveFormStatusProxy failed,retcode:%{public}d", result);
            return;
        }
        EtsFormRouterProxyMgr::GetInstance()->UnregisterGetLiveFormStatusListener();
    }
};

void EtsFormHostInit(ani_env *env)
{
    HILOG_ERROR("EtsFormHostInit Call");
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return;
    }
    ani_status status = ANI_ERROR;
    ani_namespace ns;
    status = env->FindNamespace(ETS_FORM_HOST_NAME, &ns);
    if (status != ANI_OK) {
        HILOG_ERROR("FindNamespace application failed status:%{public}d", status);
        return;
    }
    std::array methods = {
        ani_native_function {
            "nativeOnFormOverflow", nullptr, reinterpret_cast<void *>(EtsFormHost::OnRegisterOverflowListener)
        },
        ani_native_function {
            "nativeOffFormOverflow", nullptr, reinterpret_cast<void *>(EtsFormHost::OffRegisterOverflowListener)
        },
        ani_native_function {
            "nativeOnTemplateFormDetailInfoChange", nullptr,
            reinterpret_cast<void *>(EtsFormHost::OnRegisterTemplateFormDetailInfoChange)
        },
        ani_native_function {
            "nativeOffTemplateFormDetailInfoChange", nullptr,
            reinterpret_cast<void *>(EtsFormHost::OffRegisterTemplateFormDetailInfoChange)
        },
        ani_native_function {
            "nativeOnChangeSceneAnimationState", nullptr,
            reinterpret_cast<void *>(EtsFormHost::OnRegisterChangeSceneAnimationStateListener)
        },
        ani_native_function {
            "nativeOffChangeSceneAnimationState", nullptr,
            reinterpret_cast<void *>(EtsFormHost::OffRegisterChangeSceneAnimationStateListener)
        },
        ani_native_function {
            "nativeOnGetFormRect", nullptr,
            reinterpret_cast<void *>(EtsFormHost::OnRegisterGetFormRectListener)
        },
        ani_native_function {
            "nativeOffGetFormRect", nullptr,
            reinterpret_cast<void *>(EtsFormHost::OffRegisterGetFormRectListener)
        },
        ani_native_function {
            "nativeOffGetFormRectAll", nullptr,
            reinterpret_cast<void *>(EtsFormHost::OffRegisterGetFormRectAll)
        },
        ani_native_function {
            "nativeOnGetLiveFormStatus", nullptr,
            reinterpret_cast<void *>(EtsFormHost::OnRegisterGetLiveFormStatusListener)
        },
        ani_native_function {
            "nativeOffGetLiveFormStatus", nullptr,
            reinterpret_cast<void *>(EtsFormHost::OffRegisterGetLiveFormStatusListener)
        },
        ani_native_function {
            "nativeOnGetWantParamsCallback", nullptr,
            reinterpret_cast<void *>(EtsFormHost::OnRegisterGetWantParamsCallback)
        },
        ani_native_function {
            "nativeOffGetWantParamsCallback", nullptr,
            reinterpret_cast<void *>(EtsFormHost::OffRegisterGetWantParamsCallback)
        },
        ani_native_function {
            "nativeOnUpdateFormsConfigCallback", nullptr,
            reinterpret_cast<void *>(EtsFormHost::OnRegisterUpdateFormsConfigCallback)
        },
        ani_native_function {
            "nativeOffUpdateFormsConfigCallback", nullptr,
            reinterpret_cast<void *>(EtsFormHost::OffRegisterUpdateFormsConfigCallback)
        },
        ani_native_function {
            "nativeOnDeleteFormsCallback", nullptr,
            reinterpret_cast<void *>(EtsFormHost::OnRegisterDeleteFormsCallback)
        },
        ani_native_function {
            "nativeOffDeleteFormsCallback", nullptr,
            reinterpret_cast<void *>(EtsFormHost::OffRegisterDeleteFormsCallback)
        },
    };
    status = env->Namespace_BindNativeFunctions(ns, methods.data(), methods.size());
    if (status != ANI_OK) {
        HILOG_ERROR("Namespace_BindNativeFunctions failed status:%{public}d", status);
    }
}

sptr<EtsFormRouterProxyMgr> EtsFormRouterProxyMgr::GetInstance()
{
    static sptr<EtsFormRouterProxyMgr> instance(new EtsFormRouterProxyMgr());
    return instance;
}

ani_env *EtsFormRouterProxyMgr::GetAniEnv()
{
    if (ani_vm_ == nullptr) {
        HILOG_ERROR("[%{public}s]ani_vm_ is null", __FUNCTION__);
        return nullptr;
    }
    ani_env *env = nullptr;
    ani_status status = ANI_ERROR;
    if ((status = ani_vm_->GetEnv(ANI_VERSION_1, &env)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GetEnv failed status:%{public}d", __FUNCTION__, status);
        return nullptr;
    }
    return env;
}

FormRouterProxyCallbackClient::~FormRouterProxyCallbackClient()
{
    // The dtor may run on any thread; ReleaseGlobalRef frees the ref on the VM thread.
    AniEnvAdapter adapter = GetAdapter();
    ani_ref ref = m_callback;
    m_callback = nullptr;
    adapter.ReleaseGlobalRef(ref);
}

void FormRouterProxyCallbackClient::ProcessFormRouterProxy(const Want &want)
{
    HILOG_INFO("[%{public}s]Call", __FUNCTION__);
    if (!PostTask([this, want]() {
            InvokeWith(want);
        })) {
        HILOG_ERROR("post formRouterProxy callback failed");
    }
}

void FormRouterProxyCallbackClient::InvokeWith(const Want &want)
{
    ani_env *env = GetAdapter().GetEnv();
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]Env is null", __FUNCTION__);
        return;
    }
    ani_object aniWant = AppExecFwk::WrapWant(env, want);
    auto res = FormAniUtil::InvokeCallback(env, static_cast<ani_object>(m_callback), aniWant);
    if (!res) {
        HILOG_ERROR("[%{public}s]Cannot call callback", __FUNCTION__);
    }
}


void EtsFormRouterProxyMgr::AddFormRouterProxyCallback(ani_env *env, ani_object callback,
    const std::vector<int64_t> &formIds)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
#ifndef WATCH_API_DISABLE
    ani_vm *vm;
    auto getVmStatus = env->GetVM(&vm);
    if (getVmStatus != ANI_OK) {
        HILOG_ERROR("[%{public}s]Failed to get VM:%{public}d", __FUNCTION__, getVmStatus);
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE));
        return;
    }

    ani_ref setRouterProxyCallback = nullptr;
    auto globalrefStatus = env->GlobalReference_Create(callback, &setRouterProxyCallback);
    if (globalrefStatus != ANI_OK) {
        HILOG_ERROR("[%{public}s]Failed to create global reference:%{public}d", __FUNCTION__, globalrefStatus);
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE));
        return;
    }

    std::lock_guard<std::mutex> lock(FormRouterProxyCallbackMutex_);
    auto callbackClient = std::make_shared<FormRouterProxyCallbackClient>(AniEnvAdapter(vm), setRouterProxyCallback);
    for (const auto &formId : formIds) {
        auto iter = formRouterProxyCallbackMap_.find(formId);
        if (iter != formRouterProxyCallbackMap_.end()) {
            iter->second = callbackClient;
            continue;
        }
        formRouterProxyCallbackMap_.emplace(formId, callbackClient);
    }
    HILOG_INFO("[%{public}s]End", __FUNCTION__);
#endif
}

void EtsFormRouterProxyMgr::RemoveFormRouterProxyCallback(const std::vector<int64_t> &formIds)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::lock_guard<std::mutex> lock(FormRouterProxyCallbackMutex_);
    for (const auto &formId : formIds) {
        auto iter = formRouterProxyCallbackMap_.find(formId);
        if (iter != formRouterProxyCallbackMap_.end()) {
            formRouterProxyCallbackMap_.erase(formId);
        }
    }
}

ErrCode EtsFormRouterProxyMgr::RouterEvent(int64_t formId, const OHOS::AAFwk::Want &want)
{
    HILOG_INFO("[%{public}s]Call", __FUNCTION__);
    // Copy under the lock, then dispatch outside it: ProcessFormRouterProxy blocks on a
    // PostSyncTask to the VM thread, which may itself be waiting for this mutex
    // (addFormRouterProxy / off / clearRouterProxy).
    std::shared_ptr<FormRouterProxyCallbackClient> callbackClient = nullptr;
    {
        std::lock_guard<std::mutex> lock(FormRouterProxyCallbackMutex_);
        auto iter = formRouterProxyCallbackMap_.find(formId);
        if (iter != formRouterProxyCallbackMap_.end()) {
            callbackClient = iter->second;
        }
    }
    if (callbackClient != nullptr) {
        callbackClient->ProcessFormRouterProxy(want);
    }
    return ERR_OK;
}

ErrCode EtsFormRouterProxyMgr::ChangeSceneAnimationState(int64_t formId, int32_t state)
{
    HILOG_INFO("ChangeSceneAnimationState Call");
    std::shared_ptr<LiveFormInterfaceParam> dataParam = std::make_shared<LiveFormInterfaceParam>();
    dataParam->formId = std::to_string(formId);
    dataParam->state = state;
    std::shared_ptr<AppExecFwk::EventHandler> mainHandler =
        std::make_shared<AppExecFwk::EventHandler>(AppExecFwk::EventRunner::GetMainEventRunner());
    std::function<void()> executeFunc = [dataParam]() {
        EtsFormRouterProxyMgr::GetInstance()->ChangeSceneAnimationStateInner(dataParam);
    };
    mainHandler->PostSyncTask(executeFunc, "EtsFormRouterProxyMgr::ChangeSceneAnimationState");
    HILOG_INFO("call ChangeSceneAnimationState end,result:%{public}d", dataParam->result);
    bool result = dataParam->result;
    return result ? ERR_OK : ERR_APPEXECFWK_FORM_COMMON_CODE;
}

void EtsFormRouterProxyMgr::ChangeSceneAnimationStateInner(std::shared_ptr<LiveFormInterfaceParam> dataParam)
{
    HILOG_INFO("ChangeSceneAnimationStateInner Call");
    ani_env *env = GetAniEnv();
    if (env == nullptr || dataParam == nullptr) {
        HILOG_ERROR("null env or dataParam");
        return;
    }
    ani_size nr_refs = REFERENCES_MAX_NUMBER;
    env->CreateLocalScope(nr_refs);
    ani_object object = CreateAniObject(env, ETS_CHANGESCENEANIMATIONSTATEQUEST_NAME);
    if (object == nullptr) {
        HILOG_ERROR("CreateAniObject failed");
        env->DestroyLocalScope();
        return;
    }
    SetPropertyStringByName(env, object, FORM_HOST_FORMINFO_FORMID, dataParam->formId);
    SetPropertyIntByName(env, object, FORM_HOST_FORMINFO_STATE, dataParam->state);
    ani_object call;
    {
        std::lock_guard<std::mutex> lock(registerChangeSceneAnimationStateProxyMutex_);
        call = reinterpret_cast<ani_object>(changeSceneAnimationStateRigisterCallback_);
        if (call == nullptr) {
            HILOG_ERROR("[%{public}s]call is null", __FUNCTION__);
            env->DestroyLocalScope();
            return;
        }
    }
    bool bRet = Callback(env, call, object, CLASSNAME_CALLBACK_WRAPPER);
    if (!bRet) {
        HILOG_ERROR("[%{public}s]Callback failed", __FUNCTION__);
        dataParam->result = false;
        env->DestroyLocalScope();
        return;
    }
    dataParam->result = true;
    env->DestroyLocalScope();
}

ErrCode EtsFormRouterProxyMgr::GetFormRect(int64_t formId, AppExecFwk::Rect &rect)
{
    LiveFormInterfaceParam* dataParam = new (std::nothrow) LiveFormInterfaceParam {
        .formId = std::to_string(formId)
    };
    if (dataParam == nullptr) {
        HILOG_ERROR("[%{public}s]Failed to new dataParam,formId:%{public}" PRId64 ".", __FUNCTION__, formId);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_ptr<AppExecFwk::EventHandler> mainHandler =
        std::make_shared<AppExecFwk::EventHandler>(AppExecFwk::EventRunner::GetMainEventRunner());
    std::function<void()> executeFunc = [dataParam]() {
        EtsFormRouterProxyMgr::GetInstance()->GetFormRectInner(dataParam);
    };
    mainHandler->PostSyncTask(executeFunc, "EtsFormRouterProxyMgr::GetFormRect");
    HILOG_INFO("call GetFormRect end,result:%{public}d", dataParam->result);
    bool result = dataParam->result;
    rect = std::move(dataParam->formRect);
    delete dataParam;
    return result ? ERR_OK : ERR_APPEXECFWK_FORM_COMMON_CODE;
}

ErrCode EtsFormRouterProxyMgr::GetVisibleFormRect(const int64_t formId, AppExecFwk::Rect &rect)
{
    HILOG_WARN("ANI channel not implemented,formId:%{public}" PRId64 ".", formId);
    return ERR_APPEXECFWK_FORM_GET_INFO_FAILED;
}

bool EtsFormRouterProxyMgr::BindNativeMethod(ani_env *env, ani_class cls, LiveFormInterfaceParam *dataParam,
    ani_object callbackObj)
{
    ani_status status = ANI_ERROR;
    std::array functions = {
        ani_native_function { "nativePromiseCallback", nullptr,
            reinterpret_cast<void *>(EtsFormRouterProxyMgr::GetFormRectPromiseCallback) },
    };
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return false;
    }
    if ((status = env->Class_BindNativeMethods(cls, functions.data(), functions.size())) != ANI_OK
        && status != ANI_ALREADY_BINDED) {
        HILOG_ERROR("[%{public}s]BindNativeMethod failed", __FUNCTION__);
        return false;
    }
    ani_long dataParamLong = (ani_long)dataParam;
    ani_field dataParamField = nullptr;
    if ((status = env->Class_FindField(cls, FORM_HOST_FORMRECT_LIVEFORMINTERFACEPARAM, &dataParamField)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]findField failed", __FUNCTION__);
        return false;
    }
    if ((status = env->Object_SetField_Long(callbackObj, dataParamField, dataParamLong)) != ANI_OK) {
        HILOG_ERROR("setField failed");
        return false;
    }
    return true;
}

void EtsFormRouterProxyMgr::GetFormRectInner(LiveFormInterfaceParam *dataParam)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ani_env *env = nullptr;
    ani_status status = ANI_ERROR;
    std::vector<std::pair<int64_t, ani_ref>> callbackRefs;
    {
        std::lock_guard<std::mutex> lock(registerGetFormRectProxyMutex_);
        // GetAniEnv reads ani_vm_ without aniVmMutex_, so it must stay under this mutex
        env = GetAniEnv();
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
            return;
        }
        callbackRefs = getFormRectCallbackRefs_; // snapshot; mutex must not be held while invoking JS
        if (!callbackRefs.empty()) {
            getFormRectDispatchActive_ = true;
        }
    }
    if (callbackRefs.empty()) {
        HILOG_ERROR("[%{public}s]callback is null", __FUNCTION__);
        return;
    }
    ani_class cls = nullptr;
    if ((status = env->FindClass(ETS_FORM_RECT_INFO_CALLBACK, &cls)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]findClass failed", __FUNCTION__);
        EndGetFormRectDispatch(env);
        return;
    }
    ani_string aniFormId = nullptr;
    if ((status = env->String_NewUTF8(dataParam->formId.c_str(), dataParam->formId.size(), &aniFormId)) != ANI_OK) {
        HILOG_ERROR("string_NewUTF8 failed");
        EndGetFormRectDispatch(env);
        return;
    }
    // Callbacks are tried in registration order; the first one that yields a valid
    // Rect (sync or promise-resolved) wins.
    for (const auto &entry : callbackRefs) {
        // Local copy isolates this iteration from later mutations of the shared table entry.
        ani_ref callbackRef = nullptr;
        if ((status = env->GlobalReference_Create(entry.second, &callbackRef)) != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Create status:%{public}d", __FUNCTION__, status);
            continue;
        }
        ani_object callbackObj = reinterpret_cast<ani_object>(callbackRef);
        if (!BindNativeMethod(env, cls, dataParam, callbackObj)) {
            HILOG_ERROR("[%{public}s]BindNativeMethod failed", __FUNCTION__);
            DeleteGlobalReference(env, callbackRef);
            continue;
        }
        ani_ref callbackRet = nullptr;
        if ((status = env->Object_CallMethodByName_Ref(callbackObj, FORM_HOST_INVOKE, nullptr, &callbackRet,
            reinterpret_cast<ani_object>(aniFormId))) != ANI_OK || callbackRet == nullptr) {
            HILOG_ERROR("[%{public}s]callMethod failed", __FUNCTION__);
            DeleteGlobalReference(env, callbackRef);
            continue;
        }
        ani_method method = nullptr;
        auto retObj = reinterpret_cast<ani_object>(callbackRet);
        if ((status = env->Class_FindMethod(cls, FORM_HOST_CHECKPROMISE,
            CHECK_PROMISE_SIGNATURE, &method)) != ANI_OK) {
            HILOG_ERROR("[%{public}s]findMethod failed", __FUNCTION__);
            DeleteGlobalReference(env, callbackRef);
            continue;
        }
        ani_boolean isPromise = ANI_FALSE;
        if ((status = env->Object_CallMethod_Boolean(callbackObj, method, &isPromise, retObj)) != ANI_OK) {
            HILOG_ERROR("[%{public}s]callMethod failed", __FUNCTION__);
            DeleteGlobalReference(env, callbackRef);
            continue;
        }
        if (!isPromise) {
            HILOG_INFO("result not promise");
            std::unique_ptr<AppExecFwk::Rect> item = std::make_unique<AppExecFwk::Rect>();
            bool ret = ConvertFunctionResult(env, retObj, *item);
            if (ret) {
                CallBackReturn(*item, dataParam, true);
                DeleteGlobalReference(env, callbackRef);
                break;
            }
            DeleteGlobalReference(env, callbackRef);
            continue;
        }
        // CallPromise settles dataParam synchronously via waitForCompletion
        CallPromise(env, cls, callbackObj, retObj, dataParam);
        DeleteGlobalReference(env, callbackRef);
        if (dataParam->result) {
            break;
        }
    }
    EndGetFormRectDispatch(env);
}

void EtsFormRouterProxyMgr::EndGetFormRectDispatch(ani_env *env)
{
    std::lock_guard<std::mutex> lock(registerGetFormRectProxyMutex_);
    getFormRectDispatchActive_ = false;
    for (auto &entry : getFormRectPendingDeleteRefs_) {
        DeleteGlobalReference(env, entry.second);
    }
    getFormRectPendingDeleteRefs_.clear();
}

void EtsFormRouterProxyMgr::CallPromise(ani_env *env, ani_class cls, ani_object callbackObj,
    ani_object retObj, LiveFormInterfaceParam *params)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    ani_status status = ANI_ERROR;
    ani_method method {};
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if ((status = env->Class_FindMethod(cls, FORM_HOST_CALLPROMISE, CALL_PROMISE_SIGNATURE, &method)) != ANI_OK) {
        HILOG_INFO("[%{public}s]findMethod failed", __FUNCTION__);
        Rect info;
        CallBackReturn(info, params, false);
        return;
    }
    if ((status = env->Object_CallMethod_Void(callbackObj, method, retObj)) != ANI_OK) {
        HILOG_INFO("[%{public}s]callMethod failed", __FUNCTION__);
        Rect info;
        CallBackReturn(info, params, false);
        return;
    }
}

bool EtsFormRouterProxyMgr::ConvertFunctionResult(ani_env *env, ani_object retObj, Rect &item)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return false;
    }
    if (retObj == nullptr) {
        HILOG_ERROR("The retObj is error");
        return false;
    }

    bool isItemValid = UnwrapFormRect(env, retObj, item);
    if (!isItemValid) {
        HILOG_ERROR("create form rect error");
        return false;
    }
    return true;
}

void EtsFormRouterProxyMgr::GetFormRectPromiseCallback(ani_env *env, ani_object aniObj, ani_object obj)
{
    HILOG_INFO("GetFormRectPromiseCallback Call");
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return;
    }
    std::unique_ptr<AppExecFwk::Rect> item = std::make_unique<AppExecFwk::Rect>();
    bool ret = ConvertFunctionResult(env, obj, *item);
    ani_long liveFormInterfaceParamLong = 0;
    ani_status status = ANI_ERROR;
    if ((status = env->Object_GetFieldByName_Long(aniObj, FORM_HOST_FORMRECT_LIVEFORMINTERFACEPARAM,
        &liveFormInterfaceParamLong)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]getField failed", __FUNCTION__);
        return;
    }
    auto dataParam = reinterpret_cast<LiveFormInterfaceParam *>(liveFormInterfaceParamLong);
    CallBackReturn(*item, dataParam, ret);
}


ErrCode EtsFormRouterProxyMgr::GetLiveFormStatus(std::unordered_map<std::string, std::string> &liveFormStatusMap)
{
    HILOG_INFO("GetLiveFormStatus Call");
    std::shared_ptr<LiveFormInterfaceParam> dataParam = std::make_shared<LiveFormInterfaceParam>();
    auto runner = AppExecFwk::EventRunner::GetMainEventRunner();
    if (runner == nullptr) {
        HILOG_ERROR("GetMainEventRunner returned nullptr");
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_ptr<AppExecFwk::EventHandler> mainHandler = std::make_shared<AppExecFwk::EventHandler>(runner);
    std::function<void()> executeFunc = [dataParam]() {
        EtsFormRouterProxyMgr::GetInstance()->GetLiveFormStatusInner(dataParam.get());
    };
    mainHandler->PostSyncTask(executeFunc, "EtsFormRouterProxyMgr::GetLiveFormStatus");

    bool result = false;
    {
        // Mirror the locked write in GetLiveFormStatusInner.
        std::lock_guard<std::mutex> lock(dataParam->mutex);
        result = dataParam->result;
        liveFormStatusMap = std::move(dataParam->liveFormStatusMap);
    }
    return result ? ERR_OK : ERR_APPEXECFWK_FORM_COMMON_CODE;
}

void EtsFormRouterProxyMgr::GetLiveFormStatusInner(LiveFormInterfaceParam *dataParam)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    if (dataParam == nullptr) {
        HILOG_ERROR("null dataParam");
        return;
    }
    // Defensive init: keep failure explicit in case the struct default ever changes.
    // Unlocked on purpose: the callback reference is created only later in this
    // function and the caller blocks on the sync post, so no concurrent access exists.
    dataParam->result = false;
    ani_env *env = nullptr;
    ani_ref callbackRef = nullptr;
    ani_status status = ANI_ERROR;
    {
        std::lock_guard<std::mutex> lock(registerGetLiveFormStatusMutex_);
        env = GetAniEnv();
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
            return;
        }
        if (getLiveFormStatusCallbackRef_ == nullptr) {
            HILOG_ERROR("[%{public}s]callback is null", __FUNCTION__);
            return;
        }
        if ((status = env->GlobalReference_Create(getLiveFormStatusCallbackRef_, &callbackRef)) != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Create status:%{public}d", __FUNCTION__, status);
            return;
        }
    }
    ani_class cls = nullptr;
    if ((status = env->FindClass(ETS_LIVE_FORM_STATUS_CALLBACK, &cls)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]findClass failed", __FUNCTION__);
        DeleteGlobalReference(env, callbackRef);
        return;
    }
    ani_object callbackObj = reinterpret_cast<ani_object>(callbackRef);
    ani_ref callResult = nullptr;
    if ((status = env->Object_CallMethodByName_Ref(callbackObj, FORM_HOST_INVOKE, nullptr, &callResult)) != ANI_OK ||
        callResult == nullptr) {
        HILOG_ERROR("[%{public}s]callMethod failed", __FUNCTION__);
        DeleteGlobalReference(env, callbackRef);
        return;
    }

    HILOG_INFO("parse result");
    std::unordered_map<std::string, std::string> liveFormStatusMap;
    bool ret = ParseRecordString(env, reinterpret_cast<ani_object>(callResult), liveFormStatusMap);
    DeleteGlobalReference(env, callbackRef);
    std::lock_guard<std::mutex> lock(dataParam->mutex);
    dataParam->result = ret;
    dataParam->liveFormStatusMap = std::move(liveFormStatusMap);
}

ErrCode EtsFormRouterProxyMgr::RequestOverflow(const int64_t formId, const AppExecFwk::OverflowInfo &overflowInfo,
    bool isOverflow)
{
    HILOG_INFO("RequestOverflow Call");
    LiveFormInterfaceParam* dataParam = new (std::nothrow) LiveFormInterfaceParam {
        .formId = std::to_string(formId),
        .overflowInfo = overflowInfo,
        .isOverflow = isOverflow
    };
    if (dataParam == nullptr) {
        HILOG_ERROR("[%{public}s]Failed to new dataParam,formId:%{public}" PRId64 ".", __FUNCTION__, formId);
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_ptr<AppExecFwk::EventHandler> mainHandler =
        std::make_shared<AppExecFwk::EventHandler>(AppExecFwk::EventRunner::GetMainEventRunner());
    std::function<void()> executeFunc = [dataParam]() {
        EtsFormRouterProxyMgr::GetInstance()->RequestOverflowInner(dataParam);
    };
    mainHandler->PostSyncTask(executeFunc, "EtsFormRouterProxyMgr::RequestOverflow");
    HILOG_INFO("call RequestOverflow end,result:%{public}d", dataParam->result);
    bool result = dataParam->result;
    delete dataParam;
    return result ? ERR_OK : ERR_APPEXECFWK_FORM_COMMON_CODE;
}


void EtsFormRouterProxyMgr::RequestOverflowInner(LiveFormInterfaceParam* dataParam)
{
    HILOG_INFO("RequestOverflowInner Call");
    ani_env *env = GetAniEnv();
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is null", __FUNCTION__);
        return;
    }
    ani_size nr_refs = REFERENCES_MAX_NUMBER + REFERENCES_PER_OVERFLOW_INFO;
    env->CreateLocalScope(nr_refs);
    ani_object object = CreateAniObject(env, ETS_OVERFLOWREQUEST_NAME);
    SetPropertyStringByName(env, object, FORM_HOST_FORMINFO_FORMID, dataParam->formId);
    SetPropertyBoolByNameValue(env, object, FORM_HOST_OVERFLOWREQUEST_ISOVERFLOW, dataParam->isOverflow);
    SetPropertyByName(env, object, FORM_HOST_OVERFLOWREQUEST_OVERFLOWINFO,
        CreateFormOverflowInfo(env, dataParam->overflowInfo));
    ani_object call;
    {
        std::lock_guard<std::mutex> lock(registerOverflowProxyMutex_);
        call = reinterpret_cast<ani_object>(overflowRegisterCallback_);
        if (call == nullptr) {
            HILOG_ERROR("[%{public}s]call is null", __FUNCTION__);
            env->DestroyLocalScope();
            return;
        }
    }
    bool bRet = Callback(env, call, object, CLASSNAME_CALLBACK_WRAPPER);
    if (!bRet) {
        HILOG_ERROR("[%{public}s]Callback failed", __FUNCTION__);
        dataParam->result = false;
        env->DestroyLocalScope();
        return;
    }
    dataParam->result = true;
    env->DestroyLocalScope();
}

ani_object EtsFormRouterProxyMgr::CreateFormOverflowInfo(ani_env *env, AppExecFwk::OverflowInfo &overflowInfo)
{
    HILOG_INFO("CreateFormOverflowInfo Call");
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is null", __FUNCTION__);
        return nullptr;
    }
    // Objects are created in the caller's local scope: an inner scope would
    // leave the returned reference dangling after DestroyLocalScope.
    ani_object area = CreateAniObject(env, ETS_RECT_NAME);
    if (area == nullptr) {
        HILOG_ERROR("[%{public}s]CreateAniObject area failed", __FUNCTION__);
        return nullptr; // No DestroyLocalScope here: the scope is owned by RequestOverflowInner.
    }
    SetPropertyDoubleByName(env, area, FORM_HOST_RECT_LEFT, overflowInfo.area.left);
    SetPropertyDoubleByName(env, area, FORM_HOST_RECT_TOP, overflowInfo.area.top);
    SetPropertyDoubleByName(env, area, FORM_HOST_RECT_WIDTH, overflowInfo.area.width);
    SetPropertyDoubleByName(env, area, FORM_HOST_RECT_HEIGHT, overflowInfo.area.height);

    ani_object object = CreateAniObject(env, ETS_OVERFLOWINFO_NAME);
    if (object == nullptr) {
        HILOG_ERROR("[%{public}s]CreateAniObject object failed", __FUNCTION__);
        return nullptr; // Same as above; area is released by the caller's scope.
    }
    SetPropertyByName(env, object, FORM_HOST_OVERFLOWINFO_AREA, area);
    SetPropertyIntByName(env, object, FORM_HOST_OVERFLOWINFO_DURATION, overflowInfo.duration);
    SetPropertyBoolByName(env, object, FORM_HOST_OVERFLOWINFO_USEDEFAULTANIMATION, overflowInfo.useDefaultAnimation);
    return object;
}

void EtsFormRouterProxyMgr::RegisterOverflowListener(ani_vm* ani_vm, ani_object callback)
{
    std::lock_guard<std::mutex> lock(registerOverflowProxyMutex_);
    HILOG_INFO("RegisterOverflowListener Call");
    if (ani_vm == nullptr) {
        HILOG_ERROR("[%{public}s]ani_vm is null", __FUNCTION__);
        return;
    }
    ani_env *env = nullptr;
    ani_status status = ANI_ERROR;
    if ((status = ani_vm->GetEnv(ANI_VERSION_1, &env)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GetEnv failed status:%{public}d", __FUNCTION__, status);
        return;
    }
    if (callback == nullptr) {
        HILOG_ERROR("[%{public}s]Invalid callback reference", __FUNCTION__);
        return;
    }
    if (overflowRegisterCallback_ != nullptr) {
        if ((status = env->GlobalReference_Delete(overflowRegisterCallback_)) != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Delete status:%{public}d", __FUNCTION__, status);
            return;
        }
        overflowRegisterCallback_ = nullptr;
    }
    if ((status = env->GlobalReference_Create(callback, &overflowRegisterCallback_)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GlobalReference_Create status:%{public}d", __FUNCTION__, status);
        return;
    }
    SetAniVM(ani_vm);
}

void EtsFormRouterProxyMgr::UnregisterOverflowListener()
{
    std::lock_guard<std::mutex> lock(registerOverflowProxyMutex_);
    HILOG_INFO("UnregisterOverflowListener Call");
    ani_env *env = GetAniEnv();
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is null", __FUNCTION__);
        return;
    }
    if (overflowRegisterCallback_ != nullptr) {
        if (!DeleteGlobalReference(env, overflowRegisterCallback_)) {
            return;
        }
    }
    SetAniVM(nullptr);
}

// Reads the wrapperId field from the callback wrapper; returns 0 on failure.
ani_long EtsFormRouterProxyMgr::GetWrapperId(ani_env *env, ani_object callback)
{
    ani_class cls = nullptr;
    if (env->FindClass(ETS_FORM_RECT_INFO_CALLBACK, &cls) != ANI_OK) {
        HILOG_ERROR("[%{public}s]findClass failed", __FUNCTION__);
        return 0;
    }
    ani_field wrapperIdField = nullptr;
    if (env->Class_FindField(cls, FORM_HOST_WRAPPER_ID, &wrapperIdField) != ANI_OK) {
        HILOG_ERROR("[%{public}s]findField failed", __FUNCTION__);
        return 0;
    }
    ani_long wrapperId = 0;
    if (env->Object_GetField_Long(callback, wrapperIdField, &wrapperId) != ANI_OK) {
        HILOG_ERROR("[%{public}s]getField failed", __FUNCTION__);
        return 0;
    }
    return wrapperId;
}

// Replace for a duplicate wrapperId (normally unreachable: the ets layer dedups).
// Creates the new ref first so a failure leaves the old entry intact.
bool EtsFormRouterProxyMgr::ReplaceGetFormRectCallbackRef(ani_env *env,
    std::pair<int64_t, ani_ref> &entry, ani_object callback)
{
    ani_status status = ANI_ERROR;
    ani_ref newRef = nullptr;
    if ((status = env->GlobalReference_Create(callback, &newRef)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GlobalReference_Create status:%{public}d", __FUNCTION__, status);
        return false;
    }
    if (entry.second != nullptr) {
        if (getFormRectDispatchActive_) {
            getFormRectPendingDeleteRefs_.push_back(entry);
        } else if ((status = env->GlobalReference_Delete(entry.second)) != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Delete status:%{public}d", __FUNCTION__, status);
            DeleteGlobalReference(env, newRef);
            return false;
        }
    }
    entry.second = newRef;
    return true;
}

void EtsFormRouterProxyMgr::RegisterGetFormRectListener(ani_vm* ani_vm, ani_object callback)
{
    std::lock_guard<std::mutex> lock(registerGetFormRectProxyMutex_);
    HILOG_INFO("RegisterGetFormRectListener Call");
    if (ani_vm == nullptr) {
        HILOG_ERROR("[%{public}s]ani_vm is null", __FUNCTION__);
        return;
    }
    ani_env *env = nullptr;
    ani_status status = ANI_ERROR;
    if ((status = ani_vm->GetEnv(ANI_VERSION_1, &env)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GetEnv failed status:%{public}d", __FUNCTION__, status);
        return;
    }
    if (callback == nullptr) {
        HILOG_ERROR("[%{public}s]Invalid callback reference", __FUNCTION__);
        return;
    }
    ani_long wrapperId = GetWrapperId(env, callback);
    if (wrapperId == 0) {
        return;
    }
    for (auto &entry : getFormRectCallbackRefs_) {
        if (entry.first == wrapperId) {
            if (!ReplaceGetFormRectCallbackRef(env, entry, callback)) {
                return;
            }
            SetAniVM(ani_vm);
            return;
        }
    }
    ani_ref callbackRef = nullptr;
    if ((status = env->GlobalReference_Create(callback, &callbackRef)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GlobalReference_Create status:%{public}d", __FUNCTION__, status);
        return;
    }
    getFormRectCallbackRefs_.push_back({wrapperId, callbackRef});
    SetAniVM(ani_vm);
}

bool EtsFormRouterProxyMgr::RemoveGetFormRectListener(ani_env *env, ani_object callback)
{
    std::lock_guard<std::mutex> lock(registerGetFormRectProxyMutex_);
    HILOG_INFO("RemoveGetFormRectListener Call");
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is null", __FUNCTION__);
        return false;
    }
    if (callback == nullptr) {
        HILOG_ERROR("[%{public}s]Invalid callback reference", __FUNCTION__);
        return false;
    }
    ani_long wrapperId = GetWrapperId(env, callback);
    if (wrapperId == 0) {
        return false;
    }
    for (auto iter = getFormRectCallbackRefs_.begin(); iter != getFormRectCallbackRefs_.end(); ++iter) {
        if (iter->first == wrapperId) {
            if (getFormRectDispatchActive_) {
                getFormRectPendingDeleteRefs_.push_back(*iter);
            } else if (iter->second != nullptr) {
                DeleteGlobalReference(env, iter->second);
            }
            getFormRectCallbackRefs_.erase(iter);
            HILOG_INFO("Listener removed");
            return true;
        }
    }
    return false;
}

bool EtsFormRouterProxyMgr::HasGetFormRectListener()
{
    std::lock_guard<std::mutex> lock(registerGetFormRectProxyMutex_);
    return !getFormRectCallbackRefs_.empty();
}

void EtsFormRouterProxyMgr::UnregisterGetFormRectListener()
{
    std::lock_guard<std::mutex> lock(registerGetFormRectProxyMutex_);
    HILOG_INFO("UnregisterGetFormRectListener Call");
    ani_env *env = GetAniEnv();
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is null", __FUNCTION__);
        return;
    }
    if (getFormRectDispatchActive_) {
        // keep snapshot refs alive until the in-flight dispatch drains
        getFormRectPendingDeleteRefs_.insert(getFormRectPendingDeleteRefs_.end(),
            getFormRectCallbackRefs_.begin(), getFormRectCallbackRefs_.end());
    } else {
        for (auto &entry : getFormRectCallbackRefs_) {
            // Keep draining on failure: a half-cleared table would leave dangling handles for the next dispatch.
            if (entry.second != nullptr && !DeleteGlobalReference(env, entry.second)) {
                HILOG_ERROR("DeleteGlobalReference failed,keep going");
            }
        }
    }
    getFormRectCallbackRefs_.clear();
    SetAniVM(nullptr);
}

void EtsFormRouterProxyMgr::RegisterChangeSceneAnimationStateListener(ani_vm* ani_vm, ani_object callback)
{
    std::lock_guard<std::mutex> lock(registerChangeSceneAnimationStateProxyMutex_);
    HILOG_INFO("RegisterChangeSceneAnimationStateListener Call");
    if (ani_vm == nullptr) {
        HILOG_ERROR("[%{public}s]ani_vm is null", __FUNCTION__);
        return;
    }
    ani_env *env = nullptr;
    ani_status status = ANI_ERROR;
    if ((status = ani_vm->GetEnv(ANI_VERSION_1, &env)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GetEnv failed status:%{public}d", __FUNCTION__, status);
        return;
    }
    if (callback == nullptr) {
        HILOG_ERROR("[%{public}s]Invalid callback reference", __FUNCTION__);
        return;
    }
    if (changeSceneAnimationStateRigisterCallback_ != nullptr) {
        if (!DeleteGlobalReference(env, changeSceneAnimationStateRigisterCallback_)) {
            return;
        }
    }
    if ((status = env->GlobalReference_Create(callback, &changeSceneAnimationStateRigisterCallback_)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GlobalReference_Create status:%{public}d", __FUNCTION__, status);
        return;
    }
    SetAniVM(ani_vm);
}

void EtsFormRouterProxyMgr::UnregisterChangeSceneAnimationStateListener()
{
    std::lock_guard<std::mutex> lock(registerChangeSceneAnimationStateProxyMutex_);
    HILOG_INFO("UnregisterChangeSceneAnimationStateListener Call");
    ani_env *env = GetAniEnv();
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is null", __FUNCTION__);
        return;
    }
    if (changeSceneAnimationStateRigisterCallback_ != nullptr) {
        if (!DeleteGlobalReference(env, changeSceneAnimationStateRigisterCallback_)) {
            return;
        }
    }
    SetAniVM(nullptr);
}

void EtsFormRouterProxyMgr::RegisterGetLiveFormStatusListener(ani_vm* ani_vm, ani_object callback)
{
    HILOG_INFO("RegisterGetLiveFormStatusListener Call");
    if (ani_vm == nullptr) {
        HILOG_ERROR("[%{public}s]ani_vm is null", __FUNCTION__);
        return;
    }
    ani_env *env = nullptr;
    ani_status status = ANI_ERROR;
    if ((status = ani_vm->GetEnv(ANI_VERSION_1, &env)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GetEnv failed status:%{public}d", __FUNCTION__, status);
        return;
    }
    if (callback == nullptr) {
        HILOG_ERROR("[%{public}s]Invalid callback reference", __FUNCTION__);
        return;
    }
    std::lock_guard<std::mutex> lock(registerGetLiveFormStatusMutex_);
    if (getLiveFormStatusCallbackRef_ != nullptr) {
        if ((status = env->GlobalReference_Delete(getLiveFormStatusCallbackRef_)) != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Delete status:%{public}d", __FUNCTION__, status);
            return;
        }
        getLiveFormStatusCallbackRef_ = nullptr;
    }
    if ((status = env->GlobalReference_Create(callback, &getLiveFormStatusCallbackRef_)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GlobalReference_Create status:%{public}d", __FUNCTION__, status);
        return;
    }
    SetAniVM(ani_vm);
}

void EtsFormRouterProxyMgr::UnregisterGetLiveFormStatusListener()
{
    HILOG_INFO("UnregisterGetLiveFormStatusListener Call");
    std::lock_guard<std::mutex> lock(registerGetLiveFormStatusMutex_);
    ani_env *env = GetAniEnv();
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is null", __FUNCTION__);
        return;
    }
    ani_status status = ANI_ERROR;
    if (getLiveFormStatusCallbackRef_ != nullptr) {
        if ((status = env->GlobalReference_Delete(getLiveFormStatusCallbackRef_)) != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Delete status:%{public}d", __FUNCTION__, status);
            return;
        }
        getLiveFormStatusCallbackRef_ = nullptr;
    }
    SetAniVM(nullptr);
}

void EtsFormRouterProxyMgr::SetAniVM(ani_vm* ani_vm)
{
    std::lock_guard<std::mutex> lock(aniVmMutex_);
    ani_vm_ = ani_vm;
}

ErrCode EtsFormRouterProxyMgr::TemplateFormDetailInfoChange(
    const std::vector<AppExecFwk::TemplateFormDetailInfo> &templateFormInfo)
{
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    std::shared_ptr<AppExecFwk::EventHandler> mainHandler =
        std::make_shared<AppExecFwk::EventHandler>(AppExecFwk::EventRunner::GetMainEventRunner());
    bool result = false;
    std::function<void()> executeFunc = [templateFormInfo, &result]() {
        result = EtsFormRouterProxyMgr::GetInstance()->TemplateFormDetailInfoChangeInner(templateFormInfo);
    };
    mainHandler->PostSyncTask(executeFunc, "EtsFormRouterProxyMgr::TemplateFormDetailInfoChange");
    HILOG_DEBUG("change successfully,result:%{public}d", result);
    return result ? ERR_OK : ERR_APPEXECFWK_TEMPLATE_FORM_IPC_CONNECTION_FAILED;
}

bool EtsFormRouterProxyMgr::TemplateFormDetailInfoChangeInner(
    const std::vector<AppExecFwk::TemplateFormDetailInfo> &templateFormInfo)
{
    HILOG_INFO("TemplateFormDetailInfoChangeInner Call");
    ani_env *env = nullptr;
    ani_ref callbackRef = nullptr;
    {
        std::lock_guard<std::mutex> lock(registerTemplateFormDetailInfoChangeMutex_);
        env = GetTemplateFormDetailInfoChangeEnv();
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is null", __FUNCTION__);
            return false;
        }
        if (templateFormDetailInfoChangeCallbackRef_ == nullptr) {
            HILOG_ERROR("[%{public}s]call is null", __FUNCTION__);
            return false;
        }
        ani_status status = env->GlobalReference_Create(templateFormDetailInfoChangeCallbackRef_, &callbackRef);
        if (status != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Create status:%{public}d", __FUNCTION__, status);
            return false;
        }
    }
    auto doCallback = [this, env, callbackRef, &templateFormInfo]() -> bool {
        ani_class cls = nullptr;
        ani_status status = ANI_ERROR;
        if ((status = env->FindClass(ETS_TEMPLATEFORMDETAILINFO_CALLBACK, &cls)) != ANI_OK) {
            HILOG_ERROR("[%{public}s]findClass failed", __FUNCTION__);
            return false;
        }
        ani_array templateFormInfoArray = nullptr;
        ani_ref aniRef;
        env->GetUndefined(&aniRef);
        if ((status = env->Array_New(templateFormInfo.size(),
            static_cast<ani_object>(aniRef), &templateFormInfoArray)) != ANI_OK) {
            HILOG_ERROR("Array_New failed %{public}d", static_cast<int>(status));
            return false;
        }
        if (!GetTemplateFormInfoArray(env, templateFormInfo, templateFormInfoArray)) {
            HILOG_ERROR("GetTemplateFormInfoArray failed");
            return false;
        }
        if ((status = env->Object_CallMethodByName_Void(static_cast<ani_object>(callbackRef),
            FORM_HOST_INVOKE, nullptr, reinterpret_cast<ani_object>(templateFormInfoArray))) != ANI_OK) {
            HILOG_ERROR("callMethod failed %{public}d", static_cast<int>(status));
            return false;
        }
        return true;
    };
    bool ret = doCallback();
    DeleteGlobalReference(env, callbackRef);
    return ret;
}

bool EtsFormRouterProxyMgr::GetTemplateFormInfoArray(ani_env *env,
    const std::vector<AppExecFwk::TemplateFormDetailInfo> &templateFormInfo,
    ani_array &templateFormInfoArray)
{
    for (size_t i = 0; i < templateFormInfo.size(); ++i) {
        const auto &info = templateFormInfo[i];
        ani_object object = CreateAniObject(env, ETS_TEMPLATEFORMDETAILINFO_NAME);
        if (object == nullptr) {
            HILOG_ERROR("[%{public}s]CreateAniObject failed at index %{public}zu", __FUNCTION__, i);
            return false;
        }
        SetPropertyStringByName(env, object, "bundleName", info.bundleName);
        SetPropertyStringByName(env, object, "moduleName", info.moduleName);
        SetPropertyStringByName(env, object, "abilityName", info.abilityName);
        SetPropertyStringByName(env, object, "formName", info.formName);
        SetPropertyStringByName(env, object, "dimension", std::to_string(info.dimension));
        SetPropertyStringByName(env, object, "detailId", info.detailId);
        SetPropertyStringByName(env, object, "displayName", info.displayName);
        SetPropertyStringByName(env, object, "description", info.description);
        ani_status status = ANI_ERROR;
        if ((status = env->Array_Set(templateFormInfoArray, i, object)) != ANI_OK) {
            HILOG_ERROR("Array_Set failed %{public}d", static_cast<int>(status));
            return false;
        }
    }
    return true;
}

void EtsFormRouterProxyMgr::RegisterTemplateFormDetailInfoChange(ani_vm* ani_vm, ani_object callback)
{
    std::lock_guard<std::mutex> lock(registerTemplateFormDetailInfoChangeMutex_);
    HILOG_INFO("RegisterTemplateFormDetailInfoChange Call");
    if (ani_vm == nullptr) {
        HILOG_ERROR("[%{public}s]ani_vm is null", __FUNCTION__);
        return;
    }
    ani_env *env = nullptr;
    ani_status status = ANI_ERROR;
    if ((status = ani_vm->GetEnv(ANI_VERSION_1, &env)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GetEnv failed status:%{public}d", __FUNCTION__, status);
        return;
    }
    if (callback == nullptr) {
        HILOG_ERROR("[%{public}s]Invalid callback reference", __FUNCTION__);
        return;
    }
    if (templateFormDetailInfoChangeCallbackRef_ != nullptr) {
        if ((status = env->GlobalReference_Delete(templateFormDetailInfoChangeCallbackRef_)) != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Delete status:%{public}d", __FUNCTION__, status);
            return;
        }
        templateFormDetailInfoChangeCallbackRef_ = nullptr;
    }
    if ((status = env->GlobalReference_Create(callback, &templateFormDetailInfoChangeCallbackRef_)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GlobalReference_Create status:%{public}d", __FUNCTION__, status);
        return;
    }
    SetTemplateFormDetailInfoChangeVM(ani_vm);
}

void EtsFormRouterProxyMgr::UnregisterTemplateFormDetailInfoChange()
{
    std::lock_guard<std::mutex> lock(registerTemplateFormDetailInfoChangeMutex_);
    HILOG_INFO("UnregisterTemplateFormDetailInfoChange Call");
    ani_env *env = GetTemplateFormDetailInfoChangeEnv();
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is null", __FUNCTION__);
        return;
    }
    ani_status status = ANI_ERROR;
    if (templateFormDetailInfoChangeCallbackRef_ != nullptr) {
        if ((status = env->GlobalReference_Delete(templateFormDetailInfoChangeCallbackRef_)) != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Delete status:%{public}d", __FUNCTION__, status);
            return;
        }
        templateFormDetailInfoChangeCallbackRef_ = nullptr;
    }
    SetTemplateFormDetailInfoChangeVM(nullptr);
}

ani_env *EtsFormRouterProxyMgr::GetTemplateFormDetailInfoChangeEnv()
{
    if (templateFormDetailInfoChangeVM_ == nullptr) {
        HILOG_ERROR("[%{public}s]ani_vm_ is null", __FUNCTION__);
        return nullptr;
    }
    ani_env *env = nullptr;
    ani_status status = ANI_ERROR;
    if ((status = templateFormDetailInfoChangeVM_->GetEnv(ANI_VERSION_1, &env)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GetEnv failed status:%{public}d", __FUNCTION__, status);
        return nullptr;
    }
    return env;
}

void EtsFormRouterProxyMgr::SetTemplateFormDetailInfoChangeVM(ani_vm* ani_vm)
{
    templateFormDetailInfoChangeVM_ = ani_vm;
}

class EtsFormStateCallbackClient : public FormStateCallbackInterface,
                                   public AppExecFwk::FormCallbackClient<AniEnvAdapter> {
public:
    using AcquireFormStateTask = std::function<void(int32_t, Want)>;
    explicit EtsFormStateCallbackClient(AniEnvAdapter adapter, AcquireFormStateTask &&task)
        : FormCallbackClient<AniEnvAdapter>(std::move(adapter)),
          task_(std::move(task))
    {}

    virtual ~EtsFormStateCallbackClient() = default;

    void ProcessAcquireState(FormState state) override
    {
        int32_t stateValue = static_cast<int32_t>(state);
        if (!PostTask([this, stateValue]() {
                // Read want_ on the main/VM thread (same thread as SetWant).
                InvokeWith(stateValue, want_);
            })) {
            HILOG_ERROR("post acquireFormState callback failed");
        }
    }

    void SetWant(const Want &want)
    {
        want_ = want;
    }


private:
    Want want_;
    AcquireFormStateTask task_;
    void InvokeWith(const int32_t state, const Want &want);
};

void EtsFormStateCallbackClient::InvokeWith(const int32_t state, const Want &want)
{
    task_(state, want);
}

class EtsShareFormCallBackClient : public ShareFormCallBack,
                                public AppExecFwk::FormCallbackClient<AniEnvAdapter> {
public:
    using ShareFormTask = std::function<void(int32_t)>;
    explicit EtsShareFormCallBackClient(AniEnvAdapter adapter, ShareFormTask &&task)
        : FormCallbackClient<AniEnvAdapter>(std::move(adapter)),
          task_(std::move(task))
    {}

    virtual ~EtsShareFormCallBackClient() = default;

    void ProcessShareFormResponse(int32_t result) override
    {
        if (!PostTask([this, result]() {
                InvokeWith(result);
            })) {
            HILOG_ERROR("post shareForm callback failed");
        }
    }


private:
    ShareFormTask task_;
    void InvokeWith(const int32_t result);
};

void EtsShareFormCallBackClient::InvokeWith(const int32_t result)
{
    task_(result);
}

class EtsFormDataCallbackClient : public FormDataCallbackInterface,
                                 public AppExecFwk::FormCallbackClient<AniEnvAdapter> {
public:
    using AcquireFormDataTask = std::function<void(AAFwk::WantParams data)>;
    explicit EtsFormDataCallbackClient(AniEnvAdapter adapter, AcquireFormDataTask &&task)
        : FormCallbackClient<AniEnvAdapter>(std::move(adapter)),
          task_(std::move(task))
    {}

    virtual ~EtsFormDataCallbackClient() = default;

    void ProcessAcquireFormData(AAFwk::WantParams data) override
    {
        if (!PostTask([this, data = std::move(data)]() mutable {
                InvokeWith(std::move(data));
            })) {
            HILOG_ERROR("post acquireFormData callback failed");
        }
    }


private:
    AcquireFormDataTask task_;
    void InvokeWith(AAFwk::WantParams data);
};

void EtsFormDataCallbackClient::InvokeWith(AAFwk::WantParams data)
{
    task_(std::move(data));
}

bool InnerAcquireFormState(ani_env *env, ani_ref callbackRef, int32_t state, Want want)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return false;
    }
    auto callbackObject = static_cast<ani_object>(callbackRef);
    ani_object formStateInfoObject = CreateFormStateInfo(env, state, want);
    if (formStateInfoObject == nullptr) {
        HILOG_ERROR("Cannot create formState object with params");
        InvokeAsyncWithBusinessError(env, callbackObject,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE), nullptr);
        return false;
    }

    ani_object errorEts = EtsErrorUtil::CreateError(env, AbilityErrorCode::ERROR_OK);
    auto res = InvokeAsyncCallback(env, callbackObject, errorEts, formStateInfoObject);
    if (!res) {
        HILOG_ERROR("[%{public}s]Cannot call callback", __FUNCTION__);
        return false;
    }
    return true;
}

void AcquireFormState([[maybe_unused]] ani_env *env, ani_object wantObject, ani_object aniCallback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    CheckIfRefValidOrThrow(env, aniCallback);
    ani_ref acquireFormStateCallback = nullptr;
    if (env->GlobalReference_Create(aniCallback, &acquireFormStateCallback) != ANI_OK) {
        InvokeAsyncWithBusinessError(env, aniCallback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE), nullptr);
        return;
    }

    Want want;
    bool result = UnwrapWant(env, wantObject, want);
    if (!result) {
        HILOG_ERROR("Fail want parse");
        InvokeAsyncWithBusinessError(env, aniCallback, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM),
            nullptr);
        DeleteGlobalReference(env, acquireFormStateCallback);
        return;
    }

    ani_vm *vm = nullptr;
    auto stat = env->GetVM(&vm);
    if (stat != ANI_OK || vm == nullptr) {
        HILOG_ERROR("[%{public}s]Cannot get vm", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, aniCallback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE), nullptr);
        DeleteGlobalReference(env, acquireFormStateCallback);
        return;
    }

    auto grefOnceFlag = std::make_shared<std::once_flag>();
    EtsFormStateCallbackClient::AcquireFormStateTask task(
        [vm, callbackRef = acquireFormStateCallback, createEnv = env,
            grefOnceFlag](int32_t state, Want want) mutable -> void {
            ani_env *env = GetEnvFromVm(vm);
            if (env == nullptr) {
                HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
                std::call_once(*grefOnceFlag, [&]() { DeleteGlobalReference(createEnv, callbackRef); });
                return;
            }
            if (callbackRef == nullptr) {
                HILOG_ERROR("[%{public}s]callback is nullptr", __FUNCTION__);
                PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE));
                return;
            }

            // The task body has no native method frame, so local references created
            // inside InnerAcquireFormState are not released automatically.
            ani_size nrRefs = REFERENCES_MAX_NUMBER;
            if (env->CreateLocalScope(nrRefs) != ANI_OK) {
                HILOG_ERROR("[%{public}s]CreateLocalScope failed", __FUNCTION__);
                std::call_once(*grefOnceFlag, [&]() { DeleteGlobalReference(env, callbackRef); });
                return;
            }
            bool result = InnerAcquireFormState(env, callbackRef, state, want);
            if (!result) {
                HILOG_ERROR("[%{public}s]Cannot call callback", __FUNCTION__);
                env->DestroyLocalScope();
                std::call_once(*grefOnceFlag, [&]() { DeleteGlobalReference(env, callbackRef); });
                PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE));
                return;
            }
            env->DestroyLocalScope();

            std::call_once(*grefOnceFlag, [&]() {
                if (!DeleteGlobalReference(env, callbackRef)) {
                    PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE));
                }
            });
        });
    auto callback = std::make_shared<EtsFormStateCallbackClient>(AniEnvAdapter(vm), std::move(task));
    FormHostClient::GetInstance()->AddFormState(callback, want);
    FormStateInfo stateInfo;
    auto resultFromFormMgr = FormMgr::GetInstance().AcquireFormState(want, FormHostClient::GetInstance(), stateInfo);
    callback->SetWant(stateInfo.want);
    if (resultFromFormMgr != ERR_OK) {
        HILOG_ERROR("Cannot get state info from system");
        FormHostClient::GetInstance()->RemoveFormState(want);
        InvokeAsyncWithBusinessError(env, aniCallback, static_cast<int32_t>(resultFromFormMgr), nullptr);
        std::call_once(*grefOnceFlag, [&]() { DeleteGlobalReference(env, acquireFormStateCallback); });
        return;
    }

    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void InnerAcquireFormData(ani_vm* vm, ani_ref callBackGlobRef, AAFwk::WantParams data)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    ani_env *env = GetEnvFromVm(vm);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return;
    }
    if (callBackGlobRef == nullptr) {
        HILOG_ERROR("[%{public}s]callback is nullptr", __FUNCTION__);
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE));
        return;
    }
    ani_fn_object callbackFunc = reinterpret_cast<ani_fn_object>(static_cast<ani_object>(callBackGlobRef));
    if (callbackFunc == nullptr) {
        HILOG_ERROR("[%{public}s]callbackFunc is nullptr", __FUNCTION__);
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE));
        return;
    }
    ani_object etsErrorCode = EtsErrorUtil::CreateError(env, AbilityErrorCode::ERROR_OK);
    if (etsErrorCode == nullptr) {
        HILOG_ERROR("error code is nullptr");
        if (!DeleteGlobalReference(env, callBackGlobRef)) {
            PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE));
        }
        return;
    }
    ani_object recordObj = NewRecordClass(env);
    if (recordObj == nullptr) {
        HILOG_ERROR("recordObj is nullptr");
        env->Reference_Delete(etsErrorCode);
        if (!DeleteGlobalReference(env, callBackGlobRef)) {
            PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE));
        }
        return;
    }
    ani_ref formDataWrapped = OHOS::AppExecFwk::WrapWantParams(env, data);
    ani_object formDataObject = static_cast<ani_object>(formDataWrapped);
    std::string keyFormData = "formData";
    SetRecordKeyValue(env, recordObj, keyFormData, formDataObject);
    InvokeAsyncCallback(env, callbackFunc, etsErrorCode, recordObj);
    env->Reference_Delete(formDataWrapped);
    env->Reference_Delete(recordObj);
    env->Reference_Delete(etsErrorCode);
    if (!DeleteGlobalReference(env, callBackGlobRef)) {
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE));
        return;
    }
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

ErrCode StartAcquireFormDataRequest(ani_vm *vm, ani_ref callbackRef, int64_t formId, int64_t requestCode)
{
    EtsFormDataCallbackClient::AcquireFormDataTask task = [vm, callbackRef](AAFwk::WantParams data) {
        InnerAcquireFormData(vm, callbackRef, data);
    };
    auto acquireFormCallback = std::make_shared<EtsFormDataCallbackClient>(AniEnvAdapter(vm), std::move(task));
    auto formHostClient = FormHostClient::GetInstance();
    formHostClient->AddAcqiureFormDataCallback(acquireFormCallback, requestCode);
    AAFwk::WantParams formData;
    ErrCode ret = FormMgr::GetInstance().AcquireFormData(formId, requestCode, formHostClient, formData);
    if (ret != ERR_OK) {
        HILOG_ERROR("AcquireFormData failed,ret:%{public}d", ret);
        formHostClient->RemoveAcquireDataCallback(requestCode);
    }
    return ret;
}

void AcquireFormData([[maybe_unused]] ani_env *env, ani_string formId, ani_object callback)
{
#ifndef WATCH_API_DISABLE
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    CheckIfRefValidOrThrow(env, callback);
    ani_ref receiveDataForResultCallback_ = nullptr;
    if (env->GlobalReference_Create(callback, &receiveDataForResultCallback_) != ANI_OK) {
        InvokeAsyncWithBusinessError(env, callback, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE), nullptr);
        return;
    }

    if (IsRefUndefined(env, formId)) {
        InvokeAsyncWithBusinessError(env, callback, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        DeleteGlobalReference(env, receiveDataForResultCallback_);
        return;
    }

    int64_t formIdNum = FormIdAniStrtoInt64(env, formId);
    if (formIdNum == INVALID_FORMID) {
        InvokeAsyncWithBusinessError(env, callback, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_FORM_ID), nullptr);
        DeleteGlobalReference(env, receiveDataForResultCallback_);
        return;
    }

    int64_t requestCode = SystemTimeMillis();
    ani_vm* vm;
    auto stat = env->GetVM(&vm);
    if (stat != ANI_OK || vm == nullptr) {
        HILOG_ERROR("[%{public}s]Cannot get vm", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE), nullptr);
        DeleteGlobalReference(env, receiveDataForResultCallback_);
        return;
    }

    ErrCode ret = StartAcquireFormDataRequest(vm, receiveDataForResultCallback_, formIdNum, requestCode);
    if (ret != ERR_OK) {
        HILOG_ERROR("Fail error code:%{public}d", ret);
        InvokeAsyncWithBusinessError(env, callback, ret, nullptr);
        DeleteGlobalReference(env, receiveDataForResultCallback_);
        return;
    }

    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
#else
    return;
#endif
}

void InnerShareForm(ani_vm* vm, ani_ref callBackGlobRef, int32_t code)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    ani_env *env = nullptr;
    env = GetEnvFromVm(vm);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return;
    }
    if (callBackGlobRef == nullptr) {
        HILOG_ERROR("[%{public}s]callback is nullptr", __FUNCTION__);
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE));
        return;
    }

    ani_object callbackObj = static_cast<ani_object>(callBackGlobRef);
    ani_fn_object callbackFunc = reinterpret_cast<ani_fn_object>(callbackObj);
    if (callbackFunc == nullptr) {
        HILOG_ERROR("[%{public}s]callbackFunc is nullptr", __FUNCTION__);
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE));
        return;
    }

    InvokeAsyncWithBusinessError(env, callbackFunc, code, nullptr);
    ani_status status = ANI_OK;
    if ((status = env->GlobalReference_Delete(callBackGlobRef)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GlobalReference_Delete failed status:%{public}d", __FUNCTION__, status);
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE));
        return;
    }

    callBackGlobRef = nullptr;
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void ShareForm([[maybe_unused]] ani_env *env, ani_string formId, ani_string deviceId, ani_object callback)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.Host.shareForm", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    CheckIfRefValidOrThrow(env, callback);
    ani_ref receiveDataForResultCallback_ = nullptr;
    if (env->GlobalReference_Create(callback, &receiveDataForResultCallback_) != ANI_OK) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE), nullptr);
        return;
    }

    if (IsRefUndefined(env, formId)) {
        InvokeAsyncWithBusinessError(env, callback, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        DeleteGlobalReference(env, receiveDataForResultCallback_);
        return;
    }

    if (IsRefUndefined(env, deviceId)) {
        InvokeAsyncWithBusinessError(env, callback, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        DeleteGlobalReference(env, receiveDataForResultCallback_);
        return;
    }

    int64_t formIdNum = FormIdAniStrtoInt64(env, formId);
    if (formIdNum == INVALID_FORMID) {
        InvokeAsyncWithBusinessError(env, callback, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_FORM_ID), nullptr);
        DeleteGlobalReference(env, receiveDataForResultCallback_);
        return;
    }

    std::string stdDeviceId = AniStringToStdString(env, static_cast<ani_string>(deviceId));
    if (stdDeviceId.empty()) {
        HILOG_ERROR("deviceId ANIUtils_ANIStringToStdString failed");
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        DeleteGlobalReference(env, receiveDataForResultCallback_);
        return;
    }

    ani_vm* vm;
    auto stat = env->GetVM(&vm);
    if (stat != ANI_OK || vm == nullptr) {
        HILOG_ERROR("[%{public}s]Cannot get vm", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE), nullptr);
        DeleteGlobalReference(env, receiveDataForResultCallback_);
        return;
    }

    EtsShareFormCallBackClient::ShareFormTask task = [vm, receiveDataForResultCallback_](int32_t code) {
        InnerShareForm(vm, receiveDataForResultCallback_, code);
    };

    auto shareFormCallback = std::make_shared<EtsShareFormCallBackClient>(AniEnvAdapter(vm), std::move(task));
    int64_t requestCode = SystemTimeMillis();
    FormHostClient::GetInstance()->AddShareFormCallback(shareFormCallback, requestCode);
    auto ret = FormMgr::GetInstance().ShareForm(formIdNum, stdDeviceId, FormHostClient::GetInstance(), requestCode);
    if (ret != ERR_OK) {
        HILOG_ERROR("ShareForm failed,error code:%{public}d", ret);
        FormHostClient::GetInstance()->RemoveShareFormCallback(requestCode);
        InvokeAsyncWithBusinessError(env, callback, ret, nullptr);
        DeleteGlobalReference(env, receiveDataForResultCallback_);
        return;
    }

    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void AddForm([[maybe_unused]] ani_env *env, ani_object wantObject, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    Want want;
    bool result = UnwrapWant(env, wantObject, want);
    if (!result) {
        HILOG_ERROR("want parsing error");
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    RunningFormInfo runningFormInfo;
    AniEntryFlow::SyncCallback(env, callback,
        [&want, &runningFormInfo]() {
            auto r = FormMgr::GetInstance().CreateForm(want, runningFormInfo);
            if (r != ERR_OK) {
                HILOG_ERROR("AddForm failed, error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        },
        [&runningFormInfo](ani_env *env) -> ani_object {
            ani_object obj = CreateAniObject(env, RUNNING_FORM_INFO_INNER_CLASS_NAME);
            if (obj == nullptr || IsRefUndefined(env, obj)) {
                return nullptr;
            }
            SetRunningFormInfoFields(env, obj, runningFormInfo);
            return obj;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void DeleteForm([[maybe_unused]] ani_env *env, ani_string formId, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, formId)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    int64_t formIdNum = FormIdAniStrtoInt64(env, formId);
    if (formIdNum == INVALID_FORMID) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_FORM_ID), nullptr);
        return;
    }

    AniEntryFlow::SyncCallback(env, callback,
        [formIdNum]() {
            auto r = FormMgr::GetInstance().DeleteForm(formIdNum, FormHostClient::GetInstance());
            if (r != ERR_OK) {
                HILOG_ERROR("DeleteForm failed, error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void DeleteInvalidForms([[maybe_unused]] ani_env *env, ani_object arrayObj, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, arrayObj)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    ani_size arrayLength = 0;
    if (env->Array_GetLength(reinterpret_cast<ani_array>(arrayObj), &arrayLength) != ANI_OK ||
        arrayLength > Constants::MAX_FORM_IDS_SIZE) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    std::vector<int64_t> formIds;
    if (!FormAniUtil::ConvertStringArrayToInt64Vector(env, arrayObj, formIds)) {
        HILOG_ERROR("[%{public}s]ConvertStringArrayToInt64Vector failed", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    int32_t num = 0;
    AniEntryFlow::SyncCallback(env, callback,
        [&formIds, &num]() {
            auto r = FormMgr::GetInstance().DeleteInvalidForms(formIds, FormHostClient::GetInstance(), num);
            if (r != ERR_OK) {
                HILOG_ERROR("DeleteInvalidForm failed error code : %{public}d", static_cast<int32_t>(r));
            }
            return r;
        },
        [&num](ani_env *env) -> ani_object {
            return CreateInt(env, num);
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void GetFormsInfoByFilter([[maybe_unused]] ani_env *env, ani_object filterObj, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    AppExecFwk::FormInfoFilter filter;
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (!FormAniUtil::GetStringProperty(env, filterObj, "bundleName", filter.bundleName)) {
        HILOG_ERROR("[%{public}s]Cannot get bundle name from filter", __FUNCTION__);
    }

    if (!FormAniUtil::GetStringProperty(env, filterObj, "moduleName", filter.moduleName)) {
        HILOG_ERROR("[%{public}s]Cannot get bundle name from filter", __FUNCTION__);
    }

    ani_array supportDimensionAni = nullptr;
    if (env->Object_GetPropertyByName_Ref(filterObj, "supportedDimensions",
        reinterpret_cast<ani_ref*>(&supportDimensionAni)) != ANI_OK) {
        HILOG_ERROR("Cannot get support Dimension Ani");
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    ani_boolean isUndefined = true;
    if (env->Reference_IsUndefined(supportDimensionAni, &isUndefined) != ANI_OK) {
        HILOG_ERROR("Reference_IsUndefined failed");
    }

    if (!isUndefined) {
        if (!AniParseIntArray(env, supportDimensionAni, filter.supportDimensions)) {
            HILOG_ERROR("Cannot parse supportedDimensions");
            InvokeAsyncWithBusinessError(env, callback,
                static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
            return;
        }
        if (VectorHasNegativeValue(filter.supportDimensions)) {
            HILOG_ERROR("Dimensions value should not be negative");
            InvokeAsyncWithBusinessError(env, callback,
                static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
            return;
        }
    }

    ani_array supportedShapes = nullptr;
    if (env->Object_GetPropertyByName_Ref(filterObj, "supportedShapes",
        reinterpret_cast<ani_ref*>(&supportedShapes)) != ANI_OK) {
        HILOG_ERROR("Cannot get supportedShapes");
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    isUndefined = true;
    if (env->Reference_IsUndefined(supportedShapes, &isUndefined) != ANI_OK) {
        HILOG_ERROR("Reference_IsUndefined failed,status");
    }

    if (!isUndefined) {
        if (!AniParseIntArray(env, supportedShapes, filter.supportShapes)) {
            HILOG_ERROR("Cannot parse supportedShapes");
            InvokeAsyncWithBusinessError(env, callback,
                static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
            return;
        }
        if (VectorHasNegativeValue(filter.supportShapes)) {
            HILOG_ERROR("Shapes value should not be negative");
            InvokeAsyncWithBusinessError(env, callback,
                static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
            return;
        }
    }

    std::vector<FormInfo> formInfos;
    auto ret = FormMgr::GetInstance().GetFormsInfoByFilter(filter, formInfos);
    if (ret != ERR_OK) {
        HILOG_ERROR("Failed get formInfo with filter");
        InvokeAsyncWithBusinessError(env, callback, ret, nullptr);
        return;
    }

    auto result = CreateFormInfoAniArrayFromVec(env, formInfos);
    if (result == nullptr) {
        HILOG_ERROR("[%{public}s]Cannot convert formInfos to ani object", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE), nullptr);
        return;
    }

    InvokeAsyncWithBusinessError(env, callback, ERR_OK, result);
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void GetAllFormsInfo([[maybe_unused]] ani_env *env, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    std::vector<FormInfo> allInfos;
    AniEntryFlow::SyncCallback(env, callback,
        [&allInfos, funcName = __FUNCTION__]() {
            auto r = FormMgr::GetInstance().GetAllFormsInfo(allInfos);
            if (r != ERR_OK) {
                HILOG_ERROR("[%{public}s]Error when get allformInfos", funcName);
            }
            return r;
        },
        [&allInfos](ani_env *env) -> ani_object {
            return CreateFormInfoAniArrayFromVec(env, allInfos);
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void GetFormsInfo([[maybe_unused]] ani_env *env, ani_string bundleNameStr, ani_string moduleNameStr,
    ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, bundleNameStr) || IsRefUndefined(env, moduleNameStr)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }
    std::string bundleName = AniStringToStdString(env, static_cast<ani_string>(bundleNameStr));
    if (bundleName.empty()) {
        HILOG_ERROR("bundleName is empty");
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }
    std::string moduleName = AniStringToStdString(env, static_cast<ani_string>(moduleNameStr));
    std::vector<FormInfo> formInfos;
    AniEntryFlow::SyncCallback(env, callback,
        [&bundleName, &moduleName, &formInfos, funcName = __FUNCTION__]() {
            int32_t r;
            if (moduleName.empty()) {
                r = FormMgr::GetInstance().GetFormsInfoByApp(bundleName, formInfos);
            } else {
                r = FormMgr::GetInstance().GetFormsInfoByModule(bundleName, moduleName, formInfos);
            }
            if (r != ERR_OK) {
                HILOG_ERROR("[%{public}s]call error when get allformInfos", funcName);
            }
            return r;
        },
        [&formInfos](ani_env *env) -> ani_object {
            return CreateFormInfoAniArrayFromVec(env, formInfos);
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void GetAllTemplateFormsInfo([[maybe_unused]] ani_env *env, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    std::vector<FormInfo> allInfos;
    auto ret = FormMgr::GetInstance().GetAllTemplateFormsInfo(allInfos);
    if (ret != ERR_OK) {
        HILOG_ERROR("[%{public}s]Error when get allformInfos", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback, ret, nullptr);
        return;
    }

    auto result = CreateFormInfoAniArrayFromVec(env, allInfos);
    if (result == nullptr) {
        HILOG_ERROR("[%{public}s]Cannot convert formInfos to ani object", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE), nullptr);
        return;
    }

    InvokeAsyncWithBusinessError(env, callback, ERR_OK, result);
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void GetTemplateFormsInfo([[maybe_unused]] ani_env *env, ani_string bundleNameStr, ani_string moduleNameStr,
    ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    std::string bundleName = AniStringToStdString(env, static_cast<ani_string>(bundleNameStr));
    std::string moduleName = AniStringToStdString(env, static_cast<ani_string>(moduleNameStr));
    std::vector<FormInfo> formInfos;
    AniEntryFlow::SyncCallback(env, callback,
        [&bundleName, &moduleName, &formInfos, funcName = __FUNCTION__]() {
            int32_t r;
            if (moduleName.empty()) {
                r = FormMgr::GetInstance().GetTemplateFormsInfoByApp(bundleName, formInfos);
            } else {
                r = FormMgr::GetInstance().GetTemplateFormsInfoByModule(bundleName, moduleName, formInfos);
            }
            if (r != ERR_OK) {
                HILOG_ERROR("[%{public}s]call error when get allformInfos", funcName);
            }
            return r;
        },
        [&formInfos, funcName = __FUNCTION__](ani_env *env) -> ani_object {
            auto result = CreateFormInfoAniArrayFromVec(env, formInfos);
            if (result == nullptr) {
                HILOG_ERROR("[%{public}s]Cannot convert formInfos to ani object", funcName);
            }
            return result;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void IsSystemReady([[maybe_unused]] ani_env *env, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (!FormAniUtil::CheckCallerIsSystemApp()) {
        HILOG_ERROR("[%{public}s]caller is not system-app", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS), nullptr);
        return;
    }

    AniEntryFlow::SyncCallback(env, callback,
        []() {
            auto r = FormMgr::GetInstance().CheckFMSReady();
            if (r != ERR_OK) {
                HILOG_ERROR("CheckFMSReady not ready");
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void NotifyFormsEnableUpdate([[maybe_unused]] ani_env *env, ani_object arrayObj,
    ani_boolean isEnabled, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, arrayObj)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    std::vector<int64_t> formIds;
    if (!FormAniUtil::ConvertStringArrayToInt64Vector(env, arrayObj, formIds)) {
        HILOG_ERROR("[%{public}s]ConvertStringArrayToInt64Vector failed", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    AniEntryFlow::SyncCallback(env, callback,
        [&formIds, isEnabled]() {
            auto r = FormMgr::GetInstance().NotifyFormsEnableUpdate(formIds, isEnabled, FormHostClient::GetInstance());
            if (r != ERR_OK) {
                HILOG_ERROR("NotifyFormsEnableUpdate failed, error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void NotifyFormsVisible([[maybe_unused]] ani_env *env, ani_object arrayObj, ani_boolean isVisible, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, arrayObj)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    std::vector<int64_t> formIds;
    if (!FormAniUtil::ConvertStringArrayToInt64Vector(env, arrayObj, formIds)) {
        HILOG_ERROR("[%{public}s]ConvertStringArrayToInt64Vector failed", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    AniEntryFlow::SyncCallback(env, callback,
        [&formIds, isVisible]() {
            auto r = FormMgr::GetInstance().NotifyFormsVisible(formIds, isVisible, FormHostClient::GetInstance());
            if (r != ERR_OK) {
                HILOG_ERROR("NotifyFormsVisible failed, error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void SetEnableFormUpdate([[maybe_unused]] ani_env *env, ani_object arrayObj, ani_boolean isEnable, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, arrayObj)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    std::vector<int64_t> formIds;
    if (!FormAniUtil::ConvertStringArrayToInt64Vector(env, arrayObj, formIds)) {
        HILOG_ERROR("[%{public}s]ConvertStringArrayToInt64Vector failed", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    AniEntryFlow::SyncCallback(env, callback,
        [&formIds, isEnable]() {
            auto r = FormMgr::GetInstance().LifecycleUpdate(formIds, FormHostClient::GetInstance(), isEnable);
            if (r != ERR_OK) {
                HILOG_ERROR("LifecycleUpdate failed, error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void ReleaseForm([[maybe_unused]] ani_env *env, ani_string formId, ani_boolean isReleaseCache, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, formId)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    int64_t formIdNum = FormIdAniStrtoInt64(env, formId);
    if (formIdNum == INVALID_FORMID) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_FORM_ID), nullptr);
        return;
    }

    AniEntryFlow::SyncCallback(env, callback,
        [formIdNum, isReleaseCache]() {
            auto r = FormMgr::GetInstance().ReleaseForm(formIdNum, FormHostClient::GetInstance(), isReleaseCache);
            if (r != ERR_OK) {
                HILOG_ERROR("releaseform failed, error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void RequestForm([[maybe_unused]] ani_env *env, ani_string formId, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, formId)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    Want want;
    int64_t formIdNum = FormIdAniStrtoInt64(env, formId);
    if (formIdNum == INVALID_FORMID) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_FORM_ID), nullptr);
        return;
    }

    AniEntryFlow::SyncCallback(env, callback,
        [formIdNum, &want]() {
            auto r = FormMgr::GetInstance().RequestForm(formIdNum, FormHostClient::GetInstance(), want);
            if (r != ERR_OK) {
                HILOG_ERROR("requestform failed error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void RequestFormWithParams([[maybe_unused]] ani_env *env, ani_string formId, ani_object wantParamsObject,
    ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, formId)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    Want want;
    int64_t formIdNum = FormIdAniStrtoInt64(env, formId);
    if (formIdNum == INVALID_FORMID) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_FORM_ID), nullptr);
        return;
    }

    AAFwk::WantParams wantParams;
    if (UnwrapWantParams(env, wantParamsObject, wantParams)) {
        want.SetParams(wantParams);
    }

    AniEntryFlow::SyncCallback(env, callback,
        [formIdNum, &want]() {
            auto r = FormMgr::GetInstance().RequestForm(formIdNum, FormHostClient::GetInstance(), want);
            if (r != ERR_OK) {
                HILOG_ERROR("requestformwithparams failed error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void CastToNormalForm([[maybe_unused]] ani_env *env, ani_string formId, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, formId)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    int64_t formIdNum = FormIdAniStrtoInt64(env, formId);
    if (formIdNum == INVALID_FORMID) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_FORM_ID), nullptr);
        return;
    }

    AniEntryFlow::SyncCallback(env, callback,
        [formIdNum]() {
            auto r = FormMgr::GetInstance().CastTempForm(formIdNum, FormHostClient::GetInstance());
            if (r != ERR_OK) {
                HILOG_ERROR("castToNormal form failed error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void NotifyVisibleForms([[maybe_unused]] ani_env *env, ani_object arrayObj, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, arrayObj)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    ani_size arrayLength = 0;
    if (env->Array_GetLength(reinterpret_cast<ani_array>(arrayObj), &arrayLength) != ANI_OK ||
        arrayLength > Constants::MAX_VISIBLE_NOTIFY_LIST) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    std::vector<int64_t> formIds;
    if (!FormAniUtil::ConvertStringArrayToInt64Vector(env, arrayObj, formIds)) {
        HILOG_ERROR("[%{public}s]ConvertStringArrayToInt64Vector failed", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    AniEntryFlow::SyncCallback(env, callback,
        [&formIds]() {
            auto r = FormMgr::GetInstance().NotifyWhetherVisibleForms(formIds, FormHostClient::GetInstance(),
                Constants::FORM_VISIBLE);
            if (r != ERR_OK) {
                HILOG_ERROR("NotifyVisibleForms form failed error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void NotifyInvisibleForms([[maybe_unused]] ani_env *env, ani_object arrayObj, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, arrayObj)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    ani_size arrayLength = 0;
    if (env->Array_GetLength(reinterpret_cast<ani_array>(arrayObj), &arrayLength) != ANI_OK ||
        arrayLength > Constants::MAX_VISIBLE_NOTIFY_LIST) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    std::vector<int64_t> formIds;
    if (!FormAniUtil::ConvertStringArrayToInt64Vector(env, arrayObj, formIds)) {
        HILOG_ERROR("[%{public}s]ConvertStringArrayToInt64Vector failed", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    AniEntryFlow::SyncCallback(env, callback,
        [&formIds]() {
            auto r = FormMgr::GetInstance().NotifyWhetherVisibleForms(formIds, FormHostClient::GetInstance(),
                Constants::FORM_INVISIBLE);
            if (r != ERR_OK) {
                HILOG_ERROR("NotifyInvisibleForms form failed error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void NotifyFormsPrivacyProtected([[maybe_unused]] ani_env *env, ani_object arrayObj,
    ani_boolean isProtected, ani_object callback)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.Host.notifyFormsPrivacyProtected", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, arrayObj)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    std::vector<int64_t> formIds;
    if (!FormAniUtil::ConvertStringArrayToInt64Vector(env, arrayObj, formIds)) {
        HILOG_ERROR("[%{public}s]ConvertStringArrayToInt64Vector failed", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    AniEntryFlow::SyncCallback(env, callback,
        [&formIds, isProtected]() {
            auto r = FormMgr::GetInstance().NotifyFormsPrivacyProtected(formIds, isProtected,
                FormHostClient::GetInstance());
            if (r != ERR_OK) {
                HILOG_ERROR("NotifyFormsPrivacyProtected failed, error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void UpdateFormLocation(ani_env *env, ani_string formId, ani_object formLocation)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, formLocation)) {
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM));
        return;
    }
    int64_t formIdNum = FormIdAniStrtoInt64(env, formId);
    if (formIdNum == INVALID_FORMID) {
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_FORM_ID));
        return;
    }

    ani_int formLocationValue = 0;
    ani_status formLocationValueStatus = GetEnumValueInt(env, formLocation, formLocationValue);
    if (formLocationValueStatus != ANI_OK) {
        HILOG_ERROR("[%{public}s]enum value could not received %{public}d", __FUNCTION__, formLocationValueStatus);
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM));
        return;
    }

    AniEntryFlow::SyncThrow(env,
        [formIdNum, formLocationValue]() {
            auto r = FormMgr::GetInstance().UpdateFormLocation(formIdNum, static_cast<int32_t>(formLocationValue));
            if (r != ERR_OK) {
                HILOG_ERROR("UpdateFormLocation failed, error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void UpdateFormLockedState([[maybe_unused]] ani_env *env, ani_string formId, ani_boolean isLocked, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, formId)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    int64_t formIdNum = FormIdAniStrtoInt64(env, formId);
    if (formIdNum == INVALID_FORMID) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_FORM_ID), nullptr);
        return;
    }

    AniEntryFlow::SyncCallback(env, callback,
        [formIdNum, isLocked]() {
            auto r = FormMgr::GetInstance().NotifyFormLocked(formIdNum, isLocked);
            if (r != ERR_OK) {
                HILOG_ERROR("UpdateFormLockedState failed, error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void SetFormsRecyclable([[maybe_unused]] ani_env *env, ani_object arrayObj, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, arrayObj)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }
    ani_size arrayLength = 0;
    if (env->Array_GetLength(reinterpret_cast<ani_array>(arrayObj), &arrayLength) != ANI_OK) {
        HILOG_ERROR("Array_GetLength failed");
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }
    if (arrayLength > static_cast<ani_size>(Constants::MAX_VISIBLE_NOTIFY_LIST)) {
        HILOG_ERROR("formIds size exceeds max limit");
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    std::vector<int64_t> formIds;
    if (!FormAniUtil::ConvertStringArrayToInt64Vector(env, arrayObj, formIds)) {
        HILOG_ERROR("[%{public}s]ConvertStringArrayToInt64Vector failed", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    AniEntryFlow::SyncCallback(env, callback,
        [&formIds]() {
            auto r = FormMgr::GetInstance().SetFormsRecyclable(formIds);
            if (r != ERR_OK) {
                HILOG_ERROR("SetFormsRecyclable failed, error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void SetPublishFormResult(ani_env *env, ani_string formId, ani_object publishFormResultObj)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, publishFormResultObj)) {
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM));
        return;
    }

    int64_t formIdNum = FormIdAniStrtoInt64(env, formId);
    if (formIdNum == INVALID_FORMID) {
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_FORM_ID));
        return;
    }

    ani_ref messageRef;
    ani_status messageStatus = env->Object_GetPropertyByName_Ref(publishFormResultObj, "message", &messageRef);
    if (messageStatus != ANI_OK || IsRefUndefined(env, static_cast<ani_object>(messageRef))) {
        HILOG_ERROR("message field could not received %{public}d", messageStatus);
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM));
        return;
    }

    std::string messageInfo = AniStringToStdString(env, static_cast<ani_string>(messageRef));
    ani_ref codeEnumObj;
    ani_status codeEnumObjStatus = env->Object_GetPropertyByName_Ref(publishFormResultObj, "code", &codeEnumObj);
    if (codeEnumObjStatus != ANI_OK || IsRefUndefined(env, static_cast<ani_object>(codeEnumObj))) {
        HILOG_ERROR("code field could not received %{public}d", codeEnumObjStatus);
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM));
        return;
    }

    ani_int errorCodeValue = 0;
    ani_status errorCodeValueStatus = GetEnumValueInt(env, static_cast<ani_object>(codeEnumObj), errorCodeValue);
    if (errorCodeValueStatus != ANI_OK) {
        HILOG_ERROR("[%{public}s]enum value could not received %{public}d", __FUNCTION__, errorCodeValueStatus);
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM));
        return;
    }

    AppExecFwk::Constants::PublishFormResult publishFormResult;
    publishFormResult.code = static_cast<AppExecFwk::Constants::PublishFormErrorCode>(errorCodeValue);
    publishFormResult.message = messageInfo;
    AniEntryFlow::SyncThrow(env,
        [formIdNum, &publishFormResult]() {
            auto r = FormMgr::GetInstance().SetPublishFormResult(formIdNum, publishFormResult);
            if (r != ERR_OK) {
                HILOG_ERROR("SetPublishFormResult failed, error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void RecycleForms([[maybe_unused]] ani_env *env, ani_object arrayObj, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, arrayObj)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    std::vector<int64_t> formIds;
    if (!FormAniUtil::ConvertStringArrayToInt64Vector(env, arrayObj, formIds)) {
        HILOG_ERROR("[%{public}s]ConvertStringArrayToInt64Vector failed", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    AniEntryFlow::SyncCallback(env, callback,
        [&formIds]() {
            Want want;
            auto r = FormMgr::GetInstance().RecycleForms(formIds, want);
            if (r != ERR_OK) {
                HILOG_ERROR("RecycleForms failed, error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void RecoverForms([[maybe_unused]] ani_env *env, ani_object arrayObj, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, arrayObj)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    std::vector<int64_t> formIds;
    if (!FormAniUtil::ConvertStringArrayToInt64Vector(env, arrayObj, formIds)) {
        HILOG_ERROR("[%{public}s]ConvertStringArrayToInt64Vector failed", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    AniEntryFlow::SyncCallback(env, callback,
        [&formIds]() {
            Want want;
            auto r = FormMgr::GetInstance().RecoverForms(formIds, want);
            if (r != ERR_OK) {
                HILOG_ERROR("RecoverForms failed, error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

class FormUninstallCallback : public AppExecFwk::FormCallbackClient<AniEnvAdapter> {
public:
    FormUninstallCallback(AniEnvAdapter adapter, ani_ref callback)
        : AppExecFwk::FormCallbackClient<AniEnvAdapter>(std::move(adapter)),
          m_callback(callback) {}

    virtual ~FormUninstallCallback();

    bool IsStrictEqual(ani_object callback);

    void ProcessFormUninstall(const int64_t formId);

private:
    ani_ref m_callback = nullptr;
    void InvokeWith(const int64_t formId);
};

FormUninstallCallback::~FormUninstallCallback()
{
    // The dtor may run on any thread; ReleaseGlobalRef frees the ref on the VM thread.
    AniEnvAdapter adapter = GetAdapter();
    ani_ref ref = m_callback;
    m_callback = nullptr;
    adapter.ReleaseGlobalRef(ref);
}

bool FormUninstallCallback::IsStrictEqual(ani_object callback)
{
    ani_boolean equals = false;
    ani_env *env = GetAdapter().GetEnv();
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]Env is null", __FUNCTION__);
        return false;
    }

    if (env->Reference_StrictEquals(callback, m_callback, &equals) != ANI_OK) {
        HILOG_ERROR("Reference_StrictEquals failed");
        return false;
    }
    return equals;
}

void FormUninstallCallback::ProcessFormUninstall(const int64_t formId)
{
    HILOG_INFO("[%{public}s]Call", __FUNCTION__);
    if (!PostTask([this, formId]() {
            InvokeWith(formId);
        })) {
        HILOG_ERROR("post formUninstall callback failed");
    }
}

void FormUninstallCallback::InvokeWith(const int64_t formId)
{
    ani_env *env = GetAdapter().GetEnv();
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]Env is null", __FUNCTION__);
        return;
    }

    std::string formIdString = std::to_string(formId);
    ani_string formIdAniStr = nullptr;
    ani_status newStringStatus = env->String_NewUTF8(formIdString.c_str(), formIdString.size(), &formIdAniStr);
    if (newStringStatus != ANI_OK || formIdAniStr == nullptr) {
        HILOG_ERROR("String_NewUTF8 failed,status:%{public}d", newStringStatus);
        return;
    }

    auto res = FormAniUtil::InvokeCallback(env, static_cast<ani_object>(m_callback), formIdAniStr);
    if (!res) {
        HILOG_ERROR("[%{public}s]Cannot call callback", __FUNCTION__);
        return;
    }

    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}


std::list<std::shared_ptr<FormUninstallCallback>> g_formUninstallCallbackList {};
std::mutex g_formUninstallCallbackListMutex;


void OnFormUninstallCallback(const std::vector<int64_t> &formIds)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    auto mainRunner = AppExecFwk::EventRunner::GetMainEventRunner();
    if (mainRunner == nullptr) {
        HILOG_ERROR("null main runner");
        return;
    }
    static const auto mainHandler = std::make_shared<AppExecFwk::EventHandler>(mainRunner);
    bool posted = mainHandler->PostSyncTask([&formIds]() {
        std::list<std::shared_ptr<FormUninstallCallback>> callbacks;
        {
            std::lock_guard<std::mutex> lock(g_formUninstallCallbackListMutex);
            callbacks = g_formUninstallCallbackList;
        }
        for (const auto &item : callbacks) {
            for (int64_t formId : formIds) {
                item->ProcessFormUninstall(formId);
            }
        }
    });
    if (!posted) {
        HILOG_ERROR("post formUninstall task failed");
    }
}

void AddFormUninstallCallback(ani_env *env, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    std::lock_guard<std::mutex> lock(g_formUninstallCallbackListMutex);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    for (auto item : g_formUninstallCallbackList) {
        if (item->IsStrictEqual(callback)) {
            HILOG_INFO("Callback already added");
            return;
        }
    }

    ani_ref uninstallCallback = nullptr;
    auto globalrefStatus = env->GlobalReference_Create(callback, &uninstallCallback);
    if (globalrefStatus != ANI_OK) {
        HILOG_ERROR("[%{public}s]Failed to create global reference:%{public}d", __FUNCTION__, globalrefStatus);
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE));
        return;
    }

    ani_vm *vm = nullptr;
    auto getVmStatus = env->GetVM(&vm);
    if (getVmStatus != ANI_OK || vm == nullptr) {
        env->GlobalReference_Delete(uninstallCallback);
        HILOG_ERROR("[%{public}s]Failed to get VM:%{public}d", __FUNCTION__, getVmStatus);
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_COMMON_CODE));
        return;
    }

    g_formUninstallCallbackList.push_back(
        std::make_shared<FormUninstallCallback>(AniEnvAdapter(vm), uninstallCallback));
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void RemoveFormUninstallCallback(ani_env *env, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    std::lock_guard<std::mutex> lock(g_formUninstallCallbackListMutex);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }

    for (auto it = g_formUninstallCallbackList.begin(); it != g_formUninstallCallbackList.end(); ++it) {
        if ((*it)->IsStrictEqual(callback)) {
            HILOG_INFO("Removing FormUninstallCallback");
            g_formUninstallCallbackList.erase(it);
            return;
        }
    }

    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void RegisterFormObserver(ani_env *env, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (!FormAniUtil::CheckCallerIsSystemApp()) {
        HILOG_ERROR("[%{public}s]caller is not system-app", __FUNCTION__);
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS));
        return;
    }

    FormHostClient::GetInstance()->RegisterUninstallCallback(OnFormUninstallCallback);
    AddFormUninstallCallback(env, callback);
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void UnRegisterFormObserver(ani_env *env, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (!FormAniUtil::CheckCallerIsSystemApp()) {
        HILOG_ERROR("[%{public}s]caller is not system-app", __FUNCTION__);
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS));
        return;
    }

    ani_boolean isUndefined = true;
    env->Reference_IsUndefined(callback, &isUndefined);
    if (!isUndefined) {
        HILOG_ERROR("Undefined");
        RemoveFormUninstallCallback(env, callback);
        return;
    }

    std::lock_guard<std::mutex> lock(g_formUninstallCallbackListMutex);
    g_formUninstallCallbackList.clear();
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void SetRouterProxy(ani_env *env, ani_object arrayObj, ani_object callback, ani_object asyncCallback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, arrayObj)) {
        InvokeAsyncWithBusinessError(env, asyncCallback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    std::vector<int64_t> formIds;
    if (!FormAniUtil::ConvertStringArrayToInt64Vector(env, arrayObj, formIds)) {
        HILOG_ERROR("[%{public}s]ConvertStringArrayToInt64Vector failed", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, asyncCallback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    auto ret = FormMgr::GetInstance().RegisterFormRouterProxy(formIds, EtsFormRouterProxyMgr::GetInstance());
    if (ret != ERR_OK) {
        HILOG_ERROR("RegisterFormRouterProxy failed,error code:%{public}d", static_cast<int32_t>(ret));
        InvokeAsyncWithBusinessError(env, asyncCallback, static_cast<int32_t>(ret), nullptr);
        return;
    }
    EtsFormRouterProxyMgr::GetInstance()->AddFormRouterProxyCallback(env, callback, formIds);

    InvokeAsyncWithBusinessError(env, asyncCallback, ERR_OK, nullptr);
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void ClearRouterProxy(ani_env *env, ani_object arrayObj, ani_object callback)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, arrayObj)) {
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    std::vector<int64_t> formIds;
    if (!FormAniUtil::ConvertStringArrayToInt64Vector(env, arrayObj, formIds)) {
        HILOG_ERROR("[%{public}s]ConvertStringArrayToInt64Vector failed", __FUNCTION__);
        InvokeAsyncWithBusinessError(env, callback,
            static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return;
    }

    EtsFormRouterProxyMgr::GetInstance()->RemoveFormRouterProxyCallback(formIds);
    AniEntryFlow::SyncCallback(env, callback,
        [&formIds]() {
            auto r = FormMgr::GetInstance().UnregisterFormRouterProxy(formIds);
            if (r != ERR_OK) {
                HILOG_ERROR("ClearRouterProxy failed, error code: %{public}d", static_cast<int32_t>(r));
            }
            return r;
        });
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
}

void UpdateFormSize(ani_env *env, ani_string aniFormId, ani_object aniNewDimension, ani_object aniNewRect)
{
    FormHistogramUtils::ReportHistogramBoolean("Form.Host.updateFormSize", HISTOGRAM_BOOLEAN_SAMPLE);
    HILOG_DEBUG("[%{public}s]call", __FUNCTION__);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (IsRefUndefined(env, aniNewDimension) || IsRefUndefined(env, aniNewRect)) {
        PrepareExceptionAndThrow(env, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM));
        return;
    }

    int64_t formId = FormIdAniStrtoInt64(env, aniFormId);
    if (formId == INVALID_FORMID) {
        HILOG_ERROR("Convert formId failed");
        EtsErrorUtil::ThrowError(env, static_cast<int32_t>(ERR_FORM_EXTERNAL_FORM_ID_NOT_EXIST),
            FormErrors::GetInstance().GetErrorMsgByExternalErrorCode(ERR_FORM_EXTERNAL_FORM_ID_NOT_EXIST));
        return;
    }

    int32_t newDimension = 0;
    ani_status status = GetEnumValueInt(env, aniNewDimension, newDimension);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }
    if (status == ANI_OK) {
        if (newDimension < static_cast<int32_t>(Constants::Dimension::DIMENSION_MIN) ||
            newDimension > static_cast<int32_t>(Constants::Dimension::DIMENSION_MAX)) {
            HILOG_ERROR("newDimension not Dimension enum");
            EtsErrorUtil::ThrowError(env, static_cast<int32_t>(ERR_FORM_EXTERNAL_FORM_DIMENSION_ERROR),
                FormErrors::GetInstance().GetErrorMsgByExternalErrorCode(ERR_FORM_EXTERNAL_FORM_DIMENSION_ERROR));
            return;
        }
    } else {
        HILOG_ERROR("newDimension not number,status:%{public}d", status);
        EtsErrorUtil::ThrowError(env, static_cast<int32_t>(ERR_FORM_EXTERNAL_FORM_DIMENSION_ERROR),
            FormErrors::GetInstance().GetErrorMsgByExternalErrorCode(ERR_FORM_EXTERNAL_FORM_DIMENSION_ERROR));
        return;
    }

    std::unique_ptr<AppExecFwk::Rect> newRect = std::make_unique<AppExecFwk::Rect>();
    if (!FormAniUtil::UnwrapFormRect(env, aniNewRect, *newRect)) {
        HILOG_ERROR("convert newRect failed");
        EtsErrorUtil::ThrowInvalidParamError(env, "The newRect is invalid");
        return;
    }
    auto ret = FormMgr::GetInstance().UpdateFormSize(formId, newDimension, *newRect);
    if (ret == ERR_OK) {
        return;
    }
    EtsErrorUtil::ThrowError(env, ret, FormErrors::GetInstance().GetErrorMsgByExternalErrorCode(ret));
}

ani_array CreateFormsIdArrayFromVec(ani_env *env, const std::vector<std::string> &formIds)
{
    ani_ref undefinedRef = nullptr;
    auto status = env->GetUndefined(&undefinedRef);
    if (status != ANI_OK) {
        HILOG_ERROR("formIds getUndefined failed,status:%{public}d", status);
        return nullptr;
    }
 
    ani_array arrayObj = nullptr;
    status = env->Array_New(formIds.size(), undefinedRef, &arrayObj);
    if (status != ANI_OK) {
        HILOG_ERROR("formIds ani_array create failed,status:%{public}d", status);
        return nullptr;
    }
 
    ani_size index = 0;
    for (const auto &formId : formIds) {
        ani_string formIdAniStr{};
        if (env->String_NewUTF8(formId.c_str(), formId.size(), &formIdAniStr) != ANI_OK) {
            HILOG_ERROR("formId std::string to ani_string failed");
            return nullptr;
        }
 
        ani_status status = env->Array_Set(arrayObj, index, formIdAniStr);
        if (status != ANI_OK) {
            HILOG_ERROR("formId ani_string set failed,status:%{public}d", status);
            return nullptr;
        }
        index++;
    }
 
    return arrayObj;
}
 
bool ParseFormLocation(ani_env *env, ani_object location, ani_object asyncCallback,
    ani_int &locationValue, const char *funcName)
{
    if (IsRefUndefined(env, location)) {
        InvokeAsyncWithBusinessError(
            env, asyncCallback, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return false;
    }

    ani_status locationValueStatus = GetEnumValueInt(env, location, locationValue);
    if (locationValueStatus != ANI_OK) {
        HILOG_ERROR("[%{public}s]enum value could not received %{public}d", funcName, locationValueStatus);
        InvokeAsyncWithBusinessError(
            env, asyncCallback, static_cast<int32_t>(ERR_APPEXECFWK_FORM_INVALID_PARAM), nullptr);
        return false;
    }
    if (locationValue < static_cast<int32_t>(Constants::FormLocation::OTHER) ||
        locationValue >= static_cast<int32_t>(Constants::FormLocation::FORM_LOCATION_END)) {
        HILOG_ERROR("locationValue not FormLocation enum");
        InvokeAsyncWithBusinessError(
            env, asyncCallback, static_cast<int32_t>(ERR_APPEXECFWK_FORM_LOCATION_INVALID), nullptr);
        return false;
    }
    HILOG_INFO("formLocation:%{public}s", std::to_string(locationValue).c_str());
    return true;
}

void GetFormIdsByFormLocation(ani_env *env, ani_object location, ani_object asyncCallback)
{
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return;
    }

    if (!CheckCallerIsSystemApp()) {
        HILOG_ERROR("[%{public}s]the app not system-app,can't use system-api", __FUNCTION__);
        InvokeAsyncWithBusinessError(
            env, asyncCallback, static_cast<int32_t>(ERR_APPEXECFWK_FORM_PERMISSION_DENY_SYS), nullptr);
        return;
    }

    ani_int locationValue = 0;
    if (!ParseFormLocation(env, location, asyncCallback, locationValue, __FUNCTION__)) {
        return;
    }

    std::vector<std::string> formIds;
    AniEntryFlow::SyncCallback(env, asyncCallback,
        [locationValue, &formIds]() {
            auto r = FormMgr::GetInstance().GetFormIdsByFormLocation(locationValue, formIds);
            if (r != ERR_OK) {
                HILOG_ERROR("get formIds by form location failed");
            }
            return r;
        },
        [&formIds](ani_env *env) {
            auto result = CreateFormsIdArrayFromVec(env, formIds);
            if (result == nullptr) {
                HILOG_ERROR("cannot convert formIds to ani object");
            }
            return result;
        });
}

std::vector<ani_native_function> GetBindMethods()
{
    std::vector methods = {
        ani_native_function {
            "acquireFormStateInner",
            "C{@ohos.app.ability.Want.Want}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(AcquireFormState)},
        ani_native_function {
            "acquireFormDataInner", "C{std.core.String}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(AcquireFormData)},
        ani_native_function {
            "addFormInner", "C{@ohos.app.ability.Want.Want}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(AddForm)},
        ani_native_function {"deleteFormInner",
            "C{std.core.String}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:", reinterpret_cast<void *>(DeleteForm)},
        ani_native_function {
            "deleteInvalidFormsInner", "C{std.core.Array}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(DeleteInvalidForms)},
        ani_native_function {
            "getAllFormsInfoInner", "C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(GetAllFormsInfo)},
        ani_native_function {
            "getFormsInfoInner",
            "C{std.core.String}C{std.core.String}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(GetFormsInfo)},
        ani_native_function {
            "getFormsInfoByFilterInner",
            "C{@ohos.app.form.formInfo.formInfo.FormInfoFilter}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(GetFormsInfoByFilter)},
        ani_native_function {
            "getAllTemplateFormsInfoInner", "C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(GetAllTemplateFormsInfo)},
        ani_native_function {
            "getTemplateFormsInfoInner",
            "C{std.core.String}C{std.core.String}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(GetTemplateFormsInfo)},
        ani_native_function {"isSystemReadyInner",
            "C{@ohos.app.form.formHost.AsyncCallbackWrapper}:", reinterpret_cast<void *>(IsSystemReady)},
        ani_native_function {"releaseFormInner",
            "C{std.core.String}zC{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(ReleaseForm)},
        ani_native_function {"requestFormInner",
            "C{std.core.String}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(RequestForm)},
        ani_native_function {"requestFormWithParamsInner",
            "C{std.core.String}C{std.core.Record}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(RequestFormWithParams)},
        ani_native_function {"castToNormalFormInner",
            "C{std.core.String}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(CastToNormalForm)},
        ani_native_function {"notifyVisibleFormsInner",
            "C{std.core.Array}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(NotifyVisibleForms)},
        ani_native_function {"notifyInvisibleFormsInner",
            "C{std.core.Array}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(NotifyInvisibleForms)},
        ani_native_function {"setFormUpdateInner",
            "C{std.core.Array}zC{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(SetEnableFormUpdate)},
        ani_native_function{"setPublishFormResult",
            "C{std.core.String}C{@ohos.app.form.formInfo.formInfo.PublishFormResult}:",
            reinterpret_cast<void *>(SetPublishFormResult)},
        ani_native_function {
            "shareFormInner", "C{std.core.String}C{std.core.String}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(ShareForm)},
        ani_native_function {
            "updateFormLocation", "C{std.core.String}C{@ohos.app.form.formInfo.formInfo.FormLocation}:",
            reinterpret_cast<void *>(UpdateFormLocation)},
        ani_native_function {
            "updateFormLockedStateInner", "C{std.core.String}zC{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(UpdateFormLockedState)},
        ani_native_function {
            "setFormsRecyclableInner", "C{std.core.Array}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(SetFormsRecyclable)},
        ani_native_function {
            "recycleFormsInner", "C{std.core.Array}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(RecycleForms)},
        ani_native_function {"recoverFormsInner", "C{std.core.Array}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(RecoverForms)},
        ani_native_function {
            "notifyFormsEnableUpdateInner", "C{std.core.Array}zC{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(NotifyFormsEnableUpdate)},
        ani_native_function {
            "notifyFormsVisibleInner", "C{std.core.Array}zC{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(NotifyFormsVisible)},
        ani_native_function {
            "notifyFormsPrivacyProtectedInner", "C{std.core.Array}zC{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(NotifyFormsPrivacyProtected)},
        ani_native_function {
            "registerFormObserverInner", "C{@ohos.app.form.formHost.CallbackWrapper}:",
            reinterpret_cast<void *>(RegisterFormObserver)},
        ani_native_function {
            "unRegisterFormObserverInner", "C{@ohos.app.form.formHost.CallbackWrapper}:",
            reinterpret_cast<void *>(UnRegisterFormObserver)},
        ani_native_function {"setRouterProxyInner",
            "C{std.core.Array}C{@ohos.app.form.formHost.CallbackWrapper}"
            "C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(SetRouterProxy)},
        ani_native_function {
            "clearRouterProxyInner", "C{std.core.Array}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(ClearRouterProxy)},
        ani_native_function {
            "nativeUpdateFormSize",
            FORM_HOST_UPDATEFORMSIZE,
            reinterpret_cast<void *>(UpdateFormSize)},
        ani_native_function {
            "getFormIdsByFormLocationInner",
            "C{@ohos.app.form.formInfo.formInfo.FormLocation}C{@ohos.app.form.formHost.AsyncCallbackWrapper}:",
            reinterpret_cast<void *>(GetFormIdsByFormLocation)},
    };
    return methods;
}

extern "C" {
ANI_EXPORT ani_status ANI_Constructor(ani_vm *vm, uint32_t *result)
{
    HILOG_DEBUG("[%{public}s]Call", __FUNCTION__);
    if (vm == nullptr || result == nullptr) {
        HILOG_ERROR("vm or result is nullptr");
        return ANI_ERROR;
    }

    ani_env *env = nullptr;
    if (vm->GetEnv(ANI_VERSION_1, &env) != ANI_OK) {
        HILOG_ERROR("Unsupported ANI_VERSION_1");
        return ANI_OUT_OF_REF;
    }

    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]env is nullptr", __FUNCTION__);
        return ANI_ERROR;
    }
    HILOG_INFO("before find namespace");
    const char *spaceName = ETS_FORM_HOST_NAME;
    ani_namespace spc;

    ani_status ret = env->FindNamespace(spaceName, &spc);
    if (ret != ANI_OK) {
        HILOG_ERROR("Not found %{public}s,ret = %{public}d", spaceName, ret);
        return ANI_NOT_FOUND;
    }

    std::vector methods = GetBindMethods();
    EtsFormHostInit(env);
    if (env->Namespace_BindNativeFunctions(spc, methods.data(), methods.size()) != ANI_OK) {
        HILOG_ERROR("Cannot bind native methods to %{public}s ", spaceName);
        return ANI_ERROR;
    };

    *result = ANI_VERSION_1;
    HILOG_DEBUG("[%{public}s]End", __FUNCTION__);
    return ANI_OK;
}

void EtsFormRouterProxyMgr::RegisterFormWantCallbackListener(ani_vm *vm, ani_object callback)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::lock_guard<std::mutex> lock(registerFormWantCallbackMutex_);
    ani_env *env = FormAniUtil::GetEnvFromVm(vm);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return;
    }
    if (formWantCallbackRef_ != nullptr) {
        env->GlobalReference_Delete(formWantCallbackRef_);
        formWantCallbackRef_ = nullptr;
    }
    ani_ref callbackRef;
    if (env->GlobalReference_Create(callback, &callbackRef) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GlobalReference_Create failed", __FUNCTION__);
        return;
    }
    formWantCallbackRef_ = callbackRef;
    formWantCallbackVM_ = vm;
}

void EtsFormRouterProxyMgr::UnregisterFormWantCallbackListener()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::lock_guard<std::mutex> lock(registerFormWantCallbackMutex_);
    if (formWantCallbackRef_ != nullptr) {
        ani_env *env = FormAniUtil::GetEnvFromVm(formWantCallbackVM_);
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
            return;
        }
        ani_status status = env->GlobalReference_Delete(formWantCallbackRef_);
        if (status != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Delete failed,status:%{public}d", __FUNCTION__, status);
            return;
        }
        formWantCallbackRef_ = nullptr;
    }
    formWantCallbackVM_ = nullptr;
}

ErrCode EtsFormRouterProxyMgr::RequestFormWants(const std::vector<AppExecFwk::FormInfo> &formInfos,
    std::vector<AAFwk::WantParams> &wantParamsList)
{
    HILOG_INFO("call,formCount:%{public}zu", formInfos.size());
    auto resultList = std::make_shared<std::vector<AAFwk::WantParams>>();
    bool success = false;
    std::shared_ptr<AppExecFwk::EventHandler> mainHandler =
        std::make_shared<AppExecFwk::EventHandler>(AppExecFwk::EventRunner::GetMainEventRunner());
    std::function<void()> executeFunc = [&]() {
        success = EtsFormRouterProxyMgr::GetInstance()->RequestFormWantsInner(formInfos, *resultList);
    };
    mainHandler->PostSyncTask(executeFunc, "EtsFormRouterProxyMgr::RequestFormWants");
    HILOG_INFO("call RequestFormWants end,success:%{public}d", success);
    if (success) {
        wantParamsList = std::move(*resultList);
    }
    return success ? ERR_OK : ERR_APPEXECFWK_FORM_COMMON_CODE;
}

bool EtsFormRouterProxyMgr::RequestFormWantsInner(const std::vector<AppExecFwk::FormInfo> &formInfos,
    std::vector<AAFwk::WantParams> &wantParamsList)
{
    ani_env *env = nullptr;
    ani_ref callbackRef = nullptr;
    {
        std::lock_guard<std::mutex> lock(registerFormWantCallbackMutex_);
        env = FormAniUtil::GetEnvFromVm(formWantCallbackVM_);
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
            return false;
        }
        if (formWantCallbackRef_ == nullptr) {
            HILOG_ERROR("[%{public}s]null callback", __FUNCTION__);
            return false;
        }
        ani_status status = env->GlobalReference_Create(formWantCallbackRef_, &callbackRef);
        if (status != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Create failed status:%{public}d",
                __FUNCTION__, static_cast<int>(status));
            return false;
        }
    }
    bool ret = InvokeFormWantCallback(env, callbackRef, formInfos, wantParamsList);
    DeleteGlobalReference(env, callbackRef);
    return ret;
}

bool EtsFormRouterProxyMgr::InvokeFormWantCallback(ani_env *env, ani_ref callbackRef,
    const std::vector<AppExecFwk::FormInfo> &formInfos, std::vector<AAFwk::WantParams> &wantParamsList)
{
    ani_object callbackObj = static_cast<ani_object>(callbackRef);
    if (callbackObj == nullptr) {
        HILOG_ERROR("[%{public}s]null callback", __FUNCTION__);
        return false;
    }
    ani_object formInfoArray = CreateFormInfoAniArrayFromVec(env, formInfos);
    if (formInfoArray == nullptr) {
        HILOG_ERROR("CreateFormInfoAniArrayFromVec failed");
        return false;
    }
    ani_ref resultRef;
    if (env->Object_CallMethodByName_Ref(callbackObj, FORM_HOST_INVOKE, nullptr, &resultRef, formInfoArray) != ANI_OK) {
        HILOG_ERROR("call callback failed");
        return false;
    }
    if (resultRef == nullptr) {
        HILOG_ERROR("null result");
        return false;
    }
    ani_size arrayLength = 0;
    if (env->Array_GetLength(static_cast<ani_array>(resultRef), &arrayLength) != ANI_OK) {
        HILOG_ERROR("get array size failed");
        return false;
    }
    for (ani_size i = 0; i < arrayLength; i++) {
        ani_ref elementRef;
        if (env->Array_Get(static_cast<ani_array>(resultRef), i, &elementRef) != ANI_OK) {
            HILOG_WARN("get array element at %{public}zu failed,using empty", i);
            wantParamsList.emplace_back();
            continue;
        }
        AAFwk::WantParams wp;
        if (UnwrapWantParams(env, static_cast<ani_object>(elementRef), wp)) {
            wantParamsList.push_back(std::move(wp));
        } else {
            HILOG_WARN("unwrap wantParams at %{public}zu failed,using empty", i);
            wantParamsList.emplace_back();
        }
    }
    return true;
}

ErrCode EtsFormRouterProxyMgr::UpdateFormsConfigCallback(const std::vector<AppExecFwk::FormCustomConfig> &configs)
{
    HILOG_INFO("call,config size:%{public}zu", configs.size());
    auto mainEventRunner = AppExecFwk::EventRunner::GetMainEventRunner();
    if (mainEventRunner == nullptr) {
        HILOG_ERROR("main event runner is nullptr");
        return ERR_APPEXECFWK_FORM_COMMON_CODE;
    }
    std::shared_ptr<AppExecFwk::EventHandler> mainHandler =
        std::make_shared<AppExecFwk::EventHandler>(mainEventRunner);
    bool result = false;
    std::function<void()> executeFunc = [configs, &result]() {
        result = EtsFormRouterProxyMgr::GetInstance()->UpdateFormsConfigCallbackInner(configs);
    };
    mainHandler->PostSyncTask(executeFunc, "EtsFormRouterProxyMgr::UpdateFormsConfigCallback");
    return result ? ERR_OK : ERR_APPEXECFWK_FORM_COMMON_CODE;
}

bool EtsFormRouterProxyMgr::UpdateFormsConfigCallbackInner(
    const std::vector<AppExecFwk::FormCustomConfig> &configs)
{
    if (configs.size() > UPDATE_FORMS_CONFIG_MAX_NUM) {
        HILOG_ERROR("configs size exceeds max limit:%{public}zu", configs.size());
        return false;
    }
    ani_env *env = nullptr;
    ani_ref callbackRef = nullptr;
    {
        std::lock_guard<std::mutex> lock(registerUpdateFormsConfigMutex_);
        env = FormAniUtil::GetEnvFromVm(updateFormsConfigVM_);
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is null", __FUNCTION__);
            return false;
        }
        if (updateFormsConfigCallbackRef_ == nullptr) {
            HILOG_ERROR("[%{public}s]callback is null", __FUNCTION__);
            return false;
        }
        ani_status status = env->GlobalReference_Create(updateFormsConfigCallbackRef_, &callbackRef);
        if (status != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Create failed status:%{public}d",
                __FUNCTION__, static_cast<int>(status));
            return false;
        }
    }
    ani_size nr_refs = REFERENCES_MAX_NUMBER + static_cast<ani_size>(configs.size()) * REFERENCES_PER_CUSTOM_CONFIG;
    env->CreateLocalScope(nr_refs);
    bool ret = InvokeUpdateFormsConfigCallback(env, callbackRef, configs);
    env->DestroyLocalScope();
    DeleteGlobalReference(env, callbackRef);
    return ret;
}

bool EtsFormRouterProxyMgr::InvokeUpdateFormsConfigCallback(ani_env *env, ani_ref callbackRef,
    const std::vector<AppExecFwk::FormCustomConfig> &configs)
{
    ani_object call = static_cast<ani_object>(callbackRef);
    ani_status status = ANI_ERROR;
    ani_class cls = nullptr;
    if ((status = env->FindClass(ETS_UPDATE_FORMS_CONFIG_CALLBACK, &cls)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]findClass failed status:%{public}d", __FUNCTION__, static_cast<int>(status));
        return false;
    }
    ani_ref aniRef = nullptr;
    if ((status = env->GetUndefined(&aniRef)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GetUndefined failed status:%{public}d", __FUNCTION__, static_cast<int>(status));
        return false;
    }
    ani_array configArray = nullptr;
    if ((status = env->Array_New(configs.size(), static_cast<ani_object>(aniRef), &configArray)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]Array_New failed status:%{public}d", __FUNCTION__, static_cast<int>(status));
        return false;
    }
    if (!GetFormCustomConfigAniArray(env, configs, configArray)) {
        HILOG_ERROR("GetFormCustomConfigAniArray failed");
        return false;
    }
    if ((status = env->Object_CallMethodByName_Void(call, FORM_HOST_INVOKE, nullptr,
        reinterpret_cast<ani_object>(configArray))) != ANI_OK) {
        HILOG_ERROR("[%{public}s]callMethod failed status:%{public}d", __FUNCTION__, static_cast<int>(status));
        return false;
    }
    return true;
}

bool EtsFormRouterProxyMgr::GetFormCustomConfigAniArray(ani_env *env,
    const std::vector<AppExecFwk::FormCustomConfig> &configs, ani_array &configArray)
{
    for (size_t i = 0; i < configs.size(); ++i) {
        const auto &config = configs[i];
        ani_object object = FormAniUtil::CreateAniObject(env, "@ohos.app.form.formInfo.formInfo.FormCustomConfigInner");
        if (object == nullptr) {
            HILOG_ERROR("[%{public}s]CreateAniObject failed at index %{public}zu", __FUNCTION__, i);
            return false;
        }
        if (!FormAniUtil::SetPropertyStringByName(env, object, "bundleName", config.bundleName)) {
            HILOG_ERROR("SetPropertyStringByName bundleName failed at index %{public}zu", i);
            return false;
        }
        if (!FormAniUtil::SetPropertyStringByName(env, object, "moduleName", config.moduleName)) {
            HILOG_ERROR("SetPropertyStringByName moduleName failed at index %{public}zu", i);
            return false;
        }
        if (!FormAniUtil::SetPropertyStringByName(env, object, "abilityName", config.abilityName)) {
            HILOG_ERROR("SetPropertyStringByName abilityName failed at index %{public}zu", i);
            return false;
        }
        if (!FormAniUtil::SetPropertyStringByName(env, object, "formName", config.formName)) {
            HILOG_ERROR("SetPropertyStringByName formName failed at index %{public}zu", i);
            return false;
        }
        if (!FormAniUtil::SetPropertyStringByName(env, object, "relatedBundleName", config.relatedBundleName)) {
            HILOG_ERROR("SetPropertyStringByName relatedBundleName failed at index %{public}zu", i);
            return false;
        }
        FormAniUtil::SetPropertyBoolByName(env, object, "isShowInFormCenter", config.isShowInFormCenter);
        FormAniUtil::SetPropertyBoolByName(env, object, "isRepeatAdditionSupported", config.isRepeatAdditionSupported);
        ani_status status = env->Array_Set(configArray, i, static_cast<ani_ref>(object));
        if (status != ANI_OK) {
            HILOG_ERROR("[%{public}s]Array_Set failed at index %{public}zu,status:%{public}d",
                __FUNCTION__, i, static_cast<int>(status));
            return false;
        }
    }
    return true;
}

ani_env *EtsFormRouterProxyMgr::GetUpdateFormsConfigEnv()
{
    std::lock_guard<std::mutex> lock(registerUpdateFormsConfigMutex_);
    if (updateFormsConfigVM_ == nullptr) {
        HILOG_ERROR("[%{public}s]vm is null", __FUNCTION__);
        return nullptr;
    }
    return FormAniUtil::GetEnvFromVm(updateFormsConfigVM_);
}

bool EtsFormRouterProxyMgr::RegisterUpdateFormsConfigCallbackListener(ani_vm *vm, ani_object callback)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::lock_guard<std::mutex> lock(registerUpdateFormsConfigMutex_);
    ani_env *env = FormAniUtil::GetEnvFromVm(vm);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return false;
    }
    if (callback == nullptr) {
        HILOG_ERROR("[%{public}s]Invalid callback reference", __FUNCTION__);
        return false;
    }
    if (updateFormsConfigCallbackRef_ != nullptr) {
        ani_env *registeredEnv = FormAniUtil::GetEnvFromVm(updateFormsConfigVM_);
        if (registeredEnv == nullptr) {
            HILOG_ERROR("[%{public}s]registered env is null", __FUNCTION__);
            return false;
        }
        ani_status status = registeredEnv->GlobalReference_Delete(updateFormsConfigCallbackRef_);
        if (status != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Delete failed,status:%{public}d", __FUNCTION__, status);
            return false;
        }
        updateFormsConfigCallbackRef_ = nullptr;
    }
    if (env->GlobalReference_Create(callback, &updateFormsConfigCallbackRef_) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GlobalReference_Create failed", __FUNCTION__);
        return false;
    }
    updateFormsConfigVM_ = vm;
    return true;
}

void EtsFormRouterProxyMgr::UnregisterUpdateFormsConfigCallbackListener()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::lock_guard<std::mutex> lock(registerUpdateFormsConfigMutex_);
    if (updateFormsConfigCallbackRef_ != nullptr) {
        ani_env *env = FormAniUtil::GetEnvFromVm(updateFormsConfigVM_);
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
            return;
        }
        ani_status status = env->GlobalReference_Delete(updateFormsConfigCallbackRef_);
        if (status != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Delete failed,status:%{public}d", __FUNCTION__, status);
            return;
        }
        updateFormsConfigCallbackRef_ = nullptr;
    }
    updateFormsConfigVM_ = nullptr;
}

ErrCode EtsFormRouterProxyMgr::DeleteFormsCallback(const std::vector<std::string> &formIds)
{
    HILOG_INFO("call,formId count:%{public}zu", formIds.size());
    std::shared_ptr<AppExecFwk::EventHandler> mainHandler =
        std::make_shared<AppExecFwk::EventHandler>(AppExecFwk::EventRunner::GetMainEventRunner());
    bool result = false;
    std::function<void()> executeFunc = [formIds, &result]() {
        result = EtsFormRouterProxyMgr::GetInstance()->DeleteFormsCallbackInner(formIds);
    };
    mainHandler->PostSyncTask(executeFunc, "EtsFormRouterProxyMgr::DeleteFormsCallback");
    return result ? ERR_OK : ERR_APPEXECFWK_FORM_COMMON_CODE;
}

bool EtsFormRouterProxyMgr::DeleteFormsCallbackInner(const std::vector<std::string> &formIds)
{
    ani_env *env = nullptr;
    ani_ref callbackRef = nullptr;
    auto doCallback = [this, &env, &callbackRef, &formIds]() -> bool {
        ani_status status = ANI_ERROR;
        ani_class cls = nullptr;
        if ((status = env->FindClass(ETS_DELETE_FORMS_CALLBACK, &cls)) != ANI_OK) {
            HILOG_ERROR("[%{public}s]findClass failed status:%{public}d", __FUNCTION__, static_cast<int>(status));
            return false;
        }
        ani_array strArray = nullptr;
        if (!CreateAniStringArray(env, formIds, strArray)) {
            HILOG_ERROR("CreateAniStringArray failed");
            return false;
        }
        if ((status = env->Object_CallMethodByName_Void(static_cast<ani_object>(callbackRef),
            FORM_HOST_INVOKE, nullptr, reinterpret_cast<ani_object>(strArray))) != ANI_OK) {
            HILOG_ERROR("[%{public}s]callMethod failed status:%{public}d", __FUNCTION__, static_cast<int>(status));
            return false;
        }
        return true;
    };
    if (formIds.size() > DELETE_FORM_MAX_NUM) {
        HILOG_ERROR("formIds size exceeds max limit:%{public}zu", formIds.size());
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(registerDeleteFormsMutex_);
        env = FormAniUtil::GetEnvFromVm(deleteFormsCallbackVM_);
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]env is null", __FUNCTION__);
            return false;
        }
        if (deleteFormsCallbackRef_ == nullptr) {
            HILOG_ERROR("[%{public}s]callback is null", __FUNCTION__);
            return false;
        }
        ani_status status = env->GlobalReference_Create(deleteFormsCallbackRef_, &callbackRef);
        if (status != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Create failed status:%{public}d",
                __FUNCTION__, static_cast<int>(status));
            return false;
        }
    }
    ani_size nr_refs = REFERENCES_MAX_NUMBER + static_cast<ani_size>(formIds.size()) * REFERENCES_PER_FORM_ID;
    env->CreateLocalScope(nr_refs);
    bool ret = doCallback();
    env->DestroyLocalScope();
    DeleteGlobalReference(env, callbackRef);
    return ret;
}

bool EtsFormRouterProxyMgr::CreateAniStringArray(ani_env *env,
    const std::vector<std::string> &strings, ani_array &strArray)
{
    ani_status status = ANI_ERROR;
    ani_ref aniRef = nullptr;
    if ((status = env->GetUndefined(&aniRef)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GetUndefined failed status:%{public}d", __FUNCTION__, static_cast<int>(status));
        return false;
    }
    if ((status = env->Array_New(strings.size(), static_cast<ani_object>(aniRef), &strArray)) != ANI_OK) {
        HILOG_ERROR("[%{public}s]Array_New failed status:%{public}d", __FUNCTION__, static_cast<int>(status));
        return false;
    }
    for (size_t i = 0; i < strings.size(); ++i) {
        ani_string aniStr;
        if ((status = env->String_NewUTF8(strings[i].c_str(), strings[i].length(), &aniStr)) != ANI_OK) {
            HILOG_ERROR("String_NewUTF8 failed at index %{public}zu,status:%{public}d", i, static_cast<int>(status));
            return false;
        }
        if ((status = env->Array_Set(strArray, i, static_cast<ani_ref>(aniStr))) != ANI_OK) {
            HILOG_ERROR("[%{public}s]Array_Set failed at index %{public}zu,status:%{public}d",
                __FUNCTION__, i, static_cast<int>(status));
            return false;
        }
    }
    return true;
}

ani_env *EtsFormRouterProxyMgr::GetDeleteFormsCallbackEnv()
{
    std::lock_guard<std::mutex> lock(registerDeleteFormsMutex_);
    if (deleteFormsCallbackVM_ == nullptr) {
        HILOG_ERROR("[%{public}s]vm is null", __FUNCTION__);
        return nullptr;
    }
    return FormAniUtil::GetEnvFromVm(deleteFormsCallbackVM_);
}

bool EtsFormRouterProxyMgr::RegisterDeleteFormsCallbackListener(ani_vm *vm, ani_object callback)
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::lock_guard<std::mutex> lock(registerDeleteFormsMutex_);
    ani_env *env = FormAniUtil::GetEnvFromVm(vm);
    if (env == nullptr) {
        HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
        return false;
    }
    if (callback == nullptr) {
        HILOG_ERROR("[%{public}s]Invalid callback reference", __FUNCTION__);
        return false;
    }
    if (deleteFormsCallbackRef_ != nullptr) {
        ani_env *registeredEnv = FormAniUtil::GetEnvFromVm(deleteFormsCallbackVM_);
        if (registeredEnv == nullptr) {
            HILOG_ERROR("[%{public}s]registered env is null", __FUNCTION__);
            return false;
        }
        ani_status status = registeredEnv->GlobalReference_Delete(deleteFormsCallbackRef_);
        if (status != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Delete failed,status:%{public}d", __FUNCTION__, status);
            return false;
        }
        deleteFormsCallbackRef_ = nullptr;
    }
    if (env->GlobalReference_Create(callback, &deleteFormsCallbackRef_) != ANI_OK) {
        HILOG_ERROR("[%{public}s]GlobalReference_Create failed", __FUNCTION__);
        return false;
    }
    deleteFormsCallbackVM_ = vm;
    return true;
}

void EtsFormRouterProxyMgr::UnregisterDeleteFormsCallbackListener()
{
    HILOG_INFO("[%{public}s]call", __FUNCTION__);
    std::lock_guard<std::mutex> lock(registerDeleteFormsMutex_);
    if (deleteFormsCallbackRef_ != nullptr) {
        ani_env *env = FormAniUtil::GetEnvFromVm(deleteFormsCallbackVM_);
        if (env == nullptr) {
            HILOG_ERROR("[%{public}s]null env", __FUNCTION__);
            return;
        }
        ani_status status = env->GlobalReference_Delete(deleteFormsCallbackRef_);
        if (status != ANI_OK) {
            HILOG_ERROR("[%{public}s]GlobalReference_Delete failed,status:%{public}d", __FUNCTION__, status);
            return;
        }
        deleteFormsCallbackRef_ = nullptr;
    }
    deleteFormsCallbackVM_ = nullptr;
}
}
}
}

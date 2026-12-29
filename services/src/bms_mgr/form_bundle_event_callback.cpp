/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#include "bms_mgr/form_bundle_event_callback.h"

#include "feature/bundle_forbidden/form_bundle_forbid_mgr.h"
#include "feature/bundle_lock/form_bundle_lock_mgr.h"
#include "form_mgr/form_mgr_queue.h"
#include "feature/bundle_distributed/form_distributed_mgr.h"
#include "common/util/form_util.h"
#include "bms_mgr/form_bms_helper.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr const char *BMS_EVENT_ADDITIONAL_INFO_CHANGED = "bms.event.ADDITIONAL_INFO_CHANGED";
constexpr const char *KEY_USER_ID = "userId";
constexpr const char *KEY_APP_INDEX = "appIndex";
constexpr int32_t BMS_EVENT_UNINSTALL_STATE = 15;
constexpr const char *EVENT_INFO_TYPE = "type";
} // namespace

FormBundleEventCallback::FormBundleEventCallback()
{
    HILOG_INFO("create");
}

FormBundleEventCallback::~FormBundleEventCallback()
{
    HILOG_INFO("destroy");
}

void FormBundleEventCallback::OnReceiveEvent(const EventFwk::CommonEventData eventData)
{
    const AAFwk::Want& want = eventData.GetWant();
    // action contains the change type of haps.
    std::string action = want.GetAction();
    std::string bundleName = want.GetElement().GetBundleName();
    int userId = want.GetIntParam(KEY_USER_ID, 0);
    // verify data
    if (action.empty() || bundleName.empty()) {
        HILOG_ERROR("empty action/bundleName");
        return;
    }

    HILOG_INFO("action:%{public}s,userId:%{public}d", action.c_str(), userId);

    wptr<FormBundleEventCallback> weakThis = this;
    if (action == EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED) {
        // install
        HILOG_WARN("package added,bundleName:%{public}s,userId:%{public}d", bundleName.c_str(), userId);
        HandleBundleChange(bundleName, userId, true);
    } else if (action == EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED) {
        if (want.GetIntParam(EVENT_INFO_TYPE, 0) == BMS_EVENT_UNINSTALL_STATE) {
            HILOG_WARN("package changed,type is UNINSTALL_STATE");
            return;
        }
        // update
        HILOG_WARN("package changed,bundleName:%{public}s,userId:%{public}d", bundleName.c_str(), userId);
        HandleBundleChange(bundleName, userId, false);
    } else if (action == EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_REMOVED) {
        // uninstall module/bundle
        int appIndex = want.GetIntParam(KEY_APP_INDEX, Constants::MAIN_APP_INDEX);
        HILOG_WARN("package removed,bundleName:%{public}s,userId:%{public}d,appIndex:%{public}d",
            bundleName.c_str(), userId, appIndex);
        HandlePackageRemoved(bundleName, userId, appIndex);
    } else if (action == BMS_EVENT_ADDITIONAL_INFO_CHANGED) {
        // additional info changed
        HILOG_INFO("bundleName:%{public}s additional info changed", bundleName.c_str());
        std::function<void()> taskFunc = [bundleName]() {
            FormEventUtil::HandleAdditionalInfoChanged(bundleName);
        };
        FormMgrQueue::GetInstance().ScheduleTask(0, taskFunc);
    }
}

void FormBundleEventCallback::HandleBundleChange(const std::string &bundleName, int32_t userId,
    const bool needCheckVersion)
{
    std::vector<int32_t> activeList;
    FormUtil::GetActiveUsers(activeList);
    auto iter = std::find(activeList.begin(), activeList.end(), userId);
    if (iter == activeList.end()) {
        activeList.emplace_back(userId);
    }
    HILOG_INFO("active user list len:%{public}zu", activeList.size());
    for (const int32_t userId : activeList) {
        std::function<void()> taskFunc = [bundleName, userId, needCheckVersion]() {
            bool needReload = true;
            FormEventUtil::HandleBundleFormInfoChanged(bundleName, userId, needReload);
            FormEventUtil::HandleUpdateFormCloud(bundleName);
            FormEventUtil::HandleProviderUpdated(bundleName, userId, needReload, needCheckVersion);
        };
        FormMgrQueue::GetInstance().ScheduleTask(0, taskFunc);
    }
}

void FormBundleEventCallback::HandlePackageRemoved(const std::string &bundleName, int32_t userId,
    int32_t appIndex)
{
    if (appIndex != Constants::MAIN_APP_INDEX && appIndex != FormBmsHelper::SECOND_MODE_INDEX) {
        // Clone removed: only remove this clone's forms
        std::function<void()> taskFunc = [bundleName, userId, appIndex]() {
            FormEventUtil::HandleProviderRemoved(bundleName, userId, appIndex);
        };
        FormMgrQueue::GetInstance().ScheduleTask(0, taskFunc);
        return;
    }
    // Main app removed: remove all forms and clean bundle-level state.
    // appIndex matters for the dual-mode secondary (10000): its static form info is
    // per-instance, while bundle-level state below still targets the whole bundle.
    FormEventUtil::HandleBundleFormInfoRemoved(bundleName, userId, appIndex);
    std::function<void()> taskFunc = [bundleName, userId, appIndex]() {
        FormEventUtil::HandleProviderRemoved(bundleName, userId, appIndex);
        // Clear forbidden form db on uninstall; health control resets on reinstall
        FormBundleForbidMgr::GetInstance().SetBundleForbiddenStatus(bundleName, false);
        DistributedModule distributedModule;
        distributedModule.userId = userId;
        FormDistributedMgr::GetInstance().SetBundleDistributedStatus(bundleName, false, distributedModule, appIndex);
        // Align with forbid/distributed: unregister on main/second app uninstall only (clones still hold the key)
        FormBundleLockMgr::GetInstance().SetBundleLockStatus(bundleName, false);
    };
    FormMgrQueue::GetInstance().ScheduleTask(0, taskFunc);
}
} // namespace AppExecFwk
} // namespace OHOS
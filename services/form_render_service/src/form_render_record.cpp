/*
 * Copyright (c) 2023-2026 Huawei Device Co., Ltd.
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

#include "form_render_record.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <iostream>
#include <securec.h>
#include <string>
#include <thread>
#include <unistd.h>
#include <utility>
#include <fstream>
#include <sstream>

#include "configuration_convertor.h"
#include "ecmascript/napi/include/jsnapi.h"
#include "extractor.h"
#include "dfx_dump_catcher.h"
#include "nlohmann/json.hpp"
#include "json_util_form.h"
#include "resource_manager.h"
#include "xcollie/watchdog.h"

#include "fms_log_wrapper.h"
#include "form_constants.h"
#include "form_file_util.h"
#include "form_memory_guard.h"
#include "form_module_checker.h"
#include "form_render_event_report.h"
#include "form_render_service_mgr.h"
#include "form_scoped_qos_promotion.h"
#include "status_mgr_center/form_render_status_task_mgr.h"

namespace OHOS {
namespace AppExecFwk {
namespace FormRender {
namespace {
using namespace OHOS::Global::Resource;
using namespace OHOS::AAFwk::GlobalConfigurationKey;
using namespace OHOS::AppExecFwk::Constants;
using namespace OHOS::AppExecFwk::ConfigurationInner;

constexpr int32_t RENDER_FORM_FAILED = -1;
constexpr int32_t RELOAD_FORM_FAILED = -1;
constexpr int32_t RECYCLE_FORM_FAILED = -1;
#ifdef VERIFY_PLAT_FPGA
constexpr size_t THREAD_BLOCK_TIMEOUT = 200 * 1000;
#else
constexpr size_t THREAD_BLOCK_TIMEOUT = 10 * 1000;
#endif
constexpr int32_t SET_RENDERGROUPENABLEFLAG_CHANGE_FAILED = -1;
constexpr int32_t SET_VISIBLE_CHANGE_FAILED = -1;
constexpr int32_t CHECK_THREAD_TIME = 3;
constexpr size_t THREAD_NAME_LEN = 15;
// Cap JS error field/total size to prevent unbounded allocation (4KB per field, 8KB total)
constexpr size_t MAX_ERROR_FIELD_LEN = 4096;
constexpr size_t MAX_ERROR_TOTAL_LEN = 8192;
constexpr const char *FORM_RENDERER_PROCESS_ON_ADD_SURFACE = "ohos.extra.param.key.process_on_add_surface";
constexpr const char *RENDERING_BLOCK_MONITOR_PREFIX = "RenderingBlockMonitorTask_";
constexpr const char *MEMORY_MONITOR_PREFIX = "MemoryMonitorTask_";

const static std::unordered_map<std::string, int> FORM_IMPERATIVE_MAP = {
    {Constants::TEMPLATE_FORM_IMPERATIVE_FWK_LITE, 0},
    {Constants::TEMPLATE_FORM_IMPERATIVE_FWK_FULL, 0}
};

inline std::string GetThreadNameByBundle(const std::string &bundleName)
{
    if (bundleName.length() <= THREAD_NAME_LEN) {
        return bundleName;
    }
    return bundleName.substr(bundleName.length() - THREAD_NAME_LEN);
}

// compId is the decimal string of a nanosecond timestamp (form_request_data.h);
// lexicographic order breaks across digit-count boundaries, e.g. "9900000000" > "11000000000" but is older.
static bool IsCompIdGreater(const std::string &lhs, const std::string &rhs)
{
    auto isDecimal = [](const std::string &s) {
        return !s.empty() && s.find_first_not_of("0123456789") == std::string::npos;
    };
    if (isDecimal(lhs) && isDecimal(rhs)) {
        if (lhs.size() != rhs.size()) {
            return lhs.size() > rhs.size();
        }
    }
    return lhs > rhs;
}

// Returns the request with the largest compId, or nullptr if the map is empty.
// Callers holding formRequestsMutex_ must keep holding it across the call.
static Ace::FormRequest *FindCurrentRequest(std::unordered_map<std::string, Ace::FormRequest> &formRequests)
{
    Ace::FormRequest *current = nullptr;
    for (auto &entry : formRequests) {
        if (current == nullptr || IsCompIdGreater(entry.second.compId, current->compId)) {
            current = &entry.second;
        }
    }
    return current;
}
}

ThreadState::ThreadState(int32_t maxState) : maxState_(maxState) {}

void ThreadState::ResetState()
{
    state_ = 0;
}

void ThreadState::NextState()
{
    state_++;
}

int32_t ThreadState::GetCurrentState()
{
    return state_;
}

bool ThreadState::IsMaxState()
{
    return state_ >= maxState_;
}

void HandlerDumper::Dump(const std::string &message)
{
    HILOG_INFO("Message=%{public}s", message.c_str());
    dumpInfo_ += message;
}

std::string HandlerDumper::GetTag()
{
    return "";
}

std::string HandlerDumper::GetDumpInfo()
{
    return dumpInfo_;
}

std::shared_ptr<FormRenderRecord> FormRenderRecord::Create(
    const std::string &bundleName, const std::string &uid, bool needMonitored, sptr<IFormSupply> client)
{
    HILOG_INFO("[%{public}s]bundleName is %{public}s,uid is %{public}s", __FUNCTION__, bundleName.c_str(), uid.c_str());
    std::shared_ptr<FormRenderRecord> renderRecord = std::make_shared<FormRenderRecord>(bundleName, uid, client);
    if (!renderRecord) {
        HILOG_ERROR("Create FormRenderRecord failed");
        return nullptr;
    }

    if (!renderRecord->CreateEventHandler(bundleName, needMonitored)) {
        HILOG_ERROR("CreateEventHandler failed");
        return nullptr;
    }
    return renderRecord;
}

FormRenderRecord::FormRenderRecord(
    const std::string &bundleName, const std::string &uid, const sptr<IFormSupply> client) : bundleName_(bundleName),
    uid_(uid), formSupplyClient_(client), formImperativeFwkCntMap_(FORM_IMPERATIVE_MAP)
{
    HILOG_INFO("[%{public}s]bundleName is %{public}s,uid is %{public}s", __FUNCTION__, bundleName.c_str(), uid.c_str());
    threadState_ = std::make_unique<ThreadState>(CHECK_THREAD_TIME);
    formSupplyClient_ = client;
}

FormRenderRecord::~FormRenderRecord()
{
    RemoveWatchDogThreadMonitor();
    /*
    `weak_from_this` cannot be used within the destructor; `Release()` must be called explicitly beforehand
    to clean up `formRendererGroupMap_` on the UI thread. If some groups are still held here, their
    destructor is thread-affine by itself (see ~FormRendererGroup) and safe to run on this thread.
    */
    std::lock_guard<std::mutex> lock(formRequestsMutex_);
    formRequests_.clear();
}

bool FormRenderRecord::HandleHostDied(const sptr<IRemoteObject> hostRemoteObj)
{
    HILOG_INFO("Form host is died,clean resources");
    std::vector<int64_t> diedFormIds;
    std::vector<std::pair<int64_t, std::string>> diedCompIds;
    CollectDiedFormIdsFromHostsMap(hostRemoteObj, diedFormIds);
    // hostsMapForFormId_ may be out of sync with formRequests_ (e.g. host token was not recorded
    // when rendering); collect the requests owned by the dead host from formRequests_ too.
    CollectDiedRequestsFromFormRequests(hostRemoteObj, diedFormIds, diedCompIds);
    CleanResourcesOfDiedHost(diedFormIds, diedCompIds);

    FormRenderServiceMgr::GetInstance().SetCriticalTrueOnFormActivity();
    std::lock_guard<std::mutex> lock(hostsMapMutex_);
    return hostsMapForFormId_.empty();
}

void FormRenderRecord::CollectDiedFormIdsFromHostsMap(const sptr<IRemoteObject> hostRemoteObj,
    std::vector<int64_t> &diedFormIds)
{
    std::lock_guard<std::mutex> lock(hostsMapMutex_);
    for (auto iter = hostsMapForFormId_.begin(); iter != hostsMapForFormId_.end();) {
        std::unordered_set<sptr<IRemoteObject>, RemoteObjHash> &hosts = iter->second;
        // Remove the dead host token recorded for this form.
        hosts.erase(hostRemoteObj);
        // The death notification may carry a different proxy wrapper of the same dead process;
        // prune host tokens whose objects are already dead.
        for (auto hostIter = hosts.begin(); hostIter != hosts.end();) {
            if ((*hostIter != nullptr) && (*hostIter)->IsObjectDead()) {
                hostIter = hosts.erase(hostIter);
            } else {
                ++hostIter;
            }
        }
        if (hosts.empty()) {
            diedFormIds.push_back(iter->first);
            iter = hostsMapForFormId_.erase(iter);
        } else {
            ++iter;
        }
    }
}

void FormRenderRecord::CollectDiedRequestsFromFormRequests(const sptr<IRemoteObject> hostRemoteObj,
    std::vector<int64_t> &diedFormIds, std::vector<std::pair<int64_t, std::string>> &diedCompIds)
{
    std::lock_guard<std::mutex> lock(formRequestsMutex_);
    for (auto iter = formRequests_.begin(); iter != formRequests_.end(); ++iter) {
        const int64_t formId = iter->first;
        if (iter->second.empty() ||
            std::find(diedFormIds.begin(), diedFormIds.end(), formId) != diedFormIds.end()) {
            // Already fully cleaned via hostsMapForFormId_.
            continue;
        }
        bool hasAliveRequest = false;
        std::vector<std::string> deadCompIdsOfForm;
        for (const auto &request : iter->second) {
            auto hostToken = request.second.want.GetRemoteObject(Constants::PARAM_FORM_HOST_TOKEN);
            if (hostToken == nullptr || (hostToken != hostRemoteObj && !hostToken->IsObjectDead())) {
                // Requests of other hosts or without host token may still be alive; keep them.
                hasAliveRequest = true;
                continue;
            }
            deadCompIdsOfForm.push_back(request.first);
        }
        if (!hasAliveRequest) {
            diedFormIds.push_back(formId);
        } else {
            for (const auto &compId : deadCompIdsOfForm) {
                diedCompIds.emplace_back(formId, compId);
            }
        }
    }
}

void FormRenderRecord::CleanResourcesOfDiedHost(const std::vector<int64_t> &diedFormIds,
    const std::vector<std::pair<int64_t, std::string>> &diedCompIds)
{
    // DeleteRenderRecord posts a sync task to the JS thread; call it outside the locks
    // to avoid nested locks and holding locks across threads.
    for (const auto &formId : diedFormIds) {
        HILOG_INFO("Clean resources of died host,formId:%{public}" PRId64, formId);
        DeleteRecycledFormCompIds(formId);
        bool isRenderGroupEmpty = false;
        DeleteRenderRecord(formId, "", nullptr, isRenderGroupEmpty);
    }
    for (const auto &diedCompId : diedCompIds) {
        HILOG_INFO("Clean resources of died host,formId:%{public}" PRId64 ",compId:%{public}s",
            diedCompId.first, diedCompId.second.c_str());
        bool isRenderGroupEmpty = false;
        DeleteRenderRecord(diedCompId.first, diedCompId.second, nullptr, isRenderGroupEmpty);
    }
}

void FormRenderRecord::DeleteRendererGroup(int64_t formId)
{
    std::shared_ptr<EventHandler> eventHandler = GetEventHandler();
    if (eventHandler == nullptr) {
        HILOG_ERROR("[%{public}s]null eventHandler", __FUNCTION__);
        return;
    }

    auto task = [weak = weak_from_this(), formId]() {
        auto renderRecord = weak.lock();
        if (renderRecord == nullptr) {
            HILOG_ERROR("[%{public}s]null renderRecord", __FUNCTION__);
            return;
        }

        renderRecord->HandleDeleteRendererGroup(formId);
    };

    eventHandler->PostSyncTask(task, "DeleteRendererGroup");
}

void FormRenderRecord::HandleDeleteRendererGroup(int64_t formId)
{
    std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
    formRendererGroupMap_.erase(formId);
    DeleteFormLocation(formId);
}

bool FormRenderRecord::CreateEventHandler(const std::string &bundleName, bool needMonitored)
{
    if (eventHandler_) {
        HILOG_DEBUG("EventHandle is exist,no need to create a new one");
        return true;
    }
    // Create event runner
    if (eventRunner_ == nullptr) {
        eventRunner_ = EventRunner::Create(GetThreadNameByBundle(bundleName));
        if (eventRunner_ == nullptr) {
            HILOG_ERROR("Create event runner Failed");
            return false;
        }
    }
    // Create event handler
    eventHandler_ = std::make_shared<EventHandler>(eventRunner_);
    if (eventHandler_ == nullptr) {
        HILOG_ERROR("Create event handler failed");
        return false;
    }

    if (needMonitored && !hasMonitor_) {
        std::weak_ptr<FormRenderRecord> thisWeakPtr(shared_from_this());
        auto task = [thisWeakPtr]() {
            auto renderRecord = thisWeakPtr.lock();
            if (renderRecord == nullptr) {
                HILOG_ERROR("[%{public}s]null renderRecord", __FUNCTION__);
                return;
            }
            renderRecord->jsThreadId_ = getproctid();
            renderRecord->processId_ = getprocpid();
            HILOG_INFO("Get thread %{public}d and psid %{public}d", renderRecord->jsThreadId_,
                renderRecord->processId_);
        };
        eventHandler_->PostHighPriorityTask(task, "GotJSThreadId");

        hasMonitor_.store(true);
        AddWatchDogThreadMonitor();
    }

    return true;
}

void FormRenderRecord::AddWatchDogThreadMonitor()
{
    HILOG_INFO("add watchDog monitor,bundleName is %{public}s,uid is %{public}s",
        bundleName_.c_str(), uid_.c_str());

    auto threadBlockMonitorTask = [weak = weak_from_this()]() {
        auto renderRecord = weak.lock();
        if (renderRecord) {
            renderRecord->Timer();
        }
    };
    OHOS::HiviewDFX::Watchdog::GetInstance().RunPeriodicalTask(RENDERING_BLOCK_MONITOR_PREFIX + bundleName_,
        threadBlockMonitorTask, THREAD_BLOCK_TIMEOUT);
}

void FormRenderRecord::RemoveWatchDogThreadMonitor()
{
    HILOG_INFO("remove watchDog monitor,bundleName:%{public}s", bundleName_.c_str());
    OHOS::HiviewDFX::Watchdog::GetInstance().RemovePeriodicalTask(RENDERING_BLOCK_MONITOR_PREFIX + bundleName_);
    OHOS::HiviewDFX::Watchdog::GetInstance().RemovePeriodicalTask(MEMORY_MONITOR_PREFIX + bundleName_);
}

void FormRenderRecord::OnRenderingBlock(const std::string &bundleName)
{
    sptr<IFormSupply> formSupplyClient = GetFormSupplyClient();

    if (formSupplyClient == nullptr) {
        HILOG_ERROR("[%{public}s]null formSupplyClient", __FUNCTION__);
        return;
    }

    formSupplyClient->OnRenderingBlock(bundleName);
}

void FormRenderRecord::OnNotifyRefreshForm(const int64_t &formId)
{
    sptr<IFormSupply> formSupplyClient = GetFormSupplyClient();

    if (formSupplyClient == nullptr) {
        HILOG_ERROR("[%{public}s]null formSupplyClient", __FUNCTION__);
        return;
    }

    formSupplyClient->OnNotifyRefreshForm(formId);
}

void FormRenderRecord::Timer()
{
    TaskState taskState = RunTask();
    if (taskState == TaskState::BLOCK) {
        HILOG_ERROR("FRS block happened when bundleName is %{public}s,uid is %{public}s",
            bundleName_.c_str(), uid_.c_str());
        OHOS::HiviewDFX::DfxDumpCatcher dumplog;
        std::string traceStr;
        bool ret = dumplog.DumpCatch(processId_, jsThreadId_, traceStr);
        if (ret) {
            HILOG_INFO("Print block form's process id %{public}d and thread %{public}d call stack %{public}s",
                processId_, jsThreadId_, traceStr.c_str());
        }
        FormRenderEventReport::SendBlockFaultEvent(bundleName_, "THREAD_BLOCK_" +
            std::to_string(THREAD_BLOCK_TIMEOUT) + "ms", traceStr);
        OnRenderingBlock(bundleName_);
    }
}

TaskState FormRenderRecord::RunTask()
{
    auto eventHandler = GetEventHandler();
    if (eventHandler == nullptr) {
        HILOG_DEBUG("null eventHandler when bundleName %{public}s", bundleName_.c_str());
        return TaskState::NO_RUNNING;
    }

    std::unique_lock<std::mutex> lock(watchDogMutex_);
    if (!threadIsAlive_) {
        threadState_->NextState();
        HILOG_INFO("FRS block happened with threadState is %{public}d when bundleName is %{public}s",
            threadState_->GetCurrentState(), bundleName_.c_str());
        DumpEventHandler();
        return threadState_->IsMaxState() ? TaskState::BLOCK : TaskState::RUNNING;
    }

    threadIsAlive_ = false;
    std::weak_ptr<FormRenderRecord> thisWeakPtr(shared_from_this());
    auto checkTask = [thisWeakPtr] () {
        auto renderRecord = thisWeakPtr.lock();
        if (renderRecord == nullptr) {
            HILOG_ERROR("[%{public}s]null renderRecord", __FUNCTION__);
            return;
        }

        renderRecord->MarkThreadAlive();
    };

    if (eventHandler == nullptr) {
        return TaskState::NO_RUNNING;
    }

    if (!eventHandler->PostTask(checkTask, "Watchdog Task", 0, AppExecFwk::EventQueue::Priority::IMMEDIATE)) {
        HILOG_ERROR("Watchdog checkTask postTask false");
    }

    return TaskState::RUNNING;
}

void FormRenderRecord::DumpEventHandler()
{
    auto eventHandler = GetEventHandler();
    if (eventHandler == nullptr) {
        return;
    }

    HandlerDumper handlerDumper;
    eventHandler->Dump(handlerDumper);
}

void FormRenderRecord::MarkThreadAlive()
{
    std::unique_lock<std::mutex> lock(watchDogMutex_);
    threadIsAlive_ = true;
    threadState_->ResetState();
}

void FormRenderRecord::MarkRenderFormTaskDone(int32_t renderType)
{
    if (renderType == Constants::RENDER_FORM) {
        renderFormTasksNum--;
    }
}

bool FormRenderRecord::HasRenderFormTask()
{
    return renderFormTasksNum > 0;
}

int32_t FormRenderRecord::UpdateRenderRecord(const FormJsInfo &formJsInfo, const Want &want,
    const sptr<IRemoteObject> hostRemoteObj)
{
    auto renderType = want.GetIntParam(Constants::FORM_RENDER_TYPE_KEY, Constants::RENDER_FORM);
    if (renderType == Constants::RENDER_FORM) {
        // Manager delegate proxy invalid, do not render form
        if (!CheckManagerDelegateValid(formJsInfo, want)) {
            HILOG_WARN("Form node has been released");
            return ERR_APPEXECFWK_FORM_FORM_NODE_RELEASED;
        }
        bool formIsVisible = want.GetBoolParam(Constants::FORM_IS_VISIBLE, false);
        RecordFormVisibility(formJsInfo.formId, formIsVisible);
    }
    int32_t formLocation = want.GetIntParam(Constants::FORM_LOCATION_KEY, -1);
    FormLocationInfo location = { formJsInfo.formName, formLocation };
    RecordFormLocation(formJsInfo.formId, location);
    {
        // Some resources need to be initialized in a JS thread
        if (GetEventHandler(true, formJsInfo.isDynamic) == nullptr) {
            HILOG_ERROR("[%{public}s]null eventHandler", __FUNCTION__);
            return ERR_APPEXECFWK_FORM_EVENT_HANDLER_NULL;
        }
        std::shared_ptr<EventHandler> eventHandler = GetEventHandler();

        sptr<IFormSupply> formSupplyClient = GetFormSupplyClient();
        if (formSupplyClient == nullptr) {
            HILOG_ERROR("[%{public}s]null formSupplyClient", __FUNCTION__);
            return ERR_APPEXECFWK_FORM_COMMON_CODE;
        }

        UpdateFormRequest(formJsInfo, want);

        std::weak_ptr<FormRenderRecord> thisWeakPtr(shared_from_this());
        auto task = [thisWeakPtr, formJsInfo, want, formSupplyClient, renderType]() {
            auto renderRecord = thisWeakPtr.lock();
            if (renderRecord == nullptr) {
                HILOG_ERROR("null renderRecord,formId:%{public}" PRId64, formJsInfo.formId);
                std::string eventId = want.GetStringParam(Constants::FORM_STATUS_EVENT_ID);
                FormRenderStatusTaskMgr::GetInstance().OnRenderFormDone(formJsInfo.formId,
                    FormFsmEvent::RENDER_FORM_FAIL, eventId, formSupplyClient);
                return;
            }
            renderRecord->HandleUpdateRenderRecord(formJsInfo, want, formSupplyClient, renderType);
        };
        if (eventHandler == nullptr) {
            HILOG_ERROR("[%{public}s]null eventHandler", __FUNCTION__);
            return RENDER_FORM_FAILED;
        }
        if (renderType == Constants::RENDER_FORM) {
            renderFormTasksNum++;
        }
        eventHandler->PostTask(task, "UpdateRenderRecord");
    }

    return AddHostByFormId(formJsInfo.formId, hostRemoteObj);
}

void FormRenderRecord::HandleUpdateRenderRecord(const FormJsInfo &formJsInfo, const Want &want,
    const sptr<IFormSupply> &formSupplyClient, int32_t renderType)
{
    FormScopedQosPromotion scopedPromotion(want.GetIntParam(Constants::FORM_LOCATION_KEY, -1));
    HandleUpdateInJsThread(formJsInfo, want);
    MarkRenderFormTaskDone(renderType);
    std::string eventId = want.GetStringParam(Constants::FORM_STATUS_EVENT_ID);
    FormRenderStatusTaskMgr::GetInstance().OnRenderFormDone(formJsInfo.formId,
        FormFsmEvent::RENDER_FORM_DONE, eventId, formSupplyClient);
    bool isVisible = IsFormVisible(formJsInfo.formId);
    if (renderType == Constants::RENDER_FORM && !isVisible) {
        // after FRS restart, if form invisible, need to reset form invisible status.
        HandleSetVisibleChange(formJsInfo.formId, isVisible);
    }
}

void FormRenderRecord::DeleteRenderRecord(int64_t formId, const std::string &compId,
    const sptr<IRemoteObject> hostRemoteObj, bool &isRenderGroupEmpty)
{
    // Some resources need to be deleted in a JS thread
    HILOG_INFO("Delete some resources formId:%{public}" PRId64 ",%{public}s", formId, compId.c_str());
    std::shared_ptr<EventHandler> eventHandler = GetEventHandler();
    if (eventHandler == nullptr) {
        HILOG_ERROR("[%{public}s]null eventHandler", __FUNCTION__);
        DeleteFormRequest(formId, compId);
        RecordFormVisibility(formId, false);
        return;
    }

    auto task = [weak = weak_from_this(), formId, compId, &isRenderGroupEmpty]() {
        auto renderRecord = weak.lock();
        if (renderRecord == nullptr) {
            HILOG_ERROR("[%{public}s]null renderRecord", __FUNCTION__);
            return;
        }

        FormMemoryGuard memoryGuard;
        isRenderGroupEmpty = renderRecord->HandleDeleteInJsThread(formId, compId);
        renderRecord->DeleteFormRequest(formId, compId);
    };

    if (hostRemoteObj != nullptr) {
        DeleteHostRemoteObjByFormId(formId, hostRemoteObj);
    }
    if (eventHandler == nullptr) {
        return;
    }
    eventHandler->PostSyncTask(task, "DeleteRenderRecord");
}

bool FormRenderRecord::IsEmpty()
{
    bool rendererEmpty = false;
    bool formRequestsEmpty = false;
    {
        std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
        rendererEmpty = formRendererGroupMap_.empty();
    }
    {
        std::lock_guard<std::mutex> lock(formRequestsMutex_);
        formRequestsEmpty = formRequests_.empty();
    }
    return rendererEmpty && formRequestsEmpty;
}

bool FormRenderRecord::IsRenderGroupEmpty()
{
    std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
    return formRendererGroupMap_.empty();
}

std::string FormRenderRecord::GetUid() const
{
    return uid_;
}

bool FormRenderRecord::CreateRuntime(const FormJsInfo &formJsInfo)
{
    if (runtime_) {
        HILOG_DEBUG("runtime is exist,no need to create a new one");
        return true;
    }

    std::shared_ptr<EventRunner> eventRunner;
    {
        std::lock_guard<std::mutex> lock(eventHandlerMutex_);
        eventRunner = eventRunner_;
    }
    if (eventRunner == nullptr) {
        HILOG_ERROR("null eventRunner_");
        return false;
    }

    AbilityRuntime::Runtime::Options options = CreateRuntimeOptions(formJsInfo, eventRunner);
    runtime_ = std::make_shared<JsFormRuntime>();
    if (runtime_ == nullptr) {
        HILOG_ERROR("[%{public}s]Create runtime Failed", __FUNCTION__);
        return false;
    }
    if (!runtime_->Init(options)) {
        HILOG_ERROR("Init runtime Failed");
    }
    hapPath_ = formJsInfo.jsFormCodePath;
    runtime_->SetLocalFontCollectionMaxSize();
    RegisterResolveBufferCallback();
    bool ret = runtime_->InsertHapPath(formJsInfo.bundleName, formJsInfo.moduleName, formJsInfo.jsFormCodePath);
    if (!ret) {
        HILOG_ERROR("[%{public}s]InsertHapPath Failed", __FUNCTION__);
    }

    std::string target = Constants::TEMPLATE_FORM_IMPERATIVE_FWK_NONE;
    {
        std::lock_guard<std::mutex> cntLock(formImperativeFwkCntMapMutex_);
        if (formImperativeFwkCntMap_[Constants::TEMPLATE_FORM_IMPERATIVE_FWK_FULL] > 0) {
            target = Constants::TEMPLATE_FORM_IMPERATIVE_FWK_FULL;
        } else if (formImperativeFwkCntMap_[Constants::TEMPLATE_FORM_IMPERATIVE_FWK_LITE] > 0) {
            target = Constants::TEMPLATE_FORM_IMPERATIVE_FWK_LITE;
        }
    }
    runtime_->SetTemplateFormImperativeFwk(target);
    RegisterUncatchableErrorHandler();
    return true;
}

AbilityRuntime::Runtime::Options FormRenderRecord::CreateRuntimeOptions(const FormJsInfo &formJsInfo,
    const std::shared_ptr<EventRunner> &eventRunner)
{
    AbilityRuntime::Runtime::Options options;
    options.bundleName = formJsInfo.bundleName;
    options.codePath = Constants::LOCAL_CODE_PATH;
    options.eventRunner = eventRunner;
    options.hapPath = formJsInfo.jsFormCodePath;
    options.loadAce = true;
    options.isBundle = true;
    options.isUnique = true;
    options.isFormRender = true;
    options.moduleCheckerDelegate = std::make_shared<FormModuleChecker>();
    SetPkgContextInfoMap(formJsInfo, options);
    return options;
}

bool FormRenderRecord::UpdateRuntime(const FormJsInfo &formJsInfo)
{
    if (IsFormContextExist(formJsInfo)) {
        HILOG_DEBUG("context is exist.%{public}s", formJsInfo.bundleName.c_str());
        return false;
    }
    if (!runtime_) {
        HILOG_ERROR("runtime is not exist.%{public}s", formJsInfo.bundleName.c_str());
        return false;
    }
    std::string moduleName = formJsInfo.moduleName;
    HILOG_INFO("update runtime for bundle:%{public}s,module %{public}s",
        formJsInfo.bundleName.c_str(), moduleName.c_str());
    AbilityRuntime::Runtime::Options options;
    SetPkgContextInfoMap(formJsInfo, options);
    auto contextInfo = options.pkgContextInfoJsonStringMap.find(moduleName);
    if (contextInfo != options.pkgContextInfoJsonStringMap.end()) {
        auto pkgNameInfo = options.packageNameList.find(moduleName);
        std::string packageName;
        if (pkgNameInfo != options.packageNameList.end()) {
            packageName = pkgNameInfo->second;
        }
        if (runtime_->GetLanguage() == AbilityRuntime::Runtime::Language::JS) {
            (static_cast<AbilityRuntime::JsRuntime&>(*runtime_)).SetPkgContextInfoJson(moduleName, contextInfo->second,
                packageName);
            HILOG_INFO("%{public}s load components of new module %{public}s",
                formJsInfo.bundleName.c_str(), moduleName.c_str());
            (static_cast<AbilityRuntime::JsRuntime&>(*runtime_)).ReloadFormComponent();
        }
    }
    bool ret = runtime_->InsertHapPath(formJsInfo.bundleName, formJsInfo.moduleName, formJsInfo.jsFormCodePath);
    if (!ret) {
        HILOG_ERROR("[%{public}s]InsertHapPath Failed", __FUNCTION__);
    }

    AddFormImperativeFwkCnt(formJsInfo);
    UpdateFormImperativeFwkCnt(formJsInfo.formId, ADD_IMPERATIVE_FORM);
    return true;
}

void FormRenderRecord::AddFormImperativeFwkCnt(const FormJsInfo &formJsInfo)
{
    std::lock_guard<std::mutex> lock(formImperativeFwkMapMutex_);
    formImperativeFwkMap_[formJsInfo.formId] = formJsInfo.templateFormImperativeFwk;
}

void FormRenderRecord::UpdateFormImperativeFwkCnt(const int64_t formId, int num)
{
    std::string target = Constants::TEMPLATE_FORM_IMPERATIVE_FWK_NONE;
    std::string templateFormImperativeFwk;
    {
        std::lock_guard<std::mutex> lock(formImperativeFwkMapMutex_);
        auto iter = formImperativeFwkMap_.find(formId);
        if (iter == formImperativeFwkMap_.end()) {
            return ;
        }
        templateFormImperativeFwk = iter->second;
        if (num == DEL_IMPERATIVE_FORM) {
            formImperativeFwkMap_.erase(iter);
        }
    }
    {
        std::lock_guard<std::mutex> cntLock(formImperativeFwkCntMapMutex_);
        if (formImperativeFwkCntMap_.find(templateFormImperativeFwk) == formImperativeFwkCntMap_.end()) {
            return;
        }
        HILOG_INFO("formImperativeFwk:%{public}s isAdd:%{public}d formId:%{public}" PRId64,
            templateFormImperativeFwk.c_str(), num, formId);
        formImperativeFwkCntMap_[templateFormImperativeFwk] += num;
        if (formImperativeFwkCntMap_[templateFormImperativeFwk] < 0) {
            formImperativeFwkCntMap_[templateFormImperativeFwk] = 0;
        }
        if (formImperativeFwkCntMap_[Constants::TEMPLATE_FORM_IMPERATIVE_FWK_FULL] > 0) {
            target = Constants::TEMPLATE_FORM_IMPERATIVE_FWK_FULL;
        } else if (formImperativeFwkCntMap_[Constants::TEMPLATE_FORM_IMPERATIVE_FWK_LITE] > 0) {
            target = Constants::TEMPLATE_FORM_IMPERATIVE_FWK_LITE;
        }
    }
    if (runtime_) {
        runtime_->SetTemplateFormImperativeFwk(target);
    }
}

bool FormRenderRecord::SetPkgContextInfoMap(const FormJsInfo &formJsInfo, AbilityRuntime::Runtime::Options &options)
{
    std::map<std::string, std::string> pkgContextInfoJsonStringMap;
    for (auto modulePkgNamePair : formJsInfo.modulePkgNameMap) {
        nlohmann::json moduleInfos = SafeJsonParse(modulePkgNamePair.second);
        if (moduleInfos.is_discarded()) {
            HILOG_ERROR("fail parse modulePkgNamePair");
            continue;
        }
        std::string pkgName = "";
        std::string hapPath = "";
        if (moduleInfos.contains(Constants::MODULE_PKG_NAME_KEY) &&
            moduleInfos.at(Constants::MODULE_PKG_NAME_KEY).is_string()) {
            pkgName = moduleInfos[Constants::MODULE_PKG_NAME_KEY].get<std::string>();
            options.packageNameList[modulePkgNamePair.first] = pkgName;
        }
        if (moduleInfos.contains(Constants::MODULE_HAP_PATH_KEY) &&
            moduleInfos.at(Constants::MODULE_HAP_PATH_KEY).is_string()) {
            hapPath = moduleInfos[Constants::MODULE_HAP_PATH_KEY].get<std::string>();
            pkgContextInfoJsonStringMap[modulePkgNamePair.first] = hapPath;
        }
        HILOG_INFO("module:%{public}s,pkgName:%{public}s,hapPath:%{public}s",
            modulePkgNamePair.first.c_str(), pkgName.c_str(), hapPath.c_str());
    }
    if (!pkgContextInfoJsonStringMap.empty()) {
        HILOG_INFO("set pkgContextInfoJsonStringMap for %{public}s", formJsInfo.bundleName.c_str());
        options.pkgContextInfoJsonStringMap = pkgContextInfoJsonStringMap;
    }
    return true;
}

void FormRenderRecord::SetConfiguration(const std::shared_ptr<OHOS::AppExecFwk::Configuration>& config)
{
    std::lock_guard<std::mutex> lock(configurationMutex_);
    if (configuration_) {
        auto checkConfigItem = {SYSTEM_COLORMODE, SYSTEM_LANGUAGE, SYSTEM_FONT_SIZE_SCALE, SYSTEM_FONT_WEIGHT_SCALE};
        for (const auto& item: checkConfigItem) {
            std::string value = config->GetItem(item);
            if (!value.empty()) {
                configuration_->AddItem(item, value);
            }
        }
    } else {
        configuration_ = config;
    }
}

std::shared_ptr<OHOS::AppExecFwk::Configuration> FormRenderRecord::GetConfiguration()
{
    std::lock_guard<std::mutex> lock(configurationMutex_);
    if (configuration_ == nullptr) {
        return std::make_shared<AppExecFwk::Configuration>();
    } else {
        return std::make_shared<AppExecFwk::Configuration>(*configuration_);
    }
}

void FormRenderRecord::ResetFormConfiguration(const std::shared_ptr<OHOS::AppExecFwk::Configuration> &config,
    const Want &want)
{
    std::lock_guard<std::mutex> lock(configurationMutex_);
    if (!config) {
        HILOG_INFO("config is nullptr");
        return;
    }
    std::string colorModeTag = "";
    std::string languageTag = "";
    if (configuration_ != nullptr) {
        colorModeTag = configuration_->GetItem(SYSTEM_COLORMODE);
        languageTag = configuration_->GetItem(SYSTEM_LANGUAGE);
    }

    std::string colorMode = AppExecFwk::GetColorModeStr(
        want.GetIntParam(PARAM_FORM_COLOR_MODE_KEY, ColorMode::COLOR_MODE_NOT_SET));
    if (!colorMode.empty() && colorMode != COLOR_MODE_AUTO) {
        config->AddItem(SYSTEM_COLORMODE, colorMode);
    } else if (!colorModeTag.empty()) {
        config->AddItem(SYSTEM_COLORMODE, colorModeTag);
    }

    if (!languageTag.empty()) {
        config->AddItem(SYSTEM_LANGUAGE, languageTag);
    }
}

std::shared_ptr<AbilityRuntime::Context> FormRenderRecord::GetContext(const FormJsInfo &formJsInfo, const Want &want)
{
    {
        std::lock_guard<std::mutex> lock(contextsMapMutex_);
        auto iter = contextsMapForModuleName_.find(GenerateContextKey(formJsInfo));
        if (iter != contextsMapForModuleName_.end()) {
            if (iter->second == nullptr) {
                HILOG_WARN("null Context,bundle name is %{public}s", formJsInfo.bundleName.c_str());
                return nullptr;
            }
            auto applicationInfo = iter->second->GetApplicationInfo();
            if (applicationInfo != nullptr) {
                uint32_t apiCompatibleVersion =
                    static_cast<uint32_t>(want.GetIntParam(Constants::FORM_COMPATIBLE_VERSION_KEY, 0));
                if (apiCompatibleVersion != 0) {
                    applicationInfo->apiCompatibleVersion = apiCompatibleVersion;
                }
                HILOG_INFO("bundleName:%{public}s,apiCompatibleVersion:%{public}d",
                    formJsInfo.bundleName.c_str(),
                    applicationInfo->apiCompatibleVersion);
            }

            std::shared_ptr<OHOS::AppExecFwk::Configuration> config = iter->second->GetConfiguration();
            if (config != nullptr) {
                ResetFormConfiguration(config, want);
            }
            return iter->second;
        }
    }

    return CreateContext(formJsInfo, want);
}

std::shared_ptr<AbilityRuntime::Context> FormRenderRecord::CreateContext(const FormJsInfo &formJsInfo, const Want &want)
{
    auto context = std::make_shared<AbilityRuntime::ContextImpl>();
    if (context == nullptr) {
        HILOG_ERROR("[%{public}s]Create context failed", __FUNCTION__);
        return nullptr;
    }

    std::shared_ptr<OHOS::AppExecFwk::Configuration> config = GetConfiguration();
    std::string colorMode =
        AppExecFwk::GetColorModeStr(want.GetIntParam(PARAM_FORM_COLOR_MODE_KEY, ColorMode::COLOR_MODE_NOT_SET));
    if (!colorMode.empty() && colorMode != COLOR_MODE_AUTO) {
        config->AddItem(SYSTEM_COLORMODE, colorMode);
    }

    context->SetConfiguration(config);
    AppExecFwk::HapModuleInfo hapModuleInfo;
    hapModuleInfo.name = formJsInfo.moduleName;
    hapModuleInfo.hapPath = formJsInfo.jsFormCodePath;
    hapModuleInfo.compileMode = static_cast<CompileMode>(
        want.GetIntParam(Constants::FORM_COMPILE_MODE_KEY, static_cast<int32_t>(CompileMode::ES_MODULE)));
    context->InitHapModuleInfo(hapModuleInfo);
    auto applicationInfo = std::make_shared<AppExecFwk::ApplicationInfo>();
    applicationInfo->bundleName = formJsInfo.bundleName;
    applicationInfo->apiCompatibleVersion =
        static_cast<uint32_t>(want.GetIntParam(Constants::FORM_COMPATIBLE_VERSION_KEY, 0));
    applicationInfo->apiTargetVersion = static_cast<int32_t>(want.GetIntParam(Constants::FORM_TARGET_VERSION_KEY, 0));
    applicationInfo->isSystemApp = want.GetBoolParam(Constants::FORM_IS_SYSTEM_APP_KEY, false);
    context->SetApplicationInfo(applicationInfo);
    HILOG_DEBUG("bundleName is %{public}s,moduleName is %{public}s",
        formJsInfo.bundleName.c_str(), formJsInfo.moduleName.c_str());

    std::lock_guard<std::mutex> lock(contextsMapMutex_);
    contextsMapForModuleName_.emplace(GenerateContextKey(formJsInfo), context);
    return context;
}

std::shared_ptr<Ace::FormRendererGroup> FormRenderRecord::GetFormRendererGroup(const FormJsInfo &formJsInfo,
    const std::shared_ptr<AbilityRuntime::Context> &context, const std::shared_ptr<AbilityRuntime::Runtime> &runtime)
{
    if (GetEventHandlerNeedReset()) {
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
    auto key = formJsInfo.formId;
    auto iter = formRendererGroupMap_.find(key);
    if (iter != formRendererGroupMap_.end()) {
        return iter->second;
    }

    auto formRendererGroup = CreateFormRendererGroupLock(context, runtime);
    if (formRendererGroup != nullptr) {
        HILOG_INFO("formRendererGroupMap emplace formId:%{public}s", std::to_string(key).c_str());
        formRendererGroupMap_.emplace(key, formRendererGroup);
        RecordFormVisibility(key, true);
    }
    return formRendererGroup;
}

std::shared_ptr<Ace::FormRendererGroup> FormRenderRecord::CreateFormRendererGroupLock(
    const std::shared_ptr<AbilityRuntime::Context> &context, const std::shared_ptr<AbilityRuntime::Runtime> &runtime)
{
    std::shared_ptr<EventHandler> eventHandler = GetEventHandler();
    if (eventHandler == nullptr) {
        return nullptr;
    }
    auto formRendererGroup = Ace::FormRendererGroup::Create(context, runtime, eventHandler);
    if (formRendererGroup == nullptr) {
        HILOG_ERROR("[%{public}s]Create formRendererGroup failed", __FUNCTION__);
        return nullptr;
    }
    return formRendererGroup;
}

void FormRenderRecord::UpdateFormRequest(const FormJsInfo &formJsInfo, const Want &want)
{
    auto renderType = want.GetIntParam(Constants::FORM_RENDER_TYPE_KEY, Constants::RENDER_FORM);
    HILOG_DEBUG("[%{public}s]renderType is %{public}d", __FUNCTION__, renderType);
    if (renderType == Constants::RENDER_FORM) {
        AddFormRequest(formJsInfo, want);
        return;
    }

    std::lock_guard<std::mutex> lock(formRequestsMutex_);
    auto requestsIter = formRequests_.find(formJsInfo.formId);
    if (requestsIter == formRequests_.end()) {
        return;
    }

    for (auto &iter : requestsIter->second) {
        iter.second.formJsInfo = formJsInfo.CopyFormJsInfoWithoutFormData();
    }
}

int32_t FormRenderRecord::HandleUpdateInJsThread(const FormJsInfo &formJsInfo, const Want &want)
{
    HILOG_INFO("Update record in js thread,formId:%{public}s", std::to_string(formJsInfo.formId).c_str());
    bool ret = BeforeHandleUpdateForm(formJsInfo);
    if (!ret) {
        HILOG_ERROR("Handle Update Form prepare failed");
        return ERR_APPEXECFWK_FORM_RUNTIME_FAILED;
    }

    return HandleUpdateForm(formJsInfo, want);
}

bool FormRenderRecord::BeforeHandleUpdateForm(const FormJsInfo &formJsInfo)
{
    MarkThreadAlive();
    if (runtime_ == nullptr) {
        if (!CreateRuntime(formJsInfo)) {
            HILOG_ERROR("[%{public}s]Create runtime failed", __FUNCTION__);
            return false;
        }
    } else {
        UpdateRuntime(formJsInfo);
    }
    return true;
}

int32_t FormRenderRecord::HandleUpdateForm(const FormJsInfo &formJsInfo, const Want &want)
{
    auto renderType = want.GetIntParam(Constants::FORM_RENDER_TYPE_KEY, Constants::RENDER_FORM);
    HILOG_DEBUG("[%{public}s]renderType is %{public}d", __FUNCTION__, renderType);
    if (renderType == Constants::RENDER_FORM) {
        AddRenderer(formJsInfo, want);
        return ERR_OK;
    }

    std::unordered_map<std::string, Ace::FormRequest> formRequests;
    if (!GetFormRequestByFormId(formJsInfo.formId, formRequests)) {
        OnNotifyRefreshForm(formJsInfo.formId);
        return ERR_APPEXECFWK_FORM_NOT_EXIST_FORM_REQUEST;
    }
    const Ace::FormRequest *currentRequest = FindCurrentRequest(formRequests);
    std::string compMaxId = (currentRequest != nullptr) ? currentRequest->compId : "0";

    bool isDynamicFormNeedRecover = false;
    for (const auto& iter : formRequests) {
        auto formRequest = iter.second;
        if (!formRequest.hasRelease) {
            UpdateRenderer(formJsInfo);
            continue;
        }
        if (formJsInfo.isDynamic) {
            isDynamicFormNeedRecover = true;
            continue;
        }
        if (compMaxId == formRequest.compId) {
            AddRenderer(formJsInfo, formRequest.want);
            UpdateFormRequestReleaseState(formJsInfo.formId, formRequest.compId, false);
        }
    }

    if (isDynamicFormNeedRecover) {
        std::string statusData = want.GetStringParam(Constants::FORM_STATUS_DATA);
        bool isHandleClickEvent = false;
        HandleRecoverForm(formJsInfo, statusData, isHandleClickEvent);
    }

    return ERR_OK;
}

void FormRenderRecord::AddRenderer(const FormJsInfo &formJsInfo, const Want &want)
{
    auto context = GetContext(formJsInfo, want);
    if (context == nullptr) {
        HILOG_ERROR("[%{public}s]Create Context failed", __FUNCTION__);
        return;
    }

    auto formRendererGroup = GetFormRendererGroup(formJsInfo, context, runtime_);
    if (formRendererGroup == nullptr) {
        HILOG_ERROR("[%{public}s]Create formRendererGroup failed", __FUNCTION__);
        return;
    }
    formRendererGroup->AddForm(want, formJsInfo);
    HILOG_INFO("AddForm formId:%{public}s", std::to_string(formJsInfo.formId).c_str());
}

void FormRenderRecord::UpdateRenderer(const FormJsInfo &formJsInfo)
{
    std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
    if (auto search = formRendererGroupMap_.find(formJsInfo.formId);
        search != formRendererGroupMap_.end()) {
        auto group = search->second;
        group->UpdateForm(formJsInfo);
        HILOG_INFO("UpdateForm formId:%{public}s", std::to_string(formJsInfo.formId).c_str());
    } else {
        HILOG_ERROR("UpdateForm failed:%{public}s", std::to_string(formJsInfo.formId).c_str());
    }
}

bool FormRenderRecord::HandleDeleteInJsThread(int64_t formId, const std::string &compId)
{
    HILOG_INFO("Delete some resources in js thread");
    MarkThreadAlive();
    {
        std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
        auto search = formRendererGroupMap_.find(formId);
        if (search == formRendererGroupMap_.end()) {
            HILOG_ERROR("[%{public}s]invalid FormRendererGroup", __FUNCTION__);
            return false;
        }
        if (!search->second) {
            HILOG_ERROR("[%{public}s]FormRendererGroup was found but null", __FUNCTION__);
            return false;
        }
        if (!compId.empty()) {
            search->second->DeleteForm(compId);
            RecordFormVisibility(formId, false);
            HILOG_ERROR("HandleDeleteInJsThread compid is %{public}s", compId.c_str());
            if (search->second->IsFormRequestsEmpty()) {
                formRendererGroupMap_.erase(formId);
                DeleteFormLocation(formId);
            }
            return false;
        }
        search->second->DeleteForm();
        formRendererGroupMap_.erase(formId);
        DeleteFormLocation(formId);
    }
    RemoveHostByFormId(formId);
    return true;
}

void FormRenderRecord::AddFormRequest(const FormJsInfo &formJsInfo, const Want &want)
{
    auto compId = want.GetStringParam(Constants::FORM_COMP_ID);
    HILOG_INFO("AddFormRequest formId:%{public}s,compId:%{public}s,formJsInfo.formData.size:%{public}zu",
        std::to_string(formJsInfo.formId).c_str(),
        compId.c_str(),
        formJsInfo.formData.size());
    if (compId.empty()) {
        return;
    }
    AddFormImperativeFwkCnt(formJsInfo);
    UpdateFormImperativeFwkCnt(formJsInfo.formId, ADD_IMPERATIVE_FORM);

    std::lock_guard<std::mutex> lock(formRequestsMutex_);
    Ace::FormRequest formRequest;
    formRequest.compId = compId;
    formRequest.want = want;
    formRequest.want.SetParam(Constants::FORM_RENDER_TYPE_KEY, Constants::RENDER_FORM);
    formRequest.isDynamic = formJsInfo.isDynamic;
    formRequest.formJsInfo = formJsInfo.CopyFormJsInfoWithoutFormData();
    auto iter = formRequests_.find(formJsInfo.formId);
    if (iter == formRequests_.end()) {
        std::unordered_map<std::string, Ace::FormRequest> formRequests;
        formRequests.emplace(compId, formRequest);
        formRequests_.emplace(formJsInfo.formId, formRequests);
        return;
    }

    auto innerIter = iter->second.find(compId);
    if (innerIter != iter->second.end()) {
        iter->second.erase(innerIter);
    }
    iter->second.emplace(compId, formRequest);
}

void FormRenderRecord::DeleteFormRequest(int64_t formId, const std::string &compId)
{
    bool isRequestEmpty = false;
    {
        std::lock_guard<std::mutex> lock(formRequestsMutex_);
        auto iter = formRequests_.find(formId);
        if (iter == formRequests_.end()) {
            HILOG_ERROR("[%{public}s]invalid request,formId:%{public}" PRId64, __FUNCTION__, formId);
            return;
        }

        if (compId.empty()) {
            formRequests_.erase(iter);
            isRequestEmpty = true;
        } else {
            auto innerIter = iter->second.find(compId);
            if (innerIter != iter->second.end()) {
                iter->second.erase(innerIter);
            }
            if (iter->second.empty()) {
                formRequests_.erase(iter);
                isRequestEmpty = true;
            }
        }
    }
    if (isRequestEmpty) {
        DeleteRecycledFormCompIds(formId);
    }
    HILOG_INFO("delete request formId:%{public}" PRId64 " compId:%{public}s request empty:%{public}d",
        formId, compId.c_str(), isRequestEmpty);
}

void FormRenderRecord::UpdateFormRequestReleaseState(
    int64_t formId, const std::string &compId, bool hasRelease)
{
    HILOG_INFO("Update ReleaseState formId:%{public}" PRId64 ", compId:%{public}s, hasRelease:%{public}d",
        formId, compId.c_str(), hasRelease);
    std::lock_guard<std::mutex> lock(formRequestsMutex_);
    auto iter = formRequests_.find(formId);
    if (iter == formRequests_.end()) {
        HILOG_ERROR("[%{public}s]invalid request,formId:%{public}" PRId64, __FUNCTION__, formId);
        return;
    }

    auto innerIter = iter->second.find(compId);
    if (innerIter == iter->second.end()) {
        HILOG_ERROR("invalid compId,formId:%{public}" PRId64, formId);
        return;
    }

    innerIter->second.hasRelease = hasRelease;
}

void FormRenderRecord::ReleaseRenderer(
    int64_t formId, const std::string &compId, bool &isRenderGroupEmpty)
{
    HILOG_INFO("Release renderer which formId:%{public}s,compId:%{public}s start",
        std::to_string(formId).c_str(), compId.c_str());
    std::shared_ptr<EventHandler> eventHandler = GetEventHandler();
    if (eventHandler == nullptr) {
        HILOG_ERROR("[%{public}s]null eventHandler", __FUNCTION__);
        return;
    }

    auto task = [weak = weak_from_this(), formId, compId, &isRenderGroupEmpty]() {
        auto renderRecord = weak.lock();
        if (renderRecord == nullptr) {
            HILOG_ERROR("[%{public}s]null renderRecord", __FUNCTION__);
            return;
        }

        FormMemoryGuard memoryGuard;
        bool ret = renderRecord->HandleReleaseRendererInJsThread(formId, compId, isRenderGroupEmpty);
        if (ret) {
            renderRecord->UpdateFormRequestReleaseState(formId, compId, true);
        } else {
            HILOG_ERROR("release renderer error,skip update state,formId:%{public}" PRId64, formId);
        }
    };
    eventHandler->PostSyncTask(task, "ReleaseRenderer");
}

bool FormRenderRecord::HandleReleaseRendererInJsThread(
    int64_t formId, const std::string &compId, bool &isRenderGroupEmpty)
{
    HILOG_INFO("Release renderer which formId:%{public}s,compId:%{public}s in js thread",
        std::to_string(formId).c_str(), compId.c_str());
    MarkThreadAlive();
    if (compId.empty()) {
        HILOG_ERROR("compId empty");
        return false;
    }

    std::pair<std::vector<std::string>, std::string> compIds;
    {
        std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
        auto search = formRendererGroupMap_.find(formId);
        if (search == formRendererGroupMap_.end()) {
            HILOG_ERROR("invalid rendererGroup");
            return false;
        }

        if (!search->second) {
            HILOG_ERROR("[%{public}s]null rendererGroup", __FUNCTION__);
            return false;
        }

        compIds = search->second->GetOrderedAndCurrentCompIds();
        search->second->DeleteForm();
        formRendererGroupMap_.erase(formId);
        DeleteFormLocation(formId);
        isRenderGroupEmpty = formRendererGroupMap_.empty();
    }
    DeleteRecycledFormCompIds(formId);
    InsertRecycledFormCompIds(formId, compIds);
    return true;
}

void FormRenderRecord::Release()
{
    std::shared_ptr<EventHandler> eventHandler;
    std::shared_ptr<EventRunner> eventRunner;
    {
        std::lock_guard<std::mutex> lock(eventHandlerMutex_);
        if (eventHandler_ == nullptr) {
            HILOG_INFO("[%{public}s]null eventHandler", __FUNCTION__);
            return;
        }
        eventHandler = eventHandler_;
        eventRunner = eventRunner_;
        eventHandler_ = nullptr;
        eventRunner_ = nullptr;
    }
    auto syncTask = [weak = weak_from_this()]() {
        auto renderRecord = weak.lock();
        if (renderRecord == nullptr) {
            HILOG_ERROR("[%{public}s]null renderRecord", __FUNCTION__);
            return;
        }
        renderRecord->HandleDestroyInJsThread();
        renderRecord->HandleReleaseInJsThread();
    };
    eventHandler->PostSyncTask(syncTask, "HandleReleaseInJsThread");
    if (eventRunner) {
        eventRunner->Stop();
        eventRunner.reset();
    }

    eventHandler.reset();

    std::lock_guard<std::mutex> lock(contextsMapMutex_);
    contextsMapForModuleName_.clear();
}

void FormRenderRecord::HandleReleaseInJsThread()
{
    if (runtime_) {
        runtime_.reset();
    }
    ReleaseHapFileHandle();
}

void FormRenderRecord::RecoverFormsByConfigUpdate(std::vector<int64_t> &formIds,
    const sptr<IFormSupply> &formSupplyClient)
{
    if (formSupplyClient == nullptr) {
        HILOG_ERROR("[%{public}s]null formSupplyClient", __FUNCTION__);
        return;
    }

    if (formIds.empty()) {
        HILOG_INFO("empty needRecoverFormIds");
        return;
    }

    formSupplyClient->OnRecoverFormsByConfigUpdate(formIds);
}

void FormRenderRecord::ReAddAllRecycledForms(const sptr<IFormSupply> &formSupplyClient)
{
    if (GetEventHandler(false, true) == nullptr) {
        HILOG_ERROR("[%{public}s]CheckEventHandler failed", __FUNCTION__);
        return;
    }

    std::vector<int64_t> formIds;
    std::lock_guard<std::mutex> lock(formRequestsMutex_);
    for (const auto& formRequests : formRequests_) {
        for (const auto& formRequest : formRequests.second) {
            if (!formRequest.second.hasRelease) {
                continue;
            }
            formIds.push_back(formRequest.second.formJsInfo.formId);
        }
    }

    RecoverFormsByConfigUpdate(formIds, formSupplyClient);
}

void FormRenderRecord::PostReAddRecycledForms(const FormJsInfo &formJsInfo, const Want &want)
{
    std::weak_ptr<FormRenderRecord> thisWeakPtr(shared_from_this());
    auto task = [thisWeakPtr, formJsInfo, newWant = want]() {
        auto renderRecord = thisWeakPtr.lock();
        if (!renderRecord) {
            return;
        }
        bool isVisible = renderRecord->IsFormVisible(formJsInfo.formId);
        int32_t ret = renderRecord->HandleUpdateInJsThread(formJsInfo, newWant);
        if (ret == ERR_OK) {
            const auto compId = newWant.GetStringParam(Constants::FORM_COMP_ID);
            renderRecord->UpdateFormRequestReleaseState(formJsInfo.formId, compId, false);
            if (!isVisible) {
                renderRecord->RecordFormVisibility(formJsInfo.formId, false);
                renderRecord->HandleSetVisibleChange(formJsInfo.formId, false);
            }
        } else {
            FormRenderEventReport::SendFormFailedEvent(FormEventName::RELOAD_FORM_FAILED,
                formJsInfo.formId,
                formJsInfo.bundleName,
                formJsInfo.formName,
                static_cast<int32_t>(ReloadFormErrorType::RELOAD_FORM_UPDATE_FORM_ERROR),
                ret);
        }
    };
    auto eventHandler = GetEventHandler();
    if (eventHandler != nullptr)
        eventHandler->PostTask(task, "ReAddRecycledForms");
}

int32_t FormRenderRecord::ReAddRecycledForms(const std::vector<FormJsInfo> &formJsInfos)
{
    HILOG_INFO("ReAdd recycled forms start");
    if (GetEventHandler(false, true) == nullptr) {
        HILOG_ERROR("[%{public}s]CheckEventHandler failed", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_EVENT_HANDLER_NULL;
    }

    for (const auto &form : formJsInfos) {
        std::unordered_map<std::string, Ace::FormRequest> formRequests;
        if (!GetFormRequestByFormId(form.formId, formRequests)) {
            continue;
        }
        bool isNeedUpdate = false;
        auto lastReleasedFormRequest = formRequests.begin();
        for (auto iter = formRequests.begin(); iter != formRequests.end(); ++iter) {
            HILOG_INFO("[%{public}s]formId:%{public}" PRId64 ", compId: %{public}s, hasRelease: %{public}d.",
                __FUNCTION__,
                form.formId, iter->first.c_str(), iter->second.hasRelease);
            if (!iter->second.hasRelease) {
                continue;
            }
            if (!isNeedUpdate) {
                lastReleasedFormRequest = iter;
                isNeedUpdate = true;
                continue;
            }
            if (IsCompIdGreater(iter->first, lastReleasedFormRequest->first)) {
                lastReleasedFormRequest = iter;
            }
        }
        if (isNeedUpdate) {
            UpdateFormRequest(form, lastReleasedFormRequest->second.want);
            PostReAddRecycledForms(form, lastReleasedFormRequest->second.want);
        }
    }

    HILOG_INFO("ReAdd recycled forms end");
    return ERR_OK;
}

void FormRenderRecord::HandleDestroyInJsThread()
{
    HILOG_INFO("FormRenderService is exiting,destroy some resources in js thread");
    MarkThreadAlive();
    std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
    formRendererGroupMap_.clear();
}

void FormRenderRecord::ReleaseHapFileHandle()
{
    HILOG_INFO("%{public}s", hapPath_.c_str());
    if (hapPath_.empty()) {
        return;
    }

    std::string loadFilePath = AbilityBase::ExtractorUtil::GetLoadFilePath(hapPath_);
    AbilityBase::ExtractorUtil::DeleteExtractor(loadFilePath);
}

inline std::string FormRenderRecord::GenerateContextKey(const FormJsInfo &formJsInfo)
{
    return formJsInfo.bundleName + ":" +  formJsInfo.moduleName;
}

int32_t FormRenderRecord::ReloadFormRecord(const std::vector<FormJsInfo> &&formJsInfos, const Want &want)
{
    HILOG_INFO("Reload form record");
    UpdateFormRequestsApiVersion(want);
    std::shared_ptr<EventHandler> eventHandler = GetEventHandler();
    if (eventHandler == nullptr) {
        if (GetEventHandler(true, true) == nullptr) {
            HILOG_ERROR("[%{public}s]null eventHandler", __FUNCTION__);
            return ERR_APPEXECFWK_FORM_EVENT_HANDLER_NULL;
        }

        return ReAddRecycledForms(formJsInfos);
    }

    if (ReAddIfHapPathChanged(formJsInfos)) {
        return ERR_OK;
    }

    std::weak_ptr<FormRenderRecord> thisWeakPtr(shared_from_this());
    auto task = [thisWeakPtr, ids = std::forward<decltype(formJsInfos)>(formJsInfos), want]() {
        HILOG_DEBUG("HandleReloadFormRecord begin");
        auto renderRecord = thisWeakPtr.lock();
        if (renderRecord == nullptr) {
            HILOG_ERROR("[%{public}s]null renderRecord", __FUNCTION__);
            return;
        }
        renderRecord->HandleReloadFormRecord(std::move(ids), want);
    };
    eventHandler->PostTask(task, "ReloadFormRecord");
    return ReAddRecycledForms(formJsInfos);
}

bool FormRenderRecord::ReAddIfHapPathChanged(const std::vector<FormJsInfo> &formJsInfos)
{
    std::shared_ptr<EventHandler> eventHandler = GetEventHandler();
    if (eventHandler == nullptr) {
        HILOG_ERROR("[%{public}s]null eventHandler", __FUNCTION__);
        return false;
    }
    HILOG_INFO("restart runtime");
    // PostSyncTask is synchronous, so the stack reference below is safe.
    std::vector<int64_t> releasedFormIds;
    auto task = [weak = weak_from_this(), &releasedFormIds]() {
        auto renderRecord = weak.lock();
        if (renderRecord == nullptr) {
            HILOG_ERROR("[%{public}s]null renderRecord", __FUNCTION__);
            return;
        }
        FormMemoryGuard memoryGuard;
        renderRecord->HandleReleaseAllRendererInJsThread(releasedFormIds);
    };
    SetEventHandlerNeedResetFlag(true);
    eventHandler->PostSyncTask(task, "ReleaseAllRenderer");
    Release();
    UpdateAllFormRequest(formJsInfos, true, releasedFormIds);
    SetEventHandlerNeedResetFlag(false);
    GetEventHandler(true, true);
    // Re-add covers the union of forms released by this flow and forms in the update list.
    std::vector<int64_t> recoverableFormIds;
    recoverableFormIds.reserve(releasedFormIds.size() + formJsInfos.size());
    recoverableFormIds.insert(recoverableFormIds.end(), releasedFormIds.begin(), releasedFormIds.end());
    for (const auto &formJsInfo : formJsInfos) {
        recoverableFormIds.emplace_back(formJsInfo.formId);
    }
    return ReAddAllReleasedForms(recoverableFormIds) == ERR_OK;
}

void FormRenderRecord::HandleReleaseAllRendererInJsThread(std::vector<int64_t> &releasedFormIds)
{
    std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
    MarkThreadAlive();
    for (const auto& iter : formRendererGroupMap_) {
        if (!iter.second) {
            HILOG_ERROR("[%{public}s]null rendererGroup", __FUNCTION__);
            continue;
        }
        int64_t formId = iter.first;
        releasedFormIds.emplace_back(formId);
        HILOG_INFO("Release renderer which formId:%{public}" PRId64, formId);
        std::pair<std::vector<std::string>, std::string> compIds = iter.second->GetOrderedAndCurrentCompIds();
        iter.second->DeleteForm();
        DeleteRecycledFormCompIds(formId);
        InsertRecycledFormCompIds(formId, compIds);
    }
    formRendererGroupMap_.clear();
}

// Re-add the current request of each recoverable form (released by this flow or in the update
// list, and marked hasRelease), symmetric with UpdateAllFormRequest's marking. In-lock dispatch
// is safe: GetEventHandler only takes eventHandlerMutex_, no reverse nesting.
int32_t FormRenderRecord::ReAddAllReleasedForms(const std::vector<int64_t> &recoverableFormIds)
{
    if (GetEventHandler(true, true) == nullptr) {
        HILOG_ERROR("[%{public}s]null eventHandler", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_EVENT_HANDLER_NULL;
    }
    std::unordered_set<int64_t> recoverable(recoverableFormIds.begin(), recoverableFormIds.end());
    std::lock_guard<std::mutex> lock(formRequestsMutex_);
    for (auto &[formId, requests] : formRequests_) {
        if (recoverable.count(formId) == 0) {
            continue;
        }
        Ace::FormRequest *current = FindCurrentRequest(requests);
        if (current == nullptr || !current->hasRelease) {
            continue;
        }
        PostReAddRecycledForms(current->formJsInfo, current->want);
    }
    HILOG_INFO("ReAdd released forms,size:%{public}zu", recoverable.size());
    return ERR_OK;
}

void FormRenderRecord::UpdateAllFormRequest(const std::vector<FormJsInfo> &formJsInfos, bool hasRelease,
    const std::vector<int64_t> &releasedFormIds)
{
    std::lock_guard<std::mutex> lock(formRequestsMutex_);
    std::unordered_map<int64_t, const FormJsInfo *> listed;
    for (const auto &formJsInfo : formJsInfos) {
        listed[formJsInfo.formId] = &formJsInfo;
    }
    std::unordered_set<int64_t> released(releasedFormIds.begin(), releasedFormIds.end());
    for (auto &[formId, requests] : formRequests_) {
        auto it = listed.find(formId);
        if (it != listed.end()) {
            for (auto &entry : requests) {
                // isDynamic/formJsInfo describe the form shared by all compId requests.
                entry.second.isDynamic = it->second->isDynamic;
                entry.second.formJsInfo = it->second->CopyFormJsInfoWithoutFormData();
            }
        }
        if (released.count(formId) > 0) {
            Ace::FormRequest *current = FindCurrentRequest(requests);
            // The current request of a released form is marked for re-add.
            if (current != nullptr) {
                current->hasRelease = hasRelease;
            }
        }
    }
}

int32_t FormRenderRecord::OnUnlock()
{
    std::weak_ptr<FormRenderRecord> thisWeakPtr(shared_from_this());
    auto task = [thisWeakPtr]() {
        HILOG_DEBUG("HandleOnUnlock begin");
        auto renderRecord = thisWeakPtr.lock();
        if (renderRecord == nullptr) {
            HILOG_ERROR("[%{public}s]null renderRecord", __FUNCTION__);
            return;
        }
        renderRecord->HandleOnUnlock();
    };
    std::shared_ptr<EventHandler> eventHandler = GetEventHandler();
    if (eventHandler == nullptr) {
        HILOG_ERROR("[%{public}s]null eventHandler", __FUNCTION__);
        return RENDER_FORM_FAILED;
    }
    eventHandler->PostTask(task, "OnUnlock");
    return ERR_OK;
}

int32_t FormRenderRecord::HandleOnUnlock()
{
    {
        std::lock_guard<std::mutex> lock(formRequestsMutex_);
        for (auto& formRequests : formRequests_) {
            for (auto& formRequestElement : formRequests.second) {
                formRequestElement.second.want.SetParam(Constants::FORM_RENDER_STATE, true);
            }
        }
    }
    std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
    for (const auto& iter : formRendererGroupMap_) {
        if (iter.second) {
            iter.second->OnUnlock();
            // Re-notify recorded visibility: preload-stage visibility was not applied (page not loaded).
            iter.second->SetVisibleChange(IsFormVisible(iter.first));
        }
    }
    return ERR_OK;
}

int32_t FormRenderRecord::SetRenderGroupEnableFlag(const int64_t formId, bool isEnable)
{
    HILOG_INFO("[%{public}s]formId:%{public}" PRId64 ",isEnable:%{public}d", __FUNCTION__, formId, isEnable);
    std::shared_ptr<EventHandler> eventHandler = GetEventHandler();
    if (eventHandler == nullptr) {
        HILOG_ERROR("[%{public}s]null eventHandler formId:%{public}" PRId64, __FUNCTION__, formId);
        return SET_RENDERGROUPENABLEFLAG_CHANGE_FAILED;
    }
    auto task = [thisWeakPtr = weak_from_this(), formId, isEnable]() {
        auto renderRecord = thisWeakPtr.lock();
        if (renderRecord == nullptr) {
            HILOG_ERROR("[%{public}s]null renderRecord formId:%{public}" PRId64, __FUNCTION__, formId);
            return;
        }

        renderRecord->HandleSetRenderGroupEnableFlag(formId, isEnable);
    };

    eventHandler->PostTask(task, "SetRenderGroupEnableFlag");
    return ERR_OK;
}

int32_t FormRenderRecord::HandleSetRenderGroupEnableFlag(const int64_t formId, bool isEnable)
{
    HILOG_INFO("[%{public}s]formId:%{public}" PRId64, __FUNCTION__, formId);
    MarkThreadAlive();

    std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
    auto search = formRendererGroupMap_.find(formId);
    if (search == formRendererGroupMap_.end()) {
        HILOG_ERROR("[%{public}s]invalid FormRendererGroup formId:%{public}" PRId64, __FUNCTION__, formId);
        return ERR_APPEXECFWK_FORM_NOT_EXIST_RENDERER_GROUP;
    }
    if (!search->second) {
        HILOG_ERROR("[%{public}s]FormRendererGroup was found but null", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_NOT_EXIST_RENDERER_GROUP;
    }
    search->second->SetRenderGroupEnableFlag(isEnable);
    return ERR_OK;
}

int32_t FormRenderRecord::SetVisibleChange(const int64_t &formId, bool isVisible)
{
    HILOG_INFO("[%{public}s]formId:%{public}s", __FUNCTION__, std::to_string(formId).c_str());
    RecordFormVisibility(formId, isVisible);
    std::shared_ptr<EventHandler> eventHandler = GetEventHandler();
    if (eventHandler == nullptr) {
        HILOG_ERROR("[%{public}s]null eventHandler", __FUNCTION__);
        return SET_VISIBLE_CHANGE_FAILED;
    }
    auto task = [thisWeakPtr = weak_from_this(), formId, isVisible]() {
        auto renderRecord = thisWeakPtr.lock();
        if (renderRecord == nullptr) {
            HILOG_ERROR("[%{public}s]null renderRecord", __FUNCTION__);
            return;
        }

        renderRecord->HandleSetVisibleChange(formId, isVisible);
    };

    eventHandler->PostTask(task, "SetVisibleChange");
    return ERR_OK;
}

int32_t FormRenderRecord::HandleSetVisibleChange(const int64_t &formId, bool isVisible)
{
    HILOG_INFO("[%{public}s]formId:%{public}s", __FUNCTION__, std::to_string(formId).c_str());
    MarkThreadAlive();

    std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
    auto search = formRendererGroupMap_.find(formId);
    if (search == formRendererGroupMap_.end()) {
        HILOG_ERROR("[%{public}s]invalid FormRendererGroup", __FUNCTION__);
        return SET_VISIBLE_CHANGE_FAILED;
    }
    if (!search->second) {
        HILOG_ERROR("[%{public}s]FormRendererGroup was found but null", __FUNCTION__);
        return SET_VISIBLE_CHANGE_FAILED;
    }
    search->second->SetVisibleChange(isVisible);
    return ERR_OK;
}

int32_t FormRenderRecord::HandleReloadFormRecord(const std::vector<FormJsInfo> &&formJsInfos, const Want &want)
{
    HILOG_INFO("Reload record in js thread");
    MarkThreadAlive();
    if (runtime_ == nullptr) {
        HILOG_ERROR("[%{public}s]null runtime_", __FUNCTION__);
        return RELOAD_FORM_FAILED;
    }
    if (runtime_->GetLanguage() == AbilityRuntime::Runtime::Language::JS) {
        // In the card upgrade condition, new components may be added and need to be reloaded
        HILOG_DEBUG("ReloadFormComponent");
        (static_cast<AbilityRuntime::JsRuntime&>(*runtime_)).ReloadFormComponent();
    }
    std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
    for (auto form : formJsInfos) {
        auto search = formRendererGroupMap_.find(form.formId);
        if (search == formRendererGroupMap_.end()) {
            HILOG_ERROR("[%{public}s]invalid FormRendererGroup", __FUNCTION__);
            continue;
        }
        auto group = search->second;
        if (!group) {
            HILOG_ERROR("null FormRendererGroup");
            continue;
        }
        group->ReloadForm(form);
    }
    return ERR_OK;
}

size_t FormRenderRecord::FormCount()
{
    std::lock_guard<std::mutex> lock(formRequestsMutex_);
    return formRequests_.size();
}

void FormRenderRecord::UpdateConfiguration(
    const std::shared_ptr<OHOS::AppExecFwk::Configuration>& config, const sptr<IFormSupply> &formSupplyClient)
{
    if (!config) {
        HILOG_ERROR("UpdateConfiguration failed due to null config");
        return;
    }

    SetConfiguration(config);
    UpdateContextConfiguration();
    auto eventHandler = GetEventHandler();
    if (eventHandler == nullptr) {
        if (GetEventHandler(true, true) == nullptr) {
            HILOG_ERROR("[%{public}s]null eventHandler", __FUNCTION__);
            return;
        }

        ReAddAllRecycledForms(formSupplyClient);
        return;
    }

    std::weak_ptr<FormRenderRecord> thisWeakPtr(shared_from_this());
    auto task = [thisWeakPtr, config]() {
        auto renderRecord = thisWeakPtr.lock();
        if (renderRecord == nullptr) {
            HILOG_ERROR("[%{public}s]null renderRecord", __FUNCTION__);
            return;
        }
        renderRecord->HandleUpdateConfiguration(config);
    };

    eventHandler->PostTask(task, "UpdateConfiguration");
    ReAddAllRecycledForms(formSupplyClient);
}

void FormRenderRecord::HandleUpdateConfiguration(
    const std::shared_ptr<OHOS::AppExecFwk::Configuration>& config)
{
    MarkThreadAlive();
    std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
    if (!config) {
        HILOG_ERROR("null configuration");
        return;
    }

    for (auto iter = formRendererGroupMap_.begin(); iter != formRendererGroupMap_.end(); ++iter) {
        if (iter->second) {
            iter->second->UpdateConfiguration(config);
        }
    }
}

void FormRenderRecord::FormRenderGC()
{
    auto eventHandler = GetEventHandler();
    if (eventHandler == nullptr) {
        HILOG_ERROR("[%{public}s]null eventHandler", __FUNCTION__);
        return;
    }

    std::weak_ptr<FormRenderRecord> thisWeakPtr(shared_from_this());
    auto task = [thisWeakPtr]() {
        auto renderRecord = thisWeakPtr.lock();
        if (renderRecord == nullptr) {
            HILOG_ERROR("[%{public}s]null renderRecord", __FUNCTION__);
            return;
        }
        renderRecord->HandleFormRenderGC();
    };
    eventHandler->PostSyncTask(task, "HandleFormRenderGC");
}

void FormRenderRecord::HandleFormRenderGC()
{
    HILOG_INFO("HandleFormRenderGC");
    if (runtime_ == nullptr) {
        HILOG_ERROR("[%{public}s]null runtime_", __FUNCTION__);
        return;
    }
    panda::JSNApi::HintGC((static_cast<AbilityRuntime::JsRuntime&>(*runtime_)).GetEcmaVm(),
        panda::JSNApi::MemoryReduceDegree::MIDDLE, panda::ecmascript::GCReason::EXTERNAL_TRIGGER);
}

int32_t FormRenderRecord::RecycleForm(const int64_t &formId, std::string &statusData)
{
    HILOG_INFO("RecycleForm begin,formId:%{public}s", std::to_string(formId).c_str());
    int32_t result = ERR_APPEXECFWK_FORM_COMMON_CODE;
    if (GetEventHandler(true, true) == nullptr) {
        HILOG_ERROR("[%{public}s]null eventHandler", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_EVENT_HANDLER_NULL;
    }

    auto task = [thisWeakPtr = weak_from_this(), formId, &statusData, &result]() {
        auto renderRecord = thisWeakPtr.lock();
        if (renderRecord == nullptr) {
            HILOG_ERROR("[%{public}s]null renderRecord", __FUNCTION__);
            return;
        }

        result = renderRecord->HandleRecycleForm(formId, statusData);
        if (result == ERR_OK) {
            renderRecord->UpdateFormImperativeFwkCnt(formId, DEL_IMPERATIVE_FORM);
        }
    };
    auto eventHandler = GetEventHandler();
    if (eventHandler != nullptr)
        eventHandler->PostSyncTask(task, "RecycleForm");
    return result;
}

int32_t FormRenderRecord::HandleRecycleForm(const int64_t &formId, std::string &statusData)
{
    HILOG_INFO("HandleRecycleForm begin,formId:%{public}s", std::to_string(formId).c_str());
    MarkThreadAlive();

    std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
    auto search = formRendererGroupMap_.find(formId);
    if (search == formRendererGroupMap_.end()) {
        HILOG_ERROR("[%{public}s]invalid FormRendererGroup", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_NOT_EXIST_RENDERER_GROUP;
    }
    if (!search->second) {
        HILOG_ERROR("[%{public}s]FormRendererGroup was found but null", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_NOT_EXIST_RENDERER_GROUP;
    }

    search->second->RecycleForm(statusData);
    return ERR_OK;
}

int32_t FormRenderRecord::RecoverForm(const FormJsInfo &formJsInfo, const std::string &statusData,
    const bool isRecoverFormToHandleClickEvent, const std::string &eventId)
{
    auto formId = formJsInfo.formId;
    HILOG_INFO("RecoverForm begin,formId:%{public}s", std::to_string(formId).c_str());
    if (GetEventHandler(true, true) == nullptr) {
        HILOG_ERROR("[%{public}s]null eventHandler", __FUNCTION__);
        return RENDER_FORM_FAILED;
    }
    std::shared_ptr<EventHandler> eventHandler = GetEventHandler();

    sptr<IFormSupply> formSupplyClient = GetFormSupplyClient();
    if (formSupplyClient == nullptr) {
        HILOG_ERROR("[%{public}s]null formSupplyClient", __FUNCTION__);
        return RENDER_FORM_FAILED;
    }

    std::weak_ptr<FormRenderRecord> thisWeakPtr(shared_from_this());
    auto task = [thisWeakPtr, formJsInfo, statusData, isRecoverFormToHandleClickEvent, formSupplyClient, eventId]() {
        auto renderRecord = thisWeakPtr.lock();
        if (renderRecord == nullptr) {
            HILOG_ERROR("renderRecord");
            FormRenderStatusTaskMgr::GetInstance().OnRecoverFormDone(formJsInfo.formId,
                FormFsmEvent::RECOVER_FORM_FAIL, eventId, formSupplyClient);
            return;
        }
        renderRecord->HandleRecoverForm(formJsInfo, statusData, isRecoverFormToHandleClickEvent);
        renderRecord->AddFormImperativeFwkCnt(formJsInfo);
        renderRecord->UpdateFormImperativeFwkCnt(formJsInfo.formId, ADD_IMPERATIVE_FORM);
        FormRenderStatusTaskMgr::GetInstance().OnRecoverFormDone(formJsInfo.formId,
            FormFsmEvent::RECOVER_FORM_DONE, eventId, formSupplyClient);
    };
    if (eventHandler == nullptr) {
        HILOG_ERROR("[%{public}s]null eventHandler", __FUNCTION__);
        return RENDER_FORM_FAILED;
    }
    eventHandler->PostTask(task, "RecoverForm");
    return ERR_OK;
}

void FormRenderRecord::HandleRecoverForm(const FormJsInfo &formJsInfo,
    const std::string &statusData, const bool &isHandleClickEvent)
{
    auto formId = formJsInfo.formId;
    HILOG_INFO("HandleRecoverForm begin,formId:%{public}s,uid:%{public}s", std::to_string(formId).c_str(),
        uid_.c_str());
    std::unordered_map<std::string, Ace::FormRequest> formRequests;
    if (!GetFormRequestByFormId(formId, formRequests)) {
        HILOG_ERROR("not find formRequests");
        return;
    }
    if (formRequests.empty()) {
        HILOG_ERROR("[%{public}s]empty formRequests", __FUNCTION__);
        return;
    }

    if (!BeforeHandleUpdateForm(formJsInfo)) {
        HILOG_ERROR("recover form prepare failed");
        return;
    }

    RecoverFormRequestsInGroup(formJsInfo, statusData, isHandleClickEvent, formRequests);
}

bool FormRenderRecord::GetAndDeleteRecycledCompIds(const int64_t &formId,
    std::vector<std::string> &orderedCompIds, std::string &currentCompId)
{
    std::lock_guard<std::mutex> lock(recycledFormCompIdsMutex_);
    auto pairIter = recycledFormCompIds_.find(formId);
    if (pairIter == recycledFormCompIds_.end()) {
        HILOG_ERROR("invalid compIdPair,formId:%{public}" PRId64, formId);
        return false;
    }
    orderedCompIds = pairIter->second.first;
    currentCompId = pairIter->second.second;
    recycledFormCompIds_.erase(formId);
    HILOG_INFO("compIds size:%{public}zu,currentCompId:%{public}s,formId:%{public}" PRId64,
        orderedCompIds.size(), currentCompId.c_str(), formId);
    return true;
}

bool FormRenderRecord::RecoverFormRequestsInGroup(const FormJsInfo &formJsInfo, const std::string &statusData,
    const bool &isHandleClickEvent, const std::unordered_map<std::string, Ace::FormRequest> &recordFormRequests)
{
    auto formId = formJsInfo.formId;
    std::vector<std::string> orderedCompIds;
    std::string currentCompId;
    bool flag = GetAndDeleteRecycledCompIds(formId, orderedCompIds, currentCompId);
    if (!flag) {
        HILOG_ERROR("init compIds failed,formId:%{public}" PRId64, formId);
        return false;
    }

    std::vector<Ace::FormRequest> groupRequests;
    size_t currentRequestIndex = 0;
    bool currentRequestFound = false;

    UpdateGroupRequestsWhenRecover(formId, formJsInfo, orderedCompIds, currentCompId, statusData, isHandleClickEvent,
        currentRequestIndex, groupRequests, currentRequestFound, recordFormRequests);

    if (groupRequests.empty()) {
        HILOG_ERROR("group requests empty formId:%{public}" PRId64, formId);
        return false;
    }

    if (!currentRequestFound) {
        // maybe current comp deleted between recover, get last comp as new current comp to recover
        currentRequestIndex = groupRequests.size() - 1;
        HILOG_WARN("current request index:%{public}zu formId:%{public}" PRId64, currentRequestIndex, formId);
    }
    bool success = RecoverRenderer(groupRequests, currentRequestIndex);
    if (success) {
        UpdateFormRequestReleaseState(formId, currentCompId, false);
    }
    return success;
}

void FormRenderRecord::UpdateGroupRequestsWhenRecover(const int64_t &formId, const FormJsInfo &formJsInfo,
    const std::vector<std::string> &orderedCompIds, const std::string &currentCompId, const std::string &statusData,
    const bool &isHandleClickEvent, size_t &currentRequestIndex, std::vector<Ace::FormRequest> &groupRequests,
    bool &currentRequestFound, const std::unordered_map<std::string, Ace::FormRequest> &recordFormRequests)
{
    std::set<std::string> groupCompIds;
    for (auto compId : orderedCompIds) {
        auto recordRequestIter = recordFormRequests.find(compId);
        if (recordRequestIter == recordFormRequests.end()) {
            HILOG_WARN("invalid formRequest,formId:%{public}" PRId64 " compId=%{public}s", formId, compId.c_str());
            continue;
        }
        if (groupCompIds.find(compId) != groupCompIds.end()) {
            continue;
        }
        groupCompIds.insert(compId);
        auto& recordRequest = recordRequestIter->second;
        Ace::FormRequest groupRequest;
        groupRequest.compId = compId;
        groupRequest.want = recordRequest.want;
        groupRequest.formJsInfo = formJsInfo;
        if (compId == currentCompId) {
            groupRequest.want.SetParam(Constants::FORM_STATUS_DATA, statusData);
            groupRequest.want.SetParam(Constants::FORM_IS_RECOVER_FORM_TO_HANDLE_CLICK_EVENT, isHandleClickEvent);
            currentRequestIndex = groupRequests.size();
            currentRequestFound = true;
            HILOG_INFO("currentRequestIndex:%{public}zu,formData.size:%{public}zu",
                currentRequestIndex, groupRequest.formJsInfo.formData.size());
        }
        groupRequests.emplace_back(groupRequest);
    }
}

bool FormRenderRecord::RecoverRenderer(const std::vector<Ace::FormRequest> &groupRequests,
    const size_t &currentRequestIndex)
{
    if (currentRequestIndex >= groupRequests.size()) {
        HILOG_ERROR("current comp index %{public}zu invalid", currentRequestIndex);
        return false;
    }
    auto currentRequest = groupRequests[currentRequestIndex];
    auto context = GetContext(currentRequest.formJsInfo, currentRequest.want);
    if (context == nullptr) {
        HILOG_ERROR("[%{public}s]Create Context failed", __FUNCTION__);
        return false;
    }

    auto formRendererGroup = GetFormRendererGroup(currentRequest.formJsInfo, context, runtime_);
    if (formRendererGroup == nullptr) {
        HILOG_ERROR("[%{public}s]Create formRendererGroup failed", __FUNCTION__);
        return false;
    }
    bool isVisible = IsFormVisible(currentRequest.formJsInfo.formId);
    auto task = [formRendererGroup, groupRequests, currentRequestIndex, isVisible]() {
        formRendererGroup->RecoverRenderer(groupRequests, currentRequestIndex);
        // Re-notify visibility after form recovery.
        formRendererGroup->SetVisibleChange(isVisible);
    };
    // the formrenderer_ must be initialized using a sync task
    auto eventHandler = GetEventHandler();
    if (eventHandler != nullptr)
        eventHandler->PostSyncTask(task, "RecoverRenderer");
    HILOG_INFO("recover renderer,formId:%{public}" PRId64, currentRequest.formJsInfo.formId);
    return true;
}

void FormRenderRecord::UpdateFormSizeOfGroups(const int64_t formId, const FormSurfaceInfo &formSurfaceInfo,
    const FormJsInfo &formJsInfo)
{
    float width = formSurfaceInfo.width;
    float height = formSurfaceInfo.height;
    float borderWidth = formSurfaceInfo.borderWidth;
    float formViewScale = formSurfaceInfo.formViewScale;
    {
        std::lock_guard<std::mutex> lock(formRequestsMutex_);
        auto iter = formRequests_.find(formId);
        if (iter == formRequests_.end()) {
            HILOG_ERROR("%{public}s doesn't has formRequest", std::to_string(formId).c_str());
            return;
        }
        if (iter->second.empty()) {
            HILOG_ERROR("[%{public}s]empty formRequests", __FUNCTION__);
            return;
        }

        HILOG_INFO("formRequests length:%{public}zu formId:%{public}" PRId64 " width: %{public}f height: %{public}f"
            " borderWidth: %{public}f, formViewScale: %{public}f", iter->second.size(), formId, width, height,
            borderWidth, formViewScale);
        for (auto &formRequestIter : iter->second) {
            formRequestIter.second.want.SetParam(PARAM_FORM_WIDTH_KEY, static_cast<double>(width));
            formRequestIter.second.want.SetParam(PARAM_FORM_HEIGHT_KEY, static_cast<double>(height));
            formRequestIter.second.want.SetParam(PARAM_FORM_BORDER_WIDTH_KEY, static_cast<float>(borderWidth));
            formRequestIter.second.want.SetParam(PARAM_FORM_VIEW_SCALE, formViewScale);
        }
    }

    std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
    auto search = formRendererGroupMap_.find(formId);
    if (search != formRendererGroupMap_.end()) {
        auto group = search->second;
        group->UpdateFormSizeOfFormRequests(width, height, borderWidth, formViewScale);
    } else {
        HILOG_WARN("formRendererGroup not find,formId:%{public}" PRId64, formId);
        ReAddStaticRecycledForms(formId, formJsInfo);
    }
}

void FormRenderRecord::ReAddStaticRecycledForms(const int64_t formId, const FormJsInfo &formJsInfo)
{
    if (GetEventHandler(true, true) == nullptr) {
        HILOG_ERROR("[%{public}s]null eventHandler", __FUNCTION__);
        return;
    }

    std::unordered_map<std::string, Ace::FormRequest> formRequests;
    if (!GetFormRequestByFormId(formId, formRequests)) {
        HILOG_ERROR("get form request failed,formId:%{public}" PRId64, formId);
        return;
    }

    for (auto &formRequest : formRequests) {
        if (formRequest.second.isDynamic || !formRequest.second.hasRelease) {
            continue;
        }

        formRequest.second.want.SetParam(FORM_IS_STATIC_FORM_UPDATE_SIZE, true);
        PostReAddRecycledForms(formJsInfo, formRequest.second.want);
    }
}

bool FormRenderRecord::CheckManagerDelegateValid(const FormJsInfo &formJsInfo, const Want &want)
{
    HILOG_DEBUG("call");
    if (!want.HasParameter(FORM_RENDERER_PROCESS_ON_ADD_SURFACE)) {
        HILOG_INFO("not add surface,ingore it");
        return true;
    }

    auto context = GetContext(formJsInfo, want);
    if (context == nullptr) {
        return true;
    }

    {
        std::shared_lock<std::shared_mutex> lock(eventHandlerReset_);
        if (eventHandleNeedReset) {
            return true;
        }
    }
    std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
    auto key = formJsInfo.formId;
    auto iter = formRendererGroupMap_.find(key);
    if (iter == formRendererGroupMap_.end() || iter->second == nullptr) {
        return true;
    }

    return iter->second->IsManagerDelegateValid(want);
}

void FormRenderRecord::SetFormSupplyClient(const sptr<IFormSupply> &formSupplyClient)
{
    std::lock_guard<std::mutex> lock(formSupplyMutex_);
    formSupplyClient_ = formSupplyClient;
}

sptr<IFormSupply> FormRenderRecord::GetFormSupplyClient()
{
    std::lock_guard<std::mutex> lock(formSupplyMutex_);
    return formSupplyClient_;
}

std::shared_ptr<EventHandler> FormRenderRecord::GetEventHandler(bool createThread, bool needMonitored)
{
    std::lock_guard<std::mutex> lock(eventHandlerMutex_);
    if (eventHandler_ == nullptr && createThread) {
        CreateEventHandler(bundleName_, needMonitored);
    }
    return eventHandler_;
}

int32_t FormRenderRecord::AddHostByFormId(int64_t formId, const sptr<IRemoteObject> hostRemoteObj)
{
    if (hostRemoteObj == nullptr) {
        return ERR_OK;
    }

    std::lock_guard<std::mutex> lock(hostsMapMutex_);
    auto iter = hostsMapForFormId_.find(formId);
    if (iter == hostsMapForFormId_.end()) {
        hostsMapForFormId_.emplace(formId, IRemoteObjectSet({hostRemoteObj}));
        return ERR_OK;
    }
    iter->second.emplace(hostRemoteObj);
    return ERR_OK;
}

void FormRenderRecord::DeleteHostRemoteObjByFormId(int64_t formId, const sptr<IRemoteObject> hostRemoteObj)
{
    std::lock_guard<std::mutex> lock(hostsMapMutex_);
    auto iter = hostsMapForFormId_.find(formId);
    if (iter != hostsMapForFormId_.end()) {
        std::unordered_set<sptr<IRemoteObject>, RemoteObjHash> &hosts = iter->second;
        hosts.erase(hostRemoteObj);
    }
}

void FormRenderRecord::RemoveHostByFormId(int64_t formId)
{
    std::lock_guard<std::mutex> lock(hostsMapMutex_);
    hostsMapForFormId_.erase(formId);
}

bool FormRenderRecord::IsFormContextExist(const FormJsInfo &formJsInfo)
{
    std::lock_guard<std::mutex> lock(contextsMapMutex_);
    auto moduleInfo = contextsMapForModuleName_.find(GenerateContextKey(formJsInfo));
    return moduleInfo != contextsMapForModuleName_.end();
}

bool FormRenderRecord::GetFormRequestByFormId(
    int64_t formId, std::unordered_map<std::string, Ace::FormRequest> &formRequests)
{
    std::lock_guard<std::mutex> lock(formRequestsMutex_);
    auto iter = formRequests_.find(formId);
    if (iter == formRequests_.end()) {
        return false;
    }

    formRequests = iter->second;
    return true;
}

void FormRenderRecord::SetEventHandlerNeedResetFlag(bool needReset)
{
    std::lock_guard<std::shared_mutex> lock(eventHandlerReset_);
    HILOG_INFO("eventHandleNeedReset:%{public}d", needReset);
    eventHandleNeedReset = needReset;
}

bool FormRenderRecord::GetEventHandlerNeedReset()
{
    std::lock_guard<std::shared_mutex> lock(eventHandlerReset_);
    return eventHandleNeedReset;
}

void FormRenderRecord::DeleteRecycledFormCompIds(int64_t formId)
{
    std::lock_guard<std::mutex> lock(recycledFormCompIdsMutex_);
    recycledFormCompIds_.erase(formId);
}

void FormRenderRecord::InsertRecycledFormCompIds(
    int64_t formId, const std::pair<std::vector<std::string>, std::string> &compIds)
{
    std::lock_guard<std::mutex> lock(recycledFormCompIdsMutex_);
    recycledFormCompIds_.emplace(formId, compIds);
}

void FormRenderRecord::RegisterUncatchableErrorHandler()
{
    auto nativeEnginePtr = (static_cast<AbilityRuntime::JsRuntime &>(*runtime_)).GetNativeEnginePointer();
    if (nativeEnginePtr == nullptr) {
        HILOG_ERROR("[%{public}s]null nativeEnginePtr", __FUNCTION__);
        return;
    }
    auto uncatchableTask = [weak = weak_from_this()](panda::TryCatch &trycatch) {
        auto renderRecord = weak.lock();
        if (renderRecord == nullptr) {
            HILOG_ERROR("[%{public}s]null renderRecord", __FUNCTION__);
            return;
        }
        auto exception = trycatch.GetAndClearException();
        if (!exception.IsEmpty() && !exception->IsHole()) {
            napi_value obj = reinterpret_cast<napi_value>(*exception);
            renderRecord->OnJsError(obj);
        }
    };
    panda::JSNApi::RegisterUncatchableErrorHandler(const_cast<EcmaVM *>(nativeEnginePtr->GetEcmaVm()), uncatchableTask);
}

void FormRenderRecord::RegisterResolveBufferCallback()
{
    if (runtime_ == nullptr) {
        HILOG_ERROR("[%{public}s]null runtime_", __FUNCTION__);
        return;
    }
    auto vm = runtime_->GetEcmaVm();
    if (vm == nullptr) {
        HILOG_ERROR("failed to get vm");
        return;
    }
    auto resolveBufferCallback = [vm](
        std::string dirPath, uint8_t **buff, size_t *buffSize, std::string &errorMsg) {
        const std::string errStr = "get hsp buffer failed, not support to load hsp in FormRender";
        std::string maskedPath = FormFileUtil::GetMaskedPath(dirPath);
        HILOG_ERROR("%{public}s,hspPath:%{public}s", errStr.c_str(), maskedPath.c_str());
        if (vm == nullptr) {
            HILOG_ERROR("null vm");
            return false;
        }
        auto error = panda::Exception::TypeError(vm, panda::StringRef::NewFromUtf8(vm, errStr.c_str()));
        panda::JSNApi::ThrowException(vm, error);
        return false;
    };
    panda::JSNApi::SetHostResolveBufferTracker(vm, resolveBufferCallback);
}

void FormRenderRecord::OnJsError(napi_value value)
{
    HILOG_ERROR("call,bundleName:%{public}s", bundleName_.c_str());
    std::string errorName = GetNativeStrFromJsTaggedObj(value, "name");
    std::string errorMsg = GetNativeStrFromJsTaggedObj(value, "message");
    std::string stack = GetNativeStrFromJsTaggedObj(value, "stack");
    std::string errorCode = GetNativeStrFromJsTaggedObj(value, "code");
    std::string summary = "Error name:" + errorName + "\n" + "Error message:" + errorMsg + "\n";
    if (!errorCode.empty()) {
        summary += "Error code:" + errorCode + "\n";
    }
    // Enforce total length cap to prevent unbounded HiSysEvent payload
    if (summary.size() > MAX_ERROR_TOTAL_LEN) {
        summary = summary.substr(0, MAX_ERROR_TOTAL_LEN) + "...[truncated]";
    }
    if (stack.size() > MAX_ERROR_TOTAL_LEN) {
        stack = stack.substr(0, MAX_ERROR_TOTAL_LEN) + "...[truncated]";
    }
    HILOG_ERROR("summary:%{public}s", summary.c_str());
    HILOG_ERROR("stack:%{public}s", stack.c_str());
    FormRenderEventReport::SendBlockFaultEvent(bundleName_, summary, stack);
}

std::string FormRenderRecord::GetNativeStrFromJsTaggedObj(napi_value obj, const char* key)
{
    if (obj == nullptr) {
        HILOG_ERROR("get value failed");
        return "";
    }

    napi_value valueStr = nullptr;
    napi_env env = (static_cast<AbilityRuntime::JsRuntime &>(*runtime_)).GetNapiEnv();
    bool hasProperty = false;
    napi_has_named_property(env, obj, key, &hasProperty);
    if (!hasProperty) {
        return "";
    }
    napi_get_named_property(env, obj, key, &valueStr);
    napi_valuetype valueType = napi_undefined;
    napi_typeof(env, valueStr, &valueType);
    if (valueType != napi_string) {
        HILOG_ERROR("convert value failed");
        return "";
    }

    size_t valueStrBufLength = 0;
    napi_status status = napi_get_value_string_utf8(env, valueStr, nullptr, 0, &valueStrBufLength);
    if (status != napi_ok) {
        HILOG_ERROR("get string length failed,status:%{public}d", status);
        return "";
    }
    // Cap allocation to avoid unbounded memory allocation from JS string
    size_t allocLen = std::min(valueStrBufLength, MAX_ERROR_FIELD_LEN);
    auto valueCStr = std::make_unique<char[]>(allocLen + 1);
    size_t valueStrLength = 0;
    status = napi_get_value_string_utf8(env, valueStr, valueCStr.get(), allocLen + 1, &valueStrLength);
    if (status != napi_ok) {
        HILOG_ERROR("get string value failed,status:%{public}d", status);
        return "";
    }
    std::string ret;
    ret.reserve(allocLen + sizeof("...[truncated]") - 1);
    ret.append(valueCStr.get(), std::min(valueStrLength, allocLen));
    if (valueStrBufLength > MAX_ERROR_FIELD_LEN) {
        ret += "...[truncated]";
    }
    return ret;
}

bool FormRenderRecord::IsFormVisible(int64_t formId)
{
    std::lock_guard<std::mutex> lock(visibilityMapMutex_);
    auto iter = visibilityMap_.find(formId);
    if (iter != visibilityMap_.end()) {
        return iter->second;
    }
    return false;
}

bool FormRenderRecord::IsAllFormsInvisible()
{
    std::lock_guard<std::mutex> lock(visibilityMapMutex_);
    return visibilityMap_.empty();
}

void FormRenderRecord::RecordFormVisibility(int64_t formId, bool isVisible)
{
    HILOG_INFO("call formId:%{public}" PRId64 ", isVisible: %{public}d", formId, isVisible);
    std::lock_guard<std::mutex> lock(visibilityMapMutex_);
    if (isVisible) {
        visibilityMap_[formId] = isVisible;
    } else {
        visibilityMap_.erase(formId);
    }
}

void FormRenderRecord::RecordFormLocation(int64_t formId, const FormLocationInfo &formLocation)
{
    std::lock_guard<std::mutex> lock(formLocationMutex_);
    formLocationMap_[formId] = formLocation;
}

void FormRenderRecord::DeleteFormLocation(int64_t formId)
{
    std::lock_guard<std::mutex> lock(formLocationMutex_);
    formLocationMap_.erase(formId);
}

void FormRenderRecord::ParseFormLocationMap(std::vector<std::string> &formName, std::vector<uint32_t> &formLocation)
{
    std::lock_guard<std::mutex> lock(formLocationMutex_);
    for (const auto &iter : formLocationMap_) {
        const FormLocationInfo &locationInfo = iter.second;
        formName.emplace_back(locationInfo.formName);
        formLocation.emplace_back(locationInfo.formLocation);
    }
}

void FormRenderRecord::GetRuntimeMemory(std::string &bundleName, uint64_t &runtimeSize,
    std::vector<std::string> &formNames, std::vector<uint32_t> &formLocations)
{
    std::shared_ptr<EventHandler> eventHandler = GetEventHandler();
    if (eventHandler == nullptr) {
        return;
    }

    size_t totalSize = 0;
    size_t usedSize = 0;
    size_t objSize = 0;
    size_t limitSize = 0;
    // GetHeap must be called on the UI thread.
    auto task = [weak = weak_from_this(), &totalSize, &usedSize, &objSize, &limitSize]() {
        auto renderRecord = weak.lock();
        if (renderRecord == nullptr || renderRecord->runtime_ == nullptr) {
            return;
        }
        auto &jsRuntime = static_cast<AbilityRuntime::JsRuntime &>(*(renderRecord->runtime_));
        auto nativeEnginePtr = jsRuntime.GetNativeEnginePointer();
        if (nativeEnginePtr == nullptr) {
            HILOG_ERROR("[%{public}s]null nativeEnginePtr", __FUNCTION__);
            return;
        }

        totalSize = nativeEnginePtr->GetHeapTotalSize();
        usedSize = nativeEnginePtr->GetHeapUsedSize();
        objSize = nativeEnginePtr->GetHeapObjectSize();
        limitSize = nativeEnginePtr->GetHeapLimitSize();
    };
    eventHandler->PostSyncTask(task, "GetRuntimeMemory");

    bundleName = bundleName_;
    runtimeSize = totalSize;
    ParseFormLocationMap(formNames, formLocations);
}

int32_t FormRenderRecord::SetRenderGroupParams(const int64_t formId, const Want &want)
{
    HILOG_INFO("SetRenderGroupParams,formId:%{public}" PRId64, formId);
    std::shared_ptr<EventHandler> eventHandler = GetEventHandler();
    if (eventHandler == nullptr) {
        HILOG_ERROR("[%{public}s]null eventHandler formId:%{public}" PRId64, __FUNCTION__, formId);
        return SET_RENDERGROUPENABLEFLAG_CHANGE_FAILED;
    }
    auto task = [thisWeakPtr = weak_from_this(), formId, want]() {
        auto renderRecord = thisWeakPtr.lock();
        if (renderRecord == nullptr) {
            HILOG_ERROR("[%{public}s]null renderRecord formId:%{public}" PRId64, __FUNCTION__, formId);
            return;
        }

        renderRecord->HandleSetRenderGroupParams(formId, want);
    };

    eventHandler->PostTask(task, "SetRenderGroupParams");
    return ERR_OK;
}

int32_t FormRenderRecord::HandleSetRenderGroupParams(const int64_t formId, const Want &want)
{
    HILOG_INFO("HandleSetRenderGroupParams begin,formId:%{public}" PRId64, formId);
    MarkThreadAlive();
    {
        bool hasTransparencyKey = want.GetParams().HasParam(Constants::PARAM_FORM_TRANSPARENCY_KEY);
        bool hasEnableBlurBackgroundKey = want.GetParams().HasParam(Constants::PARAM_FORM_ENABLE_BLUR_BACKGROUND_KEY);
        std::lock_guard<std::mutex> lock(formRequestsMutex_);
        auto iter = formRequests_.find(formId);
        if (iter == formRequests_.end()) {
            return ERR_APPEXECFWK_FORM_NOT_EXIST_FORM_REQUEST;
        }
        for (auto& formRequestElement : iter->second) {
            if (hasTransparencyKey) {
                formRequestElement.second.want.SetParam(Constants::PARAM_FORM_TRANSPARENCY_KEY,
                    want.GetStringParam(Constants::PARAM_FORM_TRANSPARENCY_KEY));
            }
            if (hasEnableBlurBackgroundKey) {
                formRequestElement.second.want.SetParam(Constants::PARAM_FORM_ENABLE_BLUR_BACKGROUND_KEY,
                    want.GetBoolParam(Constants::PARAM_FORM_ENABLE_BLUR_BACKGROUND_KEY, false));
            }
        }
    }

    std::lock_guard<std::mutex> lock(formRendererGroupMutex_);
    auto search = formRendererGroupMap_.find(formId);
    if (search == formRendererGroupMap_.end()) {
        HILOG_ERROR("[%{public}s]invalid FormRendererGroup formId:%{public}" PRId64, __FUNCTION__, formId);
        return ERR_APPEXECFWK_FORM_NOT_EXIST_RENDERER_GROUP;
    }
    if (!search->second) {
        HILOG_ERROR("[%{public}s]FormRendererGroup was found but null", __FUNCTION__);
        return ERR_APPEXECFWK_FORM_NOT_EXIST_RENDERER_GROUP;
    }
    search->second->SetUiContentParams(want);
    return ERR_OK;
}

void FormRenderRecord::UpdateContextConfiguration()
{
    std::shared_ptr<OHOS::AppExecFwk::Configuration> config = GetConfiguration();
    if (config == nullptr) {
        HILOG_ERROR("config is null");
        return;
    }
    std::lock_guard<std::mutex> lock(contextsMapMutex_);
    for (auto& iter : contextsMapForModuleName_) {
        if (!iter.second) {
            HILOG_ERROR("context is null");
            continue;
        }
        (static_cast<OHOS::AbilityRuntime::ContextImpl &>(*iter.second)).SetConfiguration(config);
    }
}

void FormRenderRecord::UpdateFormRequestsApiVersion(const Want &want)
{
    std::shared_ptr<EventHandler> eventHandler = GetEventHandler();
    if (eventHandler == nullptr) {
        HILOG_WARN("eventHandler is null,execute directly");
        UpdateFormRequestsApiVersionInner(want);
        return;
    }

    auto task = [weakThis = weak_from_this(), &want]() {
        auto renderRecord = weakThis.lock();
        if (renderRecord != nullptr) {
            renderRecord->UpdateFormRequestsApiVersionInner(want);
        }
    };
    eventHandler->PostSyncTask(task, "UpdateFormRequestsApiVersion");
}

void FormRenderRecord::UpdateFormRequestsApiVersionInner(const Want &want)
{
    int32_t apiCompatibleVersion = want.GetIntParam(Constants::FORM_COMPATIBLE_VERSION_KEY, 0);
    int32_t apiTargetVersion = want.GetIntParam(Constants::FORM_TARGET_VERSION_KEY, 0);
    if (apiCompatibleVersion == 0 && apiTargetVersion == 0) {
        HILOG_WARN("apiVersion not found in want,skip update");
        return;
    }
    std::lock_guard<std::mutex> lock(formRequestsMutex_);
    for (auto &[formId, innerMap] : formRequests_) {
        for (auto &[compId, request] : innerMap) {
            if (apiCompatibleVersion != 0) {
                request.want.SetParam(Constants::FORM_COMPATIBLE_VERSION_KEY, apiCompatibleVersion);
            }
            if (apiTargetVersion != 0) {
                request.want.SetParam(Constants::FORM_TARGET_VERSION_KEY, apiTargetVersion);
            }
        }
    }
}
} // namespace FormRender
} // namespace AppExecFwk
} // namespace OHOS

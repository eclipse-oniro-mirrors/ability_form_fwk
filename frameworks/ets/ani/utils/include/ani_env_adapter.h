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

#ifndef OHOS_FORM_FWK_ANI_ENV_ADAPTER_H
#define OHOS_FORM_FWK_ANI_ENV_ADAPTER_H

#include <functional>
#include <memory>
#include <mutex>
#include <vector>
#include <unordered_map>

#include "ani.h"
#include "event_handler.h"
#include "fms_log_wrapper.h"

namespace OHOS {
namespace AbilityRuntime {

// ANI-side EnvAdapter for FormCallbackClient.
// GetEnv() derives ani_env* from ani_vm* on every call (ani_env* may change
// across threads, same as EtsFormStateObserver::GetAniEnv).
// Scope uses CreateLocalScope/DestroyLocalScope.
class AniEnvAdapter {
public:
    AniEnvAdapter() = default;

    explicit AniEnvAdapter(ani_vm *vm) : vm_(vm)
    {
        // Null main runner must not reach the EventHandler ctor; handler_ stays
        // null and PostToMain() keeps its null-handler guard.
        auto runner = AppExecFwk::EventRunner::GetMainEventRunner();
        if (runner != nullptr) {
            handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
        }
    }

    ~AniEnvAdapter() = default;

    AniEnvAdapter(const AniEnvAdapter &other)
        : vm_(other.vm_), handler_(other.handler_), scopeActive_(false)
    {
        // A copy is used only to extend vm/handler lifetime; it never owns the
        // original adapter's active local scope.
    }

    AniEnvAdapter &operator=(const AniEnvAdapter &other)
    {
        if (this != &other) {
            vm_ = other.vm_;
            handler_ = other.handler_;
            scopeActive_ = false;
        }
        return *this;
    }

    AniEnvAdapter(AniEnvAdapter &&other) noexcept
        : vm_(other.vm_), handler_(std::move(other.handler_)), scopeActive_(other.scopeActive_)
    {
        other.vm_ = nullptr;
        other.scopeActive_ = false;
    }

    AniEnvAdapter &operator=(AniEnvAdapter &&other) noexcept
    {
        if (this != &other) {
            vm_ = other.vm_;
            handler_ = std::move(other.handler_);
            scopeActive_ = other.scopeActive_;
            other.vm_ = nullptr;
            other.scopeActive_ = false;
        }
        return *this;
    }

    ani_env *GetEnv() const
    {
        if (vm_ == nullptr) {
            HILOG_ERROR("ani_vm is null");
            return nullptr;
        }
        ani_env *env = nullptr;
        ani_status status = vm_->GetEnv(ANI_VERSION_1, &env);
        if (status != ANI_OK) {
            HILOG_ERROR("GetEnv failed status: %{public}d", status);
            return nullptr;
        }
        return env;
    }

    bool PostToMain(std::function<void()> fn)
    {
        if (handler_ == nullptr) {
            HILOG_ERROR("null handler");
            return false;
        }
        return handler_->PostSyncTask(std::move(fn));
    }

    // True when the caller already runs on the main runner thread, so a ref can be
    // released inline instead of being posted.
    bool IsOnVmThread() const
    {
        auto runner = AppExecFwk::EventRunner::GetMainEventRunner();
        return runner != nullptr && runner->IsCurrentRunnerThread();
    }

    // Non-blocking variant for destructors: a blocking PostSyncTask issued from a
    // binder thread would stall the IPC thread pool until the main thread drains.
    bool PostAsyncToMain(std::function<void()> fn)
    {
        if (handler_ == nullptr) {
            HILOG_ERROR("null handler");
            return false;
        }
        return handler_->PostTask(fn);
    }

    bool EnterScope()
    {
        scopeActive_ = false;
        ani_env *env = GetEnv();
        if (env == nullptr) {
            return false;
        }
        FlushPendingDeletes(vm_, env);
        if (env->CreateLocalScope(SCOPE_REFS_MAX) != ANI_OK) {
            HILOG_ERROR("CreateLocalScope failed");
            return false;
        }
        scopeActive_ = true;
        return true;
    }

    void ExitScope()
    {
        // ANI local scopes are a stack: destroying one that was never opened would
        // pop the enclosing frame and release outer refs early.
        if (!scopeActive_) {
            return;
        }
        scopeActive_ = false;
        ani_env *env = GetEnv();
        if (env == nullptr) {
            return;
        }
        if (env->DestroyLocalScope() != ANI_OK) {
            HILOG_ERROR("DestroyLocalScope failed");
        }
    }

    void DeleteRef(void *ref)
    {
        if (ref == nullptr) {
            return;
        }
        ani_env *env = GetEnv();
        if (env == nullptr) {
            // Non-VM thread or VM not ready: defer deletion to the next VM-thread call
            // instead of leaking the global reference.
            EnqueuePendingDelete(vm_, static_cast<ani_ref>(ref));
            return;
        }
        FlushPendingDeletes(vm_, env);
        ani_status status = env->GlobalReference_Delete(static_cast<ani_ref>(ref));
        if (status != ANI_OK) {
            HILOG_ERROR("GlobalReference_Delete status: %{public}d", status);
        }
    }

    // Frees a callback global ref from any thread: inline on the VM thread, otherwise via a
    // non-blocking post; if the post fails, DeleteRef() queues it for the next VM-thread
    // flush. Shared by every ref-holding callback client destructor.
    void ReleaseGlobalRef(ani_ref ref)
    {
        if (ref == nullptr) {
            return;
        }
        if (IsOnVmThread()) {
            DeleteRef(static_cast<void *>(ref));
            return;
        }
        AniEnvAdapter adapter = *this;
        if (!PostAsyncToMain([adapter, ref]() mutable {
                adapter.DeleteRef(static_cast<void *>(ref));
            })) {
            HILOG_WARN("post ref-release task failed, queued pending ref delete");
            DeleteRef(static_cast<void *>(ref));
        }
    }

private:
    // Matches EtsFormAddCallbackClient's scope ref max.
    static constexpr ani_size SCOPE_REFS_MAX = 16;

    struct PendingRefState {
        std::mutex mutex;
        std::unordered_map<ani_vm *, std::vector<ani_ref>> refsByVm;
    };

    static PendingRefState &GetPendingRefState()
    {
        // Process-lifetime state intentionally never destroyed: static/global
        // callback containers may release refs during process teardown after
        // function-local statics would already have been destroyed.
        static PendingRefState *state = new PendingRefState();
        return *state;
    }

    static void EnqueuePendingDelete(ani_vm *vm, ani_ref ref)
    {
        if (vm == nullptr) {
            HILOG_ERROR("cannot queue pending global ref delete: ani_vm is null");
            return;
        }
        auto &state = GetPendingRefState();
        std::lock_guard<std::mutex> lock(state.mutex);
        state.refsByVm[vm].push_back(ref);
        HILOG_WARN("GetEnv failed, queued pending global ref delete");
    }

    static void FlushPendingDeletes(ani_vm *vm, ani_env *env)
    {
        if (vm == nullptr || env == nullptr) {
            return;
        }
        std::vector<ani_ref> refs;
        {
            auto &state = GetPendingRefState();
            std::lock_guard<std::mutex> lock(state.mutex);
            auto it = state.refsByVm.find(vm);
            if (it == state.refsByVm.end() || it->second.empty()) {
                return;
            }
            refs.swap(it->second);
            state.refsByVm.erase(it);
        }
        for (ani_ref ref : refs) {
            ani_status status = env->GlobalReference_Delete(ref);
            if (status != ANI_OK) {
                HILOG_ERROR("FlushPendingDeletes status: %{public}d", status);
            }
        }
    }
    ani_vm *vm_ = nullptr;
    std::shared_ptr<AppExecFwk::EventHandler> handler_;
    bool scopeActive_ = false;
};

} // namespace AbilityRuntime
} // namespace OHOS

#endif // OHOS_FORM_FWK_ANI_ENV_ADAPTER_H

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

#ifndef OHOS_FORM_FWK_FORM_ASYNC_CALLBACK_H
#define OHOS_FORM_FWK_FORM_ASYNC_CALLBACK_H

#include <functional>
#include <memory>

#include "fms_log_wrapper.h"

namespace OHOS {
namespace AppExecFwk {

// VM-agnostic async callback dispatch skeleton.
//
// EnvAdapter contract (duck-typed template parameter — no virtual base):
//   EnvType* GetEnv()                       — nullptr signals fatal init failure
//   bool PostToMain(std::function<void()>)  — schedules on main/UI thread; false when no handler
//   bool EnterScope() / void ExitScope()      — VM handle scope pair; EnterScope
//                                             returns false when no scope was opened
//   void DeleteRef(void*) — persistent ref release (ANI adapter only)
//
// The skeleton does not own callback refs: ref-holding clients create refs
// via VM APIs directly and release them in their own dtor (ANI side via
// DeleteRef); task-only clients can ignore refs.
//
// Subclass contract: construct via std::make_shared so weak_from_this() works.
// InvokeCallback() has a default (error log); task-only subclasses use PostTask(Task&&).
template<typename EnvAdapter>
class FormCallbackClient : public std::enable_shared_from_this<FormCallbackClient<EnvAdapter>> {
public:
    explicit FormCallbackClient(EnvAdapter adapter) : adapter_(std::move(adapter)) {}

    virtual ~FormCallbackClient() = default;

    FormCallbackClient(const FormCallbackClient &) = delete;
    FormCallbackClient &operator=(const FormCallbackClient &) = delete;
    FormCallbackClient(FormCallbackClient &&) = delete;
    FormCallbackClient &operator=(FormCallbackClient &&) = delete;

    bool PostTask()
    {
        if (!adapter_.PostToMain([weak = this->weak_from_this()]() {
            auto self = weak.lock();
            if (!self) {
                HILOG_WARN("callback client expired");
                return;
            }
            // GetEnv() must be evaluated on the main/VM thread: on a bare binder
            // thread ani_vm::GetEnv fails, which would silently drop the callback.
            if (self->adapter_.GetEnv() == nullptr) {
                HILOG_ERROR("env is nullptr");
                return;
            }
            // No scope means no safe place to create JS objects: drop the callback
            // rather than leaking handles.
            if (!self->adapter_.EnterScope()) {
                return;
            }
            ScopeGuard guard(self->adapter_);
            self->InvokeCallback();
        })) {
            HILOG_ERROR("PostToMain failed");
            return false;
        }
        return true;
    }

    const EnvAdapter &GetAdapter() const { return adapter_; }

protected:
    // RAII scope guard: guarantees ExitScope even when InvokeCallback/task throws.
    class ScopeGuard {
    public:
        explicit ScopeGuard(EnvAdapter &adapter) : adapter_(adapter) {}
        ~ScopeGuard() { adapter_.ExitScope(); }
        ScopeGuard(const ScopeGuard &) = delete;
        ScopeGuard &operator=(const ScopeGuard &) = delete;
    private:
        EnvAdapter &adapter_;
    };

    // Runs on the main thread inside a valid scope; self is kept alive.
    // Task-only subclasses may rely on this default; using no-arg PostTask logs an error.
    virtual void InvokeCallback()
    {
        HILOG_ERROR("InvokeCallback is not overridden; callback dropped");
    }

    // Per-event data must be captured by value: binder threads may deliver
    // concurrently, so member-based handoff would overwrite earlier payloads.
    // `this` stays alive for the whole task; otherwise same as PostTask().
    template<typename Task>
    bool PostTask(Task &&task)
    {
        if (!adapter_.PostToMain([weak = this->weak_from_this(),
                             task = std::forward<Task>(task)]() mutable {
            auto self = weak.lock();
            if (!self) {
                HILOG_WARN("callback client expired");
                return;
            }
            if (self->adapter_.GetEnv() == nullptr) {
                HILOG_ERROR("env is nullptr");
                return;
            }
            if (!self->adapter_.EnterScope()) {
                return;
            }
            ScopeGuard guard(self->adapter_);
            task();
        })) {
            HILOG_ERROR("PostToMain failed");
            return false;
        }
        return true;
    }

private:
    EnvAdapter adapter_;
};

} // namespace AppExecFwk
} // namespace OHOS

#endif // OHOS_FORM_FWK_FORM_ASYNC_CALLBACK_H

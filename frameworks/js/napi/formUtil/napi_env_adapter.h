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

#ifndef OHOS_FORM_FWK_NAPI_ENV_ADAPTER_H
#define OHOS_FORM_FWK_NAPI_ENV_ADAPTER_H

#include <functional>
#include <memory>

#include "event_handler.h"
#include "fms_log_wrapper.h"
#include "napi/native_api.h"

namespace OHOS {
namespace AbilityRuntime {

// Scope uses raw napi_open/close_handle_scope (not HandleScope RAII) because
// the skeleton calls EnterScope/ExitScope as paired methods.
class NapiEnvAdapter {
public:
    NapiEnvAdapter() = default;

    explicit NapiEnvAdapter(napi_env env) : env_(env)
    {
        // Null main runner must not reach the EventHandler ctor; handler_ stays
        // null and PostToMain() keeps its null-handler guard.
        auto runner = AppExecFwk::EventRunner::GetMainEventRunner();
        if (runner != nullptr) {
            handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
        }
    }

    ~NapiEnvAdapter() = default;

    NapiEnvAdapter(const NapiEnvAdapter &) = delete;
    NapiEnvAdapter &operator=(const NapiEnvAdapter &) = delete;
    NapiEnvAdapter(NapiEnvAdapter &&other) noexcept
        : env_(other.env_), scope_(other.scope_), handler_(std::move(other.handler_))
    {
        other.env_ = nullptr;
        other.scope_ = nullptr;
    }
    NapiEnvAdapter &operator=(NapiEnvAdapter &&other) noexcept
    {
        if (this != &other) {
            env_ = other.env_;
            scope_ = other.scope_;
            handler_ = std::move(other.handler_);
            other.env_ = nullptr;
            other.scope_ = nullptr;
        }
        return *this;
    }

    napi_env GetEnv() const { return env_; }

    bool PostToMain(std::function<void()> fn)
    {
        if (handler_ == nullptr) {
            HILOG_ERROR("null handler");
            return false;
        }
        return handler_->PostSyncTask(std::move(fn));
    }

    bool EnterScope()
    {
        if (env_ == nullptr) {
            HILOG_ERROR("env is null");
            return false;
        }
        scope_ = nullptr;
        if (napi_open_handle_scope(env_, &scope_) != napi_ok) {
            HILOG_ERROR("napi_open_handle_scope failed");
            scope_ = nullptr;
            return false;
        }
        return true;
    }

    void ExitScope()
    {
        if (scope_ != nullptr) {
            napi_close_handle_scope(env_, scope_);
            scope_ = nullptr;
        }
    }

private:
    napi_env env_ = nullptr;
    napi_handle_scope scope_ = nullptr;
    std::shared_ptr<AppExecFwk::EventHandler> handler_;
};

} // namespace AbilityRuntime
} // namespace OHOS

#endif // OHOS_FORM_FWK_NAPI_ENV_ADAPTER_H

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

#ifndef OHOS_FORM_FWK_JS_FORM_AGENT_H
#define OHOS_FORM_FWK_JS_FORM_AGENT_H

#include "ability.h"
#include "form_provider_data.h"
#include "form_provider_info.h"
#include "form_service_info.h"
#include "napi_form_util.h"
#include "napi/native_api.h"
#include "napi/native_common.h"
#include "napi/native_node_api.h"
#include "nlohmann/json.hpp"
#include "want.h"
#include <vector>
#include "event_handler.h"
#include "form_cross_device_publish_callback_stub.h"

namespace OHOS {
namespace AbilityRuntime {
struct RequestPublishFormCallbackInfo {
    Want want {};
    bool withFormBindingData = false;
    std::unique_ptr<OHOS::AppExecFwk::FormProviderData> formProviderData = nullptr;
    std::vector<AppExecFwk::FormDataProxy> formDataProxies;
};

struct UpdateFormCrossBundleCallbackInfo {
    int64_t formId = -1;
    std::shared_ptr<OHOS::AppExecFwk::FormProviderData> formBindingData = nullptr;
};

class JsFormAgent {
public:
    JsFormAgent() = default;
    ~JsFormAgent() = default;

    static void Finalizer(napi_env env, void* data, void* hint);
    static napi_value RequestPublishForm(napi_env env, napi_callback_info info);
    static napi_value RequestDeleteForms(napi_env env, napi_callback_info info);
    static napi_value UpdateFormCrossBundle(napi_env env, napi_callback_info info);
    static napi_value GetAvailableFormHostServices(napi_env env, napi_callback_info info);
    static napi_value RequestPublishFormCrossDevice(napi_env env, napi_callback_info info);
    static napi_value GetVisibleFormRect(napi_env env, napi_callback_info info);
private:
    napi_value OnRequestPublishForm(napi_env env, size_t argc, napi_value* argv);
    napi_value OnRequestDeleteForms(napi_env env, size_t argc, napi_value* argv);
    bool ParseRequestDeleteFormsParams(napi_env env, size_t argc, napi_value* argv,
        std::vector<int64_t> &formIdList);
    napi_value OnUpdateFormCrossBundle(napi_env env, size_t argc, napi_value* argv);
    bool ParseUpdateFormCrossBundleParams(napi_env env, size_t argc, napi_value* argv,
        std::shared_ptr<UpdateFormCrossBundleCallbackInfo> &callbackInfo, napi_value &lastParam);
    napi_value OnGetAvailableFormHostServices(napi_env env, size_t argc, napi_value* argv);
    napi_value OnRequestPublishFormCrossDevice(napi_env env, size_t argc, napi_value* argv);
    napi_value OnGetVisibleFormRect(napi_env env, size_t argc, napi_value* argv);
};
}  // namespace AbilityRuntime
}  // namespace OHOS
#endif /* OHOS_FORM_FWK_JS_FORM_AGENT_H */

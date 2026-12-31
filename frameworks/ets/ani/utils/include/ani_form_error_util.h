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

#ifndef OHOS_FORM_FWK_ANI_FORM_ERROR_UTIL_H
#define OHOS_FORM_FWK_ANI_FORM_ERROR_UTIL_H

#include <string>

#include "ani.h"
#include "form_mgr_errors.h"

namespace OHOS {
namespace AbilityRuntime {

class EtsFormErrorUtil {
public:
    static bool ThrowParamError(ani_env *env, const std::string &extraMessage);
    static bool ThrowByInternalErrorCode(ani_env *env, int32_t internalErrorCode);
    static bool ThrowByExternalErrorCode(ani_env *env, int32_t externalErrorCode);
    static bool ThrowParamTypeError(ani_env *env, const std::string &paramName, const std::string &type);
    static ani_object CreateError(ani_env *env, ani_int code, const std::string &msg);
    static ani_object CreateError(ani_env *env, const ErrCode &err);
    static ani_object CreateErrorByInternalErrorCode(ani_env *env, int32_t internalErrorCode);
};
} // namespace AbilityRuntime
} // namespace OHOS
#endif /* OHOS_FORM_FWK_ANI_FORM_ERROR_UTIL_H */
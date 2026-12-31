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

#ifndef OHOS_FORM_FWK_FORM_PARAM_VALIDATOR_H
#define OHOS_FORM_FWK_FORM_PARAM_VALIDATOR_H

#include <cstddef>
#include <cstdint>
#include <string>

namespace OHOS {
namespace AppExecFwk {

// Stateless parameter validators shared by napi/ani binding layers.
class FormParamValidator {
public:
    // Legacy-parity parse, behavior-identical to napi/ani ConvertStringToInt64
    // (empty->true/0).
    static bool ParseFormId(const std::string &formIdStr, int64_t &formId);

    // Array size within Constants::MAX_FORM_IDS_SIZE (1024).
    static bool CheckArraySize(size_t size);
};

} // namespace AppExecFwk
} // namespace OHOS

#endif // OHOS_FORM_FWK_FORM_PARAM_VALIDATOR_H

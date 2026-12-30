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

#include "form_param_validator.h"

#include <charconv>
#include <regex>

#include "form_constants.h"
#include "fms_log_wrapper.h"

namespace OHOS {
namespace AppExecFwk {

// Behavior-identical to the napi/ani ConvertStringToInt64 (union-strictest).
bool FormParamValidator::ParseFormId(const std::string &formIdStr, int64_t &formId)
{
    if (formIdStr.empty()) {
        formId = 0;
        return true;
    }
    static const std::regex pattern("^0|-?[1-9][0-9]{0,18}$");
    // formId is JS-controlled input; keep rejection logs at DEBUG to avoid log flooding.
    if (!std::regex_match(formIdStr, pattern)) {
        HILOG_DEBUG("ParseFormId rejected: formId regex mismatch");
        return false;
    }
    auto [ptr, ec] = std::from_chars(formIdStr.data(), formIdStr.data() + formIdStr.size(), formId);
    if (ec == std::errc::result_out_of_range) {
        HILOG_DEBUG("ParseFormId rejected: formId int64 overflow");
        return false;
    }
    if (ec != std::errc()) {
        HILOG_DEBUG("ParseFormId rejected: formId invalid int64 conversion");
        return false;
    }
    return true;
}

// Array size is app-controlled; keep rejection logs at DEBUG to avoid log flooding,
// matching ParseFormId. Callers log the rejection with the actual length.
bool FormParamValidator::CheckArraySize(size_t size)
{
    if (size > static_cast<size_t>(Constants::MAX_FORM_IDS_SIZE)) {
        HILOG_DEBUG("CheckArraySize rejected: formIds size exceeds Constants::MAX_FORM_IDS_SIZE");
        return false;
    }
    return true;
}

} // namespace AppExecFwk
} // namespace OHOS

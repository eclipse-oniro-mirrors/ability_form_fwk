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

#ifndef OHOS_FORM_FWK_RUNNING_FORM_INFO_FIELDS_H
#define OHOS_FORM_FWK_RUNNING_FORM_INFO_FIELDS_H

#include "running_form_info.h"
#include "form_instance_fields.h"
#include "form_value_marshaller.h"

namespace OHOS {
namespace AppExecFwk {

// ANI enum class name, kept for ani::CreateRunningFormInfoEnum (ani_form_common_util.cpp).
inline constexpr const char *ENUM_NAME_FORM_LOCATION = "@ohos.app.form.formInfo.formInfo.FormLocation";

// Enum hooks — int32 (RunningFormInfo enums are written as int32 on both sides).

inline void HookRunningFormVisibilityAsInt(Writer &w, const RunningFormInfo &fi, const char *key)
{
    w.SetInt32(key, static_cast<int32_t>(fi.formVisiblity));
}

inline void HookRunningFormUsageStateAsInt(Writer &w, const RunningFormInfo &fi, const char *key)
{
    w.SetInt32(key, static_cast<int32_t>(fi.formUsageState));
}

inline void HookRunningFormLocationAsInt(Writer &w, const RunningFormInfo &fi, const char *key)
{
    w.SetInt32(key, static_cast<int32_t>(fi.formLocation));
}

// Shared by NAPI and ANI. Key order is the legacy NAPI order and is JS-observable
// (Object.keys / JSON.stringify), so both sides emit the same order.
inline const FieldSpec<RunningFormInfo> RUNNING_FORM_INFO_FIELDS[] = {
    { "formId",          &RunningFormInfo::formId,          FieldKind::INT64_STR },
    { "bundleName",      &RunningFormInfo::bundleName,      FieldKind::STRING },
    { "hostBundleName",  &RunningFormInfo::hostBundleName,  FieldKind::STRING },
    { "visibilityType",  FieldKind::INT32,                  HookRunningFormVisibilityAsInt },
    { "moduleName",      &RunningFormInfo::moduleName,      FieldKind::STRING },
    { "abilityName",     &RunningFormInfo::abilityName,     FieldKind::STRING },
    { "formName",        &RunningFormInfo::formName,        FieldKind::STRING },
    { "dimension",       &RunningFormInfo::dimension,       FieldKind::INT32 },
    { "formUsageState",  FieldKind::INT32,                  HookRunningFormUsageStateAsInt },
    { "formDescription", &RunningFormInfo::description,     FieldKind::STRING },
    { "formLocation",    FieldKind::INT32,                  HookRunningFormLocationAsInt },
    { "isColorModeRefreshEnabled", &RunningFormInfo::isColorModeRefreshEnabled, FieldKind::BOOL_BOXED },
};

inline constexpr size_t RUNNING_FORM_INFO_FIELDS_COUNT =
    sizeof(RUNNING_FORM_INFO_FIELDS) / sizeof(RUNNING_FORM_INFO_FIELDS[0]);

} // namespace AppExecFwk
} // namespace OHOS

#endif // OHOS_FORM_FWK_RUNNING_FORM_INFO_FIELDS_H

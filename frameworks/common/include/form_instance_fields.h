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

#ifndef OHOS_FORM_FWK_FORM_INSTANCE_FIELDS_H
#define OHOS_FORM_FWK_FORM_INSTANCE_FIELDS_H

#include "form_instance.h"
#include "form_value_marshaller.h"

namespace OHOS {
namespace AppExecFwk {

// ANI enum class names shared across binding layers.
inline constexpr const char *ENUM_NAME_VISIBILITY_TYPE = "@ohos.app.form.formInfo.formInfo.VisibilityType";
inline constexpr const char *ENUM_NAME_FORM_USAGE_STATE = "@ohos.app.form.formInfo.formInfo.FormUsageState";

// visibilityType: NAPI emits plain int32; ANI emits enum ref.
inline void HookFormInstanceVisibilityType(
    Writer &w, const FormInstance &fi, const char *key)
{
    if (w.Side() == WriterSide::NAPI) {
        w.SetInt32(key, static_cast<int32_t>(fi.formVisiblity));
    } else {
        w.SetEnumRef(key, static_cast<int32_t>(fi.formVisiblity), ENUM_NAME_VISIBILITY_TYPE);
    }
}

// formUsageState: same int32/enum-ref split as visibilityType.
inline void HookFormInstanceFormUsageState(
    Writer &w, const FormInstance &fi, const char *key)
{
    if (w.Side() == WriterSide::NAPI) {
        w.SetInt32(key, static_cast<int32_t>(fi.formUsageState));
    } else {
        w.SetEnumRef(key, static_cast<int32_t>(fi.formUsageState), ENUM_NAME_FORM_USAGE_STATE);
    }
}

// FormInstance property table — 10 fields, symmetric. Field order must match
// napi::CreateFormInstance.
inline const FieldSpec<FormInstance> FORM_INSTANCE_FIELDS[] = {
    { "formId",         &FormInstance::formId,       FieldKind::INT64_STR },
    { "hostBundleName", &FormInstance::formHostName,  FieldKind::STRING },
    { "visibilityType", FieldKind::ENUM_REF, HookFormInstanceVisibilityType },
    { "dimension",      &FormInstance::specification, FieldKind::INT32 },
    { "bundleName",     &FormInstance::bundleName,    FieldKind::STRING },
    { "moduleName",     &FormInstance::moduleName,    FieldKind::STRING },
    { "abilityName",    &FormInstance::abilityName,   FieldKind::STRING },
    { "formName",       &FormInstance::formName,      FieldKind::STRING },
    { "formUsageState", FieldKind::ENUM_REF, HookFormInstanceFormUsageState },
    { "formDescription", &FormInstance::description,  FieldKind::STRING },
};

inline constexpr size_t FORM_INSTANCE_FIELDS_COUNT = sizeof(FORM_INSTANCE_FIELDS) / sizeof(FORM_INSTANCE_FIELDS[0]);

} // namespace AppExecFwk
} // namespace OHOS

#endif // OHOS_FORM_FWK_FORM_INSTANCE_FIELDS_H

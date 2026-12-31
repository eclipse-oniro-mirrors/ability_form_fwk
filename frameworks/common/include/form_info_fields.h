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

#ifndef OHOS_FORM_FWK_FORM_INFO_FIELDS_H
#define OHOS_FORM_FWK_FORM_INFO_FIELDS_H

#include "form_info.h"
#include "form_value_marshaller.h"

namespace OHOS {
namespace AppExecFwk {

// Out-of-line side-specific hooks are supplied via the Hooks provider type
// instantiated by each binding translation unit (see FORM_INFO_FIELDS).

inline void HookFormInfoRenderingMode(Writer &w, const FormInfo &fi, const char *key)
{
    w.SetInt32(key, static_cast<int32_t>(fi.renderingMode));
}

// colorMode: napi-only; emitted as number.
inline void HookFormInfoColorMode(Writer &w, const FormInfo &fi, const char *key)
{
    w.SetInt32(key, static_cast<int32_t>(fi.colorMode));
}

// Standby triple: nested struct members cannot form member pointers
// (&FormInfo::standby.isSupported is ill-formed), so hooks read them directly.
inline void HookFormInfoStandbySupported(Writer &w, const FormInfo &fi, const char *key)
{
    w.SetBoolBoxed(key, fi.standby.isSupported);
}

inline void HookFormInfoStandbyAdapted(Writer &w, const FormInfo &fi, const char *key)
{
    w.SetBoolBoxed(key, fi.standby.isAdapted);
}

inline void HookFormInfoPrivacySensitive(Writer &w, const FormInfo &fi, const char *key)
{
    w.SetBoolBoxed(key, fi.standby.isPrivacySensitive);
}

// enableTint: BoolEnum-typed upstream; BOOL_UNSPECIFIED omits the property,
// otherwise emit boolean (parity with legacy napi::CreateFormInfo).
inline void HookFormInfoEnableTint(Writer &w, const FormInfo &fi, const char *key)
{
    if (fi.enableTint != BoolEnum::BOOL_UNSPECIFIED) {
        w.SetBool(key, fi.enableTint == BoolEnum::BOOL_TRUE);
    }
}

// FormInfo property table — 38 fields, 4 napiOnly.
template<typename Hooks>
inline const FieldSpec<FormInfo> FORM_INFO_FIELDS[] = {
    { "bundleName",              &FormInfo::bundleName,              FieldKind::STRING },
    { "moduleName",              &FormInfo::moduleName,              FieldKind::STRING },
    { "abilityName",             &FormInfo::abilityName,             FieldKind::STRING },
    { "name",                    &FormInfo::name,                    FieldKind::STRING },
    { "displayName",             &FormInfo::displayName,             FieldKind::STRING },
    { "displayNameId",           &FormInfo::displayNameId,           FieldKind::UINT32 },
    { "description",             &FormInfo::description,             FieldKind::STRING },
    { "descriptionId",           &FormInfo::descriptionId,           FieldKind::UINT32 },
    { "type",                    FieldKind::INT32,                   &Hooks::HookFormInfoType },
    { "jsComponentName",         &FormInfo::jsComponentName,         FieldKind::STRING },
    { "colorMode",               FieldKind::INT32,                   HookFormInfoColorMode, false, true },
    { "isDefault",               &FormInfo::defaultFlag,             FieldKind::BOOL },
    { "updateEnabled",           &FormInfo::updateEnabled,           FieldKind::BOOL },
    { "formVisibleNotify",       &FormInfo::formVisibleNotify,       FieldKind::BOOL },
    { "formConfigAbility",       &FormInfo::formConfigAbility,       FieldKind::STRING },
    { "updateDuration",          &FormInfo::updateDuration,          FieldKind::INT32 },
    { "scheduledUpdateTime",     &FormInfo::scheduledUpdateTime,     FieldKind::STRING },
    { "defaultDimension",        &FormInfo::defaultDimension,        FieldKind::INT32 },
    { "relatedBundleName",       &FormInfo::relatedBundleName,       FieldKind::STRING, false, true },
    { "supportDimensions",       &FormInfo::supportDimensions,       FieldKind::ARRAY_INT32 },
    { "customizeData",           FieldKind::OBJECT,                  &Hooks::HookFormInfoCustomizeData },
    { "isDynamic",               &FormInfo::isDynamic,               FieldKind::BOOL },
    { "transparencyEnabled",     &FormInfo::transparencyEnabled,     FieldKind::BOOL },
    { "isFontScaleFollowSystem", &FormInfo::fontScaleFollowSystem,   FieldKind::BOOL, false, true },
    { "supportedShapes",         &FormInfo::supportShapes,           FieldKind::ARRAY_INT32 },
    { "previewImages",           FieldKind::ARRAY_OBJECT,            &Hooks::HookFormInfoPreviewImages },
    { "renderingMode",           FieldKind::INT32,                   HookFormInfoRenderingMode },
    { "enableBlurBackground",    &FormInfo::enableBlurBackground,    FieldKind::BOOL_BOXED },
    { "funInteractionParams",    FieldKind::OBJECT,                  &Hooks::HookFormInfoFunInteractionParams },
    { "sceneAnimationParams",    FieldKind::OBJECT,                  &Hooks::HookFormInfoSceneAnimationParams },
    { "resizable",               &FormInfo::resizable,               FieldKind::BOOL_BOXED },
    { "groupId",                 &FormInfo::groupId,                 FieldKind::STRING },
    { "isStandbySupported",      FieldKind::BOOL_BOXED,              HookFormInfoStandbySupported },
    { "isStandbyAdapted",        FieldKind::BOOL_BOXED,              HookFormInfoStandbyAdapted },
    { "isPrivacySensitive",      FieldKind::BOOL_BOXED,              HookFormInfoPrivacySensitive },
    { "isTemplateForm",          &FormInfo::isTemplateForm,          FieldKind::BOOL_BOXED },
    { "isColorModeRefreshEnabled", &FormInfo::isColorModeRefreshEnabled, FieldKind::BOOL_BOXED },
    { "enableTint",                FieldKind::BOOL,                    HookFormInfoEnableTint, false, true },
};

template<typename Hooks>
inline constexpr size_t FORM_INFO_FIELDS_COUNT =
    sizeof(FORM_INFO_FIELDS<Hooks>) / sizeof(FORM_INFO_FIELDS<Hooks>[0]);

// triggerTypes: side-specific hook (napi: CreateNativeArray; ani:
// CreateTriggerTypesAniArray) supplied via the Hooks provider.

// FormFunInteractionParams — 4 fields, symmetric; order matches legacy
// CreateFunInteractionParamsDatas.
inline const FieldSpec<FormFunInteractionParams> FORM_FUN_INTERACTION_FIELDS[] = {
    { "abilityName",       &FormFunInteractionParams::abilityName,       FieldKind::STRING },
    { "targetBundleName",  &FormFunInteractionParams::targetBundleName,  FieldKind::STRING },
    { "subBundleName",     &FormFunInteractionParams::subBundleName,     FieldKind::STRING },
    { "keepStateDuration", &FormFunInteractionParams::keepStateDuration, FieldKind::INT32 },
};

inline constexpr size_t FORM_FUN_INTERACTION_FIELDS_COUNT =
    sizeof(FORM_FUN_INTERACTION_FIELDS) / sizeof(FORM_FUN_INTERACTION_FIELDS[0]);

// FormSceneAnimationParams — 3 fields, symmetric; order matches legacy
// CreateSceneAnimationParamsDatas.
template<typename Hooks>
inline const FieldSpec<FormSceneAnimationParams> FORM_SCENE_ANIMATION_FIELDS[] = {
    { "abilityName", &FormSceneAnimationParams::abilityName, FieldKind::STRING },
    { "disabledDesktopBehaviors", &FormSceneAnimationParams::disabledDesktopBehaviors, FieldKind::STRING },
    { "triggerTypes", FieldKind::ARRAY_OBJECT, &Hooks::HookSceneAnimationTriggerTypes },
};

template<typename Hooks>
inline constexpr size_t FORM_SCENE_ANIMATION_FIELDS_COUNT =
    sizeof(FORM_SCENE_ANIMATION_FIELDS<Hooks>) / sizeof(FORM_SCENE_ANIMATION_FIELDS<Hooks>[0]);

} // namespace AppExecFwk
} // namespace OHOS

#endif // OHOS_FORM_FWK_FORM_INFO_FIELDS_H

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

#ifndef OHOS_FORM_FWK_ANI_FORM_UTIL_WRITER_H
#define OHOS_FORM_FWK_ANI_FORM_UTIL_WRITER_H

#include <string>
#include <vector>
#include "ani.h"
#include "form_value_marshaller.h"

namespace OHOS {
namespace AbilityRuntime {
namespace FormAniUtil {

// ANI-side concrete Writer for FormValueMarshaller.
// Wraps ani_env + target ani_object; setters delegate to SetProperty*ByName
// helpers (frozen).
class AniFormUtilWriter : public AppExecFwk::Writer {
public:
    AniFormUtilWriter(ani_env *env, ani_object target);
    ~AniFormUtilWriter() override = default;

    WriterSide Side() const override;
    void SetString(const char *key, const std::string &value) override;
    void SetInt32(const char *key, int32_t value) override;
    void SetDouble(const char *key, double value) override;
    void SetBool(const char *key, bool value) override;
    void SetBoolBoxed(const char *key, bool value) override;
    void SetArrayInt32(const char *key, const std::vector<int32_t> &value) override;
    void SetEnumRef(const char *key, int32_t rawEnum, const char *enumName) override;

    // Accessors for table-driven hooks that need env/target directly.
    ani_env *Env() const { return env_; }
    ani_object Target() const { return target_; }
    bool Ok() const { return ok_; }

private:
    ani_env *env_;
    ani_object target_;
    bool ok_ = true;
};

} // namespace FormAniUtil
} // namespace AbilityRuntime
} // namespace OHOS
#endif /* OHOS_FORM_FWK_ANI_FORM_UTIL_WRITER_H */

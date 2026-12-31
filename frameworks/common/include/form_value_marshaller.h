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

#ifndef OHOS_FORM_FWK_FORM_VALUE_MARSHALLER_H
#define OHOS_FORM_FWK_FORM_VALUE_MARSHALLER_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <variant>
#include <vector>

#include "fms_log_wrapper.h"

namespace OHOS {
namespace AppExecFwk {

// Field kind discriminator; each maps to a Writer::Set* method (see Dispatch).
enum class FieldKind : uint8_t {
    STRING,
    INT32,
    UINT32,      // uint32_t -> int32 number (e.g. displayNameId)
    INT64_STR,    // int64_t -> string (e.g. formId)
    DOUBLE,
    BOOL,
    BOOL_BOXED,   // ani-side Box<Boolean>; napi treats as plain bool
    ARRAY_INT32,
    ARRAY_OBJECT, // array of nested objects, requires custom hook
    OBJECT,       // single nested object, requires custom hook
    ENUM_REF,     // ani-side enum ref; napi treats as int32
};

// Binding layer owning the Marshall call; enables side-only field skipping.
enum class WriterSide : uint8_t {
    NAPI,
    ANI
};

// VM-agnostic value writer; concrete impls live in the napi/ani binding modules.
class Writer {
public:
    virtual ~Writer() = default;

    virtual WriterSide Side() const = 0;

    virtual void SetString(const char *key, const std::string &value) = 0;
    virtual void SetInt32(const char *key, int32_t value) = 0;
    virtual void SetDouble(const char *key, double value) = 0;
    virtual void SetBool(const char *key, bool value) = 0;
    virtual void SetBoolBoxed(const char *key, bool value) = 0;
    virtual void SetArrayInt32(const char *key, const std::vector<int32_t> &value) = 0;

    // enumName: ANI locates the enum class with it; NAPI ignores it.
    virtual void SetEnumRef(const char *key, int32_t rawEnum, const char *enumName = nullptr) = 0;
};

// Custom marshalling hook — dispatch is hook-first (kind label is documentation
// only); the hook owns the full write, so there is no return value.
template<typename T>
using MarshalHook = void (*)(Writer &, const T &, const char *jsKey);

// Member-pointer variant for value-carrying kinds; hook entries leave it empty.
template<typename T>
using MemberPtrVariant = std::variant<
    std::string T::*,
    int32_t T::*,
    uint32_t T::*,
    int64_t T::*,
    double T::*,
    bool T::*,
    std::vector<int32_t> T::*
>;

// Single table entry:
//   { "jsKeyName", &T::member, FieldKind::STRING [, aniOnly, napiOnly] }
//   { "jsKeyName", FieldKind::OBJECT, myHook }  // hook overrides kind dispatch
// See form_instance_fields.h for a complete example.
template<typename T>
struct FieldSpec {
    const char *jsKey;

    MemberPtrVariant<T> memberPtr{};

    FieldKind kind;

    // aniOnly: skip on NAPI side; napiOnly: skip on ANI side (at most one).
    bool aniOnly = false;
    bool napiOnly = false;

    MarshalHook<T> hook = nullptr;

    template<typename V>
    FieldSpec(const char *key, V T::*ptr, FieldKind k,
              bool ani = false, bool napi = false)
        : jsKey(key), memberPtr(ptr), kind(k), aniOnly(ani), napiOnly(napi), hook(nullptr) {}

    FieldSpec(const char *key, FieldKind k, MarshalHook<T> h,
              bool ani = false, bool napi = false)
        : jsKey(key), kind(k), aniOnly(ani), napiOnly(napi), hook(h) {}
};

// Iterates the table, skipping side-incompatible entries, dispatching per kind.
template<typename T>
class FormValueMarshaller {
public:
    // Raw pointer+count (std::span needs C++20).
    static void Marshall(Writer &writer, const T &obj,
                         const FieldSpec<T> *table, size_t count)
    {
        WriterSide side = writer.Side();
        for (size_t i = 0; i < count; ++i) {
            const auto &spec = table[i];
            if (spec.aniOnly && side == WriterSide::NAPI) {
                continue;
            }
            if (spec.napiOnly && side == WriterSide::ANI) {
                continue;
            }
            Dispatch(writer, obj, spec);
        }
    }

    // Overload accepting a fixed-size array for ergonomic call sites.
    template<size_t N>
    static void Marshall(Writer &writer, const T &obj, const FieldSpec<T> (&table)[N])
    {
        Marshall(writer, obj, table, N);
    }

private:
    static void LogKindMismatch(const FieldSpec<T> &spec)
    {
        HILOG_ERROR("kind/member type mismatch for key %{public}s", spec.jsKey);
    }

    template<typename Member, typename Setter>
    static void DispatchMember(Writer &writer, const T &obj, const FieldSpec<T> &spec, Setter setter)
    {
        auto *mp = std::get_if<Member T::*>(&spec.memberPtr);
        if (mp == nullptr) {
            LogKindMismatch(spec);
            return;
        }
        (writer.*setter)(spec.jsKey, obj.*(*mp));
    }

    static void DispatchUint32(Writer &writer, const T &obj, const FieldSpec<T> &spec)
    {
        auto *mp = std::get_if<uint32_t T::*>(&spec.memberPtr);
        if (mp == nullptr) {
            LogKindMismatch(spec);
            return;
        }
        // JS number has no unsigned distinction; IDs fit in int32.
        writer.SetInt32(spec.jsKey, static_cast<int32_t>(obj.*(*mp)));
    }

    static void DispatchInt64String(Writer &writer, const T &obj, const FieldSpec<T> &spec)
    {
        auto *mp = std::get_if<int64_t T::*>(&spec.memberPtr);
        if (mp == nullptr) {
            LogKindMismatch(spec);
            return;
        }
        writer.SetString(spec.jsKey, std::to_string(obj.*(*mp)));
    }

    static void Dispatch(Writer &writer, const T &obj, const FieldSpec<T> &spec)
    {
        // Hook-first: lets tables pair value-kind labels with hooks for
        // members (enums, nested structs) that cannot form member pointers.
        if (spec.hook != nullptr) {
            spec.hook(writer, obj, spec.jsKey);
            return;
        }
        switch (spec.kind) {
            case FieldKind::STRING:
                DispatchMember<std::string>(writer, obj, spec, &Writer::SetString);
                break;
            case FieldKind::INT32:
                DispatchMember<int32_t>(writer, obj, spec, &Writer::SetInt32);
                break;
            case FieldKind::UINT32:
                DispatchUint32(writer, obj, spec);
                break;
            case FieldKind::INT64_STR:
                DispatchInt64String(writer, obj, spec);
                break;
            case FieldKind::DOUBLE:
                DispatchMember<double>(writer, obj, spec, &Writer::SetDouble);
                break;
            case FieldKind::BOOL:
                DispatchMember<bool>(writer, obj, spec, &Writer::SetBool);
                break;
            case FieldKind::BOOL_BOXED:
                DispatchMember<bool>(writer, obj, spec, &Writer::SetBoolBoxed);
                break;
            case FieldKind::ARRAY_INT32:
                DispatchMember<std::vector<int32_t>>(writer, obj, spec, &Writer::SetArrayInt32);
                break;
            case FieldKind::OBJECT:
            case FieldKind::ARRAY_OBJECT:
            case FieldKind::ENUM_REF:
                // Hook-only kinds: reaching the switch means spec.hook was null.
                HILOG_ERROR("hook is null for key %{public}s, kind:%{public}d",
                    spec.jsKey, static_cast<int32_t>(spec.kind));
                break;
        }
    }
};

} // namespace AppExecFwk
} // namespace OHOS

#endif // OHOS_FORM_FWK_FORM_VALUE_MARSHALLER_H

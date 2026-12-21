# Code Review Report — PR !4024

## 1. 概要

| 项 | 值 |
|----|-----|
| 仓库 | openharmony/ability_form_fwk |
| PR | [!4024](https://gitcode.com/openharmony/ability_form_fwk/pull/4024) |
| 分支 | 1217_errorcode → master |
| 变更文件 | 2 |
| 净变更 | +13 insertions, -11 deletions |
| 深度模式 | 是（≤10 文件, ≤2000 行） |
| 风险定级 | 🟢 可合入排期修复 |
| 综合评分 | **95/100** |

## 2. 变更清单

| 文件 | 类型 | 变更概述 |
|------|------|---------|
| `frameworks/js/napi/form_edit_extension_context/js_form_edit_extension_context.cpp` | 修改 | 2 处 401 错误消息常量改为 `"Parameter error. "` 开头 |
| `interfaces/kits/native/src/form_errors.cpp` | 修改 | 5 处 201 detailMsg 格式化 + 1 处拼写修正 + 2 处默认消息对齐 + 行长度拆分 |

## 3. 严重度统计

| 等级 | 数量 |
|------|------|
| S0 🔴 致命 | 0 |
| S1 🟠 严重 | 0 |
| S2 🟡 中等 | 0 |
| S3 🟢 轻微 | 2 |

## 4. 发现列表

### [S3-1] form_errors.cpp:74 — 消息末尾标点不一致

**文件**: `interfaces/kits/native/src/form_errors.cpp:44`
**维度**: 规范（可读性）

**问题**: 5 处 201 detailMsg 修改后均去掉了末尾句号（如 `"ohos.permission.REQUIRE_FORM or ohos.permission.INTERACT_ACROSS_LOCAL_ACCOUNTS"` 无句号），而同文件中 401 detailMsg（如 `"Parameter error. The formId is invalid."`）保留句号。同一 `FORM_ERROR_CODES` 表内末尾标点风格不一致。

**证据**:
```cpp
// 201 detailMsg — 无句号 (line 43-44):
"Permission verification failed: operate form, missing Permission: "
"ohos.permission.REQUIRE_FORM or ohos.permission.INTERACT_ACROSS_LOCAL_ACCOUNTS"

// 401 detailMsg — 有句号 (line 66):
{ ERR_FORM_EXTERNAL_PARAM_INVALID, "Parameter error. The formId is invalid." }
```

**建议**: 统一风格，建议保留末尾句号或统一去除。

### [S3-2] js_form_edit_extension_context.cpp:37 — 错误消息风格不一致

**文件**: `frameworks/js/napi/form_edit_extension_context/js_form_edit_extension_context.cpp:37,42`
**维度**: 规范（可读性）

**问题**: 两条 401 消息采用了不同风格：
- `ERR_MSG_PARAMS_ERROR` 完全重写为 `"Parameter error. The parameter count is incorrect."`（原消息 `"Params error"` 被替换）
- `ERR_MSG_PARSE_WANT_FAILED` 仅在原消息前加前缀 `"Parameter error. Parse param want failed, want must be Want"`（原消息保留）

同一文件内两处修改策略不一致。

**证据**:
```cpp
// line 37 — 完全重写:
constexpr const char *ERR_MSG_PARAMS_ERROR = "Parameter error. The parameter count is incorrect.";
// line 42 — 仅加前缀:
constexpr const char *ERR_MSG_PARSE_WANT_FAILED = "Parameter error. Parse param want failed, want must be Want";
```

**建议**: 无功能影响，可接受。若追求一致性，可统一为"仅加前缀"或"完全重写"策略。

## 5. 评分明细

| 维度 | 权重 | 得分 | 说明 |
|------|------|------|------|
| 性能 | 20% | 100 | 无性能影响（纯字符串常量修改） |
| 稳定性 | 25% | 100 | 无控制流/内存/并发变更 |
| 安全 | 20% | 100 | 无安全风险引入 |
| 内存劣化 | 10% | 100 | 无二进制/RAM 影响 |
| 代码坏味道 | 15% | 90 | 消息风格不一致（S3-1, S3-2） |
| 规范 | 10% | 95 | 符合 CLAUDE.md 错误码规范，行长度合规 |
| **总计** | 100% | **95** | |

## 6. 上下文洞察

### 调用链追溯

**`ERR_MSG_PARAMS_ERROR` / `ERR_MSG_PARSE_WANT_FAILED` 使用路径**:
```
OnStartSecondPage (line 122, 136) → ThrowError(env, 401, ERR_MSG_*)
OnStartUIAbility (line 173, 179) → ThrowError(env, 401, ERR_MSG_*)
```
ThrowError 为同步抛错，消息直接传入 JS Error 对象，不经过查表。消息修改不影响错误码（401 不变），仅影响 JS 侧 `error.message` 内容。✅ 无副作用。

**`FORM_ERROR_CODES` detailMsg 使用路径**:
```
FormErrors::QueryExternalErrorMessage(internalCode, externalCode)  // line 491-498
  → 若 detailMsg 非空 → 返回 detailMsg（覆盖默认消息）
  → 若 detailMsg 为空 → 回退 GetErrorMsgByExternalErrorCode(externalCode)
```
detailMsg 修改影响 System B 路径（formAgent / formObserver 的 `CreateErrorByInternalErrorCode` 调用链）。错误码（201）不变，仅消息内容变更。✅ 无副作用。

**`EXTERNAL_ERR_RELATED_MSG` 默认消息使用路径**:
```
GetErrorMsgByExternalErrorCode(externalCode)  // line 506-514
  → 查 EXTERNAL_ERR_RELATED_MSG → 返回对应消息
  → 找不到 → 回退 ERR_FORM_EXTERNAL_FUNCTIONAL_ERROR 的消息
```
201 默认消息从 `"Permissions denied."` → `"Permission verification failed. The application does not have the permission required to call the API."`，影响所有无 detailMsg 的 201 回退路径。✅ 与 SDK 声明一致。

### CLAUDE.md 规范符合性

| 规范项 | 符合 |
|--------|------|
| 401 detailMsg 以 `"Parameter error. "` 开头 | ✅ |
| 行长度 ≤120 字符 | ✅（已拆分） |
| 消息内容与 SDK d.ts 声明对齐 | ✅ |
| 801 默认消息语法正确 | ✅（`"because due to"` → `"because of"`） |
| 拼写正确 | ✅（`"a array"` → `"an array"`） |

## 7. S0/S1 速览

无 S0/S1 问题。

## 8. 下一步建议

1. **可合入** — 本次变更为纯字符串常量修改，无功能/控制流/内存变更，风险极低。
2. S3 问题为风格一致性问题，可排期修复或忽略。
3. 不需要补单测（错误消息内容变更不影响逻辑分支覆盖）。
4. 后续可考虑统一 `FORM_ERROR_CODES` 表内所有 detailMsg 的末尾标点风格。

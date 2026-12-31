# 卡片框架公共层 (frameworks/common) 说明文档

## 概述

frameworks/common 是 napi/ani 两个绑定层共享的 **VM 无关核心库**，分两部分构建：`include/` 下的模板与属性表由消费者自行实例化，经仅头文件分组 `form_common_headers` 获取 include 路径；`src/` 下需要编译的两个 `.cpp` 由动态库 `form_binding_common`（产物 `libform_binding_common.z.so`）承载，只有直接调用 `FormErrorCatalog` / `FormParamValidator` 的目标才链接它。新库登记在根 `BUILD.gn` 的 `fms_innerkits_target` 分组，未登记到 `bundle.json` 的 `inner_kits`。本目录代码**不得引用任何 VM 头文件**（napi_*/ani_*），VM 相关实现全部位于两侧绑定层。

提供四类能力：

1. **属性表驱动的跨 VM 序列化框架**（form_value_marshaller.h + 各 `*_fields.h` 属性表）
2. **异步回调分发骨架**（form_async_callback.h，配套 napi/ani 侧 EnvAdapter）
3. **入口方法模板**（form_entry_template.h，配套 napi/ani 侧 entry hook）
4. **错误码目录与参数校验器**（form_error_catalog / form_param_validator）

## 目录结构

```
frameworks/common/
├── AGENTS.md                          # 本文档
├── BUILD.gn                           # form_common_headers 仅头文件分组 + ohos_shared_library("form_binding_common")
├── libform_binding_common.map         # 版本脚本：只导出 FormErrorCatalog / FormParamValidator 的 5 个方法
├── include/
│   ├── form_async_callback.h          # FormCallbackClient 异步回调分发骨架模板
│   ├── form_entry_template.h          # 入口方法模板：EntryPolicy / MethodSpec / EntryOutcome
│   ├── form_error_catalog.h           # 错误码目录接口
│   ├── form_info_fields.h             # FormInfo 属性表 + 复杂字段 hook
│   ├── form_instance_fields.h         # FormInstance 属性表 + 枚举 hook
│   ├── form_param_validator.h         # 无状态参数校验器接口
│   ├── form_value_marshaller.h        # 属性表驱动序列化框架（核心）
│   ├── rect_fields.h                  # Rect 属性表
│   └── running_form_info_fields.h     # RunningFormInfo 属性表（NAPI/ANI 共用一张）
└── src/
    ├── form_error_catalog.cpp         # 冻结的错误映射表实现
    └── form_param_validator.cpp       # 校验器实现
```

## 各文件功能

### form_value_marshaller.h — 序列化框架核心

属性表驱动的 marshalling 框架，一份字段表同时服务 napi/ani 两侧：

- **FieldKind** — 字段类型判别器（STRING / INT32 / INT64_STR / BOOL_BOXED / ARRAY_* / OBJECT / ENUM_REF 等），每种映射到一个 `Writer::Set*` 方法
- **WriterSide** — 标识当前 Marshall 调用所属绑定层（NAPI/ANI），驱动 side-only 字段跳过
- **Writer** — VM 无关值写入抽象接口；具体实现位于 napi/ani 绑定模块
- **FieldSpec** — 单个表条目：成员指针（值类型）或 hook（嵌套对象/枚举），可选 aniOnly/napiOnly 标志
- **FormValueMarshaller::Marshall** — 遍历属性表，跳过 side-incompatible 条目；分发为 hook-first（有 hook 的条目无视 kind 直接委托）

完整使用示例见 form_instance_fields.h。

### form_async_callback.h — 异步回调分发骨架

`FormCallbackClient<EnvAdapter>` 模板：统一 weak-ptr 生命周期保护、env 判空、handle scope 管理与主线程分发。

- **EnvAdapter 契约**（duck-typed 模板参数，无虚基类）：`GetEnv` / `PostToMain` / `bool EnterScope` / `ExitScope`；`EnterScope` 返回 false 表示 scope 未打开，骨架据此丢弃回调且不再调 `ExitScope`（避免在无 scope 下创建 JS 对象）；`DeleteRef` / `ReleaseGlobalRef` 仅 ANI 适配器提供（NAPI 侧 ref 直接经 napi API 管理）
- 骨架**不持有回调 ref**：需要持久 ref 的子类自行创建并在自己的析构中释放（ANI 侧统一转发到 `AniEnvAdapter::ReleaseGlobalRef`，由它按线程释放）；task-only 子类可忽略
- 子类契约：必须经 `std::make_shared` 构造（weak_from_this 依赖）；业务经 `PostTask(Task&&)` lambda 承载，`InvokeCallback()` 有默认实现（打错误日志），当前 14 个生产子类均不覆写；VM 类型检查留在绑定层

### form_entry_template.h — 入口方法模板

入口（entry point）方法的步骤契约与共享产物：

- **EntryPolicy** — 线程放置策略（冻结）：`ASYNC_WORKER`（worker 线程执行）/ `ASYNC_INLINE`（JS 线程 complete 回调内联执行）；`MethodSpec::policy` 为声明式设计记录（运行时零读取，属设计决策保留，勿再按死代码清除）
- **MethodSpec** — 入口描述符（每个入口一个静态实例）；`scheduleTag` 原样传给 NapiAsyncTask 用于 DFX 追踪（字节一致）
- **EntryOutcome** — 服务调用结果载体（非模板结构体，仅含 `int32_t errCode`）；`MakeSharedEntry` 打包为（共享槽位, execute lambda）供 worker→JS 交接
- **Step contract** — argc 检查、参数解析、VM 类型检查留在 side file（需要 VM 类型内省）；hook 负责服务调用放置、错误尾部、结果构建；hook 不打日志、不检查 argc

### form_error_catalog.h / .cpp — 错误码目录

- `MapInternalToExternal` — 内部错误码 → 遗留短外部码（43 项，fallback ERR_COMMON）
- `GetLegacyErrorMsg` — 遗留码 → 可读消息（24 项，fallback "internal error"）
- `CreateTypeErrorMessage` — 参数类型错误消息（与遗留 CreateParamTypeErrorMessage 字节一致）
- **两张映射表 FROZEN——禁止改动**，与 AbilityRuntime 侧副本字节一致；单测（form_common_test）对 43 条映射与 24 条消息逐条断言。表长由同文件的两条 `static_assert` 与计数常量 `INTERNAL_TO_EXTERNAL_ENTRIES` / `LEGACY_CODE_MSG_ENTRIES` 绑定（常量仅在 `.cpp` 内可见，不对外暴露）。注意：断言两侧均使用 `ERR_*` 符号常量，**短码数值本身（1、2、4~20、30、31、36、37）无单测保护**

### form_param_validator.h / .cpp — 参数校验器

无状态校验器，napi/ani 绑定层共用：

| 方法 | 语义 |
|---|---|
| `ParseFormId` | 遗留 parity 解析：与 napi/ani ConvertStringToInt64 行为一致（空串→true/0） |
| `CheckArraySize` | 数组大小 ≤ MAX_FORM_IDS_SIZE (1024) |

### 属性表文件（*_fields.h）

| 文件 | 内容 |
|---|---|
| form_info_fields.h | FormInfo 38 字段（4 个 napiOnly）；customizeData / previewImages 等 out-of-line hook |
| form_instance_fields.h | FormInstance 10 字段；枚举 hook（NAPI 出 int32，ANI 出 enum ref） |
| rect_fields.h | Rect 4 字段（双侧 DOUBLE） |
| running_form_info_fields.h | RunningFormInfo 12 字段，NAPI/ANI 共用一张表 `RUNNING_FORM_INFO_FIELDS`，枚举作 int32；键顺序取 NAPI 侧顺序，对 JS 可见（`Object.keys` / `JSON.stringify`），调整需按行为变更评审 |

### BUILD.gn

两个 target：

- `group("form_common_headers")` — 只传递 `form_common_config` 的 include 路径，不产生链接依赖；仅使用模板 / 属性表的目标依赖它（多一个共享库依赖就多一条 DT_NEEDED）。
- `ohos_shared_library("form_binding_common")` — 编译 `src/` 下两个 `.cpp`，产物 `libform_binding_common.z.so`（`services/common` 已有 `libform_common.z.so`，故不同名）。CFI 全开（cfi / cfi_cross_dso / cfi_no_nvcall / cfi_vcall_icall_only），外部依赖仅 `c_utils:utils` 与 `hilog:libhilog`。

`form_common_config` 的 `visibility = [ ":*" ]` 遵循仓库惯例：只允许本文件内两个 target 引用，再经它们的 `public_configs` 传给消费者。

**链接规则**：`libform_binding_common.map` 只导出 `FormErrorCatalog` 的 3 个方法与 `FormParamValidator` 的 2 个方法，其余符号保持 local；`formutil_napi` 等消费方不会转导出这些符号，所以直接调用它们的目标必须自己 `deps` 该动态库（当前 6 个，清单见设计文档 §4.5.8），新增调用点时同步补依赖。构建系统的 CFI 配置会另外附加 `cfi.versionscript`，`__cfi_check` 等 CFI 符号不受本脚本 `local: *` 影响（自带 `local: *` 脚本的 `libfms.z.so` 实测导出 `__cfi_check`）。

## 配套文件（位于本目录之外）

| 文件 | 角色 |
|---|---|
| frameworks/ets/ani/utils/include/ani_env_adapter.h | ANI 侧 EnvAdapter（GetEnv 每次从 ani_vm 现取） |
| frameworks/ets/ani/utils/include/ani_entry_hook.h | ANI 侧 entry hook（范式 C1/C2，VM 线程内联） |
| frameworks/js/napi/formUtil/napi_env_adapter.h | NAPI 侧 EnvAdapter |
| frameworks/js/napi/formUtilInternal/napi_entry_hook.h | NAPI 侧 entry hook（范式 A/B；内部头，不随公开 include 目录导出） |
| test/unittest/form_common_test/ | 本目录单测；为 out-of-line hook 提供链接桩 |

## 关键约束（修改前必读）

1. **FROZEN 表**：form_error_catalog.cpp 两张映射表禁止编辑。
2. **out-of-line hook 定义位置**：form_info_fields.h 声明的 hook 实体定义在 napi/ani 两侧绑定 .cpp 中，本目录与测试二进制均不包含实现（测试用 no-op 桩）
3. **VM 线程约束**：EnterScope/ExitScope 及一切 VM 操作必须在 VM 线程执行；骨架通过 PostToMain 保证
4. **VM 无关性**：本目录禁止引入 napi/ani 头文件
5. **新增编译产物**：遵循根目录 AGENTS.md 的 CFI 配置要求

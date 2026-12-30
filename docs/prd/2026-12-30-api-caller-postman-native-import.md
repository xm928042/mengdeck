# API 调用原生导入 Postman 集合 产品需求文档（PRD）

> **功能标识**：`api-caller-postman-native-import`  
> **创建日期**：`2026-12-30`  
> **状态**：`已锁版`  
> **涉及仓库**：`mengdeck`  
> **关联架构章节**：[simmock-architecture.md](file:///Users/zhouxiongwang/Documents/SimMock-Workspace/docs/architecture/simmock-architecture.md)

---

## 1. 背景与问题定义

- **要解决的真实痛点**：当前 MengDeck 的 Postman 集合导入存在三处阻塞问题：
  1. 「API 调用」侧边栏（`RequestCollectionSidebar.vue`）缺少导入入口，用户只能在 Mock 路由栏、菜单栏或命令面板间绕行；
  2. 导入弹窗（`ImportExportModal.vue`）强制依赖 `workspace.activeWorkspaceId`，未打开 Mock 项目时无法导入个人 API 请求集合；
  3. 仅导入为 API 请求时，链路仍先将 Postman 解析为 Mock 契约 `ApiSpec`，再经 `copyFromMockApis()` 映射为 `SavedRequestSpec`，导致原始外部域名、查询/路径参数、请求头、鉴权、multipart/urlencoded/binary 请求体和变量占位信息丢失。
- **目标用户与使用场景**：接口研发与测试工程师在未创建或无需打开 Mock 项目的场景下，直接将 Postman Collection JSON 导入个人 API 请求集合并立即调试。
- **核心价值与成功指标**：一步从 API 侧边栏发起导入；零 Mock 项目依赖；原始外部 URL、嵌套目录树、请求参数/头/鉴权/请求体无损直导；明文密钥 100% 脱敏且 `pm.*` 脚本完整输出替代建议。

---

## 2. 目标与非目标（Scope & Non-Goals）

### 2.1 本期目标（Goals）
- 在 `RequestCollectionSidebar.vue` 的 `+` 新建菜单和空态操作区补充「导入集合 / Postman」入口，默认锁定目标为「仅导入为 API 请求集合」。
- 解除 `ImportExportModal.vue` 中「仅导入为 API 请求集合」对 Mock 项目的强依赖，无 Mock 项目时可直接解析、预览并保存至 `requests/`。
- 在 `mengdeck/src-tauri` 新增原生 `Postman Collection → SavedRequestSpec` 直导引擎及 Tauri IPC 命令 `personal_request_import_postman`，完整保留外部 URL、目录层级、`params`、`path_params`、`headers`、`auth`（含集合/目录继承）、`body_mode`/`body_text`/`multipart_fields`/`binary_file_path`、GraphQL 字段与描述；将 `{{var}}` 转为 `${vars.var}`。
- 严格执行零 JS 沙箱红线（上报 `pm.*` 跳过报告与原生替代建议）与零 Secret 泄露红线（自动将明文敏感值替换为 `${vars.*}` 并生成告警诊断）。
- 当导入目标为「同时导入为 Mock 路由与 API 请求集合」且输入为 Postman 集合时，Mock 侧沿用 `workspace_import_content`，API 调用侧走原生直导。

### 2.2 明确非目标（Non-Goals）
- 本期不修改 `simmock-core` 或 `simmock-server` 契约与代码。
- 本期不执行或转译 Postman `pm.*` JavaScript 脚本，也不引入 JS 引擎。
- 本期不导入 Postman Environment 文件（仍由环境管理功能负责）或 JMeter `.jmx` 文件。
- 本期不对 `curl` / `har` / `openapi` 额外新建独立的个人直导引擎（无 Mock 项目时仍可通过弹窗提示或后续演进扩展）。

---

## 3. 核心用户故事与端到端流程

### 3.1 用户故事
- 作为接口开发者，我希望直接从「API 调用」侧边栏点击「导入集合」，无需先打开 Mock 项目即可将 Postman Collection 导入个人请求集合，并完整保留外部域名、目录结构、参数、请求头、鉴权与请求体，以便导入后立即调试。

### 3.2 端到端业务流程与状态机

```mermaid
flowchart TD
    A["API 侧边栏 + 菜单 / 空态 / ⌘K"] --> B["打开 ImportExportModal（预设 requests_only）"]
    B --> C["粘贴或选择 Postman Collection JSON"]
    C --> D{"目标模式"}
    D -->|"仅 API 请求 + Postman"| E["调用 personal_request_import_postman"]
    D -->|"同时导入 Mock + API"| F["并行调用 workspace_import_content + personal_request_import_postman"]
    D -->|"仅 Mock / 其他格式"| G["调用 workspace_import_content"]
    E --> H["预览请求/目录/跳过脚本/脱敏诊断"]
    F --> H
    G --> H
    H -->|"确认合并"| I["requests.importSavedRequests 去重写入 + saveRequests 落盘"]
    I --> J["成功通知并关闭弹窗"]
```

---

## 4. 详细功能需求规格（Functional Requirements）

| 编号 | 需求模块 | 详细规则（前置条件、输入、处理逻辑、输出与默认行为） |
| :--- | :--- | :--- |
| `FR-01` | 侧边栏入口 | `RequestCollectionSidebar.vue` 的 `+` 菜单底部及空态操作区增加「导入集合」按钮，点击后调用 `workbench.setImportExportModalOpen(true, { targetMode: 'requests_only' })`。 |
| `FR-02` | 无工作区解锁 | `ImportExportModal.vue` 将「导入目标」选择器前置到「解析预览」之前；未打开 Mock 项目时禁用 `mock_only`/`both`，但 `requests_only` 始终可用且仅显示信息提示 `noWorkspaceMockHint`。 |
| `FR-03` | 原生 Postman 直导 | 新增 Rust `parse_postman_collection_to_requests()` 与 IPC `personal_request_import_postman`，递归遍历嵌套 `item[]`，将 `directory_path` 规范化为无前导 `/` 的相对路径并保留空目录。 |
| `FR-04` | URL / 参数 / 鉴权 / 请求体 | 保留完整外部 URL（不含重复查询串时写入 `params`，`url.variable` 写入 `path_params`）；支持 `bearer`/`basic`/`apikey`/`noauth` 的集合→目录→请求三级继承；支持 `raw`（`json`/`xml`/`html`/`javascript`/`text`）、`urlencoded`、`formdata`（文本/文件）、`file`、`graphql`。 |
| `FR-05` | 变量与去重 | 将 `{{key}}` 转换为 `${vars.key}`；对 `{{$dynamic}}` 输出 `info` 诊断；合并到前端 `requests.importSavedRequests()` 时按 `(directory_path, protocol, method, url, name)` 跳过完全重复项，并为新增项生成唯一 ID。 |
| `FR-06` | 脱敏与零 JS 报告 | 敏感请求头、鉴权凭据与 `smp_` 令牌明文自动替换为 `${vars.*}` 并生成 `import.secret_scrubbed` 告警；集合/目录/请求级 `prerequest`/`test` 脚本汇总写入 `skipped_scripts`。 |

### 4.1 桌面端交互规格（`mengdeck`，类 Postman 布局）
- **入口位置**：左侧「API 调用」集合栏 `+` 菜单分隔线下方（`sidebar-import-collection-btn`）、空集合状态操作区（`sidebar-empty-import-btn`），以及已有菜单栏 `文件 → 导入 / 导出…` 与命令面板。
- **默认行为**：从 API 调用模块或无 Mock 项目状态打开弹窗时，默认选中 `requests_only`；预览区展示 `API 请求 / 目录 / 跳过脚本 / 诊断信息` 统计卡，并提示明文密钥自动脱敏与保留原始字段。
- **落盘文件**：沿用个人域 `<storage_root>/requests/<dir>/<slug>.req.json` 与 `requests/collection.json`，不依赖任何 Mock 项目目录。

### 4.2 服务端与团队协作规格（`simmock-server`）
- 本期不涉及服务端改动；导入后的个人请求继续通过现有个人空间同步机制与服务端协同。

### 4.3 CLI 行为规格（`simmock-cli`，若涉及）
- 本期不涉及 CLI 变更。

---

## 5. 协议、数据契约与三仓职责分工

### 5.1 上游共享内核（`simmock-core`）
- 仅只读复用 `simmock_protocol` 既有导出的 `ImportDiagnostic`、`ImportWarningSeverity`、`SkippedScriptReport`、`is_secret_variable_name`、`unsupported_jmx_error`、`ProtocolKind`，不修改 `simmock-core`。

### 5.2 桌面端宿主与存储（`mengdeck`）
- **Rust 新增**：`src-tauri/src/postman_request_import.rs`，定义 `PersonalRequestImportReport` 与 `parse_postman_collection_to_requests()`；经 `host_runtime.rs` 与 `commands.rs` 暴露 `personal_request_import_postman`。
- **前端新增/更新**：`src/types/host.ts` 新增 `PersonalRequestImportReport`；`src/services/hostClient.ts` 增加 IPC 包装与浏览器演示模式回退解析；`src/stores/workbench.ts` 增加 `importExportDefaultTarget`；`src/stores/requests.ts` 增加 `importSavedRequests()`；更新 `RequestCollectionSidebar.vue`、`ImportExportModal.vue` 及中英 i18n。
- **存储与钥匙串**：纯文本目录结构不变；无新增 SQLite 表；导入过程中严禁向磁盘写入明文密钥或 `smp_` 令牌。

### 5.3 服务端存储与接口（`simmock-server`）
- 无改动。

---

## 6. 边界条件、异常处理与错误文案

| 场景类别 | 具体边界用例 | 预期系统行为与双语提示规范（无 500 逃逸） |
| :--- | :--- | :--- |
| **空值 / 非法输入** | 空串、非 JSON、缺 `info`/`item`、JMeter `.jmx` | 返回结构化双语 `DesktopHostError`（`protocol.empty_input` / `protocol.invalid_json` / `protocol.invalid_postman_collection` / JMX 不支持提示） |
| **密钥 / Token 泄露** | `Authorization: Bearer raw-secret`、`X-Api-Key`、`basic.password`、正文含 `smp_xxx` | 自动脱敏为 `${vars.*}` 并写入 `import.secret_scrubbed` 告警，确保后续 `saveRequests()` 落盘校验通过 |
| **JS 脚本 / 动态变量** | `prerequest`/`test` 脚本、`{{$guid}}` 等 | 不执行脚本，原样存入 `skipped_scripts` 并给出原生步骤替代建议；动态变量输出 `info` 诊断 |
| **未打开 Mock 项目** | `workspace.activeWorkspaceId === null` | 允许选择 `requests_only` 并完成解析、预览和落盘；阻止 `mock_only`/`both`/导出并提示需先打开工作区 |
| **重复导入** | 同一集合再次导入 | 按 `(directory_path, protocol, method, url, name)` 跳过重复项并反馈跳过数量 |

---

## 7. 安全、权限与性能约束

- **Secret 零泄露**：所有导入产生的 `SavedRequestSpec` 禁止包含明文密钥、`Authorization` 原始值或 `smp_` 令牌；脱敏规则同时在 Rust 宿主与前端演示回退实现中保持一致。
- **权限与 RBAC 矩阵**：纯桌面本地个人域操作，无服务端 RBAC 变更。
- **出站与防自循环安全**：仅做离线文本解析，不发起任何网络请求。
- **性能与资源护栏**：保持 `10 MB` 单文件导入上限；Rust 解析在 `tokio::task::spawn_blocking` 中执行，避免阻塞异步运行时与 UI 线程。

---

## 8. 验收标准与测试矩阵（Acceptance Criteria & Test Matrix）

- **风险定档**：`T2`（涉及凭据脱敏与安全红线、跨前后端 IPC 契约）。
- **Golden Tests 增量用例**：本期未改动 `simmock-core` 契约与算法，无需新增 Golden Test，既有 Golden 断言保持不变。
- **端到端验收清单**：
  - [ ] Rust 单元测试覆盖嵌套目录、外部 URL、`{{var}}` 转换、查询/路径参数、鉴权继承、敏感头/凭据/`smp_` 脱敏、全部请求体模式、GraphQL、`pm.*` 跳过报告与非法输入错误
  - [ ] 前端单元测试覆盖 `hostClient.personalRequestImportPostman()`、`requests.importSavedRequests()` 字段无损保留与去重，以及侧边栏/弹窗接线不变式
  - [ ] 全量 `cargo check --all-targets`、`cargo test postman_request_import`、`npm test` 与 `npm run build` 退出码均为 `0`

---

## 9. 依赖、风险与拓扑交付计划

- **拓扑交付顺序**：本期仅涉及 `mengdeck` 单仓（只读复用 `simmock-core` 既有公开类型/函数），按「PRD → Rust 原生解析器与 IPC → 前端 Store/UI/i18n → 双端测试验证」顺序交付。
- **已知风险与缓解措施**：
  - 若 Postman 文件包含非标准 URL 对象或缺失 `raw` 字段，回退由 `protocol`/`host`/`port`/`path` 拼装；
  - 若 `both` 模式同时解析 Mock 与个人请求，保留 Mock 契约统计的同时，API 请求侧独立使用原生 `SavedRequestSpec` 报告以防信息丢失。
- **待决问题（Open Questions）**：无。

---

## 10. 修订记录：拆分「导入集合 / 导出集合」、目录/单接口右键导出与弹窗固定尺寸

- **修订日期**：`2026-12-30`
- **入口文案与弹窗尺寸**：API 调用侧栏 `+` 菜单拆分为 **`导入集合`**（`sidebar-import-collection-btn`）与 **`导出集合`**（`sidebar-export-collection-btn`），空态按钮为 **`导入集合`**（不含 `Postman` 字样与省略号），图标分别使用 `<ArrowDownToLine>` / `<ArrowUpFromLine>`；`ImportExportModal.vue` 固定为 `width: min(740px, calc(100vw - 48px))`、`height: min(640px, calc(100vh - 64px))`，内部输入区与预览区弹性伸展，消除切换 Tab 与生成预览时的跳动。
- **目录与单接口右键操作（`RequestCollectionSidebar.vue`）**：
  - 具名目录、子目录及 `根目录请求` 的右键 / `...` 菜单增加 **`导入到此目录`**（`dir-menu-import-btn`）与 **`导出目录`**（`dir-menu-export-btn`）；
  - 单个接口的右键 / `...` 菜单增加 **`导出接口`**（`req-menu-export-btn`）。
- **目标目录导入规则**：
  - 右键具名目录/子目录点击「导入到此目录」时，打开弹窗 `import` Tab 并预设 `requests_only` 与 `importTargetDir = dirPath`；弹窗显示目标目录提示条并支持一键改回根目录；
  - 合并时对所有导入的目录与请求路径统一拼装 `importTargetDir/` 前缀（`根目录请求` 对应空前缀 `""`），重复检测按拼装后的完整路径执行。
- **API 请求原生导出规则（`ImportExportModal.vue` + `requestCollectionExport.ts`）**：
  - 支持免 Mock 项目直接导出 `all_requests`、`root_requests`、`directory`（递归包含子树并剥离父目录前缀、保留空子目录）、`single_request`（单条请求置 `directory_path = ""`）；
  - 支持三种导出格式：**Postman Collection JSON**（schema 固定为 `latest/collection.json`，`${vars.*}` 自动转为 `{{*}}`）、**MengDeck 请求集合 JSON**（`format: "mengdeck-requests"`，支持 5 协议与断言无损往返导入）、**cURL / CLI**（按协议复用 `generateCodeSnippet`：HTTP/GraphQL → `curl`，WebSocket → `websocat`，gRPC → `grpcurl`）；
  - **零 Secret 泄露红线**：所有导出路径均对深拷贝对象执行自动脱敏（覆盖 `auth`、`headers`、`grpc_metadata`、`params`、`path_params`、`multipart_fields` 文本与 `body_text` 中明文高危令牌），导出内容严禁出现明文密钥且提示用户已自动脱敏。

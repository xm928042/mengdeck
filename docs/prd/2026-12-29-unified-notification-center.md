# 统一信息中心与右下角可交互 Toast 产品需求文档（PRD）

> **功能标识**：`unified-notification-center`  
> **创建日期**：`2026-12-29`  
> **状态**：`已锁版`  
> **涉及仓库**：`mengdeck`  
> **关联架构章节**：[simmock-architecture.md](file:///Users/zhouxiongwang/Documents/SimMock-Workspace/docs/architecture/simmock-architecture.md)

---

## 1. 背景与问题定义

- **要解决的真实痛点**：
  1. 顶部解析异常横幅（`App.vue` `.parse-error-banner`）与底部状态栏按钮（`StatusBar.vue`）内容完全重复，侵占垂直编辑空间；
  2. 抓包工作台顶部最多可同时堆叠 5 条横幅（残留崩溃代理、上游不可达、TUN 接管、系统代理未开、HTTP 明文），严重挤压流量列表可视区域；
  3. 全端存在 5 套相互独立的局部 Toast 实现（`undoHistory.ts`、`capture.ts`、`ApiWorkbenchPane.vue`、`MockProjectListView.vue`、`MockServiceWorkbenchPane.vue`），以及 `TopWorkbenchBar.vue` 的内嵌浮层报错，阅后即焚、无法回溯查看历史错误；
  4. `parseErrorScope.ts` 仅按当前 Tab 模块展示解析异常，切到首页、抓包或同步页后异常入口直接消失，用户无法全局感知项目健康度；
  5. `ParseErrorDrawer.vue` 仅服务于单文件解析诊断，无法统一承载日常操作回执与跨模块可执行告警。
- **目标用户与使用场景**：使用 MengDeck 进行 API 调试、本地 Mock 管理、HTTP/HTTPS 抓包与压测的开发者与测试工程师。
- **核心价值与成功指标**：
  - 顶部零冗余常驻解析异常横幅，抓包工作台释放横幅占用的垂直空间（约 120–180px）；
  - 全端操作回执与系统告警统一收口至公共「信息中心」与右下角可交互 Toast 堆栈，支持历史回溯（上限 200 条）；
  - 任意 Tab 下均可直达抓包恢复/配置动作（无需切换回抓包页才能点击）；
  - `design-tokens.test.mts`、双语对称校验与新增通知中心单测全部通过。

---

## 2. 目标与非目标（Scope & Non-Goals）

### 2.1 本期目标（Goals）
- 移除 `App.vue` 顶部解析异常横幅与居中 `.undo-toast`，统一收口至底部状态栏右下角「信息」入口（紧邻「实时流量」右侧）与右下角可交互 Toast 堆栈；
- 移除 `TrafficCaptureWorkbenchPane.vue` 内 4 条常规引导横幅与 `stale-banner`（决策 `1A`），将全部活跃告警与可执行按钮纳入信息中心「异常与告警」Tab，并在状态栏抓包项保留 `stale_proxy_snapshot` 危险高亮；
- 按状态去重弹出右下角 Toast（决策 `2A`）：活跃异常/提示仅在首次出现、状态签名变更或首次进入相关上下文时弹出一次，避免反复切 Tab 重复轰炸；
- 状态栏「信息」入口支持温和呼吸脉冲（决策 `3A`）：仅存在未读异常/告警时脉冲提示，打开信息中心「异常与告警」Tab 后停止脉冲并转为静态计数徽标，直到有新异常再次触发；
- 将 `ParseErrorDrawer.vue` 升级替换为双 Tab「信息中心」抽屉（`NotificationCenterDrawer.vue`）：**异常与告警**（活跃状态区 + 近期异常记录区）与 **普通信息**（日常 `info` / `success` 历史）；
- 全局常驻聚合展示 Mock 项目与个人请求文件解析异常（按来源分域折叠），不再因 Tab 切换隐藏；
- 抽离无 UI 依赖的 `captureActions.ts`，实现跨模块直达执行抓包操作；
- 统一迁移收口全端局部 Toast 至 `useNotificationsStore().notify(...)`，并保持既有 store 测试向后兼容。

### 2.2 明确非目标（Non-Goals）
- 不涉及 `simmock-core` 或 `simmock-server` 的任何协议、接口或存储改动；
- 不将通知历史持久化到磁盘或 SQLite（仅保留当前会话内存态 LRU 队列，上限 200 条）；
- 不改变 `SettingsModal.vue` 内联表单校验错误提示或模态框内部的即时校验反馈；
- 不引入操作系统级原生通知弹窗（OS Notification），保持应用内精密工作台一致体验；
- 不删除 `src/utils/parseErrorScope.ts` 或破坏既有 `capture.*BannerDismissed` / `undoHistory.toast` / `capture.notice` API 契约。

---

## 3. 核心用户故事与端到端流程

### 3.1 用户故事
- 作为开发者，我希望在切换任意模块时都能从右下角「信息」入口一眼看到工作区解析异常和抓包告警，并且点击即可直接执行修复动作，而不必来回切换页面或忍受顶部横幅长期霸屏。
- 作为测试工程师，我希望刚刚一闪而过的保存成功/报错/复制结果 Toast 都能自动沉淀在「信息中心」的对应 Tab 中，随时回查复制细节。
- 作为高频切 Tab 用户，我希望已提示过的同一抓包或解析状态不会在我每次切换 Tab 时重复弹窗打扰我，同时新故障产生时状态栏会有温和脉冲提醒。

### 3.2 端到端业务流程与状态机

```mermaid
flowchart TD
    A["业务事件 / 活跃状态变化"] --> B{"来源类型"}
    B -->|"一次性事件 notify()"| C["按 level 归类 Tab: error/warning -> issues, info/success -> info"]
    C --> D["写入历史队列 (LRU 200) + 推送右下角 Toast 堆栈 (上限 3)"]
    D --> E{"是否为未查看的 issues"}
    E -->|"是"| F["触发状态栏信息入口脉冲 (3A)"]
    B -->|"实时状态 syncLiveIssues()"| G["更新活跃计数 & 清理已恢复状态"]
    G --> H{"是否存在未看过的新签名"}
    H -->|"是"| F
    G --> I{"shouldToast 且未发过同签名 (2A)"}
    I -->|"是"| J["记录签名并弹出带动作按钮的右下角 Toast"]
    F --> K["用户点击状态栏信息按钮打开抽屉"]
    K --> L["定位 issues Tab -> 停止脉冲、记录已看签名、保留静态计数"]
```

---

## 4. 详细功能需求规格（Functional Requirements）

| 编号 | 需求模块 | 详细规则（前置条件、输入、处理逻辑、输出与默认行为） |
| :--- | :--- | :--- |
| `FR-01` | 统一通知 Store | 新建 `src/stores/notifications.ts`，区分 `NotificationLevel`（`info`/`success`/`warning`/`error`）、`NotificationTab`（`issues`/`info`）、`NotificationSource`（`workspace`/`api`/`mock`/`capture`/`sync`/`load`/`system`）。历史上限 `200` 条（倒序），Toast 并发上限 `3` 条，默认停留时长 `info/success = 3600ms`、`warning = 5600ms`、`error = 6800ms`（`0` 为不自动消失）。 |
| `FR-02` | 右下角 Toast 堆栈 | 新建 `ToastViewport.vue`，固定在右下角状态栏上方（`right: 12px; bottom: calc(var(--sm-statusbar-h) + 10px)`），宽度 `368px`（`max-width: calc(100vw - 24px)`），左侧 `3px` 语义色条、图标、来源微标、标题、可选详情、可选动作按钮、底部倒计时进度线；悬停暂停倒计时，移出按剩余时间恢复；点击主体打开信息中心对应 Tab。 |
| `FR-03` | 状态栏「信息」入口 | `StatusBar.vue` 移除左下角解析异常按钮，在右下角「实时流量」按钮右侧新增「信息」按钮（`data-testid="status-notifications-btn"`）。优先展示活跃+未读异常数；无异常时若有未读普通信息则显示强调色微标；脉冲状态 `pulsing === true` 时显示温和呼吸动画（遵守 `prefers-reduced-motion: reduce`）。附单一 `role="status" aria-atomic="true"` 无障碍播报节点。 |
| `FR-04` | 双 Tab 信息中心抽屉 | 新建 `NotificationCenterDrawer.vue` 取代 `ParseErrorDrawer.vue`（宽 `480px`，`Escape`/遮罩关闭）。Tab 1「异常与告警」分为「当前活跃状态」区（实时同步、恢复即消失）与「近期异常记录」区；Tab 2「普通信息」展示 `info`/`success` 历史。支持按当前 Tab「清空历史」（不影响实时活跃状态）与单条删除。 |
| `FR-05` | 活跃解析异常全局聚合 | 信息中心同时聚合 `workspace.parseErrors`（Mock 项目）与 `requests.parseErrors`（个人请求），按域分组为可折叠卡片，不因 Tab 切换隐藏。保留「重新扫描」、未保存草稿二次确认与 `reloadError` 错误提示。 |
| `FR-06` | 抓包活跃提示与跨模块动作 | 抽离 `src/utils/captureActions.ts`；将 `stale_proxy_snapshot`、`upstream_proxy_error`、`sys_proxy_override_interface`、`sysProxyOff`、`httpOnly` 收纳进信息中心「当前活跃状态」区，卡片完整保留功能按钮（切直连、重新探测、代理设置、开启系统代理、启动抓包浏览器、启动抓包终端、复制终端命令、证书引导、重新检测、恢复/忽略残留）及「本轮忽略」（复用 `capture.dismiss*Banner()`）。 |
| `FR-07` | 外部磁盘冲突卡片 | `workspace.externalChangeConflict` 除既有顶部确认能力外，同步纳入活跃状态清单，展示冲突文件列表与「重新加载磁盘」/「保留当前草稿」动作按钮，并在状态变化时触发提醒。 |
| `FR-08` | 旧 Toast 收口与兼容 | `undoHistory.showUndoToast` 与 `capture.setNotice` 保留原有 ref/签名以兼容单测，内部转发 `notifications.notify(...)`；移除 `App.vue` 顶部 `.parse-error-banner` 与 `.undo-toast`、`TrafficCaptureWorkbenchPane.vue` 顶部 `.stale-banner`/`.guide-banner` 与 `.cap-toast`、`ApiWorkbenchPane.vue` `.quick-toast-bar`、`MockProjectListView.vue` / `MockServiceWorkbenchPane.vue` 局部 toast 及 `TopWorkbenchBar.vue` `.bar-error-toast`。 |
| `FR-09` | 双语对称 | `zh-CN.ts` 与 `en-US.ts` 对称新增 `notifications.*` 命名空间，保留既有 `parseErrors.*` 命名空间。 |
| `FR-10` | 可撤销操作免二次弹窗 + 撤销按钮 | 移除 `RequestCollectionSidebar.vue` 中 4 处原生支持 `Ctrl+Z`/`⌘Z` 撤销的二次确认弹窗（删除单请求、删除目录/未分组请求、删除单条调试历史、清空全部调试历史）；所有不可撤销破坏操作弹窗保持不变。新增 `src/utils/undoNotifications.ts`，为树删除、历史删除/清空、Tab 离散清空、抓包删除/清空/批量颜色标记统一弹出带「撤销」按钮的可交互通知（`5500ms`），点击时执行 **Exact-Entry / Revision Guard** 校验并立即消费按钮（`consumeAction`），若已撤销或被新操作覆盖则提示 `notifications.undoUnavailable`，严禁误撤其他操作。 |
| `FR-11` | 全端提示与错误横幅全面收口 | 扩展 `NotificationSource` 支持 `bank` / `scenarios`。全面迁移以下组件的请求失败报错、操作回执与冗余顶置红/绿横幅至 `notifications.notify(...)`：`ResponseInspectorPane.vue`（移除 `.response-banner` 红框，失败通知附带「启动 Mock 并重试 / 重试请求」按钮，保存/复制结果统一进消息中心）、`RequestCollectionSidebar.vue`、`AuthEditor.vue`、`ProtocolBodyEditor.vue`、`RequestSettingsEditor.vue`、`MockRulesEditor.vue`、`DataBankWorkbenchPane.vue`、`ScenarioWorkbenchPane.vue`、`LoadRunnerWorkbenchPane.vue`、`SyncWorkbenchPane.vue`（保留三路冲突交互区 `personal-sync-conflict-banner`）、`LiveTrafficDrawer.vue`、`MockProjectListView.vue`、`SettingsModal.vue`（保留 `storage.status?.notice`）、`EnvironmentManagerModal.vue`、`ImportExportModal.vue`、`AboutModal.vue`。保留输入框下方字段级即时校验红字与上下文说明面板。 |

### 4.1 桌面端交互规格（`mengdeck`，类 Postman 布局）
- **入口位置**：底部状态栏最右下角（「实时流量」按钮右侧）。
- **快捷键与键盘可用性**：抽屉支持 `Escape` 关闭，Tab 栏支持标准 `role="tablist"` / `role="tab"` / `aria-selected` 语义；按钮保留清晰 `:focus-visible` 焦点环。
- **纯文本工作区落盘关系**：无新增落盘文件，纯前端运行时状态。

### 4.2 服务端与团队协作规格（`simmock-server`）
- 本期不涉及 `simmock-server`。

### 4.3 CLI 行为规格（`simmock-cli`）
- 本期不涉及 `simmock-cli`。

---

## 5. 协议、数据契约与三仓职责分工

### 5.1 上游共享内核（`simmock-core`）
- 无改动。

### 5.2 桌面端宿主与存储（`mengdeck`）
- 纯文本工作区目录：无改动。
- SQLite (WAL)：无改动。
- OS 钥匙串：无改动。
- 前端模块分工：
  - `src/stores/notifications.ts`：统一状态源、历史队列、Toast 计时/暂停、脉冲状态机与活跃告警签名去重；
  - `src/utils/captureActions.ts`：无 UI 依赖的抓包动作执行器；
  - `src/components/notifications/ToastViewport.vue`：右下角可交互 Toast 堆栈；
  - `src/components/notifications/NotificationCenterDrawer.vue`：双 Tab 信息中心抽屉；
  - `src/stores/workbench.ts`：`parseErrorDrawerOpen` / `setParseErrorDrawerOpen` 与 `notifications.drawerOpen` 兼容桥接；
  - `src/App.vue`：挂载公共浮层与抽屉，建立活跃状态响应式同步器（`syncLiveIssues`）。

### 5.3 服务端存储与接口（`simmock-server`）
- 无改动。

---

## 6. 边界条件、异常处理与错误文案

| 场景类别 | 具体边界用例 | 预期系统行为与双语提示规范（无 500 逃逸） |
| :--- | :--- | :--- |
| **高频重复提示** | 同签名抓包提示或解析异常在用户反复切换 Tab 时重新评估 | `emittedLiveKeys[key] === signature` 时不重复弹右下角 Toast；问题恢复后清理 key，再次复发重新提醒。 |
| **Toast 并发溢出** | 短时间触发 > 3 条操作回执 | 仅同时展示最新 3 条 Toast，被挤出的条目自动清理计时器并仍保留在历史列表中。 |
| **长路径 / 长错误详情** | 解析错误含超长文件路径或底层 TCP 错误栈 | 卡片采用 `word-break: break-all` 与 `line-clamp` 防撑破，超长文本提供 `title` 完整查看。 |
| **脏草稿重扫工作区** | 存在未保存修改时点击解析异常卡片「重新扫描」 | 拦截并展示内联二次确认（「强制重新扫描」/「取消」），避免静默丢失用户编辑。 |
| **剪贴板写入失败** | 系统权限拒绝或无 clipboard API | 走 `copyTextFallback` 兜底，失败时向「异常与告警」推送结构化双语错误 Toast。 |
| **无障碍减弱动态效果** | 系统开启 `prefers-reduced-motion: reduce` | 全面禁用脉冲缩放与滑动位移过渡，保留清晰静态色点与纯 opacity 淡入淡出。 |

---

## 7. 安全、权限与性能约束

- **Secret 零泄露**：所有通知标题、详情、抓包代理提示与错误文本严禁拼接真实密钥、密码、Token 或认证头明文；仅透出安全摘要与格式化错误码。
- **权限与 RBAC 矩阵**：不涉及服务端 RBAC。
- **出站与防自循环安全**：`captureActions.ts` 仅调用既有 `capture` / `hostClient` 封装，不新增直连网络请求。
- **性能与资源护栏**：
  - 历史队列硬上限 `200` 条，Toast 并发上限 `3` 条，所有 `setTimeout` 在手动关闭/淘汰/重置时立即 `clearTimeout`；
  - 呼吸脉冲仅使用合成层 `transform + opacity`，零重排、零 `backdrop-filter: blur()`；
  - 严禁在 `.vue` `<style scoped>` 中硬编码色值（全部引用 `--sm-wb-*` / `--sm-*` token，确保 WCAG 对比度 ≥ 4.5:1）。

---

## 8. 验收标准与测试矩阵（Acceptance Criteria & Test Matrix）

- **风险定档**：`T1`（桌面前端 UI 与状态架构重构，涉及多组件收敛与状态机单测，不涉及后端协议/安全/DDL）。
- **Golden Tests 增量用例**：不涉及 `simmock-core`。
- **端到端验收清单**：
  - [ ] `scripts/notifications-store.test.mts` 覆盖分 Tab 路由、3 条 Toast 上限、200 条历史 LRU、暂停/恢复计时器、3A 脉冲状态机、2A 去重与复发重弹、旧 store 兼容桥接及 `captureActions` 无 UI 调用。
  - [ ] `npm test` 全部通过（含 `design-tokens.test.mts`、`api-draft.test.mts`、`undo-history.test.mts`、`capture-helpers-store.test.mts`、`personal-request-tree.test.mts`、`workbench-hygiene.test.mts`）。
  - [ ] `./node_modules/.bin/vue-tsc --noEmit` 0 错误。
  - [ ] `npm run build` 构建成功。

---

## 9. 依赖、风险与拓扑交付计划

- **拓扑交付顺序**：单仓 `mengdeck` 内部按「PRD → Store + Capture Actions → 样式 + Toast/抽屉组件 → StatusBar/App/旧 Toast 收口 → 双语与单测验证」顺序交付。
- **已知风险与缓解措施**：
  - 风险：现有单测依赖 `undoHistory.toast`、`capture.notice`、`capture.*BannerDismissed` 或 `parseErrorScope.ts`。缓解：保留旧状态字段与签名作为兼容层，内部桥接至 `notifications` store。
  - 风险：移除抓包页 `.guide-banner` 后部分用户首次使用找不到动作入口。缓解：首次进入/状态变化时在右下角弹出带主动作按钮的可交互 Toast，同时状态栏脉冲提示直达信息中心完整动作卡片。
- **待决问题（Open Questions）**：无（`1A`、`2A`、`3A` 均已拍板锁版）。

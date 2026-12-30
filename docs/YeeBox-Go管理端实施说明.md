# YeeBox Go 服务端 Web 管理端实施说明

本说明对应 [《YeeBox Go 穿透服务端 Web 管理端方案》](./YeeBox-Go服务端Web管理端方案.md) 的实现落地情况，涵盖新增模块、部署入口、权限安全、数据面执行、页面、验证命令与已知边界。

> 当前部署以[二次修改意见与 SQLite 实施方案](./YeeBox-Go管理端二次修改意见与SQLite实施方案.md)为准。首次安装直接初始化空库，登录后登记设备。

## 1. 交付范围总览

- **纯 Go 实现**：新增 `internal/policy`、`internal/audit`、`internal/telemetry`、`internal/admin`（内嵌 SPA `internal/admin/www`）；使用 modernc.org/sqlite，保持单一二进制。
- **命令行扩展**：`serve/check` 支持可选 `-admin-config PATH`；新增 `admin init` 与 `db-init` 和 `db-backup`。不传 `-admin-config` 时保持原有纯中继行为；托管策略文件存在时仍执行入口授权、来源封禁、维护窗口、暂停入口和到期限制。
- **托管策略**：`config.json` 新增可选 `policyFile`，与 `devices` 二选一；策略数据库固定为 `<stateDir>/data/yeebox.db`。策略快照、撤销台账和版本指针在同一事务提交。
- **数据面接入**：设备规则绑定前执行节点侧入口身份/端口/独占预约校验（不匹配按 `PORT_DENIED` 并记录详细 reason）；公网连接在入队前、队列出队、BIND/配对完成前复查入口暂停、维护窗口、节点/设备/入口封禁与入口白名单；入口删除/端口变更对已登记设备撤销监听与会话；设备/入口到期事件由管理端/CLI 定时器执行撤销，且准入引擎按当前时间拒绝过期对象。
- **管理端 HTTPS**：仅允许回环监听；`certFile/keyFile` 为独立管理证书，`clientCAFile` 为管理客户端 CA；`origin` 严格校验；`mode` 支持 `manage` 与 `readOnly`（旧内嵌配置允许只读查看）。
- **身份与会话**：PBKDF2-HMAC-SHA256（随机盐、初始 600000 次、并发上限 4）、12～128 字符密码、无默认密码；账号绑定客户端证书 SHA-256 指纹；15 分钟单次激活码；`__Host-yeebox_admin` Cookie（Secure/HttpOnly/SameSite=Strict/Path=/，空闲 30 分钟/累计 12 小时，`X-YB-Poll` 轮询不续期）；账户/证书/全局限频与锁定；`admin init` 创建首位系统管理员。
- **授权与审计**：系统管理员/设备管理员/运维员/观察员/审计员五角色，组范围隔离，越权/不可见对象返回 404；敏感查看完整来源 IP 需用途说明并审计；审计追加 JSONL 并逐条 fsync，写失败进入降级状态并拒绝新的人工配置写入（503 `AUDIT_DEGRADED`）同时触发安全告警。
- **统一变更与处置**：`/changes/preview` 60 秒预览绑定用户、内容摘要、策略版本（`If-Match`）与控制代次/凭据使用状态；`/changes/apply` 支持幂等键（24h）、原因、确认对象名/数量、5 分钟内重新验证身份；支持双人审批（`node.twoPersonApproval`，批准需另一名有权限管理员且不能是申请人，版本/代次变化后失效）；运行态动作 `/actions/preview|execute` 逐项返回结果，不把部分成功渲染为全量成功；提交后持久化前先写审计意图，运行时应用失败冻结后续写入并返回待核对操作编号。
- **备份与导出**：本地备份/版本恢复生成新版本，排除已撤销凭据、退役内部身份、过期封禁/维护窗口；网页导出脱敏（策略导出移除全部凭据槽位），导出文件仅本人 15 分钟内可下载，CSV 防公式注入。
- **监控告警**：5 秒采样、分钟/小时/日聚合、流量速率与峰值、配对尝试/失败/取消/ACL 拒绝、数据缺口标记；内置方案第 6.2 节的默认告警规则、确认/指派/静默（原因+截止）、恢复记录、站内记录与受保护 HTTPS Webhook 投递（超时、有限重试、不跟随跳转、可选 HMAC）；`/api/v1/health` 支持专用监控令牌，仅返回存活/策略加载/采样新鲜度等最小信息。
- **嵌入式 Web 页面**：`/admin/` 单页应用覆盖方案第 2.1 节的 30 余个路由（工作台、设备/组/模板、入口/规则/端口/端口池、来源策略/封禁、会话/历史/流量/限速、事件/诊断/告警/通知/维护/操作、节点/证书/变更/备份/账户/审计、个人中心），左侧 232/64px 菜单 + 56px 顶栏、明暗主题、三档响应式（≥1200、768–1199、<768）、键盘焦点与 Esc 关闭、未保存表单离页提醒、5 秒共享刷新在标签隐藏/有选中行/表单/弹窗时暂停、15 秒后标记数据过期并禁用依赖旧状态的批量操作。CSP 为 `script-src 'self'; style-src 'self'`，无内联脚本/样式，全部用户数据以文本节点渲染防 XSS。

## 2. 新代码结构

| 模块 | 位置 | 职责 |
|---|---|---|
| 策略模型与校验/编译 | `server/internal/policy/model.go` | `Policy`、设备/组/端口池/模板/入口/来源集合/封禁/维护/告警规则；严格 JSON；`Validate` 复用 `config.ParseManaged`；`CompileAt` 生成原生中继配置并禁用过期设备 |
| 运行时引擎 | `server/internal/policy/engine.go` | 入口身份/端口匹配、独占端口、来源交集/白名单、封禁优先、维护窗口、准入判定 |
| SQLite 数据库 | `server/internal/storage/sqlite.go`、`server/internal/admin/{database,statistics}.go`、`server/internal/telemetry/persistence.go` | 建表、事务、操作恢复、区间流量、历史连接、告警与数据库备份 |
| 持久化 | `server/internal/policy/store.go`、`fileutil.go` | 原子版本提交、版本/备份列表与加载、撤销摘要与退役身份台账、只读内存回退 |
| 审计 | `server/internal/audit/audit.go` | 按日 JSONL 追加、fsync、降级检测、查询/全量导出 |
| 遥测告警 | `server/internal/telemetry/collector.go` | 采样、速率/流量聚合、配对指标、告警状态机、静默/确认/指派、异步投递 |
| 管理端核心 | `server/internal/admin/{server,auth,rbac,sessions,accounts,config,http_util,static,operations,observation}.go` | HTTPS/中间件/路由/静态嵌入、登录与账户、会话、RBAC、观测采样、操作与幂等 |
| 变更流程 | `server/internal/admin/{changes_model.go,handlers_changes.go,accounts_change.go}` | 变更解析白名单、候选生成、差异/影响、预览/审批/应用、撤销台账写入、运行态清理 |
| 运行动作 | `server/internal/admin/{actions.go}` | 动作白名单、预览/执行、逐项结果、证书重载、立即备份、通知测试 |
| 只读 API | `server/internal/admin/{handlers_system.go,handlers_resources.go,handlers_runtime.go,limits.go,views.go}` | 总览/搜索/设备/组/模板/入口/规则/端口/来源/封禁/会话/历史/流量/事件/诊断/告警/维护/操作/节点/证书/账户/审计/备份/变更 |
| 导出导入 | `server/internal/admin/exports.go` | 审计/策略/流量/连接/事件导出、脱敏、CSV 安全、导入校验 |
| 管理端配置 | `server/internal/admin/config.go` | 严格配置解析、回环限制、TLS/客户端 CA 加载、证书重载 |
| 嵌入页面 | `server/internal/admin/www/{index.html,app.css,app.js,favicon.svg}` | 无内联样式的运维后台 SPA |
| CLI 增强 | `server/cmd/yeebox-server/{main.go,cli_support.go}` | `-admin-config`、托管策略合并校验、`admin init`、`db-init` 和 `db-backup`、无管理端时的到期执行循环 |
| 设备/会话/应用扩展 | `server/internal/{device,session,listener,app}` | 控制固件/容量/心跳/关闭原因与生命周期历史；会话管理编号、时间线、历史环形缓存、准入钩子、管理端断开/取消；应用策略引擎与重载接口 |

## 3. 数据面与管理端交互

1. **入口授权**：`handleRuleSync → evaluateRuleLocked` 在端口段与保留端口检查后调用 `Engine.AuthorizeRule`，匹配 `(deviceId, ruleId)` 与预约端口；未登记设备默认拒绝（`PORT_DENIED` reason `entry_not_registered`），被其他入口独占的端口拒绝（`port_reserved_by_entry`），端口不一致/过期拒绝。
2. **动态准入**：`session.Manager` 新增 `AdmissionHook`，在接收连接、队列出队、BIND 完成前调用 `App.AllowConnection → policy.Engine.CheckAdmission`；返回 `BLOCKED`、`MAINTENANCE`、`ENTRY_PAUSED`、`ENTRY_EXPIRED`、`DEVICE_EXPIRED`、`ACL_DENIED` 等协议合法码。
3. **策略应用**：管理端变更提交后 `Store.Apply` 验证并原子写新版本，随后 `App.ApplyConfig(effective)` 触发 `ReconcileConfig`（设备策略/令牌/启停变化撤销控制代），`SetPolicyEngine` 对规则重新执行入口授权，清理不再合法的监听/规则；`postPolicyApplyCleanup` 对排队/待配对连接执行暂停/封禁/维护清理，并在 `closeExisting` 时关闭匹配的存量活动会话。
4. **到期执行**：无管理端时 CLI 后台 5 秒检查设备 `expiresAt` 签名变化并重编译应用；管理端运行时由后台采样循环执行相同逻辑；入口到期由引擎在准入与规则授权时实时判定。
5. **凭据撤销**　撤销记录与版本一并提交 SQLite。恢复策略时不能重新启用已撤销凭据。

## 4. 管理端页面

- 登录/激活：独立卡片页，浏览器提供绑定客户端证书；错误统一提示，不影响证书/密码双因素语义。
- 工作台：待处理事项、设备/入口/会话/实时流量概览、受影响入口表、近 1 小时趋势、节点健康与最近变更。
- 设备管理：列表（筛选/搜索/分页/选择/批量启停）、登记设备全页表单（模板回填、凭据摘要登记、审核预览）、详情七标签（概况/授权与凭据/入口与规则/会话/流量/事件/变更）及续期/轮换/停用/退役/断开控制连接操作。
- 穿透管理：公网入口（计划/设备上报/节点结果/实际访问四栏、暂停/恢复/释放/编辑/新建）、规则实况、端口资源（范围查询、端口池、授权/预约/监听/防火墙核对表）、端口池。
- 访问控制：来源策略（检查顺序、设备与入口来源、命名集合、准入模拟器）、临时封禁（范围/单 IP 或 CIDR/期限/永久权限限制/存量断开）。
- 连接与流量：实时会话（多选批量断开/取消排队、详情时间线、完整来源 IP 审计查看）、历史连接、流量分析（区间/范围、趋势、三榜排行、CSV/JSON 导出）、容量与限速（节点限额编辑、设备配置/自报/协商/占用）。
- 运维中心：事件、故障诊断（按对象只读检查、逐项证据与下一步、脱敏诊断包）、告警中心、通知策略（规则编辑、渠道测试、投递记录）、维护窗口、操作任务（详情、幂等键查询、取消）。
- 系统管理：节点设置、证书（候选差异、管理/接入证书重载）、变更历史（待审批批准/驳回/撤回、差异与影响）、备份恢复、账户权限（创建/编辑/启停/解锁/重置激活码/删除、角色矩阵）、审计日志（筛选、详情、导出）。
- 个人中心：账户安全（改密注销其他会话、会话列表注销）、显示偏好（时区/主题/默认页/折叠菜单/通知渠道）。

## 5. 验证命令与结果

在仓库 `server/` 下执行（Go 1.27.5 / Windows 本机与可交叉编译 Linux amd64）：

```bash
go vet ./...
go test -count=1 ./...
node --check internal/admin/www/app.js
```

本次全部通过。可选真实浏览器冒烟（需 Node 与 Chrome）：

```powershell
$env:YEEBOX_UI_SMOKE="1"; $env:YEEBOX_UI_INTERACT="1"; go test ./internal/admin -run TestUIAuthenticatedSmoke -count=1 -v
```

已验证：严格 CSP 下登录页无脚本错误；使用 API 登录会话 Cookie 在无头 Chrome 中遍历 30 个登录后路由均无控制台错误/异常，页面标题正确；通过真实 DOM 交互完成“新建入口 → 预览影响与差异 → 确认应用 → 结果弹窗 → 列表出现新入口”，并记录零 JS 错误。

新增自动化测试覆盖：

- `internal/policy`：初始化与持久化、版本/备份/原子持久化、重复端口冲突、撤销摘要与退役身份阻止恢复、入口授权/端口不一致/独占冲突、暂停/封禁优先/维护窗口准入、组/入口/节点上限校验。
- `internal/telemetry`：告警触发/去重/确认/静默/恢复、流量速率与计数回退数据缺口、分钟/24h 聚合、用量告警与安全事件去重。
- `internal/admin`：登录/CSRF/注销；变更预览/应用/幂等重放/幂等冲突/审计意图与结果；设备停用确认与重认证；两管理员审批、自审批拒绝、并发版本失效、撤回；账户创建/激活码单次使用/禁用即废止会话；组范围 RBAC 隐藏他组设备/入口/节点全局信息；只读模式；审计降级阻断与恢复；动作预览/执行/幂等、证书重载重认证、导出下载与策略导出脱敏、导入校验、诊断检查/脱敏包；静态资源无内联脚本/样式。
- `internal/admin` 还验证 SQLite 备份与重开、连接尾差、短连接计量、分入口时间筛选和节点数据库信息。`internal/app` 验证维护排空超时处置。
- `cmd/yeebox-server` 验证空库初始化、防重复覆盖、配置校验和首个管理员创建。

## 6. 已知边界与后续现场项

- 真实 VPS 上使用 Debian systemd、独立管理证书/客户端证书与 SSH 转发的部署联调，以及与 ESP32-S3/经典 ESP32 的真机穿透验收（A01–A21 中涉及真实硬件、外部防火墙/独立监控/24 小时性能对比的项目）仍需按 [部署说明](../deploy/INSTALL.md) 在现场执行并记录脱敏证据；本仓库内可自动化的协议、策略、API、权限、安全与浏览器交互检查已覆盖。
- 维护窗口排空超时后执行暂停或强制断开，处理结果保存至 SQLite。连接历史、区间统计、告警与投递状态周期性写入 SQLite。异常掉电可能损失未提交的最后一段统计。
- 外部防火墙放行标记与核对人/时间记录目前由页面核对表提示、以主机实际配置为准，尚未写入策略对象。

> 补充：部署示例文件见 deploy/admin-config.example.json、deploy/config.managed.example.json、deploy/yeebox.service 与 deploy/INSTALL.md 第 8 节。

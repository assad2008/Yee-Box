# YeeBox Go 服务端（`yeebox-server`）

YeeBox 中继节点的 Go 实现，面向 YB/1 隧道协议（设计文档第 7、8、9 节）。管理存储使用纯 Go 的 modernc.org/sqlite 驱动。

- 模块：`yeebox/server`
- Go 工具链：`go 1.27.5`（已安装的工具链 / CI 基线；支持 `CGO_ENABLED=0` 的 Linux 构建）
- 协议：YB/1（12 字节大端头、严格 JSON 消息体、二进制 DATA）

## 目录结构

```text
cmd/yeebox-server/        CLI：serve/check [-admin-config PATH] | token new | admin init | db-init | db-backup | version
internal/protocol/        YB/1 帧编解码、严格 JSON 解码器、类型化消息 + schema 校验
internal/config/          严格策略文件解析/校验器、TLS 证书/密钥加载、FD 预算、policyFile
internal/auth/            token 生成/哈希/常量时间校验、按 IP 的失败限流器
internal/device/          TLS 接入监听器、握手槽位、控制注册表、发送队列、心跳、统计、历史
internal/listener/        动态 TCP4 业务监听器、端口表、监听器预算、accept 退避
internal/session/         准入/ACL/钩子、排队、配对、配额、生命周期、实时快照、历史、管理员断开
internal/relay/           双向 TCP<->TLS 中继、半关闭/FIN/RST 语义、令牌桶
internal/app/             装配、RULE_SYNC 快照引擎、策略引擎执行、重载/关闭
internal/policy/          托管策略模型/校验、编译覆盖层、entry/ACL/blocks/maintenance 引擎、原子存储、备份、吊销记录
internal/audit/           仅追加且 fsync 的审计日志（JSONL），支持降级检测与导出查询
internal/telemetry/       有界采样、流量汇总、告警引擎、去重/静默/确认、通知投递
internal/admin/           内嵌 HTTPS 管理 API + 内嵌 SPA（internal/admin/www）、账户、RBAC、会话、变更/操作、导出/导入
internal/testutil/        自签名测试证书和空闲端口辅助工具（测试）
```

## 构建、vet、测试

在 `server/` 目录下运行：

```bash
go vet ./...
go test ./...
go test -race ./...       # 需要启用 CGO 的工具链；在没有 gcc 的 Windows 上无法使用 -race
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o yeebox-server ./cmd/yeebox-server
```

交叉编译（`GOOS=linux`）仅使用带构建标签的平台相关代码来处理
`RLIMIT_NOFILE` 和信号处理（`config/rlimit_unix.go`、
`config/rlimit_other.go`、`cmd/yeebox-server/signals_*.go`），因此
`go test ./...` 在 Windows 和 Linux 上均可运行。

协议测试使用共享基线 `tests/protocol/vectors.json`
（相对路径 `../../../tests/protocol/vectors.json`），验证字节级精确的
往返编解码、拒绝原因、单字节分片、合并帧、
截断、超长拒绝以及方向/requestId 约束。

## CLI

```text
yeebox-server serve -config PATH [-admin-config PATH]
                                     运行中继节点及可选的内嵌 HTTPS 管理控制台
yeebox-server check -config PATH [-admin-config PATH]
                                     严格校验（主机配置 + 生效策略 + 管理端配置）但不启动服务
yeebox-server token new              打印一个新的设备 token（43 字符 base64url）及其 SHA-256 十六进制哈希（仅此一次）
yeebox-server admin init -admin-config PATH [-username NAME] [-display-name NAME]
                         [-password-file PATH]
                                     创建首个系统管理员（用户名 + 密码，无默认密码，无需客户端证书）
yeebox-server db-init -config PATH -admin-config PATH
yeebox-server db-backup -state-dir DIR -out NEWFILE
yeebox-server version                打印版本/协议/Go 运行时
```

## 管理控制台（`internal/admin`）

`-admin-config` 为可选参数。不提供时，节点仅以旧版中继模式运行。若配置了
`policyFile`，即使管理控制台未启动，托管策略限制（入口授权、
封禁、维护、暂停入口、过期）仍然生效。

管理端配置为严格 JSON（参见 `../deploy/admin-config.example.json`）：

- `listen`：仅限回环地址的 `host:port`（例如 `127.0.0.1:9443`；公网 `/boss` 由 Nginx 反向代理到该回环监听）；必须在主机配置的
  `reservedPorts` 中列出，且不得与接入监听器或任何设备端口范围相交。
- `origin`：精确的 HTTPS 源，用于 `Origin` 校验和 Host 验证（例如 `https://link.pubapp.dev`）。
- `certFile`/`keyFile`：独立的回环管理端 TLS 证书（加载/重载时校验）。
- `stateDir`：权限为 0700 的目录，包含 `data/yeebox.db`、`backups/`、`history/audit/` 和 `exports/`。
- `mode`：`manage`（需要先执行 db-init 并配置 `policyFile`）或 `readOnly`
  （允许查看旧版内联配置；阻止业务写入，同时保留登录/登出）。
- 可选的 `monitorTokenHash`（用于 `/api/v1/health`，经 Nginx 为 `/boss/api/v1/health`，`Authorization: Bearer` 的 SHA-256 十六进制值），
  可选的 `webhookChannels`（HTTPS 预设渠道；API 永不返回 URL/密钥）。

已实现的关键安全行为：

- 管理端仅使用**用户名 + 密码**登录，无客户端证书要求；PBKDF2-HMAC-SHA256（`crypto/pbkdf2`），每账户随机盐，600000 次迭代，
  有界校验并发，12–128 字符密码，无默认密码；失败限流与账户临时锁定。
- `__Host-yeebox_admin` cookie：`Secure`、`HttpOnly`、`SameSite=Strict`、`Path=/`，无 Domain；
  空闲 30 分钟 / 绝对 12 小时过期；后台轮询（`X-YB-Poll: 1`）不续期空闲时间。
- Host 校验、严格的写入 `Origin` 校验、会话绑定的 `X-CSRF-Token`、无内联脚本/样式的 CSP、
  `Cache-Control: no-store`、`frame-ancestors 'none'`，不向浏览器发送原始控制 ID/token 哈希/凭据票据。
- RBAC 角色：`system_admin`、`device_admin`（分组限定）、`operator`（分组限定、单 IP 临时封禁最长 1 小时）、
  `viewer`、`auditor`（只读）；范围外对象返回 404；敏感读取记入审计。
- 敏感变更/操作需要近期重新认证（5 分钟内，`POST /api/v1/auth/reauth`）以及
  危险确认（设备名、节点名、数量）；可选的双人审批（`node.twoPersonApproval`）。
- 统一变更流程：`POST /api/v1/changes/preview` 携带 `If-Match: "policy-N"` 和 `reason`，
  返回 60 秒有效、绑定用户/内容/版本/设备代次状态的预览；`POST /api/v1/changes/apply`
  需要 `If-Match`、`Idempotency-Key`（24 小时）、CSRF 和预览 ID。`device.disable`/`retire`/`move`
  需要确认；待审批通过 `/changes/{id}/approve|reject|withdraw` 处理。
- 运行时操作：`/api/v1/actions/preview`/`execute` 用于会话断开、队列取消、控制连接
  断开、告警确认/指派/静默、管理员会话吊销、证书重载、立即备份、
  通知测试；异步操作返回 `202` 及逐项结果（绝不把部分成功渲染为完全成功）。
- SQLite 在一个事务中提交当前版本、策略快照和吊销记录。审计意图先于写入。提交后运行时失败会冻结写入。
- SQLite 中的吊销记录：已移除/退役的凭据摘要和已退役的内部
  设备身份无法通过备份/导入恢复。恢复会过滤已吊销/过期的对象，且
  总是创建新版本；导出不包含凭据；CSV 单元格对公式注入安全。
- 来自托管策略的数据面执行：节点侧入口授权（`PORT_DENIED` 并附带详细
  原因）、唯一端口预留、入口源白名单交集、封禁优先于允许列表、
  维护窗口、入口暂停（监听器保持绑定但拒绝新接入）、在
  队列排空和 BIND/READY 时检查排队/待处理状态、设备/入口授权的动态过期、
  策略应用时取消暂停/恢复。
- 遥测：5 秒共享采样、速率/流量桶（分钟/小时/天）、累计计数器回退/重启
  标记为数据缺口、带第 6.2 节默认规则的告警引擎、静默需要原因+截止时间、
  去重、异步 webhook 投递（3 秒超时、不跟随重定向、可选 HMAC 签名）、应用内记录。
- 内嵌 SPA 位于 `/boss/`（`www/index.html`、`app.css`、`app.js`；旧路径 `/admin/` 保留为兼容别名）：侧边栏 232/64 px、顶栏 56 px、
  浅色/深色主题、响应式断点（≥1200 / 768–1199 / <768）、覆盖第 2.1 节全部页面的 hash 路由、
  键盘/焦点处理、未保存表单提示、5 秒自动刷新（隐藏标签页/选择/表单/弹窗时暂停）、
  15 秒过期保护、变更预览差异/影响/确认/重新认证流程、脱敏诊断包。
  无内联脚本/样式（`style-src 'self'`），使用纯 DOM API 且仅以文本方式渲染。

### API 接口

回环直连时位于 `/api/v1` 下；经 Nginx 的 `/boss` 入口对外为 `/boss/api/v1`（Go 端会剥离 `/boss` 前缀，严格 JSON 消息体，拒绝未知/重复键，64 KiB 请求体限制 / 1 MiB 导入限制，
游标分页默认 50/最大 100，响应携带 `requestId`/`sampledAt`，错误包含
`code`、`message`、`requestId`，可选 `field`/`suggestion`；`400/401/403/404/409/412/422/428/429/503`）。
完整列表参见 `internal/admin/server.go` 路由表，包括：

- 认证/自身：`POST /auth/login|activate|reauth|logout`、`GET /auth/session`、`GET /me/sessions`、
  `DELETE /me/sessions/{id}`、`PUT /me/password|preferences`、`GET /health`、`GET /capabilities`。
- 读取：`/overview`、`/search`、`/devices[/{id}]`、`/groups[/{id}]`、`/templates`、`/entries[/{id}]`、
  `/rules`、`/ports`、`/port-pools`、`/access-policies`、`POST /access/simulate`、`/blocks`、
  `/sessions[/{ref}]`、`/connections`、`/traffic`、`/limits`、`/events`、
  `POST /diagnostics/check|package`、`/alerts`、`/alert-rules`、`/channels`、`/deliveries`、
  `/maintenance`、`/operations[/{id}]`、`/node`、`/certificates`、`/accounts`、`/roles`、`/audit`、
  `/backups`、`/changes[/{id}/diff]`、`/policy/version`、`/exports[/{id}/download]`。
- 写入：`POST /changes/preview|apply`、`POST /changes/{id}/approve|reject|withdraw`、
  `POST /actions/preview|execute`、`POST /operations/{id}/cancel`、`POST /imports/validate`、
  `POST /exports`。

### 首次启动

1. 安装托管配置模板。将 `policyFile` 设为 `<stateDir>/data/yeebox.db`。
2. 运行一次 `yeebox-server db-init -config HOST.json -admin-config ADMIN.json`。登录后在 Web UI 中注册设备。
3. `yeebox-server check -config HOST.json -admin-config ADMIN.json` 校验主机 + 编译后策略 + 管理端证书。
4. `yeebox-server admin init -admin-config ADMIN.json -username root`
   （提示输入 12–128 字符密码；无默认密码，无需客户端证书）。
5. 启动 `serve`，通过 Nginx 反向代理或 SSH 本地端口转发访问管理端（默认单域名部署为 `https://link.pubapp.dev/boss/`）。`SIGHUP` 重载主机配置 +
   托管策略覆盖层；管理端 `mode=readOnly` 冻结写入。未使用 `-admin-config` 时，CLI 过期
   循环仍会在 `expiresAt` 吊销设备授权。

## 测试

- `go test ./...` 覆盖协议向量/schema、配置严格性、设备/心跳、监听器、会话、
  中继/令牌桶、应用集成、策略编译/引擎/存储/吊销、遥测告警/流量、
  管理端认证/CSRF/RBAC/分组范围/变更生命周期/幂等/双人审批/readOnly/审计
  降级/操作/导出/导入/诊断、CLI db-init/check/admin init。
- 可选的真实浏览器冒烟测试（未启用时跳过）：`YEEBOX_CHROME_SMOKE=1`、
  `YEEBOX_UI_SMOKE=1`（+ `YEEBOX_UI_INTERACT=1`）需要 Node 和 Chrome；它们在
  严格 CSP 下加载每个 SPA 路由，并端到端演练入口创建预览/应用流程。

退出码：`0` 成功；`1` 配置/运行时失败；`2` 用法错误。
`token new` 仅输出到 stdout，绝不记录或存储密钥。
服务端仅存储 `tokenHashes`（64 个小写十六进制字符；每设备 1–2 个用于轮换）
并使用 `subtle.ConstantTimeCompare` 比较。

## 配置（`config.json`）

第 7.1 节示例参见 `../deploy/config.example.json`。占位
token 哈希会按预期校验失败；请将其替换为 `token new`
打印的哈希。

校验摘要（严格 JSON：单个 UTF-8 对象，任意深度均无重复键，无未知字段，
字段名大小写精确匹配，无尾随数据，强制整数范围）：

- `listen`：规范的 IPv4 `host:port`，端口 1–65535。
- `publicBind`：规范的 unicast IPv4 字面量（用作
  业务监听器的绑定地址）。
- `certFile`/`keyFile`：可读文件，`tls.LoadX509KeyPair` 成功
  （证书与密钥必须匹配），且叶子证书当前必须在
  其有效期内。
- `reservedPorts`：1–65535，唯一；设备端口范围不得与
  保留端口或接入监听端口相交。
- 节点限制：`maxSessions` 1–1024，`maxPending` 1–maxSessions，`maxQueued`
  0–maxSessions，`queueTimeoutMs` 0–2000。
- `devices`（至少一个）：唯一 `id`（`^[a-z0-9][a-z0-9_-]{0,31}$`）、
  `enabled`、`tokenHashes` 1–2 个合法 SHA-256 十六进制摘要、`portRanges` 1–8
  个位于 1024–65535 内且互不重叠的闭区间、`sourceCidrs` 1–8 个
  规范网络掩码 IPv4 CIDR（拒绝 `/0`、IPv4-in-IPv6 和
  重复项）、`maxRules` 1–min(16, 授权端口数)、`maxSessions`
  1–min(4, 节点 maxSessions)、`maxPending` 1–device maxSessions、`maxQueued`
  0–device maxSessions、`bandwidthKbps` 0 或 64–100000。
- FD 预算：`1 + devices + Σ device.maxRules + 2*maxSessions + maxQueued + 16 + 64`
  不得超过软 `RLIMIT_NOFILE`（在 Unix 上检查；在 Windows 上跳过，
  公式仍可通过 `Config.Budget()` 获取）。

## 运行时行为

- **接入监听器**：`tcp4`，TLS ≥ 1.2，5 秒握手超时，3 秒内发送首帧，
  首帧仅允许 `AUTH` / `PROBE` / `BIND`。全局 16 个握手槽位
  和每 IP 4 个槽位在启动处理协程前预留，并在首帧校验通过后释放。
  每 IP 认证失败：30 次/分钟 → 60 秒冷却，表上限 1024 项。Accept 错误退避 50 ms–1 s。
- **控制连接**：每个设备 id 一个健康控制连接（重复 `AUTH` →
  `ERROR DEVICE_BUSY retryable=true`）；`PROBE` 在线时可用且不
  干扰控制连接。队列容量 32，其中 8 个槽位保留给关键帧
  （PONG、RULE_RESULT、RULE_DOWN、CANCEL、ERROR）；无空闲普通槽位时
  拒绝 OPEN；STATS 会合并/可丢弃。控制写入阻塞
  > 5 秒会断开该代次。心跳：PING 更新最后有效时间并
  立即以 PONG 应答；>30 秒无 PING 暂停调度并
  拒绝新的公网连接（丢弃队列）；>45 秒关闭该代次。
  每个控制代次每 10 秒发送一次 `STATS`，序列号从 1 开始。
- **RULE_SYNC**：按设备串行校验。完全相同的 `(rev, requestId, 原始
  消息体)` 重传返回缓存的 `RULE_RESULT`；更低 rev、相同 rev
  但 request/body 不同、重复 id/端口或非法代次会失败并返回
  `ERROR BAD_SNAPSHOT` 同时关闭控制连接；规则数超过协商的
  `maxRules` 会以 `ERROR RULE_LIMIT` 失败并关闭。逐规则代码：
  `PORT_DENIED`、`ACL_DENIED`、`QUOTA_EXCEEDED`、`PORT_IN_USE`、
  `LISTENER_FAILED`（boundPort 为 null），或 `OK` 且 `boundPort=remotePort`。
  `RULE_RESULT` 在新监听器开始接受连接前入队。未变更的
  规则保留其代次、监听器和会话；移除/变更的规则
  释放监听器/会话（`CANCEL STALE_RULE`）。监听器失败冻结
  该规则、清空其队列/会话并发出 `RULE_DOWN`，代码为
  `LISTENER_FAILED`；被替换/已关闭监听器的失败会被忽略。
- **会话**：状态机 `queued → pending → binding → active → closing →
  closed`，在会话管理器互斥锁下单一所有权，一次性释放终结。ACL 在排队前使用真实 TCP 对端 IP。准入
  以原子方式预留节点/设备/规则会话配额和节点/设备待处理配额；满时，
  若节点和设备均启用，则使用短时排队（按规则 FIFO、跨
  规则轮转），否则返回 `QUOTA_EXCEEDED`；队列满为 `QUEUE_FULL`，
  超时为 `QUEUE_TIMEOUT`。硬性 accept→READY 预算为 20 秒（含排队）；
  BIND→READY 预算为 2 秒。票据不匹配/过期绝不消耗合法会话。
  处理 `OPEN_ERROR` 和双向 `CANCEL`；服务端对其取消的已通告
  会话发送 `CANCEL`（超时/错误/规则撤销）。Socket/配额
  恰好释放一次；重复/迟到的 `CANCEL`/`BIND` 无法复活会话。
- **中继**：公网 TCP ↔ 数据 TLS，固定 4096 字节分块，DATA 帧 ≤4096，
  每个方向发送一次 FIN 并支持半关闭（`CloseWrite`），n>0+EOF 先发
  DATA 再发 FIN，RST 中止，FIN 之后重复 FIN/DATA/截断帧/TLS
  在 FIN 前 EOF 均视为失败，双向 FIN 排空上限 5 秒。空闲定时器
  从 READY 开始，仅在收到有效负载字节时重置。每次阻塞写 15 秒
  超时，在带宽令牌等待之后计量；TLS 写超时
  会终止会话而不复用该 TLS 连接。失败时在数据写侧
  可用的情况下尽力发送带失败码的 RST。
  字节计数：`bytesDown` = 客户端→设备（DATA），`bytesUp` =
  设备→客户端。
- **域名业务入口**：HTTP/HTTPS 回源按 `controlId + ruleId + gen + instance`
  独立的 keep-alive 连接池复用隧道会话与内网连接，池大小遵循规则并发上限，
  空闲超时略短于规则空闲超时；路由替换、撤销或关闭时立即关闭空闲连接，
  不会跨设备或代次复用（每次请求的访客转发头按当前请求重建）。
  WebSocket/TCP 连接仍按单连接处理。
- **带宽**：设备级令牌桶由该设备所有规则/会话共享，
  另有一个规则级令牌桶；两个方向从同一
  桶取用。速率 = `bandwidthKbps * 1000 / 8` 字节/秒，突发 = `max(1 秒配额,
  4096 字节)`，0 表示该层不限速。两层同时检查并
  扣减；等待可取消，且在锁外、在写超时计量之外进行。
- **重载（`SIGHUP`，Unix）**：加载并校验候选配置；失败
  保留旧配置并记录 `reload_failed`。监听地址变更
  会被拒绝并提示需要重启。证书仅应用于新的
  握手。添加/移除未使用的备用 token 哈希保持设备
  在线；吊销正在认证的哈希、禁用/移除设备或
  更改设备策略限制会吊销控制代次（监听器
  关闭，排队/待处理/绑定/活动会话取消）。降低的节点
  配额立即应用于新准入；现有会话继续排空。
- **关闭（`SIGTERM`/Interrupt）**：停止接受连接，关闭业务
  监听器，取消排队/待处理/绑定会话，保持控制连接
  心跳/PONG 存活，让活动配对会话排空最多 10 秒，然后
  强制关闭并退出。

## 日志

`log/slog` 文本日志输出到 stderr（systemd journal）。结构化键包括
`event`、`deviceId`、`controlId`、`ruleId`、`gen`、`sessionId`、`code`、
`durationMs`、`bytesUp`、`bytesDown`（视情况而定）。Token、票据和
负载字节绝不记录日志。关键事件：`started`、`control_auth_ok`、
`auth_failed`、`auth_busy`、`probe_ok`、`rule_sync`、`rule_sync_resend`、
`rule_sync_rejected`、`rule_bind`、`rule_down`、`rule_acl_deny`、
`session_open`、`session_queued`、`session_reject`、`session_queue_timeout`、
`session_ready`、`session_closed`、`data_bind_rejected`、`control_paused`、
`heartbeat_timeout`、`control_closed`、`control_cleanup`、`reload_ok`、
`reload_failed`、`shutdown_started`、`shutdown_complete`。

## 部署

面向 Debian 12 + `link.pubapp.dev` 的默认部署（托管策略 + Nginx 分发 Web 管理控制台 `https://link.pubapp.dev/boss`、用户名 + 密码登录、Cloudflare DNS-01 自动签发/续期证书）见 [../deploy/LINK-PUBAPP.md](../deploy/LINK-PUBAPP.md)；可用仓库根目录 `python tools/release_server.py --version 1.0.0` 构建并打包 `linux/amd64`、`linux/arm64` 部署包（输出到 `dist/server/<version>/`）。

完整部署步骤（Windows 交叉编译、Ubuntu/Debian 部署、初始化、运维、备份与故障排查）见 [DEPLOY.md](./DEPLOY.md)。

参见 `../deploy/`：`config.example.json`、`yeebox.service`（第 7.2 节
的 systemd 单元）和 `INSTALL.md`（安装、防火墙/在线检查、token 轮换、
重载、停止/排空与回滚说明）。

## 已知限制 / 备注

- 业务监听器绑定使用 `publicBind`；`publicBind` 校验为
  规范 unicast IPv4 字面量，配置时不与本机接口
  地址比对（绑定失败按规则以 `LISTENER_FAILED` 暴露）。重载时
  `publicBind` 变更应用于新绑定的监听器；未变更规则保留现有
  监听器直到变更（仅 `listen` 变更被作为需重启拒绝）。
- 在 Windows 上 `SIGHUP` 不可用（仅可通过 `os.Interrupt` 关闭），且
  跳过 `RLIMIT_NOFILE` 比较；预算公式仍会计算。
- `go test -race` 需要 CGO；若 Windows 未安装 C 编译器则
  无法运行竞态测试，但代码编写为无数据竞争。
- 文件系统指标（`syscall.Statfs`）在 Windows 上不可用，UI 中
  报告为不可用而非 0。
- SQLite 存储连接历史、流量采样和聚合、通知、操作和策略状态。审计文件保持独立。参见 [存储与备份](../docs/YeeBox-Go管理端二次修改意见与SQLite实施方案.md)。

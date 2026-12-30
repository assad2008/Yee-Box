# YeeBox Go 节点部署、运维与回退

本文对应设计文档 7.2 / 7.3 节，面向 Debian 系、systemd 的 Linux VPS。假设已有域名 A 记录指向 VPS，并准备好公信 CA 签发的完整证书链（`fullchain.pem` / `privkey.pem`）。

> **当前版本变更**：Web 管理端仅使用**用户名 + 密码**登录，已取消客户端证书绑定；`admin.json` 不再包含 `clientCAFile`，`admin init` 无需 `-client-cert`/`-cert-fingerprint`。域名模式统一使用 `link.pubapp.dev:7443` 设备接入、`https://<前缀>.link.pubapp.dev`（443）业务入口（Nginx → Go `127.0.0.1:9080`）与按设备规则自动分配/指定的子域名，不再逐规则登记端口或开放业务防火墙端口。面向 Debian 12 + `link.pubapp.dev` 的默认部署（托管模式、Nginx 分发管理入口 `https://link.pubapp.dev/boss`、泛域名业务入口、Cloudflare DNS-01 自动签发/续期证书）请直接按 [LINK-PUBAPP.md](./LINK-PUBAPP.md) 执行；本文其余旧内联/客户端证书步骤仅作兼容参考。

启用 Web 管理端的全新部署请完成第 1 节构建，按第 2 节创建服务用户、安装二进制和证书，然后直接使用第 8 节的托管配置与初始化步骤。不要先启动内嵌设备配置示例。

## 1. 构建与校验

在仓库 `server/` 目录执行（需 Go 1.27.5，或与 `go.mod` 一致的 Go 工具链；依赖见 go.mod，SQLite 驱动为纯 Go）：

```bash
go vet ./...
go test ./...
go test -race ./...   # Linux 推荐；Windows 无 CGO 工具链时可跳过
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o yeebox-server ./cmd/yeebox-server
sha256sum yeebox-server
```

## 2. 首次安装（7.2）

以管理员身份在暂存目录执行，二进制、示例配置、服务单元和证书文件先放在受保护的暂存位置：

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin yeebox
sudo install -d -o root -g yeebox -m 0750 /etc/yeebox
sudo install -o root -g root -m 0755 yeebox-server /usr/local/bin/yeebox-server
sudo install -o root -g yeebox -m 0640 config.example.json /etc/yeebox/config.json
sudo install -o root -g yeebox -m 0640 fullchain.pem privkey.pem /etc/yeebox/
sudo install -o root -g root -m 0644 yeebox.service /etc/systemd/system/yeebox.service
/usr/local/bin/yeebox-server token new
sudoedit /etc/yeebox/config.json
sudo -u yeebox /usr/local/bin/yeebox-server check -config /etc/yeebox/config.json
```

要点：

- `token new` 只在本地终端输出一次 43 字符无填充 Base64URL 原值与 64 位小写十六进制 SHA-256 摘要。原值录入设备，`/etc/yeebox/config.json` 的 `tokenHashes` 只填摘要；不要把原值写入配置、脚本参数、Shell 历史或日志。
- 示例配置中的 `tokenHashes` 为占位符，`check` 会失败，替换为真实摘要后才能通过。
- 证书或私钥路径、有效期、匹配关系均会被 `check` 校验；`publicBind` 必须是本机 IPv4 字面量，`listen` 必须是 IPv4 的 `host:port`。
- `check` 与 `serve` 共用严格解析器：拒绝未知/重复字段、重复设备、越界值、交叠端口池、与保留端口/接入端口冲突的端口池，并校验描述符预算（`1 + 设备数 + Σ设备 maxRules + 2×maxSessions + maxQueued + 16 + 64 ≤ RLIMIT_NOFILE` 软限制）。

启用服务：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now yeebox
sudo systemctl status yeebox --no-pager
sudo journalctl -u yeebox -n 50 --no-pager
sudo ss -lntp
```

## 3. 防火墙与上线检查（7.2 / 7.3）

1. 云安全组和主机防火墙只保留运维入口、设备接入 `7443/tcp` 与 Nginx 业务/管理入口 `443/tcp`（可选 `80/tcp` 跳转）。**不再为每条映射规则开放任何公网业务端口**；`9443` 与业务监听 `127.0.0.1:9080` 仅监听回环，禁止从公网放行，并在 `reservedPorts` 中保留 9080。
2. 设备上线前 `ss -lntp` 只应看到 `443`（Nginx）、`7443`（Go 设备接入）、`127.0.0.1:9080`（Go 业务入口）和 `127.0.0.1:9443`（Go 管理端）。设备认证后可在 `journalctl -u yeebox` 中检索 `event=control_auth_ok`、`event=rule_sync`、`event=rule_bind`。
3. 在 ESP32 上配置规则（HTTP/HTTPS/TCP 内网目标与可选子域名前缀）并启用；同步成功后复制 `https://<前缀>.link.pubapp.dev` 访问。域名规则不再使用来源 CIDR 限制，请确认内网目标自身鉴权；未知域名返回 404，设备离线/暂停返回 503，目标或证书失败返回 502，配对超时返回 504。
4. 日志按 `event,deviceId,ruleId,sessionId,code,durationMs,bytesUp,bytesDown` 检索；日志不会记录令牌、票据或业务正文。

业务上线检查（示例使用保留域名）：

```bash
curl -4 --connect-timeout 5 --max-time 25 -i https://office-web.link.pubapp.dev/health
curl -4 --connect-timeout 20 --max-time 30 -i https://nas.link.pubapp.dev/health
```

HTTPS 回源失败时，检查内网目标证书链/SAN 与规则的 HTTPS 证书校验名（默认取目标主机，可在 ESP32 高级选项指定）；私有 CA 可在节点主机配置 `upstreamCaFile` 信任，Go 不会静默跳过证书校验或降级为明文。TCP 规则使用配套连接工具 `yeebox-connect https://<前缀>.link.pubapp.dev 127.0.0.1:2222` 在本机转接。

常见现象定位：

| 现象 | 先确认 | 再处理 |
|---|---|---|
| 规则显示 active 但节点无入站记录 | 域名 A 记录、客户端出口、上游防火墙或代理 | 检查监听地址与映射端口；TCP 握手成功也可能随后被 ACL 拒绝 |
| 配对成功，HTTPS 握手报错 | 是否误指向明文端口、目标证书链/域名/SNI | 对照直连结果；修改网站证书无需替换节点接入证书 |
| 返回 400/404 或跳转内网地址 | 目标虚拟主机、Host 含端口、应用外部基址 | 检查目标网站配置，重定向 Location 与页面绝对地址 |
| 页面只加载一部分 | 并发、排队超时、资源拒绝 | 结合 `event=session_reject`、`event=session_queue_timeout`、STATS 定位 |
| 长连接固定时间断开 | 规则空闲、应用心跳、上游超时 | 区分隧道心跳与业务心跳，按实际推送间隔调整 `idleTimeoutSec` |

## 4. 令牌轮换（不中断在线设备）

1. 用 `yeebox-server token new` 生成新令牌，把**新摘要**追加到该设备 `tokenHashes`（最多 2 个），保留旧摘要；`check` 后 `systemctl reload yeebox`。
2. 仅增删未使用的备用摘要不会打断在线设备（journal 记录 `event=reload_ok` 且 `revokedDevices=0`）。
3. 在设备网页填入新原值并保存、重连，确认新身份上线。
4. 从 `tokenHashes` 删除旧摘要，`check` 后 reload；此时使用旧令牌的在线控制代会被撤销（`event=control_closed code=AUTH_REVOKED`），其监听与排队/配对/活动会话一并释放。

## 5. 热重载（SIGHUP）

```bash
sudo -u yeebox /usr/local/bin/yeebox-server check -config /etc/yeebox/config.json
sudo systemctl reload yeebox
sudo journalctl -u yeebox -n 30 --no-pager | grep -E 'reload_ok|reload_failed'
```

- `SIGHUP` 读入独立候选配置：加载证书、校验策略与描述符预算后原子切换；失败保留旧配置并记录 `event=reload_failed`。配置有误时服务继续按旧配置运行。
- 修改 `listen` 需要重启（reload 会以 `listen address changed ... restart required` 失败并保留旧配置）。
- 仅更换证书：新握手使用新证书，不中断既有控制连接与转发会话。
- 设备策略：添加/删除未使用的备用摘要不打断；撤销当前凭据、停用、删除设备、修改 `portRanges` / `sourceCidrs` / `maxRules` / `maxSessions` / `maxPending` / `maxQueued` / `bandwidthKbps` 会先禁止旧代继续接客，再关闭监听并取消其排队、配对和活动会话。
- 节点额度（`maxSessions` / `maxPending` / `maxQueued` / `queueTimeoutMs`）调低立即限制新准入，已授权存量会话自然结束。
- 证书续期采用：替换 `/etc/yeebox/fullchain.pem`、`privkey.pem` → `check` → `systemctl reload yeebox` → 核实 `reload_ok`。

## 6. 停止与排空

`systemctl stop yeebox`（SIGTERM）时：

1. 立即停止接受新的接入/业务连接并关闭业务监听；
2. 取消排队、待配对（pending/binding）会话；
3. 保持控制连接心跳/PONG 应答，允许已配对活动会话最多排空 10 秒；
4. 超时后强制关闭剩余会话与控制连接并退出。

`TimeoutStopSec=15` 为 10 秒排空预留了余量；第二次 SIGTERM 会立即以非零状态退出。

## 7. 更新与回退

- **更新前**保留上一版本二进制（同文件系统、权限受控）和上一份可用的配置/证书；`yeebox-server check -config ...` 通过后再切换。
- **二进制更新**：将新二进制安装到同文件系统临时名，`mv` 原子替换 `/usr/local/bin/yeebox-server`，然后 `sudo systemctl restart yeebox`。启动失败时 `Restart=on-failure` 会每 3 秒重试；连续失败时用备份二进制原子换回并 `restart`。
- **配置回退**：恢复备份的 `config.json`（和证书），执行 `check` 后 `systemctl reload yeebox` 或 `restart`。若故障源于已撤销的凭据，**不要**为恢复服务而重新启用已撤销的摘要；保留禁用状态，按第 4 节重新签发与轮换。
- **证书回退**：换回旧证书同样先 `check` 再 reload；确认设备证书校验名与信任链未变化。
- 每次更新/回退后复查：`systemctl status yeebox`、`journalctl -u yeebox` 中的 `started`/`reload_ok`、`ss -lntp` 监听端口，并重新执行 7.3 上线检查与受限来源拒绝检查。

## 8. Web 管理端部署（托管策略模式）

管理端默认不新增公网管理端口，仅监听回环地址（示例 `127.0.0.1:9443`），通过 SSH 端口转发访问。首次安装直接初始化 SQLite 空库。

### 8.1 准备证书与目录

1. 为管理域名（示例 `admin.yeebox.test`）签发独立的管理证书与私钥，放置于 `/etc/yeebox/admin/fullchain.pem`、`/etc/yeebox/admin/privkey.pem`（root:yeebox 0640）。**不要**与接入证书或业务网站证书复用。
2. 创建独立管理客户端 CA（CA 私钥离线或受保护保存），把 CA 证书放到 `/etc/yeebox/admin/client-ca.pem`（0644）。为每位管理员签发客户端证书，私钥保存在各自运维机。
3. 在 `/etc/yeebox/config.json` 的 `reservedPorts` 中加入管理端口（如 9443），且设备 `portRanges`/端口池不得覆盖该端口。复制 `admin-config.example.json` 为 `/etc/yeebox/admin.json` 并修改 `origin`、证书路径与 `stateDir`（示例 `/var/lib/yeebox`，由 systemd `StateDirectory=yeebox` 提供 0700 目录）。
4. 可选：在 `admin.json` 配置 `monitorTokenHash`（`sha256sum` 后的 64 位小写十六进制）供独立监控读取 `/api/v1/health`；配置 `webhookChannels`（仅 HTTPS 目标）供通知投递，目标地址与签名密钥不会下发给浏览器。

### 8.2 初始化 SQLite

全新部署使用 `config.managed.example.json` 和 `admin-config.example.json`，分别安装为 `/etc/yeebox/config.json`、`/etc/yeebox/admin.json`。将 `policyFile` 指向 `<stateDir>/data/yeebox.db`。主配置不含 `devices`。先核对证书、目录及监听地址。

```bash
sudo install -d -o yeebox -g yeebox -m 0700 /var/lib/yeebox
sudo -u yeebox /usr/local/bin/yeebox-server db-init -config /etc/yeebox/config.json -admin-config /etc/yeebox/admin.json
sudo -u yeebox /usr/local/bin/yeebox-server check -config /etc/yeebox/config.json -admin-config /etc/yeebox/admin.json
```

首次初始化创建版本 1 和空设备列表，重复执行拒绝覆盖。首次登录后在网页登记设备。运行时 `manage` 允许管理操作，`readOnly` 只读，省略 `-admin-config` 时关闭网页并继续执行托管准入策略。

### 8.3 初始化首个管理员

无通用默认密码。`admin init` 会创建首个系统管理员并要求绑定客户端证书指纹：

```bash
sudo -u yeebox /usr/local/bin/yeebox-server admin init \
  -admin-config /etc/yeebox/admin.json \
  -username root -display-name "值班管理员" \
  -client-cert /path/to/your-client-cert.pem
# 交互输入并重复个人密码（12～128 字符）；也可用 -password-file 从受保护文件读取。
```

其他管理员由系统管理员在控制台“账户权限”创建，生成 15 分钟单次激活码，由绑定客户端证书持有人通过 `/admin/` 激活并设置个人密码。

### 8.4 启用服务与 SSH 转发访问

安装更新后的 `yeebox.service`（含 `StateDirectory=yeebox`、`ProtectSystem=strict`、`-admin-config` 参数），加载并启动：

```bash
sudo install -o root -g root -m 0644 yeebox.service /etc/systemd/system/yeebox.service
sudo systemctl daemon-reload
sudo systemctl enable --now yeebox
sudo systemctl status yeebox --no-pager
sudo ss -lntp | grep -E '7443|9443'   # 9443 只能监听 127.0.0.1
```

运维机建立 SSH 本地转发并配置 hosts（示例）：

```bash
sudo sh -c 'echo "127.0.0.1 admin.yeebox.test" >> /etc/hosts'
ssh -N -L 127.0.0.1:9443:127.0.0.1:9443 ops@vps.example.com
```

浏览器打开 `https://admin.yeebox.test:9443/admin/`，选择个人客户端证书并登录。确认公网无法直连 9443、证书域名与客户端证书校验有效，再按控制台“设备→入口→诊断”登记首台设备并核对业务监听。

### 8.5 日常运维、备份与恢复

SQLite 全库备份使用 `yeebox-server db-backup -state-dir /var/lib/yeebox -out /受保护目录/node.db`，目标须为新文件。网页备份仅含策略。详见[SQLite 方案](../docs/YeeBox-Go管理端二次修改意见与SQLite实施方案.md)。

- **敏感操作**：停用/退役/移组、放宽来源、撤销凭据/释放入口、节点策略、证书重载、恢复备份等需要填写原因并在 5 分钟内重新输入密码验证；启用双人审批后所有变更需另一名有权限管理员批准，内容或代次变化会使旧批准失效。
- **证书重载**：主机更新文件后在“证书”页核对候选差异并重载；失败保留旧证书并告警。管理证书与管理密钥不通过浏览器传输。
- **备份恢复**：系统管理→备份恢复可创建本地备份、选择历史版本或备份编号恢复；恢复生成新版本并过滤已撤销凭据、退役设备、过期封禁/维护窗口，不会删除审计或重新授权已退役身份。整机恢复使用受保护异机副本，先在维护窗口验证再开放。
- **审计与降级**：审计日志追加写入 `/var/lib/yeebox/history/audit/` 并逐条 fsync；若磁盘满或权限错误导致审计无法持久化，控制台拒绝新的人工配置写入并告警，既有转发继续。具体目录权限：`/var/lib/yeebox` 0700，策略/备份/安全文件 0600。
- **外部监控**：使用专用只读监控身份或管理员查询 `/api/v1/health`；在独立监控主机验证节点失联告警，不能依赖节点自身宕机时发送通知。
- **降级/退出**：将 `admin.json` 的 `mode` 改为 `readOnly` 后重启（或仅不传 `-admin-config` 启动）可冻结管理写入；退出托管或回退旧版本前先冻结写入、核对操作任务与最新撤销记录，旧版本无法表达的入口限制/封禁/到期条件需先人工处理（参见方案第 11 节）。

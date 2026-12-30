# YeeBox Go 服务端部署说明

本文是 `yeebox-server` 的完整部署手册，涵盖构建、证书、配置、首次初始化、systemd 托管、Web 管理控制台、设备接入、日常运维、备份恢复、升级回滚与故障排查。

> **当前版本变更**：Web 管理端仅使用**用户名 + 密码**登录，已取消客户端证书绑定与 mTLS 要求；`admin.json` 不再包含 `clientCAFile`，`admin init` 不再需要 `-client-cert`/`-cert-fingerprint`。默认单域名（`link.pubapp.dev`）+ Nginx + Web 管理入口 `https://link.pubapp.dev/boss` 的部署见 [../deploy/LINK-PUBAPP.md](../deploy/LINK-PUBAPP.md)；管理 SPA 位于 `/boss/`（旧 `/admin/` 保留兼容别名）。本文中涉及客户端 CA、管理员客户端证书与指纹绑定的旧步骤仅作历史参考，已不再适用。

> 环境约定：**构建环境为 Windows（PowerShell 交叉编译）**，**部署目标为 Ubuntu/Debian Linux（systemd）**。第 4 节给出 Windows 上的测试、交叉编译与上传命令；其余标记为 bash 的部署/运维命令均在 VPS 的 Linux Shell 中执行。

配套文档：

- 服务端功能与协议说明：[README.md](./README.md)
- 简化安装/运维与回退说明：[../deploy/INSTALL.md](../deploy/INSTALL.md)
- 管理端与 SQLite 设计：[../docs/YeeBox-Go管理端二次修改意见与SQLite实施方案.md](../docs/YeeBox-Go管理端二次修改意见与SQLite实施方案.md)
- 示例文件：[../deploy/config.example.json](../deploy/config.example.json)、[../deploy/config.managed.example.json](../deploy/config.managed.example.json)、[../deploy/admin-config.example.json](../deploy/admin-config.example.json)、[../deploy/yeebox.service](../deploy/yeebox.service)

> 文中的 `node.yeebox.test`、`admin.yeebox.test`、`203.0.113.8`、`198.51.100.10`、`18080–18089`、`7443`、`9443` 等均为示例值，部署时请全部替换为实际值。

## 目录

1. [部署架构与运行模式](#1-部署架构与运行模式)
2. [前置条件](#2-前置条件)
3. [证书规划与准备](#3-证书规划与准备)
4. [构建与服务端二进制](#4-构建与服务端二进制)
5. [安装系统用户、目录与文件](#5-安装系统用户目录与文件)
6. [配置文件说明](#6-配置文件说明)
7. [首次初始化](#7-首次初始化)
8. [systemd 服务与启动验证](#8-systemd-服务与启动验证)
9. [通过 SSH 转发访问管理控制台](#9-通过-ssh-转发访问管理控制台)
10. [设备接入与业务上线](#10-设备接入与业务上线)
11. [防火墙与安全加固](#11-防火墙与安全加固)
12. [日常运维](#12-日常运维)
13. [备份与恢复](#13-备份与恢复)
14. [升级与回滚](#14-升级与回滚)
15. [故障排查](#15-故障排查)
16. [卸载](#16-卸载)
17. [附录](#17-附录)

---

## 1. 部署架构与运行模式

### 1.1 组件与端口

YeeBox 节点是一个 TCP 中继服务：设备（ESP32 等）通过 YB/1 协议主动连接节点，上报规则；节点在 `publicBind` 上动态监听授权业务端口，把公网访问转发给设备，再由设备转到内网目标服务。节点只透传 TCP 字节流，不终止业务网站 TLS，也不解析/改写 HTTP。

| 端口/地址 | 用途 | 默认示例 | 暴露范围 |
|---|---|---|---|
| 接入监听 | 设备控制连接（TCP + TLS，YB/1） | `0.0.0.0:7443` | 仅对设备出口 IP 开放（如可控）；至少设备可达 |
| 业务监听 | 动态创建的公网业务入口 | `publicBind:18080–18089` | 仅对真实授权来源开放，不要整段开放 |
| 管理监听 | 内嵌 HTTPS 管理 API 与 SPA `/admin/` | `127.0.0.1:9443` | **仅回环地址**，不开放公网；通过 SSH 本地转发访问 |
| SSH | 运维登录与端口转发 | `22/tcp` | 仅运维来源 IP |

### 1.2 三种运行模式

| 模式 | 主机配置 `config.json` | 管理端 `-admin-config` | 适用场景 |
|---|---|---|---|
| **托管策略 + Web 管理端（推荐）** | 使用 `policyFile` 指向 `<stateDir>/data/yeebox.db`，不含 `devices` | `mode: "manage"` | 全新部署；在控制台登记设备、入口、封禁、告警等 |
| 托管策略，无管理端（headless） | 同上 | 不传 `-admin-config` | 已初始化好策略库后冻结管理面，只保留中继与 CLI 到期执行循环 |
| 旧版内联配置 | 直接包含 `devices` 数组 | 不传（纯中继）或 `mode: "readOnly"`（只读查看旧配置） | 从旧版升级、无需 Web 控制台的简单部署 |

说明：

- 启用托管策略后，即使不启动管理控制台（不传 `-admin-config`），托管策略中的入口授权、封禁、维护窗口、暂停入口、过期等限制仍然生效；CLI 会每 5 秒检查并撤销到期设备授权。
- `mode=readOnly` 允许登录/登出，但阻止所有业务写入，仍执行托管策略；修改 `mode` 需要重启服务生效。
- 全新托管部署无法在无管理端的情况下登记设备，请先在管理控制台完成设备登记（或使用旧版内联配置模式）。
- 不要先按旧版示例启动服务再切托管模式；全新部署直接按本文第 6–8 节的托管配置执行。

### 1.3 状态与持久化

托管模式下所有数据库状态位于 `stateDir`（示例 `/var/lib/yeebox`，权限 `0700`，属主 `yeebox:yeebox`）：

```text
/var/lib/yeebox/
├── data/
│   ├── yeebox.db          # SQLite：策略版本、吊销记录、账户、操作、幂等记录、连接历史、流量/告警、通知状态
│   └── yeebox.db-wal      # SQLite WAL（运行时存在）
│   └── yeebox.db-shm      # SQLite 共享内存（运行时存在）
├── backups/               # 控制台创建/恢复的策略备份（JSON，0600）
├── history/
│   └── audit/             # 逐条 fsync 的审计日志 audit-YYYY-MM-DD.jsonl（0600）
└── exports/               # 导出文件，仅创建者 15 分钟内可下载（0600）
```

其余文件：

```text
/etc/yeebox/               # 主机配置、接入证书（root:yeebox 0750）
/etc/yeebox/admin/         # 管理证书、管理客户端 CA（root:yeebox 0750）
/usr/local/bin/yeebox-server
/etc/systemd/system/yeebox.service
```

---

## 2. 前置条件

1. **服务器**：一台可公网访问的 Linux VPS（Debian 12 / Ubuntu 22.04 或更新版本，systemd），具有 `sudo`/root 权限。资源规格按并发会话、流量和日志留存周期评估。
2. **域名与证书**：
   - 接入证书的域名 A/AAAA 记录指向 VPS（示例 `node.yeebox.test`），具备公信 CA 签发的完整证书链 `fullchain.pem` 与私钥 `privkey.pem`。
   - 管理域名（示例 `admin.yeebox.test`）仅用于运维机本地 hosts 映射 + SSH 转发，**不需要**公网 DNS 解析；需要独立的管理服务端证书、管理客户端 CA，以及每位管理员各自的客户端证书。
3. **构建环境（Windows）**：Windows 10/11 + PowerShell + Go 1.27.5（或与 `server/go.mod` 一致的版本）。使用 `CGO_ENABLED=0 GOOS=linux` 在 Windows 上交叉编译 Linux 二进制，VPS 无需安装 Go；无需 C 编译器（SQLite 驱动为纯 Go）。上传可使用 Windows 自带 OpenSSH（`ssh`/`scp`）或 PuTTY（`pscp`/`plink`）。证书示例命令需要 OpenSSL，可在 WSL、Git Bash（Git for Windows 自带）或 Linux 上执行。
4. **时间同步**：VPS 与设备、运维机均需启用 NTP。证书有效期校验、管理会话过期依赖系统时间。
5. **端口规划**：先确定访问端口（示例 `7443`）、管理端口（示例 `9443`）、业务端口范围（示例 `18080–18089`）以及保留端口（`reservedPorts`，至少包含管理端口和宿主已占用端口）。设备端口范围及策略端口池不得与保留端口、接入监听端口相交。
6. **磁盘空间**：为 SQLite、审计 JSONL、策略备份和导出文件预留充足空间；磁盘写满会导致审计降级并拒绝新的管理写入。

---

## 3. 证书规划与准备

> 本节 OpenSSL 命令为 bash 语法，可在 WSL、Git Bash 或 Linux 上执行（Windows 的 OpenSSL 也可在 `C:\Program Files\Git\usr\bin\openssl.exe` 找到）。生成的文件中，公钥证书/CA 通过 `scp` 上传到 VPS；管理员客户端证书与私钥只留在 Windows 运维机并导入证书存储。

### 3.1 证书清单

| 文件 | 用途 | 签发/来源 | 放置位置 | 权限/属主 |
|---|---|---|---|---|
| `fullchain.pem` / `privkey.pem` | **接入证书**：设备连接 `7443` 时验证节点身份 | 公信 CA（Let's Encrypt 等），SAN 包含接入域名（如 `node.yeebox.test`） | `/etc/yeebox/` | `root:yeebox 0640` |
| `fullchain.pem` / `privkey.pem` | **管理证书**：浏览器访问管理端 | 独立域名（如 `admin.yeebox.test`）的受信任证书或自签/内部 CA，SAN 必须匹配 `origin` 中的主机名 | `/etc/yeebox/admin/` | `root:yeebox 0640` |
| `client-ca.pem` | **管理客户端 CA**：校验管理员客户端证书 | 独立 CA（推荐专用） | `/etc/yeebox/admin/` | `root:yeebox 0644` |
| 管理员客户端证书 + 私钥 | 每位管理员的个人客户端证书，登录时出示并匹配账户绑定的 SHA-256 指纹 | 由管理客户端 CA 签发 | **仅保存在各自运维机**（公钥证书可临时/只读放到节点用于 `admin init`） | 私下妥善保管 |
| CA 私钥 | 签发管理员客户端证书 | 管理客户端 CA 的私钥 | **离线/受保护保存，不要放在 VPS 上** | — |

安全要求：

- 接入证书、管理证书、业务网站证书**不要复用**。
- 管理证书与管理密钥不通过浏览器传输；控制台“证书重载”只重新读取节点本地文件。
- 为每位管理员签发独立客户端证书；账户与证书指纹绑定，私钥只保留在管理员运维机。
- 不要把私钥、token 原值、密码写入脚本参数、Shell 历史、日志或聊天记录。

### 3.2 接入证书

使用已有公信 CA 证书（如 certbot 产出）复制安装：

```bash
sudo install -o root -g yeebox -m 0640 fullchain.pem privkey.pem /etc/yeebox/
```

若使用 Let's Encrypt，用 `--deploy-hook` 在续期后复制文件并热重载，例如在续期 hook 脚本中执行：

```bash
install -o root -g yeebox -m 0640 /etc/letsencrypt/live/node.yeebox.test/fullchain.pem /etc/yeebox/fullchain.pem
install -o root -g yeebox -m 0640 /etc/letsencrypt/live/node.yeebox.test/privkey.pem /etc/yeebox/privkey.pem
sudo -u yeebox /usr/local/bin/yeebox-server check -config /etc/yeebox/config.json -admin-config /etc/yeebox/admin.json
systemctl reload yeebox
```

接入证书只在新的 TLS 握手中生效，不中断既有控制连接与转发会话。

### 3.3 管理服务端证书

可使用公信 CA 或内部 CA 为 `admin.yeebox.test` 签发。若用 OpenSSL 自签（示例，需在运维机/本机信任该证书）。在 Windows 的 Git Bash/WSL 中生成时，先去掉下文 `sudo install` 两行把文件生成到本地临时目录，再用 `scp` 上传到 VPS，然后在 VPS 上执行 `sudo install ...`：

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout admin-server.key -out admin-server.pem \
  -subj "/CN=admin.yeebox.test" \
  -addext "subjectAltName=DNS:admin.yeebox.test" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth"
sudo install -d -o root -g yeebox -m 0750 /etc/yeebox/admin
sudo install -o root -g yeebox -m 0640 admin-server.pem /etc/yeebox/admin/fullchain.pem
sudo install -o root -g yeebox -m 0640 admin-server.key /etc/yeebox/admin/privkey.pem
```

注意：

- `subjectAltName` 必须包含浏览器访问使用的主机名（与 `admin.json` 的 `origin` 一致）；端口由 `origin` 和 SSH 转发决定。
- 自签证书需在每台运维机的系统/浏览器信任库中导入该证书（或导入签发它的内部 CA），**不要**在浏览器里长期跳过证书警告。

### 3.4 管理客户端 CA 与管理员客户端证书

在安全的工作机（不是 VPS）上创建独立客户端 CA：

```bash
openssl req -x509 -newkey rsa:4096 -nodes -days 3650 \
  -keyout yeebox-client-ca.key -out yeebox-client-ca.pem \
  -subj "/CN=YeeBox Admin Client CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
```

为管理员签发客户端证书（示例 `ops-admin`）：

```bash
cat > admin-client.ext <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
EOF
openssl req -newkey rsa:2048 -nodes \
  -keyout admin-client.key -out admin-client.csr \
  -subj "/CN=ops-admin"
openssl x509 -req -in admin-client.csr \
  -CA yeebox-client-ca.pem -CAkey yeebox-client-ca.key -CAcreateserial \
  -out admin-client.pem -days 365 -sha256 -extfile admin-client.ext
```

将 **CA 证书（公钥）** 安装到节点：

```bash
sudo install -o root -g yeebox -m 0644 yeebox-client-ca.pem /etc/yeebox/admin/client-ca.pem
```

将客户端证书与私钥导入运维机浏览器（Linux/macOS/Windows 通用方式之一）：

```bash
openssl pkcs12 -export -out admin-client.p12 \
  -inkey admin-client.key -in admin-client.pem -certfile yeebox-client-ca.pem
```

然后双击/导入 `admin-client.p12` 到当前用户的个人证书存储（Windows：`certmgr.msc` → 个人 → 证书；macOS：钥匙串访问；Linux：浏览器/系统证书库）。Firefox 可在设置中手动导入证书，并确保信任管理服务端证书/CA。导入后妥善保管 `.p12` 与 `.key`，不要留在公共目录。

查看证书 SHA-256 指纹（用于 `admin init -cert-fingerprint`，`:` 分隔/大写均可被接受，服务端会规范化为 64 位小写 hex）：

```bash
openssl x509 -in admin-client.pem -noout -fingerprint -sha256
```

为后续新增管理员签发证书时，重复本节“签发客户端证书 + 导入 ops 机”步骤即可，不要共用同一张客户端证书。

---

## 4. 构建与服务端二进制

**以下构建步骤在 Windows 上完成（PowerShell，交叉编译 Linux 二进制）。** 部署目标 Ubuntu/Debian 上不安装 Go，也不要在 Windows 上直接构建 `.exe` 上传。

### 4.1 先确认 VPS 架构并准备 Windows 环境

在 Windows PowerShell 中确认能通过 SSH 连接 VPS，并查看 VPS CPU 架构：

```powershell
ssh root@<VPS_IP> "uname -m"
```

- 输出 `x86_64` → 构建 `GOARCH=amd64`；
- 输出 `aarch64` / `arm64` → 构建 `GOARCH=arm64`。

Windows 构建机需要：

- Windows 10/11，PowerShell 5.1 或 PowerShell 7+；
- Go 1.27.5（或与 `server/go.mod` 一致的版本），`go version` 可正常输出；
- 上传工具：Windows 自带 OpenSSH 客户端（`ssh`/`scp`）或 PuTTY（`plink`/`pscp`）；
- 可选：Git for Windows / WSL（用于执行第 3 节的 OpenSSL 命令或 Linux 风格脚本）。

不需要 C 编译器：生产构建固定 `CGO_ENABLED=0`（SQLite 使用纯 Go 的 modernc.org/sqlite 驱动）。

### 4.2 在 Windows PowerShell 中测试并交叉编译

```powershell
Set-Location D:\MyProjects\Yee-Box\server

# 基础检查与测试（在 Windows 上可直接运行）
go version
go vet ./...
go test ./...

# 可选：竞态测试需要 CGO + gcc（如 MSYS2 MinGW-w64）；没有 gcc 时跳过，不影响 Linux 部署
# go test -race ./...

# 交叉编译 Linux amd64（x86_64 VPS）
$env:CGO_ENABLED = "0"
$env:GOOS = "linux"
$env:GOARCH = "amd64"
go build -trimpath -ldflags "-s -w -X main.Version=1.0.0" `
  -o .\yeebox-server-linux-amd64 .\cmd\yeebox-server

# 如果 VPS 是 ARM64（aarch64），改为：
# $env:GOARCH = "arm64"
# go build -trimpath -ldflags "-s -w -X main.Version=1.0.0" `
#   -o .\yeebox-server-linux-arm64 .\cmd\yeebox-server

# 清除当前 PowerShell 会话中的交叉编译环境变量
Remove-Item Env:CGO_ENABLED, Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
```

说明：

- `-o` 指定的文件名不要带 `.exe`；在 `GOOS=linux` 下产物是 Linux ELF 二进制。
- `-X main.Version=...` 可自定义版本号，未设置时为默认 `1.0.0`。
- 如果在后续 PowerShell 会话中还要重新构建，重新设置 `$env:GOOS`/`$env:GOARCH`/`$env:CGO_ENABLED` 即可。
- 可选的真实浏览器冒烟测试（需 Node 与 Chrome，默认跳过）：

  ```powershell
  $env:YEEBOX_UI_SMOKE = "1"
  $env:YEEBOX_UI_INTERACT = "1"
  go test ./internal/admin -run TestUIAuthenticatedSmoke -count=1 -v
  Remove-Item Env:YEEBOX_UI_SMOKE, Env:YEEBOX_UI_INTERACT -ErrorAction SilentlyContinue
  ```

  常规部署可跳过。

### 4.3 校验并上传到 VPS

在 4.2 的同一 PowerShell 会话中（工作目录为 `D:\MyProjects\Yee-Box\server`）计算 SHA-256，并上传二进制（同时把远端文件名改为 `yeebox-server`，后续 Linux 命令均使用该名称）以及单元/示例配置：

```powershell
# 记录 SHA-256（小写十六进制）
(Get-FileHash .\yeebox-server-linux-amd64 -Algorithm SHA256).Hash.ToLower()

# 上传二进制到 VPS 的 /tmp/yeebox-server
scp .\yeebox-server-linux-amd64 root@<VPS_IP>:/tmp/yeebox-server

# 上传 systemd 单元与示例配置（deploy 目录在仓库根目录，即 server 的上一级）
scp ..\deploy\yeebox.service ..\deploy\config.managed.example.json ..\deploy\admin-config.example.json root@<VPS_IP>:/tmp/
```

如果使用普通运维用户（`ops`）而非 root，上传到 `ops@<VPS_IP>:/tmp/`，再 SSH 登录后用 `sudo` 完成后续步骤；如使用 PuTTY，对应命令为 `pscp`/`plink`。

在 Windows PowerShell 中登录 VPS：

```powershell
ssh root@<VPS_IP>
```

登录后，在 VPS 的 Linux Shell 中校验产物（后续所有部署命令均在此执行）：

```bash
sha256sum /tmp/yeebox-server          # 必须与 Windows 上 Get-FileHash 的结果一致
chmod +x /tmp/yeebox-server
/tmp/yeebox-server version            # 应输出 yeebox-server 1.0.0 (protocol YB/1, go1.27.x linux/amd64)
```

### 4.4 Windows 构建/传输注意事项

- 必须在 `GOOS=linux` 下构建；不要把 Windows `.exe` 传到 Linux 运行。
- **JSON 配置不要在 Windows 上保存成带 BOM 的 UTF-8**：严格 JSON 解码器不接受 BOM。推荐直接登录 VPS 用 `sudoedit` 编辑 `/etc/yeebox/*.json`；若在 Windows 用编辑器编辑，请选择 “UTF-8（无 BOM）”（VS Code 默认 UTF-8 无 BOM，LF/CRLF 换行均可被接受）。PowerShell 5.1 的 `Set-Content -Encoding utf8` 会写入 BOM，不要用它直接生成最终配置文件。
- 证书、私钥、token 原值、密码尽量通过安全渠道传输；上传完的临时文件（`/tmp/yeebox-server` 等）及时清理。
- Windows 仅用于构建与运维机访问；生产运行时特性（SIGHUP 重载、`RLIMIT_NOFILE` 检查等）以 Linux 目标为准。Windows 上无法运行 `-race` 时可在 WSL 中运行 `go test -race ./...`。
- 如果更偏好 Linux 构建机或 CI，可在 Linux 上执行等价的 `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ...` 命令，产物与本节一致。

---

## 5. 安装系统用户、目录与文件

以下命令在 VPS 上以 root/sudo 执行：

```bash
# 1) 系统用户与组（已存在则跳过）
sudo groupadd --system yeebox
sudo useradd --system --gid yeebox --no-create-home --shell /usr/sbin/nologin yeebox

# 2) 目录与权限
sudo install -d -o root -g yeebox -m 0750 /etc/yeebox
sudo install -d -o root -g yeebox -m 0750 /etc/yeebox/admin
sudo install -d -o yeebox -g yeebox -m 0700 /var/lib/yeebox

# 3) 二进制（4.3 节已上传到 /tmp/yeebox-server）
sudo install -o root -g root -m 0755 /tmp/yeebox-server /usr/local/bin/yeebox-server
/usr/local/bin/yeebox-server version

# 4) 证书文件（按第 3 节准备）
# /etc/yeebox/fullchain.pem、privkey.pem                 -> root:yeebox 0640
# /etc/yeebox/admin/fullchain.pem、privkey.pem           -> root:yeebox 0640
# /etc/yeebox/admin/client-ca.pem                        -> root:yeebox 0644
```

注意：

- 状态相关命令（`db-init`、`admin init`、`db-backup`）必须**以 `yeebox` 用户执行**（`sudo -u yeebox ...`），否则生成的 SQLite/WAL 文件属主可能变成 root，导致服务无法写入。`-client-cert` 指定的 PEM 文件需对 `yeebox` 可读（公钥证书可放到 `/etc/yeebox/admin/` 后设为 `root:yeebox 0640`），或直接改用 `-cert-fingerprint` 避免读取文件。
- `/etc/yeebox` 目录权限 `0750 root:yeebox` 保证 `yeebox` 可读配置与证书，其他本地用户不可读。
- 不要把 `/etc/yeebox`、`/var/lib/yeebox` 设为 `0777` 或让无关用户可写。

---

## 6. 配置文件说明

托管模式需要两个文件：

- 主机配置：`/etc/yeebox/config.json`（示例来源 `deploy/config.managed.example.json`）
- 管理端配置：`/etc/yeebox/admin.json`（示例来源 `deploy/admin-config.example.json`）

主机配置和管理端配置全部使用**严格 JSON** 解析：

- 顶层必须是单个 UTF-8 JSON 对象；
- 不接受注释、尾随逗号、尾随数据；
- 任意深度拒绝重复键、未知字段；
- 字段名大小写精确匹配；
- 整数必须在允许范围内；文件大小上限 1 MiB。

建议先安装示例文件再修改，并保持 `root:yeebox 0640`：

```bash
sudo install -o root -g yeebox -m 0640 /tmp/config.managed.example.json /etc/yeebox/config.json
sudo install -o root -g yeebox -m 0640 /tmp/admin-config.example.json /etc/yeebox/admin.json
sudoedit /etc/yeebox/config.json /etc/yeebox/admin.json
```

> 注意：在 Windows 上编辑好的 JSON 上传前必须保存为 UTF-8 无 BOM；最稳妥的方式是在 VPS 上用 `sudoedit` 直接修改，再由 `check` 校验。

### 6.1 主机配置 `config.json`（托管模式）

示例：

```json
{
  "listen": "0.0.0.0:7443",
  "publicBind": "0.0.0.0",
  "certFile": "/etc/yeebox/fullchain.pem",
  "keyFile": "/etc/yeebox/privkey.pem",
  "reservedPorts": [22, 80, 443, 7443, 9443],
  "maxSessions": 64,
  "maxPending": 16,
  "maxQueued": 32,
  "queueTimeoutMs": 1500,
  "policyFile": "/var/lib/yeebox/data/yeebox.db"
}
```

字段说明：

| 字段 | 必填 | 说明 |
|---|---|---|
| `listen` | 是 | 规范 IPv4 `host:port`，端口 1–65535；设备接入监听地址（示例 `0.0.0.0:7443`） |
| `publicBind` | 是 | 规范单播 IPv4 字面量（如 `0.0.0.0` 或本机某网卡 IP）；业务监听器的绑定地址 |
| `certFile` / `keyFile` | 是 | 可读的 PEM 证书链与私钥，`tls.LoadX509KeyPair` 必须成功且当前在有效期内 |
| `reservedPorts` | 是 | 宿主保留端口列表（1–65535，不重复）；设备端口范围/策略端口池不得与保留端口、`listen` 端口相交。**启用管理端时必须包含管理端口（如 9443）** |
| `maxSessions` | 是 | 节点最大活动会话数，1–1024 |
| `maxPending` | 是 | 节点最大待处理会话数，1–`maxSessions` |
| `maxQueued` | 是 | 节点最大排队数，0–`maxSessions` |
| `queueTimeoutMs` | 是 | 排队超时毫秒，0–2000 |
| `policyFile` | 是（托管模式） | 固定为 `<stateDir>/data/yeebox.db`；相对路径相对于本配置文件所在目录解析；与 `devices` 互斥。必须与 `admin.json` 的 `stateDir` 指向同一个库 |

补充：

- 若要把 `443` 等端口作为业务入口，需确认 VPS 自身未占用该端口，并从 `reservedPorts` 中移除；已存在的策略端口池/入口若占用端口会导致校验失败。
- 文件描述符预算公式：`1 + 设备数 + Σ设备maxRules + 2*maxSessions + maxQueued + 16 + 64`，必须 ≤ `RLIMIT_NOFILE` 软限制。示例 unit 设置 `LimitNOFILE=4096`；超出时提高限制或降低并发/规则上限。

### 6.2 管理端配置 `admin.json`

示例：

```json
{
  "listen": "127.0.0.1:9443",
  "origin": "https://admin.yeebox.test:9443",
  "certFile": "/etc/yeebox/admin/fullchain.pem",
  "keyFile": "/etc/yeebox/admin/privkey.pem",
  "clientCAFile": "/etc/yeebox/admin/client-ca.pem",
  "stateDir": "/var/lib/yeebox",
  "mode": "manage"
}
```

字段说明：

| 字段 | 必填 | 说明 |
|---|---|---|
| `listen` | 是 | 必须为回环地址 `host:port`（如 `127.0.0.1:9443`）；端口必须在主机配置 `reservedPorts` 中，且不得等于接入监听端口或与设备授权端口范围相交 |
| `origin` | 是 | 精确的 HTTPS 源（无路径/查询/片段），必须与浏览器访问地址完全一致（含非默认端口）；用于 `Origin` 校验与 Host 校验 |
| `certFile` / `keyFile` | 是 | 独立的管理 TLS 证书与私钥，加载时校验匹配与有效期 |
| `clientCAFile` | 是 | 管理客户端 CA（PEM）；签发的客户端证书用于管理登录验证 |
| `stateDir` | 是 | 状态目录（示例 `/var/lib/yeebox`），需由服务用户可读写且权限 0700 |
| `mode` | 是 | `manage`（完整管理，需要 `policyFile` 且已 `db-init`）或 `readOnly`（仅查看，拒绝业务写入；登录/登出可用） |
| `monitorTokenHash` | 否 | 64 位小写十六进制 SHA-256 值，用于监控以 `Authorization: Bearer <token>` 访问 `/api/v1/health` |
| `webhookChannels` | 否 | 预置 HTTPS 通知渠道数组；URL 与 `secret` 永不经 API 返回浏览器 |

可选字段示例（放进同一个 JSON 对象）：

```json
"monitorTokenHash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
"webhookChannels": [
  {
    "id": "ops-hook",
    "name": "运维 Webhook",
    "url": "https://hooks.example.com/yeebox",
    "secret": "可选的 HMAC 签名密钥"
  }
]
```

`webhookChannels` 约束：`id` 匹配 `^[a-z0-9][a-z0-9_-]{0,31}$` 且不能为 `inapp`、不可重复；`name` 非空；`url` 必须为 `https://` 且不含用户信息；投递 3 秒超时、不跟随重定向、可选 HMAC 签名。

生成监控 token 与其哈希（示例把明文保存在仅 root 可读的文件中）：

```bash
sudo sh -c 'umask 077; openssl rand -hex 32 > /root/yeebox-monitor.token'
sudo sh -c 'printf "%s" "$(cat /root/yeebox-monitor.token)" | sha256sum'
# 将输出哈希填入 admin.json 的 monitorTokenHash
```

### 6.3 旧版内联配置 `config.json`（可选）

不使用托管策略时，`config.json` 直接包含设备列表，且不能有 `policyFile`：

```json
{
  "listen": "0.0.0.0:7443",
  "publicBind": "0.0.0.0",
  "certFile": "/etc/yeebox/fullchain.pem",
  "keyFile": "/etc/yeebox/privkey.pem",
  "reservedPorts": [22, 80, 443, 7443],
  "maxSessions": 64,
  "maxPending": 16,
  "maxQueued": 32,
  "queueTimeoutMs": 1500,
  "devices": [
    {
      "id": "box-01",
      "enabled": true,
      "tokenHashes": ["<替换为64位小写十六进制SHA-256摘要>"],
      "portRanges": [[18080, 18089]],
      "sourceCidrs": ["203.0.113.8/32"],
      "maxRules": 10,
      "maxSessions": 4,
      "maxPending": 2,
      "maxQueued": 4,
      "bandwidthKbps": 4096
    }
  ]
}
```

设备字段约束：

- `id`：`^[a-z0-9][a-z0-9_-]{0,31}$`，唯一；
- `tokenHashes`：1–2 个 64 位小写十六进制 SHA-256 摘要（第二个用于轮换），示例占位符必须替换，否则 `check` 失败；
- `portRanges`：1–8 个闭区间，位于 1024–65535，互不重叠，且不得包含保留端口/接入监听端口；
- `sourceCidrs`：1–8 个规范网络掩码 IPv4 CIDR，拒绝 `/0`、IPv4-in-IPv6 与重复项；
- `maxRules`：1–min(16, 授权端口数)；`maxSessions`：1–min(4, 节点 `maxSessions`)；`maxPending`：1–设备 `maxSessions`；`maxQueued`：0–设备 `maxSessions`；
- `bandwidthKbps`：0（不限速）或 64–100000。

旧版模式可完全不使用管理端（不传 `-admin-config`），此时 systemd unit 的 `ExecStartPre` / `ExecStart` 要相应去掉 `-admin-config`（见 8.4 节）。也可使用 `admin.json` 的 `mode: "readOnly"` 只读查看旧配置（无需 `policyFile`/`db-init`）。

---

## 7. 首次初始化

托管模式全新部署按以下顺序执行。**管理证书、私钥、客户端 CA 必须已经放到 `/etc/yeebox/admin/`，`config.json` 与 `admin.json` 已按第 6 节修改完成**。所有命令以 `yeebox` 用户执行。

### 7.1 初始化 SQLite 策略库

确认 `config.json` 的 `policyFile` 等于 `<admin.json stateDir>/data/yeebox.db`（示例 `/var/lib/yeebox/data/yeebox.db`）。

```bash
sudo -u yeebox /usr/local/bin/yeebox-server db-init \
  -config /etc/yeebox/config.json \
  -admin-config /etc/yeebox/admin.json
```

预期输出：

```text
SQLite initialized: /var/lib/yeebox/data/yeebox.db (version 1, 0 devices)
```

说明：

- 创建策略版本 1 和空设备列表；重复执行会拒绝覆盖（`SQLite policy already exists`）。
- `db-init` 会同时校验主机配置、管理端配置、证书文件以及 `policyFile` 位置一致性。
- 若先执行了 `admin init` 再执行 `db-init`，只要策略头不存在仍可初始化，但推荐严格按本节顺序操作。

### 7.2 严格校验配置

```bash
sudo -u yeebox /usr/local/bin/yeebox-server check \
  -config /etc/yeebox/config.json \
  -admin-config /etc/yeebox/admin.json
```

成功时输出类似：

```text
config OK: listen=0.0.0.0:7443 publicBind=0.0.0.0 devices=0 reservedPorts=5 descriptorBudget=241 policyVersion=1 admin=127.0.0.1:9443 mode=manage origin=https://admin.yeebox.test:9443
```

`check` 与 `serve` 共用严格解析与校验逻辑：会检查证书/私钥匹配与有效期、端口冲突、FD 预算（Unix 上对比 `RLIMIT_NOFILE` 软限制）、策略库可读且合法、管理端监听端口已列入 `reservedPorts` 等。每次修改配置、证书或升级前都应先运行 `check`。

### 7.3 创建首个系统管理员

```bash
sudo -u yeebox /usr/local/bin/yeebox-server admin init \
  -admin-config /etc/yeebox/admin.json \
  -username root \
  -display-name "值班管理员" \
  -client-cert /etc/yeebox/admin/ops-admin.pem
```

- `-client-cert PATH`：PEM 格式客户端证书（公钥证书即可；`yeebox-server` 读取首个证书块并计算 SHA-256 指纹），可重复传入或逗号分隔；文件需对 `yeebox` 可读。也可用 `-cert-fingerprint HEX`（可重复或逗号分隔，大小写与 `:` 均可）。
- 密码输入：交互输入并重复输入（12–128 字符，无默认密码）；非交互场景可用 `-password-file PATH`（文件内容为密码，`yeebox` 可读，建议 `0600`，用完立即删除）。
- 创建成功输出 `admin created: username=root role=system_admin boundCertificates=1`。
- 若已有任何管理账户会失败（`management accounts are already initialised`）；其他管理员由系统管理员在控制台“账户权限”中创建（生成 15 分钟单次激活码，由绑定客户端证书的持有人在 `/admin/` 激活并设置个人密码）。
- 如果服务已在运行，执行 `admin init` 后需要重启服务（`systemctl restart yeebox`）才能加载新账户；推荐在首次启动服务前完成本步骤。

### 7.4 可选：为管理员准备好客户端证书

`admin init` 中传入的客户端证书必须与之后浏览器登录时出示的证书是同一张（同一 SHA-256 指纹）。若在节点上临时放置了 `ops-admin.pem`，初始化后可保留（公钥证书不敏感）或删除；私钥绝不要上传到节点。

---

## 8. systemd 服务与启动验证

### 8.1 服务单元

仓库根目录自带 `deploy/yeebox.service`（即 `../deploy/yeebox.service`）：

```ini
[Unit]
Description=YeeBox TCP relay and management console
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=yeebox
Group=yeebox
StateDirectory=yeebox
StateDirectoryMode=0700
ExecStartPre=/usr/local/bin/yeebox-server check -config /etc/yeebox/config.json -admin-config /etc/yeebox/admin.json
ExecStart=/usr/local/bin/yeebox-server serve -config /etc/yeebox/config.json -admin-config /etc/yeebox/admin.json
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
LimitNOFILE=4096

[Install]
WantedBy=multi-user.target
```

要点：

- `ExecStartPre` 会在启动前再次执行 `check`，失败则拒绝启动；因此配置/证书/策略库必须先通过校验。
- `StateDirectory=yeebox` 自动创建 `/var/lib/yeebox`（`yeebox:yeebox 0700`）并在 `ProtectSystem=strict` 下赋予写权限。
- **如果 `admin.json` 的 `stateDir` 不是 `/var/lib/yeebox`**：预先创建该目录并 `chown yeebox:yeebox`、`chmod 0700`，并在 unit 中增加 `ReadWritePaths=/你的/stateDir`（或把 `StateDirectory` 调整为对应目录），否则服务无法写入数据库。
- `LimitNOFILE=4096` 需 ≥ 配置的 FD 预算；超限时调大该值并 `systemctl daemon-reload`，或降低 `maxSessions`/`maxRules`/`maxQueued`。
- `Restart=on-failure` 每 3 秒重试；`TimeoutStopSec=15` 为 10 秒优雅排空留出余量。
- 若使用旧版无管理端模式，删除两处 `-admin-config /etc/yeebox/admin.json` 参数，并相应调整 `ExecStartPre`/`ExecStart`。

### 8.2 安装并启动服务

```bash
sudo install -o root -g root -m 0644 /tmp/yeebox.service /etc/systemd/system/yeebox.service
sudo systemctl daemon-reload
sudo systemctl enable --now yeebox
sudo systemctl status yeebox --no-pager
```

确认服务正常启动并完成第 7 节初始化后，可清理上传的临时文件：

```bash
sudo rm -f /tmp/yeebox-server /tmp/yeebox.service /tmp/config.managed.example.json /tmp/admin-config.example.json
```

### 8.3 启动验证

```bash
sudo journalctl -u yeebox -n 80 --no-pager
sudo ss -lntp | grep -E ':(7443|9443)\b'
```

预期：

- 日志出现 `event=started`（包含 `listen`、`protocol=YB/1`）以及 `event=admin_started`（包含管理监听地址、`mode`、`origin`）。
- `ss` 显示接入端口监听在 `0.0.0.0:7443`（或配置的地址），管理端口**只**监听在 `127.0.0.1:9443`。
- 若使用 `monitorTokenHash`，在 VPS 上验证健康接口：

  ```bash
  curl --resolve admin.yeebox.test:9443:127.0.0.1 \
    https://admin.yeebox.test:9443/api/v1/health \
    -H "Authorization: Bearer $(sudo cat /root/yeebox-monitor.token)"
  ```

  若管理证书是自签/内部 CA，需在 curl 上增加 `--cacert /path/to/admin-ca.pem` 或信任签发证书。预期返回包含 `"alive":true`、`"policyLoaded":true`、`"mode":"manage"`，`sampleFresh` 在 15 秒内为 `true`。

- 停止行为：`systemctl stop yeebox`（SIGTERM）时停止接受新连接、关闭业务监听、取消排队/待配对会话，保留控制连接心跳/PONG，让已配对活动会话最多排空 10 秒后退出；第二次 SIGTERM 立即强制退出（非零退出码）。

---

## 9. 通过 SSH 转发访问管理控制台

管理监听只绑定回环地址，**不要**通过防火墙把 `9443` 暴露到公网。使用 SSH 本地端口转发访问。

### 9.1 运维机准备 hosts

- Linux/macOS：

  ```bash
  echo '127.0.0.1 admin.yeebox.test' | sudo tee -a /etc/hosts
  ```

- Windows（管理员 PowerShell/记事本）：

  在 `C:\Windows\System32\drivers\etc\hosts` 中添加：

  ```text
  127.0.0.1 admin.yeebox.test
  ```

`admin.yeebox.test` 必须与 `admin.json` 的 `origin` 主机名以及管理证书 SAN 完全一致。

### 9.2 建立 SSH 本地转发

在运维机执行并保持会话（Windows PowerShell/Windows Terminal 中命令完全相同，使用 Windows 自带 OpenSSH 客户端）：

```bash
ssh -N -L 127.0.0.1:9443:127.0.0.1:9443 ops@<VPS_IP>
```

- `-L` 左侧为运维机本地地址（显式写 `127.0.0.1`，不要绑定 `0.0.0.0`）；右侧为 VPS 上管理监听地址。
- Windows 上首次使用 SSH 可用 `ssh-keygen -t ed25519` 生成密钥，并把 `%USERPROFILE%\.ssh\id_ed25519.pub` 内容追加到 VPS 的 `~/.ssh/authorized_keys`；如使用 PuTTY，可将本地转发配置为 `127.0.0.1:9443 → 127.0.0.1:9443`。
- 如 SSH 端口非 22，追加 `-p <port>`。
- 可使用 `autossh` 或 SSH 配置保持隧道稳定；关闭终端即断开隧道。
- 如管理端口不是 9443，需同时修改 `admin.json` 的 `listen`、`origin`、主机 `reservedPorts`、管理证书/访问 URL 以及 SSH 转发两端端口。

### 9.3 浏览器登录

1. 打开 `https://admin.yeebox.test:9443/admin/`。
2. 浏览器提示选择客户端证书时，选择导入的个人客户端证书（如 `ops-admin`）；证书必须由 `clientCAFile` 签发且其 SHA-256 指纹已绑定到账户。
3. 输入用户名（如 `root`）与个人密码登录。
4. 首次登录后按控制台指示完成设备登记等操作。

安全与会话说明：

- 未登录访问根路径会重定向到 `/admin/`；SPA 使用严格 CSP（`script-src 'self'; style-src 'self'`）。
- 会话 Cookie `__Host-yeebox_admin` 为 `Secure; HttpOnly; SameSite=Strict; Path=/`，空闲 30 分钟 / 绝对 12 小时过期；后台轮询不续期空闲。
- 不要把管理监听改为非回环地址（配置校验会拒绝）；不要在公网安全组/防火墙放行 9443。
- 敏感变更（停用/退役/移组设备、放宽来源、撤销凭据、节点策略、证书重载、恢复备份等）需要填写原因并在 5 分钟内重新输入密码；启用双人审批（`node.twoPersonApproval`）后需另一名有权限管理员批准。
- 浏览器报 `Origin`/Host 校验失败时，检查 URL 主机名、端口是否与 `origin` 完全相同，以及 hosts 和 SSH 转发是否生效。

---

## 10. 设备接入与业务上线

### 10.1 生成设备 token

在节点上执行（任意用户可执行，不依赖配置/状态库；只输出一次，不写日志）：

```bash
/usr/local/bin/yeebox-server token new
```

输出包含：

- `YeeBox device token (shown once; enter on the device):` 后的 43 字符 Base64URL 原值：**录入设备 Web 配置**；
- `tokenHash (...)` 后的 64 位小写十六进制 SHA-256 摘要：**粘贴到管理控制台的设备凭据登记**。

不要把原值 token 写入配置、脚本、日志或聊天记录。每个设备使用独立 token；可生成第二个备用 token 用于轮换。

### 10.2 在管理控制台登记设备

登录控制台后：

1. 进入“设备”相关页面，登记新设备：设备 `id`（`^[a-z0-9][a-z0-9_-]{0,31}$`）、启用状态、`tokenHash`（上一步摘要）、授权端口范围/端口池、授权来源 CIDR、`maxRules`、`maxSessions`、`maxPending`、`maxQueued`、`bandwidthKbps` 等；可按模板/分组组织。
2. 通过统一变更流程：预览差异与影响 → 填写原因/确认 → （如需）重新认证/双人审批 → 应用。
3. 策略版本会原子提交到 SQLite；应用后运行时立即生效。

### 10.3 配置设备端

在 ESP32 等设备的 Web 配置页填写：

- 节点地址/域名（与接入证书 SAN 匹配，如 `node.yeebox.test`）；
- 接入端口（示例 `7443`）；
- 设备 token 原值（10.1 生成）；
- TLS 校验配置（信任接入证书链/根，不要关闭证书验证）；
- 设备侧规则/端口映射（公网端口需落在节点授权的端口范围内）。

保存并重连。设备上线后节点日志应出现：

```text
event=control_auth_ok
event=rule_sync
event=rule_bind          # 绑定成功时出现，含端口/规则信息
```

### 10.4 验收

1. 在节点确认业务端口已监听：

   ```bash
   sudo ss -lntp | grep -E ':(7443|18080|18081)\b'
   ```

2. 从授权来源（`sourceCidrs` 内）访问业务服务，例如：

   ```bash
   curl -4 --connect-timeout 5 --max-time 25 -i http://web.example.com:18080/health
   curl -4 --connect-timeout 20 --max-time 30 -i https://app.example.com:18081/health
   ```

   节点只透传 TCP 字节流，业务 HTTPS 由目标服务自行终止；HTTPS 证书问题应排查目标服务，而不是节点接入证书。

3. 从未授权来源访问应被拒绝；如预期间被防火墙拦截，可在隔离环境验证应用层 ACL，日志关注 `event=rule_acl_deny`。
4. 日志按 `event,deviceId,ruleId,sessionId,code,durationMs,bytesUp,bytesDown` 检索，定位问题见第 15 节。

### 10.5 防火墙同步

云安全组和主机防火墙只开放：

- 设备可达的接入端口 `7443`（如设备出口 IP 固定，进一步限制来源）；
- 实际需要对外提供的业务端口（如 `18080`、`18081`），限制到真实授权来源；
- 运维 SSH 来源。

**不要**按 `portRanges` 整段开放防火墙，也不要开放 `9443`。

---

## 11. 防火墙与安全加固

### 11.1 主机防火墙示例（ufw）

```bash
# 默认拒绝入站；先放行 SSH，避免自锁
sudo ufw default deny incoming
sudo ufw allow from 198.51.100.10 to any port 22 proto tcp

# 设备接入端口
sudo ufw allow 7443/tcp

# 仅授权来源访问具体业务端口；端口请按实际替换
sudo ufw allow from 203.0.113.8 to any port 18080 proto tcp
sudo ufw allow from 203.0.113.8 to any port 18081 proto tcp

sudo ufw enable
sudo ufw status verbose
```

云厂商安全组需同步配置；规则不一致时以更严格者为准。禁止放行 `9443`（管理端仅回环 + SSH 转发）。

### 11.2 系统与账户加固

- SSH 仅允许密钥登录，限制来源 IP；按需关闭密码认证（确认密钥可用后再改）。
- 保持 NTP 时间同步（如 `timedatectl status`）。
- 文件权限检查：

  ```bash
  sudo find /etc/yeebox /var/lib/yeebox -maxdepth 3 -printf '%M %u:%g %p\n'
  ```

  期望 `/etc/yeebox*` 为 `root:yeebox 0750/0640`，`/var/lib/yeebox` 为 `yeebox:yeebox 0700`，数据库/审计/备份文件无组外可读权限。
- 服务单元已启用 `NoNewPrivileges=true`、`PrivateTmp=true`、`ProtectSystem=strict`、`ProtectHome=true`、`StateDirectory` 与 `LimitNOFILE`；避免为方便而改成 `ProtectSystem=false`。
- 控制台使用最小权限角色：`system_admin`、`device_admin`（分组限定）、`operator`（分组限定、单 IP 临时封禁最长 1 小时）、`viewer`、`auditor`；管理员一人一证书；按需启用双人审批。
- 监控 token 明文只保存在监控系统/受保护文件；`admin.json` 中只存哈希。`admin.json` 若包含 Webhook `secret`，按敏感文件保护（0640）。
- 定期备份并加密保存（见第 13 节）；备份包含凭据摘要、账户哈希、历史与审计数据。
- 审计日志位于 `/var/lib/yeebox/history/audit/`，逐条 fsync；监控磁盘余量。若审计无法持久化（磁盘满/权限错误），控制台会拒绝新的人工配置写入（503 `AUDIT_DEGRADED`）并告警，既有转发继续；修复磁盘/权限后成功写入审计会自动恢复。

---

## 12. 日常运维

### 12.1 常用 systemd 命令

| 操作 | 命令 |
|---|---|
| 启动/停止/重启 | `sudo systemctl start\|stop\|restart yeebox` |
| 重载主机配置/接入证书（SIGHUP） | `sudo systemctl reload yeebox` |
| 状态 | `sudo systemctl status yeebox --no-pager` |
| 实时日志 | `sudo journalctl -u yeebox -f` |
| 最近日志 | `sudo journalctl -u yeebox -n 100 --no-pager` |
| 校验配置（不启动） | `sudo -u yeebox /usr/local/bin/yeebox-server check -config /etc/yeebox/config.json -admin-config /etc/yeebox/admin.json` |
| 查看端口 | `sudo ss -lntp` |

### 12.2 热重载（SIGHUP）行为

- `systemctl reload yeebox` 触发 `SIGHUP`：加载并校验候选主机配置（含接入证书、节点限额、`publicBind` 等），并在托管模式下重新编译/应用策略库；成功后记录 `event=reload_ok`，失败保留旧配置并记录 `event=reload_failed`（服务继续按旧配置运行）。
- 修改 `listen`（接入监听地址）会以需要重启失败，必须 `systemctl restart yeebox`。
- 修改 `policyFile` 或 `stateDir` 同样需要重启，并可能要求重新执行 `db-init`（新库）。
- **`admin.json` 不随 SIGHUP 重载**：修改 `mode`、`listen`、`origin`、`certFile`/`keyFile`、`clientCAFile`、`stateDir`、`monitorTokenHash`、`webhookChannels` 后需重启服务。管理服务端证书替换后，可通过控制台“证书重载”（动作 `certificate.reload`，`which=admin`，需重新认证）热重载，无需重启；失败保留旧证书并产生安全事件。
- 接入证书可通过 `SIGHUP`（或控制台 `certificate.reload` 的 access 动作）重载，仅影响新握手。
- 设备策略变更（凭据、启用/停用、端口范围、来源 CIDR、各项配额）通过控制台应用后即时生效：撤销当前凭据/停用/删除/改策略会撤销该设备控制代，关闭监听并取消排队/配对/活动会话；只是增删未使用的备用 token 摘要不会打断在线设备。降低节点配额只限制新准入，存量会话自然排空。

### 12.3 token 轮换

托管模式（推荐，不中断在线设备）：

1. 生成新 token：`/usr/local/bin/yeebox-server token new`，记录原值与摘要。
2. 在控制台设备详情的凭据中新增 `tokenHash`（保留旧摘要），通过变更流程应用。
3. 在设备端填入**新原值**并保存重连，确认新连接上线（`event=control_auth_ok`）。
4. 在控制台删除旧 `tokenHash` 并应用；仍使用旧凭据的控制连接会被撤销（`event=control_closed`，相关监听/会话释放）。

旧版内联模式：

1. `token new` 生成新 token，将新摘要追加到设备 `tokenHashes`（最多 2 个），`check` 通过后 `systemctl reload yeebox`（确认 `reload_ok` 且不撤销在线设备）。
2. 设备端保存新原值并重连。
3. 从 `tokenHashes` 删除旧摘要，`check` 后 reload；旧凭据在线控制代被撤销。
4. 不要为“恢复服务”重新启用已撤销的摘要；已撤销凭据和退役内部设备身份被 SQLite 吊销台账阻止通过备份/导入恢复。

### 12.4 日志与监控

- 应用日志使用 `log/slog` 文本格式输出到 stderr，由 systemd journal 收集。结构化字段包含 `event`、`deviceId`、`controlId`、`ruleId`、`gen`、`sessionId`、`code`、`durationMs`、`bytesUp`、`bytesDown` 等；token、票据与负载字节永不记录。
- 常用排障：

  ```bash
  sudo journalctl -u yeebox --since '30 min ago' --no-pager | grep -E 'started|reload_|control_auth|rule_sync|rule_bind|rule_down|auth_failed|control_paused|heartbeat_timeout'
  sudo journalctl -u yeebox -n 200 --no-pager | grep 'event=rule_acl_deny'
  ```

- 外部监控：使用监控 token 定期请求 `/api/v1/health`（检查 `alive`、`policyLoaded`、`sampleFresh`、`sampleAgeSec`），并在独立监控主机验证失联告警。节点自身宕机时无法发出通知，不能只依赖节点内告警。
- 控制台内告警规则支持去重、确认/指派/静默（必须填写原因与截止时间）、站内记录与 HTTPS Webhook 投递（3 秒超时、不跟随重定向、可选 HMAC）；可在“通知策略”测试渠道。
- 磁盘与备份监控：关注 `/var/lib/yeebox` 所在文件系统使用率；磁盘满会导致审计降级和 SQLite 写入失败。

---

## 13. 备份与恢复

### 13.1 需要备份的内容

| 内容 | 位置 | 说明 |
|---|---|---|
| SQLite 全库 | `/var/lib/yeebox/data/yeebox.db`（拷贝需用 `db-backup`） | 策略、吊销台账、账户、操作、历史、流量、告警等全部状态 |
| 审计日志 | `/var/lib/yeebox/history/audit/` | 独立 JSONL 文件，不包含在 SQLite 备份中 |
| 配置与证书 | `/etc/yeebox/`（`config.json`、`admin.json`、证书/私钥、CA） | 含私钥，务必加密保护 |
| 策略备份 JSON（可选） | `/var/lib/yeebox/backups/` | 控制台策略备份，文件 0600 |
| 版本与二进制 | `yeebox-server version` 输出/二进制副本 | 用于回滚到相同版本 |

控制台“备份恢复”页面的备份/历史版本**仅包含策略**，会生成新版本并过滤已撤销凭据、退役设备、过期封禁/维护窗口；它不替代整库备份（账户、审计、历史、流量、告警状态需要 `db-backup`）。

### 13.2 全库备份（推荐定时执行）

`db-backup` 使用 SQLite `VACUUM INTO` 生成一致的独立快照（包含 WAL 已提交内容），可在服务运行时执行；目标必须是**不存在的新文件**。建议以 `yeebox` 用户执行并写入专用备份目录：

```bash
sudo install -d -o yeebox -g yeebox -m 0700 /var/backups/yeebox
sudo -u yeebox /usr/local/bin/yeebox-server db-backup \
  -state-dir /var/lib/yeebox \
  -out "/var/backups/yeebox/yeebox-$(date -u +%Y%m%dT%H%M%SZ).db"
ls -l /var/backups/yeebox
```

定时备份示例（`/etc/cron.d/yeebox-backup`，root 所有 `0644`；确保 `/var/backups/yeebox` 存在且属主 `yeebox:yeebox 0700`）：

```cron
15 3 * * * yeebox /usr/local/bin/yeebox-server db-backup -state-dir /var/lib/yeebox -out /var/backups/yeebox/yeebox-$(date -u +\%Y\%m\%dT\%H\%M\%SZ).db >/dev/null 2>&1
```

同时建议：

- 定期将备份复制到异机/对象存储并加密（备份含账户口令哈希、证书指纹、设备凭据摘要、历史与审计数据）；
- 设置保留周期与磁盘告警；
- 将 `/etc/yeebox`（配置与证书）单独加密备份；审计目录按留存要求归档；
- 定期在隔离环境演练恢复，验证备份可用。

### 13.3 整库恢复

> 警告：整库备份是某一时刻的完整快照。恢复旧快照会把账户、设备凭据摘要、策略与**吊销台账**恢复到备份时刻的状态，可能使备份之后撤销的凭据重新存在。恢复后必须核对/轮换账户密码、设备 token、封禁与吊销记录；不要在未核对的情况下直接对外提供服务。审计 JSONL 文件独立存放，整库恢复不会回滚它们。

步骤：

```bash
# 1) 停止服务（给出优雅排空时间）
sudo systemctl stop yeebox

# 2) 保留当前现场以便回退（包括 -wal/-shm，如有）
sudo cp -a /var/lib/yeebox/data /var/lib/yeebox/data.before-restore.$(date -u +%Y%m%dT%H%M%SZ)

# 3) 放置备份库，清理旧 WAL/SHM，保证权限正确
sudo rm -f /var/lib/yeebox/data/yeebox.db-wal /var/lib/yeebox/data/yeebox.db-shm
sudo install -o yeebox -g yeebox -m 0600 /var/backups/yeebox/yeebox-<时间戳>.db /var/lib/yeebox/data/yeebox.db

# 4) 校验与启动
sudo -u yeebox /usr/local/bin/yeebox-server check -config /etc/yeebox/config.json -admin-config /etc/yeebox/admin.json
sudo systemctl start yeebox
sudo systemctl status yeebox --no-pager
sudo journalctl -u yeebox -n 50 --no-pager
```

恢复后：

- 通过 SSH 隧道登录控制台，核对设备/入口/策略版本、账户与证书绑定、告警与操作任务；
- 检查并轮换可能因回退而“复活”的 token、账户密码、客户端证书与 Webhook secret；
- 重新执行授权来源与未授权来源访问测试；
- 如有异常可再次停止服务并换回 `data.before-restore.*`。

### 13.4 迁移到新服务器

1. 在新机按第 4–5 节安装相同版本二进制、用户、目录、配置与证书；
2. 将旧机最新 `db-backup` 快照放到新机 `/var/lib/yeebox/data/yeebox.db`（属主 `yeebox:yeebox 0600`）；同步 `/var/lib/yeebox/history/audit/` 和 `/etc/yeebox/`；
3. `check` 通过后启动新机；
4. 切换 DNS/公网 IP 与防火墙（接入端口 `7443` 与业务端口）到新机；确认设备重新连接与新业务监听；
5. 旧机停止服务并保留一段时间备份后下线。

---

## 14. 升级与回滚

### 14.1 升级前准备

1. 全库备份：

   ```bash
   sudo -u yeebox /usr/local/bin/yeebox-server db-backup \
     -state-dir /var/lib/yeebox \
     -out "/var/backups/yeebox/pre-upgrade-$(date -u +%Y%m%dT%H%M%SZ).db"
   ```

2. 备份配置与证书（加密保存），并保留旧二进制副本：

   ```bash
   sudo cp -a /etc/yeebox /root/yeebox-etc-backup-$(date -u +%Y%m%dT%H%M%SZ)
   sudo cp -a /usr/local/bin/yeebox-server /usr/local/bin/yeebox-server.bak
   ```

3. 记录当前版本：`/usr/local/bin/yeebox-server version`。

### 14.2 升级步骤

1. 在 Windows 构建机的 `server/` 目录获取新代码并测试（PowerShell）：

   ```powershell
   Set-Location D:\MyProjects\Yee-Box\server
   go vet ./...
   go test ./...
   ```

2. 按 4.2 节在 Windows PowerShell 中交叉编译新的 Linux 二进制（`CGO_ENABLED=0`、`GOOS=linux`），用 `Get-FileHash` 记录 SHA-256，`scp` 上传为 VPS 的 `/tmp/yeebox-server`，并在 VPS 上用 `sha256sum /tmp/yeebox-server` 核对一致。
3. 先对新二进制做配置校验（不会启动服务）：

   ```bash
   /tmp/yeebox-server check -config /etc/yeebox/config.json -admin-config /etc/yeebox/admin.json
   ```

4. 原子替换并重启（同一文件系统内 `mv` 原子替换）：

   ```bash
   sudo install -o root -g root -m 0755 /tmp/yeebox-server /usr/local/bin/yeebox-server.new
   sudo mv /usr/local/bin/yeebox-server.new /usr/local/bin/yeebox-server
   sudo systemctl restart yeebox
   ```

5. 验证：

   ```bash
   sudo systemctl status yeebox --no-pager
   sudo journalctl -u yeebox -n 80 --no-pager
   sudo ss -lntp | grep -E ':(7443|9443)\b'
   ```

   确认 `started`、`admin_started` 无错误，`/api/v1/health` 正常，并重新执行第 10.4 节业务访问检查。

### 14.3 回滚

- **二进制回滚**：

  ```bash
  sudo mv /usr/local/bin/yeebox-server.bak /usr/local/bin/yeebox-server
  sudo systemctl restart yeebox
  ```

- **配置/证书回滚**：恢复备份的 `/etc/yeebox/` 内容，先 `check` 再 `systemctl reload yeebox`（涉及 `admin.json`/`listen`/`stateDir` 改动则重启）。
- **数据库回滚**：只有在新版本修改了数据库结构或数据损坏时才需要；按 13.3 节用升级前快照恢复。数据库 schema 版本不匹配时二进制会报错（如 `unsupported SQLite schema`），应使用匹配该数据库的新版本二进制，不要用旧二进制硬开新库。
- 回滚后同样核对服务状态、日志事件、监听端口、管理与业务访问，以及授权/未授权来源测试；若故障与已撤销凭据有关，**不要**重新启用已撤销摘要，应按 12.3 节重新签发并轮换。

---

## 15. 故障排查

### 15.1 常见启动/校验错误

| 现象/日志 | 可能原因 | 处理 |
|---|---|---|
| `managed SQLite policy does not exist; run db-init first (...)` | 尚未执行 `db-init` 或 `policyFile` 路径不对 | 确认 `policyFile` = `<stateDir>/data/yeebox.db`，以 `yeebox` 执行 `db-init` |
| `admin listen port 9443 must be listed in host reservedPorts` | 主机配置缺少管理端口 | 在 `config.json` 的 `reservedPorts` 加入 `9443`，重新 `check` |
| `admin listen port ... conflicts with access listen port` / `intersects device ... portRanges` | 管理端口与接入/业务端口冲突 | 修改管理端口或调整设备端口范围/策略端口池（已存在的策略冲突需先在控制台/旧配置中调整） |
| `policyFile ... must match admin stateDir policy file ...` | 主机 `policyFile` 与 `admin.json` 的 `stateDir` 不一致 | 将 `policyFile` 设为 `<stateDir>/data/yeebox.db`（绝对路径推荐） |
| `descriptor budget N exceeds RLIMIT_NOFILE soft limit M` | FD 预算超出软限制 | unit 中调大 `LimitNOFILE`（并 `systemctl daemon-reload`），或降低 `maxSessions`/`maxRules`/`maxQueued`；手工运行 `check` 时先 `ulimit -Sn` 调大 |
| `certFile: certificate has expired` / `not yet valid` / `invalid TLS certificate or private key` | 证书过期、不匹配、路径错误或不可读 | 检查有效期、`fullchain`+`privkey` 配对与文件权限（`root:yeebox 0640`、`yeebox` 可读），续期后 `check` |
| `invalid JSON` / `unknown field` / `duplicate` / `missing required field` | JSON 不严格：注释、尾随逗号、未知/重复字段、字段大小写错误、缺少必填项 | 对照第 6 节修正；使用 `python3 -m json.tool` 或 `jq` 初步检查语法（注意 `jq` 不检测重复键） |
| `policyFile and devices are mutually exclusive` | 托管模式仍保留 `devices` | 从 `config.json` 删除 `devices` 数组 |
| `admin manage mode requires a managed policyFile` | `mode=manage` 但未配置 `policyFile` | 使用托管配置文件并 `db-init`；旧版内联配置只能用 `readOnly` 或去掉 `-admin-config` |
| `admin init failed: management accounts are already initialised` | 已初始化过管理账户 | 使用已有账户在控制台管理；或从备份恢复；不要尝试重复初始化覆盖 |
| `SQLite policy already exists` | 重复 `db-init` | 正常保护；不要重复初始化，直接启动或从备份恢复 |
| `unsupported SQLite schema N` | 二进制版本旧于数据库 schema | 使用匹配/更新的二进制版本 |

### 15.2 systemd 启动失败

| 现象 | 排查 |
|---|---|
| `status=203/EXEC` 或服务立即退出 | 检查 `/usr/local/bin/yeebox-server` 是否存在且可执行、是否与平台架构匹配（`file`、`./yeebox-server version`） |
| `ExecStartPre` 失败导致不启动 | 手动以 `yeebox` 用户执行 `check`，按输出修正配置/证书/权限/策略库 |
| `permission denied` 读取证书/配置 | `/etc/yeebox` 目录需 `0750 root:yeebox`，配置与私钥 `0640 root:yeebox`，`client-ca.pem` `0644 root:yeebox` |
| 无法写入 `yeebox.db` / `history/audit` | `/var/lib/yeebox` 必须 `yeebox:yeebox 0700`；状态初始化命令是否误用 root 执行导致文件属主错误；自定义 `stateDir` 时是否配置了 `ReadWritePaths`/`StateDirectory` |
| 反复重启 | `journalctl -u yeebox -n 100 --no-pager` 查看错误；修复后 `systemctl restart yeebox` |
| 修改 unit 后未生效 | `sudo systemctl daemon-reload && sudo systemctl restart yeebox` |

### 15.3 无法访问管理控制台

| 现象 | 检查/处理 |
|---|---|
| 浏览器连接被拒绝/超时 | SSH 隧道是否保持运行；VPS 上 `sudo ss -lntp \| grep 9443` 是否只听 `127.0.0.1`；hosts 是否把 `admin.yeebox.test` 指向 `127.0.0.1`；SSH 转发端口两端是否一致 |
| 证书不受信任/名称不匹配 | 管理证书 SAN 必须包含访问主机名；自签/内部 CA 需导入运维机信任库，或改用受信任证书；不要长期忽略警告 |
| 403 / `Origin` 或 Host 校验失败 | 浏览器地址必须与 `admin.json` 的 `origin` 完全一致（含端口；若用 443 则省略 `:443`）；修改后需重启服务 |
| 登录 401/403 | 是否选择了由 `clientCAFile` 签发且指纹已绑定到账户的客户端证书；用户名/密码是否正确；账户是否被禁用/待激活；时间是否同步；客户端证书是否过期 |
| 浏览器没有弹出客户端证书 | 证书是否已导入系统/浏览器个人证书库并包含私钥；Firefox 是否在隐私与安全中配置了证书；重新打开浏览器重试 |
| 登录后很快退出 | 会话空闲 30 分钟/绝对 12 小时过期；检查系统时间与浏览器时间；`X-YB-Poll` 后台轮询不续期空闲 |
| 敏感操作被拒绝 | 需在 5 分钟内重新认证（`POST /api/v1/auth/reauth`）；确认原因/确认项/审批；查看错误码 |
| 写入返回 503 `AUDIT_DEGRADED` | 审计目录不可写或磁盘满：检查 `df -h`、`/var/lib/yeebox/history/audit/` 权限与空间；恢复后成功写入会自动解除降级 |
| 页面资源异常/脚本不加载 | 严格 CSP 只允许同源脚本/样式；确认通过 `/admin/` 访问且代理未改写响应；查看浏览器控制台与 `journalctl` |

### 15.4 设备无法上线或业务不通

| 现象 | 检查/处理 |
|---|---|
| 设备连接超时 | 云安全组/主机防火墙/ufw 是否允许设备来源访问 `7443/tcp`；`ss -lntp` 是否监听；中间网络是否阻断 |
| TLS 握手失败 | 设备是否信任接入证书链；设备配置的域名/SNI 是否与接入证书 SAN 一致；VPS 时间是否正确；接入证书是否有效 |
| `auth_failed` | 设备 token 原值是否正确、是否与登记的 `tokenHash` 对应；token 是否已轮换/撤销 |
| `auth_busy` / `DEVICE_BUSY` | 同一设备 id 已有健康控制连接（重复连接）；断开旧设备或确认设备是否重复配置 |
| 设备在线但业务端口不监听 | 查看 `rule_sync` 结果：`PORT_DENIED`（未授权入口/端口不匹配/保留端口/端口被其他入口独占）、`ACL_DENIED`、`QUOTA_EXCEEDED`、`PORT_IN_USE`、`LISTENER_FAILED`（`publicBind` 不是本机可用地址或端口绑定失败）；`RULE_LIMIT`（规则数超过 `maxRules`）；`BAD_SNAPSHOT`（规则非法/代次错误导致控制连接关闭） |
| 业务端口已监听但访问失败 | 依次排查防火墙 -> 来源 ACL（`rule_acl_deny`）-> 封禁/维护/入口暂停/到期 -> 配额与排队（`session_reject`、`session_queue_timeout`、`QUOTA_EXCEEDED`、`QUEUE_FULL`、`QUEUE_TIMEOUT`）-> 目标服务与配对 |
| HTTPS 业务报错但端口通 | 节点仅透传 TCP；排查目标网站证书链/域名/SNI、虚拟主机 Host、外部基址与跳转；用 `curl --connect-to` 从内网直连对比 |
| 长连接固定时间断开 | 区分隧道空闲超时、设备/应用心跳与上游超时；按业务推送间隔调整相关空闲配置；检查心跳日志 `control_paused` / `heartbeat_timeout`（设备控制连接 >30 秒无 PING 会暂停调度并拒绝新连接，>45 秒关闭代次） |
| 管理员修改设备策略后掉线 | 撤销当前凭据/停用/删除/修改设备策略限制会主动撤销控制代，属于预期；仅增删未使用备用摘要不会打断 |

### 15.5 服务器与日志排查命令

```bash
# 服务与端口
sudo systemctl status yeebox --no-pager
sudo ss -lntp
sudo journalctl -u yeebox -n 200 --no-pager

# 配置校验
sudo -u yeebox /usr/local/bin/yeebox-server check -config /etc/yeebox/config.json -admin-config /etc/yeebox/admin.json

# 目录权限与磁盘
df -h
sudo find /etc/yeebox /var/lib/yeebox -maxdepth 3 -printf '%M %u:%g %p\n'

# 审计日志文件
ls -l /var/lib/yeebox/history/audit/
```

日志事件关键字：`started`、`admin_started`、`control_auth_ok`、`auth_failed`、`auth_busy`、`probe_ok`、`rule_sync`、`rule_sync_resend`、`rule_sync_rejected`、`rule_bind`、`rule_down`、`rule_acl_deny`、`session_open`、`session_queued`、`session_reject`、`session_queue_timeout`、`session_ready`、`session_closed`、`data_bind_rejected`、`control_paused`、`heartbeat_timeout`、`control_closed`、`control_cleanup`、`reload_ok`、`reload_failed`、`shutdown_started`、`shutdown_complete`。

---

## 16. 卸载

如需停用并清理节点，先确认已归档需要的业务数据、审计与备份（卸载会删除服务端状态）：

```bash
# 1) 如仍需数据，先备份全库、审计与配置（见第 13 节）

# 2) 停止并禁用服务
sudo systemctl disable --now yeebox
sudo rm -f /etc/systemd/system/yeebox.service
sudo systemctl daemon-reload

# 3) 删除二进制与配置（确认已备份）
sudo rm -f /usr/local/bin/yeebox-server
sudo rm -rf /etc/yeebox

# 4) 删除状态与备份（不可恢复，确认后再执行）
sudo rm -rf /var/lib/yeebox
sudo rm -rf /var/backups/yeebox

# 5) 可选：删除系统用户与组
sudo userdel yeebox
sudo groupdel yeebox
```

同时清理云安全组/防火墙中为该节点开放的 `7443` 与业务端口规则。

---

## 17. 附录

### 17.1 托管模式完整示例

`/etc/yeebox/config.json`：

```json
{
  "listen": "0.0.0.0:7443",
  "publicBind": "0.0.0.0",
  "certFile": "/etc/yeebox/fullchain.pem",
  "keyFile": "/etc/yeebox/privkey.pem",
  "reservedPorts": [22, 80, 443, 7443, 9443],
  "maxSessions": 64,
  "maxPending": 16,
  "maxQueued": 32,
  "queueTimeoutMs": 1500,
  "policyFile": "/var/lib/yeebox/data/yeebox.db"
}
```

`/etc/yeebox/admin.json`：

```json
{
  "listen": "127.0.0.1:9443",
  "origin": "https://admin.yeebox.test:9443",
  "certFile": "/etc/yeebox/admin/fullchain.pem",
  "keyFile": "/etc/yeebox/admin/privkey.pem",
  "clientCAFile": "/etc/yeebox/admin/client-ca.pem",
  "stateDir": "/var/lib/yeebox",
  "mode": "manage","monitorTokenHash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "webhookChannels": [
    {
      "id": "ops-hook",
      "name": "运维 Webhook",
      "url": "https://hooks.example.com/yeebox",
      "secret": "replace-with-strong-secret"
    }
  ]
}
```

（实际文件中请保持标准 JSON 缩进与换行；`monitorTokenHash` 与 `webhookChannels` 为可选字段，不需要时删除。注意不要保留未替换的占位哈希，`monitorTokenHash` 必须是 64 位小写十六进制。）

### 17.2 CLI 速查

```text
yeebox-server serve -config PATH [-admin-config PATH]    启动节点（可选管理控制台）
yeebox-server check -config PATH [-admin-config PATH]    严格校验配置/证书/策略库但不启动
yeebox-server token new                                   生成设备 token 原值 + SHA-256 摘要（仅一次）
yeebox-server admin init -admin-config PATH [-username NAME] [-display-name NAME]
                         -client-cert PEM... | -cert-fingerprint HEX... [-password-file PATH]
yeebox-server db-init -config PATH -admin-config PATH     初始化空 SQLite 策略库
yeebox-server db-backup -state-dir DIR -out NEWFILE       导出一致性 SQLite 全库快照
yeebox-server version                                     打印版本/协议/Go 运行时
```

退出码：`0` 成功；`1` 配置/运行时失败；`2` 用法错误。

### 17.3 关键文件与默认权限

| 路径 | 属主/权限 | 说明 |
|---|---|---|
| `/usr/local/bin/yeebox-server` | `root:root 0755` | 服务端二进制 |
| `/etc/yeebox` | `root:yeebox 0750` | 配置与接入证书目录 |
| `/etc/yeebox/config.json` | `root:yeebox 0640` | 主机配置 |
| `/etc/yeebox/fullchain.pem`、`privkey.pem` | `root:yeebox 0640` | 接入证书/私钥 |
| `/etc/yeebox/admin.json` | `root:yeebox 0640` | 管理端配置 |
| `/etc/yeebox/admin/` | `root:yeebox 0750` | 管理证书与客户端 CA 目录 |
| `/etc/yeebox/admin/fullchain.pem`、`privkey.pem` | `root:yeebox 0640` | 管理服务端证书/私钥 |
| `/etc/yeebox/admin/client-ca.pem` | `root:yeebox 0644` | 管理客户端 CA |
| `/var/lib/yeebox` | `yeebox:yeebox 0700` | 状态目录（`StateDirectory`） |
| `/var/lib/yeebox/data/yeebox.db` | `yeebox:yeebox 0600` | SQLite 状态库 |
| `/var/lib/yeebox/history/audit/` | `yeebox:yeebox 0700` | 审计 JSONL 目录 |
| `/etc/systemd/system/yeebox.service` | `root:root 0644` | systemd 单元 |

### 17.4 相关文档

- [README.md](./README.md)：模块布局、协议/配置校验、API 概览、运行时行为、日志事件
- [../deploy/INSTALL.md](../deploy/INSTALL.md)：精简部署、运维与回退步骤
- [../deploy/yeebox.service](../deploy/yeebox.service)：systemd 单元模板
- [../deploy/config.managed.example.json](../deploy/config.managed.example.json)、[../deploy/admin-config.example.json](../deploy/admin-config.example.json)、[../deploy/config.example.json](../deploy/config.example.json)：配置示例
- [../docs/YeeBox-Go管理端二次修改意见与SQLite实施方案.md](../docs/YeeBox-Go管理端二次修改意见与SQLite实施方案.md)：SQLite 存储、备份与安全设计
- [../docs/YeeBox-Go管理端实施说明.md](../docs/YeeBox-Go管理端实施说明.md)：管理端实现与验证说明

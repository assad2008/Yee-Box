# YeeBox — ESP32 微型网络工具箱

按 `docs/YeeBox-ESP32-S3.md`（V2.3）实现的固件与 Go 中转节点工程。支持两类板型档案：

| 档案（`YB_BOARD`） | 目标 | 硬件基线 | 签名镜像 `project_name` | 关键能力上限 |
|---|---|---|---|---|
| `s3-n16r8` | `esp32s3` | 16 MiB Flash、8 MiB Octal PSRAM | `yb-s3-n16r8-p1` | 4 会话、32 规则（16 启用）、16 任务、256 条日志、8 KiB 缓冲 |
| `esp32-4m` | `esp32` | 4 MiB Flash、无 PSRAM（ESP32-WROOM-32 类） | `yb-esp32-4m-p1` | 1 会话、8 规则（4 启用）、4 任务、64 条日志、4 KiB 缓冲 |

当前开发板实测：ESP32-S3-N16R8（ESP32-S3 rev v0.2，16MB Flash，8MB Octal PSRAM，CH340 串口 `COM3`，MAC `1c:29:04:4e:a7:60`）。

## 目录结构

```text
main/                  app_main、板卡/Wi-Fi 驱动、HTTPS Web 入口、嵌入页面与 JS 模块
components/
  yb_protocol/         YB/1 帧编解码、严格 JSON、消息解析/构造、字段校验
  config_store/        yb_cfg 分区 A/B 快照、凭据、CRC、ETag 版本与配置校验
  auth/                PBKDF2-HMAC-SHA256 管理员账户、会话、CSRF、二次确认票据、限频
  jobs/                后台作业队列（最多 4 排队、终态保留 16 条/10 分钟）
  system_manager/      运行日志、SNTP 时间状态、状态/设置/菜单/备份恢复、资源保护、自检
  net_tools/           Ping/DNS/TCP/HTTP(S)/Tunnel 诊断与目标范围校验
  scheduler/           定时任务（interval/daily/weekly）、跳过/重试/运行记录
  ota_manager/         签名 OTA 流式写入、验签、切槽重启、60 秒启动确认与回滚记录
  tcp_relay/           单任务非阻塞数据 TLS/目标 TCP 双向转发、半关闭/空闲/背压
  tunnel_client/       控制 TLS、鉴权、心跳、规则快照、OPEN/BIND、重连退避、统计
boards/<profile>/      独立 sdkconfig.defaults、partitions.csv、board_config.h
server/                Go 节点（命令行、配置校验、TLS、动态监听、会话、转发、限速）
deploy/                config.example.json、yeebox.service、安装与回退说明
tools/                 board 构建脚本、开发签名密钥脚本、发布打包脚本、每机身份/Cert 生成工具
tests/protocol/        C/Go 共用协议测试向量与生成脚本
```

## 构建固件

先按原记录激活 ESP-IDF v5.5.4（必须带 `-IdfId`）：

```powershell
. D:\Espressif\Initialize-Idf.ps1 -IdfId esp-idf-19bf15883d5988831b99b02a2227c33e
```

首次本地构建需生成开发签名密钥（`keys/` 已被 `.gitignore` 忽略；**正式发布必须换用离线保管的私钥**）：

```powershell
.\tools\setup-dev-keys.ps1
.\tools\build.ps1 -Board s3-n16r8
.\tools\build.ps1 -Board esp32-4m
```

等价直接命令（每个板型使用独立 SDKCONFIG 与构建目录，避免沿用旧 `sdkconfig`/`build/`）：

```powershell
$env:IDF_TARGET='esp32s3'
idf.py -B build-s3-n16r8 -D SDKCONFIG=sdkconfig.s3-n16r8 -D YB_BOARD=s3-n16r8 build
$env:IDF_TARGET='esp32'
idf.py -B build-esp32-4m -D SDKCONFIG=sdkconfig.esp32-4m -D YB_BOARD=esp32-4m build
```

- 根 `CMakeLists.txt` 校验 `YB_BOARD` 与 `IDF_TARGET`，派生 `PROJECT_VER`（默认 `2.0.0`，格式 `主.次.修订`，可用 `-D YB_VERSION=x.y.z` 或 `PROJECT_VER` 环境变量覆盖；`tools/build.ps1 -Version x.y.z` 会同时传递两者并强制重新配置）与工程名。
- 两个档案均开启 `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE`、`CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT`、`CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT` 与 RSA-3072 签名方案（IDF v5.5.4 对 ESP32-S3/ESP32 rev3+ 支持的方案）。经典 ESP32 档案要求芯片修订 ≥ v3.0。
- 分区表严格按方案第 11 节：S3 为双 4 MiB OTA 槽 + `yb_cfg`（0x80000）；经典 ESP32 为双 0x1b0000 槽 + `otadata` @0x370000 + `yb_cfg` @0x372000。
- Web 页面与 JS/CSS 通过 `EMBED_TXTFILES` 嵌入固件；`espressif/mdns` 作为托管组件由 `main/idf_component.yml` 拉取。

### 固件内存核验

激活 ESP-IDF 并构建后，运行 `python tools/firmware_memory.py` 检查两板的 ELF。只构建了一个板型时可加 `--board esp32-4m` 或 `--board s3-n16r8`。脚本读取静态段和 Xtensa 函数入口的栈帧大小。内联、调用链、库函数和中断都会影响实际余量。

本轮构建使用 ESP-IDF v5.5.4。下表按字节比较优化前后的 ELF，静态 DRAM 取 `.dram0.data` 与 `.dram0.bss` 之和。

| 板型 | 静态 DRAM | IRAM 代码 | 隧道控制函数栈帧 | 调度函数栈帧 |
|---|---:|---:|---:|---:|
| esp32-4m | 96,991 → 79,191 | 89,959 → 90,287 | 3,744 → 2,992 | 832 → 832 |
| s3-n16r8 | 54,290 → 43,106 | 91,319 → 91,763 | 3,760 → 2,992 | 2,368 → 448 |

两板均将速率统计并入系统监控，常驻任务栈合计少预留 2,048 B。每个转发会话复用下行缓冲接收 RST，少申请 1,024 B。HTTP 诊断栈帧从 3,648 B 降至 1,312 B，OTA 上传栈帧从 2,960 B 降至 1,424 B。函数栈帧的缩减增加了对应任务的安全余量，不能重复计入可用堆。

登录管理页，在“设备与硬件”查看“关键任务最小剩余栈”。`GET /api/v1/system/status` 的 `stackMinFreeBytes` 按字节列出各常驻任务自启动以来的最低余量，数值越小越需要关注。`yb_hs_1`、`yb_hs_2` 区分握手任务，`relay_closed` 在首个转发会话结束后出现，取历次关闭回调时的最低余量。内部堆指标和资源准入均按可逐字节访问的内部 RAM 计算，排除只支持 32 位访问的区域。

扩容前，在空闲、最大规则同步、满载转发、断线重连和恢复空闲后分别记录栈余量、`heap.internalFree`、`heap.internalMinFree` 和 `heap.internalLargest`。在无转发时再测试 Wi-Fi 扫描和 HTTPS 诊断。连续建拆会话后检查空闲堆与最大连续块能否恢复，历史最低值在重启前不会回升。详见 [T05、T27 验收场景](docs/YeeBox-ESP32-S3.md)。

### 发布打包

```powershell
# 先构建对应板型，再打包（会校验签名、镜像大小、project_name 与版本）
& "D:\Espressif\python_env\idf5.5_py3.11_env\Scripts\python.exe" tools\release.py --board s3-n16r8 --version 2.0.0
```

输出位于 `dist/<board>/<version>/`：

- `factory/firmware/`：bootloader、分区表、`ota_data_initial.bin`、签名应用、按打包文件名重写的 `flasher_args.json` / `flash_args` / `flash_project_args`，以及按板型生成的烧录说明 `factory/README.txt`
- `ota/yeebox-<board>-<version>.bin`、`.sha256` 与 `manifest.json`（仅签名应用，用于 Web OTA）
- `dist/version-manifest.json`：汇总各板型/版本的烧录包、源码提交、构建时间与 SHA-256

打包脚本内置自检（引用文件、分区偏移、镜像大小、摘要与签名），也可对已有包复核：`python tools/release.py --board <board> --version <version> --verify-only`。

### 每机身份与出厂基线

```powershell
$env:IDF_PATH="D:\Espressif\frameworks\esp-idf-v5.5.4"
& "D:\Espressif\python_env\idf5.5_py3.11_env\Scripts\python.exe" tools\provision_device.py `
  --mac 1c:29:04:4e:a7:60 --out dist\identity\xiaomi-board
```

生成 `factory-nvs.bin`（写入 `nvs` 分区偏移 `0x9000`，大小 `0x6000`），包含每机独立自签管理证书/私钥（SAN：`yeebox-<mac6>.local`、`192.168.4.1`、`192.168.50.1`、`172.20.4.1`）、证书 SHA-256 指纹和默认管理员密码 PBKDF2 出厂校验基线（`yb_factory` 命名空间）。开发未运行该工具时，固件首次启动会生成一次自签证书并保存到同一命名空间，便于联调，但不替代量产流程。恢复出厂只清空 `yb_cfg` 用户数据并恢复默认账户/菜单，保留管理证书私钥与出厂密码基线。

## 首次配网与后台

1. 首次启动（无 Wi-Fi 配置）或长按 BOOT 5 秒松开后开启 15 分钟配网热点 `YeeBox-<MAC末6位>`。热点密码为每窗口随机 16 位，只通过本地串口启动提示输出（与证书 SHA-256 指纹一起），不会出现在日志、网页或存储中。
2. 连接热点后访问 `https://192.168.4.1/`（核对串口指纹）自动进入 `/setup` 免登录配网；配网窗口外或通过 STA 访问 `/setup`、`/api/v1/provision/*` 返回 403。
3. 配网成功后热点保留 60 秒；页面显示管理地址 `https://yeebox-<mac6>.local/` 与 STA IP。首次启用穿透时绑定当前网络档案与网段；之后换网/新档案需登录后台确认网络（`POST /api/v1/tunnel/confirm-network`）。
4. 后台登录地址 `/login`，固定管理员 `admin`，出厂默认密码 `admin123654!`（仅首次出厂/恢复出厂有效；修改后所有会话注销，重启/重新配网/OTA/恢复备份均保留新密码）。前端不内置密码、不自动填充。
5. 长按 BOOT 12 秒松开后 10 秒内短按确认恢复出厂；复位启动期间不检测按键。

## HTTPS 管理 API 与页面

- 管理服务监听 TCP 443（`esp_https_server`，S3 最多 2 个、经典 ESP32 1 个会话，LRU 淘汰；仅本机/STA/AP 可达）。
- 所有 `/api/v1/*` 响应为 `{requestId, revision, data|error}` JSON，`Cache-Control: no-store`；GET 配置返回强 ETag `"<revision>"`，持久化修改需 `If-Match`（缺失 428、过期 412）、同源 Origin/Host 与 `X-CSRF-Token`；敏感操作需 `POST /auth/confirm` 获取一次性 `X-Confirm-Token`（绑定会话、动作、revision，60 秒）。
- 登录 Cookie `yb_session` 为 `Secure; HttpOnly; SameSite=Strict; Path=/`；最多 2 个会话，空闲 30 分钟 / 绝对 12 小时过期；按来源 5 分钟错 5 次冷却 5 分钟，另设全局每分钟 10 次失败上限。
- 旧 `/api/*` 匿名接口（含 `/api/selftest`、`/api/reboot`）全部移除，统一返回 JSON 404。
- 后台菜单：概览、Wi-Fi 管理、内网穿透、工具、系统管理，全部路由位于 `/admin#/...`；`GET/PUT /api/v1/system/menu` 支持显示/隐藏、排序（`order` 按父路径分组）、默认页与恢复默认，服务端校验未知/重复/跨父级/隐藏固定项/非法默认页。
- OTA：`GET /api/v1/system/ota`、`POST /api/v1/system/ota`（`application/octet-stream` + 精确 `Content-Length` + CSRF + 确认票据），流式写入备用槽，每块 ≤4 KiB，单次 30 秒无数据或总耗时 10 分钟中止，验签失败/错板/旧版/超槽均不切槽；成功后返回 202 并重启，启动 60 秒确认窗口内自检通过才标记有效，否则回滚。

## 隧道与 Go 节点

- 协议 YB/1：12 字节大端头（magic `0x5942`、version 1、type、requestId、length），JSON 1..8192 字节、DATA 1..4096、FIN 0；首帧与 OPEN/READY/ERROR/RST 等小消息限 1024 字节；严格单对象 JSON（拒绝重复键/未知字段/尾随数据）。共享测试向量位于 `tests/protocol/vectors.json`。
- 设备控制状态：`disabled → wait_network → wait_time → dialing → authenticating → syncing → online`，需复核时 `wait_review`；心跳 15s、suspect 30s、dead 45s；失败退避 1/2/4/8/16/32/60 秒 ±20%，60 秒在线清零；`DEVICE_BUSY` 5 秒加抖动重试至 60 秒；证书/时间错误 5 分钟重试；`AUTH_FAILED`/协议不兼容停止自动重试。
- 规则同步：单未确认快照，5 秒同请求体重发一次，10 秒超时重连；新/变更/重试规则使用当前 `rev` 为 `gen`，未变规则保持 `gen`；`RULE_DOWN` 冻结该项并等待显式重试。
- 数据面：每会话独立数据 TLS + BIND/READY，原生帧转发、半关闭 FIN、异常 RST、规则空闲超时、数据 TLS 5 秒预算、OPEN→READY 16 秒与节点硬上限 20 秒；S3 最多 2 个并行连接握手、经典 ESP32 1 个；每方向 8 KiB(S3)/4 KiB(经典) 环形缓冲；主动数据 TLS 与目标 TCP 开启 keepalive（60/15/3）与 `TCP_NODELAY`。固件启用 ESP-TLS 客户端 session ticket（`CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS`），控制与数据连接按节点地址缓存同一条 TLS 会话票据，重连与新建数据连接优先走会话恢复握手（仍校验证书，失败不会降级）；HTTP 回源由 Go 按规则代次复用已建立的隧道/上游连接（keep-alive 池随路由撤销立即关闭空闲连接），Nginx→Go 业务入口同样启用 keepalive；本机管理页另有仅回环/本机 STA 可达的明文 HTTP 8080 入口，暴露自身管理页时选 HTTP 回源 `127.0.0.1:8080` 可避免二次 TLS。
- Go 节点（`server/`，管理端使用纯 Go SQLite 驱动，见 [初始化与备份](docs/YeeBox-Go管理端二次修改意见与SQLite实施方案.md)）：

```bash
cd server
go test ./...
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o yeebox-server ./cmd/yeebox-server
# Windows 下可交互生成设备令牌（只显示一次）
go run ./cmd/yeebox-server token new
# 校验部署配置（deploy/config.example.json 的占位摘要/证书路径需替换）
go run ./cmd/yeebox-server check -config ../deploy/config.example.json
```

面向 `link.pubapp.dev` 的默认部署（Debian 12 + Nginx 分发 `/boss` Web 管理控制台、用户名 + 密码登录 + Cloudflare DNS-01）见 `deploy/LINK-PUBAPP.md`；更多部署与回退说明见 `deploy/INSTALL.md` 与 `deploy/yeebox.service`（`ExecStartPre` 校验配置、`SIGHUP` 热重载、`SIGTERM` 10 秒排空）。

## 开发自检与限制说明

- 已在本机验证：`s3-n16r8` 与 `esp32-4m` 目标固件构建、RSA-3072 应用签名与 `release.py` 验签打包；`provision_device.py` 生成 24 KiB NVS 身份镜像；Go 节点 `go vet ./...` / `go test ./...` 全部通过（含共享协议向量、配置/鉴权/转发/限速/重载/回滚场景集成测试）。
- 本仓库未包含真机验收报告；T01–T28（特别是 T14–T28 双板 OTA/回滚、穿透稳定性、弱网与长连接）需按方案第 12 节在实物板、独立 Go 节点、授权/拒绝来源与受控内网服务上逐项记录。
- 开发回退说明：`POST /system/ota` 切槽后新槽若 60 秒内未通过自检会调用 `esp_ota_mark_app_invalid_rollback_and_reboot()`；若回退 API 本身失败，设备保持当前镜像、记录 `OTA_ROLLED_BACK` 并进入错误状态，需通过串口按第 11/5.2 节流程恢复，不会进入自动重启循环。
- `tests/protocol/vectors_c.h` 由 `generate_c_header.py` 从 `vectors.json` 生成；`tests/protocol/test_vectors_c.c` 可由任意 host gcc/clang/zig cc 配合 IDF cJSON 编译运行（文件头注释给出编译命令）。本机已验证标准协议容量与 `esp32-4m` 板型容量均 `ALL PASS`；Go 侧直接读取同一 `vectors.json` 执行逐字节校验。
- 第一阶段/第二阶段实现与测试证据见 `docs/YeeBox-第一阶段第二阶段实施报告.md`；真机与双板 T01～T28 验收仍需按主方案第 12 节执行。

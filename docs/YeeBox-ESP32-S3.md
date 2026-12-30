# YeeBox — ESP32 系列微型网络工具箱开发方案

> V2.3 · 开发与联调基线 · TCP、HTTP 和 HTTPS 透传的配置、稳定性与验收  
> 适用工程为本仓库根目录的 ESP-IDF v5.5.4 工程，支持目标为 ESP32-S3 N16R8 与经典 ESP32 开发板。  
> 本文定义待实现行为。文中的域名、地址和密钥占位符只用于说明，服务器尚未部署，资源指标须经真机验收。

## 1. 本期交付范围

设备接电后，用户通过浏览器完成配网、登录和系统维护。在远程 Linux 服务器安装一个 Go 程序并登记设备后，用户只需在设备网页填写接入参数和映射规则，即可让指定来源访问获授权的内网 TCP 服务。在已授权且防火墙放行的范围内，改规则无需烧录固件、修改 Go 配置或重启服务器。

| 功能组 | 本期必须交付 | 完成标志 |
|---|---|---|
| 基础管理 | [Wi-Fi 管理](#3-wi-fi-管理)、[Web 管理](#4-web-管理)、[系统管理](#5-系统管理) | 免登录配网、后台菜单配置、换网失败恢复、鉴权、状态与日志、配置恢复、[固件 OTA 升级与回滚](#51-固件-ota-升级)可独立使用 |
| TCP 内网穿透 | [客户端配置](#6-穿透配置与操作)、[Go 服务端](#7-go-服务端与远程部署)、[通信协议](#8-隧道协议-yb1)、[运行与恢复](#9-规则同步与数据转发) | 通用 TCP、HTTP、HTTPS 透传可按端口配置，完成外网访问、并发限流、撤销、断线恢复和故障诊断 |
| 工具 | [Wi-Fi 分析、网络诊断、定时任务](#10-工具) | 三项均有页面、API、执行结果、取消或停用路径、资源限制与测试 |

**首个端到端验收场景**

管理员为设备 `box-01` 授权公网端口 18080。设备将其映射到实验室服务 `192.168.10.58:8080`，仅允许指定出口 IP。允许的客户端发送数据并关闭写端后仍能收到完整响应。管理员停用规则，入口立即停止转发。中转节点断网时仍可在局域网管理设备，重连后只恢复仍启用的规则。

具体的访问示例、双端时限、外网检查和稳定性验收见 [6.1](#61-先选择服务类型)、[9.2](#92-从公网连接到双向转发)、[7.3](#73-网站上线检查) 和 [12.3](#123-穿透稳定性专项验收)。

本期采用 IPv4、单台设备配置一个中转节点、一个节点支持多台设备。只转发 TCP 字节流，不实现 UDP、VPN、FRP 兼容、云端管理站或通用代理。网络监控中心、局域网发现、WOL、通知、文件与文本共享、BLE、USB 和云同步留到后续评估，不注册对应页面、接口或常驻任务。

## 2. 工程现状与模块边界

### 2.1 复用与改造

以 [README](../README.md)、[main](../main/)、[分区表](../partitions.csv) 和 [默认配置](../sdkconfig.defaults) 为基线。现有工程名 `esp32s3-panel`，版本 1.0.0。保留根目录构建入口，不迁移到 `firmware/`。现有 `build/` 缓存指向旧工程路径，新建 `build-yeebox/` 进行构建并加入忽略列表。按 README 激活 IDF，在新构建中显式指定独立 `SDKCONFIG`，避免沿用旧 `sdkconfig` 覆盖新增默认值。固件组件依赖补齐 `esp_https_server`、`esp-tls`、`mbedtls`、`app_update` 与托管组件 `espressif/mdns`。

| 现有位置 | 当前行为 | 开发改动 |
|---|---|---|
| `main/main.c`、`board_info.c`、`led_rgb.c` | 启动、自检、温度、RGB 和 BOOT 短按 | 保留硬件驱动，版本取应用描述符，统一按键分发，撤掉启动日志中的 AP 密码，禁止 NVS 异常自动清空 |
| `main/wifi_mgr.c` | 常开固定 AP、固定 3 秒重试、连接前保存、最多 40 条扫描 | 改为受保护的配网窗口、候选网络试连、退避恢复、单一扫描入口 |
| `main/web_server.c`、`main/www/index.html` | 9 个路由、HTTP、原生单页、亮暗主题 | 复用响应式布局和主题，用原生 JS 模块拆分视图，随固件嵌入。拆分 `setup.html`、`login.html`、`admin.html`，后台以单一路由表生成菜单。HTTPS、鉴权和新版 API 与页面同时切换 |
| `partitions.csv`、`sdkconfig` | 单 factory 3 MiB，默认构建可用 socket 10，未开回滚和 HTTPS Server | 按第 11 节迁移，改 `sdkconfig.defaults` 后另建配置验证实际值 |
| 尚无对应实现 | Go 节点、穿透协议与调度 | 新增以下目录，按第 12 节交付 |

```text
main/                         app_main、现有板卡与 Wi-Fi 驱动、Web 入口、www/
components/
  config_store/ auth/         持久化、版本与迁移、管理员和凭据
  system_manager/ jobs/       时钟、日志、任务队列与配额
  ota_manager/                镜像预检、流式升级、启动确认和回滚记录
  yb_protocol/                帧编解码、消息校验、共享错误码
  tunnel_client/ tcp_relay/   TLS 控制、规则对账、连接配对、双向转发
  net_tools/ scheduler/       Wi-Fi 统计、单目标诊断、计划调度
boards/                       按板型区分硬件能力、默认配置、分区表
server/
  cmd/yeebox-server/          Go 命令入口
  internal/                   config、auth、protocol、device、listener、session、relay
  go.mod
deploy/                       config.example.json、yeebox.service、安装与回退说明
tests/                        protocol/ 双端共用样本、integration/、hardware/
```

### 2.2 数据流和所有权

```mermaid
flowchart LR
    B[局域网浏览器] -->|HTTPS| W[设备 Web API]
    W --> C[配置与凭据]
    W --> J[后台作业]
    J --> N[Wi-Fi 与诊断]
    T[定时任务] --> J
    C --> E[ESP32 穿透客户端]
    N -->|网络事件| E
    E -->|主动建立控制 TLS| G[Go 服务端]
    E -->|每会话主动建立数据 TLS| G
    U[获授权的外部客户端] -->|业务 TCP 端口| G
    E -->|目标 TCP| L[获授权的内网服务]
```

- `wifi_mgr` 独占 Wi-Fi 驱动。事件回调只复制必要字段并投递事件，连接、扫描、切换和退避由管理任务串行执行。
- `config_store` 是配置唯一写入者。提交成功后广播 `CONFIG_CHANGED(revision,scope)`，各模块获取只读快照。HTTP 处理函数不直接改活动连接。
- `tunnel_client` 消费 `NET_UP/NET_DOWN/IP_CHANGED/TIME_READY`，维护控制连接与生效规则。`tcp_relay` 独占每对数据 TLS 和目标 socket。通过队列传递关闭指令，按连接代号丢弃过期回调。
- `jobs` 统一管理工具请求、进度和取消。计划任务只提交与手动操作相同的请求。OTA、换网与恢复由系统管理器互斥执行。
- Go 端只持有设备授权策略、当前在线状态和监听信息。内网地址、Wi-Fi 凭据、管理员密码和任务定义始终留在设备端。

### 2.3 ESP32 板卡支持

本期为两类板卡独立构建固件，二者都必须支持 Wi-Fi 配网、Web 管理、签名 OTA、穿透和三项工具。当前仓库只有 S3 工程，经典 ESP32 是新增适配目标，具体模组、芯片修订版及 Flash 容量以实物识别和验收记录为准。

| 构建档案 | IDF 目标与硬件基线 | 签名镜像内的 `project_name` | 初始资源策略 |
|---|---|---|---|
| `s3-n16r8` | `esp32s3`，16 MiB Flash、8 MiB PSRAM | `yb-s3-n16r8-p1` | 4 个穿透会话，双 4 MiB OTA 槽 |
| `esp32-4m` | 经典 `esp32`，以 ESP32-WROOM-32 系列 4 MiB Flash、无 PSRAM 板为首个适配对象 | `yb-esp32-4m-p1` | 先验证 1 个穿透会话和 1 个 HTTPS 管理连接，双 1728 KiB OTA 槽 |

- 新增 `boards/<profile>/`，分别提供 `sdkconfig.defaults`、`partitions.csv` 和 `board_config.h`。由根 CMake 校验 `YB_BOARD` 与 `IDF_TARGET` 组合并设置项目名。每种板型使用独立 SDKCONFIG、构建目录和发布目录，禁止默认配置串用。`p1` 是该板型的第 1 版分区布局，改变启动链或不兼容布局必须重新做串口迁移。
- `board_config` 定义 BOOT 键、RGB、可用 GPIO、温度传感器、PSRAM 和资源上限。仅在硬件支持时编译相应驱动；无灯、无温度传感器或无 PSRAM 时隐藏对应控件，跳过相关自检，不影响启动和 OTA。无可用按键的板子提供本地串口恢复入口。
- `GET /system/status` 增加 `boardId,target,chipRevision,flashBytes,psramBytes,layoutId,capabilities`。板型 ID 由构建档案确定，开机核对芯片、存储和实际分区。发生冲突时显示诊断，禁止远程刷写。`capabilities` 至少包含 `ota,rgb,temperature,maxSessions,maxRules,maxTasks`，页面和 API 共同执行限制。

## 3. Wi-Fi 管理

### 3.1 首次启动和日常恢复

1. 首次无 Wi-Fi 配置时启动 `YeeBox-<MAC末6位>`，WPA2 随机 16 位密码，最多 2 个客户端，默认地址 `192.168.4.1`。首次通过本地串口专用配网提示提供 AP 密码和 HTTPS 证书指纹，禁止进入持久日志和 Web 日志。每个窗口生成新 AP 密码。热点密码仅用于接入设备热点。
2. 浏览器连接 AP，打开 `https://192.168.4.1/` 并核对指纹，直接进入独立配网页，免登录完成 Wi-Fi 配置。只有点击「后台登录」后才需要输入管理账户和密码。
3. 配网窗口持续 15 分钟。运行中长按 BOOT 5 秒松开可重开，短按仍控制 RGB。把原来的按下即切灯改为松开后按时长分发。忘记管理员密码可长按 12 秒松开，再于 10 秒内短按确认恢复出厂，超时取消。复位启动时不检测长按。
4. STA 只保存一个已验证网络，采用 DHCP。支持手输隐藏 SSID 或点选扫描记录。候选试连时保持 AP 可用，提示 AP 可能随 STA 换信道而短暂断开。若 STA 子网与 AP 冲突，从 `192.168.50.1/24`、`172.20.4.1/24` 中选不重叠的网段并提示新地址。均冲突时撤销候选并报告 `SUBNET_CONFLICT`。
5. 获取 IP 后页面显示新管理地址，保留 AP 60 秒再关闭。普通启动已保存网络成功时无需开启 AP。无配置或连续 120 秒无 IP 时自动开一次配网窗口，仍按退避重试已保存网络，窗口到期可按键重开。一次掉线周期只自动开一次。
6. STA 断开或地址改变即撤销旧连接、清理 DNS 缓存并取消依赖该网络的作业。重新获取 IP 后启动 SNTP，按 6.4 核对网络绑定，通过后再连接中转节点。仅 DNS、SNTP 或中转失败时维持 STA，后台明确显示失败层级。

### 3.2 后台 Wi-Fi 管理接口（需登录）

将 STA 状态 `unconfigured / connecting / waiting_ip / online / backoff` 和 AP 状态 `off / provisioning / recovery` 分开显示。返回 `ssid, savedSsid, bssid, channel, rssiDbm, ip, netmask, gateway, dns, retryInSec, lastReason, apIp, apExpiresInSec`，未知值用 `null`。保留驱动原始 reason 和归类后的错误，如 `AUTH_FAIL / NO_AP / DHCP_TIMEOUT`。

本节及后文设备接口均相对 `/api/v1`，完整路径除外。下表仅供已登录管理员使用，免登录接口见 3.3，通用约束见 4.4。

| 方法与路径 | 参数和行为 |
|---|---|
| `GET /wifi` | 返回上述状态、是否存有凭据、最后一次试连结果，禁止返回密码 |
| `POST /wifi/connect` | `{ssid,security,password?,reusePassword?,hidden?}`。SSID 1～32 UTF-8 字节，`security` 为 `open/wpa2/wpa3`，加密网络口令 8～63 个可打印 ASCII 字符。仅同一 SSID、同一安全类型且 `reusePassword=true` 才能省略旧密码。开放网络须显式选择 `open` 且不得提供密码，驱动按安全类型设置最低认证要求，禁止加密网络降级 |
| `POST /wifi/reconnect` | 使用已保存网络立即重试，取消退避计时 |
| `POST /wifi/forget` | 二次确认，先开启恢复 AP，再清除已保存和候选凭据、断开 STA，保留穿透配置 |
| `POST /wifi/ap` | `{enabled}`，手动开启窗口或关闭。仅剩 AP 管理通道时禁止关闭 |
| `POST /wifi/scan`、`GET /wifi/scan` | 与 Wi-Fi 分析共用同一作业和缓存，见 10.1 |

试连先返回 `202`，再用 `WIFI_STORAGE_RAM` 测试，关联和 DHCP 各限 15 秒。仅允许一个在途候选，收到对应候选的 `IP_EVENT_STA_GOT_IP` 后提交配置，提交失败或试连失败恢复原网络和原绑定，原配置不存在则继续配网。切换前提示穿透会中断，试连期间禁止触发隧道重连。主动断开不触发旧连接重试。后台重试间隔 1、2、4、8、16、32、60 秒封顶，加入 ±20% 抖动，连续在线 60 秒清零。扫描和关联互斥，退避期间允许手动扫描。

### 3.3 独立 Wi-Fi 配网页（免登录）

手机或电脑连上设备热点后，访问 `https://192.168.4.1/` 自动进入 `/setup`。首次配网、掉线恢复和手动重开的配网窗口都不需要 Web 账户、管理员密码或初始化码。热点入网密码、目标路由器密码、后台管理员密码各自独立。配网页只可能要求目标 Wi-Fi 的密码。

| 页面区域 | 字段与交互 |
|---|---|
| 顶部 | 标题「Wi-Fi 配网」、2.4 GHz 提示、窗口剩余时间和「后台登录」链接。页面不加载后台菜单和概览数据 |
| 附近网络 | 「扫描网络」和「重新扫描」共用一次扫描作业，按信号强度列出 SSID、信号和安全类型。可点选或切换到「手动输入」填写隐藏 SSID |
| 连接表单 | Wi-Fi 名称、安全类型、密码显隐、隐藏网络选项和「连接并保存」。开放网络不显示密码框。换网前提示会中断现有穿透连接 |
| 试连结果 | 依次显示「正在连接」「正在获取 IP」「正在保存」。成功显示新管理地址、复制按钮、进入后台登录和热点关闭倒计时。失败显示密码错误、未发现网络或 DHCP 超时，保留本次输入的 SSID 并允许重试 |
| 异常恢复 | AP 换信道时提示重新连接热点，恢复后继续查询本次试连。窗口已关闭时提示按键重开。页面离开或提交后清空密码，不写入 URL、日志或浏览器存储 |

**匿名接口白名单**

以下接口相对 `/api/v1`，仅在配网窗口有效且请求从设备 SoftAP 接入时开放。复用 3.2 的底层扫描和候选网络状态机，不开放管理版 `/wifi/*` 和 `/jobs/*`。

| 方法与路径 | 请求和返回 |
|---|---|
| `GET /provision/status` | 返回 `expiresInSec,phase,provisionToken`，同一客户端在有效窗口内刷新时沿用令牌，不返回已保存网络、账户和系统配置。页面自动获取短期随机令牌，不需要用户输入 |
| `POST /provision/scan` | 空对象，返回 202 和 `operationId`。沿用 10.1 的扫描间隔和资源门槛。可手输 SSID 跳过扫描 |
| `POST /provision/connect` | `{ssid,security,password?,hidden?}`，按 3.2 校验，禁止 `reusePassword`。返回 202 和 `operationId`。同一时间仅允许一个候选，冲突返回 409 |
| `GET /provision/operations/{id}` | 每秒查询本次操作。扫描仅返回 `ssid,rssiDbm,security`。试连返回 `phase,code`，仅成功时附 `managementUrl,ip,apClosesInSec` |

- 除首次读取状态外，携带 `X-Provision-Token`。令牌绑定当前 AP 窗口和接入客户端，专用于配网请求与结果隔离，不能换取后台会话。写请求校验同源 Origin、Host 和 JSON 类型，每客户端每分钟最多 5 次试连。窗口关闭或重开后旧令牌失效；到期前已受理的试连允许在原时限内结束，期间拒绝新的写入。
- 由服务端检查连接的本地 AP 地址和对端是否属于当前热点已接入客户端，不能只判断 URL、Host 或前端标记。通过 STA 访问 `/setup` 或 `/provision/*` 返回 403 并提示连接配网热点。即使已登录后台，也不能绕过该入口限制。[ESP-IDF 请求套接字接口](https://docs.espressif.com/projects/esp-idf/en/v5.5.4/esp32s3/api-reference/protocols/esp_http_server.html)
- 匿名操作不传管理员 ETag，由设备在受理时记录配置版本，提交前再次比对。试连失败不改原配置。成功后立即停止接受新配网写入，只保留结果查询与登录入口 60 秒。不得匿名忘记网络、修改管理员、查询日志、管理穿透或升级固件。

## 4. Web 管理

### 4.1 页面入口与登录

| 页面 | 访问规则 | 登录或操作完成后 |
|---|---|---|
| `/` | 通过配网热点访问时进入 `/setup`。通过 STA 访问时检查后台会话 | 未登录进入 `/login`，已登录进入后台默认页 |
| `/setup` | 独立免登录配网页，只在热点配网窗口开放，详见 3.3 | 显示新管理地址，点击「进入后台」后单独登录，不自动授予管理员权限 |
| `/login` | 登录表单含账户、密码、显示密码、登录按钮。账户预填 `admin`，密码始终留空。通过热点访问时提供「免登录配置 Wi-Fi」 | 成功后返回原本要访问的合法后台页，否则打开默认页。失败统一提示「账户或密码错误」，限频时显示倒计时 |
| `/admin` | 已登录的管理应用，使用 `/admin#/…` 路由。进入前检查会话，未登录不渲染管理数据 | 退出或会话失效清除页面数据，回到登录页。回跳地址只接受内置路由，禁止外部 URL |

**出厂管理账户**

| 项目 | 约定 |
|---|---|
| 登录账户 | `admin`，固定单管理员 |
| 默认密码 | `admin123654!`，区分大小写，包含末尾英文感叹号 |
| 初次使用 | 配网不依赖登录。使用默认密码登录后直接进入后台，顶部持续提示「正在使用默认密码」，提供「立即修改」跳转到账户安全页 |
| 修改与恢复 | 修改密码后默认密码立即失效，所有会话注销。重启、断网、重新配网、忘记 Wi-Fi、恢复配置或 OTA 都保留已改密码。仅首次出厂或明确执行恢复出厂时启用默认密码 |

默认密码为所有设备共用，建议首次登录后立即更改。前端不内置密码、不提供默认密码提示或自动填入密码的脚本。出厂写入每机独立盐和密码校验值，首次启动及出厂重置用该基线建立当前账户。账户记录损坏时进入本地恢复，禁止静默退回默认密码。

### 4.2 后台菜单与配置页面

左侧使用五个一级入口。概览直接打开，其余四组展开二级菜单。顶部显示设备名、Wi-Fi 和隧道状态、主题切换与 `admin` 账户菜单，账户菜单提供「修改密码」「退出登录」。手机端使用抽屉菜单，选中后收起。以下路径统一接在 `/admin#` 后，路由与菜单 ID 一一对应。

| 一级菜单 | 页面与路由 | 页面内容与主要操作 | 主要接口（省略 `/api/v1`） |
|---|---|---|---|
| 概览 | 运行概览 `/overview` | STA 地址、信号、时钟、固件版本、资源告警、有效规则数、会话、速率。点击异常定位对应页 | `/system/status`、`/tunnel/stats` |
| Wi-Fi 管理 | 网络连接 `/wifi/connection` | 当前与已保存网络、IP、网关、DNS、断线原因。扫描、换网试连、重连、忘记网络 | `/wifi`、`/wifi/scan`、`/wifi/connect`、`/wifi/reconnect`、`/wifi/forget` |
| Wi-Fi 管理 | 配网热点 `/wifi/hotspot` | 热点状态、地址、剩余时间、开启或关闭、免登录配网说明。提示先连接设备热点再打开配网页 | `/wifi`、`/wifi/ap` |
| 内网穿透 | 服务器配置 `/tunnel/server` | 总开关、地址、端口、TLS 域名、设备 ID、令牌、最大并发、目标网段。测试、保存、重连、换网后复核 | `/tunnel/server`、`/tunnel/server/test`、`/tunnel/reconnect`、`/tunnel/confirm-network` |
| 内网穿透 | 映射规则 `/tunnel/rules` | TCP/HTTP/HTTPS 预设、目标、公网地址、来源及生效状态。新增、编辑、测试、启停、重试、复制地址、删除 | `/tunnel/rules` 及规则操作接口 |
| 内网穿透 | 会话与流量 `/tunnel/sessions` | 按规则筛选来源、连接时长、上下行字节及错误，查看协商上限、排队和失败阶段，断开指定会话 | `/tunnel/sessions`、`/tunnel/stats`、`/tunnel/status` |
| 工具 | Wi-Fi 分析 `/tools/wifi` | 手动扫描、信道分布、热点明细、缓存时间、选网跳转 | `/wifi/scan` |
| 工具 | 网络诊断 `/tools/diagnostics` | 选择诊断类型、按类型显示目标和超时参数，执行、取消、查看阶段与结果 | `/tools/diagnostics`、`/jobs/{id}` |
| 工具 | 定时任务 `/tools/tasks` | 列表、下次触发、上次结果。新增或编辑计划和动作、启停、试跑、删除、查看记录 | `/tasks` 及任务操作接口 |
| 系统管理 | 设备信息 `/system/device` | 板型、芯片、运行时长、内存与分区、复位原因、自检。按能力显示温度和 RGB 设置 | `/system/status`、`/system/selftest`、`/system/led` |
| 系统管理 | 基本设置 `/system/settings` | 设备名、UTC 偏移、NTP 服务器、日志级别。保存配置或立即校时 | `/system/settings`、`/system/time/sync` |
| 系统管理 | 菜单配置 `/system/menu` | 显示与隐藏、调整顺序、设置登录默认页、预览、保存、恢复默认菜单 | `/system/menu` |
| 系统管理 | 账户安全 `/system/account` | 只读账户、当前密码、新密码、确认新密码。提交后重新登录 | `/auth/password` |
| 系统管理 | 运行日志 `/system/logs` | 模块、级别、规则筛选，分页和脱敏导出 | `/system/logs` |
| 系统管理 | 固件升级 `/system/ota` | 板型、当前版本、备用槽、选择签名文件、进度、重启和回滚结果 | `/system/ota` |
| 系统管理 | 备份与维护 `/system/maintenance` | 导出、导入预检、差异确认、恢复配置。重启与恢复出厂放入单独的危险操作区 | `/system/backup`、`/system/restore`、`/system/reboot`、`/system/reset` |

**菜单配置页**

- 从固件内置路由表生成树形列表。每项包含名称、显示开关、上移和下移按钮。支持同级排序与组内排序，隐藏分组时保留子项偏好，全部子项隐藏则不显示空组。概览、系统管理、菜单配置、账户安全和固件升级保持可见。配网、登录和退出登录不参与菜单编辑。
- 沿用上表的路径作为页面 ID，分组 ID 为 `/wifi`、`/tunnel`、`/tools`、`/system`。`GET /system/menu` 返回 `home,hidden,order` 和内置默认值 `defaults`。`PUT /system/menu` 全量保存下方三个可写字段，`order` 以父路径为键，`/` 表示顶层。只列出需要优先显示的子项，其余按上表顺序追加。示例将工具组移到 Wi-Fi 管理之前，并隐藏运行日志入口。

```json
{
  "home": "/overview",
  "hidden": ["/system/logs"],
  "order": {"/": ["/overview", "/tools", "/wifi"], "/tools": ["/tools/diagnostics"]}
}
```

- 默认值为 `home=/overview`、`hidden=[]`、`order={}`。默认页必须是可见叶子页。隐藏当前默认页时提示切回概览。服务端拒绝未知、重复、跨父级、隐藏固定项及非法默认页。升级后清理已删除路由，新增页面按固件默认顺序补入。
- 预览仅更新当前页面。点击保存后按设备持久化，刷新或换浏览器登录仍生效。「恢复默认菜单」先载入默认值，保存后生效，不重置账户、网络和穿透。隐藏入口只改变导航，不停止功能或改变接口权限。已登录用户仍可通过合法直达链接访问隐藏页面。

**页面交互约定**

配置页加载时保留原值与 ETag，编辑后显示「保存」「取消」，离开未保存页面要确认。表单先做字段校验，服务端错误定位到对应字段，版本冲突提示重新加载，测试操作不隐式保存。规则和任务使用列表加编辑抽屉，手机端全屏编辑。列表区分加载中、暂无数据、请求失败和设备离线。危险操作明确展示影响并按 4.3 确认。轮询只更新状态，不能覆盖尚未保存的输入。

沿用亮暗主题与手机布局，在 390 px 和 1280 px 验收。静态资源本地嵌入，无 CDN。可见页每 3 秒轮询概览，作业每秒一次，离开页面或页面隐藏即停止，恢复时先拉取最新状态。列表只更新当前页。SSID、名称和错误内容用纯文本渲染。

### 4.3 账户与接口权限

- 使用 `esp_https_server` 监听 443，限制为配网 AP 和 STA 直连网段。首次烧录时由本地配套工具生成每机独立证书及私钥，写入专用身份记录。证书 SAN 包括三个候选 AP 地址和固定管理名 `yeebox-<MAC末6位>.local`，STA 获得地址后通过 mDNS 发布该名称，页面优先显示匹配证书的主机名。使用自签证书须通过可信本地渠道核对指纹并建立信任。无法解析名称时可回到 AP 管理，禁止提示用户忽略证书错误。部署可预置受信任的本地证书。设备管理证书和公网隧道证书独立。[ESP-IDF HTTPS Server](https://docs.espressif.com/projects/esp-idf/en/v5.5.4/esp32s3/api-reference/protocols/esp_https_server.html)
- 新密码 12～64 UTF-8 字节，不得等于默认密码或当前密码。使用 mbedTLS 的 PBKDF2-HMAC-SHA256、每次随机 16 字节盐、32 字节结果和独立版本字段，初始 10000 次（嵌入式设备折中；旧记录登录成功后自动重哈希）。专用低优先级工作任务单并发计算，测量耗时与看门狗影响，异步 HTTP 响应，恒定时间比较。按来源 5 分钟错 5 次冷却 5 分钟，另设全局每分钟 10 次上限。[OWASP 密码存储建议](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- 登录成功轮换 32 字节随机会话 ID，Cookie `Secure; HttpOnly; SameSite=Strict; Path=/`，最多两个会话，空闲 30 分钟或累计 12 小时过期。管理写请求校验 Host、同源 Origin 和 `X-CSRF-Token`。登录请求仍校验来源，配网接口单独执行 3.3 的校验。禁止跨域，API 响应 `Cache-Control: no-store`。[OWASP CSRF 防护](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- 匿名请求白名单仅含登录页及必要静态资源、入口跳转、`GET /auth/status`、`POST /auth/login {username,password}`，以及满足热点条件的 `/setup` 和 3.3 的专用路由。取消原方案中的管理员初始化接口。管理页和接口返回 `Cache-Control: no-store`，浏览器从历史记录恢复管理页时先隐藏旧内容并重新检查会话。每个管理 API 独立校验登录会话，未登录返回 401，不向 API 返回登录页 HTML。[OWASP 请求级授权](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- `GET /auth/status` 未登录仅返回 `authenticated=false`。成功登录和已登录查询均返回 `authenticated,username,defaultPasswordInUse,csrfToken`。`POST /auth/logout` 使当前会话失效，`PUT /auth/password {currentPassword,newPassword}` 成功后注销全部会话。
- 二次确认指 `POST /auth/confirm {password,action}` 签发绑定会话、操作和当前配置版本的一次性随机票据，60 秒内通过 `X-Confirm-Token` 使用。忘记 Wi-Fi、复核穿透网络、换中转身份、恢复、升级、重启和重置都要验证。
- 切换时移除全部旧 `/api/*` 匿名处理器，尤其是 `GET /api/selftest` 和 `POST /api/reboot`。按 HTTP 方法注册 `/api/v1/*` 通配入口并在内部匹配完整路径与参数，拒绝未知路由和多余路径段。避免沿用目前 16 个 handler 的静态表逐项溢出。

### 4.4 REST 与后台作业约定

- JSON 使用 UTF-8、camelCase，拒绝重复键、未知写入字段、越界整数和非有限数字。请求体默认上限 8 KiB，恢复配置 64 KiB，OTA 单独流式处理。列表用 `cursor,limit`（默认 20，最多 40），返回 `items,nextCursor`。时间用 UTC RFC 3339，未同步时为 `null` 并提供 `uptimeMs`。累计字节用十进制字符串。
- 配置读写返回全局 `revision` 和强 ETag，例如 `"42"`。后台所有持久化配置变更携带 `If-Match`，缺少返回 428，过期返回 412。写操作串行，异步试连提交时再次核对版本，冲突不覆盖。运行时统计不递增版本。
- 成功用 200，创建用 201，后台作业用 202。错误用 400 格式、401 未登录、403 无权限、404 不存在、409 状态冲突、413 超限、422 字段错误、429 限频、503 资源不足。可重试响应给 `Retry-After`。请求 ID 贯穿 Web、作业和日志。
- `GET /jobs/{id}` 返回 `id,type,state,phase,createdAt,startedAt,finishedAt,result,error`。状态为 `queued → running → succeeded/failed/canceled`。`DELETE /jobs/{id}` 取消排队或可中断作业，已结束幂等返回，已进入配置提交或 OTA 切换返回 409。最多排队 4 个，终态保留最近 16 个或 10 分钟，先到即释放，重启后清空。查询失效作业返回 404，UI 重新读取实际状态。

```json
{"requestId":"w17","revision":42,"data":{"jobId":"j17","state":"queued"}}
```

```json
{"requestId":"w18","revision":42,"error":{"code":"ACL_REQUIRED","field":"allowedSources","message":"启用前请填写允许的来源网段","retryable":false}}
```

## 5. 系统管理

| 方法与路径 | 输入与输出 |
|---|---|
| `GET /system/status` | 板型、固件/IDF 版本、启动原因、运行时间、温度、Flash/OTA 槽、内部堆空闲/最小值/最大块、PSRAM、socket、Wi-Fi、时间、穿透摘要及保护状态 |
| `GET/PUT /system/settings` | `deviceName` 1～32 字节，`utcOffsetMin` 默认 +480，范围 -720～840、步长 15，`ntpServers` 1～3 个主机名，`logLevel` 为 error/warn/info/debug |
| `GET/PUT /system/menu` | 读取或保存导航顺序、隐藏项、默认页，字段与限制见 4.2。只改变导航显示，不启停服务 |
| `POST /system/time/sync` | 触发 SNTP 作业，返回源、时差和最近同步时间 |
| `GET/PUT /system/led`、`POST /system/selftest` | 沿用 RGB 模式、颜色、亮度及安全引脚校验。内存带宽测试改作业，有活动会话、升级或低内存时拒绝 |
| `GET /system/logs` | 按 `module,level,ruleId,cursor,limit` 过滤。`format=ndjson` 分块导出同条件记录 |
| `GET /system/backup`、`POST /system/restore` | 导出带 `schemaVersion` 的脱敏 JSON。恢复参数 `{dryRun,config}`，先返回字段差异、缺失凭据和冲突，确认提交才生效 |
| `POST /system/reboot`、`POST /system/reset` | 二次确认，响应送出后停接新连接，最多等 5 秒再关闭。重置清除用户设置、两个配置槽、旧凭据和管理员身份，保留出厂管理证书、私钥与出厂密码校验基线。恢复默认账户和菜单，重启进入免登录配网 |
| `GET /system/ota`、`POST /system/ota` | 查询当前槽、可用空间、状态和上次结果。上传签名 `application/octet-stream`，携带准确 Content-Length 和确认票据 |

**时间与日志**

开机未同步标记 `unsynced`，不依赖时间的配网、管理、TCP/Ping 诊断仍可用。同步成功每 6 小时刷新，失败 60 秒重试，超过 24 小时未刷新标记 `stale`，暂停新建外连 TLS 和日历任务并告警。所有超时、心跳、冷却、周期任务用单调时钟。日志在 PSRAM 留 256 条、每条最多 256 字节，记录模块、事件、关联 ID、错误码和耗时。密码、Cookie、令牌、配对票据、密钥、HTTP 查询字符串及业务正文禁止写日志，重启不保留详细日志。

**备份恢复**

仅导出设备偏好（含菜单配置）、非敏感服务器参数、规则及任务定义，排除 Wi-Fi 密码、管理员校验值、私钥、设备令牌和会话。恢复保留本机 Wi-Fi、管理员和管理证书，清除中转令牌，关闭穿透，所有规则和任务转为停用。校验全部通过再原子替换，失败保留原配置。恢复后逐项确认目标和 ACL，再补录令牌启用。

### 5.1 固件 OTA 升级

两类板卡都必须通过第 12 节的升级和回滚验收。

**使用方式**

管理员进入「系统管理 → 固件升级」，通过局域网或受保护的配网 AP 打开 HTTPS 后台，选择与本板匹配的签名应用 `.bin`，查看当前版本、目标版本、可用空间和即将断开的会话数，输入管理员密码确认。网页显示上传进度、校验、重启和启动自检，重新登录后显示最终结果。升级不依赖 Go 中转节点或外网，设备不自动安装新版本。

**首次安装和发布包**

- 当前仓库的 `factory` 单分区固件没有 OTA 入口。首次通过 USB 串口刷入第 11 节的双槽布局、匹配的 bootloader、签名基础固件和设备身份。验证基础固件正常运行且可作为回退目标，之后常规应用升级通过 Wi-Fi 完成。
- 每个板型生成两种产物。`factory/` 包含首次串口安装文件和烧录清单；`ota/yeebox-<boardId>-<version>.bin` 仅含签名应用和内嵌 Web 资源，附文件 SHA-256、字节数、适配板型及更新说明。网页拒收合并烧录镜像、分区表、bootloader、压缩包和配置备份。
- 在构建时固定 `PROJECT_VER=主.次.修订`，三段为 0～65535 的十进制整数，按数值元组比较，仅接受更高版本。自动故障回滚不走上传版本检查。`esp_app_desc_t.project_name` 使用 2.3 的板型和布局标识，按芯片修订版选择 IDF 支持的签名方案，签名私钥留在离线发布端。CI 校验签名后文件大小、板型、版本和分区容量。文件名及客户端摘要仅辅助检查，最终以设备端验签后的镜像为准。[ESP-IDF 应用镜像描述](https://docs.espressif.com/projects/esp-idf/en/v5.5.4/esp32/api-reference/system/app_image_format.html)

### 5.2 升级接口和执行顺序

| 接口或阶段 | 实现约定 |
|---|---|
| `GET /system/ota` | 返回 `boardId,layoutId,currentVersion,runningSlot,nextSlot,slotBytes,state,bytesWritten,totalBytes,lastResult`。`lastResult` 跨重启保留 `fromVersion,toVersion,result,code` |
| 上传前 | 浏览器读取文件头做预检，显示影响范围。调用 `POST /auth/confirm`，`action=ota`，取得一次性票据。无备用槽、运行槽待确认、配置迁移中或存在其他独占任务时拒绝升级 |
| `POST /system/ota` | HTTPS 原始二进制请求，`Content-Type: application/octet-stream`，必须携带 Content-Length、CSRF 令牌和确认票据。设备不接受客户端指定分区、偏移或任意下载网址 |
| 上传期间 | 单次请求持续至写入与校验完成，前端用上传事件显示已发送字节。不要要求同一 HTTP 服务在上传中并行响应轮询。连续 30 秒未收到数据或总耗时超过 10 分钟终止。中断后从头重传 |
| 切换与重连 | 引导槽设置成功后返回 `202`，`data.state=rebooting`，发送响应后重启。此操作通过持久化升级记录追踪，独立于易失性 jobs。浏览器每 3 秒检查 `/api/v1/auth/status`，最多 120 秒，超时提示检查 IP 或重新连接 AP，不能仅凭连接中断判定升级成功 |

状态按 `idle → receiving → verifying → rebooting → pending_verify → valid` 流转，异常分支为 `failed` 或 `rolled_back`。

1. **预检**。鉴权、检查请求长度和维护锁，使用 `esp_ota_get_running_partition()` 和 `esp_ota_get_next_update_partition(NULL)` 选择非运行槽，核对实际布局。先缓存镜像头和应用描述，检查 magic、芯片及修订范围、项目名、布局、版本和容量。可在此阶段拒绝的请求不打断穿透。
2. **写入**。通过预检后暂停调度、扫描和穿透，保留当前 Wi-Fi 与管理连接，升级期间延长配网 AP 窗口。记录原槽和目标版本，调用 `esp_ota_begin`，将已缓存头部和后续内容依次交给 `esp_ota_write`，每块最多 4 KiB，禁止整包放入 RAM。成功写入字节数必须等于声明长度。
3. **验签与切换**。调用 `esp_ota_end` 验证完整镜像及签名，再用 `esp_ota_get_partition_description` 复核板型和版本。全部通过才调用 `esp_ota_set_boot_partition`。写入途中失败且句柄仍有效时调用 `esp_ota_abort`；调用过 `esp_ota_end` 后无论成功失败都不得复用该句柄。未切槽失败时释放锁并恢复旧服务。[ESP-IDF OTA 写入接口](https://docs.espressif.com/projects/esp-idf/en/v5.5.4/esp32s3/api-reference/system/ota.html)
4. **启动确认**。开机通过 `esp_ota_get_state_partition` 识别 `ESP_OTA_IMG_PENDING_VERIFY`。60 秒内检查板型和分区、原配置可读、网络栈、HTTPS 服务、关键任务和看门狗。缺少互联网、路由器或 Go 节点不判失败。通过后调用 `esp_ota_mark_app_valid_cancel_rollback()`，确认成功再提交配置迁移，恢复穿透与定时任务。
5. **失败回滚**。新固件自检失败时调用 `esp_ota_mark_app_invalid_rollback_and_reboot()`。待确认阶段崩溃、看门狗复位或断电时，由启用回滚的 bootloader 在下次启动选择可用旧槽。旧固件结合升级记录、实际运行槽和镜像状态报告结果。若无可回退镜像或回滚 API 失败，停止自动重启循环，进入可用的本地恢复入口并提示串口修复。[ESP-IDF 启动确认和回滚条件](https://docs.espressif.com/projects/esp-idf/en/v5.5.4/esp32/api-reference/system/ota.html)

错误码按阶段区分。`409 OTA_BUSY / OTA_NOT_READY` 表示无法开始，`413 OTA_TOO_LARGE` 表示签名包超槽，`422 OTA_BOARD_MISMATCH / OTA_VERSION_REJECTED / OTA_VERIFY_FAILED` 表示镜像不兼容或未通过校验。写入和切槽失败记录 `OTA_WRITE_FAILED / OTA_BOOT_SET_FAILED`，意外中断或回滚记录 `OTA_INTERRUPTED / OTA_ROLLED_BACK`。升级记录只在关键阶段落盘，进度计数保留在 RAM。

## 6. 穿透配置与操作

### 6.1 先选择服务类型

**一个公网 TCP 端口对应一条规则，每条外部 TCP 连接对应一个独立会话。** 设备主动连接 Go 节点的 `7443/tcp`。外部客户端只访问业务端口。Go 和 ESP32 都不解析、改写或重试业务请求。Web 表单提供三种预设，使用同一个转发引擎。

| 预设 | 外网访问示例 | ESP32 连接的目标 | 用户需要确认 |
|---|---|---|---|
| 通用 TCP | `tcp.example.com:18082` | `192.168.10.60:9000` | 内网服务监听 TCP，按原应用协议连接 |
| HTTP | `http://web.example.com:18080/` | `192.168.10.58:8080` | 目标提供明文 HTTP，公网段也为明文。敏感业务选 HTTPS |
| HTTPS 透传 | `https://app.example.com:18081/` | `192.168.10.58:8443` | 目标本身提供 TLS，证书覆盖 `app.example.com`，外部客户端信任该证书链 |

三个业务域名和节点域名的 A 记录都指向同一台 VPS。`tunnel.example.com:7443` 的证书只用于 ESP32 与节点之间的控制和数据通道。访问 HTTPS 网站时，浏览器与内网 HTTPS 服务完成另一层 TLS 握手，网站私钥只放在内网服务端。Go 节点只转发这层 TLS 字节。把公网端口设为 443 或选择 HTTPS 预设都不能将明文后端变成 HTTPS。[TLS 服务身份校验](https://www.rfc-editor.org/rfc/rfc9525.html)

- **域名与端口**。首次联调直接使用示例的高端口。现有节点策略保留 80/443，若必须省略端口，可在 VPS 前配置受控的四层端口映射，例如外部 TCP 443 到节点 TCP 18081。保持客户端源 IP，内外两层均限制来源，禁止注入 PROXY 头。此时 `publicPort=443`、`remotePort=18081`。一个监听端口不能按 Host、SNI 或路径拆给多个目标。
- **网站地址**。目标看到原始 Host 或 `:authority`，包括显式的非默认端口。外部 URL、虚拟主机、重定向、Cookie 域和 WebSocket 来源策略在目标应用上配置。目标 TCP 对端通常为 ESP32 的 STA 地址，不能据此识别外部用户。Go 按实际公网对端执行来源 ACL，不添加 `X-Forwarded-For`。[HTTP 语义](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.2)
- **长连接与并发**。透传 HTTP/1.1 持久连接、分块上传下载、SSE、WebSocket/WSS 和基于 TCP 的 HTTP/2，包括原始 SNI 与 ALPN。HTTP/2 的多条流可共用一个会话，HTTP/1.1 的并行连接会分别占槽。优先让页面资源同源并在内网 HTTPS 服务启用 HTTP/2，尤其是单会话的经典 ESP32。服务器和浏览器需自行支持相应协议。[HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112.html#section-9.3) [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html#section-5) [WebSocket](https://www.rfc-editor.org/rfc/rfc6455.html)
- **限制**。不承载 UDP、QUIC 或 HTTP/3。目标站点不要向这个入口发布仅支持 HTTP/3 的地址或不可达的 `Alt-Svc`。本期不在 Go 节点托管网站证书、终止网站 TLS 或执行 HTTP 反向代理。[HTTP/3 传输要求](https://www.rfc-editor.org/rfc/rfc9114.html#section-2)

### 6.2 配置归属与表单

| 设置位置 | 由谁维护 | 可修改内容 |
|---|---|---|
| Go 节点 `config.json` | 服务器管理员 | 设备接入端口、服务证书、设备 ID 与令牌摘要、端口池、来源上限、连接和带宽上限 |
| 设备 → 内网穿透 → 服务器配置 | 设备管理员 | 服务器、设备身份、令牌、开关、全局并发与额外授权目标网段 |
| 设备 → 内网穿透 → 映射规则 | 设备管理员 | 名称、内网目标、公网端口、来源 ACL、超时、并发、限速、启停。只能在服务端授权内缩小范围 |

以下是两个独立请求的正文。示例使用保留域名和文档地址，上线时替换节点域名、网站域名、设备令牌和授权来源 `203.0.113.8/32`。公网浏览器访问 `http://web.example.com:18080/`，设备连接 `tunnel.example.com:7443`。

```json
{
  "enabled": false,
  "host": "tunnel.example.com",
  "port": 7443,
  "deviceId": "box-01",
  "deviceToken": "<从服务器安全取得的一次性显示值>",
  "maxSessions": 4,
  "extraTargetCidrs": []
}
```

```json
{
  "id": "lab-web",
  "name": "实验室服务",
  "serviceType": "http",
  "publicHost": "web.example.com",
  "enabled": false,
  "targetHost": "192.168.10.58",
  "targetPort": 8080,
  "remotePort": 18080,
  "allowedSources": ["203.0.113.8/32"],
  "maxSessions": 2,
  "connectTimeoutMs": 5000,
  "idleTimeoutSec": 60,
  "bandwidthKbps": 0
}
```

| 字段 | 类型、默认和校验 |
|---|---|
| `serviceType` | `tcp/http/https`，缺省 tcp。用于表单、地址生成和检查提示。HTTP、HTTPS 的目标端口预填 80、443，可改。切换类型不得静默覆盖手填的端口 |
| `publicHost,publicPort` | 外部访问域名或 IPv4，不含协议、路径、端口或用户信息。默认采用节点 host 和 remotePort，只有外层端口映射时才显式填 1～65535 的 publicPort。HTTPS 用 IP 访问需证书含对应 IP SAN。不参与目标解析、bind 或授权 |
| `enabled` | 两层开关均为布尔，默认 false。全局停用断开全部连接，保留各规则意图 |
| `host,port,tlsServerName` | 接入端口 1～65535，默认 7443。`host` 可为 DNS 主机名或 IPv4。使用域名时证书名默认同 host，使用 IP 时必须另填与证书匹配的 DNS 名 `tlsServerName`。主机名为 ASCII，≤253 字节，无协议和路径 |
| `deviceId,id,name` | 设备和规则 ID 均符合 `^[a-z0-9][a-z0-9_-]{0,31}$`，规则 ID 在设备内唯一且创建后只读。名称 1～48 UTF-8 字节 |
| `deviceToken` | 32 字节安全随机数的无填充 Base64URL，43 字符。只写，省略表示沿用，`null` 仅允许停用时清除。仅 `host,port,tlsServerName,deviceId` 规范化后全部与已保存值一致才能复用旧令牌，服务器测试也执行同样的检查。任一项变化必须重填。读取只给 `tokenSet` |
| `maxSessions` | 正整数。设备默认取板卡上限，规则默认取 2 与设备值的较小者。单规则 ≤ 设备配置 ≤ 板卡上限。显示与节点协商后的实际值 |
| `targetHost,targetPort` | 单播 IPv4 或 DNS 主机名，端口 1～65535。只允许当前 STA 直连的私网地址及 `extraTargetCidrs` 中显式授权的其他私网，最多 4 段。排除网络/广播、环回、链路本地、组播、AP 网段、设备自身和中转入口 |
| `remotePort` | 1024～65535，排除设备接入端口和服务端保留端口。启用规则间不重复，最终由 Go 端实际 bind 决定 |
| `allowedSources` | 最多 8 个规范 IPv4 CIDR，单 IP 归一为 /32。拒绝 /0、非法掩码和非网络地址，空列表仅能保存停用草稿。每一段都须包含于节点对该设备授权的某一段中 |
| `connectTimeoutMs,idleTimeoutSec` | 内网解析与连接总计 500～8000 ms，默认 5000。空闲值 30～86400 秒，通用 TCP 默认 300，HTTP/HTTPS 默认 60，长连接建议 1800 并配合应用心跳 |
| `bandwidthKbps` | 0 或 64～100000，单位 1000 bit/s，0 表示不增加规则限额，节点总限额仍生效 |

S3 最多保存 32 条、启用 16 条，经典 ESP32 为 8 条和 4 条。DNS 目标每次新建连接都解析 A 记录并逐个校验，选取通过授权的数值地址直接连接，禁止连接库二次解析。没有合格地址时返回 `TARGET_DENIED`。首版只映射获授权的内网设备，禁止将本机管理入口映射到公网。服务自身负责业务鉴权。HTTP 明文可被节点读取，所有模式均禁止记录正文。

### 6.3 设备 API 和生效反馈

| 方法与路径 | 行为 |
|---|---|
| `GET/PUT /tunnel/server` | 读取脱敏参数或完整替换。更换节点、身份、令牌或额外网段要二次确认，关闭旧通道再按新配置建立。修改失败不跨节点自动回退 |
| `POST /tunnel/server/test` | 对提交的候选配置做 DNS（IP 直连时跳过）、TCP、TLS 和 `PROBE` 鉴权，返回每步耗时和授权范围，不保存、不抢占在线设备、不创建监听 |
| `POST /tunnel/reconnect`、`GET /tunnel/status` | 手动重连，查询 `state,lastCode,lastConnectedAt,heartbeatRttMs,retryInSec,desiredRev,ackedRev,activeRules,activeSessions,pendingSessions,effectiveLimits,networkReviewRequired` |
| `GET/POST /tunnel/rules` | 列表或创建，创建使用 6.2 的规则对象。保存后返回本地版本和同步状态 |
| `GET/PUT/DELETE /tunnel/rules/{id}` | 详情、全量替换或删除。删除后立即关闭本地会话，保留待撤销标记直到快照确认或旧控制连接结束 |
| `POST /tunnel/rules/{id}/enable`、`…/disable` | 幂等修改开关。停用立即拒绝新 OPEN 并关闭已有会话 |
| `POST /tunnel/rules/{id}/test`、`…/retry` | 前者只探测目标 TCP 连通性，后者仅对拒绝项重新申请，递增 `desiredRev`，不打断其他规则 |
| `POST /tunnel/confirm-network` | 已登录管理员核对当前网络、目标及来源后确认，要求 If-Match 和二次确认票据；仅绑定当前已验证网络，不改变规则开关 |
| `GET /tunnel/sessions`、`DELETE /tunnel/sessions/{id}` | 按规则列出会话 ID、来源、时长、上下行字节、阶段。手工断开指定会话并通知对端 |
| `GET /tunnel/stats` | 全局及分规则的累计连接、失败、字节、当前速率、最近错误和统计起点。附第 9.5 节节点摘要与采样时间，节点数据过期显示未知。上下行以 ESP 发往 Go 和 Go 发往 ESP 为准，重启清零 |

**页面操作顺序**

1. 「服务器配置」填写节点、设备 ID 和令牌。点击「测试服务器」分步显示 DNS、TCP、TLS、认证耗时，展示可用端口池、来源上限与并发额度。测试成功不代表已建立常驻连接。保存后打开总开关。
2. 「映射规则」选择 TCP、HTTP 或 HTTPS，填写目标地址、端口、外部访问域名和公网端口。提供「从授权范围选择」和「填写单个公网 IP」；不要把设备的内网 IP 当作外部来源。未填写 ACL 只能保存停用草稿。端口建议值排除本地已占用和保留项，实际以 Go 监听结果为准。
3. 「测试目标」只做内网 TCP 连接。显示“端口可连接，尚未验证网站或证书”。点击「启用」前列出受影响会话、监听地址和访问来源。规则卡片按 `enabled / syncState / boundPort / targetState / targetCheckedAt / lastCode` 分栏显示。`syncState` 取 `disabled/pending/syncing/active/rejected/offline/paused`，`targetState` 取 `unknown/reachable/unreachable`。目标改变后清除旧探测结果。
4. 只有 `active` 才启用「复制访问地址」。Web 地址按 `scheme://publicHost[:publicPort]/` 生成，默认端口省略。通用 TCP 复制 `host:port`。同时显示当前监听端口和上次成功配对时间。可复制的 URL 不含凭据。管理员浏览器不自动请求目标。
5. 管理员从允许的外部网络按 7.3 验证。监听成功仅表示节点具备入口，设备不从 TCP 建连推断 HTTP 状态、证书有效或网站可用。失败项展示具体错误、建议动作与重试按钮，不要求重启设备。

### 6.4 换网与配置安全

- 首次启用把本机网络档案代号和 STA 出口的 IPv4 网络前缀绑定到穿透配置。档案代号为本地随机 ID，与 Wi-Fi 凭据同事务保存，不以 SSID 作为唯一身份。正常掉线重连、同档案同网段 DHCP 换 IP 或漫游不需再次确认，旧 TCP 连接仍按 9.1 处理。
- 试连候选网络前停发并清除旧连接。试连失败恢复原网络后自动重连。免登录配网或后台显式换网成功、忘记网络、前缀变化时保留规则但暂停穿透，显示 `NETWORK_REVIEW_REQUIRED`。新建网络档案即使 SSID 相同也需复核。管理员核对目标地址后才能恢复，避免把新网络里相同 IP 的另一台主机暴露出去。首次在未联网时保存的启用意图也要完成绑定。
- 既有配置缺少绑定信息时按待确认处理。网络绑定不导出，不能以导入备份绕过复核。测试目标和手动重连不解除暂停。后台仍允许本地管理员检查状态和停用规则。免登录配网页面不能查看映射或执行复核。

## 7. Go 服务端与远程部署

### 7.1 程序和策略文件

单一 Go 二进制，标准库 `net`、`net/netip`、`crypto/tls`、`crypto/rand`、`encoding/json`、`log/slog`。模块声明和 CI 锁定同一 Go 工具链。实现 `serve -config PATH`、`check -config PATH`、`token new`、`version` 四个命令。`token new` 只在本地交互终端输出一次原值和摘要，原值录入设备，服务端只保存对 43 个 ASCII 字符计算的 SHA-256 小写十六进制摘要，比较用 `subtle.ConstantTimeCompare`。禁止把令牌放进参数、配置示例或 journal。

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
      "tokenHashes": ["<替换为64位小写十六进制摘要>"],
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

- `check` 与 `serve` 共用严格解析器。拒绝未知/重复字段、重复设备、无效证书或私钥、空授权、交叠端口池、保留端口和超界值。端口池为含两端的区间，每设备最多 8 段、8 个来源段、1～16 条启用规则。`tokenHashes` 允许 1～2 个摘要供轮换。示例中的占位符必须校验失败。
- 节点 `maxSessions` 取 1～1024，设备级取 1～4。各层 `maxPending` 为 1～同层最大会话数，`maxQueued` 为 0～同层最大会话数。设备 maxRules 不超过可授权端口数，maxSessions 不超过节点总额。配置加载时检查各层约束与描述符预算；实际准入始终同时受节点、设备和规则的最小余量限制。

**节点的资源边界**

| 资源 | 限制与处理 |
|---|---|
| 接入与握手 | 使用 `tcp4`，最低 TLS 1.2。先占接入名额再派生处理任务。握手及读首帧共用全局 16 个名额，另限制每 IP 同时 4 个，首帧验证后转入相应连接预算。每来源每分钟失败鉴权 30 次则冷却 60 秒，计数表最多 1024 项 |
| 业务连接 | `maxSessions` 包含配对中和转发中，`maxPending` 是其子集。`maxQueued` 按节点和设备各设硬上限，独立计数，只保留公网 socket。`queueTimeoutMs` 为 0～2000 ms，0 或任一层队列上限为 0 则禁用排队。准入流程见 9.2 |
| 带宽 | 设备与规则各用一个双向共享令牌桶，同时满足才扣减，0 表示该层不限。突发量为 1 秒额度、至少 4096 字节。按实际业务字节扣减额度，按会话和方向公平轮转。限速等待可被取消，不持锁睡眠，不影响控制心跳 |
| 控制与监听 | 每设备一个串行状态处理任务，一个控制流读者和一个写者。发送队列 32 条，至少 8 条留给心跳、规则结果及取消。普通 OPEN 无位置时拒绝该次请求并回收预占，统计快照可合并丢弃。关键事件无法入队或控制写入持续阻塞 5 秒则断线并清理。所有业务监听独立 accept，网络 I/O 不持全局锁 |
| 文件描述符 | 启动和重载时校验 `1 + 设备数 + Σ设备可监听规则上限 + 2×节点最大会话数 + 节点最大排队数 + 16 + 64` 不超过软限制。保留 64 供日志、重载及内部使用。限制临时监听槽，先预留再 bind，超额拒绝变更。接入失败或描述符不足时限频告警并按 50 ms～1 秒退避，禁止忙循环 |

只允许在线设备创建业务监听，进程重启后等待新快照。`publicBind` 只能是本机 IPv4 监听地址。只按真实 TCP 对端地址执行 ACL，先校验再排队，不信任请求头。队列和握手资源均须有所有者、有限寿命和失败释放路径。[Go 网络监听](https://pkg.go.dev/net#Listen) [Go TLS 配置](https://pkg.go.dev/crypto/tls#Config)

**重载与退出**

- `SIGHUP` 读入独立候选配置，加载证书、校验策略及预算后原子切换；失败保留旧配置，记录 `reload_failed`。监听地址变化要求重启。仅换证书时新握手使用新证书，不中断既有转发。
- 凭据增加或删除未使用的备用摘要不打断在线设备。撤销当前凭据、停用、删除或改变该设备授权上限时，先禁止其旧代入场并撤销入口，再结束排队、配对和活动会话。全局额度调低立即限制新接入，已授权的存量会话自然释放。校验后迟到的 AUTH、入队出队和 BIND 在提交前复核当前授权版本。
- 令牌轮换按添加第二摘要 → 测试新凭据 → 设备保存并重连 → 确认新身份上线 → 删除旧摘要执行。`SIGTERM` 停接所有入口，取消排队和配对，保持控制心跳，已配对会话最多排空 10 秒后统一退出。

### 7.2 在 Linux VPS 上安装

以下为交付后的部署步骤，假设目标为 Debian 系、systemd、已有域名 A 记录和匹配的公信 CA 完整证书链。域名直连 VPS，接入和映射端口走原始 TCP。证书续期后先检查再 reload。构建示例在 Linux 的 `server/` 下执行，架构取目标服务器实际值。

```bash
go test -race ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o yeebox-server ./cmd/yeebox-server
```

将二进制、示例配置及服务单元复制到 VPS 暂存目录，校验构建产物摘要。首次安装以管理员在该目录执行，证书文件也放在受保护的暂存位置。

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

`deploy/yeebox.service` 内容如下。

```ini
[Unit]
Description=YeeBox TCP relay
After=network-online.target
Wants=network-online.target

[Service]
User=yeebox
Group=yeebox
ExecStartPre=/usr/local/bin/yeebox-server check -config /etc/yeebox/config.json
ExecStart=/usr/local/bin/yeebox-server serve -config /etc/yeebox/config.json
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

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now yeebox
sudo systemctl status yeebox --no-pager
sudo journalctl -u yeebox -n 50 --no-pager
sudo ss -lntp
```

1. 云安全组和主机防火墙都保留现有运维入口。开放设备可达的接入 TCP 7443，业务 TCP 18080 仅向真实授权来源开放。后续每新增端口同步检查两层防火墙。不要根据端口池盲目开放整个范围。
2. 设备上线前应只有接入端口。完成 6.3 后确认出现业务监听，再从授权网络访问自有测试服务。受限来源连接不得到达内网服务。若防火墙先拦截，则另在隔离环境验证应用层 ACL。
3. 日志按 `event,deviceId,ruleId,sessionId,code,durationMs,bytesUp,bytesDown` 检索。只有 7443 时检查 `auth/rule_bind`，已监听但访问失败依次查防火墙、来源、配额、目标及配对阶段。
4. 更新前保留上一版本二进制和权限受控的配置。配置变更先 `check` 再 `systemctl reload yeebox` 并检查 journal 的 `reload_ok`。二进制更新采用同文件系统原子替换后 restart。启动或联调失败恢复旧程序和兼容配置，保留已撤销凭据的禁用状态，重新执行上述验收。

### 7.3 网站上线检查

准备一个只读的自有测试路径，例如 `/health`。按 6.1 配置 HTTP 和 HTTPS 两条规则，确认节点授权及防火墙允许 18080、18081。以下示例替换成实际服务名、端口和路径执行。测试机需处在授权来源内，域名应直达该 VPS。

```bash
curl -4 --connect-timeout 5 --max-time 25 -i http://web.example.com:18080/health
curl -4 --connect-timeout 20 --max-time 30 -i https://app.example.com:18081/health
```

若 HTTPS 失败，从有权访问该内网服务的局域网测试机直连目标，同时保留外部网址的域名和端口，检查目标本身是否接受对应的 SNI、Host 和证书。`--connect-to` 只替换实际连接终点。内部 CA 用 `--cacert` 指定可信根，不跳过证书验证。[curl 连接参数](https://curl.se/docs/manpage.html#--connect-to)

```bash
curl --noproxy '*' --connect-to app.example.com:18081:192.168.10.58:8443 -i https://app.example.com:18081/health
```

| 现象 | 先确认 | 再处理 |
|---|---|---|
| `active` 但节点无入站记录 | 域名 A 记录、客户端实际出口、上游防火墙或代理 | 检查监听地址与实际映射端口；TCP 握手成功也可能随后被 ACL 拒绝 |
| 配对成功，HTTPS 握手报错 | 是否误指向明文端口，目标证书链、域名和 SNI | 对照上面直连结果；修改网站证书不需要替换节点接入证书 |
| 返回 400/404 或跳转内网地址 | 目标虚拟主机、Host 含端口、应用的外部基址 | 配置目标网站，检查重定向 Location 和页面引用的绝对 URL |
| 页面只加载一部分 | 并发、排队超时、资源拒绝、浏览器每域连接数 | 结合 9.5 指标定位，优先使用同源 HTTP/2，缩短闲置连接占用 |
| 长连接固定时间断开 | 规则空闲、应用心跳、上游超时或数据通道异常 | 区分隧道心跳和业务心跳，按实际推送间隔调参 |

## 8. 隧道协议 YB/1

本文以两端尚未发布的 YB/1 为同一开发基线。以下字段、结果码和样本应同时进入 C 和 Go 的共享测试集。发布后未知必填字段或不兼容语义需要升级协议版本，禁止静默降级。

### 8.1 连接与帧

ESP32 主动建立一条长期控制 TLS，每个公网业务会话再单独建立一条数据 TLS，测试使用短连接。三者使用同一节点和接入端口。一次控制连接选定一个实际节点 IPv4，所有关联数据连接固定连接同一 IP，证书校验名保持不变。不得为每条数据连接重新轮询域名，否则可能连到没有票据的进程。首版每个接入地址只由一个 Go 实例处理，不在其前面放逐连接分流的负载均衡。ESP 使用证书包验证 CA、有效期和主机名，显式设置 `esp_tls_cfg_t.common_name` 为预期证书名并发送匹配的 SNI，校时或证书错误不得降级。TLS 握手限 5 秒，完成后 3 秒内必须收到首帧。[ESP-IDF ESP-TLS](https://docs.espressif.com/projects/esp-idf/en/v5.5.4/esp32s3/api-reference/protocols/esp_tls.html)

固定 12 字节头，所有多字节整数为无符号网络字节序。手动读写字段，禁止直接发送 C 结构体。

| 偏移 | 字节数 | 字段 | 规则 |
|---:|---:|---|---|
| 0 | 2 | magic | `0x5942`，ASCII YB |
| 2 | 1 | version | 固定 1 |
| 3 | 1 | type | 见下表，表中为十六进制 |
| 4 | 4 | requestId | 请求方在本连接内递增，跳过 0，响应原样回显。无响应事件及数据帧用 0 |
| 8 | 4 | length | 仅正文长度。JSON 1～8192，DATA 1～4096，FIN 为 0 |

完整读头、先校验类型和长度再分配正文。首帧、OPEN、READY、ERROR、RST 等小消息再限 1024 字节，AUTH_OK、PROBE_OK、RULE_SYNC、RULE_RESULT、STATS 可用 8192 字节。固定复用接收区，队列只存索引或紧凑字段，不预分配 32 个最大帧。除 DATA、FIN 外，正文为单个 UTF-8 JSON 对象，区分大小写，禁止重复键、未知字段和尾随数据。首帧只允许 AUTH、PROBE 或 BIND。版本不支持、魔数错误、超长、非法方向/阶段、数据截断均关闭对应连接，禁止尝试猜测下一帧边界。认证前不回显敏感细节。

### 8.2 消息字典

E 指设备，S 指 Go 节点。`controlId,sessionId` 均为服务端生成的 16 字节随机数小写十六进制。`ticket` 为 32 字节随机数的无填充 Base64URL。`rev` 为当前控制连接内递增的 uint32 快照号（页面以 `desiredRev` 表示最新期望号，`ackedRev` 表示已确认号），从 1 开始，溢出前重连，与配置 ETag 分离。`gen` 是某条规则最近一次改变转发行为或显式重试失败项时使用的快照号，初次为该规则首次出现的 rev。新控制连接重置 rev/gen，必须连同 controlId 比较。`rev` 用于匹配同步结果，`gen` 用于校验连接，未变规则跨快照保持 gen。

| type | 消息 / 方向 | 正文必填字段及响应 |
|---|---|---|
| 01 | AUTH E→S | `deviceId,deviceToken,firmware,capacity`。capacity 含设备实际 `maxRules,maxSessions,maxPending`，均为正整数。成功占用唯一控制连接，返回 02，失败返回 7F 后关闭 |
| 02 | AUTH_OK S→E | `controlId,heartbeatSec=15,deadSec=45,limits`，limits 含 `portRanges,sourceCidrs,maxRules,maxSessions,maxPending,bandwidthKbps,queueTimeoutMs,maxQueued`。maxRules、maxSessions、maxPending 按双方及节点硬上限取小，并保证 maxPending ≤ maxSessions |
| 03 / 04 | PROBE / PROBE_OK E→S→E | 请求同 AUTH，成功只返回 `limits`，随后关闭。在线设备也允许测试 |
| 05 / 06 | PING / PONG E→S→E | 正文均为 `{}`。以相同 requestId 和本地单调时间计算 RTT |
| 10 | RULE_SYNC E→S | `rev,rules`，只含启用项。每项必须且仅含下例字段，空数组撤销所有入口 |
| 11 | RULE_RESULT S→E | `rev,results`，逐条返回 `id,gen,code,boundPort`，失败端口为 null。未出现的旧规则已释放 |
| 20 | OPEN S→E | 事件 `controlId,ruleId,gen,sessionId,ticket,peerIp,peerPort`。服务端不发送目标地址 |
| 21 | OPEN_ERROR E→S | 事件 `sessionId,code`，目标失败或设备拒绝，立即释放等待连接 |
| 22 | CANCEL 双向 | 控制事件 `sessionId,code`，终止等待或活动会话，重复或已关闭时忽略 |
| 23 | STATS S→E | 事件 `controlId,seq,queued,pending,active,queueTimeouts,quotaDrops,aclDrops,pairTimeouts`。仅统计本设备，seq 为本控制代递增序号，各计数均为非负整数，见 9.5 |
| 24 | RULE_DOWN S→E | 事件 `controlId,ruleId,gen,code`。节点监听不可用，冻结该项。设备只接受当前代事件，显示 rejected 并允许重试 |
| 30 / 31 | BIND / READY E→S→E | 数据连接首帧 `controlId,ruleId,gen,sessionId,ticket`。成功返回 `sessionId`，失败 7F 后关闭。READY 后才能发业务帧 |
| 40 / 41 / 42 | DATA / FIN / RST 双向 | 数据连接专用，依次为二进制原文、零字节、`{"code":"IO_ERROR"}` 等中止原因。每连接仅一会话 |
| 7F | ERROR S→E | 失败响应 `code,retryable`，对应请求 ID。控制请求失败关闭控制连接，单条规则被拒使用 11 |

示例为启用 6.2 示例规则后的控制正文，两条分别发送。`name,serviceType,publicHost,publicPort,targetHost,targetPort,connectTimeoutMs` 均不上送，`gen` 在构造快照时填入。所有 CIDR、端口、超时和数量按第 6、7 节独立校验。

```json
{"rev":1,"rules":[{"id":"lab-web","gen":1,"remotePort":18080,"allowedSources":["203.0.113.8/32"],"maxSessions":2,"idleTimeoutSec":60,"bandwidthKbps":0}]}
```

```json
{"rev":1,"results":[{"id":"lab-web","gen":1,"code":"OK","boundPort":18080}]}
```

下列十六进制测试向量包含完整帧，供 C 与 Go 编解码测试共用。

```text
PING requestId=1   59 42 01 05 00 00 00 01 00 00 00 02 7b 7d
DATA 00 ff 41      59 42 01 40 00 00 00 00 00 00 00 03 00 ff 41
FIN                59 42 01 41 00 00 00 00 00 00 00 00
```

## 9. 规则同步与数据转发

### 9.1 控制连接、重连与规则一致性

**设备控制状态**

`disabled → wait_network → wait_time → dialing → authenticating → syncing → online`。需复核网络时停在 `wait_review`。TCP 建立、TLS 成功、节点认证通过、规则生效分别记录，规则全部被拒仍可保持控制在线。上线或节点重启后只以设备最新完整快照为准。

| 事件 | ESP32 处理 | Go 处理 |
|---|---|---|
| 首次连接 | STA 已获 IP、时钟有效、网络绑定匹配后连接。每台设备只允许一个在途控制拨号，认证后 5 秒内发全量快照 | 身份校验成功后按设备 ID 原子登记。重复身份遇到健康连接返回 `DEVICE_BUSY`，不允许匿名或 PROBE 顶掉现有连接 |
| 正常心跳 | 每 15 秒 PING，最多保留最近 3 个未过期请求 ID。只接受本代匹配的 PONG 计算 RTT。30 秒未收到有效响应标记 `suspect`，暂停接受新 OPEN，不拆已有转发 | 30 秒未收到 PING 暂停派发并拒绝新连接。收到有效 PING 立即 PONG。两端分别按收到有效心跳解除本地暂停 |
| 通道失效 | 本代连续 45 秒无有效 PONG，或收到 EOF、不可恢复错误，立即清理并退避；显式停用、OTA、换网时停止重试 | 连续 45 秒无 PING、断开或撤销授权，立即关该代监听，取消排队和配对，关闭活动会话。延迟清理必须匹配 controlId 和监听实例，禁止误删新代资源 |
| Wi-Fi 掉线、STA 地址变化 | 递增网络代次，释放旧 socket、取消相关任务。重复的相同地址 GOT_IP 不打断正常连接。恢复后重新解析节点，不复用旧缓存和 TLS 上下文 | 发现旧连接已失效即可释放。半开连接最迟由心跳超时回收。入口无设备时不积压公网请求 |

如运行期间校时过期，拒绝新 OPEN 并返回 `TIME_UNSYNCED`，不拆除已验证的连接。校时恢复后继续准入。控制心跳初始时间点为 AUTH_OK，收到无关控制帧不能延长心跳期限。

**重试策略**

DNS、TCP、心跳等临时失败用独立的隧道退避计数器，按 1、2、4、8、16、32、60 秒加 ±20% 抖动，最终截断到 60 秒，控制在线 60 秒后再清零。同网络恢复或手动重连只唤醒一次。`DEVICE_BUSY` 每 5 秒加抖动重试，持续 60 秒仍冲突转普通退避并提示检查重复 ID。证书验证失败每 5 分钟重试，时间校正后立即重试一次。令牌无效、设备禁用或协议不兼容停止自动重试，允许手动重试。无线网络恢复不触发重新配网。[ESP-IDF Wi-Fi 地址变化处理](https://docs.espressif.com/projects/esp-idf/en/v5.5.4/esp32s3/api-guides/wifi.html)

**配置更新**

本地保存和远端生效分开处理。一次只允许一个未确认快照，后续编辑合并为下一版。每次同步最多一次重发，重发使用同一 requestId、rev 和完全相同的正文。5 秒无确认重发，累计 10 秒仍无确认即重连。Go 缓存本代最近一次结果，重复请求只回原结果；低版本、同版本不同正文或非法 gen 均报 `BAD_SNAPSHOT`。设备忽略已处理过的重复结果，其他结果必须与在途请求及完整的 `(id,gen)` 集合一致。

| 变更 | 本地与远端生效规则 |
|---|---|
| 只改名称、访问链接或页面预设 | 只改设备显示，不改变实际端口、目标和转发策略时不发快照，不断连接 |
| 新增、重启某条规则、修改目标或转发参数 | 受影响项立即冻结，关闭其旧会话并取消在途请求。重建时分配新 gen，目标即使只存在设备端也必须换 gen。未变项继续工作，包括其排队、等待 BIND、已配对会话 |
| 停用、删除、收紧 ACL | 本地立即停止该项访问。Go 收到快照先撤销旧授权并清除关联资源。端口不再使用即关闭监听。全局停用关闭整个控制连接 |
| 修改公网端口、端口冲突 | 先校验候选端口并预建不派发的监听，成功后切换。失败则该规则拒绝、撤销原入口，页面显示被拒原因和旧端口已关闭。不可因失败在后台恢复旧 ACL 或旧目标。其他规则不动 |
| 仅重试某一失败项 | 新快照中只给该失败项分配新 gen，未变的拒绝项沿用原结果。更新设备总容量、节点或授权身份会重连整台设备，保存前提示影响范围 |

1. Go 先校验快照结构、重复 ID、重复端口和总数。设备若发现离线配置超出协商数量，先同步空表、列出超额数并提示选择需要保留的规则，禁止任意挑选。非法结构或超额上送返回 `BAD_SNAPSHOT/RULE_LIMIT` 后断开。端口、来源、规则配额与 bind 失败按规则返回，不拖累其他合法项。单规则 maxSessions 超出协商值时返回 `QUOTA_EXCEEDED`，页面按 AUTH_OK 展示建议上限。新建和重新申请必须用当前 rev 作为 gen；沿用历史 gen 必须是上一快照中相同 ID、相同 gen 和相同转发字段的规则。
2. 端口表以 `(publicBind,remotePort)` 唯一占用。每次变更按设备串行提交。复用同一端口时原子替换其路由，accept 时固定规则代次，跨切换的旧请求一律拒绝。新监听先提交 RULE_RESULT 到有序写队列再开放新版 OPEN。未改变的规则按 controlId、ruleId 和 gen 校验代次，不因其他规则的 rev 增长拒绝。
3. 设备收到对应 OK 且该规则没有更新待提交，才允许接入。`ackedRev` 表示完整结果已经收到，具体以各项 code 为准。旧快照晚到不能重新解冻已禁用或再次更改的规则。Go 监听异常退出时立即冻结该项，清除其队列和会话，发送 `RULE_DOWN` 并保持失效，等待该项新 gen。已关闭的旧监听退出不触发新代告警。除非控制通道同时失败，其他规则无须重连。

### 9.2 从公网连接到双向转发

```mermaid
sequenceDiagram
    participant U as 外部客户端
    participant S as Go 节点
    participant E as ESP32
    participant L as 内网服务
    E->>S: TLS + AUTH
    S-->>E: AUTH_OK
    E->>S: RULE_SYNC
    S-->>E: RULE_RESULT
    U->>S: TCP 18080
    S->>S: 校验来源，短时排队或预留名额
    S->>E: OPEN 绑定控制代和规则代
    E->>E: 检查版本、来源与本地目标
    E->>L: TCP 8080
    E->>S: 新 TLS + 一次性 BIND
    S-->>E: READY
    U->>S: 请求并关闭写端
    S->>E: DATA + FIN
    E->>L: 写完后 shutdown WR
    L-->>E: 响应和 EOF
    E-->>S: DATA + FIN
    S-->>U: 写完后 CloseWrite
```

**准入和配对**

1. Go 用真实对端 IP 查 ACL，验证设备、策略及当前规则代。未授权立即关闭，绝不向设备发送 OPEN。仅在会话或配对名额暂满时进入设备级短队列，每条规则 FIFO、规则间轮转，不允许新到请求长期插队。节点、设备任一队列已满或等待超时就关闭，禁止淘汰活跃会话。排队期间不读取、回放或向业务流写入任何内容，也不申请 ESP32 资源。不能仅因外部客户端尚未发送数据就拒绝连接，某些 TCP 服务会先发欢迎信息。
2. 出队时重新检查权限、代次和剩余时间。原子预占节点、设备、规则会话数以及两级 pending 名额后才生成票据并派发 OPEN。任一层未获名额都不能部分扣减。节点为每台设备限制并行 OPEN，按 AUTH_OK 的 maxPending 派发。单个设备或慢客户端不能占住控制循环。排队只吸收短时突发，不能保证并发超过设备容量的网站完整加载。经典 ESP32 若需并发加载多个 HTTP/1.1 资源，须先用目标站实测。
3. ESP32 验证 `controlId + ruleId + gen + peerIp`、本地启用状态、网络和资源后，按本地规则解析并连接唯一目标。检查失败回 OPEN_ERROR。成功后向本代节点建立专用数据 TLS，发送 BIND。禁止依据远端请求指定目标；同一 sessionId 重复 OPEN 不重复拨号。
4. Go 在同一临界区核对 `controlId + ruleId + gen + sessionId + ticket`、等待状态和期限，一次性转为 `binding`。错误票据不消费合法票据。提交 READY 前再次确认未被取消，完整发送 READY 后转为 `active`，只释放 pending 名额。双方严格等 READY 才传业务字节。READY 与首个 DATA 可能合并到一次读取，保留未消费部分。
5. 统一状态 `queued → pending → binding → active → closing → closed`。任何阶段被取消、超时、失败均可进入 closing。每端按会话唯一所有者回收，先摘表和失效票据，再通知并解除阻塞、销毁 socket/TLS、归还缓冲和相应名额。重复 CANCEL、过期定时器和迟到 BIND 不得二次释放或复活会话。遇到公网已断开的情况，在首次读写发现后立即回收。

**时间预算**

所有阶段使用各自单调时钟，设备与节点不比较彼此的墙上时间。

| 阶段 | 初始期限 | 到期动作 |
|---|---|---|
| 外部 accept → READY 完整发送 | Go 端硬上限 20 秒，包含排队和控制通知；票据到期时间同此上限 | 取消、关闭并释放名额。到期后不允许配对 |
| 短时排队 | 默认 1500 ms，最大 2000 ms | `QUEUE_TIMEOUT`，队满为 `QUEUE_FULL` |
| ESP 收到 OPEN → READY | 本地最多 16 秒，仍受 Go 端总期限约束 | 终止本次建立，报告失败阶段 |
| 目标 DNS + TCP | 共用 `connectTimeoutMs`，默认 5 秒，最多 8 秒 | `DNS_FAILED / TARGET_TIMEOUT / TARGET_REFUSED` |
| 到 Go 的数据 TCP + 隧道 TLS | 共用 5 秒 | `DATA_TLS_TIMEOUT` 或具体证书错误 |
| BIND → READY | 2 秒，未完成也不能延长之前的硬期限 | `PAIR_TIMEOUT` |

每一步取阶段限额与本端剩余总预算的较小值。握手或票据过期不自动重放业务数据。控制拨号和 PROBE 的 DNS、TCP + TLS、认证响应分别限 3、5、3 秒，认证后规则同步另计。HTTPS 客户端可能在配对前就发出 ClientHello，只有 READY 后才会转交内网目标。首屏耗时还包含业务 TLS 握手和应用处理。

### 9.3 双端转发实现

**ESP32 客户端**

- 设备控制任务独占控制 TLS 和心跳。独立有界连接任务负责目标解析、建连和新数据 TLS 握手，S3 最多 2 个，经典 ESP32 最多 1 个。交接给转发任务时一次性移交 TLS 上下文、socket、缓冲和已收字节；交接前后始终只有一个所有者，禁止多任务读写同一 TLS。队列满直接释放并返回 `LOW_RESOURCE`。
- DNS 使用固定数量的工作任务和有限队列，超时或换网后按代次丢弃迟到结果。不要让阻塞式 `getaddrinfo` 占住控制或现有会话的转发循环。本机 IDF v5.5.4 的 `components/esp-tls/esp_tls.c` 在连接路径中会解析地址，异步连接也可能进入 `select` 等待。传已解析的数值地址，配置 `non_block=true`、有限正值 `timeout_ms`、原始校验域名，按剩余预算判断超时。握手路径与转发循环分离，禁止 0 超时无限等待。[ESP-TLS API](https://docs.espressif.com/projects/esp-idf/en/v5.5.4/esp32s3/api-reference/protocols/esp_tls.html)
- 活跃连接采用非阻塞 socket 与 `select`；每轮重建 fd 集，超时取最近定时器和 50 ms 的较小值。先处理 TLS 已解密缓存，再取就绪事件。非阻塞 TCP 连接完成后核查 `SO_ERROR`。每个会话每方向每轮最多处理 4096 字节，轮转调度，EAGAIN 或无进展时等待，不能自旋。
- 当前 `sdkconfig` 的 TLS 出站明文缓冲为 4096 字节。12 字节帧头加满载 DATA 为 4108 字节。ESP 发送时可以将正文分成最多 4084 字节一帧，或分段短写，接收端必须接受完整 4096 字节正文。不要假定一帧对应一次 TLS 读写。写操作返回 WANT_READ 或 WANT_WRITE 时保留原缓冲、偏移与长度，按要求等待并用相同参数重试。正数短写只移动已提交的部分。TLS 对象通过 `esp_tls_conn_destroy` 统一销毁，底层 fd 不重复 close。[mbedTLS 写入契约](https://mbed-tls.readthedocs.io/projects/api/en/v3.6.4/api/file/ssl_8h/)
- 每方向独立环形缓冲，S3 为 8 KiB，经典板为 4 KiB。帧头单独保存，按剩余容量增量收正文。满时暂停该方向的应用读，降到半容量恢复；反向写、TLS 状态推进和控制心跳继续。禁止为大文件、HTTP 请求或 TLS 记录整块分配无限缓存。

**Go 节点**

- 每会话两个转发循环，公网 TCP → DATA 编码 → 数据 TLS，以及数据 TLS → DATA 解码 → 公网 TCP。固定大小缓冲，`io.ReadFull` 精确取头和正文。普通 TCP 读取若同时返回 `n>0` 和 EOF，先发送全部有效字节再处理 EOF。写端循环处理短写，写过的前缀绝不能重发。[Go Reader 约定](https://pkg.go.dev/io#Reader)
- TLS 同一方向单写，完整帧间才可插入 FIN 或 RST。`context` 取消时主动解除阻塞 I/O，用 `sync.Once` 确保只收尾一次，等待两个循环退出。单边正常 EOF 不触发全会话取消。不能把未完成的帧或残余解码状态带给下一连接。
- 完成握手、首帧或配对后清除该阶段的绝对 deadline。转发读不继承握手的短超时。采用单独的会话空闲计时器，不能用单向读超时终止持续上传或下载。写前单独设置写期限，写完清除。Go TLS 写超时后直接终止会话，不能重置期限继续复用该 TLS 连接。[Go net.Conn](https://pkg.go.dev/net#Conn) [Go TLS 写超时](https://pkg.go.dev/crypto/tls#Conn.SetWriteDeadline)

### 9.4 长连接、背压与关闭语义

| 机制 | 判定与动作 |
|---|---|
| TCP 保活 | 控制、数据和目标 TCP 开启 `SO_KEEPALIVE`，初始空闲 60 秒、间隔 15 秒、连续 3 次无响应判失效。控制与数据通道开启 `TCP_NODELAY`，小请求不等填满 DATA 帧。保活包不算业务流量。[ESP-IDF lwIP TCP 选项](https://docs.espressif.com/projects/esp-idf/en/v5.5.4/esp32s3/api-guides/lwip.html) |
| 业务空闲 | 以 READY 为起点，双向共用最后业务进展时间，有任一方向的有效字节继续流动就不触发空闲。心跳不续业务空闲。SSE 注释、WebSocket Ping/Pong 等应用字节可续期，建议间隔小于规则空闲的一半。隧道不主动注入业务心跳 |
| 写阻塞 | ESP 有可写数据连续 15 秒无进展，或 Go 单次限长写超过 15 秒，报 `WRITE_TIMEOUT`。区分本地等待速率额度与真正阻塞，限速先取得额度再开始该次写入计时。避免一个慢连接占用其他会话的写锁 |
| 正常半关闭 | 读到普通 TCP EOF，发完该方向所有缓存后只发一次 FIN。收到 FIN 先排空该方向写缓冲，再对目标 `shutdown(fd,SHUT_WR)` 或对公网 `TCPConn.CloseWrite()`。反向继续传输，直到另一侧 FIN 或正常空闲超时。两个 FIN 均已处理且缓冲清空才正常释放。[Go CloseWrite](https://pkg.go.dev/net#TCPConn.CloseWrite) |
| 异常关闭 | 重复 FIN、同方向 FIN 后还有 DATA、帧截断、提前 TLS EOF 或 RST 都不能当作成功完成。可写时尽力通知 RST，写端不可用则直接关闭。禁止将隧道 TLS 的 close_notify 当作业务 FIN。双 FIN 后最多再排空 5 秒，超时按失败回收 |

控制连接失效、换网或节点重启后，重新建立的是入口。原 TCP 字节流不续传，已写入目标的 POST、上传或其他请求不得由节点或设备自动重试。需要重试的业务由应用根据自身幂等性决定。

### 9.5 双端观测和故障定位

- 节点每 10 秒发送按设备聚合的 STATS。`queued,pending,active` 为当前值，`queueTimeouts,quotaDrops,aclDrops,pairTimeouts` 为本控制代累计值。限频合并，控制队列繁忙可舍弃。设备忽略旧代或倒序快照，超过 30 秒未更新显示过期。统计缺失不能单独触发断线。
- Web「会话与流量」并列显示本机活跃数、节点排队/配对数、协商上限、心跳 RTT、上次重连时间和原因、最近失败阶段与耗时。`GET /tunnel/stats` 的 `nodeSample` 使用上述字段并附 `ageSec,stale`。设备与节点字节按业务载荷计，排除帧头和隧道 TLS 开销，计数以 ESP 视角命名。
- 日志串联 `deviceId,controlId,ruleId,gen,sessionId,stage,code,durationMs`，节点记录排队、派发、配对耗时，ESP 记录 DNS、目标 TCP、数据 TLS 和 READY 等待耗时。设备最近错误区分「从未连接」「上次结果」「当前状态」。高频同类拒绝按分钟合并计数，禁止记录票据、密码和正文。

| 错误码 | 处理方式 |
|---|---|
| `NETWORK_REVIEW_REQUIRED / TIME_UNSYNCED / DNS_FAILED / TLS_VERIFY_FAILED` | 按故障阶段提供网络复核、校时、DNS 检查或证书提示 |
| `AUTH_FAILED / DEVICE_BUSY` | 核对 ID 和令牌，或等待失效控制连接释放 |
| `PORT_DENIED / PORT_IN_USE / ACL_DENIED / RULE_LIMIT / LISTENER_FAILED` | 显示授权范围和当前错误，修正后只重试失败项，不透露其他设备身份 |
| `QUEUE_FULL / QUEUE_TIMEOUT / QUOTA_EXCEEDED / LOW_RESOURCE` | 显示命中节点、设备或规则的限制，检查内存、并发与长连接。保留正常会话 |
| `STALE_RULE / TARGET_DENIED / TARGET_REFUSED / TARGET_TIMEOUT` | 核对当前网络、规则代、目标地址和服务监听 |
| `TICKET_INVALID / DATA_TLS_TIMEOUT / PAIR_TIMEOUT / IO_ERROR / WRITE_TIMEOUT / IDLE_TIMEOUT` | 依据会话 ID 定位具体阶段，释放资源，由应用决定重新连接 |
| `PROTOCOL_ERROR / BAD_SNAPSHOT` | 记录两端版本和消息类型，停止不兼容的重试 |

## 10. 工具

### 10.1 Wi-Fi 分析

复用 `wifi_mgr` 的异步扫描，与配网页共享底层缓存，匿名页面仅接收 3.3 的精简字段。`POST /wifi/scan` 接收 `{showHidden:false}`，返回 jobId。同参数扫描在途复用原 jobId，参数冲突返回 409。两次启动至少间隔 30 秒，8 秒超时。正在关联、存在待配对或活跃转发、OTA、低内存时拒绝新扫描并返回 `BUSY`，仍可查看缓存。扫描中出现新会话则请求停止扫描，正常回收驱动记录。[ESP-IDF 扫描与连接时序](https://docs.espressif.com/projects/esp-idf/en/v5.5.4/esp32s3/api-guides/wifi.html)

`GET /wifi/scan` 返回 `scannedAt,ageSec,stale,totalFound,truncated,items,channels`。按 BSSID 去重，保留最强 40 条，按 RSSI 降序。每条含 `ssid,bssid,channel,rssiDbm,authMode,hidden,current`。同名不同 BSSID 分开，隐藏 SSID 可手填，未知认证方式显示但不可直连。失败不覆盖上次成功结果，超过 120 秒标为过期。

按保留记录的主信道统计 `apCount,strongCount,maxRssiDbm`，其中强信号阈值为 -67 dBm。用柱图和列表显示各信道可见 AP 数、最强信号及当前连接位置，明确截断影响。扫描结果不能表达真实信道利用率，不据此自动换网。打开页面只取缓存，点击分析才开始扫描。

### 10.2 网络诊断

`POST /tools/diagnostics` 返回 202。一次一个明确授权的目标，禁止网段、端口范围、批量列表和任意脚本。默认限当前 STA 私网及额外授权网段，中转诊断仅用已配置节点。DNS 查询仅返回 A 记录，后续发起连接必须再次验证地址。网络探测绑定 STA，拒绝本机、AP 和特殊地址。

| `type` | 可传字段与限制 | 结果字段 |
|---|---|---|
| `ping` | `host,count` 默认 4、1～5，每秒一次，单包等待 1000 ms | `sent,received,lossPct,minMs,avgMs,maxMs`，无回应时 RTT 为 null |
| `dns` | `host` 单域名，系统 DNS，3 秒 | `addresses` 最多 4 个，`resolveMs`，区分无记录与超时 |
| `tcp` | `host,port,timeoutMs`，端口 1～65535，总计默认 3000、500～8000 ms | `address,resolveMs,connectMs`，成功即关闭，不发送正文 |
| `http` | `url,expectedStatus`，HTTP/HTTPS GET，URL ≤256 字节，禁止凭据、查询串、重定向和自定义头，总计 8 秒 | `status,resolveMs,connectMs,tlsMs,firstByteMs,totalMs,matched`，读取响应头最多 2 KiB，不存正文 |
| `tunnel` | 无目标参数，只读当前状态并在在线时触发一次心跳 | `state,heartbeatRttMs,lastCode,activeRules,pendingSessions` |

```json
{"type":"tcp","host":"192.168.10.58","port":8080,"timeoutMs":3000}
```

HTTP 默认期望 200～299，指定 `expectedStatus` 时匹配单个 100～599 整数。HTTPS 验证原域名与证书，实际连接使用校验过的 IP。公共结果含 `ok,code,durationMs`。探测完成但端口拒绝、丢包 100% 或状态码不符时作业为 `succeeded`、`ok=false`，执行器本身出错才标 `failed`。作业总时限 12 秒，超时或取消释放句柄，忽略迟到回调。页面区分“工具执行完成”和“目标正常”。

### 10.3 定时任务

最多 16 条，默认停用。动作限定为 `diagnostic`（参数同 10.2）和 `wifiScan`（参数同 10.1）。定时 HTTP 仅用于事先确认可重复 GET 的健康检查。任务不允许任意命令、自动改穿透权限、重启或升级。

```json
{
  "id": "lab-check",
  "name": "工作日检查实验室服务",
  "enabled": true,
  "schedule": {"kind":"weekly","days":[1,2,3,4,5],"at":"09:00"},
  "action": {"kind":"diagnostic","params":{"type":"tcp","host":"192.168.10.58","port":8080,"timeoutMs":3000}},
  "timeoutSec": 15,
  "retries": 1
}
```

| 计划 `schedule.kind` | 字段 | 触发语义 |
|---|---|---|
| `interval` | `everySec` 60～86400，扫描至少 300 | 启用或重启后等一个完整周期，按单调时间固定周期，执行耗时不累加 |
| `daily` | `at` 为 24 小时制 HH:mm | 按系统固定 UTC 偏移的当地时间每天一次 |
| `weekly` | `days` 为不重复的 1～7，周一为 1，另填 `at` | 只在选定日期执行。日历模式不处理夏令时 |

- `GET/POST /tasks`、`GET/PUT/DELETE /tasks/{id}` 管理定义。ID 和名称规则同穿透规则。`POST /tasks/{id}/enable`、`…/disable`、`…/run` 分别启用、停用、立即试跑。试跑可用于停用的任务，不改变下一次时间。编辑、停用或删除取消该任务排队和重试，并请求取消在途作业。
- 每秒计算到期项，日历任务未校时显示 `waiting_time`。首次校时、重启或跨过触发分钟不补跑。记录最近执行过的本地日期与计划时刻，时钟回拨不重复，时区或计划改变后重算下一个未来时刻。日历任务在派发前持久化最近触发标记，写失败跳过并记错。周期任务不逐次写 Flash。
- 同任务不重入，同时到期按任务 ID 排序，工具全局并发 1。超过 30 秒仍未开始记 `skipped_busy`。没有 STA 的联网动作记 `skipped_offline`。维护、资源不足或已有转发时的扫描记 `skipped_resource`。跳过不补跑，不阻塞后续计划。
- `timeoutSec` 为每次尝试上限 5～30 秒，默认 15，与工具内部时限取较小者。`retries` 为 0～2，默认 0。仅 DNS 超时、连接超时等临时错误在 5、15 秒后重试，跨过下次触发则放弃；扫描不重试。取消、策略拒绝和 HTTP 状态不符不重试。
- `GET /tasks/{id}/runs` 返回 `scheduledAt,startedAt,finishedAt,jobId,attempt,outcome,code,durationMs`，全设备保留最近 64 条 RAM 记录。列表显示启停、下次时间、上次结果与连续失败数。以 `result.ok` 计算检查成败，跳过单列。

## 11. 存储迁移与资源预算

### 11.1 分区与配置一致性

**ESP32-S3 N16R8** 使用以下目标布局。保留原 `nvs`、`phy_init` 与首个应用的起始地址。Web 嵌入各 4 MiB 应用槽，与固件共同回滚。新配置单独使用 `yb_cfg`，剩余空间不创建文件系统。[ESP-IDF 分区表规则](https://docs.espressif.com/projects/esp-idf/en/v5.5.4/esp32s3/api-guides/partition-tables.html)

```csv
# Name,Type,SubType,Offset,Size,Flags
nvs,data,nvs,0x9000,0x6000,
phy_init,data,phy,0xf000,0x1000,
ota_0,app,ota_0,0x10000,0x400000,
ota_1,app,ota_1,0x410000,0x400000,
otadata,data,ota,0x810000,0x2000,
yb_cfg,data,nvs,0x812000,0x80000,
```

**经典 ESP32 4 MiB** 使用下列独立布局。每个应用槽 `0x1b0000` 字节，末个分区结束地址（不含）为 `0x3f2000`。若签名后应用超槽，优先压缩 Web 资源并裁剪可选板卡自检，仍超限则该档案不能发布，必须调整容量方案并重新验收。不得用取消备用槽或关闭验签来换空间。

```csv
# Name,Type,SubType,Offset,Size,Flags
nvs,data,nvs,0x9000,0x6000,
phy_init,data,phy,0xf000,0x1000,
ota_0,app,ota_0,0x10000,0x1b0000,
ota_1,app,ota_1,0x1c0000,0x1b0000,
otadata,data,ota,0x370000,0x2000,
yb_cfg,data,nvs,0x372000,0x80000,
```

**两种档案的安装与数据迁移**

1. 首次换表通过串口完成。旧版只有 factory，没有 OTA 槽。先通过串口备份旧固件、分区表与 NVS，核对芯片和 Flash 容量，使用临时构建目录验证 `idf.py partition-table` 和签名后镜像大小。维护窗口内串口写入匹配的 bootloader、分区表、初始 OTA 数据和 ota_0，初始化新增数据区并写入每机管理证书、私钥及出厂密码校验基线。保留原 NVS，禁止自动整片擦除。首次回滚测试前确保前一个应用槽有效。
2. `yb_cfg` 用独立 NVS 分区初始化。保存 `schemaVersion,revision,settings,menu,wifi,tunnel,rules,tasks` 的紧凑快照（≤64 KiB）和独立凭据记录。A/B 两套记录按代次关联，先写非活动槽、commit、读回验证版本/长度/CRC，再提交活动指针。掉电只信已提交且完整的一代。指针损坏或凭据不一致时进入本地恢复，禁用穿透和计划，禁止静默复活已撤销配置。[ESP-IDF NVS](https://docs.espressif.com/projects/esp-idf/en/v5.5.4/esp32s3/api-reference/storage/nvs_flash.html)
3. 首次从 `panel/wifi_ssid`、`panel/wifi_pass` 读取为待验证候选，`panel/led_pin` 沿用硬件校验。迁移时自动试连，无需先登录后台。成功迁移并确认新固件后清理旧 Wi-Fi 凭据及驱动遗留配置，设迁移完成标记，忘记网络和重置同时处理旧键。禁止升级失败后反复导入。升级待确认期间不破坏旧 schema 或其凭据，旧槽能读回原配置。
4. 写满、格式不支持或校验错误时返回 `CONFIG_FULL/CONFIG_INVALID` 并保留原数据。普通 NVS 不能提供物理读取防护，开发样机需控制物理访问。正式交付前单独验证加密存储和密钥管理流程。OTA 开启 `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE`、`CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT` 和 `CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT`，签名私钥离线管理。软件验签不覆盖物理改写 Flash 的风险，方案不自动烧写 eFuse。[Espressif 签名更新与硬件安全启动](https://docs.espressif.com/projects/esp-idf/en/v5.5.4/esp32s3/security/secure-boot-v2.html)

### 11.2 连接与内存

下表及前文中 4 会话、32 条规则、16 条任务和 PSRAM 缓冲等默认值适用于 S3。现有 `sdkconfig` 的 `CONFIG_LWIP_MAX_SOCKETS=10`、`CONFIG_LWIP_MAX_ACTIVE_TCP=16`。按本地 IDF `esp_http_server/src/httpd_main.c`，HTTP 服务内部另占 3 个 socket。按下表先做 4 会话版本，8 会话作为后续压测项。

| ESP32 占用项 | socket 预算 | 限制 |
|---|---:|---|
| 控制通道 | 1 | 每设备 1 个 |
| 4 个穿透会话 | 8 | 每个 1 条目标 TCP 和 1 条数据 TLS，含待配对 |
| HTTPS 管理 | 5 | 内部 3，`max_open_sockets=2`，空闲连接可淘汰 |
| 诊断或候选服务器测试 | 1 | 共用工具槽，串行 |
| 网络服务、重连交替及余量 | 9 | 压测记录 DNS、mDNS、SNTP、瞬时连接和异常释放 |
| 合计 | 24 | 起点 `CONFIG_LWIP_MAX_SOCKETS=24`、`CONFIG_LWIP_MAX_ACTIVE_TCP=32`，同时开启 `CONFIG_ESP_HTTPS_SERVER_ENABLE` |

- 4 会话双向应用缓冲合计 64 KiB，优先 PSRAM。另计 TLS 上下文、握手峰值、lwIP PCB 和窗口、Wi-Fi 驱动、栈与 Web。数据握手最多同时 2 个，必要时下调并通过 capacity 向 Go 声明。任务栈、DMA 和关键网络对象遵循 IDF 内存能力要求。
- 调度顺序为系统网络任务、控制与转发、Web 交互、工具和统计。每秒采集内部堆、最大块、栈余量、PSRAM、socket 和队列峰值。内部堆空闲低于 64 KiB、最大块低于 24 KiB 或空闲 socket ≤4 时拒绝新工具；低于 40 KiB、16 KiB 或空闲 socket ≤2 时再拒绝新会话。新建前还须预留完整会话和管理连接实测峰值。
- 恢复至内部堆 ≥80 KiB、最大块 ≥32 KiB 且空闲 socket ≥6，持续 10 秒再解除保护。阈值为起始实验参数，按实测修订。资源不足优先保留已有转发和管理能力，主动操作 OTA、重置、停用除外。
- 当前 S3 构建将规则运行态、计划任务与运行记录、作业表、扫描缓存等约 60 KiB 非 DMA 静态结构通过 `EXT_RAM_BSS_ATTR` 放入 PSRAM，并开启 `CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY` 使 lwIP/net80211/pp 的 BSS 也位于 PSRAM。实测联网后内部堆空闲约 132 KiB、最大块约 58 KiB；4 条管理连接并发时约 125 KiB / 48 KiB，扫描期间最低约 115 KiB。保留上述阈值即可避免空闲时因内部堆略低于 64 KiB 误触发保护，导致扫描等工具请求返回 `LOW_RESOURCE`。

**TLS 与短连接的额外预算**

当前构建 `CONFIG_MBEDTLS_SSL_IN_CONTENT_LEN=16384`、`CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN=4096`。按每个 TLS 上下文 20 KiB 的明文缓冲配置粗算，S3 同时有 1 条控制、4 条数据和 2 条管理 TLS 时为 140 KiB，经典板 1 控制、1 数据、1 管理为 60 KiB。还要实测握手临时分配、证书链和分配位置；上面数值不代表实际堆峰值。网站 TLS 本身在浏览器和目标服务终止，不在板上再创建一套 TLS 上下文。

实测时分别记录空载、建立控制、首次握手、最大并发、同时打开管理页、断开后冷却的堆、最大块和 TCP PCB 压力。高频短连接还要覆盖 TIME_WAIT，不能仅凭可用 socket 判定可接入。以实测峰值为新会话预留 2 个 socket、数据握手和转发缓冲，另留管理登录及紧急停用资源。资源不足优先拒绝新请求，按 9.5 记录 `LOW_RESOURCE`，不可通过取消证书校验或关闭看门狗提高并发。

**经典 ESP32 无 PSRAM 档案** 初始限制为 1 个会话、8 条规则（最多启用 4 条）、4 条定时任务、每方向 4 KiB 缓冲、64 条日志，HTTPS 管理连接上限 1，允许回收空闲连接，上传期间禁止淘汰上传连接。控制帧上限与 YB/1 一致。工具与 TLS 握手串行，降低历史缓存容量。用实测堆峰值单独确定保护阈值，重点验证穿透在线时管理员仍可登录并发起升级。容量不足时如实报告未通过验收。

## 12. 开发顺序与交付验收

### 12.1 可拆分的开发任务

| 编号 | 依赖 | 交付物和通过条件 |
|---|---|---|
| M0 工程基线 | 无 | 旧版构建记录、串口恢复包、每机管理证书生成及写入工具、双板型构建和签名发布脚本、分区与能力配置。验证两个目标分别构建、镜像可装入备用槽、基础固件正常启动 |
| M1 基础管理 | M0 | 配置存储、Wi-Fi 状态机、HTTPS、鉴权、作业、状态及日志。交付独立免登录配网页、登录页、后台路由表和菜单配置。换网失败可恢复，旧匿名接口不可用 |
| M1a 固件 OTA | M0、M1 | 两类开发板均实现 Web 上传、镜像校验、自动重启、自检和回滚。先独立验收，再与穿透和调度联合测试 |
| M2 双端协议 | 无，可与 M0/M1 并行 | C 和 Go 帧编解码、协议样本、模拟设备和 TCP 回显服务。覆盖拆包、粘包、超长和错误阶段 |
| M3 Go 节点 | M2 | 四个 CLI 命令、配置校验、TLS、设备管理、动态监听、配额、配对和转发、部署包。在测试 VPS 用模拟设备验证 |
| M4 ESP 客户端 | M1、M2、M3 | 设备 TLS、凭据、规则表单、同步、单会话双向转发、半关闭。跑通第 1 节完整场景 |
| M5 多规则与恢复 | M4 | 多设备隔离、并发、限速、热更新、控制重连、撤销、统计与错误提示。通过下表 T04～T09 和 12.3 的专项用例 |
| M6 工具与系统维护 | M1、M1a，联合验收依赖 M5 | 三项工具、配置恢复、穿透运行中升级、故障回滚和混合负载保护 |
| M7 发布验收 | M5、M6 | 真机测试报告、实测参数、版本兼容表、安装/恢复说明、签名固件和对应 Go 二进制 |

### 12.2 测试矩阵

联调环境每个发布档案至少准备一块对应实物板、一台独立 Go 节点、一个可记录连接次数和字节的获授权内网测试服务、允许及拒绝的两个来源。另用模拟客户端验证多设备隔离。每个用例记录固件版本、节点版本、协议版本及实际结果。

| 用例 | 操作 | 必须观察到的结果 |
|---|---|---|
| T01 配网 | 空配置、旧凭据、错误密码、DHCP 超时、路由器掉电、改网、忘记 | 错误候选不覆盖原网络，恢复 AP 可免登录配网，忘记后重启不重新导入；仅 VPS 故障不打开 AP |
| T02 管理 | 未登录、伪造来源、缺 CSRF、并发编辑、过期凭据、旧 API | 敏感接口拒绝，过期版本返回 412，备份和日志无明文秘密，手机端无横向溢出 |
| T03 帧协议 | 每字节拆分、多帧合并、长度越界、错误方向、未知类型、截断 | C/Go 对有效样本逐字节相同，对异常样本一致拒绝，无越界分配 |
| T04 身份 | 未校时、域名不匹配、错误令牌、重复登录、在线 PROBE、轮换与撤销 | 不降级，测试不踢线，失效设备入口撤销，其他设备不受影响 |
| T05 规则 | 两条规则分别成功与端口冲突，改目标，离线删除，重发当前快照和过期快照 | 成功项独立工作，失败项无残留监听，重复同步幂等，旧 OPEN 不会访问新目标，过期版本被拒 |
| T06 授权 | 空 ACL、未授权来源、目标解析出界、过期/重复票据、超额连接 | 未授权来源不触发目标连接，非法票据不能配对，超额不驱逐正常会话 |
| T07 数据 | 每方向 16 MiB 随机数据，含零字节，S3 按 1/2/4 并发，经典 ESP32 按 1 并发、慢读、短写、先 FIN 再响应、RST | 无故障用例收发长度和摘要完全一致，反向响应完整，异常连接可回收 |
| T08 恢复 | 断 Wi-Fi、重启 Go、丢弃心跳、握手中途断开、等待配对超时 | 无心跳 45 秒加一个调度周期内清理。同档案网络、校时、节点和旧控制代均恢复或已清理后，临时失败场景在一个最大退避周期加连接与同步时限内重新注册，旧连接不续传 |
| T09 运维 | 限速、错误 reload、收紧策略、节点重启、回退版本 | 持续负载 60 秒业务字节不超过对应桶的 60 秒配额加初始突发量。坏配置不覆盖旧配置，收紧策略及时撤销 |
| T10 工具 | 同名热点、扫描中接入新连接、诊断超时/取消、HTTP 404、HTTPS 证书失败 | 无并行扫描，结果和执行状态分离，失败可定位，资源回收，穿透不异常中断 |
| T11 调度 | 跨周、未校时、回拨、重启、重叠、离线、取消重试 | 同一日历时刻不重复，不补跑，周期不漂移，跳过原因和重试次数可查 |
| T12 存储和 OTA | 写配置时断电、错误备份、满分区、错误签名、上传中断、新槽自检失败 | 有效旧配置可恢复，无半套配置，坏包不切槽，新槽失败回滚且页面与 API 匹配 |
| T13 连接回收 | 反复建立并释放连接 1000 次 | 无死锁、非预期复位和正常会话误断。冷却后 socket、任务数回到基线，堆无持续下降趋势 |
| T14 两种板卡 OTA | 分别串口初始化，通过 STA 上传 A→B，再通过 AP 上传 B→C；交换两板固件、提交旧版和超槽包 | 两槽交替启动，配置和管理凭据保留，页面随固件刷新。错板、旧版、超槽均不切槽 |
| T15 升级故障恢复 | 写入中断电、切槽后首次启动前断电、待确认时复位、故意自检失败、上传中断后重试 | 写入未完成仍运行旧版；已完成切槽则按启动状态自检或回退。确认前复位和自检失败回到有效旧槽，旧配置可读，无循环重启 |
| T16 在线维护 | 有活动穿透会话和待执行计划时升级、并发发起两次升级、升级期间断开 VPS | 独占升级、明确提示会话中断，外网失联不影响本地自检；成功或回退后恢复可用服务，跳过错过的任务 |
| T17 免登录配网 | 未登录连接热点，扫描、手填、试连、重开窗口；从 STA 请求相同接口，尝试读管理数据 | 无需管理账户即可连接并保存。STA、过期令牌和跨客户端查询被拒，配网成功不产生后台会话 |
| T18 账户生命周期 | 默认账户登录、改密、退出、重启、重新配网、OTA、恢复配置、恢复出厂 | 默认密码可首次登录，改密后旧会话与默认密码失效。普通操作保持新密码，仅恢复出厂重建默认账户 |
| T19 菜单配置 | 逐页直达并刷新、调整顺序、隐藏可选项、设置默认页、换浏览器、恢复默认、未登录访问后台 | 五个一级入口和所有配置页路由正确，固定项不可隐藏，保存后跨浏览器生效，退出后不能从缓存看到管理数据 |

性能报告记录 RSSI、网络 RTT、每方向吞吐、建连和转发延迟 P50/P95、失败率、重连耗时、堆与栈低水位、socket 峰值及工具启停差异。并发、带宽和低内存阈值以报告为准。若 S3 的 4 会话无法稳定运行，先降低设备与服务端的实际并发上限并重新验收，不能只修改页面显示。

### 12.3 穿透稳定性专项验收

以下均为上线门槛，需在两种板卡分别执行。测试起点固定为已配对的受控客户端、可读请求计数的内网测试服务、独立节点以及可记录延迟与资源的测试环境。模拟器与真机结果分栏记录。

| 用例 | 测试方式 | 通过条件 |
|---|---|---|
| T20 HTTP/1.1 | 复用同一连接完成 100 次请求，包括固定长度、分块上传下载、重定向、1/4095/4096/4097 字节边界和大文件 | 长度与内容一致、Host 和 Location 未改变、请求数无增加。持续单向传输超过握手与空闲时限仍正常 |
| T21 HTTPS | 使用真实受信测试证书验证 SNI、非默认端口、ALPN、HTTP/1.1 和 HTTP/2，多流并发。另测过期、错误域名和明文目标 | 正确站点浏览器端验签通过，HTTP/2 多流共用一条 TCP 会话。错误证书或协议客户端明确拒绝，不降级，不误报隧道 TLS 错误 |
| T22 长连接 | WSS 双向收发和 SSE 推送各持续 2 小时，应用每 20 秒发送一次，规则空闲 60 秒；另设完全静默连接 | 正常推送无截断和异常 FIN，静默会话按配置释放；仅控制心跳不能让空闲业务常驻 |
| T23 突发连接与背压 | 用一台真机和一台模拟设备，分别突发 8 条请求，锁住一个慢读者、模拟 64 Kbps 限速、撤销一组排队请求 | 无越额派发、无串流，队满按原因计数，短时空位能唤醒等待请求；另一设备心跳与正常转发不受影响 |
| T24 规则隔离与竞争 | A 规则在 BIND 途中更新 B；交错执行取消、重复 BIND、停用、端口重绑定、监听异常与旧代清理 | 未变 A 完成配对；被停用项无残留监听，迟到 BIND 不复活，名额只释放一次。改显示名时现有会话不掉线 |
| T25 故障恢复 | 仅断数据 TLS、仅断控制、连续丢心跳、更新节点证书、重启 Go、同网掉线重连，各重复 20 次 | 数据通道失败只影响该会话。控制失效后 45 秒加一轮调度内释放旧代。恢复后 90 秒内重新注册可用规则，无重复监听、孤儿连接或业务请求重放 |
| T26 换网 | 原网络和新网络各放一个相同私网 IP 的测试服务。分别执行失败试连、免登录换网成功、设备重启、管理员复核 | 失败回原网络自动恢复。换网成功后直到复核前，新目标收到的穿透请求数为 0。匿名接口和手动重连不能解除暂停 |
| T27 资源和弱网 | 受控环境下分别用基准网络、往返延迟 150 ms 且丢包 1% 的链路运行；满载时登录管理、连续建拆 1000 次、主动拒绝一次内存分配 | 无看门狗复位、死锁或未授权访问。失败单次回收、管理页仍可操作。冷却后检查内部堆、最大块、任务、socket、Go goroutine 和 FD，不能随轮次单调恶化 |
| T28 超时与拆包 | 头部逐字节到达、首帧与首个 DATA 合并、最后一次读取同时带数据与 EOF、TLS 写超时、半关闭后延迟响应、目标连接超时 | 无丢尾、重复字节或无限等待。延迟响应在空闲期限内完整返回。写超时的 TLS 被销毁，迟到回调不影响新代 |

**计量口径**

基准网络、节点与服务正常且不超协商容量时，每板至少发起 1000 次串行会话，以请求和响应完整收发作为成功，成功率目标 ≥99.9%，内容错误和额外请求次数必须为 0。弱网、主动注入故障、策略拒绝和超载单列，分别报告失败率与原因，不从总样本中静默删除。记录 accept → READY、外部请求 → 首字节、掉线 → 重新开放的 P50/P95/最大值。T25 的恢复计时从同网络获取有效 IP、时钟有效、节点可达且旧控制代已释放开始；同时保留从原始故障开始的完整时长。

**本轮验证范围**

审查期间使用本机临时 Go 回环模型模拟隧道两端，实际连接测试服务，以 TLS 承载 12 字节头的 DATA/FIN，刻意拆开发送帧头。两轮测试中，HTTP/1.1、HTTPS 上的 HTTP/1.1 与 HTTP/2 均各用一条连接完成 5 次请求（1、4095、4096、4097、1048576 字节），回显内容一致；错误域名未通过客户端证书校验；TCP 单向 EOF 后完整返回 1 MiB。该模型只验证已配对后的数据通路，未运行 ESP32、实际 Go 节点、鉴权配对、无线网络或 VPS，不能作为 T20～T28 的真机通过记录。

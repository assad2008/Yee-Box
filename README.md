# ESP32-S3-N16R8 开发板记录

> 实测确认日期：2026-12-29

## 结论

当前连接的开发板确认为 **ESP32-S3-N16R8**（ESP32-S3，16MB Flash + 8MB PSRAM），通过板载 **CH340** USB 转串口芯片连接，串口为 `COM3`。

开发环境默认使用 `D:\Espressif` 下的 **ESP-IDF v5.5.4** 及其自带的 Python 3.11 环境、esptool（v4.12.dev1）。

## 实测芯片信息

使用 `D:\Espressif` 自带 esptool（v4.12.dev1）自动进入下载模式读取，无需手动按 BOOT：

| 项目 | 读取结果 |
|---|---|
| 芯片型号 | ESP32-S3 (QFN56)，revision v0.2 |
| 特性 | Wi-Fi、BT 5 (LE)、双核 + LP Core、240MHz |
| 晶振 | 40MHz |
| Flash 容量 | **16MB** |
| Flash ID | Manufacturer `68` / Device `4018` |
| Flash 类型 | quad（4 线），eFuse 设定 |
| Flash 电压 | 3.3V（eFuse 设定） |
| PSRAM | **内置 8MB**（AP_3v3，八线 Octal PSRAM） |
| MAC 地址 | `1c:29:04:4e:a7:60` |

规格对应关系：

- **N16** = 16MB Flash（实测 16MB ✅）
- **R8** = 8MB PSRAM（实测 Embedded PSRAM 8MB ✅）

## USB 连接情况

| 项目 | 值 |
|---|---|
| 接入方式 | 板载 CH340 USB 转 UART 桥 |
| USB VID:PID | `1A86:7523`（CH340，REV 0264） |
| 串口 | `COM3`（重插后可能变化） |
| 驱动 | `CH341SER_A64`，wch.cn，v3.9.2024.9（oem29.inf） |
| 设备名称 | USB-SERIAL CH340 (COM3) |
| 物理位置 | Port_#0002.Hub_#0002 |
| 枚举时间 | 2026-12-29 14:57:02 |

说明：

- 板子当前插的是 **UART 口**（经过 CH340），不是 ESP32-S3 原生 USB 口。若插原生 USB 口，会枚举为 `VID_303A`（如 `303A:1001`，USB JTAG/serial）。
- 刚插上时设备曾短暂显示 `Error`（驱动加载中），约数秒后变为正常 `COM3`。插上后稍等几秒再检测。
- 系统里保留有该 CH340 的历史记录（`USB\VID_1A86&PID_7523\5&2453EFBA&0&2`），可用来判断板子之前是否连接过。

## 软件环境（默认：`D:\Espressif`）

| 工具 | 版本 / 位置 | 说明 |
|---|---|---|
| ESP-IDF | **v5.5.4**，`D:\Espressif\frameworks\esp-idf-v5.5.4` | 默认开发框架，IDF Id：`esp-idf-19bf15883d5988831b99b02a2227c33e` |
| IDF Python 环境 | `D:\Espressif\python_env\idf5.5_py3.11_env\Scripts\python.exe`（Python 3.11.2） | 由 ESP-IDF 安装器管理，激活后为默认 `python` |
| esptool（默认） | **v4.12.dev1**，`D:\Espressif\python_env\idf5.5_py3.11_env\Scripts\esptool.exe`（命令 `esptool.py` / `esptool.exe`） | v4 语法：`flash_id` |
| 其他 IDF 工具 | `D:\Espressif\tools\`（xtensa-esp-elf、cmake、ninja、openocd、Git 2.44.0 等） | 由激活脚本加入 PATH |
| 环境变量 | `IDF_TOOLS_PATH=D:\Espressif`（系统级已设置）；`IDF_PATH` 未全局设置，由激活脚本设置 | |
| 备用（非默认） | 全局 Python 3.13.17 + pip 安装的 esptool v5.7.0（`python -m esptool`） | 早期检测时临时安装；v5 子命令为 `flash-id`。默认不使用 |

### 激活 ESP-IDF 环境

**PowerShell**（在项目目录打开新会话后执行）：

```powershell
. D:\Espressif\Initialize-Idf.ps1 -IdfId esp-idf-19bf15883d5988831b99b02a2227c33e
```

> 必须带 `-IdfId` 参数（或先手动设置带末尾反斜杠的 `IDF_PATH`）。不传参数且 `IDF_PATH` 未设置时，脚本会把当前目录当作 ESP-IDF 根目录而报错。

**cmd**：

```bat
D:\Espressif\idf_cmd_init.bat esp-idf-19bf15883d5988831b99b02a2227c33e
```

激活成功的标志：

- `python --version` → `Python 3.11.2`，`where python` 首选 `D:\Espressif\python_env\idf5.5_py3.11_env\Scripts\python.exe`
- `idf.py --version` → `ESP-IDF v5.5.4`
- `esptool.py version` → `esptool.py v4.12.dev1`

小提示：激活后 `idf.py` 是 PowerShell 函数（调用 `python tools\idf.py`）；若绕过函数直接运行 PATH 里的 `idf.py.exe` 包装器，它会显示自身版本 `v1.0.3`，不是 ESP-IDF 版本。

## 常用命令（均在激活 ESP-IDF 环境后执行）

检测串口（PowerShell）：

```powershell
[System.IO.Ports.SerialPort]::GetPortNames()
```

读取芯片与 Flash 信息：

```powershell
esptool.py --chip esp32s3 --port COM3 --baud 115200 flash_id
```

擦除 Flash（示例，慎用）：

```powershell
esptool.py --chip esp32s3 --port COM3 erase_flash
```

ESP-IDF 工程流程（示例）：

```powershell
idf.py set-target esp32s3
idf.py build
idf.py -p COM3 flash monitor
```

如果无法同步芯片，可手动进入下载模式：按住 `BOOT` 键不放 → 短按 `RESET`（或重新上电）→ 松开 `BOOT`，然后重试。

备用方案（全局 Python 3.13 + pip esptool v5.7.0，不推荐日常使用）：

```powershell
python -m esptool --chip esp32s3 --port COM3 --baud 115200 flash-id
```

## 排障记录（2026-12-29）

- 多次检测时串口为空、USB 无新设备，说明电脑未在 USB 层面看到板子，而非驱动问题。
- 成功识别前，注册表中已存在一条 CH340 的离线（phantom）记录，说明该 USB 口此前连接过 CH340 设备。
- 14:56 复查时 CH340 首次重新出现（短暂 Error 状态），14:57:02 驱动加载完成后稳定为 `COM3`，esptool 随即读取成功。
- `Initialize-Idf.ps1` 不带参数会失败（见上文“激活 ESP-IDF 环境”）；使用 `-IdfId` 后可正常激活，`esptool.py` 读取板子成功。

## 固件项目：`esp32s3-panel`（板子自检 + Wi-Fi 扫描 + 网页仪表盘）

固件 v1.0.0，已编译并烧录到开发板通过启动自检。

### 功能

- **板子自检**：串口日志 + 网页展示芯片型号/版本、CPU 主频、Flash/PSRAM 容量、内部 RAM、空闲堆、MAC、IDF/固件版本、复位原因、运行时间、芯片温度；一键「运行内存自检」实测 PSRAM（2MB 缓冲区）与内部 RAM（32KB）的写入 / 拷贝带宽并校验数据。
- **Wi-Fi 扫描器**：网页异步扫描 2.4GHz 频段，按信号强度排序列出 SSID、RSSI、信道、加密方式；页面打开且无历史结果时自动扫描一次。**点击任意扫描结果会弹出连接框，只需输入密码即可直连（无需手动输入 Wi-Fi 名称）**，开放网络直接点「连接」；隐藏网络可在上方表单手动输入。
- **网页仪表盘**：每 3 秒自动刷新状态，响应式布局，手机/电脑浏览器均可访问；**支持亮色 / 暗色主题**：右上角「☀ 亮色 / 🌙 暗色」按钮一键切换，首次访问跟随系统主题（`prefers-color-scheme`），手动选择保存在浏览器 `localStorage`（key：`esp32s3-panel-theme`），页面头部内联脚本提前设置主题避免闪烁，`color-scheme` 同步原生控件配色。
- **Wi-Fi 连接管理**：SoftAP 始终开启；网页填写 SSID/密码连接路由器，凭据保存在 NVS（掉电不丢），失败自动重试（3 秒间隔），支持「忘记网络」。**已配置的 Wi-Fi 名称会自动回填到「Wi-Fi 状态与连接」的 SSID 输入框和「当前 Wi-Fi（SSID）」卡片**（即使当前未连接也会显示）；SSID 与已保存配置一致且密码留空时，表示沿用已保存密码重新连接。
- **RGB LED 控制**：板载 WS2812，支持 关闭 / 常亮 / 呼吸 / 彩虹 四种模式、颜色选择器与预设色、亮度 0–100%、GPIO 引脚切换（默认 GPIO48，可切 GPIO38 等，保存在 NVS）；短按 **BOOT 键** 可开关 LED。
- 支持网页一键重启设备。

### 使用方法

1. 手机或电脑连接板子热点：
   - SSID：`ESP32S3-Panel`
   - 密码：`esp32s3ap`
2. 浏览器打开 `http://192.168.4.1`
3. 页面打开后会自动扫描热点（也可点「开始扫描」）。在「Wi-Fi 扫描器」中**点击家里的 2.4GHz 网络**（**ESP32-S3 不支持 5GHz**），在弹出的密码框里输入密码（可点「显示」查看）后点「连接」；开放网络直接点「连接」即可。连接结果（成功后的 IP 或失败原因）会显示在弹窗里。隐藏网络可在上方表单手动输入名称和密码。
4. 连接成功后，在同一局域网下也可以用板子获取到的 IP 访问；SoftAP 热点仍保持开启，随时可回到 `192.168.4.1` 管理。
5. 若 RGB 灯不亮或颜色异常，在「数据引脚」里换成 GPIO38 再试。

### 烧录命令

```powershell
. D:\Espressif\Initialize-Idf.ps1 -IdfId esp-idf-19bf15883d5988831b99b02a2227c33e
cd D:\MyProjects\ESP32-S3-N16R8
idf.py build
idf.py -p COM3 flash
idf.py -p COM3 monitor      # Ctrl+] 退出
```

### 工程结构与配置

```
CMakeLists.txt        # 工程配置（PROJECT_VER = 1.0.0）
sdkconfig.defaults    # 16MB Flash、8MB Octal PSRAM @80MHz、240MHz CPU、1kHz tick
partitions.csv        # nvs 24KB + phy_init 4KB + factory 3MB
main/
  main.c              # 入口：NVS 初始化、模块启动
  board_info.c/.h     # 芯片/内存信息、温度传感器、内存带宽自检
  led_rgb.c/.h        # WS2812 RMT 驱动、动画任务、BOOT 键、引脚校验（避开 Flash/PSRAM/USB/UART 引脚）
  wifi_mgr.c/.h       # APSTA 管理、NVS 凭据、异步扫描任务、自动重连
  web_server.c/.h     # HTTP 服务器与 JSON API
  www/index.html      # 内嵌的单页仪表盘（原生 JS，无外部依赖）
```

### HTTP API

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/` | 仪表盘页面 |
| GET | `/api/info` | 板子信息 + Wi-Fi 状态 + LED 状态 + 扫描元数据 |
| POST | `/api/scan` | 启动异步扫描 |
| GET | `/api/scan/results` | 扫描状态与结果列表 |
| POST | `/api/wifi` | `{"ssid":"...","password":"..."}` 保存并连接（开放网络 `password` 传空字符串；**省略 `password` 字段**时：若 SSID 与已保存的一致则沿用已保存密码，否则按开放网络处理） |
| POST | `/api/wifi/forget` | 忘记已保存的网络并断开 |
| POST | `/api/led` | `{"mode":"off|solid|breath|rainbow","r":0-255,"g":..,"b":..,"brightness":0-100,"pin":48}` 字段均可选 |
| GET | `/api/selftest` | 运行 PSRAM / 内部 RAM 带宽自检 |
| POST | `/api/reboot` | 重启设备 |

### 启动自检实测（串口日志）

```
Chip        : ESP32-S3 rev v0.2, 2 cores @ 240 MHz
Flash       : 16 MB          (spi_flash: boya, 80MHz)
PSRAM       : 8 MB           (octal_psram: 64 Mbit, 80MHz, SPI SRAM memory test OK)
Internal RAM: free 305 KB / total 363 KB
Heap total  : free 8463 KB
Chip temp   : ~32–34 C
SoftAP      : ESP32S3-Panel / esp32s3ap at 192.168.4.1 (DHCP server started)
LED         : WS2812 output on GPIO48
HTTP server : started on port 80 (9 handlers)
```

### 开发过程中修过的问题

- `EMBED_TXTFILES "www/index.html"` 生成的是 `_binary_index_html_start/_end`（路径被剥离），链接脚本按此符号引用。
- SoftAP 密码最初写成 7 位 `esp32s3`，WPA2 要求 ≥8 位，导致 `ESP_ERR_WIFI_PASSWORD` 反复重启；已改为 9 位 `esp32s3ap`。
- 固件应用版本通过顶层 `CMakeLists.txt` 中 `set(PROJECT_VER "1.0.0")` 写入 `esp_app_desc`。
- **交互优化**：扫描列表整行可点击 → 弹出连接框（显示 SSID / 信道 / 加密方式 / RSSI / BSSID，密码框支持「显示/隐藏」、回车提交、Esc 关闭）；连接中显示进度，成功显示 IP，失败显示原因（如密码错误、找不到网络）并可重试；打开页面无历史结果时自动扫描一次。
- **亮色/暗色主题**：全部颜色改为 CSS 变量（`--bg`、`--panel`、`--input-bg`、`--text`、`--ok/--warn/--bad` 等），`:root` 为暗色、`html[data-theme="light"]` 覆盖为亮色；已用 Chrome 无头模式在 1280px 桌面（暗/亮）和 390px 手机模拟（亮色、无横向溢出、弹窗、切换持久化）下截图验证；标题栏布局补了 `.head-right`，自检卡片最小列宽由 205px 调到 150px 以适配窄屏双列，MAC 值加 `nowrap` 防止折行。

## 待办 / 下一步

- [x] 初始化 ESP-IDF 工程（目标芯片 `esp32s3`），验证 16MB Flash 与 8MB PSRAM
- [x] 板子自检 + Wi-Fi 扫描 + 网页仪表盘 + RGB LED 控制，编译烧录通过
- [x] 浏览器实测扫描热点（扫描列表已可使用）
- [x] 已配置的 Wi-Fi 名称在状态卡片和输入框中回填；密码留空沿用已保存密码
- [x] 网页支持亮色 / 暗色主题切换并持久化（Chrome 桌面 1280px + 移动 390px 模拟渲染验证）
- [ ] 重新通过弹窗输入正确的热点密码连接路由器：当前 NVS 已保存 SSID `Xiaomi 17 Pro Max`，但串口日志显示认证失败 `STA disconnected, reason 202 (AUTH_FAIL)`（多半是密码不对），板子每 3 秒自动重试
- [ ] 实测确认板载 RGB 灯所在引脚（默认 GPIO48）及显示效果

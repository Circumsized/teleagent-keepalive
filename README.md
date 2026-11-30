# TeleAgent 多账号保活与反代面板（teleagent-keepalive-plus）

![Node](https://img.shields.io/badge/Node.js-%E2%89%A518-339933) ![Deps](https://img.shields.io/badge/%E8%BF%90%E8%A1%8C%E6%97%B6%E4%BE%9D%E8%B5%96-0-007ec6) ![Port](https://img.shields.io/badge/%E9%BB%98%E8%AE%A4%E7%AB%AF%E5%8F%A3-8590-007ec6) ![Proxy](https://img.shields.io/badge/API-OpenAI_%E5%85%BC%E5%AE%B9-412991) ![Platform](https://img.shields.io/badge/%E5%B9%B3%E5%8F%B0-VPS%20%2F%20NAS%20%2F%20Docker-lightgrey)

面向天翼星辰（TeleAgent）云电脑的**多账号保活与运维面板**，并可选开启 **OpenAI 兼容 API 反代**：
实例保活、一键打开云电脑、每日积分、电源管理、企微通知、**多账号并发（错峰）**、**/v1 模型接口**。

适配 VPS / NAS / Docker 等任意能访问平台 API 的部署环境，部署机无需安装任何官方客户端。

> [!WARNING]
> **本项目仅供个人学习、研究与技术参考，严禁用于商业盈利、批量注册、代挂/出租、绕过付费或额度限制，以及任何违法违规用途。**
> 自动化保活、多账号并发与 API 反代均可能违反平台服务条款，可能导致账号被限时或永久封禁及数据损失。
> 使用本项目产生的一切后果（账号、数据、法律责任）由使用者自行承担，与作者无关。
> 本项目与中国电信 / TeleAI / TeleAgent 等官方平台无任何关联。下载或使用即视为已知悉并同意上述声明。

## ▸ 目录

- [功能总览](#-功能总览)
- [工作原理](#-工作原理)
- [快速开始](#-快速开始)
- [升级与回滚](#-升级与回滚)
- [多账号](#-多账号)
- [API 反代](#-api-反代)
- [配置参考](#-配置参考)
- [面板使用](#-面板使用)
- [安全模型](#-安全模型)
- [免责声明](#-免责声明)
- [常见问题](#-常见问题)
- [项目结构](#-项目结构)
- [自检](#-自检)

## ▸ 功能总览

| 模块 | 能力 | 实现要点 |
|---|---|---|
|  实例保活（每账号） | 每 N 秒换票 + 官方心跳，保持实例活跃 | `instance/connect` 换票（默认 300s，最小 60s）+ `refresh` / `heartbeat` 活跃信号 |
|  故障自愈 | 实例关机/排队自动处理 | `instance/list` 巡检：`status=3` 自动 `start` 拉起；`status=5` 可取消；重启窗口内不误判 |
|  打开云电脑 | 页面按钮直达官方网页端 | `/api/desktop/open` 生成临时票据 URL |
|  每日积分（每账号） | 自动/手动领取积分福利社 | `checkDayTask` 查态 → `checkTask?type=daily_login`，幂等 + 补跑 + 定时（默认 08:05） |
|  电源管理（每账号） | 重启 / 重置 / 定时计划 | `instance/restart` / `instance/rebuild` / 每日或每周定时重启 |
|  多账号并发 | 多个账号各自保活/积分/续期 | 账号数组配置、独立 CookieJar 与凭据目录、**错峰启动**（默认 15s）、面板切换/增删 |
|  API 反代 | OpenAI 兼容 `/v1/*` 暴露模型能力 | 双鉴权模式：Web Cookie（默认）/ 桌面 HMAC 签名；每账号独立 API key、并发=1、300ms 抖动 |
|  视觉 / 生图适配 | 带图聊天自动切 `vision-standard`；生图端点补默认参数 | 对齐桌面内核 wire（`tool_call`、Go UA、无 Bearer）；可用 `proxy.mediaEnabled=false` 关闭 |
|  桌面 Token 导入 | 一键从本机客户端导入签名凭据（Windows/DPAPI） | DPAPI 解 safeStorage → AES-256-GCM 解 token.json；401 时可选自动重取 |
|  CLI 工具 | `status` / `login-test` / `import-desktop` / `autostart` | 离线状态查看、真实登录自检、桌面导入、Windows 开机自启 |
|  账号登录 | 账号密码登录，凭据自动续期 | 滑块验证码本地识别；登录态按账号落盘；剩余 <7 天自动重登（可配） |
|  机器状态 | 部署机自身监控 | CPU / 内存 / 运行时长 |
|  企微通知 | 事件推送到企业微信 | 掉线 / 自愈拉起 / 积分到账等，webhook 推送带冷却去重 |
|  活动日志 | 全量操作留痕 | JSONL 落盘 + 面板实时查看，14 天自动轮转 |

## ▸ 工作原理

**登录链路**（纯接口实现，无需浏览器）：

```
取 RSA 公钥 → 滑块验证码（本地图像识别，自动通过）
→ 密码 AES-128-GCM 加密（RSA-OAEP 封装密钥，AAD 绑定账号/时间戳/requestId）
→ loginFlow 会话内兑换回跳 code → 获得 operationToken（不透明串，约 30 天）
```

> loginFlow 授权要求 code 在同一 `uc_login_flow` 会话内兑换，跳转链跨 3 个域名、需按域匹配携带 Cookie，本仓库已内置。

**保活循环**：每个账号独立登录、独立保活：按 `refreshSec` 执行「心跳 + 换票」，并行巡检实例状态，异常进入自愈。凭据按 `reloginDays` 阈值自动重登。

**API 反代**：`/v1/chat/completions` 等请求按 API key 路由到对应账号，补充平台私有鉴权后转发 `agent.teleai.com.cn/superCowork/sapi/api/v1/*`，SSE 原样透传。协议细节见 [`docs/REVERSE-ANALYSIS.md`](docs/REVERSE-ANALYSIS.md)，保活与风控设计见 [`docs/KEEPALIVE-ANALYSIS.md`](docs/KEEPALIVE-ANALYSIS.md)。

## ▸ 快速开始

### 环境要求

- Node.js ≥ 18（用到内置 `fetch`；推荐 20+）
- 零运行时依赖（仅 Node 内置模块；`npm install` 只是为兼容旧习惯保留）
- 出网可达 `www.teleai.com.cn` / `agent.teleai.com.cn`（443）

### 方式一：systemd（Linux VPS，推荐）

```bash
git clone <本仓库> /opt/teleagent-keepalive-plus
cd /opt/teleagent-keepalive-plus
npm install --registry=https://registry.npmmirror.com

cat > .env <<'EOF'
TA_PANEL_USER=admin
TA_PANEL_PASSWORD=改成强密码
# 可选：反代全局密钥（公网暴露前必设）
TA_PROXY_KEY=sk-local-改成随机串
EOF
chmod 600 .env
```

`/etc/systemd/system/teleagent-keepalive-plus.service`：

```ini
[Unit]
Description=teleagent-keepalive-plus
After=network-online.target

[Service]
WorkingDirectory=/opt/teleagent-keepalive-plus
Environment=TA_HOST=0.0.0.0
EnvironmentFile=/opt/teleagent-keepalive-plus/.env
ExecStart=/usr/bin/node server.js
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

### 方式二：Docker

```bash
cp .env.example .env    # 首次部署必改：TA_PANEL_USER / TA_PANEL_PASSWORD
docker compose up -d --build
```

- 凭据一律由 `.env` 或部署平台环境变量注入，**勿改 `docker-compose.yml`**
- 凭据目录 `data/accounts/<id>/`（挂载卷持久化）

### 方式三：本机裸跑

```bash
npm install
TA_HOST=0.0.0.0 node server.js
```

打开 `http://<IP>:8590`，经面板登录页进入，在「多账号」页添加账号（格式与官网一致，如 `h1XXXXXXXXXX`），或在「账号与通知」页登录默认账号。

### 命令行工具（CLI）

```bash
node cli.js status                          # 只读状态（不迁移、不写配置、不建日志）
node cli.js login-test --acc 0              # 真实登录并验证 实例/换票/积分（会走网络）
node cli.js login-test --acc 0 --password-stdin   # 从管道读密码（避免 --password 留在进程列表/历史）
node cli.js import-desktop --acc 0          # 导入桌面 Token（Windows/DPAPI；多客户端账号时加 --desktop-account <目录名>）
node cli.js autostart on|off|status         # Windows 计划任务开机自启（off 幂等）
# 通用：--data-dir <目录>  --config <config.json>  --index <序号>
```

## ▸ 升级与回滚

> 适用版本：v2.1.8 → v3.2.1

首次启动自动迁移单账号配置：
- 旧 `auth/keepalive/points/power` → `accounts[0]`（id=`default`）；旧 `data/jwt.txt` → `data/accounts/default/jwt.txt`
- 旧扁平 `state.json` → `state.accounts.default`；写入 `migration_version` 标记（删除迁移账号后不会复活）

**不兼容变更（Breaking）**
- `/api/welfare/*` 三个临时诊断接口移除
- `/api/config` 响应结构改为 `{ ok, account }`（账号级字段语义不变）
- `TA_TOKEN_FILE` 不再生效（凭据按账号存放）
- Docker 服务/容器名改为 `teleagent-keepalive-plus`；默认端口映射改为 `127.0.0.1:8590:8590`
- 非回环监听必须配置面板密码（否则拒绝启动）；未配置反代 key 时 `/v1/*` 仅回环地址可用

**升级步骤（Docker）**

```bash
cp -a data data.bak.$(date +%F)            # 1) 备份数据（必需）
git pull                                    # 2) 更新代码
docker rm -f teleagent-free-keepalive       # 3) 删除旧容器（否则占用 8590）
docker compose up -d --build --remove-orphans
```

**回滚**：v3 新建的账号与 `state.accounts` 结构旧版无法识别；旧顶层 `auth` 字段虽保留但不再同步，回滚后需重新确认登录态。

> v3.1 → v3.2 无需数据迁移：新增字段中，`proxy.mediaEnabled/visionSwitch/imageDefaults/autoRefreshDesktop` 属于**运行时默认生效**（首次保存后会写入配置）；`account.proactiveRefreshHours` 需显式写入账号配置才启用（默认 0 = 关闭，仅 401 触发重登）。
> v3.2.1 为评审加固补丁：修复 DPAPI 在 Windows PowerShell 5.1 的兼容性、异步化导入、来源绑定、撤销语义与媒体 fail-closed；无 schema 变更。

## ▸ 多账号

- 配置即账号数组：`data/config.json` 的 `accounts: [...]`；**v1 单账号配置会自动迁移**（旧 `data/jwt.txt` 一并搬入 `data/accounts/default/`）
- 每个账号独立：CookieJar、凭据目录、保活循环、积分计划、重启计划、反代密钥
- **错峰启动**：第 N 个账号延迟 `N × stagger_sec`（默认 15s）初始化，避免同 IP 同时登录/保活触发风控
- 面板「多账号」页：添加（自动登录，含滑块）、禁用/启用、移除、切换当前账号；顶栏下拉框全局切换
- 所有账号级接口支持 `?acc=<id>`；缺省用第一个启用账号（例外：`/api/proxy/import-desktop` 用请求体 `id` 指定账号）

> **注意**：多账号并发是平台风控的敏感面：请保持错峰，不要所有账号同一分钟打卡，不要共享凭据。

## ▸ API 反代

默认监听同一端口，OpenAI 兼容入口：

```
Base URL : http://<host>:8590/v1
API Key  : 在「多账号」页为账号生成，或设置全局 TA_PROXY_KEY
Model    : chat-pro | chat-lite | chat-flash | vision-standard | image-generation-pro
```

```python
from openai import OpenAI
c = OpenAI(base_url="http://127.0.0.1:8590/v1", api_key="sk-local-xxx")
print(c.chat.completions.create(model="chat-pro",
      messages=[{"role": "user", "content": "你好"}]).choices[0].message.content)
```

### 双鉴权模式

| 模式 | 凭据 | 适用 |
|---|---|---|
| `cookie`（Web） | 网页登录的 `operationToken`（本面板自带） | 开箱可用；与网页同源 |
| `signed`（桌面） | 桌面客户端 token.json 里的 `<tenant>:<JWT>` | 可手填，也可在面板/CLI「导入桌面 Token」一键获取（Windows/DPAPI） |
| `auto`（默认） | 有 desktopToken 走 signed，否则 cookie | — |

签名算法（两轮 HMAC）与网关错误码见 [`docs/REVERSE-ANALYSIS.md`](docs/REVERSE-ANALYSIS.md) §5。

### 视觉 / 生图（吸收桌面内核行为）

- **带图聊天**（`messages[].content` 含 `type:"image_url"`）→ 自动切换 `model=vision-standard`、补 `temperature=0.2`，签名模式下同时置 `X-Teleai-Run-Unit-Type: tool_call`（只改 run-unit 不改模型会「看不见图」）
- **生图**（`/v1/images/generations`、`/v1/images/edits`）→ 自动补齐 `model=image-generation-pro`、`response_format=b64_json`、`seed=-1`、`sequential_image_generation=disabled`、`stream=false`、`watermark=false`、默认 `size=2048x2048`；尺寸格式非法或 < 3686400 像素（≈1920×1920）本地直接 400；上限 8192×8192、`n ≤ 4`
- 生图采用桌面 wire 画像：**不带** `Authorization: Bearer`、UA 为 `Go-http-client/1.1`
- 媒体策略 fail-closed：`proxy.mediaEnabled=false` 时**精确媒体端点**（含非法 JSON 请求）一律 403；相似路径不会被误分类；`/v1/models` 同步隐藏 `vision-standard` / `image-generation-pro`
- 风险：`tool_call` 类请求与内核同构，但与聊天同属「App 外使用」；可用 `proxy.mediaEnabled=false` 整体关闭

> **注意**：未验证项（如实声明）：Cookie 通道对模型网关的调用路径按「与网页版同源」推断实现，尚未在真实账号上端到端验证。若 `cookie` 模式返回 401/403，请切 `signed` 模式（需填 desktopToken），或在网关侧抓一次网页版请求后对照 `docs/REVERSE-ANALYSIS.md` §5.4 修正请求头；本地已由 `npm test` 覆盖：mock 上游的 401 不重试、SSE 透传、413/429、客户端断开取消、鉴权隔离。

### 并发与节奏（风控纪律）

- 每账号 `maxConcurrent=1`、请求最小间隔 `300ms`（0~+50% 抖动）、队列上限 `maxQueue=64`（超限 429）、单请求总时长上限 15 分钟、请求体上限 20MB
- 401/403 重试规则：cookie 模式仅在「已存密码 + token 确实刷新」时重试一次；签名模式可自动从桌面客户端重取 token 后重试一次（`proxy.autoRefreshDesktop=false` 关闭）；`40104/40105/40109/40301` 视为风控/封禁/版本错误，**一律不重试**
- **风险提示**：把模型能力搬出官方 App 使用违反平台条款，存在**账号级封禁**风险（官方 App 同时不可用）。仅建议自有账号低频研究使用，详见 [`docs/KEEPALIVE-ANALYSIS.md`](docs/KEEPALIVE-ANALYSIS.md) §6–§8

## ▸ 配置参考

### 环境变量（.env）

| 变量 | 说明 | 默认 |
|---|---|---|
| `TA_PANEL_USER` / `TA_PANEL_PASSWORD` | 面板登录（Basic Auth / 登录页共用） | 未设置即不启用 |
| `TA_PANEL_PASSWORD_HASH` | `sha256("user:密码")` hex | — |
| `PORT` / `TA_HOST` | 监听端口 / 绑定地址 | `8590` / `127.0.0.1` |
| `TA_DATA_DIR` | 数据目录 | `data/` |
| `TA_PROXY_KEY` | 反代全局 API key（仅运行时覆盖，**不会写入配置文件**） | 空 |
| `TA_PROXY_ENABLED` | `0` 关闭反代（运行时生效） | 开 |
| `TA_SK` | 桌面签名通道密钥（默认内嵌公开值） | — |
| `TA_OFFLINE` | `1` 离线自检：禁止一切平台连接（登录/保活/积分/电源/反代） | 关 |
| `TA_PANEL_HINT` | `1` 登录页显示用户名提示 | 不显示 |
| `TA_ALLOW_INSECURE` | `1` 允许无面板密码监听非回环地址（不推荐） | 关 |
| `TA_NOTIFY_HOSTS` | 额外允许的 webhook 主机（逗号分隔；默认仅企业微信官方域） | 空 |
| `TA_DESKTOP_DIR` | 覆盖桌面客户端数据目录（导入 Token 用） | 自动探测 |
| `TA_DESKTOP_KEY_CACHE` | `1` 时缓存 DPAPI 解出的客户端密钥（含来源绑定，0600）；默认不落盘 | 关闭 |
| `TA_PROXY_UPSTREAM` | 覆盖反代上游（仅测试用；http 只允许回环地址） | 官方网关 |

### data/config.json（部分项可通过 `/api/config` 在线修改，其余手改后重启）

> 可通过 `/api/config` 修改：`proxyGlobal`（enabled/key/maxConcurrent/minIntervalMs/maxQueue/mediaEnabled/visionSwitch/imageDefaults/autoRefreshDesktop）、`notify`；账号级 `keepalive/points/power.restart_plan/auth/proactiveRefreshHours/proxy` 走 `/api/accounts/update`。
> `proxy.appVersion / channelKey / models` 目前需手改配置并重启（运行时默认值见 `lib/proxy.js`）。

| 键 | 说明 | 默认 |
|---|---|---|
| `accounts[]` | 账号数组（见下） | 空 |
| `stagger_sec` | 多账号错峰启动秒数 | 15 |
| `proxy.enabled / proxy.key` | 反代开关 / 全局密钥 | true / 空 |
| `proxy.maxConcurrent / proxy.minIntervalMs / proxy.maxQueue` | 每账号并发 / 最小间隔 / 队列上限 | 1 / 300 / 64 |
| `proxy.mediaEnabled / proxy.visionSwitch / proxy.imageDefaults` | 视觉生图总开关 / 带图自动切模型 / 生图补默认参数 | true / true / true |
| `proxy.autoRefreshDesktop` | 签名模式 401 时自动从桌面客户端重取 token | true |
| `proxy.appVersion / proxy.channelKey` | 签名模式头字段 | `2.5.0` / 内嵌 |
| `notify.enabled / notify.wecomWebhook` | 企微推送 | false / 空 |

单个账号结构：

```json
{
  "id": "a_h1xxxx_ab12", "name": "主号", "account": "h1XXXXXXXXXX",
  "passwordEnc": "v1:...", "enabled": true,
  "autoRelogin": true, "reloginDays": 7,
  "proactiveRefreshHours": 0,
  "keepalive": { "enabled": true, "mode": "ticket", "refreshSec": 300 },
  "points": { "claim_time": "08:05", "catchup_on_start": true, "poll_minutes": 10 },
  "power": { "restart_plan": { "enabled": false, "mode": "daily", "time": "04:30", "weekday": 0 } },
  "proxy": { "enabled": true, "apiKey": "", "mode": "auto", "desktopToken": "", "installId": "", "deviceId": "" }
}
```

> **注意**：**电源操作说明**：重启走 `instance/restart`（不重装、不动数据，约 1 分钟）；重置走 `instance/rebuild`（清空系统盘软件与数据，需面板二次确认并输入 RESET）。

## ▸ 面板使用

浅色单页控制台（宝塔式布局），左侧导航六个页面：

| 页面 | 内容 |
|---|---|
|  概览 | 当前账号的实例/凭据/换票/CPU/内存 + 实例保活卡片 |
|  积分福利 | 当前账号积分、手动领取、领取时间 |
|  电源管理 | 服务状态、重启/重置、取消排队、定时重启 |
|  账号与通知 | 当前账号登录/续期/清除、企微 webhook |
|  多账号 | 账号列表（状态/凭据/反代）、添加/禁用/移除/切换、反代密钥与模式、全局密钥 |
|  活动日志 | 全量事件实时流 |

顶栏账号下拉框切换当前账号；`/api/*` 支持 Basic Auth 供脚本调用。

## ▸ 安全模型

- **凭据存储**：JWT 按账号落盘 `data/accounts/<id>/jwt.txt`（0600）；密码仅以 AES-256-GCM 密文存储，密钥在 `data/.secret`（随机生成、不入库）；明文仅登录瞬间存在于内存
- **面板认证**：登录页签发 HttpOnly 会话 Cookie（7 天，改密码全部失效）；节流保护；API 侧 Basic Auth 长期可用
- **反代认证**：独立 API key（全局或每账号），与面板会话隔离；未配置任何 key 时仅**回环地址**可用（非回环请求一律 401）
- **fail-closed**：`config.json` 损坏时备份并拒绝启动（绝不覆盖）；非回环监听且无面板密码时拒绝启动；面板凭据配置无效时拒绝启动
- **文件权限**：配置文件/状态/JWT 一律 0600，数据目录 0700，原子写（临时文件 + rename + fsync）
- **出站约束**：webhook 仅允许企业微信官方域（https、禁止重定向）；反代上游 host 固定
- **登录限流**：面板表单与 Basic 认证共用按来源 IP 的失败节流（8 次 / 10 分钟）
- **桌面凭据**：`desktopToken` 明文存于 `config.json`（0600）；Windows 上文件 mode 不等同 NTFS ACL，请用专用账户并限制 `data/` 目录权限。DPAPI 密钥默认不落盘（`TA_DESKTOP_KEY_CACHE=1` 才缓存，且绑定来源目录）
- **撤销语义**：「清除登录」与该账号的「清除 Token」按钮都会撤销桌面签名凭据，并阻断在途导入回写；桌面导入失败的错误信息已脱敏（不含命令/密文/完整路径）
- **导入来源绑定**：一个客户端数据目录下有多个已登录账号时，必须显式指定来源账号（fail-closed），导入后持久化来源，自动刷新沿用同一来源
- **默认收敛**：默认只监听 `127.0.0.1`，未认证访问一律 401
- **注意**：未启用认证时，任何能访问面板的人可获取云电脑临时票据——**切勿裸露公网**

## ▸ 免责声明

- **性质**：个人学习与技术研究项目，非官方产品；与 TeleAgent / 天翼星辰 / 中国电信等官方平台无任何关联。
- **禁止用途**：商业盈利、批量注册、代挂/出租账号、绕过付费或额度限制、任何违反法律法规或平台条款的用途。
- **使用风险**：自动化保活、多账号并发、桌面凭据导入与 API 反代均可能触发平台风控；可能导致账号被限时或永久封禁、数据丢失及服务中断。
- **责任承担**：一切使用后果（账号、数据、经济损失、法律责任）由使用者自行承担；作者不提供任何形式的担保，亦不承担任何责任。
- **合规自查**：使用前请自行确认所在地法律与平台服务条款；如不同意，请立即停止使用并删除本项目及全部相关数据。

## ▸ 常见问题

**Q：登录报「换票失败：服务端没有返回有效的 operationToken」？**
平台 loginFlow 授权要求 code 在同一会话内兑换、跨域携带 Cookie；本仓库已内置按域 jar。若仍出现请附活动日志完整报错。

**Q：v2.1.8 升级到 v3.x 会丢配置吗？**
不会。首次启动自动把旧 `auth/keepalive/points/power` 迁移为 `accounts[0]`，旧 `data/jwt.txt` 与扁平 `state.json` 一并迁移；迁移带版本标记，删除迁移账号后不会复活。升级前请先备份 `data/`（见「升级与回滚」）。

**Q：服务器重启后要重新登录吗？**
不用。各账号 JWT 落盘，启动自动恢复；快过期时自动重登。

**Q：反代 401 / 502？**
401 = 本地 key 不对（检查 `Authorization: Bearer`）；502 = 上游不可达或该账号凭据失效（看日志，面板会尝试自动重登一次）。Cookie 模式失效请先在面板重新登录该账号。

**Q：能改保活频率吗？**
可以（账号级 `keepalive.refreshSec`，最小 60s）。官方客户端节奏约 5 分钟，更激进只增加风控风险，不建议。

## ▸ 项目结构

```
teleagent-keepalive-plus/
├── server.js              # HTTP 服务：面板 API + 多账号路由 + /v1 反代挂载 + 桌面导入端点
├── cli.js                 # 命令行：status / login-test / import-desktop / autostart
├── lib/
│   ├── accounts.js        # 多账号管理器：配置 v1→v2 迁移、错峰启动、状态聚合、代理密钥路由
│   ├── proxy.js           # API 反代：双模式鉴权 + 两轮 HMAC + 视觉/生图适配 + 每账号并发闸门
│   ├── desktop.js         # 桌面客户端 Token 导入（Windows/DPAPI）
│   ├── login.js           # 平台登录链路（RSA/滑块/加密/换票）
│   ├── auth.js            # 账号级凭据管理与自动续期
│   ├── keepalive.js       # 账号级保活循环 + 心跳 + 自愈
│   ├── api.js             # 账号级平台接口封装（积分）
│   ├── scheduler.js       # 账号级积分定时领取
│   ├── power.js           # 账号级定时重启计划
│   ├── notify.js / panelauth.js / sysmon.js / log.js
├── docs/
│   ├── REVERSE-ANALYSIS.md    # 协议反向分析（登录/实例/模型网关/签名）
│   └── KEEPALIVE-ANALYSIS.md  # 保活机制与风控分析
├── public/                # 前端（原生 HTML/CSS/JS，无框架）
├── test/smoke.js          # 离线冒烟自检（mock 上游：401/SSE/413/429/断开 + 生命周期 + fail-closed）
├── data/                  # 运行时数据（accounts/、state.json、日志，gitignore）
└── Dockerfile / docker-compose.yml / .env.example
```

## ▸ 自检

```bash
npm test        # 离线冒烟（mock 上游，无外网）：
                # A 反代（401 不重试 / SSE / 413 / 429 / 断开取消 / 视觉·生图适配 / 媒体总开关）
                # B 账号生命周期与迁移  C 凭据与 .secret  C2 CookieJar  C3 主动刷新
                # C4 桌面导入缺目录  C5 CLI  D 签名与闸门  E 服务接口  F 面板限流  G 配置损坏 fail-closed
```

---

**本项目仅供个人学习与技术研究参考，不构成任何形式的授权、承诺或保证。使用即表示你已知悉并同意：自行遵守平台服务条款与所在地法律法规；账号封禁、数据丢失、经济损失及法律责任均由你自行承担，与作者无关。**


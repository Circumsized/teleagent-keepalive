# 反向分析：TeleAgent（天翼星辰）平台协议面

> 本文是本项目的协议分析附录，基于黑盒抓包、前端包阅读与自家账号的低频观测整理。
> 只描述协议事实与工程结论，不涉及任何第三方实现。仅供协议研究与个人自动化运维参考。
>
> **性质与风险**：本文仅用于协议学习与研究参考，不构成对平台条款的规避建议，也不保证长期有效（平台迭代会改协议）。
> 基于本文实现的自动化、多账号与反代行为可能违反服务条款并触发风控，可能导致账号被限时或永久封禁。
> 使用风险与一切后果由使用者自行承担，与作者无关；严禁用于商业盈利、批量滥用或任何违法违规用途，本项目与官方平台无任何关联。

## 1. 域名与信任边界

| 域名 | 角色 | 鉴权形态 |
|---|---|---|
| `www.teleai.com.cn` | 统一登录（UPMS）：`/teleai-api/*`、`/aicloud-api/*`、`/master-auth` | 匿名 + cookie 会话（`uc_login_flow`、`uc_browser_context` 等） |
| `agent.teleai.com.cn` | BFF 与业务面：`/superCowork/sapi/*`（积分/用户）、`/teleagent-manager/v1/*`（实例）、`/superCowork/sapi/api/v1/*`（模型网关） | Cookie `operationToken`（Web）；或桌面端 `X-Token` + HMAC |
| `*.workers.dev`（订阅/资源） | 平台周边资源，与协议无关 | — |

三个域共享登录态的方式是 **Cookie 按域回送**：登录流在 `teleai.com.cn`（Domain=teleai.com.cn）、`www.teleai.com.cn`（host-only）、`agent.teleai.com.cn` 三处分别种 cookie。任何用「扁平对象」存 cookie 的实现都会在跨域跳转时丢票据，这是登录失败（`operationToken:0`、302 回 `/teleagent`）的典型根因。

## 2. Web 登录链路（本面板采用）

```
1) GET  /aicloud-api/upms/public/auth/authorize?client_id=<超级客户端ID>&redirect_uri=<agent回跳>
        → 建立 loginFlow，Set-Cookie: uc_login_flow（贯穿后续所有步骤）
2) GET  /master-auth                        → 登录页落地，补齐 uc_browser_context / uc_route_seed
3) GET  /teleai-api/upms/public/auth/getRsaPublicKey
        → { publicKey (SPKI/Base64), keyId }
4) POST /teleai-api/upms/public/captcha/get  { captchaType: "blockPuzzle" }
        → { originalImageBase64, token, secretKey }
        POST /teleai-api/upms/public/captcha/check { pointJson: AES-ECB(secretKey, '{"x":N,"y":5}'), token }
        → repCode "0000" 通过；最终提交 captchaVerification = AES-ECB(secretKey, token + "---" + pointJson)
5) POST /teleai-api/upms/public/auth/accountNameLogin
        loginName/keyId/timestamp/requestId/clientId + 加密负载（见 §2.1）
        → code 10980001 + data.redirectUri（带一次性 code，绑定 loginFlow）
6) GET  data.redirectUri（agent 域 BFF 回跳）
        → 跳转链内 Set-Cookie: operationToken；成功后登录流 cookie 被清空
```

### 2.0 实现注意：HTTP 头名大小写（易踩风控）

UPMS 登录面存在按「HTTP 头名大小写」的拦截：用 Python requests / curl_cffi 这类默认发送 `User-Agent`、`Origin`、`Referer`（首字母大写）头的客户端，登录会直接返回 `10980004 接口错误`；而 Node undici、浏览器天然发送全小写头名，则正常放行。非 Node 客户端复刻登录链路时，必须把**所有头名强制小写**并用紧凑 JSON（等价 `JSON.stringify`）序列化请求体。本仓库基于 Node `fetch`，天然满足，无需额外处理。

### 2.1 密码信封（逆向自请求体字段关系）

- 密码用 **AES-128-GCM** 加密；AES key（16B）+ IV（12B）拼接后用服务端 RSA 公钥做 **RSA-OAEP（SHA-256）** 封装。
- AAD 绑定五个上下文字段，顺序固定：
  `loginName=<账号>&keyId=<keyId>&timestamp=<ms>&requestId=<uuid>&clientId=<超级客户端ID>`
- `loginName` 服务端按**小写**参与 AAD 校验 → 登录前必须 `trim().toLowerCase()`。
- 请求体同时回传 `publicKey` 原文；`tag` 为 GCM auth tag。

### 2.2 滑块（blockPuzzle）

- 服务端下发原图（PNG，8bit 非隔行 RGB/RGBA）+ `secretKey`。
- 通过条件是「拖拽距离 ≈ 缺口位置」，提交的 `pointJson` 用 `secretKey` 做 **AES-128-ECB**（无 IV）加密。
- 纯接口实现的识别思路：解码 PNG → 找白色描边连通区域（面积最大者）→ 取缺口左上角 x。
  失败换图重试即可，间隔 ≥2s（避免风控）。

### 2.3 operationToken 的形态

- 网页登录换到的 `operationToken` 是 **376 字符不透明串**，不是 JWT（没有三段式、无法解出 exp）。
- 因此「按 JWT 三段式校验 token」是错误的：会用 `undefined` 覆盖真实票据。判据应是「长度 ≥64、无空白、非字面量 null/undefined/0」。
- 有效期观测约 30 天；401 即视为失效，走重新登录。

## 3. 实例管理面（teleagent-manager/v1）

鉴权：`Cookie: operationToken=<token>` + `x-client-platform: web`，Referer 指向 `/teleagent`。

| 方法 | 路径 | 语义 | 备注 |
|---|---|---|---|
| GET | `/instance/list` | 实例列表 | 每账号通常 1 台；`status` 见 §3.1 |
| POST | `/instance/connect` | 换票：返回一次性 `connectURL`（云电脑网页入口） | **活跃信号**；每次调用都刷新票据 |
| POST | `/instance/start` | 拉起实例 | 关机/排队自愈用 |
| POST | `/instance/restart` | 重启云电脑（不重装） | 约 1 分钟 |
| POST | `/instance/rebuild` | 重置云电脑服务（清系统盘） | 高危，约 2 分钟 |
| POST | `/instance/cancel` | 取消排队 | — |
| POST | `/instance/refresh` | 页面保活信号 | 网页端停留在页面时周期调用 |
| POST | `/instance/heartbeat` | 显式心跳上报 | — |
| GET | `/service/status` | 平台服务状态 | 10 分钟级轮询即可 |

请求体统一 `{"id":"<实例id>"}`；响应外壳 `{ error: { code: 0, message }, data: ... }`（`error.code != 0` 即业务失败）。

### 3.1 实例状态机

```
status = 3   已关机      → instance/start 拉起（自愈）
status = 5   排队中      → 可 instance/start 重试或 instance/cancel 放弃
status = 100 / 4  运行中  → 发心跳 + connect 换票
```
重启/重置落下去后的 ~3–5 分钟内，实例会短暂离开运行态，自愈逻辑必须设置「重启窗口」，否则会把正常重启误判为掉线而反复 start。

## 4. 积分与福利面（superCowork/sapi）

| 方法 | 路径 | 语义 |
|---|---|---|
| GET | `/user/portal/companyStore/userCenter` | 积分余额 / 套餐 |
| GET | `/user/portal/companyStore/v3/checkDayTask?theme=light` | 当日任务列表（含 `activity_data[].action_status`） |
| GET | `/user/portal/companyStore/checkTask?type=daily_login` | 领取每日登录积分（+100） |

幂等策略：先查 `checkDayTask`，`action_status === 'completed'` 则视为已领；领取后复核一次，避免服务端幂等返回非成功码造成误报。注意 URL 前缀 `/superCowork/sapi` 是 base path，拼接时不能被 host+path 构造丢弃。

## 5. 模型网关（superCowork/sapi/api/v1）

### 5.1 协议形态

- 路径本身是 **OpenAI 兼容**：`/chat/completions`、`/images/generations` 等，SSE 流式返回。
- 模型别名：`chat-pro`（旗舰，400k 上下文 / 65k 输出）、`chat-flash`（极速，400k/65k）、`chat-lite`（轻量，100k/16k）、`vision-standard`（带图自动切换）、`image-generation-pro`（生图，尺寸需 ≥1920×1920）。
- 客户端拿不到真实模型名：网关响应把别名原样回显。

### 5.2 两条鉴权通道

| | Web 通道（本面板默认） | 桌面通道（签名模式） |
|---|---|---|
| 凭据 | `Cookie: operationToken=<不透明串>` | `X-Token: <tenant>:<JWT>` |
| 签名 | 无（由 BFF 会话校验） | 两轮 HMAC |
| 签名密钥 | — | JWT **第三段**（签名段） |
| 时间戳 | — | **秒**（10 位） |
| 备注 | 与网页版同源，开箱可用 | 与桌面客户端同构，指纹更接近官方 |

两轮 HMAC 规范（桌面通道）：

```
K    = JWT.split('.')[2]
m1   = "superagent-auth-v1" "/" token "/" installId "/" ts "/" nonce
sig1 = hex( HMAC-SHA256(K, m1) )
m2   = "superagent-auth-v1" "\n" METHOD "\n" PATH "\n" ts "\n" nonce "\n" appVersion "\n" hex(SHA256(body))
sig2 = hex( HMAC-SHA256(sig1, m2) )          ← X-Superagent-Signature
```

易错点（全部实测踩过）：
1. m1 用 `/`，m2 用 `\n`——两轮分隔符不同；
2. 密钥是 JWT 第三段，不是通道密钥 `sk-`、也不是任何 session key；
3. ts 是**秒**（毫秒会报 40103 时间不同步）；
4. bodyHash 必须对应**真正发出去的字节**（空格、字段顺序都不能变）；
5. 编码小写 hex；头名 `X-Superagent-*`、`X-Superagent-Sign-Version: v1`。

### 5.3 网关错误码

| code | 含义 | 处置 |
|---|---|---|
| 40101 | 缺少安全头/签名头 | 补齐 |
| 40103 | 时间不同步 | 用秒；校准时钟 |
| 40104 | 签名无效/版本不支持 | 检查算法，**不要反复试错** |
| 40105 | 疑似攻击（风控计数） | 立即停止 |
| 40109 | 账号被封（账号级，官方 App 同时不可用） | 见 §7 |
| 40301 | 客户端版本过低 | 提高 X-App-Version |

### 5.4 桌面客户端请求面（wire 特征，供签名模式对齐）

关键头集合：`Authorization: Bearer sk-<通道密钥>`、`X-Route-Target: ops-gateway`、`X-App-Version`、`X-Token`、`X-Superagent-Device-Id`、`X-Superagent-Install-Id`、`X-Superagent-Nonce`、`X-Superagent-Timestamp`、`X-Superagent-Signature`、`X-Teleai-Client-Type: desktop`、`X-Teleai-Run-Unit-Type: agent_loop`、`User-Agent: super-agent/1.0`、`Accept: text/event-stream`、`Accept-Encoding: gzip`。
ID 形状：`X-Message-Id`/`X-Session-Id` 形如 `<msg|ses>_<12位hex><14位base62>`；`X-Request-Id` 为 UUIDv7。

传输层差异（TLS ClientHello、头序）无法在 Node 侧完全复刻——这是签名模式仍存在的指纹缺口，属于已知残余风险。

### 5.5 本实现的有意裁剪（与桌面客户端 wire 的差异）

- **不发送** `X-Message-Id` / `X-Session-Id` / `X-Request-Id`：编造不存在的会话/消息 ID 是平台可检测的强特征，宁缺毋滥；
- **不声明** `Accept-Encoding: gzip`：本服务按字节透传响应，若上游压缩而下游未声明 content-encoding 会导致内容不可读；
- **不复刻 TLS ClientHello 指纹**：Node/OpenSSL 与桌面 Go 内核不同源，属已知残余差异；
- Cookie 通道（本面板默认）对模型网关的调用路径尚未在真实账号上端到端验证（见 README 未验证项）。

### 5.6 生图 / 视觉端点的 wire 差异

两个媒体能力与聊天共用同一网关与签名，但请求形态不同：

**生图** `POST /superCowork/sapi/api/v1/images/generations`
- 桌面 wire 应用层**没有** `Authorization: Bearer sk-...`，也没有 `Accept` / `Cache-Control` / `Connection`；UA 为 `Go-http-client/1.1`（注意：Node 传输层仍可能自动附加默认 `Connection` 头，属实现差异）
- `X-Teleai-Run-Unit-Type: tool_call`（聊天是 `agent_loop`）
- 关键参数：`model=image-generation-pro`、`response_format=b64_json`（解出为 JPEG）、`seed=-1`、`sequential_image_generation=disabled`、`stream=false`、`watermark=false`
- 尺寸下限 **3686400 像素**（≈1920×1920），`1024x1024` 会被拒；平台仍会写入 C2PA 元数据
- 图生图同端点：保留额外参考图字段即可（字段名以真机抓包为准）

**视觉**（图片理解）走**聊天端点**，靠两个东西区分：
- `model=vision-standard`（不是 chat-pro）
- `X-Teleai-Run-Unit-Type: tool_call`
- 实测：只改 run-unit 不改模型，模型会回答「看不到图片」；必须同时切换模型
- 图片以 `data:image/png;base64,...` 内联，最小边 14 像素；建议补 `temperature=0.2`

本实现在 `lib/proxy.js` 的 `_adapt()` 中完成上述改写：**先改写 body、再做 bodyHash 与签名**，保证两轮 HMAC 与实际发出去的字节一致。

## 6. 判定矩阵：拿到的是什么令牌？

| 来源 | 产物 | 能否用于模型网关 |
|---|---|---|
| 网页登录（本面板） | 376 字符不透明串（Cookie） | Web 通道；不可 无法参与 HMAC 签名 |
| 桌面客户端 token.json（AES-256-GCM 包裹，DPAPI 解出密钥） | `<tenant>:<JWT>` | 签名通道；也可试 Cookie 通道 |
| 内核本地 server（127.0.0.1:4397） | 本地 session key（本地签名，毫秒） | 不可 与云网关无关 |

结论：反代实现必须支持**双模式**，并在账号配置里显式选择；默认 auto（有 JWT 就签名，否则 Cookie）。

## 7. 风控与封禁（协议面视角）

- 封禁是**账号级**且**自动计数**的：失败签名累计（40104/40105）→ 40109；内容审核拒绝后的重复尝试也会计数。
- 通知由内容审核接口回落（「多次尝试违规操作」），带自动解封时间（常见 24h–7d）。
- 也就是说：**禁止对生产网关做签名爆破**；一次算对，别试探。
- 反代属于「App 外使用」，与网页版/桌面客户端都不同源，存在被识别为「第二客户端」的风险。缓解见 `KEEPALIVE-ANALYSIS.md` §6–§8。

## 8. 边界声明

本分析仅覆盖个人账号在自有环境下的协议观测，不承诺长期有效（平台迭代会改协议）；不用于绕过付费或批量滥用。

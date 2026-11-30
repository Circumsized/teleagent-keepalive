// API 反代模块：把平台模型网关包装成本机 OpenAI 兼容接口（/v1/*）
//
// 背景（逆向结论，详见 docs/REVERSE-ANALYSIS.md）：
//   网关路径 /superCowork/sapi/api/v1/* 本身是 OpenAI 兼容协议，外层套私有鉴权。两条可用通道：
//   1) Web 通道：Cookie: operationToken=<网页登录换取的不透明令牌>（本面板登录链路产物）
//   2) 桌面通道：X-Token: <tenant>:<JWT> + 两轮 HMAC 签名（需客户端 token.json 解出的 JWT）
//   本模块按账号配置自动选择：有 desktopToken 用签名模式，否则走 Cookie 模式。
//
// 安全与稳健性约束（评审后加固）：
//   - 所有 /v1/* 一律先验 API key；未配置任何 key 时仅允许回环地址（open-local），非回环 fail-closed
//   - 401/403 先缓冲上游响应再决定是否重试，绝不二次 writeHead；重试仅限 cookie 模式且 token 确实已刷新
//   - 40104/40105/40109/40301 视为风控/封禁/版本错误，禁止重试
//   - 上游 end/aborted/error/close 一次性 settle；客户端断开立即取消上游；请求总时长上限
//   - 每账号并发 = 1、最小间隔 300ms（0~+50% 抖动）、队列上限，超限 429
//   - 请求体上限 20MB，超限先回 413 再排空连接
'use strict';

const http = require('http');
const https = require('https');
const crypto = require('crypto');

const PREFIX = '/superCowork/sapi/api/v1/';
const DEFAULT_MODELS = [
  { id: 'chat-pro', object: 'model', owned_by: 'teleai', context_window: 400000, max_tokens: 65536 },
  { id: 'chat-flash', object: 'model', owned_by: 'teleai', context_window: 400000, max_tokens: 65536 },
  { id: 'chat-lite', object: 'model', owned_by: 'teleai', context_window: 100000, max_tokens: 16384 },
  { id: 'vision-standard', object: 'model', owned_by: 'teleai' },
  { id: 'image-generation-pro', object: 'model', owned_by: 'teleai' },
];
const UA_WEB = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/137.0.0.0';
const UA_DESKTOP = 'super-agent/1.0';
// 风控/封禁/版本类错误码：绝不重试
const NO_RETRY_CODES = new Set([40104, 40105, 40109, 40301]);
const RETRYABLE_STATUS = new Set([401, 403]);
// 媒体端点精确白名单（不使用前缀匹配，避免 images/xxx 变体绕过策略）
const MEDIA_IMAGES = new Set(['images/generations', 'images/edits']);
const MAX_IMAGE_PIXELS = 8192 * 8192;
const MAX_IMAGE_N = 4;

function intOr(v, d, min) {
  const n = parseInt(v, 10);
  return Number.isFinite(n) ? Math.max(min, n) : d;
}

function isLoopbackAddr(addr) {
  const a = String(addr || '');
  return a === '127.0.0.1' || a === '::1' || a === '::ffff:127.0.0.1' || a.startsWith('127.');
}

function badRequest(status, message, code) {
  return Object.assign(new Error(message), { status, code });
}

// ---------- 云网关签名（两轮 HMAC，逆向自桌面客户端；密钥 = JWT 签名段） ----------
// m1 分隔符："/"；m2 分隔符："\n"；ts 单位：秒；编码：小写 hex
function computeSignature(token, method, signPath, tsSec, nonce, bodyBuf, opts) {
  const o = opts || {};
  const scheme = o.scheme || 'superagent-auth-v1';
  const installId = o.installId || '';
  const appVersion = o.appVersion || '2.5.0';
  const seg = String(token || '').split(':').slice(1).join(':').split('.');
  if (seg.length < 3 || !seg[2]) {
    throw new Error('desktopToken 形如 <tenant>:<JWT>，且 JWT 必须含三段（签名段是签名密钥）');
  }
  const K = seg[2];
  const m1 = [scheme, token, installId, String(tsSec), nonce].join('/');
  const sig1 = crypto.createHmac('sha256', K).update(m1, 'utf8').digest('hex');
  const bodyHash = crypto.createHash('sha256').update(bodyBuf).digest('hex');
  const m2 = [scheme, method, signPath, String(tsSec), nonce, appVersion, bodyHash].join('\n');
  const sig2 = crypto.createHmac('sha256', sig1).update(m2, 'utf8').digest('hex');
  return { signature: sig2, sig1, m1, m2, bodyHash };
}

// ---------- 每账号并发闸门（FIFO 队列 + 最小间隔抖动 + 队列上限） ----------
class Gate {
  constructor(maxConcurrent, minIntervalMs, maxQueue) {
    this.max = intOr(maxConcurrent, 1, 1);
    this.minIntervalMs = intOr(minIntervalMs, 0, 0);
    this.maxQueue = intOr(maxQueue, 64, 1);
    this.active = 0;
    this.queue = [];
    this.lastStart = 0;
    this.timer = null;
  }

  configure(maxConcurrent, minIntervalMs, maxQueue) {
    this.max = intOr(maxConcurrent, this.max || 1, 1);
    this.minIntervalMs = intOr(minIntervalMs, this.minIntervalMs || 0, 0);
    this.maxQueue = intOr(maxQueue, this.maxQueue || 64, 1);
    this._pump();
  }

  // signal 可选：客户端在排队期间断开时，从队列移除并 reject（499）
  acquire(signal) {
    return new Promise((resolve, reject) => {
      if (signal && signal.aborted) return reject(badRequest(499, '客户端已断开'));
      if (this.queue.length >= this.maxQueue) {
        return reject(badRequest(429, '当前账号请求排队已满，请稍后重试', 'QUEUE_FULL'));
      }
      const item = { resolve, reject, signal, onAbort: null };
      if (signal) {
        item.onAbort = () => {
          const i = this.queue.indexOf(item);
          if (i >= 0) {
            this.queue.splice(i, 1);
            reject(badRequest(499, '客户端已断开（排队中取消）'));
            this._pump();
          }
        };
        signal.addEventListener('abort', item.onAbort, { once: true });
      }
      this.queue.push(item);
      this._pump();
    });
  }

  _pump() {
    if (this.timer) return;
    while (this.active < this.max && this.queue.length) {
      const now = Date.now();
      const wait = Math.max(0, this.lastStart + this.minIntervalMs + Math.floor(Math.random() * this.minIntervalMs * 0.5) - now);
      if (wait > 0) {
        this.timer = setTimeout(() => { this.timer = null; this._pump(); }, wait);
        return;
      }
      const item = this.queue.shift();
      this.active++;
      this.lastStart = now;
      if (item.onAbort) { try { item.signal.removeEventListener('abort', item.onAbort); } catch {} }
      item.resolve(() => {
        this.active--;
        this._pump();
      });
    }
  }

  // 账号移除/禁用时清理：在途请求由 ctx.removed 与 abort 信号终止；排队项必须 reject（不能放行）
  dispose() {
    clearTimeout(this.timer);
    this.timer = null;
    for (const item of this.queue.splice(0)) {
      if (item.onAbort) { try { item.signal.removeEventListener('abort', item.onAbort); } catch {} }
      try { item.reject(badRequest(503, '账号已停用，排队请求已取消')); } catch {}
    }
  }
}

// ---------- 默认设备标识（可用 account.proxy.installId 覆盖为真实值） ----------
function stableId(seed, prefix) {
  return prefix + crypto.createHash('sha1').update(seed).digest('hex').slice(0, 24);
}

function settleOnce() {
  let done = false;
  return (fn) => (arg) => { if (done) return; done = true; fn(arg); };
}

class Proxy {
  // opts: { manager, cfg, log, offline }
  constructor(opts) {
    this.manager = opts.manager;
    this.cfg = opts.cfg;
    this.log = opts.log;
    this.offline = !!opts.offline;
    this.gates = new Map(); // accId -> Gate
    // 测试钩子：TA_PROXY_UPSTREAM 可指向本地 mock（仅允许 http + 回环地址）
    const raw = String(process.env.TA_PROXY_UPSTREAM || 'https://agent.teleai.com.cn').trim();
    const u = new URL(raw);
    if (u.protocol === 'http:' && !isLoopbackAddr(u.hostname)) {
      throw new Error('TA_PROXY_UPSTREAM 仅允许 https，或 http + 回环地址（测试用）');
    }
    this.upstream = u;
    this.basePath = (u.pathname.replace(/\/+$/, '') + PREFIX).replace(/\/{2,}/g, '/');
    this.transport = u.protocol === 'http:' ? http : https;
    this.portNum = u.port ? Number(u.port) : (u.protocol === 'http:' ? 80 : 443);
  }

  _proxyCfg() {
    return Object.assign({
      appVersion: '2.5.0', channelKey: '', maxConcurrent: 1, minIntervalMs: 300,
      maxQueue: 64, bodyLimitMB: 20, maxDurationMs: 15 * 60 * 1000,
      // 视觉/生图适配（吸收桌面内核行为；可用配置关闭以降低风控面）
      mediaEnabled: true,      // 总开关：false 时带图聊天与生图一律 403
      visionSwitch: true,      // 带图聊天自动切 vision-standard + tool_call
      imageDefaults: true,     // 生图端点补默认参数
      autoRefreshDesktop: true, // 签名模式 401 时尝试从桌面客户端重取 token
    }, this.cfg.proxy || {});
  }

  get enabled() {
    if (process.env.TA_PROXY_ENABLED === '0') return false;
    return (this.cfg.proxy && this.cfg.proxy.enabled) !== false && !this.offline;
  }

  // 运行时配置变更：同步更新所有 Gate 参数
  reconfigure() {
    const p = this._proxyCfg();
    for (const g of this.gates.values()) {
      g.configure(p.maxConcurrent, p.minIntervalMs, p.maxQueue);
    }
  }

  dropAccount(accId) {
    const g = this.gates.get(accId);
    if (g) { g.dispose(); this.gates.delete(accId); }
  }

  _gate(ctx) {
    const p = this._proxyCfg();
    let g = this.gates.get(ctx.rec.id);
    if (!g) {
      g = new Gate(p.maxConcurrent, p.minIntervalMs, p.maxQueue);
      this.gates.set(ctx.rec.id, g);
    } else {
      g.configure(p.maxConcurrent, p.minIntervalMs, p.maxQueue);
    }
    return g;
  }

  // 是否本模块接管的路径
  handles(pathname) {
    return this.enabled && (pathname === '/v1' || pathname.startsWith('/v1/'));
  }

  // 入口：返回 true 表示已接管
  async handle(req, res, url) {
    const pathname = url.pathname;
    if (!this.handles(pathname)) return false;

    // 鉴权：Authorization Bearer <key> → 账号（所有 /v1/* 一律先验 key；
    // 未配置任何 key 时仅回环地址可用，非回环 fail-closed）
    const auth = String(req.headers['authorization'] || '').replace(/^Bearer\s+/i, '').trim();
    const peerLoopback = isLoopbackAddr(req.socket && req.socket.remoteAddress);
    const hit = this.manager.resolveProxyAccount(auth, peerLoopback);
    if (!hit || !hit.ctx) {
      return this._json(res, 401, { error: { message: 'invalid api key（在面板「多账号」页为账号生成 API 反代密钥）' } }), true;
    }
    const ctx = hit.ctx;

    // 本地模型列表（不上游；媒体能力关闭时隐藏对应模型）
    if (req.method === 'GET' && pathname === '/v1/models') {
      const all = (this.cfg.proxy && this.cfg.proxy.models) || DEFAULT_MODELS;
      const media = this._proxyCfg().mediaEnabled !== false;
      const models = media ? all : all.filter((m) => !['vision-standard', 'image-generation-pro'].includes(m.id));
      return this._json(res, 200, { object: 'list', data: models.map((m) => ({ ...m })) }), true;
    }
    if (req.method !== 'POST') return this._json(res, 405, { error: { message: 'method not allowed' } }), true;

    // 路径校验：拒绝空段 / "." / ".."（防未来 URL 处理变化引入穿越）
    const rel = pathname.replace(/^\/v1\//, '');
    const segs = rel.split('/');
    if (!rel || segs.some((s) => s === '' || s === '.' || s === '..')) {
      return this._json(res, 400, { error: { message: 'invalid path' } }), true;
    }
    if (!/^[A-Za-z0-9._\-\/]+$/.test(rel)) {
      return this._json(res, 400, { error: { message: 'invalid path' } }), true;
    }

    // 声明长度超限 → 直接 413（不读 body）
    const pcfg = this._proxyCfg();
    const bodyLimit = intOr(pcfg.bodyLimitMB, 20, 1) * 1024 * 1024;
    const declared = Number(req.headers['content-length'] || 0);
    if (Number.isFinite(declared) && declared > bodyLimit) {
      this._json(res, 413, { error: { message: `请求体超过上限（${pcfg.bodyLimitMB}MB）` } });
      req.resume();
      return true;
    }

    let body;
    try {
      body = await this._readBody(req, bodyLimit);
    } catch (e) {
      const code = e.status || 400;
      this._json(res, code, { error: { message: e.message } });
      req.resume(); // 排空剩余数据，不要 destroy（保证 413 能送达）
      return true;
    }

    let release;
    const gateAbort = new AbortController();
    const onGateClose = () => { if (!res.writableEnded) gateAbort.abort(); };
    res.once('close', onGateClose);
    try {
      release = await this._gate(ctx).acquire(gateAbort.signal);
    } catch (e) {
      res.removeListener('close', onGateClose);
      this._json(res, e.status || 429, { error: { message: e.message } });
      return true;
    }
    if (gateAbort.signal.aborted) {
      res.removeListener('close', onGateClose);
      release();
      return true;
    }

    const t0 = Date.now();
    try {
      // 视觉/生图适配放在闸门内：JSON 解析与重序列化的 CPU 也受每账号并发约束
      let adapted;
      try {
        adapted = this._adapt(rel, body);
      } catch (e) {
        this._json(res, e.status || 400, { error: { message: e.message } });
        return true; // finally 释放闸门
      }
      if (adapted.notes.length) {
        this.log.info('Proxy', `[${ctx.auth.name}] ${rel} 适配：${adapted.notes.join('，')}`);
      }
      const status = await this._forward(ctx, rel, adapted.body, res, adapted.runUnit, adapted.kind, gateAbort.signal);
      this.manager.noteProxy(ctx, status >= 200 && status < 300);
      this.log.info('Proxy', `[${ctx.auth.name}] POST ${rel} → ${status}（${Date.now() - t0}ms）`);
    } catch (e) {
      this.manager.noteProxy(ctx, false);
      this.log.warn('Proxy', `[${ctx.auth.name}] POST ${rel} 失败：${e.message}`);
      if (!res.headersSent) this._json(res, e.status || 502, { error: { message: e.message } });
      else try { res.destroy(e); } catch {}
    } finally {
      res.removeListener('close', onGateClose);
      release();
    }
    return true;
  }

  // ---------- 请求体适配（视觉/生图） ----------
  // 返回 { body, kind: 'chat'|'images'|'other', runUnit: 'agent_loop'|'tool_call', notes }
  _adapt(rel, bodyBuf) {
    const p = this._proxyCfg();
    const isImages = MEDIA_IMAGES.has(rel);
    const isChat = rel === 'chat/completions';
    // 媒体总闸优先于解析（fail-closed）：生图/编辑端点直接拒绝
    if (isImages && p.mediaEnabled === false) {
      throw badRequest(403, '生图能力已在配置中关闭（proxy.mediaEnabled=false）');
    }
    if (!isImages && !isChat) return { body: bodyBuf, kind: 'other', runUnit: 'agent_loop', notes: [] };
    let obj;
    try {
      obj = JSON.parse(bodyBuf.toString('utf8'));
    } catch {
      // 无法解析时：媒体关闭则拒绝（避免绕过），否则原样透传
      if (p.mediaEnabled === false && isChat) throw badRequest(403, '请求体无法解析且媒体能力已关闭，拒绝转发');
      return { body: bodyBuf, kind: isImages ? 'images' : 'chat', runUnit: isImages ? 'tool_call' : 'agent_loop', notes: [] };
    }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      return { body: bodyBuf, kind: isImages ? 'images' : 'chat', runUnit: isImages ? 'tool_call' : 'agent_loop', notes: [] };
    }
    let changed = false;
    const notes = [];
    const kind = isImages ? 'images' : 'chat';
    let runUnit = isImages ? 'tool_call' : 'agent_loop';

    if (isImages) {
      if (p.imageDefaults !== false) {
        const force = (k, v) => { if (obj[k] !== v) { obj[k] = v; changed = true; } };
        force('model', 'image-generation-pro');
        if (obj.response_format == null) { obj.response_format = 'b64_json'; changed = true; }
        if (obj.seed == null) { obj.seed = -1; changed = true; }
        if (obj.sequential_image_generation == null) { obj.sequential_image_generation = 'disabled'; changed = true; }
        force('stream', false);
        if (obj.watermark == null) { obj.watermark = false; changed = true; }
        if (!obj.size) { obj.size = '2048x2048'; changed = true; }
        if (changed) notes.push('生图默认参数');
      }
      // 尺寸校验（无论是否补默认值都执行）：严格格式 + 下限 + 上限
      if (obj.size != null) {
        const m = /^(\d{1,5})x(\d{1,5})$/.exec(String(obj.size));
        if (!m) throw badRequest(400, `生图尺寸格式无效（应为 WxH）：${String(obj.size).slice(0, 20)}`);
        const w = Number(m[1]);
        const h = Number(m[2]);
        if (!Number.isFinite(w) || !Number.isFinite(h) || w < 1 || h < 1) throw badRequest(400, '生图尺寸无效');
        if (w * h < 3686400) throw badRequest(400, `生图尺寸过小：平台要求 ≥ 1920×1920（3686400 像素），当前 ${w}x${h}`);
        if (w > 8192 || h > 8192 || w * h > MAX_IMAGE_PIXELS) throw badRequest(400, '生图尺寸过大（上限 8192×8192）');
      }
      if (obj.n != null) {
        const n = Number(obj.n);
        if (!Number.isInteger(n) || n < 1 || n > MAX_IMAGE_N) throw badRequest(400, `生图数量 n 无效（1-${MAX_IMAGE_N}）`);
      }
    } else {
      const hasImage = Array.isArray(obj.messages) && obj.messages.some((mm) => Array.isArray(mm && mm.content)
        && mm.content.some((pp) => pp && pp.type === 'image_url'));
      if (hasImage) {
        if (p.mediaEnabled === false) throw badRequest(403, '视觉能力已在配置中关闭（proxy.mediaEnabled=false）');
        if (p.visionSwitch !== false) {
          runUnit = 'tool_call';
          if (obj.model !== 'vision-standard') { obj.model = 'vision-standard'; changed = true; notes.push('视觉模型切换 vision-standard'); }
          if (obj.temperature == null) { obj.temperature = 0.2; changed = true; }
        } else {
          notes.push('视觉自动切换已关闭（visionSwitch=false）');
        }
      }
    }
    // 未发生改写时保留原始字节（避免大整数等被 JSON 往返改值）
    return { body: changed ? Buffer.from(JSON.stringify(obj), 'utf8') : bodyBuf, kind, runUnit, notes };
  }

  _mode(ctx) {
    const rec = ctx.rec;
    const mode = (rec.proxy && rec.proxy.mode) || 'auto';
    const hasDesktop = String((rec.proxy && rec.proxy.desktopToken) || '').trim();
    if (mode === 'signed' || (mode === 'auto' && hasDesktop)) return 'signed';
    return 'cookie';
  }

  // ---------- 上游转发（401 先缓冲后决策，绝不重复写头） ----------
  async _forward(ctx, rel, bodyBuf, clientRes, runUnit, kind, signal) {
    const mode = this._mode(ctx);
    const signPath = this.basePath + rel;
    const p = this._proxyCfg();
    if (this.offline) throw badRequest(503, '离线自检模式：反代已禁用');
    const aborted = () => (signal && signal.aborted) || ctx.removed === true || (clientRes && clientRes.destroyed);

    let attempt = 0;
    for (;;) {
      attempt++;
      if (aborted()) throw badRequest(499, '客户端已断开或账号已停用');
      const token = mode === 'signed'
        ? String((ctx.rec.proxy && ctx.rec.proxy.desktopToken) || '').trim()
        : ctx.auth.jwt;
      if (!token) {
        throw badRequest(503, mode === 'signed'
          ? '该账号未配置 desktopToken（签名模式）'
          : '账号无会话凭据（先在面板登录该账号）');
      }
      const headers = this._buildHeaders(ctx, token, signPath, bodyBuf, mode, runUnit, kind);
      const result = await this._request(signPath, headers, bodyBuf, clientRes);
      if (aborted()) throw badRequest(499, '客户端已断开或账号已停用');

      if (!result.streamed) {
        // 认证失败：仅 401 + 首次尝试才考虑恢复（403 视为权限/内容限制，不重试）
        if (RETRYABLE_STATUS.has(result.status) && attempt === 1) {
          const code = this._businessCode(result.body);
          if (NO_RETRY_CODES.has(code)) {
            this.log.error('Proxy', `[${ctx.auth.name}] 上游返回风控/封禁/版本错误 code=${code}，禁止重试`);
            this._writeBuffered(clientRes, result);
            return result.status;
          }
          if (result.status === 401 && mode === 'cookie' && ctx.auth.hasSavedCreds()) {
            this.log.warn('Proxy', `[${ctx.auth.name}] 上游 401，强制重登后重试一次`);
            try {
              await ctx.auth.forceRelogin('上游鉴权失败');
            } catch (e) {
              this.log.warn('Proxy', `[${ctx.auth.name}] 强制重登失败：${e.message}`);
              this._writeBuffered(clientRes, result);
              return result.status;
            }
            if (ctx.auth.jwt && ctx.auth.jwt !== token) {
              if (aborted()) throw badRequest(499, '客户端已断开或账号已停用');
              continue;
            }
          } else if (result.status === 401 && mode === 'signed') {
            this.log.warn('Proxy', `[${ctx.auth.name}] 签名模式上游 401：token/设备指纹可能失效`);
            // 吸收桌面客户端联动：尝试从客户端重新导入 token 后重试一次
            if (this.onDesktopRefresh && p.autoRefreshDesktop !== false) {
              try {
                const fresh = await this.onDesktopRefresh(ctx);
                if (fresh && fresh !== token) {
                  if (aborted()) throw badRequest(499, '客户端已断开或账号已停用');
                  continue;
                }
              } catch (e) {
                this.log.warn('Proxy', `[${ctx.auth.name}] 桌面 token 自动重取失败：${e.message}`);
              }
            }
            this.log.warn('Proxy', `[${ctx.auth.name}] 请在面板「多账号」页重新导入桌面 Token`);
          }
        }
        this._writeBuffered(clientRes, result);
        return result.status;
      }
      return result.status;
    }
  }

  _businessCode(bodyBuf) {
    try {
      const j = JSON.parse(bodyBuf.toString('utf8'));
      const c = j && (j.error && (j.error.code != null ? j.error.code : j.error.message) || j.code);
      const n = Number(c);
      return Number.isFinite(n) ? n : NaN;
    } catch { return NaN; }
  }

  _buildHeaders(ctx, token, signPath, bodyBuf, mode, runUnit, kind) {
    const p = this._proxyCfg();
    const rec = ctx.rec;
    if (mode === 'signed') {
      const ts = Math.floor(Date.now() / 1000);
      const nonce = crypto.randomUUID();
      const installId = (rec.proxy && rec.proxy.installId) || stableId('install|' + rec.id, 'inst_');
      const deviceId = (rec.proxy && rec.proxy.deviceId) || stableId('device|' + rec.id, 'dev_');
      const sig = computeSignature(token, 'POST', signPath, ts, nonce, bodyBuf, {
        scheme: 'superagent-auth-v1', installId, appVersion: p.appVersion,
      });
      const signHeaders = {
        'X-Token': token,
        'X-Superagent-Device-Id': deviceId,
        'X-Superagent-Install-Id': installId,
        'X-Superagent-Nonce': nonce,
        'X-Superagent-Sign-Version': 'v1',
        'X-Superagent-Signature': sig.signature,
        'X-Superagent-Timestamp': String(ts),
      };
      if (kind === 'images') {
        // 生图端点的桌面 wire 与聊天不同：无 Authorization/Accept，UA 为 Go 默认，工具类型 tool_call
        return Object.assign({
          'Content-Type': 'application/json',
          'User-Agent': 'Go-http-client/1.1',
          'X-App-Version': p.appVersion,
          'X-Route-Target': 'ops-gateway',
          'X-Teleai-Client-Type': 'desktop',
          'X-Teleai-Run-Unit-Type': 'tool_call',
        }, signHeaders);
      }
      return Object.assign({
        'Content-Type': 'application/json',
        'Accept': 'text/event-stream, application/json',
        'Authorization': 'Bearer ' + (p.channelKey || process.env.TA_SK || 'sk-qvp4m6h9g20uM6PgYP7E'),
        'User-Agent': UA_DESKTOP,
        'X-App-Version': p.appVersion,
        'X-Route-Target': 'ops-gateway',
        'X-Teleai-Client-Type': 'desktop',
        'X-Teleai-Run-Unit-Type': runUnit || 'agent_loop',
      }, signHeaders);
    }
    return {
      'Content-Type': 'application/json',
      'Accept': 'text/event-stream, application/json',
      'User-Agent': UA_WEB,
      'Origin': this.upstream.origin,
      'Referer': this.upstream.origin + '/teleagent',
      'Cookie': 'operationToken=' + token,
      'x-client-platform': 'web',
    };
  }

  // 单次上游请求（一次性 settle；客户端断开即取消；总时长上限）
  _request(upstreamPath, headers, bodyBuf, clientRes) {
    const p = this._proxyCfg();
    return new Promise((resolve, reject) => {
      const finish = settleOnce();
      let upReq;
      let clientGone = false;
      let headersSentToClient = false;

      const timer = setTimeout(() => {
        const err = badRequest(504, '上游请求超过总时长上限');
        try { upReq && upReq.destroy(err); } catch {}
        finish(reject)(err);
      }, intOr(p.maxDurationMs, 15 * 60 * 1000, 1000));
      timer.unref && timer.unref();

      const onClientClose = () => {
        if (clientRes.writableEnded) return;
        clientGone = true;
        const err = badRequest(499, '客户端已断开');
        try { upReq && upReq.destroy(err); } catch {}
      };
      clientRes.once('close', onClientClose);

      upReq = this.transport.request({
        hostname: this.upstream.hostname,
        port: this.portNum,
        path: upstreamPath,
        method: 'POST',
        headers: Object.assign({}, headers, { 'Content-Length': bodyBuf.length }),
        timeout: 120000, // socket 空闲超时；总时长另有限制
      }, (up) => {
        const cleanup = () => { clearTimeout(timer); clientRes.removeListener('close', onClientClose); };
        const settleFail = (err) => {
          cleanup();
          if (headersSentToClient && !clientRes.writableEnded) { try { clientRes.destroy(err); } catch {} }
          finish(reject)(err);
        };

        up.once('error', settleFail);
        up.once('aborted', () => settleFail(badRequest(502, '上游响应中断')));
        up.once('close', () => {
          if (!up.complete) settleFail(badRequest(502, '上游连接关闭（响应不完整）'));
        });

        // 认证失败：缓冲后交给上层决策（不写客户端）
        if (RETRYABLE_STATUS.has(up.statusCode)) {
          const chunks = [];
          let size = 0;
          up.on('data', (c) => {
            size += c.length;
            if (size <= 64 * 1024) chunks.push(c);
          });
          up.once('end', () => {
            cleanup();
            finish(resolve)({
              streamed: false,
              status: up.statusCode,
              headers: { 'Content-Type': up.headers['content-type'] || 'application/json' },
              body: Buffer.concat(chunks),
            });
          });
          return;
        }

        // 正常响应：流式透传
        try {
          clientRes.writeHead(up.statusCode || 502, {
            'Content-Type': up.headers['content-type'] || 'application/json',
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no',
          });
          headersSentToClient = true;
        } catch (e) {
          up.destroy(e);
          return settleFail(e);
        }
        up.pipe(clientRes);
        up.once('end', () => {
          cleanup();
          if (clientGone) return finish(reject)(badRequest(499, '客户端已断开'));
          finish(resolve)({ streamed: true, status: up.statusCode || 502 });
        });
      });

      upReq.on('timeout', () => { upReq.destroy(badRequest(504, '上游空闲超时')); });
      upReq.once('error', (e) => {
        clearTimeout(timer);
        clientRes.removeListener('close', onClientClose);
        if (headersSentToClient && !clientRes.writableEnded) { try { clientRes.destroy(e); } catch {} }
        finish(reject)(e);
      });
      upReq.end(bodyBuf);
    });
  }

  _writeBuffered(res, result) {
    if (res.headersSent) return;
    try {
      res.writeHead(result.status, Object.assign({ 'Cache-Control': 'no-cache' }, result.headers));
      res.end(result.body);
    } catch {
      try { res.destroy(); } catch {}
    }
  }

  _readBody(req, limit) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      let done = false;
      const fail = (e) => { if (done) return; done = true; reject(e); };
      req.on('data', (c) => {
        if (done) return;
        size += c.length;
        if (size > limit) return fail(badRequest(413, `请求体超过上限（${Math.round(limit / 1024 / 1024)}MB）`));
        chunks.push(c);
      });
      req.on('end', () => { if (done) return; done = true; resolve(Buffer.concat(chunks)); });
      req.on('error', (e) => fail(e));
      req.on('aborted', () => fail(badRequest(499, '客户端在请求体发送中断开')));
    });
  }

  _json(res, code, obj) {
    if (res.headersSent) return;
    res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(obj));
  }
}

module.exports = { Proxy, computeSignature, Gate, DEFAULT_MODELS, isLoopbackAddr, intOr };

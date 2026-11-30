// 面板登录：会话 Cookie + Basic 双通道
// 评审加固：
//   - 凭据配置存在但格式无效时 fail-closed（拒绝启动，而不是静默降级为无认证）
//   - 表单与 Basic 共用「按来源 IP」的失败节流（不能绕过锁定，也不能被用来全局锁死管理员）
//   - 未认证请求返回 429（锁定中）/ 401 / 302
const crypto = require('crypto');

const COOKIE_NAME = 'ta_panel';
const COOKIE_TTL_MS = 7 * 24 * 3600 * 1000;
const FAIL_WINDOW_MS = 10 * 60 * 1000;
const FAIL_LIMIT = 8;

function sha256(s) { return crypto.createHash('sha256').update(s).digest('hex'); }
function hmacHex(key, msg) { return crypto.createHmac('sha256', key).update(msg).digest('hex'); }
function safeEq(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

class PanelAuth {
  constructor(config, log) {
    this.log = log;
    this.user = String(process.env.TA_PANEL_USER || 'admin').trim() || 'admin';
    const envHashRaw = String(process.env.TA_PANEL_PASSWORD_HASH || '').trim().toLowerCase();
    const pass = String(process.env.TA_PANEL_PASSWORD || '');
    const cfgHashRaw = config && config.panel && config.panel.pass_hash
      ? String(config.panel.pass_hash).trim().toLowerCase() : '';
    let hash = '';
    if (envHashRaw) {
      if (!/^[0-9a-f]{64}$/.test(envHashRaw)) {
        throw new Error('TA_PANEL_PASSWORD_HASH 格式无效（应为 sha256("user:密码") 的 64 位 hex）；拒绝以无认证模式启动');
      }
      hash = envHashRaw;
    } else if (pass) {
      hash = sha256(this.user + ':' + pass);
    } else if (cfgHashRaw) {
      if (!/^[0-9a-f]{64}$/.test(cfgHashRaw)) {
        throw new Error('config.json 的 panel.pass_hash 格式无效；拒绝以无认证模式启动');
      }
      hash = cfgHashRaw;
    }
    this.enabled = /^[0-9a-f]{64}$/.test(hash);
    this.hash = this.enabled ? hash : '';
    this.showHint = process.env.TA_PANEL_HINT === '1';
    this._cookieKey = crypto.createHash('sha256').update('ta-panel-cookie-v1:' + (this.hash || 'none')).digest();
    this._fails = new Map(); // ip -> [timestamps]
  }

  _ip(req) {
    // 仅取直连 socket 地址；信任反代头需显式配置，避免伪造 XFF 绕过限流
    return String((req && req.socket && req.socket.remoteAddress) || 'unknown');
  }

  _recentFails(ip) {
    const now = Date.now();
    const arr = (this._fails.get(ip) || []).filter((t) => now - t < FAIL_WINDOW_MS);
    this._fails.set(ip, arr);
    return arr;
  }

  _locked(ip) {
    const arr = this._recentFails(ip);
    return arr.length >= FAIL_LIMIT;
  }

  _lockText(ip) {
    const arr = this._recentFails(ip);
    const wait = Math.ceil((FAIL_WINDOW_MS - (Date.now() - arr[0])) / 60000);
    return `尝试次数过多，约 ${Math.max(wait, 1)} 分钟后再试`;
  }

  _fail(ip) {
    const arr = this._recentFails(ip);
    arr.push(Date.now());
    this._fails.set(ip, arr);
  }

  _clearFails(ip) { this._fails.delete(ip); }

  // 登录表单：verifyLogin(user, password, ip)
  verifyLogin(user, password, ip) {
    if (!this.enabled) return { ok: true };
    const key = ip || 'unknown';
    if (this._locked(key)) return { ok: false, error: this._lockText(key) };
    const pair = String(user || '') + ':' + String(password || '');
    let ok = false;
    if (pair.length <= 256) ok = safeEq(sha256(pair), this.hash);
    if (ok) { this._clearFails(key); return { ok: true }; }
    this._fail(key);
    return { ok: false, error: '用户名或密码不对' };
  }

  // ---------- Cookie ----------
  issueCookie(req) {
    return this._cookie(req, Date.now() + COOKIE_TTL_MS, Math.floor(COOKIE_TTL_MS / 1000));
  }
  clearCookie(req) {
    return this._cookie(req, 0, 0);
  }
  _cookie(req, exp, maxAge) {
    const parts = [
      `${COOKIE_NAME}=${exp}.${hmacHex(this._cookieKey, String(exp))}`,
      'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${maxAge}`,
    ];
    const fwd = String((req.headers && req.headers['x-forwarded-proto']) || '').toLowerCase();
    if (fwd === 'https' || (req.socket && req.socket.encrypted)) parts.push('Secure');
    return parts.join('; ');
  }
  _verifyCookie(req) {
    const raw = String(req.headers.cookie || '');
    const m = new RegExp(COOKIE_NAME + '=([0-9]+)\\.([0-9a-f]{64})').exec(raw);
    if (!m) return false;
    const exp = m[1];
    if (Date.now() > Number(exp)) return false;
    return safeEq(m[2], hmacHex(this._cookieKey, exp));
  }

  // ---------- 请求门禁 ----------
  check(req, res) {
    if (!this.enabled) return true;
    const ip = this._ip(req);
    if (this._locked(ip)) {
      res.writeHead(429, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      res.end(JSON.stringify({ ok: false, error: this._lockText(ip) }));
      return false;
    }
    if (this._verifyBasic(req) || this._verifyCookie(req)) {
      this._clearFails(ip);
      return true;
    }
    // 仅当确实提交了凭据才计失败，避免正常未登录浏览也被计数
    if (req.headers.authorization || req.headers.cookie) this._fail(ip);
    const accept = String(req.headers.accept || '');
    const wantsHtml = /text\/html/.test(accept) || /application\/xhtml/.test(accept);
    const isPage = (req.method === 'GET' || req.method === 'HEAD') && !/api\//.test(req.url) && wantsHtml;
    if (isPage) {
      res.writeHead(302, {
        'cache-control': 'no-store',
        location: '/login' + (this.showHint ? `?hint=1&user=${encodeURIComponent(this.user)}` : ''),
      });
      res.end();
    } else {
      res.writeHead(401, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      res.end(JSON.stringify({ ok: false, error: 'unauthorized' }));
    }
    return false;
  }

  _verifyBasic(req) {
    const m = /^Basic ([A-Za-z0-9+/=]+)$/.exec(String(req.headers.authorization || ''));
    if (!m) return false;
    let pair = '';
    try { pair = Buffer.from(m[1], 'base64').toString('utf8'); } catch { return false; }
    if (!pair || pair.length > 256) return false;
    return safeEq(sha256(pair), this.hash);
  }
}

module.exports = PanelAuth;

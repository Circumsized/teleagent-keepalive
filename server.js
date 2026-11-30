// 电信云电脑保活（teleagent-keepalive-plus）— 多账号会话保活 + 每日积分 + 电源管理 + API 反代 + 机器状态
// 面向 TeleAgent 平台（agent.teleai.com.cn）。
//
// 评审加固点：
//   - 配置损坏绝不静默覆盖（先备份再拒绝启动）；配置文件 0600、数据目录 0700
//   - 非回环监听且未配置面板密码 → 拒绝启动（fail-closed）；/v1 未配置 key 时仅回环可用
//   - 所有 JSON body 统一限额（413/400），不再把非法 JSON 当成空对象
//   - 账号级接口区分 404（账号不存在）与 400（无可用账号）；未知 acc 不再落到默认账号
//   - 登录已有账号必须身份匹配（禁止 A 记录装 B 的 token）
//   - 顶层异常日志 + uncaught/unhandledRejection 最后防线
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');

const Log = require('./lib/log');
const Notifier = require('./lib/notify');
const PanelAuth = require('./lib/panelauth');
const SysMon = require('./lib/sysmon');
const { AccountManager, deepMerge, maskAccount } = require('./lib/accounts');
const { Proxy, isLoopbackAddr, intOr } = require('./lib/proxy');
const Desktop = require('./lib/desktop');

const ROOT = __dirname;
const DATA_DIR = process.env.TA_DATA_DIR || path.join(ROOT, 'data');
const PORT = intOr(process.env.PORT, 8590, 1);

fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
try { fs.chmodSync(DATA_DIR, 0o700); } catch {}

const log = new Log(DATA_DIR);
const CFG_PATH = path.join(DATA_DIR, 'config.json');
const offline = process.env.TA_OFFLINE === '1';

// ---------- 配置 ----------
function loadConfig() {
  const def = {
    port: PORT,
    api_base: 'https://agent.teleai.com.cn/superCowork/sapi',
    accounts: [],
    keepalive: { enabled: true, mode: 'ticket', refreshSec: 300 },
    points: { claim_time: '08:05', catchup_on_start: true, poll_minutes: 10 },
    power: { restart_plan: { enabled: false, mode: 'daily', time: '04:30', weekday: 0 } },
    stagger_sec: 15,
    notify: { enabled: false, wecomWebhook: '', cooldownMin: 30 },
    proxy: {
      enabled: true,
      key: '',
      maxConcurrent: 1,
      minIntervalMs: 300,
      maxQueue: 64,
      bodyLimitMB: 20,
      maxDurationMs: 15 * 60 * 1000,
      appVersion: '2.5.0',
      channelKey: '',
      mediaEnabled: true,
      visionSwitch: true,
      imageDefaults: true,
      autoRefreshDesktop: true,
      models: undefined,
    },
  };
  let raw = null;
  try {
    raw = fs.readFileSync(CFG_PATH, 'utf8');
  } catch (e) {
    if (e.code !== 'ENOENT') {
      log.error('Config', `读取配置失败（${e.message}），拒绝启动以免覆盖现有配置`);
      throw e;
    }
  }
  if (raw === null) {
    // 首次运行：原子创建（wx 防并发覆盖），0600
    const merged = deepMerge(def, {});
    merged._file = CFG_PATH;
    try {
      fs.writeFileSync(CFG_PATH, JSON.stringify(merged, null, 2), { flag: 'wx', mode: 0o600 });
      return merged;
    } catch (e) {
      if (e.code === 'EEXIST') return loadConfig(); // 并发创建：回读已存在文件，走正常校验
      log.error('Config', `初始配置写入失败：${e.message}`);
      throw e;
    }
  }
  let cur;
  try {
    cur = JSON.parse(raw);
  } catch (e) {
    // 损坏：备份原文件，拒绝启动（绝不覆盖）
    const bak = CFG_PATH + '.corrupt.' + Date.now();
    try { fs.copyFileSync(CFG_PATH, bak); } catch {}
    log.error('Config', `config.json 解析失败（${e.message}），已备份到 ${path.basename(bak)}；请修复后重启（不会覆盖原文件）`);
    throw e;
  }
  const merged = deepMerge(def, cur);
  merged._file = CFG_PATH;
  merged._offline = offline;
  try { fs.chmodSync(CFG_PATH, 0o600); } catch {}
  return merged;
}

const config = loadConfig();
const notifier = new Notifier(config, log);
const panelAuth = new PanelAuth(config, log); // 凭据配置无效时抛错（fail-closed）
const sysmon = new SysMon();

const manager = new AccountManager({ cfg: config, cfgPath: CFG_PATH, dataDir: DATA_DIR, log, notifier, offline });
manager.build();
manager.initAll();
const proxy = new Proxy({ manager, cfg: config, log, offline });
manager.onCtxDrop.push((id) => proxy.dropAccount(id));

// 签名模式 401 时：尝试从桌面客户端重新导入 token（异步 DPAPI；冷却 30s；撤销代数保护）
proxy.onDesktopRefresh = async (ctx) => {
  const rec = ctx.rec;
  const g = ctx.desktopRefresh || (ctx.desktopRefresh = { running: false, lastAt: 0 });
  if (g.running) return null;
  if (Date.now() - g.lastAt < 30000) return null;
  g.running = true;
  const epoch = ctx.proxyEpoch || 0;
  try {
    const d = await Desktop.importDesktopToken({
      dir: rec.proxy.desktopDir || undefined,
      accountDir: rec.proxy.desktopAccount || undefined,
      cachePath: path.join(DATA_DIR, '.desktop-key'),
      allowKeyCache: process.env.TA_DESKTOP_KEY_CACHE === '1',
    });
    if ((ctx.proxyEpoch || 0) !== epoch) {
      log.warn('Proxy', `[${ctx.auth.name}] 凭据已撤销，放弃回写桌面 token`);
      return null;
    }
    const changed = d.token !== rec.proxy.desktopToken
      || (d.installId && d.installId !== rec.proxy.installId)
      || (d.deviceId && d.deviceId !== rec.proxy.deviceId)
      || d.dataDir !== rec.proxy.desktopDir
      || d.account !== rec.proxy.desktopAccount;
    rec.proxy.desktopToken = d.token;
    if (d.installId) rec.proxy.installId = d.installId;
    if (d.deviceId) rec.proxy.deviceId = d.deviceId;
    rec.proxy.desktopDir = d.dataDir;
    rec.proxy.desktopAccount = d.account;
    if (changed) manager.saveConfig();
    log.info('Proxy', changed
      ? `[${ctx.auth.name}] 已从桌面客户端刷新 token（tenant ${String(d.tenant || '').slice(0, 4)}***）`
      : `[${ctx.auth.name}] 桌面 token 未变化（跳过写盘）`);
    return d.token;
  } finally {
    g.running = false;
    g.lastAt = Date.now();
  }
};

// ---------- 启动期 fail-closed 检查 ----------
const HOST = process.env.TA_HOST || '127.0.0.1';
function isLoopbackHost(h) {
  const s = String(h || '').toLowerCase();
  return s === '127.0.0.1' || s === 'localhost' || s === '::1' || s === '[::1]';
}

// 桌面导入目录白名单：只允许「默认客户端目录 / TA_DESKTOP_DIR」的子路径；拒绝 UNC 与相对路径
function desktopDirAllowed(dir) {
  const raw = String(dir || '');
  if (!raw || !path.isAbsolute(raw)) return false;
  if (/^[\\/]{2}/.test(raw)) return false; // UNC / 设备路径
  let real;
  try { real = path.resolve(raw).toLowerCase(); } catch { return false; }
  const roots = [process.env.TA_DESKTOP_DIR, ...Desktop.defaultDirs()]
    .filter(Boolean)
    .map((d) => { try { return path.resolve(d).toLowerCase(); } catch { return ''; } })
    .filter(Boolean);
  return roots.some((r) => real === r || real.startsWith(r + path.sep));
}

// 桌面导入限频（单进程）：防远程已认证用户反复触发同步 DPAPI/目录扫描
let desktopImportGate = { busy: false, lastAt: 0 };
if (!isLoopbackHost(HOST) && !panelAuth.enabled && process.env.TA_ALLOW_INSECURE !== '1') {
  log.error('System', `拒绝启动：TA_HOST=${HOST} 监听非回环地址但未配置面板密码（TA_PANEL_PASSWORD / TA_PANEL_PASSWORD_HASH）。如确需无认证暴露内网，请显式设置 TA_ALLOW_INSECURE=1`);
  process.exit(1);
}

// ---------- 状态聚合 ----------
function proxyInfo() {
  const p = config.proxy || {};
  return {
    enabled: proxy.enabled,
    key_set: !!manager.proxyKey(),
    per_account_keys: manager.proxyActiveCtxs().filter((c) => String(c.rec.proxy.apiKey || '').trim()).length,
    base: 'http://<host>:' + PORT + '/v1',
    max_concurrent: intOr(p.maxConcurrent, 1, 1),
    min_interval_ms: intOr(p.minIntervalMs, 300, 0),
    max_queue: intOr(p.maxQueue, 64, 1),
    media_enabled: p.mediaEnabled !== false,
    vision_switch: p.visionSwitch !== false,
    image_defaults: p.imageDefaults !== false,
    auto_refresh_desktop: p.autoRefreshDesktop !== false,
  };
}

function statusFor(ctx) {
  return {
    time: new Date().toISOString(),
    ...manager.fullStatus(ctx),
    accounts: manager.accountsSummary(),
    system: sysmon.snapshot(),
    proxy: proxyInfo(),
  };
}

// ---------- HTTP 基础 ----------
function isJsonRequest(req) {
  return /application\/json/i.test(String(req.headers['content-type'] || ''));
}
async function readJson(req, limit = 1 * 1024 * 1024) {
  let body = '';
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > limit) throw Object.assign(new Error(`请求体超过上限（${Math.round(limit / 1024)}KB）`), { status: 413 });
    body += c;
  }
  try {
    return JSON.parse(body || '{}');
  } catch {
    throw Object.assign(new Error('请求体不是合法 JSON'), { status: 400 });
  }
}
function json(res, obj, code = 200) {
  if (res.headersSent) return;
  res.writeHead(code, { 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}

// ---------- 请求处理 ----------
async function handle(req, res) {
  const url = new URL(req.url, 'http://x');

  // API 反代优先接管：/v1/* 使用独立 API key 鉴权，不走面板会话
  if (proxy.handles(url.pathname)) {
    return proxy.handle(req, res, url);
  }

  // 登录页本身不走鉴权
  if (req.method === 'GET' && (url.pathname === '/login' || url.pathname === '/login.html')) {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
    res.end(fs.readFileSync(path.join(ROOT, 'public', 'login.html')));
    return;
  }
  // 面板登录（body 限额 64KB）
  if (req.method === 'POST' && url.pathname === '/api/panel/login') {
    const b = await readJson(req, 64 * 1024);
    const r = panelAuth.verifyLogin(b.user, b.password, req.socket && req.socket.remoteAddress);
    if (!r.ok) {
      log.warn('PanelAuth', `面板登录失败：${r.error}`);
      return json(res, { ok: false, error: r.error }, 401);
    }
    res.setHeader('set-cookie', panelAuth.issueCookie(req));
    log.info('PanelAuth', '面板登录成功（会话 Cookie 已签发，7 天有效）');
    return json(res, { ok: true });
  }
  if (req.method === 'POST' && url.pathname === '/api/panel/logout') {
    res.setHeader('set-cookie', panelAuth.clearCookie(req));
    return json(res, { ok: true });
  }
  // 面板鉴权门禁
  if (!panelAuth.check(req, res)) return;

  if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(fs.readFileSync(path.join(ROOT, 'public', 'index.html')));
    return;
  }
  if (req.method === 'GET' && url.pathname === '/api/status') {
    const accId = url.searchParams.get('acc');
    if (accId) {
      const ctx = manager.getCtx(accId);
      if (!ctx) return json(res, { error: 'account_not_found', accounts: manager.accountsSummary() }, 404);
      return json(res, statusFor(ctx));
    }
    const ctx = manager.getCtxDefault();
    if (!ctx) {
      return json(res, {
        time: new Date().toISOString(), empty: true,
        accounts: manager.accountsSummary(), system: sysmon.snapshot(), proxy: proxyInfo(),
      });
    }
    return json(res, statusFor(ctx));
  }
  if (req.method === 'GET' && url.pathname === '/api/logs') {
    return json(res, log.tail(200));
  }

  // ---------- 多账号 ----------
  if (req.method === 'GET' && url.pathname === '/api/accounts') {
    return json(res, { ok: true, accounts: manager.accountsSummary(), proxy: proxyInfo() });
  }
  if (req.method === 'POST' && url.pathname === '/api/accounts') {
    if (offline) return json(res, { ok: false, error: '离线自检模式：禁止新增账号' }, 503);
    const b = await readJson(req, 64 * 1024);
    try {
      const r = await manager.addAccount(b);
      return json(res, r, r.ok ? 200 : 400);
    } catch (e) {
      return json(res, { ok: false, error: e.message }, e.status || 400);
    }
  }
  if (req.method === 'POST' && url.pathname === '/api/accounts/update') {
    const b = await readJson(req, 64 * 1024);
    if (typeof b.id !== 'string' || !b.id) return json(res, { ok: false, error: '缺少账号 id' }, 400);
    try {
      return json(res, manager.updateAccount(b.id, b.patch || {}));
    } catch (e) {
      return json(res, { ok: false, error: e.message }, e.status || 400);
    }
  }
  if (req.method === 'POST' && url.pathname === '/api/accounts/remove') {
    const b = await readJson(req, 64 * 1024);
    if (typeof b.id !== 'string' || !b.id) return json(res, { ok: false, error: '缺少账号 id' }, 400);
    try {
      return json(res, manager.removeAccount(b.id));
    } catch (e) {
      return json(res, { ok: false, error: e.message }, e.status || 400);
    }
  }

  // 从桌面客户端导入 token（DPAPI，Windows）：写入该账号的签名模式凭据
  if (req.method === 'POST' && url.pathname === '/api/proxy/import-desktop') {
    if (offline) return json(res, { ok: false, error: '离线自检模式：禁止导入桌面 Token' }, 503);
    const b = await readJson(req, 64 * 1024);
    if (typeof b.id !== 'string' || !b.id) return json(res, { ok: false, error: '缺少账号 id' }, 400);
    const rec = manager.getRecord(b.id);
    if (!rec) return json(res, { ok: false, error: '账号不存在' }, 404);
    const wantDir = b.dir ? String(b.dir) : (rec.proxy.desktopDir || '');
    if (wantDir && !desktopDirAllowed(wantDir)) {
      return json(res, { ok: false, error: '目录不在允许范围内（仅支持默认客户端目录或 TA_DESKTOP_DIR 子路径）' }, 400);
    }
    if (desktopImportGate.busy) return json(res, { ok: false, error: '导入进行中，请稍候' }, 409);
    if (Date.now() - desktopImportGate.lastAt < 2000) return json(res, { ok: false, error: '操作过于频繁，请 2 秒后再试' }, 429);
    desktopImportGate.busy = true;
    try {
      const d = await Desktop.importDesktopToken({
        dir: wantDir || undefined,
        accountDir: b.accountDir ? String(b.accountDir) : (rec.proxy.desktopAccount || undefined),
        cachePath: path.join(DATA_DIR, '.desktop-key'),
        allowKeyCache: process.env.TA_DESKTOP_KEY_CACHE === '1',
      });
      rec.proxy.desktopToken = d.token;
      if (d.installId) rec.proxy.installId = d.installId;
      if (d.deviceId) rec.proxy.deviceId = d.deviceId;
      rec.proxy.desktopDir = d.dataDir;       // 持久化来源，自动刷新沿用
      rec.proxy.desktopAccount = d.account;
      manager.saveConfig();
      log.info('Proxy', `[${rec.name}] 已导入桌面 token（tenant ${String(d.tenant || '').slice(0, 4)}***，来源账号 ${Desktop.maskAccount(d.account)}）`);
      return json(res, {
        ok: true,
        tenant: String(d.tenant || '').slice(0, 4) + '***',
        source_account: Desktop.maskAccount(d.account),
        exp_text: d.expAt ? new Date(d.expAt * 1000).toLocaleString('zh-CN') : null,
        has_install_id: !!d.installId,
      });
    } catch (e) {
      return json(res, { ok: false, error: e.message }, 400);
    } finally {
      desktopImportGate.busy = false;
      desktopImportGate.lastAt = Date.now();
    }
  }

  // ---------- 账号级动作（?acc=<id>，缺省第一个启用账号） ----------
  const ctx = manager.getCtx(url.searchParams.get('acc'));
  const needCtx = () => {
    if (!ctx) throw Object.assign(new Error('没有可用账号，请先在「多账号」页添加'), { status: 400 });
    return ctx;
  };

  if (req.method === 'POST' && url.pathname === '/api/points/refresh') {
    return json(res, await needCtx().api.refreshPoints());
  }
  if (req.method === 'POST' && url.pathname === '/api/points/claim') {
    return json(res, await needCtx().scheduler.triggerClaim('manual'));
  }
  if (req.method === 'POST' && url.pathname === '/api/keepalive/toggle') {
    const r = needCtx().ka.toggle();
    try { manager.saveConfig(); } catch (e) { log.error('Config', `保活开关落盘失败: ${e.message}`); }
    return json(res, r);
  }
  if (req.method === 'POST' && url.pathname === '/api/keepalive/reconnect') {
    return json(res, await needCtx().ka.reconnect());
  }
  if (req.method === 'POST' && url.pathname === '/api/desktop/open') {
    try {
      const u = await needCtx().ka.freshConnectUrl();
      return json(res, { ok: true, url: u });
    } catch (e) {
      return json(res, { ok: false, error: e.message }, e.status || 500);
    }
  }
  if (req.method === 'POST' && url.pathname === '/api/power/platform-restart') {
    const c = needCtx();
    if (!c.auth.status().ok) return json(res, { ok: false, error: '未登录，无法调用平台接口' }, 400);
    try { return json(res, await c.ka.platformRestart()); } catch (e) { return json(res, { ok: false, error: e.message }, e.status || 500); }
  }
  if (req.method === 'POST' && url.pathname === '/api/power/platform-rebuild') {
    if (String(url.searchParams.get('confirm') || '') !== 'RESET') {
      return json(res, { ok: false, error: '缺少确认参数（confirm=RESET）' }, 400);
    }
    const c = needCtx();
    if (!c.auth.status().ok) return json(res, { ok: false, error: '未登录，无法调用平台接口' }, 400);
    try { return json(res, await c.ka.platformRebuild()); } catch (e) { return json(res, { ok: false, error: e.message }, e.status || 500); }
  }
  if (req.method === 'POST' && url.pathname === '/api/power/platform-cancel') {
    const c = needCtx();
    if (!c.auth.status().ok) return json(res, { ok: false, error: '未登录，无法调用平台接口' }, 400);
    try { return json(res, await c.ka.platformCancel()); } catch (e) { return json(res, { ok: false, error: e.message }, e.status || 500); }
  }
  if (req.method === 'GET' && url.pathname === '/api/platform/service-status') {
    const c = needCtx();
    if (!c.auth.status().ok) return json(res, { ok: false, error: '未登录，无法调用平台接口' }, 400);
    try { return json(res, await c.ka.pollServiceStatus()); } catch (e) { return json(res, { ok: false, error: e.message }, e.status || 500); }
  }

  // ---------- 账号登录（对选中账号登录；身份必须匹配记录，防止串号） ----------
  if (req.method === 'POST' && url.pathname === '/api/auth/login') {
    if (offline) return json(res, { ok: false, error: '离线自检模式：禁止登录/新增账号' }, 503);
    const b = await readJson(req, 64 * 1024);
    const account = String(b.account || '').trim();
    const password = String(b.password || '');
    if (!account || !password) return json(res, { ok: false, error: '账号和密码都要填' }, 400);
    try {
      if (!ctx) {
        const r = await manager.addAccount({ account, password, remember: b.remember, name: b.name });
        return json(res, r, r.ok ? 200 : 400);
      }
      const bound = String(ctx.rec.boundAccount || ctx.rec.account || '').trim();
      if (bound && bound.toLowerCase() !== account.toLowerCase()) {
        return json(res, {
          ok: false,
          error: `当前账号记录已绑定 ${maskAccount(bound)}；登录其他账号请到「多账号」页新增`,
        }, 400);
      }
      const r = await ctx.auth.loginAndStore(account, password, { remember: b.remember !== false });
      return json(res, r);
    } catch (e) {
      log.error('Login', `登录失败（${String(account).slice(0, 3)}***）：${e.message}`);
      return json(res, { ok: false, error: e.message }, 400);
    }
  }
  if (req.method === 'POST' && url.pathname === '/api/auth/relogin') {
    try { return json(res, await needCtx().auth.reloginSaved()); } catch (e) { return json(res, { ok: false, error: e.message }, e.status || 400); }
  }
  if (req.method === 'POST' && url.pathname === '/api/auth/logout') {
    return json(res, await needCtx().auth.clearLogin());
  }

  // ---------- 通知配置 / 测试（全局） ----------
  if (req.method === 'POST' && url.pathname === '/api/notify') {
    const patch = await readJson(req, 64 * 1024);
    config.notify = deepMerge(config.notify || {}, patch);
    try { manager.saveConfig(); } catch (e) { return json(res, { ok: false, error: `保存失败：${e.message}` }, 500); }
    notifier.reset();
    return json(res, { ok: true, notify: { enabled: config.notify.enabled, has_webhook: !!config.notify.wecomWebhook } });
  }
  if (req.method === 'POST' && url.pathname === '/api/notify/test') {
    const r = await notifier.send('测试通知', `来自多账号保活面板\n时间：${new Date().toLocaleString('zh-CN')}`);
    return json(res, r.ok ? { ok: true } : { ok: false, error: r.error || '未配置 webhook' }, r.ok ? 200 : 400);
  }

  // ---------- 配置（账号级白名单 + 全局代理开关） ----------
  if (req.method === 'POST' && url.pathname === '/api/config') {
    const patch = await readJson(req, 64 * 1024);
    try {
      if (patch.proxyGlobal && typeof patch.proxyGlobal === 'object') {
        const p = config.proxy || {};
        if (typeof patch.proxyGlobal.enabled === 'boolean') p.enabled = patch.proxyGlobal.enabled;
        if (patch.proxyGlobal.key != null) p.key = String(patch.proxyGlobal.key).trim();
        if (patch.proxyGlobal.maxConcurrent != null) p.maxConcurrent = intOr(patch.proxyGlobal.maxConcurrent, 1, 1);
        if (patch.proxyGlobal.minIntervalMs != null) p.minIntervalMs = intOr(patch.proxyGlobal.minIntervalMs, 300, 0);
        if (patch.proxyGlobal.maxQueue != null) p.maxQueue = intOr(patch.proxyGlobal.maxQueue, 64, 1);
        if (typeof patch.proxyGlobal.mediaEnabled === 'boolean') p.mediaEnabled = patch.proxyGlobal.mediaEnabled;
        if (typeof patch.proxyGlobal.visionSwitch === 'boolean') p.visionSwitch = patch.proxyGlobal.visionSwitch;
        if (typeof patch.proxyGlobal.imageDefaults === 'boolean') p.imageDefaults = patch.proxyGlobal.imageDefaults;
        if (typeof patch.proxyGlobal.autoRefreshDesktop === 'boolean') p.autoRefreshDesktop = patch.proxyGlobal.autoRefreshDesktop;
        config.proxy = p;
        manager.saveConfig();
        proxy.reconfigure(); // 运行时立即生效
        log.info('Proxy', `全局配置已更新：${proxy.enabled ? '启用' : '停用'}，并发 ${p.maxConcurrent}，间隔 ${p.minIntervalMs}ms，队列 ${p.maxQueue}`);
      }
      if (patch.notify && typeof patch.notify === 'object') {
        config.notify = deepMerge(config.notify || {}, patch.notify);
        manager.saveConfig();
      }
      if (ctx && (patch.keepalive || patch.points || patch.power || patch.auth || patch.name || patch.proxy || patch.proactiveRefreshHours != null)) {
        manager.updateAccount(ctx.rec.id, patch);
      }
    } catch (e) {
      return json(res, { ok: false, error: e.message }, e.status || 500);
    }
    return json(res, { ok: true, account: ctx ? manager._summaryOf(ctx.rec, ctx) : null });
  }

  json(res, { error: 'not_found' }, 404);
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((e) => {
    const status = e.status || 500;
    log.error('HTTP', `${req.method} ${req.url} → ${status}: ${e.message}${status >= 500 && e.stack ? '\n' + e.stack.split('\n').slice(0, 4).join('\n') : ''}`);
    if (!res.headersSent) json(res, { error: String(e.message || e) }, status);
    else try { res.destroy(); } catch {}
  });
});
server.requestTimeout = 5 * 60 * 1000;
server.headersTimeout = 60 * 1000;

// ---------- 启动 ----------
server.listen(PORT, HOST, () => {
  const shown = HOST === '0.0.0.0' ? '0.0.0.0（已监听全部网卡）' : HOST;
  log.info('System', `TeleAgent 多账号保活面板已就绪: http://${shown}:${PORT}`);
  if (panelAuth.enabled) log.info('System', `面板登录保护已开启（用户 ${panelAuth.user}）`);
  else log.warn('System', '面板登录保护未开启——仅建议本机 127.0.0.1 使用（非回环监听会被拒绝启动）');
  log.info('Accounts', `已加载 ${manager.getAll().length} 个账号${manager.getAll().length ? '' : '（可在面板「多账号」页添加）'}`);
  if (proxy.enabled) {
    const pi = proxyInfo();
    log.info('Proxy', `API 反代已启用：POST http://${shown}:${PORT}/v1/chat/completions（${pi.key_set ? '全局密钥已设置' : pi.per_account_keys ? pi.per_account_keys + ' 个账号密钥' : '未配置密钥：仅回环地址可用'}）`);
    if (!pi.key_set && !pi.per_account_keys) log.warn('Proxy', '反代未配置任何 API key：仅允许本机回环地址调用（非回环请求会被 401 拒绝）');
  }
});

// ---------- 最后防线 ----------
process.on('uncaughtException', (e) => {
  try { log.error('Process', `uncaughtException: ${e && e.stack || e}`); } catch {}
  process.exit(1);
});
process.on('unhandledRejection', (e) => {
  try { log.error('Process', `unhandledRejection: ${e && (e.stack || e.message) || e}`); } catch {}
  process.exit(1);
});
function shutdown() {
  try {
    for (const c of manager.getAll()) { c.ka.stop(true); c.auth.stop(); c.scheduler.stop(); c.power.stop(); }
  } catch {}
  process.exit(0);
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

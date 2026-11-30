// 多账号管理器：账号配置（v1 → v2 迁移）、每账号模块编排、错峰启动、状态聚合、代理密钥路由
//
// 评审加固点：
//   - 默认配置深拷贝隔离（避免 DEFAULT 嵌套对象被多账号共享污染）
//   - 启动时对全部账号做 normalize/校验（坏账号隔离，不拖垮整个服务）
//   - 「账号记录」与「运行上下文」分离：禁用账号仍可管理、可重新启用
//   - 配置/状态原子写入（临时文件 + rename + fsync）+ 0600；损坏文件先备份再处理
//   - TA_PROXY_KEY / TA_PROXY_ENABLED 环境覆盖仅运行时生效，绝不落盘
//   - 迁移带版本标记，删除迁移账号后不会复活
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const Login = require('./login');
const Auth = require('./auth');
const Api = require('./api');
const KeepAlive = require('./keepalive');
const Scheduler = require('./scheduler');
const Power = require('./power');
const { intOr } = require('./proxy');

const MIGRATION_VERSION = 2;
const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const RESERVED_IDS = new Set(['__proto__', 'constructor', 'prototype']);

function defaultAccount() {
  return {
    enabled: true,
    autoRelogin: true,
    reloginDays: 7,
    proactiveRefreshHours: 0, // 不透明令牌主动重刷间隔（0=关闭，仅 401 触发）
    keepalive: { enabled: true, mode: 'ticket', refreshSec: 300 },
    points: { claim_time: '08:05', catchup_on_start: true, poll_minutes: 10 },
    power: { restart_plan: { enabled: false, mode: 'daily', time: '04:30', weekday: 0 } },
    proxy: { enabled: true, apiKey: '', mode: 'auto', desktopToken: '', installId: '', deviceId: '', desktopDir: '', desktopAccount: '' },
  };
}

function deepClone(v) { return JSON.parse(JSON.stringify(v)); }

function deepMerge(a, b) {
  const out = Array.isArray(a) ? [...a] : { ...a };
  if (!b || typeof b !== 'object') return out;
  for (const k of Object.keys(b)) {
    if (b[k] && typeof b[k] === 'object' && !Array.isArray(b[k]) && a[k] && typeof a[k] === 'object' && !Array.isArray(a[k])) {
      out[k] = deepMerge(a[k], b[k]);
    } else if (b[k] !== undefined) {
      out[k] = b[k];
    }
  }
  return out;
}

function genId(acc) {
  const raw = String(acc || 'acc').toLowerCase();
  const slug = raw.replace(/[^0-9a-z]/g, '').slice(0, 12) || 'acc';
  const h = crypto.createHash('sha1').update(raw + '|' + Date.now() + '|' + Math.random()).digest('hex').slice(0, 4);
  return `a_${slug}_${h}`;
}

function maskAccount(acc) {
  if (!acc) return '';
  if (/^\d{11}$/.test(acc)) return acc.slice(0, 3) + '****' + acc.slice(7);
  return acc.length > 4 ? acc.slice(0, 2) + '***' + acc.slice(-1) : acc;
}

// 原子写 JSON：同目录唯一临时文件 → fsync → rename → 0600
function atomicWriteJson(fp, obj, mode) {
  const dir = path.dirname(fp);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = fp + '.tmp.' + process.pid + '.' + crypto.randomBytes(4).toString('hex');
  const data = JSON.stringify(obj, null, 2);
  const fd = fs.openSync(tmp, 'w', mode || 0o600);
  try {
    fs.writeSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, fp);
  try { fs.chmodSync(fp, mode || 0o600); } catch {}
}

class AccountManager {
  // opts: { cfg, cfgPath, dataDir, log, notifier, offline }
  constructor(opts) {
    this.cfg = opts.cfg;
    this.cfgPath = opts.cfgPath;
    this.dataDir = opts.dataDir;
    this.log = opts.log;
    this.notifier = opts.notifier;
    this.offline = !!opts.offline;
    this.noAutoStart = !!opts.noAutoStart; // CLI/测试：只绑定凭据，不自动启动保活/积分/轮询/计划/保鲜
    this.readOnly = !!opts.readOnly;       // CLI status：不迁移、不写配置
    this.cfg._offline = this.offline; // 供 Api 等模块读取；saveConfig 会剔除
    this.ctxs = new Map(); // id -> 运行上下文（仅启用账号）
    this.onCtxDrop = [];   // 账号上下文销毁回调（proxy 用来清理 Gate）
    this.staggerSec = intOr(this.cfg.stagger_sec, 15, 3);
    this.state = this._loadState();
    this._migrate();
    this._normalizeAll();
  }

  // ---------- 持久化 ----------
  saveConfig() {
    if (this.readOnly) throw new Error('只读模式禁止写入配置');
    const dump = { ...this.cfg };
    delete dump._file;
    delete dump._dataDir;
    delete dump._offline;
    atomicWriteJson(this.cfgPath, dump, 0o600); // 失败直接抛出，由调用方上报
  }

  _statePath() { return path.join(this.dataDir, 'state.json'); }

  _loadState() {
    const fp = this._statePath();
    try {
      const raw = fs.readFileSync(fp, 'utf8');
      const j = JSON.parse(raw);
      if (!j.accounts) j.accounts = {};
      return j;
    } catch (e) {
      if (e.code === 'ENOENT') return { version: 2, accounts: {} };
      // 损坏：备份原文件（绝不静默覆盖），再以空状态继续（领取记录可重建）
      try {
        const bak = fp + '.corrupt.' + Date.now();
        fs.copyFileSync(fp, bak);
        this.log.error('Accounts', `state.json 解析失败（${e.message}），已备份到 ${path.basename(bak)}`);
      } catch {}
      return { version: 2, accounts: {} };
    }
  }

  saveState() {
    try {
      atomicWriteJson(this._statePath(), this.state, 0o600);
      return true;
    } catch (e) {
      this.log.error('Accounts', `状态落盘失败: ${e.message}`);
      return false;
    }
  }

  stateOf(id) {
    if (RESERVED_IDS.has(id)) throw new Error('非法账号 id');
    if (!Object.prototype.hasOwnProperty.call(this.state.accounts, id)) {
      // 用 defineProperty 避免 __proto__ 等特殊键触发原型写入
      Object.defineProperty(this.state.accounts, id, { value: {}, writable: true, enumerable: true, configurable: true });
    }
    return this.state.accounts[id];
  }

  // ---------- v1 → v2 迁移（带版本标记，删除后不复活） ----------
  _migrate() {
    if (this.readOnly) {
      if (this.cfg.auth && this.cfg.auth.account && (!this.cfg.accounts || !this.cfg.accounts.length)) {
        this.log.warn('Accounts', '只读模式：检测到 v1 配置但跳过迁移（status 不会修改配置）');
      }
      return;
    }
    const old = this.cfg.auth || {};
    const already = this.cfg.migration_version === MIGRATION_VERSION || this.cfg.migrated_v2 === true;
    if (!already && (!this.cfg.accounts || !this.cfg.accounts.length) && old.account) {
      const rec = this._normalizeRec({
        id: 'default',
        name: maskAccount(old.account) || '主账号',
        account: old.account,
        passwordEnc: old.passwordEnc || '',
        autoRelogin: old.autoRelogin !== false,
        reloginDays: old.reloginDays || 7,
        keepalive: this.cfg.keepalive || undefined,
        points: this.cfg.points || undefined,
        power: this.cfg.power || undefined,
      });
      this.cfg.accounts = [rec];
      // 旧 JWT：复制到 data/accounts/default/jwt.txt（失败时不提交迁移，避免账号 stranded）
      const oldJwt = this.cfg.token_file || path.join(this.dataDir, 'jwt.txt');
      const newDir = path.join(this.dataDir, 'accounts', rec.id);
      let jwtMigrated = false;
      try {
        if (fs.existsSync(oldJwt)) {
          fs.mkdirSync(newDir, { recursive: true });
          const dst = path.join(newDir, 'jwt.txt');
          fs.copyFileSync(oldJwt, dst);
          fs.chmodSync(dst, 0o600);
          jwtMigrated = true;
        } else {
          jwtMigrated = true; // 无旧 token 也算迁移完成
        }
      } catch (e) {
        this.log.error('Accounts', `旧 JWT 迁移失败（${e.message}），本次不提交 v2 迁移，请修复文件权限后重启`);
        this.cfg.accounts = [];
        return;
      }
      // 旧扁平 state → 默认账号桶
      const flatKeys = ['last_claim_date', 'last_result', 'claim_history', 'last_attempt_date', 'last_fail_at', 'last_restart_date'];
      const legacyState = {};
      for (const k of flatKeys) if (this.state[k] !== undefined) legacyState[k] = this.state[k];
      if (Object.keys(legacyState).length && !this.state.accounts.default) {
        this.state.accounts.default = legacyState;
        this.saveState();
      }
      this.cfg.migration_version = MIGRATION_VERSION;
      try {
        this.saveConfig();
      } catch (e) {
        this.log.error('Accounts', `迁移配置落盘失败: ${e.message}`);
        return;
      }
      this.log.info('Accounts', `已从 v1 单账号配置迁移：${rec.name}（id=${rec.id}${jwtMigrated ? '，JWT 已迁移' : ''}）`);
    } else if (!already) {
      this.cfg.migration_version = MIGRATION_VERSION;
      try { this.saveConfig(); } catch {}
    }
  }

  // ---------- schema 校验 / 归一化 ----------
  _normalizeRec(raw) {
    const rec = deepMerge(defaultAccount(), raw || {});
    if (!rec.id || !ID_RE.test(String(rec.id)) || RESERVED_IDS.has(String(rec.id))) {
      rec.id = genId(rec.account || rec.name);
    }
    if (!rec.name) rec.name = maskAccount(rec.account) || rec.id;
    rec.name = String(rec.name).slice(0, 64);
    rec.account = String(rec.account || '');
    rec.boundAccount = String(rec.boundAccount || ''); // 不可变绑定身份（登录后固定，清登录不清除）
    rec.passwordEnc = String(rec.passwordEnc || '');
    rec.enabled = rec.enabled !== false;
    rec.reloginDays = intOr(rec.reloginDays, 7, 1);
    rec.proactiveRefreshHours = Math.min(168, intOr(rec.proactiveRefreshHours, 0, 0));
    rec.keepalive.refreshSec = intOr(rec.keepalive && rec.keepalive.refreshSec, 300, 60);
    rec.points.poll_minutes = intOr(rec.points && rec.points.poll_minutes, 10, 2);
    if (!/^\d{2}:\d{2}$/.test(String(rec.points && rec.points.claim_time || ''))) rec.points.claim_time = '08:05';
    if (!rec.proxy || typeof rec.proxy !== 'object') rec.proxy = defaultAccount().proxy;
    rec.proxy = deepMerge(defaultAccount().proxy, rec.proxy);
    rec.proxy.mode = ['auto', 'cookie', 'signed'].includes(rec.proxy.mode) ? rec.proxy.mode : 'auto';
    for (const k of ['apiKey', 'desktopToken', 'installId', 'deviceId', 'desktopDir', 'desktopAccount']) rec.proxy[k] = String(rec.proxy[k] || '');
    return rec;
  }

  _normalizeAll() {
    if (!Array.isArray(this.cfg.accounts)) this.cfg.accounts = [];
    const seen = new Set();
    let changed = false;
    const out = [];
    for (const raw of this.cfg.accounts) {
      if (!raw || typeof raw !== 'object') { changed = true; continue; }
      let rec;
      try {
        rec = this._normalizeRec(raw);
      } catch (e) {
        this.log.error('Accounts', `账号配置无效，已跳过：${e.message}`);
        changed = true;
        continue;
      }
      if (seen.has(rec.id)) {
        const nid = genId(rec.account || rec.id);
        this.log.warn('Accounts', `账号 id 重复（${rec.id}），已改为 ${nid}`);
        rec.id = nid;
        changed = true;
      }
      seen.add(rec.id);
      if (JSON.stringify(rec) !== JSON.stringify(raw)) changed = true;
      out.push(rec);
    }
    this.cfg.accounts = out;
    if (changed && !this.readOnly) {
      try { this.saveConfig(); } catch (e) { this.log.error('Accounts', `归一化配置落盘失败: ${e.message}`); }
    }
  }

  // ---------- 构建与启动 ----------
  build() {
    for (const rec of this.cfg.accounts) {
      if (rec.enabled === false) continue;
      try {
        const ctx = this._makeCtx(rec);
        this.ctxs.set(rec.id, ctx);
      } catch (e) {
        // 隔离坏账号：记录并继续其他账号
        this.log.error('Accounts', `账号 [${rec.name}] 初始化失败（已跳过）：${e.message}`);
      }
    }
    if (!this.ctxs.size) {
      this.log.warn('Accounts', '没有可用账号（accounts 为空或全部禁用）：可在面板「多账号」页添加');
    }
    return [...this.ctxs.values()];
  }

  _makeCtx(rec) {
    const dir = path.join(this.dataDir, 'accounts', rec.id);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    // 每账号独立 Login（CookieJar 隔离）；密码密钥共享 data/.secret
    const login = new Login(dir, this.log, this.dataDir);
    const auth = new Auth({ account: rec, login, log: this.log, dataDir: dir, saveConfig: () => this.saveConfig(), autoTimers: !this.noAutoStart });
    const api = new Api(auth, rec, this.cfg, this.log);
    const ka = new KeepAlive(auth, rec, this.cfg, this.log, this.notifier, { offline: this.offline });
    const scheduler = new Scheduler({
      account: rec, authName: auth.name, log: this.log, api, notifier: this.notifier,
      state: this.stateOf(rec.id), saveState: () => this.saveState(),
    });
    const power = new Power({ account: rec, log: this.log, notifier: this.notifier, ka, saveConfig: () => this.saveConfig(), offline: this.offline, noAutoStart: this.noAutoStart });
    power.setBusyCheck(() => scheduler.running);
    const ctx = {
      rec, dir, login, auth, api, ka, scheduler, power,
      svcTimer: null, bootTimer: null, removed: false,
      proxyUsage: { requests: 0, errors: 0, lastAt: null },
      proxyEpoch: 0, // 凭据撤销代数：阻断在途桌面导入回写
      desktopRefresh: { running: false, lastAt: 0 },
    };
    this._wire(ctx);
    return ctx;
  }

  _wire(ctx) {
    const { auth, api, ka, scheduler } = ctx;
    auth.onToken((jwt) => {
      if (ctx.removed) return;
      this.log.info('Accounts', `[${auth.name}] 会话凭据已加载（有效期至 ${auth.expiryText()}），初始化各模块`);
      api.bindToken(jwt);
      ka.bindToken(jwt);
      if (this.offline) {
        this.log.warn('Accounts', `[${auth.name}] 离线自检模式：跳过平台连接`);
        return;
      }
      if (this.noAutoStart) return; // CLI/测试模式：不自动启动后台任务
      if (ctx.rec.keepalive && ctx.rec.keepalive.enabled !== false) ka.start(jwt);
      api.refreshPoints().catch(() => {});
      scheduler.start();
      ka.pollServiceStatus().catch(() => {});
      if (ctx.svcTimer) clearInterval(ctx.svcTimer);
      ctx.svcTimer = setInterval(() => ka.pollServiceStatus().catch(() => {}), 10 * 60 * 1000);
      ctx.svcTimer.unref();
    });
    // 凭据清除：级联停止所有使用该 token 的模块（评审 R04/CR-05）
    auth.onClear(() => {
      if (ctx.removed) return;
      try { ka.stop(true); } catch {}
      try { scheduler.stop(); } catch {}
      if (ctx.svcTimer) { clearInterval(ctx.svcTimer); ctx.svcTimer = null; }
      if (ctx.bootTimer) { clearTimeout(ctx.bootTimer); ctx.bootTimer = null; }
      api.bindToken(null);
      ka.bindToken(null);
      // 撤销桌面凭证 + 阻断在途导入回写 + 删除本地 DPAPI 密钥缓存
      ctx.proxyEpoch = (ctx.proxyEpoch || 0) + 1;
      if (ctx.rec.proxy && ctx.rec.proxy.desktopToken) ctx.rec.proxy.desktopToken = '';
      try { this.saveConfig(); } catch (e) { this.log.warn('Accounts', `[${auth.name}] 撤销凭据落盘失败: ${e.message}`); }
      try { fs.rmSync(path.join(this.dataDir, '.desktop-key'), { force: true }); } catch {}
      this.log.info('Accounts', `[${auth.name}] 凭据已清除：保活/积分/服务轮询已停止，桌面 Token 已撤销`);
    });
  }

  initAll() {
    this.ctxs.forEach((ctx, i) => {
      const delay = i * this.staggerSec * 1000;
      const run = () => {
        if (ctx.removed) return;
        if (i > 0) this.log.info('Accounts', `[${ctx.auth.name}] 错峰启动（${i * this.staggerSec}s 后）`);
        ctx.auth.init().catch((e) => this.log.error('Accounts', `[${ctx.auth.name}] 初始化失败: ${e.message}`));
      };
      if (delay) {
        ctx.bootTimer = setTimeout(run, delay);
        ctx.bootTimer.unref && ctx.bootTimer.unref();
      } else run();
    });
  }

  getAll() { return [...this.ctxs.values()]; }
  getCtx(id) { return id ? (this.ctxs.get(id) || null) : this.getCtxDefault(); }
  getCtxDefault() { return [...this.ctxs.values()].find((c) => c.rec.enabled !== false) || [...this.ctxs.values()][0] || null; }
  getRecord(id) { return (this.cfg.accounts || []).find((a) => a.id === id) || null; }

  _stopCtx(ctx, reason) {
    ctx.removed = true;
    const errs = [];
    if (ctx.bootTimer) clearTimeout(ctx.bootTimer);
    if (ctx.svcTimer) clearInterval(ctx.svcTimer);
    for (const [name, fn] of [
      ['keepalive', () => ctx.ka.stop(true)],
      ['auth', () => ctx.auth.stop()],
      ['scheduler', () => ctx.scheduler.stop()],
      ['power', () => ctx.power.stop()],
    ]) {
      try { fn(); } catch (e) { errs.push(`${name}: ${e.message}`); }
    }
    this.ctxs.delete(ctx.rec.id);
    for (const fn of this.onCtxDrop) { try { fn(ctx.rec.id); } catch {} }
    if (errs.length) this.log.warn('Accounts', `[${ctx.auth.name}] ${reason}时部分模块停止失败：${errs.join('；')}`);
  }

  // ---------- 账号增删改（面板） ----------
  async addAccount({ name, account, password, remember }) {
    if (this.offline) throw Object.assign(new Error('离线自检模式：禁止新增账号'), { status: 503 });
    account = String(account || '').trim();
    if (!account || !String(password || '').trim()) throw Object.assign(new Error('账号和密码都要填'), { status: 400 });
    if ((this.cfg.accounts || []).some((a) => String(a.account).toLowerCase() === account.toLowerCase())) {
      throw Object.assign(new Error('该账号已存在'), { status: 400 });
    }
    const rec = this._normalizeRec({
      id: genId(account),
      name: String(name || '').trim() || maskAccount(account),
      account,
      passwordEnc: '',
      enabled: true,
    });
    this.cfg.accounts.push(rec);
    try { this.saveConfig(); } catch (e) {
      this.cfg.accounts = this.cfg.accounts.filter((a) => a.id !== rec.id);
      throw Object.assign(new Error(`配置落盘失败，账号未添加：${e.message}`), { status: 500 });
    }
    const ctx = this._makeCtx(rec);
    this.ctxs.set(rec.id, ctx);
    await ctx.auth.init().catch((e) => this.log.warn('Accounts', `[${rec.name}] 初始化提示：${e.message}`));
    try {
      const r = await ctx.auth.loginAndStore(account, password, { remember: remember !== false });
      if (ctx.removed) return { ok: false, id: rec.id, error: '账号在登录过程中被移除' };
      this.log.info('Accounts', `[${rec.name}] 账号已添加并登录成功`);
      return { ok: true, id: rec.id, ...r };
    } catch (e) {
      this.log.error('Accounts', `[${rec.name}] 账号已添加但登录失败：${e.message}`);
      return { ok: false, id: rec.id, created: true, error: e.message, hint: '账号记录已保存，可在「账号与通知」页重试登录' };
    }
  }

  removeAccount(id) {
    const rec = this.getRecord(id);
    if (!rec) throw Object.assign(new Error('账号不存在'), { status: 404 });
    const ctx = this.ctxs.get(id) || null;
    const warnings = [];
    if (ctx) this._stopCtx(ctx, '移除');
    this.cfg.accounts = (this.cfg.accounts || []).filter((a) => a.id !== id);
    try {
      this.saveConfig();
    } catch (e) {
      // 配置未保存：回滚内存记录，并重建已被停止的运行上下文，避免僵尸账号
      this.cfg.accounts.push(rec);
      try {
        const fresh = this._makeCtx(rec);
        this.ctxs.set(rec.id, fresh);
        fresh.auth.init().catch(() => {});
      } catch (e2) {
        this.log.error('Accounts', `[${rec.name}] 回滚时重建运行上下文失败：${e2.message}`);
      }
      throw Object.assign(new Error(`配置落盘失败，账号未移除：${e.message}`), { status: 500 });
    }
    try { fs.rmSync(path.join(this.dataDir, 'accounts', id), { recursive: true, force: true }); } catch (e) {
      warnings.push(`凭据目录清理失败：${e.message}`);
    }
    delete this.state.accounts[id];
    this.saveState();
    this.log.info('Accounts', `账号 [${rec.name}] 已移除${warnings.length ? '（' + warnings.join('；') + '）' : ''}`);
    return { ok: true, warnings: warnings.length ? warnings : undefined };
  }

  updateAccount(id, patch) {
    const rec = this.getRecord(id);
    if (!rec) throw Object.assign(new Error('账号不存在'), { status: 404 });
    let ctx = this.ctxs.get(id) || null;
    if (patch.name != null) rec.name = String(patch.name).trim().slice(0, 64) || rec.name;
    if (patch.keepalive && typeof patch.keepalive === 'object') {
      if (typeof patch.keepalive.enabled === 'boolean') rec.keepalive.enabled = patch.keepalive.enabled;
      if (patch.keepalive.refreshSec != null) rec.keepalive.refreshSec = intOr(patch.keepalive.refreshSec, 300, 60);
      if (ctx) { ctx.ka.refreshSec = rec.keepalive.refreshSec; ctx.ka.enabled = rec.keepalive.enabled !== false; }
    }
    if (patch.points && typeof patch.points === 'object') {
      if (/^\d{2}:\d{2}$/.test(String(patch.points.claim_time || ''))) rec.points.claim_time = String(patch.points.claim_time);
      if (typeof patch.points.catchup_on_start === 'boolean') rec.points.catchup_on_start = patch.points.catchup_on_start;
      if (patch.points.poll_minutes != null) rec.points.poll_minutes = intOr(patch.points.poll_minutes, 10, 2);
      if (ctx) ctx.scheduler.reschedule();
    }
    if (patch.power && patch.power.restart_plan && typeof patch.power.restart_plan === 'object') {
      if (ctx) ctx.power.applyPlan(patch.power.restart_plan);
      else rec.power.restart_plan = deepMerge(rec.power.restart_plan, patch.power.restart_plan);
    }
    if (patch.auth && typeof patch.auth === 'object') {
      if (typeof patch.auth.autoRelogin === 'boolean') rec.autoRelogin = patch.auth.autoRelogin;
      if (patch.auth.reloginDays != null) rec.reloginDays = intOr(patch.auth.reloginDays, 7, 1);
    }
    if (patch.proactiveRefreshHours != null) {
      rec.proactiveRefreshHours = Math.min(168, intOr(patch.proactiveRefreshHours, 0, 0));
    }
    if (patch.proxy && typeof patch.proxy === 'object') {
      if (typeof patch.proxy.enabled === 'boolean') rec.proxy.enabled = patch.proxy.enabled;
      if (patch.proxy.apiKey != null) rec.proxy.apiKey = String(patch.proxy.apiKey).trim();
      if (['auto', 'cookie', 'signed'].includes(patch.proxy.mode)) rec.proxy.mode = patch.proxy.mode;
      if (patch.proxy.desktopToken != null) rec.proxy.desktopToken = String(patch.proxy.desktopToken).trim();
      if (patch.proxy.installId != null) rec.proxy.installId = String(patch.proxy.installId).trim();
      if (patch.proxy.deviceId != null) rec.proxy.deviceId = String(patch.proxy.deviceId).trim();
      if (patch.proxy.desktopDir != null) rec.proxy.desktopDir = String(patch.proxy.desktopDir).trim();
      if (patch.proxy.desktopAccount != null) rec.proxy.desktopAccount = String(patch.proxy.desktopAccount).trim();
      if (patch.proxy.clearDesktopToken === true) {
        rec.proxy.desktopToken = '';
        rec.proxy.desktopDir = '';
        rec.proxy.desktopAccount = '';
        if (ctx) ctx.proxyEpoch = (ctx.proxyEpoch || 0) + 1; // 阻断在途导入回写
        try { fs.rmSync(path.join(this.dataDir, '.desktop-key'), { force: true }); } catch {}
      }
    }
    // 启用/禁用：立即生效（禁用=停模块并退出代理路由；启用=现场重建）
    if (typeof patch.enabled === 'boolean' && patch.enabled !== (rec.enabled !== false)) {
      if (patch.enabled) {
        rec.enabled = true;
        if (!ctx) {
          try {
            ctx = this._makeCtx(rec);
            this.ctxs.set(rec.id, ctx);
            ctx.auth.init().catch((e) => this.log.error('Accounts', `[${rec.name}] 启用时初始化失败: ${e.message}`));
          } catch (e) {
            rec.enabled = false;
            throw Object.assign(new Error(`启用失败：${e.message}`), { status: 500 });
          }
        }
      } else {
        if (ctx) this._stopCtx(ctx, '禁用');
        rec.enabled = false;
      }
    }
    try {
      this.saveConfig();
    } catch (e) {
      throw Object.assign(new Error(`配置已生效但落盘失败：${e.message}`), { status: 500 });
    }
    return { ok: true, account: this._summaryOf(rec, this.ctxs.get(rec.id) || null) };
  }

  // ---------- 代理层支持 ----------
  proxyKey() { return String(process.env.TA_PROXY_KEY || (this.cfg.proxy && this.cfg.proxy.key) || '').trim(); }
  proxyEnabled() { return process.env.TA_PROXY_ENABLED !== '0' && (this.cfg.proxy && this.cfg.proxy.enabled) !== false; }

  // 按请求 API key 找账号；peerLoopback 用于「未配置 key 时仅本机可用」判定
  resolveProxyAccount(givenKey, peerLoopback) {
    const key = String(givenKey || '').trim();
    const globalKey = this.proxyKey();
    const active = [...this.ctxs.values()].filter((c) => c.rec.enabled !== false && c.rec.proxy && c.rec.proxy.enabled !== false);
    const perKey = active.filter((c) => String(c.rec.proxy.apiKey || '').trim());
    const anyConfigured = perKey.length > 0 || !!globalKey;
    if (!anyConfigured) {
      // 未配置任何 key：仅回环地址可用（fail-closed）
      if (!peerLoopback) return null;
      return { ctx: this.getCtxDefault(), via: 'open-local' };
    }
    if (!key) return null;
    const hit = perKey.find((c) => String(c.rec.proxy.apiKey).trim() === key);
    if (hit) return { ctx: hit, via: 'account-key' };
    if (globalKey && key === globalKey) return { ctx: this.getCtxDefault(), via: 'global-key' };
    return null;
  }

  proxyActiveCtxs() {
    return [...this.ctxs.values()].filter((c) => c.rec.enabled !== false && c.rec.proxy && c.rec.proxy.enabled !== false);
  }

  noteProxy(ctx, ok) {
    if (!ctx) return;
    ctx.proxyUsage.requests++;
    if (!ok) ctx.proxyUsage.errors++;
    ctx.proxyUsage.lastAt = Date.now();
  }

  // ---------- 状态聚合 ----------
  _proxySummary(rec) {
    const p = rec.proxy || {};
    return {
      enabled: rec.enabled !== false && p.enabled !== false,
      mode: p.mode || 'auto',
      has_key: !!String(p.apiKey || '').trim(),
      has_desktop_token: !!String(p.desktopToken || '').trim(),
    };
  }

  _summaryOf(rec, ctx) {
    if (ctx) {
      const a = ctx.auth.status();
      const ka = ctx.ka.status();
      return {
        id: rec.id,
        name: a.name,
        account_masked: a.account_masked,
        enabled: true,
        auth: a,
        keepalive: { state: ka.state, instance_status_text: ka.instance_status_text, cycles: ka.cycles, refresh_sec: ka.refresh_sec },
        points: ctx.api.pointsSnapshot(),
        proxy: Object.assign(this._proxySummary(rec), { usage: { ...ctx.proxyUsage } }),
      };
    }
    return {
      id: rec.id,
      name: rec.name || rec.id,
      account_masked: maskAccount(rec.account),
      enabled: false,
      auth: { ok: false, error: '账号已禁用', account_masked: maskAccount(rec.account), has_password: !!rec.passwordEnc, days_left: null, expires_text: null },
      keepalive: { state: 'off', instance_status_text: null, cycles: 0, refresh_sec: rec.keepalive ? rec.keepalive.refreshSec : 300 },
      points: { balance: null, plan: null, updated_at: null, error: null },
      proxy: this._proxySummary(rec),
    };
  }

  accountsSummary() {
    return (this.cfg.accounts || []).map((rec) => this._summaryOf(rec, this.ctxs.get(rec.id) || null));
  }

  // 单账号完整视图（兼容旧面板结构：auth/keepalive/points/power/scheduler）
  fullStatus(ctx) {
    return {
      account: this._summaryOf(ctx.rec, ctx),
      auth: ctx.auth.status(),
      keepalive: ctx.ka.status(),
      points: ctx.api.pointsSnapshot(),
      power: ctx.power.status(),
      scheduler: ctx.scheduler.status(),
    };
  }
}

module.exports = { AccountManager, defaultAccount, deepMerge, deepClone, maskAccount, genId, ID_RE, atomicWriteJson };

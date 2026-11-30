// 鉴权模块（账号级）：每个账号一个 Auth 实例
// 凭据来源 = 页面「账号登录」→ JWT 落盘 data/accounts/<id>/jwt.txt
//
// 评审加固点：
//   - ensureFresh({force}) 分离「周期保鲜」与「401 强制重登」：401 不受 12h 节流
//   - 不透明 token（无 exp）不做按天数周期重登，一律以 401/强制为准
//   - clearLogin 触发 onClear 级联（停止保活/积分/服务轮询），不再只清内存
//   - token 校验（空/空白/过短/exp 非数值）+ 原子写盘（tmp+rename）
//   - 保存失败显式反馈（warn 字段），不伪装成完全成功
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const MIN_RELOGIN_BACKOFF_MS = 60 * 1000; // 失败后最短重试间隔

function looksSaneToken(jwt) {
  if (typeof jwt !== 'string') return false;
  const s = jwt.trim();
  if (s.length < 20) return false;
  if (/\s/.test(s)) return false;
  return !['undefined', 'null', 'false', '0'].includes(s.toLowerCase());
}

class Auth {
  // opts: { account, login, log, dataDir, saveConfig }
  constructor(opts) {
    if (!opts || !opts.account) throw new Error('Auth 需要账号记录');
    this.acc = opts.account;
    this.login = opts.login || null;
    this.log = opts.log;
    this.dataDir = opts.dataDir;
    this.saveConfig = opts.saveConfig || (() => {});
    this.disableTimers = opts.autoTimers === false; // CLI/测试：不创建后台保鲜定时器
    this.jwt = null;
    this.jwtExp = null;
    this.tokenSource = null;   // jwt-file | password-login
    this.listeners = [];
    this.clearListeners = [];
    this.lastTokenMtime = 0;
    this.timer = null;
    this.error = null;
    this.lastReloginCheck = 0;
    this.lastReloginFailAt = 0;
    this.lastLoginAt = 0;
    this.relogging = false;
    this.onTokenGapMs = 12 * 3600 * 1000; // 周期保鲜检查间隔
  }

  get name() { return this.acc.name || this.maskAccount(this.acc.account) || this.acc.id; }
  tag() { return `Auth:${this.name}`; }

  onToken(fn) { this.listeners.push(fn); }
  onClear(fn) { this.clearListeners.push(fn); }

  jwtPath() {
    if (this.login) return this.login.jwtPath();
    return path.join(this.dataDir, 'jwt.txt');
  }

  hasSavedCreds() { return !!(this.acc && this.acc.account && this.acc.passwordEnc); }

  status() {
    const a = this.acc || {};
    const expOk = !this.jwtExp || this.jwtExp * 1000 > Date.now();
    return {
      id: a.id,
      name: this.name,
      ok: !!this.jwt && expOk,
      expires_at: this.jwtExp ? new Date(this.jwtExp * 1000).toISOString() : null,
      expires_text: this.expiryText(),
      days_left: this.jwtExp ? Math.max(0, ((this.jwtExp * 1000 - Date.now()) / 86400000)).toFixed(1) : null,
      source: this.tokenSource || (this.jwt ? 'jwt-file' : 'none'),
      account_masked: this.maskAccount(a.account || ''),
      bound_account_masked: this.maskAccount(a.boundAccount || a.account || ''),
      has_password: !!a.passwordEnc,
      auto_relogin: !!a.autoRelogin,
      relogin_days: a.reloginDays || 7,
      relogin_check_text: a.autoRelogin && a.account && a.passwordEnc
        ? `剩 ${a.reloginDays || 7} 天时自动重登` : '未配置',
      error: this.error,
    };
  }

  maskAccount(acc) {
    if (!acc) return '';
    if (/^\d{11}$/.test(acc)) return acc.slice(0, 3) + '****' + acc.slice(7);
    return acc.length > 4 ? acc.slice(0, 2) + '***' + acc.slice(-1) : acc;
  }

  expiryText() {
    if (!this.jwtExp) return this.jwt ? '不透明令牌（无过期信息）' : '未知';
    const d = new Date(this.jwtExp * 1000);
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  }

  async init() {
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    const p = this.jwtPath();
    if (fs.existsSync(p)) {
      try {
        const raw = fs.readFileSync(p, 'utf8').trim();
        this.lastTokenMtime = fs.statSync(p).mtimeMs;
        this.acceptJwt(raw.split(/\r?\n/)[0].trim(), 'jwt-file');
      } catch (e) {
        this.error = `JWT 文件不可用：${e.message}`;
        this.log.error(this.tag(), this.error);
      }
    } else {
      this.error = '待登录：请在「账号与通知」输入账号+密码获取凭据';
      this.log.warn(this.tag(), this.error);
    }
    // 每分钟：检查 JWT 文件更新 + 登录态周期保鲜（只读/CLI 模式不启动）
    if (this.disableTimers) return;
    this.timer = setInterval(() => {
      this.pollTokenFile().catch((e) => this.log.warn(this.tag(), `JWT 文件检查失败: ${e.message}`));
      this.ensureFresh().catch(() => {});
    }, 60 * 1000);
    this.timer.unref();
  }

  stop() {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  acceptJwt(jwt, source) {
    if (!looksSaneToken(jwt)) {
      throw new Error('token 为空、过短或格式损坏，已拒绝加载');
    }
    this.jwt = jwt;
    this.tokenSource = source || 'jwt-file';
    this.lastLoginAt = Date.now();
    this.error = null;
    try {
      const payload = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64').toString('utf8'));
      const exp = Number(payload && payload.exp);
      this.jwtExp = Number.isFinite(exp) && exp > 0 ? exp : null;
    } catch { this.jwtExp = null; }
    this.log.info(this.tag(), `JWT 已加载（来源 ${this.tokenSource}，长度 ${jwt.length}，过期 ${this.expiryText()}）`);
    for (const fn of this.listeners) {
      try { fn(jwt); } catch (e) { this.log.error(this.tag(), `回调失败: ${e.message}`); }
    }
  }

  _writeJwtAtomic(jwt) {
    const jp = this.jwtPath();
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    const tmp = jp + '.tmp.' + process.pid + '.' + crypto.randomBytes(4).toString('hex');
    const fd = fs.openSync(tmp, 'w', 0o600);
    try {
      fs.writeSync(fd, jwt + '\n');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, jp);
    try { fs.chmodSync(jp, 0o600); } catch {}
    this.lastTokenMtime = fs.statSync(jp).mtimeMs;
  }

  // ---------- 账号密码登录 ----------
  // remember=true 保存密码密文；无论 remember 与否都同步身份字段（防止 A 记录装 B 的 token）
  async loginAndStore(account, password, opts = {}) {
    if (!this.login) throw new Error('登录模块未初始化');
    const remember = opts.remember !== false;
    const loginName = String(account).trim();
    const r = await this.login.loginByPassword(loginName, password);
    const jwt = r.operationToken;
    if (!looksSaneToken(jwt)) throw new Error('登录未返回可用 token');

    this._writeJwtAtomic(jwt);
    const prevAccount = String(this.acc.account || '').toLowerCase();
    // 绑定身份：首次登录后固定，清登录/退出不清除（防止「清空后可用他人账号登录进本记录」）
    if (!this.acc.boundAccount) this.acc.boundAccount = loginName;
    this.acc.account = loginName;
    if (remember) {
      this.acc.passwordEnc = this.login.encryptPassword(password);
    } else if (prevAccount && prevAccount !== loginName.toLowerCase()) {
      // 身份变了但未记住 → 清空旧密码，避免错配；身份未变则保留原密文（重登/主动刷新不应破坏）
      this.acc.passwordEnc = '';
    }
    let saved = true;
    let saveError = '';
    try {
      this.saveConfig();
    } catch (e) {
      saved = false;
      saveError = e.message;
      this.log.error(this.tag(), `配置落盘失败（登录态已可用，但重启后可能丢失）：${e.message}`);
    }

    this.acceptJwt(jwt, 'password-login');
    return {
      ok: true,
      ...(saved ? {} : { warn: `登录成功但配置未能落盘：${saveError}` }),
      expires_at: this.status().expires_at,
      expires_text: this.expiryText(),
      days_left: this.status().days_left,
    };
  }

  // 用已保存的账号密码立即重登（手动续期 / 401 强制修复）
  async reloginSaved() {
    if (!this.hasSavedCreds()) throw new Error('未保存账号密码，请先登录');
    return this.ensureFresh({ force: true });
  }

  async forceRelogin(reason) {
    this.log.warn(this.tag(), `强制重登（原因：${reason}）`);
    return this.ensureFresh({ force: true });
  }

  // 登录态保鲜：force=false 时按 12h 节流 + 剩余天数阈值；
  // force=true（401 修复）绕过节流，但仍保留 60s 失败退避与 single-flight。
  // 不透明 token（无 exp）不做按天数周期重登。
  async ensureFresh(opts = {}) {
    if (!this.login) return false;
    const force = !!opts.force;
    const now = Date.now();
    const a = this.acc || {};
    // 主动刷新（不透明令牌 + proactiveRefreshHours）优先于 12h 周期节流计算
    const proactiveH = Number(a.proactiveRefreshHours || 0);
    const proactiveDue = !force && !this.jwtExp && a.autoRelogin !== false && proactiveH > 0
      && this.lastLoginAt && now - this.lastLoginAt >= proactiveH * 3600 * 1000;
    if (!force && !proactiveDue) {
      // 周期检查走 12h 节流；主动刷新不受该节流限制
      if (now - this.lastReloginCheck < this.onTokenGapMs) return false;
      this.lastReloginCheck = now;
    }
    if (!a.account || !a.passwordEnc) {
      if (force) throw new Error('未保存账号密码，无法自动修复，请到面板重新登录');
      return false;
    }
    if (now - this.lastReloginFailAt < MIN_RELOGIN_BACKOFF_MS) {
      if (force) throw new Error('重登失败后退避中（60 秒），请稍后再试');
      return false;
    }
    if (!force && !proactiveDue) {
      if (this.jwtExp) {
        const daysLeft = (this.jwtExp * 1000 - now) / 86400000;
        if (daysLeft > Number(a.reloginDays || 7)) return false;
      } else {
        return false; // 不透明令牌且未开启主动刷新：以 401 为准
      }
    }
    if (this.relogging) {
      if (force) throw new Error('重登进行中，请稍后再试');
      return false;
    }
    this.relogging = true;
    try {
      const password = this.login.decryptPassword(a.passwordEnc);
      await this.loginAndStore(a.account, password, { remember: false });
      this.error = null;
      this.log.info(this.tag(), force ? '强制重登成功' : '自动重登成功，登录态已刷新');
      return true;
    } catch (e) {
      this.lastReloginFailAt = Date.now();
      this.error = e.message;
      this.log.error(this.tag(), `重登失败: ${e.message}`);
      if (force) throw e;
      return false;
    } finally {
      this.relogging = false;
    }
  }

  // 清除登录凭据（jwt.txt + 已存账号密码），回到待登录状态；并通知下游模块解绑
  async clearLogin() {
    const a = this.acc || {};
    let fileError = '';
    try {
      fs.unlinkSync(this.jwtPath());
    } catch (e) {
      if (e.code !== 'ENOENT') fileError = e.message;
    }
    if (fileError) this.log.error(this.tag(), `JWT 文件删除失败：${fileError}`);
    this.acc.account = '';
    this.acc.passwordEnc = '';
    // 退出登录 = 撤销该账号的全部平台凭据（含桌面签名 Token），防止「退出后反代仍可用」
    if (this.acc.proxy && this.acc.proxy.desktopToken) {
      this.acc.proxy.desktopToken = '';
      this.log.info(this.tag(), '已同时撤销桌面签名 Token');
    }
    let saveError = '';
    try { this.saveConfig(); } catch (e) { saveError = e.message; }
    this.lastTokenMtime = 0;
    this.jwt = null;
    this.jwtExp = null;
    this.tokenSource = null;
    this.error = fileError ? `凭据文件未删除：${fileError}` : '已清除登录凭据，请重新登录';
    for (const fn of this.clearListeners) {
      try { fn(); } catch (e) { this.log.error(this.tag(), `清除回调失败: ${e.message}`); }
    }
    this.log.info(this.tag(), '已清除登录凭据');
    return saveError || fileError ? { ok: false, error: saveError || fileError } : { ok: true };
  }

  async pollTokenFile() {
    const target = this.jwtPath();
    let mtime;
    try {
      if (!fs.existsSync(target)) return;
      mtime = fs.statSync(target).mtimeMs;
    } catch (e) {
      this.log.warn(this.tag(), `JWT 文件状态检查失败: ${e.message}`);
      return;
    }
    if (mtime <= this.lastTokenMtime) return;
    this.log.info(this.tag(), '检测到 JWT 文件更新，正在重新加载…');
    const raw = fs.readFileSync(target, 'utf8').trim().split(/\r?\n/)[0].trim();
    try {
      this.acceptJwt(raw, 'jwt-file');
      this.lastTokenMtime = mtime;
    } catch (e) {
      // 校验失败不推进 mtime：坏文件不会被当作已加载，下次仍会重试
      this.log.error(this.tag(), `JWT 文件加载被拒绝: ${e.message}`);
    }
  }
}

module.exports = Auth;

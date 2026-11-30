// 保活模块 v7（账号级）：teleagent-manager 实例 API
// 机制：每轮先发官方心跳（instance/refresh + instance/heartbeat，活跃信号），
//       再 instance/connect 换票（活跃信号，也是「打开云电脑」入口票据的来源）；
//       自愈——instance/list 发现 status=3(关机)/5(排队) 时 instance/start 拉起。
// 鉴权：JWT（页面登录换取）→ Cookie: operationToken=<JWT>
//
// 评审加固点：
//   - 上游响应 aborted/error 一次性 settle（不再永久 pending）
//   - 保活循环 generation 化：start/stop/reconnect 幂等，绝不出现并行 loop
//   - reconnect 只唤醒当前循环执行一轮，不再新建 loop
//   - heartbeat 返回真实成败（不再是“全部失败也 ok:true”）
//   - instanceId 漂移显式报错（不再静默换到另一台实例）
//   - offline 模式下所有平台请求直接拒绝
'use strict';

const https = require('https');
const { intOr } = require('./proxy');

const MGR_BASE = 'https://agent.teleai.com.cn/teleagent-manager/v1';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/137.0.0.0';

// status 码含义（逆向自网页版前端状态机）
// 100 = 运行中；4 = 运行中(另一种)；3 = 关机；5 = 排队
const STATUS_TEXT = { 100: '运行中', 4: '运行中', 3: '已关机', 5: '排队中' };

function badRequest(status, message) {
  return Object.assign(new Error(message), { status });
}

class KeepAlive {
  // auth, account, cfg, log, notifier, opts { offline }
  constructor(auth, account, cfg, log, notifier, opts) {
    this.auth = auth;
    this.acc = account;
    this.cfg = cfg || {};
    this.log = log;
    this.notifier = notifier || { event: async () => {} };
    this.offline = !!(opts && opts.offline);
    this.jwt = null;
    this.instanceId = null;
    this.instanceInfo = null;
    const ka = (account && account.keepalive) || {};
    this.enabled = ka.enabled !== false;
    this.refreshSec = intOr(ka.refreshSec, 300, 60);
    this.ticketMode = (ka.mode || 'ticket') === 'ticket';
    // 状态
    this.state = 'off'; // off/starting/online/healing/error
    this.lastTicketAt = null;
    this.lastError = '';
    this.cycles = 0;
    this.healCount = 0;
    this.heartbeatCount = 0;
    this.heartbeatFailCount = 0;
    this.serviceStatusSnap = null;
    this.instanceStatus = null;
    this.stopped = true;
    this.generation = 0;   // 循环代际：start/stop 递增，旧循环据此退出
    this.roundBusy = false;
    this.healing = false;
    this.restartingUntil = 0;
  }

  get name() { return this.auth ? this.auth.name : (this.acc && this.acc.id) || 'acc'; }
  tag() { return `KeepAlive:${this.name}`; }

  status() {
    return {
      enabled: this.enabled,
      mode: this.ticketMode ? 'ticket' : 'claim',
      state: this.state,
      refresh_sec: this.refreshSec,
      instance_id: this.instanceId,
      instance_status: this.instanceStatus,
      instance_status_text: STATUS_TEXT[this.instanceStatus] || null,
      instance_info: this.instanceInfo,
      last_ticket_at: this.lastTicketAt,
      last_ticket_text: this.lastTicketAt ? humanAgo(this.lastTicketAt) : null,
      cycles: this.cycles,
      healed: this.healCount,
      heartbeats: this.heartbeatCount,
      heartbeat_failures: this.heartbeatFailCount,
      service_status: this.serviceStatusSnap,
      last_error: this.lastError || null,
    };
  }

  toggle() {
    this.enabled = !this.enabled;
    this.acc.keepalive = Object.assign({}, this.acc.keepalive, { enabled: this.enabled });
    if (this.enabled) this.start(this.auth.jwt);
    else this.stop(true);
    return { enabled: this.enabled };
  }

  bindToken(jwt) { this.jwt = jwt; }

  _headers() {
    return {
      'User-Agent': UA,
      'Content-Type': 'application/json',
      Cookie: `operationToken=${this.jwt}`,
      'x-client-platform': 'web',
      Referer: 'https://agent.teleai.com.cn/teleagent',
    };
  }

  _req(method, pathname, body) {
    return new Promise((resolve, reject) => {
      if (this.offline) return reject(badRequest(503, '离线自检模式：平台请求已禁用'));
      if (!this.jwt) return reject(new Error('无会话凭据'));
      let settled = false;
      const done = (fn) => (arg) => { if (settled) return; settled = true; fn(arg); };
      const u = new URL(MGR_BASE);
      const data = body ? JSON.stringify(body) : null;
      const req = https.request({
        hostname: u.hostname,
        port: 443,
        path: u.pathname.replace(/\/+$/, '') + pathname,
        method,
        headers: Object.assign(this._headers(), data ? { 'Content-Length': Buffer.byteLength(data) } : {}),
        timeout: 20000,
      }, (res) => {
        let b = '';
        res.setEncoding('utf8');
        res.on('data', (c) => (b += c));
        res.once('end', done(() => {
          if (res.statusCode === 401) return reject(Object.assign(new Error('会话已失效(401)'), { status: 401 }));
          if (res.statusCode !== 200) return reject(new Error(`HTTP ${res.statusCode}`));
          try {
            const j = JSON.parse(b);
            if (j.error && j.error.code !== 0) return reject(new Error(j.error.message || `code=${j.error.code}`));
            resolve(j);
          } catch { reject(new Error('响应非 JSON')); }
        }));
        res.once('aborted', done(() => reject(new Error('上游响应中断'))));
        res.once('error', done((e) => reject(new Error(`响应流错误: ${e.message}`))));
      });
      req.on('timeout', () => { req.destroy(new Error('请求超时')); });
      req.once('error', done(reject));
      if (data) req.write(data);
      req.end();
    });
  }

  async listInstances() {
    const j = await this._req('GET', '/instance/list');
    return j.data || [];
  }

  async resolveInstance() {
    const list = await this.listInstances();
    if (!list.length) throw new Error('账号名下没有实例');
    let ins = null;
    if (this.instanceId) {
      ins = list.find((x) => x.id === this.instanceId);
      if (!ins) throw new Error(`原实例已不存在（instanceId=${this.instanceId}），请到面板确认后清除或更换实例`);
    } else {
      ins = list[0];
    }
    this.instanceId = ins.id;
    this.instanceStatus = ins.status;
    this.instanceInfo = ins;
    return ins;
  }

  async connectTicket() {
    const c = await this._req('POST', '/instance/connect', { id: this.instanceId });
    if (!c.data || !c.data.connectURL) throw new Error('connect 未返回 connectURL');
    return c.data.connectURL;
  }

  async freshConnectUrl() {
    if (!this.instanceId) await this.resolveInstance();
    return this.connectTicket();
  }

  async startInstance() {
    const r = await this._req('POST', '/instance/start', { id: this.instanceId });
    this.log.info(this.tag(), `instance/start 已受理${r.data && r.data.status !== undefined ? '（status=' + r.data.status + '）' : ''}`);
    return r.data;
  }

  async waitReady(maxMs = 90000) {
    const t0 = Date.now();
    let lastErr = null;
    while (Date.now() - t0 < maxMs) {
      try {
        const ins = await this.resolveInstance();
        if (ins && (ins.status === 100 || ins.status === 4)) return true;
      } catch (e) { lastErr = e; }
      await sleep(6000);
    }
    if (lastErr) this.log.warn(this.tag(), `等待实例就绪期间最后一次查询失败：${lastErr.message}`);
    return false;
  }

  async ensureRunning(ins) {
    const st = ins && ins.status;
    this.log.warn(this.tag(), `实例状态 ${st}（${STATUS_TEXT[st] || '非运行'}），调用 start 拉起…`);
    this.notifier.event(`down:${this.acc.id}`, `[${this.name}] 云电脑掉线，正在自动拉起`, `实例：${this.instanceId}\n状态：${STATUS_TEXT[st] || st}\n时间：${new Date().toLocaleString('zh-CN')}`);
    let ok = false;
    for (let i = 0; i < 3 && !ok; i++) {
      try { await this.startInstance(); } catch (e) {
        this.log.warn(this.tag(), `start 第 ${i + 1} 次失败：${e.message}`);
      }
      ok = await this.waitReady(90000);
      if (!ok) await sleep(5000);
    }
    if (!ok) throw new Error('实例拉起超时');
    this.healCount++;
    this.log.info(this.tag(), '🎉 实例已回到运行中（自愈完成）');
    this.notifier.event(`up:${this.acc.id}`, `[${this.name}] 云电脑已自动拉起`, `实例：${this.instanceId}\n时间：${new Date().toLocaleString('zh-CN')}`, 1);
  }

  // 一轮 ticket 保活（全局防重入：loop 与 reconnect 共用）
  async ticketRound() {
    if (this.roundBusy) {
      this.log.info(this.tag(), '上一轮保活仍在执行，本轮跳过');
      return null;
    }
    this.roundBusy = true;
    try {
      let ins = await this.resolveInstance();
      if (ins.status !== 100 && ins.status !== 4) {
        this.state = 'healing';
        if (Date.now() < this.restartingUntil) {
          this.log.info(this.tag(), `平台重启进行中（实例${STATUS_TEXT[ins.status] || ins.status}），等待恢复`);
          return null;
        }
        await this.ensureRunning(ins);
      }
      try { await this.sendHeartbeat(); } catch { /* 心跳失败不阻断换票，但已记录 */ }
      let url = null;
      for (let i = 0; i < 3; i++) {
        try { url = await this.connectTicket(); break; } catch (e) {
          this.log.warn(this.tag(), `换票第 ${i + 1} 次失败：${e.message.slice(0, 100)}`);
          await sleep(4000);
        }
      }
      if (!url) throw new Error('换票失败');
      this.lastTicketAt = Date.now();
      this.instanceStatus = 100;
      this.state = 'online';
      this.cycles++;
      this.lastError = '';
      return url;
    } finally {
      this.roundBusy = false;
    }
  }

  async loop(gen) {
    while (!this.stopped && this.generation === gen) {
      if (!this.enabled) {
        this.state = 'off';
        await sleep(10000);
        continue;
      }
      try {
        await this.ticketRound();
        if (this.cycles === 1 || this.cycles % 6 === 0) {
          this.log.info(this.tag(), `保活中（第 ${this.cycles} 轮换票，实例${STATUS_TEXT[this.instanceStatus] || this.instanceStatus}）`);
        }
      } catch (e) {
        this.state = 'error';
        this.lastError = e.message;
        this.log.warn(this.tag(), `本轮保活失败：${e.message.slice(0, 120)}`);
        if (/401|失效|过期/.test(e.message)) {
          this.jwt = this.auth.jwt;
          this.auth.forceRelogin('保活 401').catch(() => {});
        }
      }
      await sleep(this.refreshSec * 1000);
    }
  }

  start(jwt) {
    if (this.offline) { this.log.info(this.tag(), '离线自检模式：保活不启动'); return; }
    if (!this.enabled) { this.log.info(this.tag(), '保活未启用（配置）'); return; }
    this.jwt = jwt || this.auth.jwt;
    if (!this.jwt) { this.log.warn(this.tag(), '无凭据，保活未启动'); return; }
    if (!this.stopped) return; // 已在运行
    this.stopped = false;
    this.state = 'starting';
    this.generation++;
    const gen = this.generation;
    this.log.info(this.tag(), `保活启动（模式 ticket，间隔 ${this.refreshSec}s）`);
    this.loop(gen).catch((e) => this.log.error(this.tag(), `循环异常: ${e.message}`));
  }

  stop(keepDisabled) {
    this.stopped = true;
    this.generation++; // 使旧循环（含 sleep 中）退出
    this.state = 'off';
    if (!keepDisabled) this.lastTicketAt = null;
    this.log.info(this.tag(), '保活已停止');
  }

  // 立即保活一轮：循环在跑时只唤醒一轮，绝不新建并行循环
  async reconnect() {
    this.enabled = true;
    this.jwt = this.auth.jwt || this.jwt;
    if (this.offline) return { ok: false, error: '离线自检模式：保活不可用' };
    if (this.stopped) this.start(this.jwt);
    try {
      await this.ticketRound();
    } catch (e) {
      this.lastError = e.message;
      this.state = 'error';
      this.log.warn(this.tag(), `立即保活失败：${e.message}`);
    }
    return { ok: !this.lastError, state: this.state };
  }

  // ---------- 平台远程重启（instance/restart） ----------
  async platformRestart() {
    if (!this.jwt) throw new Error('无会话凭据（先在「账号登录」登录）');
    if (!this.instanceId) await this.resolveInstance();
    this.log.warn(this.tag(), `调用平台重启接口（instance/restart，实例 ${this.instanceId}）…`);
    const r = await this._req('POST', '/instance/restart', { id: this.instanceId });
    this.restartingUntil = Date.now() + 180000;
    this.state = 'healing';
    this.notifier.event(`restart:${this.acc.id}`, `[${this.name}] 云电脑平台重启已下发`, `接口：instance/restart\n实例：${this.instanceId}\n时间：${new Date().toLocaleString('zh-CN')}`, 60);
    this.log.warn(this.tag(), '平台重启已受理，服务将随系统自动启动');
    return { ok: true, via: 'instance/restart', data: (r && r.data) || null };
  }

  async platformRebuild() {
    if (!this.jwt) throw new Error('无会话凭据（先在「账号登录」登录）');
    if (!this.instanceId) await this.resolveInstance();
    this.log.warn(this.tag(), `调用重置接口（instance/rebuild，实例 ${this.instanceId}）…`);
    const r = await this._req('POST', '/instance/rebuild', { id: this.instanceId });
    this.restartingUntil = Date.now() + 300000;
    this.state = 'healing';
    this.notifier.event(`rebuild:${this.acc.id}`, `[${this.name}] 云电脑重置已下发`, `接口：instance/rebuild\n实例：${this.instanceId}\n时间：${new Date().toLocaleString('zh-CN')}\n注意：系统盘安装的软件与数据将被清除。`, 60);
    this.log.warn(this.tag(), '重置已受理，约 2 分钟完成，历史任务/工作空间/设置保留');
    return { ok: true, via: 'instance/rebuild', data: (r && r.data) || null };
  }

  async platformCancel() {
    if (!this.jwt) throw new Error('无会话凭据（先在「账号登录」登录）');
    if (!this.instanceId) await this.resolveInstance();
    this.log.warn(this.tag(), `取消排队（instance/cancel，实例 ${this.instanceId}）`);
    const r = await this._req('POST', '/instance/cancel', { id: this.instanceId });
    this.log.warn(this.tag(), '取消已受理');
    return { ok: true, via: 'instance/cancel', data: (r && r.data) || null };
  }

  // ---------- 平台心跳（instance/refresh / instance/heartbeat） ----------
  async sendHeartbeat() {
    if (!this.jwt || !this.instanceId) return { ok: false, skipped: true };
    const results = {};
    for (const ep of ['refresh', 'heartbeat']) {
      try {
        await this._req('POST', `/instance/${ep}`, { id: this.instanceId });
        results[ep] = 'ok';
      } catch (e) {
        results[ep] = e.message.slice(0, 60);
      }
    }
    const ok = Object.values(results).every((v) => v === 'ok');
    if (ok) {
      this.heartbeatCount++;
      this.lastHeartbeatAt = Date.now();
    } else {
      this.heartbeatFailCount++;
      this.log.warn(this.tag(), `心跳信号异常：${JSON.stringify(results).slice(0, 160)}`);
    }
    return { ok, results };
  }

  async pollServiceStatus() {
    try {
      const r = await this._req('GET', '/service/status');
      this.serviceStatusSnap = { ok: true, at: Date.now(), data: (r && r.data) || r || null };
    } catch (e) {
      this.serviceStatusSnap = { ok: false, at: Date.now(), error: e.message.slice(0, 100) };
    }
    return this.serviceStatusSnap;
  }
}

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }
function humanAgo(ts) {
  const s = Math.floor((Date.now() - ts) / 1000);
  if (s < 60) return `${s} 秒前`;
  if (s < 3600) return `${Math.floor(s / 60)} 分钟前`;
  return `${Math.floor(s / 3600)} 小时前`;
}

module.exports = KeepAlive;

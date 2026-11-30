// 平台 API 模块（账号级，只读）：userCenter / points detail / dayTask
// 评审加固：响应 aborted/error 一次性 settle；dayTaskRaw 失败显式抛出（不再伪装为空结果）；
//           offline 模式下所有平台请求直接拒绝。
'use strict';

const https = require('https');
const { URL } = require('url');

function badRequest(status, message) {
  return Object.assign(new Error(message), { status });
}

class Api {
  // auth: 账号级 Auth；account: 账号记录；cfg: 全局配置（api_base）；log
  constructor(auth, account, cfg, log) {
    this.auth = auth;
    this.acc = account;
    this.cfg = cfg;
    this.log = log;
    this.jwt = null;
    this.offline = !!(cfg && cfg._offline);
    this.snap = { balance: null, plan: null, updated_at: null, error: null };
  }

  get name() { return this.auth ? this.auth.name : (this.acc && this.acc.id) || 'acc'; }
  tag() { return `Points:${this.name}`; }

  bindToken(jwt) { this.jwt = jwt; }

  pointsSnapshot() { return { ...this.snap }; }

  _req(pathname, timeoutMs = 12000) {
    const base = new URL((this.cfg && this.cfg.api_base) || 'https://agent.teleai.com.cn/superCowork/sapi');
    const basePath = base.pathname.replace(/\/+$/, '');
    const fullPath = pathname.startsWith('/') ? basePath + pathname : pathname;
    return new Promise((resolve, reject) => {
      if (this.offline) return reject(badRequest(503, '离线自检模式：平台请求已禁用'));
      if (!this.jwt) return reject(new Error('无会话凭据'));
      let settled = false;
      const done = (fn) => (arg) => { if (settled) return; settled = true; fn(arg); };
      const req = https.request({
        hostname: base.hostname,
        port: 443,
        path: fullPath,
        method: 'GET',
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) TeleAgentDashboard/3.1',
          Accept: 'application/json, text/plain, */*',
          Origin: `https://${base.hostname}`,
          Referer: `https://${base.hostname}/teleagent`,
          Cookie: `operationToken=${this.jwt}`,
        },
        timeout: timeoutMs,
      }, (res) => {
        let b = '';
        res.setEncoding('utf8');
        res.on('data', (c) => (b += c));
        res.once('end', done(() => {
          if (res.statusCode === 401) return reject(Object.assign(new Error('会话已失效(401)'), { status: 401 }));
          if (res.statusCode !== 200) return reject(new Error(`HTTP ${res.statusCode}`));
          try { resolve(JSON.parse(b)); } catch { reject(new Error('响应非 JSON')); }
        }));
        res.once('aborted', done(() => reject(new Error('上游响应中断'))));
        res.once('error', done((e) => reject(new Error(`响应流错误: ${e.message}`))));
      });
      req.on('timeout', () => { req.destroy(new Error('请求超时')); });
      req.once('error', done(reject));
      req.end();
    });
  }

  async refreshPoints() {
    try {
      const uc = await this._req('/user/portal/companyStore/userCenter');
      const d = (uc && uc.data) || {};
      this.snap = {
        balance: d.current_points_balance ?? null,
        plan: d.plan_display_name || null,
        updated_at: new Date().toISOString(),
        error: null,
      };
      this.log.info(this.tag(), `积分状态已刷新：余额 ${this.snap.balance}${this.snap.plan ? '（' + this.snap.plan + '）' : ''}`);
      return { ok: true, ...this.snap };
    } catch (e) {
      this.snap.error = e.message;
      this.snap.updated_at = new Date().toISOString();
      this.log.warn(this.tag(), `刷新失败: ${e.message}`);
      return { ok: false, error: e.message };
    }
  }

  async dayTask() {
    return this._req('/user/portal/companyStore/v3/checkDayTask?theme=light');
  }

  // 失败显式抛出：调用方据此区分「查询失败」与「未领取」并记录原因
  async dayTaskRaw() {
    return this._req('/user/portal/companyStore/v3/checkDayTask?theme=light');
  }

  claimDailyLogin() {
    return this._req('/user/portal/companyStore/checkTask?type=daily_login');
  }
}

module.exports = Api;

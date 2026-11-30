// 通知模块：企业微信机器人 webhook + 事件冷却去重
// 评审加固：webhook 目标限制为企业微信官方域名（https），禁止重定向，阻断 SSRF/盲探内网。
'use strict';

const ALLOWED_HOST_DEFAULT = 'qyapi.weixin.qq.com';

function allowedHosts() {
  const extra = String(process.env.TA_NOTIFY_HOSTS || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  return new Set([ALLOWED_HOST_DEFAULT, ...extra]);
}

class Notifier {
  constructor(config, log) {
    this.config = config;
    this.log = log;
    this.lastSent = {};
    this._warnedTarget = '';
  }

  cfg() {
    const n = this.config.notify || {};
    return { enabled: n.enabled !== false, wecomWebhook: n.wecomWebhook || '', cooldownMin: n.cooldownMin || 30 };
  }

  // 校验 webhook 目标：必须 https + 白名单主机
  _validateTarget(raw) {
    let u;
    try { u = new URL(String(raw || '')); } catch { return { ok: false, error: 'webhook 不是合法 URL' }; }
    if (u.protocol !== 'https:') return { ok: false, error: 'webhook 必须使用 https' };
    if (!allowedHosts().has(u.hostname.toLowerCase())) {
      return { ok: false, error: `webhook 主机不在白名单（仅允许 ${ALLOWED_HOST_DEFAULT}，可用 TA_NOTIFY_HOSTS 扩展）` };
    }
    return { ok: true, url: u.toString() };
  }

  async send(title, content) {
    const c = this.cfg();
    if (!c.enabled || !c.wecomWebhook) return { ok: false, skipped: true };
    const target = this._validateTarget(c.wecomWebhook);
    if (!target.ok) {
      if (this._warnedTarget !== c.wecomWebhook) {
        this._warnedTarget = c.wecomWebhook;
        this.log.warn('Notify', `推送目标被拒绝：${target.error}`);
      }
      return { ok: false, error: target.error };
    }
    try {
      const res = await fetch(target.url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ msgtype: 'text', text: { content: `【TeleAgent面板】${title}\n${content}` } }),
        redirect: 'manual', // 禁止跟随重定向
        signal: AbortSignal.timeout(10000),
      });
      const j = await res.json().catch(() => ({}));
      if (j.errcode === 0) return { ok: true };
      this.log.warn('Notify', `推送失败 errcode=${j.errcode} ${j.errmsg || ''}`);
      return { ok: false, error: j.errmsg || `HTTP ${res.status}` };
    } catch (e) {
      this.log.warn('Notify', `推送异常: ${e.message}`);
      return { ok: false, error: e.message };
    }
  }

  async event(key, title, content, cooldownMin) {
    const c = this.cfg();
    const cd = (cooldownMin ?? c.cooldownMin) * 60000;
    const now = Date.now();
    if (this.lastSent[key] && now - this.lastSent[key] < cd) return { ok: false, throttled: true };
    this.lastSent[key] = now;
    const r = await this.send(title, content);
    if (r.ok) this.log.info('Notify', `已推送：${title}`);
    return r;
  }

  reset(key) {
    if (key) delete this.lastSent[key];
    else this.lastSent = {};
  }
}

module.exports = Notifier;

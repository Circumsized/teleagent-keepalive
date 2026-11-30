// 电源模块（账号级）：定时重启计划（统一走平台 instance/restart，重启云电脑本身，不动部署机）
// 评审加固：成功后才写「当日已执行」标记（失败可重试）；offline 模式不执行任何平台动作。
'use strict';

class Power {
  // opts: { account, log, notifier, ka, saveConfig, offline }
  constructor(opts) {
    this.acc = opts.account;
    this.log = opts.log;
    this.notifier = opts.notifier || { event: async () => {} };
    this.ka = opts.ka || null;
    this.saveConfig = opts.saveConfig || (() => {});
    this.offline = !!(opts && opts.offline);
    this.noAutoStart = !!(opts && opts.noAutoStart); // CLI/测试：不创建计划定时器
    this.plan = Power.normalizePlan(this.acc.power && this.acc.power.restart_plan);
    this.busyCheck = null;
    this.lastPlanDay = '';
    this.tag = `Power:${(this.acc.name || this.acc.id)}`;
    if (!this.noAutoStart) {
      this.planTimer = setInterval(() => { this.planTick().catch((e) => this.log.error(this.tag, `计划检查异常: ${e.message}`)); }, 30 * 1000);
      this.planTimer.unref && this.planTimer.unref();
    }
  }

  static normalizePlan(p) {
    if (!p || typeof p !== 'object') return { enabled: false, mode: 'daily', time: '04:30', weekday: 0 };
    const wd = Number(p.weekday);
    return {
      enabled: !!p.enabled,
      mode: p.mode === 'weekly' ? 'weekly' : 'daily',
      time: /^\d{2}:\d{2}$/.test(String(p.time)) ? String(p.time) : '04:30',
      weekday: Number.isInteger(wd) && wd >= 0 && wd <= 6 ? wd : 0,
    };
  }

  setBusyCheck(fn) { this.busyCheck = fn; }

  applyPlan(p) {
    this.plan = Power.normalizePlan(p);
    this.acc.power = Object.assign({}, this.acc.power, { restart_plan: { ...this.plan } });
    try { this.saveConfig(); } catch (e) { this.log.error(this.tag, `重启计划落盘失败：${e.message}`); }
    this.log.info(this.tag, `重启计划已更新：${this.planText()}`);
  }

  stop() {
    clearInterval(this.planTimer);
  }

  planText() {
    if (!this.plan.enabled) return '无';
    const wd = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'][this.plan.weekday];
    return this.plan.mode === 'weekly' ? `每周${wd} ${this.plan.time}` : `每日 ${this.plan.time}`;
  }

  async planTick() {
    const p = this.plan;
    if (!p.enabled) return;
    if (this.offline) return;
    const now = new Date();
    const hm = `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}`;
    if (hm !== p.time) return;
    if (p.mode === 'weekly' && now.getDay() !== p.weekday) return;
    const dayKey = `${now.getFullYear()}-${now.getMonth() + 1}-${now.getDate()}`;
    if (this.lastPlanDay === dayKey) return;
    if (this.busyCheck && this.busyCheck()) {
      this.log.warn(this.tag, '定时重启：有任务进行中（如积分领取），本轮跳过');
      return;
    }
    this.log.warn(this.tag, `⏰ 定时重启触发：${this.planText()}`);
    if (!this.ka) { this.log.error(this.tag, '定时重启失败：未注入 keepalive 模块'); return; }
    try {
      await this.ka.platformRestart();
      this.lastPlanDay = dayKey; // 成功后才标记；失败允许下一 tick 重试
      this.notifier.event(`restart-plan:${this.acc.id}`, `[${this.acc.name || this.acc.id}] 定时重启执行`, `计划：${this.planText()}\n时间：${now.toLocaleString('zh-CN')}\n已调用 instance/restart，约 1 分钟恢复。`, 60);
    } catch (e) {
      this.log.error(this.tag, `定时重启失败（平台接口）：${e.message}`);
      this.notifier.event(`restart-plan-fail:${this.acc.id}`, `[${this.acc.name || this.acc.id}] 定时重启失败`, `计划：${this.planText()}\n错误：${e.message}`, 10);
    }
  }

  status() {
    return {
      restart_plan: this.plan,
      restart_plan_text: this.planText(),
      plan_available: !!(this.ka && this.ka.jwt),
    };
  }
}

module.exports = Power;

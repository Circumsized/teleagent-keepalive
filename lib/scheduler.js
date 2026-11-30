// 调度模块（账号级）：每日积分领取（纯 API）+ 补跑
// 评审加固：所有定时器可取消；stop 后不再重排/补跑；00:00 等合法时刻不被默认值覆盖；
//           领取/复核失败分别记录，无法判定时返回 indeterminate。
'use strict';

const { intOr } = require('./proxy');

class Scheduler {
  // opts: { account, authName, log, api, notifier, state, saveState }
  constructor(opts) {
    this.acc = opts.account;
    this.log = opts.log;
    this.api = opts.api;
    this.notifier = opts.notifier || { event: async () => {} };
    this.state = opts.state || {};
    this.saveState = opts.saveState || (() => {});
    this.timer = null;
    this.pollTimer = null;
    this.catchupTimer = null;
    this.refreshTimer = null;
    this.running = false;
    this.stopped = true;
    this.lastResult = this.state.last_result || null;
    this.nextAt = null;
    this.tag = `Claim:${(opts.authName || this.acc.name || this.acc.id)}`;
  }

  get pointsCfg() {
    return Object.assign({ claim_time: '08:05', catchup_on_start: true, poll_minutes: 10 }, this.acc.points || {});
  }

  _parseClaimTime() {
    const m = /^(\d{1,2}):(\d{2})$/.exec(String(this.pointsCfg.claim_time || '').trim());
    let h = m ? Number(m[1]) : NaN;
    let min = m ? Number(m[2]) : NaN;
    if (!Number.isFinite(h) || h < 0 || h > 23) h = 8;
    if (!Number.isFinite(min) || min < 0 || min > 59) min = 5;
    return { h, min };
  }

  status() {
    const pc = this.pointsCfg;
    return {
      claim_time: pc.claim_time,
      poll_minutes: pc.poll_minutes,
      next_claim_at: this.nextAt ? new Date(this.nextAt).toISOString() : null,
      next_claim_text: this.nextAt ? new Date(this.nextAt).toLocaleString('zh-CN') : null,
      last_result: this.lastResult,
      last_claim_date: this.state.last_claim_date || null,
      claiming: this.running,
      catchup_on_start: !!pc.catchup_on_start,
      stopped: this.stopped,
    };
  }

  start() {
    this.stopped = false;
    if (this.pollTimer) {
      // 重复 onToken（自动重登/文件更新）只重排时间，不重复注册补跑与轮询
      this.scheduleNext();
      return;
    }
    this.scheduleNext();
    const pm = intOr(this.pointsCfg.poll_minutes, 10, 2);
    this.pollTimer = setInterval(() => {
      this.api.refreshPoints().catch(() => {});
    }, pm * 60 * 1000);
    this.pollTimer.unref && this.pollTimer.unref();
    if (this.pointsCfg.catchup_on_start && this.state.last_claim_date !== today()) {
      this.log.info(this.tag, `启动补跑：今日（${today()}）尚未领取，3 秒后执行`);
      this.catchupTimer = setTimeout(() => { this.catchupTimer = null; this.triggerClaim('catchup'); }, 3000);
      this.catchupTimer.unref && this.catchupTimer.unref();
    } else {
      this.log.info(this.tag, `今日已领取过（${this.state.last_claim_date}），等待下一周期`);
    }
  }

  stop() {
    this.stopped = true;
    for (const t of [this.timer, this.pollTimer, this.catchupTimer, this.refreshTimer]) {
      if (t) { clearTimeout(t); clearInterval(t); }
    }
    this.timer = this.pollTimer = this.catchupTimer = this.refreshTimer = null;
  }

  reschedule() {
    if (this.stopped) return;
    clearTimeout(this.timer);
    this.scheduleNext();
    this.log.info(this.tag, `计划已更新：每日 ${this.pointsCfg.claim_time} 领取`);
  }

  scheduleNext(minGapMs = 0) {
    if (this.stopped) return;
    const { h, min } = this._parseClaimTime();
    const now = new Date();
    const next = new Date(now);
    next.setHours(h, min, 0, 0);
    if (next <= now) next.setDate(next.getDate() + 1);
    else if (next.getTime() - Date.now() <= minGapMs) next.setDate(next.getDate() + 1);
    this.nextAt = next.getTime();
    const wait = this.nextAt - Date.now();
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.triggerClaim('scheduled'), wait);
    this.timer.unref && this.timer.unref();
    this.log.info(this.tag, `下一次领取：${next.toLocaleString('zh-CN')}`);
  }

  async triggerClaim(source) {
    if (this.stopped) return { ok: false, error: '调度已停止' };
    if (this.running) return { ok: false, error: '领取任务执行中' };
    this.running = true;
    this.log.info(this.tag, `开始领取（触发：${source}，通道：API）`);
    try {
      const r = await this.claimViaApi();
      this.lastResult = { ...r, source, at: new Date().toISOString() };
      this.state.last_result = this.lastResult;
      if (r.status === 'claimed' || r.status === 'already_claimed') {
        this.state.last_claim_date = today();
      }
      const hist = this.state.claim_history || [];
      hist.unshift({ at: Date.now(), status: r.status, balance: r.balance });
      this.state.claim_history = hist.slice(0, 5);
      this.saveState();
      this.log.info(this.tag, `结果：${r.status}${r.balance ? '，余额 ' + r.balance : ''}`);
      if (r.status === 'claimed' && this.notifier) {
        this.notifier.event(`claim:${this.acc.id}`, `[${this.acc.name || this.acc.id}] 积分已领取`, `今日 +100 积分\n余额：${r.balance || '未知'}\n时间：${new Date().toLocaleString('zh-CN')}`, 60);
      }
      if (!this.stopped) {
        this.refreshTimer = setTimeout(() => { this.refreshTimer = null; this.api.refreshPoints().catch(() => {}); }, 3000);
        this.refreshTimer.unref && this.refreshTimer.unref();
      }
      return { ok: true, ...r };
    } catch (e) {
      this.log.error(this.tag, `异常: ${e.message}`);
      this.lastResult = { status: 'error', error: e.message, source, at: new Date().toISOString() };
      this.state.last_result = this.lastResult;
      this.saveState();
      if (this.notifier) {
        this.notifier.event(`claim-fail:${this.acc.id}`, `[${this.acc.name || this.acc.id}] 积分领取异常`, `原因：${e.message}`, 60);
      }
      return { ok: false, error: e.message };
    } finally {
      this.running = false;
      if (!this.stopped && source !== 'manual') this.scheduleNext(30 * 1000);
    }
  }

  // 查状态 → 领取 → 复核；复核失败不伪装成“领取失败”，而是 indeterminate
  async claimViaApi() {
    let dt = null;
    let queryError = null;
    try {
      dt = await this.api.dayTaskRaw();
      const act = (dt && dt.data && dt.data.activity_data || []).find((a) => (a.jump_url || '').includes('checkTask'));
      if (act && act.action_status === 'completed') {
        await this.api.refreshPoints().catch(() => null);
        return { status: 'already_claimed', balance: this.api.pointsSnapshot().balance };
      }
    } catch (e) {
      queryError = e;
      this.log.warn(this.tag, `查任务状态失败（${e.message}），将尝试领取`);
    }

    const r = await this.api.claimDailyLogin();
    if (r && (r.code === 200 || r.code === 0)) {
      await this.api.refreshPoints().catch(() => {});
      return { status: 'claimed', balance: this.api.pointsSnapshot().balance, detail: r.data || null };
    }

    // 领后复核
    try {
      const dt2 = await this.api.dayTaskRaw();
      const act2 = (dt2 && dt2.data && dt2.data.activity_data || []).find((a) => (a.jump_url || '').includes('checkTask'));
      if (act2 && act2.action_status === 'completed') {
        return { status: 'already_claimed', balance: this.api.pointsSnapshot().balance };
      }
    } catch (e) {
      this.log.warn(this.tag, `领取后复核失败（${e.message}），无法判定结果`);
      return {
        status: 'indeterminate',
        error: `复核失败：${e.message}`,
        claim_response: JSON.stringify(r).slice(0, 120),
      };
    }
    throw new Error('领取接口返回非成功（' + JSON.stringify(r).slice(0, 120) + '）' + (queryError ? `；查询阶段错误：${queryError.message}` : ''));
  }
}

function today() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

module.exports = Scheduler;

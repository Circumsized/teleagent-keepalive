#!/usr/bin/env node
// TeleAgent 保活面板 CLI
//
// 用法：
//   node cli.js status                            # 只读状态（不迁移、不写配置、不建日志）
//   node cli.js login-test --acc <id|序号>        # 真实登录一次并验证 实例/换票/积分
//   node cli.js import-desktop --acc <id|序号> [--desktop-account <客户端账号目录>] [--dir <目录>]
//   node cli.js autostart on|off|status
//
// 通用：--data-dir <目录>  --config <config.json>
// 密码：优先让用户在面板登录；如必须传，用 --password-stdin（从管道读）而不是 --password（会留在进程列表/历史）
'use strict';

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = __dirname;
const Log = require('./lib/log');
const Notifier = require('./lib/notify');
const { AccountManager } = require('./lib/accounts');
const Desktop = require('./lib/desktop');

const TASK_NAME = 'TeleAgentKeepalivePlus';
const KNOWN = new Set(['data-dir', 'config', 'acc', 'index', 'password', 'password-stdin', 'remember', 'dir', 'desktop-account']);

class CliError extends Error {
  constructor(msg, code) { super(msg); this.exitCode = code || 1; }
}

function usage() {
  console.log(`用法：
  node cli.js status                          只读状态（不写配置）
  node cli.js login-test [--acc <id|序号>] [--password-stdin] [--remember]
  node cli.js import-desktop [--acc <id|序号>] [--desktop-account <客户端账号目录>] [--dir <客户端目录>]
  node cli.js autostart on|off|status
通用：--data-dir <目录>  --config <config.json 路径>
提示：避免用 --password（会出现在进程列表与 shell 历史）；用 --password-stdin 从管道读取。`);
}

// 严格参数解析：支持 --k=v / --k v；未知参数与多余位置参数直接报错
function parseArgs(argv) {
  const sub = argv[0] || 'status';
  const opts = {};
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) throw new CliError(`未知参数：${a}`, 2);
    const eq = a.indexOf('=');
    let k;
    let v;
    if (eq > 2) {
      k = a.slice(2, eq);
      v = a.slice(eq + 1);
    } else {
      k = a.slice(2);
      if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) v = argv[++i];
      else v = 'true';
    }
    if (!KNOWN.has(k)) throw new CliError(`未知选项：--${k}`, 2);
    opts[k] = v;
  }
  return { sub, opts };
}

const quietLog = { info() {}, warn() {}, error() {}, debug() {}, tail() { return []; } };

function makeManager(argv, { readOnly }) {
  const { opts } = parseArgs(argv);
  const dataDir = opts['data-dir'] || process.env.TA_DATA_DIR || path.join(ROOT, 'data');
  const cfgPath = opts.config || path.join(dataDir, 'config.json');
  if (!fs.existsSync(cfgPath)) {
    throw new CliError(`未找到配置：${cfgPath}（先运行一次 node server.js 生成，或指定 --data-dir）`);
  }
  const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  const log = readOnly ? quietLog : new Log(dataDir); // status 不建日志目录/不清理旧日志
  const notifier = new Notifier(cfg, log);
  const manager = new AccountManager({
    cfg, cfgPath, dataDir, log, notifier,
    offline: false,
    noAutoStart: true, // 只绑定凭据：不启动保活/积分/轮询/保鲜/电源计划
    readOnly,
  });
  manager.build();
  return { manager, dataDir, cfgPath, opts };
}

function cleanup(manager) {
  for (const c of manager.getAll()) {
    try { c.ka.stop(true); } catch {}
    try { c.auth.stop(); } catch {}
    try { c.scheduler.stop(); } catch {}
    try { c.power.stop(); } catch {}
    if (c.svcTimer) clearInterval(c.svcTimer);
    if (c.bootTimer) clearTimeout(c.bootTimer);
  }
}

// 账号选择：精确 ID 优先，其次序号（--index 显式，或纯数字 acc 回退并提示）
function pickCtx(manager, opts) {
  const list = manager.getAll();
  if (!list.length) return null;
  const acc = opts.acc;
  if (acc) {
    const byId = list.find((c) => c.rec.id === acc);
    if (byId) return byId;
    if (/^\d+$/.test(String(acc))) {
      console.error(`[提示] --acc=${acc} 未匹配任何账号 ID，按序号解析`);
      return list[Number(acc)] || null;
    }
    return null;
  }
  if (opts.index != null) {
    if (!/^\d+$/.test(String(opts.index))) throw new CliError('--index 必须是数字', 2);
    return list[Number(opts.index)] || null;
  }
  return list[0] || null;
}

async function cmdStatus(argv) {
  const { manager } = makeManager(argv, { readOnly: true });
  try {
    for (const c of manager.getAll()) await c.auth.init().catch(() => {});
    console.log(JSON.stringify({ accounts: manager.accountsSummary() }, null, 2));
    return 0;
  } finally {
    cleanup(manager);
  }
}

function readPassword(opts) {
  if (opts['password-stdin'] === 'true') {
    return fs.readFileSync(0, 'utf8').replace(/\r?\n$/, '');
  }
  if (opts.password != null) {
    console.error('[警告] 通过命令行传密码会留在进程列表与 shell 历史，建议改用 --password-stdin');
    return String(opts.password);
  }
  return '';
}

async function cmdLoginTest(argv) {
  const { manager, opts } = makeManager(argv, { readOnly: false });
  let code = 0;
  try {
    const ctx = pickCtx(manager, opts);
    if (!ctx) throw new CliError('账号不存在（用 --acc <id|序号> 或 --index 指定）', 2);
    await ctx.auth.init().catch(() => {});
    const bound = String(ctx.rec.boundAccount || ctx.rec.account || '');
    if (!bound) throw new CliError('该账号尚未登录过任何账号，请先在面板登录一次');
    const masked = ctx.auth.maskAccount(bound);
    let password = readPassword(opts);
    if (!password) {
      if (!ctx.rec.passwordEnc) throw new CliError('未保存密码，请用 --password-stdin 或先在面板登录');
      password = ctx.login.decryptPassword(ctx.rec.passwordEnc);
    }
    console.log(`登录测试：${ctx.auth.name}（${masked}）`);
    // 默认不持久化；仅在显式 --remember 时保存（且身份必须与绑定一致）
    const r = await ctx.auth.loginAndStore(bound, password, { remember: opts.remember === 'true' });
    console.log(`✅ 登录成功，凭据有效期至 ${r.expires_text}${r.days_left != null ? '（剩 ' + r.days_left + ' 天）' : '（不透明令牌）'}`);
    try {
      const ins = await ctx.ka.resolveInstance();
      console.log(`✅ 实例：${ins.id}（status=${ins.status}）`);
    } catch (e) {
      console.log(`❌ 实例查询失败：${e.message}`); code = 1;
    }
    try {
      const url = await ctx.ka.freshConnectUrl();
      console.log(`✅ 换票成功：${String(url).slice(0, 64)}…`);
    } catch (e) {
      console.log(`❌ 换票失败：${e.message}`); code = 1;
    }
    try {
      const p = await ctx.api.refreshPoints();
      console.log(`✅ 积分：${p.balance != null ? p.balance : '未知'}${p.plan ? '（' + p.plan + '）' : ''}`);
    } catch (e) {
      console.log(`❌ 积分查询失败：${e.message}`); code = 1;
    }
    return code;
  } finally {
    cleanup(manager);
  }
}

async function cmdImportDesktop(argv) {
  if (process.platform !== 'win32') throw new CliError('import-desktop 仅支持 Windows（DPAPI）');
  const { manager, opts, dataDir } = makeManager(argv, { readOnly: false });
  try {
    const ctx = pickCtx(manager, opts);
    if (!ctx) throw new CliError('账号不存在（用 --acc <id|序号> 或 --index 指定）', 2);
    const d = await Desktop.importDesktopToken({
      dir: opts.dir,
      accountDir: opts['desktop-account'] || ctx.rec.proxy.desktopAccount || undefined,
      cachePath: path.join(dataDir, '.desktop-key'),
      allowKeyCache: process.env.TA_DESKTOP_KEY_CACHE === '1',
    });
    ctx.rec.proxy.desktopToken = d.token;
    if (d.installId) ctx.rec.proxy.installId = d.installId;
    if (d.deviceId) ctx.rec.proxy.deviceId = d.deviceId;
    ctx.rec.proxy.desktopDir = d.dataDir;
    ctx.rec.proxy.desktopAccount = d.account;
    manager.saveConfig();
    console.log(JSON.stringify({
      ok: true,
      account: ctx.auth.name,
      tenant: String(d.tenant || '').slice(0, 4) + '***',
      source_account: Desktop.maskAccount(d.account),
      exp_text: d.expAt ? new Date(d.expAt * 1000).toLocaleString('zh-CN') : null,
      has_install_id: !!d.installId,
      note: '已写入签名模式凭据并绑定来源（mode=auto 时自动使用）',
    }, null, 2));
    return 0;
  } finally {
    cleanup(manager);
  }
}

function cmdAutostart(argv) {
  if (process.platform !== 'win32') throw new CliError('autostart 仅支持 Windows（Linux/Docker 请用 systemd / restart: unless-stopped）', 2);
  const action = String(argv[1] || '').toLowerCase();
  if (!['on', 'off', 'status'].includes(action)) throw new CliError(`未知动作：${argv[1] || '(空)'}（应为 on/off/status）`, 2);
  const flags = { windowsHide: true, encoding: 'utf8', timeout: 20000 };
  const query = () => spawnSync('schtasks', ['/query', '/tn', TASK_NAME], flags);
  const notFound = (r) => /找不到|cannot find|No tasks|ERROR: The system cannot find/i.test(String((r && (r.stderr || r.stdout)) || ''));
  if (action === 'status') {
    const r = query();
    if (r.error) throw new CliError(`schtasks 执行失败：${r.error.message}`);
    const enabled = r.status === 0;
    console.log(JSON.stringify({ supported: true, enabled, task: TASK_NAME }, null, 2));
    return 0;
  }
  if (action === 'on') {
    const tr = `"${process.execPath}" "${path.join(ROOT, 'server.js')}"`;
    const r = spawnSync('schtasks', ['/create', '/tn', TASK_NAME, '/sc', 'onlogon', '/tr', tr, '/f'], flags);
    if (r.error) throw new CliError(`schtasks 执行失败：${r.error.message}`);
    if (r.status !== 0) throw new CliError('注册计划任务失败：' + String(r.stderr || r.stdout || '').trim().slice(0, 160));
    console.log(`✅ 已开启开机自启（计划任务 ${TASK_NAME}）`);
    return 0;
  }
  // off：任务不存在视为已关闭（幂等）
  const q = query();
  if (q.error) throw new CliError(`schtasks 执行失败：${q.error.message}`);
  if (q.status !== 0 && notFound(q)) {
    console.log(`✅ 开机自启已是关闭状态（任务不存在）`);
    return 0;
  }
  const r = spawnSync('schtasks', ['/delete', '/tn', TASK_NAME, '/f'], flags);
  if (r.error) throw new CliError(`schtasks 执行失败：${r.error.message}`);
  if (r.status !== 0 && !notFound(r)) throw new CliError('删除计划任务失败：' + String(r.stderr || r.stdout || '').trim().slice(0, 160));
  console.log(`✅ 已关闭开机自启（计划任务 ${TASK_NAME}）`);
  return 0;
}

(async () => {
  const argv = process.argv.slice(2);
  let code = 0;
  try {
    const sub = argv[0] || 'status';
    if (sub === 'status') code = await cmdStatus(argv);
    else if (sub === 'login-test') code = await cmdLoginTest(argv);
    else if (sub === 'import-desktop') code = await cmdImportDesktop(argv);
    else if (sub === 'autostart') code = cmdAutostart(argv);
    else if (sub === '-h' || sub === '--help' || sub === 'help') { usage(); code = 0; }
    else { usage(); code = 2; }
  } catch (e) {
    console.error('❌ ' + (e && e.message || e));
    code = e instanceof CliError ? e.exitCode : 1;
  }
  process.exit(code);
})();

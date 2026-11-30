'use strict';
// 离线冒烟自检：不依赖外网、不触碰真实平台
//   npm test  →  node test/smoke.js
//
// 覆盖：
//  A. 反代（本地 mock 上游）：鉴权隔离 / 401 不重试不崩溃 / SSE 透传 / 413 / 429 队列 / 客户端断开取消
//  B. 账号管理器：loopback 开放语义 / 密钥路由 / 禁用-启用生命周期 / 迁移（含防复活）
//  C. 凭据：.secret 损坏拒绝覆盖 / 加解密往返
//  D. 签名与闸门：两轮 HMAC 结构断言 / Gate 串行与队列上限
//  E. 服务（离线进程）：状态接口 / 404-400 语义 / 离线闸 / 禁用账号 / 面板 Basic 限流
//  F. 配置损坏 fail-closed（进程拒绝启动）
const assert = require('assert');
const { spawn, spawnSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const quiet = { info() {}, warn() {}, error() {}, debug() {}, tail() { return []; } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function listen(server, port = 0) {
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server.address().port)));
}
// 动态端口：避免与遗留进程/CI 并发冲突
async function freePort() {
  const s = http.createServer();
  const p = await listen(s);
  await new Promise((r) => s.close(r));
  return p;
}
function tmp(prefix) { return fs.mkdtempSync(path.join(os.tmpdir(), prefix)); }

// ================= A. mock 上游 + Proxy =================
const hits = { chat: 0, stream: 0, slow: 0, vision: 0, images: 0, default: 0 };
let slowClosed = 0;
let lastVision = null;
let lastImages = null;
let lastDefault = null;
const mock = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks).toString('utf8');
    const url = String(req.url || '');
    if (url.includes('/images/generations')) {
      hits.images++;
      lastImages = { headers: req.headers, body };
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ data: [] }));
      return;
    }
    if (body.includes('"model":"vision-standard"')) {
      hits.vision++;
      lastVision = { headers: req.headers, body };
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    if (body.includes('"stream":true')) {
      hits.stream++;
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      res.write('data: a\n\n');
      setTimeout(() => { res.write('data: b\n\n'); res.end(); }, 50);
      return;
    }
    if (body.includes('"slow":true')) {
      hits.slow++;
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      const t = setInterval(() => res.write('data: tick\n\n'), 100);
      res.on('close', () => { slowClosed++; clearInterval(t); });
      setTimeout(() => { clearInterval(t); try { res.end(); } catch {} }, 1200);
      return;
    }
    // —— 以下为鉴权矩阵默认分支 ——
    hits.default++;
    lastDefault = { headers: req.headers, body };
    const xt = String(req.headers['x-token'] || '');
    const ck = String(req.headers.cookie || '');
    if (xt.startsWith('NewTen:')) { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"ok":"refreshed"}'); return; }
    if (ck.includes('operationToken=NEWTOKEN')) { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"ok":"relogined"}'); return; }
    if (body.includes('"plain":true')) { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"ok":"plain"}'); return; }
    if (body.includes('"retry105":true')) { res.writeHead(401, { 'Content-Type': 'application/json' }); res.end('{"error":{"code":40105,"message":"suspect"}}'); return; }
    hits.chat++;
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: { code: 401, message: 'bad token' } }));
  });
});

async function testProxy() {
  const mockPort = await listen(mock);
  process.env.TA_PROXY_UPSTREAM = 'http://127.0.0.1:' + mockPort;
  const { Proxy } = require('../lib/proxy');

  const fakeCtx = {
    rec: { id: 'a1', proxy: { enabled: true, apiKey: 'acc-key', mode: 'cookie', desktopToken: '', installId: '', deviceId: '' } },
    auth: { jwt: 'T'.repeat(48), name: 'fake', hasSavedCreds: () => false, forceRelogin: async () => { throw new Error('no saved creds'); } },
    proxyUsage: { requests: 0, errors: 0, lastAt: null },
  };
  const signedCtx = {
    rec: { id: 'a2', proxy: { enabled: true, apiKey: 'signed-key', mode: 'signed', desktopToken: 'TenX:eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE3MDB9.c2lnc2Vn', installId: 'inst_s', deviceId: 'dev_s' } },
    auth: { jwt: null, name: 'signed', hasSavedCreds: () => false, forceRelogin: async () => { throw new Error('no saved creds'); } },
    proxyUsage: { requests: 0, errors: 0, lastAt: null },
  };
  // 可重登的 cookie 账号（401 重试矩阵用）
  let reloginCalls = 0;
  const reloginCtx = {
    rec: { id: 'a3', proxy: { enabled: true, apiKey: 'relogin-key', mode: 'cookie', desktopToken: '', installId: '', deviceId: '' } },
    auth: {
      jwt: 'OLDCOOKIE' + 'x'.repeat(40), name: 'relogin',
      hasSavedCreds: () => true,
      forceRelogin: async () => {
        reloginCalls++;
        reloginCtx.auth.jwt = 'NEWTOKEN' + 'x'.repeat(40);
      },
    },
    proxyUsage: { requests: 0, errors: 0, lastAt: null },
  };
  const fakeMgr = {
    // 模拟真实语义：已配置 key（acc-key）时，空 key 即使来自回环也拒绝
    resolveProxyAccount(key, loop) {
      if (key === 'acc-key') return { ctx: fakeCtx };
      if (key === 'signed-key') return { ctx: signedCtx };
      if (key === 'relogin-key') return { ctx: reloginCtx };
      if (!key && loop && !fakeMgr.keysConfigured) return { ctx: fakeCtx };
      return null;
    },
    keysConfigured: true,
    noteProxy() {},
    proxyActiveCtxs: () => [fakeCtx, signedCtx, reloginCtx],
  };
  const cfg = { proxy: { enabled: true, key: '', maxConcurrent: 1, minIntervalMs: 0, maxQueue: 1, bodyLimitMB: 1, maxDurationMs: 15000 } };
  const proxy = new Proxy({ manager: fakeMgr, cfg, log: quiet, offline: false });
  const srv = http.createServer((req, res) => {
    proxy.handle(req, res, new URL(req.url, 'http://x')).catch(() => { try { res.destroy(); } catch {} });
  });
  const pp = await listen(srv);
  const P = 'http://127.0.0.1:' + pp;
  const H = { Authorization: 'Bearer acc-key', 'Content-Type': 'application/json' };

  try {
    // A1 鉴权隔离
    let r = await fetch(P + '/v1/models');
    assert.strictEqual(r.status, 401, '无 key 应 401');
    r = await fetch(P + '/v1/models', { headers: H });
    assert.strictEqual(r.status, 200, '带 key 应 200');
    const models = await r.json();
    assert.ok(models.data.some((m) => m.id === 'chat-pro'));

    // A2 401 不重试、不崩溃（无已存密码 → 不重登、不二次请求）
    const before = hits.chat;
    r = await fetch(P + '/v1/chat/completions', { method: 'POST', headers: H, body: JSON.stringify({ model: 'chat-pro', messages: [] }) });
    assert.strictEqual(r.status, 401, '上游 401 应原样返回');
    assert.strictEqual(hits.chat - before, 1, '401 不应重试（无密码时上游命中应恰好 1 次）');
    r = await fetch(P + '/v1/models', { headers: H });
    assert.strictEqual(r.status, 200, '401 之后进程仍存活');

    // A3 SSE 透传
    r = await fetch(P + '/v1/chat/completions', { method: 'POST', headers: H, body: JSON.stringify({ model: 'chat-pro', stream: true, messages: [] }) });
    assert.strictEqual(r.status, 200);
    assert.ok(/text\/event-stream/.test(r.headers.get('content-type') || ''));
    const text = await r.text();
    assert.ok(text.includes('data: a') && text.includes('data: b'), 'SSE 块应完整透传');

    // A4 413（bodyLimitMB=1）
    r = await fetch(P + '/v1/chat/completions', { method: 'POST', headers: H, body: 'x'.repeat(1200 * 1024) });
    assert.strictEqual(r.status, 413, '超限应 413');
    r = await fetch(P + '/v1/models', { headers: H });
    assert.strictEqual(r.status, 200, '413 之后连接仍可用');

    // A5 队列上限 429（并发 1 + 队列 1）
    const slow = () => fetch(P + '/v1/chat/completions', { method: 'POST', headers: H, body: JSON.stringify({ slow: true, messages: [] }) });
    const rs = await Promise.all([slow(), slow(), slow()]);
    const codes = rs.map((x) => x.status).sort();
    assert.deepStrictEqual(codes, [200, 200, 429], '第 3 个并发应 429（实际 ' + codes.join(',') + '）');

    // A6 客户端断开 → 上游取消（先等 A5 的慢请求真正结束，确保本轮处于在途状态）
    for (let i = 0; i < 40; i++) {
      const g = proxy.gates.get('a1');
      if (!g || (g.active === 0 && g.queue.length === 0)) break;
      await sleep(100);
    }
    const ac = new AbortController();
    const slowBefore = hits.slow;
    slowClosed = 0;
    const p1 = fetch(P + '/v1/chat/completions', { method: 'POST', headers: H, body: JSON.stringify({ slow: true, messages: [] }), signal: ac.signal }).catch(() => 'aborted');
    await sleep(250);
    ac.abort();
    await p1;
    await sleep(500);
    assert.strictEqual(hits.slow - slowBefore, 1, '本轮应恰好命中上游 1 次');
    assert.ok(slowClosed >= 1, '客户端断开后上游连接应被销毁');

    // A7 视觉适配（cookie 模式）：带图 → vision-standard + temperature 0.2
    const vbody = JSON.stringify({ model: 'chat-pro', messages: [{ role: 'user', content: [{ type: 'text', text: 'hi' }, { type: 'image_url', image_url: { url: 'data:image/png;base64,AA==' } }] }] });
    const vBefore = hits.vision;
    r = await fetch(P + '/v1/chat/completions', { method: 'POST', headers: H, body: vbody });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(hits.vision - vBefore, 1, '应走视觉适配分支');
    assert.ok(lastVision.body.includes('"model":"vision-standard"'), '模型应切换 vision-standard');
    assert.ok(lastVision.body.includes('"temperature":0.2'), '应补 temperature 0.2');

    // A8 签名模式视觉：run-unit=tool_call + 两轮签名头
    r = await fetch(P + '/v1/chat/completions', { method: 'POST', headers: { Authorization: 'Bearer signed-key', 'Content-Type': 'application/json' }, body: vbody });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(lastVision.headers['x-teleai-run-unit-type'], 'tool_call');
    assert.ok(/^[0-9a-f]{64}$/.test(lastVision.headers['x-superagent-signature'] || ''), '应带 64 位签名');
    assert.ok(String(lastVision.headers['x-token'] || '').startsWith('TenX:'), '应带 X-Token');

    // A9 生图适配（签名模式）：默认参数补齐 + 生图专用头
    r = await fetch(P + '/v1/images/generations', { method: 'POST', headers: { Authorization: 'Bearer signed-key', 'Content-Type': 'application/json' }, body: JSON.stringify({ prompt: '一只熊猫' }) });
    assert.strictEqual(r.status, 200);
    const ib = lastImages.body;
    assert.ok(ib.includes('"model":"image-generation-pro"'));
    assert.ok(ib.includes('"response_format":"b64_json"'));
    assert.ok(ib.includes('"stream":false'));
    assert.ok(ib.includes('"watermark":false'));
    assert.ok(ib.includes('"sequential_image_generation":"disabled"'));
    assert.ok(ib.includes('"size":"2048x2048"'));
    assert.strictEqual(lastImages.headers.authorization, undefined, '生图端点不得带 Authorization');
    assert.strictEqual(lastImages.headers.accept, undefined, '生图端点不得带 Accept');
    assert.strictEqual(lastImages.headers['user-agent'], 'Go-http-client/1.1');
    assert.strictEqual(lastImages.headers['x-teleai-run-unit-type'], 'tool_call');
    assert.ok(/^[0-9a-f]{64}$/.test(lastImages.headers['x-superagent-signature'] || ''), '生图应带签名');
    assert.ok(String(lastImages.headers['x-superagent-install-id'] || '').length > 0, '应带 install-id');
    assert.ok(String(lastImages.headers['x-superagent-device-id'] || '').length > 0, '应带 device-id');
    assert.ok(String(lastImages.headers['x-superagent-nonce'] || '').length > 0, '应带 nonce');
    assert.ok(String(lastImages.headers['x-superagent-timestamp'] || '').length > 0, '应带 timestamp');
    assert.strictEqual(lastImages.headers['x-superagent-sign-version'], 'v1');

    // A10 生图尺寸过小 → 本地 400（避免浪费额度）
    r = await fetch(P + '/v1/images/generations', { method: 'POST', headers: H, body: JSON.stringify({ prompt: 'x', size: '1024x1024' }) });
    assert.strictEqual(r.status, 400);

    // A11 mediaEnabled=false → 生图与带图聊天一律 403
    const cfg2 = JSON.parse(JSON.stringify(cfg));
    cfg2.proxy.mediaEnabled = false;
    const proxy2 = new Proxy({ manager: fakeMgr, cfg: cfg2, log: quiet, offline: false });
    const srv2 = http.createServer((q, s) => { proxy2.handle(q, s, new URL(q.url, 'http://x')).catch(() => { try { s.destroy(); } catch {} }); });
    const pp2 = await listen(srv2);
    const P2 = 'http://127.0.0.1:' + pp2;
    try {
      assert.strictEqual((await fetch(P2 + '/v1/images/generations', { method: 'POST', headers: H, body: JSON.stringify({ prompt: 'x' }) })).status, 403);
      assert.strictEqual((await fetch(P2 + '/v1/chat/completions', { method: 'POST', headers: H, body: vbody })).status, 403);
      // 纯文本聊天不受媒体总闸影响
      assert.strictEqual((await fetch(P2 + '/v1/chat/completions', { method: 'POST', headers: H, body: JSON.stringify({ plain: true, messages: [] }) })).status, 200);
      // 非法 JSON 的生图请求也必须 fail-closed（在解析前拒绝）
      assert.strictEqual((await fetch(P2 + '/v1/images/generations', { method: 'POST', headers: H, body: 'not-json' })).status, 403);
      // 相似路径不得被误分类为生图（不会被媒体策略 403；按普通端点转发）
      assert.strictEqual((await fetch(P2 + '/v1/images/generationsX', { method: 'POST', headers: H, body: JSON.stringify({ prompt: 'x' }) })).status, 200);
    } finally { await new Promise((x) => srv2.close(x)); }

    // A12 签名模式 401 自动重取（成功 → 重试一次；失败/相同 token/开关关闭 → 不重试）
    const OLD_TOKEN = signedCtx.rec.proxy.desktopToken;
    const NEW_TOKEN = 'NewTen:eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE3MDB9.c2lnc2Vn';
    let refreshCalls = 0;
    const startMini = async (proxyInst) => {
      const srvx = http.createServer((q, s) => { proxyInst.handle(q, s, new URL(q.url, 'http://x')).catch(() => { try { s.destroy(); } catch {} }); });
      const port = await listen(srvx);
      return { srv: srvx, base: 'http://127.0.0.1:' + port };
    };
    let mini = await startMini(new Proxy({ manager: fakeMgr, cfg: JSON.parse(JSON.stringify(cfg)), log: quiet, offline: false }));
    try {
      // 本实例用于验证无 hook 时不会自愈（保持 401），随后关闭
      r = await fetch(mini.base + '/v1/chat/completions', { method: 'POST', headers: { Authorization: 'Bearer signed-key', 'Content-Type': 'application/json' }, body: JSON.stringify({ messages: [] }) });
      assert.strictEqual(r.status, 401);
    } finally { await new Promise((x) => mini.srv.close(x)); }
    const proxySigInst = new Proxy({ manager: fakeMgr, cfg: JSON.parse(JSON.stringify(cfg)), log: quiet, offline: false });
    proxySigInst.onDesktopRefresh = async () => { refreshCalls++; signedCtx.rec.proxy.desktopToken = NEW_TOKEN; return NEW_TOKEN; };
    mini = await startMini(proxySigInst);
    try {
      const d0 = hits.default;
      r = await fetch(mini.base + '/v1/chat/completions', { method: 'POST', headers: { Authorization: 'Bearer signed-key', 'Content-Type': 'application/json' }, body: JSON.stringify({ messages: [] }) });
      assert.strictEqual(r.status, 200, '重取成功应返回 200');
      assert.strictEqual(refreshCalls, 1, '应触发一次桌面重取');
      assert.strictEqual(hits.default - d0, 2, '两次上游尝试均应计入默认分支');
    } finally { await new Promise((x) => mini.srv.close(x)); }

    // 关闭自动重取 → 只命中 1 次并返回 401
    signedCtx.rec.proxy.desktopToken = OLD_TOKEN;
    const cfgNo = JSON.parse(JSON.stringify(cfg));
    cfgNo.proxy.autoRefreshDesktop = false;
    let calledNo = 0;
    const proxyNo = new Proxy({ manager: fakeMgr, cfg: cfgNo, log: quiet, offline: false });
    proxyNo.onDesktopRefresh = async () => { calledNo++; return NEW_TOKEN; };
    mini = await startMini(proxyNo);
    try {
      const d1 = hits.default;
      r = await fetch(mini.base + '/v1/chat/completions', { method: 'POST', headers: { Authorization: 'Bearer signed-key', 'Content-Type': 'application/json' }, body: JSON.stringify({ messages: [] }) });
      assert.strictEqual(r.status, 401);
      assert.strictEqual(calledNo, 0, 'autoRefreshDesktop=false 时不得重取');
      assert.strictEqual(hits.default - d1, 1);
    } finally { await new Promise((x) => mini.srv.close(x)); }

    // 返回相同 token → 不重试
    signedCtx.rec.proxy.desktopToken = OLD_TOKEN;
    const proxySame = new Proxy({ manager: fakeMgr, cfg: JSON.parse(JSON.stringify(cfg)), log: quiet, offline: false });
    proxySame.onDesktopRefresh = async () => OLD_TOKEN;
    mini = await startMini(proxySame);
    try {
      const d2 = hits.default;
      r = await fetch(mini.base + '/v1/chat/completions', { method: 'POST', headers: { Authorization: 'Bearer signed-key', 'Content-Type': 'application/json' }, body: JSON.stringify({ messages: [] }) });
      assert.strictEqual(r.status, 401);
      assert.strictEqual(hits.default - d2, 1, 'token 未变化时不应重试');
    } finally { await new Promise((x) => mini.srv.close(x)); }
    signedCtx.rec.proxy.desktopToken = OLD_TOKEN;

    // A13 Cookie 401 重登重试：成功（第二次使用新 Cookie）、失败、风控码不重试
    reloginCalls = 0;
    reloginCtx.auth.jwt = 'OLDCOOKIE' + 'x'.repeat(40);
    const d3 = hits.default;
    r = await fetch(P + '/v1/chat/completions', { method: 'POST', headers: { Authorization: 'Bearer relogin-key', 'Content-Type': 'application/json' }, body: JSON.stringify({ messages: [] }) });
    assert.strictEqual(r.status, 200, '重登成功应 200');
    assert.strictEqual(reloginCalls, 1);
    assert.strictEqual(hits.default - d3, 2, '应两次上游（旧 401 + 新 200）');

    const d4 = hits.default;
    const callsBefore = reloginCalls;
    reloginCtx.auth.jwt = 'OLDCOOKIE' + 'x'.repeat(40); // 复位：确保本轮先收到 401
    r = await fetch(P + '/v1/chat/completions', { method: 'POST', headers: { Authorization: 'Bearer relogin-key', 'Content-Type': 'application/json' }, body: JSON.stringify({ retry105: true, messages: [] }) });
    assert.strictEqual(r.status, 401);
    assert.strictEqual(reloginCalls, callsBefore, '40105 属风控码，不得触发重登');
    assert.strictEqual(hits.default - d4, 1);

    // A14 visionSwitch=false：模型与温度不被改写（走默认鉴权分支 401，且 body 保持原样）
    const cfgV = JSON.parse(JSON.stringify(cfg));
    cfgV.proxy.visionSwitch = false;
    const proxyV = new Proxy({ manager: fakeMgr, cfg: cfgV, log: quiet, offline: false });
    mini = await startMini(proxyV);
    try {
      const vBefore2 = hits.vision;
      r = await fetch(mini.base + '/v1/chat/completions', { method: 'POST', headers: H, body: vbody });
      assert.strictEqual(r.status, 401, '未切换视觉模型 → 默认鉴权分支');
      assert.strictEqual(hits.vision, vBefore2, '不应进入视觉分支');
      assert.ok(lastDefault.body.includes('"model":"chat-pro"'), '模型应保持原值');
    } finally { await new Promise((x) => mini.srv.close(x)); }

    // A15 imageDefaults=false：调用方参数保留（仍做尺寸校验）
    const cfgI = JSON.parse(JSON.stringify(cfg));
    cfgI.proxy.imageDefaults = false;
    const proxyI = new Proxy({ manager: fakeMgr, cfg: cfgI, log: quiet, offline: false });
    mini = await startMini(proxyI);
    try {
      r = await fetch(mini.base + '/v1/images/generations', { method: 'POST', headers: H, body: JSON.stringify({ prompt: 'x', model: 'custom-model', size: '2048x2048' }) });
      assert.strictEqual(r.status, 200);
      assert.ok(lastImages.body.includes('"model":"custom-model"'), '未开启默认参数时不得覆盖 model');
      assert.ok(!lastImages.body.includes('"response_format":"b64_json"'), '未开启默认参数时不得补 response_format');
      // 尺寸格式非法仍应 400
      assert.strictEqual((await fetch(mini.base + '/v1/images/generations', { method: 'POST', headers: H, body: JSON.stringify({ prompt: 'x', size: '2048X2048' }) })).status, 400);
    } finally { await new Promise((x) => mini.srv.close(x)); }
  } finally {
    await new Promise((r) => srv.close(r));
    await new Promise((r) => mock.close(r));
  }
}

// ================= B. 账号管理器 =================
async function testManager() {
  const { AccountManager } = require('../lib/accounts');
  const D = tmp('ta-mgr-');
  const cfg = {
    accounts: [{
      id: 'm1', name: 'M1', account: 'h1m', passwordEnc: 'v1:x', enabled: true,
      keepalive: { enabled: false }, points: { catchup_on_start: false }, power: {},
      proxy: { enabled: true, apiKey: '', mode: 'auto' },
    }],
    proxy: { enabled: true, key: '' }, notify: {},
  };
  fs.writeFileSync(path.join(D, 'config.json'), JSON.stringify(cfg));
  const mgr = new AccountManager({
    cfg: JSON.parse(JSON.stringify(cfg)), cfgPath: path.join(D, 'config.json'), dataDir: D,
    log: quiet, notifier: { event: async () => {} }, offline: true, noAutoStart: true,
  });
  try {
    mgr.build();
    // B1 开放语义：无 key 仅 loopback
    assert.ok(mgr.resolveProxyAccount('', true) && mgr.resolveProxyAccount('', true).ctx, '无 key 时 loopback 应可用');
    assert.strictEqual(mgr.resolveProxyAccount('', false), null, '无 key 时非 loopback 必须拒绝');
    // B2 全局/账号密钥路由
    mgr.cfg.proxy.key = 'gkey';
    assert.ok(mgr.resolveProxyAccount('gkey', false).ctx, '全局 key 应命中');
    assert.strictEqual(mgr.resolveProxyAccount('wrong', false), null);
    mgr.updateAccount('m1', { proxy: { apiKey: 'k1' } });
    assert.ok(mgr.resolveProxyAccount('k1', false).ctx, '账号 key 应命中');
    // B3 禁用→启用生命周期
    mgr.updateAccount('m1', { enabled: false });
    assert.strictEqual(mgr.getAll().length, 0, '禁用后不应有运行上下文');
    assert.strictEqual(mgr.resolveProxyAccount('k1', false), null, '禁用账号的 key 必须失效');
    let sum = mgr.accountsSummary();
    assert.strictEqual(sum.length, 1, '禁用账号仍应出现在管理列表');
    assert.strictEqual(sum[0].enabled, false);
    assert.strictEqual(mgr.getCtx('m1'), null);
    mgr.updateAccount('m1', { enabled: true });
    sum = mgr.accountsSummary();
    assert.strictEqual(sum[0].enabled, true, '重新启用应生效');
    assert.ok(mgr.getCtx('m1'), '重新启用后应有运行上下文');
    // B4 默认配置深拷贝隔离：两个账号的 proxy 对象不应共享
    const { defaultAccount } = require('../lib/accounts');
    const a = defaultAccount(); const b = defaultAccount();
    a.proxy.apiKey = 'x';
    assert.strictEqual(b.proxy.apiKey, '', 'defaultAccount 每次应返回全新对象');
    // B6 noAutoStart：不得创建电源/保鲜定时器（CLI 可能触发真实重启的回归点）
    const c0 = mgr.getAll()[0];
    assert.strictEqual(c0.power.planTimer, undefined, 'noAutoStart 不得创建重启计划定时器');
    assert.strictEqual(c0.auth.disableTimers, true, 'noAutoStart 不得创建保鲜定时器');
    // B7 原型污染防护
    assert.throws(() => mgr.stateOf('__proto__'), /非法/);
    assert.notStrictEqual(mgr._normalizeRec({ id: '__proto__', account: 'h' }).id, '__proto__');
  } finally {
    for (const c of mgr.getAll()) { c.ka.stop(true); c.auth.stop(); c.scheduler.stop(); c.power.stop(); }
    fs.rmSync(D, { recursive: true, force: true });
  }

  // B5 迁移 + 防复活
  const D2 = tmp('ta-mig-');
  fs.writeFileSync(path.join(D2, 'config.json'), JSON.stringify({
    auth: { account: 'h1legacy', passwordEnc: 'v1:x', autoRelogin: true, reloginDays: 7 },
    token_file: '',
  }));
  fs.writeFileSync(path.join(D2, 'state.json'), JSON.stringify({ last_claim_date: '2026-11-01', claim_history: [{ status: 'claimed' }] }));
  const m2 = new AccountManager({
    cfg: JSON.parse(fs.readFileSync(path.join(D2, 'config.json'), 'utf8')),
    cfgPath: path.join(D2, 'config.json'), dataDir: D2, log: quiet,
    notifier: { event: async () => {} }, offline: true,
  });
  assert.strictEqual(m2.cfg.accounts.length, 1);
  assert.strictEqual(m2.cfg.accounts[0].id, 'default');
  assert.strictEqual(m2.cfg.accounts[0].account, 'h1legacy');
  assert.strictEqual(m2.cfg.migration_version, 2);
  assert.strictEqual(m2.state.accounts.default.last_claim_date, '2026-11-01', '旧扁平 state 应迁入默认账号');
  // 删除迁移账号后重启不得复活
  m2.removeAccount('default');
  const m3 = new AccountManager({
    cfg: JSON.parse(fs.readFileSync(path.join(D2, 'config.json'), 'utf8')),
    cfgPath: path.join(D2, 'config.json'), dataDir: D2, log: quiet,
    notifier: { event: async () => {} }, offline: true,
  });
  assert.strictEqual(m3.cfg.accounts.length, 0, '删除迁移账号后重启不应再次迁移');
  fs.rmSync(D2, { recursive: true, force: true });
}

// ================= C. .secret 与密码加解密 =================
function testSecret() {
  const Login = require('../lib/login');
  const D = tmp('ta-secret-');
  fs.writeFileSync(path.join(D, '.secret'), 'garbage');
  const login = new Login(D, quiet, D);
  assert.throws(() => login.encryptPassword('pw'), /损坏/, '.secret 损坏时必须拒绝覆盖并报错');
  assert.strictEqual(fs.readFileSync(path.join(D, '.secret'), 'utf8'), 'garbage', '拒绝覆盖时不得改写密钥文件');

  const D2 = tmp('ta-secret2-');
  const login2 = new Login(D2, quiet, D2);
  const blob = login2.encryptPassword('pw-123');
  assert.ok(blob.startsWith('v1:'));
  assert.strictEqual(login2.decryptPassword(blob), 'pw-123');
  if (process.platform !== 'win32') {
    assert.strictEqual(fs.statSync(path.join(D2, '.secret')).mode & 0o777, 0o600);
  }
  assert.throws(() => login2.decryptPassword('v2:aa:bb:cc'), /版本/);
  fs.rmSync(D, { recursive: true, force: true });
  fs.rmSync(D2, { recursive: true, force: true });
}

// ================= C2. CookieJar 语义（重复/删除 Cookie 不覆盖有效票据） =================
function testCookieJar() {
  const { CookieJar } = require('../lib/login');
  const jar = new CookieJar();
  jar.absorb(
    {
      headers: {
        getSetCookie: () => [
          'operationToken=VALIDTOKEN; Domain=.teleai.com.cn; Path=/',
          'operationToken=; Domain=agent.teleai.com.cn; Path=/',
        ],
      },
    },
    'https://agent.teleai.com.cn/superCowork/sapi/cowork/auth',
  );
  assert.strictEqual(jar.get('operationToken'), 'VALIDTOKEN', '删除型 cookie 不应覆盖有效票据');
  jar.absorb(
    { headers: { getSetCookie: () => ['operationToken=; Domain=.teleai.com.cn; Path=/'] } },
    'https://agent.teleai.com.cn/x',
  );
  assert.strictEqual(jar.get('operationToken'), '', '同域删除应生效');
}

// ================= C3. 不透明令牌主动刷新（proactiveRefreshHours） =================
async function testProactiveRefresh() {
  const Auth = require('../lib/auth');
  const D = tmp('ta-auth-');
  let calls = 0;
  const stubLogin = {
    jwtPath: () => path.join(D, 'jwt.txt'),
    decryptPassword: () => 'pw',
    loginByPassword: async () => { calls++; return { operationToken: 'B'.repeat(48) }; },
  };
  const base = { id: 'x', name: 'X', account: 'u', passwordEnc: 'v1:aa:bb:cc', autoRelogin: true, reloginDays: 7 };
  const mk = (hours) => {
    const auth = new Auth({ account: { ...base, proactiveRefreshHours: hours }, login: stubLogin, log: quiet, dataDir: D, saveConfig() {} });
    auth.jwt = 'A'.repeat(48);
    auth.jwtExp = null;
    auth.lastLoginAt = Date.now() - 2 * 3600 * 1000;
    auth.lastReloginCheck = 0;
    return auth;
  };
  const a1 = mk(1);
  await a1.ensureFresh();
  assert.strictEqual(calls, 1, 'proactiveRefreshHours=1 且已超时应主动重登');
  assert.ok(a1.jwt.startsWith('B'));
  assert.strictEqual(a1.acc.passwordEnc, 'v1:aa:bb:cc', '主动刷新不得清空已存密码（否则后续无法再刷新）');
  assert.strictEqual(a1.acc.boundAccount, 'u', '登录后应固定绑定身份');
  // 模拟 12h 周期检查已消费：主动刷新仍应按时触发（不被节流吞掉）
  a1.lastLoginAt = Date.now() - 2 * 3600 * 1000;
  a1.lastReloginCheck = Date.now();
  await a1.ensureFresh();
  assert.strictEqual(calls, 2, '主动刷新不应被 12h 节流阻断');
  // 退出登录：清凭据但保留绑定身份，并撤销桌面 Token
  a1.acc.proxy = { desktopToken: 'TKN' };
  await a1.clearLogin();
  assert.strictEqual(a1.acc.boundAccount, 'u', '清除登录不得清空绑定身份');
  assert.strictEqual(a1.acc.proxy.desktopToken, '', '清除登录必须撤销桌面 Token');
  const a2 = mk(0);
  await a2.ensureFresh();
  assert.strictEqual(calls, 2, 'proactiveRefreshHours=0 时不应主动重登');
  a1.stop(); a2.stop();
  fs.rmSync(D, { recursive: true, force: true });
}

// ================= C4. 桌面导入缺目录 → 明确报错 =================
async function testDesktopImportMissingDir() {
  const Desktop = require('../lib/desktop');
  const D = tmp('ta-desktop-');
  await assert.rejects(() => Desktop.importDesktopToken({ dir: D }), /未找到/);
  fs.rmSync(D, { recursive: true, force: true });
}

// ================= C4b. 桌面合成解密（绕过 DPAPI，缓存密钥路径） =================
function aesTokenFixture(key, token) {
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const ct = Buffer.concat([c.update(token, 'utf8'), c.final()]);
  return Buffer.concat([Buffer.from('v10'), nonce, ct, c.getAuthTag()]).toString('base64');
}

function makeDesktopFixture(root, account, token, key) {
  const accDir = path.join(root, 'users', account, 'app-auth');
  fs.mkdirSync(accDir, { recursive: true });
  fs.writeFileSync(path.join(accDir, 'token.json'), JSON.stringify({ encryptedToken: aesTokenFixture(key, token) }));
  fs.mkdirSync(path.join(root, 'app-auth'), { recursive: true });
  fs.writeFileSync(path.join(root, 'app-auth', 'device-meta.json'), JSON.stringify({ deviceId: 'dev_fixture', installId: 'inst_fixture' }));
}

async function testDesktopImportHappyPath() {
  const Desktop = require('../lib/desktop');
  const D = tmp('ta-desktop-ok-');
  const key = crypto.randomBytes(32);
  const token = 'TenD:eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE3MDAwMDAwMDB9.c2ln';
  const cachePath = path.join(D, '.desktop-key');
  fs.writeFileSync(cachePath, JSON.stringify({ k: key.toString('hex'), src: path.resolve(D) }));
  makeDesktopFixture(D, 'v1_public_test', token, key);
  const r = await Desktop.importDesktopToken({ dir: D, cachePath, allowKeyCache: true });
  assert.strictEqual(r.token, token);
  assert.strictEqual(r.tenant, 'TenD');
  assert.strictEqual(r.deviceId, 'dev_fixture');
  assert.strictEqual(r.installId, 'inst_fixture');
  assert.strictEqual(r.account, 'v1_public_test');
  // 多客户端账号且未指定来源 → fail-closed
  makeDesktopFixture(D, 'v1_public_second', token, key);
  await assert.rejects(() => Desktop.importDesktopToken({ dir: D, cachePath, allowKeyCache: true }), /检测到 \d+ 个客户端账号/);
  const r2 = await Desktop.importDesktopToken({ dir: D, accountDir: 'v1_public_test', cachePath, allowKeyCache: true });
  assert.strictEqual(r2.account, 'v1_public_test');
  fs.rmSync(D, { recursive: true, force: true });
}

// ================= C5. CLI status（离线） =================
function testCliStatus() {
  const D = tmp('ta-cli-');
  const cfgText = JSON.stringify({
    accounts: [{ id: 'c1', name: 'CLI号', account: 'h1c', keepalive: { enabled: false }, proxy: { enabled: false } }],
    notify: {},
  });
  fs.writeFileSync(path.join(D, 'config.json'), cfgText);
  const r = spawnSync(process.execPath, ['cli.js', 'status', '--data-dir', D], {
    cwd: ROOT, encoding: 'utf8', timeout: 20000,
    env: { ...process.env, TA_OFFLINE: '', TA_PROXY_UPSTREAM: '' },
  });
  assert.strictEqual(r.status, 0, 'CLI 退出码应为 0\n' + (r.stderr || ''));
  const out = JSON.parse(r.stdout);
  assert.strictEqual(out.accounts.length, 1);
  assert.strictEqual(out.accounts[0].name, 'CLI号');
  // 只读契约：不得改写配置、不得创建日志目录
  assert.strictEqual(fs.readFileSync(path.join(D, 'config.json'), 'utf8'), cfgText, 'CLI status 不得改写配置');
  assert.ok(!fs.existsSync(path.join(D, 'logs')), 'CLI status 不得创建日志目录');
  // 参数解析：--k=v 形式可用；未知参数退出码 2
  const r2 = spawnSync(process.execPath, ['cli.js', 'status', '--data-dir', D, '--acc=c1'], { cwd: ROOT, encoding: 'utf8', timeout: 20000, env: { ...process.env, TA_OFFLINE: '', TA_PROXY_UPSTREAM: '' } });
  assert.strictEqual(r2.status, 0, '--acc=c1 应被正确解析');
  const r3 = spawnSync(process.execPath, ['cli.js', 'status', '--data-dir', D, '--bogus', 'x'], { cwd: ROOT, encoding: 'utf8', timeout: 20000, env: { ...process.env, TA_OFFLINE: '', TA_PROXY_UPSTREAM: '' } });
  assert.strictEqual(r3.status, 2, '未知参数应退出码 2');
  fs.rmSync(D, { recursive: true, force: true });
}

// ================= D. 签名与闸门 =================
async function testSignatureAndGate() {
  const { computeSignature, Gate } = require('../lib/proxy');
  const token = 'Ten123:eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE3MDB9.c2lnc2Vn';
  const body = Buffer.from('{"model":"chat-pro"}');
  const sig = computeSignature(token, 'POST', '/superCowork/sapi/api/v1/chat/completions', 1700000000, 'n-1', body, { installId: 'inst_x', appVersion: '2.5.0' });
  assert.ok(/^[0-9a-f]{64}$/.test(sig.signature), '签名为 64 位小写 hex');
  assert.strictEqual(sig.m1.split('/').length, 5, 'm1 应为 5 段（/ 分隔）');
  assert.ok(sig.m1.startsWith('superagent-auth-v1/'));
  assert.strictEqual(sig.m2.split('\n').length, 7, 'm2 应为 7 段（\\n 分隔）');
  assert.strictEqual(sig.bodyHash, crypto.createHash('sha256').update(body).digest('hex'));
  const sigPathB = computeSignature(token, 'POST', '/superCowork/sapi/api/v1/images/generations', 1700000000, 'n-1', body, { installId: 'inst_x', appVersion: '2.5.0' });
  assert.notStrictEqual(sig.signature, sigPathB.signature, '不同 path 签名必须不同');
  const sigC = computeSignature(token, 'POST', '/superCowork/sapi/api/v1/chat/completions', 1700000000, 'n-2', body, { installId: 'inst_x', appVersion: '2.5.0' });
  assert.notStrictEqual(sig.signature, sigC.signature, 'nonce 变化应改变签名');
  assert.throws(() => computeSignature('opaque-token', 'POST', '/x', 1, 'n', body, {}), /tenant/);

  // Gate：串行 + 队列上限
  const g = new Gate(1, 0, 1);
  let active = 0; let maxActive = 0;
  const task = async () => {
    const rel = await g.acquire();
    active++; maxActive = Math.max(maxActive, active);
    await sleep(40);
    active--; rel();
  };
  await Promise.all([task(), task(), task().catch((e) => { assert.strictEqual(e.status, 429); })]);
  assert.strictEqual(maxActive, 1, 'Gate 应串行');

  // 排队取消：abort 后从队列移除并 reject 499
  const g2 = new Gate(1, 0, 2);
  const rel1 = await g2.acquire();
  const acq = new AbortController();
  const p2 = g2.acquire(acq.signal).then(() => 'ok', (e) => e);
  assert.strictEqual(g2.queue.length, 1);
  acq.abort();
  const err2 = await p2;
  assert.strictEqual(err2.status, 499, '排队中取消应 499');
  assert.strictEqual(g2.queue.length, 0, '取消后队列应清空');
  rel1();
  const rel3 = await g2.acquire();
  rel3();

  // dispose：排队请求必须被拒绝（不能放行绕过并发/禁用语义）
  const g3 = new Gate(1, 0, 2);
  const r1 = await g3.acquire();
  const p4 = g3.acquire().then(() => 'ok', (e) => e);
  g3.dispose();
  const err4 = await p4;
  assert.strictEqual(err4.status, 503, 'dispose 应拒绝排队请求');
  r1();

  // 已知答案向量（KAT）：锁定 m1/m2 分隔符、密钥段、秒级时间戳与 bodyHash
  const KAT = {
    bodyHash: '9a7eedbb1a504586220b54a75eef4ff3fb5e00196faf0cbd685b27f1756067cb',
    sig1: '78cd289275cbc4e74da5c70b4f7a8b81d7c896927929e3e5a2d1d9b224fbf762',
    sig: 'f0eeee5509a9055529f7207f19b2f3d352142ad42930d76beb9a284c0bb4e164',
  };
  const kat = computeSignature(
    'TenKAT:eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE3MDAwMDAwMDB9.c2lnbmF0dXJl',
    'POST',
    '/superCowork/sapi/api/v1/chat/completions',
    1700000000,
    '11111111-2222-3333-4444-555555555555',
    Buffer.from('{"model":"chat-pro","messages":[]}', 'utf8'),
    { installId: 'inst_kat', appVersion: '2.5.0' },
  );
  assert.strictEqual(kat.bodyHash, KAT.bodyHash, 'bodyHash 与 KAT 不符');
  assert.strictEqual(kat.sig1, KAT.sig1, '第一轮 HMAC 与 KAT 不符（密钥段/分隔符错误？）');
  assert.strictEqual(kat.signature, KAT.sig, '最终签名与 KAT 不符（m2 格式/轮次错误？）');
}

// ================= E. 服务进程（离线） =================
function startServer(dataDir, port, extraEnv) {
  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: {
      ...process.env, TA_DATA_DIR: dataDir, TA_OFFLINE: '1', PORT: String(port), TA_HOST: '127.0.0.1',
      TA_PROXY_UPSTREAM: '', TA_ALLOW_INSECURE: '', ...extraEnv,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
  child.stdout.on('data', (d) => { out += d; });
  child.stderr.on('data', (d) => { out += d; });
  return { child, out: () => out };
}
async function waitUp(base) {
  for (let i = 0; i < 120; i++) {
    try { await fetch(base + '/api/status'); return; } catch {}
    await sleep(100);
  }
  throw new Error('server not ready');
}
async function jj(url, opt) {
  const r = await fetch(url, opt);
  const body = await r.json().catch(() => null);
  return { status: r.status, body };
}

async function testServer() {
  const D = tmp('ta-srv-');
  fs.mkdirSync(path.join(D, 'accounts', 'acc1'), { recursive: true });
  fs.writeFileSync(path.join(D, 'accounts', 'acc1', 'jwt.txt'), 'S'.repeat(48) + '\n');
  fs.writeFileSync(path.join(D, 'config.json'), JSON.stringify({
    accounts: [{
      id: 'acc1', name: '测试号', account: 'h1test', passwordEnc: 'v1:x', enabled: true,
      keepalive: { enabled: false, refreshSec: 300 },
      points: { claim_time: '23:59', catchup_on_start: false, poll_minutes: 10 },
      power: { restart_plan: { enabled: false } },
      proxy: { enabled: true, apiKey: 'acc-key', mode: 'cookie' },
    }],
    stagger_sec: 3,
    proxy: { enabled: true, key: 'sk-test', maxConcurrent: 1, minIntervalMs: 0 },
    notify: { enabled: false },
  }, null, 2));

  const PORT = await freePort();
  const { child, out } = startServer(D, PORT);
  const B = 'http://127.0.0.1:' + PORT;
  try {
    await waitUp(B);
    // E1 状态聚合
    let s = await jj(B + '/api/status');
    assert.strictEqual(s.status, 200);
    assert.strictEqual(s.body.accounts.length, 1);
    assert.strictEqual(s.body.accounts[0].name, '测试号');
    assert.strictEqual(s.body.accounts[0].auth.ok, true, 'jwt.txt 应被加载');

    // E2 未知账号 404；缺 id 400
    assert.strictEqual((await jj(B + '/api/status?acc=nope')).status, 404);
    assert.strictEqual((await jj(B + '/api/accounts/update', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({}) })).status, 400);
    assert.strictEqual((await jj(B + '/api/accounts/update', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: 'nope' }) })).status, 404);
    assert.strictEqual((await jj(B + '/api/accounts/remove', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: 'nope' }) })).status, 404);

    // E3 非法 JSON → 400
    assert.strictEqual((await jj(B + '/api/config', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{bad json' })).status, 400);

    // E4 离线闸：登录 / 新增账号 / 反代
    assert.strictEqual((await jj(B + '/api/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ account: 'a', password: 'b' }) })).status, 503);
    assert.strictEqual((await jj(B + '/api/accounts', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ account: 'a', password: 'b' }) })).status, 503);
    assert.strictEqual((await fetch(B + '/v1/models', { headers: { Authorization: 'Bearer sk-test' } })).status, 404, '离线模式反代应整体停用');
    assert.strictEqual((await fetch(B + '/api/proxy/import-desktop', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: 'acc1' }) })).status, 503, '离线模式禁止桌面导入');

    // E5 禁用 → 启用生命周期（接口层）
    let u = await jj(B + '/api/accounts/update', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: 'acc1', patch: { enabled: false } }) });
    assert.strictEqual(u.body.ok, true);
    s = await jj(B + '/api/status');
    assert.strictEqual(s.body.accounts.length, 1);
    assert.strictEqual(s.body.accounts[0].enabled, false, '禁用账号仍在管理列表');
    assert.strictEqual((await jj(B + '/api/status?acc=acc1')).status, 404, '禁用账号的运行态应不可用');
    u = await jj(B + '/api/accounts/update', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: 'acc1', patch: { enabled: true } }) });
    assert.strictEqual(u.body.ok, true);
    await sleep(300);
    assert.strictEqual((await jj(B + '/api/status?acc=acc1')).status, 200, '重新启用后运行态应恢复');
  } catch (e) {
    console.error('--- server output ---\n' + out());
    throw e;
  } finally {
    try { child.kill(); } catch {}
    await sleep(200);
    fs.rmSync(D, { recursive: true, force: true });
  }
}

// ================= E2. 桌面导入端点（成功路径，合成密文绕过 DPAPI） =================
async function testImportEndpoint() {
  const D = tmp('ta-import-ep-');
  const DESK = tmp('ta-desktop-ep-');
  const OUTSIDE = tmp('ta-outside-');
  const key = crypto.randomBytes(32);
  const token = 'TenE:eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE3MDAwMDAwMDB9.c2ln';
  makeDesktopFixture(DESK, 'v1_public_test', token, key);
  fs.writeFileSync(path.join(D, '.desktop-key'), JSON.stringify({ k: key.toString('hex'), src: path.resolve(DESK) }));
  fs.writeFileSync(path.join(D, 'config.json'), JSON.stringify({
    accounts: [{
      id: 'acc1', name: '导入号', account: 'h1x', boundAccount: 'h1x', passwordEnc: '', enabled: true,
      keepalive: { enabled: false }, points: { catchup_on_start: false, claim_time: '23:59' },
      power: { restart_plan: { enabled: false } },
      proxy: { enabled: true, apiKey: 'ep-key', mode: 'signed' },
    }],
    proxy: { enabled: true, key: 'ep-key', maxConcurrent: 1, minIntervalMs: 0 },
    notify: {},
  }, null, 2));
  const PORT = await freePort();
  const { child } = startServer(D, PORT, {
    TA_OFFLINE: '', TA_DESKTOP_DIR: DESK, TA_DESKTOP_KEY_CACHE: '1', TA_PROXY_UPSTREAM: '',
  });
  const B = 'http://127.0.0.1:' + PORT;
  try {
    await waitUp(B);
    const resp = await fetch(B + '/api/proxy/import-desktop', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id: 'acc1', dir: DESK }),
    });
    assert.strictEqual(resp.status, 200, '导入应成功');
    const j = await resp.json();
    assert.strictEqual(j.ok, true);
    assert.ok(!('token' in j), '导入响应不得回显 token');
    assert.ok(String(j.source_account || '').includes('***'), '来源账号应脱敏');
    const cfg = JSON.parse(fs.readFileSync(path.join(D, 'config.json'), 'utf8'));
    assert.strictEqual(cfg.accounts[0].proxy.desktopToken, token, '配置应写入 token');
    assert.strictEqual(cfg.accounts[0].proxy.desktopAccount, 'v1_public_test', '应持久化来源账号');
    assert.strictEqual(cfg.accounts[0].proxy.desktopDir, path.resolve(DESK), '应持久化来源目录');
    // 白名单外目录 → 400（先于限频检查）
    const bad = await fetch(B + '/api/proxy/import-desktop', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id: 'acc1', dir: OUTSIDE }),
    });
    assert.strictEqual(bad.status, 400, '白名单外目录应拒绝');
  } finally {
    try { child.kill(); } catch {}
    await sleep(200);
    fs.rmSync(D, { recursive: true, force: true });
    fs.rmSync(DESK, { recursive: true, force: true });
    fs.rmSync(OUTSIDE, { recursive: true, force: true });
  }
}

async function testPanelThrottle() {
  const D = tmp('ta-panel-');
  const PORT = await freePort();
  const { child } = startServer(D, PORT, { TA_PANEL_USER: 'admin', TA_PANEL_PASSWORD: 'correct-pw', TA_OFFLINE: '1' });
  const B = 'http://127.0.0.1:' + PORT;
  try {
    await waitUp(B);
    const wrong = { Authorization: 'Basic ' + Buffer.from('admin:wrong').toString('base64') };
    for (let i = 0; i < 8; i++) {
      const r = await fetch(B + '/api/status', { headers: wrong });
      assert.strictEqual(r.status, 401, `第 ${i + 1} 次错误应 401`);
    }
    const locked = await fetch(B + '/api/status', { headers: wrong });
    assert.strictEqual(locked.status, 429, '超过阈值应 429');
    const correct = { Authorization: 'Basic ' + Buffer.from('admin:correct-pw').toString('base64') };
    assert.strictEqual((await fetch(B + '/api/status', { headers: correct })).status, 429, '锁定期间正确凭据也应 429（Basic 不能绕过限流）');
  } finally {
    try { child.kill(); } catch {}
    await sleep(200);
    fs.rmSync(D, { recursive: true, force: true });
  }
}

async function testCorruptConfigFailsClosed() {
  const D = tmp('ta-corrupt-');
  fs.writeFileSync(path.join(D, 'config.json'), '{ this is not json');
  const PORT = 18595;
  const { child } = startServer(D, PORT);
  const code = await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('配置损坏时进程应在 5 秒内拒绝启动')), 5000);
    child.on('exit', (c) => { clearTimeout(t); resolve(c); });
  });
  assert.ok(Number.isInteger(code) && code > 0, '配置损坏应以非零整数退出（fail-closed）');
  assert.ok(fs.existsSync(path.join(D, 'config.json')), '原配置不得被删除');
  const files = fs.readdirSync(D).filter((f) => f.includes('.corrupt.'));
  assert.ok(files.length >= 1, '应生成 .corrupt 备份');
  assert.strictEqual(fs.readFileSync(path.join(D, files[0]), 'utf8'), '{ this is not json', '备份内容应与原损坏配置一致');
  assert.strictEqual(fs.readFileSync(path.join(D, 'config.json'), 'utf8'), '{ this is not json', '原配置不得被覆盖');
  fs.rmSync(D, { recursive: true, force: true });
}

// ================= 主流程 =================
(async () => {
  const steps = [];
  try {
    await testProxy(); steps.push('A-proxy');
    await testManager(); steps.push('B-manager');
    testSecret(); steps.push('C-secret');
    testCookieJar(); steps.push('C2-cookiejar');
    await testProactiveRefresh(); steps.push('C3-proactive');
    await testDesktopImportMissingDir(); steps.push('C4-desktop');
    await testDesktopImportHappyPath(); steps.push('C4b-desktop-decrypt');
    testCliStatus(); steps.push('C5-cli');
    await testSignatureAndGate(); steps.push('D-sign-gate');
    await testServer(); steps.push('E-server');
    await testImportEndpoint(); steps.push('E2-import-endpoint');
    await testPanelThrottle(); steps.push('F-panel-throttle');
    await testCorruptConfigFailsClosed(); steps.push('G-corrupt-fail-closed');
    console.log('SMOKE OK（通过：' + steps.join(' / ') + '）');
    process.exit(0);
  } catch (e) {
    console.error('SMOKE FAIL:', e && (e.stack || e.message));
    process.exit(1);
  }
})();

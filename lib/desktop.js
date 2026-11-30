// 桌面客户端 Token 导入（Windows / DPAPI）
//
// 能力来源：TeleAgent 桌面客户端把登录态存为
//   <data>/users/<account>/app-auth/token.json  （AES-256-GCM 密文，v10|nonce|ct|tag）
//   密钥 = Local State 里 os_crypt.encrypted_key 经 Windows DPAPI 解出的 32 字节 AES key
// 解出的 token 形如 <tenant>:<JWT>，可直接用于反代的桌面签名模式（signed）。
//
// 安全与稳健性（评审加固）：
//   - DPAPI 走异步 execFile（不阻塞事件循环）+ 兼容 Windows PowerShell 5.1（Add-Type System.Security）
//   - 错误统一脱敏：不把 PowerShell 命令/密文/完整路径带进异常与日志
//   - 默认不落盘 AES key；仅 TA_DESKTOP_KEY_CACHE=1 时缓存（JSON 含来源目录，原子写、0600）
//   - 多客户端账号时必须显式指定 accountDir（fail-closed），防止把 A 的 Token 写进 B
//   - 返回来源（dataDir/account）供调用方持久化，自动刷新不会切错来源
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');

function defaultDirs() {
  const home = process.env.USERPROFILE || process.env.HOME || '';
  const out = [];
  if (process.env.TA_DESKTOP_DIR) out.push(process.env.TA_DESKTOP_DIR);
  if (home) out.push(path.join(home, '.local', 'share', 'TeleAgent'));
  if (process.env.APPDATA) out.push(path.join(process.env.APPDATA, 'TeleAgent'));
  if (process.env.LOCALAPPDATA) out.push(path.join(process.env.LOCALAPPDATA, 'TeleAgent'));
  return out;
}

function findDataDir(custom) {
  const cands = custom ? [custom] : defaultDirs();
  for (const d of cands) {
    try {
      if (!d) continue;
      if (fs.existsSync(path.join(d, 'Local State')) || fs.existsSync(path.join(d, 'users'))) return d;
    } catch { /* ignore */ }
  }
  throw new Error('未找到 TeleAgent 客户端数据目录（确认客户端已安装并登录；或用 --dir 指定）');
}

function maskAccount(acc) {
  const s = String(acc || '');
  return s.length > 10 ? s.slice(0, 10) + '***' : (s ? s.slice(0, 4) + '***' : '-');
}

function execFileP(cmd, args, opts) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, opts, (err, stdout, stderr) => {
      if (err) return reject(err);
      resolve({ stdout: String(stdout || ''), stderr: String(stderr || '') });
    });
  });
}

// DPAPI 解密（CurrentUser 范围）。错误脱敏：绝不带出命令/密文/原始 stderr。
async function dpapiUnprotect(buf) {
  if (process.platform !== 'win32') throw new Error('桌面 Token 导入仅支持 Windows（依赖 DPAPI）');
  const b64 = Buffer.from(buf).toString('base64');
  // Windows PowerShell 5.1 需要显式加载 System.Security 才能找到 ProtectedData
  const script = `Add-Type -AssemblyName System.Security;`
    + `$b=[Convert]::FromBase64String('${b64}');`
    + `$u=[System.Security.Cryptography.ProtectedData]::Unprotect($b,$null,'CurrentUser');`
    + `[Console]::Out.Write([BitConverter]::ToString($u).Replace('-',''))`;
  let out;
  try {
    const r = await execFileP('powershell', ['-NoProfile', '-NonInteractive', '-Command', script], {
      timeout: 20000, maxBuffer: 1024 * 1024, windowsHide: true,
    });
    out = r.stdout;
  } catch {
    throw new Error('DPAPI 解密失败（可能不是当前用户加密、系统策略限制或 PowerShell 不可用）');
  }
  const hex = String(out || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error('DPAPI 解密失败（输出格式异常）');
  return Buffer.from(hex, 'hex');
}

async function deriveAesKey(dataDir) {
  const fp = path.join(dataDir, 'Local State');
  let ls;
  try {
    ls = JSON.parse(fs.readFileSync(fp, 'utf8'));
  } catch {
    throw new Error('客户端 Local State 不可读或格式异常（版本可能已变更）');
  }
  const encB64 = ls && ls.os_crypt && ls.os_crypt.encrypted_key;
  if (!encB64) throw new Error('客户端 Local State 缺少 os_crypt.encrypted_key');
  let buf = Buffer.from(String(encB64), 'base64');
  if (buf.subarray(0, 5).toString() === 'DPAPI') buf = buf.subarray(5);
  return dpapiUnprotect(buf);
}

function allowKeyCache(opts) {
  return !!opts.cachePath && (opts.allowKeyCache === true || process.env.TA_DESKTOP_KEY_CACHE === '1');
}

function readCachedKey(cachePath, dataDir) {
  const raw = fs.readFileSync(cachePath, 'utf8');
  let keyHex = '';
  let src = '';
  try {
    const j = JSON.parse(raw);
    keyHex = String(j.k || '');
    src = String(j.src || '');
  } catch {
    keyHex = raw.trim(); // 兼容旧格式（纯 hex）
  }
  if (!/^[0-9a-f]{64}$/i.test(keyHex)) throw new Error('缓存密钥损坏');
  if (src && path.resolve(src).toLowerCase() !== path.resolve(dataDir).toLowerCase()) {
    throw new Error('缓存密钥来源不匹配');
  }
  return Buffer.from(keyHex, 'hex');
}

function writeCachedKey(cachePath, key, dataDir) {
  try {
    fs.mkdirSync(path.dirname(cachePath), { recursive: true, mode: 0o700 });
    const tmp = cachePath + '.tmp.' + process.pid;
    fs.writeFileSync(tmp, JSON.stringify({ k: key.toString('hex'), src: path.resolve(dataDir) }), { mode: 0o600 });
    fs.renameSync(tmp, cachePath);
    try { fs.chmodSync(cachePath, 0o600); } catch {}
  } catch { /* 缓存失败不影响导入 */ }
}

function dropCache(cachePath) {
  if (!cachePath) return;
  try { fs.rmSync(cachePath, { force: true }); } catch {}
}

function decryptTokenJson(fp, key) {
  let tj;
  try {
    tj = JSON.parse(fs.readFileSync(fp, 'utf8'));
  } catch {
    throw new Error('客户端 token.json 不可读或格式异常');
  }
  const raw = String(tj && tj.encryptedToken || '');
  if (!raw) throw new Error('客户端 token.json 缺少 encryptedToken');
  const b = Buffer.from(raw, 'base64');
  if (b.length < 3 + 12 + 16) throw new Error('encryptedToken 结构异常');
  const nonce = b.subarray(3, 15);
  const tag = b.subarray(b.length - 16);
  const ct = b.subarray(15, b.length - 16);
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(ct), d.final()]).toString('utf8').trim();
  } catch {
    throw new Error('token.json 解密失败（密钥不匹配或客户端已重装）');
  }
}

// 列出有 token.json 的客户端账号（按 mtime 降序）
function listAccounts(dataDir) {
  const users = path.join(dataDir, 'users');
  let ds;
  try {
    ds = fs.readdirSync(users).filter((d) => d.startsWith('v1_public_'));
  } catch {
    throw new Error('客户端 users 目录不可读（请先在客户端登录）');
  }
  const out = [];
  for (const d of ds) {
    const fp = path.join(users, d, 'app-auth', 'token.json');
    let mt = -1;
    try { mt = fs.statSync(fp).mtimeMs; } catch { /* no token */ }
    if (mt >= 0) out.push({ account: d, tokenPath: fp, mtime: mt });
  }
  out.sort((a, b) => b.mtime - a.mtime);
  return out;
}

function readDeviceMeta(dataDir, account) {
  const cands = [
    path.join(dataDir, 'app-auth', 'device-meta.json'),
    path.join(dataDir, 'users', account, 'app-auth', 'device-meta.json'),
  ];
  for (const fp of cands) {
    try {
      const j = JSON.parse(fs.readFileSync(fp, 'utf8'));
      if (j && (j.deviceId || j.installId)) return { deviceId: String(j.deviceId || ''), installId: String(j.installId || '') };
    } catch { /* next */ }
  }
  return { deviceId: '', installId: '' };
}

function parseDesktopToken(token) {
  const s = String(token || '').trim();
  const tenant = s.split(':')[0] || '';
  const jwt = s.split(':').slice(1).join(':');
  let exp = null;
  if (jwt.split('.').length === 3) {
    try {
      const p = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64').toString('utf8'));
      const n = Number(p && p.exp);
      exp = Number.isFinite(n) && n > 0 ? n : null;
    } catch { /* opaque */ }
  }
  return { tenant, jwt, segments: jwt.split('.').length, exp };
}

// 导入（异步）。opts: { dir?, accountDir?, cachePath?, allowKeyCache? }
// 返回 { token, tenant, expAt, dataDir, account, deviceId, installId }
async function importDesktopToken(opts = {}) {
  const dataDir = path.resolve(findDataDir(opts.dir));
  const accounts = listAccounts(dataDir);
  if (!accounts.length) throw new Error('客户端下没有已登录账号（请先在客户端登录）');
  let pick;
  if (opts.accountDir) {
    pick = accounts.find((a) => a.account === String(opts.accountDir));
    if (!pick) throw new Error(`指定的客户端账号不存在：${maskAccount(opts.accountDir)}`);
  } else if (accounts.length === 1) {
    pick = accounts[0];
  } else {
    // 多客户端账号：fail-closed，避免把 A 的 Token 写进 B
    throw new Error(`检测到 ${accounts.length} 个客户端账号（${accounts.map((a) => maskAccount(a.account)).join(', ')}），请用 accountDir 明确指定来源账号`);
  }

  const cachePath = opts.cachePath;
  const useCache = allowKeyCache(opts);
  let key = null;
  if (useCache) {
    try { key = readCachedKey(cachePath, dataDir); } catch { key = null; }
  }
  let token = '';
  if (key) {
    try {
      token = decryptTokenJson(pick.tokenPath, key);
    } catch {
      dropCache(cachePath); // 缓存失效：删除后重新派生
      key = null;
    }
  }
  if (!token) {
    key = await deriveAesKey(dataDir);
    token = decryptTokenJson(pick.tokenPath, key);
    if (useCache && token) writeCachedKey(cachePath, key, dataDir);
  }
  if (!token) throw new Error('token.json 解密结果为空');
  const parsed = parseDesktopToken(token);
  if (parsed.segments !== 3) {
    throw new Error('解出的 token 不是 <tenant>:<JWT> 三段式，无法用于桌面签名通道');
  }
  const meta = readDeviceMeta(dataDir, pick.account);
  return {
    token,
    tenant: parsed.tenant,
    expAt: parsed.exp,
    dataDir,
    account: pick.account,
    deviceId: meta.deviceId,
    installId: meta.installId,
  };
}

module.exports = { importDesktopToken, findDataDir, parseDesktopToken, listAccounts, maskAccount, defaultDirs };

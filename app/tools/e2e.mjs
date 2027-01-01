// Installed-app test for a throwaway Windows machine with administrator rights (the CI runner).
// It installs an old build, updates it through the real button, then opens a real TUN tunnel.
// Usage: node tools/e2e.mjs <old installer> <folder with the new installer and latest.yml>
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import assert from 'node:assert/strict';
import { spawn, execFile, execFileSync } from 'node:child_process';

if (!process.env.CI) throw new Error('This installs and removes the real app; run it on CI only.');
const [oldSetup, newDir] = process.argv.slice(2).map((p) => path.resolve(p));
const EXE = path.join(process.env.ProgramFiles, 'Gozar', 'Gozar.exe');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ps = (c) => execFileSync('powershell', ['-NoProfile', '-NonInteractive', '-Command', c], { encoding: 'utf8', timeout: 60000, stdio: ['ignore', 'pipe', 'inherit'] }).trim();
const version = () => ps(`(Get-Item '${EXE}').VersionInfo.ProductVersion`).split('.').slice(0, 3).join('.');
const running = () => Number(ps('@(Get-Process Gozar -ErrorAction SilentlyContinue).Count'));
const until = async (what, fn, ms = 90000) => {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(500)) { try { const v = await fn(); if (v) return v; } catch { /* not yet */ } }
  throw new Error(`timeout: ${what}`);
};
const step = (s) => console.log(`${new Date().toISOString().slice(11, 19)} ${s}`);
const wanted = fs.readFileSync(path.join(newDir, 'latest.yml'), 'utf8').match(/^version: (.+)$/m)[1].trim();

const chromeLog = path.join(os.tmpdir(), 'gozar-chrome.log');
process.on('exit', (c) => { if (c) try { console.log('--- app log\n' + fs.readFileSync(chromeLog, 'utf8').slice(-5000)); } catch { /* none */ } });
async function open() {
  const child = spawn(EXE, ['--remote-debugging-port=9333', '--enable-logging=file', `--log-file=${chromeLog}`], { detached: true, stdio: 'ignore' });
  child.on('error', (e) => console.log('app start:', e.message));
  child.on('exit', (code) => step(`app process ended with code ${code}`));
  child.unref();
  const page = await until('app window', async () => (await (await fetch('http://127.0.0.1:9333/json')).json()).find((t) => t.type === 'page'));
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
  let id = 0;
  const wait = new Map();
  ws.onclose = () => { step('page closed'); for (const f of wait.values()) f({ result: { exceptionDetails: { exception: { description: 'page closed' } } } }); };
  ws.onmessage = (m) => { const d = JSON.parse(m.data); wait.get(d.id)?.(d); };
  const run = (expression) => new Promise((resolve, reject) => {
    const n = ++id;
    wait.set(n, (d) => (d.result?.exceptionDetails ? reject(new Error(d.result.exceptionDetails.exception?.description || 'page error')) : resolve(d.result?.result?.value)));
    ws.send(JSON.stringify({ id: n, method: 'Runtime.evaluate', params: { expression, awaitPromise: true, returnByValue: true } }));
  });
  step('page connected');
  await until('page script', () => run("document.querySelector('#version')?.textContent.length > 0"));
  return { run, call: (name, ...a) => run(`gozar.call(${[name, ...a].map((x) => JSON.stringify(x)).join(',')})`) };
}

setTimeout(() => {
  console.error('stuck; processes:\n', ps("Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'gozar|setup|sing-box|xray|^un_|^au_|powershell|fltmc' } | ForEach-Object { \"$($_.ProcessId) $($_.ParentProcessId) $($_.CommandLine)\" }"));
  process.exit(1);
}, 480000).unref();

// ---------- update ----------
let tamper = true;
const web = http.createServer((q, r) => {
  const f = path.join(newDir, path.basename(decodeURIComponent(q.url.split('?')[0])));
  if (!fs.existsSync(f) || f.endsWith('.blockmap')) { r.statusCode = 404; return r.end(); }
  const b = fs.readFileSync(f);
  if (tamper && f.endsWith('.exe')) b[b.length - 1000] ^= 0xff;
  r.setHeader('content-length', b.length);
  r.end(b);
}).listen(8099, '127.0.0.1');

step('install the old version');
execFileSync(oldSetup, ['/S'], { stdio: 'ignore', timeout: 180000 });
await until('old version installed', () => fs.existsSync(EXE));
assert.equal(version(), '0.0.1');
step('open it');
let app = await open();
step('check for updates');
assert.equal((await app.call('checkUpdate')).version, wanted);
assert.equal(await app.run("!document.querySelector('#update').hidden && !document.querySelector('#update-go').hidden"), true);
console.log('ok: the update button is shown');

step('press update with a tampered file');
await assert.rejects(app.call('installUpdate'), /سالم نبود/);
assert.equal(version(), '0.0.1');
assert.ok(running() > 0);
console.log('ok: a tampered download is refused');

tamper = false;
await app.run("document.querySelector('#update-go').click()");
step('wait for the swap');
await until('new version on disk', () => version() === wanted, 180000);
await until('app restarted by itself', () => running() > 0);
console.log(`ok: updated to ${wanted} and restarted`);
web.close();

// ---------- tunnel ----------
await sleep(3000);
ps('Stop-Process -Name Gozar -Force; Start-Sleep 2');
app = await open();
const core = path.join(path.dirname(EXE), 'resources', 'core', 'sing-box.exe');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gozar-e2e-'));
const key = Buffer.alloc(16, 7).toString('base64');
fs.writeFileSync(path.join(dir, 's.json'), JSON.stringify({
  log: { level: 'info' }, inbounds: [{ type: 'shadowsocks', listen: '127.0.0.1', listen_port: 18388, method: '2022-blake3-aes-128-gcm', password: key }], outbounds: [{ type: 'direct' }]
}));
const server = spawn(core, ['run', '-c', path.join(dir, 's.json'), '--disable-color']);
let serverLog = '';
server.stderr.on('data', (d) => { serverLog += d; });
const copies = ['viaproxy.exe', 'straight.exe', 'blocked.exe'].map((n) => path.join(dir, n));
for (const c of copies) fs.copyFileSync(path.join(process.env.SystemRoot, 'System32', 'curl.exe'), c);
const get = (exe, host) => new Promise((r) => execFile(exe, ['-sS', '-m', '20', '-o', 'NUL', '-w', '%{http_code}', `https://${host}/`], (e, out) => r(e ? 0 : Number(out))));

await app.call('importText', `ss://${Buffer.from(`2022-blake3-aes-128-gcm:${key}`).toString('base64url')}@127.0.0.1:18388#local`);
const id = (await app.call('get')).profiles[0].id;
await app.call('addApps', [{ path: copies[0] }], id);
await app.call('addApps', [{ path: copies[2] }], 'block');
try {
  await app.call('connect');
  assert.equal((await app.call('get')).status, 'on');
  assert.match(ps("(Get-NetAdapter -Name Gozar).Status"), /Up/);
  assert.ok(await get(copies[0], 'example.com') > 0, 'proxied app has no connection');
  assert.match(serverLog, /example\.com/, 'the name must reach the server, not the local DNS');
  assert.ok(await get(copies[1], 'www.wikipedia.org') > 0, 'direct app has no connection');
  assert.doesNotMatch(serverLog, /wikipedia/, 'a direct app must not touch the server');
  assert.equal(await get(copies[2], 'example.com'), 0, 'blocked app must have no connection');
  console.log('ok: proxied, direct and blocked apps each take their own route through a real TUN');
  await app.call('disconnect');
  await until('adapter removed', () => ps("@(Get-NetAdapter -Name Gozar -ErrorAction SilentlyContinue).Count") === '0', 15000);
  assert.ok(await get(copies[0], 'example.com') > 0, 'network must work after disconnect');
  console.log('ok: disconnect removes the adapter');
} catch (e) {
  console.error((await app.call('get')).logs.slice(-60).join('\n'), '\n--- server\n', serverLog.slice(-4000));
  throw e;
} finally { server.kill(); }
process.exit(0);

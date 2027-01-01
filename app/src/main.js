'use strict';
const { app, BrowserWindow, ipcMain, dialog, shell, safeStorage, Tray, Menu, Notification, clipboard, nativeImage } = require('electron');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile, spawn } = require('node:child_process');
const { parseText } = require('./core/links');
const { parseOvpn } = require('./core/ovpn');
const { buildConfig, buildProbe, tagOf } = require('./core/config');
const { Runner, probe, powershell } = require('./core/runner');
const { createUpdater } = require('./updater');

if (!app.requestSingleInstanceLock()) app.exit(0);

const CORE = app.isPackaged ? path.join(process.resourcesPath, 'core', 'sing-box.exe') : path.join(__dirname, '..', 'core', 'sing-box.exe');
const ICON = path.join(__dirname, 'ui', 'icon.png');
const file = (n) => path.join(app.getPath('userData'), n);

// ---------- state ----------
const DEFAULTS = {
  profiles: [], subs: [], apps: [], lanes: [], defaultRoute: 'direct',
  settings: { fakeIp: true, directDns: 'auto', remoteDns: 'https://1.1.1.1/dns-query', hideFromCapture: true, closeToTray: true }
};
let state = structuredClone(DEFAULTS);
let applied = null;
let win, tray, quitting = false;
let isAdmin = false;

function loadState() {
  try {
    const raw = fs.readFileSync(file('state.bin'));
    const json = raw[0] === 0x7b ? raw.toString('utf8') : safeStorage.decryptString(raw);
    const s = JSON.parse(json);
    state = { ...structuredClone(DEFAULTS), ...s, settings: { ...DEFAULTS.settings, ...s.settings } };
  } catch (e) {
    if (e.code !== 'ENOENT') {
      // Keep an unreadable file instead of overwriting the user's servers with an empty list.
      try { fs.renameSync(file('state.bin'), file(`state.unreadable-${Date.now()}.bin`)); } catch { /* nothing to keep */ }
    }
  }
}

function saveState() {
  const json = JSON.stringify(state);
  const data = safeStorage.isEncryptionAvailable() ? safeStorage.encryptString(json) : Buffer.from(json);
  fs.writeFileSync(file('state.tmp'), data);
  fs.renameSync(file('state.tmp'), file('state.bin'));
}

// The part of a profile that decides how it connects.
const wire = (p) => p.xray || p.outbound || p.endpoint;
const routing = () => JSON.stringify([
  state.apps.filter((a) => a.enabled !== false).map((a) => [a.path, a.match, a.route]), state.defaultRoute,
  state.settings.fakeIp, state.settings.directDns, state.settings.remoteDns,
  state.profiles.filter((p) => p.id === state.defaultRoute || state.apps.some((a) => a.route === p.id && a.enabled !== false)).map(wire)
]);

// The window never receives keys or passwords.
function view() {
  return {
    profiles: state.profiles.map((p) => ({
      id: p.id, name: p.name, type: p.type, color: p.color, subId: p.subId, needsAuth: !!p.needsAuth,
      hasAuth: !!p.endpoint?.username, username: p.endpoint?.username || '',
      server: p.server || p.outbound?.server || p.endpoint?.servers?.[0]?.server || '', port: p.port || p.outbound?.server_port || p.endpoint?.servers?.[0]?.server_port || '',
      transport: p.type === 'openvpn' ? p.endpoint.servers[0].network : p.xray?.streamSettings.network || p.outbound?.transport?.type || '', security: p.xray ? (p.plain ? '' : p.xray.streamSettings.security).replace('none', '') : p.outbound?.tls?.reality ? 'reality' : p.outbound?.tls ? 'tls' : '',
      plain: !!p.plain || (['vless', 'trojan', 'socks'].includes(p.type) && !!p.outbound && !p.outbound.tls)
    })),
    // A subscription link is itself a credential, so only its host is shown.
    subs: state.subs.map(({ url, ...s }) => ({ ...s, host: new URL(url).hostname, count: state.profiles.filter((p) => p.subId === s.id).length })),
    apps: state.apps, lanes: state.lanes, defaultRoute: state.defaultRoute, settings: state.settings,
    status: runner.status, since: runner.since, isAdmin,
    pending: runner.status === 'on' && applied !== routing()
  };
}

const send = (ch, data) => { if (win && !win.isDestroyed()) win.webContents.send(ch, data); };
function commit() { saveState(); send('state', view()); return view(); }

// ---------- core ----------
const runner = new Runner(CORE);
const logs = [];
runner.on('log', (l) => { logs.push(l); if (logs.length > 600) logs.splice(0, 100); send('log', l); });
runner.on('live', (d) => send('live', d));
runner.on('status', (s) => {
  if (s.status === 'off') { applied = null; execFile('ipconfig', ['/flushdns'], { windowsHide: true }, () => {}); }
  send('status', s); send('state', view()); refreshTray();
  if (s.crashed || s.status === 'reconnecting') {
    new Notification({ title: 'گذر', body: s.crashed ? 'اتصال قطع شد. همه‌ی برنامه‌ها الان مستقیم وصل‌ان.' : 'هسته بسته شد؛ در حال وصل شدن دوباره.' }).show();
  }
});
runner.on('pid', (pids) => { try { pids.length ? fs.writeFileSync(file('core.pid'), pids.join(' ')) : fs.rmSync(file('core.pid'), { force: true }); } catch { /* best effort */ } });

// A core left behind by a crashed app would keep the tunnel up. Only kill it if it is really ours.
async function killOrphan() {
  let pids;
  try { pids = fs.readFileSync(file('core.pid'), 'utf8').split(' ').map(Number).filter((n) => Number.isInteger(n) && n > 0); } catch { return; }
  if (!pids.length) return;
  const dir = path.dirname(CORE).replace(/'/g, "''");
  await powershell(`Get-Process -Id ${pids.join(',')} -ErrorAction SilentlyContinue | Where-Object { $_.Path -and (Split-Path $_.Path) -eq '${dir}' } | Stop-Process -Force -Confirm:$false`).catch(() => {});
}

// Finds the physical adapter's DNS, and any other VPN that currently owns the default route.
async function network() {
  const out = await powershell(`
    $phys=@(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up');
    $all=@(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up');
    $r=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object {
      $i=$_.ifIndex; $a=$all | Where-Object ifIndex -eq $i | Select-Object -First 1;
      $m=(Get-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue).InterfaceMetric;
      [pscustomobject]@{i=$i;name="$($a.Name)";desc="$($a.InterfaceDescription)";metric=([int]$_.RouteMetric+[int]$m);phys=[bool]($phys | Where-Object ifIndex -eq $i)} });
    $d=@($r | Sort-Object metric | ForEach-Object { $x=$_; if($x.desc -notmatch 'tun|tap|vpn|wireguard|wiresock'){ (Get-DnsClientServerAddress -InterfaceIndex $x.i -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses } });
    ConvertTo-Json -Compress -Depth 4 @{routes=$r;dns=$d}`);
  const d = JSON.parse(out);
  const routes = [].concat(d.routes || []).sort((a, b) => a.metric - b.metric);
  const other = routes.find((r) => r.name !== 'Gozar' && !r.phys && /tun|tap|vpn|wireguard|wiresock/i.test(r.desc));
  return { dns: [].concat(d.dns || []).filter(Boolean)[0], other: other?.name, online: routes.length > 0 };
}

let stopped = false;
const updater = createUpdater({
  notify: (u) => send('update', u),
  log: (l) => runner.emit('log', l),
  stopCore: () => serial(async () => { await runner.stop(true); quitting = true; stopped = true; })
});

let busy = Promise.resolve();
const serial = (fn) => (busy = busy.catch(() => {}).then(fn));

const connect = () => serial(async () => {
  if (!isAdmin) throw new Error('ADMIN');
  const n = await network();
  if (!n.online) throw new Error('به اینترنت وصل نیستی');
  if (n.other) throw new Error(`یه VPN دیگه روشنه (${n.other}). اول خاموشش کن، چون دو تونل هم‌زمان ترافیک هم رو می‌گیرن.`);
  const snapshot = structuredClone(state);
  const hash = routing();
  const directDns = state.settings.directDns === 'auto' ? n.dns || '8.8.8.8' : state.settings.directDns;
  const inUse = snapshot.profiles.filter((p) => p.id === snapshot.defaultRoute || snapshot.apps.some((a) => a.enabled !== false && a.route === p.id));
  buildConfig(snapshot, { directDns, apiPort: 1, apiSecret: 'x', port: () => 1 }); // surface config errors before the old core stops
  applied = hash;
  await runner.start((o) => buildConfig(snapshot, { ...o, directDns }), inUse);
  applied = hash;
  send('state', view());
});
const disconnect = () => serial(() => runner.stop());

// ---------- profiles ----------
const COLORS = { v: ['#ff6b4a', '#f2c230', '#f58ac0', '#9bd14b', '#ff9f45'], o: ['#4c9dff', '#a98bff', '#35c9c3'] };
function addProfile(p) {
  const same = state.profiles.find((x) => JSON.stringify(wire(x)) === JSON.stringify(wire(p)));
  if (same) return null;
  const kind = p.type === 'openvpn' ? 'o' : 'v';
  const n = state.profiles.filter((x) => (x.type === 'openvpn') === (kind === 'o')).length;
  const prof = { id: crypto.randomBytes(5).toString('hex'), color: COLORS[kind][n % COLORS[kind].length], ...p };
  state.profiles.push(prof);
  // First V2Ray and first OpenVPN get a line on the board straight away.
  const onBoard = state.lanes.some((id) => (state.profiles.find((x) => x.id === id)?.type === 'openvpn') === (kind === 'o'));
  if (!onBoard) state.lanes.push(prof.id);
  return prof;
}

async function fetchSub(url) {
  const r = await fetch(url, { headers: { 'User-Agent': 'Gozar/1.0 (v2ray)' }, signal: AbortSignal.timeout(20000) });
  if (!r.ok) throw new Error(`لینک اشتراک جواب نداد (HTTP ${r.status})`);
  const parsed = parseText(await r.text());
  const info = Object.fromEntries((r.headers.get('subscription-userinfo') || '').split(';').map((x) => x.trim().split('=')).filter((x) => x.length === 2).map(([k, v]) => [k, Number(v) || 0]));
  let title = r.headers.get('profile-title') || '';
  if (title.startsWith('base64:')) title = Buffer.from(title.slice(7), 'base64').toString('utf8');
  return { ...parsed, title: title.slice(0, 60), usage: { used: (info.upload || 0) + (info.download || 0), total: info.total || 0, expire: info.expire || 0 } };
}

async function addSub(url, name) {
  url = String(url || '').trim();
  if (!/^https?:\/\/[^\s/]+\S*$/i.test(url) || !URL.canParse(url)) throw new Error('لینک سابسکریپشن باید با https:// شروع بشه');
  const r = await fetchSub(url);
  if (!r.results.length) throw new Error(r.errors[0] ? `سروری از این لینک خونده نشد: ${r.errors[0]}` : 'سروری توی این لینک نبود');
  let sub = state.subs.find((s) => s.url === url);
  if (!sub) state.subs.push((sub = { id: crypto.randomBytes(5).toString('hex'), url, name: '' }));
  sub.name = String(name || '').trim().slice(0, 60) || sub.name || r.title || new URL(url).hostname;
  const before = state.profiles.length;
  mergeSub(sub, r.results);
  Object.assign(sub, { usage: r.usage, updated: Date.now() });
  commit();
  return { added: Math.max(0, state.profiles.length - before), errors: r.errors.slice(0, 5) };
}

function mergeSub(sub, results) {
  const old = state.profiles.filter((p) => p.subId === sub.id);
  const kept = new Set();
  for (const r of results) {
    const match = old.find((p) => p.name === r.name && p.type === r.type && !kept.has(p.id));
    if (match) {
      for (const k of ['outbound', 'xray', 'server', 'port', 'pin', 'plain']) delete match[k];
      Object.assign(match, r); kept.add(match.id);
    } else {
      const np = addProfile({ ...r, subId: sub.id });
      if (np) kept.add(np.id);
    }
  }
  const inUse = (id) => state.defaultRoute === id || state.lanes.includes(id) || state.apps.some((a) => a.route === id);
  state.profiles = state.profiles.filter((p) => p.subId !== sub.id || kept.has(p.id) || inUse(p.id));
}

function importOvpn(full) {
  const dir = path.dirname(full);
  const p = parseOvpn(fs.readFileSync(full, 'utf8'), (f) => fs.readFileSync(path.resolve(dir, f), 'utf8'));
  return addProfile({ ...p, name: path.basename(full).replace(/\.(ovpn|conf)$/i, '') });
}

// ---------- apps ----------
const iconCache = new Map();
async function iconOf(p) {
  if (!iconCache.has(p)) iconCache.set(p, await app.getFileIcon(p, { size: 'large' }).then((i) => i.toDataURL(), () => ''));
  return iconCache.get(p);
}
const titleOf = (p) => path.basename(p).replace(/\.exe$/i, '');

async function listApps() {
  const found = new Map();
  const put = (p, name, running) => {
    if (!p || !/\.exe$/i.test(p) || /\\(windows\\(system32|syswow64|systemapps)|windows defender)\\/i.test(p)) return;
    if (/^(unins|uninstall|setup|update)/i.test(path.basename(p))) return;
    const k = p.toLowerCase(), cur = found.get(k);
    if (cur) { cur.running ||= running; if (name && !cur.named) { cur.name = name; cur.named = true; } } else found.set(k, { path: p, name: name || titleOf(p), named: !!name, running });
  };
  const out = await powershell('ConvertTo-Json -Compress @(Get-Process | Where-Object Path | Select-Object -ExpandProperty Path -Unique)').catch(() => '[]');
  for (const p of [].concat(JSON.parse(out || '[]'))) put(p, '', true);
  const walk = async (dir, depth) => {
    for (const e of await fs.promises.readdir(dir, { withFileTypes: true }).catch(() => [])) {
      const f = path.join(dir, e.name);
      if (e.isDirectory()) { if (depth < 4) await walk(f, depth + 1); } else if (/\.lnk$/i.test(e.name)) {
        try {
          const l = shell.readShortcutLink(f);
          // Squirrel shortcuts (Discord...) point at Update.exe and name the real exe in the arguments.
          const real = /\\update\.exe$/i.test(l.target) && (l.args || '').match(/--processStart\s+"?([^"\s]+\.exe)/i)?.[1];
          const target = real ? path.join(path.dirname(l.target), real) : l.target;
          if (real || fs.existsSync(target)) put(target, e.name.replace(/\.lnk$/i, ''), false);
        } catch { /* broken shortcut */ }
      }
    }
  };
  for (const root of [process.env.ProgramData, process.env.APPDATA]) if (root) await walk(path.join(root, 'Microsoft\\Windows\\Start Menu\\Programs'), 0);
  const items = [...found.values()].sort((a, b) => Number(b.running) - Number(a.running) || a.name.localeCompare(b.name));
  return Promise.all(items.map(async ({ named, ...i }) => ({ ...i, icon: await iconOf(i.path) })));
}

async function addApps(paths, route) {
  for (const { path: p, name } of paths) {
    if (typeof p !== 'string' || !/\.exe$/i.test(p)) continue;
    if (state.apps.some((a) => a.path.toLowerCase() === p.toLowerCase())) continue;
    state.apps.push({ id: crypto.randomBytes(5).toString('hex'), path: p, name: name || titleOf(p), icon: await iconOf(p), match: 'name', route, enabled: true });
  }
}

// Starts an elevated copy and quits this one. Rejects if the user declines the Windows prompt.
async function relaunchAdmin() {
  const q = (s) => `'${s.replace(/'/g, "''")}'`;
  const args = app.isPackaged ? '--elevated' : `"${app.getAppPath()}"`;
  app.releaseSingleInstanceLock();
  try { await powershell(`Start-Process -FilePath ${q(process.execPath)} -ArgumentList ${q(args)} -Verb RunAs`, 60000); } catch {
    app.requestSingleInstanceLock();
    throw new Error('دسترسی مدیر داده نشد');
  }
  quitting = true; app.quit();
}

// ---------- ipc ----------
const validRoute = (r) => r === 'direct' || r === 'block' || state.profiles.some((p) => p.id === r);
const api = {
  get: () => ({ ...view(), logs, update: updater.get() }),
  checkUpdate: () => updater.check(),
  installUpdate: () => updater.install(),
  connect, disconnect,
  relaunchAdmin,
  importText: async (text) => {
    text = String(text || '').trim();
    let r, added = 0;
    if (/^https?:\/\/\S+$/i.test(text)) {
      return addSub(text);
    } else if (/^\s*(client|remote\s|<ca>)/m.test(text) && !/:\/\//.test(text.split('\n')[0])) {
      const p = parseOvpn(text);
      r = { results: [p], errors: [] };
      if (addProfile(p)) added = 1;
    } else {
      r = parseText(text);
      for (const p of r.results) if (addProfile(p)) added++;
    }
    commit();
    return { added, duplicate: r.results.length - added, errors: r.errors.slice(0, 5) };
  },
  importFile: async () => {
    const r = await dialog.showOpenDialog(win, { properties: ['openFile', 'multiSelections'], filters: [{ name: 'کانفیگ', extensions: ['ovpn', 'conf', 'json', 'txt'] }] });
    let added = 0; const errors = [];
    for (const f of r.filePaths) {
      try {
        if (/\.(ovpn|conf)$/i.test(f)) { if (importOvpn(f)) added++; } else {
          const res = parseText(fs.readFileSync(f, 'utf8'));
          for (const p of res.results) if (addProfile(p)) added++;
          errors.push(...res.errors);
        }
      } catch (e) { errors.push(`${path.basename(f)}: ${e.code === 'ENOENT' ? 'یکی از فایل‌های کنارش پیدا نشد' : e.message}`); }
    }
    commit();
    return { added, errors: errors.slice(0, 5), canceled: r.canceled };
  },
  addSub,
  renameSub: (id, name) => { const s = state.subs.find((x) => x.id === id); if (s && name) s.name = String(name).slice(0, 60); commit(); },
  refreshSub: async (id) => {
    const sub = state.subs.find((s) => s.id === id);
    if (!sub) return;
    const r = await fetchSub(sub.url);
    if (!r.results.length) throw new Error('سروری در این اشتراک نبود؛ فهرست قبلی دست نخورد');
    mergeSub(sub, r.results);
    Object.assign(sub, { usage: r.usage, updated: Date.now() });
    commit();
  },
  removeSub: (id) => {
    const mine = state.profiles.filter((x) => x.subId === id);
    mine.forEach((p) => assertUnused(p.id)); // all or nothing
    mine.forEach((p) => dropProfile(p.id));
    state.subs = state.subs.filter((s) => s.id !== id);
    commit();
  },
  removeProfile: (id) => { dropProfile(id); commit(); },
  editProfile: (id, { name, username, password }) => {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    if (name) p.name = String(name).slice(0, 80);
    if (p.type === 'openvpn') {
      if (username) p.endpoint.username = String(username);
      if (password) p.endpoint.password = String(password);
    }
    commit();
  },
  toggleLane: (id) => {
    if (state.lanes.includes(id)) {
      if (state.defaultRoute === id || state.apps.some((a) => a.route === id)) throw new Error('اول برنامه‌های این خط رو جابه‌جا کن');
      state.lanes = state.lanes.filter((l) => l !== id);
    } else if (state.profiles.some((p) => p.id === id)) state.lanes.push(id);
    commit();
  },
  test: async (id) => {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) throw new Error('سرور پیدا نشد');
    if (p.needsAuth && !p.endpoint.username) throw new Error('نام کاربری و رمز لازم داره');
    const n = await network().catch(() => ({}));
    const directDns = state.settings.directDns === 'auto' ? n.dns || '8.8.8.8' : state.settings.directDns;
    return probe(CORE, (o) => buildProbe(p, { ...o, directDns, remoteDns: state.settings.remoteDns }), tagOf(id), [p]);
  },
  listApps,
  addApps: async (items, route) => { await addApps(items, validRoute(route) ? route : 'direct'); commit(); },
  browseApp: async (route) => {
    const r = await dialog.showOpenDialog(win, { properties: ['openFile', 'multiSelections'], filters: [{ name: 'برنامه', extensions: ['exe'] }] });
    await addApps(r.filePaths.map((p) => ({ path: p })), validRoute(route) ? route : 'direct');
    commit();
    return r.filePaths.length;
  },
  setApp: (id, patch) => {
    const a = state.apps.find((x) => x.id === id);
    if (!a) return;
    if (patch.route !== undefined && validRoute(patch.route)) a.route = patch.route;
    if (['name', 'path', 'folder'].includes(patch.match)) a.match = patch.match;
    if (typeof patch.enabled === 'boolean') a.enabled = patch.enabled;
    commit();
  },
  removeApp: (id) => { state.apps = state.apps.filter((a) => a.id !== id); commit(); },
  setDefault: (route) => { if (validRoute(route)) state.defaultRoute = route; commit(); },
  setSettings: (patch) => {
    for (const k of Object.keys(DEFAULTS.settings)) {
      if (typeof patch[k] !== typeof DEFAULTS.settings[k]) continue;
      if (/Dns$/.test(k)) {
        const v = patch[k].trim();
        const ok = (k === 'directDns' && v === 'auto') || /^((https|tls|tcp|udp):\/\/)?\d{1,3}(\.\d{1,3}){3}(:\d+)?(\/\S*)?$/.test(v);
        if (!ok) throw new Error('آدرس DNS باید IP باشه، مثل 8.8.8.8 یا https://1.1.1.1/dns-query');
        state.settings[k] = v;
      } else state.settings[k] = patch[k];
    }
    win.setContentProtection(state.settings.hideFromCapture);
    commit();
  },
  paste: () => clipboard.readText(),
  copyLogs: () => clipboard.writeText(logs.join('\n'))
};

function assertUnused(id) {
  const users = state.apps.filter((a) => a.route === id).map((a) => a.name);
  if (state.defaultRoute === id) users.push('بقیه‌ی برنامه‌ها');
  // Refuse rather than quietly moving those apps to the direct line.
  if (users.length) throw new Error(`اول این‌ها رو از این سرور جابه‌جا کن: ${users.join('، ')}`);
}
function dropProfile(id) {
  assertUnused(id);
  state.profiles = state.profiles.filter((p) => p.id !== id);
  state.lanes = state.lanes.filter((l) => l !== id);
}

ipcMain.handle('call', async (e, name, args) => {
  if (e.senderFrame !== win?.webContents.mainFrame || !Object.hasOwn(api, name)) return { error: 'نامعتبر' };
  try { return { ok: await api[name](...args) }; } catch (err) { return { error: err.message }; }
});

// ---------- window ----------
function createWindow() {
  win = new BrowserWindow({
    width: 1160, height: 760, minWidth: 860, minHeight: 600, show: false, backgroundColor: '#17191c', icon: ICON,
    titleBarStyle: 'hidden', titleBarOverlay: { color: '#17191c', symbolColor: '#b9bcc2', height: 40 }, title: 'گذر',
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, sandbox: true, nodeIntegration: false }
  });
  win.setContentProtection(state.settings.hideFromCapture);
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-navigate', (e) => e.preventDefault());
  win.loadFile(path.join(__dirname, 'ui', 'index.html'));
  win.once('ready-to-show', () => win.show());
  win.on('close', (e) => { if (!quitting && state.settings.closeToTray) { e.preventDefault(); win.hide(); } });
  // However the window goes away, the tunnel must outlive it while tray mode is on.
  win.on('closed', () => { win = null; if (!quitting && !state.settings.closeToTray) app.quit(); });
}
const showWindow = () => { if (!win) createWindow(); else { if (win.isMinimized()) win.restore(); win.show(); win.focus(); } };

function refreshTray() {
  if (!tray) return;
  const on = runner.status !== 'off';
  tray.setToolTip(on ? 'گذر: وصل' : 'گذر: خاموش');
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: 'باز کردن', click: showWindow },
    { label: on ? 'قطع اتصال' : 'وصل شدن', click: () => (on ? disconnect() : connect()).catch((e) => { showWindow(); send('toast', e.message); }) },
    { type: 'separator' },
    { label: 'خروج', click: () => { quitting = true; app.quit(); } }
  ]));
}

app.on('second-instance', showWindow);
app.on('window-all-closed', () => { if (quitting || !state.settings.closeToTray) app.quit(); });
app.on('before-quit', (e) => {
  quitting = true;
  if (stopped) return;
  e.preventDefault();
  serial(() => runner.stop(true)).finally(() => { stopped = true; app.quit(); });
});

app.whenReady().then(async () => {
  app.setAppUserModelId('app.gozar');
  loadState();
  isAdmin = await new Promise((r) => { const c = spawn('fltmc', [], { windowsHide: true, stdio: 'ignore' }); c.on('error', () => r(false)); c.on('exit', (code) => r(code === 0)); });
  // A tunnel needs administrator rights. Ask once; if declined, the app still opens and explains.
  if (!isAdmin && app.isPackaged && !process.argv.includes('--elevated')) {
    try { await relaunchAdmin(); return; } catch { /* declined */ }
  }
  await killOrphan();
  tray = new Tray(nativeImage.createFromPath(ICON).resize({ width: 16, height: 16 }));
  tray.on('click', showWindow);
  refreshTray();
  createWindow();
  updater.schedule();
});

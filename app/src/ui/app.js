'use strict';
const $ = (s) => document.querySelector(s);
const call = window.gozar.call;
let S = null, live = null, page = 'board', lastError = '';
const pings = new Map();

// h('div', {class: 'x', onclick: fn}, child, ...) — text always goes in as text, never as HTML.
function h(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === false || v === null) continue;
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'color') e.style.setProperty('--c', v);
    else if (k === 'value') e.value = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  e.append(...kids.flat().filter((k) => k !== null && k !== undefined && k !== false));
  return e;
}

// Solar icons: plain name = linear, ":duo" = bold duotone.
function icon(name) {
  const s = new DOMParser().parseFromString(window.SOLAR[name], 'image/svg+xml').documentElement;
  s.classList.add('ico'); s.setAttribute('aria-hidden', 'true');
  return document.importNode(s, true);
}
document.querySelectorAll('[data-icon]').forEach((e) => e.prepend(icon(e.dataset.icon)));

let toastTimer;
function toast(msg) {
  const t = $('#toast');
  t.textContent = msg; t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), Math.max(3000, msg.length * 75));
}
async function run(name, ...args) {
  try { return await call(name, ...args); } catch (e) { toast(e.message); return undefined; }
}

function bytes(n, suffix = '') {
  if (!(n > 0)) return `0 KB${suffix}`;
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(u.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  const v = n / 1024 ** i;
  return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${u[i]}${suffix}`;
}

const TYPE = { vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', shadowsocks: 'Shadowsocks', hysteria2: 'Hysteria2', tuic: 'TUIC', anytls: 'AnyTLS', openvpn: 'OpenVPN', socks: 'SOCKS' };
const FIXED = {
  direct: { id: 'direct', name: 'مستقیم', sub: 'اینترنت خودت', color: 'var(--direct)' },
  block: { id: 'block', name: 'بسته', sub: 'بدون اینترنت', color: 'var(--block)' }
};
function lane(id) {
  if (FIXED[id]) return FIXED[id];
  const p = S.profiles.find((x) => x.id === id);
  return p && { id, name: p.name, sub: TYPE[p.type] || p.type, color: p.color, profile: p };
}
const lanes = () => ['direct', ...S.lanes, 'block'].map(lane).filter(Boolean);
const laneOfTag = (tag) => lane(String(tag).replace(/^p-/, '')) || { name: tag || '؟', color: 'var(--block)' };

// ---------- status ----------
function uptime() {
  const s = Math.max(0, Math.floor((Date.now() - S.since) / 1000));
  const p = (n) => String(n).padStart(2, '0');
  return `${p(Math.floor(s / 3600))}:${p(Math.floor(s / 60) % 60)}:${p(s % 60)}`;
}
function renderStatus() {
  const st = S.status;
  document.body.dataset.status = st;
  $('#state-title').textContent = { off: 'خاموش', connecting: 'در حال وصل شدن…', on: 'وصل', reconnecting: 'در حال وصل شدن دوباره…' }[st];
  const sub = $('#state-sub');
  if (st === 'on') sub.replaceChildren(h('bdi', { dir: 'ltr' }, uptime()));
  else if (st === 'reconnecting') sub.textContent = 'تا وصل شدن دوباره، برنامه‌ها مستقیم به اینترنت وصل‌ان.';
  else sub.textContent = st === 'off' ? lastError || 'الان همه‌ی برنامه‌ها مستقیم وصل‌ان.' : '';
  const pw = $('#power');
  pw.setAttribute('aria-pressed', st !== 'off');
  pw.setAttribute('aria-label', st === 'off' ? 'وصل شدن' : 'قطع اتصال');
  $('#rates').hidden = st !== 'on';
  $('#apply').hidden = !S.pending;
  $('#admin').hidden = S.isAdmin;
}
setInterval(() => { if (S?.status === 'on') renderStatus(); }, 1000);

// ---------- board ----------
const dragId = { current: null };
function drop(route) {
  const id = dragId.current;
  if (!id) return;
  if (id === '*') run('setDefault', route); else run('setApp', id, { route });
}
function stop(item) {
  const el = h('button', {
    class: `stop${item.rest ? ' rest' : ''}${item.enabled === false ? ' off' : ''}`, draggable: 'true', title: item.name, 'data-app': item.id,
    onclick: () => editApp(item),
    ondragstart: (e) => { dragId.current = item.id; e.dataTransfer.setData('text/plain', item.id); e.dataTransfer.effectAllowed = 'move'; el.classList.add('dragging'); },
    ondragend: () => { dragId.current = null; el.classList.remove('dragging'); }
  }, h('i', {}, item.rest ? icon('widget:duo') : item.icon ? h('img', { src: item.icon, alt: '' }) : item.name[0]),
  h('span', { dir: 'auto' }, item.name), h('em', { dir: 'ltr' }, ''));
  return el;
}
function renderBoard() {
  const rows = lanes().map((l) => {
    const items = S.apps.filter((a) => a.route === l.id);
    const rest = S.defaultRoute === l.id ? [{ id: '*', rest: true, name: 'بقیه‌ی برنامه‌ها', route: l.id }] : [];
    const stops = [...rest, ...items].map(stop);
    const el = h('div', {
      class: `lane ${l.id === 'block' ? 'block' : ''}`, color: l.color, 'data-lane': l.id,
      ondragover: (e) => { if (dragId.current) { e.preventDefault(); el.classList.add('over'); } },
      ondragleave: (e) => { if (!el.contains(e.relatedTarget)) el.classList.remove('over'); },
      ondrop: (e) => { e.preventDefault(); el.classList.remove('over'); drop(l.id); }
    },
    h('div', { class: 'sign' }, h('b', { title: l.name }, l.name), h('small', {}, icon({ direct: 'global', block: 'forbidden-circle' }[l.id] || 'shield-keyhole'), l.sub)),
    h('div', { class: 'track' }, h('div', { class: 'stops' }, h('div', { class: 'train' }), stops, !stops.length && h('p', { class: 'hint' }, 'برنامه رو بکش و بنداز اینجا'))),
    h('div', { class: 'term', 'data-rate': l.id }));
    return el;
  });
  const hasServer = S.lanes.length > 0;
  $('#lanes').replaceChildren(...rows, ...(hasServer ? [] : [h('div', { class: 'cta' }, 'برای ساختن خط V2Ray یا OpenVPN، کانفیگش رو اضافه کن.', h('button', { class: 'btn primary', onclick: () => go('servers') }, icon('add-circle'), 'افزودن سرور'))]));
  renderLiveRates();
}

function matchesApp(a, path) {
  const p = path.toLowerCase(), q = a.path.toLowerCase();
  if (a.match === 'path') return p === q;
  if (a.match === 'folder') return p.startsWith(q.slice(0, q.lastIndexOf('\\') + 1));
  return p.slice(p.lastIndexOf('\\') + 1) === q.slice(q.lastIndexOf('\\') + 1);
}
function renderLiveRates() {
  const on = S.status === 'on' && live;
  const sum = new Map();
  if (on) for (const c of live.conns) {
    const id = c.tag.replace(/^p-/, '');
    const v = sum.get(id) || { u: 0, d: 0 };
    v.u += c.upRate; v.d += c.downRate; sum.set(id, v);
  }
  for (const t of document.querySelectorAll('[data-rate]')) {
    const v = sum.get(t.dataset.rate) || { u: 0, d: 0 };
    t.replaceChildren(...(on && t.dataset.rate !== 'block' ? [h('div', {}, icon('arrow-down'), bytes(v.d, '/s')), h('div', {}, icon('arrow-up'), bytes(v.u, '/s'))] : []));
    t.closest('.lane').classList.toggle('busy', v.u + v.d > 500);
  }
  for (const s of document.querySelectorAll('.stop[data-app]')) {
    const a = S.apps.find((x) => x.id === s.dataset.app);
    let d = 0;
    if (on && a) for (const c of live.conns) if (c.path && matchesApp(a, c.path)) d += c.downRate + c.upRate;
    s.querySelector('em').textContent = d > 500 ? bytes(d, '/s') : '';
  }
  if (on) { $('#r-down').textContent = bytes(live.down, '/s'); $('#r-up').textContent = bytes(live.up, '/s'); }
}

// ---------- dialogs ----------
const routeOptions = (sel) => [...lanes(), ...S.profiles.filter((p) => !S.lanes.includes(p.id)).map((p) => lane(p.id))]
  .map((l) => h('option', { value: l.id, selected: l.id === sel }, l.name));

function openEdit(...kids) {
  const f = $('#edit-form');
  f.replaceChildren(...kids);
  $('#edit-dialog').showModal();
}
const closeEdit = () => $('#edit-dialog').close();

function editApp(item) {
  const routeSel = h('select', {}, routeOptions(item.route));
  if (item.rest) {
    openEdit(h('h2', {}, item.name), h('label', {}, 'مسیر', routeSel),
      h('div', { class: 'row end' }, h('button', { class: 'btn', type: 'button', onclick: closeEdit }, 'انصراف'),
        h('button', { class: 'btn primary', onclick: () => run('setDefault', routeSel.value) }, icon('diskette'), 'ذخیره')));
    return;
  }
  const a = S.apps.find((x) => x.id === item.id);
  const match = h('select', {}, [['name', 'هر برنامه با همین اسم فایل'], ['path', 'فقط همین فایل'], ['folder', 'همه‌ی برنامه‌های این پوشه']]
    .map(([v, t]) => h('option', { value: v, selected: v === a.match }, t)));
  const en = h('input', { type: 'checkbox', checked: a.enabled !== false });
  openEdit(h('h2', {}, a.name), h('p', { class: 'path' }, a.path), h('label', {}, 'مسیر', routeSel), h('label', {}, 'تشخیص برنامه', match),
    h('label', { class: 'switch' }, en, h('span', {}, 'این قانون فعال باشه')),
    h('div', { class: 'row end' },
      h('button', { class: 'btn danger', onclick: () => run('removeApp', a.id) }, icon('trash-bin-trash'), 'حذف از تابلو'),
      h('button', { class: 'btn', type: 'button', onclick: closeEdit }, 'انصراف'),
      h('button', { class: 'btn primary', onclick: () => run('setApp', a.id, { route: routeSel.value, match: match.value, enabled: en.checked }) }, icon('diskette'), 'ذخیره')));
}

function editServer(p) {
  const name = h('input', { value: p.name });
  const user = h('input', { value: p.username, dir: 'ltr', autocomplete: 'off' });
  const pass = h('input', { type: 'password', dir: 'ltr', placeholder: p.hasAuth ? 'بدون تغییر' : '', autocomplete: 'off' });
  openEdit(h('h2', {}, 'ویرایش سرور'), h('label', {}, 'اسم', name),
    p.type === 'openvpn' && (p.needsAuth || p.hasAuth) ? [h('label', {}, 'نام کاربری', user), h('label', {}, 'رمز', pass)] : [],
    h('div', { class: 'row end' },
      h('button', { class: 'btn danger', onclick: () => run('removeProfile', p.id) }, icon('trash-bin-trash'), 'حذف'),
      h('button', { class: 'btn', type: 'button', onclick: closeEdit }, 'انصراف'),
      h('button', { class: 'btn primary', onclick: () => run('editProfile', p.id, { name: name.value.trim(), username: user.value.trim(), password: pass.value }) }, icon('diskette'), 'ذخیره')));
}

let appItems = null;
const picked = new Set();
async function openApps() {
  picked.clear();
  $('#app-search').value = '';
  $('#app-route').replaceChildren(...routeOptions(S.lanes[0] || 'direct'));
  $('#app-list').replaceChildren(h('p', { class: 'empty' }, 'در حال پیدا کردن برنامه‌ها…'));
  $('#app-add').disabled = true;
  $('#app-dialog').showModal();
  appItems = null;
  const found = await run('listApps');
  appItems = found || [];
  renderApps();
}
function renderApps() {
  if (!appItems) return;
  const q = $('#app-search').value.trim().toLowerCase();
  const have = new Set(S.apps.map((a) => a.path.toLowerCase()));
  const rows = appItems.filter((a) => !have.has(a.path.toLowerCase()) && (a.name + a.path).toLowerCase().includes(q));
  $('#app-list').replaceChildren(...(rows.length ? rows.map((a) => h('label', { title: a.path },
    h('input', { type: 'checkbox', checked: picked.has(a.path), onchange: (e) => { e.target.checked ? picked.add(a.path) : picked.delete(a.path); $('#app-add').disabled = !picked.size; } }),
    a.icon ? h('img', { src: a.icon, alt: '' }) : null, h('span', {}, a.name), a.running && h('small', {}, 'در حال اجرا'))) : [h('p', { class: 'empty' }, 'برنامه‌ای پیدا نشد. با «انتخاب فایل exe» خودت نشونش بده.')]));
}

// ---------- servers ----------
function serverRow(p) {
  const onBoard = S.lanes.includes(p.id);
  const ping = pings.get(p.id);
  const sub = [TYPE[p.type] || p.type, p.transport, p.security].filter(Boolean).join(' · ');
  return h('div', { class: 'server', color: p.color }, h('i'),
    h('div', {}, h('b', { title: p.name }, p.name), h('small', {}, h('bdi', {}, sub), p.plain ? ' (بدون رمزنگاری)' : '', p.needsAuth && !p.hasAuth ? ' (نام کاربری و رمز لازم داره)' : '')),
    h('span', { class: `ping ${ping?.cls || ''}`, title: ping?.title || '' }, h('bdi', {}, ping?.text || '')),
    h('div', { class: 'row' },
      h('button', { class: 'btn small', disabled: ping?.busy, onclick: () => test(p.id) }, icon('speedometer-max'), 'تست'),
      h('button', { class: 'btn small', onclick: () => run('toggleLane', p.id) }, icon(onBoard ? 'pin-off' : 'pin'), onBoard ? 'برداشتن از تابلو' : 'گذاشتن روی تابلو'),
      h('button', { class: 'btn small', onclick: () => editServer(p) }, icon('pen'), 'ویرایش')));
}
async function test(id, quiet) {
  pings.set(id, { text: 'در حال تست…', busy: true }); renderServers();
  try {
    const ms = await call('test', id);
    pings.set(id, { text: `${ms} ms`, cls: 'good', ms });
  } catch (e) { pings.set(id, { text: 'جواب نداد', cls: 'bad', title: e.message }); if (!quiet) toast(`تست ناموفق: ${e.message}`); }
  renderServers();
}
async function testAll(subId) {
  const queue = S.profiles.filter((p) => p.subId === subId).map((p) => p.id);
  await Promise.all(Array.from({ length: 4 }, async () => { while (queue.length) await test(queue.shift(), true); }));
  toast('تست تموم شد؛ سریع‌ترین‌ها بالای فهرست‌ان.');
}
const byPing = (a, b) => (pings.get(a.id)?.ms ?? 1e9) - (pings.get(b.id)?.ms ?? 1e9);
const date = (ms) => new Intl.DateTimeFormat('fa-IR', { day: 'numeric', month: 'long', year: 'numeric' }).format(ms);
const ago = (ms) => { const m = Math.round((Date.now() - ms) / 60000); return m < 1 ? 'همین الان' : m < 60 ? `${m} دقیقه پیش` : m < 1440 ? `${Math.round(m / 60)} ساعت پیش` : `${Math.round(m / 1440)} روز پیش`; };
function subInfo(s) {
  const u = s.usage || {};
  return h('div', { class: 'sub-info' }, h('span', {}, icon('server'), `${s.count} سرور`),
    u.total > 0 && [h('progress', { max: u.total, value: u.used, 'aria-label': 'حجم مصرف‌شده' }), h('span', {}, h('bdi', { dir: 'ltr' }, bytes(u.used)), ' از ', h('bdi', { dir: 'ltr' }, bytes(u.total)))],
    u.expire > 0 && h('span', {}, icon('calendar'), u.expire * 1000 < Date.now() ? 'منقضی شده' : `تا ${date(u.expire * 1000)}`),
    s.updated && h('span', {}, icon('clock-circle'), `به‌روز شده: ${ago(s.updated)}`));
}
function editSub(s) {
  const name = h('input', { value: s.name });
  openEdit(h('h2', {}, 'ویرایش سابسکریپشن'), h('label', {}, 'اسم', name),
    h('div', { class: 'row end' }, h('button', { class: 'btn danger', onclick: () => run('removeSub', s.id) }, icon('trash-bin-trash'), 'حذف با همه‌ی سرورهاش'),
      h('button', { class: 'btn', type: 'button', onclick: closeEdit }, 'انصراف'),
      h('button', { class: 'btn primary', onclick: () => run('renameSub', s.id, name.value.trim()) }, icon('diskette'), 'ذخیره')));
}
function renderServers() {
  const own = S.profiles.filter((p) => !p.subId);
  const out = [];
  if (!S.profiles.length) out.push(h('p', { class: 'empty' }, icon('server-path:duo'), 'هنوز سروری نداری. لینک سابسکریپشن، کانفیگ V2Ray یا فایل OpenVPN رو از بالا اضافه کن.'));
  if (own.length) out.push(h('div', { class: 'group' }, h('h2', {}, 'کانفیگ‌های تکی')), ...own.map(serverRow));
  for (const s of S.subs) {
    out.push(h('div', { class: 'group' }, h('h2', {}, h('bdi', {}, s.name)),
      h('button', { class: 'btn small', onclick: async (e) => { e.target.disabled = true; await run('refreshSub', s.id); renderServers(); } }, icon('refresh'), 'به‌روزرسانی'),
      h('button', { class: 'btn small', onclick: async (e) => { e.target.disabled = true; await testAll(s.id); renderServers(); } }, icon('speedometer-max'), 'تست همه'),
      h('button', { class: 'btn small', onclick: () => editSub(s) }, icon('pen'), 'ویرایش')), subInfo(s),
    ...S.profiles.filter((p) => p.subId === s.id).sort(byPing).map(serverRow));
  }
  $('#servers').replaceChildren(...out);
}
function report(r) {
  if (!r || r.canceled) return;
  const parts = [];
  if (r.added) parts.push(`${r.added} سرور اضافه شد.`);
  if (r.duplicate) parts.push(`${r.duplicate} مورد تکراری بود.`);
  if (r.errors?.length) parts.push(r.errors.join(' | '));
  toast(parts.join(' ') || 'سرور جدیدی پیدا نشد.');
}
async function importText(text) {
  const r = await run('importText', text);
  report(r);
  if (r?.added) $('#import-text').value = '';
}

// ---------- live ----------
function renderLive() {
  const box = $('#conns');
  if (S.status !== 'on' || !live) { box.replaceChildren(h('p', { class: 'empty' }, icon('pulse-2:duo'), 'بعد از وصل شدن، اینجا می‌بینی هر برنامه به کجا و از کدوم خط وصل شده.')); return; }
  const rows = [...live.conns].sort((a, b) => b.downRate + b.upRate - a.downRate - a.upRate || b.down - a.down).slice(0, 80).map((c) => {
    const l = laneOfTag(c.tag);
    return h('tr', {}, h('td', { title: c.path }, h('bdi', {}, c.path.split('\\').pop() || 'ویندوز')),
      h('td', { color: l.color }, h('span', { class: 'pill' }, l.name)), h('td', { title: c.host }, h('span', { class: 'dest' }, `${c.host}:${c.port}`)),
      h('td', { class: 'num' }, icon('arrow-down'), bytes(c.downRate, '/s')), h('td', { class: 'num' }, bytes(c.down + c.up)));
  });
  box.replaceChildren(h('table', {}, h('thead', {}, h('tr', {}, ['برنامه', 'خط', 'مقصد', 'سرعت', 'کل مصرف'].map((t) => h('th', {}, t)))), h('tbody', {}, rows)));
}
const logEl = $('#log');
function addLog(l) {
  const stick = logEl.scrollTop + logEl.clientHeight > logEl.scrollHeight - 30;
  logEl.append(`${l}\n`);
  while (logEl.childNodes.length > 500) logEl.firstChild.remove();
  if (stick) logEl.scrollTop = logEl.scrollHeight;
}

// ---------- wiring ----------
function renderSettings() {
  for (const [k, v] of Object.entries(S.settings)) {
    const i = $('#settings').elements[k];
    if (i) { if (i.type === 'checkbox') i.checked = v; else i.value = v; }
  }
}
function render() {
  renderStatus();
  // Re-rendering mid-drag would destroy the element being dragged.
  if (!dragId.current) renderBoard();
  renderServers(); renderLive();
}
function go(p) {
  page = p;
  for (const b of document.querySelectorAll('[data-page]')) b.setAttribute('aria-selected', b.dataset.page === p);
  for (const s of document.querySelectorAll('.page')) s.hidden = s.id !== `page-${p}`;
  if (p === 'settings') renderSettings();
  if (p === 'live') renderLive();
}
async function power() {
  if (S.status !== 'off') { run('disconnect'); return; }
  lastError = '';
  try { await call('connect'); } catch (e) {
    if (e.message === 'ADMIN') { toast('اول «اجرا با دسترسی مدیر» رو بزن.'); return; }
    lastError = e.message; toast(e.message); renderStatus();
  }
}

document.querySelectorAll('[data-page]').forEach((b) => b.addEventListener('click', () => go(b.dataset.page)));
document.querySelectorAll('[data-close]').forEach((b) => b.addEventListener('click', () => b.closest('dialog').close()));
$('#power').onclick = power;
$('#apply').onclick = async () => { $('#apply').disabled = true; try { await call('connect'); } catch (e) { lastError = e.message; toast(e.message); } $('#apply').disabled = false; };
$('#relaunch').onclick = () => run('relaunchAdmin');
$('#add-app').onclick = openApps;
$('#app-search').oninput = renderApps;
$('#app-add').onclick = async () => {
  await run('addApps', appItems.filter((a) => picked.has(a.path)).map(({ path, name }) => ({ path, name })), $('#app-route').value);
  $('#app-dialog').close();
};
$('#app-browse').onclick = async () => { if (await run('browseApp', $('#app-route').value)) $('#app-dialog').close(); };
$('#sub-form').onsubmit = async (e) => {
  e.preventDefault();
  const b = $('#sub-go'); b.disabled = true; b.querySelector('span').textContent = 'در حال گرفتن سرورها…';
  const r = await run('addSub', $('#sub-url').value, $('#sub-name').value);
  b.disabled = false; b.querySelector('span').textContent = 'افزودن سابسکریپشن';
  if (r) { report(r); e.target.reset(); }
};
$('#import-go').onclick = () => importText($('#import-text').value);
$('#import-paste').onclick = async () => importText(await run('paste'));
$('#import-file').onclick = async () => report(await run('importFile'));
$('#copy-log').onclick = async () => { await run('copyLogs'); toast('گزارش کپی شد. قبل از فرستادن برای کسی، آدرس سرورها رو ازش پاک کن.'); };
$('#settings').onsubmit = async (e) => {
  e.preventDefault();
  const f = e.target.elements;
  const patch = Object.fromEntries(Object.keys(S.settings).map((k) => [k, f[k].type === 'checkbox' ? f[k].checked : f[k].value]));
  try { await call('setSettings', patch); toast('ذخیره شد.'); } catch (err) { toast(err.message); }
};

window.gozar.on('state', (s) => { S = { ...S, ...s }; render(); });
window.gozar.on('status', (s) => { if (s.error) lastError = s.error; else if (s.status === 'on' || s.status === 'connecting') lastError = ''; if (s.status !== 'on') live = null; });
window.gozar.on('live', (d) => { live = d; if (page === 'board') renderLiveRates(); else if (page === 'live') renderLive(); if (page !== 'board') { $('#r-down').textContent = bytes(d.down, '/s'); $('#r-up').textContent = bytes(d.up, '/s'); } });
window.gozar.on('log', addLog);

// ---------- update ----------
function renderUpdate(u) {
  if (!u) return;
  const text = {
    available: `نسخه‌ی ${u.version} اومده. موقع نصب، اتصال قطع می‌شه و برنامه دوباره باز می‌شه.`,
    downloading: `در حال دانلود نسخه‌ی ${u.version}: ${u.percent || 0}٪`,
    installing: 'در حال نصب؛ برنامه خودش دوباره باز می‌شه.'
  }[u.phase];
  $('#update').hidden = !text;
  // The icon is the first child; only the words change.
  if (text) { const s = $('#update-text'); if (s.lastChild?.nodeType === 3) s.lastChild.textContent = text; else s.append(text); }
  $('#update-go').hidden = u.phase !== 'available';
  $('#version').textContent = `نسخه‌ی ${u.current}${{ latest: '، آخرین نسخه است', checking: '، در حال بررسی…' }[u.phase] || ''}`;
  $('#update-check').hidden = u.phase === 'unsupported';
  $('#update-check').disabled = ['checking', 'downloading', 'installing'].includes(u.phase);
}
window.gozar.on('update', renderUpdate);
$('#update-go').onclick = () => run('installUpdate');
$('#update-check').onclick = async () => {
  const u = await run('checkUpdate');
  if (u) toast({ available: `نسخه‌ی ${u.version} آماده‌ی نصبه.`, latest: 'آخرین نسخه رو داری.', error: u.error }[u.phase] || '');
};
window.gozar.on('toast', (m) => toast(m === 'ADMIN' ? 'اول «اجرا با دسترسی مدیر» رو بزن.' : m));
call('get').then((s) => { S = s; s.logs.forEach(addLog); render(); renderUpdate(s.update); });

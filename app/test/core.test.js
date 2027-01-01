'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const { execFileSync, execFile, spawnSync } = require('node:child_process');
const { parseText } = require('../src/core/links');
const { parseOvpn } = require('../src/core/ovpn');
const { buildConfig, buildProbe, processRegex } = require('../src/core/config');
const { launch, api, freePort, Runner } = require('../src/core/runner');

const CORE = path.join(__dirname, '..', 'core', 'sing-box.exe');
const UUID = 'b831381d-6324-4d53-ad4f-8cda48b30811';
const PBK = crypto.generateKeyPairSync('x25519').publicKey.export({ format: 'jwk' }).x;
const OPTS = { directDns: '8.8.8.8', apiPort: 19090, apiSecret: 's' };
const SETTINGS = { fakeIp: true, directDns: 'auto', remoteDns: 'https://1.1.1.1/dns-query' };
const enc = (s) => Buffer.from(s).toString('base64');

const LINKS = {
  reality: `vless://${UUID}@example.com:443?security=reality&encryption=none&pbk=${PBK}&fp=chrome&type=tcp&flow=xtls-rprx-vision&sni=www.microsoft.com&sid=6ba85179e30d4fc2#%D8%A2%D9%84%D9%85%D8%A7%D9%86`,
  ws: `vless://${UUID}@1.2.3.4:443?security=tls&type=ws&path=%2Fabc%3Fed%3D2048&host=cdn.example.com&sni=cdn.example.com&alpn=http%2F1.1&fp=firefox#ws`,
  grpc: `vless://${UUID}@[2001:db8::1]:443?security=tls&type=grpc&serviceName=svc&sni=a.com#grpc`,
  httpupgrade: `vless://${UUID}@1.2.3.4:80?type=httpupgrade&path=/x&host=a.com#hu`,
  tcphttp: `vless://${UUID}@1.2.3.4:80?type=tcp&headerType=http&path=/&host=a.com#th`,
  vmess: `vmess://${enc(JSON.stringify({ v: '2', ps: 'vm', add: '1.2.3.4', port: '443', id: UUID, aid: '0', scy: 'auto', net: 'ws', type: 'none', host: 'a.com', path: '/p', tls: 'tls', sni: 'a.com' }))}`,
  trojan: 'trojan://p%40ss@1.2.3.4:443?security=tls&sni=a.com&type=tcp#tr',
  ss: `ss://${enc('aes-256-gcm:pa:ss')}@1.2.3.4:8388#ss`,
  ssLegacy: `ss://${enc('chacha20-ietf-poly1305:pass@1.2.3.4:8388')}#old`,
  ss2022: `ss://2022-blake3-aes-128-gcm:${encodeURIComponent(enc('0123456789abcdef'))}@1.2.3.4:8388#ss22`,
  hy2: 'hysteria2://pw@1.2.3.4:443?sni=a.com&insecure=1&obfs=salamander&obfs-password=x#hy',
  hy2hop: 'hy2://pw@1.2.3.4:443,5000-6000?sni=a.com#hop',
  tuic: `tuic://${UUID}:pw@1.2.3.4:443?congestion_control=bbr&sni=a.com&alpn=h3#tu`
};

const profile = (r, id) => ({ id, name: r.name, type: r.type, ...(r.outbound ? { outbound: r.outbound } : { endpoint: r.endpoint, needsAuth: r.needsAuth }) });
function check(cfg) {
  const r = spawnSync(CORE, ['check', '-c', 'stdin', '--disable-color'], { input: JSON.stringify(cfg), encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
}

// A throw-away CA so the .ovpn fixture contains real PEM data. Only openssl-free Node APIs are used,
// so the certificate is a public test root rather than one generated here.
const CA = require('node:tls').rootCertificates[0];
const OVPN = `client
dev tun
proto udp
remote vpn.example.com 1194
remote vpn.example.com 443 tcp
cipher AES-256-CBC
auth SHA256
auth-user-pass
remote-cert-tls server
verify-x509-name "server name" name
key-direction 1
reneg-sec 0
# comment
<ca>
${CA}
</ca>
<tls-auth>
-----BEGIN OpenVPN Static key V1-----
${Array.from({ length: 16 }, () => crypto.randomBytes(16).toString('hex')).join('\n')}
-----END OpenVPN Static key V1-----
</tls-auth>
`;

for (const [name, link] of Object.entries(LINKS)) {
  test(`link ${name} is accepted by the core`, () => {
    const { results, errors } = parseText(link);
    assert.deepEqual(errors, []);
    assert.equal(results.length, 1);
    check(buildProbe(profile(results[0], 'x'), { ...OPTS, remoteDns: SETTINGS.remoteDns }));
  });
}

test('link details survive', () => {
  const [r] = parseText(LINKS.reality).results;
  assert.equal(r.name, 'آلمان');
  assert.equal(r.outbound.tls.reality.public_key, PBK);
  const ws = parseText(LINKS.ws).results[0].outbound.transport;
  assert.equal(ws.path, '/abc'); assert.equal(ws.max_early_data, 2048);
  assert.equal(parseText(LINKS.trojan).results[0].outbound.password, 'p@ss');
  assert.equal(parseText(LINKS.ss).results[0].outbound.password, 'pa:ss');
  assert.deepEqual(parseText(LINKS.hy2hop).results[0].outbound.server_ports, ['443:443', '5000:6000']);
  assert.equal(parseText(LINKS.grpc).results[0].outbound.server, '2001:db8::1');
});

test('base64 subscription, Xray JSON, and bad input', () => {
  assert.equal(parseText(enc(Object.values(LINKS).join('\n'))).results.length, Object.keys(LINKS).length);
  const x = parseText(JSON.stringify({ remarks: 'x', outbounds: [
    { protocol: 'vless', settings: { vnext: [{ address: 'e.com', port: 443, users: [{ id: UUID, encryption: 'none', flow: 'xtls-rprx-vision' }] }] }, streamSettings: { network: 'tcp', security: 'reality', realitySettings: { serverName: 'm.com', publicKey: PBK, shortId: 'ab', fingerprint: 'chrome' } } },
    { protocol: 'freedom' }] }));
  assert.equal(x.results.length, 1);
  check(buildProbe(profile(x.results[0], 'x'), { ...OPTS, remoteDns: SETTINGS.remoteDns }));
  assert.equal(parseText(`vless://${UUID}@a.com:443?type=nope`).errors.length, 1);
  assert.equal(parseText('سلام').errors.length, 1);
});

test('ovpn file is accepted by the core', () => {
  const p = parseOvpn(OVPN);
  assert.equal(p.needsAuth, true);
  assert.equal(p.endpoint.servers[1].network, 'tcp');
  assert.equal(p.endpoint.tls.control_wrap.direction, 'client');
  assert.equal(p.endpoint.tls.server_name, 'server name');
  Object.assign(p.endpoint, { username: 'u', password: 'p' });
  check(buildProbe(profile(p, 'o'), { ...OPTS, remoteDns: SETTINGS.remoteDns }));
  assert.throws(() => parseOvpn('client\ndev tap\nremote a 1'), /TAP/);
});

test('process matching', () => {
  const re = (a) => new RegExp(processRegex(a).replace('(?i)', ''), 'i');
  const a = { name: 'D', path: 'C:\\Apps (x86)\\Discord\\app-1.0\\Discord.exe' };
  assert.ok(re({ ...a, match: 'name' }).test('D:\\other\\discord.EXE'));
  assert.ok(!re({ ...a, match: 'name' }).test('C:\\NotDiscord.exe'));
  assert.ok(re({ ...a, match: 'path' }).test(a.path) && !re({ ...a, match: 'path' }).test('D:\\Discord.exe'));
  assert.ok(re({ ...a, match: 'folder' }).test('C:\\apps (x86)\\discord\\app-1.0\\sub\\x.exe'));
  assert.throws(() => processRegex({ name: 'x', path: 'C:\\x.exe', match: 'folder' }));
});

const v2 = () => profile(parseText(LINKS.reality).results[0], 'v1');
const ov = () => { const p = parseOvpn(OVPN); Object.assign(p.endpoint, { username: 'u', password: 'p' }); return profile(p, 'o1'); };
const appOf = (name, route, match = 'name') => ({ id: name, name, path: `C:\\A\\${name}.exe`, match, route, enabled: true });

test('full TUN config with V2Ray + OpenVPN + direct + block passes the core check', () => {
  const state = { profiles: [v2(), ov()], apps: [appOf('a', 'v1'), appOf('b', 'o1'), appOf('c', 'direct'), appOf('d', 'block', 'folder')], defaultRoute: 'direct', settings: SETTINGS };
  for (const fakeIp of [true, false]) for (const defaultRoute of ['direct', 'block', 'v1', 'o1']) check(buildConfig({ ...state, defaultRoute, settings: { ...SETTINGS, fakeIp } }, OPTS));
});

test('a rule pointing at a missing server is an error, never a silent direct route', () => {
  assert.throws(() => buildConfig({ profiles: [], apps: [appOf('a', 'gone')], defaultRoute: 'direct', settings: SETTINGS }, OPTS));
  assert.throws(() => buildConfig({ profiles: [{ ...ov(), needsAuth: true, endpoint: { ...ov().endpoint, username: undefined } }], apps: [appOf('a', 'o1')], defaultRoute: 'direct', settings: SETTINGS }, OPTS), /رمز/);
});

// Real traffic, no admin: a local proxy inbound replaces the TUN, a second core plays the remote V2Ray
// server, and two copies of curl play two different apps.
test('two apps really take two different routes', async (t) => {
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'gozar-'));
  const curl = path.join(process.env.SystemRoot, 'System32', 'curl.exe');
  for (const n of ['viavpn', 'viadirect', 'blocked']) fs.copyFileSync(curl, path.join(dir, `${n}.exe`));
  const web = http.createServer((q, r) => r.end('hello')).listen(0, '127.0.0.1');
  await new Promise((r) => web.once('listening', r));
  const ssPort = await freePort(), inPort = await freePort();
  const serverLog = [];
  const server = launch(CORE, { log: { level: 'info' }, inbounds: [{ type: 'shadowsocks', listen: '127.0.0.1', listen_port: ssPort, method: 'aes-256-gcm', password: 'pw' }], outbounds: [{ type: 'direct' }] }, (l) => serverLog.push(l));
  await server.ready;
  const ss = profile(parseText(`ss://${enc('aes-256-gcm:pw')}@127.0.0.1:${ssPort}#s`).results[0], 'v1');
  const state = { profiles: [ss], apps: [appOf('viavpn', 'v1'), appOf('viadirect', 'direct'), appOf('blocked', 'block')], defaultRoute: 'direct', settings: SETTINGS };
  const runner = new Runner(CORE);
  const log = [], statuses = [];
  runner.on('log', (l) => log.push(l)); runner.on('status', (s) => statuses.push(s.status));
  t.after(async () => { await runner.stop(); server.child.kill(); web.close(); await new Promise((r) => setTimeout(r, 300)); fs.rmSync(dir, { recursive: true, force: true }); });
  await runner.start((o) => {
    const c = buildConfig(state, { ...OPTS, ...o, inbound: { type: 'mixed', tag: 'tun-in', listen: '127.0.0.1', listen_port: inPort } });
    // Loopback destinations are private and would take the LAN exception, so drop it for this test only.
    c.route.rules = c.route.rules.filter((r) => !(r.type === 'logical' && r.mode === 'and'));
    c.route.auto_detect_interface = false;
    return c;
  });
  const get = (n) => new Promise((res) => execFile(path.join(dir, `${n}.exe`), ['-sS', '-m', '8', '-x', `http://127.0.0.1:${inPort}`, `http://127.0.0.1:${web.address().port}/`], (e, out) => res(e ? `ERR ${e.code}` : out)));
  assert.equal(await get('viadirect'), 'hello', log.join('\n'));
  assert.ok(!serverLog.some((l) => /inbound connection/.test(l)), 'direct app must not reach the V2Ray server');
  assert.equal(await get('viavpn'), 'hello', log.join('\n'));
  assert.ok(serverLog.some((l) => /inbound connection/.test(l)), 'VPN app must reach the V2Ray server');
  assert.notEqual(await get('blocked'), 'hello');

  // The core dies unexpectedly: the runner must bring it back and keep routing.
  runner.child.kill();
  for (let i = 0; i < 60 && !(statuses.includes('reconnecting') && runner.status === 'on'); i++) await new Promise((r) => setTimeout(r, 100));
  assert.equal(runner.status, 'on');
  assert.equal(await get('viavpn'), 'hello');
  assert.ok((await api(runner.port, runner.secret, '/connections')).downloadTotal >= 0);
});

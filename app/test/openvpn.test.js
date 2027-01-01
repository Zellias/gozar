'use strict';
// End to end: a local OpenVPN server, a .ovpn file for it, and one app routed through the tunnel,
// including the DNS lookup happening inside the tunnel.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const { execFile, execFileSync } = require('node:child_process');
const { parseOvpn } = require('../src/core/ovpn');
const { buildConfig, buildProbe } = require('../src/core/config');
const { launch, freePort, Runner } = require('../src/core/runner');

const CORE = path.join(__dirname, '..', 'core', 'sing-box.exe');

test('an app goes through a real OpenVPN tunnel', async (t) => {
  const pem = execFileSync(CORE, ['generate', 'tls-keypair', 'vpn.test'], { encoding: 'utf8' });
  const [key, cert] = [/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*-----/, /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/].map((r) => pem.match(r)[0]);
  const ta = ['-----BEGIN OpenVPN Static key V1-----', ...Array.from({ length: 16 }, () => crypto.randomBytes(16).toString('hex')), '-----END OpenVPN Static key V1-----'];
  const port = await freePort(), inPort = await freePort();
  const web = http.createServer((q, r) => r.end('through-vpn')).listen(0, '127.0.0.1');
  await new Promise((r) => web.once('listening', r));
  const slog = [], log = [];
  const server = launch(CORE, {
    log: { level: 'debug' },
    dns: { servers: [{ type: 'hosts', tag: 'h', predefined: { 'inside.test': '203.0.113.5' } }] },
    endpoints: [{
      type: 'openvpn-server', tag: 'srv', listen: '127.0.0.1', listen_port: port, network: 'udp', address: ['10.99.0.1/24'],
      users: [{ username: 'u', password: 'p' }],
      tls: { certificate: cert.split(/\r?\n/), key: key.split(/\r?\n/), verify_client_certificate: 'none', control_wrap: { type: 'tls_crypt', key: ta } }
    }],
    outbounds: [{ type: 'direct', tag: 'direct' }],
    route: { rules: [{ port: 53, action: 'hijack-dns' }, { ip_cidr: ['203.0.113.0/24'], action: 'route', outbound: 'direct', override_address: '127.0.0.1' }] }
  }, (l) => slog.push(l));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gozar-o-'));
  const runner = new Runner(CORE);
  runner.on('log', (l) => log.push(l));
  t.after(async () => { await runner.stop(); server.child.kill(); web.close(); await new Promise((r) => setTimeout(r, 300)); fs.rmSync(dir, { recursive: true, force: true }); });
  await server.ready;

  const p = parseOvpn(`client\ndev tun\nproto udp\nremote 127.0.0.1 ${port}\nauth-user-pass\n<ca>\n${cert}\n</ca>\n<tls-crypt>\n${ta.join('\n')}\n</tls-crypt>\n`);
  Object.assign(p.endpoint, { username: 'u', password: 'p' });
  const profile = { id: 'o1', name: 'o', ...p };
  const exe = path.join(dir, 'vpnapp.exe');
  fs.copyFileSync(path.join(process.env.SystemRoot, 'System32', 'curl.exe'), exe);
  const state = {
    profiles: [profile], apps: [{ id: 'a', name: 'a', path: exe, match: 'path', route: 'o1' }], defaultRoute: 'block',
    settings: { fakeIp: true, remoteDns: 'udp://203.0.113.53' }
  };
  await runner.start((o) => {
    const c = buildConfig(state, { directDns: '8.8.8.8', ...o, inbound: { type: 'mixed', tag: 'tun-in', listen: '127.0.0.1', listen_port: inPort } });
    c.route.auto_detect_interface = false;
    return c;
  });
  const out = await new Promise((res) => execFile(exe, ['-sS', '-m', '20', '-x', `http://127.0.0.1:${inPort}`, `http://inside.test:${web.address().port}/`], (e, o, se) => res(e ? `ERR ${se}` : o)));
  assert.equal(out, 'through-vpn', `CLIENT\n${log.join('\n')}\nSERVER\n${slog.join('\n')}`);
  assert.ok(buildProbe(profile, { directDns: '8.8.8.8', remoteDns: '1.1.1.1', apiPort: 1, apiSecret: '' }));
});

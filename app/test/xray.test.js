'use strict';
// End to end for links that only Xray can carry: a local Xray server, a share link for it, and one
// app routed through sing-box -> Xray -> server.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile, execFileSync, spawnSync } = require('node:child_process');
const { parseText } = require('../src/core/links');
const { buildConfig } = require('../src/core/config');
const { launch, freePort, Runner, XRAY } = require('../src/core/runner');

const CORE = path.join(__dirname, '..', 'core', 'sing-box.exe');
const XCORE = path.join(__dirname, '..', 'core', 'xray.exe');
const ID = 'b831381d-6324-4d53-ad4f-8cda48b30811';
const pem = execFileSync(CORE, ['generate', 'tls-keypair', 'x.test'], { encoding: 'utf8' });
const lines = (re) => pem.match(re)[0].split(/\r?\n/);
const tlsSettings = { certificates: [{ key: lines(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*-----/), certificate: lines(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/) }] };
const keys = execFileSync(XCORE, ['vlessenc'], { encoding: 'utf8' });
const [dec, enc] = ['decryption', 'encryption'].map((k) => keys.match(new RegExp(`"${k}": "([^"]+)"`))[1]);

const CASES = {
  'XHTTP without TLS': { stream: { network: 'xhttp', xhttpSettings: { path: '/x' } }, link: (p) => `vless://${ID}@127.0.0.1:${p}?type=xhttp&path=%2Fx&encryption=none&mode=auto#a` },
  'XHTTP over TLS with a self-signed certificate': {
    stream: { network: 'xhttp', security: 'tls', tlsSettings, xhttpSettings: { path: '/x' } },
    link: (p) => `vless://${ID}@127.0.0.1:${p}?type=xhttp&path=%2Fx&security=tls&sni=x.test&alpn=h2&fp=chrome&allowInsecure=1&extra=${encodeURIComponent('{"xPaddingBytes":"100-1000"}')}#a`
  },
  'mKCP with header and seed': {
    stream: { network: 'kcp', finalmask: { udp: [{ type: 'mkcp-legacy', settings: { header: 'wechat' } }, { type: 'mkcp-legacy', settings: { value: 'sd' } }] } },
    link: (p) => `vless://${ID}@127.0.0.1:${p}?type=kcp&headerType=wechat-video&seed=sd#a`
  },
  'VLESS encryption': { decryption: dec, stream: { network: 'raw' }, link: (p) => `vless://${ID}@127.0.0.1:${p}?type=tcp&encryption=${enc}#a` }
};

for (const [name, c] of Object.entries(CASES)) {
  test(`an app goes through Xray: ${name}`, async (t) => {
    const [port, inPort] = [await freePort(), await freePort()];
    const web = http.createServer((q, r) => r.end('through-xray')).listen(0, '127.0.0.1');
    await new Promise((r) => web.once('listening', r));
    const log = [];
    const server = launch(XCORE, {
      log: { loglevel: 'info' },
      inbounds: [{ listen: '127.0.0.1', port, protocol: 'vless', settings: { clients: [{ id: ID }], decryption: c.decryption || 'none' }, streamSettings: c.stream }],
      outbounds: [{ protocol: 'freedom', settings: { finalRules: [{ action: 'allow' }] } }]
    }, (l) => log.push(`S ${l}`), XRAY);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gozar-x-'));
    const exe = path.join(dir, 'viaxray.exe');
    fs.copyFileSync(path.join(process.env.SystemRoot, 'System32', 'curl.exe'), exe);
    const runner = new Runner(CORE);
    runner.on('log', (l) => log.push(`C ${l}`));
    t.after(async () => { await runner.stop(); server.child.kill(); web.close(); await new Promise((r) => setTimeout(r, 300)); fs.rmSync(dir, { recursive: true, force: true }); });
    await server.ready;

    const parsed = parseText(c.link(port));
    assert.deepEqual(parsed.errors, []);
    const profile = { id: 'x1', ...parsed.results[0] };
    const state = {
      profiles: [profile], apps: [{ id: 'a', name: 'a', path: exe, match: 'path', route: 'x1' }], defaultRoute: 'block',
      settings: { fakeIp: true, remoteDns: '1.1.1.1' }
    };
    await runner.start((o) => {
      const cfg = buildConfig(state, { ...o, directDns: '8.8.8.8', inbound: { type: 'mixed', tag: 'tun-in', listen: '127.0.0.1', listen_port: inPort } });
      cfg.route.rules = cfg.route.rules.filter((r) => !(r.type === 'logical' && r.mode === 'and')); // loopback target, see core.test.js
      return cfg;
    }, [profile]);
    const get = () => new Promise((res) => execFile(exe, ['-sS', '-m', '10', '-x', `http://127.0.0.1:${inPort}`, `http://127.0.0.1:${web.address().port}/`], (e, o, se) => res(e ? `ERR ${se}` : o)));
    assert.equal(await get(), 'through-xray', log.join('\n'));
    assert.ok(log.some((l) => l.startsWith('S') && /accepted/.test(l)), 'traffic must reach the Xray server');

    // Xray dies alone: never direct, and back by itself.
    const old = runner.side.pid;
    runner.side.kill();
    assert.notEqual(await get(), 'through-xray');
    for (let i = 0; i < 80 && (!runner.side || runner.side.pid === old || runner.side.exitCode !== null); i++) await new Promise((r) => setTimeout(r, 100));
    await new Promise((r) => setTimeout(r, 1000));
    assert.equal(await get(), 'through-xray', log.join('\n'));
    assert.equal(runner.status, 'on');
  });
}

test('share links of every Xray shape are accepted by the core', () => {
  const pbk = require('node:crypto').generateKeyPairSync('x25519').publicKey.export({ format: 'jwk' }).x;
  const vm = (o) => `vmess://${Buffer.from(JSON.stringify({ v: '2', ps: 'n', add: 'a.com', port: 443, id: ID, aid: 0, scy: 'auto', ...o })).toString('base64')}`;
  const links = [
    `vless://${ID}@a.com:443?type=xhttp&security=reality&pbk=${pbk}&sid=ab&sni=b.com&fp=chrome&spx=%2F&path=%2Fp&mode=stream-one#r`,
    `vless://${ID}@1.2.3.4:80?type=xhttp&security=none&host=b.com&path=/#plain`,
    `vless://${ID}@a.com:443?type=ws&security=tls&sni=b.com&ech=${encodeURIComponent('b.com+https://1.1.1.1/dns-query')}#ech`,
    `vless://${ID}@a.com:443?type=grpc&security=tls&pcs=${'ab'.repeat(32)}&serviceName=s&mode=multi#pcs`,
    'trojan://pw@a.com:443?type=xhttp&security=tls&sni=b.com#t',
    vm({ net: 'xhttp', type: 'auto', tls: 'tls', sni: 'b.com', path: '/p' }), vm({ net: 'kcp', type: 'srtp', path: 'seed' })
  ];
  const json = JSON.stringify({ remarks: 'j', outbounds: [{ protocol: 'vless', settings: { vnext: [{ address: 'a.com', port: 443, users: [{ id: ID, encryption: 'none' }] }] }, streamSettings: { network: 'xhttp', security: 'tls', tlsSettings: { serverName: 'b.com', allowInsecure: true }, xhttpSettings: { path: '/j', host: 'b.com' } } }] });
  const all = [parseText(links.join('\n')), parseText(json)];
  assert.deepEqual(all.flatMap((r) => r.errors), []);
  const profiles = all.flatMap((r) => r.results).map((p, i) => ({ ...p, id: `i${i}` }));
  assert.equal(profiles.length, links.length + 1);
  assert.ok(profiles[1].plain && !profiles[0].plain);
  let port = 20000;
  const cfg = buildConfig({ profiles, apps: profiles.map((p) => ({ name: p.id, path: `C:\\A\\${p.id}.exe`, match: 'name', route: p.id })), defaultRoute: 'direct', settings: { fakeIp: true, remoteDns: '1.1.1.1' } },
    { directDns: '8.8.8.8', apiPort: 1, apiSecret: 's', port: () => port++ });
  const x = spawnSync(XCORE, ['run', '-test', '-c', 'stdin:'], { input: JSON.stringify(cfg.xray), encoding: 'utf8' });
  assert.equal(x.status, 0, x.stdout + x.stderr);
  const s = spawnSync(CORE, ['check', '-c', 'stdin', '--disable-color'], { input: JSON.stringify(cfg), encoding: 'utf8' });
  assert.equal(s.status, 0, s.stderr);
});

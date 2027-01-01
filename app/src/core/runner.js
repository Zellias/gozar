'use strict';
const { spawn, execFile } = require('node:child_process');
const { EventEmitter } = require('node:events');
const crypto = require('node:crypto');
const net = require('node:net');
const tls = require('node:tls');
const path = require('node:path');

const strip = (s) => s.replace(/\x1b\[[0-9;]*m/g, '');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// All sockets stay open until every port is known, so the ports are distinct.
async function freePorts(n) {
  const servers = await Promise.all(Array.from({ length: n }, () => new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => resolve(s));
  })));
  const ports = servers.map((s) => s.address().port);
  await Promise.all(servers.map((s) => new Promise((r) => s.close(r))));
  return ports;
}
const freePort = async () => (await freePorts(1))[0];

/** SHA-256 of the certificate a server shows, or '' when it is valid anyway or unreachable. */
function certPin(server, port, serverName) {
  return new Promise((resolve) => {
    const s = tls.connect({ host: server, port, servername: net.isIP(serverName) ? undefined : serverName, rejectUnauthorized: false, timeout: 6000 }, () => {
      const pin = s.authorized ? '' : s.getPeerCertificate().fingerprint256?.replace(/:/g, '').toLowerCase() || '';
      s.destroy(); resolve(pin);
    });
    s.on('error', () => resolve('')); s.on('timeout', () => { s.destroy(); resolve(''); });
  });
}

function powershell(script, timeout = 20000) {
  return new Promise((resolve, reject) => {
    const full = `$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.Encoding]::UTF8;${script}`;
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(full, 'utf16le').toString('base64')],
      { windowsHide: true, timeout, maxBuffer: 16 * 1024 * 1024 }, (err, out) => (err ? reject(err) : resolve(out.trim())));
  });
}

/** Spawns the core with its config on stdin, so credentials never touch the disk. */
const SING = { args: ['run', '-c', 'stdin', '--disable-color'], started: /sing-box started/, name: 'sing-box' };
const XRAY = { args: ['run', '-c', 'stdin:'], started: /Xray \S+ started/, name: 'Xray' };
function launch(corePath, config, onLine, kind = SING) {
  const child = spawn(corePath, kind.args, { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
  let lastFatal = '';
  const ready = new Promise((resolve, reject) => {
    const timer = setTimeout(() => { child.kill(); reject(new Error('هسته در ۳۰ ثانیه بالا نیومد')); }, 30000);
    const feed = (stream) => {
      let buf = '';
      stream.setEncoding('utf8');
      stream.on('data', (d) => {
        buf += d;
        const lines = buf.split(/\r?\n/);
        buf = lines.pop();
        for (const raw of lines) {
          const line = strip(raw);
          if (!line) continue;
          if (/^(FATAL|ERROR)/.test(line)) lastFatal = line.replace(/^\w+(\[\d+\])?\s*/, '');
          else if (/^Failed to start/.test(line)) lastFatal = `Xray: ${line.split(' > ').slice(-2).join(' > ')}`;
          onLine?.(line);
          if (kind.started.test(line)) { clearTimeout(timer); resolve(); }
        }
      });
    };
    feed(child.stdout); feed(child.stderr);
    child.once('error', (e) => { clearTimeout(timer); reject(e); });
    // 'close' fires after the pipes drain, so the real error line is already captured.
    child.once('close', (code) => { clearTimeout(timer); reject(new Error(lastFatal || `هسته با کد ${code} بسته شد`)); });
  });
  child.stdin.on('error', () => {});
  child.stdin.end(JSON.stringify(config));
  return { child, ready };
}

async function api(port, secret, path, timeout = 5000) {
  const r = await fetch(`http://127.0.0.1:${port}${path}`, { headers: { Authorization: `Bearer ${secret}` }, signal: AbortSignal.timeout(timeout) });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.message || `HTTP ${r.status}`);
  return body;
}

const xrayPath = (corePath) => path.join(path.dirname(corePath), 'xray.exe');
const isXray = (p) => /\\xray\.exe$/i.test(p);

/** Everything a config builder needs that has to be allocated first. */
async function resources(profiles) {
  const x = profiles.filter((p) => p.xray);
  const [apiPort, ...pool] = await freePorts(1 + 2 * x.length);
  const pins = {};
  await Promise.all(x.filter((p) => p.pin).map(async (p) => { pins[p.id] = await certPin(p.server, p.port, p.xray.streamSettings.tlsSettings.serverName); }));
  return { apiPort, apiSecret: crypto.randomBytes(24).toString('hex'), port: () => pool.pop(), pins };
}

const TEST_URL = 'https://www.gstatic.com/generate_204';
async function delay(port, secret, tag) {
  const r = await api(port, secret, `/proxies/${encodeURIComponent(tag)}/delay?timeout=10000&url=${encodeURIComponent(TEST_URL)}`, 12000);
  return r.delay;
}

class Runner extends EventEmitter {
  constructor(corePath) {
    super();
    this.corePath = corePath;
    this.status = 'off';
    this.child = null;
    this.side = null;
    this.gen = 0;
    this.prev = new Map();
  }

  set(status, extra = {}) { this.status = status; this.emit('status', { status, since: this.since, ...extra }); }

  /** makeConfig(resources) => config; called again on every automatic restart. */
  async start(makeConfig, profiles = []) {
    await this.stop(true);
    const gen = ++this.gen;
    this.makeConfig = makeConfig;
    this.profiles = profiles;
    this.retries = 0;
    this.set('connecting');
    try { await this.boot(gen); } catch (e) {
      if (gen === this.gen) { await this.stop(true); this.set('off', { error: e.message }); }
      throw e;
    }
  }

  async boot(gen) {
    this.side?.kill(); this.side = null;
    const res = await resources(this.profiles);
    const { apiPort: port, apiSecret: secret } = res;
    const config = this.makeConfig(res);
    if (gen !== this.gen) return;
    if (config.xray) await this.sidecar(gen, config.xray);
    if (gen !== this.gen) return;
    const { child, ready } = launch(this.corePath, config, (l) => this.emit('log', l));
    this.child = child;
    this.pids();
    await ready;
    if (gen !== this.gen) { child.kill(); return; }
    this.port = port; this.secret = secret;
    this.since = Date.now();
    this.prev.clear();
    child.once('close', () => this.crashed(gen));
    if (child.exitCode !== null) { this.crashed(gen); return; }
    this.set('on');
    this.poll(gen);
  }

  pids() { this.emit('pid', [this.child, this.side].filter((c) => c && c.exitCode === null).map((c) => c.pid)); }

  /** Xray. If it dies alone, sing-box keeps the tunnel: its apps lose the connection but never leak. */
  async sidecar(gen, config) {
    const { child, ready } = launch(xrayPath(this.corePath), config, (l) => this.emit('log', `[xray] ${l}`), XRAY);
    this.side = child;
    this.pids();
    await ready;
    child.once('close', async () => {
      while (gen === this.gen && this.side === child) {
        this.emit('log', 'ERROR [xray] بسته شد؛ دوباره اجرا می‌شه');
        await sleep(1000);
        if (gen !== this.gen || this.side !== child) return;
        try { await this.sidecar(gen, config); return; } catch { if (this.side !== child) this.side = child; }
      }
    });
  }

  async crashed(gen) {
    if (gen !== this.gen) return;
    this.child = null;
    if (Date.now() - this.since > 60000) this.retries = 0;
    // Traffic is no longer captured at this moment, so say so loudly and restart at once.
    while (gen === this.gen && this.retries < 3) {
      this.retries++;
      this.set('reconnecting');
      await sleep(400 * this.retries);
      if (gen !== this.gen) return;
      try { await this.boot(gen); return; } catch (e) { this.emit('log', `ERROR ${e.message}`); }
    }
    if (gen !== this.gen) return;
    await this.stop(true);
    this.set('off', { error: 'هسته چند بار بسته شد و اتصال قطع شد', crashed: true });
  }

  async stop(silent) {
    this.gen++;
    const c = this.child;
    this.child = null;
    const side = this.side;
    this.side = null;
    await Promise.all([c, side].filter((x) => x && x.exitCode === null && x.signalCode === null).map((x) => {
      const closed = new Promise((r) => x.once('close', r));
      x.kill();
      return Promise.race([closed, sleep(5000)]);
    }));
    this.emit('pid', []);
    if (!silent) this.set('off');
  }

  async poll(gen) {
    let last = Date.now(), up0 = 0, down0 = 0;
    while (gen === this.gen && this.status === 'on') {
      try {
        const d = await api(this.port, this.secret, '/connections');
        if (gen !== this.gen) return;
        const now = Date.now(), dt = Math.max(0.2, (now - last) / 1000);
        last = now;
        const next = new Map();
        const conns = (d.connections || []).map((c) => {
          const p = this.prev.get(c.id) || { u: 0, d: 0 };
          next.set(c.id, { u: c.upload, d: c.download });
          const m = c.metadata || {};
          return {
            id: c.id, path: String(m.processPath || '').replace(/ \([^)]*\)$/, ''),
            host: m.host || m.destinationIP || '', port: m.destinationPort, network: m.network,
            tag: c.chains?.[c.chains.length - 1] || c.chains?.[0] || '', up: c.upload, down: c.download,
            upRate: (c.upload - p.u) / dt, downRate: (c.download - p.d) / dt, start: c.start
          };
        });
        this.prev = next;
        // Xray's own hop to the server repeats traffic already counted on the app's connection.
        const hop = conns.filter((c) => isXray(c.path));
        const hopUp = hop.reduce((s, c) => s + c.upRate, 0), hopDown = hop.reduce((s, c) => s + c.downRate, 0);
        this.emit('live', {
          up: Math.max(0, (d.uploadTotal - up0) / dt - hopUp), down: Math.max(0, (d.downloadTotal - down0) / dt - hopDown),
          upTotal: d.uploadTotal, downTotal: d.downloadTotal, conns: conns.filter((c) => !isXray(c.path))
        });
        up0 = d.uploadTotal; down0 = d.downloadTotal;
      } catch { /* a missed sample is harmless; a dead core is caught by 'close' */ }
      await sleep(1000);
    }
  }

  delay(tag) { return delay(this.port, this.secret, tag); }
}

/** Measures one profile with a throw-away core; needs no admin rights and no TUN. */
async function probe(corePath, makeConfig, tag, profiles = []) {
  const res = await resources(profiles);
  const { apiPort: port, apiSecret: secret } = res;
  const config = makeConfig(res);
  let lastErr = '';
  const side = config.xray && launch(xrayPath(corePath), config.xray, (l) => { if (/failed|rejected/i.test(l)) lastErr = `ERROR ${l.split(' > ').pop()}`; }, XRAY);
  const { child, ready } = launch(corePath, config, (l) => { if (/ERROR/.test(l)) lastErr = l; });
  try {
    await Promise.all([ready, side?.ready]);
    let err;
    // An OpenVPN handshake can outlast the first attempt.
    for (let i = 0; i < 2; i++) {
      try { return await delay(port, secret, tag); } catch (e) { err = e; }
    }
    throw new Error(lastErr.replace(/^ERROR(\[\d+\])?\s*(\[[^\]]*\]\s*)?/, '') || (/delay test|aborted|timeout/i.test(err.message) ? 'سرور جواب نداد' : err.message));
  } finally {
    child.kill(); side?.child.kill();
    ready.catch(() => {}); side?.ready.catch(() => {});
  }
}

module.exports = { Runner, probe, powershell, launch, api, freePort, XRAY };

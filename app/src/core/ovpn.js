'use strict';
// .ovpn -> sing-box "openvpn-client" endpoint.

const BLOCKS = ['ca', 'cert', 'key', 'tls-auth', 'tls-crypt', 'tls-crypt-v2', 'auth-user-pass'];

function tokenize(line) {
  const out = [];
  const re = /"((?:\\.|[^"\\])*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(line))) {
    if (m[3] !== undefined && /^[#;]/.test(m[3])) break;
    out.push(m[1] !== undefined ? m[1].replace(/\\(.)/g, '$1') : m[2] ?? m[3]);
  }
  return out;
}

const pemLines = (s) => s.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !/^[#;]/.test(l));
// "openssl x509 -text" output often precedes the PEM body; keep only the PEM blocks.
function certLines(s) {
  const blocks = s.match(/-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/g);
  if (!blocks) throw new Error('گواهی یا کلید داخل فایل OpenVPN خراب است');
  return blocks.flatMap(pemLines);
}

/**
 * @param text      contents of the .ovpn file
 * @param readFile  (relativePath) => string, for configs that reference external files
 */
function parseOvpn(text, readFile) {
  const d = {};          // directive -> last args
  const remotes = [];
  const inline = {};
  const lines = String(text).replace(/^\uFEFF/, '').split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    const open = line.match(/^<([a-z0-9-]+)>$/i);
    if (open) {
      const tag = open[1].toLowerCase();
      const body = [];
      while (++i < lines.length && lines[i].trim().toLowerCase() !== `</${tag}>`) body.push(lines[i]);
      if (tag === 'connection') {
        for (const l of body) { const t = tokenize(l.trim()); if (t[0] === 'remote') remotes.push(t.slice(1)); }
      } else inline[tag] = body.join('\n');
      continue;
    }
    const [name, ...args] = tokenize(line);
    if (!name) continue;
    const key = name.replace(/^--/, '').toLowerCase();
    if (key === 'remote') remotes.push(args); else d[key] = args;
  }

  if (inline.pkcs12 || d.pkcs12) throw new Error('فایل PKCS12 پشتیبانی نمی‌شه؛ نسخه‌ی ca/cert/key رو بگیر');
  if (/^tap/.test(d.dev?.[0] || '') || d['dev-type']?.[0] === 'tap') throw new Error('حالت TAP پشتیبانی نمی‌شه، فقط TUN');
  if (d.secret || inline.secret) throw new Error('حالت کلید ثابت (secret) پشتیبانی نمی‌شه');
  if (!remotes.length) throw new Error('آدرس سرور (remote) در فایل نیست');

  const content = (key) => {
    if (inline[key] !== undefined) return inline[key];
    const file = d[key]?.[0];
    if (!file || file === '[inline]') return undefined;
    if (!readFile) throw new Error(`فایل «${file}» کنار کانفیگ لازم است`);
    return readFile(file);
  };

  const net = (p) => (p && /^tcp/i.test(p) ? 'tcp' : 'udp');
  const defNet = net(d.proto?.[0]);
  const defPort = Number(d.port?.[0] || d.rport?.[0]) || 1194;
  const ep = {
    type: 'openvpn-client',
    servers: remotes.map(([server, port, proto]) => ({
      server, server_port: Number(port) || defPort, network: proto ? net(proto) : defNet
    })),
    // Apps are steered by our own rules, so everything sent here must go through the tunnel.
    redirect_gateway: true
  };
  if (d['remote-random']) ep.remote_random = true;

  const ca = content('ca');
  if (!ca) throw new Error('گواهی ca در فایل نیست');
  const tls = { certificate: certLines(ca), remote_certificate_tls: 'none' };
  const cert = content('cert');
  const key = content('key');
  if (cert && key) {
    if (/ENCRYPTED/.test(key)) throw new Error('کلید خصوصی رمزدار است؛ اول رمزش رو بردار');
    tls.client_certificate = certLines(cert);
    tls.client_key = certLines(key);
  }
  if (d['remote-cert-eku']) { tls.remote_certificate_eku = d['remote-cert-eku'][0]; delete tls.remote_certificate_tls; }
  else if (d['remote-cert-tls']) tls.remote_certificate_tls = d['remote-cert-tls'][0];
  else if (d['ns-cert-type']) tls.ns_certificate_type = d['ns-cert-type'][0];
  if (d['verify-x509-name']) {
    tls.server_name = d['verify-x509-name'][0];
    tls.server_name_type = d['verify-x509-name'][1] || 'subject';
  }
  if (d['tls-version-min']) tls.version_min = d['tls-version-min'][0];
  if (d['tls-version-max']) tls.version_max = d['tls-version-max'][0];

  for (const kind of ['tls-crypt-v2', 'tls-crypt', 'tls-auth']) {
    const k = content(kind);
    if (!k) continue;
    tls.control_wrap = { type: kind.replace(/-/g, '_'), key: pemLines(k) };
    const dir = d['key-direction']?.[0] ?? d['tls-auth']?.[1];
    if (kind === 'tls-auth' && dir !== undefined) tls.control_wrap.direction = dir === '1' ? 'client' : 'server';
    break;
  }
  ep.tls = tls;

  const ciphers = (d['data-ciphers'] || d['ncp-ciphers'])?.[0]?.split(':').map((c) => c.replace(/^\?/, '').toUpperCase());
  const legacy = d.cipher?.[0]?.toUpperCase();
  if (ciphers || legacy) {
    ep.data_ciphers = [...new Set([...(ciphers || ['AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305']), ...(legacy && legacy !== 'NONE' ? [legacy] : [])])];
  }
  const fallback = d['data-ciphers-fallback']?.[0]?.toUpperCase() || legacy;
  if (fallback && fallback !== 'NONE') ep.data_ciphers_fallback = fallback;
  if (d.auth) ep.auth = d.auth[0].toUpperCase();

  if (d['comp-lzo']) ep.compression_lzo = d['comp-lzo'][0] || 'adaptive';
  else if (d.compress) ep.compression = d.compress[0] || 'stub';
  if (d['allow-compression']) ep.allow_compression = d['allow-compression'][0];

  if (d['tun-mtu']) ep.mtu = Number(d['tun-mtu'][0]);
  if (d.mssfix && Number(d.mssfix[0]) > 0) ep.mss_fix = Number(d.mssfix[0]);
  if (d.fragment && Number(d.fragment[0]) > 0) ep.fragment = Number(d.fragment[0]);
  if (d['reneg-sec']) {
    const n = Number(d['reneg-sec'][0]);
    if (n === 0) ep.renegotiate_disabled = true; else if (n > 0) ep.renegotiate_interval = `${n}s`;
  }
  if (d['static-challenge']) throw new Error('این سرور کد یک‌بارمصرف می‌خواد که فعلاً پشتیبانی نمی‌شه');

  let needsAuth = d['auth-user-pass'] !== undefined || inline['auth-user-pass'] !== undefined;
  const creds = content('auth-user-pass');
  if (creds) {
    const [u, p] = creds.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
    if (u && p) { ep.username = u; ep.password = p; needsAuth = false; }
  }
  return { name: remotes[0][0], type: 'openvpn', endpoint: ep, needsAuth };
}

module.exports = { parseOvpn, BLOCKS };

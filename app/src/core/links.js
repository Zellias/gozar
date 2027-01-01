'use strict';
// Turns share links, subscriptions, Xray JSON and sing-box JSON into sing-box outbounds.
// Every parser returns { name, type, outbound } or throws an Error with a Persian message.

const { needsXray, xrayProfile } = require('./xray');

const SCHEMES = ['vless', 'vmess', 'trojan', 'ss', 'hysteria2', 'hy2', 'tuic', 'anytls', 'socks', 'socks5'];
const LINK_RE = new RegExp(`^(${SCHEMES.join('|')})://`, 'i');
const SINGBOX_TYPES = ['vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'hysteria', 'tuic', 'socks', 'http', 'anytls', 'shadowtls', 'ssh'];

function b64(s) {
  const clean = String(s).trim().replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(clean, 'base64').toString('utf8');
}

function decode(s) {
  try { return decodeURIComponent(s); } catch { return s; }
}

function toPort(value) {
  const p = Number(value);
  if (!Number.isInteger(p) || p < 1 || p > 65535) throw new Error('پورت سرور معتبر نیست');
  return p;
}

const truthy = (v) => v === true || ['1', 'true'].includes(String(v).toLowerCase());
const list = (v) => (Array.isArray(v) ? v : String(v || '').split(',')).map((x) => String(x).trim()).filter(Boolean);

// URL() lowercases nothing in non-special schemes except what we want; it keeps userinfo encoded.
function splitLink(link) {
  let u;
  try { u = new URL(link.trim()); } catch { throw new Error('ساختار لینک درست نیست'); }
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (!host) throw new Error('آدرس سرور در لینک نیست');
  const q = {};
  for (const [k, v] of u.searchParams) q[k] = v;
  return { host, port: u.port, user: decode(u.username), pass: decode(u.password), q, name: decode(u.hash.slice(1)).trim() };
}

function buildTls(o) {
  const mode = String(o.security || '').toLowerCase();
  if (!mode || mode === 'none') return undefined;
  if (mode !== 'tls' && mode !== 'reality' && mode !== 'xtls') throw new Error(`امنیت «${mode}» پشتیبانی نمی‌شه`);
  const tls = { enabled: true };
  const sni = o.sni || o.fallbackSni;
  if (sni) tls.server_name = sni;
  const alpn = list(o.alpn);
  if (alpn.length) tls.alpn = alpn;
  if (truthy(o.insecure)) tls.insecure = true;
  if (o.fp) tls.utls = { enabled: true, fingerprint: o.fp };
  if (mode === 'reality') {
    if (!o.pbk) throw new Error('کلید عمومی Reality ‏(pbk) در کانفیگ نیست');
    tls.reality = { enabled: true, public_key: o.pbk };
    if (o.sid) tls.reality.short_id = o.sid;
    tls.utls = { enabled: true, fingerprint: o.fp || 'chrome' };
  }
  return tls;
}

function buildTransport(o) {
  const net = String(o.net || 'tcp').toLowerCase();
  const path = o.path || '/';
  const host = o.host || '';
  switch (net) {
    case 'tcp':
    case 'raw': {
      if (String(o.headerType || '').toLowerCase() !== 'http') return undefined;
      const t = { type: 'http', path: list(path)[0] || '/' };
      if (host) t.host = list(host);
      return t;
    }
    case 'ws': {
      const t = { type: 'ws', path };
      const m = path.match(/^([^?]*)\?(.*)$/);
      if (m) {
        const params = new URLSearchParams(m[2]);
        const ed = Number(params.get('ed'));
        if (ed > 0) {
          params.delete('ed');
          const rest = params.toString();
          t.path = m[1] + (rest ? `?${rest}` : '');
          t.max_early_data = ed;
          t.early_data_header_name = 'Sec-WebSocket-Protocol';
        }
      }
      if (host) t.headers = { Host: host };
      return t;
    }
    case 'grpc': {
      const t = { type: 'grpc' };
      if (o.serviceName) t.service_name = o.serviceName;
      return t;
    }
    case 'h2':
    case 'http': {
      const t = { type: 'http', path };
      if (host) t.host = list(host);
      return t;
    }
    case 'httpupgrade': {
      const t = { type: 'httpupgrade', path };
      if (host) t.host = host;
      return t;
    }
    case 'quic':
      return { type: 'quic' };
    default:
      throw new Error(`ترنسپورت «${net}» پشتیبانی نمی‌شه`);
  }
}

const compact = (obj) => Object.fromEntries(Object.entries(obj).filter(([, v]) => v !== undefined && v !== ''));

function parseVlessTrojan(link, type) {
  const { host, port, user, pass, q, name } = splitLink(link);
  if (!user) throw new Error(type === 'vless' ? 'UUID در لینک نیست' : 'رمز در لینک نیست');
  const o = {
    ...q, net: q.type, security: q.security || (type === 'trojan' ? 'tls' : ''), sni: q.sni || q.peer, insecure: truthy(q.allowInsecure || q.insecure),
    encryption: type === 'vless' ? q.encryption : ''
  };
  if (needsXray(o)) {
    const cred = type === 'vless' ? { id: user, flow: q.flow } : { password: pass ? `${user}:${pass}` : user };
    return { name: name || host, type, ...xrayProfile(type, { server: host, port: toPort(port || 443) }, cred, o) };
  }
  const out = {
    type,
    server: host,
    server_port: toPort(port || 443),
    ...(type === 'vless'
      ? { uuid: user, flow: (q.flow || '').replace(/-udp443$/, '') || undefined, packet_encoding: 'xudp' }
      : { password: pass ? `${user}:${pass}` : user }),
    tls: buildTls({
      security: q.security || (type === 'trojan' ? 'tls' : ''),
      sni: q.sni || q.peer, fallbackSni: q.host || host, alpn: q.alpn, fp: q.fp,
      insecure: q.allowInsecure || q.insecure, pbk: q.pbk, sid: q.sid
    }),
    transport: buildTransport({ net: q.type, path: q.path, host: q.host, serviceName: q.serviceName, headerType: q.headerType })
  };
  return { name: name || host, type, outbound: compact(out) };
}

function parseVmess(link) {
  let v;
  try { v = JSON.parse(b64(link.replace(/^vmess:\/\//i, ''))); } catch { throw new Error('محتوای لینک VMess خونده نشد'); }
  if (!v.add || !v.id) throw new Error('آدرس یا UUID در لینک VMess نیست');
  const o = {
    net: v.net, security: v.tls, sni: v.sni, host: v.host, path: v.path, alpn: v.alpn, fp: v.fp, insecure: truthy(v.allowInsecure || v.insecure),
    pbk: v.pbk, sid: v.sid, extra: v.extra, fm: v.fm, ech: v.ech, pcs: v.pcs, vcn: v.vcn,
    // For these transports VMess links reuse "type" and "path".
    ...(/kcp/i.test(v.net) ? { headerType: v.type, seed: v.path } : { mode: v.mode || (v.type === 'none' ? '' : v.type) })
  };
  if (needsXray(o)) return { name: v.ps || v.add, type: 'vmess', ...xrayProfile('vmess', { server: v.add, port: toPort(v.port) }, { id: v.id, security: v.scy }, o) };
  const out = {
    type: 'vmess', server: v.add, server_port: toPort(v.port), uuid: v.id,
    security: v.scy || 'auto', alter_id: Number(v.aid) || 0, packet_encoding: 'xudp',
    tls: buildTls({ security: v.tls, sni: v.sni, fallbackSni: v.host || v.add, alpn: v.alpn, fp: v.fp, insecure: v.allowInsecure, pbk: v.pbk, sid: v.sid }),
    transport: buildTransport({ net: v.net, path: v.path, host: v.host, serviceName: v.path, headerType: v.type })
  };
  return { name: v.ps || v.add, type: 'vmess', outbound: compact(out) };
}

function parseSs(link) {
  let body = link.trim();
  let name = '';
  const hash = body.indexOf('#');
  if (hash >= 0) { name = decode(body.slice(hash + 1)).trim(); body = body.slice(0, hash); }
  // Legacy form: the whole "method:pass@host:port" is base64.
  if (!body.includes('@')) body = `ss://${b64(body.slice(5))}`;
  const m = body.match(/^ss:\/\/(.*)@(\[[^\]]+\]|[^:/?]+):(\d+)\/?(?:\?(.*))?$/i);
  if (!m) throw new Error('ساختار لینک Shadowsocks درست نیست');
  let cred = decode(m[1]);
  if (!cred.includes(':')) cred = b64(cred);
  const i = cred.indexOf(':');
  if (i < 1) throw new Error('روش رمزنگاری یا رمز Shadowsocks نیست');
  const host = m[2].replace(/^\[|\]$/g, '');
  const out = { type: 'shadowsocks', server: host, server_port: toPort(m[3]), method: cred.slice(0, i), password: cred.slice(i + 1) };
  const plugin = new URLSearchParams(m[4] || '').get('plugin');
  if (plugin) {
    const [pname, ...opts] = plugin.split(';');
    const known = { 'obfs-local': 'obfs-local', 'simple-obfs': 'obfs-local', 'v2ray-plugin': 'v2ray-plugin' }[pname];
    if (!known) throw new Error(`پلاگین «${pname}» پشتیبانی نمی‌شه`);
    out.plugin = known;
    out.plugin_opts = opts.join(';');
  }
  return { name: name || host, type: 'shadowsocks', outbound: out };
}

function parseHy2(link) {
  // Port hopping ("host:443,5000-6000") is not a valid URL port, so pull it out first.
  let hop = '';
  const fixed = link.replace(/^(hysteria2|hy2):\/\/([^/?#]*)/i, (_, s, auth) => {
    const m = auth.match(/^(.*):(\d+)([,-][\d,-]+)$/);
    if (!m) return `hysteria2://${auth}`;
    hop = m[2] + m[3];
    return `hysteria2://${m[1]}:${m[2]}`;
  });
  const { host, port, user, pass, q, name } = splitLink(fixed);
  const out = {
    type: 'hysteria2', server: host, server_port: toPort(port || 443),
    password: pass ? `${user}:${pass}` : user,
    tls: { enabled: true, server_name: q.sni || host }
  };
  const ports = q.mport || hop;
  if (ports) {
    out.server_ports = list(ports).map((p) => (p.includes('-') ? p.replace('-', ':') : `${p}:${p}`));
    delete out.server_port;
  }
  if (truthy(q.insecure)) out.tls.insecure = true;
  if (q.alpn) out.tls.alpn = list(q.alpn);
  if (q.obfs && q.obfs !== 'none') out.obfs = { type: q.obfs, password: q['obfs-password'] || '' };
  return { name: name || host, type: 'hysteria2', outbound: out };
}

function parseTuic(link) {
  const { host, port, user, pass, q, name } = splitLink(link);
  const tls = { enabled: true, server_name: q.sni || host, alpn: list(q.alpn || 'h3') };
  if (truthy(q.allow_insecure || q.allowInsecure || q.insecure)) tls.insecure = true;
  return {
    name: name || host, type: 'tuic',
    outbound: compact({
      type: 'tuic', server: host, server_port: toPort(port || 443), uuid: user, password: pass,
      congestion_control: q.congestion_control, udp_relay_mode: q.udp_relay_mode, tls
    })
  };
}

function parseAnytls(link) {
  const { host, port, user, pass, q, name } = splitLink(link);
  const tls = buildTls({ security: q.security || 'tls', sni: q.sni, fallbackSni: host, alpn: q.alpn, fp: q.fp, insecure: q.insecure || q.allowInsecure, pbk: q.pbk, sid: q.sid });
  return { name: name || host, type: 'anytls', outbound: { type: 'anytls', server: host, server_port: toPort(port || 443), password: pass ? `${user}:${pass}` : user, tls } };
}

function parseSocks(link) {
  const { host, port, user, pass, name } = splitLink(link);
  let username = user, password = pass;
  if (user && !pass && b64(user).includes(':')) [username, password] = b64(user).split(/:(.*)/s);
  return { name: name || host, type: 'socks', outbound: compact({ type: 'socks', server: host, server_port: toPort(port || 1080), version: '5', username, password }) };
}

function parseLink(link) {
  const scheme = (link.match(LINK_RE) || [])[1]?.toLowerCase();
  switch (scheme) {
    case 'vless': return parseVlessTrojan(link, 'vless');
    case 'trojan': return parseVlessTrojan(link, 'trojan');
    case 'vmess': return parseVmess(link);
    case 'ss': return parseSs(link);
    case 'hysteria2': case 'hy2': return parseHy2(link);
    case 'tuic': return parseTuic(link);
    case 'anytls': return parseAnytls(link);
    case 'socks': case 'socks5': return parseSocks(link);
    default: throw new Error('این نوع لینک رو نمی‌شناسم');
  }
}

// Xray / V2Ray JSON outbound -> sing-box outbound
function fromXray(ob, remark) {
  const type = ob.protocol;
  const s = ob.settings || {};
  const st = ob.streamSettings || {};
  const tlsS = st.realitySettings || st.tlsSettings || {};
  const net = st.network || 'tcp';
  const ns = { ws: st.wsSettings, grpc: st.grpcSettings, http: st.httpSettings, h2: st.httpSettings, httpupgrade: st.httpupgradeSettings, tcp: st.tcpSettings, raw: st.rawSettings || st.tcpSettings }[net] || {};
  const header = ns.header || {};
  const reqPath = header.request?.path;
  const reqHost = header.request?.headers?.Host;
  const node = s.vnext?.[0] || s.servers?.[0] || s;
  const user = node.users?.[0] || node;
  const server = node.address;
  if (!server) throw new Error('آدرس سرور در JSON نیست');
  const host = ns.host || ns.headers?.Host || (Array.isArray(reqHost) ? reqHost.join(',') : reqHost) || '';
  const xh = st.xhttpSettings || st.splithttpSettings || {};
  const o = {
    net, security: st.security, sni: tlsS.serverName, alpn: tlsS.alpn, fp: tlsS.fingerprint, insecure: truthy(tlsS.allowInsecure),
    pbk: tlsS.publicKey || tlsS.password, sid: tlsS.shortId, spx: tlsS.spiderX, pqv: tlsS.mldsa65Verify,
    ech: tlsS.echConfigList, pcs: tlsS.pinnedPeerCertSha256, vcn: tlsS.verifyPeerCertByName, fm: st.finalmask,
    encryption: type === 'vless' ? user.encryption : '',
    path: xh.path || ns.path, host: xh.host || (Array.isArray(host) ? host.join(',') : host), mode: xh.mode, extra: xh.extra,
    serviceName: ns.serviceName, seed: st.kcpSettings?.seed, headerType: st.kcpSettings?.header?.type
  };
  if (needsXray(o)) {
    const cred = { id: user.id, flow: user.flow, security: user.security, password: node.password };
    return { name: remark || ob.tag || server, type, ...xrayProfile(type, { server, port: toPort(node.port) }, cred, o) };
  }
  const shared = {
    tls: buildTls({
      security: st.security, sni: tlsS.serverName, fallbackSni: server, alpn: tlsS.alpn, fp: tlsS.fingerprint,
      insecure: tlsS.allowInsecure, pbk: tlsS.publicKey || tlsS.password, sid: tlsS.shortId
    }),
    transport: buildTransport({
      net, path: ns.path || (Array.isArray(reqPath) ? reqPath[0] : reqPath), host: Array.isArray(host) ? host.join(',') : host,
      serviceName: ns.serviceName, headerType: header.type
    })
  };
  const base = { server, server_port: toPort(node.port) };
  let out;
  if (type === 'vless') {
    out = { type, ...base, uuid: user.id, flow: (user.flow || '').replace(/-udp443$/, '') || undefined, packet_encoding: 'xudp', ...shared };
  } else if (type === 'vmess') {
    out = { type, ...base, uuid: user.id, security: user.security || 'auto', alter_id: Number(user.alterId) || 0, packet_encoding: 'xudp', ...shared };
  } else if (type === 'trojan') {
    out = { type, ...base, password: node.password, ...shared };
  } else if (type === 'shadowsocks') {
    out = { type, ...base, method: node.method, password: node.password };
  } else if (type === 'socks') {
    out = { type, ...base, version: '5', username: user.user, password: user.pass };
  } else throw new Error(`پروتکل «${type}» پشتیبانی نمی‌شه`);
  return { name: remark || ob.tag || server, type, outbound: compact(out) };
}

function fromJson(data) {
  const results = [], errors = [];
  for (const cfg of Array.isArray(data) ? data : [data]) {
    const obs = Array.isArray(cfg.outbounds) ? cfg.outbounds : [cfg];
    for (const ob of obs) {
      try {
        if (ob.protocol) {
          if (['freedom', 'blackhole', 'dns', 'loopback'].includes(ob.protocol)) continue;
          results.push(fromXray(ob, cfg.remarks));
        } else if (SINGBOX_TYPES.includes(ob.type)) {
          const { tag, detour, ...rest } = ob;
          if (detour) throw new Error(`کانفیگ زنجیره‌ای «${tag}» پشتیبانی نمی‌شه`);
          results.push({ name: tag || ob.server, type: ob.type, outbound: rest });
        }
      } catch (e) { errors.push(e.message); }
    }
  }
  return { results, errors };
}

// Free text in, profiles out. Handles links, base64 bundles and JSON.
function parseText(text) {
  const src = String(text || '').trim();
  if (!src) return { results: [], errors: ['متنی وارد نشده'] };
  if (/^[[{]/.test(src)) {
    let data;
    try { data = JSON.parse(src); } catch { return { results: [], errors: ['JSON معتبر نیست'] }; }
    const r = fromJson(data);
    if (!r.results.length && !r.errors.length) r.errors.push('سروری در این JSON پیدا نشد');
    return r;
  }
  if (/^\s*<(!doctype|html)/i.test(src)) return { results: [], errors: ['این لینک به‌جای کانفیگ یک صفحه‌ی وب برگردوند'] };
  if (/^proxies:/m.test(src)) return { results: [], errors: ['این اشتراک با فرمت Clash است؛ از پنلت لینک نوع V2Ray رو بگیر'] };
  let lines = src.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (!lines.some((l) => /^[a-z0-9]+:\/\//i.test(l))) {
    const dec = b64(src);
    if (SCHEMES.some((s) => dec.includes(`${s}://`))) lines = dec.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  }
  const results = [], errors = [];
  for (const line of lines) {
    if (line.startsWith('#') || line.startsWith('//')) continue;
    try { results.push(parseLink(line)); } catch (e) { errors.push(`${line.slice(0, 18)}… : ${e.message}`); }
  }
  return { results, errors };
}

module.exports = { parseText, parseLink };

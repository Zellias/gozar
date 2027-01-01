'use strict';
// Outbounds that sing-box cannot carry (XHTTP, mKCP, VLESS encryption, ECH/finalmask links) run in a
// second core, Xray 26+. This module builds its config; runner.js runs it next to sing-box.

const XRAY_ONLY = ['xhttp', 'splithttp', 'kcp', 'mkcp'];
const list = (v) => (Array.isArray(v) ? v : String(v || '').split(',')).map((x) => String(x).trim()).filter(Boolean);
const clean = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== '' && !(Array.isArray(v) && !v.length)));

const needsXray = (o) => XRAY_ONLY.includes(String(o.net || '').toLowerCase())
  || !!(o.encryption && o.encryption !== 'none') || !!(o.fm || o.ech || o.pcs || o.vcn || o.pqv);

function json(v, what) {
  if (!v) return undefined;
  if (typeof v === 'object') return v;
  try { return JSON.parse(v); } catch { throw new Error(`بخش ${what} کانفیگ خراب است`); }
}

/**
 * node: { server, port }, cred: { id | password, flow, security }, o: link parameters
 * Returns the extra profile fields: { xray, server, port, pin, plain }.
 */
function xrayProfile(type, node, cred, o) {
  let net = String(o.net || 'tcp').toLowerCase();
  net = { splithttp: 'xhttp', mkcp: 'kcp', tcp: 'raw' }[net] || net;
  const security = String(o.security || 'none').toLowerCase();
  const host = o.host || o.sni || node.server;
  const stream = { network: net, security };

  if (net === 'xhttp') stream.xhttpSettings = clean({ path: o.path || '/', host, mode: o.mode || 'auto', extra: json(o.extra, 'extra') });
  else if (net === 'kcp') stream.kcpSettings = {};
  else if (net === 'ws') stream.wsSettings = { path: o.path || '/', host };
  else if (net === 'httpupgrade') stream.httpupgradeSettings = { path: o.path || '/', host };
  else if (net === 'grpc') stream.grpcSettings = clean({ serviceName: o.serviceName, authority: o.authority, multiMode: o.mode === 'multi' || undefined });
  else if (net !== 'raw') throw new Error(`ترنسپورت «${net}» پشتیبانی نمی‌شه`);

  const fm = json(o.fm, 'finalmask');
  if (fm) stream.finalmask = fm;
  else if (net === 'kcp') {
    // Xray 26 replaced kcp "header" and "seed" with these masks.
    const header = o.headerType && o.headerType !== 'none' ? o.headerType.replace('wechat-video', 'wechat') : '';
    stream.finalmask = { udp: [...(header ? [{ type: 'mkcp-legacy', settings: { header } }] : []), { type: 'mkcp-legacy', settings: clean({ value: o.seed }) }] };
  }

  if (security === 'tls') {
    stream.tlsSettings = clean({
      serverName: o.sni || o.host || node.server, alpn: list(o.alpn), fingerprint: o.fp,
      echConfigList: o.ech, pinnedPeerCertSha256: o.pcs, verifyPeerCertByName: o.vcn
    });
  } else if (security === 'reality') {
    if (!o.pbk) throw new Error('کلید عمومی Reality ‏(pbk) در کانفیگ نیست');
    stream.realitySettings = clean({ serverName: o.sni, fingerprint: o.fp || 'chrome', password: o.pbk, shortId: o.sid, spiderX: o.spx, mldsa65Verify: o.pqv });
  } else if (security !== 'none') throw new Error(`امنیت «${security}» پشتیبانی نمی‌شه`);

  const addr = { address: node.server, port: node.port };
  const settings = {
    vless: () => clean({ ...addr, id: cred.id, encryption: o.encryption || 'none', flow: cred.flow }),
    vmess: () => ({ ...addr, id: cred.id, security: cred.security || 'auto' }),
    trojan: () => ({ ...addr, password: cred.password })
  }[type];
  if (!settings) throw new Error(`پروتکل «${type}» با این ترنسپورت پشتیبانی نمی‌شه`);
  return {
    server: node.server, port: node.port,
    // Xray dropped allowInsecure; the runner pins the certificate the server shows instead.
    pin: security === 'tls' && !!o.insecure && !o.pcs,
    plain: security === 'none' && type !== 'vmess' && (o.encryption || 'none') === 'none',
    xray: { protocol: type, settings: settings(), streamSettings: stream }
  };
}

/**
 * Links one profile into both cores:
 *   app -> sing-box -> SOCKS (loopback, password) -> Xray -> loopback relay in sing-box -> server
 * The relay makes sing-box do the DNS lookup and the real dial, so Xray's own traffic can never
 * loop back into the tunnel.
 */
function attachXray(cfg, p, tag, opts) {
  const socks = opts.port(), relay = opts.port();
  const auth = { user: 'gozar', pass: opts.apiSecret };
  cfg.outbounds.push({ type: 'socks', tag, server: '127.0.0.1', server_port: socks, version: '5', username: auth.user, password: auth.pass });
  cfg.inbounds.push({ type: 'direct', tag: `relay-${p.id}`, listen: '127.0.0.1', listen_port: relay, override_address: p.server, override_port: p.port });
  cfg.route.rules.unshift({ inbound: [`relay-${p.id}`], action: 'route', outbound: 'direct' });

  if (!cfg.xray) {
    // Not enumerable: it must not end up in the JSON that sing-box reads.
    Object.defineProperty(cfg, 'xray', { value: { log: { loglevel: 'warning' }, inbounds: [], outbounds: [], routing: { rules: [] } } });
  }
  const out = structuredClone(p.xray);
  Object.assign(out.settings, { address: '127.0.0.1', port: relay });
  const pin = opts.pins?.[p.id];
  if (pin) out.streamSettings.tlsSettings.pinnedPeerCertSha256 = pin;
  cfg.xray.inbounds.push({ tag: `in-${p.id}`, listen: '127.0.0.1', port: socks, protocol: 'socks', settings: { auth: 'password', accounts: [auth], udp: true } });
  cfg.xray.outbounds.push({ ...out, tag });
  cfg.xray.routing.rules.push({ inboundTag: [`in-${p.id}`], outboundTag: tag });
}

module.exports = { needsXray, xrayProfile, attachXray };

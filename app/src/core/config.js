'use strict';
// Builds the sing-box 1.14 config from app rules + profiles.

const { attachXray } = require('./xray');

const TUN_NAME = 'Gozar';
const DIRECT = 'direct';
const BLOCK = 'block';
const tagOf = (profileId) => `p-${profileId}`;
const isIp = (h) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(':');

const esc = (s) => s.replace(/[\\.+*?()|[\]{}^$]/g, '\\$&');

// Case-insensitive, because Windows paths are. Matching by file name survives
// apps such as Discord that move to a new folder on every update.
function processRegex(app) {
  const full = app.path.replace(/\//g, '\\');
  const cut = full.lastIndexOf('\\');
  if (app.match === 'path') return `(?i)^${esc(full)}$`;
  if (app.match === 'folder') {
    const dir = full.slice(0, cut);
    if (cut < 3 || /^[a-z]:$/i.test(dir)) throw new Error(`پوشه‌ی «${app.name}» ریشه‌ی درایو است و همه‌چیز رو می‌گیره`);
    return `(?i)^${esc(dir)}\\\\`;
  }
  return `(?i)(^|\\\\)${esc(full.slice(cut + 1))}$`;
}

function dnsServer(tag, spec, detour) {
  const extra = detour ? { detour } : {};
  const m = String(spec).trim().match(/^(https|tls|tcp|udp):\/\/(\[[^\]]+\]|[^:/]+)(?::(\d+))?(\/.*)?$/i);
  const type = m ? m[1].toLowerCase() : 'udp';
  const server = (m ? m[2] : String(spec).trim()).replace(/^\[|\]$/g, '');
  if (!isIp(server)) throw new Error(`آدرس DNS باید IP باشه، نه «${server}»`);
  const s = { type, tag, server, ...extra };
  if (m?.[3]) s.server_port = Number(m[3]);
  if (type === 'https' && m?.[4] && m[4] !== '/') s.path = m[4];
  return s;
}

function addProfile(cfg, p, opts) {
  const tag = tagOf(p.id);
  if (p.type === 'openvpn') {
    if (p.needsAuth && !(p.endpoint.username && p.endpoint.password)) throw new Error(`نام کاربری و رمز «${p.name}» وارد نشده`);
    cfg.endpoints.push({ ...p.endpoint, tag });
  } else if (p.xray) attachXray(cfg, p, tag, opts);
  else cfg.outbounds.push({ ...p.outbound, tag });
}

function skeleton(opts) {
  const cfg = {
    log: { level: 'info', timestamp: false },
    dns: { servers: [dnsServer('dns-direct', opts.directDns)], rules: [], final: 'dns-direct', strategy: 'ipv4_only' },
    endpoints: [],
    inbounds: [],
    outbounds: [{ type: 'direct', tag: DIRECT }],
    route: { rules: [], final: DIRECT, auto_detect_interface: true, default_domain_resolver: 'dns-direct' },
    experimental: { clash_api: { external_controller: `127.0.0.1:${opts.apiPort}`, secret: opts.apiSecret } }
  };
  return cfg;
}

/**
 * state: { profiles, apps, defaultRoute, settings }
 * opts:  { directDns, apiPort, apiSecret, port(), pins?, inbound? }  inbound replaces the TUN in tests
 * The result carries the second core's config, if one is needed, in the hidden property `xray`.
 */
function buildConfig(state, opts) {
  const { settings } = state;
  const cfg = skeleton(opts);
  const byId = new Map(state.profiles.map((p) => [p.id, p]));
  const apps = state.apps.filter((a) => a.enabled !== false);

  const used = new Set();
  const need = (route, who) => {
    if (route === DIRECT || route === BLOCK) return;
    // Never fall back to direct here: that would silently expose the real IP.
    if (!byId.has(route)) throw new Error(`مسیر «${who}» به سروری وصله که دیگه وجود نداره`);
    used.add(route);
  };
  apps.forEach((a) => need(a.route, a.name));
  need(state.defaultRoute, 'بقیه‌ی برنامه‌ها');
  for (const id of used) addProfile(cfg, byId.get(id), opts);

  cfg.inbounds.push(opts.inbound || {
    type: 'tun', tag: 'tun-in', interface_name: TUN_NAME,
    address: ['172.29.77.1/30', 'fdfe:dcba:7700::1/126'],
    mtu: 1500, auto_route: true, strict_route: true, stack: 'mixed'
  });

  // --- DNS. Windows resolves names in one shared service, so a DNS query cannot be tied to
  // an app. FakeIP postpones the real lookup until the connection (and its app) is known.
  const firstProxy = [...used][0];
  for (const id of used) cfg.dns.servers.push(dnsServer(`dns-${id}`, settings.remoteDns, tagOf(id)));
  cfg.dns.rules.push({ domain_suffix: ['lan', 'local', 'arpa', 'localhost', 'home', 'msftconnecttest.com', 'msftncsi.com'], action: 'route', server: 'dns-direct' });
  cfg.dns.rules.push({ query_type: ['HTTPS', 'SVCB'], action: 'predefined', rcode: 'NOERROR' });
  if (settings.fakeIp && firstProxy) {
    cfg.dns.servers.push({ type: 'fakeip', tag: 'dns-fake', inet4_range: '198.18.0.0/15' });
    cfg.dns.rules.push({ query_type: ['A', 'AAAA'], action: 'route', server: 'dns-fake' });
  } else if (firstProxy) cfg.dns.final = `dns-${firstProxy}`;

  // --- Routing
  const rules = cfg.route.rules;
  rules.push({ action: 'sniff' });
  rules.push({ type: 'logical', mode: 'or', rules: [{ protocol: 'dns' }, { port: 53 }], action: 'hijack-dns' });

  const routeRules = (match, route) => {
    if (route === BLOCK) return [{ ...match, action: 'reject' }];
    if (route === DIRECT) return [{ ...match, action: 'route', outbound: DIRECT }];
    const tag = tagOf(route);
    if (byId.get(route).type === 'openvpn') {
      // OpenVPN carries IP packets, so resolve the name through the tunnel first.
      return [
        { ...match, action: 'resolve', server: `dns-${route}`, strategy: 'ipv4_only' },
        { ...match, action: 'route', outbound: tag }
      ];
    }
    const lan = { ip_is_private: true };
    return [
      { ...(Object.keys(match).length ? { type: 'logical', mode: 'and', rules: [match, lan] } : lan), action: 'route', outbound: DIRECT },
      { ...match, action: 'route', outbound: tag }
    ];
  };

  // Exact path first, then file name, then whole folder: the most specific rule wins.
  const rank = { path: 0, name: 1, folder: 2 };
  const ordered = [...apps].sort((a, b) => (rank[a.match] ?? 1) - (rank[b.match] ?? 1));
  for (const a of ordered) rules.push(...routeRules({ process_path_regex: [processRegex(a)] }, a.route));

  // Extra hosts that Xray dials itself (XHTTP download servers) must not loop into the default line.
  if (cfg.xray) rules.push({ process_path_regex: ['(?i)\\\\xray\\.exe$'], action: 'route', outbound: DIRECT });

  if (state.defaultRoute === BLOCK) rules.push({ network: ['tcp', 'udp'], action: 'reject' });
  else if (state.defaultRoute !== DIRECT) rules.push(...routeRules({ network: ['tcp', 'udp'] }, state.defaultRoute));
  return cfg;
}

// A core with no inbound at all: used to measure latency without touching the system network.
function buildProbe(profile, opts) {
  const cfg = skeleton(opts);
  addProfile(cfg, profile, opts);
  if (profile.type === 'openvpn') {
    cfg.dns.servers.push(dnsServer('dns-probe', opts.remoteDns, tagOf(profile.id)));
    cfg.dns.final = 'dns-probe';
  }
  return cfg;
}

module.exports = { buildConfig, buildProbe, processRegex, tagOf, DIRECT, BLOCK, TUN_NAME };

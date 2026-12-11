// What LuCI shows and does with exits: a readable description of each exit (protocol, security, transport,
// server, the exit it rides, a subscription's servers) without secrets, removing an exit with everything it
// owns, choosing one server of a subscription, editing or replacing a proxy exit's configuration.
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { run, log, PERSIST, RUN } from 'detour.core';
import * as links from 'detour.links';
import * as engines from 'detour.engines';
import * as wgconf from 'detour.wgconf';
import * as autorules from 'detour.autorules';
import * as tt from 'detour.tt';

const UP = { vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', shadowsocks: 'Shadowsocks', hysteria2: 'Hysteria2',
	hysteria: 'Hysteria', tuic: 'TUIC', wireguard: 'WireGuard', anytls: 'AnyTLS', shadowtls: 'ShadowTLS',
	socks: 'SOCKS', http: 'HTTP' };
const NET = { tcp: 'TCP', raw: 'TCP', ws: 'WebSocket', grpc: 'gRPC', http: 'HTTP/2', h2: 'HTTP/2',
	httpupgrade: 'HTTPUpgrade', xhttp: 'XHTTP', splithttp: 'XHTTP', quic: 'QUIC', kcp: 'mKCP' };

// "VLESS · Reality · TCP · Vision" from a sing-box or an Xray outbound
export function summary(o) {
	if (type(o) != 'object') return '';
	if (o.type == 'trusttunnel') return tt.summary(o) + (o.anti_dpi ? ' · anti-DPI' : '');
	const p = [];
	if (o.protocol) {   // Xray
		const ss = o.streamSettings ?? {};
		if (o.protocol == 'hysteria') return 'Hysteria2' + (ss.finalmask?.udp ? ' · obfs' : '');
		push(p, UP[o.protocol] ?? o.protocol);
		if (ss.security == 'reality') push(p, 'Reality'); else if (ss.security == 'tls') push(p, 'TLS');
		// a transport is a word only for the protocols that have one (Shadowsocks over "tcp" says nothing)
		if (o.protocol != 'shadowsocks' || (ss.network && ss.network != 'tcp')) push(p, NET[ss.network ?? 'tcp'] ?? ss.network);
		const flow = o.settings?.vnext?.[0]?.users?.[0]?.flow;
		if (flow && index(flow, 'vision') >= 0) push(p, 'Vision');
		if (length(ss.tlsSettings?.pinnedPeerCertSha256 ?? '')) push(p, 'pinned');
		if (ss.finalmask) push(p, 'finalmask');
	}
	else {              // sing-box
		push(p, UP[o.type] ?? o.type);
		if (o.tls?.reality?.enabled) push(p, 'Reality'); else if (o.tls?.enabled && index([ 'hysteria2', 'hysteria', 'tuic' ], o.type) < 0) push(p, 'TLS');
		if (o.transport?.type) push(p, NET[o.transport.type] ?? o.transport.type);
		else if (index([ 'vless', 'vmess', 'trojan' ], o.type) >= 0) push(p, 'TCP');
		if (o.flow && index(o.flow, 'vision') >= 0) push(p, 'Vision');
		if (o.type == 'hysteria2' && o.obfs?.type) push(p, 'obfs');
		if (length(o.tls?.certificate_public_key_sha256 ?? [])) push(p, 'pinned');
	}
	return join(' · ', filter(p, (x) => x));
};

function server_of(o) {
	if (o?.type == 'trusttunnel') {
		const a = tt.first_address(o);
		return { server: o.hostname ?? a[0], port: a[1] };
	}
	if (o?.protocol) {
		const v = o.settings?.vnext?.[0] ?? o.settings?.servers?.[0] ?? o.settings;   // flat: Hysteria
		return { server: v?.address, port: v?.port };
	}
	return { server: o?.server, port: o?.server_port };
}

// a server over UDP (QUIC and the like): no TCP connection to test it by
export function is_udp(o) {
	if (type(o) != 'object') return false;
	if (o.type == 'trusttunnel') return o.upstream_protocol == 'http3';
	if (o.protocol) return o.protocol == 'hysteria' || index([ 'kcp', 'quic' ], o.streamSettings?.network ?? 'tcp') >= 0;
	return index([ 'hysteria2', 'hysteria', 'tuic', 'wireguard' ], o.type) >= 0 || o.transport?.type == 'quic';
};

// the TLS hello of a server dialed directly: { sni } (Reality too: its borrowed name), null without TLS
export function tls_of(o) {
	if (type(o) != 'object') return null;
	if (o.type == 'trusttunnel') return (o.upstream_protocol == 'http3') ? null : { sni: o.custom_sni || o.hostname || server_of(o).server };
	if (o.protocol) {
		const ss = o.streamSettings ?? {};
		if (ss.security != 'tls' && ss.security != 'reality') return null;
		if (index([ 'kcp', 'quic' ], ss.network ?? 'tcp') >= 0 || o.protocol == 'hysteria') return null;
		return { sni: ss.tlsSettings?.serverName ?? ss.realitySettings?.serverName ?? server_of(o).server };
	}
	if (!o.tls?.enabled || is_udp(o)) return null;
	return { sni: o.tls.server_name ?? o.server };
};

function read_json(f) {
	try { return json(fs.readfile(f) ?? 'null'); } catch (e) { return null; }
}

function outbounds_of(f) {
	let o = read_json(f);
	if (type(o?.outbounds) == 'array') o = o.outbounds;
	return filter((type(o) == 'array') ? o : [ o ], (x) => type(x) == 'object');
}

// the engine of an exit: "<exit>_eng", or the one whose device is the exit's device
function engine_of(c, name) {
	if (c.get('detour', name + '_eng') == 'engine') return name + '_eng';
	// the exit's device: "device", else its interface name (core.load does the same)
	const dev = c.get('detour', name, 'device') ?? c.get('detour', name, 'iface') ?? name;
	let e = null;
	c.foreach('detour', 'engine', (s) => { if (!e && dev && s.device == dev) e = s['.name']; });
	return e;
}

// the subscription an exit belongs to ("<sub>_sub")
function sub_of(c, name) {
	const m = match(name, /^(.+)_sub$/);
	return (m && c.get('detour', m[1]) == 'subscription') ? m[1] : null;
}

export function info() {
	const c = cursor(), out = [];
	c.foreach('detour', 'exit', function(s) {
		const n = s['.name'];
		const iface = s.iface ?? n;
		const x = { name: n, label: s.label ?? n, enabled: s.enabled != '0', device: s.device ?? iface, iface,
			warp: s.warp == '1', kind: null, proto: '', server: null, port: null, via: null };
		const eng = engine_of(c, n);
		const nproto = c.get('network', iface, 'proto');
		if (eng) {
			const e = c.get_all('detour', eng);
			x.engine = eng;
			x.kind = (e.type == 'xray' || e.type == 'trusttunnel') ? e.type : 'singbox';
			x.via = e.via ?? null;
			x.engine_enabled = e.enabled != '0';
			x.fragment = e.fragment == '1';
			const outs = outbounds_of(e.outbound);
			const sub = sub_of(c, n);
			if (sub) {
				x.sub_engine = x.kind;   // the engine that runs it now (the chosen one comes with the next update)
				x.kind = 'subscription';
				x.subscription = sub;
				x.pick = e.pick ?? null;
				const names = read_json(engines.names_file(n)) ?? [];
				// out of the automatic choice: by hand or left out by the subscription's rules
				const auto = autorules.auto_flags(c.get_all('detour', sub), outs, map(outs, (o, i) => names[i] ?? null),
					map(outs, (o, i) => engines.server_key(o, names[i] ?? null)));
				x.servers = [];
				for (let i, o in outs) {
					const nm = names[i] ?? null;
					const sv = server_of(o);
					const key = engines.server_key(o, nm);
					push(x.servers, { key, name: nm ?? sprintf('%s:%s', sv.server, sv.port), proto: summary(o), server: sv.server, port: sv.port,
						chain: links.chain_hosts(o), manual: !auto[i] });
				}
				const st = c.get_all('detour', sub);
				const ss = read_json(sprintf('%s/subs/%s.status', RUN, sub));
				x.sub_info = ss?.info ?? null;   // traffic and expiry the provider reported
				x.sub_interval = int(st.interval ?? x.sub_info?.update_hours ?? 24);
				x.sub_auto = !!engines.api_port(eng) && !e.pick;
			}
			else if (length(outs)) {
				x.proto = summary(outs[0]);
				const t = tls_of(outs[0]);
				if (t) x.tls_sni = t.sni;   // diag: the name the provider sees in the hello
				x.udp = is_udp(outs[0]);
				if (outs[0].type == 'trusttunnel') x.tt_subscription = !!outs[0].subscription_url;
				const sv = server_of(outs[0]);
				x.server = sv.server; x.port = sv.port;
				x.chain = links.chain_hosts(outs[0]);   // reached through these servers, the entry point last
			}
		}
		else if (nproto == 'wireguard' || nproto == 'amneziawg') {
			x.kind = (nproto == 'amneziawg') ? 'amneziawg' : 'wireguard';
			let peer = null;
			c.foreach('network', nproto + '_' + iface, (p) => { if (!peer) peer = p; });
			x.server = peer?.endpoint_host; x.port = peer?.endpoint_port;
			const masked = nproto == 'amneziawg' && (int(c.get('network', iface, 'awg_jc') ?? 0) > 0 || c.get('network', iface, 'awg_i1') || c.get('network', iface, 'awg_header_protection_key'));
			x.proto = (nproto == 'amneziawg' ? 'AmneziaWG' : 'WireGuard') + (masked ? ' · ' + 'masking' : '');
			x.mtu = c.get('network', iface, 'mtu');
			x.udp = true;
			x.via = s.via ?? null;   // its packets go through that exit (net.kernel_via)
		}
		else x.kind = nproto ?? 'other';
		if (x.via) x.via_label = c.get('detour', x.via, 'label') ?? x.via;
		push(out, x);
	});
	return out;
};

// remove an exit with everything it owns: its engine and outbound files, its netifd interface (and WG/AWG
// peers), its place in the firewall zone, its place in policies; a subscription's exit takes the
// subscription with it; a WARP exit is deregistered at Cloudflare when it has a registration
export function remove(name) {
	const c = cursor();
	if (c.get('detour', name) != 'exit') return { error: 'no exit ' + name };
	const used_by = [];
	c.foreach('detour', 'engine', function(s) {
		if (s.via != name) return;
		const x = replace(s['.name'], /_eng$/, '');
		push(used_by, c.get('detour', x, 'label') ?? x);
	});
	c.foreach('detour', 'exit', function(s) { if (s.via == name) push(used_by, s.label ?? s['.name']); });
	if (length(used_by)) return { error: 'other exits connect through it: ' + join(', ', used_by) };
	if (c.get('detour', name, 'warp') == '1' && fs.access(sprintf('%s/warp/%s.json', PERSIST, name))) {
		const r = run('/usr/sbin/detour warp-unregister ' + name);
		return { name, removed: true, output: trim(r.out) };
	}
	const iface = c.get('detour', name, 'iface') ?? name;
	const sub = sub_of(c, name);
	const eng = engine_of(c, name);
	if (eng) {
		const f = c.get('detour', eng, 'outbound');
		if (f && index(f, PERSIST + '/engines/') == 0) fs.unlink(f);
		c.delete('detour', eng);
	}
	fs.unlink(engines.names_file(name));
	fs.unlink(engines.all_file(name));
	if (sub) { c.delete('detour', sub); run(sprintf("rm -f '/tmp/detour/subs/%s.status'", sub)); }
	c.foreach('detour', 'policy', function(p) {
		const ex = (type(p.exit) == 'array') ? p.exit : (p.exit ? [ p.exit ] : []);
		if (index(ex, name) >= 0) {
			const rest = filter(ex, (x) => x != name);
			if (length(rest)) c.set('detour', p['.name'], 'exit', rest); else c.delete('detour', p['.name'], 'exit');
		}
	});
	const peers = [];
	for (let t in [ 'wireguard_' + iface, 'amneziawg_' + iface ]) c.foreach('network', t, (p) => push(peers, p['.name']));
	for (let p in peers) c.delete('network', p);
	if (c.get('network', iface)) c.delete('network', iface);
	c.foreach('firewall', 'zone', function(z) {
		const nets = (type(z.network) == 'array') ? z.network : (z.network ? split(z.network, ' ') : []);
		if (index(nets, iface) >= 0) c.set('firewall', z['.name'], 'network', filter(nets, (x) => x != iface));
	});
	c.delete('detour', name);
	c.commit('detour'); c.commit('network'); c.commit('firewall');
	run('/etc/init.d/network reload; fw4 -q reload; /etc/init.d/detour reload');
	log(sprintf('exit %s removed%s', name, sub ? ' with its subscription ' + sub : ''));
	return { name, removed: true, subscription: sub };
};

// one server of a subscription ("" = automatic: the urltest group picks)
export function pick(name, key) {
	const c = cursor();
	const eng = engine_of(c, name);
	if (!eng || !sub_of(c, name)) return { error: name + ' is not a subscription exit' };
	if (key && length(key)) {
		const known = filter(info(), (x) => x.name == name)[0]?.servers ?? [];
		if (!length(filter(known, (s) => s.key == key))) return { error: 'no such server in the subscription' };
		c.set('detour', eng, 'pick', key);
	}
	else c.delete('detour', eng, 'pick');
	c.commit('detour');
	run('/etc/init.d/detour reload');
	return { name, pick: key || null };
};

// the choice of a subscription's servers in LuCI: every server the filters let through at the last update, "on"
// unless turned off (the subscription's list skip); the exit runs only those on. mode: auto (in the automatic choice),
// manual (only when chosen by hand: list manual), off; what each is (autorules.attrs: for the rules of the automatic
// choice) and the rules
export function sub_servers(name) {
	const c = cursor();
	const sub = sub_of(c, name);
	if (!sub) return { error: name + ' is not a subscription exit' };
	const a = read_json(engines.all_file(name));
	if (!a) return { name, servers: null };   // not updated since the choice came: the next update keeps them
	const sk = c.get('detour', sub, 'skip'), ml = c.get('detour', sub, 'manual');
	const off = {}, hand = {};
	for (let k in (type(sk) == 'array' ? sk : (sk ? [ sk ] : []))) off[k] = true;
	for (let k in (type(ml) == 'array' ? ml : (ml ? [ ml ] : []))) hand[k] = true;
	const out = [];
	for (let i, o in a.outbounds) {
		const nm = a.names?.[i] ?? null, sv = server_of(o), key = engines.server_key(o, nm);
		push(out, { key, name: nm ?? sprintf('%s:%s', sv.server, sv.port), proto: summary(o), server: sv.server, port: sv.port,
			chain: links.chain_hosts(o), on: !off[key], mode: off[key] ? 'off' : hand[key] ? 'manual' : 'auto', attrs: autorules.attrs(o, nm) });
	}
	return { name, servers: out, max: int(c.get('detour', sub, 'max') ?? 100) || 100, rules: autorules.rules_of(c.get_all('detour', sub)) };
};

// --- one server of a subscription, in detail (the "i" in the choice of servers in LuCI): what it is and every parameter of its
// configuration, the secrets hidden (UUIDs, passwords, keys: the same rule as exits_info - read access, no secrets)
const SECRET = /^(uuid|id|password|pass|private_?key|privatekey|pre_?shared_?key|presharedkey|psk|auth|auth_str|auth_string|token|secret|seed|short_?ids?|shortids?)$/;

// the value at "a.b.0.c", or null
function at(o, p) {
	let v = o;
	for (let k in split(p, '.')) {
		if (v == null) return null;
		v = (type(v) == 'array') ? v[int(k)] : (type(v) == 'object' ? v[k] : null);
	}
	return v;
}

// the first of the paths that has a value (a list as "a, b")
function first(o, paths) {
	for (let p in paths) {
		const v = at(o, p);
		if (v == null || v === '' || (type(v) == 'array' && !length(v)) || type(v) == 'object') continue;
		return (type(v) == 'array') ? join(', ', v) : v;
	}
	return null;
}

// what LuCI names (the ids it has words for) -> where it is in a sing-box and in an Xray outbound
const MAIN = [
	[ 'transport', [ 'transport.type' ], [ 'streamSettings.network' ] ],
	[ 'security', [], [ 'streamSettings.security' ] ],
	[ 'sni', [ 'tls.server_name' ], [ 'streamSettings.tlsSettings.serverName', 'streamSettings.realitySettings.serverName' ] ],
	[ 'fp', [ 'tls.utls.fingerprint' ], [ 'streamSettings.tlsSettings.fingerprint', 'streamSettings.realitySettings.fingerprint' ] ],
	[ 'alpn', [ 'tls.alpn' ], [ 'streamSettings.tlsSettings.alpn' ] ],
	[ 'pbk', [ 'tls.reality.public_key' ], [ 'streamSettings.realitySettings.publicKey', 'streamSettings.realitySettings.password' ] ],
	[ 'spx', [], [ 'streamSettings.realitySettings.spiderX' ] ],
	[ 'insecure', [ 'tls.insecure' ], [ 'streamSettings.tlsSettings.allowInsecure' ] ],
	[ 'flow', [ 'flow' ], [ 'settings.vnext.0.users.0.flow' ] ],
	[ 'encryption', [], [ 'settings.vnext.0.users.0.encryption' ] ],
	[ 'cipher', [ 'method', 'security' ], [ 'settings.servers.0.method', 'settings.vnext.0.users.0.security' ] ],
	[ 'path', [ 'transport.path' ], [ 'streamSettings.wsSettings.path', 'streamSettings.xhttpSettings.path', 'streamSettings.splithttpSettings.path',
		'streamSettings.httpupgradeSettings.path', 'streamSettings.httpSettings.path' ] ],
	[ 'host', [ 'transport.host', 'transport.headers.Host' ], [ 'streamSettings.wsSettings.host', 'streamSettings.wsSettings.headers.Host',
		'streamSettings.xhttpSettings.host', 'streamSettings.splithttpSettings.host', 'streamSettings.httpupgradeSettings.host', 'streamSettings.httpSettings.host' ] ],
	[ 'service', [ 'transport.service_name' ], [ 'streamSettings.grpcSettings.serviceName' ] ],
	[ 'mode', [], [ 'streamSettings.xhttpSettings.mode' ] ],
	[ 'ports', [ 'server_ports' ], [] ],
	[ 'obfs', [ 'obfs.type' ], [] ],
	[ 'mux', [ 'multiplex.protocol' ], [ 'mux.enabled' ] ],
	[ 'up', [ 'up_mbps' ], [] ],
	[ 'down', [ 'down_mbps' ], [] ]
];

// every parameter as "path = value"; a secret as "***" (Reality's "password" in Xray is its public key: shown)
function flat(v, path, key, out) {
	const secret = key != null && match(lc(key), SECRET) && !match(path, /realitySettings\.password$/);
	if (type(v) == 'object') {
		for (let k, x in v) {
			if (path == '' && (k == 'tag' || k == 'detour' || k == '_chain')) continue;
			flat(x, length(path) ? path + '.' + k : k, k, out);
		}
	}
	else if (type(v) == 'array' && length(filter(v, (x) => type(x) == 'object' || type(x) == 'array'))) {
		for (let i, x in v) flat(x, sprintf('%s[%d]', path, i), key, out);
	}
	else if (v != null) push(out, [ path, secret ? '***' : ((type(v) == 'array') ? join(', ', v) : v) ]);
}

function describe(o) {
	if (o?.type == 'fragment' || (o?.protocol == 'freedom'))
		return { proto: 'fragment', main: [], params: (function() { const p = []; flat(o, '', null, p); return p; })() };
	const xr = o?.protocol != null;
	const main = [];
	for (let m in MAIN) {
		const v = first(o, xr ? m[2] : m[1]);
		if (v != null) push(main, [ m[0], v ]);
	}
	const params = [];
	flat(o, '', null, params);
	const sv = server_of(o);
	return { proto: summary(o), type: xr ? o.protocol : o?.type, engine: xr ? 'xray' : 'singbox', server: sv.server, port: sv.port, main, params };
}

export function sub_server(name, index) {
	const c = cursor();
	const eng = engine_of(c, name);
	if (!eng || !sub_of(c, name)) return { error: name + ' is not a subscription exit' };
	// the index of the choice of servers (sub_servers): every server the filters let through, those turned off too
	const a = read_json(engines.all_file(name));
	const outs = (type(a?.outbounds) == 'array') ? a.outbounds : [];
	const i = int(index ?? -1);
	if (i < 0 || i >= length(outs)) return { error: 'no such server in the subscription' };
	const names = a.names ?? [];
	const o = outs[i];
	const sv = server_of(o);
	// the servers it is reached through, the entry point last (as the row says: "through A → B")
	const chain = map(type(o._chain) == 'array' ? o._chain : [], describe);
	return { exit: name, index: i, name: names[i] ?? sprintf('%s:%s', sv.server, sv.port), key: engines.server_key(o, names[i]), ...describe(o), chain };
};

// the configuration of a proxy exit, for the editor (an admin's LuCI session; it holds the exit's secrets)
export function outbound_get(name) {
	const c = cursor();
	const eng = engine_of(c, name);
	if (!eng || sub_of(c, name)) return { error: 'only a proxy exit (not a subscription) has an editable configuration' };
	const outs = outbounds_of(c.get('detour', eng, 'outbound'));
	if (!length(outs)) return { error: 'the configuration file is missing' };
	return { name, engine: c.get('detour', eng, 'type'), config: sprintf('%.J', outs[0]) };
};

export function outbound_set(name, text) {
	const c = cursor();
	const eng = engine_of(c, name);
	if (!eng || sub_of(c, name)) return { error: 'only a proxy exit (not a subscription) has an editable configuration' };
	let o;
	try { o = json(text); } catch (e) { return { error: 'not valid JSON' }; }
	if (type(o) != 'object') return { error: 'the configuration must be one JSON object' };
	const et = c.get('detour', eng, 'type');
	const xray = et == 'xray';
	if (et == 'trusttunnel') {
		const n = tt.normalize(o);
		if (n.error) return n;
		const why = tt.missing(n.outbound);
		if (why) return { error: why };
		o = n.outbound;
	}
	else if (xray ? !o.protocol : !o.type) return { error: xray ? 'an Xray outbound needs "protocol"' : 'a sing-box outbound needs "type"' };
	const f = c.get('detour', eng, 'outbound') ?? sprintf('%s/engines/%s.json', PERSIST, name);
	fs.writefile(f + '.tmp', ''); fs.chmod(f + '.tmp', 0600);
	fs.writefile(f + '.tmp', sprintf('%.J\n', o));
	fs.rename(f + '.tmp', f);
	c.set('detour', eng, 'outbound', f); c.commit('detour');
	run('/etc/init.d/detour reload');
	log(sprintf('exit %s: configuration edited', name));
	return { name, proto: summary(o) };
};

// another server for the same exit from a share link (its place in policies stays). The exit keeps its engine when
// that engine runs the link, else it moves to the one that does (an XHTTP link -> Xray, an HTTP/2 one -> sing-box)
export function set_link(name, link) {
	const c = cursor();
	const eng = engine_of(c, name);
	if (!eng || sub_of(c, name)) return { error: 'only a proxy exit (not a subscription) can take a link' };
	// a TrustTunnel link: the exit moves to its client
	if (match(trim(link ?? ''), /^tt:\/\//)) {
		const t = tt.parse_link(link);
		if (t.error) return t;
		const bad = engines.test('trusttunnel', t.outbound);
		if (bad) return { error: bad };
		const f = engines.write_outbound(name, t.outbound);
		c.set('detour', eng, 'type', 'trusttunnel');
		c.set('detour', eng, 'outbound', f);
		c.commit('detour');
		run('/etc/init.d/detour reload');
		log(sprintf('exit %s: server replaced from a link (trusttunnel)', name));
		return { name, proto: summary(t.outbound), server: server_of(t.outbound).server, engine: 'trusttunnel' };
	}
	const r = links.parse(link ?? '');
	if (r.error) return r;
	const cur = c.get('detour', eng, 'type') ?? 'singbox';
	const sb_why = links.singbox_why(r.outbound), xr = links.to_xray(r.outbound);
	const can = filter([ sb_why ? null : 'singbox', xr.error ? null : 'xray' ], (e) => e);
	if (!length(can)) return { error: sb_why };
	let et = (index(can, cur) >= 0) ? cur : can[0];
	if (et != cur && !fs.access(et == 'xray' ? '/usr/bin/xray' : '/usr/bin/sing-box'))
		return { error: (et == 'xray' ? 'xray-core' : 'sing-box') + ' is not installed' };
	const ob = (et == 'xray') ? xr.xray : links.for_singbox(r.outbound);
	const bad = engines.test(et, ob);
	if (bad) return { error: (et == 'xray' ? 'Xray' : 'sing-box') + ' refused the configuration: ' + bad };
	const f = engines.write_outbound(name, ob);
	c.set('detour', eng, 'type', et);
	c.set('detour', eng, 'outbound', f);
	c.commit('detour');
	run('/etc/init.d/detour reload');
	log(sprintf('exit %s: server replaced from a link (%s)', name, et));
	return { name, proto: summary(r.outbound), server: r.outbound.server, engine: et };
};

// Export: the exit as a share link (a proxy) or a wg-quick .conf (WireGuard / AmneziaWG), and a QR code of it
// when qrencode is installed. It holds the exit's keys: an admin's LuCI session only.
export function export_exit(name) {
	const c = cursor();
	const x = c.get_all('detour', name);
	if (x?.['.type'] != 'exit') return { error: 'no exit ' + (name ?? '') };
	if (sub_of(c, name)) return { error: 'a subscription is shared by its address, not server by server' };
	const label = x.label ?? name;
	// a file name from the label; a label in another alphabet leaves little of itself - then the exit's name
	let safe = replace(replace(label, /[^A-Za-z0-9._-]+/g, '_'), /^_+|_+$/g, '');
	if (length(replace(safe, /[^A-Za-z0-9]/g, '')) < 3) safe = name;
	const out = { name, label };
	const eng = engine_of(c, name);
	if (eng) {
		const o = outbounds_of(c.get('detour', eng, 'outbound'))[0];
		if (!o) return { error: 'the configuration file is missing' };
		// a chained server: no link can say it - its outbounds, each dialing through the next (an Xray config, or
		// sing-box outbounds with "detour")
		const chained = type(o._chain) == 'array' && length(o._chain);
		out.link = (o.type == 'trusttunnel') ? tt.to_link({ ...o, name: o.name ?? label })
			: (o.protocol || chained) ? null : links.to_link(o, label);
		out.text = out.link ?? sprintf('%.J\n', chained ? (o.protocol ? { outbounds: links.chain_expand(o, 'proxy', 'hop') } : links.chain_expand(o, 'proxy', 'hop')) : o);
		out.filename = safe + (out.link ? '.txt' : '.json');
	}
	else {
		const conf = wgconf.to_conf(c, x.iface ?? name);
		if (!conf) return { error: 'this exit has nothing to export' };
		out.text = conf;
		out.filename = safe + '.conf';
	}
	if (fs.access('/usr/bin/qrencode')) {
		// through a file: the secret never shows on a command line
		const f = sprintf('%s/qr-%s', RUN, name);
		fs.writefile(f, ''); fs.chmod(f, 0600);
		fs.writefile(f, trim(out.text));
		const r = run(sprintf("qrencode -t SVG -l L -m 2 -r '%s' -o -", f));
		fs.unlink(f);
		if (r.code == 0 && index(r.out, '<svg') >= 0) out.qr_svg = substr(r.out, index(r.out, '<svg'));
	}
	else out.qr_missing = true;
	return out;
};

// a proxy exit dials its server through another exit (the provider blocks the server's address), or directly again
// the exit an exit's connections to its server go through: its engine's "via", a WireGuard / AmneziaWG one's own
export function via_of(c, name) {
	const e = engine_of(c, name);
	return e ? c.get('detour', e, 'via') : c.get('detour', name, 'via');
};

// a proxy exit's engine dials through another exit (bind to its device); a WireGuard / AmneziaWG exit's packets
// take that exit's table (net.kernel_via: its mark on the tunnel)
export function set_via(name, via) {
	const c = cursor();
	if (c.get('detour', name) != 'exit') return { error: 'no exit ' + name };
	const eng = engine_of(c, name);
	const p = c.get('network', c.get('detour', name, 'iface') ?? name, 'proto');
	const kernel = !eng && (p == 'wireguard' || p == 'amneziawg');
	if (!eng && !kernel) return { error: 'this exit cannot connect through another one' };
	if (via) {
		if (via == name || c.get('detour', via) != 'exit') return { error: 'via: "' + via + '" is not another exit' };
		// no circle: the chosen exit must not ride this one, directly or further down
		for (let v = via, n = 0; v && n < 10; n++) {
			v = via_of(c, v);
			if (v == name) return { error: 'a circle: "' + via + '" already connects through this exit' };
		}
		c.set('detour', eng ?? name, 'via', via);
	}
	else c.delete('detour', eng ?? name, 'via');
	c.commit('detour');
	run('/etc/init.d/detour reload');
	log(sprintf('exit %s: connects %s', name, via ? 'through ' + via : 'directly'));
	return { name, via };
};

// TLS fragmentation of an exit's hello (engines.with_fragment; TrustTunnel: its anti-DPI): for a provider whose DPI
// cuts the connection by the server's name
export function set_fragment(name, on) {
	const c = cursor();
	if (c.get('detour', name) != 'exit') return { error: 'no exit ' + name };
	const eng = engine_of(c, name);
	if (!eng) return { error: 'only an exit on an engine (sing-box, Xray, TrustTunnel) can fragment its hello' };
	if (on) c.set('detour', eng, 'fragment', '1');
	else c.delete('detour', eng, 'fragment');
	c.commit('detour');
	run('/etc/init.d/detour reload');
	log(sprintf('exit %s: TLS fragmentation %s', name, on ? 'on' : 'off'));
	return { name, fragment: !!on };
};

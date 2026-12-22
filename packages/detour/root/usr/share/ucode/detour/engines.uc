// Proxy engines as exits: sing-box (tun inbound, gvisor stack) and Xray (native tun inbound).
// The user provides only the outbound (JSON object, e.g. converted from a vless:// link); Detour
// builds the rest: tun inbound named after the exit device, no auto-route (Detour routes by mark),
// and the underlay mark 0x10000000 on the outbound so the engine's own traffic is never classified.
//   config engine 'sb'
//     option type 'singbox'          # singbox | xray
//     option device 'sbtun'          # tun device = the exit's device
//     option outbound '/etc/detour/engines/sb.json'
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { M_UNDERLAY, RUN, PERSIST, run, log, load as core_load, warm_list, write_json, WARM, way_off } from 'detour.core';
import * as links from 'detour.links';
import * as autorules from 'detour.autorules';
import { ensure_zone } from 'detour.warp';
import * as tt from 'detour.tt';
import { tt_sync } from 'detour.nft';

export const DIR = RUN + '/engines';
const BIN = { singbox: '/usr/bin/sing-box', xray: '/usr/bin/xray', trusttunnel: tt.BINS[0] };
// the binary of an engine type: TrustTunnel's client where it is (Detour's package or the vendor's), else where it would be
export function bin_of(t) { return (t == 'trusttunnel') ? (tt.bin() ?? BIN[t]) : BIN[t]; };
// the generated config of an engine (the client of TrustTunnel reads TOML)
export function conf_file(name, t) { return sprintf('%s/%s.%s', DIR, name, t == 'trusttunnel' ? 'toml' : 'json'); };

// the sing-box tun address of an engine (render and devices_up must agree)
function tun_addr(e) { return sprintf('172.19.%d.1/30', e.idx % 500 % 256); }

export function check_name(name) {
	return match(name ?? '', /^[a-z][a-z0-9_]{0,10}$/) ? null : 'name: a-z, 0-9, _ (max 11, starts with a letter)';
};

// a subscription server's names (remarks of its links) are kept beside the outbounds: sing-box takes no
// unknown fields. A server's identity across updates: its remark and address.
export function names_file(exit) { return sprintf('%s/engines/%s.names.json', PERSIST, exit); };
// all the servers of the last update (the filters passed), the ones turned off too (subs.uc)
export function all_file(exit) { return sprintf('%s/engines/%s.all.json', PERSIST, exit); };
export function server_key(o, name) {
	const v = o?.protocol ? (o.settings?.vnext?.[0] ?? o.settings?.servers?.[0] ?? o.settings) : null;   // flat: Hysteria
	const host = v ? v.address : o?.server, port = v ? v.port : o?.server_port;
	// a chained one: its entry points too ("X through A" and "X through B" are two servers)
	const via = links.chain_hosts(o);
	return (name ?? '') + '|' + (host ?? '') + ':' + (port ?? '') + (length(via) ? ' via ' + join(' ', via) : '');
};

// write the outbound(s) of a sing-box engine; one object or an array (several -> urltest group)
export function write_outbound(name, outbound) {
	fs.mkdir(PERSIST); fs.mkdir(PERSIST + '/engines');
	const f = sprintf('%s/engines/%s.json', PERSIST, name);
	fs.writefile(f + '.tmp', ''); fs.chmod(f + '.tmp', 0600);
	fs.writefile(f + '.tmp', sprintf('%.J\n', outbound));
	fs.rename(f + '.tmp', f);
	return f;
};

// engine (sing-box, or Xray for an Xray outbound) + netifd interface (proto none) + firewall zone + Detour exit,
// for an existing outbound file
export function create_exit(name, f, via, label, dev, etype, extra) {
	const c = cursor();
	dev ??= name + 'tun';
	const used = {};
	c.foreach('detour', 'exit', (s) => { used[int(s.id)] = true; });
	let id = 1;
	while (id <= 250 && used[id]) id++;
	if (id > 250) return { error: 'no free exit id: 250 exits is the limit' };
	c.set('detour', name + '_eng', 'engine');
	c.set('detour', name + '_eng', 'type', etype ?? 'singbox');
	c.set('detour', name + '_eng', 'device', dev);
	if (f) c.set('detour', name + '_eng', 'outbound', f);
	if (via) c.set('detour', name + '_eng', 'via', via);
	for (let k, v in extra ?? {}) if (v != null) c.set('detour', name + '_eng', k, v);
	c.set('detour', name, 'exit');
	c.set('detour', name, 'id', '' + id);
	c.set('detour', name, 'iface', name);
	c.set('detour', name, 'device', dev);
	c.set('detour', name, 'label', label ?? name);
	c.set('detour', name, 'probe', 'https://1.1.1.1/cdn-cgi/trace');
	c.set('network', name, 'interface');
	c.set('network', name, 'proto', 'none');
	c.set('network', name, 'device', dev);
	ensure_zone(c, name);
	c.commit('detour'); c.commit('network'); c.commit('firewall');
	// a new exit runs for a while before a policy uses it (core.mark_idle): it is seen working, or not, at once
	const w = warm_list();
	w[name] = time() + 600;
	write_json(WARM, w);
	// the engine itself starts with the service's reload (procd instances of engines.prepare())
	run('/etc/init.d/network reload; fw4 -q reload; /etc/init.d/detour reload');
	return { exit_id: id, device: dev };
};

// a share link -> sing-box engine exit
export function add_from_link(name, link, via) {
	const ne = check_name(name);
	if (ne) return { error: ne };
	const c = cursor();
	if (c.get('detour', name) || c.get('network', name)) return { error: name + ' is already used' };
	if (!fs.access(BIN.singbox)) return { error: 'sing-box is not installed (apk add sing-box)' };
	if (via && c.get('detour', via) != 'exit') return { error: 'via: "' + via + '" is not an exit' };
	const r = links.parse(link);
	if (r.error) return r;
	const x = create_exit(name, write_outbound(name, r.outbound), via, r.remark ?? name);
	if (x.error) return x;
	return { name, exit_id: x.exit_id, device: x.device, server: r.outbound.server, type: r.outbound.type };
};

export function list() {
	const out = [];
	let i = 0;
	const c = cursor();
	// an engine's number (its tun address, its control API port) is the id of its exit: stable when other
	// engines come and go. An engine without an exit keeps its position, away from the ids (1..250 -> 0..249)
	const exit_id = {};
	c.foreach('detour', 'exit', (x) => { exit_id[x.device ?? x.iface ?? x['.name']] = int(x.id); });
	// a composite exit's members (option group = the composite exit): no engine of their own, their servers in its
	const members = {};
	c.foreach('detour', 'engine', function(s) {
		if (!s.group) return;
		let via_dev = null;
		if (s.via) { const x = c.get_all('detour', s.via); if (x?.['.type'] == 'exit') via_dev = x.device ?? x.iface ?? s.via; }
		push(members[s.group] ??= [], { name: s['.name'], exit: replace(s['.name'], /_eng$/, ''), label: s.label ?? replace(s['.name'], /_eng$/, ''),
			type: s.type, outbound: s.outbound, via: s.via, via_dev, via_bad: !!s.via && !via_dev, via_off: s.via ? way_off(c, s.via) : null, fragment: s.fragment == '1', enabled: s.enabled != '0' });
	});
	c.foreach('detour', 'engine', function(s) {
		i++;
		const t = s.type;
		if (!BIN[t] || s.group) return;
		// chain: the engine's own connections leave through another exit (e.g. VLESS over WARP)
		let via_dev = null;
		if (s.via) {
			const x = c.get_all('detour', s.via);
			if (x?.['.type'] == 'exit') via_dev = x.device ?? x.iface ?? s.via;
		}
		push(out, {
			name: s['.name'], type: t, idx: exit_id[s.device ?? s['.name']] ?? (250 + i),
			device: s.device ?? s['.name'],
			outbound: s.outbound,
			via: s.via, via_dev,
			pick: s.pick,
			// TLS fragmentation of the hello the provider sees (exitui.set_fragment): the DPI that cuts by the name
			fragment: s.fragment == '1',
			enabled: s.enabled != '0',
			bind: s.bind,
			installed: fs.access(bin_of(t)) ? true : false,
			// a composite exit: its members' servers in one engine (exitui.group_create)
			members: (s.composite == '1') ? filter(members[replace(s['.name'], /_eng$/, '')] ?? [], (m) => m.enabled) : null,
			strategy: s.strategy ?? 'best',
			check_interval: int(s.check_interval ?? 0) || null,
			interrupt: s.interrupt != '0',
		});
	});
	return out;
};

// A group of servers (a subscription) gets a control API on 127.0.0.1: which server the group chose and each
// server's delay, without switching. sing-box: its clash API behind a secret, written as a curl config (mode 600) -
// the secret never shows on a command line. Xray: its own API (the balancer's choice, "xray api bi"). Both: a SOCKS
// inbound whose user "sN" leaves through server N only (a check of one server, its speed), password = the secret.
export function api_file(engine) { return sprintf('%s/%s.api', DIR, engine); };
function api_conf(e) {
	fs.mkdir(RUN); fs.mkdir(DIR);
	const port = 19100 + e.idx % 500;
	let secret = null;
	const m = match(fs.readfile(api_file(e.name)) ?? '', /Bearer ([0-9a-f]{32})/);
	if (m) secret = m[1];
	else {
		const fh = fs.open('/dev/urandom');
		if (!fh) return null;
		secret = hexenc(fh.read(16));
		fh.close();
		if (!match(secret ?? '', /^[0-9a-f]{32}$/)) return null;
	}
	const f = api_file(e.name);
	// the check inbound (both engines): the ports after the API ones (19100..19599)
	const socks = 19600 + e.idx % 500;
	fs.writefile(f + '.tmp', ''); fs.chmod(f + '.tmp', 0600);
	fs.writefile(f + '.tmp', sprintf('header = "Authorization: Bearer %s"\n# url http://127.0.0.1:%d\n', secret, port) +
		(e.type == 'xray' ? '# engine xray\n' : '') + sprintf('# socks 127.0.0.1:%d\n', socks));
	fs.rename(f + '.tmp', f);
	return { external_controller: sprintf('127.0.0.1:%d', port), secret, port, socks };
}
export function api_port(engine) {
	const m = match(fs.readfile(api_file(engine)) ?? '', /# url http:\/\/127\.0\.0\.1:([0-9]+)/);
	return m ? int(m[1]) : null;
};
// the API of a group: { engine: singbox | xray, port, socks (the check inbound), secret } | null
export function api_info(engine) {
	const t = fs.readfile(api_file(engine)) ?? '';
	const p = match(t, /# url http:\/\/127\.0\.0\.1:([0-9]+)/), s = match(t, /Bearer ([0-9a-f]{32})/);
	if (!p || !s) return null;
	const k = match(t, /# socks 127\.0\.0\.1:([0-9]+)/);
	return { engine: match(t, /# engine xray/) ? 'xray' : 'singbox', port: int(p[1]), socks: k ? int(k[1]) : null, secret: s[1] };
};

function read_outbound(e) {
	// test(): an outbound not written anywhere yet, or a list of them (a subscription's servers)
	if (e.given) return (type(e.given) == 'array') ? (length(e.given) ? { o: e.given[0], all: e.given } : { error: 'no server' }) : { o: e.given, all: [ e.given ] };
	// a composite exit: the first (only) server of each member, in their order
	if (type(e.members) == 'array') {
		if (!length(e.members)) return { error: 'a composite exit without members' };
		const all = [];
		for (let m in e.members) {
			if (m.type != e.type) return { error: sprintf('member %s runs on %s, the group on %s', m.exit, m.type, e.type) };
			if (m.via_bad) return { error: sprintf('member %s: via "%s" is not an exit', m.exit, m.via) };
			// the exit it connects through is switched off: its place in the list stays, its server is one that refuses
			// (nothing may go another way) - the group takes the others
			if (m.via_off) {
				push(all, m.type == 'xray' ? { protocol: 'socks', settings: { servers: [ { address: '127.0.0.1', port: 1 } ] } }
					: { type: 'socks', server: '127.0.0.1', server_port: 1 });
				continue;
			}
			const r = read_outbound({ outbound: m.outbound });
			if (r.error) return { error: sprintf('member %s: %s', m.exit, r.error) };
			push(all, r.o);
		}
		return { o: all[0], all };
	}
	const s = e.outbound ? fs.readfile(e.outbound) : null;
	if (!s) return { error: 'outbound file missing: ' + (e.outbound ?? '(not set)') };
	let o;
	try { o = json(s); } catch (x) { return { error: 'outbound is not valid JSON' }; }
	// a full config was given: its outbounds
	if (type(o?.outbounds) == 'array') o = o.outbounds;
	const list = (type(o) == 'array') ? filter(o, (x) => type(x) == 'object') : [ o ];
	if (!length(list) || type(list[0]) != 'object') return { error: 'outbound must be a JSON object or an array of them' };
	return { o: list[0], all: list };
}

// TrustTunnel's addresses given by name: the client resolves a name itself and takes one family only (on a router
// without IPv6 out it tried the AAAA address alone: "Network unreachable", never IPv4). Resolved here instead: IPv4
// first, an IPv6 address only where a route to it exists (through the device the client binds to). A name that does
// not resolve (no DNS yet at boot) stays as it is.
function tt_addresses(list, bind) {
	const out = [];
	const add = (a) => { if (index(out, a) < 0) push(out, a); };
	for (let a in list ?? []) {
		const m = match(a, /^([A-Za-z0-9.-]*[A-Za-z][A-Za-z0-9.-]*):([0-9]+)$/);
		if (!m) { add(a); continue; }
		const r = run(sprintf("nslookup '%s' 127.0.0.1 2>/dev/null", m[1]));
		const v4 = [], v6 = [];
		let past = false;   // the lines after "Name:" (before it: the DNS server's own address)
		for (let l in split(r.out ?? '', '\n')) {
			if (match(l, /^Name:/)) { past = true; continue; }
			const x = past && match(l, /^Address:?[ \t]+([0-9a-fA-F:.]+)[ \t]*$/);
			if (!x) continue;
			if (index(x[1], ':') < 0) push(v4, x[1]);
			else if (run(sprintf("ip -6 route get '%s'%s >/dev/null 2>&1", x[1], bind ? sprintf(" oif '%s'", bind) : '')).code == 0) push(v6, x[1]);
		}
		if (!length(v4) && !length(v6)) { add(a); continue; }
		for (let ip in sort(v4)) add(ip + ':' + m[2]);
		for (let ip in sort(v6)) add('[' + ip + ']:' + m[2]);
	}
	return out;
}

// TLS fragmentation (option fragment): the hello of the server dialed directly - the one the provider sees, the
// last of a chain - is cut into pieces. sing-box: tls.fragment of that server; Xray: a freedom hop with "fragment"
// at the end of the chain (chain_expand makes it the dialer, with the mark). A server without TLS: as it is; one
// that has it already (from its link): kept once.
export const XRAY_FRAGMENT = { packets: 'tlshello', length: '100-200', interval: '10-20' };
export function with_fragment(o, on, xray) {
	if (!on || type(o) != 'object') return o;
	const ch = (type(o._chain) == 'array') ? o._chain : [];
	if (xray) {
		const last = ch[length(ch) - 1];
		if (last?.protocol == 'freedom' && last?.settings?.fragment) return o;
		return { ...o, _chain: [ ...ch, { protocol: 'freedom', settings: { fragment: XRAY_FRAGMENT } } ] };
	}
	const all = [ o, ...ch ];
	const k = length(all) - 1;
	if (!all[k]?.tls?.enabled) return o;
	const hop = { ...all[k], tls: { ...all[k].tls, fragment: true } };
	if (k == 0) return { ...hop, _chain: o._chain };
	return { ...o, _chain: [ ...slice(ch, 0, k - 1), hop ] };
};

// a composite exit's strategies: sing-box has only "best" (urltest); Xray's balancer all of them
export const XRAY_STRATEGY = { best: 'leastPing', round_robin: 'roundRobin', least_load: 'leastLoad', random: 'random' };

export function render(e) {
	const r = read_outbound(e);
	if (r.error) return r;
	if (e.via && !e.via_dev) return { error: 'via: "' + e.via + '" is not an exit' };
	// TrustTunnel: its own client, one server; its connections leave through the exit it is chained to, or the
	// device set by hand (option bind), else the default route's device (the client finds it)
	if (e.type == 'trusttunnel') {
		if (length(r.all) > 1) return { error: 'a TrustTunnel exit has one server' };
		const n = tt.normalize(r.o);
		if (n.error) return n;
		const bind = e.via_dev ?? e.bind;
		return tt.render({ ...n.outbound, addresses: tt_addresses(n.outbound.addresses, bind), ...(e.fragment ? { anti_dpi: true } : {}) },
			{ device: e.device, bind });
	}
	// several servers (a subscription): a group picks a working, fast one and keeps checking. One server chosen
	// in LuCI (option pick = its key): only that one; a key that is gone after an update falls back to the group
	let all = r.all;
	let names = [];
	// per server: the device it dials through and its TLS fragmentation - a composite exit's members each their own,
	// a subscription's servers all the engine's
	const comp = type(e.members) == 'array';
	let vdev = map(all, (x, i) => comp ? (e.members[i].via_off ? null : e.members[i].via_dev) : e.via_dev);
	let frag = map(all, (x, i) => comp ? (e.members[i].fragment && !e.members[i].via_off) : e.fragment);
	if (comp) names = map(e.members, (m) => m.label);
	else if (e.pick || length(all) > 1) try { names = json(fs.readfile(names_file(replace(e.name, /_eng$/, ''))) ?? '[]'); } catch (x) { }
	if (e.pick) {
		// a composite exit's member by its name, a subscription's server by its key
		const hit = filter(map(all, (x, i) => [ x, i ]), (p) => comp ? e.members[p[1]].exit == e.pick : server_key(p[0], names[p[1]]) == e.pick);
		if (length(hit)) { const k = hit[0][1]; all = [ hit[0][0] ]; vdev = [ vdev[k] ]; frag = [ frag[k] ]; }
	}
	const group = length(all) > 1;
	// servers only by hand (the subscription's list manual) or left out by its rules (autorules.uc): out of the
	// automatic choice, still checked one by one and choosable; none left for it (should not happen, subs.uc refuses
	// that): all of them
	const sm = match(e.name ?? '', /^(.+)_sub_eng$/);
	let auto = map(all, () => true);
	if (group && sm && !comp) auto = autorules.auto_flags(cursor().get_all('detour', sm[1]), all, names, map(all, (x, i) => server_key(x, names[i])));
	if (!length(filter(auto, (v) => v))) auto = map(all, () => true);
	// Xray's selectors match the start of a tag ("s1" takes "s10" too): its tags all of one length (s01..s12)
	const width = length('' + length(all));
	const xtag = (i) => { let n = '' + (i + 1); while (length(n) < width) n = '0' + n; return 's' + n; };
	const url = cursor().get('detour', 'main', 'urltest_url') ?? 'https://www.gstatic.com/generate_204';
	// how often the group checks its servers: the engine leaves a dead one only at its next check (measured: ~ one
	// interval, both engines). A composite exit: its option (30 s by default); a subscription (up to 100 servers): 60 s
	const every = sprintf('%ds', comp ? (e.check_interval ?? 30) : 60);
	const api = group ? api_conf(e) : null;
	if (!group) fs.unlink(api_file(e.name));   // no group, no API: LuCI then knows there is nothing to ask
	let cfg;
	if (e.type == 'singbox') {
		// each server dials with the underlay mark / via; a urltest group over them. A chained server dials
		// through its hops ("detour"): the mark and via on the last one, the one dialed directly (sing-box ignores
		// them next to "detour")
		const outs = [], hops = [];
		for (let i, x0 in all) {
			// what only Xray reads (links.uc "_x") is an error to sing-box
			const ex = links.chain_expand(with_fragment(links.for_singbox(x0), frag[i], false), group ? sprintf('s%d', i + 1) : 'out', sprintf('c%d', i + 1));
			const d = ex[length(ex) - 1];
			d.routing_mark = M_UNDERLAY;
			if (vdev[i]) d.bind_interface = vdev[i];
			push(outs, ex[0]);
			for (let k = 1; k < length(ex); k++) push(hops, ex[k]);
		}
		if (group) {
			const ut = { type: 'urltest', tag: 'out', outbounds: map(filter(outs, (x, i) => auto[i]), (x) => x.tag), url, interval: every, tolerance: 100 };
			// a group: the connections through the member it leaves are closed at once - the apps open them anew
			// through the next one; else they hang on a dead server until their own timeout
			if (comp && e.interrupt !== false) ut.interrupt_exist_connections = true;
			push(outs, ut);
		}
		cfg = {
			log: { level: 'warn' },
			inbounds: [ { type: 'tun', tag: 'tun-in', interface_name: e.device,
				address: [ tun_addr(e) ], mtu: 1400,
				auto_route: false, stack: 'gvisor' } ],
			outbounds: [ ...outs, ...hops ],
			route: { final: 'out', auto_detect_interface: false }
		};
		if (api) {
			cfg.experimental = { clash_api: { external_controller: api.external_controller, secret: api.secret } };
			// a check of one server (its speed): a SOCKS inbound whose user sN leaves through server N only
			const tags = map(filter(outs, (x) => x.type != 'urltest'), (x) => x.tag);
			push(cfg.inbounds, { type: 'socks', tag: 'check', listen: '127.0.0.1', listen_port: api.socks,
				users: map(tags, (t) => ({ username: t, password: api.secret })) });
			cfg.route.rules = map(tags, (t) => ({ inbound: [ 'check' ], auth_user: [ t ], action: 'route', outbound: t }));
		}
	}
	else {
		// every server with the underlay mark (its own traffic, the observatory's probes too) / via; a chained one
		// dials through its hops (sockopt.dialerProxy): the mark and via on the last one, dialed directly. The hops
		// are "c<N>-<k>": the balancer and the observatory take every tag that starts with one of theirs ("s1")
		const outs = [], hops = [];
		for (let i, x0 in all) {
			const ex = links.chain_expand(with_fragment(x0, frag[i], true), group ? xtag(i) : 'out', sprintf('c%d', i + 1));
			const d = ex[length(ex) - 1];
			d.streamSettings ??= {};
			d.streamSettings.sockopt ??= {};
			d.streamSettings.sockopt.mark = M_UNDERLAY;
			if (vdev[i]) d.streamSettings.sockopt.interface = vdev[i];
			push(outs, ex[0]);
			for (let k = 1; k < length(ex); k++) push(hops, ex[k]);
		}
		cfg = {
			log: { loglevel: 'warning' },
			inbounds: [ { tag: 'tun-in', protocol: 'tun', settings: { name: e.device, MTU: 1400 } } ],
			outbounds: [ ...outs, ...hops ]
		};
		if (group) {
			// the observatory measures every server, the balancer takes the fastest that answers (the first
			// while nothing has been measured); the tunnel's traffic goes to the balancer
			const tags = map(filter(outs, (x, i) => auto[i]), (x) => x.tag);
			// a composite exit's strategy: the fastest (leastPing), in turn, the least loaded (it reads the burst
			// observatory: several samples a check), at random - the last three among the servers that answer
			const st = comp ? (XRAY_STRATEGY[e.strategy] ?? 'leastPing') : 'leastPing';
			if (st == 'leastLoad')
				cfg.burstObservatory = { subjectSelector: tags, pingConfig: { destination: url, interval: every, sampling: 3, timeout: '5s' } };
			else cfg.observatory = { subjectSelector: tags, probeUrl: url, probeInterval: every, enableConcurrency: true };
			cfg.routing = {
				balancers: [ { tag: 'out', selector: tags, strategy: { type: st }, fallbackTag: tags[0] } ],
				rules: [ { type: 'field', inboundTag: [ 'tun-in' ], balancerTag: 'out' } ]
			};
			if (api) {
				cfg.api = { tag: 'api', listen: sprintf('127.0.0.1:%d', api.port), services: [ 'RoutingService' ] };
				// the check user "sN" (detourd sub_check) for every server, the ones only by hand too
				push(cfg.inbounds, { tag: 'check', listen: '127.0.0.1', port: api.socks, protocol: 'socks',
					settings: { auth: 'password', udp: false, accounts: map(outs, (x, i) => ({ user: sprintf('s%d', i + 1), pass: api.secret })) } });
				for (let i, x in outs)
					push(cfg.routing.rules, { type: 'field', inboundTag: [ 'check' ], user: [ sprintf('s%d', i + 1) ], outboundTag: x.tag });
			}
		}
	}
	return { config: cfg };
};

// writes the configs; returns lines "name<TAB>binary<TAB>args" for the init script
export function prepare() {
	fs.mkdir(RUN);
	fs.mkdir(DIR);
	const lines = [], errors = [];
	// only the engines of exits in use (core.mark_idle): a policy that is on, a chain, a check from LuCI
	const live = {};
	for (let x in core_load().exits) if (!x.idle) live[x.device] = true;
	for (let e in list()) {
		if (!e.enabled || !live[e.device]) continue;
		if (!e.installed) { push(errors, sprintf('engine %s: %s is not installed', e.name, bin_of(e.type))); continue; }
		// both engines make their device through /dev/net/tun: without kmod-tun (xray-core does not pull it in,
		// sing-box does) the engine starts and the exit never comes up
		if (!fs.access('/dev/net/tun')) { push(errors, sprintf('engine %s: no /dev/net/tun (apk add kmod-tun)', e.name)); continue; }
		const r = render(e);
		if (r.error) { push(errors, sprintf('engine %s: %s', e.name, r.error)); continue; }
		// the config holds the server's secrets: mode 600 before anything is written into it
		const f = conf_file(e.name, e.type);
		fs.unlink(conf_file(e.name, e.type == 'trusttunnel' ? 'json' : 'trusttunnel'));   // the type changed
		fs.writefile(f, ''); fs.chmod(f, 0600);
		fs.writefile(f, (type(r.config) == 'string') ? r.config : sprintf('%.J\n', r.config));
		// TrustTunnel's client logs every reconnection attempt at "info" (several lines a second while its server is
		// gone): errors only, all of it while Detour's log is verbose
		const tlv = (cursor().get('detour', 'main', 'log_level') == 'verbose') ? 'info' : 'error';
		push(lines, (e.type == 'trusttunnel') ? sprintf('%s\t%s\t--loglevel %s --config %s', e.name, bin_of(e.type), tlv, f)
			: sprintf('%s\t%s\trun -c %s', e.name, BIN[e.type], f));
	}
	// TrustTunnel servers past the policies (nft set ttsrv4) as soon as the client config is there
	tt_sync();
	// the rendered files of engines that are gone (an exit or a subscription removed): they hold the servers' secrets
	const known = { test: true };
	for (let e in list()) known[e.name] = true;
	for (let f in fs.glob(DIR + '/*') ?? []) {
		const m = match(f, /\/([^\/.][^\/]*)\.(json|toml|api)$/);
		if (m && !known[m[1]]) fs.unlink(f);
	}
	return { lines, errors };
};

// does the engine itself take this outbound? The config an exit would get, checked by the binary
// ("sing-box check" / "xray run -test"); null when it does, else the engine's first complaint
export function test(etype, outbound) {
	// TrustTunnel's client has no check of a config: Detour's own (the form of the server, all of it there)
	if (etype == 'trusttunnel') {
		if (!fs.access(bin_of(etype))) return 'trusttunnel-client is not installed';
		const n = tt.normalize(outbound);
		return n.error ?? tt.missing(n.outbound);
	}
	if (!BIN[etype] || !fs.access(BIN[etype])) return (etype == 'xray' ? 'xray-core' : 'sing-box') + ' is not installed';
	const r = render({ name: 'test', type: etype, idx: 499, device: 'entest0', given: json(sprintf('%J', outbound)) });
	if (r.error) return r.error;
	fs.mkdir(RUN); fs.mkdir(DIR);
	const f = sprintf('%s/.test-%s.json', DIR, etype);
	fs.writefile(f, ''); fs.chmod(f, 0600);
	fs.writefile(f, sprintf('%J', r.config));
	const t = run(etype == 'xray' ? sprintf("xray run -test -c '%s' 2>&1", f) : sprintf("sing-box check -c '%s' 2>&1", f));
	fs.unlink(f);
	fs.unlink(api_file('test'));   // a group of several servers got an API file of its own
	if (t.code == 0) return null;
	// the reason, without the engine's prefixes and colours
	let why = trim(replace(t.out, /\x1b\[[0-9;]*m/g, ''));
	const ls = filter(split(why, '\n'), (l) => match(l, /Failed to start|FATAL|ERROR|error/));
	why = length(ls) ? ls[length(ls) - 1] : why;
	why = replace(why, /^.*(Failed to start: main: failed to load config files: \[[^\]]*\] > |FATAL\[[0-9]+\] )/, '');
	return substr(why, 0, 300);
};

// Xray creates its tun device down; sing-box brings its own up
export function devices_up() {
	for (let e in list()) {
		if (!e.enabled) continue;
		const fl = fs.readfile(sprintf('/sys/class/net/%s/flags', e.device));
		if (fl == null) continue;
		if (e.type == 'xray') {
			if ((hex(trim(fl)) & 1) == 0) system(sprintf("ip link set '%s' up", e.device));
			continue;
		}
		// TrustTunnel's client sets its own address once (172.16.219.x): flushed by netifd, an address of
		// Detour's instead - any will do, the probes only need a source
		if (e.type == 'trusttunnel') {
			if (!match(run(sprintf("ip -4 -o addr show dev '%s'", e.device)).out, / inet /)) {
				system(sprintf("ip addr replace '%s' dev '%s'", tun_addr(e), e.device));
				log(sprintf('engine %s: tun address %s restored on %s', e.name, tun_addr(e), e.device));
			}
			continue;
		}
		// sing-box sets its tun address once, at start. netifd (proto none) flushes it when the interface
		// is set up again (/etc/init.d/network restart on the BE7000) - without an address the router's own
		// packets (probes) get no source and the exit stays down until sing-box restarts. Put it back.
		const a = tun_addr(e);
		if (index(run(sprintf("ip -4 -o addr show dev '%s'", e.device)).out, ' ' + a + ' ') < 0) {
			system(sprintf("ip addr replace '%s' dev '%s'", a, e.device));
			log(sprintf('engine %s: tun address %s restored on %s', e.name, a, e.device));
		}
	}
};

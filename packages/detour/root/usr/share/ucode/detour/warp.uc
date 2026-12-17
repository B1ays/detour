// WARP: register a device with the Cloudflare client API and turn it into a Detour exit
// (netifd WireGuard/AmneziaWG interface + firewall zone + detour exit). Mirrors stock warp.sh:
// same API version and client headers (the API refuses other clients), the server key must be
// WARP's own, the token never appears on a command line (curl -K file).
// The point check, the endpoint pool and its scanner: warppick.uc / warppool.uc.
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { run, shq, log, load, PERSIST, RUN, M_UNDERLAY, lan_zones } from 'detour.core';
import { dev_up } from 'detour.net';
import * as MK from 'detour.warpmask';


export const API = 'https://api.cloudflareclient.com/v0a2158';
const UA = 'okhttp/3.12.1', CV = 'a-6.10-2158';
export const WARP_PUB = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';
const DIR = PERSIST + '/warp';
const RE_ID = /^[A-Za-z0-9_.-]{1,64}$/;

function tmpfile(name, text) {
	fs.mkdir(RUN);
	const f = RUN + '/' + name;
	fs.writefile(f, '');
	fs.chmod(f, 0600);
	fs.writefile(f, text);
	return f;
}

function keypair(tool) {
	const priv = trim(run(tool + ' genkey').out);
	if (!match(priv, /^[A-Za-z0-9+\/]{43}=$/)) return null;
	const f = tmpfile('warp.key', priv + '\n');
	const pub = trim(run(sprintf('%s pubkey < %s', tool, f)).out);
	fs.unlink(f);
	return match(pub, /^[A-Za-z0-9+\/]{43}=$/) ? { priv, pub } : null;
}

function iso_now() {
	const t = gmtime(time());
	return sprintf('%04d-%02d-%02dT%02d:%02d:%02d.000Z', t.year, t.mon, t.mday, t.hour, t.min, t.sec);
}

function free_id(c) {
	const used = {};
	c.foreach('detour', 'exit', (s) => { used[int(s.id)] = true; });
	for (let i = 1; i <= 250; i++) if (!used[i]) return i;
	return null;
}

// the firewall zone that holds the existing exits ("vpn" in the lab); created when missing
export function ensure_zone(c, iface) {
	let zone = null;
	c.foreach('firewall', 'zone', function(z) {
		const nets = (type(z.network) == 'array') ? z.network : split(z.network ?? '', /\s+/);
		// the zone the interface is in already wins and ends the search; a zone named vpn/detour is the fallback
		if (index(nets, iface) >= 0) { zone = z['.name']; return false; }
		if (z.name == 'vpn' || z.name == 'detour') zone = z['.name'];
	});
	if (!zone) {
		zone = 'detour';
		c.set('firewall', zone, 'zone');
		c.set('firewall', zone, 'name', 'detour');
		c.set('firewall', zone, 'input', 'REJECT');
		c.set('firewall', zone, 'output', 'ACCEPT');
		c.set('firewall', zone, 'forward', 'REJECT');
		c.set('firewall', zone, 'masq', '1');
		c.set('firewall', zone, 'mtu_fix', '1');
		c.set('firewall', 'detour_fwd', 'forwarding');
		c.set('firewall', 'detour_fwd', 'src', lan_zones()[0]);
		c.set('firewall', 'detour_fwd', 'dest', 'detour');
	}
	const nets = c.get('firewall', zone, 'network');
	const list = (type(nets) == 'array') ? nets : (nets ? split(nets, /\s+/) : []);
	if (index(list, iface) < 0) { push(list, iface); c.set('firewall', zone, 'network', list); }
};

// opts: { name, api, peer_key, port, awg }
// where the API is asked from: via=<exit> -> only through it; else direct, then every enabled exit that is up
function api_routes(via) {
	const cfg = load();
	if (via) {
		const e = filter(cfg.exits, (x) => x.name == via)[0];
		if (!e) return [ { error: 'via: "' + via + '" is not an exit' } ];
		return [ e.device ];
	}
	const out = [ null ];
	for (let e in cfg.exits) if (e.enabled && dev_up(e.device)) push(out, e.device);
	return out;
}

// Other addresses of the API host: on the BE7000's ISP the DNS answer (8.47.69.0) is cut even through a
// Russian exit, while 162.159.137.105/138.105 answer there (the SNI is the same; directly the SNI is cut).
const API_HOST = 'api.cloudflareclient.com';
const API_IPS = [ '162.159.137.105', '162.159.138.105' ];

// curl to the API over each route (see api_routes) and, for the real API host, each known address;
// stops at the first answer. args: everything after "curl -s" except the URL. -> { code, dev, ip }
function api_try(url, args, via, skip_dev) {
	const routes = api_routes(via);
	if (type(routes[0]) == 'object') return { error: routes[0].error };
	const ips = (index(url, 'https://' + API_HOST + '/') == 0) ? [ null, ...API_IPS ] : [ null ];
	let code = '';
	for (let dev in routes) {
		if (dev != null && dev == skip_dev) continue;
		for (let ip in ips) {
			const t = run(sprintf("curl -s --connect-timeout 8 -m 15 %s %s %s %s",
				dev ? '--interface ' + shq(dev) : '', ip ? '--resolve ' + shq(API_HOST + ':443:' + ip) : '', args, shq(url)));
			code = trim(t.out);
			if (code != '000' && code != '') return { code, dev, ip };
		}
	}
	return { code };
}

export function register(opts) {
	const name = opts.name;
	if (!match(name ?? '', /^[a-z][a-z0-9_]{0,11}$/)) return { error: 'name: a-z, 0-9, _ (max 12, starts with a letter)' };
	const c = cursor();
	if (c.get('network', name)) return { error: 'network interface ' + name + ' already exists' };
	// AmneziaWG keys are WireGuard keys: awg when present, else wg (the tunnel itself needs kmod-amneziawg)
	const tool = (opts.awg && fs.access('/usr/bin/awg')) ? 'awg' : 'wg';
	const kp = keypair(tool);
	if (!kp) return { error: tool + ' genkey failed (is ' + (opts.awg ? 'amneziawg-tools' : 'wireguard-tools') + ' installed?)' };

	const api = opts.api ?? API;
	const body = tmpfile('warp.req', sprintf('%J', { key: kp.pub, install_id: '', fcm_token: '', tos: iso_now(),
		model: 'PC', serial_number: '', locale: 'en_US' }));
	// ISPs that filter WARP drop the API too (BE7000: the SNI is cut over the WAN; the stock warp.sh notes
	// the API answers only through a tunnel): direct first, then through each enabled exit that is up
	const r = api_try(api + '/reg', sprintf("-X POST -H %s -H %s -H 'Content-Type: application/json' --data-binary @%s -o %s/warp.resp -w '%%{http_code}'",
		shq('User-Agent: ' + UA), shq('CF-Client-Version: ' + CV), body, RUN), opts.via, null);
	if (r.error) { fs.unlink(body); return r; }
	if (r.dev || r.ip) log(sprintf('WARP %s: API reached %s%s', name, r.dev ? 'through ' + r.dev : 'directly', r.ip ? ' at ' + r.ip : ''));
	fs.unlink(body);
	const resp_s = fs.readfile(RUN + '/warp.resp');
	fs.unlink(RUN + '/warp.resp');
	if (r.code != '200') return { error: 'registration failed, HTTP ' + r.code };
	let j;
	try { j = json(resp_s); } catch (e) { return { error: 'bad API answer' }; }
	const peer = j?.config?.peers?.[0];
	const want = opts.peer_key ?? WARP_PUB;
	if (peer?.public_key != want) return { error: 'the server key is not WARP\'s - refusing' };
	const v4 = j?.config?.interface?.addresses?.v4;
	const ep = replace(peer?.endpoint?.v4 ?? '', /:[0-9]+$/, '');
	if (!match(v4 ?? '', /^[0-9.]+$/) || !match(ep, /^[0-9.]+$/)) return { error: 'API answer without addresses' };
	if (!match(j.id ?? '', RE_ID) || !match(j.token ?? '', RE_ID)) return { error: 'API answer without id/token' };

	fs.mkdir(DIR);
	const reg = tmpfile('warp.reg', sprintf('%.J\n', { name, id: j.id, token: j.token, api, pub: kp.pub,
		peer: peer.public_key, v4, v6: j.config.interface.addresses.v6, endpoint: ep, at: time() }));
	run(sprintf('mv %s %s', reg, shq(DIR + '/' + name + '.json')));

	// netifd interface; the underlay mark keeps WARP's own packets out of the policies
	c.set('network', name, 'interface');
	c.set('network', name, 'proto', opts.awg ? 'amneziawg' : 'wireguard');
	c.set('network', name, 'private_key', kp.priv);
	c.set('network', name, 'addresses', [ v4 + '/32' ]);
	c.set('network', name, 'mtu', '1280');
	c.set('network', name, 'fwmark', sprintf('0x%x', M_UNDERLAY));
	// AmneziaWG masking (kmod-amneziawg): where this router's last working variant left off (warpmask.uc), then picked
	// by itself when WARP stops answering; an I1 profile given here is kept as it is
	const mv = MK.start();
	if (opts.mask) mv.i1 = opts.mask;
	if (opts.awg) {
		for (let k, v in MK.options(mv, MK.i1_packet(mv.i1, run, shq))) c.set('network', name, k, v);
	}
	const ps = (opts.awg ? 'amneziawg_' : 'wireguard_') + name;
	const psec = c.add('network', ps);
	c.set('network', psec, 'public_key', peer.public_key);
	c.set('network', psec, 'endpoint_host', ep);
	c.set('network', psec, 'endpoint_port', '' + (opts.port ?? 2408));
	c.set('network', psec, 'allowed_ips', [ '0.0.0.0/0' ]);
	c.set('network', psec, 'route_allowed_ips', '0');
	c.set('network', psec, 'persistent_keepalive', '25');
	ensure_zone(c, name);

	const id = free_id(c);
	if (id == null) return { error: 'no free exit id: 250 exits is the limit' };   // nothing committed yet
	c.set('detour', name, 'exit');
	c.set('detour', name, 'id', '' + id);
	c.set('detour', name, 'iface', name);
	c.set('detour', name, 'label', 'WARP ' + name);
	c.set('detour', name, 'probe', opts.probe ?? 'https://1.1.1.1/cdn-cgi/trace');
	c.set('detour', name, 'warp', '1');
	c.set('detour', name, 'warp_mask_auto', opts.mask ? '0' : '1');
	if (opts.awg) c.set('detour', name, 'warp_i1', mv.i1);
	c.commit('network'); c.commit('firewall'); c.commit('detour');
	run('/etc/init.d/network reload; fw4 -q reload');
	log(sprintf('WARP %s registered (exit id %d)', name, id));
	return { name, exit_id: id, address: v4, endpoint: ep };
};

export function unregister(name) {
	// a UCI section name only: the name becomes a path below
	if (!match(name ?? '', /^[A-Za-z0-9_]{1,32}$/)) return { error: 'no WARP exit ' + name };
	const f = DIR + '/' + name + '.json';
	let reg;
	// a WARP exit without a registration file (imported from stock: config only, no token) is removed
	// here without asking Cloudflare
	try { reg = json(fs.readfile(f)); } catch (e) { reg = null; }
	if (reg == null) {
		const c = cursor();
		if (c.get('detour', name) != 'exit' || c.get('detour', name, 'warp') != '1') return { error: 'no WARP exit ' + name };
		reg = {};
	}
	let api_ok = false;
	const c0 = cursor();
	if (match(reg.id ?? '', RE_ID) && match(reg.token ?? '', RE_ID)) {
		const k = tmpfile('warp.curl', sprintf('header = "Authorization: Bearer %s"\n', reg.token));
		const r = api_try(reg.api + '/reg/' + reg.id, sprintf("-X DELETE -K %s -H %s -H %s -o /dev/null -w '%%{http_code}'",
			k, shq('User-Agent: ' + UA), shq('CF-Client-Version: ' + CV)), null, c0.get('network', name, 'device') ?? name);   // not through itself
		api_ok = (substr(r.code ?? '', 0, 1) == '2');
		fs.unlink(k);
	}
	const c = cursor();
	c.delete('detour', name);
	c.foreach('detour', 'policy', function(p) {
		const ex = (type(p.exit) == 'array') ? p.exit : (p.exit ? [ p.exit ] : []);
		if (index(ex, name) < 0) return;
		const rest = filter(ex, (x) => x != name);
		if (length(rest)) c.set('detour', p['.name'], 'exit', rest); else c.delete('detour', p['.name'], 'exit');
	});
	const del = [];
	c.foreach('network', 'wireguard_' + name, (s) => push(del, s['.name']));
	c.foreach('network', 'amneziawg_' + name, (s) => push(del, s['.name']));
	for (let s in del) c.delete('network', s);
	c.delete('network', name);
	c.foreach('firewall', 'zone', function(z) {
		const nets = (type(z.network) == 'array') ? z.network : split(z.network ?? '', /\s+/);
		if (index(nets, name) >= 0) c.set('firewall', z['.name'], 'network', filter(nets, (x) => x != name));
	});
	c.commit('detour'); c.commit('network'); c.commit('firewall');
	fs.unlink(f);
	fs.unlink(DIR + '/' + name + '.pool'); fs.unlink(sprintf('%s/warp-%s.pool.json', RUN, name));
	run('/etc/init.d/network reload; fw4 -q reload');
	log(sprintf('WARP %s removed (API deregistration: %s)', name, api_ok ? 'ok' : 'failed'));
	return { name, deregistered: api_ok };
};

// WireGuard <-> AmneziaWG of a WARP exit (same key, same registration): the netifd proto and its peer section
// type change; AmneziaWG gets the masking this router starts from (warpmask.uc) and an I1 imitation packet made by
// warp-i1 (quic | dns | stun). An AmneziaWG exit given only a new I1 profile keeps its other values; a profile given
// by hand stops the picking (warp_mask_auto 0), mask 'auto' starts it again.
export function set_proto(name, awg, mask) {
	const c = cursor();
	if (c.get('detour', name) != 'exit' || c.get('detour', name, 'warp') != '1') return { error: 'no WARP exit ' + name };
	if (mask != null && index([ ...MK.I1S, 'auto' ], mask) < 0) return { error: 'I1 profile: quic, dns, stun or auto' };
	if (awg && !fs.access('/usr/bin/awg')) return { error: 'AmneziaWG is not installed (kmod-amneziawg, amneziawg-tools)' };
	const iface = c.get('detour', name, 'iface') ?? name;
	const was = c.get('network', iface, 'proto');
	if (was != 'wireguard' && was != 'amneziawg') return { error: 'no WireGuard interface ' + iface };
	const want = awg ? 'amneziawg' : 'wireguard';
	if (want != was) {
		// the peer section moves to the other type with all its options
		const peers = [];
		c.foreach('network', was + '_' + iface, (s) => push(peers, s));
		for (let p in peers) {
			c.delete('network', p['.name']);
			const n = c.add('network', want + '_' + iface);
			for (let k, v in p) if (substr(k, 0, 1) != '.') c.set('network', n, k, v);
		}
		c.set('network', iface, 'proto', want);
	}
	if (awg) {
		const mv = (want != was) ? MK.start() : MK.current(name, iface);
		if (mask != null && mask != 'auto') mv.i1 = mask;
		const opts = MK.options(mv, null);
		for (let k, v in opts)
			if (want != was || c.get('network', iface, k) == null) c.set('network', iface, k, v);
		if (want != was || (mask != null && mask != 'auto')) {
			const i1 = MK.i1_packet(mv.i1, run, shq);
			if (!i1) return { error: 'warp-i1 made no packet' };
			c.set('network', iface, 'awg_i1', i1);
			c.set('detour', name, 'warp_i1', mv.i1);
		}
		if (mask != null) c.set('detour', name, 'warp_mask_auto', mask == 'auto' ? '1' : '0');
		c.commit('detour');
	}
	else for (let k in [ 'jc', 'jmin', 'jmax', 's1', 's2', 'h1', 'h2', 'h3', 'h4', 'i1', 'i2', 'i3', 'i4', 'i5' ]) c.delete('network', iface, 'awg_' + k);
	c.commit('network');
	run('/etc/init.d/network reload');
	log(sprintf('WARP %s: %s%s', name, want, awg ? ', I1 ' + (mask ?? 'kept') : ''));
	return { name, proto: want, changed: want != was };
};

// WireGuard / AmneziaWG exits as netifd interfaces: from a .conf (wg-quick INI, AmneziaWG keys Jc..I5 and 3.1's), from a
// wireguard:// link, into network UCI (proto wireguard | amneziawg, a peer section), and back into a .conf for export.
// Used when adding an exit from a link or a file, and for its export.
'use strict';

import { M_UNDERLAY } from 'detour.core';

// AmneziaWG keys of [Interface] (amneziawg-tools 3.1 names): the masking (Jc .. I5) and what 3.1 added - header
// protection, content padding, the timers as ranges, random trailers, no cookies. All of them must match the server:
// one dropped and the server takes no packet ("Unknown message"). UCI options: awg_jc .. awg_i5,
// awg_header_protection_key .. awg_disable_cookies (netifd's proto amneziawg)
export const AWG_KEYS = [ 'Jc', 'Jmin', 'Jmax', 'S1', 'S2', 'S3', 'S4', 'H1', 'H2', 'H3', 'H4', 'I1', 'I2', 'I3', 'I4', 'I5',
	'HeaderProtectionKey', 'ContentPaddingAddition', 'RekeyAfterTime', 'RekeyTimeout', 'RejectAfterTime', 'KeepaliveTimeout',
	'MaxHandshakeAttempts', 'RandomTrailers', 'DisableCookies' ];
const AWG_BOOL = { RandomTrailers: true, DisableCookies: true };   // on/off in a .conf, 1/0 in UCI
// the UCI option of a key: "HeaderProtectionKey" -> "awg_header_protection_key", "Jmin" -> "awg_jmin"
export function awg_opt(k) { return 'awg_' + lc(replace(k, /([a-z0-9])([A-Z])/g, (m, a, b) => a + '_' + b)); };
// a key as other clients write it ("jc", "content-padding-addition", "header_protection_key") -> its .conf name
export function awg_key(name) {
	const n = lc(replace('' + (name ?? ''), /[-_ ]/g, ''));
	for (let k in AWG_KEYS) if (lc(k) == n) return k;
	return null;
};
function on(v) { return index([ '1', 'on', 'true', 'yes' ], lc('' + v)) >= 0; }
// the key every Cloudflare WARP endpoint presents: a WG/AWG exit with this peer is WARP
export const WARP_PUB = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';

const RE_V4 = /^[0-9]{1,3}(\.[0-9]{1,3}){3}(\/[0-9]{1,2})?$/;
const RE_KEY = /^[A-Za-z0-9+\/]{42}[AEIMQUYcgkosw048]=$/;

export function ini(text) {
	const o = { Interface: {}, Peer: {} };
	let sec = null;
	for (let l in split(text ?? '', '\n')) {
		l = trim(replace(l, '\r', ''));
		if (!length(l) || substr(l, 0, 1) == '#' || substr(l, 0, 1) == ';') continue;
		const m = match(l, /^\[(.+)\]$/);
		if (m) { sec = m[1]; continue; }
		const i = index(l, '=');
		if (i < 0 || !o[sec]) continue;
		o[sec][trim(substr(l, 0, i))] = trim(substr(l, i + 1));
	}
	return o;
};

// masking really on: plain WireGuard is Jc 0, S 0, H 1..4, no I. AmneziaWG 3.1's timers and limits mean an
// AmneziaWG config too: plain WireGuard (proto wireguard) has no options for them - they were lost on import
const AWG_TIMERS = { RekeyAfterTime: true, RekeyTimeout: true, RejectAfterTime: true, KeepaliveTimeout: true, MaxHandshakeAttempts: true };
function masked(I) {
	for (let k in AWG_KEYS) {
		const v = I[k];
		if (v == null || !length('' + v)) continue;
		if (match(k, /^[JS]/) && int(v) != 0) return true;
		if (match(k, /^H([1-4])$/) && v != substr(k, 1)) return true;
		if (match(k, /^I/)) return true;
		if (k == 'HeaderProtectionKey' || k == 'ContentPaddingAddition' || AWG_TIMERS[k]) return true;
		if (AWG_BOOL[k] && on(v)) return true;
	}
	return false;
}

function endpoint(s) {
	// the host: a name or an IPv4/IPv6 address (it is shown in LuCI and written to UCI)
	return match(s ?? '', /^\[?([A-Za-z0-9._:-]+)\]?:([0-9]{1,5})$/);
}

// { kind: 'wg'|'awg', net: { private_key, addresses, mtu, awg }, peer: { public_key, preshared_key, endpoint_host,
//   endpoint_port, persistent_keepalive } } or { error }
function build(I, P, from) {
	if (!I.PrivateKey || !P.PublicKey || !P.Endpoint) return { error: from + ': not a WireGuard config (keys or endpoint missing)' };
	if (!match(I.PrivateKey, RE_KEY) || !match(P.PublicKey, RE_KEY)) return { error: from + ': a key is not a WireGuard key' };
	const ep = endpoint(P.Endpoint);
	if (!ep || int(ep[2]) < 1 || int(ep[2]) > 65535) return { error: from + ': bad Endpoint' };
	const addrs = filter(map(split(I.Address ?? '', ','), (a) => trim(a)), (a) => match(a, RE_V4));
	if (!length(addrs)) return { error: from + ': no IPv4 Address' };
	const awg = masked(I);
	return { kind: awg ? 'awg' : 'wg',
		net: { private_key: I.PrivateKey, addresses: addrs, mtu: I.MTU ?? '1280', awg: awg ? I : null },
		peer: { public_key: P.PublicKey, preshared_key: P.PresharedKey, endpoint_host: ep[1], endpoint_port: ep[2],
			persistent_keepalive: P.PersistentKeepalive ?? '25' },
		warp: P.PublicKey == WARP_PUB };
}

export function from_conf(text, from) { const c = ini(text); return build(c.Interface, c.Peer, from ?? 'config'); };

function pct(s) { return replace(s ?? '', /%([0-9A-Fa-f]{2})/g, (m, h) => chr(hex(h))); }

// wireguard://<private key>@host:port?publickey=..&address=10.0.0.2/32&presharedkey=..&mtu=..&jc=..#remark
// (the form of v2rayN / Hiddify / NekoBox; the key is percent-encoded, "+" stays "+")
export function from_link(link) {
	const m = match(trim(link ?? ''), /^(wireguard|wg):\/\/([^@]+)@([^?#]+)(\?[^#]*)?(#.*)?$/);
	if (!m) return { error: 'not a wireguard:// link' };
	const q = {};
	for (let kv in split(substr(m[4] ?? '', 1), '&')) {
		const i = index(kv, '=');
		if (i > 0) q[lc(substr(kv, 0, i))] = pct(substr(kv, i + 1));
	}
	const I = { PrivateKey: pct(m[2]), Address: q.address ?? q.ip ?? '', MTU: q.mtu };
	for (let n, v in q) { const k = awg_key(n); if (k) I[k] = v; }
	const P = { PublicKey: q.publickey ?? q.peer_public_key ?? q.pbk, PresharedKey: q.presharedkey ?? q.psk,
		Endpoint: replace(m[3], /\/$/, ''), PersistentKeepalive: q.keepalive };
	const r = build(I, P, 'link');
	if (r.error) return r;
	r.remark = m[5] ? pct(substr(m[5], 1)) : null;
	return r;
};

// network UCI: the interface and its one peer (a repeated write does not stack peers)
export function write(c, n, e) {
	const proto = e.kind == 'awg' ? 'amneziawg' : 'wireguard';
	c.set('network', n, 'interface');
	c.set('network', n, 'proto', proto);
	c.set('network', n, 'private_key', e.net.private_key);
	c.set('network', n, 'addresses', e.net.addresses);
	c.set('network', n, 'mtu', '' + e.net.mtu);
	c.set('network', n, 'fwmark', sprintf('0x%x', M_UNDERLAY));
	for (let k in AWG_KEYS) c.delete('network', n, awg_opt(k));
	if (e.net.awg)
		for (let k in AWG_KEYS) {
			const v = e.net.awg[k];
			if (v == null || !length('' + v)) continue;
			if (AWG_BOOL[k]) { if (on(v)) c.set('network', n, awg_opt(k), '1'); }
			else c.set('network', n, awg_opt(k), '' + v);
		}
	const old = [];
	for (let t in [ 'wireguard_' + n, 'amneziawg_' + n ]) c.foreach('network', t, (s) => push(old, s['.name']));
	for (let s in old) c.delete('network', s);
	const ps = c.add('network', proto + '_' + n);
	for (let k, v in e.peer) if (v != null && length('' + v)) c.set('network', ps, k, v);
	c.set('network', ps, 'allowed_ips', [ '0.0.0.0/0' ]);
	c.set('network', ps, 'route_allowed_ips', '0');
};

// network UCI -> a wg-quick .conf (export); null when the interface is not WG/AWG
export function to_conf(c, iface) {
	const s = c.get_all('network', iface);
	if (s?.proto != 'wireguard' && s?.proto != 'amneziawg') return null;
	let peer = null;
	c.foreach('network', s.proto + '_' + iface, (p) => { peer ??= p; });
	if (!peer) return null;
	const L = [ '[Interface]', 'PrivateKey = ' + s.private_key ];
	const addrs = (type(s.addresses) == 'array') ? s.addresses : split(s.addresses ?? '', /\s+/);
	if (length(addrs)) push(L, 'Address = ' + join(', ', addrs));
	if (s.mtu) push(L, 'MTU = ' + s.mtu);
	if (s.proto == 'amneziawg') for (let k in AWG_KEYS) {
		const v = s[awg_opt(k)];
		if (v == null) continue;
		if (AWG_BOOL[k]) { if (on(v)) push(L, k + ' = on'); }
		else push(L, k + ' = ' + v);
	}
	push(L, '', '[Peer]', 'PublicKey = ' + peer.public_key);
	if (peer.preshared_key) push(L, 'PresharedKey = ' + peer.preshared_key);
	push(L, 'AllowedIPs = 0.0.0.0/0');
	const h = peer.endpoint_host ?? '';
	push(L, 'Endpoint = ' + (index(h, ':') >= 0 ? '[' + h + ']' : h) + ':' + (peer.endpoint_port ?? '51820'));
	if (peer.persistent_keepalive) push(L, 'PersistentKeepalive = ' + peer.persistent_keepalive);
	return join('\n', L) + '\n';
};

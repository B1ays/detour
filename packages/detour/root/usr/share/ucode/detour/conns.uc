// "Connections" (LuCI): the flows of the home networks as the kernel tracks them, read from /proc/net/nf_conntrack
// (no process started). Each with the policy and the exit its mark says, its traffic both ways; one or all of a
// device's can be closed (conntrack -D: the next packet opens it anew, by the rules as they are now).
'use strict';

import * as fs from 'fs';
import { marks, run, shq } from 'detour.core';
import * as net from 'detour.net';

function ip4(s) {
	const m = match(s ?? '', /^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$/);
	if (!m) return null;
	let n = 0;
	for (let i = 1; i <= 4; i++) { const b = int(m[i]); if (b > 255) return null; n = n * 256 + b; }
	return n;
}
// "192.168.1.0/24" -> [ network, mask ] as numbers
function cidr(s) {
	const p = split(s, '/'), a = ip4(p[0]), len = int(p[1] ?? 32);
	if (a == null) return null;
	const mask = len == 0 ? 0 : ((0xffffffff << (32 - len)) & 0xffffffff);
	return [ a & mask, mask ];
}
function in_nets(nets, a) { for (let n in nets) if ((a & n[1]) == n[0]) return true; return false; }
// the home networks (IPv4) as [ network, mask ]; is the address in them (detour.failed)
export function home_nets() { return filter(map(net.lan_nets4(), cidr), (x) => x != null); };
export function in_home(nets, s) { const a = ip4(s); return a != null && in_nets(nets, a); };

// -> { total (flows of the home networks), items: [ { proto, state, src, sport, dst, dport, up, down, pol, exit, direct } ] }
// opts: { ip: only this device, limit: the biggest this many (by traffic) }
export function list(opts) {
	const L = marks();
	const nets = filter(map(net.lan_nets4(), cidr), (x) => x != null);
	const only = opts?.ip;
	const limit = int(opts?.limit ?? 300) || 300;
	const f = fs.open('/proc/net/nf_conntrack', 'r');
	if (!f) return { error: 'no /proc/net/nf_conntrack', items: [] };
	const items = [];
	let total = 0, line;
	while ((line = f.read('line')) != null && length(line)) {
		if (substr(line, 0, 4) != 'ipv4') continue;
		const t = split(trim(line), /[ \t]+/);
		const proto = t[2];
		if (proto != 'tcp' && proto != 'udp' && proto != 'icmp') continue;
		const x = { proto, state: (proto == 'tcp' && index(t[5] ?? '', '=') < 0) ? t[5] : null };
		let seen = {};
		for (let i = 5; i < length(t); i++) {
			const kv = index(t[i], '=');
			if (kv < 0) continue;
			const k = substr(t[i], 0, kv), v = substr(t[i], kv + 1);
			// the first of each key is the direction the device opened, the second the answer
			if (seen[k]) { if (k == 'bytes') x.down = int(v); continue; }
			seen[k] = true;
			if (k == 'src') x.src = v; else if (k == 'dst') x.dst = v;
			else if (k == 'sport') x.sport = int(v); else if (k == 'dport') x.dport = int(v);
			else if (k == 'bytes') x.up = int(v); else if (k == 'mark') x.mark = int(v);
		}
		const s = ip4(x.src), d = ip4(x.dst);
		if (s == null || d == null || !in_nets(nets, s) || in_nets(nets, d)) continue;
		total++;
		if (only && x.src != only) continue;
		const m = x.mark ?? 0, p = (m & L.pol) >> L.shift, e = (m & L.exit) >> (L.shift + 8);
		x.direct = p == 0xff;
		x.pol = (p && p != 0xff) ? p : null;
		x.exit = e || null;
		delete x.mark;
		push(items, x);
	}
	f.close();
	sort(items, (a, b) => ((b.up ?? 0) + (b.down ?? 0)) - ((a.up ?? 0) + (a.down ?? 0)));
	return { total, shown: min(length(items), limit), items: slice(items, 0, limit), ts: time() };
};

const RE4 = /^[0-9]{1,3}(\.[0-9]{1,3}){3}$/;
// one flow (proto, src, sport, dst, dport) or every flow of a device (src alone) -> { closed }
export function close(a) {
	if (!match(a?.src ?? '', RE4)) return { error: 'bad address' };
	let args = '-s ' + shq(a.src);
	if (a.dst != null && a.dst != '') {
		if (!match(a.dst, RE4) || index([ 'tcp', 'udp', 'icmp' ], a.proto) < 0) return { error: 'bad flow' };
		args = sprintf('-p %s %s -d %s', a.proto, args, shq(a.dst));
		if (a.proto != 'icmp') {
			const sp = int(a.sport ?? 0), dp = int(a.dport ?? 0);
			if (sp < 1 || sp > 65535 || dp < 1 || dp > 65535) return { error: 'bad port' };
			args += sprintf(' --sport %d --dport %d', sp, dp);
		}
	}
	const m = match(run('conntrack -D ' + args + ' 2>&1').out, /([0-9]+) flow entries/);
	return { closed: m ? int(m[1]) : 0 };
};

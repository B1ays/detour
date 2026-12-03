// Connections made by a standalone, procd-managed Xray on this router.
'use strict';

import * as fs from 'fs';
import { connect } from 'ubus';
import { RUN, log, marks, run, shq } from 'detour.core';

export const SOURCE = '@xray';
const TABLE = 'inet detour_xray', KEEP = 300, LIMIT = 8192;
const PROC_TABLES = [ 'tcp', 'tcp6', 'udp', 'udp6' ];
let watching = false, remembered = {};

export function enabled() { return watching; };

export function path_rules() {
	// After output routing and the kill switch, before source NAT. Only record observations.
	return `table ${TABLE} {
		set local_udp {
			typeof ct id
			flags dynamic, timeout
			timeout ${KEEP}s
			size ${LIMIT}
		}
		set paths {
			typeof ct id . meta mark . meta oifname
			flags dynamic, timeout
			timeout ${KEEP}s
			size ${LIMIT}
		}
		chain origin {
			type filter hook output priority filter; policy accept;
			ct direction original meta l4proto udp update @local_udp { ct id }
		}
		chain observe {
			type filter hook postrouting priority srcnat - 5; policy accept;
			meta iif 0 ct direction original meta l4proto tcp update @paths { ct id . meta mark . meta oifname }
			ct direction original meta l4proto udp ct id @local_udp update @paths { ct id . meta mark . meta oifname }
		}
	}`;
};

export function configure(on) {
	watching = on;
	const exists = run('nft -t list table ' + TABLE).code == 0;
	if (!on) {
		remembered = {};
		if (exists) run('nft delete table ' + TABLE);
		return;
	}
	// Replace a table left behind by an older daemon if it lacks the output hook.
	if (exists && run('nft list chain ' + TABLE + ' origin').code == 0) return;
	const f = RUN + '/xray-paths.nft';
	fs.mkdir(RUN);
	fs.writefile(f, (exists ? 'delete table ' + TABLE + '\n' : '') + path_rules() + '\n');
	const r = run('nft -f ' + shq(f));
	if (r.code) log('Xray route observation: ' + trim(r.out));
};

function normalize(bytes) {
	if (!bytes) return null;
	if (length(bytes) == 16 && join(',', slice(bytes, 0, 12)) == '0,0,0,0,0,0,0,0,0,0,255,255')
		bytes = slice(bytes, 12);
	return arrtoip(bytes);
}

function endpoint(value, little) {
	const p = split(value ?? '', ':');
	if (length(p) != 2 || !match(p[0], /^([0-9a-f]{8}|[0-9a-f]{32})$/i) || !match(p[1], /^[0-9a-f]{4}$/i)) return null;
	const bytes = [];
	// /proc writes each 32-bit address word in host order.
	for (let i = 0; i < length(p[0]); i += 8)
		for (let j = 0; j < 8; j += 2) push(bytes, int(substr(p[0], i + (little ? 6 - j : j), 2), 16));
	return { addr: normalize(bytes), port: int(p[1], 16) };
}

function tuple(x) { return join('|', [x.proto, x.src, x.sport, x.dst, x.dport]); }

export function owned_sockets(owned, tables, little) {
	const sockets = {}, listeners = {}, peers = [], udp_ports = {}, unconnected = {};
	for (let name in PROC_TABLES) {
		const proto = substr(name, 0, 3);
		for (let line in split(tables[name] ?? '', '\n')) {
			const fields = split(trim(line), /\s+/), inode = fields[9];
			if (!inode || (proto != 'udp' && !owned[inode])) continue;
			const local = endpoint(fields[1], little);
			if (!local?.addr || !local.port) continue;
			const key = proto + '|' + local.port;
			if (proto == 'udp') udp_ports[key] = (udp_ports[key] ?? 0) + 1;
			if (!owned[inode]) continue;
			const peer = endpoint(fields[2], little);
			if (!peer?.addr) continue;
			if (!peer.port || fields[3] == '0A') {
				listeners[key] = true;
				if (proto == 'udp' && !peer.port) unconnected[key] = { src: local.addr, inode };
				continue;
			}
			push(peers, { proto, src: local.addr, sport: local.port, dst: peer.addr, dport: peer.port, inode });
		}
	}
	for (let x in peers)
		if (!listeners[x.proto + '|' + x.sport]) sockets[tuple(x)] = x;
	// A local port shared by multiple sockets cannot identify the sender.
	for (let key, x in unconnected)
		if (udp_ports[key] == 1) sockets[key] = x;
	return sockets;
};

export function match_outbound(owned, ct, local_origin) {
	const exact = owned[tuple(ct)];
	if (exact) return exact;
	if (ct.proto != 'udp' || !local_origin || !ct.src) return null;
	const bound = owned['udp|' + ct.sport]?.src;
	if (bound == ct.src || bound == '::' || (bound == '0.0.0.0' && index(ct.src, ':') < 0))
		return { inode: null }; // Display only: the socket has no peer to verify before deletion.
	return null;
};

function sockets() {
	const bus = connect();
	const svc = bus?.call('service', 'list', { name: 'xray' });
	bus?.disconnect();
	const netns = fs.readlink('/proc/self/ns/net');
	const elf = fs.open('/proc/self/exe', 'r');
	const little = substr(elf?.read(6) ?? '', 5, 1) != chr(2);
	elf?.close();
	const owned = {}, tables = {};
	for (let inst in values(svc?.xray?.instances ?? {})) {
		if (!inst.running || int(inst.pid) <= 1) continue;
		const proc = '/proc/' + int(inst.pid);
		if (!match(fs.readlink(proc + '/exe') ?? '', /\/xray$/) || !netns || fs.readlink(proc + '/ns/net') != netns) continue;
		for (let fd in fs.lsdir(proc + '/fd') ?? []) {
			const m = match(fs.readlink(proc + '/fd/' + fd) ?? '', /^socket:\[([1-9][0-9]*)\]$/);
			if (m) owned[m[1]] = true;
		}
	}
	if (!length(keys(owned))) return {};
	for (let name in PROC_TABLES) tables[name] = fs.readfile('/proc/self/net/' + name);
	return owned_sockets(owned, tables, little);
}

export function tracked(line) {
	const fields = split(trim(line), /\s+/);
	const event = fields[0] == '[DESTROY]';
	const proto = fields[event ? 1 : 0];
	if (proto != 'tcp' && proto != 'udp') return null;
	const parts = {}, bytes = [];
	for (let token in fields) {
		const i = index(token, '=');
		if (i < 1) continue;
		const name = substr(token, 0, i), value = substr(token, i + 1);
		if (name == 'bytes') push(bytes, int(value));
		else if (parts[name] == null) parts[name] = value;
	}
	if (!parts.src || !parts.dst || !parts.sport || !parts.dport || !parts.id) return null;
	return { proto, src: normalize(iptoarr(parts.src)), sport: int(parts.sport),
		dst: normalize(iptoarr(parts.dst)), dport: int(parts.dport), id: parts.id,
		up: bytes[0], down: bytes[1], mark: int(parts.mark ?? 0),
		state: proto == 'tcp' ? fields[event ? 4 : 3] : null };
};

function snapshot(observed) {
	const owned = sockets();
	if (!length(keys(owned))) return [];
	const rows = [];
	for (let family in [ 'ipv4', 'ipv6' ]) {
		const f = fs.popen('conntrack -L -f ' + family + ' -o id 2>/dev/null', 'r');
		let l;
		while ((l = f?.read('line')) != null) {
			const ct = tracked(l), x = ct ? match_outbound(owned, ct, observed?.[ct.id] != null) : null;
			if (x) push(rows, { ...ct, source: SOURCE, inode: x.inode });
		}
		f?.close();
	}
	return rows;
}

export function sample() {
	const now = time();
	for (let id, old in remembered) if (old.until <= now) delete remembered[id];
	if (watching)
		for (let x in snapshot()) {
			if (x.proto != 'tcp') continue;
			const id = x.id + '|' + tuple(x);
			remembered[id] = { until: now + KEEP };
		}
	const all = keys(remembered);
	for (let id in slice(all, 0, max(0, length(all) - LIMIT))) delete remembered[id];
};

export function ended(x) {
	if (!watching || !x.id) return false;
	const id = x.id + '|' + tuple(x), old = remembered[id];
	delete remembered[id];
	return old?.until > time();
};

export function paths() {
	const r = run('nft -j list set ' + TABLE + ' paths');
	const out = {};
	if (r.code) return out;
	for (let node in json(r.out).nftables ?? []) {
		for (let row in node.set?.elem ?? []) {
			const e = row.elem, v = e?.val?.concat;
			if (length(v) != 3 || (out[v[0]]?.expires ?? -1) >= (e.expires ?? 0)) continue;
			out[v[0]] = { mark: int(v[1]), device: v[2], expires: e.expires ?? 0 };
		}
	}
	return out;
};

export function route(x, observed) {
	const L = marks(), m = observed?.mark ?? x.mark ?? 0;
	const p = (m & L.pol) >> L.shift, e = (m & L.exit) >> (L.shift + 8);
	return { pol: p && p != 0xff ? p : null, exit: e || null, direct: p == 0xff,
		via_device: observed?.device };
};

export function list() {
	const observed = paths(), rows = snapshot(observed);
	return map(rows, x => ({ ...x, ...route(x, observed[x.id]) }));
};

export function close(a) {
	if (!watching || !a.inode) return { error: 'Xray observation disabled or missing socket' };
	const x = sockets()[tuple(a)];
	if (!x || x.inode != a.inode) return { error: 'Xray socket no longer matches' };
	const family = index(x.src, ':') >= 0 ? 'ipv6' : 'ipv4';
	const q = sprintf('conntrack -D -f %s -p %s -s %s -d %s --sport %d --dport %d',
		family, x.proto, shq(x.src), shq(x.dst), x.sport, x.dport);
	const m = match(run(q).out, /([0-9]+) flow entries/);
	return m && int(m[1]) ? { closed: int(m[1]) } : { error: 'Xray flow no longer tracked' };
};

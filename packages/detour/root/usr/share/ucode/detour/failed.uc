// "Connections → Failed": the connections of the home network that did not work, by site and by the way they went
// (directly, or a policy and its exit) - to see what does not open directly and put it into a policy. The kernel tells
// every connection that ends (conntrack -E -e DESTROY, TCP); how it ended says what happened:
//   no answer   the server never answered the connection ([UNREPLIED]): the address is blocked (its packets dropped)
//               or the server is down;
//   cut off     the server took the connection, the device sent its request (400 bytes and more: a TLS ClientHello),
//               and nothing came back but the handshake (1200 bytes at most): typical of DPI that drops or resets a
//               connection by the site's name.
// The ones that worked are counted too: a site that fails once in a hundred is not blocked. The name is the one the
// device asked DNS for (detour.dnsnames). Read every 15 s into memory: the last day, at most ~1000 sites; the file of
// the events is emptied at every reading. main.conn_failed '0': off.
'use strict';

import * as fs from 'fs';
import * as uloop from 'uloop';
import * as core from 'detour.core';
import * as conns from 'detour.conns';
import * as dnsnames from 'detour.dnsnames';
import * as xray from 'detour.xray';
import { cursor } from 'uci';

const DIR = core.RUN + '/failed', F = DIR + '/destroy.txt';
const MAXK = 1000, KEEP = 86400, MAXFILE = 4 * 1048576;

let cap = null;           // { proc, timer, off }
let stats = {}, nk = 0;   // "<site>|<way>" -> { name, ip, pol, exit, direct, ok, no_answer, cut, devices: { ip: t }, ports: { port: true }, last, last_fail }
let since = time();

export function available() { return !!fs.access('/usr/sbin/conntrack') || !!fs.access('/usr/bin/conntrack'); };
function on() { return cursor().get('detour', 'main', 'conn_failed') != '0'; }

export function stop() {
	if (!cap) return;
	if (cap.timer) cap.timer.cancel();
	const pid = cap.proc?.pid();
	if (pid) core.run('kill ' + pid + ' 2>/dev/null');
	fs.unlink(F); fs.unlink(F + '.pid');
	cap = null;
};

// "tcp 6 114 SYN_SENT src=192.168.1.145 dst=198.51.100.7 sport=35272 dport=80 packets=1 bytes=60 [UNREPLIED]
//  src=198.51.100.7 dst=10.0.2.15 sport=80 dport=35272 packets=0 bytes=0 mark=65280 id=2361067233"
// -> { src, dst, dport, mark, kind: 'ok' | 'no_answer' | 'cut' } (the first src/dst/bytes: the device's direction)
function parse(l) {
	if (index(l, '[DESTROY]') < 0 || index(l, ' tcp ') < 0) return null;
	const x = { up: null, down: null };
	for (let t in split(l, /[ \t]+/)) {
		const i = index(t, '=');
		if (i < 1) continue;
		const k = substr(t, 0, i), v = substr(t, i + 1);
		if (k == 'bytes') { if (x.up == null) x.up = int(v); else x.down = int(v); }
		else if (k == 'mark') x.mark = int(v);
		else if (x[k] == null && (k == 'src' || k == 'dst' || k == 'id')) x[k] = v;
		else if (x[k] == null && (k == 'sport' || k == 'dport') && match(v, /^[0-9]+$/)) x[k] = int(v);
	}
	if (!x.src || !x.dst) return null;
	if (index(l, '[UNREPLIED]') >= 0) x.kind = 'no_answer';
	else if ((x.up ?? 0) >= 400 && (x.down ?? 0) <= 1200) x.kind = 'cut';
	else x.kind = 'ok';
	return x;
}

// the oldest go: those that never failed first
function prune() {
	const now = time();
	for (let k, e in stats) if (now - e.last > KEEP) { delete stats[k]; nk--; }
	if (nk <= MAXK) return;
	const all = sort(keys(stats), (a, b) => ((stats[a].last_fail ? 1 : 0) - (stats[b].last_fail ? 1 : 0)) || (stats[a].last - stats[b].last));
	for (let i = 0; i < length(all) - MAXK * 3 / 4; i++) delete stats[all[i]];
	nk = length(keys(stats));
}

function add(x, nets, L, proxy, route) {
	if (!proxy && (!conns.in_home(nets, x.src) || conns.in_home(nets, x.dst))) return;
	const m = x.mark ?? 0, p = (m & L.pol) >> L.shift, e = (m & L.exit) >> (L.shift + 8);
	const pol = proxy ? route.pol : (p && p != 0xff) ? p : null;
	const exit = proxy ? route.exit : pol ? (e || null) : null;
	const name = proxy ? null : dnsnames.name_now(x.dst);
	const way = pol ? pol + ':' + (exit ?? 0) : 'direct';
	const key = (name ?? x.dst) + '|' + way + (proxy ? '|xray|' + (route.via_device ?? '') + '|' + route.direct : '');
	let s = stats[key];
	if (!s) {
		s = stats[key] = { name, ip: x.dst, pol, exit, ok: 0, no_answer: 0, cut: 0, devices: {}, ports: {} };
		if (proxy) {
			s.source = xray.SOURCE;
			s.direct = route.direct;
			s.via_device = route.via_device;
		}
		nk++;
	}
	s[x.kind]++;
	s.last = time();
	if (x.kind != 'ok') { s.last_fail = s.last; s.ip = x.dst; s.devices[proxy ? xray.SOURCE : x.src] = s.last; if (x.dport) s.ports['' + x.dport] = true; }
}

// what conntrack wrote since the last reading (whole lines only); true: the file grew too big - the caller starts anew
function read() {
	if (!cap) return false;
	const fh = fs.open(F);
	if (!fh) return false;
	fh.seek(cap.off);
	const nets = conns.home_nets(), L = core.marks();
	let l, paths;
	while ((l = fh.read('line')) != null && length(l)) {
		if (substr(l, -1) != '\n') break;   // written in part: read the next time
		cap.off += length(l);
		const x = parse(l);
		if (!x) continue;
		const ct = xray.enabled() ? xray.tracked(l) : null;
		const proxy = ct && xray.ended(ct);
		if (proxy) paths ??= xray.paths();
		add(x, nets, L, proxy, proxy ? xray.route(ct, paths[ct.id]) : null);
	}
	fh.close();
	prune();
	// all read: the file is emptied (conntrack appends - ">>" - so it goes on at the new end)
	if (fs.stat(F)?.size == cap.off) { fs.writefile(F, ''); cap.off = 0; }
	return cap.off > MAXFILE;
}

function start() {
	if (cap || !available() || !on()) return;
	fs.mkdir(core.RUN); fs.mkdir(DIR);
	// a reading left by a daemon that did not end cleanly would run on beside this one
	const old = int(trim(fs.readfile(F + '.pid') ?? ''));
	if (old > 1 && index(fs.readfile('/proc/' + old + '/cmdline') ?? '', 'conntrack') >= 0) core.run('kill ' + old + ' 2>/dev/null');
	fs.writefile(F, '');
	const mine = cap = { off: 0 };
	// conntrack ended by itself (killed, out of memory): what it wrote is read, it starts again in 30 s
	cap.proc = uloop.process('/bin/sh', [ '-c', sprintf('echo $ > %s.pid; exec conntrack -E -o id -e DESTROY -p tcp >> %s 2>/dev/null', F, F) ], {}, function() {
		if (cap !== mine) return;
		read();
		stop();
		uloop.timer(30000, function() { if (!cap) start(); });
	});
	if (!cap.proc) { cap = null; return; }
	cap.timer = uloop.timer(xray.enabled() ? 3000 : 15000, function() {
		if (!cap) return;
		try {
			if (read()) { stop(); start(); return; }
			if (xray.enabled()) xray.sample();
		} catch (e) { core.log('failed connections: ' + e); }
		if (cap) cap.timer.set(xray.enabled() ? 3000 : 15000);
	});
}

// at the start of the daemon and after a reload (conn_failed may have changed)
export function boot() {
	if (!on()) { stop(); return; }
	start();
};

// the sites with failures, the latest first: [ { name, ip, pol, exit, ok, no_answer, cut, devices: [ ip ], ports: [ port ], last_fail } ]
// ip: only the sites of this device; devices: every device with failures (the filter's choices)
export function list(ip) {
	if (cap && read()) { stop(); start(); }
	const out = [], devs = {};
	for (let k, s in stats) {
		if (s.source && !xray.enabled()) continue;
		if (!s.last_fail) continue;
		for (let d in s.devices) devs[d] = true;
		if (ip && !s.devices[ip]) continue;
		push(out, { name: s.name, ip: s.ip, pol: s.pol, exit: s.exit, ok: s.ok, no_answer: s.no_answer, cut: s.cut,
			source: s.source, direct: s.direct, via_device: s.via_device,
			// ((p) => int(p), not int itself: map passes the index too, and int takes it for the base - NaN)
			devices: sort(keys(s.devices)), ports: sort(map(keys(s.ports), (p) => int(p)), (a, b) => a - b), last_fail: s.last_fail });
	}
	sort(out, (a, b) => b.last_fail - a.last_fail);
	return { available: available(), on: on(), running: !!cap, since, total: length(out), items: slice(out, 0, 300), all_devices: sort(keys(devs)) };
};

export function clear() {
	stats = {}; nk = 0; since = time();
	return { ok: true };
};

// Ad blocking statistics: the DNS answers the devices get, read by detour.dnsnames as they go by (tcpdump -vv on
// the home networks). An answer of the router's own block rules ("address=/x/") is "NXDomain ... 0/0/0" - no answer,
// no SOA; a real "no such name" from the servers comes with the zone's SOA (0/1/0). Only A, AAAA and HTTPS questions
// count (what a device asks before it connects), not reverse lookups nor the home network's own names.
// Per day (local time): all and blocked, per hour, the blocked names (the most blocked kept: DOM_KEEP a day once the
// day is over, DOM_MEM while it goes), per device address. In RAM (/tmp) every tick, on flash every 30 min and when
// the daemon stops; 30 days kept.
'use strict';

import * as fs from 'fs';
import * as core from 'detour.core';
import { cursor } from 'uci';

const RAM = core.RUN + '/adstats.json';
const DISK = core.PERSIST + '/adstats.json';
const KEEP_DAYS = 30, DOM_MEM = 3000, DOM_KEEP = 100, DEV_MAX = 200, SAVE_EVERY = 1800;
const QTYPES = { A: true, AAAA: true, HTTPS: true };

let data = null;      // { 'YYYY-MM-DD': { q, b, h: { 'HH': [q, b] }, d: { name: n }, nd: n, v: { ip: [q, b] } } }
let on = false, dirty = false, saved_at = 0, ldom = null, ldom_at = 0;

function pad(n) { return (n < 10 ? '0' : '') + n; }
function dkey(t) { const l = localtime(t); return sprintf('%d-%s-%s', l.year, pad(l.mon), pad(l.mday)); }

function load() {
	if (data) return;
	data = core.read_json(RAM) ?? core.read_json(DISK) ?? {};
	if (type(data) != 'object') data = {};
	saved_at = time();
}

// the most blocked names of a day, at most n of them
function trim_doms(day, n) {
	const ks = keys(day.d ?? {});
	if (length(ks) <= n) return;
	const keep = slice(sort(ks, (a, b) => day.d[b] - day.d[a]), 0, n), d = {};
	for (let k in keep) d[k] = day.d[k];
	day.d = d;
}

// the days older than 30 go, the days before today keep their top names only
function prune() {
	const today = dkey(time()), old = dkey(time() - KEEP_DAYS * 86400);
	for (let k in keys(data)) {
		if (k <= old) { delete data[k]; continue; }
		if (k != today) trim_doms(data[k], DOM_KEEP);
	}
}

// blocking is on (an enabled ads policy): the answers are counted
export function set_on(v) { on = !!v; if (on) load(); };
export function enabled() { return on; };

// the home network's own domain ("lan"): its names are not ads
function local_domain() {
	if (time() - ldom_at > 300) {
		ldom_at = time(); ldom = null;
		cursor().foreach('dhcp', 'dnsmasq', (s) => { ldom ??= s.domain; });
	}
	return ldom;
}

// one answer: the device's address, the question's type, the name, blocked or not
export function seen(ip, qtype, name, blocked) {
	if (!on || !QTYPES[qtype] || index(name, '.') < 0 || match(name, /\.arpa$/)) return;
	const ld = local_domain();
	if (ld && (name == ld || substr(name, -length(ld) - 1) == '.' + ld)) return;
	load();
	const t = time(), k = dkey(t), hh = pad(localtime(t).hour);
	if (!data[k]) { data[k] = { q: 0, b: 0, h: {}, d: {}, v: {} }; prune(); }   // a new day: the old ones trimmed
	const day = data[k];
	day.q++;
	const h = day.h[hh] ??= [ 0, 0 ];
	h[0]++;
	let v = day.v[ip];
	if (!v && length(day.v) < DEV_MAX) v = day.v[ip] = [ 0, 0 ];
	if (v) v[0]++;
	if (blocked) {
		day.b++; h[1]++;
		if (v) v[1]++;
		if (day.d[name] != null || length(day.d) < DOM_MEM) day.d[name] = (day.d[name] ?? 0) + 1;
		else { trim_doms(day, DOM_MEM / 2); day.d[name] = 1; }
	}
	dirty = true;
};

function save(disk) {
	if (!data || !dirty && !disk) return;
	prune();
	core.write_json(RAM, data);
	if (disk) { fs.mkdir(core.PERSIST); core.write_json(DISK, data); saved_at = time(); }
	dirty = false;
}

// every 5 min (detourd): in RAM; on flash every 30 min (when there is something new)
let disk_dirty = false;
export function tick() {
	if (!data) return;
	if (dirty) disk_dirty = true;
	save(false);
	if (disk_dirty && time() - saved_at >= SAVE_EVERY) { save(true); disk_dirty = false; }
};
// the daemon stops, a backup is made
export function flush() { if (data && (dirty || disk_dirty)) { save(true); disk_dirty = false; } };
export function clear() { data = {}; dirty = true; save(true); disk_dirty = false; return { ok: true }; };

// period: 'day' (today, by hour) | 'week' | 'month' (by day): { q, b, bars: [ { k, q, b } ], top: [ [ name, n ] ],
// devices: [ { ip, q, b } ] }
export function report(period, ntop) {
	load();
	const t = time(), out = { q: 0, b: 0, bars: [], top: [], devices: [] };
	const days = period == 'month' ? 30 : period == 'week' ? 7 : 1;
	const dom = {}, dev = {};
	for (let i = days - 1; i >= 0; i--) {
		const k = dkey(t - i * 86400), day = data[k];
		if (days > 1) push(out.bars, { k, q: day?.q ?? 0, b: day?.b ?? 0 });
		if (!day) continue;
		out.q += day.q; out.b += day.b;
		for (let n, c in day.d) dom[n] = (dom[n] ?? 0) + c;
		for (let ip, c in day.v) { const x = dev[ip] ??= [ 0, 0 ]; x[0] += c[0]; x[1] += c[1]; }
	}
	if (days == 1) {
		const day = data[dkey(t)], now = localtime(t).hour;
		for (let h = 0; h <= now; h++) { const x = day?.h?.[pad(h)]; push(out.bars, { k: pad(h), q: x?.[0] ?? 0, b: x?.[1] ?? 0 }); }
	}
	out.top = slice(sort(map(keys(dom), (n) => [ n, dom[n] ]), (a, b) => b[1] - a[1]), 0, ntop ?? 10);
	out.devices = sort(map(keys(dev), (ip) => ({ ip, q: dev[ip][0], b: dev[ip][1] })), (a, b) => b.b - a.b);
	return out;
};

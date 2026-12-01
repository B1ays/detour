// The names behind the addresses on the "Connections" page. While the page is open (touch()), the DNS answers the devices
// get are read (tcpdump on the home networks, the answers only): an address is the name the device asked for (the
// first owner of the answer - "www.github.com", not the CDN it points to). Nothing runs once nobody has looked for 3
// minutes. An address with no such name (opened before the page was) gets its reverse record (PTR) in the background,
// marked as such: it names the server ("...cloudfront.net"), not the site.
'use strict';

import * as fs from 'fs';
import * as uloop from 'uloop';
import * as core from 'detour.core';
import * as traffic from 'detour.traffic';

const DIR = core.RUN + '/dnsnames';
const IDLE = 180, MAXN = 10000, MAXFILE = 2 * 1048576;

let cap = null;          // { procs: [], files: { path: offset }, timer }
let used = 0;            // the last look at the page
let names = {}, n = 0;   // address -> { name, t }
let rev = {}, rev_busy = false;   // address -> { name ('' = none), t }

export function available() { return !!fs.access('/usr/bin/tcpdump') || !!fs.access('/usr/sbin/tcpdump'); };

export function stop() {
	if (!cap) return;
	if (cap.timer) cap.timer.cancel();
	for (let p in cap.procs) { const pid = p.pid(); if (pid) core.run('kill ' + pid + ' 2>/dev/null'); }
	for (let f in keys(cap.files)) fs.unlink(f);
	cap = null;
};

function start() {
	if (cap || !available()) return;
	const devs = keys(traffic.home_devs() ?? {});
	fs.mkdir(core.RUN); fs.mkdir(DIR);
	cap = { procs: [], files: {} };
	for (let d in devs) {
		// a bridge port carries the bridge's traffic too: only the top devices
		if (fs.access('/sys/class/net/' + d + '/brport')) continue;
		const f = sprintf('%s/%s.txt', DIR, d);
		fs.writefile(f, '');
		cap.files[f] = 0;
		// the answers of any DNS server to the devices (the router's, or one they ask past it)
		const p = uloop.process('/bin/sh', [ '-c', sprintf("exec tcpdump -i %s -n -l -v -s 1500 'udp src port 53' > %s 2>/dev/null", core.shq(d), f) ], {}, function() { });
		if (p) push(cap.procs, p);
	}
	if (!length(cap.procs)) { cap = null; return; }
	cap.timer = uloop.timer(30000, function() {
		if (!cap) return;
		if (time() - used > IDLE) { stop(); return; }
		cap.timer.set(30000);
	});
}

function remember(ip, name) {
	if (!names[ip]) n++;
	names[ip] = { name, t: time() };
	if (n > MAXN) {
		// the older half goes
		const all = sort(keys(names), (a, b) => names[a].t - names[b].t);
		for (let i = 0; i < length(all) / 2; i++) delete names[all[i]];
		n = length(keys(names));
	}
}

// what tcpdump wrote since the last read; a file grown past 2 MB is started anew
function read() {
	if (!cap) return;
	let big = false;
	for (let f, off in cap.files) {
		const fh = fs.open(f);
		if (!fh) continue;
		fh.seek(off);
		let l;
		while ((l = fh.read('line')) != null && length(l)) {
			// "192.168.1.1.53 > 192.168.1.145.54734: 64119 2/0/0 www.github.com. CNAME github.com., github.com. A 140.82.121.3 (62)"
			const m = match(l, /\.53 > [0-9.]+: [0-9]+[^ ]* [0-9]+\/[0-9]+\/[0-9]+ ([^ ]+)\. (.*)$/);
			if (!m) continue;
			const name = lc(m[1]);
			// every A of the answer (the first follows the owner's name directly: a space put before it)
			for (let a in match(' ' + m[2], /[ ,]A ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/g) ?? []) remember(a[1], name);
		}
		cap.files[f] = fh.tell();
		fh.close();
		if (cap.files[f] > MAXFILE) big = true;
	}
	if (big) { stop(); start(); }
}

// the page is looked at: the capture runs (or starts), what came is read
export function touch() {
	used = time();
	start();
	read();
	return { capturing: !!cap, available: available() };
};

// reverse records of addresses that have no name, a few at a time in the background (dnsmasq answers them)
function reverse(list) {
	if (rev_busy || !length(list)) return;
	rev_busy = true;
	const f = core.RUN + '/dnsnames-rev.txt';
	const cmd = join('; ', map(slice(list, 0, 16), (ip) => sprintf('echo "@@ %s"; nslookup -timeout=2 %s 127.0.0.1 2>/dev/null', ip, ip)));
	uloop.process('/bin/sh', [ '-c', '( ' + cmd + ' ) > ' + f ], {}, function() {
		rev_busy = false;
		let ip = null;
		for (let l in split(fs.readfile(f) ?? '', '\n')) {
			const a = match(l, /^@@ ([0-9.]+)$/);
			if (a) { ip = a[1]; rev[ip] = { name: '', t: time() }; continue; }
			const m = match(trim(l), /name = ([^ ]+)$/);
			if (ip && m && !length(rev[ip].name)) rev[ip].name = replace(m[1], /\.$/, '');
		}
		fs.unlink(f);
	});
}

// address -> { name, reverse } or null; the unknown ones are asked for their reverse records
export function names_of(ips) {
	const out = {}, ask = [];
	for (let ip in ips) {
		if (names[ip]) { out[ip] = { name: names[ip].name }; continue; }
		const r = rev[ip];
		if (r && time() - r.t < 3600) { if (length(r.name)) out[ip] = { name: r.name, reverse: true }; continue; }
		if (index(ask, ip) < 0) push(ask, ip);
	}
	reverse(ask);
	return out;
};

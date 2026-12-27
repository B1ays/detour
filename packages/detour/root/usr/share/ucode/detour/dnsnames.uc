// The names behind the addresses on the "Connections" page: the DNS answers the devices get (tcpdump on the home
// networks, the answers only - over IPv4 and IPv6): an address is the name the device asked for (the first owner of
// the answer - "www.github.com", not the CDN it points to). dnsmasq keeps a cache too, but it can only be asked by name,
// not by address, and dumps it only with every query logged - so the answers are read as they go by. By default the
// reading runs all the time (a connection opened before the page was has its name too), read every 30 s into memory
// (the last 5000 addresses, nothing on flash; the file of the answers is emptied at every reading); main.conn_names 'page': only while the page is looked at (3 minutes).
// An address with no such name gets its reverse record (PTR) in the background, marked as such: it names the server
// ("...cloudfront.net"), not the site.
'use strict';

import * as fs from 'fs';
import * as uloop from 'uloop';
import * as core from 'detour.core';
import * as traffic from 'detour.traffic';
import * as adstats from 'detour.adstats';
import { cursor } from 'uci';

// callbacks through core.safe: an exception in one must not end the daemon
const loop = { process: (c, a, e, cb) => uloop.process(c, a, e, core.safe('dnsnames', cb)), timer: (ms, cb) => uloop.timer(ms, core.safe('dnsnames', cb)) };


const DIR = core.RUN + '/dnsnames';
const MAXN = 5000, MAXFILE = 2 * 1048576;

let cap = null;          // { procs: [], files: { path: offset }, timer }
let used = 0;            // the last look at the page
let names = {}, n = 0;   // address -> { name, t }
let rev = {}, rev_busy = false;   // address -> { name ('' = none), t }

export function available() { return !!fs.access('/usr/bin/tcpdump') || !!fs.access('/usr/sbin/tcpdump'); };
// s the reading goes on after the last look at the page (main.conn_names_idle: shorter in the tests)
function idle() { return max(int(cursor().get('detour', 'main', 'conn_names_idle') ?? 180) || 180, 5); }
// 'always' (default) | 'page' | 'off'
function mode() { const m = cursor().get('detour', 'main', 'conn_names'); return m == 'page' || m == 'off' ? m : 'always'; }

export function stop() {
	if (!cap) return;
	if (cap.timer) cap.timer.cancel();
	for (let p in cap.procs) { const pid = p.pid(); if (pid) core.run('kill ' + pid + ' 2>/dev/null'); }
	for (let f in keys(cap.files)) { fs.unlink(f); fs.unlink(f + '.pid'); }
	cap = null;
};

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

// what tcpdump wrote since the last read; true: a file grew past 2 MB (only if it is never found read to its end) - the caller starts the reading anew (start() is
// below: a function called before its definition fails in ucode)
function read() {
	if (!cap) return;
	let big = false;
	for (let f, off in cap.files) {
		const fh = fs.open(f);
		if (!fh) continue;
		fh.seek(off);
		let l;
		const names_on = mode() != 'off';
		while ((l = fh.read('line')) != null && length(l)) {
			// ad blocking (-vv puts the question in): "192.168.1.1.53 > 192.168.1.145.47947: [...] 45915 NXDomain q: A? x.ads.example. 0/0/0 (38)"
			if (adstats.enabled()) {
				const a = match(l, /\.53 > ([0-9a-fA-F.:]+)\.[0-9]+: (\[[^\]]*\] )?[0-9]+[^ ]*( [A-Za-z]+)? q: ([A-Z0-9]+)\? ([^ ]+)\. ([0-9]+\/[0-9]+\/[0-9]+)/);
				if (a) adstats.seen(lc(a[1]), a[4], lc(a[5]), a[3] == ' NXDomain' && a[6] == '0/0/0');
			}
			if (!names_on) continue;
			// "192.168.1.1.53 > 192.168.1.145.54734: 64119 2/0/0 www.github.com. CNAME github.com., github.com. A 140.82.121.3 (62)"
			// over IPv6 (-v): "fd5e::1.53 > fd5e::26e.52211: [bad udp cksum 0x2547 -> 0x648a!] 30955 4/0/0 dl.acronis.com. CNAME ..."
			// (the checksum the network card fills in later); some versions put the question in: "q: A? name."
			const m = match(l, /\.53 > [0-9a-fA-F.:]+: (\[[^\]]*\] )?[0-9]+[^ ]* (q: [^ ]+ [^ ]+ )?[0-9]+\/[0-9]+\/[0-9]+ ([^ ]+)\. (.*)$/);
			if (!m) continue;
			const name = lc(m[3]);
			// every A and AAAA of the answer (the first follows the owner's name directly: a space put before it)
			for (let a in match(' ' + m[4], /[ ,]A ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/g) ?? []) remember(a[1], name);
			for (let a in match(' ' + m[4], /[ ,]AAAA ([0-9a-fA-F:]+)/g) ?? []) remember(lc(a[1]), name);
		}
		cap.files[f] = fh.tell();
		fh.close();
		// all read and nothing new: the file is emptied (tcpdump appends - ">>" - so it goes on at the new end);
		// what is read lives in memory, the file holds at most the last 30 s
		if (fs.stat(f)?.size == cap.files[f]) { fs.writefile(f, ''); cap.files[f] = 0; }
		if (cap.files[f] > MAXFILE) big = true;
	}
	return big;
}

function start() {
	if (cap || !available() || (mode() == 'off' && !adstats.enabled())) return;
	// the home networks with DHCP, and Detour's own (main.lan_dev): a VPN server on the router (awgsrv) has no DHCP -
	// its clients' DNS answers were never read (no names, no ad statistics for them)
	const devs = keys(traffic.home_devs() ?? {});
	let ld = cursor().get('detour', 'main', 'lan_dev') ?? 'br-lan';
	for (let w in (type(ld) == 'array' ? ld : [ ld ]))
		for (let d in split(trim('' + w), /[ \t]+/))
			if (length(d) && index(devs, d) < 0 && fs.access('/sys/class/net/' + d)) push(devs, d);
	fs.mkdir(core.RUN); fs.mkdir(DIR);
	// a reading left by a daemon that did not end cleanly (a crash, kill -9) would run on beside this one
	for (let pf in fs.glob(DIR + '/*.pid') ?? []) {
		const pid = int(trim(fs.readfile(pf) ?? ''));
		if (pid > 1 && index(fs.readfile('/proc/' + pid + '/cmdline') ?? '', 'tcpdump') >= 0) core.run('kill ' + pid + ' 2>/dev/null');
		fs.unlink(pf);
	}
	const mine = cap = { procs: [], files: {} };
	for (let d in devs) {
		// a bridge port carries the bridge's traffic too: only the top devices
		if (fs.access('/sys/class/net/' + d + '/brport')) continue;
		const f = sprintf('%s/%s.txt', DIR, d);
		fs.writefile(f, '');
		cap.files[f] = 0;
		// the answers of any DNS server to the devices (the router's, or one they ask past it)
		// tcpdump ended by itself (killed, the device gone): what it wrote is read, the reading starts anew in 30 s
		const p = loop.process('/bin/sh', [ '-c', sprintf("echo $$ > %s.pid; exec tcpdump -i %s -n -l -vv -s 1500 -B 256 'udp src port 53' >> %s 2>/dev/null", f, core.shq(d), f) ], {}, function() {
			if (cap !== mine) return;
			read();
			stop();
			loop.timer(30000, function() { if (!cap) start(); });
		});
		if (p) push(cap.procs, p);
	}
	if (!length(cap.procs)) { cap = null; return; }
	cap.timer = loop.timer(30000, function() {
		if (!cap) return;
		if (mode() != 'always' && !adstats.enabled() && time() - used > idle()) { stop(); return; }
		if (read()) { stop(); start(); return; }
		if (cap) cap.timer.set(30000);
	});
}

// what came since the last reading, read now (the "Ads" page: its counts up to the moment)
export function poll() { if (cap && read()) { stop(); start(); } };

// the page is looked at: the capture runs (or starts), what came is read
export function touch() {
	used = time();
	start();
	if (read()) { stop(); start(); }
	return { capturing: !!cap, available: available(), mode: mode() };
};

// at the start of the daemon and after a reload: the reading runs all the time (conn_names 'always'), or stops
export function boot() {
	// (anew: the home networks may have changed; what was read stays)
	if (cap) { read(); stop(); }
	if (mode() == 'always' || adstats.enabled()) start();
};

// reverse records of addresses that have no name, a few at a time in the background (dnsmasq answers them)
function reverse(list) {
	if (rev_busy || !length(list)) return;
	rev_busy = true;
	const f = core.RUN + '/dnsnames-rev.txt';
	const cmd = join('; ', map(slice(list, 0, 16), (ip) => sprintf('echo "@@ %s"; nslookup -timeout=2 %s 127.0.0.1 2>/dev/null', ip, ip)));
	loop.process('/bin/sh', [ '-c', '( ' + cmd + ' ) > ' + f ], {}, function() {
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

// the name a device asked for this address, or null (no reverse records: detour.failed)
export function name_now(ip) { return names[ip]?.name; };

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

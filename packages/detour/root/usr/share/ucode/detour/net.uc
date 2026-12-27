// Detour routing: one table per exit, "ip rule fwmark" per exit, permanent unreachable.
// The tables are registered in /etc/iproute2/rt_tables as detour_<exit>, numbered after the last table in use
// (as pbr does); the rules sit at free priorities from RULE_PRIO_BASE on. Only what is ours is ever removed:
// a rule is ours by the table it looks up, never by its priority.
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { run, shq, marks, pol_mark, exit_mark, RULE_PRIO_BASE, UNREACH_METRIC, M_UNDERLAY, RUN } from 'detour.core';

const RT = '/etc/iproute2/rt_tables';
const PREFIX = 'detour_';
let cache = {};      // detour_<exit> -> table number

// rt_tables: { names: { name: num }, nums: { num: name }, lines: [ ... ] }
function rt_read() {
	const o = { names: {}, nums: {}, lines: split(fs.readfile(RT) ?? '', '\n') };
	for (let l in o.lines) {
		const m = match(trim(l), /^([0-9]+)[ \t]+([^ \t#]+)/);
		if (m) { o.names[m[2]] = int(m[1]); o.nums[m[1]] = m[2]; }
	}
	return o;
}

function rt_write(lines) {
	while (length(lines) && lines[length(lines) - 1] == '') pop(lines);
	fs.mkdir('/etc/iproute2');
	fs.writefile(RT + '.tmp', join('\n', lines) + '\n');
	fs.rename(RT + '.tmp', RT);
}

// rt_tables and the rules are changed by the daemon and by the CLI (install, "detour fw-start", purge): one at a time.
// Without it one process released a table's name while the other added a rule for it: a rule no one took for ours any
// more, left even after an uninstall. Released when the process ends, too. Nested calls take it once.
const LOCK = RUN + '/.rules.lock';
let lock_f = null, lock_n = 0;
function lock() {
	if (lock_n++) return;
	fs.mkdir(RUN);
	lock_f = fs.open(LOCK, 'w');
	lock_f?.lock('x');
	cache = {};        // the other one may have released or renumbered a table
}
function unlock() {
	if (--lock_n) return;
	lock_f?.lock('u');
	lock_f?.close();
	lock_f = null;
}
function locked(fn) {
	lock();
	let r, err = null;
	try { r = fn(); } catch (x) { err = x; }
	unlock();
	if (err) die(err);
	return r;
}

// a table number of "lookup X" (a number or a name from rt_tables)
function tnum(x, rt) { return match(x, /^[0-9]+$/) ? int(x) : (rt.names[x] ?? null); }

// every table some rule, route or rt_tables entry refers to (the next one of ours goes after the last)
function tables_in_use(rt) {
	const used = {};
	for (let n, nm in rt.nums) used[n] = true;
	for (let fam in [ '-4', '-6' ]) {
		for (let l in split(run('ip ' + fam + ' rule show').out, '\n')) {
			const m = match(l, /lookup ([^ ]+)/);
			if (m) { const t = tnum(m[1], rt); if (t != null) used[t] = true; }
		}
		for (let l in split(run('ip ' + fam + ' route show table all').out, '\n')) {
			const m = match(l, / table ([^ ]+)/);
			if (m) { const t = tnum(m[1], rt); if (t != null) used[t] = true; }
		}
	}
	return used;
}

// the table of an exit (an exit object or its name): registered once, then always the same number
export function table_of(ex) {
	const name = PREFIX + (type(ex) == 'object' ? ex.name : ex);
	if (cache[name]) return cache[name];
	return locked(() => {
		const rt = rt_read();
		if (rt.names[name]) return cache[name] = rt.names[name];
		let top = 255;     // after local/main/default (253..255) at least
		for (let n in keys(tables_in_use(rt))) if (int(n) > top && int(n) < 0x7fffffff) top = int(n);
		const num = top + 1;
		push(rt.lines, sprintf('%d\t%s', num, name));
		rt_write(rt.lines);
		return cache[name] = num;
	});
};

// our tables now: { num: exit name }
function our_tables(rt) {
	const o = {};
	for (let nm, n in rt.names) if (substr(nm, 0, length(PREFIX)) == PREFIX) o[n] = substr(nm, length(PREFIX));
	return o;
}

// fail-closed baseline: the table exists and is unreachable even when the exit device is gone
export function ensure_unreachable(ex) {
	return run(sprintf('ip route replace unreachable default metric %d table %d', UNREACH_METRIC, table_of(ex)));
};

export function dev_up(dev) {
	const op = fs.readfile(sprintf('/sys/class/net/%s/operstate', dev));
	const fl = fs.readfile(sprintf('/sys/class/net/%s/flags', dev));
	if (op == null) return false;
	// tun/wireguard report "unknown"; use IFF_UP
	return trim(op) == 'up' || (fl != null && (hex(trim(fl)) & 1) == 1);
};

export function ensure_route(ex) {
	ensure_unreachable(ex);
	if (!dev_up(ex.device)) return false;
	const r = run(sprintf('ip route replace default dev %s table %d', shq(ex.device), table_of(ex)));
	return r.code == 0;
};

export function drop_route(ex) {
	run(sprintf('ip route del default dev %s table %d', shq(ex.device), table_of(ex)));
	ensure_unreachable(ex);
};

// all IPv4 rules: [ { prio, mark, mask, table } ] (table: a number, or null for a name rt_tables does not know)
function rules_now(rt) {
	const out = [];
	for (let l in split(run('ip -4 rule show').out, '\n')) {
		const m = match(l, /^([0-9]+):/);
		if (!m) continue;
		const f = match(l, /fwmark (0x[0-9a-f]+)(\/(0x[0-9a-f]+))?/), t = match(l, /lookup ([^ ]+)/);
		push(out, { prio: int(m[1]), mark: f ? hex(f[1]) : null, mask: (f && f[3]) ? hex(f[3]) : null, table: t ? tnum(t[1], rt) : null });
	}
	return out;
}

// make "ip rule" match the exits exactly: our rules (by their table) that are not wanted go, missing ones are added
// at free priorities; the tables of removed exits are flushed and leave rt_tables
function sync_rules1(cfg) {
	const L = marks();
	const want = {};     // table -> exit mark
	for (let e in cfg.exits) want[table_of(e)] = exit_mark(e.id);
	const rt = rt_read();
	const ours = our_tables(rt);
	const busy = {}, have = {};
	for (let r in rules_now(rt)) {
		// a rule of the versions before named tables: priority 11000+N, table 1000+N, mark N<<16/0xff0000 - all
		// three at once, so no one else's rule matches; it goes with its table
		const n = r.prio - 11000;
		if (n >= 1 && n <= 250 && r.table == 1000 + n && r.mark == (n << 16) && r.mask == 0xff0000 && !ours[r.table]) {
			run(sprintf('ip rule del priority %d lookup %d', r.prio, r.table));
			run(sprintf('ip route flush table %d', r.table));
			continue;
		}
		busy[r.prio] = true;
		if (r.table == null || !ours[r.table]) continue;
		if (want[r.table] == null || r.mark != want[r.table] || r.mask != L.exit || have[r.table])
			run(sprintf('ip rule del priority %d lookup %d', r.prio, r.table));
		else have[r.table] = true;
	}
	let prio = RULE_PRIO_BASE;
	for (let t, mk in want) {
		if (have[t]) continue;
		prio++;
		while (busy[prio]) prio++;
		busy[prio] = true;
		run(sprintf('ip rule add fwmark 0x%x/0x%x lookup %d priority %d', mk, L.exit, int(t), prio));
	}
	// exits that are gone: their table empties and its name is released
	let lines = rt.lines, gone = false;
	for (let n, nm in ours) {
		if (want[n] != null) continue;
		run(sprintf('ip route flush table %d', int(n)));
		lines = filter(lines, (l) => !match(trim(l), regexp('^' + n + '[ \t]+' + PREFIX)));
		delete cache[PREFIX + nm];
		gone = true;
	}
	if (gone) rt_write(lines);
	for (let e in cfg.exits) ensure_unreachable(e);
}
export function sync_rules(cfg) { locked(() => sync_rules1(cfg)); };

// IPv6 to the internet: a default route in the main table (netifd's wan6, usually "default from <prefix>"), not an
// unreachable/prohibit one. Without it the devices have no use for AAAA answers (dns.uc aaaa_filter). lists-update
// asks the same in shell (DISC6)
export function v6_wan() {
	for (let l in split(run('ip -6 route show default table main 2>/dev/null').out, '\n'))
		if (length(l) && !match(l, /^(unreachable|prohibit|blackhole|throw) /)) return true;
	return false;
};

// the AAAA answer for policy domains (dns.uc DISCARD6) must fail at once, also for LAN devices that
// have an IPv6 route through the router
export function discard6(on) {
	run(on ? 'ip -6 route replace unreachable 100::/64 metric 1' : 'ip -6 route del unreachable 100::/64 2>/dev/null');
};

// down (switched off, stopped, removed): our rules and routes go; forget = the table names leave rt_tables too
function remove_all1(forget) {
	const rt = rt_read();
	const ours = our_tables(rt);
	for (let r in rules_now(rt))
		if (r.table != null && ours[r.table]) run(sprintf('ip rule del priority %d lookup %d', r.prio, r.table));
	for (let n in keys(ours)) run(sprintf('ip route flush table %d', int(n)));
	if (forget && length(keys(ours))) {
		rt_write(filter(rt.lines, (l) => !match(trim(l), regexp('^[0-9]+[ \t]+' + PREFIX))));
		cache = {};
	}
	discard6(false);
}
export function remove_all(forget) { locked(() => remove_all1(forget)); };

// the marks of flows that took no policy: never classified (0) and classified as "directly" (the cached decision).
// Flows to the router itself are not classified (0): selections by source or port take only "directly", or a
// device newly under a policy would lose its SSH / LuCI connection to the router.
export function direct_marks(by_dst) {
	const L = marks();
	return by_dst ? [ [ 0, L.both ], [ L.direct, L.both ] ] : [ [ L.direct, L.both ] ];
};

// "1.2.3.0/24" -> [ "1.2.3.0", "255.255.255.0" ]
function net4(d) {
	const m = match(d, /^([0-9.]+)(\/([0-9]+))?$/);
	if (!m) return null;
	const len = (m[3] != null) ? int(m[3]) : 32;
	const v = (len == 0) ? 0 : ((0xffffffff << (32 - len)) & 0xffffffff);
	return [ m[1], sprintf('%d.%d.%d.%d', (v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255) ];
}

// the marks of a policy's flows, whatever exit (or none: on_down 'direct') they are pinned to
export function policy_marks(pid) {
	return [ [ pol_mark(pid), 0xff << marks().shift ] ];
};

// conntrack -D, the number of flows it deleted
function ct_del(args) {
	const m = match(run('conntrack -D ' + args).out, /([0-9]+) flow entries/);
	return m ? int(m[1]) : 0;
}

// IPv6 "2001:db8::/32" -> [ the masked address, the mask ] in the full form conntrack takes (null: not IPv6)
function v6words(a) {
	if (!match(a, /^[0-9a-fA-F:]+$/) || index(a, ':') < 0) return null;
	const h = split(a, '::');
	if (length(h) > 2) return null;
	const head = length(h[0]) ? split(h[0], ':') : [], tail = (length(h) == 2 && length(h[1])) ? split(h[1], ':') : [];
	const fill = 8 - length(head) - length(tail);
	if (fill < 0 || (length(h) == 1 && fill != 0)) return null;
	const w = [];
	for (let x in head) push(w, hex(x));
	for (let i = 0; i < fill; i++) push(w, 0);
	for (let x in tail) push(w, hex(x));
	for (let x in w) if (type(x) != 'int' || x < 0 || x > 0xffff) return null;
	return w;
}
function net6(d) {
	const m = match(d, /^([0-9a-fA-F:]+)(\/([0-9]+))?$/);
	const w = m ? v6words(m[1]) : null;
	if (!w) return null;
	const len = (m[3] != null) ? int(m[3]) : 128;
	if (len > 128) return null;
	const a = [], k = [];
	for (let i = 0; i < 8; i++) {
		const bits = max(0, min(16, len - i * 16));
		const mw = bits ? ((0xffff << (16 - bits)) & 0xffff) : 0;
		push(a, sprintf('%x', w[i] & mw)); push(k, sprintf('%x', mw));
	}
	return [ join(':', a), join(':', k) ];
}

// the router's own IPv6 addresses (full form): flows to the router itself are never cut
function local6() {
	const o = {};
	for (let l in split(run('ip -6 -o addr show').out, '\n')) {
		const m = match(l, / inet6 ([0-9a-fA-F:]+)\//);
		const x = m ? net6(m[1]) : null;
		if (x) o[x[0]] = true;
	}
	return o;
}

// IPv6 flows of the home networks chosen by sel (conntrack -L args), the router's own left out -> flows deleted.
// IPv6 is never tunnelled: a VPN or "Block" policy refuses it (v6block) - for new flows only, the open ones pass
// (established), so what newly comes under such a policy has its open IPv6 flows dropped here
function ct_del6(sel, local) {
	const pairs = {};
	for (let l in split(run('conntrack -L -f ipv6 ' + sel + ' 2>/dev/null').out, '\n')) {
		// the first src= and dst=: the original direction
		const s = match(l, / src=([0-9a-fA-F:]+) /), d = match(l, / dst=([0-9a-fA-F:]+) /);
		const xs = s ? net6(s[1]) : null, xd = d ? net6(d[1]) : null;
		if (xs && xd && !local[xs[0]] && !local[xd[0]]) pairs[xs[0] + ' ' + xd[0]] = true;
	}
	let n = 0;
	for (let k in pairs) {
		const sd = split(k, ' ');
		n += ct_del(sprintf('-f ipv6 -s %s -d %s', sd[0], sd[1]));
	}
	return n;
}

// the IPv6 counterpart of flush_unclassified (a device, a source, a destination, a network, a port newly under a
// policy that refuses IPv6) -> the number of flows deleted
export function flush_unclassified6(dsts, macs, ports, srcs) {
	let n = 0;
	const local = local6();
	for (let d in dsts) { const x = net6(d); if (x) n += ct_del6(sprintf('-d %s --mask-dst %s', x[0], x[1]), local); }
	for (let d in srcs ?? []) { const x = net6(d); if (x) n += ct_del6(sprintf('-s %s --mask-src %s', x[0], x[1]), local); }
	if (length(macs)) {
		const seen = {};
		for (let l in split(run('ip -6 neigh show').out, '\n')) {
			const x = match(l, /^([0-9a-fA-F:]+) .*lladdr ([0-9a-f:]+)/);
			if (x && index(macs, x[2]) >= 0 && !seen[x[1]]) { seen[x[1]] = true; n += ct_del6('-s ' + x[1], local); }
		}
	}
	for (let pp in ports ?? []) {
		const x = match(pp, /^(tcp|udp)\/([0-9]+)$/);
		if (x) n += ct_del6(sprintf('-p %s --dport %s', x[1], x[2]), local);
	}
	return n;
};

// the global IPv6 prefixes of a device ("2001:db8:1::/64")
export function dev_nets6(dev) {
	const out = [];
	for (let l in split(run('ip -6 -o addr show dev ' + shq(dev) + ' scope global 2>/dev/null').out, '\n')) {
		const m = match(l, / inet6 ([0-9a-fA-F:]+)\/([0-9]+)/);
		if (m) push(out, m[1] + '/' + m[2]);
	}
	return out;
};

// Flows pinned by the old rules: direct ones (mk null: ct mark 0 or "decided: directly") towards destinations / from
// devices that have just come under a policy, or a policy's (mk = policy_marks) for what has left it. Unoffloaded,
// their next packet is classified anew and takes the new way; offloaded (fw4 flowtable - BE7000: software for Wi-Fi
// and the engines' tun, PPE for wired ports) they keep the old way and never meet our rules again. Deleting the
// entry gives both cases the same outcome. -> the number of flows deleted
export function flush_unclassified(dsts, macs, ports, srcs, mk) {
	let n = 0;
	const del = (args, by_dst) => { for (let x in mk ?? direct_marks(by_dst)) n += ct_del(sprintf('-m 0x%x/0x%x %s', x[0], x[1], args)); };
	for (let d in dsts) { const x = net4(d); if (x) del(sprintf('-d %s --mask-dst %s', x[0], x[1]), true); }
	for (let d in srcs ?? []) { const x = net4(d); if (x) del(sprintf('-s %s --mask-src %s', x[0], x[1])); }
	if (length(macs)) {
		const neigh = run('ip -4 neigh show').out;
		for (let l in split(neigh, '\n')) {
			const x = match(l, /^([0-9.]+) .*lladdr ([0-9a-f:]+)/);
			if (x && index(macs, x[2]) >= 0) del('-s ' + x[1]);
		}
	}
	for (let pp in ports ?? []) {
		const x = match(pp, /^(tcp|udp)\/([0-9]+)$/);   // "tcp/443"; ranges are left to expire
		if (x) del(sprintf('-p %s --dport %s', x[1], x[2]));
	}
	return n;
};

// the IPv4 subnets of a device ("192.168.1.0/24"): a whole network newly under a policy has its direct flows
// reset by these sources
export function dev_nets4(dev) {
	const out = [];
	for (let l in split(run('ip -4 -o addr show dev ' + shq(dev) + ' 2>/dev/null').out, '\n')) {
		const m = match(l, / inet ([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)\/([0-9]+)/);
		if (!m) continue;
		const len = int(m[5]);
		const a = (int(m[1]) << 24) | (int(m[2]) << 16) | (int(m[3]) << 8) | int(m[4]);
		const v = a & ((len == 0) ? 0 : ((0xffffffff << (32 - len)) & 0xffffffff));
		push(out, sprintf('%d.%d.%d.%d/%d', (v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255, len));
	}
	return out;
};

// the IPv4 subnets of the home networks (the lan_ifs set): only their flows are reset, never the router's own
// (the engines' connections to their servers, SSH, ...)
export function lan_nets4() {
	const out = [];
	let j = null;
	try { j = json(run('nft -j list set inet detour lan_ifs').out); } catch (e) { }
	for (let o in j?.nftables ?? [])
		for (let d in o.set?.elem ?? []) if (type(d) == 'string') for (let s in dev_nets4(d)) push(out, s);
	return out;
};

// the direct flows of the home networks (the lists changed: what goes directly now may be theirs) -> flows deleted.
// By destination, the router's own addresses left out: flows to it pinned "directly" before it stopped classifying
// them (an upgrade from an older version) must not be cut either.
export function flush_direct_lan() {
	const L = marks(), local = {};
	for (let l in split(run('ip -4 -o addr show').out, '\n')) { const m = match(l, / inet ([0-9.]+)\//); if (m) local[m[1]] = true; }
	let n = 0;
	for (let s in lan_nets4()) {
		const x = net4(s);
		if (!x) continue;
		const sel = sprintf('-m 0x%x/0x%x -s %s --mask-src %s', L.direct, L.both, x[0], x[1]);
		const dsts = {};
		for (let l in split(run('conntrack -L -f ipv4 ' + sel).out, '\n')) {
			const m = match(l, / dst=([0-9.]+) /);   // the first dst=: the original direction
			if (m && !local[m[1]]) dsts[m[1]] = true;
		}
		for (let d in dsts) n += ct_del(sel + ' -d ' + d);
	}
	return n;
};

// a policy's flows (it is gone, switched off, a list left it) -> flows deleted
export function flush_policy_all(pid) {
	let n = 0;
	for (let x in policy_marks(pid)) n += ct_del(sprintf('-m 0x%x/0x%x', x[0], x[1]));
	return n;
};

export function flush_conntrack_exit(eid) {
	return run(sprintf('conntrack -D -m 0x%x/0x%x', exit_mark(eid), marks().exit));
};

// the flows of a policy through one exit (eid 0: those it opened directly while its exits were down)
export function flush_conntrack_policy(pid, eid) {
	return run(sprintf('conntrack -D -m 0x%x/0x%x', pol_mark(pid) | exit_mark(eid ?? 0), marks().both));
};

// probe an exit: ICMP through its device, or an HTTP(S) URL bound to the device
export function probe_cmd(ex, timeout) {
	const t = ex.probe;
	if (!t) return null;
	// run through sh to silence the output (it would go to the daemon's log via procd)
	if (match(t, /^https?:\/\//))
		return [ '/bin/sh', '-c', sprintf('curl -sf -o /dev/null -m %d --interface %s %s >/dev/null 2>&1', timeout ?? 8, shq(ex.device), shq(t)) ];
	return [ '/bin/sh', '-c', sprintf('ping -q -c 1 -W 2 -I %s %s >/dev/null 2>&1', shq(ex.device), shq(t)) ];
};

// WireGuard / AmneziaWG exits whose server is reached through another exit (detour.<exit>.via): the tunnel's own
// packets carry that exit's mark next to the underlay bit, so its "ip rule" takes them into its table (and the
// kill-switch lets them out of its device only); without via the underlay bit alone - the provider's line. Set on
// the running device (no bounce of the tunnel) and kept in network UCI for the next start; a mark layout change
// (main.fw_mask) or a WARP exit rewritten by its pool is put right at the next load. -> names changed
export function kernel_via(cfg) {
	const c = cursor(), out = [];
	let dirty = false;
	for (let e in cfg.exits) {
		const proto = c.get('network', e.iface, 'proto');
		if (proto != 'wireguard' && proto != 'amneziawg') continue;
		const v = e.via ? cfg.by_name[e.via] : null;
		const want = M_UNDERLAY | (v ? exit_mark(v.id) : 0);
		const tool = (proto == 'amneziawg') ? 'awg' : 'wg';
		const cur = trim(run(sprintf('%s show %s fwmark 2>/dev/null', tool, shq(e.device))).out);
		const now = match(cur, /^0x[0-9a-f]+$/) ? int(substr(cur, 2), 16) : (cur == 'off' ? 0 : null);
		if (now != null && now != want) {
			run(sprintf('%s set %s fwmark 0x%x', tool, shq(e.device), want));
			push(out, e.name);
		}
		const u = c.get('network', e.iface, 'fwmark');
		if (!u || int(replace(u, /^0x/, ''), 16) != want) { c.set('network', e.iface, 'fwmark', sprintf('0x%x', want)); dirty = true; }
	}
	if (dirty) c.commit('network');
	return out;
};

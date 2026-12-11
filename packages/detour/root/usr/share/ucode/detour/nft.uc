// Detour nftables: renders the "inet detour" table from the config model.
// Own table, NOT part of fw4 (survives fw4 reload). Rules are reloaded in place (flush chain);
// sets filled by dnsmasq (dom4_pN/dom6_pN) are never flushed or recreated.
'use strict';

import * as fs from 'fs';
import { hex, run, log, M_SKIP, CT_SENT, CT_GOT, RUN, PRIVATE4, PRIVATE6, pol_mark as core_pol_mark, uid_of } from 'detour.core';

const T = 'inet detour';

function elems(list, quote) {
	let out = [];
	for (let x in list) push(out, quote ? sprintf('"%s"', x) : x);
	return join(', ', out);
}


// a policy that reaches pol2exit: its element jumps to its own chain "pol<id>", and that chain says where the
// traffic goes (an exit, podirect, blockrej, drop). Switching rewrites the chain - a rule change, which nft does in
// milliseconds; changing a map element makes nft read every set of the table first (with big lists: seconds per
// switch, and the daemon stands still meanwhile)
function pol_chained(p) { return p.enabled && !p.direct; }

// names of sets/chains/maps this config needs
function wanted(cfg) {
	const sets = { lan_ifs: 1, bypass4: 1, bypass6: 1, exit_devs: 1, doh4: 1, doh6: 1, ttsrv4: 1 };
	const chains = { classify: 1, prerouting: 1, output: 1, killswitch: 1, v6block: 1, dnsredir: 1, dotblock: 1, blockrej: 1, podirect: 1, ctflags: 1, ctflags_out: 1 };
	for (let p in cfg.policies) {
		for (let k in [ 'dev', 'dst4', 'dst6', 'dom4', 'dom6', 'src4', 'src6', 'ifs' ]) sets[sprintf('%s_p%d', k, p.id)] = 1;
		for (let k in [ 'l4', 'l6', 'lv4', 'lv6' ]) chains[sprintf('%s_p%d', k, p.id)] = 1;
	}
	for (let e in cfg.exits) {
		chains[sprintf('exit%d', e.id)] = 1;
		chains[sprintf('ks%d', e.id)] = 1;
	}
	for (let p in cfg.policies) if (pol_chained(p)) chains[sprintf('pol%d', p.id)] = 1;
	return { sets, chains };
}

// objects present in the kernel table that the config no longer has
export function stale(cfg) {
	// a dump is interrupted when the table changes meanwhile (dnsmasq fills the domain sets all the time):
	// nft fails, and a failed listing must not mean "nothing to remove" - a removed exit's chains stayed
	let j = null;
	for (let i = 0; i < 4 && j == null; i++) {
		// -t: names only, no set elements - the big lists would be listed whole on every reload for nothing
		const r = run("nft -j -t list table inet detour");
		if (r.code == 0) { try { j = json(r.out); } catch (e) { j = null; } }
		else if (index(r.out, 'No such file') >= 0) return { sets: [], chains: [] };   // no table yet
		if (j == null) system('sleep 0.2 2>/dev/null || sleep 1');   // a busybox without fractions (Beam WRT): 1 s
	}
	if (j == null) { log('nft: could not list the table - stale objects stay until the next reload'); return { sets: [], chains: [] }; }
	const w = wanted(cfg);
	const pids = {};
	for (let p in cfg.policies) pids['' + p.id] = 1;
	const out = { sets: [], chains: [], maps: [] };
	for (let o in j?.nftables ?? []) {
		// the list sets lst4_p<id>_<prefix length> are made by lists-update: kept while their policy is
		const ls = o.set ? match(o.set.name, /^lst[46]_p([0-9]+)_[0-9]+$/) : null;
		if (ls && pids[ls[1]]) continue;
		if (o.set && !w.sets[o.set.name]) push(out.sets, o.set.name);
		if (o.chain && !w.chains[o.chain.name]) push(out.chains, o.chain.name);
	}
	return out;
};

// active: { <policy id>: <exit id> }; opts: { skip_uid: <num|null>, stale: {sets,chains} }
export function render(cfg, active, opts) {
	opts ??= {};
	const L = [];
	const add = (s) => push(L, s);
	const to = cfg.main.dom_timeout;
	// the fwmark layout (main.fw_mask): policy byte, exit byte, the "decided: directly" value
	const K = cfg.main.marks;
	const pol_mark = (id) => id << K.shift, exit_mark = (id) => id << (K.shift + 8);

	// 1. declarations (add semantics: existing objects are kept, with their elements)
	add('table inet detour {');
	add('\tset lan_ifs { type ifname; }');
	add('\tset exit_devs { type ifname; }');
	add('\tset doh4 { type ipv4_addr; }');
	add('\tset doh6 { type ipv6_addr; }');
	add('\tset ttsrv4 { type ipv4_addr . inet_service; }');
	add(sprintf('\tset bypass4 { type ipv4_addr; flags interval; elements = { %s }; }', join(', ', PRIVATE4)));
	add(sprintf('\tset bypass6 { type ipv6_addr; flags interval; elements = { %s }; }', join(', ', PRIVATE6)));
	for (let p in cfg.policies) {
		// big downloaded address lists (lists-update): a hash set per prefix length, lst4_p<id>_<len>, looked up with
		// the address masked to that length - in chain l4_p<id> (l6_p<id>), which lists-update writes and a rules
		// reload leaves alone. Not one interval set: changing any element of a set makes nft read the elements of
		// every interval set first, and dnsmasq adds the addresses of the domain lists one by one - with big lists
		// it waited seconds for each and the router's DNS stopped answering. A match goes to lv4_p<id> (lv6_p<id>):
		// what the policy does with it, written here
		add(sprintf('\tchain l4_p%d { }', p.id));
		add(sprintf('\tchain l6_p%d { }', p.id));
		add(sprintf('\tchain lv4_p%d { }', p.id));
		add(sprintf('\tchain lv6_p%d { }', p.id));
		add(sprintf('\tset dev_p%d { type ether_addr; }', p.id));
		add(sprintf('\tset src4_p%d { type ipv4_addr; flags interval; auto-merge; }', p.id));
		add(sprintf('\tset src6_p%d { type ipv6_addr; flags interval; auto-merge; }', p.id));
		add(sprintf('\tset ifs_p%d { type ifname; }', p.id));
		add(sprintf('\tset dst4_p%d { type ipv4_addr; flags interval; auto-merge; }', p.id));
		add(sprintf('\tset dst6_p%d { type ipv6_addr; flags interval; auto-merge; }', p.id));
		add(sprintf('\tset dom4_p%d { type ipv4_addr; flags timeout; timeout %s; }', p.id, to));
		add(sprintf('\tset dom6_p%d { type ipv6_addr; flags timeout; timeout %s; }', p.id, to));
	}
	add('\tmap pol2exit { type mark : verdict; }');
	for (let e in cfg.exits) {
		add(sprintf('\tchain exit%d { }', e.id));
		add(sprintf('\tchain ks%d { }', e.id));
	}
	for (let p in cfg.policies) if (pol_chained(p)) add(sprintf('\tchain pol%d { }', p.id));
	add('\tchain classify { }');
	add('\tchain blockrej { }');
	add('\tchain podirect { }');
	add('\tchain prerouting { type filter hook prerouting priority mangle - 5; policy accept; }');
	add('\tchain output { type route hook output priority mangle - 5; policy accept; }');
	add('\tchain killswitch { type filter hook postrouting priority srcnat - 10; policy accept; }');
	add('\tchain v6block { type filter hook forward priority filter - 10; policy accept; }');
	add('\tchain dnsredir { type nat hook prerouting priority dstnat - 5; policy accept; }');
	add('\tchain dotblock { type filter hook forward priority filter - 11; policy accept; }');
	add('\tchain ctflags { type filter hook prerouting priority mangle - 6; policy accept; }');
	add('\tchain ctflags_out { type filter hook output priority mangle - 6; policy accept; }');
	add('}');

	// 2. flush rules and static data (dom* sets are left alone)
	const chains = [ 'classify', 'prerouting', 'output', 'killswitch', 'v6block', 'dnsredir', 'dotblock', 'blockrej', 'podirect', 'ctflags', 'ctflags_out' ];
	for (let e in cfg.exits) { push(chains, sprintf('exit%d', e.id)); push(chains, sprintf('ks%d', e.id)); }
	for (let p in cfg.policies) if (pol_chained(p)) push(chains, sprintf('pol%d', p.id));
	for (let p in cfg.policies) { push(chains, sprintf('lv4_p%d', p.id)); push(chains, sprintf('lv6_p%d', p.id)); }
	for (let ch in chains) add(sprintf('flush chain %s %s', T, ch));
	add(sprintf('flush map %s pol2exit', T));
	for (let s in [ 'lan_ifs', 'exit_devs', 'doh4', 'doh6' ]) add(sprintf('flush set %s %s', T, s));
	for (let p in cfg.policies)
		for (let k in [ 'dev', 'dst4', 'dst6', 'src4', 'src6', 'ifs' ]) add(sprintf('flush set %s %s_p%d', T, k, p.id));

	// 3. remove what the config no longer has (rules referencing them were flushed above)
	for (let ch in opts.stale?.chains ?? []) { add(sprintf('flush chain %s %s', T, ch)); }
	for (let ch in opts.stale?.chains ?? []) add(sprintf('delete chain %s %s', T, ch));
	for (let s in opts.stale?.sets ?? []) add(sprintf('delete set %s %s', T, s));

	// 4. static elements
	// the home networks: main.lan_dev and the networks policies name (a guest network is "home" for its policy)
	const lan = [ ...cfg.main.lan ];
	for (let p in cfg.policies) if (p.enabled) for (let d in p.ifdevs ?? []) if (index(lan, d) < 0) push(lan, d);
	if (length(lan)) add(sprintf('add element %s lan_ifs { %s }', T, elems(lan, true)));
	if (length(cfg.exits)) {
		let devs = [];
		for (let e in cfg.exits) if (index(devs, e.device) < 0) push(devs, e.device);
		add(sprintf('add element %s exit_devs { %s }', T, elems(devs, true)));
	}
	for (let p in cfg.policies) {
		if (!p.enabled) continue;
		if (length(p.devices)) add(sprintf('add element %s dev_p%d { %s }', T, p.id, elems(p.devices)));
		if (length(p.dst4)) add(sprintf('add element %s dst4_p%d { %s }', T, p.id, elems(p.dst4)));
		if (length(p.dst6)) add(sprintf('add element %s dst6_p%d { %s }', T, p.id, elems(p.dst6)));
		if (length(p.src4)) add(sprintf('add element %s src4_p%d { %s }', T, p.id, elems(p.src4)));
		if (length(p.src6)) add(sprintf('add element %s src6_p%d { %s }', T, p.id, elems(p.src6)));
		if (length(p.ifdevs)) add(sprintf('add element %s ifs_p%d { %s }', T, p.id, elems(p.ifdevs, true)));
	}

	// the verdict of a match in a policy's address lists (l4_p<id> / l6_p<id> go here): IPv4 - the policy's mark
	// ("Directly": the "directly" value, classify takes it off); IPv6 - refused, "Directly" lets it go (the end
	// of v6block: the rules of the policies below it never see it)
	for (let p in cfg.policies) {
		add(sprintf('add rule %s lv4_p%d meta mark set meta mark & %s | %s', T, p.id, hex(~K.pol & 0xffffffff), hex(p.direct ? K.direct : pol_mark(p.id))));
		add(sprintf('add rule %s lv6_p%d %s', T, p.id, p.direct ? 'accept' : 'counter reject'));
	}

	// 5. exit chains: set the exit id, keep everything else
	for (let e in cfg.exits)
		add(sprintf('add rule %s exit%d meta mark set meta mark & %s | %s', T, e.id, hex(~K.exit & 0xffffffff), hex(exit_mark(e.id))));

	// 6. policy -> its chain -> exit (a switch rewrites the policy's chain, the map stays)
	for (let p in cfg.policies) {
		if (!pol_chained(p)) continue;   // "Directly": no mark, never reaches pol2exit
		const eid = active?.[p.id];
		add(sprintf('add element %s pol2exit { %s : jump pol%d }', T, hex(pol_mark(p.id)), p.id));
		// "Block": refused at once, so apps do not wait for a timeout
		if (p.block) add(sprintf('add rule %s pol%d jump blockrej', T, p.id));
		// no exit at all (its last one was removed): what the policy covers is blocked, never sent directly
		else if (!length(p.exits)) add(sprintf('add rule %s pol%d drop', T, p.id));
		else if (eid) add(sprintf('add rule %s pol%d jump exit%d', T, p.id, eid));
	}

	// the "Block" target: TCP gets a reset, the rest "administratively prohibited"
	add(sprintf('add rule %s blockrej counter meta l4proto tcp reject with tcp reset', T));
	add(sprintf('add rule %s blockrej reject with icmpx type admin-prohibited', T));
	// on_down 'direct' (set_policy_direct): the flow is pinned with the policy mark alone (no exit), so it stays
	// direct while it lasts and the daemon can drop exactly these flows when an exit is back
	add(sprintf('add rule %s podirect ct mark set meta mark & %s accept', T, hex(K.both)));

	// 7. classify: first match wins, policies in config order
	add(sprintf('add rule %s classify ip daddr @bypass4 return', T));
	const setp = (id) => sprintf('meta mark set meta mark & %s | %s return', hex(~K.pol & 0xffffffff), hex(pol_mark(id)));
	for (let p in cfg.policies) {
		if (!p.enabled) continue;
		// "Directly": what matches leaves unmarked - the policies below it never see it
		const v = p.direct ? sprintf('return comment "%s: directly"', p.name) : setp(p.id);
		add(sprintf('add rule %s classify ether saddr @dev_p%d %s', T, p.id, v));
		// by the source: only what came in from a home network (the router's own answers carry its LAN address)
		add(sprintf('add rule %s classify iifname @ifs_p%d %s', T, p.id, v));
		add(sprintf('add rule %s classify iifname @lan_ifs ip saddr @src4_p%d %s', T, p.id, v));
		add(sprintf('add rule %s classify ip daddr @dst4_p%d %s', T, p.id, v));
		add(sprintf('add rule %s classify ip daddr @dom4_p%d %s', T, p.id, v));
		// the address lists: l4_p<id> marks a match (lv4_p<id>); the mark is read back here. "Directly" marks with
		// the "directly" value, which is taken off again: it leaves unmarked, as before
		add(sprintf('add rule %s classify jump l4_p%d', T, p.id));
		if (p.direct)
			add(sprintf('add rule %s classify meta mark & %s == %s meta mark set meta mark & %s return comment "%s: directly"', T, hex(K.pol), hex(K.direct), hex(~K.pol & 0xffffffff), p.name));
		else
			add(sprintf('add rule %s classify meta mark & %s == %s return', T, hex(K.pol), hex(pol_mark(p.id))));
		for (let pr in [ 'tcp', 'udp' ])
			if (length(p.ports?.[pr]))
				add(sprintf('add rule %s classify meta l4proto %s th dport { %s } %s', T, pr, join(', ', p.ports[pr]), v));
	}

	// 8. LAN ingress: a flow is classified once - its first packet; the decision lives in the ct mark (policy +
	// exit, or "directly"), every later packet only reads it back. (Two run-time values cannot be combined in one
	// nft expression on older kernels: the policy+exit mark replaces the ct mark as before; "directly", a constant,
	// keeps the other bits.)
	const keep = hex(~K.both & 0xffffffff);
	add(sprintf('add rule %s prerouting iifname != @lan_ifs return', T));
	add(sprintf('add rule %s prerouting ct mark & %s == %s return comment "decided: directly"', T, hex(K.both), hex(K.direct)));
	add(sprintf('add rule %s prerouting ct mark & %s != 0 meta mark set ct mark & %s return', T, hex(K.both), hex(K.both)));
	// answers of LAN devices to connections that came from outside (port forwards) are not new flows: they
	// go back the way the connection came, whatever policy the device is under - except "Block" by the device,
	// network or source: no internet at all, a port opened to it included (the router's own connections to it stay)
	for (let p in cfg.policies) {
		if (!p.enabled || !p.block) continue;
		add(sprintf('add rule %s prerouting ct direction reply fib daddr type != local ether saddr @dev_p%d jump blockrej comment "%s: answers too"', T, p.id, p.name));
		add(sprintf('add rule %s prerouting ct direction reply fib daddr type != local iifname @ifs_p%d jump blockrej', T, p.id));
		add(sprintf('add rule %s prerouting ct direction reply fib daddr type != local ip saddr @src4_p%d jump blockrej', T, p.id));
	}
	add(sprintf('add rule %s prerouting ct direction reply return', T));
	// to the router itself (DNS, LuCI, SSH): never routed through an exit, so not classified and not pinned - the
	// resets of direct flows (rules or lists changed) must not cut the owner's own connections to the router
	add(sprintf('add rule %s prerouting fib daddr type local return comment "to the router itself"', T));
	add(sprintf('add rule %s prerouting meta nfproto ipv4 jump classify', T));
	add(sprintf('add rule %s prerouting meta mark & %s != 0 meta mark & %s vmap @pol2exit', T, hex(K.pol), hex(K.pol)));
	add(sprintf('add rule %s prerouting meta mark & %s != 0 ct mark set meta mark & %s', T, hex(K.both), hex(K.both)));
	// no policy took it (or a "Directly" one did): remembered, so the rest of the flow skips classify
	add(sprintf('add rule %s prerouting meta nfproto ipv4 meta mark & %s == 0 ct mark set ct mark & %s | %s', T, hex(K.both), keep, hex(K.direct)));

	// 8a. "Connections → Failed" (failed.uc): did the device send a request (a packet of 200 bytes and more: a TLS
	// ClientHello, an HTTP request) and did data come back (more than the headers of an ACK: 120 bytes) - kept in the
	// ct mark by the packets, which the byte counters cannot tell: nlbwmon zeroes them every 30 s. The answers come
	// in from outside (prerouting) or from the router itself (output: a local proxy's side of the connection)
	const got = sprintf('meta l4proto tcp ct direction reply ct mark & %s == 0 meta length > 120 ct mark set ct mark | %s', hex(CT_GOT), hex(CT_GOT));
	add(sprintf('add rule %s ctflags meta l4proto tcp ct direction original ct mark & %s == 0 meta length > 200 ct mark set ct mark | %s', T, hex(CT_SENT), hex(CT_SENT)));
	add(sprintf('add rule %s ctflags %s', T, got));
	add(sprintf('add rule %s ctflags_out %s', T, got));

	// 9. router's own traffic (type route: routing is redone after the mark change)
	add(sprintf('add rule %s output meta mark & %s != 0 return comment "underlay 0x10000000 + nfqws 0x40000000"', T, hex(M_SKIP)));
	// answers to connections that came from outside (a service of the router, the tunnel of a VPN server on it) go
	// back the way they came: never classified. A VPN server's kernel module sends a client's tunnel packets for the
	// socket of what it carries - the local proxy's (user dtsocks) went into the proxy's policy and its exit, and a
	// client from the internet got no answer from the proxy
	add(sprintf('add rule %s output ct direction reply return comment "answers to connections from outside"', T));
	// a flow of an exempt user stays direct to its end: the packets the kernel sends for it without a socket (the
	// last ACK of TIME_WAIT, a RST) have no uid and would be classified - and then dropped by the kill-switch
	add(sprintf('add rule %s output ct mark & %s == %s return comment "decided: directly"', T, hex(K.both), hex(K.direct)));
	for (let u in opts.skip_uid ?? [])
		add(sprintf('add rule %s output meta skuid %d ct mark set ct mark & %s | %s return comment "always direct (DNS fallback, notifications, bypass_user)"', T, u, keep, hex(K.direct)));
	// the local SOCKS5 proxy (socks.uc, user dtsocks): its connections are the router's own. Local and private
	// destinations (dnsmasq, the home network) as they are; no IPv6 past the router (the policies and the
	// kill-switch are IPv4). By the policies: on to classify as any traffic of the router. All through one policy:
	// its mark and its exit at once (pol2exit), as a device of that policy - a "Directly" one: unmarked
	const su = cfg.socks?.enabled ? uid_of('dtsocks') : null;
	if (su != null) {
		add(sprintf('add rule %s output meta skuid %d meta nfproto ipv6 ip6 daddr != @bypass6 counter reject comment "socks: no IPv6"', T, su));
		add(sprintf('add rule %s output meta skuid %d meta nfproto ipv4 ip daddr @bypass4 return', T, su));
		add(sprintf('add rule %s output meta skuid %d fib daddr type local return', T, su));
		if (cfg.socks.pid && cfg.socks.direct)
			add(sprintf('add rule %s output meta skuid %d return comment "socks: directly"', T, su));
		else if (cfg.socks.pid) {
			add(sprintf('add rule %s output meta skuid %d meta nfproto ipv4 meta mark set meta mark & %s | %s', T, su, hex(~K.pol & 0xffffffff), hex(pol_mark(cfg.socks.pid))));
			add(sprintf('add rule %s output meta skuid %d meta mark & %s != 0 meta mark & %s vmap @pol2exit', T, su, hex(K.pol), hex(K.pol)));
			add(sprintf('add rule %s output meta skuid %d return comment "socks: through %s"', T, su, cfg.socks.policy));
		}
	}
	// TrustTunnel clients (no socket mark of their own): their connections to their servers go the way the client
	// bound them (the WAN, or the exit it rides), never by the policies - a server address that is also in a policy
	// went into that policy's exit and its kill-switch dropped it (the client bound to the WAN). ttsrv4: tt_sync()
	add(sprintf('add rule %s output meta skuid 0 ip daddr . th dport @ttsrv4 ct mark set ct mark & %s | %s return comment "TrustTunnel clients to their servers"', T, keep, hex(K.direct)));
	// sockets bound to an exit device (health probes, notifications via a tunnel) already chose their path
	add(sprintf('add rule %s output oifname @exit_devs return comment "bound to an exit device"', T));
	add(sprintf('add rule %s output meta mark & %s != 0 return', T, hex(K.both)));
	add(sprintf('add rule %s output meta nfproto ipv4 jump classify', T));
	add(sprintf('add rule %s output meta mark & %s != 0 meta mark & %s vmap @pol2exit', T, hex(K.pol), hex(K.pol)));

	// 10. kill-switch in POSTROUTING (in OUTPUT oifname is the pre-reroute device)
	for (let e in cfg.exits)
		add(sprintf('add rule %s ks%d oifname != "%s" counter drop comment "leak blocked (%s)"', T, e.id, e.device, e.name));
	add(sprintf('add rule %s killswitch meta mark & %s == 0 return', T, hex(K.exit)));
	if (length(cfg.exits)) {
		let vm = [];
		for (let e in cfg.exits) push(vm, sprintf('%s : goto ks%d', hex(exit_mark(e.id)), e.id));
		add(sprintf('add rule %s killswitch meta mark & %s vmap { %s }', T, hex(K.exit), join(', ', vm)));
	}
	add(sprintf('add rule %s killswitch counter drop comment "unknown exit id"', T));

	// 11. IPv6 (first version: no tunnelling) - reject v6 from devices / to addresses under a policy
	// "full tunnel" refuses all IPv6 where the policy taking all IPv4 stands: a "Directly" policy above it keeps
	// its IPv6 (its returns come first); set by hand with no such policy, at the end, after every policy
	let full = cfg.main.ipv6_block;
	const full_rule = sprintf('add rule %s v6block iifname @lan_ifs meta nfproto ipv6 counter reject comment "full tunnel: no IPv6 past it"', T);
	// "Block" by the device, network or source: nothing of it passes, the answers to connections from outside (a
	// port opened to it) neither - before the open flows return below, so a device just put under it is cut at once
	for (let p in cfg.policies) {
		if (!p.enabled || !p.block) continue;
		add(sprintf('add rule %s v6block iifname @lan_ifs meta nfproto ipv6 ct direction reply ether saddr @dev_p%d counter reject comment "%s: answers too"', T, p.id, p.name));
		add(sprintf('add rule %s v6block iifname @ifs_p%d meta nfproto ipv6 ct direction reply counter reject', T, p.id));
		add(sprintf('add rule %s v6block iifname @lan_ifs ct direction reply ip6 saddr @src6_p%d counter reject', T, p.id));
	}
	// a flow that got through when it began stays (only new ones are refused; the daemon drops the open flows of what
	// newly comes under a policy: net.flush_unclassified6); local and private ones are never refused
	add(sprintf('add rule %s v6block ct state established,related return', T));
	add(sprintf('add rule %s v6block ip6 daddr @bypass6 return', T));
	for (let p in cfg.policies) {
		if (!p.enabled) continue;
		if (full && !p.direct && length(filter(p.dst4, (a) => match(a, /\/0$/)))) { add(full_rule); full = false; }
		// the policy refuses all IPv6 from its place in the order (main.ipv6_block for one policy)
		if (p.ipv6_block) add(sprintf('add rule %s v6block iifname @lan_ifs meta nfproto ipv6 counter reject comment "%s: no IPv6"', T, p.name));
		// "Directly" is not tunnelled: its IPv6 goes as it is, and a policy below it must not refuse it (the same
		// order as classify)
		if (p.direct) {
			add(sprintf('add rule %s v6block iifname @lan_ifs meta nfproto ipv6 ether saddr @dev_p%d return', T, p.id));
			add(sprintf('add rule %s v6block iifname @ifs_p%d meta nfproto ipv6 return', T, p.id));
			add(sprintf('add rule %s v6block iifname @lan_ifs ip6 saddr @src6_p%d return', T, p.id));
			add(sprintf('add rule %s v6block iifname @lan_ifs ip6 daddr @dst6_p%d return', T, p.id));
			add(sprintf('add rule %s v6block iifname @lan_ifs meta nfproto ipv6 jump l6_p%d', T, p.id));
			for (let pr in [ 'tcp', 'udp' ])
				if (length(p.ports?.[pr]))
					add(sprintf('add rule %s v6block iifname @lan_ifs meta nfproto ipv6 meta l4proto %s th dport { %s } return', T, pr, join(', ', p.ports[pr])));
			continue;
		}
		add(sprintf('add rule %s v6block iifname @lan_ifs meta nfproto ipv6 ether saddr @dev_p%d counter reject', T, p.id));
		add(sprintf('add rule %s v6block iifname @ifs_p%d meta nfproto ipv6 counter reject', T, p.id));
		add(sprintf('add rule %s v6block iifname @lan_ifs ip6 saddr @src6_p%d counter reject', T, p.id));
		add(sprintf('add rule %s v6block iifname @lan_ifs ip6 daddr @dst6_p%d counter reject', T, p.id));
		add(sprintf('add rule %s v6block iifname @lan_ifs ip6 daddr @dom6_p%d counter reject', T, p.id));
		add(sprintf('add rule %s v6block iifname @lan_ifs meta nfproto ipv6 jump l6_p%d', T, p.id));
		for (let pr in [ 'tcp', 'udp' ])
			if (length(p.ports?.[pr]))
				add(sprintf('add rule %s v6block iifname @lan_ifs meta nfproto ipv6 meta l4proto %s th dport { %s } counter reject', T, pr, join(', ', p.ports[pr])));
	}
	if (full) add(full_rule);

	// 12. DNS of LAN devices goes to the router (domain policies need it): redirect :53, block DoT/DoQ :853
	// where the intercepted DNS comes from: the home networks and main.dns_ifs (a VPN on the router: tailscale0, zt*)
	const dns_in = [ 'iifname @lan_ifs', ...map(cfg.main.dns_ifs ?? [], (d) => sprintf('iifname "%s"', d)) ];
	if (cfg.main.force_dns) {
		add(sprintf('add rule %s dnsredir fib daddr type local return', T));
		// a DNS server of the home network itself (Pi-hole, AdGuard Home): asked as the device wants
		add(sprintf('add rule %s dnsredir fib daddr oifname @lan_ifs return comment "a DNS server of the home network"', T));
		for (let w in dns_in)
			add(sprintf('add rule %s dnsredir %s meta l4proto { tcp, udp } th dport 53 counter redirect to :53 comment "LAN DNS -> router"', T, w));
	}
	if (cfg.main.force_dns || cfg.main.doh_block) add(sprintf('add rule %s dotblock ct state established,related return', T));
	if (cfg.main.force_dns)
		for (let w in dns_in)
			add(sprintf('add rule %s dotblock %s meta l4proto { tcp, udp } th dport 853 counter reject comment "DoT/DoQ bypasses domain policies"', T, w));
	// DNS over HTTPS of the known public resolvers (doh.txt): refused at once (a TCP reset), the browser falls back to
	// the system's DNS - the router. QUIC (DoH3) too.
	if (cfg.main.doh_block) {
		const doh = opts.doh ?? { v4: [], v6: [] };
		if (length(doh.v4)) add(sprintf('add element %s doh4 { %s }', T, join(', ', doh.v4)));
		if (length(doh.v6)) add(sprintf('add element %s doh6 { %s }', T, join(', ', doh.v6)));
		for (let w in dns_in) {
			add(sprintf('add rule %s dotblock %s ip daddr @doh4 tcp dport 443 counter reject with tcp reset comment "DoH bypasses the router DNS"', T, w));
			add(sprintf('add rule %s dotblock %s ip daddr @doh4 udp dport 443 counter reject', T, w));
			add(sprintf('add rule %s dotblock %s ip6 daddr @doh6 tcp dport 443 counter reject with tcp reset', T, w));
			add(sprintf('add rule %s dotblock %s ip6 daddr @doh6 udp dport 443 counter reject', T, w));
		}
	}
	return join('\n', L) + '\n';
};

export function apply(text) {
	fs.mkdir(RUN);
	const f = RUN + '/ruleset.nft';
	fs.writefile(f, text);
	return run('nft -f ' + f);
};

// switch one policy to another exit: its chain rewritten in one transaction (flush + the new rule)
function set_policy_target(pid, target) {
	const f = RUN + '/switch.nft';
	fs.writefile(f, sprintf('flush chain %s pol%d\nadd rule %s pol%d %s\n', T, pid, T, pid, target));
	return run('nft -f ' + f);
}

export function set_policy_exit(pid, eid) { return set_policy_target(pid, sprintf('jump exit%d', eid)); };

// A policy spread over several exits (balance). The packet's key (balance_key) is hashed into one of 256 buckets, and
// every bucket belongs to one exit - so the shares follow the weights, and a change of the set moves only what it must:
// a bucket's owner is the exit that ranks it highest (rendezvous hashing, an exit of weight w ranks it w times), so
// when an exit fails only its buckets go to the others, and when it comes back it takes exactly those again.
// A connection keeps its exit anyway (its ct mark); the first exit takes what has no key (not IPv4; ICMP for "conn").
// goto, not jump: after a jump the next rule (the fallback) would run too. A fixed seed: without one the kernel picks a
// new one at every rewrite, and everything would move.
export const BUCKETS = 256;
const KEYS = {
	dst: 'ip daddr',                                       // a site always through one exit, whoever opens it
	src: 'ip saddr',                                       // a device always through one exit
	src_dst: 'ip saddr . ip daddr',                        // a site through one exit for a device (the default)
	conn: 'ip saddr . ip daddr . th sport . th dport'      // every connection on its own
};
export function balance_keys() { return keys(KEYS); };

function mul32(a, b) { return ((a * (b & 0xffff)) + (((a * (b >> 16)) & 0xffff) << 16)) & 0xffffffff; }
// FNV-1a of the text, mixed (murmur3's finaliser): a 32-bit number, the same on every router
function hash32(s) {
	let h = 0x811c9dc5;
	for (let i = 0; i < length(s); i++) h = mul32(h ^ ord(s, i), 0x01000193);
	h ^= h >> 16; h = mul32(h, 0x85ebca6b); h ^= h >> 13; h = mul32(h, 0xc2b2ae35); h ^= h >> 16;
	return h;
}
// exits: [ { id, name, weight } ] -> the owner (exit id) of every bucket
export function buckets(exits) {
	const out = [];
	for (let b = 0; b < BUCKETS; b++) {
		let best = -1, who = exits[0]?.id;
		for (let e in exits)
			for (let k = 0; k < (e.weight ?? 1); k++) {
				const s = hash32(sprintf('%d/%s/%d', b, e.name, k));
				if (s > best) { best = s; who = e.id; }
			}
		push(out, who);
	}
	return out;
};

// owners: the exit of every bucket (buckets()); first: the exit for what has no key
export function set_policy_balance(pid, owners, first, key) {
	const ids = uniq(owners);
	if (length(ids) == 1) return set_policy_exit(pid, ids[0]);
	const f = RUN + '/switch.nft';
	fs.writefile(f, sprintf('flush chain %s pol%d\nadd rule %s pol%d meta nfproto ipv4 jhash %s mod %d seed 0x6465746f vmap { %s }\nadd rule %s pol%d jump exit%d\n',
		T, pid, T, pid, KEYS[key] ?? KEYS.src_dst, BUCKETS, join(', ', map(owners, (e, i) => sprintf('%d : goto exit%d', i, e))), T, pid, first));
	return run('nft -f ' + f);
};

// a policy whose exits are all down and which may then go directly (on_down 'direct'): its packets keep their
// policy mark (so they are known as its traffic) but take no exit - the main table, the provider's line.
// podirect pins the flow (ct mark = policy, exit 0); conntrack -D -m <policy mark>/0xffff00 drops these flows
export function set_policy_direct(pid) { return set_policy_target(pid, 'jump podirect'); };

// how many packets the "Block" target refused
export function counter_blocked() {
	const m = match(run(sprintf('nft list chain %s blockrej', T)).out, /packets ([0-9]+)/);
	return m ? int(m[1]) : 0;
};

export function counter_drops(eid) {
	const r = run(sprintf('nft list chain %s ks%d', T, eid));
	const m = match(r.out, /packets ([0-9]+)/);
	return m ? int(m[1]) : 0;
};

export function remove_table() {
	return run('nft delete table inet detour');
};

// --- dnsmasq-filled sets survive reboot: save with the remaining timeout, restore before dnsmasq
export function save_dom(cfg, file) {
	let out = [];
	for (let p in cfg.policies) {
		for (let k in [ 'dom4', 'dom6' ]) {
			const r = run(sprintf('nft list set %s %s_p%d', T, k, p.id));
			if (r.code != 0) continue;
			const re = (k == 'dom4')
				? /([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+) expires ([0-9dhms]+)/g
				: /([0-9a-f:]+:[0-9a-f:]*) expires ([0-9dhms]+)/g;
			let el = [];
			for (let m in match(r.out, re)) push(el, sprintf('%s timeout %s', m[1], m[2]));
			if (length(el)) push(out, sprintf('add element %s %s_p%d { %s }', T, k, p.id, join(', ', el)));
		}
	}
	fs.writefile(file + '.tmp', join('\n', out) + '\n');
	fs.rename(file + '.tmp', file);
	return length(out);
};

export function restore_dom(file) {
	if (!fs.access(file)) return { code: 0, out: 'nothing saved' };
	return run('nft -f ' + file);
};

// The servers of the TrustTunnel exits, from their rendered client configs (engines.uc: names already resolved):
// "a.b.c.d . port" for set ttsrv4. IPv6 servers need nothing: the router's own IPv6 is not classified.
export function tt_servers() {
	const out = {};
	for (let f in fs.glob(RUN + '/engines/*.toml') ?? []) {
		const t = fs.readfile(f) ?? '';
		const m = match(t, /(^|\n)addresses = \[([^\]\n]*)\]/);
		if (!m) continue;
		for (let a in match(m[2], /"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+"/g) ?? []) {
			const x = match(a[0], /"([0-9.]+):([0-9]+)"/);
			if (x) out[x[1] + ' . ' + x[2]] = 1;
		}
	}
	return sort(keys(out));
};
// put set ttsrv4 in line with the configs (after the engines' configs are written; no table yet - nothing to do)
export function tt_sync() {
	const l = tt_servers();
	return run(sprintf("nft -f - <<'EOF' >/dev/null 2>&1\nflush set inet detour ttsrv4\n%sEOF\n",
		length(l) ? 'add element inet detour ttsrv4 { ' + join(', ', l) + ' }\n' : '')).code == 0;
};

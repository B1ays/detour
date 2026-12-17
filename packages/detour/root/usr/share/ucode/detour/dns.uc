// Detour + dnsmasq(-full): domain lists -> nftset into dom4_pN/dom6_pN, AAAA suppression for policy
// domains (first version: no v6 tunnelling), router DNS via a policy with a direct encrypted fallback.
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { run, shq, log, marks, pol_mark, RUN, dnsproxy_bin, set_has } from 'detour.core';
import * as net from 'detour.net';

const CONF = 'detour.conf';
// the router's upstreams while Detour manages its DNS: a servers-file of dnsmasq (re-read on SIGHUP, no restart),
// one in each instance's conf-dir - the service is jailed and sees only that directory. A name starting with a dot:
// conf-dir skips it (it is not a config file)
const SRV = '.detour.servers';
const DOH = '/usr/share/detour/doh.txt';
// written by lists-update while it has the own domains of the policies in its file (detour-list-all-policies.conf)
export const OWN_IN_LISTS = RUN + '/lists/.dns_own';

// conf-dir of every dnsmasq instance (the service is jailed: files must live there)
export function confdirs() {
	const c = cursor();
	const out = [];
	c.foreach('dhcp', 'dnsmasq', function(s) {
		let d = s.confdir ?? sprintf('/tmp/dnsmasq.%s.d', s['.name']);
		d = split(d, ',')[0];
		if (substr(d, 0, 1) == '/') push(out, d);
	});
	return out;
};
export function servers_files() { return map(confdirs(), (d) => d + '/' + SRV); };

// up to n names a chunk, joined by "/" never longer than max characters: dnsmasq 2.92 reads a config line into
// 1024 bytes and takes a longer one for a bad option - then it does not start at all (no DNS for the network)
function chunks(list, n, max) {
	const out = [];
	let cur = [], len = 0;
	for (let x in list) {
		if (length(cur) && (length(cur) >= n || len + 1 + length(x) > (max ?? 900))) { push(out, cur); cur = []; len = 0; }
		len += (length(cur) ? 1 : 0) + length(x);
		push(cur, x);
	}
	if (length(cur)) push(out, cur);
	return out;
}

export const DISCARD6 = '100::';
// what render_conf (and lists-update) wrote: 'filter' or 'discard' - the daemon rewrites both when it no longer holds
export const AAAA_STATE = RUN + '/.aaaa';

// AAAA of the policies' names. With IPv6 to the internet: the discard prefix 100:: (below), its IPv6 would go around
// the tunnel. Without it ('filter'): dnsmasq leaves AAAA out of every answer (filter-AAAA, dnsmasq 2.87+) and the
// policies' names get no 100:: - the devices could not use IPv6 anyway, and a reserved address in an answer is
// refused whole by apps that guard against SSRF ("resolves to disallowed IP '100::'"), the IPv4 one with it.
// filter-AAAA does not touch address= answers: the 100:: lines must go, not just the upstream AAAA.
let filter_ok = null, filter_bin = null;
export function aaaa_filter() {
	// DETOUR_AAAA=filter|discard: fixed (tests/render - its output must not depend on the machine's routes)
	const o = getenv('DETOUR_AAAA');
	if (o == 'filter' || o == 'discard') return o == 'filter';
	// asked again when dnsmasq changed (dnsmasq-full installed from Components while the daemon runs)
	const bin = sprintf('%J', fs.stat('/usr/sbin/dnsmasq')?.mtime);
	if (filter_ok == null || bin != filter_bin) { filter_ok = index(run('dnsmasq --help 2>/dev/null').out, '--filter-AAAA') >= 0; filter_bin = bin; }
	return filter_ok && !net.v6_wan();
};

// the provider's DNS servers (netifd writes them here for the WAN), IPv4 only
export function wan_dns() {
	const out = [];
	for (let l in split(fs.readfile('/tmp/resolv.conf.d/resolv.conf.auto') ?? '', '\n')) {
		const m = match(l, /^nameserver ([0-9.]+)$/);
		if (m && index(out, m[1]) < 0) push(out, m[1]);
	}
	return out;
};

// server names the enabled engines dial ({ host, via_dev }): sing-box "server", Xray vnext/servers
// "address" - of a chained server its hops' too ("_chain": the last one is dialed directly), read straight from the engines' outbound files (this module is on the early-boot path of
// detour-fw and imports no engine code)
export function engine_hosts() {
	const c = cursor(), out = [], seen = {};
	c.foreach('detour', 'engine', function(s) {
		if (s.enabled == '0' || !s.outbound) return;
		let via_dev = null;
		if (s.via) { const x = c.get_all('detour', s.via); if (x?.['.type'] == 'exit') via_dev = x.device ?? x.iface ?? s.via; }
		let o;
		try { o = json(fs.readfile(s.outbound) ?? 'null'); } catch (e) { return; }
		if (type(o?.outbounds) == 'array') o = o.outbounds;
		const all = [];
		for (let x in ((type(o) == 'array') ? o : [ o ])) {
			if (type(x) != 'object') continue;
			push(all, x);
			for (let h in (type(x._chain) == 'array' ? x._chain : [])) if (type(h) == 'object') push(all, h);
		}
		for (let x in all) {
			const hs = [ x.server ];
			for (let v in x.settings?.vnext ?? []) push(hs, v?.address);
			for (let v in x.settings?.servers ?? []) push(hs, v?.address);
			push(hs, x.settings?.address);   // the flat form (Hysteria)
			for (let h in hs) {
				if (type(h) != 'string' || !match(h, /^[A-Za-z0-9.-]+\.[A-Za-z][A-Za-z0-9-]*$/)) continue;   // names, not IPs
				const k = lc(h) + '|' + (via_dev ?? '');
				if (!seen[k]) { seen[k] = true; push(out, { host: lc(h), via_dev }); }
			}
		}
	});
	return out;
};

// DNS of the proxy engines' own servers, around the tunnels: an engine chained to another exit asks
// through that exit (dnsmasq "@device"), the others ask the provider's DNS directly. Without this, with
// the router's DNS through the tunnel, an engine carrying that tunnel needs itself to find its server
// (the BE7000: st_main restarted and stayed down; the subscription's servers were in the same trap).
// Where the direct ones ask depends on the router's DNS mode, so while Detour manages it they are written into the
// servers-file (write_servers: re-read on SIGHUP, it changes with the mode); the conf keeps the chained ones.
// direct: the servers asked for the names dialed directly; chained: the servers of the chained ones - null: through
// the exit before them (an open query inside that tunnel). A name some engine dials directly is asked one way only:
// two servers for one name would have dnsmasq ask both
function engine_server_lines(cfg, direct, chained) {
	const L = [], tun = cfg.main.dns_servers[0] ?? '1.1.1.1', hs = engine_hosts(), dir = {}, seen = {};
	for (let h in hs) if (!h.via_dev) dir[h.host] = true;
	const add = (l) => { if (!seen[l]) { seen[l] = true; push(L, l); } };
	for (let h in hs) {
		if (h.via_dev && dir[h.host]) continue;
		if (h.via_dev && chained == null) add(sprintf('server=/%s/%s@%s', h.host, tun, h.via_dev));
		else for (let s in (h.via_dev ? chained : direct)) add(sprintf('server=/%s/%s', h.host, s));
	}
	return L;
}

// main.dns_plain_fallback off: no open DNS at all - where dnsproxy is missing or silent the names are asked of its port,
// where nothing answers (the lookup fails, and the reason is in the errors) instead of the provider's DNS
function strict(cfg) { return !cfg.main.dns_plain; }
function proxy_addr(cfg) { return sprintf('127.0.0.1#%d', cfg.main.dns_fallback_port); }

// the provider's DNS asked directly (the WAN's, else the bootstrap servers)
function plain_direct(cfg) {
	const wan = wan_dns();
	return length(wan) ? wan : map(cfg.main.dns_bootstrap, (b) => split(b, ':')[0]);
}

// the DoH resolvers of doh.txt: { names, v4, v6 }
export function doh_list() {
	const out = { names: [], v4: [], v6: [] };
	for (let l in split(fs.readfile(DOH) ?? '', '\n')) {
		l = trim(l);
		if (!length(l) || substr(l, 0, 1) == '#') continue;
		if (match(l, /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/)) push(out.v4, l);
		else if (index(l, ':') >= 0 && match(l, /^[0-9a-fA-F:]+$/)) push(out.v6, lc(l));
		else if (match(l, /^[a-z0-9.-]+\.[a-z]+$/)) push(out.names, l);
	}
	return out;
};

// Detour manages the router's upstreams (dns tunnel / encrypted): dnsmasq reads none of the provider's (no-resolv)
// and takes them from our servers-file. In this file of ours, not in /etc/config/dhcp: a sysupgrade that keeps
// the settings but not the package, or a removal, leaves no dnsmasq without upstreams behind.
export function managed(cfg) { return cfg.main.dns == 'tunnel' || cfg.main.dns == 'encrypted'; };

// The own domains' nftset lines when no domain list routes (else lists-update writes them, with the lists').
// dnsmasq takes for a name one nftset entry only, the longest matching suffix: "example.com" in a policy above
// and "api.example.com" in one below put api.example.com's addresses only into the lower policy's set, and
// classify sent it there. So a name gets the sets of every policy that covers it (itself or a parent) - classify
// then decides in the order of the policies; a name whose policies are those of its nearest parent is left out.
function own_set_lines(cfg) {
	const pol = {}, order = {}, own = {};
	let i = 0;
	for (let p in cfg.policies) {
		order[p.id] = i++;
		if (!p.enabled || p.block || !length(p.domains)) continue;
		pol[p.id] = p;
		for (let d in p.domains) {
			own[d] ??= [];
			if (index(own[d], p.id) < 0) push(own[d], p.id);
		}
	}
	const parent = function(d) {
		let s = d;
		while (index(s, '.') >= 0) {
			s = substr(s, index(s, '.') + 1);
			if (own[s]) return s;
		}
		return null;
	};
	// the policies of the name and of every parent of it that is an own domain
	const cover = function(d) {
		const ids = [];
		for (let s = d; s; s = parent(s))
			for (let id in own[s] ?? []) if (index(ids, id) < 0) push(ids, id);
		return sort(ids, (a, b) => order[a] - order[b]);
	};
	const groups = {}, gk = [];
	for (let d in sort(keys(own))) {
		const c = cover(d), up = parent(d);
		if (up && join(',', cover(up)) == join(',', c)) continue;
		const k = join(',', c);
		if (!groups[k]) { groups[k] = []; push(gk, k); }
		push(groups[k], d);
	}
	const out = [];
	for (let k in gk) {
		const sets = [];
		for (let id in split(k, ',')) {
			push(sets, sprintf('4#inet#detour#dom4_p%s', id));
			if (!pol[id].direct) push(sets, sprintf('6#inet#detour#dom6_p%s', id));
		}
		const S = join(',', sets);
		// dnsmasq reads a line of at most 1024 bytes
		let cur = [], len = 0;
		for (let d in groups[k]) {
			if (length(cur) && (length(cur) >= 40 || len + length(d) + 1 + length(S) + 10 > 1000)) {
				push(out, sprintf('nftset=/%s/%s', join('/', cur), S));
				cur = []; len = 0;
			}
			push(cur, d); len += length(d) + 1;
		}
		if (length(cur)) push(out, sprintf('nftset=/%s/%s', join('/', cur), S));
	}
	return out;
}

export function render_conf(cfg, dir) {
	const L = [ '# generated by detour - do not edit' ];
	if (managed(cfg) && dir) push(L, 'no-resolv', sprintf('servers-file=%s/%s', dir, SRV));
	// a zone given to a server of its own is meant to have local addresses: rebind protection lets them through
	if (managed(cfg) && dnsproxy_bin())
		for (let ch in chunks(cfg.main.dns_pinned ?? [], 40)) push(L, sprintf('rebind-domain-ok=/%s/', join('/', ch)));
	// managed: the servers' names in the servers-file (write_servers); not managed: here, the direct ones asking the
	// provider's DNS, the chained ones through the exit before them
	if (!managed(cfg)) push(L, ...engine_server_lines(cfg, plain_direct(cfg), null));
	// the known DoH resolvers: "no such name" - a browser then asks the router (Firefox: no DoH at all)
	if (cfg.main.doh_block)
		for (let ch in chunks(doh_list().names, 40)) push(L, sprintf('address=/%s/', join('/', ch)));
	// a domain list of a policy that routes: lists-update writes the own domains' nftset lines too, together with
	// the lists' (one entry a name with the sets of every policy that covers it - see lists-update); here only
	// their AAAA suppression then
	const own_in_lists = fs.access(OWN_IN_LISTS);
	if (!own_in_lists) push(L, ...own_set_lines(cfg));
	const nov6 = aaaa_filter();
	if (nov6) push(L, 'filter-AAAA');
	for (let p in cfg.policies) {
		if (!p.enabled || !length(p.domains)) continue;
		for (let ch in chunks(p.domains, 40)) {
			const doms = join('/', ch);
			// "Block": no answer at all ("no such name", A and AAAA) - apps give up at once
			if (p.block) { push(L, sprintf('address=/%s/', doms)); continue; }
			// "Directly": no AAAA suppression (not tunnelled); no IPv6 to the internet: filter-AAAA above
			if (p.direct || nov6) continue;
			// AAAA suppressed (A-7), A answers unchanged. Not "::": that is the host itself - the router's
			// own curl (lists, subscriptions, notifications) tried [::]:443, reached uhttpd and failed on its
			// certificate instead of falling back to IPv4. 100:: is the discard prefix (RFC 6666), routed
			// unreachable here (net.discard6), so a v6 attempt fails at once and the client uses IPv4.
			push(L, sprintf('address=/%s/%s', doms, DISCARD6));
		}
	}
	return join('\n', L) + '\n';
};

// returns true when any instance's file changed (caller restarts dnsmasq: conf-dir is not re-read on HUP)
export function write_conf(cfg) {
	let changed = false;
	fs.writefile(AAAA_STATE, aaaa_filter() ? 'filter\n' : 'discard\n');
	for (let d in confdirs()) {
		fs.mkdir(d);
		const text = render_conf(cfg, d);
		if (!managed(cfg)) fs.unlink(d + '/' + SRV);
		const f = d + '/' + CONF;
		if (fs.readfile(f) != text) {
			fs.writefile(f, text);
			changed = true;
		}
	}
	return changed;
};

export function remove_conf() {
	let changed = false;
	for (let d in confdirs()) {
		if (fs.access(d + '/' + CONF)) { fs.unlink(d + '/' + CONF); changed = true; }
		fs.unlink(d + '/' + SRV);
		// the big lists' files (lists-update) name sets of the same table; lists-update --restore writes them again
		for (let f in fs.glob(d + '/detour-list-*.conf') ?? []) { fs.unlink(f); changed = true; }
		// and the "Block" policies' (lists-update): off means nothing of Detour blocks either
		for (let f in fs.glob(d + '/detour-block-*.conf') ?? []) { fs.unlink(f); changed = true; }
	}
	fs.unlink(OWN_IN_LISTS);
	fs.unlink(AAAA_STATE);
	return changed;
};

// Detour up to 0.5.1 wrote no-resolv and its servers-file into /etc/config/dhcp (detour_managed): taken out
// (render_conf has them now). Returns true when it changed (dnsmasq needs a restart).
export function legacy_uci_cleanup() {
	const c = cursor();
	let changed = false;
	c.foreach('dhcp', 'dnsmasq', function(s) {
		const n = s['.name'];
		if (s.detour_managed == '1') {
			c.delete('dhcp', n, 'serversfile');
			c.delete('dhcp', n, 'noresolv');
			c.delete('dhcp', n, 'detour_managed');
			changed = true;
		}
	});
	if (changed) c.commit('dhcp');
	return changed;
};

// mode: 'tunnel' | 'fallback' | 'encrypted' (= the fallback's resolver, permanently); plain: the encrypted servers
// do not answer (detourd) - the provider's DNS meanwhile. Returns true when a file changed (then dns.hup()).
export function write_servers(cfg, mode, plain) {
	let L = [];
	if (mode == 'fallback' || mode == 'encrypted') {
		// the encrypted resolver (dnsproxy, direct); without it (or silent) the provider's DNS, so names still resolve
		// (no open DNS allowed: its port even without it - nothing answers, the names wait)
		if ((dnsproxy_bin() && !plain) || strict(cfg)) push(L, 'server=' + proxy_addr(cfg));
		else for (let s in wan_dns()) push(L, 'server=' + s);
	}
	else
		for (let s in cfg.main.dns_servers) push(L, 'server=' + s);
	// the servers the engines dial directly: never through the tunnels they carry - to the encrypted resolver
	// (dnsproxy goes direct, so it needs no tunnel: the engines come up before any), in every mode: the provider must
	// not see which VPN servers the router looks up. The chained ones too (before 0.6.7 they were asked openly through
	// the exit before them). While it is silent (detourd checks it in both modes), the provider's DNS (the chained
	// ones: through the exit before them) only if main.dns_plain_fallback allows it (plain), else the names wait for
	// it. No dnsproxy installed: the same, the open ways only if main.dns_plain_fallback allows them
	const proxy = dnsproxy_bin() ? proxy_addr(cfg) : null;
	if ((proxy && !plain) || strict(cfg)) push(L, ...engine_server_lines(cfg, [ proxy_addr(cfg) ], [ proxy_addr(cfg) ]));
	else push(L, ...engine_server_lines(cfg, plain_direct(cfg), null));
	// the zones some encrypted server takes "only" (a home or work network's own names): always to dnsproxy, which
	// gives them to that server alone - not through the tunnel, not to the provider, also while the others are silent
	if (proxy) for (let ch in chunks(cfg.main.dns_pinned ?? [], 40)) push(L, sprintf('server=/%s/%s', join('/', ch), proxy));
	const text = join('\n', L) + '\n';
	let changed = false;
	for (let f in servers_files()) {
		if (fs.readfile(f) == text) continue;
		fs.writefile(f + '.tmp', text);
		fs.rename(f + '.tmp', f);
		changed = true;
	}
	return changed;
};

// what dnsmasq asks now (the first servers-file): [ 'server=...' ]
export function servers_now() {
	const f = servers_files()[0];
	return f ? filter(split(trim(fs.readfile(f) ?? ''), '\n'), length) : [];
};

export function hup() { return run('killall -HUP dnsmasq'); };
// one at a time, and never left stopped (usr/libexec/detour/dnsmasq-restart)
// -> run()'s { code }: 0 ok, 1 dnsmasq not running, 2 files of ours refused and set aside (DNS_OFF), 3 still restarting
export const DNS_OFF = '/tmp/detour/dnsmasq-off';
export function restart() {
	const r = run('/usr/libexec/detour/dnsmasq-restart');
	if (r.code == 2) log('dnsmasq refused Detour\'s DNS files (set aside to ' + DNS_OFF + '): the DNS settings and the domain policies are not in force');
	else if (r.code == 1) log('dnsmasq is not running after a restart');
	return r;
};
// the files dnsmasq refused at the last restart (empty when it took them all)
export function refused() { return map(fs.glob(DNS_OFF + '/*.conf') ?? [], (f) => replace(f, /^.*\//, '')); };

// the router's upstream resolvers must go through the DNS policy
export function prepare(cfg) {
	if (cfg.main.dns != 'tunnel') return;
	for (let p in cfg.policies)
		if (p.name == cfg.main.dns_policy)
			for (let s in cfg.main.dns_servers)
				if (index(p.dst4, s) < 0) push(p.dst4, s);
};

// "<policy id> <domain>" of every domain a policy fills its dom sets for (single domains; "Block" has no set)
export function dom_keys(cfg) {
	const out = {};
	for (let p in cfg.policies)
		if (p.enabled && !p.block)
			for (let d in p.domains) out[sprintf('%d %s', p.id, d)] = true;
	return out;
};

// the addresses of a name now (through the router's dnsmasq)
function addrs(host) {
	const out = [];
	for (let l in split(run(sprintf('nslookup %s 127.0.0.1 2>/dev/null', shq(host))).out, '\n')) {
		const m = match(l, /^Address:?[ \t]+([0-9a-f.:]+)[ \t]*$/);
		if (m && m[1] != '127.0.0.1' && m[1] != '::1' && index(out, m[1]) < 0) push(out, m[1]);
	}
	return out;
}

// Domains taken off a policy: the dom sets are never flushed (a flush would drop every address the policy's
// lists learnt too), so what dnsmasq put there for them would keep the old way until the set's timeout (hours).
// After dnsmasq restarted with the new config, the domain (and www.) is looked up again - its addresses leave
// the old policy's sets, and its flows under that policy are dropped; where it moved, the same lookup fills the
// new policy's set at once. Subdomains with other addresses (and rotated CDN addresses) still wait for the timeout.
// the domain lists of a policy (lists-update's targets: "<list> p<id> <kind>"): their data files
function domain_list_files(pid) {
	const out = [];
	for (let l in split(fs.readfile('/tmp/detour/lists/.targets') ?? '', '\n')) {
		const f = split(trim(l), ' ');
		if (f[1] == 'p' + pid && f[2] == 'domain' && fs.access('/tmp/detour/lists/' + f[0] + '.data')) push(out, '/tmp/detour/lists/' + f[0] + '.data');
	}
	return out;
}

// domains taken off a policy ("<policy id> <domain>"): their addresses leave the policy's sets and their flows
// are reset - unless one of the policy's domain lists still has the domain or a parent of it (the list keeps
// the same sets filled). Run by "detour dom-forget" in the background: one nslookup per name and nft/conntrack
// per address must not hold the daemon. -> { domains, kept, addrs }
export function forget(gone) {
	const L = marks(), pmask = 0xff << L.shift;
	let n = 0, kept = 0, done = 0;
	const lists = {};
	for (let k in gone) {
		const sp = index(k, ' '), pid = int(substr(k, 0, sp)), d = substr(k, sp + 1);
		if (!pid || !length(d)) continue;
		done++;
		lists[pid] ??= domain_list_files(pid);
		if (length(lists[pid])) {
			const parts = split(d, '.'), names = [];
			for (let i = 0; i < length(parts); i++) push(names, join('.', slice(parts, i)));
			if (run(sprintf('grep -qxF %s %s', join(' ', map(names, (x) => '-e ' + shq(x))), join(' ', map(lists[pid], shq)))).code == 0) { kept++; continue; }
		}
		for (let h in [ d, 'www.' + d ])
			for (let ip in addrs(h)) {
				const v6 = index(ip, ':') >= 0;
				const set = sprintf('dom%d_p%d', v6 ? 6 : 4, pid);
				if (!set_has(set, ip)) continue;
				run(sprintf('nft destroy element inet detour %s { %s }', set, ip));
				run(sprintf('conntrack -D -f %s -d %s -m 0x%x/0x%x', v6 ? 'ipv6' : 'ipv4', ip, pol_mark(pid), pmask));
				n++;
			}
	}
	return { domains: done, kept, addrs: n };
};

// Domains new in a policy ("<policy id> <domain>"): the domain (and www.) is looked up through dnsmasq at once - its
// answer fills the policy's set - and the direct flows of the home networks to those addresses are dropped, so the
// next connection takes the policy. Without it the devices keep the addresses they had (their own DNS cache) and
// the connections they have, and the policy would apply only as those expire. Run by "detour dom-learn" in the
// background. -> { domains, addrs, flows }
export function learn(added) {
	let n = 0, flows = 0, done = 0;
	const seen = {};
	for (let k in added) {
		const sp = index(k, ' '), pid = int(substr(k, 0, sp)), d = substr(k, sp + 1);
		if (!pid || !length(d)) continue;
		done++;
		for (let h in [ d, 'www.' + d ])
			for (let ip in addrs(h)) {
				// only IPv4 is classified (IPv6 of policy domains is suppressed)
				if (index(ip, ':') >= 0 || seen[ip]) continue;
				seen[ip] = true;
				n++;
				flows += net.flush_unclassified([ ip ], [], [], []);
			}
	}
	return { domains: done, addrs: n, flows };
};

// "System check" (LuCI Overview): what commonly breaks Detour's work on a router, one line each with a level
// (ok | info | warn | bad) and the facts LuCI words (id + args): the rules in the kernel, the home networks,
// br_netfilter, the exits' firewall zones, other DNS servers and transparent proxies beside Detour, the clock,
// IPv6, the router's DNS, lists that fail, devices that ask other DNS servers.
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { run } from 'detour.core';
import * as dns from 'detour.dns';

// services that also take traffic or DNS over (by procd's name) -> how people know them
const OTHERS = { podkop: 'Podkop', passwall: 'PassWall', passwall2: 'PassWall 2', openclash: 'OpenClash',
	shadowsocksr: 'SSR Plus+', zapret: 'zapret', zapret2: 'zapret2', youtubeUnblock: 'youtubeUnblock', byedpi: 'ByeDPI',
	'https-dns-proxy': 'https-dns-proxy', stubby: 'Stubby', mihomo: 'mihomo', nikki: 'Nikki', justclash: 'JustClash',
	'sing-box': 'sing-box', xray: 'Xray', 'v2ray': 'V2Ray', clash: 'Clash' };

function words(v) { return (type(v) == 'array') ? v : (v ? split(v, /\s+/) : []); }

// st: { dns_plain, lists: [ list statuses ] }
export function check(cfg, st) {
	const out = [];
	const add = (id, level, args) => push(out, { id, level, args: args ?? {} });
	const c = cursor();

	// the rules: Detour's table with its rules in the kernel
	const pre = run('nft list chain inet detour prerouting 2>/dev/null');
	add('rules', (pre.code == 0 && match(pre.out, /jump|goto|meta mark/)) ? 'ok' : 'bad');

	// the home networks named in the settings exist
	const miss = filter(cfg.main.lan, (d) => !fs.access('/sys/class/net/' + d));
	add('lan', length(miss) ? 'bad' : 'ok', { missing: miss });

	// bridged frames sent through the IP hooks: devices on one bridge would be classified between each other
	add('br_netfilter', trim(fs.readfile('/proc/sys/net/bridge/bridge-nf-call-iptables') ?? '0') == '1' ? 'warn' : 'ok');

	// each exit's interface in a firewall zone with NAT that the home network forwards to
	const zones = {}, lanz = [];
	c.foreach('firewall', 'zone', function(z) {
		zones[z.name ?? z['.name']] = z;
		if (index(words(z.network), 'lan') >= 0) push(lanz, z.name ?? z['.name']);
	});
	const fwd = {};
	c.foreach('firewall', 'forwarding', function(f) { if (index(lanz, f.src) >= 0) fwd[f.dest] = true; });
	const nozone = [], nonat = [], nofwd = [];
	for (let e in cfg.exits) {
		if (!e.enabled || !e.iface) continue;
		let z = null;
		for (let n, zz in zones) if (index(words(zz.network), e.iface) >= 0) { z = n; break; }
		if (!z) push(nozone, e.label ?? e.name);
		else if (zones[z].masq != '1') push(nonat, e.label ?? e.name);
		else if (!fwd[z]) push(nofwd, e.label ?? e.name);
	}
	add('exit_zone', (length(nozone) || length(nonat)) ? 'bad' : (length(nofwd) ? 'warn' : 'ok'), { nozone, nonat, nofwd });

	// DNS: Detour manages the router's upstreams, other servers in dnsmasq's settings answer past it
	const extra = [];
	if (dns.managed(cfg))
		c.foreach('dhcp', 'dnsmasq', function(s) { for (let x in words(s.server)) if (substr(x, 0, 1) != '/') push(extra, x); });
	add('dns_extra', length(extra) ? 'warn' : 'ok', { servers: extra });

	// other transparent proxies and DNS services running
	const running = [];
	let sv = null;
	try { sv = json(run('ubus call service list 2>/dev/null').out); } catch (e) { }
	for (let n, name in OTHERS) {
		let on = false;
		for (let i, inst in sv?.[n]?.instances ?? {}) if (inst?.running) on = true;
		if (on) push(running, name);
	}
	add('others', length(running) ? 'warn' : 'ok', { names: running });

	// the clock: TLS checks of every exit fail with a clock years behind (a board without a clock, no NTP yet)
	add('clock', time() < 1735689600 ? 'bad' : 'ok', { now: time() });

	// IPv6: not tunnelled; with a provider's IPv6 and no refusal, devices reach IPv6 sites directly
	const v6 = length(trim(run('ip -6 route show default 2>/dev/null').out)) > 0;
	let vpn = false;
	for (let p in cfg.policies) if (p.enabled && !p.block && !p.direct && !p.ipv6_block) vpn = true;
	add('ipv6', (v6 && vpn && !cfg.main.ipv6_block) ? 'info' : 'ok');

	// the router's DNS: the encrypted servers all silent, the provider's DNS stands in
	// (through the tunnel: only the names of the VPN servers, and all names while the exits are down)
	add('dns_plain', st?.dns_plain ? 'warn' : 'ok', { since: st?.dns_plain, tunnel: cfg.main.dns == 'tunnel' });

	// lists that failed their last update
	const failed = map(filter(st?.lists ?? [], (l) => l.ok === false && l.message != 'disabled'), (l) => l.name);
	add('lists', length(failed) ? 'warn' : 'ok', { names: failed });

	// devices that asked other DNS servers (the interception answered them): which is how site policies keep working
	let n = 0;
	if (cfg.main.force_dns)
		for (let l in split(run('nft list chain inet detour dnsredir 2>/dev/null').out, '\n')) {
			const m = match(l, /packets ([0-9]+) .*redirect to :53/);
			if (m) n += int(m[1]);
		}
	add('dns_redirected', n > 0 ? 'info' : 'ok', { packets: n });
	return out;
};

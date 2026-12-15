// The local SOCKS5 proxy (config socks 'socks'): for the apps and devices of the home network that take a proxy.
// It listens on the IPv4 addresses of the home networks (main.lan_dev) only, never on the WAN. It runs as the system
// user "dtsocks", so its connections are the router's own and the nft output chain knows them by that user
// (nft.uc): by the policies, as any device (destinations, sites, lists, ports - not MACs or sources: those are
// the router's), or all through one policy, with its exits, failover and kill-switch. The server is
// hev-socks5-server when it is installed (a few MB; one process per home address, it listens on one), else the
// engine the exits already run (sing-box or Xray: its program is in memory already), else sing-box, else Xray.
// Its config (with the login) is a file of mode 600 owned by the user - never a command line. Names are
// resolved by the router's dnsmasq (the domain policies fill their sets from those answers), IPv4 only: the
// policies and the kill-switch are IPv4, and a policy domain answers AAAA 100::.
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { RUN, run } from 'detour.core';

export const USER = 'dtsocks';
export const CONF = RUN + '/socks.json';
const BIN = { hev: '/usr/bin/hev-socks5-server', singbox: '/usr/bin/sing-box', xray: '/usr/bin/xray' };

// the engines the exits run: { singbox: true, xray: true }
function in_use() {
	const out = {};
	const c = cursor();
	c.load('detour');
	c.foreach('detour', 'engine', (e) => {
		if (e.enabled == '0') return;
		if (e.type == 'xray') out.xray = true;
		else if (e.type != 'trusttunnel') out.singbox = true;
	});
	return out;
}

// hev-socks5-server, else an engine the exits run, else sing-box, else Xray; null when none is installed
export function engine() {
	if (fs.access(BIN.hev, 'x')) return 'hev';
	const u = in_use(), has = (t) => fs.access(BIN[t], 'x');
	for (let t in [ 'singbox', 'xray' ]) if (u[t] && has(t)) return t;
	for (let t in [ 'singbox', 'xray' ]) if (has(t)) return t;
	return null;
};

// a YAML string in single quotes
function yq(v) { return "'" + replace('' + v, "'", "''") + "'"; }

// hev-socks5-server listens on one address: a config per home address. UDP ASSOCIATE on a port of its own (random,
// on the same address); names resolved to IPv4 only
function hev_config(s, a) {
	let y = sprintf("main:\n  workers: 2\n  port: %d\n  listen-address: %s\n  udp-listen-address: %s\n  domain-address-type: ipv4\n", s.port, yq(a), yq(a));
	if (s.user) y += sprintf('auth:\n  username: %s\n  password: %s\n', yq(s.user), yq(s.pass));
	// nothing written of what a client tried. The stack of a connection: the default 8 KB is too little for a name
	// lookup in some builds (the stack overflow detector ends the process); only the pages used take memory
	y += "misc:\n  log-file: stderr\n  log-level: error\n  task-stack-size: 65536\n";
	return y;
}

// a file only the proxy's user reads
function secret_file(f, text) {
	fs.writefile(f, '');
	fs.chmod(f, 0600);
	fs.writefile(f, text);
	system(sprintf("chown %s: '%s' 2>/dev/null", USER, f));
}

// the IPv4 addresses of the home networks, now
export function addrs(cfg) {
	const out = [];
	for (let d in cfg.main.lan) {
		const r = run(sprintf("ip -4 -o addr show dev '%s' 2>/dev/null", d));
		for (let l in split(r.out ?? '', '\n')) {
			const m = match(l, /inet ([0-9.]+)\//);
			if (m && index(out, m[1]) < 0) push(out, m[1]);
		}
	}
	return out;
};

function config(t, s, listen) {
	if (t == 'singbox')
		return {
			// "fatal": an error of a connection names the login and the password a client tried (in the system log)
			log: { level: 'fatal' },
			dns: { servers: [ { type: 'local', tag: 'local' } ] },
			inbounds: map(listen, (a, i) => {
				const x = { type: 'socks', tag: sprintf('socks%d', i), listen: a, listen_port: s.port };
				if (s.user) x.users = [ { username: s.user, password: s.pass } ];
				return x;
			}),
			outbounds: [ { type: 'direct', tag: 'direct', domain_resolver: { server: 'local', strategy: 'ipv4_only' } } ],
			route: { final: 'direct', default_domain_resolver: { server: 'local', strategy: 'ipv4_only' } }
		};
	return {
		// nothing: what a client tried as a login is not written down
		log: { loglevel: 'none', access: 'none' },
		// "localhost": the system's resolver, the router's dnsmasq
		dns: { servers: [ 'localhost' ], queryStrategy: 'UseIPv4' },
		inbounds: map(listen, (a, i) => {
			const st = { auth: s.user ? 'password' : 'noauth', udp: true, ip: a };
			if (s.user) st.accounts = [ { user: s.user, pass: s.pass } ];
			return { tag: sprintf('socks%d', i), listen: a, port: s.port, protocol: 'socks', settings: st };
		}),
		outbounds: [ { tag: 'direct', protocol: 'freedom', settings: { domainStrategy: 'UseIPv4' } } ]
	};
}

// the configs written for the init script: { procs: [ { bin, args, file } ], engine, listen } | { error } | null (off)
export function prepare(cfg) {
	const s = cfg.socks;
	fs.unlink(CONF);
	for (let f in fs.glob(RUN + '/socks-*.yml') ?? []) fs.unlink(f);
	if (!s?.enabled) return null;
	const t = engine();
	if (!t) return { error: 'socks: neither hev-socks5-server, sing-box nor xray is installed' };
	const listen = addrs(cfg);
	if (!length(listen)) return { error: 'socks: the home networks have no IPv4 address' };
	fs.mkdir(RUN);
	if (t == 'hev')
		return { engine: t, listen, procs: map(listen, (a, i) => {
			const f = sprintf('%s/socks-%d.yml', RUN, i);
			secret_file(f, hev_config(s, a));
			return { bin: BIN.hev, args: f, file: f };
		}) };
	secret_file(CONF, sprintf('%.J\n', config(t, s, listen)));
	return { engine: t, listen, procs: [ { bin: BIN[t], args: 'run -c ' + CONF, file: CONF } ] };
};

// what LuCI shows: where to point an app, without the login
export function info(cfg) {
	const s = cfg.socks;
	return { enabled: !!s?.enabled, port: s?.port, auth: !!s?.user, policy: s?.policy, engine: engine(),
		addrs: s?.enabled ? addrs(cfg) : [] };
};

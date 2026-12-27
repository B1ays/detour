// Detour core: configuration model, validation, small helpers.
// UCI holds intent (/etc/config/detour); runtime state lives in /tmp/detour and nftables.
'use strict';

import { cursor } from 'uci';
import * as fs from 'fs';
import * as dnsprov from 'detour.dnsprov';

export const VERSION = '0.7.1';   // the release workflow sets it from the tag
export const RUN = '/tmp/detour';
export const PERSIST = '/etc/detour';

// transport underlay (WG fwmark, sing-box routing_mark, Xray sockopt.mark) + zapret nfqws packets
export const M_UNDERLAY = 0x10000000;
export const M_SKIP = 0x50000000;
// ct mark bits of "Connections → Failed" (failed.uc): the device sent a request / data came back to it. Set by the
// packets themselves (nft.uc, chains ctflags*), so they outlive the byte counters, which nlbwmon zeroes every 30 s.
// Above any fw_mask layout; the fwmark bits of M_SKIP are meta marks of packets, never kept in the ct mark.
export const CT_SENT = 0x80000000;
export const CT_GOT = 0x20000000;

// fwmark layout: two bytes, the policy id below the exit id - 0x00EEPP00 by default. main.fw_mask moves them
// (any 0xffff << n up to bit 27, clear of M_SKIP): pbr (0x00ff0000) and mwan3 (0x3f00) use the default's bits.
// Policy byte 0xff (ids end at 250) = "decided: directly" in the ct mark - a flow that matched no policy is
// classified once, not on every packet.
export const FW_MASK_DEFAULT = 0x00ffff00;
export function mark_layout(mask) {
	mask ??= FW_MASK_DEFAULT;
	for (let s = 0; s <= 12; s++)
		if (mask == (0xffff << s)) return { shift: s, pol: 0xff << s, exit: 0xff << (s + 8), both: mask, direct: 0xff << s };
	return null;
};
let LAYOUT = null;      // of the last load(); read from UCI by whoever needs it before
function parse_mask(v) {
	if (v == null) return null;
	const m = match(lc(trim('' + v)), /^(0x)?([0-9a-f]{1,8})$/);
	if (!m) return -1;
	let n = 0;
	for (let ch in split(m[2], '')) n = n * 16 + index('0123456789abcdef', ch);
	return n;
}
export function marks() {
	return LAYOUT ??= (mark_layout(parse_mask(cursor().get('detour', 'main', 'fw_mask'))) ?? mark_layout());
};
export function pol_mark(id) { return id << marks().shift; };
export function exit_mark(id) { return id << (marks().shift + 8); };

// other users of the same fwmark bits: pbr and mwan3 (with their own masks, or their defaults)
function mark_conflicts(L) {
	const c = cursor(), out = [];
	if (fs.access('/etc/config/pbr') && c.get('pbr', 'config', 'enabled') == '1') {
		const m = parse_mask(c.get('pbr', 'config', 'fw_mask') ?? '00ff0000');
		if (m > 0 && (m & L.both)) push(out, sprintf('pbr (fw_mask 0x%08x)', m));
	}
	if (fs.access('/etc/config/mwan3') && fs.access('/etc/init.d/mwan3') && system('/etc/init.d/mwan3 enabled 2>/dev/null') == 0) {
		const m = parse_mask(c.get('mwan3', 'globals', 'mmx_mask') ?? '0x3F00');
		if (m > 0 && (m & L.both)) push(out, sprintf('mwan3 (mmx_mask 0x%08x)', m));
	}
	return out;
}

// never classified or refused: local, private, multicast, link-local, CGNAT (nft and the site check share them)
export const PRIVATE4 = [ '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3' ];
export const PRIVATE6 = [ '::/127', '::ffff:0:0/96', 'fc00::/7', 'fe80::/10', 'ff00::/8' ];
// the first 16 bits of an IPv6 address, or null (declared before its user: ucode does not hoist)
function hex4(a) {
	const m = match(a, /^([0-9a-f]{1,4}):/);
	if (!m) return null;
	let n = 0;
	for (let ch in split(m[1], '')) n = n * 16 + index('0123456789abcdef', ch);
	return n;
}
// an IPv6 address in PRIVATE6
export function is_private6(a) {
	a = lc(a ?? '');
	if (a == '::' || a == '::1' || match(a, /^::ffff:[0-9.]+$/)) return true;
	const h = hex4(a);
	if (h == null) return false;
	return (h & 0xfe00) == 0xfc00 || (h & 0xffc0) == 0xfe80 || (h & 0xff00) == 0xff00;
};

// routing tables of the exits: registered in rt_tables as detour_<exit>, numbered after the last table in use
// (as pbr does); rules at free priorities from here on (net.uc)
export const RULE_PRIO_BASE = 11000;
export const UNREACH_METRIC = 4278198272;

// ---- secrets out of whatever is written down (the verbose log, the archive of logs) ----
// by the name of the field or option (JSON "name": "v", name=v, UCI option/list name 'v'), then by shape:
// share links, UUIDs, Telegram bot tokens, base64 keys, long tokens in URLs. Exit ids and addresses stay.
const SECRET_NAMES = 'private_key|preshared_key|pre_shared_key|public_key|privateKey|publicKey|password|passwd|psk|' +
	'token|tg_token|tg_chat|ntfy_topic|ntfy_token|secret|key_root|uuid|shortId|short_id|pbk|sid|spx|spiderX|mldsa65Verify|reserved|auth|' +
	'auth_str|obfs_password|license|client_id|access_token|refresh_token|id_token|encryption|seed|pass|auth_key|subscription_url';
// "name": "v" / name=v / name='v' (uci show) / option name 'v' (uci export). A quoted value is hidden whole, up
// to its closing quote (a password with spaces); an unquoted one up to a space, a comma or a brace
const RE_NAMED_DQ = regexp('(' + SECRET_NAMES + ')("?[ \t]*[:=][ \t]*")(([^"\\\\\n]|\\\\.)*)"', 'g');   // POSIX: no (?:)
const RE_NAMED_SQ = regexp('(' + SECRET_NAMES + ')("?[ \t]*[:=][ \t]*\'|[ \t]+\')([^\'\n]*)\'', 'g');
const RE_NAMED = regexp('(' + SECRET_NAMES + ')("?[ \t]*[:=][ \t]*)([^"\' \t,}\n]+)', 'g');
export function redact(s) {
	if (s == null) return s;
	s = '' + s;
	s = replace(s, /(vless|vmess|trojan|ss|ssr|hy2|hysteria2?|tuic|wireguard|awg|socks5?|https?\+?[a-z]*)(:\/\/)([^@ \t\n'"]+)@/g,
		(m, p, sep, cred) => p + sep + '***@');
	s = replace(s, /(vless|vmess|trojan|ss|ssr|hy2|hysteria2?|tuic|wireguard|awg|tt):\/\/[^ \t\n'"]+/g, (m, p) => p + '://***');
	s = replace(s, RE_NAMED_DQ, (m, k, sep, v) => k + sep + '***"');
	s = replace(s, RE_NAMED_SQ, (m, k, sep, v) => k + sep + "***'");
	s = replace(s, RE_NAMED, (m, k, sep, v) => k + sep + '***');
	s = replace(s, /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/g, '***');
	s = replace(s, /[0-9]{6,12}:[A-Za-z0-9_-]{30,}/g, '***');
	s = replace(s, /[A-Za-z0-9+\/]{42,43}=/g, '***');
	// a URL's query values and long path parts (a subscription's or a list's token)
	s = replace(s, /([?&][A-Za-z0-9_.-]+=)([^& \t\n'"#]{8,})/g, (m, k, v) => k + '***');
	s = replace(s, /(\/)([A-Za-z0-9_-]{24,})(\/|[ \t\n'"?#]|$)/g, (m, a, v, b) => match(v, /^[0-9a-f]+$/) ? m : a + '***' + b);
	return s;
};

// ---- the verbose log: on while the daemon keeps the flag file (main.log_level verbose, at most 24 h). Every writer
// (the daemon, the CLI, the shell scripts via /usr/share/detour/log.sh) only appends; the daemon alone rotates.
export const LOGDIR = RUN + '/log';
export const VLOG = LOGDIR + '/detour.log';
export const VFLAG = LOGDIR + '/on';
let v_on = false, v_at = -1;
export function verbose(fresh) {
	const t = time();
	if (fresh || t != v_at) { v_at = t; v_on = !!fs.access(VFLAG); }
	return v_on;
};
function stamp() {
	const l = localtime(time());
	return sprintf('%04d-%02d-%02d %02d:%02d:%02d', l.year, l.mon, l.mday, l.hour, l.min, l.sec);
}
export function vlog(area, msg) {
	if (!verbose()) return;
	const f = fs.open(VLOG, 'a');
	if (!f) return;
	f.write(sprintf('%s [%s] %s\n', stamp(), area, replace(redact(msg), /\n/g, ' | ')));
	f.close();
};

export function log(msg) {
	system(['logger', '-t', 'detour', msg]);
};

// milliseconds of a monotonic clock (for durations in the verbose log)
function ms() { const c = clock(true); return c ? c[0] * 1000 + int(c[1] / 1000000) : time() * 1000; }

// single-quote for /bin/sh
// a name that came from outside (a server's remark in a link, a subscription, a Clash or JSON config): no markup
// characters, no control characters, at most 64 characters - it is shown on pages and in messages
export function clean_label(s) {
	if (s == null) return null;
	s = trim(replace('' + s, /[<>&"[:cntrl:]]/g, ''));
	return length(s) ? substr(s, 0, 64) : null;
};

export function shq(s) {
	return "'" + replace('' + s, "'", "'\\''") + "'";
};

// The output and the exit code of a shell command, { code, out }; stderr goes where the caller's goes.
// In a program with uloop (the daemon calls in_loop() once) the output comes through a file: every child of uloop that
// ends sends SIGCHLD, a read of a pipe under way is interrupted by it and gives nothing - a command's answer was lost
// whenever a probe happened to end meanwhile. Waiting for the command to end (close, system()) is not affected.
let out_file = null;
export function in_loop() {
	const d = RUN + '/.run';
	fs.mkdir(RUN); fs.mkdir(d); fs.chmod(d, 0700);
	out_file = sprintf('%s/%s', d, fs.readlink('/proc/self') ?? 'out');
};
export function sh(cmd) {
	if (!out_file) {
		const p = fs.popen(cmd, 'r');
		if (!p) return { code: -1, out: '' };
		const out = p.read('all') ?? '';
		return { code: p.close(), out };
	}
	fs.unlink(out_file);   // a new file: something a command left running may still write to the old one
	const p = fs.popen(sprintf('{ %s\n} > %s', cmd, out_file), 'r');
	if (!p) return { code: -1, out: '' };
	const code = p.close(), out = fs.readfile(out_file) ?? '';
	fs.unlink(out_file);
	return { code, out };
};

// run a shell command line, return { code, out } (stderr in it too)
let run_seen = {};   // command -> [ its last outcome, how often it repeated since it was written ]
export function run(cmd) {
	const v = verbose(), t = v ? ms() : 0;
	const r = sh(cmd + ' 2>&1'), code = r.code, out = r.out;
	if (code == -1) { if (v) vlog('run', cmd + ' -> could not start'); return r; }
	if (v) {
		// the same command with the same outcome as last time (the routes every probe cycle puts back) is counted,
		// not written again: the log keeps what changed or failed, and how often the rest repeated
		const o = trim(out), k = code + ':' + o;
		const seen = run_seen[cmd];
		if (seen && seen[0] == k) seen[1]++;
		else {
			if (length(keys(run_seen)) > 400) run_seen = {};
			vlog('run', sprintf('%s -> %d (%d ms)%s%s', cmd, code, ms() - t, length(o) ? ': ' + substr(o, 0, 200) + (length(o) > 200 ? '…' : '') : '',
				seen?.[1] ? sprintf(' [%d times the same before]', seen[1]) : ''));
			run_seen[cmd] = [ k, 0 ];
		}
	}
	return { code, out };
};

// an address in one of Detour's sets. Not "nft get element": it reads the elements of every set of the table first
// (seconds each with big lists); listing the one set does not
export function set_has(set, ip) {
	const r = run(sprintf('nft list set inet detour %s', set));
	if (r.code != 0 || !length(ip ?? '')) return false;
	return !!match(r.out, regexp('[ \t\n{,]' + replace(ip, /\./g, '\\.') + '([ \t\n,}]|$)'));
};


// a simple command (no pipes, no ";") that may hang - a client of a service that stopped answering: at most
// secs seconds, then it is killed (code 143) and what it wrote so far is the output. Busybox of OpenWrt 25.12
// has no "timeout". The output goes through a file: the killer's sleep must not hold a pipe open.
let nlim = 0;
export function run_for(secs, cmd) {
	fs.mkdir(RUN);
	const f = sprintf('%s/.run%d', RUN, ++nlim % 4);
	const r = run(sprintf('%s > %s 2>/dev/null & p=$!; ( sleep %d; kill $p ) >/dev/null 2>&1 & k=$!; wait $p 2>/dev/null; c=$?; kill $k 2>/dev/null; exit $c',
		cmd, f, secs));
	const out = fs.readfile(f) ?? '';
	fs.unlink(f);
	return { code: r.code, out };
};

export function hex(n) {
	return sprintf('0x%08x', n);
};

function as_list(v) {
	if (v == null) return [];
	return type(v) == 'array' ? v : [ v ];
}

// an option or a list, its words
function words(v) { return (v == null) ? [] : filter((type(v) == 'array') ? v : split('' + v, /\s+/), (x) => length(x)); }

// the firewall zones of the home network: those holding an interface on a LAN device (main.lan_dev, default
// br-lan), not a zone that happens to be named "lan"; [ 'lan' ] when nothing matches (a stock config)
export function lan_zones() {
	const c = cursor();
	const devs = words(c.get('detour', 'main', 'lan_dev') ?? 'br-lan');
	const ifs = [];
	c.foreach('network', 'interface', function(s) {
		const d = s.device ?? s.ifname;
		if (d && index(devs, d) >= 0) push(ifs, s['.name']);
	});
	const out = [];
	c.foreach('firewall', 'zone', function(z) {
		const nets = words(z.network ?? (z.name == 'lan' ? 'lan' : null));
		if (z.name && length(filter(nets, (n) => index(ifs, n) >= 0)) && index(out, z.name) < 0) push(out, z.name);
	});
	return length(out) ? out : [ 'lan' ];
};

// DNS zones of the encrypted servers (main.dns_zones): a name and its subdomains; lower case, no dots around, ASCII
// (an IDN as punycode)
function dns_zone(z) {
	z = lc(trim('' + z));
	z = replace(replace(z, /^[*]?[.]+/, ''), /[.]+$/, '');
	return match(z, /^[a-z0-9_-]+([.][a-z0-9_-]+)*$/) ? z : null;
}
function dns_under(n, z) { return n == z || (length(n) > length(z) && substr(n, length(n) - length(z) - 1) == '.' + z); }
function dns_serves(u, n) {
	if (u.zmode == 'all') return true;
	const hit = length(filter(u.zones, (z) => dns_under(n, z))) > 0;
	return (u.zmode == 'only') ? hit : !hit;
}
// nothing listens there: a query fails at once (dnsproxy needs an address for a zone none of the servers may get)
const DNS_NONE = '127.0.0.1:1';
// The arguments of dnsproxy for the servers of one role (main: -u, backup: -f): the addresses of those that take all
// names, then "[/zone/]<address>" for each zone named by any server. A zone some server takes "only" goes to those
// servers alone - of this role; none of them: nowhere (so with its own server silent, neither the others nor the backup
// ones see its names unless one of them takes it too). A zone "except": the servers without it. dnsproxy picks the
// longest zone that matches; one as wide as all names: "#" (the general ones of that role).
function dns_args(ups, role, zones) {
	const mine = filter(ups, (u) => u.role == role);
	if (!length(mine)) return [];
	const addrs = (list) => { const a = []; for (let u in list) for (let x in u.upstreams) if (index(a, x) < 0) push(a, x); return a; };
	const B = addrs(filter(mine, (u) => u.zmode != 'only'));
	// dnsproxy does not start without a general main server: the other names then go to the backup ones
	const out = (length(B) || role != 'main') ? [ ...B ] : [ DNS_NONE ];
	for (let z in zones) {
		const pinned = length(filter(ups, (u) => u.zmode == 'only' && dns_serves(u, z))) > 0;
		const A = addrs(filter(mine, (u) => dns_serves(u, z) && (!pinned || u.zmode == 'only')));
		if (!length(A)) push(out, sprintf('[/%s/]%s', z, DNS_NONE));
		else if (join(' ', A) == join(' ', B)) push(out, sprintf('[/%s/]#', z));
		else for (let x in A) push(out, sprintf('[/%s/]%s', z, x));
	}
	return out;
}

function bool(v, dflt) {
	if (v == null) return dflt;
	return v == '1' || v == 'on' || v == 'true' || v == 'yes';
}

// Addresses go into the nft script as they are, and nft takes a script whole or not at all: one address it
// cannot read would cost the entire ruleset (at boot: no table, no kill-switch). So they are checked fully here.
const RE_V4 = /^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})(\/(0|[1-9][0-9]?))?$/;
const RE_V6 = /^([0-9a-fA-F:]+)(\/(0|[1-9][0-9]{0,2}))?$/;
const RE_TIMEOUT = /^([1-9][0-9]{0,5}[dhms])+$/;

export function is_v4(a) {
	const m = match(a, RE_V4);
	if (!m) return false;
	for (let i = 1; i <= 4; i++) if (int(m[i]) > 255) return false;
	return !length(m[6] ?? '') || int(m[6]) <= 32;
};

export function is_v6(a) {
	const m = match(a, RE_V6);
	if (!m || index(m[1], ':') < 0) return false;
	if (length(m[3] ?? '') && int(m[3]) > 128) return false;
	const halves = split(m[1], '::');
	if (length(halves) > 2) return false;
	let n = 0;
	for (let h in halves) {
		if (h == '') continue;
		for (let g in split(h, ':')) {
			if (!match(g, /^[0-9a-fA-F]{1,4}$/)) return false;
			n++;
		}
	}
	return (length(halves) == 2) ? n <= 7 : n == 8;
};

const RE_MAC = /^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/;
const RE_DOMAIN = /^[A-Za-z0-9_]([A-Za-z0-9_.-]*[A-Za-z0-9])?$/;
const RE_IFNAME = /^[A-Za-z0-9_.-]{1,15}$/;

function split_addrs(list, errors, where) {
	const v4 = [], v6 = [];
	for (let a in list) {
		if (is_v4(a)) push(v4, a);
		else if (is_v6(a)) push(v6, lc(a));
		else push(errors, sprintf('%s: bad address "%s"', where, a));
	}
	return { v4, v6 };
}

// Read and validate /etc/config/detour (or another config name for tests).
// Exits that run on an engine (sing-box, Xray) and no policy that is on uses: their engine is not started - a
// process of tens of MB for nothing. Still started: an exit a used one connects through (via, to any depth), and
// one woken for a while from LuCI to be checked (WARM: { exit: until }). WireGuard exits are the kernel's and stay.
// An exit that connects through one that is switched off stops with it, whatever it runs on (e.via_off: that one):
// not started, not checked, not taken by a policy. The switched-off exit's own interface stays up (a WireGuard
// tunnel may serve more than Detour), so without this its riders would go on through it.
// Sets e.engine (its engine section, or null), e.idle, e.via_off (or null), e.warm (until, or null).
export const WARM = RUN + '/warm.json';
export function warm_list() {
	let w = {};
	try { w = json(fs.readfile(WARM) ?? '{}') ?? {}; } catch (e) { }
	const out = {};
	for (let n, t in w) if (int(t) > time()) out[n] = int(t);
	return out;
};
// the switched-off exit on the way through <via> (itself, or one it connects through), or null
export function way_off(c, via) {
	const eng = {};
	c.foreach('detour', 'engine', (s) => { if (!s.group) eng[s.device ?? s['.name']] = s; });
	for (let v = via, n = 0; v && n < 10; n++) {
		const x = c.get_all('detour', v);
		if (x?.['.type'] != 'exit') return null;
		if (!bool(x.enabled, true)) return v;
		const e = eng[x.device ?? x.iface ?? v];
		v = e ? e.via : x.via;
	}
	return null;
};
export function mark_idle(cfg) {
	const eng = {}, vias = {}, members = {}, c = cursor();
	// a composite exit's members run in its engine: the exits they dial through are needed while it is
	c.foreach('detour', 'engine', (s) => {
		if (!s.group || s.enabled == '0') return;
		members[s.group] = (members[s.group] ?? 0) + 1;
		if (s.via) push(vias[s.group] ??= [], s.via);
	});
	c.foreach('detour', 'engine', (s) => {
		if (s.group) return;
		const g = (s.composite == '1') ? replace(s['.name'], /_eng$/, '') : null;
		eng[s.device ?? s['.name']] = { name: s['.name'], via: g ? (vias[g] ?? []) : (s.via ? [ s.via ] : []), ways: g ? members[g] : 1 };
	});
	// what an exit connects through: a proxy exit has it on its engine, a WireGuard / AmneziaWG one on itself
	const via_of = (e) => eng[e.device] ? eng[e.device].via : (e.via ? [ e.via ] : []);
	// a composite exit stops when the way of every member is off; else it goes on without those (engines.uc)
	for (let e in cfg.exits) {
		const x = eng[e.device];
		const via = via_of(e);
		const off = filter(map(via, (v) => way_off(c, v)), (v) => v);
		e.via_off = (length(off) && length(off) == (x?.ways ?? 1)) ? off[0] : null;
	}
	const warm = warm_list();
	const need = {};
	for (let p in cfg.policies) if (p.enabled && !p.block && !p.direct) for (let n in p.exits) need[n] = true;
	for (let n in keys(warm)) need[n] = true;
	// an exit without an engine is never idle (netifd keeps its tunnel up, in a policy or not): its way must be up too
	for (let e in cfg.exits) if (e.enabled && !eng[e.device]) need[e.name] = true;
	for (let grew = true; grew;) {
		grew = false;
		for (let e in cfg.exits) {
			for (let v in (need[e.name] && !e.via_off) ? via_of(e) : [])
				if (!need[v] && !way_off(c, v)) { need[v] = true; grew = true; }
		}
	}
	for (let e in cfg.exits) {
		e.engine = eng[e.device]?.name ?? null;
		e.idle = !!e.via_off || (!!e.engine && !need[e.name]);
		e.warm = warm[e.name] ?? null;
	}
	return cfg;
};

// Returns { main, exits[], policies[], errors[], by_name }.
// Invalid items are dropped and reported; the rest still applies. A policy left without a valid exit is
// kept and blocks its traffic (exits: []).
export function load(conf) {
	const c = cursor();
	const name = conf ?? 'detour';
	const errors = [];
	const m = c.get_all(name, 'main') ?? {};

	const main = {
		enabled: bool(m.enabled, true),
		lan: words(m.lan_dev ?? 'br-lan'),   // an option of words ('br-lan awgsrv') or a list
		probe_period: int(m.probe_period ?? 2) || 2,
		// a working exit with no traffic is probed this often (its counters say the rest, see detourd probe_due)
		probe_idle: int(m.probe_idle ?? 30) || 30,
		fails: int(m.fails ?? 2) || 2,
		// an exit that came back is trusted again (a policy returns to it from a lower one) only after it has
		// answered every check for this many seconds: one that flaps does not drag the traffic back and forth,
		// resetting the connections each time. 0 = at the first good check (as before)
		rise: int(m.rise ?? 60),
		// an HTTPS probe through a chained proxy takes 2-4 s when all is well (measured on the BE7000): the limit
		// must be well above that, or a slow handshake counts as a failure
		probe_timeout: int(m.probe_timeout ?? 8) || 8,
		// the second opinion of a check of 1.1.1.1 (an exit is not down because one address is): outside Cloudflare, so
		// it also tells a WARP that reaches nothing but Cloudflare. Any HTTP answer counts. '0': none
		probe_second: filter(as_list(m.probe_second ?? [ 'https://8.8.8.8/', 'https://9.9.9.9/' ]), (x) => match(x, /^https?:\/\/[^ ]+$/)),
		// asked directly, past the exits, when one fails: does the provider's line work (a TCP connection to any). '0': never
		line_check: filter(as_list(m.line_check ?? [ 'https://77.88.8.8/', 'https://8.8.8.8/', 'https://1.1.1.1/' ]), (x) => match(x, /^https?:\/\/[^ ]+$/)),
		// "exit down" / "policy blocked" are told only when it lasts this long, seconds (0 = at once)
		alert_hold: int(m.alert_hold ?? 10),
		ipv6_block: m.ipv6_block,              // null = auto (on when a policy takes all IPv4: 0.0.0.0/0)
		dns: m.dns ?? 'off',                   // off | tunnel
		dns_policy: m.dns_policy,              // policy whose exits carry the router's DNS
		dns_servers: as_list(m.dns_server ?? [ '1.1.1.1', '1.0.0.1' ]),
		// the encrypted resolvers: a known provider (dns_provider + dns_proto, its addresses from dnsprov) or
		// the addresses given (dns_fallback); words of an option or a list
		dns_provider: m.dns_provider || null,
		dns_proto: m.dns_proto || null,
		dns_fallback: words(m.dns_fallback ?? [ 'quic://dns.adguard-dns.com', 'tls://1.1.1.1', 'https://dns.google/dns-query' ]),
		dns_bootstrap: words(m.dns_bootstrap ?? [ '9.9.9.9:53' ]),
		dns_fallback_port: int(m.dns_fallback_port ?? 5354) || 5354,
		dom_timeout: m.dom_timeout ?? '6h',
		schema: int(m.schema ?? 0),
		force_dns: m.force_dns,               // null = auto (on when a policy has domains)
		// DNS over HTTPS of the known public resolvers refused (their names and addresses, /usr/share/detour/doh.txt):
		// off unless switched on - it also closes https://1.1.1.1 and the like to the whole home network
		doh_block: bool(m.doh_block, false),
		// more interfaces whose DNS is intercepted (a VPN on the router: tailscale0, zt*): not home networks, their
		// traffic is not classified - only port 53 goes to the router, 853 and DoH are refused like the home network's
		dns_ifs: words(m.dns_ifs ?? []),
		// the encrypted servers all silent: the router asks the provider's DNS meanwhile (1, default) or stays without
		dns_plain: bool(m.dns_plain_fallback, true),
	};
	// what is wrong here is reported and left out (or replaced by the default): it must not reach nft
	for (let d in main.lan)
		if (!match(d, RE_IFNAME)) push(errors, sprintf('main: bad lan_dev "%s"', d));
	main.lan = filter(main.lan, (d) => match(d, RE_IFNAME));
	// no home network left would classify nothing - every policy silently off; the stock one instead
	if (!length(main.lan)) main.lan = [ 'br-lan' ];
	if (!match(main.dom_timeout, RE_TIMEOUT)) {
		push(errors, sprintf('main: bad dom_timeout "%s" (like 6h, 30m, 1d), 6h is used', main.dom_timeout));
		main.dom_timeout = '6h';
	}
	for (let s in main.dns_servers)
		if (!is_v4(s) || index(s, '/') >= 0) push(errors, sprintf('main: bad dns_server "%s"', s));
	main.dns_servers = filter(main.dns_servers, (s) => is_v4(s) && index(s, '/') < 0);
	// the encrypted servers: main.dns_upstream, a list of "<provider>:<protocol>" and "custom" (each address of
	// dns_fallback a server of its own). The main ones are all asked at once (dnsproxy --upstream-mode=parallel: the
	// first answer wins, one that does not answer is skipped); the backup ones (main.dns_backup) only when none of them
	// answers (dnsproxy -f). Without that list, as before: one provider (dns_provider + dns_proto), else the addresses.
	// The providers' own plain servers find the addresses of their encrypted ones, unless dns_bootstrap is given.
	let ups = words(m.dns_upstream ?? []);
	if (!length(ups)) ups = [ main.dns_provider ? main.dns_provider + ':' + (main.dns_proto ?? '') : 'custom' ];
	const custom = main.dns_fallback, boot = [];
	main.dns_upstreams = [];
	main.dns_fallback = [];
	const own = (a) => { if (!length(filter(main.dns_upstreams, (x) => x.key == a))) push(main.dns_upstreams, { key: a, id: 'custom', proto: null, upstreams: [ a ], bootstrap: [] }); };
	for (let u in ups) {
		const i = index(u, ':'), id = i < 0 ? u : substr(u, 0, i), proto = i < 0 ? null : substr(u, i + 1);
		if (id == 'custom') {
			if (!length(custom)) { push(errors, 'main: the own DNS server has no addresses (dns_fallback)'); continue; }
			for (let a in custom) own(a);
			continue;
		}
		const r = dnsprov.resolve(id, length(proto ?? '') ? proto : null);
		if (r.error) push(errors, 'main: ' + r.error);
		if (!r.upstreams) continue;   // unknown provider: left out
		if (length(filter(main.dns_upstreams, (x) => x.id == id))) continue;   // one entry per provider
		push(main.dns_upstreams, { key: id + ':' + r.proto, id, proto: r.proto, upstreams: r.upstreams, bootstrap: r.bootstrap });
		for (let b in r.bootstrap) if (index(boot, b) < 0) push(boot, b);
	}
	// nothing usable: the defaults
	if (!length(main.dns_upstreams))
		for (let a in [ 'quic://dns.adguard-dns.com', 'tls://1.1.1.1', 'https://dns.google/dns-query' ]) own(a);
	if (m.dns_bootstrap == null && length(boot)) main.dns_bootstrap = boot;
	// roles and zones: a server named by its key, a provider by its id too (its protocol may have changed).
	// main.dns_backup: "<server>"; main.dns_zones: "<server> only|except <zone>..."
	const refers = (u, e) => e == u.key || (u.id != 'custom' && (e == u.id || substr(e, 0, length(u.id) + 1) == u.id + ':'));
	const backup = words(m.dns_backup ?? []);
	for (let u in main.dns_upstreams) {
		u.role = length(filter(backup, (e) => refers(u, e))) ? 'backup' : 'main';
		u.zmode = 'all'; u.zones = [];
	}
	for (let l in as_list(m.dns_zones)) {
		const w = words(l), u = filter(main.dns_upstreams, (x) => refers(x, w[0]))[0];
		if (!u) continue;   // a server no longer in the list
		if (w[1] != 'only' && w[1] != 'except') { push(errors, sprintf('main: dns_zones "%s": "only" or "except" after the server', l)); continue; }
		const zs = [];
		for (let z in slice(w, 2)) {
			const n = dns_zone(z);
			if (!n) push(errors, sprintf('main: bad DNS zone "%s"', z));
			else if (index(zs, n) < 0) push(zs, n);
		}
		if (!length(zs)) { push(errors, sprintf('main: dns_zones "%s": no zones', l)); continue; }
		u.zmode = w[1]; u.zones = zs;
	}
	if (!length(filter(main.dns_upstreams, (u) => u.role == 'main'))) {
		push(errors, 'main: every encrypted DNS server is a backup one - they are used as the main ones');
		for (let u in main.dns_upstreams) u.role = 'main';
	}
	if (!length(filter(main.dns_upstreams, (u) => u.role == 'main' && u.zmode != 'only')))
		push(errors, 'main: no main encrypted DNS server takes all names (each one only some zones): the other names go to the backup ones, else get no answer');
	const zones = [];
	for (let u in main.dns_upstreams) for (let z in u.zones) if (index(zones, z) < 0) push(zones, z);
	main.dns_zones = sort(zones);
	// the zones some server takes "only": they never leave dnsproxy (dns.write_servers)
	main.dns_pinned = filter(main.dns_zones, (z) => length(filter(main.dns_upstreams, (u) => u.zmode == 'only' && index(u.zones, z) >= 0)) > 0);
	// what dnsproxy is given (-u, -f)
	main.dns_args = dns_args(main.dns_upstreams, 'main', main.dns_zones);
	main.dns_args_backup = dns_args(main.dns_upstreams, 'backup', main.dns_zones);
	// every address (the old readers)
	for (let u in main.dns_upstreams) for (let a in u.upstreams) push(main.dns_fallback, a);
	// kept for the old readers: the first provider
	main.dns_provider = filter(main.dns_upstreams, (x) => x.id != 'custom')[0]?.id;
	main.dns_proto = filter(main.dns_upstreams, (x) => x.id != 'custom')[0]?.proto;
	if (!length(main.dns_servers)) main.dns_servers = [ '1.1.1.1', '1.0.0.1' ];
	if (main.probe_period < 1) main.probe_period = 2;
	if (main.probe_idle < main.probe_period) main.probe_idle = main.probe_period;
	if (main.probe_idle > 600) main.probe_idle = 600;
	if (main.fails < 1) main.fails = 2;
	if (!(main.rise >= 0)) main.rise = 60;
	if (main.rise > 3600) main.rise = 3600;
	if (main.probe_timeout < 2) main.probe_timeout = 2;
	if (main.probe_timeout > 30) main.probe_timeout = 30;
	if (!(main.alert_hold >= 0)) main.alert_hold = 10;
	main.marks = mark_layout(parse_mask(m.fw_mask));
	if (!main.marks) {
		push(errors, sprintf('main: bad fw_mask "%s" (0xffff shifted left by 0..12, like 0x00ffff00), the default is used', m.fw_mask));
		main.marks = mark_layout();
	}
	LAYOUT = main.marks;
	for (let x in mark_conflicts(main.marks))
		push(errors, sprintf('main: fwmark bits 0x%08x are also used by %s - set main.fw_mask to other bits', main.marks.both, x));

	const exits = [], by_name = {}, ids = {};
	c.foreach(name, 'exit', function(s) {
		const n = s['.name'];
		const id = int(s.id);
		if (!(id >= 1 && id <= 250)) { push(errors, sprintf('exit %s: id must be 1..250', n)); return; }
		if (ids[id]) { push(errors, sprintf('exit %s: id %d already used by %s', n, id, ids[id])); return; }
		const iface = s.iface ?? n;
		const dev = s.device ?? iface;
		if (!match(dev, RE_IFNAME)) { push(errors, sprintf('exit %s: bad device "%s"', n, dev)); return; }
		const ex = {
			name: n, id, iface, device: dev,
			enabled: bool(s.enabled, true),
			probe: s.probe,                  // IP to ping through the device, or http(s) URL
			label: s.label ?? n,
			// a WireGuard / AmneziaWG exit reaching its server through another exit (net.kernel_via); a proxy
			// exit's "via" is its engine's
			via: (s.via && s.via != n) ? s.via : null,
		};
		ids[id] = n;
		by_name[n] = ex;
		push(exits, ex);
	});

	const policies = [], pids = {};
	c.foreach(name, 'policy', function(s) {
		const n = s['.name'];
		const id = int(s.id);
		if (!(id >= 1 && id <= 250)) { push(errors, sprintf('policy %s: id must be 1..250', n)); return; }
		if (pids[id]) { push(errors, sprintf('policy %s: id %d already used by %s', n, id, pids[id])); return; }
		// action 'block': what the policy covers gets no internet at all (rejected at once; its domains get "no such
		// name" from dnsmasq) - the target "Block" for sites, addresses, lists and devices. It has no exits.
		// action 'direct': what it covers never goes through a tunnel (the provider's line, no mark) - "Always
		// direct" when it is first, an exception for what the policies below it would take otherwise. No exits.
		const block = s.action == 'block';
		const direct = s.action == 'direct';
		const ex = [];
		if (!block && !direct) for (let e in as_list(s.exit)) {
			if (by_name[e]) push(ex, e);
			else push(errors, sprintf('policy %s: unknown exit "%s"', n, e));
		}
		// a policy without an exit stays: its traffic is blocked (nft: pol2exit -> drop). Dropping the policy
		// would send what it covers directly - the opposite of what removing its last exit should do.
		// (the text is matched by LuCI's msg.js: "policy … has no exit - its traffic is blocked")
		if (!block && !direct && !length(ex)) push(errors, sprintf('policy %s: no valid exit', n));
		// when every exit is down: 'block' (default, fail-closed) or 'direct' (the owner chose to let it through)
		const on_down = (s.on_down == 'direct' && !block && !direct) ? 'direct' : 'block';
		// an exit above the one in use works again: 'first' (default) - back to it once it is trusted (main.rise);
		// 'stay' - the policy stays where it is while that one works (a pin or its failure moves it)
		const failback = s.failback == 'stay' ? 'stay' : 'first';
		// balance: every working exit takes a share - each site (its address) goes through one of them, the same
		// one every time while the set does not change; a pin still puts all on one exit
		const balance = s.balance == '1' && !block && !direct;
		// what decides the exit of a packet: the device and the site (default), the site, the device, the connection
		const balance_key = index([ 'dst', 'src', 'src_dst', 'conn' ], s.balance_key) >= 0 ? s.balance_key : 'src_dst';
		// the share of each exit: "<exit>=<1..10>" (1 by default)
		const weights = {};
		for (let w in as_list(s.exit_weight)) {
			const m = match(trim(w), /^([A-Za-z0-9_]+)=([0-9]+)$/);
			if (m && int(m[2]) >= 1 && int(m[2]) <= 10) weights[m[1]] = int(m[2]);
			else push(errors, sprintf('policy %s: bad exit_weight "%s" (exit=1..10)', n, w));
		}
		// the shares follow the speed each exit has shown (times its weight), see detourd adapt_check
		const balance_adapt = balance && s.balance_adapt == '1';
		// a speed test through each exit this often (minutes; 0: never - the traffic alone tells)
		let balance_test = int(s.balance_test ?? 0) || 0;
		if (balance_test < 0 || balance_test > 10080) { push(errors, sprintf('policy %s: bad balance_test "%s" (minutes, 0..10080)', n, s.balance_test)); balance_test = 0; }
		const a = split_addrs(as_list(s.dst), errors, 'policy ' + n);
		const doms = [];
		for (let d in as_list(s.domain)) {
			d = lc(trim(d));
			if (match(d, RE_DOMAIN)) push(doms, d);
			else push(errors, sprintf('policy %s: bad domain "%s"', n, d));
		}
		const devs = [];
		for (let d in as_list(s.device)) {
			if (match(d, RE_MAC)) push(devs, lc(d));
			else push(errors, sprintf('policy %s: bad device MAC "%s"', n, d));
		}
		// devices by their address (a fixed one, a subnet, devices behind another router where no MAC is seen) and
		// whole networks of the router (guest, IoT ...: their logical names; fw.apply finds the devices)
		const src = split_addrs(as_list(s.src), errors, 'policy ' + n);
		const nets = [];
		for (let x in as_list(s.network)) {
			if (match(x, /^[A-Za-z0-9_]{1,15}$/)) push(nets, x);
			else push(errors, sprintf('policy %s: bad network "%s"', n, x));
		}
		// destination ports: "443" (TCP and UDP), "udp/443", "tcp/6000-6100" - one more "or" condition
		const ports = { tcp: [], udp: [] };
		for (let x in as_list(s.port)) {
			const m = match(lc(trim(x)), /^(tcp\/|udp\/)?([0-9]{1,5})(-([0-9]{1,5}))?$/);
			const lo = m ? int(m[2]) : 0, hi = (m && m[4] != null) ? int(m[4]) : lo;
			if (!m || lo < 1 || hi > 65535 || hi < lo) { push(errors, sprintf('policy %s: bad port "%s"', n, x)); continue; }
			const spec = (hi > lo) ? sprintf('%d-%d', lo, hi) : sprintf('%d', lo);
			for (let pr in (m[1] ? [ substr(m[1], 0, 3) ] : [ 'tcp', 'udp' ]))
				if (index(ports[pr], spec) < 0) push(ports[pr], spec);
		}
		pids[id] = n;
		push(policies, {
			name: n, id, exits: ex, block, direct, on_down, failback, balance: balance && length(ex) > 1, balance_key, weights, balance_adapt, balance_test: balance_adapt ? balance_test : 0,
			enabled: bool(s.enabled, true),
			dst4: a.v4, dst6: a.v6, domains: doms, devices: devs, ports,
			src4: src.v4, src6: src.v6, networks: nets, ifdevs: [],
			// IPv6 is not tunnelled: an address policy does not know the IPv6 addresses of what it covers, so it
			// may refuse all forwarded IPv6 from where it stands in the order (devices fall back to IPv4)
			ipv6_block: !block && !direct && bool(s.ipv6_block, false),
			label: s.label ?? n,
		});
	});

	if (main.dns == 'tunnel') {
		let ok = false;
		for (let p in policies) if (p.name == main.dns_policy && !p.block && !p.direct) ok = true;
		if (!ok) { push(errors, sprintf('main: dns_policy "%s" is not a valid policy, DNS stays as is', main.dns_policy)); main.dns = 'off'; }
	}

	// the local SOCKS5 proxy (socks.uc): its port, an optional login, by the policies or all through one
	const sk = c.get_all(name, 'socks') ?? {};
	const socks = { enabled: bool(sk.enabled, false), port: int(sk.port ?? 1080), user: sk.username || null,
		pass: sk.password || null, policy: sk.policy || null, pid: null, direct: false };
	if (socks.enabled) {
		// 1024..65535 (the user cannot bind lower), not Detour's own: the DNS fallback, the engines' API and check ports
		const p = socks.port;
		if (!(p >= 1024 && p <= 65535) || p == main.dns_fallback_port || (p >= 19100 && p < 20100)) {
			push(errors, sprintf('socks: port "%s" cannot be used (1024..65535, not %d or 19100..20099)', sk.port, main.dns_fallback_port));
			socks.enabled = false;
		}
		if (!!socks.user != !!socks.pass) { push(errors, 'socks: a login needs a password, a password a login'); socks.enabled = false; }
		if (socks.policy) {
			const pp = filter(policies, (x) => x.name == socks.policy && x.enabled && !x.block)[0];
			if (!pp) { push(errors, sprintf('socks: policy "%s" is not a VPN or direct policy that is on', socks.policy)); socks.enabled = false; }
			else { socks.pid = pp.id; socks.direct = !!pp.direct; }
		}
	}

	// auto: on while a policy that is on has sites, or a domain list (its kind as set, or as detected when loaded)
	if (main.force_dns == null) {
		main.force_dns = false;
		for (let p in policies) if (p.enabled && length(p.domains)) main.force_dns = true;
		const on = {};
		for (let p in policies) if (p.enabled) on[p.name] = true;
		c.foreach(name, 'list', function(s) {
			if (main.force_dns || s.enabled == '0' || !on[s.policy]) return;
			const k = (s.kind == 'domain' || s.kind == 'cidr') ? s.kind : trim(fs.readfile(RUN + '/lists/' + s['.name'] + '.kind') ?? '');
			if (k == 'domain') main.force_dns = true;
		});
	}
	else main.force_dns = bool(main.force_dns, true);
	for (let d in main.dns_ifs)
		if (!match(d, /^[A-Za-z0-9_.-]{1,15}\*?$/) || length(d) > 15) push(errors, sprintf('main: bad dns_ifs "%s"', d));
	main.dns_ifs = filter(main.dns_ifs, (d) => match(d, /^[A-Za-z0-9_.-]{1,15}\*?$/) && length(d) <= 15);

	// IPv6 is not tunnelled. A policy that takes all IPv4 (a full tunnel) would leave all IPv6 of the home
	// network going directly: then forwarded IPv6 is rejected altogether (devices fall back to IPv4).
	if (main.ipv6_block == null) {
		main.ipv6_block = false;
		for (let p in policies)
			if (p.enabled && !p.direct) for (let a in p.dst4) if (match(a, /\/0$/)) main.ipv6_block = true;
	}
	else main.ipv6_block = bool(main.ipv6_block, false);

	const cfg = { main, exits, policies, errors, by_name, socks };
	mark_idle(cfg);
	return cfg;
};


export function exit_by_id(cfg, id) {
	for (let e in cfg.exits) if (e.id == id) return e;
	return null;
};

// the dnsproxy binary: /usr/bin (OpenWrt's package), /usr/sbin (GL.iNet's firmware ships it there); null: none
export function dnsproxy_bin() {
	for (let p in [ '/usr/bin/dnsproxy', '/usr/sbin/dnsproxy' ]) if (fs.access(p, 'x')) return p;
	return null;
};

// numeric uid of a system user, or null (nft resolves names at load time; a missing user breaks nft -f)
export function uid_of(user) {
	const pw = fs.readfile('/etc/passwd') ?? '';
	for (let l in split(pw, '\n')) {
		const f = split(l, ':');
		if (f[0] == user) return int(f[2]);
	}
	return null;
};

export function read_json(path) {
	const s = fs.readfile(path);
	if (!s) return null;
	try { return json(s); } catch (e) { return null; }
};

export function write_json(path, v) {
	const tmp = path + '.tmp';
	fs.writefile(tmp, sprintf('%J', v));
	fs.rename(tmp, path);
};

// the SSRF guard of the addresses the router fetches for others (subscriptions): the URL must not point into the router's own networks (unless allowed - lab).
// -> { private, host, port, addr }: addr is the address that was checked, curl is then pinned to it (--resolve),
// so a name cannot answer a public address here and a private one to curl
export function url_target(url) {
	const m = match(url, /^(https?):\/\/(\[[^\]]+\]|[^\/:?#@]+)(:([0-9]{1,5}))?([\/?#]|$)/);
	if (!m) return { private: true };
	const host = replace(m[2], /^\[|\]$/g, '');
	const port = m[4] ? int(m[4]) : (m[1] == 'http' ? 80 : 443);
	let addrs = [], name = false;
	if (index(host, ':') >= 0) addrs = [ lc(host) ];
	else if (match(lc(split(host, '.')[-1]), /^(0x[0-9a-f]*|[0-9]+)$/)) {
		// an address: only the usual a.b.c.d - curl also reads 2130706433, 0177.0.0.1 or 0x7f.1 (as 127.0.0.1)
		const q = match(host, /^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$/);
		if (!q || length(filter(slice(q, 1), (x) => int(x) > 255))) return { private: true };
		addrs = [ host ];
	}
	else {
		name = true;
		// a name: every address it has (the answer lines, "Address: x"; the server's own line has a tab and :53)
		const r = run(sprintf('nslookup %s 127.0.0.1 2>/dev/null', shq(host)));
		for (let l in split(r.out, '\n')) {
			const a = match(l, /^Address: ([0-9a-fA-F.:]+)\s*$/);
			if (a) push(addrs, lc(a[1]));
		}
		if (!length(addrs)) return { private: false, host, port };   // no address: curl finds none either
	}
	const priv = (h) => !!match(h, /^(127\.|10\.|192\.168\.|169\.254\.|0\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|172\.(1[6-9]|2[0-9]|3[01])\.)/) ||
		!!match(h, /^(::1?|::ffff:.*|fe[89ab].*|f[cd].*)$/);
	// any private address of a name counts: curl may take that one
	if (length(filter(addrs, priv)) || host == 'localhost') return { private: true, host, port };
	// curl is pinned to the address checked (IPv4 first), so the name cannot answer otherwise to it
	if (!name) return { private: false, host, port };
	const v4 = filter(addrs, (a) => index(a, ':') < 0);
	const addr = v4[0] ?? addrs[0];
	return { private: false, host, port, addr: (index(addr, ':') >= 0) ? '[' + addr + ']' : addr };
};

// a callback for uloop / ubus that cannot end the daemon (an exception there ends uloop.run(), and the daemon with it):
// the error is logged instead
export function safe(what, cb) {
	return function(...a) {
		try { return cb(...a); } catch (x) { log(sprintf('error in %s: %s', what, x)); return null; }
	};
};

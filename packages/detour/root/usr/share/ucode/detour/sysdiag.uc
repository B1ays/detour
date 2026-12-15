// "System" (Settings → System): what Detour and the programs it runs take - memory (each process: its own
// memory and the code of its program, counted once for all its processes; Detour's files in /tmp, which are RAM
// too; the kernel's tables, estimated), flash (the packages of the components, /etc/detour), the tables that
// grow with the lists, the processes. Read-only, all local: /proc, df/du, apk's local database.
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { run, RUN } from 'detour.core';
import * as listmem from 'detour.listmem';
import * as pkgs from 'detour.pkgs';
import * as dns from 'detour.dns';

// the programs that are Detour's or that it runs: exe -> group (LuCI names the groups)
const PROGS = {
	'/usr/bin/xray': 'engines', '/usr/bin/sing-box': 'engines', '/usr/bin/trusttunnel_client': 'engines',
	'/opt/trusttunnel_client/trusttunnel_client': 'engines',
	'/usr/sbin/dnsmasq': 'dns', '/usr/bin/dnsproxy': 'dns',
	'/usr/bin/hev-socks5-server': 'socks',
	'/usr/sbin/nlbwmon': 'traffic', '/usr/bin/tcpdump': 'traffic', '/usr/sbin/tcpdump': 'traffic',
};
// kernel memory per entry, rounded up (listmem: a CIDR ~90 B in a hash set; a conntrack entry ~320 B with its slab)
const CT_ENTRY = 320;

function kb_field(t, k) { const m = match(t, regexp('\\n' + k + ':[ \t]+([0-9]+) kB')); return m ? int(m[1]) * 1024 : 0; }
function num_field(t, k) { const m = match(t, regexp('\\n' + k + ':[ \t]+([0-9]+)')); return m ? int(m[1]) : 0; }
function first_line(f) { return trim(split(fs.readfile(f) ?? '', '\n')[0] ?? ''); }

// the exit an engine's config serves, by its label (a group's engine: the group's exit)
function engine_labels() {
	const c = cursor(), dev = {}, out = {};
	c.foreach('detour', 'exit', (e) => { dev[e.device ?? e.iface ?? e['.name']] ??= e.label ?? e['.name']; });
	c.foreach('detour', 'engine', (s) => { out[s['.name']] = dev[s.device] ?? s['.name']; });
	return out;
}

// bytes under a path (du: a dir of many small files; its blocks, as tmpfs holds them)
function du(p) {
	if (!fs.access(p)) return 0;
	const m = match(run('du -sk ' + p + ' 2>/dev/null').out ?? '', /^([0-9]+)/);
	return m ? int(m[1]) * 1024 : 0;
}

function procs() {
	const up = +(split(first_line('/proc/uptime'), ' ')[0] ?? 0), hz = 100;
	const labels = engine_labels(), out = [];
	for (let d in fs.glob('/proc/[0-9]*') ?? []) {
		const exe = fs.readlink(d + '/exe');
		if (!exe) continue;
		const cmd = join(' ', split(fs.readfile(d + '/cmdline') ?? '', '\u0000'));
		let group = PROGS[exe], name = replace(exe, /^.*\//, ''), detail = null;
		if (!group && match(exe, /\/ucode$/) && match(cmd, /\/usr\/sbin\/detourd/)) { group = 'daemon'; name = 'detourd'; }
		if (!group) continue;
		let m = match(cmd, /\/engines\/([A-Za-z0-9_]+)\.(json|toml)/);
		if (m) detail = labels[m[1]] ?? m[1];
		else if ((m = match(cmd, / -i ([^ ]+)/)) && name == 'tcpdump') detail = m[1];
		const st = fs.readfile(d + '/status') ?? '';
		// stat: the fields after the name in parentheses (it may hold spaces): utime 14, stime 15, starttime 22
		const sf = split(replace(fs.readfile(d + '/stat') ?? '', /^.*\) /, ''), ' ');
		push(out, { pid: int(replace(d, /^.*\//, '')), name, exe, group, detail,
			anon: kb_field('\n' + st, 'RssAnon') + kb_field('\n' + st, 'RssShmem'), file: kb_field('\n' + st, 'RssFile'),
			threads: num_field('\n' + st, 'Threads'),
			cpu: (int(sf[11] ?? 0) + int(sf[12] ?? 0)) / hz, uptime: max(0, up - int(sf[19] ?? 0) / hz) });
	}
	return out;
}

function meminfo() {
	const t = '\n' + (fs.readfile('/proc/meminfo') ?? '');
	return { total: kb_field(t, 'MemTotal'), avail: kb_field(t, 'MemAvailable') };
}

// the entries the lists put in the kernel and in dnsmasq (their counts, as the lists keep them)
function list_entries() {
	const c = cursor(), out = { domain: 0, cidr: 0, lists: 0 };
	for (let f in fs.glob(RUN + '/lists/*.data') ?? []) {
		const name = replace(replace(f, /^.*\//, ''), /\.data$/, '');
		if (c.get('detour', name) != 'list') continue;
		const cur = listmem.current(name);
		out.lists++;
		if (cur.kind == 'cidr') out.cidr += cur.n; else out.domain += cur.n;
	}
	return out;
}

function nft_sets() {
	const o = run("nft list sets table inet detour 2>/dev/null | grep -c '^\\s*set '").out ?? '';
	return int(trim(o)) || 0;
}

export function state() {
	const mem = meminfo(), ps = procs(), le = list_entries();
	// the code of a program: in memory once for all its processes (the largest share any of them maps)
	const code = {};
	for (let p in ps) if (p.file > (code[p.exe]?.bytes ?? 0)) code[p.exe] = { name: p.name, group: p.group, bytes: p.file, procs: 0 };
	for (let p in ps) code[p.exe].procs++;
	// files in RAM: Detour's run dir, its files in every dnsmasq instance's conf-dir
	let rules = 0;
	for (let d in dns.confdirs()) for (let f in fs.glob(d + '/detour*') ?? []) rules += fs.stat(f)?.size ?? 0;
	const ct = { count: int(first_line('/proc/sys/net/netfilter/nf_conntrack_count')), max: int(first_line('/proc/sys/net/netfilter/nf_conntrack_max')) };
	const kernel = le.cidr * listmem.COST.cidr + ct.count * CT_ENTRY;
	// flash: the components' packages as apk counts them, Detour's data
	const fl = pkgs.sizes();
	const tmpfs = match(run('df -k /tmp 2>/dev/null | tail -n 1').out ?? '', /([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+[0-9]+%/);
	return {
		ts: time(), uptime: +(split(first_line('/proc/uptime'), ' ')[0] ?? 0), load: split(first_line('/proc/loadavg'), ' ')[0],
		mem, procs: ps, code: values(code),
		files: { run: du(RUN), rules },
		kernel: { bytes: kernel, cidr: le.cidr, conntrack: ct },
		tables: { conntrack: ct, sets: nft_sets(), cidr: le.cidr, domains: le.domain, lists: le.lists,
			tmp: tmpfs ? { total: int(tmpfs[1]) * 1024, used: int(tmpfs[2]) * 1024 } : null },
		flash: { components: fl.components, data: { lists: du('/etc/detour/lists'), all: du('/etc/detour') }, space: fl.space }
	};
};

// Bring the routing core up/down without the daemon (early boot, uninstall, CLI).
'use strict';

import * as fs from 'fs';
import * as core from 'detour.core';
import * as nft from 'detour.nft';
import * as net from 'detour.net';
import * as dns from 'detour.dns';
import * as auth from 'detour.auth';
import { cursor } from 'uci';

const ACTIVE = core.RUN + '/active.json';
const PINS = core.PERSIST + '/pins.json';
const DOMSAVE = core.PERSIST + '/dom.save';
const GOOD = core.PERSIST + '/ruleset.good';   // the last ruleset nft accepted, for a boot with a broken config

// -t: without the sets' elements (the big lists)
function table_present() { return core.run('nft -t list table inet detour').code == 0; }

export function pins() { return core.read_json(PINS) ?? {}; };
export function save_pins(p) { fs.mkdir(core.PERSIST); core.write_json(PINS, p); };

// policy id -> exit id. Kept across reloads; first boot: pinned exit, else the first exit.
// fresh: as at boot, without what the running daemon has chosen (for the saved "last good" rules).
// A policy without exits has no entry: its traffic is blocked (nft.render).
export function active_map(cfg, fresh) {
	const saved = fresh ? {} : (core.read_json(ACTIVE) ?? {});
	const pn = pins();
	const out = {};
	for (let p in cfg.policies) {
		if (!length(p.exits)) continue;
		let eid = null;
		const s = saved['' + p.id];
		for (let n in p.exits) if (cfg.by_name[n].id == s) eid = s;
		if (!eid && pn[p.name] && index(p.exits, pn[p.name]) >= 0) eid = cfg.by_name[pn[p.name]].id;
		if (!eid) eid = cfg.by_name[p.exits[0]].id;
		out['' + p.id] = eid;
	}
	return out;
};

export function save_active(m) { fs.mkdir(core.RUN); core.write_json(ACTIVE, m); };

// system users whose traffic always goes direct (never classified): the DNS fallback resolver, the direct
// attempt of notifications ("VPN is down" must not run into the dead tunnel), and whoever main.bypass_user
// names - other packages put their own users there (owrt-extras vps-panel: its tunnel to the VPS)
export function skip_uid(cfg) {
	const out = [];
	const add = (u) => { const id = core.uid_of(u); if (id != null && index(out, id) < 0) push(out, id); };
	if (cfg.main.dns == 'tunnel' || cfg.main.dns == 'encrypted') add('dnsproxy');
	add('dtnotify');
	let extra = cursor().get('detour', 'main', 'bypass_user') ?? [];
	if (type(extra) != 'array') extra = split(trim(extra), /[ \t]+/);
	for (let u in extra) if (match(u, /^[a-z_][a-z0-9_-]*$/)) add(u);
	return out;
};

// a network's device as its config names it (option device; the old "type bridge" made br-<name>): at boot, before
// netifd runs (detour-fw START 18, the network 20), netifd does not answer - without it the network's traffic would
// go unmarked, directly, until the daemon came up (UP-01). Sets by name take a device that does not exist yet.
function uci_device(c, n) {
	const s = c.get_all('network', n);
	if (s?.['.type'] != 'interface') return null;
	if (type(s.device) == 'string' && match(s.device, /^[A-Za-z0-9_.@-]+$/) && substr(s.device, 0, 1) != '@') return s.device;
	if (s.type == 'bridge') return 'br-' + n;
	return null;
}

// the networks of the policies (logical names: guest, iot ...) -> their devices, from netifd now, else from the config
function resolve_networks(cfg) {
	const dev = {};
	let c = null;
	for (let p in cfg.policies) {
		p.ifdevs = [];
		for (let n in p.networks) {
			if (!(n in dev)) {
				let st = null;
				try { st = json(core.run('ubus call network.interface.' + n + ' status 2>/dev/null').out); } catch (e) { st = null; }
				dev[n] = st?.l3_device ?? st?.device ?? null;
				if (!dev[n]) { c ??= cursor(); dev[n] = uci_device(c, n); }
			}
			if (dev[n]) { if (index(p.ifdevs, dev[n]) < 0) push(p.ifdevs, dev[n]); }
			else push(cfg.errors, sprintf('policy %s: network "%s" has no device now (missing or down)', p.name, n));
		}
	}
}

// full (re)apply; returns { ok, errors[], dns_restart }
export function apply(cfg, active) {
	resolve_networks(cfg);
	dns.prepare(cfg);
	active ??= active_map(cfg);
	const uids = skip_uid(cfg);
	const doh = cfg.main.doh_block ? dns.doh_list() : null;
	const text = nft.render(cfg, active, { skip_uid: uids, stale: nft.stale(cfg), doh });
	const r = nft.apply(text);
	const errors = [ ...cfg.errors ];
	if (r.code != 0) {
		push(errors, 'nft: ' + trim(r.out));
		// nft takes the rules whole or not at all. With a table in place the previous rules keep working;
		// with none (boot) there would be no kill-switch: the last rules that did load are better than that.
		if (!table_present() && fs.access(GOOD)) {
			const g = core.run('nft -f ' + GOOD);
			push(errors, (g.code == 0) ? 'the last working rules are loaded instead - fix the configuration'
				: 'the last working rules did not load either: ' + trim(g.out));
		}
	}
	else {
		// the same rules for an empty table (no removals of old objects, exits as chosen at boot); flash is
		// written only when they change
		const good = nft.render(cfg, active_map(cfg, true), { skip_uid: uids, doh });
		// not rules that miss a network of a policy (its device not known now): the saved ones may have it
		const partial = length(filter(cfg.errors, (x) => index(x, 'has no device now') >= 0)) > 0;
		if (!partial && fs.readfile(GOOD) != good) {
			fs.mkdir(core.PERSIST);
			fs.writefile(GOOD + '.tmp', good);
			fs.rename(GOOD + '.tmp', GOOD);
		}
	}
	// through the tunnel works on dnsmasq alone (dnsproxy only encrypts the fallback while its exits are down);
	// encrypted needs dnsproxy - without it the router keeps the provider's DNS (LuCI does not offer it then)
	// main.dns_plain_fallback off: no open DNS instead - the names are not looked up (dns.write_servers)
	if (dns.managed(cfg) && !core.dnsproxy_bin()) {
		const strict = !cfg.main.dns_plain;
		if (cfg.main.dns == 'encrypted')
			push(errors, strict ? 'encrypted router DNS: dnsproxy is not installed - no name is looked up (plain DNS is off)'
				: 'encrypted router DNS: dnsproxy is not installed - the router uses the provider DNS, unencrypted');
		else if (strict)
			push(errors, 'router DNS through the tunnel: dnsproxy is not installed - the names of the VPN servers are not looked up (plain DNS is off)');
	}
	net.sync_rules(cfg);
	net.discard6(true);
	for (let e in cfg.exits) (e.enabled ? net.ensure_route(e) : net.drop_route(e));
	save_active(active);

	// the upstreams first (the conf names their file), then the conf: a dnsmasq that starts meanwhile finds both.
	// tunnel: the daemon switches to the encrypted servers while the policy's exits are down; encrypted: always
	// them (the daemon falls back to the provider's DNS while they are all silent, main.dns_plain_fallback)
	let srv = false;
	if (dns.managed(cfg)) { for (let d in dns.confdirs()) fs.mkdir(d); srv = dns.write_servers(cfg, cfg.main.dns); }
	let restart = dns.write_conf(cfg);
	if (dns.legacy_uci_cleanup()) restart = true;
	// the servers-file alone changed (an engine's servers): re-read without a restart
	if (srv && !restart && core.run('pidof dnsmasq').code == 0) dns.hup();
	return { ok: r.code == 0, errors, dns_restart: restart };
};

// lists to load - or leftovers of removed ones: lists-update also cleans up (the dnsmasq file of the last
// removed list kept answering for its domains - a removed "Block" list kept blocking)
export function has_lists() {
	let n = 0;
	cursor().foreach('detour', 'list', () => { n++; });
	return n > 0 || length(fs.glob('/tmp/dnsmasq*.d/detour-list-*.conf') ?? []) > 0 || length(fs.glob('/tmp/dnsmasq*.d/detour-block-*.conf') ?? []) > 0 || length(fs.glob(core.RUN + '/lists/*.data') ?? []) > 0;
};

// early boot (START before dnsmasq): table + sets exist before dnsmasq starts filling them
export function start() {
	const cfg = core.load();
	if (!cfg.main.enabled) {
		// switched off = everything goes directly: nothing of ours stays in the path (the domain sets are
		// saved for the next switch-on), dnsmasq is back on its own upstreams
		if (table_present()) {
			fs.mkdir(core.PERSIST);
			nft.save_dom(cfg, DOMSAVE);
			nft.remove_table();
			net.remove_all();
		}
		let restart = dns.remove_conf();
		if (dns.legacy_uci_cleanup()) restart = true;
		if (restart && core.run('pidof dnsmasq').code == 0) dns.restart();
		return { ok: true, errors: [ 'disabled' ] };
	}
	let res;
	try { res = apply(cfg); }
	catch (x) {
		// a fault before the rules (the config, the DNS files): at boot no table would stay - the saved rules instead
		res = { ok: false, errors: [ 'start: ' + x ], dns_restart: false };
		if (!table_present() && fs.access(GOOD)) {
			const g = core.run('nft -f ' + GOOD);
			push(res.errors, (g.code == 0) ? 'the last working rules are loaded instead - fix the configuration'
				: 'the last working rules did not load either: ' + trim(g.out));
		}
	}
	if (res.ok) nft.restore_dom(DOMSAVE);
	// big lists: from RAM or the flash snapshot, no downloads (boot: before dnsmasq and WAN)
	if (res.ok && has_lists()) core.run('/usr/libexec/detour/lists-update --restore');
	// at boot dnsmasq starts after us and reads the files itself; later (install, upgrade) it must restart
	if (res.dns_restart && core.run('pidof dnsmasq').code == 0) dns.restart();
	for (let e in res.errors) core.log('fw: ' + e);
	return res;
};

// shutdown and reboot: the domain sets saved, the table and the rules left in place - taken down before the network
// stops (STOP 89, the network 90), they would let the devices' traffic go directly for the last moments
export function save() {
	if (!table_present()) return;
	fs.mkdir(core.PERSIST);
	nft.save_dom(core.load(), DOMSAVE);
};

export function stop(keep_dom) {
	const cfg = core.load();
	if (keep_dom) { fs.mkdir(core.PERSIST); nft.save_dom(cfg, DOMSAVE); }
	nft.remove_table();
	net.remove_all();
};

// leave a stock router: no table, no rules, dnsmasq back to its own upstreams
export function purge() {
	stop(false);
	net.remove_all(true);      // the table names leave rt_tables too

	let restart = dns.remove_conf();
	if (dns.legacy_uci_cleanup()) restart = true;
	fs.unlink(DOMSAVE);
	fs.unlink(GOOD);
	fs.unlink(ACTIVE);
	if (restart) dns.restart();
	auth.restore();
	auth.ssh_apply(false);
};

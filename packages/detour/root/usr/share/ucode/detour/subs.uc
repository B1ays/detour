// Subscriptions (stock: subs-lib.sh / subs-update.sh): a provider URL that returns the current server list.
//   config subscription 'prov'
//     option url 'https://…'          # a credential: never logged, passed to curl through a file
//     option user_agent 'v2rayNG/2.3.15'   # many panels pick the format by the client; none: the clients below are
//                                      # tried in turn until one gets servers (the one that did is tried first next time)
//     option hwid '…'                  # optional x-hwid (panels that count devices); 'auto': made from the router's MAC
//                                      # and model, the same every time. With it the device headers go along too
//     list country 'DE'                # only servers of these countries (a flag in the name, or a code at its start)
//     list exclude_country 'RU'        # not these
//     list exclude 'Russia'            # not servers whose name has one of these words (case does not matter)
//     option via 'warp1'               # optional: the servers are reached through another exit
//     list skip '<server key>'         # servers turned off in LuCI (engines.server_key: name|address:port)
//     list manual '<server key>'       # servers only by hand: out of the automatic choice, can be chosen (the exit's pick)
//     option max '100'                 # at most this many servers (the first ones of the list); default 100
//     option engine 'xray'             # singbox (default) | xray: what runs the servers
// One exit per subscription: an engine whose servers form a group (a working, fast one is picked and
// re-checked: sing-box urltest, Xray observatory + balancer). Formats: base64 or plain share links, a sing-box
// config (outbounds), Xray configs (one, or a list of them - a whole config per server, its name in "remarks"). Each engine gets what it can run; the rest is skipped, saying why.
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { run, shq, log, RUN, PERSIST, clean_label, url_target } from 'detour.core';
import * as links from 'detour.links';
import * as engines from 'detour.engines';
import * as autorules from 'detour.autorules';
import * as tt from 'detour.tt';

const SDIR = RUN + '/subs';
const XRAY_SKIP = [ 'freedom', 'blackhole', 'dns', 'loopback' ];   // Xray outbounds that are no server
const PROXY_TYPES = [ 'vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'hysteria', 'tuic', 'wireguard', 'anytls', 'shadowtls' ];

// code: a stable key LuCI translates (the message stays English for the CLI and the log)
// what the provider said about the subscription itself (headers subscription-userinfo, profile-update-interval)
// survives a failed update: it is carried over from the previous status
// ua: the client that got the servers (kept too: it is tried first next time); filtered: servers the filters left out;
// over: servers past the limit (max) left out; excluded: servers turned off in LuCI (list skip)
function status(name, ok, count, msg, code, skipped, info, extra) {
	fs.mkdir(RUN); fs.mkdir(SDIR);
	const f = sprintf('%s/%s.status', SDIR, name);
	let prev = null;
	try { prev = json(fs.readfile(f) ?? 'null'); } catch (e) { }
	if (info == null) info = prev?.info;
	fs.writefile(f, sprintf('%J\n', { name, ok, count, skipped: skipped ?? 0, code, ts: time(), message: msg, info,
		ua: extra?.ua ?? prev?.ua, filtered: extra?.filtered ?? 0, over: extra?.over ?? 0, max: extra?.max, excluded: extra?.excluded ?? 0 }));
}

// Clients the panels know (Remnawave, Marzban, 3x-ui and others choose the format, and sometimes whether to answer at
// all, by the User-Agent). sing-box gets a JSON config, the others share links - both are read.
// (luci-app-detour exits.js SUB_UAS: the same list, offered in the subscription's settings). As the apps present
// themselves (their sources; checked 2026-12): the panels pick the format by the start of it - Hiddify and the
// sing-box apps (SFA) get a sing-box config, the others share links or Xray JSON. Update the versions with releases.
const UAS = [ 'v2rayNG/2.3.15', 'v2rayN/7.25.6', 'Happ/4.8.14', 'HiddifyNext/5.9.15 (android) like ClashMeta v2ray sing-box',
	'SFA (sing-box 1.14.7; language en_US)', 'Streisand/2.0' ];

// what the router says about itself with a device id (Remnawave's HWID headers)
function device() {
	const model = trim(fs.readfile('/tmp/sysinfo/model') ?? '') || 'OpenWrt';
	const rel = match(fs.readfile('/etc/openwrt_release') ?? '', /DISTRIB_RELEASE='([^']*)'/)?.[1] ?? '';
	let mac = '';
	for (let d in [ 'br-lan', 'eth0', 'lan' ]) { mac = trim(fs.readfile('/sys/class/net/' + d + '/address') ?? ''); if (length(mac)) break; }
	return { model, rel, mac };
}
function hwid_of(s, dev) {
	if (s.hwid != 'auto') return s.hwid;
	const h = trim(run(sprintf('printf %%s %s | md5sum', shq(dev.mac + '-' + dev.model))).out ?? '');
	return substr(h, 0, 32);
}

// the country of a server from its name: a flag (two regional indicator letters, 4 bytes each in UTF-8) or a
// two-letter code at its start ("DE-1", "[NL] Amsterdam")
export function country_of(name) { return autorules.country_of(name); };

// the subscription's filters: { country: [..], exclude_country: [..], exclude: [..] } (codes upper case, words lower)
function filters_of(s) {
	const l = (v) => filter(map((type(v) == 'array') ? v : (v ? split(v, /[ ,]+/) : []), (x) => trim(x)), length);
	return { country: map(l(s.country), uc), exclude_country: map(l(s.exclude_country), uc), exclude: map(l(s.exclude), lc) };
}
// a server passes: its country (when only some are wanted, one that has none does not pass) and the words
export function passes(f, name) {
	const c = country_of(name);
	if (length(f.country) && index(f.country, c) < 0) return false;
	if (c && index(f.exclude_country, c) >= 0) return false;
	const n = lc(name ?? '');
	for (let w in f.exclude) if (index(n, w) >= 0) return false;
	return true;
};

// subscription-userinfo: upload=1; download=2; total=3; expire=1700000000 (bytes, unix time; 0 or absent = none)
export function parse_headers(text) {
	let info = null;
	for (let l in split(text ?? '', /\r?\n/)) {
		const m = match(trim(l), /^([A-Za-z-]+):[ \t]*(.*)$/);
		if (!m) continue;
		const k = lc(m[1]);
		if (k == 'subscription-userinfo') {
			info ??= {};
			for (let kv in split(m[2], ';')) {
				const x = match(trim(kv), /^(upload|download|total|expire)=([0-9.eE+]+)$/);
				if (x) info[x[1]] = int(+x[2]);
			}
		}
		else if (k == 'profile-update-interval' && match(m[2], /^[0-9]+$/)) {
			info ??= {};
			info.update_hours = int(m[2]);
		}
	}
	return info;
};


// -> the servers in the engine's own form: sing-box outbounds, or Xray ones (etype 'xray'); what the engine
// cannot run is left out, saying why
export function parse_body(body, etype) {
	const xray = etype == 'xray';
	body = trim(body ?? '');
	let j = null;
	if (substr(body, 0, 1) == '{' || substr(body, 0, 1) == '[') try { j = json(body); } catch (e) { }
	const out = [], skipped = [], names = [];
	// one server for the engine: sing-box takes it as it is (what only Xray reads dropped), Xray converted
	const take = function(o, label) {
		// a heading in the list ("⬇️ Fastest", its address a bare number like "120"): no server
		const h = o.server ?? '';
		if (!match(h, /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) && index(h, ':') < 0 && !match(h, /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*\.[A-Za-z][A-Za-z0-9-]*$/)) {
			push(skipped, sprintf('%s: not a server (the address "%s")', label ?? '?', h));
			return;
		}
		if (xray) {
			const x = links.to_xray(o);
			if (x.error) { push(skipped, sprintf('%s: %s', label ?? o.server, x.error)); return; }
			push(out, x.xray);
		}
		else {
			const why = links.singbox_why(o);
			if (why) { push(skipped, sprintf('%s: %s, needs Xray', label ?? o.server, why)); return; }
			push(out, links.for_singbox(o));
		}
		push(names, clean_label(label));
	};
	// Xray configs (v2rayN, Happ, Streisand: a JSON list, a config per server): of each the server it goes out
	// through - the outbound "proxy", else the first proxy one that no other dials through - with the servers it
	// is reached through (sockopt.dialerProxy, the old proxySettings: links.xray_chain)
	const cfgs = (type(j) == 'array') ? j : (type(j) == 'object' ? [ j ] : []);
	const is_xray = (c) => type(c) == 'object' && type(c.outbounds) == 'array' && length(filter(c.outbounds, (o) => type(o) == 'object' && o.protocol != null));
	if (length(cfgs) && length(filter(cfgs, is_xray))) {
		for (let i = 0; i < length(cfgs); i++) {
			const c = cfgs[i];
			if (!is_xray(c)) continue;
			const hops = links.xray_hop_tags(c.outbounds);
			const obs = filter(c.outbounds, (o) => type(o) == 'object' && index(XRAY_SKIP, o.protocol) < 0 && o.protocol != null);
			const label = c.remarks ?? c.remark ?? obs[0]?.tag ?? sprintf('#%d', i + 1);
			if (!length(obs)) { push(skipped, sprintf('%s: no server', label)); continue; }
			const main = filter(obs, (o) => o.tag == 'proxy')[0] ?? filter(obs, (o) => !hops[o.tag])[0] ?? obs[0];
			const xc = links.xray_chain(c.outbounds, main);
			if (xc.error) { push(skipped, sprintf('%s: %s', label, xc.error)); continue; }
			const r = links.from_xray(xc.xray);
			if (r.error) { push(skipped, sprintf('%s: %s', label, r.error)); continue; }
			take(r.outbound, label);
		}
		return { outbounds: out, skipped, names };
	}
	if (j) {
		// sing-box outbounds; one that another dials through ("detour") is that one's entry point, not a server of
		// its own - unless a group (selector, urltest) lists it too
		const list = (type(j) == 'array') ? j : (j.outbounds ?? []);
		const hops = links.singbox_hop_tags(list), grouped = {};
		for (let o in list) if (type(o) == 'object' && type(o.outbounds) == 'array') for (let t in o.outbounds) grouped[t] = true;
		for (let o in list) {
			if (type(o) == 'object' && index(PROXY_TYPES, o.type) >= 0) {
				if (hops[o.tag] && !grouped[o.tag]) continue;
				const r = links.singbox_chain(list, o);
				if (r.error) { push(skipped, sprintf('%s: %s', o.tag ?? o.server, r.error)); continue; }
				take(r.outbound, o.tag);
			}
			else if (type(o) == 'object' && !hops[o.tag] && index([ 'direct', 'block', 'dns', 'selector', 'urltest' ], o.type) < 0) push(skipped, o.type);
		}
		return { outbounds: out, skipped, names };
	}
	if (index(body, '://') < 0) {   // base64 (also url-safe, unpadded)
		let b = replace(replace(replace(body, /\s+/g, ''), /-/g, '+'), /_/g, '/');
		while (length(b) % 4) b += '=';
		const d = b64dec(b);
		if (d && index(d, '://') >= 0) body = d;
	}
	for (let l in split(body, /\r?\n/)) {
		l = trim(l);
		if (!length(l) || index(l, '://') < 0) continue;
		const r = links.parse(l);
		if (r.error) { push(skipped, r.error); continue; }
		take(r.outbound, r.remark);
	}
	return { outbounds: out, skipped, names };
};

// one update of a subscription at a time (cron, the daemon and LuCI may all ask): a lock directory, taken
// over when it is older than any update can last
function lock(name) {
	fs.mkdir(RUN); fs.mkdir(SDIR);
	const d = sprintf('%s/%s.lock', SDIR, name);
	if (fs.mkdir(d)) return d;
	const st = fs.stat(d);
	if (st && time() - st.mtime > 180) { fs.rmdir(d); if (fs.mkdir(d)) return d; }
	return null;
}

// One request of the subscription as a client (ua). Redirects are followed here, not by curl: every hop is checked (a
// public URL must not redirect into the router's networks) and pinned to the address that was checked.
// -> { code, body, info } | { error } (a private address) | { unreachable: true } (no connection at all)
function download(name, s, url, ua, hwid, dev) {
	fs.mkdir(RUN); fs.mkdir(SDIR);
	const k = sprintf('%s/%s.curl', SDIR, name);
	const body_f = sprintf('%s/%s.body', SDIR, name);
	const head_f = sprintf('%s/%s.head', SDIR, name);
	const q = (v) => replace('' + v, /["\\\r\n]/g, '');
	let cur = url, r = null;
	for (let hop = 0; ; hop++) {
		const t = url_target(cur);
		if (s.allow_private != '1' && t.private) return { error: 'the URL points into a private network' };
		fs.writefile(k, ''); fs.chmod(k, 0600);
		let cfg = sprintf('url = "%s"\nuser-agent = "%s"\n', replace(cur, '"', '%22'), q(ua));
		if (hwid) {
			cfg += sprintf('header = "x-hwid: %s"\n', q(hwid));
			cfg += sprintf('header = "x-device-os: OpenWrt"\nheader = "x-ver-os: %s"\nheader = "x-device-model: %s"\n', q(dev.rel), q(dev.model));
		}
		if (t.addr) cfg += sprintf('resolve = "%s:%d:%s"\n', t.host, t.port, t.addr);
		fs.writefile(k, cfg);
		r = run(sprintf("curl -fsS --compressed --connect-timeout 15 -m 40 -K %s -D %s -o %s -w '%%{http_code} %%{redirect_url}'", k, head_f, body_f));
		fs.unlink(k);
		const w = match(trim(r.out ?? ''), /^([0-9]{3}) ?(.*)$/);
		if (r.code == 0 && w && match(w[1], /^30[12378]$/) && match(w[2], /^https?:\/\/\S+$/)) {
			if (hop >= 5) { r = { code: 1 }; break; }
			cur = w[2];
			continue;
		}
		break;
	}
	const body = fs.readfile(body_f);
	const heads = split(fs.readfile(head_f) ?? '', /\r?\n\r?\n/);
	let info = null;
	for (let h in heads) if (length(trim(h))) info = parse_headers(h);
	fs.unlink(body_f); fs.unlink(head_f);
	// curl: 6 no name, 7 no connection, 28 timeout, 35 TLS cut
	if (index([ 6, 7, 28, 35 ], r.code) >= 0) return { unreachable: true, code: r.code };
	return { code: r.code, body, info };
}

// a subscription exit's servers the filters let through (all_file): written by every update, read by the choice
function write_all(xn, data) {
	const f = engines.all_file(xn);
	fs.mkdir(fs.dirname(f));
	fs.writefile(f + '.tmp', ''); fs.chmod(f + '.tmp', 0600);
	fs.writefile(f + '.tmp', sprintf('%J\n', data));
	fs.rename(f + '.tmp', f);
}
function read_all(xn) {
	try { return json(fs.readfile(engines.all_file(xn)) ?? 'null'); } catch (e) { return null; }
}
function as_list(v) { return type(v) == 'array' ? v : (v == null ? [] : [ '' + v ]); }

// A panel can hand out another of a server's Reality short ids (and spiderX) on each fetch: the server takes any of
// its short ids, so a new one alone is no reason to restart the engine (it cut the exit's connections and moved the
// policies to their spare exits for a few seconds - a user's report: 8 short ids on the server, a restart at every
// update). A server equal but for those keeps the ones running - while the exit works: one that fails takes the
// provider's (the old short id may be gone from the server). -> the servers kept so
function ephemeral(o) {
	const t = o?.tls?.reality, x = o?.streamSettings?.realitySettings;
	return { sid: t ? t.short_id : x?.shortId, spx: x ? x.spiderX : o?._x?.spx };
}
function set_ephemeral(o, v) {
	if (o?.tls?.reality) o.tls.reality.short_id = v.sid;
	else if (o?.streamSettings?.realitySettings) { o.streamSettings.realitySettings.shortId = v.sid; o.streamSettings.realitySettings.spiderX = v.spx; }
	if (o?._x && !o?.streamSettings) o._x.spx = v.spx;
}
function exit_works(xn) {
	const r = run('ubus -t 10 call detour status');
	let st = null;
	try { st = json(r.out ?? 'null'); } catch (e) {}
	for (let e in st?.exits ?? []) if (e.name == xn) return !!e.healthy;
	return false;
}
function keep_running(xn, outs, names) {
	let old = null, oldnames = null;
	try { old = json(fs.readfile(sprintf('%s/engines/%s.json', PERSIST, xn)) ?? 'null'); oldnames = json(fs.readfile(engines.names_file(xn)) ?? 'null'); } catch (e) {}
	if (type(old) == 'object') old = [ old ];
	if (type(old) != 'array' || type(oldnames) != 'array') return 0;
	const by = {};
	for (let i = 0; i < length(old); i++) by[engines.server_key(old[i], oldnames[i])] = old[i];
	let kept = 0, works = null;
	for (let i = 0; i < length(outs); i++) {
		const o = by[engines.server_key(outs[i], names[i])];
		if (!o) continue;
		const a = ephemeral(o), b = ephemeral(outs[i]);
		if (a.sid == b.sid && a.spx == b.spx) continue;
		const n = json(sprintf('%J', outs[i]));
		set_ephemeral(n, a);
		if (sprintf('%J', n) != sprintf('%J', o)) continue;
		works ??= exit_works(xn);
		if (!works) return 0;
		outs[i] = n; kept++;
	}
	return kept;
}

// the servers chosen in LuCI (list skip: the keys of the servers turned off - a new server of the provider comes in
// chosen; one renamed is a new one), then the limit; the engine's file, the exit, the status
// the servers as the engine takes them (engines.test: its own check of a config): { outs, names, dropped } | { error }
function engine_check(etype, outs, names) {
	const why = engines.test(etype, outs);
	if (!why) return { outs, names, dropped: [] };
	const o2 = [], n2 = [], dropped = [];
	for (let i = 0; i < length(outs); i++) {
		const w = engines.test(etype, [ outs[i] ]);
		if (w) push(dropped, sprintf('%s: %s', names[i] ?? outs[i].server ?? '?', w));
		else { push(o2, outs[i]); push(n2, names[i]); }
	}
	if (!length(o2)) return { error: 'the engine refuses every server (' + why + ')' };
	const rest = engines.test(etype, o2);
	if (rest) return { error: 'the engine refuses the servers (' + rest + ')' };
	return { outs: o2, names: n2, dropped };
}

function apply(c, name, s, etype, all, allnames, meta) {
	const skip = {};
	for (let k in as_list(s.skip)) skip[k] = true;
	const outs0 = [], names0 = [];
	for (let i = 0; i < length(all); i++) {
		if (skip[engines.server_key(all[i], allnames[i])]) continue;
		push(outs0, all[i]); push(names0, allnames[i]);
	}
	const excluded = length(all) - length(outs0);
	const max0 = int(s.max ?? 100) || 100;
	// the automatic choice needs a server of its own (within the limit: by hand or left out by its rules); none: as with
	// none chosen
	const o1 = slice(outs0, 0, max0), n1 = slice(names0, 0, max0);
	const autos = length(filter(autorules.auto_flags(s, o1, n1, map(o1, (o, i) => engines.server_key(o, n1[i]))), (v) => v));
	if (length(outs0) && !autos) {
		status(name, false, 0, 'no server in the automatic choice, previous servers kept', 'none_auto', meta.skipped, null, { ua: meta.ua, filtered: meta.filtered, excluded });
		return { error: 'no server in the automatic choice' };
	}
	if (!length(outs0)) {
		status(name, false, 0, 'no server chosen, previous servers kept', 'none_chosen', meta.skipped, null, { ua: meta.ua, filtered: meta.filtered, excluded });
		return { error: 'no server chosen' };
	}
	const max = max0;
	let outs = slice(outs0, 0, max), names = slice(names0, 0, max);
	const over = length(outs0) - length(outs);
	// the engine checks them before its file is replaced: one server it refuses (a field it does not know, a bad value)
	// would stop the engine and every server of the exit with it. Refused: the ones it refuses alone are left out, and
	// when none is left (or the rest is refused still) the previous servers stay
	const ck = engine_check(etype, outs, names);
	if (ck.error) {
		status(name, false, 0, ck.error + ', previous servers kept', 'engine_refused', meta.skipped, null, { ua: meta.ua, filtered: meta.filtered, excluded });
		log(sprintf('subscription %s: %s, previous servers kept', name, ck.error));
		return { error: ck.error };
	}
	if (length(ck.dropped)) {
		log(sprintf('subscription %s: left out, the engine refuses them: %s', name, join('; ', ck.dropped)));
		outs = ck.outs; names = ck.names; meta.skipped += length(ck.dropped);
	}
	// the exit is "<name>_sub" (exits and subscriptions share the UCI namespace), its tun "<name>tun"
	const xn = name + '_sub';
	const kept = keep_running(xn, outs, names);
	if (kept) log(sprintf('subscription %s: %d servers changed only their Reality short id (spiderX), the running ones kept', name, kept));
	// the file and the engine type change together: the file is in the engine's own form
	const f = engines.write_outbound(xn, outs);
	// the servers' names for LuCI (and for a chosen server's key): not in the outbounds, sing-box takes no unknown fields
	fs.writefile(engines.names_file(xn), sprintf('%J\n', names));
	let created = false;
	if (c.get('detour', xn) != 'exit') {
		if (c.get('network', xn)) return { error: xn + ' is already used by another interface' };
		const e = engines.create_exit(xn, f, s.via, s.label ?? name, name + 'tun', etype);
		if (e.error) return e;
		created = true;
	}
	else {
		let changed = false;
		if ((c.get('detour', xn + '_eng', 'via') ?? '') != (s.via ?? '')) {
			if (s.via) c.set('detour', xn + '_eng', 'via', s.via); else c.delete('detour', xn + '_eng', 'via');
			changed = true;
		}
		if ((c.get('detour', xn + '_eng', 'type') ?? 'singbox') != etype) {
			c.set('detour', xn + '_eng', 'type', etype);
			changed = true;
			log(sprintf('subscription %s: now on %s', name, etype == 'xray' ? 'Xray' : 'sing-box'));
		}
		if (changed) c.commit('detour');
	}
	status(name, true, length(outs), sprintf('%d servers%s%s%s%s', length(outs), meta.skipped ? sprintf(', %d skipped', meta.skipped) : '',
		meta.filtered ? sprintf(', %d left out by the filters', meta.filtered) : '', excluded ? sprintf(', %d not chosen', excluded) : '',
		over ? sprintf(', %d over the limit of %d', over, max) : ''),
		'updated', meta.skipped, meta.info, { ua: meta.ua, filtered: meta.filtered, over, max, excluded });
	log(sprintf('subscription %s: %d servers', name, length(outs)));
	// procd restarts the engine when its generated config changed (procd "file" param)
	run('/etc/init.d/detour reload');
	return { name, exit: xn, engine: etype, servers: length(outs), skipped: meta.skipped, excluded, created };
}

function update_locked(name) {
	const c = cursor();
	const s = c.get_all('detour', name);
	if (s?.['.type'] != 'subscription') return { error: 'no subscription ' + name };
	if (s.enabled == '0') { status(name, true, 0, 'disabled', 'disabled'); return { name, disabled: true }; }
	const ne = engines.check_name(name);
	if (ne) return { error: ne };
	const url = s.url ?? '';
	if (!match(url, /^https?:\/\/\S+$/)) { status(name, false, 0, 'bad URL', 'bad_url'); return { error: 'bad URL' }; }
	if (s.via && c.get('detour', s.via) != 'exit') return { error: 'via: "' + s.via + '" is not an exit' };
	// the engine that runs the servers: sing-box unless Xray is chosen; not installed - nothing changes
	const etype = (s.engine == 'xray') ? 'xray' : 'singbox';
	if (!fs.access(etype == 'xray' ? '/usr/bin/xray' : '/usr/bin/sing-box')) {
		const msg = (etype == 'xray' ? 'xray-core' : 'sing-box') + ' is not installed';
		status(name, false, 0, msg + ', previous servers kept', 'no_engine');
		return { error: msg };
	}

	// the clients to present as: the one chosen, else the one that worked last time first, then the others
	let prev = null;
	try { prev = json(fs.readfile(sprintf('%s/%s.status', SDIR, name)) ?? 'null'); } catch (e) { }
	const uas = s.user_agent ? [ s.user_agent ] : uniq([ ...(prev?.ua && index(UAS, prev.ua) >= 0 ? [ prev.ua ] : []), ...UAS ]);
	const dev = device();
	const hwid = s.hwid ? hwid_of(s, dev) : null;
	let got = null, d = null;
	for (let ua in uas) {
		d = download(name, s, url, ua, hwid, dev);
		if (d.error) { status(name, false, 0, d.error, 'private'); return { error: d.error }; }
		// not reached at all: another client would not reach it either
		if (d.unreachable) break;
		if (d.code != 0 || !d.body) continue;
		const p = parse_body(d.body, etype);
		if (length(p.outbounds)) { got = { p, ua, info: d.info }; break; }
		got ??= { p, ua: null, info: d.info, empty: true };
	}
	if (!got) {
		status(name, false, 0, 'download failed, previous servers kept', 'download_failed');
		log(sprintf('subscription %s: download failed, previous servers kept', name));
		return { error: 'download failed' };
	}
	if (got.empty) { status(name, false, 0, 'no usable servers in the answer, previous servers kept', 'no_servers'); return { error: 'no usable servers' }; }
	const p = got.p, info = got.info;
	// the filters (countries, words): the servers left out are not written at all - the fastest is picked among the rest
	const fl = filters_of(s);
	let filtered = 0;
	if (length(fl.country) || length(fl.exclude_country) || length(fl.exclude)) {
		const o2 = [], n2 = [];
		for (let i = 0; i < length(p.outbounds); i++) {
			if (passes(fl, p.names[i])) { push(o2, p.outbounds[i]); push(n2, p.names[i]); }
			else filtered++;
		}
		if (!length(o2)) {
			status(name, false, 0, sprintf('the filters left none of %d servers, previous servers kept', length(p.outbounds)), 'all_filtered', 0, null, { ua: got.ua, filtered });
			return { error: 'the filters left no server' };
		}
		p.outbounds = o2; p.names = n2;
	}
	const meta = { skipped: length(p.skipped), filtered, ua: s.user_agent ? null : got.ua, info: info ?? {} };
	// every server the filters let through, for the choice in LuCI (the servers not chosen are not in the engine's
	// file): kept beside it, with the keys and passwords - mode 600 like it
	write_all(name + '_sub', { engine: etype, outbounds: p.outbounds, names: p.names, ...meta });
	return apply(c, name, s, etype, p.outbounds, p.names, meta);
}

// the choice in LuCI: off = the keys of the servers turned off, manual = those only by hand (not in the automatic choice),
// rules = the rules of the automatic choice ({ country, proto, transport, security, chain }; null: kept as they are). From the servers of the last update - no download
// (a provider may count each one, or allow one device); none kept from before (a first update, another engine
// chosen since): a full update
function select_locked(name, off, manual, rules) {
	const c = cursor();
	const s = c.get_all('detour', name);
	if (s?.['.type'] != 'subscription') return { error: 'no subscription ' + name };
	if (type(off) != 'array' || (manual != null && type(manual) != 'array')) return { error: 'bad list of servers' };
	if (rules != null && type(rules) != 'object') return { error: 'bad rules' };
	const rl = {};
	if (rules) for (let k, opt in autorules.OPTS) {
		const v = rules[k] ?? [];
		if (type(v) != 'array') return { error: 'bad rules' };
		rl[opt] = filter(uniq(map(v, (x) => (k == 'country') ? uc('' + x) : lc('' + x))), (x) => match(x, /^[a-z0-9]{1,16}$/i));
	}
	const etype = (s.engine == 'xray') ? 'xray' : 'singbox';
	const a = read_all(name + '_sub');
	const known = {};
	if (a?.engine == etype) for (let i = 0; i < length(a.outbounds); i++) known[engines.server_key(a.outbounds[i], a.names[i])] = true;
	const keep = filter(uniq(map(off, (k) => '' + k)), (k) => !a || known[k]);
	const offk = {};
	for (let k in keep) offk[k] = true;
	const hand = filter(uniq(map(manual ?? [], (k) => '' + k)), (k) => !offk[k] && (!a || known[k]));
	if (a && a.engine == etype && length(keep) >= length(keys(known))) return { error: 'no server chosen' };
	if (a && a.engine == etype) {
		// what the automatic choice would have: the servers on (within the limit), not by hand, the rules let in
		const s2 = { ...s, manual: hand };
		if (rules) for (let opt, v in rl) s2[opt] = v;
		const o1 = [], n1 = [], k1 = [];
		for (let i = 0; i < length(a.outbounds); i++) {
			const k = engines.server_key(a.outbounds[i], a.names[i]);
			if (offk[k] || length(o1) >= (int(s.max ?? 100) || 100)) continue;
			push(o1, a.outbounds[i]); push(n1, a.names[i]); push(k1, k);
		}
		if (!length(filter(autorules.auto_flags(s2, o1, n1, k1), (v) => v))) return { error: 'no server in the automatic choice' };
	}
	if (length(keep)) c.set('detour', name, 'skip', keep); else c.delete('detour', name, 'skip');
	if (length(hand)) c.set('detour', name, 'manual', hand); else c.delete('detour', name, 'manual');
	if (rules) for (let opt, v in rl) { if (length(v)) c.set('detour', name, opt, v); else c.delete('detour', name, opt); }
	c.commit('detour');
	if (a?.engine != etype || s.enabled == '0') return update_locked(name);
	return apply(c, name, c.get_all('detour', name), etype, a.outbounds, a.names, { skipped: a.skipped ?? 0, filtered: a.filtered ?? 0, ua: a.ua, info: null });
}

export function select(name, off, manual, rules) {
	if (!match(name ?? '', /^[a-z][a-z0-9_]*$/)) return { error: 'no subscription ' + (name ?? '') };
	const l = lock(name);
	if (!l) return { error: 'this subscription is being updated right now' };
	let r;
	try { r = select_locked(name, off, manual, rules); } catch (e) { r = { error: 'choice failed: ' + e }; }
	fs.rmdir(l);
	return r;
};

// A TrustTunnel server with a subscription address of its own (tt.uc): its parameters from there. The engine's file
// is rewritten only when something changed (the client restarts then). -> { name, changed } | { name, error }
export function tt_status_file(eng) { return sprintf('%s/tt-%s.status', SDIR, eng); };
export function tt_update(eng) {
	const c = cursor();
	const e = c.get_all('detour', eng ?? '');
	if (e?.['.type'] != 'engine' || e.type != 'trusttunnel') return { error: 'no TrustTunnel engine ' + (eng ?? '') };
	let o = null;
	try { o = json(fs.readfile(e.outbound ?? '') ?? 'null'); } catch (x) { }
	if (!o?.subscription_url) return { name: eng, error: 'no subscription address' };
	// the request takes the way the client's own connections take: the exit it is chained through, the device set
	let bind = e.bind;
	if (e.via) { const x = c.get_all('detour', e.via); if (x?.['.type'] == 'exit') bind = x.device ?? x.iface ?? e.via; }
	fs.mkdir(RUN); fs.mkdir(SDIR);
	const r = tt.sub_fetch(o, SDIR, bind, (e.allow_private == '1') ? null : (u) => url_target(u).private ? 'the subscription address points into a private network' : null);
	const sf = tt_status_file(eng);
	fs.writefile(sf, sprintf('%J\n', { ts: time(), ok: !r.error, error: r.error, changed: r.changed ?? false }));
	if (r.error) { log(sprintf('TrustTunnel %s: %s', eng, r.error)); return { name: eng, error: r.error }; }
	if (r.changed) {
		const f = e.outbound;
		fs.writefile(f + '.tmp', ''); fs.chmod(f + '.tmp', 0600);
		fs.writefile(f + '.tmp', sprintf('%.J\n', r.outbound));
		fs.rename(f + '.tmp', f);
		log(sprintf('TrustTunnel %s: the server\'s parameters updated from its subscription', eng));
		run('/etc/init.d/detour reload');
	}
	return { name: eng, changed: r.changed };
};

export function update(name) {
	if (!match(name ?? '', /^[a-z][a-z0-9_]*$/)) return { error: 'no subscription ' + (name ?? '') };
	// a TrustTunnel engine (its own subscription address): its parameters now
	if (cursor().get('detour', name, 'type') == 'trusttunnel' && cursor().get('detour', name) == 'engine') return tt_update(name);
	const l = lock(name);
	if (!l) return { error: 'this subscription is being updated right now' };
	let r;
	try { r = update_locked(name); } catch (e) { r = { error: 'update failed: ' + e }; }
	fs.rmdir(l);
	return r;
};

// cron, hourly: the subscriptions whose interval (option interval, hours, default 24) has passed; TrustTunnel servers
// with a subscription of their own once a day
export function update_due() {
	const out = [];
	cursor().foreach('detour', 'engine', function(e) {
		if (e.type != 'trusttunnel' || e.enabled == '0') return;
		let o = null, st = null;
		try { o = json(fs.readfile(e.outbound ?? '') ?? 'null'); } catch (x) { }
		if (!o?.subscription_url) return;
		try { st = json(fs.readfile(tt_status_file(e['.name'])) ?? 'null'); } catch (x) { }
		// a day after a good update, an hour after a failed one
		if (st?.ts && time() - st.ts < (st.ok ? 24 * 3600 : 3600) - 300) return;
		push(out, tt_update(e['.name']));
	});
	cursor().foreach('detour', 'subscription', function(s) {
		if (s.enabled == '0') return;
		let st = null;
		try { st = json(fs.readfile(sprintf('%s/%s.status', SDIR, s['.name'])) ?? 'null'); } catch (e) { }
		// its own interval, else what the provider recommends, else a day
		const hours = int(s.interval ?? st?.info?.update_hours ?? 24) || 24;
		// one the provider did not answer again after an hour (as a TrustTunnel one above): not stale servers until the
		// next day (a refusal of the settings - filters, choice - waits: downloading again does not change it)
		const wait = (st?.ok === false && index([ 'download_failed', 'no_servers' ], st.code) >= 0) ? min(hours, 1) : hours;
		if (st?.ts && time() - st.ts < wait * 3600 - 300) return;
		push(out, update(s['.name']));
	});
	return out;
};

export function update_all() {
	const out = [];
	cursor().foreach('detour', 'subscription', (s) => { push(out, update(s['.name'])); });
	return out;
};

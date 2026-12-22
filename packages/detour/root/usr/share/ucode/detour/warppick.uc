// WARP exits: keep them on a good Cloudflare point. A config cannot ask for a point (colo) - the endpoint address
// and port decide where the tunnel lands (from Russia mostly DME, Moscow, which filters by destination).
//   tend(): the live tunnel is asked where it is (speed.cloudflare.com/meta through it: the point and its country;
//   /cdn-cgi/trace as the fallback, the point only). Fine - nothing moves. Not fine (no answer, or a point the
//   filters exclude) - the next address of the exit's pool goes into the live tunnel (a few seconds), checked
//   the same way. The pool is filled and refreshed by scan().
//   scan(): a second tunnel ("scanner") with the exit's own key next to the live one - verified on a real
//   router: WARP keeps both sessions, the live tunnel does not notice - tries candidate addresses one by one:
//   handshake -> meta (point, country) -> the filters -> a burst of pings (a tunnel DPI cuts after the
//   handshake loses the tail of it). Candidates: the pool's entries not checked for a while, then one
//   random address of each WARP anycast /24 on the ports that answered.
// One run at a time (detourd starts them one by one; by hand: a lock directory).
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { run, shq, log, vlog, PERSIST, RUN } from 'detour.core';
import * as P from 'detour.warppool';
import * as MK from 'detour.warpmask';

const SCAN_TABLE = 31999, SCAN_PREF = 90, NFT_T = 'inet detour';
const LOCK = RUN + '/warp-pick.lock';

function rnd(n) {
	// no math module needed: the kernel's random uuid
	const u = replace(fs.readfile('/proc/sys/kernel/random/uuid') ?? '', /[^0-9a-f]/g, '');
	return n > 0 ? (int(substr(u, 0, 7), 16) % n) : 0;
}

// the live tunnel of a WARP exit: device, its peer section, the tool
function live_of(name) {
	const c = cursor();
	const e = c.get_all('detour', name);
	if (e?.['.type'] != 'exit' || e.warp != '1') return null;
	const iface = e.iface ?? name;
	const proto = c.get('network', iface, 'proto');
	const ptype = (proto == 'amneziawg') ? 'amneziawg_' + iface : 'wireguard_' + iface;
	let peer = null;
	c.foreach('network', ptype, (s) => { if (!peer) peer = s; });
	if (!peer) return null;
	let addr = null;
	for (let a in P.as_list(c.get('network', iface, 'addresses'))) if (!addr && match(a, /^[0-9.]+(\/[0-9]+)?$/)) addr = a;
	return {
		name, iface, dev: e.device ?? iface, peer_sec: peer['.name'], proto,
		tool: (proto == 'amneziawg') ? 'awg' : 'wg',
		pub: peer.public_key, host: peer.endpoint_host, port: int(peer.endpoint_port ?? 2408),
		listen: int(c.get('network', iface, 'listen_port') ?? 0),
		addr: addr ? (index(addr, '/') < 0 ? addr + '/32' : addr) : null,
	};
}

// --- asking a tunnel where it lands ---
export function meta(dev, s) {
	const r = run(sprintf("curl -s -m 6 --interface %s -H 'Referer: https://speed.cloudflare.com' %s", shq(dev), shq(s.meta)));
	let j = null;
	try { j = json(r.out); } catch (x) { }
	const colo = (type(j?.colo) == 'object') ? j.colo.iata : j?.colo;
	if (r.code == 0 && type(colo) == 'string' && match(colo, /^[A-Z]{3}$/))
		return { ok: true, colo, country: (type(j.colo) == 'object' && match(j.colo.cca2 ?? '', /^[A-Z]{2}$/)) ? j.colo.cca2 : null };
	// speed.cloudflare.com unreachable (blocked, or the lab): the trace tells the point, not its country
	const t = run(sprintf('curl -s -m 6 --interface %s %s', shq(dev), shq(s.trace)));
	const w = match(t.out, /(^|\n)warp=([a-z]+)/), c = match(t.out, /(^|\n)colo=([A-Z0-9]+)/);
	return { ok: w?.[2] == 'on' || w?.[2] == 'plus', colo: c?.[2], country: null };
};

// n pings 1 s apart (busybox: whole seconds only): the round trip, the loss, and the tail of losses in a row
// at the end - a tunnel DPI tears down answers first and then nothing
export function burst(dev, s, n) {
	const r = run(sprintf('ping -c %d -W 1 -I %s %s 2>/dev/null', n, shq(dev), shq(s.ping)));
	let last = -1, got = 0, sum = 0;
	for (let l in split(r.out, '\n')) {
		const m = match(l, /seq=([0-9]+).*time=([0-9.]+)/);
		if (!m) continue;
		got++; sum += +m[2];
		if (int(m[1]) > last) last = int(m[1]);
	}
	return { got, ms: got ? int(sum / got + 0.5) : null, loss: int((n - got) * 100 / n), tail: n - 1 - last };
};

function handshake(t, dev) {
	const r = run(sprintf('%s show %s latest-handshakes', t.tool, shq(dev)));
	const m = match(r.out, /\t([0-9]+)/);
	return m ? int(m[1]) : 0;
}

// Changing only the endpoint keeps the old session keys: another WARP point does not know that session,
// so nothing would pass until WireGuard gives up on it (~15 s). Re-creating the peer drops the session
// and the next packet starts a fresh handshake with the new point.
// With a new source port: a provider's DPI decides per flow and keeps to it - after one refused handshake everything
// from that port to that address is dropped, whatever the masking (a port set in the network settings stays).
function set_endpoint(t, dev, host, port) {
	run(sprintf('%s set %s peer %s remove', t.tool, shq(dev), shq(t.pub)));
	if (dev != t.dev || !t.listen) run(sprintf('%s set %s listen-port 0', t.tool, shq(dev)));
	return run(sprintf('%s set %s peer %s endpoint %s:%d allowed-ips 0.0.0.0/0 persistent-keepalive 25',
		t.tool, shq(dev), shq(t.pub), shq(host), port)).code == 0;
}

// one address in a tunnel: handshake newer than the switch -> where it lands -> the filters -> (deep) the pings
//   -> { verdict: pass | filtered | torn | hs (handshake, no answer) | none (no handshake) | error, colo, country, ms, loss }
// hs_wait: s after the first one to wait for the handshake (WireGuard repeats it after 5)
function try_one(t, dev, s, host, port, deep, hs_wait) {
	const t0 = time();
	if (!set_endpoint(t, dev, host, port)) return { host, port, verdict: 'error' };
	run(sprintf('ping -q -c 1 -W 1 -I %s %s >/dev/null 2>&1', shq(dev), shq(s.ping)));   // kicks the handshake
	let hs = 0;
	for (let i = 0; i < (hs_wait ?? 5) && hs < t0; i++) { hs = handshake(t, dev); if (hs < t0) system('sleep 1'); }
	if (hs < t0) hs = handshake(t, dev);
	if (hs < t0) return { host, port, verdict: 'none' };
	const m = meta(dev, s);
	if (!m.ok) return { host, port, verdict: 'hs' };
	const r = { host, port, colo: m.colo, country: m.country };
	if (!P.passes(s, m.colo, m.country)) { r.verdict = 'filtered'; return r; }
	const b = burst(dev, s, deep ? 6 : 2);
	r.ms = b.ms; r.loss = b.loss;
	r.verdict = (b.got > 0 && b.tail >= 3) || (b.got == 0 && deep) ? 'torn' : 'pass';
	return r;
}

function persist(t, host, port) {
	const c = cursor();
	c.set('network', t.peer_sec, 'endpoint_host', host);
	c.set('network', t.peer_sec, 'endpoint_port', '' + port);
	c.commit('network');   // no reload: the running tunnel already uses it, the next ifup too
}

function write_colo(name, colo, country) {
	fs.writefile(sprintf('%s/warp-%s.colo', RUN, name), (colo ?? '?') + (country ? ' ' + country : '') + '\n');
}

// --- the scanner tunnel ---
function scan_dev(t) { return substr('dws' + t.name, 0, 15); }
function side_down(dev) {
	run(sprintf('ip rule del oif %s lookup %d pref %d 2>/dev/null; ip route flush table %d 2>/dev/null; ip link del %s 2>/dev/null; nft delete element %s exit_devs { %s } 2>/dev/null',
		shq(dev), SCAN_TABLE, SCAN_PREF, SCAN_TABLE, shq(dev), NFT_T, shq(dev)));
}
// its policy routing would send the scanner's packets to an exit: an exit device for nft, its own table
function side_route(dev) {
	run(sprintf('nft add element %s exit_devs { %s } 2>/dev/null', NFT_T, shq(dev)));
}
function side_up(t) {
	const dev = scan_dev(t);
	side_down(dev);
	if (!t.addr) return { error: 'the WARP interface has no IPv4 address' };
	// the live tunnel's settings (key, masking, mark) without its port and endpoint, in a file only root reads
	const conf = run(sprintf('%s showconf %s', t.tool, shq(t.dev)));
	if (conf.code != 0 || !match(conf.out, /PrivateKey/)) return { error: 'cannot read the settings of ' + t.dev };
	const lines = filter(split(conf.out, '\n'), (l) => !match(l, /^(ListenPort|Endpoint)[ \t]*=/));
	const f = RUN + '/warp-scan.conf';
	fs.writefile(f, '');
	fs.chmod(f, 0600);   // empty, then the key: never readable by others
	fs.writefile(f, join('\n', lines) + '\n');
	const kind = (t.tool == 'awg') ? 'amneziawg' : 'wireguard';
	const r = run(sprintf('ip link add %s type %s && %s setconf %s %s && ip addr add %s dev %s && ip link set %s mtu 1280 up',
		shq(dev), kind, t.tool, shq(dev), shq(f), shq(t.addr), shq(dev), shq(dev)));
	fs.unlink(f);
	if (r.code != 0) { side_down(dev); return { error: 'scanner tunnel: ' + trim(r.out) }; }
	run(sprintf('ip route replace default dev %s table %d && ip rule add oif %s lookup %d pref %d',
		shq(dev), SCAN_TABLE, shq(dev), SCAN_TABLE, SCAN_PREF));
	side_route(dev);
	return { dev };
}

// candidates for a scan: the pool's entries not checked for scan_every/2 (oldest first), then fresh addresses -
// one random host of each anycast /24 (lab: the fixed hosts), the port of the last good one first
function candidates(t, s, st, current, recheck, all) {
	const out = [], seen = {};
	const add = (h, p, src) => { const k = h + ':' + p; if (!seen[k] && k != current) { seen[k] = 1; push(out, { host: h, port: p, src }); } };
	const now = time();
	if (recheck) {
		const old = sort(filter(st.entries, (x) => all || now - (x.seen ?? 0) >= s.scan_every / 2), (a, b) => (a.seen ?? 0) - (b.seen ?? 0));
		for (let x in old) add(x.host, x.port, x.src);
	}
	const ports = [];
	for (let x in P.sorted(st.entries)) if (x.ok && index(ports, x.port) < 0) push(ports, x.port);
	if (t.port && index(ports, t.port) < 0) push(ports, t.port);
	for (let p in s.ports) if (index(ports, p) < 0) push(ports, p);
	if (length(s.hosts)) {
		for (let h in s.hosts) for (let p in ports) add(h, p, 'scan');
		return out;
	}
	// the current address on the other ports: often another point
	if (t.host) for (let i = 0; i < length(ports) && i < 4; i++) add(t.host, ports[i], 'scan');
	const nets = [ ...P.NETS ];
	for (let i = length(nets) - 1; i > 0; i--) { const j = rnd(i + 1); const x = nets[i]; nets[i] = nets[j]; nets[j] = x; }
	// two rounds: each /24 once, then again with another host and the next port
	for (let round = 0; round < 2; round++)
		for (let i = 0; i < length(nets); i++)
			add(sprintf('%s.%d', nets[i], 1 + rnd(254)), ports[(i + round) % length(ports)], 'scan');
	return out;
}

// fill / refresh the pool through the scanner tunnel; stops when <need> new good ones were found or the budget is gone
function scan(t, s, st, current, need, t_end, all) {
	const res = { tried: 0, added: 0, dropped: 0, results: [] };
	const tries = [];
	const up = side_up(t);
	if (up.error) { res.error = up.error; return res; }
	const now = time();
	try {
		for (let c in candidates(t, s, st, current, true, all)) {
			if (time() >= t_end) { res.out_of_time = true; break; }
			const was = filter(st.entries, (x) => P.key(x) == P.key(c))[0];
			if (!was && res.added >= need) continue;   // enough new ones: only the rechecks go on
			side_route(up.dev);   // a Detour reload in between flushed the set
			const r = try_one(t, up.dev, s, c.host, c.port, true);
			r.src = c.src;
			res.tried++;
			push(res.results, { endpoint: P.key(r), verdict: r.verdict, colo: r.colo, country: r.country, ms: r.ms, loss: r.loss });
			push(tries, r);
			if (r.verdict == 'pass' && !was) res.added++;
			vlog('warp', sprintf('%s scan %s:%d -> %s %s%s', t.name, c.host, c.port, r.verdict, r.colo ?? '', r.ms != null ? sprintf(' %d ms %d%%', r.ms, r.loss) : ''));
		}
	}
	catch (x) { res.error = '' + x; }
	side_down(up.dev);
	const n0 = length(filter(st.entries, (x) => x.drop));
	res.outage = P.settle(st.entries, s, tries, time()) == 'outage';
	if (res.outage) res.added = 0;
	res.dropped = length(filter(st.entries, (x) => x.drop)) - n0;
	st.scan = now;
	return res;
}

const SILENT = { none: 1, hs: 1, torn: 1 };
const SAMPLE = 3;              // addresses a masking variant is tried on
const TRIAL = 200;             // s: a new masking has held - the session it started with is over by then (180 s)
const TRIAL_FAIL = 900;        // s: a tunnel that dies this soon after a new masking: the masking did not hold
const RELAX_AFTER = 3600, RELAX_EVERY = 7 * 86400;   // less junk is tried: after a masking held, then weekly

// does data go through, not only the first packets? true | false: it stopped on the way | null: cannot tell
function data_ok(dev, s) {
	const r = run(sprintf("curl -s -m 10 --interface %s -o /dev/null -w '%%{http_code} %%{size_download}' %s", shq(dev), shq(s.data)));
	const m = match(r.out, /([0-9]{3}) ([0-9]+)/);
	if (r.code == 0) return m?.[1] == '200' ? true : null;
	return (int(m?.[2] ?? 0) > 0) ? false : null;
}

// a masking that is refused only now and then passes a single try by luck: <n> more flows, all of them must pass
function steady(t, dev, s, list, n) {
	for (let i = 0; i < n; i++) {
		side_route(dev);
		const a = list[i % length(list)];
		if (try_one(t, dev, s, a.host, a.port, false, 2).verdict != 'pass') return false;
	}
	return true;
}

function set_mask(dev, v, packet) {
	return run(sprintf('awg set %s jc %d jmin %d jmax %d%s', shq(dev), v.jc, v.jmin, v.jmax, packet ? ' i1 ' + shq(packet) : '')).code == 0;
}

// a variant into the live device (the next handshake uses it) and UCI (the next ifup). packet: null - I1 stays
function keep_mask(t, v, packet) {
	set_mask(t.dev, v, packet);
	const c = cursor();
	for (let k, x in MK.options(v, packet)) c.set('network', t.iface, k, x);
	c.commit('network');
	c.set('detour', t.name, 'warp_i1', v.i1);
	c.commit('detour');
}

// the masking (warpmask.uc): no address passed in this run - try the next variants on the scanner tunnel.
//   The addresses: those that worked before first, then the silent ones of the scan. The current masking is tried on
//   them once more: a pass - it was not the masking; the ones that stay silent are what the variants are tried on.
//   A variant that passes is checked with data and on a second address; one that passed on a single address only is
//   kept when the next two variants do no better, and so is one that did not pass every time (steady). It goes into the live tunnel's device and UCI, on trial (tend_locked).
//   Variants already tried from the same masking are skipped: a run may cover only a part (its own budget, until)
//   -> { from, to (null: none passed), same (the current one passes), tried, left, results, passes }
function tune(t, s, st, results, until, live_ok) {
	const cur = MK.current(t.name, t.iface);
	const res = { from: MK.label(cur), to: null, tried: 0, results: [], passes: [] };
	// still ours to pick: a profile chosen by hand meanwhile (warp_mask_auto 0, another I1 or Jc) or the exit moved
	// to WireGuard stops the search, and nothing it found is written over that choice (the run read its settings
	// minutes ago: the scan and the variants take that long)
	const wanted = () => P.settings(t.name)?.mask_auto
		&& cursor().get('network', t.iface, 'proto') == 'amneziawg'
		&& MK.same(MK.current(t.name, t.iface), cur);
	if (!wanted()) { res.stopped = true; return res; }

	const prev = st.tune;
	const cont = prev?.from == res.from && prev.left > 0 && time() - (prev.at ?? 0) < 86400;
	const tried = cont ? [ ...(prev.tried ?? []) ] : [];
	const score = cont ? { ...(prev.score ?? {}) } : {};

	// the addresses; fresh: spare ones
	const sample = [], fresh = [], seen = {};
	for (let r in results) if (!SILENT[r.verdict]) seen[r.endpoint] = 1;   // answered: says nothing about the masking
	if (live_ok) seen[sprintf('%s:%d', t.host, t.port)] = 1;
	const add = (x, max) => {
		const k = x ? P.key(x) : null;
		if (k && !seen[k] && length(sample) < max) { seen[k] = 1; push(sample, { host: x.host, port: x.port }); }
	};
	if (cont) for (let k in prev.sample ?? []) add(P.parse_key(k), SAMPLE);
	for (let x in sort(filter(st.entries, (x) => x.ok && P.passes(s, x.colo, x.country)), (a, b) => b.ok - a.ok)) add(x, SAMPLE - 1);
	for (let r in results) if (SILENT[r.verdict]) add(P.parse_key(r.endpoint), SAMPLE);
	for (let c in candidates(t, s, st, null, false, false)) {
		add(c, SAMPLE);
		if (!seen[P.key(c)] && length(fresh) < 6) push(fresh, c);
	}
	if (!length(sample)) return res;

	const up = side_up(t);
	if (up.error) { res.error = up.error; return res; }
	const attempt = (label, a) => {
		side_route(up.dev);
		const r = try_one(t, up.dev, s, a.host, a.port, true, 2);
		push(res.results, { variant: label, endpoint: P.key(r), verdict: r.verdict, colo: r.colo, country: r.country });
		vlog('warp', sprintf('%s masking %s: %s -> %s %s', t.name, label, P.key(r), r.verdict, r.colo ?? ''));
		return r;
	};
	const packets = {};
	let win = null, weak = null, since_weak = 0, silent = [], left = 0;
	try {
		// the current masking first (the scanner has it from the live tunnel)
		for (let a in sample) {
			const r = attempt(res.from, a);
			if (r.verdict == 'pass') {
				if (data_ok(up.dev, s) != false) { res.same = true; push(res.passes, r); break; }
				res.results[-1].verdict = 'torn';
			}
			if (r.verdict != 'filtered') push(silent, a);
		}
		let queue = (res.same || !length(silent)) ? [] : filter(MK.ladder(cur), (v) => index(tried, MK.label(v)) < 0);
		while (length(queue)) {
			if (time() >= until || !wanted()) break;
			queue = MK.order(queue, score);
			const v = shift(queue), label = MK.label(v);
			packets[v.i1] ??= MK.i1_packet(v.i1, run, shq);
			if (!packets[v.i1] || !set_mask(up.dev, v, packets[v.i1])) { push(tried, label); continue; }
			res.tried++;
			const list = [ ...silent ];
			const passes = [], used = {};
			let more = 3, all = true, sure = false, failed = 0;
			while (length(list)) {
				if (time() >= until) { all = false; break; }
				const a = shift(list);
				used[P.key(a)] = 1;
				const r = attempt(label, a);
				if (r.verdict == 'pass' && !length(passes) && data_ok(up.dev, s) == false) { r.verdict = 'torn'; res.results[-1].verdict = 'torn'; }
				if (length(passes) && (r.verdict == 'pass' || r.verdict == 'filtered')) {
					if (r.verdict == 'pass') push(passes, r);
					sure = true;
					break;
				}
				if (r.verdict == 'pass') {
					push(passes, r);
					// one more address, two tries for it at most
					const next = filter([ ...silent, ...fresh ], (x) => !used[P.key(x)]);
					while (length(list)) shift(list);
					for (let i = 0; i < 2 && i < length(next); i++) push(list, next[i]);
					if (!length(list) && !failed) sure = true;   // there is no other address
				}
				else if (r.verdict == 'filtered') {
					// it gets through: the address leads to an excluded point, others may not
					score[v.i1] = 2;
					for (let x in fresh) if (more > 0 && !used[P.key(x)]) { used[P.key(x)] = 1; push(list, x); more--; }
				}
				else {
					failed++;
					if (r.verdict != 'none' && r.verdict != 'error') score[v.i1] = max(score[v.i1] ?? 0, 1);
				}
			}
			// passed by luck: a fallback, the same I1 with more junk is next
			if (sure && !steady(t, up.dev, s, passes, 3)) {
				sure = false;
				vlog('warp', sprintf('%s masking %s: not every time', t.name, label));
			}
			if (sure) { win = v; res.passes = passes; break; }
			if (length(passes) && !weak) { weak = { v, passes }; since_weak = -1; score[v.i1] = 2; }
			if (all) push(tried, label);
			if (weak && ++since_weak >= 2) break;
		}
		left = length(filter(MK.ladder(cur), (v) => index(tried, MK.label(v)) < 0));
	}
	catch (x) { res.error = '' + x; left = max(left, 1); }
	side_down(up.dev);
	if (!wanted()) { res.stopped = true; return res; }
	if (res.same) {
		st.tune = null;
		for (let r in res.passes) P.apply(st.entries, s, r, time());
		return res;
	}
	if (!length(silent)) { res.fine = true; st.tune = null; return res; }   // answers everywhere: the filters, not the masking
	if (!win && weak) { win = weak.v; res.passes = weak.passes; }
	const keys = map(sample, P.key);
	if (!win) {
		res.left = left;
		st.tune = { from: res.from, tried, score, left, sample: keys, at: cont ? prev.at : time(), failed: time(),
			rounds: (prev?.from == res.from ? (prev.rounds ?? 0) : 0) + (left ? 0 : 1) };
		return res;
	}
	keep_mask(t, win, packets[win.i1]);
	st.tune = null;
	st.trial = { kind: 'tune', to: win, tried, sample: keys, at: time() };
	// the addresses did not fail - the masking did: what the pool counted against them goes
	for (let x in st.entries) x.fails = 0;
	for (let r in res.passes) P.apply(st.entries, s, r, time());
	res.to = MK.label(win);
	return res;
}

// a masking that holds may have more junk than it needs (64 packets before every handshake): the variants with less,
// the least first, on the scanner tunnel; the first that passes on two addresses of the pool (one, when it has no
// more; not the live tunnel's own - a new session of the same key there could end the live one) goes into the live
// tunnel, on trial -> { from, to (null: none passed) }
function relax(t, s, st, until) {
	const cur = MK.current(t.name, t.iface);
	const res = { from: MK.label(cur), to: null };
	const list = slice(P.usable(st.entries, sprintf('%s:%d', t.host, t.port)), 0, 2);
	if (!length(list)) return res;   // tried again when the pool has one
	st.relax_at = time() + RELAX_EVERY;
	const up = side_up(t);
	if (up.error) { res.error = up.error; return res; }
	let win = null;
	try {
		for (let v in MK.lower(cur)) {
			if (time() >= until) break;
			if (!set_mask(up.dev, v, null)) continue;
			let good = true;
			for (let a in list) {
				side_route(up.dev);
				const r = try_one(t, up.dev, s, a.host, a.port, true, 2);
				vlog('warp', sprintf('%s less junk, %s: %s -> %s', t.name, MK.label(v), P.key(a), r.verdict));
				if (r.verdict != 'pass' || data_ok(up.dev, s) == false) { good = false; break; }
			}
			if (good && steady(t, up.dev, s, list, 6)) { win = v; break; }
		}
	}
	catch (x) { res.error = '' + x; }
	side_down(up.dev);
	// chosen by hand meanwhile: not touched
	if (!win || !P.settings(t.name)?.mask_auto || !MK.same(MK.current(t.name, t.iface), cur)) return res;
	keep_mask(t, win, null);
	st.trial = { kind: 'relax', to: win, from: cur, at: time() };
	res.to = MK.label(win);
	return res;
}

// waits for a run of the daemon (by hand) up to <wait> s
function lock(wait) {
	const until = time() + wait;
	while (true) {
		if (fs.mkdir(LOCK)) return true;
		// a run killed before it cleaned up: its lock is older than any run can be
		const st = fs.stat(LOCK);
		if (st && time() - st.mtime > 1200) { fs.rmdir(LOCK); continue; }
		if (time() >= until) return false;
		system('sleep 1');
	}
}
function unlock() { fs.rmdir(LOCK); }

// the same lock for what changes a WARP exit under a check (detour warp-proto, warp-unregister): a check running then
// would write its endpoint into the peer section the change removed, or save the pool of an exit gone. fn() runs
// holding it; a check still running after <wait> s: { error }
export function exclusive(wait, fn) {
	if (!lock(wait)) return { error: 'a WARP check is running: try again in a few minutes' };
	// ucode has no finally
	let r;
	try { r = fn(); }
	catch (e) { unlock(); die(e); }
	unlock();
	return r;
};

function tend_locked(t, s, opts) {
	const name = t.name, now = time();
	const st = P.load(name);
	const current = sprintf('%s:%d', t.host, t.port);
	const out = { endpoint: current, moved: false, scanned: 0, added: 0, dropped: 0 };

	if (opts.drop) {
		const n0 = length(st.entries);
		st.entries = filter(st.entries, (x) => P.key(x) != opts.drop);
		out.dropped = n0 - length(st.entries);
		P.save(name, st);
		out.pool = length(st.entries);
		return out;
	}

	let cur = meta(t.dev, s);
	// no answer: perhaps only this flow is blocked - the same address from a new source port
	if (!cur.ok && !opts.use) {
		const r = try_one(t, t.dev, s, t.host, t.port, false, 3);
		if (r.verdict == 'pass' || r.verdict == 'filtered') {
			cur = { ok: true, colo: r.colo, country: r.country };
			out.renewed = true;
			log(sprintf('WARP %s: %s answers again from a new source port', name, current));
		}
	}
	const t_end = time() + s.budget;
	// a masking on trial: held once the session it started with is over; the tunnel died before - it did not
	if (st.trial) {
		const tr = st.trial, age = now - tr.at;
		if (t.tool != 'awg' || !s.mask_auto || !MK.same(MK.current(name, t.iface), tr.to)) st.trial = null;   // another one by hand
		else if (cur.ok && age < TRIAL) out.soon = TRIAL - age + 5;
		else if (cur.ok || age >= TRIAL_FAIL) {
			st.trial = null;
			if (cur.ok) {
				MK.remember(tr.to);
				if (tr.kind == 'tune') st.relax_at = now + RELAX_AFTER;
				out.held = MK.label(tr.to);
			}
		}
		else if (tr.kind == 'relax') {
			// less junk was not enough: what it had before, a new handshake with it
			keep_mask(t, tr.from, null);
			set_endpoint(t, t.dev, t.host, t.port);
			st.trial = null;
			out.reverted = MK.label(tr.from);
			run(sprintf('ping -q -c 3 -W 1 -I %s %s >/dev/null 2>&1', shq(t.dev), shq(s.ping)));
			cur = meta(t.dev, s);
		}
		else {
			const l = MK.label(tr.to), tried = uniq([ ...(tr.tried ?? []), l ]);
			const left = length(filter(MK.ladder(tr.to), (v) => index(tried, MK.label(v)) < 0));
			st.trial = null;
			st.tune = { from: l, tried, left, sample: tr.sample, at: now, failed: left ? now : 0, rounds: 0 };
			out.not_held = l;
		}
	}
	out.colo = cur.colo; out.country = cur.country;
	const fine = cur.ok && P.passes(s, cur.colo, cur.country);
	// the live tunnel's own answer and the tries in it count together at the end (an outage counts against nothing)
	const live = [];
	if (fine) st.tune = null;   // the current masking gets through
	if (cur.ok) P.apply(st.entries, s, { host: t.host, port: t.port, verdict: fine ? 'pass' : 'filtered', colo: cur.colo, country: cur.country, src: 'live' }, now);
	else push(live, { host: t.host, port: t.port, verdict: handshake(t, t.dev) > now - 180 ? 'hs' : 'none' });

	// into the live tunnel, checked: the pool's best first. excluded: a point the filters exclude is taken too
	let touched = false;   // move_to set the live device on another address (back(): its own again)
	const back = () => { if (touched) set_endpoint(t, t.dev, t.host, t.port); touched = false; };
	const move_to = function(list, why, excluded, until) {
		for (let x in list) {
			if (time() >= (until ?? t_end)) break;
			touched = true;
			const r = try_one(t, t.dev, s, x.host, x.port, false);
			r.src = x.src;
			push(live, r);
			if (r.verdict == 'pass') P.apply(st.entries, s, r, time());   // the failover target counts now: the scan below must see it
			vlog('warp', sprintf('%s %s %s:%d -> %s %s', name, why, x.host, x.port, r.verdict, r.colo ?? ''));
			if (r.verdict != 'pass' && !(excluded && r.verdict == 'filtered')) continue;
			persist(t, x.host, x.port);
			write_colo(name, r.colo, r.country);
			log(sprintf('WARP %s: %s -> %s:%d (colo %s)', name, cur.colo ?? 'no answer', x.host, x.port, r.colo));
			out.moved = P.key(x) != current; out.from = cur.colo; out.endpoint = P.key(x); out.colo = r.colo; out.country = r.country;
			return true;
		}
		return false;
	};

	if (opts.use) {
		const u = P.parse_key(opts.use);
		if (!u) return { error: 'not an address: ' + opts.use };
		if (!move_to([ u ], 'use')) {
			set_endpoint(t, t.dev, t.host, t.port);
			out.note = opts.use + ' did not work: kept ' + current;
		}
	}
	else if (!fine || opts.force) {
		if (opts.tune) st.tune = null;   // by hand: every variant again
		// a search for the masking under way (the last part minutes ago): it goes on at once - the pool and the scan had
		// their turn, and it tries the current masking on their addresses again
		const cont = !cur.ok && s.mask_auto && t.tool == 'awg' && st.tune?.left > 0 && st.tune.failed && now - st.tune.failed < TRIAL_FAIL;
		let done = cont ? false : move_to(P.usable(st.entries, current), 'failover');
		// none of them took: the live tunnel back on its own address (move_to left it on the last one tried) for the
		// minutes the scan and the masking take - it may still carry traffic, a dead address of the pool does not
		if (!done) back();
		if (!done && !cont) {
			// the pool had nothing: scan (the live tunnel stays as it is meanwhile), then the new ones
			const sc = scan(t, s, st, current, s.size, t_end);
			out.scanned = sc.tried; out.added = sc.added; out.results = sc.results; out.scan_ran = true;
			if (sc.error) out.note = sc.error;
			if (sc.outage) out.outage = true;
			done = move_to(P.usable(st.entries, current), 'failover');
			if (!done) back();
		}
		// nothing passed: perhaps the masking - its variants on the scanner, with their own time. Not when every address
		// answered (the filters are why then); some silent and the rest on excluded points - it may well be the masking
		if (!done && s.mask_auto && t.tool == 'awg' && (out.scan_ran || cont)
				&& (opts.tune || cont || length(filter(out.results ?? [], (r) => SILENT[r.verdict])))
				&& (opts.tune || cont || time() - (st.tune?.failed ?? 0) >= MK.wait(st.tune, s.tune_every, !cur.ok))) {
			const tu = tune(t, s, st, out.results ?? [], max(t_end, time()) + s.tune_budget, cur.ok);
			if (!tu.stopped && !tu.same && !tu.fine) out.mask = { from: tu.from, to: tu.to, tried: tu.tried, left: tu.left, error: tu.error };
			if (!tu.stopped) out.mask_results = tu.results;
			// the variant (or the current masking after all) may have passed on the live tunnel's own address: that one
			// first (usable() leaves it out, the failover branch below would then report a working tunnel as "no endpoint
			// answered")
			if (tu.to || tu.same) {
				out.outage = false;
				const here = filter(tu.passes, (x) => P.key(x) == current);
				done = move_to([ ...here, ...P.usable(st.entries, current) ], 'failover', false, time() + 30);
			}
			if (tu.to) out.soon = TRIAL + 5;
			else if (tu.left > 0 && !cur.ok) out.soon = 125;
		}
		// nothing passes the filters and the live tunnel is dead: a point the filters exclude that works beats it
		// (the addresses the scan found leading there, in the order found); the next checks keep looking for a
		// point that passes. The live tunnel on such a point already: it stays there
		if (!done && !cur.ok) {
			const ex = filter(out.results ?? [], (r) => r.verdict == 'filtered');
			// its own time: the scan before it may have used up the run's budget (each try takes a few seconds)
			if (length(ex) && move_to(map(ex, (r) => P.parse_key(r.endpoint)), 'excluded', true, max(t_end, time()) + 30))
				out.note = sprintf('only points the filters exclude answered: on %s until another one does', out.colo ?? '?');
		}
		if (!done && !out.moved) {
			set_endpoint(t, t.dev, t.host, t.port);
			write_colo(name, cur.ok ? cur.colo : null, cur.country);
			const ex = filter(out.results ?? [], (r) => r.verdict == 'filtered');
			out.note = cur.ok ? sprintf('no endpoint outside the filters answered (%s)', P.why_not(s, cur.colo, cur.country))
				: length(ex) ? sprintf('the tunnel does not answer, and the %d addresses that do lead only to points the filters exclude (%s)',
					length(ex), join(', ', uniq(map(ex, (r) => r.colo ?? '?'))))
				: 'no endpoint answered through the tunnel';
		}
	}
	else write_colo(name, cur.colo, cur.country);

	// keep the pool full and fresh (the scanner does not touch the live tunnel)
	const good = length(P.usable(st.entries, null));
	if (!out.scanned && time() < t_end && (opts.scan || good < s.min || now - (st.scan ?? 0) >= s.scan_every)) {
		const sc = scan(t, s, st, out.endpoint, max(0, s.size - good), t_end, opts.scan);
		out.scanned = sc.tried; out.added += sc.added; out.results = sc.results; out.scan_ran = true;
		if (sc.error) out.note = sc.error;
		if (sc.outage) out.outage = true;
	}
	// a masking that holds: is less junk enough?
	if (fine && !out.moved && !out.scan_ran && t.tool == 'awg' && s.mask_auto && !st.trial && !opts.use
			&& length(MK.lower(MK.current(name, t.iface)))) {
		st.relax_at ??= now + RELAX_AFTER;
		if (now >= st.relax_at) {
			out.relax = relax(t, s, st, time() + s.tune_budget);
			if (out.relax.to) out.soon = TRIAL + 5;
		}
	}
	// the live tunnel's tries got no handshake: an outage only if the scan did not reach WARP either
	if (P.settle(st.entries, s, live, time()) == 'outage' && !out.scan_ran) out.outage = true;
	const pr = P.prune(st.entries, s, time(), out.endpoint);
	st.entries = pr.pool;
	out.dropped += length(pr.dropped);
	for (let x in pr.dropped) vlog('warp', sprintf('%s pool: %s out (%s)', name, P.key(x), x.drop));
	P.save(name, st);
	out.pool = length(filter(st.entries, (x) => x.ok));
	return out;
}

// opts: { force: move even when fine, scan: scan now, tune: try the masking now if nothing passes (every variant again,
// not waiting for warp_tune_every), use: 'ip:port' into the live tunnel, drop: 'ip:port' out of the pool }
// -> { colo, country, endpoint, moved, from, pool, scanned, added, dropped, note, results, soon (s: the next check is wanted
//   then), mask, held / not_held / reverted (a masking on trial), relax, renewed (a new source port was enough) }
export function tend(name, opts) {
	opts ??= {};
	const t = live_of(name);
	const s = P.settings(name);
	if (!t || !s) return { error: name + ' is not a WARP exit' };
	fs.mkdir(RUN);
	if (!lock(opts.wait ?? 0)) return { error: 'another WARP check is running' };
	let r;
	try { r = tend_locked(t, s, opts); }
	catch (x) { r = { error: '' + x }; }
	unlock();
	return r;
};

// for the page: the pool with the settings and the current address
export function state(name) {
	const t = live_of(name), s = P.settings(name);
	if (!t || !s) return { error: name + ' is not a WARP exit' };
	const st = P.load(name);
	const cf = split(trim(fs.readfile(sprintf('%s/warp-%s.colo', RUN, name)) ?? ''), ' ');
	let last = null;
	try { last = json(fs.readfile(sprintf('%s/warp-pick-%s.json', RUN, name))); } catch (x) { }
	return { name, endpoint: sprintf('%s:%d', t.host, t.port), colo: length(cf[0]) ? cf[0] : null, country: cf[1] ?? null,
		scan: st.scan ?? 0, busy: fs.access(LOCK) ? true : false,
		last: last ? { results: last.results ?? [], note: last.note, outage: last.outage ?? false, moved: last.moved ?? false, mask_results: last.mask_results ?? [] } : null,
		settings: { colo: s.colo, xcolo: s.xcolo, country: s.country, xcountry: s.xcountry, size: s.size, min: s.min, check: s.check, scan_every: s.scan_every },
		mask: t.tool == 'awg' ? { auto: s.mask_auto, ...MK.current(name, t.iface), last: last?.mask ?? null, trial: !!st.trial,
			tune: st.tune ? { tried: st.tune.tried, failed: st.tune.failed, left: st.tune.left } : null } : null,
		entries: map(P.sorted(st.entries), (x) => ({ endpoint: P.key(x), colo: x.colo, country: x.country, ms: x.ms, loss: x.loss, ok: x.ok, seen: x.seen, fails: x.fails ?? 0, src: x.src })) };
};

// the old command: check, move when needed
export function pick(name, force) { return tend(name, { force }); };

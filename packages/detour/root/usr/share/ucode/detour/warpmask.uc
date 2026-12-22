// The masking of a WARP exit on AmneziaWG, picked by itself: when no address of WARP passes (no handshake, or only
// points the filters exclude), warppick.uc tries the next variants on its scanner tunnel and keeps the first that
// gets through. Only what a WARP server ignores is varied: the junk packets before the handshake (Jc of Jmin-Jmax
// bytes) and the imitation packet I1 (warp-i1: quic | dns | stun). S1-S4 = 0 and H1-H4 = 1-4 are WARP's own message
// format - any other value breaks the handshake: never touched.
//   detour.<exit>.warp_mask_auto '0': not picked (set by hand, an imported config). Default: on for the exits
//   Detour registered. detour.<exit>.warp_i1: the I1 profile in use. The variant that last got through on this
//   router: /etc/detour/warp/mask.json - a new exit starts from it.
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { PERSIST } from 'detour.core';

// Jc 8: with 4 a provider was seen to block every second flow, with QUIC and 6 or more nearly none
export const START = { jc: 8, jmin: 40, jmax: 70, i1: 'quic' };
export const JCS = [ 4, 8, 16, 32, 64 ];
// the order the amounts of junk are tried in: far apart first, what lies between them last
const JC_ORDER = [ 8, 16, 64, 32, 4 ];
export const I1S = [ 'quic', 'dns', 'stun' ];
// WARP's message format (AmneziaWG options): the same in every variant
export const FIXED = { awg_s1: '0', awg_s2: '0', awg_h1: '1', awg_h2: '2', awg_h3: '3', awg_h4: '4' };
const LAST = PERSIST + '/warp/mask.json';

function n(v, def, lo, hi) { const x = int(v ?? def); return (x >= lo && x <= hi) ? x : def; }
export function valid(v) {
	return type(v) == 'object' && index(I1S, v.i1) >= 0 && n(v.jc, -1, 1, 128) > 0 && n(v.jmin, -1, 1, 1280) > 0 && n(v.jmax, -1, 1, 1280) >= int(v.jmin);
};
export function same(a, b) { return a.jc == b.jc && a.jmin == b.jmin && a.jmax == b.jmax && a.i1 == b.i1; };
export function label(v) { return sprintf('Jc %d, I1 %s', v.jc, v.i1); };

// the variants to try after <cur>, in order: every I1 profile with little junk first (a provider that cuts one
// imitation is found out by the next one, not by more junk), then with more. Less junk than now is tried too: the
// exit may have started from a high Jc
export function ladder(cur) {
	const out = [];
	for (let j in JC_ORDER) for (let p in [ cur.i1, ...filter(I1S, (x) => x != cur.i1) ]) {
		const v = { ...cur, jc: j, i1: p };
		if (!same(v, cur)) push(out, v);
	}
	return out;
};

// the I1 profiles that got a part of the way first (score: 2 - an answer, 1 - a handshake), the order kept otherwise
export function order(list, score) {
	const of = (v) => score?.[v.i1] ?? 0;
	return [ ...filter(list, (v) => of(v) >= 2), ...filter(list, (v) => of(v) == 1), ...filter(list, (v) => !of(v)) ];
};

// the variants with less junk than <cur>, the least first; not below what a new exit starts with
export function lower(cur) {
	return map(filter(JCS, (j) => j < cur.jc && j >= START.jc), (j) => ({ ...cur, jc: j }));
};

// how long after a search that found nothing (tune: its state) the next one waits: variants left - it goes on soon
// when the tunnel is dead; all of them tried - <every>, then twice as long each time, 8 times at most
export function wait(tune, every, dead) {
	if (!tune?.failed) return 0;
	if (tune.left > 0) return dead ? min(120, every) : every;
	return every * min(8, 1 << min(3, max(0, (tune.rounds ?? 1) - 1)));
};

// a variant -> the network UCI options (i1: the packet warp-i1 made for its profile)
export function options(v, i1) {
	return { ...FIXED, awg_jc: '' + v.jc, awg_jmin: '' + v.jmin, awg_jmax: '' + v.jmax, ...(i1 ? { awg_i1: i1 } : {}) };
};

// the variant an exit has now (its network interface, its profile)
export function current(name, iface) {
	const c = cursor();
	return { jc: n(c.get('network', iface, 'awg_jc'), START.jc, 0, 128), jmin: n(c.get('network', iface, 'awg_jmin'), START.jmin, 0, 1280),
		jmax: n(c.get('network', iface, 'awg_jmax'), START.jmax, 0, 1280), i1: c.get('detour', name, 'warp_i1') ?? START.i1 };
};

// where a new exit starts: what last got through here, else the start
export function start() {
	let v = null;
	try { v = json(fs.readfile(LAST)); } catch (x) { }
	return valid(v) ? { jc: int(v.jc), jmin: int(v.jmin), jmax: int(v.jmax), i1: v.i1 } : { ...START };
};
export function remember(v) {
	fs.mkdir(PERSIST + '/warp');
	fs.writefile(LAST + '.new', sprintf('%J\n', { jc: v.jc, jmin: v.jmin, jmax: v.jmax, i1: v.i1, at: time() }));
	fs.rename(LAST + '.new', LAST);
};

// the I1 packet of a profile (warp-i1; null when it made none)
export function i1_packet(profile, run, shq) {
	const p = trim(run('/usr/libexec/detour/warp-i1 ' + shq(profile)).out);
	return match(p, /^(<(b 0x[0-9a-fA-F]+|r [0-9]+)>)+$/) ? p : null;
};

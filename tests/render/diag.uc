// The diagnosis of an exit without a router (detour.diag) and TLS fragmentation of an exit (engines.with_fragment).
// The probe lines are what curl printed on the BE7000 (mbedTLS) in the cases named. Runs where ucode is:
//   ucode -L <detour root>/usr/share/ucode tests/render/diag.uc     (exit 1 on a failure)
'use strict';
import * as diag from 'detour.diag';
import * as engines from 'detour.engines';

let fails = 0;
function ok(what, c, got) { if (c) print('  ok   ', what, '\n'); else { fails++; print('  FAIL ', what, got != null ? ' (got ' + sprintf('%J', got) + ')' : '', '\n'); } }
const P = (l, tls) => diag.probe_parse(l, tls);

print('== probe lines\n');
// "<time_connect> <time_appconnect> <code> <error>"
const RESET = '0.035101 0.000000 35 curl: (35) Recv failure: Connection reset by peer';
const EOF = '0.036614 0.000000 35 curl: (35) ssl_handshake returned: (-0x7280) SSL - The connection indicated an EOF';
const HS = '0.038567 0.133728 0';
const HS_HANG = '0.133488 0.325086 28 curl: (28) Operation timed out after 6001 milliseconds with 1442 bytes received';
const NOTCP = '0.000000 0.000000 28 curl: (28) Connection timed out after 4001 milliseconds';
const ALERT = '0.040000 0.000000 35 curl: (35) ssl_handshake returned: (-0x7780) SSL - A fatal alert message was received from our peer';
const TCP_OK = '0.039323 0 52 curl: (52) Empty reply from server';
ok('a reset: cut', P(RESET, true).kind == 'cut', P(RESET, true));
ok('an EOF: cut', P(EOF, true).kind == 'cut', P(EOF, true));
ok('a handshake: tls', P(HS, true).kind == 'tls', P(HS, true));
ok('a handshake, then a hang: tls', P(HS_HANG, true).kind == 'tls', P(HS_HANG, true));
ok('no TCP: notcp', P(NOTCP, true).kind == 'notcp' && P(NOTCP, false).kind == 'notcp', P(NOTCP, true));
ok('an alert: an answer', P(ALERT, true).kind == 'alert', P(ALERT, true));
ok('TCP with an HTTP error: tcp', P(TCP_OK, false).kind == 'tcp', P(TCP_OK, false));
ok('no line', P('', true).kind == 'none', P('', true));
ok('no name in DNS', P('0 0 6 curl: (6) Could not resolve host', false).kind == 'dns', null);

print('== verdicts and actions\n');
const V = (x) => diag.classify(x);
const ids = (r) => join(',', map(r.actions, (a) => a.id + (a.to ? ':' + a.to : '')));
const tcp = { kind: 'tcp', via_ok: true, direct: P(TCP_OK, false), direct_tls: false };
let r = V({ ...tcp, real: P(RESET, true), neutral: P(HS, true), other: 'b', other_p: P(TCP_OK, false), can_fragment: true });
ok('own name cut, another answered: sni, fragment then via', r.verdict == 'sni' && ids(r) == 'fragment,via:b', r);
r = V({ ...tcp, real: P(RESET, true), neutral: P(ALERT, true), can_fragment: true, fragment: true });
ok('sni with fragmentation already on: no fragment action', r.verdict == 'sni' && ids(r) == '', r);
r = V({ ...tcp, real: P(RESET, true), neutral: P(EOF, true), other: 'b', can_fragment: true });
ok('both cut: tls_blocked, via', r.verdict == 'tls_blocked' && ids(r) == 'via:b', r);
r = V({ ...tcp, real: P(HS_HANG, true), neutral: P(HS, true), can_fragment: true });
ok('own name handshakes: tls_ok, no fragment', r.verdict == 'tls_ok' && ids(r) == '', r);
r = V({ ...tcp });
ok('no TLS to test: reachable', r.verdict == 'reachable', r);
r = V({ kind: 'tcp', via_ok: true, direct: P(NOTCP, false), other: 'b', other_p: P(TCP_OK, false), other_tls: false });
ok('no TCP, another exit answers: blocked, via', r.verdict == 'blocked' && ids(r) == 'via:b', r);
r = V({ kind: 'tcp', via_ok: true, direct: P(NOTCP, false), other: 'b', other_p: P(RESET, true), other_tls: true });
ok('through a proxy exit a reset is no answer: down', r.verdict == 'down', r);
r = V({ kind: 'tcp', via_ok: true, direct: P(NOTCP, false) });
ok('nothing to compare with: silent', r.verdict == 'silent' && ids(r) == '', r);
r = V({ kind: 'tcp', via: 'w', via_ok: false, wan: P(TCP_OK, false), direct: P(NOTCP, false) });
ok('the exit it rides is down, the server answers directly: via_down, direct', r.verdict == 'via_down' && ids(r) == 'direct', r);
r = V({ kind: 'tcp', via: 'w', via_ok: false, wan: P(NOTCP, false) });
ok('...and does not answer directly: no action', r.verdict == 'via_down' && ids(r) == '', r);
r = V({ kind: 'wg', via: 'w', via_ok: false });
ok('a WireGuard exit riding a dead one: direct is tried', r.verdict == 'via_down' && ids(r) == 'direct', r);
r = V({ kind: 'wg', via_ok: true, hs: { age: 9000 }, other: 'n' });
ok('WireGuard, stale handshake: via another exit', r.verdict == 'hs_stale' && ids(r) == 'via:n', r);
r = V({ kind: 'wg', via_ok: true, hs: { age: 20 }, other: 'n' });
ok('WireGuard, fresh handshake: nothing to try', r.verdict == 'hs_fresh' && ids(r) == '', r);
r = V({ kind: 'wg', via: 'n', via_ok: true, hs: { age: null }, other: 'n' });
ok('already through that exit: not offered again', r.verdict == 'hs_stale' && ids(r) == '', r);
r = V({ kind: 'udp', via_ok: true, other: 'n' });
ok('a UDP server: via another exit', r.verdict == 'udp' && ids(r) == 'via:n', r);

r = V({ ...tcp, real: P(RESET, true), neutral: P(HS, true), other: 'b', vias: [ 'k', 'b', 'w', 'z' ], via: 'w', can_fragment: true });
ok('several exits to go through: best first, the one it rides left out, at most 3', ids(r) == 'fragment,via:k,via:b,via:z', r);
r = V({ kind: 'wg', via_ok: true, hs: { age: null }, other: 'n', vias: [] });
ok('no exit could take it: no via action', r.verdict == 'hs_stale' && ids(r) == '', r);
ok('the time of a handshake', P(HS, true).ms == 133, P(HS, true));
ok('the time of a TCP connection', P(TCP_OK, false).ms == 39, P(TCP_OK, false));

r = V({ ...tcp, own: P(NOTCP, false), real: P(HS, true), neutral: P(EOF, true) });
ok('the engine cut on the router, the server answers directly: ks_drop', r.verdict == 'ks_drop' && ids(r) == '', r);
r = V({ ...tcp, own: P(TCP_OK, false), real: P(HS, true), neutral: P(EOF, true) });
ok('the engine gets through: as before (tls_ok)', r.verdict == 'tls_ok', r);
r = V({ kind: 'tcp', via_ok: true, direct: P(NOTCP, false), own: P(NOTCP, false) });
ok('nothing answers directly either: not ks_drop', r.verdict == 'silent', r);

print('== TLS fragmentation of the hello the provider sees\n');
const sb = { type: 'vless', server: 's.example', server_port: 443, uuid: 'u', tls: { enabled: true, server_name: 's.example' } };
let o = engines.with_fragment(sb, true, false);
ok('sing-box: tls.fragment on the server', o.tls.fragment === true && sb.tls.fragment == null, o);
ok('sing-box: off - as it is', engines.with_fragment(sb, false, false) == sb, null);
const sbnotls = { type: 'shadowsocks', server: 's', server_port: 1, method: 'x', password: 'y' };
ok('sing-box: no TLS - as it is', engines.with_fragment(sbnotls, true, false) == sbnotls, null);
const sbch = { ...sb, _chain: [ { type: 'vless', server: 'e.example', server_port: 443, uuid: 'v', tls: { enabled: true } } ] };
o = engines.with_fragment(sbch, true, false);
ok('sing-box chain: the hop dialed directly', o._chain[0].tls.fragment === true && o.tls.fragment == null, o);
const xr = { protocol: 'vless', settings: { vnext: [ { address: 'x.example', port: 443, users: [ { id: 'u' } ] } ] }, streamSettings: { security: 'reality' } };
o = engines.with_fragment(xr, true, true);
ok('Xray: a freedom hop with fragment at the end', o._chain?.[0]?.protocol == 'freedom' && o._chain[0].settings.fragment.packets == 'tlshello', o);
ok('Xray: one hop only once', length(engines.with_fragment(o, true, true)._chain) == 1, null);
const ex = (o2) => { const all = [ o2, ...(o2._chain ?? []) ]; return all[length(all) - 1]; };
ok('Xray: the fragment hop is the one dialed (gets the mark)', ex(o).protocol == 'freedom', null);

print(fails ? 'RESULT: FAIL\n' : 'RESULT: PASS\n');
exit(fails ? 1 : 0);

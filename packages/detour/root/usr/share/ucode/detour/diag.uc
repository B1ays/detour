// Why an exit does not work, from what the router can test (detourd diag_exit runs the probes), and what to do
// about it. Pure functions: the probes' output in, a verdict and the actions LuCI offers out (tests/render/diag.uc).
//
// A probe is one curl line: "<time_connect> <time_appconnect> <exit code> <the first line of its error>". What the
// verdicts mean:
//   blocked      no TCP answer on the way it goes, an answer through another exit: the provider blocks the address
//   down/silent  no answer anywhere / no other exit to compare with
//   sni          TCP answers, the TLS hello with the server's own name is cut, with another name it gets an answer:
//                DPI by the name - fragmenting the hello may get past it, another exit surely does
//   tls_blocked  TCP answers, any TLS hello is cut: the provider filters TLS to this address
//   tls_ok       the server completes the handshake with its own name: keys, settings, the server itself - or the
//                provider lets the hello by and cuts the connection after it
//   reachable    TCP answers (no TLS to test): keys, settings or the protocol filtered
//   via_down     the exit it connects through is down
//   ks_drop      the server answers directly, but the engine's own connections (as the engine makes them: the router's
//                user root, bound to its device) get no TCP answer: Detour drops them itself - the server's address is
//                in a policy, which sends them to another exit, whose kill-switch drops them (ks: that exit)
//   hs_stale / hs_fresh / udp   WireGuard's handshake not answered / answered; a UDP server (no test from here)
// Measured on the BE7000 (curl with mbedTLS): a reset by DPI "(35) Recv failure: Connection reset by peer"; a server
// closing a hello with a name it does not serve "(35) ... The connection indicated an EOF" (taken as cut: DPI can
// do that too); a handshake completed and the connection hanging after it - time_appconnect > 0, code 28.
'use strict';

// tls: the probe was a TLS one (time_appconnect counts), else TCP (time_connect counts)
export function probe_parse(l, tls) {
	const m = match(trim(l ?? ''), /^([0-9.]+) ([0-9.]+) (-?[0-9]+) ?(.*)$/);
	if (!m) return { kind: 'none' };
	const tc = +m[1], ta = +m[2], code = int(m[3]), err = m[4] ?? '';
	if (code == 6) return { kind: 'dns', code };
	// ms: how long the answer took (the handshake for TLS, the connection for TCP) - ranks the exits to go through
	if (tls && ta > 0) return { kind: 'tls', code, ms: int(ta * 1000) };
	if (tc <= 0) return { kind: 'notcp', code };
	if (!tls) return { kind: 'tcp', code, ms: int(tc * 1000) };
	// the server spoke TLS and refused the hello (an alert, a version or a certificate it does not take): an answer
	if (match(err, /alert|certificate|handshake failure|protocol version|unsupported|0x7780|0x7700|0x7380/i)) return { kind: 'alert', code };
	return { kind: 'cut', code };
};

export function answered(p, tls) {
	return tls ? (p?.kind == 'tls') : (p?.kind == 'tcp' || p?.kind == 'tls' || p?.kind == 'alert' || p?.kind == 'cut');
};

// x: { kind: 'tcp'|'udp'|'wg', hs (WireGuard: { age }), via, via_ok, other, vias (names, best first), direct (the way it goes), direct_tls (the
// way is a proxy exit's tun: only a TLS answer counts), wan (directly, when it goes through another exit), other_p,
// other_tls, real, neutral (TLS hellos directly: its own name, another), can_fragment, fragment,
// own (TCP as the engine itself connects: user root, bound to its device - TrustTunnel's client, which has no mark) }
// -> { verdict, actions: [ { id: 'via', to } | { id: 'direct' } | { id: 'fragment' } ] }
export function classify(x) {
	const acts = [];
	// the exits it could connect through, best first (detourd ranks them: checked ones first, then by time); without a
	// ranking the exit of the comparison
	const via_other = () => {
		for (let n in slice(filter(x.vias ?? (x.other ? [ x.other ] : []), (n) => n != x.via), 0, 3)) push(acts, { id: 'via', to: n });
	};
	const out = (v) => ({ verdict: v, actions: acts });
	if (x.via && !x.via_ok) {
		// UDP: nothing to test directly - trying is the test; TCP: offered when the server answers directly
		if (x.kind != 'tcp' || answered(x.wan, false)) push(acts, { id: 'direct' });
		return out('via_down');
	}
	// the engine's own way is cut on the router while the server answers the router's direct check
	if (x.own && x.own.kind == 'notcp' && answered(x.direct, x.direct_tls)) return out('ks_drop');
	if (x.kind == 'wg') {
		if (x.hs && x.hs.age != null && x.hs.age < (x.hs_fresh ?? 180)) return out('hs_fresh');
		via_other();
		return out('hs_stale');
	}
	if (x.kind == 'udp') { via_other(); return out('udp'); }
	if (x.direct?.kind == 'dns') return out('dns');
	if (answered(x.direct, x.direct_tls)) {
		if (x.real && x.neutral) {
			if (x.real.kind == 'tls') { via_other(); return out('tls_ok'); }
			if (x.neutral.kind == 'tls' || x.neutral.kind == 'alert') {
				if (x.can_fragment && !x.fragment) push(acts, { id: 'fragment' });
				via_other();
				return out('sni');
			}
			via_other();
			return out('tls_blocked');
		}
		return out('reachable');
	}
	if (x.other && answered(x.other_p, x.other_tls)) { via_other(); return out('blocked'); }
	return out(x.other ? 'down' : 'silent');
};

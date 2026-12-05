// Rules of the automatic choice of a subscription's servers (UCI, the subscription's section):
//     list auto_country 'DE'          # only servers of these countries (none: all); a server with no country then is out
//     list auto_no_proto 'hysteria2'  # protocols left out (vless, vmess, trojan, shadowsocks, hysteria2, tuic, ...)
//     list auto_no_transport 'ws'     # transports left out (tcp, ws, grpc, xhttp, httpupgrade, h2, quic, kcp)
//     list auto_no_security 'none'    # protection left out (reality, tls, none)
//     list auto_no_chain 'chain'      # chain: servers reached through others; direct: the others
// with the choice of each server (list manual: only by hand, list skip: off). A server the rules leave out is only by
// hand: it runs, it can be chosen and checked, the automatic choice does not take it. What a server is comes from its
// parsed configuration; its country is the provider's label (a flag or a code in its name), not where it really is.

// the country of a server from its name: a flag (two regional indicator letters, 4 bytes each in UTF-8) or a
// two-letter code at its start ("DE-1", "[NL] Amsterdam")
export function country_of(name) {
	const n = '' + (name ?? '');
	for (let i = 0; i + 7 < length(n); i++) {
		if (ord(n, i) != 0xF0 || ord(n, i + 1) != 0x9F || ord(n, i + 2) != 0x87) continue;
		if (ord(n, i + 4) != 0xF0 || ord(n, i + 5) != 0x9F || ord(n, i + 6) != 0x87) continue;
		const a = ord(n, i + 3), b = ord(n, i + 7);
		if (a >= 0xA6 && a <= 0xBF && b >= 0xA6 && b <= 0xBF) return chr(65 + a - 0xA6, 65 + b - 0xA6);
	}
	const m = match(n, /^[ \t]*\[?([A-Z]{2})([^A-Za-z]|$)/);
	return m ? m[1] : null;
};

const NETS = { raw: 'tcp', tcp: 'tcp', splithttp: 'xhttp', xhttp: 'xhttp', http: 'h2', h2: 'h2', ws: 'ws', grpc: 'grpc',
	httpupgrade: 'httpupgrade', quic: 'quic', kcp: 'kcp', mkcp: 'kcp' };
// over QUIC / their own UDP: no transport to choose, always TLS
const UDP = { hysteria2: true, hysteria: true, tuic: true };

// what a server is: { country, proto, transport (null: the protocol has none), security: reality | tls | none, chain }
export function attrs(o, name) {
	const a = { country: country_of(name), proto: null, transport: null, security: 'none', chain: false };
	// reached through other servers (a fragment hop is not one)
	for (let h in (type(o?._chain) == 'array' ? o._chain : [])) if (h?.type != 'fragment' && h?.protocol != 'freedom') a.chain = true;
	if (type(o) != 'object') return a;
	if (o.protocol) {   // Xray
		const p = (o.protocol == 'hysteria') ? 'hysteria2' : o.protocol;
		const ss = o.streamSettings ?? {};
		a.proto = p;
		if (UDP[p]) { a.security = 'tls'; return a; }
		if (p != 'wireguard') a.transport = NETS[ss.network ?? 'tcp'] ?? ss.network;
		if (ss.security == 'reality') a.security = 'reality'; else if (ss.security == 'tls') a.security = 'tls';
	}
	else {              // sing-box
		a.proto = o.type;
		if (UDP[o.type]) { a.security = 'tls'; return a; }
		if (o.type != 'wireguard') a.transport = o.transport?.type ? (NETS[o.transport.type] ?? o.transport.type) : 'tcp';
		if (o.tls?.reality?.enabled) a.security = 'reality'; else if (o.tls?.enabled) a.security = 'tls';
	}
	return a;
};

function as_list(v) { return type(v) == 'array' ? v : (v == null || v === '' ? [] : [ '' + v ]); }

// the rules of a subscription's section
export function rules_of(s) {
	return { country: map(as_list(s?.auto_country), uc), proto: as_list(s?.auto_no_proto), transport: as_list(s?.auto_no_transport),
		security: as_list(s?.auto_no_security), chain: as_list(s?.auto_no_chain) };
};
export const OPTS = { country: 'auto_country', proto: 'auto_no_proto', transport: 'auto_no_transport', security: 'auto_no_security', chain: 'auto_no_chain' };

// why the rules leave a server out of the automatic choice: [ [ what, value ] ], empty: it may be in it
export function why_not(r, a) {
	const w = [];
	if (length(r.country) && index(r.country, a.country) < 0) push(w, [ 'country', a.country ]);
	if (a.proto && index(r.proto, a.proto) >= 0) push(w, [ 'proto', a.proto ]);
	if (a.transport && index(r.transport, a.transport) >= 0) push(w, [ 'transport', a.transport ]);
	if (index(r.security, a.security) >= 0) push(w, [ 'security', a.security ]);
	if (index(r.chain, a.chain ? 'chain' : 'direct') >= 0) push(w, [ 'chain', a.chain ? 'chain' : 'direct' ]);
	return w;
};

// in the automatic choice, server by server (outs, names: the servers the exit runs; s: the subscription's section;
// keys: server_key of each)
export function auto_flags(s, outs, names, keys) {
	const r = rules_of(s), hand = {};
	for (let k in as_list(s?.manual)) hand[k] = true;
	return map(outs, (o, i) => !hand[keys[i]] && !length(why_not(r, attrs(o, names[i]))));
};

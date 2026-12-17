// TrustTunnel (AdGuard; HTTP/2 over TLS or HTTP/3 over QUIC) exits: run by the vendor's own client
// (trusttunnel_client, package trusttunnel-client) - neither sing-box nor Xray speaks it. The client makes the exit's
// tun device itself (device_name) and is told to leave the routes alone (included_routes = []): Detour routes by mark.
// Its own connections to the server are bound to the outgoing interface (SO_BINDTODEVICE: the default route's device,
// or the device of the exit it is chained through) - they take that path whatever mark the output chain gives them.
// What Detour keeps of a server (the engine's "outbound" file, JSON, mode 600):
//   { type: 'trusttunnel', hostname, addresses: [ 'host:port' ], username, password, custom_sni, has_ipv6,
//     skip_verification, certificate (PEM), upstream_protocol: http2 | http3, tls_profile, anti_dpi, client_random,
//     client_random_auth_key, dns_upstreams: [], subscription_url, name }
// Read from a deep link (tt://?<base64url TLV>, DEEP_LINK.md of TrustTunnel) or a TOML (what "trusttunnel_endpoint
// -f toml" prints, or a client's config with its [endpoint] table); written back as a deep link.
'use strict';

import * as fs from 'fs';

export const BINS = [ '/usr/bin/trusttunnel_client', '/opt/trusttunnel_client/trusttunnel_client' ];
export function bin() {
	for (let b in BINS) if (fs.access(b, 'x')) return b;
	return null;
};

export const PROFILES = [ 'chrome', 'chrome_canary', 'safari', 'firefox', 'okhttp', 'openssl', 'boringssl' ];
const PROTOS = { http2: 1, http3: 2 };

function str(v) { return (v == null) ? null : (length('' + v) ? '' + v : null); }
function boolv(v, dflt) {
	// the type first: false == '' in ucode
	if (type(v) == 'bool') return v;
	if (v == null || v == '') return dflt;
	return (v == 1 || v == '1' || v == 'true' || v == 'yes' || v == 'on');
}
function hexok(s) { return !!match(s, /^[0-9a-fA-F]+$/); }

// host:port -> [ host, port ] (an IPv6 address in brackets); null when it is not one
function hostport(a) {
	a = trim('' + a);
	let m = match(a, /^\[([0-9a-fA-F:.]+)\]:([0-9]+)$/) ?? match(a, /^([A-Za-z0-9._-]+):([0-9]+)$/);
	if (!m) return null;
	const p = int(m[2]);
	return (p >= 1 && p <= 65535) ? [ m[1], p ] : null;
}

// --- a server: checked and put in one shape -------------------------------------------------------------------------

// whatever came in (a link, a TOML, a form, a subscription's answer) -> { outbound } | { error }; incomplete is
// allowed with a subscription URL (the subscription fills the rest before the exit is made)
export function normalize(o) {
	if (type(o) != 'object') return { error: 'TrustTunnel: no server' };
	const r = { type: 'trusttunnel' };
	r.hostname = str(o.hostname);
	let ad = o.addresses;
	if (type(ad) == 'string') ad = split(ad, /[ ,\n]+/);
	r.addresses = filter(map(ad ?? [], (a) => trim('' + a)), (a) => length(a));
	r.username = str(o.username);
	r.password = str(o.password);
	r.custom_sni = str(o.custom_sni);
	r.has_ipv6 = boolv(o.has_ipv6, true);
	r.skip_verification = boolv(o.skip_verification, false);
	r.certificate = str(o.certificate);
	r.upstream_protocol = str(o.upstream_protocol) ?? 'http2';
	r.tls_profile = str(o.tls_profile) ?? 'chrome';
	r.anti_dpi = boolv(o.anti_dpi, false);
	r.client_random = str(o.client_random ?? o.client_random_prefix);
	r.client_random_auth_key = str(o.client_random_auth_key);
	let dn = o.dns_upstreams;
	if (type(dn) == 'string') dn = split(dn, /[ ,\n]+/);
	r.dns_upstreams = filter(map(dn ?? [], (a) => trim('' + a)), (a) => length(a));
	r.subscription_url = str(o.subscription_url ?? o.subscription?.url);
	r.name = str(o.name);

	// one line each (they go into the client's TOML, a link, the pages); the certificate is checked below
	for (let k, v in r) if (type(v) == 'string' && k != 'certificate' && match(v, /[[:cntrl:]]/)) return { error: 'TrustTunnel: ' + k + ': control characters' };
	for (let k in [ 'addresses', 'dns_upstreams' ]) for (let v in r[k]) if (match(v, /[[:cntrl:]]/)) return { error: 'TrustTunnel: ' + k + ': control characters' };
	if (!PROTOS[r.upstream_protocol]) return { error: 'TrustTunnel: the protocol is http2 or http3, not ' + r.upstream_protocol };
	if (r.tls_profile == 'default') r.tls_profile = 'boringssl';   // the client's deprecated alias
	if (index(PROFILES, r.tls_profile) < 0) return { error: 'TrustTunnel: unknown TLS profile ' + r.tls_profile };
	for (let a in r.addresses) if (!hostport(a)) return { error: 'TrustTunnel: an address is host:port, not ' + a };
	if (r.hostname && !match(r.hostname, /^[A-Za-z0-9._-]+$/)) return { error: 'TrustTunnel: bad host name ' + r.hostname };
	if (r.custom_sni && !match(r.custom_sni, /^[A-Za-z0-9._-]+$/)) return { error: 'TrustTunnel: bad SNI ' + r.custom_sni };
	if (r.client_random) {
		const p = split(r.client_random, '/');
		if (length(p) > 2 || !hexok(p[0]) || (length(p) == 2 && !hexok(p[1]))) return { error: 'TrustTunnel: the client random prefix is hex[/hex]' };
	}
	if (r.client_random_auth_key && !hexok(r.client_random_auth_key)) return { error: 'TrustTunnel: the client random key is hex' };
	if (r.client_random && r.client_random_auth_key) return { error: 'TrustTunnel: a client random prefix or a key, not both' };
	if (r.certificate && !match(r.certificate, /-----BEGIN CERTIFICATE-----/)) return { error: 'TrustTunnel: the certificate is PEM' };
	if (r.subscription_url && !match(r.subscription_url, /^https:\/\/[^ ]+$/)) return { error: 'TrustTunnel: the subscription URL is https://' };
	const out = {};
	for (let k, v in r) if (v != null) out[k] = v;
	return { outbound: out };
};

// can the client connect with it (all four connection parameters there)? null when it can, else what is missing
export function missing(o) {
	const m = [];
	if (!o?.hostname) push(m, 'host name');
	if (!length(o?.addresses ?? [])) push(m, 'address');
	if (!o?.username) push(m, 'user name');
	if (!o?.password) push(m, 'password');
	return length(m) ? 'TrustTunnel: no ' + join(', ', m) : null;
};

// --- the client's config --------------------------------------------------------------------------------------------

function tq(s) {
	s = '' + s;
	let out = '"';
	for (let i = 0; i < length(s); i++) {
		const c = substr(s, i, 1), b = ord(s, i);
		if (c == '"') out += '\\"';
		else if (c == '\\') out += '\\\\';
		else if (c == '\n') out += '\\n';
		else if (c == '\t') out += '\\t';
		else if (b < 32 || b == 127) out += sprintf('\\u%04x', b);
		else out += c;
	}
	return out + '"';
}
function tarr(a) { return '[' + join(', ', map(a ?? [], tq)) + ']'; }

// e: { device, bind } - the tun device; bind: the device its own connections leave through (a chain: the exit it goes
// through; none: the client takes the default route's)
export function render(o, e) {
	const why = missing(o);
	if (why) return { error: why };
	const L = [
		'# made by Detour (engines.uc) - changes here are lost',
		'vpn_mode = "general"',
		// Detour's own kill-switch and policies decide; the client neither blocks nor routes
		'killswitch_enabled = false',
		'post_quantum_group_enabled = true',
		'exclusions = []',
		'',
		'[endpoint]',
		'hostname = ' + tq(o.hostname),
		'addresses = ' + tarr(o.addresses),
		'has_ipv6 = ' + (o.has_ipv6 === false ? 'false' : 'true'),
		'username = ' + tq(o.username),
		'password = ' + tq(o.password),
		'client_random = ' + tq(o.client_random ?? ''),
		'client_random_auth_key = ' + tq(o.client_random_auth_key ?? ''),
		'skip_verification = ' + (o.skip_verification ? 'true' : 'false'),
		'certificate = ' + tq(o.certificate ?? ''),
		'upstream_protocol = ' + tq(o.upstream_protocol ?? 'http2'),
		'tls_profile = ' + tq(o.tls_profile ?? 'chrome'),
		'anti_dpi = ' + (o.anti_dpi ? 'true' : 'false'),
		'dns_upstreams = ' + tarr(o.dns_upstreams),
	];
	if (o.custom_sni) push(L, 'custom_sni = ' + tq(o.custom_sni));
	push(L, '', '[listener.tun]',
		'bound_if = ' + tq(e?.bind ?? ''),
		'device_name = ' + tq(e.device),
		'included_routes = []',
		'excluded_routes = []',
		'mtu_size = 1350',
		'change_system_dns = false', '');
	return { config: join('\n', L) };
};

// --- deep links -----------------------------------------------------------------------------------------------------

function b64url_dec(s) {
	s = replace(replace(s, /-/g, '+'), /_/g, '/');
	while (length(s) % 4) s += '=';
	return b64dec(s);
}
function b64url_enc(s) { return replace(replace(replace(b64enc(s), /\+/g, '-'), /\//g, '_'), /=+$/, ''); }

// a QUIC variable-length integer at pos: [ value, next pos ] | null
function varint(s, pos) {
	if (pos >= length(s)) return null;
	const b = ord(s, pos), n = 1 << (b >> 6);
	if (pos + n > length(s)) return null;
	let v = b & 0x3f;
	for (let i = 1; i < n; i++) v = v * 256 + ord(s, pos + i);
	return [ v, pos + n ];
}
function varint_enc(v) {
	if (v < 64) return chr(v);
	if (v < 16384) return chr(0x40 | (v >> 8), v & 0xff);
	return chr(0x80 | ((v >> 24) & 0x3f), (v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff);
}

// concatenated DER certificates -> PEM blocks
function der_to_pem(d) {
	const out = [];
	let pos = 0;
	while (pos < length(d)) {
		if (ord(d, pos) != 0x30 || pos + 2 > length(d)) return null;
		let l = ord(d, pos + 1), h = 2;
		if (l & 0x80) {
			const n = l & 0x7f;
			if (n < 1 || n > 3 || pos + 2 + n > length(d)) return null;
			l = 0;
			for (let i = 0; i < n; i++) l = l * 256 + ord(d, pos + 2 + i);
			h = 2 + n;
		}
		if (pos + h + l > length(d)) return null;
		const b = b64enc(substr(d, pos, h + l));
		let pem = '-----BEGIN CERTIFICATE-----\n';
		for (let i = 0; i < length(b); i += 64) pem += substr(b, i, 64) + '\n';
		push(out, pem + '-----END CERTIFICATE-----\n');
		pos += h + l;
	}
	return length(out) ? join('', out) : null;
}
function pem_to_der(p) {
	let d = '', cur = null;
	for (let l in split(replace(p ?? '', /\r/g, ''), '\n')) {
		l = trim(l);
		if (l == '-----BEGIN CERTIFICATE-----') cur = '';
		else if (l == '-----END CERTIFICATE-----') {
			const b = (cur != null) ? b64dec(cur) : null;
			if (b == null) return null;
			d += b;
			cur = null;
		}
		else if (cur != null) cur += l;
	}
	return length(d) ? d : null;
}

const T_STR = {};
T_STR['1'] = 'hostname'; T_STR['3'] = 'custom_sni'; T_STR['5'] = 'username'; T_STR['6'] = 'password';
T_STR['11'] = 'client_random'; T_STR['12'] = 'name'; T_STR['14'] = 'subscription_url'; T_STR['15'] = 'client_random_auth_key';

// tt://?<payload> -> { outbound, remark } | { error }
export function parse_link(link) {
	const m = match(trim(link ?? ''), /^tt:\/\/\??([A-Za-z0-9_=+\/-]+)$/);
	if (!m) return { error: 'tt://: not a TrustTunnel link' };
	const d = b64url_dec(m[1]);
	if (!d) return { error: 'tt://: the link is damaged' };
	const o = { addresses: [] };
	let pos = 0, ver = 0;
	while (pos < length(d)) {
		const t = varint(d, pos);
		const l = t ? varint(d, t[1]) : null;
		if (!l || l[1] + l[0] > length(d)) return { error: 'tt://: the link is damaged' };
		const v = substr(d, l[1], l[0]);
		pos = l[1] + l[0];
		const tag = t[0];
		if (T_STR['' + tag]) o[T_STR['' + tag]] = v;
		else if (tag == 0) { const x = varint(v, 0); ver = x ? x[0] : 0; }
		else if (tag == 2) push(o.addresses, v);
		else if (tag == 4) o.has_ipv6 = (ord(v, 0) == 1);
		else if (tag == 7) o.skip_verification = (ord(v, 0) == 1);
		else if (tag == 8) {
			o.certificate = der_to_pem(v);
			if (!o.certificate) return { error: 'tt://: the certificate in the link is damaged' };
		}
		else if (tag == 9) {
			const p = ord(v, 0);
			if (p != 1 && p != 2) return { error: 'tt://: unknown protocol ' + p };
			o.upstream_protocol = (p == 2) ? 'http3' : 'http2';
		}
		else if (tag == 10) o.anti_dpi = (ord(v, 0) == 1);
		else if (tag == 13) {
			o.dns_upstreams = [];
			let q = 0;
			while (q < length(v)) {
				const n = varint(v, q);
				if (!n || n[1] + n[0] > length(v)) return { error: 'tt://: the link is damaged' };
				push(o.dns_upstreams, substr(v, n[1], n[0]));
				q = n[1] + n[0];
			}
		}
		else if (tag == 16) {
			const p = ord(v, 0);
			if (p == null || p >= length(PROFILES)) return { error: 'tt://: unknown TLS profile ' + p };
			o.tls_profile = PROFILES[p];
		}
		// other tags: newer than this reader, ignored (the specification says so)
	}
	if (ver > 2) return { error: 'tt://: a link of a newer version (' + ver + ') than Detour knows' };
	if (!o.subscription_url) {
		const why = missing(o);
		if (why) return { error: 'tt://: ' + replace(why, /^TrustTunnel: /, '') };
	}
	const r = normalize(o);
	if (r.error) return r;
	return { outbound: r.outbound, remark: o.name };
};

function tlv(tag, v) { return varint_enc(tag) + varint_enc(length(v)) + v; }

// a server -> tt://? link (what the vendor's apps import)
export function to_link(o) {
	const full = !missing(o);
	let d = tlv(0, varint_enc(full ? 1 : 2));
	const s = (tag, v) => { if (v != null && length('' + v)) d += tlv(tag, '' + v); };
	s(1, o.hostname);
	for (let a in o.addresses ?? []) s(2, a);
	s(3, o.custom_sni);
	if (o.has_ipv6 === false) d += tlv(4, chr(0));
	s(5, o.username);
	s(6, o.password);
	if (o.skip_verification) d += tlv(7, chr(1));
	if (o.certificate) {
		const der = pem_to_der(o.certificate);
		if (der) d += tlv(8, der);
	}
	if (o.upstream_protocol == 'http3') d += tlv(9, chr(2));
	if (o.anti_dpi) d += tlv(10, chr(1));
	s(11, o.client_random);
	s(12, o.name);
	if (length(o.dns_upstreams ?? [])) d += tlv(13, join('', map(o.dns_upstreams, (x) => varint_enc(length(x)) + x)));
	s(14, o.subscription_url);
	s(15, o.client_random_auth_key);
	const p = index(PROFILES, o.tls_profile ?? 'chrome');
	if (p > 0) d += tlv(16, chr(p));
	return 'tt://?' + b64url_enc(d);
};

// --- TOML: enough for the endpoint's export and the client's config -------------------------------------------------

function unesc(s) {
	let out = '';
	for (let i = 0; i < length(s); i++) {
		const c = substr(s, i, 1);
		if (c != '\\') { out += c; continue; }
		const n = substr(s, ++i, 1);
		if (n == 'n') out += '\n';
		else if (n == 't') out += '\t';
		else if (n == 'r') out += '\r';
		else if (n == 'u') { out += chr(hex(substr(s, i + 1, 4))); i += 4; }
		else out += n;
	}
	return out;
}

// blanks, new lines and comments at the start of s skipped (commas too, in an array)
function skipws(s, commas) {
	let i = 0;
	const n = length(s);
	while (i < n) {
		const c = substr(s, i, 1);
		if (c == ' ' || c == '\t' || c == '\n' || (commas && c == ',')) i++;
		else if (c == '#') { const e = index(substr(s, i), '\n'); i = (e < 0) ? n : i + e; }
		else break;
	}
	return substr(s, i);
}

// one value at the start of s: [ value, rest ] | null. ucode's regular expressions take ^ for the start of any line:
// a pattern is only matched against the first line of what is left
function first_line(s) { const e = index(s, '\n'); return (e < 0) ? s : substr(s, 0, e); }
function tvalue(s) {
	s = ltrim(s);
	const c0 = substr(s, 0, 1);
	let m;
	if (substr(s, 0, 3) == '"""' || substr(s, 0, 3) == "'''") {
		const q = substr(s, 0, 3);
		const e = index(substr(s, 3), q);
		if (e < 0) return null;
		let v = substr(s, 3, e);
		if (substr(v, 0, 1) == '\n') v = substr(v, 1);
		if (q == '"""') v = unesc(replace(v, /\\\n[ \t\n]*/g, ''));
		return [ v, substr(s, 3 + e + 3) ];
	}
	if (c0 == '"') {
		let i = 1;
		while (i < length(s)) {
			const c = substr(s, i, 1);
			if (c == '\\') { i += 2; continue; }
			if (c == '"' || c == '\n') break;
			i++;
		}
		if (substr(s, i, 1) != '"') return null;
		return [ unesc(substr(s, 1, i - 1)), substr(s, i + 1) ];
	}
	if (c0 == "'") {
		const e = index(first_line(substr(s, 1)), "'");
		return (e < 0) ? null : [ substr(s, 1, e), substr(s, e + 2) ];
	}
	if (c0 == '[') {
		const a = [];
		s = substr(s, 1);
		while (true) {
			s = skipws(s, true);
			if (!length(s)) return null;
			if (substr(s, 0, 1) == ']') return [ a, substr(s, 1) ];
			const v = tvalue(s);
			if (!v) return null;
			push(a, v[0]);
			s = v[1];
		}
	}
	const l = first_line(s);
	if (m = match(l, /^(true|false)/)) return [ m[1] == 'true', substr(s, length(m[0])) ];
	if (m = match(l, /^[+-]?[0-9]+/)) return [ int(m[0]), substr(s, length(m[0])) ];
	return null;
}

// TOML text -> { table.key: value } (dotted names of the tables), or null when it is not TOML at all
export function toml_parse(text) {
	const out = {};
	let tbl = '', s = replace(text ?? '', /\r/g, '');
	let n = 0;
	while (length(s)) {
		s = skipws(s);
		if (!length(s)) break;
		const l = first_line(s);
		let m = match(l, /^\[([A-Za-z0-9_.-]+)\][ \t]*(#.*)?$/);
		if (m) { tbl = m[1] + '.'; s = substr(s, length(l)); continue; }
		m = match(l, /^([A-Za-z0-9_.-]+)[ \t]*=/);
		if (!m) return null;
		const v = tvalue(substr(s, length(m[0])));
		if (!v) return null;
		out[tbl + m[1]] = v[0];
		n++;
		// the rest of the line: blanks and a comment only
		const r = first_line(v[1]);
		if (!match(r, /^[ \t]*(#.*)?$/)) return null;
		s = substr(v[1], length(r));
	}
	return n ? out : null;
};

// a TOML with a TrustTunnel server in it -> { outbound, remark } | null when there is none | { error }
export function from_toml(text) {
	const t = toml_parse(text);
	if (!t) return null;
	// a client's config: [endpoint]; the endpoint's export: at the top
	const p = (t['endpoint.hostname'] != null || t['endpoint.addresses'] != null) ? 'endpoint.' : '';
	if (t[p + 'hostname'] == null || t[p + 'addresses'] == null) return null;
	const o = {};
	for (let k in [ 'hostname', 'addresses', 'username', 'password', 'custom_sni', 'has_ipv6', 'skip_verification',
		'certificate', 'upstream_protocol', 'tls_profile', 'anti_dpi', 'client_random', 'client_random_prefix',
		'client_random_auth_key', 'dns_upstreams', 'name', 'subscription_url' ])
		if (t[p + k] != null) o[k] = t[p + k];
	if (t[p + 'subscription.url'] != null) o.subscription_url = t[p + 'subscription.url'];
	if (type(o.addresses) == 'string') o.addresses = [ o.addresses ];
	if (!o.subscription_url) {
		const why = missing(o);
		if (why) return { error: why };
	}
	const r = normalize(o);
	return r.error ? r : { outbound: r.outbound, remark: o.name };
};

// what LuCI shows: "TrustTunnel · HTTP/3"
export function summary(o) {
	return 'TrustTunnel · ' + ((o?.upstream_protocol == 'http3') ? 'HTTP/3' : 'HTTP/2');
};

// the first address: [ host, port ]
export function first_address(o) { return hostport(o?.addresses?.[0] ?? '') ?? [ o?.hostname, null ]; };

// --- the server's subscription -----------------------------------------------------------------------------------
// subscription_url: https://[user:password@]host/path, answered with the server's current parameters as JSON
// (TrustTunnel's lib/src/subscription.rs: version, hostname, address, username, password, has_ipv6, upstream_protocol,
// anti_dpi, skip_verification, certificate, custom_sni, client_random_prefix, client_random_auth_key, tls_profile, name,
// dns_upstreams). As the vendor's client does it: when the URL's host is the server's own and the server has a pinned
// certificate (or none checked), that check is used for the request too, at the server's first address.
// o: the server as Detour keeps it; dir: a directory for the request's files (mode 600); bind: a device for curl
// check: a function (url) -> an error or null, for an address that is not the server's own (the router's own networks)
// -> { outbound (the server with the new parameters), changed } | { error }
export function sub_fetch(o, dir, bind, check) {
	const url = o?.subscription_url;
	if (!url || !match(url, /^https:\/\/[^ ]+$/)) return { error: 'no subscription address' };
	const m = match(url, /^https:\/\/([^\/@]*@)?(\[[^\]]+\]|[^\/:?#]+)(:([0-9]+))?/);
	if (!m) return { error: 'bad subscription address' };
	const host = replace(m[2], /^\[|\]$/g, ''), port = m[4] ? int(m[4]) : 443;
	// another host than the server's: not into the router's own networks (a link could point the router anywhere)
	if (check && host != o.hostname) {
		const why = check(sprintf('https://%s:%d/', m[2], port));
		if (why) return { error: why };
	}
	fs.mkdir(dir);
	const k = dir + '/tt-sub.curl', ca = dir + '/tt-sub.pem', body = dir + '/tt-sub.json';
	const q = (v) => replace('' + v, /["\\\r\n]/g, '');
	let cfg = sprintf('url = "%s"\nuser-agent = "Detour TrustTunnel"\n', replace(url, '"', '%22'));
	if (host == o.hostname && (o.certificate || o.skip_verification)) {
		const a = first_address(o);
		if (a[0] && match(a[0], /^[0-9.]+$/)) cfg += sprintf('resolve = "%s:%d:%s"\n', q(host), port, a[0]);
		if (o.skip_verification) cfg += 'insecure\n';
		else {
			fs.writefile(ca, ''); fs.chmod(ca, 0600); fs.writefile(ca, o.certificate);
			cfg += sprintf('cacert = "%s"\n', ca);
		}
	}
	if (bind) cfg += sprintf('interface = "%s"\n', q(bind));
	fs.writefile(k, ''); fs.chmod(k, 0600); fs.writefile(k, cfg);
	fs.writefile(body, ''); fs.chmod(body, 0600);
	const p = fs.popen(sprintf("curl -fsS --connect-timeout 15 -m 40 -K '%s' -o '%s' 2>&1", k, body), 'r');
	const err = p ? trim(p.read('all') ?? '') : 'no curl';
	const code = p ? p.close() : 1;
	const text = fs.readfile(body);
	fs.unlink(k); fs.unlink(ca); fs.unlink(body);
	// curl's first line only (mbedTLS adds a page of advice)
	if (code != 0) return { error: 'the subscription did not answer: ' + (replace(split(err, '\n')[0], /^curl: \([0-9]+\) /, '') || 'curl ' + code) };
	let j;
	try { j = json(text ?? ''); } catch (e) { return { error: 'the subscription did not answer with JSON' }; }
	if (type(j) != 'object' || !j.address) return { error: 'the subscription answered without a server' };
	const n = { ...o };
	for (let f in [ 'hostname', 'username', 'password', 'has_ipv6', 'upstream_protocol', 'anti_dpi', 'skip_verification',
		'certificate', 'custom_sni', 'client_random_auth_key', 'tls_profile', 'name' ])
		if (j[f] != null) n[f] = j[f];
	n.addresses = [ j.address ];
	if (j.client_random_prefix != null) n.client_random = j.client_random_prefix;
	if (type(j.dns_upstreams) == 'array') n.dns_upstreams = j.dns_upstreams;
	const r = normalize(n);
	if (r.error) return { error: 'the subscription: ' + replace(r.error, /^TrustTunnel: /, '') };
	const why = missing(r.outbound);
	if (why) return { error: 'the subscription: ' + replace(why, /^TrustTunnel: /, '') };
	return { outbound: r.outbound, changed: sprintf('%J', r.outbound) != sprintf('%J', normalize(o).outbound) };
};

// Share links -> sing-box outbound (vless, vmess, trojan, ss, hysteria2/hy2, tuic), and back (to_link, export).
// What only Xray can run rides in the same object: the XHTTP transport ({ type: 'xhttp' }) and, under "_x", VLESS
// encryption, Reality's spiderX and ML-DSA key. to_xray() / from_xray() convert between that form and an Xray
// outbound; singbox_why() / xray_why() tell why an engine cannot run a server (null: it can). The "_x" part never
// reaches a sing-box config (for_singbox() drops it; engines.render calls it for every server). A server reached
// through others carries them in "_chain" (see "chains" at the end).
// Mirrors the stock Detour parser (subs-update.sh parse_link/parse_vmess/parse_ss/parse_hy2):
// SIP002 and legacy ss, '@' allowed inside the hy2 auth (split on the last one), sni defaults
// to the host for TLS, IPv6 hosts in brackets.
'use strict';

// plus: "+" is a space only in query values (form encoding); in the user part and the remark it is itself
// (a password with "+" - Shadowsocks 2022 keys are base64 - must stay as it is)
function pct(s, plus) {
	if (s == null) return null;
	if (plus) s = replace(s, '+', ' ');
	return replace(s, /%([0-9A-Fa-f]{2})/g, (m, h) => chr(hex(h)));
}

function b64(s) {
	s = trim(replace(replace(s, '-', '+'), '_', '/'));
	while (length(s) % 4) s += '=';
	return b64dec(s);
}

function query(q) {
	const o = {};
	for (let kv in split(q ?? '', '&')) {
		if (!length(kv)) continue;
		const i = index(kv, '=');
		if (i < 0) o[kv] = '';
		else o[substr(kv, 0, i)] = pct(substr(kv, i + 1), true);
	}
	return o;
}

// "host:port" / "[v6]:port" -> { host, port } or null
function hostport(hp) {
	let m = match(hp, /^\[([0-9A-Fa-f:.]+)\]:([0-9]{1,5})$/);
	if (!m) m = match(hp, /^([A-Za-z0-9._-]+):([0-9]{1,5})$/);
	if (!m) return null;
	const port = int(m[2]);
	if (port < 1 || port > 65535) return null;
	return { host: m[1], port };
}

// common pieces of a link: scheme://userinfo@host:port?query#remark
function split_link(body, last_at) {
	let remark = null, q = '';
	let i = index(body, '#');
	if (i >= 0) { remark = pct(substr(body, i + 1)); body = substr(body, 0, i); }
	i = index(body, '?');
	if (i >= 0) { q = substr(body, i + 1); body = substr(body, 0, i); }
	i = last_at ? rindex(body, '@') : index(body, '@');
	if (i < 0) return null;
	const hp = hostport(replace(substr(body, i + 1), /\/$/, ''));
	if (!hp) return null;
	return { user: pct(substr(body, 0, i)), host: hp.host, port: hp.port, q: query(q), remark };
}

function tls_of(q, host, sec) {
	if (sec != 'tls' && sec != 'reality') return null;
	const t = { enabled: true, server_name: q.sni ?? q.peer ?? host };
	if (q.alpn) t.alpn = split(q.alpn, ',');
	if (q.allowInsecure == '1' || q.insecure == '1') t.insecure = true;
	if (q.fp) t.utls = { enabled: true, fingerprint: q.fp };
	if (sec == 'reality') {
		t.reality = { enabled: true, public_key: q.pbk ?? '', short_id: q.sid ?? '' };
		t.utls ??= { enabled: true, fingerprint: 'chrome' };   // reality needs uTLS
	}
	return t;
}

function transport_of(type, q) {
	switch (type ?? 'tcp') {
	case 'tcp': case 'raw': return (q.headerType == 'http') ? { type: 'http', host: q.host ? split(q.host, ',') : null, path: q.path ?? '/' } : null;
	case 'ws': return { type: 'ws', path: q.path ?? '/', headers: q.host ? { Host: q.host } : null };
	case 'grpc': return { type: 'grpc', service_name: q.serviceName ?? '' };
	case 'http': case 'h2': return { type: 'http', host: q.host ? split(q.host, ',') : null, path: q.path ?? '/' };
	case 'httpupgrade': return { type: 'httpupgrade', host: q.host, path: q.path ?? '/' };
	case 'xhttp': case 'splithttp': {
		let extra = null;
		if (length(q.extra ?? '')) { try { extra = json(q.extra); } catch (e) { return { error: 'xhttp: "extra" is not valid JSON' }; } }
		// ("type" is this function's argument here, not the builtin)
		return { type: 'xhttp', path: q.path ?? '/', host: q.host, mode: q.mode, extra: (extra != null && length(keys(extra) ?? [])) ? extra : null };
	}
	default: return { error: 'transport "' + type + '" is not supported' };
	}
}

function clean(o) {
	for (let k in keys(o)) {
		if (o[k] == null) delete o[k];
		else if (type(o[k]) == 'object') clean(o[k]);
	}
	return o;
}

function vless_trojan(proto, body) {
	const l = split_link(body, false);
	if (!l || !length(l.user)) return { error: 'cannot parse the link' };
	const q = l.q;
	const sec = q.security ?? (proto == 'trojan' ? 'tls' : 'none');
	const o = { type: proto, server: l.host, server_port: l.port };
	if (proto == 'vless') { o.uuid = l.user; if (q.flow) o.flow = q.flow; }
	else o.password = l.user;
	o.tls = tls_of(q, l.host, sec);
	const t = transport_of(q.type, q);
	if (t?.error) return t;
	o.transport = t;
	const x = {};
	if (proto == 'vless' && length(q.encryption ?? '') && q.encryption != 'none') x.encryption = q.encryption;
	if (sec == 'reality') { if (length(q.spx ?? '')) x.spx = q.spx; if (length(q.pqv ?? '')) x.pqv = q.pqv; }
	// Xray's own: pcs - the SHA-256 of the server's certificate it must have (pinnedPeerCertSha256: a self-signed server
	// is checked by it, not skipped), fm - finalmask (masks of the first packets, JSON). sing-box has neither: such a
	// server runs on Xray (singbox_why), never with the certificate unchecked
	if (sec == 'tls' && length(q.pcs ?? '')) {
		if (!match(q.pcs, /^[A-Za-z0-9+\/=:,_-]+$/)) return { error: 'pcs: not a certificate hash' };
		x.pcs = q.pcs;
	}
	if (length(q.fm ?? '')) {
		let fm = null;
		try { fm = json(q.fm); } catch (e) { }
		if (type(fm) != 'object') return { error: 'fm: not valid JSON' };
		x.fm = fm;
	}
	if (length(keys(x))) o._x = x;
	return { outbound: clean(o), remark: l.remark };
}

function vmess(body) {
	let j;
	try { j = json(b64(body)); } catch (e) { return { error: 'vmess: bad base64 JSON' }; }
	if (!j?.add || !j?.port || !j?.id) return { error: 'vmess: missing add/port/id' };
	const sec = (j.tls == 'reality') ? 'reality' : (length(j.tls ?? '') ? 'tls' : 'none');
	const q = { sni: j.sni ?? (sec != 'none' ? j.host : null), fp: j.fp, alpn: j.alpn, host: j.host, path: j.path,
		serviceName: (j.net == 'grpc') ? j.path : null, pbk: j.pbk, sid: j.sid };
	const o = { type: 'vmess', server: j.add, server_port: int(j.port), uuid: j.id,
		alter_id: int(j.aid ?? 0), security: j.scy ?? 'auto' };
	o.tls = tls_of(q, j.add, sec);
	const t = transport_of(j.net ?? 'tcp', q);
	if (t?.error) return t;
	o.transport = t;
	return { outbound: clean(o), remark: j.ps };
}

function ss(body) {
	let remark = null;
	let i = index(body, '#');
	if (i >= 0) { remark = pct(substr(body, i + 1)); body = substr(body, 0, i); }
	i = index(body, '?');
	if (i >= 0) {
		// a plugin (obfs-local, v2ray-plugin ...) is not supported: without it the server would not answer
		if (match(substr(body, i + 1), /(^|&)plugin=[^&]/)) return { error: 'ss: plugins (obfs, v2ray-plugin) are not supported' };
		body = substr(body, 0, i);
	}
	let ui, hp;
	if (rindex(body, '@') >= 0) {
		ui = substr(body, 0, rindex(body, '@')); hp = substr(body, rindex(body, '@') + 1);
		ui = (index(ui, ':') >= 0) ? pct(ui) : b64(ui);
	}
	else {
		const d = b64(body);
		if (!d || rindex(d, '@') < 0) return { error: 'ss: cannot decode' };
		ui = substr(d, 0, rindex(d, '@')); hp = substr(d, rindex(d, '@') + 1);
	}
	if (!ui || index(ui, ':') < 0) return { error: 'ss: no method:password' };
	const h = hostport(replace(hp, /\/$/, ''));
	if (!h) return { error: 'ss: bad host:port' };
	const c = index(ui, ':');
	return { outbound: { type: 'shadowsocks', server: h.host, server_port: h.port,
		method: substr(ui, 0, c), password: substr(ui, c + 1) }, remark };
}

function hy2(body) {
	const l = split_link(body, true);
	if (!l || !length(l.user)) return { error: 'hy2: cannot parse the link' };
	const q = l.q;
	const o = { type: 'hysteria2', server: l.host, server_port: l.port, password: l.user,
		tls: { enabled: true, server_name: q.sni ?? l.host, insecure: (q.insecure == '1') ? true : null,
			alpn: q.alpn ? split(q.alpn, ',') : null } };
	if (q.obfs == 'salamander') o.obfs = { type: 'salamander', password: q['obfs-password'] ?? '' };
	return { outbound: clean(o), remark: l.remark };
}

// tuic://uuid:password@host:port?sni=..&alpn=h3&congestion_control=bbr&udp_relay_mode=native&allow_insecure=1#name
function tuic(body) {
	const l = split_link(body, true);
	if (!l || index(l.user ?? '', ':') < 0) return { error: 'tuic: cannot parse the link' };
	const q = l.q, c = index(l.user, ':');
	const o = { type: 'tuic', server: l.host, server_port: l.port, uuid: substr(l.user, 0, c), password: substr(l.user, c + 1),
		congestion_control: q.congestion_control ?? q.congestion ?? null, udp_relay_mode: q.udp_relay_mode ?? null,
		tls: { enabled: true, server_name: q.sni ?? l.host, alpn: q.alpn ? split(q.alpn, ',') : [ 'h3' ],
			insecure: (q.allow_insecure == '1' || q.insecure == '1') ? true : null } };
	return { outbound: clean(o), remark: l.remark };
}

// returns { outbound, remark } or { error }
export function parse(link) {
	link = trim(replace(link ?? '', '\r', ''));
	const m = match(link, /^([a-z0-9]+):\/\/(.*)$/);
	if (!m) return { error: 'not a share link' };
	switch (m[1]) {
	case 'vless': return vless_trojan('vless', m[2]);
	case 'trojan': return vless_trojan('trojan', m[2]);
	case 'vmess': return vmess(m[2]);
	case 'ss': return ss(m[2]);
	case 'hysteria2': case 'hy2': return hy2(m[2]);
	case 'tuic': return tuic(m[2]);
	default: return { error: 'unsupported scheme ' + m[1] };
	}
};

// --- back: an outbound -> a share link (export) ----------------------------------------------------------------

function enc(s) {
	return replace('' + (s ?? ''), /[^A-Za-z0-9._~-]/g, (c) => {
		let o = '';
		for (let i = 0; i < length(c); i++) o += sprintf('%%%02X', ord(c, i));
		return o;
	});
}

function qs(o) {
	const a = [];
	for (let k, v in o) if (v != null && length('' + v)) push(a, k + '=' + enc(v));
	return length(a) ? '?' + join('&', a) : '';
}

function hp(o) { return (index(o.server ?? '', ':') >= 0 ? '[' + o.server + ']' : o.server) + ':' + o.server_port; }

// the query of a vless / trojan link: security and transport, as parse() reads them
function tq(o) {
	const t = o.tls ?? {}, tr = o.transport ?? {};
	const q = {};
	q.security = t.reality?.enabled ? 'reality' : (t.enabled ? 'tls' : null);
	if (t.enabled) {
		q.sni = t.server_name; q.fp = t.utls?.fingerprint;
		q.alpn = (type(t.alpn) == 'array') ? join(',', t.alpn) : t.alpn;
		if (t.insecure) q.allowInsecure = '1';
		if (t.reality?.enabled) { q.pbk = t.reality.public_key; q.sid = t.reality.short_id; }
	}
	q.type = tr.type ?? 'tcp';
	if (tr.type == 'ws') { q.path = tr.path; q.host = tr.headers?.Host; }
	else if (tr.type == 'grpc') q.serviceName = tr.service_name;
	else if (tr.type == 'http') { q.path = tr.path; q.host = (type(tr.host) == 'array') ? join(',', tr.host) : tr.host; }
	else if (tr.type == 'httpupgrade') { q.path = tr.path; q.host = tr.host; }
	else if (tr.type == 'xhttp') { q.path = tr.path; q.host = tr.host; q.mode = tr.mode; q.extra = tr.extra ? sprintf('%J', tr.extra) : null; }
	if (t.reality?.enabled) { q.spx = o._x?.spx; q.pqv = o._x?.pqv; }
	if (t.enabled && !t.reality?.enabled) q.pcs = o._x?.pcs;
	q.fm = o._x?.fm ? sprintf('%J', o._x.fm) : null;
	return q;
}

// returns the link or null (a type with no common link form)
export function to_link(o, remark) {
	const r = remark ? '#' + enc(remark) : '';
	switch (o?.type) {
	case 'vless': {
		const q = tq(o);
		return 'vless://' + enc(o.uuid) + '@' + hp(o) + qs({ encryption: o._x?.encryption ?? 'none', flow: o.flow, ...q }) + r;
	}
	case 'trojan': return 'trojan://' + enc(o.password) + '@' + hp(o) + qs(tq(o)) + r;
	case 'vmess': {
		const t = o.tls ?? {}, tr = o.transport ?? {};
		const j = { v: '2', ps: remark ?? '', add: o.server, port: '' + o.server_port, id: o.uuid, aid: '' + (o.alter_id ?? 0),
			scy: o.security ?? 'auto', net: tr.type ?? 'tcp', type: 'none',
			host: tr.headers?.Host ?? ((type(tr.host) == 'array') ? join(',', tr.host) : tr.host) ?? '',
			path: (tr.type == 'grpc') ? tr.service_name : (tr.path ?? ''),
			tls: t.reality?.enabled ? 'reality' : (t.enabled ? 'tls' : ''), sni: t.server_name ?? '', fp: t.utls?.fingerprint ?? '' };
		return 'vmess://' + b64enc(sprintf('%J', j));
	}
	case 'shadowsocks': return 'ss://' + replace(replace(replace(b64enc(o.method + ':' + o.password), '+', '-'), '/', '_'), /=+$/, '') + '@' + hp(o) + r;
	case 'hysteria2': {
		const t = o.tls ?? {};
		return 'hysteria2://' + enc(o.password) + '@' + hp(o) + qs({ sni: t.server_name, insecure: t.insecure ? '1' : null,
			alpn: (type(t.alpn) == 'array') ? join(',', t.alpn) : t.alpn,
			obfs: o.obfs?.type, 'obfs-password': o.obfs?.password }) + r;
	}
	case 'tuic': {
		const t = o.tls ?? {};
		return 'tuic://' + enc(o.uuid) + ':' + enc(o.password) + '@' + hp(o) + qs({ sni: t.server_name,
			alpn: (type(t.alpn) == 'array') ? join(',', t.alpn) : t.alpn, allow_insecure: t.insecure ? '1' : null,
			congestion_control: o.congestion_control, udp_relay_mode: o.udp_relay_mode }) + r;
	}
	}
	return null;
};

// --- one server, two engines -----------------------------------------------------------------------------------

// Checked with "xray run -test" (Xray 26.10) and "sing-box check" (1.14): both run VLESS, VMess, Trojan and
// Shadowsocks over TCP, WebSocket, gRPC and HTTPUpgrade, with TLS or Reality. Xray has no HTTP/2 transport and no
// "skip the certificate check" any more; sing-box has no XHTTP, no VLESS encryption and no ML-DSA Reality check.
const XRAY_TYPES = [ 'vless', 'vmess', 'trojan', 'shadowsocks' ];

// a finalmask (Xray) that only splits TCP into fragments: what sing-box does with tls.fragment (its own sizes)
function fm_fragment_only(fm) {
	if (type(fm) != 'object') return false;
	for (let k in keys(fm)) if (k != 'tcp') return false;
	const t = fm.tcp;
	return type(t) == 'array' && length(t) > 0 && length(filter(t, (x) => x?.type != 'fragment')) == 0;
}

// Hysteria2 in Xray (protocol "hysteria", version 2; Xray 26): the password in hysteriaSettings.auth, Salamander
// obfuscation and the QUIC settings in finalmask
function hy2_to_xray(o) {
	const t = o.tls ?? {}, x = o._x ?? {};
	if (t.insecure) return { error: 'Xray no longer skips the certificate check' };
	const fm = {};
	if (o.obfs?.type == 'salamander') fm.udp = [ { type: 'salamander', settings: { password: o.obfs.password } } ];
	if (type(x.hyq) == 'object') fm.quicParams = x.hyq;
	return { xray: clean({ protocol: 'hysteria', settings: { address: o.server, port: o.server_port, version: 2 },
		streamSettings: { network: 'hysteria', hysteriaSettings: { version: 2, auth: o.password }, security: 'tls',
			tlsSettings: { serverName: t.server_name, alpn: t.alpn, fingerprint: x.fp },
			finalmask: length(keys(fm)) ? fm : null } }) };
}
function hy2_from_xray(xo) {
	const st = xo.settings ?? {}, ss = xo.streamSettings ?? {}, h = ss.hysteriaSettings ?? {}, fm = ss.finalmask ?? {};
	if (int(st.version ?? h.version ?? 2) != 2) return { error: 'Hysteria 1 is not supported' };
	if (!st.address || !st.port) return { error: 'no server address' };
	const t = ss.tlsSettings ?? {};
	const o = { type: 'hysteria2', server: '' + st.address, server_port: int(st.port), password: h.auth,
		tls: { enabled: true, server_name: t.serverName ?? st.address, alpn: t.alpn, insecure: t.allowInsecure ? true : null } }, x = {};
	for (let u in (type(fm.udp) == 'array' ? fm.udp : [])) {
		if (u?.type == 'salamander') o.obfs = { type: 'salamander', password: u.settings?.password ?? '' };
		else return { error: 'no sing-box form for the obfuscation ' + u?.type };
	}
	if (type(fm.quicParams) == 'object') x.hyq = fm.quicParams;
	if (length(t.fingerprint ?? '')) x.fp = t.fingerprint;
	if (length(keys(x))) o._x = x;
	return { outbound: clean(o) };
}

// WebSocket starts with an HTTP/1.1 Upgrade: offered h2 in the ALPN, a server that speaks it (nginx in front) picks
// h2 and the upgrade never comes (EOF). Neither engine leaves h2 out by itself, so the ALPN of a ws server goes to
// both without it (the link and the export keep it as given); null: no ALPN at all
function ws_alpn(o) {
	const a = o?.tls?.alpn;
	if (o?.transport?.type != 'ws' || type(a) != 'array') return a;
	const rest = filter(a, (x) => x != 'h2');
	return length(rest) ? rest : null;
}

export function singbox_why(o) {
	for (let h in (type(o?._chain) == 'array' ? o._chain : [])) {
		if (h?.type == 'fragment') continue;
		const w = singbox_why(h);
		if (w) return w + ' (in the chain)';
	}
	if (o?.transport?.type == 'xhttp') return 'sing-box has no XHTTP transport';
	// a gRPC serviceName starting with "/" is Xray's custom path ("/a/b" is the path /a/b, "|" adds TunMulti's
	// name); sing-box always asks for "/<service_name>/Tun", so the server answers 404
	if (o?.transport?.type == 'grpc' && substr(o.transport.service_name ?? '', 0, 1) == '/')
		return 'sing-box has no custom gRPC path';
	if (o?._x?.encryption) return 'sing-box has no VLESS encryption';
	if (o?._x?.pqv) return 'sing-box has no ML-DSA check of Reality';
	if (o?._x?.pcs) return 'sing-box cannot check this certificate pin (pcs)';
	if (o?._x?.fm && !fm_fragment_only(o._x.fm)) return 'sing-box has no finalmask (fm)';
	return null;
};

// a server in the form above -> { xray: outbound } | { error }
function to_xray1(o) {
	if (o?.type == 'hysteria2') return hy2_to_xray(o);
	if (index(XRAY_TYPES, o?.type) < 0) return { error: 'Xray runs here only VLESS, VMess, Trojan, Shadowsocks and Hysteria2' };
	const t = o.tls ?? {}, tr = o.transport ?? {}, x = o._x ?? {};
	// a pinned certificate (pcs) is checked by its hash instead: the "insecure" next to it is what older clients need
	if (t.enabled && t.insecure && !x.pcs) return { error: 'Xray no longer skips the certificate check' };
	const ss = { network: 'tcp' };
	switch (tr.type ?? 'tcp') {
	case 'tcp': break;
	case 'ws': ss.network = 'ws'; ss.wsSettings = { path: tr.path ?? '/', host: tr.headers?.Host }; break;
	case 'grpc': ss.network = 'grpc'; ss.grpcSettings = { serviceName: tr.service_name ?? '' }; break;
	case 'httpupgrade': ss.network = 'httpupgrade'; ss.httpupgradeSettings = { path: tr.path ?? '/', host: tr.host }; break;
	case 'xhttp': ss.network = 'xhttp'; ss.xhttpSettings = { path: tr.path ?? '/', host: tr.host, mode: tr.mode, extra: tr.extra }; break;
	case 'http': return { error: 'Xray has no HTTP/2 transport any more' };
	default: return { error: 'Xray has no transport ' + tr.type };
	}
	if (t.enabled && t.reality?.enabled) {
		ss.security = 'reality';
		ss.realitySettings = { serverName: t.server_name, fingerprint: t.utls?.fingerprint ?? 'chrome',
			publicKey: t.reality.public_key, shortId: t.reality.short_id ?? '', spiderX: x.spx, mldsa65Verify: x.pqv };
	}
	else if (t.enabled) {
		ss.security = 'tls';
		ss.tlsSettings = { serverName: t.server_name, alpn: ws_alpn(o), fingerprint: t.utls?.fingerprint, pinnedPeerCertSha256: x.pcs };
	}
	if (x.fm) ss.finalmask = x.fm;
	let settings;
	if (o.type == 'vless')
		settings = { vnext: [ { address: o.server, port: o.server_port, users: [ { id: o.uuid, encryption: x.encryption ?? 'none', flow: o.flow } ] } ] };
	else if (o.type == 'vmess')
		settings = { vnext: [ { address: o.server, port: o.server_port, users: [ { id: o.uuid, alterId: o.alter_id ?? 0, security: o.security ?? 'auto' } ] } ] };
	else if (o.type == 'trojan')
		settings = { servers: [ { address: o.server, port: o.server_port, password: o.password } ] };
	else
		settings = { servers: [ { address: o.server, port: o.server_port, method: o.method, password: o.password } ] };
	return { xray: clean({ protocol: o.type, settings, streamSettings: ss }) };
};

// with its chain (_chain: each hop converted, a fragment hop -> Xray's freedom with "fragment")
export function to_xray(o) {
	const r = to_xray1(o);
	if (r.error || type(o?._chain) != 'array') return r;
	const ch = [];
	for (let h in o._chain) {
		if (h?.type == 'fragment') { push(ch, { protocol: 'freedom', settings: { fragment: h.fragment } }); continue; }
		const x = to_xray1(h);
		if (x.error) return { error: 'in the chain: ' + x.error };
		push(ch, x.xray);
	}
	if (length(ch)) r.xray._chain = ch;
	return r;
};

export function xray_why(o) { return to_xray(o).error; };

// an Xray outbound -> { outbound } in the form above | { error } (then it stays an Xray-only server)
function from_xray1(xo) {
	const p = xo?.protocol, st = xo?.settings ?? {}, ss = xo?.streamSettings ?? {};
	if (p == 'hysteria') return hy2_from_xray(xo);
	if (index(XRAY_TYPES, p) < 0) return { error: 'no sing-box form for Xray ' + p };
	// "vnext" / "servers", or the newer flat form (address, port, id right in settings)
	const srv = (p == 'vless' || p == 'vmess') ? (st.vnext?.[0] ?? st) : (st.servers?.[0] ?? st);
	const u = (p == 'vless' || p == 'vmess') ? (srv.users?.[0] ?? srv) : srv;
	if (!srv?.address || !srv?.port) return { error: 'no server address' };
	const o = { type: p, server: '' + srv.address, server_port: int(srv.port) }, x = {};
	if (p == 'vless') {
		o.uuid = u.id;
		if (length(u.flow ?? '')) o.flow = u.flow;
		if (length(u.encryption ?? '') && u.encryption != 'none') x.encryption = u.encryption;
	}
	else if (p == 'vmess') { o.uuid = u.id; o.alter_id = int(u.alterId ?? 0); o.security = u.security ?? 'auto'; }
	else if (p == 'trojan') o.password = u.password;
	else { o.method = u.method; o.password = u.password; }
	const net = ss.network ?? 'tcp';
	switch (net) {
	case 'tcp': case 'raw':
		if ((ss.tcpSettings ?? ss.rawSettings)?.header?.type == 'http') return { error: 'no sing-box form for TCP with an HTTP header' };
		break;
	case 'ws': {
		const w = ss.wsSettings ?? {}, h = w.host ?? w.headers?.Host;
		o.transport = { type: 'ws', path: w.path ?? '/', headers: h ? { Host: h } : null };
		break;
	}
	case 'grpc': o.transport = { type: 'grpc', service_name: ss.grpcSettings?.serviceName ?? '' }; break;
	case 'httpupgrade': { const h = ss.httpupgradeSettings ?? {}; o.transport = { type: 'httpupgrade', path: h.path ?? '/', host: h.host }; break; }
	case 'xhttp': case 'splithttp': {
		const h = ss.xhttpSettings ?? ss.splithttpSettings ?? {};
		// an Xray config has the other settings (xPaddingBytes, xmux, downloadSettings ...) right here; a link
		// carries them in "extra": they go there
		let extra = type(h.extra) == 'object' ? { ...h.extra } : null;
		for (let k, v in h) if (index([ 'path', 'host', 'mode', 'extra' ], k) < 0) (extra ??= {})[k] = v;
		o.transport = { type: 'xhttp', path: h.path ?? '/', host: h.host, mode: h.mode, extra };
		break;
	}
	default: return { error: 'no sing-box form for the transport ' + net };
	}
	if (ss.security == 'reality') {
		const r = ss.realitySettings ?? {};
		o.tls = { enabled: true, server_name: r.serverName, utls: { enabled: true, fingerprint: r.fingerprint ?? 'chrome' },
			reality: { enabled: true, public_key: r.publicKey ?? '', short_id: r.shortId ?? '' } };
		if (length(r.spiderX ?? '')) x.spx = r.spiderX;
		if (length(r.mldsa65Verify ?? '')) x.pqv = r.mldsa65Verify;
	}
	else if (ss.security == 'tls') {
		const t = ss.tlsSettings ?? {};
		o.tls = { enabled: true, server_name: t.serverName ?? o.server, alpn: t.alpn, insecure: t.allowInsecure ? true : null,
			utls: t.fingerprint ? { enabled: true, fingerprint: t.fingerprint } : null };
		if (length(t.pinnedPeerCertSha256 ?? '')) x.pcs = '' + t.pinnedPeerCertSha256;
	}
	else if (length(ss.security ?? '') && ss.security != 'none') return { error: 'no sing-box form for the security ' + ss.security };
	if (type(ss.finalmask) == 'object') x.fm = ss.finalmask;
	if (length(keys(x))) o._x = x;
	return { outbound: clean(o) };
};

// with its chain (_chain; Xray's freedom with "fragment" -> a fragment hop)
export function from_xray(xo) {
	const r = from_xray1(xo);
	if (r.error || type(xo?._chain) != 'array') return r;
	const ch = [];
	for (let h in xo._chain) {
		if (h?.protocol == 'freedom') { if (h.settings?.fragment) push(ch, { type: 'fragment', fragment: h.settings.fragment }); continue; }
		const x = from_xray1(h);
		if (x.error) return { error: 'in the chain: ' + x.error };
		push(ch, x.outbound);
	}
	if (length(ch)) r.outbound._chain = ch;
	return r;
};

// the server in sing-box's own terms: what only Xray needs left out
function for_singbox1(o) {
	if (type(o) != 'object') return o;
	let c = o;
	if (c._x != null) {
		// a finalmask that only fragments the TLS hello: sing-box's own fragmentation
		const frag = fm_fragment_only(c._x.fm) && c.tls?.enabled;
		c = { ...c }; delete c._x;
		if (frag) c.tls = { ...c.tls, fragment: true };
	}
	const a = ws_alpn(c);
	if (a != c.tls?.alpn) {   // a ws server offering h2 (ws_alpn)
		c = { ...c, tls: { ...c.tls } };
		if (a) c.tls.alpn = a; else delete c.tls.alpn;
	}
	return c;
};

// ...and its chain: each hop in sing-box's terms; a fragment hop is "tls.fragment" of the server (or hop) that
// dials through it - sing-box has no fragmenting outbound - and is dropped when that one has no TLS
export function for_singbox(o) {
	if (type(o) != 'object') return o;
	if (type(o._chain) != 'array') return for_singbox1(o);
	const all = [ o, ...o._chain ], out = [];
	for (let i = 0; i < length(all); i++) {
		const x = all[i];
		if (x?.type == 'fragment') {
			const prev = out[length(out) - 1];
			if (prev?.tls?.enabled) prev.tls = { ...prev.tls, fragment: true };
			continue;
		}
		const y = for_singbox1(i == 0 ? { ...x, _chain: null } : x);
		push(out, (y == x) ? { ...x } : y);
	}
	const c = out[0];
	delete c._chain;
	if (length(out) > 1) c._chain = slice(out, 1);
	return c;
};

// ---- chains ------------------------------------------------------------------------------------------------------
// A server reached through other servers (a provider's entry point, then the exit) carries them in "_chain", in
// every form (the one above, sing-box's, Xray's): the first the one it dials through, the last the one dialed
// directly. A fragment hop ({ type: 'fragment', fragment }, Xray: a freedom outbound with "fragment") is TLS
// fragmentation of the one before it, not a server. engines.render makes the outbounds of it (chain_expand).
const CHAIN_MAX = 4;
const SB_PROXY = [ 'vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'hysteria', 'tuic', 'wireguard', 'anytls', 'shadowtls', 'socks', 'http' ];

function copy(o) { return json(sprintf('%J', o)); }

// the tag an Xray outbound dials through: sockopt.dialerProxy, or the old proxySettings (Xray 26 refuses it:
// "has been removed and migrated to streamSettings.sockopt.dialerProxy")
export function xray_via(o) { return o?.streamSettings?.sockopt?.dialerProxy ?? o?.proxySettings?.tag; };

// the tags the outbounds of an Xray config dial through: an outbound only these name is an entry point, no server
export function xray_hop_tags(outbounds) {
	const t = {};
	for (let o in outbounds) { const v = (type(o) == 'object') ? xray_via(o) : null; if (v != null) t[v] = true; }
	return t;
};

// an outbound of an Xray config with what it dials through -> { xray: outbound with _chain } | { error }; the
// tags and the dialers left out (engines.render gives its own)
export function xray_chain(outbounds, main) {
	const by = {}, seen = {};
	for (let o in outbounds) if (type(o) == 'object' && o.tag != null) by[o.tag] = o;
	const strip = (o) => {
		const x = copy(o);
		delete x.tag; delete x.proxySettings;
		const so = x.streamSettings?.sockopt;
		if (so) { delete so.dialerProxy; if (!length(keys(so))) delete x.streamSettings.sockopt; }
		return x;
	};
	const ch = [];
	if (main.tag != null) seen[main.tag] = true;
	for (let cur = main; xray_via(cur) != null; ) {
		const t = xray_via(cur), h = by[t];
		if (!h) return { error: sprintf('it goes through "%s", which is not in the config', t) };
		if (seen[t]) return { error: 'its chain goes round in a circle' };
		seen[t] = true;
		if (h.protocol == 'freedom') { if (h.settings?.fragment) push(ch, { protocol: 'freedom', settings: { fragment: h.settings.fragment } }); }
		else if (index(XRAY_TYPES, h.protocol) >= 0) push(ch, strip(h));
		else return { error: sprintf('it goes through "%s" (%s): Detour runs VLESS, VMess, Trojan and Shadowsocks in a chain', t, h.protocol) };
		if (length(ch) > CHAIN_MAX) return { error: 'a chain of more than 4 servers' };
		cur = h;
	}
	const x = strip(main);
	if (length(ch)) x._chain = ch;
	return { xray: x };
};

// the same for sing-box outbounds ("detour": the tag it dials through) -> { outbound with _chain } | { error }
export function singbox_hop_tags(outbounds) {
	const t = {};
	for (let o in outbounds) if (type(o) == 'object' && o.detour != null) t[o.detour] = true;
	return t;
};
export function singbox_chain(outbounds, main) {
	const by = {}, seen = {};
	for (let o in outbounds) if (type(o) == 'object' && o.tag != null) by[o.tag] = o;
	const strip = (o) => { const x = copy(o); delete x.tag; delete x.detour; return x; };
	const ch = [];
	if (main.tag != null) seen[main.tag] = true;
	for (let cur = main; cur.detour != null; ) {
		const t = cur.detour, h = by[t];
		if (!h) return { error: sprintf('it goes through "%s", which is not in the config', t) };
		if (seen[t]) return { error: 'its chain goes round in a circle' };
		seen[t] = true;
		if (h.type == 'direct') break;
		if (index(SB_PROXY, h.type) < 0) return { error: sprintf('it goes through "%s" (%s), which is no server', t, h.type) };
		push(ch, strip(h));
		if (length(ch) > CHAIN_MAX) return { error: 'a chain of more than 4 servers' };
		cur = h;
	}
	const x = strip(main);
	if (length(ch)) x._chain = ch;
	return { outbound: x };
};

// a server in an engine's form (Xray: "protocol") -> its outbounds for the config: [ the server tagged "tag", its
// hops tagged "<prefix>-1" ... ], each dialing through the next; the last one dials directly (the underlay mark and
// "via" go on it). The hops' tags must not start like a server's ("s1"): Xray's balancer and observatory take
// every tag that starts with one in their selector.
export function chain_expand(o, tag, prefix) {
	const xr = o?.protocol != null;
	const all = [ o, ...(type(o?._chain) == 'array' ? o._chain : []) ], out = [];
	for (let i = 0; i < length(all); i++) {
		const x = copy(all[i]);
		delete x._chain;
		x.tag = (i == 0) ? tag : sprintf('%s-%d', prefix, i);
		push(out, x);
	}
	for (let i = 0; i < length(out) - 1; i++) {
		if (xr) { out[i].streamSettings ??= {}; out[i].streamSettings.sockopt ??= {}; out[i].streamSettings.sockopt.dialerProxy = out[i + 1].tag; }
		else out[i].detour = out[i + 1].tag;
	}
	return out;
};

// "host:port" of each hop, the entry point last (for the pages)
export function chain_hosts(o) {
	const out = [];
	for (let h in (type(o?._chain) == 'array' ? o._chain : [])) {
		if (h?.type == 'fragment' || h?.protocol == 'freedom') continue;
		const v = h.protocol ? (h.settings?.vnext?.[0] ?? h.settings?.servers?.[0] ?? h.settings) : null;
		const host = v ? v.address : h.server, port = v ? v.port : h.server_port;
		push(out, (index(host ?? '', ':') >= 0 ? '[' + host + ']' : host) + ':' + port);
	}
	return out;
};

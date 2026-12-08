'use strict';
'require baseclass';

// Text from the router (names of exits and servers come from subscriptions and links) never becomes HTML:
// LuCI's E() puts a string child in with innerHTML, here it always goes in as a text node.
const E = function(tag, attr, data) {
	if (!(attr instanceof Object) || Array.isArray(attr)) { data = attr; attr = {}; }
	return L.dom.create(tag, attr, (typeof data == 'string' || typeof data == 'number') ? [ data ] : data);
};

// The settings of a sing-box proxy outbound as form fields: server, keys, security (TLS / Reality), transport.
// read() returns the outbound with the fields written back into a copy of the original, so anything the form
// does not show (multiplex, padding, …) stays as it was.

const TYPES = [ 'vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'tuic' ];
const SS_METHODS = [ '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305',
	'aes-128-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305' ];
const FP = [ '', 'chrome', 'firefox', 'safari', 'ios', 'edge', 'android', 'random', 'randomized' ];

function input(v, ph) { return E('input', { 'class': 'cbi-input-text', 'value': v == null ? '' : String(v), 'placeholder': ph || '' }); }
function select(v, opts) {
	return E('select', { 'class': 'cbi-input-select' }, opts.map(function(o) {
		const val = Array.isArray(o) ? o[0] : o, txt = Array.isArray(o) ? o[1] : (o || '—');
		return E('option', { 'value': val, 'selected': String(v == null ? '' : v) == val ? '' : null }, txt);
	}));
}
function check(v) { return E('input', { 'type': 'checkbox', 'class': 'cbi-input-checkbox', 'checked': v ? '' : null }); }
function row(title, field, descr) {
	return E('div', { 'class': 'cbi-value' }, [
		E('label', { 'class': 'cbi-value-title' }, title),
		E('div', { 'class': 'cbi-value-field' }, descr ? [ field, E('div', { 'class': 'cbi-value-description' }, descr) ] : field)
	]);
}
function val(el) { return el.value.trim(); }
function set(o, k, v) { if (v === '' || v == null) delete o[k]; else o[k] = v; }

// a TrustTunnel server (tt.uc on the router): its own fields, no TLS / transport of sing-box
const TT_PROFILES = [ 'chrome', 'chrome_canary', 'safari', 'firefox', 'okhttp', 'openssl', 'boringssl' ];
function lines(v) { return (Array.isArray(v) ? v : []).join('\n'); }
function list(el) { return el.value.split(/[\s,]+/).map(function(s) { return s.trim(); }).filter(function(s) { return s; }); }
function buildTT(o) {
	const f = {};
	f.hostname = input(o.hostname, 'vpn.example.org');
	f.addresses = E('textarea', { 'class': 'cbi-input-textarea', 'rows': 2, 'placeholder': '203.0.113.5:443' }, lines(o.addresses));
	f.username = input(o.username);
	f.password = input(o.password);
	f.proto = select(o.upstream_protocol || 'http2', [ [ 'http2', 'HTTP/2 (TLS, TCP)' ], [ 'http3', 'HTTP/3 (QUIC, UDP)' ] ]);
	f.sni = input(o.custom_sni, _('the host name'));
	f.profile = select(o.tls_profile || 'chrome', TT_PROFILES);
	f.antidpi = check(o.anti_dpi);
	f.ipv6 = check(o.has_ipv6 !== false);
	f.insecure = check(o.skip_verification);
	f.cert = E('textarea', { 'class': 'cbi-input-textarea detour-code', 'rows': 4, 'spellcheck': 'false', 'wrap': 'off',
		'placeholder': '-----BEGIN CERTIFICATE-----' }, o.certificate || '');
	f.crand = input(o.client_random, _('hex, as the server says'));
	f.crkey = input(o.client_random_auth_key, _('hex, as the server says'));
	f.dns = input((o.dns_upstreams || []).join(', '), _('empty: as the server says'));
	f.sub = input(o.subscription_url, 'https://…');
	const rows = [
		row(_('Host name'), f.hostname, _('The name of the server\'s certificate.')),
		row(_('Addresses'), f.addresses, _('address:port, one per line. With several, the client connects to the fastest.')),
		row(_('User name'), f.username), row(_('Password'), f.password),
		row(_('Protocol'), f.proto, _('HTTP/3 is often faster; where UDP is blocked or slowed, HTTP/2.')),
		E('details', { 'class': 'detour-details' }, [ E('summary', {}, _('More settings')),
			row('SNI', f.sni, _('Only when the server gave one: the name shown in the handshake instead of the host name.')),
			row(_('Browser fingerprint'), f.profile, _('Which browser the handshake imitates.')),
			row(_('Anti-DPI'), f.antidpi, _('Breaks the handshake into pieces that blocking equipment does not put together. Only when the server is blocked without it.')),
			row('IPv6', f.ipv6, _('The server carries IPv6.')),
			row(_('Server certificate'), f.cert, _('For a server with a self-made certificate: what it gave you (PEM). Empty: the usual certificate check.')),
			row(_('Do not check the certificate'), f.insecure, _('Only for your own server with a self-made certificate.')),
			row(_('Client random prefix'), f.crand), row(_('Client random key'), f.crkey),
			row(_('DNS servers in the tunnel'), f.dns, _('For DNS queries sent through the tunnel. The server gives them; empty is fine.')),
			row(_('Subscription address'), f.sub, _('The server\'s settings are updated from it.')) ])
	];
	return {
		node: E('div', {}, rows),
		read: function() {
			const n = JSON.parse(JSON.stringify(o));
			if (!val(f.hostname)) throw new Error(_('The host name is empty'));
			const ad = list(f.addresses);
			if (!ad.length) throw new Error(_('No address'));
			ad.forEach(function(a) { if (!/^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9._-]+):\d{1,5}$/.test(a)) throw new Error(_('An address is address:port: %s').format(a)); });
			n.type = 'trusttunnel';
			n.hostname = val(f.hostname); n.addresses = ad;
			set(n, 'username', val(f.username)); set(n, 'password', f.password.value);
			n.upstream_protocol = f.proto.value; n.tls_profile = f.profile.value;
			set(n, 'custom_sni', val(f.sni));
			n.anti_dpi = f.antidpi.checked; n.has_ipv6 = f.ipv6.checked; n.skip_verification = f.insecure.checked;
			set(n, 'certificate', f.cert.value.trim() ? f.cert.value.trim() + '\n' : '');
			set(n, 'client_random', val(f.crand)); set(n, 'client_random_auth_key', val(f.crkey));
			n.dns_upstreams = list(f.dns);
			set(n, 'subscription_url', val(f.sub));
			return n;
		}
	};
}

return baseclass.extend({
	supported: function(o) { return o && !o.protocol && (TYPES.indexOf(o.type) >= 0 || o.type == 'trusttunnel'); },

	// o: the outbound (sing-box, or a TrustTunnel server); returns { node, read() }
	build: function(o) {
		if (o.type == 'trusttunnel') return buildTT(o);
		const t = o.type;
		const tls = o.tls || {}, tr = o.transport || {};
		const f = {};
		const rows = [];
		const show = function(r, on) { r.style.display = on ? '' : 'none'; };

		f.server = input(o.server, 'vpn.example.org');
		f.port = input(o.server_port, '443');
		rows.push(row(_('Server address'), f.server), row(_('Server port'), f.port));

		if (t == 'vless' || t == 'vmess' || t == 'tuic') { f.uuid = input(o.uuid, 'xxxxxxxx-xxxx-…'); rows.push(row('UUID', f.uuid)); }
		if (t == 'trojan' || t == 'shadowsocks' || t == 'hysteria2' || t == 'tuic') { f.password = input(o.password); rows.push(row(_('Password'), f.password)); }
		if (t == 'shadowsocks') {
			f.method = select(o.method, SS_METHODS.indexOf(o.method) >= 0 ? SS_METHODS : SS_METHODS.concat([ o.method ]));
			rows.push(row(_('Encryption'), f.method));
		}
		if (t == 'vless') {
			f.flow = select(o.flow || '', [ [ '', _('not set') ], [ 'xtls-rprx-vision', 'xtls-rprx-vision' ] ]);
			rows.push(row('Flow', f.flow, _('Vision is used with TCP and TLS or Reality, as the server says.')));
		}
		if (t == 'vmess') { f.vsec = select(o.security || 'auto', [ 'auto', 'aes-128-gcm', 'chacha20-poly1305', 'none', 'zero' ]); rows.push(row(_('Encryption'), f.vsec)); }
		if (t == 'hysteria2') {
			f.obfs = input(o.obfs && o.obfs.password, _('empty: no obfuscation'));
			rows.push(row(_('Obfuscation password (salamander)'), f.obfs));
		}
		if (t == 'tuic') {
			f.cc = select(o.congestion_control || '', [ [ '', _('default') ], 'cubic', 'new_reno', 'bbr' ]);
			rows.push(row(_('Congestion control'), f.cc));
		}

		// security: TLS-based protocols (hysteria2, tuic) always have TLS; vless / vmess / trojan choose
		const quic = (t == 'hysteria2' || t == 'tuic');
		const secRows = [];
		if (!quic && t != 'shadowsocks') {
			f.sec = select(tls.reality && tls.reality.enabled ? 'reality' : (tls.enabled ? 'tls' : 'none'),
				[ [ 'none', _('not set') ], [ 'tls', 'TLS' ], [ 'reality', 'Reality' ] ]);
			rows.push(row(_('Security'), f.sec, _('As the server is set up: Reality pretends to be another site, TLS is an ordinary certificate.')));
		}
		if (t != 'shadowsocks') {
			f.sni = input(tls.server_name, _('the server address'));
			f.fp = select((tls.utls && tls.utls.fingerprint) || '', FP);
			f.alpn = input((tls.alpn || []).join(','), quic ? 'h3' : 'h2,http/1.1');
			f.insecure = check(tls.insecure);
			f.pbk = input(tls.reality && tls.reality.public_key);
			f.sid = input(tls.reality && tls.reality.short_id);
			const rSni = row('SNI', f.sni, _('The site name shown in the handshake. For Reality - the site it pretends to be.'));
			const rFp = row(_('Browser fingerprint'), f.fp, _('Which browser the handshake imitates (uTLS). Reality needs one; chrome if unsure.'));
			const rAlpn = row('ALPN', f.alpn);
			const rIns = row(_('Do not check the certificate'), f.insecure, _('Only for your own server with a self-made certificate.'));
			const rPbk = row(_('Reality public key'), f.pbk), rSid = row('Short ID', f.sid);
			secRows.push(rSni, rFp, rAlpn, rIns, rPbk, rSid);
			const upd = function() {
				const s = quic ? 'tls' : f.sec.value;
				[ rSni, rFp, rAlpn ].forEach(function(r) { show(r, s != 'none'); });
				show(rIns, s == 'tls'); show(rPbk, s == 'reality'); show(rSid, s == 'reality');
				if (quic) show(rFp, false);
			};
			if (f.sec) f.sec.addEventListener('change', upd);
			upd();
			secRows.forEach(function(r) { rows.push(r); });
		}

		// transport
		if (t == 'vless' || t == 'vmess' || t == 'trojan') {
			f.net = select(tr.type || 'tcp', [ [ 'tcp', 'TCP' ], [ 'ws', 'WebSocket' ], [ 'grpc', 'gRPC' ], [ 'http', 'HTTP/2' ], [ 'httpupgrade', 'HTTPUpgrade' ] ]);
			f.path = input(tr.path, '/');
			f.host = input(tr.type == 'ws' ? (tr.headers && tr.headers.Host) : (Array.isArray(tr.host) ? tr.host.join(',') : tr.host));
			f.svc = input(tr.service_name);
			const rPath = row(_('Path'), f.path), rHost = row('Host', f.host), rSvc = row(_('gRPC service name'), f.svc);
			rows.push(row(_('Transport'), f.net), rPath, rHost, rSvc);
			const upd = function() {
				const n = f.net.value;
				show(rPath, n == 'ws' || n == 'http' || n == 'httpupgrade');
				show(rHost, n == 'ws' || n == 'http' || n == 'httpupgrade');
				show(rSvc, n == 'grpc');
			};
			f.net.addEventListener('change', upd);
			upd();
		}

		return {
			node: E('div', {}, rows),
			read: function() {
				const n = JSON.parse(JSON.stringify(o));
				const port = parseInt(val(f.port), 10);
				if (!val(f.server)) throw new Error(_('The server address is empty'));
				if (!(port >= 1 && port <= 65535)) throw new Error(_('The port must be 1-65535'));
				n.server = val(f.server); n.server_port = port;
				if (f.uuid) { if (!/^[0-9a-fA-F-]{8,}$/.test(val(f.uuid))) throw new Error(_('UUID looks wrong')); n.uuid = val(f.uuid); }
				if (f.password) set(n, 'password', f.password.value);
				if (f.method) n.method = f.method.value;
				if (f.flow) set(n, 'flow', f.flow.value);
				if (f.vsec) n.security = f.vsec.value;
				if (f.obfs) { if (val(f.obfs)) n.obfs = { type: 'salamander', password: f.obfs.value }; else delete n.obfs; }
				if (f.cc) set(n, 'congestion_control', f.cc.value);
				if (f.sni) {
					const s = quic ? 'tls' : f.sec.value;
					if (s == 'none') delete n.tls;
					else {
						const nt = n.tls || {};
						nt.enabled = true;
						set(nt, 'server_name', val(f.sni));
						const alpn = val(f.alpn) ? val(f.alpn).split(/\s*,\s*/) : null;
						if (alpn) nt.alpn = alpn; else delete nt.alpn;
						if (s == 'tls' && f.insecure.checked) nt.insecure = true; else delete nt.insecure;
						const fp = f.fp.value || (s == 'reality' ? 'chrome' : '');
						if (fp && !quic) nt.utls = { enabled: true, fingerprint: fp }; else delete nt.utls;
						if (s == 'reality') {
							if (!val(f.pbk)) throw new Error(_('Reality needs the public key'));
							nt.reality = { enabled: true, public_key: val(f.pbk), short_id: val(f.sid) };
						}
						else delete nt.reality;
						n.tls = nt;
					}
				}
				if (f.net) {
					const k = f.net.value;
					if (k == 'tcp') delete n.transport;
					else if (k == 'ws') n.transport = { type: 'ws', path: val(f.path) || '/', headers: val(f.host) ? { Host: val(f.host) } : undefined };
					else if (k == 'grpc') n.transport = { type: 'grpc', service_name: val(f.svc) };
					else if (k == 'http') n.transport = { type: 'http', path: val(f.path) || '/', host: val(f.host) ? val(f.host).split(/\s*,\s*/) : undefined };
					else n.transport = { type: 'httpupgrade', path: val(f.path) || '/', host: val(f.host) || undefined };
					if (n.transport) n.transport = JSON.parse(JSON.stringify(n.transport));
				}
				return n;
			}
		};
	}
});

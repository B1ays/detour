'use strict';
'require view';
'require detour.menufresh';
'require detour.data as pdata';
'require rpc';
'require ui';
'require uci';
'require dom';
'require detour.outform as outform';
'require detour.pkg as pkg';
'require detour.addexit as addexit';
'require detour.warpui as warpui';
'require poll';
'require detour.apply as dapply';

// Text from the router (names of exits and servers come from subscriptions and links) never becomes HTML:
// LuCI's E() puts a string child in with innerHTML, here it always goes in as a text node.
const E = function(tag, attr, data) {
	if (!(attr instanceof Object) || Array.isArray(attr)) { data = attr; attr = {}; }
	return L.dom.create(tag, attr, (typeof data == 'string' || typeof data == 'number') ? [ data ] : data);
};

// Exits and subscriptions as cards: what each exit is (protocol, server, the exit it rides), its state,
// a real check, editing of what belongs to it, removal with everything it owns. The daemon describes the
// exits (exits_info, no secrets); edits of names and of WireGuard/AmneziaWG settings are plain UCI.

// a detour RPC as the handlers read it: an object, or { error } for a ubus status (a number: the method failed, timed
// out) - without it a status passed as a success. A refused request (no answer in time, the session gone) still
// rejects: L.resolveDefault gives its default, the action handlers catch it
// a request the router did not answer: said in place of the answer
function failNote(e) { return note(_('No answer from the router: %s').format((e && e.message) || String(e)), 'warning'); }

function rpcSafe(fn) {
	return function() {
		return fn.apply(this, arguments).then(function(r) {
			return (typeof r == 'number') ? { error: _('the router answered with code %d').format(r) } : r;
		});
	};
}
const callInfo = rpcSafe(rpc.declare({ object: 'detour', method: 'exits_info' }));
const callCheck = rpcSafe(rpc.declare({ object: 'detour', method: 'exit_check', params: [ 'name' ] }));
const callRemove = rpcSafe(rpc.declare({ object: 'detour', method: 'exit_remove', params: [ 'name' ] }));
const callPick = rpcSafe(rpc.declare({ object: 'detour', method: 'exit_pick', params: [ 'name', 'key' ] }));
const callCfgGet = rpcSafe(rpc.declare({ object: 'detour', method: 'exit_config_get', params: [ 'name' ] }));
const callCfgSet = rpcSafe(rpc.declare({ object: 'detour', method: 'exit_config_set', params: [ 'name', 'config' ] }));
const callSetLink = rpcSafe(rpc.declare({ object: 'detour', method: 'exit_set_link', params: [ 'name', 'link' ] }));
const callSubUpdate = rpcSafe(rpc.declare({ object: 'detour', method: 'sub_update', params: [ 'name' ] }));
const callStatus = rpcSafe(rpc.declare({ object: 'detour', method: 'status' }));
const callSubState = rpcSafe(rpc.declare({ object: 'detour', method: 'sub_state', params: [ 'name' ] }));
const callSubCheck = rpcSafe(rpc.declare({ object: 'detour', method: 'sub_check', params: [ 'name', 'index' ] }));
const callExport = rpcSafe(rpc.declare({ object: 'detour', method: 'exit_export', params: [ 'name' ] }));
const callSpeed = rpcSafe(rpc.declare({ object: 'detour', method: 'exit_speed', params: [ 'name', 'direct' ] }));
const callSubSpeed = rpcSafe(rpc.declare({ object: 'detour', method: 'sub_speed', params: [ 'name', 'index' ] }));
const callDiag = rpcSafe(rpc.declare({ object: 'detour', method: 'exit_diag', params: [ 'name' ] }));
const callSetVia = rpcSafe(rpc.declare({ object: 'detour', method: 'exit_set_via', params: [ 'name', 'via' ] }));
const callSetFragment = rpcSafe(rpc.declare({ object: 'detour', method: 'exit_set_fragment', params: [ 'name', 'on' ] }));
const callTry = rpcSafe(rpc.declare({ object: 'detour', method: 'exit_try', params: [ 'name', 'action', 'to' ] }));
const callTryState = rpcSafe(rpc.declare({ object: 'detour', method: 'exit_try_state', params: [ 'name' ] }));
const callReload = rpcSafe(rpc.declare({ object: 'detour', method: 'reload' }));
const callWake = rpcSafe(rpc.declare({ object: 'detour', method: 'exit_wake', params: [ 'name' ] }));
const callSubServers = rpcSafe(rpc.declare({ object: 'detour', method: 'sub_servers', params: [ 'name' ] }));
const callSubServerInfo = rpcSafe(rpc.declare({ object: 'detour', method: 'sub_server_info', params: [ 'name', 'index' ] }));
const callSubSelect = rpcSafe(rpc.declare({ object: 'detour', method: 'sub_select', params: [ 'name', 'off', 'manual', 'rules' ] }));
const callGroupCreate = rpcSafe(rpc.declare({ object: 'detour', method: 'group_create', params: [ 'name', 'label', 'members', 'strategy', 'interval' ] }));
const callGroupAdd = rpcSafe(rpc.declare({ object: 'detour', method: 'group_add', params: [ 'group', 'name' ] }));
const callGroupUngroup = rpcSafe(rpc.declare({ object: 'detour', method: 'group_ungroup', params: [ 'name' ] }));
const callGroupDrop = rpcSafe(rpc.declare({ object: 'detour', method: 'group_drop', params: [ 'name' ] }));
const callGroupDissolve = rpcSafe(rpc.declare({ object: 'detour', method: 'group_dissolve', params: [ 'name' ] }));
const callGroupSet = rpcSafe(rpc.declare({ object: 'detour', method: 'group_set', params: [ 'name', 'strategy', 'interval', 'interrupt' ] }));

// AmneziaWG masking parameters (amneziawg-tools 3.1 names, network UCI options awg_*), with what they do
const AWG = [
	[ 'jc', _('Junk packets (Jc)'), _('How many random packets go before the handshake. 0 = no masking by junk.') ],
	[ 'jmin', _('Junk size from (Jmin)'), _('Smallest junk packet, bytes.') ],
	[ 'jmax', _('Junk size to (Jmax)'), _('Largest junk packet, bytes.') ],
	[ 's1', _('Handshake padding (S1)'), _('Random bytes added to the handshake start. Must match the server.') ],
	[ 's2', _('Answer padding (S2)'), _('Random bytes added to the handshake answer. Must match the server.') ],
	[ 's3', _('Cookie padding (S3)'), _('Random bytes added to the cookie message. Must match the server.') ],
	[ 's4', _('Data padding (S4)'), _('Random bytes added to every data packet. Must match the server.') ],
	[ 'h1', 'H1', _('Packet type numbers (H1–H4) replace the standard WireGuard ones. Must match the server; WARP uses 1, 2, 3, 4.') ],
	[ 'h2', 'H2', '' ], [ 'h3', 'H3', '' ], [ 'h4', 'H4', '' ],
	[ 'i1', _('Imitation packet (I1)'), _('A packet that looks like another protocol (for example QUIC) sent before the handshake. For WARP Detour makes it itself.') ],
	[ 'content_padding_addition', _('Content padding (ContentPaddingAddition)'), _('AmneziaWG 3.1: a random amount of bytes added to the packets, a range like 32-128. Must match the server.') ],
	[ 'header_protection_key', _('Header protection key (HeaderProtectionKey)'), _('AmneziaWG 3.1: hides the packet types. Must match the server; without it the server drops every packet.'), true ]
];

function busy(btn, on) { btn.disabled = on; btn.classList.toggle('spinning', on); }
function note(text, cls) { return E('div', { 'class': 'alert-message ' + (cls || 'notice') }, text); }

// the rules of a subscription's automatic choice (autorules.uc): what each value is called, why a server is left out
// the apps a subscription is asked as (subs.uc UAS, the same order: tried in turn when none is chosen)
const SUB_UAS = [ 'v2rayNG/2.3.15', 'v2rayN/7.25.6', 'Happ/4.8.14', 'HiddifyNext/5.9.15 (android) like ClashMeta v2ray sing-box',
	'SFA (sing-box 1.14.7; language en_US)', 'Streisand/2.0' ];
const SUB_UA_NAMES = [ 'v2rayNG 2.3.15', 'v2rayN 7.25.6', 'Happ 4.8.14', 'Hiddify 5.9.15', 'sing-box 1.14.7 (SFA)', 'Streisand 2.0' ];
const RULE_DIMS = [ [ 'country', _('Countries') ], [ 'proto', _('Protocol') ], [ 'transport', _('Transport') ], [ 'security', _('Protection') ], [ 'chain', _('Chains') ] ];
const RULE_NAMES = {
	proto: { vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', shadowsocks: 'Shadowsocks', hysteria2: 'Hysteria2', tuic: 'TUIC', wireguard: 'WireGuard',
		anytls: 'AnyTLS', shadowtls: 'ShadowTLS', socks: 'SOCKS', http: 'HTTP' },
	transport: { tcp: 'TCP', ws: 'WebSocket', grpc: 'gRPC', xhttp: 'XHTTP', httpupgrade: 'HTTPUpgrade', h2: 'HTTP/2', quic: 'QUIC', kcp: 'mKCP' },
	security: { reality: 'Reality', tls: 'TLS' }
};
function ruleWord(k, v) {
	if (k == 'country') return (/^[A-Z]{2}$/.test(v) ? String.fromCodePoint(0x1F1E6 + v.charCodeAt(0) - 65, 0x1F1E6 + v.charCodeAt(1) - 65) + ' ' : '') + v;
	if (k == 'security' && v == 'none') return _('no TLS');
	if (k == 'chain') return (v == 'chain') ? _('through a chain') : _('without a chain');
	return (RULE_NAMES[k] || {})[v] || v;
}
const RULE_WHY = {
	proto: function(w) { return _('protocol %s is left out').format(w); },
	transport: function(w) { return _('transport %s is left out').format(w); },
	security: function(w) { return _('protection «%s» is left out').format(w); },
	chain: function(w) { return _('«%s» is left out').format(w); }
};
function fmtTime(ts) { return ts ? new Date(ts * 1000).toLocaleString() : ''; }

function stateBadge(x) {
	if (!x.enabled) return E('span', { 'class': 'detour-badge off' }, _('switched off'));
	if (x.via_off) return E('span', { 'class': 'detour-badge off' }, _('stopped'));
	if (x.idle) return E('span', { 'class': 'detour-badge off' }, _('not in use'));
	if (x.healthy && x.outside === false)
		return E('span', { 'class': 'detour-badge bad', 'title': _('The tunnel is up and Cloudflare answers through it, but nothing outside Cloudflare does: sites and the exits that connect through it do not work') }, _('only Cloudflare answers'));
	if (x.healthy) return E('span', { 'class': 'detour-badge ok' }, _('working'));
	if (x.checking) return E('span', { 'class': 'detour-badge off', 'title': _('Started, the first checks are running') }, _('checking…'));
	return E('span', { 'class': 'detour-badge bad' }, x.up ? _('not responding') : _('down'));
}

// an exit on an engine that no policy uses is not started (core.mark_idle): what the card says, and "start for a
// check" - its engine runs for 10 minutes (exit_wake), the page comes back once its device is up
function idleLine(x) {
	if (x.via_off) return E('div', { 'class': 'detour-muted' }, _('Stopped: it connects through «%s», which is switched off.').format(x.via_off_label || x.via_off));
	if (x.idle) return E('div', { 'class': 'detour-muted' }, _('Not started: no policy uses it. It starts by itself once a policy does.'));
	if (x.warm) return E('div', { 'class': 'detour-muted' }, _('Started for a check until %s.').format(new Date(x.warm * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })));
	return null;
}
function wakeButton(x) {
	if (x.via_off) return '';
	const b = E('button', { 'class': 'btn cbi-button-action', 'click': function() {
		busy(b, true);
		return callWake(x.name).then(function(r) {
			if (!r || r.error) { ui.addNotification(null, E('p', (r && r.error) || _('No answer from the router')), 'danger'); return; }
			// the engine's device comes up in a few seconds; at most 20 s of waiting
			let n = 0;
			const wait = function() {
				return L.resolveDefault(callStatus(), {}).then(function(s) {
					const e = ((s || {}).exits || []).filter(function(e) { return e.name == x.name; })[0];
					if ((e && e.up) || ++n >= 13) return location.reload();
					return new Promise(function(res) { window.setTimeout(res, 1500); }).then(wait);
				});
			};
			return wait();
		}).finally(function() { busy(b, false); });
	} }, _('Start for 10 minutes'));
	b.title = _('To check it or measure its speed before a policy uses it');
	return b;
}

function kindText(x) {
	return { 'wireguard': 'WireGuard', 'amneziawg': 'AmneziaWG', 'singbox': _('proxy (sing-box)'), 'xray': _('proxy (Xray)'),
		'subscription': _('subscription'), 'trusttunnel': 'TrustTunnel',
		'composite': x.sub_engine == 'xray' ? _('group (Xray)') : _('group (sing-box)') }[x.kind] || x.kind || '';
}

// "VLESS · Reality · TCP · Vision", the masking word translated
function protoText(p) { return (p || '').replace(' · masking', ' · ' + _('masking')).replace(' · pinned', ' · ' + _('pinned certificate')); }
// the protocol as tags: "VLESS", "Reality", "TCP", "Vision"; lead (what runs it: "proxy (Xray)") as plain text before them
function protoTags(lead, words) {
	const out = lead ? [ E('span', { 'class': 'detour-muted detour-tags-lead' }, lead) ] : [];
	words.forEach(function(w) { (w || '').split(' · ').forEach(function(t) { if (t) out.push(E('span', { 'class': 'detour-chip' }, t)); }); });
	return E('div', { 'class': 'detour-tags' }, out);
}

function row(title, field, descr) {
	return E('div', { 'class': 'cbi-value' }, [
		E('label', { 'class': 'cbi-value-title' }, title),
		E('div', { 'class': 'cbi-value-field' }, descr ? [ field, E('div', { 'class': 'cbi-value-description' }, descr) ] : field)
	]);
}

function modal(title, body, onSave, saveText) {
	const box = E('div', { 'class': 'detour-result' });
	const save = E('button', { 'class': 'btn cbi-button-positive', 'click': function() {
		busy(save, true);
		// through then(): a wrong field throws inside onSave, and the message must land in the box
		return Promise.resolve().then(function() { return onSave(box); }).then(function(done) { if (done) ui.hideModal(); })
			.catch(function(e) { box.replaceChildren(note(e.message || String(e), 'warning')); })
			.finally(function() { busy(save, false); });
	} }, saveText || _('Save'));
	ui.showModal([ title ], [ E('div', { 'class': 'detour-node' }, body), box,
		E('div', { 'class': 'right' }, [ E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')), ' ', save ]) ]);
}

// staged UCI changes are applied the standard LuCI way (with its rollback on lost access)
function applyUci(opts) { return uci.save().then(function() { return dapply.apply(true, opts); }); }
// an apply something goes on after (a subscription's update, WARP's protocol): the page is drawn again by the caller
const NO_RELOAD = { reload: false };

return view.extend({
	load: function() {
		return pdata.all({ info: L.resolveDefault(callInfo(), { exits: [] }), status: L.resolveDefault(callStatus(), {}), cfg: uci.load('detour'), network: uci.load('network') });
	},

	exitsBy: function(info) {
		const by = {};
		(info.exits || []).forEach(function(x) { by[x.name] = x; });
		return by;
	},

	// --- one exit --------------------------------------------------------------------------------
	// "Speed" of an exit or a subscription: downloads through it
	speedButton: function(x, result) {
		const bSpeed = E('button', { 'class': 'btn', 'click': function() {
			busy(bSpeed, true);
			result.replaceChildren(E('em', {}, _('Measuring through the exit (about 15 s)…')));
			return L.resolveDefault(callSpeed(x.name, false), null).then(function(viaExit) {
				const t = function(r) { return (r && r.ok) ? _('%s Mbit/s').format(r.mbps) : _('failed') + ((r && r.error) ? ' (' + r.error + ')' : ''); };
				result.replaceChildren(note(_('Download speed through the exit: %s.').format(t(viaExit)), (viaExit && viaExit.ok) ? 'success' : 'warning'),
					E('div', { 'class': 'detour-muted' }, (viaExit && viaExit.host)
						? _('%d downloads at once for %s s from %s (%s MB). Measured on the router itself: the devices can get a little more through the exit - the router both downloads and carries the tunnel here.').format(viaExit.streams || 4, viaExit.s || '?', viaExit.host, viaExit.mb || '?')
						: _('Measured on the router itself: the devices can get a little more through the exit.')));
			}).finally(function() { busy(bSpeed, false); });
		} }, _('Speed'));
		return bSpeed;
	},

	renderExit: function(x, by) {
		const self = this;
		const result = E('div', { 'class': 'detour-check' });
		const lines = [];
		// a tunnel's protocol already names it ("AmneziaWG · masking"); a proxy says which engine runs it
		const what = x.warp ? [ 'Cloudflare WARP', kindText(x) ]
			: (x.kind == 'wireguard' || x.kind == 'amneziawg' || x.kind == 'trusttunnel') ? [ protoText(x.proto) || kindText(x) ] : [ kindText(x) ];
		if (x.proto && x.kind != 'wireguard' && x.kind != 'amneziawg' && x.kind != 'trusttunnel') what.push(protoText(x.proto));
		// a proxy: what runs it as text, then its protocol; a tunnel (and WARP) is all protocol
		const tunnel = x.warp || x.kind == 'wireguard' || x.kind == 'amneziawg';
		lines.push(tunnel ? protoTags(null, what) : protoTags(what[0], what.slice(1)));
		if (x.server) lines.push(E('div', {}, _('Server: %s').format(x.server + (x.port ? ':' + x.port : ''))));
		// a chained server: reached through these (the entry point last - the one the provider of the router sees)
		if ((x.chain || []).length) lines.push(E('div', {}, _('Through: %s').format(x.chain.slice().reverse().join(' → '))));
		if (x.via) lines.push(E('div', {}, _('Connects to its server through «%s»: if that exit stops, this one stops too.').format(x.via_label || x.via)));
		if (x.fragment) lines.push(E('div', {}, [ _('TLS fragmentation: on (the hello to its server goes in pieces, past DPI that looks for the name).'), ' ',
			E('a', { 'href': '#', 'click': function(ev) {
				ev.preventDefault();
				return callSetFragment(x.name, false).then(function(r) {
					if (!r || r.error) ui.addNotification(null, E('p', (r && r.error) || _('No answer from the router')), 'danger');
					else location.reload();
				});
			} }, _('Turn off')) ]));
		if (x.warp) lines.push(warpui.summary(x));
		if (x.last_ok && !x.idle) lines.push(E('div', { 'class': 'detour-muted' }, _('Last successful automatic check: %s').format(fmtTime(x.last_ok))));
		const il = idleLine(x);
		if (il) lines.push(il);

		const bCheck = E('button', { 'class': 'btn cbi-button-action', 'click': function(ev) {
			const card = ev.currentTarget.closest('.detour-card');
			busy(bCheck, true);
			result.replaceChildren(E('em', {}, _('Checking…')));
			return callCheck(x.name).then(function(r) {
				if (r && r.ok) return result.replaceChildren(note(_('Works: answer in %d ms, the internet sees the address %s (%s).').format(r.ms, r.ip, r.loc + (r.colo ? ', ' + _('Cloudflare point %s').format(r.colo) : '')), 'success'));
				const failed = note((r && r.error) ? _('No answer through this exit (%s).').format(r.error) : _('No answer from the router'), 'warning');
				result.replaceChildren(failed, E('em', {}, _('Finding out why…')));
				// why: does the server answer directly, through another exit
				return L.resolveDefault(callDiag(x.name), null).then(function(d) { result.replaceChildren(failed, self.diagNote(x, d)); });
			}).catch(function(e) { result.replaceChildren(failNote(e)); }).finally(function() { busy(bCheck, false); return self.refreshBadge(card, x.name); });
		} }, _('Check'));
		const bSpeed = this.speedButton(x, result);
		const bShare = E('button', { 'class': 'btn', 'click': function() { self.exportExit(x); } }, _('Share'));
		const bPool = x.warp ? E('button', { 'class': 'btn', 'click': function(ev) {
			// closed: only this card is drawn again (the address, the point, the pool may have changed)
			const card = ev.currentTarget.closest('.detour-card');
			warpui.poolDialog(x, function() { return self.redrawCard(card, x.name, by); });
		} }, _('Address pool')) : '';
		const bEdit = E('button', { 'class': 'btn', 'click': function() { self.editExit(x, by); } }, _('Edit'));
		const bToggle = E('button', { 'class': 'btn', 'click': function() {
			const toggle = function() {
				uci.set('detour', x.name, 'enabled', x.enabled ? '0' : '1');
				return applyUci();
			};
			// the exits (and members of groups) that connect through it stop with it
			const riders = [];
			if (x.enabled) Object.keys(by).forEach(function(n) {
				if (by[n].via == x.name && by[n].enabled) riders.push(by[n].label || n);
				(by[n].members || []).forEach(function(m) { if (m.via == x.name && m.enabled) riders.push(m.label || m.name); });
			});
			if (!riders.length) return toggle();
			ui.showModal(_('Turn off «%s»?').format(x.label), [ E('p', {}, _('These connect to their servers through it and will stop too: %s.').format(riders.join(', '))),
				E('div', { 'class': 'right' }, [ E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')), ' ',
					E('button', { 'class': 'btn cbi-button-negative', 'click': function() { ui.hideModal(); return toggle(); } }, _('Turn off')) ]) ]);
		} }, x.enabled ? _('Turn off') : _('Turn on'));
		const bRemove = E('button', { 'class': 'btn cbi-button-negative', 'click': function() { self.removeExit(x); } }, _('Remove'));

		return E('div', { 'class': 'detour-card', 'data-exit': x.name }, [
			E('div', { 'class': 'detour-card-head' }, [ E('span', { 'class': 'detour-card-title' }, x.label), ' ', stateBadge(x),
				E('span', { 'class': 'detour-muted', 'title': _('Internal name: used in the configuration and the log') }, x.name) ]),
			E('div', { 'class': 'detour-card-body' }, lines),
			result,
			E('div', { 'class': 'detour-actions detour-card-actions' }, (x.idle && x.enabled) ? [ wakeButton(x), bPool, bEdit, bShare, bToggle, bRemove ] : [ bCheck, bSpeed, bPool, bEdit, bShare, bToggle, bRemove ])
		]);
	},

	// after a check: the state in the card's head as the daemon now has it (a check that got through counts)
	refreshBadge: function(card, name) {
		return L.resolveDefault(callInfo(), null).then(function(info) {
			const nx = ((info || {}).exits || []).filter(function(e) { return e.name == name; })[0];
			const old = card && card.querySelector('.detour-card-head .detour-badge');
			if (nx && old) old.replaceWith(stateBadge(nx));
		});
	},

	redrawCard: function(card, name, by) {
		const self = this;
		return L.resolveDefault(callInfo(), null).then(function(info) {
			const nx = ((info || {}).exits || []).filter(function(e) { return e.name == name; })[0];
			if (nx && card && card.parentNode) card.replaceWith(self.renderExit(nx, by));
		});
	},

	// what diag_exit found, in words, and what can be tried about it (diag.uc actions): each is applied and checked
	// by the router, kept when the exit then answers, else put back as it was (exit_try)
	diagNote: function(x, d) {
		if (!d) return '';
		const self = this;
		const other = d.other_label || d.other;
		const V = {
			blocked: _('The server\'s address seems blocked by the provider: directly it is silent, through «%s» it answers.').format(other),
			down: _('The server answers neither directly nor through another exit: it is down, or blocked everywhere.'),
			silent: _('The server does not answer. There is no other working exit to tell whether the provider blocks it.'),
			reachable: _('The server answers: the connection itself fails - wrong keys or settings, or the provider filters this protocol.'),
			dns: _('The server\'s name is not found in DNS.'),
			idle: _('The exit is not started: no policy uses it (the 10 minutes of a check are over). Start it for a check again, or put it into a policy.'),
			nodev: _('The engine did not start: its tunnel device is missing. See the router\'s log.'),
			notun: _('The engine cannot make its tunnel: the kernel module kmod-tun is missing (apk add kmod-tun).'),
			udp: _('The server works over UDP: the router cannot tell from here whether the provider blocks it.'),
			hs_stale: d.handshake != null ? _('The server has not answered the handshake for %d min: it is unreachable (down, or blocked by the provider), or the keys are wrong.').format(Math.max(1, Math.round(d.handshake / 60)))
				: _('The server has never answered the handshake: it is unreachable (down, or blocked by the provider), or the keys are wrong.'),
			hs_fresh: _('The tunnel is up (the handshake is fresh), but nothing gets through it: the server does not let the traffic out to the internet, or what goes through the tunnel is filtered.'),
			sni: _('The provider cuts the connection by the server\'s name: the TLS hello with its name gets no answer, with another name it does. Fragmenting the hello may get past it.'),
			tls_blocked: _('The server answers, but the provider cuts every TLS connection to it, whatever the name.'),
			tls_ok: _('The server completes the TLS handshake with its name: the keys or the settings are wrong, the server does not work - or the provider cuts the connection after the handshake.'),
			via_down: _('It connects to its server through «%s», and that exit does not work.').format(d.via_label || d.via),
			ks_drop: [
				_('The server answers, but Detour itself drops the client\'s connections to it: the router\'s own connections to this address go by the policies.'),
				d.policy ? _('The server\'s address is in policy «%s».').format(d.policy) : _('The server\'s address is in one of the policies (its addresses or lists).'),
				d.ks_label ? _('The kill-switch of «%s» drops them (they do not leave through its tunnel).').format(d.ks_label) : '',
				_('Take the address out of the policy, or tell the developers: the connections of the exits\' own clients must not go by the policies.')
			].filter(function(s) { return s; }).join(' ')
		};
		const T = {
			fragment: [ _('Turn on TLS fragmentation'), _('The hello to the server goes in pieces: DPI that looks for the name in one piece does not find it.') ],
			via: function(a) {
				const v = (d.vias || []).filter(function(i) { return i.name == a.to; })[0] || { label: a.to };
				const lb = v.label || a.to;
				const tip = [ _('Its connections to its server go through that exit: the provider sees only that one. If «%s» stops, this exit stops too.').format(lb) ];
				tip.push(v.checked ? _('Checked: its server answers through it.') : _('Not checked beforehand (a UDP server, or the test is not possible through this exit): the try will tell.'));
				if (v.chained) tip.push(_('That exit itself connects through another one: a longer chain.'));
				return [ _('Connect through «%s»').format(lb) + (v.ms != null ? ' · ' + _('%d ms').format(v.ms) : '') + (v.checked ? ' ✓' : ''), tip.join(' ') ];
			},
			direct: [ _('Connect directly'), _('Its connections to its server go through the provider again, not through «%s».').format(d.via_label || d.via) ]
		};
		V.group_ok = d.check_ok ? _('Every member answers.') : _('Every member answers through the group: its servers work. The check address itself may not answer through it.');
		V.group_part = _('Some members do not answer: the group uses the others. Check a member that does not answer to find out why.');
		V.group_down = _('None of the members answers through the group.');
		const box = E('div', { 'class': 'alert-message notice' });
		const items = [ E('div', {}, d.member ? _('Its member «%s»: %s').format(d.member_label || d.member, V[d.verdict] || '') : (V[d.verdict] || '')) ];
		if ((d.members || []).length) items.push(E('ul', {}, d.members.map(function(m) {
			return E('li', {}, [ E('strong', {}, m.label || m.name), ': ', m.ok ? _('%d ms').format(m.ms || 0)
				: (m.code == 'timeout' ? _('no answer (timed out)') : m.code == 'http' ? _('the check address gave an error page') : _('no answer')) ]);
		})));
		const acts = d.actions || [];
		if (acts.length) {
			const out = E('div');
			const btns = acts.map(function(a) {
				const tt = typeof T[a.id] == 'function' ? T[a.id](a) : (T[a.id] || [ a.id, '' ]);
				return E('button', { 'class': 'btn cbi-button-action', 'title': tt[1] || '', 'click': function(ev) {
					btns.forEach(function(b) { b.disabled = true; });
					busy(ev.target, true);
					out.replaceChildren(E('em', {}, _('Trying: the router applies it and checks the exit (up to a minute)…')));
					return self.tryAction(x, a).then(function(r) {
						if (r.state == 'applied') {
							out.replaceChildren(note(_('Applied: the group checks the member again within its check interval.'), 'success'));
							window.setTimeout(function() { location.reload(); }, 2500);
						}
						else if (r.state == 'kept') {
							out.replaceChildren(note(_('It works now (answer in %d ms): kept.').format(r.ms || 0), 'success'));
							window.setTimeout(function() { location.reload(); }, 2500);
						}
						else {
							out.replaceChildren(note(r.state == 'reverted' ? _('It did not help: put back as it was.') : (r.error || _('No answer from the router')), 'warning'));
							btns.forEach(function(b) { b.disabled = false; });
						}
					}).finally(function() { busy(ev.target, false); });
				} }, tt[0]);
			});
			items.push(E('div', { 'class': 'detour-muted' }, _('What may help (tried and checked; not working - put back):')));
			items.push(E('div', { 'class': 'detour-actions' }, btns));
			items.push(out);
		}
		box.replaceChildren.apply(box, items);
		return box;
	},

	// exit_try runs in the router (it outlives the page); the outcome is asked for every 2 s
	tryAction: function(x, a) {
		if (x.member_of) {
			const p = (a.id == 'fragment') ? callSetFragment(x.name, true) : callSetVia(x.name, a.id == 'via' ? a.to : '');
			return p.then(function(r) { return (!r || r.error) ? { state: 'error', error: (r && r.error) || null } : { state: 'applied' }; });
		}
		return callTry(x.name, a.id, a.to || '').then(function(r) {
			if (!r || r.error) return { state: 'error', error: (r && r.error) || null };
			const t0 = Date.now();
			const poll = function() {
				return new Promise(function(res) { window.setTimeout(res, 2000); }).then(function() {
					return L.resolveDefault(callTryState(x.name), null);
				}).then(function(s) {
					if (s && s.state && s.state != 'running') return s;
					if (Date.now() - t0 > 90000) return { state: 'error', error: _('No answer from the router') };
					return poll();
				});
			};
			return poll();
		});
	},

	// the exit as a link or a .conf, with a QR code: to set it up on a phone or a computer
	exportExit: function(x) {
		const body = E('div', {}, E('em', {}, _('Loading…')));
		ui.showModal([ _('Share «%s»').format(x.label) ], [ body,
			E('div', { 'class': 'right' }, [ E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Close')) ]) ]);
		callExport(x.name).then(function(r) {
			if (!r || r.error) return body.replaceChildren(note((r && r.error) || _('No answer from the router'), 'warning'));
			// JSON from the engine comes tab-indented and wraps in a narrow box: two spaces, no wrapping
			let text = r.text;
			const json = /\.json$/.test(r.filename || '');
			if (json) try { text = JSON.stringify(JSON.parse(r.text), null, 2); } catch (e) { }
			const ta = E('textarea', { 'class': 'cbi-input-textarea detour-code' + (json ? ' detour-json' : ''), 'rows': r.link ? 4 : 14, 'readonly': '', 'spellcheck': 'false', 'wrap': json ? 'off' : 'soft' }, text);
			const url = URL.createObjectURL(new Blob([ text ], { type: 'text/plain' }));
			const kind = r.link ? _('A link for v2rayN, v2rayNG, Hiddify, NekoBox, Streisand…')
				: (/\.conf$/.test(r.filename) ? _('A config for the WireGuard or AmneziaWG app.') : _('The engine\'s settings (JSON).'));
			const items = [
				note(_('This holds the keys of the exit: whoever has it can use your server. Share it only with your own devices.'), 'warning'),
				E('div', {}, kind),
				ta,
				E('div', { 'class': 'detour-actions' }, [
					E('button', { 'class': 'btn', 'click': function(ev) {
						ta.select();
						try { navigator.clipboard.writeText(text); } catch (e) { document.execCommand('copy'); }
						ev.target.textContent = _('Copied');
					} }, _('Copy')),
					E('a', { 'class': 'btn', 'href': url, 'download': r.filename }, _('Download %s').format(r.filename))
				])
			];
			if (r.qr_svg) items.push(E('div', { 'class': 'detour-qr' }, E('img', { 'src': 'data:image/svg+xml;base64,' + btoa(r.qr_svg), 'alt': 'QR' })));
			else if (r.qr_missing) items.push(pkg.offer('qrencode', _('A QR code needs qrencode.')));
			body.replaceChildren(E('div', { 'class': 'detour-modal-body' }, items));
		}).catch(function(e) { body.replaceChildren(failNote(e)); });
	},

	removeExit: function(x) {
		const sub = x.kind == 'subscription';
		ui.showModal([ _('Remove «%s»?').format(x.label) ], [
			E('p', {}, sub ? _('The subscription, its servers and the exit are removed. Policies that use only this exit are left without an exit - their traffic is blocked until you choose another one.')
				: _('The exit and everything it owns are removed (its tunnel settings, its configuration). Policies that use only this exit are left without an exit - their traffic is blocked until you choose another one.')),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')), ' ',
				E('button', { 'class': 'btn cbi-button-negative', 'click': function(ev) {
					busy(ev.target, true);
					return callRemove(x.name).then(function(r) {
						ui.hideModal();
						if (!r || r.error) ui.addNotification(null, E('p', (r && r.error) || _('No answer from the router')), 'danger');
						else location.reload();
					});
				} }, _('Remove'))
			])
		]);
	},

	// --- editing -------------------------------------------------------------------------------------
	editExit: function(x, by) {
		if (x.kind == 'wireguard' || x.kind == 'amneziawg') return this.editTunnel(x);
		if (x.kind == 'subscription') return this.editSub(x, by);
		return this.editProxy(x, by);
	},

	labelField: function(x) {
		return E('input', { 'class': 'cbi-input-text', 'value': x.label });
	},

	viaSelect: function(x, current, by) {
		const sel = E('select', { 'class': 'cbi-input-select' }, [ E('option', { 'value': '' }, _('directly')) ]);
		Object.keys(by).forEach(function(n) {
			const e = by[n];
			if (n == x.name || e.via == x.name || e.kind == 'subscription') return;
			// a member of a group: not through its own group, nor an exit that goes through it
			if (x.member_of && (n == x.member_of || e.via == x.member_of)) return;
			sel.appendChild(E('option', { 'value': n, 'selected': n == current ? '' : null }, _('through «%s»').format(e.label)));
		});
		return sel;
	},

	editProxy: function(x, by) {
		const label = this.labelField(x);
		const via = this.viaSelect(x, x.via || '', by);
		const link = E('textarea', { 'class': 'cbi-input-textarea', 'rows': 2, 'placeholder': 'vless://… / trojan://… / ss://… / hysteria2://… / tt://…' });
		// JSON as code: indented by 2 spaces, long lines scroll instead of wrapping (the router's %.J indents by tabs: 8
		// columns each, a nested value ended up at the right edge, wrapped under itself)
		const cfg = E('textarea', { 'class': 'cbi-input-textarea detour-code detour-json', 'rows': 14, 'spellcheck': 'false', 'wrap': 'off' }, _('Loading…'));
		// the fields of the server (sing-box exits); JSON stays for what the form does not show
		const fieldsBox = E('div', {}, E('em', {}, _('Loading…')));
		let cfgOrig = null, form = null, fieldsOrig = null;
		callCfgGet(x.name).then(function(r) {
			if (!r || r.error) {
				// not read: the error is shown, never sent back as the configuration (the name and "through" still save)
				cfg.value = (r && r.error) || _('No answer from the router');
				cfg.readOnly = true;
				fieldsBox.replaceChildren(E('em', {}, _('The configuration could not be read.')));
				return;
			}
			let o = null;
			try { o = JSON.parse(r.config || ''); } catch (e) { }
			cfgOrig = o ? JSON.stringify(o, null, 2) : (r.config || '');
			cfg.value = cfgOrig;
			if (o && outform.supported(o)) {
				form = outform.build(o);
				fieldsBox.replaceChildren(form.node);
				fieldsOrig = JSON.stringify(form.read());
			}
			else fieldsBox.replaceChildren(E('div', { 'class': 'cbi-value-description' },
				x.kind == 'xray' ? _('This exit runs on Xray: its settings are edited as JSON below, or replaced by a link (it stays on Xray when Xray runs that link, else moves to sing-box).')
					: _('This kind of server is edited as JSON below.')));
		});
		modal(_('Exit «%s»').format(x.label), [
			row(_('Name'), label, _('Shown in policies, on the overview and in notifications.')),
			row(_('Connect to the server'), via, _('Through another exit when the provider blocks this server (for example through WARP). If that exit stops, this one stops too - nothing goes directly.')),
			E('h4', {}, _('Server')),
			fieldsBox,
			row(_('Another server from a link'), link, _('Paste a link to replace the server of this exit. Policies keep using the exit.')),
			E('details', { 'class': 'detour-details' }, [ E('summary', {}, _('For experts: the configuration as JSON')),
				row(_('Configuration'), cfg, _('The exit\'s settings as the engine sees them (%s). A wrong value stops the exit. Changed here, it wins over the fields above.').format(x.kind == 'xray' ? 'Xray outbound' : x.kind == 'trusttunnel' ? 'TrustTunnel' : 'sing-box outbound')) ])
		], function(box) {
			const jobs = [];
			// staged only after the server's change went through: a refused one leaves nothing half-staged behind
			const stage = function() {
				if (label.value.trim() && label.value.trim() != x.label) uci.set('detour', x.member_of ? x.engine : x.name, 'label', label.value.trim());
				if ((via.value || '') != (x.via || '')) {
					if (via.value) uci.set('detour', x.engine, 'via', via.value); else uci.unset('detour', x.engine, 'via');
				}
			};
			// one change of the server: a link, else the JSON edited by hand, else the fields
			let fieldsNew = null;
			if (form) fieldsNew = JSON.stringify(form.read());   // throws with the reason of a wrong field
			if (link.value.trim()) jobs.push(function() { return callSetLink(x.name, link.value.trim()); });
			else if (cfgOrig != null && cfg.value != cfgOrig) jobs.push(function() { return callCfgSet(x.name, cfg.value); });
			else if (form && fieldsNew != fieldsOrig) jobs.push(function() { return callCfgSet(x.name, JSON.stringify(JSON.parse(fieldsNew), null, '\t')); });
			let p = Promise.resolve();
			jobs.forEach(function(j) { p = p.then(j).then(function(r) { if (!r || r.error) throw new Error((r && r.error) || _('No answer from the router')); }); });
			return p.then(function() { stage(); return applyUci(); }).then(function() { return true; });
		});
	},

	editTunnel: function(x) {
		const self = this;
		const iface = x.iface;
		const ptype = (x.kind == 'amneziawg' ? 'amneziawg_' : 'wireguard_') + iface;
		const peer = uci.sections('network', ptype)[0];
		const label = this.labelField(x);
		const host = E('input', { 'class': 'cbi-input-text', 'value': peer ? (peer.endpoint_host || '') : '' });
		const port = E('input', { 'class': 'cbi-input-text', 'value': peer ? (peer.endpoint_port || '') : '' });
		const mtu = E('input', { 'class': 'cbi-input-text', 'value': uci.get('network', iface, 'mtu') || '', 'placeholder': '1420' });
		const fields = {};
		const body = [
			row(_('Name'), label, _('Shown in policies, on the overview and in notifications.')),
			row(_('Server address'), host, x.warp ? _('A Cloudflare WARP address. Detour changes it by itself: to the best address of the pool when the point is wrong or the tunnel stops.') : ''),
			row(_('Server port'), port),
			row('MTU', mtu, _('Packet size inside the tunnel. Lower it (1280) if some sites hang while others work.'))
		];
		if (x.kind == 'amneziawg') {
			body.push(E('h4', {}, _('Masking (AmneziaWG)')));
			body.push(E('div', { 'class': 'cbi-value-description' }, _('Makes the tunnel look unlike WireGuard so the provider does not cut it. The values must match the server (your VPN provider gives them in the config).')));
			AWG.forEach(function(a) {
				const v = uci.get('network', iface, 'awg_' + a[0]);
				fields[a[0]] = E(a[0] == 'i1' ? 'textarea' : 'input', a[0] == 'i1' ? { 'class': 'cbi-input-textarea detour-code', 'rows': 3 }
					: a[3] ? { 'class': 'cbi-input-password', 'type': 'password', 'value': v || '' } : { 'class': 'cbi-input-text', 'value': v || '' }, a[0] == 'i1' ? (v || '') : null);
				body.push(row(a[1], fields[a[0]], a[2]));
			});
		}
		const wf = x.warp ? warpui.fields(x) : null;
		if (wf) wf.nodes.forEach(function(n) { body.push(n); });
		modal(_('Exit «%s»').format(x.label), body, function() {
			if (wf) wf.save();   // throws with the reason of a wrong field, before anything else is staged
			if (label.value.trim() && label.value.trim() != x.label) uci.set('detour', x.name, 'label', label.value.trim());
			if (peer) {
				if (host.value.trim()) uci.set('network', peer['.name'], 'endpoint_host', host.value.trim());
				if (/^\d+$/.test(port.value.trim())) uci.set('network', peer['.name'], 'endpoint_port', port.value.trim());
			}
			if (/^\d+$/.test(mtu.value.trim())) uci.set('network', iface, 'mtu', mtu.value.trim()); else if (!mtu.value.trim()) uci.unset('network', iface, 'mtu');
			Object.keys(fields).forEach(function(k) {
				const v = fields[k].value.trim();
				if (v) uci.set('network', iface, 'awg_' + k, v); else uci.unset('network', iface, 'awg_' + k);
			});
			return applyUci(wf ? NO_RELOAD : null).then(function() { return wf ? wf.after() : null; }).then(function() { return wf ? self.refresh() : null; }).then(function() { return true; });
		});
	},

	// --- groups (composite exits): the servers of several sing-box or Xray exits in one engine -----------------
	// why an exit cannot join a group (null: it can); t: the group's engine
	joinWhy: function(e, t, by) {
		if (e.kind != 'singbox' && e.kind != 'xray') return _('only sing-box and Xray exits');
		if (e.warp) return _('only sing-box and Xray exits');
		if (t && e.kind != t) return t == 'xray' ? _('runs on sing-box, the group on Xray') : _('runs on Xray, the group on sing-box');
		const riders = Object.keys(by).filter(function(n) { return by[n].via == e.name; });
		if (riders.length) return _('«%s» connects through it').format(by[riders[0]].label);
		return null;
	},

	// what joining these exits into the group does to the policies (exitui.migrate): each one on its place, the group
	// once; a member's weight to the group only when it was alone there; a pin moves to the group
	policyChanges: function(names, glabel, by) {
		const lab = function(n) { return (by[n] || {}).label || n; };
		const pinned = {};
		((this.status || {}).policies || []).forEach(function(p) { if (p.pinned) pinned[p.name] = p.pinned; });
		const items = [];
		uci.sections('detour', 'policy').forEach(function(p) {
			const ex = L.toArray(p.exit);
			const had = ex.filter(function(n) { return names.indexOf(n) >= 0; });
			if (!had.length) return;
			const out = [];
			ex.forEach(function(n) { const y = names.indexOf(n) >= 0 ? '\u0000' : n; if (out.indexOf(y) < 0) out.push(y); });
			const after = out.map(function(n) { return n == '\u0000' ? glabel : lab(n); });
			const notes = [];
			const ws = L.toArray(p.exit_weight).filter(function(w) { return names.indexOf(w.split('=')[0]) >= 0; });
			if (ws.length) notes.push(had.length == 1 ? _('its weight goes to the group') : _('the members\' weights are dropped'));
			if (names.indexOf(pinned[p['.name']]) >= 0) notes.push(_('pinned to the group instead of «%s»').format(lab(pinned[p['.name']])));
			items.push(E('li', {}, [ E('strong', {}, p.label || p['.name']), ': ', ex.map(lab).join(' → '), ' ⟶ ', after.join(' → '),
				notes.length ? E('span', { 'class': 'detour-muted' }, ' (' + notes.join('; ') + ')') : '' ]));
		});
		return items.length ? [ E('div', {}, _('These policies change:')), E('ul', {}, items) ] : [ E('div', { 'class': 'detour-muted' }, _('No policy uses them: no policy changes.')) ];
	},

	strategyText: function(st) {
		return { best: _('the fastest member'), round_robin: _('members in turn'), least_load: _('the least loaded member'), random: _('a member at random') }[st] || st;
	},

	strategySelect: function(t, cur) {
		const sel = E('select', { 'class': 'cbi-input-select' });
		[ 'best', 'round_robin', 'least_load', 'random' ].forEach(function(k) {
			if (t != 'xray' && k != 'best') return;
			sel.appendChild(E('option', { 'value': k, 'selected': k == (cur || 'best') ? '' : null }, this.strategyText(k)));
		}, this);
		return sel;
	},

	// a new group: the exits to join (one engine for all), its name, how it picks
	groupDialog: function(by) {
		const self = this;
		const label = E('input', { 'class': 'cbi-input-text', 'placeholder': _('for example: Europe') });
		const interval = E('input', { 'class': 'cbi-input-text', 'value': '30', 'size': 4 });
		const stratBox = E('div');
		const preview = E('div');
		const boxes = [];
		let engine = null;
		const list = E('div', { 'class': 'detour-servers' });
		const redraw = function() {
			const picked = boxes.filter(function(b) { return b.cb.checked; });
			engine = picked.length ? by[picked[0].name].kind : null;
			boxes.forEach(function(b) {
				const why = self.joinWhy(by[b.name], b.cb.checked ? null : engine, by);
				b.cb.disabled = !!why && !b.cb.checked;
				b.why.textContent = why ? ' · ' + why : '';
			});
			const cur = stratBox.firstChild ? stratBox.firstChild.value : 'best';
			stratBox.replaceChildren(self.strategySelect(engine || 'singbox', cur));
			preview.replaceChildren.apply(preview, picked.length ? self.policyChanges(picked.map(function(b) { return b.name; }), label.value.trim() || _('Group'), by) : []);
		};
		label.addEventListener('input', redraw);
		Object.keys(by).forEach(function(n) {
			const e = by[n];
			// only what can join a group at all; one on the other engine stays, greyed out once the first is chosen
			if (e.kind == 'subscription' || e.kind == 'composite' || self.joinWhy(e, null, by)) return;
			const cb = E('input', { 'type': 'checkbox', 'change': redraw });
			const why = E('span', { 'class': 'detour-muted' });
			boxes.push({ name: n, cb: cb, why: why });
			list.appendChild(E('label', { 'class': 'detour-server' }, [ cb, ' ', E('span', {}, [ E('strong', {}, e.label),
				E('span', { 'class': 'detour-muted' }, ' ' + kindText(e) + (e.proto ? ' · ' + protoText(e.proto) : '') + (e.server ? ' · ' + e.server : '')), why ]) ]));
		});
		redraw();
		modal(_('New group of exits'), [
			E('div', { 'class': 'cbi-value-description' }, _('The servers of the chosen exits run in one engine: one process instead of several, and the group leaves a member that stops answering at its next check. For the policies it is one exit.')),
			note(_('The chosen exits stop being exits of their own: in the policies the group takes their place. Their traffic is counted for the group as a whole. A member can be made an exit again later («Ungroup»).'), 'warning'),
			row(_('Exits'), list, _('Two at least, all on one engine (sing-box or Xray). Not WireGuard, TrustTunnel or subscriptions.')),
			row(_('Policies'), preview),
			row(_('Name'), label, _('Shown in policies, on the overview and in notifications.')),
			row(_('Which member'), stratBox, _('sing-box always takes the fastest member that answers; Xray can also share the connections among them.')),
			row(_('Check every, s'), interval, _('How often the group checks each member (10…600). The engine leaves a dead member at its next check: shorter - faster, but more requests through every member.'))
		], function() {
			const members = boxes.filter(function(b) { return b.cb.checked; }).map(function(b) { return b.name; });
			if (members.length < 2) throw new Error(_('Choose two exits at least'));
			const iv = parseInt(interval.value, 10);
			if (!(iv >= 10 && iv <= 600)) throw new Error(_('The check interval is 10…600 s'));
			let name = 'grp', k = 1;
			while (by[name] || uci.get('network', name)) name = 'grp' + (++k);
			return callGroupCreate(name, label.value.trim() || _('Group'), members, stratBox.firstChild.value, iv).then(function(r) {
				if (!r || r.error) throw new Error((r && r.error) || _('No answer from the router'));
				location.reload();
				return true;
			});
		}, _('Make the group'));
	},

	groupSettings: function(x) {
		const label = this.labelField(x);
		const strat = this.strategySelect(x.sub_engine, x.strategy);
		const interval = E('input', { 'class': 'cbi-input-text', 'value': String(x.check_interval || 30), 'size': 4 });
		const sb = x.sub_engine != 'xray';
		const intr = E('input', { 'type': 'checkbox', 'checked': x.interrupt !== false ? '' : null });
		modal(_('Group «%s»').format(x.label), [
			row(_('Name'), label, _('Shown in policies, on the overview and in notifications.')),
			row(_('Which member'), strat, x.sub_engine == 'xray' ? _('In turn, the least loaded, at random: among the members that answer.') : _('sing-box always takes the fastest member that answers.')),
			row(_('Check every, s'), interval, _('How often the group checks each member (10…600).')),
			sb ? row(_('On a switch'), E('label', {}, [ intr, ' ', _('close the connections through the member it leaves') ]),
				_('They are opened anew through the next member at once. Off: a connection through a member that stopped answering hangs until the app gives up on it; but a switch to a faster member does not cut downloads.')) : ''
		], function() {
			const iv = parseInt(interval.value, 10);
			if (!(iv >= 10 && iv <= 600)) throw new Error(_('The check interval is 10…600 s'));
			const ion = sb ? (intr.checked ? 'on' : 'off') : '';
			let p = Promise.resolve();
			if (label.value.trim() && label.value.trim() != x.label) { uci.set('detour', x.name, 'label', label.value.trim()); p = uci.save(); }
			return p.then(function() {
				if (strat.value == x.strategy && iv == x.check_interval && (!sb || intr.checked == (x.interrupt !== false))) return dapply.apply();
				return callGroupSet(x.name, strat.value, iv, ion).then(function(r) {
					if (!r || r.error) throw new Error((r && r.error) || _('No answer from the router'));
					return dapply.apply();
				});
			}).then(function() { return true; });
		});
	},

	addMember: function(x, by) {
		const self = this;
		const sel = E('select', { 'class': 'cbi-input-select' });
		Object.keys(by).forEach(function(n) {
			const e = by[n];
			if (e.kind == 'subscription' || e.kind == 'composite' || e.via == x.name) return;
			if (self.joinWhy(e, x.sub_engine, by)) return;
			sel.appendChild(E('option', { 'value': n }, e.label));
		});
		if (!sel.options.length) return ui.addNotification(null, E('p', _('No exit can join: it must run on the group\'s engine (%s) and not be one another exit connects through.').format(x.sub_engine == 'xray' ? 'Xray' : 'sing-box')), 'info');
		const preview = E('div');
		const upd = function() { preview.replaceChildren.apply(preview, self.policyChanges([ sel.value ], x.label, by)); };
		sel.addEventListener('change', upd);
		upd();
		modal(_('Add to «%s»').format(x.label), [
			row(_('Exit'), sel, _('It stops being an exit of its own: in the policies the group takes its place.')),
			row(_('Policies'), preview)
		], function() {
			return callGroupAdd(x.name, sel.value).then(function(r) {
				if (!r || r.error) throw new Error((r && r.error) || _('No answer from the router'));
				location.reload();
				return true;
			});
		});
	},

	confirmJob: function(title, text, btn, call) {
		ui.showModal([ title ], [ E('p', {}, text), E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')), ' ',
			E('button', { 'class': 'btn cbi-button-negative', 'click': function(ev) {
				busy(ev.target, true);
				return call().then(function(r) {
					ui.hideModal();
					if (!r || r.error) ui.addNotification(null, E('p', (r && r.error) || _('No answer from the router')), 'danger');
					else location.reload();
				});
			} }, btn) ]) ]);
	},

	renderGroup: function(x, by) {
		const self = this;
		const result = E('div', { 'class': 'detour-check' });
		const ms = x.members || [];
		const head = [];
		head.push(E('div', {}, [ E('strong', {}, N_(ms.length, '%d member', '%d members').format(ms.length)),
			' · ' + (x.sub_engine == 'xray' ? 'Xray' : 'sing-box') + ' · ' + this.strategyText(x.strategy) + ' · ' + _('checks every %d s').format(x.check_interval || 30) ]));
		head.push(E('div', { 'class': 'detour-muted' }, _('Traffic is counted for the group as a whole, not by member.')));
		const il = idleLine(x);
		if (il) head.push(il);
		const nowLine = E('div', {});
		head.push(nowLine);

		const group = 'pick-' + x.name;
		const list = E('div', { 'class': 'detour-servers' });
		const delays = [];
		let idx = 0;
		const pickRadio = function(key) {
			return E('input', { 'type': 'radio', 'name': group, 'value': key, 'checked': ((x.pick || '') == key) ? '' : null, 'change': function() {
				list.classList.add('spinning');
				return callPick(x.name, key).then(function(res) {
					if (!res || res.error) ui.addNotification(null, E('p', (res && res.error) || _('No answer from the router')), 'danger');
					else x.pick = key || null;
				}).finally(function() { list.classList.remove('spinning'); });
			} });
		};
		list.appendChild(E('label', { 'class': 'detour-server' }, [ pickRadio(''), ' ', E('span', {}, [ E('strong', {}, _('Automatically')),
			E('span', { 'class': 'detour-muted' }, ' ' + (x.sub_engine == 'xray' && x.strategy != 'best' ? this.strategyText(x.strategy) : _('the fastest member that answers'))) ]) ]));
		ms.forEach(function(m) {
			const i = m.enabled ? idx++ : null;
			const mx = { name: m.name, label: m.label, kind: x.sub_engine, engine: m.name + '_eng', via: m.via, via_label: m.via_label, member_of: x.name, fragment: m.fragment };
			const sub = [ protoText(m.proto), m.server ? m.server + (m.port ? ':' + m.port : '') : '' ];
			if ((m.chain || []).length) sub.push(_('through %s').format(m.chain.slice().reverse().join(' → ')));
			if (m.via) sub.push(_('connects through «%s»').format(m.via_label || m.via));
			if (m.fragment) sub.push(_('TLS fragmentation'));
			const label = E('label', { 'class': 'detour-server' }, [ pickRadio(m.name), ' ', E('span', {}, [ E('strong', {}, m.label),
				E('span', { 'class': 'detour-muted' }, ' ' + sub.filter(function(t) { return t; }).join(' · ')) ]) ]);
			const d = E('span', { 'class': 'detour-delay detour-muted' });
			if (i != null) delays[i] = d;
			const mres = E('div', { 'class': 'detour-check' });
			const bCheck = E('button', { 'class': 'btn', 'title': _('A request through this member only; the group does not switch'), 'click': function(ev) {
				ev.preventDefault();
				busy(bCheck, true);
				d.textContent = _('checking…');
				return callSubCheck(x.name, i).then(function(res) {
					d.classList.toggle('bad', !(res && res.ok));
					d.textContent = (res && res.ok) ? _('%d ms').format(res.ms) : (res && res.code == 'timeout') ? _('no answer (timed out)') : _('no answer');
					if (res && res.ok) return;
					mres.replaceChildren(E('em', {}, _('Finding out why…')));
					return L.resolveDefault(callDiag(m.name), null).then(function(dg) { mres.replaceChildren(self.diagNote(mx, dg)); });
				}).finally(function() { busy(bCheck, false); });
			} }, _('Check'));
			const bEdit = E('button', { 'class': 'btn', 'click': function(ev) { ev.preventDefault(); self.editProxy(mx, by); } }, _('Edit'));
			const bUngroup = E('button', { 'class': 'btn', 'title': _('Make it an exit of its own again (no policy takes it by itself)'), 'click': function(ev) {
				ev.preventDefault();
				self.confirmJob(_('Ungroup «%s»?').format(m.label), _('It becomes an exit of its own again. No policy uses it until you choose it there.'), _('Ungroup'),
					function() { return callGroupUngroup(m.name); });
			} }, _('Ungroup'));
			const bDrop = E('button', { 'class': 'btn cbi-button-negative', 'click': function(ev) {
				ev.preventDefault();
				self.confirmJob(_('Remove «%s»?').format(m.label), _('The member and its server settings are removed from the group.'), _('Remove'),
					function() { return callGroupDrop(m.name); });
			} }, _('Remove'));
			const row_ = [ label, d ];
			if (i != null && !x.idle && x.sub_auto) row_.push(bCheck);
			row_.push(bEdit);
			if (ms.length > 1) row_.push(bUngroup, bDrop);
			list.appendChild(E('div', { 'class': 'detour-server-row' }, row_));
			list.appendChild(mres);
		});
		if (x.sub_auto && x.enabled && !x.idle) L.resolveDefault(callSubState(x.name), null).then(function(r) {
			if (!r || r.error) return;
			const live = ms.filter(function(m) { return m.enabled; });
			const s = (r.now != null) ? live[r.now] : null;
			if (s) nowLine.replaceChildren(E('span', { 'class': 'detour-now' }, _('Now: %s').format(s.label)),
				r.delays[r.now] ? ' · ' + _('%d ms').format(r.delays[r.now]) : '');
			Object.keys(r.delays || {}).forEach(function(k) {
				const d = delays[+k];
				if (!d) return;
				const ms_ = r.delays[k];
				d.classList.toggle('bad', !ms_);
				d.textContent = (+k === r.now ? _('now') + ' · ' : '') + (ms_ ? _('%d ms').format(ms_) : _('no answer'));
			});
		});

		const bCheck = E('button', { 'class': 'btn cbi-button-action', 'click': function(ev) {
			const card = ev.currentTarget.closest('.detour-card');
			busy(bCheck, true);
			result.replaceChildren(E('em', {}, _('Checking…')));
			return callCheck(x.name).then(function(r) {
				const top = (r && r.ok) ? note(_('Works: answer in %d ms, the internet sees the address %s (%s).').format(r.ms, r.ip, r.loc), 'success')
					: note((r && r.error) ? _('No answer through this exit (%s).').format(r.error) : _('No answer from the router'), 'warning');
				result.replaceChildren(top, E('em', {}, _('Checking the members…')));
				return L.resolveDefault(callDiag(x.name), null).then(function(d) { if (d) d.check_ok = !!(r && r.ok); result.replaceChildren(top, self.diagNote(x, d)); });
			}).catch(function(e) { result.replaceChildren(failNote(e)); }).finally(function() { busy(bCheck, false); return self.refreshBadge(card, x.name); });
		} }, _('Check'));
		const bSpeed = this.speedButton(x, result);
		const bAdd = E('button', { 'class': 'btn', 'click': function() { self.addMember(x, by); } }, _('Add an exit'));
		const bEdit = E('button', { 'class': 'btn', 'click': function() { self.groupSettings(x); } }, _('Settings'));
		const bDissolve = E('button', { 'class': 'btn', 'title': _('Every member becomes an exit of its own again, the group goes'), 'click': function() {
			self.confirmJob(_('Ungroup «%s»?').format(x.label), _('Every member becomes an exit of its own again and the group is removed. Policies that use only this group are left without an exit until you choose its members there.'),
				_('Ungroup all'), function() { return callGroupDissolve(x.name); });
		} }, _('Ungroup all'));
		const bRemove = E('button', { 'class': 'btn cbi-button-negative', 'click': function() {
			self.confirmJob(_('Remove «%s»?').format(x.label), _('The group and all its members are removed. Policies that use only this group are left without an exit - their traffic is blocked until you choose another one.'),
				_('Remove'), function() { return callRemove(x.name); });
		} }, _('Remove'));

		return E('div', { 'class': 'detour-card', 'data-exit': x.name }, [
			E('div', { 'class': 'detour-card-head' }, [ E('span', { 'class': 'detour-card-title' }, x.label), ' ', stateBadge(x),
				E('span', { 'class': 'detour-muted', 'title': _('Internal name: used in the configuration and the log') }, x.name) ]),
			E('div', { 'class': 'detour-card-body' }, head),
			E('details', { 'class': 'detour-details', 'open': '' }, [ E('summary', {}, _('Members and the choice')), list ]),
			result,
			E('div', { 'class': 'detour-actions detour-card-actions' }, (x.idle && x.enabled) ? [ wakeButton(x), bAdd, bEdit, bDissolve, bRemove ] : [ bCheck, bSpeed, bAdd, bEdit, bDissolve, bRemove ])
		]);
	},

	// --- subscriptions -------------------------------------------------------------------------------
	// what the provider reports: "Traffic: 12.3 of 100 GB · until 15.12.2026"
	usageText: function(i) {
		if (!i || (i.total == null && i.expire == null && i.upload == null && i.download == null)) return null;
		const parts = [], gb = function(b) { return '%.1f'.format(b / 1073741824); };
		const used = (i.upload || 0) + (i.download || 0);
		if (i.total > 0) parts.push(_('Traffic: %s of %s GB').format(gb(used), gb(i.total)));
		else if (i.upload != null || i.download != null) parts.push(_('Traffic: %s GB, no limit').format(gb(used)));
		if (i.expire > 0) parts.push((i.expire * 1000 < Date.now() ? _('ended %s') : _('until %s')).format(new Date(i.expire * 1000).toLocaleDateString()));
		else if (i.expire != null) parts.push(_('no end date'));
		const warn = (i.total > 0 && used >= i.total * 0.9) || (i.expire > 0 && i.expire * 1000 - Date.now() < 3 * 86400000);
		return warn ? note(parts.join(' · '), 'warning') : E('div', {}, parts.join(' · '));
	},

	renderSub: function(x, by, subState) {
		const self = this;
		const st = subState[x.subscription] || {};
		const result = E('div', { 'class': 'detour-check' });
		const head = [];
		const n = (x.servers || []).length;
		// the servers by state (the choice of servers): in the automatic choice, by hand, turned off
		const nHand = (x.servers || []).filter(function(s) { return s.manual; }).length;
		head.push(E('div', {}, [ E('strong', {}, N_(n, '%d server', '%d servers').format(n)),
			' (' + _('auto: %d · by hand: %d · off: %d').format(n - nHand, nHand, st.excluded || 0) + ')',
			' · ' + (x.sub_engine == 'xray' ? 'Xray' : 'sing-box'),
			st.ts ? ' · ' + _('updated %s').format(fmtTime(st.ts)) : '',
			' · ' + _('updates every %s').format(this.intervalText(x.sub_interval || 24)) ]));
		const usage = this.usageText(x.sub_info);
		if (usage) head.push(usage);
		if (st.code == 'no_engine')
			head.push(pkg.offer(/xray/.test(st.message || '') ? 'xray' : 'singbox', _('The engine chosen for this subscription is not installed - the previous servers are kept.')));
		else if (st.code == 'all_filtered') head.push(note(_('The filters left none of the servers - the previous servers are kept. Check the countries and words in the subscription\'s settings.'), 'warning'));
		else if (st.ok === false) head.push(note(_('The last update failed - the previous servers are kept.'), 'warning'));
		if (st.filtered > 0 && st.code != 'all_filtered') head.push(E('div', { 'class': 'detour-muted' }, _('Left out by the filters: %d').format(st.filtered)));
		if (st.code == 'none_chosen') head.push(note(_('No server of the subscription is chosen - the previous servers are kept.'), 'warning'));
		else if (st.code == 'none_auto') head.push(note(_('No server of the subscription is in the automatic choice - the previous servers are kept. Put at least one in «Auto» (Servers).'), 'warning'));
		if (st.over > 0) head.push(E('div', { 'class': 'detour-muted' }, _('Over the limit of %d servers, left out: %d - the limit is in the subscription\'s settings').format(st.max || 100, st.over)));
		if (st.ua) head.push(E('div', { 'class': 'detour-muted' }, _('The provider gave the servers to «%s»').format(st.ua)));
		if (x.via) head.push(E('div', {}, _('Connects to its servers through «%s».').format(x.via_label || x.via)));
		const il = idleLine(x);
		if (il) head.push(il);
		const nowLine = E('div', {});
		head.push(nowLine);

		// the servers: automatic (the group picks a working, fast one) or one of them; each can be checked
		// on its own (a request through that server, the subscription does not switch)
		const group = 'pick-' + x.name;
		const list = E('div', { 'class': 'detour-servers' });
		const delays = [];
		const radio = function(key, title, sub, i) {
			const r = E('input', { 'type': 'radio', 'name': group, 'value': key, 'checked': ((x.pick || '') == key) ? '' : null, 'change': function() {
				list.classList.add('spinning');
				return callPick(x.name, key).then(function(res) {
					if (!res || res.error) ui.addNotification(null, E('p', (res && res.error) || _('No answer from the router')), 'danger');
					else x.pick = key || null;
				}).finally(function() { list.classList.remove('spinning'); });
			} });
			const label = E('label', { 'class': 'detour-server' }, [ r, ' ', E('span', {}, [ E('strong', {}, title), sub ? E('span', { 'class': 'detour-muted' }, ' ' + sub) : '' ]) ]);
			if (i == null || x.idle) return label;   // not started: nothing to check a server through
			const d = E('span', { 'class': 'detour-delay detour-muted' });
			delays[i] = d;
			const b = E('button', { 'class': 'btn', 'title': _('A request through this server only; the subscription does not switch'), 'click': function(ev) {
				ev.preventDefault();
				busy(b, true);
				d.textContent = _('checking…');
				return callSubCheck(x.name, i).then(function(res) {
					d.classList.toggle('bad', !(res && res.ok));
					d.textContent = (res && res.ok) ? _('%d ms').format(res.ms)
						: (res && res.error == 'no automatic server group for ' + x.name) ? _('only in the automatic mode')
						: (res && res.code == 'http') ? _('the check address answered %s').format(res.http)
						: (res && res.code == 'engine') ? _('the engine does not answer')
						: (res && res.code == 'timeout') ? _('no answer (timed out)') : _('no answer');
					d.title = (res && res.code == 'http') ? _('The server works: the check address (Settings) gave an error page') : '';
				}).finally(function() { busy(b, false); });
			} }, _('Check'));
			// a download through this server only (its group's check inbound); the subscription does not switch
			const sp = E('span', { 'class': 'detour-delay detour-muted' });
			const bs = E('button', { 'class': 'btn', 'title': _('A download through this server only; the subscription does not switch'), 'click': function(ev) {
				ev.preventDefault();
				busy(bs, true);
				sp.textContent = _('measuring…');
				return callSubSpeed(x.name, i).then(function(res) {
					sp.classList.toggle('bad', !(res && res.ok));
					sp.textContent = (res && res.ok) ? _('%s Mbit/s').format(res.mbps)
						: (res && res.error == 'no automatic server group for ' + x.name) ? _('only in the automatic mode')
						: (res && res.error == 'a speed test is running') ? _('another test is running') : _('failed');
				}).finally(function() { busy(bs, false); });
			} }, _('Speed'));
			return E('div', { 'class': 'detour-server-row' }, [ label, d, sp, b, bs ]);
		};
		list.appendChild(radio('', _('Automatically'), _('a working, fast server is chosen and re-checked every few minutes')));
		(x.servers || []).forEach(function(s, i) {
			list.appendChild(radio(s.key, s.name, protoText(s.proto) + (s.server ? ' · ' + s.server + (s.port ? ':' + s.port : '') : '')
				+ ((s.chain || []).length ? ' · ' + _('through %s').format(s.chain.slice().reverse().join(' → ')) : '')
				+ (s.manual ? ' · ' + _('only when chosen here') : ''), i));
		});
		// which server the automatic choice uses now and the delays it measured (sing-box's own checks)
		if (x.sub_auto && x.enabled && !x.idle) L.resolveDefault(callSubState(x.name), null).then(function(r) {
			if (!r || r.error) return;
			const s = (r.now != null) ? (x.servers || [])[r.now] : null;
			if (s) nowLine.replaceChildren(E('span', { 'class': 'detour-now' }, _('Now: %s').format(s.name)),
				r.delays[r.now] ? ' · ' + _('%d ms').format(r.delays[r.now]) : '');
			Object.keys(r.delays || {}).forEach(function(k) {
				const d = delays[+k];
				if (!d) return;
				const ms = r.delays[k];
				d.classList.toggle('bad', !ms);
				d.textContent = (+k === r.now ? _('now') + ' · ' : '') + (ms ? _('%d ms').format(ms) : _('no answer'));
			});
		});
		if (x.pick && !(x.servers || []).some(function(s) { return s.key == x.pick; }))
			head.push(note(_('The chosen server is no longer in the subscription - the choice is automatic until you choose again.'), 'warning'));

		const bUpdate = E('button', { 'class': 'btn cbi-button-action', 'click': function() {
			busy(bUpdate, true);
			return callSubUpdate(x.subscription).then(function(r) {
				if (!r || r.error) ui.addNotification(null, E('p', (r && r.error) || _('No answer from the router')), 'danger');
				else location.reload();
			}).catch(function(e) {
				// a long update outlives LuCI's wait: it goes on on the router, its result is on the card after a reload
				ui.addNotification(null, E('p', _('No answer from the router: %s').format((e && e.message) || String(e))), 'warning');
			}).finally(function() { busy(bUpdate, false); });
		} }, _('Update now'));
		const bCheck = E('button', { 'class': 'btn', 'click': function(ev) {
			const card = ev.currentTarget.closest('.detour-card');
			busy(bCheck, true);
			result.replaceChildren(E('em', {}, _('Checking…')));
			return callCheck(x.name).then(function(r) {
				result.replaceChildren(r && r.ok
					? note(_('Works: answer in %d ms, the internet sees the address %s (%s).').format(r.ms, r.ip, r.loc), 'success')
					: note((r && r.error) ? _('No answer through this exit (%s).').format(r.error) : _('No answer from the router'), 'warning'));
			}).catch(function(e) { result.replaceChildren(failNote(e)); }).finally(function() { busy(bCheck, false); return self.refreshBadge(card, x.name); });
		} }, _('Check'));
		const bSpeed = this.speedButton(x, result);
		const bEdit = E('button', { 'class': 'btn', 'click': function() { self.editSub(x, by); } }, _('Edit'));
		const bRemove = E('button', { 'class': 'btn cbi-button-negative', 'click': function() { self.removeExit(x); } }, _('Remove'));
		const bChoose = E('button', { 'class': 'btn', 'title': _('Which servers of the subscription the exit uses'), 'click': function() { self.chooseServers(x.name, x.label, false); } }, _('Choose servers'));

		return E('div', { 'class': 'detour-card', 'data-exit': x.name }, [
			E('div', { 'class': 'detour-card-head' }, [ E('span', { 'class': 'detour-card-title' }, x.label), ' ', stateBadge(x),
				E('span', { 'class': 'detour-muted', 'title': _('Internal name: used in the configuration and the log') }, x.name) ]),
			E('div', { 'class': 'detour-card-body' }, head),
			E('details', { 'class': 'detour-details', 'open': x.pick ? '' : null }, [ E('summary', {}, _('Servers and the choice')), list ]),
			result,
			E('div', { 'class': 'detour-actions detour-card-actions' }, (x.idle && x.enabled) ? [ bUpdate, wakeButton(x), bChoose, bEdit, bRemove ] : [ bUpdate, bCheck, bSpeed, bChoose, bEdit, bRemove ])
		]);
	},

	// one server of a subscription in detail (the "i" in the choice of servers): what it is, the servers it goes
	// through, every parameter (the router hides the secrets)
	serverDetails: function(r) {
		const words = {
			transport: _('Transport'), security: _('Security'), sni: _('Server name (SNI)'), fp: _('TLS fingerprint'), alpn: 'ALPN',
			pbk: _('Reality public key'), spx: 'SpiderX', insecure: _('Certificate not checked'), flow: 'Flow', encryption: _('Encryption'),
			cipher: _('Cipher'), path: _('Path'), host: _('Host'), service: _('gRPC service'), mode: _('XHTTP mode'), ports: _('Port range'),
			obfs: _('Obfuscation'), mux: _('Multiplexing'), up: _('Upload, Mbit/s'), down: _('Download, Mbit/s')
		};
		const val = function(v) { return (v === true) ? _('yes') : (v === false) ? _('no') : String(v); };
		const table = function(rows, mono) {
			return E('table', { 'class': 'table detour-kv' + (mono ? ' detour-kv-mono' : '') }, rows.map(function(p) {
				return E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td' }, p[0]), E('td', { 'class': 'td' }, val(p[1])) ]);
			}));
		};
		const about = function(s) {
			const rows = [ [ _('Protocol'), protoText(s.proto) ] ];
			if (s.server) rows.push([ _('Address'), s.server ], [ _('Port'), s.port != null ? s.port : '' ]);
			(s.main || []).forEach(function(m) { rows.push([ words[m[0]] || m[0], m[1] ]); });
			return table(rows);
		};
		const body = [ about(r) ];
		// the chain as the list shows it: the entry point first
		const hops = (r.chain || []).slice().reverse();
		hops.forEach(function(h, k) {
			body.push(E('h5', {}, (h.proto == 'fragment') ? _('Before it: fragmentation of the first packets')
				: _('Through server %d of %d').format(k + 1, hops.length)));
			// fragmentation: its settings (which packets, the sizes of the pieces, the pause between them)
			body.push((h.proto == 'fragment') ? table(h.params || [], true) : about(h));
		});
		const all = [ E('summary', {}, _('All the parameters (%s)').format(r.engine == 'xray' ? 'Xray' : 'sing-box')), table(r.params || [], true) ];
		hops.forEach(function(h, k) {
			if (h.proto == 'fragment') return;
			all.push(E('h5', {}, _('Through server %d of %d').format(k + 1, hops.length)), table(h.params || [], true));
		});
		body.push(E('details', { 'class': 'detour-details' }, all));
		body.push(E('div', { 'class': 'detour-muted' }, _('UUIDs, passwords and keys are not shown (***).')));
		return E('div', { 'class': 'detour-server-info' }, body);
	},

	intervalText: function(h) {
		return { 6: _('6 hours'), 12: _('12 hours'), 24: _('day'), 168: _('week') }[h] || _('%d hours').format(h);
	},

	subFields: function(s, x, by) {
		const f = {
			label: E('input', { 'class': 'cbi-input-text', 'value': (s && s.label) || '' }),
			url: E('input', { 'class': 'cbi-input-password', 'type': 'password', 'value': (s && s.url) || '', 'placeholder': 'https://…' }),
			interval: E('select', { 'class': 'cbi-input-select' }, [ 6, 12, 24, 168 ].map(function(h) {
				return E('option', { 'value': String(h), 'selected': (+(s && s.interval || 24) == h) ? '' : null }, this.intervalText(h));
			}, this)),
			hwid: E('input', { 'class': 'cbi-input-text', 'value': (s && s.hwid) || '', 'placeholder': 'auto' }),
			country: E('input', { 'class': 'cbi-input-text', 'value': L.toArray(s && s.country).join(', '), 'placeholder': 'DE, NL' }),
			xcountry: E('input', { 'class': 'cbi-input-text', 'value': L.toArray(s && s.exclude_country).join(', '), 'placeholder': 'RU' }),
			exclude: E('input', { 'class': 'cbi-input-text', 'value': L.toArray(s && s.exclude).join(', '), 'placeholder': _('e.g. Russia, test') }),
			max: E('input', { 'class': 'cbi-input-text', 'type': 'number', 'min': '1', 'max': '500', 'value': (s && s.max) || '100' }),
			engine: E('select', { 'class': 'cbi-input-select' }, [ [ 'singbox', 'sing-box' ], [ 'xray', 'Xray' ] ].map(function(e) {
				return E('option', { 'value': e[0], 'selected': (((s && s.engine) || 'singbox') == e[0]) ? '' : null }, e[1]);
			}))
		};
		f.via = this.viaSelect(x || { name: '' }, (s && s.via) || '', by);
		// the app to present as: automatically (the known ones in turn, subs.uc UAS), one of them, or one's own
		const ua0 = (s && s.user_agent) || '';
		const known = SUB_UAS.indexOf(ua0) >= 0;
		f.uaSel = E('select', { 'class': 'cbi-input-select', 'change': function() { f.uaOwn.hidden = f.uaSel.value != '*'; if (!f.uaOwn.hidden) f.uaOwn.focus(); } },
			[ E('option', { 'value': '', 'selected': !ua0 ? '' : null }, _('Automatically: the apps below in turn')) ].concat(SUB_UAS.map(function(u, i) {
				return E('option', { 'value': u, 'title': u, 'selected': (u == ua0) ? '' : null }, SUB_UA_NAMES[i] || u);
			}), [ E('option', { 'value': '*', 'selected': (ua0 && !known) ? '' : null }, _('Your own…')) ]));
		f.uaOwn = E('input', { 'class': 'cbi-input-text', 'value': known ? '' : ua0, 'placeholder': 'Happ/2.7.0', 'hidden': (ua0 && !known) ? null : '' });
		f.ua = E('div', { 'class': 'detour-ua' }, [ f.uaSel, f.uaOwn ]);
		f.uaValue = function() { return (f.uaSel.value == '*') ? f.uaOwn.value.trim() : f.uaSel.value; };
		f.rows = [
			row(_('Name'), f.label, _('Shown in policies, on the overview and in notifications.')),
			row(_('Subscription address'), f.url, _('The link your VPN provider gives for apps. Kept secret: shown only here, never logged.')),
			row(_('Update every'), f.interval),
			row(_('Connect to the servers'), f.via, _('Through another exit when the provider blocks these servers.')),
			row(_('Engine'), f.engine, _('What runs the servers. sing-box by default; Xray also runs XHTTP and servers sing-box cannot connect to. Servers the engine cannot run are skipped.')),
			row(_('Only these countries'), f.country, _('Two-letter codes, separated by commas. The country is taken from the flag in a server\'s name (or a code at its start); a server without one is left out. Empty: all.')),
			row(_('Not these countries'), f.xcountry, _('Two-letter codes, separated by commas.')),
			row(_('Not servers named with'), f.exclude, _('Words separated by commas; case does not matter. The fastest server is picked among those left.')),
			row(_('At most servers'), f.max, _('The first ones of the list, after the filters. Each server is checked now and then: on a weak router keep it small.')),
			row(_('Present as app (User-Agent)'), f.ua, _('Some providers give servers only to certain apps. Automatically: v2rayNG, v2rayN, Happ, Hiddify, sing-box, Streisand are tried in turn until one gets servers. Your own: the User-Agent of the app your provider expects, as in its instructions.')),
			row(_('Device id (x-hwid)'), f.hwid, _('Only if your provider counts devices. «auto»: made from the router\'s address and model, the same every time; the router\'s model and OpenWrt version go along with it.'))
		];
		return f;
	},

	saveSubFields: function(name, f) {
		const codes = /^\s*([A-Za-z]{2}\s*([,;]\s*|$))*$/;
		if (!codes.test(f.country.value) || !codes.test(f.xcountry.value)) throw new Error(_('Countries: two-letter codes separated by commas, like DE, NL'));
		const set = function(k, v) { if (v) uci.set('detour', name, k, v); else uci.unset('detour', name, k); };
		const max = f.max.value.trim();
		if (max && !(/^\d+$/.test(max) && +max >= 1 && +max <= 500)) throw new Error(_('At most servers: a number from 1 to 500'));
		set('max', max == '100' ? '' : max);
		set('label', f.label.value.trim());
		set('url', f.url.value.trim());
		set('interval', f.interval.value == '24' ? '' : f.interval.value);
		set('via', f.via.value);
		const ua = f.uaValue();
		if (f.uaSel.value == '*' && !ua) throw new Error(_('User-Agent: enter your own or choose one of the list'));
		if (ua.length > 200 || /[\x00-\x1f\x7f"\\]/.test(ua)) throw new Error(_('User-Agent: at most 200 characters, no quotes, backslashes or line breaks'));
		set('user_agent', ua);
		set('hwid', f.hwid.value.trim());
		const list = function(k, v, up) {
			const l = v.split(/[,;]+/).map(function(x) { x = x.trim(); return up ? x.toUpperCase() : x; }).filter(function(x) { return x; });
			if (l.length) uci.set('detour', name, k, l); else uci.unset('detour', name, k);
		};
		list('country', f.country.value, true);
		list('exclude_country', f.xcountry.value, true);
		list('exclude', f.exclude.value, false);
		set('engine', f.engine.value == 'singbox' ? '' : f.engine.value);
	},

	// the choice of a subscription's servers: all the servers the filters let through, each in one of three states -
	// auto (in the automatic choice), by hand (only when chosen on the exit's card), off. A new subscription opens it
	// at once, everything in auto. Saved without a new download
	chooseServers: function(name, label, isNew) {
		const self = this;
		return L.resolveDefault(callSubServers(name), null).then(function(r) {
			if (!r || r.error) { ui.addNotification(null, E('p', (r && r.error) || _('No answer from the router')), 'danger'); return; }
			if (!r.servers || !r.servers.length) {
				ui.showModal([ _('Servers of «%s»').format(label) ], [ note(_('The list of servers comes with the next update of the subscription.')),
					E('div', { 'class': 'right' }, E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Close'))) ]);
				return;
			}
			const MODES = [ [ 'auto', _('Auto'), _('In the automatic choice; can also be chosen by hand') ],
				[ 'manual', _('By hand'), _('Not in the automatic choice: used only when chosen on the exit\'s card') ],
				[ 'off', _('Switched off'), _('Not used') ] ];
			const mode = r.servers.map(function(s) { return s.mode || (s.on ? 'auto' : 'off'); });
			// the rules of the automatic choice: countries (the marked ones only; none: all), the rest a value left out
			// each; a server they leave out is only by hand, with the reason under it
			const rules = { country: [], proto: [], transport: [], security: [], chain: [] };
			Object.keys(rules).forEach(function(k) { rules[k] = ((r.rules || {})[k] || []).slice(); });
			const attr = function(s, k) {
				const a = s.attrs || {};
				return (k == 'chain') ? (a.chain ? 'chain' : 'direct') : (a[k] == null ? null : a[k]);
			};
			const why = function(s) {
				const w = [];
				if (rules.country.length && rules.country.indexOf(attr(s, 'country')) < 0)
					w.push(attr(s, 'country') ? _('country %s is not chosen').format(attr(s, 'country')) : _('no country in its name'));
				[ 'proto', 'transport', 'security', 'chain' ].forEach(function(k) {
					const v = attr(s, k);
					if (v != null && rules[k].indexOf(v) >= 0) w.push(RULE_WHY[k](ruleWord(k, v)));
				});
				return w;
			};
			const eff = function(i) { return (mode[i] == 'off') ? 'off' : (mode[i] == 'manual' || why(r.servers[i]).length) ? 'manual' : 'auto'; };
			const segs = [], whys = [];
			const count = E('span', { 'class': 'detour-muted' });
			const over = E('div', {});
			const chips = [];
			const recount = function() {
				const n = { auto: 0, manual: 0, off: 0 };
				mode.forEach(function(m, i) { n[eff(i)]++; });
				count.textContent = _('Auto: %d · By hand: %d · Off: %d - of %d').format(n.auto, n.manual, n.off, mode.length);
				over.replaceChildren(n.auto + n.manual > r.max ? note(_('Only the first %d of them are used - the limit «At most servers» in the subscription\'s settings.').format(r.max), 'warning') : '');
				chips.forEach(function(c) {
					const inl = rules[c.k].indexOf(c.v) >= 0;
					// as in the design: a country chosen and a value let in are marked, a value left out struck through
					c.b.className = 'detour-rchip' + ((c.k == 'country') ? (inl ? ' on' : '') : (inl ? ' no' : ' on'));
					c.b.title = (c.k == 'country') ? (inl ? _('Only the chosen countries') : _('Add the country'))
						: (inl ? _('Let it back into the automatic choice') : _('Leave it out of the automatic choice'));
					c.b.firstChild.checked = inl;
				});
				segs.forEach(function(g, i) {
					const w = why(r.servers[i]), e = eff(i);
					g.querySelectorAll('label').forEach(function(l) {
						const on = l.dataset.mode == e, dis = l.dataset.mode == 'auto' && w.length > 0;
						l.className = 'detour-seg-' + l.dataset.mode + (on ? ' on' : '') + (dis ? ' dis' : '');
						l.firstChild.checked = on;
						l.firstChild.disabled = dis;
					});
					whys[i].textContent = (w.length && mode[i] != 'off') ? _('Not in the automatic choice: %s').format(w.join('; ')) : '';
				});
			};
			// the values of this subscription's servers; a rule only where there is a choice (two values or more)
			const ruleRows = [];
			RULE_DIMS.forEach(function(d) {
				const vals = [];
				r.servers.forEach(function(s) { const v = attr(s, d[0]); if (vals.indexOf(v) < 0) vals.push(v); });
				rules[d[0]].forEach(function(v) { if (vals.indexOf(v) < 0) vals.push(v); });   // a value the servers no longer have: still shown, can be cleared
				if (vals.filter(function(v) { return v != null; }).length < 2 && !(d[0] == 'country' && vals.length > 1)) return;
				// a value: a check box in a pill (the theme styles buttons its own way; a label keeps ours)
				ruleRows.push(E('div', { 'class': 'detour-rule' }, [ E('span', { 'class': 'detour-muted detour-rule-k' }, d[1]),
					E('div', { 'class': 'detour-rule-vals' }, vals.filter(function(v) { return v != null; }).sort().map(function(v) {
						const b = E('label', { 'class': 'detour-rchip' }, [ E('input', { 'type': 'checkbox', 'change': function() {
							const at = rules[d[0]].indexOf(v);
							if (at >= 0) rules[d[0]].splice(at, 1); else rules[d[0]].push(v);
							recount();
						} }), ruleWord(d[0], v) ]);
						chips.push({ k: d[0], v: v, b: b });
						return b;
					})) ]));
			});
			const list = E('div', { 'class': 'detour-choose-list' }, r.servers.map(function(s, i) {
				const g = E('span', { 'class': 'detour-seg', 'role': 'radiogroup', 'aria-label': s.name }, MODES.map(function(m) {
					const l = E('label', { 'title': m[2] }, [ E('input', { 'type': 'radio', 'name': 'srvmode-' + i, 'change': function() { mode[i] = m[0]; recount(); } }), m[1] ]);
					l.dataset.mode = m[0];
					return l;
				}));
				segs.push(g);
				const w = E('div', { 'class': 'detour-rule-why' });
				whys.push(w);
				const label = E('div', { 'class': 'detour-server' }, [ E('span', {}, [ E('strong', {}, s.name),
					E('span', { 'class': 'detour-muted' }, ' ' + protoText(s.proto) + (s.server ? ' · ' + s.server + (s.port ? ':' + s.port : '') : '')
						+ ((s.chain || []).length ? ' · ' + _('through %s').format(s.chain.slice().reverse().join(' → ')) : '')), w ]) ]);
				// the server's configuration in detail, under its row (a second dialog would close this one)
				const info = E('div', { 'class': 'detour-server-info-box', 'hidden': '' });
				const bi = E('button', { 'class': 'btn detour-info-btn', 'title': _('Details of this server'), 'click': function(ev) {
					ev.preventDefault();
					// open: "×" closes it; closed: "i"
					const shown = function(on) { info.hidden = !on; bi.textContent = on ? '×' : 'i'; bi.title = on ? _('Hide the details') : _('Details of this server'); };
					if (info.firstChild) { shown(info.hidden); return; }
					// loading: a spinner in place of the "i" (LuCI's "spinning" puts it beside the text and widens the button)
					bi.disabled = true; bi.classList.add('detour-info-loading'); bi.textContent = '';
					return L.resolveDefault(callSubServerInfo(name, i), null).then(function(d) {
						info.replaceChildren((!d || d.error) ? note((d && d.error) || _('No answer from the router'), 'warning') : self.serverDetails(d));
						shown(true);
					}).finally(function() {
						bi.disabled = false; bi.classList.remove('detour-info-loading');
						if (!bi.textContent) bi.textContent = 'i';
					});
				} }, 'i');
				return E('div', {}, [ E('div', { 'class': 'detour-choose-row' }, [ label, g, bi ]), info ]);
			}));
			const all = function(m) { return function(ev) { ev.preventDefault(); mode.forEach(function(x, i) { mode[i] = m; }); recount(); }; };
			recount();
			const body = [
				note(E('span', {}, [ E('strong', {}, _('Auto')), ' - ', _('the server takes part in the automatic choice of a working, fast one.'), ' ',
					E('strong', {}, _('By hand')), ' - ', _('Detour does not switch to it by itself, but you can choose it on the exit\'s card.'), ' ',
					E('strong', {}, _('Switched off')), ' - ', _('not used.'), ' ',
					isNew ? _('All the servers start in «Auto»: switch off those you do not need - other countries, servers for other purposes, ones that do not work for you.')
						: _('New servers of the provider come in «Auto».') ]), 'notice'),
				ruleRows.length ? E('div', { 'class': 'detour-rules' }, [ E('div', { 'class': 'detour-rules-head' }, [ E('strong', {}, _('Rules of the automatic choice')),
					E('span', { 'class': 'detour-muted' }, _('the values come from the servers of this subscription')) ]) ].concat(ruleRows, [
					E('div', { 'class': 'detour-muted detour-rule-hint' }, _('Countries: only the marked ones (none marked: all). The rest: a click leaves the value out (struck through) and lets it back. A country is the flag or the code in a server\'s name - the provider\'s label.')) ])) : '',
				E('div', { 'class': 'detour-actions' }, [ E('button', { 'class': 'btn', 'click': all('auto') }, _('All in auto')), ' ',
					E('button', { 'class': 'btn', 'click': all('off') }, _('All off')), ' ', count ]),
				over, list
			];
			modal(_('Servers of «%s»').format(label), body, function() {
				const keys = r.servers.map(function(s) { return s.key; });
				const off = keys.filter(function(k, i) { return mode[i] == 'off'; });
				const manual = keys.filter(function(k, i) { return mode[i] == 'manual'; });
				if (off.length == keys.length) throw new Error(_('Choose at least one server.'));
				if (!mode.some(function(m, i) { return eff(i) == 'auto'; })) throw new Error(_('Put at least one server in «Auto» - the rules may leave them all out.'));
				return callSubSelect(name, off, manual, rules).then(function(res) {
					if (!res || res.error) throw new Error((res && res.error) || _('No answer from the router'));
					self.refresh(_('Subscription %s: %d servers in use.').format(label, res.servers || 0));
					return true;
				});
			});
		});
	},

	editSub: function(x, by) {
		const self = this;
		const s = uci.get('detour', x.subscription) ? uci.sections('detour', 'subscription').filter(function(q) { return q['.name'] == x.subscription; })[0] : null;
		const f = this.subFields(s, x, by);
		modal(_('Subscription «%s»').format(x.label), f.rows, function() {
			if (!/^https?:\/\/\S+$/.test(f.url.value.trim())) throw new Error(_('The subscription address must start with http:// or https://'));
			self.saveSubFields(x.subscription, f);
			if (f.label.value.trim()) uci.set('detour', x.name, 'label', f.label.value.trim());
			return applyUci(NO_RELOAD).then(function() { return callSubUpdate(x.subscription); }).then(function(r) {
				if (r && r.error) throw new Error(r.error);
				return self.refresh(_('Subscription %s updated: %d servers.').format(x.label, (r && r.servers) || 0));
			}).then(function() { return true; });
		});
	},

	// a new subscription; url: the address pasted into the add field (its name and title are made from its host)
	addSub: function(by, url, added) {
		const self = this;
		const host = (/^https?:\/\/([^\/:?#@]+)/.exec(url || '') || [])[1] || '';
		const parts = host.split('.').filter(function(x) { return x; });
		// the provider's name in its domain: "sub.my-vpn.net" -> "my", "dot.ruslik31.me" -> "ruslik31"
		const word = /^[0-9.]+$/.test(host) ? '' : String((parts.length > 1 ? parts[parts.length - 2] : parts[0]) || '').toLowerCase().split(/[^a-z0-9]+/)[0];
		const name = E('input', { 'class': 'cbi-input-text', 'placeholder': 'provider', 'maxlength': 11,
			'value': word ? addexit.freeName({}, word) : '' });
		const f = this.subFields(null, null, by);
		if (url) { f.url.value = url; f.label.value = word; }
		modal(_('New subscription'), [ row(_('Internal name'), name, _('Latin letters, digits and _, up to 11; used in the configuration.')) ].concat(f.rows), function(box) {
			const n = name.value.trim();
			if (!/^[a-z][a-z0-9_]{0,10}$/.test(n)) throw new Error(_('Internal name: a-z, 0-9, _, starts with a letter, up to 11'));
			if (uci.get('detour', n) || uci.get('network', n + '_sub')) throw new Error(_('This name is already used'));
			if (!/^https?:\/\/\S+$/.test(f.url.value.trim())) throw new Error(_('The subscription address must start with http:// or https://'));
			// Xray chosen but not installed: offered here - saved, the subscription would never get its exit
			const engineOk = f.engine.value != 'xray' ? Promise.resolve(true) : L.resolveDefault(pkg.list(), null).then(function(r) {
				const c = ((r && r.components) || []).filter(function(x) { return x.id == 'xray'; })[0];
				return !c || !!c.installed;
			});
			return engineOk.then(function(ok) {
				if (!ok) { box.replaceChildren(pkg.offer('xray', _('Xray is not installed: install it here or choose sing-box.'))); return false; }
				uci.add('detour', 'subscription', n);
				self.saveSubFields(n, f);
				return applyUci(NO_RELOAD).then(function() { return callSubUpdate(n); }).then(function(r) {
					if (!r || r.error) {
						// not kept: the dialog stays open with the reason, and «Add» again does not find the name taken
						const why = (r && r.error) || _('No answer from the router');
						uci.remove('detour', n);
						return applyUci(NO_RELOAD).then(function() { throw new Error(why); });
					}
					if (added) added();
					const lb = f.label.value.trim() || n;
					// the choice of its servers right after: once this dialog is closed (modal() hides it after this)
					self.refresh(_('Subscription %s added: %d servers.').format(lb, r.servers || 0)).then(function() {
						window.setTimeout(function() { self.chooseServers(n + '_sub', lb, true); }, 0);
					});
					return true;
				});
			});
		}, _('Add'));
	},

	// after something was added or removed: the page again from the router's state, the message on top
	refresh: function(text) {
		const self = this;
		if (text) ui.addNotification(null, E('p', {}, text), 'info');
		uci.unload('detour'); uci.unload('network');
		const old = this.root;   // render() sets this.root to the new page
		return Promise.resolve(this.load()).then(function(data) {
			const node = self.render(data);
			if (old && old.parentNode) old.parentNode.replaceChild(node, old);
		});
	},

	render: function(data) {
		const self = this;
		const info = data.info || { exits: [] };
		const subState = {};
		((data.status || {}).subscriptions || []).forEach(function(s) { subState[s.name] = s; });
		const by = this.exitsBy(info);
		this.status = data.status || {};
		const plain = info.exits.filter(function(x) { return x.kind != 'subscription' && x.kind != 'composite' && !x.warp; });
		const groups = info.exits.filter(function(x) { return x.kind == 'composite'; });
		const free = plain.filter(function(x) { return !self.joinWhy(x, null, by); }), joinable = free.length;
		const warps = info.exits.filter(function(x) { return x.warp; });
		const subs = info.exits.filter(function(x) { return x.kind == 'subscription'; });
		const done = function(text) { return self.refresh(text); };

		this.root = E('div', {}, [
			E('link', { 'rel': 'stylesheet', 'href': L.resource('detour/detour.css') + '?v=' + encodeURIComponent(L.env.resource_version || '') }),
			E('h2', {}, _('Exits')),
			E('div', { 'class': 'cbi-map-descr' }, _('An exit is a way out to the internet other than your provider: a VPN tunnel, WARP, a proxy. Policies send chosen traffic into exits. If an exit stops, its traffic is blocked or goes to the next exit of the policy.')),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Exits')),
				E('div', { 'class': 'cbi-section-node detour-node' }, [
					plain.length ? E('div', { 'class': 'detour-cards' }, plain.map(function(x) { return self.renderExit(x, by); }))
						: E('div', { 'class': 'detour-result' }, E('em', {}, warps.length ? _('No other exits yet.') : _('No exits yet.')))
				])
			]),
			(groups.length || joinable >= 2) ? E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Groups of exits')),
				E('div', { 'class': 'cbi-section-descr' }, _('Several sing-box or Xray exits in one engine: one process, the group leaves a member that stops answering at its next check, Xray can share the connections among the members.')),
				E('div', { 'class': 'cbi-section-node detour-node' }, [
					groups.length ? E('div', { 'class': 'detour-cards' }, groups.map(function(x) { return self.renderGroup(x, by); })) : '',
					// a new group needs two free sing-box or Xray exits: with fewer the button stays, greyed, and says why
					E('div', { 'class': 'detour-actions' }, [
						E('button', { 'class': 'btn cbi-button-add', 'disabled': joinable >= 2 ? null : '', 'click': function() { self.groupDialog(by); } }, _('Group exits…')),
						joinable < 2 ? E('span', { 'class': 'detour-muted' }, joinable == 0
							? _('A new group needs two sing-box or Xray exits that are not in a group; none is free now.')
							// (it can join a group only of its own engine)
							: groups.some(function(g) { return g.sub_engine == free[0].kind; })
								? _('A new group needs two sing-box or Xray exits that are not in a group; only «%s» is free now. It can join a group above: «Add an exit».').format(free[0].label || free[0].name)
								: _('A new group needs two sing-box or Xray exits that are not in a group; only «%s» is free now.').format(free[0].label || free[0].name)) : ''
					])
				])
			]) : '',
			warps.length ? E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, 'Cloudflare WARP'),
				E('div', { 'class': 'cbi-section-descr' }, _('Free Cloudflare tunnels. Each keeps a pool of checked addresses and moves to the next one by itself when its point is wrong (DME by default) or the tunnel stops.')),
				E('div', { 'class': 'cbi-section-node detour-node' }, E('div', { 'class': 'detour-cards' }, warps.map(function(x) { return self.renderExit(x, by); })))
			]) : '',
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Subscriptions')),
				E('div', { 'class': 'cbi-section-descr' }, _('A subscription is an address from your VPN provider that gives the current list of its servers. All of them form one exit: it picks a working server by itself, or you choose one.')),
				E('div', { 'class': 'cbi-section-node detour-node' }, [
					subs.length ? E('div', { 'class': 'detour-cards' }, subs.map(function(x) { return self.renderSub(x, by, subState); }))
						: E('div', { 'class': 'detour-result' }, E('em', {}, _('No subscriptions yet.')))
				])
			]),
			// one field for both: a subscription address opens the subscription form, anything else becomes an exit
			addexit.renderAdd(function(url, clear) { self.addSub(by, url, clear); }, done),
			addexit.renderWarp(done)
		]);
		// the states as the probes find them: an exit that has just started is checked within seconds, and the page
		// would otherwise keep what it showed when it was opened (only "Check" redrew it)
		poll.add(function() { return self.pollBadges(); }, 5);
		return this.root;
	},

	pollBadges: function() {
		const root = this.root;
		return L.resolveDefault(callStatus(), null).then(function(s) {
			((s || {}).exits || []).forEach(function(e) {
				const card = root && root.querySelector('.detour-card[data-exit="' + e.name + '"]');
				const old = card && card.querySelector('.detour-card-head .detour-badge');
				if (!old) return;
				const nb = stateBadge(e);
				if (nb.className != old.className || nb.textContent != old.textContent) old.replaceWith(nb);
			});
		});
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});

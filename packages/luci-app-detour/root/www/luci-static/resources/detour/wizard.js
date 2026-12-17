'use strict';
'require baseclass';
'require dom';
'require rpc';
'require ui';
'require uci';
'require detour.msg as msg';
'require detour.pkg as pkg';
'require detour.addexit as addexit';

// The setup wizard (Overview): the router's DNS -> an exit (a subscription or one server) -> what goes through it
// (services as tiles: lists of v2fly and runetfreedom) -> what will be done, applied at once. DNS comes first and is
// applied first: the exit's server name (a subscription's address) is then looked up by the encrypted servers, not by
// the provider's DNS. It makes one policy, "Through
// VPN", marked origin=wizard; run again it adds to that policy (an exit that is there can be taken, the services that
// are there stay ticked). Nothing changes on the router before «Apply».
// Text from the router never becomes HTML: a string child always goes in as a text node.
const E = function(tag, attr, data) {
	if (!(attr instanceof Object) || Array.isArray(attr)) { data = attr; attr = {}; }
	return L.dom.create(tag, attr, (typeof data == 'string' || typeof data == 'number') ? [ data ] : data);
};

// a detour RPC as the handlers read it: an object, or { error } for a ubus status (a number: the method failed, timed
// out) - without it a status passed as a success. A refused request (no answer in time, the session gone) still
// rejects: L.resolveDefault gives its default, the action handlers catch it
function rpcSafe(fn) {
	return function() {
		return fn.apply(this, arguments).then(function(r) {
			return (typeof r == 'number') ? { error: _('the router answered with code %d').format(r) } : r;
		});
	};
}
const callParse = rpcSafe(rpc.declare({ object: 'detour', method: 'exit_parse', params: [ 'text' ] }));
const callExitAdd = rpcSafe(rpc.declare({ object: 'detour', method: 'exit_add', params: [ 'text', 'picks', 'name', 'via', 'label', 'engines' ] }));
const callSubUpdate = rpcSafe(rpc.declare({ object: 'detour', method: 'sub_update', params: [ 'name' ] }));
const callStatus = rpcSafe(rpc.declare({ object: 'detour', method: 'status' }));
const callDnsCheck = rpcSafe(rpc.declare({ object: 'detour', method: 'dns_check' }));
const callDnsState = rpcSafe(rpc.declare({ object: 'detour', method: 'dns_state' }));
const callCommit = rpc.declare({ object: 'uci', method: 'commit', params: [ 'config' ], reject: true });   // a refusal is an error, not a success

// the staged changes written at once (no page reload after it, as LuCI's «Apply» does; the daemon reloads on the
// commit like on any change of its config)
function commit() { return uci.save().then(function() { return callCommit('detour'); }).then(function() { ui.changes.setIndicator(0); }); }

// a tile: the lists it adds (v2fly categories as domains, runetfreedom networks as addresses); key: the catalogue's names
function TILES() {
	return [
		{ id: 'rf', title: _('Everything blocked in Russia'), wide: true, rec: true, letter: 'RU', lists: [
			{ key: 'rugs', url: msg.RFGS + 'ru-blocked.txt', kind: 'domain', cat: [ 'rfgs', 'ru-blocked' ], label: _('Everything blocked in Russia - domains') },
			{ key: 'ruip', url: msg.RF + 'ru-blocked.txt', kind: 'cidr', cat: [ 'rfip', 'ru-blocked' ], label: _('Everything blocked in Russia - addresses') } ] },
		{ id: 'yt', title: 'YouTube', letter: 'Y', lists: [ { key: 'yt', url: 'v2fly:youtube', kind: 'domain', cat: [ 'v2fly', 'youtube' ], label: 'YouTube' } ] },
		{ id: 'tg', title: 'Telegram', letter: 'T', lists: [
			{ key: 'tg', url: 'v2fly:telegram', kind: 'domain', cat: [ 'v2fly', 'telegram' ], label: 'Telegram' },
			{ key: 'tgip', url: msg.RF + 'telegram.txt', kind: 'cidr', cat: [ 'rfip', 'telegram' ], label: _('Telegram - addresses') } ] },
		{ id: 'dc', title: 'Discord', letter: 'D', lists: [ { key: 'dc', url: 'v2fly:discord', kind: 'domain', cat: [ 'v2fly', 'discord' ], label: 'Discord' } ] },
		{ id: 'meta', title: _('Instagram, WhatsApp, Facebook'), letter: 'M', lists: [
			{ key: 'meta', url: 'v2fly:meta', kind: 'domain', cat: [ 'v2fly', 'meta' ], label: 'Meta' },
			{ key: 'metaip', url: msg.RF + 'facebook.txt', kind: 'cidr', cat: [ 'rfip', 'facebook' ], label: _('Meta - addresses') } ] },
		{ id: 'x', title: 'X (Twitter)', letter: 'X', lists: [
			{ key: 'x', url: 'v2fly:x', kind: 'domain', cat: [ 'v2fly', 'x' ], label: 'X' },
			{ key: 'xip', url: msg.RF + 'twitter.txt', kind: 'cidr', cat: [ 'rfip', 'twitter' ], label: _('X - addresses') } ] },
		{ id: 'ai', title: _('AI services'), sub: _('ChatGPT, Claude, Gemini and others'), letter: 'AI', lists: [
			{ key: 'ai', url: 'v2fly:category-ai-!cn', kind: 'domain', cat: [ 'v2fly', 'category-ai-!cn' ], label: _('AI services') } ] }
	];
}

// a check mark drawn, not a glyph: a font's ✓ sits on its baseline and looks low in a small box
function tick() {
	const ns = 'http://www.w3.org/2000/svg';
	const svg = document.createElementNS(ns, 'svg'), pl = document.createElementNS(ns, 'polyline');
	svg.setAttribute('viewBox', '0 0 12 12'); svg.setAttribute('width', '0.75em'); svg.setAttribute('height', '0.75em'); svg.setAttribute('aria-hidden', 'true');
	pl.setAttribute('points', '2.2,6.4 4.9,9 9.8,3.2'); pl.setAttribute('fill', 'none'); pl.setAttribute('stroke', 'currentColor');
	pl.setAttribute('stroke-width', '2'); pl.setAttribute('stroke-linecap', 'round'); pl.setAttribute('stroke-linejoin', 'round');
	svg.appendChild(pl);
	return svg;
}

function arr(v) { return Array.isArray(v) ? v : (v ? String(v).split(/\s+/).filter(function(x) { return x; }) : []); }
function busy(btn, on) { btn.disabled = on; btn.classList.toggle('spinning', on); }
function note(text, cls) { return E('div', { 'class': 'alert-message ' + (cls || 'notice') }, text); }
function mbText(b) { if (!b) return '0'; return (b >= 1048576 ? _('~%s MB').format((b / 1048576).toFixed(b >= 10485760 ? 0 : 1)) : _('~%d KB').format(Math.max(1, Math.round(b / 1024)))).replace(/ /g, '\u00a0'); }

return baseclass.extend({
	// the wizard's policy (made by it before), or null
	policy: function() { return uci.sections('detour', 'policy').filter(function(p) { return p.origin == 'wizard'; })[0] || null; },

	// show by itself: nothing set up yet (no exit, no policy), and not skipped in this browser
	wanted: function() {
		return !uci.sections('detour', 'exit').length && !uci.sections('detour', 'policy').filter(function(p) { return p.ads != '1'; }).length && localStorage.getItem('detour-wizard-skip') != '1';
	},

	// opts: { status, onClose }
	render: function(opts) {
		const self = this;
		this.opts = opts || {};
		// the hidden ads policy (the "Ads" page) is no setup of routing: with only it, the wizard is a first run
		this.rerun = uci.sections('detour', 'exit').length > 0 || uci.sections('detour', 'policy').filter(function(p) { return p.ads != '1'; }).length > 0;
		const pol = this.policy();
		this.s = { step: 1, choice: this.rerun && uci.sections('detour', 'exit').length ? 'old' : 'new', oldExit: (pol && arr(pol.exit)[0]) || ((uci.sections('detour', 'exit')[0] || {})['.name']) || '',
			text: '', parsed: null, picked: {}, dns: (uci.get('detour', 'main', 'dns') || 'tunnel'), applied: null };
		if (this.s.dns == 'off' && !this.rerun) this.s.dns = 'encrypted';
		if (!this.rerun) this.s.picked = { rf: true };
		this.mem = (opts.status || {}).lists_memory || null;
		this.cat = {};
		L.Request.get(L.resource('detour/geo-catalog.json') + '?v=' + encodeURIComponent(L.env.resource_version || '')).then(function(r) {
			const c = r.json();
			[ 'v2fly', 'rfgs', 'rfip' ].forEach(function(k) { self.cat[k] = {}; (c[k] || []).forEach(function(x) { self.cat[k][x[0]] = x[1]; }); });
			if (self.s.step == 3) self.draw();
		}).catch(function() { });
		this.body = E('div', { 'class': 'detour-wz-body' });
		this.stepsEl = E('ol', { 'class': 'detour-wz-steps', 'aria-label': _('Steps') });
		this.foot = E('div', { 'class': 'detour-wz-foot' });
		const skip = E('button', { 'class': 'btn', 'click': function() {
			if (!self.rerun) localStorage.setItem('detour-wizard-skip', '1');
			if (self.opts.onClose) self.opts.onClose();
		} }, this.rerun ? _('Close') : _('Skip - I will set it up myself'));
		this.root = E('div', { 'class': 'cbi-section detour-wz' }, [
			E('div', { 'class': 'detour-wz-head' }, [
				E('div', {}, [ E('h3', {}, this.rerun ? _('Setup wizard') : _('Setting up Detour')),
					E('div', { 'class': 'cbi-section-descr' }, this.rerun ? _('Add an exit or services to what is set up. Nothing set up is removed.')
						: _('Three steps to a working VPN for the services you need. Everything can be changed later on the pages of Detour.')) ]),
				skip ]),
			this.stepsEl, this.body, this.foot ]);
		this.draw();
		return this.root;
	},

	tiles: function() {
		const self = this, have = {};
		uci.sections('detour', 'list').forEach(function(l) { arr(l.url).forEach(function(u) { have[u] = true; }); });
		const per = (this.mem && this.mem.per) || { domain: 300, cidr: 150 };
		return TILES().map(function(t) {
			let n4 = 0, nd = 0, bytes = 0, known = true;
			t.lists.forEach(function(l) {
				const n = (self.cat[l.cat[0]] || {})[l.cat[1]];
				if (n == null) { known = false; return; }
				if (l.kind == 'cidr') n4 += n; else nd += n;
				bytes += n * per[l.kind];
			});
			t.has = t.lists.every(function(l) { return have[l.url]; });
			t.bytes = known ? bytes : null;
			const parts = [];
			if (t.sub) parts.push(t.sub);
			if (known && nd) parts.push(N_(nd, '%d site', '%d sites').format(nd));
			if (known && n4) parts.push(N_(n4, '%d network', '%d networks').format(n4));
			if (t.bytes != null) parts.push(mbText(t.bytes));
			t.line = parts.join(' · ');
			return t;
		});
	},

	draw: function() {
		const self = this, s = this.s;
		const names = [ _('DNS'), _('Exit'), _('What goes through VPN'), _('Review') ];
		dom.content(this.stepsEl, names.map(function(t, i) {
			const n = i + 1, cur = n == s.step && !s.applied, done = n < s.step || !!s.applied;
			return E('li', { 'class': cur ? 'cur' : (done ? 'done' : ''), 'aria-current': cur ? 'step' : null }, [ E('span', { 'class': 'detour-wz-dot' }, done ? tick() : String(n)), E('span', {}, t) ]);
		}));
		const body = s.applied ? this.drawDone() : [ null, this.drawDns, this.drawExit, this.drawTiles, this.drawCheck ][s.step].call(this);
		dom.content(this.body, body);
		// the buttons below
		const back = E('button', { 'class': 'btn', 'click': function() { s.step--; self.draw(); } }, _('Back'));
		const next = E('button', { 'class': 'btn cbi-button-action', 'disabled': this.canNext() ? null : '', 'click': function() { if (self.canNext()) { s.step++; self.draw(); } } }, _('Next'));
		const apply = E('button', { 'class': 'btn cbi-button-positive', 'click': function() { self.apply(apply); } }, _('Apply'));
		dom.content(this.foot, s.applied ? [] : [ s.step > 1 ? back : E('span'), s.step < 4 ? next : apply ]);
	},

	canNext: function() {
		const s = this.s;
		if (s.step == 1) return s.dns != 'encrypted' || this.hasProxy();
		if (s.step == 2) return (s.choice == 'old' && !!s.oldExit) || (s.choice == 'new' && !!s.parsed && !s.parsed.error);
		if (s.step == 3) return this.tiles().some(function(t) { return t.has || s.picked[t.id]; });
		return true;
	},

	hasProxy: function() { return !!((this.opts.status || {}).dnsproxy); },

	section: function(title, descr, items) {
		return [ E('h4', {}, title), descr ? E('div', { 'class': 'cbi-value-description detour-wz-lead' }, descr) : '' ].concat(items);
	},

	// ---- 2: the exit ----
	drawExit: function() {
		const self = this, s = this.s, items = [];
		const exits = uci.sections('detour', 'exit');
		if (this.rerun && exits.length) {
			const sel = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Exit'), 'change': function() { s.oldExit = sel.value; } },
				exits.map(function(e) { return E('option', { 'value': e['.name'], 'selected': e['.name'] == s.oldExit ? '' : null }, e.label || e['.name']); }));
			const radio = function(v, label, extra) {
				return E('label', { 'class': 'detour-wz-opt' + (s.choice == v ? ' on' : '') }, [
					E('input', { 'type': 'radio', 'name': 'wz-exit', 'checked': s.choice == v ? '' : null, 'change': function() { s.choice = v; self.draw(); } }),
					E('strong', {}, label), extra || '' ]);
			};
			items.push(E('div', { 'class': 'detour-wz-opts', 'role': 'radiogroup', 'aria-label': _('Exit') }, [ radio('old', _('An exit that is there'), sel), radio('new', _('A new exit')) ]));
		}
		if (s.choice == 'new') {
			const text = E('textarea', { 'class': 'cbi-input-textarea detour-code', 'rows': 4, 'spellcheck': 'false', 'id': 'wz-text',
				'placeholder': 'https://… (' + _('subscription address') + ')\nvless://… ss://… trojan://… hysteria2://… tuic://… wireguard://… vpn://… tt://…',
				'input': function() { s.text = text.value; if (s.parsed) { s.parsed = null; self.draw(); document.getElementById('wz-text').focus(); } } }, s.text);
			const file = E('input', { 'type': 'file', 'accept': '.conf,.json,.yaml,.yml,.txt,text/*', 'style': 'display:none', 'change': function() {
				const f = file.files[0];
				if (!f || f.size > 256 * 1024) return;
				const r = new FileReader();
				r.onload = function() { s.text = r.result; s.parsed = null; s.hint = f.name.replace(/\.[^.]*$/, ''); self.draw(); };
				r.readAsText(f);
			} });
			const result = E('div');
			const bRead = E('button', { 'class': 'btn cbi-button-action', 'click': function() { self.recognize(bRead); } }, _('Recognise'));
			items.push(E('label', { 'for': 'wz-text', 'class': 'detour-wz-label' }, _('Subscription address, link, key or config')), text,
				E('div', { 'class': 'cbi-value-description' }, _('https://… - a subscription: all of its servers become one exit. Or one server: a link (vless, vmess, trojan, ss, hysteria2, tuic, wireguard, TrustTunnel tt://), an Amnezia vpn:// key, a WireGuard / AmneziaWG config, a TrustTunnel .toml, a sing-box or Xray JSON or a Clash YAML.')),
				E('div', { 'class': 'detour-actions' }, [ E('button', { 'class': 'btn', 'click': function() { file.click(); } }, _('Choose a file…')), file, bRead ]), result);
			if (s.parsed) result.appendChild(this.parsedBox());
		}
		return this.section(_('Where VPN comes from'), _('A subscription of your VPN provider or one server - the same as on the Exits page.'), items);
	},

	recognize: function(btn) {
		const self = this, s = this.s, t = (s.text || '').trim();
		if (!t) { s.parsed = { error: _('Paste a subscription address, a link, a key or a config first, or choose a file.') }; return this.draw(); }
		if (/^https?:\/\/\S+$/.test(t)) {
			const host = (/^https?:\/\/([^\/:?#@]+)/.exec(t) || [])[1] || '';
			const parts = host.split('.').filter(function(x) { return x; });
			const word = /^[0-9.]+$/.test(host) ? '' : String((parts.length > 1 ? parts[parts.length - 2] : parts[0]) || '').toLowerCase().split(/[^a-z0-9]+/)[0];
			s.parsed = { sub: true, url: t, host: host, label: word || host, name: addexit.freeName({}, word || 'sub') };
			return this.draw();
		}
		busy(btn, true);
		return callParse(t).then(function(r) {
			if (!r || r.error) { s.parsed = { error: (r && r.error) || _('No answer from the router') }; return; }
			const usable = [];
			(r.candidates || []).forEach(function(c, i) { if (!c.error) usable.push(i); });
			if (!usable.length) { s.parsed = { error: _('Nothing here can become an exit.') + ' ' + (r.candidates || []).map(function(c) { return c.error; }).join('; ') }; return; }
			if (usable.length > 1) { s.parsed = { error: _('There are %d servers here. Paste one link or one config - or the subscription address (https://…) for a set of servers.').format(usable.length) }; return; }
			const c = r.candidates[usable[0]];
			const missing = c.kind != 'wg' && c.kind != 'awg' && (c.engines || [ c.kind ]).every(function(e) { return (r.installed || {})[e] === false; });
			s.parsed = { idx: usable[0], c: c, missing: missing, label: c.label || c.server, name: addexit.freeName(c, s.hint) };
		}).finally(function() { busy(btn, false); self.draw(); });
	},

	parsedBox: function() {
		const s = this.s, p = s.parsed;
		if (p.error) return note(p.error, 'warning');
		const label = E('input', { 'class': 'cbi-input-text', 'value': p.label, 'aria-label': _('Name of the exit'), 'input': function() { p.label = label.value; } });
		const KIND = { wg: 'WireGuard', awg: 'AmneziaWG', singbox: 'sing-box', xray: 'Xray' };
		const tags = p.sub ? [] : String(p.c.proto || KIND[p.c.kind] || '').split(' · ').filter(function(x) { return x; });
		return E('div', { 'class': 'detour-wz-found' }, [
			E('div', { 'class': 'detour-tags' }, [ E('strong', { 'class': 'detour-tags-lead' }, p.sub ? _('Subscription') : _('One server')) ]
				.concat(tags.map(function(t) { return E('span', { 'class': 'detour-chip' }, t); }))
				.concat(p.sub ? [] : [ E('span', { 'class': 'detour-muted' }, (p.c.kind == 'wg' || p.c.kind == 'awg') ? _('on the router itself') : _('on %s').format(KIND[p.c.kind] || p.c.kind)) ])),
			E('div', {}, p.sub ? _('A subscription of %s: all of its servers become one exit. A working, fast one is picked by itself and changed when it stops answering.').format(p.host)
				: _('Server: %s').format(p.c.server + ':' + p.c.port)),
			p.missing ? pkg.offer(p.c.kind == 'xray' ? 'xray' : 'singbox', _('This server needs an engine that is not installed.')) : '',
			E('label', { 'class': 'detour-wz-inline' }, [ E('span', { 'class': 'detour-muted' }, _('Name of the exit')), label ])
		]);
	},

	// ---- 3: the services ----
	drawTiles: function() {
		const self = this, s = this.s, tiles = this.tiles();
		const grid = E('div', { 'class': 'detour-wz-tiles', 'role': 'group', 'aria-label': _('Services') }, tiles.map(function(t) {
			const on = t.has || !!s.picked[t.id];
			return E('button', { 'type': 'button', 'class': 'detour-wz-tile' + (on ? ' on' : '') + (t.wide ? ' wide' : ''), 'aria-pressed': on ? 'true' : 'false', 'disabled': t.has ? '' : null,
				'click': function() { s.picked[t.id] = !s.picked[t.id]; self.draw(); } }, [
				E('span', { 'class': 'detour-wz-letter', 'aria-hidden': 'true' }, t.letter),
				E('span', { 'class': 'detour-wz-tile-text' }, [
					E('span', { 'class': 'detour-wz-tile-title' }, [ E('strong', {}, t.title),
						t.rec && !t.has ? E('span', { 'class': 'detour-chip' }, _('Recommended')) : '',
						t.has ? E('span', { 'class': 'detour-ok' }, _('already set up')) : '' ]),
					E('span', { 'class': 'detour-muted' }, t.line) ]),
				E('span', { 'class': 'detour-wz-check', 'aria-hidden': 'true' }, on ? tick() : '') ]);
		}));
		const chosen = tiles.filter(function(t) { return s.picked[t.id] && !t.has; });
		const bytes = chosen.reduce(function(a, t) { return a + (t.bytes || 0); }, 0);
		const items = [ grid ];
		if (s.picked.rf && !tiles[0].has) items.push(E('div', { 'class': 'cbi-value-description' }, _('Most of the services below are already in «Everything blocked in Russia». Tick them if they must go through VPN even when they get unblocked.')));
		if (this.mem) {
			const left = this.mem.left || 1;
			items.push(E('div', { 'class': 'detour-wz-mem' }, [
				E('div', { 'class': 'detour-wz-mem-text' }, [ E('span', {}, _('The lists will take %s of memory').format(mbText(bytes))), E('span', { 'class': 'detour-muted' }, _('%s left for lists').format(mbText(left))) ]),
				E('div', { 'class': 'detour-wz-bar', 'aria-hidden': 'true' }, E('div', { 'style': 'width:' + Math.min(100, Math.max(bytes ? 2 : 0, Math.round(bytes / left * 100))) + '%' })) ]));
			if (bytes > left) items.push(note(_('This does not fit in the memory of the router: untick something.'), 'warning'));
		}
		return this.section(_('What goes through VPN'), _('What is ticked goes through the exit; everything else directly, as without Detour. The lists of sites and addresses update by themselves every night.'), items);
	},

	// ---- 1: DNS ----
	drawDns: function() {
		const self = this, s = this.s;
		const opts = [
			[ 'encrypted', _('Encrypted'), _('Recommended'), _('The router asks encrypted servers directly (AdGuard, Cloudflare, Google unless set otherwise): the provider does not see the queries - nor the names of the VPN servers added in the next step - and cannot change the answers.') ],
			[ 'tunnel', _('Through the tunnel'), '', _('Once the exit works, the router\'s queries go through it. The names of the VPN servers themselves, and all names while the exit is down, go to the encrypted servers directly.') ],
			[ 'off', _('Not managed'), '', _('The provider\'s DNS, as without Detour. The provider sees the queries, the names of the VPN servers too, and may answer blocked sites falsely - then they do not open through VPN either.') ]
		];
		const hasProxy = this.hasProxy();
		const list = E('div', { 'class': 'detour-wz-opts', 'role': 'radiogroup', 'aria-label': _('Router DNS') }, opts.map(function(o) {
			return E('label', { 'class': 'detour-wz-opt' + (s.dns == o[0] ? ' on' : '') }, [
				E('input', { 'type': 'radio', 'name': 'wz-dns', 'checked': s.dns == o[0] ? '' : null, 'change': function() { s.dns = o[0]; self.draw(); } }),
				E('span', {}, [ E('span', { 'class': 'detour-wz-tile-title' }, [ E('strong', {}, o[1]), o[2] ? E('span', { 'class': 'detour-chip' }, o[2]) : '' ]),
					E('span', { 'class': 'detour-muted detour-wz-optext' }, o[3]) ]) ]);
		}));
		return this.section(_('Router DNS'), _('First where the router learns the addresses of sites: set up before the exit, so the provider does not see even the name of its server.'), [ list,
			(s.dns == 'encrypted' && !hasProxy) ? pkg.offer('dnsproxy', _('Encrypted DNS needs dnsproxy.')) : '',
			(s.dns == 'tunnel' && !hasProxy) ? pkg.offer('dnsproxy', _('Without dnsproxy the names of the VPN servers are looked up at the provider\'s DNS, unencrypted, and nothing stands in while the exit is down.')) : '',
			s.dns != 'off' ? E('div', { 'class': 'cbi-value-description' }, _('Devices that ask other DNS servers get the router\'s answer - otherwise the policy does not learn their sites. To change it: Settings → Router DNS.')) : '' ]);
	},

	// ---- 4: what will be done ----
	plan: function() {
		const s = this.s, tiles = this.tiles();
		const exit = s.choice == 'old' ? (uci.get('detour', s.oldExit, 'label') || s.oldExit) : (s.parsed.label || s.parsed.name);
		const chosen = tiles.filter(function(t) { return s.picked[t.id] && !t.has; });
		return { exit: exit, chosen: chosen,
			dns: { tunnel: _('Through the tunnel'), encrypted: _('Encrypted'), off: _('Not managed') }[s.dns] };
	},

	drawCheck: function() {
		const self = this, s = this.s, p = this.plan();
		const go = function(n) { return E('button', { 'class': 'btn detour-wz-edit', 'click': function() { s.step = n; self.draw(); } }, _('Change')); };
		const row = function(k, v, n) { return E('div', { 'class': 'detour-wz-row' }, [ E('span', { 'class': 'detour-muted' }, k), E('span', {}, v), n ? go(n) : E('span') ]); };
		const kind = s.choice == 'old' ? _('already there') : (s.parsed.sub ? _('subscription') : _('one server'));
		return this.section(_('What will be done'), _('Nothing changes before «Apply».'), [ E('div', { 'class': 'detour-wz-plan' }, [
			row(_('Router DNS'), p.dns + (s.dns == 'off' ? '' : ' · ' + _('the devices\' DNS goes to the router')), 1),
			row(_('Exit'), '«' + p.exit + '» — ' + kind, 2),
			row(_('Through VPN'), p.chosen.length ? p.chosen.map(function(t) { return t.title; }).join(', ') : _('nothing new'), 3),
			row(_('Everything else'), _('directly through the provider')),
			row(_('If the exit does not work'), _('the traffic of these services is blocked - nothing goes past VPN')) ]) ]);
	},

	// «Apply»: the router's DNS first (encrypted, while the exit is not there yet: its server's name - a subscription's
	// address - is then looked up by the encrypted servers), then the exit (a subscription is downloaded, a server added),
	// then in one change the policy, its lists and the DNS mode chosen
	apply: function(btn) {
		const self = this, s = this.s, p = this.plan();
		busy(btn, true);
		const fail = function(e) { busy(btn, false); dom.content(self.body, self.drawCheck().concat([ note(e.message || String(e), 'warning') ])); };
		const reload = function() { uci.unload('detour'); return uci.load('detour'); };
		const before = uci.get('detour', 'main', 'dns') || 'off';
		let dnsP = Promise.resolve();
		if (s.dns != 'off' && this.hasProxy() && before != 'encrypted' && before != 'tunnel') {
			dom.content(self.body, self.drawCheck().concat([ note(_('Switching the router to encrypted DNS and checking its servers…')) ]));
			uci.set('detour', 'main', 'dns', 'encrypted');
			dnsP = commit().then(function() { return self.dnsReady(); }).then(function(ok) {
				if (ok) return;
				uci.set('detour', 'main', 'dns', before);
				return commit().catch(function() { }).then(function() {
					throw new Error(_('None of the encrypted DNS servers answers, so the exit was not added: the name of its server would go to the provider. Check them in Settings → Router DNS, or choose another mode of DNS.'));
				});
			});
		}
		const addExit = function() {
			if (s.choice == 'old') return s.oldExit;
			if (s.parsed.sub) {
				const n = s.parsed.name;
				if (uci.get('detour', n)) throw new Error(_('This name is already used'));
				uci.add('detour', 'subscription', n);
				uci.set('detour', n, 'url', s.parsed.url);
				if (s.parsed.label) uci.set('detour', n, 'label', s.parsed.label);
				return commit().then(function() { return callSubUpdate(n); }).then(function(r) {
					if (!r || r.error) {
						if (/sing-box is not installed/.test((r && r.error) || '')) dom.append(self.foot, pkg.offer('singbox', _('Subscriptions run on sing-box.')));
						const err = new Error(_('The subscription did not come: %s').format((r && r.error) || _('No answer from the router')));
						// no exit came of it: the subscription goes too - «Apply» again (after the address or sing-box is fixed)
						// would find its name taken ("This name is already used")
						if (uci.get('detour', n + '_sub')) throw err;
						uci.remove('detour', n);
						return commit().catch(function() { }).then(function() { throw err; });
					}
					return r.exit;
				});
			}
			return callExitAdd(s.text, [ s.parsed.idx ], s.parsed.name, '', s.parsed.label || '', []).then(function(r) {
				if (!r || r.error || !(r.added || []).length) throw new Error((r && r.error) || ((r && r.notes) || []).join('; ') || _('No answer from the router'));
				return r.added[0].name;
			});
		};
		const exitP = dnsP.then(addExit);
		return exitP.then(function(exit) {
			return reload().then(function() {
				// the policy: the wizard's own, else a new one after the others
				let pol = self.policy(), n;
				if (pol) {
					n = pol['.name'];
					const ex = arr(pol.exit);
					if (ex.indexOf(exit) < 0) uci.set('detour', n, 'exit', ex.concat([ exit ]));
				}
				else {
					n = 'vpn'; for (let i = 2; uci.get('detour', n); i++) n = 'vpn' + i;
					const used = {};
					uci.sections('detour', 'policy').forEach(function(x) { used[+x.id] = true; });
					let id = 1; while (used[id] && id <= 250) id++;
					if (id > 250) throw new Error(_('No free policy id: 250 policies is the limit'));
					uci.add('detour', 'policy', n);
					uci.set('detour', n, 'id', String(id));
					uci.set('detour', n, 'label', _('Through VPN'));
					uci.set('detour', n, 'exit', [ exit ]);
					uci.set('detour', n, 'origin', 'wizard');
				}
				const lists = [];
				p.chosen.forEach(function(t) {
					t.lists.forEach(function(l) {
						let ln = 'wz_' + l.key;
						for (let i = 2; uci.get('detour', ln); i++) ln = 'wz_' + l.key + i;
						uci.add('detour', 'list', ln);
						uci.set('detour', ln, 'policy', n);
						uci.set('detour', ln, 'url', [ l.url ]);
						uci.set('detour', ln, 'kind', l.kind);
						uci.set('detour', ln, 'label', l.label);
						lists.push({ name: ln, label: l.label });
					});
				});
				if (s.dns == 'off') uci.set('detour', 'main', 'dns', 'off');
				else {
					uci.set('detour', 'main', 'dns', s.dns);
					if (s.dns == 'tunnel') uci.set('detour', 'main', 'dns_policy', n);
				}
				// «done» only once committed: a refused commit leaves the wizard on its last step with the reason
				return commit().then(function() { s.applied = { policy: n, exit: exit, lists: lists, created: !pol }; });
			});
		}).then(function() {
			localStorage.removeItem('detour-wizard-skip');
			self.draw();
			self.follow(0);
		}).catch(fail);
	},

	// the router asks dnsproxy (the daemon applied the mode) and one of the encrypted servers answers: true / false
	dnsReady: function() {
		const wait = function(ms) { return new Promise(function(res) { window.setTimeout(res, ms); }); };
		const applied = function(n) {
			return L.resolveDefault(callStatus(), null).then(function(st) {
				if ((st && st.dns == 'encrypted') || n > 15) return;
				return wait(1000).then(function() { return applied(n + 1); });
			});
		};
		const done = function(n) {
			return L.resolveDefault(callDnsState(), null).then(function(r) {
				if (r && !r.running && r.at) return (r.servers || []).some(function(x) { return x.ok && x.zmode != 'only'; });
				if (n > 40) return false;
				return wait(2000).then(function() { return done(n + 1); });
			});
		};
		return applied(0).then(function() { return L.resolveDefault(callDnsCheck(), null); }).then(function() { return wait(1000); }).then(function() { return done(0); });
	},

	// after «Apply»: the exit's state and the lists as they load, every 3 s for 3 minutes
	follow: function(n) {
		const self = this;
		if (!this.s.applied || !document.body.contains(this.root) || n > 60) return;
		L.resolveDefault(callStatus(), null).then(function(st) {
			if (st) { self.st = st; dom.content(self.body, self.drawDone()); }
			const lists = (st && st.lists) || [];
			const pending = self.s.applied.lists.some(function(l) { return !lists.filter(function(x) { return x.name == l.name; })[0]; });
			const ex = ((st && st.exits) || []).filter(function(e) { return e.name == self.s.applied.exit; })[0];
			if (pending || !ex || !ex.healthy) window.setTimeout(function() { self.follow(n + 1); }, 3000);
		});
	},

	drawDone: function() {
		const a = this.s.applied, st = this.st || {}, p = this.plan();
		const ex = (st.exits || []).filter(function(e) { return e.name == a.exit; })[0];
		const lists = st.lists || [];
		const line = function(ok, t, v) { return E('li', { 'class': ok === true ? 'ok' : (ok === false ? 'bad' : 'wait') }, [ E('span', { 'class': 'detour-wz-mark', 'aria-hidden': 'true' }, ok === true ? '✓' : (ok === false ? '!' : '…')), E('span', {}, t), E('span', { 'class': 'detour-muted' }, v) ]); };
		const items = [ line(ex ? !!ex.healthy || null : null, _('Exit «%s»').format(p.exit), !ex ? _('starting…') : (ex.healthy ? (ex.ms ? _('works · %d ms').format(ex.ms) : _('works')) : _('checking…'))),
			line(true, a.created ? _('Policy «%s» created').format(_('Through VPN')) : _('Policy «%s» extended').format(_('Through VPN')), N_(a.lists.length, '%d list', '%d lists').format(a.lists.length)) ];
		a.lists.forEach(function(l) {
			const x = lists.filter(function(y) { return y.name == l.name; })[0];
			items.push(line(x ? x.ok : null, _('List «%s»').format(l.label), !x ? _('downloading…') : (x.ok ? N_(x.count || 0, '%d entry', '%d entries').format(x.count || 0) : (x.message || _('failed')))));
		});
		items.push(line(true, _('Router DNS: %s').format(p.dns), _('applied')));
		return this.section(_('Done'), _('Big lists take a while to download - their services go through VPN as soon as they are loaded. The page may be closed.'), [
			E('ul', { 'class': 'detour-wz-progress' }, items),
			E('div', { 'class': 'detour-actions' }, [
				E('a', { 'class': 'btn', 'href': L.url('admin/services/detour/policies', a.policy) }, _('Open the policy «%s»').format(_('Through VPN'))),
				E('a', { 'class': 'btn', 'href': L.url('admin/services/detour/policies') }, _('Check a site')),
				E('button', { 'class': 'btn cbi-button-action', 'click': function() { location.reload(); } }, _('To the overview')) ]) ]);
	}
});

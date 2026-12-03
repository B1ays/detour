'use strict';
'require view';
'require detour.data as pdata';
'require form';
'require uci';
'require rpc';
'require ui';
'require fs';
'require detour.pkg as pkg';
'require detour.backupui as backupui';

// Text from the router (names of exits and servers come from subscriptions and links) never becomes HTML:
// LuCI's E() puts a string child in with innerHTML, here it always goes in as a text node.
const E = function(tag, attr, data) {
	if (!(attr instanceof Object) || Array.isArray(attr)) { data = attr; attr = {}; }
	return L.dom.create(tag, attr, (typeof data == 'string' || typeof data == 'number') ? [ data ] : data);
};

const callStatus = rpc.declare({ object: 'detour', method: 'status' });
const callDnsProviders = rpc.declare({ object: 'detour', method: 'dns_providers' });
const callLogLevel = rpc.declare({ object: 'detour', method: 'log_level', params: [ 'level' ] });
const callLogsArchive = rpc.declare({ object: 'detour', method: 'logs_archive' });
const callReport = rpc.declare({ object: 'detour', method: 'report' });
const callLogsState = rpc.declare({ object: 'detour', method: 'logs_state' });

// collecting the logs runs on the router for as long as it takes (it can be longer than one call may wait): the call
// starts it, then its state is asked until the archive is there
function logsWait(r, t0) {
	if (!r || !r.running) return r;
	if (Date.now() - t0 > 600000) throw new Error(_('The router is still collecting the logs, try again in a few minutes.'));
	return new Promise(function(res) { setTimeout(res, 1500); }).then(function() { return callLogsState(); }).then(function(x) { return logsWait(x, t0); });
}
const callNotifyTest = rpc.declare({ object: 'detour', method: 'notify_test' });

// a list option shown as checkboxes, one per line: the theme's multi-select cuts long names to a few letters
const CheckList = form.MultiValue.extend({
	renderWidget: function(section_id, option_index, cfgvalue) {
		const chosen = L.toArray(cfgvalue != null ? cfgvalue : this.default);
		const id = this.cbid(section_id);
		return E('div', { 'class': 'detour-checklist', 'id': id }, this.keylist.map(function(k, i) {
			return E('label', {}, [
				E('input', { 'type': 'checkbox', 'value': k, 'checked': chosen.indexOf(k) > -1 ? '' : null, 'disabled': this.readonly ? '' : null }),
				E('span', {}, this.vallist[i])
			]);
		}, this));
	},
	formvalue: function(section_id) {
		const box = this.map.findElement('id', this.cbid(section_id));
		if (!box) return null;
		return Array.prototype.filter.call(box.querySelectorAll('input[type=checkbox]'), function(c) { return c.checked; })
			.map(function(c) { return c.value; });
	}
});

const callDnsCheck = rpc.declare({ object: 'detour', method: 'dns_check' });
const callDnsState = rpc.declare({ object: 'detour', method: 'dns_state' });

// The encrypted DNS servers (main.dns_upstream: "<provider>:<protocol>" and "custom", the addresses of dns_fallback):
// one card each - its name, protocol and whether it answers; a click opens the choice of protocol. All of them are
// asked at once, so there is no order. Saved with the page (formvalue/write), the state comes from dns_check.
const PROTO_SHORT = { https: 'DoH', tls: 'DoT', quic: 'DoQ', dnscrypt: 'DNSCrypt' };
const PROTO_LONG = { https: 'DNS-over-HTTPS', tls: 'DNS-over-TLS', quic: 'DNS-over-QUIC', dnscrypt: 'DNSCrypt' };
const DnsServers = form.Value.extend({
	// the saved list: [ { id, proto } ], the legacy dns_provider + dns_proto (or the addresses) as one entry
	saved: function(section_id) {
		let ups = L.toArray(uci.get('detour', section_id, 'dns_upstream'));
		if (!ups.length) {
			const p = uci.get('detour', section_id, 'dns_provider');
			ups = [ p ? p + ':' + (uci.get('detour', section_id, 'dns_proto') || '') : 'custom' ];
		}
		const provs = this.provs;
		return ups.map(function(u) {
			const i = u.indexOf(':'), id = i < 0 ? u : u.slice(0, i), pr = i < 0 ? '' : u.slice(i + 1);
			const p = provs.filter(function(x) { return x.id == id; })[0];
			if (id != 'custom' && !p) return null;
			return { id: id, proto: id == 'custom' ? '' : (p.protos.indexOf(pr) > -1 ? pr : p.protos[0]) };
		}).filter(Boolean);
	},
	key: function(list) { return list.map(function(x) { return x.id == 'custom' ? 'custom' : x.id + ':' + x.proto; }).join(' '); },
	cfgvalue: function(section_id) {
		const a = L.toArray(uci.get('detour', section_id, 'dns_fallback'));
		return this.key(this.saved(section_id)) + '|' + a.join(' ');
	},
	// none given: the daemon's defaults (core.uc), shown so they are what is saved
	customText: function(section_id) {
		if (this.typed != null) return this.typed;
		const a = L.toArray(uci.get('detour', section_id, 'dns_fallback'));
		return (a.length ? a : [ 'quic://dns.adguard-dns.com', 'tls://1.1.1.1', 'https://dns.google/dns-query' ]).join(', ');
	},
	formvalue: function(section_id) {
		if (!this.list) return this.cfgvalue(section_id);
		return this.key(this.list) + '|' + this.customText(section_id).split(/[\s,]+/).filter(Boolean).join(' ');
	},
	// the cards are not a LuCI widget: the form asks these before saving
	isValid: function(section_id) { return this.validate(section_id, this.formvalue(section_id)) === true; },
	getValidationError: function(section_id) { const r = this.validate(section_id, this.formvalue(section_id)); return r === true ? '' : r; },
	validate: function(section_id, v) {
		if (!this.list) return true;
		if (!this.list.length) return _('Leave at least one server');
		const addrs = (v.split('|')[1] || '').split(' ').filter(Boolean);
		if (this.list.some(function(x) { return x.id == 'custom'; })) {
			if (!addrs.length) return _('Give the addresses of your own server');
			for (let i = 0; i < addrs.length; i++)
				if (!/^(quic|tls|https|sdns):\/\/\S+$/.test(addrs[i])) return _('Not an address of an encrypted server: %s').format(addrs[i]);
		}
		return true;
	},
	write: function(section_id, v) {
		const parts = v.split('|'), ups = parts[0].split(' ').filter(Boolean), addrs = (parts[1] || '').split(' ').filter(Boolean);
		uci.set('detour', section_id, 'dns_upstream', ups);
		if (ups.indexOf('custom') > -1) uci.set('detour', section_id, 'dns_fallback', addrs);
		uci.unset('detour', section_id, 'dns_provider');
		uci.unset('detour', section_id, 'dns_proto');
	},
	remove: function() {},

	renderWidget: function(section_id) {
		const self = this, provs = this.provs;
		this.list = this.saved(section_id);
		this.typed = null;
		this.open = null;
		this.health = null;
		const node = E('div', { 'class': 'detour-dns' });
		this.node = node;
		const prov = function(id) { return provs.filter(function(x) { return x.id == id; })[0]; };
		const ago = function(t) {
			const m = Math.max(1, Math.round((self.health.now - t) / 60));
			return m < 60 ? _('%d min').format(m) : _('%d h').format(Math.round(m / 60));
		};
		const stateOf = function(x) {
			const key = x.id == 'custom' ? 'custom' : x.id + ':' + x.proto;
			const h = self.health;
			if (!h || (h.running && !h.at)) return [ 'wait', _('checking…') ];
			const s = (h.servers || []).filter(function(y) { return y.key == key; })[0];
			if (!s || s.ok == null) return [ 'wait', _('checked after saving') ];
			if (s.ok) return [ 'ok', s.ms != null ? _('answers · %d ms').format(s.ms) : _('answers') ];
			return [ 'bad', s.down_since ? _('does not answer for %s').format(ago(s.down_since)) : _('does not answer') ];
		};
		const draw = function() {
			const cards = self.list.map(function(x) {
				const p = prov(x.id), open = self.open == x.id, st = stateOf(x);
				const head = E('button', { 'type': 'button', 'class': 'detour-dns-head', 'aria-expanded': open ? 'true' : 'false', 'click': function(ev) {
					ev.preventDefault(); self.open = open ? null : x.id; draw();
				} }, [
					E('span', { 'class': 'detour-dns-dot ' + st[0], 'aria-hidden': 'true' }),
					E('span', { 'class': 'detour-dns-name' }, x.id == 'custom' ? _('Own server') : p.name),
					E('span', { 'class': 'detour-dns-proto' }, x.id == 'custom' ? _('own addresses') : (PROTO_SHORT[x.proto] || x.proto)),
					(p && p.note == 'malware') ? E('span', { 'class': 'detour-muted' }, _('blocks malicious sites')) : '',
					E('span', { 'class': 'detour-dns-state ' + st[0] }, st[1]),
					E('span', { 'class': 'detour-dns-chev', 'aria-hidden': 'true' }, open ? '▴' : '▾')
				]);
				let body = '';
				if (open) {
					const items = [];
					if (x.id == 'custom') {
						items.push(E('input', { 'type': 'text', 'class': 'cbi-input-text detour-dns-custom', 'aria-label': _('Addresses of your own server'),
							'placeholder': 'quic://dns.example.net', 'value': self.customText(section_id), 'input': function(ev) { self.typed = ev.target.value; } }));
						items.push(E('div', { 'class': 'cbi-value-description' }, _('quic://, tls://, https:// or sdns://, separated by commas.')));
					}
					else {
						items.push(E('div', { 'class': 'detour-dns-protos', 'role': 'radiogroup', 'aria-label': _('Protocol') }, p.protos.map(function(k) {
							return E('label', { 'class': 'detour-dns-pill' + (k == x.proto ? ' on' : ''), 'title': PROTO_LONG[k] || k }, [
								E('input', { 'type': 'radio', 'name': 'dnsproto-' + x.id, 'checked': k == x.proto ? '' : null, 'change': function() { x.proto = k; draw(); } }),
								' ', PROTO_SHORT[k] || k
							]);
						})));
						items.push(E('code', { 'class': 'detour-dns-addr' }, ((p.addrs || {})[x.proto] || []).join(' ')));
					}
					items.push(E('div', {}, E('button', { 'type': 'button', 'class': 'btn cbi-button-negative', 'disabled': self.list.length < 2 ? '' : null, 'click': function(ev) {
						ev.preventDefault(); self.list = self.list.filter(function(y) { return y !== x; }); self.open = null; draw();
					} }, _('Remove from the list'))));
					body = E('div', { 'class': 'detour-dns-body' }, items);
				}
				return E('div', { 'class': 'detour-dns-card ' + st[0] }, [ head, body ]);
			});
			const used = {}; self.list.forEach(function(x) { used[x.id] = true; });
			const free = provs.filter(function(p) { return !used[p.id]; }).map(function(p) { return { id: p.id, name: p.name, sub: p.protos.map(function(k) { return PROTO_SHORT[k] || k; }).join(' · '), proto: p.protos[0] }; });
			if (!used.custom) free.push({ id: 'custom', name: _('Own server'), sub: _('addresses by hand'), proto: '' });
			const add = E('div', { 'class': 'detour-dns-add' }, [
				E('button', { 'type': 'button', 'class': 'btn cbi-button', 'aria-expanded': self.adding ? 'true' : 'false', 'disabled': free.length ? null : '', 'click': function(ev) {
					ev.preventDefault(); self.adding = !self.adding; draw();
				} }, '+ ' + _('Add a server')),
				E('button', { 'type': 'button', 'class': 'btn cbi-button', 'disabled': (self.health && self.health.running) ? '' : null, 'click': function(ev) {
					ev.preventDefault(); check();
				} }, _('Check again'))
			]);
			const choose = self.adding ? E('div', { 'class': 'detour-dns-choose' }, free.map(function(f) {
				return E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': function(ev) {
					ev.preventDefault(); self.list.push({ id: f.id, proto: f.proto }); self.adding = false; self.open = f.id; draw();
				} }, [ E('strong', {}, f.name), ' ', E('span', { 'class': 'detour-muted' }, f.sub) ]);
			})) : '';
			const plain = self.health && self.health.plain;
			node.replaceChildren(E('div', { 'class': 'cbi-value-description' }, _('All of them are asked at once and the first answer is taken. A server that stops answering is skipped until it answers again.')),
				plain ? E('div', { 'class': 'alert-message warning' }, _('None of them has answered since %s: meanwhile the router asks the provider\'s DNS, unencrypted. It goes back to them once one answers.').format(new Date(plain * 1000).toLocaleTimeString())) : '',
				E('div', { 'class': 'detour-dns-list' }, cards), add, choose);
		};
		const poll = function(t0) {
			return callDnsState().then(function(r) {
				self.health = r;
				draw();
				if (r && r.running && Date.now() - t0 < 60000) return new Promise(function(res) { window.setTimeout(res, 2000); }).then(function() { return poll(t0); });
			});
		};
		const check = function() {
			self.health = Object.assign({}, self.health || {}, { running: true });
			draw();
			return L.resolveDefault(callDnsCheck(), null).then(function() { return poll(Date.now()); });
		};
		draw();
		// the last check if it is fresh, else a new one
		L.resolveDefault(callDnsState(), null).then(function(r) {
			self.health = r;
			if (!r || !r.at || r.now - r.at > 120) return check();
			draw();
		});
		return node;
	}
});

return view.extend({
	load: function() {
		return pdata.all({ cfg: uci.load('detour'), status: L.resolveDefault(callStatus(), {}), dnsprov: L.resolveDefault(callDnsProviders(), { providers: [] }) });
	},

	// "Log": the level (set at once through the daemon: verbose ends by itself after 24 h) and the archive of logs
	logInfo: function(st) {
		const box = E('div');
		const state = E('div', { 'class': 'cbi-value-description' });
		const kb = function(n) { return n < 1024 ? '%d B'.format(n) : (n < 1048576 ? '%.0f KB'.format(n / 1024) : '%.1f MB'.format(n / 1048576)); };
		const show = function(l) {
			l = l || {};
			sel.value = l.level == 'verbose' ? 'verbose' : 'normal';
			state.textContent = (l.level == 'verbose' && l.until)
				? _('Verbose until %s; the log takes %s.').format(new Date(l.until * 1000).toLocaleString(), kb(l.size || 0))
				: (l.size ? _('Normal; a verbose log of %s from before is kept until the router restarts.').format(kb(l.size)) : _('Normal level.'));
		};
		const sel = E('select', { 'class': 'cbi-input-select', 'change': function() {
			sel.disabled = true;
			return callLogLevel(sel.value).then(function(r) {
				if (!r || r.error) box.replaceChildren(E('div', { 'class': 'alert-message warning' }, (r && r.error) || _('No answer from the router')));
				else box.replaceChildren();
				show(r);
			}).finally(function() { sel.disabled = false; });
		} }, [ E('option', { 'value': 'normal' }, _('Normal level')), E('option', { 'value': 'verbose' }, _('Verbose level')) ]);
		const bGet = E('button', { 'class': 'btn cbi-button-action', 'click': function(ev) {
			ev.preventDefault();
			bGet.disabled = true;
			box.replaceChildren(E('em', {}, _('Collecting the logs…')));
			return callLogsArchive().then(function(r) { return logsWait(r, Date.now()); }).then(function(r) {
				if (!r || r.error || !r.path) throw new Error((r && r.error) || _('No answer from the router'));
				return fs.read_direct(r.path, 'blob').then(function(blob) {
					const a = E('a', { 'href': URL.createObjectURL(blob), 'download': r.name || 'detour-logs.tar.gz', 'style': 'display:none' });
					document.body.appendChild(a);
					a.click();
					setTimeout(function() { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
					box.replaceChildren(E('div', { 'class': 'alert-message success' }, _('Saved: %s (%s).').format(r.name, kb(r.size || blob.size))));
				});
			}).catch(function(e) {
				box.replaceChildren(E('div', { 'class': 'alert-message warning' }, e.message || String(e)));
			}).finally(function() { bGet.disabled = false; });
		} }, _('Download the logs (.tar.gz)'));
		// a short text for a support chat: no addresses of servers, no keys
		const bRep = E('button', { 'class': 'btn', 'click': function(ev) {
			ev.preventDefault();
			bRep.disabled = true;
			return L.resolveDefault(callReport(), null).then(function(r) {
				if (!r || !r.text) throw new Error(_('No answer from the router'));
				const ta = E('textarea', { 'class': 'cbi-input-textarea detour-code', 'rows': 18, 'readonly': '', 'spellcheck': 'false', 'wrap': 'off' }, r.text);
				ui.showModal(_('Report for support'), [
					E('p', {}, _('The state of Detour in a few lines: versions, exits, policies, DNS, lists, the last events. No server addresses, keys or links. Copy it into a message.')),
					ta,
					E('div', { 'class': 'right' }, [ E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Close')), ' ',
						E('button', { 'class': 'btn cbi-button-action', 'click': function(e2) {
							ta.select();
							const done = function() { e2.target.textContent = _('Copied'); };
							if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(r.text).then(done, function() { document.execCommand('copy'); done(); });
							else { document.execCommand('copy'); done(); }
						} }, _('Copy')) ]) ]);
			}).catch(function(e) {
				box.replaceChildren(E('div', { 'class': 'alert-message warning' }, e.message || String(e)));
			}).finally(function() { bRep.disabled = false; });
		} }, _('Report for support'));
		show(st);
		return E('div', {}, [ sel, state, E('div', { 'style': 'margin-top:.5em' }, [ bGet, ' ', bRep ]), box ]);
	},

	// the page in parts: a heading, then its cards. A heading goes before the card holding the given field; the
	// cards stay where the theme puts them (a card inside another loses its frame in some themes). A theme that
	// draws no frame around a card (Bootstrap) gets a light one here, so the cards of a part read as cards.
	groups: function(node, parts) {
		parts.forEach(function(p, i) {
			const f = node.querySelector('[data-field="' + p[0] + '"]');
			const card = f && f.closest('.cbi-section');
			if (card) card.parentNode.insertBefore(E('h3', { 'class': 'detour-group' + (i ? '' : ' first') }, p[1]), card);
		});
		// the theme's styles are there only once the page is in the document
		const frame = function() {
			if (!node.isConnected) return window.setTimeout(frame, 50);
			const one = node.querySelector('.cbi-section');
			if (!one) return;
			const cs = window.getComputedStyle(one);
			if (parseFloat(cs.borderTopWidth) == 0 && cs.boxShadow == 'none' && (cs.backgroundColor == 'transparent' || /rgba\(.*, 0\)$/.test(cs.backgroundColor)))
				node.classList.add('detour-framed');
		};
		frame();
	},

	render: function(data) {
		const self = this;
		const m = new form.Map('detour', _('Detour settings'));

		let s = m.section(form.NamedSection, 'main', 'main', _('Exit checks'));
		// switching Detour on and off: only the switch on the Overview (it asks before switching off)
		let o = s.option(form.Value, 'probe_period', _('Check exits every (s)'),
			_('How often an exit is checked with a real request while it fails, has just started, or sends without getting answers. Shorter: a failure is noticed sooner.'));
		o.datatype = 'range(1,60)';
		o.placeholder = '2';

		o = s.option(form.Value, 'probe_idle', _('Check a working idle exit every (s)'),
			_('An exit that works and carries nothing is checked this often; one that carries traffic and gets answers, once a minute. Each check is about 5 KB of traffic.'));
		o.datatype = 'range(2,600)';
		o.placeholder = '30';

		o = s.option(form.Value, 'fails', _('Failed checks before switching'),
			_('How many checks in a row must fail before a policy moves to its next exit. 2 with checks every 2 s: about 4-6 s.'));
		o.datatype = 'range(1,10)';
		o.placeholder = '2';

		o = s.option(form.Value, 'rise', _('Return to an exit after it works for (s)'),
			_('An exit above the one in use that works again gets the traffic back only after it has answered every check for this long: one that keeps failing and coming back does not drag the traffic (and reset the connections) back and forth. 0: at the first good check.'));
		o.datatype = 'range(0,3600)';
		o.placeholder = '60';

		// Router DNS (the DNS page of the design): the mode, the encrypted servers as cards (all asked at once, the first
		// answer wins; one that does not answer is skipped), the interception of the devices' DNS, and on its own tab
		// how the servers' own names are found and how long the addresses of policy sites stay
		s = m.section(form.NamedSection, 'main', 'main', _('Router DNS'),
			_('Where the router and the devices of the network learn the addresses of sites, and what is done with DNS queries that go past the router.'));
		s.tab('dns', _('General'));
		s.tab('dnsadv', _('Advanced'));
		o = s.taboption('dns', form.ListValue, 'dns', _('Mode'),
			_('Not managed: the provider\'s DNS, as without Detour. Through the tunnel: the router\'s queries go through the exits of a policy; the encrypted servers below are the reserve while all of its exits are down. Encrypted: the router always asks the encrypted servers below, directly.'));
		o.widget = 'radio';
		o.orientation = 'horizontal';
		o.value('off', _('Not managed'));
		o.value('tunnel', _('Through the tunnel'));
		// encrypted needs dnsproxy (dnsmasq itself does not encrypt): not offered without it
		const hasProxy = !!(data.status || {}).dnsproxy;
		o.value('encrypted', hasProxy ? _('Encrypted') : _('Encrypted - install the dnsproxy package first'));
		o.default = 'off';
		o.validate = function(section_id, v) { return (v != 'encrypted' || hasProxy) ? true : _('Encrypted DNS needs the dnsproxy package'); };
		if (!hasProxy) {
			o = s.taboption('dns', form.DummyValue, '_dnsproxy', ' ');
			o.renderWidget = function() { return pkg.offer('dnsproxy', _('Encrypted DNS needs dnsproxy.')); };
		}

		o = s.taboption('dns', form.ListValue, 'dns_policy', _('Policy'), _('The router\'s queries go through its exits.'));
		uci.sections('detour', 'policy').forEach(function(p) { if (p.action != 'block' && p.action != 'direct') o.value(p['.name'], p.label || p['.name']); });
		o.depends('dns', 'tunnel');
		o.retain = true;   // kept while another mode is chosen: back to the tunnel, it is still there

		o = s.taboption('dns', form.DynamicList, 'dns_server', _('Servers in the tunnel'), _('Plain DNS inside the tunnel: the tunnel itself encrypts it.'));
		o.datatype = 'ip4addr';
		o.placeholder = '1.1.1.1';
		o.depends('dns', 'tunnel');
		o.retain = true;

		o = s.taboption('dns', DnsServers, '_dns_upstream', _('Encrypted servers'));
		o.provs = (data.dnsprov || {}).providers || [];
		o.retain = true;
		o.depends('dns', 'tunnel');
		o.depends('dns', 'encrypted');

		o = s.taboption('dns', form.ListValue, 'force_dns', _('Interception of the devices\' DNS'),
			_('The router answers the DNS queries devices send to other servers (port 53) and closes DNS-over-TLS and DNS-over-QUIC (port 853): otherwise the site policies do not see them. Queries to a DNS server of the home network itself (Pi-hole, AdGuard Home) are left as they are. Auto: on while a policy has sites or domain lists.'));
		o.widget = 'radio';
		o.orientation = 'horizontal';
		o.value('auto', _('Auto'));
		o.value('1', _('Always'));
		o.value('0', _('Off'));
		o.cfgvalue = function(section_id) { const v = uci.get('detour', section_id, 'force_dns'); return (v == '1' || v == '0') ? v : 'auto'; };
		o.write = function(section_id, v) { if (v == 'auto') uci.unset('detour', section_id, 'force_dns'); else uci.set('detour', section_id, 'force_dns', v); };
		o.remove = function(section_id) { uci.unset('detour', section_id, 'force_dns'); };

		o = s.taboption('dns', form.Flag, 'doh_block', _('Close DNS over HTTPS of public servers'),
			_('Browsers and apps with «secure DNS» ask Cloudflare, Google, Quad9, AdGuard and other public servers over HTTPS, past the router - the site policies do not see those queries. Closed: their names do not resolve and their addresses refuse HTTPS, so the browser asks the router (Firefox switches its DNS over HTTPS off by itself). Only the servers\' own addresses are closed, no sites - but https://1.1.1.1 and the like stop opening for the whole network, and a device in a strict «secure DNS» mode is left without DNS.'));
		o.default = '0';

		o = s.taboption('dnsadv', form.ListValue, 'dns_plain_fallback', _('If no encrypted server answers'),
			_('Checked every 30 s. The provider\'s DNS keeps the internet working, but the provider sees the queries and may answer blocked sites falsely; without DNS the router and the devices open nothing until a server answers.'));
		o.widget = 'radio';
		o.value('1', _('Ask the provider\'s DNS meanwhile'));
		o.value('0', _('Stay without DNS'));
		o.default = '1';
		o.depends('dns', 'tunnel');
		o.depends('dns', 'encrypted');
		o.retain = true;

		o = s.taboption('dnsadv', form.DynamicList, 'dns_ifs', _('Intercept DNS on these interfaces too'),
			_('A VPN of the router whose clients should use the router\'s DNS: tailscale0, zt* (* at the end: every name that starts so). Only DNS - their traffic does not go by the policies.'));
		o.placeholder = 'tailscale0';
		o.validate = function(section_id, v) { return (!v || /^[A-Za-z0-9_.-]{1,14}\*?$/.test(v) && v.length <= 15) ? true : _('An interface name, * only at the end'); };

		o = s.taboption('dnsadv', form.ListValue, '_dns_boot', _('How the encrypted servers themselves are found'),
			_('Plain DNS, once a start: only to find the addresses of the encrypted servers.'));
		o.widget = 'radio';
		o.value('own', _('Through the plain servers of each provider'));
		o.value('list', _('Through these servers for all'));
		o.cfgvalue = function(section_id) { return L.toArray(uci.get('detour', section_id, 'dns_bootstrap')).length ? 'list' : 'own'; };
		o.write = function(section_id, v) { if (v == 'own') uci.unset('detour', section_id, 'dns_bootstrap'); };
		o.remove = function() {};
		o = s.taboption('dnsadv', form.DynamicList, 'dns_bootstrap', ' ');
		o.placeholder = '9.9.9.9:53';
		o.validate = function(section_id, v) { return (!v || /^\d{1,3}(\.\d{1,3}){3}(:\d{1,5})?$/.test(v)) ? true : _('An IPv4 address, with :port or without'); };
		o.depends('_dns_boot', 'list');

		o = s.taboption('dnsadv', form.ListValue, 'dom_timeout', _('Keep the addresses of policy sites'),
			_('An address the router learned from a DNS answer for a site of a policy goes through its exits this long after the last answer.'));
		[ [ '30m', _('30 minutes') ], [ '1h', _('1 hour') ], [ '6h', _('6 hours') ], [ '1d', _('1 day') ] ].forEach(function(x) { o.value(x[0], x[1]); });
		const dt = uci.get('detour', 'main', 'dom_timeout');
		if (dt && [ '30m', '1h', '6h', '1d' ].indexOf(dt) < 0) o.value(dt, dt);
		o.default = '6h';

		// the local SOCKS5 proxy (socks.uc): on the router, for apps and devices that take a proxy
		if (!uci.get('detour', 'socks')) uci.add('detour', 'socks', 'socks');
		const sk = (data.status || {}).socks || {};
		s = m.section(form.NamedSection, 'socks', 'socks', _('SOCKS5 proxy'),
			_('A proxy on the router for apps and devices that can use one (a browser, Telegram, a torrent client). Its traffic goes by the policies like any device - by addresses, sites, lists and ports; rules by device (MAC, address) do not apply to it, its connections are the router\'s. Or all of it through one policy, with its exits and kill-switch. Only from the home networks.'));
		o = s.option(form.Flag, 'enabled', _('Enabled'));
		if (!sk.engine) o.description = _('Needs sing-box or Xray: install one on the Components page.');
		o.validate = function(section_id, v) { return (v != '1' || sk.engine || sk.engine === undefined) ? true : _('Install sing-box or Xray first'); };
		o = s.option(form.Value, 'port', _('Port'));
		o.datatype = 'range(1024,65535)';
		o.placeholder = '1080';
		o.depends('enabled', '1');
		o = s.option(form.ListValue, 'policy', _('Traffic'));
		o.value('', _('By the policies'));
		uci.sections('detour', 'policy').forEach(function(p) {
			if (p.enabled == '0' || p.action == 'block') return;
			o.value(p['.name'], _('All through the policy «%s»').format(p.label || p['.name']));
		});
		o.depends('enabled', '1');
		o = s.option(form.Value, 'username', _('Login'), _('With a login and a password the proxy asks for them; without, anyone in the home network can use it.'));
		o.optional = true;
		o.validate = function(section_id, v) { return (!v || /^[!-~]{1,64}$/.test(v)) ? true : _('Latin letters, digits and signs, no spaces'); };
		o.depends('enabled', '1');
		o = s.option(form.Value, 'password', _('Password'));
		o.password = true;
		o.optional = true;
		o.validate = function(section_id, v) {
			const u = this.section.formvalue(section_id, 'username');
			if (!!u != !!v) return _('A login needs a password, a password a login');
			return (!v || /^[!-~]{1,128}$/.test(v)) ? true : _('Latin letters, digits and signs, no spaces');
		};
		o.depends('enabled', '1');
		o = s.option(form.DummyValue, '_addr', _('Address for apps'));
		o.depends('enabled', '1');
		o.renderWidget = function() {
			if (!sk.enabled || !(sk.addrs || []).length) return E('span', { 'class': 'detour-muted' }, _('Shown once the settings are applied.'));
			return E('div', {}, sk.addrs.map(function(a) { return E('div', {}, E('code', {}, 'socks5://' + a + ':' + sk.port)); }));
		};
		s.children.forEach(function(c) { c.retain = true; });

		s = m.section(form.NamedSection, 'main', 'main', _('Compatibility with other programs'));
		o = s.option(form.Flag, 'observe_xray', _('Show external Xray connections'),
			_('Show the standalone Xray service in the Open and Failed connection lists. This does not change routing.'));
		o.rmempty = true;
		// the two fwmark bytes (policy, exit): only when another program uses the same bits (pbr, mwan3)
		o = s.option(form.Value, 'fw_mask', _('Packet mark bits'),
			_('Change only when another program uses the same bits: pbr (0x00ff0000) or mwan3 (0x3f00) - a message on the Overview says so. For example 0x0ffff000.'));
		o.placeholder = '0x00ffff00';
		o.optional = true;
		o.validate = function(section_id, v) {
			if (!v) return true;
			const n = /^(0x)?[0-9a-fA-F]{1,8}$/.test(v) ? parseInt(v.replace(/^0x/i, ''), 16) : -1;
			for (let sh = 0; sh <= 12; sh++) if (n === 0xffff * Math.pow(2, sh)) return true;
			return _('0xffff shifted by whole bits: 0x0000ffff ... 0x0ffff000');
		};


		if (!uci.get('detour', 'notify')) uci.add('detour', 'notify', 'notify');
		// three cards over the one UCI section: what is said and when, then each channel on its own card (shown only
		// while notifications are on); a message goes to every channel that is on
		const tg = { enabled: '1', telegram: '1' }, nf = { enabled: '1', ntfy: '1' };
		// while notifications are on; switched off, what is set stays (retain) for the next time
		const onlyOn = function(sec) { sec.children.forEach(function(c) { if (!c.deps.length) c.depends('enabled', '1'); c.retain = true; }); };
		s = m.section(form.NamedSection, 'notify', 'notify', _('Messages'),
			_('Telegram and ntfy can be on together: each message goes to both. Messages go through a working tunnel first, then directly; undelivered ones wait and are sent later.'));
		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o = s.option(CheckList, 'event', _('Notify about'),
			_('While the provider\'s internet is gone (and 3 minutes after it is back) nothing is said about the exits: they fall and rise with the line, one message about the line says it all.'));
		o.value('exit_down', _('an exit stopped responding'));
		o.value('exit_up', _('an exit works again'));
		o.value('switch', _('a policy moved to another exit, WARP moved to another point'));
		o.value('all_down', _('a policy has no working exit, its traffic is blocked (and when it works again)'));
		o.value('boot', _('the router rebooted: how many exits came up'));
		o.value('wan', _('the provider\'s internet went away and came back'));
		o.value('list_fail', _('a list failed to update'));
		o.value('sub_fail', _('a subscription failed to update'));
		o.value('sub_expire', _('a subscription ends in 3 days or 90% of its traffic is used'));
		o.value('update', _('a new version of Detour is out (checked once a day)'));
		o.value('dns', _('the router\'s encrypted DNS servers stopped answering (and work again)'));
		o.default = 'exit_down exit_up all_down switch boot wan list_fail sub_fail sub_expire update dns';
		o = s.option(form.ListValue, 'lang', _('Language'), _('Of the messages. Automatically: the language of LuCI.'));
		o.value('', _('automatically'));
		o.value('en', 'English');
		o.value('ru', 'Русский');
		o = s.option(form.Button, '_test', _('Test message'), _('To every channel that is on, with the applied settings: apply the changes first.'));
		o.inputtitle = _('Send');
		o.inputstyle = 'action';
		o.onclick = function() {
			return callNotifyTest().then(function(r) {
				ui.addNotification(null, E('p', {}, (r && r.queued)
					? _('The test message is on its way: it arrives within a minute.')
					: _('Notifications are off or not filled in on the router: apply the settings first.')), (r && r.queued) ? 'info' : 'warning');
			}).catch(function(e) { ui.addNotification(null, E('p', {}, e.message), 'danger'); });
		};
		s.children.forEach(function(c) { if (c.option != 'enabled') { c.depends('enabled', '1'); c.retain = true; } });

		s = m.section(form.NamedSection, 'notify', 'notify', 'Telegram',
			_('Create a bot with @BotFather, paste its token, write /start to the bot and put your chat id below.'));
		o = s.option(form.Flag, 'telegram', _('Send to Telegram'));
		o.default = '1';
		o = s.option(form.Value, 'tg_token', _('Bot token'));
		o.password = true;
		o.validate = function(section_id, v) { return (!v || /^[0-9]+:[A-Za-z0-9_-]{30,}$/.test(v)) ? true : _('Looks like 123456:ABC… from @BotFather'); };
		o.depends(tg);
		o = s.option(form.Value, 'tg_chat', _('Chat id'));
		o.datatype = 'integer';
		o.depends(tg);
		o = s.option(form.Value, 'tg_api', _('Own Bot API address'), _('Only if api.telegram.org is blocked for you and you run a Bot API proxy.'));
		o.placeholder = 'https://api.telegram.org';
		o.datatype = 'string';
		o.optional = true;
		o.validate = function(section_id, v) { return (!v || /^https?:\/\/[^\s"\\]+$/.test(v)) ? true : _('http(s) address'); };
		o.depends(tg);
		onlyOn(s);

		s = m.section(form.NamedSection, 'notify', 'notify', 'ntfy',
			_('Push notifications without an account: install the ntfy app (Android, iOS) or open ntfy.sh in a browser and subscribe to the topic below.'));
		o = s.option(form.Flag, 'ntfy', _('Send to ntfy'));
		o = s.option(form.Value, 'ntfy_topic', _('Topic'),
			_('On ntfy.sh anyone who knows the name can read the topic, so keep the long random one.'));
		// a new topic: a name nobody guesses (shown and saved only while ntfy is on)
		o.default = 'detour-' + Array.from({ length: 16 }, function() { return 'abcdefghijkmnpqrstuvwxyz23456789'.charAt(Math.floor(Math.random() * 32)); }).join('');
		o.validate = function(section_id, v) { return /^[-_A-Za-z0-9]{1,64}$/.test(v) ? true : _('Latin letters, digits, - and _, up to 64'); };
		// the generated topic must be written although it is the option's default: LuCI (older form.js) removes a
		// value equal to the default (rmempty) and also takes the default as the stored value, so nothing changed -
		// the topic was never saved, a new one on every visit, nothing sent. Written once, it is a plain value.
		o.rmempty = false;
		Object.defineProperty(o, 'forcewrite', { get: function() { return !uci.get('detour', 'notify', 'ntfy_topic'); } });
		o.depends(nf);
		o = s.option(form.Value, 'ntfy_url', _('ntfy server'), _('Your own server, if you run one.'));
		o.placeholder = 'https://ntfy.sh';
		o.optional = true;
		o.validate = function(section_id, v) { return (!v || /^https?:\/\/[^\s"\\]+$/.test(v)) ? true : _('http(s) address'); };
		o.depends(nf);
		o = s.option(form.Value, 'ntfy_token', _('Access token'), _('Only for a topic with access control: a token tk_… from the account on the server.'));
		o.password = true;
		o.optional = true;
		o.validate = function(section_id, v) { return (!v || /^[!-~]+$/.test(v) && !/["\\]/.test(v)) ? true : _('Looks like tk_…'); };
		o.depends(nf);
		onlyOn(s);

		s = m.section(form.NamedSection, 'main', 'main', _('Detour logs'),
			_('The verbose level is only for diagnosing the system. It switches itself off after 24 hours.'));
		o = s.option(form.DummyValue, '_log', _('Detour log level'));
		o.renderWidget = function() { return self.logInfo((data.status || {}).log); };

		// how often the traffic statistics go to flash (the daemon keeps them in memory meanwhile)
		o = s.option(form.ListValue, 'traffic_save', _('Save the traffic statistics every'),
			_('They are counted in memory and written to flash this often, and always when the router restarts. Less often wears the flash less; a power cut loses what was counted since the last save.'));
		[ [ '10', _('10 minutes') ], [ '30', _('30 minutes') ], [ '60', _('1 hour') ], [ '180', _('3 hours') ], [ '720', _('12 hours') ] ].forEach(function(x) { o.value(x[0], x[1]); });
		o.default = '30';
		o.write = function(sid, v) { if (v == '30') uci.unset('detour', sid, 'traffic_save'); else uci.set('detour', sid, 'traffic_save', v); };

		// detour.css: the last field of a card must not touch its bottom (Argon gives the node no padding)
		return m.render().then(function(node) {
			node.insertBefore(E('link', { 'rel': 'stylesheet', 'href': L.resource('detour/detour.css') + '?v=' + encodeURIComponent(L.env.resource_version || '') }), node.firstChild);
			// the backup last: saving and restoring work at once with their own buttons, not with the page's Apply
			node.appendChild(backupui.renderSave());
			node.appendChild(backupui.renderRestore());
			// the card of a channel goes away whole while notifications are off (LuCI hides only its rows, the title
			// and the description would stay): it follows the row of the channel's switch
			const flags = [ 'telegram', 'ntfy' ].map(function(o) { return node.querySelector('[data-field="cbid.detour.notify.' + o + '"]'); }).filter(Boolean);
			const cardsUpd = function() {
				flags.forEach(function(r) { const card = r.closest('.cbi-section'); if (card) card.style.display = r.classList.contains('hidden') ? 'none' : ''; });
			};
			new MutationObserver(cardsUpd).observe(node, { subtree: true, attributes: true, attributeFilter: [ 'class' ] });
			cardsUpd();
			self.groups(node, [
				[ 'cbid.detour.main.probe_period', _('Routing') ],
				[ 'cbid.detour.notify.enabled', _('Notifications') ],
				[ 'cbid.detour.main._log', _('Maintenance') ]
			]);
			return node;
		});
	}
});

'use strict';
'require baseclass';

// Text from the router (names of exits and servers come from subscriptions and links) never becomes HTML:
// LuCI's E() puts a string child in with innerHTML, here it always goes in as a text node.
const E = function(tag, attr, data) {
	if (!(attr instanceof Object) || Array.isArray(attr)) { data = attr; attr = {}; }
	return L.dom.create(tag, attr, (typeof data == 'string' || typeof data == 'number') ? [ data ] : data);
};

// Shared by the Detour pages: the daemon's events and configuration errors (English, they also go to the
// log) shown translated with the names people gave to exits and policies; readable names of big lists from
// their sources; a few ready-made categories to add a list in one click.

// names of categories as people know them (v2fly domain-list-community, runetfreedom)
const CAT = {
	'ru-blocked': _('Blocked in Russia'), 'ru-blocked-all': _('Blocked in Russia (all)'), 'ru-blocked-community': _('Blocked in Russia (community)'),
	're-filter': 'Re:filter', 'google': 'Google', 'youtube': 'YouTube', 'meta': _('Meta (Facebook, Instagram, WhatsApp)'),
	'facebook': 'Facebook', 'instagram': 'Instagram', 'whatsapp': 'WhatsApp', 'telegram': 'Telegram', 'twitter': 'Twitter (X)',
	'discord': 'Discord', 'openai': _('OpenAI (ChatGPT)'), 'anthropic': _('Anthropic (Claude)'), 'google-gemini': 'Google Gemini',
	'jetbrains': 'JetBrains', 'jetbrains-ai': 'JetBrains AI', 'cloudflare': 'Cloudflare', 'cloudfront': 'Amazon CloudFront',
	'netflix': 'Netflix', 'spotify': 'Spotify', 'tiktok': 'TikTok', 'twitch': 'Twitch', 'linkedin': 'LinkedIn', 'github': 'GitHub',
	'microsoft': 'Microsoft', 'apple': 'Apple', 'amazon': 'Amazon', 'steam': 'Steam', 'notion': 'Notion', 'figma': 'Figma',
	'medium': 'Medium', 'reddit': 'Reddit', 'pinterest': 'Pinterest', 'soundcloud': 'SoundCloud', 'canva': 'Canva'
};
function catName(k) { return CAT[k] || (k.charAt(0).toUpperCase() + k.slice(1)); }

const RF = 'https://cdn.jsdelivr.net/gh/runetfreedom/russia-blocked-geoip@release/text/';
const RFGS = 'https://cdn.jsdelivr.net/gh/runetfreedom/russia-blocked-geosite@release/';

// ready-made lists: [ id, title, url, kind ]
const PRESETS = [
	[ 'rugs', _('Everything blocked in Russia - domains'), RFGS + 'ru-blocked.txt', 'domain' ],
	[ 'ruip', _('Everything blocked in Russia - addresses'), RF + 'ru-blocked.txt', 'cidr' ],
	[ 'yt', 'YouTube', 'v2fly:youtube', 'domain' ],
	[ 'tg', _('Telegram (domains and addresses)'), 'v2fly:telegram', 'domain' ],
	[ 'tgip', _('Telegram - addresses'), RF + 'telegram.txt', 'cidr' ],
	[ 'meta', _('Meta (Facebook, Instagram, WhatsApp)'), 'v2fly:meta', 'domain' ],
	[ 'x', 'Twitter (X)', 'v2fly:twitter', 'domain' ],
	[ 'dc', 'Discord', 'v2fly:discord', 'domain' ],
	[ 'ai', _('OpenAI (ChatGPT)'), 'v2fly:openai', 'domain' ],
	[ 'cl', _('Anthropic (Claude)'), 'v2fly:anthropic', 'domain' ],
	[ 'gem', 'Google Gemini', 'v2fly:google-gemini', 'domain' ],
	[ 'goo', _('Google - domains'), 'v2fly:google', 'domain' ],
	[ 'gooip', _('Google - addresses'), RF + 'google.txt', 'cidr' ],
	[ 'nf', 'Netflix', 'v2fly:netflix', 'domain' ],
	[ 'sp', 'Spotify', 'v2fly:spotify', 'domain' ],
	[ 'tt', 'TikTok', 'v2fly:tiktok', 'domain' ],
	[ 'tw', 'Twitch', 'v2fly:twitch', 'domain' ],
	[ 'cf', _('Cloudflare - addresses (much of the internet)'), RF + 'cloudflare.txt', 'cidr' ]
];

return baseclass.extend({
	PRESETS: PRESETS,
	catName: catName,
	RF: RF,
	RFGS: RFGS,

	// the blocking policy (action block): its name, made (first in order, label "Block") when there is none yet.
	// uci must be loaded; the caller saves and applies.
	blockPolicy: function(uci, make) {
		// (not the ad blocking policy: its own page keeps it, hidden everywhere else)
		const have = uci.sections('detour', 'policy').filter(function(p) { return p.action == 'block' && p.ads != '1'; })[0];
		if (have || !make) return have ? have['.name'] : null;
		let n = 'block';
		for (let i = 2; uci.get('detour', n); i++) n = 'block' + i;
		const used = {};
		uci.sections('detour', 'policy').forEach(function(s) { used[+s.id] = true; });
		let id = 1; while (used[id] && id <= 250) id++;
		if (id > 250) throw new Error(_('No free policy id: 250 policies is the limit'));
		const first = uci.sections('detour', 'policy')[0];
		uci.add('detour', 'policy', n);
		uci.set('detour', n, 'id', String(id));
		uci.set('detour', n, 'action', 'block');
		uci.set('detour', n, 'label', _('Block'));
		if (first) uci.move('detour', n, first['.name']);
		return n;
	},

	// the "Directly" policy (action direct: never through a tunnel): its name, made (first in order, so it acts
	// before every other policy, label "Directly") when there is none yet. The caller saves and applies.
	directPolicy: function(uci, make) {
		const have = uci.sections('detour', 'policy').filter(function(p) { return p.action == 'direct'; })[0];
		if (have || !make) return have ? have['.name'] : null;
		let n = 'direct';
		for (let i = 2; uci.get('detour', n); i++) n = 'direct' + i;
		const used = {};
		uci.sections('detour', 'policy').forEach(function(s) { used[+s.id] = true; });
		let id = 1; while (used[id] && id <= 250) id++;
		if (id > 250) throw new Error(_('No free policy id: 250 policies is the limit'));
		const first = uci.sections('detour', 'policy')[0];
		uci.add('detour', 'policy', n);
		uci.set('detour', n, 'id', String(id));
		uci.set('detour', n, 'action', 'direct');
		uci.set('detour', n, 'label', _('Directly'));
		if (first) uci.move('detour', n, first['.name']);
		return n;
	},

	// the kind of a policy section: 'block', 'direct' or 'vpn' (through exits)
	// a site or an address goes to one policy: taken out of the others first, or the one above would keep it
	// (only the same entry: a parent domain or a wider network in a policy above still wins)
	moveTo: function(uci, sec, key, val) {
		const as = function(v) { return v == null ? [] : (Array.isArray(v) ? v : String(v).split(/\s+/).filter(function(x) { return x; })); };
		uci.sections('detour', 'policy').forEach(function(p) {
			if (p['.name'] == sec) return;
			const cur = as(p[key]);
			if (cur.indexOf(val) < 0) return;
			const rest = cur.filter(function(x) { return x != val; });
			if (rest.length) uci.set('detour', p['.name'], key, rest); else uci.unset('detour', p['.name'], key);
		});
		const cur = as(uci.get('detour', sec, key));
		if (cur.indexOf(val) < 0) uci.set('detour', sec, key, cur.concat([ val ]));
	},
	// the ad blocking policy (the "Ads" page): a "Block" policy of its own, not shown with the others
	isAds: function(p) { return !!p && p.ads == '1'; },
	policyKind: function(p) { return (p && (p.action == 'block' || p.action == 'direct')) ? p.action : 'vpn'; },

	// a list's name for people: its own label, else what its first source is
	listTitle: function(s) {
		if (s.label) return s.label;
		const u = (Array.isArray(s.url) ? s.url : (s.url ? [ s.url ] : []))[0] || '';
		let m;
		if ((m = u.match(/^v2fly:(.+)$/))) return _('%s - domains').format(catName(m[1]));
		if ((m = u.match(/russia-blocked-geosite[^/]*\/(.+)\.txt$/))) return _('%s - domains').format(catName(m[1]));
		if ((m = u.match(/russia-blocked-geoip[^/]*\/text\/(.+)\.txt$/))) return _('%s - addresses').format(catName(m[1]));
		if (/iplist\.opencck\.org/.test(u)) return _('Blocked addresses (opencck)');
		if ((m = u.match(/^https?:\/\/([^/]+)/))) return m[1];
		if (s.file) return s.file.replace(/^.*\//, '');
		return s['.name'];
	},

	// where a source comes from, short
	sourceText: function(u) {
		let m;
		if ((m = u.match(/^v2fly:(.+)$/))) return _('v2fly category «%s»').format(m[1]);
		if (/runetfreedom\/russia-blocked-geosite/.test(u)) return _('runetfreedom, domains: %s').format(u.replace(/^.*\//, ''));
		if (/runetfreedom\/russia-blocked-geoip/.test(u)) return _('runetfreedom, addresses: %s').format(u.replace(/^.*\//, ''));
		if ((m = u.match(/^https?:\/\/([^/?]+)/))) return m[1];
		return u;
	},

	// labels: { name: label } of exits and policies; returns the text with names replaced and translated
	event: function(line, labels) {
		const L = function(n) { return labels[n] ? '«' + labels[n] + '»' : n; };
		let m;
		if ((m = line.match(/^exit (\S+) (up|down)$/))) return (m[2] == 'up' ? _('Exit %s works') : _('Exit %s stopped answering')).format(L(m[1]));
		if ((m = line.match(/^exit (\S+): (\S+) up, route restored$/))) return _('Exit %s: tunnel up').format(L(m[1]));
		if ((m = line.match(/^exit (\S+): (\S+) down$/))) return _('Exit %s: tunnel down').format(L(m[1]));
		if ((m = line.match(/^policy (\S+): (\S+) -> (\S+?)( \(pinned .*\))?$/)))
			return (m[2] == '-' ? _('Policy %s goes through %s') : _('Policy %s switched from %s to %s')).format(L(m[1]), ...(m[2] == '-' ? [ L(m[3]) ] : [ L(m[2]), L(m[3]) ])) + (m[4] ? ' ' + _('(chosen by hand)') : '');
		if ((m = line.match(/^policy (\S+): pinned to (\S+)$/))) return _('Policy %s: exit %s chosen by hand').format(L(m[1]), L(m[2]));
		if ((m = line.match(/^policy (\S+): unpinned$/))) return _('Policy %s: the exit is chosen automatically again').format(L(m[1]));
		if ((m = line.match(/^policy (\S+): switch failed: (.*)$/))) return _('Policy %s: switching failed (%s)').format(L(m[1]), m[2]);
		if ((m = line.match(/^policy (\S+): no working exit - goes directly$/))) return _('Policy %s: no exit works - its traffic goes directly (as chosen)').format(L(m[1]));
		if ((m = line.match(/^policy (\S+): an exit works again - through it$/))) return _('Policy %s: an exit works again - the traffic goes through it').format(L(m[1]));
		if ((m = line.match(/^router DNS: (\S+)$/))) return { 'tunnel': _('Router DNS goes through the tunnel again'), 'fallback': _('Router DNS: the policy\'s exits are down - encrypted DNS directly') }[m[1]] || line;
		if ((m = line.match(/^(start|reload|import): (\d+) exits, (\d+) policies$/)))
			return ({ 'start': _('Detour started'), 'reload': _('Settings applied'), 'import': _('Settings imported') }[m[1]]) + ': ' +
				N_(+m[2], '%d exit', '%d exits').format(+m[2]) + ', ' + N_(+m[3], '%d policy', '%d policies').format(+m[3]);
		if ((m = line.match(/^new under a policy: .* - their (direct )?flows reset \((\d+)\)$/))) return _('New addresses, devices or ports under a policy: their open direct connections were reset');
		if ((m = line.match(/^moved off policy (\S+): .* - their flows reset \((\d+)\)$/))) return _('Addresses, devices or ports left policy %s: their open connections through it were reset').format(L(m[1]));
		if ((m = line.match(/^policy (\S+) lost what it covered: its flows reset \((\d+)\)$/))) return _('Policy %s was removed or switched off: its open connections were reset').format(L(m[1]));
		if ((m = line.match(/^a list left policy (\S+): its flows reset \((\d+)\)$/))) return _('A list left policy %s: its open connections were reset').format(L(m[1]));
		if ((m = line.match(/^domains new in a policy: (\d+), (\d+) addresses, their direct flows reset \((\d+)\)$/)))
			return _('Sites added to a policy: their addresses are known at once, open direct connections to them were reset');
		if ((m = line.match(/^ad blocking: paused for (\d+) min$/))) return _('Ad blocking paused for %d min').format(+m[1]);
		if (line == 'ad blocking: the pause is over') return _('Ad blocking: the pause is over, ads are blocked again');
		if ((m = line.match(/^lists changed: direct connections of the home networks reset/))) return _('The lists changed: open direct connections were reset, they go by the new lists');
		if ((m = line.match(/^WARP (\S+) moved to (\S+) \(colo (\S+), was (\S+)\)$/))) return _('WARP %s moved to point %s (was %s)').format(L(m[1]), m[3], m[4]);
		if ((m = line.match(/^WARP (\S+): pool scan, (\d+) tried, (\d+) added, (\d+) dropped, (\d+) in the pool$/)))
			return _('WARP %s: the address pool was checked - %d tried, %d added, %d removed, %d in the pool').format(L(m[1]), +m[2], +m[3], +m[4], +m[5]);
		if ((m = line.match(/^WARP (\S+): no address in the pool passes the filters$/))) return _('WARP %s: no address passes the filters of points and countries').format(L(m[1]));
		if ((m = line.match(/^WARP (\S+): no endpoint outside the filters answered \((.*)\)$/)))
			return _('WARP %s: no address with a suitable point answered - the working one stays (%s)').format(L(m[1]), m[2]);
		if ((m = line.match(/^WARP (\S+): no address answered - WARP seems unreachable, the pool is kept$/))) return _('WARP %s: no address answered - WARP seems unreachable, the pool is kept').format(L(m[1]));
		if ((m = line.match(/^WARP (\S+): no endpoint answered through the tunnel$/))) return _('WARP %s: no address answered through the tunnel').format(L(m[1]));
		if ((m = line.match(/^WARP (\S+): (.*)$/))) return _('WARP %s: %s').format(L(m[1]), m[2]);
		if ((m = line.match(/^LuCI: (\S+) -> (ok|error)$/))) {
			const act = { 'lists-update': _('update lists'), 'sub-update': _('update a subscription'), 'engine-add': _('add an exit from a link'),
				'warp-register': _('register WARP'), 'warp-unregister': _('remove WARP'), 'import': _('import settings'),
				'exit-remove': _('remove an exit'), 'exit-pick': _('choose a server of a subscription'), 'exit-config-set': _('edit an exit'),
				'exit-set-link': _('another server for an exit'), 'logs-archive': _('collect the logs') }[m[1]] || m[1];
			return _('Action «%s» from the panel: %s').format(act, m[2] == 'ok' ? _('done') : _('failed'));
		}
		if ((m = line.match(/^config: (.*)$/))) return _('Configuration: %s').format(this.configError(m[1], labels));
		if ((m = line.match(/^2FA guard(?: error)?: (.*)$/))) return _('Two-factor login protection: %s').format(m[1]);
		if ((m = line.match(/^verbose log on for (\d+) h$/))) return _('Verbose log switched on for %d h').format(+m[1]);
		if (line == 'verbose log off') return _('Verbose log switched off');
		if ((m = line.match(/^verbose log: .*back to the normal level$/))) return _('Verbose log: its time is over, the normal level again');
		return line;
	},

	configError: function(t, labels) {
		const L = function(n) { return labels[n] ? '«' + labels[n] + '»' : n; };
		let m;
		if ((m = t.match(/^policy (\S+): no valid exit$/))) return _('policy %s has no exit - its traffic is blocked').format(L(m[1]));
		if ((m = t.match(/^policy (\S+): unknown exit "(.*)"$/))) return _('policy %s refers to a missing exit %s').format(L(m[1]), m[2]);
		if ((m = t.match(/^policy (\S+): bad port "(.*)"$/))) return _('policy %s: wrong port «%s»').format(L(m[1]), m[2]);
		if ((m = t.match(/^policy (\S+): bad domain "(.*)"$/))) return _('policy %s: wrong domain «%s»').format(L(m[1]), m[2]);
		if ((m = t.match(/^policy (\S+): bad device MAC "(.*)"$/))) return _('policy %s: wrong device address «%s»').format(L(m[1]), m[2]);
		if ((m = t.match(/^policy (\S+): network "(.*)" has no device now/))) return _('policy %s: the network «%s» is missing or down - its devices are not under the policy now').format(L(m[1]), m[2]);
		if ((m = t.match(/^policy (\S+): bad network "(.*)"$/))) return _('policy %s: wrong network name «%s»').format(L(m[1]), m[2]);
		if ((m = t.match(/^main: fwmark bits (0x[0-9a-f]+) are also used by (pbr|mwan3)/))) return _('the packet mark bits %s are also used by %s - set other bits in Settings → Packet mark bits').format(m[1], m[2]);
		if ((m = t.match(/^main: bad fw_mask "(.*)"/))) return _('wrong packet mark bits «%s» - the default ones are used').format(m[1]);
		if (/^router DNS through the tunnel: dnsproxy is not installed - the names of the VPN servers are not looked up/.test(t)) return _('DNS through the tunnel: the dnsproxy package is not installed, and plain DNS is off - the names of the VPN servers are not looked up');
		if (/^router DNS through the tunnel: dnsproxy is not installed/.test(t)) return _('DNS through the tunnel: the dnsproxy package is not installed - if the exits fail, the provider\'s DNS is used unencrypted');
		if (/^encrypted router DNS: dnsproxy is not installed - no name is looked up/.test(t)) return _('encrypted DNS: the dnsproxy package is not installed, and plain DNS is off - the router looks up no names');
		if (/^encrypted router DNS: dnsproxy is not installed/.test(t)) return _('encrypted DNS: the dnsproxy package is not installed - the provider\'s DNS is used unencrypted');
		// the rules not in force (fw.uc settle)
		if (t == 'fail-closed: the devices have no internet until the rules load') return _('protection against faults: the devices have no internet until Detour\'s rules load');
		if ((m = t.match(/^fail-closed did not load: (.*)$/))) return _('protection against faults did not load either: %s').format(m[1]);
		if ((m = t.match(/^the configuration does not load: (.*)$/))) return _('the configuration does not load: %s').format(m[1]);
		if (t == 'the last working rules are loaded instead - fix the configuration') return _('the last working rules are loaded instead - fix the configuration');
		if ((m = t.match(/^the last working rules did not load either: (.*)$/))) return _('the last working rules did not load either: %s').format(m[1]);
		return t;
	}
});

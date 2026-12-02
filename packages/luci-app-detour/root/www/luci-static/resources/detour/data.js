'use strict';
'require baseclass';

// A page's data by name, never by position. load() of a view:
//     'require detour.data as pdata';  ...  return pdata.all({ status: L.resolveDefault(callStatus(), {}), cfg: uci.load('detour') });
// render(data) then reads data.status, data.cfg. The parts are fetched at once (Promise.all); a part added or
// removed leaves the others where they are - with an array (data[1], data[2]) every part after a removed one
// silently became the next one's data. A name that is not among the parts throws at once, so a part removed
// while still in use is an error on the page, not a quiet wrong value hidden behind "|| {}".
// tools/check-ui.sh refuses data[<digit>] and Promise.all in the views: parallel parts go through here.

// An upgrade of Detour alone: LuCI asks its scripts as <file>?v=<the version of LuCI itself>, unchanged, so the
// browser could keep the old ones (a new page with an old shared module: "msg.isAds is not a function").
// detour/rev.json (made by the build, tools/luci-rev.sh) is read past the cache; a version this browser has not
// seen: every file of the pages fetched anew under the address LuCI asks for (that replaces the cached copy), the
// page loaded again - once per version and browser. Any failure: the page as it is.
const REV_KEY = 'detour.rev';
let checked = null;
function fresh() {
	if (checked) return checked;
	return checked = fetch(L.resource('detour/rev.json') + '?t=' + Date.now(), { cache: 'no-store', credentials: 'same-origin' })
		.then(function(r) { return r.ok ? r.json() : null; })
		.then(function(j) {
			if (!j || !j.rev || !Array.isArray(j.files)) return;
			let seen = null;
			try { seen = window.localStorage.getItem(REV_KEY); } catch (e) { return; }
			if (seen == j.rev) return;
			try { window.localStorage.setItem(REV_KEY, j.rev); } catch (e) { return; }
			const rv = L.env.resource_version;
			return Promise.all(j.files.map(function(f) {
				// the very addresses the pages use: L.require (scripts), css() of the views (the style sheet)
				const url = /\.css$/.test(f) ? L.resource(f) + '?v=' + encodeURIComponent(rv || '')
					: L.env.base_url + '/' + f + (rv ? '?v=' + rv : '');
				return fetch(url, { cache: 'reload', credentials: 'same-origin' }).catch(function() { });
			})).then(function() {
				location.reload();
				return new Promise(function() { });   // the page is being loaded again: nothing drawn meanwhile
			});
		})
		.catch(function() { });
}

return baseclass.extend({
	all: function(parts) {
		const names = Object.keys(parts);
		return fresh().then(function() { return Promise.all(names.map(function(k) { return parts[k]; })).then(function(values) {
			const out = {};
			names.forEach(function(k, i) { out[k] = values[i]; });
			return new Proxy(out, {
				get: function(t, k) {
					// "then": a promise asks it of what it resolves with; symbols and JSON: the runtime's own
					if (typeof k != 'string' || k in t || k == 'then' || k == 'toJSON') return t[k];
					throw new Error('page data: no part "%s" (loaded: %s)'.format(k, names.join(', ')));
				}
			});
		}); });
	}
});

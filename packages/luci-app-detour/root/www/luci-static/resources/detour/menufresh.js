'use strict';
'require baseclass';
'require ui';
'require request';

// LuCI keeps the menu in the browser tab's session store (ui.menu): after an update of Detour that changes its tabs
// (Components moved into Settings) the tab bar kept the old ones until a new login - Ctrl+F5 does not clear it. Every
// Detour page compares Detour's tabs there with the router's menu and, when they differ, drops the stored one and
// reloads once (not again within a minute, so a menu that keeps differing cannot loop).

function tabs(m) {
	const d = m && m.children && m.children.admin && m.children.admin.children && m.children.admin.children.services
		&& m.children.admin.children.services.children && m.children.admin.children.services.children.detour;
	const c = (d && d.children) || {};
	return Object.keys(c).filter(function(k) { return c[k].title; }).sort().map(function(k) { return k + '=' + c[k].title; }).join(',');
}

const KEY = 'detour-menu-reload';
Promise.resolve(ui.menu.load()).then(function(cached) {
	return request.get(L.url('admin/menu')).then(function(res) { return [ cached, res.json() ]; });
}).then(function(r) {
	const now = tabs(r[1]);
	if (!now || tabs(r[0]) == now) return;
	const last = +(window.sessionStorage.getItem(KEY) || 0);
	if (Date.now() - last < 60000) return;
	window.sessionStorage.setItem(KEY, String(Date.now()));
	ui.menu.flushCache();
	window.location.reload();
}).catch(function() { });

return baseclass.extend({});

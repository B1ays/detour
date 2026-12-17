'use strict';
'require baseclass';
'require rpc';
'require ui';

// «Apply» of Detour's pages without LuCI's wait. LuCI applies with a rollback: it waits luci.apply.holdoff (4 s)
// before it confirms the router still answers, shows «applied» for luci.apply.display (1.5 s), then loads the page
// again - 6-7 s for one checkbox. The rollback is there for the network: a change that cuts the way to the router
// is undone. Detour's settings cannot cut it (the kill-switch and fail-closed leave the router reachable), so when
// only /etc/config/detour has changes they are applied at once (uci apply without a rollback: committed, procd's
// reload trigger reloads Detour) and the page is loaded again. Changes of other configs too (network, firewall):
// LuCI's own apply with its rollback, as before (checked unless the caller says false: LuCI's «apply unchecked»); so is
// any failure of the quick one.
// opts.reload false: the page is not loaded again after the quick apply - for a caller that goes on after it (the
// update of a new subscription, a WARP protocol change) and draws its page itself; the reload would cut that short.

const callChanges = rpc.declare({ object: 'uci', method: 'changes', expect: { changes: {} } });
const callApply = rpc.declare({ object: 'uci', method: 'apply', params: [ 'rollback' ], reject: true });

return baseclass.extend({
	apply: function(checked, opts) {
		checked = (checked !== false);
		const reload = !(opts && opts.reload === false);
		return L.resolveDefault(callChanges(), null).then(function(ch) {
			const cfgs = Object.keys(ch || {});
			if (ch == null || cfgs.some(function(c) { return c != 'detour'; })) return ui.changes.apply(checked);
			if (!cfgs.length) {
				ui.changes.displayStatus('notice', E('p', _('There are no changes to apply')));
				window.setTimeout(function() { ui.changes.displayStatus(false); }, 1500);
				return true;   // nothing to wait for: the caller goes on (true: done here, no LuCI apply running)
			}
			ui.changes.displayStatus('notice spinning', E('p', _('Starting configuration apply…')));
			return callApply(false).then(function() {
				document.dispatchEvent(new CustomEvent('uci-applied'));
				ui.changes.setIndicator(0);
				ui.changes.displayStatus('notice', E('p', _('Configuration changes applied.')));
				// the page as LuCI leaves it after an apply: loaded again (the screen in the address stays)
				if (reload) window.setTimeout(function() { location.reload(); }, 400);
				else window.setTimeout(function() { ui.changes.displayStatus(false); }, 1500);
				return true;
			}, function() { return ui.changes.apply(checked); });
		});
	}
});

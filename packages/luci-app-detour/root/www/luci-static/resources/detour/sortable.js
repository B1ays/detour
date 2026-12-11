'use strict';
'require baseclass';

// Reordering a list by dragging, like LuCI's own sortable tables (form.TableSection.sortable: a ☰ handle, the row
// under the pointer lit above or below) but for any cards: LuCI's code works only on the <tr> rows of a section
// table and moves UCI sections itself. One code path for a mouse, a pen and a finger (Pointer Events), the page
// scrolls when the pointer nears its top or bottom edge; the handle is a button: ↑ / ↓ on it move the item with the
// keyboard. Where the item goes is the caller's: onMove(key, otherKey, after) - put key before (after: after)
// otherKey, and draw the list again.
//   items: the children with data-sort-key; handle: handle(key, label) in each of them.

const EDGE = 48;	// px from the window's edge where the page scrolls while dragging

function rows(box) { return Array.prototype.slice.call(box.querySelectorAll('[data-sort-key]')); }
function clear(box) {
	rows(box).forEach(function(r) { r.classList.remove('drag-over-above', 'drag-over-below', 'dragging'); });
}

return baseclass.extend({
	// the ☰ button of an item; label: what the item is (for a screen reader)
	handle: function(label) {
		return E('button', { 'type': 'button', 'class': 'btn detour-drag', 'title': _('Drag to reorder'),
			'aria-label': _('Drag to reorder') + (label ? ': ' + label : '') }, '☰');
	},

	attach: function(box, onMove) {
		box.classList.add('detour-sortable');
		let drag = null;
		const target = function(y) {
			let best = null;
			rows(box).forEach(function(r) {
				if (r === drag.row) return;
				const b = r.getBoundingClientRect();
				if (y >= b.top - 4 && y <= b.bottom + 4) best = { row: r, after: y > b.top + b.height / 2 };
			});
			// above the first or below the last item
			if (!best) {
				const all = rows(box).filter(function(r) { return r !== drag.row; });
				if (all.length && y < all[0].getBoundingClientRect().top) best = { row: all[0], after: false };
				else if (all.length && y > all[all.length - 1].getBoundingClientRect().bottom) best = { row: all[all.length - 1], after: true };
			}
			return best;
		};
		const scroll = function() {
			if (!drag) return;
			const y = drag.y, h = window.innerHeight;
			if (y < EDGE) window.scrollBy(0, -Math.ceil((EDGE - y) / 4));
			else if (y > h - EDGE) window.scrollBy(0, Math.ceil((y - h + EDGE) / 4));
			drag.raf = window.requestAnimationFrame(scroll);
		};
		const end = function(ev, drop) {
			if (!drag) return;
			window.cancelAnimationFrame(drag.raf);
			const d = drag, t = drop ? target(ev.clientY) : null;
			drag = null;
			clear(box);
			try { d.btn.releasePointerCapture(ev.pointerId); } catch (e) {}
			if (t && d.moved) onMove(d.row.getAttribute('data-sort-key'), t.row.getAttribute('data-sort-key'), t.after);
		};
		box.addEventListener('pointerdown', function(ev) {
			const btn = ev.target.closest && ev.target.closest('.detour-drag');
			if (!btn || !box.contains(btn) || ev.button > 0) return;
			const row = btn.closest('[data-sort-key]');
			if (!row) return;
			ev.preventDefault();
			btn.setPointerCapture(ev.pointerId);
			drag = { row: row, btn: btn, y: ev.clientY, y0: ev.clientY, moved: false };
			drag.raf = window.requestAnimationFrame(scroll);
		});
		box.addEventListener('pointermove', function(ev) {
			if (!drag) return;
			drag.y = ev.clientY;
			if (!drag.moved && Math.abs(ev.clientY - drag.y0) < 4) return;
			drag.moved = true;
			clear(box);
			drag.row.classList.add('dragging');
			const t = target(ev.clientY);
			if (t) t.row.classList.add(t.after ? 'drag-over-below' : 'drag-over-above');
		});
		box.addEventListener('pointerup', function(ev) { end(ev, true); });
		box.addEventListener('pointercancel', function(ev) { end(ev, false); });
		// the keyboard: ↑ / ↓ on the handle, the focus stays on the moved item's handle
		box.addEventListener('keydown', function(ev) {
			const btn = ev.target.closest && ev.target.closest('.detour-drag');
			if (!btn || (ev.key != 'ArrowUp' && ev.key != 'ArrowDown')) return;
			const row = btn.closest('[data-sort-key]'), all = rows(box), i = all.indexOf(row);
			const j = ev.key == 'ArrowUp' ? i - 1 : i + 1;
			if (i < 0 || j < 0 || j >= all.length) return;
			ev.preventDefault();
			const key = row.getAttribute('data-sort-key');
			onMove(key, all[j].getAttribute('data-sort-key'), j > i);
			const again = box.querySelector('[data-sort-key="' + key + '"] .detour-drag');
			if (again) again.focus();
		});
	}
});

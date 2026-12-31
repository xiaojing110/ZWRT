// SPDX-License-Identifier: GPL-2.0-only
// Run with node tests/floorplan_drag_test.js from luci-app-zmesh.
'use strict';
const assert = require('assert');
const { getEventListeners } = require('events');
const fs = require('fs');
const path = require('path');

class El extends EventTarget {
	constructor() {
		super();
		this.attrs = {};
		this.children = [];
		this.style = {};
		this.classList = { add() {}, remove() {}, toggle() {} };
	}
	setAttribute(k, v) { this.attrs[k] = v; }
	setAttributeNS(ns, k, v) { this.setAttribute(k, v); }
	getAttribute(k) { return this.attrs[k]; }
	appendChild(el) { el.parentNode = this; this.children.push(el); }
	removeChild(el) { this.children.splice(this.children.indexOf(el), 1); }
	createSVGPoint() { return {}; }
	getScreenCTM() { return null; }
	querySelectorAll(selector) {
		return this.children.flatMap(el => {
			const hit = (el.attrs.class || '').split(' ').includes(selector.slice(1));
			return (hit ? [el] : []).concat(el.querySelectorAll(selector));
		});
	}
	fire(type, args) { this.dispatchEvent(Object.assign(new Event(type), args)); }
}

const env = {
	window: Object.assign(new El(), {
		setTimeout(fn) { this.press = () => { this.press = null; fn(); }; return 1; },
		clearTimeout() { this.press = null; },
		luciOUI: { resolve() {} }
	}),
	document: { createElementNS: () => new El(), createTextNode: () => new El() },
	baseclass: { extend: o => o }, _: s => s, L: { resource: s => s },
	rpc: { declare: () => () => Promise.resolve({}) }
};
function load(file) {
	const src = fs.readFileSync(path.join(__dirname, '../htdocs/luci-static/resources/zmesh', file), 'utf8');
	return new Function(...Object.keys(env), src)(...Object.values(env));
}
const fp = env.floorplan = load('floorplan.js');
const api = load('api.js');
const win = env.window, moves = [], writes = [], menus = [];
fp.setPersistHandler(patch => writes.push(patch));
const plan = fp.getActivePlan();
const svg = api.renderMeshTopologySvg([{ node_id: 'root', role: 'controller' }], null, {
	layout: 'floorplan', plan,
	onRoomMoved(id, dx, dy) {
		moves.push([dx, dy]);
		assert(fp.translateEditableRoom(plan.id, id, dx, dy).ok);
	},
	onRoomAction: id => menus.push(id)
});
const hit = svg.querySelectorAll('.zmesh-fp-roomhit')[0];
const start = [hit.attrs.x, hit.attrs.y];
const a = { pointerId: 0, pointerType: 'touch', isPrimary: true, clientX: 10, clientY: 10 };
const b = { ...a, clientX: 70 };
const other = { ...a, pointerId: 8, isPrimary: false, clientY: 280 };
const mouse = { ...a, pointerId: 2, pointerType: 'mouse' };
const down = (pt = a) => hit.fire('pointerdown', pt);
const move = (pt = b) => win.fire('pointermove', pt);
const up = (pt = b) => win.fire('pointerup', pt);
function clean() {
	assert(!api.isTopoDragging() && !win.press);
	assert.deepStrictEqual([hit.attrs.x, hit.attrs.y], start);
	assert.strictEqual(svg.querySelectorAll('.zmesh-fp-room-drag-ghost').length, 0);
	for (const type of ['pointerdown', 'pointermove', 'pointerup', 'pointercancel'])
		assert.strictEqual(getEventListeners(win, type).length, 0, type);
}

(async () => {
	down(); up(a); clean();
	down(); move(); assert(api.isTopoDragging());
	win.fire('pointercancel', b); clean();
	assert.strictEqual(moves.length, 0, 'pointercancel saved the room');
	down(); win.fire('pointerdown', other); clean();
	down(); move(); win.fire('pointerdown', other); clean();
	down(other); move(other); up(other); up(); clean();
	down(mouse); move({ ...mouse, clientX: 80 }); win.fire('pointercancel', mouse); clean();
	await new Promise(resolve => setImmediate(resolve));
	assert.deepStrictEqual([moves.length, writes.length, menus.length], [0, 0, 0]);
	down(); win.press(); up(); clean();
	assert.strictEqual(menus.length, 1);
	down(); move(other); assert(!api.isTopoDragging());
	move(); up(other); win.fire('pointercancel', other); assert(api.isTopoDragging());
	up(); clean();
	await new Promise(resolve => setImmediate(resolve));
	down(mouse); move({ ...mouse, clientX: 70 }); up(other);
	assert(api.isTopoDragging());
	up(mouse); clean();
	await new Promise(resolve => setImmediate(resolve));
	assert.deepStrictEqual(moves, [[60, 0], [60, 0]]);
	assert.strictEqual(writes.length, 2);
	console.log('PASS floor plan room drag, cancellation, multi-touch and persistence');
})().catch(err => { console.error(err); process.exit(1); });

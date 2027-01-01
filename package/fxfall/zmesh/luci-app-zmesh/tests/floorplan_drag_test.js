// SPDX-License-Identifier: GPL-2.0-only
// Run with node tests/floorplan_drag_test.js from luci-app-zmesh.
'use strict';
const assert = require('assert');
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
// These checks use unprojected screen deltas. Pin this fixture to the plan view.
const view3D = fp.getView3D;
assert.strictEqual(view3D(), true);
fp.getView3D = () => false;
const svg = api.renderMeshTopologySvg([{ node_id: 'root', role: 'controller' }], null, {
	layout: 'floorplan', plan,
	onRoomMoved(id, dx, dy) {
		moves.push([dx, dy]);
		assert(fp.translateEditableRoom(plan.id, id, dx, dy).ok);
	},
	onRoomAction: id => menus.push(id)
});
fp.getView3D = view3D;
assert.strictEqual(svg._zmeshIsoMatrix, null);
const hit = svg.querySelectorAll('.zmesh-fp-roomhit')[0];
const start = [hit.attrs.x, hit.attrs.y];
const a = { identifier: 0, clientX: 10, clientY: 10 };
const b = { ...a, clientX: 70 };
const other = { ...a, identifier: 8, clientY: 280 };
const down = () => hit.fire('touchstart', { touches: [a] });
const move = () => win.fire('touchmove', { touches: [b] });
const end = (type = 'touchend', last = b) => win.fire(type, { touches: [], changedTouches: [last] });
const mouse = (type, pt) => (type === 'pointerdown' ? hit : win).fire(type, { ...pt, pointerId: pt.identifier });
function clean() {
	assert(!api.isTopoDragging() && !win.press);
	assert.deepStrictEqual([hit.attrs.x, hit.attrs.y], start);
	assert.strictEqual(svg.querySelectorAll('.zmesh-fp-room-drag-ghost').length, 0);
}

(async () => {
	down(); end('touchend', a); clean();
	down(); move(); end('touchcancel'); clean();
	assert.strictEqual(moves.length, 0, 'touchcancel saved the room');
	mouse('pointerdown', a); mouse('pointermove', b); mouse('pointercancel', b); clean();
	assert.strictEqual(moves.length, 0, 'pointercancel saved the room');
	down(); move(); win.fire('touchstart', { touches: [b, other] }); clean();
	down(); move(); win.fire('touchmove', { touches: [other, b] }); clean();
	down(); move(); end('touchend', other); clean();
	down(); move(); win.fire('touchend', { touches: [b], changedTouches: [other] }); clean();
	down(); win.fire('touchstart', { touches: [a, other] }); clean();
	await new Promise(resolve => setImmediate(resolve));
	assert.deepStrictEqual([moves.length, writes.length, menus.length], [0, 0, 0]);
	down(); win.press(); end(); clean();
	assert.strictEqual(menus.length, 1);
	down(); move(); end(); clean();
	await new Promise(resolve => setImmediate(resolve));
	mouse('pointerdown', a); mouse('pointermove', b); mouse('pointerup', other);
	assert(api.isTopoDragging());
	mouse('pointerup', b); clean();
	await new Promise(resolve => setImmediate(resolve));
	assert.deepStrictEqual(moves, [[60, 0], [60, 0]]);
	assert.strictEqual(writes.length, 2);

	// The same plan displacement must reach the room callback in either view.
	const read3D = fp.getView3D;
	try {
		for (const iso of [true, false]) {
			fp.getView3D = () => iso;
			const deltas = [], points = [];
			const map = api.renderMeshTopologySvg([{ node_id: 'root', role: 'controller' }], null, {
				layout: 'floorplan', plan,
				onRoomMoved: (id, dx, dy) => deltas.push([dx, dy]),
				onRoomAction: (id, nx, ny) => points.push([nx, ny])
			});
			const room = map.querySelectorAll('.zmesh-fp-roomhit')[0];
			const x = +room.attrs.x + +room.attrs.width / 2;
			const y = +room.attrs.y + +room.attrs.height / 2;
			const m = map._zmeshIsoMatrix;
			assert.strictEqual(!!m, iso);
			// A translated SVG at 2x zoom, outside the optional iso transform.
			map.getScreenCTM = () => ({ inverse: () => ({ scale: 0.5 }) });
			map.createSVGPoint = () => ({ matrixTransform(inv) {
				return { x: (this.x - 20) * inv.scale, y: (this.y - 30) * inv.scale };
			} });
			function screen(px, py) {
				const p = m ? fp.projectPoint(m, px, py) : { x: px, y: py };
				return { pointerId: 0, identifier: 0, clientX: 20 + p.x * 2, clientY: 30 + p.y * 2 };
			}
			const origin = screen(x, y), target = screen(x + 40, y - 15);
			room.fire('pointerdown', origin);
			win.fire('pointermove', target);
			win.fire('pointerup', target);
			assert.deepStrictEqual(deltas, [[40, -15]], 'room drag must use plan coordinates');
			room.fire('touchstart', { touches: [origin] });
			win.fire('touchmove', { touches: [target] });
			win.fire('touchcancel', { touches: [], changedTouches: [target] });
			assert.strictEqual(deltas.length, 1);
			room.fire('touchstart', { touches: [origin] });
			win.press();
			assert.strictEqual(points.length, 1);
			assert(Math.abs(points[0][0] * plan.width - x) < 1e-6);
			assert(Math.abs(points[0][1] * plan.height - y) < 1e-6);
		}
	} finally {
		fp.getView3D = read3D;
	}

	// Editor room drag cancellation (#911): abnormal interruptions restore pre-drag draft coords.
	const prevRaf = win.requestAnimationFrame, prevCaf = win.cancelAnimationFrame;
	let rafSeq = 1000;
	const rafJobs = new Map();
	win.requestAnimationFrame = fn => { const id = rafSeq++; rafJobs.set(id, fn); return id; };
	win.cancelAnimationFrame = id => { rafJobs.delete(id); };
	const flushEditorRaf = () => { const jobs = Array.from(rafJobs.values()); rafJobs.clear(); jobs.forEach(fn => fn(0)); };

	function runEditorCase(cancelType, beforeRaf) {
		let draft = [
			{ id: 'r1', name: 'R1', kind: 'living', mw: 3, mh: 3, mx: 0.49, my: 0.49, explicit: true },
			{ id: 'r2', name: 'R2', kind: 'bed', mw: 3, mh: 3, mx: 5, my: 5, explicit: true }
		];
		const tr = fp.editableLayoutTransformForRooms(draft, 'twobed');
		const svg = fp.buildEditorPreviewSvg(draft, 'twobed', { skipResolve: true, transform: tr });
		svg.getBoundingClientRect = () => ({ left: 0, top: 0, width: 1000, height: 680 });
		const stage = new El();
		stage.appendChild(svg);
		svg.parentElement = stage;
		let dragState = null;
		const ends = [];
		fp.attachEditorRoomDrag(svg, {
			onStart(rid) {
				const rm = draft.find(r => r.id === rid);
				dragState = { active: true, rid: rid, tr: tr, startMx: rm.mx, startMy: rm.my, moved: false };
			},
			onMove(rid, dxSvg, dySvg) {
				if (!dragState || dragState.rid !== rid) return;
				dragState.moved = true;
				const scale = Math.max(1, dragState.tr.scale);
				const nmx = Math.round((dragState.startMx + dxSvg / scale) * 100) / 100;
				const nmy = Math.round((dragState.startMy + dySvg / scale) * 100) / 100;
				draft = draft.map(r => r.id === rid ? Object.assign({}, r, { mx: nmx, my: nmy }) : r);
			},
			onEnd(rid, moved) {
				ends.push([rid, moved]);
				if (dragState && dragState.moved)
					draft = fp.resolveDraftRooms(draft, rid);
				dragState = null;
			}
		});
		const hit = svg.querySelectorAll('.zmesh-fp-editor-hit').find(h => h.getAttribute('data-editor-room-id') === 'r1');
		assert(hit, 'editor hit for r1');
		hit.fire('pointerdown', { clientX: 100, clientY: 100, button: 0, pointerId: 7 });
		win.fire('pointermove', { clientX: 180, clientY: 140, pointerId: 7 });
		if (!beforeRaf) flushEditorRaf();
		if (cancelType === 'pointerup') {
			win.fire('pointerup', { clientX: 180, clientY: 140, pointerId: 7 });
			// Browsers emit lostpointercapture after normal pointerup; must not roll back.
			stage.fire('lostpointercapture', { pointerId: 7 });
		} else if (cancelType === 'lostpointercapture') {
			stage.fire('lostpointercapture', { pointerId: 7 });
		} else if (cancelType === 'blur') {
			win.fire('blur', {});
		} else {
			win.fire(cancelType, { clientX: 180, clientY: 140, pointerId: 7 });
		}
		// Save action commits whatever draft currently holds.
		const saved = draft.map(r => ({ id: r.id, mx: r.mx, my: r.my }));
		return { saved: saved, ends: ends };
	}

	for (const ct of ['pointercancel', 'lostpointercapture', 'blur']) {
		for (const beforeRaf of [true, false]) {
			const res = runEditorCase(ct, beforeRaf);
			assert.deepStrictEqual([res.saved[0].mx, res.saved[0].my], [0.49, 0.49], ct + ' beforeRaf=' + beforeRaf + ' moved saved room');
			assert.deepStrictEqual(res.ends, [['r1', false]], ct + ' should end once with moved=false');
		}
	}
	for (const beforeRaf of [true, false]) {
		const res = runEditorCase('pointerup', beforeRaf);
		assert.notDeepStrictEqual([res.saved[0].mx, res.saved[0].my], [0.49, 0.49], 'normal pointerup must keep new position');
		assert.deepStrictEqual(res.ends, [['r1', true]], 'normal pointerup ends once with moved=true');
	}
	/* Multi-floor merge editor wraps svg in transient mainCol inside persistent stage:
	 * passing opts.stage must capture pointer on persistent stage, not transient mainCol. */
	{
		const draft = [{ id: 'r1', name: 'Living', kind: 'living', mw: 4, mh: 4, mx: 0.49, my: 0.49 }];
		const svg = fp.buildEditorPreviewSvg(draft, 'threebed', { skipResolve: false });
		svg.getBoundingClientRect = () => ({ left: 0, top: 0, width: 1000, height: 680 });
		const persistentStage = new El();
		const transientMain = new El();
		let capturedOnPersistent = 0, capturedOnTransient = 0;
		persistentStage.setPointerCapture = () => { capturedOnPersistent++; };
		transientMain.setPointerCapture = () => { capturedOnTransient++; };
		persistentStage.appendChild(transientMain);
		transientMain.appendChild(svg);
		svg.parentElement = transientMain;
		const moves = [], ends = [];
		fp.attachEditorRoomDrag(svg, {
			stage: persistentStage,
			onMove(rid, dx, dy) { moves.push([rid, dx, dy]); },
			onEnd(rid, moved) { ends.push([rid, moved]); }
		});
		const hit = svg.querySelectorAll('.zmesh-fp-editor-hit').find(h => h.getAttribute('data-editor-room-id') === 'r1');
		hit.fire('pointerdown', { clientX: 100, clientY: 100, button: 0, pointerId: 9 });
		assert.strictEqual(capturedOnPersistent, 1, 'merge editor drag must capture on persistent stage');
		assert.strictEqual(capturedOnTransient, 0, 'merge editor drag must not capture on transient wrapper');
		win.fire('pointermove', { clientX: 160, clientY: 120, pointerId: 9 });
		flushEditorRaf();
		win.fire('pointerup', { clientX: 160, clientY: 120, pointerId: 9 });
		assert(moves.length >= 1, 'merge editor drag delivered move events');
		assert.deepStrictEqual(ends, [['r1', true]], 'merge editor drag finished with moved=true');
	}
	// Device drags share window listeners with other contacts in both views.
	const keep = { getView3D: fp.getView3D, getDevicePositions: fp.getDevicePositions,
		saveDevicePositions: fp.saveDevicePositions };
	try {
		for (const iso of [true, false]) {
			const saved = [];
			fp.getView3D = () => iso;
			fp.getDevicePositions = () => ({ 'n:root': { x: 0.5, y: 0.5 } });
			fp.saveDevicePositions = positions => saved.push({ ...positions['n:root'] });
			const map = api.renderMeshTopologySvg([{ node_id: 'root', role: 'controller' }], null,
				{ layout: 'floorplan', plan });
			map.getScreenCTM = () => ({});
			const node = map.querySelectorAll('.zmesh-topo-node-router')[0];
			const start = node.getAttribute('transform');
			const m = map._zmeshIsoMatrix;
			assert.strictEqual(!!m, iso);
			const owner = { pointerId: 0, clientX: 100, clientY: 100 };
			const second = { pointerId: 8, clientX: 260, clientY: 190 };
			// A 40-unit movement along the plan's x axis, projected to the screen.
			const target = { ...owner, clientX: 100 + (m ? 40 * m.a : 40), clientY: 100 + (m ? 40 * m.b : 0) };
			for (const cancel of ['pointercancel', 'lostpointercapture', 'blur']) {
				node.fire('pointerdown', owner);
				win.fire('pointermove', second);
				flushEditorRaf();
				assert.strictEqual(node.getAttribute('transform'), start, 'second pointer moved the node');
				win.fire('pointermove', target);
				flushEditorRaf();
				assert.notStrictEqual(node.getAttribute('transform'), start);
				win.fire('pointerup', second);
				win.fire('pointercancel', second);
				node.fire('lostpointercapture', second);
				assert(api.isTopoDragging(), 'second pointer ended the drag');
				(cancel === 'lostpointercapture' ? node : win).fire(cancel, cancel === 'blur' ? {} : owner);
				assert(!api.isTopoDragging());
				assert.strictEqual(node.getAttribute('transform'), start, 'cancel must restore the node');
				assert.strictEqual(saved.length, 0);
			}
			node.fire('pointerdown', owner);
			win.fire('pointermove', target);
			win.fire('pointermove', second);
			win.fire('pointerup', second);
			assert(api.isTopoDragging() && !saved.length);
			win.fire('pointerup', target);
			node.fire('lostpointercapture', owner);
			assert(!api.isTopoDragging() && !rafJobs.size);
			assert.deepStrictEqual(saved, [{ x: Math.round((0.5 + 40 / plan.width) * 10000) / 10000, y: 0.5 }]);
		}
	} finally {
		Object.assign(fp, keep);
	}
	// Use the actual rendered card transforms as the reference for drop targets.
	const format = String.prototype.format;
	const pref = { setView3D: fp.setView3D, coverageEnabled: fp.coverageEnabled };
	try {
		if (!format) String.prototype.format = function(...args) {
			return this.replace(/%[ds]/g, () => args.shift());
		};
		const nodes = [{ node_id: 'root', role: 'controller', clients: [{ hostname: 'left' }, { hostname: 'right' }] }];
		const fixture = () => ({
			'n:root': { x: 0.3, y: 0.2 },
			'c:n:root:left': { x: 0.25, y: 0.5 }, 'c:n:root:right': { x: 0.7, y: 0.5 }
		});
		fp.getView3D = () => true;
		fp.setView3D = () => assert.fail('custom image changed the template preference');
		fp.coverageEnabled = () => false;
		fp.getDevicePositions = fixture;
		const image = { ...plan, kind: 'custom', dataUrl: 'data:image/png;base64,AA==' };
		const flat = api.renderMeshTopologySvg(nodes, null, { layout: 'floorplan', plan: image });
		assert.strictEqual(flat._zmeshIsoMatrix, null);
		assert.strictEqual(flat.querySelectorAll('.zmesh-fp-customimg').length, 1);
		assert.strictEqual(flat.querySelectorAll('.zmesh-fp-roomhit')[0].parentNode.attrs.transform, undefined);
		assert.strictEqual(flat.querySelectorAll('.zmesh-tedge-cli')[0].parentNode, flat);
		assert.strictEqual(flat.querySelectorAll('.zmesh-topo-node-router')[0].attrs.transform,
			'translate(' + (plan.width * 0.3 - 89) + ',' + (plan.height * 0.2 - 34) + ')');
		let toggle;
		env.view = env.baseclass;
		env.E = (tag, attrs, children) => {
			if (/\bzmesh-fp-view-btn\b/.test(attrs.class)) toggle = { attrs, children };
			return new El();
		};
		const { renderCoverageBar } = load('../view/zmesh/overview.js')._zmeshTest;
		renderCoverageBar(flat, image, nodes);
		assert(toggle.attrs.disabled);
		assert.deepStrictEqual(toggle.children, ['2D Flat View']);
		toggle.attrs.click();
		renderCoverageBar(flat, plan, nodes);
		assert(!toggle.attrs.disabled);
		assert.deepStrictEqual(toggle.children, ['3D Isometric View']);

		function box(el) {
			const [, x, y, sc] = /^translate\(([^,]+),([^)]+)\)(?: scale\(([^)]+)\))?$/.exec(el.attrs.transform);
			const scale = +(sc || 1);
			return { x: +x, y: +y, w: 116 * scale, h: 38 * scale, scale };
		}
		for (const [iso, zoom] of [[true, 1], [true, 2], [false, 2]]) {
			api.saveFloorplanGroups(plan.id, []);
			let positions = fixture(), merged = 0;
			fp.getView3D = () => iso;
			fp.getDevicePositions = () => positions;
			fp.saveDevicePositions = p => { positions = p; };
			const render = () => api.renderMeshTopologySvg(nodes, null, {
				layout: 'floorplan', plan, style: 'modern', onGroupsChanged() { merged++; }
			});
			const map = render();
			map._zmeshSetZoom(zoom);
			map.getScreenCTM = () => ({});
			const [src, dst] = map.querySelectorAll('.zmesh-topo-node-client');
			const l = box(src), r = box(dst);
			const point = (rect, dx, dy) => ({
				pointerId: 7, clientX: rect.x + rect.w / 2 + dx, clientY: rect.y + rect.h / 2 + dy
			});
			src.fire('pointerdown', point(l, 0, 0));
			win.fire('pointermove', point(r, r.w * 0.8, 0));
			flushEditorRaf();
			assert.strictEqual(map.querySelectorAll('.zmesh-fp-merge-outline').length, 0, 'outside zoomed card');
			const drop = point(r, 0, r.h * 0.6);
			win.fire('pointermove', drop);
			flushEditorRaf();
			const outline = map.querySelectorAll('.zmesh-fp-merge-outline')[0].attrs;
			assert(Math.abs(+outline.x + 3 - r.x) < 0.1 && Math.abs(+outline.y + 3 - r.y) < 0.1);
			assert(Math.abs(+outline.width - 6 - r.w) < 0.1 && Math.abs(+outline.height - 6 - r.h) < 0.1);
			const hint = map.querySelectorAll('.zmesh-fp-merge-hint')[0].children[0].attrs;
			assert(Math.abs(+hint.x + hint.width / 2 - r.x - r.w / 2) < 1);
			win.fire('pointerup', drop);
			assert.strictEqual(merged, 1);
			assert.strictEqual(map.querySelectorAll('.zmesh-fp-merge-outline').length, 0);
			assert.deepStrictEqual(api.getFloorplanGroups(plan.id)[0].members.sort(), ['left', 'right']);
			const grouped = render();
			grouped._zmeshSetZoom(zoom);
			const group = box(grouped.querySelectorAll('.zmesh-topo-node-group')[0]);
			const dot = grouped.querySelectorAll('.zmesh-fp-group-dot')[0];
			dot.fire('pointerenter', {});
			const tip = grouped.querySelectorAll('.zmesh-fp-dot-tip')[0].children[0].attrs;
			assert(Math.abs(+tip.x + tip.width / 2 - (group.x + group.w - 9 * group.scale)) < 1);
			assert(Math.abs(+tip.y + +tip.height + 6 - group.y) < 1);
			dot.fire('pointerleave', {});
			assert.strictEqual(grouped.querySelectorAll('.zmesh-fp-dot-tip').length, 0);
		}

		// The regular topology also shares pointer listeners across contacts.
		for (const style of ['modern', 'classic']) {
			const key = 'zmesh.topo.pos.v1.' + style;
			let clicks = 0;
			const graph = api.renderMeshTopologySvg(nodes, () => { clicks++; }, { style });
			graph.getScreenCTM = () => ({});
			const node = graph.querySelectorAll('.zmesh-topo-node-router')[0];
			const edge = graph.querySelectorAll('.zmesh-tedge-cli')[0];
			const geometry = () => [node.attrs.transform, edge.attrs.d];
			const initial = geometry();
			const start = { pointerId: 0, clientX: 100, clientY: 100 };
			const move = { ...start, clientX: 130, clientY: 110 };
			const second = { pointerId: 8, clientX: 180, clientY: 160 };
			for (const cancel of ['pointercancel', 'lostpointercapture', 'blur']) {
				node.fire('pointerdown', start);
				win.fire('pointermove', second);
				flushEditorRaf();
				assert.deepStrictEqual(geometry(), initial, 'second pointer moved the topology');
				win.fire('pointermove', move);
				flushEditorRaf();
				assert.notStrictEqual(geometry()[0], initial[0]);
				assert.notStrictEqual(geometry()[1], initial[1]);
				win.fire('pointerup', second);
				win.fire('pointercancel', second);
				node.fire('lostpointercapture', second);
				assert(api.isTopoDragging());
				(cancel === 'lostpointercapture' ? node : win).fire(cancel, cancel === 'blur' ? {} : start);
				assert(!api.isTopoDragging());
				assert.deepStrictEqual(geometry(), initial, 'cancel must restore node and adjacent edge');
				assert.strictEqual(fp.storeGet(key), null);
				node.fire('click', {});
			}
			assert.strictEqual(clicks, 3, 'cancel swallowed the next click');
			node.fire('pointerdown', start);
			win.fire('pointermove', move);
			win.fire('pointermove', second);
			win.fire('pointerup', second);
			assert(api.isTopoDragging());
			win.fire('pointerup', move);
			node.fire('lostpointercapture', start);
			assert(!api.isTopoDragging() && !rafJobs.size);
			assert.deepStrictEqual(JSON.parse(fp.storeGet(key)), { 'n:root': { x: 30, y: 10 } });
		}
	} finally {
		api.saveFloorplanGroups(plan.id, []);
		Object.assign(fp, keep, pref);
		if (!format) delete String.prototype.format;
	}
	win.requestAnimationFrame = prevRaf;
	win.cancelAnimationFrame = prevCaf;

	console.log('PASS floor plan room drag, cancellation, multi-touch and persistence');
})().catch(err => { console.error(err); process.exit(1); });

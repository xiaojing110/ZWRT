// SPDX-License-Identifier: GPL-2.0-only
'use strict';
/* Adversarial / hardening test suite for 802.11s SNR telemetry & rendering. */
const assert = require('assert');
const path = require('path');
const { loadModule, loadPo } = require('./load_luci');
const tr = loadPo();

const SRC = path.join(__dirname, '..', 'htdocs', 'luci-static', 'resources', 'zmesh');
const data = require('./fixture_gen').buildFixture();
const _ = (s) => tr[String(s)] || String(s);

const signal_ie = loadModule(path.join(SRC, 'signal_ie.js'), { _ });
const floorplan = loadModule(path.join(SRC, 'floorplan.js'), { _ });
const plan = floorplan.getTemplate(data.planId);

let passed = 0, failed = 0;
function test(name, fn) {
	try { fn(); console.log('PASS', name); passed++; }
	catch (e) { console.error('FAIL', name, '-', e.message); failed++; }
}
function clone(o) { return JSON.parse(JSON.stringify(o)); }

/* Simple DOM stub that records textContent and attributes without parsing HTML. */
function domStub() {
	const nodes = [];
	const doc = {
		createElementNS: (ns, tag) => {
			const n = {
				tag, attrs: {}, children: [], textContent: '',
				setAttribute(k, v) { this.attrs[k] = String(v); },
				getAttribute(k) { return this.attrs[k] || null; },
				get childNodes() { return this.children; },
				appendChild(c) { this.children.push(c); return c; }
			};
			nodes.push(n);
			return n;
		},
		createElement: (tag) => {
			const el = doc.createElementNS('', tag);
			if (tag === 'canvas') {
				el.getContext = () => ({
					createImageData: (w, h) => ({ data: new Uint8ClampedArray(w * h * 4) }),
					putImageData: () => {}
				});
				el.toDataURL = () => 'data:image/png;base64,STUB';
			}
			return el;
		}
	};
	return { doc, nodes };
}

test('rejects invalid SNR, RSSI, and noise bounds without throwing', () => {
	for (const bad of [
		null, undefined, 'bad',
		{ snr: -1, rssi: -60, noise: -95 },
		{ snr: 91, rssi: -20, noise: -95 },
		{ snr: NaN, rssi: -60, noise: -95 },
		{ snr: 30, rssi: -120, noise: -95 },
		{ snr: 30, rssi: -5, noise: -95 },
		{ snr: 30, rssi: -60, noise: -120 },
		{ snr: 30, rssi: -60, noise: -30 },
		{ snr: 50, rssi: -60, noise: -95 }
	]) {
		const rep = signal_ie.validateSnrRecord(bad, true);
		assert.strictEqual(rep.ok, false);
	}
});

test('accepts valid nl80211 telemetry records including 0.1 dB precision', () => {
	const r1 = signal_ie.validateSnrRecord({ snr: 34.5, rssi: -60, noise: -94 }, true);
	assert.strictEqual(r1.ok, true);
	assert.strictEqual(r1.snr, 34.5);
	const r2 = signal_ie.validateSnrRecord({ snr: 25 }, true);
	assert.strictEqual(r2.ok, true);
	assert.strictEqual(r2.noise, signal_ie.NOISE_DEFAULT);
});

test('prototype-chain power_level cannot produce NaN power', () => {
	for (const lv of ['constructor', 'toString', '__proto__', 'valueOf']) {
		const p = signal_ie.radioPowerDb({ txpower: 0, power_level: lv, cfg_txpower: 12 });
		assert.strictEqual(p, 12, 'fallback to cfg_txpower for ' + lv);
	}
	const none = signal_ie.radioPowerDb({ txpower: 0, power_level: 'constructor' });
	assert.strictEqual(none, null);
});

test('inherited placement keys cannot poison distance or power calibration', () => {
	const nodes = clone(data.nodes).slice(0, 1);
	const placements = Object.create(null);
	Object.assign(placements, data.placements);
	const tel = signal_ie.collectTelemetry(nodes, placements, plan);
	const tel2 = signal_ie.collectTelemetry(nodes, {}, plan);
	assert.strictEqual(tel2.sources.length, 0, 'no placements -> no sources');
	/* __proto__ / constructor keys in an ordinary object must be ignored */
	const poisoned = Object.assign({}, data.placements);
	Object.defineProperty(poisoned, '__proto__', { value: { x: 1e9, y: 1e9 }, enumerable: true, configurable: true });
	poisoned.constructor = { x: 1e9, y: 1e9 };
	const tel3 = signal_ie.collectTelemetry(nodes, poisoned, plan);
	assert.strictEqual(tel3.sources.length, tel.sources.length);
	assert.strictEqual(tel3.sources[0].power, tel.sources[0].power);
	assert(Number.isFinite(tel3.sources[0].power));
});

test('median ignores NaN values', () => {
	const v = signal_ie.calibratePower([
		{ snr: 20, noise: -95, loss: 90 },
		{ snr: NaN, noise: NaN, loss: NaN },
		{ snr: 22, noise: -95, loss: 90 }
	], 20);
	assert(Number.isFinite(v.power));
});

test('malformed client/link SNR values are accounted in rejectedRecords', () => {
	const nodes = clone(data.nodes).slice(0, 1);
	nodes[0].clients[0].assoc_snr = 255;
	nodes[0].mesh_links[0].mesh_snr = -10;
	const tel = signal_ie.collectTelemetry(nodes, data.placements, plan);
	assert(tel.stats.rejectedRecords >= 2, 'both invalid records counted, got ' + tel.stats.rejectedRecords);
});

test('link SNR change invalidates coverage overlay signature', () => {
	const dom1 = domStub();
	global.document = dom1.doc;
	const coverage = loadModule(path.join(SRC, 'coverage.js'), {
		_, window: { localStorage: { getItem: () => '1', setItem: () => {} } },
		signal_ie, floorplan
	});
	const nodesA = clone(data.nodes);
	const nodesB = clone(data.nodes);
	/* Change a mesh link measured SNR without changing node-level calibration. */
	const link = nodesB[0].mesh_links[0];
	if (typeof link.mesh_snr === 'number')
		link.mesh_snr = Math.max(0, link.mesh_snr - 3);
	const a = coverage.prepare(plan, nodesA, data.placements);
	const b = coverage.prepare(plan, nodesB, data.placements);
	assert.notStrictEqual(a.sig, b.sig, 'signature must include link SNR');
	assert.strictEqual(a.heat.childNodes[0].attrs.href, b.heat.childNodes[0].attrs.href,
		'heat PNG cache reused on link-only change');
	assert.strictEqual(a.links.children.length, b.links.children.length);
});

test('room mw / planPpm change invalidates heat signature', () => {
	const coverage = loadModule(path.join(SRC, 'coverage.js'), {
		_, window: { localStorage: { getItem: () => '1', setItem: () => {} } },
		signal_ie, floorplan
	});
	const p2 = clone(plan);
	p2.rooms[0].mw = (p2.rooms[0].mw || 4) + 2;
	const sig1 = coverage.signature(plan, data.nodes, data.placements, false);
	const sig2 = coverage.signature(p2, data.nodes, data.placements, false);
	assert.notStrictEqual(sig1, sig2, 'ppm/mw must be in heat signature');
});

test('link overlay tooltip is translated and never emits negative fallback SNR', () => {
	const dom = domStub();
	global.document = dom.doc;
	const coverage = loadModule(path.join(SRC, 'coverage.js'), {
		_, window: { localStorage: { getItem: () => '1', setItem: () => {} } },
		signal_ie, floorplan
	});
	const tel = signal_ie.collectTelemetry(data.nodes, data.placements, plan);
	const overlay = coverage.prepare(plan, data.nodes, data.placements);
	const titles = dom.nodes.filter((n) => n.tag === 'title').map((n) => n.textContent);
	assert(titles.some((t) => t.includes('实测信号强度（nl80211）')), 'translated measured nl80211 source; titles=' + JSON.stringify(titles.slice(0, 4)));
	assert(titles.some((t) => t.includes('功率回退')), 'translated fallback');
	assert(!titles.some((t) => t.includes('Excellent') || t.includes('power fallback')), 'no English leak');
	overlay.linkRecords.forEach((l) => {
		if (l.snr === null) assert(l.fallbackPower === null || l.fallbackPower >= 1);
	});
});

test('hostile node key cannot inject markup through link overlay', () => {
	const dom = domStub();
	global.document = dom.doc;
	const coverage = loadModule(path.join(SRC, 'coverage.js'), {
		_, window: { localStorage: { getItem: () => '1', setItem: () => {} } },
		signal_ie, floorplan
	});
	const evil = '<img src=x onerror=alert(1)>';
	const nodes = clone(data.nodes).slice(0, 1);
	nodes[0].__topoNodeKey = evil;
	const placements = Object.assign({}, data.placements);
	placements[evil] = placements[nodes[0].__topoNodeKey] || data.placements['n:mesh-r0'];
	const next = coverage.prepare(plan, nodes, placements);
	assert(next, 'coverage still renders');
	const lines = next.links.children.filter((n) => n.tag === 'line');
	assert(lines.length > 0);
	const title = lines[0].children.find((n) => n.tag === 'title');
	assert(title && title.textContent.includes(evil.slice(0, 20)), 'hostile key rendered as plain text');
	assert.strictEqual(lines[0].children.length, 1, 'no injected child element');
	assert.strictEqual(title.children.length, 0, 'title contains plain text only');
	assert(title.textContent.length <= 110, 'hostile key truncated by safeLabel');
	assert(lines[0].attrs['data-link'].startsWith(evil + '>'), 'attribute escaped by setAttribute');
});

test('telemetry hard budget bounds work on pathological client and link volume', () => {
	const nodes = clone(data.nodes);
	for (let i = 0; i < 4200; i++)
		nodes[0].clients.push({
			mac: '02:00:00:ff:' + ((i >> 8) & 255).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0'),
			signal: -60, noise_dbm: -92, assoc_snr: 32
		});
	for (let j = 0; j < 600; j++)
		nodes[0].mesh_links.push({
			peer_mac: '02:00:00:ee:' + ((j >> 8) & 255).toString(16).padStart(2, '0') + ':' + (j & 255).toString(16).padStart(2, '0'),
			link_rssi_dbm: -65, noise_dbm: -92, mesh_snr: 27
		});
	const tel = signal_ie.collectTelemetry(nodes, data.placements, plan);
	assert(tel.stats.limitsHit >= 2, 'client and link budget hits recorded');
	assert(tel.stats.totalClients <= 4096, 'clients bounded');
	assert(tel.stats.totalLinks <= 512, 'links bounded');
	assert(tel.sources.length > 0, 'valid coverage still produced');
});

test('signature length-prefix encoding prevents delimiter collision', () => {
	const dom = domStub();
	global.document = dom.doc;
	const coverage = loadModule(path.join(SRC, 'coverage.js'), {
		_, window: { localStorage: { getItem: () => '1', setItem: () => {} } },
		signal_ie, floorplan
	});
	const srcs = coverage.extractSources(data.nodes, data.placements, plan);
	const sig = coverage.signature(plan, [{ ...srcs[0], key: 'n|b' }], data.placements, true, []);
	assert(!sig.includes('|n|b:'), 'bare delimiter not leaked');
	assert(sig.includes('3:n|b:'), 'length-prefixed key present');
});

test('safeLabel strips bidi overrides and zero-width format characters', () => {
	const dom = domStub();
	global.document = dom.doc;
	const cov = loadModule(path.join(SRC, 'coverage.js'), {
		_, window: { localStorage: { getItem: () => '1', setItem: () => {} } },
		signal_ie, floorplan
	});
	const hostile = '主卧\u202e\u200b\u2066.exe';
	const p = { ...plan, rooms: [{ id: 'r1', x: 0, y: 0, w: 300, h: 200, mw: 4, name: hostile }] };
	const rep = cov.prepare(p, data.nodes, data.placements);
	const texts = dom.nodes.filter((n) => n.tag === 'title').map((n) => n.textContent);
	assert(texts.includes('主卧.exe'), 'bidi/zero-width stripped: ' + JSON.stringify(texts));
});

test('rendered SVG has no event-handler attrs and only PNG data URLs', () => {
	const dom = domStub();
	global.document = dom.doc;
	const cov = loadModule(path.join(SRC, 'coverage.js'), {
		_, window: { localStorage: { getItem: () => '1', setItem: () => {} } },
		signal_ie, floorplan
	});
	const rep = cov.prepare(plan, data.nodes, data.placements);
	const attrs = dom.nodes.flatMap((n) => Object.keys(n.attrs).map((k) => [k, n.attrs[k]]));
	assert(!attrs.some(([k]) => /^on/i.test(k)), 'no on* attributes');
	const hrefs = attrs.filter(([k]) => k === 'href' || k === 'xlink:href');
	assert(hrefs.length > 0 && hrefs.every(([, v]) => /^data:image\/png;base64,/.test(v)), 'PNG data URL only');
	assert(rep && rep.heat, 'render produced');
});

test('Symbol / throwing numeric inputs never crash telemetry', () => {
	const sym = Symbol('x');
	assert.strictEqual(signal_ie.radioPowerDb({ txpower: sym }), null);
	const rep = signal_ie.validateSnrRecord({ snr: sym, rssi: -55, noise: -90 }, true);
	assert.strictEqual(rep.ok, false, 'invalid numeric rejected');
	const throwing = { valueOf() { throw new Error('boom'); } };
	assert.strictEqual(signal_ie.validateSnrRecord({ snr: throwing, rssi: -55, noise: -90 }, true).ok, false);
});

test('standard nl80211 measured SNR drives coverage', () => {
	const nl = clone(data.nodes).map((n) => {
		(n.clients || []).forEach((c) => {
			c.assoc_snr = Math.round((c.signal - c.noise_dbm) * 10) / 10;
		});
		(n.mesh_links || []).forEach((l) => {
			l.mesh_snr = Math.round((l.link_rssi_dbm - l.noise_dbm) * 10) / 10;
		});
		return n;
	});
	const tel = signal_ie.collectTelemetry(nl, data.placements, plan);
	assert(tel.sources.length > 0, 'coverage sources from measured SNR');
	assert(tel.sources.every((s) => s.source === signal_ie.SOURCE_NL80211), 'source tagged nl80211_snr');
	assert(tel.links.some((l) => l.source === signal_ie.SOURCE_NL80211 && l.snr > 0), 'mesh link uses measured SNR');
});

test('nodes without txpower fall back transparently to 20 dBm estimate when online', () => {
	const bare = [{
		__topoNodeKey: 'n:02:00:00:00:00:99',
		node_id: '02:00:00:00:00:99',
		alias: 'AP-NoTx',
		online: true,
		radios: [ { band: '5G' } ],
		clients: [],
		mesh_links: []
	}];
	const tel = signal_ie.collectTelemetry(bare, { 'n:02:00:00:00:00:99': { x: 200, y: 200 } }, plan);
	assert.strictEqual(tel.sources.length, 1);
	assert.strictEqual(tel.sources[0].power, 20);
	assert.strictEqual(tel.sources[0].powerEstimated, true);
	assert.strictEqual(tel.sources[0].source, signal_ie.SOURCE_POWER);
});

test('coverage overlay has unique gradient ids and aria semantics', () => {
	const dom = domStub();
	global.document = dom.doc;
	const cov = loadModule(path.join(SRC, 'coverage.js'), {
		_, window: { localStorage: { getItem: () => '1', setItem: () => {} } },
		signal_ie, floorplan
	});
	const a = cov.prepare(plan, data.nodes, data.placements, 'gradA');
	const b = cov.prepare(plan, data.nodes, data.placements, 'gradB');
	const gradId = (rep) => {
		const all = [];
		const walk = (n) => (n.children || []).forEach((c) => { all.push(c); walk(c); });
		walk(rep.badges);
		const grad = all.find((c) => c.tag === 'linearGradient');
		return grad && grad.attrs.id;
	};
	assert.strictEqual(gradId(a), 'gradA');
	assert.strictEqual(gradId(b), 'gradB');
	assert.strictEqual(a.heat.attrs.role, 'img');
	assert.strictEqual(a.badges.attrs.role, 'group');
	assert.strictEqual(a.links.attrs.role, 'group');
	assert.strictEqual(a.badgeSpecs.length, plan.rooms.length, 'badge specs for incremental updates');
	assert(a.heat.attrs['aria-label'] && a.badges.attrs['aria-label'] && a.links.attrs['aria-label'], 'localized aria labels');
});

test('importState enforces router-side 650 KB custom, 60 KB metadata, and 690 KB total ceilings', () => {
	const huge = {
		format: 'zmesh-floorplan', version: 1, planId: 'custom',
		custom: {
			dataUrl: 'data:image/png;base64,' + 'A'.repeat(649990),
			name: 'big', aspect: 0.72
		},
		positions: {}, edits: {}, coverage: false
	};
	assert.throws(() => floorplan.importState(huge), /smaller image|更小的图片/);
	const bigEdits = {};
	for (let p = 0; p < 20; p++) {
		const rooms = [];
		for (let r = 0; r < 40; r++)
			rooms.push({ id: 'room_' + p + '_' + r, name: 'Bedroom_Long_Name_' + r, kind: 'bed', mw: 4, mh: 3.5, mx: r * 4, my: 0 });
		bigEdits['plan_' + p] = { rooms };
	}
	assert.throws(() => floorplan.importState({
		format: 'zmesh-floorplan', version: 1, planId: 'twobed',
		positions: {}, edits: bigEdits, coverage: false
	}), /smaller image|更小的图片/);
	const medEdits = {};
	for (let p = 0; p < 16; p++) {
		const rooms = [];
		for (let r = 0; r < 30; r++)
			rooms.push({ id: 'room_' + p + '_' + r, name: 'Room_Name_' + r, kind: 'bed', mw: 4, mh: 3.5, mx: r * 4, my: 0 });
		medEdits['plan_' + p] = { rooms };
	}
	assert.throws(() => floorplan.importState({
		format: 'zmesh-floorplan', version: 1, planId: 'custom',
		custom: { dataUrl: 'data:image/png;base64,' + 'A'.repeat(648000), name: 'ok', aspect: 0.72 },
		positions: {}, edits: medEdits, coverage: false
	}), /smaller image|更小的图片/);
});

console.log('\nAdversarial suite:', passed, 'passed,', failed, 'failed');
process.exit(failed ? 1 : 0);

// SPDX-License-Identifier: GPL-2.0-only
// Run with node ui-test.js path/to/zte-oc.js. No device or third-party modules.
'use strict';
const assert = require('node:assert/strict');
const source = require('node:fs').readFileSync(process.argv[2], 'utf8');
const viewFactory = new Function('view', 'rpc', 'ui', 'poll', 'window', 'E', '_', source);
const flush = () => new Promise(resolve => setImmediate(resolve));

function fixture(is132 = false) {
	const nodes = [], calls = [], replies = {};
	let timer = null, modal = false;
	function E(tag, attrs, children) {
		const n = Object.assign({
			tag, childNodes: [], textContent: typeof children === 'string' ? children : '',
			className: attrs.class, checked: !!attrs.checked,
			addEventListener() {},
			appendChild(c) { this.childNodes.push(c); },
			removeChild(c) { this.childNodes.splice(this.childNodes.indexOf(c), 1); }
		}, attrs);
		n.checked = !!attrs.checked;
		if (Array.isArray(children)) n.childNodes.push(...children);
		if (tag === 'select') {
			n.options = n.childNodes;
			Object.defineProperty(n, 'value', {
				get() { return (this.options.find(o => o.selected) || this.options[0]).value; },
				set(v) { this.options.forEach(o => { o.selected = o.value === v; }); }
			});
		}
		nodes.push(n);
		return n;
	}
	const rpc = { declare({method}) {
		return async (...args) => {
			calls.push([method, ...args]);
			if (replies[method] instanceof Error) throw replies[method];
			return replies[method];
		};
	} };
	const ui = { showModal() { modal = true; }, hideModal() { modal = false; } };
	const clock = {
		setInterval(f, ms) { assert.equal(ms, 1000); timer = f; return 1; },
		clearInterval() { timer = null; }
	};
	const page = viewFactory({extend: v => v}, rpc, ui, {add() {}}, clock, E, s => s);
	const data = {
		supported: true, is_132: is132, live_npu_mhz: is132 ? 1300 : 800,
		live_nppt_mhz: is132 ? 250 : 500, live: {ppu_khz: is132 ? 1300000 : 800000},
		config: {enabled: true, cci_mode: '500', boot_delay: 25}
	};
	replies.test_apply = {ok: true, status: {...data, rollback: {active: true, remaining: 2}}};
	replies.status = {...data, live: {ppu_khz: 900000}};
	page.render(data);
	const banner = nodes.find(n => n.className === 'zte-oc-banner');
	const ppu = nodes.find(n => n.className === 'zte-oc-card-v');
	const form = () => ['npu', 'cci', 'nppt', 'boot'].map(id => {
		const node = nodes.find(n => n.id === 'zte-oc-' + id);
		return id === 'boot' ? node.checked : node.value;
	});
	async function click(label) {
		const btn = nodes.find(n => n.tag === 'button' && n.textContent.startsWith(label));
		assert.ok(btn && !btn.disabled, label);
		btn.click();
		await flush();
	}
	return {calls, replies, click, form, banner, ppu, modal: () => modal, timer: () => timer};
}

async function rollback(is132, stock, reply) {
	const f = fixture(is132), before = f.form();
	f.replies.rollback = reply;
	if (!stock) {
		await f.click('Test & Apply');
		assert.ok(f.modal() && f.timer());
	}
	await f.click(stock ? 'Restore Factory Clocks' : 'Rollback Now');
	assert.deepEqual(f.calls[f.calls.length - 1], ['rollback', stock]);
	assert.ok(!f.modal() && !f.timer());
	if (reply && reply.status) assert.equal(f.ppu.textContent, '950.0 MHz');
	if (reply && reply.ok === true) {
		assert.equal(f.banner.className, 'zte-oc-banner ' + (stock ? 'ok' : 'info'));
		assert.match(f.banner.textContent, stock ? /^Restored to factory/ : /^Rolled back/);
		assert.deepEqual(f.form(), stock ?
			[is132 ? '1000' : '688', 'auto', is132 ? '500' : '416', false] : before);
	} else {
		assert.equal(f.banner.className, 'zte-oc-banner err');
		assert.equal(f.banner.textContent, reply && reply.error || 'Frequency apply failed.');
		assert.deepEqual(f.form(), before);
	}
}

async function timeout(remaining, active = true, offline = false) {
	const f = fixture();
	f.replies.test_apply.status.rollback = {remaining, active};
	if (offline) f.replies.status = new Error('offline');
	await f.click('Test & Apply');
	if (remaining === 2 && active) {
		assert.ok(f.modal());
		f.timer()();
		assert.ok(f.modal());
		f.timer()();
		await flush();
	}
	assert.ok(!f.modal() && !f.timer(), 'no confirmation after expiry');
	assert.deepEqual(f.calls.map(c => c[0]), ['test_apply', 'status']);
	assert.equal(f.banner.className, 'zte-oc-banner info');
	assert.match(f.banner.textContent, /^Confirmation timed out\. Check/);
	if (!offline) assert.equal(f.ppu.textContent, '900.0 MHz');
}

(async () => {
	const status = {live: {ppu_khz: 950000}, config: {enabled: false}};
	for (const is132 of [false, true])
		for (const stock of [true, false])
			for (const reply of [{ok: false, status}, {ok: false, error: 'rejected'}, {},
				null, {ok: 1}, {ok: 'true'}, {ok: true, status}])
				await rollback(is132, stock, reply);
	console.log('PASS stock and immediate rollback, both SoCs, 28 RPC replies');
	for (const method of ['rollback', 'confirm']) {
		const f = fixture(), before = f.form();
		f.replies[method] = {ok: false, error_code: 'confirmation_expired', status};
		await f.click('Test & Apply');
		await f.click(method === 'rollback' ? 'Rollback Now' : 'Confirm & Save');
		assert.ok(!f.modal() && !f.timer());
		assert.deepEqual(f.form(), before);
		assert.equal(f.banner.className, 'zte-oc-banner err');
		assert.match(f.banner.textContent, /^Confirmation timed out\. Check/);
	}
	console.log('PASS late confirmation and rollback report expiry');
	for (const remaining of [0, -1, undefined, 2]) await timeout(remaining);
	await timeout(2, false);
	await timeout(0, true, true);
	console.log('PASS expired, inactive, missing, normal and disconnected countdown states');
})().catch(err => { console.error(err); process.exitCode = 1; });

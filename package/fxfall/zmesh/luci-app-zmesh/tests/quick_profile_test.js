// SPDX-License-Identifier: GPL-2.0-only
// Run with node tests/quick_profile_test.js. Render quick.js with fake LuCI elements.
const assert = require('node:assert/strict');
const src = require('fs').readFileSync(require('path').join(__dirname,
	'../htdocs/luci-static/resources/view/zmesh/quick.js'), 'utf8');
let reply, payload, notice, writable = true, calls = 0;
const L = { hasViewPermission: () => writable };
let liveRows;
const api = { async getConfig() { return { extra_bss: liveRows }; }, async saveQuick(p) {
	payload = JSON.parse(JSON.stringify(p));
	calls++;
	if (reply instanceof Error) throw reply;
	return reply;
} };
const ui = { addTimeLimitedNotification(_, el, ms, kind) { notice = { kind, text: el.kids.join('') }; } };
function E(tag, attr, children) {
	const kids = [ children ].flat(Infinity).filter(k => k != null);
	const el = { tag, attr, kids, style: {}, value: attr?.value || '', checked: !!attr?.checked,
		setAttribute(k, v) { this.attr[k] = v; }, removeAttribute(k) { delete this.attr[k]; },
		addEventListener(ev, fn) { this[ev] = fn; } };
	if (tag === 'select')
		el.value = (kids.find(k => k.attr.selected) || kids[0])?.attr.value;
	return el;
}
const view = new Function('view', 'dom', 'ui', 'api', 'E', '_', 'L', src)(
	{ extend: x => x }, { content(parent, child) { parent.kids = [ child ]; } }, ui, api, E, s => s, L);
function page(source, role = 'controller', dash = {}, rows = []) {
	liveRows = rows;
	const root = view.render([ { enabled: true, role, wifi_profile_source: source,
		extra_bss: rows, ssid: 'fixture-name', key: 'fixture-key' }, { role, has_local_wifi: true, ...dash } ]);
	const walk = n => n?.tag ? [ n, ...n.kids.flatMap(walk) ] : [];
	const nodes = walk(root);
	const row = title => nodes.find(n => n.kids[0]?.kids?.[0] === title);
	const hint = row('Wireless Network Settings').kids[2];
	const enabled = row('Enable Mesh').kids[1], sel = row('Node Role').kids[1];
	const save = nodes.find(n => n.tag === 'button' && n.textContent === 'Save & Sync Mesh');
	return {
		nodes: () => walk(root),
		text: () => hint.style.display === 'none' ? '' : hint.textContent,
		enable(v) { enabled.checked = v; enabled.change(); },
		role(v) { sel.value = v; sel.change(); },
		selected: () => sel.value,
		locked: () => [ enabled, sel, save ].every(el => el.attr.disabled === 'disabled'),
		async save(r) { reply = r; await save.attr.click(); }
	};
}

(async () => {
	const nameInput = p => p.nodes().find(n => n.tag === 'input' && n.attr.placeholder === 'SSID' && n.attr.value === 'First');
	for (const mode of [ 'owe', 'psk-mixed', 'psk2+ccmp' ]) {
		const stored = page('mesh', 'controller', {}, [ { section: 'imported', ssid: 'First', encryption: mode } ]);
		const select = stored.nodes().find(n => n.tag === 'select' && n.kids.some(k => k.kids[0] === 'WPA2/WPA3'));
		assert.equal(select.value, mode);
	}
	const firstRow = { section: 'bss_1', ssid: 'First', encryption: 'sae', key: 'fixture-1' };
	const older = page('mesh', 'controller', {}, [ firstRow ]);
	liveRows = [ { ...firstRow, key: 'fixture-2' } ];
	await older.save({ ok: true });
	assert.equal(payload.extra_bss, undefined, 'a main edit must not send a stale BSS table');
	const enc = older.nodes().find(n => n.tag === 'select' && n.kids.some(k => k.kids[0] === 'WPA2/WPA3'));
	assert.equal(enc.value, 'sae');
	nameInput(older).attr.input.call({ value: 'NewName' });
	const saves = calls;
	await older.save({ ok: true });
	assert.equal(calls, saves, 'refuse to overwrite a change made in a different tab');
	assert.equal(notice.kind, 'danger');
	liveRows = [ firstRow ];
	const renamed = older.save({ ok: true, extra_bss_sections: [ 'bss_1' ], extra_bss_ssids: [ 'CleanName' ] });
	nameInput(older).attr.input.call({ value: 'Later' });
	await renamed;
	assert.equal(payload.extra_bss[0].ssid, 'NewName');
	liveRows = [ { ...firstRow, ssid: 'CleanName' } ];
	await older.save({ ok: true, extra_bss_sections: [ 'bss_1' ] });
	assert.equal(payload.extra_bss[0].ssid, 'Later');
	await older.save({ ok: true });
	assert.equal(payload.extra_bss, undefined);

	const padded = page('mesh', 'controller', {}, [ firstRow ]);
	nameInput(padded).attr.input.call({ value: '  NewName  ' });
	await padded.save({ ok: true, extra_bss_sections: [ 'bss_1' ], extra_bss_ssids: [ 'NewName' ] });
	liveRows = [ { ...firstRow, ssid: 'NewName' } ];
	const clean = padded.nodes().find(n => n.attr?.placeholder === 'SSID' && n.attr.value === 'NewName');
	assert.ok(clean, 'use the normalized SSID returned by the server');
	clean.attr.input.call({ value: 'Next' });
	await padded.save({ ok: true });
	assert.equal(payload.extra_bss[0].ssid, 'Next');

	const slots = page('mesh', 'controller', {}, [
		{ section: 'first', ssid: 'First' },
		{ section: 'equipment', vlan_id: 20, ssid: 'Equipment' }
	]);
	assert.ok(slots.nodes().some(n => n.tag === 'small' && n.kids[0] === 'VLAN 20'));
	const remove = () => slots.nodes().filter(n => n.tag === 'button' && n.kids[0] === 'Remove');
	remove()[0].attr.click();
	await slots.save({ ok: false });
	assert.deepEqual(payload.removed_bss, [ 'first' ]);
	assert.equal(payload.extra_bss.length, 1);
	assert.equal(payload.extra_bss[0].section, 'equipment');
	assert.equal(payload.extra_bss[0].vlan_id, 20);
	const editing = slots.save({ ok: true });
	remove()[0].attr.click();
	await editing;
	liveRows = [ liveRows[1] ];
	await slots.save({ ok: true });
	assert.deepEqual(payload.removed_bss, [ 'equipment' ]);
	assert.deepEqual(payload.extra_bss, []);
	await slots.save({ ok: true });
	assert.deepEqual(payload.removed_bss, []);
	// A new row receives its stable section on success, not on submission.
	function newSlot() {
		const p = page('mesh');
		p.nodes().find(n => n.tag === 'button' && n.kids[0] === '+ Add SSID Slot').attr.click();
		return p;
	}
	const added = newSlot();
	await added.save({ ok: true, extra_bss_sections: [ 'bss_2' ] });
	liveRows = [ { ...payload.extra_bss[0], section: 'bss_2' } ];
	added.nodes().find(n => n.attr?.placeholder === 'SSID' && n.attr.value === 'fixture-name-IoT').attr.input.call({ value: 'Edit' });
	await added.save({ ok: true });
	assert.equal(payload.extra_bss[0].section, 'bss_2');
	const transient = newSlot();
	const adding = transient.save({ ok: true, extra_bss_sections: [ 'bss_3' ] });
	transient.nodes().find(n => n.tag === 'button' && n.kids[0] === 'Remove').attr.click();
	await adding;
	liveRows = [ { ...payload.extra_bss[0], section: 'bss_3' } ];
	await transient.save({ ok: true });
	assert.deepEqual(payload.removed_bss, [ 'bss_3' ]);
	const f = page('prefill');
	assert.match(f.text(), /prefilled/);
	assert.doesNotMatch(f.text(), /fixture/);
	f.enable(false); assert.equal(f.text(), '');
	f.enable(true); assert.match(f.text(), /prefilled/);
	for (const r of [ 'master', 'agent' ]) { f.role(r); assert.equal(f.text(), ''); }
	f.role('controller');
	for (const r of [ { ok: false }, null, {}, new Error('fixture-key') ]) {
		await f.save(r);
		assert.match(f.text(), /prefilled/);
		assert.equal(notice.kind, 'danger');
		assert.doesNotMatch(notice.text, /fixture/);
	}
	await f.save({ ok: true, wifi_profile_source: 'ac', warning: 'Settings saved, retry AC sync' });
	assert.equal(notice.kind, 'warning');
	assert.match(notice.text, /retry AC sync/);
	assert.doesNotMatch(notice.text, /Check each node/);
	await f.save({ ok: true, wifi_profile_source: 'mesh' });
	assert.equal(notice.kind, 'notice');
	assert.match(f.text(), /Wireless apply to this device only/);
	assert.match(notice.text, /Check each node/);
	assert.doesNotMatch(notice.text, /synced|fixture/);
	await f.save({ ok: true, wifi_profile_source: 'default' });
	assert.equal(notice.kind, 'warning');
	await f.save({ ok: true, wifi_profile_source: 'mesh', role: 'agent' });
	assert.equal(f.text(), '');
	assert.equal(f.selected(), 'agent');
	const pending = f.save({ ok: true, wifi_profile_source: 'mesh', role: 'controller' });
	f.role('master');
	await pending;
	assert.equal(f.selected(), 'master');
	assert.equal(f.text(), '');
	assert.match(page('default').text(), /unset/);
	assert.match(page('mesh').text(), /Wireless apply/);
	assert.match(page('prefill', 'auto', { role: 'controller' }).text(), /prefilled/);
	assert.equal(page('prefill', 'auto', { role: 'agent' }).text(), '');
	for (const dash of [ { has_local_wifi: false }, { fttr_slave: true } ])
		assert.equal(page('prefill', 'controller', dash).text(), '');
	for (const s of [ 'ac', undefined ])
		assert.equal(page(s).text(), '');
	writable = false;
	const ro = page('prefill'), before = calls;
	assert.equal(ro.text(), '');
	assert.equal(ro.locked(), true);
	await ro.save({ ok: true });
	assert.equal(calls, before);
	console.log('PASS quick Wi-Fi profile source, role, permissions, enable and save transitions');
})().catch(e => { console.error(e); process.exitCode = 1; });

// SPDX-License-Identifier: GPL-2.0-only
// Run with node tests/quick_profile_test.js. Render quick.js with fake LuCI elements.
const assert = require('node:assert/strict');
const src = require('fs').readFileSync(require('path').join(__dirname,
	'../htdocs/luci-static/resources/view/zmesh/quick.js'), 'utf8');
let reply, notice, writable = true, calls = 0;
const L = { hasViewPermission: () => writable };
const api = { async saveQuick() {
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
	{ extend: x => x }, { content() {} }, ui, api, E, s => s, L);
function page(source, role = 'controller', dash = {}) {
	const root = view.render([ { enabled: true, role, wifi_profile_source: source,
		ssid: 'fixture-name', key: 'fixture-key' }, { role, has_local_wifi: true, ...dash } ]);
	const walk = n => n?.tag ? [ n, ...n.kids.flatMap(walk) ] : [];
	const nodes = walk(root);
	const row = title => nodes.find(n => n.kids[0]?.kids?.[0] === title);
	const hint = row('Wireless Network Settings').kids[2];
	const enabled = row('Enable Mesh').kids[1], sel = row('Node Role').kids[1];
	const save = nodes.find(n => n.tag === 'button' && n.textContent === 'Save & Sync Mesh');
	return {
		text: () => hint.style.display === 'none' ? '' : hint.textContent,
		enable(v) { enabled.checked = v; enabled.change(); },
		role(v) { sel.value = v; sel.change(); },
		selected: () => sel.value,
		locked: () => [ enabled, sel, save ].every(el => el.attr.disabled === 'disabled'),
		async save(r) { reply = r; await save.attr.click(); }
	};
}

(async () => {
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
	await f.save({ ok: true, wifi_profile_source: 'mesh' });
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

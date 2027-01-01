// SPDX-License-Identifier: GPL-2.0-only
// node tests/flow_status_test.js
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../htdocs/luci-static/resources/view/zte-pon/status.js'), 'utf8');
const E = (tag, attrs, children) => [children].flat(Infinity).join('|');
const api = {
	stateTone: () => 'info',
	modeLabel: mode => mode,
	flagOn: v => v === 1 || v === true || v === '1',
	pill: (tone, s) => s
};
String.prototype.format = function(...args) {
	return this.replace(/%[sd]/g, () => args.shift());
};
const status = new Function('view', 'rpc', '_', 'E', 'api', source)(
	{ extend: o => o }, { declare: () => () => {} }, s => s, E, api);

status.bindContext = { pon_dev: 'pon' };
const empty = { count: 0, candidates: [] };
const driver = { mode: 'xgpon', present: true, onu_state_num: 5, flow_count: 0 };
const pond = { protocol: 'omci', backend_state: 'provisioning', channel_available: false };
const sample = { driver, pond, master_switch: { enabled: true }, datapath: empty };
const flows = overrides => status.buildFlowsCard({ ...sample, ...overrides });

// The OMCI channel, authentication result and service readiness are distinct.
const live = { ...driver, initialized: '1', tx_enabled: '1', service_ready: '0', loid_auth_status: '1' };
const online = { ...pond, channel_available: true };
const hero = overrides => status.buildHeroCard({ ...sample, driver: live, pond: online, ...overrides });
for (const mode of ['gpon', 'xgpon', 'xgspon']) {
	for (const [code, reason] of [[2, 'LOID Not Found'], ['3', 'Password Mismatch'], [4, 'Duplicate LOID']]) {
		const current = { ...online, authentication_status: code };
		const snapshot = { driver: { ...live, mode }, pond: current };
		const header = hero(snapshot);
		assert.match(header, /Auth Failed/);
		assert.ok(header.includes('OMCI · ' + reason));
		assert.doesNotMatch(header, /Provisioning|Success|Datapath Ready/);
		const message = flows(snapshot);
		assert.ok(message.includes('Auth Failed · ' + reason));
		assert.doesNotMatch(message, /Waiting for OLT/);
		assert.equal(current.backend_state, 'provisioning');
	}
}
// Explicit null belongs to this session. Absent fields retain the legacy fallback.
const unreported = { ...online, authentication_status: null, authentication_meaning: 'unreported' };
assert.match(hero({ pond: unreported }), /Unreported/);
assert.doesNotMatch(hero({ pond: unreported }), /Success|Auth Failed/);
assert.match(hero({}), /Success/);
for (const code of [null, 0, 1, 9]) {
	const current = { ...online, authentication_status: code };
	assert.match(flows({ pond: current }), /Waiting for OLT/);
	assert.doesNotMatch(hero({ pond: current }), /Auth Failed/);
}
const rejected = { ...online, authentication_status: 2 };
assert.match(hero({ pond: { ...online, authentication_status: 1 } }), /Success/);
assert.match(hero({ pond: rejected, driver: { ...live, service_ready: '1' } }), /Datapath Ready/);
assert.match(flows({ pond: rejected, driver: { ...live, flow_count: 2 } }), /kernel reports 2 applied flows/);
assert.match(flows({ pond: rejected, datapath: null }), /Flow details unavailable/);
assert.match(flows({ pond: { ...rejected, channel_available: false } }), /no OMCI channel/);
assert.match(flows({ pond: { ...rejected, backend_state: 'waiting_o5' } }), /Waiting for O5/);
assert.doesNotMatch(hero({ pond: rejected, driver: { ...live, onu_state_num: 3 } }), /Auth Failed/);
assert.match(flows({ driver: { ...live, mode: 'epon' },
	pond: { ...rejected, protocol: 'oam', backend_state: 'oam_auth' } }), /OAM Auth/);

for (const mode of ['gpon', 'xgpon', 'xgspon']) {
	const card = flows({ driver: { ...driver, mode } });
	assert.match(card, /reports O5.*no OMCI channel/);
	assert.doesNotMatch(card, /Waiting for OLT/);
}
for (const datapath of [null, {}, { ...empty, error: 'datapath_unavailable' }]) {
	const card = flows({ datapath });
	assert.match(card, /Flow details unavailable/);
	assert.doesNotMatch(card, /Waiting for OLT|0 entries/);
}
assert.match(flows({ pond: { ...pond, channel_available: true } }), /Waiting for OLT/);
assert.match(flows({ pond: { ...pond, channel_available: true, backend_state: 'auth_failed' } }), /Auth Failed/);
assert.match(flows({ pond: null }), /No flow candidates reported yet/);
assert.match(flows({ master_switch: { enabled: false } }), /PON Disabled/);
assert.match(flows({ driver: { present: false } }), /Driver Unavailable/);
assert.match(flows({ driver: { ...driver, flow_count: 2 } }), /kernel reports 2 applied flows/);
assert.match(flows({ driver: { ...driver, onu_state_num: 2 }, pond: { ...pond, backend_state: 'waiting_o5' } }), /Waiting for O5/);
assert.match(flows({ driver: { ...driver, mode: 'epon' }, pond: { protocol: 'oam', backend_state: 'oam_discovery' } }), /OAM Discovery/);
assert.doesNotMatch(flows({ driver: { ...driver, mode: '10gepon' } }), /no OMCI channel/);
assert.match(flows({ pond: null, datapath: { ...empty, source: 'kernel' } }), /Kernel flow snapshot.*no applied flows/);
const mapping = { alloc_id: 420, gem_id: 1100, uni_vid: 33, ani_vid: 61,
	vlan_act_str: 'translate', pbit_mask: null, aes_enable: true };
const kernel = flows({ pond: null, datapath: { source: 'kernel', count: 1, candidates: [mapping] } });
assert.match(kernel, /Kernel flow snapshot.*420.*1100.*33.*61.*TRANSLATE\|-\|AES-128.*Bind WAN/);
assert.doesNotMatch(kernel, /Waiting for OLT|Any/);
const held = { ...mapping, multicast: true, held: true, pbit_mask: 255 };
assert.match(flows({ datapath: { count: 1, candidates: [held] } }), /Flow candidates from zte-pond.*Multicast.*Held.*Any/);
// Stopping the laser can leave a valid but inactive snapshot behind.
const stale = { source: 'kernel', count: 1, candidates: [mapping] };
const cachedPond = { ...pond, vlan_ids: [61] };
const pending = flows({ master_switch: { enabled: false }, driver: { ...driver, tx_enabled: true }, datapath: stale });
assert.doesNotMatch(pending, /PON Disabled/);
assert.match(pending, /1100.*Bind WAN/);
status.buildFirewallDiagBanners = () => ['Fix via Quick Bind WAN'];
for (const [override, expected] of [
	[{ master_switch: { enabled: false } }, /PON Disabled/],
	[{ driver: { ...driver, init_stage: 'disabled' } }, /PON Disabled/],
	[{ pond: { ...cachedPond, backend_state: 'disabled' } }, /PON Disabled/],
	[{ driver: { ...driver, present: false } }, /Driver Unavailable/]
]) {
	const card = flows({ datapath: stale, pond: cachedPond, ...override });
	assert.match(card, expected);
	assert.doesNotMatch(card, /1100|Bind WAN|Bind IPTV|Bridge to LAN|OLT VLANs|entries|Waiting for OLT/);
}
console.log('PASS PON O5, daemon status, unavailable, empty and populated flow snapshots');

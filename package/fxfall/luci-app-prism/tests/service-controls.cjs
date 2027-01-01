// SPDX-License-Identifier: MIT
// Run with Node.js. Exercise the service view without a browser or a router.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const view = fs.readFileSync(path.join(__dirname,
	'../htdocs/luci-static/resources/view/prism/service.js'), 'utf8');

const apiSource = fs.readFileSync(path.join(__dirname,
	'../htdocs/luci-static/resources/prism/api.js'), 'utf8');
const { parseKvLine } = new Function('baseclass', 'rpc', apiSource)(
	{ extend: x => x }, { declare() {} });

const sweep = ['npu_offload', 'sec_offload', 'ppu_dport', 'dl_direct', 'sqm_tunnel_qos', 'ktls_tx'];
const tick = () => new Promise(resolve => setImmediate(resolve));

async function fixture(running = false, settings = {}, tun_v2, npu_tun) {
	const buttons = {}, fields = {}, calls = [];
	const state = { pending: {}, fault: '', active: false, calls, badges: [], counters: [], written: [] };
	const values = { enabled: running ? '1' : '0', ipv6: '1', ...settings };
	for (const key of sweep) values[key] ??= '1';
	state.remote = { ...values };
	function E(tag, attrs, label) {
		if (tag === 'button') buttons[label] = attrs.click;
		if (tag === 'span' && typeof label === 'string' && label.startsWith('Fake-IP: '))
			state.counters.push(label);
		return { style: {}, classList: { add() {}, remove() {} } };
	}
	async function rpcCall(name) {
		calls.push(name);
		if (name === state.fault) throw new Error('failed ' + name);
	}
	const uci = {
		get: (pkg, section, key) => key == null ? values : values[key],
		set: (pkg, section, key, value) => { state.written.push(key); values[key] = value; },
		load: () => rpcCall('load'), unload() {},
		save: async () => {
			await rpcCall('save');
			if (state.duringSave) state.duringSave();
			for (const key of state.written) {
				if (values[key] === state.remote[key]) continue;
				(state.pending.prism ??= []).push(['set', 'config', key, values[key]]);
				state.remote[key] = values[key];
			}
			Object.assign(values, state.remote);
		},
		callLoad: async () => { await rpcCall('get'); return { config: state.remote }; },
		callApply: async () => {
			if (state.lostReply === 'apply') state.pending = {};
			await rpcCall('apply');
		},
		callConfirm: async () => { await rpcCall('confirm'); state.pending = {}; },
		callSet: async (p, s, options) => {
			await rpcCall('set');
			state.staged = options;
			Object.assign(values, options);
		}
	};
	const rpc = { declare: spec => async () => {
		assert.equal(spec.reject, true);
		await rpcCall(spec.method);
		return state.malformed ? {} : { changes: state.pending };
	} };
	const ui = {
		hideModal: () => { state.active = false; },
		showModal: () => { state.active = true; },
		changes: { renderChangeIndicator: c => { state.indicator = c; }, apply: () => rpcCall('global') },
		addTimeLimitedNotification: () => { state.notified = true; }
	};
	const api = {
		parseKvLine, badge(level, text) { state.badges.push(text); }, buildDashboardUrl() {},
		showBusyModal() {}, showResultModal: (title, ok) => { state.ok = ok; },
		status: async () => ({ running }),
		action: async action => {
			calls.push(action);
			if (action === state.fault) return {};
			if (action === 'stop') values.enabled = '0';
			return { ok: true };
		}
	};
	class Form {
		constructor(data) { this.json = typeof data === 'object'; if (this.json) state.hw = data.hw; }
		section() { this.children = []; return this; }
		tab() {}
		taboption(tab, type, key) { return this.option(type, key); }
		option(type, key) {
			const widget = { getValue: () => fields[key], setValue: v => { fields[key] = v; } };
			const opt = { option: key, depends() {}, value() {}, cfgvalue() {}, getUIElement: () => widget };
			this.children.push(opt);
			if (this.json) (state.options ??= {})[key] = opt;
			if (!this.json) fields[key] = values[key];
			return opt;
		}
		async save(cb) {
			await rpcCall('validate');
			if (!this.json)
				for (const o of this.children)
					if (o.write) o.write('config', fields[o.option]);
			if (cb) cb();
			if (!this.json) { await uci.save(); await this.render(); }
		}
		async render() {
			if (!this.json)
				for (const o of this.children)
					if (o.load) fields[o.option] = await o.load();
		}
	}
	const env = { api, rpc, uci, ui, E, _: s => s, view: { extend: x => x },
		setTimeout: resolve => { calls.push('wait'); resolve(); },
		form: { Map: Form, JSONMap: Form }, dom: { content() {} }, poll: { add() {} } };
	const service = new Function(...Object.keys(env), view)(...Object.values(env));
	await service.render({ running, npu_tun, npu_offload: values.npu_offload !== '0',
		sec_offload: values.sec_offload !== '0', hw: { sec: { available: true }, tun_v2 } });
	state.footer = () => service.handleSaveApply();
	state.click = async name => { buttons[name]({ preventDefault() {} }); await tick(); };
	return Object.assign(state, { fields, values });
}

async function ranges(tun_v2, badges = []) {
	const source = fs.readFileSync(path.join(__dirname,
		'../htdocs/luci-static/resources/view/prism/diag.js'), 'utf8');
	const labels = [];
	function E(tag, attrs, text) {
		if (tag === 'span' && typeof text === 'string' && text.startsWith('绕行区间 IPv4/v6'))
			labels.push(text);
		return { addEventListener() {} };
	}
	class Form {
		section() { return this; }
		option() { return { value() {}, depends() {} }; }
		async render() {}
	}
	const env = { E, _: s => s, view: { extend: x => x }, api: { badge(level, text) { badges.push(text); } },
		form: { Map: Form }, uci: { get() {} }, dom: { content() {} }, poll: { add() {} } };
	const diag = new Function(...Object.keys(env), source)(...Object.values(env));
	await diag.render([null, { hw: { tun_v2 } }]);
	assert.equal(labels.length, 1);
	return labels[0];
}

async function telemetry() {
	const readyText = '下行就绪标志为 1（请另核对配置和流量）';
	for (const ready of [false, undefined, '0', true, 1, '1']) {
		const t = await fixture(true, {}, {
			available: true, active: true, dl_direct_ready: ready, rx_fakeip_hits: 7, rx_route_hits: 7,
			tx_dl_direct_pkts: 0
		}, 'active=0');
		assert(t.badges.includes('NPU TUN 已激活 · Fake-IP 命中 7 / 路由命中 7 / DL 0'));
		await t.click('硬件加速与遥测');
		assert(t.badges.includes(ready === true || ready === 1 || ready === '1'
			? readyText : '下行直转未就绪或驱动未上报'));
		assert.equal(t.hw.dl_direct, '1');
		assert.deepEqual(t.counters, ['Fake-IP: 7 ｜ 路由命中: 7 ｜ 端口绕行: — ｜ CN/ACL 绕行: — ｜ DL 直转/SQM 退避: 0 / —']);
		assert.deepEqual(t.written, []);
	}

	const off = await fixture(true, { dl_direct: '0' }, { available: true, active: true, dl_direct_ready: true });
	await off.click('硬件加速与遥测');
	assert(off.badges.includes(readyText));
	assert.equal(off.hw.dl_direct, '0');
	assert.deepEqual(off.written, []);

	const failed = { available: false, active: false, soc: 'ZX279133', rx_fakeip_hits: 0,
		bypass_v4_ranges: 0, bypass_v6_ranges: 0, direct_ht_entries: 0, ppu_dport_armed: false };
	for (const [stats, raw, expected] of [
		[failed, 'soc=ZX279132 active=1 rx_fakeip=7 rx_route=7 tx_dl_direct=0',
			'NPU TUN 已激活 (ZX279132) · Fake-IP 命中 7 / 路由命中 7 / DL 0'],
		[undefined, 'tun_v2: active=1 fakeip_hits=9 route_hits=8',
			'NPU TUN 已激活 · Fake-IP 命中 9 / 路由命中 8 / DL —'],
		[{}, 'enabled=1 active=1 rx_xmit_packets=3', 'NPU TUN 已激活，rx_xmit_packets=3'],
		[{}, 'enabled=1 active=0 rx_xmit_packets=3', 'NPU TUN 未激活'],
		[{}, 'enabled=1', 'NPU TUN 已启用，激活状态未知'],
		[{}, 'enabled=0', 'NPU TUN 配置未启用'],
		[{ active: '0' }, 'active=1', 'NPU TUN 未激活'],
		[{ active: 0 }, 'enabled=1', 'NPU TUN 未激活'],
		[{ active: '1', rx_fakeip_hits: '0', rx_route_hits: 3 }, '',
			'NPU TUN 已激活 · Fake-IP 命中 0 / 路由命中 3 / DL —'],
		[{ available: true, active: false }, 'enabled=1', 'NPU TUN 未激活'],
		[failed, '', 'NPU TUN 状态未知'],
		[undefined, '', 'NPU TUN 状态未知']
	]) {
		const t = await fixture(true, {}, stats, raw);
		assert(t.badges.includes(expected), expected);
	}
	const unavailable = await fixture(true, {}, failed);
	await unavailable.click('硬件加速与遥测');
	for (const label of ['SoC 未上报', 'PPU TUN 状态未知', 'DPORT 状态未知'])
		assert(unavailable.badges.includes(label), label);
	assert.deepEqual(unavailable.counters,
		['Fake-IP: — ｜ 路由命中: — ｜ 端口绕行: — ｜ CN/ACL 绕行: — ｜ DL 直转/SQM 退避: — / —']);
	assert.deepEqual(unavailable.written, []);
	const badges = [];
	assert.equal(await ranges(failed, badges), '绕行区间 IPv4/v6: — / — ｜ Direct-HT: —');
	assert(badges.includes('TUN v2 状态未知') && badges.includes('DPORT 状态未知'));
	await ranges({ available: true, active: '0' }, badges);
	assert(badges.includes('TUN v2 未激活'));
	for (const [v4, v6, expected] of [
		[0, 0, '0 / 0（0 也可能表示驱动未上报）'],
		[27, '0', '27 / 0（0 也可能表示驱动未上报）'],
		[12, 6, '12 / 6'], [undefined, 2, '— / 2'], [undefined, null, '— / —']
	]) {
		const label = await ranges({ active: true, bypass_v4_ranges: v4, bypass_v6_ranges: v6,
			direct_ht_entries: 4 });
		assert.equal(label, '绕行区间 IPv4/v6: ' + expected + ' ｜ Direct-HT: 4');
	}
}

async function main() {
	await telemetry();
	const xfrm = await fixture();
	await xfrm.click('硬件加速与遥测');
	const validId = value => xfrm.options.xfrmi_if_id.validate('hw', value) === true;
	for (const value of ['', '  ', '1', ' 42 ', '4294967295', '0x2a', '0XFF', '0xffffffff'])
		assert(validId(value), value);
	for (const value of [0, '0', '0x0', '0x000', '010', '08', '-1', '1.2', '0x', '4294967296', '0x100000000'])
		assert(!validId(value), String(value));
	const validName = value => xfrm.options.xfrmi_dev.validate('hw', value) === true;
	for (const value of ['', 'xfrm0', 'xfrm.42', 'a'.repeat(15)])
		assert(validName(value), value);
	for (const value of ['.', '..', 'a b', 'a/b', 'a'.repeat(16)])
		assert(!validName(value), value);
	for (const running of [true, false]) {
		for (let bits = 0; bits < 64; bits++) {
			const t = await fixture(running);
			await t.click('硬件加速与遥测');
			sweep.forEach((key, i) => { t.hw[key] = String(bits >> i & 1); });
			await t.click('保存并应用');
			const expected = ['validate', 'get', 'changes', 'save', 'changes'];
			if (bits !== 63) expected.push('apply', 'confirm');
			assert.deepEqual(t.calls, expected);
			assert.deepEqual(t.written, sweep.filter(key => t.hw[key] === '0'));
			assert.equal(t.notified, true);
			assert.equal(t.fields.npu_offload, t.hw.npu_offload);
			for (const key of sweep) assert.equal(t.values[key], t.hw[key]);
		}
	}
	for (const fault of ['validate', 'get', 'save', 'changes', 'apply', 'confirm']) {
		for (const modal of [true, false]) {
			const t = await fixture();
			t.fault = fault;
			if (modal) {
				await t.click('硬件加速与遥测');
				t.hw.npu_offload = '0';
			}
			await t.click(modal ? '保存并应用' : '启动服务');
			assert(t.calls.includes(fault));
			assert(!t.calls.includes('restart'));
			if (modal) assert(t.active && !t.notified);
			else assert.equal(t.ok, false);
			if (fault === 'confirm') {
				assert.equal(t.indicator.prism.length, 1);
				t.calls.length = 0;
				await t.click(modal ? '保存并应用' : '启动服务');
				assert(!t.calls.includes('save') && !t.calls.includes('apply'));
			}
		}
	}
	for (const extra of [{ system: [['set', 'system', 'hostname', 'test']] },
		{ prism: [['set', 'config', 'mode', 'global']] },
		{ prism: [['set', 'config', 'sec_offload', '0']] }]) {
		const t = await fixture();
		t.duringSave = () => { t.pending = extra; };
		await t.click('硬件加速与遥测');
		t.hw.ktls_tx = '0';
		await t.click('保存并应用');
		assert.deepEqual(t.written, ['ktls_tx']);
		assert(!t.calls.includes('apply') && !t.notified);
	}
	const t = await fixture();
	await t.click('启动服务');
	assert(t.calls.includes('confirm') && !t.calls.includes('restart'));
	t.calls.length = 0;
	t.fault = 'validate';
	t.pending = { prism: [['set', 'config', 'enabled', '1']] };
	await t.click('停止服务');
	assert(t.ok && t.calls.includes('stop') && !t.calls.includes('validate'));
	assert.deepEqual(t.staged, { enabled: '0' });
	t.fault = 'stop';
	await t.click('停止服务');
	assert.equal(t.ok, false);
	for (const key of ['npu_offload', 'sec_offload']) {
		const off = await fixture(true, { [key]: '0' });
		assert(off.badges.includes('SEC 已在配置中关闭'));
	}
	for (const val of ['on', 'true', 'yes', 'enabled']) {
		const alias = await fixture(true, { enabled: val, ipv6: val, npu_offload: 'disabled' });
		assert.equal(alias.fields.enabled, '1');
		assert.equal(alias.fields.ipv6, '1');
		assert.equal(alias.fields.npu_offload, '0');
	}
	for (const modal of [false, true]) {
		for (const variant of ['pending', 'committed', 'malformed']) {
			const stale = await fixture(false, { sec_offload: '1', mode: 'rule' });
			const key = modal ? 'sec_offload' : 'mode';
			const value = modal ? '0' : 'global';
			if (modal) await stale.click('硬件加速与遥测');
			if (variant === 'pending') stale.pending = { prism: [['set', 'config', key, value]] };
			if (variant === 'committed') stale.remote = { ...stale.values, [key]: value };
			if (variant === 'malformed') stale.malformed = true;
			await stale.click(modal ? '保存并应用' : '启动服务');
			assert(!stale.calls.some(c => ['save', 'apply', 'restart'].includes(c)));
			if (modal) assert(stale.active && !stale.notified);
			else assert.equal(stale.ok, false);
			if (variant === 'committed' && !modal) {
				await stale.footer();
				assert(!stale.calls.includes('global'));
			}
		}
	}
	const stopped = await fixture();
	await stopped.click('重载防火墙');
	assert(!stopped.calls.length);
	const busy = await fixture(true);
	await Promise.all([busy.click('重启服务'), busy.click('重启服务')]);
	assert.equal(busy.calls.filter(c => c === 'restart').length, 1);
	busy.fields.enabled = '0';
	await busy.click('重载防火墙');
	assert(!busy.calls.includes('fw_reload'));
	for (const stop of ['none', 'failed', 'stopped', 'other-edit']) {
		const retry = await fixture();
		retry.fault = 'apply';
		await retry.click('硬件加速与遥测');
		retry.hw.npu_offload = '0';
		await retry.click('保存并应用');
		retry.fault = stop === 'failed' ? 'stop' : '';
		if (stop !== 'none') {
			await retry.click('停止服务');
			assert.equal(retry.ok, stop !== 'failed');
			await retry.click('硬件加速与遥测');
		}
		if (stop === 'other-edit')
			retry.pending.prism.push(['set', 'config', 'sec_offload', '0']);
		retry.fault = '';
		retry.calls.length = 0;
		await retry.click('保存并应用');
		if (stop === 'other-edit')
			assert(!retry.notified && !retry.calls.includes('apply'));
		else
			assert(retry.notified && retry.calls.includes('confirm'), stop);
	}
	for (const phase of ['apply', 'confirm']) {
		const rollback = await fixture(true);
		rollback.lostReply = rollback.fault = phase;
		await rollback.click('硬件加速与遥测');
		rollback.hw.sec_offload = '0';
		await rollback.click('保存并应用');
		rollback.fault = '';
		rollback.calls.length = 0;
		await rollback.click('保存并应用');
		assert(!rollback.notified && !rollback.calls.includes('save'));
		rollback.calls.length = 0;
		await rollback.click('停止服务');
		assert.deepEqual(rollback.calls.slice(0, 3), ['stop', 'wait', 'stop']);
		assert(rollback.ok && rollback.fields.enabled === '0');
	}
	console.log('Prism LuCI: 128 flag combinations, stale tabs, pending changes, RPC errors and controls passed');
}
main().catch(err => { console.error(err); process.exitCode = 1; });

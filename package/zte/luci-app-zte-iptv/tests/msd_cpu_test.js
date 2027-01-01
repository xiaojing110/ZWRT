// SPDX-License-Identifier: GPL-2.0-only
// node tests/msd_cpu_test.js
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname,
	'../htdocs/luci-static/resources/view/zte-iptv/main.js'), 'utf8');
const acl = require('../root/usr/share/rpcd/acl.d/luci-app-zte-iptv.json');
const online = '/sys/devices/system/cpu/online';
assert.deepEqual(acl['luci-app-zte-iptv'].read.file[online], ['read']);

let cpuOption, saved, list;
function option() {
	return { choices: [], value(key, label) { this.choices.push([key, label]); }, depends() {} };
}
function MapStub() {
	this.section = () => ({
		tab() {}, option,
		taboption(tab, type, name) {
			return name === 'bind_cpu' ? (cpuOption = option()) : option();
		}
	});
}
const page = require('node:vm').runInNewContext(
	'(function(){String.prototype.format = function(n){ return this.replace("%d", n); };\n' +
	source + '\n})()', {
		view: { extend: o => o }, rpc: { declare: () => async () => ({ ok: true }) }, _: s => s,
		form: { Map: MapStub, Value: { extend: o => o } }, L: { toArray: () => [] },
		uci: { load: async () => {}, sections: () => [], get: (pkg, sid, key) => key === 'bind_cpu' ? saved : true },
		fs: { async read(file) {
			assert.equal(file, online);
			if (list == null) throw new Error('permission denied');
			return list;
		} }
	});

async function check(text, value, expected) {
	list = text;
	saved = value;
	cpuOption = null;
	const status = await page.load();
	assert.equal(status.ok, true);
	page.buildMsdMap(status);
	assert.equal(cpuOption.default, 'auto');
	assert.deepEqual(cpuOption.choices.map(([key]) => key), ['auto', '0', ...expected]);
}
(async () => {
	await check('0-1\n', '0', ['cpu0', '1']);
	await check('0-1', 'cpu1', ['cpu0', 'cpu1']);
	await check('0-3', 'auto', ['cpu0', '1', '2', '3']);
	await check('0,2-3', '2', ['cpu0', '2', '3']);
	await check('1,3', undefined, ['1', '3']);
	await check('0', 'cpu0', ['cpu0']);
	for (const bad of [null, '', '0-1,err', '2-1', '0-2,2', '0-99999999'])
		await check(bad, 'auto', []);
	// Keep an unavailable saved value without advertising it as a pin target.
	await check('0-1', '3', ['cpu0', '1', '3']);
	assert.match(cpuOption.choices.at(-1)[1], /保留原设置/);
	await check(null, 'cpu1', ['cpu1']);
	assert.match(cpuOption.choices.at(-1)[1], /保留原设置/);
	console.log('PASS MSD CPU choices and saved settings');
})().catch(err => { console.error(err); process.exitCode = 1; });

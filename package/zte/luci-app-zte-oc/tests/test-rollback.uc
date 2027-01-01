// SPDX-License-Identifier: GPL-2.0-only
// Run ucode tests/test-rollback.uc [root/usr/share/rpcd/ucode/luci.zte-oc]
'use strict';

import { readfile } from 'fs';

// Exercise the real handlers. No device, helper process or UCI store is used.
let code = readfile(ARGV[0] || 'root/usr/share/rpcd/ucode/luci.zte-oc');
assert(code, 'missing luci.zte-oc');
code = replace(code, "import { access, glob, readfile, stat } from 'fs';",
	'const access = () => true, glob = () => [], stat = () => null, readfile = p => global.__ocRead(p);');
code = replace(code, "import { cursor } from 'uci';", 'const cursor = () => global.__ocUci;');
code = replace(code, /system\(/g, 'global.__ocRun(');
code = replace(code, /time\(\)/g, 'global.__ocTime()');
assert(index(code, 'import ') < 0 && index(code, 'system(') < 0 && index(code, 'time()') < 0);

let live, marker, calls, writes, commits, now, step, helperRc;
global.__ocRead = p => {
	if (p == '/tmp/run/zte-oc-rollback.meta') return marker;
	if (p == '/sys/bus/platform/devices/10e10000.clock-controller/oc_status') return live;
	return null;
};
global.__ocTime = () => {
	let t = now;
	now += step;
	return t;
};
global.__ocRun = cmd => {
	assert(cmd[0] == '/usr/sbin/zte-oc-apply');
	push(calls, cmd);
	if (helperRc) return helperRc;
	if (cmd[1] == 'cancel-rollback') marker = null;
	return 0;
};
global.__ocUci = {
	get: (pkg, section, key) => key == null ? 'zte_oc' : null,
	set: (pkg, section, key, val) => {
		assert(pkg == 'zte_oc' && section == 'main');
		push(writes, [ key, val ]);
		return true;
	},
	commit: pkg => {
		assert(pkg == 'zte_oc');
		commits++;
		return true;
	}
};
const rpc = loadstring(code)()['luci.zte-oc'];
const trial = { npu_freq: 800, cci_mode: 'auto', nppt_freq: 500, enabled: true, boot_delay: 25 };

function start(soc, mux, fixed, freq) {
	live = 'soc=' + soc + ' ppu_khz=' + freq * 1000 + ' cci_mux=' + mux + ' nppt_khz=500000 nppt_mux=7';
	if (fixed != null) live += ' cci_fixed=' + fixed;
	calls = [];
	writes = [];
	commits = 0;
	marker = null;
	now = 1000;
	step = 0;
	helperRc = 0;
}

function arm(soc, mux, fixed, freq, display, restore) {
	start(soc, mux, fixed, freq);
	let is132 = soc == 'zx279132';
	let args = { ...trial, npu_freq: is132 ? 1000 : 688, nppt_freq: is132 ? 500 : 416 };
	let result = rpc.test_apply.call({ args: args });
	assert(result.ok && length(calls) == 2);
	assert(result.status.live_cci_mode === display, 'live CCI display changed');
	assert(calls[0][1] == 'arm-rollback' && calls[0][2] == '20');
	assert(calls[0][3] == '' + freq && calls[0][5] == '500');
	assert(calls[0][4] === restore, 'unexpected rollback CCI for ' + live);
	assert(calls[1][1] == 'apply' && calls[1][3] == 'auto');
	assert(!commits && !length(writes));
}

for (let freq in [750, 800, 900, 1000])
	arm('zx279133', 7, 0, freq, '500', 'auto');
arm('zx279133', 7, 1, 800, '500', '500');
arm('zx279133', 7, null, 800, '500', '500');
arm('zx279133', 7, 'other', 800, '500', '500');
arm('zx279133', 5, 1, 800, '400', '400');
arm('zx279133', 6, 0, 688, 'sync', 'sync');
arm('zx279133', 4, 0, 1100, 'half', 'half');
arm('zx279132', 2, 0, 1000, '500', '500');
arm('zx279132', 3, null, 1000, 'sync', 'sync');
print('PASS 12 CCI snapshots, live mux display and rollback arguments\n');

function reject(meta, advance, args, error) {
	start('zx279133', 7, 0, 800);
	marker = meta;
	step = advance;
	let result = rpc.confirm.call({ args: args });
	assert(result.ok === false && result.error_code == error, 'unexpected confirmation result');
	assert(!length(calls) && !length(writes) && !commits && marker === meta, 'rejection had side effects');
}

for (let m in [null, '', 'prev_cci=auto', 'expires=999', 'expires=1000', 'expires=broken'])
	reject(m, 0, trial, 'confirmation_expired');
// Expiry between buildStatus() and the final check before cancellation.
reject('expires=1001', 1, trial, 'confirmation_expired');
reject('expires=1001', 0, { ...trial, npu_freq: 801 }, 'invalid_npu');

start('zx279133', 7, 0, 800);
marker = 'expires=1001';
let accepted = rpc.confirm.call({ args: trial });
assert(accepted.ok && length(calls) == 1 && calls[0][1] == 'cancel-rollback');
assert(commits == 1 && length(writes) == 5 && writes[2][0] == 'cci_mode' && writes[2][1] == 'auto');
let repeat = rpc.confirm.call({ args: trial });
assert(!repeat.ok && repeat.error_code == 'confirmation_expired');
assert(commits == 1 && length(calls) == 1 && length(writes) == 5);
print('PASS missing, malformed, expired, invalid, active and repeated confirmations\n');

// The timer can claim a valid snapshot between the RPC check and cancellation.
start('zx279133', 7, 0, 800);
marker = 'expires=1001\nprev_npu=800\nprev_cci=auto\nprev_nppt=500\n';
helperRc = 62;
let late = rpc.confirm.call({ args: trial });
assert(!late.ok && late.error_code == 'confirmation_expired');
assert(length(calls) == 1 && calls[0][1] == 'cancel-rollback' && !length(writes) && !commits);

for (let rc in [0, 1, 62]) {
	start('zx279133', 7, 0, 800);
	helperRc = rc;
	let res = rpc.rollback.call({ args: { to_stock: false } });
	assert(res.ok === (rc == 0) && res.status.live_npu_mhz == 800);
	assert((res.error_code == 'confirmation_expired') === (rc == 62));
	assert(length(calls) == 1 && length(calls[0]) == 2 && calls[0][1] == 'rollback');
	assert(!length(writes) && !commits);
}
start('zx279133', 7, 0, 800);
let stock = rpc.rollback.call({ args: { to_stock: true } });
assert(stock.ok && commits == 1 && length(writes) == 4);
assert(length(calls) == 1 && calls[0][1] == 'rollback' && calls[0][2] == 'stock');
print('PASS concurrent expiry, pending rollback results and explicit factory restore\n');

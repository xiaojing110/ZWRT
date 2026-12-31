// SPDX-License-Identifier: GPL-2.0-only
// From luci-app-sfp run ucode tests/set_speed.uc
'use strict';

import { readfile } from 'fs';

// Exercise both RPCs without a real interface, uncommitted edits or a driver.
let code = readfile(ARGV[0] || 'root/usr/share/rpcd/ucode/luci.sfp');
code = replace(code, /import \{ [^}]+ \} from 'fs';/,
	"const glob = () => ['/sys/class/net/eth0'], access = p => global.sfpAccess(p), " +
	"readfile = p => global.sfpRead(p), popen = cmd => global.sfpPopen(cmd), open = () => global.sfpLock();");
code = replace(code, "import { cursor } from 'uci';", "const cursor = () => global.sfpCursor();");
code = replace(code, 'system(', 'global.sfpApply(');
assert(index(code, 'import ') < 0 && index(code, 'system(') < 0);
let rpc = loadstring(code)()['luci.sfp'];
let count = 0;

function run(active, media, mode, fault, ok, expected, applied) {
	let combo = !!active, live = active || 'sfp';
	let writes = [], calls = [], commits = 0, closed = 0;
	let muxFault = type(fault) == 'string' && index(fault, 'mux-') == 0;
	global.sfpLock = () => fault == 'open' ? null : ({
		lock: op => op == 'xn' && fault != 'busy',
		close: () => closed++
	});
	global.sfpAccess = p => index(p, '/combo_media') >= 0 ? combo : index(p, '/of_node/sfp') >= 0;
	global.sfpRead = p => {
		if (index(p, '/combo_media') < 0 || fault == 'unknown' ||
		    (fault == 'mux-unreadable' && length(calls)) ||
		    (fault == 'mux-verify' && length(calls) == 2))
			return null;
		return live;
	};
	global.sfpPopen = cmd => ({
		read: () => index(cmd, 'ethtool -m') == 0 ? (fault == 'empty' ? '' : sprintf('%096d', 1))
			: 'Supported link modes: 1000baseX/Full 2500baseX/Full\n' +
			  (fault == 'mux-live' ? 'Speed: 2500Mb/s\nAuto-negotiation: off\n' : ''),
		close: () => {}
	});
	global.sfpCursor = () => ({
		load: () => fault != 'load',
		changes: () => {
			if (fault == 'read' || (fault == 'recheck' && length(calls)))
				return null;
			if (fault == 'pending' || (fault == 'during' && length(calls)))
				return { sfp: [['set', 'globals', 'keep', 'pending']] };
			return {};
		},
		get_all: () => ({ mode: fault == 'stale' || (fault == 'external' && length(calls)) ? '10000' : '1000_an' }),
		set: (pkg, ifname, key, val) => {
			assert(pkg == 'sfp' && ifname == 'eth0' && !length(calls));
			push(writes, [key, val]);
			return length(writes) != fault;
		},
		commit: pkg => {
			assert(pkg == 'sfp' && length(calls));
			let wanted = [['port', null]];
			if (media)
				push(wanted, ['media', media]);
			if (mode && media != 'rj45')
				push(wanted, ['mode', mode]);
			assert(sprintf('%J', writes) == sprintf('%J', wanted));
			commits++;
			return fault != 'commit';
		}
	});
	global.sfpApply = cmd => {
		assert(cmd[0] == '/usr/libexec/sfp-apply' && cmd[1] == 'eth0');
		push(calls, [cmd[2], cmd[3]]);
		if (muxFault && length(calls) == 1) {
			// phylink can fail after the driver has already changed media.
			if (fault != 'mux-unreadable')
				live = cmd[3];
			return 3;
		}
		if (fault == 'mux-rollback')
			return 4;
		if (fault == 'mux-mismatch')
			return 0;
		if (fault == 'driver' || (fault == 'speed' && cmd[2] == '2500') ||
		    (fault == 'rollback' && cmd[2] != '-'))
			return 2;
		if (cmd[3])
			live = cmd[3];
		return 0;
	};

	let method = media ? rpc.set_media : rpc.set_speed;
	let result = method.call({ args: { ifname: 'eth0', mode, media } });
	assert(result.ok === ok && !!result.applied == !!applied);
	assert(closed == (fault == 'open' ? 0 : 1));
	assert(commits == (ok || fault == 'commit' ? 1 : 0));
	assert(sprintf('%J', calls) == sprintf('%J', expected));
	if (!ok)
		assert(length(result.error) > 0);
	if (fault == 'rollback')
		assert(result.rollback_rc == 2 && live == 'sfp');
	if (muxFault) {
		assert(result.rc == 3);
		if (fault == 'mux-unreadable')
			assert(result.rollback_rc == null);
		else
			assert(result.rollback_rc == (fault == 'mux-rollback' ? 4 : 0));
		if (applied || fault == 'mux-unreadable')
			assert(index(result.error, 'Check the active port.') >= 0);
	}
	if (!ok && !applied && combo)
		assert(live == active);
	count++;
}

let speed = [['2500', null]];
let copper = [['', 'rj45']];
let probe = ['-', 'sfp'];
let optical = [probe, ['2500', 'sfp']];
for (let args in [[null, null, '2500', speed], ['sfp', 'rj45', '', copper], ['rj45', 'sfp', '2500', optical]]) {
	let active = args[0], media = args[1], mode = args[2], commands = args[3];
	run(active, media, mode, null, true, commands);
	for (let fault in ['busy', 'open', 'load', 'read', 'pending', 1, 2])
		run(active, media, mode, fault, false, []);
	run(active, media, mode, 'driver', false, [commands[0]]);
	for (let fault in ['during', 'external', 'recheck', 'commit'])
		run(active, media, mode, fault, false, commands, true);
}
run('rj45', 'sfp', '2500', 3, false, []);
run('rj45', 'sfp', '2500', 'speed', false, [...optical, ...copper]);
run('rj45', 'sfp', '2500', 'rollback', false, [...optical, ...copper], true);
run('rj45', 'sfp', '10000', null, false, [probe, ...copper]);
run('rj45', 'sfp', '10000', 'empty', true, [probe, ['10000', 'sfp']]);
run('rj45', 'sfp', '', 'stale', true, [probe, ['auto', 'sfp']]);
run('rj45', 'sfp', '', null, true, [probe, ['1000_an', 'sfp']]);
run('rj45', null, '2500', null, false, []);
run('sfp', null, '2500', null, true, [['2500', 'sfp']]);
run('sfp', 'sfp', '10000', null, false, []);
run('sfp', 'rj45', '10000', null, true, copper);
run('sfp', 'rj45', '', 'unknown', false, []);
for (let active in ['sfp', 'rj45']) {
	let media = active == 'sfp' ? 'rj45' : 'sfp';
	let mode = media == 'sfp' ? '2500' : '';
	let change = media == 'sfp' ? probe : copper[0];
	let restore = active == 'sfp' ? ['1000_an', 'sfp'] : copper[0];
	run(active, media, mode, 'mux-partial', false, [change, restore]);
	run(active, media, mode, 'mux-unreadable', false, [change]);
	for (let fault in ['mux-rollback', 'mux-mismatch', 'mux-verify'])
		run(active, media, mode, fault, false, [change, restore], true);
}
run('sfp', 'rj45', '', 'mux-live', false, [...copper, ['2500', 'sfp']]);
printf("SFP speed and media tests passed (%d cases)\n", count);

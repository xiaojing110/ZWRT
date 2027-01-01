'use strict';
/* Run by tests/test_quick_rpc.sh: ucode test_quick_rpc.uc <luci.zmesh stub> <dir> */
import { readfile, writefile } from 'fs';
import { cursor } from 'uci';

global.__router = true;
global.__sched = {};
global.__sched_reload = 0;
global.__sync = 0;
global.__leds = [];

const D = ARGV[1];
const rpc = replace(readfile(ARGV[0]), '/var/run/zmesh/guest-end', D + '/guest-end');
const m = loadstring(rpc)()['luci.zmesh'];
let fails = 0;

function check(got, want, what) {
	const g = sprintf('%J', got), w = sprintf('%J', want);
	print((g == w) ? `ok    ${what}\n` : `FAIL  ${what}: ${g}, want ${w}\n`);
	if (g != w) fails++;
}

function conf(more) {
	writefile(D + '/etc/zmesh', "config zmesh 'global'\n\toption enabled '1'\n\toption role 'controller'\n" +
		"\toption onboard_state 'configured'\n\toption ssid 'Home'\n\toption passphrase 'pass-2g-1234'\n" + (more || ''));
}

function glob_opt(o) {
	const u = cursor(D + '/etc', D + '/save');
	return u.get('zmesh', 'global', o);
}

function quick(p) {
	return m.save_quick.call({ args: { payload: {
		enabled: true, role: 'controller', ssid: 'Home', key: 'pass-2g-1234', encryption: 'sae-mixed',
		smart_connect: true, ...p
	} } });
}

/* Commands zmesh-ctl got that change something */
function sent() {
	return filter(split(trim(readfile(D + '/ctl.args') || ''), '\n'), (l) => index(l, 'node-action') == 0);
}

/* The native wireless page only receives the link decision. */
function wifi_hint(extra, role, enabled) {
	writefile(D + '/etc/zmesh', "config zmesh 'global'\n\toption enabled '" + (enabled ?? '1') +
		"'\n\toption role '" + (role || 'controller') + "'\n\toption bridge 'test-hint'\n" + (extra || ''));
	return m.get_wifi_hint.call({});
}

check(wifi_hint("option arch_mode 'zmesh_hybrid'\noption onboard_state 'standalone'\n"), { show: false }, 'wireless hint: untouched controller');
check(wifi_hint("option arch_mode 'easymesh_std'\n"), { show: true }, 'wireless hint: EasyMesh selected');
check(wifi_hint("option onboard_state 'configured'\n"), { show: true }, 'wireless hint: configured controller');
check(wifi_hint("config node 'peer'\n"), { show: true }, 'wireless hint: adopted node');
writefile(D + '/etc/zte_fttr', "config fttr 'global'\noption enabled '1'\n");
check(wifi_hint(), { show: true }, 'wireless hint: FTTR master before profile setup');
check(wifi_hint(null, 'main'), { show: true }, 'wireless hint: legacy controller');
check(wifi_hint(null, 'controller', '0'), { show: false }, 'wireless hint: Mesh disabled');
for (let role in [ 'master', 'auto', 'agent', 'slave', 'unknown' ])
	check(wifi_hint(null, role), { show: false }, 'wireless hint: no controller link for ' + role);
check(wifi_hint("option user_disabled '1'\n"), { show: false }, 'wireless hint: paused');
check(wifi_hint("option fttr_slave '1'\n"), { show: false }, 'wireless hint: FTTR slave');
check(wifi_hint("config wlan_profile 'ac'\noption enabled '0'\n"), { show: false }, 'wireless hint: AC owns Wi-Fi');
writefile(D + '/etc/network', "config interface 'lan'\noption fttr_slave '1'\n");
check(wifi_hint(), { show: false }, 'wireless hint: legacy FTTR slave');
writefile(D + '/etc/network', '');
writefile(D + '/etc/zte_fttr', '');

/* Quick Setup must not turn an unrelated section into an untagged primary. */
const ac_main = "config wlan_profile 'corp_main'\n option kind 'primary'\n option ssid 'Main'\n option vlan_id '0'\n";
const ac_pair = { smart_connect: false, ssid_5g: 'Staff-5', ssid_5gh: '' };
const ac_three = { ...ac_pair, ssid_5gh: 'Staff-High', encryption_5gh: 'none' };
const ac_get = (id, opt) => cursor(D + '/etc', D + '/save').get('zmesh', id, opt);
const staff_only = "config wlan_profile 'staff'\n option kind 'primary'\n option ssid 'Staff'\n" +
	" option vlan_id '0'\n option bands '5g'\n option passphrase 'staff-value'\n";
const legacy_home = "config wlan_profile 'old_home'\n option ssid 'Home'\n option bands '2g 5g'\n";
conf(staff_only);
check([ quick({}).ok, ac_get('staff', 'ssid'), ac_get('staff', 'bands'), ac_get('staff', 'passphrase') == 'staff-value' ],
      [ true, 'Staff', '5g', true ], 'quick setup leaves an unrelated primary profile alone');
conf(staff_only + legacy_home);
check([ quick({ ssid: 'Changed' }).ok, ac_get('staff', 'ssid'), ac_get('old_home', 'ssid') ],
      [ true, 'Staff', 'Changed' ], 'use the unique previous main network independent of section order');
conf(legacy_home + "config wlan_profile 'second'\n option ssid 'Home'\n");
check([ quick({ ssid: 'Changed' }).ok, ac_get('old_home', 'ssid'), ac_get('second', 'ssid') ],
      [ true, 'Home', 'Home' ], 'overlapping legacy SSIDs do not grant ownership');
conf("config wlan_profile 'sibling'\n option ssid 'Home'\n option bands '5g'\n");
check([ quick({ ssid: 'Changed' }).ok, ac_get('sibling', 'ssid') ],
      [ true, 'Home' ], 'same SSID on a 5 GHz-only profile does not imply a primary band');
const ac_groups = () => [
	ac_get('default', 'profiles'), ac_get('other', 'profiles')
];
function ac_reject(fixture, opts, label) {
	conf(fixture);
	writefile(D + '/ctl.args', '');
	const before = readfile(D + '/etc/zmesh');
	const sync = global.__sync;
	const result = quick(opts);
	check([ result.ok, length(result.error || '') > 0, readfile(D + '/etc/zmesh') == before,
	        global.__sync == sync, readfile(D + '/ctl.args') ],
	      [ false, true, true, true, '' ], label);
}

const ac_vlan = "config wlan_profile 'corp_5g'\n option kind 'primary'\n option ssid 'Other'\n option vlan_id '20'\n option bands '5g'\n";
ac_reject(ac_main + ac_vlan, ac_pair, 'split refuses a tagged primary at the target ID');
const ac_extra = map([ 'A', 'B', 'C', 'D' ], (name) => ({ ssid: name, encryption: 'none' }));
const ac_many = { ...ac_three, guest_enabled: true, iot_enabled: true, extra_bss: ac_extra };
ac_reject(ac_main + "config wlan_profile 'bss_1'\n option kind 'extra'\n option ssid 'Staff'\n",
          { extra_bss: [ ac_extra[0] ] }, 'quick setup cannot replace a migrated BSS template');
ac_reject('', ac_many, 'flat three-band settings must not silently displace the fourth extra BSS');
conf();
check(quick({ ...ac_many, iot_enabled: false }).ok, true, 'eight flat profiles fit exactly');
check(quick({ ...ac_three, guest_enabled: true, iot_enabled: true }).ok, false, 'count retained extra BSSes on a partial save');
ac_reject(ac_main + "config wlan_profile 'corp_5gh'\n option kind 'guest'\n option ssid 'Visitors'\n",
          ac_three, 'a second target collision leaves the first target and global settings alone');
ac_reject(ac_main + "config ap_group 'corp_5g'\n option name 'Group'\n",
          ac_pair, 'split refuses a different section type');
const ac_only5 = ac_main +
	"config wlan_profile 'corp_5g'\n option ssid 'Staff-5'\n option kind 'primary'\n option bands '5g 5gh 6g'\n" +
	"config wlan_profile 'other'\n option ssid 'Other'\n option kind 'extra'\n";
ac_reject(ac_only5 + "config ap_group 'default'\n list profiles 'corp_5g'\n",
          {}, 'merge refuses to turn a 5G-only default group into all profiles');
ac_reject(" option default_group 'floor'\n" + ac_only5 + "config ap_group 'floor'\n option profiles 'corp_5g stale'\n",
          {}, 'stale IDs do not count as a surviving default-group profile');
conf(ac_only5 + "config ap_group 'default'\n list profiles 'corp_5g'\n list profiles 'other'\n");
check([ quick({}).ok, ac_get('default', 'profiles') ], [ true, [ 'other' ] ],
      'a surviving explicit binding still permits merging');
ac_reject("config wlan_profile 'corp_main'\n option kind 'guest'\n option ssid 'Visitors'\n",
          ac_pair, 'corp_main is not necessarily a primary');
ac_reject(ac_main + "config wlan_profile 'corp_5g'\n option kind 'primary'\n option ssid 'Custom'\n option bands '2g'\n",
          ac_pair, 'split leaves a manually configured 2g profile alone');
conf(ac_main + ac_vlan);
check([ quick({}).ok, ac_get('corp_5g', 'vlan_id'), ac_get('corp_5g', 'ssid') ],
      [ true, '20', 'Other' ], 'merging bands does not delete a tagged primary');
conf("config wlan_profile 'corp_5g'\n option kind 'primary'\n option ssid 'Only5'\n option bands '5g'\n");
check([ quick({}).ok, ac_get('corp_5g', 'ssid') ], [ true, 'Only5' ], 'a split target cannot be its own base');

conf(ac_main);
check([ quick({ smart_connect: false, ssid: '1234567890123456789012345678家' }).ok,
        ac_get('corp_5g', 'ssid'), glob_opt('ssid_5g') ],
      [ true, '1234567890123456789012345678-5G', '1234567890123456789012345678-5G' ],
      'derived AC and global SSIDs preserve complete UTF-8 characters');

/* Exercise the value sent back by quick.js, not just the omitted-name path. */
conf(" option ssid '1234567890123456789012345678家'\n option smart_connect '0'\n" + ac_main);
const roundtrip = m.get_config.call({});
check([ roundtrip.ssid_5g, quick({ smart_connect: false, ssid: roundtrip.ssid, ssid_5g: roundtrip.ssid_5g }).ok,
        ac_get('corp_5g', 'ssid') ],
      [ '1234567890123456789012345678-5G', true, '1234567890123456789012345678-5G' ],
      'the form can save a suggested SSID at a UTF-8 boundary');
ac_reject(ac_main, { ...ac_pair, ssid_5g: '1234567890123456789012345678家-5G' },
          'an explicitly supplied overlong SSID is still rejected');

conf(ac_main + "config ap_group 'default'\n list profiles 'corp_main'\n");
const manual = m.save_ac_profile.call({ args: { payload: {
	id: 'corp_5g', ssid: 'Custom', bands: '5g', encryption: 'none', kind: 'primary'
} } });
const manual_before = readfile(D + '/etc/zmesh');
check([ manual.ok, quick(ac_pair).ok, readfile(D + '/etc/zmesh') == manual_before ],
      [ true, false, true ], 'even a zero-limit AC editor profile owns its ID');
check([ quick({}).ok, ac_get('corp_5g', 'ssid'), ac_get('default', 'profiles') ],
      [ true, 'Custom', [ 'corp_main', 'corp_5g' ] ], 'merging leaves a manually saved 5G profile and group intact');
const disabled_split = ac_main + "config wlan_profile 'corp_5gh'\n option ssid 'Off'\n option kind 'primary'\n" +
	" option bands '5gh 6g'\n option enabled '0'\n";
ac_reject(disabled_split, ac_three, 'saving does not re-enable an independently disabled high band');
conf(disabled_split);
check([ quick(ac_pair).ok, ac_get('corp_5gh', 'enabled') ], [ true, '0' ],
      'removing the high band leaves a disabled template alone');
ac_reject(ac_main + " option enabled '0'\n", ac_pair, 'a disabled main profile cannot create an enabled split');
ac_reject(" option ssid_5g 'Original'\n" + ac_only5, ac_pair, 'a different existing SSID is not a generated split');

const flat_pair = " option smart_connect '0'\n option ssid_5g 'Staff-5'\n";
const floor_split = "config ap_group 'floor2'\n list profiles 'corp_main'\n" +
	"config ap_group 'floor5'\n list profiles 'corp_5g'\n";
for (let profiles in [ '', ac_only5 ]) {
	conf(flat_pair + profiles + floor_split);
	check([ quick(ac_three).ok, ac_get('floor2', 'profiles'), ac_get('floor5', 'profiles') ],
	      [ true, [ 'corp_main' ], [ 'corp_5g', 'corp_5gh' ] ], 'split the upper band on its current access points only');
	check([ quick(ac_pair).ok, ac_get('floor2', 'profiles'), ac_get('floor5', 'profiles') ],
	      [ true, [ 'corp_main' ], [ 'corp_5g' ] ], 'a symmetric merge preserves AP assignments');
	ac_reject(flat_pair + profiles + floor_split, {}, 'a non-default group cannot lose its last wireless network');
}
for (let only in [ 'corp_5gh', 'corp_5g' ])
	ac_reject(flat_pair + " option ssid_5gh 'High'\nconfig ap_group 'east'\n list profiles '" + only + "'\n",
	          ac_pair, 'merging asymmetrically assigned upper bands needs an explicit AP group change');
ac_reject(flat_pair + "config ap_group 'default'\n list profiles 'corp_5g'\n", {},
          'merging a flat 5G-only default group cannot expand it to every SSID');
ac_reject(flat_pair + " option ssid_5gh 'High'\n option default_group 'floor'\n" +
          "config ap_group 'floor'\n option profiles 'corp_5gh stale'\n", ac_pair,
          'removing a synthesized high band cannot empty a named default group');
conf(flat_pair + "config ap_group 'default'\n list profiles 'corp_5g'\n list profiles 'guest_net'\n" +
     " list profiles 'iot_net'\n list profiles 'bss_1'\nconfig bss 'bss_1'\n option ssid 'Extra'\n");
check([ quick({ guest_enabled: true, iot_enabled: true }).ok, ac_get('default', 'profiles') ],
      [ true, [ 'guest_net', 'iot_net', 'bss_1' ] ], 'other synthesized networks keep the default group explicit');
conf(" option smart_connect '1'\nconfig ap_group 'default'\n list profiles 'corp_main'\n" +
     "config ap_group 'other'\n list profiles 'guest_net'\n");
check([ quick(ac_three).ok, ac_groups(), ac_get('corp_main', 'ssid') ],
      [ true, [ [ 'corp_main', 'corp_5g', 'corp_5gh' ], [ 'guest_net' ] ], null ],
      'a flat split only follows explicit main bindings and stays flat');
check([ quick(ac_pair).ok, ac_groups() ],
      [ true, [ [ 'corp_main', 'corp_5g' ], [ 'guest_net' ] ] ], 'remove just the synthesized high band');
check([ quick({}).ok, ac_groups() ],
      [ true, [ [ 'corp_main' ], [ 'guest_net' ] ] ], 'merge synthesized bindings');
for (let profiles in [ '', ac_only5 ]) {
	conf(flat_pair + profiles + "config ap_group 'default'\n list profiles 'corp_main'\n");
	check([ quick(ac_pair).ok, ac_get('default', 'profiles') ], [ true, [ 'corp_main' ] ],
	      'saving an existing split respects an explicit 2G-only binding');
}

let ac_slots = ac_main;
for (let idx = 1; idx <= 6; idx++)
	ac_slots += "config wlan_profile 'extra" + idx + "'\n option enabled '0'\n option ssid 'Extra" + idx + "'\n";
ac_reject(ac_slots, ac_three, 'seven profiles cannot accommodate two more');
ac_reject(ac_slots + "config wlan_profile 'last'\n option enabled '0'\n option ssid 'Last'\n",
          ac_pair, 'eight profiles cannot accommodate one more');
conf(ac_slots + "config wlan_profile 'corp_5gh'\n option kind 'primary'\n option ssid 'High'\n option bands '5gh 6g'\n");
check([ quick(ac_pair).ok, ac_get('corp_5g', 'bands'), ac_get('corp_5gh', 'ssid') ],
      [ true, '5g 5gh 6g', null ], 'replacing one split with another still fits eight slots');

conf(ac_main + "config wlan_profile 'staff'\n option kind 'extra'\n option ssid 'Staff'\n" +
     "config ap_group 'default'\n list profiles 'staff'\n list profiles 'corp_main'\n" +
     "config ap_group 'other'\n list profiles 'staff'\n");
const ac_bound = [ [ 'staff', 'corp_main', 'corp_5g', 'corp_5gh' ], [ 'staff' ] ];
check([ quick(ac_three).ok, ac_get('corp_main', 'bands'), ac_get('corp_5g', 'bands'),
        ac_get('corp_5gh', 'bands'), ac_get('corp_5gh', 'encryption'), ac_groups() ],
      [ true, '2g', '5g', '5gh 6g', 'none', ac_bound ], 'split only follows groups containing the original profile');
check([ quick(ac_three).ok, ac_groups() ], [ true, ac_bound ], 'a repeat save does not duplicate bindings');
check([ quick({}).ok, ac_get('corp_main', 'bands'), ac_get('corp_5g', 'ssid'), ac_get('corp_5gh', 'ssid'), ac_groups() ],
      [ true, '2g 5g 5gh 6g', null, null, [ [ 'staff', 'corp_main' ], [ 'staff' ] ] ], 'merge removes only split bindings');
check([ quick(ac_three).ok, ac_groups() ], [ true, ac_bound ], 'split again after merging');

for (let opts in [ { role: 'agent' }, { enabled: false } ]) {
	conf(ac_main + ac_vlan);
	writefile(D + '/ctl.args', '');
	check([ quick({ ...ac_pair, ...opts }).ok, ac_get('corp_main', 'ssid'), ac_get('corp_5g', 'vlan_id'),
	        index(readfile(D + '/ctl.args'), 'reconcile') ],
	      [ true, 'Main', '20', -1 ], 'agent or disabled Mesh skips local AC edits and reconciliation');
}

/* A committed AC edit survives an apply failure. Never replay the old plan. */
function ac_apply(fail_compile, reply) {
	writefile(D + '/ac.log', '');
	writefile(D + '/compile.fail', fail_compile ? 'fail' : '');
	writefile(D + '/reconcile.reply', reply || '');
	const before = global.__sync;
	const result = quick(ac_pair);
	const msg = result.warning || '';
	return [ result.ok, result.wifi_profile_source, ac_get('corp_5g', 'ssid'), global.__sync - before,
	         trim(readfile(D + '/ac.log')), index(msg, '已保存') >= 0, index(msg, 'fixture') < 0, !length(msg) ];
}
conf(ac_main);
check(ac_apply(true, ''), [ true, 'ac', 'Staff-5', 0, 'compile', true, true, false ],
      'failed AC compile keeps the edit without changing Wi-Fi or reconciling stale data');
for (let reply in [ '{"error":{"code":-1,"message":"/fixture/secret"}}',
                    '{"result":{"ok":false,"error":"fixture"}}', '{"result":{}}' ])
	check(ac_apply(false, reply),
	      [ true, 'ac', 'Staff-5', 1, 'compile\nreconcile --reload', true, true, false ],
	      'failed AC reconciliation warns without exposing daemon output or replaying an old local plan');
check(ac_apply(false, ''), [ true, 'ac', 'Staff-5', 1, 'compile\nreconcile --reload', false, true, true ],
      'retry compiles and requests reconciliation again without a stale warning');

/* 1. Guest Wi-Fi: only where the unit routes; the auto-off time starts again */
conf();
global.__router = false;
let r = quick({ guest_enabled: true, guest_ssid: 'Visitors' });
check([ r.ok, glob_opt('guest_enabled') ], [ false, null ], 'no router: guest refused');
check(quick({}).ok, true, 'no router: saving without guest');
check(m.get_config.call({}).guest_supported, false, 'no router: the page is told');
global.__router = true;
const guest = { guest_enabled: true, guest_ssid: 'Visitors', guest_duration_hours: 2 };
const until = (v) => { const u = cursor(D + '/etc', D + '/save'); u.set('zmesh', 'global', 'guest_until', v); u.commit('zmesh'); };
r = quick(guest);
check([ r.ok, glob_opt('guest_enabled'), glob_opt('guest_duration_hours') ], [ true, '1', '2' ], 'guest with auto-off');
until('1000'); quick(guest);
check(glob_opt('guest_until'), '1000', 'auto-off: another save does not extend it');
quick({ ...guest, guest_duration_hours: 4 });
check(glob_opt('guest_until'), null, 'auto-off: a new time starts now');
until('1000'); quick({ ...guest, guest_enabled: false });
check(glob_opt('guest_until'), null, 'auto-off: gone with the guest');
check(global.__sched_reload > 0, true, 'the schedule service is told');

/* 2. What is off by schedule, and what zmesh-sched asks for */
global.__sched = { all: true, guest: false, led: true, guest_left: 90 };
const d = m.get_dashboard.call({});
check([ d.sched_mute_all, d.sched_mute_guest, d.sched_mute_led, d.guest_remaining_sec ], [ true, false, true, 90 ], 'dashboard: schedule');
global.__sched = {};
const S = '02:00:00:00:00:21', C = '02:00:00:00:00:22';
const node = (mac, led) => ({ al_mac: mac, online: true, proto_id: 'zmesh_ext', capabilities: { led } });
writefile(D + '/nodes', sprintf('%J', { jsonrpc: '2.0', result: { nodes: [ node(S, true), node(C, false) ] } }));
const apply = (a) => { writefile(D + '/ctl.args', ''); global.__leds = []; m.sched_apply.call({ args: a }); return sent(); };
check([ apply({ led: false, nodes: true }), global.__leds ], [ [ `node-action ${S} led_off` ], [ [ false, false ] ] ], 'schedule: LEDs off, not stored');
check([ apply({ led: true }), global.__leds ], [ [], [ [ true, false ] ] ], 'schedule: LEDs of this unit only');
writefile(D + '/ctl.args', ''); global.__leds = [];
r = m.mesh_action.call({ args: { payload: { cmd: 'all_leds_off' } } });
check([ r.ok, r.affected_remote, sent(), global.__leds ], [ true, 1, [ `node-action ${S} led_off` ], [ [ false, true ] ] ], 'all LEDs off: stored');

/* 3. MAC list: a client blocked by hand is on the local APs too; MLO is told */
conf();
global.__sync = 0;
r = m.client_action.call({ args: { payload: { mac: C, action: 'block' } } });
check([ r.ok, r.acl_mode, r.count, glob_opt('acl_mac'), global.__sync ], [ true, 'deny', 1, [ C ], 1 ], 'client blocked: list written, APs synced');
check(index(r.warning, '网线') >= 0, true, 'blocked client without Wi-Fi: warned');
const cli = (...ct) => {
	const nn = map(ct, (t, i) => ({ ...node([ S, '02:00:00:00:00:23' ][i], true), clients: [ { mac: C, conn_type: t } ] }));
	writefile(D + '/nodes', sprintf('%J', { jsonrpc: '2.0', result: { nodes: nn } }));
	return index(m.client_action.call({ args: { payload: { mac: C, action: 'ban' } } }).warning, '网线') >= 0;
};
check([ cli('wifi'), cli('wired'), cli('wired', 'wifi'), cli('wifi', 'wired') ], [ false, true, false, false ], 'only a client that is not on Wi-Fi: warned');
global.__sync = 0;
r = m.client_action.call({ args: { payload: { mac: C, action: 'unban' } } });
check([ r.ok, r.count, glob_opt('acl_mac'), global.__sync ], [ true, 0, null, 1 ], 'client unblocked');
/* The list saved on the page: nodes without it are told what changed, before zmeshd restarts */
const X = '02:00:00:00:00:24', Y = '02:00:00:00:00:25';
const bnode = (mac, proto, block) => ({ al_mac: mac, online: true, proto_id: proto, capabilities: { block } });
writefile(D + '/nodes', sprintf('%J', { jsonrpc: '2.0', result: { nodes: [
	bnode(S, 'zte_oem', true), bnode(X, 'zmesh_ext', true), bnode(Y, 'easymesh', false) ] } }));
const save = (mode, ...macs) => {
	writefile(D + '/ctl.args', '');
	const res = m.save_advanced.call({ args: { payload: { acl_mode: mode, acl_macs: macs } } });
	return res.ok ? sent() : res;
};
const acl_req = (act, mac) => `node-action ${S} ${act} ` + sprintf('%J', { sta_mac: mac });
check(save('deny', C, X), [ acl_req('block', C), acl_req('block', X) ], 'list saved: new entries sent');
check(save('deny', C), [ acl_req('unblock', X) ], 'entry taken off: unblocked');
check(save('deny', C), [], 'same list: nothing sent');
check(save('disabled', C), [ acl_req('unblock', C) ], 'list off: unblocked');
conf("config node\n\toption node_id '" + Y + "'\n\toption alias 'Attic'\n");
r = m.client_action.call({ args: { payload: { mac: C, action: 'ban' } } });
check([ r.ok, r.remote_dispatched, index(r.warning, '：Attic') >= 0 ], [ true, 2, true ], 'a node that cannot block: named');
/* While a whitelist is on, zmeshd reports block false for all of these */
writefile(D + '/nodes', sprintf('%J', { jsonrpc: '2.0', result: { nodes: [
	bnode(X, 'easymesh', false), bnode(S, 'tplink_tpds', false) ] } }));
save('allow', C);
check(save('deny', C), [ acl_req('block', C) ], 'whitelist to blacklist: TP-Link told');
/* zmeshd takes the list of an ac_guard section, which the upgrade makes, before the one in global */
conf("config ac_guard 'security'\n\toption acl_mode 'deny'\n\tlist acl_macs '" + X + "'\n");
const guard = () => { const u = cursor(D + '/etc', D + '/save'); return [ u.get('zmesh', 'security', 'acl_mode'), u.get('zmesh', 'security', 'acl_macs') ]; };
m.client_action.call({ args: { payload: { mac: C, action: 'ban' } } });
check(guard(), [ 'deny', [ C ] ], 'client blocked: in the guard list too');
m.client_action.call({ args: { payload: { mac: C, action: 'unban' } } });
check(guard(), [ 'deny', null ], 'client unblocked: off the guard list');
save('deny', C, X);
check(guard(), [ 'deny', [ C, X ] ], 'list saved: guard list the same');
/* The security page */
writefile(D + '/ctl.args', '');
r = m.save_ac_guard.call({ args: { payload: { acl_mode: 'deny', acl_macs: [ X ] } } });
check([ r.ok, guard(), glob_opt('acl_mac'), sent() ], [ true, [ 'deny', [ X ] ], [ X ], [ acl_req('unblock', C) ] ], 'security page: every guard section, nodes told');
check(m.get_config.call({}).acl_mlo, false, 'no MLO AP');
writefile(D + '/etc/wireless', "config wifi-iface 'mlo'\n\toption mode 'ap'\n\tlist device 'radio0'\n\tlist device 'radio1'\n");
check(m.get_config.call({}).acl_mlo, true, 'MLO AP: the page warns');

/* 4. A form filled from wireless has not configured the Mesh profile. */
const fresh = "config zmesh 'global'\n\toption enabled '1'\n\toption role 'controller'\n\toption ssid 'ZMesh'\n";
const source = () => m.get_config.call({}).wifi_profile_source;
writefile(D + '/etc/zmesh', fresh);
check(source(), 'default', 'no local SSID to prefill');
writefile(D + '/etc/wireless', "config wifi-iface 'home'\n\toption mode 'ap'\n\toption network 'lan'\n" +
	"\toption ssid 'Local'\n\toption key 'local-test-key'\n\toption encryption 'psk2'\n");
const form = m.get_config.call({});
check([ form.wifi_profile_source, form.ssid, glob_opt('ssid'), glob_opt('passphrase') ],
      [ 'prefill', 'Local', 'ZMesh', null ], 'prefill leaves Mesh untouched');
const saved = quick({ role: 'main' });
check([ saved.role, saved.wifi_profile_source, source() ], [ 'controller', 'mesh', 'mesh' ],
      'successful save returns the canonical role and replaces prefill');
check(quick({ ssid: 'ZMesh', key: '', encryption: 'none' }).wifi_profile_source, 'default', 'open default still has no profile');
writefile(D + '/etc/zmesh', fresh + "\toption key 'legacy-test-key'\n");
check(source(), 'mesh', 'legacy Mesh key counts as configured');
writefile(D + '/etc/zmesh', fresh + "config wlan_profile 'staff'\n\toption ssid 'Staff'\n\toption enabled '0'\n");
check([ source(), quick({}).wifi_profile_source ], [ 'ac', 'ac' ], 'named AC profile owns Wi-Fi even while disabled');

const failed = loadstring(replace(rpc, /uci\.commit\('zmesh'\)/g, 'false'))()['luci.zmesh'];

/* A legacy passphrase_* may still override key_* in the running daemon. */
const splitOpts = "\toption smart_connect '0'\n\toption ssid_5g 'Home5'\n" +
	"\toption key_5g 'unused-value5'\n\toption passphrase_5g 'old-value5'\n" +
	"\toption ssid_5gh 'Home6'\n\toption encryption_5gh 'sae'\n" +
	"\toption key_5gh 'unused-value6'\n\toption passphrase_5gh 'old-value6'\n";
const splitForm = { smart_connect: false, ssid_5g: 'Home5', key_5g: 'new-value5',
	ssid_5gh: 'Home6', key_5gh: 'new-value6', encryption_5gh: 'sae' };
const splitKeys = () => {
	const f = m.get_config.call({});
	return [ f.key_5g, f.key_5gh ];
};
conf(splitOpts);
check(splitKeys(), [ 'old-value5', 'old-value6' ], 'quick form reads the credentials used by the daemon');
check([ quick({ ...splitForm, key_5gh: 'short' }).ok, splitKeys() ],
	[ false, [ 'old-value5', 'old-value6' ] ], 'invalid high band input preserves both credentials');
const failedBands = failed.save_quick.call({ args: { payload: {
	enabled: true, ssid: 'Home', key: 'pass-2g-1234', ...splitForm
} } });
check([ failedBands.ok, splitKeys(), glob_opt('key_5g'), glob_opt('key_5gh') ],
	[ false, [ 'old-value5', 'old-value6' ], 'unused-value5', 'unused-value6' ], 'failed commit preserves both spellings');
check([ quick(splitForm).ok, splitKeys(), glob_opt('passphrase_5g'), glob_opt('passphrase_5gh') ],
	[ true, [ 'new-value5', 'new-value6' ], null, null ], 'saved band keys replace stale higher-priority aliases');

conf(splitOpts + "config wlan_profile 'corp_main'\n\toption ssid 'Home'\n\toption kind 'primary'\n");
const splitProfile = (id, opt) => cursor(D + '/etc', D + '/save').get('zmesh', id, opt);
check([ quick({ smart_connect: false, ssid_5g: 'Home5' }).ok, splitKeys(), glob_opt('passphrase_5gh'),
	splitProfile('corp_5g', 'passphrase'), splitProfile('corp_5gh', 'passphrase'), splitProfile('corp_5gh', 'encryption') ],
	[ true, [ 'old-value5', 'old-value6' ], 'old-value6', 'old-value5', 'old-value6', 'sae' ],
	'older form omitting high band keeps that band in global and AC, omitted 5G key remains usable');
check([ quick(splitForm).ok, splitProfile('corp_5g', 'passphrase'), splitProfile('corp_5gh', 'passphrase') ],
	[ true, 'new-value5', 'new-value6' ], 'updated AC credentials match the quick form');
conf(splitOpts);
check([ quick({ ...splitForm, ssid_5gh: '' }).ok, splitKeys(), glob_opt('passphrase_5gh'),
	glob_opt('key_5gh'), glob_opt('encryption_5gh') ],
	[ true, [ 'new-value5', 'new-value5' ], null, null, null ], 'removing the separate high SSID restores inheritance');
conf(splitOpts);
check([ quick({ ...splitForm, encryption_5g: 'none', encryption_5gh: 'none' }).ok, splitKeys(),
	glob_opt('passphrase_5g'), glob_opt('passphrase_5gh') ], [ true, [ '', '' ], null, null ],
	'open bands do not reuse credentials');
conf("\toption key_5g 'only-value5'\n\toption passphrase_5g ''\n");
check(splitKeys(), [ 'only-value5', 'only-value5' ], 'empty legacy value permits key fallback');

const middle_open = " option smart_connect '0'\n option ssid_5g 'Five'\n option encryption_5g 'none'\n" +
	" option ssid_5gh 'High'\n option encryption_5gh 'psk2'\n";
conf(middle_open);
const mixed_cfg = m.get_config.call({});
check([ mixed_cfg.key_5g, mixed_cfg.key_5gh ], [ '', 'pass-2g-1234' ],
      'open 5G does not mask the main key inherited by a secured upper band');
check([ quick({ smart_connect: false, ssid_5g: mixed_cfg.ssid_5g, encryption_5g: mixed_cfg.encryption_5g,
                key_5g: mixed_cfg.key_5g, ssid_5gh: mixed_cfg.ssid_5gh, encryption_5gh: mixed_cfg.encryption_5gh,
                key_5gh: mixed_cfg.key_5gh }).ok, splitKeys() ], [ true, [ '', 'pass-2g-1234' ] ],
      'the ordinary form round trip keeps only the encrypted high-band key');
conf(middle_open + " option passphrase_5g 'prior-band-value'\n option key_5g 'obsolete-value'\n" +
     "config wlan_profile 'corp_main'\n option ssid 'Home'\n option kind 'primary'\n");
check([ quick({ smart_connect: false, ssid_5g: 'Five', encryption_5g: 'none', key_5g: '' }).ok,
        splitKeys(), glob_opt('passphrase_5g'), glob_opt('key_5gh'),
        splitProfile('corp_5g', 'passphrase'), splitProfile('corp_5gh', 'passphrase') ],
      [ true, [ '', 'prior-band-value' ], null, 'prior-band-value', null, 'prior-band-value' ],
      'an older form clears an open-band alias without losing the upper-band key on reload');

/* 5. Failing the main commit must leave the existing service and timers alone. */
writefile(D + '/etc/zmesh', replace(fresh, "enabled '1'", "enabled '0'") + "\toption user_disabled '1'\n");
writefile(D + '/etc/zte_mesh', "config zte_mesh 'global'\n\toption user_disabled '1'\n");
writefile(D + '/guest-end', 'active');
const paused = () => cursor(D + '/etc', D + '/save').get('zte_mesh', 'global', 'user_disabled');
global.__sync = global.__sched_reload = 0;
const denied = failed.save_quick.call({ args: { payload: {
	enabled: true, role: 'controller', ssid: 'Home', key: 'pass-2g-1234'
} } });
check([ denied.ok, denied.wifi_profile_source, glob_opt('enabled'), global.__sync, global.__sched_reload ],
      [ false, null, '0', 0, 0 ], 'failed commit reports no new profile and skips Wi-Fi and schedule updates');
check([ paused(), readfile(D + '/guest-end') ], [ '1', 'active' ], 'failed commit keeps legacy pause and guest timer');
check([ quick({}).ok, paused(), readfile(D + '/guest-end') ], [ true, null, null ],
      'successful retry resumes the controller and clears the guest timer');

/* Quick Setup sends the whole array even on an unrelated main SSID edit. */
const tagged_bss =
	"config bss 'printer'\n option ssid 'Printer'\n option encryption 'none'\n option band '2g'\n" +
	"config bss 'equipment'\n option ssid 'Equipment'\n option band '5g'\n option encryption 'psk2'\n" +
	" option passphrase 'equipment-pw'\n option vlan_id '20'\n option isolate '1'\n option custom 'keep'\n" +
	"config ap_group 'lab'\n list profiles 'equipment'\n";
const bss_option = (id, k) => cursor(D + '/etc', D + '/save').get('zmesh', id, k);
const previous_form = (rows) => map(rows, (x) => ({
	ssid: x.ssid, encryption: x.encryption, key: x.key, band: x.band,
	enabled: x.enabled, hidden: x.hidden, isolate: x.isolate
}));
conf(tagged_bss);
const old_form = previous_form(m.get_config.call({}).extra_bss);
check([ quick({ ssid: 'NewMain', extra_bss: old_form }).ok, glob_opt('ssid'),
        bss_option('equipment', 'vlan_id'), bss_option('equipment', 'custom'),
        bss_option('printer', 'ssid'), bss_option('lab', 'profiles') ],
      [ true, 'NewMain', '20', 'keep', 'Printer', [ 'equipment' ] ],
      'legacy form preserves a tagged network and its group when only the main SSID changes');
check([ quick({ enabled: false, extra_bss: old_form }).ok, bss_option('equipment', 'vlan_id') ],
      [ true, '20' ], 'turning off Mesh preserves the old BSS list');
conf(tagged_bss);
check([ quick({ ssid: 'NewMain' }).ok, bss_option('equipment', 'vlan_id') ],
      [ true, '20' ], 'omitting the list leaves the tagged networks alone');
conf(tagged_bss);
const saved_bss = m.get_config.call({}).extra_bss;
check([ saved_bss[1].section, saved_bss[1].vlan_id ], [ 'equipment', 20 ], 'Quick Setup can identify the tagged section');
for (let value in [
	[], [ old_form[0] ], [ old_form[1], old_form[0] ],
	[ saved_bss[0], saved_bss[0] ],
	[ { ...saved_bss[1], section: 'lab' } ],
	[ { ...saved_bss[1], vlan_id: 30 } ],
	[ null, saved_bss[1] ]
]) {
	conf(tagged_bss);
	const before = readfile(D + '/etc/zmesh');
	check([ quick({ ssid: 'NotSaved', extra_bss: value }).ok, readfile(D + '/etc/zmesh') == before ],
	      [ false, true ], 'unidentified, duplicate or mismatched BSS edits leave the entire config unchanged');
}
conf(tagged_bss);
const edited_bss = { ...saved_bss[1], ssid: 'Renamed', key: 'fixture-new-key' };
check([ quick({ extra_bss: [ edited_bss ], removed_bss: [ 'printer' ] }).ok,
        bss_option('equipment', 'ssid'), bss_option('equipment', 'vlan_id'),
        bss_option('equipment', 'custom'), bss_option('equipment', 'isolate'),
        bss_option('equipment', 'key') == 'fixture-new-key', bss_option('equipment', 'passphrase') == null,
        bss_option('printer', 'ssid') == null ],
      [ true, 'Renamed', '20', 'keep', '1', true, true, true ],
      'removing a preceding slot and editing keeps the VLAN on its own section');
check([ quick({ extra_bss: [], removed_bss: [ 'equipment' ] }).ok, bss_option('equipment', 'vlan_id') ],
      [ false, '20' ], 'do not remove the last network bound to a group');
conf(split(tagged_bss, 'config ap_group')[0]);
check([ quick({ extra_bss: [], removed_bss: [ 'printer', 'equipment' ] }).ok, bss_option('equipment', 'ssid') == null ],
      [ true, true ], 'explicit removal of a named tagged BSS');
conf("config ap_group 'bss_1'\n option name 'Occupied'\n");
check([ quick({ extra_bss: [ old_form[0] ] }).ok, bss_option('bss_1', 'name') ],
      [ false, 'Occupied' ], 'never overwrite a same-name section of another type');
conf();
check([ quick({ extra_bss: old_form }).ok, bss_option('bss_2', 'ssid'),
        quick({ extra_bss: [] }).ok, bss_option('bss_1', 'ssid') == null ],
      [ true, 'Equipment', true, true ], 'ordinary Quick Setup rows can still be added and removed');

const one_slot = "config bss 'bss_1'\n option ssid 'Existing'\n option encryption 'none'\n";
conf(one_slot);
check([ quick({ extra_bss: [], removed_bss: [] }).ok, bss_option('bss_1', 'ssid') ],
      [ false, 'Existing' ], 'a stale page cannot implicitly delete a new slot');
for (let binding in [ "list profiles 'bss_1'", "option profiles 'missing bss_1'" ]) {
	const group = "config ap_group 'default'\n " + binding + "\n";
	conf(one_slot + group);
	check([ quick({ extra_bss: [ old_form[0] ], removed_bss: [ 'bss_1' ] }).ok, bss_option('bss_1', 'ssid') ],
	      [ false, 'Existing' ], 'a new BSS must not inherit a previous group assignment');
	conf(group);
	const added = quick({ extra_bss: [ old_form[0] ], removed_bss: [] });
	check([ added.ok, added.extra_bss_sections, bss_option('bss_2', 'ssid') ],
	      [ true, [ 'bss_2' ], 'Printer' ], 'reserve an absent group member and report the actual new section');
}
conf(tagged_bss + "config bss 'bss_3'\n option ssid 'Third'\n option encryption 'none'\n");
const mixed_bss = m.get_config.call({}).extra_bss;
mixed_bss[2].ssid = 'OnlyChanged';
check([ quick({ extra_bss: mixed_bss, removed_bss: [] }).ok, bss_option('bss_3', 'ssid'),
        bss_option('equipment', 'passphrase') == 'equipment-pw', bss_option('equipment', 'key') == null ],
      [ true, 'OnlyChanged', true, true ], 'editing one row does not rewrite another row or its credential alias');

/* Older configurations can carry both aliases. Tagged BSS use the AC
 * compiler, while the ordinary local sync path reads key first. */
const alias_bss = replace(tagged_bss, " option passphrase 'equipment-pw'",
	" option key 'legacy-pw'\n option passphrase 'equipment-pw'");
for (let tagged in [ true, false ]) {
	conf(tagged ? alias_bss : replace(alias_bss, " option vlan_id '20'\n", ''));
	const renamed = m.get_config.call({}).extra_bss;
	const legacy = previous_form(renamed);
	check(quick({ ssid: 'FreshMain', extra_bss: legacy }).ok, true,
	      'a cached page can submit unchanged rows from a newer RPC');
	legacy[1].key = 'different-pw';
	if (tagged)
		check(quick({ extra_bss: legacy }).ok, false, 'old clients cannot edit a named VLAN implicitly');
	legacy[1].key = 'legacy-pw';
	check([ renamed[1].key == (tagged ? 'equipment-pw' : 'legacy-pw'),
	        quick({ ssid: 'NewMain', extra_bss: legacy }).ok ],
	      [ true, true ], 'match the active password source and accept unchanged old forms');
	renamed[1].ssid = 'RenamedOnly';
	check([ quick({ extra_bss: renamed, removed_bss: [] }).ok,
	        bss_option('equipment', 'ssid'), bss_option('equipment', 'key') == 'legacy-pw',
	        bss_option('equipment', 'passphrase') == 'equipment-pw' ],
	      [ true, 'RenamedOnly', true, true ], 'a rename alone keeps both credential aliases');
	renamed[1].key = 'changed-pw';
	check([ quick({ extra_bss: renamed, removed_bss: [] }).ok,
	        bss_option('equipment', 'key') == 'changed-pw', bss_option('equipment', 'passphrase') == null ],
	      [ true, true, true ], 'an explicit password edit replaces both aliases');
}

/* A rename must not normalize options owned by an imported profile. */
for (let enc in [ 'wpa3', 'psk2+sae', 'owe', 'psk-mixed', 'psk2+ccmp' ]) {
	const tagged = !(enc in [ 'psk-mixed', 'psk2+ccmp' ]);
	let imported = replace(tagged_bss, " option isolate '1'", " option enabled 'false'\n option hidden 'true'\n option isolate 'on'");
	imported = replace(imported, "option encryption 'psk2'", "option encryption '" + enc + "'");
	if (!tagged)
		imported = replace(imported, " option vlan_id '20'\n", '');
	if (enc == 'owe')
		imported = replace(imported, " option passphrase 'equipment-pw'\n", '');
	conf(imported);
	const entries = m.get_config.call({}).extra_bss;
	check(m.get_dashboard.call({}).extra_bss_count, tagged ? 1 : 2, 'count the active networks for ' + enc);
	const b = entries[1];
	check([ b.enabled, b.hidden, b.isolate, b.encryption ],
	      [ !tagged, tagged, tagged, enc == 'wpa3' ? 'sae' : (enc == 'psk2+sae' ? 'sae-mixed' : enc) ],
	      'show imported BSS options as applied: ' + enc);
	const older = previous_form(entries);
	older[1] = { ...older[1], enabled: true, hidden: false, isolate: false, encryption: 'psk2' };
	check(quick({ ssid: 'NewMain', extra_bss: older }).ok, true, 'accept unchanged legacy fields for ' + enc);
	b.ssid = 'RenameOnly';
	check([ quick({ extra_bss: entries, removed_bss: [] }).ok, bss_option('equipment', 'ssid'),
	        bss_option('equipment', 'enabled'), bss_option('equipment', 'hidden'),
	        bss_option('equipment', 'isolate'), bss_option('equipment', 'encryption') ],
	      [ true, 'RenameOnly', 'false', 'true', 'on', enc ], 'rename preserves imported BSS options: ' + enc);
	b.enabled = !b.enabled;
	b.isolate = !b.isolate;
	b.encryption = enc == 'wpa3' ? 'sae-mixed' : 'sae';
	b.key = 'fixture-new-key';
	check([ quick({ extra_bss: entries, removed_bss: [] }).ok, bss_option('equipment', 'enabled'),
	        bss_option('equipment', 'isolate'), bss_option('equipment', 'hidden'), bss_option('equipment', 'encryption') ],
	      [ true, tagged ? '1' : '0', tagged ? '0' : '1', 'true', enc == 'wpa3' ? 'sae-mixed' : 'sae' ], 'explicit edits still apply: ' + enc);
}

const hex_psk = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
conf("config bss 'bss_1'\n option ssid 'Device'\n option encryption 'psk2'\n option key '" + hex_psk + "'\n");
const psk_edit = m.get_config.call({}).extra_bss;
psk_edit[0].ssid = 'RenamedPSK';
check([ quick({ extra_bss: psk_edit, removed_bss: [] }).ok,
        bss_option('bss_1', 'ssid'), bss_option('bss_1', 'key') == hex_psk ],
      [ true, 'RenamedPSK', true ], 'keep a local raw PSK on an unrelated edit');
psk_edit[0].encryption = 'sae';
check(quick({ extra_bss: psk_edit, removed_bss: [] }).ok, false, 'do not reuse an old raw PSK as a new SAE password');

conf("config bss 'bss_1'\n option vlan_id '20'\n option ssid ' Desk '\n option encryption 'psk2'\n option passphrase '" + hex_psk + "'\n");
const tagged_psk = m.get_config.call({}).extra_bss;
tagged_psk[0].isolate = true;
check([ quick({ extra_bss: tagged_psk, removed_bss: [] }).ok, bss_option('bss_1', 'ssid') ],
      [ true, ' Desk ' ], 'leave the original SSID spelling alone when editing isolation');
tagged_psk[0].ssid = ' NewDesk ';
const trimmed = quick({ extra_bss: tagged_psk, removed_bss: [] });
check([ trimmed.ok, trimmed.extra_bss_ssids, bss_option('bss_1', 'ssid'), bss_option('bss_1', 'passphrase') == hex_psk ],
      [ true, [ 'NewDesk' ], 'NewDesk', true ], 'report the normalized SSID and preserve a tagged raw PSK');
tagged_psk[0].encryption = 'sae-mixed';
check(quick({ extra_bss: tagged_psk, removed_bss: [] }).ok, false, 'a tagged raw PSK cannot be carried over to mixed SAE');

exit(fails ? 1 : 0);

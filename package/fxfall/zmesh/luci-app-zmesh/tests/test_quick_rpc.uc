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

/* 5. Failing the main commit must leave the existing service and timers alone. */
const failed = loadstring(replace(rpc, /uci\.commit\('zmesh'\)/g, 'false'))()['luci.zmesh'];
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

exit(fails ? 1 : 0);

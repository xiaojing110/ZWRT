'use strict';
/* M6 RPC Counter-Proof Suite for luci.zmesh Enterprise AC v3.1 methods */
import { readfile, writefile } from 'fs';
import { cursor } from 'uci';

const m = loadfile(ARGV[0])()['luci.zmesh'];
const D = ARGV[1];
let fails = 0;

function check(cond, what) {
	print((cond ? 'ok    ' : 'FAIL  ') + what + '\n');
	if (!cond) fails++;
}

writefile(D + '/etc/zmesh', "config zmesh 'global'\n\toption enabled '1'\n\toption role 'controller'\n\toption ssid 'ZTE-Legacy'\n\toption passphrase 'LegacySecret88'\n\toption encryption 'sae-mixed'\n");

/* 1. FG-AC-16 legacy synthesis + zero passphrase leakage in get_ac_overview */
let ov = m.get_ac_overview.call({});
check(ov.ok === true && length(ov.uci_profiles) == 1 && ov.uci_profiles[0].ssid == 'ZTE-Legacy', 'FG-AC-16 legacy profile synthesized');
check(ov.uci_profiles[0].has_passphrase === true && ov.uci_profiles[0].passphrase == null, 'zero plaintext passphrase leak in get_ac_overview');

/* Exercise explicit legacy settings independently of the model's default. */
const initial = readfile(D + '/etc/zmesh');
const flat = (extra) => {
	writefile(D + '/etc/zmesh', "config zmesh 'global'\n option ssid '1234567890123456789012345678家'\n" +
	          " option passphrase 'LegacySecret88'\n option encryption 'sae-mixed'\n" + extra);
	return m.get_ac_overview.call({});
};
const unified = flat(" option smart_connect '1'\n option ssid_5gh 'Ignored'\n");
check(length(unified.uci_profiles) == 1 && unified.uci_profiles[0].bands == '2g 5g 5gh 6g', 'smart connect ignores stale high-band options');
const separate = flat(" option smart_connect '0'\n");
const five = separate.uci_profiles[1] || {};
check(length(separate.uci_profiles) == 2 && separate.uci_profiles[0].bands == '2g' &&
      five.id == 'corp_5g' && five.bands == '5g 5gh 6g' && five.ssid == '1234567890123456789012345678-5G',
      'auto suffix keeps a complete UTF-8 prefix and all upper bands');
check(five.has_passphrase === true && five.passphrase == null, '5g reports key presence only');
const tri = flat(" option smart_connect '0'\n option ssid_5g 'Five'\n option ssid_5gh 'High'\n" +
                 " option key_5gh 'LegacyHigh88'\n option encryption_5gh 'none'\n");
const high = tri.uci_profiles[2] || {};
check(length(tri.uci_profiles) == 3 && tri.uci_profiles[1].bands == '5g' && high.id == 'corp_5gh' &&
      high.ssid == 'High' && high.bands == '5gh 6g' && high.encryption == 'none' && high.has_passphrase === false &&
      high.passphrase == null && join(' ', tri.uci_groups[0].profiles) == 'corp_main corp_5g corp_5gh',
      'split high band owns 5gh and 6g in the default group and ignores a stale key on open Wi-Fi');
const choose_five = m.save_ac_group.call({ args: { payload: {
	id: 'one_radio', name: 'One radio', profiles: [ 'corp_5g' ]
} } });
check(choose_five.ok && cursor(D + '/etc').get('zmesh', 'global', '_split_5gh_groups') == '1' &&
      join(' ', cursor(D + '/etc').get('zmesh', 'one_radio', 'profiles')) == 'corp_5g',
      'explicit 5g-only choice survives a subsequent split-group migration');
const secured = flat(" option smart_connect '0'\n option ssid_5gh 'High'\n option encryption_5gh 'psk2'\n" +
                     " option key_5gh 'LegacyHigh88'\n");
const secured_high = secured.uci_profiles[2] || {};
check(secured_high.encryption == 'psk2' && secured_high.has_passphrase === true && secured_high.passphrase == null,
      'encrypted high band reports key presence only');

/* networks.js sends the existing ID and an empty password to keep the key. */
function edit_profile(prof, changes, rpc) {
	return (rpc || m).save_ac_profile.call({ args: { payload: {
		id: prof.id, enabled: prof.enabled, ssid: prof.ssid, encryption: prof.encryption,
		passphrase: '', keep_passphrase: prof.has_passphrase, vlan_id: prof.vlan_id,
		bands: prof.bands, l2_isolate: prof.l2_isolate, hidden: prof.hidden,
		roam_11k: prof.roam_11k, roam_11v: prof.roam_11v, roam_11r: prof.roam_11r,
		auto_subnet: false, subnet_cidr: '', up_limit_kbps: 0, down_limit_kbps: 0, ...changes
	} } });
}
const opt = (section, key) => cursor(D + '/etc').get('zmesh', section, key);
const networks = " option smart_connect '0'\n option ssid_5g 'Five'\n option key_5g 'FiveSecret99'\n" +
	" option ssid_5gh 'High'\n option encryption_5gh 'psk2'\n option passphrase_5gh 'LegacyHigh88'\n" +
	" option key_5gh 'Obsolete99'\n option guest_enabled '1'\n option guest_ssid 'Visitors'\n" +
	" option iot_enabled '1'\n option iot_ssid 'Devices'\nconfig bss 'extra1'\n option ssid 'Extra'\n" +
	"config ap_group 'default'\n list profiles 'corp_5gh'\n list profiles 'extra1'\n";
const original = flat(networks).uci_profiles[2];
const untouched = readfile(D + '/etc/zmesh');
writefile(D + '/ctl.args', '');
check(edit_profile(original, {}).ok && readfile(D + '/etc/zmesh') == untouched,
      'saving a synthesized row without changes does not rewrite the configuration');
for (let change in [ { vlan_id: 20 }, { bands: '2g' }, { enabled: false }, { l2_isolate: true },
                     { hidden: true }, { roam_11r: '1' }, { roam_11v: false }, { down_limit_kbps: 128 },
                     { passphrase: 'short', keep_passphrase: false } ]) {
	const rejected = edit_profile(original, change);
	check(!rejected.ok && length(rejected.error || '') > 0 && readfile(D + '/etc/zmesh') == untouched,
	      'unsupported or invalid flat edit is atomic: ' + keys(change)[0]);
}
const failed_commit = loadstring(replace(readfile(ARGV[0]), /uci\.commit\('zmesh'\)/g, 'false'))()['luci.zmesh'];
check(!edit_profile(original, { ssid: 'Failed' }, failed_commit).ok &&
      readfile(D + '/etc/zmesh') == untouched && readfile(D + '/ctl.args') == '',
      'a failed flat edit leaves the original data and daemon untouched');
const renamed = edit_profile(original, { ssid: 'Upper' });
const after_edit = m.get_ac_overview.call({});
check(renamed.ok && renamed.id == 'corp_5gh' && length(after_edit.uci_profiles) == 3 &&
      after_edit.uci_profiles[2].synthesized && after_edit.uci_profiles[2].ssid == 'Upper' &&
      after_edit.uci_profiles[2].has_passphrase && opt('global', 'passphrase_5gh') == 'LegacyHigh88',
      'editing the high SSID with a blank password keeps its effective legacy key');
check(opt('global', 'ssid') == '1234567890123456789012345678家' && opt('global', 'passphrase') == 'LegacySecret88' &&
      opt('global', 'ssid_5g') == 'Five' && opt('global', 'key_5g') == 'FiveSecret99' &&
      opt('global', 'guest_ssid') == 'Visitors' && opt('global', 'iot_ssid') == 'Devices' &&
      opt('extra1', 'ssid') == 'Extra' && join(' ', opt('default', 'profiles')) == 'corp_5gh extra1',
      'the other bands, guest, IoT, extra BSS and explicit group are preserved');
check(edit_profile(after_edit.uci_profiles[2], { passphrase: 'Changed99', keep_passphrase: false }).ok &&
      opt('global', 'key_5gh') == 'Changed99' && opt('global', 'passphrase_5gh') == null,
      'an explicit high-band password replaces the legacy alias');
check(edit_profile(after_edit.uci_profiles[2], { encryption: 'none' }).ok &&
      opt('global', 'key_5gh') == null && opt('global', 'passphrase_5gh') == null &&
      opt('global', 'encryption_5gh') == 'none' && opt('global', 'key_5g') == 'FiveSecret99',
      'opening the high band clears only its own password');
const inherited = flat(" option smart_connect '0'\n option ssid_5gh 'Upper'\n").uci_profiles;
check(edit_profile(inherited[0], { ssid: 'NewMain', passphrase: 'NewMainPass', keep_passphrase: false }).ok &&
      opt('global', 'ssid_5g') == '1234567890123456789012345678-5G' && opt('global', 'key_5g') == 'LegacySecret88',
      'changing the main name and key retains the inherited 5G values');
check(edit_profile(inherited[1], { encryption: 'none' }).ok &&
      opt('global', 'encryption_5gh') == 'sae-mixed' && opt('global', 'key_5gh') == 'LegacySecret88',
      'opening the 5G band preserves an encrypted high band that inherited its key');
const mixed_opts = " option smart_connect '0'\n option encryption_5g 'none'\n" +
	" option ssid_5gh 'Upper'\n option encryption_5gh 'psk2'\n";
const mixed_rows = flat(mixed_opts).uci_profiles;
check(!mixed_rows[1].has_passphrase && mixed_rows[2].has_passphrase && mixed_rows[2].passphrase == null &&
      edit_profile(mixed_rows[2], { ssid: 'Renamed' }).ok && opt('global', 'ssid_5gh') == 'Renamed',
      'a secured upper band can keep its key through an open 5G sibling');
check(edit_profile(mixed_rows[0], { passphrase: 'NewMainPass', keep_passphrase: false }).ok &&
      opt('global', 'key_5g') == null && opt('global', 'key_5gh') == 'LegacySecret88',
      'changing the main key preserves the upper band without giving open 5G a key');
const mixed_alias = flat(mixed_opts + " option passphrase_5g 'PriorBand77'\n").uci_profiles;
check(edit_profile(mixed_alias[1], { ssid: 'Open' }).ok &&
      opt('global', 'passphrase_5g') == null && opt('global', 'key_5gh') == 'PriorBand77',
      'renaming an open band preserves an upper band that used its old alias');
const one = flat(" option smart_connect '1'\n").uci_profiles[0];
check(!edit_profile(original, { ssid: 'Stale' }).ok && opt('global', 'ssid_5gh') == null,
      'a stale high-band form cannot create a profile after a merge');
check(edit_profile(one, { ssid: 'Home' }).ok && opt('global', 'ssid') == 'Home' &&
      opt('global', 'ssid_5g') == null, 'editing a unified network keeps a single synthesized row');

writefile(D + '/etc/zmesh', initial);

/* 2. save_ac_profile + VLAN 20 L3 auto_subnet */
let sp = m.save_ac_profile.call({ args: { payload: {
	id: 'guest_v20', ssid: 'ZTE-Guest-V20', encryption: 'psk2', passphrase: 'GuestPass2026',
	vlan_id: 20, bands: '2g 5g', l2_isolate: true, auto_subnet: true, subnet_cidr: '192.168.20.1/24'
} } });
check(sp.ok === true && sp.id == 'guest_v20', 'save_ac_profile creates VLAN 20 profile');
let bad_vid = m.save_ac_profile.call({ args: { payload: { ssid: 'Bad', encryption: 'none', vlan_id: 4095 } } });
check(bad_vid.ok === false, 'save_ac_profile rejects VLAN 4095');

/* Edit stored rows using the networks.js payload, which has no kind field. */
const role_field = (section, key) => cursor(D + '/etc').get('zmesh', section, key);
check(role_field('guest_v20', 'kind') == 'vlan', 'a newly created tagged network defaults to vlan');
const before_roles = readfile(D + '/etc/zmesh');
const save_profile = (payload) => m.save_ac_profile.call({ args: { payload } });
writefile(D + '/etc/zmesh', "config zmesh 'global'\n option default_group 'campus'\n option ssid 'Home'\n" +
	"config wlan_profile 'visitors'\n option kind 'guest'\n option ssid 'Visitors'\n option encryption 'none'\n" +
	"config wlan_profile 'devices'\n option kind 'iot'\n option ssid 'Devices'\n option vlan_id '30'\n option passphrase 'DevicesPass'\n" +
	"config wlan_profile 'lab'\n option kind 'extra'\n option ssid 'Lab'\n option enabled '0'\n option encryption 'none'\n" +
	"config ap_group 'campus'\n list profiles 'visitors'\n list profiles 'lab'\n");
const stored = m.get_ac_overview.call({}).uci_profiles;
check(length(stored) == 3, 'three stored roles are available for editing');
for (let profile in stored) {
	const new_ssid = profile.ssid + '-new';
	const saved = save_profile({
		id: profile.id, enabled: profile.enabled, ssid: new_ssid, encryption: profile.encryption,
		passphrase: '', keep_passphrase: profile.has_passphrase, vlan_id: profile.vlan_id,
		bands: profile.bands, l2_isolate: profile.l2_isolate, hidden: profile.hidden,
		roam_11k: profile.roam_11k, roam_11v: profile.roam_11v, roam_11r: profile.roam_11r,
		auto_subnet: false, subnet_cidr: '', down_limit_kbps: 0, up_limit_kbps: 0
	});
	check(saved.ok && role_field(profile.id, 'ssid') == new_ssid && role_field(profile.id, 'kind') == profile.kind,
	      'editing without kind retains ' + profile.kind);
}
check(role_field('devices', 'passphrase') == 'DevicesPass' && role_field('lab', 'enabled') == '0' &&
      join(' ', role_field('campus', 'profiles')) == 'visitors lab', 'editing retains keys, disabled state and explicit bindings');
const office = { id: 'office', ssid: 'Office', bands: '2g 5g', encryption: 'none', vlan_id: 0 };
check(save_profile(office).ok && role_field('office', 'kind') == 'primary' &&
      save_profile({ ...office, vlan_id: 20 }).ok && role_field('office', 'kind') == 'vlan' &&
      save_profile(office).ok && role_field('office', 'kind') == 'primary',
      'new and existing ordinary profiles follow the selected VLAN');
check(save_profile({ ...office, id: 'visitors', kind: 'extra' }).ok && role_field('visitors', 'kind') == 'extra' &&
      join(' ', role_field('campus', 'profiles')) == 'visitors lab office' && role_field('global', 'ssid') == 'Home',
      'an explicit kind overrides the previous role and only new profiles join the default group');
writefile(D + '/etc/zmesh', before_roles);

/* 3. save_ac_group + soft load balance + default non-deletable guard */
let sg = m.save_ac_group.call({ args: { payload: {
	id: 'floor2', name: '2F Office', profiles: [ 'guest_v20' ], balance_enable: true, soft_max_sta: 28, chan_util_limit: 70
} } });
check(sg.ok === true && sg.id == 'floor2', 'save_ac_group creates floor2 group');
check(m.delete_ac_group.call({ args: { payload: { id: 'default' } } }).ok === false, 'delete_ac_group refuses deleting default group');

/* 4. save_ac_node offline pre-provision + FG-AC-05 anti-lockout uplink VLAN rejection */
writefile(D + '/ac_overview.json', '{"jsonrpc":"2.0","result":{"generation":3,"online_nodes":1,"active_wids_alerts":1,' +
	'"devices":[{"al_mac":"02:5a:00:00:00:10","name":"AP1","online":true,"ports":[' +
	'{"slot":1,"ifname":"lan1","role":"uplink","is_uplink":true,"up":true,"speed_mbps":2500},' +
	'{"slot":2,"ifname":"lan2","role":"lan","is_uplink":false,"up":true,"speed_mbps":1000}]}],' +
	'"wids_alerts":[{"rogue_bssid":"de:ad:be:ef:00:01","spoofed_ssid":"ZTE-Guest-V20","channel":36,"rssi_dbm":-50,"consecutive_hits":2,"active":true,"acknowledged":false}]}}');

let lock_rej = m.save_ac_node.call({ args: { payload: {
	al_mac: '02:5a:00:00:00:10', group_id: 'floor2', port_vlans: [ 'lan1:access:pvid=20' ]
} } });
check(lock_rej.ok === false, 'FG-AC-05: save_ac_node refuses rewriting uplink port lan1 VLAN');

let lan_ok = m.save_ac_node.call({ args: { payload: {
	al_mac: '02:5a:00:00:00:10', alias: '2F-East', group_id: 'floor2', port_vlans: [ 'lan2:access:pvid=20' ],
	poe_pse_node: 'local', poe_port: 3, poe_watchdog: true
} } });
check(lan_ok.ok === true, 'save_ac_node accepts access port lan2 VLAN & PoE watchdog');

let pre_ok = m.save_ac_node.call({ args: { payload: {
	al_mac: '02:99:00:00:00:88', alias: 'Offline-Warehouse', group_id: 'floor2'
} } });
check(pre_ok.ok === true, 'save_ac_node pre-provisions offline AP');

ov = m.get_ac_overview.call({});
check(length(ov.devices) == 2 && ov.active_wids_alerts == 1, 'get_ac_overview merges 1 online + 1 offline pre-provisioned AP');

/* 5. save_ac_guard + RRM / PoE / WIDS RPC forwarding */
let gd = m.save_ac_guard.call({ args: { payload: {
	mgmt_vlan: 1, acl_mode: 'deny', acl_macs: '02:11:22:33:44:55 02:aa:bb:cc:dd:ee\n02:33:44:55:66:77', wids_passive_enable: true, poe_watchdog_max_resets_24h: 3
} } });
check(gd.ok === true && gd.acl_count == 3, 'CP-FINAL-02: save_ac_guard splits space+newline separated unicast MAC ACLs cleanly');
check(m.ac_rrm_plan.call({ args: { payload: { allow_dfs: false, apply: true } } }).ok === true, 'ac_rrm_plan dispatches cleanly');
check(m.ac_poe_action.call({ args: { payload: { action: 'cycle', target: '02:5a:00:00:00:10' } } }).ok === true, 'ac_poe_action dispatches cleanly');
check(m.ac_wids_ack.call({ args: { payload: { bssid: 'de:ad:be:ef:00:01' } } }).ok === true, 'ac_wids_ack dispatches cleanly');

exit(fails ? 1 : 0);

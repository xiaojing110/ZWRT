#!/usr/bin/env ucode
'use strict';
/*
 * SPDX-License-Identifier: GPL-2.0-only
 * zmesh-compile-cfg.uc — Deterministic UCI (v3 4-layer + v1 legacy fallback)
 *                        compiler producing /var/run/zmesh/desired_ac.json (0600).
 *
 * Zero rpcd ubus self-calls (FG-AC-14); uses direct libuci cursor + fs module.
 */
const uci_mod = require('uci');
const fs = require('fs');
const cursor = uci_mod.cursor;

let out_path = '/var/run/zmesh/desired_ac.json';
let uci_dir = '';
let to_stdout = false;
let migrate_groups = false;
let materialize = false;

for (let i = 0; i < length(ARGV); i++) {
	if (ARGV[i] == '--materialize-flat') {
		materialize = true;
	} else if (ARGV[i] == '--migrate-flat-groups') {
		migrate_groups = true;
	} else if (ARGV[i] == '--stdout') {
		to_stdout = true;
	} else if (ARGV[i] == '--out' && i + 1 < length(ARGV)) {
		out_path = ARGV[++i];
	} else if (ARGV[i] == '--uci-dir' && i + 1 < length(ARGV)) {
		uci_dir = ARGV[++i];
	}
}

const confdir = length(uci_dir) ? uci_dir : getenv('ZMESH_UCI_CONFDIR');
const uci = confdir ? cursor(confdir) : cursor();

function as_bool(v, def) {
	if (v == null || v === '')
		return def;
	const s = lc(trim('' + v));
	if (s in [ '0', 'false', 'off', 'no', 'disabled' ])
		return false;
	if (s in [ '1', 'true', 'on', 'yes', 'enabled' ])
		return true;
	return def;
}

function as_u32(v, def) {
	if (v == null || v === '')
		return def;
	const s = trim('' + v);
	if (!match(s, /^[0-9]+$/))
		return def;
	return +s;
}

function utf8_prefix(s, bytes) {
	if (length(s) <= bytes)
		return s;
	while (bytes > 0 && (ord(s, bytes) & 0xc0) == 0x80)
		bytes--;
	return substr(s, 0, bytes);
}

function as_list(v) {
	if (type(v) == 'array')
		return filter(map(v, (x) => trim('' + x)), (x) => length(x) > 0);
	if (v == null)
		return [];
	return filter(split(trim('' + v), /[ \t\r\n]+/), (x) => length(x) > 0);
}

if (!uci.load('zmesh')) {
	warn('zmesh-compile-cfg: failed to load zmesh UCI config\n');
	exit(1);
}

const g = uci.get_all('zmesh', 'global') || {};
const bridge = trim('' + (g.bridge || 'br-lan'));
const mgmt_vlan = as_u32(g.mgmt_vlan, 1) || 1;
const base_mdid = lc(trim('' + (g.base_mobility_domain || g.mobility_domain || '5a4d')));
const default_group = trim('' + (g.default_group || 'default'));

const profiles = [];
uci.foreach('zmesh', 'wlan_profile', (s) => {
	const id = s['.name'] || `prof_${length(profiles) + 1}`;
	const ssid = trim('' + (s.ssid || ''));
	if (!length(ssid))
		return;
	push(profiles, {
		id,
		enabled: as_bool(s.enabled, true),
		ssid,
		passphrase: '' + (s.passphrase ?? s.key ?? ''),
		encryption: trim('' + (s.encryption || 'sae-mixed')),
		vlan_id: as_u32(s.vlan_id, 0),
		bands: trim('' + (s.bands || '2g 5g 5gh 6g')),
		hidden: as_bool(s.hidden, false),
		l2_isolate: as_bool(s.l2_isolate ?? s.isolate, false),
		roam_11k: as_bool(s.roam_11k, true),
		roam_11v: as_bool(s.roam_11v, true),
		roam_11r: trim('' + (s.roam_11r ?? 'auto')),
		up_limit_kbps: as_u32(s.up_limit_kbps, 0),
		down_limit_kbps: as_u32(s.down_limit_kbps, 0),
		auto_subnet: as_bool(s.auto_subnet, false),
		subnet_cidr: trim('' + (s.subnet_cidr || '')),
		legacy_l2_ok: as_bool(s.legacy_l2_ok, false),
		kind: trim('' + (s.kind || 'primary'))
	});
});

/* FG-AC-16: Idempotent synthesis from legacy v1 global + bss if no wlan_profile exists */
const flat = (length(profiles) == 0);
if ((materialize || migrate_groups) && (!flat || uci.get_first('zmesh', 'wlan_profile') != null))
	exit(0);

if (flat) {
	/* Older installations may omit the default names used by 90-zmesh-migrate. */
	if (materialize) {
		if (g.guest_ssid == null)
			g.guest_ssid = 'ZMesh-Guest';
		if (g.iot_ssid == null)
			g.iot_ssid = 'ZMesh-IoT';
	}
	const ssid = trim('' + (g.ssid || ''));
	const key = '' + (g.passphrase || g.key || '');
	const enc = trim('' + (g.encryption || 'sae-mixed'));
	const untouched = (ssid == 'ZMesh' && length(key) == 0 && enc != 'none');
	/* A disabled, synthesized placeholder is not an administrator's AC
	 * template. Keep Quick Setup free to configure the primary network. */
	if ((materialize || migrate_groups) && (!length(ssid) || untouched))
		exit(0);
	const smart = as_bool(g.smart_connect, true);
	const r11k = as_bool(g.roam_11k, true);
	const r11v = as_bool(g.roam_11v, true);
	const r11r = trim('' + (g.roam_11r ?? 'auto'));
	const hidden = as_bool(g.hidden, false);

	if (length(ssid) > 0) {
		push(profiles, {
			id: 'corp_main',
			enabled: !untouched,
			ssid,
			passphrase: enc == 'none' ? '' : key,
			encryption: enc,
			vlan_id: 0,
			bands: smart ? '2g 5g 5gh 6g' : '2g',
			hidden,
			l2_isolate: false,
			roam_11k: r11k,
			roam_11v: r11v,
			roam_11r: r11r,
			up_limit_kbps: 0,
			down_limit_kbps: 0,
			auto_subnet: false,
			subnet_cidr: '',
			legacy_l2_ok: true,
			kind: 'primary'
		});
		if (!smart) {
			const sfx = utf8_prefix(trim('' + (g.essid_suffix || '')) || '-5G', 32);
			const s5 = trim('' + (g.ssid_5g || '')) || (utf8_prefix(ssid, 32 - length(sfx)) + sfx);
			const s5h = trim('' + (g.ssid_5gh || ''));
			const e5 = trim('' + (g.encryption_5g || '')) || enc;
			/* An open 5G profile must be keyless, but its raw fallback can
			 * still serve an encrypted upper band, as in split_band_resolve(). */
			const fallback5 = '' + (g.passphrase_5g || g.key_5g || key);
			const five = {
				id: 'corp_5g',
				enabled: !untouched,
				ssid: s5,
				passphrase: e5 == 'none' ? '' : fallback5,
				encryption: e5,
				vlan_id: 0,
				bands: length(s5h) ? '5g' : '5g 5gh 6g',
				hidden,
				l2_isolate: false,
				roam_11k: r11k,
				roam_11v: r11v,
				roam_11r: r11r,
				up_limit_kbps: 0,
				down_limit_kbps: 0,
				auto_subnet: false,
				subnet_cidr: '',
				legacy_l2_ok: true,
				kind: 'primary'
			};
			push(profiles, five);
			if (length(s5h)) {
				const e5h = trim('' + (g.encryption_5gh || '')) || e5;
				const k5h = (e5h == 'none') ? '' : ('' + (g.passphrase_5gh || g.key_5gh || fallback5));
				push(profiles, {
					...five,
					id: 'corp_5gh',
					ssid: s5h,
					encryption: e5h,
					passphrase: k5h,
					bands: '5gh 6g'
				});
			}
		}
	}

	if (as_bool(g.guest_enabled, false) && length(trim('' + (g.guest_ssid || ''))) > 0) {
		const gk = '' + (g.guest_key || g.guest_passphrase || '');
		push(profiles, {
			id: 'guest_net',
			enabled: true,
			ssid: trim('' + g.guest_ssid),
			passphrase: gk,
			encryption: length(gk) ? 'psk2' : 'none',
			vlan_id: 0,
			bands: '2g 5g',
			hidden: false,
			l2_isolate: true,
			roam_11k: r11k,
			roam_11v: r11v,
			roam_11r: '0',
			up_limit_kbps: 0,
			down_limit_kbps: 0,
			auto_subnet: false,
			subnet_cidr: '',
			legacy_l2_ok: true,
			kind: 'guest'
		});
	}

	if (as_bool(g.iot_enabled, false) && length(trim('' + (g.iot_ssid || ''))) > 0) {
		const ik = '' + (g.iot_key || g.iot_passphrase || '');
		push(profiles, {
			id: 'iot_net',
			enabled: true,
			ssid: trim('' + g.iot_ssid),
			passphrase: ik,
			encryption: length(ik) ? 'psk2' : 'none',
			vlan_id: 0,
			bands: '2g',
			hidden: false,
			l2_isolate: false,
			roam_11k: false,
			roam_11v: false,
			roam_11r: '0',
			up_limit_kbps: 0,
			down_limit_kbps: 0,
			auto_subnet: false,
			subnet_cidr: '',
			legacy_l2_ok: true,
			kind: 'iot'
		});
	}

	let bidx = 0;
	uci.foreach('zmesh', 'bss', (s) => {
		const bs = trim('' + (s.ssid || ''));
		if (!length(bs))
			return;
		if (length(profiles) >= 8) {
			/* A pre-existing full configuration must not lose an extra BSS.
			 * Retain its previous shared upper-band profile in that case. */
			if (profiles[2].id != 'corp_5gh' || profiles[2].kind != 'primary') {
				if (materialize) {
					warn('zmesh-compile-cfg: too many legacy networks to migrate\n');
					exit(1);
				}
				return;
			}
			warn('zmesh-compile-cfg: all eight profiles occupied, keeping 5gh and 6g on corp_5g\n');
			splice(profiles, 2, 1);
			profiles[1].bands = '5g 5gh 6g';
		}
		bidx++;
		const bband = (s.band == '2g' || s.band == '5g') ? s.band : '2g 5g';
		push(profiles, {
			id: s['.name'] || `extra_${bidx}`,
			enabled: as_bool(s.enabled, true),
			ssid: bs,
			/* Tagged BSS have always used the AC path, which prefers
			 * passphrase. Plain BSS use sync-local-wifi's key first. */
			passphrase: '' + (as_u32(s.vlan_id, 0)
				? (s.passphrase ?? s.key ?? '') : (s.key || s.passphrase || '')),
			encryption: trim('' + (s.encryption || 'psk2')),
			vlan_id: as_u32(s.vlan_id, 0),
			bands: bband,
			hidden: as_bool(s.hidden, false),
			l2_isolate: as_bool(s.isolate, false),
			roam_11k: r11k,
			roam_11v: r11v,
			roam_11r: '0',
			up_limit_kbps: 0,
			down_limit_kbps: 0,
			auto_subnet: false,
			subnet_cidr: '',
			legacy_l2_ok: true,
			kind: 'extra'
		});
	});
}

/* Before separate upper-band templates, a flat group's corp_5g also
 * covered 5gh and 6g. Only migrate old lists, never infer a binding from
 * the filtered, expanded default group during a normal compile. */
function migrate_upper_groups() {
	if (g._split_5gh_groups == '1')
		return false;

	const pending = [];
	let assigned = false;
	uci.foreach('zmesh', 'ap_group', (s) => {
		const ids = as_list(s.profiles);
		if ('corp_5gh' in ids)
			assigned = true;
		else if ('corp_5g' in ids)
			push(pending, { id: s['.name'], ids });
	});
	if (!length(pending))
		return false;

	/* An explicit upper-band assignment means other groups may deliberately
	 * be 5 GHz only. Remember this even if the assignment is later deleted. */
	if (!assigned) {
		for (let p in pending)
			if (!uci.set('zmesh', p.id, 'profiles', [ ...p.ids, 'corp_5gh' ]))
				exit(1);
	}
	if (!uci.set('zmesh', 'global', '_split_5gh_groups', '1'))
		exit(1);
	return true;
}

/* The first real wlan_profile disables synthesis for the entire controller.
 * Write the whole plan, including legacy bss sections, in a single transaction.
 * Leave AC-only fields (e.g. up_limit_kbps) unset on Quick Setup profiles. */
function materialize_profiles() {
	for (let p in profiles) {
		const old = uci.get('zmesh', p.id);
		if (p.kind == 'extra' ? old != 'bss' : old != null) {
			warn('zmesh-compile-cfg: a legacy profile name is already in use\n');
			exit(1);
		}
		if (!uci.set('zmesh', p.id, 'wlan_profile'))
			exit(1);
		for (let k in [ 'enabled', 'ssid', 'encryption', 'vlan_id', 'bands', 'hidden',
		                'l2_isolate', 'roam_11k', 'roam_11v', 'roam_11r', 'kind' ]) {
			const v = p[k];
			if (!uci.set('zmesh', p.id, k, type(v) == 'bool' ? (v ? '1' : '0') : '' + v))
				exit(1);
		}
		if (old == 'bss' && uci.get('zmesh', p.id, 'key') != null && !uci.delete('zmesh', p.id, 'key'))
			exit(1);
		if (p.encryption != 'none' && length(p.passphrase)) {
			if (!uci.set('zmesh', p.id, 'passphrase', p.passphrase))
				exit(1);
		} else if (uci.get('zmesh', p.id, 'passphrase') != null && !uci.delete('zmesh', p.id, 'passphrase'))
			exit(1);
	}

	const existing = uci.get('zmesh', default_group);
	if (existing == null) {
		let n = 0;
		uci.foreach('zmesh', 'ap_group', () => { n++; });
		if (n >= 8 || !uci.set('zmesh', default_group, 'ap_group') ||
		    !uci.set('zmesh', default_group, 'name', 'Default Campus Group') ||
		    !uci.set('zmesh', default_group, 'balance_enable', '0') ||
		    !uci.set('zmesh', default_group, 'soft_max_sta', '32') ||
		    !uci.set('zmesh', default_group, 'chan_util_limit', '75'))
			exit(1);
	} else if (existing != 'ap_group') {
		warn('zmesh-compile-cfg: the default group name is already in use\n');
		exit(1);
	}
	/* A missing list means all profiles. Preserve an explicit selection,
	 * including a single band or references to manually managed networks. */
	if (!length(as_list(uci.get('zmesh', default_group, 'profiles'))) &&
	    !uci.set('zmesh', default_group, 'profiles', map(profiles, (p) => p.id)))
		exit(1);
}

if (materialize || migrate_groups) {
	let changed = false;
	if (profiles[2]?.id == 'corp_5gh' && profiles[2].kind == 'primary' &&
	    profiles[1]?.id == 'corp_5g' && profiles[1].kind == 'primary') {
		print('split');
		changed = migrate_upper_groups();
	}
	if (materialize)
		materialize_profiles();
	if ((changed || materialize) && !uci.commit('zmesh'))
		exit(1);
	exit(0);
}

const prof_ids = map(profiles, (p) => p.id);
const groups = [];
uci.foreach('zmesh', 'ap_group', (s) => {
	const id = s['.name'] || `grp_${length(groups) + 1}`;
	let plist = filter(as_list(s.profiles), (pid) => (pid in prof_ids));
	if (length(plist) == 0 && id == default_group)
		plist = [ ...prof_ids ];
	push(groups, {
		id,
		name: trim('' + (s.name || id)),
		profiles: plist,
		balance_enable: as_bool(s.balance_enable, false),
		soft_max_sta: as_u32(s.soft_max_sta, 32),
		chan_util_limit: as_u32(s.chan_util_limit ?? s.chan_util_Limit, 75)
	});
});

if (length(groups) == 0) {
	push(groups, {
		id: default_group,
		name: 'Default Campus Group',
		profiles: [ ...prof_ids ],
		balance_enable: false,
		soft_max_sta: 32,
		chan_util_limit: 75
	});
}

const node_map = {};
function merge_node_sec(s) {
	const raw_mac = lc(trim('' + (s.mac || s.al_mac || s.node_id || '')));
	if (!match(raw_mac, /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/))
		return;
	if (!node_map[raw_mac]) {
		node_map[raw_mac] = {
			mac: raw_mac,
			alias: '',
			group: default_group,
			up_limit_kbps: 0,
			down_limit_kbps: 0,
			poe_pse_node: '',
			poe_port: 0,
			poe_watchdog: false,
			radios: [],
			port_vlans: []
		};
	}
	const nd = node_map[raw_mac];
	const alias = trim('' + (s.alias || s.name || ''));
	if (length(alias))
		nd.alias = alias;
	if (s.group)
		nd.group = trim('' + s.group);
	if (s.up_limit_kbps != null)
		nd.up_limit_kbps = as_u32(s.up_limit_kbps, nd.up_limit_kbps);
	if (s.down_limit_kbps != null)
		nd.down_limit_kbps = as_u32(s.down_limit_kbps, nd.down_limit_kbps);
	if (s.poe_pse_node)
		nd.poe_pse_node = trim('' + s.poe_pse_node);
	if (s.poe_port != null)
		nd.poe_port = as_u32(s.poe_port, nd.poe_port);
	if (s.poe_watchdog != null)
		nd.poe_watchdog = as_bool(s.poe_watchdog, nd.poe_watchdog);

	for (let b in [ '2g', '5g', '5gh', '6g' ]) {
		const ch_raw = trim('' + (s[`radio_${b}_channel`] ?? s[`band_${b}_channel`] ?? ''));
		const ht_raw = trim('' + (s[`radio_${b}_htmode`] ?? s[`band_${b}_htmode`] ?? ''));
		const tx_raw = trim('' + (s[`radio_${b}_txpower`] ?? s[`band_${b}_txpower`] ?? ''));
		const lv_raw = trim('' + (s[`radio_${b}_power_level`] ?? s[`band_${b}_power_level`] ?? ''));
		const dis = as_bool(s[`radio_${b}_disabled`] ?? s[`band_${b}_disabled`], false);

		const r = { band: b };
		let has = false;
		if (length(ch_raw) && ch_raw != 'auto' && as_u32(ch_raw, 0) > 0) {
			r.channel = as_u32(ch_raw, 0);
			has = true;
		}
		if (length(ht_raw) && ht_raw != 'auto') {
			r.htmode = ht_raw;
			has = true;
		}
		if (length(tx_raw) && as_u32(tx_raw, 0) > 0) {
			r.txpower = as_u32(tx_raw, 0);
			has = true;
		}
		if (lv_raw in [ 'high', 'middle', 'low' ]) {
			r.power_level = lv_raw;
			has = true;
		}
		if (dis) {
			r.disabled = true;
			has = true;
		}
		if (has) {
			nd.radios = filter(nd.radios, (x) => x.band != b);
			push(nd.radios, r);
		}
	}

	const pvl = as_list(s.port_vlan);
	if (length(pvl))
		nd.port_vlans = pvl;
}

uci.foreach('zmesh', 'node', merge_node_sec);
uci.foreach('zmesh', 'ap_node', merge_node_sec);

const nodes = [];
for (let k in sort(keys(node_map)))
	push(nodes, node_map[k]);

const client_pins = [];
uci.foreach('zmesh', 'client', (s) => {
	const mac = lc(trim('' + (s.mac || '')));
	const pnode = lc(trim('' + (s.pinned_node || '')));
	const pband = lc(trim('' + (s.pinned_band || '')));
	if (!match(mac, /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/))
		return;
	if (!length(pnode) && !length(pband))
		return;
	push(client_pins, {
		mac,
		alias: trim('' + (s.name || s.alias || '')),
		node: pnode,
		band: (pband in [ '2g', '5g' ]) ? pband : ''
	});
});

let acl_mode = trim('' + (g.acl_mode || 'disabled'));
let acl_macs = as_list(g.acl_mac);
let wids_passive_enable = true;
let poe_max_resets = 3;

uci.foreach('zmesh', 'ac_guard', (s) => {
	if (s.acl_mode)
		acl_mode = trim('' + s.acl_mode);
	const ml = as_list(s.acl_macs ?? s.acl_mac);
	if (length(ml))
		acl_macs = ml;
	if (s.wids_passive_enable != null)
		wids_passive_enable = as_bool(s.wids_passive_enable, true);
	if (s.poe_watchdog_max_resets_24h != null)
		poe_max_resets = as_u32(s.poe_watchdog_max_resets_24h, 3);
});

const compiled = {
	schema_version: 3,
	flat,
	bridge,
	mgmt_vlan,
	base_mobility_domain: match(base_mdid, /^[0-9a-f]{4}$/) ? base_mdid : '5a4d',
	default_group,
	wifi5_compat: as_bool(g.wifi5_compat, false),
	beacon_interval: as_u32(g.beacon_interval, 100),
	profiles,
	groups,
	nodes,
	client_pins,
	guard: {
		acl_mode,
		acl_macs: filter(acl_macs, (m) => match(lc(m), /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/)),
		wids_passive_enable,
		poe_watchdog_max_resets_24h: poe_max_resets
	}
};

const payload = sprintf('%.2J\n', compiled);
if (to_stdout) {
	print(payload);
	exit(0);
}

const dir = fs.dirname(out_path);
if (dir && length(dir))
	fs.mkdir(dir, 0755);
const tmp_path = `${out_path}.tmp.${+time()}`;
if (fs.writefile(tmp_path, payload) == null) {
	warn(`zmesh-compile-cfg: failed to write ${tmp_path}\n`);
	exit(1);
}
fs.chmod(tmp_path, 0600);
if (!fs.rename(tmp_path, out_path)) {
	fs.unlink(tmp_path);
	warn(`zmesh-compile-cfg: failed to rename ${tmp_path} -> ${out_path}\n`);
	exit(1);
}
exit(0);

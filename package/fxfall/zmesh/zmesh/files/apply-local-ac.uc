#!/usr/bin/env ucode
'use strict';
/*
 * SPDX-License-Identifier: GPL-2.0-only
 * apply-local-ac.uc — Idempotent Local AC Effective Plan Applier (v3.1 M3)
 *
 * Translates /var/run/zmesh/local_effective_plan.json into OpenWrt 25.12 UCI:
 *  1. 802.1Q bridge-vlan filtering on br-lan with WAN/uplink anti-lockout (FG-AC-05)
 *  2. Optional L3 isolated VLAN subnet + DHCP + REJECT->WAN firewall zone (FG-AC-07)
 *  3. Multi-SSID per-radio wifi-iface provisioning with orthogonal MDID/KH (FG-AC-04)
 *  4. L2 VLAN/VAP tc rate-limit hook invocation (FG-AC-08, zero NPU coupling)
 */

const fs = require('fs');
let uci_mod = null;
try {
	uci_mod = require('uci');
} catch (e) {
	uci_mod = null;
}

const dry_run = (getenv('ZMESH_DRY_RUN') === '1');
const confdir = getenv('ZMESH_UCI_CONFDIR');
const qos_hook = getenv('ZMESH_QOS_HOOK') || '/usr/libexec/zmesh/hooks.d/qos.d/10-ac-ratelimit.sh';

/* Pure-ucode UCI file cursor fallback for host-side digital-twin unit testing */
function make_file_uci_cursor(dir) {
	let pkgs = {};
	let anon_seq = 0;

	function unq(s) {
		s = trim(s);
		if (length(s) >= 2 &&
		    ((substr(s, 0, 1) === "'" && substr(s, -1) === "'") ||
		     (substr(s, 0, 1) === '"' && substr(s, -1) === '"')))
			return replace(substr(s, 1, length(s) - 2), "'\\''", "'");
		return s;
	}

	function sq(s) {
		return "'" + replace('' + s, "'", "'\\''") + "'";
	}

	return {
		load: function(pkg) {
			if (pkgs[pkg])
				return true;
			let path = `${dir}/${pkg}`;
			let txt = fs.readfile(path) || '';
			let secs = [];
			let cur = null;
			for (let raw_line in split(txt, /\r?\n/)) {
				let line = trim(raw_line);
				if (!length(line) || substr(line, 0, 1) === '#')
					continue;
				let mc = match(line, /^config[ \t]+([A-Za-z0-9_-]+)([ \t]+(.+))?$/);
				if (mc) {
					let stype = mc[1];
					let sname = mc[3] ? unq(mc[3]) : `@${stype}_${++anon_seq}`;
					cur = { '.type': stype, '.name': sname, '.anon': !mc[3] };
					push(secs, cur);
					continue;
				}
				if (!cur)
					continue;
				let mo = match(line, /^option[ \t]+([A-Za-z0-9_.-]+)[ \t]+(.+)$/);
				if (mo) {
					cur[mo[1]] = unq(mo[2]);
					continue;
				}
				let ml = match(line, /^list[ \t]+([A-Za-z0-9_.-]+)[ \t]+(.+)$/);
				if (ml) {
					if (type(cur[ml[1]]) !== 'array')
						cur[ml[1]] = [];
					push(cur[ml[1]], unq(ml[2]));
				}
			}
			pkgs[pkg] = secs;
			return true;
		},
		get: function(pkg, sec, opt) {
			this.load(pkg);
			for (let s in pkgs[pkg]) {
				if (s['.name'] === sec)
					return opt ? s[opt] : s['.type'];
			}
			return null;
		},
		foreach: function(pkg, stype, cb) {
			this.load(pkg);
			for (let s in [...pkgs[pkg]]) {
				if (!stype || s['.type'] === stype)
					cb(s);
			}
		},
		set: function(pkg, sec, opt_or_type, val) {
			this.load(pkg);
			let found = null;
			for (let s in pkgs[pkg]) {
				if (s['.name'] === sec) {
					found = s;
					break;
				}
			}
			if (val == null) {
				if (!found) {
					found = { '.type': opt_or_type, '.name': sec, '.anon': false };
					push(pkgs[pkg], found);
				} else {
					found['.type'] = opt_or_type;
				}
				return true;
			}
			if (!found)
				return false;
			found[opt_or_type] = val;
			return true;
		},
		delete: function(pkg, sec, opt) {
			this.load(pkg);
			let next = [];
			for (let s in pkgs[pkg]) {
				if (s['.name'] === sec) {
					if (opt) {
						delete s[opt];
						push(next, s);
					}
				} else {
					push(next, s);
				}
			}
			pkgs[pkg] = next;
			return true;
		},
		commit: function(pkg) {
			this.load(pkg);
			let out = [];
			for (let s in pkgs[pkg]) {
				if (s['.anon'])
					push(out, `config ${s['.type']}`);
				else
					push(out, `config ${s['.type']} ${sq(s['.name'])}`);
				for (let k in sort(keys(s))) {
					if (substr(k, 0, 1) === '.')
						continue;
					let v = s[k];
					if (type(v) === 'array') {
						for (let item in v)
							push(out, `\tlist ${k} ${sq(item)}`);
					} else if (v !== null && v != null) {
						push(out, `\toption ${k} ${sq(v)}`);
					}
				}
				push(out, '');
			}
			fs.writefile(`${dir}/${pkg}`, join('\n', out));
			return true;
		}
	};
}

let plan_path = '/var/run/zmesh/local_effective_plan.json';
for (let i = 0; i < length(ARGV); i++) {
	if (ARGV[i] === '--plan' && i + 1 < length(ARGV))
		plan_path = ARGV[++i];
}

let raw = fs.readfile(plan_path);
if (!raw)
	exit(1);

let plan = null;
try {
	plan = json(raw);
} catch (e) {
	exit(1);
}
if (type(plan) !== 'object')
	exit(1);

let ctx = uci_mod ? (confdir ? uci_mod.cursor(confdir) : uci_mod.cursor())
		  : (confdir ? make_file_uci_cursor(confdir) : null);
if (!ctx)
	exit(1);

function ensure_pkg(pkg) {
	if (confdir) {
		let p = `${confdir}/${pkg}`;
		if (!fs.access(p))
			fs.writefile(p, '');
	}
	ctx.load(pkg);
}

function prefix_to_netmask(plen) {
	let p = int(plen);
	if (p < 8 || p > 30)
		p = 24;
	let octs = [];
	for (let i = 0; i < 4; i++) {
		let bits = (p >= 8) ? 8 : ((p > 0) ? p : 0);
		p -= bits;
		push(octs, `${bits === 0 ? 0 : (256 - (1 << (8 - bits)))}`);
	}
	return join('.', octs);
}

function parse_cidr(cidr, vid) {
	let def_ip = `10.250.${(int(vid) % 250) + 1}.1`;
	if (type(cidr) !== 'string' || !length(cidr))
		return { ipaddr: def_ip, netmask: '255.255.255.0' };
	let m = match(cidr, /^([0-9]+\.[0-9]+\.[0-9]+\.)([0-9]+)\/([0-9]+)$/);
	if (!m)
		return { ipaddr: def_ip, netmask: '255.255.255.0' };
	let host = int(m[2]);
	if (host === 0 || host === 255)
		host = 1;
	return {
		ipaddr: `${m[1]}${host}`,
		netmask: prefix_to_netmask(int(m[3]))
	};
}

function akm_to_uci(akm_mask, is_6g) {
	let akm = int(akm_mask || 1);
	if (is_6g) {
		if (akm & 0x04)
			return { enc: 'owe', ieee80211w: '2', need_key: false, is_sae: false };
		return { enc: 'sae', ieee80211w: '2', need_key: true, is_sae: true };
	}
	if (akm & 0x04)
		return { enc: 'none', ieee80211w: '0', need_key: false, is_sae: false };
	if (akm & 0x08)
		return { enc: 'owe', ieee80211w: '2', need_key: false, is_sae: false };
	if ((akm & 0x03) === 0x03)
		return { enc: 'sae-mixed', ieee80211w: '1', need_key: true, is_sae: true };
	if (akm & 0x02)
		return { enc: 'sae', ieee80211w: '2', need_key: true, is_sae: true };
	return { enc: 'psk2+ccmp', ieee80211w: '0', need_key: true, is_sae: false };
}

ensure_pkg('network');
ensure_pkg('dhcp');
ensure_pkg('firewall');
ensure_pkg('wireless');

let bridge = plan.bridge || 'br-lan';
let mgmt_vid = int(plan.mgmt_vlan || 1);
if (mgmt_vid < 1 || mgmt_vid > 4094)
	mgmt_vid = 1;

let vaps = (type(plan.vaps) === 'array') ? plan.vaps : [];
let port_vlans = (type(plan.port_vlans) === 'array') ? plan.port_vlans : [];

/* Discover WAN devices for FG-AC-05 local uplink anti-lockout */
let wan_devs = {};
for (let wsec in ['wan', 'wan6', 'wanb']) {
	let wd = ctx.get('network', wsec, 'device') || ctx.get('network', wsec, 'ifname');
	if (type(wd) === 'string' && length(wd))
		wan_devs[wd] = true;
}

/* Find bridge device section and member ports */
let br_sec = null;
let br_ports = [];
ctx.foreach('network', 'device', function(s) {
	if (s.name === bridge) {
		br_sec = s['.name'];
		if (type(s.ports) === 'array')
			br_ports = [...s.ports];
		else if (type(s.ports) === 'string' && length(s.ports))
			br_ports = split(trim(s.ports), /[ \t]+/);
	}
});

/* Inspect zte_iptv ownership before modifying br-lan VLANs (#978) */
let iptv_path = confdir ? `${confdir}/zte_iptv` : '/etc/config/zte_iptv';
let iptv_enabled = false;
let iptv_hybrid = false;
let iptv_ports = {};
if (fs.access(iptv_path)) {
	let en = `${ctx.get('zte_iptv', 'main', 'enabled') || ''}`;
	let en_lc = lc(en);
	iptv_enabled = (en === '1' || en_lc === 'true' || en_lc === 'yes' || en_lc === 'on' || en_lc === 'enabled');
	iptv_hybrid = (`${ctx.get('zte_iptv', 'main', 'mode') || ''}` === 'ipoe_bridge_hybrid');
	let lp = ctx.get('zte_iptv', 'main', 'lan_ports');
	let larr = (type(lp) === 'array') ? lp :
		   ((type(lp) === 'string' && length(lp)) ? split(trim(lp), /[ \t,]+/) : []);
	for (let p in larr) {
		if (type(p) === 'string' && length(p))
			iptv_ports[p] = true;
	}
}

/* Validate port_vlans against WAN/uplink anti-lockout (FG-AC-05) & IPTV/FTTR ownership */
let port_cfg_map = {};
for (let pv in port_vlans) {
	if (type(pv) !== 'object' || type(pv.port) !== 'string' || !length(pv.port))
		continue;
	if (pv.port === 'fttr0') {
		warn(`apply-local-ac: refused optical FTTR port fttr0\n`);
		exit(2);
	}
	if (iptv_enabled && iptv_ports[pv.port]) {
		warn(`apply-local-ac: refused IPTV-owned port ${pv.port}\n`);
		exit(2);
	}
	let pvid = int(pv.pvid || mgmt_vid);
	if (wan_devs[pv.port] && pvid !== mgmt_vid) {
		warn(`apply-local-ac: refused uplink/WAN port ${pv.port} PVID=${pvid} != mgmt_vid=${mgmt_vid}\n`);
		exit(2);
	}
	port_cfg_map[pv.port] = {
		mode: pv.mode || 'default',
		pvid: pvid,
		tagged_vids: (type(pv.tagged_vids) === 'array') ? map(pv.tagged_vids, (x) => int(x)) : []
	};
}

/* Collect active VLANs >= 2 */
let active_vids = {};
let vap_vid_info = {};
for (let v in vaps) {
	let vid = int(v.vlan_id || 0);
	if (vid >= 2 && vid <= 4094) {
		active_vids[`${vid}`] = vid;
		if (!vap_vid_info[`${vid}`]) {
			vap_vid_info[`${vid}`] = {
				vid: vid,
				auto_subnet: !!v.auto_subnet,
				subnet_cidr: v.subnet_cidr || '',
				up_limit_kbps: int(v.up_limit_kbps || 0),
				down_limit_kbps: int(v.down_limit_kbps || 0)
			};
		}
	}
}
for (let pname in port_cfg_map) {
	let pc = port_cfg_map[pname];
	if (pc.pvid >= 2 && pc.pvid <= 4094)
		active_vids[`${pc.pvid}`] = pc.pvid;
	for (let tv in pc.tagged_vids) {
		if (tv >= 2 && tv <= 4094)
			active_vids[`${tv}`] = tv;
	}
}

let has_vlan_filtering = (length(keys(active_vids)) > 0 || length(keys(port_cfg_map)) > 0);

/* Remove stale zmesh_bv_* bridge-vlan sections before rebuilding idempotently */
let old_bvs = [];
ctx.foreach('network', 'bridge-vlan', function(s) {
	if (index(s['.name'], 'zmesh_bv_') === 0)
		push(old_bvs, s['.name']);
});
if (iptv_enabled && iptv_hybrid && bridge === 'br-lan' &&
    (has_vlan_filtering || length(old_bvs) > 0)) {
	warn(`apply-local-ac: refused bridge-vlan update on br-lan while zte_iptv ipoe_bridge_hybrid is active\n`);
	exit(2);
}
for (let sname in old_bvs)
	ctx.delete('network', sname);

if (has_vlan_filtering && br_sec) {
	let all_vids = [ mgmt_vid ];
	for (let vk in sort(keys(active_vids), (a, b) => int(a) - int(b))) {
		let vnum = active_vids[vk];
		if (vnum !== mgmt_vid)
			push(all_vids, vnum);
	}
	for (let vid in all_vids) {
		let plist = [];
		for (let bp in br_ports) {
			let pc = port_cfg_map[bp];
			if (!pc || pc.mode === 'default') {
				if (vid === mgmt_vid)
					push(plist, `${bp}:u*`);
			} else if (pc.mode === 'access') {
				if (pc.pvid === vid)
					push(plist, `${bp}:u*`);
			} else if (pc.mode === 'trunk') {
				if (pc.pvid === vid)
					push(plist, `${bp}:u*`);
				else if (vid in pc.tagged_vids)
					push(plist, `${bp}:t`);
			}
		}
		let bv_sec = `zmesh_bv_${vid}`;
		ctx.set('network', bv_sec, 'bridge-vlan');
		ctx.set('network', bv_sec, 'device', bridge);
		ctx.set('network', bv_sec, 'vlan', `${vid}`);
		if (length(plist) > 0)
			ctx.set('network', bv_sec, 'ports', plist);
	}
}

/* Reconcile network.zmesh_vlan_<vid>, dhcp.zmesh_vlan_<vid>, firewall.zmesh_z_<vid> */
let stale_net = [];
ctx.foreach('network', 'interface', function(s) {
	if (index(s['.name'], 'zmesh_vlan_') === 0) {
		let svid = substr(s['.name'], 11);
		if (!vap_vid_info[svid])
			push(stale_net, s['.name']);
	}
});
for (let sn in stale_net)
	ctx.delete('network', sn);

let stale_dhcp = [];
ctx.foreach('dhcp', 'dhcp', function(s) {
	if (index(s['.name'], 'zmesh_vlan_') === 0) {
		let svid = substr(s['.name'], 11);
		if (!vap_vid_info[svid] || !vap_vid_info[svid].auto_subnet)
			push(stale_dhcp, s['.name']);
	}
});
for (let sd in stale_dhcp)
	ctx.delete('dhcp', sd);

let stale_fw = [];
for (let stype in ['zone', 'forwarding', 'rule']) {
	ctx.foreach('firewall', stype, function(s) {
		if (index(s['.name'], 'zmesh_') === 0) {
			let m = match(s['.name'], /^zmesh_[a-z]+_([0-9]+)$/);
			if (m && (!vap_vid_info[m[1]] || !vap_vid_info[m[1]].auto_subnet))
				push(stale_fw, s['.name']);
		}
	});
}
for (let sf in stale_fw)
	ctx.delete('firewall', sf);

for (let vk in sort(keys(vap_vid_info), (a, b) => int(a) - int(b))) {
	let vi = vap_vid_info[vk];
	let vid = vi.vid;
	let net_sec = `zmesh_vlan_${vid}`;
	let vlan_dev = `${bridge}.${vid}`;

	ctx.set('network', net_sec, 'interface');
	ctx.set('network', net_sec, 'device', vlan_dev);
	if (vi.auto_subnet) {
		let sub = parse_cidr(vi.subnet_cidr, vid);
		ctx.set('network', net_sec, 'proto', 'static');
		ctx.set('network', net_sec, 'ipaddr', sub.ipaddr);
		ctx.set('network', net_sec, 'netmask', sub.netmask);

		ctx.set('dhcp', net_sec, 'dhcp');
		ctx.set('dhcp', net_sec, 'interface', net_sec);
		ctx.set('dhcp', net_sec, 'start', '100');
		ctx.set('dhcp', net_sec, 'limit', '150');
		ctx.set('dhcp', net_sec, 'leasetime', '12h');

		let zname = `zmv${vid}`;
		let zsec = `zmesh_z_${vid}`;
		ctx.set('firewall', zsec, 'zone');
		ctx.set('firewall', zsec, 'name', zname);
		ctx.set('firewall', zsec, 'network', [ net_sec ]);
		ctx.set('firewall', zsec, 'input', 'REJECT');
		ctx.set('firewall', zsec, 'output', 'ACCEPT');
		ctx.set('firewall', zsec, 'forward', 'REJECT');

		let fsec = `zmesh_fwd_${vid}`;
		ctx.set('firewall', fsec, 'forwarding');
		ctx.set('firewall', fsec, 'src', zname);
		ctx.set('firewall', fsec, 'dest', 'wan');

		let rdns = `zmesh_dns_${vid}`;
		ctx.set('firewall', rdns, 'rule');
		ctx.set('firewall', rdns, 'name', `Allow-ZMesh-VLAN${vid}-DNS`);
		ctx.set('firewall', rdns, 'src', zname);
		ctx.set('firewall', rdns, 'dest_port', '53');
		ctx.set('firewall', rdns, 'target', 'ACCEPT');

		let rdhcp = `zmesh_dhcp_${vid}`;
		ctx.set('firewall', rdhcp, 'rule');
		ctx.set('firewall', rdhcp, 'name', `Allow-ZMesh-VLAN${vid}-DHCP`);
		ctx.set('firewall', rdhcp, 'src', zname);
		ctx.set('firewall', rdhcp, 'proto', 'udp');
		ctx.set('firewall', rdhcp, 'dest_port', '67-68');
		ctx.set('firewall', rdhcp, 'target', 'ACCEPT');
	} else {
		ctx.set('network', net_sec, 'proto', 'none');
		ctx.delete('network', net_sec, 'ipaddr');
		ctx.delete('network', net_sec, 'netmask');
	}
}

/* Discover wifi-device sections & assign band bits (1=2G, 2=5G, 4=5GH, 8=6G).
 * Keep the same band rule as sync-local-wifi.uc and luci.zmesh: explicit band
 * uses order; inferred 5G stays 5g when unique, else uses channel (>=100 = 5gh). */
let radios = [];
ctx.foreach('wireless', 'wifi-device', function(s) {
	let band_str = lc(s.band || '');
	let ch = int(s.channel || 0);
	const explicit = (band_str in [ '2g', '5g', '5gh', '6g' ]);
	let band = band_str;
	if (!explicit) {
		const hw = lc('' + (s.hwmode || ''));
		band = ((index(hw, 'a') >= 0 && index(hw, 'g') < 0) || ch >= 36) ? '5g' : '2g';
	}
	push(radios, {
		name: s['.name'],
		band: band,
		oband: band,
		explicit: explicit,
		ch: ch
	});
});
const count_5g = length(filter(radios, (r) => r.oband == '5g' || r.oband == '5gh'));
let seen_5g = false;
for (let r in radios) {
	let sb = r.oband;
	if (sb == '5g' || sb == '5gh') {
		if (r.explicit) {
			if (sb == '5gh')
				seen_5g = true;
			else if (seen_5g)
				sb = '5gh';
			else
				seen_5g = true;
		} else if (count_5g <= 1) {
			sb = '5g';
			seen_5g = true;
		} else if (sb == '5gh') {
			seen_5g = true;
		} else if (r.ch >= 100) {
			sb = '5gh';
			seen_5g = true;
		} else if (r.ch > 0 && r.ch < 100) {
			sb = '5g';
			seen_5g = true;
		} else if (seen_5g) {
			sb = '5gh';
		} else {
			sb = '5g';
			seen_5g = true;
		}
	}
	r.band = sb;
	r.bbit = (sb == '6g') ? 8 : ((sb == '5gh') ? 4 : ((sb == '5g') ? 2 : 1));
	r.is_6g = (sb == '6g');
}

let bands_off = int(plan.global_bands_off || 0);
let beacon_int = int(plan.beacon_int_ms || 100);
for (let r in radios) {
	let band_idx = (r.bbit === 8) ? 2 : ((r.bbit === 2 || r.bbit === 4) ? 1 : 0);
	if (bands_off & (1 << band_idx))
		ctx.set('wireless', r.name, 'disabled', '1');
	if (beacon_int >= 50 && beacon_int <= 1000)
		ctx.set('wireless', r.name, 'beacon_int', `${beacon_int}`);
}

/* Map existing primary LAN AP section per radio & purge stale zmesh_ac_* sections */
let primary_ap_by_dev = {};
let release_ap = {};
const is_primary = (v) => !v.kind || v.kind === 'primary';
const claimed_guest = (s) => index(s['.name'], 'zmesh_guest_') === 0 &&
	length(filter(vaps, (v) => v.kind === 'guest' && (v.id === 'guest_net' || v.ssid === s.ssid))) > 0;
const guest_ready = ctx.get('network', 'zmesh_guest', 'device') === 'br-zmguest' &&
	ctx.get('firewall', 'zmesh_guest_zone', 'input') === 'REJECT' &&
	ctx.get('firewall', 'zmesh_guest_zone', 'forward') === 'REJECT' &&
	ctx.get('firewall', 'zmesh_guest_wan', 'src') === 'zmguest';
let quiet = {};
try { quiet = json(fs.readfile(getenv('ZMESH_SCHED_JSON') || '/var/run/zmesh/sched.json')) || {}; } catch (e) {}
let stale_vaps = [];
ctx.foreach('wireless', 'wifi-iface', function(s) {
	let sname = s['.name'];
	if (index(sname, 'zmesh_ac_') === 0 ||
	    (plan.flat === false && (match(sname, /^zmesh_(iot|bss)_/) || claimed_guest(s)))) {
		push(stale_vaps, sname);
		return;
	}
	if (plan.flat === false && (s.zmesh_set_ac_ap || s.zmesh_orig_wds != null))
		release_ap[sname] = true;
	/* Pick the same LAN AP as sync-local-wifi, never its extra BSSes. */
	if (match(sname, /^zmesh_(guest|iot|bss|extra|bh)_/))
		return;
	if (s.mode === 'ap' && s.device &&
	    (!primary_ap_by_dev[s.device] || sname === `default_${s.device}` ||
	     (sname === `zmesh_ap_${s.device}` && primary_ap_by_dev[s.device] !== `default_${s.device}`)) &&
	    (!s.network || s.network === 'lan')) {
		primary_ap_by_dev[s.device] = sname;
	}
});
for (let sv in stale_vaps)
	ctx.delete('wireless', sv);

let acl_mode = plan.acl_mode || 'off';
let acl_macs = (type(plan.acl_macs) === 'array') ? plan.acl_macs : [];

/* UCI returns fresh arrays for list options. Compare their contents in order. */
function same_ap_value(a, b) {
	return a === b || (type(a) == 'array' && type(b) == 'array' &&
		sprintf('%J', a) === sprintf('%J', b));
}

/* On a borrowed LAN AP share the original values with sync-local-wifi.
 * Keep later edits, and release a primary even when the AC plan is empty. */
const AP_OPTS = [ 'ssid', 'key', 'encryption', 'sae', 'sae_password', 'hidden', 'wds', 'disabled', 'isolate',
	'ieee80211w', 'ieee80211k', 'bss_transition', 'ieee80211r', 'mobility_domain',
	'ft_over_ds', 'ft_psk_generate_local', 'r0kh', 'r1kh', 'macfilter', 'maclist' ];
function remember_primary(sec) {
	for (let opt in AP_OPTS) {
		const orig = `zmesh_orig_${opt}`, last = `zmesh_set_${opt}`;
		const cur = ctx.get('wireless', sec, opt) ?? '__unset__';
		const wrote = ctx.get('wireless', sec, last);
		if (ctx.get('wireless', sec, orig) == null || (wrote != null && !same_ap_value(cur, wrote)))
			ctx.set('wireless', sec, orig, cur);
	}
	delete release_ap[sec];
}

function write_vap_section(sec, dev_name, is_6g, vap) {
	let vid = int(vap.vlan_id || 0);
	const guest = vap.kind === 'guest';
	if (guest && vid < 2 && !guest_ready)
		return; /* Never fall back to the home LAN. */
	let net_name = (vid >= 2) ? `zmesh_vlan_${vid}` : (guest ? 'zmesh_guest' : 'lan');
	let sec_info = akm_to_uci(vap.akm_mask, is_6g);
	let pass = vap.passphrase || '';
	/* QWRT/QSDK qcawificfg80211 wants the vendor dialect: sae-mixed is written
	 * as psk2+ccmp plus sae=1, and r0kh/r1kh entries are space separated. */
	const dev_type = '' + (ctx.get('wireless', dev_name, 'type') || '');
	const is_qca = (dev_type === 'qcawificfg80211' || dev_type === 'qcawifi');
	let sec_enc = sec_info.enc, sec_sae = null, sec_pmf = sec_info.ieee80211w;
	if (is_qca) {
		if (sec_info.enc === 'sae-mixed') {
			sec_enc = 'psk2+ccmp';
			sec_sae = '1';
			sec_pmf = '1';
		} else if (sec_info.enc === 'sae') {
			/* QCA qcawificfg80211.sh handles pure SAE under ccmp*|gcmp*
			 * with sae=1 + ieee80211w=2 (same as zmesh-agent). */
			sec_enc = 'ccmp';
			sec_sae = '1';
			sec_pmf = '2';
		}
	}

	ctx.set('wireless', sec, 'wifi-iface');
	ctx.set('wireless', sec, 'device', dev_name);
	ctx.set('wireless', sec, 'mode', 'ap');
	ctx.set('wireless', sec, 'network', net_name);
	ctx.set('wireless', sec, 'ssid', vap.ssid || 'ZMesh');
	ctx.set('wireless', sec, 'encryption', sec_enc);
	if (sec_sae != null)
		ctx.set('wireless', sec, 'sae', sec_sae);
	else
		ctx.delete('wireless', sec, 'sae');
	ctx.set('wireless', sec, 'ieee80211w', sec_pmf);
	if (sec_info.need_key && length(pass) >= 8)
		ctx.set('wireless', sec, 'key', pass);
	else
		ctx.delete('wireless', sec, 'key');
	/* QWRT native LuCI keeps WPA3 passphrases in list sae_password; keep it
	 * in lockstep with option key or hostapd.sh may read a stale key. */
	if (sec_sae != null && sec_info.need_key && length(pass) >= 8)
		ctx.set('wireless', sec, 'sae_password', [ pass ]);
	else
		ctx.delete('wireless', sec, 'sae_password');

	ctx.set('wireless', sec, 'hidden', vap.hidden ? '1' : '0');
	if (guest)
		ctx.set('wireless', sec, 'zmesh_ac_guest', '1');
	ctx.set('wireless', sec, 'isolate', guest || vap.l2_isolate ? '1' : '0');
	ctx.set('wireless', sec, 'disabled', guest && quiet.guest ? '1' : '0');
	let wds = (vid === 0 && is_primary(vap) && plan.wireless_backhaul === true);
	ctx.set('wireless', sec, 'wds', wds ? '1' : '0');
	ctx.set('wireless', sec, 'ieee80211k', vap.roam_11k ? '1' : '0');
	ctx.set('wireless', sec, 'bss_transition', vap.roam_11v ? '1' : '0');

	if (acl_mode === 'allow' && length(acl_macs) > 0) {
		ctx.set('wireless', sec, 'macfilter', 'allow');
		ctx.set('wireless', sec, 'maclist', acl_macs);
	} else if (acl_mode === 'deny' && length(acl_macs) > 0) {
		ctx.set('wireless', sec, 'macfilter', 'deny');
		ctx.set('wireless', sec, 'maclist', acl_macs);
	} else {
		ctx.delete('wireless', sec, 'macfilter');
		ctx.delete('wireless', sec, 'maclist');
	}

	let use_ft = !!vap.ft_11r && sec_info.need_key && length(pass) >= 8;
	if (use_ft) {
		let mdid = vap.derived_mdid || '5a4d';
		ctx.set('wireless', sec, 'ieee80211r', '1');
		ctx.set('wireless', sec, 'mobility_domain', mdid);
		ctx.set('wireless', sec, 'ft_over_ds', '0');
		if (sec_info.is_sae && vap.kh_key && length(vap.kh_key) === 32) {
			const kh_sep = is_qca ? ' ' : ',';
			ctx.set('wireless', sec, 'ft_psk_generate_local', '0');
			ctx.set('wireless', sec, 'r0kh', [ `ff:ff:ff:ff:ff:ff${kh_sep}*${kh_sep}${vap.kh_key}` ]);
			ctx.set('wireless', sec, 'r1kh', [ `00:00:00:00:00:00${kh_sep}00:00:00:00:00:00${kh_sep}${vap.kh_key}` ]);
		} else {
			ctx.set('wireless', sec, 'ft_psk_generate_local', '1');
			ctx.delete('wireless', sec, 'r0kh');
			ctx.delete('wireless', sec, 'r1kh');
		}
	} else {
		ctx.set('wireless', sec, 'ieee80211r', '0');
		ctx.delete('wireless', sec, 'mobility_domain');
		ctx.delete('wireless', sec, 'ft_psk_generate_local');
		ctx.delete('wireless', sec, 'r0kh');
		ctx.delete('wireless', sec, 'r1kh');
	}
}

for (let r in radios) {
	let r_vaps = [];
	for (let vi = 0; vi < length(vaps); vi++) {
		/* Only sync-local-wifi creates untagged simple guest, IoT and extra APs. */
		if (plan.flat && !is_primary(vaps[vi]) && int(vaps[vi].vlan_id || 0) < 2)
			continue;
		const v = vaps[vi];
		const bm = int(v.band_mask || 0x07);
		/* Only Quick Setup's split primary reserves 5gh for corp_5gh,
		 * even when that profile is disabled or outside this AP group.
		 * Existing AC profiles and tagged BSSes use 5g for both radios. */
		const split_primary = bm === 2 && v.id === 'corp_5g' && v.kind === 'primary'
			&& int(v.vlan_id || 0) === 0;
		if ((bm & r.bbit) || (r.bbit === 4 && (bm & 2) && !split_primary))
			push(r_vaps, { idx: vi, vap: v });
	}
	let primary = primary_ap_by_dev[r.name];
	for (let k = 0; k < length(r_vaps); k++) {
		let entry = r_vaps[k];
		let sec_name;
		if (primary && is_primary(entry.vap) && int(entry.vap.vlan_id || 0) === 0) {
			sec_name = primary;
			primary = null;
			if (plan.flat)
				continue;
		} else {
			let clean_dev = replace(r.name, /[^A-Za-z0-9_]/g, '_');
			sec_name = `zmesh_ac_${entry.idx}_${clean_dev}`;
		}
		const borrowed = index(sec_name, 'zmesh_ac_') !== 0;
		if (borrowed)
			remember_primary(sec_name);
		write_vap_section(sec_name, r.name, r.is_6g, entry.vap);
		if (borrowed) {
			ctx.set('wireless', sec_name, 'zmesh_set_ac_ap', '1');
			for (let opt in AP_OPTS)
				ctx.set('wireless', sec_name, `zmesh_set_${opt}`, ctx.get('wireless', sec_name, opt) ?? '__unset__');
		}
	}
}

for (let sec in keys(release_ap)) {
	for (let opt in AP_OPTS) {
		const orig = `zmesh_orig_${opt}`, last = `zmesh_set_${opt}`;
		const was = ctx.get('wireless', sec, orig), wrote = ctx.get('wireless', sec, last);
		if (was != null && (wrote == null || same_ap_value(ctx.get('wireless', sec, opt) ?? '__unset__', wrote))) {
			if (was === '__unset__')
				ctx.delete('wireless', sec, opt);
			else
				ctx.set('wireless', sec, opt, was);
		}
		ctx.delete('wireless', sec, orig);
		ctx.delete('wireless', sec, last);
	}
	ctx.delete('wireless', sec, 'zmesh_set_ac_ap');
}

/*
 * On co-located AP + 802.11s mesh radios (e.g. mt7915e on DFS channels),
 * a single-BSS hostapd reload can leave an AP iface without an operating
 * channel (Channel: 0 / handle_probe_req: send failed). Detect any AP iface
 * sharing a phy with a mesh point that lost its channel and cycle that radio.
 */
function find_orphaned_ap_radios() {
	let p = fs.popen('iw dev 2>/dev/null', 'r');
	if (!p)
		return [];
	let txt = p.read('all') || '';
	p.close();

	let mesh_phys = {};
	let ap_ifaces = [];
	let cur_phy = null;
	let cur_if = null;
	let cur_type = null;
	let cur_has_ch = false;

	function flush_if() {
		if (!cur_if || !cur_phy)
			return;
		if (cur_type == 'mesh point')
			mesh_phys[cur_phy] = true;
		else if (cur_type == 'AP')
			push(ap_ifaces, { phy: cur_phy, ifname: cur_if, has_ch: cur_has_ch });
	}

	for (let line in split(txt, '\n')) {
		let m;
		if ((m = match(line, /^phy#([0-9]+)/)) != null) {
			flush_if();
			cur_phy = 'phy' + m[1];
			cur_if = null;
			cur_type = null;
			cur_has_ch = false;
		} else if ((m = match(line, /^[[:space:]]+Interface[[:space:]]+([^[:space:]]+)/)) != null) {
			flush_if();
			cur_if = m[1];
			cur_type = null;
			cur_has_ch = false;
		} else if ((m = match(line, /^[[:space:]]+type[[:space:]]+(.+)$/)) != null) {
			cur_type = trim(m[1]);
		} else if (match(line, /^[[:space:]]+channel[[:space:]]+[0-9]+/) != null) {
			cur_has_ch = true;
		}
	}
	flush_if();

	let bad_ifaces = {};
	for (let a in ap_ifaces) {
		if (!a.has_ch && mesh_phys[a.phy])
			bad_ifaces[a.ifname] = true;
	}
	if (!length(keys(bad_ifaces)))
		return [];

	let up = fs.popen('ubus call network.wireless status 2>/dev/null', 'r');
	if (!up)
		return [];
	let st_txt = up.read('all') || '';
	up.close();
	let st = null;
	try {
		st = json(st_txt);
	} catch (e) {
		return [];
	}
	if (type(st) != 'object')
		return [];

	let radios = [];
	for (let rname, rinfo in st) {
		if (type(rinfo) != 'object' || type(rinfo.interfaces) != 'array')
			continue;
		let hit = false;
		for (let iface in rinfo.interfaces) {
			if (type(iface) == 'object' && iface.ifname && bad_ifaces[iface.ifname]) {
				hit = true;
				break;
			}
		}
		if (hit && match(rname, /^[A-Za-z0-9_]+$/) != null)
			push(radios, rname);
	}
	return radios;
}

function heal_orphaned_ap_radios(tag) {
	let bad = find_orphaned_ap_radios();
	for (let rname in bad) {
		system([ 'logger', '-t', tag, `AP interface lost channel on co-located mesh radio ${rname}, cycling radio` ]);
		system([ '/sbin/wifi', 'down', rname ]);
		system('sleep 2');
		system([ '/sbin/wifi', 'up', rname ]);
	}
	return length(bad);
}

const wireless_path = (confdir ? `${confdir}/wireless` : '/etc/config/wireless');
const wireless_before = dry_run ? '' : (fs.readfile(wireless_path) || '');

ctx.commit('network');
ctx.commit('dhcp');
ctx.commit('firewall');
ctx.commit('wireless');

const wireless_after = dry_run ? '' : (fs.readfile(wireless_path) || '');
const wireless_changed = (wireless_before !== wireless_after);

/* Apply L2 VLAN rate limits via 10-ac-ratelimit.sh (zero NPU coupling) */
if (fs.access(qos_hook)) {
	for (let vk in keys(vap_vid_info)) {
		let vi = vap_vid_info[vk];
		let vdev = `${bridge}.${vi.vid}`;
		system([ qos_hook, 'apply', vdev, `${vi.up_limit_kbps}`, `${vi.down_limit_kbps}` ]);
	}
}

if (!dry_run) {
	if (has_vlan_filtering) {
		system('/etc/init.d/network reload >/dev/null 2>&1');
		system('/etc/init.d/firewall reload >/dev/null 2>&1');
		system('/etc/init.d/dnsmasq reload >/dev/null 2>&1');
	}
	if (wireless_changed) {
		system('/sbin/wifi reload >/dev/null 2>&1');
		system('sleep 3');
	}
	heal_orphaned_ap_radios('zmesh-ac');
}

exit(0);

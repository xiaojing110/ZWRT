#!/usr/bin/env ucode
'use strict';
/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Sync /etc/config/zmesh controller wireless settings to local /etc/config/wireless.
 * Idempotent: only commits and reloads Wi-Fi when at least one UCI option changes.
 *
 * zmesh_orig_<opt> has the value an option had before (wifi-iface, wifi-device).
 * On a wifi-device zmesh_set_<opt> also keeps what was written: when the current
 * value differs from it, the user changed the option later and that value stays.
 *
 *   --force        also sync an untouched default profile
 *   --restore      put the saved user values back, drop the zmesh_* sections
 *   --guest-check  exit 0 when this unit can run a guest network, else 1
 *   --no-reload    commit without reloading anything
 *
 * M5-T2 / FG-ZRM-19, 32, 35:
 *  - Deterministic Zero-Wire-Key FT-SAE wildcard R0KH/R1KH derivation:
 *      kh_key = LowerHex32(Trunc128(HMAC-SHA256(passphrase, "ZMESH-FT-KH-v1:" + mdid + ":" + vap_ssid)))
 *  - OpenWrt 25.12 ap.uc / hostapd.sh contract:
 *      ft_over_ds = '0'
 *      pure psk2: ft_psk_generate_local = '1', delete r0kh / r1kh
 *      sae / sae-mixed: ft_psk_generate_local = '0', comma-separated list:
 *        r0kh = [ 'ff:ff:ff:ff:ff:ff,*,' + kh_key ]
 *        r1kh = [ '00:00:00:00:00:00,00:00:00:00:00:00,' + kh_key ]
 *      effective_11r == 0: ieee80211r = '0', delete r0kh / r1kh / ft_psk_generate_local
 */
import { cursor } from 'uci';
import { basename, dirname, glob, mkdir, popen, readfile, realpath, unlink, writefile } from 'fs';

const SHA256_K = [
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

function str_to_bytes(s) {
	const out = [];
	const n = length(s);
	for (let i = 0; i < n; i++)
		push(out, ord(s, i) & 0xff);
	return out;
}

function rotr32(x, n) {
	const u = x & 0xffffffff;
	return ((u >> n) | ((u << (32 - n)) & 0xffffffff)) & 0xffffffff;
}

function sha256_bytes(msg_bytes) {
	const blk = [];
	const mlen = length(msg_bytes);
	for (let i = 0; i < mlen; i++)
		push(blk, msg_bytes[i] & 0xff);
	push(blk, 0x80);
	while ((length(blk) % 64) != 56)
		push(blk, 0x00);
	const bit_hi = int((mlen * 8) / 4294967296) & 0xffffffff;
	const bit_lo = (mlen * 8) & 0xffffffff;
	push(blk, (bit_hi >> 24) & 0xff, (bit_hi >> 16) & 0xff, (bit_hi >> 8) & 0xff, bit_hi & 0xff);
	push(blk, (bit_lo >> 24) & 0xff, (bit_lo >> 16) & 0xff, (bit_lo >> 8) & 0xff, bit_lo & 0xff);

	let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
	let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
	const w = [];
	for (let i = 0; i < 64; i++)
		push(w, 0);

	const total = length(blk);
	for (let off = 0; off < total; off += 64) {
		for (let i = 0; i < 16; i++) {
			const j = off + i * 4;
			w[i] = (((blk[j] << 24) | (blk[j + 1] << 16) | (blk[j + 2] << 8) | blk[j + 3]) & 0xffffffff);
		}
		for (let i = 16; i < 64; i++) {
			const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ ((w[i - 15] & 0xffffffff) >> 3);
			const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ ((w[i - 2] & 0xffffffff) >> 10);
			w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff;
		}
		let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
		for (let i = 0; i < 64; i++) {
			const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
			const ch = ((e & f) ^ ((~e & 0xffffffff) & g)) & 0xffffffff;
			const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) & 0xffffffff;
			const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
			const maj = ((a & b) ^ (a & c) ^ (b & c)) & 0xffffffff;
			const t2 = (S0 + maj) & 0xffffffff;
			h = g; g = f; f = e;
			e = (d + t1) & 0xffffffff;
			d = c; c = b; b = a;
			a = (t1 + t2) & 0xffffffff;
		}
		h0 = (h0 + a) & 0xffffffff; h1 = (h1 + b) & 0xffffffff;
		h2 = (h2 + c) & 0xffffffff; h3 = (h3 + d) & 0xffffffff;
		h4 = (h4 + e) & 0xffffffff; h5 = (h5 + f) & 0xffffffff;
		h6 = (h6 + g) & 0xffffffff; h7 = (h7 + h) & 0xffffffff;
	}

	const hs = [ h0, h1, h2, h3, h4, h5, h6, h7 ];
	const out = [];
	for (let i = 0; i < 8; i++) {
		const v = hs[i];
		push(out, (v >> 24) & 0xff, (v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff);
	}
	return out;
}

function hmac_sha256_trunc128_hex(key_str, msg_str) {
	let kb = str_to_bytes(key_str);
	const mb = str_to_bytes(msg_str);
	if (length(kb) > 64)
		kb = sha256_bytes(kb);
	while (length(kb) < 64)
		push(kb, 0x00);

	const inner_in = [];
	const outer_in = [];
	for (let i = 0; i < 64; i++) {
		push(inner_in, (kb[i] ^ 0x36) & 0xff);
		push(outer_in, (kb[i] ^ 0x5c) & 0xff);
	}
	for (let i = 0; i < length(mb); i++)
		push(inner_in, mb[i]);
	const inner_h = sha256_bytes(inner_in);
	for (let i = 0; i < 32; i++)
		push(outer_in, inner_h[i]);
	const tag = sha256_bytes(outer_in);

	let hex = '';
	for (let i = 0; i < 16; i++)
		hex += sprintf('%02x', tag[i]);
	return hex;
}

function normalize_mdid_hex4(raw_mdid) {
	let m = lc(trim('' + (raw_mdid || '5a4d')));
	if (!match(m, /^[0-9a-f]{4}$/) || m == '0000')
		m = '5a4d';
	return m;
}

function derive_ft_kh_key(passphrase, raw_mdid, vap_ssid) {
	if (!passphrase || length(passphrase) == 0 || !vap_ssid || length(vap_ssid) == 0)
		return '';
	const mdom = normalize_mdid_hex4(raw_mdid);
	return hmac_sha256_trunc128_hex(passphrase, `ZMESH-FT-KH-v1:${mdom}:${vap_ssid}`);
}

/* Built-in test-vector mode for M5-R1 C11 <-> ucode exact equivalence audit */
if (length(ARGV) >= 4 && ARGV[0] == '--derive-kh') {
	print(derive_ft_kh_key(ARGV[1], ARGV[2], ARGV[3]) + '\n');
	exit(0);
}

const force = ('--force' in ARGV);
const do_restore = ('--restore' in ARGV);
const no_reload = ('--no-reload' in ARGV);
const confdir = getenv('ZMESH_UCI_CONFDIR');
const dry_run = (getenv('ZMESH_DRY_RUN') == '1');
const uci = confdir ? cursor(confdir) : cursor();

const ZMESH_UNSET = '__unset__';


/*
 * On co-located AP + 802.11s mesh radios (e.g. mt7915e on DFS channels),
 * a single-BSS hostapd reload can leave an AP iface without an operating
 * channel (Channel: 0 / handle_probe_req: send failed). Detect any AP iface
 * sharing a phy with a mesh point that lost its channel and cycle that radio.
 */
function find_orphaned_ap_radios() {
	let p = popen('iw dev 2>/dev/null', 'r');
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

	let up = popen('ubus call network.wireless status 2>/dev/null', 'r');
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

function has_qca_wifi_device() {
	let found = false;
	uci.load('wireless');
	uci.foreach('wireless', 'wifi-device', (s) => {
		const t = lc('' + (s.type || ''));
		if (t == 'qcawificfg80211' || t == 'qcawifi')
			found = true;
	});
	return found;
}

function reload_wifi() {
	if (!dry_run && !no_reload) {
		/* On QCA qcawificfg80211, ubus call network reload exits 0 but does
		 * not reload the closed-source driver: radio power/channel/enable
		 * changes stay in UCI until /sbin/wifi reload is run. */
		if (has_qca_wifi_device())
			system('/sbin/wifi reload >/dev/null 2>&1');
		else
			system('ubus call network reload >/dev/null 2>&1 || (/sbin/wifi reload >/dev/null 2>&1 &)');
		system('sleep 3');
		heal_orphaned_ap_radios('zmesh-wifi');
	}
}

/* Guest, IoT and additional APs, made by this script */
function extra_section(sn) {
	return index(sn, 'zmesh_guest_') == 0 || index(sn, 'zmesh_iot_') == 0 ||
	       index(sn, 'zmesh_bss_') == 0;
}

/*
 * The guest APs get a network of their own: a bridge without any LAN port, a
 * DHCP pool and a firewall zone that only leads to the WAN zone. Rules on
 * br-lan would not do, the hardware forwards inside a bridge on its own.
 * Everything here has a fixed section name, so it can be taken away again
 * without touching networks of the user.
 */
const GUEST_NET = 'zmesh_guest';
const GUEST_DEV = 'br-zmguest';
const GUEST_ZONE = 'zmguest';
const GUEST_SECTIONS = {
	network: [ 'zmesh_guest_dev', GUEST_NET ],
	dhcp: [ GUEST_NET ],
	firewall: [ 'zmesh_guest_zone', 'zmesh_guest_wan', 'zmesh_guest_dhcp',
		    'zmesh_guest_dns', 'zmesh_guest_dhcpv6', 'zmesh_guest_icmpv6' ]
};

function as_list(v) {
	if (type(v) == 'array')
		return v;
	return filter(split(trim('' + (v ?? '')), /[ \t\r\n]+/), (x) => length(x) > 0);
}

/* Zones that zte-fttr-mgmt and zte-pon-mgmt make to reach other units: masqueraded too, no way out */
const MGMT_ZONES = [ 'fttr_mgmtdn', 'pon_mgmt' ];

/* The WAN zone LAN traffic is routed to; null: this unit is no router */
function guest_wan_zone() {
	if (!uci.load('network') || !uci.load('firewall'))
		return null;
	const lan = uci.get_all('network', 'lan') || {};
	/* An access point has its address from, or its gateway in, the LAN */
	if ((lan.proto || 'static') != 'static' || length('' + (lan.gateway ?? '')))
		return null;
	const zones = [];
	uci.foreach('firewall', 'zone', (s) => { push(zones, s); });
	const lan_zone = filter(zones, (z) => 'lan' in as_list(z.network))[0];
	if (!lan_zone)
		return null;
	const dests = {};
	uci.foreach('firewall', 'forwarding', (s) => {
		if (s.src == lan_zone.name && s.enabled != '0')
			dests[s.dest] = true;
	});
	const wan = filter(zones, (z) => z != lan_zone && dests[z.name] &&
		(z.name == 'wan' || z.masq == '1') && !(z.name in MGMT_ZONES) &&
		length(filter(as_list(z.network), (n) => {
			const i = uci.get_all('network', n);
			return i && i['.type'] == 'interface' && i.disabled != '1' &&
				i.proto != 'none' && i.proto != 'wireguard';
		})) > 0);
	return (filter(wan, (z) => z.name == 'wan')[0] || wan[0])?.name;
}

function ip4_num(s) {
	const m = match('' + (s ?? ''), /^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$/);
	return m ? +m[1] * 16777216 + +m[2] * 65536 + +m[3] * 256 + +m[4] : null;
}

/* A /24 that no other network of this unit uses, the present one if it still fits */
function guest_addr() {
	const used = [];
	const add = (addr, mask) => {
		const a = split('' + (addr ?? ''), '/');
		const ip = ip4_num(a[0]);
		let plen = (a[1] != null) ? +a[1] : (type(mask) == 'int') ? mask : 24;
		const mn = (a[1] == null && type(mask) != 'int') ? ip4_num(mask) : null;
		if (mn != null)
			for (plen = 0; plen < 32 && (mn & (1 << (31 - plen))); plen++);
		if (ip == null || !(plen > 0 && plen <= 32))
			return;
		const size = 1 << (32 - ((plen > 24) ? 24 : plen));
		push(used, { from: ip - ip % size, to: ip - ip % size + size });
	};
	uci.foreach('network', 'interface', (s) => {
		if (s['.name'] != GUEST_NET)
			for (let a in as_list(s.ipaddr))
				add(a, s.netmask);
	});
	if (!confdir) {
		/* Also addresses given by an upstream router */
		try {
			for (let i in require('ubus').connect()?.call('network.interface', 'dump')?.interface)
				if (i.interface != GUEST_NET)
					for (let a in i['ipv4-address'])
						add(a.address, a.mask);
		} catch (e) {}
	}
	const free = (ip) => {
		const n = ip4_num(ip);
		return n != null && !length(filter(used, (u) => n >= u.from && n < u.to));
	};
	const cur = uci.get('network', GUEST_NET, 'ipaddr');
	if (cur && free(cur))
		return cur;
	for (let net in [ '192.168', '10.254' ])
		for (let i = 60; i < 250; i++)
			if (free(`${net}.${i}.1`))
				return `${net}.${i}.1`;
	return null;
}

/* Write @want into its section; false: it was there like this already */
function put_section(conf, sn, stype, want) {
	const cur = uci.get_all(conf, sn);
	let dirty = false;
	if (!cur || cur['.type'] != stype) {
		if (cur)
			uci.delete(conf, sn);
		uci.set(conf, sn, stype);
		dirty = true;
	}
	for (let k, v in want) {
		if (!dirty && sprintf('%J', cur?.[k]) == sprintf('%J', v))
			continue;
		uci.set(conf, sn, k, v);
		dirty = true;
	}
	return dirty;
}

/* Firewall first: it knows the bridge by name, before a client can use it */
function guest_net_reload(dirty) {
	if (no_reload || dry_run)
		return;
	if (dirty.firewall)
		system('/etc/init.d/firewall reload >/dev/null 2>&1');
	if (dirty.network)
		system('ubus call network reload >/dev/null 2>&1');
	if (dirty.dhcp)
		system('/etc/init.d/dnsmasq reload >/dev/null 2>&1; [ ! -x /etc/init.d/odhcpd ] || /etc/init.d/odhcpd reload >/dev/null 2>&1');
}

function guest_net_up(wan) {
	uci.load('dhcp');
	const ip = guest_addr();
	if (!ip)
		return false;
	const dirty = {};
	const put = (conf, sn, stype, want) => {
		if (put_section(conf, sn, stype, want))
			dirty[conf] = true;
	};
	put('network', 'zmesh_guest_dev', 'device', { name: GUEST_DEV, type: 'bridge', bridge_empty: '1' });
	put('network', GUEST_NET, 'interface', {
		device: GUEST_DEV, proto: 'static', ipaddr: ip, netmask: '255.255.255.0', ip6assign: '64'
	});
	put('dhcp', GUEST_NET, 'dhcp', {
		interface: GUEST_NET, start: '10', limit: '240', leasetime: '2h', ra: 'server', dhcpv6: 'server'
	});
	put('firewall', 'zmesh_guest_zone', 'zone', {
		name: GUEST_ZONE, network: [ GUEST_NET ], device: [ GUEST_DEV ],
		input: 'REJECT', output: 'ACCEPT', forward: 'REJECT'
	});
	put('firewall', 'zmesh_guest_wan', 'forwarding', { src: GUEST_ZONE, dest: wan });
	put('firewall', 'zmesh_guest_dhcp', 'rule', {
		name: 'ZMesh-Guest-DHCP', src: GUEST_ZONE, family: 'ipv4', proto: 'udp', dest_port: '67', target: 'ACCEPT'
	});
	put('firewall', 'zmesh_guest_dns', 'rule', {
		name: 'ZMesh-Guest-DNS', src: GUEST_ZONE, proto: 'tcp udp', dest_port: '53', target: 'ACCEPT'
	});
	put('firewall', 'zmesh_guest_dhcpv6', 'rule', {
		name: 'ZMesh-Guest-DHCPv6', src: GUEST_ZONE, family: 'ipv6', proto: 'udp', dest_port: '547', target: 'ACCEPT'
	});
	/* Without these no IPv6 address and no neighbour is found */
	put('firewall', 'zmesh_guest_icmpv6', 'rule', {
		name: 'ZMesh-Guest-ICMPv6', src: GUEST_ZONE, family: 'ipv6', proto: 'icmp',
		icmp_type: [ 'router-solicitation', 'neighbour-solicitation', 'neighbour-advertisement' ],
		target: 'ACCEPT'
	});
	for (let conf in dirty)
		uci.commit(conf);
	guest_net_reload(dirty);
	return true;
}

function guest_net_down() {
	const dirty = {};
	for (let conf, secs in GUEST_SECTIONS) {
		if (!uci.load(conf))
			continue;
		for (let sn in secs) {
			if (!uci.get(conf, sn))
				continue;
			uci.delete(conf, sn);
			dirty[conf] = true;
		}
		if (dirty[conf])
			uci.commit(conf);
	}
	guest_net_reload(dirty);
}

/*
 * Radios off by schedule (zmesh-sched.uc) are switched by apply_radio, which
 * marks them zmesh_sched_off. This gives them back where it does not run.
 */
function sched_undo() {
	const devs = [];
	uci.load('wireless');
	uci.foreach('wireless', 'wifi-device', (s) => {
		if (s.zmesh_sched_off != null)
			push(devs, s);
	});
	for (let s in devs) {
		const dev = s['.name'], was = s.zmesh_orig_disabled ?? ZMESH_UNSET;
		/* Changed by the user since: that value stays */
		if (s.disabled == '1' && s.zmesh_set_disabled == '1') {
			if (was == ZMESH_UNSET)
				uci.delete('wireless', dev, 'disabled');
			else
				uci.set('wireless', dev, 'disabled', was);
		}
		for (let o in [ 'zmesh_orig_disabled', 'zmesh_set_disabled', 'zmesh_sched_off' ])
			if (s[o] != null)
				uci.delete('wireless', dev, o);
	}
	return length(devs) > 0;
}

/* UCI returns fresh arrays for list options. Compare their contents in order. */
function same_ap_value(a, b) {
	return a === b || (type(a) == 'array' && type(b) == 'array' &&
		sprintf('%J', a) === sprintf('%J', b));
}

if ('--guest-check' in ARGV)
	exit(guest_wan_zone() ? 0 : 1);

uci.load('zmesh');
const g = uci.get_all('zmesh', 'global') || {};
const handoff = g.role == 'agent' || g.fttr_slave == '1';
if (do_restore || handoff) {
	let rchanged = sched_undo();
	const del_secs = [];
	const restore_jobs = [];
	const set_marks = [];
	function collect_saved(s) {
		const sn = s['.name'] || '';
		for (let k in keys(s)) {
			if (index(k, 'zmesh_set_') == 0) {
				push(set_marks, { sec: sn, key: k });
				continue;
			}
			if (index(k, 'zmesh_orig_') != 0 || length(k) <= 11)
				continue;
			const opt = substr(k, 11);
			if (handoff && !s.zmesh_set_ac_ap && !(opt in [ 'wds', 'multi_ap', 'wps_pushbutton' ]))
				continue;
			const wrote = s[`zmesh_set_${opt}`];
			push(restore_jobs, { sec: sn, orig_key: k, opt, val: s[k],
				keep: wrote != null && !same_ap_value(s[opt] ?? ZMESH_UNSET, wrote) });
		}
	}
	uci.foreach('wireless', 'wifi-iface', (s) => {
		const sn = s['.name'] || '';
		if (extra_section(sn) || (index(sn, 'zmesh_ac_') == 0 && s.zmesh_managed != '1'))
			push(del_secs, sn);
		else if (index(sn, 'zmesh_ap_') == 0 || (s.zmesh_managed != '1' && index(sn, 'zmesh_') != 0))
			collect_saved(s);
	});
	if (!handoff)
		uci.foreach('wireless', 'wifi-device', collect_saved);
	for (let m in set_marks) {
		uci.delete('wireless', m.sec, m.key);
		rchanged = true;
	}
	for (let sn in del_secs) {
		uci.delete('wireless', sn);
		rchanged = true;
	}
	for (let j in restore_jobs) {
		if (j.keep) {
			/* Changed by the user since: that value stays */
		} else if (j.val == ZMESH_UNSET)
			uci.delete('wireless', j.sec, j.opt);
		else
			uci.set('wireless', j.sec, j.opt, j.val);
		uci.delete('wireless', j.sec, j.orig_key);
		rchanged = true;
	}
	if (rchanged) {
		uci.commit('wireless');
		reload_wifi();
	}
	guest_net_down();
	exit(0);
}

if (g.enabled != '1')
	exit(0);

/* Match zmesh-compile-cfg. Even a disabled profile owns its SSID. */
let ac_profiles = false, ac_guest = false, ac_guest_net = false;
uci.foreach('zmesh', 'wlan_profile', (s) => {
	const name = trim('' + (s.ssid || ''));
	if (!length(name))
		return;
	ac_profiles = true;
	if (lc(trim('' + (s.kind || ''))) != 'guest')
		return;
	if (s['.name'] == 'guest_net' || name == trim('' + (g.guest_ssid || '')))
		ac_guest = true;
	if (!(lc(trim('' + (s.enabled ?? '1'))) in [ '0', 'false', 'off', 'no', 'disabled' ]) &&
	    int(s.vlan_id || 0) == 0)
		ac_guest_net = true;
});

/* Nothing to sync: only a radio that a schedule rule left off comes back */
function no_profile() {
	if (sched_undo()) {
		uci.commit('wireless');
		reload_wifi();
	}
	exit(0);
}

const ssid = trim('' + (g.ssid || ''));
if (!ac_profiles && length(ssid) == 0)
	no_profile();

const key = trim('' + (g.passphrase || g.key || ''));
const enc_raw = trim('' + (g.encryption || 'sae-mixed'));

/* Protect factory-default Wi-Fi until user configures ZMesh or forces sync */
if (!ac_profiles && !force && ssid == 'ZMesh' && length(key) == 0 && g.onboard_state != 'configured')
	no_profile();

uci.load('wireless');
const radios = [];
uci.foreach('wireless', 'wifi-device', (s) => {
	const name = s['.name'];
	if (!name)
		return;
	const raw_band = lc('' + (s.band || ''));
	const explicit = (raw_band in [ '2g', '5g', '5gh', '6g' ]);
	const ch = +(s.channel || 0);
	let band = raw_band;
	if (!explicit) {
		const hw = lc('' + (s.hwmode || ''));
		if ((index(hw, 'a') >= 0 && index(hw, 'g') < 0) || ch >= 36)
			band = '5g';
		else
			band = '2g';
	}
	push(radios, { name, band, oband: band, explicit, ch, sec: s });
});
/* Explicit "band" keeps the historical order rule; inferred 5G keeps '5g' when
 * only one 5G radio exists, and splits low/high (>=100 = 5gh) when multiple exist. */
const count_5g = length(filter(radios, (r) => r.oband == '5g' || r.oband == '5gh'));
let seen_5g = false;
for (let r in radios) {
	r.band = r.oband;
	if (r.band != '5g' && r.band != '5gh')
		continue;
	if (r.explicit) {
		if (r.band == '5gh')
			seen_5g = true;
		else if (seen_5g)
			r.band = '5gh';
		else
			seen_5g = true;
	} else if (count_5g <= 1) {
		r.band = '5g';
		seen_5g = true;
	} else if (r.band == '5gh') {
		seen_5g = true;
	} else if (r.ch >= 100) {
		r.band = '5gh';
		seen_5g = true;
	} else if (r.ch > 0 && r.ch < 100) {
		r.band = '5g';
		seen_5g = true;
	} else if (seen_5g) {
		r.band = '5gh';
	} else {
		r.band = '5g';
		seen_5g = true;
	}
}

/* Several radios of one phy on one band: the band does not say whose a channel is */
const base_band = (b) => (b == '5gh') ? '5g' : b;
for (let r in radios)
	r.shared = length(filter(radios, (o) => o != r && base_band(o.band) == base_band(r.band) &&
		o.sec.path == r.sec.path && o.sec.phy == r.sec.phy)) > 0;

if (length(radios) == 0)
	exit(0);

/* Locate optional local node override matching bridge MAC */
const bridge = trim('' + (g.bridge || 'br-lan'));
const local_mac = lc(trim('' + (getenv('ZMESH_LOCAL_MAC') || readfile(`/sys/class/net/${bridge}/address`) || '')));
let local_ov = null;
if (length(local_mac) >= 12) {
	uci.foreach('zmesh', 'node', (s) => {
		if (lc(trim('' + (s.node_id || s.al_mac || ''))) == local_mac)
			local_ov = s;
	});
}

/*
 * Node sections written by older versions: a single 5G radio on channel 100
 * or higher was saved as band_5gh_*, which was never applied here, so it is
 * dropped. An unticked "disabled" was saved as '0', which switched on again a
 * radio the user had switched off.
 */
if (local_ov) {
	const sn = local_ov['.name'];
	const one_5g = length(filter(radios, (r) => r.band == '5g')) == 1 &&
		!length(filter(radios, (r) => r.band == '5gh'));
	let migrated = false;
	for (let k, v in { ...local_ov }) {
		if ((one_5g && index(k, 'band_5gh_') == 0) ||
		    (match(k, /^band_.*_disabled$/) && v != '1')) {
			uci.delete('zmesh', sn, k);
			migrated = true;
		}
	}
	if (migrated) {
		uci.commit('zmesh');
		local_ov = uci.get_all('zmesh', sn);
	}
}

/* changed: Wi-Fi must be reloaded; marked: only our own markers changed */
let changed = false;
let marked = false;

function save_orig(sec, opt) {
	/* Older installations also have primary zmesh_ap_<radio> sections. */
	if (!sec || (index(sec, 'zmesh_') == 0 && index(sec, 'zmesh_ap_') != 0) ||
	    index(opt, 'zmesh_orig_') == 0)
		return;
	const okey = `zmesh_orig_${opt}`;
	if (uci.get('wireless', sec, okey) != null)
		return;
	const cur = uci.get('wireless', sec, opt);
	uci.set('wireless', sec, okey, (cur == null) ? ZMESH_UNSET : cur);
}

function set_if_diff(sec, opt, val) {
	const cur = uci.get('wireless', sec, opt);
	if (('' + (cur ?? '')) !== ('' + val)) {
		save_orig(sec, opt);
		uci.set('wireless', sec, opt, '' + val);
		changed = true;
	}
}

function del_if_set(sec, opt) {
	const cur = uci.get('wireless', sec, opt);
	if (cur != null) {
		save_orig(sec, opt);
		uci.delete('wireless', sec, opt);
		changed = true;
	}
}

/* Put back the user's value saved before our first change, if any */
function restore_opt(sec, opt) {
	const k = `zmesh_orig_${opt}`;
	const v = uci.get('wireless', sec, k);
	if (v == null)
		return;
	if (v == ZMESH_UNSET)
		uci.delete('wireless', sec, opt);
	else
		uci.set('wireless', sec, opt, v);
	uci.delete('wireless', sec, k);
	changed = true;
}

/*
 * Options of a wifi-device: as above, and what was written is kept, so that a
 * value the user gave the radio later (Network > Wireless) is not put back to
 * an older one when the mesh setting is removed. val null deletes the option.
 */
function set_dev(dev, opt, val) {
	const okey = `zmesh_orig_${opt}`, skey = `zmesh_set_${opt}`;
	const cur = '' + (uci.get('wireless', dev, opt) ?? ZMESH_UNSET);
	const want = (val == null) ? ZMESH_UNSET : '' + val;
	const wrote = uci.get('wireless', dev, skey);
	if (cur == want) {
		/* Taken over by a version without zmesh_set_ */
		if (wrote != want && uci.get('wireless', dev, okey) != null) {
			uci.set('wireless', dev, skey, want);
			marked = true;
		}
		return;
	}
	if (uci.get('wireless', dev, okey) == null || (wrote != null && wrote != cur))
		uci.set('wireless', dev, okey, cur);
	if (val == null)
		uci.delete('wireless', dev, opt);
	else
		uci.set('wireless', dev, opt, want);
	uci.set('wireless', dev, skey, want);
	changed = true;
}

/*
 * Is the present value the one we wrote? Not known without zmesh_set_ (taken
 * over by an older version): it may be the user's own, so it counts as his.
 */
function dev_is_ours(dev, opt) {
	const wrote = uci.get('wireless', dev, `zmesh_set_${opt}`);
	return wrote != null && same_ap_value(uci.get('wireless', dev, opt) ?? ZMESH_UNSET, wrote);
}

function restore_dev(dev, opt) {
	const ours = dev_is_ours(dev, opt);
	if (uci.get('wireless', dev, `zmesh_set_${opt}`) != null) {
		uci.delete('wireless', dev, `zmesh_set_${opt}`);
		marked = true;
	}
	if (ours) {
		restore_opt(dev, opt);
	} else if (uci.get('wireless', dev, `zmesh_orig_${opt}`) != null) {
		uci.delete('wireless', dev, `zmesh_orig_${opt}`);
		marked = true;
	}
}

/* What the option goes back to when the mesh does not set it */
function base_opt(dev, opt) {
	const orig = uci.get('wireless', dev, `zmesh_orig_${opt}`);
	if (orig == null || !dev_is_ours(dev, opt))
		return '' + (uci.get('wireless', dev, opt) ?? '');
	return (orig == ZMESH_UNSET) ? '' : '' + orig;
}

/*
 * What the radio hardware can do: modes from /etc/board.json (wifi-detect),
 * channels and their power limit from nl80211. Empty = not known yet, then
 * nothing is written that depends on it. Tests give both as files.
 */
function read_json(path) {
	try { return json(readfile(path) || 'null'); } catch (e) { return null; }
}

const BOARD_KEY = { '2g': '2G', '5g': '5G', '5gh': '5G', '6g': '6G' };
let hw_cache = null;

function phy_path(name) {
	let p = realpath(`/sys/class/ieee80211/${name}/device`) || '';
	p = replace(p, /^\/sys\/devices\//, '');
	if (match(p, /^platform\/.*\/pci/))
		p = replace(p, /^platform\//, '');
	const idx = (n) => +trim(readfile(`/sys/class/ieee80211/${n}/index`) || '0');
	const all = map(glob(`/sys/class/ieee80211/${name}/device/ieee80211/*`) || [], (x) => basename(x));
	sort(all, (a, b) => idx(a) - idx(b));
	const ofs = index(all, name);
	return (ofs > 0) ? `${p}+${ofs}` : p;
}

function hw_info() {
	if (hw_cache)
		return hw_cache;
	const f = getenv('ZMESH_WIPHY_JSON');
	let w = null;
	if (f) {
		w = read_json(f);
	} else {
		try {
			const nl = require('nl80211');
			w = {
				phys: nl.request(nl.const.NL80211_CMD_GET_WIPHY, nl.const.NLM_F_DUMP, { split_wiphy_dump: true })
			};
		} catch (e) {}
	}
	hw_cache = {
		board: read_json(getenv('ZMESH_BOARD_JSON') || '/etc/board.json')?.wlan || {},
		phys: filter(w?.phys || [], (p) => !!p)
	};
	return hw_cache;
}

function freq_band(f) {
	return (f > 5900) ? '6G' : ((f > 4000) ? '5G' : '2G');
}

function freq_chan(f) {
	return (f == 2484) ? 14 : int((f < 2484) ? (f - 2407) / 5 : ((f < 5950) ? (f - 5000) / 5 : (f - 5950) / 5));
}

/* { modes, freqs } of radio @r */
function radio_hw(r) {
	const hw = hw_info();
	const bk = BOARD_KEY[r.band];
	const cfg = r.sec;
	let phy = null, entry = null;
	const cand = [];
	for (let p in hw.phys) {
		if (!length(filter(p.wiphy_bands || [], (b) => b?.freqs?.[0] && freq_band(b.freqs[0].freq) == bk)))
			continue;
		push(cand, p);
		if ((cfg.phy && cfg.phy == p.wiphy_name) || (cfg.path && cfg.path == (p.path ?? phy_path(p.wiphy_name))))
			phy = p;
	}
	if (!phy && length(cand) == 1)
		phy = cand[0];
	const known = [];
	for (let name, e in hw.board) {
		if (!e?.info?.bands?.[bk])
			continue;
		push(known, e);
		if ((cfg.path && e.path == cfg.path) || (cfg.phy && cfg.phy == name))
			entry = e;
	}
	if (!entry && length(known) == 1)
		entry = known[0];
	const own = (l) => (cfg.radio == null) ? [] :
		(filter(l || [], (x) => x?.index == +cfg.radio)[0]?.freq_ranges || []);
	let ranges = own(phy?.radios);
	if (!length(ranges))
		ranges = map(own(entry?.info?.radios), (x) => ({ start: x[0], end: x[1] }));
	const in_range = (f) => (!length(ranges) && !r.shared) ||
		length(filter(ranges, (x) => f * 1000 >= x.start && f * 1000 <= x.end)) > 0;
	const freqs = [];
	for (let b in (phy?.wiphy_bands || []))
		for (let f in (b?.freqs || []))
			if (f && !f.disabled && freq_band(f.freq) == bk && in_range(f.freq))
				push(freqs, f);
	return {
		modes: filter(entry?.info?.bands?.[bk]?.modes || [], (m) => m != 'NOHT'),
		freqs
	};
}

/* Is there a block of @width MHz with primary channel @ch? The same rule is in luci.zmesh */
function chan_width_ok(band, ch, width) {
	if (band == '2g')
		return ch >= 1 && ch <= 14 && width <= ((ch == 14) ? 20 : 40);
	if (band == '6g')
		return ch >= 1 && ch <= 233 && (ch - 1) % 4 == 0 && (width <= 20 ||
			(width == 40 && ch <= 229) || (width > 40 && width <= 320 && ch <= 221));
	if (!((ch >= 36 && ch <= 64 && ch % 4 == 0) || (ch >= 100 && ch <= 144 && ch % 4 == 0) ||
	      (ch >= 149 && ch <= 177 && ch % 4 == 1)))
		return false;
	if (width <= 20)
		return true;
	if (width <= 80)
		return ch < 165;
	return width == 160 && (ch <= 64 || (ch >= 100 && ch <= 128));
}

function mode_width(ht) {
	const m = match('' + (ht ?? ''), /(320|160|80|40|20)$/);
	return m ? +m[1] : 0;
}

/*
 * Hotplug script 20-zmesh-local-wifi runs this again when a phy appears while
 * this file is there.
 */
const WAIT_FILE = getenv('ZMESH_WIFI_WAIT_FILE') || '/var/run/zmesh/local_wifi_wait';
let waiting = false;

/* Is what the radio can do not known yet, so that these cannot be checked? */
function radio_cfg_waits(r, hw, ch, ht) {
	const n = +(length(ch) ? ch : base_opt(r.name, 'channel')) || 0;
	return (length(ht) && !length(hw.modes)) || (n > 0 && !length(hw.freqs));
}

/* Why the wished channel/mode cannot run on radio @r ('' = it can) */
function radio_cfg_error(r, hw, ch, ht) {
	if (length(ht) && !(ht in hw.modes))
		return `mode ${ht} not supported`;
	const n = +(length(ch) ? ch : base_opt(r.name, 'channel')) || 0;
	const width = mode_width(length(ht) ? ht : base_opt(r.name, 'htmode')) || 20;
	if (length(ch) && n > 0 && !length(filter(hw.freqs, (f) => freq_chan(f.freq) == n)))
		return `channel ${ch} not available`;
	if (n > 0 && !chan_width_ok((r.band == '5gh') ? '5g' : r.band, n, width))
		return `channel ${n} has no ${width} MHz block`;
	return '';
}

/*
 * Power limit in dBm of channel @ch; 0 = not known. Channel auto: the lowest
 * limit of the usable channels, not that of the running one, so that the
 * result is the same on every run. zmesh-agent has the same rule.
 */
function radio_max_power(hw, ch) {
	const n = +ch || 0;
	let max = 0;
	for (let f in hw.freqs) {
		const p = int((f.max_tx_power || 0) / 100);
		if (p > 0 && (n > 0 ? freq_chan(f.freq) == n : (!max || p < max)))
			max = p;
	}
	return max;
}

/* Off by schedule. 5G carries the wireless backhaul, it stays on then */
let quiet = {};
try { quiet = json(readfile(getenv('ZMESH_SCHED_JSON') || '/var/run/zmesh/sched.json')) || {}; } catch (e) {}
const wireless_backhaul = (g.backhaul_policy in [ 'auto', 'wireless' ]);

/* Radio settings of this unit from its node section; what is not set goes back */
function apply_radio(r, ov) {
	const dev = r.name;
	const val = (o) => trim('' + (ov?.[`band_${r.band}_${o}`] ?? ''));
	let ch = val('channel'), ht = val('htmode');
	if (!length(ht))
		ht = trim('' + (g[`band_${r.band}_htmode`] ?? ''));
	const txp = val('txpower'), lvl = val('power_level');
	const hw = (length(ch) || length(ht) || length(lvl)) ? radio_hw(r) : null;

	if (ht == 'auto')
		ht = '';
	const wait = (length(ch) || length(ht)) && radio_cfg_waits(r, hw, ch, ht);
	if (wait) {
		warn(`sync-local-wifi: ${dev} (${r.band}): channels or modes not known yet; channel and width wait\n`);
		waiting = true;
	} else if (length(ch) || length(ht)) {
		const why = radio_cfg_error(r, hw, ch, ht);
		if (length(why)) {
			warn(`sync-local-wifi: ${dev} (${r.band}): ${why}; channel and width not changed\n`);
			ch = ht = '';
		}
	}
	if (!wait) {
		length(ch) ? set_dev(dev, 'channel', ch) : restore_dev(dev, 'channel');
		length(ht) ? set_dev(dev, 'htmode', ht) : restore_dev(dev, 'htmode');
	}

	if (+txp > 0) {
		set_dev(dev, 'txpower', int(+txp));
	} else if (lvl == 'high') {
		set_dev(dev, 'txpower', null);
	} else if (lvl == 'middle' || lvl == 'low') {
		const max = radio_max_power(hw, uci.get('wireless', dev, 'channel'));
		if (max > 0) {
			const p = max - ((lvl == 'low') ? 12 : 6);
			set_dev(dev, 'txpower', (p > 1) ? p : 1);
		} else {
			/* No nl80211 data: what was written before stays */
			warn(`sync-local-wifi: ${dev} (${r.band}): power limit not known, level '${lvl}' not applied\n`);
			waiting = waiting || !length(hw.freqs);
		}
	} else {
		restore_dev(dev, 'txpower');
	}
	/* Off for this unit, for the whole mesh, or by schedule */
	const sched = !!quiet.all && (r.band == '2g' || !wireless_backhaul);
	(val('disabled') == '1' || sched || g[`band_${base_band(r.band)}_disabled`] == '1') ?
		set_dev(dev, 'disabled', '1') : restore_dev(dev, 'disabled');
	if (sched != (uci.get('wireless', dev, 'zmesh_sched_off') != null)) {
		sched ? uci.set('wireless', dev, 'zmesh_sched_off', '1') : uci.delete('wireless', dev, 'zmesh_sched_off');
		marked = true;
	}

	/* 100 ms is the default of the profile and of hostapd: leave the option alone */
	const bi = +val('beacon_int') || +(g.beacon_interval || 0);
	(bi >= 40 && bi <= 1000 && (bi != 100 || +val('beacon_int') > 0)) ?
		set_dev(dev, 'beacon_int', int(bi)) : restore_dev(dev, 'beacon_int');
}

function list_eq(a, b) {
	const aa = (type(a) == 'array') ? a : (a ? [ a ] : []);
	const bb = (type(b) == 'array') ? b : (b ? [ b ] : []);
	if (length(aa) != length(bb))
		return false;
	for (let i = 0; i < length(aa); i++) {
		if ('' + aa[i] !== '' + bb[i])
			return false;
	}
	return true;
}

function set_list_if_diff(sec, opt, arr) {
	const cur = uci.get('wireless', sec, opt);
	if (!list_eq(cur, arr)) {
		save_orig(sec, opt);
		uci.set('wireless', sec, opt, arr);
		changed = true;
	}
}

function normalize_sec(req_enc, req_key, band) {
	let e = trim('' + (req_enc || 'sae-mixed'));
	let k = trim('' + (req_key || ''));
	if (e == 'none' || length(k) < 8)
		return { enc: 'none', key: '' };
	if (!(e in [ 'sae-mixed', 'sae', 'psk2', 'psk-mixed', 'psk2+ccmp' ]))
		e = 'sae-mixed';
	if (band == '6g' && e != 'sae')
		e = 'sae';
	return { enc: e, key: k };
}

/*
 * Security of a guest, IoT or additional AP: null when it cannot be had as
 * asked (a key hostapd would refuse). The caller then leaves the AP out, it is
 * never opened instead.
 */
function extra_sec(e, k) {
	const n = length(k);
	if (e == 'none')
		return { enc: 'none', key: '' };
	if (!(e in [ 'psk2', 'psk-mixed', 'psk2+ccmp', 'sae', 'sae-mixed' ]))
		return null;
	if ((n >= 8 && n <= 63) || (n == 64 && match(k, /^[0-9a-fA-F]+$/)))
		return { enc: e, key: k };
	return null;
}

/* Guest and IoT: no key is open by choice */
function key_sec(k) {
	return extra_sec(length(k) ? 'psk2' : 'none', k);
}

/*
 * M5-T1: Resolve tri-state roam_11r ('auto' | '0' | '1') via live zmeshd
 * ft_runtime.json, falling back to persisted roam_cluster_state.json at boot.
 */
function resolve_effective_11r(raw_mode) {
	const m = lc(trim('' + (raw_mode ?? 'auto')));
	if (m == '0' || m == 'false' || m == 'off')
		return false;
	if (m == '1' || m == 'true' || m == 'on')
		return true;

	const rt_path = getenv('ZMESH_FT_RUNTIME_JSON') || '/var/run/zmesh/ft_runtime.json';
	const rt_txt = readfile(rt_path);
	if (rt_txt) {
		try {
			const rt = json(rt_txt);
			if (type(rt) == 'object' && ('effective_11r' in rt))
				return !!rt.effective_11r;
		} catch (e) {}
	}

	const st_path = getenv('ZMESH_CLUSTER_STATE_JSON') || '/etc/zmesh/roam_cluster_state.json';
	const st_txt = readfile(st_path);
	if (st_txt) {
		try {
			const st = json(st_txt);
			if (type(st) == 'object') {
				if (st.had_hetero_nodes === true || st.last_effective_11r === false)
					return false;
			}
		} catch (e) {}
	}
	return true;
}

/*
 * With stock ZTE slaves on 802.11r zmeshd uses their mobility domain, which
 * cannot be changed on them. Its state files say so; the persisted one is for
 * the start, before zmeshd runs.
 */
function resolve_mdid(raw_mdid, raw_mode) {
	const m = lc(trim('' + (raw_mode ?? 'auto')));
	if (m != '1' && m != 'true' && m != 'on')
		return normalize_mdid_hex4(raw_mdid);

	for (let p in [ getenv('ZMESH_FT_RUNTIME_JSON') || '/var/run/zmesh/ft_runtime.json',
			getenv('ZMESH_CLUSTER_STATE_JSON') || '/etc/zmesh/roam_cluster_state.json' ]) {
		const txt = readfile(p);
		if (!txt)
			continue;
		try {
			const st = json(txt);
			if (type(st) == 'object')
				return normalize_mdid_hex4((st.zte_ft === true && st.mdid) ? st.mdid : raw_mdid);
		} catch (e) {}
	}
	return normalize_mdid_hex4(raw_mdid);
}

const smart_connect = (g.smart_connect != '0');
const sfx = g.essid_suffix || '-5G';
const hidden = (g.hidden == '1') ? '1' : '0';
const r11k = (g.roam_11k != '0') ? '1' : '0';
const r11v = (g.roam_11v != '0') ? '1' : '0';
const r11r = resolve_effective_11r(g.roam_11r);
const mdom = resolve_mdid(g.mobility_domain, g.roam_11r);
const acl_mode = trim('' + (g.acl_mode || 'disabled'));
const raw_acl = g.acl_mac;
const acl_list = (type(raw_acl) == 'array') ? raw_acl : (raw_acl ? [ raw_acl ] : []);
const acl_on = (acl_mode == 'allow' || acl_mode == 'deny') && length(acl_list) > 0;

let guest_en = (!ac_guest && g.guest_enabled == '1' && length(trim('' + (g.guest_ssid || ''))) > 0);
const guest_ssid = trim('' + (g.guest_ssid || 'ZMesh-Guest'));
const guest_key = trim('' + (g.guest_key || g.guest_passphrase || ''));
const iot_en = (!ac_profiles && g.iot_enabled == '1' && length(trim('' + (g.iot_ssid || ''))) > 0);
const iot_ssid = trim('' + (g.iot_ssid || 'ZMesh-IoT'));
const iot_key = trim('' + (g.iot_key || g.iot_passphrase || ''));

/* No router, no guest network: in the home LAN a guest would reach everything */
if (guest_en && !key_sec(guest_key))
	guest_en = false;
let guest_net = guest_en || ac_guest_net;
if (guest_net) {
	const wan = guest_wan_zone();
	if (!wan || !guest_net_up(wan)) {
		warn(wan ? 'sync-local-wifi: no free address range, guest Wi-Fi not started\n' :
			'sync-local-wifi: this unit does not route to a WAN, guest Wi-Fi not started\n');
		guest_net = false;
		guest_en = false;
	}
}

/* Additional networks of the Quick Setup page */
const extra_bss = [];
uci.foreach('zmesh', 'bss', (s) => {
	/* Tagged additional networks are bound to their VLAN by apply-local-ac. */
	if (int(s.vlan_id || 0) != 0)
		return;
	const name = trim('' + (s.ssid ?? ''));
	if (!ac_profiles && s.enabled != '0' && length(name) && length(extra_bss) < 4)
		push(extra_bss, {
			band: (s.band in [ '2g', '5g' ]) ? s.band : 'both',
			ssid: name,
			enc: s.encryption || 'psk2',
			key: '' + (s.key || s.passphrase || ''),
			hidden: (s.hidden == '1') ? '1' : '0',
			isolate: (s.isolate == '1') ? '1' : '0'
		});
});

/* MAC list from the time as an agent (zmesh-agent), the user's own one back */
uci.foreach('wireless', 'wifi-iface', (s) => {
	if (s.zmesh_acl == null)
		return;
	const sn = s['.name'];
	for (let opt in [ 'macfilter', 'maclist' ]) {
		if (s[`zmesh_acl_${opt}`] != null) {
			uci.set('wireless', sn, opt, s[`zmesh_acl_${opt}`]);
			uci.delete('wireless', sn, `zmesh_acl_${opt}`);
		} else {
			uci.delete('wireless', sn, opt);
		}
	}
	uci.delete('wireless', sn, 'zmesh_acl');
	changed = true;
});

const all_ifaces = [];
uci.foreach('wireless', 'wifi-iface', (s) => {
	push(all_ifaces, s);
});

/* Release the previous owner's options before the next profile is applied. */
for (let s in all_ifaces) {
	const sn = s['.name'];
	if (ac_profiles) {
		restore_opt(sn, 'multi_ap');
		restore_opt(sn, 'wps_pushbutton');
	} else if (s.zmesh_set_ac_ap) {
		for (let k in keys(s))
			if (index(k, 'zmesh_set_') == 0 && k != 'zmesh_set_ac_ap')
				restore_dev(sn, substr(k, 10));
		uci.delete('wireless', sn, 'zmesh_set_ac_ap');
		marked = true;
	}
}

const keep_extra = {};

/* Guest, IoT or additional AP on radio @dev; @sec null: not possible as asked */
function put_extra_ap(sn, dev, opts, sec) {
	if (!sec)
		return;
	keep_extra[sn] = true;
	if (!uci.get('wireless', sn)) {
		uci.set('wireless', sn, 'wifi-iface');
		changed = true;
	}
	set_if_diff(sn, 'device', dev);
	set_if_diff(sn, 'mode', 'ap');
	for (let k, v in opts)
		set_if_diff(sn, k, v);
	/* qcawificfg80211 needs the same SAE dialect on extra BSSes as on the
	 * primary AP: sae-mixed -> psk2+ccmp + sae=1, sae -> ccmp + sae=1. */
	let dev_sec = null;
	for (let r in radios)
		if (r.name == dev)
			dev_sec = r.sec;
	const is_qca = dev_sec && (dev_sec.type == 'qcawificfg80211' || dev_sec.type == 'qcawifi');
	let enc = sec.enc, qca_sae = null, qca_pmf = null;
	if (is_qca) {
		if (enc == 'sae-mixed') {
			enc = 'psk2+ccmp';
			qca_sae = '1';
			qca_pmf = '1';
		} else if (enc == 'sae') {
			enc = 'ccmp';
			qca_sae = '1';
			qca_pmf = '2';
		}
	}
	set_if_diff(sn, 'encryption', enc);
	if (qca_sae != null) {
		set_if_diff(sn, 'sae', qca_sae);
		set_if_diff(sn, 'ieee80211w', qca_pmf);
	} else if (is_qca) {
		del_if_set(sn, 'sae');
		del_if_set(sn, 'ieee80211w');
	}
	if (sec.enc == 'none') {
		del_if_set(sn, 'key');
		del_if_set(sn, 'sae_password');
	} else {
		set_if_diff(sn, 'key', sec.key);
		/* QWRT native LuCI keeps WPA3 passphrases in list sae_password;
		 * a stale list makes SAE keep an old key while WPA2 got the new
		 * one (FT-SAE mismatch against the node). */
		if (qca_sae != null)
			set_list_if_diff(sn, 'sae_password', [ sec.key ]);
		else if (is_qca)
			del_if_set(sn, 'sae_password');
	}
	set_if_diff(sn, 'disabled', (quiet.guest && index(sn, 'zmesh_guest_') == 0) ? '1' : '0');
	if (acl_on) {
		set_if_diff(sn, 'macfilter', acl_mode);
		set_list_if_diff(sn, 'maclist', acl_list);
	} else {
		del_if_set(sn, 'macfilter');
		del_if_set(sn, 'maclist');
	}
	/* Old printers and cameras fail on the Wi-Fi 6/7 parts of the beacon */
	if (g.wifi5_compat == '1' && index(sn, 'zmesh_guest_') != 0)
		set_list_if_diff(sn, 'hostapd_bss_options', [ 'disable_11ax=1', 'disable_11be=1' ]);
	else
		del_if_set(sn, 'hostapd_bss_options');
}

for (let r in radios) {
	const dev = r.name;
	const band = r.band;

	/* Without the MAC the node section is not known: keep what is set */
	if (length(local_mac) >= 12)
		apply_radio(r, local_ov);

	/* Find primary LAN AP wifi-iface for this radio */
	let primary = null;
	for (let s in all_ifaces) {
		if (s.device != dev || s.mode != 'ap')
			continue;
		const sn = s['.name'] || '';
		if (extra_section(sn) || index(sn, 'zmesh_ac_') == 0 ||
		    index(sn, 'zmesh_extra_') == 0 || index(sn, 'zmesh_bh_') == 0)
			continue;
		if (s.network && s.network != 'lan')
			continue;
		if (!primary || sn == `default_${dev}` ||
		    (sn == `zmesh_ap_${dev}` && primary['.name'] != `default_${dev}`))
			primary = s;
	}

	if (primary && !ac_profiles) {
		const psec = primary['.name'];
		let t_ssid = ssid;
		let t_enc = enc_raw;
		let t_key = key;
		const raw_key_5g = trim('' + (g.passphrase_5g || g.key_5g || ''));
		const raw_key_5gh = trim('' + (g.passphrase_5gh || g.key_5gh || ''));
		if (!smart_connect && band == '5g') {
			t_ssid = length(trim('' + (g.ssid_5g || ''))) > 0 ? trim('' + g.ssid_5g) : (ssid + sfx);
			t_enc = length(trim('' + (g.encryption_5g || ''))) > 0 ? trim('' + g.encryption_5g) : enc_raw;
			t_key = length(raw_key_5g) > 0 ? raw_key_5g : key;
		} else if (!smart_connect && (band == '5gh' || band == '6g')) {
			const fb5 = length(trim('' + (g.ssid_5g || ''))) > 0 ? trim('' + g.ssid_5g) : (ssid + (band == '6g' ? '-6G' : '-5G2'));
			t_ssid = length(trim('' + (g.ssid_5gh || ''))) > 0 ? trim('' + g.ssid_5gh) : fb5;
			t_enc = length(trim('' + (g.encryption_5gh || ''))) > 0 ? trim('' + g.encryption_5gh) : (g.encryption_5g || enc_raw);
			t_key = length(raw_key_5gh) > 0 ? raw_key_5gh : (length(raw_key_5g) > 0 ? raw_key_5g : key);
		}
		const ov_ssid = local_ov ? trim('' + (local_ov.ssid_override || '')) : '';
		if (length(ov_ssid) > 0)
			t_ssid = ov_ssid;
		const sec_cfg = normalize_sec(t_enc, t_key, band);
		const is_qca = (r.sec.type == 'qcawificfg80211' || r.sec.type == 'qcawifi');

		set_if_diff(psec, 'ssid', t_ssid);
		if (is_qca) {
			/* QCA qcawificfg80211 expects psk2+ccmp + sae=1 for transition mode */
			if (sec_cfg.enc == 'sae-mixed') {
				set_if_diff(psec, 'encryption', 'psk2+ccmp');
				set_if_diff(psec, 'sae', '1');
				set_if_diff(psec, 'ieee80211w', '1');
			} else if (sec_cfg.enc == 'sae') {
				/* QCA qcawificfg80211.sh handles pure SAE under ccmp*|gcmp*
				 * with sae=1 + ieee80211w=2 (same as zmesh-agent). */
				set_if_diff(psec, 'encryption', 'ccmp');
				set_if_diff(psec, 'sae', '1');
				set_if_diff(psec, 'ieee80211w', '2');
			} else {
				set_if_diff(psec, 'encryption', sec_cfg.enc);
				del_if_set(psec, 'sae');
				del_if_set(psec, 'ieee80211w');
			}
			/* Keep list sae_password in lockstep with option key so the
			 * WPA3-SAE passphrase never trails the WPA2 one. */
			if (sec_cfg.enc == 'sae-mixed' || sec_cfg.enc == 'sae')
				set_list_if_diff(psec, 'sae_password', [ sec_cfg.key ]);
			else
				del_if_set(psec, 'sae_password');
		} else {
			set_if_diff(psec, 'encryption', sec_cfg.enc);
		}
		if (sec_cfg.enc == 'none')
			del_if_set(psec, 'key');
		else
			set_if_diff(psec, 'key', sec_cfg.key);
		set_if_diff(psec, 'hidden', hidden);
		set_if_diff(psec, 'ieee80211k', r11k);
		set_if_diff(psec, 'rrm_neighbor_report', r11k);
		set_if_diff(psec, 'rrm_beacon_report', r11k);
		set_if_diff(psec, 'bss_transition', r11v);
		set_if_diff(psec, 'wnm_sleep_mode', r11v);

		if (r11r && sec_cfg.enc != 'none' && length(sec_cfg.key) >= 8) {
			const is_sae = (sec_cfg.enc == 'sae' || sec_cfg.enc == 'sae-mixed');
			set_if_diff(psec, 'ieee80211r', '1');
			set_if_diff(psec, 'mobility_domain', mdom);
			set_if_diff(psec, 'ft_over_ds', '0');
			if (is_sae) {
				const kh_key = derive_ft_kh_key(sec_cfg.key, mdom, t_ssid);
				const kh_sep = is_qca ? ' ' : ',';
				set_if_diff(psec, 'ft_psk_generate_local', '0');
				set_list_if_diff(psec, 'r0kh', [ `ff:ff:ff:ff:ff:ff${kh_sep}*${kh_sep}${kh_key}` ]);
				set_list_if_diff(psec, 'r1kh', [ `00:00:00:00:00:00${kh_sep}00:00:00:00:00:00${kh_sep}${kh_key}` ]);
			} else {
				set_if_diff(psec, 'ft_psk_generate_local', '1');
				del_if_set(psec, 'r0kh');
				del_if_set(psec, 'r1kh');
			}
		} else {
			set_if_diff(psec, 'ieee80211r', '0');
			del_if_set(psec, 'ft_psk_generate_local');
			del_if_set(psec, 'r0kh');
			del_if_set(psec, 'r1kh');
		}

		if (acl_on) {
			set_if_diff(psec, 'macfilter', acl_mode);
			set_list_if_diff(psec, 'maclist', acl_list);
		} else {
			del_if_set(psec, 'macfilter');
			del_if_set(psec, 'maclist');
		}

		if (wireless_backhaul) {
			set_if_diff(psec, 'wds', '1');
			set_if_diff(psec, 'multi_ap', '3');
			set_if_diff(psec, 'wps_pushbutton', '1');
		} else {
			restore_opt(psec, 'wds');
			restore_opt(psec, 'multi_ap');
			restore_opt(psec, 'wps_pushbutton');
		}
	}

	if (guest_en && (band == '2g' || band == '5g'))
		put_extra_ap(`zmesh_guest_${dev}`, dev, {
			network: GUEST_NET, ssid: guest_ssid, isolate: '1'
		}, key_sec(guest_key));
	if (iot_en && band == '2g')
		put_extra_ap(`zmesh_iot_${dev}`, dev, {
			network: 'lan', ssid: iot_ssid
		}, key_sec(iot_key));
	for (let i, b in extra_bss)
		if (band == b.band || (b.band == 'both' && (band == '2g' || band == '5g')))
			put_extra_ap(`zmesh_bss_${i + 1}_${dev}`, dev, {
				network: 'lan', ssid: b.ssid, hidden: b.hidden, isolate: b.isolate
			}, extra_sec(b.enc, b.key));
}

for (let s in all_ifaces) {
	const sn = s['.name'] || '';
	if (index(sn, 'zmesh_ac_') == 0 && s.zmesh_ac_guest == '1') {
		if (s.network == GUEST_NET && !guest_net) {
			uci.delete('wireless', sn);
			changed = true;
			continue;
		}
		set_if_diff(sn, 'disabled', quiet.guest ? '1' : '0');
	}
	if (extra_section(sn) && !keep_extra[sn]) {
		uci.delete('wireless', sn);
		changed = true;
	}
}

if (changed || marked)
	uci.commit('wireless');
if (waiting) {
	/* At boot this can run before anything else has made the directory */
	mkdir(dirname(WAIT_FILE), 0700);
	writefile(WAIT_FILE, '');
} else {
	unlink(WAIT_FILE);
}
if (changed)
	reload_wifi();
if (!guest_net)
	guest_net_down();
exit(0);

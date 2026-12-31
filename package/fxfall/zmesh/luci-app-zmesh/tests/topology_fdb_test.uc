// SPDX-License-Identifier: GPL-2.0-only
'use strict';
/*
 * Host ucode unit test for luci.zmesh build_topology_nodes() FDB cross-check.
 * Usage:
 *   ucode -L <ucode_lib>/* luci-app-zmesh/tests/topology_fdb_test.uc <path/to/luci.zmesh>
 */
import { readfile } from 'fs';

const SRC = ARGV[0] || 'luci-app-zmesh/root/usr/share/rpcd/ucode/luci.zmesh';

let code = readfile(SRC);
if (!code) {
	warn(`Cannot read ${SRC}\n`);
	exit(1);
}

code = replace(code, "import { cursor } from 'uci';", 'const cursor = () => global.__uci;');
code = replace(code, "import { connect } from 'ubus';", 'const connect = () => global.__ubus;');
code = replace(code, 'popen(', 'global.__pipe(');
code = replace(code, 'function read_dhcp_arp_maps() {', 'function read_dhcp_arp_maps() {\n\treturn global.__net_maps;');
code = replace(code, 'function read_bridge_fdb(bridge) {', 'function read_bridge_fdb(bridge) {\n\treturn global.__fdb_map;');
code = replace(code, 'function read_local_wireless(', 'function read_local_wireless_orig(');
code = replace(code, 'function read_local_ports(', 'function read_local_ports_orig(');
code = replace(code, 'function read_bridge_ipv4(bridge) {', "function read_bridge_ipv4(bridge) {\n\treturn '192.168.1.1';");
code = replace(code, 'function has_panel_leds() {', 'function has_panel_leds() {\n\treturn false;');
code = replace(code, 'function read_openwrt_fw_version() {', "function read_openwrt_fw_version() {\n\treturn 'test';");
code = replace(code, 'function build_topology_nodes(',
	'function read_local_wireless() { return global.__wifi_info; }\n' +
	'function read_local_ports() { return global.__port_info; }\n' +
	'function build_topology_nodes(');
code = replace(code, "return { 'luci.zmesh': methods };",
	"global.__topo = build_topology_nodes;\nreturn { 'luci.zmesh': methods };");

global.__pipe = (cmd) => {
	const m = match(cmd, /^iw dev (\S+) station dump/);
	if (!m)
		return null;
	global.__dumps++;
	return { read: () => global.__stations[m[1]] || '', close: () => true };
};
global.__ubus = {
	call: (obj, op) => obj == 'zte.fttr' && op == 'status' ? global.__fttr : null,
	list: () => []
};
global.__uci = {
	load: () => true,
	foreach: () => {},
	get: (c, s, o) => (c == 'network' && s == 'lan' && o == 'ipaddr') ? '192.168.1.1' : null
};

let ok = true;
loadstring(code)();

const CTRL = '02:00:00:00:00:01';
const NODE_A = '02:00:00:00:00:aa';
const NODE_A_BR = '02:00:00:00:00:ab';
const NODE_B = '02:00:00:00:00:bb';
const CLI1 = '02:00:00:00:01:01';
const CLI2 = '02:00:00:00:01:02';

function check(cond, msg) {
	if (!cond) {
		print(`FAIL ${msg}\n`);
		ok = false;
	} else {
		print(`PASS ${msg}\n`);
	}
}

function run_topo(fdb, net_maps, raw_nodes, opts) {
	opts = opts || {};
	global.__fdb_map = fdb;
	global.__net_maps = net_maps;
	global.__stations = opts.stations || {};
	global.__dumps = 0;
	global.__fttr = opts.onu ? { onus: [ opts.onu ] } : null;
	global.__wifi_info = { driver: 'nl80211', radios: [], wifi_clients: opts.wifi_clients || [] };
	global.__port_info = { ports: [], speed_by_if: { lan1: 1000, lan2: 1000, wan: 1000 } };
	const res = global.__topo(
		global.__uci,
		{ bridge: 'br-lan', role: opts.role || 'controller' },
		{ al_mac: CTRL, role: opts.role || 'controller' },
		raw_nodes,
		'disabled',
		[],
		opts.agent_info || null
	);
	const list = (type(res) == 'array') ? res : (res.nodes || []);
	const by_mac = {};
	for (let i = 0; i < length(list); i++) {
		const key = (i == 0) ? 'ctrl' : list[i].al_mac;
		by_mac[key] = opts.nodes ? list[i] : (list[i].clients || []);
	}
	return by_mac;
}

/* Use reported station capabilities even if the node's backhaul is wired. */
{
	const remote = (data) => run_topo({ [NODE_A]: 'lan1' },
		{ ip_by_mac: {}, host_by_mac: {}, arp_alive: {} },
		[ { al_mac: NODE_A, online: true, backhaul_type: 'wired',
		    clients: [ { mac: CLI1, conn_type: 'wifi', band: '5G', signal: -55, tx_mbps: 1201, ...data } ] } ]
	)[NODE_A][0];
	const no_caps = (c) => c.wifi_gen === 0 && !exists(c, 'kv_11k') && !exists(c, 'kv_11v');
	const caps = { wifi_gen: 6, kv_11k: true, kv_11v: true };
	const sta = remote({ ...caps, phy_mode: '11ac' });
	check(sta.wifi_gen === 6 && sta.kv_11k === true && sta.kv_11v === true &&
	      sta.band == '5G' && sta.signal == -55 && sta.tx_mbps == 1201, 'remote station reports take precedence');
	const k = remote({ wifi_gen: 4, kv_11k: true, kv_11v: false });
	const v = remote({ wifi_gen: 0, kv_11v: true });
	check(k.wifi_gen === 4 && k.kv_11k === true && k.kv_11v === false &&
	      v.wifi_gen === 0 && !exists(v, 'kv_11k') && v.kv_11v === true, 'generation and K/V are independent');
	check(no_caps(remote({})), 'legacy station rate and band do not imply capabilities');
	for (let gen in [ '6', 5.5, 8, 3 ])
		check(no_caps(remote({ wifi_gen: gen, kv_11k: 'false', kv_11v: 1 })), 'reject malformed station fields ' + gen);
	for (let ct in [ 'wired', 'lan' ])
		check(no_caps(remote({ ...caps, conn_type: ct, phy_mode: '11be' })), 'no wireless badges on ' + ct);
	check(no_caps(remote({ ...caps, band: 'LAN' })) && no_caps(remote({ ...caps, conn_type: false })),
	      'ignore capabilities on conflicting or malformed connection types');
	for (let mode, gen in { '11n': 4, 'VHT80': 5, '802.11ax': 6, 'EHT320': 7, other: 0 })
		check(remote({ phy_mode: mode }).wifi_gen === gen, 'remote PHY mode ' + mode);
	const local = run_topo({}, { ip_by_mac: {}, host_by_mac: {}, arp_alive: {} },
		[ { al_mac: NODE_A, online: true, clients: [ { mac: CLI1, ...caps } ] } ],
		{ wifi_clients: [ { mac: CLI1, conn_type: 'wifi', wifi_gen: 5, kv_11k: false, kv_11v: true } ] });
	check(!length(local[NODE_A]) && local.ctrl[0].wifi_gen === 5 && local.ctrl[0].kv_11k === false &&
	      local.ctrl[0].kv_11v === true, 'local station takes precedence over a stale remote copy');
}

/* 1. Wired node on lan1 leaks controller direct-wired static client on lan2 */
{
	const m = run_topo(
		{ [NODE_A]: 'lan1', [CLI1]: 'lan2' },
		{ ip_by_mac: {}, host_by_mac: {}, arp_alive: {} },
		[{ al_mac: NODE_A, online: true, backhaul_type: 'wired', backhaul_port: 'LAN1',
		   clients: [{ mac: CLI1, ip: '192.168.1.99', hostname: 'NAS', conn_type: 'wired' }] }]
	);
	check(length(m[NODE_A]) == 0 && length(m.ctrl) == 1 &&
	      m.ctrl[0].mac == CLI1 && m.ctrl[0].ip == '192.168.1.99' && m.ctrl[0].hostname == 'NAS',
	      '1. reclaim controller direct-wired static client leaked by remote node');
}

/* 2. Remote node AL-MAC missing from FDB with self-reported backhaul_port="WAN" must NOT evict clients */
{
	const m = run_topo(
		{ [CLI1]: 'lan2' },
		{ ip_by_mac: { [CLI1]: '192.168.1.50' }, host_by_mac: { [CLI1]: 'Phone' }, arp_alive: { [CLI1]: true } },
		[{ al_mac: NODE_A, online: true, backhaul_type: 'wired', backhaul_port: 'WAN',
		   clients: [{ mac: CLI1, ip: '192.168.1.50', hostname: 'Phone', conn_type: 'wifi', band: '5G', signal: -55 }] }]
	);
	check(length(m[NODE_A]) == 1 && m[NODE_A][0].mac == CLI1 && length(m.ctrl) == 0,
	      '2. remote backhaul_port label does not falsely evict genuine remote clients');
}

/* 3. Remote node AL-MAC missing from FDB, but br_mac is in FDB (lan1): still reclaims controller lan2 client */
{
	const m = run_topo(
		{ [NODE_A_BR]: 'lan1', [CLI1]: 'lan2' },
		{ ip_by_mac: {}, host_by_mac: {}, arp_alive: {} },
		[{ al_mac: NODE_A, br_mac: NODE_A_BR, online: true, backhaul_type: 'wired', backhaul_port: 'WAN',
		   clients: [{ mac: CLI1, ip: '192.168.1.88', hostname: 'Printer', conn_type: 'wired' }] }]
	);
	check(length(m[NODE_A]) == 0 && length(m.ctrl) == 1 && m.ctrl[0].mac == CLI1,
	      '3. br_mac FDB fallback reclaims controller wired client');
}

/* 4. Stale controller Wi-Fi FDB entry after client roamed to wired Node A (no wireless BH nodes) */
{
	const m = run_topo(
		{ [NODE_A]: 'lan1', [CLI1]: 'phy1-ap0' },
		{ ip_by_mac: { [CLI1]: '192.168.1.60' }, host_by_mac: { [CLI1]: 'RoamPhone' }, arp_alive: { [CLI1]: true } },
		[{ al_mac: NODE_A, online: true, backhaul_type: 'wired',
		   clients: [{ mac: CLI1, ip: '192.168.1.60', hostname: 'RoamPhone', conn_type: 'wifi', band: '5G', signal: -52 }] }]
	);
	check(length(m[NODE_A]) == 1 && m[NODE_A][0].mac == CLI1 && length(m.ctrl) == 0,
	      '4. stale controller Wi-Fi FDB does not vanish client roamed to wired remote node');
}

/* 5. Wired Node A (lan1) leaks client genuinely behind wireless-BH Node B (phy1-ap0) */
{
	const m = run_topo(
		{ [NODE_A]: 'lan1', [NODE_B]: 'phy1-ap0', [CLI1]: 'phy1-ap0' },
		{ ip_by_mac: { [CLI1]: '192.168.1.70' }, host_by_mac: { [CLI1]: 'WBHPhone' }, arp_alive: { [CLI1]: true } },
		[
			{ al_mac: NODE_A, online: true, backhaul_type: 'wired',
			  clients: [{ mac: CLI1, ip: '192.168.1.70', hostname: 'WBHPhone', conn_type: 'wired' }] },
			{ al_mac: NODE_B, online: true, backhaul_type: 'wds',
			  clients: [{ mac: CLI1, ip: '192.168.1.70', hostname: 'WBHPhone', conn_type: 'wifi', band: '5G', signal: -50 }] }
		]
	);
	check(length(m[NODE_A]) == 0 && length(m[NODE_B]) == 1 && m[NODE_B][0].mac == CLI1 && length(m.ctrl) == 0,
	      '5. wired node leak rejected in favor of active wireless-backhaul node');
}

/* 6. Wireless-BH Node B (phy1-ap0) leaks controller direct-wired client (lan2) */
{
	const m = run_topo(
		{ [NODE_B]: 'phy1-ap0', [CLI1]: 'lan2' },
		{ ip_by_mac: {}, host_by_mac: {}, arp_alive: {} },
		[{ al_mac: NODE_B, online: true, backhaul_type: 'wds',
		   clients: [{ mac: CLI1, ip: '192.168.1.77', hostname: 'SwitchHost', conn_type: 'wired' }] }]
	);
	check(length(m[NODE_B]) == 0 && length(m.ctrl) == 1 && m.ctrl[0].mac == CLI1,
	      '6. wireless-backhaul node leak reclaimed onto controller wired port');
}

/* 7. agent_mode skips uplink_port in Pass 2 */
{
	const m = run_topo(
		{ [NODE_A]: 'wan', [CLI1]: 'wan', [CLI2]: 'lan1' },
		{ ip_by_mac: { [CLI1]: '192.168.1.2', [CLI2]: '192.168.1.3' }, host_by_mac: {}, arp_alive: { [CLI1]: true, [CLI2]: true } },
		[],
		{ role: 'agent', agent_info: { mode: true, status: { controller_mac: NODE_A, backhaul: 'wired' } } }
	);
	check(length(m.ctrl) == 1 && m.ctrl[0].mac == CLI2,
	      '7. agent_mode excludes uplink_port clients from local Pass 2');
}

/* Multiple mesh peers share the same bridge port. */
{
	const a = { al_mac: NODE_A, backhaul_port: 'mesh0', online: true };
	const b = { ...a, al_mac: NODE_B, backhaul_type: '80211s' };
	const station = (mac, signal, tx, rx, state) =>
		'Station ' + mac + ' (on mesh0)\n signal: ' + signal + ' dBm\n tx bitrate: ' + tx +
		' MBit/s\n rx bitrate: ' + rx + ' MBit/s\n' + (state ? ' mesh plink: ' + state + '\n' : '');
	const sa = station(NODE_A, -55, 144.4, 72.7, 'ESTAB');
	const sb = station(uc(NODE_B), -67, 866.7, 400, 'ESTAB');
	const peers = (agents, dump, onu, fdb) => run_topo(fdb || {},
		{ ip_by_mac: {}, host_by_mac: {}, arp_alive: {} }, agents,
		{ nodes: true, stations: { mesh0: dump }, onu });
	const empty = (n) => n.link_rssi_dbm == null && !n.link_tx_mbps && !n.link_rx_mbps;
	for (let dump in [ sa + sb, sb + sa ]) {
		const m = peers([ a, b ], dump);
		check(m[NODE_A].link_rssi_dbm == -55 && m[NODE_A].link_tx_mbps == 144 &&
		      m[NODE_A].link_rx_mbps == 73, 'inferred mesh matches A');
		check(m[NODE_B].link_rssi_dbm == -67 && m[NODE_B].link_tx_mbps == 867 &&
		      m[NODE_B].link_rx_mbps == 400, 'explicit mesh matches B');
		check(global.__dumps == 1, 'one station snapshot per shared port');
	}
	check(empty(peers([ a ], sb)[NODE_A]), 'unrelated sole station');
	check(empty(peers([ a ], '')[NODE_A]), 'empty station dump');
	check(empty(peers([ a ], station(NODE_A, -78, 90, 40, 'LISTEN'))[NODE_A]), 'inactive peer');
	const rates = peers([ { ...a, link_rssi_dbm: -42, link_tx_mbps: 70 } ], sa)[NODE_A];
	check(rates.link_rssi_dbm == -42 && rates.link_tx_mbps == 70 && rates.link_rx_mbps == 73,
	      'reported link values take precedence');
	const br = { ...a, br_mac: NODE_A_BR };
	const sbr = station(NODE_A_BR, -52, 60, 32, null);
	check(peers([ br ], sbr)[NODE_A].link_rssi_dbm == -52, 'bridge alias without plink field');
	check(empty(peers([ br ], sa + sbr)[NODE_A]), 'ambiguous active links');
	const radio = { ...a, radios: [ { bssid: uc(NODE_B), ruid: NODE_A_BR } ] };
	check(peers([ radio ], sb)[NODE_A].link_rssi_dbm == -67, 'BSSID alias');
	check(peers([ radio ], sbr)[NODE_A].link_rssi_dbm == -52, 'radio ID alias');
	const shared = peers([ radio, b ], sb);
	check(empty(shared[NODE_A]) && empty(shared[NODE_B]), 'ambiguous node identity');
	check(empty(peers([ { ...a, br_mac: CTRL } ], station(CTRL, -40, 80, 90, 'ESTAB'))[NODE_A]),
	      'controller alias');
	for (let other in [ { online: false }, { hops: 2 }, { backhaul_type: 'wds' } ])
		check(empty(peers([ { ...a, ...other } ], sa)[NODE_A]) && !global.__dumps,
		      'skip offline, second hop and WDS peers');
	const by_port = peers([ a, b ], sa + sb, null, { [NODE_B]: 'phy1-ap0' });
	check(by_port[NODE_A].link_rssi_dbm == -55 && empty(by_port[NODE_B]) && global.__dumps == 2,
	      'FDB selects the port even when another port contains the same peer');
	const fiber = { ...a, gpon_sn: 'TEST00000001' };
	const onu = { sn: fiber.gpon_sn, onu_id: 1, online: true };
	const online = peers([ fiber ], sa, onu)[NODE_A];
	check(online.backhaul_type == 'fttr' && online.link_rssi_dbm == null &&
	      online.link_tx_mbps == 2488 && online.link_rx_mbps == 1244, 'live FTTR wins');
	const offline = peers([ fiber ], sa, { ...onu, online: false })[NODE_A];
	check(offline.backhaul_type == '80211s' && offline.link_rssi_dbm == -55, 'fiber down retains mesh');
}

exit(ok ? 0 : 1);

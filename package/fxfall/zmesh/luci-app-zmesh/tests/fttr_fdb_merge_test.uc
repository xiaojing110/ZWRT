// SPDX-License-Identifier: GPL-2.0-only
'use strict';
/*
 * Host ucode unit test for luci.zmesh build_topology_nodes() FTTR ONU + Mesh
 * fusion (SN / mgmt_mac / NNP fttr_fdb 1:1 AL MAC matching & candidate guards).
 * Usage:
 *   ucode -L <ucode_lib> luci-app-zmesh/tests/fttr_fdb_merge_test.uc [path/to/luci.zmesh]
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
code = replace(code, 'readfile(FTTR_FDB_PATH)', 'global.__fttr_fdb');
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

global.__pipe = () => ({ read: () => '', close: () => 0 });
global.__uci = {
	load: () => true,
	foreach: () => {},
	get: () => ''
};
global.__net_maps = { ip_by_mac: {}, host_by_mac: {}, arp_alive: {} };
global.__wifi_info = { driver: 'mt76', radios: [], wifi_clients: [] };
global.__port_info = { ports: [], speed_by_if: { fttr0: 2500, lan1: 1000 } };
global.__fttr_status = null;
global.__fttr_fdb = '';
global.__ubus = {
	call: (obj, fn) => (obj == 'zte.fttr' && fn == 'status') ? global.__fttr_status : null
};

const compiled = loadstring(code, SRC);
if (!compiled) {
	warn('Failed to compile luci.zmesh\n');
	exit(1);
}
compiled();

const CTRL = 'aa:00:00:00:00:01';
const G = { bridge: 'br-lan', role: 'controller', controller_id: CTRL };
const LIVE = { role: 'controller', controller_id: CTRL };

let fails = 0;
function check(cond, msg) {
	if (!cond) {
		warn(`FAIL: ${msg}\n`);
		fails++;
	} else {
		print(`PASS: ${msg}\n`);
	}
}

function mk_mesh(al_mac, sn, extra) {
	const base = {
		node_id: al_mac,
		al_mac: al_mac,
		role: 'agent',
		proto: 'zte-1905',
		online: true,
		hops: 1,
		backhaul_type: 'wired',
		backhaul_port: 'fttr0',
		gpon_sn: sn,
		serial_number: sn,
		ip: '192.168.1.10',
		ports: [{ slot: 1, ifname: 'lan1', label: 'LAN1', role: 'lan', up: true, speed_mbps: 1000 }],
		radios: [{ band: '5g', channel: 36 }]
	};
	for (let k, v in (extra || {}))
		base[k] = v;
	return base;
}

function mk_onu(id, sn, gem, extra) {
	const base = {
		onu_id: id,
		sn: sn,
		alias: '',
		model: 'G1660',
		online: true,
		state: 'ONLINE',
		data_gem: gem,
		onu_rx_dbm: -16.5,
		onu_tx_dbm: 2.1,
		olt_rx_dbm: -17.0,
		distance_m: 12,
		unis: []
	};
	for (let k, v in (extra || {}))
		base[k] = v;
	return base;
}

function run_case(raw_nodes, fdb_map, fttr_status, fttr_fdb) {
	global.__fdb_map = fdb_map || {};
	global.__fttr_status = fttr_status;
	global.__fttr_fdb = fttr_fdb || '';
	const res = global.__topo(global.__uci, G, LIVE, raw_nodes, 'off', [], null);
	return res.nodes;
}

function find_node(nodes, id) {
	for (let n in nodes)
		if (n.node_id == id)
			return n;
	return null;
}

/* 1. Two G1660 ONUs with 17-char Mesh SN vs 16-char optical SN merged cleanly via fttr_fdb + client MAC noise */
{
	const m0 = '10:22:33:44:55:01';
	const m1 = '10:22:33:44:55:02';
	const nodes = run_case(
		[mk_mesh(m0, '05a54454711112222'), mk_mesh(m1, '05a54454733334444')],
		{ [m0]: 'fttr0', [m1]: 'fttr0' },
		{ running: true, onus: [mk_onu(0, '5a54454711112222', 0x0100), mk_onu(1, '5a54454733334444', 0x0101)] },
		'comp_port=1 active=4 hw_installed=4\n' +
		`slot[  0] mac=${m0} vid=1 gem=0x0100 onu=0 hw=1 dirty=0 age_ms=42\n` +
		'slot[  1] mac=de:ad:be:ef:00:01 vid=1 gem=0x0100 onu=0 hw=1 dirty=0 age_ms=10\n' +
		`slot[  2] mac=${m1} vid=1 gem=0x0101 onu=1 hw=1 dirty=0 age_ms=88\n` +
		'slot[  3] mac=de:ad:be:ef:00:02 vid=1 gem=0x0101 onu=1 hw=1 dirty=0 age_ms=15\n'
	);
	const n0 = find_node(nodes, m0);
	const n1 = find_node(nodes, m1);
	check(length(nodes) == 3 && n0?.fttr_merged && n0.fttr_onu_id == 0 && n1?.fttr_merged && n1.fttr_onu_id == 1,
		'1. dual G1660 unique FDB + client MAC noise merges into 2 nodes (3 total with ctrl)');
	check(length(n0.fttr_unis) == 0 && length(n0.ports) == 2 && n0.ports[0].ifname == 'fttr0' && n0.ports[1].ifname == 'lan1',
		'1b. pure VEIP empty unis preserves 1905 LAN1 without synthesizing fake LAN1/LAN2');
}

/* 2. Reordered fttr_fdb key=val columns still parse under POSIX token parser */
{
	const m0 = '10:22:33:44:55:03';
	const m1 = '10:22:33:44:55:04';
	const nodes = run_case(
		[mk_mesh(m0, '05a544547aaaa0001'), mk_mesh(m1, '05a544547aaaa0002')],
		{ [m0]: 'fttr0', [m1]: 'fttr0' },
		{ running: true, onus: [mk_onu(0, '5a544547aaaa0001', 0x0100), mk_onu(1, '5a544547aaaa0002', 0x0101)] },
		`slot[0] age_ms=50 onu=0 gem=0x0100 mac=${m0}\n` +
		`slot[1] onu=1 age_ms=60 mac=${m1} gem=0x0101\n`
	);
	check(length(nodes) == 3 && find_node(nodes, m0)?.fttr_onu_id == 0 && find_node(nodes, m1)?.fttr_onu_id == 1,
		'2. reordered fttr_fdb columns parse identically without regex dialect dependency');
}

/* 3. Hop-2 satellite behind G1660 does NOT break G1660 merge or steal ONU when G1660 MAC is absent */
{
	const m0 = '10:22:33:44:55:10';
	const m1 = '10:22:33:44:55:11';
	const hop2 = '10:22:33:44:55:99';
	const nodes = run_case(
		[
			mk_mesh(m0, '05a544547bbbb0001'),
			mk_mesh(m1, '05a544547bbbb0002'),
			mk_mesh(hop2, '', { hops: 2, backhaul_type: 'wired', backhaul_port: 'fttr0' })
		],
		{ [m0]: 'fttr0', [m1]: 'fttr0', [hop2]: 'fttr0' },
		{ running: true, onus: [mk_onu(0, '5a544547bbbb0001', 0x0100), mk_onu(1, '5a544547bbbb0002', 0x0101)] },
		`slot[0] mac=${m0} vid=1 gem=0x0100 onu=0 age_ms=30\n` +
		`slot[1] mac=${hop2} vid=1 gem=0x0100 onu=0 age_ms=20\n` +
		`slot[2] mac=${m1} vid=1 gem=0x0101 onu=1 age_ms=40\n`
	);
	check(length(nodes) == 4 && find_node(nodes, m0)?.fttr_merged && !find_node(nodes, hop2)?.fttr_merged,
		'3a. hop-2 satellite sharing ONU 0 GEM does not break G1660 merge');

	const nodes2 = run_case(
		[
			mk_mesh(m0, '05a544547bbbb0001'),
			mk_mesh(m1, '05a544547bbbb0002'),
			mk_mesh(hop2, '', { hops: 2, backhaul_type: 'wired', backhaul_port: 'fttr0' })
		],
		{ [m0]: 'fttr0', [m1]: 'fttr0', [hop2]: 'fttr0' },
		{ running: true, onus: [mk_onu(0, '5a544547bbbb0001', 0x0100), mk_onu(1, '5a544547bbbb0002', 0x0101)] },
		`slot[0] mac=${hop2} vid=1 gem=0x0100 onu=0 age_ms=20\n` +
		`slot[1] mac=${m1} vid=1 gem=0x0101 onu=1 age_ms=40\n`
	);
	check(!find_node(nodes2, hop2)?.fttr_merged && find_node(nodes2, m1)?.fttr_merged && find_node(nodes2, m0)?.fttr_merged,
		'3b. absent G1660 MAC never falsely merges ONU 0 onto hop-2 satellite (only_pair finishes remaining pair)');
}

/* 4. Wireless backhaul or non-fttr0 wired LAN node appearing in FDB is rejected */
{
	const m_lan = '10:22:33:44:55:20';
	const m_wifi = '10:22:33:44:55:21';
	const nodes = run_case(
		[
			mk_mesh(m_lan, '', { backhaul_type: 'wired', backhaul_port: 'lan1' }),
			mk_mesh(m_wifi, '', { backhaul_type: '80211s', backhaul_port: 'phy0-mesh0' })
		],
		{ [m_lan]: 'lan1', [m_wifi]: 'phy0-mesh0' },
		{ running: true, onus: [mk_onu(0, '5a544547cccc0001', 0x0100), mk_onu(1, '5a544547cccc0002', 0x0101)] },
		`slot[0] mac=${m_lan} vid=1 gem=0x0100 onu=0 age_ms=20\n` +
		`slot[1] mac=${m_wifi} vid=1 gem=0x0101 onu=1 age_ms=20\n`
	);
	check(!find_node(nodes, m_lan)?.fttr_merged && !find_node(nodes, m_wifi)?.fttr_merged && length(nodes) == 5,
		'4. LAN1 and wireless backhaul nodes are rejected from FTTR FDB merge');
}

/* 5. Cross-ONU MAC conflict, stale age_ms, and wrong GEM all refuse to merge; onu_id=0 gets FTTR-ONU-0 name */
{
	const m0 = '10:22:33:44:55:30';
	const m1 = '10:22:33:44:55:31';
	const nodes = run_case(
		[mk_mesh(m0, 'x1'), mk_mesh(m1, 'x2')],
		{ [m0]: 'fttr0', [m1]: 'fttr0' },
		{ running: true, onus: [mk_onu(0, '5a544547dddd0001', 0x0100), mk_onu(1, '5a544547dddd0002', 0x0101)] },
		`slot[0] mac=${m0} vid=1 gem=0x0100 onu=0 age_ms=300001\n` +
		`slot[1] mac=${m1} vid=1 gem=0x0199 onu=1 age_ms=10\n`
	);
	const u0 = find_node(nodes, 'fttr-5a544547dddd0001');
	const u1 = find_node(nodes, 'fttr-5a544547dddd0002');
	check(length(nodes) == 5 && u0?.name == 'FTTR-ONU-0' && u1?.name == 'FTTR-ONU-1',
		'5. stale age_ms and wrong data_gem stay unmerged and onu_id=0 keeps FTTR-ONU-0 name');

	const nodes_dup = run_case(
		[mk_mesh(m0, 'x1'), mk_mesh(m1, 'x2')],
		{ [m0]: 'fttr0', [m1]: 'fttr0' },
		{ running: true, onus: [mk_onu(0, '5a544547eeee0001', 0x0100), mk_onu(1, '5a544547eeee0002', 0x0101)] },
		`slot[0] mac=${m0} vid=1 gem=0x0100 onu=0 age_ms=10\n` +
		`slot[1] mac=${m0} vid=1 gem=0x0101 onu=1 age_ms=10\n`
	);
	check(!find_node(nodes_dup, m0)?.fttr_merged && length(nodes_dup) == 5,
		'6. cross-ONU MAC conflict refuses to merge');
}

/* 7. mgmt_mac direct match works without FDB */
{
	const m0 = '10:22:33:44:55:40';
	const m1 = '10:22:33:44:55:41';
	const nodes = run_case(
		[mk_mesh(m0, 'y1'), mk_mesh(m1, 'y2')],
		{ [m0]: 'fttr0', [m1]: 'fttr0' },
		{
			running: true,
			onus: [
				mk_onu(0, '5a544547ffff0001', 0x0100, { mgmt_mac: m0 }),
				mk_onu(1, '5a544547ffff0002', 0x0101, { mgmt_mac: m1 })
			]
		},
		''
	);
	check(length(nodes) == 3 && find_node(nodes, m0)?.fttr_onu_id == 0 && find_node(nodes, m1)?.fttr_onu_id == 1,
		'7. direct mgmt_mac matching merges without fttr_fdb');
}

/* 8. Missing evidence is not the same as rejected evidence. */
{
	const ma = '02:00:00:00:00:aa', mb = '02:00:00:00:00:bb';
	const a = mk_mesh(ma, '12345abcd01234567'), b = mk_mesh(mb, '');
	const x = mk_onu(0, '4142434401234567', 256), y = mk_onu(1, 'DEMO89abcdef', 257);
	const ax = sprintf('slot[0] mac=%s age_ms=300000 onu=0 gem=0x0100\n', ma);
	const by = sprintf('slot[1] gem=0x0101 onu=1 age_ms=60 mac=%s\n', mb);
	const run = (agents, onus, rows) => run_case(agents, {}, { running: true, onus }, rows);
	const peer = { ...a, backhaul_port: '' };
	check(find_node(run([peer], [x], ax), ma)?.fttr_merged && !find_node(run([peer], [x], ''), ma)?.fttr_merged,
		'8. an unresolved port needs a fresh matching FDB row');

	for (let kind in [ 'l2tun', 'wifi_ie' ]) {
		const n = { ...a, backhaul_type: kind };
		const pair = run([n, b], [x, y], ax + by);
		check(!find_node(run([n], [x], ''), ma)?.fttr_merged &&
		      !find_node(pair, ma)?.fttr_merged && find_node(pair, mb)?.fttr_onu_id == 1,
		      '9. wireless node with stale FTTR port: ' + kind);
	}
	for (let flag in [ { blocked: true }, { service_open: false }, { service_open: 0 }, { online: false } ]) {
		const o = { ...x, ...flag };
		check(length(run([a], [o], ax)) == 3 && length(run([a], [o], '')) == 3,
			'10. cannot infer an unavailable ONU: ' + sprintf('%J', flag));
	}
	for (let bad in [ 'active=2\n' + ax, ax + 'slot[1] mac=partial\n', ax + ax,
		replace(ax, 'onu=0', 'onu=1 onu=0'), replace(ax, 'age_ms=300000', 'age_ms=-2 age_ms=1'),
		replace(ax, 'gem=0x0100', 'gem=0x0101'), replace(ax, 'age_ms=300000', 'age_ms=300001') ])
		check(length(run([a], [x], bad)) == 3, '11. bad or stale evidence cannot fall back: ' + trim(bad));
	check(length(run([a, b], [x, y], 'active=3\n' + ax + by)) == 5,
		'12. a short snapshot could hide a second candidate');
	const conflict = sprintf('slot[2] mac=%s gem=0x0102 onu=2 age_ms=40\n', ma);
	check(length(run([a, b], [x, y], ax + by + conflict)) == 4,
		'13. a second ONU on the same AL vetoes the remaining pair');
	check(length(run([peer, b], [x], ax + conflict)) == 4,
		'14. a rejected AL must not donate its ONU to another agent');

	const exact = mk_mesh(ma, 'ABCD01234567');
	check(length(run([a, b], [{ ...x, sn: exact.gpon_sn }, y], '')) == 5,
		'15. a 17-digit ESN cannot impersonate its GPON-looking suffix');
	const direct = run([exact, b], [{ ...y, mgmt_mac: ma }, x], by);
	check(find_node(direct, ma)?.fttr_onu_id === 0 && length(direct) == 4,
		'16. a management MAC cannot steal a complete GPON serial');
	check(length(run([exact], [y], replace(by, mb, ma))) == 3,
		'17. a different complete serial vetoes both fallbacks');
	check(length(run([exact, mk_mesh(mb, x.sn)], [x], ax)) == 4,
		'18. duplicate full serials cannot select the last node');
	check(length(run([a], [{ ...x, mgmt_mac: ma }, { ...y, mgmt_mac: ma }], '')) == 4,
		'19. duplicate management MACs cannot hide an ONU');
}

if (fails > 0) {
	warn(`FAILED: ${fails} assertion(s)\n`);
	exit(1);
}
print('ALL FTTR FDB MERGE TESTS PASSED\n');

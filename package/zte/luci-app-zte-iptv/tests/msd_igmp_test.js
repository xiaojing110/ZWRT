// SPDX-License-Identifier: GPL-2.0-only
// node tests/msd_igmp_test.js [path to main.js]
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(process.argv[2] || path.join(__dirname,
	'../htdocs/luci-static/resources/view/zte-iptv/main.js'), 'utf8');
let cfg, network, count = 0;
const page = require('node:vm').runInNewContext(
	'(function(){String.prototype.format = function(){ return String(this); };\n' + source + '\n})()', {
		view: { extend: o => o }, rpc: { declare() {} }, form: { Value: { extend: o => o } },
		ui: { createHandlerFn() {} }, _: s => s, E: (tag, attrs, children) => children,
		uci: { sections: () => [], get: (pkg, sid, key) => pkg === 'network' ? network[sid]?.[key] : cfg[key] }
	});

function check(label, want, { status, ipoe, msd, daemon, channel, config, wan, wan6 } = {}) {
	network = { wan, wan6 };
	cfg = { enabled: '1', igmp_iface: 'auto', ...config };
	const st = {
		enabled: true, active: true, mode: 'ipoe_wan_only', wan_dev: 'pon', vlan_id: '45', mcast_vlan: '85',
		ipoe: { up: true, proto: 'dhcp', device: 'pon.45', ipaddr: '192.0.2.2', ...ipoe },
		msd: { enabled: true, running: true, daemon: {
			mcast_iface: 'pon.85', igmp_iface: 'pon.85', ucast_iface: 'pon.45', total_kbps: 0,
			channels: [{ mode: 'multicast', clients: 1, kbps: 0, ...channel }], ...daemon
		}, ...msd }, ...status
	};
	const card = page.renderMsdStatusCard(st).flat(Infinity).join(' ');
	assert.equal(card.includes('zte_iptv_wan'), want, label);
	count++;
}

check('dual IPoE', true);
check('shared WAN', false, { wan: { device: 'pon.45' } });
check('shared WAN6', false, { wan6: { device: 'pon.45' } });
check('WAN alias', false, { wan: { device: '@zte_iptv_wan' } });
check('legacy WAN', false, { wan: { ifname: 'lan3 pon.45' } });
check('legacy WAN6 list', false, { wan6: { ifname: [ 'pon.45', 'lan3' ] } });
check('other VLAN', true, { wan: { device: 'pon.450' } });
check('parent interface', true, { wan: { device: 'pon' } });
check('router, legacy config', true, { status: { mode: 'ipoe_route' }, config: { igmp_iface: null } });
for (const mode of ['ipoe_bridge', 'ipoe_bridge_hybrid'])
	check(mode, false, { status: { mode } });
for (const mcast_vlan of ['', '45'])
	check('single VLAN', false, { status: { mcast_vlan } });
for (const proto of ['pppoe', 'static'])
	check(proto, false, { ipoe: { proto } });
for (const key of ['igmp_iface', 'mcast_iface', 'ucast_iface'])
	check('explicit ' + key, false, { config: { [key]: 'custom' } });
check('not applied', false, { status: { active: false } });
check('not ready', false, { ipoe: { pending: true } });
check('missing IP', false, { ipoe: { ipaddr: '' } });
check('zero IP', false, { ipoe: { ipaddr: '0.0.0.0' } });
check('disabled', false, { config: { enabled: '0' } });
check('daemon stopped', false, { msd: { running: false } });
check('control already split', false, { daemon: { igmp_iface: 'pon.45' } });
check('wrong source', false, { daemon: { mcast_iface: 'pon.80', igmp_iface: 'pon.80' } });
check('wrong unicast', false, { daemon: { ucast_iface: 'wan' } });
check('healthy reception', false, { daemon: { total_kbps: 8000 } });
check('idle', false, { daemon: { channels: [] } });
check('no viewer', false, { channel: { clients: 0 } });
check('FCC in progress', false, { channel: { mode: 'fcc_sync' } });
console.log('PASS', count, 'MSD IGMP hint cases');

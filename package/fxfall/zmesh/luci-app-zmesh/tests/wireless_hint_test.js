// SPDX-License-Identifier: GPL-2.0-only
// Run with node tests/wireless_hint_test.js. No browser or live radio needed.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = name => fs.readFileSync(path.join(__dirname, '..', name), 'utf8');
const src = read('htdocs/luci-static/resources/preload/zmesh.js');
const load = new Function('baseclass', 'rpc', 'ui', 'L', 'E', '_', 'document', src);
const acl = JSON.parse(read('root/usr/share/rpcd/acl.d/luci-app-zmesh.json'))['luci-app-zmesh'];
assert(acl.read.ubus['luci.zmesh'].includes('get_wifi_hint'));
assert(!acl.write.ubus['luci.zmesh'].includes('get_wifi_hint'));
const backend = read('root/usr/share/rpcd/ucode/luci.zmesh');
const method = backend.match(/\n\tget_wifi_hint: \{[\s\S]*?\n\t\},/)[0];
assert.doesNotMatch(method, /get_all|foreach|read_passphrase|get_config|get_dashboard|call_ctl|ssid|key|passphrase|password|wireless|\.set\(|\.commit\(/i);

const accessCall = [ 'session', 'access', 'ubus', 'luci.zmesh', 'save_quick' ];
const hintCall = [ 'luci.zmesh', 'get_wifi_hint' ];

async function run(opts, calls, shown) {
	const seen = [], notices = [], listeners = [];
	let view = {};
	const L = {
		loaded: !opts.wait, env: { dispatchpath: opts.route || [ 'admin', 'network', 'wireless' ] },
		hasViewPermission: () => !opts.readonly, url: p => '/luci/' + p
	};
	const document = {
		getElementById: id => id === 'view' ? view : null,
		addEventListener(name, fn, flags) {
			assert.equal(name, 'luci-loaded');
			assert.equal(flags.once, true);
			listeners.push(fn);
		}
	};
	const rpc = {
		declare: spec => async (...args) => {
			seen.push([ spec.object, spec.method, ...args ]);
			if (opts.fail === spec.method)
				throw new Error('RPC unavailable');
			if (spec.method === 'access') {
				if (opts.leave) L.env.dispatchpath = [ 'admin', 'status' ];
				return !opts.denied;
			}
			if (opts.replace) view = {};
			return Object.hasOwn(opts, 'show') ? opts.show : true;
		}
	};
	const ui = { addNotification: (title, node) => notices.push(node) };
	const E = (tag, attrs, children) => ({ tag, attrs, children });
	const app = load({ extend: obj => obj }, rpc, ui, L, E, s => s, document);
	assert.equal(app.__init__(), undefined);
	app.__init__();
	if (opts.wait) {
		assert.equal(listeners.length, 1);
		assert.deepEqual(seen, []);
		listeners[0]();
	}
	await new Promise(resolve => setImmediate(resolve));
	assert.deepEqual(seen, [ accessCall, hintCall ].slice(0, calls));
	assert.equal(notices.length, shown ? 1 : 0);
	if (shown) {
		const link = notices[0].children.find(c => c.tag === 'a');
		assert.equal(link.attrs.href, '/luci/admin/network/zmesh/quick');
	}
}

(async () => {
	for (const route of [ [], [ 'admin', 'network', 'zmesh', 'quick' ], [ 'admin', 'network', 'wireless', 'edit' ] ])
		await run({ route }, 0, false);
	await run({ readonly: true }, 0, false);
	await run({ denied: true }, 1, false);
	await run({ fail: 'access' }, 1, false);
	await run({ leave: true }, 1, false);
	await run({ replace: true }, 2, false);
	await run({ fail: 'get_wifi_hint' }, 2, false);
	for (const show of [ false, null, 1, 'true' ])
		await run({ show }, 2, false);
	await run({}, 2, true);
	await run({ wait: true }, 2, true);
	console.log('PASS native wireless hint: route, access, no secrets, RPC failure, lifecycle and link');
})().catch(e => { console.error(e); process.exitCode = 1; });

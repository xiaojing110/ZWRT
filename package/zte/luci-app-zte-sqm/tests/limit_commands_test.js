// SPDX-License-Identifier: GPL-2.0-only
// node tests/limit_commands_test.js
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = file => fs.readFileSync(path.join(__dirname, '../htdocs/luci-static/resources', file), 'utf8');
const base = { extend: obj => obj };
const common = { iconSvg() {} };
const rpc = { declare: () => () => {} };
const L = { env: { sessionid: 'fixture' }, hasViewPermission: () => true };
const translate = s => s.includes('%s') ? { format: (...args) => s.replace(/%s/g, () => args.shift()) } : s;
const wizard = new Function('baseclass', 'common', '_', read('zte-sqm/wizard.js'))(base, common, translate);
const ctl = {};
const notices = [];
const ui = {
	addNotification: (title, body, type) => notices.push(type),
	addTimeLimitedNotification: (title, body, ms, type) => notices.push(type)
};
let clear;
function E(tag, attrs, children) {
	if (tag === 'button' && children === 'Clear All Caps') clear = attrs.click;
	return { tag, attrs, children };
}
const view = new Function('view', 'rpc', '_', 'E', 'document', 'ui', 'L', 'fs', 'sqmCommon',
	'sqmWizard', 'sqmAudit', 'sqmDrill', 'sqmDevice', 'sqmModern', read('view/network/zte-sqm.js'))(
	base, rpc, translate, E, { createTextNode: String }, ui, L, ctl, common, wizard, {}, {}, {}, {});
view.refreshActiveView = view.renderFlowsBody = view.buildCapsSummaryTable = () => {};
view.lastConns = { flow_caps: [{ id: 1 }] };
view.renderFlowsPanel();
const fetchPanelData = view.fetchPanelData;

const steps = ['app-limit', 'flow-limit', 'host-limit'].map(cmd => [cmd, 'clear', '--session=fixture']);
async function checkClear(count, level, fail, reason) {
	const calls = [];
	notices.length = 0;
	let refreshes = 0;
	view.fetchPanelData = async () => { refreshes++; };
	ctl.exec = (file, args) => {
		assert.equal(file, '/usr/sbin/sqm-npu-ctl');
		calls.push(args);
		if (fail && calls.length === count) return fail();
		return Promise.resolve({ code: 0 });
	};
	await clear();
	assert.deepEqual(calls, steps.slice(0, count));
	assert.equal(view.busyCount, 0);
	assert.equal(view.lastFeedback.level, level);
	assert.equal(refreshes, count ? 1 : 0);
	assert.deepEqual(notices, count ? [level === 'ok' ? 'notice' : 'danger'] : []);
	if (fail) {
		assert.ok(view.lastFeedback.detail.includes(view.describeCtlAction(steps[count - 1])));
		assert.match(view.lastFeedback.detail, reason);
	}
}

async function run() {
	await checkClear(3, 'ok');
	await checkClear(1, 'danger', () => Promise.resolve({ code: 1, stderr: 'pending edits' }), /pending edits/);
	await checkClear(2, 'danger', () => Promise.resolve({ code: 2 }), /exit 2/);
	await checkClear(3, 'danger', () => Promise.resolve({ code: 1, stdout: 'busy' }), /busy/);
	await checkClear(1, 'danger', () => Promise.resolve(null), /exit code/);
	await checkClear(2, 'danger', () => Promise.resolve({}), /exit code/);
	await checkClear(2, 'danger', () => Promise.reject(new Error('timeout')), /timeout/);
	await checkClear(1, 'danger', () => { throw new Error('offline'); }, /offline/);
	L.hasViewPermission = () => false;
	await checkClear(0, 'warn');
	L.hasViewPermission = () => true;

	const mac = '02:00:00:00:00:ab';
	const client = { app_id: 0, cat_id: 4, mac, cap_id: 2, flows: 0 };
	const global = { ...client, mac: '', cap_id: 3 };
	const app = { ...global, app_id: 9 };
	const opts = { kind: 'app', key: 'cat:4', mac: 'any' };
	const verify = mac => view.verifyCtlOutcome({ ...opts, mac });
	view.lastMacSnap = { clients: [{ mac, ip: '192.0.2.1' }] };
	view.lastStatus = { app_limits: [client, app, { ...global, cap_id: 0 }] };
	assert.equal(verify('any'), false);
	assert.equal(verify(mac.toUpperCase()), true);
	assert.equal(verify('02:00:00:00:00:cd'), false);
	assert.equal(verify('192.0.2.1'), true);
	assert.equal(verify('192.0.2.2'), false);
	assert.equal(view.verifyCtlOutcome({ ...opts, key: 'app:9' }), true);
	view.lastStatus.app_limits = [global, { ...client, cap_id: '0' }];
	assert.equal(verify(mac), false);
	assert.equal(verify('any'), true);
	view.pollError = 'status unavailable';
	assert.equal(verify('any'), false);
	view.pollError = '';

	// Single commands keep their flat argument array and post-command verification.
	const args = ['app-limit', 'set', 'cat:4', 'any', '1024', '0'];
	let sent;
	ctl.exec = async (file, argv) => { sent = argv; return { code: 0 }; };
	view.fetchPanelData = fetchPanelData;
	view.activePanel = 'schedule';
	view.execJson = async () => null;
	const fresh = { app_limits: [global] };
	view.lastStatus = { app_limits: [client] };
	ctl.exec_direct = async () => fresh;
	await view.runCtlAndRefresh(args, 'saved', opts);
	assert.deepEqual(sent, [...args, '--session=fixture']);
	assert.equal(view.lastStatus, fresh);
	assert.equal(view.lastFeedback.level, 'ok');

	// Start a poll before the write's read-back returns. The old matching cap
	// remains visible, but the superseded response must never confirm this write.
	const pending = [];
	ctl.exec_direct = () => new Promise(resolve => pending.push(resolve));
	const saving = view.runCtlAndRefresh(args, 'saved', opts);
	await new Promise(resolve => setImmediate(resolve));
	const poll = view.fetchPanelData(true);
	assert.equal(pending.length, 2);
	pending[0]({ app_limits: [client] });
	await saving;
	assert.equal(view.lastStatus, fresh);
	assert.equal(view.pollError, '');
	assert.equal(view.lastFeedback.level, 'warn');
	pending[1](fresh);
	assert.equal(await poll, true);

	ctl.exec_direct = async () => { throw new Error('no status'); };
	await view.runCtlAndRefresh(args, 'saved', opts);
	assert.equal(view.lastFeedback.level, 'warn');
	assert.equal(view.pollError, 'no status');
	ctl.exec_direct = async () => ({ app_limits: [client] });
	await view.runCtlAndRefresh(args, 'saved', opts);
	assert.equal(view.pollError, '');
	assert.equal(view.lastFeedback.level, 'warn');
}
run().catch(err => { console.error(err); process.exitCode = 1; });

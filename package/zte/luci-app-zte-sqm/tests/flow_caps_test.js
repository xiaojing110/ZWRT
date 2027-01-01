// SPDX-License-Identifier: GPL-2.0-only
// node tests/flow_caps_test.js
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../htdocs/luci-static/resources/view/network/zte-sqm.js'), 'utf8');
const nodes = [];
function E(tag, attrs, children) {
	const node = { tag, attrs, children };
	nodes.push(node);
	return node;
}
const common = {
	QUEUE_META: Array(8).fill({ short: 'Q', color: 'gray' }),
	fmtBytes: String, fmtKbps: String, fmtLiveRateKbps: String
};
const view = new Function('view', 'rpc', '_', 'E', 'document', 'ui', 'sqmCommon',
	'sqmWizard', 'sqmAudit', 'sqmDrill', 'sqmDevice', 'sqmModern', source)(
	{ extend: o => o }, { declare: () => () => {} }, s => s, E,
	{ createTextNode: String }, { showModal() {} }, common, {}, {}, {}, {}, {});

const up = { up_kbps: 123, hw: 'npu', cap_id: 0 };
const down = { down_kbps: 456 };
const idle = { cap_id: 3, cap_scope: 'flow', cap_down_kbps: 1000 };
const group = { cap_id: '1024', cap_scope: 'group', cap_up_kbps: 2000, pps: 2 };
const invalid = ['0', '', ' ', '1.5', '3foo', '1e2', '-1', -1, 1.5, 1025, true, null, [1]]
	.map(cap_id => ({ cap_id, cap_scope: 'group', cap_up_kbps: 10, cap_down_kbps: 20 }));
const data = { connections: [up, down, idle, group, ...invalid] };
function filter(mode, keyword = '') {
	view.connQuickFilter = mode;
	view.connFilter = keyword;
	return view.filterFlowsList(data).filtered;
}
assert.deepEqual(filter('capped'), [idle, group]);
assert.deepEqual(filter('all', 'CAP'), [idle, group]);
assert.deepEqual(filter('hw'), [up]);
assert.deepEqual(filter('active'), [up, down, group]);
assert.deepEqual(filter('active', 'cap'), [group]);
for (const c of [up, down, ...invalid])
	assert.equal(view.flowCapText(c), '');
assert.equal(view.flowCapText(idle), 'Cap ↓1000');
assert.equal(view.flowCapText(group), 'Cap ↑2000');

let stats;
view.renderFlowStats = s => { stats = s; };
view.renderFlowInsights = () => {};
view.runCtlAndRefresh = args => args;
filter('all');
view.renderFlowsBody(data);
assert.equal(stats.cappedCount, 2);
assert.equal(stats.activeRateCount, 3);
assert.equal(stats.totalRate, 579);
const remove = nodes.filter(n => n.tag === 'button' && n.children === 'Remove');
assert.deepEqual(remove.map(n => n.attrs.click()), [
	['flow-limit', 'del', '3'], ['flow-limit', 'del', '1024']
]);
filter('active');
view.renderFlowsBody(data);
assert.equal(stats.cappedCount, 1);

function defaults(c) {
	nodes.length = 0;
	view.openFlowLimitModal(c);
	const scope = nodes.find(n => n.tag === 'option' && n.attrs.selected === '');
	return [scope.attrs.value, ...nodes.filter(n => n.tag === 'input').map(n => n.attrs.value)];
}
assert.deepEqual(defaults(invalid[0]), ['flow', '0', '20000']);
assert.deepEqual(defaults(idle), ['flow', '0', '1000']);
assert.deepEqual(defaults(group), ['group', '2000', '0']);

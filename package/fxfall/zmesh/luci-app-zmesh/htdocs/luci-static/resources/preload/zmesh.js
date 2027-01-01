// SPDX-License-Identifier: GPL-2.0-only
'use strict';
'require baseclass';
'require rpc';
'require ui';

function wirelessPage() {
	const path = L.env.dispatchpath;
	return Array.isArray(path) && path.join('/') === 'admin/network/wireless' &&
		typeof L.hasViewPermission === 'function' && L.hasViewPermission() === true;
}

async function showHint() {
	const view = document.getElementById('view');
	const current = () => view && view === document.getElementById('view') && wirelessPage();
	if (!current())
		return;

	// Write access to Network → Wireless does not imply access to Mesh.
	const canSave = rpc.declare({
		object: 'session', method: 'access',
		params: [ 'scope', 'object', 'function' ], expect: { access: false }
	});
	if (await canSave('ubus', 'luci.zmesh', 'save_quick') !== true || !current())
		return;

	const hint = rpc.declare({
		object: 'luci.zmesh', method: 'get_wifi_hint', expect: { show: false }
	});
	if (await hint() !== true || !current())
		return;

	ui.addNotification(null, E('p', {}, [
		_('Changes here apply to this device only. To change the Wi-Fi name or password for the whole Mesh, use Wireless & Mesh.'),
		' ', E('a', { href: L.url('admin/network/zmesh/quick') }, [ _('Open Wireless & Mesh') ])
	]), 'info');
}

let started = false;
return baseclass.extend({
	__init__() {
		if (started || !wirelessPage())
			return;
		started = true;

		// Let LuCI finish loading even if the optional RPC is unavailable.
		const start = () => { showHint().catch(() => {}); };
		if (L.loaded)
			start();
		else
			document.addEventListener('luci-loaded', start, { once: true });
	}
});

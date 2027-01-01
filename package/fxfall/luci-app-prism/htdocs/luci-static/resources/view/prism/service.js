'use strict';
'require view';
'require dom';
'require poll';
'require rpc';
'require uci';
'require ui';
'require form';
'require prism.api as api';

// uci.changes() also returns an empty object on a failed ubus request.
var queryChanges = rpc.declare({
	object: 'uci',
	method: 'changes',
	reject: true
});

async function callChanges() {
	var reply = await queryChanges();
	var changes = reply && reply.changes;
	if (!changes || typeof changes !== 'object' || Array.isArray(changes) ||
	    Object.keys(changes).some(function(k) { return !Array.isArray(changes[k]); }))
		throw new Error(_('无法读取待应用的更改，请刷新页面后重试。'));
	return changes;
}

function secStatus(st, sec, detail) {
	if (st.npu_offload === false || st.sec_offload === false)
		return api.badge('neutral', _('SEC 已在配置中关闭'));
	if (!sec.available)
		return api.badge('neutral', _('软件密码栈'));
	var label = _('SEC 可用队列 Q') + (sec.queue_id != null ? sec.queue_id : '0');
	if (detail)
		label += ' (' + (sec.max_sessions || 0) + ' sess)';
	return api.badge('notice', label);
}

function tunStats(hw) {
	var tv2 = hw.tun_v2 || {};
	// A failed prism-mem probe supplies false flags and placeholder zeros.
	return tv2.available != null && Number(tv2.available) === 0 ? {} : tv2;
}

function counter(value) {
	return value == null || value === '' ? '—' : value;
}

function tunStatus(tv2, raw) {
	var active = tv2.active;
	if (active == null) {
		// tun-stat and debugfs report active, tun-get may also report enabled.
		var npu = api.parseKvLine(raw || '');
		active = npu.active;
		if (active == null && npu.enabled === '1')
			return api.badge('neutral', _('NPU TUN 已启用，激活状态未知'));
		if (active == null && npu.enabled === '0')
			return api.badge('neutral', _('NPU TUN 配置未启用'));
		if (active === '1' && npu.rx_xmit_packets != null)
			return api.badge('info', _('NPU TUN 已激活，rx_xmit_packets=') + npu.rx_xmit_packets);
		tv2 = {
			soc: npu.soc,
			rx_fakeip_hits: npu.rx_fakeip != null ? npu.rx_fakeip : npu.fakeip_hits,
			rx_route_hits: npu.rx_route != null ? npu.rx_route : npu.route_hits,
			tx_dl_direct_pkts: npu.tx_dl_direct
		};
	}
	if (active === false || active === 0 || active === '0')
		return api.badge('neutral', _('NPU TUN 未激活'));
	if (active !== true && active !== 1 && active !== '1')
		return api.badge('neutral', _('NPU TUN 状态未知'));

	// The same packet can hit Fake-IP and then receive a routing mark.
	return api.badge('info', _('NPU TUN 已激活') + (tv2.soc ? ' (' + tv2.soc + ')' : '') +
		_(' · Fake-IP 命中 ') + counter(tv2.rx_fakeip_hits) +
		_(' / 路由命中 ') + counter(tv2.rx_route_hits) +
		_(' / DL ') + counter(tv2.tx_dl_direct_pkts));
}

function modeLabel(mode) {
	if (mode === 'global')
		return _('全局转发 (Global)');
	if (mode === 'direct')
		return _('全局直连 (Direct)');
	return _('规则路由 (Rule)');
}

function aclSummaryBadge(st) {
	var mode = (st && st.acl_mode) || uci.get('prism', 'config', 'acl_mode') || 'disabled';
	var lanCnt = Number((st && st.acl_lan_count) || 0);
	var wanCnt = Number((st && st.acl_wan_count) || 0);
	var total = lanCnt + wanCnt;
	if (mode === 'blacklist')
		return api.badge(total > 0 ? 'warning' : 'neutral', _('黑名单模式 (') + total + _(' 条)'));
	if (mode === 'whitelist')
		return api.badge(total > 0 ? 'notice' : 'warning', _('白名单模式 (') + total + _(' 条)'));
	return api.badge('neutral', _('访问控制：默认'));
}

return view.extend({
	load: function() {
		return uci.load('prism').then(function() {
			return api.status().catch(function() { return {}; });
		});
	},

	render: function(latestSt) {
		latestSt = latestSt || {};
		var pollInFlight = false;
		var actionBusy = false;
		var retry = null;
		var loaded = Object.assign({}, uci.get('prism', 'config'));
		var statusTableWrap = E('div', {});
		var m = null;

		// Parsing can populate the local UCI cache before validation or saving
		// fails. Do not let the other form submit those abandoned edits.
		var reloadAfterSaveError = function(err) {
			uci.unload('prism');
			return uci.load('prism').then(function() { throw err; });
		};

		var ownsOption = function(section, change) {
			return change[1] === 'config' && section.children.some(function(o) {
				return o.option === change[2];
			});
		};

		// Flag.parse() writes even unchanged values. Check the view's snapshot
		// before writing so an older tab cannot overwrite a more recent edit.
		var checkForm = async function(section, quick) {
			var current = await uci.callLoad('prism');
			if (!current.config || section.children.some(function(o) {
				return JSON.stringify(current.config[o.option]) !== JSON.stringify(loaded[o.option]);
			}))
				throw new Error(_('配置已在其他页面更改，请刷新后重试。'));

			var edited = new Set();
			var pending = quick ? (await callChanges()).prism || [] : [];
			var sameRetry = retry && retry.main === (section === s) &&
				retry.changes === JSON.stringify(pending);
			// A refused apply leaves the exact delta staged. A lost reply can
			// mean rpcd consumed it and started its rollback timer.
			if (retry && Date.now() < retry.until && (retry.applied || !sameRetry))
				throw new Error(_('上次提交尚未确认，请等待 10 秒回滚后再试。'));
			if (pending.some(function(c) { return ownsOption(section, c); })) {
				if (!sameRetry)
					throw new Error(_('此表单已有待应用的更改，请先在 LuCI 中核对并应用或撤销。'));
				pending.forEach(function(c) { edited.add(c[2]); });
			}
			return edited;
		};

		// Capture our own edits before uci.save() reloads the whole session.
		var recordForm = function(section, edited) {
			section.children.forEach(function(o) {
				var value = uci.get('prism', 'config', o.option);
				if (!edited)
					loaded[o.option] = value;
				else if (JSON.stringify(value ?? null) !== JSON.stringify(loaded[o.option] ?? null))
					edited.add(o.option);
			});
		};

		// rpcd applies the entire session. Check again after staging the form.
		var applyPrismChanges = function(section, edited) {
			return callChanges().then(function(changes) {
				if (ui.changes)
					ui.changes.renderChangeIndicator(changes);
				retry = null;
				if (!changes.prism || !changes.prism.length)
					return false;
				if (Object.keys(changes).some(function(key) {
					return key !== 'prism' && changes[key].length;
				}) || changes.prism.some(function(change) {
					return change[1] !== 'config' || !edited.has(change[2]);
				}))
					throw new Error(_('配置已暂存。还有其他待应用的更改，请在 LuCI 中核对后统一应用。'));

				// uci.apply() resolves before its delayed confirm request. Wait for
				// both RPCs before reporting success or clearing the indicator.
				retry = { main: section === s, changes: JSON.stringify(changes.prism), applied: false, until: 0 };
				return uci.callApply(10, true).then(function() {
					retry.applied = true;
					return uci.callConfirm();
				}).catch(function(err) {
					retry.until = Date.now() + 10000;
					throw new Error(_('无法确认配置，系统可能在 10 秒后回滚。请稍后刷新页面核对。') +
						(err && err.message ? ' ' + err.message : ''));
				}).then(function() {
					retry = null;
					if (ui.changes)
						ui.changes.renderChangeIndicator({});
					return true;
				});
			});
		};

		var writeOption = function(key, value) {
			if ((uci.get('prism', 'config', key) || '') !== value)
				uci.set('prism', 'config', key, value);
		};

		var syncEnabledDom = async function(valStr) {
			// The service RPC wrote live UCI. Do not create a local edit that
			// the next hardware save could flush over a newer service state.
			uci.unload('prism');
			await uci.load('prism');
			if (uci.get('prism', 'config', 'enabled') !== valStr)
				throw new Error(_('服务开关与请求不一致，请刷新页面核对。'));
			var widget = enabledOption.getUIElement('config');
			enabledOption.cfgvalue('config', valStr);
			if (widget)
				widget.setValue(valStr);
			loaded.enabled = valStr;
		};

		var saveMain = async function(act) {
			var edited = await checkForm(s, !!act);
			await m.save(function() {
				if (act === 'start' || act === 'restart')
					writeOption('enabled', '1');
				recordForm(s, edited);
			}, true).catch(reloadAfterSaveError);
			recordForm(s);
			return edited;
		};

		this.handleSave = function() {
			return saveMain().then(function() { return true; }).catch(function(err) {
				api.showResultModal(_('保存失败'), false, String(err && err.message || err));
				return false;
			});
		};

		this.handleSaveApply = function(ev, mode) {
			return this.handleSave(ev).then(function(saved) {
				if (saved)
					return ui.changes.apply(mode === '0');
			});
		};

		var runServiceAction = async function(act, busyText, doneTitle, doneMsg) {
			if (actionBusy)
				return;
			actionBusy = true;
			try {
				if (act === 'fw_reload' && (!latestSt.running ||
				    enabledOption.getUIElement('config').getValue() !== '1'))
					return api.showResultModal(_('无法重载防火墙'), false, _('请先启用并启动服务。'));
				api.showBusyModal(_('服务控制'), busyText);
				if (act !== 'stop') {
					var edited = await saveMain(act);

					// procd already reloads Prism on config.change.
					if (await applyPrismChanges(s, edited))
						return api.showResultModal(_('配置已提交'), true, _('请稍后查看服务状态。'));
				}

				var rollback = act === 'stop' ? retry : null;
				var res = await api.action(act, '', '');
				if (rollback && rollback.until) {
					// A pending rpcd rollback can restore enabled=1 after a
					// successful stop. Stop immediately, then verify past expiry.
					var delay = rollback.until + 1000 - Date.now();
					if (delay > 0) {
						api.showBusyModal(_('服务控制'), _('正在等待配置回滚结束，随后核对停止状态…'));
						await new Promise(function(resolve) { setTimeout(resolve, delay); });
					}
					var live = await api.status().catch(function() { return null; });
					if (!live || live.enabled !== false || live.running)
						res = await api.action('stop', '', '');
					// Stop ends the rollback wait. A refused apply may still
					// have our exact form changes staged for a retry.
					rollback.until = 0;
				}
				if (!res || res.ok !== true)
					return api.showResultModal(_('服务操作失败'), false, (res && res.error) || _('请前往“运行诊断”查看详细日志。'));

				if (act === 'stop') {
					// The service RPC changes live UCI, not this browser's pending
					// start. Override just that option without saving the form.
					var changes = await callChanges();
					if ((changes.prism || []).some(function(c) {
						return c[1] === 'config' && c[2] === 'enabled';
					})) {
						await uci.callSet('prism', 'config', { enabled: '0' });
						if (ui.changes)
							ui.changes.renderChangeIndicator(await callChanges());
					}
				}
				if (act !== 'fw_reload')
					await syncEnabledDom(act === 'stop' ? '0' : '1');

				var nextSt = await api.status().catch(function() { return latestSt; });
				if (nextSt) {
					latestSt = nextSt;
					dom.content(statusTableWrap, renderStatusSection(nextSt));
				}
				api.showResultModal(doneTitle, true, doneMsg + (nextSt && nextSt.last_error ? (_('\n提示：') + nextSt.last_error) : ''));
			}
			catch (err) {
				api.showResultModal(_('请求异常'), false, String(err && err.message || err));
			}
			finally {
				actionBusy = false;
			}
		};

		// Match config_get_bool, including its fallback for an absent option.
		var flagValue = function(key) {
			var value = uci.get('prism', 'config', key);
			if (key === 'enabled')
				return ['1', 'on', 'true', 'yes', 'enabled'].includes(value) ? '1' : '0';
			return ['0', 'off', 'false', 'no', 'disabled'].includes(value) ? '0' : '1';
		};

		var bindFlag = function(option) {
			option.rmempty = false;
			option.load = function() { return flagValue(option.option); };
			option.write = function(sid, value) { writeOption(option.option, value); };
		};

		var openHwAccelModal = function(st) {
			st = st || latestSt || {};
			var hw = st.hw || {};
			var sec = hw.sec || {};
			var tv2 = tunStats(hw);
			var npuWidget = npuOption.getUIElement('config');
			var hwData = {
				hw: {
					npu_offload: npuWidget ? npuWidget.getValue() : flagValue('npu_offload'),
					sec_offload: flagValue('sec_offload'),
					ppu_dport: flagValue('ppu_dport'),
					dl_direct: flagValue('dl_direct'),
					sqm_tunnel_qos: flagValue('sqm_tunnel_qos'),
					ktls_tx: flagValue('ktls_tx'),
					xfrmi_dev: uci.get('prism', 'config', 'xfrmi_dev') || '',
					xfrmi_if_id: uci.get('prism', 'config', 'xfrmi_if_id') || ''
				}
			};
			var errEl = E('div', { 'class': 'alert-message warning', 'style': 'display:none' });
			var flushBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'style': 'margin-left:8px;',
				'click': function(ev) {
					ev.preventDefault();
					flushBtn.disabled = true;
					flushBtn.classList.add('spinning');
					api.action('direct_flush', '', '').then(function(r) {
						flushBtn.classList.remove('spinning');
						flushBtn.disabled = false;
						if (!r || r.ok !== true) {
							errEl.textContent = (r && r.error) || _('清空动态直连缓存失败。');
							errEl.style.display = '';
							return;
						}
						flushBtn.textContent = _('✓ 已清空');
						window.setTimeout(function() {
							flushBtn.textContent = _('清空动态直连表');
						}, 1400);
					}).catch(function(e) {
						flushBtn.classList.remove('spinning');
						flushBtn.disabled = false;
						errEl.textContent = String(e && e.message || e);
						errEl.style.display = '';
					});
				}
			}, _('清空动态直连表'));

			var teleTable = E('table', { 'class': 'table', 'style': 'margin-bottom:12px;' }, [
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', 'width': '26%' }, E('strong', {}, _('SoC 与 PPU 微码槽位'))),
					E('td', { 'class': 'td left' }, [
						api.badge(tv2.available ? 'info' : 'neutral', tv2.soc || _('SoC 未上报')),
						tv2.ppu_tun_armed == null ? api.badge('neutral', _('PPU TUN 状态未知'))
							: Number(tv2.ppu_tun_armed) === 1 ? api.badge('success', 'ZFP_TUN Armed') : api.badge('neutral', 'ZFP_TUN Idle'),
						tv2.ppu_dport_armed == null ? api.badge('neutral', _('DPORT 状态未知'))
							: Number(tv2.ppu_dport_armed) === 1 ? api.badge('success', 'ZFP_TUN_DPORT (SDT 0x4e 16KiB)') : api.badge('neutral', 'DPORT Bypass Idle'),
						Number(tv2.dl_direct_ready) === 1
							? api.badge('info', _('下行就绪标志为 1（请另核对配置和流量）'))
							: api.badge('neutral', _('下行直转未就绪或驱动未上报'))
					])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left' }, E('strong', {}, _('TUN 上下行计数'))),
					E('td', { 'class': 'td left' }, [
						E('span', {}, _('Fake-IP: ') + counter(tv2.rx_fakeip_hits) +
							_(' ｜ 路由命中: ') + counter(tv2.rx_route_hits) +
							_(' ｜ 端口绕行: ') + counter(tv2.rx_dport_bypasses) +
							_(' ｜ CN/ACL 绕行: ') + counter(tv2.rx_cn_acl_bypasses) +
							_(' ｜ DL 直转/SQM 退避: ') + counter(tv2.tx_dl_direct_pkts) + ' / ' + counter(tv2.tx_dl_sqm_punts)),
						E('div', { 'class': 'text-muted' }, _('同一包可能同时命中 Fake-IP 和路由计数。零值也可能表示驱动未统计。'))
					])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left' }, E('strong', {}, _('动态直连缓存 & BTTL SEC'))),
					E('td', { 'class': 'td left' }, [
						E('span', {}, _('Direct-HT 条目: ') + counter(tv2.direct_ht_entries) +
							_(' (命中 ') + counter(tv2.rx_direct_ht_hits) + _(') ｜ ')),
						secStatus(st, sec, true),
						flushBtn
					])
				])
			]);

			var hwMap = new form.JSONMap(hwData, null);
			var hs = hwMap.section(form.NamedSection, 'hw', 'hw');
			var ho;

			ho = hs.option(form.Flag, 'npu_offload', _('启用 NPU 与 BTTL SEC 硬件加速总开关'));
			ho.rmempty = false;
			ho.default = '1';

			ho = hs.option(form.Flag, 'sec_offload', _('允许代理核心使用 BTTL SEC 加密'),
				_('总开关开启时，可单独关闭 SEC 和 kTLS 发送加速，保留 NPU 分流与 TUN 快速路径。需要支持此选项的核心。'));
			ho.rmempty = false;
			ho.default = '1';

			ho = hs.option(form.Flag, 'ppu_dport', _('启用 PPU SDT 0x4e 双协议端口位图预筛 (16 KiB ERAM)'));
			ho.rmempty = false;
			ho.default = '1';

			ho = hs.option(form.Flag, 'dl_direct', _('启用 286 下行零 Netfilter 桥直转 (自动协同 SQM 限速门控)'));
			ho.rmempty = false;
			ho.default = '1';

			ho = hs.option(form.Flag, 'sqm_tunnel_qos', _('启用外层加密隧道 IP_TOS / IPV6_TCLASS ECN 无损 QoS 染色'));
			ho.rmempty = false;
			ho.default = '1';

			ho = hs.option(form.Flag, 'ktls_tx', _('启用裸 TCP TLS 1.3 内核 kTLS TX (PD0 + splice) 混合卸载'));
			ho.rmempty = false;
			ho.default = '1';

			ho = hs.option(form.Value, 'xfrmi_dev', _('285 硬件 IPsec XFRMI 接口名称 (可选)'));
			ho.placeholder = 'xfrm0';
			ho.optional = true;
			ho.validate = function(section_id, value) {
				var dev = String(value ?? '').trim();
				return !dev || (dev !== '.' && dev !== '..' && /^[A-Za-z0-9._-]{1,15}$/.test(dev))
					? true
					: _('请输入有效的接口名（1-15 个字母、数字或 ._-，不能为 . 或 ..）');
			};

			ho = hs.option(form.Value, 'xfrmi_if_id', _('XFRMI 接口 if_id (可选，供自动创建接口)'));
			ho.placeholder = '42';
			ho.optional = true;
			ho.validate = function(section_id, value) {
				// ip link rejects zero and treats a leading zero as octal.
				var id = String(value ?? '').trim();
				return !id || (/^(?:[1-9][0-9]*|0x[0-9a-f]+)$/i.test(id) &&
					Number(id) > 0 && Number(id) <= 0xffffffff)
					? true : _('请输入 1 至 4294967295 的整数，使用无前导零的十进制或 0x 前缀的十六进制。');
			};

			return hwMap.render().then(function(mapEl) {
				var cancelBtn = E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-neutral',
					'click': ui.hideModal
				}, _('取消'));
				var saveBtn = E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-positive',
					'click': function() {
						var message = _('硬件加速配置没有变化。');
						var edited;
						errEl.style.display = 'none';
						cancelBtn.disabled = true;
						saveBtn.disabled = true;
						saveBtn.classList.add('spinning');
						hwMap.save(null, true).then(function() {
							return checkForm(hs, true);
						}).then(function(keys) {
							edited = keys;
							var d = hwData.hw;
							// JSONMap stores Flag values as strings, including '0'.
							['npu_offload', 'sec_offload', 'ppu_dport', 'dl_direct', 'sqm_tunnel_qos', 'ktls_tx'].forEach(function(key) {
								writeOption(key, d[key]);
							});
							writeOption('xfrmi_dev', String(d.xfrmi_dev || '').trim());
							writeOption('xfrmi_if_id', String(d.xfrmi_if_id || '').trim());
							recordForm(hs, edited);
							return uci.save().catch(reloadAfterSaveError);
						}).then(function() {
							recordForm(hs);
							// Reflect staged values even if apply or confirmation fails.
							var npuValue = flagValue('npu_offload');
							npuOption.cfgvalue('config', npuValue);
							if (npuWidget)
								npuWidget.setValue(npuValue);
							return applyPrismChanges(hs, edited);
						}).then(function(applied) {
							if (applied)
								message = _('硬件加速配置已提交。请稍后查看服务状态。');
							return api.status().catch(function() { return latestSt; });
						}).then(function(nextSt) {
							if (nextSt) {
								latestSt = nextSt;
								dom.content(statusTableWrap, renderStatusSection(nextSt));
							}
							ui.hideModal();
							ui.addTimeLimitedNotification(null, E('p', message), 5000, 'notice');
						}).catch(function(err) {
							saveBtn.classList.remove('spinning');
							cancelBtn.disabled = false;
							saveBtn.disabled = false;
							errEl.textContent = (err && err.message) ? err.message : _('保存或应用硬件加速配置失败。');
							errEl.style.display = '';
						});
					}
				}, _('保存并应用'));

				ui.showModal(_('ZFP4 硬件加速调优与实时遥测'), [
					errEl,
					teleTable,
					mapEl,
					E('div', { 'class': 'button-row' }, [ cancelBtn, ' ', saveBtn ])
				], 'cbi-modal');
			});
		};

		var renderStatusSection = function(st) {
			st = st || {};
			var hw = st.hw || {};
			var sec = hw.sec || {};
			var coreType = st.core_type || uci.get('prism', 'config', 'core_type') || 'mihomo';
			var coreLabel = (coreType === 'singbox') ? 'sing-box' : 'Mihomo';
			var ctrlPort = st.ctrl_port || uci.get('prism', 'config', 'ctrl_port') || '9090';
			var ctrlSecret = uci.get('prism', 'config', 'ctrl_secret') || '';
			var activeProf = st.active_profile || ((coreType === 'singbox')
				? (uci.get('prism', 'config', 'active_profile_singbox') || '/etc/prism/profiles/default.json')
				: (uci.get('prism', 'config', 'active_profile') || '/etc/prism/profiles/default.yaml'));
			var profShort = activeProf.replace(/^.*\//, '');

			var dpBadge = (st.dataplane_mode === 'hybrid')
				? api.badge('notice', _('混合零拷贝 (TPROXY + TUN)'))
				: api.badge('notice', _('TUN 内核栈 (') + (st.tun_device || 'prism0') + ')');

			var npuBadge = tunStatus(tunStats(hw), st.npu_tun);
			var secBadge = secStatus(st, sec, false);

			var dashLink = E('a', {
				'class': 'btn cbi-button cbi-button-action',
				'href': api.buildDashboardUrl(ctrlPort, ctrlSecret),
				'target': '_blank',
				'rel': 'noreferrer',
				'click': function(ev) {
					if (!st.running || st.ctrl_listening === false) {
						ev.preventDefault();
						api.showResultModal(
							_('控制面板尚未就绪'),
							false,
							!st.running
								? _('Prism 核心服务当前未运行，请先启动服务后再打开控制面板。')
								: (_('外部控制端口 :') + ctrlPort + _(' 当前未监听，请检查日志或前往“运行诊断”部署静态面板资源。'))
						);
					}
				}
			}, _('打开控制面板 (:') + ctrlPort + ')');

			var rows = [
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', 'width': '22%' }, E('strong', {}, _('运行状态'))),
					E('td', { 'class': 'td left' }, [
						st.running
							? api.badge('success', _('运行中 (PID ') + (st.pid || '-') + ')')
							: api.badge('danger', _('未运行')),
						api.badge('info', coreLabel),
						st.nft_active
							? api.badge('success', _('FW4 规则已挂载'))
							: api.badge('neutral', _('FW4 未激活')),
						E('span', {}, _('版本：') + (st.core_version || _('未安装')) + _(' ｜ 配置：') + profShort)
					])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left' }, E('strong', {}, _('转发与硬件卸载'))),
					E('td', { 'class': 'td left' }, [
						api.badge('info', modeLabel(st.mode || uci.get('prism', 'config', 'mode'))),
						dpBadge,
						npuBadge,
						secBadge,
						aclSummaryBadge(st)
					])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left' }, E('strong', {}, _('快捷控制'))),
					E('td', { 'class': 'td left' }, E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:6px;align-items:center;' }, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-apply',
							'click': function(ev) {
								ev.preventDefault();
								runServiceAction('restart', _('正在启动或重启服务并同步防火墙规则…'), _('启动请求已提交'), _('请稍后查看服务状态。'));
							}
						}, st.running ? _('重启服务') : _('启动服务')),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-reload',
							'disabled': st.running ? null : 'disabled',
							'click': function(ev) {
								ev.preventDefault();
								runServiceAction('fw_reload', _('正在重新挂载防火墙与硬件加速规则…'), _('规则已重载'), _('FW4 规则集与 NPU 接口状态已重新同步。'));
							}
						}, _('重载防火墙')),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-reset',
							'click': function(ev) {
								ev.preventDefault();
								runServiceAction('stop', _('正在停止服务并清理策略路由表…'), _('服务已停止'), _('Prism 服务已停止，所有流量恢复默认物理口转发。'));
							}
						}, _('停止服务')),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-neutral',
							'click': function(ev) {
								ev.preventDefault();
								openHwAccelModal(latestSt);
							}
						}, _('硬件加速与遥测')),
						dashLink
					]))
				])
			];

			if (st.last_error) {
				rows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left' }, E('strong', {}, _('最近提示'))),
					E('td', { 'class': 'td left' }, [
						api.badge('danger', _('异常')),
						E('span', {}, st.last_error)
					])
				]));
			}

			return E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('服务概览')),
				E('table', { 'class': 'table' }, rows)
			]);
		};

		dom.content(statusTableWrap, renderStatusSection(latestSt));

		poll.add(function() {
			if (pollInFlight)
				return;
			pollInFlight = true;
			return api.status().then(function(nextSt) {
				if (nextSt) {
					latestSt = nextSt;
					dom.content(statusTableWrap, renderStatusSection(nextSt));
				}
			}).catch(function() {}).finally(function() {
				pollInFlight = false;
			});
		}, 10);

		m = new form.Map('prism', _('Prism'),
			_('基于 nftables 与硬件快转协同的轻量级路由转发服务。常规选项修改后点击页面底部“保存并应用”或上方“启动/重启服务”即可生效。'));

		var s = m.section(form.NamedSection, 'config', 'main', _('核心参数'));
		s.addremove = false;
		s.anonymous = true;

		s.tab('general', _('常规设置'));
		s.tab('advanced', _('接口与高级参数'));

		var o;

		var enabledOption = s.taboption('general', form.Flag, 'enabled', _('启用服务'),
			_('开启后由系统进程守护托管运行，并按路由策略接管指定网络流量。'));
		bindFlag(enabledOption);

		o = s.taboption('general', form.ListValue, 'core_type', _('转发引擎内核'),
			_('支持在 Mihomo 与轻量化定制 sing-box 引擎间无缝热切换，共享同一套 nftables 防火墙、黑白名单 ACL 与 NPU / SEC 硬件加速链路。'));
		o.value('mihomo', _('Mihomo 内核（YAML 配置，完整策略组生态）'));
		o.value('singbox', _('sing-box 内核（JSON 配置，超低内存精简引擎）'));
		o.default = 'mihomo';

		o = s.taboption('general', form.ListValue, 'mode', _('路由运行模式'));
		o.value('rule', _('规则路由 (Rule — 按策略与区域规则判定)'));
		o.value('global', _('全局转发 (Global — 全部受管流量走默认出站组)'));
		o.value('direct', _('全局直连 (Direct — 仅提供基础解析，不做出站转发)'));
		o.default = 'rule';

		o = s.taboption('general', form.Flag, 'ipv6', _('启用 IPv6 流量支持'),
			_('同时处理 IPv6 路由规则与区域 IPv6 地址直连集合。'));
		o.default = '1';
		bindFlag(o);

		o = s.taboption('general', form.ListValue, 'dataplane_mode', _('数据面转发模式'),
			_('混合零拷贝模式将 TCP 交由内核 TPROXY 零拷贝处理，UDP 继续走虚拟接口硬件直通，大带宽流媒体场景下 CPU 占用更低。'));
		o.value('tun', _('TUN 内核直通模式 (默认)'));
		o.value('hybrid', _('混合零拷贝模式 (TCP TPROXY + UDP TUN)'));
		o.default = 'tun';

		var npuOption = s.taboption('general', form.Flag, 'npu_offload', _('NPU 与硬件加密总开关'),
			_('启用 NPU 分流与 TUN 快速路径。可在硬件加速调优中单独关闭 SEC。'));
		npuOption.default = '1';
		bindFlag(npuOption);

		o = s.taboption('general', form.Value, 'ctrl_port', _('外部控制端口'));
		o.datatype = 'port';
		o.default = '9090';

		o = s.taboption('general', form.Value, 'ctrl_secret', _('控制接口访问密钥'));
		o.password = true;
		o.optional = true;

		/* Tab 2: Advanced */
		o = s.taboption('advanced', form.Value, 'tproxy_port', _('TPROXY 监听端口'));
		o.datatype = 'port';
		o.default = '7893';
		o.depends('dataplane_mode', 'hybrid');
		o.retain = true;

		o = s.taboption('advanced', form.Value, 'mixed_port', _('本地混合入站端口 (HTTP / SOCKS5)'));
		o.datatype = 'port';
		o.default = '7890';

		o = s.taboption('advanced', form.Value, 'tun_device', _('虚拟网络接口名称'));
		o.datatype = 'network';
		o.default = 'prism0';

		o = s.taboption('advanced', form.ListValue, 'tun_stack', _('协议栈实现'),
			_('使用无 gVisor 裁剪版 sing-box 二进制时，系统将自动采用零额外内存开销的 System 内核原生栈。'));
		o.value('system', _('System 内核原生栈 (推荐)'));
		o.value('mixed', _('Mixed 混合协议栈'));
		o.value('gvisor', _('gVisor 用户态协议栈'));
		o.default = 'system';

		o = s.taboption('advanced', form.Value, 'tun_mtu', _('接口 MTU'));
		o.datatype = 'range(1280,9000)';
		o.default = '1500';

		o = s.taboption('advanced', form.DynamicList, 'lan_ifaces', _('额外受管局域网接口'),
			_('留空默认自动识别主局域网桥接接口 (br-lan)。'));
		o.placeholder = 'br-lan';

		o = s.taboption('advanced', form.ListValue, 'log_level', _('核心日志级别'));
		o.value('silent', _('静默 (Silent)'));
		o.value('error', _('仅错误 (Error)'));
		o.value('warning', _('告警 (Warning — 默认)'));
		o.value('info', _('常规信息 (Info)'));
		o.value('debug', _('调试 (Debug)'));
		o.default = 'warning';

		return m.render().then(function(formEl) {
			return E('div', {}, [ statusTableWrap, formEl ]);
		});
	}
});

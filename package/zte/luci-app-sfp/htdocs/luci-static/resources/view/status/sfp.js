'use strict';
'require view';
'require dom';
'require poll';
'require rpc';
'require ui';
'require form';

var callSfpStatus = rpc.declare({
	object: 'luci.sfp',
	method: 'status',
	expect: { '': {} }
});

var callSfpSetSpeed = rpc.declare({
	object: 'luci.sfp',
	method: 'set_speed',
	params: [ 'ifname', 'mode' ]
});

var callSfpSetMedia = rpc.declare({
	object: 'luci.sfp',
	method: 'set_media',
	params: [ 'ifname', 'media', 'mode' ]
});

function modeLabel(mode) {
	switch (mode) {
	case 'auto':
		return _('Auto (10G Priority)');
	case '10000':
		return _('10 Gbps (10GBASE-R Full)');
	case '2500':
		return _('2.5 Gbps (2500BASE-X Full)');
	case '1000_an':
		return _('1 Gbps (1000BASE-X, Autoneg On)');
	case '1000_noan':
		return _('1 Gbps (1000BASE-X, Forced No-AN)');
	default:
		return mode || _('Auto (10G Priority)');
	}
}

function mediaLabel(media) {
	return media === 'rj45'
		? _('2.5G RJ45 Copper Port')
		: _('10G SFP+ Optical Port');
}

function duplexLabel(duplex) {
	if (!duplex)
		return '';
	var low = String(duplex).toLowerCase();
	if (low === 'full')
		return _('Full Duplex');
	if (low === 'half')
		return _('Half Duplex');
	if (low.indexOf('unknown') >= 0)
		return '';
	return duplex;
}

function formatDbmShort(uw) {
	if (uw == null)
		return '-';
	var mw = uw / 1000.0;
	if (mw <= 0.0001)
		return '-40.0 dBm';
	var dbm = 10.0 * Math.log(mw) / Math.LN10;
	return dbm.toFixed(1) + ' dBm';
}

function formatDbm(uw) {
	if (uw == null)
		return '-';
	var mw = uw / 1000.0;
	if (mw <= 0.0001)
		return '-40.00 dBm (0.000 mW)';
	var dbm = 10.0 * Math.log(mw) / Math.LN10;
	return dbm.toFixed(2) + ' dBm (' + mw.toFixed(3) + ' mW)';
}

function badge(text, tone) {
	var bg = 'var(--background-color-medium, #e9ecef)';
	var fg = 'var(--text-color-high, #222)';
	if (tone === 'ok') {
		bg = 'rgba(46, 160, 67, 0.16)';
		fg = '#1a7f37';
	} else if (tone === 'info') {
		bg = 'rgba(9, 105, 218, 0.14)';
		fg = '#0969da';
	} else if (tone === 'warn') {
		bg = 'rgba(210, 153, 34, 0.18)';
		fg = '#9a6700';
	} else if (tone === 'err') {
		bg = 'rgba(217, 83, 79, 0.16)';
		fg = '#c92a2a';
	}
	return E('span', {
		'style': 'display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600;white-space:nowrap;background:' + bg + ';color:' + fg + ';'
	}, text);
}

function kvRow(label, value) {
	return E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td left', 'style': 'width:32%;font-weight:600;opacity:0.85;' }, label),
		E('td', { 'class': 'td left' }, value != null && value !== '' ? value : '-')
	]);
}

function portSummaryInfo(port) {
	var isRj45 = !!(port.combo_capable && port.active_media === 'rj45');
	var et = port.ethtool || {};
	var ee = (!isRj45 && port.eeprom) ? port.eeprom : null;
	var ddm = (!isRj45 && port.ddm) ? port.ddm : null;
	var linkUp = !!(port.carrier || et.link_detected);
	var speedText = (et.speed && et.speed.indexOf('Unknown') < 0) ? et.speed :
		(port.sys_speed && port.sys_speed > 0 ? (port.sys_speed + 'Mb/s') : _('Unknown'));
	var rawDuplex = (et.duplex && et.duplex.indexOf('Unknown') < 0) ? et.duplex :
		((port.sys_duplex && port.sys_duplex !== 'unknown') ? port.sys_duplex : '');
	var duplexText = duplexLabel(rawDuplex);

	var modelText;
	if (isRj45) {
		modelText = _('2.5GBASE-T Copper (RTL8221B)');
	} else if (ee) {
		modelText = [ ee.vendor_name, ee.vendor_pn ].filter(Boolean).join(' ') || ee.identifier || '-';
	} else {
		modelText = port.present ? _('Present') : _('No Module');
	}

	var ddmParts = [];
	if (ddm) {
		if (ddm.rx_power_uw != null)
			ddmParts.push('RX ' + formatDbmShort(ddm.rx_power_uw));
		if (ddm.tx_power_uw != null)
			ddmParts.push('TX ' + formatDbmShort(ddm.tx_power_uw));
		if (ddm.temp_mc != null)
			ddmParts.push((ddm.temp_mc / 1000.0).toFixed(1) + ' °C');
	}

	return {
		isRj45: isRj45,
		linkUp: linkUp,
		speedText: speedText,
		duplexText: duplexText,
		modelText: modelText,
		ddmSummary: isRj45 ? _('N/A (Copper Mode)') : (ddmParts.length ? ddmParts.join(' · ') : '-'),
		policyText: isRj45 ? _('Auto-Negotiation (2.5G / 1G / 100M / 10M)') : modeLabel(port.configured_mode)
	};
}

return view.extend({
	load: function() {
		return callSfpStatus();
	},

	openPortConfigModal: function(port, onUpdated) {
		var self = this;
		var isCombo = !!port.combo_capable;
		var sfpModes = isCombo
			? (Array.isArray(port.sfp_allowed_modes) && port.sfp_allowed_modes.length
				? port.sfp_allowed_modes
				: [ 'auto', '10000', '2500', '1000_an', '1000_noan' ])
			: (Array.isArray(port.allowed_modes) && port.allowed_modes.length
				? port.allowed_modes
				: [ 'auto', '10000', '2500', '1000_an', '1000_noan' ]);

		var initialMode = sfpModes.indexOf(port.configured_mode) >= 0
			? port.configured_mode : 'auto';
		var initialMedia = (isCombo && port.active_media === 'rj45') ? 'rj45' : 'sfp';

		var data = {
			sfp: isCombo ? {
				media: initialMedia,
				mode: initialMode
			} : {
				mode: initialMode
			}
		};

		var m = new form.JSONMap(data, null);
		var s = m.section(form.NamedSection, 'sfp', 'sfp');
		var errEl = E('div', { 'class': 'alert-message warning', 'style': 'display:none;margin-bottom:10px;' });
		var oMedia, oMode, oCopper;

		if (isCombo) {
			oMedia = s.option(form.ListValue, 'media', _('Port Media'));
			oMedia.description = _('Switch hardware SerDes mux between the 10G SFP+ optical cage and the 2.5G RJ45 copper port.');
			oMedia.value('sfp', _('10G SFP+ Optical Port'));
			oMedia.value('rj45', _('2.5G RJ45 Copper Port'));
			oMedia.rmempty = false;
		}

		oMode = s.option(form.ListValue, 'mode', _('Link Speed Mode'));
		oMode.description = _('Auto prefers 10 Gbps when supported by the module, preventing fallback to 1 Gbps. Only speeds supported by this SFP port and module are listed.');
		sfpModes.forEach(function(key) {
			oMode.value(key, modeLabel(key));
		});
		oMode.rmempty = false;
		if (isCombo)
			oMode.depends('media', 'sfp');

		if (isCombo) {
			oCopper = s.option(form.DummyValue, '_copper_autoneg', _('Copper Negotiation'));
			oCopper.depends('media', 'rj45');
			oCopper.cfgvalue = function() {
				return _('IEEE 802.3 Auto-Negotiation (2.5G / 1G / 100M / 10M, Forced 10G Optical Speeds Disabled)');
			};
		}

		return m.render().then(function(mapEl) {
			var cancelBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'click': ui.hideModal
			}, _('Cancel'));

			var applyBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-positive'
			}, _('Save & Apply'));

			applyBtn.addEventListener('click', ui.createHandlerFn(self, function() {
				errEl.style.display = 'none';
				cancelBtn.disabled = true;
				applyBtn.disabled = true;
				applyBtn.classList.add('spinning');

				return m.save(null, true).then(function() {
					if (isCombo) {
						var chosenMedia = data.sfp.media || initialMedia;
						var chosenMode = chosenMedia === 'sfp' ? (data.sfp.mode || initialMode) : '';
						return callSfpSetMedia(port.ifname, chosenMedia, chosenMode);
					}
					return callSfpSetSpeed(port.ifname, data.sfp.mode);
				}).then(function(res) {
					if (!res || !res.ok)
						throw new Error((res && res.error) ? _(res.error) : _('Failed to apply port configuration.'));
					ui.hideModal();
					if (isCombo) {
						var finalMedia = data.sfp.media || initialMedia;
						var msg = finalMedia === 'rj45'
							? _('Port %s switched to 2.5G RJ45 copper mode.').format(port.ifname)
							: _('Port %s switched to 10G SFP+ mode (%s).').format(port.ifname, modeLabel(res.mode || data.sfp.mode || initialMode));
						ui.addTimeLimitedNotification(null, E('p', msg), 3000, 'notice');
					} else {
						ui.addTimeLimitedNotification(null,
							E('p', _('SFP speed for %s set to %s.').format(port.ifname, modeLabel(data.sfp.mode))),
							3000, 'notice');
					}
					return onUpdated();
				}).catch(function(err) {
					cancelBtn.disabled = false;
					applyBtn.disabled = false;
					applyBtn.classList.remove('spinning');
					errEl.textContent = (err && err.message) ? err.message : _('Failed to save port setting.');
					errEl.style.display = '';
				});
			}));

			var modalTitle = isCombo
				? _('Configure Port Media & Speed (%s)').format(port.ifname)
				: _('Configure SFP Speed (%s)').format(port.ifname);

			ui.showModal(modalTitle, [
				errEl,
				mapEl,
				E('div', { 'class': 'button-row' }, [
					cancelBtn,
					' ',
					applyBtn
				])
			], 'cbi-modal');
		});
	},

	renderOverviewTable: function(ports, hasCombo, onUpdated) {
		var self = this;
		var titleCells = [
			E('th', { 'class': 'th' }, hasCombo ? _('Port') : _('SFP Port'))
		];
		if (hasCombo)
			titleCells.push(E('th', { 'class': 'th' }, _('Active Media')));
		titleCells.push(
			E('th', { 'class': 'th' }, _('Status')),
			E('th', { 'class': 'th' }, _('Current Speed')),
			E('th', { 'class': 'th' }, hasCombo ? _('Transceiver / PHY') : _('Module')),
			E('th', { 'class': 'th' }, _('Optical / Temp')),
			E('th', { 'class': 'th' }, _('Speed Policy')),
			E('th', { 'class': 'th right' }, _('Actions'))
		);

		var rows = [ E('tr', { 'class': 'tr table-titles' }, titleCells) ];

		ports.forEach(function(port) {
			var info = portSummaryInfo(port);
			var stBadge;
			if (info.linkUp) {
				stBadge = badge(_('Connected'), 'ok');
			} else if (info.isRj45) {
				stBadge = badge(_('No Cable'), 'neutral');
			} else {
				stBadge = port.present ? badge(_('No Link'), 'warn') : badge(_('No Module'), 'neutral');
			}

			var cells = [
				E('td', { 'class': 'td', 'style': 'font-weight:700;' }, port.ifname)
			];
			if (hasCombo) {
				cells.push(E('td', { 'class': 'td' }, port.combo_capable
					? badge(mediaLabel(port.active_media), info.isRj45 ? 'info' : 'ok')
					: badge(_('10G SFP+ Optical Port'), 'neutral')));
			}
			cells.push(
				E('td', { 'class': 'td' }, stBadge),
				E('td', { 'class': 'td' }, info.linkUp ? (info.speedText + (info.duplexText ? (' / ' + info.duplexText) : '')) : _('Down')),
				E('td', { 'class': 'td' }, info.modelText),
				E('td', { 'class': 'td' }, info.ddmSummary),
				E('td', { 'class': 'td' }, info.policyText),
				E('td', { 'class': 'td right' }, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-action',
						'click': function() {
							self.openPortConfigModal(port, onUpdated);
						}
					}, port.combo_capable ? _('Switch Media / Speed') : _('Configure Speed'))
				])
			);

			rows.push(E('tr', { 'class': 'tr' }, cells));
		});

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, hasCombo ? _('Combo & SFP Port Overview') : _('SFP Port Overview')),
			E('table', { 'class': 'table' }, rows)
		]);
	},

	renderPortDetails: function(port) {
		var et = port.ethtool || {};
		var info = portSummaryInfo(port);
		var st = (!info.isRj45 && port.sfp_state) ? port.sfp_state : null;
		var ee = (!info.isRj45 && port.eeprom) ? port.eeprom : null;
		var ddm = (!info.isRj45 && port.ddm) ? port.ddm : null;

		var linkRows = [];
		if (port.combo_capable) {
			linkRows.push(kvRow(_('Active Port Media'),
				badge(mediaLabel(port.active_media), info.isRj45 ? 'info' : 'ok')));
		}
		linkRows.push(
			kvRow(_('Interface State'), (port.operstate || 'unknown').toUpperCase() + (et.autoneg ? (' · ' + _('Autoneg') + ': ' + et.autoneg) : '')),
			kvRow(_('Current Link'), info.linkUp ? (info.speedText + (info.duplexText ? (' / ' + info.duplexText) : '')) : _('Down')),
			kvRow(_('Configured Speed Policy'), info.policyText),
			kvRow(_('Supported Link Modes'), (et.supported_modes && et.supported_modes.length) ? et.supported_modes.join(', ') : '-'),
			kvRow(_('Advertised Link Modes'), (et.advertised_modes && et.advertised_modes.length) ? et.advertised_modes.join(', ') : '-')
		);

		var sections = [
			E('h3', { 'style': 'margin-bottom:8px;' }, _('Port Details: %s').format(port.ifname)),
			E('h4', { 'style': 'margin:10px 0 6px;' }, _('Link & Speed Negotiation')),
			E('table', { 'class': 'table' }, linkRows)
		];

		if (info.isRj45) {
			sections.push(E('h4', { 'style': 'margin:14px 0 6px;' }, _('2.5G RJ45 Copper Media Information')));
			sections.push(E('table', { 'class': 'table' }, [
				kvRow(_('Physical Transceiver'), _('2.5GBASE-T Copper (RTL8221B)')),
				kvRow(_('Rate Adaptation'), _('Dynamic 2500BASE-X (2.5G) / SGMII (1G / 100M / 10M)')),
				kvRow(_('Optical Telemetry Status'),
					_('SFP+ optical DDM diagnostics and forced 10G optical speed options are hidden while 2.5G RJ45 copper mode is active.'))
			]));
			return E('div', { 'class': 'cbi-section' }, sections);
		}

		var modRows = [];
		if (ee) {
			var modelLine = [ ee.vendor_name, ee.vendor_pn ].filter(Boolean).join(' ') + (ee.vendor_rev ? (' (Rev ' + ee.vendor_rev + ')') : '');
			modRows.push(kvRow(_('Vendor / Part Number'), modelLine || '-'));
			modRows.push(kvRow(_('Serial Number / Date'), [ ee.vendor_sn || '-', ee.date_code || '-' ].join(' / ')));
			modRows.push(kvRow(_('Module Type / Connector'), [ ee.identifier, ee.connector ].filter(Boolean).join(' · ')));
			modRows.push(kvRow(_('Transceiver Compliance'), (ee.compliance && ee.compliance.length) ? ee.compliance.join(', ') : '-'));
			modRows.push(kvRow(_('Nominal Bitrate'), ee.br_nominal_mbps ? (ee.br_nominal_mbps + ' Mbps') : '-'));
			if (ee.wavelength_nm > 0)
				modRows.push(kvRow(_('Wavelength'), ee.wavelength_nm + ' nm'));
			if (ee.reach)
				modRows.push(kvRow(_('Supported Reach'), ee.reach));
		} else {
			modRows.push(kvRow(_('Module EEPROM'), port.present ? _('EEPROM unavailable') : _('No SFP/SFP+ transceiver inserted')));
		}

		sections.push(
			E('h4', { 'style': 'margin:14px 0 6px;' }, _('SFP / SFP+ Module Information')),
			E('table', { 'class': 'table' }, modRows)
		);

		if (st) {
			var pinBadges = E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:6px;' }, [
				badge('MOD-DEF0: ' + (st.moddef0 ? _('Present') : _('Absent')), st.moddef0 ? 'ok' : 'neutral'),
				badge('RX LOS: ' + (st.rx_los ? _('Asserted') : _('Clear')), st.rx_los ? 'err' : 'ok'),
				badge('TX Fault: ' + (st.tx_fault ? _('Fault') : _('OK')), st.tx_fault ? 'err' : 'ok'),
				badge('TX Disable: ' + (st.tx_disable ? _('Disabled') : _('Enabled')), st.tx_disable ? 'warn' : 'ok')
			]);
			sections.push(E('h4', { 'style': 'margin:14px 0 6px;' }, _('Hardware State & Pins')));
			sections.push(E('table', { 'class': 'table' }, [
				kvRow(_('Module / Main State'), [ st.module_state || '-', st.main_state || '-' ].join(' / ')),
				kvRow(_('Signalling Rate'), st.signalling_rate || '-'),
				kvRow(_('Signal Pins'), pinBadges)
			]));
		}

		if (ddm) {
			var al = ddm.alarms || {};
			var ddmRows = [
				kvRow(_('Module Temperature'), ddm.temp_mc != null
					? E('span', {}, [ (ddm.temp_mc / 1000.0).toFixed(1) + ' °C ', (al.temp_high || al.temp_low) ? badge(_('Alarm'), 'err') : '' ])
					: '-'),
				kvRow(_('Supply Voltage'), ddm.voltage_mv != null
					? E('span', {}, [ (ddm.voltage_mv / 1000.0).toFixed(3) + ' V ', (al.voltage_high || al.voltage_low) ? badge(_('Alarm'), 'err') : '' ])
					: '-'),
				kvRow(_('Laser Bias Current'), ddm.tx_bias_ma != null
					? E('span', {}, [ ddm.tx_bias_ma + ' mA ', al.bias_high ? badge(_('Alarm'), 'err') : '' ])
					: '-'),
				kvRow(_('TX Optical Power'), ddm.tx_power_uw != null
					? E('span', {}, [ formatDbm(ddm.tx_power_uw) + ' ', (al.tx_high || al.tx_low) ? badge(_('Alarm'), 'err') : '' ])
					: '-'),
				kvRow(_('RX Optical Power'), ddm.rx_power_uw != null
					? E('span', {}, [ formatDbm(ddm.rx_power_uw) + ' ', (al.rx_high || al.rx_low) ? badge(_('Alarm'), 'err') : '' ])
					: '-')
			];
			sections.push(E('h4', { 'style': 'margin:14px 0 6px;' }, _('Optical DDM Diagnostics')));
			sections.push(E('table', { 'class': 'table' }, ddmRows));
		}

		return E('div', { 'class': 'cbi-section' }, sections);
	},

	renderBody: function(data, onUpdated) {
		var self = this;
		var ports = (data && Array.isArray(data.ports)) ? data.ports : [];
		var hasCombo = !!(data && data.has_combo_ports) || ports.some(function(p) { return !!p.combo_capable; });

		if (!ports.length) {
			return E('div', { 'class': 'cbi-section' }, [
				E('div', { 'class': 'alert-message notice' },
					_('No SFP/SFP+ capable network interface detected on this device.'))
			]);
		}

		var nodes = [ self.renderOverviewTable(ports, hasCombo, onUpdated) ];
		ports.forEach(function(port) {
			nodes.push(self.renderPortDetails(port));
		});
		return E('div', {}, nodes);
	},

	render: function(initialData) {
		var self = this;
		var ports = (initialData && Array.isArray(initialData.ports)) ? initialData.ports : [];
		var hasCombo = !!(initialData && initialData.has_combo_ports) || ports.some(function(p) { return !!p.combo_capable; });
		var container = E('div', { 'id': 'sfp-ports-container' });

		var refreshNow = function() {
			return callSfpStatus().then(function(data) {
				dom.content(container, self.renderBody(data, refreshNow));
			}).catch(function() {});
		};

		dom.content(container, self.renderBody(initialData, refreshNow));

		poll.add(function() {
			if (typeof document !== 'undefined' && document.body &&
			    document.body.classList.contains('modal-overlay-active'))
				return Promise.resolve();
			return callSfpStatus().then(function(data) {
				if (typeof document !== 'undefined' && document.body &&
				    document.body.classList.contains('modal-overlay-active'))
					return;
				dom.content(container, self.renderBody(data, refreshNow));
			}).catch(function() {});
		}, 5);

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', { 'name': 'content' }, hasCombo ? _('SFP+ / 2.5G Combo Port') : _('SFP / SFP+ Optical Port')),
			E('div', { 'class': 'cbi-map-descr' }, hasCombo
				? _('Switch multiplexed ports between 10G SFP+ optical and 2.5G RJ45 copper media, inspect transceiver EEPROM / DDM telemetry, and configure SFP+ link speed (Auto prioritizes 10 Gbps).')
				: _('Inspect inserted SFP/SFP+ transceivers, live DDM optical diagnostics, and manually choose link speed (Auto prioritizes 10 Gbps).')),
			container
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});

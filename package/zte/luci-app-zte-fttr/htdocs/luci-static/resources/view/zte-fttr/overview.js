'use strict';
'require view';
'require dom';
'require form';
'require poll';
'require ui';
'require zte-fttr.api as api';
'require zte-fttr.floorplan as fpview';

return view.extend({
	busy: false,
	refreshSeq: 0,
	selectedSn: '',
	_floorplan: null,
	_fpDragging: false,

	load: function() {
		api.ensureCss();
		var self = this;
		self._floorplan = null;
		return Promise.all([
			api.getDashboard(),
			(typeof L !== 'undefined' && typeof L.require === 'function')
				? L.require('zmesh.floorplan').then(function(mod) {
					self._floorplan = mod || null;
					if (mod && typeof mod.hydrateStore === 'function') {
						return L.require('zmesh.api').then(function(zapi) {
							if (zapi && typeof zapi.ensureTopoStore === 'function')
								return zapi.ensureTopoStore();
						}).catch(function() {});
					}
				}).catch(function() {
					self._floorplan = null;
				})
				: Promise.resolve()
		]).then(function(res) {
			return res[0];
		});
	},

	/* Floor-plan card shares the zmesh plan and position store; hidden when zmesh is absent */
	floorplanCard: function(data, container) {
		var self = this;
		if (!this._floorplan)
			return '';
		try {
			return fpview.renderCard({
				floorplan: this._floorplan,
				data: data,
				openOnu: function(onu) {
					if (!onu)
						return;
					self.selectedSn = onu.sn;
					self.openOnuModal(onu, container);
				},
				onDragChange: function(active) {
					self._fpDragging = !!active;
				}
			}) || '';
		} catch (e) {
			return '';
		}
	},

	openFpgaModal: function(data, container) {
		var self = this;
		var olt = (data && data.olt) || {};
		var fpgaSt = api.fpgaStateInfo(olt);
		var formData = { fpga: { target: 'auto' } };
		var selectedFile = null;

		var errEl = E('div', { 'class': 'alert-message warning', 'style': 'display:none;margin-bottom:10px;' });
		var progFill = E('div', {});
		var progWrap = E('div', { 'class': 'zfttr-progress', 'style': 'display:none;' }, [ progFill ]);
		var fileMeta = E('span', { 'class': 'zfttr-file-meta' }, [ '尚未选择文件（支持单个 fpga_firmware*.bin 或三合一 .tar.gz 压缩包，64 KiB ~ 16 MiB）' ]);

		var m = new form.JSONMap(formData, null);
		var s = m.section(form.NamedSection, 'fpga', 'fpga');
		s.anonymous = true;

		var o = s.option(form.ListValue, 'target', '目标固件槽位');
		o.value('auto', '自动识别厂商 / .tar.gz 压缩包自动试探（推荐）');
		o.value('fpga_firmware.bin', 'Xilinx 7 系列槽位');
		o.value('fpga_firmware_zg.bin', '紫光同创 PG2L100H 槽位');
		o.value('fpga_firmware_zg_5.bin', '紫光同创 5 系列变体槽位');
		o.rmempty = false;

		o = s.option(form.DummyValue, '_bitstream', '外部 FPGA 比特流 (.bin / .tar.gz)');
		o.renderWidget = function() {
			var fileInput = E('input', {
				'type': 'file',
				'accept': '.bin,.tar.gz,.tgz,application/gzip,application/x-gzip,application/octet-stream',
				'style': 'display:none;',
				'change': function(ev) {
					var f = ev.currentTarget && ev.currentTarget.files ? ev.currentTarget.files[0] : null;
					selectedFile = f || null;
					errEl.style.display = 'none';
					if (f)
						fileMeta.textContent = f.name + ' (' + api.fmtBytes(f.size) + ')';
					else
						fileMeta.textContent = '尚未选择文件（支持单个 fpga_firmware*.bin 或三合一 .tar.gz 压缩包，64 KiB ~ 16 MiB）';
				}
			});
			var pickBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button',
				'click': function() {
					fileInput.click();
				}
			}, [ '选择 .bin / .tar.gz 文件…' ]);

			return E('div', {}, [
				fileInput,
				E('div', { 'class': 'zfttr-file-picker' }, [ pickBtn, fileMeta ]),
				progWrap
			]);
		};

		var tempTxt = (olt.fpga_temp_valid && isFinite(Number(olt.fpga_temp_c))) ?
			(Number(olt.fpga_temp_c).toFixed(1) + ' °C') : '--';
		var uidTxt = (olt.fpga_uid && olt.fpga_uid !== '000000000000000000000000') ? olt.fpga_uid : '--';
		var infoBox = E('div', {
			'class': 'zfttr-stat',
			'style': 'margin-bottom:12px;font-size:12.5px;line-height:1.6;'
		}, [
			E('div', {}, [ E('strong', {}, [ '当前硬件状态：' ]), api.pill(fpgaSt.tone, fpgaSt.text),
				E('span', { 'style': 'margin-left:10px;color:var(--zfttr-muted);' }, [ 'XADC 结温: ' + tempTxt ]) ]),
			E('div', { 'style': 'color:var(--zfttr-muted);font-family:var(--zfttr-mono);font-size:11.5px;margin-top:2px;' },
				[ 'FPGA UID: ' + uidTxt ]),
			E('div', { 'style': 'color:var(--zfttr-muted);margin-top:4px;' },
				[ '开源固件不内置闭源比特流。可将自行备份的 FPGA 比特流（单个 .bin 或三合一 .tar.gz 压缩包，推荐 .tar.gz）直接上传并自动匹配激活。' ]),
			E('div', { 'style': 'color:var(--zfttr-muted);margin-top:3px;' },
				[ '上传 .tar.gz 后会自动解包并按序试灌、4 寄存器活检，匹配成功后自动清理不匹配的冗余固件并持久化至 /lib/firmware/zte/（保留配置升级自动继承）。' ])
		]);

		return m.render().then(function(mapEl) {
			var cancelBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'click': ui.hideModal
			}, [ '取消' ]);

			var submitBtn = null;
			submitBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-positive',
				'click': function() {
					errEl.style.display = 'none';
					m.save(null, true).then(function() {
						if (!selectedFile) {
							errEl.textContent = '请先点击“选择 .bin / .tar.gz 文件…”选取外部 FPGA 比特流 (.bin) 或多型号 .tar.gz 压缩包。';
							errEl.style.display = '';
							return;
						}
						self.busy = true;
						cancelBtn.disabled = true;
						submitBtn.disabled = true;
						submitBtn.classList.add('spinning');
						progFill.style.width = '0%';
						progWrap.style.display = '';

						return api.uploadAndActivateFpga(selectedFile, formData.fpga.target, function(pct) {
							progFill.style.width = pct.toFixed(1) + '%';
						}).then(function(res) {
							self.busy = false;
							cancelBtn.disabled = false;
							submitBtn.disabled = false;
							submitBtn.classList.remove('spinning');
							if (!res || res.ok === false) {
								progWrap.style.display = 'none';
								var baseErr = (res && res.error) ? res.error : 'FPGA 比特流热激活失败';
								if (baseErr.indexOf('load_failed') !== -1 || baseErr.indexOf('non-ready') !== -1) {
									baseErr += ' — 所选固件可能与本机 FPGA 芯片型号不匹配（不会损伤硬件），请改试其他型号对应的比特流文件。';
								}
								errEl.textContent = baseErr;
								errEl.style.display = '';
								return;
							}
							ui.hideModal();
							var verMsg = (res.fpga_version && res.fpga_version !== '0x00000000') ?
								('（版本 ' + res.fpga_version + '）') : '';
							ui.addTimeLimitedNotification(null,
								E('p', {}, [ 'ZX279132 FPGA 比特流已热激活并持久化' + verMsg ]),
								3500, 'notice');
							self.refresh(container);
						});
					}).catch(function(err) {
						self.busy = false;
						cancelBtn.disabled = false;
						submitBtn.disabled = false;
						submitBtn.classList.remove('spinning');
						progWrap.style.display = 'none';
						errEl.textContent = (err && err.message) ? err.message : '请检查表单输入或网络连接。';
						errEl.style.display = '';
					});
				}
			}, [ '上传并热激活' ]);

			ui.showModal([ 'ZX279132 FPGA 比特流导入与热激活' ], [
				E('div', { 'class': 'zfttr-modal' }, [
					errEl,
					infoBox,
					mapEl,
					E('div', { 'class': 'button-row', 'style': 'margin-top:16px;justify-content:flex-end;' }, [
						cancelBtn,
						' ',
						submitBtn
					])
				])
			], 'cbi-modal');
		});
	},

	openOnuModal: function(onu, container) {
		var self = this;
		var aliasInput = E('input', {
			'class': 'zfttr-input',
			'type': 'text',
			'value': onu.alias || onu.sn
		});
		var wlCheck = E('input', {
			'type': 'checkbox',
			'checked': onu.whitelisted ? 'checked' : null
		});

		var uniRows = (onu.unis || []).map(function(u) {
			return E('tr', {}, [
				E('td', {}, 'UNI ' + u.port),
				E('td', {}, u.link ? api.pill('ok', u.speed_mbps + ' Mbps') : api.pill('muted', '未连接')),
				E('td', {}, u.vlan_id > 0 ? ('VLAN ' + u.vlan_id) : '透明桥接 (Untagged)')
			]);
		});

		var errEl = E('div', { 'class': 'alert-message danger', 'style': 'display:none;margin-bottom:10px;' });
		var webUrl = api.onuWebUrl(onu);

		/* ui.showModal() renders a string title as HTML; an array becomes text. */
		ui.showModal([ '从光猫节点详情 — ' + (onu.display_name || onu.alias || onu.sn) ], [
			E('div', { 'class': 'zfttr-modal' }, [
				errEl,
				E('div', { 'class': 'zfttr-form' }, [
					E('div', { 'class': 'zfttr-row' }, [ E('label', {}, '设备 SN'), E('strong', {}, [ onu.sn ]) ]),
					E('div', { 'class': 'zfttr-row' }, [ E('label', {}, '终端型号 / GEM'), E('span', {}, [ (onu.model || '-') + ' (GEM: ' + (onu.data_gem || '-') + ')' ]) ]),
					E('div', { 'class': 'zfttr-row' }, [ E('label', {}, '双端光功率'), E('span', {}, [ '从光猫收光: ' + api.fmtDbm(onu.onu_rx_dbm) + ' / 主光猫突发收光: ' + api.fmtDbm(onu.olt_rx_dbm), api.opticalFixMark(onu) ]) ]),
					(onu.online && webUrl) ? E('div', { 'class': 'zfttr-row' }, [ E('label', {}, '管理页面'),
						E('a', { 'href': webUrl, 'target': '_blank', 'rel': 'noopener noreferrer', 'style': 'font-family:var(--zfttr-mono);' }, [ webUrl ]) ]) : '',
					E('div', { 'class': 'zfttr-row' }, [ E('label', {}, '房间/位置别名'), aliasInput ]),
					E('div', { 'class': 'zfttr-row' }, [ E('label', {}, '加入准入白名单'), wlCheck ])
				]),
				uniRows.length ? E('div', { 'class': 'zfttr-table-wrap', 'style': 'margin-top:12px;' }, [
					E('table', { 'class': 'zfttr-table' }, [
						E('thead', {}, E('tr', {}, [ E('th', {}, '端口'), E('th', {}, '链路状态'), E('th', {}, 'VLAN 模式') ])),
						E('tbody', {}, uniRows)
					])
				]) : '',
				E('div', { 'class': 'zfttr-actions button-row', 'style': 'margin-top:16px;justify-content:flex-end;' }, [
					E('button', { 'type': 'button', 'class': 'btn zfttr-btn', 'click': ui.hideModal }, '取消'),
					onu.onu_id >= 0 ? E('button', {
						'type': 'button',
						'class': 'btn zfttr-btn zfttr-btn-danger',
						'click': function() {
							api.confirmModal(
								'重新注册从光猫（重测距）',
								'确认对从光猫 [' + (onu.display_name || onu.alias || onu.sn) + '] 重新注册并测距？从光猫不会重启，该房间网络将短暂中断。',
								'重新注册',
								function() {
									self.busy = true;
									return api.oltAction({ cmd: 'reboot_onu', onu_id: onu.onu_id }).then(function(res) {
										self.busy = false;
										self.refresh(container);
										return res;
									}).catch(function(err) {
										self.busy = false;
										throw err;
									});
								},
								function() {
									self.openOnuModal(onu, container);
								}
							);
						}
					}, '重新注册（重测距）') : '',
					E('button', {
						'type': 'button',
						'class': 'btn zfttr-btn zfttr-btn-primary',
						'click': function() {
							errEl.style.display = 'none';
							self.busy = true;
							api.saveOnu({
								sn: onu.sn,
								alias: aliasInput.value,
								whitelisted: wlCheck.checked
							}).then(function(res) {
								self.busy = false;
								if (res && res.ok === false) {
									errEl.textContent = res.error || '保存失败';
									errEl.style.display = '';
									return;
								}
								ui.hideModal();
								self.refresh(container);
							}).catch(function(err) {
								self.busy = false;
								errEl.textContent = (err && err.message) ? err.message : '保存失败';
								errEl.style.display = '';
							});
						}
					}, '保存设置')
				])
			])
		], 'cbi-modal');
	},

	renderBody: function(data, container) {
		var self = this;
		if (!data || !data.supported) {
			return E('div', { 'class': 'zfttr-card' }, [
				E('h3', { 'class': 'zfttr-title' }, '当前机型未检测到 FTTR 下行伴随光模块'),
				E('p', { 'class': 'zfttr-sub' }, '本功能需要搭载 ZX279132 FPGA OLT（如 G7615 V1、G7615A、HX5-FM1Pro、G100）或 ZX279201 伴随 mini-OLT（如 G7615AV5、G7615V2、G100P-17N3）与 UX3326/UX3326S 下行 BOSA 的 FTTR 主网关硬件。')
			]);
		}

		var cfg = data.config || {};
		var fttrEnabled = cfg.enabled === true;
		var olt = data.olt || {};
		var isFpga132 = olt.is_fpga132 === true;
		var fpgaReady = !isFpga132 || olt.fpga_state === 'ready';
		var fpgaSt = isFpga132 ? api.fpgaStateInfo(olt) : null;
		var up = data.upstream_pon || {};
		var dp = data.datapath || {};
		var upPath = api.upstreamPath(data);
		var onus = data.onus || [];

		var rows = onus.map(function(o) {
			var tone = o.blocked ? 'err' : (o.online ? 'ok' : 'muted');
			var webUrl = api.onuWebUrl(o);
			return E('tr', {}, [
				E('td', {}, o.onu_id >= 0 ? ('#' + o.onu_id) : '-'),
				E('td', {}, E('strong', {}, [ o.display_name || o.alias || o.sn ])),
				E('td', { 'style': 'font-family:var(--zfttr-mono);' }, [ o.sn || '' ]),
				E('td', {}, [ o.model || '-' ]),
				E('td', {}, api.pill(tone, (!o.blocked && o.state === 'OFFLINE') ? api.offlineText(o.offline_reason) : o.state)),
				E('td', {}, o.online ? (o.distance_m.toFixed(1) + ' m') : '-'),
				E('td', {}, [ E('span', {}, api.fmtDbm(o.onu_rx_dbm)), api.opticalFixMark(o) ]),
				E('td', {}, api.fmtDbm(o.olt_rx_dbm)),
				E('td', {}, [
					E('button', {
						'type': 'button',
						'class': 'zfttr-btn',
						'click': function() {
							self.selectedSn = o.sn;
							self.openOnuModal(o, container);
						}
					}, '详情/编辑'),
					(o.online && webUrl) ? E('a', {
						'class': 'zfttr-btn',
						'style': 'margin-left:6px;',
						'href': webUrl,
						'target': '_blank',
						'rel': 'noopener noreferrer',
						'title': webUrl
					}, [ '管理页面' ]) : ''
				])
			]);
		});

		var standbyDesc = isFpga132 ?
			'ZX279132 下行 FPGA GPON OLT 与下行 BOSA 激光器处于低功耗待机态，fttr0 处于无载波隔离态，完全不影响外部 2.5G 网口 (lan1) / 10G SFP+ 光口 (eth0) 正常工作。如需启用，请先导入外部 FPGA 比特流并前往「配置与准入」勾选“启用 FTTR 下行光口”。' :
			'ZX279201 下行 GPON OLT SerDes 与下行 BOSA 激光器已关断，fttr0 处于无载波隔离态，完全不影响 2.5G 网口 (lan1) 正常工作。如需启用，请前往「配置与准入」勾选“启用 FTTR 下行光口”并保存。';

		var fpgaTooltip = isFpga132 ? (
			'芯片: ZX279132-FPGA' +
			(olt.fpga_vendor ? (' | 厂商: ' + olt.fpga_vendor) : '') +
			(olt.fpga_version ? (' | 版本: ' + olt.fpga_version) : '') +
			(olt.fpga_uid ? (' | UID: ' + olt.fpga_uid) : '')
		) : '';

		return E('div', { 'class': 'zfttr-root' }, [
			(isFpga132 && !fpgaReady) ? E('div', { 'class': 'zfttr-card', 'style': 'border-left:4px solid var(--zfttr-warn);' }, [
				E('div', { 'class': 'zfttr-head', 'style': 'margin-bottom:0;' }, [
					E('div', {}, [
						E('h3', { 'class': 'zfttr-title' }, [ 'ZX279132 FPGA 比特流尚未加载（安全待机中）' ]),
						E('div', { 'class': 'zfttr-sub' }, [ '当前状态：' + (olt.fpga_state || 'missing_bitstream') + '。可将自行备份的 FPGA 比特流打包为 .tar.gz 一键导入（自动探测型号并清理冗余），或导入单个 .bin 热激活下行 GPON OLT。' ])
					]),
					E('div', { 'class': 'zfttr-actions' }, [
						E('button', {
							'type': 'button',
							'class': 'zfttr-btn zfttr-btn-primary',
							'click': function() {
								self.openFpgaModal(data, container);
							}
						}, [ '导入/激活 FPGA 比特流' ])
					])
				])
			]) : '',
			!fttrEnabled ? E('div', { 'class': 'zfttr-card', 'style': 'border-left:4px solid #64748b;' }, [
				E('h3', { 'class': 'zfttr-title' }, 'FTTR 下行光口默认已关闭（低功耗待机）'),
				E('div', { 'class': 'zfttr-sub' }, [ standbyDesc ])
			]) : '',
			E('div', { 'class': 'zfttr-card' }, [
				E('div', { 'class': 'zfttr-head' }, [
					E('div', {}, [
						E('h3', { 'class': 'zfttr-title' }, [
							'上联 ' + (up.mode || 'GPON').toUpperCase() + ' + 下行 ' +
							(isFpga132 ? 'ZX279132 FPGA ' : '') + 'FTTR 全光组网总览'
						]),
						E('div', { 'class': 'zfttr-sub' }, '点击下方拓扑图中的任意从光猫节点可查看 UNI 网口状态并编辑房间名称')
					]),
					E('div', { 'class': 'zfttr-actions' }, [
						isFpga132 ? E('button', {
							'type': 'button',
							'class': 'zfttr-btn',
							'click': function() {
								self.openFpgaModal(data, container);
							}
						}, [ fpgaReady ? 'FPGA 固件管理' : '导入 FPGA 固件' ]) : '',
						E('button', {
							'type': 'button',
							'class': 'zfttr-btn',
							'disabled': (!fttrEnabled || !fpgaReady) ? 'disabled' : null,
							'click': function() {
								if (!fttrEnabled || !fpgaReady)
									return;
								api.oltAction({ cmd: 'rescan', onu_id: -1 }).then(function() { self.refresh(container); });
							}
						}, '立即扫描从光猫'),
						E('button', {
							'type': 'button',
							'class': 'zfttr-btn ' + (olt.laser_on ? 'zfttr-btn-danger' : 'zfttr-btn-primary'),
							'disabled': (!fttrEnabled || !fpgaReady) ? 'disabled' : null,
							'click': function() {
								if (!fttrEnabled || !fpgaReady)
									return;
								var doLaser = function() {
									var cmd = olt.laser_on ? 'laser_off' : 'laser_on';
									self.busy = true;
									return api.oltAction({ cmd: cmd, onu_id: -1 }).then(function(res) {
										self.busy = false;
										self.refresh(container);
										return res;
									}).catch(function(err) {
										self.busy = false;
										throw err;
									});
								};
								if (olt.laser_on) {
									api.confirmModal('关闭下行激光器', '确认关闭下行 1490nm 激光器？所有下挂 FTTR 从光猫将立即断纤下线。', '确认关闭', doLaser);
									return;
								}
								doLaser();
							}
						}, !fttrEnabled ? 'FTTR 服务未启用' : (!fpgaReady ? '等待 FPGA 固件' : (olt.laser_on ? '关闭下行激光器' : '开启下行激光器')))
					])
				]),
				E('div', { 'class': 'zfttr-stats' }, [
					E('div', { 'class': 'zfttr-stat' }, [
						E('div', { 'class': 'zfttr-stat-k' }, '上联 PON 状态' + (up.chip ? (' (' + up.chip + ')') : '')),
						E('div', { 'class': 'zfttr-stat-v' }, (up.mode || 'GPON').toUpperCase() + ' · ' + (up.online ? '在线 (O5)' : '未就绪'))
					]),
					isFpga132 ? E('div', { 'class': 'zfttr-stat', 'title': fpgaTooltip }, [
						E('div', { 'class': 'zfttr-stat-k' }, 'ZX279132 FPGA / XADC 结温'),
						E('div', { 'class': 'zfttr-stat-v' }, [
							api.pill(fpgaSt.tone, fpgaSt.text),
							(olt.fpga_temp_valid && isFinite(Number(olt.fpga_temp_c))) ?
								E('span', { 'style': 'margin-left:6px;font-size:13px;' }, [ Number(olt.fpga_temp_c).toFixed(1) + ' °C' ]) : ''
						])
					]) : '',
					E('div', { 'class': 'zfttr-stat' }, [
						E('div', { 'class': 'zfttr-stat-k' }, '下行 1490nm 激光器'),
						E('div', { 'class': 'zfttr-stat-v' }, olt.laser_on ? ('发光中 (' + api.fmtDbm(olt.tx_dbm) + ')') : '已关断')
					]),
					E('div', { 'class': 'zfttr-stat' }, [
						E('div', { 'class': 'zfttr-stat-k' }, '在线 FTTR 从光猫'),
						E('div', { 'class': 'zfttr-stat-v' }, String(olt.online_count || 0) + ' / ' + String(onus.length) + ' 台')
					]),
					E('div', { 'class': 'zfttr-stat' }, [
						E('div', { 'class': 'zfttr-stat-k' }, 'fttr0 (UNI 56) 累计流量'),
						E('div', { 'class': 'zfttr-stat-v' }, '↓' + api.fmtBytes(dp.tx_bytes) + ' ↑' + api.fmtBytes(dp.rx_bytes))
					]),
					E('div', { 'class': 'zfttr-stat' }, [
						E('div', { 'class': 'zfttr-stat-k' }, '从光猫上行路径'),
						E('div', { 'class': 'zfttr-stat-v' }, api.pill(upPath.tone, upPath.text))
					])
				])
			]),
			self.floorplanCard(data, container),
			E('div', { 'class': 'zfttr-card' }, [
				E('div', { 'class': 'zfttr-head' }, [
					E('h3', { 'class': 'zfttr-title' }, '端到端光纤分光节点拓扑图（' + (up.mode || 'GPON').toUpperCase() + ' 上行 + FTTR 下行）'),
					dp.in_br_lan ? api.pill('ok', 'fttr0 已桥接 br-lan · 0-CPU NNP + NPU ZCAM SDT 13 (0x0d) 硬件加速') : api.pill('warn', 'fttr0 未加入 br-lan')
				]),
				E('div', { 'class': 'zfttr-topo-wrap' }, [
					api.renderTopologySvg(data, self.selectedSn, function(onu) {
						self.selectedSn = onu.sn;
						self.openOnuModal(onu, container);
					})
				])
			]),
			E('div', { 'class': 'zfttr-card' }, [
				E('div', { 'class': 'zfttr-head' }, [ E('h3', { 'class': 'zfttr-title' }, '下挂 FTTR 从光猫列表') ]),
				E('div', { 'class': 'zfttr-table-wrap' }, [
					E('table', { 'class': 'zfttr-table' }, [
						E('thead', {}, E('tr', {}, [
							E('th', {}, 'ID'), E('th', {}, '房间别名'), E('th', {}, '序列号 (SN)'),
							E('th', {}, '设备型号'), E('th', {}, 'PLOAM/OMCI 状态'), E('th', {}, '光纤测距'),
							E('th', {}, '从光猫收光'), E('th', {}, 'OLT 突发收光'), E('th', {}, '操作')
						])),
						E('tbody', {}, rows.length ? rows : [
							E('tr', {}, E('td', { 'colspan': 9, 'style': 'text-align:center;color:var(--zfttr-muted);padding:18px;' }, '暂未发现下挂 FTTR 从光猫'))
						])
					])
				])
			])
		]);
	},

	refresh: function(container) {
		if (this.busy || this._fpDragging)
			return Promise.resolve();
		var seq = ++this.refreshSeq;
		var self = this;
		return api.getDashboard().then(function(data) {
			if (seq !== self.refreshSeq || self.busy)
				return;
			dom.content(container, self.renderBody(data, container));
		});
	},

	render: function(data) {
		var container = E('div');
		var self = this;
		dom.content(container, self.renderBody(data, container));
		poll.add(function() { return self.refresh(container); }, 5);
		return container;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});

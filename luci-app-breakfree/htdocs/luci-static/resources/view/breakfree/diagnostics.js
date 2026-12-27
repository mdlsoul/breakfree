'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require poll';
'require dom';
'require breakfree.common as bf';

const callLeakCheck = rpc.declare({
	object: 'luci.breakfree',
	method: 'leak_check',
	reject: true
});

const callLogs = rpc.declare({
	object: 'luci.breakfree',
	method: 'logs',
	params: [ 'category' ],
	reject: true
});

const callBundle = rpc.declare({
	object: 'luci.breakfree',
	method: 'bundle',
	reject: true
});

const callTestSyslog = rpc.declare({
	object: 'luci.breakfree',
	method: 'test_syslog',
	reject: true
});

function getCheckLabels() {
	return {
		dnscrypt_running: _('Encrypted DNS service'),
		dnscrypt_attached: _('DNS IP leak protection integration'),
		fw4_guard: _('Firewall protection'),
		dns_intercept: _('LAN DNS interception'),
		strict_gate: _('IP leak protection policy'),
		zapret_node_exclude: _('Zapret2 proxy exclusions'),
		dns_hijack_orphaned: _('LAN DNS redirect health')
	};
}

function getCheckHints() {
	return {
		dnscrypt_running: _('Start dnscrypt-proxy2 or check its logs.'),
		dnscrypt_attached: _('Reload breakfree so it attaches to dnscrypt-proxy.toml.'),
		fw4_guard: _('Reload breakfree to restore firewall guard rules.'),
		dns_intercept: _('Enable "Force LAN DNS through router" in Settings if needed.'),
		strict_gate: _('Verify IP leak protection mode in Settings.'),
		zapret_node_exclude: _('Reload breakfree so proxy server IPs are excluded from Zapret2.'),
		dns_hijack_orphaned: _('Reload or restart breakfree so stale LAN DNS redirects are cleared.')
	};
}

return view.extend({
	load: function() {
		bf.loadCss();
		return Promise.all([
			uci.load('breakfree'),
			bf.callStatus({ skipNodes: true }).catch(() => ({}))
		]);
	},

	render: function([ _uci, stData ]) {
		const live = stData?.live || {};
		const root = E('div', { 'class': 'bf' });
		const pendingFb = bf.feedback('');
		let socketInstalled = Boolean(live.logging?.socket_module);
		let socketInstalling = false;
		let renderSockWidget = null;
		const pendingBar = bf.createPendingBar(uci, {
			status: stData,
			feedbackEl: pendingFb,
			onApplied: (st) => {
				if (st?.live?.logging) {
					live.logging = st.live.logging;
					socketInstalled = Boolean(live.logging.socket_module);
					updateCountdown();
					if (renderSockWidget) renderSockWidget();
				}
			}
		});

		// --- 1. Router checks + optional direct WAN baseline ---
		const checksBody = E('div');
		const directSlot = E('div');
		let detailsOpen = false;
		let lastChecks = null;
		let directCache = null;

		const renderChecks = () => {
			if (!lastChecks || !Array.isArray(lastChecks.checks)) {
				dom.content(checksBody, [
					E('div', { 'class': 'bf-meta' }, [ bf.text(_('Click "Run checks" to verify DNS, firewall, and IP leak protection state.')) ])
				]);
				return;
			}
			const list = lastChecks.checks;
			const failed = list.filter((c) => !c.ok);
			const showTable = detailsOpen || failed.length > 0;

			const summaryRow = E('div', { 'class': 'bf-row bf-between', 'style': 'margin-bottom:8px;' }, [
				failed.length === 0
					? bf.dot(_('%d checks passed').format(list.length), 'ok')
					: bf.dot(_('%d of %d checks need attention').format(failed.length, list.length), 'bad'),
				failed.length === 0 ? E('button', {
					'type': 'button',
					'class': 'bf-link-btn',
					'click': () => { detailsOpen = !detailsOpen; renderChecks(); }
				}, [ bf.text(detailsOpen ? _('Hide details') : _('Show details')) ]) : null
			].filter(Boolean));

			const nodes = [ summaryRow ];
			if (showTable) {
				const checkLabels = getCheckLabels();
				const checkHints = getCheckHints();
				nodes.push(bf.table(
					[ _('Check'), _('Status'), _('Detail') ],
					list.map((c) => [
						bf.text(checkLabels[c.id] || c.id),
						bf.dot(c.ok ? _('Pass') : _('Fail'), c.ok ? 'ok' : 'bad'),
						E('div', {}, [
							E('div', {}, [ bf.text(c.detail || '') ]),
							(!c.ok && checkHints[c.id])
								? E('div', { 'class': 'bf-meta' }, [ bf.text(checkHints[c.id]) ])
								: null
						].filter(Boolean))
					]),
					_('No check results.')
				));
			}
			nodes.push(E('p', { 'class': 'bf-meta', 'style': 'margin:8px 0 0;' }, [
				bf.text(_('Checks verify the router configuration. Test from a LAN device to confirm browser or app DNS behavior.'))
			]));
			dom.content(checksBody, nodes);
		};

		const runChecksBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button-action',
			'click': () => runChecks()
		}, [ bf.text(_('Run checks')) ]);

		const runChecks = () => {
			runChecksBtn.disabled = true;
			callLeakCheck().then((res) => {
				lastChecks = res;
				renderChecks();
			}).catch((e) => {
				dom.content(checksBody, [
					E('div', { 'class': 'bf-notice', 'data-tone': 'bad' }, [ bf.text(e.message || String(e)) ])
				]);
			}).finally(() => { runChecksBtn.disabled = false; });
		};

		const runDirectRegion = () => {
			directBtn.disabled = true;
			dom.content(directSlot, [ bf.renderRegionPanel(null) ]);
			bf.callProbe('direct', true).then((res) => {
				directCache = { res, checkedAt: Date.now() };
				dom.content(directSlot, [
					bf.renderRegionPanel(res, {
						checkedAt: directCache.checkedAt,
						onRetry: runDirectRegion,
						onClose: () => dom.content(directSlot, [])
					})
				]);
			}).catch((e) => {
				dom.content(directSlot, [
					bf.renderRegionPanel({ ok: false, error: e.message || String(e) }, {
						checkedAt: Date.now(),
						onRetry: runDirectRegion,
						onClose: () => dom.content(directSlot, [])
					})
				]);
			}).finally(() => { directBtn.disabled = false; });
		};

		const directBtn = E('button', {
			'type': 'button',
			'class': 'btn',
			'click': runDirectRegion
		}, [ bf.text(_('Check direct WAN region')) ]);

		dom.content(checksBody, [ E('div', { 'class': 'bf-meta' }, [ bf.text(_('Loading...')) ]) ]);
		runChecks();

		root.appendChild(E('div', { 'class': 'bf-page-head' }, [
			E('h2', {}, [ bf.text(_('Diagnostics')) ]),
			E('div', { 'class': 'bf-row' }, [ runChecksBtn, directBtn ])
		]));
		root.appendChild(pendingBar.el);
		root.appendChild(pendingFb);
		root.appendChild(checksBody);
		root.appendChild(directSlot);

		// --- 1b. Geodata lookup (Geoview) ---
		root.appendChild(bf.section(_('Geodata lookup'), [
			E('p', { 'class': 'bf-help', 'style': 'margin:0 0 10px;' }, [
				bf.text(_('Inspect geosite.dat and geoip.dat lists or check which categories match a domain or IP.'))
			]),
			bf.renderGeoviewLookup()
		]));

		// --- 2. Live logs (primary troubleshooting tool) ---
		let paused = false;
		let allLines = [];
		const catSel = E('select', { 'aria-label': _('Log source') }, [
			E('option', { 'value': 'all' }, [ bf.text(_('All breakfree')) ]),
			E('option', { 'value': 'core' }, [ bf.text(_('Proxy core')) ]),
			E('option', { 'value': 'blocked' }, [ bf.text(_('Blocked DNS')) ]),
			E('option', { 'value': 'zapret' }, [ bf.text(_('Zapret2')) ])
		]);
		const filterInp = E('input', {
			'type': 'text',
			'class': 'bf-grow',
			'placeholder': _('Filter logs...'),
			'aria-label': _('Filter logs')
		});
		const pauseBtn = E('button', {
			'type': 'button',
			'class': 'btn',
			'click': () => {
				paused = !paused;
				pauseBtn.textContent = paused ? _('Resume') : _('Pause');
			}
		}, [ bf.text(_('Pause')) ]);
		const copyFeedback = E('span', { 'class': 'bf-meta' });
		const copyBtn = E('button', {
			'type': 'button',
			'class': 'btn',
			'click': () => {
				const txt = logPre.textContent || '';
				bf.copyText(txt).then((ok) => {
					copyFeedback.textContent = ok ? _('Copied') : _('Copy unavailable');
					setTimeout(() => { copyFeedback.textContent = ''; }, 2500);
				});
			}
		}, [ bf.text(_('Copy')) ]);

		const logPre = E('div', { 'class': 'bf-log' });

		const renderLogLines = () => {
			const atBottom = (logPre.scrollHeight - logPre.scrollTop - logPre.clientHeight) < 32;
			const prevTop = logPre.scrollTop;
			const q = filterInp.value.trim().toLowerCase();
			const filtered = q ? allLines.filter((l) => l.toLowerCase().includes(q)) : allLines;
			if (filtered.length) {
				logPre.textContent = filtered.join('\n');
			}
			else if (!q && catSel.value === 'core' && (uci.get('breakfree', 'main', 'log_level') || 'none') === 'none') {
				logPre.textContent = _('Proxy core logging is turned off (Quiet). Switch Log level below to Warning, Info, or Debug to capture core logs.');
			}
			else {
				logPre.textContent = _('No matching log entries.');
			}
			if (atBottom) logPre.scrollTop = logPre.scrollHeight;
			else logPre.scrollTop = prevTop;
		};

		let logRequest = null;
		const refreshLogs = () => {
			const category = catSel.value;
			// The poll must not queue a second request behind a slow one
			if (paused || logRequest === category) return;
			logRequest = category;
			return callLogs(category).then((res) => {
				if (catSel.value !== category) return;
				allLines = res?.lines || [];
				renderLogLines();
			}).catch(() => {}).finally(() => {
				if (logRequest === category) logRequest = null;
			});
		};

		catSel.addEventListener('change', refreshLogs);
		filterInp.addEventListener('input', renderLogLines);
		logPre.textContent = _('Loading...');
		refreshLogs();

		bf.pollVisible(poll, root, refreshLogs, 5);

		root.appendChild(bf.section(null, [
			E('div', { 'class': 'bf-sec-head' }, [
				E('h3', { 'class': 'bf-sec-title' }, [ bf.text(_('Live logs')) ]),
				copyFeedback
			]),
			E('div', { 'class': 'bf-row', 'style': 'margin-bottom:10px;' }, [
				catSel, filterInp, pauseBtn, copyBtn
			]),
			logPre
		]));

		// --- 3. Collapsible Logging & Remote Syslog settings ---
		const debugCountdownEl = E('span', { 'class': 'bf-meta' });
		const updateCountdown = () => {
			const until = live.logging?.debug_until;
			if (until && until > Math.floor(Date.now() / 1000)) {
				const mins = Math.max(1, Math.ceil((until - Math.floor(Date.now() / 1000)) / 60));
				debugCountdownEl.textContent = _('Elevated logging auto-reverts in ~%d min.').format(mins);
			}
			else {
				debugCountdownEl.textContent = '';
			}
		};
		updateCountdown();

		const m = new form.Map('breakfree');
		const s = m.section(form.NamedSection, 'main', 'globals');
		s.anonymous = true;

		let o = s.option(form.ListValue, 'log_level', _('Log level'));
		o.value('none', _('Quiet (recommended)'));
		o.value('warning', _('Warning'));
		o.value('info', _('Info (auto-revert)'));
		o.value('debug', _('Debug (auto-revert)'));
		o.description = _('Keep Quiet in daily use. Info and Debug automatically revert so flash and RAM stay safe.');
		o.default = 'none';
		o.rmempty = false;

		o = s.option(form.Value, 'log_max_kb', _('On-device log cap (KB)'));
		o.description = _('Maximum size of the in-RAM breakfree log buffer before rotation.');
		o.datatype = 'range(32,1024)';
		o.default = '256';
		o.rmempty = false;

		o = s.option(form.Value, 'log_debug_ttl_min', _('Auto-revert elevated logs after (minutes)'));
		o.description = _('Minutes before Info or Debug logging automatically returns to Quiet.');
		o.datatype = 'range(1,120)';
		o.default = '15';
		o.rmempty = false;

		o = s.option(form.Flag, 'log_blocked_dns', _('Log blocked DNS queries'));
		o.description = _('Records blocked domain names in the router log.');
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.Flag, 'remote_syslog_enabled', _('Forward logs to remote syslog'));
		o.description = _('Sends breakfree logs to an external syslog receiver over UDP or TCP. Requires the ucode-mod-socket package (OpenWrt 24.10 or newer).');
		o.default = '0';
		o.rmempty = false;

		const sockOpt = s.option(form.DummyValue, '_syslog_socket', _('Socket module'));
		sockOpt.rawhtml = true;
		sockOpt.depends('remote_syslog_enabled', '1');
		sockOpt.cfgvalue = () => '';
		sockOpt.renderWidget = () => {
			const box = E('div', { 'class': 'bf-stack', 'style': 'gap:6px;' });
			const statusRow = E('div', { 'class': 'bf-row', 'style': 'gap:8px;align-items:center;flex-wrap:wrap;' });
			const helpRow = E('div', { 'class': 'bf-help' });
			const fb = bf.feedback('');

			const PHASE_LABELS = {
				checking: _('Checking package state...'),
				refreshing: _('Refreshing package index...'),
				installing: _('Installing ucode-mod-socket...'),
				verifying: _('Verifying installation...')
			};

			renderSockWidget = () => {
				if (socketInstalled) {
					dom.content(statusRow, [ bf.dot(_('Installed (ucode-mod-socket)'), 'ok') ]);
					helpRow.hidden = true;
					helpRow.textContent = '';
					return;
				}
				const installBtn = E('button', {
					'type': 'button',
					'class': 'btn bf-btn-sm cbi-button-action',
					'disabled': socketInstalling ? 'disabled' : null,
					'click': () => {
						if (socketInstalling) return;
						socketInstalling = true;
						fb.textContent = PHASE_LABELS.checking;
						renderSockWidget();
						bf.runBgJob('install_socket_module', {}, {
							timeoutMs: 180000,
							onPhase: (ph) => { fb.textContent = PHASE_LABELS[ph] || ph; }
						}).then((res) => {
							socketInstalling = false;
							if (res && res.ok) {
								socketInstalled = true;
								fb.textContent = res.reload_error
									? _('ucode-mod-socket installed, but reloading breakfree failed. Apply logging settings to retry.')
									: _('ucode-mod-socket installed. Apply logging settings to start forwarding.');
							}
							else {
								fb.textContent = res?.error || _('Failed to install ucode-mod-socket.');
							}
							renderSockWidget();
						}).catch((e) => {
							socketInstalling = false;
							fb.textContent = e?.message || String(e);
							renderSockWidget();
						});
					}
				}, [ bf.text(socketInstalling ? _('Installing...') : _('Install ucode-mod-socket')) ]);

				dom.content(statusRow, [
					bf.dot(_('Not installed (ucode-mod-socket)'), 'warn'),
					installBtn
				]);
				helpRow.hidden = false;
				helpRow.textContent = _('Required for remote syslog forwarding. Installed from the official OpenWrt repository (OpenWrt 24.10 or newer).');
			};

			renderSockWidget();
			box.appendChild(statusRow);
			box.appendChild(helpRow);
			box.appendChild(fb);
			return box;
		};

		o = s.option(form.Value, 'remote_syslog_host', _('Syslog server host'));
		o.placeholder = '192.168.1.50';
		o.retain = true;
		o.depends('remote_syslog_enabled', '1');

		o = s.option(form.Value, 'remote_syslog_port', _('Syslog port'));
		o.datatype = 'port';
		o.default = '514';
		o.rmempty = false;
		o.retain = true;
		o.depends('remote_syslog_enabled', '1');

		o = s.option(form.ListValue, 'remote_syslog_proto', _('Transport'));
		o.value('udp', 'UDP');
		o.value('tcp', 'TCP');
		o.default = 'udp';
		o.rmempty = false;
		o.retain = true;
		o.depends('remote_syslog_enabled', '1');

		o = s.option(form.Value, 'remote_syslog_tag', _('Syslog tag'));
		o.default = 'breakfree';
		o.rmempty = false;
		o.retain = true;
		o.depends('remote_syslog_enabled', '1');

		const syslogFb = bf.feedback('');
		const testSyslogBtn = E('button', {
			'type': 'button',
			'class': 'btn bf-btn-sm',
			'click': () => {
				testSyslogBtn.disabled = true;
				syslogFb.textContent = _('Sending test message...');
				callTestSyslog().then((res) => {
					syslogFb.textContent = res.remote_sent
						? _('Sent test syslog message to local and remote server.')
						: ({
							no_module: _('Logged locally only. Remote syslog needs the ucode-mod-socket package (OpenWrt 24.10 or newer).'),
							unreachable: _('Logged locally only. The remote syslog server did not accept the message.')
						}[res.remote_error] || _('Logged locally only. Remote forwarding is off in the saved settings.'));
				}).catch((e) => {
					syslogFb.textContent = e.message || String(e);
				}).finally(() => { testSyslogBtn.disabled = false; });
			}
		}, [ bf.text(_('Send test syslog')) ]);

		// --- 4. Collapsible Firewall counters ---
		const c = live.counters || {};
		const fmtCounterVal = (raw) => {
			const n = Number(raw || 0);
			const title = bf.countTitle(n);
			return title
				? E('span', { 'title': title }, [ bf.text(bf.fmtCount(n)) ])
				: bf.fmtCount(n);
		};
		const counterRows = [
			[ _('Captured TProxy traffic'), (c.ok && c.tproxy_bytes != null) ? _('%s (TCP %s, UDP %s)').format(bf.fmtBytes(c.tproxy_bytes), bf.fmtBytes(c.tproxy_tcp_bytes || 0), bf.fmtBytes(c.tproxy_udp_bytes || 0)) : '-' ],
			[ _('Stale FakeDNS packets blocked'), fmtCounterVal(c.fakedns_blocked_packets) ],
			[ _('LAN DNS queries redirected'), fmtCounterVal(c.dns_intercept_packets) ],
			[ _('Strict IP leak protection drops'), fmtCounterVal(c.strict_dropped_packets) ],
			[ _('Device ACL blocks'), fmtCounterVal(c.acl_blocked_packets) ]
		];
		if (live.zapret?.enabled || live.zapret?.running || (c.zapret_packets || 0) > 0) {
			const zTot = Number(c.zapret_packets || 0);
			const zTcp = Number(c.zapret_tcp_packets || 0);
			const zUdp = Number(c.zapret_udp_packets || 0);
			const zText = _('%s (TCP %s, UDP %s)').format(bf.fmtCount(zTot), bf.fmtCount(zTcp), bf.fmtCount(zUdp));
			const zTitle = (bf.countTitle(zTot) || bf.countTitle(zTcp) || bf.countTitle(zUdp))
				? _('%s (TCP %s, UDP %s)').format(bf.fmtExactCount(zTot), bf.fmtExactCount(zTcp), bf.fmtExactCount(zUdp))
				: '';
			counterRows.push([
				_('Zapret2 (nfqws2) packets'),
				zTitle ? E('span', { 'title': zTitle }, [ bf.text(zText) ]) : zText
			]);
		}
		const countersSec = bf.section(_('Firewall counters'), [ bf.kv(counterRows) ]);

		// --- 5. Installed components ---
		const cores = live.cores || {};
		const compsSec = bf.section(_('Installed components'), [
			bf.kv([
				[ 'dnscrypt-proxy2', live.dnscrypt?.running ? _('Running (%s)').format(live.dnscrypt.listen || '127.0.0.1:5353') : _('Not running') ],
				[ 'xray-core', cores.xray?.installed ? cores.xray.version : _('Not installed') ],
				[ 'sing-box', cores['sing-box']?.installed
					? (cores['sing-box'].version + (cores['sing-box'].naive_outbound ? ' ' + _('(NaiveProxy supported)') : ''))
					: _('Not installed') ],
				[ 'Zapret2 (nfqws2)', live.zapret?.installed ? (live.zapret.running ? _('Running') : _('Stopped')) : _('Not installed') ]
			])
		]);

		// --- 6. Support archive ---
		const bundleFb = bf.feedback('');
		const bundleResult = E('div', { 'style': 'margin-top:8px;' });
		const bundleBtn = E('button', {
			'type': 'button',
			'class': 'btn',
			'click': () => {
				bundleBtn.disabled = true;
				bundleFb.textContent = _('Creating redacted support archive on router...');
				callBundle().then((res) => {
					if (!res.ok) {
						bundleFb.textContent = res.error || _('Archive creation failed.');
						return;
					}
					bundleFb.textContent = _('Archive created (%s, %d secret values redacted).').format(
						bf.fmtBytes(res.size), res.redacted_secrets || 0
					);
					const copyPathBtn = E('button', {
						'type': 'button',
						'class': 'btn bf-btn-sm',
						'click': () => bf.copyText(res.path).then((ok) => {
							copyPathBtn.textContent = ok ? _('Copied') : _('Copy path');
						})
					}, [ bf.text(_('Copy path')) ]);
					dom.content(bundleResult, [
						E('div', { 'class': 'bf-row' }, [
							E('span', { 'class': 'bf-mono' }, [ bf.text(res.path) ]),
							copyPathBtn
						]),
						E('div', { 'class': 'bf-meta', 'style': 'margin-top:4px;' }, [
							bf.text(_('Download via SCP: scp root@<router-ip>:%s .').format(res.path))
						])
					]);
				}).catch((e) => {
					bundleFb.textContent = e.message || String(e);
				}).finally(() => { bundleBtn.disabled = false; });
			}
		}, [ bf.text(_('Create archive on router')) ]);

		const archiveSec = bf.section(_('Create support archive'), [
			E('p', { 'class': 'bf-description' }, [
				bf.text(_('Packages redacted configuration, active firewall rules, status, and recent logs into a .tar.gz file on the router. Passwords, UUIDs, private keys, and subscription URLs are stripped before saving.'))
			]),
			E('div', { 'class': 'bf-row' }, [ bundleBtn ]),
			bundleFb,
			bundleResult
		]);

		const saveLogBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button-action',
			'click': () => {
				saveLogBtn.disabled = true;
				syslogFb.textContent = _('Saving logging settings...');
				m.save().then(() => bf.commitUci(uci, { reload: true, fetchStatus: true }))
					.then((st) => {
						const res = bf.describeApplyResult(st);
						syslogFb.textContent = res.message;
						if (st?.live?.logging) {
							live.logging = st.live.logging;
							socketInstalled = Boolean(live.logging.socket_module);
							updateCountdown();
							if (renderSockWidget) renderSockWidget();
						}
						return pendingBar.refresh();
					})
					.catch((e) => {
						syslogFb.textContent = e.message || String(e);
					})
					.finally(() => { saveLogBtn.disabled = false; });
			}
		}, [ bf.text(_('Apply logging settings')) ]);

		return m.render().then((formNode) => {
			root.appendChild(bf.section(_('Logging settings'), [
				E('div', { 'class': 'bf-form' }, [
					debugCountdownEl,
					formNode,
					E('div', { 'class': 'bf-row', 'style': 'margin-top:10px;' }, [ saveLogBtn, testSyslogBtn ]),
					syslogFb
				])
			]));
			root.appendChild(countersSec);
			root.appendChild(compsSec);
			root.appendChild(archiveSec);
			return root;
		});
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});

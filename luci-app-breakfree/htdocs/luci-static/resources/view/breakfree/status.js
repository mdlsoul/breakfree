'use strict';
'require view';
'require rpc';
'require poll';
'require dom';
'require uci';
'require ui';
'require breakfree.common as bf';

const callTestDomain = rpc.declare({
	object: 'luci.breakfree',
	method: 'test_domain',
	params: [ 'domain' ],
	reject: true
});

function closeMenus(except) {
	for (const m of document.querySelectorAll('.bf .bf-menu[open]')) {
		if (m !== except) m.removeAttribute('open');
	}
}

return view.extend({
	load: function() {
		bf.loadCss();
		return Promise.all([
			bf.callStatus(),
			uci.load('breakfree').catch(() => null)
		]);
	},

	render: function([ initialData ]) {
		let curData = initialData;
		// The package manager is slow, so the page does not wait for it
		const updateLink = E('a', {
			'href': bf.link('settings', 'updates'),
			'class': 'bf-link',
			'style': 'margin-right:4px;',
			'hidden': 'hidden'
		}, [ bf.text(_('Update available')) ]);
		bf.callPackagesStatus().then((pkg) => {
			updateLink.hidden = !(pkg?.ok && pkg.any_update);
		}).catch(() => {});
		const regionCache = {};

		// --- 1. Connection status card (2-column x 4-row grid, no bottom spoiler) ---
		const summaryBox = E('section', { 'class': 'bf-summary', 'data-tone': 'neutral' });
		const setupBannerSlot = E('div');
		const subEl = E('p', { 'class': 'bf-summary-sub' });
		const actionsSlot = E('div', { 'class': 'bf-row' });
		const alertsSlot = E('div', { 'class': 'bf-stack', 'style': 'margin-bottom:12px;' });
		const summaryFeedback = bf.feedback('');
		const pendingBar = bf.createPendingBar(uci, {
			status: initialData,
			feedbackEl: summaryFeedback,
			onApplied: (st) => {
				if (st) {
					updateInPlace(st);
					renderNodesInUse();
				}
			},
			onReverted: () => {
				renderNodesInUse();
			}
		});

		const proxyStatusEl = E('span');
		const ksStatusEl = E('span');
		const profValEl = E('span');
		const profSelect = E('select', { 'aria-label': _('Active profile'), 'style': 'display:none;' });
		const profChangeBtn = E('button', {
			'type': 'button',
			'class': 'bf-link-btn',
			'click': () => {
				const showing = profSelect.style.display !== 'none';
				profSelect.style.display = showing ? 'none' : '';
				profValEl.style.display = showing ? '' : 'none';
				profChangeBtn.textContent = showing ? _('Change') : _('Cancel');
				if (!showing) profSelect.focus();
			}
		}, [ bf.text(_('Change')) ]);

		profSelect.addEventListener('change', () => {
			const pid = profSelect.value;
			if (!pid || pid === curData?.live?.active_profile) return;
			profSelect.disabled = true;
			summaryFeedback.textContent = _('Switching profile...');
			bf.callSwitchProfile(pid)
				.then((r) => {
					if (r?.error) throw new Error(r.error);
					return bf.waitActionDone(8000);
				})
				.then(() => {
					uci.unload('breakfree');
					return Promise.all([ bf.callStatus(), uci.load('breakfree').catch(() => null) ]);
				})
				.then(([ fresh ]) => {
					const res = bf.describeApplyResult(fresh);
					summaryFeedback.textContent = res.ok ? _('Profile updated.') : res.message;
					profSelect.style.display = 'none';
					profValEl.style.display = '';
					profChangeBtn.textContent = _('Change');
					if (fresh) {
						updateInPlace(fresh);
						renderNodesInUse();
					}
				})
				.catch((e) => {
					summaryFeedback.textContent = e.message || String(e);
				})
				.finally(() => {
					profSelect.disabled = false;
				});
		});

		const defRouteEl = E('span');
		const dnsStatusEl = E('span');
		const dpiStatusEl = E('span');
		const srvStatusEl = E('span');
		const coreStatusEl = E('span');

		summaryBox.appendChild(E('div', { 'class': 'bf-summary-head' }, [
			E('div', {}, [
				E('h2', { 'class': 'bf-summary-title' }, [ bf.text(_('Connection status')) ]),
				subEl
			]),
			E('div', { 'class': 'bf-row' }, [
				updateLink,
				actionsSlot
			])
		]));
		summaryBox.appendChild(alertsSlot);
		summaryBox.appendChild(E('div', { 'class': 'bf-status-grid' }, [
			bf.kv([
				[ _('Proxy'), proxyStatusEl ],
				[ _('IP leak protection'), ksStatusEl ],
				[ _('Active profile'), E('span', { 'class': 'bf-row' }, [ profValEl, profSelect, profChangeBtn ]) ],
				[ _('Default route'), defRouteEl ]
			]),
			bf.kv([
				[ _('Router DNS'), dnsStatusEl ],
				[ _('Zapret2'), dpiStatusEl ],
				[ _('Inbound servers'), srvStatusEl ],
				[ _('Proxy core'), coreStatusEl ]
			])
		]));

		// Compact adaptive Overview statistics strip inside Connection status
		const statTrafficEl = E('div', { 'class': 'bf-stat-val' }, [ bf.text('-') ]);
		const statTrafficSubEl = E('div', { 'class': 'bf-stat-sub' });
		const statRateEl = E('div', { 'class': 'bf-stat-val' }, [ bf.text('-') ]);
		const statRateSubEl = E('div', { 'class': 'bf-stat-sub' });
		const statConnEl = E('div', { 'class': 'bf-stat-val' }, [ bf.text('-') ]);
		const statConnSubEl = E('div', { 'class': 'bf-stat-sub' });
		const statDevCountEl = E('span', { 'class': 'bf-stat-count' }, [ bf.text('-') ]);
		const statDevChevEl = E('span', { 'class': 'bf-stat-chevron', 'aria-hidden': 'true', 'hidden': 'hidden' }, [ bf.text(' ›') ]);
		const statDevEl = E('span', { 'class': 'bf-stat-val' }, [ statDevCountEl, statDevChevEl ]);
		const statDevBtn = E('button', {
			'type': 'button',
			'class': 'bf-stat bf-stat-action',
			'aria-haspopup': 'dialog',
			'disabled': 'disabled',
			'click': () => openActiveDevicesModal(statDevBtn)
		}, [
			E('span', { 'class': 'bf-meta' }, [ bf.text(_('Active devices')) ]),
			statDevEl,
			E('span', { 'class': 'bf-stat-sub' }, [ bf.text(_('in the last 5 minutes')) ])
		]);
		const statMemEl = E('div', { 'class': 'bf-stat-val' }, [ bf.text('-') ]);
		const statMemSubEl = E('div', { 'class': 'bf-stat-sub' });
		const statBlockedEl = E('div', { 'class': 'bf-stat-val' }, [ bf.text('-') ]);
		const statBlockedBox = E('div', { 'class': 'bf-stat', 'style': 'display:none;' }, [
			E('div', { 'class': 'bf-meta' }, [ bf.text(_('Packets blocked')) ]),
			statBlockedEl
		]);
		const statUptimeEl = E('div', { 'class': 'bf-stat-val' }, [ bf.text('-') ]);
		summaryBox.appendChild(E('div', { 'class': 'bf-stats' }, [
			E('div', { 'class': 'bf-stat' }, [
				E('div', { 'class': 'bf-meta' }, [ bf.text(_('Captured traffic')) ]),
				statTrafficEl,
				statTrafficSubEl
			]),
			E('div', { 'class': 'bf-stat' }, [ E('div', { 'class': 'bf-meta' }, [ bf.text(_('Current rate')) ]), statRateEl, statRateSubEl ]),
			E('div', { 'class': 'bf-stat' }, [
				E('div', { 'class': 'bf-meta' }, [ bf.text(_('Active connections')) ]),
				statConnEl,
				statConnSubEl
			]),
			statDevBtn,
			E('div', { 'class': 'bf-stat' }, [
				E('div', { 'class': 'bf-meta' }, [ bf.text(_('Memory')) ]),
				statMemEl,
				statMemSubEl
			]),
			statBlockedBox,
			E('div', { 'class': 'bf-stat' }, [ E('div', { 'class': 'bf-meta' }, [ bf.text(_('Core uptime')) ]), statUptimeEl ])
		]));
		summaryBox.appendChild(E('div', { 'class': 'bf-meta bf-stats-note' }, [
			bf.text(_('Captured traffic resets when the core restarts or all firewall rules are cleared. Firewall counters may reset on reload.'))
		]));
		summaryBox.appendChild(summaryFeedback);

		const openActiveDevicesModal = (triggerEl) => {
			if (triggerEl && triggerEl.disabled)
				return;
			let dismissed = false;
			let reqSeq = 0;
			let loading = false;
			let snapshot = null;
			let staleError = null;
			let fatalState = null;
			let visibleCount = 25;
			const expandedAddrs = {};
			const canEdit = L.hasViewPermission() !== false;

			const updatedEl = E('span', { 'class': 'bf-meta', 'role': 'status', 'aria-live': 'polite' });
			const refreshBtn = E('button', {
				'type': 'button',
				'class': 'btn bf-btn-sm',
				'click': () => fetchDevices()
			}, [ bf.text(_('Refresh')) ]);
			const noticeSlot = E('div', { 'class': 'bf-stack', 'style': 'gap:8px;' });
			const bodySlot = E('div');
			const moreSlot = E('div');

			const dismiss = () => {
				dismissed = true;
				ui.hideModal();
				if (triggerEl && triggerEl.isConnected && !triggerEl.disabled)
					triggerEl.focus();
			};

			const closeBtn = E('button', {
				'type': 'button',
				'class': 'btn',
				'click': dismiss
			}, [ bf.text(_('Close')) ]);

			const modalRoot = E('div', { 'class': 'bf bf-modal-form bf-active-devices' }, [
				E('p', { 'class': 'bf-meta', 'style': 'margin:0;' }, [
					bf.text(_('Devices that sent traffic through the proxy core in the last 5 minutes. Devices behind another router appear as one.'))
				]),
				E('div', { 'class': 'bf-row bf-between' }, [ updatedEl, refreshBtn ]),
				noticeSlot,
				bodySlot,
				moreSlot,
				E('div', { 'class': 'right' }, [ closeBtn ])
			]);

			const handleDeviceAction = (action, dev) => {
				const ok = bf.writeDeviceIntent({
					kind: action.kind,
					mac: dev?.mac || '',
					hostname: dev?.hostname || '',
					sid: action.kind === 'edit' ? (action.sid || '') : '',
					target: action.kind === 'edit' ? (action.target || '') : (dev?.mac || '')
				});
				dismissed = true;
				ui.hideModal();
				window.location.href = bf.link('rules', ok ? 'devices/open' : 'devices');
			};

			let targetDlg = null;

			const isModalOpen = () => !dismissed && modalRoot.isConnected && document.body.classList.contains('modal-overlay-active');

			const ensureModalFocus = () => {
				if (targetDlg && document.activeElement !== targetDlg && !targetDlg.contains(document.activeElement))
					targetDlg.focus({ preventScroll: true });
			};

			const renderModalBody = () => {
				if (!isModalOpen())
					return;
				const focusInMore = moreSlot.contains(document.activeElement);
				refreshBtn.setAttribute('aria-disabled', loading ? 'true' : 'false');

				if (!snapshot) {
					updatedEl.textContent = '';
					dom.content(moreSlot, []);
					if (loading) {
						noticeSlot.style.display = 'none';
						dom.content(noticeSlot, []);
						dom.content(bodySlot, [
							E('div', { 'class': 'bf-meta', 'style': 'padding:12px 0;' }, [ bf.text(_('Loading...')) ])
						]);
					}
					else if (fatalState === 'stopped') {
						noticeSlot.style.display = '';
						dom.content(noticeSlot, [
							E('div', { 'class': 'bf-notice', 'data-tone': 'warn' }, [ bf.text(_('Proxy stopped')) ])
						]);
						dom.content(bodySlot, []);
					}
					else {
						noticeSlot.style.display = '';
						dom.content(noticeSlot, [
							E('div', { 'class': 'bf-notice', 'data-tone': 'bad' }, [ bf.text(_('Could not load devices. Try again.')) ])
						]);
						dom.content(bodySlot, []);
					}
					ensureModalFocus();
					return;
				}

				updatedEl.textContent = _('Updated at %s').format(bf.formatSnapshotTime(snapshot.updatedAt));
				const notices = [];
				if (staleError)
					notices.push(E('div', { 'class': 'bf-notice', 'data-tone': 'warn' }, [ bf.text(staleError) ]));
				if (!snapshot.rulesKnown && snapshot.devices.length > 0)
					notices.push(E('div', { 'class': 'bf-notice', 'data-tone': 'warn' }, [ bf.text(_('Device rules unavailable')) ]));
				noticeSlot.style.display = notices.length ? '' : 'none';
				dom.content(noticeSlot, notices);

				if (!snapshot.devices.length) {
					dom.content(bodySlot, [
						E('div', { 'class': 'bf-meta', 'style': 'padding:12px 0;' }, [
							bf.text(_('No active devices in the last 5 minutes.'))
						])
					]);
					dom.content(moreSlot, []);
					ensureModalFocus();
					return;
				}

				const shown = snapshot.devices.slice(0, visibleCount);
				dom.content(bodySlot, [
					E('div', { 'class': 'bf-list' }, shown.map((dev) => bf.renderActiveDeviceRow(dev, {
						rulesKnown: snapshot.rulesKnown,
						canEdit,
						expanded: Boolean(expandedAddrs[dev.mac]),
						onToggleAddrs: () => {
							expandedAddrs[dev.mac] = !expandedAddrs[dev.mac];
							renderModalBody();
						},
						onAction: handleDeviceAction
					})))
				]);

				if (snapshot.devices.length > visibleCount) {
					const showMoreBtn = E('button', {
						'type': 'button',
						'class': 'btn bf-btn-sm',
						'click': () => {
							visibleCount += 25;
							renderModalBody();
						}
					}, [ bf.text(_('Show more')) ]);
					dom.content(moreSlot, [
						E('div', { 'class': 'bf-pagination' }, [ showMoreBtn ])
					]);
					if (focusInMore)
						showMoreBtn.focus({ preventScroll: true });
					else
						ensureModalFocus();
				}
				else {
					dom.content(moreSlot, []);
					if (focusInMore && targetDlg)
						targetDlg.focus({ preventScroll: true });
					else
						ensureModalFocus();
				}
			};

			const fetchDevices = () => {
				if (loading || dismissed)
					return;
				const seq = ++reqSeq;
				loading = true;
				renderModalBody();

				bf.callActiveDevices().then((res) => {
					if (!isModalOpen() || seq !== reqSeq)
						return;
					loading = false;
					if (res && res.ok === true && Array.isArray(res.devices)) {
						snapshot = {
							devices: res.devices,
							rulesKnown: res.rules_known !== false,
							updatedAt: new Date()
						};
						staleError = null;
						fatalState = null;
						visibleCount = 25;
					}
					else if (res && res.error === 'stopped') {
						snapshot = null;
						staleError = null;
						fatalState = 'stopped';
					}
					else if (snapshot) {
						staleError = _('Could not refresh the list. Showing the previous results.');
					}
					else {
						fatalState = 'error';
					}
					renderModalBody();
				}).catch(() => {
					if (!isModalOpen() || seq !== reqSeq)
						return;
					loading = false;
					if (snapshot)
						staleError = _('Could not refresh the list. Showing the previous results.');
					else
						fatalState = 'error';
					renderModalBody();
				});
			};

			const dlg = ui.showModal(_('Active devices'), [ modalRoot ], 'bf-dialog');
			targetDlg = (dlg && typeof dlg.focus === 'function') ? dlg : modalRoot.closest?.('.modal');
			if (targetDlg) {
				if (!targetDlg.hasAttribute('tabindex'))
					targetDlg.setAttribute('tabindex', '-1');
				targetDlg.focus({ preventScroll: true });
			}
			fetchDevices();
		};

		const runAction = (name, label) => {
			closeMenus();
			summaryFeedback.textContent = _('%s...').format(label);
			bf.callAction(name).then((r) => {
				summaryFeedback.textContent = r?.error ? r.error : _('%s requested.').format(label);
			}).catch((e) => {
				summaryFeedback.textContent = e.message || String(e);
			});
		};

		// --- 2. Full-width compact Domain Checker ---
		const domainInput = E('input', {
			'type': 'text',
			'placeholder': window.innerWidth < 800 ? _('Domain or URL') : _('Enter a domain or URL (e.g. example.org)'),
			'aria-label': _('Domain or URL to check')
		});
		const verdictSlot = E('div', { 'aria-live': 'polite' });
		const checkBtn = E('button', { 'type': 'button', 'class': 'btn cbi-button-action' }, [ bf.text(_('Check')) ]);

		const fmtDnsValue = (probe) => {
			if (!probe) return '-';
			const addrs = (probe.addresses || []).join(', ');
			if (probe.fake)
				return addrs ? ('FakeDNS: ' + addrs) : 'FakeDNS';
			if (probe.blocked)
				return _('Blocked (%s)').format(addrs || '0.0.0.0');
			if (addrs)
				return addrs;
			if (probe.status === 'nxdomain') return _('Domain not found');
			if (probe.status === 'nodata') return _('No addresses returned');
			if (probe.status === 'error') return _('DNS query failed');
			return probe.status || '-';
		};

		const runDomainCheck = () => {
			const q = domainInput.value.trim();
			if (!q) return;
			checkBtn.disabled = true;
			dom.content(verdictSlot, [
				E('div', { 'class': 'bf-verdict' }, [
					E('span', { 'class': 'bf-meta' }, [ bf.text(_('Checking route...')) ])
				])
			]);
			callTestDomain(q).then((res) => {
				if (res.error) {
					dom.content(verdictSlot, [
						E('div', { 'class': 'bf-notice', 'data-tone': 'bad', 'style': 'margin-top:8px;' }, [
							bf.text(res.error)
						])
					]);
					return;
				}
				const er = res.effective_route || {};
				const firstRule = (res.matched_rules || [])[0] || null;
				const ks = res.killswitch || {};
				const proxyUp = res.proxy_up !== false;

				const destName = er.node || _('default proxy');
				let pillLabel, pillTone, destSuffix = '';
				if (!proxyUp && (ks.verdict === 'blocked' || ks.verdict === 'strict_blocked')) {
					pillLabel = _('Blocked');
					pillTone = 'bad';
				}
				else if (!proxyUp && er.action === 'proxy') {
					pillLabel = _('Proxy stopped');
					pillTone = 'warn';
				}
				else if (er.conditional) {
					pillLabel = _('Conditional');
					pillTone = 'warn';
					if (er.action === 'proxy') destSuffix = _('Proxy via %s').format(destName);
					else if (er.action === 'zapret') destSuffix = _('Direct (Zapret2)');
					else if (er.action === 'block') destSuffix = _('Blocked');
					else destSuffix = _('Direct');
				}
				else if (er.action === 'proxy') {
					pillLabel = _('Proxy');
					pillTone = 'ok';
					destSuffix = destName;
				}
				else if (er.action === 'zapret') {
					pillLabel = _('Zapret2');
					pillTone = 'neutral';
					destSuffix = _('Direct');
				}
				else if (er.action === 'block') {
					pillLabel = _('Blocked');
					pillTone = 'bad';
				}
				else {
					pillLabel = _('Direct');
					pillTone = 'neutral';
				}

				const verdictHead = E('div', { 'class': 'bf-verdict-main' }, [
					E('span', {}, [ bf.text(res.domain) ]),
					E('span', { 'class': 'bf-verdict-arrow', 'aria-hidden': 'true' }, [ bf.text('→') ]),
					bf.pill(pillLabel, pillTone),
					destSuffix ? E('span', {}, [ bf.text(destSuffix) ]) : null
				].filter(Boolean));

				// Rule row
				const ruleCell = E('div', { 'class': 'bf-row' }, [
					E('span', { 'class': 'bf-verdict-rule' }, [
						bf.text(firstRule ? (firstRule.name || firstRule.id) : _('Profile default'))
					]),
					firstRule
						? E('a', { 'href': bf.link('rules', 'edit=' + firstRule.id) }, [ bf.text(_('Edit rule')) ])
						: E('a', { 'href': bf.link('rules') }, [ bf.text(_('Routing rules')) ])
				]);

				// Kill switch row
				let ksTitle, ksTone, ksHelp = '';
				if (ks.verdict === 'strict_blocked') {
					ksTitle = _('Strict mode');
					ksTone = 'bad';
					ksHelp = _('Internet access is blocked while the proxy is stopped.');
				}
				else if (ks.allowed_override) {
					ksTitle = _('Node exception');
					ksTone = 'neutral';
					ksHelp = _('Direct DNS is allowed to resolve the proxy node.');
				}
				else if (ks.verdict === 'blocked') {
					ksTitle = _('Protected');
					ksTone = 'ok';
					ksHelp = _('Direct DNS is blocked when the proxy stops.');
				}
				else if (ks.verdict === 'would_block') {
					ksTitle = _('Guard inactive');
					ksTone = 'warn';
					ksHelp = _('Protection is configured but inactive.');
				}
				else if (ks.mode === 'strict' && ks.active && proxyUp) {
					ksTitle = _('Strict mode');
					ksTone = 'ok';
					ksHelp = _('All internet traffic is blocked if the proxy stops.');
				}
				else if (er.action === 'proxy') {
					ksTitle = _('Not protected');
					ksTone = 'warn';
					ksHelp = _('A direct connection may be possible if the proxy stops.');
				}
				else {
					ksTitle = _('Not applied');
					ksTone = 'neutral';
				}

				const ksCell = E('div', {}, [
					bf.dot(ksTitle, ksTone),
					ksHelp ? E('div', { 'class': 'bf-help' }, [ bf.text(ksHelp) ]) : null
				].filter(Boolean));

				const factsKv = bf.kv([
					[ _('Rule'), ruleCell ],
					[ _('IP leak protection'), ksCell ]
				]);
				factsKv.classList.add('bf-verdict-facts');

				const caveats = [];
				if (!proxyUp && er.action === 'proxy' && er.node)
					caveats.push(_('Configured destination when proxy is running: %s.').format(er.node));
				if (er.conditional)
					caveats.push(_('Depends on the connection protocol and port.'));
				if ((curData?.live?.acls?.enabled || 0) > 0)
					caveats.push(_('Device overrides are not included.'));

				// Expandable technical details: Active DNS first, then Direct DNS check, then Matched pattern
				const dnsDetailRows = [];
				dnsDetailRows.push([
					_('Active router DNS'),
					E('div', {}, [
						E('span', { 'class': 'bf-mono' }, [ bf.text(fmtDnsValue(res.resolver)) ]),
						res.resolver?.fake
							? E('div', { 'class': 'bf-help' }, [ bf.text(_('The proxy returned a virtual address for this domain.')) ])
							: null
					].filter(Boolean))
				]);
				if (res.dnscrypt) {
					const showExpectedHelp = Boolean(res.dnscrypt.blocked && ks.verdict === 'blocked' && proxyUp);
					dnsDetailRows.push([
						_('Direct DNS without the proxy'),
						E('div', {}, [
							E('span', { 'class': 'bf-mono' }, [ bf.text(fmtDnsValue(res.dnscrypt)) ]),
							showExpectedHelp
								? E('div', { 'class': 'bf-help' }, [ bf.text(_('This is the expected protection response. It does not prevent proxy access.')) ])
								: null
						].filter(Boolean))
					]);
				}
				const matchedPat = firstRule?.matches?.[0]?.pattern || firstRule?.pattern;
				if (matchedPat)
					dnsDetailRows.push([ _('Matched pattern'), E('span', { 'class': 'bf-mono' }, [ bf.text(matchedPat) ]) ]);

				const details = E('details', { 'class': 'bf-details' }, [
					E('summary', {}, [ bf.text(_('DNS and matched pattern')) ]),
					bf.kv(dnsDetailRows),
					E('div', { 'class': 'bf-help bf-verdict-note' }, [
						bf.text(_('Checks domain and geosite rules for the active profile. IP, GeoIP, port, and detected protocol filters are evaluated when traffic connects.'))
					])
				]);

				// Disabled-rule hint with 1-click Enable
				let disabledRow = null;
				if (!firstRule && res.disabled_match) {
					const dm = res.disabled_match;
					const enBtn = E('button', {
						'type': 'button',
						'class': 'btn bf-btn-sm cbi-button-action',
						'click': () => {
							enBtn.disabled = true;
							enBtn.textContent = _('Enabling...');
							bf.commitUci(uci, {
								mutate: () => uci.set('breakfree', dm.id, 'enabled', '1'),
								reload: true,
								fetchStatus: true
							}).then((st) => {
								const applyRes = bf.describeApplyResult(st);
								summaryFeedback.textContent = applyRes.message;
								if (st) {
									curData = st;
									updateInPlace(st);
									renderNodesInUse();
								}
								runDomainCheck();
							}).catch((e) => {
								enBtn.disabled = false;
								enBtn.textContent = _('Enable');
								summaryFeedback.textContent = e.message || String(e);
							});
						}
					}, [ bf.text(_('Enable')) ]);
					disabledRow = E('div', { 'class': 'bf-notice bf-row bf-between', 'data-tone': 'warn' }, [
						E('span', {}, [ bf.text(_('Matches disabled rule "%s".').format(dm.name || dm.id)) ]),
						enBtn
					]);
				}

				dom.content(verdictSlot, [
					E('div', { 'class': 'bf-verdict' }, [
						verdictHead,
						disabledRow,
						factsKv,
						caveats.length ? E('div', { 'class': 'bf-meta' }, [ bf.text(caveats.join(' ')) ]) : null,
						details
					].filter(Boolean))
				]);
			}).catch((e) => {
				dom.content(verdictSlot, [
					E('div', { 'class': 'bf-notice', 'data-tone': 'bad', 'style': 'margin-top:8px;' }, [
						bf.text(e.message || String(e))
					])
				]);
			}).finally(() => {
				checkBtn.disabled = false;
			});
		};

		checkBtn.addEventListener('click', runDomainCheck);
		domainInput.addEventListener('keydown', (ev) => {
			if (ev.key === 'Enter') { ev.preventDefault(); runDomainCheck(); }
		});

		const checkerSec = bf.section(_('Where will this connection go?'), [
			E('div', { 'class': 'bf-checker-row' }, [ domainInput, checkBtn ]),
			verdictSlot
		]);

		// --- 3. Destinations in use (Balancers, Nodes, and System interfaces) ---
		const nodesListEl = E('div', { 'class': 'bf-list' });
		const nodesSec = bf.section(null, [
			E('div', { 'class': 'bf-sec-head' }, [
				E('h3', { 'class': 'bf-sec-title' }, [ bf.text(_('Destinations in use')) ]),
				E('a', { 'href': bf.link('nodes') }, [ bf.text(_('Manage nodes')) ])
			]),
			nodesListEl
		]);
		const balCache = {};
		const openCells = {};

		const openSwitchDefaultModal = () => {
			const profId = curData?.live?.active_profile || uci.get('breakfree', 'main', 'active_profile') || '';
			if (!profId) return;
			const prof = uci.get('breakfree', profId) || {};
			const destSel = bf.buildDestinationSelect({
				uci,
				stData: curData,
				ifaces: curData?.live?.interfaces || [],
				value: prof.default_node || '',
				allowProfileDefault: false,
				ariaLabel: _('Default proxy destination')
			});
			const saveBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button-action',
				'click': () => {
					const val = destSel.value;
					if (!val) return;
					saveBtn.disabled = true;
					ui.hideModal();
					summaryFeedback.textContent = _('Switching default node...');
					bf.commitUci(uci, {
						mutate: () => uci.set('breakfree', profId, 'default_node', val),
						reload: true,
						fetchStatus: true
					}).then((st) => {
						const res = bf.describeApplyResult(st);
						summaryFeedback.textContent = res.message;
						if (st) {
							curData = st;
							updateInPlace(st);
							renderNodesInUse();
						}
					}).catch((e) => {
						summaryFeedback.textContent = e.message || String(e);
					});
				}
			}, [ bf.text(_('Apply')) ]);

			const draftWarn = E('div', { 'class': 'bf-notice', 'data-tone': 'warn', 'style': 'display:none;' });
			uci.changes('breakfree').then((chg) => {
				const n = (chg && Array.isArray(chg.breakfree)) ? chg.breakfree.length : 0;
				if (n > 0) {
					draftWarn.textContent = _('Applying will also commit %d unsaved change(s) from other tabs.').format(n);
					draftWarn.style.display = '';
				}
			}).catch(() => {});

			ui.showModal(_('Change default proxy destination'), [
				E('div', { 'class': 'bf bf-modal-form' }, [
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Destination for %s').format(bf.formatProfileName(prof.name || profId))) ]),
						destSel
					]),
					draftWarn,
					E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:4px;' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Cancel')) ]),
						saveBtn
					])
				])
			], 'bf-dialog');
		};

		let repairBusy = false;
		const switchToFastestWorking = (failedId) => {
			if (repairBusy) return;
			const profId = curData?.live?.active_profile || uci.get('breakfree', 'main', 'active_profile') || '';
			const all = bf.allNodes(uci, curData).filter((n) => n.enabled !== '0' && (n['.name'] || n.id) !== failedId);
			if (!profId || !all.length) {
				summaryFeedback.textContent = _('No other enabled nodes available.');
				return;
			}
			const applyPick = (bestId, bestName, ms) => {
				summaryFeedback.textContent = _('Switching to %s (%d ms)...').format(bestName, ms);
				return bf.commitUci(uci, {
					mutate: () => uci.set('breakfree', profId, 'default_node', bestId),
					reload: true,
					fetchStatus: true
				}).then((st) => {
					const res = bf.describeApplyResult(st);
					summaryFeedback.textContent = res.ok
						? _('Switched default node to %s (%d ms).').format(bestName, ms)
						: res.message;
					if (st) {
						curData = st;
						updateInPlace(st);
						renderNodesInUse();
					}
				});
			};

			// Prefer already-known healthy URLTest nodes (recent only, never ICMP/TCP-only)
			let best = null;
			for (const n of all) {
				const nid = n['.name'] || n.id;
				const lat = bf.getNodeLatency(nid, { method: 'urltest', maxAgeMs: 1800000 });
				if (lat && lat.ok && lat.rtt_ms != null) {
					if (!best || lat.rtt_ms < best.rtt_ms)
						best = { id: nid, name: n.name || nid, rtt_ms: lat.rtt_ms };
				}
			}
			if (best) {
				repairBusy = true;
				applyPick(best.id, best.name, best.rtt_ms).finally(() => { repairBusy = false; });
				return;
			}

			// Otherwise probe up to 24 nodes in parallel via background batch job
			repairBusy = true;
			renderNodesInUse();
			const sample = all.slice(0, 24).map((n) => n['.name'] || n.id);
			summaryFeedback.textContent = _('Searching for fastest working node (%d candidates)...').format(sample.length);
			bf.callJobStart('batch_test', { targets: sample, method: 'urltest' }).then((job) => {
				if (!job?.ok || !job.id)
					throw new Error(job?.error || _('Failed to start node check.'));
				const pollJob = () => bf.callJobStatus(job.id).then((st) => {
					if (!st || !st.ok) throw new Error(st?.error || _('Check failed.'));
					if (st.results) {
						bf.setNodeLatencies(st.results, 'urltest');
					}
					if (st.status === 'running')
						return new Promise((r) => setTimeout(r, 500)).then(pollJob);
					let winner = null;
					for (const [ tid, tres ] of Object.entries(st.results || {})) {
						if (tres && tres.ok && tres.rtt_ms != null) {
							if (!winner || tres.rtt_ms < winner.rtt_ms) {
								const nn = all.find((x) => (x['.name'] || x.id) === tid);
								winner = { id: tid, name: nn?.name || tid, rtt_ms: tres.rtt_ms };
							}
						}
					}
					if (!winner) {
						summaryFeedback.textContent = _('No working node found among tested candidates.');
						return null;
					}
					return applyPick(winner.id, winner.name, winner.rtt_ms);
				});
				return pollJob();
			}).catch((e) => {
				summaryFeedback.textContent = e.message || String(e);
			}).finally(() => {
				repairBusy = false;
				renderNodesInUse();
			});
		};

		const runNodeRegionCheck = (nodeId) => {
			regionCache[nodeId] = { loading: true };
			renderNodesInUse();
			bf.callProbe(nodeId, true).then((res) => {
				regionCache[nodeId] = { loading: false, res, checkedAt: Date.now() };
				if (res) bf.setNodeLatency(nodeId, res);
				renderNodesInUse();
			}).catch((e) => {
				regionCache[nodeId] = { loading: false, res: { ok: false, error: e.message || String(e) }, checkedAt: Date.now() };
				renderNodesInUse();
			});
		};

		const runBalCheck = (balId) => {
			balCache[balId] = { loading: true };
			renderNodesInUse();
			bf.callTestBalancer(balId, 'urltest').then((res) => {
				balCache[balId] = { loading: false, res };
				renderNodesInUse();
			}).catch((e) => {
				balCache[balId] = { loading: false, res: { ok: false, error: e.message || String(e) } };
				renderNodesInUse();
			});
		};

		const renderUsageMetrics = (u) => {
			const chips = [];
			if (u.isDefault) chips.push(E('span', {}, [ bf.text(_('Profile default')) ]));
			if (u.acls > 0) chips.push(E('span', {}, [ bf.text(_('Devices: %d').format(u.acls)) ]));
			if (u.servers > 0) chips.push(E('span', {}, [ bf.text(_('Servers: %d').format(u.servers)) ]));
			return chips.length ? E('div', { 'class': 'bf-item-sub bf-metrics' }, chips) : null;
		};

		const toggleCell = (key) => () => { openCells[key] = !openCells[key]; renderNodesInUse(); };

		const renderRulesCell = (dest, u) => {
			const names = u.ruleNames;
			const key = 'rules:' + dest;
			const shown = openCells[key] ? names : names.slice(0, 3);
			return E('td', { 'class': 'bf-col-rules', 'data-label': _('Rules') }, [
				names.length
					? E('div', { 'class': 'bf-rule-names' }, [
						...shown.map((name) => E('div', {}, [ bf.text(name) ])),
						names.length > 3 ? bf.renderMoreButton(Boolean(openCells[key]), names.length - 3, toggleCell(key)) : null
					].filter(Boolean))
					: E('span', { 'class': 'bf-meta' }, [ bf.text('—') ])
			]);
		};

		const renderMetricPair = (a, b) => E('div', { 'class': 'bf-metrics' }, [
			E('span', {}, [ bf.text(a) ]),
			E('span', {}, [ bf.text(b) ])
		]);

		const renderNodesInUse = () => {
			const nodes = curData?.nodes || [];
			const balancers = curData?.balancers || [];
			const ifaces = curData?.live?.interfaces || [];
			const usedMap = bf.computeUsedNodes(uci, curData?.live?.active_profile);
			const ipv6On = uci.get('breakfree', 'main', 'ipv6') === '1';
			const regColLabel = ipv6On ? _('Region (IPv4 / IPv6)') : _('Region');

			const activeBals = balancers.filter((b) => b.enabled && usedMap['bal:' + b.id]);
			const activeIfaces = Object.keys(usedMap)
				.filter((k) => k.startsWith('iface:') && (usedMap[k].isDefault || usedMap[k].rules || usedMap[k].acls || usedMap[k].servers));
			const visibleNodes = nodes.filter((n) => {
				const u = usedMap[n.id];
				return n.enabled && u && (u.isDefault || u.rules || u.acls || u.servers);
			});

			if (!activeBals.length && !activeIfaces.length && !visibleNodes.length) {
				dom.content(nodesListEl, [
					E('div', { 'class': 'bf-meta', 'style': 'padding:12px 0;' }, [
						bf.text(_('No proxy destinations are currently assigned to the active profile or its enabled rules.') + ' '),
						E('a', { 'href': bf.link('rules') }, [ bf.text(_('Configure routing')) ])
					])
				]);
				return;
			}

			const trRows = [];

			for (const b of activeBals) {
				const u = usedMap['bal:' + b.id];
				const stLabel = _(bf.BALANCER_STRATEGY_LABELS[b.strategy || 'lowest_latency'] || 'Lowest latency');
				const bc = balCache[b.id];

				let latCell;
				if (bc?.loading) {
					latCell = E('span', { 'class': 'bf-meta' }, [ bf.text(_('Checking...')) ]);
				}
				else if (bc?.res) {
					const r = bc.res;
					if (r.healthy > 0) {
						const ms = r.active_member?.rtt_ms;
						const msCls = (ms == null || ms < 150) ? 'bf-ms-ok' : (ms < 350 ? 'bf-ms-warn' : 'bf-ms-bad');
						latCell = E('div', {}, [
							ms != null ? E('div', { 'class': msCls, 'style': 'font-variant-numeric:tabular-nums;white-space:nowrap;' }, [
								bf.text(_('%d ms').format(ms))
							]) : null,
							E('div', { 'class': 'bf-meta' }, [ bf.text(_('%d of %d healthy').format(r.healthy, r.total)) ])
						].filter(Boolean));
					}
					else {
						latCell = bf.dot(_('No healthy nodes'), 'bad');
					}
				}
				else {
					latCell = E('button', {
						'type': 'button',
						'class': 'bf-cell-link',
						'click': () => runBalCheck(b.id)
					}, [ bf.text(_('Test')) ]);
				}

				trRows.push(E('tr', {}, [
					E('td', { 'class': 'bf-col-proto', 'data-label': _('Protocol') }, [
						E('div', { 'class': 'bf-proto-main' }, [ bf.text(_('Balancer')) ]),
						E('div', { 'class': 'bf-proto-sub' }, [ bf.text(stLabel) ])
					]),
					E('td', { 'class': 'bf-col-node', 'data-label': _('Node') }, [
						E('div', { 'class': 'bf-item-title' }, [ bf.text(b.name || b.id) ]),
						renderUsageMetrics(u),
						bf.renderBalancerMembers(b.members || [], {
							label: (m) => bf.formatDestinationLabel(m, uci, ifaces),
							res: bc?.res,
							strategy: b.strategy,
							expanded: Boolean(openCells['bal:' + b.id]),
							onToggle: toggleCell('bal:' + b.id)
						})
					].filter(Boolean)),
					renderRulesCell('bal:' + b.id, u),
					E('td', { 'class': 'bf-col-lat', 'data-label': _('Latency') }, [ latCell ]),
					E('td', { 'class': 'bf-col-reg', 'data-label': regColLabel }, [
						E('span', { 'class': 'bf-meta' }, [ bf.text('—') ])
					]),
					E('td', { 'class': 'bf-col-act bf-full' }, [
						E('div', { 'class': 'bf-item-actions' }, [
							u.isDefault ? E('button', {
								'type': 'button',
								'class': 'btn bf-btn-sm',
								'click': openSwitchDefaultModal
							}, [ bf.text(_('Change')) ]) : null,
							E('button', {
								'type': 'button',
								'class': 'btn bf-btn-sm',
								'disabled': bc?.loading ? 'disabled' : null,
								'click': () => runBalCheck(b.id)
							}, [ bf.text(_('Test')) ])
						].filter(Boolean))
					])
				]));
			}

			for (const ik of activeIfaces) {
				const ifn = ik.slice(6);
				const u = usedMap[ik];
				const found = ifaces.find((x) => x.name === ifn);
				const tone = !found ? 'bad' : (found.up ? 'ok' : 'warn');
				const label = !found ? _('Missing') : (found.up ? _('Up') : _('Down'));
				trRows.push(E('tr', {}, [
					E('td', { 'class': 'bf-col-proto', 'data-label': _('Protocol') }, [
						E('div', { 'class': 'bf-proto-main' }, [ bf.text(_('Interface')) ]),
						E('div', { 'class': 'bf-proto-sub' }, [ bf.text(_('System interface')) ])
					]),
					E('td', { 'class': 'bf-col-node', 'data-label': _('Node') }, [
						E('div', { 'class': 'bf-item-title bf-mono' }, [ bf.text(ifn) ]),
						renderUsageMetrics(u)
					].filter(Boolean)),
					renderRulesCell(ik, u),
					E('td', { 'class': 'bf-col-lat', 'data-label': _('Latency') }, [ bf.dot(label, tone) ]),
					E('td', { 'class': 'bf-col-reg', 'data-label': regColLabel }, [
						E('span', { 'class': 'bf-meta' }, [ bf.text('—') ])
					]),
					E('td', { 'class': 'bf-col-act bf-full' }, [
						E('div', { 'class': 'bf-item-actions' }, [
							u.isDefault ? E('button', {
								'type': 'button',
								'class': 'btn bf-btn-sm',
								'click': openSwitchDefaultModal
							}, [ bf.text(_('Change')) ]) : null
						].filter(Boolean))
					])
				]));
			}

			for (const n of visibleNodes) {
				const u = usedMap[n.id];
				const pp = bf.formatNodeProtocolParts(n);
				const addrStr = (n.address && n.port) ? `${n.address}:${n.port}` : (n.address || '');
				const cached = regionCache[n.id];

				let latCell;
				let regCell;
				if (cached?.loading) {
					latCell = E('span', { 'class': 'bf-meta' }, [ bf.text(_('Checking...')) ]);
					regCell = E('span', { 'class': 'bf-meta' }, [ bf.text(_('Checking...')) ]);
				}
				else if (cached?.res) {
					if (cached.res.ok) {
						const ms = cached.res.rtt_ms;
						const msCls = (ms == null || ms < 150) ? 'bf-ms-ok' : (ms < 350 ? 'bf-ms-warn' : 'bf-ms-bad');
						latCell = ms != null
							? E('button', {
								'type': 'button',
								'class': 'bf-cell-link ' + msCls,
								'style': 'font-variant-numeric:tabular-nums;',
								'title': _('Click to re-check'),
								'click': () => runNodeRegionCheck(n.id)
							}, [ bf.text(_('%d ms').format(ms)) ])
							: E('span', { 'class': 'bf-meta' }, [ bf.text('—') ]);
						regCell = bf.renderRegionStack(cached.res, { onRetry: () => runNodeRegionCheck(n.id) });
					}
					else {
						latCell = bf.dot(_('Failed'), 'bad');
						const failKids = [
							E('div', { 'class': 'bf-meta', 'style': 'color:var(--bf-bad);' }, [
								bf.text(cached.res.error || _('Connection check failed.'))
							])
						];
						if (u.isDefault && nodes.length > 1) {
							failKids.push(E('div', { 'style': 'margin-top:6px;' }, [
								E('button', {
									'type': 'button',
									'class': 'btn bf-btn-sm cbi-button-action',
									'disabled': repairBusy ? 'disabled' : null,
									'click': () => switchToFastestWorking(n.id)
								}, [ bf.text(repairBusy ? _('Searching...') : _('Switch to fastest working')) ])
							]));
						}
						regCell = E('div', {}, failKids);
					}
				}
				else {
					latCell = E('button', {
						'type': 'button',
						'class': 'bf-cell-link',
						'click': () => runNodeRegionCheck(n.id)
					}, [ bf.text(_('Check')) ]);
					regCell = E('button', {
						'type': 'button',
						'class': 'bf-cell-link',
						'click': () => runNodeRegionCheck(n.id)
					}, [ bf.text(_('Check')) ]);
				}

				trRows.push(E('tr', {}, [
					E('td', { 'class': 'bf-col-proto', 'data-label': _('Protocol') }, [
						E('div', { 'class': 'bf-proto-main' }, [ bf.text(pp.base) ]),
						pp.detail ? E('div', { 'class': 'bf-proto-sub' }, [ bf.text(pp.detail) ]) : null
					].filter(Boolean)),
					E('td', { 'class': 'bf-col-node', 'data-label': _('Node') }, [
						E('div', { 'class': 'bf-item-title' }, [ bf.text(n.name || n.id) ]),
						renderUsageMetrics(u),
						addrStr ? E('div', { 'class': 'bf-item-sub bf-mono' }, [ bf.text(addrStr) ]) : null
					].filter(Boolean)),
					renderRulesCell(n.id, u),
					E('td', { 'class': 'bf-col-lat', 'data-label': _('Latency') }, [ latCell ]),
					E('td', { 'class': 'bf-col-reg', 'data-label': regColLabel }, [ regCell ]),
					E('td', { 'class': 'bf-col-act bf-full' }, [
						E('div', { 'class': 'bf-item-actions' }, [
							u.isDefault ? E('button', {
								'type': 'button',
								'class': 'btn bf-btn-sm',
								'click': openSwitchDefaultModal
							}, [ bf.text(_('Change')) ]) : null,
							E('button', {
								'type': 'button',
								'class': 'btn bf-btn-sm',
								'disabled': cached?.loading ? 'disabled' : null,
								'click': () => runNodeRegionCheck(n.id)
							}, [ bf.text(_('Check region')) ])
						].filter(Boolean))
					])
				]));
			}

			dom.content(nodesListEl, [
				E('div', { 'class': 'bf-table-wrap' }, [
					E('table', { 'class': 'bf-table bf-nodes-table bf-used-table' }, [
						E('thead', {}, [
							E('tr', {}, [
								E('th', { 'class': 'bf-col-proto', 'scope': 'col' }, [ bf.text(_('Protocol')) ]),
								E('th', { 'class': 'bf-col-node', 'scope': 'col' }, [ bf.text(_('Node')) ]),
								E('th', { 'class': 'bf-col-rules', 'scope': 'col' }, [ bf.text(_('Rules')) ]),
								E('th', { 'class': 'bf-col-lat', 'scope': 'col' }, [ bf.text(_('Latency')) ]),
								E('th', { 'class': 'bf-col-reg', 'scope': 'col' }, [ bf.text(regColLabel) ]),
								E('th', { 'class': 'bf-col-act', 'scope': 'col' })
							])
						]),
						E('tbody', {}, trRows)
					])
				])
			]);
		};

		let lastProxyUp = null;
		let lastActionRunning = null;
		let lastRbAvail = null;
		let lastProfilesKey = '';

		const updateInPlace = (data) => {
			curData = data;
			const live = data?.live || {};
			const st = data?.status || {};
			const health = bf.computeHealth(data);

			summaryBox.setAttribute('data-tone', health.tone);
			subEl.textContent = health.showSub ? health.sub : '';
			if (pendingBar.rollback && live.rollback)
				pendingBar.rollback.refresh(data);

			const proxyUp = Boolean(live.proxy?.up);
			const actRunning = Boolean(data?.action?.running);
			const rbAvail = Boolean(live.rollback?.available);
			if (proxyUp !== lastProxyUp || actRunning !== lastActionRunning || rbAvail !== lastRbAvail) {
				lastProxyUp = proxyUp;
				lastActionRunning = actRunning;
				lastRbAvail = rbAvail;

				const menuItems = [
					E('button', { 'type': 'button', 'click': () => runAction('reload', _('Reload')) }, [ bf.text(_('Reload configuration')) ]),
					proxyUp
						? E('button', { 'type': 'button', 'class': 'bf-danger', 'click': () => runAction('stop', _('Stop')) }, [ bf.text(_('Stop proxy')) ])
						: E('button', { 'type': 'button', 'click': () => runAction('start', _('Start')) }, [ bf.text(_('Start proxy')) ])
				];
				if (rbAvail) {
					menuItems.push(E('button', {
						'type': 'button',
						'click': () => { closeMenus(); pendingBar.rollback.triggerRollback(); }
					}, [ bf.text(_('Roll back last change')) ]));
				}
				menuItems.push(E('a', { 'href': bf.link('diagnostics') }, [ bf.text(_('Open diagnostics')) ]));

				const menu = E('details', { 'class': 'bf-menu' }, [
					E('summary', { 'class': 'btn' }, [ bf.text(_('Manage ▾')) ]),
					E('div', { 'class': 'bf-menu-pop' }, menuItems)
				]);
				menu.addEventListener('toggle', () => { if (menu.open) closeMenus(menu); });

				const btns = [];
				if (!proxyUp) {
					btns.push(E('button', {
						'type': 'button',
						'class': 'btn cbi-button-action',
						'disabled': actRunning ? 'disabled' : null,
						'click': () => runAction('start', _('Start'))
					}, [ bf.text(_('Start proxy')) ]));
				}
				btns.push(menu);
				dom.content(actionsSlot, btns);
			}

			// Actionable errors & warnings
			const alerts = [];
			const br = live.proxy?.bridge || {};
			if (br.required && br.missing_binary) {
				const cnt = (br.active_nodes || br.nodes || []).length || 1;
				alerts.push(E('div', { 'class': 'bf-notice', 'data-tone': 'bad' }, [
					bf.text(_('Install %s to use %d %s in this profile.').format(
						bf.coreDisplayName(br.core), cnt, cnt === 1 ? _('node') : _('nodes')
					) + ' '),
					E('a', { 'href': bf.link('nodes') }, [ bf.text(_('View nodes')) ])
				]));
			}
			for (const e of (st.errors || [])) {
				if (br.required && br.missing_binary && String(e).includes('engine bridge'))
					continue;
				alerts.push(E('div', { 'class': 'bf-notice', 'data-tone': 'bad' }, [ bf.text(e) ]));
			}
			if (live.zapret?.enabled && live.zapret?.error) {
				alerts.push(E('div', { 'class': 'bf-notice', 'data-tone': 'bad' }, [ bf.text(live.zapret.error) ]));
			}
			for (const w of bf.filterOverviewWarnings(st.warnings || [])) {
				alerts.push(E('div', { 'class': 'bf-notice', 'data-tone': 'warn' }, [ bf.text(bf.warningText(w)) ]));
			}
			alertsSlot.style.display = alerts.length ? '' : 'none';
			dom.content(alertsSlot, alerts);

			// Col 1: Proxy, Kill switch, Active profile, Default route
			dom.content(proxyStatusEl, [
				bf.dot(proxyUp ? _('Running') : _('Stopped'), proxyUp ? 'ok' : ((live.killswitch?.active || live.killswitch?.limited) ? 'warn' : 'neutral'))
			]);

			const ks = live.killswitch || {};
			if (ks.enabled && ks.active) {
				dom.content(ksStatusEl, [
					bf.dot(ks.mode === 'strict' ? _('All traffic') : _('Selected services'), 'ok')
				]);
			}
			else if (ks.enabled && ks.limited) {
				dom.content(ksStatusEl, [
					E('div', {}, [
						bf.dot(_('Limited'), 'warn'),
						E('div', { 'class': 'bf-meta', 'style': 'margin-top:2px;' }, [
							bf.text(_('Selected domains cannot be blocked while the proxy is stopped.'))
						])
					])
				]);
			}
			else if (ks.enabled) {
				dom.content(ksStatusEl, [ bf.dot(_('Inactive'), 'bad') ]);
			}
			else {
				dom.content(ksStatusEl, [ bf.dot(_('Off'), 'warn') ]);
			}

			const profiles = data?.profiles || [];
			const activeProf = profiles.find((p) => p.id === live.active_profile);
			profValEl.textContent = bf.formatProfileName(live.active_profile_name || activeProf?.name || live.active_profile || '-');
			const pKey = profiles.map((p) => p.id + ':' + p.name).join('|') + '@' + live.active_profile;
			if (pKey !== lastProfilesKey && document.activeElement !== profSelect) {
				lastProfilesKey = pKey;
				dom.content(profSelect, profiles.map((p) => E('option', {
					'value': p.id,
					'selected': p.id === live.active_profile ? 'selected' : null
				}, [ bf.text(bf.formatProfileName(p)) ])));
			}

			// Quiet onboarding / empty-rules banner below Connection status
			const totalNodes = (data?.nodes || []).length;
			const profRules = (st.rules || []).filter((r) => r.enabled && (!r.profile || r.profile === '' || r.profile === live.active_profile));
			if (totalNodes === 0) {
				dom.content(setupBannerSlot, [
					E('div', { 'class': 'bf-banner' }, [
						E('span', {}, [ bf.text(_('No proxy nodes configured yet. Add a subscription or node to get started.')) ]),
						E('div', { 'class': 'bf-row' }, [
							E('a', { 'class': 'btn bf-btn-sm cbi-button-action', 'href': bf.link('nodes', 'subs') }, [ bf.text(_('Add node or subscription')) ])
						])
					])
				]);
			}
			else if (activeProf && activeProf.default_action === 'direct' && profRules.length === 0) {
				const hasGlobal = profiles.some((p) => p.id === 'global_proxy');
				const bannerBtns = [
					E('a', { 'class': 'btn bf-btn-sm cbi-button-action', 'href': bf.link('rules') }, [ bf.text(_('Open rules')) ])
				];
				if (hasGlobal) {
					bannerBtns.push(E('button', {
						'type': 'button',
						'class': 'btn bf-btn-sm',
						'click': () => {
							summaryFeedback.textContent = _('Switching profile...');
							bf.callSwitchProfile('global_proxy')
								.then((r) => {
									if (r?.error) throw new Error(r.error);
									return bf.waitActionDone(8000);
								})
								.then(() => {
									uci.unload('breakfree');
									return Promise.all([ bf.callStatus(), uci.load('breakfree').catch(() => null) ]);
								})
								.then(([ fresh ]) => {
									const res = bf.describeApplyResult(fresh);
									summaryFeedback.textContent = res.ok ? _('Profile updated.') : res.message;
									if (fresh) {
										curData = fresh;
										updateInPlace(fresh);
										renderNodesInUse();
									}
								})
								.catch((e) => {
									summaryFeedback.textContent = e.message || String(e);
								});
						}
					}, [ bf.text(_('Switch to Global Proxy')) ]));
				}
				dom.content(setupBannerSlot, [
					E('div', { 'class': 'bf-banner' }, [
						E('span', {}, [ bf.text(_('No routing rules are enabled in this profile — all traffic currently goes direct.')) ]),
						E('div', { 'class': 'bf-row' }, bannerBtns)
					])
				]);
			}
			else {
				dom.content(setupBannerSlot, []);
			}

			if (activeProf?.default_action === 'proxy')
				defRouteEl.textContent = _('Via %s').format(bf.formatDestinationLabel(activeProf.default_node, uci, live.interfaces));
			else if (activeProf?.default_action === 'block')
				defRouteEl.textContent = _('Block');
			else
				defRouteEl.textContent = _('Direct to internet');

			// Col 2: Router DNS, Zapret2, Inbound servers, Proxy core
			const dns = live.dns || {};
			if (dns.state === 'ready' || (live.dnscrypt?.running && live.dnscrypt?.attached && live.dnscrypt?.forwards_dnsmasq !== false)) {
				dom.content(dnsStatusEl, [
					E('span', { 'class': 'bf-row' }, [
						bf.dot(_('Secure DNS (dnscrypt-proxy2)'), 'ok'),
						E('a', { 'href': bf.link('settings', 'dns') }, [ bf.text(_('Manage')) ])
					])
				]);
			}
			else if (dns.state === 'foreign') {
				const fName = dns.primary_foreign?.name || _('Custom DNS');
				dom.content(dnsStatusEl, [
					E('span', { 'class': 'bf-row' }, [
						bf.dot(fName, 'neutral'),
						E('a', { 'href': bf.link('settings', 'dns') }, [ bf.text(_('Details')) ])
					])
				]);
			}
			else {
				dom.content(dnsStatusEl, [
					E('span', { 'class': 'bf-row' }, [
						bf.dot('dnsmasq', 'neutral'),
						E('button', {
							'type': 'button',
							'class': 'bf-link-btn',
							'click': () => bf.openDnsSetupModal(ui, dns, () => {
								summaryFeedback.textContent = _('Encrypted DNS enabled.');
								bf.callStatus().then(updateInPlace).catch(() => {});
							})
						}, [ bf.text(_('Set up Encrypted DNS')) ])
					])
				]);
			}

			const zap = live.zapret || {};
			dom.content(dpiStatusEl, [
				E('span', { 'class': 'bf-row' }, [
					bf.dot(zap.running ? _('Running') : (zap.enabled ? _('Stopped') : _('Off')), zap.running ? 'ok' : (zap.enabled ? 'warn' : 'neutral')),
					E('a', { 'href': bf.link('settings', 'dpi') }, [ bf.text(_('Configure')) ])
				])
			]);

			const srv = live.servers || {};
			dom.content(srvStatusEl, [
				E('span', { 'class': 'bf-row' }, [
					bf.text(srv.enabled ? _('%d of %d running').format(srv.running || 0, srv.enabled) : _('None enabled')),
					E('a', { 'href': bf.link('servers') }, [ bf.text(_('Manage')) ])
				])
			]);

			const coreKey = live.proxy?.core;
			const fmtCoreVer = (k) => {
				const v = k ? live.cores?.[k]?.version : null;
				if (!v || v === 'unknown') return '';
				return String(v).startsWith('v') ? String(v) : ('v' + v);
			};
			const coreVer = fmtCoreVer(coreKey);
			const coreTxt = bf.coreDisplayName(coreKey) + (coreVer ? ' ' + coreVer : '');
			const coreChildren = [ E('div', {}, [ bf.text(coreTxt) ]) ];
			if (br.required && br.core) {
				const bName = bf.coreDisplayName(br.core);
				const bVer = fmtCoreVer(br.core);
				let bDot;
				if (br.missing_binary)
					bDot = bf.dot(_('%s bridge: not installed').format(bName), 'bad');
				else if (br.running)
					bDot = bf.dot(bVer ? _('%s bridge (%s)').format(bName, bVer) : _('%s bridge').format(bName), 'ok');
				else
					bDot = bf.dot(_('%s bridge: stopped').format(bName), 'bad');
				coreChildren.push(E('div', { 'class': 'bf-meta', 'style': 'margin-top:2px;' }, [ bDot ]));
			}
			dom.content(coreStatusEl, coreChildren);

			// Adaptive statistics strip
			const ctr = live.counters || {};
			const nowMs = Date.now();
			if (proxyUp && ctr.ok && ctr.tproxy_bytes != null) {
				const now = { up: Number(ctr.tproxy_up_bytes || 0), down: Number(ctr.tproxy_down_bytes || 0), ts: nowMs, table: ctr.table };
				const sec = prevSample ? (nowMs - prevSample.ts) / 1000 : 0;
				statTrafficEl.textContent = bf.fmtBytes(now.up + now.down);
				dom.content(statTrafficSubEl, [ renderMetricPair('↓ ' + bf.fmtBytes(now.down), '↑ ' + bf.fmtBytes(now.up)) ]);
				// Another value of table: the totals started again, with a new core or after all rules were cleared
				if (sec >= 1 && sec <= 20 && now.table === prevSample.table && now.up >= prevSample.up && now.down >= prevSample.down) {
					const up = (now.up - prevSample.up) / sec;
					const down = (now.down - prevSample.down) / sec;
					statRateEl.textContent = bf.fmtRate(up + down);
					dom.content(statRateSubEl, [ renderMetricPair('↓ ' + bf.fmtRate(down), '↑ ' + bf.fmtRate(up)) ]);
				}
				else {
					statRateEl.textContent = '-';
					dom.content(statRateSubEl, []);
				}
				prevSample = now;
			}
			else {
				statTrafficEl.textContent = '-';
				dom.content(statTrafficSubEl, []);
				statRateEl.textContent = '-';
				dom.content(statRateSubEl, []);
				prevSample = null;
			}

			const conn = live.proxy?.connections;
			if (proxyUp && conn && conn.total != null) {
				const totalC = Number(conn.total || 0);
				const tcpC = Number(conn.tcp || 0);
				const udpC = Number(conn.udp || 0);
				statConnEl.textContent = bf.fmtCount(totalC);
				statConnEl.title = bf.countTitle(totalC);
				dom.content(statConnSubEl, (totalC > 0)
					? [ renderMetricPair('TCP ' + bf.fmtCount(tcpC), 'UDP ' + bf.fmtCount(udpC)) ]
					: []);
				statConnSubEl.title = (bf.countTitle(tcpC) || bf.countTitle(udpC))
					? ('TCP ' + bf.fmtExactCount(tcpC) + ' · UDP ' + bf.fmtExactCount(udpC))
					: '';
			}
			else {
				statConnEl.textContent = '-';
				statConnEl.title = '';
				dom.content(statConnSubEl, []);
				statConnSubEl.title = '';
			}

			if (proxyUp && ctr.ok && ctr.active_devices != null) {
				const devN = Number(ctr.active_devices || 0);
				statDevCountEl.textContent = bf.fmtCount(devN);
				statDevEl.title = bf.countTitle(devN);
				statDevChevEl.hidden = false;
				statDevBtn.disabled = false;
			}
			else {
				statDevCountEl.textContent = '-';
				statDevEl.title = '';
				statDevChevEl.hidden = true;
				statDevBtn.disabled = true;
			}

			const mem = live.memory || {};
			statMemEl.textContent = mem.rss_kb ? bf.fmtBytes(mem.rss_kb * 1024) : '-';
			statMemSubEl.textContent = mem.total_kb
				? _('%s of %s available').format(bf.fmtBytes(mem.available_kb * 1024), bf.fmtBytes(mem.total_kb * 1024))
				: '';

			const blockedN = (ctr.ok && ctr.blocked_packets != null) ? Number(ctr.blocked_packets) : 0;
			statBlockedBox.style.display = blockedN > 0 ? '' : 'none';
			statBlockedEl.textContent = bf.fmtCount(blockedN);
			statBlockedEl.title = bf.countTitle(blockedN);

			statUptimeEl.textContent = (proxyUp && live.proxy?.uptime_sec != null)
				? bf.fmtUptime(live.proxy.uptime_sec)
				: '-';

			if (data?.action?.running)
				summaryFeedback.textContent = _('Running %s...').format(data.action.name);
		};

		let prevSample = null;
		let prevPollActionRunning = Boolean(initialData?.action?.running);
		updateInPlace(initialData);
		renderNodesInUse();

		document.addEventListener('click', (ev) => {
			if (!ev.target.closest('.bf-menu')) closeMenus();
		});

		bf.pollVisible(poll, summaryBox, () => bf.callStatusLive().then((d) => {
			const nowRunning = Boolean(d?.action?.running);
			if (prevPollActionRunning && !nowRunning) {
				prevPollActionRunning = false;
				return Promise.all([
					bf.callStatus(),
					uci.load('breakfree').catch(() => null)
				]).then(([ full ]) => {
					updateInPlace(full);
					renderNodesInUse();
				});
			}
			prevPollActionRunning = nowRunning;
			const merged = Object.assign({}, curData, {
				status: d?.status ?? curData?.status,
				live: Object.assign({}, curData?.live, d?.live, {
					interfaces: d?.live?.interfaces ?? curData?.live?.interfaces
				}),
				action: d?.action ?? null,
				clock: d?.clock ?? curData?.clock
			});
			updateInPlace(merged);
		}).catch(() => {}), 5);

		return E('div', { 'class': 'bf' }, [
			pendingBar.el,
			summaryBox,
			setupBannerSlot,
			checkerSec,
			nodesSec
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});

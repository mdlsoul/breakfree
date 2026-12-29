'use strict';
'require view';
'require uci';
'require rpc';
'require ui';
'require dom';
'require breakfree.common as bf';
'require breakfree.entry as entryMod';

const callPatterns = rpc.declare({
	object: 'luci.breakfree',
	method: 'patterns',
	params: [ 'rule' ],
	reject: true
});

const SNIFF_OPTIONS = [
	[ 'http', 'HTTP' ],
	[ 'tls', 'TLS' ],
	[ 'quic', 'QUIC' ],
	[ 'bittorrent', 'BitTorrent' ]
];

const POPULAR_PRESETS = [
	[ 'YouTube', 'geosite:youtube' ],
	[ 'Telegram', [ 'geosite:telegram', 'geoip:telegram' ] ],
	[ 'Discord', 'geosite:discord' ],
	[ 'WhatsApp', 'geosite:whatsapp' ],
	[ 'OpenAI', 'geosite:openai' ],
	[ 'Anthropic / Claude', 'geosite:anthropic' ],
	[ 'Gemini', 'geosite:google-gemini' ],
	[ 'xAI / Grok', 'geosite:xai' ],
	[ 'Perplexity', 'geosite:perplexity' ],
	[ 'Google', 'geosite:google' ],
	[ 'Netflix', 'geosite:netflix' ],
	[ 'Spotify', 'geosite:spotify' ],
	[ 'Twitch', 'geosite:twitch' ],
	[ 'Instagram', 'geosite:instagram' ],
	[ 'Facebook', 'geosite:facebook' ],
	[ 'X / Twitter', 'geosite:twitter' ],
	[ 'Reddit', 'geosite:reddit' ],
	[ 'GitHub', 'geosite:github' ],
	[ 'Steam', 'geosite:steam' ]
];

function closeMenus(except) {
	for (const m of document.querySelectorAll('.bf .bf-menu[open]')) {
		if (m !== except) m.removeAttribute('open');
	}
}

function asArray(v) {
	if (Array.isArray(v)) return v.slice();
	if (v == null || v === '') return [];
	return [ String(v) ];
}

return view.extend({
	load: function() {
		bf.loadCss();
		return Promise.all([
			uci.load('breakfree'),
			bf.callStatus().catch(() => ({}))
		]);
	},

	render: function([ _uci, stData ]) {
		let ruleMap = {};
		for (const r of (stData?.status?.rules || []))
			ruleMap[r.id] = r;

		let selectedProfile = uci.get('breakfree', 'main', 'active_profile') || '';
		let showAllProfiles = false;
		let activeTab = (window.location.hash === '#devices' || window.location.hash === '#devices/open') ? 'devices'
			: ((window.location.hash === '#lists') ? 'lists' : 'rules');

		const root = E('div', { 'class': 'bf' });
		const feedbackEl = bf.feedback('');
		const profileSelect = E('select', { 'class': 'bf-auto-select', 'aria-label': _('Active profile') });
		const defaultSummaryEl = E('p', { 'class': 'bf-description' });
		const subtabsEl = E('div', { 'class': 'bf-subtabs' });
		const rulesPanel = E('div');
		const listsPanel = E('div');
		const devicesPanel = E('div');
		const rulesListEl = E('div', { 'class': 'bf-list' });
		const listsListEl = E('div', { 'class': 'bf-list' });
		const devicesListEl = E('div', { 'class': 'bf-list' });
		const listErrors = {};

		const getNodes = () => bf.allNodes(uci, stData);
		const getProfiles = () => uci.sections('breakfree', 'profile');
		const getRuleLists = () => uci.sections('breakfree', 'rule_list');
		const getRuleWarnings = (sid) => {
			const seen = new Set();
			const out = [];
			for (const w of (stData?.status?.warnings || [])) {
				if (!w || w.rule !== sid || w.code === 'geosite_skipped') continue;
				const txt = formatRuleWarning(w);
				if (txt && !seen.has(txt)) {
					seen.add(txt);
					out.push(txt);
				}
			}
			return out;
		};
		const formatRuleWarning = (w) => {
			if (!w) return '';
			if (w.code === 'geoip_capture_limit')
				return _('geoip:%s exceeds auto-capture limit; non-web ports use Settings -> Network').format(w.tag || '');
			if (w.code === 'geoip_dat_missing')
				return _('geoip:%s needs geoip.dat for all-port capture').format(w.tag || '');
			if (w.code === 'singbox_geoip_too_large')
				return _('geoip list is too large for sing-box (use xray-core or an IP list)');
			if (w.code === 'singbox_geoip_unsupported')
				return _('geoip: requires geoip.dat or explicit CIDRs under sing-box');
			if (w.code === 'singbox_geosite_unexpanded')
				return _('geosite: requires geosite.dat under sing-box');
			if (w.code === 'geosite_not_found')
				return _('geosite:%s not found in geosite.dat').format(w.params?.tag || '');
			if (w.code === 'geosite_dat_missing')
				return _('geosite.dat is missing on router');
			if (w.code === 'rule_empty_matchers')
				return _('Rule has no valid domain or IP entries');
			if (w.code === 'geosite_skipped')
				return _('geosite:%s: %d regex entries skipped by DNS leak guard').format(w.params?.tag || '', w.params?.count || 0);
			if (w.code === 'killswitch_cidr_limit')
				return _('geoip:%s exceeds %d CIDRs and cannot be blocked in fw4 when proxy stops').format(w.params?.tag || '', w.params?.limit || 16384);
			if (w.code === 'killswitch_geoip_missing')
				return _('geoip:%s could not be expanded for IP leak protection').format(w.params?.tag || '');
			if (w.code === 'rule_no_node')
				return _('No valid proxy destination configured');
			return w.message || String(w);
		};
		const nodeLabel = (id) => {
			if (!id) return null;
			return bf.formatDestinationLabel(id, uci, stData?.live?.interfaces || []);
		};
		const profileLabel = (id) => {
			if (!id) return _('All profiles');
			const p = uci.get('breakfree', id);
			return p ? bf.formatProfileName(p.name || id) : id;
		};

		const pendingBar = bf.createPendingBar(uci, {
			status: stData,
			feedbackEl,
			onApplied: (st) => {
				if (st) stData = st;
				if (st?.status?.rules) {
					ruleMap = {};
					for (const r of st.status.rules) ruleMap[r.id] = r;
				}
				selectedProfile = uci.get('breakfree', 'main', 'active_profile') || selectedProfile;
				renderAll();
			},
			onReverted: () => {
				selectedProfile = uci.get('breakfree', 'main', 'active_profile') || '';
				renderAll();
			}
		});

		const commitAndApply = (msg, mutateFn) => {
			return bf.stageUci(uci, mutateFn)
				.then(() => pendingBar.refresh())
				.then(() => {
					feedbackEl.textContent = '';
					renderAll();
				})
				.catch((e) => {
					feedbackEl.textContent = e.message || String(e);
					renderAll();
				});
		};

		const openPatternsModal = (sid) => {
			callPatterns(sid).then((res) => {
				const filterInp = E('input', { 'type': 'text', 'placeholder': _('Filter patterns...'), 'style': 'width:100%;margin-bottom:8px;' });
				const listEl = E('div', { 'class': 'bf-log' });
				const renderList = () => {
					const q = filterInp.value.trim().toLowerCase();
					const items = (res.patterns || []).filter((p) => !q || p[0].includes(q) || p[1].includes(q));
					dom.content(listEl, [
						bf.text(items.length
							? items.slice(0, 500).map((p) => p[0] + '  [' + p[1] + ']').join('\n')
							: _('No matching patterns.'))
					]);
				};
				filterInp.addEventListener('input', renderList);
				renderList();
				ui.showModal(_('Expanded patterns (%d)').format(res.total || 0), [
					E('div', { 'class': 'bf' }, [
						filterInp,
						listEl,
						E('div', { 'class': 'right', 'style': 'margin-top:12px;' }, [
							E('button', { 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Close')) ])
						])
					])
				], 'bf-dialog');
			}).catch((e) => ui.addNotification(null, E('p', [ bf.text(e.message || e) ])));
		};

		const openRuleModal = (sid) => {
			const isNew = !sid;
			const cur = sid ? (uci.get('breakfree', sid) || {}) : {};
			const nodes = getNodes();
			const profiles = getProfiles();
			const curProtos = new Set(asArray(cur.sniff_protocol).map((x) => x.toLowerCase()));

			const nameInp = E('input', { 'type': 'text', 'value': cur.name || '', 'placeholder': _('e.g. AI Services') });
			const entriesArea = E('textarea', {
				'rows': 4,
				'placeholder': 'domain:example.org\nfull:api.example.org\ngeosite:category-dev'
			}, [ bf.text(asArray(cur.entry).join('\n')) ]);

			const quickInp = E('input', { 'type': 'text', 'class': 'bf-grow', 'placeholder': _('Add a domain (e.g. example.org)') });
			const quickMode = E('select', { 'aria-label': _('Entry type') }, [
				E('option', { 'value': 'domain:' }, [ bf.text(_('Domain and subdomains')) ]),
				E('option', { 'value': 'full:' }, [ bf.text(_('Exact hostname')) ]),
				E('option', { 'value': 'substr' }, [ bf.text(_('Domain substring')) ]),
				E('option', { 'value': 'cidr:' }, [ bf.text(_('IP / CIDR')) ]),
				E('option', { 'value': 'geosite:' }, [ bf.text(_('Geosite list')) ]),
				E('option', { 'value': 'geoip:' }, [ bf.text(_('GeoIP list')) ]),
				E('option', { 'value': '' }, [ bf.text(_('Advanced / raw entry')) ])
			]);
			const syncQuickPlaceholder = () => {
				const m = quickMode.value;
				if (m === 'geosite:') quickInp.placeholder = _('e.g. youtube, anthropic');
				else if (m === 'geoip:') quickInp.placeholder = _('e.g. private, google');
				else if (m === 'cidr:') quickInp.placeholder = _('e.g. 198.51.100.0/24');
				else if (m === 'substr') quickInp.placeholder = _('e.g. googleapis');
				else quickInp.placeholder = _('Add a domain (e.g. example.org)');
			};
			quickMode.addEventListener('change', syncQuickPlaceholder);
			const addEntryBtn = E('button', {
				'type': 'button',
				'class': 'btn',
				'click': () => {
					let raw = quickInp.value.trim();
					if (!raw) return;
					const pref = quickMode.value;
					if (pref && pref !== 'substr' && !/^[a-z]+:/i.test(raw)) raw = pref + raw;
					const v = entryMod.validateEntry(sid, raw);
					if (v !== true) { errEl.textContent = String(v); return; }
					errEl.textContent = '';
					const existing = entriesArea.value.trim();
					entriesArea.value = existing ? (existing + '\n' + raw) : raw;
					quickInp.value = '';
				}
			}, [ bf.text(_('Add')) ]);

			const geoPreviewBox = E('div', { 'style': 'display:none;margin-top:8px;' });
			const previewGeoBtn = E('button', {
				'type': 'button',
				'class': 'bf-link-btn',
				'click': () => {
					const showing = geoPreviewBox.style.display !== 'none';
					geoPreviewBox.style.display = showing ? 'none' : '';
					if (!showing) {
						const firstGeo = entriesArea.value.split('\n').map((l) => l.trim()).find((l) => /^(geosite|geoip):/i.test(l));
						dom.content(geoPreviewBox, [
							bf.renderGeoviewLookup({ initialMode: 'list', initialQuery: firstGeo || '' })
						]);
					}
				}
			}, [ bf.text(_('Preview geosite list')) ]);

			const presetMenu = E('details', { 'class': 'bf-menu bf-menu-left' }, [
				E('summary', { 'class': 'btn bf-btn-sm' }, [ bf.text(_('Popular presets ▾')) ]),
				E('div', { 'class': 'bf-menu-pop' }, POPULAR_PRESETS.map(([ lbl, val ]) => E('button', {
					'type': 'button',
					'click': () => {
						presetMenu.removeAttribute('open');
						const curLines = entriesArea.value.split('\n').map((l) => l.trim()).filter(Boolean);
						const vals = Array.isArray(val) ? val : [ val ];
						let changed = false;
						for (const v of vals) {
							if (!curLines.includes(v)) {
								curLines.push(v);
								changed = true;
							}
						}
						if (changed)
							entriesArea.value = curLines.join('\n');
					}
				}, [ bf.text(lbl) ])))
			]);

			const allLists = getRuleLists();
			const selectedLists = new Set(asArray(cur.remote_list));
			const listSummaryEl = E('summary');
			const listChks = allLists.map((rl) => {
				const lid = rl['.name'];
				const meta = stData?.live?.list_meta?.[lid] || {};
				const cb = E('input', { 'type': 'checkbox', 'value': lid, 'checked': selectedLists.has(lid) ? 'checked' : null });
				const cnt = Number(meta.entry_count ?? rl.entry_count ?? 0);
				const fmtLbl = rl.format === 'ips' ? _('networks') : _('entries');
				return {
					id: lid,
					cb,
					row: E('div', { 'class': 'bf-row bf-between' }, [
						E('label', { 'class': 'bf-check-label' }, [ cb, bf.text(rl.name || lid) ]),
						E('span', { 'class': 'bf-meta' }, [ bf.text(cnt ? `${cnt} ${fmtLbl}` : _('Not fetched')) ])
					])
				};
			});
			const updateListSummary = () => {
				const n = listChks.filter((x) => x.cb.checked).length;
				listSummaryEl.textContent = n > 0
					? _('Remote lists (%d selected)').format(n)
					: _('Remote lists');
			};
			for (const lc of listChks) lc.cb.addEventListener('change', updateListSummary);
			updateListSummary();

			const remoteListsDet = E('details', { 'class': 'bf-details', 'open': selectedLists.size > 0 ? 'open' : null }, [
				listSummaryEl,
				E('div', { 'class': 'bf-modal-form' }, [
					...(listChks.length
						? listChks.map((x) => x.row)
						: [ E('div', { 'class': 'bf-meta' }, [ bf.text(_('No remote lists configured yet.')) ]) ]),
					E('div', {}, [
						E('button', {
							'type': 'button',
							'class': 'bf-link-btn',
							'click': () => { ui.hideModal(); activeTab = 'lists'; renderAll(); }
						}, [ bf.text(_('Manage lists')) ])
					])
				])
			]);

			const actionSel = E('select', {}, [
				E('option', { 'value': 'proxy', 'selected': (cur.action || 'proxy') === 'proxy' ? 'selected' : null }, [ bf.text(_('Route via proxy')) ]),
				E('option', { 'value': 'zapret', 'selected': cur.action === 'zapret' ? 'selected' : null }, [ bf.text(_('Direct through Zapret2')) ]),
				E('option', { 'value': 'direct', 'selected': cur.action === 'direct' ? 'selected' : null }, [ bf.text(_('Direct to internet')) ]),
				E('option', { 'value': 'block', 'selected': cur.action === 'block' ? 'selected' : null }, [ bf.text(_('Block')) ])
			]);

			const nodeSel = bf.buildDestinationSelect({
				uci,
				ifaces: stData?.live?.interfaces || [],
				value: cur.node || '',
				allowProfileDefault: true,
				ariaLabel: _('Destination', 'breakfree')
			});
			const nodeWrap = E('div', { 'class': 'bf-field' }, [
				E('label', {}, [ bf.text(_('Destination', 'breakfree')) ]),
				nodeSel
			]);

			const ksChk = E('input', { 'type': 'checkbox', 'checked': cur.kill_switch === '1' ? 'checked' : null });
			const ksWarn = E('div', { 'class': 'bf-notice', 'data-tone': 'warn', 'style': 'display:none;' }, [
				bf.text(_('Enabling "Block without proxy" on a direct rule blocks these domains even while the proxy is running.'))
			]);

			// Advanced options
			const profSel = E('select', {}, [
				E('option', { 'value': '' }, [ bf.text(_('All profiles')) ]),
				...profiles.map((p) => E('option', {
					'value': p['.name'],
					'selected': cur.profile === p['.name'] ? 'selected' : null
				}, [ bf.text(p.name || p['.name']) ]))
			]);
			const orderInp = E('input', { 'type': 'number', 'value': cur.order || String((getOrderedRules(true).length + 1) * 10) });
			const netSel = E('select', {}, [
				E('option', { 'value': 'tcp,udp', 'selected': (cur.network || 'tcp,udp') === 'tcp,udp' ? 'selected' : null }, [ bf.text('TCP + UDP') ]),
				E('option', { 'value': 'tcp', 'selected': cur.network === 'tcp' ? 'selected' : null }, [ bf.text('TCP') ]),
				E('option', { 'value': 'udp', 'selected': cur.network === 'udp' ? 'selected' : null }, [ bf.text('UDP') ])
			]);
			const portsInp = E('input', { 'type': 'text', 'value': cur.ports || '', 'placeholder': _('All ports (e.g. 443,80)') });
			const srcIpInp = E('input', { 'type': 'text', 'value': cur.source_ip || '', 'placeholder': _('Any device (e.g. 192.168.1.50, 192.168.2.0/24)') });

			const protoChks = SNIFF_OPTIONS.map(([ val, label ]) => {
				const cb = E('input', { 'type': 'checkbox', 'value': val, 'checked': curProtos.has(val) ? 'checked' : null });
				return { val, cb, el: E('label', { 'class': 'bf-check-label' }, [ cb, bf.text(label) ]) };
			});

			const fakeChk = E('input', { 'type': 'checkbox', 'checked': cur.fakedns !== '0' ? 'checked' : null });
			const fakeWrap = E('div', {}, [
				E('label', { 'class': 'bf-check-label' }, [ fakeChk, bf.text(_('Use FakeDNS')) ]),
				bf.help(_('Assigns temporary IPs so the proxy can identify domains reliably. Applies when global and profile FakeDNS are enabled.'))
			]);

			const syncActionVisibility = () => {
				const act = actionSel.value;
				nodeWrap.style.display = (act === 'proxy') ? '' : 'none';
				fakeWrap.style.display = (act === 'proxy') ? '' : 'none';
				ksWarn.style.display = (act === 'direct' && ksChk.checked) ? '' : 'none';
			};
			actionSel.addEventListener('change', syncActionVisibility);
			ksChk.addEventListener('change', syncActionVisibility);
			syncActionVisibility();

			const hasAdvanced = Boolean(cur.profile || cur.ports || cur.source_ip || (cur.network && cur.network !== 'tcp,udp') || curProtos.size > 0 || cur.fakedns === '0');
			const advDetails = E('details', { 'class': 'bf-details', 'open': hasAdvanced ? 'open' : null }, [
				E('summary', {}, [ bf.text(_('Advanced options')) ]),
				E('div', { 'class': 'bf-modal-form' }, [
					E('div', { 'class': 'bf-field-row' }, [
						E('div', { 'class': 'bf-field' }, [
							E('label', {}, [ bf.text(_('Profile scope')) ]),
							profSel,
							bf.help(_('Limits this rule to the selected profile.'))
						]),
						E('div', { 'class': 'bf-field' }, [
							E('label', {}, [ bf.text(_('Priority')) ]),
							orderInp,
							bf.help(_('Lower numbers are checked first.'))
						])
					]),
					E('div', { 'class': 'bf-field-row' }, [
						E('div', { 'class': 'bf-field' }, [
							E('label', {}, [ bf.text(_('Network')) ]),
							netSel
						]),
						E('div', { 'class': 'bf-field' }, [
							E('label', {}, [ bf.text(_('Destination ports')) ]),
							portsInp
						])
					]),
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Source IP / CIDR')) ]),
						srcIpInp,
						bf.help(_('Optional comma-separated LAN client IPs or subnets this rule applies to. Leave empty for all devices.'))
					]),
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Detected protocol')) ]),
						E('div', { 'class': 'bf-check-grid' }, protoChks.map((p) => p.el)),
						bf.help(_('Matches any selected protocol after traffic inspection (e.g. BitTorrent -> Direct). Leave unchecked to match any protocol.'))
					]),
					fakeWrap
				])
			]);

			const errEl = E('div', { 'class': 'bf-meta', 'style': 'color:var(--bf-bad);' });

			const saveBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button-action',
				'click': () => {
					const name = nameInp.value.trim();
					if (!name) { errEl.textContent = _('Enter a rule name.'); return; }
					const lines = entriesArea.value.split('\n').map((l) => l.trim()).filter(Boolean);
					for (const l of lines) {
						const v = entryMod.validateEntry(sid, l);
						if (v !== true) { errEl.textContent = l + ': ' + v; return; }
					}
					const pickedProtos = protoChks.filter((p) => p.cb.checked).map((p) => p.val);
					if (actionSel.value === 'zapret' && pickedProtos.length > 0) {
						errEl.textContent = _('Detected protocol filters are not supported for Zapret2 rules.');
						return;
					}
					const rawSrc = srcIpInp.value.trim();
					let cleanSrc = '';
					if (rawSrc) {
						const toks = rawSrc.split(/[\s,]+/).filter(Boolean);
						for (const t of toks) {
							const v = entryMod.validateEntry(sid, 'cidr:' + t);
							if (v !== true) {
								errEl.textContent = _('Invalid source IP or CIDR: %s').format(t);
								return;
							}
						}
						cleanSrc = toks.join(', ');
					}
					const id = isNew ? uci.add('breakfree', 'rule') : sid;
					uci.set('breakfree', id, 'name', name);
					uci.set('breakfree', id, 'enabled', isNew ? '1' : (cur.enabled === '0' ? '0' : '1'));
					uci.set('breakfree', id, 'action', actionSel.value);
					if (actionSel.value === 'proxy' && nodeSel.value) uci.set('breakfree', id, 'node', nodeSel.value);
					else uci.unset('breakfree', id, 'node');
					uci.set('breakfree', id, 'kill_switch', ksChk.checked ? '1' : '0');
					uci.set('breakfree', id, 'fakedns', fakeChk.checked ? '1' : '0');
					if (profSel.value) uci.set('breakfree', id, 'profile', profSel.value);
					else uci.unset('breakfree', id, 'profile');
					uci.set('breakfree', id, 'network', netSel.value);
					if (portsInp.value.trim()) uci.set('breakfree', id, 'ports', portsInp.value.trim());
					else uci.unset('breakfree', id, 'ports');
					if (cleanSrc) uci.set('breakfree', id, 'source_ip', cleanSrc);
					else uci.unset('breakfree', id, 'source_ip');
					if (pickedProtos.length) uci.set('breakfree', id, 'sniff_protocol', pickedProtos);
					else uci.unset('breakfree', id, 'sniff_protocol');
					uci.set('breakfree', id, 'order', String(Math.max(1, parseInt(orderInp.value, 10) || 100)));
					if (lines.length) uci.set('breakfree', id, 'entry', lines);
					else uci.unset('breakfree', id, 'entry');
					const chosenLists = listChks.filter((x) => x.cb.checked).map((x) => x.id);
					if (chosenLists.length) uci.set('breakfree', id, 'remote_list', chosenLists);
					else uci.unset('breakfree', id, 'remote_list');
					ui.hideModal();
					commitAndApply(isNew ? _('Adding rule...') : _('Saving rule...'));
				}
			}, [ bf.text(_('Save')) ]);

			const modalTitle = isNew
				? _('Add routing rule')
				: (_('Edit rule: %s').format(cur.name || sid) + (cur.enabled === '0' ? ' (' + _('Disabled') + ')' : ''));

			const modalWarnings = isNew ? [] : getRuleWarnings(sid);

			ui.showModal(modalTitle, [
				E('div', { 'class': 'bf bf-modal-form' }, [
					...modalWarnings.map((txt) => E('div', { 'class': 'bf-notice', 'data-tone': 'warn' }, [
						bf.text(txt)
					])),
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Rule name')) ]),
						nameInp
					]),
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('What should match?')) ]),
						E('div', { 'class': 'bf-row' }, [ quickInp, quickMode, addEntryBtn ]),
						entriesArea,
						E('div', { 'class': 'bf-row bf-between' }, [
							presetMenu,
							previewGeoBtn
						]),
						bf.help(_('One entry per line (domain:, full:, geosite:, geoip:, cidr:). Leave empty if matching only by remote list, protocol, or port.')),
						geoPreviewBox
					]),
					remoteListsDet,
					E('div', { 'class': 'bf-field-row' }, [
						E('div', { 'class': 'bf-field' }, [
							E('label', {}, [ bf.text(_('Action')) ]),
							actionSel
						]),
						nodeWrap
					]),
					E('div', {}, [
						E('label', { 'class': 'bf-check-label' }, [ ksChk, bf.text(_('Block without proxy')) ]),
						E('div', { 'class': 'bf-help' }, [
							bf.text(_('Prevents IP leaks if the proxy stops or reloads.') + ' '),
							E('a', { 'href': bf.killSwitchDocsUrl(), 'target': '_blank', 'rel': 'noopener noreferrer' }, [
								bf.text(_('Client DNS requirements ↗'))
							])
						])
					]),
					ksWarn,
					advDetails,
					errEl,
					E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:4px;' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Cancel')) ]),
						saveBtn
					])
				])
			], 'bf-dialog');
		};

		const openProfileEditor = (pid) => {
			const isNew = !pid;
			const cur = pid ? (uci.get('breakfree', pid) || {}) : {};
			const nodes = getNodes();
			const nameInp = E('input', { 'type': 'text', 'value': cur.name || '', 'placeholder': _('e.g. Selective') });
			const actSel = E('select', {}, [
				E('option', { 'value': 'direct', 'selected': (cur.default_action || 'direct') === 'direct' ? 'selected' : null }, [ bf.text(_('Direct to internet')) ]),
				E('option', { 'value': 'proxy', 'selected': cur.default_action === 'proxy' ? 'selected' : null }, [ bf.text(_('Send through proxy')) ]),
				E('option', { 'value': 'block', 'selected': cur.default_action === 'block' ? 'selected' : null }, [ bf.text(_('Block')) ])
			]);
			const nodeSel = bf.buildDestinationSelect({
				uci,
				stData,
				ifaces: stData?.live?.interfaces || [],
				value: cur.default_node || '',
				allowProfileDefault: false,
				allowNone: true,
				ariaLabel: _('Default destination')
			});
			const fakeChk = E('input', { 'type': 'checkbox', 'checked': cur.fakedns !== '0' ? 'checked' : null });
			const geoChk = E('input', { 'type': 'checkbox', 'checked': cur.real_dns_for_geoip === '1' ? 'checked' : null });

			ui.showModal(isNew ? _('Add profile') : _('Edit profile: %s').format(cur.name || pid), [
				E('div', { 'class': 'bf bf-modal-form' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Profile name')) ]), nameInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Default route for unmatched traffic')) ]), actSel ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Default destination')) ]), nodeSel ]),
					E('div', {}, [
						E('label', { 'class': 'bf-check-label' }, [ fakeChk, bf.text(_('Enable FakeDNS')) ]),
						bf.help(_('Assigns temporary IPs so domain rules match accurately without extra DNS round-trips.'))
					]),
					E('div', {}, [
						E('label', { 'class': 'bf-check-label' }, [ geoChk, bf.text(_('Keep real DNS for GeoIP')) ]),
						bf.help(_('Resolves real IP addresses so country-based GeoIP rules can match.'))
					]),
					E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:6px;' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Cancel')) ]),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button-action',
							'click': () => {
								const name = nameInp.value.trim();
								if (!name) return;
								const actVal = actSel.value;
								const nodeVal = nodeSel.value;
								const fakeVal = fakeChk.checked ? '1' : '0';
								const geoVal = geoChk.checked ? '1' : '0';
								ui.hideModal();
								commitAndApply(_('Saving profile...'), () => {
									const id = isNew ? uci.add('breakfree', 'profile') : pid;
									uci.set('breakfree', id, 'name', name);
									uci.set('breakfree', id, 'default_action', actVal);
									if (nodeVal) uci.set('breakfree', id, 'default_node', nodeVal);
									else uci.unset('breakfree', id, 'default_node');
									uci.set('breakfree', id, 'fakedns', fakeVal);
									uci.set('breakfree', id, 'real_dns_for_geoip', geoVal);
								});
							}
						}, [ bf.text(_('Save')) ])
					])
				])
			], 'bf-dialog');
		};

		const openManageProfilesModal = () => {
			const profiles = getProfiles();
			const rows = profiles.map((p) => {
				const isAct = p['.name'] === selectedProfile;
				const defDesc = p.default_action === 'proxy'
					? _('Proxy via %s').format(nodeLabel(p.default_node) || _('none'))
					: (p.default_action === 'block' ? _('Block') : _('Direct to internet'));
				return E('div', { 'class': 'bf-item-wrap' }, [
					E('div', { 'class': 'bf-item bf-item-2col' }, [
						E('div', {}, [
							E('div', { 'class': 'bf-item-title' }, [
								bf.text((p.name || p['.name']) + (isAct ? ' (' + _('Active') + ')' : ''))
							]),
							E('div', { 'class': 'bf-item-sub' }, [ bf.text(_('Default: %s').format(defDesc)) ])
						]),
						E('div', { 'class': 'bf-item-actions' }, [
							E('button', { 'type': 'button', 'class': 'btn bf-btn-sm', 'click': () => openProfileEditor(p['.name']) }, [ bf.text(_('Edit')) ]),
							profiles.length > 1 && !isAct ? E('button', {
								'type': 'button',
								'class': 'btn bf-btn-sm',
								'click': () => {
									ui.hideModal();
									commitAndApply(_('Removing profile...'), () => {
										uci.remove('breakfree', p['.name']);
									});
								}
							}, [ bf.text(_('Delete')) ]) : null
						].filter(Boolean))
					])
				]);
			});

			ui.showModal(_('Manage profiles'), [
				E('div', { 'class': 'bf' }, [
					E('div', { 'class': 'bf-list' }, rows),
					E('div', { 'class': 'bf-row bf-between', 'style': 'margin-top:14px;' }, [
						E('button', { 'type': 'button', 'class': 'btn cbi-button-add', 'click': () => openProfileEditor(null) }, [ bf.text(_('Add profile')) ]),
						E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Close')) ])
					])
				])
			], 'bf-dialog');
		};

		const getOrderedRules = (all) => {
			return uci.sections('breakfree', 'rule')
				.filter((r) => all || !r.profile || r.profile === selectedProfile)
				.sort((a, b) => (parseInt(a.order, 10) || 100) - (parseInt(b.order, 10) || 100));
		};

		const getOrderedAcls = () => {
			return (uci.sections('breakfree', 'acl') || [])
				.sort((a, b) => (parseInt(a.order, 10) || 100) - (parseInt(b.order, 10) || 100));
		};

		let reorderPending = false;
		let dragState = null;

		const clearDropIndicators = () => {
			for (const el of root.querySelectorAll('[data-drop]'))
				el.removeAttribute('data-drop');
			for (const el of root.querySelectorAll('.bf-dragging'))
				el.classList.remove('bf-dragging');
		};

		const applyReorderedList = (kind, list, movedSid) => {
			if (reorderPending) return;
			if (kind === 'rule') {
				const movedIdx = list.findIndex((r) => r['.name'] === movedSid);
				const moved = list[movedIdx];
				const prevOrd = movedIdx > 0 ? (parseInt(list[movedIdx - 1].order, 10) || (movedIdx * 10)) : null;
				const nextOrd = movedIdx < list.length - 1 ? (parseInt(list[movedIdx + 1].order, 10) || ((movedIdx + 2) * 10)) : null;
				const isLocal = Boolean(moved && moved.profile);
				// Preserve shared-rule orders when a profile-local rule fits cleanly between neighbours
				if (isLocal && prevOrd != null && nextOrd != null && (nextOrd - prevOrd) >= 2) {
					uci.set('breakfree', movedSid, 'order', String(Math.floor((prevOrd + nextOrd) / 2)));
				}
				else if (isLocal && prevOrd == null && nextOrd != null && nextOrd > 1) {
					uci.set('breakfree', movedSid, 'order', String(Math.max(1, nextOrd - 10)));
				}
				else if (isLocal && nextOrd == null && prevOrd != null) {
					uci.set('breakfree', movedSid, 'order', String(prevOrd + 10));
				}
				else {
					list.forEach((r, i) => {
						const next = String((i + 1) * 10);
						if (String(r.order || '') !== next)
							uci.set('breakfree', r['.name'], 'order', next);
					});
				}
			}
			else {
				list.forEach((a, i) => {
					const next = String((i + 1) * 10);
					if (String(a.order || '') !== next)
						uci.set('breakfree', a['.name'], 'order', next);
				});
			}

			reorderPending = true;
			commitAndApply(kind === 'rule' ? _('Updating rule order...') : _('Updating device order...'))
				.finally(() => { reorderPending = false; });
		};

		const reorderByDrag = (kind, fromSid, targetSid, pos) => {
			if (reorderPending || !fromSid || !targetSid || fromSid === targetSid) return;
			const list = (kind === 'rule') ? getOrderedRules(false) : getOrderedAcls();
			const oldIdx = list.findIndex((x) => x['.name'] === fromSid);
			if (oldIdx < 0) return;
			const [ moved ] = list.splice(oldIdx, 1);
			let insIdx = list.findIndex((x) => x['.name'] === targetSid);
			if (insIdx < 0) return;
			if (pos === 'after') insIdx++;
			list.splice(insIdx, 0, moved);
			if (insIdx === oldIdx) return;
			applyReorderedList(kind, list, fromSid);
		};

		const attachRowDrag = (wrap, kind, sid, canDrag) => {
			if (!canDrag) return null;
			const grip = E('span', {
				'class': 'bf-grip',
				'draggable': 'true',
				'title': _('Drag to reorder'),
				'aria-label': _('Drag to reorder')
			}, [ bf.text('⋮⋮') ]);

			grip.addEventListener('dragstart', (ev) => {
				if (reorderPending) { ev.preventDefault(); return; }
				closeMenus();
				dragState = { kind, sid, profile: selectedProfile };
				wrap.classList.add('bf-dragging');
				if (ev.dataTransfer) {
					ev.dataTransfer.effectAllowed = 'move';
					try { ev.dataTransfer.setData('text/plain', sid); } catch (e) {}
				}
			});
			grip.addEventListener('dragend', () => {
				dragState = null;
				clearDropIndicators();
			});

			wrap.addEventListener('dragover', (ev) => {
				if (!dragState || dragState.kind !== kind || dragState.sid === sid) return;
				if (kind === 'rule' && dragState.profile !== selectedProfile) return;
				ev.preventDefault();
				if (ev.dataTransfer) ev.dataTransfer.dropEffect = 'move';
				const rect = wrap.getBoundingClientRect();
				const pos = (ev.clientY < rect.top + rect.height / 2) ? 'before' : 'after';
				for (const el of root.querySelectorAll('[data-drop]')) {
					if (el !== wrap) el.removeAttribute('data-drop');
				}
				wrap.setAttribute('data-drop', pos);
			});

			wrap.addEventListener('dragleave', (ev) => {
				if (!wrap.contains(ev.relatedTarget))
					wrap.removeAttribute('data-drop');
			});

			wrap.addEventListener('drop', (ev) => {
				if (!dragState || dragState.kind !== kind || dragState.sid === sid) return;
				if (kind === 'rule' && dragState.profile !== selectedProfile) return;
				ev.preventDefault();
				const pos = wrap.getAttribute('data-drop') || 'after';
				const fromSid = dragState.sid;
				dragState = null;
				clearDropIndicators();
				reorderByDrag(kind, fromSid, sid, pos);
			});

			return grip;
		};

		const moveRule = (sid, delta) => {
			closeMenus();
			if (reorderPending) return;
			const list = getOrderedRules(showAllProfiles);
			const idx = list.findIndex((r) => r['.name'] === sid);
			const target = idx + delta;
			if (idx < 0 || target < 0 || target >= list.length) return;
			const [ moved ] = list.splice(idx, 1);
			list.splice(target, 0, moved);
			applyReorderedList('rule', list, sid);
		};

		const moveAcl = (sid, delta) => {
			closeMenus();
			if (reorderPending) return;
			const list = getOrderedAcls();
			const idx = list.findIndex((a) => a['.name'] === sid);
			const target = idx + delta;
			if (idx < 0 || target < 0 || target >= list.length) return;
			const [ moved ] = list.splice(idx, 1);
			list.splice(target, 0, moved);
			applyReorderedList('acl', list, sid);
		};

		const openDeviceModal = (sid, prefill) => {
			const isNew = !sid;
			const cur = sid ? (uci.get('breakfree', sid) || {}) : {};
			const initName = isNew ? (prefill?.name || '') : (cur.name || '');
			const initMatchType = isNew ? (prefill?.match_type || 'mac') : (cur.match_type || 'mac');
			const initTarget = isNew ? (prefill?.target || '') : (cur.target || '');
			const nodes = getNodes();
			const ksEnabled = uci.get('breakfree', 'killswitch', 'enabled') !== '0';

			const pickerSel = E('select', { 'aria-label': _('Select LAN device') }, [
				E('option', { 'value': '__manual__' }, [ bf.text(_('Loading LAN devices...')) ])
			]);
			const refreshBtn = E('button', { 'type': 'button', 'class': 'btn bf-btn-sm' }, [ bf.text(_('Refresh devices')) ]);

			const nameInp = E('input', { 'type': 'text', 'value': initName, 'placeholder': _('e.g. Work laptop') });
			const matchSel = E('select', {}, [
				E('option', { 'value': 'mac', 'selected': initMatchType === 'mac' ? 'selected' : null }, [ bf.text(_('MAC address')) ]),
				E('option', { 'value': 'ip', 'selected': initMatchType === 'ip' ? 'selected' : null }, [ bf.text(_('IP address')) ]),
				E('option', { 'value': 'cidr', 'selected': initMatchType === 'cidr' ? 'selected' : null }, [ bf.text(_('Subnet (CIDR)')) ])
			]);
			const targetInp = E('input', { 'type': 'text', 'value': initTarget, 'placeholder': 'aa:bb:cc:dd:ee:ff' });
			const matchHelp = E('div', { 'class': 'bf-help' });

			const actSel = E('select', {}, [
				E('option', { 'value': 'direct', 'selected': (cur.action || 'direct') === 'direct' ? 'selected' : null }, [ bf.text(_('Direct (bypass proxy)')) ]),
				E('option', { 'value': 'proxy', 'selected': cur.action === 'proxy' ? 'selected' : null }, [ bf.text(_('Proxy')) ]),
				E('option', { 'value': 'block', 'selected': cur.action === 'block' ? 'selected' : null }, [ bf.text(_('Block internet')) ])
			]);
			const nodeSel = bf.buildDestinationSelect({
				uci,
				ifaces: stData?.live?.interfaces || [],
				value: cur.node || '',
				allowProfileDefault: true,
				ariaLabel: _('Destination', 'breakfree')
			});
			const nodeField = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Destination', 'breakfree')) ]), nodeSel ]);
			const actHelp = E('div', { 'class': 'bf-help' });

			const tcpPortsInp = E('input', { 'type': 'text', 'value': cur.tcp_ports || '', 'placeholder': _('All ports (e.g. 80,443)') });
			const udpPortsInp = E('input', { 'type': 'text', 'value': cur.udp_ports || '', 'placeholder': _('All ports (e.g. 443)') });
			const portsAdv = E('details', { 'class': 'bf-details', 'open': (cur.tcp_ports || cur.udp_ports) ? 'open' : null }, [
				E('summary', {}, [ bf.text(_('Advanced options')) ]),
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Captured TCP ports')) ]),
						tcpPortsInp,
						bf.help(_('Leave empty to proxy all TCP ports for this device.'))
					]),
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Captured UDP ports')) ]),
						udpPortsInp,
						bf.help(_('Leave empty to proxy all UDP ports for this device.'))
					])
				])
			]);

			const ksNotice = E('div', { 'class': 'bf-notice', 'data-tone': 'warn' }, [
				bf.text(_('Direct skips transparent proxy and FakeDNS. Note: domains marked "Block without proxy" are blocked by dnscrypt-proxy2 on the direct DNS path even while the proxy is running.'))
			]);

			let discovered = [];
			const loadDevices = () => {
				refreshBtn.disabled = true;
				bf.callLanDevices().then((res) => {
					discovered = res?.devices || [];
					const opts = [ E('option', { 'value': '__manual__' }, [ bf.text(_('Enter manually')) ]) ];
					for (const d of discovered) {
						const ips = (d.ips || []).join(', ');
						const addrMeta = ips && d.mac ? `${ips} (${d.mac})` : (ips || d.mac || '');
						const lbl = d.hostname ? (addrMeta ? `${d.hostname}: ${addrMeta}` : d.hostname) : addrMeta;
						opts.push(E('option', { 'value': d.mac }, [ bf.text(lbl) ]));
					}
					dom.content(pickerSel, opts);
					const curTarget = targetInp.value.trim().toLowerCase();
					if (matchSel.value === 'mac' && curTarget && discovered.some((d) => d.mac === curTarget))
						pickerSel.value = curTarget;
				}).catch(() => {
					dom.content(pickerSel, [ E('option', { 'value': '__manual__' }, [ bf.text(_('Enter manually (discovery unavailable)')) ]) ]);
				}).finally(() => { refreshBtn.disabled = false; });
			};
			refreshBtn.addEventListener('click', loadDevices);
			pickerSel.addEventListener('change', () => {
				const dev = discovered.find((d) => d.mac === pickerSel.value);
				if (!dev) return;
				if (!nameInp.value.trim() && dev.hostname) nameInp.value = dev.hostname;
				if (matchSel.value === 'ip' && dev.ipv4 && dev.ipv4.length) {
					targetInp.value = dev.ipv4[0];
				}
				else {
					matchSel.value = 'mac';
					targetInp.value = dev.mac;
				}
				syncDeviceUi();
			});

			const syncDeviceUi = () => {
				const mt = matchSel.value;
				if (mt === 'mac') {
					targetInp.placeholder = 'aa:bb:cc:dd:ee:ff';
					matchHelp.textContent = _('MAC follows this device when its IP changes. Note: devices using randomized private MAC addresses may change MAC.');
				}
				else if (mt === 'ip') {
					targetInp.placeholder = '192.168.1.42';
					matchHelp.textContent = _('Matches this exact IPv4 or IPv6 address (follows whoever holds the lease).');
				}
				else {
					targetInp.placeholder = '192.168.1.128/25';
					matchHelp.textContent = _('Applies to every host inside the specified IPv4 or IPv6 subnet.');
				}
				const act = actSel.value;
				nodeField.style.display = (act === 'proxy') ? '' : 'none';
				portsAdv.style.display = (act === 'proxy') ? '' : 'none';
				ksNotice.style.display = (act === 'direct' && ksEnabled) ? '' : 'none';
				if (act === 'direct')
					actHelp.textContent = _('Skips TProxy and FakeDNS completely so this device connects directly.');
				else if (act === 'proxy')
					actHelp.textContent = _('Forces this device through the chosen proxy node. Fails closed if the node is disabled or removed.');
				else
					actHelp.textContent = _('Drops forwarded internet traffic for this device while keeping local LAN access.');
			};
			matchSel.addEventListener('change', syncDeviceUi);
			actSel.addEventListener('change', syncDeviceUi);
			syncDeviceUi();
			loadDevices();

			const errEl = E('div', { 'class': 'bf-meta', 'style': 'color:var(--bf-bad);' });

			ui.showModal(isNew ? _('Add device') : _('Edit device: %s').format(cur.name || cur.target || sid), [
				E('div', { 'class': 'bf bf-modal-form' }, [
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Device')) ]),
						E('div', { 'class': 'bf-row' }, [ pickerSel, refreshBtn ])
					]),
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Name')) ]),
						nameInp
					]),
					E('div', { 'class': 'bf-field-row' }, [
						E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Match by')) ]), matchSel ]),
						E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Address')) ]), targetInp ])
					]),
					matchHelp,
					E('div', { 'class': 'bf-field-row' }, [
						E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Action')) ]), actSel ]),
						nodeField
					]),
					actHelp,
					ksNotice,
					portsAdv,
					errEl,
					E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:4px;' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Cancel')) ]),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button-action',
							'click': () => {
								const mt = matchSel.value;
								const tgt = targetInp.value.trim().toLowerCase();
								if (!tgt) { errEl.textContent = _('Enter a MAC address, IP address, or CIDR.'); return; }
								if (mt === 'mac' && !/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(tgt)) {
									errEl.textContent = _('Invalid MAC address (expected aa:bb:cc:dd:ee:ff).');
									return;
								}
								if (mt === 'ip' && !(/^([0-9]{1,3}\.){3}[0-9]{1,3}$/.test(tgt) || (tgt.includes(':') && /^[0-9a-f:]+$/.test(tgt)))) {
									errEl.textContent = _('Invalid IPv4 or IPv6 address.');
									return;
								}
								if (mt === 'cidr' && !(/^([0-9]{1,3}\.){3}[0-9]{1,3}\/[0-9]{1,2}$/.test(tgt) || (tgt.includes(':') && /^[0-9a-f:]+\/[0-9]{1,3}$/.test(tgt)))) {
									errEl.textContent = _('Invalid CIDR subnet (e.g. 192.168.1.0/24).');
									return;
								}
								const id = isNew ? uci.add('breakfree', 'acl') : sid;
								uci.set('breakfree', id, 'name', nameInp.value.trim() || tgt);
								uci.set('breakfree', id, 'enabled', isNew ? '1' : (cur.enabled === '0' ? '0' : '1'));
								uci.set('breakfree', id, 'match_type', mt);
								uci.set('breakfree', id, 'target', tgt);
								uci.set('breakfree', id, 'action', actSel.value);
								if (isNew) uci.set('breakfree', id, 'order', String((getOrderedAcls().length + 1) * 10));
								if (actSel.value === 'proxy' && nodeSel.value) uci.set('breakfree', id, 'node', nodeSel.value);
								else uci.unset('breakfree', id, 'node');
								if (actSel.value === 'proxy' && tcpPortsInp.value.trim()) uci.set('breakfree', id, 'tcp_ports', tcpPortsInp.value.trim());
								else uci.unset('breakfree', id, 'tcp_ports');
								if (actSel.value === 'proxy' && udpPortsInp.value.trim()) uci.set('breakfree', id, 'udp_ports', udpPortsInp.value.trim());
								else uci.unset('breakfree', id, 'udp_ports');
								ui.hideModal();
								commitAndApply(isNew ? _('Adding device override...') : _('Saving device override...'));
							}
						}, [ bf.text(_('Save')) ])
					])
				])
			], 'bf-dialog');
		};

		const renderDevices = (activeProf) => {
			const acls = getOrderedAcls();
			const rows = [];
			acls.forEach((a, idx) => {
				const sid = a['.name'];
				const enabled = a.enabled !== '0';
				const mtLbl = a.match_type === 'mac' ? 'MAC' : (a.match_type === 'cidr' ? 'CIDR' : 'IP');
				const act = a.action || 'direct';

				let midMain, midSubNode;
				if (act === 'direct') {
					midMain = _('Direct');
					midSubNode = E('div', { 'class': 'bf-item-sub' }, [ bf.text(enabled ? _('Bypass proxy and FakeDNS') : _('Disabled')) ]);
				}
				else if (act === 'block') {
					midMain = _('Block');
					midSubNode = E('div', { 'class': 'bf-item-sub' }, [ bf.text(enabled ? _('Internet access blocked') : _('Disabled')) ]);
				}
				else {
					const nName = nodeLabel(a.node) || nodeLabel(activeProf?.default_node) || _('profile default');
					midMain = _('Proxy → %s').format(nName);
					const pParts = [];
					if (a.tcp_ports) pParts.push('TCP ' + a.tcp_ports);
					if (a.udp_ports) pParts.push('UDP ' + a.udp_ports);
					if (!enabled)
						midSubNode = E('div', { 'class': 'bf-item-sub' }, [ bf.text(_('Disabled')) ]);
					else if (pParts.length > 1)
						midSubNode = E('div', { 'class': 'bf-item-sub bf-metrics' }, pParts.map((p) => E('span', {}, [ bf.text(p) ])));
					else
						midSubNode = E('div', { 'class': 'bf-item-sub' }, [ bf.text(pParts[0] || _('All ports')) ]);
				}

				const chk = E('input', {
					'type': 'checkbox',
					'checked': enabled ? 'checked' : null,
					'aria-label': _('Enable %s').format(a.name || sid)
				});
				chk.addEventListener('change', () => {
					const val = chk.checked ? '1' : '0';
					commitAndApply(_('Updating device override...'), () => uci.set('breakfree', sid, 'enabled', val));
				});

				const menu = E('details', { 'class': 'bf-menu' }, [
					E('summary', { 'class': 'btn bf-btn-sm', 'aria-label': _('More actions') }, [ bf.text('⋯') ]),
					E('div', { 'class': 'bf-menu-pop' }, [
						idx > 0 ? E('button', { 'type': 'button', 'click': () => moveAcl(sid, -1) }, [ bf.text(_('Move up')) ]) : null,
						idx < acls.length - 1 ? E('button', { 'type': 'button', 'click': () => moveAcl(sid, 1) }, [ bf.text(_('Move down')) ]) : null,
						E('button', {
							'type': 'button',
							'click': () => {
								closeMenus();
								const copyId = uci.add('breakfree', 'acl');
								for (const [ k, v ] of Object.entries(a)) {
									if (!k.startsWith('.')) uci.set('breakfree', copyId, k, k === 'name' ? (v + ' (copy)') : v);
								}
								uci.set('breakfree', copyId, 'order', String((acls.length + 1) * 10));
								commitAndApply(_('Duplicating device override...'));
							}
						}, [ bf.text(_('Duplicate')) ]),
						E('button', {
							'type': 'button',
							'class': 'bf-danger',
							'click': () => {
								closeMenus();
								uci.remove('breakfree', sid);
								commitAndApply(_('Removing device override...'));
							}
						}, [ bf.text(_('Delete')) ])
					].filter(Boolean))
				]);
				menu.addEventListener('toggle', () => { if (menu.open) closeMenus(menu); });

				const wrap = E('div', { 'class': 'bf-item-wrap' });
				const grip = attachRowDrag(wrap, 'acl', sid, acls.length > 1);
				wrap.appendChild(E('div', { 'class': 'bf-item' + (enabled ? '' : ' bf-item-disabled') }, [
					E('div', { 'class': 'bf-item-main' }, [
						grip,
						chk,
						E('div', {}, [
							E('div', { 'class': 'bf-item-title' }, [ bf.text(a.name || a.target || sid) ]),
							E('div', { 'class': 'bf-item-sub bf-mono' }, [ bf.text(`${mtLbl}: ${a.target || ''}`) ])
						])
					].filter(Boolean)),
					E('div', { 'class': 'bf-item-mid' }, [
						E('div', {}, [ bf.text(midMain) ]),
						midSubNode
					]),
					E('div', { 'class': 'bf-item-actions' }, [
						E('button', { 'type': 'button', 'class': 'btn bf-btn-sm', 'click': () => openDeviceModal(sid) }, [ bf.text(_('Edit')) ]),
						menu
					])
				]));
				rows.push(wrap);
			});

			if (!rows.length) {
				rows.push(E('div', { 'class': 'bf-item-wrap' }, [
					E('div', { 'class': 'bf-meta', 'style': 'padding:14px 4px;' }, [
						bf.text(_('No device overrides. All devices follow the active profile and routing rules.'))
					])
				]));
			}
			dom.content(devicesListEl, rows);
		};

		const openListModal = (lid) => {
			const isNew = !lid;
			const cur = lid ? (uci.get('breakfree', lid) || {}) : {};
			const nameInp = E('input', { 'type': 'text', 'value': cur.name || '', 'placeholder': _('e.g. Media domains') });
			const urlInp = E('input', { 'type': 'url', 'value': cur.url || '', 'placeholder': 'https://example.org/lists/domains.txt' });
			const fmtSel = E('select', {}, [
				E('option', { 'value': 'domains', 'selected': (cur.format || 'domains') === 'domains' ? 'selected' : null }, [ bf.text(_('Domains')) ]),
				E('option', { 'value': 'ips', 'selected': cur.format === 'ips' ? 'selected' : null }, [ bf.text(_('IP and CIDR')) ]),
				E('option', { 'value': 'auto', 'selected': cur.format === 'auto' ? 'selected' : null }, [ bf.text(_('Auto-detect (domains and IPs)')) ])
			]);
			const autoChk = E('input', { 'type': 'checkbox', 'checked': cur.auto_update !== '0' ? 'checked' : null });
			const hrsInp = E('input', { 'type': 'number', 'value': cur.update_interval_hours || '24', 'min': '1', 'max': '720' });
			const hrsWrap = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Update interval (hours)')) ]), hrsInp ]);
			const syncAuto = () => { hrsWrap.style.display = autoChk.checked ? '' : 'none'; };
			autoChk.addEventListener('change', syncAuto);
			syncAuto();
			const errEl = E('div', { 'class': 'bf-meta', 'style': 'color:var(--bf-bad);' });
			const draftWarn = E('div', { 'class': 'bf-notice', 'data-tone': 'warn', 'style': 'display:none;' });
			uci.changes('breakfree').then((chg) => {
				const n = (chg && Array.isArray(chg.breakfree)) ? chg.breakfree.length : 0;
				if (n > 0) {
					draftWarn.textContent = _('Applying will also commit %d unsaved change(s) from other tabs.').format(n);
					draftWarn.style.display = '';
				}
			}).catch(() => {});

			const makeListId = (raw) => {
				const base = 'rl_' + (String(raw || '').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 24) || 'list');
				let cand = base;
				let i = 2;
				while (uci.get('breakfree', cand)) {
					cand = `${base}_${i++}`;
				}
				return cand;
			};

			ui.showModal(isNew ? _('Add remote list') : _('Edit list: %s').format(cur.name || lid), [
				E('div', { 'class': 'bf bf-modal-form' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Name')) ]), nameInp ]),
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('List URL')) ]),
						urlInp,
						bf.help(_('Plain-text list (one domain, IP/CIDR, or hosts entry per line). Comments starting with # are ignored.'))
					]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Format')) ]), fmtSel ]),
					E('label', { 'class': 'bf-check-label' }, [ autoChk, bf.text(_('Automatic updates')) ]),
					hrsWrap,
					draftWarn,
					errEl,
					E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:4px;' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Cancel')) ]),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button-action',
							'click': () => {
								const name = nameInp.value.trim();
								const url = urlInp.value.trim();
								if (!name || !/^https?:\/\//i.test(url)) {
									errEl.textContent = _('Enter a name and a valid http:// or https:// URL.');
									return;
								}
								const id = isNew ? makeListId(name) : lid;
								const fmtVal = fmtSel.value;
								const autoVal = autoChk.checked ? '1' : '0';
								const hrsVal = String(Math.max(1, parseInt(hrsInp.value, 10) || 24));
								ui.hideModal();
								feedbackEl.textContent = _('Saving and fetching list...');
								bf.commitUci(uci, {
									reload: false,
									mutate: () => {
										if (isNew) uci.add('breakfree', 'rule_list', id);
										uci.set('breakfree', id, 'name', name);
										uci.set('breakfree', id, 'enabled', '1');
										uci.set('breakfree', id, 'url', url);
										uci.set('breakfree', id, 'format', fmtVal);
										uci.set('breakfree', id, 'auto_update', autoVal);
										uci.set('breakfree', id, 'update_interval_hours', hrsVal);
									}
								})
									.then(() => bf.runBgJob('update_rule_list', { id, apply: true }))
									.then((res) => {
										if (res && !res.ok) listErrors[id] = res.error || _('Download failed');
										else delete listErrors[id];
										uci.unload('breakfree');
										return Promise.all([ uci.load('breakfree'), bf.callStatus().catch(() => null) ]);
									})
									.then(([ , fresh ]) => {
										if (fresh) stData = fresh;
										feedbackEl.textContent = listErrors[id] ? listErrors[id] : _('List updated.');
										renderAll();
									})
									.catch((e) => { feedbackEl.textContent = e.message || String(e); renderAll(); });
							}
						}, [ bf.text(_('Save & Fetch')) ])
					])
				])
			], 'bf-dialog');
		};

		const openInspectListModal = (lid, name) => {
			bf.callInspectRuleList(lid).then((res) => {
				const txt = (res?.entries || []).join('\n') || _('No entries fetched yet.');
				ui.showModal(_('%s (%d entries)').format(name || lid, res?.total || 0), [
					E('div', { 'class': 'bf bf-modal-form' }, [
						res?.truncated ? E('div', { 'class': 'bf-meta' }, [ bf.text(_('Showing first 200 of %d entries.').format(res.total)) ]) : null,
						E('div', { 'class': 'bf-log' }, [ bf.text(txt) ]),
						E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;' }, [
							E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Close')) ])
						])
					].filter(Boolean))
				], 'bf-dialog');
			}).catch((e) => ui.addNotification(null, E('p', [ bf.text(e.message || String(e)) ])));
		};

		const renderLists = () => {
			const lists = getRuleLists();
			const allRules = uci.sections('breakfree', 'rule');
			const rows = [];

			for (const rl of lists) {
				const lid = rl['.name'];
				const meta = stData?.live?.list_meta?.[lid] || {};
				const cnt = Number(meta.entry_count ?? rl.entry_count ?? 0);
				const fmtUnit = rl.format === 'ips' ? _('networks') : _('domains');
				const lastEpoch = Number(meta.last_updated ?? rl.last_updated ?? 0);
				const subLine1Parts = [ cnt ? `${cnt} ${fmtUnit}` : _('Not fetched yet') ];
				if (lastEpoch) subLine1Parts.push(_('updated %s').format(bf.fmtShort(lastEpoch, stData?.clock)));
				const subLine2 = (rl.auto_update !== '0')
					? _('Every %s h').format(rl.update_interval_hours || '24')
					: _('Manual refresh');

				const refRules = allRules.filter((r) => asArray(r.remote_list).includes(lid));
				const errTxt = listErrors[lid] || meta.last_error || rl.last_error || '';

				const refBtn = E('button', {
					'type': 'button',
					'class': 'btn bf-btn-sm',
					'click': () => {
						refBtn.disabled = true;
						feedbackEl.textContent = _('Refreshing %s...').format(rl.name || lid);
						bf.runBgJob('update_rule_list', { id: lid, apply: true }).then((res) => {
							if (res && !res.ok) {
								listErrors[lid] = res.error || _('Update failed');
								feedbackEl.textContent = '';
							}
							else {
								delete listErrors[lid];
								feedbackEl.textContent = _('%s updated (%d entries).').format(rl.name || lid, res?.count || 0);
							}
							return Promise.all([ uci.load('breakfree'), bf.callStatus().catch(() => null) ]);
						}).then(([ , fresh ]) => {
							if (fresh) stData = fresh;
							renderAll();
						}).catch((e) => {
							listErrors[lid] = e.message || String(e);
							renderAll();
						}).finally(() => { refBtn.disabled = false; });
					}
				}, [ bf.text(_('Refresh')) ]);

				const menu = E('details', { 'class': 'bf-menu' }, [
					E('summary', { 'class': 'btn bf-btn-sm', 'aria-label': _('More actions') }, [ bf.text('⋯') ]),
					E('div', { 'class': 'bf-menu-pop' }, [
						E('button', { 'type': 'button', 'click': () => { closeMenus(); openInspectListModal(lid, rl.name || lid); } }, [ bf.text(_('Inspect entries')) ]),
						E('button', { 'type': 'button', 'click': () => { closeMenus(); openListModal(lid); } }, [ bf.text(_('Edit')) ]),
						E('button', {
							'type': 'button',
							'class': 'bf-danger',
							'click': () => {
								closeMenus();
								if (refRules.length) {
									const names = refRules.map((r) => r.name || r['.name']).join(', ');
									feedbackEl.textContent = _('Cannot delete "%s": used by %s.').format(rl.name || lid, names);
									return;
								}
								uci.remove('breakfree', lid);
								commitAndApply(_('Removing list...'));
							}
						}, [ bf.text(_('Delete')) ])
					])
				]);
				menu.addEventListener('toggle', () => { if (menu.open) closeMenus(menu); });

				const wrap = E('div', { 'class': 'bf-item-wrap' }, [
					E('div', { 'class': 'bf-item bf-item-2col' }, [
						E('div', { 'class': 'bf-item-main' }, [
							E('div', {}, [
								E('div', { 'class': 'bf-item-title' }, [ bf.text(rl.name || lid) ]),
								E('div', { 'class': 'bf-item-sub' }, [ bf.text(subLine1Parts.join(', ')) ]),
								E('div', { 'class': 'bf-item-sub' }, [ bf.text(subLine2) ])
							])
						]),
						E('div', { 'class': 'bf-item-actions' }, [ refBtn, menu ])
					])
				]);
				if (errTxt) {
					wrap.appendChild(E('div', { 'class': 'bf-notice', 'data-tone': 'warn', 'style': 'margin:0 0 10px 0;' }, [
						bf.text(cnt > 0
							? _('Update failed (%s). Previous %d entries remain active.').format(errTxt, cnt)
							: _('Update failed: %s').format(errTxt))
					]));
				}
				rows.push(wrap);
			}

			if (!rows.length) {
				rows.push(E('div', { 'class': 'bf-item-wrap' }, [
					E('div', { 'class': 'bf-meta', 'style': 'padding:14px 4px;' }, [
						bf.text(_('No remote rule lists yet. Add a URL to keep domain or IP lists updated automatically.'))
					])
				]));
			}
			dom.content(listsListEl, rows);
		};

		const renderAll = () => {
			const profiles = getProfiles();
			if (!selectedProfile && profiles.length) selectedProfile = profiles[0]['.name'];
			const activeProf = profiles.find((p) => p['.name'] === selectedProfile) || profiles[0];

			const totalRules = getOrderedRules(showAllProfiles).length;
			const totalLists = getRuleLists().length;
			const totalAcls = getOrderedAcls().length;
			dom.content(subtabsEl, [
				E('button', {
					'type': 'button',
					'role': 'tab',
					'class': 'bf-subtab',
					'aria-selected': activeTab === 'rules' ? 'true' : 'false',
					'click': () => { activeTab = 'rules'; renderAll(); }
				}, [ bf.text(_('Rules (%d)').format(totalRules)) ]),
				E('button', {
					'type': 'button',
					'role': 'tab',
					'class': 'bf-subtab',
					'aria-selected': activeTab === 'lists' ? 'true' : 'false',
					'click': () => { activeTab = 'lists'; renderAll(); }
				}, [ bf.text(_('Lists (%d)').format(totalLists)) ]),
				E('button', {
					'type': 'button',
					'role': 'tab',
					'class': 'bf-subtab',
					'aria-selected': activeTab === 'devices' ? 'true' : 'false',
					'click': () => { activeTab = 'devices'; renderAll(); }
				}, [ bf.text(_('Devices (%d)').format(totalAcls)) ])
			]);
			rulesPanel.style.display = (activeTab === 'rules') ? '' : 'none';
			listsPanel.style.display = (activeTab === 'lists') ? '' : 'none';
			devicesPanel.style.display = (activeTab === 'devices') ? '' : 'none';
			renderLists();
			renderDevices(activeProf);

			dom.content(profileSelect, profiles.map((p) => E('option', {
				'value': p['.name'],
				'selected': p['.name'] === selectedProfile ? 'selected' : null
			}, [ bf.text(bf.formatProfileName(p.name || p['.name'])) ])));

			let fallbackText;
			if (activeProf?.default_action === 'proxy')
				fallbackText = _('Unmatched traffic goes through %s.').format(nodeLabel(activeProf.default_node) || _('default proxy'));
			else if (activeProf?.default_action === 'block')
				fallbackText = _('Unmatched traffic is blocked.');
			else
				fallbackText = _('Unmatched traffic goes directly to the internet.');
			defaultSummaryEl.textContent = fallbackText;

			const rules = getOrderedRules(showAllProfiles);
			const items = [];

			rules.forEach((r, idx) => {
				const sid = r['.name'];
				const enabled = r.enabled !== '0';
				const entries = asArray(r.entry);
				const protos = asArray(r.sniff_protocol);
				const liveR = ruleMap[sid];
				const patCount = liveR?.patterns != null ? liveR.patterns : entries.length;

				const subParts = [];
				if (r.network && r.network !== 'tcp,udp') subParts.push(r.network.toUpperCase());
				if (protos.length) subParts.push(protos.map((p) => p.toUpperCase()).join(', '));
				if (r.ports) subParts.push(_('ports %s').format(r.ports));
				if (r.source_ip) subParts.push(_('source %s').format(r.source_ip));
				const profSub = showAllProfiles
					? (r.profile ? _('Profile: %s').format(profileLabel(r.profile)) : _('All profiles'))
					: '';

				let routeText;
				const act = r.action || 'proxy';
				if (act === 'proxy')
					routeText = _('Via %s').format(nodeLabel(r.node) || nodeLabel(activeProf?.default_node) || _('profile default'));
				else if (act === 'zapret')
					routeText = _('Zapret2');
				else if (act === 'block')
					routeText = _('Block');
				else
					routeText = _('Direct');

				let stateNode = null;
				if (!enabled)
					stateNode = E('div', { 'class': 'bf-item-sub' }, [ bf.text(_('Disabled')) ]);
				else if (r.kill_switch === '1') {
					const ksTone = (liveR?.state === 'always_blocked' || liveR?.state === 'unprotected') ? 'bad'
						: (liveR?.state === 'partial' ? 'warn' : 'ok');
					const ksLabel = liveR?.state === 'unprotected' ? _('Not protected (limit exceeded)')
						: (liveR?.state === 'partial' ? _('Partially protected') : _('Block without proxy'));
					stateNode = E('div', { 'class': 'bf-item-sub' }, [ bf.dot(ksLabel, ksTone) ]);
				}
				else if (act === 'zapret')
					stateNode = E('div', { 'class': 'bf-item-sub' }, [ E('a', { 'href': bf.link('settings', 'dpi') }, [ bf.text(_('Zapret2 settings')) ]) ]);

				const chk = E('input', {
					'type': 'checkbox',
					'checked': enabled ? 'checked' : null,
					'aria-label': _('Enable %s').format(r.name || sid)
				});
				chk.addEventListener('change', () => {
					const val = chk.checked ? '1' : '0';
					commitAndApply(_('Updating rule...'), () => uci.set('breakfree', sid, 'enabled', val));
				});

				const menu = E('details', { 'class': 'bf-menu' }, [
					E('summary', { 'class': 'btn bf-btn-sm', 'aria-label': _('More actions') }, [ bf.text('⋯') ]),
					E('div', { 'class': 'bf-menu-pop' }, [
						idx > 0 ? E('button', { 'type': 'button', 'click': () => moveRule(sid, -1) }, [ bf.text(_('Move up')) ]) : null,
						idx < rules.length - 1 ? E('button', { 'type': 'button', 'click': () => moveRule(sid, 1) }, [ bf.text(_('Move down')) ]) : null,
						E('button', { 'type': 'button', 'click': () => { closeMenus(); openPatternsModal(sid); } }, [ bf.text(_('Inspect patterns')) ]),
						E('button', {
							'type': 'button',
							'class': 'bf-danger',
							'click': () => {
								closeMenus();
								uci.remove('breakfree', sid);
								commitAndApply(_('Removing rule...'));
							}
						}, [ bf.text(_('Delete')) ])
					].filter(Boolean))
				]);
				menu.addEventListener('toggle', () => { if (menu.open) closeMenus(menu); });

				const rWarns = enabled ? getRuleWarnings(sid) : [];
				const wrap = E('div', { 'class': 'bf-item-wrap' });
				const grip = attachRowDrag(wrap, 'rule', sid, !showAllProfiles && rules.length > 1);
				wrap.appendChild(E('div', { 'class': 'bf-item' + (enabled ? '' : ' bf-item-disabled') }, [
					E('div', { 'class': 'bf-item-main' }, [
						grip,
						chk,
						E('div', {}, [
							E('div', { 'class': 'bf-item-title' }, [ bf.text(r.name || sid) ]),
							subParts.length ? E('div', { 'class': 'bf-item-sub' }, [ bf.text(subParts.join(', ')) ]) : null,
							profSub ? E('div', { 'class': 'bf-item-sub' }, [ bf.text(profSub) ]) : null,
							...rWarns.map((txt) => E('div', { 'class': 'bf-item-sub' }, [ bf.dot(txt, 'warn') ]))
						].filter(Boolean))
					].filter(Boolean)),
					E('div', { 'class': 'bf-item-mid' }, [
						E('div', {}, [ bf.text(routeText) ]),
						stateNode
					].filter(Boolean)),
					E('div', { 'class': 'bf-item-actions' }, [
						E('button', { 'type': 'button', 'class': 'btn bf-btn-sm', 'click': () => openRuleModal(sid) }, [ bf.text(_('Edit')) ]),
						menu
					])
				]));
				items.push(wrap);
			});

			if (!rules.length) {
				items.push(E('div', { 'class': 'bf-item-wrap' }, [
					E('div', { 'class': 'bf-meta', 'style': 'padding:14px 4px;' }, [
						bf.text(_('No routing rules yet. Add a rule to send specific domains or protocols through a proxy or Zapret2.'))
					])
				]));
			}

			items.push(E('div', { 'class': 'bf-item-wrap' }, [
				E('div', { 'class': 'bf-item bf-item-fallback bf-item-no-check' }, [
					E('div', { 'class': 'bf-item-main' }, [
						E('div', {}, [
							E('div', { 'class': 'bf-item-title' }, [ bf.text(_('All other traffic')) ]),
							E('div', { 'class': 'bf-item-sub' }, [ bf.text(_('Fallback when no rule above matches')) ])
						])
					]),
					E('div', { 'class': 'bf-item-mid' }, [
						bf.text(activeProf?.default_action === 'proxy'
							? _('Via %s').format(nodeLabel(activeProf.default_node) || _('none'))
							: (activeProf?.default_action === 'block' ? _('Block') : _('Direct to internet')))
					]),
					E('div', { 'class': 'bf-item-actions' }, [
						activeProf ? E('button', {
							'type': 'button',
							'class': 'btn bf-btn-sm',
							'click': () => openProfileEditor(activeProf['.name'])
						}, [ bf.text(_('Change default')) ]) : null
					].filter(Boolean))
				])
			]));

			dom.content(rulesListEl, items);
		};

		profileSelect.addEventListener('change', () => {
			selectedProfile = profileSelect.value;
			uci.set('breakfree', 'main', 'active_profile', selectedProfile);
			commitAndApply(_('Switching active profile...'));
		});

		const allProfChk = E('input', { 'type': 'checkbox' });
		allProfChk.addEventListener('change', () => {
			showAllProfiles = allProfChk.checked;
			renderAll();
		});

		root.appendChild(E('div', { 'class': 'bf-page-head' }, [
			E('h2', {}, [ bf.text(_('Routing')) ]),
			E('div', { 'class': 'bf-row' }, [
				E('span', { 'class': 'bf-meta' }, [ bf.text(_('Profile')) ]),
				profileSelect,
				E('button', { 'type': 'button', 'class': 'btn', 'click': openManageProfilesModal }, [ bf.text(_('Manage profiles')) ])
			])
		]));
		root.appendChild(defaultSummaryEl);
		root.appendChild(pendingBar.el);
		root.appendChild(feedbackEl);
		root.appendChild(subtabsEl);

		rulesPanel.appendChild(E('div', { 'class': 'bf-sec-head' }, [
			E('div', {}, [
				E('div', { 'class': 'bf-meta' }, [ bf.text(_('Evaluated from top to bottom. First matching rule wins.')) ])
			]),
			E('div', { 'class': 'bf-row' }, [
				E('label', { 'class': 'bf-check-label bf-meta' }, [ allProfChk, bf.text(_('All profiles')) ]),
				E('button', { 'type': 'button', 'class': 'btn cbi-button-add', 'click': () => openRuleModal(null) }, [ bf.text(_('Add rule')) ])
			])
		]));
		rulesPanel.appendChild(rulesListEl);

		listsPanel.appendChild(E('div', { 'class': 'bf-sec-head' }, [
			E('div', { 'class': 'bf-meta' }, [
				bf.text(_('Lists are available to all profiles and update atomically on schedule.'))
			]),
			E('button', { 'type': 'button', 'class': 'btn cbi-button-add', 'click': () => openListModal(null) }, [ bf.text(_('Add list')) ])
		]));
		listsPanel.appendChild(listsListEl);

		devicesPanel.appendChild(E('div', { 'class': 'bf-sec-head' }, [
			E('div', { 'class': 'bf-meta' }, [
				bf.text(_('Device overrides take precedence over routing rules in all profiles.'))
			]),
			E('button', { 'type': 'button', 'class': 'btn cbi-button-add', 'click': () => openDeviceModal(null) }, [ bf.text(_('Add device')) ])
		]));
		devicesPanel.appendChild(devicesListEl);

		root.appendChild(rulesPanel);
		root.appendChild(listsPanel);
		root.appendChild(devicesPanel);

		document.addEventListener('click', (ev) => {
			if (!ev.target.closest('.bf-menu')) closeMenus();
		});

		const handleDeviceOpenIntent = () => {
			const intent = bf.consumeDeviceIntent();
			activeTab = 'devices';
			if (window.history && typeof window.history.replaceState === 'function')
				window.history.replaceState(null, '', '#devices');
			else
				window.location.hash = '#devices';
			renderAll();
			if (!intent || L.hasViewPermission() === false)
				return;
			const resolved = bf.resolveDeviceIntent(intent, getOrderedAcls());
			if (resolved.action === 'edit' && resolved.sid)
				setTimeout(() => openDeviceModal(resolved.sid), 80);
			else if (resolved.action === 'add' && resolved.prefill)
				setTimeout(() => openDeviceModal(null, resolved.prefill), 80);
		};

		const applyHash = () => {
			const h = window.location.hash || '';
			if (h === '#devices/open') {
				handleDeviceOpenIntent();
				return;
			}
			if (h === '#devices') {
				activeTab = 'devices';
				renderAll();
				return;
			}
			if (h === '#lists') {
				activeTab = 'lists';
				renderAll();
				return;
			}
			if (h === '#rules' || h === '') {
				activeTab = 'rules';
				renderAll();
			}
			const hm = h.match(/edit=([A-Za-z0-9_]+)/);
			if (hm && uci.get('breakfree', hm[1])) {
				activeTab = 'rules';
				renderAll();
				setTimeout(() => openRuleModal(hm[1]), 80);
			}
		};
		window.addEventListener('hashchange', applyHash);
		if (window.location.hash === '#devices/open') {
			handleDeviceOpenIntent();
		}
		else {
			renderAll();
			const hm = (window.location.hash || '').match(/edit=([A-Za-z0-9_]+)/);
			if (hm && uci.get('breakfree', hm[1])) {
				setTimeout(() => openRuleModal(hm[1]), 120);
			}
		}

		return root;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});

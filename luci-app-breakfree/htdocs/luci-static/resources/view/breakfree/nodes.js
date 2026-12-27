'use strict';
'require view';
'require uci';
'require rpc';
'require ui';
'require dom';
'require breakfree.common as bf';
'require breakfree.awg as awg';

const callParseLink = rpc.declare({
	object: 'luci.breakfree',
	method: 'parse_link',
	params: [ 'uri' ],
	reject: true
});

const callUpdateSub = rpc.declare({
	object: 'luci.breakfree',
	method: 'update_subscription',
	params: [ 'id', 'apply' ],
	reject: true
});

const callKeygen = rpc.declare({
	object: 'luci.breakfree',
	method: 'keygen',
	params: [ 'kind' ],
	reject: true
});

const PROTO_LABELS = {
	hysteria2: 'Hysteria2',
	vless: 'VLESS',
	vmess: 'VMess',
	trojan: 'Trojan',
	shadowsocks: 'Shadowsocks',
	tuic: 'TUIC v5',
	anytls: 'AnyTLS',
	naive: 'NaiveProxy',
	wireguard: 'WireGuard',
	amneziawg: 'AmneziaWG',
	http: 'HTTP',
	socks: 'SOCKS5'
};

const NODE_PROTOS = [
	[ 'hysteria2', 'Hysteria2' ],
	[ 'vless', 'VLESS' ],
	[ 'vmess', 'VMess' ],
	[ 'trojan', 'Trojan' ],
	[ 'shadowsocks', 'Shadowsocks' ],
	[ 'tuic', 'TUIC v5 (sing-box)' ],
	[ 'anytls', 'AnyTLS (sing-box)' ],
	[ 'naive', 'NaiveProxy (sing-box)' ],
	[ 'wireguard', 'WireGuard' ],
	[ 'amneziawg', 'AmneziaWG' ],
	[ 'http', 'HTTP / HTTPS' ],
	[ 'socks', 'SOCKS5' ]
];

const PAGE_SIZE = 25;
const TEST_METHOD_KEY = 'breakfree.nodeTestMethod';
const UDP_ONLY_PROTOS = new Set([ 'hysteria2', 'tuic', 'wireguard', 'amneziawg' ]);

function loadTestMethod() {
	try {
		const v = window.localStorage.getItem(TEST_METHOD_KEY);
		if (v === 'urltest' || v === 'tcp' || v === 'icmp') return v;
	}
	catch (e) {}
	return 'urltest';
}

function saveTestMethod(m) {
	try {
		window.localStorage.setItem(TEST_METHOD_KEY, m);
	}
	catch (e) {}
}

function closeMenus(except) {
	for (const m of document.querySelectorAll('.bf .bf-menu[open]')) {
		if (m !== except) m.removeAttribute('open');
	}
}

function makeSecretField(val, placeholder) {
	const inp = E('input', {
		'type': 'password',
		'value': val || '',
		'placeholder': placeholder || '',
		'autocomplete': 'off'
	});
	const revBtn = E('button', {
		'type': 'button',
		'class': 'btn bf-btn-sm',
		'click': () => {
			const hidden = inp.type === 'password';
			inp.type = hidden ? 'text' : 'password';
			revBtn.textContent = hidden ? _('Hide') : _('Show');
		}
	}, [ bf.text(_('Show')) ]);
	return { inp, row: E('div', { 'class': 'bf-secret-row' }, [ inp, revBtn ]) };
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
		const sbCaps = stData?.live?.cores?.['sing-box'] || {};
		const naiveMissing = !sbCaps.naive_outbound;

		const regionCache = {};
		const regionDom = {};
		const latencyCache = {}; // { [sid]: { [method]: { loading, res, ts } } }
		const latencyDom = {};
		const balCache = {};
		const selectedIds = new Set();
		let testMethod = loadTestMethod(); // 'urltest' | 'tcp' | 'icmp'
		let sortMode = 'default'; // 'default' | 'latency'
		let batchState = null; // { jobId, cancel: false, done, total }
		let activeTab = (window.location.hash === '#balancers') ? 'balancers'
			: ((window.location.hash === '#subs') ? 'subs' : 'nodes');
		let activeGroup = null; // 'custom' | 'sub:<id>' | 'grp:<name>' | 'all' (only when searching all)
		let searchQuery = '';
		let visibleLimit = PAGE_SIZE;

		const getAllNodes = () => bf.allNodes(uci, stData);

		const METHOD_LABELS = { urltest: 'URLTest', tcp: _('TCP ping'), icmp: _('ICMP ping') };
		const getLatEntry = (sid, method) => (latencyCache[sid] && latencyCache[sid][method || testMethod]) || null;

		const renderLatencyCell = (sid, proto) => {
			const m = testMethod;
			if (m === 'tcp' && UDP_ONLY_PROTOS.has(String(proto || '').toLowerCase())) {
				return E('span', {
					'class': 'bf-ms-na',
					'title': _('UDP-only protocol (use URLTest or ICMP)')
				}, [ bf.text('—') ]);
			}
			const entry = getLatEntry(sid, m);
			const tipBase = _('Test latency (%s)').format(METHOD_LABELS[m] || 'URLTest');
			if (!entry) {
				return E('button', {
					'type': 'button',
					'class': 'bf-cell-link',
					'title': tipBase,
					'click': () => runSingleLatency(sid, m)
				}, [ bf.text(_('Test')) ]);
			}
			if (entry.loading) {
				return E('span', { 'class': 'bf-meta' }, [ bf.text('...') ]);
			}
			const r = entry.res || {};
			if (r.ok) {
				const ms = r.rtt_ms;
				const cls = (ms == null || ms < 150) ? 'bf-ms-ok' : (ms < 350 ? 'bf-ms-warn' : 'bf-ms-bad');
				const lbl = ms != null ? _('%d ms').format(ms) : _('OK', 'breakfree');
				return E('button', {
					'type': 'button',
					'class': 'bf-cell-link ' + cls,
					'title': `${METHOD_LABELS[m] || 'URLTest'} · ${_('Click to re-check')}`,
					'click': () => runSingleLatency(sid, m)
				}, [ bf.text(lbl) ]);
			}
			if (r.unsupported) {
				return E('span', {
					'class': 'bf-ms-na',
					'title': r.error || _('Unsupported')
				}, [ bf.text('—') ]);
			}
			return E('button', {
				'type': 'button',
				'class': 'bf-cell-link bf-ms-bad',
				'title': `${r.error || _('Timeout')} (${_('Click to re-check')})`,
				'click': () => runSingleLatency(sid, m)
			}, [ bf.text(_('Timeout')) ]);
		};

		const updateLatencySlot = (sid) => {
			const slot = latencyDom[sid];
			if (!slot) return;
			const proto = slot.getAttribute('data-proto') || '';
			dom.content(slot, [ renderLatencyCell(sid, proto) ]);
		};

		const runSingleLatency = (sid, method) => {
			const m = method || testMethod;
			if (!latencyCache[sid]) latencyCache[sid] = {};
			latencyCache[sid][m] = { loading: true };
			updateLatencySlot(sid);
			return bf.callTestNode(sid, m).then((res) => {
				latencyCache[sid][m] = { loading: false, res, ts: Date.now() };
				if (res) bf.setNodeLatency(sid, res, m);
				updateLatencySlot(sid);
			}).catch((e) => {
				latencyCache[sid][m] = { loading: false, res: { ok: false, method: m, error: e.message || String(e) }, ts: Date.now() };
				updateLatencySlot(sid);
			});
		};

		const renderRegionCell = (sid) => {
			const entry = regionCache[sid];
			if (!entry) {
				return E('button', {
					'type': 'button',
					'class': 'bf-cell-link',
					'click': () => runRegionCheck(sid)
				}, [ bf.text(_('Check')) ]);
			}
			if (entry.loading) {
				return E('span', { 'class': 'bf-meta' }, [ bf.text(_('Checking...')) ]);
			}
			return bf.renderRegionStack(entry.res, { onRetry: () => runRegionCheck(sid) });
		};

		const updateRegionSlot = (sid) => {
			const slot = regionDom[sid];
			if (!slot) return;
			dom.content(slot, [ renderRegionCell(sid) ]);
		};

		const root = E('div', { 'class': 'bf' });
		const headActions = E('div', { 'class': 'bf-row bf-nodes-actions' });
		const subtabsEl = E('div', { 'class': 'bf-subtabs', 'role': 'tablist' });
		const feedbackEl = bf.feedback('');
		const bodySlot = E('div');

		const pendingBar = bf.createPendingBar(uci, {
			status: stData,
			feedbackEl,
			onApplied: (st) => {
				if (st) stData = st;
				renderAll();
			},
			onReverted: () => {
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

		const commitImmediate = (msg, mutateFn) => {
			feedbackEl.textContent = msg || _('Applying changes...');
			return bf.commitUci(uci, { mutate: mutateFn, reload: true, fetchStatus: true })
				.then((st) => {
					if (st) stData = st;
					const res = bf.describeApplyResult(st);
					feedbackEl.textContent = res.message;
					if (res.ok)
						setTimeout(() => { if (feedbackEl.textContent === res.message) feedbackEl.textContent = ''; }, 3000);
					return pendingBar.refresh().then(renderAll);
				})
				.catch((e) => {
					feedbackEl.textContent = e.message || String(e);
					renderAll();
				});
		};

		const runRegionCheck = (nodeId) => {
			regionCache[nodeId] = { loading: true };
			updateRegionSlot(nodeId);
			bf.callProbe(nodeId, true).then((res) => {
				regionCache[nodeId] = { loading: false, res, checkedAt: Date.now() };
				if (res) bf.setNodeLatency(nodeId, res, 'urltest');
				updateRegionSlot(nodeId);
			}).catch((e) => {
				regionCache[nodeId] = { loading: false, res: { ok: false, error: e.message || String(e) }, checkedAt: Date.now() };
				updateRegionSlot(nodeId);
			});
		};

		const updatingSubs = new Set();

		const triggerSubUpdate = (subSec, btnEl) => {
			const sid = subSec['.name'];
			if (updatingSubs.has(sid)) return;
			updatingSubs.add(sid);
			if (btnEl) btnEl.disabled = true;
			const subLabel = subSec.name || sid;
			let activeJobId = null;
			let cancelling = false;

			const renderSubProgress = (text, canCancel) => {
				if (cancelling) return;
				const kids = [ bf.text(`${subLabel}: ${text}`) ];
				if (activeJobId && canCancel) {
					kids.push(E('button', {
						'type': 'button',
						'class': 'bf-link-btn',
						'click': () => {
							cancelling = true;
							bf.callJobCancel(activeJobId).catch(() => {});
							dom.content(feedbackEl, [ bf.text(_('%s: cancelling...').format(subLabel)) ]);
						}
					}, [ bf.text(_('Cancel')) ]));
				}
				dom.content(feedbackEl, [ E('span', { 'class': 'bf-row', 'style': 'gap:8px;' }, kids) ]);
			};

			dom.content(feedbackEl, [ bf.text(_('Updating "%s"...').format(subLabel)) ]);

			bf.runBgJob('update_subscription', { id: sid, apply: true }, {
				pollMs: 500,
				timeoutMs: 450000,
				cancelOnTimeout: true,
				onStart: (job) => {
					activeJobId = job.id;
					if (cancelling) {
						bf.callJobCancel(job.id).catch(() => {});
						return;
					}
					renderSubProgress(_('Downloading subscription...'), true);
				},
				onProgress: (st) => {
					if (cancelling) return;
					renderSubProgress(bf.formatSubJobProgress(st, _('Updating...')), st.cancellable !== false);
				}
			}).then((res) => {
				if (!res?.ok) {
					feedbackEl.textContent = res?.error || _('Subscription update failed.');
				}
				else {
					let msg = _('%s: %d added, %d updated, %d removed (%d total).').format(
						subLabel, res.added || 0, res.changed || 0, res.removed || 0, res.total || 0
					);
					if (res.liveness && res.liveness.tested > 0) {
						msg += ' ' + _('%s: %d of %d passed.').format(
							bf.formatSubLivenessMethod(res.liveness.method),
							res.liveness.passed || 0,
							res.liveness.tested || 0
						);
					}
					feedbackEl.textContent = msg;
				}
			}).catch((e) => {
				if (e?.cancelled)
					feedbackEl.textContent = _('%s: update cancelled.').format(subLabel);
				else
					feedbackEl.textContent = e.message || String(e);
			}).then(() => {
				updatingSubs.delete(sid);
				return Promise.all([ uci.load('breakfree'), bf.callStatus() ]).then(([ , fresh ]) => {
					if (fresh) stData = fresh;
					renderAll();
				}).catch(() => {});
			}).finally(() => {
				updatingSubs.delete(sid);
				if (btnEl) btnEl.disabled = false;
			});
		};

		const openNodeModal = (sid, preloaded) => {
			if (sid && !preloaded && !uci.get('breakfree', sid)) {
				feedbackEl.textContent = _('Loading node...');
				bf.callGetNode(sid).then((r) => {
					feedbackEl.textContent = '';
					if (!r?.ok || !r.node) {
						feedbackEl.textContent = r?.error || _('Could not load node.');
						return;
					}
					openNodeModal(sid, r.node);
				}).catch((e) => {
					feedbackEl.textContent = e.message || String(e);
				});
				return;
			}
			const isNew = !sid;
			const cur = sid ? (preloaded || uci.get('breakfree', sid) || {}) : {};
			const allNodes = getAllNodes();
			const existingGroups = Array.from(new Set(
				allNodes.map((n) => (n.group || '').trim()).filter(Boolean)
			)).sort();

			const nameInp = E('input', { 'type': 'text', 'value': cur.name || '', 'placeholder': _('e.g. 🇫🇮 Finland HY2') });
			const enabledChk = E('input', { 'type': 'checkbox', 'checked': (isNew || cur.enabled !== '0') ? 'checked' : null });
			const protoSel = E('select', {}, NODE_PROTOS.map(([ v, l ]) => E('option', {
				'value': v,
				'selected': (cur.protocol || 'vless') === v ? 'selected' : null
			}, [ bf.text(l) ])));
			const addrInp = E('input', { 'type': 'text', 'value': cur.address || '', 'placeholder': 'server.example.net' });
			const portInp = E('input', { 'type': 'number', 'value': cur.port || '443', 'min': '1', 'max': '65535' });
			const sniInp = E('input', { 'type': 'text', 'value': cur.sni || '', 'placeholder': _('Defaults to server address') });

			const uuidSec = makeSecretField(cur.uuid, 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx');
			const passSec = makeSecretField(cur.password, '');
			const userInp = E('input', { 'type': 'text', 'value': cur.username || '' });
			const methodSel = E('select', {}, [
				'2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305',
				'aes-256-gcm', 'aes-128-gcm', 'chacha20-ietf-poly1305', 'none'
			].map((m) => E('option', { 'value': m, 'selected': (cur.method || '2022-blake3-aes-128-gcm') === m ? 'selected' : null }, [ bf.text(m) ])));
			const vmessSecSel = E('select', {}, [ 'auto', 'aes-128-gcm', 'chacha20-poly1305', 'zero', 'none' ].map((m) => E('option', {
				'value': m, 'selected': (cur.vmess_security || 'auto') === m ? 'selected' : null
			}, [ bf.text(m) ])));

			// WireGuard essential fields
			const wgPrivSec = makeSecretField(cur.wg_private_key, '');
			const wgPubInp = E('input', { 'type': 'text', 'value': cur.wg_public_key || '', 'placeholder': _('Server WireGuard public key') });
			const wgAddrInp = E('input', { 'type': 'text', 'value': cur.wg_address || '10.0.0.2/32', 'placeholder': '10.0.0.2/32, fd00::2/128' });
			const wgPskSec = makeSecretField(cur.wg_preshared_key, _('Optional'));
			const wgResvInp = E('input', { 'type': 'text', 'value': cur.wg_reserved || '', 'placeholder': _('e.g. 0,0,0') });
			const wgMtuInp = E('input', { 'type': 'number', 'value': cur.wg_mtu || '1280', 'min': '576', 'max': '1500' });
			const wgKeepaliveInp = E('input', { 'type': 'text', 'inputmode': 'numeric', 'value': cur.wg_keepalive || '', 'placeholder': _('Optional (seconds, e.g. 25)') });
			const wgNoKernelChk = E('input', { 'type': 'checkbox', 'checked': cur.wg_no_kernel_tun === '1' ? 'checked' : null });

			// AmneziaWG
			const isWarp = cur.warp === '1';
			const initMask = cur.awg_mask || (isWarp ? 'auto' : ((cur.awg_params || isNew) ? 'custom' : 'none'));
			const awgMaskSel = E('select', {}, awg.masks(isWarp && initMask !== 'none').map(([ v, l ]) => E('option', {
				'value': v, 'selected': initMask === v ? 'selected' : null
			}, [ bf.text(l) ])));
			const awgParamsInp = E('textarea', { 'rows': 5, 'spellcheck': 'false', 'class': 'bf-mono', 'placeholder': 'Jc = 4\nJmin = 40\nJmax = 70' });
			awgParamsInp.value = cur.awg_params || '';
			const wgDnsInp = E('input', { 'type': 'text', 'value': cur.wg_dns || '', 'placeholder': '1.1.1.1' });
			const awgNotice = awg.installedIn(stData) ? E('span') : awg.installNotice(() => { awgNotice.remove(); });

			// Security & Transport
			const initProto = cur.protocol || 'vless';
			const initSec = cur.security || (initProto === 'vless' ? 'reality' : ((initProto === 'vmess' || initProto === 'http') ? 'none' : 'tls'));
			const secSel = E('select', {}, [
				E('option', { 'value': 'reality', 'selected': initSec === 'reality' ? 'selected' : null }, [ bf.text('REALITY') ]),
				E('option', { 'value': 'tls', 'selected': initSec === 'tls' ? 'selected' : null }, [ bf.text('TLS') ]),
				E('option', { 'value': 'none', 'selected': initSec === 'none' ? 'selected' : null }, [ bf.text(_('None')) ])
			]);
			const trSel = E('select', {}, [
				E('option', { 'value': 'tcp', 'selected': (cur.transport || 'tcp') === 'tcp' ? 'selected' : null }, [ bf.text('TCP') ]),
				E('option', { 'value': 'ws', 'selected': cur.transport === 'ws' ? 'selected' : null }, [ bf.text('WebSocket') ]),
				E('option', { 'value': 'grpc', 'selected': cur.transport === 'grpc' ? 'selected' : null }, [ bf.text('gRPC') ]),
				E('option', { 'value': 'httpupgrade', 'selected': cur.transport === 'httpupgrade' ? 'selected' : null }, [ bf.text('HTTPUpgrade') ]),
				E('option', { 'value': 'xhttp', 'selected': cur.transport === 'xhttp' ? 'selected' : null }, [ bf.text('XHTTP (xray)') ])
			]);
			const tcpHeaderSel = E('select', {}, [
				E('option', { 'value': '', 'selected': !cur.tcp_header_type ? 'selected' : null }, [ bf.text(_('None')) ]),
				E('option', { 'value': 'http', 'selected': cur.tcp_header_type === 'http' ? 'selected' : null }, [ bf.text('HTTP') ])
			]);
			const flowOpts = [ '', 'xtls-rprx-vision', 'xtls-rprx-vision-udp443' ];
			if (cur.flow && !flowOpts.includes(cur.flow)) flowOpts.push(cur.flow);
			const flowInp = E('select', {}, flowOpts.map((fv) => E('option', {
				'value': fv, 'selected': (cur.flow || '') === fv ? 'selected' : null
			}, [ bf.text(fv || _('None')) ])));
			const vlessEncSec = makeSecretField(cur.vless_encryption, _('none (or xray 26+ post-quantum encryption)'));
			const fpListId = 'bf-utls-fp-dl';
			const fpInp = E('input', { 'type': 'text', 'list': fpListId, 'value': cur.fingerprint || '', 'placeholder': 'chrome' });
			const fpDl = E('datalist', { 'id': fpListId }, [
				'chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq', 'random', 'randomized'
			].map((f) => E('option', { 'value': f })));
			const alpnInp = E('input', { 'type': 'text', 'value': cur.alpn || '', 'placeholder': 'h2,http/1.1' });
			const pinInp = E('input', { 'type': 'text', 'value': cur.pin_sha256 || '', 'placeholder': _('64-hex SHA-256 certificate pin (optional)') });
			const verifyNameInp = E('input', { 'type': 'text', 'value': cur.tls_verify_name || '', 'placeholder': _('Optional peer cert domain (xray vcn)') });
			const echInp = E('input', { 'type': 'text', 'value': cur.ech_config || '', 'placeholder': _('Optional base64 ECH config list') });
			const disSniChk = E('input', { 'type': 'checkbox', 'checked': cur.disable_sni === '1' ? 'checked' : null });
			const pbkInp = E('input', { 'type': 'text', 'value': cur.reality_pbk || '' });
			const sidInp = E('input', { 'type': 'text', 'value': cur.reality_sid || '' });
			const spxInp = E('input', { 'type': 'text', 'value': cur.reality_spx || '', 'placeholder': _('Optional (e.g. /)') });
			const pqvInp = E('input', { 'type': 'text', 'value': cur.reality_pqv || '', 'placeholder': _('Optional ML-DSA-65 verify key (xray 26+)') });
			const wsPathInp = E('input', { 'type': 'text', 'value': cur.ws_path || '/' });
			const wsHostInp = E('input', { 'type': 'text', 'value': cur.ws_host || '' });
			const wsEdInp = E('input', { 'type': 'number', 'value': cur.ws_max_early_data || '', 'min': '0', 'placeholder': _('Optional (e.g. 2048)') });
			const wsEdHdrInp = E('input', { 'type': 'text', 'value': cur.ws_early_header || '', 'placeholder': 'Sec-WebSocket-Protocol' });
			const wsHbInp = E('input', { 'type': 'number', 'value': cur.ws_heartbeat || '', 'min': '0', 'placeholder': _('Optional (seconds)') });
			const grpcInp = E('input', { 'type': 'text', 'value': cur.grpc_service || '' });
			const grpcMultiChk = E('input', { 'type': 'checkbox', 'checked': cur.grpc_multi_mode === '1' ? 'checked' : null });
			const grpcAuthInp = E('input', { 'type': 'text', 'value': cur.grpc_authority || '', 'placeholder': _('Optional authority') });
			const grpcIdleInp = E('input', { 'type': 'number', 'value': cur.grpc_idle_timeout || '', 'min': '0', 'placeholder': '60' });
			const grpcHealthInp = E('input', { 'type': 'number', 'value': cur.grpc_health_timeout || '', 'min': '0', 'placeholder': '20' });
			const grpcWinInp = E('input', { 'type': 'number', 'value': cur.grpc_initial_window || '', 'min': '0', 'placeholder': _('Optional (bytes)') });
			const xhttpHostInp = E('input', { 'type': 'text', 'value': cur.xhttp_host || '' });
			const xhttpPathInp = E('input', { 'type': 'text', 'value': cur.xhttp_path || '/' });
			const xhttpModeSel = E('select', {}, [ 'auto', 'packet-up', 'stream-up', 'stream-one' ].map((m) => E('option', {
				'value': m, 'selected': (cur.xhttp_mode || 'auto') === m ? 'selected' : null
			}, [ bf.text(m) ])));
			const xhttpExtraInp = E('textarea', { 'rows': 3, 'placeholder': '{"scMaxEachPostBytes": 1000000}' }, [ bf.text(cur.xhttp_extra || '') ]);

			// Performance & Protocol extras
			const upInp = E('input', { 'type': 'number', 'value': cur.up_mbps || '', 'min': '0', 'placeholder': _('Auto (BBR)') });
			const downInp = E('input', { 'type': 'number', 'value': cur.down_mbps || '', 'min': '0', 'placeholder': _('Auto (BBR)') });
			const obfsTypeSel = E('select', {}, [
				E('option', { 'value': '' }, [ bf.text(_('None')) ]),
				E('option', { 'value': 'salamander', 'selected': cur.obfs_type === 'salamander' ? 'selected' : null }, [ bf.text('Salamander') ])
			]);
			const obfsPass = makeSecretField(cur.obfs_password, '');
			const hopPortsInp = E('input', { 'type': 'text', 'value': cur.hop_ports || '', 'placeholder': '20000-30000' });
			const hopIntInp = E('input', { 'type': 'text', 'value': cur.hop_interval || '', 'placeholder': '30s' });
			const hy2CcSel = E('select', {}, [
				[ '', _('Default (auto)') ], [ 'bbr', 'BBR' ], [ 'brutal', 'Brutal' ], [ 'force-brutal', 'Force Brutal' ]
			].map(([ v, l ]) => E('option', { 'value': v, 'selected': (cur.hy2_congestion || '') === v ? 'selected' : null }, [ bf.text(l) ])));
			const hy2BbrSel = E('select', {}, [
				[ '', _('Default') ], [ 'standard', _('Standard') ], [ 'conservative', _('Conservative') ], [ 'aggressive', _('Aggressive') ]
			].map(([ v, l ]) => E('option', { 'value': v, 'selected': (cur.hy2_bbr_profile || '') === v ? 'selected' : null }, [ bf.text(l) ])));
			const hy2IdleInp = E('input', { 'type': 'number', 'value': cur.hy2_idle_timeout || '', 'min': '0', 'placeholder': '30' });
			const hy2KeepInp = E('input', { 'type': 'number', 'value': cur.hy2_keepalive || '', 'min': '0', 'placeholder': '10' });
			const mtuDiscChk = E('input', { 'type': 'checkbox', 'checked': cur.disable_mtu_discovery === '1' ? 'checked' : null });
			const ccSel = E('select', {}, [ 'bbr', 'cubic', 'new_reno' ].map((c) => E('option', {
				'value': c, 'selected': (cur.congestion_control || 'bbr') === c ? 'selected' : null
			}, [ bf.text(c.toUpperCase()) ])));
			const udpModeSel = E('select', {}, [ 'native', 'quic' ].map((c) => E('option', {
				'value': c, 'selected': (cur.udp_relay_mode || 'native') === c ? 'selected' : null
			}, [ bf.text(c) ])));
			const tuicZeroRttChk = E('input', { 'type': 'checkbox', 'checked': cur.tuic_zero_rtt === '1' ? 'checked' : null });
			const tuicHbInp = E('input', { 'type': 'text', 'value': cur.tuic_heartbeat || '', 'placeholder': '10s' });
			const anyIdleChkInp = E('input', { 'type': 'text', 'value': cur.anytls_idle_check || '', 'placeholder': '30s' });
			const anyIdleToInp = E('input', { 'type': 'text', 'value': cur.anytls_idle_timeout || '', 'placeholder': '30s' });
			const anyMinIdleInp = E('input', { 'type': 'number', 'value': cur.anytls_min_idle || '', 'min': '0', 'placeholder': '0' });
			const naiveConcInp = E('input', { 'type': 'number', 'value': cur.insecure_concurrency || '', 'min': '0', 'placeholder': '0' });
			const naiveQuicChk = E('input', { 'type': 'checkbox', 'checked': cur.naive_quic === '1' ? 'checked' : null });
			const naiveQuicCcSel = E('select', {}, [
				[ '', _('Default') ], [ 'bbr', 'BBR' ], [ 'bbr2', 'BBRv2' ], [ 'cubic', 'Cubic' ], [ 'reno', 'Reno' ]
			].map(([ v, l ]) => E('option', { 'value': v, 'selected': (cur.naive_quic_cc || '') === v ? 'selected' : null }, [ bf.text(l) ])));
			const ssPlugInp = E('input', { 'type': 'text', 'value': cur.ss_plugin || '', 'placeholder': _('e.g. obfs-local or v2ray-plugin') });
			const ssPlugOptsInp = E('input', { 'type': 'text', 'value': cur.ss_plugin_opts || '', 'placeholder': 'obfs=http;obfs-host=example.com' });
			const uotVerSel = E('select', {}, [
				[ '2', 'v2' ], [ '1', 'v1' ]
			].map(([ v, l ]) => E('option', { 'value': v, 'selected': (cur.uot_version || '2') === v ? 'selected' : null }, [ bf.text(l) ])));
			const socksVerSel = E('select', {}, [ '5', '4a', '4' ].map((v) => E('option', {
				'value': v, 'selected': (cur.socks_version || '5') === v ? 'selected' : null
			}, [ bf.text('SOCKS' + v) ])));
			const httpHeadersInp = E('textarea', { 'rows': 2, 'placeholder': '{"X-Header": "value"}' }, [ bf.text(cur.http_headers || '') ]);
			const vmessPadChk = E('input', { 'type': 'checkbox', 'checked': cur.vmess_global_padding === '1' ? 'checked' : null });
			const vmessAuthLenChk = E('input', { 'type': 'checkbox', 'checked': cur.vmess_auth_len === '1' ? 'checked' : null });
			const pktEncSel = E('select', {}, [
				[ '', _('Default') ], [ 'xudp', 'XUDP' ], [ 'packetaddr', 'PacketAddr' ]
			].map(([ v, l ]) => E('option', { 'value': v, 'selected': (cur.packet_encoding || '') === v ? 'selected' : null }, [ bf.text(l) ])));
			const uotChk = E('input', { 'type': 'checkbox', 'checked': cur.udp_over_tcp === '1' ? 'checked' : null });
			const muxChk = E('input', { 'type': 'checkbox', 'checked': cur.mux === '1' ? 'checked' : null });
			const muxConcInp = E('input', { 'type': 'number', 'value': cur.mux_concurrency || '', 'min': '1', 'max': '128', 'placeholder': '8' });
			const muxXudpConcInp = E('input', { 'type': 'number', 'value': cur.mux_xudp_concurrency || '', 'min': '0', 'max': '128', 'placeholder': '16' });
			const muxUdp443Sel = E('select', {}, [
				[ '', _('Default (reject)') ], [ 'reject', 'reject' ], [ 'allow', 'allow' ], [ 'skip', 'skip' ]
			].map(([ v, l ]) => E('option', { 'value': v, 'selected': (cur.mux_xudp_udp443 || '') === v ? 'selected' : null }, [ bf.text(l) ])));
			const muxProtoSel = E('select', {}, [ 'h2mux', 'smux', 'yamux' ].map((v) => E('option', {
				'value': v, 'selected': (cur.mux_protocol || 'h2mux') === v ? 'selected' : null
			}, [ bf.text(v) ])));
			const muxPadChk = E('input', { 'type': 'checkbox', 'checked': cur.mux_padding === '1' ? 'checked' : null });
			const fragChk = E('input', { 'type': 'checkbox', 'checked': cur.tls_fragment === '1' ? 'checked' : null });
			const insecChk = E('input', { 'type': 'checkbox', 'checked': cur.insecure === '1' ? 'checked' : null });

			// Socket & Happy Eyeballs
			const heChk = E('input', { 'type': 'checkbox', 'checked': cur.happy_eyeballs === '1' ? 'checked' : null });
			const heDelayInp = E('input', { 'type': 'number', 'value': cur.he_try_delay_ms || '', 'min': '0', 'placeholder': '250' });
			const heInterleaveInp = E('input', { 'type': 'number', 'value': cur.he_interleave || '', 'min': '1', 'placeholder': '2' });
			const heMaxTryInp = E('input', { 'type': 'number', 'value': cur.he_max_concurrent_try || '', 'min': '1', 'placeholder': '4' });
			const heV6Chk = E('input', { 'type': 'checkbox', 'checked': cur.he_prioritize_ipv6 === '1' ? 'checked' : null });
			const tfoChk = E('input', { 'type': 'checkbox', 'checked': cur.tcp_fast_open === '1' ? 'checked' : null });
			const mptcpChk = E('input', { 'type': 'checkbox', 'checked': cur.tcp_mptcp === '1' ? 'checked' : null });
			const udpFragChk = E('input', { 'type': 'checkbox', 'checked': cur.udp_fragment === '1' ? 'checked' : null });
			const kaIntInp = E('input', { 'type': 'number', 'value': cur.tcp_keepalive_interval || '', 'min': '0', 'placeholder': _('Optional (seconds)') });
			const kaIdleInp = E('input', { 'type': 'number', 'value': cur.tcp_keepalive_idle || '', 'min': '0', 'placeholder': _('Optional (seconds)') });
			const tcpToInp = E('input', { 'type': 'number', 'value': cur.tcp_user_timeout || '', 'min': '0', 'placeholder': _('Optional (ms)') });
			const tcpCcSel = E('select', {}, [
				[ '', _('System default') ], [ 'bbr', 'BBR' ], [ 'cubic', 'Cubic' ]
			].map(([ v, l ]) => E('option', { 'value': v, 'selected': (cur.tcp_congestion || '') === v ? 'selected' : null }, [ bf.text(l) ])));

			// Routing & Group
			const coreSel = E('select', {}, [
				E('option', { 'value': 'auto', 'selected': (cur.core || 'auto') === 'auto' ? 'selected' : null }, [ bf.text(_('Automatic')) ]),
				E('option', { 'value': 'xray', 'selected': cur.core === 'xray' ? 'selected' : null }, [ bf.text('xray-core') ]),
				E('option', { 'value': 'sing-box', 'selected': cur.core === 'sing-box' ? 'selected' : null }, [ bf.text('sing-box') ])
			]);
			const dsSel = E('select', {}, [
				[ 'UseIPv4', _('IPv4 only (UseIPv4)') ],
				[ 'UseIPv4v6', _('IPv4 first, fallback IPv6 (UseIPv4v6)') ],
				[ 'UseIPv6v4', _('IPv6 first, fallback IPv4 (UseIPv6v4)') ],
				[ 'UseIP', _('IPv4 and IPv6 (UseIP)') ],
				[ 'UseIPv6', _('IPv6 only (UseIPv6)') ],
				[ 'AsIs', _('As is (do not pre-resolve)') ],
				[ 'ForceIP', _('Force IP (ForceIP)') ],
				[ 'ForceIPv4', _('Force IPv4 (ForceIPv4)') ],
				[ 'ForceIPv6', _('Force IPv6 (ForceIPv6)') ]
			].map(([ v, l ]) => E('option', { 'value': v, 'selected': (cur.domain_strategy || 'UseIPv4') === v ? 'selected' : null }, [ bf.text(l) ])));
			const detourSel = E('select', {}, [
				E('option', { 'value': '' }, [ bf.text(_('None (direct to server)')) ]),
				...allNodes.filter((n) => n['.name'] !== sid).map((n) => E('option', {
					'value': n['.name'],
					'selected': cur.detour === n['.name'] ? 'selected' : null
				}, [ bf.text(n.name || n['.name']) ]))
			]);
			const grpListId = 'bf-node-groups-dl';
			const groupInp = E('input', { 'type': 'text', 'list': grpListId, 'value': cur.group || '', 'placeholder': _('Optional (e.g. Home VPS)') });
			const groupDl = E('datalist', { 'id': grpListId }, existingGroups.map((g) => E('option', { 'value': g })));

			const naiveNotice = E('div', { 'class': 'bf-notice', 'data-tone': 'warn', 'style': 'display:none;' }, [
				bf.text(_('The installed sing-box build does not include NaiveProxy support. Install an extended sing-box build to use NaiveProxy nodes.'))
			]);
			const bridgeHelpEl = E('div', { 'class': 'bf-help', 'style': 'display:none;' });
			const missingCoreNotice = E('div', { 'class': 'bf-notice', 'data-tone': 'warn', 'style': 'display:none;' });

			// Essential fields
			const fAddrPort = E('div', { 'class': 'bf-field-row' }, [
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Server address')) ]), addrInp ]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Port')) ]), portInp ])
			]);
			const fUuid = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text('UUID') ]), uuidSec.row ]);
			const fPass = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Password')) ]), passSec.row ]);
			const fUser = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Username')) ]), userInp ]);
			const fMethod = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Cipher method')) ]), methodSel ]);
			const fSni = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('TLS server name (SNI)')) ]), sniInp ]);
			const fReality = E('div', { 'class': 'bf-field-row' }, [
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('REALITY public key')) ]), pbkInp ]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('REALITY short ID')) ]), sidInp ])
			]);
			const wgGenErr = E('div', { 'class': 'bf-meta', 'style': 'color:var(--bf-bad);' });
			const wgGenBtn = E('button', {
				'type': 'button',
				'class': 'btn bf-btn-sm',
				'click': () => {
					wgGenBtn.disabled = true;
					wgGenErr.textContent = '';
					callKeygen('wg').then((r) => {
						if (r?.private_key) wgPrivSec.inp.value = r.private_key;
						else wgGenErr.textContent = r?.error || _('Could not generate WireGuard key.');
					}).catch((e) => {
						wgGenErr.textContent = e.message || String(e);
					}).finally(() => { wgGenBtn.disabled = false; });
				}
			}, [ bf.text(_('Generate')) ]);
			wgPrivSec.row.appendChild(wgGenBtn);
			const fWgEssential = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Private key')) ]), wgPrivSec.row, wgGenErr ]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Peer public key')) ]), wgPubInp ]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Local interface address')) ]), wgAddrInp ])
			]);
			const fSecSel = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Security')) ]), secSel ]);

			const fAwgMask = awg.maskField(awgMaskSel);
			const fAwgParams = E('div', { 'class': 'bf-field' }, [
				E('label', {}, [ bf.text(_('AmneziaWG parameters')) ]),
				awgParamsInp,
				isWarp ? '' : bf.help(_('One per line, as in the config file of the server. Most of them must match the server.'))
			]);
			const fAwg = E('div', { 'class': 'bf-modal-form' }, [ awgNotice, fAwgMask, fAwgParams ]);
			const fWgDns = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('DNS inside the tunnel')) ]), wgDnsInp ]);
			const essentialWrap = E('div', { 'class': 'bf-modal-form' }, [
				fAddrPort, fUuid, fUser, fPass, fMethod, fSecSel, fSni, fReality, fWgEssential, fAwg
			]);

			// Level 2: Advanced options organized into conditional sub-groups
			const gTrHead = E('div', { 'class': 'bf-group-head' }, [ bf.text(_('Transport')) ]);
			const fTrSel = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Transport')) ]), trSel ]);
			const fTcpHdr = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('TCP header camouflage')) ]), tcpHeaderSel ]);
			const fWsEd = E('div', { 'class': 'bf-field-row' }, [
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Max early data')) ]), wsEdInp ]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Early data header')) ]), wsEdHdrInp ]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('WS heartbeat (s, xray)')) ]), wsHbInp ])
			]);
			const fWs = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Path')) ]), wsPathInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Host header')) ]), wsHostInp ])
				]),
				fWsEd
			]);
			const fGrpcMulti = E('label', { 'class': 'bf-check-label' }, [ grpcMultiChk, bf.text(_('gRPC multi-mode (xray)')) ]);
			const fGrpc = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('gRPC service name')) ]), grpcInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('gRPC authority')) ]), grpcAuthInp ])
				]),
				fGrpcMulti,
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Idle timeout (s)')) ]), grpcIdleInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Health check timeout (s)')) ]), grpcHealthInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Initial window size')) ]), grpcWinInp ])
				])
			]);
			const fXhttp = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('XHTTP host')) ]), xhttpHostInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('XHTTP path')) ]), xhttpPathInp ])
				]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('XHTTP mode')) ]), xhttpModeSel ]),
				E('div', { 'class': 'bf-field' }, [
					E('label', {}, [ bf.text(_('XHTTP extra JSON (optional)')) ]),
					xhttpExtraInp
				])
			]);
			const gTransport = E('div', { 'class': 'bf-modal-form' }, [ gTrHead, fTrSel, fTcpHdr, fWs, fGrpc, fXhttp ]);

			const gSecHead = E('div', { 'class': 'bf-group-head' }, [ bf.text(_('Security')) ]);
			const fVlessEncWrap = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('VLESS encryption (xray 26+)')) ]), vlessEncSec.row ]);
			const fFlow = E('div', { 'class': 'bf-field-row' }, [
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Flow')) ]), flowInp ]),
				fVlessEncWrap
			]);
			const fRealityPqvWrap = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('REALITY ML-DSA-65 verify (pqv)')) ]), pqvInp ]);
			const fRealityAdv = E('div', { 'class': 'bf-field-row' }, [
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('REALITY spiderX (spx)')) ]), spxInp ]),
				fRealityPqvWrap
			]);
			const fVmessSbOpts = E('div', { 'class': 'bf-row' }, [
				E('label', { 'class': 'bf-check-label' }, [ vmessPadChk, bf.text(_('Global padding (sing-box)')) ]),
				E('label', { 'class': 'bf-check-label' }, [ vmessAuthLenChk, bf.text(_('Authenticated length (sing-box)')) ])
			]);
			const fVmessSec = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('VMess cipher')) ]), vmessSecSel ]),
				fVmessSbOpts
			]);
			const fPktEnc = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('UDP packet encoding (sing-box)')) ]), pktEncSel ]);
			const fFpAlpn = E('div', { 'class': 'bf-field-row' }, [
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('uTLS fingerprint')) ]), fpInp, fpDl ]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text('ALPN') ]), alpnInp ])
			]);
			const fVerifyNameWrap = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Verify peer cert name (xray vcn)')) ]), verifyNameInp ]);
			const fTlsExtra = E('div', { 'class': 'bf-field-row' }, [
				fVerifyNameWrap,
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('ECH config list')) ]), echInp ])
			]);
			const fDisSni = E('label', { 'class': 'bf-check-label' }, [ disSniChk, bf.text(_('Disable SNI (sing-box)')) ]);
			const fFrag = E('div', {}, [
				E('label', { 'class': 'bf-check-label' }, [ fragChk, bf.text(_('TLS ClientHello fragmentation')) ]),
				bf.help(_('Splits outbound TLS handshake packets on direct proxy hops.'))
			]);
			const fPin = E('div', { 'class': 'bf-field' }, [
				E('label', {}, [ bf.text(_('Certificate SHA-256 pin (xray)')) ]),
				pinInp,
				bf.help(_('Used for self-signed TLS / Hysteria2 certificates under xray-core 26.2.6+.'))
			]);
			const fInsec = E('div', {}, [
				E('label', { 'class': 'bf-check-label' }, [ insecChk, bf.text(_('Allow insecure TLS (sing-box)')) ]),
				bf.help(_('Skips certificate verification on sing-box. On xray-core 26.2.6+, use a certificate SHA-256 pin instead.'))
			]);
			const gSecurity = E('div', { 'class': 'bf-modal-form' }, [ gSecHead, fFlow, fRealityAdv, fVmessSec, fPktEnc, fFpAlpn, fPin, fTlsExtra, fDisSni, fFrag, fInsec ]);

			const gPerfHead = E('div', { 'class': 'bf-group-head' }, [ bf.text(_('Performance & Protocol')) ]);
			const fHy2XrayOnly = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('QUIC congestion (xray)')) ]), hy2CcSel ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('BBR profile (xray)')) ]), hy2BbrSel ])
				]),
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('QUIC idle timeout (s, xray)')) ]), hy2IdleInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('QUIC keep-alive (s, xray)')) ]), hy2KeepInp ])
				]),
				E('label', { 'class': 'bf-check-label' }, [ mtuDiscChk, bf.text(_('Disable Path MTU discovery (xray)')) ])
			]);
			const fHy2 = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Upload bandwidth (Mbps)')) ]), upInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Download bandwidth (Mbps)')) ]), downInp ])
				]),
				bf.help(_('Leave bandwidth empty to use adaptive BBR without Brutal rate shaping.')),
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Obfuscation')) ]), obfsTypeSel ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Obfuscation password')) ]), obfsPass.row ])
				]),
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Port hopping range')) ]), hopPortsInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Hop interval')) ]), hopIntInp ])
				]),
				fHy2XrayOnly
			]);
			const fTuic = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Congestion control')) ]), ccSel ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('UDP relay mode')) ]), udpModeSel ])
				]),
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Heartbeat')) ]), tuicHbInp ]),
					E('div', { 'class': 'bf-field', 'style': 'justify-content:flex-end;' }, [
						E('label', { 'class': 'bf-check-label' }, [ tuicZeroRttChk, bf.text(_('0-RTT handshake')) ])
					])
				])
			]);
			const fAnytls = E('div', { 'class': 'bf-field-row' }, [
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Idle check interval')) ]), anyIdleChkInp ]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Idle session timeout')) ]), anyIdleToInp ]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Min idle sessions')) ]), anyMinIdleInp ])
			]);
			const fNaiveAdv = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Insecure concurrency')) ]), naiveConcInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('QUIC congestion control')) ]), naiveQuicCcSel ])
				]),
				E('label', { 'class': 'bf-check-label' }, [ naiveQuicChk, bf.text(_('Enable QUIC (HTTP/3)')) ])
			]);
			const fSsPlug = E('div', { 'class': 'bf-field-row' }, [
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('SIP003 plugin (sing-box)')) ]), ssPlugInp ]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Plugin options')) ]), ssPlugOptsInp ])
			]);
			const fSocksAdv = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('SOCKS version (sing-box)')) ]), socksVerSel ]);
			const fHttpHdrs = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Extra HTTP headers (JSON)')) ]), httpHeadersInp ]);
			const fWgNoKernel = E('label', { 'class': 'bf-check-label' }, [ wgNoKernelChk, bf.text(_('Userspace TUN / gVisor (xray noKernelTun)')) ]);
			const fWgResv = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Reserved bytes')) ]), wgResvInp ]);
			const fWgAdv = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Pre-shared key')) ]), wgPskSec.row ]),
				E('div', { 'class': 'bf-field-row' }, [
					fWgResv,
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text('MTU') ]), wgMtuInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Keep-alive (s)')) ]), wgKeepaliveInp ])
				]),
				fWgNoKernel
			]);
			const fUotVerWrap = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('UoT version (sing-box)')) ]), uotVerSel ]);
			const fUot = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [
						E('label', { 'class': 'bf-check-label' }, [ uotChk, bf.text(_('UDP over TCP (UoT)')) ]),
						bf.help(_('Tunnels UDP packets over TCP when your network restricts UDP.'))
					]),
					fUotVerWrap
				])
			]);
			const fMuxXray1 = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('XUDP max connections (xray)')) ]), muxXudpConcInp ]);
			const fMuxXray2 = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('XUDP UDP/443 (xray)')) ]), muxUdp443Sel ]);
			const fMuxSbRow = E('div', { 'class': 'bf-field-row' }, [
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Mux protocol (sing-box)')) ]), muxProtoSel ]),
				E('div', { 'class': 'bf-field', 'style': 'justify-content:flex-end;' }, [
					E('label', { 'class': 'bf-check-label' }, [ muxPadChk, bf.text(_('Mux padding (sing-box)')) ])
				])
			]);
			const fMuxDetails = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Max connections')) ]), muxConcInp ]),
					fMuxXray1,
					fMuxXray2
				]),
				fMuxSbRow
			]);
			const fMux = E('div', { 'class': 'bf-modal-form' }, [
				E('div', {}, [
					E('label', { 'class': 'bf-check-label' }, [ muxChk, bf.text(_('Enable connection multiplexing (Mux)')) ]),
					bf.help(_('Reuses a single TCP connection for multiple streams. Ignored when XTLS flow is set.'))
				]),
				fMuxDetails
			]);
			const gPerf = E('div', { 'class': 'bf-modal-form' }, [ gPerfHead, fHy2, fTuic, fAnytls, fNaiveAdv, fSsPlug, fSocksAdv, fHttpHdrs, fWgAdv, fWgDns, fUot, fMux ]);

			const fHeDetails = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Try delay (ms)')) ]), heDelayInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Interleave')) ]), heInterleaveInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Max concurrent tries')) ]), heMaxTryInp ])
				]),
				E('label', { 'class': 'bf-check-label' }, [ heV6Chk, bf.text(_('Prioritize IPv6')) ])
			]);
			const fHeSection = E('div', { 'class': 'bf-modal-form' }, [
				E('div', {}, [
					E('label', { 'class': 'bf-check-label' }, [ heChk, bf.text(_('Happy Eyeballs (xray)')) ]),
					bf.help(_('Races IPv4/IPv6 connections in parallel when connecting to dual-stack servers.'))
				]),
				fHeDetails
			]);
			const fUdpFragLbl = E('label', { 'class': 'bf-check-label' }, [ udpFragChk, bf.text(_('UDP fragment (sing-box)')) ]);
			const fXrayTcpOpts = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('TCP keep-alive interval (s)')) ]), kaIntInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('TCP keep-alive idle (s)')) ]), kaIdleInp ])
				]),
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('TCP user timeout (ms)')) ]), tcpToInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('TCP congestion (xray)')) ]), tcpCcSel ])
				])
			]);
			const gSocket = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-group-head' }, [ bf.text(_('Socket & Happy Eyeballs')) ]),
				fHeSection,
				E('div', { 'class': 'bf-row' }, [
					E('label', { 'class': 'bf-check-label' }, [ tfoChk, bf.text(_('TCP Fast Open (TFO)')) ]),
					E('label', { 'class': 'bf-check-label' }, [ mptcpChk, bf.text(_('Multipath TCP (MPTCP)')) ]),
					fUdpFragLbl
				]),
				fXrayTcpOpts
			]);

			const fEngine = E('div', { 'class': 'bf-field-row' }, [
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Proxy engine')) ]), coreSel ]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Address preference')) ]), dsSel ])
			]);
			const fDetour = E('div', { 'class': 'bf-field' }, [
				E('label', {}, [ bf.text(_('Pre-proxy (chain via node)')) ]),
				detourSel,
				bf.help(_('Connects to this server through another proxy node.'))
			]);
			const gRoute = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-group-head' }, [ bf.text(_('Routing')) ]),
				fEngine,
				E('div', { 'class': 'bf-field-row' }, [
					fDetour,
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Group')) ]),
						groupInp,
						groupDl,
						bf.help(_('Local group preserved across subscription updates.'))
					])
				])
			]);

			const advSummary = E('summary', {}, [ bf.text(_('Advanced options')) ]);
			const advDet = E('details', { 'class': 'bf-details' }, [
				advSummary,
				E('div', { 'class': 'bf-modal-form' }, [ gTransport, gSecurity, gPerf, gSocket, gRoute ])
			]);

			const buildDraft = () => {
				const p = protoSel.value;
				const isAwg = p === 'amneziawg';
				const hasTr = (p === 'vless' || p === 'vmess' || p === 'trojan');
				const hasSecChoice = (p === 'vless' || p === 'vmess' || p === 'trojan' || p === 'http');
				const secVal = hasSecChoice ? secSel.value : '';
				const isReality = ((p === 'vless' || p === 'trojan') && secVal === 'reality');
				const trVal = hasTr ? trSel.value : '';
				const usesWsFields = (hasTr && (trVal === 'ws' || trVal === 'httpupgrade' || (trVal === 'tcp' && tcpHeaderSel.value === 'http'))) || p === 'http';
				return {
					id: sid || 'preview',
					name: nameInp.value.trim() || 'Preview',
					protocol: p,
					core: coreSel.value,
					address: addrInp.value.trim(),
					port: portInp.value.trim(),
					domain_strategy: dsSel.value,
					sni: sniInp.value.trim(),
					alpn: alpnInp.value.trim(),
					pin_sha256: pinInp.value.trim(),
					tls_verify_name: verifyNameInp.value.trim(),
					ech_config: echInp.value.trim(),
					disable_sni: disSniChk.checked ? '1' : '0',
					disable_mtu_discovery: mtuDiscChk.checked ? '1' : '0',
					uuid: uuidSec.inp.value.trim(),
					username: userInp.value.trim(),
					password: passSec.inp.value.trim(),
					method: methodSel.value,
					vmess_security: vmessSecSel.value,
					vmess_global_padding: vmessPadChk.checked ? '1' : '0',
					vmess_auth_len: vmessAuthLenChk.checked ? '1' : '0',
					packet_encoding: pktEncSel.value,
					security: secVal,
					transport: trVal,
					tcp_header_type: (hasTr && trVal === 'tcp') ? tcpHeaderSel.value : '',
					flow: p === 'vless' ? flowInp.value.trim() : '',
					vless_encryption: p === 'vless' ? vlessEncSec.inp.value.trim() : '',
					fingerprint: fpInp.value.trim(),
					reality_pbk: isReality ? pbkInp.value.trim() : '',
					reality_sid: isReality ? sidInp.value.trim() : '',
					reality_spx: isReality ? spxInp.value.trim() : '',
					reality_pqv: isReality ? pqvInp.value.trim() : '',
					ws_path: usesWsFields ? wsPathInp.value.trim() : '',
					ws_host: usesWsFields ? wsHostInp.value.trim() : '',
					ws_max_early_data: (hasTr && trVal === 'ws') ? wsEdInp.value.trim() : '',
					ws_early_header: (hasTr && trVal === 'ws') ? wsEdHdrInp.value.trim() : '',
					ws_heartbeat: (hasTr && trVal === 'ws') ? wsHbInp.value.trim() : '',
					grpc_service: (hasTr && trVal === 'grpc') ? grpcInp.value.trim() : '',
					grpc_multi_mode: (hasTr && trVal === 'grpc' && grpcMultiChk.checked) ? '1' : '0',
					grpc_authority: (hasTr && trVal === 'grpc') ? grpcAuthInp.value.trim() : '',
					grpc_idle_timeout: (hasTr && trVal === 'grpc') ? grpcIdleInp.value.trim() : '',
					grpc_health_timeout: (hasTr && trVal === 'grpc') ? grpcHealthInp.value.trim() : '',
					grpc_initial_window: (hasTr && trVal === 'grpc') ? grpcWinInp.value.trim() : '',
					xhttp_host: (hasTr && trVal === 'xhttp') ? xhttpHostInp.value.trim() : '',
					xhttp_path: (hasTr && trVal === 'xhttp') ? xhttpPathInp.value.trim() : '',
					xhttp_mode: (hasTr && trVal === 'xhttp') ? xhttpModeSel.value : '',
					xhttp_extra: (hasTr && trVal === 'xhttp') ? xhttpExtraInp.value.trim() : '',
					up_mbps: upInp.value.trim(),
					down_mbps: downInp.value.trim(),
					obfs_type: obfsTypeSel.value,
					obfs_password: obfsPass.inp.value.trim(),
					hop_ports: hopPortsInp.value.trim(),
					hop_interval: hopIntInp.value.trim(),
					hy2_congestion: hy2CcSel.value,
					hy2_bbr_profile: hy2BbrSel.value,
					hy2_idle_timeout: hy2IdleInp.value.trim(),
					hy2_keepalive: hy2KeepInp.value.trim(),
					congestion_control: ccSel.value,
					udp_relay_mode: udpModeSel.value,
					tuic_zero_rtt: tuicZeroRttChk.checked ? '1' : '0',
					tuic_heartbeat: tuicHbInp.value.trim(),
					anytls_idle_check: anyIdleChkInp.value.trim(),
					anytls_idle_timeout: anyIdleToInp.value.trim(),
					anytls_min_idle: anyMinIdleInp.value.trim(),
					insecure_concurrency: naiveConcInp.value.trim(),
					naive_quic: naiveQuicChk.checked ? '1' : '0',
					naive_quic_cc: naiveQuicCcSel.value,
					ss_plugin: ssPlugInp.value.trim(),
					ss_plugin_opts: ssPlugOptsInp.value.trim(),
					uot_version: uotVerSel.value,
					socks_version: socksVerSel.value,
					http_headers: httpHeadersInp.value.trim(),
					udp_over_tcp: uotChk.checked ? '1' : '0',
					mux: muxChk.checked ? '1' : '0',
					mux_concurrency: muxConcInp.value.trim(),
					mux_xudp_concurrency: muxXudpConcInp.value.trim(),
					mux_xudp_udp443: muxUdp443Sel.value,
					mux_protocol: muxProtoSel.value,
					mux_padding: muxPadChk.checked ? '1' : '0',
					tls_fragment: fragChk.checked ? '1' : '0',
					insecure: insecChk.checked ? '1' : '0',
					happy_eyeballs: heChk.checked ? '1' : '0',
					he_try_delay_ms: heDelayInp.value.trim(),
					he_interleave: heInterleaveInp.value.trim(),
					he_max_concurrent_try: heMaxTryInp.value.trim(),
					he_prioritize_ipv6: heV6Chk.checked ? '1' : '0',
					tcp_fast_open: tfoChk.checked ? '1' : '0',
					tcp_mptcp: mptcpChk.checked ? '1' : '0',
					udp_fragment: udpFragChk.checked ? '1' : '0',
					tcp_keepalive_interval: kaIntInp.value.trim(),
					tcp_keepalive_idle: kaIdleInp.value.trim(),
					tcp_user_timeout: tcpToInp.value.trim(),
					tcp_congestion: tcpCcSel.value,
					detour: detourSel.value,
					group: groupInp.value.trim(),
					wg_private_key: wgPrivSec.inp.value.trim(),
					wg_public_key: wgPubInp.value.trim(),
					wg_preshared_key: wgPskSec.inp.value.trim(),
					wg_address: wgAddrInp.value.trim(),
					wg_reserved: wgResvInp.value.trim(),
					wg_mtu: wgMtuInp.value.trim(),
					wg_keepalive: wgKeepaliveInp.value.trim(),
					wg_no_kernel_tun: wgNoKernelChk.checked ? '1' : '0',
					wg_dns: wgDnsInp.value.trim(),
					warp: isWarp ? '1' : '0',
					awg_mask: isAwg ? awgMaskSel.value : '',
					awg_params: (isAwg && awgMaskSel.value === 'custom') ? awgParamsInp.value.trim() : '',
					json_mode: jsonSec.getMode(),
					custom_json: jsonSec.getJson()
				};
			};

			const jsonSec = bf.buildJsonConfigSection({
				mode: cur.json_mode || 'form',
				json: cur.custom_json || '',
				onValidate: () => bf.callValidateNode(buildDraft()),
				onModeChange: () => syncFields()
			});

			const countCustomized = () => {
				let c = 0;
				if (trSel.value !== 'tcp') c++;
				if (tcpHeaderSel.value) c++;
				if (flowInp.value.trim()) c++;
				if (vlessEncSec.inp.value.trim()) c++;
				if (fpInp.value.trim()) c++;
				if (alpnInp.value.trim()) c++;
				if (pinInp.value.trim()) c++;
				if (verifyNameInp.value.trim()) c++;
				if (echInp.value.trim()) c++;
				if (spxInp.value.trim()) c++;
				if (pqvInp.value.trim()) c++;
				if (xhttpExtraInp.value.trim()) c++;
				if (mtuDiscChk.checked) c++;
				if (fragChk.checked) c++;
				if (insecChk.checked) c++;
				if (muxChk.checked) c++;
				if (uotChk.checked) c++;
				if (obfsTypeSel.value) c++;
				if (hopPortsInp.value.trim()) c++;
				if (heChk.checked) c++;
				if (tfoChk.checked || mptcpChk.checked || udpFragChk.checked) c++;
				if (kaIntInp.value.trim() || kaIdleInp.value.trim() || tcpToInp.value.trim() || tcpCcSel.value) c++;
				if (coreSel.value !== 'auto') c++;
				if (dsSel.value !== 'UseIPv4') c++;
				if (detourSel.value) c++;
				if (groupInp.value.trim()) c++;
				return c;
			};

			const syncFields = () => {
				const p = protoSel.value;
				const isAwg = (p === 'amneziawg');
				const isWg = (isAwg || p === 'wireguard');
				const isCustom = !isAwg && jsonSec.getMode() === 'custom';
				essentialWrap.style.display = isCustom ? 'none' : '';
				naiveNotice.style.display = (!isCustom && p === 'naive' && naiveMissing) ? '' : 'none';

				const caps = stData?.live?.cores || {};
				const hasX = Boolean(caps.xray?.installed);
				const hasS = Boolean(caps['sing-box']?.installed);
				let showXray = true;
				let showSb = true;
				if (coreSel.value === 'xray') { showXray = true; showSb = false; }
				else if (coreSel.value === 'sing-box') { showXray = false; showSb = true; }
				else if (hasX && !hasS) { showXray = true; showSb = false; }
				else if (hasS && !hasX) { showXray = false; showSb = true; }
				if (p === 'naive' || p === 'tuic' || p === 'anytls') showSb = true;

				const hasTr = (p === 'vless' || p === 'vmess' || p === 'trojan');
				const hasTls = (p === 'hysteria2' || p === 'vless' || p === 'vmess' || p === 'trojan' || p === 'tuic' || p === 'anytls' || p === 'naive' || p === 'http');
				const hasSecChoice = (p === 'vless' || p === 'vmess' || p === 'trojan' || p === 'http');
				const tlsOn = hasTls && (!hasSecChoice || secSel.value !== 'none');
				const isReality = ((p === 'vless' || p === 'trojan') && secSel.value === 'reality');

				// Hide engine-incompatible options unless already selected
				const xhttpOpt = trSel.querySelector('option[value="xhttp"]');
				if (xhttpOpt) xhttpOpt.hidden = !showXray && trSel.value !== 'xhttp';
				const wsOpt = trSel.querySelector('option[value="ws"]');
				const huOpt = trSel.querySelector('option[value="httpupgrade"]');
				if (wsOpt) wsOpt.hidden = isReality && trSel.value !== 'ws';
				if (huOpt) huOpt.hidden = isReality && trSel.value !== 'httpupgrade';
				const realityOpt = secSel.querySelector('option[value="reality"]');
				if (realityOpt) realityOpt.hidden = ((hasTr && (trSel.value === 'ws' || trSel.value === 'httpupgrade')) || p === 'vmess' || p === 'http') && secSel.value !== 'reality';
				const ssNoneOpt = methodSel.querySelector('option[value="none"]');
				if (ssNoneOpt) ssNoneOpt.hidden = !showSb && methodSel.value !== 'none';

				fUuid.style.display = (p === 'vless' || p === 'vmess' || p === 'tuic') ? '' : 'none';
				fPass.style.display = (p !== 'vless' && p !== 'vmess' && !isWg) ? '' : 'none';
				fUser.style.display = (p === 'naive' || p === 'socks' || p === 'http') ? '' : 'none';
				fMethod.style.display = (p === 'shadowsocks') ? '' : 'none';
				fSecSel.style.display = hasSecChoice ? '' : 'none';
				fSni.style.display = tlsOn ? '' : 'none';
				fReality.style.display = isReality ? '' : 'none';
				fWgEssential.style.display = isWg ? '' : 'none';
				fAwg.style.display = isAwg ? '' : 'none';
				fAwgMask.style.display = isAwg ? '' : 'none';
				fAwgParams.style.display = (isAwg && awgMaskSel.value === 'custom') ? '' : 'none';
				fWgDns.style.display = isAwg ? '' : 'none';

				gTransport.style.display = (!isCustom && hasTr) ? '' : 'none';
				fTcpHdr.style.display = (hasTr && trSel.value === 'tcp') ? '' : 'none';
				fWs.style.display = (hasTr && (trSel.value === 'ws' || trSel.value === 'httpupgrade' || (trSel.value === 'tcp' && tcpHeaderSel.value === 'http'))) ? '' : 'none';
				fWsEd.style.display = (hasTr && trSel.value === 'ws') ? '' : 'none';
				fGrpc.style.display = (hasTr && trSel.value === 'grpc') ? '' : 'none';
				fGrpcMulti.style.display = (showXray || grpcMultiChk.checked) ? '' : 'none';
				fXhttp.style.display = (hasTr && trSel.value === 'xhttp') ? '' : 'none';

				gSecurity.style.display = (!isCustom && (hasTls || p === 'vmess')) ? '' : 'none';
				fFlow.style.display = (p === 'vless') ? '' : 'none';
				fVlessEncWrap.style.display = (showXray || vlessEncSec.inp.value.trim()) ? '' : 'none';
				fRealityAdv.style.display = isReality ? '' : 'none';
				fRealityPqvWrap.style.display = (showXray || pqvInp.value.trim()) ? '' : 'none';
				fVmessSec.style.display = (p === 'vmess') ? '' : 'none';
				fVmessSbOpts.style.display = (showSb || vmessPadChk.checked || vmessAuthLenChk.checked) ? '' : 'none';
				fPktEnc.style.display = ((p === 'vless' || p === 'vmess') && (showSb || pktEncSel.value)) ? '' : 'none';
				fFpAlpn.style.display = tlsOn ? '' : 'none';
				fPin.style.display = (tlsOn && !isReality && (showXray || pinInp.value.trim())) ? '' : 'none';
				fVerifyNameWrap.style.display = (showXray || verifyNameInp.value.trim()) ? '' : 'none';
				fTlsExtra.style.display = (tlsOn && !isReality) ? '' : 'none';
				fDisSni.style.display = (tlsOn && !isReality && (showSb || disSniChk.checked)) ? '' : 'none';
				fFrag.style.display = tlsOn ? '' : 'none';
				fInsec.style.display = (tlsOn && !isReality && (showSb || insecChk.checked)) ? '' : 'none';

				const showPerf = !isCustom;
				gPerf.style.display = showPerf ? '' : 'none';
				fHy2.style.display = (p === 'hysteria2') ? '' : 'none';
				fHy2XrayOnly.style.display = (showXray || hy2CcSel.value || hy2BbrSel.value || hy2IdleInp.value.trim() || hy2KeepInp.value.trim() || mtuDiscChk.checked) ? '' : 'none';
				fTuic.style.display = (p === 'tuic') ? '' : 'none';
				fAnytls.style.display = (p === 'anytls') ? '' : 'none';
				fNaiveAdv.style.display = (p === 'naive') ? '' : 'none';
				fSsPlug.style.display = (p === 'shadowsocks' && (showSb || ssPlugInp.value.trim())) ? '' : 'none';
				fSocksAdv.style.display = (p === 'socks' && (showSb || socksVerSel.value !== '5')) ? '' : 'none';
				fHttpHdrs.style.display = (p === 'http' || p === 'naive') ? '' : 'none';
				fWgAdv.style.display = isWg ? '' : 'none';
				fWgResv.style.display = isAwg ? 'none' : '';
				fWgNoKernel.style.display = !isAwg && (showXray || wgNoKernelChk.checked) ? '' : 'none';
				fUot.style.display = (p === 'shadowsocks' || p === 'naive' || (p === 'socks' && (showSb || uotChk.checked))) ? '' : 'none';
				fUotVerWrap.style.display = (p === 'shadowsocks' && (showSb || uotVerSel.value !== '2')) ? '' : 'none';
				fMux.style.display = (p === 'vless' || p === 'vmess' || ((p === 'trojan' || p === 'shadowsocks') && (showSb || muxChk.checked))) ? '' : 'none';
				fMuxDetails.style.display = muxChk.checked ? '' : 'none';
				fMuxXray1.style.display = (showXray || muxXudpConcInp.value.trim()) ? '' : 'none';
				fMuxXray2.style.display = (showXray || muxUdp443Sel.value) ? '' : 'none';
				fMuxSbRow.style.display = (showSb || muxPadChk.checked || muxProtoSel.value !== 'h2mux') ? '' : 'none';

				// The tunnel is a program of its own: these belong to the engines
				gSocket.style.display = (isCustom || isAwg) ? 'none' : '';
				fEngine.style.display = fDetour.style.display = jsonSec.el.style.display = isAwg ? 'none' : '';
				fHeSection.style.display = (showXray || heChk.checked) ? '' : 'none';
				fHeDetails.style.display = heChk.checked ? '' : 'none';
				fUdpFragLbl.style.display = (showSb || udpFragChk.checked) ? '' : 'none';
				fXrayTcpOpts.style.display = (showXray || kaIntInp.value.trim() || kaIdleInp.value.trim() || tcpToInp.value.trim() || tcpCcSel.value) ? '' : 'none';

				const nCust = countCustomized();
				advSummary.textContent = nCust > 0
					? _('Advanced options (%d changed)').format(nCust)
					: _('Advanced options');

				// Dynamic engine bridge hint based on effective main core
				let reqCore = 'either';
				if (coreSel.value === 'sing-box') reqCore = 'sing-box';
				else if (coreSel.value === 'xray') reqCore = 'xray';
				else if (p === 'naive' || p === 'tuic' || p === 'anytls') reqCore = 'sing-box';
				else if (p === 'shadowsocks' && (uotChk.checked || ssPlugInp.value.trim() || methodSel.value === 'none')) reqCore = 'sing-box';
				else if ((hasTr && trSel.value === 'xhttp') || (p === 'vless' && vlessEncSec.inp.value.trim()) || (isReality && pqvInp.value.trim()) || (echInp.value.trim() && echInp.value.includes('://'))) reqCore = 'xray';

				const mainCore = stData?.live?.proxy?.engine_plan?.main_core || stData?.live?.proxy?.core || (stData?.live?.cores?.xray?.installed ? 'xray' : 'sing-box');
				if (reqCore !== 'either' && mainCore && reqCore !== mainCore) {
					const reqInstalled = Boolean(caps[reqCore]?.installed);
					if (!reqInstalled) {
						missingCoreNotice.textContent = _('Install %s to use this node via the engine bridge.').format(bf.coreDisplayName(reqCore));
						missingCoreNotice.style.display = '';
						bridgeHelpEl.style.display = 'none';
					}
					else {
						missingCoreNotice.style.display = 'none';
						bridgeHelpEl.textContent = _('This node will use the %s bridge. %s remains the main engine.').format(
							bf.coreDisplayName(reqCore), bf.coreDisplayName(mainCore)
						);
						bridgeHelpEl.style.display = '';
					}
				}
				else {
					missingCoreNotice.style.display = 'none';
					bridgeHelpEl.style.display = 'none';
				}
			};
			protoSel.addEventListener('change', syncFields);
			secSel.addEventListener('change', syncFields);
			trSel.addEventListener('change', syncFields);
			tcpHeaderSel.addEventListener('change', syncFields);
			for (const el of [ methodSel, flowInp, vlessEncSec.inp, fpInp, alpnInp, pinInp, verifyNameInp, echInp, spxInp, pqvInp, xhttpExtraInp, fragChk, insecChk, muxChk, uotChk, obfsTypeSel, hopPortsInp, ssPlugInp, heChk, tfoChk, mptcpChk, udpFragChk, kaIntInp, kaIdleInp, tcpToInp, tcpCcSel, coreSel, dsSel, detourSel, groupInp, awgMaskSel ])
				el.addEventListener('change', syncFields);
			syncFields();

			const errEl = E('div', { 'class': 'bf-meta', 'style': 'color:var(--bf-bad);' });

			ui.showModal(isNew ? _('Add proxy node') : _('Edit node: %s').format(cur.name || sid), [
				E('div', { 'class': 'bf bf-modal-form' }, [
					E('div', { 'class': 'bf-field-row' }, [
						E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Name')) ]), nameInp ]),
						E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Protocol')) ]), protoSel ])
					]),
					E('label', { 'class': 'bf-check-label' }, [ enabledChk, bf.text(_('Enabled')) ]),
					bridgeHelpEl,
					missingCoreNotice,
					naiveNotice,
					essentialWrap,
					advDet,
					jsonSec.el,
					errEl,
					E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:4px;' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Cancel')) ]),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button-action',
							'click': () => {
								const name = nameInp.value.trim();
								const isAwg = protoSel.value === 'amneziawg';
								const isCustom = !isAwg && jsonSec.getMode() === 'custom';
								const addr = addrInp.value.trim();
								const port = parseInt(portInp.value, 10);
								if (!name || (!isCustom && (!addr || !port))) {
									errEl.textContent = isCustom
										? _('Name is required.')
										: _('Name, server address, and port are required.');
									return;
								}
								const syn = isAwg ? { ok: true } : jsonSec.checkSyntax();
								if (!syn.ok) {
									jsonSec.open();
									errEl.textContent = syn.error;
									return;
								}
								const id = isNew ? uci.add('breakfree', 'node') : (uci.get('breakfree', sid) ? sid : uci.add('breakfree', 'node', sid));
								const setOrUnset = (k, v) => {
									if (v != null && String(v).trim() !== '') uci.set('breakfree', id, k, String(v).trim());
									else uci.unset('breakfree', id, k);
								};
								const setBool = (k, v) => {
									if (v === '1') uci.set('breakfree', id, k, '1');
									else uci.unset('breakfree', id, k);
								};
								const d = buildDraft();
								if (isAwg) Object.assign(d, { core: 'auto', detour: '', json_mode: 'form', custom_json: '' });
								const isWg = isAwg || d.protocol === 'wireguard';
								uci.set('breakfree', id, 'name', name);
								uci.set('breakfree', id, 'enabled', enabledChk.checked ? '1' : '0');
								if (!isNew && cur.subscription) {
									uci.set('breakfree', id, 'subscription', cur.subscription);
									uci.set('breakfree', id, 'user_override', '1');
								}
								uci.set('breakfree', id, 'protocol', d.protocol);
								uci.set('breakfree', id, 'core', d.core);
								setOrUnset('address', d.address);
								setOrUnset('port', d.port);
								uci.set('breakfree', id, 'domain_strategy', d.domain_strategy);
								uci.set('breakfree', id, 'insecure', d.insecure);
								uci.set('breakfree', id, 'mux', d.mux);
								uci.set('breakfree', id, 'tls_fragment', d.tls_fragment);
								uci.set('breakfree', id, 'udp_over_tcp', d.udp_over_tcp);
								setOrUnset('group', d.group);
								setOrUnset('detour', d.detour);
								setOrUnset('sni', d.sni);
								setOrUnset('alpn', d.alpn);
								setOrUnset('pin_sha256', d.pin_sha256);
								setOrUnset('tls_verify_name', d.tls_verify_name);
								setOrUnset('ech_config', d.ech_config);
								setBool('disable_sni', d.disable_sni);
								uci.set('breakfree', id, 'disable_mtu_discovery', d.disable_mtu_discovery);
								setOrUnset('uuid', d.uuid);
								setOrUnset('username', d.username);
								setOrUnset('password', d.password);
								setOrUnset('method', d.protocol === 'shadowsocks' ? d.method : '');
								setOrUnset('vmess_security', d.protocol === 'vmess' ? d.vmess_security : '');
								setBool('vmess_global_padding', d.protocol === 'vmess' ? d.vmess_global_padding : '0');
								setBool('vmess_auth_len', d.protocol === 'vmess' ? d.vmess_auth_len : '0');
								setOrUnset('packet_encoding', (d.protocol === 'vless' || d.protocol === 'vmess') ? d.packet_encoding : '');
								setOrUnset('security', d.security);
								setOrUnset('transport', d.transport);
								setOrUnset('tcp_header_type', d.tcp_header_type);
								setOrUnset('flow', d.flow);
								setOrUnset('vless_encryption', d.vless_encryption);
								setOrUnset('fingerprint', d.fingerprint);
								setOrUnset('reality_pbk', d.reality_pbk);
								setOrUnset('reality_sid', d.reality_sid);
								setOrUnset('reality_spx', d.reality_spx);
								setOrUnset('reality_pqv', d.reality_pqv);
								setOrUnset('ws_path', d.ws_path);
								setOrUnset('ws_host', d.ws_host);
								setOrUnset('ws_max_early_data', d.ws_max_early_data);
								setOrUnset('ws_early_header', d.ws_early_header);
								setOrUnset('ws_heartbeat', d.ws_heartbeat);
								setOrUnset('grpc_service', d.grpc_service);
								setBool('grpc_multi_mode', d.grpc_multi_mode);
								setOrUnset('grpc_authority', d.grpc_authority);
								setOrUnset('grpc_idle_timeout', d.grpc_idle_timeout);
								setOrUnset('grpc_health_timeout', d.grpc_health_timeout);
								setOrUnset('grpc_initial_window', d.grpc_initial_window);
								setOrUnset('xhttp_host', d.xhttp_host);
								setOrUnset('xhttp_path', d.xhttp_path);
								setOrUnset('xhttp_mode', d.xhttp_mode);
								setOrUnset('xhttp_extra', d.xhttp_extra);
								setOrUnset('up_mbps', d.protocol === 'hysteria2' ? d.up_mbps : '');
								setOrUnset('down_mbps', d.protocol === 'hysteria2' ? d.down_mbps : '');
								setOrUnset('obfs_type', d.protocol === 'hysteria2' ? d.obfs_type : '');
								setOrUnset('obfs_password', d.protocol === 'hysteria2' ? d.obfs_password : '');
								setOrUnset('hop_ports', d.protocol === 'hysteria2' ? d.hop_ports : '');
								setOrUnset('hop_interval', d.protocol === 'hysteria2' ? d.hop_interval : '');
								setOrUnset('hy2_congestion', d.protocol === 'hysteria2' ? d.hy2_congestion : '');
								setOrUnset('hy2_bbr_profile', d.protocol === 'hysteria2' ? d.hy2_bbr_profile : '');
								setOrUnset('hy2_idle_timeout', d.protocol === 'hysteria2' ? d.hy2_idle_timeout : '');
								setOrUnset('hy2_keepalive', d.protocol === 'hysteria2' ? d.hy2_keepalive : '');
								setOrUnset('congestion_control', d.protocol === 'tuic' ? d.congestion_control : '');
								setOrUnset('udp_relay_mode', d.protocol === 'tuic' ? d.udp_relay_mode : '');
								setBool('tuic_zero_rtt', d.protocol === 'tuic' ? d.tuic_zero_rtt : '0');
								setOrUnset('tuic_heartbeat', d.protocol === 'tuic' ? d.tuic_heartbeat : '');
								setOrUnset('anytls_idle_check', d.protocol === 'anytls' ? d.anytls_idle_check : '');
								setOrUnset('anytls_idle_timeout', d.protocol === 'anytls' ? d.anytls_idle_timeout : '');
								setOrUnset('anytls_min_idle', d.protocol === 'anytls' ? d.anytls_min_idle : '');
								setOrUnset('insecure_concurrency', d.protocol === 'naive' ? d.insecure_concurrency : '');
								setBool('naive_quic', d.protocol === 'naive' ? d.naive_quic : '0');
								setOrUnset('naive_quic_cc', d.protocol === 'naive' ? d.naive_quic_cc : '');
								setOrUnset('ss_plugin', d.protocol === 'shadowsocks' ? d.ss_plugin : '');
								setOrUnset('ss_plugin_opts', d.protocol === 'shadowsocks' ? d.ss_plugin_opts : '');
								setOrUnset('uot_version', d.protocol === 'shadowsocks' && d.udp_over_tcp === '1' ? d.uot_version : '');
								setOrUnset('socks_version', d.protocol === 'socks' && d.socks_version !== '5' ? d.socks_version : '');
								setOrUnset('http_headers', (d.protocol === 'http' || d.protocol === 'naive') ? d.http_headers : '');
								setOrUnset('mux_concurrency', d.mux === '1' ? d.mux_concurrency : '');
								setOrUnset('mux_xudp_concurrency', d.mux === '1' ? d.mux_xudp_concurrency : '');
								setOrUnset('mux_xudp_udp443', d.mux === '1' ? d.mux_xudp_udp443 : '');
								setOrUnset('mux_protocol', d.mux === '1' ? d.mux_protocol : '');
								setBool('mux_padding', d.mux === '1' ? d.mux_padding : '0');
								setBool('happy_eyeballs', d.happy_eyeballs);
								setOrUnset('he_try_delay_ms', d.happy_eyeballs === '1' ? d.he_try_delay_ms : '');
								setOrUnset('he_interleave', d.happy_eyeballs === '1' ? d.he_interleave : '');
								setOrUnset('he_max_concurrent_try', d.happy_eyeballs === '1' ? d.he_max_concurrent_try : '');
								setBool('he_prioritize_ipv6', d.happy_eyeballs === '1' ? d.he_prioritize_ipv6 : '0');
								setBool('tcp_fast_open', d.tcp_fast_open);
								setBool('tcp_mptcp', d.tcp_mptcp);
								setBool('udp_fragment', d.udp_fragment);
								setOrUnset('tcp_keepalive_interval', d.tcp_keepalive_interval);
								setOrUnset('tcp_keepalive_idle', d.tcp_keepalive_idle);
								setOrUnset('tcp_user_timeout', d.tcp_user_timeout);
								setOrUnset('tcp_congestion', d.tcp_congestion);
								setOrUnset('wg_private_key', isWg ? d.wg_private_key : '');
								setOrUnset('wg_public_key', isWg ? d.wg_public_key : '');
								setOrUnset('wg_preshared_key', isWg ? d.wg_preshared_key : '');
								setOrUnset('wg_address', isWg ? d.wg_address : '');
								setOrUnset('wg_reserved', d.protocol === 'wireguard' ? d.wg_reserved : '');
								setOrUnset('wg_mtu', isWg ? d.wg_mtu : '');
								setOrUnset('wg_keepalive', isWg ? d.wg_keepalive : '');
								for (const k of awg.OWN_FIELDS) setOrUnset(k, isAwg && d[k] !== '0' ? d[k] : '');
								setBool('wg_no_kernel_tun', d.protocol === 'wireguard' ? d.wg_no_kernel_tun : '0');
								uci.set('breakfree', id, 'json_mode', d.json_mode);
								setOrUnset('custom_json', d.json_mode === 'form' ? '' : d.custom_json);
								ui.hideModal();
								if (isNew) activeTab = 'nodes';
								commitAndApply(isNew ? _('Adding node...') : _('Saving node...'));
							}
						}, [ bf.text(_('Save')) ])
					])
				])
			], 'bf-dialog');
		};

		const openImportModal = () => {
			const ta = E('textarea', {
				'rows': 5,
				'placeholder': 'hysteria2://...\nvless://...\nvpn://...\n[Interface]...'
			});
			const grpInp = E('input', { 'type': 'text', 'placeholder': _('Optional group name for imported nodes') });
			const previewBox = E('div');
			const awgBox = E('div');
			const importMaskSel = E('select', {}, awg.masks(false).filter(([ v ]) => v !== 'custom').map(([ v, l ]) => E('option', { 'value': v }, [ bf.text(l) ])));
			const importMaskWrap = awg.maskField(importMaskSel);
			importMaskWrap.style.display = 'none';
			let fileName = '';
			const fileInp = E('input', {
				'type': 'file',
				'accept': '.conf,.txt,.vpn',
				'style': 'display:none;',
				'change': (ev) => {
					const f = ev.target.files?.[0];
					if (!f || f.size > 65536) return;
					f.text().then((t) => {
						ta.value = t;
						fileName = f.name.replace(/\.[^.]*$/, '');
						previewBtn.click();
					});
					ev.target.value = '';
				}
			});
			let parsedNodes = [];
			const saveImportBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button-action',
				'disabled': 'disabled',
				'click': () => {
					const grp = grpInp.value.trim();
					for (const n of parsedNodes) {
						const sid = uci.add('breakfree', 'node');
						uci.set('breakfree', sid, 'enabled', '1');
						if (grp) uci.set('breakfree', sid, 'group', grp);
						const isPlainWg = awg.isPlainWg(n);
						for (const [ k, v ] of Object.entries(n)) {
							if (v != null && v !== '') uci.set('breakfree', sid, k, String(v));
						}
						if (isPlainWg) uci.set('breakfree', sid, 'awg_mask', importMaskSel.value);
					}
					ui.hideModal();
					activeTab = 'nodes';
					commitAndApply(_('Importing %d node(s)...').format(parsedNodes.length));
				}
			}, [ bf.text(_('Import nodes')) ]);

			const previewBtn = E('button', {
				'type': 'button',
				'class': 'btn',
				'click': () => {
					// The text of one config file, or links
					const lines = /^\s*\[/m.test(ta.value) ? [ ta.value ] : ta.value.split('\n').map((l) => l.trim()).filter(Boolean);
					if (!lines.length) return;
					previewBtn.disabled = true;
					const parse = (l) => awg.isConfig(l) ? awg.importConfig(l).then((r) => {
						if (r?.missing) dom.content(awgBox, awg.installNotice(() => { dom.content(awgBox, ''); previewBtn.click(); }));
						if (r?.node) r.node.name = r.node.warp === '1' ? 'WARP' : (fileName || r.node.address);
						return r;
					}) : callParseLink(l);
					Promise.all(lines.map((l) => parse(l).catch((e) => ({ error: e.message || String(e) }))))
						.then((results) => {
							parsedNodes = [];
							const rows = [];
							let hasNaive = false;
							let hasPlainWg = false;
							results.forEach((r, idx) => {
								if (r && r.node) {
									parsedNodes.push(r.node);
									if (r.node.protocol === 'naive') hasNaive = true;
									if (awg.isPlainWg(r.node)) hasPlainWg = true;
									rows.push(E('div', { 'class': 'bf-meta' }, [
										bf.dot((r.node.name || r.node.address) + ' (' + (PROTO_LABELS[r.node.protocol] || r.node.protocol) + ', ' + r.node.address + ':' + r.node.port + ')', 'ok')
									]));
								}
								else if (!r?.missing) {
									rows.push(E('div', { 'class': 'bf-meta' }, [
										bf.dot(lines.length === 1 && r?.error ? r.error : _('Line %d: %s').format(idx + 1, r?.error || _('Unrecognized link')), 'bad')
									]));
								}
							});
							importMaskWrap.style.display = hasPlainWg ? '' : 'none';
							if (hasNaive && naiveMissing) {
								rows.unshift(E('div', { 'class': 'bf-notice', 'data-tone': 'warn', 'style': 'margin-bottom:8px;' }, [
									bf.text(_('One or more imported links use NaiveProxy, which the currently installed sing-box binary does not support.'))
								]));
							}
							dom.content(previewBox, rows);
							saveImportBtn.disabled = parsedNodes.length === 0;
							saveImportBtn.textContent = parsedNodes.length
								? _('Import %d valid node(s)').format(parsedNodes.length)
								: _('Import nodes');
						})
						.finally(() => { previewBtn.disabled = false; });
				}
			}, [ bf.text(_('Preview')) ]);

			ui.showModal(_('Import a link or config'), [
				E('div', { 'class': 'bf bf-modal-form' }, [
					E('p', { 'class': 'bf-meta', 'style': 'margin:0;' }, [
						bf.text(_('Paste one or more vless://, hysteria2://, trojan://, ss://, naive+https://, socks5:// or vpn:// links (one per line), or the text of an AmneziaWG or WireGuard config file.'))
					]),
					ta,
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Group (optional)')) ]),
						grpInp
					]),
					E('div', { 'class': 'bf-row' }, [
						previewBtn,
						E('button', { 'type': 'button', 'class': 'btn', 'click': () => fileInp.click() }, [ bf.text(_('Open a config file')) ]),
						fileInp
					]),
					awgBox,
					importMaskWrap,
					previewBox,
					E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:4px;' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Cancel')) ]),
						saveImportBtn
					])
				])
			], 'bf-dialog');
		};

		const openWarp = () => awg.openWarpDialog(stData, (node) => {
			const sid = uci.add('breakfree', 'node');
			uci.set('breakfree', sid, 'enabled', '1');
			for (const [ k, v ] of Object.entries(node)) uci.set('breakfree', sid, k, String(v));
			activeTab = 'nodes';
			commitAndApply(_('Adding node...'));
		});

		const openSubModal = (sid) => {
			const isNew = !sid;
			const cur = sid ? (uci.get('breakfree', sid) || {}) : {};
			const toArr = (v) => Array.isArray(v) ? v.slice() : (v ? [ String(v) ] : []);
			const parsePatterns = (txt, isRe) => String(txt || '').split(isRe ? /[\r\n]+/ : /[\r\n,]+/).map((s) => s.trim()).filter(Boolean);

			const nameInp = E('input', { 'type': 'text', 'value': cur.name || '', 'placeholder': _('e.g. Provider A') });
			const urlSec = makeSecretField(cur.url, 'https://...');
			const uaSel = E('select', {}, [
				E('option', { 'value': 'auto', 'selected': (cur.user_agent || 'auto') === 'auto' ? 'selected' : null }, [ bf.text(_('Automatic')) ]),
				E('option', { 'value': 'v2ray', 'selected': cur.user_agent === 'v2ray' ? 'selected' : null }, [ bf.text('v2rayN') ]),
				E('option', { 'value': 'clash', 'selected': cur.user_agent === 'clash' ? 'selected' : null }, [ bf.text('Clash / Mihomo') ]),
				E('option', { 'value': 'singbox', 'selected': cur.user_agent === 'singbox' ? 'selected' : null }, [ bf.text('sing-box (SFA)') ]),
				E('option', { 'value': 'custom', 'selected': cur.user_agent === 'custom' ? 'selected' : null }, [ bf.text(_('Custom User-Agent')) ])
			]);
			const customUaInp = E('input', { 'type': 'text', 'value': cur.custom_user_agent || '', 'placeholder': 'v2rayN/9.99' });
			const customUaWrap = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Custom User-Agent')) ]), customUaInp ]);
			const syncUa = () => { customUaWrap.style.display = uaSel.value === 'custom' ? '' : 'none'; };
			uaSel.addEventListener('change', syncUa);
			syncUa();

			const autoChk = E('input', { 'type': 'checkbox', 'checked': cur.enabled !== '0' ? 'checked' : null });
			const hrsInp = E('input', { 'type': 'number', 'value': cur.update_interval_hours || '24', 'min': '1', 'max': '720' });
			const autoIntChk = E('input', { 'type': 'checkbox', 'checked': (isNew || cur.update_interval_auto === '1') ? 'checked' : null });

			// Filters section
			const nameMatchSel = E('select', {}, [
				E('option', { 'value': 'text', 'selected': (cur.name_match || 'text') !== 'regex' ? 'selected' : null }, [ bf.text(_('Substring')) ]),
				E('option', { 'value': 'regex', 'selected': cur.name_match === 'regex' ? 'selected' : null }, [ bf.text(_('Regex (POSIX ERE)')) ])
			]);
			const initRe = cur.name_match === 'regex';
			const incInp = E('textarea', { 'rows': '2', 'placeholder': initRe ? _('One regex per line, e.g. NL|DE|EU-[0-9]{1,2}') : _('e.g. NL, DE, Finland (comma-separated)') }, [ toArr(cur.include).join(initRe ? '\n' : ', ') ]);
			const excInp = E('textarea', { 'rows': '2', 'placeholder': initRe ? _('One regex per line, e.g. RU|Game') : _('e.g. RU, Game, 2x (comma-separated)') }, [ toArr(cur.exclude).join(initRe ? '\n' : ', ') ]);
			const syncPatternHints = () => {
				const isRe = nameMatchSel.value === 'regex';
				incInp.placeholder = isRe ? _('One regex per line, e.g. NL|DE|EU-[0-9]{1,2}') : _('e.g. NL, DE, Finland (comma-separated)');
				excInp.placeholder = isRe ? _('One regex per line, e.g. RU|Game') : _('e.g. RU, Game, 2x (comma-separated)');
			};
			nameMatchSel.addEventListener('change', syncPatternHints);
			const filterInfoChk = E('input', { 'type': 'checkbox', 'checked': cur.filter_info_nodes !== '0' ? 'checked' : null });

			const makeChipGroup = (items, selectedArr) => {
				const selSet = new Set(selectedArr.map((x) => String(x).toLowerCase()));
				const inputs = [];
				const row = E('div', { 'class': 'bf-check-chips' }, items.map(([ val, lbl ]) => {
					const cb = E('input', { 'type': 'checkbox', 'value': val, 'checked': selSet.has(val) ? 'checked' : null });
					inputs.push(cb);
					return E('label', { 'class': 'bf-check-chip' }, [ cb, E('span', {}, [ bf.text(lbl) ]) ]);
				}));
				return {
					el: row,
					inputs,
					values: () => inputs.filter((c) => c.checked).map((c) => c.value)
				};
			};

			const protoChips = makeChipGroup([
				[ 'vless', 'VLESS' ], [ 'vmess', 'VMess' ], [ 'trojan', 'Trojan' ], [ 'shadowsocks', 'Shadowsocks' ],
				[ 'hysteria2', 'Hysteria2' ], [ 'tuic', 'TUIC' ], [ 'wireguard', 'WireGuard' ], [ 'amneziawg', 'AmneziaWG' ],
				[ 'socks', 'SOCKS5' ], [ 'http', 'HTTP' ], [ 'naive', 'Naive' ], [ 'anytls', 'AnyTLS' ]
			], toArr(cur.filter_proto));
			const transChips = makeChipGroup([
				[ 'tcp', 'TCP' ], [ 'ws', 'WebSocket' ], [ 'grpc', 'gRPC' ],
				[ 'httpupgrade', 'HTTPUpgrade' ], [ 'xhttp', 'XHTTP' ], [ 'quic', 'QUIC' ], [ 'udp', 'UDP' ]
			], toArr(cur.filter_transport));
			const secChips = makeChipGroup([
				[ 'reality', 'REALITY' ], [ 'tls', 'TLS' ], [ 'none', _('None') ]
			], toArr(cur.filter_security));

			const curLiveness = (cur.liveness_method && [ 'urltest', 'tcp', 'icmp' ].includes(cur.liveness_method)) ? cur.liveness_method : 'off';
			const livenessSel = E('select', {}, [
				E('option', { 'value': 'off', 'selected': curLiveness === 'off' ? 'selected' : null }, [ bf.text(_('Off')) ]),
				E('option', { 'value': 'urltest', 'selected': curLiveness === 'urltest' ? 'selected' : null }, [ bf.text('URLTest') ]),
				E('option', { 'value': 'tcp', 'selected': curLiveness === 'tcp' ? 'selected' : null }, [ bf.text(_('TCP ping')) ]),
				E('option', { 'value': 'icmp', 'selected': curLiveness === 'icmp' ? 'selected' : null }, [ bf.text(_('ICMP ping')) ])
			]);
			const livenessHintEl = E('div', { 'class': 'bf-help' });
			const livenessFootEl = E('div', { 'class': 'bf-help' }, [
				bf.text(_('Checks run during preview and updates. If all checks fail, the previous nodes are kept.'))
			]);
			const syncLivenessHint = () => {
				const v = livenessSel.value;
				if (v === 'urltest')
					livenessHintEl.textContent = _('Open a test page through each node. Checks the tunnel and credentials. Takes longer.');
				else if (v === 'tcp')
					livenessHintEl.textContent = _('Check whether the TCP port answers. UDP-only nodes are kept without a check. Contacts server endpoints directly.');
				else if (v === 'icmp')
					livenessHintEl.textContent = _('Check whether the server answers ping. Some working servers block ICMP. Contacts server endpoints directly.');
				else
					livenessHintEl.textContent = _('Keep all nodes that match the filters.');
				livenessFootEl.hidden = (v === 'off');
			};
			livenessSel.addEventListener('change', syncLivenessHint);
			syncLivenessHint();

			const hasAnyFilter = Boolean(
				toArr(cur.include).length || toArr(cur.exclude).length ||
				toArr(cur.filter_proto).length || toArr(cur.filter_transport).length ||
				toArr(cur.filter_security).length || cur.filter_info_nodes === '0' ||
				curLiveness !== 'off'
			);

			// Preview state
			let previewToken = '';
			let previewTimer = null;
			let previewJobId = null;
			let previewRunning = false;
			let previewSeq = 0;
			let filterSeq = 0;
			const previewSummaryEl = E('div', { 'class': 'bf-meta' });
			const previewListEl = E('div', { 'class': 'bf-preview-list', 'hidden': 'hidden' });
			const previewErrEl = E('div', { 'class': 'bf-meta', 'style': 'color:var(--bf-bad);' });

			const collectDraft = () => ({
				url: urlSec.inp.value.trim(),
				user_agent: uaSel.value,
				custom_user_agent: customUaInp.value.trim(),
				send_hwid: sendHwidChk.checked ? '1' : '0',
				hwid: hwidSec.inp.value.trim(),
				device_os: devOsInp.value.trim(),
				ver_os: devVerInp.value.trim(),
				device_model: devModelInp.value.trim(),
				fetch_via: fetchViaSel.value,
				fetch_fallback_direct: fetchFbChk.checked ? '1' : '0',
				name_match: nameMatchSel.value,
				include: parsePatterns(incInp.value, nameMatchSel.value === 'regex'),
				exclude: parsePatterns(excInp.value, nameMatchSel.value === 'regex'),
				filter_proto: protoChips.values(),
				filter_transport: transChips.values(),
				filter_security: secChips.values(),
				filter_info_nodes: filterInfoChk.checked ? '1' : '0',
				liveness_method: livenessSel.value
			});

			const REASON_LABELS = {
				info: _('info line'),
				include: _('no include match'),
				exclude: _('excluded'),
				proto: _('protocol'),
				transport: _('transport'),
				security: _('security'),
				liveness_failed: _('unreachable'),
				liveness_unsupported: _('unsupported engine'),
				invalid_filter: _('invalid filter')
			};

			const renderPreviewResult = (res) => {
				if (!res) return;
				previewErrEl.textContent = res.filter_error || (res.ok === false ? (res.error || '') : '');
				const c = res.counts || {};
				if (c.total != null) {
					const parts = [ _('Kept %d of %d').format(c.kept || 0, c.total || 0) ];
					if (res.liveness_method && res.liveness_method !== 'off') {
						if (res.liveness_stale) {
							parts.push(_('Click Preview to check availability'));
						}
						else {
							if (c.tested > 0) parts.push(_('%d of %d passed').format(c.passed || 0, c.tested || 0));
							if (c.liveness_unsupported > 0) parts.push(_('%d unsupported').format(c.liveness_unsupported));
							if (c.liveness_skipped > 0) parts.push(_('%d skipped (UDP-only)').format(c.liveness_skipped));
							if (c.liveness_dns_policy > 0) parts.push(_('%d blocked by DNS').format(c.liveness_dns_policy));
							if (c.liveness_unchecked > 0) parts.push(_('%d not checked').format(c.liveness_unchecked));
						}
					}
					if (c.info_hidden > 0) parts.push(_('%d info hidden').format(c.info_hidden));
					if (c.filtered > 0) parts.push(_('%d filtered').format(c.filtered));
					if (res.via && res.via !== 'cache') parts.push(_('via %s').format(res.via));
					previewSummaryEl.textContent = parts.join(' · ');
				}
				const items = Array.isArray(res.nodes) ? res.nodes : [];
				if (!items.length) {
					previewListEl.hidden = true;
					dom.content(previewListEl, []);
					return;
				}
				previewListEl.hidden = false;
				dom.content(previewListEl, items.map((it) => {
					const metaKids = [
						bf.text([ it.protocol, it.transport, it.security !== 'none' ? it.security : '' ].filter(Boolean).join('/'))
					];
					if (!it.keep && it.reason) {
						metaKids.push(E('span', { 'class': 'bf-preview-reason' }, [ bf.text(' · ' + (REASON_LABELS[it.reason] || it.reason)) ]));
					}
					else if (it.keep && it.liveness === 'passed' && it.rtt_ms != null) {
						const cls = it.rtt_ms < 150 ? 'bf-ms-ok' : (it.rtt_ms < 350 ? 'bf-ms-warn' : 'bf-ms-bad');
						metaKids.push(E('span', { 'class': cls }, [ bf.text(' · ' + _('%d ms').format(it.rtt_ms)) ]));
					}
					else if (it.keep && it.liveness === 'skipped') {
						metaKids.push(E('span', { 'class': 'bf-ms-na' }, [ bf.text(' · ' + _('UDP-only')) ]));
					}
					else if (it.keep && it.liveness === 'dns_policy') {
						metaKids.push(E('span', { 'class': 'bf-preview-reason' }, [ bf.text(' · ' + _('DNS policy')) ]));
					}
					else if (it.keep && it.liveness === 'unchecked') {
						metaKids.push(E('span', { 'class': 'bf-ms-na' }, [ bf.text(' · ' + _('not checked')) ]));
					}
					return E('div', { 'class': 'bf-preview-row' + (it.keep ? '' : ' bf-preview-drop') }, [
						E('span', { 'class': 'bf-preview-name' }, [ bf.text(it.name || _('Unnamed')) ]),
						E('span', { 'class': 'bf-preview-meta' }, metaKids)
					]);
				}));
			};

			const runLiveFilterPreview = () => {
				if (previewRunning || previewJobId || (!previewToken && !sid)) return;
				const seq = ++filterSeq;
				const payload = bf.buildSubFilterPayload(collectDraft());
				bf.callSubPreviewFilter(previewToken || '', sid || '', payload).then((res) => {
					if (seq !== filterSeq || previewRunning || !res) return;
					if (res.ok === false && !res.counts) {
						previewErrEl.textContent = res.error || '';
						return;
					}
					renderPreviewResult({ ...res, filter_error: res.ok === false ? res.error : null });
				}).catch(() => {});
			};

			const scheduleFilterPreview = () => {
				if (previewRunning || previewJobId || (!previewToken && !sid)) return;
				if (previewTimer) clearTimeout(previewTimer);
				previewTimer = setTimeout(runLiveFilterPreview, 300);
			};

			const previewBtn = E('button', { 'type': 'button', 'class': 'btn bf-btn-sm' }, [ bf.text(_('Preview')) ]);
			const refetchBtn = E('button', { 'type': 'button', 'class': 'btn bf-btn-sm', 'hidden': 'hidden' }, [ bf.text(_('Fetch again')) ]);
			const cancelPreviewBtn = E('button', {
				'type': 'button',
				'class': 'btn bf-btn-sm',
				'hidden': 'hidden',
				'click': () => {
					if (previewJobId) {
						cancelPreviewBtn.disabled = true;
						bf.callJobCancel(previewJobId).catch(() => {});
					}
				}
			}, [ bf.text(_('Cancel')) ]);

			const cancelRunningPreview = () => {
				previewSeq++;
				filterSeq++;
				previewRunning = false;
				if (previewTimer) {
					clearTimeout(previewTimer);
					previewTimer = null;
				}
				if (previewJobId) {
					const jid = previewJobId;
					previewJobId = null;
					bf.callJobCancel(jid).catch(() => {});
				}
				previewBtn.disabled = false;
				refetchBtn.disabled = false;
				cancelPreviewBtn.hidden = true;
				cancelPreviewBtn.disabled = false;
			};

			const runFullPreview = (forceFetch) => {
				const d = collectDraft();
				if (!d.url) { previewErrEl.textContent = _('Enter a subscription URL first.'); return; }
				cancelRunningPreview();
				const seq = ++previewSeq;
				filterSeq++;
				previewRunning = true;
				previewBtn.disabled = true;
				refetchBtn.disabled = true;
				cancelPreviewBtn.disabled = false;
				cancelPreviewBtn.hidden = false;
				previewErrEl.textContent = '';
				previewSummaryEl.textContent = _('Loading preview...');
				bf.runBgJob('preview_subscription', { id: sid || '', draft: d, force_fetch: Boolean(forceFetch) }, {
					pollMs: 500,
					timeoutMs: 450000,
					cancelOnTimeout: true,
					onStart: (job) => {
						if (seq !== previewSeq) {
							if (job?.id) bf.callJobCancel(job.id).catch(() => {});
							return;
						}
						previewJobId = job.id;
					},
					onProgress: (st) => {
						if (seq !== previewSeq) return;
						previewSummaryEl.textContent = bf.formatSubJobProgress(st, _('Loading preview...'));
					}
				}).then((res) => {
					if (seq !== previewSeq) return;
					filterSeq++;
					if (!res?.ok) {
						previewSummaryEl.textContent = '';
						previewErrEl.textContent = res?.error || _('Preview failed.');
						return;
					}
					previewToken = res.token || '';
					refetchBtn.hidden = false;
					renderPreviewResult(res);
				}).catch((e) => {
					if (seq !== previewSeq) return;
					previewSummaryEl.textContent = '';
					previewErrEl.textContent = e?.cancelled ? _('Preview cancelled.') : (e.message || String(e));
				}).finally(() => {
					if (seq !== previewSeq) return;
					previewRunning = false;
					previewJobId = null;
					previewBtn.disabled = false;
					refetchBtn.disabled = false;
					cancelPreviewBtn.hidden = true;
					cancelPreviewBtn.disabled = false;
				});
			};
			previewBtn.addEventListener('click', () => runFullPreview(false));
			refetchBtn.addEventListener('click', () => runFullPreview(true));

			for (const el of [ nameMatchSel, incInp, excInp, filterInfoChk, livenessSel, ...protoChips.inputs, ...transChips.inputs, ...secChips.inputs ])
				el.addEventListener((el.tagName === 'TEXTAREA' || (el.tagName === 'INPUT' && el.type === 'text')) ? 'input' : 'change', scheduleFilterPreview);

			// Device identification (HWID) section
			const sendHwidChk = E('input', { 'type': 'checkbox', 'checked': cur.send_hwid === '1' ? 'checked' : null });
			const hwidSec = makeSecretField(cur.hwid || '', _('Automatic (stable router ID)'));
			const devOsInp = E('input', { 'type': 'text', 'value': cur.device_os || '', 'placeholder': 'OpenWrt' });
			const devVerInp = E('input', { 'type': 'text', 'value': cur.ver_os || '', 'placeholder': '25.12' });
			const devModelInp = E('input', { 'type': 'text', 'value': cur.device_model || '', 'placeholder': 'OpenWrt Router' });
			const hwidBody = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field' }, [
					E('label', {}, [ bf.text(_('Device HWID')) ]),
					hwidSec.row,
					bf.help(_('Sent only over HTTPS as x-hwid. Leave empty for an automatic stable router ID, or enter 10-64 characters (A-Z, 0-9, -, =).'))
				]),
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Device OS')) ]), devOsInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('OS version')) ]), devVerInp ])
				]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Device model')) ]), devModelInp ])
			]);
			const syncHwid = () => { hwidBody.style.display = sendHwidChk.checked ? '' : 'none'; };
			sendHwidChk.addEventListener('change', syncHwid);
			syncHwid();
			bf.callSubDeviceDefaults().then((d) => {
				if (d?.os) devOsInp.placeholder = d.os;
				if (d?.ver) devVerInp.placeholder = d.ver;
				if (d?.model) devModelInp.placeholder = d.model;
			}).catch(() => {});

			// Download route (fetch_via) section
			const curVia = cur.fetch_via || 'direct';
			const viaValues = new Set([ 'direct', 'active' ]);
			const viaOpts = [
				E('option', { 'value': 'direct', 'selected': curVia === 'direct' ? 'selected' : null }, [ bf.text(_('Direct (WAN)')) ]),
				E('option', { 'value': 'active', 'selected': curVia === 'active' ? 'selected' : null }, [ bf.text(_('Active proxy')) ])
			];
			for (const b of uci.sections('breakfree', 'balancer')) {
				const v = 'bal:' + b['.name'];
				viaValues.add(v);
				viaOpts.push(E('option', { 'value': v, 'selected': curVia === v ? 'selected' : null }, [ bf.text(_('Balancer: %s').format(b.name || b['.name'])) ]));
			}
			for (const n of getAllNodes()) {
				if (n.enabled === '0') continue;
				const nid = n['.name'] || n.id;
				viaValues.add(nid);
				viaOpts.push(E('option', { 'value': nid, 'selected': curVia === nid ? 'selected' : null }, [ bf.text(n.name || nid) ]));
			}
			for (const ifObj of (stData?.live?.interfaces || [])) {
				const ifn = typeof ifObj === 'string' ? ifObj : ifObj?.name;
				if (!ifn) continue;
				const v = 'iface:' + ifn;
				viaValues.add(v);
				viaOpts.push(E('option', { 'value': v, 'selected': curVia === v ? 'selected' : null }, [ bf.text(_('Interface: %s').format(ifn)) ]));
			}
			if (curVia && !viaValues.has(curVia)) {
				const missLabel = bf.formatDestinationLabel(curVia, uci, stData?.live?.interfaces || []);
				viaOpts.push(E('option', { 'value': curVia, 'selected': 'selected' }, [ bf.text(_('Unavailable: %s').format(missLabel)) ]));
			}
			const fetchViaSel = E('select', {}, viaOpts);
			const fetchFbChk = E('input', { 'type': 'checkbox', 'checked': cur.fetch_fallback_direct === '1' ? 'checked' : null });
			const fetchFbWrap = E('div', {}, [
				E('label', { 'class': 'bf-check-label' }, [ fetchFbChk, bf.text(_('Fall back to direct WAN if proxy fails')) ])
			]);
			const syncVia = () => { fetchFbWrap.style.display = fetchViaSel.value !== 'direct' ? '' : 'none'; };
			fetchViaSel.addEventListener('change', syncVia);
			syncVia();

			const invalidatePreviewToken = () => {
				const wasRunning = previewRunning || previewJobId != null;
				cancelRunningPreview();
				if (wasRunning) previewSummaryEl.textContent = '';
				previewToken = '';
				refetchBtn.hidden = true;
			};
			for (const el of [ urlSec.inp, customUaInp, hwidSec.inp, devOsInp, devVerInp, devModelInp ])
				el.addEventListener('input', invalidatePreviewToken);
			for (const el of [ urlSec.inp, uaSel, customUaInp, sendHwidChk, hwidSec.inp, devOsInp, devVerInp, devModelInp, fetchViaSel, fetchFbChk ])
				el.addEventListener('change', invalidatePreviewToken);

			const draftWarn = E('div', { 'class': 'bf-notice', 'data-tone': 'warn', 'hidden': 'hidden' });
			uci.changes('breakfree').then((chg) => {
				const n = (chg && Array.isArray(chg.breakfree)) ? chg.breakfree.length : 0;
				if (n > 0) {
					draftWarn.textContent = _('Saving this subscription will also apply %d unsaved change(s).').format(n);
					draftWarn.hidden = false;
				}
			}).catch(() => {});
			const errEl = E('div', { 'class': 'bf-meta', 'style': 'color:var(--bf-bad);' });

			ui.showModal(isNew ? _('Add subscription') : _('Edit subscription: %s').format(cur.name || sid), [
				E('div', { 'class': 'bf bf-modal-form' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Name')) ]), nameInp ]),
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Subscription URL')) ]),
						urlSec.row,
						bf.help(_('Supports share-link lists (plain or base64), Clash YAML, and sing-box JSON feeds.'))
					]),
					E('div', {}, [
						E('label', { 'class': 'bf-check-label' }, [ autoChk, bf.text(_('Automatic updates')) ]),
						bf.help(_('Fetches updated nodes from this subscription on schedule.'))
					]),
					E('div', { 'class': 'bf-field-row' }, [
						E('div', { 'class': 'bf-field' }, [
							E('label', {}, [ bf.text(_('Client User-Agent')) ]),
							uaSel,
							bf.help(_('Some providers return different node formats depending on the User-Agent header.'))
						]),
						E('div', { 'class': 'bf-field' }, [
							E('label', {}, [ bf.text(_('Update interval (hours)')) ]),
							hrsInp
						])
					]),
					E('div', {}, [
						E('label', { 'class': 'bf-check-label' }, [ autoIntChk, bf.text(_('Use provider update interval when sent')) ])
					]),
					customUaWrap,
					E('details', { 'class': 'bf-details', 'open': hasAnyFilter ? 'open' : null }, [
						E('summary', {}, [ bf.text(_('Filters & preview')) ]),
						E('div', { 'class': 'bf-modal-form' }, [
							E('div', { 'class': 'bf-field-row' }, [
								E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Name matching')) ]), nameMatchSel ]),
								E('div', { 'class': 'bf-field', 'style': 'justify-content:flex-end;' }, [
									E('label', { 'class': 'bf-check-label' }, [ filterInfoChk, bf.text(_('Hide provider info lines')) ])
								])
							]),
							E('div', { 'class': 'bf-field-row' }, [
								E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Include names')) ]), incInp ]),
								E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Exclude names')) ]), excInp ])
							]),
							E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Protocols')) ]), protoChips.el ]),
							E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Transports')) ]), transChips.el ]),
							E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Security')) ]), secChips.el ]),
							E('div', { 'class': 'bf-field' }, [
								E('label', {}, [ bf.text(_('Node availability')) ]),
								livenessSel,
								livenessHintEl,
								livenessFootEl
							]),
							E('div', { 'class': 'bf-row', 'style': 'gap:8px;align-items:center;' }, [ previewBtn, refetchBtn, cancelPreviewBtn, previewSummaryEl ]),
							previewErrEl,
							previewListEl
						])
					]),
					E('details', { 'class': 'bf-details', 'open': cur.send_hwid === '1' ? 'open' : null }, [
						E('summary', {}, [ bf.text(_('Device identification (HWID)')) ]),
						E('div', { 'class': 'bf-modal-form' }, [
							E('label', { 'class': 'bf-check-label' }, [ sendHwidChk, bf.text(_('Send HWID and device headers (Remnawave / Marzban / Happ)')) ]),
							hwidBody
						])
					]),
					E('details', { 'class': 'bf-details', 'open': curVia !== 'direct' ? 'open' : null }, [
						E('summary', {}, [ bf.text(_('Download route')) ]),
						E('div', { 'class': 'bf-modal-form' }, [
							E('div', { 'class': 'bf-field' }, [
								E('label', {}, [ bf.text(_('Fetch subscription via')) ]),
								fetchViaSel,
								bf.help(_('Route subscription downloads through a proxy node or balancer when the provider URL is not reachable directly.'))
							]),
							fetchFbWrap
						])
					]),
					draftWarn,
					errEl,
					E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:4px;' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': () => { cancelRunningPreview(); ui.hideModal(); } }, [ bf.text(_('Cancel')) ]),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button-action',
							'click': () => {
								const name = nameInp.value.trim();
								const d = collectDraft();
								if (!name || !d.url) { errEl.textContent = _('Name and URL are required.'); return; }
								if (d.send_hwid === '1' && !/^https:\/\//i.test(d.url)) {
									errEl.textContent = _('HWID device headers require an https:// subscription URL.');
									return;
								}
								if (d.send_hwid === '1' && d.hwid && !/^[A-Za-z0-9=-]{10,64}$/.test(d.hwid)) {
									errEl.textContent = _('Custom HWID must be 10-64 characters matching A-Za-z0-9=-.');
									return;
								}
								const enabledVal = autoChk.checked ? '1' : '0';
								const hrsVal = String(Math.max(1, Math.min(720, parseInt(hrsInp.value, 10) || 24)));
								const autoIntVal = autoIntChk.checked ? '1' : '0';
								cancelRunningPreview();
								ui.hideModal();
								if (isNew) activeTab = 'subs';
								commitImmediate(isNew ? _('Adding subscription...') : _('Saving subscription...'), () => {
									const id = isNew ? uci.add('breakfree', 'subscription') : sid;
									const setOrUnset = (k, v) => {
										if (Array.isArray(v)) {
											if (v.length) uci.set('breakfree', id, k, v);
											else uci.unset('breakfree', id, k);
										}
										else if (v !== '' && v != null) uci.set('breakfree', id, k, String(v));
										else uci.unset('breakfree', id, k);
									};
									uci.set('breakfree', id, 'name', name);
									uci.set('breakfree', id, 'url', d.url);
									uci.set('breakfree', id, 'enabled', enabledVal);
									uci.set('breakfree', id, 'user_agent', d.user_agent);
									setOrUnset('custom_user_agent', d.user_agent === 'custom' ? d.custom_user_agent : '');
									uci.set('breakfree', id, 'update_interval_hours', hrsVal);
									setOrUnset('update_interval_auto', autoIntVal === '1' ? '1' : '');
									setOrUnset('name_match', d.name_match === 'regex' ? 'regex' : '');
									setOrUnset('include', d.include);
									setOrUnset('exclude', d.exclude);
									setOrUnset('filter_proto', d.filter_proto);
									setOrUnset('filter_transport', d.filter_transport);
									setOrUnset('filter_security', d.filter_security);
									setOrUnset('filter_info_nodes', d.filter_info_nodes === '0' ? '0' : '');
									setOrUnset('liveness_method', d.liveness_method && d.liveness_method !== 'off' ? d.liveness_method : '');
									setOrUnset('send_hwid', d.send_hwid === '1' ? '1' : '');
									setOrUnset('hwid', d.send_hwid === '1' ? d.hwid : '');
									setOrUnset('device_os', d.send_hwid === '1' ? d.device_os : '');
									setOrUnset('ver_os', d.send_hwid === '1' ? d.ver_os : '');
									setOrUnset('device_model', d.send_hwid === '1' ? d.device_model : '');
									setOrUnset('fetch_via', d.fetch_via !== 'direct' ? d.fetch_via : '');
									setOrUnset('fetch_fallback_direct', (d.fetch_via !== 'direct' && d.fetch_fallback_direct === '1') ? '1' : '');
								});
							}
						}, [ bf.text(_('Save')) ])
					])
				])
			], 'bf-dialog');
		};

		const buildGroups = (nodes, subs, usedMap) => {
			const groups = [];
			const ungrouped = nodes.filter((n) => !n.subscription && !(n.group || '').trim());
			if (ungrouped.length) {
				groups.push({
					id: 'custom',
					label: _('My nodes'),
					count: ungrouped.length,
					hasUsed: ungrouped.some((n) => Boolean(usedMap[n['.name']]))
				});
			}
			const customNames = Array.from(new Set(
				nodes.filter((n) => !n.subscription).map((n) => (n.group || '').trim()).filter(Boolean)
			)).sort();
			for (const g of customNames) {
				const members = nodes.filter((n) => !n.subscription && (n.group || '').trim() === g);
				groups.push({
					id: 'grp:' + g,
					label: g,
					count: members.length,
					hasUsed: members.some((n) => Boolean(usedMap[n['.name']]))
				});
			}
			for (const s of subs) {
				const members = nodes.filter((n) => n.subscription === s['.name']);
				groups.push({
					id: 'sub:' + s['.name'],
					label: s.name || s['.name'],
					count: members.length,
					hasUsed: members.some((n) => Boolean(usedMap[n['.name']])),
					sub: s
				});
			}
			return { all: groups };
		};

		const matchesGroup = (n, grpId) => {
			if (!grpId || grpId === 'all') return true;
			if (grpId === 'custom') return !n.subscription && !(n.group || '').trim();
			if (grpId.startsWith('sub:')) return n.subscription === grpId.slice(4);
			if (grpId.startsWith('grp:')) return !n.subscription && (n.group || '').trim() === grpId.slice(4);
			return true;
		};

		const openBalancerModal = (bid, presetMembers) => {
			const isNew = !bid;
			const cur = bid ? (uci.get('breakfree', bid) || {}) : {};
			const nameInp = E('input', { 'type': 'text', 'value': cur.name || '', 'placeholder': _('e.g. Automatic') });
			const configuredCore = uci.get('breakfree', 'main', 'core') || 'auto';
			const activeCore = stData?.live?.proxy?.engine_plan?.main_core || stData?.live?.proxy?.core || stData?.status?.core || '';
			const hasXrayBin = Boolean(stData?.live?.cores?.xray?.installed);
			const supportsLoadBalance = configuredCore === 'xray'
				|| (configuredCore === 'auto' && (activeCore === 'xray' || (activeCore !== 'sing-box' && hasXrayBin)));
			const stratOpts = [
				E('option', { 'value': 'failover', 'selected': cur.strategy === 'failover' ? 'selected' : null }, [ bf.text(_('Failover')) ]),
				E('option', { 'value': 'lowest_latency', 'selected': (!cur.strategy || cur.strategy === 'lowest_latency') ? 'selected' : null }, [ bf.text(_('Lowest latency')) ])
			];
			if (supportsLoadBalance || cur.strategy === 'load_balance') {
				stratOpts.push(E('option', { 'value': 'load_balance', 'selected': cur.strategy === 'load_balance' ? 'selected' : null }, [ bf.text(_('Load balance')) ]));
			}
			const stratSel = E('select', {}, stratOpts);
			const stratHelp = E('div', { 'class': 'bf-help' });

			let members = Array.isArray(presetMembers) && presetMembers.length
				? presetMembers.slice()
				: (Array.isArray(cur.member) ? cur.member.slice() : (cur.member ? [ String(cur.member) ] : []));
			const membersSlot = E('div', { 'class': 'bf-stack' });
			const addSel = bf.buildDestinationSelect({
				uci,
				stData,
				ifaces: stData?.live?.interfaces || [],
				value: '',
				allowProfileDefault: false,
				allowBalancers: false,
				ariaLabel: _('Add member')
			});
			const addBtn = E('button', {
				'type': 'button',
				'class': 'btn bf-btn-sm',
				'click': () => {
					const v = addSel.value;
					if (!v || members.includes(v)) return;
					members.push(v);
					renderMembers();
				}
			}, [ bf.text(_('Add')) ]);

			const renderMembers = () => {
				const isFailover = stratSel.value === 'failover';
				if (!members.length) {
					dom.content(membersSlot, [ E('div', { 'class': 'bf-meta' }, [ bf.text(_('Add at least one proxy node or system interface.')) ]) ]);
					return;
				}
				dom.content(membersSlot, members.map((m, idx) => E('div', { 'class': 'bf-row bf-between', 'style': 'padding:6px 8px;border:1px solid var(--bf-line);border-radius:6px;' }, [
					E('span', {}, [ bf.text((isFailover ? `${idx + 1}. ` : '') + bf.formatDestinationLabel(m, uci, stData?.live?.interfaces || [])) ]),
					E('span', { 'class': 'bf-row' }, [
						(isFailover && idx > 0) ? E('button', { 'type': 'button', 'class': 'btn bf-btn-sm', 'click': () => { const t = members[idx - 1]; members[idx - 1] = members[idx]; members[idx] = t; renderMembers(); } }, [ bf.text('↑') ]) : null,
						(isFailover && idx < members.length - 1) ? E('button', { 'type': 'button', 'class': 'btn bf-btn-sm', 'click': () => { const t = members[idx + 1]; members[idx + 1] = members[idx]; members[idx] = t; renderMembers(); } }, [ bf.text('↓') ]) : null,
						E('button', { 'type': 'button', 'class': 'btn bf-btn-sm', 'click': () => { members.splice(idx, 1); renderMembers(); } }, [ bf.text(_('Remove')) ])
					].filter(Boolean))
				])));
			};

			const syncStrat = () => {
				if (stratSel.value === 'failover')
					stratHelp.textContent = _('Uses the highest-priority healthy member and switches automatically if it fails.');
				else if (stratSel.value === 'load_balance')
					stratHelp.textContent = _('Distributes connections across all healthy members.');
				else
					stratHelp.textContent = _('Automatically selects the healthy member with the lowest measured latency.');
				renderMembers();
			};
			stratSel.addEventListener('change', syncStrat);

			const HC_PRESETS = [
				{ id: 'google',     label: 'Google',     url: 'https://www.gstatic.com/generate_204' },
				{ id: 'cloudflare', label: 'Cloudflare', url: 'https://cp.cloudflare.com/generate_204' },
				{ id: 'firefox',    label: 'Firefox',    url: 'https://detectportal.firefox.com/success.txt' },
				{ id: 'apple',      label: 'Apple',      url: 'https://captive.apple.com/hotspot-detect.html' },
				{ id: 'yandex',     label: 'Yandex',     url: 'https://ya.ru/robots.txt' }
			];
			const initUrl = (cur.test_url || HC_PRESETS[0].url).trim();
			const matchedPreset = HC_PRESETS.find((p) => p.url === initUrl);
			const urlPresetSel = E('select', {}, [
				...HC_PRESETS.map((p) => E('option', {
					'value': p.id,
					'selected': matchedPreset && matchedPreset.id === p.id ? 'selected' : null
				}, [ bf.text(p.label) ])),
				E('option', { 'value': 'custom', 'selected': !matchedPreset ? 'selected' : null }, [ bf.text(_('Custom URL')) ])
			]);
			const urlInp = E('input', { 'type': 'url', 'value': initUrl, 'placeholder': 'https://www.gstatic.com/generate_204' });
			const customUrlField = E('div', { 'class': 'bf-field' }, [
				E('label', {}, [ bf.text(_('Custom health check URL')) ]),
				urlInp
			]);
			const syncUrlPreset = () => {
				const p = HC_PRESETS.find((x) => x.id === urlPresetSel.value);
				if (p) {
					urlInp.value = p.url;
					customUrlField.hidden = true;
				}
				else {
					customUrlField.hidden = false;
				}
			};
			urlPresetSel.addEventListener('change', syncUrlPreset);
			syncUrlPreset();

			const intInp = E('input', { 'type': 'number', 'value': cur.interval || '180', 'min': '30', 'max': '3600' });

			// Dynamic subscription sources for automatic node rotation
			const toArr = (v) => Array.isArray(v) ? v.slice() : (v ? [ String(v) ] : []);
			const parsePatterns = (txt, isRe) => String(txt || '').split(isRe ? /[\r\n]+/ : /[\r\n,]+/).map((s) => s.trim()).filter(Boolean);
			const allSubs = uci.sections('breakfree', 'subscription');
			const curSrcSubs = new Set(toArr(cur.source_sub));
			const subChks = [];
			const subPickerEl = allSubs.length
				? E('div', { 'class': 'bf-check-chips' }, allSubs.map((s) => {
					const cb = E('input', { 'type': 'checkbox', 'value': s['.name'], 'checked': curSrcSubs.has(s['.name']) ? 'checked' : null });
					subChks.push(cb);
					return E('label', { 'class': 'bf-check-chip' }, [ cb, E('span', {}, [ bf.text(s.name || s['.name']) ]) ]);
				}))
				: E('div', { 'class': 'bf-meta' }, [ bf.text(_('No subscriptions configured.')) ]);

			const subMatchSel = E('select', {}, [
				E('option', { 'value': 'text', 'selected': (cur.sub_name_match || 'text') !== 'regex' ? 'selected' : null }, [ bf.text(_('Substring')) ]),
				E('option', { 'value': 'regex', 'selected': cur.sub_name_match === 'regex' ? 'selected' : null }, [ bf.text(_('Regex (POSIX ERE)')) ])
			]);
			const initSubRe = cur.sub_name_match === 'regex';
			const subIncInp = E('textarea', { 'rows': '2', 'placeholder': initSubRe ? _('One regex per line, e.g. NL|DE') : _('e.g. NL, DE') }, [ toArr(cur.sub_include).join(initSubRe ? '\n' : ', ') ]);
			const subExcInp = E('textarea', { 'rows': '2', 'placeholder': initSubRe ? _('One regex per line, e.g. RU|Slow') : _('e.g. RU, Slow') }, [ toArr(cur.sub_exclude).join(initSubRe ? '\n' : ', ') ]);
			const subMaxInp = E('input', { 'type': 'number', 'value': cur.sub_max || '30', 'min': '1', 'max': '64' });

			const makeBalChips = (items, selectedArr) => {
				const selSet = new Set(selectedArr.map((x) => String(x).toLowerCase()));
				const inputs = [];
				const row = E('div', { 'class': 'bf-check-chips' }, items.map(([ val, lbl ]) => {
					const cb = E('input', { 'type': 'checkbox', 'value': val, 'checked': selSet.has(val) ? 'checked' : null });
					inputs.push(cb);
					return E('label', { 'class': 'bf-check-chip' }, [ cb, E('span', {}, [ bf.text(lbl) ]) ]);
				}));
				return { el: row, inputs, values: () => inputs.filter((c) => c.checked).map((c) => c.value) };
			};
			const subProtoChips = makeBalChips([
				[ 'vless', 'VLESS' ], [ 'vmess', 'VMess' ], [ 'trojan', 'Trojan' ], [ 'shadowsocks', 'Shadowsocks' ],
				[ 'hysteria2', 'Hysteria2' ], [ 'tuic', 'TUIC' ], [ 'wireguard', 'WireGuard' ], [ 'amneziawg', 'AmneziaWG' ], [ 'naive', 'Naive' ], [ 'anytls', 'AnyTLS' ]
			], toArr(cur.sub_proto));
			const subTransChips = makeBalChips([
				[ 'tcp', 'TCP' ], [ 'ws', 'WebSocket' ], [ 'grpc', 'gRPC' ], [ 'xhttp', 'XHTTP' ], [ 'quic', 'QUIC' ]
			], toArr(cur.sub_transport));
			const subSecChips = makeBalChips([
				[ 'reality', 'REALITY' ], [ 'tls', 'TLS' ], [ 'none', _('None') ]
			], toArr(cur.sub_security));

			const dynMatchHint = E('div', { 'class': 'bf-meta' });
			const dynFiltersWrap = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Name matching')) ]), subMatchSel ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Max dynamic nodes (1-64)')) ]), subMaxInp ])
				]),
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Include names')) ]), subIncInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Exclude names')) ]), subExcInp ])
				]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Protocols')) ]), subProtoChips.el ]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Transports')) ]), subTransChips.el ]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Security')) ]), subSecChips.el ])
			]);

			const syncDynHint = () => {
				const chosen = subChks.filter((c) => c.checked).map((c) => c.value);
				dynFiltersWrap.style.display = chosen.length ? '' : 'none';
				if (!chosen.length) {
					dynMatchHint.textContent = '';
					return;
				}
				const pool = getAllNodes().filter((n) => n.enabled !== '0' && chosen.includes(n.subscription));
				const protos = new Set(subProtoChips.values());
				const trans = new Set(subTransChips.values());
				const secs = new Set(subSecChips.values());
				const isRe = subMatchSel.value === 'regex';
				subIncInp.placeholder = isRe ? _('One regex per line, e.g. NL|DE') : _('e.g. NL, DE');
				subExcInp.placeholder = isRe ? _('One regex per line, e.g. RU|Slow') : _('e.g. RU, Slow');
				const inc = parsePatterns(subIncInp.value, isRe);
				const exc = parsePatterns(subExcInp.value, isRe);
				const testName = (nm, pats) => {
					const s = String(nm || '');
					const ls = s.toLowerCase();
					for (const p of pats) {
						if (isRe) {
							try { if (new RegExp(p, 'i').test(s)) return true; } catch (e) { return false; }
						}
						else if (ls.includes(p.toLowerCase())) return true;
					}
					return false;
				};
				let matched = 0;
				for (const n of pool) {
					const np = String(n.protocol || '').toLowerCase();
					const nt = (np === 'hysteria2' || np === 'tuic') ? 'quic' : ((np === 'wireguard' || np === 'amneziawg') ? 'udp' : (String(n.transport || 'tcp').toLowerCase() === 'raw' ? 'tcp' : String(n.transport || 'tcp').toLowerCase()));
					const ns = (np === 'hysteria2' || np === 'tuic' || np === 'naive') ? 'tls' : ((np === 'wireguard' || np === 'amneziawg' || np === 'shadowsocks' || np === 'socks') ? 'none' : String(n.security || 'none').toLowerCase());
					if (protos.size && !protos.has(np)) continue;
					if (trans.size && !trans.has(nt)) continue;
					if (secs.size && !secs.has(ns)) continue;
					if (exc.length && testName(n.name, exc)) continue;
					if (inc.length && !testName(n.name, inc)) continue;
					matched++;
				}
				const cap = Math.max(1, Math.min(64, parseInt(subMaxInp.value, 10) || 30));
				dynMatchHint.textContent = matched === 0
					? _('Matches 0 nodes right now (traffic will fail closed / block until matching nodes exist).')
					: (matched > cap
						? _('Matches %d nodes (capped at %d).').format(matched, cap)
						: _('Matches %d nodes from selected subscription(s).').format(matched));
			};
			for (const el of [ ...subChks, subMatchSel, subIncInp, subExcInp, subMaxInp, ...subProtoChips.inputs, ...subTransChips.inputs, ...subSecChips.inputs ])
				el.addEventListener((el.tagName === 'TEXTAREA' || (el.tagName === 'INPUT' && (el.type === 'text' || el.type === 'number'))) ? 'input' : 'change', syncDynHint);
			syncDynHint();
			syncStrat();

			const errEl = E('div', { 'class': 'bf-meta', 'style': 'color:var(--bf-bad);' });

			ui.showModal(isNew ? _('Add balancer') : _('Edit balancer: %s').format(cur.name || bid), [
				E('div', { 'class': 'bf bf-modal-form' }, [
					E('div', { 'class': 'bf-field-row' }, [
						E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Name')) ]), nameInp ]),
						E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Strategy')) ]), stratSel ])
					]),
					stratHelp,
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Manual members')) ]),
						E('div', { 'class': 'bf-row' }, [ addSel, addBtn ]),
						membersSlot
					]),
					E('details', { 'class': 'bf-details', 'open': curSrcSubs.size > 0 ? 'open' : null }, [
						E('summary', {}, [ bf.text(_('Dynamic subscription sources')) ]),
						E('div', { 'class': 'bf-modal-form' }, [
							E('div', { 'class': 'bf-field' }, [
								E('label', {}, [ bf.text(_('Subscriptions')) ]),
								subPickerEl,
								bf.help(_('Automatically follows rotated or renamed nodes from selected subscriptions. Manual members keep priority in Failover mode.'))
							]),
							dynMatchHint,
							dynFiltersWrap
						])
					]),
					E('div', { 'class': 'bf-field-row' }, [
						E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Health check URL')) ]), urlPresetSel ]),
						E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Check interval (seconds)')) ]), intInp ])
					]),
					customUrlField,
					errEl,
					E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:4px;' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Cancel')) ]),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button-action',
							'click': () => {
								const name = nameInp.value.trim();
								const chosenSubs = subChks.filter((c) => c.checked).map((c) => c.value);
								if (!name) { errEl.textContent = _('Enter a balancer name.'); return; }
								if (!members.length && !chosenSubs.length) { errEl.textContent = _('Add at least one manual member or subscription source.'); return; }
								const chosenUrl = urlInp.value.trim();
								if (urlPresetSel.value === 'custom' && !/^https?:\/\/\S+$/i.test(chosenUrl)) {
									errEl.textContent = _('Enter a valid http:// or https:// URL.');
									return;
								}
								const id = isNew ? uci.add('breakfree', 'balancer') : bid;
								const setOrUnset = (k, v) => {
									if (Array.isArray(v)) {
										if (v.length) uci.set('breakfree', id, k, v);
										else uci.unset('breakfree', id, k);
									}
									else if (v !== '' && v != null) uci.set('breakfree', id, k, String(v));
									else uci.unset('breakfree', id, k);
								};
								uci.set('breakfree', id, 'name', name);
								uci.set('breakfree', id, 'enabled', isNew ? '1' : (cur.enabled === '0' ? '0' : '1'));
								uci.set('breakfree', id, 'strategy', stratSel.value);
								uci.set('breakfree', id, 'test_url', chosenUrl || HC_PRESETS[0].url);
								uci.set('breakfree', id, 'interval', String(Math.max(30, parseInt(intInp.value, 10) || 180)));
								setOrUnset('member', members);
								setOrUnset('source_sub', chosenSubs);
								const balIsRe = subMatchSel.value === 'regex';
								setOrUnset('sub_name_match', (chosenSubs.length && balIsRe) ? 'regex' : '');
								setOrUnset('sub_include', chosenSubs.length ? parsePatterns(subIncInp.value, balIsRe) : []);
								setOrUnset('sub_exclude', chosenSubs.length ? parsePatterns(subExcInp.value, balIsRe) : []);
								setOrUnset('sub_proto', chosenSubs.length ? subProtoChips.values() : []);
								setOrUnset('sub_transport', chosenSubs.length ? subTransChips.values() : []);
								setOrUnset('sub_security', chosenSubs.length ? subSecChips.values() : []);
								const capVal = Math.max(1, Math.min(64, parseInt(subMaxInp.value, 10) || 30));
								setOrUnset('sub_max', chosenSubs.length ? String(capVal) : '');
								ui.hideModal();
								if (isNew) activeTab = 'balancers';
								commitAndApply(isNew ? _('Adding balancer...') : _('Saving balancer...'));
							}
						}, [ bf.text(_('Save')) ])
					])
				])
			], 'bf-dialog');
		};

		const renderHeaderAndTabs = () => {
			const nodesCount = getAllNodes().length;
			const balsCount = uci.sections('breakfree', 'balancer').length;
			const subsCount = uci.sections('breakfree', 'subscription').length;

			dom.content(headActions, [
				E('button', {
					'type': 'button',
					'class': 'btn',
					'click': openImportModal
				}, [ bf.text(_('Import a link or config')) ]),
				E('button', { 'type': 'button', 'class': 'btn', 'click': openWarp }, [ bf.text(_('Add WARP')) ]),
				E('button', {
					'type': 'button',
					'class': activeTab === 'nodes' ? 'btn cbi-button-add' : 'btn',
					'click': () => openNodeModal(null)
				}, [ bf.text(_('Add node')) ]),
				E('button', {
					'type': 'button',
					'class': activeTab === 'balancers' ? 'btn cbi-button-add' : 'btn',
					'click': () => openBalancerModal(null)
				}, [ bf.text(_('Add balancer')) ]),
				E('button', {
					'type': 'button',
					'class': activeTab === 'subs' ? 'btn cbi-button-add' : 'btn',
					'click': () => openSubModal(null)
				}, [ bf.text(_('Add subscription')) ])
			]);

			dom.content(subtabsEl, [
				E('button', {
					'type': 'button',
					'class': 'bf-subtab',
					'role': 'tab',
					'aria-selected': activeTab === 'nodes' ? 'true' : 'false',
					'click': () => { activeTab = 'nodes'; renderAll(); }
				}, [ bf.text(_('Nodes (%d)').format(nodesCount)) ]),
				E('button', {
					'type': 'button',
					'class': 'bf-subtab',
					'role': 'tab',
					'aria-selected': activeTab === 'balancers' ? 'true' : 'false',
					'click': () => { activeTab = 'balancers'; renderAll(); }
				}, [ bf.text(_('Balancers (%d)').format(balsCount)) ]),
				E('button', {
					'type': 'button',
					'class': 'bf-subtab',
					'role': 'tab',
					'aria-selected': activeTab === 'subs' ? 'true' : 'false',
					'click': () => { activeTab = 'subs'; renderAll(); }
				}, [ bf.text(_('Subscriptions (%d)').format(subsCount)) ])
			]);
		};

		const renderNodesTab = () => {
			const nodes = getAllNodes();
			const subs = uci.sections('breakfree', 'subscription');
			const subsMap = {};
			for (const s of subs) subsMap[s['.name']] = s;
			const activeProfId = stData?.live?.active_profile || uci.get('breakfree', 'main', 'active_profile') || '';
			const activeProfDefNode = activeProfId ? (uci.get('breakfree', activeProfId, 'default_node') || '') : '';
			const usedMap = bf.computeUsedNodes(uci, activeProfId);
			const groups = buildGroups(nodes, subs, usedMap);

			// Prune selected IDs that no longer exist
			const existingIds = new Set(nodes.map((n) => n['.name']));
			for (const id of Array.from(selectedIds))
				if (!existingIds.has(id)) selectedIds.delete(id);

			if (activeGroup !== 'all' && !groups.all.some((g) => g.id === activeGroup)) {
				const pref = groups.all.find((g) => g.hasUsed) || groups.all[0];
				activeGroup = pref ? pref.id : 'all';
			}

			const frag = [];
			const showGroupBar = groups.all.length > 1;

			if (showGroupBar) {
				const inlineGroups = groups.all.slice(0, 6);
				const overflowGroups = groups.all.slice(6);
				const chips = inlineGroups.map((g) => E('button', {
					'type': 'button',
					'class': 'bf-chip',
					'aria-pressed': activeGroup === g.id ? 'true' : 'false',
					'click': () => { activeGroup = g.id; visibleLimit = PAGE_SIZE; renderBody(); }
				}, [ bf.text(_('%s (%d)').format(g.label, g.count)) ]));

				if (overflowGroups.length) {
					const activeInMore = overflowGroups.find((g) => g.id === activeGroup);
					const moreMenu = E('details', { 'class': 'bf-menu' }, [
						E('summary', { 'class': 'bf-chip', 'aria-pressed': activeInMore ? 'true' : 'false' }, [
							bf.text(activeInMore ? _('%s (%d) ▾').format(activeInMore.label, activeInMore.count) : _('More ▾'))
						]),
						E('div', { 'class': 'bf-menu-pop' }, overflowGroups.map((g) => E('button', {
							'type': 'button',
							'click': () => { closeMenus(); activeGroup = g.id; visibleLimit = PAGE_SIZE; renderBody(); }
						}, [ bf.text(_('%s (%d)').format(g.label, g.count)) ])))
					]);
					moreMenu.addEventListener('toggle', () => { if (moreMenu.open) closeMenus(moreMenu); });
					chips.push(moreMenu);
				}
				frag.push(E('div', { 'class': 'bf-chips bf-desktop-only' }, chips));

				// Mobile single <select> with counts
				const mobSel = E('select', { 'class': 'bf-mobile-only', 'aria-label': _('Filter by group') },
					groups.all.map((g) => E('option', {
						'value': g.id,
						'selected': activeGroup === g.id ? 'selected' : null
					}, [ bf.text(_('%s (%d)').format(g.label, g.count)) ])));
				mobSel.addEventListener('change', () => {
					activeGroup = mobSel.value;
					visibleLimit = PAGE_SIZE;
					renderBody();
				});
				frag.push(mobSel);
			}

			// Subscription contextual bar when a subscription group is selected
			if (activeGroup.startsWith('sub:')) {
				const subId = activeGroup.slice(4);
				const subObj = subsMap[subId];
				if (subObj) {
					const meta = stData?.live?.sub_meta?.[subId] || {};
					const lastEpoch = Number(meta.last_updated || subObj.last_updated || subObj.last_update || 0);
					const lvSum = bf.formatSubLivenessSummary(meta, subObj.liveness_method || 'off');
					const bannerParts = [
						lastEpoch ? _('Updated %s').format(bf.fmtShort(lastEpoch, stData?.clock)) : _('Not synced yet')
					];
					if (lvSum) bannerParts.push(lvSum.text);
					const updBtn = E('button', {
						'type': 'button',
						'class': 'btn bf-btn-sm',
						'disabled': updatingSubs.has(subId) ? 'disabled' : null,
						'click': () => triggerSubUpdate(subObj, updBtn)
					}, [ bf.text(_('Update')) ]);
					frag.push(E('div', { 'class': 'bf-sub-banner' }, [
						E('span', { 'class': 'bf-meta' }, [
							bf.text(bannerParts.join(' · '))
						]),
						E('span', { 'class': 'bf-row' }, [
							updBtn,
							E('button', {
								'type': 'button',
								'class': 'btn bf-btn-sm',
								'click': () => openSubModal(subObj['.name'])
							}, [ bf.text(_('Manage subscription')) ])
						])
					]));
				}
			}

			// Search + Batch testing (Test all + Sort) toolbar
			const getFilteredNodes = () => {
				const q = searchQuery.trim().toLowerCase();
				let list = nodes.filter((n) => {
					if (!matchesGroup(n, activeGroup)) return false;
					if (q) {
						const hay = ((n.name || '') + ' ' + (n.address || '') + ' ' + (n.protocol || '') + ' ' + bf.formatNodeSpec(n) + ' ' + (n.group || '')).toLowerCase();
						if (!hay.includes(q)) return false;
					}
					return true;
				});
				if (sortMode === 'latency') {
					list = list.slice().sort((a, b) => {
						const la = getLatEntry(a['.name'], testMethod)?.res;
						const lb = getLatEntry(b['.name'], testMethod)?.res;
						const va = (la && la.ok && la.rtt_ms != null) ? la.rtt_ms : 999999;
						const vb = (lb && lb.ok && lb.rtt_ms != null) ? lb.rtt_ms : 999999;
						return va - vb;
					});
				}
				else {
					list = list.slice().sort((a, b) => {
						const ua = usedMap[a['.name']] ? 0 : 1;
						const ub = usedMap[b['.name']] ? 0 : 1;
						return ua - ub;
					});
				}
				return list;
			};

			const getTestableNodes = () => getFilteredNodes().filter((n) => {
				if (n.enabled === '0') return false;
				if (testMethod === 'tcp' && UDP_ONLY_PROTOS.has(String(n.protocol || '').toLowerCase())) return false;
				return true;
			});

			const testAllBtn = E('button', {
				'type': 'button',
				'class': 'btn',
				'click': () => startBatchTest(testMethod)
			});
			const updateTestCount = () => {
				const cnt = getTestableNodes().length;
				testAllBtn.textContent = _('Test all (%d)').format(cnt);
				testAllBtn.disabled = (cnt === 0);
			};

			const startBatchTest = (method, customTargets) => {
				testMethod = method || 'urltest';
				const targets = Array.isArray(customTargets) && customTargets.length
					? customTargets.slice()
					: getTestableNodes().map((n) => n['.name']);
				if (!targets.length) {
					feedbackEl.textContent = _('No enabled nodes to test.');
					return;
				}
				if (batchState && batchState.jobId)
					bf.callJobCancel(batchState.jobId).catch(() => {});
				if (batchState) batchState.cancel = true;
				const run = { jobId: null, cancel: false, done: 0, total: targets.length };
				batchState = run;

				for (const tid of targets) {
					if (!latencyCache[tid]) latencyCache[tid] = {};
					latencyCache[tid][testMethod] = { loading: true };
					updateLatencySlot(tid);
				}

				const renderProgress = () => {
					if (batchState !== run) return;
					if (run.cancel) {
						dom.content(feedbackEl, [ bf.text(_('Stopped after %d of %d nodes.').format(run.done, run.total)) ]);
						return;
					}
					if (run.done >= run.total) {
						dom.content(feedbackEl, [ bf.text(_('Tested %d nodes (%s).').format(run.total, METHOD_LABELS[testMethod] || 'URLTest')) ]);
						if (sortMode === 'latency') renderNodeListOnly();
						return;
					}
					dom.content(feedbackEl, [
						E('span', { 'class': 'bf-row' }, [
							bf.text(_('Testing %d of %d (%s)').format(run.done, run.total, METHOD_LABELS[testMethod] || 'URLTest')),
							E('button', {
								'type': 'button',
								'class': 'bf-link-btn',
								'click': () => {
									run.cancel = true;
									if (run.jobId) bf.callJobCancel(run.jobId).catch(() => {});
									for (const tid of targets) {
										if (latencyCache[tid]?.[testMethod]?.loading) {
											delete latencyCache[tid][testMethod];
											updateLatencySlot(tid);
										}
									}
									renderProgress();
								}
							}, [ bf.text(_('Stop')) ])
						])
					]);
				};
				renderProgress();

				bf.callJobStart('batch_test', { targets, method: testMethod }).then((job) => {
					if (!job?.ok || !job.id)
						throw new Error(job?.error || _('Failed to start batch test.'));
					run.jobId = job.id;
					if (run.cancel) {
						bf.callJobCancel(job.id).catch(() => {});
						return null;
					}
					const applied = new Set();
					const pollJob = () => {
						if (run.cancel || batchState !== run) return Promise.resolve();
						return bf.callJobStatus(job.id).then((st) => {
							if (run.cancel || batchState !== run) return;
							if (!st || !st.ok)
								throw new Error(st?.error || _('Batch test failed.'));
							const fresh = Object.fromEntries(Object.entries(st.results || {}).filter(([ tid ]) => !applied.has(tid)));
							bf.setNodeLatencies(fresh, testMethod);
							for (const [ tid, res ] of Object.entries(fresh)) {
								applied.add(tid);
								if (!latencyCache[tid]) latencyCache[tid] = {};
								latencyCache[tid][testMethod] = { loading: false, res, ts: Date.now() };
								updateLatencySlot(tid);
							}
							run.done = st.done || applied.size;
							if (st.status === 'running') {
								renderProgress();
								return new Promise((r) => setTimeout(r, 500)).then(pollJob);
							}
							for (const tid of targets) {
								if (!applied.has(tid) && latencyCache[tid]?.[testMethod]?.loading) {
									delete latencyCache[tid][testMethod];
									updateLatencySlot(tid);
								}
							}
							run.done = (st.status === 'done') ? run.total : run.done;
							if (st.status === 'cancelled') run.cancel = true;
							else if (st.status === 'failed') {
								dom.content(feedbackEl, [ bf.text(st.error || _('Batch test failed.')) ]);
								return;
							}
							renderProgress();
						});
					};
					return pollJob();
				}).catch((e) => {
					for (const tid of targets) {
						if (latencyCache[tid]?.[testMethod]?.loading) {
							delete latencyCache[tid][testMethod];
							updateLatencySlot(tid);
						}
					}
					feedbackEl.textContent = e.message || String(e);
				}).finally(() => {
					if (batchState === run) batchState = null;
				});
			};

			if (nodes.length > 0) {
				const searchInp = E('input', {
					'type': 'text',
					'class': 'bf-grow',
					'value': searchQuery,
					'placeholder': _('Search nodes...'),
					'aria-label': _('Search nodes')
				});
				searchInp.addEventListener('input', () => {
					searchQuery = searchInp.value;
					visibleLimit = PAGE_SIZE;
					updateTestCount();
					renderNodeListOnly();
				});

				const methodSel = E('select', { 'aria-label': _('Latency check method') }, [
					E('option', { 'value': 'urltest', 'selected': testMethod === 'urltest' ? 'selected' : null }, [ bf.text(_('Check: URLTest')) ]),
					E('option', { 'value': 'tcp', 'selected': testMethod === 'tcp' ? 'selected' : null }, [ bf.text(_('Check: TCP ping')) ]),
					E('option', { 'value': 'icmp', 'selected': testMethod === 'icmp' ? 'selected' : null }, [ bf.text(_('Check: ICMP ping')) ])
				]);
				methodSel.addEventListener('change', () => {
					testMethod = methodSel.value;
					saveTestMethod(testMethod);
					updateTestCount();
					if (sortMode === 'latency') {
						renderNodeListOnly();
					}
					else {
						for (const sid of Object.keys(latencyDom)) updateLatencySlot(sid);
					}
				});

				const sortSel = E('select', { 'aria-label': _('Sort nodes') }, [
					E('option', { 'value': 'default', 'selected': sortMode === 'default' ? 'selected' : null }, [ bf.text(_('Sort: Default')) ]),
					E('option', { 'value': 'latency', 'selected': sortMode === 'latency' ? 'selected' : null }, [ bf.text(_('Sort: Lowest latency')) ])
				]);
				sortSel.addEventListener('change', () => {
					sortMode = sortSel.value;
					renderNodeListOnly();
				});

				updateTestCount();
				frag.push(E('div', { 'class': 'bf-row', 'style': 'margin-bottom:10px;' }, [ searchInp, methodSel, testAllBtn, sortSel ]));
			}

			const bulkBarSlot = E('div');
			frag.push(bulkBarSlot);

			const deleteNodeIds = (ids) => {
				const subIds = [];
				const uciIds = [];
				for (const id of ids) {
					if (uci.get('breakfree', id)) uciIds.push(id);
					const obj = nodes.find((x) => x['.name'] === id);
					if (obj?.from_sub_cache || obj?.subscription) subIds.push(id);
					selectedIds.delete(id);
				}
				const delSub = subIds.length ? bf.callDeleteSubNodes(subIds).catch(() => null) : Promise.resolve();
				return delSub.then(() => {
					if (uciIds.length) {
						const fn = subIds.length ? commitImmediate : commitAndApply;
						return fn(_('Removing nodes...'), () => {
							for (const id of uciIds) uci.remove('breakfree', id);
						});
					}
					feedbackEl.textContent = _('Applying changes...');
					return bf.callAction('reload')
						.then(() => bf.waitActionDone(8000))
						.then(() => bf.callStatus())
						.then((fresh) => {
							if (fresh) stData = fresh;
							const res = bf.describeApplyResult(fresh);
							feedbackEl.textContent = res.message;
							if (res.ok)
								setTimeout(() => { if (feedbackEl.textContent === res.message) feedbackEl.textContent = ''; }, 3000);
							renderAll();
						});
				});
			};

			const renderBulkBar = () => {
				if (selectedIds.size === 0) {
					dom.content(bulkBarSlot, []);
					return;
				}
				const selArr = Array.from(selectedIds);
				dom.content(bulkBarSlot, [
					E('div', { 'class': 'bf-bulk-bar' }, [
						E('span', { 'class': 'bf-meta', 'style': 'font-weight:600;color:var(--bf-title);' }, [
							bf.text(_('Selected: %d').format(selArr.length))
						]),
						E('div', { 'class': 'bf-row' }, [
							E('button', {
								'type': 'button',
								'class': 'btn bf-btn-sm',
								'click': () => startBatchTest(testMethod, selArr)
							}, [ bf.text(_('Test selected (%d)').format(selArr.length)) ]),
							E('button', {
								'type': 'button',
								'class': 'btn bf-btn-sm',
								'click': () => openBalancerModal(null, selArr)
							}, [ bf.text(_('Create balancer')) ]),
							E('button', {
								'type': 'button',
								'class': 'btn bf-btn-sm cbi-button-negative',
								'click': () => {
									const inUseCount = selArr.filter((id) => Boolean(usedMap[id])).length;
									const body = [
										E('p', {}, [ bf.text(_('Delete %d selected node(s)?').format(selArr.length)) ])
									];
									if (inUseCount > 0) {
										body.push(E('div', { 'class': 'bf-notice', 'data-tone': 'warn' }, [
											bf.text(_('%d selected node(s) are currently used by active routing, balancer, or profile.').format(inUseCount))
										]));
									}
									body.push(E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:12px;' }, [
										E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Cancel')) ]),
										E('button', {
											'type': 'button',
											'class': 'btn cbi-button-negative',
											'click': () => {
												ui.hideModal();
												deleteNodeIds(selArr);
											}
										}, [ bf.text(_('Delete')) ])
									]));
									ui.showModal(_('Delete selected nodes'), [
										E('div', { 'class': 'bf bf-modal-form' }, body)
									], 'bf-dialog');
								}
							}, [ bf.text(_('Delete selected')) ]),
							E('button', {
								'type': 'button',
								'class': 'bf-link-btn',
								'click': () => { selectedIds.clear(); renderBulkBar(); renderNodeListOnly(); }
							}, [ bf.text(_('Clear')) ])
						])
					])
				]);
			};

			const listSlot = E('div');
			frag.push(listSlot);

			const renderNodeListOnly = () => {
				for (const k of Object.keys(latencyDom)) delete latencyDom[k];
				for (const k of Object.keys(regionDom)) delete regionDom[k];
				renderBulkBar();
				const filtered = getFilteredNodes();
				const sliceItems = filtered.slice(0, visibleLimit);
				const trRows = [];

				for (const n of sliceItems) {
					const sid = n['.name'];
					const enabled = n.enabled !== '0';
					const u = usedMap[sid];
					const balUses = (uci.sections('breakfree', 'balancer') || []).filter((b) => {
						const ms = Array.isArray(b.member) ? b.member : (b.member ? [ b.member ] : []);
						return ms.includes(sid);
					}).length;
					const isActiveNode = Boolean(u) || balUses > 0;
					const isDefaultNode = (sid === activeProfDefNode);
					const usageParts = [];
					if (u?.isDefault) usageParts.push(_('Profile default'));
					if (u?.rules === 1) usageParts.push(_('1 rule'));
					else if (u?.rules > 1) usageParts.push(_('%d rules').format(u.rules));
					if (u?.acls === 1) usageParts.push(_('1 device'));
					else if (u?.acls > 1) usageParts.push(_('%d devices').format(u.acls));
					if (u?.servers === 1) usageParts.push(_('1 server'));
					else if (u?.servers > 1) usageParts.push(_('%d servers').format(u.servers));
					const metaGroupParts = [];
					if (activeGroup === 'all') {
						if (n.subscription && subsMap[n.subscription]) metaGroupParts.push(subsMap[n.subscription].name || n.subscription);
						if (n.group) metaGroupParts.push(n.group);
					}

					const chk = E('input', {
						'type': 'checkbox',
						'checked': selectedIds.has(sid) ? 'checked' : null,
						'aria-label': _('Select %s').format(n.name || sid)
					});
					chk.addEventListener('change', () => {
						if (chk.checked) selectedIds.add(sid);
						else selectedIds.delete(sid);
						renderBulkBar();
					});

					const latSlot = E('div', { 'class': 'bf-cell-center', 'data-proto': n.protocol || '' }, [
						renderLatencyCell(sid, n.protocol)
					]);
					latencyDom[sid] = latSlot;

					const regSlot = E('div', { 'class': 'bf-cell-center' }, [
						renderRegionCell(sid)
					]);
					regionDom[sid] = regSlot;

					const starBtn = E('button', {
						'type': 'button',
						'class': 'btn bf-btn-sm bf-icon-btn bf-star-btn',
						'data-active': isDefaultNode ? 'true' : 'false',
						'title': isDefaultNode ? _('Default node for active profile') : _('Make default node'),
						'aria-label': isDefaultNode ? _('Default node for active profile') : _('Make default node'),
						'click': () => {
							if (!activeProfId || isDefaultNode) return;
							commitAndApply(_('Setting default node...'), () => {
								uci.set('breakfree', activeProfId, 'default_node', sid);
							});
						}
					}, [ bf.svgIcon(isDefaultNode ? 'star-filled' : 'star') ]);

					const editBtn = E('button', {
						'type': 'button',
						'class': 'btn bf-btn-sm bf-icon-btn',
						'title': _('Edit'),
						'aria-label': _('Edit'),
						'click': () => openNodeModal(sid)
					}, [ bf.svgIcon('pencil') ]);

					const confirmDeleteNode = () => {
						const body = [
							E('p', {}, [ bf.text(_('Delete "%s"?').format(n.name || sid)) ])
						];
						if (isActiveNode) {
							body.push(E('div', { 'class': 'bf-notice', 'data-tone': 'warn' }, [
								bf.text(_('This node is currently used by active routing or profile.'))
							]));
						}
						body.push(E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:12px;' }, [
							E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Cancel')) ]),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button-negative',
								'click': () => {
									ui.hideModal();
									deleteNodeIds([ sid ]);
								}
							}, [ bf.text(_('Delete')) ])
						]));
						ui.showModal(_('Delete node'), [
							E('div', { 'class': 'bf bf-modal-form' }, body)
						], 'bf-dialog');
					};

					const delBtn = E('button', {
						'type': 'button',
						'class': 'btn bf-btn-sm bf-icon-btn bf-icon-danger',
						'title': _('Delete'),
						'aria-label': _('Delete'),
						'click': confirmDeleteNode
					}, [ bf.svgIcon('trash') ]);

					const addrStr = (n.address || '') + (n.port ? ':' + n.port : '');
					const statusNodeMeta = (stData?.nodes || []).find((x) => x.id === sid);
					const reqCore = statusNodeMeta?.required_core || 'either';
					const mainCore = stData?.live?.proxy?.engine_plan?.main_core || stData?.live?.proxy?.core || null;
					const caps = stData?.live?.cores || {};
					let bridgeTag = null;
					let bridgeWarn = null;
					if (reqCore !== 'either' && mainCore && reqCore !== mainCore) {
						if (!caps[reqCore]?.installed) {
							bridgeWarn = E('div', { 'class': 'bf-proto-sub', 'style': 'color:var(--bf-warn);' }, [
								bf.text(_('%s not installed').format(bf.coreDisplayName(reqCore)))
							]);
						}
						else {
							bridgeTag = E('div', { 'class': 'bf-proto-sub' }, [
								bf.text(_('via %s bridge').format(bf.coreDisplayName(reqCore)))
							]);
						}
					}

					const protoParts = bf.formatNodeProtocolParts(n);
					const trCls = [
						enabled ? '' : 'bf-row-disabled',
						(isActiveNode && enabled) ? 'bf-row-active' : ''
					].filter(Boolean).join(' ');

					trRows.push(E('tr', { 'class': trCls || null }, [
						E('td', { 'class': 'bf-col-chk bf-full' }, [ chk ]),
						E('td', { 'class': 'bf-col-proto', 'data-label': _('Protocol') }, [
							E('div', { 'class': 'bf-proto-main' }, [ bf.text(protoParts.base || (PROTO_LABELS[n.protocol] || n.protocol || '')) ]),
							protoParts.detail ? E('div', { 'class': 'bf-proto-sub' }, [ bf.text(protoParts.detail) ]) : null,
							bridgeTag,
							bridgeWarn
						].filter(Boolean)),
						E('td', { 'class': 'bf-col-node bf-full' }, [
							E('div', { 'class': 'bf-item-title' }, [ bf.text(n.name || sid) ]),
							isActiveNode ? E('div', { 'class': 'bf-item-sub bf-row', 'style': 'gap:6px;' }, [
								bf.dot(_('In use'), 'ok'),
								usageParts.length ? E('span', {}, [ bf.text(usageParts.join(', ')) ]) : null
							].filter(Boolean)) : null,
							(n.liveness_protected || statusNodeMeta?.liveness_protected) ? E('div', { 'class': 'bf-item-sub', 'style': 'color:var(--bf-warn);' }, [
								bf.text(_('Failed last availability check (kept because it is in use)'))
							]) : null,
							E('div', { 'class': 'bf-item-sub bf-mono' }, [ bf.text(addrStr) ]),
							metaGroupParts.length ? E('div', { 'class': 'bf-item-sub' }, [ bf.text(metaGroupParts.join(' / ')) ]) : null
						].filter(Boolean)),
						E('td', { 'class': 'bf-col-lat', 'data-label': _('Latency') }, [ latSlot ]),
						E('td', { 'class': 'bf-col-reg', 'data-label': (uci.get('breakfree', 'main', 'ipv6') === '1') ? _('Region (IPv4 / IPv6)') : _('Region') }, [ regSlot ]),
						E('td', { 'class': 'bf-col-act bf-full' }, [
							E('div', { 'class': 'bf-item-actions' }, [ starBtn, editBtn, delBtn ])
						])
					]));
				}

				const allVisibleSelected = sliceItems.length > 0 && sliceItems.every((x) => selectedIds.has(x['.name']));
				const selectAllChk = E('input', {
					'type': 'checkbox',
					'checked': allVisibleSelected ? 'checked' : null,
					'aria-label': _('Select all visible nodes')
				});
				selectAllChk.addEventListener('change', () => {
					for (const x of sliceItems) {
						if (selectAllChk.checked) selectedIds.add(x['.name']);
						else selectedIds.delete(x['.name']);
					}
					renderNodeListOnly();
				});

				const out = [];
				if (!trRows.length) {
					const emptyKids = [
						bf.text(nodes.length ? _('No nodes match in this group.') + ' ' : _('No proxy nodes configured yet. Add a node or import share links.'))
					];
					if (nodes.length && activeGroup !== 'all') {
						emptyKids.push(E('button', {
							'type': 'button',
							'class': 'bf-link-btn',
							'click': () => { activeGroup = 'all'; renderBody(); }
						}, [ bf.text(_('Search all nodes')) ]));
					}
					out.push(E('div', { 'class': 'bf-list' }, [
						E('div', { 'class': 'bf-item-wrap' }, [
							E('div', { 'class': 'bf-meta', 'style': 'padding:14px 4px;' }, emptyKids)
						])
					]));
				}
				else {
					out.push(E('div', { 'class': 'bf-table-wrap' }, [
						E('table', { 'class': 'bf-table bf-nodes-table' }, [
							E('thead', {}, [
								E('tr', {}, [
									E('th', { 'class': 'bf-col-chk', 'scope': 'col' }, [ selectAllChk ]),
									E('th', { 'class': 'bf-col-proto', 'scope': 'col' }, [ bf.text(_('Protocol')) ]),
									E('th', { 'class': 'bf-col-node', 'scope': 'col' }, [ bf.text(_('Node')) ]),
									E('th', { 'class': 'bf-col-lat', 'scope': 'col' }, [ bf.text(_('Latency')) ]),
									E('th', { 'class': 'bf-col-reg', 'scope': 'col' }, [ bf.text((uci.get('breakfree', 'main', 'ipv6') === '1') ? _('Region (IPv4 / IPv6)') : _('Region')) ]),
									E('th', { 'class': 'bf-col-act', 'scope': 'col' })
								])
							]),
							E('tbody', {}, trRows)
						])
					]));
				}

				if (filtered.length > visibleLimit) {
					out.push(E('div', { 'class': 'bf-pagination' }, [
						E('span', { 'class': 'bf-meta' }, [ bf.text(_('Showing %d of %d').format(sliceItems.length, filtered.length)) ]),
						E('button', {
							'type': 'button',
							'class': 'btn',
							'click': () => { visibleLimit += PAGE_SIZE; renderNodeListOnly(); }
						}, [ bf.text(_('Show more')) ])
					]));
				}
				dom.content(listSlot, out);
			};

			renderNodeListOnly();
			dom.content(bodySlot, frag);
		};

		const renderSubsTab = () => {
			const subs = uci.sections('breakfree', 'subscription');
			if (!subs.length) {
				dom.content(bodySlot, [
					E('div', { 'class': 'bf-list' }, [
						E('div', { 'class': 'bf-item-wrap' }, [
							E('div', { 'class': 'bf-meta', 'style': 'padding:14px 4px;' }, [
								bf.text(_('No subscriptions added yet. Add a subscription URL (share links or Clash YAML) to import and keep provider nodes in sync.'))
							])
						])
					])
				]);
				return;
			}

			const rows = subs.map((s) => {
				const sid = s['.name'];
				const meta = stData?.live?.sub_meta?.[sid] || {};
				const totalCached = parseInt(String(meta.total_cached ?? meta.last_count ?? s.last_count ?? '0'), 10);
				const shownCount = meta.shown != null ? parseInt(String(meta.shown), 10) : totalCached;
				const filteredCount = parseInt(String(meta.filtered || 0), 10) + parseInt(String(meta.info_hidden || 0), 10) + parseInt(String(meta.liveness_hidden || 0), 10);
				const lastEpoch = Number(meta.last_updated || s.last_updated || s.last_update || 0);
				const lastErr = meta.last_error || s.last_error || '';
				const lvSum = bf.formatSubLivenessSummary(meta, s.liveness_method || 'off');
				const provHrs = Number(meta.provider_interval_hours || 0);
				const effHrs = (s.update_interval_auto === '1' && provHrs >= 1) ? provHrs : parseInt(s.update_interval_hours || '24', 10);
				const countLabel = (filteredCount > 0 && totalCached > shownCount)
					? _('%d of %d nodes').format(shownCount, totalCached)
					: (shownCount === 1 ? _('1 node') : _('%d nodes').format(shownCount));
				const metaLine1 = [
					countLabel,
					lastEpoch ? _('updated %s').format(bf.fmtShort(lastEpoch, stData?.clock)) : _('not synced yet')
				].join(', ');
				const metaLine2Parts = [];
				if (s.enabled !== '0')
					metaLine2Parts.push(_('Every %d h').format(effHrs) + (s.update_interval_auto === '1' && provHrs >= 1 ? ' (' + _('provider') + ')' : ''));
				if (s.fetch_via && s.fetch_via !== 'direct')
					metaLine2Parts.push(_('via %s').format(s.fetch_via === 'active' ? _('active proxy') : bf.formatDestinationLabel(s.fetch_via, uci, stData?.live?.interfaces || [])));
				const metaLine2 = metaLine2Parts.join(' · ');

				const uiInfo = bf.formatSubUserinfo(meta.userinfo, stData?.clock?.now);
				let quotaEl = null;
				if (uiInfo) {
					const qParts = [];
					if (uiInfo.quotaText) {
						qParts.push(E('span', { 'class': 'bf-item-sub' }, [ bf.text(uiInfo.quotaText) ]));
						if (uiInfo.pct != null) {
							qParts.push(E('div', { 'class': 'bf-quota-bar', 'title': `${uiInfo.pct}%` }, [
								E('div', { 'class': 'bf-quota-fill', 'data-tone': uiInfo.tone, 'style': `width:${uiInfo.pct}%;` })
							]));
						}
					}
					if (uiInfo.expiryText) {
						qParts.push(E('span', {
							'class': 'bf-item-sub',
							'style': uiInfo.expiryTone === 'bad' ? 'color:var(--bf-bad);font-weight:600;' : (uiInfo.expiryTone === 'warn' ? 'color:var(--bf-warn);' : '')
						}, [ bf.text(uiInfo.expiryText) ]));
					}
					quotaEl = E('div', { 'class': 'bf-quota-wrap' }, qParts);
				}

				const updBtn = E('button', {
					'type': 'button',
					'class': 'btn bf-btn-sm',
					'disabled': updatingSubs.has(sid) ? 'disabled' : null,
					'click': () => triggerSubUpdate(s, updBtn)
				}, [ bf.text(_('Update')) ]);

				const menu = E('details', { 'class': 'bf-menu' }, [
					E('summary', { 'class': 'btn bf-btn-sm', 'aria-label': _('More actions') }, [ bf.text('⋯') ]),
					E('div', { 'class': 'bf-menu-pop' }, [
						E('button', { 'type': 'button', 'click': () => { closeMenus(); activeTab = 'nodes'; activeGroup = 'sub:' + sid; renderAll(); } }, [ bf.text(_('View nodes')) ]),
						E('button', { 'type': 'button', 'click': () => { closeMenus(); openSubModal(sid); } }, [ bf.text(_('Edit')) ]),
						E('button', {
							'type': 'button',
							'class': 'bf-danger',
							'click': () => {
								closeMenus();
								const delDraftWarn = E('div', { 'class': 'bf-notice', 'data-tone': 'warn', 'hidden': 'hidden' });
								uci.changes('breakfree').then((chg) => {
									const n = (chg && Array.isArray(chg.breakfree)) ? chg.breakfree.length : 0;
									if (n > 0) {
										delDraftWarn.textContent = _('Deleting this subscription will also apply %d unsaved change(s).').format(n);
										delDraftWarn.hidden = false;
									}
								}).catch(() => {});
								ui.showModal(_('Delete subscription'), [
									E('div', { 'class': 'bf bf-modal-form' }, [
										E('p', {}, [ bf.text(_('Delete subscription "%s" and all its imported nodes?').format(s.name || sid)) ]),
										delDraftWarn,
										E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:12px;' }, [
											E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Cancel')) ]),
											E('button', {
												'type': 'button',
												'class': 'btn cbi-button-negative',
												'click': () => {
													ui.hideModal();
													bf.callDeleteSubscription(sid).then((r) => {
														if (r && r.ok === false) {
															feedbackEl.textContent = r.error || _('Cannot delete subscription.');
															return;
														}
														commitImmediate(_('Removing subscription...'), () => {
															uci.remove('breakfree', sid);
															for (const n of (uci.sections('breakfree', 'node') || []))
																if (n.subscription === sid) uci.remove('breakfree', n['.name']);
														});
													}).catch((e) => {
														feedbackEl.textContent = e.message || String(e);
													});
												}
											}, [ bf.text(_('Delete')) ])
										])
									])
								], 'bf-dialog');
							}
						}, [ bf.text(_('Delete')) ])
					])
				]);
				menu.addEventListener('toggle', () => { if (menu.open) closeMenus(menu); });

				const titleSuffix = (meta.title && meta.title !== (s.name || sid))
					? E('span', { 'class': 'bf-meta', 'style': 'margin-inline-start:8px;font-weight:400;' }, [ bf.text(meta.title) ])
					: null;

				const wrap = E('div', { 'class': 'bf-item-wrap' }, [
					E('div', { 'class': 'bf-item bf-item-2col' }, [
						E('div', {}, [
							E('div', { 'class': 'bf-row', 'style': 'align-items:baseline;flex-wrap:wrap;' }, [
								E('button', {
									'type': 'button',
									'class': 'bf-link-btn bf-item-title',
									'style': 'text-decoration:none;',
									'click': () => { activeTab = 'nodes'; activeGroup = 'sub:' + sid; renderAll(); }
								}, [ bf.text(s.name || sid) ]),
								titleSuffix
							].filter(Boolean)),
							E('div', { 'class': 'bf-item-sub' }, [ bf.text(metaLine1) ]),
							metaLine2 ? E('div', { 'class': 'bf-item-sub' }, [ bf.text(metaLine2) ]) : null,
							lvSum ? E('div', { 'class': 'bf-item-sub', 'style': lvSum.tone === 'warn' ? 'color:var(--bf-warn);' : '' }, [ bf.text(lvSum.text) ]) : null,
							quotaEl
						].filter(Boolean)),
						E('div', { 'class': 'bf-item-actions' }, [ updBtn, menu ])
					])
				]);
				if (meta.filter_error) {
					wrap.appendChild(E('div', { 'class': 'bf-notice', 'data-tone': 'warn', 'style': 'margin:0 0 10px;' }, [
						bf.text(_('Filter error: %s').format(meta.filter_error))
					]));
				}
				if (lastErr) {
					wrap.appendChild(E('div', { 'class': 'bf-notice', 'data-tone': 'bad', 'style': 'margin:0 0 10px;' }, [
						bf.text(lastErr)
					]));
				}
				return wrap;
			});

			dom.content(bodySlot, [ E('div', { 'class': 'bf-list' }, rows) ]);
		};

		const renderBalancersTab = () => {
			const bals = uci.sections('breakfree', 'balancer');
			if (!bals.length) {
				dom.content(bodySlot, [
					E('div', { 'class': 'bf-list' }, [
						E('div', { 'class': 'bf-item-wrap' }, [
							E('div', { 'class': 'bf-meta', 'style': 'padding:14px 4px;' }, [
								bf.text(_('No balancers yet. Create a Failover, Lowest latency, or Load balance group to switch automatically when a node goes down.'))
							])
						])
					])
				]);
				return;
			}

			const rows = bals.map((b) => {
				const bid = b['.name'];
				const enabled = b.enabled !== '0';
				const stBal = (stData?.balancers || []).find((x) => x.id === bid);
				const members = (stBal && Array.isArray(stBal.members))
					? stBal.members
					: (Array.isArray(b.member) ? b.member : (b.member ? [ b.member ] : []));
				const dyn = stBal?.dynamic || null;
				const stLabel = _(bf.BALANCER_STRATEGY_LABELS[b.strategy || 'lowest_latency'] || 'Lowest latency');
				const bc = balCache[bid];

				let midNode;
				if (bc?.loading) {
					midNode = E('span', { 'class': 'bf-meta' }, [ bf.text(_('Testing %d members...').format(members.length)) ]);
				}
				else if (bc?.res) {
					const r = bc.res;
					if (r.healthy > 0) {
						const top = r.active_member ? (r.active_member.node || r.active_member.name || '') : '';
						const rtt = r.active_member?.rtt_ms != null ? (' (' + _('%d ms').format(r.active_member.rtt_ms) + ')') : '';
						midNode = E('div', {}, [
							bf.dot(b.strategy === 'load_balance'
								? _('%d of %d healthy').format(r.healthy, r.total)
								: (top ? (top + rtt) : _('%d of %d healthy').format(r.healthy, r.total)), 'ok'),
							b.strategy !== 'load_balance'
								? E('div', { 'class': 'bf-item-sub' }, [ bf.text(_('%d of %d healthy').format(r.healthy, r.total)) ])
								: null
						].filter(Boolean));
					}
					else {
						midNode = bf.dot(_('Traffic blocked. No healthy nodes.'), 'bad');
					}
				}
				else if (!members.length) {
					midNode = bf.dot(_('No matching nodes, traffic blocked'), 'bad');
				}
				else {
					const names = members.slice(0, 3).map((m) => bf.formatDestinationLabel(m, uci, stData?.live?.interfaces || [])).join(', ');
					midNode = E('div', { 'class': 'bf-meta' }, [
						bf.text(members.length > 3 ? (names + ` +${members.length - 3}`) : names)
					]);
				}

				const dynSubNames = dyn && Array.isArray(dyn.subs) && dyn.subs.length
					? dyn.subs.map((sid) => uci.get('breakfree', sid, 'name') || sid).join(', ')
					: null;
				const subLine = dynSubNames
					? _('Auto from %s').format(dynSubNames) + (dyn.truncated ? ' (' + _('capped at %d').format(dyn.used) + ')' : '')
					: null;

				const runTest = () => {
					balCache[bid] = { loading: true };
					renderBody();
					bf.callTestBalancer(bid, 'urltest').then((res) => {
						balCache[bid] = { loading: false, res };
						renderBody();
					}).catch((e) => {
						balCache[bid] = { loading: false, res: { ok: false, healthy: 0, total: members.length, error: e.message || String(e) } };
						renderBody();
					});
				};

				const menu = E('details', { 'class': 'bf-menu' }, [
					E('summary', { 'class': 'btn bf-btn-sm', 'aria-label': _('More actions') }, [ bf.text('⋯') ]),
					E('div', { 'class': 'bf-menu-pop' }, [
						E('button', { 'type': 'button', 'click': () => { closeMenus(); runTest(); } }, [ bf.text(_('Test health')) ]),
						E('button', {
							'type': 'button',
							'class': 'bf-danger',
							'click': () => {
								closeMenus();
								const usedMap = bf.computeUsedNodes(uci, stData?.live?.active_profile);
								if (usedMap['bal:' + bid]) {
									feedbackEl.textContent = _('Cannot delete "%s": assigned to active routing or profile.').format(b.name || bid);
									return;
								}
								uci.remove('breakfree', bid);
								commitAndApply(_('Removing balancer...'));
							}
						}, [ bf.text(_('Delete')) ])
					])
				]);
				menu.addEventListener('toggle', () => { if (menu.open) closeMenus(menu); });

				const wrap = E('div', { 'class': 'bf-item-wrap' }, [
					E('div', { 'class': 'bf-item bf-item-no-check' + (enabled ? '' : ' bf-item-disabled') }, [
						E('div', { 'class': 'bf-item-main' }, [
							E('div', {}, [
								E('div', { 'class': 'bf-item-title' }, [ bf.text(b.name || bid) ]),
								E('div', { 'class': 'bf-item-sub' }, [
									bf.text(_('%s (%s)').format(stLabel, members.length === 1 ? _('1 node') : _('%d nodes').format(members.length)))
								]),
								subLine ? E('div', { 'class': 'bf-item-sub' }, [ bf.text(subLine) ]) : null
							].filter(Boolean))
						]),
						E('div', { 'class': 'bf-item-mid' }, [ midNode ]),
						E('div', { 'class': 'bf-item-actions' }, [
							E('button', { 'type': 'button', 'class': 'btn bf-btn-sm', 'disabled': bc?.loading ? 'disabled' : null, 'click': runTest }, [ bf.text(_('Test')) ]),
							E('button', { 'type': 'button', 'class': 'btn bf-btn-sm', 'click': () => openBalancerModal(bid) }, [ bf.text(_('Edit')) ]),
							menu
						])
					])
				]);

				if (bc?.res?.members?.length) {
					wrap.appendChild(E('div', { 'class': 'bf-region-panel' }, [
						bf.kv(bc.res.members.map((mr) => [
							mr.node || mr.name || mr.target,
							mr.ok
								? bf.dot(mr.rtt_ms != null ? `${mr.rtt_ms} ms` : _('Healthy'), 'ok')
								: bf.dot(mr.error || _('Failed'), 'bad')
						]))
					]));
				}
				return wrap;
			});

			dom.content(bodySlot, [ E('div', { 'class': 'bf-list' }, rows) ]);
		};

		const renderBody = () => {
			if (activeTab === 'nodes') renderNodesTab();
			else if (activeTab === 'balancers') renderBalancersTab();
			else renderSubsTab();
		};

		const renderAll = () => {
			renderHeaderAndTabs();
			renderBody();
		};

		root.appendChild(E('div', { 'class': 'bf-page-head' }, [
			E('h2', {}, [ bf.text(_('Nodes')) ]),
			headActions
		]));
		root.appendChild(subtabsEl);
		root.appendChild(pendingBar.el);
		root.appendChild(feedbackEl);
		root.appendChild(bodySlot);

		renderAll();

		document.addEventListener('click', (ev) => {
			if (!ev.target.closest('.bf-menu')) closeMenus();
		});

		window.addEventListener('hashchange', () => {
			const h = window.location.hash || '';
			activeTab = (h === '#balancers') ? 'balancers' : ((h === '#subs') ? 'subs' : 'nodes');
			renderAll();
		});

		return root;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});

'use strict';
'require view';
'require uci';
'require rpc';
'require ui';
'require dom';
'require breakfree.common as bf';
'require breakfree.qr as qrMod';

const callKeygen = rpc.declare({
	object: 'luci.breakfree',
	method: 'keygen',
	params: [ 'kind' ],
	reject: true
});

const SRV_PROTOS = [
	[ 'hysteria2', 'Hysteria2 (UDP)' ],
	[ 'vless', 'VLESS (TCP)' ],
	[ 'trojan', 'Trojan (TCP)' ],
	[ 'shadowsocks', 'Shadowsocks (TCP + UDP)' ],
	[ 'vmess', 'VMess (TCP)' ],
	[ 'tuic', 'TUIC v5 (UDP, sing-box)' ],
	[ 'socks', 'SOCKS5 (TCP + UDP)' ],
	[ 'http', 'HTTP Proxy (TCP)' ],
	[ 'mixed', 'Mixed HTTP + SOCKS5 (sing-box)' ]
];

const PROTO_SHORT = {
	hysteria2: 'Hysteria2',
	vless: 'VLESS',
	trojan: 'Trojan',
	shadowsocks: 'Shadowsocks',
	vmess: 'VMess',
	tuic: 'TUIC v5',
	socks: 'SOCKS5',
	http: 'HTTP',
	mixed: 'Mixed'
};

const SHAREABLE_PROTOS = new Set([ 'hysteria2', 'vless', 'trojan', 'shadowsocks', 'tuic' ]);

function asArray(v) {
	if (Array.isArray(v)) return v.slice();
	if (v == null || v === '') return [];
	return [ String(v) ];
}

function fmtHost(h) {
	const s = String(h || '').trim();
	if (s.includes(':') && !s.startsWith('[')) return `[${s}]`;
	return s;
}

function makeMaskedField(val, opts) {
	opts = opts || {};
	const inp = E('input', {
		'type': 'password',
		'value': val || '',
		'placeholder': opts.placeholder || '',
		'autocomplete': 'off'
	});
	const copyMsg = E('span', { 'class': 'bf-meta' });
	const revBtn = E('button', {
		'type': 'button',
		'class': 'btn bf-btn-sm',
		'click': () => {
			const hidden = inp.type === 'password';
			inp.type = hidden ? 'text' : 'password';
			revBtn.textContent = hidden ? _('Hide') : _('Show');
		}
	}, [ bf.text(_('Show')) ]);
	const copyBtn = E('button', {
		'type': 'button',
		'class': 'btn bf-btn-sm',
		'click': () => {
			if (!inp.value) return;
			bf.copyText(inp.value).then((ok) => {
				copyMsg.textContent = ok ? _('Copied') : _('Copy unavailable');
				setTimeout(() => { copyMsg.textContent = ''; }, 2000);
			});
		}
	}, [ bf.text(_('Copy')) ]);

	const kids = [ inp, revBtn, copyBtn ];
	if (opts.onGenerate) {
		const genBtn = E('button', {
			'type': 'button',
			'class': 'btn bf-btn-sm',
			'click': () => opts.onGenerate(inp, genBtn, copyMsg)
		}, [ bf.text(_('Generate')) ]);
		kids.push(genBtn);
	}
	kids.push(copyMsg);
	return { inp, row: E('div', { 'class': 'bf-secret-row' }, kids) };
}

function buildShareUri(srv, client, pubHost, pubPort, shareInfo) {
	const host = fmtHost(pubHost);
	const port = String(pubPort || srv.port || '').trim();
	if (!host || !port)
		return { error: _('Enter a public domain or IP address and external port.') };

	const label = encodeURIComponent(`${srv.name || srv['.name']}${client ? ' (' + (client.name || client['.name']) + ')' : ''}`);
	const p = srv.protocol;

	const encodeQuery = (pairs) => pairs
		.filter(([ , v ]) => v !== undefined && v !== null && v !== '')
		.map(([ k, v ]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`)
		.join('&');
	const compactJson = (raw) => {
		const s = String(raw || '').trim();
		if (!s) return '';
		try { return JSON.stringify(JSON.parse(s)); } catch (e) { return s; }
	};

	if (p === 'hysteria2') {
		const pass = client?.password || srv.password || '';
		if (!pass) return { error: _('Selected client has no password set.') };
		const q = [ [ 'sni', pubHost.trim() ] ];
		if (srv.obfs_type === 'salamander' && srv.obfs_password) {
			q.push([ 'obfs', 'salamander' ]);
			q.push([ 'obfs-password', srv.obfs_password ]);
		}
		if (shareInfo?.cert_pin) q.push([ 'pinSHA256', shareInfo.cert_pin ]);
		return { uri: `hysteria2://${encodeURIComponent(pass)}@${host}:${port}?${encodeQuery(q)}#${label}` };
	}

	if (p === 'vless') {
		const uuid = client?.uuid || '';
		if (!uuid) return { error: _('Selected client has no UUID set.') };
		const sec = srv.security || 'reality';
		const tr = srv.transport || 'tcp';
		const q = [
			[ 'encryption', (srv.vless_encryption && srv.vless_encryption.trim()) ? srv.vless_encryption.trim() : 'none' ],
			[ 'security', sec ],
			[ 'type', tr ]
		];
		if (srv.flow && tr === 'tcp') q.push([ 'flow', srv.flow ]);
		if (sec === 'reality') {
			const pbk = shareInfo?.public_key || srv.reality_public_key || '';
			if (!pbk)
				return { error: _('REALITY public key is unavailable. Regenerate the keypair or save the public key on the server first.') };
			const snis = asArray(srv.reality_server_names);
			const sids = asArray(srv.reality_short_ids);
			const sniFallback = (srv.reality_dest || '').replace(/:[0-9]+$/, '').trim();
			q.push([ 'pbk', pbk ]);
			q.push([ 'fp', 'chrome' ]);
			if (snis.length) q.push([ 'sni', snis[0] ]);
			else if (sniFallback) q.push([ 'sni', sniFallback ]);
			if (sids.length) q.push([ 'sid', sids[0] ]);
			if (srv.reality_mldsa65_verify) q.push([ 'pqv', srv.reality_mldsa65_verify ]);
		}
		else if (sec === 'tls') {
			q.push([ 'sni', pubHost.trim() ]);
			if (srv.alpn) q.push([ 'alpn', srv.alpn ]);
		}
		if (tr === 'ws' || tr === 'httpupgrade') {
			q.push([ 'path', srv.ws_path || '/' ]);
			if (srv.ws_host) q.push([ 'host', srv.ws_host ]);
		}
		else if (tr === 'grpc') {
			q.push([ 'serviceName', srv.grpc_service || 'grpc' ]);
		}
		else if (tr === 'xhttp') {
			q.push([ 'path', srv.xhttp_path || '/api/v1/update' ]);
			if (srv.xhttp_host) q.push([ 'host', srv.xhttp_host ]);
			if (srv.xhttp_mode) q.push([ 'mode', srv.xhttp_mode ]);
			const extra = compactJson(srv.xhttp_extra);
			if (extra) q.push([ 'extra', extra ]);
		}
		return { uri: `vless://${encodeURIComponent(uuid)}@${host}:${port}?${encodeQuery(q)}#${label}` };
	}

	if (p === 'trojan') {
		const pass = client?.password || '';
		if (!pass) return { error: _('Selected client has no password set.') };
		const sec = srv.security || 'tls';
		const tr = srv.transport || 'tcp';
		const q = [
			[ 'security', sec ],
			[ 'type', tr ]
		];
		if (sec === 'reality') {
			const pbk = shareInfo?.public_key || srv.reality_public_key || '';
			if (pbk) q.push([ 'pbk', pbk ]);
			q.push([ 'fp', 'chrome' ]);
			const snis = asArray(srv.reality_server_names);
			const sids = asArray(srv.reality_short_ids);
			const sniFallback = (srv.reality_dest || '').replace(/:[0-9]+$/, '').trim();
			if (snis.length) q.push([ 'sni', snis[0] ]);
			else if (sniFallback) q.push([ 'sni', sniFallback ]);
			if (sids.length) q.push([ 'sid', sids[0] ]);
			if (srv.reality_mldsa65_verify) q.push([ 'pqv', srv.reality_mldsa65_verify ]);
		}
		else {
			q.push([ 'sni', pubHost.trim() ]);
		}
		if (srv.alpn) q.push([ 'alpn', srv.alpn ]);
		if (tr === 'ws' || tr === 'httpupgrade') {
			q.push([ 'path', srv.ws_path || '/' ]);
			if (srv.ws_host) q.push([ 'host', srv.ws_host ]);
		}
		else if (tr === 'grpc') {
			q.push([ 'serviceName', srv.grpc_service || 'grpc' ]);
		}
		else if (tr === 'xhttp') {
			q.push([ 'path', srv.xhttp_path || '/api/v1/update' ]);
			if (srv.xhttp_host) q.push([ 'host', srv.xhttp_host ]);
			if (srv.xhttp_mode) q.push([ 'mode', srv.xhttp_mode ]);
			const extra = compactJson(srv.xhttp_extra);
			if (extra) q.push([ 'extra', extra ]);
		}
		return { uri: `trojan://${encodeURIComponent(pass)}@${host}:${port}?${encodeQuery(q)}#${label}` };
	}

	if (p === 'shadowsocks') {
		const method = srv.method || '2022-blake3-aes-128-gcm';
		const srvPass = (srv.password || '').trim();
		const cliPass = (client?.password || '').trim();
		let pass = srvPass || cliPass;
		if (method.startsWith('2022-') && srvPass && cliPass && srvPass !== cliPass)
			pass = `${srvPass}:${cliPass}`;
		if (!pass) return { error: _('Configure a server or client password first.') };
		const b64 = btoa(`${method}:${pass}`);
		return { uri: `ss://${b64}@${host}:${port}#${label}` };
	}

	if (p === 'tuic') {
		const uuid = client?.uuid || '';
		const pass = client?.password || '';
		if (!uuid || !pass) return { error: _('TUIC requires both UUID and password on the selected client.') };
		const q = [
			[ 'sni', pubHost.trim() ],
			[ 'alpn', srv.alpn || 'h3' ],
			[ 'congestion_control', srv.congestion_control || 'bbr' ]
		];
		return { uri: `tuic://${encodeURIComponent(uuid)}:${encodeURIComponent(pass)}@${host}:${port}?${encodeQuery(q)}#${label}` };
	}

	return { error: _('Share links are not supported for %s servers.').format(PROTO_SHORT[p] || p) };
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
		let srvLive = {};
		let srvWarnings = {};
		const refreshLiveMaps = (st) => {
			srvLive = {};
			const inst = st?.live?.servers?.instances || {};
			for (const [ id, info ] of Object.entries(inst))
				srvLive[id] = { running: Boolean(info && (info.running !== false)) };
			srvWarnings = {};
			for (const w of (st?.status?.warnings || [])) {
				if (w && w.server) {
					srvWarnings[w.server] = srvWarnings[w.server] || [];
					srvWarnings[w.server].push(w.message || String(w));
				}
			}
		};
		refreshLiveMaps(stData);

		const root = E('div', { 'class': 'bf' });
		const feedbackEl = bf.feedback('');
		const serversListEl = E('div', { 'class': 'bf-list' });
		const clientsListEl = E('div', { 'class': 'bf-list' });

		const pendingBar = bf.createPendingBar(uci, {
			status: stData,
			feedbackEl,
			onApplied: (st) => {
				if (st) refreshLiveMaps(st);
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

		const openShareModal = (opts) => {
			opts = opts || {};
			const servers = uci.sections('breakfree', 'server');
			const users = uci.sections('breakfree', 'user');
			const userMap = {};
			for (const u of users) userMap[u['.name']] = u;

			let selSrvId = opts.serverId || '';
			if (!selSrvId && opts.clientId) {
				const compat = servers.filter((s) => asArray(s.users).includes(opts.clientId));
				if (compat.length === 1) selSrvId = compat[0]['.name'];
				else if (compat.length > 0) selSrvId = compat[0]['.name'];
			}
			if (!selSrvId && servers.length) selSrvId = servers[0]['.name'];

			const srvSel = E('select', {}, servers.map((s) => E('option', {
				'value': s['.name'],
				'selected': s['.name'] === selSrvId ? 'selected' : null
			}, [ bf.text(`${s.name || s['.name']} (${PROTO_SHORT[s.protocol] || s.protocol})`) ])));

			const cliSel = E('select', {});
			const hostInp = E('input', {
				'type': 'text',
				'value': '',
				'placeholder': 'vpn.example.org'
			});
			const portInp = E('input', { 'type': 'number', 'min': '1', 'max': '65535' });
			const qrSlot = E('div');
			const copyMsg = E('span', { 'class': 'bf-meta' });
			const copyBtn = E('button', { 'type': 'button', 'class': 'btn cbi-button-action', 'disabled': 'disabled' }, [ bf.text(_('Copy link')) ]);

			const shareCache = {};
			let currentUri = '';

			const populateClients = (preserveCli) => {
				const srv = uci.get('breakfree', srvSel.value) || {};
				portInp.value = srv.port || '443';
				const assigned = asArray(srv.users).map((id) => userMap[id]).filter(Boolean);
				const optsList = [];
				if (srv.protocol === 'shadowsocks' && srv.password && !assigned.length) {
					optsList.push(E('option', { 'value': '__server__', 'selected': 'selected' }, [ bf.text(_('Server password (single-user)')) ]));
				}
				else if (assigned.length === 0) {
					optsList.push(E('option', { 'value': '' }, [ bf.text(_('No clients assigned to this server')) ]));
				}
				else if (assigned.length === 1) {
					optsList.push(E('option', { 'value': assigned[0]['.name'], 'selected': 'selected' }, [ bf.text(assigned[0].name || assigned[0]['.name']) ]));
				}
				else {
					const pre = preserveCli && assigned.some((u) => u['.name'] === preserveCli) ? preserveCli : '';
					optsList.push(E('option', { 'value': '', 'selected': !pre ? 'selected' : null }, [ bf.text(_('Select a client...')) ]));
					for (const u of assigned) {
						optsList.push(E('option', { 'value': u['.name'], 'selected': u['.name'] === pre ? 'selected' : null }, [ bf.text(u.name || u['.name']) ]));
					}
				}
				dom.content(cliSel, optsList);
			};

			const renderShare = () => {
				currentUri = '';
				copyBtn.disabled = true;
				const srv = uci.get('breakfree', srvSel.value);
				if (!srv) {
					dom.content(qrSlot, [ E('div', { 'class': 'bf-meta' }, [ bf.text(_('Select a server.')) ]) ]);
					return;
				}
				if (!SHAREABLE_PROTOS.has(srv.protocol)) {
					dom.content(qrSlot, [
						E('div', { 'class': 'bf-notice', 'data-tone': 'warn' }, [
							bf.text(_('Share links and QR codes are supported for Hysteria2, VLESS, Trojan, Shadowsocks, and TUIC servers.'))
						])
					]);
					return;
				}
				const cid = cliSel.value;
				if (!cid) {
					dom.content(qrSlot, [
						E('div', { 'class': 'bf-meta', 'style': 'padding:12px 0;' }, [
							bf.text(_('Choose a client above to generate its connection link and QR code.'))
						])
					]);
					return;
				}
				const client = cid === '__server__' ? null : userMap[cid];
				const pubHost = hostInp.value.trim();
				if (!pubHost) {
					dom.content(qrSlot, [
						E('div', { 'class': 'bf-meta', 'style': 'padding:12px 0;' }, [
							bf.text(_('Enter your router public domain or IP address above to build the client link.'))
						])
					]);
					return;
				}

				const renderWithInfo = (info) => {
					const built = buildShareUri(srv, client, pubHost, portInp.value.trim(), info);
					if (built.error) {
						dom.content(qrSlot, [ E('div', { 'class': 'bf-notice', 'data-tone': 'warn' }, [ bf.text(built.error) ]) ]);
						return;
					}
					currentUri = built.uri;
					copyBtn.disabled = false;
					const svgStr = qrMod.toSvgString(currentUri);
					const qrFrame = E('div', { 'class': 'bf-qr-frame' });
					if (svgStr) qrFrame.innerHTML = svgStr;
					const qrTooLong = !svgStr
						? E('div', { 'class': 'bf-notice', 'data-tone': 'info', 'style': 'width:100%;' }, [
							bf.text(_('This link is too long for a QR code (for example, with post-quantum keys). Copy the link below instead.'))
						])
						: null;

					const uriInp = E('input', { 'type': 'text', 'readonly': 'readonly', 'value': currentUri, 'class': 'bf-mono', 'style': 'font-size:0.84em;' });
					uriInp.addEventListener('click', () => uriInp.select());

					dom.content(qrSlot, [
						E('div', { 'class': 'bf-qr-box' }, [
							svgStr ? qrFrame : qrTooLong,
							E('div', { 'class': 'bf-meta' }, [
								bf.text(`${PROTO_SHORT[srv.protocol] || srv.protocol}${client ? ' (' + (client.name || client['.name']) + ')' : ''}`)
							]),
							uriInp,
							E('div', { 'class': 'bf-help' }, [
								bf.text(_('This link contains private client credentials. Server private keys are never included.'))
							])
						].filter(Boolean))
					]);
				};

				const sid = srv['.name'];
				if (shareCache[sid]) {
					renderWithInfo(shareCache[sid]);
				}
				else {
					dom.content(qrSlot, [ E('div', { 'class': 'bf-meta', 'style': 'padding:12px 0;' }, [ bf.text(_('Preparing share link...')) ]) ]);
					bf.callServerShareInfo(sid).then((info) => {
						shareCache[sid] = info || {};
						renderWithInfo(shareCache[sid]);
					}).catch(() => {
						shareCache[sid] = {};
						renderWithInfo({});
					});
				}
			};

			copyBtn.addEventListener('click', () => {
				if (!currentUri) return;
				bf.copyText(currentUri).then((ok) => {
					copyMsg.textContent = ok ? _('Copied') : _('Copy unavailable — select the link field above.');
					setTimeout(() => { copyMsg.textContent = ''; }, 3000);
				});
			});

			srvSel.addEventListener('change', () => { populateClients(null); renderShare(); });
			cliSel.addEventListener('change', renderShare);
			hostInp.addEventListener('input', renderShare);
			portInp.addEventListener('input', renderShare);

			populateClients(opts.clientId || null);
			renderShare();

			ui.showModal(_('Share client configuration'), [
				E('div', { 'class': 'bf bf-modal-form' }, [
					E('div', { 'class': 'bf-field-row' }, [
						E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Server')) ]), srvSel ]),
						E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Client')) ]), cliSel ])
					]),
					E('div', { 'class': 'bf-field-row' }, [
						E('div', { 'class': 'bf-field' }, [
							E('label', {}, [ bf.text(_('Public address')) ]),
							hostInp,
							bf.help(_('External domain or WAN IP clients connect to.'))
						]),
						E('div', { 'class': 'bf-field' }, [
							E('label', {}, [ bf.text(_('External port')) ]),
							portInp,
							bf.help(_('Override if port-forwarded externally.'))
						])
					]),
					qrSlot,
					E('div', { 'class': 'bf-row bf-between', 'style': 'margin-top:4px;' }, [
						copyMsg,
						E('div', { 'class': 'bf-row' }, [
							copyBtn,
							E('button', {
								'type': 'button',
								'class': 'btn',
								'click': () => { currentUri = ''; dom.content(qrSlot, []); ui.hideModal(); }
							}, [ bf.text(_('Close')) ])
						])
					])
				])
			], 'bf-dialog');
		};

		const openServerModal = (sid) => {
			const isNew = !sid;
			const cur = sid ? (uci.get('breakfree', sid) || {}) : {};
			const users = uci.sections('breakfree', 'user');
			const nodes = bf.allNodes(uci, stData);
			const assignedSet = new Set(asArray(cur.users));
			let derivedPubKey = cur.reality_public_key || '';
			let derivedVlessEnc = cur.vless_encryption || '';
			let derivedMldsaVerify = cur.reality_mldsa65_verify || '';

			// Smart capability-aware defaults for a new server:
			// VLESS + REALITY + XHTTP when Xray is installed; VLESS + REALITY + TCP Vision on sing-box-only routers.
			const capsInit = stData?.live?.cores || {};
			const hasXInit = Boolean(capsInit.xray?.installed);
			const hasSInit = Boolean(capsInit['sing-box']?.installed);
			const initProto = isNew ? 'vless' : (cur.protocol || 'hysteria2');
			const initSec = isNew ? 'reality' : (cur.security || (initProto === 'vless' ? 'reality' : 'tls'));
			const initTr = isNew ? ((hasXInit || !hasSInit) ? 'xhttp' : 'tcp') : (cur.transport || 'tcp');
			const initFlow = isNew ? (initTr === 'tcp' ? 'xtls-rprx-vision' : '') : (cur.flow || '');

			const nameInp = E('input', { 'type': 'text', 'value': cur.name || '', 'placeholder': _('e.g. Home VPN') });
			const protoSel = E('select', {}, SRV_PROTOS.map(([ v, l ]) => E('option', {
				'value': v,
				'selected': initProto === v ? 'selected' : null
			}, [ bf.text(l) ])));
			const portInp = E('input', { 'type': 'number', 'value': cur.port || '52023', 'min': '1', 'max': '65535' });
			const fwChk = E('input', { 'type': 'checkbox', 'checked': cur.firewall_allow === '1' ? 'checked' : null });
			const lanChk = E('input', { 'type': 'checkbox', 'checked': cur.accept_lan === '1' ? 'checked' : null });

			const secSel = E('select', {}, [
				E('option', { 'value': 'reality', 'selected': initSec === 'reality' ? 'selected' : null }, [ bf.text('REALITY') ]),
				E('option', { 'value': 'tls', 'selected': initSec === 'tls' ? 'selected' : null }, [ bf.text('TLS') ]),
				E('option', { 'value': 'none', 'selected': initSec === 'none' ? 'selected' : null }, [ bf.text(_('None')) ])
			]);
			const trSel = E('select', {}, [
				E('option', { 'value': 'tcp', 'selected': initTr === 'tcp' ? 'selected' : null }, [ bf.text('TCP') ]),
				E('option', { 'value': 'ws', 'selected': initTr === 'ws' ? 'selected' : null }, [ bf.text('WebSocket') ]),
				E('option', { 'value': 'httpupgrade', 'selected': initTr === 'httpupgrade' ? 'selected' : null }, [ bf.text('HTTPUpgrade') ]),
				E('option', { 'value': 'grpc', 'selected': initTr === 'grpc' ? 'selected' : null }, [ bf.text('gRPC') ]),
				E('option', { 'value': 'xhttp', 'selected': initTr === 'xhttp' ? 'selected' : null }, [ bf.text('XHTTP (xray)') ])
			]);

			const methodSel = E('select', {}, [
				'2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305',
				'aes-256-gcm', 'chacha20-ietf-poly1305'
			].map((m) => E('option', { 'value': m, 'selected': (cur.method || '2022-blake3-aes-256-gcm') === m ? 'selected' : null }, [ bf.text(m) ])));

			const ssPassSec = makeMaskedField(cur.password, {
				placeholder: _('Server password / 2022 key'),
				onGenerate: (inp, btn, msg) => {
					btn.disabled = true;
					const m = methodSel.value;
					const kind = m.startsWith('2022-') ? ((m.includes('256') || m.includes('chacha20')) ? 'ss32' : 'ss16') : 'password';
					callKeygen(kind).then((r) => {
						if (r?.value) { inp.value = r.value; msg.textContent = _('Generated'); }
					}).finally(() => { btn.disabled = false; });
				}
			});

			const ccSel = E('select', {}, [
				E('option', { 'value': 'bbr', 'selected': (cur.congestion_control || 'bbr') === 'bbr' ? 'selected' : null }, [ bf.text('BBR') ]),
				E('option', { 'value': 'cubic', 'selected': cur.congestion_control === 'cubic' ? 'selected' : null }, [ bf.text('Cubic') ])
			]);
			const tuicZeroRttChk = E('input', { 'type': 'checkbox', 'checked': cur.tuic_zero_rtt === '1' ? 'checked' : null });
			const tuicHbInp = E('input', { 'type': 'text', 'value': cur.tuic_heartbeat || '', 'placeholder': '10s' });

			const certInp = E('input', { 'type': 'text', 'value': cur.tls_cert || '', 'placeholder': '/etc/breakfree/certs/fullchain.pem' });
			const keyInp = E('input', { 'type': 'text', 'value': cur.tls_key || '', 'placeholder': '/etc/breakfree/certs/privkey.pem' });
			const destInp = E('input', { 'type': 'text', 'value': cur.reality_dest || '', 'placeholder': 'www.example.com:443' });
			const snisInp = E('input', { 'type': 'text', 'value': asArray(cur.reality_server_names).join(', '), 'placeholder': 'www.example.com' });
			const flowOpts = [ '', 'xtls-rprx-vision' ];
			if (cur.flow && !flowOpts.includes(cur.flow)) flowOpts.push(cur.flow);
			const flowInp = E('select', {}, flowOpts.map((fv) => E('option', {
				'value': fv, 'selected': initFlow === fv ? 'selected' : null
			}, [ bf.text(fv || _('None')) ])));
			const alpnInp = E('input', { 'type': 'text', 'value': cur.alpn || '', 'placeholder': 'h2,http/1.1' });

			const makePathRow = (inp) => {
				const genBtn = E('button', {
					'type': 'button',
					'class': 'btn bf-btn-sm',
					'click': () => {
						genBtn.disabled = true;
						callKeygen('path').then((r) => {
							if (r?.value) inp.value = r.value;
						}).finally(() => { genBtn.disabled = false; });
					}
				}, [ bf.text(_('Generate')) ]);
				return E('div', { 'class': 'bf-row', 'style': 'flex-wrap:nowrap;' }, [ inp, genBtn ]);
			};
			const wsPathInp = E('input', { 'type': 'text', 'value': cur.ws_path || '/', 'style': 'flex:1;min-width:0;' });
			const wsPathRow = makePathRow(wsPathInp);
			const wsHostInp = E('input', { 'type': 'text', 'value': cur.ws_host || '' });
			const grpcInp = E('input', { 'type': 'text', 'value': cur.grpc_service || 'grpc' });
			const xhttpHostInp = E('input', { 'type': 'text', 'value': cur.xhttp_host || '' });
			const xhttpPathInp = E('input', { 'type': 'text', 'value': cur.xhttp_path || '/api/v1/update', 'style': 'flex:1;min-width:0;' });
			const xhttpPathRow = makePathRow(xhttpPathInp);
			const xhttpModeSel = E('select', {}, [ 'packet-up', 'stream-up', 'stream-one', 'auto' ].map((m) => E('option', {
				'value': m, 'selected': (cur.xhttp_mode || 'packet-up') === m ? 'selected' : null
			}, [ bf.text(m) ])));
			const xhttpExtraInp = E('textarea', { 'rows': 2, 'placeholder': '{"scMaxEachPostBytes": 1000000}' }, [ bf.text(cur.xhttp_extra || '') ]);

			const pubHint = E('div', { 'class': 'bf-meta' });
			const privSec = makeMaskedField(cur.reality_private_key, {
				onGenerate: (inp, btn, msg) => {
					btn.disabled = true;
					callKeygen('x25519').then((r) => {
						if (r?.private_key) {
							inp.value = r.private_key;
							msg.textContent = _('Generated');
							if (r.public_key) {
								derivedPubKey = r.public_key;
								const pubCopy = E('button', {
									'type': 'button',
									'class': 'btn bf-btn-sm',
									'click': () => bf.copyText(r.public_key).then(() => { pubCopy.textContent = _('Copied'); })
								}, [ bf.text(_('Copy public key')) ]);
								dom.content(pubHint, [
									E('div', { 'class': 'bf-row', 'style': 'margin-top:4px;' }, [
										bf.text(_('Matching client public key will be saved for Share/QR links.')),
										pubCopy
									])
								]);
							}
						}
						else {
							msg.textContent = _('xray or sing-box needed for x25519 keygen');
						}
					}).catch((e) => { msg.textContent = e.message || String(e); })
						.finally(() => { btn.disabled = false; });
				}
			});
			privSec.inp.addEventListener('input', () => { derivedPubKey = ''; dom.content(pubHint, []); });

			const sidSec = makeMaskedField(asArray(cur.reality_short_ids).join(', '), {
				placeholder: 'a1b2c3d4e5f60708',
				onGenerate: (inp, btn, msg) => {
					btn.disabled = true;
					callKeygen('short_id').then((r) => {
						if (r?.value) { inp.value = r.value; msg.textContent = _('Generated'); }
					}).finally(() => { btn.disabled = false; });
				}
			});

			const vlessEncHint = E('div', { 'class': 'bf-meta' });
			const vlessDecSec = makeMaskedField(cur.vless_decryption, {
				placeholder: _('Optional ML-KEM-768 post-quantum decryption (xray 26+)'),
				onGenerate: (inp, btn, msg) => {
					btn.disabled = true;
					callKeygen('vlessenc').then((r) => {
						if (r?.decryption) {
							inp.value = r.decryption;
							derivedVlessEnc = r.encryption || '';
							msg.textContent = _('Generated');
							if (derivedVlessEnc) {
								dom.content(vlessEncHint, [ bf.text(_('Matching client encryption string will be saved for Share/QR links.')) ]);
							}
						}
						else {
							msg.textContent = r?.error || _('xray-core 26+ required');
						}
					}).catch((e) => { msg.textContent = e.message || String(e); })
						.finally(() => { btn.disabled = false; });
				}
			});
			vlessDecSec.inp.addEventListener('input', () => { derivedVlessEnc = ''; dom.content(vlessEncHint, []); });

			const mldsaHint = E('div', { 'class': 'bf-meta' });
			const mldsaSeedSec = makeMaskedField(cur.reality_mldsa65_seed, {
				placeholder: _('Optional ML-DSA-65 post-quantum seed (xray 26+)'),
				onGenerate: (inp, btn, msg) => {
					btn.disabled = true;
					callKeygen('mldsa65').then((r) => {
						if (r?.seed) {
							inp.value = r.seed;
							derivedMldsaVerify = r.verify || '';
							msg.textContent = _('Generated');
							if (derivedMldsaVerify) {
								dom.content(mldsaHint, [ bf.text(_('Matching client pqv verify key will be saved for Share/QR links.')) ]);
							}
						}
						else {
							msg.textContent = r?.error || _('xray-core 26+ required');
						}
					}).catch((e) => { msg.textContent = e.message || String(e); })
						.finally(() => { btn.disabled = false; });
				}
			});
			mldsaSeedSec.inp.addEventListener('input', () => { derivedMldsaVerify = ''; dom.content(mldsaHint, []); });

			const obfsTypeSel = E('select', {}, [
				E('option', { 'value': '' }, [ bf.text(_('None')) ]),
				E('option', { 'value': 'salamander', 'selected': cur.obfs_type === 'salamander' ? 'selected' : null }, [ bf.text('Salamander') ])
			]);
			const obfsPass = makeMaskedField(cur.obfs_password, {
				placeholder: _('Salamander password'),
				onGenerate: (inp, btn, msg) => {
					btn.disabled = true;
					callKeygen('password').then((r) => {
						if (r?.value) { inp.value = r.value; msg.textContent = _('Generated'); }
					}).finally(() => { btn.disabled = false; });
				}
			});
			const upInp = E('input', { 'type': 'number', 'value': cur.up_mbps || '', 'min': '0', 'placeholder': _('Auto (BBR)') });
			const downInp = E('input', { 'type': 'number', 'value': cur.down_mbps || '', 'min': '0', 'placeholder': _('Auto (BBR)') });
			const masqInp = E('input', { 'type': 'text', 'value': cur.masquerade || '', 'placeholder': 'https://example.com' });
			const ignBwChk = E('input', { 'type': 'checkbox', 'checked': cur.ignore_client_bandwidth === '1' ? 'checked' : null });

			// Auto-generate strong secrets on new server creation when fields are empty
			let ssAutoGeneratedVal = '';
			const autoFillNewSecrets = (forceSsRegen) => {
				if (!isNew) return;
				const p = protoSel.value;
				if ((p === 'vless' || p === 'trojan') && secSel.value === 'reality') {
					if (!privSec.inp.value.trim()) {
						callKeygen('x25519').then((r) => {
							if (r?.private_key && !privSec.inp.value.trim()) {
								privSec.inp.value = r.private_key;
								derivedPubKey = r.public_key || '';
							}
						}).catch(() => {});
					}
					if (!sidSec.inp.value.trim()) {
						callKeygen('short_id').then((r) => {
							if (r?.value && !sidSec.inp.value.trim()) sidSec.inp.value = r.value;
						}).catch(() => {});
					}
				}
				if (p === 'shadowsocks') {
					const curVal = ssPassSec.inp.value.trim();
					if (!curVal || (forceSsRegen && ssAutoGeneratedVal && curVal === ssAutoGeneratedVal)) {
						const m = methodSel.value;
						const kind = m.startsWith('2022-') ? ((m.includes('256') || m.includes('chacha20')) ? 'ss32' : 'ss16') : 'password';
						callKeygen(kind).then((r) => {
							const nowVal = ssPassSec.inp.value.trim();
							if (r?.value && (!nowVal || nowVal === ssAutoGeneratedVal)) {
								ssPassSec.inp.value = r.value;
								ssAutoGeneratedVal = r.value;
							}
						}).catch(() => {});
					}
				}
			};

			const listenInp = E('input', { 'type': 'text', 'value': cur.listen || '::', 'placeholder': ':: or 0.0.0.0 or 127.0.0.1' });
			const coreSel = E('select', {}, [
				E('option', { 'value': 'auto', 'selected': (cur.core || 'auto') === 'auto' ? 'selected' : null }, [ bf.text(_('Automatic')) ]),
				E('option', { 'value': 'sing-box', 'selected': cur.core === 'sing-box' ? 'selected' : null }, [ bf.text('sing-box') ]),
				E('option', { 'value': 'xray', 'selected': cur.core === 'xray' ? 'selected' : null }, [ bf.text('xray-core') ])
			]);
			const outModeSel = E('select', {}, [
				E('option', { 'value': 'direct', 'selected': (cur.outbound_mode || 'direct') === 'direct' ? 'selected' : null }, [ bf.text(_('Direct to WAN')) ]),
				E('option', { 'value': 'breakfree', 'selected': cur.outbound_mode === 'breakfree' ? 'selected' : null }, [ bf.text(_('Router breakfree routing (selective)')) ]),
				E('option', { 'value': 'node', 'selected': cur.outbound_mode === 'node' ? 'selected' : null }, [ bf.text(_('Forward via specific destination')) ])
			]);
			const outNodeSel = bf.buildDestinationSelect({
				uci,
				ifaces: stData?.live?.interfaces || [],
				value: cur.outbound_node || '',
				allowProfileDefault: false,
				ariaLabel: _('Outbound destination')
			});
			const outNodeWrap = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Outbound destination')) ]), outNodeSel ]);

			const clientChks = users.map((u) => {
				const cb = E('input', { 'type': 'checkbox', 'value': u['.name'], 'checked': assignedSet.has(u['.name']) ? 'checked' : null });
				return { id: u['.name'], cb, label: E('label', { 'class': 'bf-check-label' }, [ cb, bf.text(u.name || u['.name']) ]) };
			});

			// Level 1: Essential fields
			const fSecSel = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Security')) ]), secSel ]);
			const fMethod = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field' }, [
					E('label', {}, [ bf.text(_('Cipher method')) ]),
					methodSel,
					bf.help(_('2022-* ciphers require base64 keys of exact length (16 B for AES-128, 32 B for AES-256).'))
				]),
				E('div', { 'class': 'bf-field' }, [
					E('label', {}, [ bf.text(_('Server password')) ]),
					ssPassSec.row,
					bf.help(_('For 2022-* multi-user mode, this acts as the server key while each client has its own key.'))
				])
			]);
			const fTlsFiles = E('div', { 'class': 'bf-field-row' }, [
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('TLS certificate path')) ]), certInp ]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('TLS private key path')) ]), keyInp ])
			]);
			const fReality = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('REALITY destination')) ]),
						destInp,
						bf.help(_('Choose a direct domain that is not routed through FakeDNS.'))
					]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Server names (SNI)')) ]), snisInp ])
				]),
				E('div', { 'class': 'bf-field' }, [
					E('label', {}, [ bf.text(_('REALITY private key')) ]),
					privSec.row,
					pubHint
				]),
				E('div', { 'class': 'bf-field' }, [
					E('label', {}, [ bf.text(_('REALITY short IDs')) ]),
					sidSec.row
				])
			]);
			const anonNote = E('div', { 'class': 'bf-help' }, [
				bf.text(_('Leave all clients unchecked for unauthenticated LAN-only proxy access.'))
			]);
			const xrayHy2Warn = E('div', { 'class': 'bf-notice', 'data-tone': 'warn', 'style': 'display:none;' }, [
				bf.text(_('xray-core Hysteria2 servers use only the first selected client password. Select sing-box for multi-user Hysteria2.'))
			]);
			const fClients = E('div', { 'class': 'bf-field' }, [
				E('label', {}, [ bf.text(_('Allowed clients')) ]),
				clientChks.length
					? E('div', { 'class': 'bf-check-grid' }, clientChks.map((c) => c.label))
					: E('span', { 'class': 'bf-meta' }, [ bf.text(_('No clients yet — add one under Clients below.')) ]),
				anonNote,
				xrayHy2Warn
			]);

			const essentialWrap = E('div', { 'class': 'bf-modal-form' }, [
				fSecSel, fMethod, fTlsFiles, fReality, fClients
			]);

			// Level 2: Advanced options
			const fTrSel = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Transport')) ]), trSel ]);
			const fWs = E('div', { 'class': 'bf-field-row' }, [
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Path')) ]), wsPathRow ]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Host header')) ]), wsHostInp ])
			]);
			const fGrpc = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('gRPC service name')) ]), grpcInp ]);
			const fXhttp = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('XHTTP host')) ]), xhttpHostInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('XHTTP path')) ]), xhttpPathRow ])
				]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('XHTTP mode')) ]), xhttpModeSel ]),
				E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('XHTTP extra JSON (optional)')) ]), xhttpExtraInp ])
			]);
			const gTransport = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-group-head' }, [ bf.text(_('Transport')) ]),
				fTrSel, fWs, fGrpc, fXhttp
			]);

			const fVlessDecWrap = E('div', { 'class': 'bf-field' }, [
				E('label', {}, [ bf.text(_('VLESS decryption (xray 26+ post-quantum)')) ]),
				vlessDecSec.row,
				vlessEncHint
			]);
			const fFlow = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field' }, [
					E('label', {}, [ bf.text(_('VLESS flow')) ]),
					flowInp,
					bf.help(_('Set xtls-rprx-vision for TCP + REALITY/TLS clients.'))
				]),
				fVlessDecWrap
			]);
			const fMldsa = E('div', { 'class': 'bf-field' }, [
				E('label', {}, [ bf.text(_('REALITY ML-DSA-65 seed (xray 26+ post-quantum)')) ]),
				mldsaSeedSec.row,
				mldsaHint
			]);
			const fAlpn = E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text('ALPN') ]), alpnInp ]);
			const gSecurity = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-group-head' }, [ bf.text(_('Security')) ]),
				fFlow, fMldsa, fAlpn
			]);

			const fMasqWrap = E('div', { 'class': 'bf-field' }, [
				E('label', {}, [ bf.text(_('Masquerade URL (sing-box)')) ]),
				masqInp,
				bf.help(_('Fallback HTTPS site or file path served to probes on this port.'))
			]);
			const fHy2Adv = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Upload limit (Mbps)')) ]), upInp ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Download limit (Mbps)')) ]), downInp ])
				]),
				bf.help(_('Leave bandwidth empty to use adaptive BBR without Brutal rate shaping.')),
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Obfuscation')) ]), obfsTypeSel ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Obfuscation password')) ]), obfsPass.row ])
				]),
				fMasqWrap,
				E('label', { 'class': 'bf-check-label' }, [ ignBwChk, bf.text(_('Ignore client bandwidth limits')) ])
			]);
			const fTuicAdv = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Congestion control')) ]), ccSel ]),
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Heartbeat')) ]), tuicHbInp ])
				]),
				E('label', { 'class': 'bf-check-label' }, [ tuicZeroRttChk, bf.text(_('0-RTT handshake')) ])
			]);
			const gPerf = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-group-head' }, [ bf.text(_('Performance')) ]),
				fHy2Adv, fTuicAdv
			]);

			const gAccess = E('div', { 'class': 'bf-modal-form' }, [
				E('div', { 'class': 'bf-group-head' }, [ bf.text(_('Server access')) ]),
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Listen address')) ]),
						listenInp,
						bf.help(_('Use :: for all interfaces, or 127.0.0.1 / LAN IP for local-only access.'))
					]),
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Engine')) ]),
						coreSel
					])
				]),
				E('div', {}, [
					E('label', { 'class': 'bf-check-label' }, [ lanChk, bf.text(_('Allow LAN access')) ]),
					bf.help(_('Lets connected VPN clients reach devices on your local network.'))
				]),
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Client outbound route')) ]), outModeSel ]),
					outNodeWrap
				])
			]);

			const advSummary = E('summary', {}, [ bf.text(_('Advanced options')) ]);
			const advDet = E('details', { 'class': 'bf-details' }, [
				advSummary,
				E('div', { 'class': 'bf-modal-form' }, [ gTransport, gSecurity, gPerf, gAccess ])
			]);

			const buildDraft = () => ({
				id: sid || 'preview',
				name: nameInp.value.trim() || 'Preview',
				protocol: protoSel.value,
				port: portInp.value.trim(),
				listen: listenInp.value.trim() || '::',
				core: coreSel.value,
				firewall_allow: fwChk.checked ? '1' : '0',
				accept_lan: lanChk.checked ? '1' : '0',
				users: clientChks.filter((c) => c.cb.checked).map((c) => c.id),
				security: secSel.value,
				transport: trSel.value,
				flow: flowInp.value.trim(),
				vless_decryption: vlessDecSec.inp.value.trim(),
				vless_encryption: derivedVlessEnc,
				alpn: alpnInp.value.trim(),
				ws_path: wsPathInp.value.trim(),
				ws_host: wsHostInp.value.trim(),
				grpc_service: grpcInp.value.trim(),
				xhttp_host: xhttpHostInp.value.trim(),
				xhttp_path: xhttpPathInp.value.trim(),
				xhttp_mode: xhttpModeSel.value,
				xhttp_extra: xhttpExtraInp.value.trim(),
				reality_dest: destInp.value.trim(),
				reality_server_names: snisInp.value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean),
				reality_private_key: privSec.inp.value.trim(),
				reality_short_ids: sidSec.inp.value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean),
				reality_mldsa65_seed: mldsaSeedSec.inp.value.trim(),
				reality_mldsa65_verify: derivedMldsaVerify,
				tls_cert: certInp.value.trim(),
				tls_key: keyInp.value.trim(),
				method: methodSel.value,
				password: ssPassSec.inp.value.trim(),
				congestion_control: ccSel.value,
				tuic_zero_rtt: tuicZeroRttChk.checked ? '1' : '0',
				tuic_heartbeat: tuicHbInp.value.trim(),
				up_mbps: upInp.value.trim(),
				down_mbps: downInp.value.trim(),
				obfs_type: obfsTypeSel.value,
				obfs_password: obfsPass.inp.value.trim(),
				masquerade: masqInp.value.trim(),
				ignore_client_bandwidth: ignBwChk.checked ? '1' : '0',
				outbound_mode: outModeSel.value,
				outbound_node: outNodeSel.value,
				json_mode: jsonSec.getMode(),
				custom_json: jsonSec.getJson()
			});

			const jsonSec = bf.buildJsonConfigSection({
				mode: cur.json_mode || 'form',
				json: cur.custom_json || '',
				onValidate: () => bf.callValidateServer(buildDraft()),
				onModeChange: () => syncFields()
			});

			const countCustomized = () => {
				let c = 0;
				if (trSel.value !== 'tcp') c++;
				if (flowInp.value.trim()) c++;
				if (vlessDecSec.inp.value.trim()) c++;
				if (mldsaSeedSec.inp.value.trim()) c++;
				if (xhttpExtraInp.value.trim()) c++;
				if (alpnInp.value.trim()) c++;
				if (obfsTypeSel.value) c++;
				if (masqInp.value.trim()) c++;
				if (ignBwChk.checked) c++;
				if (tuicZeroRttChk.checked || tuicHbInp.value.trim()) c++;
				if ((listenInp.value.trim() || '::') !== '::') c++;
				if (coreSel.value !== 'auto') c++;
				if (lanChk.checked) c++;
				if (outModeSel.value !== 'direct') c++;
				return c;
			};

			const syncFields = () => {
				const p = protoSel.value;
				const isCustom = jsonSec.getMode() === 'custom';
				essentialWrap.style.display = isCustom ? 'none' : '';

				const caps = stData?.live?.cores || {};
				const hasX = Boolean(caps.xray?.installed);
				const hasS = Boolean(caps['sing-box']?.installed);
				let showXray = true;
				let showSb = true;
				if (coreSel.value === 'xray') { showXray = true; showSb = false; }
				else if (coreSel.value === 'sing-box') { showXray = false; showSb = true; }
				else if (hasX && !hasS) { showXray = true; showSb = false; }
				else if (hasS && !hasX) { showXray = false; showSb = true; }

				const hasSecTr = (p === 'vless' || p === 'vmess' || p === 'trojan');
				const isReality = ((p === 'vless' || p === 'trojan') && secSel.value === 'reality');
				const needsTlsFiles = (p === 'hysteria2' || p === 'tuic' || (hasSecTr && secSel.value === 'tls'));
				const isProxyProto = (p === 'socks' || p === 'http' || p === 'mixed');
				const checkedClients = clientChks.filter((c) => c.cb.checked).length;

				const xhttpOpt = trSel.querySelector('option[value="xhttp"]');
				if (xhttpOpt) xhttpOpt.hidden = !showXray && trSel.value !== 'xhttp';
				const wsOpt = trSel.querySelector('option[value="ws"]');
				const huOpt = trSel.querySelector('option[value="httpupgrade"]');
				if (wsOpt) wsOpt.hidden = isReality && trSel.value !== 'ws';
				if (huOpt) huOpt.hidden = isReality && trSel.value !== 'httpupgrade';
				const realityOpt = secSel.querySelector('option[value="reality"]');
				if (realityOpt) realityOpt.hidden = ((trSel.value === 'ws' || trSel.value === 'httpupgrade') || p === 'vmess') && secSel.value !== 'reality';

				fSecSel.style.display = hasSecTr ? '' : 'none';
				fMethod.style.display = (p === 'shadowsocks') ? '' : 'none';
				fReality.style.display = isReality ? '' : 'none';
				fTlsFiles.style.display = needsTlsFiles ? '' : 'none';
				anonNote.style.display = isProxyProto ? '' : 'none';
				xrayHy2Warn.style.display = (p === 'hysteria2' && coreSel.value === 'xray' && checkedClients > 1) ? '' : 'none';

				gTransport.style.display = (!isCustom && hasSecTr) ? '' : 'none';
				fWs.style.display = (hasSecTr && (trSel.value === 'ws' || trSel.value === 'httpupgrade')) ? '' : 'none';
				fGrpc.style.display = (hasSecTr && trSel.value === 'grpc') ? '' : 'none';
				fXhttp.style.display = (hasSecTr && trSel.value === 'xhttp') ? '' : 'none';

				gSecurity.style.display = (!isCustom && (p === 'vless' || needsTlsFiles || isReality)) ? '' : 'none';
				fFlow.style.display = (p === 'vless') ? '' : 'none';
				fVlessDecWrap.style.display = (showXray || vlessDecSec.inp.value.trim()) ? '' : 'none';
				fMldsa.style.display = (isReality && (showXray || mldsaSeedSec.inp.value.trim())) ? '' : 'none';
				fAlpn.style.display = (needsTlsFiles || isReality) ? '' : 'none';

				gPerf.style.display = (!isCustom && (p === 'hysteria2' || p === 'tuic')) ? '' : 'none';
				fHy2Adv.style.display = (p === 'hysteria2') ? '' : 'none';
				fMasqWrap.style.display = (showSb || masqInp.value.trim()) ? '' : 'none';
				fTuicAdv.style.display = (p === 'tuic') ? '' : 'none';

				outNodeWrap.style.display = (outModeSel.value === 'node') ? '' : 'none';

				const nCust = countCustomized();
				advSummary.textContent = nCust > 0
					? _('Advanced options (%d changed)').format(nCust)
					: _('Advanced options');
			};
			protoSel.addEventListener('change', () => { syncFields(); autoFillNewSecrets(false); });
			secSel.addEventListener('change', () => { syncFields(); autoFillNewSecrets(false); });
			methodSel.addEventListener('change', () => { syncFields(); autoFillNewSecrets(true); });
			trSel.addEventListener('change', syncFields);
			outModeSel.addEventListener('change', syncFields);
			for (const el of [ flowInp, vlessDecSec.inp, mldsaSeedSec.inp, xhttpExtraInp, alpnInp, obfsTypeSel, masqInp, ignBwChk, tuicZeroRttChk, tuicHbInp, listenInp, coreSel, lanChk ])
				el.addEventListener('change', syncFields);
			for (const c of clientChks)
				c.cb.addEventListener('change', syncFields);
			syncFields();
			autoFillNewSecrets();

			const errEl = E('div', { 'class': 'bf-meta', 'style': 'color:var(--bf-bad);' });

			ui.showModal(isNew ? _('Add inbound server') : _('Edit server: %s').format(cur.name || sid), [
				E('div', { 'class': 'bf bf-modal-form' }, [
					E('div', { 'class': 'bf-field-row' }, [
						E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Name')) ]), nameInp ]),
						E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Protocol')) ]), protoSel ]),
						E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Listen port')) ]), portInp ])
					]),
					essentialWrap,
					E('div', {}, [
						E('label', { 'class': 'bf-check-label' }, [ fwChk, bf.text(_('Open WAN port')) ]),
						bf.help(_('Allows connections to this server from the internet via fw4.'))
					]),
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
								const port = parseInt(portInp.value, 10);
								if (!name || !port) { errEl.textContent = _('Name and listen port are required.'); return; }
								const syn = jsonSec.checkSyntax();
								if (!syn.ok) {
									jsonSec.open();
									errEl.textContent = syn.error;
									return;
								}
								const d = buildDraft();
								const isCustom = d.json_mode === 'custom';
								if (!isCustom && d.firewall_allow === '1' && (d.protocol === 'socks' || d.protocol === 'http' || d.protocol === 'mixed') && d.users.length === 0) {
									errEl.textContent = _('Select at least one client before opening SOCKS/HTTP/Mixed to WAN.');
									return;
								}
								if (!isCustom && (d.protocol === 'vless' || d.protocol === 'trojan') && d.security === 'reality') {
									if (!d.reality_dest) {
										errEl.textContent = _('REALITY destination (host:port) is required.');
										return;
									}
									if (!d.reality_server_names.length) {
										const hostPart = d.reality_dest.replace(/:[0-9]+$/, '').trim();
										if (hostPart) d.reality_server_names = [ hostPart ];
									}
								}
								const id = isNew ? uci.add('breakfree', 'server') : sid;
								const setOrUnset = (k, v) => {
									if (v != null && String(v).trim() !== '') uci.set('breakfree', id, k, String(v).trim());
									else uci.unset('breakfree', id, k);
								};
								const setListOrUnset = (k, arr) => {
									if (Array.isArray(arr) && arr.length > 0) uci.set('breakfree', id, k, arr);
									else uci.unset('breakfree', id, k);
								};
								uci.set('breakfree', id, 'name', name);
								uci.set('breakfree', id, 'enabled', isNew ? '1' : (cur.enabled === '0' ? '0' : '1'));
								uci.set('breakfree', id, 'protocol', d.protocol);
								uci.set('breakfree', id, 'port', String(port));
								setOrUnset('listen', d.listen !== '::' ? d.listen : '');
								uci.set('breakfree', id, 'core', d.core);
								uci.set('breakfree', id, 'firewall_allow', d.firewall_allow);
								uci.set('breakfree', id, 'accept_lan', d.accept_lan);
								setListOrUnset('users', d.users);
								setOrUnset('alpn', d.alpn);
								setOrUnset('flow', d.protocol === 'vless' ? d.flow : '');
								setOrUnset('vless_decryption', d.protocol === 'vless' ? d.vless_decryption : '');
								setOrUnset('vless_encryption', (d.protocol === 'vless' && d.vless_decryption) ? d.vless_encryption : '');
								const hasSecTr = (d.protocol === 'vless' || d.protocol === 'vmess' || d.protocol === 'trojan');
								if (hasSecTr) {
									uci.set('breakfree', id, 'security', d.security);
									uci.set('breakfree', id, 'transport', d.transport);
									setOrUnset('ws_path', (d.transport === 'ws' || d.transport === 'httpupgrade') ? d.ws_path : '');
									setOrUnset('ws_host', (d.transport === 'ws' || d.transport === 'httpupgrade') ? d.ws_host : '');
									setOrUnset('grpc_service', d.transport === 'grpc' ? d.grpc_service : '');
									setOrUnset('xhttp_host', d.transport === 'xhttp' ? d.xhttp_host : '');
									setOrUnset('xhttp_path', d.transport === 'xhttp' ? d.xhttp_path : '');
									setOrUnset('xhttp_mode', d.transport === 'xhttp' ? d.xhttp_mode : '');
									setOrUnset('xhttp_extra', d.transport === 'xhttp' ? d.xhttp_extra : '');
								}
								else {
									for (const k of [ 'security', 'transport', 'ws_path', 'ws_host', 'grpc_service', 'xhttp_host', 'xhttp_path', 'xhttp_mode', 'xhttp_extra' ])
										uci.unset('breakfree', id, k);
								}
								if ((d.protocol === 'vless' || d.protocol === 'trojan') && d.security === 'reality') {
									setOrUnset('reality_dest', d.reality_dest);
									setListOrUnset('reality_server_names', d.reality_server_names);
									setOrUnset('reality_private_key', d.reality_private_key);
									setOrUnset('reality_public_key', derivedPubKey);
									setListOrUnset('reality_short_ids', d.reality_short_ids);
									setOrUnset('reality_mldsa65_seed', d.reality_mldsa65_seed);
									setOrUnset('reality_mldsa65_verify', d.reality_mldsa65_seed ? d.reality_mldsa65_verify : '');
								}
								else {
									for (const k of [ 'reality_dest', 'reality_server_names', 'reality_private_key', 'reality_public_key', 'reality_short_ids', 'reality_mldsa65_seed', 'reality_mldsa65_verify' ])
										uci.unset('breakfree', id, k);
								}
								if (d.protocol === 'hysteria2') {
									setOrUnset('up_mbps', d.up_mbps);
									setOrUnset('down_mbps', d.down_mbps);
									setOrUnset('obfs_type', d.obfs_type);
									setOrUnset('obfs_password', d.obfs_password);
									setOrUnset('masquerade', d.masquerade);
									uci.set('breakfree', id, 'ignore_client_bandwidth', d.ignore_client_bandwidth);
								}
								else {
									for (const k of [ 'up_mbps', 'down_mbps', 'obfs_type', 'obfs_password', 'masquerade', 'ignore_client_bandwidth' ])
										uci.unset('breakfree', id, k);
								}
								if (d.protocol === 'shadowsocks') {
									uci.set('breakfree', id, 'method', d.method);
									setOrUnset('password', d.password);
								}
								else {
									uci.unset('breakfree', id, 'method');
									if (!(d.protocol === 'hysteria2' && cur.protocol === 'hysteria2'))
										uci.unset('breakfree', id, 'password');
								}
								if (d.protocol === 'tuic') {
									uci.set('breakfree', id, 'congestion_control', d.congestion_control);
									if (d.tuic_zero_rtt === '1') uci.set('breakfree', id, 'tuic_zero_rtt', '1');
									else uci.unset('breakfree', id, 'tuic_zero_rtt');
									setOrUnset('tuic_heartbeat', d.tuic_heartbeat);
								}
								else {
									for (const k of [ 'congestion_control', 'tuic_zero_rtt', 'tuic_heartbeat' ])
										uci.unset('breakfree', id, k);
								}
								setOrUnset('tls_cert', d.tls_cert);
								setOrUnset('tls_key', d.tls_key);
								uci.set('breakfree', id, 'outbound_mode', d.outbound_mode);
								setOrUnset('outbound_node', d.outbound_mode === 'node' ? d.outbound_node : '');
								uci.set('breakfree', id, 'json_mode', d.json_mode);
								setOrUnset('custom_json', d.json_mode === 'form' ? '' : d.custom_json);
								ui.hideModal();
								commitAndApply(isNew ? _('Adding server...') : _('Saving server...'));
							}
						}, [ bf.text(_('Save')) ])
					])
				])
			], 'bf-dialog');
		};

		const openClientModal = (sid) => {
			const isNew = !sid;
			const cur = sid ? (uci.get('breakfree', sid) || {}) : {};
			const nameInp = E('input', { 'type': 'text', 'value': cur.name || '', 'placeholder': _('e.g. Phone') });
			const uuidSec = makeMaskedField(cur.uuid, {
				placeholder: 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx',
				onGenerate: (inp, btn, msg) => {
					btn.disabled = true;
					callKeygen('uuid').then((r) => {
						if (r?.value) { inp.value = r.value; msg.textContent = _('Generated'); }
					}).finally(() => { btn.disabled = false; });
				}
			});
			const passSec = makeMaskedField(cur.password, {
				onGenerate: (inp, btn, msg) => {
					btn.disabled = true;
					callKeygen('password').then((r) => {
						if (r?.value) { inp.value = r.value; msg.textContent = _('Generated'); }
					}).finally(() => { btn.disabled = false; });
				}
			});
			const errEl = E('div', { 'class': 'bf-meta', 'style': 'color:var(--bf-bad);' });

			ui.showModal(isNew ? _('Add client') : _('Edit client: %s').format(cur.name || sid), [
				E('div', { 'class': 'bf bf-modal-form' }, [
					E('div', { 'class': 'bf-field' }, [ E('label', {}, [ bf.text(_('Client label')) ]), nameInp ]),
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('UUID (VLESS, VMess, TUIC)')) ]),
						uuidSec.row
					]),
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Password (Hysteria2, Trojan, Shadowsocks, TUIC, SOCKS/HTTP)')) ]),
						passSec.row
					]),
					errEl,
					E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:4px;' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Cancel')) ]),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button-action',
							'click': () => {
								const name = nameInp.value.trim();
								if (!name) { errEl.textContent = _('Enter a client label.'); return; }
								const id = isNew ? uci.add('breakfree', 'user') : sid;
								uci.set('breakfree', id, 'name', name);
								if (uuidSec.inp.value.trim()) uci.set('breakfree', id, 'uuid', uuidSec.inp.value.trim());
								else uci.unset('breakfree', id, 'uuid');
								if (passSec.inp.value.trim()) uci.set('breakfree', id, 'password', passSec.inp.value.trim());
								else uci.unset('breakfree', id, 'password');
								ui.hideModal();
								commitAndApply(isNew ? _('Adding client...') : _('Saving client...'));
							}
						}, [ bf.text(_('Save')) ])
					])
				])
			], 'bf-dialog');
		};

		const renderAll = () => {
			const servers = uci.sections('breakfree', 'server');
			const users = uci.sections('breakfree', 'user');

			const clientServers = {};
			for (const s of servers) {
				for (const uid of asArray(s.users)) {
					clientServers[uid] = clientServers[uid] || [];
					clientServers[uid].push(s.name || s['.name']);
				}
			}

			if (!servers.length) {
				dom.content(serversListEl, [
					E('div', { 'class': 'bf-item-wrap' }, [
						E('div', { 'class': 'bf-meta', 'style': 'padding:14px 4px;' }, [
							bf.text(_('No inbound servers configured. Add a server to host Hysteria2, VLESS, Trojan, Shadowsocks, VMess, TUIC, or SOCKS/HTTP on this router.'))
						])
					])
				]);
			}
			else {
				dom.content(serversListEl, servers.map((s) => {
					const sid = s['.name'];
					const enabled = s.enabled !== '0';
					const live = srvLive[sid];
					const clientCount = asArray(s.users).length;
					let protoText = PROTO_SHORT[s.protocol] || s.protocol;
					if (s.protocol === 'vless')
						protoText += (s.security === 'reality' ? ' REALITY' : (s.security === 'tls' ? ' TLS' : ''));

					const stateNode = live?.running
						? bf.dot(_('Running'), 'ok')
						: (enabled ? bf.dot(_('Stopped'), 'warn') : bf.dot(_('Disabled'), 'neutral'));

					const accessText = s.firewall_allow === '1'
						? _('WAN port %s').format(s.port || '-')
						: _('Port %s (WAN access disabled)').format(s.port || '-');

					const chk = E('input', {
						'type': 'checkbox',
						'checked': enabled ? 'checked' : null,
						'aria-label': _('Enable %s').format(s.name || sid)
					});
					chk.addEventListener('change', () => {
						const val = chk.checked ? '1' : '0';
						commitAndApply(_('Updating server...'), () => uci.set('breakfree', sid, 'enabled', val));
					});

					const canShare = SHAREABLE_PROTOS.has(s.protocol);
					const confirmDeleteServer = () => {
						ui.showModal(_('Delete server'), [
							E('div', { 'class': 'bf bf-modal-form' }, [
								E('p', {}, [ bf.text(_('Delete "%s"?').format(s.name || sid)) ]),
								E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:12px;' }, [
									E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Cancel')) ]),
									E('button', {
										'type': 'button',
										'class': 'btn cbi-button-negative',
										'click': () => {
											ui.hideModal();
											uci.remove('breakfree', sid);
											commitAndApply(_('Removing server...'));
										}
									}, [ bf.text(_('Delete')) ])
								])
							])
						], 'bf-dialog');
					};

					const warns = srvWarnings[sid] || [];
					const wrap = E('div', { 'class': 'bf-item-wrap' }, [
						E('div', { 'class': 'bf-item' + (enabled ? '' : ' bf-item-disabled') }, [
							E('div', { 'class': 'bf-item-main' }, [
								chk,
								E('div', {}, [
									E('div', { 'class': 'bf-item-title' }, [ bf.text(s.name || sid) ]),
									E('div', { 'class': 'bf-item-sub' }, [
										bf.text(`${protoText} (${clientCount === 1 ? _('1 client') : _('%d clients').format(clientCount)})`)
									])
								])
							]),
							E('div', { 'class': 'bf-item-mid' }, [
								E('div', {}, [ stateNode ]),
								E('div', { 'class': 'bf-item-sub bf-mono' }, [ bf.text(accessText) ])
							]),
							E('div', { 'class': 'bf-item-actions' }, [
								canShare ? E('button', { 'type': 'button', 'class': 'btn bf-btn-sm', 'click': () => openShareModal({ serverId: sid }) }, [ bf.text(_('Share / QR')) ]) : null,
								E('button', {
									'type': 'button',
									'class': 'btn bf-btn-sm bf-icon-btn',
									'title': _('Edit'),
									'aria-label': _('Edit'),
									'click': () => openServerModal(sid)
								}, [ bf.svgIcon('pencil') ]),
								E('button', {
									'type': 'button',
									'class': 'btn bf-btn-sm bf-icon-btn bf-icon-danger',
									'title': _('Delete'),
									'aria-label': _('Delete'),
									'click': confirmDeleteServer
								}, [ bf.svgIcon('trash') ])
							].filter(Boolean))
						])
					]);
					for (const wmsg of warns) {
						wrap.appendChild(E('div', { 'class': 'bf-notice', 'data-tone': 'warn', 'style': 'margin:0 0 10px;' }, [
							bf.text(wmsg)
						]));
					}
					return wrap;
				}));
			}

			if (!users.length) {
				dom.content(clientsListEl, [
					E('div', { 'class': 'bf-item-wrap' }, [
						E('div', { 'class': 'bf-meta', 'style': 'padding:14px 4px;' }, [
							bf.text(_('No client credentials yet. Add a client to generate a UUID or password for your devices.'))
						])
					])
				]);
			}
			else {
				dom.content(clientsListEl, users.map((u) => {
					const sid = u['.name'];
					const creds = [];
					if (u.uuid) creds.push('UUID');
					if (u.password) creds.push(_('password'));
					const assigned = clientServers[sid] || [];

					const confirmDeleteClient = () => {
						ui.showModal(_('Delete client'), [
							E('div', { 'class': 'bf bf-modal-form' }, [
								E('p', {}, [ bf.text(_('Delete "%s"?').format(u.name || sid)) ]),
								E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:12px;' }, [
									E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ bf.text(_('Cancel')) ]),
									E('button', {
										'type': 'button',
										'class': 'btn cbi-button-negative',
										'click': () => {
											ui.hideModal();
											uci.remove('breakfree', sid);
											commitAndApply(_('Removing client...'));
										}
									}, [ bf.text(_('Delete')) ])
								])
							])
						], 'bf-dialog');
					};

					return E('div', { 'class': 'bf-item-wrap' }, [
						E('div', { 'class': 'bf-item bf-item-no-check' }, [
							E('div', { 'class': 'bf-item-main' }, [
								E('div', {}, [
									E('div', { 'class': 'bf-item-title' }, [ bf.text(u.name || sid) ]),
									E('div', { 'class': 'bf-item-sub' }, [
										bf.text(assigned.length ? _('Access: %s').format(assigned.join(', ')) : _('Not assigned to any server'))
									])
								])
							]),
							E('div', { 'class': 'bf-item-mid bf-meta' }, [
								bf.text(creds.length ? creds.join(', ') : _('No credentials set'))
							]),
							E('div', { 'class': 'bf-item-actions' }, [
								assigned.length ? E('button', { 'type': 'button', 'class': 'btn bf-btn-sm', 'click': () => openShareModal({ clientId: sid }) }, [ bf.text(_('Share / QR')) ]) : null,
								E('button', {
									'type': 'button',
									'class': 'btn bf-btn-sm bf-icon-btn',
									'title': _('Edit'),
									'aria-label': _('Edit'),
									'click': () => openClientModal(sid)
								}, [ bf.svgIcon('pencil') ]),
								E('button', {
									'type': 'button',
									'class': 'btn bf-btn-sm bf-icon-btn bf-icon-danger',
									'title': _('Delete'),
									'aria-label': _('Delete'),
									'click': confirmDeleteClient
								}, [ bf.svgIcon('trash') ])
							].filter(Boolean))
						])
					]);
				}));
			}
		};

		root.appendChild(E('div', { 'class': 'bf-page-head' }, [
			E('h2', {}, [ bf.text(_('Inbound servers')) ]),
			E('button', { 'type': 'button', 'class': 'btn cbi-button-add', 'click': () => openServerModal(null) }, [ bf.text(_('Add server')) ])
		]));
		root.appendChild(pendingBar.el);
		root.appendChild(feedbackEl);
		root.appendChild(serversListEl);

		root.appendChild(bf.section(null, [
			E('div', { 'class': 'bf-sec-head' }, [
				E('h3', { 'class': 'bf-sec-title' }, [ bf.text(_('Clients')) ]),
				E('button', { 'type': 'button', 'class': 'btn cbi-button-add', 'click': () => openClientModal(null) }, [ bf.text(_('Add client')) ])
			]),
			clientsListEl
		]));

		renderAll();

		return root;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});

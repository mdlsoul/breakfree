'use strict';
'require baseclass';
'require rpc';
'require ui';
'require breakfree.common as bf';

// AmneziaWG on the Nodes page: installing the support, importing configs, and the "Add WARP" dialog.

const TERMS_URL = 'https://www.cloudflare.com/application/terms/';

const callImport = rpc.declare({
	object: 'luci.breakfree',
	method: 'awg_import',
	params: [ 'text' ],
	reject: true
});

// UCI options that only AmneziaWG nodes have
const OWN_FIELDS = [ 'wg_dns', 'awg_params', 'awg_mask', 'warp' ];

function masks(isWarp) {
	const list = [
		[ 'auto', _('Automatic') ],
		[ 'quic', _('Like HTTP/3: random packets and a QUIC packet') ],
		[ 'simple', _('Simple: random packets') ],
		[ 'strong', _('Strong: also changes sizes and timing') ]
	];
	if (!isWarp) list.unshift([ 'none', _('None (plain WireGuard)') ]);
	list.push([ 'custom', _('Own parameters') ]);
	return list;
}

function isPlainWg(node) {
	return node?.protocol === 'amneziawg' && node.warp !== '1' && !node.awg_params;
}

function maskField(sel) {
	return E('div', { 'class': 'bf-field' }, [
		E('label', {}, [ bf.text(_('Packet options')) ]),
		sel,
		bf.help(_('Changes how the packets of the tunnel look. Automatic tries the options in turn and keeps the one that works.'))
	]);
}

function isConfig(text) {
	return /^\s*vpn:\/\//.test(text) || /^\s*\[(Interface|Peer)\]/im.test(text);
}

function installedIn(stData) {
	return stData?.live?.proxy?.awg_installed === true;
}

const PHASES = {
	refreshing: () => _('Reading the package list...'),
	downloading: () => _('Downloading...'),
	installing: () => _('Installing...')
};

function install(onText) {
	const wait = (job) => {
		if (!job?.id) throw new Error(job?.error || _('Failed to start background task.'));
		return bf.pollBgJob(job.id, { reconnect: true, onPhase: (p) => onText((PHASES[p] || (() => _('Installing AmneziaWG support...')))()) });
	};
	onText(_('Installing AmneziaWG support...'));
	return bf.callPackagesRefresh().then(wait)
		.then(() => bf.callPackagesApply('breakfree-awg', 'install')).then(wait);
}

// Text of a running tunnel for people
function stateText(st) {
	if (!st) return '';
	const step = st.attempts > 1 ? ' ' + _('(option %d of %d, port %d)').format(st.attempt, st.attempts, st.port) : '';
	switch (st.state) {
	case 'connected': return _('Connected');
	case 'checking': return _('Connected, checking that traffic passes') + step;
	case 'resolving': return _('Looking up the server address');
	case 'no_answer': return _('The server does not answer. Trying again soon');
	case 'error': return _('Error: %s').format(st.error || '');
	default: return _('Connecting') + step;
	}
}

// Messages of breakfree-awg about a config, e.g. "line 4: PrivateKey is not a valid key"
function importError(msg) {
	const m = String(msg || '').match(/^(?:line (\d+): )?(.*)$/s);
	const where = m[1] ? _('Line %d').format(+m[1]) + ': ' : '';
	const key = m[2].match(/^(\w+) is not a valid key$/);
	const miss = m[2].match(/^(\w+) is missing$/);
	if (key) return where + _('%s is not a valid key').format(key[1]);
	if (miss) return _('The config has no %s').format(miss[1]);
	if (/commands in a config/.test(m[2])) return where + _('Commands like PostUp are not supported. Remove this line if you do not need it');
	if (/link is damaged/.test(m[2])) return _('The link is damaged. Copy it again');
	if (/no AmneziaWG client/.test(m[2])) return _('This link has no AmneziaWG client settings');
	if (/only one server/.test(m[2])) return _('Only one server ([Peer]) per config is supported');
	return where + _('Error in the config: %s').format(m[2]);
}

// Says that the support is missing, with a button that installs it
function installNotice(onDone) {
	const text = E('span', {}, [ bf.text(_('Requires the breakfree-awg package (~3 MB).')) ]);
	const btn = E('button', {
		'type': 'button',
		'class': 'btn bf-btn-sm',
		'click': () => {
			btn.disabled = true;
			install((t) => { text.textContent = t; }).then(() => onDone()).catch((e) => {
				text.textContent = e.message || String(e);
				btn.disabled = false;
			});
		}
	}, [ bf.text(_('Install')) ]);
	return E('div', { 'class': 'bf-notice', 'data-tone': 'warn' }, [ text, ' ', btn ]);
}

function hasParams(text) {
	return String(text || '').split(/\r?\n/).some((l) => {
		const s = l.trim();
		return s !== '' && !s.startsWith('#') && !s.startsWith(';');
	});
}

function openWarpDialog(stData, onNode) {
	let installed = installedIn(stData);
	let jobId = null;
	let closed = false;
	let busy = false;
	let readyToSave = false;
	const accept = E('input', { 'type': 'checkbox' });
	const maskSel = E('select', {}, masks(true).map(([ v, l ]) => E('option', { 'value': v }, [ bf.text(l) ])));
	const paramsInp = E('textarea', {
		'rows': 5,
		'spellcheck': 'false',
		'class': 'bf-mono',
		'placeholder': 'Jc = 4\nJmin = 40\nJmax = 70'
	});
	const paramsWrap = E('div', { 'class': 'bf-field', 'style': 'display:none;' }, [
		E('label', {}, [ bf.text(_('AmneziaWG parameters')) ]),
		paramsInp,
		bf.help(_('One per line, e.g. Jc, Jmin, Jmax, I1-I5. Only client-side parameters work with WARP.'))
	]);
	const progress = E('div', { 'class': 'bf-meta', 'aria-live': 'polite' });
	const addBtn = E('button', { 'type': 'button', 'class': 'btn cbi-button-action', 'disabled': 'disabled' }, [ bf.text(_('Add')) ]);
	const close = () => {
		closed = true;
		if (jobId) bf.callJobCancel(jobId).catch(() => null);
		ui.hideModal();
	};
	const syncForm = () => {
		const isCustom = maskSel.value === 'custom';
		paramsWrap.style.display = isCustom ? '' : 'none';
		const locked = busy || readyToSave;
		accept.disabled = maskSel.disabled = paramsInp.disabled = locked;
		addBtn.disabled = readyToSave ? false : (busy || !accept.checked || (isCustom && !hasParams(paramsInp.value)));
	};
	const setBusy = (next) => {
		busy = next;
		syncForm();
	};
	const clearError = () => {
		if (!busy && !readyToSave && progress.style.color) {
			progress.style.color = '';
			progress.textContent = '';
		}
	};
	const fail = (e) => {
		progress.style.color = 'var(--bf-bad)';
		progress.textContent = e.message || String(e);
		setBusy(false);
	};
	const say = (t) => { progress.style.color = ''; progress.textContent = t; };

	const finish = (r) => {
		if (closed) return;
		const save = () => { ui.hideModal(); onNode({ name: 'WARP', ...r.node }); };
		if (r.connected) return save();
		// The registration exists, so keep it: another provider or another time may work
		readyToSave = true;
		fail(new Error(_('The config is ready, but Cloudflare did not answer on any port.')));
		addBtn.textContent = _('Add anyway');
		addBtn.onclick = save;
	};
	const watch = () => bf.callJobStatus(jobId).then((st) => {
		if (closed) return null;
		if (st?.status === 'running') {
			say(st.phase === 'connect' ? (stateText(st.tunnel) || _('Connecting')) : _('Getting a config from Cloudflare...'));
			return new Promise((r) => setTimeout(r, 700)).then(watch);
		}
		jobId = null;
		if (st?.status !== 'done') throw new Error(errorText(st?.result) || st?.error || _('Background task failed.'));
		return finish(st.result);
	});
	addBtn.onclick = () => {
		const isCustom = maskSel.value === 'custom';
		const customParams = isCustom ? paramsInp.value.trim() : '';
		if (isCustom && !hasParams(customParams)) {
			fail(new Error(_('Enter AmneziaWG parameters.')));
			return;
		}
		setBusy(true);
		const ready = installed ? Promise.resolve() : install(say).then(() => { installed = true; });
		ready.then(() => {
			if (closed) return null;
			say(_('Getting a config from Cloudflare...'));
			const payload = { accept_terms: true, mask: maskSel.value };
			if (isCustom) payload.params = customParams;
			return bf.callJobStart('warp_add', payload).then((job) => {
				if (!job?.id) throw new Error(job?.error || _('Failed to start background task.'));
				jobId = job.id;
				return watch();
			});
		}).catch(fail);
	};
	accept.addEventListener('change', syncForm);
	maskSel.addEventListener('change', () => { clearError(); syncForm(); });
	paramsInp.addEventListener('input', () => { clearError(); syncForm(); });
	syncForm();

	ui.showModal(_('Add WARP'), [
		E('div', { 'class': 'bf bf-modal-form' }, [
			E('p', { 'style': 'margin:0;' }, [
				bf.text(_('WARP is a tunnel by Cloudflare. The router creates a config by itself and finds settings that work in your network.'))
			]),
			E('p', { 'class': 'bf-meta', 'style': 'margin:0;' }, [
				bf.text(_('Instead of your address, sites see a Cloudflare address from the same country.'))
			]),
			maskField(maskSel),
			paramsWrap,
			E('label', { 'class': 'bf-check-label' }, [
				accept,
				E('span', {}, [
					bf.text(_('I accept the')), ' ',
					E('a', { 'href': TERMS_URL, 'target': '_blank', 'rel': 'noopener noreferrer' }, [ bf.text(_('terms of Cloudflare WARP')) ])
				])
			]),
			installed ? '' : E('div', { 'class': 'bf-meta' }, [ bf.text(_('The breakfree-awg package (~3 MB) will be installed first.')) ]),
			progress,
			E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:4px;' }, [
				E('button', { 'type': 'button', 'class': 'btn', 'click': close }, [ bf.text(_('Cancel')) ]),
				addBtn
			])
		])
	], 'bf-dialog');
}

// Errors of the WARP setup that need an explanation
function errorText(r) {
	switch (r?.code) {
	case 'warp_unreachable': return _('Cloudflare cannot be reached from the router, so no config was created. You can import a config file made on another device instead.');
	case 'warp_busy': return _('Cloudflare gives out no new configs right now. Try again later.');
	case 'missing_params': return _('Enter AmneziaWG parameters.');
	case 'invalid_params': return r.error ? _('Invalid AmneziaWG parameters: %s').format(r.error) : _('Invalid AmneziaWG parameters.');
	default: return r?.error || '';
	}
}

// { node } or { error }, or { missing } when the support is not installed
function importConfig(text) {
	return callImport(text).then((r) => r?.ok || r?.missing ? r : { error: importError(r?.error) });
}

return baseclass.extend({
	OWN_FIELDS, masks, isPlainWg, maskField, isConfig, installedIn, install, installNotice, stateText, openWarpDialog, importConfig
});

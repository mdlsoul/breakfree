'use strict';
'require baseclass';
'require rpc';
'require dom';

const _callStatusRaw = rpc.declare({
	object: 'luci.breakfree',
	method: 'status',
	params: [ 'skip_nodes' ],
	reject: true
});

// Only the run ID and the running action, for waiting
const callActionStatus = rpc.declare({
	object: 'luci.breakfree',
	method: 'action_status',
	reject: true
});

const callStatusLive = rpc.declare({
	object: 'luci.breakfree',
	method: 'status_live',
	reject: true
});

const callGetNode = rpc.declare({
	object: 'luci.breakfree',
	method: 'get_node',
	params: [ 'id' ],
	reject: true
});

const callDeleteSubNodes = rpc.declare({
	object: 'luci.breakfree',
	method: 'delete_sub_nodes',
	params: [ 'ids' ],
	reject: true
});

const callDeleteSubscription = rpc.declare({
	object: 'luci.breakfree',
	method: 'delete_subscription',
	params: [ 'id' ],
	reject: true
});

const callJobStart = rpc.declare({
	object: 'luci.breakfree',
	method: 'job_start',
	params: [ 'kind', 'params' ],
	reject: true
});

const callJobStatus = rpc.declare({
	object: 'luci.breakfree',
	method: 'job_status',
	params: [ 'id' ],
	reject: true
});

const callJobCancel = rpc.declare({
	object: 'luci.breakfree',
	method: 'job_cancel',
	params: [ 'id' ],
	reject: true
});

const callPackagesStatus = rpc.declare({
	object: 'luci.breakfree',
	method: 'packages_status',
	reject: true
});

const callPackagesRefresh = rpc.declare({
	object: 'luci.breakfree',
	method: 'packages_refresh',
	reject: true
});

const callPackagesApply = rpc.declare({
	object: 'luci.breakfree',
	method: 'packages_apply',
	params: [ 'component', 'op' ],
	reject: true
});

const callPackagesApplyAll = rpc.declare({
	object: 'luci.breakfree',
	method: 'packages_apply_all',
	reject: true
});

const callSubPreviewFilter = rpc.declare({
	object: 'luci.breakfree',
	method: 'sub_preview_filter',
	params: [ 'token', 'id', 'filters' ],
	reject: true
});

const callSubDeviceDefaults = rpc.declare({
	object: 'luci.breakfree',
	method: 'sub_device_defaults',
	reject: true
});

let _cachedStatusNodes = [];
let _cachedStatusBalancers = [];

// opts.skipNodes: for pages that do not show nodes; hundreds of them are most of the answer
function callStatus(opts) {
	return _callStatusRaw(Boolean(opts?.skipNodes)).then((data) => {
		if (Array.isArray(data?.nodes))
			_cachedStatusNodes = data.nodes;
		if (Array.isArray(data?.balancers))
			_cachedStatusBalancers = data.balancers;
		return data;
	});
}

const callAction = rpc.declare({
	object: 'luci.breakfree',
	method: 'action',
	params: [ 'name' ],
	reject: true
});

const callSwitchProfile = rpc.declare({
	object: 'luci.breakfree',
	method: 'switch_profile',
	params: [ 'profile' ],
	reject: true
});

const callRollbackConfig = rpc.declare({
	object: 'luci.breakfree',
	method: 'rollback_config',
	params: [ 'expect_sha', 'confirm_strict_downgrade' ],
	reject: true
});

const callRollbackDismiss = rpc.declare({
	object: 'luci.breakfree',
	method: 'rollback_dismiss',
	params: [ 'id' ],
	reject: true
});

const callGeodataStatus = rpc.declare({
	object: 'luci.breakfree',
	method: 'geodata_status',
	reject: true
});

const callGeodataUpdate = rpc.declare({
	object: 'luci.breakfree',
	method: 'geodata_update',
	params: [ 'apply' ],
	reject: true
});

const callGeoviewLookup = rpc.declare({
	object: 'luci.breakfree',
	method: 'geoview_lookup',
	params: [ 'query' ],
	reject: true
});

const callLanDevices = rpc.declare({
	object: 'luci.breakfree',
	method: 'lan_devices',
	reject: true
});

const callActiveDevices = rpc.declare({
	object: 'luci.breakfree',
	method: 'active_devices',
	reject: true
});

const callValidateNode = rpc.declare({
	object: 'luci.breakfree',
	method: 'validate_node',
	params: [ 'node' ],
	reject: true
});

const callValidateServer = rpc.declare({
	object: 'luci.breakfree',
	method: 'validate_server',
	params: [ 'server' ],
	reject: true
});

const callServerShareInfo = rpc.declare({
	object: 'luci.breakfree',
	method: 'server_share_info',
	params: [ 'server' ],
	reject: true
});

const callDnsDetect = rpc.declare({
	object: 'luci.breakfree',
	method: 'dns_detect',
	reject: true
});

const callDnsSetup = rpc.declare({
	object: 'luci.breakfree',
	method: 'dns_setup',
	params: [ 'install_pkg' ],
	reject: true
});

const callDnsRollback = rpc.declare({
	object: 'luci.breakfree',
	method: 'dns_rollback',
	reject: true
});

const callSystemInterfaces = rpc.declare({
	object: 'luci.breakfree',
	method: 'system_interfaces',
	reject: true
});

const callUpdateRuleList = rpc.declare({
	object: 'luci.breakfree',
	method: 'update_rule_list',
	params: [ 'id', 'apply' ],
	reject: true
});

const callInspectRuleList = rpc.declare({
	object: 'luci.breakfree',
	method: 'inspect_rule_list',
	params: [ 'id' ],
	reject: true
});

const callDnsApplyResolvers = rpc.declare({
	object: 'luci.breakfree',
	method: 'dns_apply_resolvers',
	params: [ 'protocol', 'providers', 'custom_stamps' ],
	reject: true
});

const BALANCER_STRATEGY_LABELS = {
	failover: 'Failover',
	lowest_latency: 'Lowest latency',
	load_balance: 'Load balance'
};

const LAT_STORE_KEY = 'breakfree.latencyCache.v1';
let _latMem = null;

function _loadLatMap() {
	if (_latMem) return _latMem;
	_latMem = {};
	try {
		const raw = window.sessionStorage.getItem(LAT_STORE_KEY);
		if (raw) {
			const obj = JSON.parse(raw);
			if (obj && typeof obj === 'object') _latMem = obj;
		}
	}
	catch (e) {}
	return _latMem;
}

function setNodeLatency(id, res, method) {
	if (id && res) setNodeLatencies({ [id]: res }, method);
}

// results: { node id: result }. One write for all of them, the whole cache is written each time.
function setNodeLatencies(results, method) {
	if (!Object.keys(results).length) return;
	const m = _loadLatMap();
	for (const [ id, res ] of Object.entries(results)) {
		if (!res) continue;
		m[id] = {
			ok: Boolean(res.ok),
			rtt_ms: res.rtt_ms ?? null,
			error: res.error || null,
			method: method || res.method || 'urltest',
			ts: Date.now()
		};
	}
	try { window.sessionStorage.setItem(LAT_STORE_KEY, JSON.stringify(m)); } catch (e) {}
}

function getNodeLatency(id, opts) {
	if (!id) return null;
	const entry = _loadLatMap()[id] || null;
	if (!entry) return null;
	if (opts) {
		if (opts.maxAgeMs && entry.ts && (Date.now() - entry.ts) > opts.maxAgeMs)
			return null;
		if (opts.method && (entry.method || 'urltest') !== opts.method)
			return null;
	}
	return entry;
}

function pollBgJob(jobId, opts) {
	opts = opts || {};
	const pollMs = opts.pollMs || 600;
	const timeoutMs = opts.timeoutMs || 240000;
	const reconnect = Boolean(opts.reconnect);
	const cancelOnTimeout = Boolean(opts.cancelOnTimeout);
	const onPhase = typeof opts.onPhase === 'function' ? opts.onPhase : null;
	const onProgress = typeof opts.onProgress === 'function' ? opts.onProgress : null;
	const deadline = Date.now() + timeoutMs;
	let errStreak = 0;
	let lastCancellable = true;

	const poll = () => callJobStatus(jobId).then((st) => {
		errStreak = 0;
		if (!st || !st.ok)
			throw new Error(st?.error || _('Background task failed.'));
		if (st.status === 'running') {
			if (st.cancellable === false) lastCancellable = false;
			else if (st.cancellable === true) lastCancellable = true;
			if (onPhase && st.phase) onPhase(st.phase);
			if (onProgress) onProgress(st);
			if (Date.now() >= deadline) {
				if (cancelOnTimeout && lastCancellable)
					callJobCancel(jobId).catch(() => {});
				const err = new Error(_('Operation timed out. Check status after refreshing.'));
				err.timedOut = true;
				throw err;
			}
			return new Promise((r) => setTimeout(r, pollMs)).then(poll);
		}
		if (st.status === 'cancelled') {
			const err = new Error(_('Operation cancelled.'));
			err.cancelled = true;
			throw err;
		}
		if (st.status !== 'done') {
			const err = new Error(st.result?.error || st.error || _('Background task failed.'));
			if (st.result) err.result = st.result;
			throw err;
		}
		return st.result || { ok: true };
	}, (rpcErr) => {
		// Retry ONLY transport/RPC errors (e.g. during rpcd reload), never terminal job failures
		if (reconnect && Date.now() < deadline && errStreak < 12) {
			errStreak++;
			if (onPhase) onPhase('reconnecting');
			const waitMs = Math.min(3000, pollMs * errStreak);
			return new Promise((r) => setTimeout(r, waitMs)).then(poll);
		}
		throw rpcErr;
	});
	return poll();
}

// Run a background rpcd job (job_start + polling job_status) so slow operations
// like package installs, geodata/list downloads, or DNS verification never hit LuCI's 20s RPC timeout.
function runBgJob(kind, params, opts) {
	opts = opts || {};
	const onStart = typeof opts.onStart === 'function' ? opts.onStart : null;
	return callJobStart(kind, params || {}).then((job) => {
		if (!job?.ok || !job.id)
			throw new Error(job?.error || _('Failed to start background task.'));
		if (onStart) onStart(job);
		return pollBgJob(job.id, opts);
	});
}

const callProbeNow = rpc.declare({
	object: 'luci.breakfree',
	method: 'probe_node',
	params: [ 'node', 'region' ],
	reject: true
});

const callTestNodeNow = rpc.declare({
	object: 'luci.breakfree',
	method: 'test_node',
	params: [ 'target', 'method' ],
	reject: true
});

const callTestBalancerNow = rpc.declare({
	object: 'luci.breakfree',
	method: 'test_balancer',
	params: [ 'id', 'method' ],
	reject: true
});

// Checks take seconds, and rpcd answers one request at a time: as jobs they do not hold up the rest of LuCI.
// Users who may only read cannot start jobs.
const canStartJobs = () => L.hasViewPermission() !== false;
const callProbe = (node, region) => canStartJobs()
	? runBgJob('probe_node', { node, region: Boolean(region) }, { pollMs: 300 }) : callProbeNow(node, region);
const callTestNode = (target, method) => canStartJobs()
	? runBgJob('test_node', { target, method }, { pollMs: 300 }) : callTestNodeNow(target, method);
const callTestBalancer = (id, method) => canStartJobs()
	? runBgJob('test_balancer', { id, method }, { pollMs: 300 }) : callTestBalancerNow(id, method);

// Like poll.add, but not in a background tab. Asks at once when the tab is shown again.
function pollVisible(poll, el, fn, seconds) {
	poll.add(() => document.hidden ? Promise.resolve() : fn(), seconds);
	const onShow = () => {
		if (!el.isConnected) document.removeEventListener('visibilitychange', onShow);
		else if (!document.hidden) fn();
	};
	document.addEventListener('visibilitychange', onShow);
}

function formatProfileName(p) {
	const raw = (typeof p === 'string') ? p : (p?.name || p?.id || p?.['.name'] || '');
	if (raw === 'Selective') return _('Selective');
	if (raw === 'Global Proxy') return _('Global Proxy');
	return raw;
}

// Merge manual UCI nodes with JSON-cached subscription nodes (UCI sections override cache).
function allNodes(uciObj, stData) {
	const out = [];
	const seen = new Set();
	if (uciObj) {
		for (const n of (uciObj.sections('breakfree', 'node') || [])) {
			const id = n['.name'];
			if (!id || seen.has(id)) continue;
			seen.add(id);
			out.push(n);
		}
	}
	const src = Array.isArray(stData?.nodes) ? stData.nodes : _cachedStatusNodes;
	for (const sn of (src || [])) {
		const id = sn?.id;
		if (!id || seen.has(id)) continue;
		seen.add(id);
		out.push({
			'.name': id,
			id,
			name: sn.name || id,
			enabled: sn.enabled === false ? '0' : '1',
			protocol: sn.protocol || 'vless',
			transport: sn.transport || 'tcp',
			security: sn.security || '',
			flow: sn.flow || '',
			obfs_type: sn.obfs_type || '',
			method: sn.method || '',
			udp_over_tcp: sn.udp_over_tcp ? '1' : '0',
			json_mode: sn.json_mode || 'form',
			core: sn.core || 'auto',
			required_core: sn.required_core || 'either',
			domain_strategy: sn.domain_strategy || 'UseIPv4',
			address: sn.address || '',
			port: sn.port || 0,
			subscription: sn.subscription || '',
			detour: sn.detour || '',
			group: sn.group || '',
			from_sub_cache: true,
			liveness_protected: Boolean(sn.liveness_protected)
		});
	}
	return out;
}

function formatDestinationLabel(dest, uciObj, ifaces, stData) {
	if (!dest) return _('Profile default');
	if (String(dest).startsWith('iface:')) {
		const ifn = String(dest).slice(6);
		const found = (ifaces || []).find((x) => x.name === ifn);
		if (!found) return _('%s (missing)').format(ifn);
		return _('%s (%s)').format(ifn, found.up ? _('up') : _('down'));
	}
	if (String(dest).startsWith('bal:')) {
		const bid = String(dest).slice(4);
		const b = uciObj ? uciObj.get('breakfree', bid) : null;
		return b?.name || bid;
	}
	const n = uciObj ? uciObj.get('breakfree', dest) : null;
	if (n?.name) return n.name;
	const src = Array.isArray(stData?.nodes) ? stData.nodes : _cachedStatusNodes;
	const sn = (src || []).find((x) => x.id === dest);
	return sn?.name || dest;
}

// Lightweight searchable destination combobox replacing raw 400+ option <select> dropdowns.
// Preserves standard .value getter/setter, .disabled, and 'change' event compatibility.
function buildDestinationSelect(opts) {
	const uciObj = opts.uci;
	const ifaces = opts.ifaces || [];
	const stData = opts.stData || null;
	let curVal = opts.value || '';
	const allowDefault = opts.allowProfileDefault === true;
	const allowNone = opts.allowNone === true;
	const allowBalancers = opts.allowBalancers !== false;
	const allowInterfaces = opts.allowInterfaces !== false;

	const entries = [];
	if (allowDefault) {
		entries.push({
			value: '',
			label: _('Profile default'),
			group: '',
			meta: '',
			lat: null,
			search: _('Profile default').toLowerCase()
		});
	}
	else if (allowNone) {
		entries.push({
			value: '',
			label: _('(None)'),
			group: '',
			meta: '',
			lat: null,
			search: _('(None)').toLowerCase()
		});
	}

	const balancers = allowBalancers ? (uciObj.sections('breakfree', 'balancer') || []).filter((b) => b.enabled !== '0') : [];
	for (const b of balancers) {
		const v = 'bal:' + b['.name'];
		const stLabel = _(BALANCER_STRATEGY_LABELS[b.strategy || 'lowest_latency'] || 'Lowest latency');
		const name = b.name || b['.name'];
		entries.push({
			value: v,
			label: name,
			group: _('Balancers'),
			meta: stLabel,
			lat: null,
			search: (name + ' ' + stLabel + ' ' + b['.name']).toLowerCase()
		});
	}

	const nodes = allNodes(uciObj, stData);
	const usedMap = uciObj ? computeUsedNodes(uciObj) : {};
	const subs = uciObj ? (uciObj.sections('breakfree', 'subscription') || []) : [];
	const subNameById = {};
	for (const s of subs) subNameById[s['.name']] = s.name || s['.name'];

	const activeNodes = [];
	const manualNodes = [];
	const subGroups = new Map();

	for (const n of nodes) {
		if (n.enabled === '0') continue;
		const id = n['.name'] || n.id;
		const lat = getNodeLatency(id);
		const spec = formatNodeSpec(n);
		const item = {
			value: id,
			label: n.name || id,
			meta: spec,
			lat,
			search: ((n.name || '') + ' ' + (n.address || '') + ' ' + spec + ' ' + (n.group || '') + ' ' + (subNameById[n.subscription] || '')).toLowerCase()
		};
		if (usedMap[id] || id === curVal) {
			item.group = _('In use');
			activeNodes.push(item);
		}
		else if (n.subscription && subNameById[n.subscription]) {
			const g = subNameById[n.subscription];
			item.group = g;
			if (!subGroups.has(g)) subGroups.set(g, []);
			subGroups.get(g).push(item);
		}
		else if ((n.group || '').trim()) {
			const g = n.group.trim();
			item.group = g;
			if (!subGroups.has(g)) subGroups.set(g, []);
			subGroups.get(g).push(item);
		}
		else {
			item.group = _('My nodes');
			manualNodes.push(item);
		}
	}

	const sortByLat = (arr) => arr.sort((a, b) => {
		const va = (a.lat && a.lat.ok && a.lat.rtt_ms != null) ? a.lat.rtt_ms : 999999;
		const vb = (b.lat && b.lat.ok && b.lat.rtt_ms != null) ? b.lat.rtt_ms : 999999;
		if (va !== vb) return va - vb;
		return a.label.localeCompare(b.label);
	});
	sortByLat(activeNodes);
	sortByLat(manualNodes);
	for (const it of activeNodes) entries.push(it);
	for (const it of manualNodes) entries.push(it);
	for (const [ , list ] of subGroups.entries()) {
		sortByLat(list);
		for (const it of list) entries.push(it);
	}

	if (allowInterfaces) {
		const seen = new Set();
		for (const it of ifaces) {
			const v = 'iface:' + it.name;
			seen.add(v);
			const lbl = _('%s (%s)').format(it.name, it.up ? _('up') : _('down'));
			entries.push({
				value: v,
				label: lbl,
				group: _('System interfaces'),
				meta: it.up ? _('up') : _('down'),
				lat: null,
				search: (it.name + ' interface').toLowerCase()
			});
		}
		if (curVal.startsWith('iface:') && !seen.has(curVal)) {
			const missingName = curVal.slice(6);
			entries.push({
				value: curVal,
				label: _('%s (missing)').format(missingName),
				group: _('System interfaces'),
				meta: _('missing'),
				lat: null,
				search: missingName.toLowerCase()
			});
		}
	}

	if (!curVal && !allowDefault && !allowNone && entries.length)
		curVal = entries[0].value;

	const labelSpan = E('span', { 'class': 'bf-combo-label' });
	const triggerBtn = E('button', {
		'type': 'button',
		'class': 'bf-combo-btn',
		'aria-label': opts.ariaLabel || _('Destination', 'breakfree'),
		'aria-haspopup': 'listbox',
		'aria-expanded': 'false'
	}, [
		labelSpan,
		E('span', { 'class': 'bf-combo-caret', 'aria-hidden': 'true' }, [ text('▾') ])
	]);

	const searchInp = E('input', {
		'type': 'search',
		'class': 'bf-combo-search',
		'placeholder': _('Search nodes...'),
		'aria-label': _('Search destination')
	});
	const listBox = E('div', { 'class': 'bf-combo-list', 'role': 'listbox' });
	const pop = E('div', { 'class': 'bf-combo-pop', 'hidden': 'hidden' }, [ searchInp, listBox ]);
	const wrap = E('div', { 'class': 'bf-combo' }, [ triggerBtn, pop ]);

	const findEntry = (val) => entries.find((e) => e.value === val) || null;

	const syncTrigger = () => {
		const found = findEntry(curVal);
		if (found) {
			labelSpan.textContent = found.label;
		}
		else if (curVal) {
			labelSpan.textContent = formatDestinationLabel(curVal, uciObj, ifaces, stData);
		}
		else {
			labelSpan.textContent = allowDefault ? _('Profile default') : (allowNone ? _('(None)') : _('Select destination...'));
		}
	};

	const closePop = () => {
		pop.hidden = true;
		triggerBtn.setAttribute('aria-expanded', 'false');
		window.removeEventListener('resize', onWinMove);
		window.removeEventListener('scroll', onWinScroll, true);
	};

	const positionPop = () => {
		const r = triggerBtn.getBoundingClientRect();
		const vw = window.innerWidth;
		const vh = window.innerHeight;
		const popW = Math.min(Math.max(r.width, 260), vw - 16);
		const left = Math.max(8, Math.min(r.left, vw - popW - 8));
		const spaceBelow = vh - r.bottom - 10;
		const spaceAbove = r.top - 10;
		const openBelow = (spaceBelow >= 200 || spaceBelow >= spaceAbove);
		const avail = Math.max(120, openBelow ? spaceBelow : spaceAbove);
		const listMax = Math.max(96, Math.min(260, avail - 52));
		pop.style.left = left + 'px';
		pop.style.width = popW + 'px';
		listBox.style.maxHeight = listMax + 'px';
		if (openBelow) {
			pop.style.top = (r.bottom + 4) + 'px';
			pop.style.bottom = 'auto';
		}
		else {
			pop.style.top = 'auto';
			pop.style.bottom = (vh - r.top + 4) + 'px';
		}
	};

	const onWinMove = () => {
		if (!wrap.isConnected) {
			closePop();
			document.removeEventListener('click', onDocClick);
			return;
		}
		if (!pop.hidden) positionPop();
	};

	const onWinScroll = (ev) => {
		if (!wrap.isConnected) {
			closePop();
			document.removeEventListener('click', onDocClick);
			return;
		}
		if (!pop.hidden && ev && ev.target && pop.contains(ev.target))
			return;
		if (!pop.hidden) positionPop();
	};

	let currentFiltered = entries;
	let visibleOpts = [];
	let hiIndex = -1;

	const setHi = (idx) => {
		if (!visibleOpts.length) { hiIndex = -1; return; }
		const next = ((idx % visibleOpts.length) + visibleOpts.length) % visibleOpts.length;
		if (hiIndex >= 0 && visibleOpts[hiIndex])
			visibleOpts[hiIndex].el.classList.remove('bf-combo-hi');
		hiIndex = next;
		visibleOpts[hiIndex].el.classList.add('bf-combo-hi');
		visibleOpts[hiIndex].el.scrollIntoView({ block: 'nearest' });
	};

	const pickValue = (val) => {
		const changed = curVal !== val;
		curVal = val;
		syncTrigger();
		closePop();
		if (changed)
			wrap.dispatchEvent(new Event('change', { bubbles: true }));
	};

	const renderList = () => {
		const q = searchInp.value.trim().toLowerCase();
		currentFiltered = q ? entries.filter((e) => e.search.includes(q)) : entries;
		const MAX_SHOW = 80;
		const slice = currentFiltered.slice(0, MAX_SHOW);
		const frag = [];
		visibleOpts = [];
		hiIndex = -1;
		let lastGroup = null;

		for (const it of slice) {
			if (it.group && it.group !== lastGroup) {
				lastGroup = it.group;
				frag.push(E('div', { 'class': 'bf-combo-group' }, [ text(it.group) ]));
			}
			const metaKids = [];
			if (it.meta) metaKids.push(E('span', {}, [ text(it.meta) ]));
			if (it.lat) {
				if (it.lat.ok && it.lat.rtt_ms != null) {
					const cls = it.lat.rtt_ms < 150 ? 'bf-ms-ok' : (it.lat.rtt_ms < 350 ? 'bf-ms-warn' : 'bf-ms-bad');
					metaKids.push(E('span', { 'class': cls }, [ text(_('%d ms').format(it.lat.rtt_ms)) ]));
				}
				else if (!it.lat.ok) {
					metaKids.push(E('span', { 'class': 'bf-ms-bad' }, [ text(_('Timeout')) ]));
				}
			}
			const optBtn = E('button', {
				'type': 'button',
				'class': 'bf-combo-opt',
				'role': 'option',
				'aria-selected': it.value === curVal ? 'true' : 'false',
				'click': () => pickValue(it.value)
			}, [
				E('span', { 'class': 'bf-combo-opt-main' }, [ text(it.label) ]),
				metaKids.length ? E('span', { 'class': 'bf-combo-opt-meta' }, metaKids) : null
			].filter(Boolean));
			visibleOpts.push({ value: it.value, el: optBtn });
			frag.push(optBtn);
		}

		if (!slice.length) {
			frag.push(E('div', { 'class': 'bf-meta', 'style': 'padding:8px;' }, [ text(_('No matching destinations.')) ]));
		}
		else if (currentFiltered.length > MAX_SHOW) {
			frag.push(E('div', { 'class': 'bf-meta', 'style': 'padding:6px 8px;' }, [
				text(_('Showing %d of %d — type to filter more...').format(MAX_SHOW, currentFiltered.length))
			]));
		}
		dom.content(listBox, frag);
	};

	const openPop = () => {
		if (triggerBtn.disabled) return;
		searchInp.value = '';
		renderList();
		pop.hidden = false;
		positionPop();
		triggerBtn.setAttribute('aria-expanded', 'true');
		window.addEventListener('resize', onWinMove);
		window.addEventListener('scroll', onWinScroll, true);
		setTimeout(() => searchInp.focus(), 10);
	};

	triggerBtn.addEventListener('click', () => {
		if (pop.hidden) openPop();
		else closePop();
	});

	searchInp.addEventListener('input', renderList);
	searchInp.addEventListener('keydown', (ev) => {
		if (ev.key === 'Escape') {
			ev.preventDefault();
			closePop();
			triggerBtn.focus();
		}
		else if (ev.key === 'ArrowDown') {
			ev.preventDefault();
			setHi(hiIndex < 0 ? 0 : hiIndex + 1);
		}
		else if (ev.key === 'ArrowUp') {
			ev.preventDefault();
			setHi(hiIndex < 0 ? (visibleOpts.length - 1) : hiIndex - 1);
		}
		else if (ev.key === 'Enter' && visibleOpts.length > 0) {
			ev.preventDefault();
			const picked = visibleOpts[hiIndex >= 0 ? hiIndex : 0];
			if (picked) pickValue(picked.value);
		}
	});

	const onDocClick = (ev) => {
		if (!wrap.isConnected) {
			document.removeEventListener('click', onDocClick);
			return;
		}
		if (!pop.hidden && !wrap.contains(ev.target))
			closePop();
	};
	document.addEventListener('click', onDocClick);

	Object.defineProperty(wrap, 'value', {
		get: () => curVal,
		set: (v) => {
			curVal = v == null ? '' : String(v);
			syncTrigger();
		}
	});
	Object.defineProperty(wrap, 'disabled', {
		get: () => triggerBtn.disabled,
		set: (v) => {
			triggerBtn.disabled = Boolean(v);
			if (v) closePop();
		}
	});

	syncTrigger();
	return wrap;
}

function coreDisplayName(c) {
	if (c === 'xray') return 'xray-core';
	if (c === 'sing-box') return 'sing-box';
	return c || _('None');
}

const NODE_PROTO_NAMES = {
	vless: 'VLESS',
	vmess: 'VMess',
	trojan: 'Trojan',
	hysteria2: 'Hysteria2',
	shadowsocks: 'Shadowsocks',
	tuic: 'TUIC v5',
	anytls: 'AnyTLS',
	naive: 'NaiveProxy',
	wireguard: 'WireGuard',
	amneziawg: 'AmneziaWG',
	socks: 'SOCKS5',
	http: 'HTTP'
};

const NODE_TRANSPORT_NAMES = {
	tcp: 'TCP',
	xhttp: 'XHTTP',
	ws: 'WS',
	grpc: 'gRPC',
	httpupgrade: 'HTTPUpgrade',
	splithttp: 'SplitHTTP',
	h2: 'H2'
};

function formatNodeProtocolParts(n) {
	if (!n) return { base: '', detail: '' };
	const proto = String(n.protocol || 'vless').toLowerCase();
	const base = NODE_PROTO_NAMES[proto] || proto.toUpperCase();
	if (n.json_mode === 'custom')
		return { base, detail: _('Custom JSON') };

	const detailParts = [];
	const sec = String(n.security || '').toLowerCase();
	const tr = String(n.transport || '').toLowerCase();
	const flow = String(n.flow || '').toLowerCase();

	if (proto === 'vless') {
		if (sec === 'reality') detailParts.push('REALITY');
		else if (sec === 'tls') detailParts.push('TLS');
		if (tr && tr !== 'tcp' && tr !== 'raw')
			detailParts.push(NODE_TRANSPORT_NAMES[tr] || tr.toUpperCase());
		else if (flow.includes('vision'))
			detailParts.push('Vision');
		else if (tr === 'tcp' || tr === 'raw')
			detailParts.push('TCP');
	}
	else if (proto === 'hysteria2') {
		if (String(n.obfs_type || '').toLowerCase() === 'salamander')
			detailParts.push('Salamander');
	}
	else if (proto === 'trojan' || proto === 'vmess') {
		if (sec === 'tls' || (proto === 'trojan' && sec !== 'none'))
			detailParts.push('TLS');
		else if (sec === 'reality')
			detailParts.push('REALITY');
		if (tr && tr !== 'tcp' && tr !== 'raw')
			detailParts.push(NODE_TRANSPORT_NAMES[tr] || tr.toUpperCase());
	}
	else if (proto === 'shadowsocks') {
		if (n.method) detailParts.push(n.method);
		if (n.udp_over_tcp === '1' || n.udp_over_tcp === true) detailParts.push('UoT');
	}
	else if (proto === 'tuic') {
		if (n.congestion_control) detailParts.push(String(n.congestion_control).toUpperCase());
	}
	return { base, detail: detailParts.join(' ') };
}

function formatNodeSpec(n) {
	const p = formatNodeProtocolParts(n);
	return p.detail ? `${p.base} ${p.detail}` : p.base;
}

const TONES = new Set([ 'ok', 'warn', 'bad', 'neutral' ]);

const COUNTRY_NAMES = {
	AE: 'United Arab Emirates', AM: 'Armenia', AT: 'Austria', AU: 'Australia',
	BE: 'Belgium', BG: 'Bulgaria', BR: 'Brazil', BY: 'Belarus',
	CA: 'Canada', CH: 'Switzerland', CN: 'China', CY: 'Cyprus', CZ: 'Czechia',
	DE: 'Germany', DK: 'Denmark', EE: 'Estonia', ES: 'Spain', FI: 'Finland',
	FR: 'France', GB: 'United Kingdom', GE: 'Georgia', GR: 'Greece',
	HK: 'Hong Kong', HR: 'Croatia', HU: 'Hungary', IE: 'Ireland', IL: 'Israel',
	IN: 'India', IS: 'Iceland', IT: 'Italy', JP: 'Japan', KR: 'South Korea',
	KZ: 'Kazakhstan', LT: 'Lithuania', LU: 'Luxembourg', LV: 'Latvia',
	MD: 'Moldova', MX: 'Mexico', NL: 'Netherlands', NO: 'Norway', NZ: 'New Zealand',
	PL: 'Poland', PT: 'Portugal', RO: 'Romania', RS: 'Serbia', RU: 'Russia',
	SE: 'Sweden', SG: 'Singapore', SI: 'Slovenia', SK: 'Slovakia',
	TR: 'Turkey', TW: 'Taiwan', UA: 'Ukraine', US: 'United States', UZ: 'Uzbekistan'
};

const CSS_HASH = '__BF_CSS_HASH__';

function loadCss() {
	if (document.getElementById('breakfree-css'))
		return;
	const el = document.createElement('link');
	el.id = 'breakfree-css';
	el.rel = 'stylesheet';
	const base = L.resource('breakfree/breakfree.css');
	const v = (CSS_HASH && !CSS_HASH.startsWith('__')) ? CSS_HASH : '1';
	el.href = `${base}${base.includes('?') ? '&' : '?'}v=${v}`;
	document.head.appendChild(el);
}

function text(value) {
	return document.createTextNode(value == null ? '' : String(value));
}

function safeTone(tone) {
	return TONES.has(tone) ? tone : 'neutral';
}

function dot(label, tone) {
	return E('span', {
		'class': 'bf-dot',
		'data-tone': safeTone(tone)
	}, [ text(label) ]);
}

function pill(label, tone) {
	return E('span', {
		'class': 'bf-pill',
		'data-tone': safeTone(tone)
	}, [ text(label) ]);
}

// "N more" / "Show less" button under a list that is cut to its first lines.
// onToggle draws the list again: the keyboard focus moves to the new button at the same place.
function renderMoreButton(expanded, hidden, onToggle) {
	return E('button', {
		'type': 'button',
		'class': 'bf-cell-link bf-bal-more',
		'aria-expanded': expanded ? 'true' : 'false',
		'click': (ev) => {
			const root = ev.currentTarget.closest('.bf');
			const buttons = () => Array.from(root?.querySelectorAll('.bf-bal-more') || []);
			const idx = buttons().indexOf(ev.currentTarget);
			onToggle();
			// Without a scroll: a long list would jump to its end
			buttons()[idx]?.focus({ preventScroll: true });
		}
	}, [
		E('span', { 'class': 'bf-bal-arrow', 'aria-hidden': 'true' }, [ text(expanded ? '▾' : '▸') ]),
		text(expanded ? _('Show less') : _('%d more').format(hidden))
	]);
}

// Nodes of a balancer, one per line, with the results of its last test (res).
// opts: { label(member), res, strategy, expanded, onToggle }
function renderBalancerMembers(members, opts) {
	if (!members.length)
		return E('div', { 'class': 'bf-bal-members' }, [
			E('div', { 'class': 'bf-bal-member' }, [ dot(_('No matching nodes, traffic blocked'), 'bad') ])
		]);

	const { res, expanded } = opts;
	const results = {};
	for (const mr of (res?.members || []))
		results[mr.target || mr.id] = mr;
	// Load balance uses all healthy nodes, so none of them is the active one
	const active = (res?.healthy > 0 && (res.strategy || opts.strategy) !== 'load_balance')
		? (res.active_member?.target || null) : null;

	// The active node stays visible in the short list
	const short = members.filter((m, i) => i < 3 || m === active);
	const rows = (expanded ? members : short).map((m) => {
		const mr = results[m];
		let badge = null;
		if (mr?.ok) {
			const ms = mr.rtt_ms;
			const cls = (ms == null || ms < 150) ? 'bf-ms-ok' : (ms < 350 ? 'bf-ms-warn' : 'bf-ms-bad');
			badge = E('span', { 'class': 'bf-bal-member-ms ' + cls }, [ text(ms != null ? _('%d ms').format(ms) : _('Healthy')) ]);
		}
		else if (mr) {
			badge = E('span', { 'class': 'bf-bal-member-err bf-ms-bad' }, [ text(mr.error ? _(mr.error) : _('Failed')) ]);
		}
		return E('div', { 'class': 'bf-bal-member' + (m === active ? ' bf-bal-member-active' : '') }, [
			E('span', { 'class': 'bf-bal-member-name' }, [ text(opts.label(m)) ]),
			badge,
			m === active ? pill(_('Active node'), 'ok') : null
		].filter(Boolean));
	});
	if (members.length > short.length)
		rows.push(renderMoreButton(expanded, members.length - short.length, opts.onToggle));
	return E('div', { 'class': 'bf-bal-members' }, rows);
}

function svgIcon(kind) {
	const NS = 'http://www.w3.org/2000/svg';
	const svg = document.createElementNS(NS, 'svg');
	svg.setAttribute('viewBox', '0 0 16 16');
	svg.setAttribute('fill', 'none');
	svg.setAttribute('stroke', 'currentColor');
	svg.setAttribute('stroke-width', '1.6');
	svg.setAttribute('stroke-linecap', 'round');
	svg.setAttribute('stroke-linejoin', 'round');
	svg.setAttribute('aria-hidden', 'true');
	const paths = {
		pencil: [
			'M11.4 2.4a1.5 1.5 0 0 1 2.2 2.2L5.8 12.4 2.5 13.5l1.1-3.3 7.8-7.8Z'
		],
		trash: [
			'M2.5 4h11',
			'M6 4V2.5h4V4',
			'M4 4l.7 9.1a1 1 0 0 0 1 .9h4.6a1 1 0 0 0 1-.9L12 4',
			'M6.5 7v4.2',
			'M9.5 7v4.2'
		],
		star: [
			'M8 1.6l1.95 3.95 4.35.63-3.15 3.07.74 4.33L8 11.53 4.11 13.58l.74-4.33L1.7 6.18l4.35-.63L8 1.6Z'
		],
		'star-filled': [
			'M8 1.6l1.95 3.95 4.35.63-3.15 3.07.74 4.33L8 11.53 4.11 13.58l.74-4.33L1.7 6.18l4.35-.63L8 1.6Z'
		]
	};
	if (kind === 'star-filled')
		svg.setAttribute('fill', 'currentColor');
	for (const d of (paths[kind] || [])) {
		const p = document.createElementNS(NS, 'path');
		p.setAttribute('d', d);
		svg.appendChild(p);
	}
	return svg;
}

function help(msg, id) {
	const attrs = { 'class': 'bf-help' };
	if (id) attrs.id = id;
	return E('div', attrs, [ text(msg) ]);
}

function section(title, children, attrs) {
	const kids = [];
	if (title)
		kids.push(E('h3', { 'class': 'bf-sec-title' }, [ text(title) ]));
	if (Array.isArray(children))
		for (const c of children) if (c != null) kids.push(c);
	else if (children != null)
		kids.push(children);
	return E('section', Object.assign({ 'class': 'bf-section' }, attrs || {}), kids);
}

function card(title, children, attrs) {
	const kids = [];
	if (title)
		kids.push(E('h3', { 'class': 'bf-title' }, [ text(title) ]));
	if (Array.isArray(children))
		for (const c of children) if (c != null) kids.push(c);
	else if (children != null)
		kids.push(children);
	return E('section', Object.assign({ 'class': 'bf-card' }, attrs || {}), kids);
}

function kv(entries) {
	const nodes = [];
	for (const [ k, v ] of entries) {
		nodes.push(E('dt', {}, [ text(k) ]));
		nodes.push(E('dd', {}, Array.isArray(v) ? v : (v instanceof Node ? [ v ] : [ text(v) ])));
	}
	return E('dl', { 'class': 'bf-kv' }, nodes);
}

function table(columns, rows, emptyMsg) {
	const thead = E('thead', {}, [
		E('tr', {}, columns.map((c) => E('th', { 'scope': 'col' }, [ text(c) ])))
	]);
	const bodyRows = [];
	for (const r of rows) {
		bodyRows.push(E('tr', {}, r.map((cell, i) => {
			const content = Array.isArray(cell) ? cell : (cell instanceof Node ? [ cell ] : [ text(cell) ]);
			return E('td', { 'data-label': columns[i] || '' }, [
				E('div', { 'class': 'bf-cell' }, content)
			]);
		})));
	}
	if (!rows.length) {
		bodyRows.push(E('tr', {}, [
			E('td', { 'colspan': columns.length, 'class': 'bf-full' }, [
				E('span', { 'class': 'bf-meta' }, [ text(emptyMsg || _('No items.')) ])
			])
		]));
	}
	return E('table', { 'class': 'bf-table' }, [ thead, E('tbody', {}, bodyRows) ]);
}

function feedback(initial) {
	return E('div', {
		'class': 'bf-feedback',
		'role': 'status',
		'aria-live': 'polite'
	}, initial ? [ text(initial) ] : []);
}

function link(view, hash) {
	const base = L.url('admin', 'services', 'breakfree', view);
	return hash ? (base + '#' + hash) : base;
}

function killSwitchDocsUrl() {
	const lang = String(document.documentElement?.lang || L.env?.lang || '').toLowerCase();
	if (lang.startsWith('ru'))
		return 'https://github.com/mdlsoul/breakfree/blob/main/docs/ru/dns.md#%D0%BD%D0%B0%D1%81%D1%82%D1%80%D0%BE%D0%B9%D0%BA%D0%B0-%D0%BD%D0%B0-%D1%83%D1%81%D1%82%D1%80%D0%BE%D0%B9%D1%81%D1%82%D0%B2%D0%B0%D1%85-%D0%B8-%D0%B2-%D0%B1%D1%80%D0%B0%D1%83%D0%B7%D0%B5%D1%80%D0%B0%D1%85';
	return 'https://github.com/mdlsoul/breakfree/blob/main/docs/dns.md#setup-on-devices-and-in-browsers';
}

function uninstallDocsUrl() {
	const lang = String(document.documentElement?.lang || L.env?.lang || '').toLowerCase();
	if (lang.startsWith('ru'))
		return 'https://github.com/mdlsoul/breakfree/blob/main/docs/ru/update.md#%D1%83%D0%B4%D0%B0%D0%BB%D0%B5%D0%BD%D0%B8%D0%B5';
	return 'https://github.com/mdlsoul/breakfree/blob/main/docs/update.md#uninstalling';
}

function feedDocsUrl() {
	const lang = String(document.documentElement?.lang || L.env?.lang || '').toLowerCase();
	if (lang.startsWith('ru'))
		return 'https://github.com/mdlsoul/breakfree/blob/main/docs/ru/advanced-install.md#%D1%80%D1%83%D1%87%D0%BD%D0%BE%D0%B5-%D0%BF%D0%BE%D0%B4%D0%BA%D0%BB%D1%8E%D1%87%D0%B5%D0%BD%D0%B8%D0%B5-%D1%80%D0%B5%D0%BF%D0%BE%D0%B7%D0%B8%D1%82%D0%BE%D1%80%D0%B8%D1%8F';
	return 'https://github.com/mdlsoul/breakfree/blob/main/docs/advanced-install.md#manual-repository-setup';
}

function copyText(str) {
	if (!str) return Promise.resolve(false);
	if (navigator.clipboard && navigator.clipboard.writeText) {
		return navigator.clipboard.writeText(str).then(() => true).catch(() => fallbackCopy(str));
	}
	return Promise.resolve(fallbackCopy(str));
}

function fallbackCopy(str) {
	try {
		const ta = document.createElement('textarea');
		ta.value = str;
		ta.style.position = 'fixed';
		ta.style.opacity = '0';
		document.body.appendChild(ta);
		ta.select();
		const ok = document.execCommand('copy');
		ta.remove();
		return ok;
	}
	catch (e) {
		return false;
	}
}

function countryName(code) {
	if (!code) return null;
	const c = String(code).toUpperCase();
	try {
		const lang = String(document.documentElement?.lang || L.env?.lang || 'en').replace(/_/g, '-');
		if (typeof Intl !== 'undefined' && typeof Intl.DisplayNames === 'function') {
			const dn = new Intl.DisplayNames([ lang, 'en' ], { type: 'region' });
			const localized = dn.of(c);
			if (localized && localized !== c)
				return localized;
		}
	}
	catch (e) {}
	return COUNTRY_NAMES[c] || c;
}

function fmtShort(epoch, clock) {
	if (!epoch) return '-';
	const off = clock && typeof clock.offset === 'number' ? clock.offset : 0;
	const d = new Date((epoch + off) * 1000);
	const pad = (n) => String(n).padStart(2, '0');
	return d.getUTCFullYear() + '-' + pad(d.getUTCMonth() + 1) + '-' + pad(d.getUTCDate()) +
		' ' + pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes());
}

const DEVICE_INTENT_KEY = 'breakfree.deviceIntent.v1';
const DEVICE_INTENT_TTL_MS = 60000;

function writeDeviceIntent(intent, nowMs) {
	if (!intent || typeof intent !== 'object')
		return false;
	const kind = (intent.kind === 'add' || intent.kind === 'edit') ? intent.kind : null;
	if (!kind)
		return false;
	const record = {
		kind,
		mac: String(intent.mac || '').trim().toLowerCase(),
		hostname: String(intent.hostname || '').trim(),
		sid: intent.sid ? String(intent.sid).trim() : '',
		target: intent.target ? String(intent.target).trim().toLowerCase() : '',
		createdAt: Number.isFinite(nowMs) ? nowMs : Date.now()
	};
	try {
		window.sessionStorage.setItem(DEVICE_INTENT_KEY, JSON.stringify(record));
		return true;
	}
	catch (e) {
		return false;
	}
}

function consumeDeviceIntent(nowMs) {
	let raw = null;
	try {
		raw = window.sessionStorage.getItem(DEVICE_INTENT_KEY);
		window.sessionStorage.removeItem(DEVICE_INTENT_KEY);
	}
	catch (e) {
		return null;
	}
	if (!raw)
		return null;
	let rec = null;
	try { rec = JSON.parse(raw); } catch (e) { return null; }
	if (!rec || typeof rec !== 'object')
		return null;
	if (rec.kind !== 'add' && rec.kind !== 'edit')
		return null;
	const now = Number.isFinite(nowMs) ? nowMs : Date.now();
	const createdAt = Number(rec.createdAt);
	if (!Number.isFinite(createdAt) || createdAt > now + 5000 || (now - createdAt) > DEVICE_INTENT_TTL_MS)
		return null;
	return {
		kind: rec.kind,
		mac: String(rec.mac || '').trim().toLowerCase(),
		hostname: String(rec.hostname || '').trim(),
		sid: rec.sid ? String(rec.sid).trim() : '',
		target: rec.target ? String(rec.target).trim().toLowerCase() : '',
		createdAt
	};
}

function resolveDeviceIntent(intent, acls) {
	if (!intent || typeof intent !== 'object')
		return { action: 'none' };
	const list = Array.isArray(acls) ? acls : [];
	if (intent.kind === 'edit') {
		const sid = String(intent.sid || '').trim();
		const target = String(intent.target || '').trim().toLowerCase();
		if (!sid || !target)
			return { action: 'none' };
		const sec = list.find((a) => a && (a['.name'] || a.id) === sid);
		if (!sec || (sec['.type'] && sec['.type'] !== 'acl'))
			return { action: 'none' };
		const mt = sec.match_type || 'ip';
		const secTarget = String(sec.target || '').trim().toLowerCase();
		if ((mt !== 'mac' && mt !== 'ip') || secTarget.includes('/') || secTarget !== target)
			return { action: 'none' };
		return { action: 'edit', sid };
	}
	if (intent.kind === 'add') {
		const mac = String(intent.mac || '').trim().toLowerCase();
		if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac))
			return { action: 'none' };
		const existing = list.find((a) =>
			a && (!a['.type'] || a['.type'] === 'acl') &&
			a.match_type === 'mac' &&
			String(a.target || '').trim().toLowerCase() === mac
		);
		if (existing)
			return { action: 'edit', sid: existing['.name'] || existing.id };
		return {
			action: 'add',
			prefill: {
				match_type: 'mac',
				target: mac,
				name: String(intent.hostname || '').trim()
			}
		};
	}
	return { action: 'none' };
}

function formatActiveDeviceAge(ageSec) {
	const n = _parseNonNeg(ageSec);
	if (n === null)
		return '';
	const s = Math.floor(n);
	if (s < 15)
		return _('Just now');
	if (s < 60)
		return _('%d s ago').format(s);
	return _('%d min ago').format(Math.floor(s / 60));
}

function formatSnapshotTime(tsMs) {
	const d = (tsMs && typeof tsMs.getHours === 'function')
		? tsMs
		: new Date(Number.isFinite(tsMs) ? tsMs : Date.now());
	const pad = (n) => String(n).padStart(2, '0');
	return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
}

function activeDeviceIdentity(dev) {
	const mac = String(dev?.mac || '').trim().toLowerCase();
	const hostname = String(dev?.hostname || '').trim();
	const seen = new Set();
	const v4 = [];
	const v6 = [];
	const allAddrs = [];
	for (const raw of (Array.isArray(dev?.ipv4) ? dev.ipv4 : [])) {
		const a = String(raw || '').trim();
		const k = a.toLowerCase();
		if (a && !seen.has(k)) { seen.add(k); v4.push(a); allAddrs.push(a); }
	}
	for (const raw of (Array.isArray(dev?.ipv6) ? dev.ipv6 : [])) {
		const a = String(raw || '').trim();
		const k = a.toLowerCase();
		if (a && !seen.has(k)) { seen.add(k); v6.push(a); allAddrs.push(a); }
	}
	const r = (dev?.rule && typeof dev.rule === 'object') ? dev.rule : null;
	const exactRuleName = (r && (r.match_type === 'mac' || r.match_type === 'ip'))
		? String(r.name || '').trim()
		: '';

	let title = '';
	if (hostname) title = hostname;
	else if (exactRuleName) title = exactRuleName;
	else if (v4.length) title = v4[0];
	else if (v6.length) title = v6[0];
	else title = mac;

	const titleLower = title.toLowerCase();
	const titleIsMac = Boolean(mac && titleLower === mac);
	const displayAddrs = allAddrs.filter((a) => a.toLowerCase() !== titleLower);
	const showMacLine = Boolean(mac && !titleIsMac);
	return { title, titleIsMac, mac, displayAddrs, showMacLine };
}

function activeDeviceRulePresentation(dev, rulesKnown, canEdit, identity) {
	const editable = (typeof canEdit === 'boolean')
		? canEdit
		: ((typeof L !== 'undefined' && typeof L.hasViewPermission === 'function') ? (L.hasViewPermission() !== false) : true);
	const idObj = identity || activeDeviceIdentity(dev);
	const title = idObj.title || '';
	const viewAction = () => ({
		kind: 'view',
		label: _('View rules'),
		ariaLabel: title ? _('View rules: %s').format(title) : ''
	});

	if (!rulesKnown)
		return { badge: null, statusLabel: '', details: [], action: viewAction() };
	if (dev?.mixed)
		return {
			badge: { label: _('Rules vary by address'), tone: 'warn' },
			statusLabel: '',
			details: [],
			action: viewAction()
		};
	const rule = (dev?.rule && typeof dev.rule === 'object') ? dev.rule : null;
	if (!rule) {
		const hasKnownIp = (Array.isArray(dev?.ipv4) && dev.ipv4.some((a) => String(a || '').trim() !== ''))
			|| (Array.isArray(dev?.ipv6) && dev.ipv6.some((a) => String(a || '').trim() !== ''));
		return {
			badge: null,
			statusLabel: hasKnownIp ? _('Profile rules') : '',
			details: [],
			action: editable ? {
				kind: 'add',
				label: _('Add rule', 'active_devices'),
				ariaLabel: title ? _('Add rule for %s').format(title) : ''
			} : null
		};
	}

	const isBlocked = Boolean(rule.fail_closed || rule.action === 'block');
	const actLabel = isBlocked ? _('Blocked') : (rule.action === 'proxy' ? _('Proxy') : _('Direct'));
	const tone = isBlocked ? 'bad' : (rule.action === 'proxy' ? 'ok' : 'neutral');
	const rTarget = String(rule.target || '').trim();
	const details = [];

	if (rule.match_type === 'cidr') {
		if (rTarget)
			details.push(rTarget);
		if (rule.limited_ports && !isBlocked && rule.action === 'proxy')
			details.push(_('Selected ports'));
		return {
			badge: { label: actLabel, tone },
			statusLabel: '',
			details,
			action: viewAction()
		};
	}

	if (rule.limited_ports && !isBlocked && rule.action === 'proxy')
		details.push(_('Selected ports'));

	let action = null;
	if (editable) {
		if (rule.id) {
			action = {
				kind: 'edit',
				label: _('Edit'),
				ariaLabel: title ? _('Edit rule for %s').format(title) : '',
				sid: String(rule.id),
				target: rTarget.toLowerCase(),
				match_type: rule.match_type
			};
		}
		else {
			action = viewAction();
		}
	}
	return {
		badge: { label: actLabel, tone },
		statusLabel: '',
		details,
		action
	};
}

function renderActiveDeviceRow(dev, opts) {
	opts = opts || {};
	const identity = activeDeviceIdentity(dev);
	const pres = activeDeviceRulePresentation(dev, opts.rulesKnown !== false, opts.canEdit, identity);
	const expanded = Boolean(opts.expanded);
	const shownAddrs = expanded ? identity.displayAddrs : identity.displayAddrs.slice(0, 2);

	const mainKids = [
		E('div', { 'class': identity.titleIsMac ? 'bf-item-title bf-mono' : 'bf-item-title' }, [ text(identity.title) ])
	];
	for (const addr of shownAddrs)
		mainKids.push(E('div', { 'class': 'bf-item-sub bf-mono' }, [ text(addr) ]));
	if (identity.displayAddrs.length > 2)
		mainKids.push(renderMoreButton(expanded, identity.displayAddrs.length - 2, opts.onToggleAddrs || (() => {})));
	if (identity.showMacLine)
		mainKids.push(E('div', { 'class': 'bf-item-sub bf-mono' }, [ text(identity.mac) ]));

	const midKids = [];
	if (pres.badge)
		midKids.push(E('div', {}, [ pill(pres.badge.label, pres.badge.tone) ]));
	else if (pres.statusLabel)
		midKids.push(E('div', {}, [ text(pres.statusLabel) ]));
	const subParts = (pres.details || []).slice();
	const ageText = formatActiveDeviceAge(dev?.age_s);
	if (ageText)
		subParts.push(ageText);
	if (subParts.length)
		midKids.push(E('div', { 'class': 'bf-item-sub' }, [ text(subParts.join(' · ')) ]));

	const actKids = [];
	if (pres.action) {
		if (pres.action.kind === 'view') {
			const attrs = {
				'class': 'btn bf-btn-sm',
				'href': link('rules', 'devices')
			};
			if (pres.action.ariaLabel) attrs['aria-label'] = pres.action.ariaLabel;
			actKids.push(E('a', attrs, [ text(pres.action.label) ]));
		}
		else {
			const attrs = {
				'type': 'button',
				'class': 'btn bf-btn-sm',
				'click': () => {
					if (typeof opts.onAction === 'function')
						opts.onAction(pres.action, dev);
				}
			};
			if (pres.action.ariaLabel) attrs['aria-label'] = pres.action.ariaLabel;
			actKids.push(E('button', attrs, [ text(pres.action.label) ]));
		}
	}

	return E('div', { 'class': 'bf-item-wrap' }, [
		E('div', { 'class': 'bf-item bf-item-no-check' }, [
			E('div', { 'class': 'bf-item-main' }, [
				E('div', {}, mainKids)
			]),
			E('div', { 'class': 'bf-item-mid' }, midKids),
			E('div', { 'class': 'bf-item-actions' }, actKids)
		])
	]);
}

function fmtRelative(tsMs) {
	if (!tsMs) return '';
	const diff = Math.max(0, Math.round((Date.now() - tsMs) / 1000));
	if (diff < 15) return _('Checked just now');
	if (diff < 60) return _('Checked %d s ago').format(diff);
	return _('Checked %d min ago').format(Math.round(diff / 60));
}

function _parseNonNeg(raw) {
	if (raw == null || (typeof raw === 'string' && raw.trim() === '')) return null;
	const n = Number(raw);
	return (Number.isFinite(n) && n >= 0) ? n : null;
}

function _scaleUnit(val, base, units, decFn) {
	let v = val;
	let idx = 0;
	while (v >= base && idx < units.length - 1) {
		v /= base;
		idx++;
	}
	let dec = decFn(v, idx);
	const rounded = Number(v.toFixed(dec));
	if (rounded >= base && idx < units.length - 1) {
		v /= base;
		idx++;
		dec = decFn(v, idx);
	}
	else {
		dec = decFn(rounded, idx);
	}
	return { val: v, idx, dec, unit: units[idx] };
}

function fmtBytes(b) {
	const n = _parseNonNeg(b);
	if (n === null || n === 0) return '0 B';
	const s = _scaleUnit(n, 1024, [ 'B', 'KB', 'MB', 'GB', 'TB', 'PB' ], (v, i) => {
		if (i === 0) return 0;
		return v >= 1000 ? 0 : (i >= 3 ? 2 : 1);
	});
	return s.val.toFixed(s.dec) + ' ' + s.unit;
}

function fmtRate(bytesPerSec) {
	const n = _parseNonNeg(bytesPerSec);
	if (n === null) return '-';
	const s = _scaleUnit(n, 1024, [ 'B/s', 'KB/s', 'MB/s', 'GB/s', 'TB/s' ], (v, i) => {
		if (i === 0) return 0;
		if (i === 1) return v < 10 ? 1 : 0;
		if (i === 2) return v < 100 ? 1 : 0;
		return v < 10 ? 2 : (v < 100 ? 1 : 0);
	});
	return s.val.toFixed(s.dec) + ' ' + s.unit;
}

function fmtExactCount(n) {
	const v = _parseNonNeg(n);
	if (v === null) return '-';
	return String(Math.round(v)).replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
}

function fmtCount(n) {
	const v = _parseNonNeg(n);
	if (v === null) return '-';
	const s = _scaleUnit(Math.round(v), 1000, [ '', 'K', 'M', 'B', 'T' ], (val, i) => (i === 0 || val >= 100) ? 0 : 1);
	const numStr = s.dec > 0 ? s.val.toFixed(s.dec).replace(/\.0$/, '') : String(Math.round(s.val));
	return numStr + s.unit;
}

function countTitle(n) {
	const v = _parseNonNeg(n);
	return (v !== null && Math.round(v) >= 1000) ? fmtExactCount(v) : '';
}

function fmtUptime(sec) {
	const n = _parseNonNeg(sec);
	if (n === null) return '-';
	if (n < 60) return _('<1m');
	const mins = Math.floor(n / 60);
	const hrs = Math.floor(mins / 60);
	const days = Math.floor(hrs / 24);
	const years = Math.floor(days / 365);
	if (years > 0) {
		const remD = days % 365;
		return remD > 0 ? _('%dy %dd').format(years, remD) : _('%dy').format(years);
	}
	if (days > 0) {
		const remH = hrs % 24;
		return remH > 0 ? _('%dd %dh').format(days, remH) : _('%dd').format(days);
	}
	if (hrs > 0) {
		const remM = mins % 60;
		return remM > 0 ? _('%dh %dm').format(hrs, remM) : _('%dh').format(hrs);
	}
	return _('%dm').format(mins);
}

function formatSubUserinfo(userinfo, nowSec) {
	if (!userinfo || typeof userinfo !== 'object')
		return null;
	const up = Number(userinfo.upload || 0);
	const down = Number(userinfo.download || 0);
	const used = (Number.isFinite(up) && up > 0 ? up : 0) + (Number.isFinite(down) && down > 0 ? down : 0);
	const total = Number(userinfo.total || 0);
	const expire = Number(userinfo.expire || 0);
	const now = Number.isFinite(nowSec) ? nowSec : Math.floor(Date.now() / 1000);

	let quotaText = null;
	let pct = null;
	let tone = 'ok';
	if (Number.isFinite(total) && total > 0) {
		pct = Math.min(100, Math.max(0, Math.round((used / total) * 100)));
		quotaText = _('%s of %s').format(fmtBytes(used), fmtBytes(total));
		if (pct >= 95) tone = 'bad';
		else if (pct >= 80) tone = 'warn';
	}
	else if (userinfo.upload != null || userinfo.download != null || userinfo.total != null) {
		quotaText = _('%s used, unlimited').format(fmtBytes(used));
	}

	let expiryText = null;
	let expiryTone = 'muted';
	if (Number.isFinite(expire) && expire > 0) {
		const diffSec = expire - now;
		if (diffSec <= 0) {
			const agoDays = Math.max(1, Math.floor((-diffSec) / 86400));
			expiryText = (agoDays === 1) ? _('Expired 1 day ago') : _('Expired %d days ago').format(agoDays);
			expiryTone = 'bad';
		}
		else {
			const leftDays = Math.ceil(diffSec / 86400);
			expiryText = (leftDays === 1) ? _('Expires in 1 day') : _('Expires in %d days').format(leftDays);
			if (diffSec < 7 * 86400) expiryTone = 'warn';
		}
	}

	if (!quotaText && !expiryText) return null;
	return { quotaText, pct, tone, expiryText, expiryTone };
}

function formatSubLivenessMethod(method) {
	if (method === 'urltest') return 'URLTest';
	if (method === 'tcp') return _('TCP ping');
	if (method === 'icmp') return _('ICMP ping');
	return _('Off');
}

function buildSubFilterPayload(draft) {
	const d = draft || {};
	return {
		name_match: d.name_match || 'text',
		include: Array.isArray(d.include) ? d.include : [],
		exclude: Array.isArray(d.exclude) ? d.exclude : [],
		filter_proto: Array.isArray(d.filter_proto) ? d.filter_proto : [],
		filter_transport: Array.isArray(d.filter_transport) ? d.filter_transport : [],
		filter_security: Array.isArray(d.filter_security) ? d.filter_security : [],
		filter_info_nodes: d.filter_info_nodes === '0' ? '0' : '1',
		liveness_method: d.liveness_method || 'off'
	};
}

function formatSubLivenessSummary(meta, configuredMethod) {
	const method = (configuredMethod && configuredMethod !== 'off') ? String(configuredMethod) : 'off';
	if (method === 'off') return null;
	const mLabel = formatSubLivenessMethod(method);
	const lv = (meta && typeof meta.liveness === 'object' && meta.liveness) ? meta.liveness : null;
	const fpMismatch = Boolean(meta?.liveness_fp_mismatch);
	if (!lv || lv.method !== method || fpMismatch) {
		return {
			text: _('%s · Not checked yet').format(mLabel),
			pending: true,
			tone: 'neutral',
			method
		};
	}
	const tested = Number(lv.tested || 0);
	const passed = Number(lv.passed || 0);
	const unsupported = Number(lv.unsupported_core || 0);
	const skipped = Number(lv.skipped || 0);
	const dnsPolicy = Number(lv.dns_policy || 0);
	const retained = Number((meta && meta.liveness_protected != null) ? meta.liveness_protected : (lv.retained_references || 0));
	const parts = [ mLabel ];
	if (tested > 0)
		parts.push(_('%d of %d passed').format(passed, tested));
	else if (skipped > 0)
		parts.push(_('0 testable'));
	else if (Number(lv.candidates || 0) === 0)
		parts.push(_('0 matching nodes'));
	if (unsupported > 0)
		parts.push(_('%d unsupported').format(unsupported));
	if (skipped > 0)
		parts.push(_('%d skipped (UDP-only)').format(skipped));
	if (dnsPolicy > 0)
		parts.push(_('%d blocked by DNS').format(dnsPolicy));
	if (retained > 0)
		parts.push(_('%d kept (in use)').format(retained));
	return {
		text: parts.join(' · '),
		pending: false,
		tone: (retained > 0 || dnsPolicy > 0) ? 'warn' : 'ok',
		method
	};
}

function formatSubJobProgress(st, fallbackLabel) {
	if (!st || typeof st !== 'object') return fallbackLabel || _('Working...');
	const phase = st.phase || '';
	const done = Number(st.done || 0);
	const total = Number(st.total || 0);
	const mLabel = formatSubLivenessMethod(st.method || 'urltest');
	if (phase === 'fetch') return _('Downloading subscription...');
	if (phase === 'parse') return _('Parsing subscription...');
	if (phase === 'resolve')
		return total > 0 ? _('Resolving hosts (%d of %d)...').format(done, total) : _('Resolving hosts...');
	if (phase === 'probe')
		return total > 0
			? _('Checking availability (%d of %d, %s)...').format(done, total, mLabel)
			: _('Checking availability (%s)...').format(mLabel);
	if (phase === 'retry')
		return total > 0 ? _('Retrying failed nodes (%d of %d)...').format(done, total) : _('Retrying failed nodes...');
	if (phase === 'save') return _('Saving subscription...');
	if (phase === 'apply') return _('Applying changes...');
	return fallbackLabel || _('Working...');
}

// Shared helper used by both Overview and Nodes to compute active "In use" nodes
function computeUsedNodes(uciObj, activeProfId) {
	const usage = {};
	const profId = activeProfId || uciObj.get('breakfree', 'main', 'active_profile') || '';
	const prof = profId ? uciObj.get('breakfree', profId) : null;
	const defNode = prof?.default_node || '';

	const ensure = (did) => {
		usage[did] = usage[did] || { isDefault: false, rules: 0, ruleNames: [], acls: 0, servers: 0, viaBalancer: 0 };
		return usage[did];
	};

	const markDest = (did, field) => {
		if (!did) return;
		const u = ensure(did);
		if (field === 'isDefault') u.isDefault = true;
		else u[field]++;
		if (String(did).startsWith('bal:')) {
			const bid = String(did).slice(4);
			const sb = _cachedStatusBalancers.find((x) => x.id === bid);
			let mems;
			if (sb && Array.isArray(sb.members)) {
				mems = sb.members;
			}
			else {
				const b = uciObj.get('breakfree', bid);
				mems = Array.isArray(b?.member) ? b.member : (b?.member ? [ b.member ] : []);
			}
			for (const m of mems)
				if (m) ensure(m).viaBalancer++;
		}
	};

	if (defNode) markDest(defNode, 'isDefault');

	// In the order the router checks them, see load_config() in status.uc
	const rules = [ ...uciObj.sections('breakfree', 'rule') ].sort((a, b) => Number(a.order ?? 100) - Number(b.order ?? 100));
	for (const r of rules) {
		if (r.enabled !== '1') continue;
		if (r.profile && r.profile !== profId) continue;
		if (r.action === 'proxy') {
			const nid = r.node || defNode;
			if (nid) {
				markDest(nid, 'rules');
				usage[nid].ruleNames.push(r.name || r['.name']);
			}
		}
	}
	for (const a of (uciObj.sections('breakfree', 'acl') || [])) {
		if (a.enabled === '0' || a.action !== 'proxy') continue;
		const nid = a.node || defNode;
		if (nid) markDest(nid, 'acls');
	}
	for (const s of (uciObj.sections('breakfree', 'server') || [])) {
		if (s.enabled === '0' || s.outbound_mode !== 'node' || !s.outbound_node) continue;
		markDest(s.outbound_node, 'servers');
	}
	return usage;
}

const HIDDEN_OVERVIEW_WARN_CODES = new Set([
	'missing_bridge_core', 'geoip_capture_limit', 'geoip_dat_missing', 'geosite_skipped',
	// A node limit is the user's own setting; the balancer card already shows it.
	'balancer_truncated'
]);

function warningText(w) {
	if (w?.code === 'xray_iface_unsafe')
		return _('Traffic for %s is blocked: this xray-core version can send it directly when the tunnel is down. Update xray-core to 26.10.21 or newer.').format(w.params?.iface || '');
	if (w?.code === 'detour_missing')
		return _('Node "%s" is blocked: the node it goes through is off or was deleted.').format(w.params?.node || '');
	if (w?.code === 'balancer_test_url_shared')
		return _('xray-core checks all balancers with one URL. The health check URL of balancer "%s" is used for all of them.').format(w.params?.balancer || '');
	if (w?.code === 'syslog_no_module')
		return _('Logs are not sent to the remote syslog server: install the ucode-mod-socket package (OpenWrt 24.10 or newer).');
	if (w?.code === 'zapret_list_empty')
		return _('IP list "%s" in the nfqws2 arguments has no addresses or is off and matches nothing.').format(w.params?.list || '');
	return w?.message || String(w);
}

function filterOverviewWarnings(warns) {
	return (Array.isArray(warns) ? warns : []).filter((w) => !w || !HIDDEN_OVERVIEW_WARN_CODES.has(w.code));
}

function computeHealth(data) {
	const live = data && data.live;
	const st = data && data.status;
	if (!live)
		return { tone: 'warn', title: _('Status unavailable'), sub: _('Could not read router state.'), showSub: true };

	const ks = live.killswitch || {};
	const proxy = live.proxy || {};
	const errs = [ ...((st && Array.isArray(st.errors)) ? st.errors : []) ];
	if (live.zapret?.enabled && live.zapret?.error)
		errs.push(live.zapret.error);
	const warns = filterOverviewWarnings(st && st.warnings);

	if (proxy.dns_hijack_orphaned) {
		return {
			tone: 'bad',
			title: _('DNS redirect orphaned'),
			sub: _('Proxy is stopped while LAN DNS redirect is still active. Reload breakfree to restore DNS.'),
			showSub: true
		};
	}

	if (proxy.bridge?.required && proxy.bridge?.missing_binary) {
		return {
			tone: 'bad',
			title: _('Missing proxy engine'),
			sub: _('Install %s to use nodes requiring an engine bridge.').format(coreDisplayName(proxy.bridge.core)),
			showSub: true
		};
	}

	if (st?.result === 'failed' && errs.length > 0) {
		return {
			tone: 'bad',
			title: _('Configuration error'),
			sub: _('%d configuration error(s) need attention.').format(errs.length),
			showSub: true
		};
	}

	if (ks.enabled && !ks.active && !ks.limited) {
		return {
			tone: 'bad',
			title: _('Protection inactive'),
			sub: _('IP leak protection firewall rules are not active.'),
			showSub: true
		};
	}

	if (!proxy.up) {
		if (ks.enabled && ks.active) {
			const scope = ks.mode === 'strict'
				? _('Proxy is stopped. Strict IP leak protection is blocking forwarded LAN traffic.')
				: _('Proxy is stopped. IP leak protection is blocking direct access for protected services.');
			return { tone: 'warn', title: _('Proxy stopped'), sub: scope, showSub: true };
		}
		if (ks.enabled && ks.limited) {
			return {
				tone: 'warn',
				title: _('Proxy stopped'),
				sub: _('Selected domains cannot be blocked while the proxy is stopped without dnscrypt-proxy2.'),
				showSub: true
			};
		}
		return {
			tone: 'neutral',
			title: _('Proxy stopped'),
			sub: _('Proxy and IP leak protection are off. Traffic uses your direct internet connection.'),
			showSub: true
		};
	}

	if (errs.length > 0) {
		return {
			tone: 'bad',
			title: _('Configuration error'),
			sub: _('%d configuration error(s) need attention.').format(errs.length),
			showSub: true
		};
	}

	if (!ks.enabled) {
		return {
			tone: 'warn',
			title: _('IP leak protection off'),
			sub: _('Proxy is running without IP leak protection.'),
			showSub: true
		};
	}

	if (ks.limited) {
		return {
			tone: 'warn',
			title: _('Protection limited'),
			sub: _('Selected domains cannot be blocked while the proxy is stopped.'),
			showSub: false
		};
	}

	if (warns.length > 0) {
		return {
			tone: 'warn',
			title: _('Warnings reported'),
			sub: _('%d warning(s) reported.').format(warns.length),
			showSub: true
		};
	}

	return {
		tone: 'ok',
		title: _('Healthy'),
		sub: '',
		showSub: false
	};
}

function countryFlag(code) {
	if (!code) return '';
	const c = String(code).trim().toUpperCase();
	if (!/^[A-Z]{2}$/.test(c)) return '';
	return String.fromCodePoint(0x1F1E6 + c.charCodeAt(0) - 65, 0x1F1E6 + c.charCodeAt(1) - 65);
}

function fmtCountryWithFlag(code, city) {
	if (!code) return '';
	const flag = countryFlag(code);
	const name = [ countryName(code), city ].filter(Boolean).join(', ');
	return flag ? `${flag} ${name}` : name;
}

function renderRegionStack(res, opts) {
	opts = opts || {};
	if (!res || !res.ok) {
		const errTxt = res?.error || _('Connection check failed.');
		if (opts.onRetry) {
			return E('button', {
				'type': 'button',
				'class': 'bf-cell-link bf-ms-bad',
				'title': `${errTxt} (${_('Click to re-check')})`,
				'click': opts.onRetry
			}, [ text(_('Error')) ]);
		}
		return dot(errTxt, 'bad');
	}
	const regs = res.regions || {};
	const mm = regs.maxmind || {};
	const ipi = regs.ipinfo || {};
	const cf = regs.cloudflare || {};
	const gg = regs.google || {};
	const v6Checked = Boolean(res.ipv6_checked);
	const v6 = (res.ipv6 && res.ipv6.ok) ? res.ipv6 : null;
	const regs6 = v6?.regions || {};
	const mm6 = regs6.maxmind || {};
	const ipi6 = regs6.ipinfo || {};
	const cf6 = regs6.cloudflare || {};
	const gg6 = regs6.google || {};
	const items = [];
	const fmtShort = (cc) => {
		const flag = countryFlag(cc);
		const code = String(cc).toUpperCase();
		return flag ? `${flag} ${code}` : code;
	};
	const pushItem = (label, cc4, extra4, cc6, extra6) => {
		if (!cc4 && !cc6) return;
		const c4 = cc4 ? String(cc4).toUpperCase() : '';
		const c6 = cc6 ? String(cc6).toUpperCase() : '';
		let title;
		if (v6Checked) {
			const t4 = c4 ? fmtCountryWithFlag(c4, extra4) : _('Unavailable');
			const t6 = c6 ? fmtCountryWithFlag(c6, extra6) : _('Unavailable');
			title = `${label}: IPv4 ${t4} / IPv6 ${t6}`;
		}
		else if (c4) {
			title = `${label}: ${fmtCountryWithFlag(c4, extra4)}`;
		}
		else {
			title = `${label}: IPv6 ${fmtCountryWithFlag(c6, extra6)}`;
		}
		items.push({
			label,
			v4: c4 ? fmtShort(c4) : '',
			v6: c6 ? fmtShort(c6) : '',
			title
		});
	};
	pushItem('MaxMind', mm.country_code, mm.city, mm6.country_code, mm6.city);
	pushItem((ipi.source === 'ipapi.co' || ipi6.source === 'ipapi.co') ? 'ipapi.co' : 'IPinfo', ipi.country_code, ipi.city, ipi6.country_code, ipi6.city);
	pushItem('CF', cf.country_code, cf.colo ? `(${cf.colo})` : null, cf6.country_code, cf6.colo ? `(${cf6.colo})` : null);
	pushItem('Google', gg.country_code, null, gg6.country_code, null);

	if (!items.length) {
		if (opts.onRetry) {
			return E('button', {
				'type': 'button',
				'class': 'bf-cell-link',
				'title': _('Click to re-check'),
				'click': opts.onRetry
			}, [ text(_('Reachable')) ]);
		}
		return dot(_('Reachable'), 'ok');
	}
	const tipLines = items.map((it) => it.title);
	if (v6?.ip) tipLines.unshift(`IPv6: ${v6.ip}`);
	else if (v6Checked) tipLines.unshift(`IPv6: ${_('Unavailable')}`);
	if (res.ip) tipLines.unshift(v6Checked ? `IPv4: ${res.ip}` : `IP: ${res.ip}`);
	if (opts.onRetry) tipLines.push(_('Click to re-check'));
	const stackCls = v6Checked ? 'bf-region-stack bf-region-dual' : 'bf-region-stack';
	const children = items.map((it) => {
		if (v6Checked) {
			return E('span', { 'class': 'bf-region-row' }, [
				E('span', { 'class': 'bf-region-prov' }, [ text(it.label) ]),
				E('span', { 'class': it.v4 ? 'bf-region-val' : 'bf-region-val bf-region-miss' }, [ text(it.v4 || '—') ]),
				E('span', { 'class': 'bf-region-sep', 'aria-hidden': 'true' }, [ text('/') ]),
				E('span', { 'class': it.v6 ? 'bf-region-val' : 'bf-region-val bf-region-miss' }, [ text(it.v6 || '—') ])
			]);
		}
		return E('span', { 'class': 'bf-region-row' }, [
			E('span', { 'class': 'bf-region-prov' }, [ text(it.label) ]),
			E('span', { 'class': 'bf-region-val' }, [ text(it.v4 || it.v6) ])
		]);
	});
	if (opts.onRetry) {
		return E('button', {
			'type': 'button',
			'class': stackCls,
			'title': tipLines.join('\n'),
			'click': opts.onRetry
		}, children);
	}
	return E('div', { 'class': stackCls, 'title': tipLines.join('\n') }, children);
}

function renderRegionPanel(res, opts) {
	opts = opts || {};
	const box = E('div', { 'class': 'bf-region-panel' });

	if (!res) {
		box.appendChild(E('div', { 'class': 'bf-meta' }, [
			text(_('Checking tunnel and egress regions via Cloudflare, MaxMind, IPinfo and Google / YouTube...'))
		]));
		return box;
	}

	if (!res.ok) {
		box.appendChild(E('div', { 'class': 'bf-notice', 'data-tone': 'bad' }, [
			text(res.error || _('Connection check failed.'))
		]));
		if (res.endpoint_ok && res.endpoint_rtt_ms != null) {
			box.appendChild(E('div', { 'class': 'bf-meta', 'style': 'margin-top:6px;' }, [
				text(_('Server address is reachable (%d ms), so check node credentials, TLS/REALITY keys, or transport settings.').format(res.endpoint_rtt_ms))
			]));
		}
	}
	else {
		const mm = res.regions?.maxmind || {};
		const ipi = res.regions?.ipinfo || {};
		const cf = res.regions?.cloudflare || {};
		const gg = res.regions?.google || {};
		const v6 = (res.ipv6 && res.ipv6.ok) ? res.ipv6 : null;

		const renderIpCell = (ip, org, asn, mObj, iObj) => {
			if (!ip) return E('span', { 'class': 'bf-meta' }, [ text(_('Unavailable')) ]);
			const orgInfo = [ org || mObj?.org || iObj?.org, asn || mObj?.asn ].filter(Boolean).join(', ');
			return E('div', {}, [
				E('div', { 'class': 'bf-mono bf-region-ip' }, [ text(ip) ]),
				orgInfo ? E('div', { 'class': 'bf-meta', 'style': 'margin-top:2px;' }, [ text(orgInfo) ]) : null
			].filter(Boolean));
		};

		const renderCountryCell = (obj, showCity, showColo) => {
			if (!obj || !obj.country_code)
				return E('span', { 'class': 'bf-meta' }, [ text(_('Unavailable')) ]);
			if (showColo) {
				return E('span', {}, [
					text(fmtCountryWithFlag(obj.country_code)),
					obj.colo ? E('span', { 'class': 'bf-meta' }, [ text(` (${obj.colo})`) ]) : null
				].filter(Boolean));
			}
			return text(fmtCountryWithFlag(obj.country_code, showCity ? obj.city : null));
		};

		if (v6) {
			const mm6 = v6.regions?.maxmind || {};
			const ipi6 = v6.regions?.ipinfo || {};
			const cf6 = v6.regions?.cloudflare || {};
			const gg6 = v6.regions?.google || {};
			const mmSrc = mm.source || mm6.source;
			const mmLabel = mmSrc ? `MaxMind (${mmSrc})` : 'MaxMind';
			const ipiLabel = (ipi.source === 'ipapi.co' || ipi6.source === 'ipapi.co') ? 'ipapi.co' : 'IPinfo';

			const gridRows = [];
			if (res.ip || v6.ip) {
				gridRows.push([
					_('Exit IP'),
					renderIpCell(res.ip, res.org, res.asn, mm, ipi),
					renderIpCell(v6.ip, v6.org, v6.asn, mm6, ipi6)
				]);
			}
			gridRows.push([ mmLabel, renderCountryCell(mm, true, false), renderCountryCell(mm6, true, false) ]);
			if (ipi.country_code || ipi.source || ipi6.country_code || ipi6.source)
				gridRows.push([ ipiLabel, renderCountryCell(ipi, true, false), renderCountryCell(ipi6, true, false) ]);
			gridRows.push([ 'Cloudflare', renderCountryCell(cf, false, true), renderCountryCell(cf6, false, true) ]);
			gridRows.push([ 'Google / YouTube', renderCountryCell(gg, false, false), renderCountryCell(gg6, false, false) ]);
			if (res.rtt_ms != null || v6.rtt_ms != null) {
				gridRows.push([
					_('Latency'),
					res.rtt_ms != null ? text(_('%d ms').format(res.rtt_ms)) : E('span', { 'class': 'bf-meta' }, [ text(_('Unavailable')) ]),
					v6.rtt_ms != null ? text(_('%d ms').format(v6.rtt_ms)) : E('span', { 'class': 'bf-meta' }, [ text(_('Unavailable')) ])
				]);
			}

			box.appendChild(E('table', { 'class': 'bf-region-grid' }, [
				E('thead', {}, [
					E('tr', {}, [
						E('th', {}, []),
						E('th', {}, [ text('IPv4') ]),
						E('th', {}, [ text('IPv6') ])
					])
				]),
				E('tbody', {}, gridRows.map(([ label, c4, c6 ]) => E('tr', {}, [
					E('th', { 'scope': 'row' }, [ text(label) ]),
					E('td', { 'data-stack': 'IPv4' }, [ c4 ]),
					E('td', { 'data-stack': 'IPv6' }, [ c6 ])
				])))
			]));
		}
		else {
			const rows = [];

			if (res.ip)
				rows.push([ _('Exit IP'), renderIpCell(res.ip, res.org, res.asn, mm, ipi) ]);

			const mmLabel = mm.source ? `MaxMind (${mm.source})` : 'MaxMind';
			rows.push([ mmLabel, renderCountryCell(mm, true, false) ]);

			if (ipi.country_code || ipi.source) {
				const ipiLabel = ipi.source === 'ipapi.co' ? 'ipapi.co' : 'IPinfo';
				rows.push([ ipiLabel, renderCountryCell(ipi, true, false) ]);
			}

			rows.push([ 'Cloudflare', renderCountryCell(cf, false, true) ]);
			rows.push([ 'Google / YouTube', renderCountryCell(gg, false, false) ]);

			if (res.rtt_ms != null)
				rows.push([ _('Latency'), text(_('%d ms').format(res.rtt_ms)) ]);

			if (res.ipv6_checked)
				rows.push([ 'IPv6', E('span', { 'class': 'bf-meta' }, [ text(_('Unavailable')) ]) ]);

			box.appendChild(kv(rows));
		}
	}

	const footer = E('div', { 'class': 'bf-row bf-between bf-region-foot' }, [
		E('div', { 'class': 'bf-meta' }, [
			opts.checkedAt ? E('div', {}, [ text(fmtRelative(opts.checkedAt) + '.') ]) : null,
			E('div', {}, [ text(_('Contacts Cloudflare, ip.sb, ipinfo.io and YouTube through this path only.')) ])
		].filter(Boolean)),
		E('span', { 'class': 'bf-row' }, [
			opts.onRetry ? E('button', {
				'type': 'button',
				'class': 'btn bf-btn-sm',
				'click': opts.onRetry
			}, [ text(_('Check again')) ]) : null,
			opts.onClose ? E('button', {
				'type': 'button',
				'class': 'btn bf-btn-sm',
				'click': opts.onClose
			}, [ text(_('Hide')) ]) : null
		].filter(Boolean))
	]);
	box.appendChild(footer);
	return box;
}

function renderGeoviewLookup(opts) {
	opts = opts || {};
	const modeSel = E('select', { 'class': 'bf-geo-mode', 'aria-label': _('Lookup mode') }, [
		E('option', { 'value': 'lookup' }, [ text(_('Find matching lists (domain or IP)')) ]),
		E('option', { 'value': 'list' }, [ text(_('Preview list contents (geosite: or geoip:)')) ])
	]);
	const inp = E('input', {
		'type': 'text',
		'value': opts.initialQuery || '',
		'placeholder': _('example.org or 1.1.1.1')
	});
	const outBox = E('div');
	const btn = E('button', { 'type': 'button', 'class': 'btn' }, [ text(_('Look up')) ]);

	modeSel.addEventListener('change', () => {
		inp.placeholder = modeSel.value === 'list' ? 'geosite:category-dev' : _('example.org or 1.1.1.1');
	});

	const run = () => {
		let q = inp.value.trim();
		if (!q) return;
		if (modeSel.value === 'list' && !/^(geosite|geoip):/i.test(q))
			q = 'geosite:' + q;
		btn.disabled = true;
		dom.content(outBox, [ E('div', { 'class': 'bf-meta', 'style': 'margin-top:8px;' }, [ text(_('Querying geodata...')) ]) ]);
		callGeoviewLookup(q).then((res) => {
			if (!res || !res.ok) {
				dom.content(outBox, [
					E('div', { 'class': 'bf-notice', 'data-tone': 'warn', 'style': 'margin-top:8px;' }, [
						text(res?.error || _('Lookup failed.'))
					])
				]);
				return;
			}
			if (res.mode === 'list') {
				const items = res.entries || [];
				dom.content(outBox, [
					E('div', { 'class': 'bf-meta', 'style': 'margin:8px 0 4px;' }, [
						text(_('%s:%s — %d entries%s').format(res.kind, res.tag, res.total || 0, res.truncated ? ' ' + _('(showing first 200)') : ''))
					]),
					E('div', { 'class': 'bf-log', 'style': 'min-height:100px;max-height:240px;' }, [
						text(items.length ? items.join('\n') : _('List is empty.'))
					])
				]);
			}
			else {
				const matches = res.matches || [];
				dom.content(outBox, [
					E('div', { 'style': 'margin-top:8px;' }, matches.length
						? [
							E('div', { 'class': 'bf-meta', 'style': 'margin-bottom:6px;' }, [
								text(_('%s matched %d list(s):').format(res.query, matches.length))
							]),
							E('div', { 'class': 'bf-row' }, matches.map((tag) => E('span', { 'class': 'bf-pill bf-mono', 'data-tone': 'neutral' }, [ text(tag) ])))
						]
						: [ E('div', { 'class': 'bf-meta' }, [ text(_('No matching lists found for %s.').format(res.query)) ]) ]
					)
				]);
			}
		}).catch((e) => {
			dom.content(outBox, [
				E('div', { 'class': 'bf-notice', 'data-tone': 'bad', 'style': 'margin-top:8px;' }, [ text(e.message || String(e)) ])
			]);
		}).finally(() => { btn.disabled = false; });
	};

	btn.addEventListener('click', run);
	inp.addEventListener('keydown', (ev) => {
		if (ev.key === 'Enter') { ev.preventDefault(); run(); }
	});

	if (opts.initialMode === 'list') {
		modeSel.value = 'list';
		inp.placeholder = 'geosite:category-dev';
	}
	if (opts.initialQuery)
		setTimeout(run, 50);

	return E('div', { 'class': 'bf-stack' }, [
		E('div', { 'class': 'bf-row' }, [ modeSel ]),
		E('div', { 'class': 'bf-checker-row' }, [ inp, btn ]),
		outBox
	]);
}

// Reusable Level-3 JSON configuration disclosure for Nodes & Servers
function buildJsonConfigSection(opts) {
	const initMode = opts.mode || 'form';
	const initJson = opts.json || '';
	const modeSel = E('select', {}, [
		E('option', { 'value': 'form', 'selected': initMode === 'form' ? 'selected' : null }, [ text(_('Form only (default)')) ]),
		E('option', { 'value': 'extra', 'selected': initMode === 'extra' ? 'selected' : null }, [ text(_('Extra JSON (merge patch)')) ]),
		E('option', { 'value': 'custom', 'selected': initMode === 'custom' ? 'selected' : null }, [ text(_('Custom JSON (full object)')) ])
	]);
	const ta = E('textarea', {
		'rows': 10,
		'class': 'bf-json-ta',
		'placeholder': '{\n  "tls": { "alpn": ["h2"] }\n}'
	}, [ text(initJson) ]);
	const helpEl = E('div', { 'class': 'bf-help' });
	const syntaxEl = E('div', { 'class': 'bf-meta' });
	const valOut = E('div');
	const effOut = E('div');
	const valBtn = E('button', { 'type': 'button', 'class': 'btn bf-btn-sm' }, [ text(_('Validate configuration')) ]);
	const effBtn = E('button', { 'type': 'button', 'class': 'btn bf-btn-sm' }, [ text(_('View effective JSON')) ]);
	const editorWrap = E('div', { 'class': 'bf-modal-form' }, [
		helpEl,
		ta,
		syntaxEl,
		E('div', { 'class': 'bf-row' }, [ valBtn, effBtn ]),
		valOut,
		effOut
	]);

	const checkSyntax = () => {
		if (modeSel.value === 'form') {
			syntaxEl.textContent = '';
			return { ok: true };
		}
		const raw = ta.value.trim();
		if (!raw) {
			syntaxEl.style.color = 'var(--bf-muted)';
			syntaxEl.textContent = modeSel.value === 'custom' ? _('Enter a complete JSON object.') : '';
			return { ok: modeSel.value !== 'custom', error: _('Custom JSON object is required.') };
		}
		try {
			const parsed = JSON.parse(raw);
			if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
				syntaxEl.style.color = 'var(--bf-bad)';
				syntaxEl.textContent = _('JSON root must be an object ({ ... }).');
				return { ok: false, error: _('JSON root must be an object.') };
			}
			syntaxEl.style.color = 'var(--bf-ok)';
			syntaxEl.textContent = _('Valid JSON syntax (%d top-level key(s)).').format(Object.keys(parsed).length);
			return { ok: true, parsed };
		}
		catch (e) {
			syntaxEl.style.color = 'var(--bf-bad)';
			syntaxEl.textContent = _('JSON syntax error: %s').format(e.message);
			return { ok: false, error: e.message };
		}
	};

	const runValidate = (showEffective) => {
		const syn = checkSyntax();
		if (!syn.ok) {
			dom.content(valOut, [ E('div', { 'class': 'bf-notice', 'data-tone': 'bad' }, [ text(syn.error) ]) ]);
			return;
		}
		valBtn.disabled = true;
		effBtn.disabled = true;
		dom.content(valOut, [ E('div', { 'class': 'bf-meta' }, [ text(_('Validating against proxy core...')) ]) ]);
		opts.onValidate().then((res) => {
			if (!res || !res.ok) {
				dom.content(valOut, [ E('div', { 'class': 'bf-notice', 'data-tone': 'bad' }, [ text(res?.error || _('Validation failed.')) ]) ]);
			}
			else {
				dom.content(valOut, [ dot(_('Configuration valid (%s)').format(res.core || 'core'), 'ok') ]);
			}
			if (showEffective && res?.effective_json) {
				dom.content(effOut, [
					E('div', { 'class': 'bf-meta', 'style': 'margin-bottom:4px;' }, [ text(_('Effective configuration (secrets redacted):')) ]),
					E('div', { 'class': 'bf-log', 'style': 'min-height:100px;max-height:240px;' }, [ text(JSON.stringify(res.effective_json, null, 2)) ])
				]);
			}
		}).catch((e) => {
			dom.content(valOut, [ E('div', { 'class': 'bf-notice', 'data-tone': 'bad' }, [ text(e.message || String(e)) ]) ]);
		}).finally(() => {
			valBtn.disabled = false;
			effBtn.disabled = false;
		});
	};

	valBtn.addEventListener('click', () => runValidate(false));
	effBtn.addEventListener('click', () => runValidate(true));
	ta.addEventListener('input', checkSyntax);

	const summaryEl = E('summary', {}, [ text(_('JSON configuration')) ]);
	const det = E('details', { 'class': 'bf-details', 'open': initMode !== 'form' ? 'open' : null }, [
		summaryEl,
		E('div', { 'class': 'bf-modal-form' }, [
			E('div', { 'class': 'bf-field' }, [
				E('label', {}, [ text(_('Configuration mode')) ]),
				modeSel
			]),
			editorWrap
		])
	]);

	const sync = (notify) => {
		const m = modeSel.value;
		editorWrap.style.display = (m === 'form') ? 'none' : '';
		summaryEl.textContent = m === 'form'
			? _('JSON configuration')
			: (m === 'custom' ? _('Custom JSON') : _('Extra JSON'));
		if (m === 'extra')
			helpEl.textContent = _('Deep-merges over the generated configuration. Arrays replace existing arrays; managed tag and bypass mark are preserved.');
		else if (m === 'custom')
			helpEl.textContent = _('Replaces the full protocol object. Managed tag and routing bypass mark stay enforced; form fields are preserved if you switch back.');
		checkSyntax();
		if (notify && opts.onModeChange) opts.onModeChange(m);
	};
	modeSel.addEventListener('change', () => sync(true));
	sync(false);

	return {
		el: det,
		getMode: () => modeSel.value,
		getJson: () => ta.value.trim(),
		checkSyntax,
		open: () => { det.open = true; }
	};
}

function openDnsSetupModal(ui, dnsInfo, onDone) {
	const d = dnsInfo || {};
	const listen = d.planned_listen || '127.0.0.1:5353';
	const needsPkg = !(d.dnscrypt?.installed);
	const ntpList = Array.isArray(d.ntp_exceptions) && d.ntp_exceptions.length
		? d.ntp_exceptions.map((s) => s.replace(/^\/([^/]+)\/.*$/, '$1')).join(', ')
		: 'pool.ntp.org, openwrt.pool.ntp.org';

	const steps = [
		E('li', {}, [ text(_('Save your current dnsmasq and DNS settings for one-click restore.')) ])
	];
	if (needsPkg)
		steps.push(E('li', {}, [ text(_('Install dnscrypt-proxy2 package.')) ]));
	steps.push(E('li', {}, [ text(_('Configure encrypted DNS (Cloudflare, Google, Quad9) on %s.').format(listen)) ]));
	steps.push(E('li', {}, [ text(_('Forward dnsmasq queries to %s.').format(listen)) ]));
	steps.push(E('li', {}, [ text(_('Keep safe startup time sync exceptions for %s.').format(ntpList)) ]));
	steps.push(E('li', {}, [ text(_('Verify live DNS resolution and restore previous settings automatically if setup fails.')) ]));

	const fb = feedback('');
	const cancelBtn = E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ text(_('Cancel')) ]);
	const runBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button-action',
		'click': () => {
			runBtn.disabled = true;
			cancelBtn.disabled = true;
			fb.textContent = needsPkg
				? _('Installing and verifying Encrypted DNS...')
				: _('Configuring and verifying Encrypted DNS...');
			callDnsDetect().then((fresh) => {
				if (fresh && fresh.state === 'foreign') {
					const name = fresh.primary_foreign?.name || _('external DNS');
					fb.textContent = _('Detected %s. Automatic setup was cancelled to protect your configuration.').format(name);
					runBtn.disabled = false;
					cancelBtn.disabled = false;
					return null;
				}
				return runBgJob('dns_setup', { install_pkg: Boolean(!(fresh?.dnscrypt?.installed)) });
			}).then((res) => {
				if (!res) return;
				if (!res.ok) {
					fb.textContent = res.error || _('Encrypted DNS setup failed. Previous settings were kept.');
					runBtn.disabled = false;
					cancelBtn.disabled = false;
					return;
				}
				ui.hideModal();
				if (onDone) onDone(res);
			}).catch((e) => {
				fb.textContent = e.message || String(e);
				runBtn.disabled = false;
				cancelBtn.disabled = false;
			});
		}
	}, [ text(_('Set up Encrypted DNS')) ]);

	ui.showModal(_('Set up Encrypted DNS?'), [
		E('div', { 'class': 'bf bf-modal-form' }, [
			E('div', { 'class': 'bf-help' }, [
				text(_('Encrypts direct DNS queries and enables per-service domain blocking when the proxy is stopped.'))
			]),
			E('ul', { 'style': 'margin:4px 0 4px 18px;padding:0;line-height:1.55;font-size:.9rem;list-style:disc;' }, steps),
			fb,
			E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:4px;' }, [ cancelBtn, runBtn ])
		])
	], 'bf-dialog');
}

function openDnsRollbackModal(ui, onDone) {
	const fb = feedback('');
	const cancelBtn = E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, [ text(_('Cancel')) ]);
	const runBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button-negative',
		'click': () => {
			runBtn.disabled = true;
			cancelBtn.disabled = true;
			fb.textContent = _('Restoring previous DNS settings...');
			runBgJob('dns_rollback', {}).then((res) => {
				if (!res || !res.ok) {
					fb.textContent = res?.error || _('Restore failed.');
					runBtn.disabled = false;
					cancelBtn.disabled = false;
					return;
				}
				ui.hideModal();
				if (onDone) onDone(res);
			}).catch((e) => {
				fb.textContent = e.message || String(e);
				runBtn.disabled = false;
				cancelBtn.disabled = false;
			});
		}
	}, [ text(_('Restore previous DNS')) ]);

	ui.showModal(_('Restore previous DNS?'), [
		E('div', { 'class': 'bf bf-modal-form' }, [
			E('div', { 'class': 'bf-help' }, [
				text(_('Restores your saved dnsmasq and dnscrypt-proxy2 settings. Selected domains will no longer be blocked while the proxy is stopped.'))
			]),
			fb,
			E('div', { 'class': 'bf-row', 'style': 'justify-content:flex-end;margin-top:4px;' }, [ cancelBtn, runBtn ])
		])
	], 'bf-dialog');
}

const callUciCommit = rpc.declare({
	object: 'uci',
	method: 'commit',
	params: [ 'config' ],
	reject: true
});

const callUciRevert = rpc.declare({
	object: 'uci',
	method: 'revert',
	params: [ 'config' ],
	reject: true
});

// uci.changes() of LuCI turns ubus errors into "no changes". This one rejects instead.
const callUciChangesStrict = rpc.declare({
	object: 'uci',
	method: 'changes',
	params: [ 'config' ],
	reject: true
});

let _uciBusy = false;
let _uciQueue = [];

function notifyUciChanges(bfCount) {
	try {
		window.dispatchEvent(new CustomEvent('bf:uci-changes', { detail: { count: bfCount } }));
	} catch (e) {}
}

function syncLuciChangesIndicator(uciMod) {
	return uciMod.changes().then((changes) => {
		let count = 0;
		for (const k in (changes || {}))
			count += (changes[k] || []).length;
		if (window.L?.ui?.changes?.setIndicator)
			window.L.ui.changes.setIndicator(count);
		else if (window.L?.ui?.changes?.displayStatus)
			window.L.ui.changes.displayStatus(null, changes);
		const bfCount = (changes && Array.isArray(changes.breakfree)) ? changes.breakfree.length : 0;
		notifyUciChanges(bfCount);
		return bfCount;
	}).catch(() => 0);
}

function drainUciQueue() {
	if (_uciBusy || !_uciQueue.length)
		return;
	_uciBusy = true;
	const head = _uciQueue[0];

	if (head.kind === 'stage') {
		const batch = [];
		while (_uciQueue.length && _uciQueue[0].kind === 'stage')
			batch.push(_uciQueue.shift());
		const uciMod = batch[0].uciMod;
		Promise.resolve()
			.then(() => {
				for (const item of batch) {
					if (typeof item.mutate === 'function')
						item.mutate();
				}
				return uciMod.save();
			})
			.then(() => {
				uciMod.unload('breakfree');
				return uciMod.load('breakfree');
			})
			.then(() => syncLuciChangesIndicator(uciMod))
			.then((n) => {
				for (const item of batch) item.resolve(n);
				_uciBusy = false;
				drainUciQueue();
			})
			.catch((err) => {
				for (const item of batch) item.reject(err);
				_uciBusy = false;
				drainUciQueue();
			});
		return;
	}

	if (head.kind === 'revert') {
		_uciQueue.shift();
		const uciMod = head.uciMod;
		callUciRevert('breakfree')
			.then(() => {
				uciMod.unload('breakfree');
				return uciMod.load('breakfree');
			})
			.then(() => syncLuciChangesIndicator(uciMod))
			.then((n) => {
				head.resolve(n);
				_uciBusy = false;
				drainUciQueue();
			})
			.catch((err) => {
				head.reject(err);
				_uciBusy = false;
				drainUciQueue();
			});
		return;
	}

	const batch = [];
	while (_uciQueue.length && _uciQueue[0].kind === 'commit')
		batch.push(_uciQueue.shift());
	const uciMod = batch[0].uciMod;
	const needReload = batch.some((b) => b.reload);
	const needStatus = batch.some((b) => b.fetchStatus);
	let prevRunId = '';
	let hadChanges = false;

	Promise.resolve()
		.then(() => {
			for (const item of batch) {
				if (typeof item.mutate === 'function')
					item.mutate();
			}
			return uciMod.save();
		})
		.then(() => Promise.all([
			uciMod.changes('breakfree').catch(() => ({})),
			needReload ? callActionStatus().catch(() => null) : Promise.resolve(null)
		]))
		.then(([ chg, before ]) => {
			hadChanges = Boolean(chg && chg.breakfree && chg.breakfree.length > 0);
			prevRunId = before?.status?.run_id || '';
			return callUciCommit('breakfree');
		})
		.then(() => {
			if (!needReload) return null;
			// uci.commit fires procd_add_reload_trigger once when config changed; only call action reload if no UCI diff existed
			if (hadChanges)
				return waitStatusSettled(prevRunId, 15000);
			return callAction('reload').then(() => waitActionDone(15000)).catch(() => null);
		})
		.then((liveAfter) => {
			uciMod.unload('breakfree');
			return uciMod.load('breakfree').then(() => liveAfter);
		})
		.then((liveAfter) => syncLuciChangesIndicator(uciMod).then(() => liveAfter))
		.then((liveAfter) => {
			if (!needStatus) return liveAfter;
			return callStatus().then((full) => {
				if (full && liveAfter?._pending) {
					full._pending = true;
					full._prevRunId = liveAfter._prevRunId || prevRunId;
				}
				return full;
			}).catch(() => liveAfter);
		})
		.then((st) => {
			for (const item of batch) item.resolve(st);
			_uciBusy = false;
			drainUciQueue();
		})
		.catch((err) => {
			for (const item of batch) item.reject(err);
			_uciBusy = false;
			drainUciQueue();
		});
}

// Serialized, coalescing UCI stage into rpcd session delta without committing or reloading.
function stageUci(uciMod, mutateFn) {
	return new Promise((resolve, reject) => {
		_uciQueue.push({ kind: 'stage', uciMod, mutate: mutateFn || null, resolve, reject });
		drainUciQueue();
	});
}

// Serialized discard of staged breakfree session deltas and reload of committed UCI state.
function revertUci(uciMod) {
	return new Promise((resolve, reject) => {
		_uciQueue.push({ kind: 'revert', uciMod, resolve, reject });
		drainUciQueue();
	});
}

const ROLLBACK_TOAST_SECS = 30;

// Post-apply "Applied. [Roll back] 30s" toast + auto-rollback notice banner.
// The toast closes on its own; "Manage -> Roll back last change" stays available after that.
// Only an invalid config keeps an in-flow bar until it is fixed.
function createRollbackBar(uciMod, opts) {
	opts = opts || {};
	const rootEl = E('div', { 'class': 'bf-stack', 'style': 'gap:8px;' });
	const noticeEl = E('div', { 'class': 'bf-notice', 'hidden': 'hidden', 'role': 'alert' });
	const barLabel = E('span', { 'class': 'bf-pending-title' });
	const rbBtn = E('button', { 'type': 'button', 'class': 'btn bf-btn-sm' }, [ text(_('Roll back')) ]);
	const timerEl = E('span', { 'class': 'bf-toast-timer', 'aria-hidden': 'true' });
	barLabel.setAttribute('aria-live', 'polite');
	const barEl = E('div', { 'class': 'bf-pending-bar', 'hidden': 'hidden', 'role': 'region' }, [
		barLabel,
		E('div', { 'class': 'bf-row' }, [ timerEl, rbBtn ])
	]);
	rootEl.appendChild(noticeEl);
	rootEl.appendChild(barEl);

	let lastRb = null;
	let lastClock = null;
	let unsavedCount = 0;
	let pollTimer = null;
	let tickTimer = null;
	let toastDeadline = 0;
	let toastAppliedAt = 0;
	let busy = false;

	const stopPoll = () => {
		if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
	};

	const stopTick = () => {
		if (tickTimer) { clearInterval(tickTimer); tickTimer = null; }
	};

	const tick = () => {
		if (!rootEl.isConnected) { stopTick(); return; }
		const left = Math.ceil((toastDeadline - performance.now()) / 1000);
		if (left > 0) {
			timerEl.textContent = _('%ds').format(left);
			return;
		}
		stopTick();
		if (!busy) barEl.hidden = true;
	};

	const renderRb = (rb, clockObj) => {
		lastRb = rb || null;
		lastClock = clockObj || null;
		if (!rb) {
			noticeEl.hidden = true;
			barEl.hidden = true;
			stopPoll();
			stopTick();
			return;
		}
		if (rb.notice) {
			const n = rb.notice;
			const tone = (n.kind === 'crash_warning') ? 'warn' : 'bad';
			noticeEl.setAttribute('data-tone', tone);
			const headTxt = (n.kind === 'auto_rollback')
				? _('Automatic rollback restored the previous working configuration.')
				: (n.kind === 'rollback_failed'
					? _('Automatic rollback failed: previous configuration also crashed.')
					: _('Proxy core restarted unexpectedly after applying changes.'));
			const parts = [ headTxt ];
			if (n.reason) parts.push(n.reason);
			if (n.strict_preserved) parts.push(_('Strict IP leak protection was kept enabled.'));
			if (n.detail) parts.push(n.detail);
			const dismissBtn = E('button', {
				'type': 'button',
				'class': 'btn bf-btn-sm',
				'click': () => {
					callRollbackDismiss(n.id || '').then(() => {
						noticeEl.hidden = true;
						if (lastRb) lastRb.notice = null;
					}).catch(() => {});
				}
			}, [ text(_('Dismiss')) ]);
			dom.content(noticeEl, [
				E('div', { 'class': 'bf-row bf-between', 'style': 'gap:10px;align-items:center;' }, [
					E('span', {}, [ text(parts.join(' ')) ]),
					dismissBtn
				])
			]);
			noticeEl.hidden = false;
		}
		else {
			noticeEl.hidden = true;
		}

		// Anchor the countdown once per apply: router time gives the age, the browser's monotonic clock ticks.
		const appliedAt = Number(rb.applied_at || 0);
		if (appliedAt !== toastAppliedAt) {
			const nowSec = Number(clockObj?.now || Math.floor(Date.now() / 1000));
			const left = Math.min(ROLLBACK_TOAST_SECS, ROLLBACK_TOAST_SECS - (nowSec - appliedAt));
			toastAppliedAt = appliedAt;
			toastDeadline = performance.now() + left * 1000;
		}
		const invalid = rb.state === 'invalid';
		const showBar = Boolean(rb.available) && (invalid || busy || performance.now() < toastDeadline);
		stopTick();
		if (showBar && unsavedCount === 0) {
			if (rb.state === 'pending')
				barLabel.textContent = _('Changes applied. Verifying proxy core...');
			else if (rb.state === 'invalid')
				barLabel.textContent = _('Configuration error. You can roll back to the previous working setup.');
			else
				barLabel.textContent = _('Changes applied.');
			rbBtn.disabled = busy;
			barEl.classList.toggle('bf-toast', !invalid);
			timerEl.hidden = invalid;
			barEl.hidden = false;
			if (!invalid) {
				timerEl.textContent = _('%ds').format(Math.max(1, Math.ceil((toastDeadline - performance.now()) / 1000)));
				tickTimer = setInterval(tick, 1000);
			}
		}
		else {
			barEl.hidden = true;
		}

		stopPoll();
		if (rb.state === 'pending' && rootEl.isConnected) {
			pollTimer = setTimeout(() => refresh(), 2000);
		}
	};

	const setUnsaved = (n) => {
		unsavedCount = Number(n || 0);
		if (lastRb) renderRb(lastRb, lastClock);
	};
	// Changes staged before this page was opened send no event, so ask uci directly.
	const syncUnsaved = () => callUciChangesStrict('breakfree').then((res) => {
		if (!Array.isArray(res?.changes)) throw new Error('unexpected uci changes reply');
		setUnsaved(res.changes.length);
	});

	const triggerRollback = () => {
		if (busy || !lastRb?.available) return;
		return syncUnsaved().then(doRollback, () => {
			if (opts.feedbackEl) opts.feedbackEl.textContent = _('Could not check for unsaved changes. Rollback was not started.');
		});
	};

	const doRollback = () => {
		if (busy || !lastRb?.available) return;
		if (unsavedCount > 0) {
			if (opts.feedbackEl) opts.feedbackEl.textContent = _('Discard or apply unsaved changes before rolling back.');
			return;
		}
		const confirmStrict = Boolean(lastRb.target_downgrades_strict);
		if (confirmStrict) {
			if (!window.confirm(_('The previous configuration has a weaker IP leak protection mode (not Strict). Roll back anyway?')))
				return;
		}
		busy = true;
		rbBtn.disabled = true;
		if (opts.feedbackEl) opts.feedbackEl.textContent = _('Rolling back configuration...');
		callRollbackConfig(lastRb.target_sha || '', confirmStrict).then((res) => {
			const warnMsg = res?.reload_warning || (!res?.ok ? (res?.error || _('Rollback failed.')) : null);
			if (!res?.ok && !res?.restored) throw new Error(warnMsg);
			uciMod.unload('breakfree');
			return Promise.all([ uciMod.load('breakfree'), callStatus() ]).then(([ , st ]) => {
				if (opts.feedbackEl) opts.feedbackEl.textContent = warnMsg || _('Previous configuration restored.');
				if (st?.live?.rollback) renderRb(st.live.rollback, st.clock);
				if (typeof opts.onApplied === 'function') opts.onApplied(st, { warning: warnMsg });
			});
		}).catch((e) => {
			if (opts.feedbackEl) opts.feedbackEl.textContent = e.message || String(e);
		}).finally(() => {
			busy = false;
			rbBtn.disabled = false;
			if (lastRb) renderRb(lastRb, lastClock);
		});
	};
	rbBtn.addEventListener('click', triggerRollback);

	const onUciChg = (ev) => {
		if (!rootEl.isConnected) {
			window.removeEventListener('bf:uci-changes', onUciChg);
			stopPoll();
			stopTick();
			return;
		}
		setUnsaved(ev?.detail?.count);
	};
	window.addEventListener('bf:uci-changes', onUciChg);

	const refresh = (preloaded) => {
		if (preloaded?.live?.rollback) {
			renderRb(preloaded.live.rollback, preloaded.clock);
			return Promise.resolve(preloaded.live.rollback);
		}
		syncUnsaved().catch(() => {});
		return callStatusLive().then((d) => {
			renderRb(d?.live?.rollback || null, d?.clock);
			return d?.live?.rollback || null;
		}).catch(() => null);
	};

	syncUnsaved().catch(() => {});
	return { el: rootEl, refresh, triggerRollback, setUnsaved };
}

// Reusable cross-view pending changes bar ("Unsaved changes (N) [Discard] [Apply]")
// plus the post-Apply rollback toast & auto-rollback notice banner.
// opts.status: the status the page has already loaded, saves one more request.
function createPendingBar(uciMod, opts) {
	opts = opts || {};
	const labelEl = E('span', { 'class': 'bf-pending-title' });
	const applyBtn = E('button', { 'type': 'button', 'class': 'btn bf-btn-sm cbi-button-action' }, [ text(_('Apply')) ]);
	const discardBtn = E('button', { 'type': 'button', 'class': 'btn bf-btn-sm' }, [ text(_('Discard')) ]);
	const pendingEl = E('div', { 'class': 'bf-pending-bar', 'hidden': 'hidden', 'role': 'region', 'aria-live': 'polite' }, [
		labelEl,
		E('div', { 'class': 'bf-row' }, [ discardBtn, applyBtn ])
	]);
	const rbBar = createRollbackBar(uciMod, opts);
	const el = E('div', { 'class': 'bf-stack', 'style': 'gap:8px;' }, [ pendingEl, rbBar.el ]);

	const setCount = (n) => {
		if (n > 0) {
			labelEl.textContent = _('Unsaved changes (%d)').format(n);
			pendingEl.hidden = false;
		}
		else {
			pendingEl.hidden = true;
		}
	};

	const onChangesEvent = (ev) => {
		if (!el.isConnected) {
			window.removeEventListener('bf:uci-changes', onChangesEvent);
			return;
		}
		const n = Number(ev?.detail?.count || 0);
		setCount(n);
	};
	window.addEventListener('bf:uci-changes', onChangesEvent);

	const refresh = (preloadedStatus) => uciMod.changes('breakfree').then((chg) => {
		const n = (chg && Array.isArray(chg.breakfree)) ? chg.breakfree.length : 0;
		setCount(n);
		rbBar.setUnsaved(n);
		rbBar.refresh(preloadedStatus);
		return n;
	}).catch(() => 0);

	applyBtn.addEventListener('click', () => {
		applyBtn.disabled = true;
		discardBtn.disabled = true;
		if (opts.feedbackEl) opts.feedbackEl.textContent = _('Applying changes...');
		commitUci(uciMod, { reload: true, fetchStatus: true })
			.then((st) => {
				const res = describeApplyResult(st);
				if (opts.feedbackEl) {
					opts.feedbackEl.textContent = res.message;
					if (res.ok)
						setTimeout(() => { if (opts.feedbackEl.textContent === res.message) opts.feedbackEl.textContent = ''; }, 3000);
				}
				if (res.pending) {
					waitStatusSettled(st?._prevRunId || '', 30000)
						.then((live) => live?._pending ? live : callStatus().catch(() => live))
						.then((finalSt) => {
							if (!finalSt) return;
							const finalRes = describeApplyResult(finalSt);
							if (opts.feedbackEl) {
								opts.feedbackEl.textContent = finalRes.message;
								if (finalRes.ok)
									setTimeout(() => { if (opts.feedbackEl.textContent === finalRes.message) opts.feedbackEl.textContent = ''; }, 3000);
							}
							rbBar.refresh(finalSt);
							if (typeof opts.onApplied === 'function')
								opts.onApplied(finalSt);
						});
				}
				return refresh(st).then(() => {
					if (typeof opts.onApplied === 'function')
						opts.onApplied(st);
				});
			})
			.catch((e) => {
				if (opts.feedbackEl) opts.feedbackEl.textContent = e.message || String(e);
				return refresh();
			})
			.finally(() => {
				applyBtn.disabled = false;
				discardBtn.disabled = false;
			});
	});

	discardBtn.addEventListener('click', () => {
		applyBtn.disabled = true;
		discardBtn.disabled = true;
		if (opts.feedbackEl) opts.feedbackEl.textContent = _('Discarding changes...');
		revertUci(uciMod)
			.then(() => refresh())
			.then(() => {
				if (opts.feedbackEl) {
					opts.feedbackEl.textContent = _('Changes discarded.');
					setTimeout(() => { if (opts.feedbackEl.textContent === _('Changes discarded.')) opts.feedbackEl.textContent = ''; }, 2500);
				}
				if (typeof opts.onReverted === 'function')
					opts.onReverted();
			})
			.catch((e) => {
				if (opts.feedbackEl) opts.feedbackEl.textContent = e.message || String(e);
			})
			.finally(() => {
				applyBtn.disabled = false;
				discardBtn.disabled = false;
			});
	});

	refresh(opts.status);
	return { el, refresh, rollback: rbBar };
}

// Both return the full live status at the end, or null if it could not be read
function waitActionDone(maxWaitMs) {
	const deadline = Date.now() + (maxWaitMs || 8000);
	const step = () => callActionStatus().then((d) => {
		if (!d?.action?.running)
			return callStatusLive();
		if (Date.now() >= deadline)
			return callStatusLive().then((live) => Object.assign({}, live || {}, { _pending: true }));
		return new Promise((r) => setTimeout(r, 200)).then(step);
	}).catch(() => null);
	return new Promise((r) => setTimeout(r, 180)).then(step);
}

function waitStatusSettled(prevRunId, maxWaitMs) {
	const deadline = Date.now() + (maxWaitMs || 15000);
	const step = () => callActionStatus().then((d) => {
		const curId = d?.status?.run_id || '';
		if (curId && curId !== prevRunId && !d?.action?.running)
			return callStatusLive();
		if (Date.now() >= deadline)
			return callStatusLive().then((live) => Object.assign({}, live || {}, { _pending: true, _prevRunId: prevRunId }));
		return new Promise((r) => setTimeout(r, 200)).then(step);
	}).catch(() => null);
	return new Promise((r) => setTimeout(r, 220)).then(step);
}

function describeApplyResult(st) {
	if (!st)
		return { ok: false, message: _('Saved, but could not verify reload status. Refresh to check.') };
	if (st._pending)
		return { ok: false, pending: true, message: _('Saved; reload is still running. Waiting for result...') };
	const errs = Array.isArray(st?.status?.errors) ? st.status.errors : [];
	const stTime = Number(st?.status?.time || 0);
	const actFin = Number(st?.action?.finished || 0);
	const actionFailed = Boolean(st?.action && st.action.code != null && st.action.code !== 0 && (!stTime || actFin >= stTime));
	if (st?.status?.result === 'failed' || actionFailed) {
		const detail = errs[0] || st?.action?.output || _('Reload failed.');
		return { ok: false, message: _('Saved, but reload failed: %s').format(String(detail).slice(0, 180)) };
	}
	if (st?.status?.result === 'partial' && errs.length > 0) {
		return { ok: false, message: _('Saved with errors: %s').format(String(errs[0]).slice(0, 180)) };
	}
	return { ok: true, message: _('Changes applied.') };
}

// Serialized, coalescing UCI save -> uci.commit('breakfree') (which fires procd_add_reload_trigger
// exactly once, eliminating double reloads) -> wait for single reload completion -> refresh status.
function commitUci(uciMod, opts) {
	opts = opts || {};
	return new Promise((resolve, reject) => {
		_uciQueue.push({
			kind: 'commit',
			uciMod,
			mutate: opts.mutate || null,
			reload: opts.reload !== false,
			fetchStatus: Boolean(opts.fetchStatus),
			resolve,
			reject
		});
		drainUciQueue();
	});
}

return baseclass.extend({
	callStatus, callStatusLive, callAction, callSwitchProfile, callRollbackConfig, callRollbackDismiss, callProbe,
	callGetNode, callDeleteSubNodes, callDeleteSubscription, callSubPreviewFilter, callSubDeviceDefaults,
	callJobStart, callJobStatus, callJobCancel, runBgJob, pollBgJob,
	callPackagesStatus, callPackagesRefresh, callPackagesApply, callPackagesApplyAll,
	callGeodataStatus, callGeodataUpdate, callGeoviewLookup,
	callLanDevices, callActiveDevices, callValidateNode, callValidateServer, callServerShareInfo,
	callDnsDetect, callDnsSetup, callDnsRollback, callDnsApplyResolvers,
	callSystemInterfaces, callUpdateRuleList, callInspectRuleList, callTestNode, callTestBalancer,
	commitUci, stageUci, revertUci, createPendingBar, createRollbackBar, waitActionDone, describeApplyResult, allNodes, setNodeLatency, setNodeLatencies, pollVisible, getNodeLatency, formatProfileName,
	BALANCER_STRATEGY_LABELS, formatDestinationLabel, formatNodeSpec, formatNodeProtocolParts, buildDestinationSelect,
	loadCss, text, dot, pill, renderMoreButton, renderBalancerMembers, svgIcon, help, section, card, kv, table, feedback, link, killSwitchDocsUrl, uninstallDocsUrl, feedDocsUrl,
	copyText, countryName, countryFlag, fmtCountryWithFlag, coreDisplayName, fmtShort, fmtRelative, fmtBytes, fmtRate, fmtCount, fmtExactCount, countTitle, fmtUptime, formatSubUserinfo, formatSubLivenessMethod, buildSubFilterPayload, formatSubLivenessSummary, formatSubJobProgress,
	DEVICE_INTENT_KEY, DEVICE_INTENT_TTL_MS, writeDeviceIntent, consumeDeviceIntent, resolveDeviceIntent,
	formatActiveDeviceAge, formatSnapshotTime, activeDeviceIdentity, activeDeviceRulePresentation, renderActiveDeviceRow,
	computeUsedNodes, computeHealth, warningText, filterOverviewWarnings, renderRegionStack, renderRegionPanel,
	renderGeoviewLookup, buildJsonConfigSection, openDnsSetupModal, openDnsRollbackModal
});

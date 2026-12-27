'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

// Minimal LuCI harness to load common.js helpers in Node
const commonSrc = fs.readFileSync(
	path.join(__dirname, '../../luci-app-breakfree/htdocs/luci-static/resources/breakfree/common.js'),
	'utf8'
);

String.prototype.format = function(...args) {
	let i = 0;
	return this.replace(/%[sd]/g, (m) => {
		const v = args[i++];
		return m === '%d' ? String(Number(v)) : String(v);
	});
};

let exported = null;
let stored = 0;
let mockRpc = {};
const sandbox = {
	console,
	setTimeout,
	clearTimeout,
	E: () => ({}),
	L: { url: (...p) => '/' + p.join('/'), resource: (p) => '/res/' + p, hasViewPermission: () => true },
	window: { sessionStorage: { getItem: () => null, setItem: () => { stored++; } } },
	document: { head: null, querySelector: () => null },
	rpc: {
		declare: (spec) => (...args) => {
			const fn = spec && mockRpc[spec.method];
			return fn ? fn(...args) : Promise.resolve({});
		}
	},
	dom: { content: () => {} },
	baseclass: { extend: (o) => { exported = o; return o; } }
};
const wrapped = `
function _(s) { return String(s); }
String.prototype.format = function(...args) {
	let i = 0;
	return this.replace(/%[sd]/g, (m) => {
		const v = args[i++];
		return m === '%d' ? String(Number(v)) : String(v);
	});
};
(function(){\n` + commonSrc.replace(/^'require[^']*';\s*/gm, '') + '\n})()';
vm.runInNewContext(wrapped, sandbox);

assert.ok(exported && typeof exported.formatSubUserinfo === 'function', 'formatSubUserinfo exported');
const fmt = exported.formatSubUserinfo;
const now = 1700000000;

// 1. Null/empty returns null
assert.strictEqual(fmt(null, now), null);
assert.strictEqual(fmt({}, now), null);

// 2. Normal quota under 80% -> ok
const r1 = fmt({ upload: 1024 ** 3, download: 4 * (1024 ** 3), total: 100 * (1024 ** 3), expire: now + 20 * 86400 }, now);
assert.strictEqual(r1.pct, 5);
assert.strictEqual(r1.tone, 'ok');
assert.strictEqual(r1.expiryTone, 'muted');
assert.ok(r1.quotaText.includes('5.00 GB') && r1.quotaText.includes('100.00 GB'), r1.quotaText);
assert.strictEqual(r1.expiryText, 'Expires in 20 days');

// 3. >= 80% -> warn; < 7 days -> warn
const r2 = fmt({ upload: 0, download: 85 * (1024 ** 3), total: 100 * (1024 ** 3), expire: now + 3 * 86400 }, now);
assert.strictEqual(r2.pct, 85);
assert.strictEqual(r2.tone, 'warn');
assert.strictEqual(r2.expiryTone, 'warn');
assert.strictEqual(r2.expiryText, 'Expires in 3 days');

// 4. >= 95% -> bad; expired -> bad
const r3 = fmt({ upload: 0, download: 98 * (1024 ** 3), total: 100 * (1024 ** 3), expire: now - 2 * 86400 }, now);
assert.strictEqual(r3.pct, 98);
assert.strictEqual(r3.tone, 'bad');
assert.strictEqual(r3.expiryTone, 'bad');
assert.strictEqual(r3.expiryText, 'Expired 2 days ago');

// 5. total == 0 -> unlimited, no bar; expire == 0 -> no expiry
const r4 = fmt({ upload: 2 * (1024 ** 3), download: 10 * (1024 ** 3), total: 0, expire: 0 }, now);
assert.strictEqual(r4.pct, null);
assert.strictEqual(r4.expiryText, null);
assert.ok(r4.quotaText.includes('unlimited'), r4.quotaText);

// computeUsedNodes: rule names of a destination in the order the router checks them, only of the active profile
{
	const rules = [
		{ '.name': 'r1', name: 'Late', order: '200', node: 'n1' },
		{ '.name': 'r2', name: 'First', order: '10', node: 'n1' },
		{ '.name': 'r3', name: 'No order', node: 'n1' },
		{ '.name': 'r4', order: '100', profile: 'p' },
		{ '.name': 'r5', name: 'Off', enabled: '0', node: 'n1' },
		{ '.name': 'r6', name: 'Other profile', profile: 'q', node: 'n1' },
		{ '.name': 'r7', name: 'Direct', action: 'direct', node: 'n1' },
		{ '.name': 'r8', name: 'Balanced', node: 'bal:b' }
	];
	const uci = {
		get: (_c, s) => ({ p: { default_node: 'n1' }, b: { member: [ 'n2' ] } })[s],
		sections: (_c, t) => t === 'rule' ? rules : []
	};
	for (const r of rules) { r.enabled ??= '1'; r.action ??= 'proxy'; }
	// The core skips rules without these options
	rules.push({ '.name': 'r9', name: 'No enabled', action: 'proxy', node: 'n1' }, { '.name': 'r10', name: 'No action', enabled: '1', node: 'n1' });
	const u = exported.computeUsedNodes(uci, 'p');
	assert.strictEqual(u.n1.ruleNames.join('|'), 'First|No order|r4|Late');
	assert.strictEqual(u.n1.rules, 4);
	assert.strictEqual(u.n1.isDefault, true);
	assert.strictEqual(u['bal:b'].ruleNames.join('|'), 'Balanced');
	assert.strictEqual(u.n2.ruleNames.length, 0);
}

// The whole latency cache is written at once, so only when there is something new
exported.setNodeLatencies({}, 'tcp');
assert.strictEqual(stored, 0);
exported.setNodeLatencies({ a: { ok: true, rtt_ms: 5 }, b: { ok: false } }, 'tcp');
assert.strictEqual(stored, 1);
assert.strictEqual(exported.getNodeLatency('a').rtt_ms, 5);

// fmtBytes: B -> KB -> MB -> GB -> TB -> PB with clean rounding carry and nullish safety
for (const bad of [ null, undefined, NaN, '', '   ', -5, 0 ])
	assert.strictEqual(exported.fmtBytes(bad), '0 B');
assert.strictEqual(exported.fmtBytes(512), '512 B');
assert.strictEqual(exported.fmtBytes(1023.6), '1.0 KB');
assert.strictEqual(exported.fmtBytes(1024), '1.0 KB');
assert.strictEqual(exported.fmtBytes(19.8 * 1048576), '19.8 MB');
assert.strictEqual(exported.fmtBytes(999.96 * 1048576), '1000 MB');
assert.strictEqual(exported.fmtBytes(1015 * 1048576), '1015 MB');
assert.strictEqual(exported.fmtBytes(1023.98 * 1048576), '1.00 GB');
assert.strictEqual(exported.fmtBytes(1.1 * (1024 ** 3)), '1.10 GB');
assert.strictEqual(exported.fmtBytes(1024 ** 4), '1.00 TB');
assert.strictEqual(exported.fmtBytes(1.5 * (1024 ** 4)), '1.50 TB');
assert.strictEqual(exported.fmtBytes(1024 ** 5), '1.00 PB');

// fmtRate: B/s -> KB/s -> MB/s -> GB/s -> TB/s with carry and nullish safety
for (const bad of [ null, undefined, NaN, '', '   ', -1 ])
	assert.strictEqual(exported.fmtRate(bad), '-');
assert.strictEqual(exported.fmtRate(0), '0 B/s');
assert.strictEqual(exported.fmtRate(1536), '1.5 KB/s');
assert.strictEqual(exported.fmtRate(9.96 * 1024), '10 KB/s');
assert.strictEqual(exported.fmtRate(12 * 1024), '12 KB/s');
assert.strictEqual(exported.fmtRate(1023.8 * 1024), '1.0 MB/s');
assert.strictEqual(exported.fmtRate(12.4 * 1048576), '12.4 MB/s');
assert.strictEqual(exported.fmtRate(99.96 * 1048576), '100 MB/s');
assert.strictEqual(exported.fmtRate(250 * 1048576), '250 MB/s');
assert.strictEqual(exported.fmtRate(1.25 * (1024 ** 3)), '1.25 GB/s');

// fmtCount, fmtExactCount & countTitle: compact K/M/B/T at >= 1000 with rounding carry and nullish safety
for (const bad of [ null, undefined, NaN, '', '   ', -1 ]) {
	assert.strictEqual(exported.fmtCount(bad), '-');
	assert.strictEqual(exported.fmtExactCount(bad), '-');
	assert.strictEqual(exported.countTitle(bad), '');
}
assert.strictEqual(exported.fmtCount(0), '0');
assert.strictEqual(exported.fmtCount(55), '55');
assert.strictEqual(exported.fmtCount(999), '999');
assert.strictEqual(exported.fmtCount(999.6), '1K');
assert.strictEqual(exported.fmtCount(1000), '1K');
assert.strictEqual(exported.fmtCount(1240), '1.2K');
assert.strictEqual(exported.fmtCount(12540), '12.5K');
assert.strictEqual(exported.fmtCount(99950), '100K');
assert.strictEqual(exported.fmtCount(125400), '125K');
assert.strictEqual(exported.fmtCount(999500), '1M');
assert.strictEqual(exported.fmtCount(1500000), '1.5M');
assert.strictEqual(exported.fmtCount(1250000000), '1.3B');
assert.strictEqual(exported.fmtExactCount(0), '0');
assert.strictEqual(exported.fmtExactCount(999), '999');
assert.strictEqual(exported.fmtExactCount(1000), '1 000');
assert.strictEqual(exported.fmtExactCount(1234567), '1 234 567');
assert.strictEqual(exported.countTitle(999), '');
assert.strictEqual(exported.countTitle(999.6), '1 000');
assert.strictEqual(exported.countTitle(1000), '1 000');
assert.strictEqual(exported.countTitle(12345), '12 345');

// fmtUptime: drop zero remainders, roll into years, and guard nullish inputs
for (const bad of [ null, undefined, NaN, '', '   ', -1 ])
	assert.strictEqual(exported.fmtUptime(bad), '-');
assert.strictEqual(exported.fmtUptime(0), '<1m');
assert.strictEqual(exported.fmtUptime(30), '<1m');
assert.strictEqual(exported.fmtUptime(90), '1m');
assert.strictEqual(exported.fmtUptime(3600), '1h');
assert.strictEqual(exported.fmtUptime(6660), '1h 51m');
assert.strictEqual(exported.fmtUptime(86400), '1d');
assert.strictEqual(exported.fmtUptime(90000), '1d 1h');
assert.strictEqual(exported.fmtUptime(365 * 86400), '1y');
assert.strictEqual(exported.fmtUptime(400 * 86400), '1y 35d');

// Subscription liveness helpers
assert.strictEqual(exported.formatSubLivenessMethod('off'), 'Off');
assert.strictEqual(exported.formatSubLivenessMethod('urltest'), 'URLTest');
assert.strictEqual(exported.formatSubLivenessMethod('tcp'), 'TCP ping');
assert.strictEqual(exported.formatSubLivenessMethod('icmp'), 'ICMP ping');
assert.strictEqual(exported.formatSubLivenessMethod('bogus'), 'Off');

// buildSubFilterPayload strips secrets/fetch settings and keeps filter fields + liveness_method
{
	const payload = exported.buildSubFilterPayload({
		url: 'https://secret.example/sub?token=abc',
		hwid: 'SECRET-HWID-1234',
		custom_user_agent: 'CustomUA/1',
		fetch_via: 'n1',
		device_os: 'OpenWrt',
		name_match: 'regex',
		include: [ 'NL' ],
		exclude: [ 'RU' ],
		filter_proto: [ 'vless' ],
		filter_transport: [ 'tcp' ],
		filter_security: [ 'reality' ],
		filter_info_nodes: '0',
		liveness_method: 'urltest'
	});
	assert.deepStrictEqual(Object.keys(payload).sort(), [
		'exclude', 'filter_info_nodes', 'filter_proto', 'filter_security',
		'filter_transport', 'include', 'liveness_method', 'name_match'
	]);
	assert.strictEqual(payload.filter_info_nodes, '0');
	assert.strictEqual(payload.liveness_method, 'urltest');
	const defPayload = exported.buildSubFilterPayload({});
	assert.strictEqual(defPayload.filter_info_nodes, '1');
	assert.strictEqual(defPayload.liveness_method, 'off');
}

// formatSubLivenessSummary covers off, pending/stale, normal counts, warn tones, 0 testable, 0 matching
{
	const sum = exported.formatSubLivenessSummary;
	assert.strictEqual(sum({}, 'off'), null);
	assert.strictEqual(sum({}, ''), null);

	const p1 = sum({}, 'urltest');
	assert.strictEqual(p1.pending, true);
	assert.strictEqual(p1.tone, 'neutral');
	assert.strictEqual(p1.text, 'URLTest · Not checked yet');

	const p2 = sum({ liveness: { method: 'tcp', tested: 5, passed: 4 } }, 'urltest');
	assert.strictEqual(p2.pending, true);

	const p3 = sum({ liveness: { method: 'tcp', tested: 5, passed: 4 }, liveness_fp_mismatch: true }, 'tcp');
	assert.strictEqual(p3.pending, true);

	const ok1 = sum({ liveness: { method: 'urltest', tested: 10, passed: 7, unsupported_core: 1, skipped: 0, dns_policy: 0 } }, 'urltest');
	assert.strictEqual(ok1.pending, false);
	assert.strictEqual(ok1.tone, 'ok');
	assert.strictEqual(ok1.text, 'URLTest · 7 of 10 passed · 1 unsupported');

	const w1 = sum({
		liveness: { method: 'tcp', tested: 8, passed: 5, skipped: 2, dns_policy: 1, retained_references: 0 },
		liveness_protected: 2
	}, 'tcp');
	assert.strictEqual(w1.tone, 'warn');
	assert.ok(w1.text.includes('5 of 8 passed') && w1.text.includes('2 skipped (UDP-only)') && w1.text.includes('1 blocked by DNS') && w1.text.includes('2 kept (in use)'), w1.text);

	const udpOnly = sum({ liveness: { method: 'tcp', candidates: 3, tested: 0, passed: 0, skipped: 3 } }, 'tcp');
	assert.strictEqual(udpOnly.text, 'TCP ping · 0 testable · 3 skipped (UDP-only)');

	const emptyMatch = sum({ liveness: { method: 'icmp', candidates: 0, tested: 0, passed: 0, skipped: 0 } }, 'icmp');
	assert.strictEqual(emptyMatch.text, 'ICMP ping · 0 matching nodes');
}

// formatSubJobProgress formats each background phase cleanly
{
	const fp = exported.formatSubJobProgress;
	assert.strictEqual(fp({ phase: 'fetch' }), 'Downloading subscription...');
	assert.strictEqual(fp({ phase: 'parse' }), 'Parsing subscription...');
	assert.strictEqual(fp({ phase: 'resolve', done: 4, total: 10 }), 'Resolving hosts (4 of 10)...');
	assert.strictEqual(fp({ phase: 'probe', done: 12, total: 40, method: 'tcp' }), 'Checking availability (12 of 40, TCP ping)...');
	assert.strictEqual(fp({ phase: 'retry', done: 2, total: 5 }), 'Retrying failed nodes (2 of 5)...');
	assert.strictEqual(fp({ phase: 'save' }), 'Saving subscription...');
	assert.strictEqual(fp({ phase: 'apply' }), 'Applying changes...');
	assert.strictEqual(fp({ phase: 'other' }, 'Fallback'), 'Fallback');
}

// runBgJob / pollBgJob: progress, cancel, failure, and cancelOnTimeout respecting cancellable flag
(async () => {
	// 1. Happy path with onStart + onProgress
	let startedId = null;
	const seenPhases = [];
	let pollN = 0;
	mockRpc = {
		job_start: () => Promise.resolve({ ok: true, id: 'j1' }),
		job_status: () => {
			pollN++;
			if (pollN === 1) return Promise.resolve({ ok: true, status: 'running', phase: 'probe', done: 3, total: 10, cancellable: true });
			return Promise.resolve({ ok: true, status: 'done', result: { ok: true, kept: 7 } });
		},
		job_cancel: () => Promise.resolve({ ok: true })
	};
	const doneRes = await exported.runBgJob('update_subscription', { id: 's1' }, {
		pollMs: 5,
		onStart: (j) => { startedId = j.id; },
		onProgress: (st) => { seenPhases.push(st.phase + ':' + st.done); }
	});
	assert.strictEqual(startedId, 'j1');
	assert.deepStrictEqual(seenPhases, [ 'probe:3' ]);
	assert.strictEqual(doneRes.kept, 7);

	// 2. Cancelled job sets err.cancelled = true
	mockRpc = {
		job_start: () => Promise.resolve({ ok: true, id: 'j2' }),
		job_status: () => Promise.resolve({ ok: true, status: 'cancelled' })
	};
	let cancelErr = null;
	try { await exported.runBgJob('preview_subscription', {}, { pollMs: 5 }); }
	catch (e) { cancelErr = e; }
	assert.ok(cancelErr && cancelErr.cancelled === true, 'cancelled error flag expected');

	// 3. Failed job preserves result payload
	mockRpc = {
		job_start: () => Promise.resolve({ ok: true, id: 'j3' }),
		job_status: () => Promise.resolve({ ok: true, status: 'failed', result: { ok: false, error: 'All failed' } })
	};
	let failErr = null;
	try { await exported.runBgJob('update_subscription', {}, { pollMs: 5 }); }
	catch (e) { failErr = e; }
	assert.ok(failErr && failErr.message === 'All failed' && failErr.result?.ok === false, 'failed result expected');

	// 4. Timeout with cancelOnTimeout=true cancels when cancellable !== false
	let cancelCalls = 0;
	mockRpc = {
		job_start: () => Promise.resolve({ ok: true, id: 'j4' }),
		job_status: () => Promise.resolve({ ok: true, status: 'running', phase: 'probe', cancellable: true }),
		job_cancel: () => { cancelCalls++; return Promise.resolve({ ok: true }); }
	};
	let toErr = null;
	try { await exported.runBgJob('preview_subscription', {}, { pollMs: 5, timeoutMs: 1, cancelOnTimeout: true }); }
	catch (e) { toErr = e; }
	assert.ok(toErr && toErr.timedOut === true, 'timedOut flag expected');
	assert.strictEqual(cancelCalls, 1, 'job_cancel called on cancellable timeout');

	// 5. Timeout with cancellable === false does NOT cancel during save/commit phase
	cancelCalls = 0;
	mockRpc = {
		job_start: () => Promise.resolve({ ok: true, id: 'j5' }),
		job_status: () => Promise.resolve({ ok: true, status: 'running', phase: 'save', cancellable: false }),
		job_cancel: () => { cancelCalls++; return Promise.resolve({ ok: true }); }
	};
	let toErr2 = null;
	try { await exported.runBgJob('update_subscription', {}, { pollMs: 5, timeoutMs: 1, cancelOnTimeout: true }); }
	catch (e) { toErr2 = e; }
	assert.ok(toErr2 && toErr2.timedOut === true, 'timedOut flag expected');
	assert.strictEqual(cancelCalls, 0, 'job_cancel skipped when cancellable === false');

	console.log('test_sub_ui.js: all assertions passed');
})().catch((e) => {
	console.error(e);
	process.exit(1);
});

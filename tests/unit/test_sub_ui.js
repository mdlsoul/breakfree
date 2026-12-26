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
const sandbox = {
	console,
	setTimeout,
	clearTimeout,
	E: () => ({}),
	L: { url: (...p) => '/' + p.join('/'), resource: (p) => '/res/' + p },
	window: { sessionStorage: { getItem: () => null, setItem: () => { stored++; } } },
	document: { head: null, querySelector: () => null },
	rpc: { declare: () => () => Promise.resolve({}) },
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

console.log('test_sub_ui.js: all assertions passed');

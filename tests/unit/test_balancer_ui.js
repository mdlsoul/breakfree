'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

// Minimal LuCI harness: E() builds plain objects, so the tests can read the rows
const src = fs.readFileSync(
	path.join(__dirname, '../../luci-app-breakfree/htdocs/luci-static/resources/breakfree/common.js'),
	'utf8'
);
let bf = null;
vm.runInNewContext(`
String.prototype.format = function(...args) { let i = 0; return this.replace(/%[sd]/g, () => String(args[i++])); };
(function(){\n` + src.replace(/^'require[^']*';\s*/gm, '') + '\n})()', {
	console, setTimeout, clearTimeout,
	_: (s) => (s === 'Timeout' ? 'Timeout (translated)' : s),
	E: (tag, attrs, children) => ({ attrs: attrs || {}, children: [].concat(children || []) }),
	L: { url: (...p) => p.join('/'), resource: (p) => p },
	window: { sessionStorage: { getItem: () => null, setItem: () => {} } },
	document: { head: null, querySelector: () => null, createTextNode: (s) => String(s) },
	rpc: { declare: () => () => Promise.resolve({}) },
	dom: { content: () => {} },
	baseclass: { extend: (o) => { bf = o; return o; } }
});

const textOf = (n) => (n?.children ? n.children.map(textOf).join(' ') : String(n ?? ''));
const render = (members, opts) => bf.renderBalancerMembers(members, { label: (m) => 'Node ' + m, ...opts }).children;
const lines = (rows) => rows.map((r) => textOf(r).replace(/\s+/g, ' ').trim());
const active = (rows) => lines(rows.filter((r) => /bf-bal-member-active/.test(r.attrs.class)));
const result = (strategy, target, oks) => ({
	strategy,
	healthy: Object.values(oks).filter(Boolean).length,
	active_member: target ? { target, rtt_ms: oks[target] } : null,
	members: Object.entries(oks).map(([ t, ms ]) => ({ target: t, ok: !!ms, rtt_ms: ms, error: ms ? null : 'Timeout' }))
});

// Before a test: names only, no button for three nodes
assert.deepStrictEqual(lines(render([ 'a', 'b', 'c' ], {})), [ 'Node a', 'Node b', 'Node c' ]);

// More than three nodes: short list with a button, full list after a click
const five = [ 'a', 'b', 'c', 'd', 'e' ];
let rows = render(five, {});
assert.deepStrictEqual(lines(rows), [ 'Node a', 'Node b', 'Node c', '▸ 2 more' ]);
assert.strictEqual(rows[3].attrs['aria-expanded'], 'false');
rows = render(five, { expanded: true });
assert.strictEqual(rows.length, 6);
assert.strictEqual(lines(rows)[5], '▾ Show less');

// Results stand beside each node, the active one is marked
rows = render([ 'a', 'b' ], { res: result('failover', 'b', { a: null, b: 40 }) });
assert.deepStrictEqual(lines(rows), [ 'Node a Timeout (translated)', 'Node b 40 ms Active node' ]);
assert.strictEqual(active(rows).length, 1);

// An active node below the cut stays visible in the short list
rows = render(five, { res: result('lowest_latency', 'e', { a: 90, b: 80, c: 70, d: 60, e: 50 }) });
assert.deepStrictEqual(lines(rows).slice(2), [ 'Node c 70 ms', 'Node e 50 ms Active node', '▸ 1 more' ]);

// Four nodes with the active one last: all are visible, so there is no button
rows = render([ 'a', 'b', 'c', 'd' ], { res: result('failover', 'd', { a: null, b: null, c: null, d: 50 }) });
assert.strictEqual(rows.length, 4);
assert.deepStrictEqual(active(rows), [ 'Node d 50 ms Active node' ]);

// Latency colors
rows = render([ 'a', 'b', 'c' ], { res: result('failover', 'a', { a: 149, b: 150, c: 350 }) });
assert.deepStrictEqual(rows.map((r) => r.children[1].attrs.class.split(' ').pop()), [ 'bf-ms-ok', 'bf-ms-warn', 'bf-ms-bad' ]);

// The button calls onToggle once and moves the focus to the new button at the same place
{
	let toggled = 0, focused = null, focusOpts = null;
	const button = (name) => ({ focus: (o) => { focused = name; focusOpts = o; } });
	let shown = [ button('old 0'), button('old 1') ];
	const root = { querySelectorAll: () => shown };
	const clicked = shown[1];
	clicked.closest = () => root;
	render(five, { onToggle: () => { toggled++; shown = [ button('new 0'), button('new 1') ]; } })[3]
		.attrs.click({ currentTarget: clicked });
	assert.strictEqual(toggled, 1);
	assert.strictEqual(focused, 'new 1');
	assert.strictEqual(focusOpts?.preventScroll, true); // A long list must not jump to its end
}

// No active node: load balance (the backend still returns the fastest one), or nothing healthy
assert.deepStrictEqual(active(render([ 'a', 'b' ], { res: result('load_balance', 'a', { a: 10, b: 20 }) })), []);
assert.deepStrictEqual(active(render([ 'a' ], { res: result('failover', null, { a: null }) })), []);
assert.deepStrictEqual(active(render([ 'a' ], { res: { ok: false, error: 'x' } })), []);

assert.deepStrictEqual(lines(render([], {})), [ 'No matching nodes, traffic blocked' ]);

console.log('balancer member list tests passed');

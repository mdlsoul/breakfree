'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const commonSrc = fs.readFileSync(
	path.join(__dirname, '../../luci-app-breakfree/htdocs/luci-static/resources/breakfree/common.js'),
	'utf8'
);

function makeHarness(opts) {
	opts = opts || {};
	const store = new Map();
	let storageThrows = Boolean(opts.storageThrows);
	let viewPerm = opts.viewPerm !== undefined ? opts.viewPerm : true;
	let bf = null;

	const sandbox = {
		console,
		setTimeout,
		clearTimeout,
		_: (s) => String(s),
		E: (tag, attrs, children) => ({
			tag,
			attrs: attrs || {},
			children: [].concat(children || [])
		}),
		L: {
			url: (...p) => '/' + p.join('/'),
			resource: (p) => '/res/' + p,
			hasViewPermission: () => viewPerm
		},
		window: {
			sessionStorage: {
				getItem: (k) => {
					if (storageThrows) throw new Error('storage blocked');
					return store.has(k) ? store.get(k) : null;
				},
				setItem: (k, v) => {
					if (storageThrows) throw new Error('storage blocked');
					store.set(k, String(v));
				},
				removeItem: (k) => {
					if (storageThrows) throw new Error('storage blocked');
					store.delete(k);
				}
			}
		},
		document: {
			head: null,
			querySelector: () => null,
			createTextNode: (s) => ({ textNode: true, value: String(s) })
		},
		rpc: { declare: () => () => Promise.resolve({}) },
		dom: { content: () => {} },
		baseclass: { extend: (o) => { bf = o; return o; } }
	};

	const wrapped = `
String.prototype.format = function(...args) {
	let i = 0;
	return this.replace(/%[sd]/g, (m) => {
		const v = args[i++];
		return m === '%d' ? String(Number(v)) : String(v);
	});
};
(function(){\n` + commonSrc.replace(/^'require[^']*';\s*/gm, '') + '\n})()';

	vm.runInNewContext(wrapped, sandbox);
	return {
		bf,
		store,
		setStorageThrows: (v) => { storageThrows = Boolean(v); },
		setViewPerm: (v) => { viewPerm = v; }
	};
}

function collectNodes(node, pred, out) {
	out = out || [];
	if (!node || typeof node !== 'object') return out;
	if (pred(node)) out.push(node);
	if (Array.isArray(node.children)) {
		for (const c of node.children) collectNodes(c, pred, out);
	}
	return out;
}

function textOf(node) {
	if (!node) return '';
	if (node.textNode) return node.value;
	if (Array.isArray(node.children)) return node.children.map(textOf).join(' ');
	return String(node);
}

function plain(v) {
	return v === undefined ? undefined : JSON.parse(JSON.stringify(v));
}

function assertDeep(actual, expected, msg) {
	assert.deepStrictEqual(plain(actual), expected, msg);
}

const { bf, store, setStorageThrows, setViewPerm } = makeHarness();

// 1. Activity age and snapshot time formatting
assert.strictEqual(bf.formatActiveDeviceAge(null), '');
assert.strictEqual(bf.formatActiveDeviceAge(undefined), '');
assert.strictEqual(bf.formatActiveDeviceAge(''), '');
assert.strictEqual(bf.formatActiveDeviceAge(-1), '');
assert.strictEqual(bf.formatActiveDeviceAge(NaN), '');
assert.strictEqual(bf.formatActiveDeviceAge(0), 'Just now');
assert.strictEqual(bf.formatActiveDeviceAge(14), 'Just now');
assert.strictEqual(bf.formatActiveDeviceAge(15), '15 s ago');
assert.strictEqual(bf.formatActiveDeviceAge(59), '59 s ago');
assert.strictEqual(bf.formatActiveDeviceAge(60), '1 min ago');
assert.strictEqual(bf.formatActiveDeviceAge(119), '1 min ago');
assert.strictEqual(bf.formatActiveDeviceAge(120), '2 min ago');
assert.strictEqual(bf.formatActiveDeviceAge(299), '4 min ago');
assert.strictEqual(bf.formatActiveDeviceAge(300), '5 min ago');

assert.strictEqual(bf.formatSnapshotTime(new Date(2026, 0, 2, 3, 4, 5)), '03:04:05');
assert.strictEqual(bf.formatSnapshotTime(new Date(2026, 0, 2, 23, 59, 58)), '23:59:58');

// 2. Identity fallback priority & address deduplication
{
	// Hostname wins over exact rule name, IPv4, IPv6, MAC
	const id1 = bf.activeDeviceIdentity({
		mac: '02:00:00:00:00:01',
		hostname: 'work-laptop',
		ipv4: [ '192.168.1.42', '192.168.1.42' ],
		ipv6: [ '2001:db8::42', '2001:DB8::42' ],
		rule: { match_type: 'mac', name: 'Rule Name' }
	});
	assert.strictEqual(id1.title, 'work-laptop');
	assert.strictEqual(id1.titleIsMac, false);
	assertDeep(id1.displayAddrs, [ '192.168.1.42', '2001:db8::42' ]);
	assert.strictEqual(id1.showMacLine, true);

	// Exact MAC rule name wins when hostname is empty
	const id2 = bf.activeDeviceIdentity({
		mac: '02:00:00:00:00:02',
		hostname: '',
		ipv4: [ '192.168.1.43' ],
		ipv6: [],
		rule: { match_type: 'mac', name: 'Apple TV' }
	});
	assert.strictEqual(id2.title, 'Apple TV');
	assertDeep(id2.displayAddrs, [ '192.168.1.43' ]);
	assert.strictEqual(id2.showMacLine, true);

	// Exact IP rule name wins when hostname is empty
	const id3 = bf.activeDeviceIdentity({
		mac: '02:00:00:00:00:03',
		hostname: '',
		ipv4: [ '192.168.1.44' ],
		ipv6: [],
		rule: { match_type: 'ip', name: 'Console' }
	});
	assert.strictEqual(id3.title, 'Console');
	assertDeep(id3.displayAddrs, [ '192.168.1.44' ]);
	assert.strictEqual(id3.showMacLine, true);

	// Subnet (CIDR) rule name is NEVER used as device identity; first IPv4 becomes title and is not repeated
	const id4 = bf.activeDeviceIdentity({
		mac: '02:00:00:00:00:04',
		hostname: '',
		ipv4: [ '192.168.2.15', '192.168.2.16' ],
		ipv6: [ '2001:db8::15' ],
		rule: { match_type: 'cidr', name: 'Guest VLAN', target: '192.168.2.0/24' }
	});
	assert.strictEqual(id4.title, '192.168.2.15');
	assertDeep(id4.displayAddrs, [ '192.168.2.16', '2001:db8::15' ]);
	assert.strictEqual(id4.showMacLine, true);

	// First IPv6 when no hostname, no exact rule, no IPv4; title IPv6 is not repeated
	const id5 = bf.activeDeviceIdentity({
		mac: '02:00:00:00:00:05',
		hostname: '',
		ipv4: [],
		ipv6: [ '2001:db8::50', '2001:db8::51' ],
		rule: null
	});
	assert.strictEqual(id5.title, '2001:db8::50');
	assertDeep(id5.displayAddrs, [ '2001:db8::51' ]);
	assert.strictEqual(id5.showMacLine, true);

	// MAC fallback when nothing else exists -> MAC appears once with bf-mono
	const id6 = bf.activeDeviceIdentity({
		mac: 'AA:BB:CC:DD:EE:FF',
		hostname: '',
		ipv4: [],
		ipv6: [],
		rule: null
	});
	assert.strictEqual(id6.title, 'aa:bb:cc:dd:ee:ff');
	assert.strictEqual(id6.titleIsMac, true);
	assert.strictEqual(id6.showMacLine, false);
	assertDeep(id6.displayAddrs, []);

	// Exact MAC rule whose name equals the MAC still shows MAC only once
	const id7 = bf.activeDeviceIdentity({
		mac: '02:00:00:00:00:07',
		hostname: '',
		ipv4: [ '192.168.1.77' ],
		ipv6: [],
		rule: { match_type: 'mac', name: '02:00:00:00:00:07', target: '02:00:00:00:00:07' }
	});
	assert.strictEqual(id7.title, '02:00:00:00:00:07');
	assert.strictEqual(id7.titleIsMac, true);
	assert.strictEqual(id7.showMacLine, false);
}

// 3. Literal rendering of hostile hostnames & address "+N more" expansion
{
	const hostile = '<img src=x onerror=alert(1)><b>"quoted"</b>';
	const row = bf.renderActiveDeviceRow({
		mac: '02:00:00:00:00:10',
		hostname: hostile,
		ipv4: [ '192.168.1.10', '192.168.1.11' ],
		ipv6: [ '2001:db8::10', '2001:db8::11' ],
		age_s: 12,
		rule: null,
		mixed: false
	}, { rulesKnown: true, canEdit: true, expanded: false });

	const titleEl = collectNodes(row, (n) => n.attrs?.class?.includes('bf-item-title'))[0];
	assert.ok(titleEl, 'title element rendered');
	assert.strictEqual(titleEl.children.length, 1);
	assert.strictEqual(titleEl.children[0].textNode, true, 'hostile hostname rendered via createTextNode');
	assert.strictEqual(titleEl.children[0].value, hostile);

	// Only 2 of 4 addresses shown initially + renderMoreButton showing "2 more"
	const monoSubs = collectNodes(row, (n) => n.attrs?.class === 'bf-item-sub bf-mono');
	assert.deepStrictEqual(monoSubs.map((n) => textOf(n)), [ '192.168.1.10', '192.168.1.11', '02:00:00:00:00:10' ]);
	const moreBtn = collectNodes(row, (n) => n.attrs?.class?.includes('bf-bal-more'))[0];
	assert.ok(moreBtn, 'more addresses button rendered');
	assert.ok(textOf(moreBtn).includes('2 more'));

	// Expanded shows all 4 addresses + MAC once + Show less
	const rowExp = bf.renderActiveDeviceRow({
		mac: '02:00:00:00:00:10',
		hostname: hostile,
		ipv4: [ '192.168.1.10', '192.168.1.11' ],
		ipv6: [ '2001:db8::10', '2001:db8::11' ],
		age_s: 12,
		rule: null,
		mixed: false
	}, { rulesKnown: true, canEdit: true, expanded: true });
	const monoExp = collectNodes(rowExp, (n) => n.attrs?.class === 'bf-item-sub bf-mono');
	assert.deepStrictEqual(monoExp.map((n) => textOf(n)), [
		'192.168.1.10', '192.168.1.11', '2001:db8::10', '2001:db8::11', '02:00:00:00:00:10'
	]);
	const lessBtn = collectNodes(rowExp, (n) => n.attrs?.class?.includes('bf-bal-more'))[0];
	assert.ok(textOf(lessBtn).includes('Show less'));

	// MAC-only fallback row renders MAC once inside bf-item-title bf-mono
	const macOnlyRow = bf.renderActiveDeviceRow({
		mac: '02:00:00:00:00:99',
		hostname: '',
		ipv4: [],
		ipv6: [],
		age_s: null,
		rule: null,
		mixed: false
	}, { rulesKnown: true, canEdit: true });
	const macNodes = collectNodes(macOnlyRow, (n) => n.textNode && n.value === '02:00:00:00:00:99');
	assert.strictEqual(macNodes.length, 1, 'MAC rendered exactly once');
	const macTitle = collectNodes(macOnlyRow, (n) => n.attrs?.class === 'bf-item-title bf-mono')[0];
	assert.ok(macTitle, 'MAC title uses bf-mono');
	const midEl = collectNodes(macOnlyRow, (n) => n.attrs?.class === 'bf-item-mid')[0];
	assert.strictEqual(midEl.children.length, 0, 'unknown age with no rule leaves mid empty');
}

// 4. Rule badges, details & action selection across all 5 states
{
	// None -> no badge, Add rule
	const pNone = bf.activeDeviceRulePresentation({ mac: '02:00:00:00:00:01', rule: null, mixed: false }, true, true);
	assert.strictEqual(pNone.badge, null);
	assertDeep(pNone.action, { kind: 'add', label: 'Add rule' });

	// Exact MAC proxy with restricted ports + distinct rule name
	const pExact = bf.activeDeviceRulePresentation({
		mac: '02:00:00:00:00:01',
		hostname: 'work-laptop',
		rule: {
			id: 'acl_1', name: 'Work rule', match_type: 'mac', target: '02:00:00:00:00:01',
			action: 'proxy', limited_ports: true, fail_closed: false
		},
		mixed: false
	}, true, true);
	assertDeep(pExact.badge, { label: 'Proxy', tone: 'ok' });
	assertDeep(pExact.details, [ 'Work rule', 'Selected ports only' ]);
	assertDeep(pExact.action, {
		kind: 'edit', label: 'Edit rule', sid: 'acl_1', target: '02:00:00:00:00:01', match_type: 'mac'
	});

	// Exact IP direct
	const pDirect = bf.activeDeviceRulePresentation({
		mac: '02:00:00:00:00:02',
		hostname: 'tv',
		rule: {
			id: 'acl_2', name: 'tv', match_type: 'ip', target: '192.168.1.20',
			action: 'direct', limited_ports: false, fail_closed: false
		},
		mixed: false
	}, true, true);
	assertDeep(pDirect.badge, { label: 'Direct', tone: 'neutral' });
	assertDeep(pDirect.details, []);
	assert.strictEqual(pDirect.action.kind, 'edit');

	// Fail-closed proxy rule -> Blocked, no "Selected ports only"
	const pFailClosed = bf.activeDeviceRulePresentation({
		mac: '02:00:00:00:00:03',
		hostname: 'box',
		rule: {
			id: 'acl_3', name: 'Broken Proxy', match_type: 'mac', target: '02:00:00:00:00:03',
			action: 'proxy', limited_ports: true, fail_closed: true
		},
		mixed: false
	}, true, true);
	assertDeep(pFailClosed.badge, { label: 'Blocked', tone: 'bad' });
	assertDeep(pFailClosed.details, [ 'Broken Proxy' ]);
	assert.strictEqual(pFailClosed.action.kind, 'edit');

	// Subnet rule -> Action and subnet badge, View rules (never Edit rule)
	const pSubnet = bf.activeDeviceRulePresentation({
		mac: '02:00:00:00:00:04',
		hostname: 'phone',
		rule: {
			id: 'acl_4', name: 'Guest subnet', match_type: 'cidr', target: '192.168.2.0/24',
			action: 'proxy', limited_ports: true, fail_closed: false
		},
		mixed: false
	}, true, true);
	assertDeep(pSubnet.badge, { label: 'Proxy · 192.168.2.0/24', tone: 'ok' });
	assertDeep(pSubnet.details, [ 'Guest subnet', 'Selected ports only' ]);
	assertDeep(pSubnet.action, { kind: 'view', label: 'View rules' });

	// Different rules across addresses -> Rules vary by address, View rules
	const pMixed = bf.activeDeviceRulePresentation({
		mac: '02:00:00:00:00:05',
		hostname: 'dual',
		rule: null,
		mixed: true
	}, true, true);
	assertDeep(pMixed.badge, { label: 'Rules vary by address', tone: 'warn' });
	assertDeep(pMixed.action, { kind: 'view', label: 'View rules' });

	// Applied rules unavailable -> no badge, View rules
	const pUnk = bf.activeDeviceRulePresentation({
		mac: '02:00:00:00:00:06',
		hostname: 'laptop',
		rule: { id: 'acl_1', match_type: 'mac', action: 'direct' },
		mixed: false
	}, false, true);
	assert.strictEqual(pUnk.badge, null);
	assertDeep(pUnk.action, { kind: 'view', label: 'View rules' });
}

// 5. Read-only access (L.hasViewPermission() === false) omits Add/Edit actions, keeps View rules
{
	setViewPerm(false);
	const roAdd = bf.activeDeviceRulePresentation({ mac: '02:00:00:00:00:01', rule: null, mixed: false }, true);
	assert.strictEqual(roAdd.action, null, 'read-only omits Add rule');

	const roEdit = bf.activeDeviceRulePresentation({
		mac: '02:00:00:00:00:01',
		rule: { id: 'acl_1', name: 'A', match_type: 'mac', target: '02:00:00:00:00:01', action: 'direct' },
		mixed: false
	}, true);
	assert.strictEqual(roEdit.action, null, 'read-only omits Edit rule');

	const roView = bf.activeDeviceRulePresentation({
		mac: '02:00:00:00:00:01',
		rule: { id: 'acl_sub', name: 'Sub', match_type: 'cidr', target: '192.168.1.0/24', action: 'proxy' },
		mixed: false
	}, true);
	assertDeep(roView.action, { kind: 'view', label: 'View rules' }, 'read-only keeps View rules');

	const roRow = bf.renderActiveDeviceRow({ mac: '02:00:00:00:00:01', hostname: 'ro', ipv4: [], ipv6: [], rule: null, mixed: false }, { rulesKnown: true });
	const actEl = collectNodes(roRow, (n) => n.attrs?.class === 'bf-item-actions')[0];
	assert.strictEqual(actEl.children.length, 0, 'read-only row renders no editing button');
	setViewPerm(true);
}

// 6. Handoff intent storage, 60s TTL expiry, one-use consumption, storage failures & resolution
{
	const t0 = 1700000000000;
	assert.strictEqual(bf.writeDeviceIntent({
		kind: 'add', mac: 'AA:BB:CC:DD:EE:01', hostname: 'My Phone', target: 'AA:BB:CC:DD:EE:01'
	}, t0), true);
	assert.ok(store.has(bf.DEVICE_INTENT_KEY));

	// Consumed once at t0 + 60000ms (boundary accepted)
	const got = bf.consumeDeviceIntent(t0 + 60000);
	assertDeep(got, {
		kind: 'add', mac: 'aa:bb:cc:dd:ee:01', hostname: 'My Phone', sid: '', target: 'aa:bb:cc:dd:ee:01', createdAt: t0
	});
	// One-use: removed immediately
	assert.strictEqual(store.has(bf.DEVICE_INTENT_KEY), false);
	assert.strictEqual(bf.consumeDeviceIntent(t0 + 60000), null);

	// Expired (> 60s) rejected and still removed
	bf.writeDeviceIntent({ kind: 'edit', sid: 'acl_1', target: '02:00:00:00:00:01' }, t0);
	assert.strictEqual(bf.consumeDeviceIntent(t0 + 60001), null);
	assert.strictEqual(store.has(bf.DEVICE_INTENT_KEY), false);

	// Storage unavailable falls back cleanly
	setStorageThrows(true);
	assert.strictEqual(bf.writeDeviceIntent({ kind: 'add', mac: '02:00:00:00:00:01' }, t0), false);
	assert.strictEqual(bf.consumeDeviceIntent(t0), null);
	setStorageThrows(false);

	// Resolution: Add deduplicates against existing exact MAC rule, INCLUDING disabled rules
	const acls = [
		{ '.name': 'acl_dis', '.type': 'acl', enabled: '0', match_type: 'mac', target: '02:00:00:00:00:01' },
		{ '.name': 'acl_ip', '.type': 'acl', enabled: '1', match_type: 'ip', target: '192.168.1.42' },
		{ '.name': 'acl_sub', '.type': 'acl', enabled: '1', match_type: 'cidr', target: '192.168.1.0/24' },
		{ '.name': 'rule_1', '.type': 'rule', enabled: '1', target: '02:00:00:00:00:02' }
	];
	assertDeep(
		bf.resolveDeviceIntent({ kind: 'add', mac: '02:00:00:00:00:01', hostname: 'Laptop' }, acls),
		{ action: 'edit', sid: 'acl_dis' }
	);
	assertDeep(
		bf.resolveDeviceIntent({ kind: 'add', mac: '02:00:00:00:00:09', hostname: 'New Box' }, acls),
		{ action: 'add', prefill: { match_type: 'mac', target: '02:00:00:00:00:09', name: 'New Box' } }
	);

	// Resolution: Edit verifies ACL section type, non-subnet, and matching target
	assertDeep(
		bf.resolveDeviceIntent({ kind: 'edit', sid: 'acl_ip', target: '192.168.1.42' }, acls),
		{ action: 'edit', sid: 'acl_ip' }
	);
	assertDeep(
		bf.resolveDeviceIntent({ kind: 'edit', sid: 'acl_ip', target: '192.168.1.99' }, acls),
		{ action: 'none' }
	);
	assertDeep(
		bf.resolveDeviceIntent({ kind: 'edit', sid: 'acl_sub', target: '192.168.1.0/24' }, acls),
		{ action: 'none' }
	);
	assertDeep(
		bf.resolveDeviceIntent({ kind: 'edit', sid: 'rule_1', target: '02:00:00:00:00:02' }, acls),
		{ action: 'none' }
	);
	assertDeep(
		bf.resolveDeviceIntent({ kind: 'edit', sid: 'missing_sid', target: '02:00:00:00:00:01' }, acls),
		{ action: 'none' }
	);
}

console.log('test_active_devices_ui.js: all assertions passed');

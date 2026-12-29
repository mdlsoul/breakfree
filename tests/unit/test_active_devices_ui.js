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

	// MAC-only fallback row renders MAC once inside bf-item-title bf-mono; omits "Profile rules" because IP/CIDR rules could not be checked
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
	assert.strictEqual(midEl.children.length, 0, 'MAC-only device with unknown age omits Profile rules and leaves mid empty');

	// Unmatched device WITH a known IPv4 or IPv6 address shows calm "Profile rules" label
	const ipv4OnlyUnmatched = bf.renderActiveDeviceRow({
		mac: '02:00:00:00:00:95',
		hostname: 'laptop-v4',
		ipv4: [ '192.168.1.50' ],
		ipv6: [],
		age_s: 39,
		rule: null,
		mixed: false
	}, { rulesKnown: true, canEdit: true });
	const v4Mid = collectNodes(ipv4OnlyUnmatched, (n) => n.attrs?.class === 'bf-item-mid')[0];
	assert.strictEqual(v4Mid.children.length, 2, 'IPv4 unmatched device renders Profile rules + age');
	assert.strictEqual(textOf(v4Mid.children[0]), 'Profile rules');
	assert.strictEqual(textOf(v4Mid.children[1]), '39 s ago');

	const ipv6OnlyUnmatched = bf.renderActiveDeviceRow({
		mac: '02:00:00:00:00:94',
		hostname: '',
		ipv4: [],
		ipv6: [ '2001:db8::50' ],
		age_s: null,
		rule: null,
		mixed: false
	}, { rulesKnown: true, canEdit: true });
	const v6Mid = collectNodes(ipv6OnlyUnmatched, (n) => n.attrs?.class === 'bf-item-mid')[0];
	assert.strictEqual(v6Mid.children.length, 1, 'IPv6 unmatched device renders Profile rules even when age is unknown');
	assert.strictEqual(textOf(v6Mid.children[0]), 'Profile rules');

	// Rules unavailable + unknown age leaves mid empty (must NOT show Profile rules)
	const unkRow = bf.renderActiveDeviceRow({
		mac: '02:00:00:00:00:98',
		hostname: '',
		ipv4: [ '192.168.1.98' ],
		ipv6: [],
		age_s: null,
		rule: null,
		mixed: false
	}, { rulesKnown: false, canEdit: true });
	const unkMid = collectNodes(unkRow, (n) => n.attrs?.class === 'bf-item-mid')[0];
	assert.strictEqual(unkMid.children.length, 0, 'rules unavailable with unknown age leaves mid empty');

	// Subnet row keeps short pill and combines CIDR + activity time in subtitle
	const subnetRow = bf.renderActiveDeviceRow({
		mac: '02:00:00:00:00:97',
		hostname: 'guest-phone',
		ipv4: [ '192.168.1.140' ],
		ipv6: [],
		age_s: 65,
		rule: {
			id: 'acl_sub', name: 'Guest VLAN', match_type: 'cidr', target: '192.168.1.128/25',
			action: 'direct', limited_ports: false, fail_closed: false
		},
		mixed: false
	}, { rulesKnown: true, canEdit: true });
	const subMid = collectNodes(subnetRow, (n) => n.attrs?.class === 'bf-item-mid')[0];
	const subPill = collectNodes(subMid, (n) => n.attrs?.class === 'bf-pill')[0];
	assert.strictEqual(textOf(subPill), 'Direct', 'subnet pill stays short without CIDR');
	const subMeta = collectNodes(subMid, (n) => n.attrs?.class === 'bf-item-sub')[0];
	assert.strictEqual(textOf(subMeta), '192.168.1.128/25 · 1 min ago');

	// Exact proxy rule with limited ports combines Selected ports + activity time and omits repeating rule name
	const portsRow = bf.renderActiveDeviceRow({
		mac: '02:00:00:00:00:96',
		hostname: 'work-laptop',
		ipv4: [ '192.168.1.42' ],
		ipv6: [],
		age_s: 5,
		rule: {
			id: 'acl_exact', name: 'Work override', match_type: 'mac', target: '02:00:00:00:00:96',
			action: 'proxy', limited_ports: true, fail_closed: false
		},
		mixed: false
	}, { rulesKnown: true, canEdit: true });
	const portsMid = collectNodes(portsRow, (n) => n.attrs?.class === 'bf-item-mid')[0];
	assert.strictEqual(textOf(collectNodes(portsMid, (n) => n.attrs?.class === 'bf-pill')[0]), 'Proxy');
	assert.strictEqual(textOf(collectNodes(portsMid, (n) => n.attrs?.class === 'bf-item-sub')[0]), 'Selected ports · Just now');
	const editBtn = collectNodes(portsRow, (n) => n.tag === 'button' && n.attrs?.class?.includes('bf-btn-sm'))[0];
	assert.strictEqual(textOf(editBtn), 'Edit rule');
	assert.strictEqual(editBtn.attrs['aria-label'], 'Edit rule for work-laptop');
}

// 4. Rule badges, details & action selection across all 5 states
{
	// None with known IP -> calm Profile rules status label, no pill badge, Add rule
	const pNone = bf.activeDeviceRulePresentation({
		mac: '02:00:00:00:00:01', hostname: 'MacBook-Pro', ipv4: [ '192.168.1.21' ], ipv6: [], rule: null, mixed: false
	}, true, true);
	assert.strictEqual(pNone.badge, null);
	assert.strictEqual(pNone.statusLabel, 'Profile rules');
	assertDeep(pNone.details, []);
	assertDeep(pNone.action, { kind: 'add', label: 'Add rule', ariaLabel: 'Add rule for MacBook-Pro' });

	// None without any discovered IP (MAC-only) -> empty statusLabel (IP/CIDR rules could not be checked), Add rule
	const pMacOnly = bf.activeDeviceRulePresentation({
		mac: '02:00:00:00:00:01', hostname: 'Unknown-Host', ipv4: [], ipv6: [], rule: null, mixed: false
	}, true, true);
	assert.strictEqual(pMacOnly.badge, null);
	assert.strictEqual(pMacOnly.statusLabel, '');
	assertDeep(pMacOnly.action, { kind: 'add', label: 'Add rule', ariaLabel: 'Add rule for Unknown-Host' });

	// Exact MAC proxy with restricted ports -> short Proxy pill, Selected ports detail (rule name omitted), Edit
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
	assert.strictEqual(pExact.statusLabel, '');
	assertDeep(pExact.details, [ 'Selected ports' ]);
	assertDeep(pExact.action, {
		kind: 'edit', label: 'Edit rule', ariaLabel: 'Edit rule for work-laptop',
		sid: 'acl_1', target: '02:00:00:00:00:01', match_type: 'mac'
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
	assert.strictEqual(pDirect.action.label, 'Edit rule');

	// Fail-closed proxy rule -> Blocked, no "Selected ports", rule name omitted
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
	assertDeep(pFailClosed.details, []);
	assert.strictEqual(pFailClosed.action.kind, 'edit');

	// Subnet rule -> short action pill, CIDR + Selected ports in details, View rules (never Edit)
	const pSubnet = bf.activeDeviceRulePresentation({
		mac: '02:00:00:00:00:04',
		hostname: 'phone',
		rule: {
			id: 'acl_4', name: 'Guest subnet', match_type: 'cidr', target: '192.168.2.0/24',
			action: 'proxy', limited_ports: true, fail_closed: false
		},
		mixed: false
	}, true, true);
	assertDeep(pSubnet.badge, { label: 'Proxy', tone: 'ok' });
	assert.strictEqual(pSubnet.statusLabel, '');
	assertDeep(pSubnet.details, [ '192.168.2.0/24', 'Selected ports' ]);
	assertDeep(pSubnet.action, { kind: 'view', label: 'View rules', ariaLabel: 'View rules: phone' });

	// Different rules across addresses -> Rules vary by address, View rules
	const pMixed = bf.activeDeviceRulePresentation({
		mac: '02:00:00:00:00:05',
		hostname: 'dual',
		rule: null,
		mixed: true
	}, true, true);
	assertDeep(pMixed.badge, { label: 'Rules vary by address', tone: 'warn' });
	assert.strictEqual(pMixed.statusLabel, '');
	assertDeep(pMixed.action, { kind: 'view', label: 'View rules', ariaLabel: 'View rules: dual' });

	// Applied rules unavailable -> no badge, no Profile rules, View rules
	const pUnk = bf.activeDeviceRulePresentation({
		mac: '02:00:00:00:00:06',
		hostname: 'laptop',
		rule: { id: 'acl_1', match_type: 'mac', action: 'direct' },
		mixed: false
	}, false, true);
	assert.strictEqual(pUnk.badge, null);
	assert.strictEqual(pUnk.statusLabel, '');
	assertDeep(pUnk.action, { kind: 'view', label: 'View rules', ariaLabel: 'View rules: laptop' });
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
	assertDeep(roView.action, { kind: 'view', label: 'View rules', ariaLabel: 'View rules: 02:00:00:00:00:01' }, 'read-only keeps View rules');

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

// 7. status.js modal focus preservation across Refresh and Show more (ensuring LuCI Escape works)
(async () => {
	const statusSrc = fs.readFileSync(
		path.join(__dirname, '../../luci-app-breakfree/htdocs/luci-static/resources/view/breakfree/status.js'),
		'utf8'
	);

	class MockNode {
		constructor(tag, attrs, children) {
			this.tag = tag;
			this.tagName = String(tag || '').toUpperCase();
			this.attrs = {};
			this.children = [];
			this.parentNode = null;
			this.style = {};
			this.listeners = {};
			this._disabled = false;
			this.hidden = false;
			this._textContent = '';
			this.classList = {
				add: (...cs) => {
					const cur = new Set(String(this.attrs.class || '').split(/\s+/).filter(Boolean));
					for (const c of cs) cur.add(c);
					this.attrs.class = Array.from(cur).join(' ');
				},
				remove: (...cs) => {
					const cur = new Set(String(this.attrs.class || '').split(/\s+/).filter(Boolean));
					for (const c of cs) cur.delete(c);
					this.attrs.class = Array.from(cur).join(' ');
				},
				contains: (c) => String(this.attrs.class || '').split(/\s+/).includes(c)
			};
			if (attrs) {
				for (const [ k, v ] of Object.entries(attrs)) {
					if (v == null) continue;
					if (k === 'click' && typeof v === 'function') this.addEventListener('click', v);
					else if (k === 'disabled') this._disabled = Boolean(v);
					else if (k === 'hidden') this.hidden = Boolean(v);
					else this.attrs[k] = String(v);
				}
			}
			for (const ch of [].concat(children || [])) {
				if (ch != null) this.appendChild(ch);
			}
		}
		get isConnected() {
			let cur = this;
			while (cur) {
				if (cur === doc.body) return true;
				cur = cur.parentNode;
			}
			return false;
		}
		get disabled() { return this._disabled; }
		set disabled(v) {
			this._disabled = Boolean(v);
			// Real browsers blur a focused element when it becomes disabled
			if (this._disabled && doc.activeElement === this)
				doc.activeElement = doc.body;
		}
		get textContent() {
			if (this.children.length) return this.children.map((c) => c.textNode ? c.value : c.textContent).join('');
			return this._textContent;
		}
		set textContent(v) {
			this.children = [];
			this._textContent = String(v ?? '');
		}
		appendChild(child) {
			if (child && typeof child === 'object') {
				if (child.parentNode) child.parentNode.removeChild(child);
				child.parentNode = this;
			}
			this.children.push(child);
			return child;
		}
		removeChild(child) {
			const idx = this.children.indexOf(child);
			if (idx >= 0) {
				this.children.splice(idx, 1);
				if (child && typeof child === 'object') {
					if (child === doc.activeElement || (typeof child.contains === 'function' && child.contains(doc.activeElement)))
						doc.activeElement = doc.body;
					child.parentNode = null;
				}
			}
		}
		contains(other) {
			let cur = other;
			while (cur) {
				if (cur === this) return true;
				cur = cur.parentNode;
			}
			return false;
		}
		setAttribute(k, v) { this.attrs[k] = String(v); }
		getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }
		hasAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k); }
		removeAttribute(k) { delete this.attrs[k]; }
		addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); }
		focus() {
			if (!this._disabled)
				doc.activeElement = this;
		}
		click() {
			if (this._disabled) return;
			this.focus();
			for (const fn of (this.listeners.click || []))
				fn({ currentTarget: this, target: this, preventDefault: () => {} });
		}
		closest(sel) {
			let cur = this;
			while (cur) {
				if (matchesSel(cur, sel)) return cur;
				cur = cur.parentNode;
			}
			return null;
		}
		querySelectorAll(sel) {
			const out = [];
			const walk = (n) => {
				for (const c of (n.children || [])) {
					if (c && !c.textNode) {
						if (matchesSel(c, sel)) out.push(c);
						walk(c);
					}
				}
			};
			walk(this);
			return out;
		}
		querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
	}

	function matchesSel(node, sel) {
		for (const part of sel.split(',').map((s) => s.trim())) {
			const m = part.match(/^([a-z0-9]*)((?:\.[A-Za-z0-9_-]+)*)$/i);
			if (!m) continue;
			if (m[1] && node.tag.toLowerCase() !== m[1].toLowerCase()) continue;
			const cls = m[2] ? m[2].slice(1).split('.') : [];
			if (cls.every((c) => node.classList.contains(c))) return true;
		}
		return false;
	}

	const doc = {
		body: null,
		activeElement: null,
		head: null,
		createTextNode: (s) => ({ textNode: true, value: String(s), parentNode: null }),
		addEventListener: () => {},
		removeEventListener: () => {},
		querySelectorAll: () => [],
		querySelector: () => null
	};
	doc.body = new MockNode('body');
	doc.activeElement = doc.body;
	const modalOverlay = new MockNode('div', { id: 'modal_overlay', tabindex: '-1' });
	const modalDlg = new MockNode('div', { class: 'modal' });
	modalOverlay.appendChild(modalDlg);
	doc.body.appendChild(modalOverlay);

	const domMock = {
		content: (node, kids) => {
			while (node.children.length) node.removeChild(node.children[0]);
			for (const c of [].concat(kids || [])) {
				if (c != null) node.appendChild(c);
			}
		}
	};
	const uiMock = {
		showModal: (title, kids, ...classes) => {
			modalDlg.attrs.class = [ 'modal', ...classes ].join(' ');
			domMock.content(modalDlg, [ new MockNode('h4', {}, [ doc.createTextNode(title) ]), ...[].concat(kids || []) ]);
			doc.body.classList.add('modal-overlay-active');
			modalOverlay.focus();
			return modalDlg;
		},
		hideModal: () => {
			doc.body.classList.remove('modal-overlay-active');
		}
	};

	// Simulates LuCI ui.js cancelModal attached on #modal_overlay (fires ONLY when focus is inside modalOverlay)
	const pressEscape = () => {
		if (!modalOverlay.contains(doc.activeElement))
			return false;
		const rightDiv = modalOverlay.querySelector('.right');
		const btn = rightDiv ? rightDiv.querySelector('button') : null;
		if (btn) {
			btn.click();
			return true;
		}
		return false;
	};

	const makeDevices = (count) => Array.from({ length: count }, (_, i) => ({
		mac: `02:00:00:00:${String(Math.floor(i / 256)).padStart(2, '0')}:${String(i % 256).padStart(2, '0')}`,
		hostname: `dev-${i + 1}`,
		ipv4: [ `192.168.1.${(i % 250) + 2}` ],
		ipv6: [],
		age_s: i,
		rule: null,
		mixed: false
	}));

	let pendingResolve = null;
	let rpcCalls = 0;
	let nextDevices = makeDevices(60);
	const bfMock = Object.assign({}, bf, {
		loadCss: () => {},
		callPackagesStatus: () => Promise.resolve({ ok: false }),
		callStatus: () => Promise.resolve({}),
		callStatusLive: () => Promise.resolve({}),
		callActiveDevices: () => {
			rpcCalls++;
			return new Promise((resolve) => { pendingResolve = resolve; });
		},
		createPendingBar: () => ({ el: new MockNode('div'), refresh: () => Promise.resolve(0), rollback: { refresh: () => {} } }),
		feedback: () => new MockNode('div'),
		kv: () => new MockNode('dl'),
		section: (_t, kids) => new MockNode('section', {}, kids),
		dot: (lbl) => new MockNode('span', {}, [ doc.createTextNode(lbl) ]),
		computeHealth: () => ({ tone: 'ok', sub: '', showSub: false }),
		computeUsedNodes: () => ({}),
		filterOverviewWarnings: () => [],
		pollVisible: () => {},
		text: (s) => doc.createTextNode(s == null ? '' : String(s)),
		renderActiveDeviceRow: (dev) => new MockNode('div', { class: 'bf-item-wrap' }, [
			new MockNode('div', { class: 'bf-item bf-item-no-check' }, [ doc.createTextNode(dev.hostname || dev.mac) ])
		])
	});

	let viewDef = null;
	const statusSandbox = {
		console, setTimeout, clearTimeout,
		_: (s) => String(s),
		E: (tag, attrs, kids) => new MockNode(tag, attrs, kids),
		L: { url: (...p) => '/' + p.join('/'), resource: (p) => '/res/' + p, hasViewPermission: () => true },
		window: { innerWidth: 1280, location: { href: '' }, addEventListener: () => {} },
		document: doc,
		rpc: { declare: () => () => Promise.resolve({}) },
		poll: { add: () => {} },
		dom: domMock,
		uci: { get: () => null, sections: () => [], load: () => Promise.resolve() },
		ui: uiMock,
		bf: bfMock,
		view: { extend: (o) => { viewDef = o; return o; } }
	};

	const statusWrapped = `
String.prototype.format = function(...args) {
	let i = 0;
	return this.replace(/%[sd]/g, (m) => {
		const v = args[i++];
		return m === '%d' ? String(Number(v)) : String(v);
	});
};
(function(){\n` + statusSrc.replace(/^'require[^']*';\s*/gm, '') + '\n})()';
	vm.runInNewContext(statusWrapped, statusSandbox);

	const rootEl = viewDef.render([ {
		live: {
			proxy: { up: true, core: 'xray', uptime_sec: 120, connections: { total: 2, tcp: 2, udp: 0 } },
			counters: { ok: true, active_devices: 60, tproxy_bytes: 100, tproxy_up_bytes: 40, tproxy_down_bytes: 60, blocked_packets: 0 },
			killswitch: { enabled: true, active: true, mode: 'per_service' },
			memory: { rss_kb: 1024, available_kb: 2048, total_kb: 4096 },
			active_profile: 'selective'
		},
		status: { errors: [], warnings: [], rules: [] },
		profiles: [ { id: 'selective', name: 'Selective', default_action: 'direct' } ],
		nodes: [],
		balancers: []
	} ]);
	doc.body.appendChild(rootEl);

	const devBtn = rootEl.querySelector('button.bf-stat-val.bf-stat-btn');
	assert.ok(devBtn && !devBtn.disabled, 'Active devices count button enabled');
	assert.strictEqual(devBtn.getAttribute('aria-haspopup'), 'dialog');
	assert.strictEqual(devBtn.getAttribute('aria-label'), 'View active devices');
	const chev = devBtn.querySelector('.bf-stat-chevron');
	assert.ok(chev && !chev.hidden && chev.getAttribute('aria-hidden') === 'true', 'chevron visible and aria-hidden');

	// Open modal and resolve initial 60-device load
	devBtn.click();
	assert.strictEqual(doc.body.classList.contains('modal-overlay-active'), true, 'modal opened');
	assert.strictEqual(doc.activeElement, modalDlg, 'dialog focused on open');
	pendingResolve({ ok: true, rules_known: true, devices: nextDevices });
	await Promise.resolve();
	await Promise.resolve();

	// Refresh keeps focus on Refresh button (via aria-disabled, NOT disabled), ignores second click while loading
	const refreshBtn = modalDlg.querySelectorAll('button').find((b) => b.textContent === 'Refresh');
	assert.ok(refreshBtn, 'Refresh button found');
	refreshBtn.click();
	assert.strictEqual(rpcCalls, 2, 'Refresh triggered RPC');
	assert.strictEqual(refreshBtn.disabled, false, 'Refresh stays natively focusable while loading');
	assert.strictEqual(refreshBtn.getAttribute('aria-disabled'), 'true', 'Refresh marks aria-disabled=true while loading');
	assert.strictEqual(doc.activeElement, refreshBtn, 'Focus stays on Refresh while loading (not dropped to body)');
	refreshBtn.click();
	assert.strictEqual(rpcCalls, 2, 'Re-entrant Refresh click ignored while loading');
	pendingResolve({ ok: true, rules_known: true, devices: nextDevices });
	await Promise.resolve();
	await Promise.resolve();
	assert.strictEqual(refreshBtn.getAttribute('aria-disabled'), 'false', 'Refresh clears aria-disabled after load');
	assert.ok(modalOverlay.contains(doc.activeElement), 'Focus remains inside modal after Refresh resolves');

	// Show more (25 -> 50): detached button hands focus to the new Show more button
	const showMore1 = modalDlg.querySelectorAll('button').find((b) => b.textContent === 'Show more');
	assert.ok(showMore1, 'Show more button present for 60 devices');
	showMore1.click();
	assert.strictEqual(modalDlg.querySelectorAll('.bf-item-wrap').length, 50, 'Show more expanded to 50 rows');
	const showMore2 = modalDlg.querySelectorAll('button').find((b) => b.textContent === 'Show more');
	assert.ok(showMore2 && showMore2 !== showMore1, 'New Show more button rendered');
	assert.strictEqual(doc.activeElement, showMore2, 'Focus moved to new Show more button');

	// Show more (50 -> 60): button disappears, focus returns to modalDlg (NOT document.body!)
	showMore2.click();
	assert.strictEqual(modalDlg.querySelectorAll('.bf-item-wrap').length, 60, 'Show more expanded to all 60 rows');
	assert.strictEqual(modalDlg.querySelectorAll('button').find((b) => b.textContent === 'Show more'), undefined, 'Show more removed');
	assert.strictEqual(doc.activeElement, modalDlg, 'Focus restored to dialog when Show more disappears');

	// Escape works after Refresh + Show more and restores focus to the count button
	assert.strictEqual(pressEscape(), true, 'Escape dismissed modal via #modal_overlay');
	assert.strictEqual(doc.body.classList.contains('modal-overlay-active'), false, 'modal hidden after Escape');
	assert.strictEqual(doc.activeElement, devBtn, 'focus restored to Active devices count button');

	console.log('test_active_devices_ui.js: all assertions passed');
})().catch((e) => {
	console.error(e);
	process.exit(1);
});

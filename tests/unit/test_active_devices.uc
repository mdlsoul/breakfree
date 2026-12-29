#!/usr/bin/ucode -S
// Unit fixtures for active_devices parsing, CIDR/ACL resolution, sorting,
// accepted-guard verification, and boundary-safe MAC redaction.

'use strict';

import * as fs from 'fs';

const LIB = getenv('BREAKFREE_LIB') || '/usr/share/breakfree';
const load = loadfile(`${LIB}/load.uc`)();
const st = load('status');
const red = load('redact');

function assert_eq(actual, expected, msg) {
	if (actual !== expected) {
		fs.stderr.write(`FAIL: ${msg}: expected ${sprintf('%J', expected)}, got ${sprintf('%J', actual)}\n`);
		exit(1);
	}
}

function assert_true(cond, msg) {
	if (!cond) {
		fs.stderr.write(`FAIL: ${msg}\n`);
		exit(1);
	}
}

// 1. Duration parsing (compound h/m/s/ms, ms before m, malformed rejected)
assert_eq(st.parse_nft_duration_ms('4m58s'), 298000, '4m58s');
assert_eq(st.parse_nft_duration_ms('45s'), 45000, '45s');
assert_eq(st.parse_nft_duration_ms('123ms'), 123, '123ms');
assert_eq(st.parse_nft_duration_ms('4m59s750ms'), 299750, '4m59s750ms');
assert_eq(st.parse_nft_duration_ms('1h2m3s4ms'), 3723004, '1h2m3s4ms');
assert_eq(st.parse_nft_duration_ms('0ms'), 0, '0ms');
assert_eq(st.parse_nft_duration_ms('5m'), 300000, '5m');
assert_eq(st.parse_nft_duration_ms(''), null, 'empty duration');
assert_eq(st.parse_nft_duration_ms('4m58'), null, 'missing trailing unit');
assert_eq(st.parse_nft_duration_ms('4m58x'), null, 'unknown unit');
assert_eq(st.parse_nft_duration_ms('4d5m'), null, 'unsupported day unit');
assert_eq(st.parse_nft_duration_ms('5m5m'), null, 'duplicate unit');
assert_eq(st.parse_nft_duration_ms('4m58sfoo'), null, 'trailing garbage');
assert_eq(st.parse_nft_duration_ms('-5s'), null, 'negative duration');

// 2. Set parser: missing, malformed, truncated, empty, whitespace, mixed-case & dedup
assert_eq(st.parse_active_devices_set('', false), null, 'empty output unavailable');
assert_eq(st.parse_active_devices_set('Error: No such file or directory', true), null, 'error output unavailable');
assert_eq(st.parse_active_devices_set('table inet breakfree {\n\tset other {\n\t\ttype ether_addr\n\t}\n}\n', true), null, 'wrong set name');
assert_eq(st.parse_active_devices_set('table inet breakfree {\n\tset active_devices {\n\t\ttype ether_addr\n', false), null, 'truncated set');
assert_eq(st.parse_active_devices_set('table inet breakfree {\n\tset active_devices {\n\t\ttype ether_addr\n\t\telements = { 02:00:00:00:00:01 expires 4m58s\n', false), null, 'truncated elements');
assert_eq(st.parse_active_devices_set('table inet breakfree {\n\tset active_devices {\n\t\ttype ipv4_addr\n\t}\n}\n', false), null, 'wrong set type');

const empty_set = 'table inet breakfree {\n\tset active_devices {\n\t\ttype ether_addr\n\t\tsize 1024\n\t\tflags dynamic,timeout\n\t\ttimeout 5m\n\t}\n}\n';
assert_eq(st.parse_active_devices_set(empty_set, true), 0, 'empty set count');
assert_eq(length(st.parse_active_devices_set(empty_set, false)), 0, 'empty set list');

// MAC outside elements = { ... } must be ignored
const stray_mac = 'table inet breakfree {\n\t# 02:00:00:00:00:fe\n\tset active_devices {\n\t\ttype ether_addr\n\t\tflags dynamic,timeout\n\t\ttimeout 5m\n\t}\n}\n';
assert_eq(st.parse_active_devices_set(stray_mac, true), 0, 'stray MAC outside elements ignored');

// Compound expirations, timeout ordering, missing/malformed expires, mixed-case dedup, multiline
const rich_set = `table inet breakfree {
	set active_devices {
		type ether_addr
		size 1024
		flags dynamic,timeout
		timeout 5m
		elements = { AA:BB:CC:DD:EE:01 expires 4m58s,
			     02:00:00:00:00:02 timeout 5m expires 45s,
			     02:00:00:00:00:03 expires 123ms timeout 5m,
			     02:00:00:00:00:04 expires 4m59s750ms,
			     02:00:00:00:00:05 expires 1h2m3s,
			     02:00:00:00:00:06,
			     02:00:00:00:00:07 expires bogus,
			     aa:bb:cc:dd:ee:01 expires 4m59s }
	}
}
`;
assert_eq(st.parse_active_devices_set(rich_set, true), 7, 'deduplicated count-only');
let parsed = st.parse_active_devices_set(rich_set, false);
assert_eq(length(parsed), 7, 'deduplicated full count');
let by_mac = {};
for (let e in parsed) by_mac[e.mac] = e.age_s;
assert_eq(by_mac['aa:bb:cc:dd:ee:01'], 1, 'mixed-case dedup keeps fresher age (4m59s -> 1)');
assert_eq(by_mac['02:00:00:00:00:02'], 255, 'timeout before expires 45s -> 255');
assert_eq(by_mac['02:00:00:00:00:03'], 299, 'expires 123ms before timeout -> 299');
assert_eq(by_mac['02:00:00:00:00:04'], 0, 'expires 4m59s750ms -> 0');
assert_eq(by_mac['02:00:00:00:00:05'], 0, 'expires > 5m clamped to 0');
assert_eq(by_mac['02:00:00:00:00:06'], null, 'missing expires preserved with null age_s');
assert_eq(by_mac['02:00:00:00:00:07'], null, 'malformed expires preserved with null age_s');

// 3. IPv4 & IPv6 CIDR boundary matching via iptoarr()
let c_v4_25 = st.parse_ip_cidr('192.168.1.128/25');
assert_true(c_v4_25 != null && c_v4_25.family == 'v4' && c_v4_25.prefix == 25, 'parse v4 /25');
assert_eq(st.ip_matches_cidr(iptoarr('192.168.1.127'), c_v4_25), false, 'v4 /25 below low boundary');
assert_eq(st.ip_matches_cidr(iptoarr('192.168.1.128'), c_v4_25), true, 'v4 /25 at low boundary');
assert_eq(st.ip_matches_cidr(iptoarr('192.168.1.255'), c_v4_25), true, 'v4 /25 at high boundary');
assert_eq(st.ip_matches_cidr(iptoarr('192.168.2.128'), c_v4_25), false, 'v4 /25 wrong /24');
assert_eq(st.ip_matches_cidr(iptoarr('2001:db8::1'), c_v4_25), false, 'v6 never matches v4 CIDR');

let c_v6_60 = st.parse_ip_cidr('2001:db8:0:f0::/60');
assert_true(c_v6_60 != null && c_v6_60.family == 'v6' && c_v6_60.prefix == 60, 'parse v6 /60');
assert_eq(st.ip_matches_cidr(iptoarr('2001:db8:0:ef::1'), c_v6_60), false, 'v6 /60 below boundary');
assert_eq(st.ip_matches_cidr(iptoarr('2001:db8:0:f0::1'), c_v6_60), true, 'v6 /60 at low boundary');
assert_eq(st.ip_matches_cidr(iptoarr('2001:db8:0:ff::ffff'), c_v6_60), true, 'v6 /60 at high boundary');
assert_eq(st.ip_matches_cidr(iptoarr('192.168.1.1'), c_v6_60), false, 'v4 never matches v6 CIDR');

let c_v6_65 = st.parse_ip_cidr('2001:db8::/65');
assert_eq(st.ip_matches_cidr(iptoarr('2001:db8::7fff:ffff:ffff:ffff'), c_v6_65), true, 'v6 /65 high bit 0');
assert_eq(st.ip_matches_cidr(iptoarr('2001:db8::8000:0:0:0'), c_v6_65), false, 'v6 /65 high bit 1');

let c_v4_0 = st.parse_ip_cidr('0.0.0.0/0');
assert_eq(st.ip_matches_cidr(iptoarr('10.0.0.1'), c_v4_0), true, 'v4 /0 matches v4');
assert_eq(st.ip_matches_cidr(iptoarr('::1'), c_v4_0), false, 'v4 /0 rejects v6');

assert_eq(st.parse_ip_cidr('192.168.1.0/33'), null, 'v4 /33 invalid');
assert_eq(st.parse_ip_cidr('2001:db8::/129'), null, 'v6 /129 invalid');
assert_eq(st.parse_ip_cidr('192.168.1.0/-1'), null, 'negative prefix invalid');
assert_eq(st.parse_ip_cidr('192.168.1.0/abc'), null, 'alpha prefix invalid');

// 4. Joining devices, ACL order + tie-breaker, disabled rules, mixed matches, fail_closed, limited_ports, sorting
const acls = [
	{ id: 'acl_dis', name: 'Disabled', enabled: '0', order: '1', match_type: 'mac', target: '02:00:00:00:00:01', action: 'block' },
	{ id: 'acl_tie_b', name: 'Second in file', enabled: '1', order: '20', match_type: 'mac', target: '02:00:00:00:00:01', action: 'direct' },
	{ id: 'acl_tie_a', name: 'First in order', enabled: '1', order: '10', match_type: 'mac', target: '02:00:00:00:00:01', action: 'proxy', tcp_ports: '80,443' },
	{ id: 'acl_same_ord_1', name: 'Tie Winner', enabled: '1', order: '30', match_type: 'ip', target: '192.168.1.50', action: 'direct' },
	{ id: 'acl_same_ord_2', name: 'Tie Loser', enabled: '1', order: '30', match_type: 'ip', target: '192.168.1.50', action: 'block' },
	{ id: 'acl_fc', name: 'Fail Closed', enabled: '1', order: '40', match_type: 'mac', target: '02:00:00:00:00:03', action: 'proxy', tcp_ports: '443' },
	{ id: 'acl_sub', name: 'LAN Subnet', enabled: '1', order: '50', match_type: 'cidr', target: '192.168.1.0/24', action: 'proxy' }
];
const discovered = [
	{ mac: '02:00:00:00:00:01', hostname: 'work-laptop', ipv4: [ '192.168.1.42', '192.168.1.42' ], ipv6: [ '2001:db8::42', '2001:DB8::42' ], active: false },
	{ mac: '02:00:00:00:00:02', hostname: 'dual-stack', ipv4: [ '192.168.1.50' ], ipv6: [ '2001:db8::50' ], active: true },
	{ mac: '02:00:00:00:00:04', hostname: '', ipv4: [ '192.168.1.60' ], ipv6: [], active: true }
];
const entries = [
	{ mac: '02:00:00:00:00:03', age_s: null }, // unknown to discovery, matches MAC fail_closed rule
	{ mac: '02:00:00:00:00:02', age_s: 10 },   // v4 matches acl_same_ord_1, v6 unmatched -> mixed!
	{ mac: '02:00:00:00:00:04', age_s: 10 },   // only v4 -> matches acl_sub
	{ mac: '02:00:00:00:00:01', age_s: 5 },    // MAC rule wins over disabled/later/subnet rules; discovery active:false ignored
	{ mac: '02:00:00:00:00:05', age_s: null }  // completely unknown device, no rule
];

let joined = st.join_active_devices(entries, discovered, acls, { acl_fc: true });
assert_eq(length(joined), 5, 'all 5 nft devices preserved');
// Sort order: age 5 (01), age 10 ('192.168.1.60' < 'dual-stack' so 04 before 02!), age null ('02:00:00:00:00:05' < 'fail closed' so 05 before 03!)
assert_eq(joined[0].mac, '02:00:00:00:00:01', 'age 5 first');
assert_eq(joined[0].hostname, 'work-laptop', 'joined hostname');
assert_eq(length(joined[0].ipv4), 1, 'deduplicated ipv4');
assert_eq(length(joined[0].ipv6), 1, 'deduplicated ipv6');
assert_eq(joined[0].mixed, false, 'MAC rule wins for both families');
assert_eq(joined[0].rule?.id, 'acl_tie_a', 'numeric order 10 wins over disabled order 1 and order 20');
assert_eq(joined[0].rule?.limited_ports, true, 'limited_ports true for tcp_ports=80,443');
assert_eq(joined[0].rule?.fail_closed, false, 'fail_closed false');

// Subnet name 'LAN Subnet' must NOT be used as display name for sorting -> '192.168.1.60' sorts before 'dual-stack'
assert_eq(joined[1].mac, '02:00:00:00:00:04', 'subnet device sorted by IP, not subnet name');
assert_eq(joined[1].mixed, false, 'single v4 matched subnet cleanly');
assert_eq(joined[1].rule?.id, 'acl_sub', 'subnet rule matched');
assert_eq(joined[1].rule?.match_type, 'cidr', 'subnet match_type cidr');
assert_eq(joined[1].rule?.limited_ports, false, 'all-port proxy has limited_ports false');

assert_eq(joined[2].mac, '02:00:00:00:00:02', 'dual-stack device at index 2');
assert_eq(joined[2].mixed, true, 'v4 matched + v6 unmatched -> mixed true');
assert_eq(joined[2].rule, null, 'mixed clears rule');

// Unknown ages last: '02:00:00:00:00:05' < 'fail closed'
assert_eq(joined[3].mac, '02:00:00:00:00:05', 'unknown device with null age');
assert_eq(joined[3].hostname, '', 'default empty hostname');
assert_eq(length(joined[3].ipv4), 0, 'default empty ipv4');
assert_eq(length(joined[3].ipv6), 0, 'default empty ipv6');
assert_eq(joined[3].age_s, null, 'null age_s');
assert_eq(joined[3].rule, null, 'no rule');
assert_eq(joined[3].mixed, false, 'not mixed');

assert_eq(joined[4].mac, '02:00:00:00:00:03', 'unknown-IP device matched MAC fail_closed rule');
assert_eq(joined[4].rule?.id, 'acl_fc', 'MAC rule matched with no known IP');
assert_eq(joined[4].rule?.fail_closed, true, 'fail_closed true');
assert_eq(joined[4].rule?.limited_ports, false, 'fail_closed clears limited_ports');

// Verify file-order tie-breaker for equal numeric order (order=30)
let tie_res = st.join_active_devices(
	[ { mac: '02:00:00:00:00:02', age_s: 1 } ],
	[ { mac: '02:00:00:00:00:02', hostname: 'h', ipv4: [ '192.168.1.50' ], ipv6: [] } ],
	acls, {}
);
assert_eq(tie_res[0].rule?.id, 'acl_same_ord_1', 'file-order tie breaker wins');

// 5. Accepted vs mismatched/missing SAVED_GUARD config verification
let tmp = `/tmp/bf-test-ad-${time()}`;
fs.mkdir(tmp, 0o700);
let acc_p = `${tmp}/accepted.json`;
let sav_p = `${tmp}/accepted-guard.json`;
fs.writefile(acc_p, sprintf('%.J\n', { config: 'sha_good' }));
fs.writefile(sav_p, sprintf('%.J\n', { config: 'sha_good', fail_closed: { a1: true }, cfg: { acls: [ { id: 'a1', enabled: '1', match_type: 'mac', target: '02:00:00:00:00:01', action: 'proxy' } ] } }));
let ok_acc = st.load_accepted_acls(acc_p, sav_p);
assert_eq(ok_acc.known, true, 'matching accepted/saved config is known');
assert_eq(length(ok_acc.acls), 1, 'accepted acls loaded');
assert_eq(ok_acc.fail_closed.a1, true, 'fail_closed loaded');

fs.writefile(sav_p, sprintf('%.J\n', { config: 'sha_other', fail_closed: {}, cfg: { acls: [] } }));
let bad_acc = st.load_accepted_acls(acc_p, sav_p);
assert_eq(bad_acc.known, false, 'mismatched config hash -> rules_known false');

let rpc_bad = st.active_devices({
	skip_core_check: true,
	nft_out: rich_set,
	discovered,
	accepted_path: acc_p,
	saved_guard_path: sav_p
});
assert_eq(rpc_bad.ok, true, 'active_devices ok even when rules_known false');
assert_eq(rpc_bad.rules_known, false, 'rules_known false on mismatched config');
assert_eq(rpc_bad.devices[0].rule, null, 'badges omitted when rules_known false');

fs.unlink(acc_p);
assert_eq(st.load_accepted_acls(acc_p, sav_p).known, false, 'missing accepted.json -> rules_known false');
fs.unlink(sav_p);
fs.rmdir(tmp);

// 6. Boundary-safe MAC redaction in redact.uc (IPv6 and non-MAC hex untouched)
let sample = join('\n', [
	'mac1=02:00:5e:10:20:30 mac2=AA:BB:CC:DD:EE:FF',
	'pair=02:00:00:00:00:01,02:00:00:00:00:02',
	"uci='02:00:00:00:00:03' json=\"02:00:00:00:00:04\"",
	'STA 02:00:5e:10:20:31: associated',
	'mac:02:00:5e:10:20:31 label2:AA:BB:CC:DD:EE:11:',
	'v6_full=2001:0db8:11:22:33:44:55:66',
	'v6_short=2001:db8::42',
	'v6_all2=11:22:33:44:55:66:77:88',
	'v6_ll=fe80::11:22:33:44:55:66',
	'v6_lead=::11:22:33:44:55:66',
	'v6_trail=11:22:33:44:55:66::1',
	'v6_trail_empty=11:22:33:44:55:66::',
	'v6_hex_pfx=dead:11:22:33:44:55:66',
	'v6_br=[2001:db8:11:22:33:44:55:66]:443',
	'v6_cidr=2001:db8:11:22:33:44:55:66/64',
	'ts=2026-12-29T12:34:56 hex7=01:02:03:04:05:06:07 wide1=0011:22:33:44:55:66 wide2=11:22:33:44:55:6677'
]);
let scrubbed = red.redact_text(sample, []);
assert_true(index(scrubbed, 'mac1=[MAC] mac2=[MAC]') >= 0, 'lower and upper MACs masked');
assert_true(index(scrubbed, 'pair=[MAC],[MAC]') >= 0, 'adjacent comma-separated MACs both masked');
assert_true(index(scrubbed, "uci='[MAC]' json=\"[MAC]\"") >= 0, 'quoted MACs masked');
assert_true(index(scrubbed, 'STA [MAC]: associated') >= 0, 'MAC with trailing colon masked');
assert_true(index(scrubbed, 'mac:[MAC] label2:[MAC]:') >= 0, 'MAC with non-hex label prefix masked');
for (let keep in [
	'v6_full=2001:0db8:11:22:33:44:55:66',
	'v6_short=2001:db8::42',
	'v6_all2=11:22:33:44:55:66:77:88',
	'v6_ll=fe80::11:22:33:44:55:66',
	'v6_lead=::11:22:33:44:55:66',
	'v6_trail=11:22:33:44:55:66::1',
	'v6_trail_empty=11:22:33:44:55:66::',
	'v6_hex_pfx=dead:11:22:33:44:55:66',
	'v6_br=[2001:db8:11:22:33:44:55:66]:443',
	'v6_cidr=2001:db8:11:22:33:44:55:66/64',
	'ts=2026-12-29T12:34:56',
	'hex7=01:02:03:04:05:06:07',
	'wide1=0011:22:33:44:55:66',
	'wide2=11:22:33:44:55:6677'
]) {
	assert_true(index(scrubbed, keep) >= 0, `untouched: ${keep}`);
}
let log_scrubbed = red.redact_log_text('client 02:00:5E:10:20:30 v6 fe80::11:22:33:44:55:66', []);
assert_true(index(log_scrubbed, 'client [MAC] v6 fe80::11:22:33:44:55:66') >= 0, 'redact_log_text masks MAC and keeps IPv6');

print('test_active_devices.uc: all assertions passed\n');

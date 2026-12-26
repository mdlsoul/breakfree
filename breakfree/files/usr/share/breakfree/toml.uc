#!/usr/bin/ucode -S
// Edits the dnscrypt-proxy.toml keys owned by breakfree (marked with "# breakfree").
//
//   ucode toml.uc check <toml> [--quiet]
//   ucode toml.uc set   <toml> [--blocked FILE] [--allowed FILE] [--log 0|1]
//   ucode toml.uc unset <toml>
//
// Exit codes: 0 ok, 1 usage/I/O error, 2 foreign list key conflict,
// 3 check: not attached, 4 set --log 1: foreign log key left untouched.

'use strict';

import * as fs from 'fs';

const MARK = '# breakfree';

let opts = {
	blocked: '/etc/breakfree/blocked-names.txt',
	allowed: '/etc/breakfree/allowed-names.txt',
	log: false,
	quiet: false
};

function list_keys() {
	return [
		{ key: 'blocked_query_response', table: null, value: "'a:0.0.0.0,aaaa:::'" },
		{ key: 'blocked_names_file', table: 'blocked_names', value: `'${opts.blocked}'` },
		{ key: 'allowed_names_file', table: 'allowed_names', value: `'${opts.allowed}'` }
	];
}

function log_keys() {
	return [
		{ key: 'log_file', table: 'blocked_names', value: "'/dev/stdout'" },
		{ key: 'log_format', table: 'blocked_names', value: "'tsv'" }
	];
}

function keys() {
	return [ ...list_keys(), ...log_keys() ];
}

function warn(msg) {
	if (!opts.quiet)
		fs.stderr.write(`toml.uc: ${msg}\n`);
}

function header_name(line) {
	let m = match(line, /^[ \t]*\[\[?[ \t]*([A-Za-z0-9_][^\]]*)\]\]?[ \t]*(#.*)?$/);
	return m ? trim(m[1]) : null;
}

function is_owned(line) {
	return match(line, /#[ \t]*breakfree[ \t]*$/) != null;
}

function key_re(key) {
	return regexp(`^[ \t]*${key}[ \t]*=`);
}

function commented_key_re(key) {
	return regexp(`^[ \t]*#+[ \t]*${key}[ \t]*=`);
}

function scan(lines) {
	let table = null;
	let out = [];
	for (let line in lines) {
		let h = header_name(line);
		if (h != null)
			table = h;
		push(out, { line, table, header: h });
	}
	return out;
}

function find_key(lines, k) {
	let res = { owned: [], foreign: [], commented: -1, header: -1, first_header: -1 };
	let active = key_re(k.key);
	let commented = commented_key_re(k.key);

	for (let i, l in scan(lines)) {
		if (l.header != null) {
			if (res.first_header < 0)
				res.first_header = i;
			if (k.table != null && l.header == k.table && res.header < 0)
				res.header = i;
			continue;
		}
		if (l.table != k.table)
			continue;
		if (match(l.line, active)) {
			if (is_owned(l.line))
				push(res.owned, i);
			else
				push(res.foreign, i);
		}
		else if (res.commented < 0 && match(l.line, commented)) {
			res.commented = i;
		}
	}
	return res;
}

const ALL_KEYS = [
	{ key: 'blocked_query_response', table: null, is_list: true },
	{ key: 'blocked_names_file', table: 'blocked_names', is_list: true },
	{ key: 'allowed_names_file', table: 'allowed_names', is_list: true },
	{ key: 'log_file', table: 'blocked_names', is_list: false },
	{ key: 'log_format', table: 'blocked_names', is_list: false }
];

function parse_listen_inner(inner) {
	if (inner == null)
		return null;
	let addrs = [];
	for (let tok in split(inner, ',')) {
		let s = trim(tok);
		s = replace(s, /^['"]|['"]$/g, '');
		if (s == '')
			continue;
		let v6 = match(s, /^\[([^\]]+)\]:([0-9]+)$/);
		if (v6) {
			push(addrs, { host: v6[1], port: +v6[2], family: 6 });
			continue;
		}
		let v4 = match(s, /^([^:]+):([0-9]+)$/);
		if (v4) {
			let h = (v4[1] == '0.0.0.0') ? '127.0.0.1' : v4[1];
			push(addrs, { host: h, port: +v4[2], family: 4 });
		}
	}
	for (let a in addrs)
		if (a.family == 4)
			return a;
	return addrs[0] ?? null;
}

const KEY_TABLE = {
	blocked_query_response: null,
	blocked_names_file: 'blocked_names',
	allowed_names_file: 'allowed_names',
	log_file: 'blocked_names',
	log_format: 'blocked_names'
};

// Single-pass scanner for dnscrypt-proxy.toml (~100x faster than 5x regex full scans)
function inspect_lines(lines) {
	let table = null;
	let listen = null;
	let st = {};
	for (let k in ALL_KEYS)
		st[k.key] = { state: 'absent' };

	for (let i = 0; i < length(lines); i++) {
		let line = lines[i];
		let t = trim(line);
		if (t == '') continue;
		let c0 = substr(t, 0, 1);
		if (c0 == '#') continue;
		if (c0 == '[') {
			let h = header_name(t);
			if (h != null)
				table = h;
			continue;
		}
		if (listen == null && table == null && substr(t, 0, 16) == 'listen_addresses') {
			let ml = match(t, /^listen_addresses[ \t]*=[ \t]*\[([^\]]*)\]/);
			if (ml)
				listen = parse_listen_inner(ml[1]);
			continue;
		}
		let eq = index(t, '=');
		if (eq <= 0) continue;
		let kname = trim(substr(t, 0, eq));
		let cur = st[kname];
		if (!cur) continue;
		if (table != KEY_TABLE[kname]) continue;
		let owned = is_owned(t);
		if (!owned) {
			if (cur.state != 'foreign')
				st[kname] = { state: 'foreign', line: i + 1, text: t };
		}
		else if (cur.state == 'absent') {
			st[kname] = { state: 'owned', line: i + 1, text: t };
		}
	}

	let is_att = (st.blocked_query_response.state == 'owned'
		&& st.blocked_names_file.state == 'owned'
		&& st.allowed_names_file.state == 'owned');
	let is_log = (st.log_file.state == 'owned' && st.log_format.state == 'owned');
	return { keys: st, attached: is_att, log_active: is_log, listen };
}

let _inspect_cache = {};

function inspect_file(path) {
	let pst = fs.stat(path);
	if (!pst || pst.type != 'file') {
		delete _inspect_cache[path];
		return null;
	}
	let stamp = `${pst.mtime}:${pst.size}`;
	let hit = _inspect_cache[path];
	if (hit && hit.stamp == stamp)
		return hit.data;
	let text = fs.readfile(path);
	if (text == null)
		return null;
	let data = inspect_lines(split(text, '\n'));
	_inspect_cache[path] = { stamp, data };
	return data;
}

function state(lines) {
	return inspect_lines(lines).keys;
}

function owned_line(k) {
	return `${k.key} = ${k.value} ${MARK}`;
}

function set_key(lines, k) {
	let f = find_key(lines, k);

	if (length(f.owned)) {
		lines[f.owned[0]] = owned_line(k);
		for (let j = length(f.owned) - 1; j >= 1; j--)
			splice(lines, f.owned[j], 1);
		return;
	}

	if (k.table == null) {
		let at;
		if (f.commented >= 0 && (f.first_header < 0 || f.commented < f.first_header))
			at = f.commented + 1;
		else if (f.first_header >= 0)
			at = f.first_header;
		else
			at = length(lines);
		splice(lines, at, 0, owned_line(k));
		return;
	}

	if (f.header >= 0) {
		splice(lines, f.commented >= 0 ? f.commented + 1 : f.header + 1, 0, owned_line(k));
		return;
	}

	let at = length(lines);
	if (at > 0 && lines[at - 1] == '')
		at--;
	splice(lines, at, 0, `[${k.table}] ${MARK}`, owned_line(k));
}

function remove_key(lines, k) {
	let f = find_key(lines, k);
	for (let j = length(f.owned) - 1; j >= 0; j--)
		splice(lines, f.owned[j], 1);
}

function unset_all(lines) {
	let out = [];
	let tables = {};
	for (let k in keys())
		if (k.table != null)
			tables[k.table] = true;

	for (let line in lines) {
		if (is_owned(line)) {
			let h = header_name(line);
			let ours = (h != null && tables[h]);
			for (let k in keys())
				if (match(line, key_re(k.key)))
					ours = true;
			if (ours)
				continue;
		}
		push(out, line);
	}
	return out;
}

function read_lines(path) {
	let text = fs.readfile(path);
	if (text == null) {
		warn(`cannot read ${path}: ${fs.error()}`);
		exit(1);
	}
	return split(text, '\n');
}

function write_lines(path, lines) {
	let text = join('\n', lines);
	let st = fs.stat(path);
	let tmp = `${path}.breakfree-tmp`;
	let fd = fs.open(tmp, 'w');
	if (!fd) {
		warn(`cannot write ${tmp}: ${fs.error()}`);
		exit(1);
	}
	let ok = fd.write(text) == length(text);
	ok = fd.close() && ok;
	if (ok)
		ok = fs.chmod(tmp, st?.mode ?? 0o644);
	if (!ok || !fs.rename(tmp, path)) {
		warn(`cannot replace ${path}: ${fs.error()}`);
		fs.unlink(tmp);
		exit(1);
	}
}

function parse_listen(path) {
	let d = inspect_file(path);
	return d ? d.listen : null;
}

function attached(path) {
	let d = inspect_file(path);
	return d ? d.attached : false;
}

function log_active(path) {
	let d = inspect_file(path);
	return d ? d.log_active : false;
}

if (global.BREAKFREE_TOML_LIB)
	return { attached, log_active, parse_listen, inspect_file };

function usage() {
	fs.stderr.write('usage: toml.uc check|set|unset <toml> [--blocked FILE] [--allowed FILE] [--log 0|1] [--quiet]\n');
	exit(1);
}

let args = [ ...ARGV ];
let cmd = shift(args);
let path = shift(args);

while (length(args)) {
	let a = shift(args);
	if (a == '--blocked' && length(args))
		opts.blocked = shift(args);
	else if (a == '--allowed' && length(args))
		opts.allowed = shift(args);
	else if (a == '--log' && length(args) && (args[0] == '0' || args[0] == '1'))
		opts.log = (shift(args) == '1');
	else if (a == '--quiet')
		opts.quiet = true;
	else
		usage();
}

if (!(cmd in [ 'check', 'set', 'unset' ]) || !path)
	usage();

let lines = read_lines(path);
let st = state(lines);

function log_state() {
	let owned = 0;
	for (let k in log_keys()) {
		if (st[k.key].state == 'foreign')
			return 'foreign';
		if (st[k.key].state == 'owned')
			owned++;
	}
	return (owned == 0) ? 'off' : ((owned == length(log_keys())) ? 'on' : 'partial');
}

if (cmd == 'check') {
	let is_att = true;
	let is_for = false;
	for (let k in list_keys()) {
		if (st[k.key].state != 'owned')
			is_att = false;
		if (st[k.key].state == 'foreign')
			is_for = true;
	}
	if (!opts.quiet)
		printf('%.J\n', { attached: is_att, foreign: is_for, log: log_state(), keys: st });
	exit(is_att ? 0 : (is_for ? 2 : 3));
}

if (cmd == 'set') {
	let is_for = false;
	for (let k in list_keys()) {
		if (st[k.key].state == 'foreign') {
			warn(`${path}:${st[k.key].line}: ${k.key} is already set by another tool (${st[k.key].text})`);
			is_for = true;
		}
	}
	if (is_for)
		exit(2);

	let log_for = (log_state() == 'foreign');
	let before = join('\n', lines);

	for (let k in list_keys())
		set_key(lines, k);
	for (let k in log_keys()) {
		if (opts.log && !log_for)
			set_key(lines, k);
		else
			remove_key(lines, k);
	}

	if (join('\n', lines) != before)
		write_lines(path, lines);

	if (opts.log && log_for) {
		warn(`${path}: [blocked_names] log_file or log_format is owned externally; leaving blocked-query log off`);
		exit(4);
	}
	exit(0);
}

let out = unset_all(lines);
if (length(out) != length(lines))
	write_lines(path, out);
exit(0);

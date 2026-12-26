#!/usr/bin/ucode -S
// Remote domain / IP rule list manager for breakfree:
//   ucode rulelist.uc update <list_id> [--apply] [--file /path/local.txt]
//   ucode rulelist.uc update-due [--apply] [--dry-run]
//   ucode rulelist.uc inspect <list_id>
//
// Stages downloads in /tmp, rejects HTML/empty payloads, validates entries,
// and atomically swaps /etc/breakfree/lists/<id>.txt (preserving previous file on failure).

'use strict';

import * as fs from 'fs';

const LIB = getenv('BREAKFREE_LIB') || '/usr/share/breakfree';
const DIR = getenv('BREAKFREE_DIR') || '/etc/breakfree';
const LISTS_DIR = `${DIR}/lists`;
const PID = fs.readlink('/proc/self') || `${time()}`;
const MAX_ENTRIES = 50000;

const load = loadfile(`${LIB}/load.uc`)();
const st_mod = load('status');
const match_mod = st_mod.match;

function mkdir_p(path) {
	if (fs.stat(path)) return true;
	let cur = '';
	for (let p in split(path, '/')) {
		if (p == '') continue;
		cur += '/' + p;
		if (!fs.stat(cur)) fs.mkdir(cur, 0o755);
	}
	return fs.stat(path) != null;
}

function run_sh(cmd) {
	let p = fs.popen(`${cmd} 2>&1`, 'r');
	if (!p) return { code: -1, out: 'popen failed' };
	let out = p.read('all') ?? '';
	let code = p.close();
	return { code, out: trim(out) };
}

function looks_like_html(raw) {
	let head = lc(substr(trim(raw || ''), 0, 512));
	return index(head, '<!doctype html') >= 0 || index(head, '<html') >= 0 || index(head, '<head>') >= 0;
}

function parse_list_text(raw, fmt) {
	if (!raw || trim(raw) == '')
		return { ok: false, error: 'Downloaded list is empty' };
	if (looks_like_html(raw))
		return { ok: false, error: 'Downloaded content looks like an HTML error page, not a rule list' };

	let mode = (fmt in [ 'domains', 'ips', 'auto' ]) ? fmt : 'auto';
	let seen = {};
	let entries = [];
	let rejected = 0;
	let truncated = false;

	for (let line in split(raw, '\n')) {
		let s = trim(replace(line, /\r$/, ''));
		if (s == '' || substr(s, 0, 1) == '#' || substr(s, 0, 2) == '//' || substr(s, 0, 1) == ';')
			continue;
		// Strip inline trailing comments
		let hash = index(s, ' #');
		if (hash > 0) s = trim(substr(s, 0, hash));
		if (s == '') continue;

		// Normalize hosts-file format ("0.0.0.0 example.com" or "127.0.0.1 example.com")
		let hm = match(s, /^(0\.0\.0\.0|127\.0\.0\.1)[ \t]+([^ \t]+)$/);
		if (hm) s = hm[2];

		// Strip leading dot (".example.com" -> "example.com")
		if (substr(s, 0, 1) == '.') s = substr(s, 1);

		// Bare valid domain names in remote lists default to domain suffix matching
		// (unlike manual substr matching in rule entries).
		let candidate = s;
		if (index(s, ':') < 0 && !match_mod.is_ip_or_cidr(lc(s)) && index(s, '.') > 0 && match_mod.is_domain(lc(s)))
			candidate = `domain:${lc(s)}`;

		let c = match_mod.classify(candidate);
		if (!c || c.kind == 'error' || c.kind == 'skip') {
			rejected++;
			continue;
		}

		let norm = null;
		if (c.kind == 'ip' || c.kind == 'cidr') {
			if (mode == 'domains') { rejected++; continue; }
			norm = `ip:${c.value}`;
		}
		else if (c.kind == 'domain') {
			if (mode == 'ips') { rejected++; continue; }
			norm = `domain:${c.value}`;
		}
		else if (c.kind == 'full') {
			if (mode == 'ips') { rejected++; continue; }
			norm = `full:${c.value}`;
		}
		else {
			rejected++;
			continue;
		}

		if (seen[norm]) continue;
		if (length(entries) >= MAX_ENTRIES) {
			truncated = true;
			break;
		}
		seen[norm] = true;
		push(entries, norm);
	}

	if (length(entries) == 0)
		return { ok: false, error: `No valid ${mode == 'ips' ? 'IP/CIDR' : (mode == 'domains' ? 'domain' : 'domain or IP')} entries found (${rejected} skipped)` };

	return { ok: true, entries, rejected, truncated };
}

function list_file(id) {
	return `${LISTS_DIR}/${id}.txt`;
}

function read_list_entries(id) {
	let txt = fs.readfile(list_file(id));
	if (!txt) return [];
	return filter(map(split(txt, '\n'), (l) => trim(l)), (l) => l != '' && substr(l, 0, 1) != '#');
}

function inspect_list(id) {
	if (!match_mod.is_section(id))
		return { ok: false, error: 'Invalid list ID' };
	let entries = read_list_entries(id);
	let max = 200;
	return {
		ok: true,
		id,
		total: length(entries),
		truncated: length(entries) > max,
		entries: slice(entries, 0, max)
	};
}

function list_meta_file(id) {
	return `${LISTS_DIR}/${id}.meta.json`;
}

function read_list_meta(id) {
	return st_mod.read_json(list_meta_file(id)) || {};
}

function write_list_meta(id, meta) {
	mkdir_p(LISTS_DIR);
	let dst = list_meta_file(id);
	let tmp = `${LISTS_DIR}/.${id}.meta.${PID}.tmp`;
	fs.writefile(tmp, sprintf('%.J\n', meta));
	fs.chmod(tmp, 0o644);
	fs.rename(tmp, dst);
}

function save_list_error(id, msg) {
	let prev = read_list_meta(id);
	write_list_meta(id, {
		last_updated: prev.last_updated || 0,
		entry_count: prev.entry_count || 0,
		last_error: msg
	});
}

function update_list(id, opts) {
	opts ??= {};
	if (!match_mod.is_section(id))
		return { ok: false, error: 'Invalid list ID' };

	let cfg = st_mod.load_config();
	let item = filter(cfg.rule_lists || [], (l) => l.id == id)[0];
	if (!item)
		return { ok: false, error: `Rule list "${id}" not found` };

	let raw = null;
	if (opts.file) {
		raw = fs.readfile(opts.file);
		if (raw == null) {
			save_list_error(id, `Cannot read file ${opts.file}`);
			return { ok: false, error: `Cannot read file ${opts.file}` };
		}
	}
	else {
		let url = trim(item.url || '');
		if (!match(url, /^https?:\/\/[^ \t\r\n]+$/)) {
			save_list_error(id, 'Invalid list URL (must start with http:// or https://)');
			return { ok: false, error: 'Invalid list URL (must start with http:// or https://)' };
		}
		let tmp = `/tmp/.bf-list-${id}-${PID}.tmp`;
		let cmd = `curl -fsSL --max-time 25 --max-filesize 8388608 -o ${st_mod.shell_quote(tmp)} -- ${st_mod.shell_quote(url)}`;
		let r = run_sh(cmd);
		if (r.code != 0) {
			fs.unlink(tmp);
			let err = `Download failed: ${substr(r.out || 'curl error', 0, 220)}`;
			save_list_error(id, err);
			return { ok: false, error: err };
		}
		raw = fs.readfile(tmp);
		fs.unlink(tmp);
	}

	let parsed = parse_list_text(raw, item.format || 'auto');
	if (!parsed.ok) {
		save_list_error(id, parsed.error);
		return { ok: false, error: parsed.error };
	}

	mkdir_p(LISTS_DIR);
	let dst = list_file(id);
	let content = join('\n', parsed.entries) + '\n';
	let prev = fs.readfile(dst);
	let changed = (prev != content);

	if (changed) {
		let tmp_dst = `${LISTS_DIR}/.${id}.${PID}.tmp`;
		fs.writefile(tmp_dst, content);
		fs.chmod(tmp_dst, 0o644);
		if (!fs.rename(tmp_dst, dst)) {
			fs.unlink(tmp_dst);
			save_list_error(id, 'Failed to write list file');
			return { ok: false, error: 'Failed to write list file' };
		}
	}

	let now = time();
	write_list_meta(id, {
		last_updated: now,
		entry_count: length(parsed.entries),
		last_error: null
	});

	if (opts.apply && changed)
		run_sh('/etc/init.d/breakfree reload >/dev/null 2>&1 || true');

	return {
		ok: true,
		id,
		changed,
		count: length(parsed.entries),
		rejected: parsed.rejected,
		truncated: parsed.truncated,
		last_updated: now
	};
}

function update_due(opts) {
	opts ??= {};
	let cfg = st_mod.load_config();
	let now = time();
	let updated = [];
	let failed = [];
	let skipped = [];
	let any_changed = false;

	for (let l in (cfg.rule_lists || [])) {
		if (l.enabled == '0' || l.auto_update == '0') {
			push(skipped, l.id);
			continue;
		}
		let hrs = +(l.update_interval_hours || 24);
		if (hrs < 1) hrs = 1;
		let last = +(l.last_updated || 0);
		if (last > 0 && (now - last) < (hrs * 3600)) {
			push(skipped, l.id);
			continue;
		}
		if (opts.dry_run) {
			push(updated, { id: l.id, dry_run: true });
			continue;
		}
		let r = update_list(l.id, { apply: false });
		if (r.ok) {
			if (r.changed) any_changed = true;
			push(updated, r);
		}
		else {
			push(failed, { id: l.id, error: r.error });
		}
	}

	if (opts.apply && any_changed && !opts.dry_run)
		run_sh('/etc/init.d/breakfree reload >/dev/null 2>&1 || true');

	return { ok: length(failed) == 0, updated, failed, skipped, any_changed };
}

if (global.BREAKFREE_LIST_LIB)
	return { LISTS_DIR, list_file, read_list_entries, parse_list_text, inspect_list, update_list, update_due };

let args = [ ...ARGV ];
let cmd = shift(args);
let opts = { apply: false, dry_run: false, file: null };
let target = null;

while (length(args)) {
	let a = shift(args);
	if (a == '--apply') opts.apply = true;
	else if (a == '--dry-run') opts.dry_run = true;
	else if (a == '--file' && length(args)) opts.file = shift(args);
	else if (!target) target = a;
}

if (cmd == 'update' && target) {
	let r = update_list(target, opts);
	printf('%.J\n', r);
	exit(r.ok ? 0 : 1);
}
else if (cmd == 'update-due') {
	let r = update_due(opts);
	printf('%.J\n', r);
	exit(r.ok ? 0 : 1);
}
else if (cmd == 'inspect' && target) {
	let r = inspect_list(target);
	printf('%.J\n', r);
	exit(r.ok ? 0 : 1);
}
else {
	fs.stderr.write('usage: rulelist.uc update <id> [--apply] [--file PATH] | update-due [--apply] [--dry-run] | inspect <id>\n');
	exit(2);
}

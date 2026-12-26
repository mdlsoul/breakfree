#!/usr/bin/ucode -S
// Last-Known-Good (LKG) config rollback and early post-Apply crash watchdog for breakfree.
// Storage: /var/run/breakfree/rollback/ (0700 dir, 0600 files; cleared on reboot).
//
// Usage (CLI):
//   ucode rollback.uc begin --trigger <start|reload> [--core-restarted 0|1] [--invalid 0|1]
//   ucode rollback.uc watch <gen>
//   ucode rollback.uc restore [--expect-sha <sha>]
//   ucode rollback.uc cancel
//   ucode rollback.uc status
//   ucode rollback.uc dismiss [id]

'use strict';

import * as fs from 'fs';
import * as uci from 'uci';

const LIB = getenv('BREAKFREE_LIB') || '/usr/share/breakfree';
const RUN = getenv('BREAKFREE_RUN') || '/var/run/breakfree';
const DIR = getenv('BREAKFREE_DIR') || '/etc/breakfree';
const SUBS_DIR = `${DIR}/subs`;
const RB_DIR = `${RUN}/rollback`;
const GOOD_CFG = `${RB_DIR}/good.config`;
const GOOD_SUBS = `${RB_DIR}/good-subs`;
const PREV_CFG = `${RB_DIR}/prev.config`;
const PREV_SUBS = `${RB_DIR}/prev-subs`;
const REJECTED_CFG = `${RB_DIR}/rejected.config`;
const STATE_FILE = `${RB_DIR}/state.json`;
const NOTICE_FILE = `${RB_DIR}/notice.json`;
const CRASH_LOG = `${RB_DIR}/crash.log`;
const LOCK_DIR = '/var/lock/breakfree-rollback.lock.d';
const SUBS_LOCK_DIR = '/var/lock/breakfree-subs.lock.d';
const MAINT_MARKER = `${RUN}/pkg-maintenance`;
const UCI_CFG = '/etc/config/breakfree';
const PID = fs.readlink('/proc/self') || `${time()}`;

function sq(s) {
	return "'" + replace(sprintf('%s', s ?? ''), "'", "'\\''") + "'";
}

function read_json_file(path) {
	let txt = fs.readfile(path);
	if (txt == null) return null;
	try { return json(txt); } catch (e) { return null; }
}

function ensure_rb_dir() {
	if (!fs.stat(RUN)) fs.mkdir(RUN, 0o755);
	if (!fs.stat(RB_DIR)) fs.mkdir(RB_DIR, 0o700);
	fs.chmod(RB_DIR, 0o700);
}

function write_private_atomic(dest, content) {
	ensure_rb_dir();
	let tmp = `${dest}.${PID}.tmp`;
	let fd = fs.open(tmp, 'w', 0o600);
	if (!fd) return false;
	let ok = (fd.write(content) == length(content));
	ok = fd.close() && ok;
	if (ok) fs.chmod(tmp, 0o600);
	if (!ok || !fs.rename(tmp, dest)) {
		fs.unlink(tmp);
		return false;
	}
	fs.chmod(dest, 0o600);
	return true;
}

function write_json_atomic(dest, obj) {
	return write_private_atomic(dest, sprintf('%.J\n', obj));
}

function copy_private_file(src, dest) {
	let raw = fs.readfile(src);
	if (raw == null) return false;
	return write_private_atomic(dest, raw);
}

function file_sha256(path) {
	if (!fs.stat(path)) return '';
	let p = fs.popen(`sha256sum ${sq(path)} 2>/dev/null`, 'r');
	let out = p ? trim(p.read('all') || '') : '';
	if (p) p.close();
	return split(out, /[ \t]+/)[0] || '';
}

function dir_subs_sha256(dir_path) {
	if (!fs.stat(dir_path)) return '';
	let files = filter(fs.lsdir(dir_path) || [], (fn) => match(fn, /\.json$/) && !match(fn, /\.meta\.json$/));
	if (!length(files)) return '';
	sort(files);
	let parts = [];
	for (let fn in files) {
		let h = file_sha256(`${dir_path}/${fn}`);
		push(parts, `${fn}:${h}`);
	}
	let p = fs.popen(`printf '%s\n' ${sq(join('\n', parts))} | sha256sum`, 'r');
	let out = p ? trim(p.read('all') || '') : '';
	if (p) p.close();
	return split(out, /[ \t]+/)[0] || '';
}

function subs_dir_sha256() {
	return dir_subs_sha256(SUBS_DIR);
}

function acquire_dir_lock(ldir) {
	if (!fs.stat('/var/lock')) fs.mkdir('/var/lock', 0o755);
	for (let i = 0; i < 40; i++) {
		if (fs.mkdir(ldir, 0o700)) {
			fs.writefile(`${ldir}/pid`, `${PID}\n`);
			return true;
		}
		let lpid = trim(fs.readfile(`${ldir}/pid`) || '');
		let stale = (lpid != '' && (!match(lpid, /^[0-9]+$/) || !fs.stat(`/proc/${lpid}`)));
		if (stale) {
			fs.unlink(`${ldir}/pid`);
			fs.rmdir(ldir);
			continue;
		}
		system('sleep 0.1 2>/dev/null || sleep 1');
	}
	return false;
}

function release_dir_lock(ldir) {
	let lpid = trim(fs.readfile(`${ldir}/pid`) || '');
	if (lpid == '' || lpid == PID) {
		fs.unlink(`${ldir}/pid`);
		fs.rmdir(ldir);
	}
}

function sync_subs_dir(src_dir, dst_dir, opts) {
	opts ??= {};
	ensure_rb_dir();
	let is_live_dst = (dst_dir == SUBS_DIR);
	let is_live_src = (src_dir == SUBS_DIR);
	let locked_subs = false;
	if (!opts.already_locked && (is_live_dst || is_live_src)) {
		locked_subs = acquire_dir_lock(SUBS_LOCK_DIR);
		if (!locked_subs) return false;
	}

	let ok = false;
	// Stage on the destination filesystem so renames are atomic within the same mount.
	let stage_parent = is_live_dst ? SUBS_DIR : RB_DIR;
	let stage = `${stage_parent}/.subs-stage-${PID}-${time()}`;
	let live_bak = is_live_dst ? `${SUBS_DIR}/.subs-bak-${PID}-${time()}` : null;
	try {
		if (is_live_dst) {
			if (!fs.stat(DIR)) fs.mkdir(DIR, 0o755);
			if (!fs.stat(SUBS_DIR)) fs.mkdir(SUBS_DIR, 0o700);
			fs.chmod(SUBS_DIR, 0o700);
		}
		let stage_ok = fs.mkdir(stage, 0o700);
		if (stage_ok) fs.chmod(stage, 0o700);

		let staged_files = [];
		if (stage_ok && fs.stat(src_dir)) {
			for (let fn in (fs.lsdir(src_dir) || [])) {
				if (!match(fn, /\.json$/) || match(fn, /\.meta\.json$/)) continue;
				let raw = fs.readfile(`${src_dir}/${fn}`);
				if (raw == null) { stage_ok = false; break; }
				let dst_f = `${stage}/${fn}`;
				let fd = fs.open(dst_f, 'w', 0o600);
				if (!fd || fd.write(raw) != length(raw) || !fd.close()) {
					stage_ok = false;
					break;
				}
				fs.chmod(dst_f, 0o600);
				push(staged_files, fn);
			}
		}
		let staged_sha = stage_ok ? dir_subs_sha256(stage) : '';
		if (stage_ok && opts.expect_sha != null && staged_sha != opts.expect_sha)
			stage_ok = false;

		if (stage_ok && is_live_dst) {
			// Preserve *.meta.json inside /etc/breakfree/subs; keep a full backup of existing *.json
			// so any partial write/rename/delete failure (or subsequent UCI commit failure) rolls back cleanly.
			let bak_ok = fs.mkdir(live_bak, 0o700);
			if (bak_ok) fs.chmod(live_bak, 0o700);
			let orig_files = [];
			if (bak_ok) {
				for (let old in (fs.lsdir(dst_dir) || [])) {
					if (!match(old, /\.json$/) || match(old, /\.meta\.json$/)) continue;
					let raw = fs.readfile(`${dst_dir}/${old}`);
					if (raw == null) { bak_ok = false; break; }
					let bfd = fs.open(`${live_bak}/${old}`, 'w', 0o600);
					if (!bfd || bfd.write(raw) != length(raw) || !bfd.close()) {
						bak_ok = false;
						break;
					}
					fs.chmod(`${live_bak}/${old}`, 0o600);
					push(orig_files, old);
				}
			}

			let live_ok = bak_ok;
			let wanted = {};
			if (live_ok) {
				for (let fn in staged_files) {
					wanted[fn] = true;
					if (!fs.rename(`${stage}/${fn}`, `${dst_dir}/${fn}`)) {
						live_ok = false;
						break;
					}
					fs.chmod(`${dst_dir}/${fn}`, 0o600);
				}
			}
			if (live_ok) {
				for (let old in orig_files) {
					if (!wanted[old]) {
						if (!fs.unlink(`${dst_dir}/${old}`)) {
							live_ok = false;
							break;
						}
					}
				}
			}
			if (live_ok && dir_subs_sha256(dst_dir) != staged_sha)
				live_ok = false;

			system(`rm -rf ${sq(stage)}`);
			if (live_ok) {
				if (opts.keep_backup_out)
					opts.keep_backup_out.dir = live_bak;
				else
					system(`rm -rf ${sq(live_bak)}`);
				ok = true;
			}
			else {
				// Roll back live cache from backup on any partial failure; retain live_bak if recovery fails
				let rec_ok = false;
				if (bak_ok && fs.stat(live_bak)) {
					rec_ok = true;
					for (let fn in (fs.lsdir(dst_dir) || [])) {
						if (!match(fn, /\.json$/) || match(fn, /\.meta\.json$/)) continue;
						if (!fs.unlink(`${dst_dir}/${fn}`)) rec_ok = false;
					}
					for (let fn in orig_files) {
						if (!fs.stat(`${live_bak}/${fn}`) || !fs.rename(`${live_bak}/${fn}`, `${dst_dir}/${fn}`))
							rec_ok = false;
						else
							fs.chmod(`${dst_dir}/${fn}`, 0o600);
					}
				}
				if (rec_ok || !bak_ok)
					system(`rm -rf ${sq(live_bak)}`);
			}
		}
		else if (stage_ok) {
			// Snapshot directory swap: move old aside, move verified stage in, remove old
			let old_bak = `${dst_dir}.old.${PID}`;
			system(`rm -rf ${sq(old_bak)}`);
			let had_dst = fs.stat(dst_dir) != null;
			if (!had_dst || fs.rename(dst_dir, old_bak)) {
				if (fs.rename(stage, dst_dir)) {
					fs.chmod(dst_dir, 0o700);
					if (had_dst) system(`rm -rf ${sq(old_bak)}`);
					ok = true;
				}
				else if (had_dst) {
					fs.rename(old_bak, dst_dir);
				}
			}
		}
		if (!ok)
			system(`rm -rf ${sq(stage)}`);
	}
	catch (e) {
		system(`rm -rf ${sq(stage)}`);
		// Preserve live_bak on unexpected exception so original cache can still be recovered
		ok = false;
	}

	if (locked_subs)
		release_dir_lock(SUBS_LOCK_DIR);
	return ok;
}

function restore_live_subs_backup(bak_dir, already_locked) {
	if (!bak_dir || !fs.stat(bak_dir)) return false;
	let locked = already_locked ? true : acquire_dir_lock(SUBS_LOCK_DIR);
	if (!locked) return false;
	let ok = true;
	for (let fn in (fs.lsdir(SUBS_DIR) || [])) {
		if (!match(fn, /\.json$/) || match(fn, /\.meta\.json$/)) continue;
		if (!fs.unlink(`${SUBS_DIR}/${fn}`)) ok = false;
	}
	for (let fn in (fs.lsdir(bak_dir) || [])) {
		if (!match(fn, /\.json$/) || match(fn, /\.meta\.json$/)) continue;
		if (!fs.rename(`${bak_dir}/${fn}`, `${SUBS_DIR}/${fn}`)) ok = false;
		else fs.chmod(`${SUBS_DIR}/${fn}`, 0o600);
	}
	if (!already_locked)
		release_dir_lock(SUBS_LOCK_DIR);
	if (ok)
		system(`rm -rf ${sq(bak_dir)}`);
	return ok;
}

function is_maint_live() {
	let raw = trim(fs.readfile(MAINT_MARKER) || '');
	if (!match(raw, /^[0-9]+$/)) return false;
	return fs.stat(`/proc/${raw}`) != null;
}

function acquire_lock() {
	return acquire_dir_lock(LOCK_DIR);
}

function release_lock() {
	release_dir_lock(LOCK_DIR);
}

function config_has_strict_ks(path) {
	// Parse through native libuci using an isolated package name (`breakfree_rb`) and private
	// savedir so live `/tmp/.uci/breakfree` deltas can NEVER leak into strict verification.
	let raw = fs.readfile(path);
	if (raw == null) return false;
	ensure_rb_dir();
	let tdir = `${RB_DIR}/.uci-chk-${PID}-${time()}`;
	let sdir = `${tdir}/save`;
	if (!fs.mkdir(tdir, 0o700) || !fs.mkdir(sdir, 0o700)) {
		system(`rm -rf ${sq(tdir)}`);
		return false;
	}
	let res = false;
	try {
		let fpath = `${tdir}/breakfree_rb`;
		let fd = fs.open(fpath, 'w', 0o600);
		if (fd && fd.write(raw) == length(raw) && fd.close()) {
			fs.chmod(fpath, 0o600);
			let c = uci.cursor(tdir, sdir);
			if (c) {
				let ks = c.get_all('breakfree_rb', 'killswitch');
				if (type(ks) == 'object' && ks != null) {
					let en = (ks.enabled == null) ? '1' : `${ks.enabled}`;
					let md = `${ks.mode || 'per_service'}`;
					res = (en == '1' && md == 'strict');
				}
			}
		}
	}
	catch (e) {
		res = false;
	}
	system(`rm -rf ${sq(tdir)}`);
	return res;
}

function select_target_path(state_obj) {
	let st = state_obj?.state || 'steady';
	if ((st in [ 'pending', 'invalid', 'unverified', 'rollback_failed' ]) && fs.stat(GOOD_CFG))
		return GOOD_CFG;
	if (fs.stat(PREV_CFG))
		return PREV_CFG;
	return null;
}

function summary() {
	let st = read_json_file(STATE_FILE) || { gen: 0, state: 'steady' };
	let notice = read_json_file(NOTICE_FILE);
	let target_path = select_target_path(st);
	let cur_sha = file_sha256(UCI_CFG);
	let target_sha = target_path ? file_sha256(target_path) : '';
	let available = (target_path != null && target_sha != '' && target_sha != cur_sha);
	let downgrades_strict = false;
	if (available)
		downgrades_strict = config_has_strict_ks(UCI_CFG) && !config_has_strict_ks(target_path);
	return {
		gen: +(st.gen || 0),
		state: st.state || 'steady',
		available,
		target_sha: available ? target_sha : '',
		target_downgrades_strict: downgrades_strict,
		applied_at: +(st.applied_at || 0),
		trigger: st.trigger || null,
		notice: notice || null
	};
}

function dismiss_notice(id) {
	let n = read_json_file(NOTICE_FILE);
	if (!n) return { ok: true };
	if (id && id != '' && n.id && n.id != id)
		return { ok: true, unchanged: true };
	fs.unlink(NOTICE_FILE);
	return { ok: true };
}

function tproxy_listening(port) {
	let hex_p = sprintf('%04X', +(port || 12345));
	for (let p in [ '/proc/net/tcp', '/proc/net/tcp6' ]) {
		let txt = fs.readfile(p) || '';
		for (let line in split(txt, '\n')) {
			if (index(line, `:${hex_p} `) >= 0 && index(line, ' 0A ') >= 0)
				return true;
		}
	}
	return false;
}

function read_crashes_since(since_ts) {
	let raw = fs.readfile(CRASH_LOG) || '';
	let out = [];
	for (let line in split(raw, '\n')) {
		let l = trim(line);
		if (l == '') continue;
		let mm = match(l, /^([0-9]+)[ \t]+(core|bridge)[ \t]+([0-9-]+)([ \t]+(.*))?$/);
		if (!mm) continue;
		let ts = +mm[1];
		if (ts < since_ts) continue;
		push(out, { ts, role: mm[2], rc: +mm[3], msg: trim(mm[5] || '') });
	}
	return out;
}

function redact_detail(msg, st_mod) {
	if (!msg || msg == '') return '';
	try {
		let red = loadfile(`${LIB}/redact.uc`)();
		let cfg = st_mod.load_config();
		return substr(red.redact_text(msg, red.collect_config_secrets(cfg, `${RUN}/bridge.secret`)), 0, 200);
	}
	catch (e) {
		return 'Core exited unexpectedly (details redacted).';
	}
}

function rotate_good_to_prev() {
	if (!fs.stat(GOOD_CFG)) return false;
	if (fs.stat(GOOD_SUBS)) {
		if (!sync_subs_dir(GOOD_SUBS, PREV_SUBS))
			return false;
	}
	return copy_private_file(GOOD_CFG, PREV_CFG);
}

function watcher_alive(st) {
	let wp = `${st?.watcher_pid || ''}`;
	if (!match(wp, /^[0-9]+$/)) return false;
	let cmd = fs.readfile(`/proc/${wp}/cmdline`) || '';
	return index(cmd, 'rollback.uc') >= 0;
}

function handle_begin(opts) {
	if (!acquire_lock()) return 0;
	let spawn_gen = 0;
	try {
		ensure_rb_dir();
		let st = read_json_file(STATE_FILE) || { gen: 0, state: 'steady' };
		let cur_sha = file_sha256(UCI_CFG);
		let cur_subs = subs_dir_sha256();
		let good_exists = fs.stat(GOOD_CFG) != null;
		let good_sha = good_exists ? file_sha256(GOOD_CFG) : '';
		let good_subs = good_exists ? (st.good_subs_sha || '') : '';
		let now = time();
		let next_gen = +(st.gen || 0) + 1;

		if (opts.invalid) {
			// Failed -test / generate.uc: never overwrite good.config; mark invalid for manual rollback
			write_json_atomic(STATE_FILE, {
				...st,
				gen: next_gen,
				state: 'invalid',
				config_sha: cur_sha,
				subs_sha: cur_subs,
				applied_at: now,
				trigger: opts.trigger || 'reload'
			});
			spawn_gen = 0;
		}
		else if (st.state == 'pending') {
			// NEVER promote a pending config on a second reload (e.g. WAN ifup or cron)!
			let same_cfg = (cur_sha == (st.config_sha || '') && cur_subs == (st.subs_sha || ''));
			if (!opts.core_restarted && same_cfg) {
				// No-op reload while pending: keep existing watcher if alive, or respawn if orphaned.
				if (watcher_alive(st)) {
					spawn_gen = 0;
				}
				else {
					write_json_atomic(STATE_FILE, { ...st, gen: next_gen });
					spawn_gen = next_gen;
				}
			}
			else if (opts.core_restarted && same_cfg && st.is_rollback) {
				// Reload of a rolling-back config while core is down: keep is_rollback and crash.log intact!
				write_json_atomic(STATE_FILE, {
					...st,
					gen: next_gen,
					state: 'pending',
					is_rollback: true,
					config_sha: cur_sha,
					subs_sha: cur_subs
				});
				spawn_gen = next_gen;
			}
			else {
				// Config changed while pending or core restarted: stay pending, preserve is_seed/is_rollback, never write good.config.
				if (opts.core_restarted && !same_cfg)
					fs.unlink(CRASH_LOG);
				write_json_atomic(STATE_FILE, {
					...st,
					gen: next_gen,
					state: 'pending',
					is_seed: !good_exists ? true : !!st.is_seed,
					is_rollback: same_cfg ? !!st.is_rollback : false,
					config_sha: cur_sha,
					subs_sha: cur_subs,
					applied_at: same_cfg ? (st.applied_at || now) : now,
					trigger: opts.trigger || 'reload'
				});
				spawn_gen = next_gen;
			}
		}
		else if (!good_exists) {
			if (!opts.core_restarted) {
				if (copy_private_file(UCI_CFG, GOOD_CFG) && sync_subs_dir(SUBS_DIR, GOOD_SUBS)) {
					write_json_atomic(STATE_FILE, {
						gen: next_gen,
						state: 'steady',
						is_seed: false,
						is_rollback: false,
						config_sha: cur_sha,
						subs_sha: cur_subs,
						good_subs_sha: cur_subs,
						applied_at: now,
						trigger: opts.trigger || 'start'
					});
				}
				spawn_gen = 0;
			}
			else {
				fs.unlink(CRASH_LOG);
				write_json_atomic(STATE_FILE, {
					gen: next_gen,
					state: 'pending',
					is_seed: true,
					is_rollback: false,
					config_sha: cur_sha,
					subs_sha: cur_subs,
					good_subs_sha: '',
					applied_at: now,
					trigger: opts.trigger || 'start'
				});
				spawn_gen = next_gen;
			}
		}
		else if (st.state == 'rolling_back') {
			fs.unlink(CRASH_LOG);
			if (!opts.core_restarted) {
				if (copy_private_file(UCI_CFG, GOOD_CFG) && sync_subs_dir(SUBS_DIR, GOOD_SUBS)) {
					write_json_atomic(STATE_FILE, {
						...st,
						gen: next_gen,
						state: 'steady',
						is_seed: false,
						is_rollback: false,
						config_sha: cur_sha,
						subs_sha: cur_subs,
						good_subs_sha: cur_subs,
						applied_at: now,
						trigger: 'rollback'
					});
				}
				spawn_gen = 0;
			}
			else {
				write_json_atomic(STATE_FILE, {
					...st,
					gen: next_gen,
					state: 'pending',
					is_seed: false,
					is_rollback: true,
					config_sha: cur_sha,
					subs_sha: cur_subs,
					applied_at: now,
					trigger: 'rollback'
				});
				spawn_gen = next_gen;
			}
		}
		else if (!opts.core_restarted) {
			if (cur_sha != good_sha || cur_subs != good_subs) {
				// Rotate GOOD -> PREV FIRST so PREV_SUBS keeps the previous cache, not the new one!
				let rotated = false;
				let rot_ok = true;
				if (cur_sha != good_sha && good_exists) {
					rot_ok = rotate_good_to_prev();
					rotated = rot_ok;
				}
				if (rot_ok && sync_subs_dir(SUBS_DIR, GOOD_SUBS) && copy_private_file(UCI_CFG, GOOD_CFG)) {
					write_json_atomic(STATE_FILE, {
						...st,
						gen: next_gen,
						state: (cur_sha != good_sha) ? 'applied' : (st.state || 'steady'),
						is_seed: false,
						is_rollback: false,
						config_sha: cur_sha,
						subs_sha: cur_subs,
						good_subs_sha: cur_subs,
						prev_subs_sha: rotated ? good_subs : (st.prev_subs_sha || ''),
						applied_at: (cur_sha != good_sha) ? now : (st.applied_at || now),
						trigger: opts.trigger || 'reload'
					});
				}
			}
			spawn_gen = 0;
		}
		else {
			fs.unlink(CRASH_LOG);
			write_json_atomic(STATE_FILE, {
				...st,
				gen: next_gen,
				state: 'pending',
				is_seed: false,
				is_rollback: false,
				config_sha: cur_sha,
				subs_sha: cur_subs,
				applied_at: now,
				trigger: opts.trigger || 'reload'
			});
			spawn_gen = next_gen;
		}
	}
	catch (e) {
		spawn_gen = 0;
	}
	release_lock();
	return spawn_gen;
}

function handle_cancel() {
	if (!acquire_lock()) return;
	try {
		let st = read_json_file(STATE_FILE);
		if (st) {
			st.gen = +(st.gen || 0) + 1;
			if (st.state == 'pending') st.state = 'steady';
			write_json_atomic(STATE_FILE, st);
		}
	} catch (e) {}
	release_lock();
}

function perform_restore(opts) {
	opts ??= {};
	if (!acquire_lock())
		return { ok: false, error: 'Rollback lock is busy; try again.' };

	let reload_needed = false;
	let strict_preserved = false;
	let out = { ok: false, error: 'No previous configuration available.' };

	try {
		ensure_rb_dir();
		let st = read_json_file(STATE_FILE) || { gen: 0, state: 'steady' };
		if (opts.expect_gen != null && +(st.gen || 0) != opts.expect_gen) {
			release_lock();
			return { ok: false, error: 'Configuration generation changed; rollback cancelled.' };
		}

		let cur_sha = file_sha256(UCI_CFG);
		let cur_subs = subs_dir_sha256();
		if (opts.auto && ((st.config_sha && cur_sha != st.config_sha) || (st.subs_sha != null && cur_subs != st.subs_sha))) {
			release_lock();
			return { ok: false, error: 'Configuration was modified during watch; auto-rollback skipped.' };
		}

		let target = opts.auto ? (fs.stat(GOOD_CFG) ? GOOD_CFG : null) : select_target_path(st);
		if (!target) {
			release_lock();
			return { ok: false, error: 'No previous working configuration snapshot available.' };
		}
		let target_sha = file_sha256(target);
		if (!opts.auto) {
			if (!opts.expect_sha || opts.expect_sha == '') {
				release_lock();
				return { ok: false, error: 'Missing expect_sha for manual rollback; refresh and retry.' };
			}
			if (target_sha != opts.expect_sha) {
				release_lock();
				return { ok: false, error: 'Rollback target changed (another change was applied). Refresh and retry.' };
			}
		}
		else if (opts.expect_sha && opts.expect_sha != '' && target_sha != opts.expect_sha) {
			release_lock();
			return { ok: false, error: 'Rollback target changed.' };
		}

		let cur_is_strict = config_has_strict_ks(UCI_CFG);
		let target_is_strict = config_has_strict_ks(target);
		if (!opts.auto && cur_is_strict && !target_is_strict && opts.confirm_strict_downgrade !== true) {
			release_lock();
			return { ok: false, strict_downgrade_required: true, error: 'Rolling back would weaken strict kill-switch mode; explicit confirmation is required.' };
		}

		// Prepare the exact candidate content (including strict preservation) BEFORE touching live /etc/config/breakfree
		let raw_target = fs.readfile(target);
		if (raw_target == null) {
			release_lock();
			return { ok: false, error: 'Cannot read rollback snapshot.' };
		}
		let cand_content = raw_target;
		if (opts.auto && cur_is_strict && !target_is_strict) {
			let cand_dir = `${RB_DIR}/.cand-${PID}-${time()}`;
			let cand_save = `${cand_dir}/save`;
			if (!fs.mkdir(cand_dir, 0o700) || !fs.mkdir(cand_save, 0o700)) {
				system(`rm -rf ${sq(cand_dir)}`);
				release_lock();
				return { ok: false, error: 'Failed to create temporary strict-rollback staging directory.' };
			}
			let cand_path = `${cand_dir}/breakfree_rb`;
			let cfd = fs.open(cand_path, 'w', 0o600);
			let wrote_cand = (cfd && cfd.write(raw_target) == length(raw_target) && cfd.close());
			if (!wrote_cand) {
				system(`rm -rf ${sq(cand_dir)}`);
				release_lock();
				return { ok: false, error: 'Failed to stage strict-preserving rollback candidate.' };
			}
			fs.chmod(cand_path, 0o600);
			// Use isolated native libuci cursor + private savedir so live /tmp/.uci deltas never interfere
			let cc = uci.cursor(cand_dir, cand_save);
			let committed = false;
			if (cc) {
				cc.set('breakfree_rb', 'killswitch', 'killswitch');
				cc.set('breakfree_rb', 'killswitch', 'enabled', '1');
				cc.set('breakfree_rb', 'killswitch', 'mode', 'strict');
				committed = (cc.commit('breakfree_rb') === true);
			}
			let verified_strict = committed && config_has_strict_ks(cand_path);
			let updated_raw = verified_strict ? fs.readfile(cand_path) : null;
			system(`rm -rf ${sq(cand_dir)}`);
			if (!verified_strict || updated_raw == null) {
				release_lock();
				return { ok: false, error: 'Failed to enforce strict kill-switch on rollback candidate; rollback aborted to prevent downgrade.' };
			}
			cand_content = updated_raw;
			strict_preserved = true;
		}

		// Stage live UCI candidate FIRST on /etc/config before touching live subscription caches
		let tmp_uci = `/etc/config/.breakfree.rb.${PID}.tmp`;
		let fd = fs.open(tmp_uci, 'w', 0o600);
		if (!fd || fd.write(cand_content) != length(cand_content) || !fd.close()) {
			fs.unlink(tmp_uci);
			release_lock();
			return { ok: false, error: 'Failed to stage restored configuration.' };
		}
		fs.chmod(tmp_uci, 0o600);

		// Acquire SUBS_LOCK_DIR BEFORE checking current subscription digest and hold it continuously
		// across BOTH live cache verification/swap AND UCI rename so no concurrent writer can slip in.
		let target_subs_dir = (target == GOOD_CFG) ? GOOD_SUBS : PREV_SUBS;
		let target_subs_sha = (target == GOOD_CFG) ? (st.good_subs_sha || '') : (st.prev_subs_sha || '');
		let subs_bak = { dir: null };
		let held_subs_lock = acquire_dir_lock(SUBS_LOCK_DIR);
		if (!held_subs_lock) {
			fs.unlink(tmp_uci);
			release_lock();
			return { ok: false, error: 'Subscription cache lock is busy; rollback aborted.' };
		}
		let live_subs_now = subs_dir_sha256();
		// Re-verify auto-rollback subscription digest under SUBS_LOCK_DIR so a concurrent
		// subscription refresh finishing right before we acquired the lock is never overwritten.
		if (opts.auto && st.subs_sha != null && live_subs_now != st.subs_sha) {
			release_dir_lock(SUBS_LOCK_DIR);
			fs.unlink(tmp_uci);
			release_lock();
			return { ok: false, error: 'Subscription cache was modified during watch; auto-rollback skipped.' };
		}
		if (live_subs_now != target_subs_sha) {
			if (!fs.stat(target_subs_dir)) {
				release_dir_lock(SUBS_LOCK_DIR);
				fs.unlink(tmp_uci);
				release_lock();
				return { ok: false, error: 'Missing required subscription cache snapshot; rollback aborted.' };
			}
			if (!sync_subs_dir(target_subs_dir, SUBS_DIR, { already_locked: true, expect_sha: target_subs_sha, keep_backup_out: subs_bak })) {
				release_dir_lock(SUBS_LOCK_DIR);
				fs.unlink(tmp_uci);
				release_lock();
				return { ok: false, error: 'Failed to verify or restore paired subscription cache snapshot; rollback aborted.' };
			}
		}

		// Save rejected config for debugging (0600, never included in diagnostic bundle)
		copy_private_file(UCI_CFG, REJECTED_CFG);

		if (!fs.rename(tmp_uci, UCI_CFG)) {
			fs.unlink(tmp_uci);
			if (subs_bak.dir)
				restore_live_subs_backup(subs_bak.dir, held_subs_lock);
			if (held_subs_lock)
				release_dir_lock(SUBS_LOCK_DIR);
			release_lock();
			return { ok: false, error: 'Failed to replace /etc/config/breakfree.' };
		}
		fs.chmod(UCI_CFG, 0o600);
		if (subs_bak.dir)
			system(`rm -rf ${sq(subs_bak.dir)}`);
		if (held_subs_lock)
			release_dir_lock(SUBS_LOCK_DIR);

		// Mark rolling_back BEFORE releasing lock so next reload knows not to loop
		write_json_atomic(STATE_FILE, {
			...st,
			gen: +(st.gen || 0) + 1,
			state: 'rolling_back',
			is_rollback: true,
			config_sha: file_sha256(UCI_CFG),
			subs_sha: subs_dir_sha256(),
			applied_at: time()
		});

		if (opts.auto) {
			write_json_atomic(NOTICE_FILE, {
				id: `rb_${time()}_${PID}`,
				kind: 'auto_rollback',
				time: time(),
				reason: opts.reason || 'Proxy core crashed right after applying changes.',
				detail: opts.detail || '',
				strict_preserved
			});
		}
		else {
			fs.unlink(NOTICE_FILE);
		}

		reload_needed = true;
		out = { ok: true, strict_preserved };
	}
	catch (e) {
		out = { ok: false, error: `Rollback error: ${e}` };
	}

	// CRITICAL: never hold rollback lock while invoking /etc/init.d/breakfree reload
	release_lock();

	if (reload_needed) {
		let rc = system('/etc/init.d/breakfree reload </dev/null >/dev/null 2>&1');
		if (rc != 0) {
			out.ok = false;
			out.restored = true;
			out.error = 'Configuration restored, but service reload reported an error.';
			out.reload_warning = out.error;
		}
	}
	return out;
}

function handle_watch(gen) {
	let st_mod = loadfile(`${LIB}/status.uc`)();
	// Record live watcher PID so handle_begin() can detect orphaned pending state
	if (acquire_lock()) {
		try {
			let st0 = read_json_file(STATE_FILE);
			if (st0 && +(st0.gen || 0) == gen && st0.state == 'pending')
				write_json_atomic(STATE_FILE, { ...st0, watcher_pid: PID });
		} catch (e) {}
		release_lock();
	}

	let started = time();
	let healthy_streak = 0;
	let prev_crash_count = 0;
	let maint_waited = 0;

	for (let tick = 0; tick < 32; tick++) {
		system('sleep 1');
		// Pause verification during package maintenance instead of abandoning pending state
		if (is_maint_live()) {
			if (maint_waited < 180) {
				maint_waited++;
				tick--;
				started++;
				healthy_streak = 0;
				continue;
			}
			break;
		}

		let st = read_json_file(STATE_FILE);
		if (!st || +(st.gen || 0) != gen || st.state != 'pending')
			return 0;

		let cfg = st_mod.load_config();
		if (cfg.globals.enabled != '1')
			return 0;

		let crashes = read_crashes_since((st.applied_at || started) - 1);
		let proc = st_mod.processes();
		let bridge_req = fs.stat(`${RUN}/bridge.json`) != null;
		let healthy = proc.core &&
			tproxy_listening(cfg.globals.tproxy_port || 12345) &&
			st_mod.has_nft_table('breakfree') &&
			(!bridge_req || proc.bridge);

		if (healthy && length(crashes) == prev_crash_count)
			healthy_streak++;
		else
			healthy_streak = 0;
		prev_crash_count = length(crashes);

		let elapsed = time() - started;

		// Promote once healthy for 10 consecutive seconds (min 12s window) with zero crashes
		if (elapsed >= 12 && healthy_streak >= 10 && length(crashes) == 0) {
			if (!acquire_lock()) return 0;
			try {
				let st2 = read_json_file(STATE_FILE);
				let cur_sha = file_sha256(UCI_CFG);
				let cur_subs = subs_dir_sha256();
				if (st2 && +(st2.gen || 0) == gen && st2.state == 'pending' &&
					cur_sha == st2.config_sha && cur_subs == (st2.subs_sha || '')) {
					let good_exists = fs.stat(GOOD_CFG) != null;
					let good_sha = good_exists ? file_sha256(GOOD_CFG) : '';
					let prev_good_subs = st2.good_subs_sha || '';
					let rotated = false;
					let rot_ok = true;
					if (good_exists && good_sha != cur_sha && !st2.is_rollback && !st2.is_seed) {
						rot_ok = rotate_good_to_prev();
						rotated = rot_ok;
					}
					if (rot_ok && sync_subs_dir(SUBS_DIR, GOOD_SUBS) && copy_private_file(UCI_CFG, GOOD_CFG)) {
						write_json_atomic(STATE_FILE, {
							...st2,
							state: (st2.is_seed || st2.is_rollback) ? 'steady' : 'applied',
							is_seed: false,
							is_rollback: false,
							good_subs_sha: cur_subs,
							prev_subs_sha: rotated ? prev_good_subs : (st2.prev_subs_sha || '')
						});
					}
				}
			} catch (e) {}
			release_lock();
			return 0;
		}

		// Early crash verdict: >=2 crashes, OR >=1 crash and still unhealthy at >=12s
		let crashed_out = (length(crashes) >= 2) || (length(crashes) >= 1 && elapsed >= 12 && !healthy);
		if (crashed_out) {
			let last_c = crashes[length(crashes) - 1];
			let role_lbl = (last_c.role == 'bridge') ? 'Engine bridge' : 'Proxy core';
			let reason = `${role_lbl} exited unexpectedly (code ${last_c.rc}) right after applying changes.`;
			let detail = redact_detail(last_c.msg, st_mod);

			let verdict_action = 'none';
			if (acquire_lock()) {
				try {
					let st2 = read_json_file(STATE_FILE);
					let cur_sha = file_sha256(UCI_CFG);
					let cur_subs = subs_dir_sha256();
					if (st2 && +(st2.gen || 0) == gen && st2.state == 'pending' &&
						cur_sha == st2.config_sha && cur_subs == (st2.subs_sha || '')) {
						if (st2.is_rollback) {
							write_json_atomic(STATE_FILE, { ...st2, state: 'rollback_failed', is_rollback: false });
							write_json_atomic(NOTICE_FILE, {
								id: `rbf_${time()}_${PID}`,
								kind: 'rollback_failed',
								time: time(),
								reason: 'Automatic rollback failed: previous configuration also crashed on startup.',
								detail
							});
							verdict_action = 'done_fail';
						}
						else {
							let good_sha = fs.stat(GOOD_CFG) ? file_sha256(GOOD_CFG) : '';
							let has_diff = (!st2.is_seed && good_sha != '' && (cur_sha != good_sha || cur_subs != (st2.good_subs_sha || '')));
							if (!has_diff) {
								write_json_atomic(STATE_FILE, { ...st2, state: 'unverified' });
								write_json_atomic(NOTICE_FILE, {
									id: `cw_${time()}_${PID}`,
									kind: 'crash_warning',
									time: time(),
									reason,
									detail
								});
								verdict_action = 'done_fail';
							}
							else {
								verdict_action = 'restore';
							}
						}
					}
				} catch (e) {}
				release_lock();
			}
			if (verdict_action == 'restore') {
				system(`logger -t breakfree -p daemon.err ${sq(`auto-rollback triggered: ${reason}`)}`);
				perform_restore({ auto: true, expect_gen: gen, reason, detail });
				return 0;
			}
			return (verdict_action == 'done_fail') ? 1 : 0;
		}
	}

	// End of 30s window without clean promotion or crash verdict
	if (!acquire_lock()) return 0;
	try {
		let st2 = read_json_file(STATE_FILE);
		let cur_sha = file_sha256(UCI_CFG);
		let cur_subs = subs_dir_sha256();
		if (st2 && +(st2.gen || 0) == gen && st2.state == 'pending' &&
			cur_sha == st2.config_sha && cur_subs == (st2.subs_sha || '')) {
			let crashes = read_crashes_since((st2.applied_at || started) - 1);
			let cfg = st_mod.load_config();
			let proc = st_mod.processes();
			let healthy = proc.core && tproxy_listening(cfg.globals.tproxy_port || 12345) && st_mod.has_nft_table('breakfree');
			if (healthy && length(crashes) == 1) {
				let prev_good_subs = st2.good_subs_sha || '';
				let rotated = false;
				let rot_ok = true;
				if (fs.stat(GOOD_CFG) && file_sha256(GOOD_CFG) != cur_sha && !st2.is_rollback && !st2.is_seed) {
					rot_ok = rotate_good_to_prev();
					rotated = rot_ok;
				}
				if (rot_ok && sync_subs_dir(SUBS_DIR, GOOD_SUBS) && copy_private_file(UCI_CFG, GOOD_CFG)) {
					write_json_atomic(STATE_FILE, {
						...st2,
						state: 'applied',
						is_seed: false,
						is_rollback: false,
						good_subs_sha: cur_subs,
						prev_subs_sha: rotated ? prev_good_subs : (st2.prev_subs_sha || '')
					});
					write_json_atomic(NOTICE_FILE, {
						id: `cw_${time()}_${PID}`,
						kind: 'crash_warning',
						time: time(),
						reason: 'Proxy core restarted once during startup, then recovered.',
						detail: redact_detail(crashes[0].msg, st_mod)
					});
				}
			}
			else {
				write_json_atomic(STATE_FILE, { ...st2, state: 'unverified' });
			}
		}
	} catch (e) {}
	release_lock();
	return 0;
}

if (global.BREAKFREE_ROLLBACK_LIB || length(ARGV) == 0) {
	return {
		RB_DIR, STATE_FILE, NOTICE_FILE, CRASH_LOG,
		summary, dismiss_notice, perform_restore
	};
}

let cmd = shift(ARGV);
if (cmd == 'begin') {
	let opts = { trigger: 'reload', core_restarted: false, invalid: false };
	while (length(ARGV)) {
		let a = shift(ARGV);
		if (a == '--trigger' && length(ARGV)) opts.trigger = shift(ARGV);
		else if (a == '--core-restarted' && length(ARGV)) opts.core_restarted = (shift(ARGV) == '1');
		else if (a == '--invalid' && length(ARGV)) opts.invalid = (shift(ARGV) == '1');
	}
	let g = handle_begin(opts);
	printf('%d\n', g);
	exit(0);
}
else if (cmd == 'watch' && length(ARGV)) {
	let g = +shift(ARGV);
	if (g > 0) exit(handle_watch(g));
	exit(0);
}
else if (cmd == 'restore') {
	let expect_sha = '';
	let confirm_strict_downgrade = false;
	while (length(ARGV)) {
		let a = shift(ARGV);
		if (a == '--expect-sha' && length(ARGV)) expect_sha = shift(ARGV);
		else if (a == '--confirm-strict-downgrade') confirm_strict_downgrade = true;
	}
	if (expect_sha == '')
		expect_sha = summary().target_sha || '';
	let r = perform_restore({ auto: false, expect_sha, confirm_strict_downgrade });
	printf('%.J\n', r);
	exit(r.ok ? 0 : 1);
}
else if (cmd == 'cancel') {
	handle_cancel();
	exit(0);
}
else if (cmd == 'status') {
	printf('%.J\n', summary());
	exit(0);
}
else if (cmd == 'dismiss') {
	let r = dismiss_notice(shift(ARGV) || '');
	printf('%.J\n', r);
	exit(0);
}
else {
	fs.stderr.write('usage: rollback.uc begin|watch|restore|cancel|status|dismiss\n');
	exit(2);
}

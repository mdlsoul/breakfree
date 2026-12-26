#!/usr/bin/ucode -S
// Schema migration runner for /etc/config/breakfree.
// Runs idempotently on package upgrade and service start; creates a chmod-600
// backup before mutating config and never alters user-chosen settings.

'use strict';

import * as fs from 'fs';
import * as uci from 'uci';

const CURRENT_VERSION = 1;
const CFG_PATH = '/etc/config/breakfree';

function ensure_perm() {
	if (fs.stat(CFG_PATH))
		fs.chmod(CFG_PATH, 0o600);
}

function backup_before_migrate(from_ver) {
	let raw = fs.readfile(CFG_PATH);
	if (raw == null)
		return null;
	let dst = `${CFG_PATH}.pre-migrate-v${from_ver}-${time()}`;
	let fd = fs.open(dst, 'w', 0o600);
	if (!fd)
		return null;
	let ok = (fd.write(raw) == length(raw));
	ok = fd.close() && ok;
	if (!ok) {
		fs.unlink(dst);
		return null;
	}
	fs.chmod(dst, 0o600);
	return dst;
}

function migrate() {
	if (!fs.stat(CFG_PATH))
		return { ok: true, migrated: false, version: CURRENT_VERSION };

	let cur = uci.cursor();
	if (cur.get('breakfree', 'main') == null) {
		ensure_perm();
		return { ok: false, migrated: false, error: 'missing breakfree.main section' };
	}

	let raw_ver = cur.get('breakfree', 'main', 'config_version');
	let from_ver = raw_ver != null ? +raw_ver : 0;
	let ver = from_ver;
	if (ver >= CURRENT_VERSION) {
		ensure_perm();
		return { ok: true, migrated: false, version: ver };
	}

	let backup = backup_before_migrate(from_ver);

	// v0 -> v1: stamp config_version on unversioned configs without changing user options
	if (ver < 1) {
		ver = 1;
	}

	// Future migrations append here:
	// if (ver < 2) { ... ver = 2; }

	if (!cur.set('breakfree', 'main', 'config_version', `${ver}`) || !cur.commit('breakfree'))
		return { ok: false, migrated: false, from: from_ver, backup, error: 'failed to persist migrated config_version' };

	ensure_perm();
	return { ok: true, migrated: true, from: from_ver, version: ver, backup };
}

if (global.BREAKFREE_MIGRATE_LIB)
	return { CURRENT_VERSION, migrate };

let res = migrate();
printf('%.J\n', res);
exit(res.ok ? 0 : 1);

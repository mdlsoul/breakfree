// Native OpenWrt package manager integration (apk 25.12+ and opkg 23.05/24.10)
// for breakfree self-updates and optional component management (xray-core, sing-box, nfqws2, breakfree-awg).

'use strict';

import * as fs from 'fs';

const LIB = '/usr/share/breakfree';
const RUN = '/var/run/breakfree';
const PID = fs.readlink('/proc/self') || `${time()}`;
const MAINT_MARKER = `${RUN}/pkg-maintenance`;
const REFRESH_STAMP = `${RUN}/pkg-last-refresh`;
const PKG_LOCK_DIR = '/var/lock/breakfree-packages.lock.d';
const PKG_LOCK_PID = `${PKG_LOCK_DIR}/pid`;
const ACTIVE_JOB_FILE = `${PKG_LOCK_DIR}/job`;

const ALLOWED_COMPONENTS = {
	breakfree: true,
	'xray-core': true,
	'sing-box': true,
	nfqws2: true,
	'breakfree-awg': true,
	'dnscrypt-proxy2': true
};

const EXTERNAL_BINS = {
	'xray-core': [ '/usr/bin/xray', '/usr/local/bin/xray' ],
	'sing-box': [ '/usr/bin/sing-box', '/usr/local/bin/sing-box' ],
	nfqws2: [ '/usr/bin/nfqws2', '/usr/sbin/nfqws2', '/opt/zapret2/nfq2/nfqws2' ],
	'breakfree-awg': [ '/usr/bin/breakfree-awg' ]
};

const load = loadfile(`${LIB}/load.uc`)();

function sq(s) {
	return "'" + replace(`${s ?? ''}`, "'", "'\\''") + "'";
}

function sanitize_url_display(url) {
	if (type(url) != 'string' || trim(url) == '')
		return null;
	let s = trim(url);
	// Strip userinfo (user:pass@) and query/fragment tokens
	s = replace(s, /^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)[^\/ \t\r\n@]+@/, '$1');
	let q = index(s, '?');
	if (q >= 0) s = substr(s, 0, q);
	let h = index(s, '#');
	if (h >= 0) s = substr(s, 0, h);
	return s;
}

function sanitize_err_text(raw) {
	let s = trim(`${raw ?? ''}`);
	if (s == '') return '';
	let red = load('redact');
	s = red.redact_text(s, []);
	// Also strip query strings from any URLs in error output
	s = replace(s, /(https?:\/\/[^ \t\r\n?#]+)\?[^ \t\r\n'"]+/g, '$1?[REDACTED]');
	return (length(s) > 260) ? substr(s, 0, 260) : s;
}

function run_cmd(cmd) {
	let p = fs.popen(`${cmd} 2>&1`, 'r');
	if (!p)
		return { code: 127, out: 'popen failed' };
	let out = p.read('all') ?? '';
	let rc = p.close();
	return { code: (rc == null) ? 1 : ((rc >= 256) ? (rc >> 8) : rc), out };
}

function detect_mgr() {
	for (let p in [ '/usr/bin/apk', '/sbin/apk', '/bin/apk' ])
		if (fs.stat(p)) return 'apk';
	for (let p in [ '/bin/opkg', '/usr/bin/opkg' ])
		if (fs.stat(p)) return 'opkg';
	return null;
}

function map_arch_to_isa(arch) {
	let a = trim(arch || '');
	if (match(a, /^aarch64_be/)) return null;
	if (match(a, /^aarch64(_|$)/)) return 'arm64';
	if (a == 'x86_64') return 'amd64';
	// apk calls a CPU armv7 only when it has an FPU
	if (a == 'armv7' || match(a, /^arm_cortex-(a7|a9|a15)_/)) return 'armv7';
	if (a == 'mipsel_24kc') return 'mipsle';
	if (match(a, /^riscv64(_|$)/)) return 'riscv64';
	return null;
}

function detect_arch(mgr) {
	if (mgr == 'apk') {
		// apk on ARM64 prints a bare "aarch64"; the file has the OpenWrt name, e.g. aarch64_cortex-a53
		for (let line in split(fs.readfile('/etc/apk/arch') || '', '\n'))
			if (match(line, /^[a-z0-9]/)) return trim(line);
		let r = run_cmd('apk --print-arch');
		return r.code == 0 ? trim(split(r.out, '\n')[0] || '') : '';
	}
	if (mgr == 'opkg') {
		let r = run_cmd('opkg print-architecture');
		if (r.code != 0) return '';
		let best = '';
		let best_p = -1;
		for (let line in split(r.out, '\n')) {
			let parts = split(trim(line), /[ \t]+/);
			if (length(parts) >= 3 && parts[0] == 'arch' && parts[1] != 'all' && parts[1] != 'noarch') {
				let pr = +parts[2];
				if (pr >= best_p) {
					best_p = pr;
					best = parts[1];
				}
			}
		}
		return best;
	}
	return '';
}

function opkg_lists_dir() {
	for (let f in [ '/etc/opkg.conf', '/etc/opkg/distfeeds.conf' ]) {
		let raw = fs.readfile(f);
		if (!raw) continue;
		for (let line in split(raw, '\n')) {
			let m = match(trim(line), /^lists_dir[ \t]+ext[ \t]+([^ \t#]+)/);
			if (m) return m[1];
		}
	}
	return '/var/opkg-lists';
}

function inspect_feed_internal(mgr) {
	let arch = detect_arch(mgr);
	let expected_isa = map_arch_to_isa(arch);
	let info = {
		mgr,
		arch,
		expected_isa,
		configured: false,
		key_present: false,
		raw_url: null,
		url: null,
		feed_isa: null,
		arch_mismatch: false,
		index_present: false,
		sig_ok: true,
		last_checked: +(trim(fs.readfile(REFRESH_STAMP) || '') || 0) || null
	};

	if (mgr == 'apk') {
		let repo_txt = fs.readfile('/etc/apk/repositories.d/breakfree.list') || '';
		for (let line in split(repo_txt, '\n')) {
			let l = trim(line);
			if (l == '' || substr(l, 0, 1) == '#') continue;
			info.configured = true;
			info.raw_url = l;
			info.url = sanitize_url_display(l);
			let im = match(info.url || l, /\/packages\/([A-Za-z0-9_-]+)\/packages\.adb$/);
			if (im) info.feed_isa = im[1];
			break;
		}
		let key_txt = fs.readfile('/etc/apk/keys/breakfree.pem') || '';
		info.key_present = (index(key_txt, 'BEGIN PUBLIC KEY') >= 0);

		if (info.configured) {
			for (let d in [ '/etc/apk/cache', '/var/cache/apk', '/lib/apk/db' ]) {
				let entries = fs.lsdir(d) || [];
				for (let fn in entries) {
					if (match(fn, /^APKINDEX\./)) {
						info.index_present = true;
						let st = fs.stat(`${d}/${fn}`);
						if (st?.mtime && (!info.last_checked || st.mtime > info.last_checked))
							info.last_checked = st.mtime;
					}
				}
			}
		}
	}
	else if (mgr == 'opkg') {
		let cf = fs.readfile('/etc/opkg/customfeeds.conf') || '';
		for (let line in split(cf, '\n')) {
			let m = match(trim(line), /^src\/gz[ \t]+breakfree[ \t]+([^ \t#]+)/);
			if (m) {
				info.configured = true;
				info.raw_url = m[1];
				info.url = sanitize_url_display(m[1]);
				let im = match(info.url || m[1], /\/opkg\/([A-Za-z0-9_-]+)\/?$/);
				if (im) info.feed_isa = im[1];
				break;
			}
		}
		let keyid = trim(fs.readfile('/etc/breakfree/feed-keyid') || '');
		if (keyid != '' && fs.stat(`/etc/opkg/keys/${keyid}`)) {
			info.key_present = true;
		}
		else {
			for (let fn in (fs.lsdir('/etc/opkg/keys') || [])) {
				let raw = fs.readfile(`/etc/opkg/keys/${fn}`) || '';
				if (index(lc(raw), 'breakfree') >= 0) {
					info.key_present = true;
					break;
				}
			}
		}
		let ldir = opkg_lists_dir();
		let list_path = `${ldir}/breakfree`;
		let lst = fs.stat(list_path);
		if (lst && lst.size > 0) {
			info.index_present = true;
			if (!info.last_checked || (lst.mtime && lst.mtime > info.last_checked))
				info.last_checked = lst.mtime;
			// Strictly require a valid detached .sig verified by opkg-key
			if (!fs.stat(`${list_path}.sig`)) {
				info.sig_ok = false;
			}
			else {
				let vr = run_cmd(`opkg-key verify ${sq(`${list_path}.sig`)} ${sq(list_path)}`);
				info.sig_ok = (vr.code == 0);
			}
		}
	}

	if (info.configured && info.feed_isa && expected_isa && info.feed_isa != expected_isa)
		info.arch_mismatch = true;

	return info;
}

function public_feed_info(feed) {
	return {
		mgr: feed.mgr,
		arch: feed.arch,
		expected_isa: feed.expected_isa,
		configured: feed.configured,
		key_present: feed.key_present,
		url: feed.url,
		feed_isa: feed.feed_isa,
		arch_mismatch: feed.arch_mismatch,
		index_present: feed.index_present,
		sig_ok: feed.sig_ok,
		last_checked: feed.last_checked
	};
}

function inspect_feed(mgr) {
	return public_feed_info(inspect_feed_internal(mgr));
}

function df_avail_kb(path) {
	let r = run_cmd(`df -Pk ${sq(path)}`);
	if (r.code != 0) return null;
	let lines = split(trim(r.out), '\n');
	if (length(lines) < 2) return null;
	let parts = split(trim(lines[length(lines) - 1]), /[ \t]+/);
	if (length(parts) < 4 || !match(parts[3], /^[0-9]+$/))
		return null;
	return +parts[3];
}

function storage_info() {
	let root_mount = fs.stat('/overlay') ? '/overlay' : '/';
	let root_avail_kb = df_avail_kb(root_mount);
	if (root_avail_kb == null && root_mount != '/') {
		root_mount = '/';
		root_avail_kb = df_avail_kb('/');
	}
	let tmp_avail_kb = df_avail_kb('/tmp');
	return {
		mount: root_mount,
		root_avail_kb,
		tmp_avail_kb
	};
}

function version_cmp(mgr, v1, v2) {
	if (!v1 || !v2) return 0;
	if (v1 == v2) return 0;
	if (mgr == 'apk') {
		let r = run_cmd(`apk version -t ${sq(v1)} ${sq(v2)}`);
		let c = trim(r.out);
		if (c == '<') return -1;
		if (c == '>') return 1;
		return 0;
	}
	if (mgr == 'opkg') {
		if (run_cmd(`opkg compare-versions ${sq(v1)} '<<' ${sq(v2)}`).code == 0)
			return -1;
		if (run_cmd(`opkg compare-versions ${sq(v2)} '<<' ${sq(v1)}`).code == 0)
			return 1;
		return 0;
	}
	return 0;
}

function apk_query_json(args_str) {
	let r = run_cmd(`apk query --no-network --format json ${args_str}`);
	if (r.code != 0 || trim(r.out) == '')
		return null;
	let j = null;
	try { j = json(r.out); } catch (e) { j = null; }
	return (type(j) == 'array') ? j : null;
}

function official_apk_repo_urls() {
	let urls = [];
	// Strictly official OpenWrt distribution feeds only (never generic /etc/apk/repositories)
	let txt = fs.readfile('/etc/apk/repositories.d/distfeeds.list') || '';
	for (let line in split(txt, '\n')) {
		let l = trim(line);
		if (l == '' || substr(l, 0, 1) == '#') continue;
		if (!(l in urls)) push(urls, l);
	}
	return urls;
}

function download_verified_bf_ipk(feed_url, nm, rec, tmp_dir) {
	if (!feed_url || !rec?.filename || !rec?.sha256 || !match(rec.sha256, /^[0-9a-fA-F]{64}$/))
		return { ok: false, error: `Signed breakfree index is missing filename or SHA256 metadata for ${nm}.` };
	let rel = trim(`${rec.filename}`);
	if (rel == '' || substr(rel, 0, 1) == '/' || index(rel, '..') >= 0 || match(rel, /[ \t\r\n]/))
		return { ok: false, error: `Invalid package filename in breakfree index for ${nm}.` };
	let parts = split(rel, '/');
	let fname = parts[length(parts) - 1];
	let ipk_file = `${tmp_dir}/${fname}`;
	let base_url = replace(trim(feed_url), /\/+$/, '');
	let pkg_url = `${base_url}/${rel}`;
	let dl = run_cmd(`curl -q -fsSL --globoff --connect-timeout 15 --max-time 120 --max-filesize 67108864 -o ${sq(ipk_file)} -- ${sq(pkg_url)}`);
	if (dl.code != 0 || !fs.stat(ipk_file))
		return { ok: false, error: `Download failed for ${nm}: ${sanitize_err_text(dl.out)}` };
	let sh = run_cmd(`sha256sum ${sq(ipk_file)}`);
	let got = split(trim(sh.out), /[ \t]+/)[0] || '';
	if (lc(got) != lc(rec.sha256)) {
		fs.unlink(ipk_file);
		return { ok: false, error: `Checksum mismatch for ${nm}; installation aborted.` };
	}
	return { ok: true, path: ipk_file };
}

function build_isolated_opkg_env(dir, mode) {
	// OpenWrt's opkg unconditionally loads /etc/opkg/*.conf even when `-f` is given unless OPKG_CONF_DIR is overridden.
	let conf_dir = `${dir}/opkg-conf-${mode}.d`;
	if (!fs.stat(conf_dir) && !fs.mkdir(conf_dir, 0o700))
		return null;
	fs.chmod(conf_dir, 0o700);
	let base = fs.readfile('/etc/opkg.conf') || '';
	let lines = [];
	for (let line in split(base, '\n')) {
		let l = trim(line);
		if (l == '' || substr(l, 0, 1) == '#') continue;
		if (match(l, /^src(\/gz)?[ \t]/)) continue;
		push(lines, l);
	}
	let added_off = 0;
	let added_bf = 0;
	if (mode == 'openwrt' || mode == 'breakfree_install') {
		let df = fs.readfile('/etc/opkg/distfeeds.conf') || '';
		for (let line in split(df, '\n')) {
			let l = trim(line);
			let m = match(l, /^src(\/gz)?[ \t]+([A-Za-z0-9._-]+)[ \t]+/);
			if (m && m[2] != 'breakfree') {
				push(lines, l);
				added_off++;
			}
		}
	}
	if (mode == 'breakfree' || mode == 'breakfree_install') {
		let cf = fs.readfile('/etc/opkg/customfeeds.conf') || '';
		for (let line in split(cf, '\n')) {
			let l = trim(line);
			if (match(l, /^src\/gz[ \t]+breakfree[ \t]+/)) {
				push(lines, l);
				added_bf++;
			}
		}
	}
	if ((mode == 'openwrt' && added_off == 0) ||
		(mode == 'breakfree' && added_bf == 0) ||
		(mode == 'breakfree_install' && added_bf == 0))
		return null;
	let conf_path = `${dir}/opkg-${mode}.conf`;
	let fd = fs.open(conf_path, 'w', 0o600);
	if (!fd) return null;
	let content = join('\n', lines) + '\n';
	let ok = (fd.write(content) == length(content));
	ok = fd.close() && ok;
	if (!ok) {
		fs.unlink(conf_path);
		return null;
	}
	fs.chmod(conf_path, 0o600);
	return { conf: conf_path, conf_dir, cmd: `OPKG_CONF_DIR=${sq(conf_dir)} opkg -f ${sq(conf_path)}` };
}

function dnscrypt_pids() {
	let pids = [];
	for (let e in (fs.lsdir('/proc') || [])) {
		if (!match(e, /^[0-9]+$/)) continue;
		let cmd0 = split(fs.readfile(`/proc/${e}/cmdline`) || '', '\0', 2)[0] || '';
		if (match(cmd0, /(^|\/)dnscrypt-proxy$/))
			push(pids, e);
	}
	sort(pids);
	return pids;
}

function has_fresh_dnscrypt_pid(old_pids) {
	let cur = dnscrypt_pids();
	if (!length(cur)) return false;
	let old_set = {};
	for (let p in (old_pids || [])) old_set[p] = true;
	for (let p in cur) {
		if (old_set[p]) return false;
		let exe = fs.readlink(`/proc/${p}/exe`) || '';
		if (exe == '' || index(exe, ' (deleted)') >= 0) return false;
	}
	return true;
}

function verify_dns_after_update(st_mod, dns_was_attached, dns_was_ready, dns_old_pids) {
	if (dns_was_attached) {
		let ar = run_cmd(`${sq(`${LIB}/dnscrypt.sh`)} attach`);
		if (ar.code != 0)
			return 'Updated dnscrypt-proxy2, but re-attaching breakfree DNS configuration failed.';
	}
	let need_restart = dns_was_ready || length(dns_old_pids || []) > 0;
	if (need_restart) {
		// Explicitly restart so apk/opkg binary replacement never leaves an old PID with (deleted) exe.
		run_cmd('/etc/init.d/dnscrypt-proxy restart');
		let fresh_ok = false;
		for (let i = 0; i < 8; i++) {
			if (has_fresh_dnscrypt_pid(dns_old_pids) && (!dns_was_ready || st_mod.dns.detect().state == 'ready')) {
				fresh_ok = true;
				break;
			}
			if (i == 3)
				run_cmd('/etc/init.d/dnscrypt-proxy restart');
			sleep(1000);
		}
		if (!fresh_ok) {
			if (!has_fresh_dnscrypt_pid(dns_old_pids))
				return 'Updated dnscrypt-proxy2, but dnscrypt-proxy did not restart with the updated binary.';
			return 'Updated dnscrypt-proxy2, but Encrypted DNS verification did not return ready.';
		}
	}
	if (dns_was_ready) {
		let listen = st_mod.toml.parse_listen(st_mod.TOML) || { host: '127.0.0.1', port: 5353 };
		let p_dc = null;
		for (let i = 0; i < 3; i++) {
			p_dc = st_mod.dns.dns_probe('openwrt.org', listen.host, listen.port, 3);
			if (p_dc?.ok) break;
			if (i == 0) run_cmd('/etc/init.d/dnscrypt-proxy restart');
			sleep(1000);
		}
		if (!p_dc?.ok)
			return `Updated dnscrypt-proxy2, but live DNS probe on ${listen.host}:${listen.port} failed.`;
		if (!has_fresh_dnscrypt_pid(dns_old_pids))
			return 'Updated dnscrypt-proxy2, but dnscrypt-proxy did not restart with the updated binary.';
		let p_dm = st_mod.dns.dns_probe('openwrt.org', '127.0.0.1', 53, 2);
		if (!p_dm?.ok)
			return 'Updated dnscrypt-proxy2, but live DNS probe via dnsmasq (127.0.0.1:53) failed.';
	}
	return null;
}

function official_opkg_feed_names() {
	let names = [];
	let txt = fs.readfile('/etc/opkg/distfeeds.conf') || '';
	for (let line in split(txt, '\n')) {
		let m = match(trim(line), /^src(\/gz)?[ \t]+([A-Za-z0-9._-]+)[ \t]+/);
		if (m && m[2] != 'breakfree' && !(m[2] in names))
			push(names, m[2]);
	}
	return names;
}

function query_apk_state(feed) {
	let installed = {};
	let installed_sizes = {};
	let bf_cand = {};
	let other_cand = {};
	let openwrt_cand = {};

	let inst_arr = apk_query_json('--installed --fields name,version,installed-size --match name breakfree luci-app-breakfree "luci-i18n-breakfree-*" xray-core sing-box nfqws2 breakfree-awg dnscrypt-proxy2');
	if (inst_arr) {
		for (let it in inst_arr) {
			if (it?.name && it?.version) {
				installed[it.name] = `${it.version}`;
				installed_sizes[it.name] = +(it['installed-size'] || 0);
			}
		}
	}
	else {
		let r = run_cmd('apk list -I breakfree luci-app-breakfree "luci-i18n-breakfree-*" xray-core sing-box nfqws2 breakfree-awg dnscrypt-proxy2');
		for (let line in split(r.out, '\n')) {
			let m = match(trim(line), /^(breakfree|luci-app-breakfree|luci-i18n-breakfree-[A-Za-z0-9_-]+|xray-core|sing-box|nfqws2|breakfree-awg|dnscrypt-proxy2)-([0-9][^ ]*)[ \t]/);
			if (m) installed[m[1]] = m[2];
		}
	}

	let cand_arr = apk_query_json('--from repositories --all-matches --fields name,version,installed-size,file-size,repositories --match name breakfree luci-app-breakfree "luci-i18n-breakfree-*" xray-core sing-box nfqws2 breakfree-awg dnscrypt-proxy2');
	let repo_url = feed.raw_url || '';
	let dist_urls = official_apk_repo_urls();
	if (cand_arr) {
		for (let it in cand_arr) {
			let nm = it?.name;
			let ver = it?.version ? `${it.version}` : '';
			if (!nm || !ver) continue;
			let repos = (type(it.repositories) == 'array') ? it.repositories : [];
			let from_bf = false;
			let from_dist = false;
			for (let rurl in repos) {
				if (repo_url != '' && (rurl == repo_url || index(rurl, repo_url) >= 0))
					from_bf = true;
				for (let du in dist_urls) {
					if (rurl == du || index(rurl, du) >= 0) {
						from_dist = true;
						break;
					}
				}
			}
			let rec = {
				version: ver,
				file_size: +(it['file-size'] || 0),
				installed_size: +(it['installed-size'] || 0),
				repo: sanitize_url_display(repos[0] || '') || ''
			};
			if (nm == 'dnscrypt-proxy2') {
				if (from_dist && !from_bf) {
					if (!openwrt_cand[nm] || version_cmp('apk', openwrt_cand[nm].version, ver) < 0)
						openwrt_cand[nm] = rec;
				}
				continue;
			}
			if (from_bf) {
				if (!bf_cand[nm] || version_cmp('apk', bf_cand[nm].version, ver) < 0)
					bf_cand[nm] = rec;
			}
			else {
				if (!other_cand[nm] || version_cmp('apk', other_cand[nm].version, ver) < 0)
					other_cand[nm] = rec;
			}
		}
	}

	return { installed, installed_sizes, bf_cand, other_cand, openwrt_cand };
}

function parse_opkg_stanzas(raw) {
	let out = {};
	let cur = {};
	let flush = () => {
		if (cur.Package && cur.Version) {
			let nm = cur.Package;
			let rec = {
				version: cur.Version,
				file_size: +(cur.Size || 0),
				installed_size: +(cur['Installed-Size'] || cur.Size || 0),
				filename: cur.Filename || '',
				sha256: cur.SHA256sum || ''
			};
			if (!out[nm] || version_cmp('opkg', out[nm].version, rec.version) < 0)
				out[nm] = rec;
		}
		cur = {};
	};
	for (let line in split(raw || '', '\n')) {
		let l = replace(line, /\r$/, '');
		if (trim(l) == '') {
			flush();
			continue;
		}
		let m = match(l, /^([A-Za-z0-9-]+):[ \t]*(.*)$/);
		if (m)
			cur[m[1]] = trim(m[2]);
	}
	flush();
	return out;
}

function opkg_installed_size(nm) {
	let ctrl = fs.readfile(`/usr/lib/opkg/info/${nm}.control`);
	if (ctrl) {
		let m = match(ctrl, /(^|\n)Installed-Size:[ \t]*([0-9]+)/);
		if (m && +m[2] > 0) return +m[2];
	}
	let lst = fs.readfile(`/usr/lib/opkg/info/${nm}.list`);
	if (!lst) return 0;
	let total = 0;
	for (let p in split(lst, '\n')) {
		let path = trim(p);
		if (path == '') continue;
		let st = fs.stat(path);
		if (st && st.type == 'file' && st.size > 0)
			total += st.size;
	}
	return total;
}

function query_opkg_state(feed) {
	let installed = {};
	let installed_sizes = {};
	let bf_cand = {};
	let other_cand = {};
	let openwrt_cand = {};

	let r = run_cmd('opkg list-installed');
	for (let line in split(r.out, '\n')) {
		let m = match(trim(line), /^(breakfree|luci-app-breakfree|luci-i18n-breakfree-[A-Za-z0-9_-]+|xray-core|sing-box|nfqws2|breakfree-awg|dnscrypt-proxy2)[ \t]+-[ \t]+([^ \t]+)/);
		if (m) installed[m[1]] = m[2];
	}
	let status_stanzas = parse_opkg_stanzas(fs.readfile('/usr/lib/opkg/status') || '');
	for (let nm, _v in installed) {
		let sz = status_stanzas[nm]?.installed_size || opkg_installed_size(nm);
		if (sz > 0)
			installed_sizes[nm] = sz;
	}

	let read_list = (path) => {
		let gz = run_cmd(`gzip -dc ${sq(path)}`);
		if (gz.code == 0 && trim(gz.out) != '') return gz.out;
		return fs.readfile(path) || '';
	};

	let ldir = opkg_lists_dir();
	let list_path = `${ldir}/breakfree`;
	if (fs.stat(list_path) && feed.sig_ok)
		bf_cand = parse_opkg_stanzas(read_list(list_path));

	// Read dnscrypt-proxy2 candidate strictly from official OpenWrt distfeeds lists (verified with .sig)
	for (let dfn in official_opkg_feed_names()) {
		let dp = `${ldir}/${dfn}`;
		if (!fs.stat(dp)) continue;
		if (!fs.stat(`${dp}.sig`) || run_cmd(`opkg-key verify ${sq(`${dp}.sig`)} ${sq(dp)}`).code != 0)
			continue;
		let stanzas = parse_opkg_stanzas(read_list(dp));
		let rec = stanzas['dnscrypt-proxy2'];
		if (rec && (!openwrt_cand['dnscrypt-proxy2'] || version_cmp('opkg', openwrt_cand['dnscrypt-proxy2'].version, rec.version) < 0))
			openwrt_cand['dnscrypt-proxy2'] = { ...rec, repo: dfn };
	}

	for (let nm in [ 'breakfree', 'luci-app-breakfree', 'xray-core', 'sing-box', 'nfqws2', 'breakfree-awg' ]) {
		let ir = run_cmd(`opkg info ${sq(nm)}`);
		if (ir.code != 0) continue;
		let stanzas = parse_opkg_stanzas(ir.out);
		let rec = stanzas[nm];
		if (rec && (!bf_cand[nm] || rec.version != bf_cand[nm].version)) {
			if (!installed[nm] || rec.version != installed[nm])
				other_cand[nm] = rec;
		}
	}

	return { installed, installed_sizes, bf_cand, other_cand, openwrt_cand };
}

function query_installed_self(mgr) {
	let out = {};
	if (mgr == 'apk') {
		let arr = apk_query_json('--installed --fields name,version --match name breakfree luci-app-breakfree "luci-i18n-breakfree-*"');
		if (arr) {
			for (let it in arr)
				if (it?.name && it?.version) out[it.name] = `${it.version}`;
		}
		else {
			let r = run_cmd('apk list -I breakfree luci-app-breakfree "luci-i18n-breakfree-*"');
			for (let line in split(r.out, '\n')) {
				let m = match(trim(line), /^(breakfree|luci-app-breakfree|luci-i18n-breakfree-[A-Za-z0-9_-]+)-([0-9][^ ]*)[ \t]/);
				if (m) out[m[1]] = m[2];
			}
		}
	}
	else if (mgr == 'opkg') {
		let r = run_cmd('opkg list-installed');
		for (let line in split(r.out, '\n')) {
			let m = match(trim(line), /^(breakfree|luci-app-breakfree|luci-i18n-breakfree-[A-Za-z0-9_-]+)[ \t]+-[ \t]+([^ \t]+)/);
			if (m) out[m[1]] = m[2];
		}
	}
	return out;
}

function self_versions_changed(pre_vers, post_vers) {
	let seen = {};
	for (let k, v in (pre_vers || {})) {
		seen[k] = true;
		if ((post_vers || {})[k] != v) return true;
	}
	for (let k, v in (post_vers || {})) {
		if (!seen[k] && v != null) return true;
	}
	return false;
}

function mark_self_rpcd_reload(res, mgr, self_install_attempted, self_pre_vers) {
	let need_rpcd = (res?.rpcd_reload === true);
	if (!need_rpcd && self_install_attempted) {
		try {
			need_rpcd = self_versions_changed(self_pre_vers, query_installed_self(mgr));
		}
		catch (e2) {
			need_rpcd = true;
		}
	}
	if (need_rpcd && res) {
		run_cmd('rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache');
		res.reload_required = true;
		res.rpcd_reload = true;
	}
	return need_rpcd;
}

function has_external_binary(comp_id) {
	let paths = EXTERNAL_BINS[comp_id];
	if (!paths) return false;
	for (let p in paths) {
		let st = fs.stat(p);
		if (st && st.type == 'file')
			return true;
	}
	return false;
}

function active_usage(st_mod) {
	let usage = { 'xray-core': null, 'sing-box': null, nfqws2: null, 'breakfree-awg': null };
	let cfg = st_mod.load_config();
	let live = st_mod.live({ cfg, slim: true });
	let srv_mod = load('server');

	let used_cores = {};
	if (live.proxy?.up && live.proxy?.core)
		used_cores[live.proxy.core] = 'Currently running as the active proxy engine';
	if (live.proxy?.bridge?.running && live.proxy?.bridge?.core)
		used_cores[live.proxy.bridge.core] = 'Currently running as the engine bridge';
	let plan = live.proxy?.engine_plan;
	if (plan?.main_core && !used_cores[plan.main_core])
		used_cores[plan.main_core] = 'Required by active routing profile';
	if (plan?.bridge_core && !used_cores[plan.bridge_core])
		used_cores[plan.bridge_core] = 'Required by active routing profile (bridge)';
	if (cfg.globals?.core == 'xray' && !used_cores.xray)
		used_cores.xray = 'Selected in Settings -> Proxy';
	if (cfg.globals?.core == 'sing-box' && !used_cores['sing-box'])
		used_cores['sing-box'] = 'Selected in Settings -> Proxy';

	// Check both configured inbound servers (using server.uc's real resolver) AND actual running server binaries
	let caps = live.cores || st_mod.core.detect_cores();
	for (let s in (cfg.servers || [])) {
		if (s.enabled != '1') continue;
		let sc = srv_mod.resolve_server_core(s, caps);
		if (sc && !used_cores[sc])
			used_cores[sc] = 'Used by an enabled inbound server';
	}
	for (let sid, sinfo in (live.servers?.instances || {})) {
		if (!sinfo?.running) continue;
		let sbin = trim(fs.readfile(`${RUN}/servers/${sid}.bin`) || '');
		let sc = match(sbin, /sing-box$/) ? 'sing-box' : (match(sbin, /xray$/) ? 'xray' : null);
		if (sc && !used_cores[sc])
			used_cores[sc] = 'Currently running an inbound server';
	}

	if (used_cores.xray) usage['xray-core'] = used_cores.xray;
	if (used_cores['sing-box']) usage['sing-box'] = used_cores['sing-box'];
	if (cfg.zapret?.enabled == '1' || live.zapret?.running)
		usage.nfqws2 = 'Zapret2 is enabled in Settings -> Zapret2';

	if (length(live.proxy?.awg || {}) || length(st_mod.awg.needed_nodes(cfg, plan?.active_nodes || [], st_mod.core)))
		usage['breakfree-awg'] = 'Used by an AmneziaWG node of the active routing profile';

	return { usage, cfg, live };
}

function lock_holder_alive() {
	if (!fs.stat(PKG_LOCK_DIR))
		return false;
	let pid = trim(fs.readfile(PKG_LOCK_PID) || '');
	if (pid != '' && match(pid, /^[0-9]+$/))
		return fs.stat(`/proc/${pid}`) != null;
	// Newly created lock dir before pid file write completes: treat as alive for 3s
	let dst = fs.stat(PKG_LOCK_DIR);
	return dst != null && (time() - (dst.mtime || 0)) < 3;
}

function is_busy() {
	return lock_holder_alive();
}

function active_job_id() {
	if (!lock_holder_alive())
		return null;
	let jid = trim(fs.readfile(ACTIVE_JOB_FILE) || '');
	if (jid == '' || !match(jid, /^j_[0-9]+_[A-Za-z0-9_]+$/))
		return null;
	return jid;
}

function acquire_pkg_lock(job_id) {
	fs.mkdir('/var/lock', 0o755);
	// Atomic exclusive directory creation
	if (fs.mkdir(PKG_LOCK_DIR, 0o700)) {
		fs.writefile(PKG_LOCK_PID, `${PID}\n`);
		if (job_id)
			fs.writefile(ACTIVE_JOB_FILE, `${job_id}\n`);
		return true;
	}
	// Check for stale lock from a dead process
	if (!lock_holder_alive()) {
		fs.unlink(PKG_LOCK_PID);
		fs.unlink(ACTIVE_JOB_FILE);
		fs.rmdir(PKG_LOCK_DIR);
		if (fs.mkdir(PKG_LOCK_DIR, 0o700)) {
			fs.writefile(PKG_LOCK_PID, `${PID}\n`);
			if (job_id)
				fs.writefile(ACTIVE_JOB_FILE, `${job_id}\n`);
			return true;
		}
	}
	return false;
}

function release_pkg_lock() {
	let cur = trim(fs.readfile(PKG_LOCK_PID) || '');
	if (cur == `${PID}`) {
		fs.unlink(PKG_LOCK_PID);
		fs.unlink(ACTIVE_JOB_FILE);
		fs.rmdir(PKG_LOCK_DIR);
	}
}

function build_component_row(id, label, mgr, feed, state, usage_reason) {
	let inst = state.installed[id] || null;
	let cand = state.bf_cand[id] || null;
	let other = state.other_cand[id] || null;
	let external = (!inst && has_external_binary(id));
	let feed_usable = feed.configured && feed.key_present && !feed.arch_mismatch && feed.sig_ok;

	let comp_status = 'unavailable';
	let can_install = false;
	let can_update = false;
	let can_remove = false;
	let conflict_source = null;

	if (external) {
		comp_status = 'external';
	}
	else if (inst) {
		can_remove = (usage_reason == null);
		if (cand) {
			let cmp = version_cmp(mgr, inst, cand.version);
			if (cmp < 0) {
				comp_status = 'update_available';
				can_update = feed_usable;
			}
			else if (cmp == 0) {
				comp_status = 'up_to_date';
			}
			else {
				comp_status = 'installed_newer';
			}
		}
		else {
			comp_status = 'installed';
		}
	}
	else {
		comp_status = 'not_installed';
		can_install = feed_usable && (cand != null);
	}

	if (cand && other && version_cmp(mgr, cand.version, other.version) < 0) {
		conflict_source = other.repo || 'another configured repository';
		can_install = false;
		can_update = false;
	}

	return {
		id,
		label,
		installed: inst != null,
		external,
		installed_version: inst,
		available_version: cand?.version || null,
		status: comp_status,
		can_install,
		can_update,
		can_remove,
		remove_blocked_reason: inst ? usage_reason : null,
		current_installed_size: inst ? (state.installed_sizes?.[id] || 0) : 0,
		file_size: cand?.file_size || 0,
		installed_size: cand?.installed_size || 0,
		conflict_source
	};
}

function build_breakfree_row(mgr, feed, state) {
	let pkg_names = [ 'breakfree' ];
	if (state.installed['luci-app-breakfree'])
		push(pkg_names, 'luci-app-breakfree');
	let i18n = [];
	for (let k, _v in state.installed) {
		if (substr(k, 0, 20) == 'luci-i18n-breakfree-')
			push(i18n, k);
	}
	sort(i18n);
	for (let k in i18n) push(pkg_names, k);

	let details = [];
	let any_update = false;
	let any_newer = false;
	let missing_cand = false;
	let total_cur_inst = 0;
	let total_file = 0;
	let total_inst = 0;
	let conflict_source = null;

	for (let nm in pkg_names) {
		let inst = state.installed[nm] || null;
		let cand = state.bf_cand[nm] || null;
		let other = state.other_cand[nm] || null;
		if (inst)
			total_cur_inst += state.installed_sizes?.[nm] || 0;
		if (cand) {
			total_file += cand.file_size || 0;
			total_inst += cand.installed_size || 0;
		}
		else {
			missing_cand = true;
		}
		if (inst && cand) {
			let cmp = version_cmp(mgr, inst, cand.version);
			if (cmp < 0) any_update = true;
			else if (cmp > 0) any_newer = true;
		}
		if (cand && other && version_cmp(mgr, cand.version, other.version) < 0)
			conflict_source = other.repo || 'another configured repository';
		push(details, {
			name: nm,
			installed_version: inst,
			available_version: cand?.version || null
		});
	}

	let feed_usable = feed.configured && feed.key_present && !feed.arch_mismatch && feed.sig_ok;
	let inst_main = state.installed['breakfree'] || state.installed['luci-app-breakfree'] || null;
	let avail_main = state.bf_cand['breakfree']?.version || state.bf_cand['luci-app-breakfree']?.version || null;

	let comp_status = 'unavailable';
	if (any_newer) comp_status = 'installed_newer';
	else if (any_update) comp_status = 'update_available';
	else if (inst_main && avail_main) comp_status = 'up_to_date';
	else if (inst_main) comp_status = 'installed';

	// Refuse mixed-version self-update if any member would downgrade (any_newer)
	let can_update = feed_usable && any_update && !any_newer && !missing_cand && !conflict_source;

	return {
		id: 'breakfree',
		label: 'breakfree',
		installed: inst_main != null,
		external: false,
		installed_version: inst_main,
		available_version: avail_main,
		status: comp_status,
		can_install: false,
		can_update,
		can_remove: false,
		remove_blocked_reason: null,
		current_installed_size: total_cur_inst,
		file_size: total_file,
		installed_size: total_inst,
		packages: details,
		i18n_count: length(i18n),
		conflict_source
	};
}

function build_dnscrypt_row(mgr, state) {
	let inst = state.installed['dnscrypt-proxy2'] || null;
	if (!inst) return null;
	let cand = state.openwrt_cand?.['dnscrypt-proxy2'] || null;
	let comp_status = 'installed';
	let can_update = false;
	if (cand) {
		let cmp = version_cmp(mgr, inst, cand.version);
		if (cmp < 0) {
			comp_status = 'update_available';
			can_update = true;
		}
		else if (cmp > 0) {
			comp_status = 'installed_newer';
		}
		else {
			comp_status = 'up_to_date';
		}
	}
	return {
		id: 'dnscrypt-proxy2',
		label: 'Encrypted DNS (dnscrypt-proxy2)',
		source: 'openwrt',
		installed: true,
		external: false,
		installed_version: inst,
		available_version: cand?.version || null,
		status: comp_status,
		can_install: false,
		can_update,
		can_remove: false,
		remove_blocked_reason: 'Manage Encrypted DNS removal via Settings -> DNS.',
		current_installed_size: state.installed_sizes?.['dnscrypt-proxy2'] || 0,
		file_size: cand?.file_size || 0,
		installed_size: cand?.installed_size || 0,
		conflict_source: null
	};
}

// Feed and package versions. Asking apk or opkg takes most of the time of status(), and the answer changes
// only with these files. Installing and updating never use the cached answer.
let _query_cache = {};

function cached_query(mgr, st_mod) {
	let stamp = st_mod.files_stamp((mgr == 'apk')
		? [ '/lib/apk/db/', '/etc/apk/arch', '/etc/apk/repositories', '/etc/apk/repositories.d/', '/etc/apk/keys/', '/etc/apk/cache/', '/var/cache/apk/', REFRESH_STAMP ]
		: [ '/usr/lib/opkg/status', '/etc/opkg.conf', '/etc/opkg/', '/etc/opkg/keys/', '/etc/breakfree/feed-keyid', `${opkg_lists_dir()}/`, REFRESH_STAMP ]);
	if (!stamp || _query_cache.stamp != stamp) {
		let feed = inspect_feed_internal(mgr);
		_query_cache = { stamp, feed, state: (mgr == 'apk') ? query_apk_state(feed) : query_opkg_state(feed) };
	}
	return _query_cache;
}

function status(st_mod) {
	let mgr = detect_mgr();
	if (!mgr) {
		return {
			ok: false,
			error: 'No supported OpenWrt package manager (apk or opkg) found.'
		};
	}
	let q = cached_query(mgr, st_mod);
	let feed_int = q.feed, state = q.state;
	let u = active_usage(st_mod);
	let stg = storage_info();

	let components = [
		build_breakfree_row(mgr, feed_int, state),
		build_component_row('xray-core', 'xray-core', mgr, feed_int, state, u.usage['xray-core']),
		build_component_row('sing-box', 'sing-box', mgr, feed_int, state, u.usage['sing-box']),
		build_component_row('nfqws2', 'Zapret2 (nfqws2)', mgr, feed_int, state, u.usage.nfqws2),
		build_component_row('breakfree-awg', 'AmneziaWG (breakfree-awg)', mgr, feed_int, state, u.usage['breakfree-awg'])
	];
	let dc_row = build_dnscrypt_row(mgr, state);
	if (dc_row) push(components, dc_row);

	let any_update = false;
	let updatable_count = 0;
	for (let c in components) {
		if (c.status == 'update_available') any_update = true;
		if (c.can_update) updatable_count++;
	}

	return {
		ok: true,
		mgr,
		feed: public_feed_info(feed_int),
		storage: stg,
		any_update,
		updatable_count,
		busy: is_busy(),
		active_job_id: active_job_id(),
		components
	};
}

function refresh_index(st_mod, job_id, progress_cb) {
	let mgr = detect_mgr();
	if (!mgr)
		return { ok: false, error: 'No supported package manager found.' };
	if (!acquire_pkg_lock(job_id))
		return { ok: false, error: 'Package manager is busy. Please wait and try again.' };

	let out = null;
	try {
		if (progress_cb) progress_cb('refreshing');
		let r = (mgr == 'apk') ? run_cmd('apk update') : run_cmd('opkg update');
		if (r.code != 0) {
			out = {
				ok: false,
				error: `Package index refresh failed: ${sanitize_err_text(r.out)}`,
				status: status(st_mod)
			};
		}
		else {
			let post = status(st_mod);
			if (mgr == 'opkg' && post.feed?.configured && post.feed?.key_present && (!post.feed.index_present || !post.feed.sig_ok)) {
				out = {
					ok: false,
					error: 'breakfree package feed index signature verification failed or index could not be downloaded.',
					status: post
				};
			}
			else {
				fs.mkdir(RUN, 0o755);
				fs.writefile(REFRESH_STAMP, `${time()}\n`);
				out = { ok: true, status: status(st_mod) };
			}
		}
	}
	catch (e) {
		out = { ok: false, error: `Package refresh error: ${sanitize_err_text(e)}` };
	}
	release_pkg_lock();
	return out;
}

function check_space_for(row, stg) {
	let need_root_kb = int(((row.installed_size || 0) * 1.3) / 1024) + 2048;
	if (row.installed_size == 0) {
		if (row.id == 'xray-core') need_root_kb = 22528;
		else if (row.id == 'sing-box') need_root_kb = 18432;
		else if (row.id == 'nfqws2') need_root_kb = 2048;
		else if (row.id == 'breakfree-awg') need_root_kb = 8192;
		else need_root_kb = 4096;
	}
	let need_tmp_kb = int((row.file_size || 0) / 1024) + 4096;
	if (stg.root_avail_kb != null && stg.root_avail_kb < need_root_kb) {
		return sprintf('Not enough free storage on %s: %.1f MiB available, need at least %.1f MiB.',
			stg.mount, stg.root_avail_kb / 1024.0, need_root_kb / 1024.0);
	}
	if (stg.tmp_avail_kb != null && stg.tmp_avail_kb < need_tmp_kb) {
		return sprintf('Not enough free space in /tmp: %.1f MiB available, need at least %.1f MiB.',
			stg.tmp_avail_kb / 1024.0, need_tmp_kb / 1024.0);
	}
	return null;
}

function backup_uci_config() {
	if (!fs.stat('/etc/config/breakfree')) return;
	let bak = `/etc/config/breakfree.bak-${time()}`;
	let raw = fs.readfile('/etc/config/breakfree');
	if (raw != null) {
		fs.writefile(bak, raw);
		fs.chmod(bak, 0o600);
	}
	// Keep at most the 3 newest backups so repeated updates don't exhaust /overlay
	let baks = [];
	for (let fn in (fs.lsdir('/etc/config') || [])) {
		if (substr(fn, 0, 14) == 'breakfree.bak-')
			push(baks, fn);
	}
	sort(baks);
	while (length(baks) > 3) {
		let old = shift(baks);
		fs.unlink(`/etc/config/${old}`);
	}
}

function make_private_tmpdir(prefix) {
	let rand_f = fs.open('/dev/urandom', 'r');
	for (let attempt = 0; attempt < 8; attempt++) {
		let bytes = rand_f ? rand_f.read(8) : null;
		let hex = '';
		if (bytes && length(bytes) == 8) {
			for (let i = 0; i < 8; i++)
				hex += sprintf('%02x', ord(bytes, i));
		}
		else {
			hex = `${PID}-${time()}-${attempt}`;
		}
		let dir = `/tmp/${prefix}-${hex}`;
		if (fs.mkdir(dir, 0o700)) {
			if (rand_f) rand_f.close();
			fs.chmod(dir, 0o700);
			return dir;
		}
	}
	if (rand_f) rand_f.close();
	return null;
}

function guard_ok(rc, st_mod) {
	if (rc != 0 && rc != 2) return false;
	let fw = st_mod.read_json(`${RUN}/firewall.json`);
	return fw?.result == 'ok';
}

// procd starts them again with the new program. If a config with AmneziaWG nodes was refused because the
// program was missing, it can be used now.
function restart_tunnels() {
	run_cmd('killall breakfree-awg');
	run_cmd('/etc/init.d/breakfree enabled && /etc/init.d/breakfree reload');
}

function apply_component(component, op, st_mod, job_id, progress_cb) {
	if (!ALLOWED_COMPONENTS[component])
		return { ok: false, error: 'Unsupported component.' };
	if (!(op in [ 'install', 'update', 'remove' ]))
		return { ok: false, error: 'Unsupported package action.' };
	if ((component == 'breakfree' || component == 'dnscrypt-proxy2') && op != 'update')
		return { ok: false, error: `${component} can only be updated from the web interface.` };

	let mgr = detect_mgr();
	if (!mgr)
		return { ok: false, error: 'No supported package manager found.' };
	if (!acquire_pkg_lock(job_id))
		return { ok: false, error: 'Package manager is busy. Please wait and try again.' };

	let maint_set = false;
	let tmp_dir = null;
	let strict_guard_engaged = false;
	let self_pre_vers = null;
	let self_install_attempted = false;

	let reconcile_strict_guard = () => {
		if (!strict_guard_engaged) return;
		strict_guard_engaged = false;
		// Only release strict gate if the live proxy core and TProxy table are actually up!
		let proc = st_mod.processes();
		if (proc.core && st_mod.has_nft_table('breakfree')) {
			run_cmd(`flock /var/lock/breakfree.lock ucode ${sq(`${LIB}/generate.uc`)} --guard-only --no-signal`);
		}
	};

	let cleanup = () => {
		if (maint_set) {
			fs.unlink(MAINT_MARKER);
			maint_set = false;
		}
		reconcile_strict_guard();
		if (tmp_dir) {
			run_cmd(`rm -rf ${sq(tmp_dir)}`);
			tmp_dir = null;
		}
		release_pkg_lock();
	};

	let finish = (res) => {
		let need_rpcd = mark_self_rpcd_reload(res, mgr, self_install_attempted, self_pre_vers);
		cleanup();
		if (need_rpcd && !job_id)
			run_cmd('/etc/init.d/rpcd reload');
		return res;
	};

	try {
		if (progress_cb) progress_cb('checking');
		let pre = status(st_mod);
		if (!pre.ok) return finish(pre);

		let row = filter(pre.components, (c) => c.id == component)[0];
		if (!row)
			return finish({ ok: false, error: 'Component not found.' });

		if (op == 'remove') {
			if (!row.installed)
				return finish({ ok: false, error: `${row.label} is not installed.` });
			if (row.external)
				return finish({ ok: false, error: `${row.label} is managed outside the package manager.` });
			if (!row.can_remove)
				return finish({ ok: false, error: row.remove_blocked_reason || `${row.label} is currently in use.` });

			if (progress_cb) progress_cb('removing');
			let cmd = (mgr == 'apk') ? `apk del ${sq(component)}` : `opkg remove ${sq(component)}`;
			let rr = run_cmd(cmd);
			if (rr.code != 0)
				return finish({ ok: false, error: `Failed to remove ${row.label}: ${sanitize_err_text(rr.out)}`, status: status(st_mod) });

			return finish({ ok: true, component, op, reload_required: false, status: status(st_mod) });
		}

		// Install or Update preflight checks (BEFORE mutating guard, backups, or packages)
		let is_openwrt_pkg = (component == 'dnscrypt-proxy2');
		let feed_int = inspect_feed_internal(mgr);
		if (!is_openwrt_pkg) {
			if (!feed_int.configured || !feed_int.key_present)
				return finish({ ok: false, error: 'breakfree signed package feed is not configured on this router.' });
			if (feed_int.arch_mismatch)
				return finish({ ok: false, error: `Configured feed architecture (${feed_int.feed_isa}) does not match router (${feed_int.arch}).` });
			if (!feed_int.sig_ok)
				return finish({ ok: false, error: 'breakfree package feed signature verification failed.' });
			if (!feed_int.index_present)
				return finish({ ok: false, error: 'breakfree package feed index is not available or failed verification. Refresh the index first.' });
		}
		if (row.external)
			return finish({ ok: false, error: `${row.label} is managed externally; remove or update it manually.` });
		if (row.conflict_source)
			return finish({ ok: false, error: `Another repository (${row.conflict_source}) provides a newer competing version of ${row.label}.` });
		if (op == 'install' && !row.can_install)
			return finish({ ok: false, error: `${row.label} is not available to install from the breakfree feed.` });
		if (op == 'update' && !row.can_update)
			return finish({ ok: false, error: `${row.label} is already up to date.` });

		let space_err = check_space_for(row, pre.storage);
		if (space_err)
			return finish({ ok: false, error: space_err });

		// Build exact expected package -> version map from signed breakfree feed,
		// and split install_pkgs (only members that actually need install/upgrade) so partial
		// multi-package self-updates (e.g. on opkg where current members are skipped) recover cleanly.
		let expected_vers = {};
		let target_pkgs = [];
		let install_pkgs = [];
		if (component == 'breakfree') {
			for (let p in (row.packages || [])) {
				if (!p.name || !p.available_version)
					return finish({ ok: false, error: `Missing candidate version for ${p.name || 'breakfree'} in breakfree feed.` });
				expected_vers[p.name] = p.available_version;
				push(target_pkgs, p.name);
				if (!p.installed_version || version_cmp(mgr, p.installed_version, p.available_version) < 0)
					push(install_pkgs, p.name);
			}
		}
		else {
			if (!row.available_version)
				return finish({ ok: false, error: `Missing candidate version for ${component} in breakfree feed.` });
			expected_vers[component] = row.available_version;
			push(target_pkgs, component);
			push(install_pkgs, component);
		}
		if (!length(install_pkgs))
			return finish({ ok: false, error: `${row.label} is already up to date.` });

		// Phase 1: Pre-download AND simulate ALL artifacts BEFORE touching live guard or packages
		if (progress_cb) progress_cb('downloading');
		let inst_cmd = '';
		let post_world_unpin = null;
		let apk_repo_file = is_openwrt_pkg
			? '/etc/apk/repositories.d/distfeeds.list'
			: '/etc/apk/repositories.d/breakfree.list';
		if (mgr == 'apk') {
			if (!fs.stat(apk_repo_file))
				return finish({ ok: false, error: is_openwrt_pkg ? 'Official OpenWrt repository list (/etc/apk/repositories.d/distfeeds.list) is missing.' : 'breakfree repository list is missing.' });
			if (is_openwrt_pkg) {
				// Official OpenWrt .apk packages rely on the signed repository index, not embedded archive signatures.
				let qpkgs = join(' ', map(install_pkgs, (nm) => sq(nm)));
				let sim = run_cmd(`apk add --simulate --upgrade --repositories-file ${sq(apk_repo_file)} ${qpkgs}`);
				if (sim.code != 0)
					return finish({ ok: false, error: `Package check failed: ${sanitize_err_text(sim.out)}` });
				if (match(sim.out, /\bDowngrading\b/i) ||
					match(sim.out, /\bPurging (breakfree|luci-app-breakfree|luci-i18n-breakfree-ru|xray-core|sing-box|nfqws2|breakfree-awg|dnscrypt-proxy2|dnsmasq|firewall4)\b/i))
					return finish({ ok: false, error: 'Refused package operation because apk planned a downgrade or removal of a required package.' });
				inst_cmd = `apk add --upgrade --repositories-file ${sq(apk_repo_file)} ${qpkgs}`;
			}
			else {
				let qpkgs = join(' ', map(install_pkgs, (nm) => sq(nm)));
				let qall = join(' ', map(target_pkgs, (nm) => sq(nm)));
				tmp_dir = make_private_tmpdir('breakfree-apk');
				if (!tmp_dir)
					return finish({ ok: false, error: 'Failed to create secure temporary staging directory.' });
				let fetch_r = run_cmd(`apk fetch --repositories-file ${sq(apk_repo_file)} --output ${sq(tmp_dir)} ${qpkgs}`);
				if (fetch_r.code != 0)
					return finish({ ok: false, error: `Download failed: ${sanitize_err_text(fetch_r.out)}` });

				let fetched_files = [];
				for (let nm in install_pkgs) {
					let want_file = `${tmp_dir}/${nm}-${expected_vers[nm]}.apk`;
					if (!fs.stat(want_file))
						return finish({ ok: false, error: `Downloaded archive missing or version mismatch for ${nm} (${expected_vers[nm]}).` });
					push(fetched_files, want_file);
				}
				let qfiles = join(' ', map(fetched_files, (f) => sq(f)));
				let sim = run_cmd(`apk add --simulate ${qfiles}`);
				if (sim.code != 0)
					return finish({ ok: false, error: `Package check failed: ${sanitize_err_text(sim.out)}` });
				if (match(sim.out, /\bDowngrading\b/i) ||
					match(sim.out, /\bPurging (breakfree|luci-app-breakfree|luci-i18n-breakfree-ru|xray-core|sing-box|nfqws2|breakfree-awg|dnscrypt-proxy2|dnsmasq|firewall4)\b/i))
					return finish({ ok: false, error: 'Refused package operation because apk planned a downgrade or removal of a required package.' });

				inst_cmd = `apk add ${qfiles}`;
				// Unpin ALL target_pkgs (not just install_pkgs) so retries after a partial failure leave zero ><hash pins.
				post_world_unpin = `apk add --no-network --repositories-file ${sq(apk_repo_file)} ${qall}`;
			}
		}
		else {
			let st_opkg = query_opkg_state(feed_int);
			let cand_src = is_openwrt_pkg ? st_opkg.openwrt_cand : st_opkg.bf_cand;
			for (let nm in install_pkgs) {
				let rec = cand_src[nm];
				if (!rec?.filename || !rec?.sha256 || !match(rec.sha256, /^[0-9a-fA-F]{64}$/))
					return finish({ ok: false, error: `Package index is missing SHA256 metadata for ${nm}.` });
			}
			tmp_dir = make_private_tmpdir('breakfree-opkg');
			if (!tmp_dir)
				return finish({ ok: false, error: 'Failed to create secure temporary staging directory.' });
			let inst_env = build_isolated_opkg_env(tmp_dir, is_openwrt_pkg ? 'openwrt' : 'breakfree_install');
			if (!inst_env)
				return finish({ ok: false, error: is_openwrt_pkg ? 'Official OpenWrt feed list (/etc/opkg/distfeeds.conf) is missing.' : 'breakfree feed configuration is missing.' });

			let verified_ipks = [];
			if (is_openwrt_pkg) {
				let qpkgs = join(' ', map(install_pkgs, (p) => sq(p)));
				let dl = run_cmd(`cd ${sq(tmp_dir)} && ${inst_env.cmd} download ${qpkgs}`);
				if (dl.code != 0)
					return finish({ ok: false, error: `Download failed: ${sanitize_err_text(dl.out)}` });
				for (let nm in install_pkgs) {
					let rec = cand_src[nm];
					let base = split(rec.filename, '/');
					let fname = base[length(base) - 1];
					let ipk_file = fs.stat(`${tmp_dir}/${rec.filename}`) ? `${tmp_dir}/${rec.filename}` : `${tmp_dir}/${fname}`;
					if (!fs.stat(ipk_file))
						return finish({ ok: false, error: `Downloaded package ${nm} does not match the expected repository index.` });
					let sh = run_cmd(`sha256sum ${sq(ipk_file)}`);
					let got = split(trim(sh.out), /[ \t]+/)[0] || '';
					if (lc(got) != lc(rec.sha256))
						return finish({ ok: false, error: `Checksum mismatch for ${nm}; installation aborted.` });
					push(verified_ipks, ipk_file);
				}
			}
			else {
				// Download exact breakfree artifacts directly from signed feed URL + verify SHA256
				// so missing base kmods (kmod-nft-queue, kmod-tun, etc.) never block download while
				// opkg install still resolves OpenWrt dependencies cleanly from distfeeds.conf.
				for (let nm in install_pkgs) {
					let dr = download_verified_bf_ipk(feed_int.raw_url, nm, cand_src[nm], tmp_dir);
					if (!dr.ok)
						return finish({ ok: false, error: dr.error });
					push(verified_ipks, dr.path);
				}
			}
			let qipks = join(' ', map(verified_ipks, (f) => sq(f)));
			inst_cmd = `${inst_env.cmd} install --cache ${sq(tmp_dir)} ${qipks}`;
		}

		// Phase 2: All artifacts are downloaded and verified. Now prepare guard, backup, and maintenance marker.
		let u_before = active_usage(st_mod);
		let is_active_engine = (component == 'xray-core' || component == 'sing-box') && (u_before.usage[component] != null);
		let is_dpi_enabled = (component == 'nfqws2') && (u_before.cfg.zapret?.enabled == '1' || u_before.live.zapret?.running);
		let is_self = (component == 'breakfree');
		let dns_was_attached = is_openwrt_pkg && st_mod.toml.attached(st_mod.TOML);
		let dns_was_ready = is_openwrt_pkg && (st_mod.dns.detect().state == 'ready');
		let dns_old_pids = is_openwrt_pkg ? dnscrypt_pids() : [];

		if (is_self)
			backup_uci_config();

		if ((is_self || is_active_engine) && u_before.cfg.globals?.enabled == '1' && u_before.cfg.killswitch?.enabled == '1') {
			let is_strict = (u_before.cfg.killswitch?.mode == 'strict');
			let gflag = is_strict ? '--guard-only --no-signal --strict-engaged' : '--guard-only --no-signal';
			let gr = run_cmd(`flock /var/lock/breakfree.lock ucode ${sq(`${LIB}/generate.uc`)} ${gflag}`);
			if (!guard_ok(gr.code, st_mod))
				return finish({ ok: false, error: 'Failed to verify fail-closed firewall guard before package installation; aborted.' });
			if (is_strict)
				strict_guard_engaged = true;
		}

		// Defer postinst service/rpcd restarts during self-update so we perform one clean reconciliation
		if (is_self) {
			self_pre_vers = query_installed_self(mgr);
			self_install_attempted = true;
			fs.mkdir(RUN, 0o755);
			fs.writefile(MAINT_MARKER, `${PID}\n`);
			maint_set = true;
		}

		if (progress_cb) progress_cb('installing');
		let ir = run_cmd(inst_cmd);
		if (ir.code != 0)
			return finish({ ok: false, error: `Installation failed: ${sanitize_err_text(ir.out)}`, status: status(st_mod) });

		if (post_world_unpin) {
			let ur = run_cmd(post_world_unpin);
			if (ur.code != 0)
				return finish({ ok: false, error: `Installed, but failed to update /etc/apk/world constraints: ${sanitize_err_text(ur.out)}`, status: status(st_mod) });
		}

		if (maint_set) {
			fs.unlink(MAINT_MARKER);
			maint_set = false;
		}

		// Phase 3: Verify installed versions exactly match expected targets
		if (progress_cb) progress_cb('verifying');
		let post_state = (mgr == 'apk') ? query_apk_state(feed_int) : query_opkg_state(feed_int);
		let mismatched = [];
		for (let nm in target_pkgs) {
			let got_v = post_state.installed[nm] || null;
			if (!got_v || version_cmp(mgr, got_v, expected_vers[nm]) != 0)
				push(mismatched, `${nm} (expected ${expected_vers[nm]}, got ${got_v || 'none'})`);
		}
		if (length(mismatched))
			return finish({ ok: false, error: `Incomplete installation: ${join(', ', mismatched)}. Retry to repair.`, status: status(st_mod) });

		// Phase 4: Restart affected active services cleanly
		if (progress_cb) progress_cb('restarting');
		let activation_err = null;
		if (is_self) {
			run_cmd(`ucode ${sq(`${LIB}/migrate.uc`)}`);
			if (run_cmd('/etc/init.d/breakfree enabled').code == 0) {
				let rl = run_cmd('/etc/init.d/breakfree reload');
				if (rl.code != 0) activation_err = 'Installed, but breakfree reload reported an error.';
				else strict_guard_engaged = false;
			}
			else if (run_cmd('/etc/init.d/breakfree-guard enabled').code == 0) {
				run_cmd('/etc/init.d/breakfree-guard start');
				strict_guard_engaged = false;
			}
		}
		else if (is_active_engine) {
			let rl = run_cmd('/etc/init.d/breakfree reload --force-core');
			if (rl.code != 0) activation_err = 'Installed, but engine restart failed.';
			else strict_guard_engaged = false;
		}
		else if (is_dpi_enabled) {
			let rl = run_cmd('/etc/init.d/breakfree reload_zapret');
			let z_up = st_mod.processes().nfqws2 && st_mod.has_nft_table('breakfree_zapret');
			if (rl.code != 0 || !z_up)
				activation_err = 'Installed, but Zapret2 activation failed.';
		}
		else if (component == 'breakfree-awg') {
			restart_tunnels();
		}
		else if (is_openwrt_pkg) {
			activation_err = verify_dns_after_update(st_mod, dns_was_attached, dns_was_ready, dns_old_pids);
		}

		let post = status(st_mod);

		return finish({
			ok: activation_err == null,
			error: activation_err,
			component,
			op,
			reload_required: is_self,
			rpcd_reload: is_self,
			status: post
		});
	}
	catch (e) {
		return finish({ ok: false, error: `Package operation error: ${sanitize_err_text(e)}` });
	}
}

function apply_all(st_mod, job_id, progress_cb) {
	let mgr = detect_mgr();
	if (!mgr)
		return { ok: false, error: 'No supported package manager found.' };
	if (!acquire_pkg_lock(job_id))
		return { ok: false, error: 'Package manager is busy. Please wait and try again.' };

	let maint_set = false;
	let tmp_bf = null;
	let tmp_dns = null;
	let strict_guard_engaged = false;
	let self_pre_vers = null;
	let self_install_attempted = false;

	let reconcile_strict_guard = () => {
		if (!strict_guard_engaged) return;
		strict_guard_engaged = false;
		let proc = st_mod.processes();
		if (proc.core && st_mod.has_nft_table('breakfree'))
			run_cmd(`flock /var/lock/breakfree.lock ucode ${sq(`${LIB}/generate.uc`)} --guard-only --no-signal`);
	};

	let cleanup = () => {
		if (maint_set) {
			fs.unlink(MAINT_MARKER);
			maint_set = false;
		}
		reconcile_strict_guard();
		if (tmp_bf) { run_cmd(`rm -rf ${sq(tmp_bf)}`); tmp_bf = null; }
		if (tmp_dns) { run_cmd(`rm -rf ${sq(tmp_dns)}`); tmp_dns = null; }
		release_pkg_lock();
	};
	let finish = (res) => {
		let need_rpcd = mark_self_rpcd_reload(res, mgr, self_install_attempted, self_pre_vers);
		cleanup();
		if (need_rpcd && !job_id)
			run_cmd('/etc/init.d/rpcd reload');
		return res;
	};

	try {
		let _pre_red = load('redact');
		let _pre_srv = load('server');
		if (progress_cb) progress_cb('checking');

		let pre = status(st_mod);
		if (!pre.ok) return finish(pre);

		let plan_rows = filter(pre.components || [], (c) => c.can_update === true);
		if (!length(plan_rows))
			return finish({ ok: false, error: 'All installed components are already up to date.', status: pre });

		let bf_rows = filter(plan_rows, (c) => c.source != 'openwrt');
		let dns_row = filter(plan_rows, (c) => c.id == 'dnscrypt-proxy2')[0] || null;
		let feed_int = inspect_feed_internal(mgr);

		if (length(bf_rows)) {
			if (!feed_int.configured || !feed_int.key_present)
				return finish({ ok: false, error: 'breakfree signed package feed is not configured on this router.' });
			if (feed_int.arch_mismatch)
				return finish({ ok: false, error: `Configured feed architecture (${feed_int.feed_isa}) does not match router (${feed_int.arch}).` });
			if (!feed_int.sig_ok)
				return finish({ ok: false, error: 'breakfree package feed signature verification failed.' });
			if (!feed_int.index_present)
				return finish({ ok: false, error: 'breakfree package feed index is not loaded. Refresh the index first.' });
		}

		let sum_inst = 0;
		let sum_file = 0;
		for (let r in plan_rows) {
			sum_inst += r.installed_size || 0;
			sum_file += r.file_size || 0;
		}
		let space_err = check_space_for({ id: 'breakfree', installed_size: sum_inst, file_size: sum_file }, pre.storage);
		if (space_err)
			return finish({ ok: false, error: space_err });

		let bf_expected = {};
		let bf_all_pkgs = [];
		let bf_install_pkgs = [];
		for (let r in bf_rows) {
			if (r.id == 'breakfree') {
				for (let p in (r.packages || [])) {
					if (!p.name || !p.available_version)
						return finish({ ok: false, error: `Missing candidate version for ${p.name || 'breakfree'} in breakfree feed.` });
					bf_expected[p.name] = p.available_version;
					push(bf_all_pkgs, p.name);
					if (!p.installed_version || version_cmp(mgr, p.installed_version, p.available_version) < 0)
						push(bf_install_pkgs, p.name);
				}
			}
			else {
				if (!r.available_version)
					return finish({ ok: false, error: `Missing candidate version for ${r.id} in breakfree feed.` });
				bf_expected[r.id] = r.available_version;
				push(bf_all_pkgs, r.id);
				push(bf_install_pkgs, r.id);
			}
		}

		if (progress_cb) progress_cb('downloading');
		let bf_inst_cmd = null;
		let bf_unpin_cmd = null;
		let dns_inst_cmd = null;
		let dns_preflight_err = null;

		if (length(bf_install_pkgs)) {
			if (mgr == 'apk') {
				let qpkgs = join(' ', map(bf_install_pkgs, (nm) => sq(nm)));
				let qall = join(' ', map(bf_all_pkgs, (nm) => sq(nm)));
				tmp_bf = make_private_tmpdir('breakfree-apk-all');
				if (!tmp_bf)
					return finish({ ok: false, error: 'Failed to create secure temporary staging directory.' });
				let fr = run_cmd(`apk fetch --repositories-file /etc/apk/repositories.d/breakfree.list --output ${sq(tmp_bf)} ${qpkgs}`);
				if (fr.code != 0)
					return finish({ ok: false, error: `Download failed: ${sanitize_err_text(fr.out)}` });
				let files = [];
				for (let nm in bf_install_pkgs) {
					let wf = `${tmp_bf}/${nm}-${bf_expected[nm]}.apk`;
					if (!fs.stat(wf))
						return finish({ ok: false, error: `Downloaded archive missing or version mismatch for ${nm} (${bf_expected[nm]}).` });
					push(files, wf);
				}
				let qfiles = join(' ', map(files, (f) => sq(f)));
				let sim = run_cmd(`apk add --simulate ${qfiles}`);
				if (sim.code != 0)
					return finish({ ok: false, error: `Package check failed: ${sanitize_err_text(sim.out)}` });
				if (match(sim.out, /\bDowngrading\b/i) ||
					match(sim.out, /\bPurging (breakfree|luci-app-breakfree|luci-i18n-breakfree-ru|xray-core|sing-box|nfqws2|breakfree-awg|dnscrypt-proxy2|dnsmasq|firewall4)\b/i))
					return finish({ ok: false, error: 'Refused package operation because apk planned a downgrade or removal of a required package.' });
				bf_inst_cmd = `apk add ${qfiles}`;
				bf_unpin_cmd = `apk add --no-network --repositories-file /etc/apk/repositories.d/breakfree.list ${qall}`;
			}
			else {
				let st_opkg = query_opkg_state(feed_int);
				for (let nm in bf_install_pkgs) {
					let rec = st_opkg.bf_cand[nm];
					if (!rec?.filename || !rec?.sha256 || !match(rec.sha256, /^[0-9a-fA-F]{64}$/))
						return finish({ ok: false, error: `Signed breakfree index is missing SHA256 metadata for ${nm}.` });
				}
				tmp_bf = make_private_tmpdir('breakfree-opkg-all');
				if (!tmp_bf)
					return finish({ ok: false, error: 'Failed to create secure temporary staging directory.' });
				let bf_inst_env = build_isolated_opkg_env(tmp_bf, 'breakfree_install');
				if (!bf_inst_env)
					return finish({ ok: false, error: 'breakfree feed configuration is missing.' });
				let verified = [];
				for (let nm in bf_install_pkgs) {
					let dr = download_verified_bf_ipk(feed_int.raw_url, nm, st_opkg.bf_cand[nm], tmp_bf);
					if (!dr.ok)
						return finish({ ok: false, error: dr.error });
					push(verified, dr.path);
				}
				bf_inst_cmd = `${bf_inst_env.cmd} install --cache ${sq(tmp_bf)} ${join(' ', map(verified, (f) => sq(f)))}`;
			}
		}

		// Prepare official OpenWrt dnscrypt-proxy2 update independently so a DNS mirror issue
		// never aborts breakfree or proxy engine updates.
		if (dns_row) {
			if (mgr == 'apk') {
				let df = '/etc/apk/repositories.d/distfeeds.list';
				if (!fs.stat(df)) {
					dns_preflight_err = 'Official OpenWrt repository list (/etc/apk/repositories.d/distfeeds.list) is missing.';
				}
				else {
					let sim = run_cmd(`apk add --simulate --upgrade --repositories-file ${sq(df)} dnscrypt-proxy2`);
					if (sim.code != 0 || match(sim.out, /\bDowngrading\b/i) ||
						match(sim.out, /\bPurging (breakfree|luci-app-breakfree|xray-core|sing-box|nfqws2|breakfree-awg|dnscrypt-proxy2|dnsmasq|firewall4)\b/i))
						dns_preflight_err = `Package check for dnscrypt-proxy2 failed: ${sanitize_err_text(sim.out)}`;
					else
						dns_inst_cmd = `apk add --upgrade --repositories-file ${sq(df)} dnscrypt-proxy2`;
				}
			}
			else {
				let st_opkg = query_opkg_state(feed_int);
				let rec = st_opkg.openwrt_cand?.['dnscrypt-proxy2'];
				if (!rec?.filename || !rec?.sha256 || !match(rec.sha256, /^[0-9a-fA-F]{64}$/)) {
					dns_preflight_err = 'Official OpenWrt index is missing SHA256 metadata for dnscrypt-proxy2.';
				}
				else {
					tmp_dns = make_private_tmpdir('breakfree-opkg-dns');
					let dns_env = tmp_dns ? build_isolated_opkg_env(tmp_dns, 'openwrt') : null;
					if (!tmp_dns || !dns_env) {
						dns_preflight_err = 'Official OpenWrt feed list (/etc/opkg/distfeeds.conf) is missing.';
					}
					else {
						let dl = run_cmd(`cd ${sq(tmp_dns)} && ${dns_env.cmd} download dnscrypt-proxy2`);
						if (dl.code != 0) {
							dns_preflight_err = `Download of dnscrypt-proxy2 failed: ${sanitize_err_text(dl.out)}`;
						}
						else {
							let base = split(rec.filename, '/');
							let fname = base[length(base) - 1];
							let ipk_file = fs.stat(`${tmp_dns}/${rec.filename}`) ? `${tmp_dns}/${rec.filename}` : `${tmp_dns}/${fname}`;
							if (!fs.stat(ipk_file)) {
								dns_preflight_err = 'Downloaded dnscrypt-proxy2 package does not match OpenWrt index.';
							}
							else {
								let sh = run_cmd(`sha256sum ${sq(ipk_file)}`);
								let got = split(trim(sh.out), /[ \t]+/)[0] || '';
								if (lc(got) != lc(rec.sha256))
									dns_preflight_err = 'Checksum mismatch for dnscrypt-proxy2; skipped.';
								else
									dns_inst_cmd = `${dns_env.cmd} install --cache ${sq(tmp_dns)} ${sq(ipk_file)}`;
							}
						}
					}
				}
			}
			if (dns_preflight_err && !bf_inst_cmd)
				return finish({ ok: false, error: dns_preflight_err });
		}

		let u_before = active_usage(st_mod);
		let has_self = length(filter(bf_rows, (c) => c.id == 'breakfree')) > 0;
		let has_active_engine = length(filter(bf_rows, (c) => (c.id == 'xray-core' || c.id == 'sing-box') && u_before.usage[c.id] != null)) > 0;
		let has_dpi = length(filter(bf_rows, (c) => c.id == 'nfqws2')) > 0;
		let is_dpi_enabled = has_dpi && (u_before.cfg.zapret?.enabled == '1' || u_before.live.zapret?.running);
		let dns_was_attached = dns_row != null && st_mod.toml.attached(st_mod.TOML);
		let dns_was_ready = dns_row != null && (st_mod.dns.detect().state == 'ready');
		let dns_old_pids = dns_row != null ? dnscrypt_pids() : [];

		if (has_self) backup_uci_config();

		if ((has_self || has_active_engine) && u_before.cfg.globals?.enabled == '1' && u_before.cfg.killswitch?.enabled == '1') {
			let is_strict = (u_before.cfg.killswitch?.mode == 'strict');
			let gflag = is_strict ? '--guard-only --no-signal --strict-engaged' : '--guard-only --no-signal';
			let gr = run_cmd(`flock /var/lock/breakfree.lock ucode ${sq(`${LIB}/generate.uc`)} ${gflag}`);
			if (!guard_ok(gr.code, st_mod))
				return finish({ ok: false, error: 'Failed to verify fail-closed firewall guard before update; aborted.' });
			if (is_strict) strict_guard_engaged = true;
		}

		if (has_self) {
			self_pre_vers = query_installed_self(mgr);
			self_install_attempted = true;
			fs.mkdir(RUN, 0o755);
			fs.writefile(MAINT_MARKER, `${PID}\n`);
			maint_set = true;
		}

		if (progress_cb) progress_cb('installing');
		let fatal_err = null;
		let partial_err = dns_preflight_err;

		if (bf_inst_cmd) {
			let ir = run_cmd(bf_inst_cmd);
			if (ir.code != 0)
				fatal_err = `Installation failed: ${sanitize_err_text(ir.out)}`;
			else if (bf_unpin_cmd) {
				let ur = run_cmd(bf_unpin_cmd);
				if (ur.code != 0)
					partial_err = `Installed, but failed to update /etc/apk/world constraints: ${sanitize_err_text(ur.out)}`;
			}
		}

		let dns_install_err = dns_preflight_err;
		if (!fatal_err && dns_inst_cmd) {
			let dr = run_cmd(dns_inst_cmd);
			if (dr.code != 0)
				dns_install_err = `dnscrypt-proxy2 update failed: ${sanitize_err_text(dr.out)}`;
			if (dns_install_err && !partial_err)
				partial_err = dns_install_err;
		}

		if (maint_set) {
			fs.unlink(MAINT_MARKER);
			maint_set = false;
		}

		if (fatal_err)
			return finish({ ok: false, error: fatal_err, status: status(st_mod) });

		if (progress_cb) progress_cb('verifying');
		let post_state = (mgr == 'apk') ? query_apk_state(feed_int) : query_opkg_state(feed_int);
		let results = [];
		for (let r in plan_rows) {
			if (r.id == 'breakfree') {
				let miss = [];
				for (let p in (r.packages || [])) {
					let got_v = post_state.installed[p.name] || null;
					if (!got_v || version_cmp(mgr, got_v, bf_expected[p.name]) != 0)
						push(miss, `${p.name} (${got_v || 'none'} != ${bf_expected[p.name]})`);
				}
				let ok = !length(miss);
				if (!ok && !partial_err) partial_err = `Incomplete breakfree update: ${join(', ', miss)}`;
				push(results, { id: 'breakfree', from: r.installed_version, to: r.available_version, ok, error: ok ? null : join(', ', miss) });
			}
			else if (r.id == 'dnscrypt-proxy2') {
				let got_v = post_state.installed['dnscrypt-proxy2'] || null;
				let ok = !dns_install_err && got_v != null && version_cmp(mgr, got_v, r.available_version) == 0;
				let derr = dns_install_err || (ok ? null : `dnscrypt-proxy2 version mismatch (expected ${r.available_version}, got ${got_v || 'none'})`);
				if (!ok && !partial_err) partial_err = derr;
				push(results, { id: 'dnscrypt-proxy2', from: r.installed_version, to: r.available_version, ok, error: derr });
			}
			else {
				let got_v = post_state.installed[r.id] || null;
				let ok = got_v != null && version_cmp(mgr, got_v, bf_expected[r.id]) == 0;
				if (!ok && !partial_err) partial_err = `Incomplete update for ${r.id}: got ${got_v || 'none'}`;
				push(results, { id: r.id, from: r.installed_version, to: r.available_version, ok, error: ok ? null : `got ${got_v || 'none'}` });
			}
		}

		if (progress_cb) progress_cb('restarting');
		if (length(filter(bf_rows, (c) => c.id == 'breakfree-awg'))) restart_tunnels();
		if (dns_row && !dns_install_err) {
			let dns_act_err = verify_dns_after_update(st_mod, dns_was_attached, dns_was_ready, dns_old_pids);
			if (dns_act_err) {
				for (let rr in results) {
					if (rr.id == 'dnscrypt-proxy2') {
						rr.ok = false;
						rr.error = dns_act_err;
					}
				}
				if (!partial_err)
					partial_err = dns_act_err;
			}
		}

		if (has_self) {
			run_cmd(`ucode ${sq(`${LIB}/migrate.uc`)}`);
			if (run_cmd('/etc/init.d/breakfree enabled').code == 0) {
				let rcmd = has_active_engine ? '/etc/init.d/breakfree reload --force-core' : '/etc/init.d/breakfree reload';
				let rl = run_cmd(rcmd);
				if (rl.code != 0 && !partial_err) partial_err = 'Installed, but breakfree reload reported an error.';
				else if (rl.code == 0) strict_guard_engaged = false;
			}
			else if (run_cmd('/etc/init.d/breakfree-guard enabled').code == 0) {
				run_cmd('/etc/init.d/breakfree-guard start');
				strict_guard_engaged = false;
			}
		}
		else if (has_active_engine) {
			let rl = run_cmd('/etc/init.d/breakfree reload --force-core');
			if (rl.code != 0 && !partial_err) partial_err = 'Installed, but engine restart failed.';
			else if (rl.code == 0) strict_guard_engaged = false;
		}
		else if (is_dpi_enabled) {
			let rl = run_cmd('/etc/init.d/breakfree reload_zapret');
			let z_up = st_mod.processes().nfqws2 && st_mod.has_nft_table('breakfree_zapret');
			if ((rl.code != 0 || !z_up) && !partial_err)
				partial_err = 'Installed, but Zapret2 activation failed.';
		}

		let post = status(st_mod);
		return finish({
			ok: partial_err == null,
			partial: partial_err != null,
			error: partial_err,
			results,
			reload_required: has_self,
			rpcd_reload: has_self,
			status: post
		});
	}
	catch (e) {
		return finish({ ok: false, error: `Batch package update error: ${sanitize_err_text(e)}` });
	}
}

function install_socket_module(st_mod, job_id, progress_cb) {
	if (fs.stat('/usr/lib/ucode/socket.so'))
		return { ok: true, installed: true, already_installed: true };

	let mgr = detect_mgr();
	if (!mgr)
		return { ok: false, error: 'No supported package manager found.' };
	if (!acquire_pkg_lock(job_id))
		return { ok: false, error: 'Package manager is busy. Please wait and try again.' };

	let tmp_dir = null;
	let finish = (res) => {
		if (tmp_dir) {
			run_cmd(`rm -rf ${sq(tmp_dir)}`);
			tmp_dir = null;
		}
		release_pkg_lock();
		return res;
	};

	try {
		if (progress_cb) progress_cb('checking');
		let stg = storage_info();
		if (stg.root_avail_kb != null && stg.root_avail_kb < 512)
			return finish({ ok: false, error: sprintf('Not enough free storage on %s.', stg.mount) });
		if (stg.tmp_avail_kb != null && stg.tmp_avail_kb < 1024)
			return finish({ ok: false, error: 'Not enough free space in /tmp.' });

		if (mgr == 'apk') {
			let df = '/etc/apk/repositories.d/distfeeds.list';
			if (!fs.stat(df))
				return finish({ ok: false, error: 'Official OpenWrt repository list (/etc/apk/repositories.d/distfeeds.list) is missing.' });
			if (progress_cb) progress_cb('refreshing');
			run_cmd(`apk update --repositories-file ${sq(df)}`);
			if (progress_cb) progress_cb('checking');
			let sim = run_cmd(`apk add --simulate --repositories-file ${sq(df)} ucode-mod-socket`);
			if (sim.code != 0)
				return finish({ ok: false, error: `Package check failed: ${sanitize_err_text(sim.out)}` });
			if (match(sim.out, /\bDowngrading\b/i) ||
				match(sim.out, /\bPurging (breakfree|luci-app-breakfree|luci-i18n-breakfree-ru|xray-core|sing-box|nfqws2|breakfree-awg|dnscrypt-proxy2|dnsmasq|firewall4)\b/i))
				return finish({ ok: false, error: 'Refused package operation because apk planned a downgrade or removal of a required package.' });
			if (progress_cb) progress_cb('installing');
			let ir = run_cmd(`apk add --repositories-file ${sq(df)} ucode-mod-socket`);
			if (ir.code != 0)
				return finish({ ok: false, error: `Failed to install ucode-mod-socket: ${sanitize_err_text(ir.out)}` });
		}
		else {
			tmp_dir = make_private_tmpdir('breakfree-opkg-sock');
			if (!tmp_dir)
				return finish({ ok: false, error: 'Failed to create secure temporary staging directory.' });
			let env = build_isolated_opkg_env(tmp_dir, 'openwrt');
			if (!env)
				return finish({ ok: false, error: 'Official OpenWrt feed list (/etc/opkg/distfeeds.conf) is missing.' });
			if (progress_cb) progress_cb('refreshing');
			run_cmd(`${env.cmd} update`);
			if (progress_cb) progress_cb('installing');
			let ir = run_cmd(`${env.cmd} install ucode-mod-socket`);
			if (ir.code != 0)
				return finish({ ok: false, error: `Failed to install ucode-mod-socket: ${sanitize_err_text(ir.out)}` });
		}

		if (progress_cb) progress_cb('verifying');
		if (!fs.stat('/usr/lib/ucode/socket.so'))
			return finish({ ok: false, error: 'ucode-mod-socket installation finished, but /usr/lib/ucode/socket.so was not found.' });

		let cfg = st_mod.load_config();
		let reload_error = false;
		if (cfg.globals?.remote_syslog_enabled == '1' && run_cmd('/etc/init.d/breakfree enabled').code == 0) {
			let rl = run_cmd('/etc/init.d/breakfree reload');
			if (rl.code != 0)
				reload_error = true;
		}

		return finish({ ok: true, installed: true, reload_error });
	}
	catch (e) {
		return finish({ ok: false, error: `Package installation error: ${sanitize_err_text(e)}` });
	}
}

return {
	ALLOWED_COMPONENTS,
	MAINT_MARKER,
	detect_mgr,
	detect_arch,
	map_arch_to_isa,
	inspect_feed,
	storage_info,
	status,
	refresh_index,
	apply_component,
	apply_all,
	install_socket_module
};

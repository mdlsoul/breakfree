#!/usr/bin/ucode -S
// Atomic, zero-leak geodata (geosite.dat / geoip.dat) updater & geoview lookup for breakfree.
// Downloads and validates staged files in RAM under /tmp before ever touching live assets.

'use strict';

import * as fs from 'fs';

const LIB = getenv('BREAKFREE_LIB') || '/usr/share/breakfree';
const RUN = getenv('BREAKFREE_RUN') || '/var/run/breakfree';
const PID = fs.readlink('/proc/self') || `${time()}`;

const load = loadfile(`${LIB}/load.uc`)();
const st_mod = load('status');

const SOURCES = {
	loyalsoldier: {
		geosite: 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat',
		geoip: 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat'
	},
	v2fly: {
		geosite: 'https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat',
		geoip: 'https://github.com/v2fly/geoip/releases/latest/download/geoip.dat'
	},
	runetfreedom: {
		geosite: 'https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/geosite.dat',
		geoip: 'https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/geoip.dat'
	}
};

function run_sh(cmd) {
	let p = fs.popen(`${cmd} 2>&1`, 'r');
	if (!p)
		return { code: -1, out: '' };
	let out = p.read('all') ?? '';
	let code = p.close();
	return { code, out };
}

function file_info(path) {
	let st = fs.stat(path);
	if (!st || st.type != 'file')
		return { exists: false, size: 0, mtime: 0 };
	return { exists: true, size: st.size || 0, mtime: st.mtime || 0 };
}

function get_status() {
	let cfg = st_mod.load_config();
	let dir = cfg.globals.v2ray_asset_dir || '/usr/share/v2ray';
	let meta = st_mod.read_json(`${RUN}/geodata.json`) || {};
	return {
		dir,
		source: cfg.globals.geodata_source || 'loyalsoldier',
		auto_update: cfg.globals.geodata_auto_update == '1',
		interval_days: +(cfg.globals.geodata_update_interval_days || 3),
		geosite: file_info(`${dir}/geosite.dat`),
		geoip: file_info(`${dir}/geoip.dat`),
		last_update: meta.last_update || 0,
		last_error: meta.last_error || null
	};
}

function sanity_check_dat(path, label) {
	let st = fs.stat(path);
	if (!st || st.type != 'file')
		return `${label}: file missing`;
	if ((st.size || 0) < 16384)
		return `${label}: file too small (${st.size || 0} bytes), likely truncated or error page`;
	let f = fs.open(path, 'r');
	if (!f)
		return `${label}: cannot read staged file`;
	let head = f.read(256) || '';
	f.close();
	let lc_head = lc(head);
	if (index(lc_head, '<!doctype html') >= 0 || index(lc_head, '<html') >= 0 || index(lc_head, '404: not found') >= 0)
		return `${label}: downloaded HTML error page instead of binary .dat`;
	return null;
}

function configured_geosite_tags(cfg) {
	let tags = {};
	let out = [];
	for (let r in cfg.rules || []) {
		if (r.enabled != '1') continue;
		let entries = (type(r.entry) == 'array') ? r.entry : (r.entry ? [ r.entry ] : []);
		for (let e in entries) {
			let m = match(trim(e), /^geosite:([A-Za-z0-9._!@-]+)$/);
			if (m && !tags[m[1]]) {
				tags[m[1]] = true;
				push(out, m[1]);
			}
		}
	}
	return out;
}

function save_meta(obj) {
	fs.mkdir(RUN, 0o755);
	fs.writefile(`${RUN}/geodata.json`, sprintf('%.J\n', obj));
}

const MAX_GEOIP_CAPTURE = 16384;

function pb_read_varint_buf(buf, pos, end) {
	let val = 0;
	let shift = 0;
	while (pos < end) {
		let b = ord(buf, pos++);
		val += (b & 0x7f) * (1 << shift);
		if ((b & 0x80) == 0)
			return [ val, pos ];
		shift += 7;
		if (shift > 49)
			return null;
	}
	return null;
}

function pb_skip_field_buf(buf, pos, end, wt) {
	if (wt == 0) {
		let r = pb_read_varint_buf(buf, pos, end);
		return r ? r[1] : null;
	}
	if (wt == 1)
		return (pos + 8 <= end) ? (pos + 8) : null;
	if (wt == 2) {
		let r = pb_read_varint_buf(buf, pos, end);
		return (r && r[1] + r[0] <= end) ? (r[1] + r[0]) : null;
	}
	if (wt == 5)
		return (pos + 4 <= end) ? (pos + 4) : null;
	return null;
}

function fmt_pb_cidr(ip_bytes, prefix) {
	let n = length(ip_bytes || '');
	if (n == 4 && prefix >= 1 && prefix <= 32) {
		return {
			v6: false,
			cidr: sprintf('%d.%d.%d.%d/%d',
				ord(ip_bytes, 0), ord(ip_bytes, 1), ord(ip_bytes, 2), ord(ip_bytes, 3), prefix)
		};
	}
	if (n == 16 && prefix >= 1 && prefix <= 128) {
		return {
			v6: true,
			cidr: sprintf('%x:%x:%x:%x:%x:%x:%x:%x/%d',
				(ord(ip_bytes, 0) << 8) | ord(ip_bytes, 1),
				(ord(ip_bytes, 2) << 8) | ord(ip_bytes, 3),
				(ord(ip_bytes, 4) << 8) | ord(ip_bytes, 5),
				(ord(ip_bytes, 6) << 8) | ord(ip_bytes, 7),
				(ord(ip_bytes, 8) << 8) | ord(ip_bytes, 9),
				(ord(ip_bytes, 10) << 8) | ord(ip_bytes, 11),
				(ord(ip_bytes, 12) << 8) | ord(ip_bytes, 13),
				(ord(ip_bytes, 14) << 8) | ord(ip_bytes, 15),
				prefix)
		};
	}
	return null;
}

const GEO_CACHE_DIR = '/tmp/breakfree/geo-cache';

function geo_cache_path(kind, tag, cap) {
	let safe = replace(lc(tag), /[^a-z0-9_@!-]/g, '_');
	return `${GEO_CACHE_DIR}/${kind}-${safe}-${cap || 0}.json`;
}

function geo_cache_get(kind, tag, cap, stamp) {
	let p = geo_cache_path(kind, tag, cap);
	let obj = st_mod.read_json(p);
	if (type(obj) == 'object' && obj.stamp == stamp && type(obj.data) == 'object')
		return obj.data;
	return null;
}

function geo_cache_put(kind, tag, cap, stamp, data) {
	if (!fs.stat('/tmp/breakfree'))
		fs.mkdir('/tmp/breakfree', 0o755);
	if (!fs.stat(GEO_CACHE_DIR))
		fs.mkdir(GEO_CACHE_DIR, 0o755);
	let p = geo_cache_path(kind, tag, cap);
	let tmp = `${p}.${PID}.tmp`;
	if (fs.writefile(tmp, sprintf('%.J', { stamp, data })) != null)
		fs.rename(tmp, p);
	else
		fs.unlink(tmp);
}

const MAX_PB_ENTRY_BYTES = 33554432; // 32 MB safety cap per protobuf entry

// Buffered outer-entry header reader: reads 80 bytes in 1 syscall to parse tag + elen + inner code
// instead of calling f.read(1) 8-12 times per protobuf entry, enforcing strict file_size bounds.
function pb_read_entry_header(f, offset, file_size) {
	if (file_size != null && offset >= file_size)
		return { eof: true };
	let hdr = f.read(80);
	if (!hdr || length(hdr) == 0)
		return { eof: true };
	let hlen = length(hdr);
	let r1 = pb_read_varint_buf(hdr, 0, hlen);
	if (!r1 || (r1[0] & 7) != 2)
		return { corrupt: true };
	let r2 = pb_read_varint_buf(hdr, r1[1], hlen);
	if (!r2 || r2[0] < 0 || r2[0] > MAX_PB_ENTRY_BYTES)
		return { corrupt: true };
	let elen = r2[0];
	let body_off = r2[1];
	let start = offset + body_off;
	let end = start + elen;
	if (file_size != null && end > file_size)
		return { corrupt: true };
	let code = null;
	if (body_off < hlen && elen > 0 && ord(hdr, body_off) == 0x0a) {
		let lv = pb_read_varint_buf(hdr, body_off + 1, hlen);
		if (!lv || lv[0] > elen || lv[0] > 256 || (lv[1] - body_off) + lv[0] > elen)
			return { corrupt: true };
		if (lv[1] + lv[0] <= hlen)
			code = lc(substr(hdr, lv[1], lv[0]));
	}
	return { start, end, elen, code };
}

// Fast, zero-dependency streaming protobuf extractor for v2ray geoip.dat.
// Skips non-matching country/service blocks via seek() without loading them into RAM,
// and caches per-tag results in /tmp/breakfree/geo-cache keyed by (mtime:size:cap).
function extract_geoip_cidrs(dat_path, tags, max_per_tag) {
	let cap = (max_per_tag != null) ? +max_per_tag : MAX_GEOIP_CAPTURE;
	let want = {};
	let out = {};
	let remaining = 0;

	let dst = fs.stat(dat_path);
	if (!dst || dst.type != 'file') {
		for (let raw in (tags || [])) {
			let k = lc(trim(raw || ''));
			if (k != '' && !out[k])
				out[k] = { found: false, too_large: false, v4: [], v6: [], count: 0 };
		}
		return { ok: false, tags: out };
	}
	let stamp = `${dst.mtime}:${dst.size}:${cap}`;

	for (let raw in (tags || [])) {
		let k = lc(trim(raw || ''));
		if (k != '' && !out[k]) {
			let hit = geo_cache_get('geoip', k, cap, stamp);
			if (hit) {
				out[k] = hit;
			}
			else {
				want[k] = true;
				out[k] = { found: false, too_large: false, v4: [], v6: [], count: 0 };
				remaining++;
			}
		}
	}
	if (remaining == 0)
		return { ok: true, tags: out };

	let f = fs.open(dat_path, 'r');
	if (!f)
		return { ok: false, tags: out };

	let offset = 0;
	while (remaining > 0) {
		let eh = pb_read_entry_header(f, offset, dst.size);
		if (!eh || eh.eof || eh.corrupt)
			break;
		let start = eh.start;
		let end = eh.end;
		let elen = eh.elen;
		let code = eh.code;

		if (code && want[code] && !out[code].found) {
			remaining--;
			// Maximum wire size per IPv6 CIDR entry is 23 bytes; skip oversized tags before reading
			if (cap > 0 && elen > (cap * 24 + 128)) {
				out[code] = { found: true, too_large: true, v4: [], v6: [], count: 0 };
				geo_cache_put('geoip', code, cap, stamp, out[code]);
				f.seek(end, 0);
				offset = end;
				continue;
			}

			f.seek(start, 0);
			let body = f.read(elen);
			let blen = body ? length(body) : 0;
			let pos = 0;
			let v4 = [];
			let v6 = [];
			let cnt = 0;
			let too_large = false;

			while (pos < blen) {
				let rv = pb_read_varint_buf(body, pos, blen);
				if (!rv) break;
				let ftag = rv[0];
				pos = rv[1];
				let fwt = ftag & 7;
				let fn = ftag >> 3;

				if (fn == 2 && fwt == 2) {
					let lv = pb_read_varint_buf(body, pos, blen);
					if (!lv) break;
					let sub_start = lv[1];
					let sub_end = sub_start + lv[0];
					if (sub_end > blen) break;
					pos = sub_end;

					let sp = sub_start;
					let ip_bytes = null;
					let prefix = 0;
					while (sp < sub_end) {
						let srv = pb_read_varint_buf(body, sp, sub_end);
						if (!srv) break;
						let sfn = srv[0] >> 3;
						let swt = srv[0] & 7;
						sp = srv[1];
						if (sfn == 1 && swt == 2) {
							let ilv = pb_read_varint_buf(body, sp, sub_end);
							if (!ilv || ilv[1] + ilv[0] > sub_end) break;
							ip_bytes = substr(body, ilv[1], ilv[0]);
							sp = ilv[1] + ilv[0];
						}
						else if (sfn == 2 && swt == 0) {
							let pv = pb_read_varint_buf(body, sp, sub_end);
							if (!pv) break;
							prefix = pv[0];
							sp = pv[1];
						}
						else {
							sp = pb_skip_field_buf(body, sp, sub_end, swt);
							if (sp == null) break;
						}
					}
					let fmt = fmt_pb_cidr(ip_bytes, prefix);
					if (fmt) {
						cnt++;
						if (cap > 0 && cnt > cap) {
							too_large = true;
							break;
						}
						if (fmt.v6) push(v6, fmt.cidr);
						else push(v4, fmt.cidr);
					}
				}
				else {
					pos = pb_skip_field_buf(body, pos, blen, fwt);
					if (pos == null) break;
				}
			}

			out[code] = too_large
				? { found: true, too_large: true, v4: [], v6: [], count: cnt }
				: { found: true, too_large: false, v4, v6, count: cnt };
			geo_cache_put('geoip', code, cap, stamp, out[code]);
		}

		f.seek(end, 0);
		offset = end;
	}

	f.close();
	for (let k in keys(want))
		if (!out[k].found)
			geo_cache_put('geoip', k, cap, stamp, out[k]);
	return { ok: true, tags: out };
}

// Fast, zero-dependency streaming protobuf extractor for v2ray geosite.dat.
// Supports optional @attr and @!attr filters (e.g. google@cn, google@!cn) and /tmp/breakfree/geo-cache.
function extract_geosite_domains(dat_path, tags) {
	let by_base = {};
	let out = {};
	let uncached = [];
	let remaining = 0;

	let dst = fs.stat(dat_path);
	if (!dst || dst.type != 'file') {
		for (let raw in (tags || [])) {
			let k = lc(trim(raw || ''));
			if (k != '' && !out[k])
				out[k] = { found: false, domain: [], domain_suffix: [], domain_keyword: [], regex_skipped: 0 };
		}
		return { ok: false, tags: out };
	}
	let stamp = `${dst.mtime}:${dst.size}:0`;

	for (let raw in (tags || [])) {
		let k = lc(trim(raw || ''));
		if (k == '' || out[k]) continue;
		let hit = geo_cache_get('geosite', k, 0, stamp);
		if (hit) {
			out[k] = hit;
			continue;
		}
		let at = index(k, '@');
		let base = (at >= 0) ? substr(k, 0, at) : k;
		let attr = (at >= 0) ? substr(k, at + 1) : '';
		let neg = false;
		if (substr(attr, 0, 1) == '!') {
			neg = true;
			attr = substr(attr, 1);
		}
		out[k] = { found: false, domain: [], domain_suffix: [], domain_keyword: [], regex_skipped: 0 };
		push(uncached, k);
		if (!by_base[base]) {
			by_base[base] = [];
			remaining++;
		}
		push(by_base[base], { key: k, attr, neg });
	}
	if (remaining == 0)
		return { ok: true, tags: out };

	let f = fs.open(dat_path, 'r');
	if (!f)
		return { ok: false, tags: out };

	let offset = 0;
	while (remaining > 0) {
		let eh = pb_read_entry_header(f, offset, dst.size);
		if (!eh || eh.eof || eh.corrupt)
			break;
		let start = eh.start;
		let end = eh.end;
		let elen = eh.elen;
		let code = eh.code;

		if (code && by_base[code]) {
			let specs = by_base[code];
			delete by_base[code];
			remaining--;
			for (let sp in specs)
				out[sp.key].found = true;

			f.seek(start, 0);
			let body = f.read(elen);
			let blen = body ? length(body) : 0;
			let pos = 0;

			while (pos < blen) {
				let rv = pb_read_varint_buf(body, pos, blen);
				if (!rv) break;
				let ftag = rv[0];
				pos = rv[1];
				let fwt = ftag & 7;
				let fn = ftag >> 3;

				if (fn == 2 && fwt == 2) {
					let lv = pb_read_varint_buf(body, pos, blen);
					if (!lv) break;
					let sub_start = lv[1];
					let sub_end = sub_start + lv[0];
					if (sub_end > blen) break;
					pos = sub_end;

					let sp = sub_start;
					let dtype = 0;
					let val = '';
					let attrs = null;
					while (sp < sub_end) {
						let srv = pb_read_varint_buf(body, sp, sub_end);
						if (!srv) break;
						let sfn = srv[0] >> 3;
						let swt = srv[0] & 7;
						sp = srv[1];
						if (sfn == 1 && swt == 0) {
							let tv = pb_read_varint_buf(body, sp, sub_end);
							if (!tv) break;
							dtype = tv[0];
							sp = tv[1];
						}
						else if (sfn == 2 && swt == 2) {
							let vlv = pb_read_varint_buf(body, sp, sub_end);
							if (!vlv || vlv[1] + vlv[0] > sub_end) break;
							val = lc(substr(body, vlv[1], vlv[0]));
							sp = vlv[1] + vlv[0];
						}
						else if (sfn == 3 && swt == 2) {
							let alv = pb_read_varint_buf(body, sp, sub_end);
							if (!alv || alv[1] + alv[0] > sub_end) break;
							let astart = alv[1];
							let aend = astart + alv[0];
							sp = aend;
							if (astart + 2 <= aend && ord(body, astart) == 0x0a) {
								let klv = pb_read_varint_buf(body, astart + 1, aend);
								if (klv && klv[1] + klv[0] <= aend) {
									attrs ??= {};
									attrs[lc(substr(body, klv[1], klv[0]))] = true;
								}
							}
						}
						else {
							sp = pb_skip_field_buf(body, sp, sub_end, swt);
							if (sp == null) break;
						}
					}
					if (val == '') continue;
					for (let spec in specs) {
						if (spec.attr != '') {
							let has_a = attrs && attrs[spec.attr] ? true : false;
							if (spec.neg ? has_a : !has_a) continue;
						}
						let dst_tag = out[spec.key];
						if (dtype == 3)
							push(dst_tag.domain, val);
						else if (dtype == 2) {
							let clean = replace(val, /^\./, '');
							if (clean != '') push(dst_tag.domain_suffix, clean);
						}
						else if (dtype == 0)
							push(dst_tag.domain_keyword, val);
						else if (dtype == 1)
							dst_tag.regex_skipped++;
					}
				}
				else {
					pos = pb_skip_field_buf(body, pos, blen, fwt);
					if (pos == null) break;
				}
			}
		}

		f.seek(end, 0);
		offset = end;
	}

	f.close();
	for (let k in uncached)
		geo_cache_put('geosite', k, 0, stamp, out[k]);
	return { ok: true, tags: out };
}

function update_geodata(opts) {
	opts ??= {};
	let cfg = st_mod.load_config();
	let g = cfg.globals;
	let dir = g.v2ray_asset_dir || '/usr/share/v2ray';
	let src = g.geodata_source || 'loyalsoldier';
	let urls = SOURCES[src] || {};
	let gs_url = (src == 'custom') ? trim(g.geosite_url || '') : (urls.geosite || '');
	let gi_url = (src == 'custom') ? trim(g.geoip_url || '') : (urls.geoip || '');

	let work = `/tmp/breakfree-geo-${PID}-${time()}`;
	fs.mkdir(work, 0o700);
	let qwork = st_mod.shell_quote(work);
	let cleanup = () => run_sh(`rm -rf ${qwork}`);

	let prev_meta = st_mod.read_json(`${RUN}/geodata.json`) || {};
	let fail = (msg) => {
		cleanup();
		save_meta({ last_update: prev_meta.last_update || 0, last_error: msg, last_attempt: time() });
		return { ok: false, error: msg, status: get_status() };
	};

	// Pre-flight disk space check before downloading multi-MB geodata into /tmp and flash
	let avail_kb = (p) => {
		let r = run_sh(`df -Pk ${st_mod.shell_quote(p)} 2>/dev/null | awk 'NR==2{print $4}'`);
		let v = trim(r.out || '');
		return (r.code == 0 && match(v, /^[0-9]+$/)) ? (+v) : -1;
	};
	let need_tmp_kb = (src == 'runetfreedom') ? 112640 : 24576;
	let tmp_kb = avail_kb('/tmp');
	if (tmp_kb >= 0 && tmp_kb < need_tmp_kb)
		return fail(`insufficient free RAM in /tmp (${int(tmp_kb / 1024)} MB available, need at least ${int(need_tmp_kb / 1024)} MB)`);
	let dst_check = fs.stat(dir) ? dir : '/usr/share';
	let dst_kb = avail_kb(dst_check);
	let cur_kb = ((fs.stat(`${dir}/geosite.dat`)?.size || 0) + (fs.stat(`${dir}/geoip.dat`)?.size || 0)) / 1024;
	let need_dst_kb = (src == 'runetfreedom') ? 102400 : 12288;
	if (dst_kb >= 0 && (dst_kb + cur_kb) < need_dst_kb)
		return fail(`insufficient free storage at ${dst_check} (${int(dst_kb / 1024)} MB available)`);

	let staged_gs = `${work}/geosite.dat`;
	let staged_gi = `${work}/geoip.dat`;

	// Step 1: Acquire into RAM staging dir under /tmp
	if (opts.file_geosite || opts.file_geoip) {
		if (opts.file_geosite) {
			let r = run_sh(`cp ${st_mod.shell_quote(opts.file_geosite)} ${st_mod.shell_quote(staged_gs)}`);
			if (r.code != 0) return fail(`cannot stage geosite.dat: ${trim(r.out)}`);
		}
		if (opts.file_geoip) {
			let r = run_sh(`cp ${st_mod.shell_quote(opts.file_geoip)} ${st_mod.shell_quote(staged_gi)}`);
			if (r.code != 0) return fail(`cannot stage geoip.dat: ${trim(r.out)}`);
		}
	}
	else {
		if (run_sh('command -v curl').code != 0)
			return fail('curl is not installed');
		if (!gs_url || !gi_url)
			return fail('geosite.dat and geoip.dat URLs are required');
		if (!match(gs_url, /^https?:\/\/[^ \t\r\n]+$/i) || !match(gi_url, /^https?:\/\/[^ \t\r\n]+$/i))
			return fail('geodata URLs must start with http:// or https://');

		let r1 = run_sh(`curl -fsSL --max-time 60 -o ${st_mod.shell_quote(staged_gs)} -- ${st_mod.shell_quote(gs_url)}`);
		if (r1.code != 0)
			return fail(`failed to download geosite.dat: ${substr(trim(r1.out), 0, 180)}`);

		let r2 = run_sh(`curl -fsSL --max-time 60 -o ${st_mod.shell_quote(staged_gi)} -- ${st_mod.shell_quote(gi_url)}`);
		if (r2.code != 0)
			return fail(`failed to download geoip.dat: ${substr(trim(r2.out), 0, 180)}`);
	}

	// Step 2: Binary & size sanity checks
	if (fs.stat(staged_gs)) {
		let err = sanity_check_dat(staged_gs, 'geosite.dat');
		if (err) return fail(err);
	}
	if (fs.stat(staged_gi)) {
		let err = sanity_check_dat(staged_gi, 'geoip.dat');
		if (err) return fail(err);
	}

	// Step 3: Validate staged geosite.dat against configured tags that exist in the current file
	// (so a single mistyped/unknown tag never permanently blocks all future geodata updates)
	if (fs.stat(staged_gs)) {
		let tags = configured_geosite_tags(cfg);
		if (length(tags)) {
			let check_tags = [];
			let live_gs = `${dir}/geosite.dat`;
			if (fs.stat(live_gs)) {
				let cur_nat = extract_geosite_domains(live_gs, tags);
				for (let tag in tags) {
					if (cur_nat?.tags?.[lc(tag)]?.found)
						push(check_tags, tag);
				}
			}
			if (!length(check_tags))
				check_tags = [ 'google' ];
			let nat = extract_geosite_domains(staged_gs, check_tags);
			for (let tag in check_tags) {
				let ent = nat?.tags?.[lc(tag)];
				if (!ent || !ent.found)
					return fail(`staged geosite.dat failed validation for list "geosite:${tag}"`);
			}
		}
	}

	// Step 4: Validate against active Xray config (if xray is active) BEFORE touching live assets
	let caps = st_mod.core.detect_cores();
	let active_core = trim(fs.readfile(`${RUN}/core.name`) || '');
	if (active_core == 'xray' && caps.xray.installed && fs.stat(`${RUN}/core.json`)) {
		// Copy existing sibling .dat into staging dir if only one file was staged
		if (!fs.stat(staged_gs) && fs.stat(`${dir}/geosite.dat`))
			run_sh(`cp ${st_mod.shell_quote(`${dir}/geosite.dat`)} ${st_mod.shell_quote(staged_gs)}`);
		if (!fs.stat(staged_gi) && fs.stat(`${dir}/geoip.dat`))
			run_sh(`cp ${st_mod.shell_quote(`${dir}/geoip.dat`)} ${st_mod.shell_quote(staged_gi)}`);

		let xr = run_sh(`XRAY_LOCATION_ASSET=${qwork} ${st_mod.shell_quote(caps.xray.bin)} run -test -config ${st_mod.shell_quote(`${RUN}/core.json`)}`);
		if (xr.code != 0)
			return fail(`staged geodata failed xray config check: ${substr(trim(xr.out), 0, 220)}`);
	}

	// Step 5: Atomic replace into v2ray_asset_dir with backup/rollback on partial failure
	fs.mkdir(dir, 0o755);
	let orig_dir = `${work}/orig`;
	fs.mkdir(orig_dir, 0o700);
	let replaced = [];
	let rollback_assets = () => {
		for (let fn in replaced) {
			if (fs.stat(`${orig_dir}/${fn}`))
				run_sh(`cp ${st_mod.shell_quote(`${orig_dir}/${fn}`)} ${st_mod.shell_quote(`${dir}/${fn}`)}`);
			else
				fs.unlink(`${dir}/${fn}`);
		}
	};

	for (let fname in [ 'geosite.dat', 'geoip.dat' ]) {
		let src_f = `${work}/${fname}`;
		if (!fs.stat(src_f)) continue;
		if (fs.stat(`${dir}/${fname}`))
			run_sh(`cp ${st_mod.shell_quote(`${dir}/${fname}`)} ${st_mod.shell_quote(`${orig_dir}/${fname}`)}`);
		let dst_tmp = `${dir}/.${fname}.${PID}.tmp`;
		let cr = run_sh(`cp ${st_mod.shell_quote(src_f)} ${st_mod.shell_quote(dst_tmp)}`);
		if (cr.code != 0) {
			fs.unlink(dst_tmp);
			rollback_assets();
			return fail(`cannot write ${dir}/${fname}: ${trim(cr.out)}`);
		}
		fs.chmod(dst_tmp, 0o644);
		if (!fs.rename(dst_tmp, `${dir}/${fname}`)) {
			fs.unlink(dst_tmp);
			rollback_assets();
			return fail(`atomic rename failed for ${dir}/${fname}`);
		}
		push(replaced, fname);
	}

	// Step 6: Trigger guard-first zero-leak reload (forcing Xray restart so new .dat loads into RAM)
	let reloaded = false;
	if (opts.apply) {
		let rl_cmd = (active_core == 'xray') ? '/etc/init.d/breakfree reload --force-core' : '/etc/init.d/breakfree reload';
		let rl = run_sh(rl_cmd);
		if (rl.code != 0) {
			rollback_assets();
			return fail(`geodata updated, but reload failed (rolled back previous files): ${substr(trim(rl.out), 0, 180)}`);
		}
		reloaded = true;
	}

	cleanup();

	let now = time();
	save_meta({ last_update: now, last_error: null });
	return { ok: true, reloaded, time: now, status: get_status() };
}

function parse_ip_bytes(raw) {
	let s = trim(raw || '');
	let slash = index(s, '/');
	if (slash >= 0) s = substr(s, 0, slash);
	let m4 = match(s, /^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$/);
	if (m4) {
		let a = +m4[1], b = +m4[2], c = +m4[3], d = +m4[4];
		if (a <= 255 && b <= 255 && c <= 255 && d <= 255)
			return [ a, b, c, d ];
		return null;
	}
	if (index(s, ':') < 0)
		return null;
	let halves = split(lc(s), '::');
	if (length(halves) > 2)
		return null;
	let parse_groups = (part) => {
		if (part == '') return [];
		let gs = split(part, ':');
		let out = [];
		for (let g in gs) {
			if (!match(g, /^[0-9a-f]{1,4}$/)) return null;
			let v = hex(g);
			push(out, (v >> 8) & 0xff, v & 0xff);
		}
		return out;
	};
	let left = parse_groups(halves[0]);
	if (left == null) return null;
	if (length(halves) == 1)
		return (length(left) == 16) ? left : null;
	let right = parse_groups(halves[1]);
	if (right == null) return null;
	let missing = 16 - length(left) - length(right);
	if (missing < 2) return null;
	let bytes = [ ...left ];
	for (let i = 0; i < missing; i++) push(bytes, 0);
	for (let b in right) push(bytes, b);
	return (length(bytes) == 16) ? bytes : null;
}

function ip_matches_pb_cidr(target_bytes, ip_bytes, prefix) {
	let tlen = length(target_bytes);
	if (!ip_bytes || length(ip_bytes) != tlen)
		return false;
	let max_bits = tlen * 8;
	if (prefix < 0) prefix = 0;
	if (prefix > max_bits) prefix = max_bits;
	let full = prefix >> 3;
	for (let i = 0; i < full; i++) {
		if (target_bytes[i] != ord(ip_bytes, i))
			return false;
	}
	let rem = prefix & 7;
	if (rem > 0) {
		let mask = (0xff << (8 - rem)) & 0xff;
		if ((target_bytes[full] & mask) != (ord(ip_bytes, full) & mask))
			return false;
	}
	return true;
}

function lookup_geoip_ip(dat_path, ip_str) {
	let target = parse_ip_bytes(ip_str);
	if (!target)
		return { ok: false, error: 'invalid IP address', matches: [] };
	let dst = fs.stat(dat_path);
	if (!dst || dst.type != 'file')
		return { ok: false, error: `${dat_path} not found`, matches: [] };
	let fsize = dst.size || 0;
	if (fsize == 0)
		return { ok: false, error: 'corrupt or empty geoip.dat', matches: [] };
	let tlen = length(target);
	let t4 = (tlen == 4) ? ((target[0] << 24) | (target[1] << 16) | (target[2] << 8) | target[3]) : 0;
	let f = fs.open(dat_path, 'r');
	if (!f)
		return { ok: false, error: `cannot open ${dat_path}`, matches: [] };
	let matches = [];
	let offset = 0;
	let corrupt = false;
	while (true) {
		let eh = pb_read_entry_header(f, offset, fsize);
		if (!eh || eh.eof) break;
		if (eh.corrupt) {
			corrupt = true;
			break;
		}
		if (eh.code) {
			f.seek(eh.start, 0);
			let body = f.read(eh.elen);
			let blen = body ? length(body) : 0;
			if (blen != eh.elen) {
				corrupt = true;
				break;
			}
			let pos = 0;
			let hit = false;
			while (pos < blen) {
				let b0 = ord(body, pos);
				if (b0 == 0x12) {
					// Fast path for GeoIP.cidr (field 2, wire type 2)
					pos++;
					if (pos >= blen) { corrupt = true; break; }
					let slen = ord(body, pos);
					if (slen < 128) {
						pos++;
					}
					else {
						let lv = pb_read_varint_buf(body, pos, blen);
						if (!lv) { corrupt = true; break; }
						slen = lv[0];
						pos = lv[1];
					}
					let sub_end = pos + slen;
					if (slen < 0 || sub_end > blen) { corrupt = true; break; }
					let sp = pos;
					pos = sub_end;
					let ip_off = -1;
					let ip_len = 0;
					let prefix = 0;
					let has_prefix = false;
					while (sp < sub_end) {
						let sb = ord(body, sp);
						sp++;
						if (sb == 0x0a) {
							if (sp >= sub_end) { corrupt = true; break; }
							let il = ord(body, sp);
							if (il < 128) {
								sp++;
							}
							else {
								let ilv = pb_read_varint_buf(body, sp, sub_end);
								if (!ilv) { corrupt = true; break; }
								il = ilv[0];
								sp = ilv[1];
							}
							if (il < 0 || sp + il > sub_end) { corrupt = true; break; }
							ip_off = sp;
							ip_len = il;
							sp += il;
						}
						else if (sb == 0x10) {
							if (sp >= sub_end) { corrupt = true; break; }
							let pv = ord(body, sp);
							if (pv < 128) {
								prefix = pv;
								sp++;
							}
							else {
								let rv = pb_read_varint_buf(body, sp, sub_end);
								if (!rv) { corrupt = true; break; }
								prefix = rv[0];
								sp = rv[1];
							}
							has_prefix = true;
						}
						else {
							sp = pb_skip_field_buf(body, sp, sub_end, sb & 7);
							if (sp == null) { corrupt = true; break; }
						}
					}
					if (corrupt) break;
					if (ip_off < 0 || ip_off + ip_len > sub_end) {
						corrupt = true;
						break;
					}
					if (ip_len != 4 && ip_len != 16) {
						corrupt = true;
						break;
					}
					let max_bits = ip_len * 8;
					if (prefix < 0 || prefix > max_bits) {
						corrupt = true;
						break;
					}
					// Reject truncated CIDR entries lacking a prefix field unless IP is genuinely all-zero /0
					if (!has_prefix) {
						let all_zero = true;
						for (let zi = 0; zi < ip_len; zi++)
							if (ord(body, ip_off + zi) != 0) { all_zero = false; break; }
						if (!all_zero) {
							corrupt = true;
							break;
						}
					}
					if (!hit && ip_len == tlen) {
						if (tlen == 4) {
							let c4 = (ord(body, ip_off) << 24) | (ord(body, ip_off + 1) << 16) | (ord(body, ip_off + 2) << 8) | ord(body, ip_off + 3);
							if (prefix == 0) {
								hit = true;
							}
							else if (prefix == 32) {
								if (c4 == t4) hit = true;
							}
							else {
								let shift = 32 - prefix;
								if (((c4 >> shift) ^ (t4 >> shift)) == 0) hit = true;
							}
						}
						else if (ip_matches_pb_cidr(target, substr(body, ip_off, ip_len), prefix)) {
							hit = true;
						}
					}
				}
				else {
					let rv = pb_read_varint_buf(body, pos, blen);
					if (!rv) { corrupt = true; break; }
					pos = pb_skip_field_buf(body, rv[1], blen, rv[0] & 7);
					if (pos == null) { corrupt = true; break; }
				}
			}
			if (corrupt) break;
			if (hit)
				push(matches, `geoip:${eh.code}`);
		}
		f.seek(eh.end, 0);
		offset = eh.end;
	}
	f.close();
	if (corrupt)
		return { ok: false, error: 'corrupt or truncated geoip.dat', matches: [] };
	return { ok: true, matches };
}

function lookup_geosite_domain(dat_path, domain) {
	let q = replace(lc(trim(domain || '')), /^\.+|\.+$/g, '');
	if (q == '' || length(q) > 255)
		return { ok: false, error: q == '' ? 'invalid domain' : 'query too long (max 255 characters)', matches: [] };
	let dst = fs.stat(dat_path);
	if (!dst || dst.type != 'file')
		return { ok: false, error: `${dat_path} not found`, matches: [] };
	let fsize = dst.size || 0;
	if (fsize == 0)
		return { ok: false, error: 'corrupt or empty geosite.dat', matches: [] };
	let qlen = length(q);
	let suffixes = {};
	let cur = q;
	while (cur != '') {
		suffixes[cur] = true;
		let dot = index(cur, '.');
		if (dot < 0) break;
		cur = substr(cur, dot + 1);
	}
	let f = fs.open(dat_path, 'r');
	if (!f)
		return { ok: false, error: `cannot open ${dat_path}`, matches: [] };
	let matches = [];
	let offset = 0;
	let corrupt = false;
	while (true) {
		let eh = pb_read_entry_header(f, offset, fsize);
		if (!eh || eh.eof) break;
		if (eh.corrupt) {
			corrupt = true;
			break;
		}
		if (eh.code) {
			f.seek(eh.start, 0);
			let body = f.read(eh.elen);
			let blen = body ? length(body) : 0;
			if (blen != eh.elen) {
				corrupt = true;
				break;
			}
			let pos = 0;
			let hit = false;
			while (pos < blen) {
				let b0 = ord(body, pos);
				if (b0 == 0x12) {
					pos++;
					if (pos >= blen) { corrupt = true; break; }
					let slen = ord(body, pos);
					if (slen < 128) {
						pos++;
					}
					else {
						let lv = pb_read_varint_buf(body, pos, blen);
						if (!lv) { corrupt = true; break; }
						slen = lv[0];
						pos = lv[1];
					}
					let sub_end = pos + slen;
					if (slen < 0 || sub_end > blen) { corrupt = true; break; }
					let sp = pos;
					pos = sub_end;
					let dtype = 0;
					let val_off = -1;
					let val_len = 0;
					while (sp < sub_end) {
						let sb = ord(body, sp);
						sp++;
						if (sb == 0x08) {
							if (sp >= sub_end) { corrupt = true; break; }
							let dv = ord(body, sp);
							if (dv < 128) {
								dtype = dv;
								sp++;
							}
							else {
								let dv2 = pb_read_varint_buf(body, sp, sub_end);
								if (!dv2) { corrupt = true; break; }
								dtype = dv2[0];
								sp = dv2[1];
							}
						}
						else if (sb == 0x12) {
							if (sp >= sub_end) { corrupt = true; break; }
							let vl = ord(body, sp);
							if (vl < 128) {
								sp++;
							}
							else {
								let slv = pb_read_varint_buf(body, sp, sub_end);
								if (!slv) { corrupt = true; break; }
								vl = slv[0];
								sp = slv[1];
							}
							if (vl < 0 || sp + vl > sub_end) { corrupt = true; break; }
							val_off = sp;
							val_len = vl;
							sp += vl;
						}
						else {
							sp = pb_skip_field_buf(body, sp, sub_end, sb & 7);
							if (sp == null) { corrupt = true; break; }
						}
					}
					if (corrupt) break;
					if (!hit && val_off >= 0 && val_len > 0 && val_off + val_len <= sub_end) {
						if (dtype == 2) {
							if (val_len <= qlen && suffixes[lc(substr(body, val_off, val_len))]) hit = true;
						}
						else if (dtype == 3) {
							if (val_len == qlen && lc(substr(body, val_off, val_len)) == q) hit = true;
						}
						else if (dtype == 0) {
							if (val_len <= qlen && index(q, lc(substr(body, val_off, val_len))) >= 0) hit = true;
						}
						else if (dtype == 1) {
							try {
								if (match(q, regexp(substr(body, val_off, val_len), 'i'))) hit = true;
							}
							catch (e) {}
						}
					}
				}
				else {
					let rv = pb_read_varint_buf(body, pos, blen);
					if (!rv) { corrupt = true; break; }
					pos = pb_skip_field_buf(body, rv[1], blen, rv[0] & 7);
					if (pos == null) { corrupt = true; break; }
				}
			}
			if (corrupt) break;
			if (hit)
				push(matches, `geosite:${eh.code}`);
		}
		f.seek(eh.end, 0);
		offset = eh.end;
	}
	f.close();
	if (corrupt)
		return { ok: false, error: 'corrupt or truncated geosite.dat', matches: [] };
	return { ok: true, matches };
}

function geoview_lookup(raw_query) {
	let q = trim(raw_query || '');
	if (q == '')
		return { ok: false, error: 'enter a domain, IP address, or geosite:/geoip: list name' };
	if (length(q) > 255)
		return { ok: false, error: 'query too long (max 255 characters)' };

	let cfg = st_mod.load_config();
	let dir = cfg.globals.v2ray_asset_dir || '/usr/share/v2ray';

	// Mode 1: Preview a geosite:<tag> or geoip:<tag> list (uses native ucode protobuf extractor, zero geoview dependency)
	let mlist = match(lc(q), /^(geosite|geoip):([a-z0-9._!@-]+)$/);
	if (mlist) {
		let kind = mlist[1];
		let tag = mlist[2];
		let dat = `${dir}/${kind}.dat`;
		if (!fs.stat(dat))
			return { ok: false, error: `${dat} not found` };
		let lines = [];
		if (kind == 'geoip') {
			let res = extract_geoip_cidrs(dat, [ tag ], 0);
			let t = res.ok ? res.tags[tag] : null;
			if (!t || !t.found)
				return { ok: false, error: `list geoip:${tag} not found` };
			lines = [ ...(t.v4 || []), ...(t.v6 || []) ];
		}
		else {
			let res = extract_geosite_domains(dat, [ tag ]);
			let t = res.ok ? res.tags[tag] : null;
			if (!t || !t.found)
				return { ok: false, error: `list geosite:${tag} not found` };
			for (let d in (t.domain || [])) push(lines, `full:${d}`);
			for (let ds in (t.domain_suffix || [])) push(lines, `domain:${ds}`);
			for (let kw in (t.domain_keyword || [])) push(lines, `keyword:${kw}`);
		}
		let max = 200;
		return {
			ok: true,
			mode: 'list',
			kind,
			tag,
			total: length(lines),
			truncated: length(lines) > max,
			entries: slice(lines, 0, max)
		};
	}

	// Mode 2: Native zero-dependency domain or IP reverse lookup across geosite.dat / geoip.dat
	let is_ip = st_mod.match.is_ip_or_cidr(q);
	let kind = is_ip ? 'geoip' : 'geosite';
	let dat = `${dir}/${kind}.dat`;
	if (!fs.stat(dat))
		return { ok: false, error: `${dat} not found` };

	let clean_q = is_ip ? q : replace(replace(replace(lc(q), /^[a-z][a-z0-9+.-]*:\/\//, ''), /[\/?#].*$/, ''), /:[0-9]+$/, '');
	let res = is_ip ? lookup_geoip_ip(dat, clean_q) : lookup_geosite_domain(dat, clean_q);
	if (!res.ok)
		return { ok: false, mode: 'lookup', kind, query: clean_q, error: res.error || 'lookup failed' };
	return {
		ok: true,
		mode: 'lookup',
		kind,
		query: clean_q,
		matches: res.matches || []
	};
}

if (global.BREAKFREE_GEO_LIB)
	return { get_status, update_geodata, geoview_lookup, extract_geoip_cidrs, extract_geosite_domains, MAX_GEOIP_CAPTURE };

let cmd = ARGV[0];
if (cmd == 'status')
	printf('%.J\n', get_status());
else if (cmd == 'update') {
	let opts = { apply: false, file_geosite: null, file_geoip: null };
	for (let i = 1; i < length(ARGV); i++) {
		if (ARGV[i] == '--apply') opts.apply = true;
		else if (ARGV[i] == '--file-geosite' && ARGV[i + 1]) { opts.file_geosite = ARGV[++i]; }
		else if (ARGV[i] == '--file-geoip' && ARGV[i + 1]) { opts.file_geoip = ARGV[++i]; }
	}
	printf('%.J\n', update_geodata(opts));
}
else if (cmd == 'update-due') {
	let apply = ('--apply' in ARGV);
	let cfg = st_mod.load_config();
	if (cfg.globals?.geodata_auto_update == '0') {
		printf('%.J\n', { ok: true, skipped: 'disabled' });
		exit(0);
	}
	let days = +(cfg.globals?.geodata_update_interval_days || 3);
	if (days < 1) days = 1;
	if (days > 30) days = 30;
	let meta = st_mod.read_json(`${RUN}/geodata.json`) || {};
	let last = +(meta.last_update || 0);
	if (last > 0 && (time() - last) < (days * 86400)) {
		printf('%.J\n', { ok: true, skipped: 'not_due', next_due: last + days * 86400 });
		exit(0);
	}
	printf('%.J\n', update_geodata({ apply }));
}
else if (cmd == 'lookup' && ARGV[1])
	printf('%.J\n', geoview_lookup(ARGV[1]));
else {
	fs.stderr.write('usage: geodata.uc status | update [--apply] [--file-geosite <p>] [--file-geoip <p>] | lookup <query>\n');
	exit(2);
}

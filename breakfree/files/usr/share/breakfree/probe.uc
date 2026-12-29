// On-demand single-node tunnel & multi-source egress region prober for breakfree.
// Queries Cloudflare, MaxMind/IP-Geo, and Google/YouTube in parallel over an
// ephemeral local SOCKS5 instance (or direct WAN) without touching live traffic.

'use strict';

import * as fs from 'fs';

const LIB = getenv('BREAKFREE_LIB') || '/usr/share/breakfree';
const RUN = getenv('BREAKFREE_RUN') || '/var/run/breakfree';
const PID = fs.readlink('/proc/self') || `${time()}`;
const load = loadfile(`${LIB}/load.uc`)();
const DEFAULT_TEST_URL = 'https://www.gstatic.com/generate_204';

function run_sh(cmd) {
	let p = fs.popen(`${cmd} 2>&1`, 'r');
	if (!p)
		return { code: -1, out: '' };
	let out = p.read('all') ?? '';
	let code = p.close();
	return { code, out };
}

function write_secret_file(path, content) {
	let fd = fs.open(path, 'w', 0o600);
	if (!fd) return false;
	let ok = (fd.write(content) == length(content));
	ok = fd.close() && ok;
	if (ok) fs.chmod(path, 0o600);
	return ok;
}

// What cancel_bg_job() stops and removes if the worker does not get to it: { pid_path, cfg_path, err_path, work_dir, awg }.
// Called before the first of these files is written, because the worker can be killed at any moment.
function track_child(child_path, info) {
	if (!child_path) return;
	if (!info) {
		fs.unlink(child_path);
		return;
	}
	let tmp = `${child_path}.tmp`;
	if (write_secret_file(tmp, sprintf('%.J\n', info))) fs.rename(tmp, child_path);
	else fs.unlink(tmp);
}

// TCP connect timing without ucode-mod-socket. Prints "OK <ms>" or "ERR <reason>".
// Plain http:// on purpose: with https:// curl can report time_connect=0 when the TLS handshake stalls.
function curl_tcp_cmd(ip, port, st_mod) {
	let ip_fmt = (index(ip, ':') >= 0) ? `[${ip}]` : ip;
	let url = st_mod.shell_quote(`http://${ip_fmt}:${+port}/`);
	return `curl -q -gs --globoff --noproxy '' --http0.9 --connect-timeout 3 --max-time 3 -o /dev/null -w '%{time_connect} %{exitcode}' -- ${url} 2>/dev/null | ` +
		`awk '{ if ($1 > 0) { ms = int($1 * 1000 + 0.5); print "OK " (ms < 1 ? 1 : ms) } else print "ERR " ($2 == 28 ? "Timeout" : "Connection refused") }'`;
}

// Native timed TCP 3-way handshake using ucode-mod-socket (works on TLS/443 without sending HTTP).
function tcp_connect_probe(ip, port, st_mod) {
	let t0 = clock(true);
	try {
		let sock_mod = require('socket');
		let s = sock_mod.connect(ip, +port, { socktype: sock_mod.SOCK_STREAM }, 3000);
		let t1 = clock(true);
		let rtt = ((t1[0] - t0[0]) * 1000) + int((t1[1] - t0[1]) / 1000000);
		if (rtt < 1) rtt = 1;
		if (s) {
			s.close();
			return { ok: true, rtt_ms: rtt, err: null };
		}
		let serr = `${sock_mod.error() || ''}`;
		let is_to = match(lc(serr), /timed? ?out|again|in progress/) != null;
		return { ok: false, rtt_ms: null, err: is_to ? 'Timeout' : (serr || 'Connection refused') };
	}
	catch (e) {
		// OpenWrt 23.05 has no ucode-mod-socket
		let out = trim(run_sh(curl_tcp_cmd(ip, port, st_mod)).out);
		let om = match(out, /^OK[ \t]+([0-9]+)/);
		if (om) return { ok: true, rtt_ms: +om[1], err: null };
		return { ok: false, rtt_ms: null, err: trim(replace(out, /^ERR[ \t]*/, '')) || 'Timeout' };
	}
}

function norm_cc(v) {
	if (type(v) != 'string')
		return null;
	let s = uc(trim(v));
	return match(s, /^[A-Z]{2}$/) ? s : null;
}

function parse_cloudflare(txt) {
	let res = { ok: false, ip: null, country_code: null, colo: null, http_rtt_ms: null, source: 'cloudflare' };
	if (!txt || txt == '')
		return res;
	for (let line in split(txt, '\n')) {
		let l = trim(line);
		let eq = index(l, '=');
		if (eq <= 0) continue;
		let k = substr(l, 0, eq);
		let v = substr(l, eq + 1);
		if (k == 'ip' && v != '')
			res.ip = v;
		else if (k == 'loc')
			res.country_code = norm_cc(v);
		else if (k == 'colo' && v != '')
			res.colo = uc(v);
		else if (k == '__TIME__' && match(v, /^[0-9]+(\.[0-9]+)?$/))
			res.http_rtt_ms = int((+v) * 1000);
	}
	res.ok = (res.country_code != null || res.ip != null);
	return res;
}

function parse_maxmind(txt, source) {
	let res = { ok: false, ip: null, country_code: null, country: null, city: null, asn: null, org: null, source: source || 'ip.sb' };
	if (!txt || trim(txt) == '')
		return res;
	let j = null;
	try { j = json(txt); } catch (e) { j = null; }
	if (type(j) != 'object')
		return res;
	if (j.success === false)
		return res;

	res.ip = j.ip || null;
	res.country_code = norm_cc(j.country_code);
	res.country = j.country || null;
	res.city = j.city || null;
	if (type(j.connection) == 'object') {
		res.asn = j.connection.asn ? `AS${j.connection.asn}` : null;
		res.org = j.connection.org || j.connection.isp || null;
	}
	else {
		res.asn = j.asn ? `AS${j.asn}` : null;
		res.org = j.asn_organization || j.organization || j.isp || j.org || null;
	}
	res.ok = (res.country_code != null);
	return res;
}

function parse_google_yt(txt) {
	let res = { ok: false, country_code: null, source: 'youtube_gl' };
	if (!txt || txt == '')
		return res;
	let m = match(txt, /"GL"[ \t]*:[ \t]*"([A-Za-z]{2})"/);
	if (!m)
		m = match(txt, /"countryCode"[ \t]*:[ \t]*"([A-Za-z]{2})"/);
	if (m) {
		res.country_code = norm_cc(m[1]);
		res.ok = (res.country_code != null);
	}
	return res;
}

function parse_ipinfo(txt, source) {
	let res = { ok: false, ip: null, country_code: null, city: null, org: null, source: source || 'ipinfo.io' };
	if (!txt || trim(txt) == '')
		return res;
	let j = null;
	try { j = json(txt); } catch (e) { j = null; }
	if (type(j) != 'object' || j.bogon === true || j.error)
		return res;
	res.ip = j.ip || null;
	res.country_code = norm_cc(j.country || j.country_code);
	res.city = j.city || null;
	res.org = j.org || null;
	res.ok = (res.country_code != null);
	return res;
}

function summarize_regions(cf, mm, gg, ipi) {
	let distinct = {};
	let codes = [];
	for (let cc in [ mm?.country_code, ipi?.country_code, cf?.country_code, gg?.country_code ]) {
		if (cc && !distinct[cc]) {
			distinct[cc] = true;
			push(codes, cc);
		}
	}
	return {
		ip: mm?.ip || ipi?.ip || cf?.ip || null,
		asn: mm?.asn || null,
		org: mm?.org || ipi?.org || null,
		city: mm?.city || ipi?.city || null,
		http_rtt_ms: cf?.http_rtt_ms ?? null,
		regions: {
			maxmind: mm,
			ipinfo: ipi || null,
			cloudflare: cf,
			google: gg
		},
		region_mismatch: length(codes) > 1
	};
}

function tcp_port_in_use(pnum) {
	let hex_p = sprintf('%04X', pnum);
	for (let f in [ '/proc/net/tcp', '/proc/net/tcp6' ]) {
		let txt = fs.readfile(f) || '';
		for (let line in split(txt, '\n')) {
			let parts = split(trim(line), /[ \t]+/);
			if (length(parts) >= 4 && parts[3] == '0A' && index(parts[1], `:${hex_p}`) >= 0)
				return true;
		}
	}
	return false;
}

function pick_free_port() {
	let seed = (+PID + time()) % 700;
	for (let i = 0; i < 40; i++) {
		let p = 18200 + ((seed + i) % 700);
		if (!tcp_port_in_use(p))
			return p;
	}
	return 18299;
}

function filter_ip_family(res, expect_v6) {
	if (!res || !res.ok || !res.ip)
		return res;
	let is_v6 = (index(`${res.ip}`, ':') >= 0);
	if (expect_v6 ? !is_v6 : is_v6)
		return { ok: false, ip: null, country_code: null, source: res.source };
	return res;
}

function build_geo_curl_script(socks_port, qdir, want_v6) {
	let proxy_flag = socks_port ? `--socks5-hostname 127.0.0.1:${socks_port}` : '';
	let proxy_ip_flag = socks_port ? `--socks5 127.0.0.1:${socks_port}` : '';
	let f4 = socks_port ? '' : '-4';
	let f6 = socks_port ? '' : '-6';
	let cf4_url = socks_port ? 'https://1.1.1.1/cdn-cgi/trace' : 'https://www.cloudflare.com/cdn-cgi/trace';
	let cf6_url = socks_port ? 'https://[2606:4700:4700::1111]/cdn-cgi/trace' : 'https://www.cloudflare.com/cdn-cgi/trace';

	let yt4_cmd = (socks_port && want_v6)
		? `yt4=$(curl -sS --max-time 3 ${proxy_flag} -H 'Accept: application/dns-json' 'https://1.1.1.1/dns-query?name=www.youtube.com&type=A' 2>/dev/null | sed -n 's/.*"data":"\\([0-9][0-9]*\\.[0-9][0-9]*\\.[0-9][0-9]*\\.[0-9][0-9]*\\)".*/\\1/p' | head -n 1)
			if [ -n "$yt4" ]; then
				curl -sS --max-time 5 ${proxy_ip_flag} --resolve "www.youtube.com:443:$yt4" -H 'Accept-Language: en-US,en;q=0.9' https://www.youtube.com/premium 2>/dev/null | head -c 184320 > ${qdir}/yt.html
				if ! grep -qE '"(GL|countryCode)":"[A-Za-z]{2}"' ${qdir}/yt.html 2>/dev/null; then
					curl -sS --max-time 4 ${proxy_ip_flag} --resolve "www.youtube.com:443:$yt4" -H 'Accept-Language: en-US,en;q=0.9' https://www.youtube.com/ 2>/dev/null | head -c 184320 > ${qdir}/yt.html
				fi
			else
				curl -sS --max-time 5 ${proxy_flag} -H 'Accept-Language: en-US,en;q=0.9' https://www.youtube.com/premium 2>/dev/null | head -c 184320 > ${qdir}/yt.html
			fi`
		: `curl -sS --max-time 5 ${f4} ${proxy_flag} -H 'Accept-Language: en-US,en;q=0.9' https://www.youtube.com/premium 2>/dev/null | head -c 184320 > ${qdir}/yt.html
			if ! grep -qE '"(GL|countryCode)":"[A-Za-z]{2}"' ${qdir}/yt.html 2>/dev/null; then
				curl -sS --max-time 4 ${f4} ${proxy_flag} -H 'Accept-Language: en-US,en;q=0.9' https://www.youtube.com/ 2>/dev/null | head -c 184320 > ${qdir}/yt.html
			fi`;

	let v6_jobs = '';
	let v6_wait = '';
	let v6_rtt_block = '';
	let rtt_wait = '$pr4';
	if (want_v6) {
		let yt6_cmd = socks_port
			? `yt6=$(curl -sS --max-time 3 ${proxy_flag} -H 'Accept: application/dns-json' 'https://1.1.1.1/dns-query?name=www.youtube.com&type=AAAA' 2>/dev/null | sed -n 's/.*"data":"\\([0-9a-fA-F:]*:[0-9a-fA-F:]*\\)".*/\\1/p' | head -n 1)
				if [ -n "$yt6" ]; then
					curl -sS --max-time 5 ${proxy_ip_flag} --resolve "www.youtube.com:443:[$yt6]" -H 'Accept-Language: en-US,en;q=0.9' https://www.youtube.com/premium 2>/dev/null | head -c 184320 > ${qdir}/yt6.html
					if ! grep -qE '"(GL|countryCode)":"[A-Za-z]{2}"' ${qdir}/yt6.html 2>/dev/null; then
						curl -sS --max-time 4 ${proxy_ip_flag} --resolve "www.youtube.com:443:[$yt6]" -H 'Accept-Language: en-US,en;q=0.9' https://www.youtube.com/ 2>/dev/null | head -c 184320 > ${qdir}/yt6.html
					fi
				fi`
			: `curl -sS --max-time 5 -6 -H 'Accept-Language: en-US,en;q=0.9' https://www.youtube.com/premium 2>/dev/null | head -c 184320 > ${qdir}/yt6.html
				if ! grep -qE '"(GL|countryCode)":"[A-Za-z]{2}"' ${qdir}/yt6.html 2>/dev/null; then
					curl -sS --max-time 4 -6 -H 'Accept-Language: en-US,en;q=0.9' https://www.youtube.com/ 2>/dev/null | head -c 184320 > ${qdir}/yt6.html
				fi`;

		let geo6_fb = socks_port
			? ''
			: `if ! grep -q '"country_code"' ${qdir}/geo6.json 2>/dev/null; then
					curl -sS --max-time 4 -6 https://ipwho.is/ > ${qdir}/geo6.json 2>/dev/null
					echo ipwho.is > ${qdir}/geo6.src
				fi`;

		let ipi6_fb = socks_port
			? ''
			: `if ! grep -q '"country"' ${qdir}/ipinfo6.json 2>/dev/null; then
					curl -sS --max-time 4 -6 -A 'breakfree-probe/1.0' https://ipapi.co/json/ > ${qdir}/ipinfo6.json 2>/dev/null
					echo ipapi.co > ${qdir}/ipinfo6.src
				fi`;

		v6_jobs = `
		(
			curl -sS --max-time 5 ${f6} ${proxy_flag} -w '\\n__TIME__=%{time_total}\\n' '${cf6_url}' > ${qdir}/cf6.txt 2>/dev/null
		) &
		p5=$!
		(
			echo ip.sb > ${qdir}/geo6.src
			curl -sS --max-time 5 ${f6} ${proxy_flag} -A 'breakfree-probe/1.0' https://api-ipv6.ip.sb/geoip > ${qdir}/geo6.json 2>/dev/null
			${geo6_fb}
		) &
		p6=$!
		(
			${yt6_cmd}
		) &
		p7=$!
		(
			echo ipinfo.io > ${qdir}/ipinfo6.src
			curl -sS --max-time 5 ${f6} ${proxy_flag} -A 'breakfree-probe/1.0' https://v6.ipinfo.io/json > ${qdir}/ipinfo6.json 2>/dev/null
			${ipi6_fb}
		) &
		p8=$!`;
		v6_wait = ' $p5 $p6 $p7 $p8';
		let rtt6_url = socks_port ? 'https://[2606:4700:4700::1111]/cdn-cgi/trace' : 'https://www.gstatic.com/generate_204';
		v6_rtt_block = `
		(
			if grep -q 'ip=' ${qdir}/cf6.txt 2>/dev/null || grep -q '"country' ${qdir}/geo6.json ${qdir}/ipinfo6.json 2>/dev/null; then
				curl -sS --max-time 3 ${f6} ${proxy_flag} -o /dev/null -w '%{http_code} %{time_starttransfer}' '${rtt6_url}' > ${qdir}/rtt6.txt 2>/dev/null || true
			fi
		) &
		pr6=$!`;
		rtt_wait = '$pr4 $pr6';
	}

	let rtt4_url = (socks_port && want_v6) ? 'https://1.1.1.1/cdn-cgi/trace' : 'https://www.gstatic.com/generate_204';

	return `{
		(
			curl -sS --max-time 5 ${f4} ${proxy_flag} -w '\\n__TIME__=%{time_total}\\n' '${cf4_url}' > ${qdir}/cf.txt 2>/dev/null
		) &
		p1=$!
		(
			curl -sS --max-time 5 ${f4} ${proxy_flag} -A 'breakfree-probe/1.0' https://api-ipv4.ip.sb/geoip > ${qdir}/geo.json 2>/dev/null
			if ! grep -q '"country_code"' ${qdir}/geo.json 2>/dev/null; then
				curl -sS --max-time 4 ${f4} ${proxy_flag} https://ipwho.is/ > ${qdir}/geo.json 2>/dev/null
				echo ipwho.is > ${qdir}/geo.src
			else
				echo ip.sb > ${qdir}/geo.src
			fi
		) &
		p2=$!
		(
			${yt4_cmd}
		) &
		p3=$!
		(
			curl -sS --max-time 5 ${f4} ${proxy_flag} -A 'breakfree-probe/1.0' https://ipinfo.io/json > ${qdir}/ipinfo.json 2>/dev/null
			if ! grep -q '"country"' ${qdir}/ipinfo.json 2>/dev/null; then
				curl -sS --max-time 4 ${f4} ${proxy_flag} -A 'breakfree-probe/1.0' https://ipapi.co/json/ > ${qdir}/ipinfo.json 2>/dev/null
				echo ipapi.co > ${qdir}/ipinfo.src
			else
				echo ipinfo.io > ${qdir}/ipinfo.src
			fi
		) &
		p4=$!${v6_jobs}
		wait $p1 $p2 $p3 $p4${v6_wait} 2>/dev/null || true
		# Measure warm tunnel latency (after proxy handshake + DNS + QUIC/TLS are established)
		( curl -sS --max-time 3 ${f4} ${proxy_flag} -o /dev/null -w '%{http_code} %{time_starttransfer}' '${rtt4_url}' > ${qdir}/rtt.txt 2>/dev/null || true ) &
		pr4=$!${v6_rtt_block}
		wait ${rtt_wait} 2>/dev/null || true
	}`;
}

function run_parallel_geo_curls(socks_port, st_mod, want_v6, on_dir) {
	let dir = `/tmp/bf-probe-${PID}-${time()}`;
	fs.mkdir(dir, 0o700);
	if (on_dir) on_dir(dir);
	let qdir = st_mod.shell_quote(dir);
	let script = build_geo_curl_script(socks_port, qdir, want_v6);

	run_sh(script);
	let cf_txt = fs.readfile(`${dir}/cf.txt`) || '';
	let geo_txt = fs.readfile(`${dir}/geo.json`) || '';
	let geo_src = trim(fs.readfile(`${dir}/geo.src`) || 'ip.sb');
	let ipinfo_txt = fs.readfile(`${dir}/ipinfo.json`) || '';
	let ipinfo_src = trim(fs.readfile(`${dir}/ipinfo.src`) || 'ipinfo.io');
	let yt_txt = fs.readfile(`${dir}/yt.html`) || '';
	let rtt_txt = trim(fs.readfile(`${dir}/rtt.txt`) || '');

	let cf6_txt = want_v6 ? (fs.readfile(`${dir}/cf6.txt`) || '') : '';
	let geo6_txt = want_v6 ? (fs.readfile(`${dir}/geo6.json`) || '') : '';
	let geo6_src = want_v6 ? trim(fs.readfile(`${dir}/geo6.src`) || 'ip.sb') : 'ip.sb';
	let ipinfo6_txt = want_v6 ? (fs.readfile(`${dir}/ipinfo6.json`) || '') : '';
	let ipinfo6_src = want_v6 ? trim(fs.readfile(`${dir}/ipinfo6.src`) || 'ipinfo.io') : 'ipinfo.io';
	let yt6_txt = want_v6 ? (fs.readfile(`${dir}/yt6.html`) || '') : '';
	let rtt6_txt = want_v6 ? trim(fs.readfile(`${dir}/rtt6.txt`) || '') : '';
	run_sh(`rm -rf ${qdir}`);

	let parse_warm_rtt = (txt) => {
		let rm = match(txt || '', /^([0-9]{3})[ \t]+([0-9.]+)/);
		return (rm && +rm[1] >= 200 && +rm[1] < 400) ? int((+rm[2]) * 1000) : null;
	};

	return {
		cf_txt, geo_txt, geo_src, ipinfo_txt, ipinfo_src, yt_txt,
		warm_rtt_ms: parse_warm_rtt(rtt_txt),
		cf6_txt, geo6_txt, geo6_src, ipinfo6_txt, ipinfo6_src, yt6_txt,
		warm_rtt6_ms: parse_warm_rtt(rtt6_txt)
	};
}

function summarize_v6_from_raw(raw) {
	let cf6 = filter_ip_family(parse_cloudflare(raw.cf6_txt || ''), true);
	let mm6 = filter_ip_family(parse_maxmind(raw.geo6_txt || '', raw.geo6_src || 'ip.sb'), true);
	let ipi6 = filter_ip_family(parse_ipinfo(raw.ipinfo6_txt || '', raw.ipinfo6_src || 'ipinfo.io'), true);
	let gg6 = parse_google_yt(raw.yt6_txt || '');
	let sum6 = summarize_regions(cf6, mm6, gg6, ipi6);
	let ok6 = cf6.ok || mm6.ok || ipi6.ok || gg6.ok;
	return {
		ok: ok6,
		rtt_ms: raw.warm_rtt6_ms ?? sum6.http_rtt_ms,
		...sum6
	};
}

function probe_egress(target, opts, st_mod) {
	opts ??= {};
	let want_region = (opts.region === true);
	let mock_dir = opts.mock_dir || null;
	let cfg = st_mod.load_config();
	let want_v6 = (cfg.globals?.ipv6 == '1');
	let match_mod = st_mod.match;
	let listen = st_mod.dns.detect().direct_dns || { host: '127.0.0.1', port: 53 };

	// Direct WAN baseline mode
	if (target == 'direct') {
		let raw;
		if (mock_dir) {
			raw = {
				cf_txt: fs.readfile(`${mock_dir}/cf.txt`) || '',
				geo_txt: fs.readfile(`${mock_dir}/geo.json`) || '',
				geo_src: trim(fs.readfile(`${mock_dir}/geo.src`) || 'ip.sb'),
				ipinfo_txt: fs.readfile(`${mock_dir}/ipinfo.json`) || '',
				ipinfo_src: trim(fs.readfile(`${mock_dir}/ipinfo.src`) || 'ipinfo.io'),
				yt_txt: fs.readfile(`${mock_dir}/yt.html`) || '',
				cf6_txt: fs.readfile(`${mock_dir}/cf6.txt`) || '',
				geo6_txt: fs.readfile(`${mock_dir}/geo6.json`) || '',
				geo6_src: trim(fs.readfile(`${mock_dir}/geo6.src`) || 'ip.sb'),
				ipinfo6_txt: fs.readfile(`${mock_dir}/ipinfo6.json`) || '',
				ipinfo6_src: trim(fs.readfile(`${mock_dir}/ipinfo6.src`) || 'ipinfo.io'),
				yt6_txt: fs.readfile(`${mock_dir}/yt6.html`) || ''
			};
		}
		else {
			if (run_sh('command -v curl').code != 0)
				return { ok: false, target: 'direct', error: 'curl is not installed' };
			raw = run_parallel_geo_curls(null, st_mod, want_v6, (work_dir) => track_child(opts.child_path, { work_dir }));
			track_child(opts.child_path, null);
		}
		let cf = filter_ip_family(parse_cloudflare(raw.cf_txt), false);
		let mm = filter_ip_family(parse_maxmind(raw.geo_txt, raw.geo_src), false);
		let ipi = filter_ip_family(parse_ipinfo(raw.ipinfo_txt || '', raw.ipinfo_src || 'ipinfo.io'), false);
		let gg = parse_google_yt(raw.yt_txt);
		let sum = summarize_regions(cf, mm, gg, ipi);
		let v6 = want_v6 ? summarize_v6_from_raw(raw) : null;
		let any_ok = cf.ok || mm.ok || ipi.ok || gg.ok || (v6?.ok === true);
		return {
			ok: any_ok,
			target: 'direct',
			node: 'Direct WAN',
			protocol: 'direct',
			rtt_ms: raw.warm_rtt_ms ?? sum.http_rtt_ms,
			...sum,
			ipv6_checked: want_v6,
			ipv6: v6,
			error: any_ok ? null : 'direct egress check failed'
		};
	}

	let node = filter(cfg.nodes, (n) => n.id == target)[0];
	if (!node)
		return { ok: false, error: 'node not found' };

	let host = st_mod.core.effective_node_host(node);
	let port = +node.port;
	if (!host || (!port && node.json_mode != 'custom'))
		return { ok: false, error: 'node missing address or port' };

	// Fast DNS + endpoint check (skipped when mock_dir is used in offline unit/QEMU tests)
	let dns = null;
	let endpoint_ok = false;
	let endpoint_rtt = null;
	if (!mock_dir) {
		dns = match_mod.is_ip_or_cidr(host)
			? { status: 'literal', addresses: [ host ] }
			: st_mod.dnscrypt_query(host, listen.host, listen.port);

		let target_ip = dns.addresses[0] ?? null;
		if (!target_ip || dns.blocked || dns.fake) {
			return {
				ok: false,
				node: node.name || node.id,
				protocol: node.protocol,
				port,
				dns_status: dns.status,
				error: 'endpoint did not resolve to a real IP'
			};
		}

		let t0 = clock(true);
		let is_udp_only = (node.protocol in [ 'hysteria2', 'tuic', 'wireguard', 'amneziawg' ]);
		if (is_udp_only || !port) {
			let r = run_sh(`ping -c 1 -W 2 ${st_mod.shell_quote(target_ip)}`);
			endpoint_ok = (r.code == 0);
			let t1 = clock(true);
			endpoint_rtt = ((t1[0] - t0[0]) * 1000) + int((t1[1] - t0[1]) / 1000000);
		}
		else {
			let tp = tcp_connect_probe(target_ip, port, st_mod);
			endpoint_ok = tp.ok;
			let t1 = clock(true);
			endpoint_rtt = tp.rtt_ms ?? (((t1[0] - t0[0]) * 1000) + int((t1[1] - t0[1]) / 1000000));
		}

		if (!want_region) {
			return {
				ok: endpoint_ok,
				node: node.name || node.id,
				protocol: node.protocol,
				port,
				rtt_ms: endpoint_ok ? endpoint_rtt : null,
				dns_status: dns.status,
				error: endpoint_ok ? null : 'endpoint unreachable'
			};
		}
	}

	// Build ephemeral single-node SOCKS5 config (validated in both live and mock modes)
	let caps = st_mod.core.detect_cores();
	let socks_port = pick_free_port();
	let node_map = {};
	for (let n in (cfg.nodes || []))
		if (n.enabled == '1')
			node_map[n.id] = n;
	let awg = null;
	let cancelled = () => opts.cancel_path != null && fs.stat(opts.cancel_path) != null;
	let tunnels = st_mod.awg.open_for(mock_dir ? [] : [ node ], node_map, listen, st_mod.processes(), {
		auto_wait: opts.auto_wait === true,
		cancelled,
		on_start: (base) => { awg = base; track_child(opts.child_path, { awg }); }
	});
	let tunnel_error = tunnels.error(node);
	if (tunnel_error) {
		tunnels.stop();
		return { ok: false, node: node.name || node.id, protocol: node.protocol, port, dns_status: dns?.status || null, error: tunnel_error };
	}
	let pg = st_mod.core.generate_probe_config(node, socks_port, listen, caps, node_map, cfg.globals.core || 'auto');
	if (pg.error) {
		tunnels.stop();
		return {
			ok: false,
			node: node.name || node.id,
			protocol: node.protocol,
			port,
			rtt_ms: endpoint_ok ? endpoint_rtt : null,
			dns_status: dns?.status || 'mock',
			error: pg.error
		};
	}

	fs.mkdir(RUN, 0o755);
	let cfg_path = `${RUN}/.probe-${PID}-${time()}.json`;
	let err_path = `${RUN}/.probe-${PID}-${time()}.err`;
	let child = { pid_path: replace(cfg_path, /json$/, 'pid'), cfg_path, err_path, awg };
	track_child(opts.child_path, child);
	write_secret_file(cfg_path, sprintf('%.J\n', pg.config));

	// Offline mock mode: validate generated ephemeral config with core check, then parse mock_dir
	if (mock_dir) {
		let chk_cmd = (pg.core == 'xray')
			? `${st_mod.shell_quote(pg.bin)} run -test -config ${st_mod.shell_quote(cfg_path)}`
			: `${st_mod.shell_quote(pg.bin)} check -c ${st_mod.shell_quote(cfg_path)}`;
		let chk = run_sh(chk_cmd);
		fs.unlink(cfg_path);
		if (chk.code != 0)
			return { ok: false, node: node.name || node.id, core: pg.core, error: `probe config check failed: ${trim(chk.out)}` };

		let cf = parse_cloudflare(fs.readfile(`${mock_dir}/cf.txt`) || '');
		let mm = parse_maxmind(fs.readfile(`${mock_dir}/geo.json`) || '', trim(fs.readfile(`${mock_dir}/geo.src`) || 'ip.sb'));
		let ipi = parse_ipinfo(fs.readfile(`${mock_dir}/ipinfo.json`) || '', trim(fs.readfile(`${mock_dir}/ipinfo.src`) || 'ipinfo.io'));
		let gg = parse_google_yt(fs.readfile(`${mock_dir}/yt.html`) || '');
		let sum = summarize_regions(cf, mm, gg, ipi);
		let v6 = want_v6 ? summarize_v6_from_raw({
			cf6_txt: fs.readfile(`${mock_dir}/cf6.txt`) || '',
			geo6_txt: fs.readfile(`${mock_dir}/geo6.json`) || '',
			geo6_src: trim(fs.readfile(`${mock_dir}/geo6.src`) || 'ip.sb'),
			ipinfo6_txt: fs.readfile(`${mock_dir}/ipinfo6.json`) || '',
			ipinfo6_src: trim(fs.readfile(`${mock_dir}/ipinfo6.src`) || 'ipinfo.io'),
			yt6_txt: fs.readfile(`${mock_dir}/yt6.html`) || ''
		}) : null;
		let any_ok = cf.ok || mm.ok || ipi.ok || gg.ok || (v6?.ok === true);
		return {
			ok: any_ok,
			node: node.name || node.id,
			protocol: node.protocol,
			core: pg.core,
			port,
			rtt_ms: sum.http_rtt_ms ?? endpoint_rtt,
			endpoint_rtt_ms: endpoint_rtt,
			...sum,
			ipv6_checked: want_v6,
			ipv6: v6,
			error: any_ok ? null : 'mock egress data empty'
		};
	}

	if (run_sh('command -v curl').code != 0) {
		fs.unlink(cfg_path);
		tunnels.stop();
		return {
			ok: endpoint_ok,
			node: node.name || node.id,
			protocol: node.protocol,
			port,
			rtt_ms: endpoint_ok ? endpoint_rtt : null,
			dns_status: dns?.status || null,
			error: 'curl is not installed; install curl for egress region checks'
		};
	}

	// Launch temporary single-node proxy core with bounded Go memory & Xray asset dir
	let asset_dir = cfg.globals?.v2ray_asset_dir || '/usr/share/v2ray';
	// The engine writes its own PID before it starts, so there is never one that a cancel cannot find
	let launch = `sh -c 'echo $$ > "$1" && shift && exec "$@"' -- ${st_mod.shell_quote(child.pid_path)} ${st_mod.shell_quote(pg.bin)} run`;
	let launch_cmd = (pg.core == 'xray')
		? `XRAY_LOCATION_ASSET=${st_mod.shell_quote(asset_dir)} GOMEMLIMIT=48MiB GOGC=25 ${launch} -config ${st_mod.shell_quote(cfg_path)}`
		: `GOMEMLIMIT=48MiB GOGC=25 ${launch} -c ${st_mod.shell_quote(cfg_path)}`;
	run_sh(`(${launch_cmd} </dev/null >/dev/null 2>${st_mod.shell_quote(err_path)} &)`);

	let cleanup = () => {
		let child_pid = trim(fs.readfile(child.pid_path) || '');
		if (match(child_pid, /^[0-9]+$/)) {
			run_sh(`kill ${child_pid} 2>/dev/null || true`);
			sleep(100);
			run_sh(`kill -9 ${child_pid} 2>/dev/null || true`);
		}
		for (let f in [ cfg_path, err_path, child.pid_path ]) fs.unlink(f);
		track_child(opts.child_path, null);
	};

	// Wait up to 10 s for local SOCKS5 port to open (via /proc/net/tcp, BusyBox nc -z unsafe)
	let ready = false;
	for (let i = 0; i < 100; i++) {
		if (tcp_port_in_use(socks_port)) {
			ready = true;
			break;
		}
		let child_pid = trim(fs.readfile(child.pid_path) || '');
		// The PID file appears a moment after the start
		if (cancelled() || (i > 4 && (!match(child_pid, /^[0-9]+$/) || !fs.stat(`/proc/${child_pid}`))))
			break;
		sleep(100);
	}

	if (!ready) {
		let err_txt = trim(fs.readfile(err_path) || '');
		tunnels.stop();
		cleanup();
		return {
			ok: false,
			node: node.name || node.id,
			protocol: node.protocol,
			core: pg.core,
			port,
			endpoint_ok,
			endpoint_rtt_ms: endpoint_ok ? endpoint_rtt : null,
			dns_status: dns?.status || null,
			error: err_txt != '' ? `tunnel failed to start: ${substr(err_txt, 0, 200)}` : 'temporary probe core failed to open SOCKS5 listener'
		};
	}

	let raw = run_parallel_geo_curls(socks_port, st_mod, want_v6, (work_dir) => track_child(opts.child_path, { ...child, work_dir }));
	tunnels.stop();
	cleanup();

	let cf = filter_ip_family(parse_cloudflare(raw.cf_txt), false);
	let mm = filter_ip_family(parse_maxmind(raw.geo_txt, raw.geo_src), false);
	let ipi = filter_ip_family(parse_ipinfo(raw.ipinfo_txt || '', raw.ipinfo_src || 'ipinfo.io'), false);
	let gg = parse_google_yt(raw.yt_txt);
	let sum = summarize_regions(cf, mm, gg, ipi);
	let v6 = want_v6 ? summarize_v6_from_raw(raw) : null;
	let tunnel_ok = cf.ok || mm.ok || ipi.ok || gg.ok || (v6?.ok === true);

	return {
		ok: tunnel_ok,
		node: node.name || node.id,
		protocol: node.protocol,
		core: pg.core,
		port,
		rtt_ms: raw.warm_rtt_ms ?? sum.http_rtt_ms ?? (endpoint_ok ? endpoint_rtt : null),
		endpoint_ok,
		endpoint_rtt_ms: endpoint_ok ? endpoint_rtt : null,
		dns_status: dns?.status || null,
		...sum,
		ipv6_checked: want_v6,
		ipv6: v6,
		error: tunnel_ok ? null : (endpoint_ok ? 'endpoint reachable, but proxy tunnel handshake/egress failed' : 'endpoint unreachable and tunnel failed')
	};
}

function run_with_socks(node, node_map, cfg, listen, caps, socks_port, st_mod, cb, opts) {
	let pg = st_mod.core.generate_probe_config(node, socks_port, listen, caps, node_map, cfg.globals.core || 'auto');
	if (pg.error)
		return { ok: false, error: pg.error, core: pg.core || null };
	if (length(filter(pg.warnings || [], (w) => w.code == 'naive_unsupported')) > 0)
		return { ok: false, unsupported: true, error: 'sing-box lacks NaiveProxy support', core: pg.core || null };

	let tag = `ut-${PID}-${socks_port}-${time()}`;
	let cfg_path = `${RUN}/.probe-${tag}.json`;
	let pid_path = `${RUN}/.probe-${tag}.pid`;
	let err_path = `${RUN}/.probe-${tag}.err`;
	fs.mkdir(RUN, 0o755);
	if (opts.child_path)
		track_child(opts.child_path, { ...(st_mod.read_json(opts.child_path) || {}), core_pid_path: pid_path, pid_path, cfg_path, err_path });
	write_secret_file(cfg_path, sprintf('%.J\n', pg.config));

	let sanitize_err = (raw, fallback_msg) => {
		if (type(raw) != 'string' || trim(raw) == '') return fallback_msg;
		try {
			let red = load('redact');
			let extra = [];
			if (type(opts.extra_secrets) == 'array')
				for (let x in opts.extra_secrets) if (type(x) == 'string') push(extra, x);
			return substr(red.redact_text(trim(raw), red.collect_config_secrets(cfg, `${RUN}/bridge.secret`, extra)), 0, 160);
		}
		catch (e) {
			return fallback_msg;
		}
	};

	let cleanup = () => {
		let ptxt = trim(fs.readfile(pid_path) || '');
		if (match(ptxt, /^[0-9]+$/))
			system(`kill ${ptxt} 2>/dev/null || true`);
		fs.unlink(cfg_path);
		fs.unlink(pid_path);
		fs.unlink(err_path);
		if (opts.child_path) {
			try {
				let cur = st_mod.read_json(opts.child_path);
				if (cur) {
					delete cur.core_pid_path;
					if (cur.pid_path == pid_path) delete cur.pid_path;
					if (cur.cfg_path == cfg_path) delete cur.cfg_path;
					if (cur.err_path == err_path) delete cur.err_path;
					track_child(opts.child_path, length(keys(cur)) ? cur : null);
				}
			} catch (e) {}
		}
	};

	let asset_dir = cfg.globals.v2ray_asset_dir || '/usr/share/v2ray';
	let launch = (pg.core == 'xray')
		? `XRAY_LOCATION_ASSET=${st_mod.shell_quote(asset_dir)} GOMEMLIMIT=32MiB start-stop-daemon -S -b -m -p ${st_mod.shell_quote(pid_path)} -x ${st_mod.shell_quote(pg.bin)} -- run -config ${st_mod.shell_quote(cfg_path)} </dev/null >/dev/null 2>${st_mod.shell_quote(err_path)}`
		: `GOMEMLIMIT=32MiB start-stop-daemon -S -b -m -p ${st_mod.shell_quote(pid_path)} -x ${st_mod.shell_quote(pg.bin)} -- run -c ${st_mod.shell_quote(cfg_path)} </dev/null >/dev/null 2>${st_mod.shell_quote(err_path)}`;
	system(launch);

	let ready = false;
	for (let i = 0; i < 100; i++) {
		let cp = trim(fs.readfile(pid_path) || '');
		let alive = (match(cp, /^[0-9]+$/) && fs.stat(`/proc/${cp}`) != null);
		if (tcp_port_in_use(socks_port) && alive) { ready = true; break; }
		if (i > 4 && !alive) break;
		if (opts.cancel_path && fs.stat(opts.cancel_path)) break;
		sleep(100);
	}
	if (!ready) {
		let et = trim(fs.readfile(err_path) || '');
		cleanup();
		return { ok: false, core: pg.core, core_start_failed: true, error: sanitize_err(et, 'Core failed to start') };
	}

	let res = null;
	try {
		res = cb({ port: socks_port, core: pg.core, pid_path, cfg_path, err_path });
	}
	catch (e) {
		cleanup();
		return { ok: false, core: pg.core, error: sanitize_err(`Proxy callback failed: ${e}`, 'Proxy callback failed') };
	}
	cleanup();
	return res;
}

function with_ephemeral_socks(node, st_mod, cb, opts) {
	opts ??= {};
	let cfg = opts.cfg || st_mod.load_config();
	let listen = opts.listen || st_mod.toml.parse_listen(st_mod.TOML) || { host: '127.0.0.1', port: 5353 };
	let caps = opts.caps || st_mod.core.detect_cores();
	let socks_port = pick_free_port();
	let probe_node = { ...node };
	let node_map = {};
	if (type(opts.node_map) == 'object' && opts.node_map != null) {
		for (let k, v in opts.node_map)
			if (type(v) == 'object' && v != null) node_map[k] = { ...v };
	}
	else {
		for (let n in (cfg.nodes || []))
			if (n.enabled == '1') node_map[n.id] = { ...n };
	}
	if (probe_node?.id)
		node_map[probe_node.id] = probe_node;
	let tunnels = st_mod.awg.open_for([ probe_node ], node_map, listen, st_mod.processes(), {
		auto_wait: opts.auto_wait === true,
		cancelled: () => opts.cancel_path != null && fs.stat(opts.cancel_path) != null,
		on_start: (awg) => track_child(opts.child_path, { awg })
	});
	let res = tunnels.error(probe_node) ? { ok: false, error: tunnels.error(probe_node) } : run_with_socks(probe_node, node_map, cfg, listen, caps, socks_port, st_mod, cb, opts);
	tunnels.stop();
	return res;
}

function read_mem_available_kb() {
	let mi = fs.readfile('/proc/meminfo') || '';
	let m = match(mi, /MemAvailable:[ \t]+([0-9]+)/);
	return m ? +m[1] : 0;
}

function probe_limits(for_sub) {
	let avail = read_mem_available_kb();
	if (for_sub) {
		if (avail > 0 && avail < 98304)
			return { chunk_sz: 16, conc: 4, dns_conc: 4, mem_limit: '32MiB', max_fallback: 4 };
		if (avail > 0 && avail < 196608)
			return { chunk_sz: 32, conc: 8, dns_conc: 8, mem_limit: '32MiB', max_fallback: 4 };
		return { chunk_sz: 64, conc: 12, dns_conc: 8, mem_limit: '48MiB', max_fallback: 4 };
	}
	if (avail > 0 && avail < 98304)
		return { chunk_sz: 32, conc: 8, dns_conc: 8, mem_limit: '32MiB', max_fallback: 4 };
	return { chunk_sz: 80, conc: 16, dns_conc: 8, mem_limit: '48MiB', max_fallback: 8 };
}

function normalize_probe_host(raw) {
	let h = trim(`${raw ?? ''}`);
	if (substr(h, 0, 1) == '[' && substr(h, -1) == ']')
		h = substr(h, 1, length(h) - 2);
	if (h == '' || index(h, '/') >= 0 || match(h, /[ \t\r\n[:cntrl:]]/))
		return null;
	return h;
}

function resolve_hosts_batch(raw_hosts, listen, want_v6, st_mod, opts) {
	opts ??= {};
	let dns_conc = opts.dns_conc || 8;
	let cancel_path = opts.cancel_path || null;
	let deadline = opts.deadline || 0;
	let on_progress = (type(opts.on_progress) == 'function') ? opts.on_progress : null;
	let cancelled = () => (cancel_path != null && fs.stat(cancel_path) != null);
	let expired = () => (deadline > 0 && clock(true)[0] >= deadline);

	let results = {};
	let to_query = [];
	let seen = {};
	for (let raw in (raw_hosts || [])) {
		let h = normalize_probe_host(raw);
		if (!h) continue;
		let low = lc(h);
		if (seen[low]) continue;
		seen[low] = true;
		if (st_mod.match.is_ip_or_cidr(low)) {
			let is_v6 = (index(low, ':') >= 0);
			results[low] = {
				status: 'literal',
				addresses: [ low ],
				v4: is_v6 ? [] : [ low ],
				v6: is_v6 ? [ low ] : [],
				blocked: false,
				fake: false
			};
		}
		else if (st_mod.match.is_domain(low)) {
			push(to_query, { host: h, low });
		}
		else {
			results[low] = { status: 'invalid', addresses: [], v4: [], v6: [], blocked: false, fake: false };
		}
	}

	let dns_host = listen?.host || '127.0.0.1';
	let dns_arg = listen?.port ? `-port=${+listen.port}` : '';
	let total = length(to_query);
	let done = 0;

	for (let i = 0; i < total; i += dns_conc) {
		if (cancelled()) return { cancelled: true, timed_out: false, results };
		if (expired()) return { cancelled: false, timed_out: true, results };
		let wave = slice(to_query, i, i + dns_conc);
		let pipes = [];
		for (let item in wave) {
			let p = fs.popen(`nslookup -timeout=2 -retry=1 ${dns_arg} ${st_mod.shell_quote(item.host)} ${st_mod.shell_quote(dns_host)} 2>&1`, 'r');
			push(pipes, { item, p });
		}
		for (let entry in pipes) {
			let out = entry.p ? (entry.p.read('all') ?? '') : '';
			if (entry.p) entry.p.close();
			let v4 = [];
			let v6 = [];
			let blocked = false;
			let fake = false;
			let in_ans = false;
			for (let line in split(out, '\n')) {
				if (match(line, /^Name:/)) { in_ans = true; continue; }
				if (!in_ans) continue;
				let m = match(line, /^Address([ \t]+[0-9]+)?:[ \t]+([0-9.]+|[0-9a-fA-F:]+:[0-9a-fA-F:.]+)([ \t\r]|$)/);
				if (!m) continue;
				let addr = lc(m[2]);
				if (addr == '0.0.0.0' || addr == '::' || addr == '0:0:0:0:0:0:0:0') {
					blocked = true;
					continue;
				}
				if (match(addr, /^(198\.18\.|2001:2:)/)) {
					fake = true;
					continue;
				}
				if (!st_mod.match.is_ip_or_cidr(addr)) continue;
				if (index(addr, ':') >= 0) {
					if (!(addr in v6)) push(v6, addr);
				}
				else {
					if (!(addr in v4)) push(v4, addr);
				}
			}
			let addrs = want_v6 ? [ ...v4, ...v6 ] : (length(v4) ? v4 : v6);
			let status = 'nodata';
			if (length(addrs) > 0) status = 'ok';
			else if (blocked || fake) status = 'dns_policy';
			else if (match(out, /timed out|connection refused|is unreachable|: (SERVFAIL|REFUSED)/i)) status = 'error';
			else if (match(out, /NXDOMAIN|can't find/)) status = 'nxdomain';
			results[entry.item.low] = { status, addresses: addrs, v4, v6, blocked, fake };
			done++;
		}
		if (on_progress) on_progress({ phase: 'resolve', done, total });
	}

	return { cancelled: false, timed_out: false, results };
}

function pick_ip_for_node(dns_res, node, want_v6) {
	if (!dns_res || !length(dns_res.addresses || []))
		return null;
	if (node?.domain_strategy == 'UseIPv6' && length(dns_res.v6 || []))
		return dns_res.v6[0];
	if (length(dns_res.v4 || []))
		return dns_res.v4[0];
	if (want_v6 && length(dns_res.v6 || []))
		return dns_res.v6[0];
	return dns_res.addresses[0];
}

function pick_node_probe_core(node, caps, pref, st_mod) {
	let p = (node.core && node.core != 'auto') ? node.core : (pref || 'auto');
	if (node.protocol == 'naive' && node.json_mode != 'custom')
		return (caps['sing-box']?.installed && caps['sing-box']?.naive_outbound) ? 'sing-box' : null;
	let req = st_mod.core.node_required_core(node, caps);
	if (req == 'xray')
		return caps.xray?.installed ? 'xray' : null;
	if (req == 'sing-box')
		return caps['sing-box']?.installed ? 'sing-box' : null;
	if (p == 'xray' && caps.xray?.installed) return 'xray';
	if (p == 'sing-box' && caps['sing-box']?.installed) return 'sing-box';
	if (caps.xray?.installed) return 'xray';
	if (caps['sing-box']?.installed) return 'sing-box';
	return null;
}

function ping_cmd_for_ip(ip, st_mod) {
	let qip = st_mod.shell_quote(ip);
	if (index(ip, ':') >= 0)
		return `(ping -6 -c 1 -W 2 ${qip} 2>&1 || ping6 -c 1 -W 2 ${qip} 2>&1)`;
	return `ping -c 1 -W 2 ${qip} 2>&1`;
}

function parse_urltest_output(txt, exit_code, node, core_name) {
	let target = node?.id || '';
	let code = 0;
	let rtt = null;
	for (let line in split(`${txt || ''}`, '\n')) {
		let pm = match(trim(line), /^([0-9]{3})[ \t]+([0-9.]+)$/);
		if (pm) {
			code = +pm[1];
			rtt = int((+pm[2]) * 1000);
		}
	}
	let ok = (exit_code == 0 && code >= 200 && code < 400);
	return {
		ok,
		target,
		node: node?.name || target,
		method: 'urltest',
		core: core_name,
		http_code: code || null,
		rtt_ms: ok ? (rtt < 1 ? 1 : rtt) : null,
		error: ok ? null : (code ? `HTTP ${code}` : 'Timeout')
	};
}

// Single-node probe operating directly on an in-memory node object (never reloads UCI from disk).
function probe_single_node(node, method, ctx, st_mod, opts) {
	opts ??= {};
	let m = (method in [ 'urltest', 'tcp', 'icmp' ]) ? method : 'urltest';
	let test_url = opts.test_url || DEFAULT_TEST_URL;
	let target = node.id;
	let cfg = ctx.cfg;
	let listen = ctx.listen;
	let caps = ctx.caps;
	let want_v6 = ctx.want_v6 === true;
	let host = normalize_probe_host(st_mod.core.effective_node_host(node));
	let port = +node.port;

	if (m == 'tcp' || m == 'icmp') {
		if (m == 'tcp' && st_mod.subfilter.is_udp_only_node(node)) {
			return {
				ok: false,
				unsupported: true,
				reason: 'unsupported_method',
				target,
				node: node.name || node.id,
				method: 'tcp',
				error: 'UDP-only protocol (use URLTest or ICMP)'
			};
		}
		if (!host)
			return { ok: false, target, node: node.name || node.id, method: m, error: 'missing server address' };

		let target_ip = opts.resolved_ip || null;
		if (!target_ip) {
			let dr = resolve_hosts_batch([ host ], listen, want_v6, st_mod, { dns_conc: 1, cancel_path: opts.cancel_path });
			let dns_res = dr.results[lc(host)];
			if (dns_res?.status == 'dns_policy') {
				return {
					ok: false,
					inconclusive: true,
					reason: 'dns_policy',
					target,
					node: node.name || node.id,
					method: m,
					error: 'Blocked by DNS policy'
				};
			}
			if (dns_res?.status == 'error') {
				return {
					ok: false,
					inconclusive: true,
					reason: 'dns_error',
					target,
					node: node.name || node.id,
					method: m,
					error: 'Local DNS lookup failed'
				};
			}
			target_ip = pick_ip_for_node(dns_res, node, want_v6);
		}
		if (!target_ip)
			return { ok: false, target, node: node.name || node.id, method: m, error: 'DNS resolution failed' };

		if (m == 'icmp') {
			let r = run_sh(ping_cmd_for_ip(target_ip, st_mod));
			let tm = match(r.out, /time=([0-9.]+)[ \t]*ms/);
			return {
				ok: r.code == 0,
				target,
				node: node.name || node.id,
				method: 'icmp',
				rtt_ms: tm ? int((+tm[1]) + 0.5) : null,
				error: r.code == 0 ? null : 'Timeout'
			};
		}

		if (!port || port < 1 || port > 65535)
			return { ok: false, target, node: node.name || node.id, method: 'tcp', error: 'missing port' };
		let t0 = clock(true);
		let tp = tcp_connect_probe(target_ip, port, st_mod);
		let t1 = clock(true);
		let wall_rtt = ((t1[0] - t0[0]) * 1000) + int((t1[1] - t0[1]) / 1000000);
		return {
			ok: tp.ok,
			target,
			node: node.name || node.id,
			method: 'tcp',
			rtt_ms: tp.ok ? (tp.rtt_ms ?? wall_rtt) : null,
			error: tp.ok ? null : (tp.err || 'Connection refused')
		};
	}

	// URLTest through ephemeral proxy core (verifies real tunnel + credentials!)
	if (st_mod.awg.is_awg(node) && !st_mod.awg.installed()) {
		return {
			ok: false,
			unsupported: true,
			reason: 'unsupported_core',
			target,
			node: node.name || node.id,
			method: 'urltest',
			error: 'breakfree-awg is not installed'
		};
	}
	let chosen = pick_node_probe_core(node, caps, cfg.globals?.core || 'auto', st_mod);
	if (!chosen) {
		let is_naive = (node.protocol == 'naive' && node.json_mode != 'custom');
		return {
			ok: false,
			unsupported: true,
			reason: 'unsupported_core',
			target,
			node: node.name || node.id,
			method: 'urltest',
			error: is_naive ? 'sing-box lacks NaiveProxy support' : 'No compatible proxy core installed'
		};
	}

	if (!opts.skip_dns_check && trim(`${node.detour || ''}`) == '' && host && !st_mod.match.is_ip_or_cidr(lc(host))) {
		let dr = resolve_hosts_batch([ host ], listen, want_v6, st_mod, { dns_conc: 1, cancel_path: opts.cancel_path });
		let dns_res = dr.results[lc(host)];
		if (dns_res?.status == 'dns_policy') {
			return {
				ok: false,
				inconclusive: true,
				reason: 'dns_policy',
				target,
				node: node.name || node.id,
				method: 'urltest',
				error: 'Blocked by DNS policy'
			};
		}
		if (dns_res?.status == 'error') {
			return {
				ok: false,
				inconclusive: true,
				reason: 'dns_error',
				target,
				node: node.name || node.id,
				method: 'urltest',
				error: 'Local DNS lookup failed'
			};
		}
	}

	let q_url = st_mod.shell_quote(test_url);
	let ep = with_ephemeral_socks(node, st_mod, (sctx) => {
		let r = run_sh(`curl -q -sS --globoff --noproxy '' --max-time 8 --socks5-hostname 127.0.0.1:${sctx.port} -w '%{http_code} %{time_starttransfer}\\n' -o /dev/null -- ${q_url}`);
		return parse_urltest_output(r.out, r.code, node, sctx.core);
	}, {
		cfg,
		node_map: ctx.node_map,
		caps,
		listen,
		auto_wait: opts.auto_wait === true,
		cancel_path: opts.cancel_path,
		child_path: opts.child_path,
		extra_secrets: opts.extra_secrets
	});
	if (!ep || ep.target == null) {
		return {
			ok: false,
			unsupported: ep?.unsupported === true,
			reason: ep?.unsupported ? 'unsupported_core' : null,
			core_start_failed: ep?.core_start_failed === true,
			target,
			node: node.name || node.id,
			method: 'urltest',
			core: ep?.core || null,
			error: ep?.error || 'Core failed to start'
		};
	}
	return ep;
}

// Fast single-node or kernel-interface latency test: urltest (default), tcp, or icmp.
function test_node(target, method, st_mod, opts) {
	opts ??= {};
	let m = (method in [ 'urltest', 'tcp', 'icmp' ]) ? method : 'urltest';
	let test_url = opts.test_url || DEFAULT_TEST_URL;
	let cfg = opts.cfg || st_mod.load_config();
	let listen = opts.listen || st_mod.dns.detect().direct_dns || { host: '127.0.0.1', port: 53 };

	// Support testing a system kernel interface (iface:awg0, iface:wg0)
	let ifn = st_mod.core.parse_iface_dest(target);
	if (ifn) {
		if (!fs.stat(`/sys/class/net/${ifn}`))
			return { ok: false, target, method: m, error: `interface ${ifn} not found` };
		let r = run_sh(`curl -q -sS --globoff --noproxy '' -o /dev/null --interface ${st_mod.shell_quote(ifn)} --max-time 4 -w '%{http_code} %{time_total}' ${st_mod.shell_quote(test_url)}`);
		let pm = match(trim(r.out), /^([0-9]{3})[ \t]+([0-9.]+)/);
		let code = pm ? +pm[1] : 0;
		let rtt = pm ? int((+pm[2]) * 1000) : null;
		return {
			ok: (r.code == 0 && code >= 200 && code < 400),
			target,
			name: ifn,
			method: 'urltest',
			http_code: code || null,
			rtt_ms: rtt,
			error: (r.code == 0 && code >= 200 && code < 400) ? null : `HTTP ${code || 'timeout'} via ${ifn}`
		};
	}

	let node = filter(cfg.nodes, (n) => n.id == target)[0];
	if (!node)
		return { ok: false, target, method: m, error: 'node not found' };

	let caps = opts.caps || st_mod.core.detect_cores();
	let node_map = {};
	for (let n in (cfg.nodes || []))
		if (n.enabled == '1') node_map[n.id] = n;
	node_map[node.id] = node;
	return probe_single_node(node, m, {
		cfg,
		node_map,
		caps,
		listen,
		want_v6: (cfg.globals?.ipv6 == '1')
	}, st_mod, opts);
}

function rand_pass() {
	let f = fs.open('/dev/urandom', 'r');
	if (!f) return `bf${time()}${PID}`;
	let raw = f.read(12);
	f.close();
	let out = '';
	for (let i = 0; i < length(raw); i++)
		out += sprintf('%02x', ord(raw, i));
	return out;
}

function write_job_state(job_path, state) {
	let tmp = `${job_path}.${PID}.tmp`;
	if (write_secret_file(tmp, sprintf('%.J\n', state)))
		fs.rename(tmp, job_path);
	else
		fs.unlink(tmp);
}

// Reusable in-memory multi-node probe engine (accepts staged or unsaved node objects).
// - URLTest: launches 1 ephemeral core per chunk (authenticated SOCKS5 inbound) and probes in parallel curl waves.
// - TCP / ICMP: resolves unique hostnames in parallel waves and probes endpoints in parallel waves.
function batch_probe_nodes(node_list, method, st_mod, opts) {
	opts ??= {};
	let m = (method in [ 'urltest', 'tcp', 'icmp' ]) ? method : 'urltest';
	let test_url = opts.test_url || DEFAULT_TEST_URL;
	let cancel_path = opts.cancel_path || null;
	let child_path = opts.child_path || null;
	let deadline = +(opts.deadline || 0);
	let for_sub = opts.for_sub === true;
	let on_progress = (type(opts.on_progress) == 'function') ? opts.on_progress : null;
	let limits = probe_limits(for_sub);
	if (opts.chunk_sz > 0) limits.chunk_sz = opts.chunk_sz;
	if (opts.conc > 0) limits.conc = opts.conc;
	if (opts.dns_conc > 0) limits.dns_conc = opts.dns_conc;

	let set_child = (info) => track_child(child_path, info);
	let cancelled = () => (cancel_path != null && fs.stat(cancel_path) != null);
	let expired = () => (deadline > 0 && clock(true)[0] >= deadline);

	let cfg = opts.cfg || st_mod.load_config();
	let listen = opts.listen || st_mod.dns.detect().direct_dns || { host: '127.0.0.1', port: 53 };
	let caps = opts.caps || st_mod.core.detect_cores();
	let want_v6 = (cfg.globals?.ipv6 == '1');

	// Clone all nodes and staged node_map so runtime fields (like awg.attach_running) never mutate callers' records
	let node_map = {};
	if (type(opts.node_map) == 'object' && opts.node_map != null) {
		for (let k, v in opts.node_map)
			if (type(v) == 'object' && v != null) node_map[k] = { ...v };
	}
	else {
		for (let n in (cfg.nodes || []))
			node_map[n.id] = { ...n };
	}

	let work_nodes = [];
	let seen_id = {};
	for (let n in (node_list || [])) {
		if (type(n) != 'object' || !n || !n.id || seen_id[n.id]) continue;
		seen_id[n.id] = true;
		let cloned = { ...n };
		node_map[cloned.id] = cloned;
		push(work_nodes, cloned);
	}

	let results = {};
	let done = 0;
	let passed = 0;
	let failed = 0;
	let skipped = 0;
	let total = length(work_nodes);

	let record_res = (id, r) => {
		if (results[id]) return;
		results[id] = r;
		done++;
		if (r.ok) passed++;
		else if (r.unsupported || r.inconclusive) skipped++;
		else failed++;
	};

	let notify = (phase) => {
		if (on_progress)
			on_progress({ phase: phase || 'probe', method: m, done, total, passed, failed, skipped, results });
	};

	let single_ctx = { cfg, node_map, caps, listen, want_v6 };

	if (m == 'tcp' || m == 'icmp') {
		let pre_pending = [];
		let hosts_to_resolve = [];
		for (let n in work_nodes) {
			if (cancelled()) return { ok: false, cancelled: true, timed_out: false, done, total, results };
			if (expired()) return { ok: false, cancelled: false, timed_out: true, error: 'Liveness check timed out', done, total, results };
			if (m == 'tcp' && st_mod.subfilter.is_udp_only_node(n)) {
				record_res(n.id, {
					ok: false,
					unsupported: true,
					reason: 'unsupported_method',
					target: n.id,
					node: n.name || n.id,
					method: 'tcp',
					error: 'UDP-only protocol (use URLTest or ICMP)'
				});
				continue;
			}
			let host = normalize_probe_host(st_mod.core.effective_node_host(n));
			let port = +n.port;
			if (!host || (m == 'tcp' && (!port || port < 1 || port > 65535))) {
				record_res(n.id, {
					ok: false,
					target: n.id,
					node: n.name || n.id,
					method: m,
					error: !host ? 'missing server address' : 'missing port'
				});
				continue;
			}
			push(hosts_to_resolve, host);
			push(pre_pending, { node: n, host_low: lc(host), port });
		}

		let dns_out = resolve_hosts_batch(hosts_to_resolve, listen, want_v6, st_mod, {
			dns_conc: limits.dns_conc,
			cancel_path,
			deadline,
			on_progress: (p) => {
				if (on_progress)
					on_progress({ phase: 'resolve', method: m, done: p.done, total: p.total, passed, failed, skipped, results });
			}
		});
		if (dns_out.cancelled) return { ok: false, cancelled: true, timed_out: false, done, total, results };
		if (dns_out.timed_out) return { ok: false, cancelled: false, timed_out: true, error: 'Liveness check timed out during DNS resolution', done, total, results };

		let pending = [];
		for (let it in pre_pending) {
			let n = it.node;
			let dres = dns_out.results[it.host_low];
			if (dres?.status == 'dns_policy') {
				record_res(n.id, {
					ok: false,
					inconclusive: true,
					reason: 'dns_policy',
					target: n.id,
					node: n.name || n.id,
					method: m,
					error: 'Blocked by DNS policy'
				});
				continue;
			}
			if (dres?.status == 'error') {
				record_res(n.id, {
					ok: false,
					inconclusive: true,
					reason: 'dns_error',
					target: n.id,
					node: n.name || n.id,
					method: m,
					error: 'Local DNS lookup failed'
				});
				continue;
			}
			let ip = pick_ip_for_node(dres, n, want_v6);
			if (!ip) {
				record_res(n.id, {
					ok: false,
					target: n.id,
					node: n.name || n.id,
					method: m,
					error: 'DNS resolution failed'
				});
				continue;
			}
			push(pending, { node: n, ip, port: it.port });
		}
		notify('probe');

		let has_ucode_socket = false;
		try { require('socket'); has_ucode_socket = true; } catch (e) {}
		let v6_ping_bin = (fs.stat('/bin/ping6') || fs.stat('/usr/bin/ping6')) ? 'ping6' : 'ping -6';
		let batch_sz = limits.conc;
		for (let off = 0; off < length(pending); off += batch_sz) {
			if (cancelled()) return { ok: false, cancelled: true, timed_out: false, done, total, results };
			if (expired()) return { ok: false, cancelled: false, timed_out: true, error: 'Liveness check timed out', done, total, results };
			let slice_items = slice(pending, off, off + batch_sz);
			let work = `/tmp/bf-bprobe-${PID}-${time()}-${off}`;
			let pids_file = `${work}/pids`;
			fs.mkdir(work, 0o700);
			set_child({ work_dir: work, wave_pids_path: pids_file });
			let qwork = st_mod.shell_quote(work);
			let qpids = st_mod.shell_quote(pids_file);
			let lines = [ `: > ${qpids}` ];
			for (let it in slice_items) {
				let nid = it.node.id;
				let qip = st_mod.shell_quote(it.ip);
				let qf = st_mod.shell_quote(`${work}/${nid}.res`);
				if (m == 'icmp') {
					let pbin = (index(it.ip, ':') >= 0) ? v6_ping_bin : 'ping';
					push(lines, `( ${pbin} -c 1 -W 2 ${qip} > ${qf}.out 2>&1 & cp=$!; printf '%s\\t%s\\n' "$cp" ${qip} >> ${qpids}; wait "$cp"; rc=$?; printf '%d\\n' "$rc" > ${qf}; cat ${qf}.out >> ${qf} 2>/dev/null ) &`);
				}
				else if (has_ucode_socket) {
					let ucode_probe = `/* ${work} */ let s = require("socket"); let t0 = clock(true); let c = s.connect("${it.ip}", ${+it.port}, { socktype: s.SOCK_STREAM }, 3000); let t1 = clock(true); let rtt = ((t1[0]-t0[0])*1000)+int((t1[1]-t0[1])/1000000); if (rtt < 1) rtt = 1; if (c) { c.close(); printf("OK %d\\n", rtt); } else { printf("ERR %s\\n", s.error() || "Timeout"); }`;
					push(lines, `( ucode -e ${st_mod.shell_quote(ucode_probe)} > ${qf} 2>/dev/null & cp=$!; printf '%s\\t%s\\n' "$cp" ${qwork} >> ${qpids}; wait "$cp" ) &`);
				}
				else {
					let ip_fmt = (index(it.ip, ':') >= 0) ? `[${it.ip}]` : it.ip;
					let qurl = st_mod.shell_quote(`http://${ip_fmt}:${+it.port}/`);
					push(lines, `( curl -q -gs --globoff --noproxy '' --http0.9 --connect-timeout 3 --max-time 3 --stderr ${qf}.err -o /dev/null -w '%{time_connect} %{exitcode}\\n' -- ${qurl} > ${qf}.raw & cp=$!; printf '%s\\t%s\\n' "$cp" ${qwork} >> ${qpids}; wait "$cp"; awk '{ if ($1 > 0) { ms = int($1 * 1000 + 0.5); print "OK " (ms < 1 ? 1 : ms) } else print "ERR " ($2 == 28 ? "Timeout" : "Connection refused") }' ${qf}.raw > ${qf} 2>/dev/null ) &`);
				}
			}
			push(lines, 'wait');
			run_sh(join('\n', lines));

			if (cancelled()) {
				run_sh(`rm -rf ${qwork}`);
				set_child(null);
				return { ok: false, cancelled: true, timed_out: false, done, total, results };
			}

			for (let it in slice_items) {
				let n = it.node;
				let txt = trim(fs.readfile(`${work}/${n.id}.res`) || '');
				if (m == 'icmp') {
					let lns = split(txt, '\n');
					let rc = +(lns[0] ?? '1');
					let tm = match(txt, /time=([0-9.]+)[ \t]*ms/);
					record_res(n.id, {
						ok: rc == 0,
						target: n.id,
						node: n.name || n.id,
						method: 'icmp',
						rtt_ms: (rc == 0 && tm) ? int((+tm[1]) + 0.5) : null,
						error: rc == 0 ? null : 'Timeout'
					});
				}
				else {
					let om = match(txt, /^OK[ \t]+([0-9]+)/);
					if (om) {
						record_res(n.id, { ok: true, target: n.id, node: n.name || n.id, method: 'tcp', rtt_ms: +om[1], error: null });
					}
					else {
						let em = match(txt, /^ERR[ \t]+(.+)/);
						let err_str = em ? trim(em[1]) : 'Timeout';
						if (match(lc(err_str), /timed? ?out|again|in progress/)) err_str = 'Timeout';
						record_res(n.id, { ok: false, target: n.id, node: n.name || n.id, method: 'tcp', rtt_ms: null, error: err_str });
					}
				}
			}
			run_sh(`rm -rf ${qwork}`);
			set_child(null);
			notify('probe');
		}
		return { ok: true, cancelled: false, timed_out: false, infra_error: false, done, total, results };
	}

	// URLTest mode: group nodes by compatible core (xray vs sing-box)
	let by_core = { xray: [], 'sing-box': [] };
	let queued_core = { xray: [], 'sing-box': [] };
	let awg_single_nodes = [];
	let url_hosts_to_check = [];
	let pref = cfg.globals?.core || 'auto';
	let procs = st_mod.processes();
	let all_cloned = values(node_map);
	st_mod.awg.attach_running(all_cloned, procs);

	for (let n in work_nodes) {
		if (cancelled()) return { ok: false, cancelled: true, timed_out: false, done, total, results };
		if (expired()) return { ok: false, cancelled: false, timed_out: true, error: 'Liveness check timed out', done, total, results };
		if (st_mod.awg.is_awg(n) && !st_mod.awg.installed()) {
			record_res(n.id, { ok: false, unsupported: true, reason: 'unsupported_core', target: n.id, node: n.name || n.id, method: 'urltest', error: 'breakfree-awg is not installed' });
			continue;
		}
		let c = pick_node_probe_core(n, caps, pref, st_mod);
		let via = st_mod.awg.is_awg(n) ? n : node_map[n.detour || ''];
		if (c && via && st_mod.awg.is_awg(via) && !via.awg) {
			if (!st_mod.awg.installed()) {
				record_res(n.id, { ok: false, unsupported: true, reason: 'unsupported_core', target: n.id, node: n.name || n.id, method: 'urltest', error: 'breakfree-awg is not installed' });
				continue;
			}
			if (via.awg_key_used) {
				record_res(n.id, { ok: false, inconclusive: true, reason: 'awg_in_use', target: n.id, node: n.name || n.id, method: 'urltest', error: 'AmneziaWG key is already in use by another tunnel' });
				continue;
			}
			push(awg_single_nodes, n);
		}
		else if (!c) {
			let is_naive = (n.protocol == 'naive' && n.json_mode != 'custom');
			record_res(n.id, {
				ok: false,
				unsupported: true,
				reason: 'unsupported_core',
				target: n.id,
				node: n.name || n.id,
				method: 'urltest',
				error: is_naive ? 'sing-box lacks NaiveProxy support' : 'No compatible proxy core installed'
			});
			continue;
		}
		else {
			push(queued_core[c], n);
		}
		if (trim(`${n.detour || ''}`) == '') {
			let h = normalize_probe_host(st_mod.core.effective_node_host(n));
			if (h && !st_mod.match.is_ip_or_cidr(lc(h)))
				push(url_hosts_to_check, h);
		}
	}

	// Pre-resolve non-detoured domain hosts so DNS policy blocks (kill-switch/FakeDNS) and local DNS errors
	// are classified as inconclusive rather than permanently hiding live nodes as failed.
	let url_dns_map = {};
	if (length(url_hosts_to_check) > 0) {
		let dns_out = resolve_hosts_batch(url_hosts_to_check, listen, want_v6, st_mod, {
			dns_conc: limits.dns_conc,
			cancel_path,
			deadline,
			on_progress: (p) => {
				if (on_progress)
					on_progress({ phase: 'resolve', method: 'urltest', done: p.done, total: p.total, passed, failed, skipped, results });
			}
		});
		if (dns_out.cancelled) return { ok: false, cancelled: true, timed_out: false, done, total, results };
		if (dns_out.timed_out) return { ok: false, cancelled: false, timed_out: true, error: 'Liveness check timed out during DNS resolution', done, total, results };
		url_dns_map = dns_out.results || {};
	}

	let check_url_dns_skip = (n) => {
		if (trim(`${n.detour || ''}`) != '') return false;
		let h = normalize_probe_host(st_mod.core.effective_node_host(n));
		if (!h) return false;
		let dres = url_dns_map[lc(h)];
		if (dres?.status == 'dns_policy') {
			record_res(n.id, { ok: false, inconclusive: true, reason: 'dns_policy', target: n.id, node: n.name || n.id, method: 'urltest', error: 'Blocked by DNS policy' });
			return true;
		}
		if (dres?.status == 'error') {
			record_res(n.id, { ok: false, inconclusive: true, reason: 'dns_error', target: n.id, node: n.name || n.id, method: 'urltest', error: 'Local DNS lookup failed' });
			return true;
		}
		return false;
	};

	for (let n in awg_single_nodes) {
		if (cancelled()) return { ok: false, cancelled: true, timed_out: false, done, total, results };
		if (expired()) return { ok: false, cancelled: false, timed_out: true, error: 'Liveness check timed out', done, total, results };
		if (check_url_dns_skip(n)) continue;
		record_res(n.id, probe_single_node(n, 'urltest', single_ctx, st_mod, { test_url, cancel_path, child_path, skip_dns_check: true, extra_secrets: opts.extra_secrets }));
		notify('probe');
	}
	for (let cname in [ 'xray', 'sing-box' ]) {
		for (let n in queued_core[cname]) {
			if (check_url_dns_skip(n)) continue;
			push(by_core[cname], n);
		}
	}
	notify('probe');

	let asset_dir = cfg.globals?.v2ray_asset_dir || '/usr/share/v2ray';
	let q_url = st_mod.shell_quote(test_url);
	let chunk_sz = limits.chunk_sz;
	let conc = limits.conc;
	let any_core_started = false;
	let core_start_failures = 0;

	for (let cname in [ 'xray', 'sing-box' ]) {
		let group = by_core[cname];
		let chunk_queue = [];
		for (let c_off = 0; c_off < length(group); c_off += chunk_sz)
			push(chunk_queue, { nodes: slice(group, c_off, c_off + chunk_sz), depth: 0 });

		let recovery_splits = 0;
		let seq = 0;
		while (length(chunk_queue) > 0) {
			if (cancelled()) return { ok: false, cancelled: true, timed_out: false, done, total, results };
			if (expired()) return { ok: false, cancelled: false, timed_out: true, error: 'Liveness check timed out', done, total, results };

			let avail_kb = read_mem_available_kb();
			if (for_sub && avail_kb > 0 && avail_kb < 24576) {
				return {
					ok: false,
					cancelled: false,
					timed_out: false,
					infra_error: true,
					error: 'Insufficient free memory to run temporary proxy core.',
					done,
					total,
					results
				};
			}

			let entry = shift(chunk_queue);
			let chunk = entry.nodes;
			seq++;
			let socks_port = pick_free_port();
			let pass = rand_pass();
			let bgen = st_mod.core.generate_batch_probe_config(cname, chunk, socks_port, listen, caps, node_map, pass);

			for (let sk in (bgen.skipped || [])) {
				let n = node_map[sk.id];
				record_res(sk.id, {
					ok: false,
					unsupported: !!sk.unsupported,
					reason: sk.unsupported ? 'unsupported_core' : null,
					target: sk.id,
					node: n?.name || sk.id,
					method: 'urltest',
					error: sk.error
				});
			}
			if (bgen.error || !length(bgen.included || [])) {
				for (let n in chunk) {
					if (!results[n.id])
						record_res(n.id, { ok: false, target: n.id, node: n.name || n.id, method: 'urltest', error: bgen.error || 'Batch build failed' });
				}
				notify('probe');
				continue;
			}

			let tag = `bt-${PID}-${socks_port}-${seq}`;
			let cfg_path = `${RUN}/.probe-${tag}.json`;
			let pid_path = `${RUN}/.probe-${tag}.pid`;
			let err_path = `${RUN}/.probe-${tag}.err`;
			fs.mkdir(RUN, 0o755);
			set_child({ pid_path, cfg_path, err_path, work_dir: null });
			write_secret_file(cfg_path, sprintf('%.J\n', bgen.config));

			let cleanup = () => {
				let ptxt = trim(fs.readfile(pid_path) || '');
				if (match(ptxt, /^[0-9]+$/)) {
					system(`kill ${ptxt} 2>/dev/null || true`);
					sleep(100);
					system(`kill -9 ${ptxt} 2>/dev/null || true`);
				}
				fs.unlink(cfg_path);
				fs.unlink(pid_path);
				fs.unlink(err_path);
				set_child(null);
			};

			let launch = (cname == 'xray')
				? `XRAY_LOCATION_ASSET=${st_mod.shell_quote(asset_dir)} GOMEMLIMIT=${limits.mem_limit} GOGC=25 start-stop-daemon -S -b -m -p ${st_mod.shell_quote(pid_path)} -x ${st_mod.shell_quote(bgen.bin)} -- run -config ${st_mod.shell_quote(cfg_path)} </dev/null >/dev/null 2>${st_mod.shell_quote(err_path)}`
				: `GOMEMLIMIT=${limits.mem_limit} GOGC=25 start-stop-daemon -S -b -m -p ${st_mod.shell_quote(pid_path)} -x ${st_mod.shell_quote(bgen.bin)} -- run -c ${st_mod.shell_quote(cfg_path)} </dev/null >/dev/null 2>${st_mod.shell_quote(err_path)}`;
			system(launch);

			let ready = false;
			for (let i = 0; i < 100; i++) {
				if (cancelled()) { cleanup(); return { ok: false, cancelled: true, timed_out: false, done, total, results }; }
				if (expired()) { cleanup(); return { ok: false, cancelled: false, timed_out: true, error: 'Liveness check timed out', done, total, results }; }
				if (tcp_port_in_use(socks_port)) { ready = true; break; }
				let cp = trim(fs.readfile(pid_path) || '');
				if (i > 4 && (!match(cp, /^[0-9]+$/) || !fs.stat(`/proc/${cp}`))) break;
				sleep(100);
			}

			if (!ready) {
				cleanup();
				core_start_failures++;
				let inc_nodes = filter(map(bgen.included, (id) => node_map[id]), (x) => x != null);
				// Isolate a single malformed node via bounded binary split instead of 80 sequential core starts
				if (length(inc_nodes) > limits.max_fallback && entry.depth < 3 && recovery_splits < 6) {
					recovery_splits++;
					let mid = int(length(inc_nodes) / 2);
					unshift(chunk_queue, { nodes: slice(inc_nodes, mid), depth: entry.depth + 1 });
					unshift(chunk_queue, { nodes: slice(inc_nodes, 0, mid), depth: entry.depth + 1 });
					continue;
				}
				if (length(inc_nodes) <= limits.max_fallback) {
					for (let n in inc_nodes) {
						if (cancelled()) return { ok: false, cancelled: true, timed_out: false, done, total, results };
						if (expired()) return { ok: false, cancelled: false, timed_out: true, error: 'Liveness check timed out', done, total, results };
						let sr = probe_single_node(n, 'urltest', single_ctx, st_mod, { test_url, cancel_path, child_path, skip_dns_check: true, extra_secrets: opts.extra_secrets });
						if (!sr.core_start_failed) any_core_started = true;
						record_res(n.id, sr);
						notify('probe');
					}
					continue;
				}
				// Bounded recovery exhausted: treat remaining nodes as inconclusive infrastructure error
				for (let n in inc_nodes)
					record_res(n.id, { ok: false, inconclusive: true, reason: 'core_start_failed', target: n.id, node: n.name || n.id, method: 'urltest', error: 'Temporary proxy core failed to start' });
				notify('probe');
				continue;
			}

			any_core_started = true;

			// Run parallel curls in waves of `conc` against the single warm SOCKS5 inbound
			for (let w_off = 0; w_off < length(bgen.included); w_off += conc) {
				if (cancelled()) { cleanup(); return { ok: false, cancelled: true, timed_out: false, done, total, results }; }
				if (expired()) { cleanup(); return { ok: false, cancelled: false, timed_out: true, error: 'Liveness check timed out', done, total, results }; }
				let wave = slice(bgen.included, w_off, w_off + conc);
				let work = `/tmp/bf-burl-${PID}-${seq}-${w_off}`;
				let pids_file = `${work}/pids`;
				fs.mkdir(work, 0o700);
				set_child({ pid_path, cfg_path, err_path, work_dir: work, wave_pids_path: pids_file });
				let qwork = st_mod.shell_quote(work);
				let qpids = st_mod.shell_quote(pids_file);
				let lines = [ `: > ${qpids}` ];
				for (let nid in wave) {
					let qf = st_mod.shell_quote(`${work}/${nid}.res`);
					let qauth = st_mod.shell_quote(`${nid}:${pass}`);
					push(lines, `( curl -q -sS --globoff --noproxy '' --max-time 6 --socks5-hostname 127.0.0.1:${socks_port} --proxy-user ${qauth} -w '%{http_code} %{time_starttransfer}\\n' -o /dev/null -- ${q_url} > ${qf} 2>/dev/null & cp=$!; printf '%s\\t127.0.0.1:%d\\n' "$cp" ${socks_port} >> ${qpids}; wait "$cp"; echo "RC=$?" >> ${qf} ) &`);
				}
				push(lines, 'wait');
				run_sh(join('\n', lines));

				if (cancelled()) {
					run_sh(`rm -rf ${qwork}`);
					cleanup();
					return { ok: false, cancelled: true, timed_out: false, done, total, results };
				}

				for (let nid in wave) {
					let n = node_map[nid] || { id: nid };
					let txt = fs.readfile(`${work}/${nid}.res`) || '';
					let rcm = match(txt, /RC=([0-9]+)/);
					let crc = rcm ? +rcm[1] : 28;
					record_res(nid, parse_urltest_output(txt, crc, n, cname));
				}
				run_sh(`rm -rf ${qwork}`);
				notify('probe');
			}

			cleanup();
		}
	}

	let total_attempted_cores = length(by_core.xray) + length(by_core['sing-box']);
	if (for_sub && total_attempted_cores > 0 && !any_core_started && core_start_failures > 0) {
		return {
			ok: false,
			cancelled: false,
			timed_out: false,
			infra_error: true,
			error: 'Temporary proxy core failed to start for liveness checks.',
			done,
			total,
			results
		};
	}

	return { ok: true, cancelled: false, timed_out: false, infra_error: false, done, total, results };
}

// Fast batched multi-node latency tester for saved nodes & kernel interfaces:
// preserves the batch_test job_path streaming contract used by LuCI Nodes view.
function batch_test_nodes(targets, method, st_mod, opts) {
	opts ??= {};
	let m = (method in [ 'urltest', 'tcp', 'icmp' ]) ? method : 'urltest';
	let test_url = opts.test_url || DEFAULT_TEST_URL;
	let job_path = opts.job_path || null;
	let cancel_path = opts.cancel_path || null;
	let child_path = opts.child_path || null;
	let job_id = opts.job_id || null;
	let started = opts.started || time();

	let cfg = st_mod.load_config();
	let listen = st_mod.dns.detect().direct_dns || { host: '127.0.0.1', port: 53 };
	let caps = st_mod.core.detect_cores();
	let node_map = {};
	for (let n in (cfg.nodes || []))
		node_map[n.id] = n;

	let target_list = [];
	let seen_t = {};
	for (let t in (targets || [])) {
		if (type(t) == 'string' && t != '' && !seen_t[t]) {
			seen_t[t] = true;
			push(target_list, t);
		}
	}

	let results = {};
	let pre_done = 0;
	let total = length(target_list);
	let cancelled = () => (cancel_path != null && fs.stat(cancel_path) != null);
	let flush_job = (status, err, extra_done) => {
		if (!job_path) return;
		write_job_state(job_path, {
			id: job_id,
			kind: 'batch_test',
			method: m,
			status,
			started,
			finished: (status == 'running') ? null : time(),
			done: pre_done + (extra_done || 0),
			total,
			results,
			error: err || null
		});
	};

	flush_job('running', null, 0);

	// 1. Handle kernel interfaces (iface:*) and missing targets directly
	let node_targets = [];
	for (let t in target_list) {
		if (cancelled()) { flush_job('cancelled', null, 0); return { ok: false, cancelled: true, results }; }
		if (st_mod.core.parse_iface_dest(t)) {
			results[t] = test_node(t, m, st_mod, { test_url, cfg, listen, caps });
			pre_done++;
			flush_job('running', null, 0);
		}
		else if (node_map[t]) {
			push(node_targets, node_map[t]);
		}
		else {
			results[t] = { ok: false, target: t, method: m, error: 'node not found' };
			pre_done++;
		}
	}
	flush_job('running', null, 0);

	let bres = batch_probe_nodes(node_targets, m, st_mod, {
		test_url,
		cfg,
		node_map,
		caps,
		listen,
		cancel_path,
		child_path,
		on_progress: (info) => {
			for (let k, v in (info.results || {}))
				results[k] = v;
			flush_job('running', null, length(keys(info.results || {})));
		}
	});
	for (let k, v in (bres.results || {}))
		results[k] = v;

	if (bres.cancelled || cancelled()) {
		flush_job('cancelled', null, bres.done || 0);
		return { ok: false, cancelled: true, results };
	}
	if (!bres.ok) {
		flush_job('failed', bres.error || 'Batch test failed', bres.done || 0);
		return { ok: false, done: pre_done + (bres.done || 0), total, results, error: bres.error };
	}
	flush_job('done', null, bres.done || 0);
	return { ok: true, done: pre_done + (bres.done || 0), total, results };
}

function test_balancer(bal_id, method, st_mod, opts) {
	let cfg = st_mod.load_config();
	let bal = filter(cfg.balancers || [], (b) => b.id == bal_id)[0];
	if (!bal)
		return { ok: false, error: 'balancer not found' };
	let members = (type(bal.member) == 'array') ? bal.member : (bal.member ? [ bal.member ] : []);
	let batch = batch_test_nodes(members, method || 'urltest', st_mod, {
		test_url: bal.test_url || 'https://www.gstatic.com/generate_204',
		cancel_path: opts?.cancel_path, child_path: opts?.child_path
	});
	let results = [];
	let healthy = 0;
	let active_member = null;
	let best_rtt = 999999999;

	for (let m in members) {
		let res = batch.results?.[m] || { ok: false, target: m, error: 'Not tested' };
		push(results, res);
		if (res.ok) {
			healthy++;
			if (bal.strategy == 'failover') {
				if (!active_member) active_member = res;
			}
			else if ((res.rtt_ms ?? 999999) < best_rtt) {
				best_rtt = res.rtt_ms ?? 999999;
				active_member = res;
			}
		}
	}

	return {
		ok: healthy > 0,
		id: bal.id,
		name: bal.name || bal.id,
		strategy: bal.strategy || 'lowest_latency',
		total: length(members),
		healthy,
		active_member,
		members: results,
		checked_at: time()
	};
}

if (global.BREAKFREE_PROBE_LIB || length(ARGV) == 0) {
	return {
		DEFAULT_TEST_URL,
		parse_cloudflare, parse_maxmind, parse_google_yt, summarize_regions,
		build_geo_curl_script, with_ephemeral_socks, probe_egress,
		resolve_hosts_batch, probe_single_node, test_node, batch_probe_nodes, batch_test_nodes, test_balancer
	};
}

// Detached CLI background job runner: ucode probe.uc run-job <job_id>
if (ARGV[0] == 'run-job' && ARGV[1]) {
	let job_id = ARGV[1];
	if (!match(job_id, /^j_[0-9]+_[A-Za-z0-9_]+$/))
		exit(2);
	let req_path = `${RUN}/job-${job_id}.req.json`;
	let job_path = `${RUN}/job-${job_id}.json`;
	let cancel_path = `${RUN}/job-${job_id}.cancel`;
	let child_path = `${RUN}/job-${job_id}.child.json`;
	let pid_path = `${RUN}/job-${job_id}.pid`;
	let st_mod = load('status');
	let req = st_mod.read_json(req_path);
	if (!req) {
		write_job_state(job_path, { id: job_id, status: 'failed', finished: time(), error: 'missing job request' });
		fs.unlink(pid_path);
		exit(1);
	}
	let kind = req.kind;
	let params = req.params || {};
	let started = req.started || time();
	let control = { cancel_path, child_path };
	let test_done = (res) => {
		let gone = fs.stat(cancel_path) != null;
		write_job_state(job_path, { id: job_id, kind, status: gone ? 'cancelled' : 'done', started, finished: time(), result: gone ? null : res, error: (gone || res?.ok) ? null : res?.error });
	};

	try {
		if (kind == 'batch_test') {
			batch_test_nodes(params.targets || [], params.method || 'urltest', st_mod, {
				test_url: params.test_url,
				job_path,
				cancel_path,
				child_path,
				job_id,
				started
			});
		}
		else if (kind == 'update_subscription') {
			let sub = load('subscribe');
			let on_progress = (info) => {
				write_job_state(job_path, {
					id: job_id,
					kind,
					status: 'running',
					phase: info?.phase || null,
					method: info?.method || null,
					done: +(info?.done || 0),
					total: +(info?.total || 0),
					passed: +(info?.passed || 0),
					failed: +(info?.failed || 0),
					skipped: +(info?.skipped || 0),
					cancellable: info?.cancellable !== false,
					started,
					finished: null,
					result: null,
					error: null
				});
			};
			let res = sub.update_subscription(params.id || '', { apply: params.apply !== false, cancel_path, child_path, on_progress });
			// A cancel that came after the commit boundary is too late: the new nodes are saved
			let is_canc = (res?.cancelled === true) || (!res?.ok && fs.stat(cancel_path) != null);
			write_job_state(job_path, { id: job_id, kind, status: is_canc ? 'cancelled' : (res?.ok ? 'done' : 'failed'), started, finished: time(), result: is_canc ? null : res, error: is_canc ? null : (res?.ok ? null : (res?.error || 'update failed')) });
		}
		else if (kind == 'preview_subscription') {
			let sub = load('subscribe');
			let on_progress = (info) => {
				write_job_state(job_path, {
					id: job_id,
					kind,
					status: 'running',
					phase: info?.phase || null,
					method: info?.method || null,
					done: +(info?.done || 0),
					total: +(info?.total || 0),
					passed: +(info?.passed || 0),
					failed: +(info?.failed || 0),
					skipped: +(info?.skipped || 0),
					cancellable: true,
					started,
					finished: null,
					result: null,
					error: null
				});
			};
			let res = sub.preview_subscription(params.id || '', params.draft || {}, { force_fetch: params.force_fetch === true, cancel_path, child_path, on_progress });
			let is_canc = (res?.cancelled === true) || fs.stat(cancel_path) != null;
			write_job_state(job_path, { id: job_id, kind, status: is_canc ? 'cancelled' : (res?.ok ? 'done' : 'failed'), started, finished: time(), result: is_canc ? null : res, error: is_canc ? null : (res?.ok ? null : (res?.error || 'preview failed')) });
		}
		else if (kind == 'probe_node') {
			test_done(probe_egress(params.node || '', { region: params.region === true, auto_wait: true, ...control }, st_mod));
		}
		else if (kind == 'geodata_update') {
			let geo = load('geodata');
			let res = geo.update_geodata({ apply: params.apply !== false });
			write_job_state(job_path, { id: job_id, kind, status: res?.ok ? 'done' : 'failed', started, finished: time(), result: res, error: res?.ok ? null : (res?.error || 'update failed') });
		}
		else if (kind == 'update_rule_list') {
			let rl = load('rulelist');
			let res = rl.update_list(params.id || '', { apply: params.apply !== false });
			write_job_state(job_path, { id: job_id, kind, status: res?.ok ? 'done' : 'failed', started, finished: time(), result: res, error: res?.ok ? null : (res?.error || 'update failed') });
		}
		else if (kind == 'test_node') {
			test_done(test_node(params.target || '', params.method || 'urltest', st_mod, { auto_wait: true, ...control }));
		}
		else if (kind == 'test_balancer') {
			test_done(test_balancer(params.id || '', params.method || 'urltest', st_mod, control));
		}
		else if (kind == 'warp_add') {
			let state = { id: job_id, kind, status: 'running', started, finished: null, result: null, error: null };
			let is_canc = () => fs.stat(cancel_path) != null;
			let res = st_mod.awg.warp_add(params, st_mod.dns.detect().direct_dns || { host: '127.0.0.1', port: 53 },
				(phase, tunnel) => write_job_state(job_path, { ...state, phase, tunnel }), is_canc);
			write_job_state(job_path, { ...state, status: is_canc() ? 'cancelled' : (res.ok ? 'done' : 'failed'), finished: time(), result: is_canc() ? null : res, error: res.ok ? null : res.error });
		}
		else if (kind == 'dns_setup') {
			let res = st_mod.dns.setup({ install_pkg: params.install_pkg === true });
			write_job_state(job_path, { id: job_id, kind, status: res?.ok ? 'done' : 'failed', started, finished: time(), result: res, error: res?.ok ? null : (res?.error || 'DNS setup failed') });
		}
		else if (kind == 'dns_rollback') {
			let res = st_mod.dns.rollback();
			write_job_state(job_path, { id: job_id, kind, status: res?.ok ? 'done' : 'failed', started, finished: time(), result: res, error: res?.ok ? null : (res?.error || 'DNS rollback failed') });
		}
		else if (kind == 'dns_apply_resolvers') {
			let res = st_mod.dns.reconfigure({
				protocol: params.protocol || 'doh',
				providers: params.providers || [],
				custom_stamps: params.custom_stamps || []
			});
			write_job_state(job_path, { id: job_id, kind, status: res?.ok ? 'done' : 'failed', started, finished: time(), result: res, error: res?.ok ? null : (res?.error || 'DNS update failed') });
		}
		else if (kind == 'packages_refresh') {
			let pkg = load('packages');
			let cb = (phase) => write_job_state(job_path, { id: job_id, kind, status: 'running', phase, started, finished: null, result: null, error: null });
			let res = pkg.refresh_index(st_mod, job_id, cb);
			write_job_state(job_path, { id: job_id, kind, status: res?.ok ? 'done' : 'failed', phase: 'done', started, finished: time(), result: res, error: res?.ok ? null : (res?.error || 'Package refresh failed') });
		}
		else if (kind == 'packages_apply') {
			let pkg = load('packages');
			let cb = (phase) => write_job_state(job_path, { id: job_id, kind, status: 'running', phase, started, finished: null, result: null, error: null });
			let res = pkg.apply_component(params.component || '', params.op || '', st_mod, job_id, cb);
			write_job_state(job_path, { id: job_id, kind, status: res?.ok ? 'done' : 'failed', phase: 'done', started, finished: time(), result: res, error: res?.ok ? null : (res?.error || 'Package operation failed') });
			if (res?.rpcd_reload === true)
				system('(sleep 1; /etc/init.d/rpcd reload >/dev/null 2>&1) </dev/null >/dev/null 2>&1 &');
		}
		else if (kind == 'packages_apply_all') {
			let pkg = load('packages');
			let cb = (phase) => write_job_state(job_path, { id: job_id, kind, status: 'running', phase, started, finished: null, result: null, error: null });
			let res = pkg.apply_all(st_mod, job_id, cb);
			write_job_state(job_path, { id: job_id, kind, status: (res?.ok || res?.partial) ? 'done' : 'failed', phase: 'done', started, finished: time(), result: res, error: res?.ok ? null : (res?.error || 'Stack update failed') });
			if (res?.rpcd_reload === true)
				system('(sleep 1; /etc/init.d/rpcd reload >/dev/null 2>&1) </dev/null >/dev/null 2>&1 &');
		}
		else if (kind == 'install_socket_module') {
			let pkg = load('packages');
			let cb = (phase) => write_job_state(job_path, { id: job_id, kind, status: 'running', phase, started, finished: null, result: null, error: null });
			let res = pkg.install_socket_module(st_mod, job_id, cb);
			write_job_state(job_path, { id: job_id, kind, status: res?.ok ? 'done' : 'failed', phase: 'done', started, finished: time(), result: res, error: res?.ok ? null : (res?.error || 'Package installation failed') });
		}
		else {
			write_job_state(job_path, { id: job_id, kind, status: 'failed', started, finished: time(), error: `unknown job kind: ${kind}` });
		}
	}
	catch (e) {
		let err_msg = `${e}`;
		try {
			let red = load('redact');
			let cfg = st_mod.load_config();
			let extra = [];
			if (type(params?.draft?.url) == 'string') push(extra, params.draft.url);
			if (type(params?.draft?.hwid) == 'string') push(extra, params.draft.hwid);
			if (type(params?.params) == 'string') red.collect_item_secrets({ awg_params: params.params }, extra);
			err_msg = red.redact_text(err_msg, red.collect_config_secrets(cfg, `${RUN}/bridge.secret`, extra));
		} catch (e2) {}
		write_job_state(job_path, { id: job_id, kind, status: 'failed', started, finished: time(), error: err_msg });
	}
	fs.unlink(req_path);
	fs.unlink(pid_path);
	fs.unlink(cancel_path);
	fs.unlink(child_path);
	exit(0);
}

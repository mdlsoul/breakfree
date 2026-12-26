// On-demand single-node tunnel & multi-source egress region prober for breakfree.
// Queries Cloudflare, MaxMind/IP-Geo, and Google/YouTube in parallel over an
// ephemeral local SOCKS5 instance (or direct WAN) without touching live traffic.

'use strict';

import * as fs from 'fs';

const LIB = getenv('BREAKFREE_LIB') || '/usr/share/breakfree';
const RUN = getenv('BREAKFREE_RUN') || '/var/run/breakfree';
const PID = fs.readlink('/proc/self') || `${time()}`;
const load = loadfile(`${LIB}/load.uc`)();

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
	return `curl -gs --http0.9 --connect-timeout 3 --max-time 3 -o /dev/null -w '%{time_connect} %{exitcode}' -- ${url} 2>/dev/null | ` +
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
		return { ok: false, core: pg.core, error: sanitize_err(et, 'Core failed to start') };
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
	let node_map = {};
	for (let n in cfg.nodes)
		if (n.enabled == '1') node_map[n.id] = n;
	if (node?.id && !node_map[node.id])
		node_map[node.id] = node;
	let tunnels = st_mod.awg.open_for([ node ], node_map, listen, st_mod.processes(), {
		auto_wait: opts.auto_wait === true,
		cancelled: () => opts.cancel_path != null && fs.stat(opts.cancel_path) != null,
		on_start: (awg) => track_child(opts.child_path, { awg })
	});
	let res = tunnels.error(node) ? { ok: false, error: tunnels.error(node) } : run_with_socks(node, node_map, cfg, listen, caps, socks_port, st_mod, cb, opts);
	tunnels.stop();
	return res;
}

// Fast single-node or kernel-interface latency test: urltest (default), tcp, or icmp.
function test_node(target, method, st_mod, opts) {
	opts ??= {};
	let m = (method in [ 'urltest', 'tcp', 'icmp' ]) ? method : 'urltest';
	let test_url = opts.test_url || 'https://www.gstatic.com/generate_204';
	let cfg = st_mod.load_config();
	let listen = st_mod.dns.detect().direct_dns || { host: '127.0.0.1', port: 53 };

	// Support testing a system kernel interface (iface:awg0, iface:wg0)
	let ifn = st_mod.core.parse_iface_dest(target);
	if (ifn) {
		if (!fs.stat(`/sys/class/net/${ifn}`))
			return { ok: false, target, method: m, error: `interface ${ifn} not found` };
		let r = run_sh(`curl -sS -o /dev/null --interface ${st_mod.shell_quote(ifn)} --max-time 4 -w '%{http_code} %{time_total}' ${st_mod.shell_quote(test_url)}`);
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

	let host = st_mod.core.effective_node_host(node);
	let port = +node.port;

	if (m == 'tcp' || m == 'icmp') {
		if (m == 'tcp' && (node.protocol in [ 'hysteria2', 'tuic', 'wireguard', 'amneziawg' ])) {
			return {
				ok: false,
				unsupported: true,
				target,
				node: node.name || node.id,
				method: 'tcp',
				error: 'UDP-only protocol (use URLTest or ICMP)'
			};
		}
		if (!host)
			return { ok: false, target, node: node.name || node.id, method: m, error: 'missing server address' };

		let target_ip = st_mod.match.is_ip_or_cidr(host) ? host : (st_mod.dnscrypt_query(host, listen.host, listen.port).addresses[0] ?? null);
		if (!target_ip)
			return { ok: false, target, node: node.name || node.id, method: m, error: 'DNS resolution failed' };

		if (m == 'icmp') {
			let r = run_sh(`ping -c 1 -W 2 ${st_mod.shell_quote(target_ip)}`);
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

		// Raw TCP 3-way handshake timing via ucode-mod-socket (never sends HTTP GET to TLS ports)
		if (!port)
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

	// Default: URLTest through ephemeral proxy core (verifies real tunnel + credentials!)
	let q_url = st_mod.shell_quote(test_url);
	let ep = with_ephemeral_socks(node, st_mod, (ctx) => {
		let r = run_sh(`curl -sS --max-time 8 --socks5-hostname 127.0.0.1:${ctx.port} -w '%{http_code} %{time_starttransfer}\\n' -o /dev/null -- ${q_url}`);
		let lines = filter(split(trim(r.out), '\n'), (l) => trim(l) != '');
		let last_line = length(lines) ? trim(lines[length(lines) - 1]) : '';
		let pm = match(last_line, /^([0-9]{3})[ \t]+([0-9.]+)/);
		let code = pm ? +pm[1] : 0;
		let rtt = pm ? int((+pm[2]) * 1000) : null;
		let ok = (r.code == 0 && code >= 200 && code < 400);
		return {
			ok,
			target,
			node: node.name || node.id,
			method: 'urltest',
			core: ctx.core,
			http_code: code || null,
			rtt_ms: ok ? rtt : null,
			error: ok ? null : (code ? `HTTP ${code}` : 'Timeout')
		};
	}, { cfg, listen, auto_wait: opts.auto_wait === true, cancel_path: opts.cancel_path, child_path: opts.child_path });
	if (!ep || ep.target == null) {
		return {
			ok: false,
			unsupported: ep?.unsupported === true,
			target,
			node: node.name || node.id,
			method: 'urltest',
			core: ep?.core || null,
			error: ep?.error || 'Core failed to start'
		};
	}
	return ep;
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

// Fast batched multi-node latency tester:
// - URLTest: launches 1 ephemeral core process per chunk of up to 80 nodes (single authenticated
//   SOCKS5 inbound) and probes 16 nodes in parallel via curl, streaming live results into job_path.
// - TCP / ICMP: resolves unique hostnames once and probes 16 targets in parallel.
function batch_test_nodes(targets, method, st_mod, opts) {
	opts ??= {};
	let m = (method in [ 'urltest', 'tcp', 'icmp' ]) ? method : 'urltest';
	let test_url = opts.test_url || 'https://www.gstatic.com/generate_204';
	let job_path = opts.job_path || null;
	let cancel_path = opts.cancel_path || null;
	let child_path = opts.child_path || null;
	let job_id = opts.job_id || null;
	let started = opts.started || time();

	let set_child = (info) => track_child(child_path, info);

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
	let done = 0;
	let total = length(target_list);
	let cancelled = () => (cancel_path != null && fs.stat(cancel_path) != null);
	let flush_job = (status, err) => {
		if (!job_path) return;
		write_job_state(job_path, {
			id: job_id,
			kind: 'batch_test',
			method: m,
			status,
			started,
			finished: (status == 'running') ? null : time(),
			done,
			total,
			results,
			error: err || null
		});
	};

	flush_job('running', null);

	// 1. Handle kernel interfaces (iface:*) directly
	let node_targets = [];
	for (let t in target_list) {
		if (cancelled()) { flush_job('cancelled', null); return { ok: false, cancelled: true, results }; }
		if (st_mod.core.parse_iface_dest(t)) {
			results[t] = test_node(t, m, st_mod, { test_url });
			done++;
			flush_job('running', null);
		}
		else if (node_map[t]) {
			push(node_targets, node_map[t]);
		}
		else {
			results[t] = { ok: false, target: t, method: m, error: 'node not found' };
			done++;
		}
	}

	if (m == 'tcp' || m == 'icmp') {
		// Deduplicate DNS lookups across all selected nodes
		let dns_cache = {};
		let pending = [];
		for (let n in node_targets) {
			if (cancelled()) { flush_job('cancelled', null); return { ok: false, cancelled: true, results }; }
			if (m == 'tcp' && (n.protocol in [ 'hysteria2', 'tuic', 'wireguard', 'amneziawg' ])) {
				results[n.id] = { ok: false, unsupported: true, target: n.id, node: n.name || n.id, method: 'tcp', error: 'UDP-only protocol (use URLTest or ICMP)' };
				done++;
				continue;
			}
			let host = st_mod.core.effective_node_host(n);
			let port = +n.port;
			if (!host || (m == 'tcp' && !port)) {
				results[n.id] = { ok: false, target: n.id, node: n.name || n.id, method: m, error: !host ? 'missing server address' : 'missing port' };
				done++;
				continue;
			}
			let ip = null;
			if (st_mod.match.is_ip_or_cidr(host)) {
				ip = host;
			}
			else {
				if (!(host in dns_cache))
					dns_cache[host] = st_mod.dnscrypt_query(host, listen.host, listen.port).addresses[0] ?? null;
				ip = dns_cache[host];
			}
			if (!ip) {
				results[n.id] = { ok: false, target: n.id, node: n.name || n.id, method: m, error: 'DNS resolution failed' };
				done++;
				continue;
			}
			push(pending, { node: n, ip, port });
		}
		flush_job('running', null);

		// Probe in parallel sub-batches of 16
		let batch_sz = 16;
		for (let off = 0; off < length(pending); off += batch_sz) {
			if (cancelled()) { flush_job('cancelled', null); return { ok: false, cancelled: true, results }; }
			let slice_items = slice(pending, off, off + batch_sz);
			let work = `/tmp/bf-bprobe-${PID}-${off}`;
			fs.mkdir(work, 0o700);
			set_child({ work_dir: work });
			let qwork = st_mod.shell_quote(work);
			let lines = [];
			for (let it in slice_items) {
				let nid = it.node.id;
				let qip = st_mod.shell_quote(it.ip);
				let qf = st_mod.shell_quote(`${work}/${nid}.res`);
				if (m == 'icmp') {
					push(lines, `( out=$(ping -c 1 -W 2 ${qip} 2>&1); rc=$?; printf '%d\\n%s\\n' "$rc" "$out" > ${qf} ) &`);
				}
				else {
					let ucode_probe = `let s = require("socket"); let t0 = clock(true); let c = s.connect(ARGV[0], +ARGV[1], { socktype: s.SOCK_STREAM }, 3000); let t1 = clock(true); let rtt = ((t1[0]-t0[0])*1000)+int((t1[1]-t0[1])/1000000); if (rtt < 1) rtt = 1; if (c) { c.close(); printf("OK %d\\n", rtt); } else { printf("ERR %s\\n", s.error() || "Timeout"); }`;
					push(lines, `( ucode -e ${st_mod.shell_quote(ucode_probe)} -- ${qip} ${it.port} > ${qf} 2>/dev/null || { ${curl_tcp_cmd(it.ip, it.port, st_mod)}; } > ${qf} ) &`);
				}
			}
			push(lines, 'wait');
			run_sh(join('\n', lines));

			for (let it in slice_items) {
				let n = it.node;
				let txt = trim(fs.readfile(`${work}/${n.id}.res`) || '');
				if (m == 'icmp') {
					let lns = split(txt, '\n');
					let rc = +(lns[0] ?? '1');
					let tm = match(txt, /time=([0-9.]+)[ \t]*ms/);
					results[n.id] = {
						ok: rc == 0,
						target: n.id,
						node: n.name || n.id,
						method: 'icmp',
						rtt_ms: (rc == 0 && tm) ? int((+tm[1]) + 0.5) : null,
						error: rc == 0 ? null : 'Timeout'
					};
				}
				else {
					let om = match(txt, /^OK[ \t]+([0-9]+)/);
					if (om) {
						results[n.id] = { ok: true, target: n.id, node: n.name || n.id, method: 'tcp', rtt_ms: +om[1], error: null };
					}
					else {
						let em = match(txt, /^ERR[ \t]+(.+)/);
						let err_str = em ? trim(em[1]) : 'Timeout';
						if (match(lc(err_str), /timed? ?out|again|in progress/)) err_str = 'Timeout';
						results[n.id] = { ok: false, target: n.id, node: n.name || n.id, method: 'tcp', rtt_ms: null, error: err_str };
					}
				}
				done++;
			}
			run_sh(`rm -rf ${qwork}`);
			set_child(null);
			if (cancelled()) { flush_job('cancelled', null); return { ok: false, cancelled: true, results }; }
			flush_job('running', null);
		}
		flush_job('done', null);
		return { ok: true, done, total, results };
	}

	// URLTest mode: group nodes by compatible core (xray vs sing-box)
	let by_core = { xray: [], 'sing-box': [] };
	let pref = cfg.globals.core || 'auto';
	st_mod.awg.attach_running(cfg.nodes, st_mod.processes());
	for (let n in node_targets) {
		let c = pick_node_probe_core(n, caps, pref, st_mod);
		let via = st_mod.awg.is_awg(n) ? n : node_map[n.detour || ''];
		if (c && st_mod.awg.is_awg(via) && !via.awg) {
			// Its tunnel does not run: start it only for this node
			if (cancelled()) { flush_job('cancelled', null); return { ok: false, cancelled: true, results }; }
			results[n.id] = test_node(n.id, 'urltest', st_mod, { test_url, cancel_path, child_path });
			done++;
			flush_job('running', null);
			continue;
		}
		if (!c) {
			results[n.id] = { ok: false, unsupported: true, target: n.id, node: n.name || n.id, method: 'urltest', error: 'No compatible proxy core installed' };
			done++;
		}
		else {
			push(by_core[c], n);
		}
	}
	flush_job('running', null);

	let asset_dir = cfg.globals.v2ray_asset_dir || '/usr/share/v2ray';
	let q_url = st_mod.shell_quote(test_url);
	let chunk_sz = 80;
	let conc = 16;

	for (let cname in [ 'xray', 'sing-box' ]) {
		let group = by_core[cname];
		for (let c_off = 0; c_off < length(group); c_off += chunk_sz) {
			if (cancelled()) { flush_job('cancelled', null); return { ok: false, cancelled: true, results }; }
			let chunk = slice(group, c_off, c_off + chunk_sz);
			let socks_port = pick_free_port();
			let pass = rand_pass();
			let bgen = st_mod.core.generate_batch_probe_config(cname, chunk, socks_port, listen, caps, node_map, pass);

			for (let sk in (bgen.skipped || [])) {
				let n = node_map[sk.id];
				results[sk.id] = { ok: false, unsupported: !!sk.unsupported, target: sk.id, node: n?.name || sk.id, method: 'urltest', error: sk.error };
				done++;
			}
			if (bgen.error || !length(bgen.included || [])) {
				for (let n in chunk) {
					if (!results[n.id]) {
						results[n.id] = { ok: false, target: n.id, node: n.name || n.id, method: 'urltest', error: bgen.error || 'Batch build failed' };
						done++;
					}
				}
				flush_job('running', null);
				continue;
			}

			let tag = `bt-${PID}-${socks_port}`;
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
				? `XRAY_LOCATION_ASSET=${st_mod.shell_quote(asset_dir)} GOMEMLIMIT=48MiB start-stop-daemon -S -b -m -p ${st_mod.shell_quote(pid_path)} -x ${st_mod.shell_quote(bgen.bin)} -- run -config ${st_mod.shell_quote(cfg_path)} </dev/null >/dev/null 2>${st_mod.shell_quote(err_path)}`
				: `GOMEMLIMIT=48MiB start-stop-daemon -S -b -m -p ${st_mod.shell_quote(pid_path)} -x ${st_mod.shell_quote(bgen.bin)} -- run -c ${st_mod.shell_quote(cfg_path)} </dev/null >/dev/null 2>${st_mod.shell_quote(err_path)}`;
			system(launch);

			let ready = false;
			for (let i = 0; i < 100; i++) {
				if (cancelled()) { cleanup(); flush_job('cancelled', null); return { ok: false, cancelled: true, results }; }
				if (tcp_port_in_use(socks_port)) { ready = true; break; }
				let cp = trim(fs.readfile(pid_path) || '');
				// The PID file appears a moment after the start
				if (i > 4 && (!match(cp, /^[0-9]+$/) || !fs.stat(`/proc/${cp}`))) break;
				sleep(100);
			}

			if (!ready) {
				// One broken node in chunk prevented core startup; fall back to individual test_node so valid nodes still pass
				cleanup();
				for (let nid in bgen.included) {
					if (cancelled()) { flush_job('cancelled', null); return { ok: false, cancelled: true, results }; }
					results[nid] = test_node(nid, 'urltest', st_mod, { test_url, cancel_path, child_path });
					done++;
					flush_job('running', null);
				}
				continue;
			}

			// Run parallel curls in waves of `conc` against the single warm SOCKS5 inbound
			for (let w_off = 0; w_off < length(bgen.included); w_off += conc) {
				if (cancelled()) { cleanup(); flush_job('cancelled', null); return { ok: false, cancelled: true, results }; }
				let wave = slice(bgen.included, w_off, w_off + conc);
				let work = `/tmp/bf-burl-${PID}-${w_off}`;
				fs.mkdir(work, 0o700);
				set_child({ pid_path, cfg_path, err_path, work_dir: work });
				let qwork = st_mod.shell_quote(work);
				let lines = [];
				for (let nid in wave) {
					let qf = st_mod.shell_quote(`${work}/${nid}.res`);
					let qauth = st_mod.shell_quote(`${nid}:${pass}`);
					push(lines, `( curl -sS --max-time 6 --socks5-hostname 127.0.0.1:${socks_port} --proxy-user ${qauth} -w '%{http_code} %{time_starttransfer}\\n' -o /dev/null -- ${q_url} > ${qf} 2>/dev/null; echo "RC=$?" >> ${qf} ) &`);
				}
				push(lines, 'wait');
				run_sh(join('\n', lines));

				if (cancelled()) {
					run_sh(`rm -rf ${qwork}`);
					cleanup();
					flush_job('cancelled', null);
					return { ok: false, cancelled: true, results };
				}

				for (let nid in wave) {
					let n = node_map[nid];
					let txt = fs.readfile(`${work}/${nid}.res`) || '';
					let rcm = match(txt, /RC=([0-9]+)/);
					let crc = rcm ? +rcm[1] : 28;
					let pm = match(txt, /^([0-9]{3})[ \t]+([0-9.]+)/);
					let code = pm ? +pm[1] : 0;
					let rtt = pm ? int((+pm[2]) * 1000) : null;
					let ok = (crc == 0 && code >= 200 && code < 400);
					results[nid] = {
						ok,
						target: nid,
						node: n?.name || nid,
						method: 'urltest',
						core: cname,
						http_code: code || null,
						rtt_ms: ok ? (rtt < 1 ? 1 : rtt) : null,
						error: ok ? null : (code ? `HTTP ${code}` : 'Timeout')
					};
					done++;
				}
				run_sh(`rm -rf ${qwork}`);
				flush_job('running', null);
			}

			cleanup();
		}
	}

	flush_job('done', null);
	return { ok: true, done, total, results };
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
		parse_cloudflare, parse_maxmind, parse_google_yt, summarize_regions,
		build_geo_curl_script, with_ephemeral_socks, probe_egress, test_node, batch_test_nodes, test_balancer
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
			let res = sub.update_subscription(params.id || '', { apply: params.apply !== false, cancel_path, child_path });
			// A cancel that came after the download is too late: the new nodes are saved
			let is_canc = !res?.ok && fs.stat(cancel_path) != null;
			write_job_state(job_path, { id: job_id, kind, status: is_canc ? 'cancelled' : (res?.ok ? 'done' : 'failed'), started, finished: time(), result: is_canc ? null : res, error: is_canc ? null : (res?.ok ? null : (res?.error || 'update failed')) });
		}
		else if (kind == 'preview_subscription') {
			let sub = load('subscribe');
			let res = sub.preview_subscription(params.id || '', params.draft || {}, { force_fetch: params.force_fetch === true, cancel_path, child_path });
			let is_canc = fs.stat(cancel_path) != null;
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

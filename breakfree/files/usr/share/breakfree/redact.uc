// Strict secret redaction for UCI configs, generated core JSON, logs, and diagnostic bundles.

'use strict';

const SECRET_KEYS = {
	password: true,
	passwd: true,
	pass: true,
	username: true,
	user: true,
	auth: true,
	auth_str: true,
	uuid: true,
	id: true,
	privateKey: true,
	privatekey: true,
	private_key: true,
	secretKey: true,
	secretkey: true,
	preSharedKey: true,
	presharedkey: true,
	pre_shared_key: true,
	wg_private_key: true,
	wg_preshared_key: true,
	awg_params: true,
	wg_public_key: true,
	reality_private_key: true,
	publicKey: true,
	publickey: true,
	public_key: true,
	reality_pbk: true,
	shortId: true,
	shortid: true,
	short_id: true,
	shortIds: true,
	shortids: true,
	reality_sid: true,
	reality_short_ids: true,
	obfs_password: true,
	hysteria2_auth_password: true,
	token: true,
	secret: true,
	ws_path: true,
	xhttp_path: true,
	subscription_url: true,
	url: true,
	authorization: true,
	'proxy-authorization': true,
	cookie: true,
	'set-cookie': true,
	'x-api-key': true,
	'api-key': true,
	apikey: true,
	'x-auth-token': true,
	'x-token': true,
	decryption: true,
	encryption: true,
	vless_decryption: true,
	vless_encryption: true,
	mldsa65seed: true,
	mldsa65_seed: true,
	reality_mldsa65_seed: true,
	mldsa65verify: true,
	mldsa65_verify: true,
	reality_mldsa65_verify: true,
	reality_pqv: true,
	echconfiglist: true,
	ech_config: true,
	spiderx: true,
	reality_spx: true,
	ss_plugin_opts: true,
	plugin_opts: true,
	xhttp_extra: true,
	http_headers: true,
	extra_headers: true,
	hwid: true,
	x_hwid: true,
	'x-hwid': true
};

const REDACTED = '[REDACTED]';

function is_private_dns_path(path) {
	if (type(path) != 'string') return false;
	let p = trim(path);
	return p != '' && p != '/' && p != '/dns-query';
}

function redact_dns_url(s) {
	if (type(s) != 'string') return s;
	return replace(s, /((https|h3):\/\/[^\/ \t\r\n'"]+)(\/[^ \t\r\n'"]+)/gi, (full, base, sch, path) => {
		if (lc(path) == '/dns-query' || path == '/')
			return full;
		return `${base}/${REDACTED}`;
	});
}

function redact_value(val) {
	if (type(val) == 'array')
		return map(val, () => REDACTED);
	return REDACTED;
}

function redact_json(obj, parent_key) {
	if (type(obj) == 'array')
		return map(obj, (v) => redact_json(v, parent_key));
	if (type(obj) != 'object' || obj == null)
		return obj;

	let out = {};
	for (let k, v in obj) {
		let lk = lc(k);
		// Special case: 'id' is only a secret inside VLESS/VMess users/clients arrays
		let is_secret = SECRET_KEYS[k] || SECRET_KEYS[lk];
		if (lk == 'id' && !(parent_key in [ 'users', 'clients', 'vnext', 'settings' ]))
			is_secret = false;
		if ((lk == 'encryption' || lk == 'decryption') && v == 'none')
			is_secret = false;
		if (lk == 'url' && parent_key != 'subscription' && parent_key != 'subscriptions')
			is_secret = false;
		if (lk == 'path' && (parent_key in [ 'wssettings', 'xhttpsettings', 'httpupgradesettings', 'transport', 'request', 'outbounds' ])) {
			if (type(v) == 'string' && v != '' && v != '/')
				is_secret = true;
			else if (type(v) == 'array') {
				out[k] = map(v, (it) => (type(it) == 'string' && it != '' && it != '/') ? REDACTED : it);
				continue;
			}
		}
		if ((lk == 'ws_path' || lk == 'xhttp_path' || lk == 'spiderx' || lk == 'reality_spx') && v == '/')
			is_secret = false;
		if (lk == 'config' && parent_key == 'ech')
			is_secret = true;
		if (lk == 'extra' && parent_key == 'xhttpsettings')
			is_secret = true;
		if ((lk == 'path' || lk == 'address') && type(v) == 'string' && !is_secret) {
			if (lk == 'path' && is_private_dns_path(v) && (parent_key in [ 'servers', 'dns' ]))
				is_secret = true;
			else if (lk == 'address' && match(v, /^(https|h3):\/\//i)) {
				out[k] = redact_dns_url(v);
				continue;
			}
		}

		if (parent_key == 'headers' && !(lk in [ 'content-type', 'accept', 'accept-encoding', 'user-agent' ]))
			is_secret = true;
		if (is_secret && v != null && v != '')
			out[k] = redact_value(v);
		else
			out[k] = redact_json(v, lk);
	}
	return out;
}

function redact_macs(text) {
	if (type(text) != 'string' || index(text, ':') < 0)
		return text;
	return replace(text, /[0-9a-zA-Z]*(:[0-9a-zA-Z]*){5,}/g, (tok) => {
		let m = match(tok, /^([0-9a-zA-Z]*[g-zG-Z][0-9a-zA-Z]*:)?(([0-9a-f]{2}:){5}[0-9a-f]{2})(:?)$/i);
		return m ? `${m[1] || ''}[MAC]${m[4] || ''}` : tok;
	});
}

function redact_text(text, literals) {
	if (type(text) != 'string')
		return '';
	let out = text;

	// Strip embedded credentials from share/HTTP URLs (scheme://user:pass@host)
	out = replace(out, /([a-z][a-z0-9+.-]*:\/\/)([^\/ \t\r\n@]+)@/gi, `$1${REDACTED}@`);
	// Strip common query params carrying secrets
	out = replace(out, /([?&](pbk|sid|pqv|spx|ech|encryption|password|pass|uuid|auth|token|obfs-password|extra)=)([^& \t\r\n'"]+)/gi, `$1${REDACTED}`);
	// Strip HTTP HWID headers if echoed in debug output or errors
	out = replace(out, /(x-hwid[ \t]*:[ \t]*)([^\r\n]+)/gi, `$1${REDACTED}`);
	// Strip JSON key-value secrets in log/config lines
	out = replace(out, /("(password|passwd|pass|username|user|auth|auth_str|uuid|id|privateKey|private_key|secretKey|preSharedKey|pre_shared_key|publicKey|public_key|shortId|short_id|shortIds|obfs_password|ws_path|xhttp_path|token|secret|decryption|encryption|mldsa65Seed|mldsa65Verify|echConfigList|spiderX|plugin_opts|hwid|x-hwid|x_hwid)"[ \t]*:[ \t]*")([^"]+)(")/gi, `$1${REDACTED}$4`);

	// Exact literal scrub for every configured secret value (longest first so shorter tokens never break longer matches)
	// Only those in the text: a subscription brings thousands, and sorting and replacing them all is slow
	let lits = filter(literals ?? [], (s) => type(s) == 'string' && length(s) >= 4 && index(out, s) >= 0);
	sort(lits, (a, b) => length(b) - length(a));
	for (let s in lits)
		out = replace(out, s, REDACTED);
	return redact_macs(out);
}

// Logs may still hold credentials that are no longer in the config, so the literal scrub misses them.
// Drop everything that looks like one: UUIDs and the path and query of any URL.
function redact_log_text(text, literals) {
	let out = redact_text(text, literals);
	out = replace(out, /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, REDACTED);
	return replace(out, /([a-z][a-z0-9+.-]*:\/\/[^\/?# \t\r\n'"]+)[\/?#][^ \t\r\n'"]+/gi, `$1/${REDACTED}`);
}

function collect_json_secrets(obj, out, parent_key) {
	if (type(obj) == 'array') {
		for (let v in obj) collect_json_secrets(v, out, parent_key);
		return;
	}
	if (type(obj) != 'object' || obj == null)
		return;
	for (let k, v in obj) {
		let lk = lc(k);
		let is_secret = SECRET_KEYS[k] || SECRET_KEYS[lk];
		if (lk == 'id' && !(parent_key in [ 'users', 'clients', 'vnext', 'settings' ]))
			is_secret = false;
		if ((lk == 'encryption' || lk == 'decryption') && v == 'none')
			is_secret = false;
		if (lk == 'url')
			is_secret = false;
		if (is_secret) {
			if (type(v) == 'string' && length(v) >= 4)
				push(out, v);
			else if (type(v) == 'array') {
				for (let it in v)
					if (type(it) == 'string' && length(it) >= 4)
						push(out, it);
			}
		}
		else {
			collect_json_secrets(v, out, lk);
		}
	}
}

function redact_uci_text(text) {
	if (type(text) != 'string')
		return '';
	let lines = split(text, '\n');
	let out = [];
	let in_custom_quote = null;

	for (let line in lines) {
		if (in_custom_quote != null) {
			let stripped = (in_custom_quote == "'")
				? replace(line, /'\\''/g, '')
				: replace(line, /\\./g, '');
			if (index(stripped, in_custom_quote) >= 0)
				in_custom_quote = null;
			continue;
		}
		let m = match(line, /^([ \t]*(option|list)[ \t]+)([A-Za-z0-9_]+)([ \t]+)(.+)$/);
		if (m) {
			let key = lc(m[3]);
			if (key == 'remote_dns' || key == 'dns_domain') {
				push(out, `${m[1]}${m[3]}${m[4]}${redact_dns_url(m[5])}`);
				continue;
			}
			if ((key == 'ws_path' || key == 'xhttp_path' || key == 'reality_spx') && match(trim(m[5]), /^['"]?\/?['"]?$/)) {
				push(out, line);
				continue;
			}
			if (key == 'custom_json' || key == 'awg_params' || SECRET_KEYS[m[3]] || SECRET_KEYS[key] || match(key, /(password|username|secret|token|private_key|preshared_key|reality_pbk|reality_sid|reality_short_ids|reality_spx|reality_pqv|mldsa65|vless_decryption|vless_encryption|ech_config|xhttp_extra|http_headers|extra_headers|ss_plugin_opts|uuid|subscription_url|ws_path|xhttp_path|hwid)/)) {
				let val = m[5];
				let q = substr(val, 0, 1);
				if (q == "'" || q == '"') {
					let rest = substr(val, 1);
					let stripped = (q == "'")
						? replace(rest, /'\\''/g, '')
						: replace(rest, /\\./g, '');
					if (index(stripped, q) < 0)
						in_custom_quote = q;
				}
				push(out, `${m[1]}${m[3]}${m[4]}'${REDACTED}'`);
				continue;
			}
		}
		push(out, line);
	}
	return join('\n', out);
}

const ITEM_SECRET_FIELDS = [
	'password', 'username', 'uuid', 'reality_pbk', 'reality_sid', 'reality_private_key', 'reality_short_ids',
	'reality_spx', 'reality_pqv', 'reality_mldsa65_seed', 'reality_mldsa65_verify',
	'vless_decryption', 'vless_encryption', 'ech_config', 'xhttp_extra', 'http_headers', 'extra_headers',
	'ss_plugin_opts', 'obfs_password', 'wg_private_key', 'wg_preshared_key', 'wg_public_key', 'awg_params', 'ws_path', 'xhttp_path', 'url', 'hwid'
];

function collect_all_json_strings(obj, out) {
	if (type(obj) == 'array') {
		for (let v in obj) collect_all_json_strings(v, out);
		return;
	}
	if (type(obj) == 'object' && obj != null) {
		for (let k, v in obj) collect_all_json_strings(v, out);
		return;
	}
	if (type(obj) == 'string' && length(obj) >= 4)
		push(out, obj);
}

function collect_item_secrets(item, list) {
	list ??= [];
	if (type(item) != 'object' || item == null)
		return list;
	for (let f in ITEM_SECRET_FIELDS) {
		let v = item[f];
		if ((f == 'ws_path' || f == 'xhttp_path' || f == 'reality_spx') && (v == '/' || v == '/dns-query'))
			continue;
		if ((f == 'vless_encryption' || f == 'vless_decryption') && v == 'none')
			continue;
		if (type(v) == 'string' && length(v) >= 4) {
			push(list, v);
			// Also collect individual whitespace-free / dot-delimited tokens for malformed-config errors (e.g. Xray echoing parts of invalid vless_decryption/ech_config)
			let tv = trim(v);
			if (tv != v && length(tv) >= 4) push(list, tv);
			if (f in [ 'xhttp_extra', 'http_headers', 'extra_headers' ]) {
				try { collect_all_json_strings(json(tv), list); } catch (e) {}
			}
			else if (f == 'ss_plugin_opts') {
				for (let seg in split(tv, ';')) {
					let eq = index(seg, '=');
					let sv = trim(eq >= 0 ? substr(seg, eq + 1) : seg);
					if (length(sv) >= 4 && !(lc(sv) in [ 'http', 'https', 'tls', 'true', 'false', 'none', 'auto', 'fast-open', 'websocket', 'grpc', 'mux', 'obfs', 'v2ray-plugin', 'obfs-local' ]))
						push(list, sv);
				}
			}
		}
		else if (type(v) == 'array') {
			for (let x in v)
				if (type(x) == 'string' && length(x) >= 4)
					push(list, x);
		}
	}
	// Parts of the AmneziaWG settings that identify a server or are keys
	for (let l in split(type(item.awg_params) == 'string' ? item.awg_params : '', '\n')) {
		let m = match(l, /^[ \t]*[A-Za-z0-9]+[ \t]*=[ \t]*(.*[^ \t\r])/);
		if (m && length(m[1]) >= 8) push(list, m[1]);
	}
	if (type(item.custom_json) == 'string' && trim(item.custom_json) != '') {
		try { collect_json_secrets(json(item.custom_json), list, ''); } catch (e) {}
	}
	return list;
}

function collect_config_secrets(cfg, bridge_secret_path, extra_literals) {
	let list = [];
	if (type(cfg) != 'object' || cfg == null)
		return list;
	for (let ex in (extra_literals ?? []))
		if (type(ex) == 'string' && length(ex) >= 4)
			push(list, ex);
	let fs_mod = null;
	try { fs_mod = require('fs'); } catch (e) {}
	let auto_hwid = fs_mod ? trim(fs_mod.readfile('/etc/breakfree/hwid') || '') : '';
	if (length(auto_hwid) >= 4)
		push(list, auto_hwid);
	for (let arr in [ cfg.nodes, cfg.servers, cfg.subscriptions ]) {
		for (let item in (arr ?? [])) {
			// Also redact proxy node server addresses, SNI, and Host headers so diagnostic archives never expose private VPN hosts
			if (arr == cfg.nodes) {
				for (let nf in [ 'address', 'sni', 'ws_host', 'xhttp_host' ]) {
					if (type(item[nf]) == 'string' && length(item[nf]) >= 4) {
						let a = trim(item[nf]);
						if (!(a in [ '127.0.0.1', '::1', '1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', 'localhost' ]) &&
							!match(a, /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|198\.51\.100\.|203\.0\.113\.|192\.0\.2\.)/))
							push(list, a);
					}
				}
			}
			collect_item_secrets(item, list);
		}
	}
	// Collect private DNS IDs/paths (e.g. NextDNS /abc123, ControlD /p2-id) from remote_dns & dns_domain
	let collect_dns_secret = (raw) => {
		if (type(raw) != 'string') return;
		for (let line in split(raw, '\n')) {
			let dm = match(line, /(https|h3):\/\/[^\/ \t\r\n]+(\/[^ \t\r\n]+)/i);
			if (dm && is_private_dns_path(dm[2])) {
				let seg = replace(dm[2], /^\//, '');
				if (length(seg) >= 4)
					push(list, seg);
			}
		}
	};
	collect_dns_secret(cfg.globals?.remote_dns);
	if (type(cfg.globals?.dns_domain) == 'array')
		for (let dd in cfg.globals.dns_domain) collect_dns_secret(dd);
	else
		collect_dns_secret(cfg.globals?.dns_domain);
	for (let id, u in (cfg.users ?? {})) {
		if (type(u?.name) == 'string' && length(u.name) >= 4) push(list, u.name);
		if (type(u?.password) == 'string' && length(u.password) >= 4) push(list, u.password);
		if (type(u?.uuid) == 'string' && length(u.uuid) >= 4) push(list, u.uuid);
	}
	if (type(bridge_secret_path) == 'string' && bridge_secret_path != '') {
		let raw = fs_mod ? fs_mod.readfile(bridge_secret_path) : null;
		if (raw) {
			try {
				let bs = json(raw);
				if (type(bs?.user) == 'string' && length(bs.user) >= 4) push(list, bs.user);
				if (type(bs?.pass) == 'string' && length(bs.pass) >= 4) push(list, bs.pass);
			}
			catch (e) {}
		}
	}
	return list;
}

return { REDACTED, SECRET_KEYS, redact_json, redact_uci_text, redact_log_text, redact_text, redact_macs, collect_json_secrets, collect_item_secrets, collect_config_secrets };

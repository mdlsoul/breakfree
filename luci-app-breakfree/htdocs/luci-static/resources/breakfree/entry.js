'use strict';
'require baseclass';

const DOMAIN_RE = /^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/;
const TAG_RE = /^[a-z0-9._!-]+(@[a-z0-9._!-]+)?$/;
const CIDR_V4_RE = /^([0-9]{1,3}\.){3}[0-9]{1,3}(\/[0-9]{1,2})?$/;
const CIDR_V6_RE = /^[0-9a-f:]+:[0-9a-f:]*(\/[0-9]{1,3})?$/;
const CANARIES = [ 'example.org', 'openwrt.org', 'kernel.org', 'wikipedia.org' ];

function isDomain(s) {
	return typeof s === 'string' && s.length > 0 && s.length <= 253 && DOMAIN_RE.test(s);
}

function isIpOrCidr(s) {
	if (typeof s !== 'string' || !s) return false;
	if (CIDR_V4_RE.test(s)) {
		const parts = s.split('/');
		if (parts.length === 2 && Number(parts[1]) > 32) return false;
		return parts[0].split('.').every((o) => Number(o) <= 255);
	}
	if (CIDR_V6_RE.test(s)) {
		const parts = s.split('/');
		if (parts.length === 2 && Number(parts[1]) > 128) return false;
		return true;
	}
	return false;
}

function validCharClass(p) {
	let i = 0;
	while (i < p.length) {
		const c = p[i];
		if (c === ']') return false;
		if (c !== '[') { i++; continue; }
		i++;
		if (i >= p.length || p[i] === ']') return false;
		let prev = null;
		let closed = false;
		while (i < p.length) {
			const ch = p[i];
			if (ch === ']') { closed = true; i++; break; }
			if (ch === '-') {
				if (prev === null || i + 1 >= p.length || p[i + 1] === ']') return false;
				const hi = p[i + 1];
				if (!/[a-z0-9._]/.test(hi) || prev.charCodeAt(0) > hi.charCodeAt(0)) return false;
				prev = null;
				i += 2;
				continue;
			}
			if (!/[a-z0-9._]/.test(ch)) return false;
			prev = ch;
			i++;
		}
		if (!closed) return false;
	}
	return true;
}

function globToRegExp(p) {
	let re = '';
	let inClass = false;
	for (let i = 0; i < p.length; i++) {
		const c = p[i];
		if (inClass) {
			inClass = (c !== ']');
			re += c;
		} else if (c === '[') {
			inClass = true;
			re += c;
		} else if (c === '*') {
			re += '.*';
		} else if (c === '?') {
			re += '.';
		} else if (/[a-z0-9_-]/.test(c)) {
			re += c;
		} else {
			re += '\\' + c;
		}
	}
	return new RegExp('^' + re + '$');
}

function matcher(p) {
	if (p.startsWith('=')) {
		const core = p.slice(1);
		return (n) => n === core;
	}
	const lead = p.startsWith('*');
	const trail = p.endsWith('*');
	if (lead && trail && p.length > 1) {
		const core = p.slice(1, -1);
		if (!/[*?[]/.test(core)) return (n) => n.indexOf(core) >= 0;
	} else if (trail && !lead) {
		const core = p.slice(0, -1);
		if (!/[*?[]/.test(core)) return (n) => n.startsWith(core);
	} else if (lead && !trail) {
		let core = p.slice(1);
		if (core.startsWith('.')) core = core.slice(1);
		if (!/[*?[]/.test(core)) return (n) => n === core || n.endsWith('.' + core);
	} else if (!/[*?[]/.test(p)) {
		return (n) => n === p || n.endsWith('.' + p);
	}
	const re = globToRegExp(p);
	return (n) => re.test(n);
}

function tooBroad(pat) {
	try {
		const m = matcher(pat);
		return CANARIES.filter(m).length >= 2;
	} catch (e) {
		return true;
	}
}

function classify(raw) {
	if (typeof raw !== 'string')
		return { kind: 'error', reason: 'not a string' };
	const line = raw.trim();
	if (!line || line.startsWith('#'))
		return { kind: 'skip' };

	const low = line.toLowerCase();
	const colon = low.indexOf(':');
	if (colon >= 0) {
		const pfx = low.slice(0, colon);
		const val = low.slice(colon + 1).trim();

		if (pfx === 'geosite')
			return TAG_RE.test(val) ? { kind: 'geosite', tag: val } : { kind: 'error', reason: 'invalid geosite tag' };
		if (pfx === 'geoip')
			return TAG_RE.test(val) ? { kind: 'geoip', tag: val } : { kind: 'error', reason: 'invalid geoip tag' };
		if (pfx === 'cidr' || pfx === 'ip')
			return isIpOrCidr(val) ? { kind: 'cidr', value: val } : { kind: 'error', reason: 'invalid IP or CIDR' };
		if (pfx === 'domain') {
			if (!isDomain(val)) return { kind: 'error', reason: 'invalid domain name' };
			if (tooBroad(val)) return { kind: 'error', reason: 'pattern is too broad' };
			return { kind: 'domain', value: val, dnscrypt: val };
		}
		if (pfx === 'full')
			return isDomain(val) ? { kind: 'full', value: val, dnscrypt: '=' + val } : { kind: 'error', reason: 'invalid domain name' };
		if ([ 'regexp', 'keyword', 'ext', 'rule-set', 'rs' ].includes(pfx))
			return { kind: 'error', reason: 'unsupported prefix "' + pfx + ':"' };
		if (isIpOrCidr(low))
			return { kind: 'cidr', value: low };
		return { kind: 'error', reason: 'unknown prefix "' + pfx + ':"' };
	}

	if (isIpOrCidr(low))
		return { kind: 'cidr', value: low };

	if (/[=*?[]/.test(low)) {
		if (!/^[=a-z0-9._*?[\]-]+$/.test(low))
			return { kind: 'error', reason: 'disallowed characters in pattern' };
		const eq = low.indexOf('=');
		if (eq > 0 || (eq === 0 && low.indexOf('=', 1) >= 0))
			return { kind: 'error', reason: '"=" is only valid as the first character' };
		if (!validCharClass(low))
			return { kind: 'error', reason: 'invalid character class [...]' };
		if (tooBroad(low))
			return { kind: 'error', reason: 'pattern is too broad' };
		return { kind: 'raw', dnscrypt: low };
	}

	if (!/^[a-z0-9._-]+$/.test(low))
		return { kind: 'error', reason: 'disallowed characters in entry' };

	const pat = '*' + low + '*';
	if (tooBroad(pat))
		return { kind: 'error', reason: 'pattern is too broad' };
	return { kind: 'substr', value: low, dnscrypt: pat };
}

function validateEntry(sectionId, value) {
	if (!value || !value.trim())
		return true;
	const r = classify(value);
	if (r.kind === 'error')
		return r.reason;
	return true;
}

const api = { isDomain, isIpOrCidr, classify, validateEntry };

if (typeof module !== 'undefined' && module.exports) {
	module.exports = api;
}

return (typeof baseclass !== 'undefined' && baseclass.extend) ? baseclass.extend(api) : api;

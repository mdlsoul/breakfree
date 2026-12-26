// Entry classification, dnscrypt-proxy pattern matching, canary match-all guard,
// and domain/rule lookup index for breakfree.

'use strict';

const DOMAIN_RE = /^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/;
const SECTION_RE = /^[A-Za-z0-9_]{1,64}$/;
const TAG_RE = /^[a-z0-9._!-]+(@[a-z0-9._!-]+)?$/;
const CIDR_V4_RE = /^([0-9]{1,3}\.){3}[0-9]{1,3}(\/[0-9]{1,2})?$/;
const CIDR_V6_RE = /^[0-9a-f:]+:[0-9a-f:]*(\/[0-9]{1,3})?$/;
const MATCHES_MAX = 20;
const CANARIES = [ 'example.org', 'openwrt.org', 'kernel.org', 'wikipedia.org' ];

function is_ip_or_cidr(s) {
	if (type(s) != 'string' || s == '')
		return false;
	if (match(s, CIDR_V4_RE) != null) {
		let parts = split(s, '/');
		if (length(parts) == 2 && (+parts[1] > 32))
			return false;
		for (let o in split(parts[0], '.'))
			if (+o > 255)
				return false;
		return true;
	}
	if (match(s, CIDR_V6_RE) != null) {
		let parts = split(s, '/');
		if (length(parts) == 2 && (+parts[1] > 128))
			return false;
		return true;
	}
	return false;
}

function is_domain(s) {
	return type(s) == 'string' && length(s) > 0 && length(s) <= 253 && !is_ip_or_cidr(s) && match(s, DOMAIN_RE) != null;
}

function is_section(s) {
	return type(s) == 'string' && match(s, SECTION_RE) != null;
}

function valid_char_class(p) {
	let i = 0;
	let len = length(p);

	while (i < len) {
		let c = substr(p, i, 1);

		if (c == ']')
			return false;
		if (c != '[') {
			i++;
			continue;
		}
		i++;
		if (i >= len || substr(p, i, 1) == ']')
			return false;
		let prev = null;
		let closed = false;
		while (i < len) {
			let ch = substr(p, i, 1);
			if (ch == ']') {
				closed = true;
				i++;
				break;
			}
			if (ch == '-') {
				if (prev == null || i + 1 >= len || substr(p, i + 1, 1) == ']')
					return false;
				let hi = substr(p, i + 1, 1);
				if (!match(hi, /[a-z0-9._]/) || ord(prev) > ord(hi))
					return false;
				prev = null;
				i += 2;
				continue;
			}
			if (!match(ch, /[a-z0-9._]/))
				return false;
			prev = ch;
			i++;
		}
		if (!closed)
			return false;
	}
	return true;
}

function glob_re(p) {
	let re = '';
	let in_class = false;

	for (let i = 0; i < length(p); i++) {
		let c = substr(p, i, 1);
		if (in_class) {
			in_class = (c != ']');
			re += c;
		}
		else if (c == '[') {
			in_class = true;
			re += c;
		}
		else if (c == '*')
			re += '.*';
		else if (c == '?')
			re += '.';
		else if (match(c, /[a-z0-9_-]/))
			re += c;
		else
			re += '\\' + c;
	}

	return regexp(`^${re}$`);
}

function matcher(p) {
	let lead = substr(p, 0, 1) == '*';
	let trail = substr(p, -1) == '*';
	let core = p;

	if (substr(p, 0, 1) == '=') {
		core = substr(p, 1);
		return (n) => n == core;
	}
	if (lead && trail && length(p) > 1) {
		core = substr(p, 1, length(p) - 2);
		if (!match(core, /[*?[]/))
			return (n) => index(n, core) >= 0;
	}
	else if (trail && !lead) {
		core = substr(p, 0, length(p) - 1);
		if (!match(core, /[*?[]/))
			return (n) => index(n, core) == 0;
	}
	else if (lead && !trail) {
		core = substr(p, 1);
		if (substr(core, 0, 1) == '.')
			core = substr(core, 1);
		if (!match(core, /[*?[]/))
			return (n) => n == core || substr(n, -(length(core) + 1)) == `.${core}`;
	}
	else if (!match(p, /[*?[]/)) {
		return (n) => n == p || substr(n, -(length(p) + 1)) == `.${p}`;
	}

	let re = glob_re(p);
	return (n) => match(n, re) != null;
}

function too_broad(pattern) {
	let m;
	try {
		m = matcher(pattern);
	}
	catch (e) {
		return true;
	}
	let hits = 0;
	for (let c in CANARIES)
		if (m(c))
			hits++;
	return hits >= 2;
}

// Classify one rule entry line.
// Returns:
//   { kind: 'skip' }
//   { kind: 'geosite', tag }
//   { kind: 'geoip', tag }
//   { kind: 'cidr', value }
//   { kind: 'domain', value, dnscrypt }
//   { kind: 'full', value, dnscrypt }
//   { kind: 'substr', value, dnscrypt }
//   { kind: 'raw', dnscrypt }
//   { kind: 'error', reason }
function classify(raw) {
	if (type(raw) != 'string')
		return { kind: 'error', reason: 'not a string' };

	let line = trim(raw);
	if (line == '' || substr(line, 0, 1) == '#')
		return { kind: 'skip' };

	let low = lc(line);
	let colon = index(low, ':');

	if (colon >= 0) {
		let pfx = substr(low, 0, colon);
		let val = trim(substr(low, colon + 1));

		if (pfx == 'geosite') {
			if (!match(val, TAG_RE))
				return { kind: 'error', reason: 'invalid geosite tag' };
			return { kind: 'geosite', tag: val };
		}
		if (pfx == 'geoip') {
			if (!match(val, TAG_RE))
				return { kind: 'error', reason: 'invalid geoip tag' };
			return { kind: 'geoip', tag: val };
		}
		if (pfx == 'cidr' || pfx == 'ip') {
			if (!is_ip_or_cidr(val))
				return { kind: 'error', reason: 'invalid IP or CIDR' };
			return { kind: 'cidr', value: val };
		}
		if (pfx == 'domain') {
			if (!is_domain(val))
				return { kind: 'error', reason: 'invalid domain name' };
			if (too_broad(val))
				return { kind: 'error', reason: 'pattern is too broad' };
			return { kind: 'domain', value: val, dnscrypt: val };
		}
		if (pfx == 'full') {
			if (!is_domain(val))
				return { kind: 'error', reason: 'invalid domain name' };
			return { kind: 'full', value: val, dnscrypt: `=${val}` };
		}
		if (pfx in [ 'regexp', 'keyword', 'ext', 'rule-set', 'rs' ])
			return { kind: 'error', reason: `unsupported prefix "${pfx}:"` };

		// Check if the whole string is an IPv6 CIDR (contains colons)
		if (is_ip_or_cidr(low))
			return { kind: 'cidr', value: low };

		return { kind: 'error', reason: `unknown prefix "${pfx}:"` };
	}

	if (is_ip_or_cidr(low))
		return { kind: 'cidr', value: low };

	if (match(low, regexp('[=*?[]'))) {
		if (!match(low, regexp('^[]=a-z0-9._*?[-]+$')))
			return { kind: 'error', reason: 'disallowed characters in pattern' };
		let eq = index(low, '=');
		if (eq > 0 || (eq == 0 && index(low, '=', 1) >= 0))
			return { kind: 'error', reason: '"=" is only valid as the first character' };
		if (!valid_char_class(low))
			return { kind: 'error', reason: 'invalid character class [...]' };
		if (too_broad(low))
			return { kind: 'error', reason: 'pattern is too broad' };
		return { kind: 'raw', value: low, dnscrypt: low };
	}

	if (!match(low, /^[a-z0-9._-]+$/))
		return { kind: 'error', reason: 'disallowed characters in entry' };

	let pat = `*${low}*`;
	if (too_broad(pat))
		return { kind: 'error', reason: 'pattern is too broad' };

	return { kind: 'substr', value: low, dnscrypt: pat };
}

// For lines of downloaded lists: rulelist.uc has checked them and wrote them with these prefixes. There can be
// tens of thousands, so they are not checked again.
function classify_list_line(line) {
	if (substr(line, 0, 7) == 'domain:') {
		let v = substr(line, 7);
		return { kind: 'domain', value: v, dnscrypt: v };
	}
	if (substr(line, 0, 3) == 'ip:')
		return { kind: 'cidr', value: substr(line, 3) };
	if (substr(line, 0, 5) == 'full:') {
		let v = substr(line, 5);
		return { kind: 'full', value: v, dnscrypt: `=${v}` };
	}
	return classify(line);
}

function pattern_index(list) {
	let idx = { exact: {}, suffix: {}, globs: [] };

	for (let i, p in list) {
		if (type(p) != 'string' || p == '')
			continue;
		if (!match(p, /[*?[]/)) {
			if (substr(p, 0, 1) == '=')
				push(idx.exact[substr(p, 1)] ??= [], i);
			else
				push(idx.suffix[p] ??= [], i);
			continue;
		}
		try {
			push(idx.globs, [ i, matcher(p) ]);
		}
		catch (e) {
			continue;
		}
	}
	return idx;
}

function index_hits(idx, name, first) {
	let out = [ ...(idx.exact[name] ?? []) ];

	for (let s = name; s != null; ) {
		for (let i in idx.suffix[s] ?? [])
			push(out, i);
		if (first && length(out))
			return out;
		let dot = index(s, '.');
		s = (dot < 0) ? null : substr(s, dot + 1);
	}

	for (let g in idx.globs) {
		if (g[1](name)) {
			push(out, g[0]);
			if (first)
				return out;
		}
	}

	return sort(out, (a, b) => a - b);
}

function allowed_pair(a) {
	return (type(a) == 'array') ? a : [ a, null ];
}

function prepare(input) {
	let rules = map(input?.rules ?? [], (r) => {
		let list = r.patterns ?? [];
		return {
			id: r.id,
			name: r.name,
			action: r.action,
			node: r.node,
			kill_switch: r.kill_switch,
			fakedns: r.fakedns,
			conditional: r.conditional == true,
			list,
			idx: pattern_index(map(list, (p) => p[0]))
		};
	});
	let allowed = map(input?.allowed ?? [], allowed_pair);
	return { rules, allowed, allowed_idx: pattern_index(map(allowed, (a) => a[0])) };
}

function match_prepared(name, prep, max) {
	let res = { name, rules: [], allowed_nodes: [], blocked: false, allowed_override: false };
	max ??= MATCHES_MAX;

	for (let r in prep.rules) {
		let hit = index_hits(r.idx, name);
		let found = [];
		for (let i in hit) {
			if (length(found) >= max)
				break;
			push(found, { pattern: r.list[i][0], source: r.list[i][1] });
		}
		if (length(hit))
			push(res.rules, {
				id: r.id,
				name: r.name,
				action: r.action,
				node: r.node,
				kill_switch: r.kill_switch,
				fakedns: r.fakedns,
				conditional: r.conditional == true,
				total: length(hit),
				matches: found
			});
	}

	let hits = index_hits(prep.allowed_idx, name);
	for (let i in hits)
		push(res.allowed_nodes, prep.allowed[i][1]);

	let ks_rules = filter(res.rules, (r) => r.kill_switch);
	res.allowed_override = length(ks_rules) > 0 && length(hits) > 0;
	res.blocked = length(ks_rules) > 0 && !length(hits);
	return res;
}

function match_rules(name, input, max) {
	return match_prepared(name, prepare(input), max);
}

function first_rules(names, input) {
	let keys = {};
	let res = {};

	for (let n in names) {
		push(keys[`=${n}`] ??= [], n);
		for (let s = n; s != null; ) {
			push(keys[s] ??= [], n);
			let dot = index(s, '.');
			s = (dot < 0) ? null : substr(s, dot + 1);
		}
	}

	for (let r in input?.rules ?? []) {
		for (let p in r.patterns ?? []) {
			let pat = p[0];
			if (keys[pat]) {
				for (let n in keys[pat])
					res[n] ??= r.name;
				continue;
			}
			if (!match(pat, /[*?[]/))
				continue;
			let m = null;
			try { m = matcher(pat); } catch (e) { continue; }
			for (let n in names)
				if (res[n] == null && m(n))
					res[n] = r.name;
		}
	}
	return res;
}

return {
	is_domain, is_section, is_ip_or_cidr, section_re: SECTION_RE,
	classify, classify_list_line, too_broad, glob_re, matcher, pattern_index, index_hits,
	prepare, match_prepared, match_rules, first_rules
};

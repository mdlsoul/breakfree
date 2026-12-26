'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require dom';
'require breakfree.common as bf';

const ZAPRET_PRESET_TEMPLATES = {
	tls_multisplit: [
		'--filter-tcp=443',
		'--lua-desync=multisplit:pos=1,midsld:seqovl=1'
	].join('\n'),
	tls_quic_split: [
		'--blob=quicfake:@/usr/share/nfqws2/fake/quic_initial_www_google_com.bin',
		'',
		'--filter-tcp=443',
		'--lua-desync=multisplit:pos=1,midsld:seqovl=1',
		'--new',
		'',
		'--filter-udp=443',
		'--filter-l7=quic',
		'--payload=quic_initial',
		'--lua-desync=fake:blob=quicfake:repeats=1'
	].join('\n'),
	tls_quic_messengers: [
		'--blob=stunbin:@/usr/share/nfqws2/fake/stun.bin',
		'--blob=quicfake:@/usr/share/nfqws2/fake/quic_initial_www_google_com.bin',
		'',
		'# Chats TCP 5222',
		'--filter-tcp=5222',
		'--payload=known,unknown',
		'--lua-desync=multisplit:pos=3,midsld,sld+1:seqovl=1:payload=all',
		'--new',
		'',
		'# HTTPS',
		'--filter-tcp=443,2053,2083,2087,2096,8443',
		'--lua-desync=fake:blob=stunbin:tcp_seq=0x80000000:repeats=1',
		'--lua-desync=multisplit:pos=1:seqovl=654:seqovl_pattern=stunbin',
		'--new',
		'',
		'# QUIC / HTTP3',
		'--filter-udp=443',
		'--filter-l7=quic',
		'--payload=quic_initial',
		'--lua-desync=fake:blob=quicfake:repeats=1',
		'--new',
		'',
		'# Calls: STUN/TURN',
		'--filter-udp=3478-3481,5349',
		'--payload=stun,unknown',
		'--out-range=<n2',
		'--lua-desync=send:ipfrag:ipfrag_pos_udp=8',
		'--lua-desync=drop',
		'--new',
		'',
		'# Calls: voice UDP',
		'--filter-udp=19294-19344,49152-65535',
		'--filter-l7=discord,stun',
		'--payload=discord_ip_discovery,stun',
		'--out-range=<n2',
		'--lua-desync=fake:blob=0x00000000:repeats=1'
	].join('\n')
};

const ZAPRET_MESSENGERS_TCP_PORTS = [ '443', '2053', '2083', '2087', '2096', '5222', '8443' ];
const ZAPRET_MESSENGERS_UDP_PORTS = [ '443', '3478-3481', '5349', '19294-19344', '49152-65535' ];

function mergePortTokens(currentStr, extras) {
	const cur = String(currentStr || '').trim();
	if (cur.toLowerCase() === 'all') return cur;
	const tokens = cur ? cur.split(',').map((t) => t.trim()).filter(Boolean) : [];
	const seen = new Set(tokens);
	for (const ex of extras) {
		if (!seen.has(ex)) {
			seen.add(ex);
			tokens.push(ex);
		}
	}
	return tokens.join(',');
}

const REMOTE_DNS_PROTOCOLS = [
	{ id: 'doh',  label: 'DoH',        singboxOnly: false, placeholder: 'https://1.1.1.1/dns-query' },
	{ id: 'tcp',  label: 'TCP',        singboxOnly: false, placeholder: 'tcp://1.1.1.1:53' },
	{ id: 'udp',  label: 'UDP',        singboxOnly: false, placeholder: 'udp://1.1.1.1:53' },
	{ id: 'tls',  label: 'DoT (TLS)',  singboxOnly: true,  placeholder: 'tls://1.1.1.1:853' },
	{ id: 'quic', label: 'DoQ (QUIC)', singboxOnly: true,  placeholder: 'quic://dns.adguard-dns.com:853' },
	{ id: 'h3',   label: 'DoH3 (HTTP/3)', singboxOnly: true, placeholder: 'h3://1.1.1.1/dns-query' }
];

const REMOTE_DNS_PROVIDERS = [
	{
		id: 'cloudflare', label: 'Cloudflare',
		endpoints: {
			doh: 'https://1.1.1.1/dns-query',
			tcp: 'tcp://1.1.1.1:53',
			udp: 'udp://1.1.1.1:53',
			tls: 'tls://1.1.1.1:853',
			h3:  'h3://1.1.1.1/dns-query'
		}
	},
	{
		id: 'quad9', label: 'Quad9',
		endpoints: {
			doh: 'https://9.9.9.9/dns-query',
			tcp: 'tcp://9.9.9.9:53',
			udp: 'udp://9.9.9.9:53',
			tls: 'tls://9.9.9.9:853'
		}
	},
	{
		id: 'google', label: 'Google',
		endpoints: {
			doh: 'https://8.8.8.8/dns-query',
			tcp: 'tcp://8.8.8.8:53',
			udp: 'udp://8.8.8.8:53',
			tls: 'tls://8.8.8.8:853',
			h3:  'h3://dns.google/dns-query'
		}
	},
	{
		id: 'adguard', label: 'AdGuard',
		endpoints: {
			doh:  'https://dns.adguard-dns.com/dns-query',
			tcp:  'tcp://94.140.14.14:53',
			udp:  'udp://94.140.14.14:53',
			tls:  'tls://dns.adguard-dns.com:853',
			quic: 'quic://dns.adguard-dns.com:853',
			h3:   'h3://dns.adguard-dns.com/dns-query'
		}
	},
	{
		id: 'opendns', label: 'OpenDNS',
		endpoints: {
			doh: 'https://doh.opendns.com/dns-query',
			tcp: 'tcp://208.67.222.222:53',
			udp: 'udp://208.67.222.222:53',
			tls: 'tls://dns.opendns.com:853'
		}
	}
];

function parseRemoteDns(val) {
	const s = String(val || '').trim();
	if (!s) return { proto: 'doh', provider: 'cloudflare', endpoint: 'https://1.1.1.1/dns-query' };
	let proto = 'udp';
	if (/^https:\/\//i.test(s)) proto = 'doh';
	else if (/^h3:\/\//i.test(s)) proto = 'h3';
	else if (/^tls:\/\//i.test(s)) proto = 'tls';
	else if (/^quic:\/\//i.test(s)) proto = 'quic';
	else if (/^tcp:\/\//i.test(s)) proto = 'tcp';
	else if (/^udp:\/\//i.test(s)) proto = 'udp';

	const norm = (proto === 'udp' && !/^udp:\/\//i.test(s))
		? ('udp://' + (s.includes(':') && !s.startsWith('[') && s.split(':').length === 2 ? s : (s.includes(':') ? `[${s}]:53` : `${s}:53`)))
		: s;

	for (const p of REMOTE_DNS_PROVIDERS) {
		const ep = p.endpoints[proto];
		if (ep && (ep.toLowerCase() === s.toLowerCase() || ep.toLowerCase() === norm.toLowerCase()))
			return { proto, provider: p.id, endpoint: s };
	}
	return { proto, provider: 'custom', endpoint: s };
}

function isValidHostOrIp(host) {
	if (!host || /\s/.test(host)) return false;
	if (/^\[[0-9a-fA-F:]+\]$/.test(host)) return host.includes(':');
	if (/^[0-9]{1,3}(\.[0-9]{1,3}){3}$/.test(host))
		return host.split('.').every((x) => Number(x) >= 0 && Number(x) <= 255);
	if (host.includes(':') && /^[0-9a-fA-F:]+$/.test(host)) return true;
	return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/i.test(host);
}

function isValidIpLiteral(ip) {
	if (!ip || ip.includes('/')) return false;
	if (/^[0-9]{1,3}(\.[0-9]{1,3}){3}$/.test(ip))
		return ip.split('.').every((x) => Number(x) >= 0 && Number(x) <= 255);
	return ip.includes(':') && /^[0-9a-fA-F:]+$/.test(ip);
}

function isValidDomainName(dom) {
	if (!dom || dom.length > 253) return false;
	return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/i.test(dom);
}

function validateDnsEndpoint(val, requiredProto) {
	const s = String(val || '').trim();
	if (!s) return _('Enter a DNS server address.');
	if (/\s/.test(s)) return _('DNS server address must not contain spaces.');
	let m;
	if ((m = s.match(/^(https|h3):\/\/([^/]+)(\/.*)?$/i))) {
		const sch = m[1].toLowerCase();
		if (requiredProto && ((sch === 'https' && requiredProto !== 'doh') || (sch === 'h3' && requiredProto !== 'h3')))
			return _('Address scheme does not match selected protocol.');
		const hp = m[2].match(/^(\[[0-9a-fA-F:]+\]|[^:]+)(?::([0-9]+))?$/);
		if (!hp || !isValidHostOrIp(hp[1])) return _('Invalid hostname or IP in DNS URL.');
		if (hp[2] && (Number(hp[2]) < 1 || Number(hp[2]) > 65535)) return _('DNS port must be between 1 and 65535.');
		return true;
	}
	if ((m = s.match(/^(tls|quic|tcp|udp):\/\/([^/]+)$/i))) {
		const sch = m[1].toLowerCase();
		if (requiredProto && sch !== requiredProto)
			return _('Address scheme does not match selected protocol.');
		const hp = m[2].match(/^(\[[0-9a-fA-F:]+\]|[^:]+)(?::([0-9]+))?$/);
		if (!hp || !isValidHostOrIp(hp[1])) return _('Invalid hostname or IP in DNS address.');
		if (hp[2] && (Number(hp[2]) < 1 || Number(hp[2]) > 65535)) return _('DNS port must be between 1 and 65535.');
		return true;
	}
	if (s.includes('://'))
		return _('Unsupported DNS scheme. Use https://, tcp://, udp://, tls://, quic://, or h3://.');
	if (requiredProto && requiredProto !== 'udp')
		return _('Include protocol prefix (e.g. %s://...).').format(requiredProto === 'doh' ? 'https' : requiredProto);
	const hp = s.match(/^(\[[0-9a-fA-F:]+\]|[^:]+)(?::([0-9]+))?$/);
	if (s.split(':').length >= 3 && isValidIpLiteral(s)) return true;
	if (!hp || !isValidHostOrIp(hp[1])) return _('Invalid DNS server IP or hostname.');
	if (hp[2] && (Number(hp[2]) < 1 || Number(hp[2]) > 65535)) return _('DNS port must be between 1 and 65535.');
	return true;
}

function validatePorts(sid, val) {
	if (!val) return true;
	const s = String(val).trim();
	if (!s) return true;
	if (s === 'all') return true;
	if (/\s/.test(s)) return _('Use comma-separated ports without spaces (e.g. 80,443,1000-2000).');
	if (!/^[0-9,:-]+$/.test(s)) return _('Only digits, commas, hyphens (-), and colons (:) are allowed.');
	const parts = s.split(',');
	for (const p of parts) {
		if (!p) return _('Remove empty comma-separated entries.');
		const m = p.match(/^([0-9]+)([-:]([0-9]+))?$/);
		if (!m) return _('Invalid port entry: %s').format(p);
		const a = Number(m[1]);
		const b = m[3] ? Number(m[3]) : a;
		if (a < 1 || b > 65535 || a > b)
			return _('Port range out of bounds (1-65535): %s').format(p);
	}
	return true;
}

function validateDnsDomainLines(sid, val) {
	const raw = String(val || '');
	const seen = {};
	const lines = raw.split('\n');
	for (let i = 0; i < lines.length; i++) {
		const s = lines[i].trim();
		if (!s || s.startsWith('#')) continue;
		const parts = s.split(/\s+/);
		if (parts.length < 2 || parts.length > 3)
			return _('Line %d: use "domain dns-server" (optional third token: direct or proxy).').format(i + 1);
		let dom = parts[0].toLowerCase();
		if (dom.startsWith('*.')) dom = dom.slice(2);
		if (!isValidDomainName(dom))
			return _('Line %d: invalid domain "%s".').format(i + 1, parts[0]);
		const epRes = validateDnsEndpoint(parts[1]);
		if (epRes !== true)
			return _('Line %d: %s').format(i + 1, epRes);
		if (parts.length === 3 && parts[2].toLowerCase() !== 'direct' && parts[2].toLowerCase() !== 'proxy')
			return _('Line %d: optional mode must be "direct" or "proxy".').format(i + 1);
		if (seen[dom] && seen[dom] !== parts[1])
			return _('Line %d: conflicting duplicate entry for "%s".').format(i + 1, dom);
		seen[dom] = parts[1];
	}
	return true;
}

function validateDnsHostLines(sid, val) {
	const raw = String(val || '');
	const seen = {};
	const lines = raw.split('\n');
	for (let i = 0; i < lines.length; i++) {
		const s = lines[i].trim();
		if (!s || s.startsWith('#')) continue;
		const parts = s.split(/\s+/);
		if (parts.length !== 2)
			return _('Line %d: use "hostname IP".').format(i + 1);
		const dom = parts[0].toLowerCase();
		if (!isValidDomainName(dom))
			return _('Line %d: invalid hostname "%s".').format(i + 1, parts[0]);
		if (!isValidIpLiteral(parts[1]))
			return _('Line %d: invalid IPv4 or IPv6 address "%s".').format(i + 1, parts[1]);
		if (seen[dom] && seen[dom] !== parts[1])
			return _('Line %d: conflicting duplicate IP for "%s".').format(i + 1, dom);
		seen[dom] = parts[1];
	}
	return true;
}

function fmtDate(epochSec) {
	if (!epochSec) return _('Never');
	const d = new Date(Number(epochSec) * 1000);
	if (isNaN(d.getTime())) return _('Unknown');
	const pad = (n) => (n < 10 ? '0' + n : String(n));
	return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function fmtDatStatus(info) {
	if (!info || !info.exists) return _('Not installed');
	return _('%s, updated %s').format(bf.fmtBytes(info.size), fmtDate(info.mtime));
}

function asLines(val) {
	if (Array.isArray(val)) return val.join('\n');
	return val ? String(val) : '';
}

function splitCleanLines(val) {
	return String(val || '').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
}

return view.extend({
	load: function() {
		bf.loadCss();
		return Promise.all([
			uci.load('breakfree'),
			bf.callStatus({ skipNodes: true }).catch(() => ({}))
		]);
	},

	render: function([ _uci, stData ]) {
		const live = stData?.live || {};
		const zapInstalled = Boolean(live.zapret?.installed);

		const TABS = [
			{ id: 'protection', label: _('Protection'), section: 'killswitch' },
			{ id: 'proxy',      label: _('Proxy'),      section: 'main' },
			{ id: 'dns',        label: _('DNS'),        section: 'main' },
			{ id: 'network',    label: _('Network'),    section: 'main' },
			{ id: 'geodata',    label: _('Geodata'),    section: 'main' },
			{ id: 'dpi',        label: 'Zapret2',  section: 'zapret' },
			{ id: 'updates',    label: _('Updates'),    section: 'main' }
		];
		const validTabIds = new Set(TABS.map((t) => t.id));
		const hashToTab = () => {
			const h = String(window.location.hash || '').replace(/^#/, '').toLowerCase();
			return validTabIds.has(h) ? h : 'protection';
		};
		let activeTab = hashToTab();

		// Registry mapping (sectionId, optionName) -> { tab, group, disclosure }
		const layoutReg = {};
		const regOpt = (secId, optName, tabId, opts) => {
			layoutReg[`${secId}:${optName}`] = { tab: tabId, ...(opts || {}) };
		};

		const m = new form.Map('breakfree', _('Settings'));

		// --- Effective engine helper for Remote DNS protocol availability ---
		const getAutoEngine = () => live.proxy?.engine_plan?.main_core || live.proxy?.core || null;
		let currentEngineMode = uci.get('breakfree', 'main', 'core') || 'auto';
		let remoteDnsWidgetSync = null;

		const getEffectiveEngine = () => {
			if (currentEngineMode === 'xray' || currentEngineMode === 'sing-box')
				return currentEngineMode;
			return getAutoEngine();
		};

		// ================================================================
		// 1. Protection (Kill switch) -> #protection
		// ================================================================
		const sProt = m.section(form.NamedSection, 'killswitch', 'killswitch');
		sProt.anonymous = true;

		let o = sProt.option(form.Flag, 'enabled', _('Enable IP leak protection'));
		o.description = _('Prevents protected traffic from leaking your real IP onto your direct internet connection if the proxy stops or reloads.');
		o.default = '1';
		o.rmempty = false;
		regOpt('killswitch', 'enabled', 'protection');

		const ksDocs = sProt.option(form.DummyValue, '_ks_docs', '\u00a0');
		ksDocs.cfgvalue = () => '';
		ksDocs.renderWidget = () => E('div', { 'class': 'bf-help' }, [
			bf.text(_('Devices and browsers must use the router DNS for IP leak protection to work reliably.') + ' '),
			E('a', { 'href': bf.killSwitchDocsUrl(), 'target': '_blank', 'rel': 'noopener noreferrer' }, [
				bf.text(_('Device & browser setup guide ↗'))
			])
		]);
		regOpt('killswitch', '_ks_docs', 'protection');

		o = sProt.option(form.ListValue, 'mode', _('Protection scope'));
		o.value('per_service', _('Selected services'));
		o.value('strict', _('All traffic'));
		o.description = _('Selected services: blocks only rules with "Block without proxy" enabled if the proxy stops. All traffic: blocks all forwarded LAN-to-WAN access whenever the proxy is stopped.');
		o.default = 'per_service';
		o.rmempty = false;
		o.retain = true;
		o.depends('enabled', '1');
		regOpt('killswitch', 'mode', 'protection');

		o = sProt.option(form.Flag, 'dns_intercept', _('Force LAN DNS through router'));
		o.description = _('Redirects client DNS queries on port 53 to the router so devices cannot bypass DNS rules.');
		o.default = '1';
		o.rmempty = false;
		regOpt('killswitch', 'dns_intercept', 'protection');

		o = sProt.option(form.Flag, 'fake_pool_guard', _('Block stale FakeDNS connections'));
		o.description = _('Drops forwarded traffic to FakeDNS addresses so cached proxy IPs cannot leak onto WAN.');
		o.default = '1';
		o.rmempty = false;
		o.retain = true;
		o.depends('enabled', '1');
		regOpt('killswitch', 'fake_pool_guard', 'protection', { group: 'prot_adv' });

		o = sProt.option(form.Flag, 'block_dot', _('Block Private DNS / DoT (port 853)'));
		o.description = _('Encourages phones and browsers to fall back to the router resolver. May affect devices set to strict Private DNS.');
		o.default = '1';
		o.rmempty = false;
		regOpt('killswitch', 'block_dot', 'protection', { group: 'prot_adv' });

		o = sProt.option(form.Flag, 'flush_conntrack', _('Reset active connections on reload'));
		o.description = _('Closes all connections through the router whenever the proxy restarts, including direct ones such as downloads and calls. Needed only if a connection opened before a rule change must not stay on its old route.');
		o.default = '0';
		o.rmempty = false;
		regOpt('killswitch', 'flush_conntrack', 'protection', { group: 'prot_adv' });

		// ================================================================
		// 2. Main section -> #proxy, #dns, #network, #geodata
		// ================================================================
		const sMain = m.section(form.NamedSection, 'main', 'globals');
		sMain.anonymous = true;

		// --- #proxy ---
		o = sMain.option(form.Flag, 'enabled', _('Enable proxy'));
		o.description = _('Enables transparent proxying on the router. When turned off, IP leak protection (DNS blocking), Zapret2, and inbound servers keep running.');
		o.default = '1';
		o.rmempty = false;
		regOpt('main', 'enabled', 'proxy');

		const coreOpt = sMain.option(form.ListValue, 'core', _('Proxy engine'));
		coreOpt.value('auto', _('Automatic'));
		coreOpt.value('xray', 'xray-core');
		coreOpt.value('sing-box', 'sing-box');
		coreOpt.description = _('Automatic chooses the main engine for your active nodes. If a node requires the other engine, breakfree starts it as an authenticated local bridge.');
		coreOpt.default = 'auto';
		coreOpt.rmempty = false;
		coreOpt.onchange = (ev, sid, val) => {
			currentEngineMode = val || 'auto';
			if (remoteDnsWidgetSync) remoteDnsWidgetSync();
		};
		regOpt('main', 'core', 'proxy');

		o = sMain.option(form.Value, 'tproxy_port', _('Transparent proxy port'));
		o.description = _('Local port where nftables redirects intercepted LAN traffic.');
		o.datatype = 'port';
		o.default = '12345';
		o.rmempty = false;
		regOpt('main', 'tproxy_port', 'proxy', { group: 'proxy_ports' });

		o = sMain.option(form.Value, 'dns_port', _('Internal DNS port'));
		o.description = _('Local port used by the proxy core internal DNS listener.');
		o.datatype = 'port';
		o.default = '1053';
		o.rmempty = false;
		regOpt('main', 'dns_port', 'proxy', { group: 'proxy_ports' });

		o = sMain.option(form.Value, 'socks_port', _('Local SOCKS5 port'));
		o.description = _('Local SOCKS5 listener exposed on the router for diagnostics or local tools.');
		o.datatype = 'port';
		o.default = '1080';
		o.rmempty = false;
		regOpt('main', 'socks_port', 'proxy', { group: 'proxy_ports' });

		// --- #dns: Group 1 — Remote DNS (top) ---
		const remoteDnsOpt = sMain.option(form.Value, 'remote_dns', _('Remote DNS server'));
		remoteDnsOpt.default = 'https://1.1.1.1/dns-query';
		remoteDnsOpt.rmempty = false;
		remoteDnsOpt.validate = (sid, val) => validateDnsEndpoint(val);
		remoteDnsOpt.renderWidget = function(section_id, option_index, cfgvalue) {
			const initVal = cfgvalue || 'https://1.1.1.1/dns-query';
			const parsed = parseRemoteDns(initVal);
			let selProto = parsed.proto;
			let selProv = parsed.provider;

			const hiddenInp = E('input', {
				'id': this.cbid(section_id),
				'type': 'hidden',
				'value': initVal
			});
			const protoSel = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Protocol') });
			const provSel = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Provider') });
			const customInp = E('input', {
				'type': 'text',
				'class': 'cbi-input-text bf-mono',
				'value': selProv === 'custom' ? initVal : '',
				'aria-label': _('Server address')
			});
			const customWrap = E('div', { 'class': 'bf-field', 'style': 'margin-top:8px;' }, [
				E('label', {}, [ bf.text(_('Server address')) ]),
				customInp
			]);
			const epPreview = E('div', { 'class': 'bf-meta bf-mono', 'style': 'margin-top:6px;' });
			const errEl = E('div', { 'class': 'bf-meta', 'style': 'color:var(--bf-bad);margin-top:4px;', 'hidden': 'hidden' });

			const updateErrUi = (val) => {
				const res = validateDnsEndpoint(val);
				const ok = (res === true);
				customInp.classList.toggle('cbi-input-invalid', !ok);
				errEl.textContent = ok ? '' : res;
				errEl.hidden = ok;
				return res;
			};

			const syncCanonical = (fireChange) => {
				let val;
				if (selProv === 'custom') {
					val = customInp.value.trim();
				}
				else {
					const pObj = REMOTE_DNS_PROVIDERS.find((p) => p.id === selProv);
					val = pObj?.endpoints?.[selProto] || customInp.value.trim();
				}
				hiddenInp.value = val;
				customWrap.hidden = (selProv !== 'custom');
				epPreview.hidden = (selProv === 'custom' || !val);
				epPreview.textContent = val;
				const protoMeta = REMOTE_DNS_PROTOCOLS.find((p) => p.id === selProto);
				customInp.placeholder = protoMeta?.placeholder || 'https://1.1.1.1/dns-query';
				updateErrUi(val);
				if (fireChange) {
					hiddenInp.dispatchEvent(new Event('change', { bubbles: true }));
					hiddenInp.dispatchEvent(new Event('input', { bubbles: true }));
				}
			};

			const renderOptions = () => {
				const eff = getEffectiveEngine();
				const allowSingboxOnly = (eff === 'sing-box');

				const visibleProtos = REMOTE_DNS_PROTOCOLS.filter((p) => !p.singboxOnly || allowSingboxOnly || p.id === selProto);
				dom.content(protoSel, visibleProtos.map((p) => E('option', {
					'value': p.id,
					'selected': p.id === selProto ? 'selected' : null
				}, [ bf.text(p.label) ])));

				const compatProvs = REMOTE_DNS_PROVIDERS.filter((p) => Boolean(p.endpoints[selProto]));
				if (selProv !== 'custom' && !compatProvs.some((p) => p.id === selProv)) {
					selProv = compatProvs.length ? compatProvs[0].id : 'custom';
				}
				dom.content(provSel, [
					...compatProvs.map((p) => E('option', {
						'value': p.id,
						'selected': p.id === selProv ? 'selected' : null
					}, [ bf.text(p.label) ])),
					E('option', {
						'value': 'custom',
						'selected': selProv === 'custom' ? 'selected' : null
					}, [ bf.text(_('Custom')) ])
				]);
				syncCanonical(false);
			};

			protoSel.addEventListener('change', () => {
				selProto = protoSel.value;
				const compatProvs = REMOTE_DNS_PROVIDERS.filter((p) => Boolean(p.endpoints[selProto]));
				if (selProv !== 'custom' && !compatProvs.some((p) => p.id === selProv)) {
					selProv = compatProvs.length ? compatProvs[0].id : 'custom';
				}
				renderOptions();
				syncCanonical(true);
			});

			provSel.addEventListener('change', () => {
				selProv = provSel.value;
				if (selProv === 'custom' && !customInp.value.trim()) {
					customInp.value = hiddenInp.value || '';
				}
				syncCanonical(true);
				if (selProv === 'custom') customInp.focus();
			});

			customInp.addEventListener('input', () => syncCanonical(true));
			customInp.addEventListener('change', () => syncCanonical(true));

			remoteDnsWidgetSync = renderOptions;
			renderOptions();

			const wrapEl = E('div', { 'class': 'bf-remote-dns-wrap', 'data-widget': 'remote-dns' }, [
				hiddenInp,
				E('div', { 'class': 'bf-field-row' }, [
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Protocol')) ]),
						protoSel
					]),
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Provider')) ]),
						provSel
					])
				]),
				customWrap,
				epPreview,
				errEl
			]);
			wrapEl._bfValidate = () => updateErrUi(hiddenInp.value);
			return wrapEl;
		};
		remoteDnsOpt.formvalue = function(section_id) {
			const el = document.getElementById(this.cbid(section_id));
			return el ? el.value.trim() : this.cfgvalue(section_id);
		};
		remoteDnsOpt.isValid = function(section_id) {
			return validateDnsEndpoint(this.formvalue(section_id)) === true;
		};
		remoteDnsOpt.getValidationError = function(section_id) {
			const res = validateDnsEndpoint(this.formvalue(section_id));
			return res === true ? '' : res;
		};
		remoteDnsOpt.parse = function(section_id) {
			const el = document.getElementById(this.cbid(section_id));
			const wrap = el ? el.closest('.bf-remote-dns-wrap') : null;
			const res = (wrap && wrap._bfValidate) ? wrap._bfValidate() : validateDnsEndpoint(this.formvalue(section_id));
			if (res !== true) {
				if (wrap) wrap.dispatchEvent(new CustomEvent('validation-failure', { bubbles: true }));
				return Promise.reject(new TypeError(res));
			}
			return form.Value.prototype.parse.call(this, section_id);
		};
		regOpt('main', 'remote_dns', 'dns', { group: 'dns_remote' });

		o = sMain.option(form.Flag, 'fakedns_enabled', _('Enable FakeDNS'));
		o.description = _('Returns synthetic IPs for matched domains so the proxy routes by hostname without leaking DNS.');
		o.default = '1';
		o.rmempty = false;
		regOpt('main', 'fakedns_enabled', 'dns', { group: 'dns_remote' });

		o = sMain.option(form.Value, 'fakedns_v4', _('FakeDNS IPv4 pool'));
		o.description = _('Reserved RFC 2544 range used internally for IPv4 FakeDNS mappings.');
		o.default = '198.18.0.0/16';
		o.rmempty = false;
		o.retain = true;
		o.depends('fakedns_enabled', '1');
		regOpt('main', 'fakedns_v4', 'dns', { group: 'dns_remote' });

		o = sMain.option(form.Value, 'fakedns_v6', _('FakeDNS IPv6 pool'));
		o.description = _('Reserved range used internally for IPv6 FakeDNS mappings.');
		o.default = '2001:2::/48';
		o.rmempty = false;
		o.retain = true;
		o.depends('fakedns_enabled', '1');
		regOpt('main', 'fakedns_v6', 'dns', { group: 'dns_remote' });

		o = sMain.option(form.ListValue, 'dns_strategy', _('DNS query strategy'));
		o.value('UseIP', _('IPv4 and IPv6'));
		o.value('UseIPv4', _('IPv4 only'));
		o.description = _('Choose IPv4 only if your upstream proxy exit does not support IPv6.');
		o.default = 'UseIP';
		o.rmempty = false;
		regOpt('main', 'dns_strategy', 'dns', { group: 'dns_remote' });

		// --- #dns: Group 2 — Router DNS (dnscrypt-proxy2) ---
		const dnsWidget = sMain.option(form.DummyValue, '_router_dns', _('Status'));
		dnsWidget.rawhtml = true;
		dnsWidget.cfgvalue = () => '';
		dnsWidget.renderWidget = () => {
			let curDns = live.dns || {};
			const box = E('div', { 'class': 'bf-stack' });
			const statusSlot = E('div');
			const descSlot = E('div', { 'class': 'bf-help' });
			const btnRow = E('div', { 'class': 'bf-row', 'style': 'margin-top:4px;' });
			const resolverSlot = E('div', { 'style': 'margin-top:6px;' });
			const fb = bf.feedback('');

			const refreshDns = (msg) => {
				if (msg) fb.textContent = msg;
				bf.callDnsDetect().then((d) => {
					if (d) { curDns = d; renderDnsState(); }
				}).catch(() => {});
			};

			const renderResolverPicker = () => {
				if (curDns.state === 'foreign' || (curDns.state === 'ready' && !curDns.managed_by_breakfree)) {
					dom.content(resolverSlot, []);
					return;
				}
				const catalog = curDns.catalog || [];
				const rcfg = curDns.resolver_config || { protocol: 'doh', providers: [ 'cloudflare', 'google', 'quad9' ], custom_stamps: [] };
				let selProto = rcfg.protocol || 'doh';
				const selSet = {};
				for (const id of (rcfg.providers || []))
					selSet[id] = true;

				const protoSel = E('select', { 'class': 'cbi-input-select' }, [
					E('option', { 'value': 'doh', 'selected': selProto === 'doh' ? '' : null }, [ bf.text(_('DoH (HTTPS/443, recommended)')) ]),
					E('option', { 'value': 'dnscrypt', 'selected': selProto === 'dnscrypt' ? '' : null }, [ bf.text(_('DNSCrypt')) ]),
					E('option', { 'value': 'both', 'selected': selProto === 'both' ? '' : null }, [ bf.text(_('Both (DoH + DNSCrypt)')) ])
				]);
				const listWrap = E('div', { 'class': 'bf-resolvers', 'style': 'margin-top:8px;' });
				const customTa = E('textarea', {
					'class': 'cbi-input-textarea bf-mono',
					'rows': 3,
					'placeholder': 'adguard-dns-doh-ipv6\nsdns://...'
				}, [ bf.text((rcfg.custom_stamps || []).join('\n')) ]);

				const renderCheckboxes = () => {
					const items = catalog.filter((c) => selProto === 'both' || c.protocol === selProto);
					dom.content(listWrap, items.map((c) => {
						const cb = E('input', {
							'type': 'checkbox',
							'checked': selSet[c.id] ? '' : null,
							'change': () => {
								if (cb.checked) selSet[c.id] = true;
								else delete selSet[c.id];
							}
						});
						return E('label', { 'class': 'bf-check-label' }, [ cb, bf.text(c.label) ]);
					}));
				};

				protoSel.addEventListener('change', () => {
					selProto = protoSel.value;
					renderCheckboxes();
				});
				renderCheckboxes();

				const applyBtn = E('button', {
					'type': 'button',
					'class': 'btn cbi-button-action',
					'click': () => {
						const chosen = catalog
							.filter((c) => (selProto === 'both' || c.protocol === selProto) && selSet[c.id])
							.map((c) => c.id);
						const customLines = splitCleanLines(customTa.value);
						applyBtn.disabled = true;
						fb.textContent = curDns.managed_by_breakfree
							? _('Testing and applying Encrypted DNS servers...')
							: _('Saving Encrypted DNS preferences...');
						bf.runBgJob('dns_apply_resolvers', { protocol: selProto, providers: chosen, custom_stamps: customLines }).then((res) => {
							if (!res || !res.ok) {
								fb.textContent = res?.error || _('Failed to apply DNS servers.');
								return;
							}
							if (res.detect) curDns = res.detect;
							fb.textContent = res.message || _('Encrypted DNS servers updated.');
							renderDnsState();
						}).catch((e) => {
							fb.textContent = e.message || String(e);
						}).finally(() => {
							applyBtn.disabled = false;
						});
					}
				}, [ bf.text(curDns.managed_by_breakfree ? _('Apply DNS servers') : _('Save DNS selection')) ]);

				const pickerBox = E('div', { 'class': 'bf-stack', 'style': 'margin-top:12px;padding-top:12px;border-top:1px solid var(--bf-line);gap:10px;' }, [
					E('div', { 'style': 'font-weight:600;color:var(--bf-title);' }, [ bf.text(_('Secure DNS servers')) ]),
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Protocol')) ]),
						protoSel
					]),
					listWrap,
					E('div', { 'class': 'bf-field' }, [
						E('label', {}, [ bf.text(_('Custom servers')) ]),
						customTa,
						E('div', { 'class': 'bf-help' }, [
							bf.text(_('Enter one SDNS stamp or official resolver name per line.'))
						]),
						E('div', { 'class': 'bf-row', 'style': 'margin-top:4px;' }, [
							E('a', { 'href': 'https://dnscrypt.info/public-servers/', 'target': '_blank', 'rel': 'noopener noreferrer' }, [ bf.text(_('Public servers')) ]),
							E('a', { 'href': 'https://dnscrypt.info/stamps/', 'target': '_blank', 'rel': 'noopener noreferrer' }, [ bf.text(_('SDNS stamps')) ])
						])
					]),
					E('div', { 'class': 'bf-row' }, [
						applyBtn,
						E('span', { 'class': 'bf-meta' }, [ bf.text(_('Applies only to router DNS.')) ])
					])
				]);
				dom.content(resolverSlot, [ pickerBox ]);
			};

			const renderDnsState = () => {
				if (curDns.state === 'ready') {
					dom.content(statusSlot, [
						bf.dot(_('Secure DNS'), 'ok'),
						E('div', { 'class': 'bf-meta bf-mono', 'style': 'margin-top:2px;' }, [
							bf.text(`dnscrypt-proxy2 (${curDns.dnscrypt?.listen || '127.0.0.1:5353'})`)
						])
					]);
					if (curDns.managed_by_breakfree) {
						descSlot.textContent = _('Configured by breakfree.');
						dom.content(btnRow, [
							E('button', {
								'type': 'button',
								'class': 'btn',
								'click': () => bf.openDnsRollbackModal(ui, () => refreshDns(_('Previous DNS settings restored.')))
							}, [ bf.text(_('Restore previous DNS')) ])
						]);
					}
					else {
						descSlot.textContent = _('Managed outside breakfree.');
						dom.content(btnRow, []);
					}
				}
				else if (curDns.state === 'foreign') {
					const fName = curDns.primary_foreign?.name || _('Custom dnsmasq forwarders');
					const fDet = curDns.primary_foreign?.detail;
					dom.content(statusSlot, [
						bf.dot(fDet ? _('%s (%s)').format(fName, fDet) : fName, 'neutral')
					]);
					descSlot.textContent = _('%s detected. breakfree uses it for direct DNS without changing its configuration. Blocking selected domains while the proxy is stopped requires dnscrypt-proxy2.').format(fName);
					dom.content(btnRow, []);
				}
				else {
					dom.content(statusSlot, [ bf.dot('dnsmasq', 'neutral') ]);
					descSlot.textContent = _('Encrypt direct DNS queries and keep selected domains blocked when the proxy stops. Includes safe time synchronization at startup and one-click restore.');
					dom.content(btnRow, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button-action',
							'click': () => bf.openDnsSetupModal(ui, curDns, () => refreshDns(_('Encrypted DNS configured and verified.')))
						}, [ bf.text(_('Set up Encrypted DNS')) ])
					]);
				}
				renderResolverPicker();
			};

			renderDnsState();
			box.appendChild(statusSlot);
			box.appendChild(descSlot);
			box.appendChild(btnRow);
			box.appendChild(resolverSlot);
			box.appendChild(fb);
			return box;
		};
		regOpt('main', '_router_dns', 'dns', { group: 'dns_router' });

		// --- #dns: Group 3 — Per-domain DNS & Hosts ---
		o = sMain.option(form.TextValue, 'dns_domain', _('DNS by domain'));
		o.rows = 4;
		o.monospace = true;
		o.placeholder = 'corp.example 10.10.0.53\nexample.org https://dns.example.org/dns-query';
		o.description = _('One domain and DNS server per line, separated by a space. Includes subdomains.');
		o.cfgvalue = (sid) => asLines(uci.get('breakfree', sid, 'dns_domain'));
		o.write = (sid, val) => {
			const lines = splitCleanLines(val);
			if (lines.length) uci.set('breakfree', sid, 'dns_domain', lines);
			else uci.unset('breakfree', sid, 'dns_domain');
		};
		o.remove = (sid) => uci.unset('breakfree', sid, 'dns_domain');
		o.validate = validateDnsDomainLines;
		regOpt('main', 'dns_domain', 'dns', { group: 'dns_overrides' });

		o = sMain.option(form.TextValue, 'dns_hosts', _('Static hosts'));
		o.rows = 4;
		o.monospace = true;
		o.placeholder = 'server.example 192.0.2.10';
		o.description = _('One exact hostname and IPv4 or IPv6 address per line.');
		o.cfgvalue = (sid) => asLines(uci.get('breakfree', sid, 'dns_hosts'));
		o.write = (sid, val) => {
			const lines = splitCleanLines(val);
			if (lines.length) uci.set('breakfree', sid, 'dns_hosts', lines);
			else uci.unset('breakfree', sid, 'dns_hosts');
		};
		o.remove = (sid) => uci.unset('breakfree', sid, 'dns_hosts');
		o.validate = validateDnsHostLines;
		regOpt('main', 'dns_hosts', 'dns', { group: 'dns_overrides' });

		// --- #network ---
		o = sMain.option(form.Flag, 'ipv6', _('Enable IPv6 proxying'));
		o.description = _('Captures and routes IPv6 LAN traffic through the proxy core.');
		o.default = '1';
		o.rmempty = false;
		regOpt('main', 'ipv6', 'network');

		o = sMain.option(form.Flag, 'udp_tproxy', _('Enable UDP proxying'));
		o.description = _('Required for QUIC (HTTP/3), VoIP, and games routed through the proxy.');
		o.default = '1';
		o.rmempty = false;
		regOpt('main', 'udp_tproxy', 'network');

		o = sMain.option(form.Flag, 'block_quic', _('Block QUIC (UDP 80/443) inside proxy'));
		o.description = _('Forces browsers to fall back to TCP/TLS where hostname detection is more reliable.');
		o.default = '1';
		o.rmempty = false;
		regOpt('main', 'block_quic', 'network');

		o = sMain.option(form.ListValue, 'capture_tcp_mode', _('Captured TCP ports'));
		o.value('auto', _('Automatic (by the default route)'));
		o.value('common', _('Common (TCP 80, 443)'));
		o.value('all', _('All ports'));
		o.value('custom', _('Custom'));
		o.description = _('Fallback TCP capture for traffic not matched by FakeDNS, IP/CIDR, geoip:, or IP lists (e.g. rules with FakeDNS off). Matched FakeDNS domains, IP/CIDR/geoip rules, IP lists, and rules with custom TCP ports are captured automatically, while unmatched direct traffic stays on the fast kernel path. Automatic captures common ports while the active profile sends other traffic directly, and all ports when it sends it through a proxy or blocks it.');
		o.default = 'auto';
		o.rmempty = false;
		regOpt('main', 'capture_tcp_mode', 'network');

		o = sMain.option(form.Value, 'capture_tcp_ports', _('Custom TCP ports'));
		o.placeholder = '80,443,1000-2000';
		o.description = _('Comma-separated ports and ranges (e.g. 80,443,5222,1000:2000).');
		o.default = '80,443';
		o.rmempty = false;
		o.retain = true;
		o.validate = validatePorts;
		o.depends('capture_tcp_mode', 'custom');
		regOpt('main', 'capture_tcp_ports', 'network');

		o = sMain.option(form.ListValue, 'capture_udp_mode', _('Captured UDP ports'));
		o.value('auto', _('Automatic (by the default route)'));
		o.value('common', _('Common (QUIC, UDP 443)'));
		o.value('all', _('All ports'));
		o.value('custom', _('Custom'));
		o.description = _('Fallback UDP capture for traffic not matched by FakeDNS, IP/CIDR, geoip:, or IP lists. Matched FakeDNS domains, IP/CIDR/geoip rules, IP lists, and rules with custom UDP ports are captured automatically, keeping unmatched direct traffic (such as games) on the fast kernel path. Automatic captures common ports while the active profile sends other traffic directly, and all ports when it sends it through a proxy or blocks it.');
		o.default = 'auto';
		o.rmempty = false;
		o.retain = true;
		o.depends('udp_tproxy', '1');
		regOpt('main', 'capture_udp_mode', 'network');

		o = sMain.option(form.Value, 'capture_udp_ports', _('Custom UDP ports'));
		o.placeholder = '443,3478,1000:2000';
		o.description = _('Comma-separated UDP ports and ranges (e.g. 443,3478,1000-2000).');
		o.default = '443';
		o.rmempty = false;
		o.retain = true;
		o.validate = validatePorts;
		o.depends({ udp_tproxy: '1', capture_udp_mode: 'custom' });
		regOpt('main', 'capture_udp_ports', 'network');

		o = sMain.option(form.Value, 'bypass_tcp_ports', _('Bypass TCP ports'));
		o.placeholder = '22,1000:2000';
		o.description = _('TCP ports skipped before proxy capture (highest priority). Leave empty to disable.');
		o.validate = validatePorts;
		regOpt('main', 'bypass_tcp_ports', 'network');

		o = sMain.option(form.Value, 'bypass_udp_ports', _('Bypass UDP ports'));
		o.placeholder = '51820,4500';
		o.description = _('UDP ports skipped before proxy capture (highest priority), e.g. WireGuard 51820.');
		o.validate = validatePorts;
		o.retain = true;
		o.depends('udp_tproxy', '1');
		regOpt('main', 'bypass_udp_ports', 'network');

		o = sMain.option(form.ListValue, 'udp_buffer_profile', _('UDP socket buffers'));
		o.value('default', _('System default'));
		o.value('recommended', _('Recommended (4 MB)'));
		o.value('high', _('High (8 MB for 1 Gbps+)'));
		o.value('custom', _('Custom (KB)'));
		o.description = _('Maximum socket buffer programs may ask for. Prevents packet loss under Hysteria2/QUIC load, and xray-core uses up to 2 MB of it for UDP from your devices. 4 MB fits 256 MB+ RAM routers; 8 MB needs 512 MB+ RAM.');
		o.default = 'recommended';
		o.rmempty = false;
		regOpt('main', 'udp_buffer_profile', 'network');

		o = sMain.option(form.Value, 'udp_buffer_kb', _('Custom UDP buffer size (KB)'));
		o.description = _('Applied to net.core.rmem_max and wmem_max (256 to 16384 KB).');
		o.datatype = 'range(256,16384)';
		o.default = '4096';
		o.rmempty = false;
		o.retain = true;
		o.depends('udp_buffer_profile', 'custom');
		regOpt('main', 'udp_buffer_kb', 'network');

		// --- #geodata ---
		let geoState = null;
		let geoLoadFn = null;
		const geoWidget = sMain.option(form.DummyValue, '_geodata_status', _('Installed databases'));
		geoWidget.rawhtml = true;
		geoWidget.cfgvalue = () => '';
		geoWidget.renderWidget = () => {
			const box = E('div', { 'class': 'bf-stack' });
			const kvSlot = E('div');
			const fb = bf.feedback('');
			let busy = false;

			const renderState = () => {
				if (!geoState) {
					dom.content(kvSlot, [ E('div', { 'class': 'bf-meta' }, [ bf.text(_('Loading...')) ]) ]);
					return;
				}
				const st = geoState;
				const rows = [
					[ 'geosite.dat', fmtDatStatus(st.geosite) ],
					[ 'geoip.dat', fmtDatStatus(st.geoip) ]
				];
				if (st.last_update)
					rows.push([ _('Last update'), fmtDate(st.last_update) ]);
				const children = [ bf.kv(rows) ];
				if (st.last_error) {
					children.push(E('div', { 'class': 'bf-notice', 'data-tone': 'warn', 'style': 'margin-top:8px;' }, [
						bf.text(_('Last update failed: %s. Previous files remain active.').format(st.last_error))
					]));
				}
				dom.content(kvSlot, children);
			};

			const updateBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button-action',
				'click': () => {
					if (busy) return;
					busy = true;
					updateBtn.disabled = true;
					fb.textContent = _('Downloading, validating and applying geodata...');
					bf.runBgJob('geodata_update', { apply: true }).then((res) => {
						if (res && res.ok)
							fb.textContent = _('Geodata updated and validated cleanly.');
						else
							fb.textContent = _('Update failed: %s. Previous files are still in use.').format(res?.error || _('unknown error'));
						return bf.callGeodataStatus().catch(() => null);
					}).then((st) => {
						if (st) geoState = st;
						renderState();
					}).catch((e) => {
						fb.textContent = _('Update failed: %s. Previous files are still in use.').format(e.message || String(e));
					}).finally(() => {
						busy = false;
						updateBtn.disabled = false;
					});
				}
			}, [ bf.text(_('Update now')) ]);

			geoLoadFn = () => {
				geoLoadFn = null;
				bf.callGeodataStatus().catch(() => null).then((st) => {
					geoState = geoState || st || {};
					renderState();
				});
			};

			renderState();
			box.appendChild(kvSlot);
			box.appendChild(E('div', { 'class': 'bf-row', 'style': 'margin-top:4px;' }, [ updateBtn, fb ]));
			return box;
		};
		regOpt('main', '_geodata_status', 'geodata');

		o = sMain.option(form.ListValue, 'geodata_source', _('Database source'));
		o.value('loyalsoldier', _('Loyalsoldier (v2ray-rules-dat)'));
		o.value('v2fly', _('v2fly (official community lists)'));
		o.value('runetfreedom', _('runetfreedom (russia-v2ray-rules-dat)'));
		o.value('custom', _('Custom URLs'));
		o.description = _('Source used when updating geosite.dat and geoip.dat. Files are downloaded to RAM and validated before replacing live databases.');
		o.default = 'loyalsoldier';
		o.rmempty = false;
		regOpt('main', 'geodata_source', 'geodata');

		o = sMain.option(form.Value, 'geosite_url', _('Custom geosite.dat URL'));
		o.placeholder = 'https://example.com/geosite.dat';
		o.retain = true;
		o.depends('geodata_source', 'custom');
		regOpt('main', 'geosite_url', 'geodata');

		o = sMain.option(form.Value, 'geoip_url', _('Custom geoip.dat URL'));
		o.placeholder = 'https://example.com/geoip.dat';
		o.retain = true;
		o.depends('geodata_source', 'custom');
		regOpt('main', 'geoip_url', 'geodata');

		o = sMain.option(form.Flag, 'geodata_auto_update', _('Automatic updates'));
		o.description = _('Periodically fetches and validates updated databases in the background without disrupting active routing.');
		o.default = '1';
		o.rmempty = false;
		regOpt('main', 'geodata_auto_update', 'geodata');

		o = sMain.option(form.Value, 'geodata_update_interval_days', _('Update interval (days)'));
		o.datatype = 'range(1,30)';
		o.default = '3';
		o.rmempty = false;
		o.retain = true;
		o.depends('geodata_auto_update', '1');
		regOpt('main', 'geodata_update_interval_days', 'geodata');

		o = sMain.option(form.Value, 'v2ray_asset_dir', _('Geodata directory'));
		o.description = _('Directory where geosite.dat and geoip.dat are stored on the router.');
		o.default = '/usr/share/v2ray';
		o.rmempty = false;
		regOpt('main', 'v2ray_asset_dir', 'geodata');

		// --- #updates ---
		let updatesLoadFn = null;
		let updatesLoaded = false;
		const updatesWidget = sMain.option(form.DummyValue, '_updates', '');
		updatesWidget.rawhtml = true;
		updatesWidget.cfgvalue = () => '';
		updatesWidget.renderWidget = () => {
			const wrap = E('div', { 'class': 'bf-stack bf-updates-wrap' });
			const headSlot = E('div');
			const noticeSlot = E('div');
			const reloadSlot = E('div');
			const tableSlot = E('div');
			const fb = bf.feedback('');
			const footSlot = E('div');

			let pkgState = null;
			let pkgBusy = false;
			let busyComp = null;

			const PHASE_LABELS = {
				checking: _('Checking package state...'),
				refreshing: _('Refreshing package index...'),
				downloading: _('Downloading packages...'),
				installing: _('Installing packages...'),
				removing: _('Removing package...'),
				restarting: _('Restarting affected services...'),
				verifying: _('Verifying installation...'),
				reconnecting: _('Reconnecting after service reload...')
			};

			const compLabel = (c) => {
				if (c.id === 'nfqws2') return _('Zapret2 (nfqws2)');
				if (c.id === 'dnscrypt-proxy2') return _('Encrypted DNS (dnscrypt-proxy2)');
				return c.label || c.id;
			};

			const fmtMiB = (kb) => {
				if (!kb || kb <= 0) return '0 MiB';
				return (kb / 1024).toFixed(1) + ' MiB';
			};

			const fmtPkgSize = (bytes) => {
				const n = Number(bytes || 0);
				if (!Number.isFinite(n) || n <= 0) return '';
				if (n < 1048576) return Math.max(1, Math.round(n / 1024)) + ' KB';
				return (n / 1048576).toFixed(1) + ' MB';
			};

			const showReloadBanner = () => {
				dom.content(reloadSlot, [
					E('div', { 'class': 'bf-notice bf-row bf-between', 'data-tone': 'ok' }, [
						E('span', {}, [ bf.text(_('breakfree updated. Reload the page to use the new interface.')) ]),
						E('button', {
							'type': 'button',
							'class': 'btn bf-btn-sm cbi-button-action',
							'click': () => window.location.reload()
						}, [ bf.text(_('Reload page')) ])
					])
				]);
			};

			const renderUpdates = () => {
				const st = pkgState;
				const feed = st?.feed || {};
				const feedUsable = Boolean(feed.configured && feed.key_present && !feed.arch_mismatch);
				const updatableCount = Number(st?.updatable_count || 0);
				const refreshBtn = E('button', {
					'type': 'button',
					'class': 'btn cbi-button-action',
					'disabled': (pkgBusy || (st && !feedUsable)) ? 'disabled' : null,
					'click': () => runRefresh()
				}, [ bf.text(pkgBusy && busyComp === '_refresh' ? _('Checking...') : _('Check for updates')) ]);

				const updateAllBtn = updatableCount >= 2 ? E('button', {
					'type': 'button',
					'class': 'btn cbi-button-add',
					'disabled': pkgBusy ? 'disabled' : null,
					'click': () => confirmAndApplyAll()
				}, [ bf.text(pkgBusy && busyComp === '_all' ? _('Updating all...') : _('Update all (%d)').format(updatableCount)) ]) : null;

				const metaParts = [];
				if (feed.configured) metaParts.push(_('breakfree feed'));
				if (st?.mgr) metaParts.push(st.mgr);
				if (feed.configured && feed.last_checked)
					metaParts.push(_('Last checked %s').format(bf.fmtShort(feed.last_checked)));
				else if (feed.configured)
					metaParts.push(_('Index not refreshed yet'));

				dom.content(headSlot, [
					E('div', { 'class': 'bf-updates-head' }, [
						E('div', {}, [
							E('h3', { 'class': 'bf-sec-title' }, [ bf.text(_('Updates & Components')) ]),
							metaParts.length ? E('div', { 'class': 'bf-meta' }, [ bf.text(metaParts.join(' · ')) ]) : null
						].filter(Boolean)),
						E('div', { 'class': 'bf-row', 'style': 'gap:8px;' }, [ updateAllBtn, refreshBtn ].filter(Boolean))
					])
				]);

				const notices = [];
				if (!st) {
					dom.content(noticeSlot, []);
					dom.content(tableSlot, [ E('div', { 'class': 'bf-meta' }, [ bf.text(_('Loading package status...')) ]) ]);
					dom.content(footSlot, []);
					return;
				}
				if (!st.ok) {
					notices.push(E('div', { 'class': 'bf-notice', 'data-tone': 'bad' }, [ bf.text(st.error || _('Failed to read package status.')) ]));
				}
				else if (!feed.configured || !feed.key_present) {
					notices.push(E('div', { 'class': 'bf-notice', 'data-tone': 'warn' }, [
						bf.text(_('breakfree signed package feed is not configured on this router. Configure it to install or update components directly from LuCI.') + ' '),
						E('a', { 'href': bf.feedDocsUrl(), 'target': '_blank', 'rel': 'noopener' }, [ bf.text(_('Setup instructions')) ])
					]));
				}
				else if (feed.arch_mismatch) {
					notices.push(E('div', { 'class': 'bf-notice', 'data-tone': 'bad' }, [
						bf.text(_('Configured feed architecture (%s) does not match this router (%s). Package actions are disabled.').format(feed.feed_isa || '?', feed.arch || '?'))
					]));
				}
				else if (!feed.sig_ok) {
					notices.push(E('div', { 'class': 'bf-notice', 'data-tone': 'bad' }, [
						bf.text(_('breakfree package index signature verification failed. Refresh the index or re-run install.sh to restore the signing key.'))
					]));
				}
				else if (!feed.index_present) {
					notices.push(E('div', { 'class': 'bf-notice', 'data-tone': 'neutral' }, [
						bf.text(_('Click "Check for updates" to load available versions from the breakfree feed.'))
					]));
				}
				dom.content(noticeSlot, notices);

				const rows = [];
				for (const c of (st.components || [])) {
					const nameParts = [ E('div', { 'class': 'bf-item-title' }, [ bf.text(compLabel(c)) ]) ];
					if (c.id === 'breakfree') {
						const subTxt = c.i18n_count > 0
							? _('Includes LuCI and %d installed translation(s)').format(c.i18n_count)
							: _('Includes breakfree core and LuCI');
						nameParts.push(E('div', { 'class': 'bf-meta' }, [ bf.text(subTxt) ]));
					}
					else if (c.source === 'openwrt') {
						nameParts.push(E('div', { 'class': 'bf-meta' }, [ bf.text(_('OpenWrt official repository')) ]));
					}
					if (c.conflict_source) {
						nameParts.push(E('div', { 'class': 'bf-meta', 'style': 'color:var(--bf-warn);margin-top:2px;' }, [
							bf.text(_('Conflicting newer version in %s').format(c.conflict_source))
						]));
					}

					const instSize = fmtPkgSize(c.current_installed_size);
					const instCell = c.external
						? E('span', { 'class': 'bf-meta' }, [ bf.text(_('Managed externally')) ])
						: (c.installed_version
							? E('span', { 'class': 'bf-ver-cell' }, [
								E('span', { 'class': 'bf-mono bf-ver-num' }, [ bf.text(c.installed_version) ]),
								instSize ? E('span', { 'class': 'bf-meta bf-ver-size' }, [ bf.text(`(${instSize})`) ]) : null
							].filter(Boolean))
							: E('span', { 'class': 'bf-meta' }, [ bf.text(_('Not installed')) ]));

					const availSize = fmtPkgSize(c.installed_size || c.file_size);
					const availCell = c.available_version
						? E('span', { 'class': 'bf-ver-cell' }, [
							E('span', { 'class': c.status === 'update_available' ? 'bf-mono bf-ver-num bf-ms-ok' : 'bf-mono bf-ver-num' }, [ bf.text(c.available_version) ]),
							availSize ? E('span', { 'class': 'bf-meta bf-ver-size' }, [ bf.text(`(${availSize})`) ]) : null
						].filter(Boolean))
						: E('span', { 'class': 'bf-meta' }, [ bf.text('—') ]);

					const actKids = [];
					if (c.external) {
						actKids.push(E('span', { 'class': 'bf-meta' }, [ bf.text(_('External')) ]));
					}
					else if (c.can_update) {
						actKids.push(E('button', {
							'type': 'button',
							'class': 'btn bf-btn-sm cbi-button-add',
							'disabled': pkgBusy ? 'disabled' : null,
							'click': () => confirmAndApply(c, 'update')
						}, [ bf.text(pkgBusy && busyComp === c.id ? _('Updating...') : _('Update')) ]));
					}
					else if (c.can_install) {
						actKids.push(E('button', {
							'type': 'button',
							'class': 'btn bf-btn-sm cbi-button-action',
							'disabled': pkgBusy ? 'disabled' : null,
							'click': () => confirmAndApply(c, 'install')
						}, [ bf.text(pkgBusy && busyComp === c.id ? _('Installing...') : _('Install')) ]));
					}
					else if (c.status === 'installed_newer') {
						actKids.push(E('span', { 'class': 'bf-meta' }, [ bf.text(_('Installed version is newer')) ]));
					}
					else if (!c.installed) {
						actKids.push(E('span', { 'class': 'bf-meta' }, [ bf.text(_('Unavailable')) ]));
					}

					if (c.id !== 'breakfree' && c.id !== 'dnscrypt-proxy2' && c.installed && !c.external) {
						actKids.push(E('button', {
							'type': 'button',
							'class': 'btn bf-btn-sm cbi-button-negative',
							'disabled': (pkgBusy || !c.can_remove) ? 'disabled' : null,
							'title': c.remove_blocked_reason || _('Remove package to free router storage'),
							'click': () => confirmAndApply(c, 'remove')
						}, [ bf.text(_('Remove')) ]));
					}

					rows.push(E('tr', {}, [
						E('td', { 'data-label': _('Component') }, nameParts),
						E('td', { 'data-label': _('Installed') }, [ instCell ]),
						E('td', { 'data-label': _('Available') }, [ availCell ]),
						E('td', { 'class': 'bf-col-act bf-full' }, [ E('div', { 'class': 'bf-item-actions' }, actKids) ])
					]));
				}

				dom.content(tableSlot, rows.length ? [
					E('div', { 'class': 'bf-table-wrap' }, [
						E('table', { 'class': 'bf-table bf-updates-table' }, [
							E('thead', {}, [
								E('tr', {}, [
									E('th', { 'scope': 'col' }, [ bf.text(_('Component')) ]),
									E('th', { 'scope': 'col' }, [ bf.text(_('Installed')) ]),
									E('th', { 'scope': 'col' }, [ bf.text(_('Available')) ]),
									E('th', { 'class': 'bf-col-act', 'scope': 'col' })
								])
							]),
							E('tbody', {}, rows)
						])
					])
				] : []);

				const footKids = [];
				if (st.storage?.root_avail_kb > 0) {
					footKids.push(E('div', { 'class': 'bf-meta' }, [
						bf.text(_('Free storage (%s): %s').format(st.storage.mount || '/', fmtMiB(st.storage.root_avail_kb)))
					]));
				}
				footKids.push(E('div', { 'class': 'bf-meta' }, [
					bf.text(_('To uninstall breakfree cleanly, run') + ' '),
					E('code', {}, [ bf.text('install.sh --uninstall') ]),
					bf.text(' ' + _('over SSH.') + ' '),
					E('a', { 'href': bf.uninstallDocsUrl(), 'target': '_blank', 'rel': 'noopener' }, [ bf.text(_('Uninstall guide')) ])
				]));
				dom.content(footSlot, [ E('div', { 'class': 'bf-updates-foot' }, footKids) ]);
			};

			const trackJob = (jobId, compId, reconnect, timeoutMs) => {
				pkgBusy = true;
				busyComp = compId;
				renderUpdates();
				return bf.pollBgJob(jobId, {
					reconnect,
					timeoutMs: timeoutMs || 240000,
					onPhase: (ph) => { fb.textContent = PHASE_LABELS[ph] || ph; }
				}).then((res) => {
					pkgBusy = false;
					busyComp = null;
					if (res?.status) pkgState = res.status;
					if (res?.reload_required)
						showReloadBanner();
					if (compId === '_refresh')
						fb.textContent = _('Package index updated.');
					else if (compId === '_all')
						fb.textContent = res?.partial
							? _('Updated with warnings: %s').format(res.error || '')
							: _('All installed components updated.');
					else if (res?.op === 'remove')
						fb.textContent = _('Package removed.');
					else if (res?.op === 'install')
						fb.textContent = _('Package installed.');
					else
						fb.textContent = _('Package updated.');
					renderUpdates();
				}).catch((e) => {
					pkgBusy = false;
					busyComp = null;
					if (e?.result?.reload_required)
						showReloadBanner();
					fb.textContent = e?.message || String(e);
					if (e?.result?.status) {
						pkgState = e.result.status;
						renderUpdates();
						return;
					}
					return bf.callPackagesStatus().then((s) => {
						if (s) pkgState = s;
						renderUpdates();
					}).catch(() => renderUpdates());
				});
			};

			const confirmAndApplyAll = () => {
				if (pkgBusy) return;
				const updatable = (pkgState?.components || []).filter((c) => c.can_update);
				if (!updatable.length) return;
				const listTxt = updatable.map((c) => `${compLabel(c)}: ${c.installed_version || '?'} -> ${c.available_version || '?'}`).join('\n');
				const msg = `${_('Update all %d installed components?').format(updatable.length)}\n\n${listTxt}\n\n${_('Active connections may briefly reconnect.')}`;
				if (!window.confirm(msg)) return;
				fb.textContent = PHASE_LABELS.checking;
				pkgBusy = true;
				busyComp = '_all';
				renderUpdates();
				bf.callPackagesApplyAll().then((job) => {
					if (!job?.ok || !job.id)
						throw new Error(job?.error || _('Failed to start stack update.'));
					return trackJob(job.id, '_all', true, 900000);
				}).catch((e) => {
					pkgBusy = false;
					busyComp = null;
					fb.textContent = e?.message || String(e);
					renderUpdates();
				});
			};

			const runRefresh = () => {
				if (pkgBusy) return;
				fb.textContent = _('Refreshing package index...');
				pkgBusy = true;
				busyComp = '_refresh';
				renderUpdates();
				bf.callPackagesRefresh().then((job) => {
					if (!job?.ok || !job.id)
						throw new Error(job?.error || _('Failed to start refresh.'));
					return trackJob(job.id, '_refresh', false);
				}).catch((e) => {
					pkgBusy = false;
					busyComp = null;
					fb.textContent = e?.message || String(e);
					renderUpdates();
				});
			};

			const confirmAndApply = (c, op) => {
				if (pkgBusy) return;
				const label = compLabel(c);
				let msg;
				if (op === 'remove') {
					msg = _('Remove %s (%s) from this router?').format(label, c.installed_version || '');
				}
				else if (op === 'install') {
					const sz = c.file_size ? ` (${bf.fmtBytes(c.file_size)})` : '';
					msg = _('Install %s %s%s from the signed breakfree feed?').format(label, c.available_version || '', sz);
				}
				else {
					const sz = c.file_size ? ` (${bf.fmtBytes(c.file_size)})` : '';
					msg = (c.id === 'breakfree')
						? _('Update breakfree from %s to %s%s? Any unsaved changes on this page will be lost after reload.').format(c.installed_version || '', c.available_version || '', sz)
						: _('Update %s from %s to %s%s? Active connections using this engine may briefly reconnect.').format(label, c.installed_version || '', c.available_version || '', sz);
				}
				if (!window.confirm(msg))
					return;
				fb.textContent = PHASE_LABELS.checking;
				pkgBusy = true;
				busyComp = c.id;
				renderUpdates();
				bf.callPackagesApply(c.id, op).then((job) => {
					if (!job?.ok || !job.id)
						throw new Error(job?.error || _('Failed to start package operation.'));
					return trackJob(job.id, c.id, c.id === 'breakfree');
				}).catch((e) => {
					pkgBusy = false;
					busyComp = null;
					fb.textContent = e?.message || String(e);
					renderUpdates();
				});
			};

			updatesLoadFn = () => {
				if (updatesLoaded) return;
				updatesLoaded = true;
				renderUpdates();
				bf.callPackagesStatus().then((st) => {
					pkgState = st;
					renderUpdates();
					if (st?.active_job_id)
						trackJob(st.active_job_id, '_active', true);
				}).catch((e) => {
					pkgState = { ok: false, error: e?.message || String(e) };
					renderUpdates();
				});
			};

			wrap.appendChild(headSlot);
			wrap.appendChild(noticeSlot);
			wrap.appendChild(reloadSlot);
			wrap.appendChild(tableSlot);
			wrap.appendChild(fb);
			wrap.appendChild(footSlot);
			renderUpdates();
			return wrap;
		};
		regOpt('main', '_updates', 'updates');

		// ================================================================
		// 3. Zapret2 -> #dpi
		// ================================================================
		const sDpi = m.section(form.NamedSection, 'zapret', 'zapret');
		sDpi.anonymous = true;

		o = sDpi.option(form.Flag, 'enabled', _('Enable Zapret2'));
		o.description = zapInstalled
			? _('Processes the packets of direct WAN traffic with Zapret2. Proxy servers are automatically excluded so tunnels stay unaffected.')
			: _('The Zapret2 program (nfqws2) is not installed on this router. Install it before enabling.');
		o.default = '0';
		o.rmempty = false;
		regOpt('zapret', 'enabled', 'dpi');

		const strategyPresetOpt = sDpi.option(form.ListValue, 'strategy_preset', _('Strategy preset'));
		strategyPresetOpt.value('tls_multisplit', _('HTTPS only (TCP)'));
		strategyPresetOpt.value('tls_quic_split', _('HTTPS + QUIC (TCP and HTTP/3)'));
		strategyPresetOpt.value('tls_quic_messengers', _('HTTPS + QUIC + WebRTC'));
		strategyPresetOpt.value('custom', _('Custom arguments'));
		strategyPresetOpt.description = _('Controls how nfqws2 splits or modifies outbound handshake packets on direct traffic.');
		strategyPresetOpt.default = 'tls_multisplit';
		strategyPresetOpt.rmempty = false;
		strategyPresetOpt.retain = true;
		strategyPresetOpt.depends('enabled', '1');
		regOpt('zapret', 'strategy_preset', 'dpi');

		const customArgsOpt = sDpi.option(form.TextValue, 'custom_args', _('nfqws2 arguments'));
		customArgsOpt.rows = 10;
		customArgsOpt.monospace = true;
		customArgsOpt.retain = true;
		customArgsOpt.depends('enabled', '1');
		customArgsOpt.placeholder = ZAPRET_PRESET_TEMPLATES.tls_quic_split;
		customArgsOpt.description = _('One option per line or space-separated; lines starting with # are ignored. Editing a built-in preset switches to Custom arguments automatically. Bundled fake payloads live in /usr/share/nfqws2/fake/ (or /opt/zapret2/files/fake/) and Lua scripts in /usr/share/nfqws2/lua/. Proxy node IPs are automatically excluded in nftables. Avoid TCP timestamp fooling (tcp_ts).');
		const ipListIds = (uci.sections('breakfree', 'rule_list') || []).filter((rl) => rl.format !== 'domains')
			.map((rl) => '%s (%s)'.format(rl['.name'], rl.name || rl['.name']));
		if (ipListIds.length)
			customArgsOpt.description += ' ' + _('To use a profile only for an IP list from Routing > Lists, add --ipset=list:ID to it. IDs: %s.').format(ipListIds.join(', '));
		customArgsOpt.cfgvalue = function(section_id) {
			const p = uci.get('breakfree', section_id, 'strategy_preset') || 'tls_multisplit';
			if (p !== 'custom' && ZAPRET_PRESET_TEMPLATES[p])
				return ZAPRET_PRESET_TEMPLATES[p];
			return uci.get('breakfree', section_id, 'custom_args') || '';
		};
		customArgsOpt.write = function(section_id, formvalue) {
			const p = strategyPresetOpt.formvalue(section_id) || uci.get('breakfree', section_id, 'strategy_preset') || 'tls_multisplit';
			if (p !== 'custom') return;
			const v = String(formvalue || '').trim();
			if (v) uci.set('breakfree', section_id, 'custom_args', v);
			else uci.unset('breakfree', section_id, 'custom_args');
		};
		customArgsOpt.remove = function(section_id) {
			const p = strategyPresetOpt.formvalue(section_id) || uci.get('breakfree', section_id, 'strategy_preset') || 'tls_multisplit';
			if (p !== 'custom') return;
			uci.unset('breakfree', section_id, 'custom_args');
		};
		regOpt('zapret', 'custom_args', 'dpi');

		o = sDpi.option(form.Flag, 'auto_exclude_nodes', _('Automatically exclude proxy servers'));
		o.description = _('Prevents Zapret2 from interfering with your configured proxy servers.');
		o.default = '1';
		o.rmempty = false;
		o.retain = true;
		o.depends('enabled', '1');
		regOpt('zapret', 'auto_exclude_nodes', 'dpi');

		o = sDpi.option(form.DynamicList, 'exclude_hosts', _('Excluded domains'));
		o.description = _('Hostnames whose traffic skips Zapret2.');
		o.placeholder = 'example.com';
		o.retain = true;
		o.depends('enabled', '1');
		regOpt('zapret', 'exclude_hosts', 'dpi');

		o = sDpi.option(form.DynamicList, 'exclude_ips', _('Excluded IPs or networks'));
		o.description = _('IPv4/IPv6 addresses or CIDRs that skip Zapret2.');
		o.placeholder = '192.0.2.0/24';
		o.retain = true;
		o.depends('enabled', '1');
		regOpt('zapret', 'exclude_ips', 'dpi');

		const ipRuleLists = (uci.sections('breakfree', 'rule_list') || []).filter((rl) => rl.format !== 'domains');
		if (ipRuleLists.length) {
			o = sDpi.option(form.MultiValue, 'exclude_list', _('Excluded IP lists'));
			for (const rl of ipRuleLists)
				o.value(rl['.name'], rl.name || rl['.name']);
			o.description = _('Auto-updating IP/CIDR lists from Routing -> Lists whose subnets skip Zapret2 (passed directly to nfqws2 via --ipset-exclude).');
			o.retain = true;
			o.depends('enabled', '1');
			regOpt('zapret', 'exclude_list', 'dpi');
		}
		else {
			const noIpLists = sDpi.option(form.DummyValue, '_no_ip_lists', _('Excluded IP lists'));
			noIpLists.rawhtml = true;
			noIpLists.depends('enabled', '1');
			noIpLists.cfgvalue = () => '';
			noIpLists.renderWidget = () => E('div', { 'class': 'bf-meta', 'style': 'padding-top:6px;' }, [
				bf.text(_('No IP/CIDR lists configured yet. Add one under') + ' '),
				E('a', { 'href': bf.link('rules') }, [ bf.text(_('Routing -> Lists')) ]),
				bf.text(' ' + _('to attach auto-updating subnet exclusions here.'))
			]);
			regOpt('zapret', '_no_ip_lists', 'dpi');
		}

		o = sDpi.option(form.Value, 'ports_tcp', _('TCP ports'));
		o.description = _('Direct WAN TCP ports processed by nfqws2. The WebRTC preset automatically adds TCP 2053, 2083, 2087, 2096, 5222, and 8443.');
		o.default = '80,443';
		o.rmempty = false;
		o.retain = true;
		o.validate = validatePorts;
		o.depends('enabled', '1');
		regOpt('zapret', 'ports_tcp', 'dpi', { group: 'dpi_adv' });

		o = sDpi.option(form.Value, 'ports_udp', _('UDP ports'));
		o.description = _('Direct WAN UDP ports processed by nfqws2. The WebRTC preset automatically adds UDP 3478-3481, 5349, 19294-19344, and 49152-65535.');
		o.default = '443';
		o.rmempty = false;
		o.retain = true;
		o.validate = validatePorts;
		o.depends('enabled', '1');
		regOpt('zapret', 'ports_udp', 'dpi', { group: 'dpi_adv' });

		o = sDpi.option(form.Value, 'pkt_out_tcp', _('TCP outgoing packet limit'));
		o.description = _('Number of initial outgoing TCP packets inspected per connection.');
		o.datatype = 'uinteger';
		o.default = '9';
		o.rmempty = false;
		o.retain = true;
		o.depends('enabled', '1');
		regOpt('zapret', 'pkt_out_tcp', 'dpi', { group: 'dpi_adv' });

		o = sDpi.option(form.Value, 'pkt_in_tcp', _('TCP incoming packet limit'));
		o.description = _('Number of initial incoming TCP packets inspected per connection.');
		o.datatype = 'uinteger';
		o.default = '3';
		o.rmempty = false;
		o.retain = true;
		o.depends('enabled', '1');
		regOpt('zapret', 'pkt_in_tcp', 'dpi', { group: 'dpi_adv' });

		o = sDpi.option(form.Value, 'pkt_out_udp', _('UDP outgoing packet limit'));
		o.description = _('Number of initial outgoing UDP packets inspected per flow.');
		o.datatype = 'uinteger';
		o.default = '5';
		o.rmempty = false;
		o.retain = true;
		o.depends('enabled', '1');
		regOpt('zapret', 'pkt_out_udp', 'dpi', { group: 'dpi_adv' });

		o = sDpi.option(form.Value, 'pkt_in_udp', _('UDP incoming packet limit'));
		o.description = _('Number of initial incoming UDP packets inspected per flow.');
		o.datatype = 'uinteger';
		o.default = '3';
		o.rmempty = false;
		o.retain = true;
		o.depends('enabled', '1');
		regOpt('zapret', 'pkt_in_udp', 'dpi', { group: 'dpi_adv' });

		// ================================================================
		// Unified `.bf-subtabs` DOM grouping & LuCI renderContents hook
		// ================================================================
		const GROUP_META = {
			prot_adv:      { title: _('Advanced protection') },
			proxy_ports:   { title: _('Local ports') },
			dpi_adv:       { title: _('Ports and packet limits') },
			dns_remote: {
				title: _('Remote DNS'),
				caption: _('Resolves domains through the proxy.')
			},
			dns_router: {
				title: _('Router DNS (dnscrypt-proxy2)'),
				caption: _('Handles direct traffic and resolves proxy node addresses. When the proxy stops, IP leak protection blocks protected domains through this resolver.')
			},
			dns_overrides: {
				title: _('Per-domain DNS & Hosts')
			}
		};

		let currentMapNode = null;
		let tabButtons = {};
		let panelNodes = {};
		let sectionContainers = {};

		const activateTab = (tabId, updateUrl) => {
			if (!validTabIds.has(tabId)) tabId = 'protection';
			activeTab = tabId;
			const activeTabObj = TABS.find((t) => t.id === tabId);
			for (const t of TABS) {
				const btn = tabButtons[t.id];
				if (btn) {
					const isSel = (t.id === tabId);
					btn.setAttribute('aria-selected', isSel ? 'true' : 'false');
					btn.setAttribute('tabindex', isSel ? '0' : '-1');
				}
				const panel = panelNodes[t.id];
				if (panel) panel.hidden = (t.id !== tabId);
			}
			for (const [ secId, secEl ] of Object.entries(sectionContainers)) {
				secEl.hidden = (secId !== activeTabObj.section);
			}
			if (tabId === 'updates' && typeof updatesLoadFn === 'function')
				updatesLoadFn();
			if (tabId === 'geodata' && typeof geoLoadFn === 'function')
				geoLoadFn();
			if (updateUrl) {
				try {
					window.history.replaceState(null, '', '#' + tabId);
				}
				catch (e) {}
			}
		};

		const applySettingsLayout = (mapNode) => {
			if (!mapNode) return;
			currentMapNode = mapNode;
			tabButtons = {};
			panelNodes = {};
			sectionContainers = {};

			// Build top `.bf-subtabs` bar right after map heading
			const existingTabs = mapNode.querySelector('.bf-subtabs[data-bf-settings-tabs]');
			if (existingTabs) existingTabs.remove();

			const tabList = E('div', {
				'class': 'bf-subtabs',
				'role': 'tablist',
				'aria-label': _('Settings sections'),
				'data-bf-settings-tabs': '1'
			});

			TABS.forEach((t, i) => {
				const btn = E('button', {
					'type': 'button',
					'role': 'tab',
					'id': `bf-tab-${t.id}`,
					'class': 'bf-subtab',
					'aria-controls': `bf-panel-${t.id}`,
					'aria-selected': t.id === activeTab ? 'true' : 'false',
					'tabindex': t.id === activeTab ? '0' : '-1',
					'click': () => activateTab(t.id, true)
				}, [ bf.text(t.label) ]);
				btn.addEventListener('keydown', (ev) => {
					let nextIdx = null;
					if (ev.key === 'ArrowRight') nextIdx = (i + 1) % TABS.length;
					else if (ev.key === 'ArrowLeft') nextIdx = (i - 1 + TABS.length) % TABS.length;
					else if (ev.key === 'Home') nextIdx = 0;
					else if (ev.key === 'End') nextIdx = TABS.length - 1;
					if (nextIdx != null) {
						ev.preventDefault();
						const nt = TABS[nextIdx];
						activateTab(nt.id, true);
						if (tabButtons[nt.id]) tabButtons[nt.id].focus();
					}
				});
				tabButtons[t.id] = btn;
				tabList.appendChild(btn);
			});

			const h2 = mapNode.querySelector('h2');
			if (h2 && h2.parentNode) h2.insertAdjacentElement('afterend', tabList);
			else mapNode.insertBefore(tabList, mapNode.firstChild);

			// Group `.cbi-value[data-name]` inside each original `.cbi-section-node[data-section-id]`
			for (const secNode of mapNode.querySelectorAll('.cbi-section-node[data-section-id]')) {
				const secId = secNode.getAttribute('data-section-id');
				const secWrap = secNode.closest('.cbi-section');
				if (secWrap) sectionContainers[secId] = secWrap;

				const panelsForSec = {};
				const groupsForPanel = {};

				const ensurePanel = (tabId) => {
					if (!panelsForSec[tabId]) {
						const p = E('div', {
							'id': `bf-panel-${tabId}`,
							'role': 'tabpanel',
							'aria-labelledby': `bf-tab-${tabId}`,
							'class': 'bf-settings-panel',
							'data-bf-panel': tabId
						});
						panelsForSec[tabId] = p;
						panelNodes[tabId] = p;
						secNode.appendChild(p);
					}
					return panelsForSec[tabId];
				};

				const ensureGroup = (panel, groupId) => {
					const key = panel.id + ':' + groupId;
					if (!groupsForPanel[key]) {
						const meta = GROUP_META[groupId];
						const gEl = E('div', { 'class': 'bf-settings-group', 'data-bf-group': groupId });
						if (meta) {
							gEl.appendChild(E('h3', { 'class': 'bf-sec-title' }, [ bf.text(meta.title) ]));
							if (meta.caption)
								gEl.appendChild(E('p', { 'class': 'bf-help bf-settings-caption' }, [ bf.text(meta.caption) ]));
						}
						groupsForPanel[key] = gEl;
						panel.appendChild(gEl);
					}
					return groupsForPanel[key];
				};

				const values = Array.from(secNode.querySelectorAll(':scope > .cbi-value[data-name]'));
				for (const valEl of values) {
					const optName = valEl.getAttribute('data-name');
					const reg = layoutReg[`${secId}:${optName}`];
					if (!reg) continue;
					const panel = ensurePanel(reg.tab);
					if (reg.group)
						ensureGroup(panel, reg.group).appendChild(valEl);
					else
						panel.appendChild(valEl);
				}
			}

			// Hide group headings whose dependent options are all hidden by LuCI
			const syncGroups = () => {
				for (const grp of mapNode.querySelectorAll('.bf-settings-group')) {
					const vals = Array.from(grp.querySelectorAll(':scope > .cbi-value'));
					if (!vals.length) continue;
					const anyVisible = vals.some((v) => !v.classList.contains('hidden') && !v.hidden);
					grp.hidden = !anyVisible;
				}
			};
			if (!mapNode.dataset.bfListenersBound) {
				mapNode.dataset.bfListenersBound = '1';
				mapNode.addEventListener('change', () => setTimeout(syncGroups, 0));
				mapNode.addEventListener('validation-failure', revealInvalid);
			}

			// Sync DPI strategy preset selector <-> always-visible nfqws2 arguments textarea
			const zapSel = mapNode.querySelector('.cbi-value[data-name="strategy_preset"] select');
			const zapTa = mapNode.querySelector('.cbi-value[data-name="custom_args"] textarea');
			if (zapSel && zapTa && !zapTa.dataset.bfZapretBound) {
				zapTa.dataset.bfZapretBound = '1';
				let prevPreset = zapSel.value || 'tls_multisplit';
				let customDraft = (prevPreset === 'custom')
					? zapTa.value
					: (uci.get('breakfree', 'zapret', 'custom_args') || '');
				const expandMessengerPorts = () => {
					const tcpInp = mapNode.querySelector('.cbi-value[data-name="ports_tcp"] input[type="text"]');
					const udpInp = mapNode.querySelector('.cbi-value[data-name="ports_udp"] input[type="text"]');
					if (tcpInp) {
						const nextTcp = mergePortTokens(tcpInp.value, ZAPRET_MESSENGERS_TCP_PORTS);
						if (nextTcp !== tcpInp.value) {
							tcpInp.value = nextTcp;
							tcpInp.dispatchEvent(new Event('change', { bubbles: true }));
						}
					}
					if (udpInp) {
						const nextUdp = mergePortTokens(udpInp.value, ZAPRET_MESSENGERS_UDP_PORTS);
						if (nextUdp !== udpInp.value) {
							udpInp.value = nextUdp;
							udpInp.dispatchEvent(new Event('change', { bubbles: true }));
						}
					}
				};
				zapSel.addEventListener('change', () => {
					const next = zapSel.value || 'tls_multisplit';
					if (prevPreset === 'custom')
						customDraft = zapTa.value;
					if (next !== 'custom' && ZAPRET_PRESET_TEMPLATES[next]) {
						zapTa.value = ZAPRET_PRESET_TEMPLATES[next];
					}
					else if (next === 'custom') {
						if (customDraft && customDraft.trim()) {
							zapTa.value = customDraft;
						}
						else {
							if (prevPreset === 'tls_quic_messengers')
								expandMessengerPorts();
							if (!zapTa.value.trim())
								zapTa.value = ZAPRET_PRESET_TEMPLATES.tls_quic_split;
							customDraft = zapTa.value;
						}
					}
					prevPreset = next;
				});
				zapTa.addEventListener('input', () => {
					customDraft = zapTa.value;
					if (zapSel.value !== 'custom') {
						const from = zapSel.value;
						zapSel.value = 'custom';
						prevPreset = 'custom';
						if (from === 'tls_quic_messengers')
							expandMessengerPorts();
						zapSel.dispatchEvent(new Event('change', { bubbles: true }));
					}
				});
			}
			setTimeout(syncGroups, 0);

			currentEngineMode = uci.get('breakfree', 'main', 'core') || 'auto';
			if (remoteDnsWidgetSync) remoteDnsWidgetSync();
			activateTab(activeTab, false);
		};

		const revealInvalid = () => {
			if (!currentMapNode) return;
			const bad = currentMapNode.querySelector('.cbi-input-invalid, .cbi-value-error');
			if (!bad) return;
			const p = bad.closest('[data-bf-panel]');
			if (p) activateTab(p.getAttribute('data-bf-panel'), true);
			const d = bad.closest('details');
			if (d) d.open = true;
			const inp = bad.matches('input:not([type="hidden"]),select,textarea')
				? bad
				: bad.querySelector('input:not([type="hidden"]),select,textarea');
			if (inp && typeof inp.focus === 'function')
				setTimeout(() => inp.focus(), 20);
		};

		const origParse = m.parse.bind(m);
		m.parse = function() {
			return origParse().catch((err) => {
				setTimeout(revealInvalid, 20);
				throw err;
			});
		};

		// Wrap m.renderContents so LuCI Save / Reset preserves unified subtab grouping
		const origRenderContents = m.renderContents.bind(m);
		m.renderContents = function(...args) {
			return Promise.resolve(origRenderContents(...args)).then((node) => {
				applySettingsLayout(node);
				return node;
			});
		};

		window.addEventListener('hashchange', () => {
			if (!currentMapNode) return;
			const next = hashToTab();
			if (next !== activeTab) activateTab(next, false);
		});

		const settingsFb = bf.feedback('');
		const rbBar = bf.createRollbackBar(uci, {
			feedbackEl: settingsFb,
			onApplied: (_st, meta) => {
				if (!meta?.warning) window.location.reload();
			}
		});
		rbBar.refresh(stData);

		return m.render().then((node) => E('div', { 'class': 'bf bf-settings' }, [ rbBar.el, settingsFb, node ]));
	}
});

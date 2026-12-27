// What is on each picture. Badge numbers are the step numbers in docs/, keep both in sync.
export async function scenes({ T, lang, cutAfter, open, click, set, has, shot, scene, sleep, run, until }) {
	const save = T('Save');

	await scene('ui-block', async () => {
		await open('rules');
		await click(T('Add rule'));
		await set(T('Block without proxy'), true);
		await run((t) => { window.bf.find(t).closest('label').id = 'bf-block'; }, T('Block without proxy'));
		await shot('ui-block', [], { area: '#bf-block', pad: 6 });
	});

	await scene('ui-stop', async () => {
		await open('status');
		await click(T('Manage ▾'));
		await has(T('Stop proxy'));
		await shot('ui-stop', [], { area: '#view .bf-menu[open] .bf-menu-pop .bf-danger', pad: 2 });
	});

	await scene('ui-scope', async () => {
		await open('settings', '#protection');
		await set(T('Protection scope'), 'strict');
		await run((t) => { window.bf.find(t).id = 'bf-scope'; }, T('Protection scope'));
		await shot('ui-scope', [], { area: '#bf-scope', label: T('Protection scope'), pad: 3 });
	});

	await scene('ui-profile', async () => {
		await open('rules');
		await shot('ui-profile', [], { area: '.bf-page-head select', label: T('Profile'), pad: 5 });
	});

	const checkDomain = async () => {
		await open('status');
		await run(() => {
			const i = [...document.querySelectorAll('#view input')].find((x) => /example\.org/.test(x.placeholder));
			i.id = 'bf-domain';
			i.value = 'chatgpt.com';
			i.dispatchEvent(new Event('input', { bubbles: true }));
			i.nextElementSibling?.click();
			i.parentElement.parentElement.id = 'bf-trace';
			i.parentElement.querySelector('button').id = 'bf-go';
		});
		await until(() => /chatgpt\.com/.test(document.querySelector('#bf-trace').innerText));
		await sleep(1500);
	};
	await scene('ui-protected', async () => {
		await checkDomain();
		await has(T('Protected'));
		await shot('ui-protected', [], { area: '#bf-trace .bf-verdict-facts .bf-dot', pad: 2 });
	});
	await scene('ui-dns-answer', async () => {
		await checkDomain();
		await click(T('DNS and matched pattern'));
		const label = T('Direct DNS without the proxy');
		await run((t) => {
			window.bf.text(t).nextElementSibling.querySelector('.bf-mono').id = 'bf-direct-dns';
		}, label);
		await shot('ui-dns-answer', [], { area: '#bf-direct-dns', label, pad: 3 });
	});
	await scene('ui-check', async () => {
		await checkDomain();
		await run(() => {
			const box = document.querySelector('#bf-trace');
			const r = [...box.querySelectorAll('*')].find((x) => x.children.length === 0 && x.textContent.trim() === 'chatgpt.com');
			(r.parentElement || r).id = 'bf-answer';
		});
		await shot('ui-check', [['#bf-domain'], ['#bf-go'], ['#bf-answer']], { area: '#bf-trace' });
	});

	await scene('ui-status', async () => {
		await open('status');
		// The demo router has no traffic, so the counters are a sample
		await run(async () => {
			const bf = await L.require('breakfree.common');
			const real = bf.callStatusLive;
			let n = 0;
			bf.callStatusLive = () => real().then((d) => {
				n++;
				Object.assign(d.live.counters, { ok: true, blocked_packets: 0, active_devices: 6, table: 'sample', tproxy_bytes: 3.66e9, tproxy_down_bytes: 3.4e9 + n * 21e6, tproxy_up_bytes: 2.6e8 + n * 1.4e6 });
				d.live.proxy.connections = { total: 84, tcp: 65, udp: 19 };
				d.live.proxy.uptime_sec = 191000;
				d.live.memory = { rss_kb: 71000, available_kb: 246000, total_kb: 498000 };
				return d;
			});
		});
		await sleep(13000);
		await run((t) => { window.bf.text(t).closest('section, .bf-section').style.display = 'none'; }, T('Where will this connection go?'));
		await shot('ui-status');
	});

	await scene('ui-import', async () => {
		await open('nodes');
		await click(T('Import a link or config'));
		await run(() => {
			const t = window.bf.root().querySelector('textarea');
			t.id = 'bf-links';
			t.value = 'vless://11111111-2222-3333-4444-555555555555@198.51.100.20:443?security=tls&sni=server.example#My%20server';
			t.dispatchEvent(new Event('input', { bubbles: true }));
		});
		await shot('ui-import', [['#bf-links'], T('Preview')]);
	});

	await scene('ui-warp', async () => {
		await open('nodes');
		await click(T('Add WARP'));
		const terms = T('I accept the') + ' ' + T('terms of Cloudflare WARP');
		await set(terms, true);
		// Do not submit the form. The rule below uses the guest's local test peer.
		await shot('ui-warp', [T('Packet options'), terms, T('Add')]);
	});

	await scene('ui-awg', async () => {
		await open('nodes');
		await click(T('Import a link or config'));
		await run(() => {
			const file = window.bf.root().querySelector('input[type=file]');
			const data = new DataTransfer();
			const config = [
				'[Interface]', 'Address = 192.0.2.2/32', 'Jc = 4', 'Jmin = 20', 'Jmax = 60',
				'PrivateKey = ' + btoa('x'.repeat(32)), '[Peer]', 'PublicKey = ' + btoa('y'.repeat(32)),
				'Endpoint = 198.51.100.20:51820'
			].join('\n');
			data.items.add(new File([config], 'My server.conf'));
			file.files = data.files;
			file.dispatchEvent(new Event('change'));
		});
		const confirm = T('Import %d valid node(s)').replace('%d', '1');
		await has(confirm);
		await run(() => {
			const t = window.bf.root().querySelector('textarea');
			t.value = t.value.replace(/Key = .+/g, 'Key = …');
		});
		await shot('ui-awg', [T('Open a config file'), confirm]);
	});

	await scene('ui-warp-options', async () => {
		await open('nodes');
		await run((edit) => {
			const row = window.bf.text('WARP').closest('tr');
			[...row.querySelectorAll('button')].find((b) => b.title === edit).click();
		}, T('Edit'));
		await set(T('Packet options'), 'custom');
		await set(T('AmneziaWG parameters'), 'Jc = 4\nJmin = 40\nJmax = 70');
		await run((label) => {
			const fields = window.bf.find(label).closest('.bf-modal-form');
			fields.id = 'bf-packets';
			fields.scrollIntoView({ block: 'center' });
		}, T('Packet options'));
		await sleep(300);
		await shot('ui-warp-options', [T('Packet options'), T('AmneziaWG parameters')], { area: '#bf-packets', from: T('Packet options') });
	});

	await scene('ui-warp-rule', async () => {
		await open('rules');
		await click(T('Add rule'));
		await set(T('Rule name'), lang === 'ru' ? 'Мои сайты' : 'My sites');
		for (const domain of ['example.org', 'example.net']) {
			await set(T('What should match?'), domain);
			await click(T('Add'));
		}
		await click(T('Destination'));
		await run(() => window.bf.text('WARP').closest('button').click());
		await set(T('Block without proxy'), true);
		await shot('ui-warp-rule', [T('Rule name'), T('What should match?'), T('Action'), T('Destination'), T('Block without proxy'), save]);
	});

	await scene('ui-subscription', async () => {
		await open('nodes', '#subs');
		await click(T('Add subscription'));
		await set(T('Name'), 'My server');
		await set(T('Subscription URL'), 'https://provider.example/subscription');
		await shot('ui-subscription', [T('Name'), T('Subscription URL'), save]);
	});

	await scene('ui-nodes', async () => {
		await open('nodes');
		const all = T('Test all (%d)').replace('%d', '3');
		await click(all);
		await sleep(2000);
		await until(() => (document.querySelector('#view').innerText.match(/\d+ (ms|мс)/g) || []).length >= 3);
		for (let i = 0; i < 3; i++) await click(T('Check'));
		await until(() => (document.querySelector('#view').innerText.match(/IPinfo/g) || []).length >= 3);
		await shot('ui-nodes', [all]);
	});

	await scene('ui-rule', async () => {
		await open('rules');
		await click(T('Add rule'));
		await set(T('Rule name'), 'ChatGPT');
		await run((action, dest) => {
			const root = window.bf.root();
			[...root.querySelectorAll('.bf-menu-pop button')].find((x) => x.textContent.trim() === 'OpenAI').click();
			[...root.querySelectorAll('input')].find((x) => /example\.org/.test(x.placeholder)).id = 'bf-domain';
			window.bf.find(dest).id = 'bf-dest';
		}, T('Action'), T('Destination'));
		await click(T('Destination'));
		await run(() => window.bf.text('🇫🇮 Helsinki').closest('button').click());
		await set(T('Block without proxy'), true);
		await shot('ui-rule', [T('Rule name'), T('Popular presets ▾'), ['#bf-domain'], T('Action'), ['#bf-dest'], T('Block without proxy'), save]);
	});

	await scene('ui-apply', async () => {
		await open('rules');
		await click(T('Add rule'));
		await set(T('Rule name'), 'Work');
		await run(() => {
			const t = window.bf.root().querySelector('textarea');
			t.value = 'domain:work.example';
			t.dispatchEvent(new Event('input', { bubbles: true }));
			t.dispatchEvent(new Event('change', { bubbles: true }));
		});
		await click(save);
		await has(T('Apply'));
		await shot('ui-apply', [T('Apply')]);
		await click(T('Discard'));
		await sleep(1500);
	});

	await scene('ui-device', async () => {
		await open('rules', '#devices');
		await click(T('Add device'));
		await set(T('Name'), 'TV');
		await set(T('Address'), '02:00:00:12:34:56');
		await shot('ui-device', [T('Device'), T('Action'), save]);
	});

	await scene('ui-list', async () => {
		await open('rules', '#lists');
		await click(T('Add list'));
		await set(T('Name'), 'My sites');
		await set(T('List URL'), 'https://lists.example/my-sites.txt');
		await shot('ui-list', [T('Name'), T('List URL'), T('Format'), T('Save & Fetch')]);
	});

	await scene('ui-balancer', async () => {
		await open('nodes', '#balancers');
		await click(T('Edit'));
		await shot('ui-balancer', [T('Name'), T('Strategy'), T('Add'), save]);
	});

	await scene('ui-zapret', async () => {
		await open('settings', '#dpi');
		await cutAfter(T('Strategy preset'));
		await shot('ui-zapret', [T('Enable Zapret2'), T('Strategy preset'), T('Save & Apply')]);
	});

	await scene('ui-strategy', async () => {
		await open('settings', '#dpi');
		await run(() => {
			const t = [...document.querySelectorAll('#view textarea')].find((x) => /--lua-desync/.test(x.value));
			t.id = 'bf-args';
			t.value = '# HTTPS\n--filter-tcp=443\n--lua-desync=multisplit:pos=2,midsld';
			t.rows = 5;
			t.dispatchEvent(new Event('input', { bubbles: true }));
			t.dispatchEvent(new Event('change', { bubbles: true }));
		});
		await sleep(500);
		await cutAfter(T('nfqws2 arguments'));
		await shot('ui-strategy', [T('Strategy preset'), ['#bf-args'], T('Save & Apply')]);
	});

	await scene('ui-protection', async () => {
		await open('settings', '#protection');
		await set(T('Protection scope'), 'strict');
		await cutAfter(T('Protection scope'));
		await shot('ui-protection', [T('Enable IP leak protection'), T('Protection scope'), T('Save & Apply')]);
	});

	await scene('ui-dns', async () => {
		await open('settings', '#dns');
		await shot('ui-dns', [[`=${T('Secure DNS')}`]], { from: T('Router DNS (dnscrypt-proxy2)'), to: T('Per-domain DNS & Hosts') });
	});

	await scene('ui-server', async () => {
		await open('servers');
		await click(T('Add server'));
		await set(T('Name'), 'Home');
		await run((t) => {
			const el = window.bf.find(t);
			el.value = [...el.options].find((o) => /^Shadowsocks/.test(o.text)).value;
			el.dispatchEvent(new Event('change', { bubbles: true }));
		}, T('Protocol'));
		await sleep(500);
		await set(T('Open WAN port'), true);
		await shot('ui-server', [T('Name'), T('Protocol'), T('Listen port'), T('Open WAN port'), save]);
	});

	await scene('ui-qr', async () => {
		await open('servers');
		await click(T('Share / QR'));
		await set(T('Public address'), 'home.example');
		await sleep(800);
		await shot('ui-qr');
	});


	await scene('ui-updates', async () => {
		await open('settings');
		// Newer versions appear in the feed rarely, so the answer of the router is a sample
		await run(async () => {
			const bf = await L.require('breakfree.common');
			const c = (id, label, installed_version, available_version = installed_version, more = {}) => {
				const update = installed_version !== available_version;
				return { id, label, installed: true, installed_version, available_version, can_update: update, can_remove: true, status: update ? 'update_available' : 'up_to_date', ...more };
			};
			bf.callPackagesStatus = async () => ({
				ok: true, mgr: 'apk', updatable_count: 2, storage: {},
				feed: { configured: true, key_present: true, sig_ok: true, index_present: true, last_checked: Date.now() / 1000 },
				components: [
					c('breakfree', 'breakfree', '1.1.0-r1', '1.1.0-r1', { i18n_count: 1, current_installed_size: 1468006, installed_size: 1468006 }),
					c('xray-core', 'xray-core', '26.11.9-r2', '26.12.22-r10', { can_remove: false, current_installed_size: 25165824, installed_size: 25690112 }),
					c('sing-box', 'sing-box', '1.13.21-r2', '1.14.11-r10', { current_installed_size: 17196646, installed_size: 17616076 }),
					c('nfqws2', 'nfqws2', '1.0.9-r1', '1.0.9-r1', { can_remove: false, current_installed_size: 350208, installed_size: 350208 }),
					c('breakfree-awg', 'AmneziaWG (breakfree-awg)', '1.1.0-r1', '1.1.0-r1', { current_installed_size: 5452595, installed_size: 5452595 }),
					c('dnscrypt-proxy2', 'dnscrypt-proxy2', '2.1.15-r2', '2.1.15-r2', { source: 'openwrt', current_installed_size: 5033165, installed_size: 5033165 })
				]
			});
		});
		await click(T('Updates'));
		await has('xray-core');
		await run(() => { for (const el of document.querySelectorAll('.bf-updates-foot, .cbi-page-actions')) el.style.display = 'none'; });
		await shot('ui-updates', [T('Check for updates'), T('Update')]);
	});

	await scene('ui-diagnostics', async () => {
		await open('diagnostics');
		await click(T('Run checks'));
		await sleep(6000);
		await click(T('Show details'));
		await shot('ui-diagnostics', [T('Run checks')], { to: T('Geodata lookup'), gap: 46 });
	});

	// Switches the active profile of the router and back
	const profile = async (id) => {
		await open('rules');
		await run((v) => {
			const el = [...document.querySelectorAll('#view select')].find((x) => [...x.options].some((o) => o.value === 'global_proxy'));
			el.value = v;
			el.dispatchEvent(new Event('change', { bubbles: true }));
		}, id);
		await sleep(6000);
	};
	await scene('ui-global', async () => {
		await profile('global_proxy');
		await shot('ui-global', [], { area: '.bf-page-head select', label: T('Profile'), pad: 5 });
		await profile('selective');
	});
	await scene('ui-default', async () => {
		await profile('global_proxy');
		await open('rules');
		await click(T('Change default'));
		await sleep(500);
		await shot('ui-default', [T('Default route for unmatched traffic'), T('Default destination')]);
		await profile('selective');
	});
}

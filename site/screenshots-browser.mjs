// Takes docs/images/<lang>/ui-chrome-dns.png: the secure DNS switch in the settings of Chromium, turned off.
// Usage: node site/screenshots-browser.mjs en|ru
// Policies of this computer are hidden from the browser with bubblewrap, otherwise the switch may be locked.
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const lang = process.argv[2];
const out = join(dirname(fileURLToPath(import.meta.url)), `../docs/images/${lang}/ui-chrome-dns.png`);
const profile = mkdtempSync(join(tmpdir(), 'bf-chrome-'));
const chrome = spawn('bwrap', ['--dev-bind', '/', '/', '--tmpfs', '/etc/chromium/policies', 'chromium', '--headless=new', '--disable-gpu',
	`--lang=${lang}`, `--user-data-dir=${profile}`, '--remote-debugging-port=0', 'about:blank'], {
	env: { ...process.env, LANGUAGE: lang, LANG: lang === 'ru' ? 'ru_RU.UTF-8' : 'en_US.UTF-8' }, stdio: ['ignore', 'ignore', 'pipe']
});
const port = await new Promise((resolve) => {
	let buf = '';
	chrome.stderr.on('data', (d) => { buf += d; const m = /127\.0\.0\.1:(\d+)/.exec(buf); if (m) resolve(m[1]); });
});
const target = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((t) => t.type === 'page');
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => { ws.onopen = r; });
let id = 0;
const waiting = new Map();
ws.onmessage = (e) => { const m = JSON.parse(e.data); waiting.get(m.id)?.(m.result); waiting.delete(m.id); };
const cdp = (method, params = {}) => new Promise((r) => { waiting.set(++id, r); ws.send(JSON.stringify({ id, method, params })); });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

await cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: 'dark' }] });
await cdp('Emulation.setDeviceMetricsOverride', { width: 1000, height: 1500, deviceScaleFactor: 2, mobile: false });
await cdp('Page.navigate', { url: 'chrome://settings/security' });
await sleep(2500);
const box = (await cdp('Runtime.evaluate', { returnByValue: true, awaitPromise: true, expression: `(async () => {
	const find = (root, sel) => root.querySelector(sel) || [...root.querySelectorAll('*')].map((x) => x.shadowRoot && find(x.shadowRoot, sel)).find(Boolean);
	const dns = find(document, 'settings-secure-dns');
	const toggle = find(dns.shadowRoot, '#secureDnsToggle');
	if (toggle.checked) toggle.click();
	await new Promise((r) => setTimeout(r, 900));
	const confirm = find(document, 'settings-secure-dns-dialog');
	if (confirm) { find(confirm.shadowRoot, '.action-button').click(); await new Promise((r) => setTimeout(r, 900)); }
	const r = dns.getBoundingClientRect();
	const s = (find(toggle.shadowRoot, 'cr-toggle') || toggle).getBoundingClientRect();
	const b = document.createElement('div');
	b.style.cssText = 'position:absolute;z-index:99999;box-sizing:border-box;border:3px solid #ff5a4f;border-radius:14px;left:' + (s.left - 9) + 'px;top:' + (s.top - 9) + 'px;width:' + (s.width + 18) + 'px;height:' + (s.height + 18) + 'px';
	document.body.append(b);
	return { off: !toggle.checked, x: r.left, y: r.top, width: r.width, height: r.height };
})()` })).result?.value;
if (!box?.off) throw new Error('the switch is not off');
const clip = { x: Math.floor(box.x), y: Math.floor(box.y) - 14, width: Math.ceil(box.width), height: Math.ceil(box.height) + 28, scale: 1 };
const { data } = await cdp('Page.captureScreenshot', { format: 'png', clip });
writeFileSync(out, Buffer.from(data, 'base64'));
console.log(lang, clip.width, clip.height);
chrome.kill();
await sleep(500);
rmSync(profile, { recursive: true, force: true });
process.exit(0);

// Opens every page of a built website on a desktop and a phone and fails when something is cut off:
// content wider than its box, a page that scrolls sideways, or a picture that does not load.
// Usage: node site/check-layout.mjs <site-dir> [<dir for screenshots of all pages> [dark|light]]
// Drives headless Chromium over the DevTools protocol, no packages needed (Node 22+).
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';

const root = resolve(process.argv[2]);
const [shots, theme = 'light'] = process.argv.slice(3);
const pages = readdirSync(root, { recursive: true }).filter((f) => f.endsWith('.html')).sort();
const profile = mkdtempSync(join(tmpdir(), 'bf-layout-'));
const chrome = spawn(process.env.CHROMIUM || 'chromium', ['--headless=new', '--disable-gpu', '--no-sandbox', '--hide-scrollbars', '--no-first-run',
	`--user-data-dir=${profile}`, '--remote-debugging-port=0', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
const port = await new Promise((ok) => {
	let buf = '';
	chrome.stderr.on('data', (d) => { buf += d; const m = /127\.0\.0\.1:(\d+)/.exec(buf); if (m) ok(m[1]); });
});
const target = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((t) => t.type === 'page');
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((ok) => { ws.onopen = ok; });
let id = 0;
const waiting = new Map();
let loaded = () => {};
ws.onmessage = (e) => {
	const m = JSON.parse(e.data);
	if (m.method === 'Page.loadEventFired') loaded();
	waiting.get(m.id)?.(m);
	waiting.delete(m.id);
};
const cdp = (method, params = {}) => new Promise((ok, fail) => {
	waiting.set(++id, (m) => (m.error ? fail(new Error(`${method}: ${m.error.message}`)) : ok(m.result)));
	ws.send(JSON.stringify({ id, method, params }));
});

const problems = async () => {
	for (const img of document.images) img.loading = 'eager';
	await Promise.all([...document.images].map((i) => i.decode().catch(() => {})));
	await document.fonts.ready;
	const out = [];
	const name = (el) => `${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''}${typeof el.className === 'string' && el.className ? '.' + el.className.split(' ')[0] : ''} "${el.textContent.trim().slice(0, 40)}"`;
	const page = document.documentElement;
	if (page.scrollWidth > innerWidth) out.push(`the page is ${page.scrollWidth}px wide, the window ${innerWidth}px`);
	for (const img of document.images) if (!img.naturalWidth) out.push(`picture not loaded: ${img.getAttribute('src')}`);
	for (const el of document.querySelectorAll('main *, header *, .side *')) {
		if (!el.getClientRects().length || el.closest('svg, [hidden], .skip')) continue;
		// A table may scroll in its own box on a phone, but not on a desktop
		if (el.matches('.scroll') && innerWidth < 700) continue;
		if (el.clientWidth && el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).overflowX !== 'visible') out.push(`cut off by ${el.scrollWidth - el.clientWidth}px: ${name(el)}`);
		const r = el.getBoundingClientRect();
		if (r.right > innerWidth + 1 && !el.closest('.scroll')) out.push(`outside the window: ${name(el)}`);
	}
	for (const code of document.querySelectorAll('.code')) {
		const b = code.querySelector('.copy').getBoundingClientRect(), range = document.createRange();
		range.selectNodeContents(code.querySelector('pre'));
		const lines = [...range.getClientRects()].filter((r) => r.width);
		if (!lines.length) continue;
		if (lines.some((r) => r.left < b.right - 1 && b.left < r.right - 1 && r.top < b.bottom - 1 && b.top < r.bottom - 1)) out.push(`copy button over the text: ${name(code)}`);
		if (Math.min(...lines.map((r) => r.top)) - code.getBoundingClientRect().top > 30) out.push(`gap above the code: ${name(code)}`);
	}
	for (const svg of document.querySelectorAll('.diagram svg, .map svg')) {
		if (!svg.getClientRects().length) continue;
		const box = svg.parentElement.getBoundingClientRect();
		const frame = svg.getBoundingClientRect();
		const texts = [...svg.querySelectorAll('text')].map((t) => [t, t.getBoundingClientRect()]);
		const hubs = svg.closest('.diagram') ? [...svg.querySelectorAll('.hub, .dot')].map((h) => h.getBoundingClientRect()) : [];
		for (const [t, r] of texts) {
			if (hubs.some((h) => r.left < h.right - 1 && h.left < r.right - 1 && r.top < h.bottom - 4 && h.top < r.bottom - 4)) out.push(`diagram label on a station: "${t.textContent}"`);
			if (r.right > Math.min(box.right, frame.right) || r.left < Math.max(box.left, frame.left) || r.top < Math.max(box.top, frame.top) || r.bottom > Math.min(box.bottom, frame.bottom)) out.push(`diagram label outside: "${t.textContent}"`);
			for (const [u, q] of texts)
				if (t !== u && t.compareDocumentPosition(u) & 4 && r.left < q.right - 1 && q.left < r.right - 1 && r.top < q.bottom - 5 && q.top < r.bottom - 5) out.push(`diagram labels overlap: "${t.textContent}" and "${u.textContent}"`);
		}
	}
	return [...new Set(out)];
};

let bad = 0;
await cdp('Page.enable');
await cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: theme }] });
// The language redirect of the start page must not replace the page under test
await cdp('Emulation.setLocaleOverride', { locale: 'en-US' });
for (const width of [1240, 390]) {
	await cdp('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: false });
	for (const page of pages) {
		const done = new Promise((ok) => { loaded = ok; });
		await cdp('Page.navigate', { url: `file://${join(root, page)}` });
		await done;
		const r = await cdp('Runtime.evaluate', { expression: `(${problems})()`, awaitPromise: true, returnByValue: true });
		for (const p of r.result.value ?? [r.exceptionDetails.text]) { bad++; console.error(`${page} at ${width}px: ${p}`); }
		if (shots) {
			const { cssContentSize: size } = await cdp('Page.getLayoutMetrics');
			const { data } = await cdp('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true, clip: { ...size, width, scale: 1 } });
			mkdirSync(shots, { recursive: true });
			writeFileSync(join(shots, `${width}-${relative('.', page).replaceAll('/', '_')}.png`), Buffer.from(data, 'base64'));
		}
	}
}
// Let the browser quit by itself: after a plain kill its child processes still write to the profile
const gone = new Promise((ok) => { chrome.on('exit', ok); setTimeout(ok, 10000); });
cdp('Browser.close').catch(() => {});
await gone;
chrome.kill();
try {
	rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
} catch (e) {
	console.error(`check-layout: temporary files stay in ${profile}: ${e.message}`);
}
console.log(`check-layout: ${pages.length} pages at 2 widths, ${bad} problems`);
process.exit(bad ? 1 : 0);

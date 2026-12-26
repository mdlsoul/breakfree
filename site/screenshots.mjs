// Takes the numbered screenshots of docs/images/<lang>/ui-*.png from the demo VM, see screenshots.sh.
// Usage: node screenshots.mjs <base-url> <en|ru> <out-dir> [only-names] [demo|tunnels]
// Drives headless Chromium over the DevTools protocol, no packages needed (Node 22+).
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const [base, lang, out, only, phase = 'demo'] = process.argv.slice(2);
const WIDTH = 860;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// UI texts come from the translation file, so the script follows label changes
const po = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../luci-app-breakfree/po/ru/breakfree.po'), 'utf8');
const T = (en) => {
	if (lang === 'en') return en;
	const at = po.indexOf(`\nmsgid ${JSON.stringify(en)}\n`);
	const m = at < 0 ? null : /msgstr (".*")/.exec(po.slice(at));
	if (!m) throw new Error(`no translation: ${en}`);
	return JSON.parse(m[1]);
};

const profile = mkdtempSync(join(tmpdir(), 'bf-shots-'));
const chrome = spawn(process.env.CHROMIUM || 'chromium', ['--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run',
	`--user-data-dir=${profile}`, '--remote-debugging-port=0', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
const port = await new Promise((resolve) => {
	let buf = '';
	chrome.stderr.on('data', (d) => { buf += d; const m = /127\.0\.0\.1:(\d+)/.exec(buf); if (m) resolve(m[1]); });
});
const target = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((t) => t.type === 'page');
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => { ws.onopen = r; });
let id = 0;
const waiting = new Map();
ws.onmessage = (e) => { const m = JSON.parse(e.data); waiting.get(m.id)?.(m); waiting.delete(m.id); };
const cdp = (method, params = {}) => new Promise((resolve, reject) => {
	waiting.set(++id, (m) => (m.error ? reject(new Error(`${method}: ${m.error.message}`)) : resolve(m.result)));
	ws.send(JSON.stringify({ id, method, params }));
});
const run = async (fn, ...args) => {
	const r = await cdp('Runtime.evaluate', { expression: `(${fn})(...${JSON.stringify(args)})`, awaitPromise: true, returnByValue: true });
	if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
	return r.result.value;
};
const size = (height) => cdp('Emulation.setDeviceMetricsOverride', { width: WIDTH, height, deviceScaleFactor: 2, mobile: false });

const helpers = () => {
	const visible = (el) => el.getClientRects().length > 0;
	const root = () => (document.body.classList.contains('modal-overlay-active') && document.querySelector('#modal_overlay .modal')) || document.querySelector('#view') || document.body;
	const own = (el) => [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.data).join('').trim();
	const norm = (s) => (s || '').replace(/\s+/g, ' ').trim();
	// A control with this text; else the control next to a label with this text
	const find = (text, scope) => {
		const all = [...(scope || root()).querySelectorAll('*')].filter(visible);
		const button = all.find((el) => /^(BUTTON|A|SUMMARY)$/.test(el.tagName) && (norm(el.textContent) === text || norm(el.value) === text));
		if (button) return button;
		const check = all.find((el) => el.tagName === 'LABEL' && norm(el.textContent) === text && el.querySelector('input[type=checkbox]'));
		if (check) return check.querySelector('input');
		const label = all.find((el) => (own(el) === text || norm(el.textContent) === text) && !el.querySelector('input,select,textarea,button'));
		if (!label) return null;
		const box = label.closest('.cbi-value, .bf-field') || label.parentElement;
		return box.querySelector('input:not([type=hidden]),select,textarea,.cbi-dropdown,button') || label;
	};
	const text = (t) => [...root().querySelectorAll('*')].find((el) => visible(el) && own(el) === t);
	window.bf = { visible, root, find, norm, text };
};

const until = async (fn, ...args) => {
	for (let i = 0; i < 60; i++) {
		if (await run(fn, ...args)) return;
		await sleep(250);
	}
	throw new Error(`timeout: ${fn} ${JSON.stringify(args)}`);
};
const has = (text) => until((t) => !!window.bf?.find(t), text);
const open = async (page, hash = '') => {
	await cdp('Page.navigate', { url: 'about:blank' });
	await cdp('Page.navigate', { url: `${base}/cgi-bin/luci/admin/services/breakfree/${page}${hash}` });
	await until(() => document.readyState === 'complete' && !!document.querySelector('#view > *') && !document.querySelector('#view .spinning'));
	await run(helpers);
	await sleep(1200);
};
const click = async (text) => {
	await has(text);
	await run((t) => window.bf.find(t).click(), text);
	await sleep(700);
};
const set = async (text, value) => {
	await has(text);
	await run((t, v) => {
		const el = window.bf.find(t);
		el.focus();
		if (el.type === 'checkbox') { if (el.checked !== v) el.click(); } else el.value = v;
		el.dispatchEvent(new Event('input', { bubbles: true }));
		el.dispatchEvent(new Event('change', { bubbles: true }));
		el.blur();
	}, text, value);
	await sleep(300);
};
// Hide everything between the row with this label and the buttons at the bottom of a settings page
const cutAfter = (text) => run((t) => {
	let el = window.bf.find(t).closest('.cbi-value');
	for (; el && el.id !== 'view'; el = el.parentElement)
		for (let n = el.nextElementSibling; n; n = n.nextElementSibling)
			if (!n.matches('.cbi-page-actions') && !n.querySelector('.cbi-page-actions')) n.style.display = 'none';
}, text);
// marks: [text or [css selector] or ['=exact text'], ...] in step order. area: css selector, default the dialog or the page
const shot = async (name, marks = [], { area, label, from, to, gap = 24, pad = 14 } = {}) => {
	const missing = await run((list) => {
		const lost = [];
		list.forEach((m, i) => {
			const el = Array.isArray(m) ? (m[0].startsWith('=') ? window.bf.text(m[0].slice(1)) : document.querySelector(m[0])) : window.bf.find(m);
			if (!el) { lost.push(m); return; }
			const r = el.getBoundingClientRect();
			const b = document.createElement('div');
			b.className = 'bf-badge';
			b.textContent = i + 1;
			const small = /^(checkbox|radio)$/.test(el.type);
			// A checkbox gets its number after its own label
			const label = small && el.closest('label');
			let end = r.right;
			if (label) { const range = document.createRange(); range.selectNodeContents(label); end = range.getBoundingClientRect().right; }
			const text = Array.isArray(m) && m[0].startsWith('=');
			const x = small || text ? end + 8 : Math.min(r.right - 12, innerWidth - 38);
			b.style.cssText = `position:absolute;z-index:99999;width:24px;height:24px;border-radius:50%;background:#2a4bd0;color:#fff;
				font:700 14px/24px sans-serif;text-align:center;box-shadow:0 0 0 2px #fff;
				left:${scrollX + x}px;top:${scrollY + (small || text ? r.top + r.height / 2 - 12 : r.top - 12)}px`;
			document.body.append(b);
		});
		document.activeElement?.blur();
		return lost;
	}, marks);
	if (missing.length) throw new Error(`${name}: not found: ${JSON.stringify(missing)}`);
	// from, to: headings where the picture starts and before which it ends
	const box = await run((sel, label, a, b, gap) => {
		const r = (sel ? document.querySelector(sel) : window.bf.root()).getBoundingClientRect();
		// Include the field name to the left, without the rest of the settings row.
		let left = r.left;
		if (label) {
			const range = document.createRange();
			range.selectNodeContents(window.bf.text(label));
			left = range.getBoundingClientRect().left;
		}
		const top = a ? window.bf.text(a).getBoundingClientRect().top : r.top;
		const bottom = b ? window.bf.text(b).getBoundingClientRect().top - gap : r.bottom;
		return { x: left + scrollX, y: top + scrollY, width: r.right - left, height: bottom - top };
	}, area || null, label || null, from || null, to || null, gap);
	const clip = { x: Math.max(0, box.x - pad), y: Math.max(0, box.y - pad), width: Math.min(WIDTH, box.width + 2 * pad), height: box.height + 2 * pad, scale: 1 };
	// Whole pixels, otherwise the browser resamples the picture and the text gets blurry
	clip.width = Math.ceil(clip.x + clip.width) - Math.floor(clip.x);
	clip.height = Math.ceil(clip.y + clip.height) - Math.floor(clip.y);
	clip.x = Math.floor(clip.x);
	clip.y = Math.floor(clip.y);
	const { data } = await cdp('Page.captureScreenshot', { format: 'png', clip, captureBeyondViewport: true });
	mkdirSync(out, { recursive: true });
	writeFileSync(join(out, `${name}.png`), Buffer.from(data, 'base64'));
	await run(() => document.querySelectorAll('.bf-badge').forEach((b) => b.remove()));
	console.log(`${lang} ${name} ${Math.round(clip.width)}x${Math.round(clip.height)}`);
};

let failed = 0;
const scene = async (name, fn) => {
	if (only && !only.split(',').includes(name)) return;
	if (['ui-awg', 'ui-warp-rule', 'ui-warp-options'].includes(name) !== (phase === 'tunnels')) return;
	try { await fn(); } catch (e) {
		failed++;
		console.error(`${lang} ${name}: ${e.message}`);
		const { data } = await cdp('Page.captureScreenshot', { format: 'png' });
		writeFileSync(join(tmpdir(), `bf-fail-${lang}-${name}.png`), Buffer.from(data, 'base64'));
	}
};

try {
	await cdp('Page.enable');
	await size(1000);
	await cdp('Page.navigate', { url: `${base}/cgi-bin/luci/` });
	await until(() => !!document.querySelector('input[type=password]'));
	await run(() => {
		const f = document.querySelector('input[type=password]').form;
		f.querySelector('[name=luci_username]').value = 'root';
		f.querySelector('input[type=password]').value = 'demo'; // set by screenshots-guest.sh
		(document.querySelector('.cbi-button-positive, button[type=submit], .btn') || f).click();
	});
	await until(() => !document.querySelector('input[type=password]') && document.readyState === 'complete');
	const { scenes } = await import('./screenshots-scenes.mjs');
	await scenes({ T, lang, cutAfter, open, click, set, has, shot, scene, sleep, run, until });
} finally {
	ws.close();
	chrome.kill();
	await new Promise((r) => { chrome.on('exit', r); setTimeout(r, 3000); });
	rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
}
process.exit(failed ? 1 : 0);

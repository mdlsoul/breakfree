'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const src = fs.readFileSync(
	path.join(__dirname, '../../luci-app-breakfree/htdocs/luci-static/resources/breakfree/awg.js'),
	'utf8'
);

function parseStyle(str) {
	const out = {};
	for (const part of String(str || '').split(';')) {
		const idx = part.indexOf(':');
		if (idx > 0) out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
	}
	return out;
}

function makeEl(tag, attrs, children) {
	const a = attrs || {};
	const kids = [].concat(children || []).filter((c) => c !== '' && c != null);
	const el = {
		tag,
		attrs: a,
		children: kids,
		style: parseStyle(a.style),
		disabled: Boolean(a.disabled),
		checked: Boolean(a.checked),
		value: a.value != null ? String(a.value) : '',
		textContent: kids.map((c) => (typeof c === 'string' ? c : (c.textContent || ''))).join(''),
		onclick: typeof a.click === 'function' ? a.click : null,
		listeners: {},
		addEventListener(ev, fn) {
			(this.listeners[ev] ||= []).push(fn);
		},
		dispatch(ev) {
			for (const fn of (this.listeners[ev] || [])) fn({ target: this, currentTarget: this });
		}
	};
	if (tag === 'select') {
		const firstOpt = kids.find((c) => c && c.tag === 'option');
		if (firstOpt) el.value = String(firstOpt.attrs.value ?? '');
	}
	return el;
}

function findAll(node, pred, out = []) {
	if (!node || typeof node !== 'object') return out;
	if (pred(node)) out.push(node);
	for (const c of (node.children || [])) findAll(c, pred, out);
	return out;
}

function loadAwg(bfOverrides) {
	let awg = null;
	let modal = null;
	let hideCount = 0;
	const bf = Object.assign({
		text: (s) => String(s),
		help: (s) => makeEl('div', { class: 'bf-help' }, [ String(s) ]),
		callJobStart: () => Promise.resolve({ id: 'j_1_1' }),
		callJobStatus: () => Promise.resolve({ status: 'done', result: { ok: true, connected: true, node: {} } }),
		callJobCancel: () => Promise.resolve({}),
		callPackagesRefresh: () => Promise.resolve({ id: 'j_r' }),
		callPackagesApply: () => Promise.resolve({ id: 'j_a' }),
		pollBgJob: () => Promise.resolve({ ok: true })
	}, bfOverrides || {});

	vm.runInNewContext(`
String.prototype.format = function(...args) { let i = 0; return this.replace(/%[sd]/g, () => String(args[i++])); };
(function(){\n` + src.replace(/^'require[^']*';\s*/gm, '') + '\n})()', {
		console, Promise, setTimeout, clearTimeout,
		_: (s) => s,
		E: makeEl,
		bf,
		rpc: { declare: () => () => Promise.resolve({}) },
		ui: {
			showModal: (title, body, cls) => { modal = { title, body: makeEl('div', {}, body), cls }; },
			hideModal: () => { hideCount++; }
		},
		baseclass: { extend: (o) => { awg = o; return o; } }
	});
	return { awg, bf, getModal: () => modal, getHideCount: () => hideCount };
}

function getDialogParts(modal) {
	const sel = findAll(modal.body, (n) => n.tag === 'select')[0];
	const ta = findAll(modal.body, (n) => n.tag === 'textarea')[0];
	const taWrap = findAll(modal.body, (n) => n.attrs?.class === 'bf-field' && findAll(n, (c) => c === ta).length > 0)[0];
	const cb = findAll(modal.body, (n) => n.tag === 'input' && n.attrs?.type === 'checkbox')[0];
	const btns = findAll(modal.body, (n) => n.tag === 'button');
	const addBtn = btns.find((b) => b.attrs?.class?.includes('cbi-button-action'));
	const progress = findAll(modal.body, (n) => n.attrs?.['aria-live'] === 'polite')[0];
	return { sel, ta, taWrap, cb, addBtn, progress };
}

const flush = () => new Promise((r) => setImmediate(r)).then(() => new Promise((r) => setImmediate(r)));

(async () => {
	// 1. masks(true) includes custom and excludes none; masks(false) includes both
	{
		const { awg } = loadAwg();
		const warpMasks = Array.from(awg.masks(true), ([ v ]) => v);
		assert.deepStrictEqual(warpMasks, [ 'auto', 'quic', 'simple', 'strong', 'custom' ]);
		const wgMasks = Array.from(awg.masks(false), ([ v ]) => v);
		assert.strictEqual(wgMasks[0], 'none');
		assert.strictEqual(wgMasks[wgMasks.length - 1], 'custom');
	}

	// 2. Dialog renders custom option, toggles textarea, requires non-empty non-comment params, sends params only for custom
	{
		const calls = [];
		const saved = [];
		let jobResolve = null;
		const { awg, getModal, getHideCount } = loadAwg({
			callJobStart: (kind, payload) => {
				calls.push({ kind, payload });
				return Promise.resolve({ id: 'j_100_1' });
			},
			callJobStatus: () => new Promise((r) => { jobResolve = r; })
		});
		awg.openWarpDialog({ live: { proxy: { awg_installed: true } } }, (n) => saved.push(n));
		const { sel, ta, taWrap, cb, addBtn, progress } = getDialogParts(getModal());

		assert.deepStrictEqual(sel.children.map((o) => o.attrs.value), [ 'auto', 'quic', 'simple', 'strong', 'custom' ]);
		assert.strictEqual(ta.attrs.class, 'bf-mono');
		assert.strictEqual(ta.attrs.placeholder, 'Jc = 4\nJmin = 40\nJmax = 70');
		assert.strictEqual(taWrap.style.display, 'none');
		assert.strictEqual(addBtn.disabled, true);

		// Accept terms on auto -> enabled
		cb.checked = true;
		cb.dispatch('change');
		assert.strictEqual(addBtn.disabled, false);

		// Switch to custom -> textarea shown, Add disabled while empty/whitespace/comment-only
		sel.value = 'custom';
		sel.dispatch('change');
		assert.strictEqual(taWrap.style.display, '');
		assert.strictEqual(addBtn.disabled, true);

		ta.value = '   \n\t  ';
		ta.dispatch('input');
		assert.strictEqual(addBtn.disabled, true);

		ta.value = '# comment only\n; another\n';
		ta.dispatch('input');
		assert.strictEqual(addBtn.disabled, true);

		// Programmatic click with empty/comment-only params shows inline error and starts no job
		addBtn.onclick();
		assert.strictEqual(calls.length, 0);
		assert.strictEqual(progress.textContent, 'Enter AmneziaWG parameters.');
		assert.strictEqual(progress.style.color, 'var(--bf-bad)');

		// Enter real params -> error clears, Add enabled
		ta.value = '  Jc = 4\nJmin = 40\nJmax = 70  ';
		ta.dispatch('input');
		assert.strictEqual(progress.textContent, '');
		assert.strictEqual(addBtn.disabled, false);

		// Start warp_add -> controls disabled while busy, payload includes trimmed params
		addBtn.onclick();
		await flush();
		assert.strictEqual(cb.disabled, true);
		assert.strictEqual(sel.disabled, true);
		assert.strictEqual(ta.disabled, true);
		assert.strictEqual(addBtn.disabled, true);
		assert.deepStrictEqual(JSON.parse(JSON.stringify(calls)), [ {
			kind: 'warp_add',
			payload: { accept_terms: true, mask: 'custom', params: 'Jc = 4\nJmin = 40\nJmax = 70' }
		} ]);

		// Complete connected -> modal hides and onNode preserves awg_mask + awg_params
		jobResolve({
			status: 'done',
			result: {
				ok: true,
				connected: true,
				node: { protocol: 'amneziawg', warp: '1', awg_mask: 'custom', awg_params: 'Jc = 4\nJmin = 40\nJmax = 70', port: '500' }
			}
		});
		await flush();
		assert.strictEqual(getHideCount(), 1);
		assert.strictEqual(saved.length, 1);
		assert.strictEqual(saved[0].name, 'WARP');
		assert.strictEqual(saved[0].awg_mask, 'custom');
		assert.strictEqual(saved[0].awg_params, 'Jc = 4\nJmin = 40\nJmax = 70');
		assert.strictEqual(saved[0].port, '500');
	}

	// 3. Switching back from custom to auto omits params from warp_add payload
	{
		const calls = [];
		const { awg, getModal } = loadAwg({
			callJobStart: (kind, payload) => {
				calls.push({ kind, payload });
				return Promise.resolve({ id: 'j_100_2' });
			},
			callJobStatus: () => Promise.resolve({ status: 'done', result: { ok: true, connected: true, node: { awg_mask: 'auto' } } })
		});
		awg.openWarpDialog({ live: { proxy: { awg_installed: true } } }, () => {});
		const { sel, ta, taWrap, cb, addBtn } = getDialogParts(getModal());
		cb.checked = true;
		cb.dispatch('change');
		sel.value = 'custom';
		sel.dispatch('change');
		ta.value = 'Jc = 4\nJmin = 40\nJmax = 70';
		ta.dispatch('input');
		sel.value = 'auto';
		sel.dispatch('change');
		assert.strictEqual(taWrap.style.display, 'none');
		addBtn.onclick();
		await flush();
		assert.deepStrictEqual(JSON.parse(JSON.stringify(calls)), [ { kind: 'warp_add', payload: { accept_terms: true, mask: 'auto' } } ]);
		assert.strictEqual('params' in calls[0].payload, false);
	}

	// 4. Invalid params failure from backend shows clear message and unlocks form for editing
	{
		const { awg, getModal } = loadAwg({
			callJobStart: () => Promise.resolve({ id: 'j_100_3' }),
			callJobStatus: () => Promise.resolve({
				status: 'failed',
				result: { ok: false, code: 'invalid_params', error: 'line 1: is not an AmneziaWG parameter' },
				error: 'line 1: is not an AmneziaWG parameter'
			})
		});
		awg.openWarpDialog({ live: { proxy: { awg_installed: true } } }, () => {});
		const { sel, ta, cb, addBtn, progress } = getDialogParts(getModal());
		cb.checked = true;
		sel.value = 'custom';
		sel.dispatch('change');
		ta.value = 'Bad = 1';
		ta.dispatch('input');
		addBtn.onclick();
		await flush();
		assert.strictEqual(progress.textContent, 'Invalid AmneziaWG parameters: line 1: is not an AmneziaWG parameter');
		assert.strictEqual(progress.style.color, 'var(--bf-bad)');
		assert.strictEqual(cb.disabled, false);
		assert.strictEqual(sel.disabled, false);
		assert.strictEqual(ta.disabled, false);
		assert.strictEqual(addBtn.disabled, false);

		// Fixing input clears error
		ta.value = 'Jc = 4\nJmin = 40\nJmax = 70';
		ta.dispatch('input');
		assert.strictEqual(progress.textContent, '');
	}

	// 5. "Add anyway" when Cloudflare does not answer preserves awg_mask + awg_params and keeps inputs locked
	{
		const saved = [];
		const { awg, getModal, getHideCount } = loadAwg({
			callJobStart: () => Promise.resolve({ id: 'j_100_4' }),
			callJobStatus: () => Promise.resolve({
				status: 'done',
				result: {
					ok: true,
					connected: false,
					node: { protocol: 'amneziawg', warp: '1', awg_mask: 'custom', awg_params: 'Jc = 4\nJmin = 40\nJmax = 70', port: '2408' }
				}
			})
		});
		awg.openWarpDialog({ live: { proxy: { awg_installed: true } } }, (n) => saved.push(n));
		const { sel, ta, cb, addBtn, progress } = getDialogParts(getModal());
		cb.checked = true;
		sel.value = 'custom';
		sel.dispatch('change');
		ta.value = 'Jc = 4\nJmin = 40\nJmax = 70';
		ta.dispatch('input');
		addBtn.onclick();
		await flush();

		assert.strictEqual(progress.textContent, 'The config is ready, but Cloudflare did not answer on any port.');
		assert.strictEqual(addBtn.textContent, 'Add anyway');
		assert.strictEqual(addBtn.disabled, false);
		assert.strictEqual(cb.disabled, true);
		assert.strictEqual(sel.disabled, true);
		assert.strictEqual(ta.disabled, true);

		addBtn.onclick();
		assert.strictEqual(getHideCount(), 1);
		assert.strictEqual(saved.length, 1);
		assert.strictEqual(saved[0].awg_mask, 'custom');
		assert.strictEqual(saved[0].awg_params, 'Jc = 4\nJmin = 40\nJmax = 70');
	}

	console.log('awg.js Add WARP custom params tests passed');
})().catch((e) => {
	console.error(e);
	process.exit(1);
});

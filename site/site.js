'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const store = {
	get(k) { try { return localStorage.getItem(k); } catch { return null; } },
	set(k, v) { try { localStorage.setItem(k, v); } catch { /* private window */ } }
};

/* Language: a Russian browser that opens the root page gets the Russian one, until the visitor chooses */
for (const a of document.querySelectorAll('[data-lang]'))
	a.addEventListener('click', () => store.set('lang', a.dataset.lang));
if (document.body.classList.contains('home') && document.documentElement.lang === 'en' &&
	!store.get('lang') && /^ru\b/i.test(navigator.language || ''))
	location.replace($('[data-lang="ru"]').href);

/* On phones the documentation menu starts closed */
const side = $('.side');
const narrow = matchMedia('(max-width: 899px)');
if (side) {
	/* The list can be taller than the window: show the current page in it */
	const list = $('nav', side), here = $('[aria-current]', side);
	/* Keep the place in the list from page to page, move it only when the current page is out of sight */
	list.scrollTop = +(sessionStorage.getItem('menu') || 0);
	if (here && (here.offsetTop < list.scrollTop || here.offsetTop + here.offsetHeight > list.scrollTop + list.clientHeight))
		list.scrollTop = here.offsetTop - list.clientHeight / 2;
	addEventListener('pagehide', () => sessionStorage.setItem('menu', list.scrollTop));
	side.open = !narrow.matches;
	narrow.addEventListener('change', () => { side.open = !narrow.matches; });
}

/* Copy buttons */
const copyLabel = document.documentElement.lang === 'ru' ? ['Скопировать', 'Скопировано'] : ['Copy', 'Copied'];
const icon = (d) => `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${d}"/></svg>`;
const icons = [icon('M9 9h11v11H9zM15 9V4H4v11h5'), icon('M5 13l5 5L20 7')];
for (const pre of document.querySelectorAll('pre')) {
	const b = document.createElement('button');
	b.type = 'button';
	b.className = 'copy';
	const show = (i) => {
		b.innerHTML = icons[i];
		b.title = copyLabel[i];
		b.setAttribute('aria-label', copyLabel[i]);
	};
	show(0);
	b.addEventListener('click', async () => {
		try {
			await navigator.clipboard.writeText(pre.innerText.trim());
			show(1);
			setTimeout(() => show(0), 1600);
		} catch {
			getSelection().selectAllChildren(pre);
		}
	});
	const box = document.createElement('div');
	box.className = 'code';
	pre.replaceWith(box);
	box.append(b, pre);
}

/* Install command */
const builder = $('#builder');
if (builder) {
	const cmd = $('#cmd'), space = $('#space');
	const base = cmd.textContent.split('--core ')[0];
	const sizes = Object.fromEntries(builder.dataset.space.split(',').map((x) => x.split(':')));
	const update = () => {
		const core = builder.elements.core.value;
		const extra = [...builder.querySelectorAll('[type=checkbox]:checked')].map((x) => x.value);
		/* Options do not break at their hyphens */
		cmd.replaceChildren(base, ...[`--core ${core}`, ...extra].flatMap((x, i) => {
			const el = document.createElement('span');
			el.textContent = x;
			return i ? [' ', el] : [el];
		}));
		space.textContent = space.textContent.replace(/\d+(?=\s(MB|МБ))/, sizes[core]);
		$('#core-hint').textContent = builder.querySelector('[name=core]:checked').dataset.hint;
	};
	builder.addEventListener('change', update);
	update();
	builder.hidden = false;
}

/* Search over all sections of the current language */
const q = $('#q'), hits = $('#hits');
let index = null;
const load = async () => {
	index = index || fetch(q.dataset.index).then((r) => r.json()).catch(() => []);
	return index;
};
const search = async () => {
	const words = q.value.toLowerCase().replace(/ё/g, 'е').split(/\s+/).filter((x) => x.length > 1);
	const items = words.length ? await load() : [];
	const root = q.dataset.index.replace('search.json', '');
	const found = [];
	for (const [url, page, heading, text] of items) {
		const h = `${page} ${heading}`.toLowerCase().replace(/ё/g, 'е'), b = text.toLowerCase().replace(/ё/g, 'е');
		if (!words.every((x) => h.includes(x) || b.includes(x))) continue;
		const hit = b.indexOf(words.find((x) => b.includes(x)) || '');
		const at = hit > 40 ? b.indexOf(' ', hit - 40) + 1 : 0;
		found.push({ url: root + url, page, heading, text: text.slice(at, at + 130), score: words.filter((x) => h.includes(x)).length });
	}
	found.sort((a, b) => b.score - a.score);
	hits.hidden = !words.length;
	hits.replaceChildren(...found.slice(0, 8).map((f) => {
		const li = document.createElement('li'), a = document.createElement('a');
		a.href = f.url;
		for (const [tag, text] of [['b', f.heading], ['span', f.heading === f.page ? '' : f.page], ['small', f.text]]) {
			const el = document.createElement(tag);
			el.textContent = text;
			a.append(el);
		}
		li.append(a);
		return li;
	}));
	if (!found.length) {
		const li = document.createElement('li');
		li.textContent = q.dataset.none;
		hits.append(li);
	}
};
$('.search').hidden = false;
q.addEventListener('focus', load, { once: true });
q.addEventListener('input', search);
document.addEventListener('click', (e) => { if (!e.target.closest('.search') || e.target.closest('#hits a')) hits.hidden = true; });
document.addEventListener('keydown', (e) => {
	if (e.key === 'Escape') hits.hidden = true;
	if (e.key === '/' && !/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) { e.preventDefault(); q.focus(); }
});

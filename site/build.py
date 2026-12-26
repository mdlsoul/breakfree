#!/usr/bin/env python3
"""Build the documentation website from docs/, docs/ru/ and site/.

Usage: python3 site/build.py --out DIR [--site-url https://owner.github.io/repo]

English pages go to DIR and DIR/docs, Russian ones to DIR/ru and DIR/ru/docs. All links are relative,
the pages load nothing from other hosts. A link to a missing page, heading or image fails the build.
Needs markdown-it-py (Debian and Ubuntu: python3-markdown-it).
"""
import argparse
import html
import json
import os
import re
import shutil
import struct
import sys
from pathlib import Path
from urllib.parse import unquote

from markdown_it import MarkdownIt

import diagrams

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
DEFAULT_URL = "https://mdlsoul.github.io/breakfree"
REPO_URL = "https://github.com/mdlsoul/breakfree"
LANGS = {
    "en": {"docs": ROOT / "docs", "prefix": ""},
    "ru": {"docs": ROOT / "docs" / "ru", "prefix": "ru/"},
}
errors = []


def slug(text, used):
    """Heading anchors as GitHub makes them, so the same links work in the repository."""
    base = re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")
    n = used.get(base, 0)
    used[base] = n + 1
    return f"{base}-{n}" if n else base


def inline_text(token):
    return "".join(t.content for t in token.children or [] if t.type in ("text", "code_inline"))


def interface_paths(body):
    """Decorate plain bold paths after Markdown escaping and search indexing."""
    def path(match):
        parts = match.group(1).split(" &gt; ")
        if len(parts) < 2:
            return match.group(0)
        steps = []
        for i, part in enumerate(parts):
            # Keep punctuation on the same line as the last label.
            suffix = match.group(2) if i == len(parts) - 1 else ""
            steps.append(f'<span>{"› " if i else ""}<b>{part}</b>{suffix}</span>')
        return f'<strong class="ui-path">{" ".join(steps)}</strong>'
    return re.sub(r"<strong>([^<]+)</strong>([.,:!?]?)", path, body)


def png_size(path):
    with open(path, "rb") as fh:
        return struct.unpack(">II", fh.read(24)[16:24])


def fill(template, values):
    def sub(m):
        if m.group(1) not in values:
            raise KeyError(f"no value for {{{{{m.group(1)}}}}}")
        return str(values[m.group(1)])
    return re.sub(r"\{\{(\w+)\}\}", sub, template)


class Page:
    def __init__(self, lang, path, on_site=True, text=None):
        self.lang, self.path, self.on_site = lang, path, on_site
        self.name = path.stem.lower()
        self.url = f"{LANGS[lang]['prefix']}docs/{self.name}.html"
        md = MarkdownIt("commonmark", {"html": False}).enable(["table", "strikethrough"])
        self.md = md
        raw = path.read_text(encoding="utf-8") if text is None else text
        self.tokens = md.parse(raw)
        # GitHub draws "> [!IMPORTANT]" as a highlighted note, so does the site
        for i, tok in enumerate(self.tokens):
            if tok.type == "blockquote_open" and self.tokens[i + 2].content.startswith("[!IMPORTANT]\n"):
                tok.attrSet("class", "important")
                del self.tokens[i + 2].children[:2]  # the mark and the line break after it
        self.title, self.toc, self.anchors, self.sections = "", [], set(), []
        used = {}
        for i, tok in enumerate(self.tokens):
            if tok.type == "heading_open":
                text = inline_text(self.tokens[i + 1])
                anchor = slug(text, used)
                tok.attrSet("id", anchor)
                self.anchors.add(anchor)
                if tok.tag == "h1":
                    self.title = self.title or text
                elif tok.tag in ("h2", "h3"):
                    self.toc.append((tok.tag, anchor, text))
                self.sections.append([anchor, text, ""])
            elif tok.type == "inline" and self.tokens[i - 1].type != "heading_open" and self.sections:
                self.sections[-1][2] += " " + inline_text(tok)
            elif tok.type == "fence" and self.sections:
                self.sections[-1][2] += " " + tok.content
        if on_site and not self.title:
            errors.append(f"{path}: no H1")

    def rel(self, target):
        return os.path.relpath(target, os.path.dirname(self.url)).replace(os.sep, "/")

    def link(self, href, pages):
        if re.match(r"[a-z]+:", href):
            return href
        target, _, anchor = unquote(href).partition("#")
        if not target:
            if anchor not in self.anchors:
                errors.append(f"{self.path}: no heading #{anchor}")
            return href
        file = (self.path.parent / target).resolve()
        if not file.exists():
            errors.append(f"{self.path}: missing {href}")
            return href
        page = pages.get(file)
        if page:
            if anchor and anchor not in page.anchors:
                errors.append(f"{self.path}: no heading #{anchor} in {target}")
            return self.rel(page.url) + (f"#{anchor}" if anchor else "")
        return f"{REPO_URL}/blob/main/{file.relative_to(ROOT)}" + (f"#{anchor}" if anchor else "")

    def render(self, pages, images):
        for tok in self.tokens:
            for t in tok.children or []:
                if t.type == "link_open":
                    t.attrSet("href", self.link(t.attrGet("href"), pages))
                elif t.type == "image":
                    if not self.on_site and re.match(r"https?:", t.attrGet("src")):
                        continue  # a badge
                    file = (self.path.parent / t.attrGet("src")).resolve()
                    if not file.exists():
                        errors.append(f"{self.path}: missing image {t.attrGet('src')}")
                        continue
                    if file.suffix == ".svg":
                        t.type, t.content = "html_inline", diagrams.inline(file.stem, self.lang, t.content)
                        continue
                    out = f"assets/{file.relative_to(ROOT / 'docs')}"
                    images[file] = out
                    w, h = png_size(file)
                    t.attrSet("src", self.rel(out))
                    if file.is_relative_to(diagrams.OUT) and w <= 1720:
                        w, h = w // 2, h // 2  # taken at double density
                    t.attrSet("width", str(w))
                    t.attrSet("height", str(h))
                    if h < 64:
                        t.attrSet("class", "detail")
                    t.attrSet("loading", "lazy")
        body = interface_paths(self.md.renderer.render(self.tokens, self.md.options, {}))
        body = re.sub(r'<p>(<figure class="diagram".*?</figure>)</p>', r"\1", body, flags=re.S)
        # Options and paths must not break at their hyphens and slashes
        def block(m):
            lines = m.group(2).rstrip("\n").count("\n") + 1
            words = re.sub(r"[^\s]+", lambda w: f'<span class="{"nb" if len(html.unescape(w.group(0))) <= 24 else "nb-wide"}">{w.group(0)}</span>' if len(html.unescape(w.group(0))) < 40 else w.group(0), m.group(2))
            return f'<pre{" class=\"long\"" if lines > 1 else ""}>{m.group(1)}{words}</code></pre>'
        body = re.sub(r"<pre>(<code[^>]*>)(.*?)</code></pre>", block, body, flags=re.S)
        def word(m):
            size = len(html.unescape(m.group(1)))
            return f'<code class="{"nb" if size <= 24 else "nb-wide"}">{m.group(1)}</code>' if size <= 40 else m.group(0)
        body = re.sub(r"<code>([^<]*)</code>", word, body)
        # A screenshot opens in full size
        body = re.sub(r'<img src="([^"]+/ui-[^"]+)"[^>]*>', r'<a class="shot" href="\1">\g<0></a>', body)
        body = body.replace("<table>", '<div class="scroll"><table>').replace("</table>", "</table></div>")
        return re.sub(r"<(h[23]) id=\"([^\"]+)\">(.*?)</\1>",
                      r'<\1 id="\2">\3 <a class="anchor" href="#\2" aria-hidden="true" tabindex="-1">#</a></\1>', body)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--site-url", default=DEFAULT_URL)
    args = ap.parse_args()
    out, site_url = args.out, args.site_url.rstrip("/")
    if not re.fullmatch(r"https?://[\w.:-]+(/[\w.~-]+)*", site_url):
        ap.error(f"bad --site-url: {site_url}")

    for name, langs in diagrams.DIAGRAMS.items():
        for lang in langs:
            file = diagrams.OUT / lang / f"{name}.svg"
            if not file.exists() or file.read_text(encoding="utf-8") != diagrams.svg_file(name, lang):
                errors.append(f"{file}: out of date, run python3 site/diagrams.py")

    pages = {}
    for lang, cfg in LANGS.items():
        for path in sorted(cfg["docs"].glob("*.md")):
            pages[path.resolve()] = Page(lang, path)
    by_url = {p.url: p for p in pages.values()}
    for name, lang in (("README.md", "en"), ("README.ru.md", "ru")):
        # Not on the website, but its links and images are checked
        Page(lang, ROOT / name, on_site=False).render(pages, {})
        for src in re.findall(r'\bsrc(?:set)?="([^"]+)"', (ROOT / name).read_text(encoding="utf-8")):
            if not (ROOT / src).exists():
                errors.append(f"{name}: missing image {src}")
    images = {}
    layout = (SITE / "layout.html").read_text(encoding="utf-8")
    landing = (SITE / "landing.html").read_text(encoding="utf-8")

    def write(url, text):
        dst = out / url
        dst.parent.mkdir(parents=True, exist_ok=True)
        # Everything is written for the default address, which is replaced here once
        dst.write_text(re.sub(re.escape(DEFAULT_URL) + r"(?![\w.-])", lambda _: site_url, text), encoding="utf-8")

    for lang, cfg in LANGS.items():
        s = json.loads((SITE / f"{lang}.json").read_text(encoding="utf-8"))
        s["ui"] = {k: html.escape(v) for k, v in s["ui"].items()}
        md = MarkdownIt("commonmark", {"html": False})
        s["landing"] = {
            k: interface_paths(md.renderInline(v)) if re.fullmatch(r"s\d_p|lead", k) else html.escape(v)
            for k, v in s["landing"].items()
        }
        prefix, other = cfg["prefix"], ("ru" if lang == "en" else "en")
        labels = {name.lower(): label for group in s["nav"] for name, label in group["pages"].items()}
        order = list(labels)
        have = {p.name for p in pages.values() if p.lang == lang}
        if have != set(order):
            errors.append(f"site/{lang}.json: navigation differs from the docs directory: {sorted(have ^ set(order))}")

        def shell(url, title, description, body, current=""):
            base = os.path.relpath(".", os.path.dirname(url) or ".").replace(os.sep, "/") + "/"
            counterpart = LANGS[other]["prefix"] + url[len(prefix):]
            if counterpart.endswith(".html") and "/docs/" in f"/{counterpart}" and counterpart not in by_url:
                errors.append(f"{url}: no {other} version")
            nav = where = ""
            for group in s["nav"]:
                group_title = html.escape(group["title"])
                items = ""
                for name, label in group["pages"].items():
                    here = name.lower() == current
                    if here:
                        where = f"{group_title}: {html.escape(label)}"
                    items += (f'<li><a href="{base}{prefix}docs/{name.lower()}.html"'
                              f'{" aria-current=\"page\"" if here else ""}>{html.escape(label)}</a></li>')
                nav += f'<p class="nav-group">{group_title}</p><ul>{items}</ul>'
            return fill(layout, {
                **s["ui"], "lang": lang, "base": base, "home": f"{base}{prefix}index.html",
                "docs_home": f"{base}{prefix}docs/{order[0]}.html", "title": title,
                "description": description, "body": fill(body, {**s["ui"], **s["landing"], "base": base,
                    **{f"diagram_{n.replace('-', '_')}": diagrams.inline(n, lang, html.unescape(s["landing"].get(f"alt_{n}", "")))
                       for n in diagrams.DIAGRAMS},
                    "docs": f"{base}{prefix}docs/", "img": f"{base}assets/images/{lang}/"})
                if current == "" else body,
                "nav": nav, "where": where, "page_class": "doc" if current else "home", "repo": REPO_URL,
                "canonical": f"{DEFAULT_URL}/{url.removesuffix('index.html')}",
                "url_en": f"{DEFAULT_URL}/{(url[len(prefix):]).removesuffix('index.html')}",
                "url_ru": f"{DEFAULT_URL}/ru/{(url[len(prefix):]).removesuffix('index.html')}",
                "other": other, "other_href": base + counterpart, "search_index": f"{base}{prefix}search.json",
            })

        write(f"{prefix}index.html", shell(f"{prefix}index.html", s["ui"]["site_title"], s["ui"]["site_description"], landing))

        index = []
        for i, name in enumerate(order):
            page = by_url.get(f"{prefix}docs/{name}.html")
            if not page:
                continue
            content = page.render(pages, images)
            toc = "".join(f'<li class="{tag}"><a href="#{a}">{html.escape(t)}</a></li>' for tag, a, t in page.toc)
            around = ""
            for j, cls in ((i - 1, "prev"), (i + 1, "next")):
                near = by_url.get(f"{prefix}docs/{order[j]}.html") if 0 <= j < len(order) else None
                if near:
                    around += (f'<a class="{cls}" href="{order[j]}.html"><span>{s["ui"][cls]}</span>'
                               f"{html.escape(labels[order[j]])}</a>")
            source = page.path.relative_to(ROOT)
            body = (f'<article class="prose">{content}<p class="edit"><a href="{REPO_URL}/blob/main/{source}">'
                    f'{s["ui"]["edit"]}</a></p><nav class="around">{around}</nav></article>'
                    + (f'<aside class="toc"><p>{s["ui"]["on_page"]}</p><ul>{toc}</ul></aside>' if page.toc else ""))
            write(page.url, shell(page.url, html.escape(f"{page.title} | breakfree"), s["ui"]["site_description"], body, name))
            for anchor, heading, text in page.sections:
                index.append([f"docs/{name}.html#{anchor}", page.title, heading, " ".join(text.split())])
        write(f"{prefix}search.json", json.dumps(index, ensure_ascii=False, separators=(",", ":")))

    for m in re.findall(r'\{\{img\}\}([\w.-]+)', landing):
        for lang in LANGS:
            images[diagrams.OUT / lang / m] = f"assets/images/{lang}/{m}"
    for src, dst in images.items():
        (out / dst).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, out / dst)
    for f in ("style.css", "site.js", "icon.svg", "fonts/onest-cyrillic.woff2", "fonts/onest-latin.woff2", "fonts/OFL.txt"):
        (out / "assets" / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(SITE / f, out / "assets" / f)

    # Publish the agent skill at the exact same relative path as in the repo and generate /llms.txt
    skill_root = ROOT / "skills" / "breakfree"
    skill_files = sorted(p for p in skill_root.rglob("*.md") if p.is_file()) if skill_root.is_dir() else []
    for sf in skill_files:
        raw = sf.read_text(encoding="utf-8")
        body_no_fm = re.sub(r"\A---\n.*?\n---\n?", "", raw, count=1, flags=re.S)
        Page("en", sf, on_site=False, text=body_no_fm).render(pages, {})
        write(sf.relative_to(ROOT).as_posix(), raw)
    if skill_files:
        llms = [
            "# breakfree",
            "",
            "> OpenWrt 23.05 / 24.10 / 25.12+ transparent proxy, built-in Zapret2, secure DNS, and fail-closed kill-switch suite.",
            "",
            "## Agent Setup & Migration Skill",
            f"- [SKILL.md]({DEFAULT_URL}/skills/breakfree/SKILL.md): Main runbook for AI agents installing or migrating breakfree over SSH",
            f"- [UCI Schema]({DEFAULT_URL}/skills/breakfree/references/uci-schema.md): Complete /etc/config/breakfree UCI reference",
            f"- [Migration Reference]({DEFAULT_URL}/skills/breakfree/references/migration.md): Verified cleanup & migration steps for Podkop, Forkop, Passwall2, OpenClash, Nikki, PBR, Zapret/Zapret2, youtubeUnblock, AdGuard Home, SmartDNS, dnsproxy, https-dns-proxy, Unbound, and dnscrypt-proxy2",
            f"- [CLI Verification]({DEFAULT_URL}/skills/breakfree/references/verification.md): SSH checks for kill-switch, secure DNS, geodata, and Zapret2",
            "",
            "## Key Documentation",
            f"- [Install with an AI agent]({DEFAULT_URL}/docs/agent-setup.html)",
            f"- [Moving from another app]({DEFAULT_URL}/docs/migration.html)",
            f"- [Getting started]({DEFAULT_URL}/docs/getting-started.html)",
            f"- [Leak protection]({DEFAULT_URL}/docs/protection.html)",
            f"- [Architecture]({DEFAULT_URL}/docs/architecture.html)",
            "",
        ]
        write("llms.txt", "\n".join(llms))

    for e in errors:
        print(f"build.py: ERROR: {e}", file=sys.stderr)
    if errors:
        sys.exit(1)
    print(f"build.py: {len(pages)} pages in {out}")


if __name__ == "__main__":
    main()

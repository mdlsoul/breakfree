#!/bin/sh
# Host-side unit tests for breakfree (syntax, JS validation, redaction, security checks).
#
# shellcheck shell=sh

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
PASS=0
FAIL=0

ok() {
	PASS=$((PASS + 1))
	printf 'PASS  %s\n' "$1"
}

fail() {
	FAIL=$((FAIL + 1))
	printf 'FAIL  %s\n' "$1" >&2
}

# 1. POSIX sh syntax check for all shell scripts
# Router files run in busybox ash. It takes `1000>&-` (the procd lock), dash (sh on Ubuntu) does not.
if busybox ash -c : 2>/dev/null; then router_sh="busybox ash"; else router_sh=bash; fi
sh_ok=1
for f in \
	"$ROOT/scripts/build.sh" \
	"$ROOT/scripts/build-ipk.sh" \
	"$ROOT/scripts/sdk-build.sh" \
	"$ROOT/scripts/build-feed.sh" \
	"$ROOT/scripts/check.sh" \
	"$ROOT/scripts/ci-scope.sh" \
	"$ROOT/scripts/install.sh" \
	"$ROOT/site/screenshots.sh" \
	"$ROOT/site/screenshots-guest.sh" \
	"$ROOT/tests/integration/run.sh" \
	"$ROOT/tests/integration/enable-kvm.sh" \
	"$ROOT/tests/integration/leak.sh" \
	"$ROOT/tests/integration/leak-guest.sh" \
	"$ROOT/tests/integration/lifecycle.sh" \
	"$ROOT/tests/integration/awg.sh" \
	"$ROOT/tests/integration/awg-guest.sh" \
	"$ROOT/tests/integration/lifecycle-guest.sh" \
	"$ROOT/tests/integration/lifecycle-feed.sh" \
	"$ROOT/tests/integration/qemu-vm.sh" \
	"$ROOT/tests/integration/packets.sh" \
	"$ROOT/tests/integration/packets-guest.sh" \
	"$ROOT/tests/ui/smoke.sh" \
	"$ROOT/tests/unit/test_tproxy_stats.sh" \
	"$ROOT/breakfree/files/usr/share/breakfree/dnscrypt.sh" \
	"$ROOT/breakfree/files/usr/share/breakfree/zapret.sh" \
	"$ROOT/breakfree/files/usr/share/breakfree/tproxy.sh" \
	"$ROOT/breakfree/files/usr/share/breakfree/logwrap.sh" \
	"$ROOT/breakfree/files/etc/hotplug.d/iface/90-breakfree-wan" \
	"$ROOT/breakfree/files/etc/hotplug.d/dhcp/90-breakfree-acl" \
	"$ROOT/breakfree/files/etc/init.d/breakfree-guard" \
	"$ROOT/breakfree/files/etc/init.d/breakfree-zapret" \
	"$ROOT/breakfree/files/etc/init.d/breakfree"; do
	case "$f" in
		"$ROOT/breakfree/files/"*) check_sh=$router_sh ;;
		*) check_sh="sh" ;;
	esac
	if ! $check_sh -n "$f"; then
		fail "$check_sh -n $f"
		sh_ok=0
	fi
done
[ "$sh_ok" -eq 1 ] && ok "shell scripts have valid syntax"

# 2. JSON syntax validation for LuCI menu & ACL
if node -e '
const fs = require("fs");
for (const p of process.argv.slice(1)) {
  JSON.parse(fs.readFileSync(p, "utf8"));
}
' "$ROOT/luci-app-breakfree/root/usr/share/luci/menu.d/luci-app-breakfree.json" \
  "$ROOT/luci-app-breakfree/root/usr/share/rpcd/acl.d/luci-app-breakfree.json"; then
	ok "LuCI menu and ACL JSON parse cleanly"
else
	fail "LuCI menu or ACL JSON invalid"
fi

# Links from LuCI to the guides point to existing headings
if node -e '
const fs = require("fs"), root = process.argv[1];
const js = fs.readFileSync(root + "/luci-app-breakfree/htdocs/luci-static/resources/breakfree/common.js", "utf8");
const links = [...js.matchAll(/blob\/main\/(docs\/[^\x27#]+)#([^\x27]+)/g)];
const slug = (t) => t.toLowerCase().replace(/[^\p{L}\p{N}_\- ]/gu, "").replace(/ /g, "-");
const bad = links.filter(([, file, anchor]) => !fs.readFileSync(root + "/" + file, "utf8").split("\n")
	.some((l) => /^#+ /.test(l) && slug(l.replace(/^#+ /, "")) === decodeURIComponent(anchor)));
bad.forEach(([, file, anchor]) => console.error(file + "#" + decodeURIComponent(anchor)));
process.exit(links.length && !bad.length ? 0 : 1);
' "$ROOT"; then
	ok "links from LuCI to the guides point to existing headings"
else
	fail "a link from LuCI to the guides is broken"
fi

# 3. JS syntax validation for LuCI views & helpers (when present)
js_files=$(find "$ROOT/luci-app-breakfree/htdocs" -name '*.js' 2>/dev/null || true)
if [ -n "$js_files" ]; then
	js_ok=1
	for f in $js_files; do
		if ! node --check "$f"; then
			fail "node --check $f"
			js_ok=0
		fi
	done
	[ "$js_ok" -eq 1 ] && ok "all LuCI JS files pass node --check"
fi

# 4. Entry validator & QR encoder unit tests
if [ -f "$ROOT/luci-app-breakfree/htdocs/luci-static/resources/breakfree/entry.js" ]; then
	if node "$ROOT/tests/unit/test_entry.js"; then
		ok "entry.js classification & match-all canary guard"
	else
		fail "entry.js tests failed"
	fi
fi
if [ -f "$ROOT/luci-app-breakfree/htdocs/luci-static/resources/breakfree/qr.js" ]; then
	if node "$ROOT/tests/unit/test_qr.js"; then
		ok "qr.js ISO-18004 SVG QR encoder"
	else
		fail "qr.js tests failed"
	fi
fi
if [ -f "$ROOT/tests/unit/test_sub_ui.js" ]; then
	if node "$ROOT/tests/unit/test_sub_ui.js"; then
		ok "common.js subscription userinfo quota & expiry formatter"
	else
		fail "test_sub_ui.js failed"
	fi
fi

if node "$ROOT/tests/unit/test_balancer_ui.js"; then
	ok "common.js balancer node list: short list, results, active node"
else
	fail "test_balancer_ui.js failed"
fi

if node "$ROOT/tests/unit/test_awg_ui.js"; then
	ok "awg.js Add WARP dialog: custom AmneziaWG parameters"
else
	fail "test_awg_ui.js failed"
fi

if node "$ROOT/tests/unit/test_active_devices_ui.js"; then
	ok "common.js active devices: formatting, identity, badges, read-only, handoff"
else
	fail "test_active_devices_ui.js failed"
fi

if command -v ucode >/dev/null 2>&1 && ucode -e 'import * as uci from "uci";' >/dev/null 2>&1; then
	if BREAKFREE_LIB="$ROOT/breakfree/files/usr/share/breakfree" ucode "$ROOT/tests/unit/test_active_devices.uc"; then
		ok "status.uc & redact.uc active devices ucode fixtures"
	else
		fail "test_active_devices.uc failed"
	fi
else
	echo "SKIP  active devices ucode fixtures: ucode with uci module is not installed on host"
fi

if sh "$ROOT/tests/unit/test_tproxy_stats.sh"; then
	ok "tproxy.sh resets the traffic totals only for a new core"
else
	fail "test_tproxy_stats.sh failed"
fi

# 5. ucode POSIX-ERE regex check (ucode does not support /m, (?:, \s, \d, \w)
if grep -rnE '\(\?:|\\s|\\d|\\w|/[a-z]*m[a-z]*\)' \
	"$ROOT/breakfree/files/usr/share/breakfree" "$ROOT/luci-app-breakfree/root/usr/share/rpcd/ucode" 2>/dev/null; then
	fail "PCRE-only regex syntax found in ucode files"
else
	ok "ucode regexes are clean POSIX ERE"
fi

# ucode of OpenWrt 23.05 fails on a?.b() when a is null
if grep -rnE '\?\.[A-Za-z_]*\(' "$ROOT/breakfree/files/usr/share/breakfree" "$ROOT/luci-app-breakfree/root/usr/share/rpcd/ucode" --include='*.uc' --include='luci.breakfree'; then
	fail "optional calls do not work in ucode of OpenWrt 23.05"
else
	ok "no optional calls in ucode files"
fi

# 6. Public-repo hygiene check: ensure zero local user home paths in repo files
hp_rc=0
grep -rnIE --exclude-dir=__pycache__ '/home/[a-zA-Z0-9._-]+/|/Users/[a-zA-Z0-9._-]+/' \
	"$ROOT/breakfree" "$ROOT/luci-app-breakfree" "$ROOT/scripts" "$ROOT/docs" "$ROOT/skills" "$ROOT/site" "$ROOT/tests" "$ROOT/README.md" "$ROOT/README.ru.md" "$ROOT/AGENTS.md" "$ROOT/CHANGELOG.md" || hp_rc=$?
if [ "$hp_rc" -eq 1 ]; then
	ok "zero local home paths in public package files"
elif [ "$hp_rc" -eq 0 ]; then
	fail "local home directory path leaked into public repo files"
else
	fail "home-path grep failed (rc=$hp_rc)"
fi

# 7. Static ucode top-level forward-reference check (ucode does NOT hoist const/function across declarations)
if node -e '
const fs = require("fs");
const path = require("path");
const files = [
  ...fs.readdirSync(path.join(process.argv[1], "breakfree/files/usr/share/breakfree"))
    .filter(f => f.endsWith(".uc"))
    .map(f => path.join(process.argv[1], "breakfree/files/usr/share/breakfree", f)),
  path.join(process.argv[1], "luci-app-breakfree/root/usr/share/rpcd/ucode/luci.breakfree")
];
let bad = 0;
for (const file of files) {
  const src = fs.readFileSync(file, "utf8");
  const lines = src.split("\n");
  // Track top-level const and function declaration lines (at brace depth 0)
  const decls = new Map();
  let depth = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const clean = line.replace(/\/\/.*$/, "").replace(/"(?:\\.|[^"\\])*"|\x27(?:\\.|[^\x27\\])*\x27|`(?:\\.|[^`\\])*`/g, "\"\"");
    if (depth === 0) {
      let m = clean.match(/^\s*const\s+([A-Za-z_][A-Za-z0-9_]*)\s*=/);
      if (m) decls.set(m[1], { line: i + 1, kind: "const" });
      m = clean.match(/^\s*function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
      if (m) decls.set(m[1], { line: i + 1, kind: "function" });
    }
    for (const ch of clean) {
      if (ch === "{") depth++;
      else if (ch === "}") depth = Math.max(0, depth - 1);
    }
  }
  // Check top-level const references before declaration, and top-level function calls before declaration
  // Note: calling a function from inside another function body only fails if called at load time,
  // OR in ucode where ALL lexical bindings must be declared earlier in the file!
  for (const [name, info] of decls.entries()) {
    const re = info.kind === "function"
      ? new RegExp(`(?<![.\\w])${name}\\s*\\(`)
      : new RegExp(`(?<![.\\w])${name}(?![\\w:])`);
    for (let i = 0; i < info.line - 1; i++) {
      const line = lines[i];
      const stripped = line
        .replace(/\/\/.*$/, "")
        .replace(/"(?:\\.|[^"\\])*"|\x27(?:\\.|[^\x27\\])*\x27|`(?:\\.|[^`\\])*`/g, "\"\"");
      if (/^\s*(let|const|function)\b/.test(stripped) && new RegExp(`\\b${name}\\b`).test(stripped.split("=")[0])) continue;
      if (re.test(stripped)) {
        // Ignore object property keys like `{ REDACTED: ... }` or parameter names
        if (new RegExp(`[{,]\\s*${name}\\s*:`).test(stripped)) continue;
        console.error(`${path.basename(file)}:${i + 1}: forward reference to ${info.kind} ${name} (declared at line ${info.line})`);
        bad++;
      }
    }
  }
}
process.exit(bad > 0 ? 1 : 0);
' "$ROOT"; then
	ok "ucode files have zero forward references to top-level const/function"
else
	fail "ucode forward-reference detected"
fi

# LuCI trims a string before it looks up the translation: with a space at the edge or a line break it stays English
if node -e '
const fs = require("fs"), path = require("path");
const root = process.argv[1] + "/luci-app-breakfree";
const res = root + "/htdocs/luci-static/resources";
const po = fs.readFileSync(root + "/po/ru/breakfree.po", "utf8");
const ids = new Set([...po.matchAll(/^msgid (".*")$/gm)].map((m) => JSON.parse(m[1])));
let bad = 0;
for (const dir of ["breakfree", "view/breakfree"])
	for (const f of fs.readdirSync(path.join(res, dir)).filter((x) => x.endsWith(".js")))
		for (const m of fs.readFileSync(path.join(res, dir, f), "utf8").matchAll(/\b_\(\x27((?:\\.|[^\x27\\])*)\x27/g)) {
			const id = m[1].replace(/\\n/g, "\n").replace(/\\(.)/g, "$1");
			if (id === id.trim().replace(/\s+/g, " ") && ids.has(id)) continue;
			console.error(`${f}: ${ids.has(id) ? "edge space or line break in" : "no Russian translation for"} ${JSON.stringify(id)}`);
			bad++;
		}
process.exit(bad ? 1 : 0);
' "$ROOT"; then
	ok "every UI string can be found in the Russian translation"
else
	fail "UI strings without a working Russian translation"
fi

if ! command -v go >/dev/null 2>&1; then
	if [ "${BREAKFREE_REQUIRE_GO:-0}" = "1" ]; then
		fail "breakfree-awg tests: Go is not installed"
	else
		echo "SKIP  breakfree-awg tests: Go is not installed"
	fi
else
	go_test_flags=""
	go_label="breakfree-awg: import, reconnecting, SOCKS and a real tunnel"
	if [ "${BREAKFREE_GO_RACE:-0}" = "1" ]; then
		go_test_flags="-race -count=1"
		go_label="${go_label} (-race)"
	fi
	# shellcheck disable=SC2086
	if [ -z "$(cd "$ROOT/awg" && gofmt -l .)" ] && (cd "$ROOT/awg" && go vet ./... && go test $go_test_flags ./...) >/tmp/bf-awg-test.$$ 2>&1; then
		ok "$go_label"
	else
		cat "/tmp/bf-awg-test.$$" 2>/dev/null
		fail "breakfree-awg tests failed"
	fi
fi
rm -f "/tmp/bf-awg-test.$$"

# The commands for manual setup stop on unsupported CPUs before they write anything
if python3 - "$ROOT" <<'PY'
import html, re, subprocess, sys, tempfile
root = sys.argv[1]; bad = 0
want = {'aarch64': 'arm64', 'aarch64_cortex-a53': 'arm64', 'aarch64_be': '', 'aarch64_be_generic': '', 'x86_64': 'amd64', 'armv7': 'armv7',
        'arm_cortex-a9_vfpv3-d16': 'armv7', 'arm_cortex-a7': '', 'arm': '', 'mipsel_24kc': 'mipsle', 'mipsel': '', 'riscv64_riscv64': 'riscv64', 'i386_pentium4': ''}
for name in ('docs/advanced-install.md', 'docs/ru/advanced-install.md', 'scripts/build-feed.sh'):
    text = open(f'{root}/{name}', encoding='utf8').read()
    if name.endswith('.sh'): text = html.unescape(text).replace('\\$', '$')
    parts = re.findall(r'^ARCH=\$\((sed|opkg).*?^\[ -n "\$\{ISA:-\}" \][^\n]*\n', text, re.S | re.M)
    blocks = [m.group(0) for m in re.finditer(r'^ARCH=\$\((?:sed|opkg).*?^\[ -n "\$\{ISA:-\}" \][^\n]*\n', text, re.S | re.M)]
    if parts != ['sed', 'opkg']: print(name, 'blocks:', parts); bad = 1; continue
    for block, arch in ((b, a) for b in blocks for a in want):
        with tempfile.NamedTemporaryFile('w', suffix='.arch') as f:
            f.write(f'\n{arch}\nnoarch\n'); f.flush()
            pre = f'set -e\nopkg() {{ echo "arch all 1"; echo "arch {arch} 10"; }}\napk() {{ echo wrong; }}\n'
            r = subprocess.run(['sh', '-c', pre + block.replace('/etc/apk/arch', f.name) + 'echo "ISA=$ISA"'], capture_output=True, text=True)
        got = r.stdout.strip().removeprefix('ISA=') if r.returncode == 0 else ''
        if got != want[arch] or (not want[arch] and r.returncode != 1): print(name, arch, r.returncode, r.stdout, r.stderr); bad = 1
sys.exit(bad)
PY
then
	ok "manual setup commands choose the right packages or stop"
else
	fail "manual setup commands accept a wrong CPU"
fi

# Publishing stops if the website cannot be built, also because of the README
own_site_out=0
if [ -n "${BREAKFREE_SITE_OUT:-}" ]; then
	site_out="$BREAKFREE_SITE_OUT"
else
	site_out=$(mktemp -d)
	own_site_out=1
fi
if "${PYTHON:-python3}" -c 'import markdown_it' 2>/dev/null; then
	if "${PYTHON:-python3}" "$ROOT/site/build.py" --out "$site_out" >/dev/null; then
		ok "the website can be built"
	else
		fail "the website cannot be built"
	fi
elif command -v uv >/dev/null 2>&1; then
	if uv run --no-project --with markdown-it-py==4.4.0 python3 "$ROOT/site/build.py" --out "$site_out" >/dev/null; then
		ok "the website can be built (via uv)"
	else
		fail "the website cannot be built (via uv)"
	fi
elif [ "${BREAKFREE_REQUIRE_SITE:-0}" = "1" ]; then
	fail "website build: markdown-it-py and uv are not installed"
else
	echo "SKIP  website build: markdown-it-py and uv are not installed"
fi
[ "$own_site_out" -eq 1 ] && rm -rf "$site_out"

# 8. Critical config/packaging invariants (rmempty=false in settings.js, keep.d preserves server cert/key)
if grep -q "o.rmempty = false" "$ROOT/luci-app-breakfree/htdocs/luci-static/resources/view/breakfree/settings.js" \
	&& grep -q "/etc/breakfree/server.pem" "$ROOT/breakfree/files/lib/upgrade/keep.d/breakfree" \
	&& grep -q "/etc/breakfree/server.key" "$ROOT/breakfree/files/lib/upgrade/keep.d/breakfree" \
	&& grep -q "domain:xn--p1ai" "$ROOT/scripts/install.sh"; then
	ok "settings rmempty, keep.d server TLS cert/key, and RU xn--p1ai invariants"
else
	fail "missing settings rmempty, keep.d server cert/key, or xn--p1ai invariant"
fi

# 8b. Russia installer preset (--preset ru) UCI batch invariants
if python3 - "$ROOT" <<'PY'
import re, sys
from pathlib import Path

src = (Path(sys.argv[1]) / "scripts" / "install.sh").read_text(encoding="utf-8")
m = re.search(
    r'if \[ "\$PRESET" = "ru" \]; then.*?uci batch <<-\x27EOF\x27\n(.*?)\n\t+EOF\n',
    src,
    re.S,
)
if not m:
    print("missing --preset ru uci batch block in scripts/install.sh", file=sys.stderr)
    sys.exit(1)

sections = {}
lists = {}
for raw_line in m.group(1).splitlines():
    if not raw_line.startswith("\t") or raw_line.lstrip("\t").startswith(" "):
        print(f"non-tab indentation in <<-'EOF' heredoc: {raw_line!r}", file=sys.stderr)
        sys.exit(1)
    line = raw_line.lstrip("\t")
    ms = re.fullmatch(r"set breakfree\.([a-z0-9_]+)(?:\.([a-z0-9_]+))?='([^']*)'", line)
    ml = re.fullmatch(r"add_list breakfree\.([a-z0-9_]+)\.([a-z0-9_]+)='([^']*)'", line)
    if ms:
        sec, opt, val = ms.groups()
        d = sections.setdefault(sec, {})
        d["_type" if opt is None else opt] = val
    elif ml:
        sec, opt, val = ml.groups()
        lists.setdefault((sec, opt), []).append(val)
    else:
        print(f"unexpected uci batch line: {line!r}", file=sys.stderr)
        sys.exit(1)

assert lists.get(("zapret", "exclude_list")) == ["ru_cidr_v4", "ru_cidr_v6"]
assert sections.get("ru_cidr_v4", {}).get("_type") == "rule_list"
assert sections.get("ru_cidr_v6", {}).get("_type") == "rule_list"

ru_direct = sections.get("r_ru_direct", {})
assert ru_direct.get("profile") == "global_proxy"
assert ru_direct.get("enabled") == "1"
assert ru_direct.get("action") == "direct"
assert lists.get(("r_ru_direct", "entry")) == ["domain:ru", "domain:xn--p1ai", "domain:su"]
assert lists.get(("r_ru_direct", "remote_list")) == ["ru_cidr_v4", "ru_cidr_v6"]

expected_selective = [
    ("r_ai", "10", "1", [
        "geosite:anthropic",
        "geosite:openai",
        "geosite:google-gemini",
        "geosite:xai",
        "geosite:perplexity",
        "geosite:huggingface",
        "geosite:cursor",
        "geosite:github-copilot",
    ]),
    ("r_youtube", "20", "0", ["geosite:youtube"]),
    ("r_discord", "30", "0", ["geosite:discord"]),
    ("r_telegram", "40", "0", ["geosite:telegram", "geoip:telegram"]),
    ("r_whatsapp", "50", "0", ["geosite:whatsapp"]),
    ("r_social", "60", "0", ["geosite:instagram", "geosite:facebook", "geosite:twitter"]),
    ("r_media", "70", "0", ["geosite:netflix", "geosite:spotify"]),
]

actual_selective = [
    sid for sid, cfg in sections.items()
    if cfg.get("_type") == "rule" and cfg.get("profile") == "selective"
]
assert actual_selective == [x[0] for x in expected_selective], f"selective rules mismatch: {actual_selective}"

for sid, order, ks, entries in expected_selective:
    cfg = sections[sid]
    assert cfg.get("name"), f"{sid} missing name"
    assert cfg.get("enabled") == "0", f"{sid} should start disabled"
    assert cfg.get("order") == order, f"{sid} order={cfg.get('order')} != {order}"
    assert cfg.get("action") == "proxy", f"{sid} action != proxy"
    assert cfg.get("kill_switch") == ks, f"{sid} kill_switch={cfg.get('kill_switch')} != {ks}"
    assert cfg.get("fakedns") == "1", f"{sid} fakedns != 1"
    assert lists.get((sid, "entry")) == entries, f"{sid} entries={lists.get((sid, 'entry'))}"
PY
then
	ok "Russia installer preset (--preset ru) rules and entries"
else
	fail "Russia installer preset (--preset ru) invariants failed"
fi

# 9. Agent skill validation (frontmatter, size, relative links, UCI schema option coverage)
if python3 - "$ROOT" <<'PY'
import os, re, sys
from pathlib import Path

root = Path(sys.argv[1])
skill_dir = root / "skills" / "breakfree"
skill_md = skill_dir / "SKILL.md"
bad = 0

if not skill_md.is_file():
    print("missing skills/breakfree/SKILL.md", file=sys.stderr)
    sys.exit(1)

text = skill_md.read_text(encoding="utf-8")
lines = text.splitlines()
if len(lines) > 500:
    print(f"SKILL.md too long: {len(lines)} lines (>500)", file=sys.stderr)
    bad = 1

fm = re.match(r"\A---\n(.*?)\n---\n", text, re.S)
if not fm:
    print("SKILL.md missing YAML frontmatter", file=sys.stderr)
    bad = 1
else:
    nm = re.search(r"^name:\s*([a-z0-9-]+)\s*$", fm.group(1), re.M)
    ds = re.search(r"^description:\s*\S+", fm.group(1), re.M)
    if not nm or nm.group(1) != skill_dir.name:
        print(f"SKILL.md frontmatter name mismatch (expected {skill_dir.name})", file=sys.stderr)
        bad = 1
    if not ds:
        print("SKILL.md frontmatter missing description", file=sys.stderr)
        bad = 1

if (root / "SKILL.md").exists():
    print("root SKILL.md would shadow skills/breakfree/SKILL.md", file=sys.stderr)
    bad = 1

for md in sorted(skill_dir.rglob("*.md")):
    body = re.sub(r"\A---\n.*?\n---\n?", "", md.read_text(encoding="utf-8"), count=1, flags=re.S)
    for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", body):
        href = m.group(1).strip()
        if re.match(r"^[a-z]+:", href) or href.startswith("#"):
            continue
        target = href.split("#", 1)[0]
        if target and not (md.parent / target).resolve().is_file():
            print(f"{md.relative_to(root)}: broken relative link {href}", file=sys.stderr)
            bad = 1

# Every option in default /etc/config/breakfree must be documented in uci-schema.md
cfg_text = (root / "breakfree/files/etc/config/breakfree").read_text(encoding="utf-8")
schema_text = (skill_dir / "references/uci-schema.md").read_text(encoding="utf-8")
default_opts = sorted(set(re.findall(r"^\s*option\s+([a-z0-9_]+)\s+", cfg_text, re.M)))
missing_opts = [o for o in default_opts if f"`{o}`" not in schema_text]
if missing_opts:
    print(f"uci-schema.md missing default options: {missing_opts}", file=sys.stderr)
    bad = 1

sys.exit(bad)
PY
then
	ok "agent skill frontmatter, links, size, and UCI schema parity"
else
	fail "agent skill validation failed"
fi

# 10. CHANGELOG.md structure, current PKG_VERSION entry, and release-notes extractor
if python3 - "$ROOT" <<'PY'
import re, subprocess, sys, tempfile
from pathlib import Path

root = Path(sys.argv[1])
script = root / "scripts" / "release-notes.py"

bf_ver = re.search(r"^PKG_VERSION:=(.+)$", (root / "breakfree/Makefile").read_text(encoding="utf-8"), re.M)
if not bf_ver:
    print("missing PKG_VERSION in breakfree/Makefile", file=sys.stderr)
    sys.exit(1)
cur_tag = "v" + bf_ver.group(1).strip()

def run(*args):
    return subprocess.run([sys.executable, str(script), *args], capture_output=True, text=True)

# Repo CHANGELOG.md must be valid and contain current PKG_VERSION
r = run("--check", "--tag", cur_tag)
if r.returncode != 0:
    print(f"current tag check failed: {r.stderr}", file=sys.stderr)
    sys.exit(1)

# Backfilled tags render cleanly with/without compare link
r = run("--tag", "v1.1.1", "--repo", "mdlsoul/breakfree", "--prev-tag", "v1.1.0")
if r.returncode != 0 or "Compact LuCI counters" not in r.stdout or "compare/v1.1.0...v1.1.1" not in r.stdout:
    print(f"v1.1.1 extraction failed: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}", file=sys.stderr)
    sys.exit(1)

r = run("--tag", "v1.0.0", "--repo", "mdlsoul/breakfree", "--prev-tag", "")
if r.returncode != 0 or "first release of breakfree" not in r.stdout or "**Full Changelog**" in r.stdout:
    print(f"v1.0.0 extraction failed: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}", file=sys.stderr)
    sys.exit(1)

# Edge cases in synthetic changelogs
with tempfile.TemporaryDirectory() as td:
    td_path = Path(td)

    # Fenced code block containing ## heading + existing Full Changelog must not duplicate
    ok_md = td_path / "ok.md"
    ok_md.write_text(
        "# Changelog\n\n## Unreleased\n\n- Pending\n\n"
        "## v2.0.0\n\nSummary.\n\n```markdown\n## v9.9.9\n```\n\n"
        "**Full Changelog**: https://github.com/o/r/compare/v1.9.0...v2.0.0\n",
        encoding="utf-8",
    )
    r = run("--changelog", str(ok_md), "--tag", "v2.0.0", "--repo", "o/r", "--prev-tag", "v1.9.0")
    if r.returncode != 0 or r.stdout.count("**Full Changelog**:") != 1 or "## v9.9.9" not in r.stdout:
        print(f"fence/no-dup test failed: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}", file=sys.stderr)
        sys.exit(1)

    # Missing tag rejected
    r = run("--changelog", str(ok_md), "--tag", "v2.0.1")
    if r.returncode == 0:
        print("expected missing tag to fail", file=sys.stderr)
        sys.exit(1)

    # Empty / comment-only section rejected
    empty_md = td_path / "empty.md"
    empty_md.write_text("# Changelog\n\n## v1.0.0\n\n<!-- placeholder -->\n", encoding="utf-8")
    if run("--changelog", str(empty_md), "--check").returncode == 0:
        print("expected comment-only section to fail", file=sys.stderr)
        sys.exit(1)

    # Duplicate tag rejected
    dup_md = td_path / "dup.md"
    dup_md.write_text("# Changelog\n\n## v1.0.0\n\nA\n\n## v1.0.0\n\nB\n", encoding="utf-8")
    if run("--changelog", str(dup_md), "--check").returncode == 0:
        print("expected duplicate section to fail", file=sys.stderr)
        sys.exit(1)

    # Invalid heading format rejected
    bad_md = td_path / "bad.md"
    bad_md.write_text("# Changelog\n\n## 1.0.0\n\nMissing v prefix\n", encoding="utf-8")
    if run("--changelog", str(bad_md), "--check").returncode == 0:
        print("expected invalid heading to fail", file=sys.stderr)
        sys.exit(1)
PY
then
	ok "CHANGELOG.md and release-notes.py validation"
else
	fail "CHANGELOG.md or release-notes.py validation failed"
fi

# 11. CI scope classifier allowlist invariants
if python3 - "$ROOT" <<'PY'
import subprocess, sys
from pathlib import Path

script = Path(sys.argv[1]) / "scripts" / "ci-scope.sh"

cases = [
    ([], {"run_qemu": "true", "run_site": "true"}),
    (["CHANGELOG.md", ".github/workflows/release.yml"], {"run_qemu": "false", "run_site": "false"}),
    (["AGENTS.md", "scripts/release-notes.py", "scripts/check.sh", "tests/unit/run.sh"], {"run_qemu": "false", "run_site": "false"}),
    (["docs/ru/faq.md", "CHANGELOG.md"], {"run_qemu": "false", "run_site": "true"}),
    (["site/diagrams.py", "skills/breakfree/SKILL.md", "README.md"], {"run_qemu": "false", "run_site": "true"}),
    (["docs/faq.md", "breakfree/Makefile"], {"run_qemu": "true", "run_site": "true"}),
    (["luci-app-breakfree/po/ru/breakfree.po"], {"run_qemu": "true", "run_site": "true"}),
    (["awg/main.go"], {"run_qemu": "true", "run_site": "true"}),
    (["scripts/install.sh"], {"run_qemu": "true", "run_site": "true"}),
    (["tests/integration/leak-guest.sh"], {"run_qemu": "true", "run_site": "true"}),
    ([".github/workflows/ci.yml"], {"run_qemu": "true", "run_site": "true"}),
    (["scripts/ci-scope.sh"], {"run_qemu": "true", "run_site": "true"}),
    (["unknown/new-file.txt"], {"run_qemu": "true", "run_site": "true"}),
]

for paths, want in cases:
    inp = ("\n".join(paths) + "\n") if paths else ""
    r = subprocess.run(["sh", str(script)], input=inp, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"ci-scope failed for {paths}: {r.stderr}", file=sys.stderr)
        sys.exit(1)
    got = dict(line.split("=", 1) for line in r.stdout.strip().splitlines())
    if got != want:
        print(f"ci-scope mismatch for {paths}: got {got}, want {want}", file=sys.stderr)
        sys.exit(1)
PY
then
	ok "ci-scope.sh classifies PR paths fail-safely"
else
	fail "ci-scope.sh classification failed"
fi

# 12. Version parity across Makefiles, agent skill, and migration guide (CHANGELOG.md is verified in #10)
if python3 - "$ROOT" <<'PY'
import re, sys
from pathlib import Path

root = Path(sys.argv[1])
checks = [
    ("breakfree/Makefile", r"^PKG_VERSION:=([0-9]+\.[0-9]+\.[0-9]+)$"),
    ("luci-app-breakfree/Makefile", r"^PKG_VERSION:=([0-9]+\.[0-9]+\.[0-9]+)$"),
    ("skills/breakfree/SKILL.md (frontmatter)", "skills/breakfree/SKILL.md", r'^\s*target_breakfree_version:\s*"([0-9]+\.[0-9]+\.[0-9]+)"\s*$'),
    ("skills/breakfree/SKILL.md (version check)", "skills/breakfree/SKILL.md", r"metadata\.target_breakfree_version`\s*\(`([0-9]+\.[0-9]+\.[0-9]+)`\)"),
    ("skills/breakfree/references/migration.md", r"with `breakfree` \(v([0-9]+\.[0-9]+\.[0-9]+)\)"),
]

found = {}
bad = 0
for item in checks:
    if len(item) == 2:
        label, rel, pat = item[0], item[0], item[1]
    else:
        label, rel, pat = item
    m = re.search(pat, (root / rel).read_text(encoding="utf-8"), re.M)
    if not m:
        print(f"version pattern not found in {label}", file=sys.stderr)
        bad = 1
    else:
        found[label] = m.group(1)

vals = set(found.values())
if len(vals) != 1:
    print("version mismatch across files:", file=sys.stderr)
    for k, v in found.items():
        print(f"  {k}: {v}", file=sys.stderr)
    bad = 1

sys.exit(bad)
PY
then
	ok "version parity across Makefiles, SKILL.md, and migration.md"
else
	fail "version mismatch across release files"
fi

# 13. Russian PO catalog compiles cleanly (when msgfmt is available)
if command -v msgfmt >/dev/null 2>&1; then
	if msgfmt -c -o /dev/null "$ROOT/luci-app-breakfree/po/ru/breakfree.po" 2>/dev/null; then
		ok "Russian PO catalog passes msgfmt -c"
	else
		msgfmt -c -o /dev/null "$ROOT/luci-app-breakfree/po/ru/breakfree.po" || true
		fail "Russian PO catalog failed msgfmt -c"
	fi
elif [ "${BREAKFREE_REQUIRE_MSGFMT:-0}" = "1" ]; then
	fail "Russian PO msgfmt check: msgfmt is not installed"
else
	echo "SKIP  Russian PO msgfmt check: msgfmt is not installed"
fi

printf '\nSummary: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]

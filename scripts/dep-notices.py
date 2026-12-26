#!/usr/bin/env python3
"""Collect licence texts and exact source locations of code linked into the redistributed binaries.

  dep-notices.py go BINARY OUT.txt             Go binary (sing-box, xray): modules come from build info
  dep-notices.py nfqws2 TAG OUT.txt SRC_DIR    zapret2: static C libraries come from its release workflow

Used by build-feed.sh. Fails when a licence cannot be found, so a feed never ships without notices.
"""
import base64
import json
import os
import re
import subprocess
import sys
import tarfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor

LICENCE_FILE = re.compile(r"^(licen[cs]e|copying|copyright|notice|unlicense|patents)([._-].*)?$", re.I)
# Chromium components without a licence file of their own in the naiveproxy tree
CHROMIUM_EXTRA = {
    "protobuf": "https://raw.githubusercontent.com/protocolbuffers/protobuf/v29.0/LICENSE",
    "perfetto": "https://raw.githubusercontent.com/google/perfetto/v49.0/LICENSE",
}
# Chromium's own code, LLVM runtime (same licence as libc++), and test-only code
CHROMIUM_COVERED = {"libc++abi", "blink", "compiler-rt", "googletest", "lss"}
CRONET_LIB = re.compile(r"^github\.com/sagernet/cronet-go/lib/", re.I)


def fetch(url, dst=None):
    req = urllib.request.Request(url, headers={"User-Agent": "breakfree-feed"})
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        req.add_header("Authorization", f"Bearer {token}")
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                data = r.read()
            break
        except OSError:
            if attempt == 2:
                raise
    if dst:
        with open(dst, "wb") as fh:
            fh.write(data)
    return data


def raw(repo, ref, path):
    return fetch(f"https://raw.githubusercontent.com/{repo}/{ref}/{path}").decode("utf-8", "replace")


def write(out, intro, parts, texts):
    """parts: [(title, source)], texts: {licence text: [titles]}. Identical texts are printed once."""
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(intro.strip() + "\n\nCOMPONENTS AND SOURCES\n\n")
        for title, src in parts:
            fh.write(f"{title}\n  {src}\n")
        for text, users in texts.items():
            fh.write("\n" + "=" * 78 + "\n" + "\n".join(users) + "\n" + "-" * 78 + "\n" + text.strip() + "\n")


def licence_files(root):
    found = []
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in ("testdata", "node_modules")]
        found += [os.path.join(base, f) for f in files if LICENCE_FILE.match(f) and not f.endswith(".go")]
    return sorted(found)


def go_module(dep):
    mod, ver = dep
    env = {**os.environ, "GOFLAGS": "-mod=mod", "GOTOOLCHAIN": "local", "GOWORK": "off"}
    r = subprocess.run(["go", "mod", "download", "-json", f"{mod}@{ver}"], cwd="/", env=env, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"dep-notices: cannot download {mod}@{ver}: {r.stdout}{r.stderr}")
    path = json.loads(r.stdout)["Dir"]
    texts = [open(f, encoding="utf-8", errors="replace").read() for f in licence_files(path)]
    esc = re.sub(r"[A-Z]", lambda m: "!" + m[0].lower(), mod)
    return f"{mod} {ver}", f"https://proxy.golang.org/{esc}/@v/{ver}.zip", texts


def cronet(dep):
    """Prebuilt Chromium network stack: follow the build commit to its real sources."""
    mod, ver = dep
    api = "https://api.github.com/repos/SagerNet/cronet-go"
    commit = json.loads(fetch(f"{api}/commits/{ver.rsplit('-', 1)[1]}"))
    built = re.search(r"Build from ([0-9a-f]{7,40})", commit["commit"]["message"])
    if not built:
        sys.exit(f"dep-notices: cannot find the source commit of {mod} {ver}")
    ref = built[1]
    sub = json.loads(fetch(f"{api}/contents/naiveproxy?ref={ref}"))["sha"]
    mods = base64.b64decode(json.loads(fetch(f"{api}/contents/.gitmodules?ref={ref}"))["content"]).decode()
    repo = re.search(r"url\s*=\s*https://github\.com/(\S+?)(?:\.git)?\s", mods + "\n")[1]
    tree = json.loads(fetch(f"https://api.github.com/repos/{repo}/git/trees/{sub}?recursive=1"))
    if tree["truncated"]:
        sys.exit("dep-notices: the naiveproxy file list is truncated")
    files = [f["path"] for f in tree["tree"] if f["type"] == "blob"]
    lic = [f for f in files if f.startswith("src/") and re.search(r"/(licen[cs]e|copying|copyright|notice)(\.txt|\.md)?$", f, re.I)]
    for d in sorted({m[0] for f in files if (m := re.match(r"src/(?:[^/]+/)*?third_party/[^/]+/", f)) and re.search(r"\.(c|cc|h)$", f)}):
        name = d.split("/")[-2]
        if name not in CHROMIUM_COVERED and name not in CHROMIUM_EXTRA and not any(f.startswith(d) for f in lic):
            sys.exit(f"dep-notices: no licence known for the Chromium component {d}")
    texts = [raw("SagerNet/cronet-go", ref, "LICENSE"), raw(repo, sub, "LICENSE")]
    texts += [f"[{f}]\n\n{raw(repo, sub, f).strip()}" for f in lic]
    texts += [f"[{name}]\n\n{fetch(url).decode().strip()}" for name, url in CHROMIUM_EXTRA.items()]
    lss = raw(repo, sub, "src/third_party/lss/linux_syscall_support.h")
    texts.append("[lss]\n\n" + lss[:lss.index("*/") + 2])
    src = (f"https://github.com/SagerNet/cronet-go/tree/{ref} (build scripts and Go code)\n"
           f"  https://github.com/{repo}/tree/{sub} (Chromium network stack, including licences of its components)")
    return f"{mod} {ver}", src, texts


def do_go(binary, out):
    info = subprocess.run(["go", "version", "-m", binary], check=True, capture_output=True, text=True).stdout
    deps, lines = [], info.splitlines()
    for line in lines:
        f = line.split("\t")
        if len(f) >= 4 and f[1] == "dep":
            deps.append((f[2], f[3]))
        elif len(f) >= 4 and f[1] == "=>":
            deps[-1] = (f[2], f[3])
    if not deps:
        sys.exit(f"dep-notices: no Go build info in {binary}")
    gover = lines[0].rsplit(" ", 1)[-1]
    with ThreadPoolExecutor(8) as ex:
        res = list(ex.map(lambda d: cronet(d) if CRONET_LIB.match(d[0]) else go_module(d), deps))
    res.append((f"Go standard library {gover}", f"https://github.com/golang/go/tree/{gover}", [raw("golang/go", gover, "LICENSE")]))
    texts, missing = {}, []
    for title, _, tx in res:
        if not tx:
            missing.append(title)
        for t in tx:
            users = texts.setdefault(t.strip(), [])
            if title not in users:
                users.append(title)
    # Submodules of one repository (for example cronet-go/all) carry the licence in the parent module
    titles = [t for t, _, tx in res if tx]
    orphans = [m for m in missing if not any(m.split(" ")[0].startswith(t.split(" ")[0] + "/") for t in titles)]
    if orphans:
        sys.exit("dep-notices: no licence file found for: " + ", ".join(orphans))
    write(out, "Third-party code linked into this binary, with licence texts and the exact source of each component.",
          [(t, s) for t, s, _ in res], texts)


def do_nfqws2(tag, out, src_dir):
    wf = raw("bol-van/zapret2", tag, ".github/workflows/build.yml")
    urls = sorted(set(re.findall(r"https://www\.netfilter\.org/pub/\S+?\.tar\.bz2", wf)))
    rel = re.search(r"LUAJIT_RELEASE[:=]\s*[\"']?([0-9][\w.-]*)", wf)
    lua = re.search(r"LUA_RELEASE:\s*[\"']?([0-9][\w.-]*)", wf)
    if len(urls) < 3 or not rel or not lua:
        sys.exit("dep-notices: the zapret2 build workflow changed, update dep-notices.py")
    # The workflow takes the latest zlib at build time, so pick the newest one published before this zapret2 release
    built = json.loads(fetch(f"https://api.github.com/repos/bol-van/zapret2/releases/tags/{tag}"))["published_at"]
    rels = json.loads(fetch("https://api.github.com/repos/madler/zlib/releases"))
    zlib = max((r["published_at"], r["tag_name"]) for r in rels if r["published_at"] < built and not r["prerelease"])[1]
    urls += [f"https://github.com/openresty/luajit2/archive/refs/tags/v{rel[1]}.tar.gz",
             f"https://www.lua.org/ftp/lua-{lua[1]}.tar.gz",
             f"https://github.com/madler/zlib/archive/refs/tags/{zlib}.tar.gz"]
    parts, texts = [], {}
    for u in urls:
        name = os.path.basename(u)
        if "/archive/refs/tags/" in u:
            name = u.split("/")[4] + "-" + name.lstrip("v")
        dst = os.path.join(src_dir, name)
        fetch(u, dst)
        title = re.sub(r"\.tar\.\w+$", "", name)
        if name.startswith("lua-"):
            title += " (riscv64 build, other builds use LuaJIT)"
        parts.append((title, f"{u}\n  mirror: sources/{name}"))
        with tarfile.open(dst) as tf:
            hits = [m for m in tf.getmembers() if m.isfile() and m.name.count("/") == 1
                    and re.match(r"^(licen[cs]e|copying|copyright)", os.path.basename(m.name), re.I)]
            if name.startswith("lua-"):  # Lua keeps its licence at the end of lua.h
                h = tf.extractfile(f"lua-{lua[1]}/src/lua.h").read().decode()
                texts.setdefault(h[h.index("* Copyright (C)"):h.rindex("****")].strip(), []).append(title)
                continue
            if not hits:
                sys.exit(f"dep-notices: no licence file in {name}")
            for m in hits:
                texts.setdefault(tf.extractfile(m).read().decode("utf-8", "replace").strip(), []).append(title)
    parts.append(("musl libc", "https://git.musl-libc.org/cgit/musl (toolchain: https://github.com/bol-van/musl-cross)"))
    texts.setdefault(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "licenses", "musl.txt"), encoding="utf-8").read().strip(), []).append("musl libc")
    write(out, "nfqws2 is MIT code statically linked with the libraries below. Two of them, libnetfilter_queue and\n"
               "libnfnetlink, are GPL-2.0, so the combined binary is distributed under GPL-2.0-or-later terms.", parts, texts)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "go":
        do_go(*sys.argv[2:])
    elif len(sys.argv) == 5 and sys.argv[1] == "nfqws2":
        do_nfqws2(*sys.argv[2:])
    else:
        sys.exit(__doc__)

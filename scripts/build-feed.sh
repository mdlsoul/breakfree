#!/bin/sh
# build-feed.sh - assemble signed OpenWrt APK (25.12+) and opkg (23.05/24.10) feeds
# containing breakfree (noarch) plus fresh xray-core, sing-box (with_naive_outbound),
# clean standalone nfqws2 (zapret2) and breakfree-awg (AmneziaWG tunnels) packages across OpenWrt architectures.
#
# Usage:
#   sh scripts/build-feed.sh --sign-key <ec-priv.pem> [--usign-key <usign.sec>]
#       [--out feed-site] [--signed-noarch-dir dist] [--arches "aarch64_cortex-a53 ..."]
#       [--site-url https://...] [--xray-version vX.Y.Z]
#       [--singbox-version vX.Y.Z] [--zapret2-version vX.Y.Z]
#
# shellcheck shell=sh
# shellcheck disable=SC3043

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
DIST="$ROOT/dist"
CACHE="${BREAKFREE_CACHE:-$HOME/.cache/breakfree}"
OUT_DIR="$ROOT/feed-site"
SIGNED_NOARCH_OUT=""
SIGN_KEY=""
USIGN_KEY=""
SITE_URL=""
XRAY_VER="${XRAY_VERSION:-v26.12.22}"
SINGBOX_VER="${SINGBOX_VERSION:-v1.14.11}"
ZAPRET2_VER="${ZAPRET2_VERSION:-v1.0.9}"
ARCHES="arm64 amd64 armv7 mipsle riscv64"

die() {
	echo "build-feed.sh: ERROR: $1" >&2
	exit 1
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--sign-key) SIGN_KEY="$2"; shift ;;
		--usign-key) USIGN_KEY="$2"; shift ;;
		--out) OUT_DIR="$2"; shift ;;
		--signed-noarch-dir) SIGNED_NOARCH_OUT="$2"; shift ;;
		--arches) ARCHES="$2"; shift ;;
		--site-url) SITE_URL="${2%/}"; shift ;;
		--xray-version) XRAY_VER="$2"; shift ;;
		--singbox-version) SINGBOX_VER="$2"; shift ;;
		--zapret2-version) ZAPRET2_VER="$2"; shift ;;
		-h|--help)
			sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
			exit 0
			;;
		*) die "unknown option: $1" ;;
	esac
	shift
done

[ -n "$SIGN_KEY" ] && [ -r "$SIGN_KEY" ] || die "--sign-key <readable-pem-file> is required"
if [ -n "$USIGN_KEY" ] && [ ! -r "$USIGN_KEY" ]; then
	die "--usign-key file is not readable: $USIGN_KEY"
fi

PYTHON="${PYTHON:-python3}"
for tool in curl unzip tar gzip gunzip openssl python3 go; do
	command -v "$tool" >/dev/null 2>&1 || die "missing host tool: $tool"
done

"$PYTHON" -c "import markdown_it" 2>/dev/null || die "missing markdown-it-py for the website (Debian/Ubuntu: python3-markdown-it; or set PYTHON to a venv python)"

APK_BIN=$(find "$CACHE" -path '*/staging_dir/host/bin/apk' -type f 2>/dev/null | head -n 1)
[ -x "$APK_BIN" ] || die "OpenWrt SDK apk binary not found under $CACHE; run scripts/build.sh first"
SDK_HOST_DIR=$(CDPATH='' cd -- "$(dirname -- "$APK_BIN")/.." && pwd)
USIGN_BIN=$(find "$CACHE" -path '*/staging_dir/host/bin/usign' -type f 2>/dev/null | head -n 1)
if [ -n "$USIGN_KEY" ] && [ ! -x "$USIGN_BIN" ]; then
	USIGN_BIN=$(command -v usign 2>/dev/null || true)
	[ -x "$USIGN_BIN" ] || die "usign binary not found (run scripts/build.sh first)"
fi

FAKEROOT_BIN=""
FAKEROOT_ENV=""
if [ -x "$SDK_HOST_DIR/bin/fakeroot" ] && [ -x "$SDK_HOST_DIR/bin/faked" ] && [ -f "$SDK_HOST_DIR/lib/libfakeroot.so" ]; then
	FAKEROOT_BIN="$SDK_HOST_DIR/bin/fakeroot"
	FAKEROOT_ENV="sdk"
else
	FAKEROOT_BIN=$(command -v fakeroot 2>/dev/null || true)
fi
[ -x "$FAKEROOT_BIN" ] || die "fakeroot not found (install fakeroot or run scripts/build.sh first)"

NOARCH_APKS=$(find "$DIST" -maxdepth 1 \( -name 'breakfree-*.apk' -o -name 'luci-app-breakfree-*.apk' -o -name 'luci-i18n-breakfree-*.apk' \) | sort)
[ -n "$NOARCH_APKS" ] || die "no breakfree .apk packages in $DIST; run scripts/build.sh first"

NOARCH_IPKS=$(find "$DIST" -maxdepth 1 \( -name 'breakfree_*.ipk' -o -name 'luci-app-breakfree_*.ipk' -o -name 'luci-i18n-breakfree-*.ipk' \) | sort)
[ -n "$NOARCH_IPKS" ] || die "no breakfree .ipk packages in $DIST; run scripts/build.sh first"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT INT TERM
DL="$WORK/dl"
META="$WORK/meta"
mkdir -p "$DL" "$META" "$OUT_DIR"
# apk mkndx --keys-dir rejects signatures when given a relative path
OUT_DIR=$(CDPATH='' cd -- "$OUT_DIR" && pwd)

fetch_release_meta() {
	local repo="$1" tag_override="$2" out_json="$3" url
	if [ -n "$tag_override" ]; then
		url="https://api.github.com/repos/${repo}/releases/tags/${tag_override}"
	else
		url="https://api.github.com/repos/${repo}/releases/latest"
	fi
	if [ -n "${GITHUB_TOKEN:-}" ]; then
		curl -fsSL --retry 4 --retry-delay 2 -H "Authorization: Bearer $GITHUB_TOKEN" -H "Accept: application/vnd.github+json" -o "$out_json" "$url" ||
			die "failed to fetch GitHub release metadata for $repo ($url)"
	else
		curl -fsSL --retry 4 --retry-delay 2 -H "Accept: application/vnd.github+json" -o "$out_json" "$url" ||
			die "failed to fetch GitHub release metadata for $repo ($url)"
	fi
}

meta_tag() {
	python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["tag_name"])' "$1"
}

meta_asset_sha256() {
	python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
name = sys.argv[2]
for a in d.get("assets", []):
    if a.get("name") == name:
        dig = a.get("digest") or ""
        if dig.startswith("sha256:"):
            print(dig[7:])
            sys.exit(0)
sys.exit(1)
' "$1" "$2"
}

verify_sha256_file() {
	local file="$1" want="$2" label="$3" got
	[ -n "$want" ] || die "missing expected SHA256 digest for $label"
	got=$(sha256sum "$file" | awk '{print $1}')
	[ "$want" = "$got" ] || die "SHA256 mismatch for $label (expected $want, got $got)"
}

fetch_release_meta "XTLS/Xray-core" "$XRAY_VER" "$META/xray.json"
fetch_release_meta "SagerNet/sing-box" "$SINGBOX_VER" "$META/singbox.json"
fetch_release_meta "bol-van/zapret2" "$ZAPRET2_VER" "$META/zapret2.json"

XRAY_VER=$(meta_tag "$META/xray.json")
SINGBOX_VER=$(meta_tag "$META/singbox.json")
ZAPRET2_VER=$(meta_tag "$META/zapret2.json")

XRAY_NUM="${XRAY_VER#v}"
SINGBOX_NUM="${SINGBOX_VER#v}"
ZAPRET2_NUM="${ZAPRET2_VER#v}"
# breakfree-awg is our own program and gets the version of breakfree
AWG_VER=$(sed -n 's/^PKG_VERSION:=//p' "$ROOT/breakfree/Makefile")-r$(sed -n 's/^PKG_RELEASE:=//p' "$ROOT/breakfree/Makefile")

echo "==> Building signed OpenWrt APK + opkg feeds"
echo "    xray-core: $XRAY_NUM | sing-box (with_naive_outbound): $SINGBOX_NUM | nfqws2: $ZAPRET2_NUM"
echo "    arches: $ARCHES"

# Derive and export APK public signing key (.pem)
openssl pkey -in "$SIGN_KEY" -pubout -out "$OUT_DIR/breakfree.pem" 2>/dev/null ||
	die "failed to derive public key from $SIGN_KEY (expected ECDSA PEM key)"

# Derive and export opkg usign public key (.pub) if --usign-key is provided
if [ -n "$USIGN_KEY" ]; then
	python3 - "$USIGN_KEY" "$OUT_DIR/breakfree.usign.pub" <<'PY' || die "failed to derive usign public key from $USIGN_KEY"
import base64, sys
lines = [l.strip() for l in open(sys.argv[1], encoding="utf-8").read().splitlines() if l.strip()]
if len(lines) < 2:
    sys.exit(1)
sec = base64.b64decode(lines[1])
if len(sec) != 104 or sec[:2] != b"Ed":
    sys.exit(1)
pub = sec[:2] + sec[32:40] + sec[-32:]
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    fh.write("untrusted comment: breakfree opkg signing public key\n")
    fh.write(base64.b64encode(pub).decode("ascii") + "\n")
PY
	chmod 644 "$OUT_DIR/breakfree.usign.pub"
fi

# Map feed ISA bucket (or OpenWrt arch) -> upstream binary asset identifiers
arch_map() {
	XRAY_BIN="xray"
	PKG_APK_ARCH="noarch"
	PKG_IPK_ARCH="all"
	case "$1" in
		arm64|aarch64_*)
			XRAY_ASSET="Xray-linux-arm64-v8a.zip"
			SB_ASSET="sing-box-${SINGBOX_NUM}-linux-arm64-musl.tar.gz"
			Z2_ARCH="linux-arm64"
			GO_ENV="GOARCH=arm64"
			;;
		amd64|x86_64)
			XRAY_ASSET="Xray-linux-64.zip"
			SB_ASSET="sing-box-${SINGBOX_NUM}-linux-amd64-musl.tar.gz"
			Z2_ARCH="linux-x86_64"
			GO_ENV="GOARCH=amd64"
			;;
		armv7|arm_cortex-a7_*|arm_cortex-a15_*|arm_cortex-a9_*)
			XRAY_ASSET="Xray-linux-arm32-v7a.zip"
			SB_ASSET="sing-box-${SINGBOX_NUM}-linux-armv7-musl.tar.gz"
			Z2_ARCH="linux-arm"
			GO_ENV="GOARCH=arm GOARM=7"
			;;
		mipsle|mipsel_24kc)
			XRAY_ASSET="Xray-linux-mips32le.zip"
			XRAY_BIN="xray_softfloat"
			SB_ASSET="sing-box-${SINGBOX_NUM}-linux-mipsle-softfloat-musl.tar.gz"
			Z2_ARCH="linux-mipsel"
			GO_ENV="GOARCH=mipsle GOMIPS=softfloat"
			;;
		riscv64|riscv64_generic|riscv64_riscv64)
			XRAY_ASSET="Xray-linux-riscv64.zip"
			SB_ASSET="sing-box-${SINGBOX_NUM}-linux-riscv64-musl.tar.gz"
			Z2_ARCH="linux-riscv64"
			GO_ENV="GOARCH=riscv64"
			;;
		*)
			die "unsupported feed ISA / OpenWrt architecture: $1"
			;;
	esac
}

fetch_cached() {
	local url="$1" dst="$2"
	[ -s "$dst" ] && return 0
	echo "    downloading $(basename "$dst")"
	curl -fsSL --retry 4 --retry-delay 2 -o "${dst}.part" "$url" || die "failed to download $url"
	mv -f "${dst}.part" "$dst"
}

# Fetch and SHA256-verify zapret2 embedded tarball BEFORE unpacking (covers binary + Lua + fake payloads)
Z2_TAR="zapret2-${ZAPRET2_VER}-openwrt-embedded.tar.gz"
fetch_cached "https://github.com/bol-van/zapret2/releases/download/${ZAPRET2_VER}/${Z2_TAR}" "$DL/$Z2_TAR"
fetch_cached "https://github.com/bol-van/zapret2/releases/download/${ZAPRET2_VER}/sha256sum.txt" "$DL/zapret2-sha256sum.txt"
want_z2_tar=$(meta_asset_sha256 "$META/zapret2.json" "$Z2_TAR") || die "no GitHub release digest found for $Z2_TAR"
verify_sha256_file "$DL/$Z2_TAR" "$want_z2_tar" "$Z2_TAR"

Z2_ROOT="$WORK/zapret2-src"
mkdir -p "$Z2_ROOT"
tar -xzf "$DL/$Z2_TAR" -C "$Z2_ROOT"
Z2_DIR=$(find "$Z2_ROOT" -mindepth 1 -maxdepth 1 -type d | head -n 1)
[ -d "$Z2_DIR" ] || die "failed to unpack $Z2_TAR"
Z2_BASE=$(basename "$Z2_DIR")

# Licence texts and exact source archives for the redistributed binaries
LIC="$OUT_DIR/licenses"
SRC="$OUT_DIR/sources"
rm -rf "$LIC" "$SRC"
mkdir -p "$LIC" "$SRC"
curl -fsSL --retry 4 --retry-delay 2 -o "$LIC/xray-core.txt" "https://raw.githubusercontent.com/XTLS/Xray-core/${XRAY_VER}/LICENSE" || die "cannot fetch the Xray-core licence"
curl -fsSL --retry 4 --retry-delay 2 -o "$LIC/sing-box.txt" "https://raw.githubusercontent.com/SagerNet/sing-box/${SINGBOX_VER}/LICENSE" || die "cannot fetch the sing-box licence"
curl -fsSL --retry 4 --retry-delay 2 -o "$LIC/nfqws2.txt" "https://raw.githubusercontent.com/bol-van/zapret2/${ZAPRET2_VER}/docs/LICENSE.txt" || die "cannot fetch the zapret2 licence"
# sing-box refers to the GPL by URL, so ship the full text too
curl -fsSL --retry 4 --retry-delay 2 -o "$LIC/GPL-3.0.txt" "https://raw.githubusercontent.com/spdx/license-list-data/v3.27.0/text/GPL-3.0-or-later.txt" || die "cannot fetch the GPL-3.0 text"
curl -fsSL --retry 4 --retry-delay 2 -o "$SRC/xray-core-${XRAY_NUM}.tar.gz" "https://github.com/XTLS/Xray-core/archive/refs/tags/${XRAY_VER}.tar.gz" || die "cannot fetch Xray-core sources"
curl -fsSL --retry 4 --retry-delay 2 -o "$SRC/sing-box-${SINGBOX_NUM}.tar.gz" "https://github.com/SagerNet/sing-box/archive/refs/tags/${SINGBOX_VER}.tar.gz" || die "cannot fetch sing-box sources"
curl -fsSL --retry 4 --retry-delay 2 -o "$SRC/zapret2-${ZAPRET2_NUM}.tar.gz" "https://github.com/bol-van/zapret2/archive/refs/tags/${ZAPRET2_VER}.tar.gz" || die "cannot fetch zapret2 sources"
cp -f "$ROOT/LICENSE" "$LIC/breakfree.txt"
cp -f "$ROOT/THIRD_PARTY_NOTICES.md" "$LIC/THIRD_PARTY_NOTICES.md"

python3 "$ROOT/scripts/dep-notices.py" nfqws2 "$ZAPRET2_VER" "$LIC/nfqws2-dependencies.txt" "$SRC" || die "cannot collect nfqws2 dependency notices"

# add_license STAGE PKG REPO TAG LICENCE_ID SOURCE_FILE DEPENDENCY_NOTICES
add_license() {
	local d="$1/usr/share/licenses/$2"
	mkdir -p "$d"
	cp -f "$LIC/$2.txt" "$d/LICENSE"
	[ "$2" != "sing-box" ] || cp -f "$LIC/GPL-3.0.txt" "$d/GPL-3.0.txt"
	{
		printf '%s: unmodified upstream release binary, repackaged by breakfree.\n' "$2"
		printf 'Licence: %s\n' "$5"
		printf 'Source: https://github.com/%s/tree/%s\n' "$3" "$4"
		printf 'Source mirror: %s/sources/%s\n' "${SITE_URL:-https://mdlsoul.github.io/breakfree}" "$6"
	} > "$d/NOTICE"
	[ ! -s "$7" ] || gzip -9 -n -c "$7" > "$d/DEPENDENCIES.txt.gz"
	chmod 644 "$d"/*
}

# Sign our noarch breakfree .apk packages once into a staging dir
SIGNED_NOARCH="$WORK/noarch-signed"
mkdir -p "$SIGNED_NOARCH"
for p in $NOARCH_APKS; do
	bn=$(basename "$p")
	cp -f "$p" "$SIGNED_NOARCH/$bn"
	"$APK_BIN" adbsign --allow-untrusted --sign-key "$SIGN_KEY" "$SIGNED_NOARCH/$bn"
done
if [ -n "$SIGNED_NOARCH_OUT" ]; then
	mkdir -p "$SIGNED_NOARCH_OUT"
	cp -f "$SIGNED_NOARCH"/*.apk "$SIGNED_NOARCH_OUT/"
fi

mk_apk() {
	local stage="$1" out_apk="$2" pkg_name="$3" pkg_ver="$4" pkg_arch="$5" pkg_desc="$6" pkg_lic="$7" pkg_url="$8" pkg_deps="$9"
	set -- \
		--sign-key "$SIGN_KEY" \
		--info "name:${pkg_name}" \
		--info "version:${pkg_ver}" \
		--info "description:${pkg_desc}" \
		--info "arch:${pkg_arch}" \
		--info "license:${pkg_lic}" \
		--info "url:${pkg_url}" \
		--info "maintainer:breakfree contributors"
	if [ -n "$pkg_deps" ]; then
		set -- "$@" --info "depends:${pkg_deps}"
	fi
	if [ -n "$FAKEROOT_ENV" ]; then
		"$FAKEROOT_BIN" -f "$SDK_HOST_DIR/bin/faked" -l "$SDK_HOST_DIR/lib/libfakeroot.so" \
			"$APK_BIN" mkpkg "$@" --files "$stage" --output "$out_apk"
	else
		"$FAKEROOT_BIN" "$APK_BIN" mkpkg "$@" --files "$stage" --output "$out_apk"
	fi
}

mk_ipk() {
	local stage="$1" out_ipk="$2" pkg_name="$3" pkg_ver="$4" pkg_arch="$5" pkg_desc="$6" pkg_lic="$7" pkg_deps="$8"
	local pwork="$WORK/ipk-${pkg_name}-${pkg_arch}"
	local ctrl="$pwork/control"
	local size_kb opkg_deps

	rm -rf "$pwork"
	mkdir -p "$ctrl"
	size_kb=$(du -sk "$stage" | awk '{print $1}')
	if [ -n "$pkg_deps" ]; then
		opkg_deps="libc, $(printf '%s' "$pkg_deps" | sed 's/ /, /g')"
	else
		opkg_deps="libc"
	fi
	{
		printf 'Package: %s\n' "$pkg_name"
		printf 'Version: %s\n' "$pkg_ver"
		printf 'Depends: %s\n' "$opkg_deps"
		printf 'Section: net\n'
		printf 'Architecture: %s\n' "$pkg_arch"
		printf 'Installed-Size: %s\n' "$((size_kb * 1024))"
		printf 'License: %s\n' "$pkg_lic"
		printf 'Maintainer: breakfree contributors\n'
		printf 'Description: %s\n' "$pkg_desc"
	} > "$ctrl/control"
	printf '2.0\n' > "$pwork/debian-binary"
	GZIP=-9 tar --format=gnu --numeric-owner --owner=0 --group=0 -C "$stage" -czf "$pwork/data.tar.gz" .
	GZIP=-9 tar --format=gnu --numeric-owner --owner=0 --group=0 -C "$ctrl" -czf "$pwork/control.tar.gz" .
	GZIP=-9 tar --format=gnu --numeric-owner --owner=0 --group=0 -C "$pwork" -czf "$out_ipk" ./debian-binary ./data.tar.gz ./control.tar.gz
	rm -rf "$pwork"
}

gen_opkg_index() {
	local dir="$1"
	python3 - "$dir" <<'PY'
import hashlib, os, sys, tarfile

d = sys.argv[1]
ipks = sorted(f for f in os.listdir(d) if f.endswith(".ipk"))
out = []
for fn in ipks:
    path = os.path.join(d, fn)
    size = os.path.getsize(path)
    sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
    with tarfile.open(path, "r:gz") as outer:
        ctrl_member = None
        for m in outer.getmembers():
            if m.name.endswith("control.tar.gz"):
                ctrl_member = m
                break
        if ctrl_member is None:
            raise RuntimeError(f"missing control.tar.gz in {fn}")
        ctrl_f = outer.extractfile(ctrl_member)
        with tarfile.open(fileobj=ctrl_f, mode="r:gz") as inner:
            c_member = None
            for m in inner.getmembers():
                if m.name.endswith("/control") or m.name == "control":
                    c_member = m
                    break
            if c_member is None:
                raise RuntimeError(f"missing control file in {fn}")
            ctrl_txt = inner.extractfile(c_member).read().decode("utf-8").strip()
    stanza = f"{ctrl_txt}\nFilename: {fn}\nSize: {size}\nSHA256sum: {sha}\n"
    out.append(stanza)

with open(os.path.join(d, "Packages"), "w", encoding="utf-8") as fh:
    fh.write("\n".join(out) + ("\n" if out else ""))
PY
	gzip -9 -n -c "$dir/Packages" > "$dir/Packages.gz"
	if [ -n "$USIGN_KEY" ]; then
		"$USIGN_BIN" -S -m "$dir/Packages" -s "$USIGN_KEY" -x "$dir/Packages.sig"
	fi
}

for arch in $ARCHES; do
	arch_map "$arch"
	echo "==> Packaging $arch (apk + opkg)"
	ARCH_DIR="$OUT_DIR/packages/$arch"
	OPKG_DIR="$OUT_DIR/opkg/$arch"
	rm -rf "$ARCH_DIR" "$OPKG_DIR"
	mkdir -p "$ARCH_DIR" "$OPKG_DIR"

	# 1. breakfree noarch packages (.apk + .ipk)
	cp -f "$SIGNED_NOARCH"/*.apk "$ARCH_DIR/"
	for ipk in $NOARCH_IPKS; do
		cp -f "$ipk" "$OPKG_DIR/"
	done

	# 2. xray-core (verified via upstream .dgst SHA2-256)
	fetch_cached "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VER}/${XRAY_ASSET}" "$DL/$XRAY_ASSET"
	fetch_cached "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VER}/${XRAY_ASSET}.dgst" "$DL/${XRAY_ASSET}.dgst"
	want_sha=$(awk '/^SHA2-256=/{print $2}' "$DL/${XRAY_ASSET}.dgst" | head -n 1)
	verify_sha256_file "$DL/$XRAY_ASSET" "$want_sha" "$XRAY_ASSET"

	STG_XRAY="$WORK/stg-xray-$arch"
	rm -rf "$STG_XRAY"
	mkdir -p "$STG_XRAY/usr/bin"
	unzip -q -o "$DL/$XRAY_ASSET" "$XRAY_BIN" -d "$STG_XRAY/usr/bin"
	if [ "$XRAY_BIN" != "xray" ]; then
		mv -f "$STG_XRAY/usr/bin/$XRAY_BIN" "$STG_XRAY/usr/bin/xray"
	fi
	chmod 755 "$STG_XRAY/usr/bin/xray"
	python3 "$ROOT/scripts/dep-notices.py" go "$STG_XRAY/usr/bin/xray" "$LIC/xray-core-dependencies-$arch.txt" || die "cannot collect xray-core dependency notices"
	add_license "$STG_XRAY" xray-core XTLS/Xray-core "$XRAY_VER" MPL-2.0 "xray-core-${XRAY_NUM}.tar.gz" "$LIC/xray-core-dependencies-$arch.txt"
	mk_apk "$STG_XRAY" "$ARCH_DIR/xray-core-${XRAY_NUM}-r10.apk" \
		"xray-core" "${XRAY_NUM}-r10" "$PKG_APK_ARCH" \
		"xray-core proxy engine (${arch} build for breakfree)" \
		"MPL-2.0" "https://github.com/XTLS/Xray-core" "ca-bundle"
	mk_ipk "$STG_XRAY" "$OPKG_DIR/xray-core_${XRAY_NUM}-r10_${PKG_IPK_ARCH}.ipk" \
		"xray-core" "${XRAY_NUM}-r10" "$PKG_IPK_ARCH" \
		"xray-core proxy engine (${arch} build for breakfree)" \
		"MPL-2.0" "ca-bundle"
	rm -rf "$STG_XRAY"

	# 3. sing-box with with_naive_outbound (SHA256-verified against GitHub release digest)
	fetch_cached "https://github.com/SagerNet/sing-box/releases/download/${SINGBOX_VER}/${SB_ASSET}" "$DL/$SB_ASSET"
	want_sb=$(meta_asset_sha256 "$META/singbox.json" "$SB_ASSET") || die "no GitHub release digest found for $SB_ASSET"
	verify_sha256_file "$DL/$SB_ASSET" "$want_sb" "$SB_ASSET"

	STG_SB="$WORK/stg-sb-$arch"
	rm -rf "$STG_SB"
	mkdir -p "$STG_SB/usr/bin" "$WORK/sb-unpack"
	rm -rf "$WORK/sb-unpack"/*
	tar -xzf "$DL/$SB_ASSET" -C "$WORK/sb-unpack"
	sb_bin=$(find "$WORK/sb-unpack" -name sing-box -type f | head -n 1)
	[ -f "$sb_bin" ] || die "sing-box binary not found inside $SB_ASSET"
	cp -f "$sb_bin" "$STG_SB/usr/bin/sing-box"
	chmod 755 "$STG_SB/usr/bin/sing-box"
	python3 "$ROOT/scripts/dep-notices.py" go "$STG_SB/usr/bin/sing-box" "$LIC/sing-box-dependencies-$arch.txt" || die "cannot collect sing-box dependency notices"
	add_license "$STG_SB" sing-box SagerNet/sing-box "$SINGBOX_VER" GPL-3.0-or-later "sing-box-${SINGBOX_NUM}.tar.gz" "$LIC/sing-box-dependencies-$arch.txt"
	mk_apk "$STG_SB" "$ARCH_DIR/sing-box-${SINGBOX_NUM}-r10.apk" \
		"sing-box" "${SINGBOX_NUM}-r10" "$PKG_APK_ARCH" \
		"sing-box universal proxy platform with with_naive_outbound (${arch} breakfree feed)" \
		"GPL-3.0-or-later" "https://github.com/SagerNet/sing-box" "ca-bundle kmod-inet-diag kmod-tun"
	mk_ipk "$STG_SB" "$OPKG_DIR/sing-box_${SINGBOX_NUM}-r10_${PKG_IPK_ARCH}.ipk" \
		"sing-box" "${SINGBOX_NUM}-r10" "$PKG_IPK_ARCH" \
		"sing-box universal proxy platform with with_naive_outbound (${arch} breakfree feed)" \
		"GPL-3.0-or-later" "ca-bundle kmod-inet-diag kmod-tun"
	rm -rf "$STG_SB" "$WORK/sb-unpack"

	# 4. nfqws2 (clean standalone zapret2 engine + lua + fake payloads, no conflicting init script)
	z2_bin="$Z2_DIR/binaries/$Z2_ARCH/nfqws2"
	[ -f "$z2_bin" ] || die "nfqws2 binary missing for $Z2_ARCH"
	want_z2=$(awk -v p="${Z2_BASE}/binaries/${Z2_ARCH}/nfqws2" '$2 == p {print $1}' "$DL/zapret2-sha256sum.txt" | head -n 1)
	verify_sha256_file "$z2_bin" "$want_z2" "$Z2_ARCH/nfqws2"
	STG_Z2="$WORK/stg-z2-$arch"
	rm -rf "$STG_Z2"
	mkdir -p "$STG_Z2/usr/bin" "$STG_Z2/usr/share/nfqws2/lua" "$STG_Z2/usr/share/nfqws2/fake"
	cp -f "$z2_bin" "$STG_Z2/usr/bin/nfqws2"
	chmod 755 "$STG_Z2/usr/bin/nfqws2"
	for lf in "$Z2_DIR"/lua/*.lua.gz; do
		[ -f "$lf" ] || continue
		lbn=$(basename "$lf" .gz)
		gunzip -c "$lf" > "$STG_Z2/usr/share/nfqws2/lua/$lbn"
		chmod 644 "$STG_Z2/usr/share/nfqws2/lua/$lbn"
	done
	for lf in "$Z2_DIR"/lua/*.lua; do
		[ -f "$lf" ] || continue
		cp -f "$lf" "$STG_Z2/usr/share/nfqws2/lua/"
		chmod 644 "$STG_Z2/usr/share/nfqws2/lua/$(basename "$lf")"
	done
	for ff in "$Z2_DIR"/files/fake/*; do
		[ -f "$ff" ] || continue
		cp -f "$ff" "$STG_Z2/usr/share/nfqws2/fake/"
		chmod 644 "$STG_Z2/usr/share/nfqws2/fake/$(basename "$ff")"
	done
	add_license "$STG_Z2" nfqws2 bol-van/zapret2 "$ZAPRET2_VER" "MIT, statically linked with GPL-2.0 libraries (see DEPENDENCIES.txt.gz)" "zapret2-${ZAPRET2_NUM}.tar.gz" "$LIC/nfqws2-dependencies.txt"
	mk_apk "$STG_Z2" "$ARCH_DIR/nfqws2-${ZAPRET2_NUM}-r1.apk" \
		"nfqws2" "${ZAPRET2_NUM}-r1" "$PKG_APK_ARCH" \
		"Standalone nfqws2 packet processor (zapret2) with its Lua scripts (${arch} breakfree feed)" \
		"MIT AND GPL-2.0-or-later AND LGPL-2.1-or-later" "https://github.com/bol-van/zapret2" "kmod-nft-queue kmod-nfnetlink-queue"
	mk_ipk "$STG_Z2" "$OPKG_DIR/nfqws2_${ZAPRET2_NUM}-r1_${PKG_IPK_ARCH}.ipk" \
		"nfqws2" "${ZAPRET2_NUM}-r1" "$PKG_IPK_ARCH" \
		"Standalone nfqws2 packet processor (zapret2) with its Lua scripts (${arch} breakfree feed)" \
		"MIT AND GPL-2.0-or-later AND LGPL-2.1-or-later" "kmod-nft-queue kmod-nfnetlink-queue"
	rm -rf "$STG_Z2"

	# 5. breakfree-awg, built here from awg/
	STG_AWG="$WORK/stg-awg-$arch"
	mkdir -p "$STG_AWG/usr/bin" "$STG_AWG/usr/share/licenses/breakfree-awg"
	# shellcheck disable=SC2086
	(cd "$ROOT/awg" && env CGO_ENABLED=0 GOOS=linux $GO_ENV go build -trimpath -buildvcs=false \
		-ldflags="-s -w -X main.version=$AWG_VER" -o "$STG_AWG/usr/bin/breakfree-awg" .) || die "cannot build breakfree-awg for $arch"
	chmod 755 "$STG_AWG/usr/bin/breakfree-awg"
	python3 "$ROOT/scripts/dep-notices.py" go "$STG_AWG/usr/bin/breakfree-awg" "$LIC/breakfree-awg-dependencies-$arch.txt" || die "cannot collect breakfree-awg dependency notices"
	cp -f "$ROOT/LICENSE" "$STG_AWG/usr/share/licenses/breakfree-awg/LICENSE"
	gzip -9 -n -c "$LIC/breakfree-awg-dependencies-$arch.txt" > "$STG_AWG/usr/share/licenses/breakfree-awg/DEPENDENCIES.txt.gz"
	chmod 644 "$STG_AWG/usr/share/licenses/breakfree-awg"/*
	AWG_DESC="AmneziaWG tunnels for breakfree, in user space (${arch} breakfree feed)"
	mk_apk "$STG_AWG" "$ARCH_DIR/breakfree-awg-${AWG_VER}.apk" "breakfree-awg" "$AWG_VER" "$PKG_APK_ARCH" "$AWG_DESC" \
		"MIT AND Apache-2.0 AND BSD-3-Clause" "https://github.com/mdlsoul/breakfree" ""
	mk_ipk "$STG_AWG" "$OPKG_DIR/breakfree-awg_${AWG_VER}_${PKG_IPK_ARCH}.ipk" "breakfree-awg" "$AWG_VER" "$PKG_IPK_ARCH" "$AWG_DESC" \
		"MIT AND Apache-2.0 AND BSD-3-Clause" ""
	rm -rf "$STG_AWG"

	# 6. Generate signed APKv3 index (packages.adb) and opkg index (Packages.gz + Packages.sig)
	"$APK_BIN" mkndx \
		--keys-dir "$OUT_DIR" \
		--sign-key "$SIGN_KEY" \
		--description "breakfree OpenWrt 25.12 APK Feed ($arch)" \
		--output "$ARCH_DIR/packages.adb" \
		"$ARCH_DIR"/*.apk

	gen_opkg_index "$OPKG_DIR"
done

# Publish installer script alongside the signed feeds for one-liner setup
cp -f "$ROOT/scripts/install.sh" "$OUT_DIR/install.sh"
if [ -n "$SITE_URL" ]; then
	# The published copy must install from the site it was downloaded from
	sed "s|^DEFAULT_FEED_URL=.*|DEFAULT_FEED_URL=\"$SITE_URL\"|" "$ROOT/scripts/install.sh" > "$OUT_DIR/install.sh"
	grep -q "^DEFAULT_FEED_URL=\"$SITE_URL\"$" "$OUT_DIR/install.sh" || die "cannot set the feed address in install.sh"
fi
chmod 644 "$OUT_DIR/install.sh"

DEP_LINKS=""
for f in "$LIC"/*-dependencies*.txt; do
	bn=$(basename "$f")
	DEP_LINKS="$DEP_LINKS <a href=\"licenses/$bn\">${bn%.txt}</a>"
done

# Website: landing page and documentation (site/, docs/)
DISP_URL="${SITE_URL:-https://mdlsoul.github.io/breakfree}"
"$PYTHON" "$ROOT/site/build.py" --out "$OUT_DIR" --site-url "$DISP_URL" || die "cannot build the website"

# Package page with manual feed setup, versions, licences and sources
cat > "$OUT_DIR/packages.html" <<HTML
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>breakfree packages</title>
<link rel="icon" href="assets/icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="assets/style.css">
</head>
<body class="plain">
<main class="prose">
<p><a href="index.html">breakfree</a></p>
<h1>Packages, keys and licences</h1>
<p>Signed APK (OpenWrt 25.12+) and opkg (OpenWrt 23.05 / 24.10) repositories for <strong>breakfree</strong>, <code>xray-core</code> ${XRAY_NUM}, <code>sing-box</code> ${SINGBOX_NUM} with <code>with_naive_outbound</code>, <code>nfqws2</code> (<code>zapret2</code>) ${ZAPRET2_NUM}, and <code>breakfree-awg</code> ${AWG_VER} (AmneziaWG). The <a href="index.html#install">installer</a> sets everything up by itself, the commands below are for manual setup.</p>
<p>Public keys: <a href="breakfree.pem">breakfree.pem</a> (apk), <a href="breakfree.usign.pub">breakfree.usign.pub</a> (opkg).</p>
<h2>Manual setup: OpenWrt 25.12+ (apk)</h2>
<pre><code>(
set -e
ARCH=\$(sed -n '/^[a-z0-9]/{p;q;}' /etc/apk/arch 2&gt;/dev/null || true)
[ -n "\$ARCH" ] || ARCH=\$(apk --print-arch)
ISA=
case "\$ARCH" in
  aarch64_be*) ;; aarch64|aarch64_*) ISA=arm64 ;; x86_64) ISA=amd64 ;;
  armv7|arm_cortex-a7_*|arm_cortex-a9_*|arm_cortex-a15_*) ISA=armv7 ;;
  mipsel_24kc) ISA=mipsle ;; riscv64|riscv64_*) ISA=riscv64 ;;
esac
[ -n "\${ISA:-}" ] || { echo "unsupported architecture: \$ARCH"; exit 1; }
wget -qO /etc/apk/keys/breakfree.pem "${DISP_URL}/breakfree.pem"
echo "${DISP_URL}/packages/\${ISA}/packages.adb" &gt; /etc/apk/repositories.d/breakfree.list
apk update
apk add breakfree luci-app-breakfree xray-core
)</code></pre>
<h2>Manual setup: OpenWrt 23.05 / 24.10 (opkg)</h2>
<pre><code>(
set -e
ARCH=\$(opkg print-architecture | awk '\$1=="arch" &amp;&amp; \$2!="all" &amp;&amp; \$2!="noarch" {if(\$3+0&gt;=p){p=\$3+0;a=\$2}} END{print a}')
ISA=
case "\$ARCH" in
  aarch64_be*) ;; aarch64|aarch64_*) ISA=arm64 ;; x86_64) ISA=amd64 ;;
  armv7|arm_cortex-a7_*|arm_cortex-a9_*|arm_cortex-a15_*) ISA=armv7 ;;
  mipsel_24kc) ISA=mipsle ;; riscv64|riscv64_*) ISA=riscv64 ;;
esac
[ -n "\${ISA:-}" ] || { echo "unsupported architecture: \$ARCH"; exit 1; }
wget -qO /tmp/breakfree.pub "${DISP_URL}/breakfree.usign.pub"
mkdir -p /etc/breakfree
usign -F -p /tmp/breakfree.pub &gt; /etc/breakfree/feed-keyid
mv /tmp/breakfree.pub "/etc/opkg/keys/\$(usign -F -p /tmp/breakfree.pub)"
echo "src/gz breakfree ${DISP_URL}/opkg/\${ISA}" &gt;&gt; /etc/opkg/customfeeds.conf
opkg update
opkg install breakfree luci-app-breakfree xray-core
)</code></pre>
<h2>Upgrade later</h2>
<pre><code># OpenWrt 25.12+ (apk)
apk update &amp;&amp; apk upgrade breakfree luci-app-breakfree

# OpenWrt 23.05 / 24.10 (opkg)
opkg update &amp;&amp; opkg upgrade breakfree luci-app-breakfree</code></pre>
<p>Supported ISA buckets: <code>${ARCHES}</code> (covers aarch64, x86_64, armv7 Cortex-A7/A9/A15, mipsel_24kc, and riscv64 OpenWrt targets).</p>
<h2>Licences and sources</h2>
<p>breakfree and breakfree-awg: <a href="licenses/breakfree.txt">MIT</a>. xray-core ${XRAY_NUM}: <a href="licenses/xray-core.txt">MPL-2.0</a>, <a href="sources/xray-core-${XRAY_NUM}.tar.gz">source</a>. sing-box ${SINGBOX_NUM}: <a href="licenses/sing-box.txt">GPL-3.0-or-later</a> (<a href="licenses/GPL-3.0.txt">full text</a>), <a href="sources/sing-box-${SINGBOX_NUM}.tar.gz">source</a>. nfqws2 ${ZAPRET2_NUM}: <a href="licenses/nfqws2.txt">MIT</a> with GPL-2.0 and LGPL-2.1 libraries, <a href="sources/zapret2-${ZAPRET2_NUM}.tar.gz">source</a>. <a href="licenses/THIRD_PARTY_NOTICES.md">Third-party notices</a>.</p>
<p>Licences and sources of the libraries inside each binary: ${DEP_LINKS}</p>
</main>
</body>
</html>
HTML

echo "==> Signed feeds ready at $OUT_DIR"
ls -lh "$OUT_DIR/breakfree.pem" "$OUT_DIR/packages/"*/packages.adb "$OUT_DIR/opkg/"*/Packages.gz
if [ -n "$USIGN_KEY" ]; then
	ls -lh "$OUT_DIR/breakfree.usign.pub" "$OUT_DIR/opkg/"*/Packages.sig
fi

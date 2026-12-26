#!/bin/sh
# Build disposable, signed update candidates from the tested packages.
# Keep their actual hooks. Repackage the VM's installed engine with a distinct
# ELF trailer so /proc/PID/exe proves whether the new file really took over.
set -eu
cd "$1"
core=$2
engine=$core
[ "$engine" != xray ] || engine=xray-core
cache=${BREAKFREE_CACHE:-$HOME/.cache/breakfree}
sdk=$(find "$cache" -path '*/staging_dir/host/bin/apk' -type f | head -1)
[ -x "$sdk" ] || { echo 'OpenWrt SDK required (scripts/build.sh)' >&2; exit 1; }
bin=$(dirname "$sdk")
mkdir -p build/engine/usr/bin build/dnscrypt build/socket
cp engine "build/engine/usr/bin/$core"
printf '\nlifecycle engine release\n' >>"build/engine/usr/bin/$core"
chmod 755 "build/engine/usr/bin/$core"
if [ "$3" = apk ]; then
	"$sdk" extract --allow-untrusted --no-chown --destination build/dnscrypt dnscrypt-proxy2.apk
	"$sdk" extract --allow-untrusted --no-chown --destination build/socket ucode-mod-socket.apk
else
	mkdir -p build/dc_ipk build/dc_ctrl build/sock_ipk
	tar -C build/dc_ipk -xzf dnscrypt-proxy2.ipk
	tar -C build/dnscrypt -xzf build/dc_ipk/data.tar.gz
	tar -C build/dc_ctrl -xzf build/dc_ipk/control.tar.gz
	tar -C build/sock_ipk -xzf ucode-mod-socket.ipk
	tar -C build/socket -xzf build/sock_ipk/data.tar.gz
fi
printf '\nlifecycle dnscrypt release\n' >>build/dnscrypt/usr/sbin/dnscrypt-proxy
chmod 755 build/dnscrypt/usr/sbin/dnscrypt-proxy

apk_pack() {
	stage=$1 name=$2 version=$3 arch=$4
	shift 4
	"$bin/fakeroot" -f "$bin/faked" -l "$bin/../lib/libfakeroot.so" \
		"$sdk" mkpkg --sign-key "$PWD/private.pem" --info "name:$name" --info "version:$version" \
		--info "arch:$arch" --info "description:local update fixture" --files "$stage" \
		--output "$dir/$name-$version.apk" "$@"
}

apk_feed() {
	rel=$1
	dir=feed/$rel/packages/amd64
	mkdir -p "$dir"
	for pkg in initial/*.apk; do
		"$sdk" adbdump --allow-untrusted "$pkg" >build/meta
		p=$(awk '/^  name:/ {print $2; exit}' build/meta)
		stage=build/$p-$rel
		mkdir -p "$stage"
		"$sdk" extract --allow-untrusted --no-chown --destination "$stage" "$pkg"
		if [ "$rel" = 3 ] && [ "$p" = luci-app-breakfree ]; then
			sed -i 's/action: read_action()/action: read_action(), fixture_rev: 3/' "$stage/usr/share/rpcd/ucode/luci.breakfree"
		fi
		deps=$(awk '/^  depends:/{on=1; next} /^  [a-z]/{on=0} on && /^    - /{print $2}' build/meta | xargs)
		set -- --info "depends:$deps"
		for hook in post-install pre-deinstall post-upgrade; do
			awk -v key="$hook:" '/^  [a-z]/{on=($1==key); next} on && /^    /{print substr($0,5)}' build/meta >"build/$hook"
			grep -q '^#!/bin/sh' "build/$hook"
			set -- "$@" --script "$hook:build/$hook"
		done
		apk_pack "$stage" "$p" "900-r$rel" noarch "$@"
	done
	[ "$rel" != 1 ] || apk_pack build/engine "$engine" 900-r1 x86_64
	"$sdk" mkndx --keys-dir "$PWD/feed" --sign-key "$PWD/private.pem" --output "$dir/packages.adb" "$dir"/*.apk
}

apk_dist_feed() {
	dir=feed/dist/packages/amd64
	mkdir -p "$dir"
	apk_pack build/dnscrypt dnscrypt-proxy2 900-r1 x86_64
	apk_pack build/socket ucode-mod-socket 900-r1 x86_64
	"$sdk" mkndx --keys-dir "$PWD/feed" --sign-key "$PWD/private.pem" --output "$dir/packages.adb" "$dir"/*.apk
}

pack_tar() {
	tar --format=gnu --numeric-owner --owner=0 --group=0 -czf "$@"
}
ipk_pack() {
	pkg=$1
	out=$dir/${pkg}_900-r${rel}_all.ipk
	pack_tar build/control.tar.gz -C build/ctrl .
	pack_tar "$out" -C build ./debian-binary ./data.tar.gz ./control.tar.gz
	{
		cat build/ctrl/control
		echo "Filename: ${out##*/}"
		echo "Size: $(wc -c <"$out")"
		echo "SHA256sum: $(sha256sum "$out" | cut -d' ' -f1)"
		echo
	} >>"$dir/Packages"
}
ipk_feed() {
	rel=$1
	dir=feed/$rel/opkg/amd64
	mkdir -p "$dir"
	for file in initial/*.ipk; do
		rm -rf build/ctrl
		mkdir build/ctrl
		tar -C build -xzf "$file"
		tar -C build/ctrl -xzf build/control.tar.gz
		sed -i "s/^Version:.*/Version: 900-r$rel/" build/ctrl/control
		pkg_name=$(awk '/^Package:/ {print $2}' build/ctrl/control)
		if [ "$rel" = 3 ] && [ "$pkg_name" = luci-app-breakfree ]; then
			rm -rf build/data
			mkdir build/data
			tar -C build/data -xzf build/data.tar.gz
			sed -i 's/action: read_action()/action: read_action(), fixture_rev: 3/' build/data/usr/share/rpcd/ucode/luci.breakfree
			pack_tar build/data.tar.gz -C build/data .
		fi
		ipk_pack "$pkg_name"
	done
	if [ "$rel" = 1 ]; then
		rm -rf build/ctrl
		mkdir build/ctrl
		pack_tar build/data.tar.gz -C build/engine .
		sz=$(($(du -sk build/engine | awk '{print $1}') * 1024))
		printf 'Package: %s\nVersion: 900-r1\nArchitecture: all\nInstalled-Size: %s\nDescription: local engine fixture\n' "$engine" "$sz" >build/ctrl/control
		ipk_pack "$engine"
	fi
	gzip -c "$dir/Packages" >"$dir/Packages.gz"
	"$bin/usign" -S -m "$dir/Packages" -s private.key -x "$dir/Packages.sig"
}
ipk_dist_feed() {
	rel=1
	dir=feed/dist/opkg/amd64
	mkdir -p "$dir"
	for item in "dnscrypt-proxy2:build/dnscrypt" "ucode-mod-socket:build/socket"; do
		nm=${item%%:*}
		stg=${item#*:}
		rm -rf build/ctrl
		mkdir build/ctrl
		pack_tar build/data.tar.gz -C "$stg" .
		sz=$(($(du -sk "$stg" | awk '{print $1}') * 1024))
		printf 'Package: %s\nVersion: 900-r1\nArchitecture: all\nInstalled-Size: %s\nDescription: local dist fixture\n' "$nm" "$sz" >build/ctrl/control
		if [ "$nm" = dnscrypt-proxy2 ] && [ -f build/dc_ctrl/conffiles ]; then
			cp build/dc_ctrl/conffiles build/ctrl/conffiles
		fi
		ipk_pack "$nm"
	done
	gzip -c "$dir/Packages" >"$dir/Packages.gz"
	"$bin/usign" -S -m "$dir/Packages" -s private.key -x "$dir/Packages.sig"
}
mkdir feed
if [ "$3" = apk ]; then
	openssl ecparam -name prime256v1 -genkey -noout -out private.pem
	openssl pkey -in private.pem -pubout -out feed/breakfree.pem
	apk_feed 1
	apk_feed 2
	apk_feed 3
	apk_dist_feed
else
	"$bin/usign" -G -s private.key -p feed/breakfree.pub -c 'breakfree test'
	ipk_feed 1
	ipk_feed 2
	ipk_feed 3
	ipk_dist_feed
fi

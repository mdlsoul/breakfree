# Third-Party Notices

breakfree itself (`breakfree` and `luci-app-breakfree`) is licensed under the **MIT License** (see [LICENSE](LICENSE)).

The signed breakfree OpenWrt package feed also redistributes unmodified upstream release binaries packaged into OpenWrt `.apk` and `.ipk` archives for convenience:

- **Xray-core** (`xray-core`) — licensed under the **Mozilla Public License 2.0 (MPL-2.0)**
  Upstream source: <https://github.com/XTLS/Xray-core>
- **sing-box** (`sing-box`) — licensed under the **GNU General Public License v3.0 or later (GPL-3.0-or-later)**
  Upstream source: <https://github.com/SagerNet/sing-box>
- **zapret2 / nfqws2** (`nfqws2`) — licensed under the **MIT License**, statically linked with GPL-2.0 (`libnetfilter_queue`, `libnfnetlink`), LGPL-2.1 (`libmnl`), MIT (`LuaJIT`, `musl`), and zlib-licensed libraries
  Upstream source: <https://github.com/bol-van/zapret2>

`breakfree-awg` is built from [awg/](awg) in this repository (MIT). It contains **amneziawg-go** (MIT, <https://github.com/amnezia-vpn/amneziawg-go>), **gVisor** (Apache-2.0, <https://github.com/google/gvisor>) and Go libraries (BSD-3-Clause). The masking packet in `awg/presets/` comes from zapret2 (MIT).

The website uses the **Onest** font, licensed under the **SIL Open Font License 1.1** (see [site/fonts/OFL.txt](site/fonts/OFL.txt)).

Each package contains its licence text, a notice with the exact source version, and `DEPENDENCIES.txt.gz` with the licences and exact sources of every linked library in `/usr/share/licenses/<package>/`. The same licence texts and the matching source archives are published next to the packages: <https://mdlsoul.github.io/breakfree/>.

The other redistributed binaries are fetched directly from their official upstream GitHub Releases and verified against upstream SHA-256 digests during feed assembly (`scripts/build-feed.sh`).

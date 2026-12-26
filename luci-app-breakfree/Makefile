include $(TOPDIR)/rules.mk

PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_PO_VERSION:=$(PKG_VERSION)-r$(PKG_RELEASE)

LUCI_TITLE:=LuCI support for breakfree
LUCI_DESCRIPTION:=Web management panel for breakfree: routing, DNS, leak protection and diagnostics.
LUCI_DEPENDS:=+luci-base +breakfree
LUCI_PKGARCH:=all
LUCI_MAINTAINER:=breakfree contributors

PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=breakfree contributors

LUCI_MINIFY_JS:=0
LUCI_MINIFY_CSS:=0

define Build/Prepare/luci-app-breakfree
	CSS_HASH=$$$$(sha256sum $(PKG_BUILD_DIR)/htdocs/luci-static/resources/breakfree/breakfree.css | cut -c1-8); \
	sed -i "s/__BF_CSS_HASH__/$$$$CSS_HASH/g" $(PKG_BUILD_DIR)/htdocs/luci-static/resources/breakfree/common.js
endef

include $(TOPDIR)/feeds/luci/luci.mk

define Package/luci-app-breakfree/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache 2>/dev/null || true
_bf_skip_rpcd=0
if [ -f /var/run/breakfree/pkg-maintenance ]; then
	_bf_mpid=$$(cat /var/run/breakfree/pkg-maintenance 2>/dev/null || true)
	case "$$_bf_mpid" in
		''|*[!0-9]*) rm -f /var/run/breakfree/pkg-maintenance ;;
		*)
			if [ -d "/proc/$$_bf_mpid" ] && kill -0 "$$_bf_mpid" 2>/dev/null; then
				_bf_skip_rpcd=1
			else
				rm -f /var/run/breakfree/pkg-maintenance
			fi
			;;
	esac
fi
[ "$$_bf_skip_rpcd" -eq 1 ] || /etc/init.d/rpcd reload 2>/dev/null || true
exit 0
endef

# call BuildPackage - OpenWrt buildroot signature

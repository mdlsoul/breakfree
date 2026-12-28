include $(TOPDIR)/rules.mk

PKG_NAME:=breakfree
PKG_VERSION:=1.1.2
PKG_RELEASE:=1

PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=breakfree contributors

include $(INCLUDE_DIR)/package.mk

define Package/breakfree
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Traffic routing, secure DNS and leak protection for OpenWrt
  DEPENDS:=+firewall4 +curl +ca-bundle +ucode +ucode-mod-fs +ucode-mod-uci +ucode-mod-ubus +kmod-nft-tproxy +kmod-nft-socket
  PKGARCH:=all
endef

define Package/breakfree/description
  Rule-based transparent proxy routing (xray-core and sing-box), DNS-backed
  kill-switch (dnscrypt-proxy2), built-in zapret2 (nfqws2), inbound
  servers, and safe diagnostics for OpenWrt 23.05 / 24.10 / 25.12+.
endef

define Package/breakfree/conffiles
/etc/config/breakfree
endef

define Build/Compile
endef

define Package/breakfree/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/breakfree $(1)/etc/config/breakfree
	chmod 600 $(1)/etc/config/breakfree
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/breakfree-guard $(1)/etc/init.d/breakfree-guard
	$(INSTALL_BIN) ./files/etc/init.d/breakfree $(1)/etc/init.d/breakfree
	$(INSTALL_BIN) ./files/etc/init.d/breakfree-zapret $(1)/etc/init.d/breakfree-zapret
	$(INSTALL_DIR) $(1)/usr/share/breakfree
	$(INSTALL_DATA) ./files/usr/share/breakfree/*.uc $(1)/usr/share/breakfree/
	$(INSTALL_BIN) ./files/usr/share/breakfree/dnscrypt.sh $(1)/usr/share/breakfree/dnscrypt.sh
	$(INSTALL_BIN) ./files/usr/share/breakfree/logwrap.sh $(1)/usr/share/breakfree/logwrap.sh
	$(INSTALL_BIN) ./files/usr/share/breakfree/zapret.sh $(1)/usr/share/breakfree/zapret.sh
	$(INSTALL_BIN) ./files/usr/share/breakfree/tproxy.sh $(1)/usr/share/breakfree/tproxy.sh
	$(INSTALL_DIR) $(1)/usr/share/nftables.d/ruleset-post
	$(INSTALL_DATA) ./files/usr/share/nftables.d/ruleset-post/10-breakfree.nft $(1)/usr/share/nftables.d/ruleset-post/10-breakfree.nft
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./files/lib/upgrade/keep.d/breakfree $(1)/lib/upgrade/keep.d/breakfree
	$(INSTALL_DIR) $(1)/etc/hotplug.d/dhcp
	$(INSTALL_BIN) ./files/etc/hotplug.d/dhcp/90-breakfree-acl $(1)/etc/hotplug.d/dhcp/90-breakfree-acl
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./files/etc/hotplug.d/iface/90-breakfree-wan $(1)/etc/hotplug.d/iface/90-breakfree-wan
endef

define Package/breakfree/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
chmod 600 /etc/config/breakfree 2>/dev/null || true
rm -f /var/run/breakfree-removing
ucode /usr/share/breakfree/migrate.uc >/dev/null 2>&1 || true
if [ "$${PKG_UPGRADE:-0}" = "1" ]; then
	_bf_skip_maint=0
	if [ -f /var/run/breakfree/pkg-maintenance ]; then
		_bf_mpid=$$(cat /var/run/breakfree/pkg-maintenance 2>/dev/null || true)
		case "$$_bf_mpid" in
			''|*[!0-9]*) rm -f /var/run/breakfree/pkg-maintenance ;;
			*)
				if [ -d "/proc/$$_bf_mpid" ] && kill -0 "$$_bf_mpid" 2>/dev/null; then
					_bf_skip_maint=1
				else
					rm -f /var/run/breakfree/pkg-maintenance
				fi
				;;
		esac
	fi
	if [ "$$_bf_skip_maint" -eq 0 ]; then
		/etc/init.d/rpcd reload 2>/dev/null || true
		if /etc/init.d/breakfree enabled 2>/dev/null; then
			/etc/init.d/breakfree reload || true
		elif /etc/init.d/breakfree-guard enabled 2>/dev/null; then
			/etc/init.d/breakfree-guard start || true
		fi
	fi
else
	if [ -f /etc/dnscrypt-proxy2/dnscrypt-proxy.toml ]; then
		/usr/share/breakfree/dnscrypt.sh attach || true
	fi
	/etc/init.d/rpcd reload 2>/dev/null || true
	/etc/init.d/breakfree-guard enable
	/etc/init.d/breakfree enable
	/etc/init.d/breakfree-guard start
	/etc/init.d/breakfree start
fi
exit 0
endef

define Package/breakfree/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
[ "$${PKG_UPGRADE:-0}" = "1" ] && exit 0
[ "$${1:-}" = "upgrade" ] && exit 0
cut -d. -f1 /proc/uptime > /var/run/breakfree-removing
/etc/init.d/breakfree stop 2>/dev/null || true
/etc/init.d/breakfree disable 2>/dev/null || true
/usr/share/breakfree/tproxy.sh uninstall || logger -t breakfree -p daemon.err "transparent proxy rules could not be removed"
/etc/init.d/breakfree-zapret stop 2>/dev/null || true
/etc/init.d/breakfree-zapret disable 2>/dev/null || true
/etc/init.d/breakfree-guard stop 2>/dev/null || true
/etc/init.d/breakfree-guard disable 2>/dev/null || true
if [ -f /etc/dnscrypt-proxy2/dnscrypt-proxy.toml ]; then
	/usr/share/breakfree/dnscrypt.sh detach || true
fi
if [ -f /etc/crontabs/root ]; then
	grep -vE '# breakfree-(ttl|geodata|subs|lists)' /etc/crontabs/root > /etc/crontabs/root.bftmp 2>/dev/null || : > /etc/crontabs/root.bftmp
	mv -f /etc/crontabs/root.bftmp /etc/crontabs/root
	/etc/init.d/cron reload >/dev/null 2>&1 || true
fi
rm -f /etc/breakfree/protected-cidrs.json /etc/breakfree/accepted-guard.json /etc/breakfree/.journal.json
rm -rf /var/run/breakfree /tmp/breakfree
exit 0
endef

$(eval $(call BuildPackage,breakfree))

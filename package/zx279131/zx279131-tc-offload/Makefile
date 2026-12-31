# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=zx279131-tc-offload
PKG_VERSION:=1.0.0
PKG_RELEASE:=2
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/zx279131-tc-offload
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=ZTE ZX279131
  TITLE:=ZX279131 TC flower hardware offload helper
  DEPENDS:=@TARGET_zx279131 +tc-full +ip-full +ethtool
  PKGARCH:=all
endef

define Package/zx279131-tc-offload/description
  Small CLI helper for the ZX279131 PP/SW TC flower hardware offload path.
  It prepares an ingress clsact qdisc and installs/removes exact IPv4 TCP or
  UDP redirect rules accepted by the zx279131-eth driver.
endef

define Build/Compile
endef

define Package/zx279131-tc-offload/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) ./files/usr/sbin/zx279131-tc-offload $(1)/usr/sbin/zx279131-tc-offload
endef

$(eval $(call BuildPackage,zx279131-tc-offload))

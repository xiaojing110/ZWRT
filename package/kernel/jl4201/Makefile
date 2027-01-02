# SPDX-License-Identifier: GPL-2.0-only
#
# JLSemi JL4201 2.5G PHY driver for G100L-17N5 lan1.
#
# C45-only device on mdio0 addr 1 behind the ZX279201 XMAC3.  The chip
# starts answering MDIO only after the zx279201 deferred probe brings up
# its XMAC3 serdes, so the driver binds late via a live match_phy_device
# (phydev->phy_id is 0 from the failed boot-time read).
#
# config_init programs the serdes option (dev 30 reg 0x697a |= 1,
# 2500BASE-X + SGMII) before the generic C45 ANEG runs; without it the
# copper link resolves at 100M with a dead RX path.

include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=jl4201
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define KernelPackage/jl4201
  SUBMENU:=Network Devices
  TITLE:=JLSemi JL4201 2.5G PHY driver (C45-only, G100L-17N5 lan1)
  DEPENDS:=@TARGET_zte_zx279133
  FILES:=$(PKG_BUILD_DIR)/jl4201.ko
  AUTOLOAD:=$(call AutoProbe,jl4201)
endef

define KernelPackage/jl4201/description
  C45-only JLSemi JL4201 (0x937c4050) 2.5G Ethernet PHY driver.
  Matches by live C45 ID read (the boot-time ID read returns 0 while
  the ZX279201 companion is still bringing up the XMAC3 serdes).
  config_init programs the serdes option register (dev 30 reg 0x697a,
  option 1 = 2500BASE-X + SGMII) before running the generic C45 ANEG.
endef

include $(INCLUDE_DIR)/kernel-defaults.mk

PKG_FILE_DEPENDS:=$(CURDIR)/src

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(MAKE) -C "$(LINUX_DIR)" \
		CROSS_COMPILE="$(TARGET_CROSS)" \
		ARCH="$(LINUX_KARCH)" \
		M="$(PKG_BUILD_DIR)" \
		modules
endef

$(eval $(call KernelPackage,jl4201))

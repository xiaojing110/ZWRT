# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI 25.12 Support for ZTE ZX279132 FPGA / ZX279201 FTTR Downlink & Optical Topology
LUCI_DEPENDS:=@TARGET_zte +luci-base +zte-fttrd
LUCI_PKGARCH:=all

PKG_NAME:=luci-app-zte-fttr
PKG_VERSION:=1.0.0
PKG_RELEASE:=18
PKG_LICENSE:=GPL-2.0-only

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature

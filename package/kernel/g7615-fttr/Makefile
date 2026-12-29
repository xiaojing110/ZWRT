# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=g7615-fttr
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define KernelPackage/g7615-fttr
  SUBMENU:=Other modules
  TITLE:=Experimental G7615 V1 CT VID 105 downstream FPGA diagnostics
  DEPENDS:=@TARGET_zte_zx279133
  KCONFIG:=CONFIG_SPI_ZX279133_SSP=y
  FILES:=$(PKG_BUILD_DIR)/g7615-fpga.ko \
         $(PKG_BUILD_DIR)/g7615-ux3326.ko
endef

define KernelPackage/g7615-fttr/description
  Opt-in Pango FPGA configuration and read-only UX3326 diagnostics.
  Requires a dedicated board DT. No bitstream or ONU service is included.
endef

define Build/Compile
	$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)" modules
endef

$(eval $(call KernelPackage,g7615-fttr))

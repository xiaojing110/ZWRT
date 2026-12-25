# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=zte-fttr-g7615
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_FILE_DEPENDS:=$(CURDIR)/src $(CURDIR)/files
PKG_LICENSE:=GPL-2.0-only

PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

define Package/zte-fttr-g7615
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=PON & Optical
  TITLE:=ZTE G7615 V1 (ZX279132) FTTR downlink FPGA loader + UX3326 BOSA init
  DEPENDS:=@TARGET_zte_zx279133
endef

define Package/zte-fttr-g7615/description
  Loads the downlink config FPGA bitstream (fpga_firmware_zg_5.bin) through
  SSP1 (spi1.0) and initialises the UX3326 BOSA on i2c1 (0x60) for the
  G7615 V1 (ZX279132) FTTR master gateway.
endef

TARGET_CFLAGS += -std=gnu11 -Wall -Wextra -Os -ffunction-sections -fdata-sections
TARGET_LDFLAGS += -Wl,--gc-sections

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) \
		$(PKG_BUILD_DIR)/g7615-fttr-load.c \
		$(TARGET_LDFLAGS) -o $(PKG_BUILD_DIR)/g7615-fttr-load
endef

define Package/zte-fttr-g7615/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/lib/firmware $(1)/etc/zte-fttr-g7615 \
		$(1)/etc/init.d $(1)/etc/config
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/g7615-fttr-load $(1)/usr/sbin/g7615-fttr-load
	$(INSTALL_DATA) ./files/fpga_firmware_zg_5.bin $(1)/usr/lib/firmware/fpga_firmware_zg_5.bin
	$(INSTALL_DATA) ./files/bob_ux3326.bin $(1)/etc/zte-fttr-g7615/bob_ux3326.bin
	$(INSTALL_BIN) ./files/g7615-fttr-load.init $(1)/etc/init.d/g7615-fttr-load
	$(INSTALL_CONF) ./files/g7615-fttr.config $(1)/etc/config/zte_fttr_g7615
endef

$(eval $(call BuildPackage,zte-fttr-g7615))

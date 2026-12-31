# SPDX-License-Identifier: GPL-2.0-only
#
# ZTE ZXHN G7615TV2 (China Telecom FTTR Wi-Fi 6 master gateway, HW V2.0,
# vid=162 / 0xA2; marketed as ZXHN G7615TV2-XE):
#  - ZX279133 (dual Cortex-A53), 512 MiB DDR (dedicated 32 MiB Wi-Fi WOE
#    offload @ 0x93000000), 256 MiB SPI-NAND (16 MiB bare-FIT kernel @
#    0x01700000 + 216 MiB shared dynamic UBI @ 0x02700000, preserving
#    u-boot/others/parameter tags/wlan/usercfg/dbus and the top 1 MiB
#    SPI-NAND BBT region read-only).
#  - 1x 2.5G RTL8226B/RTL8221B (C45 @ MDIO0 PHY1, reset gpio1.0) attached via
#    ZX279201 companion switch (SSP0 spi-cpha + 10GBASE-R UNI57) + 3x 1G +
#    single USB (&usb2 only; &usb3 disabled).
#  - Upstream adaptive XG-PON/GPON/XGS-PON/1G-EPON/10G-EPON interface on SoC
#    I2C0 pads (gpio0.7/0.8), with Semtech GN28L96 BOSA calibration loaded
#    automatically from "parameter tags" / "wlan" / "usercfg" by
#    zte-pon-calibrate.
#  - MediaTek MT7916 DBDC Wi-Fi 6 (dual PCIe HIF 0x7906 + 0x790a, 4 KiB JFFS2
#    0x7916 caldata in "wlan") via OpenWrt native mac80211/mt76 (kmod-mt7915e)
#    and kmod-zte-nnp-wed hardware offload.

define Device/zte_g7615tv2
  $(Device/zte-xgpon-onu-nand-ubi)
  DEVICE_VENDOR := ZTE
  DEVICE_MODEL := ZXHN G7615TV2
  DEVICE_DTS := zx279133-zte-g7615tv2
  KERNEL_SIZE := 16384k
  DEVICE_PACKAGES += \
	kmod-leds-pwm \
	kmod-zte-zx279201 \
	kmod-mt7915e \
	kmod-mt7916-firmware \
	kmod-zte-nnp-wed \
	zte-nnp-wed-diag \
	wpad-openssl \
	zte-wlan-caldata \
	zte-fttrd \
	luci-app-zte-fttr \
	$(ZTE_WIFI_MESH_PACKAGES)
  SUPPORTED_DEVICES := zte,g7615tv2 zte,zxhn-g7615tv2
endef
TARGET_DEVICES += zte_g7615tv2

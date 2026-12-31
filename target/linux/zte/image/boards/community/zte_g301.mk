# SPDX-License-Identifier: GPL-2.0-only
#
# ZTE ZXHN G301 (ZX279132 quad-core, vid=163, 1 GiB DDR patch=bef80000,
# 256 MiB SPI-NAND W25N02KVZEIR 2K page / 128K erase).
# Sysupgrade-capable profile: ZWRT partition layout (first 23 MiB bootloader/cal
# region read-only), squashfs-sysupgrade.bin enabled. Persistence verified on live
# hardware (2026-12-28): /overlay writable, power-cycle, repeated sysupgrade.

define Device/zte_g301
  $(Device/zte-zx279132-onu-syzygy)
  BOARD_NAME := zte_g301
  DEVICE_VENDOR := ZTE
  DEVICE_MODEL := ZXHN G301
  DEVICE_DTS := zx279132-zte-g301
  DEVICE_PACKAGES += \
	kmod-mt7915e \
	kmod-mt7916-firmware \
	kmod-zte-nnp-wed \
	zte-nnp-wed-diag \
	wpad-openssl \
	zte-wlan-caldata \
	$(ZTE_WIFI_MESH_PACKAGES) \
	kmod-zte-zx279132-fpga \
	zte-fttrd \
	luci-app-zte-fttr
  IMAGES := sysupgrade.bin
  SUPPORTED_DEVICES := zte,g301 zte,zxhn-g301
endef
TARGET_DEVICES += zte_g301

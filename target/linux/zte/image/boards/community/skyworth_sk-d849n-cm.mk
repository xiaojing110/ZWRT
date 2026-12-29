# SPDX-License-Identifier: GPL-2.0-only
#
# Skyworth SK-D849N CM (China Mobile GPON/XG-PON ONU + MT7916AN Wi-Fi 6,
# vid=2): ZX279133, 512 MiB DDR, 256 MiB SPI-NAND with the zxboot-ubi
# concat layout of the sibling Skyworth SK-D847N / SK-D840N -- one 196 MiB
# UBI (ubiconcat0 32M @ 0x200000 reclaimed kernel0 + ubiconcat1 164M @
# 0x5c00000 merged phoneapp/osgi/plugin_data/awifi); ZWRT raw FIT kernel
# stays in the stock kernel1 slot (32 MiB @ 0x2200000); u-boot, others,
# parameter tags, usercfg, middleware and wlan (RF caldata) stay read-only.
# NOTE: kernel0 is reclaimed, so the stock system is no longer bootable
# from U-Boot -- back up the full flash before first flashing if a rollback
# to stock is wanted.
#  - 1x 2.5GbE RTL8226/RTL8221B (C45 @ MDIO1 PHY 5) + 3x 1GbE (internal GE
#    PHY 0xb..0xd @ MDIO0 -> SMAC1..3) + dual USB.
#  - GN28L97 BOSA on &pon_i2c (gpio0.7/0.8), txp=gpio2.2 (active low),
#    opsd=gpio2.1 (active high).
#  - Dual-band MT7916AN Wi-Fi 6 over pcie0 + pcie1 using the native ZWRT
#    wireless stack (mt76 + kmod-mt7916-firmware + zte-wlan-caldata factory
#    calibration extraction from the read-only "wlan" partition) with WOE
#    (zfp-woe-mtk) 0-CPU NPU offload.
#  - Front panel (stock DTB leds_2 vid=2): 13 GPIO LEDs and 3 keys
#    (reset gpio0.0, wps gpio1.7, wlan gpio1.6, all active low).
# Board parameters from the real-device community port
# nianqing126/sk-d849n-cm-zwrt (hardware), adapted to the native ZWRT
# wireless packaging; LEDs, keys and optical polarity re-checked against
# this unit's stock DTB (vid=2).

define Device/skyworth_sk-d849n-cm
  $(Device/zte-xgpon-onu-nand-ubi)
  DEVICE_VENDOR := Skyworth
  DEVICE_MODEL := SK-D849N CM
  DEVICE_DTS := zx279133-skyworth-d849n-cm
  KERNEL_SIZE := 32768k
  DEVICE_PACKAGES += \
	wpad-openssl \
	iw \
	wifi-scripts \
	wireless-regdb \
	kmod-mt7915e \
	kmod-mt7916-firmware \
	zte-wlan-caldata \
	kmod-nft-tproxy \
	kmod-nft-socket \
	kmod-nf-conntrack-netlink \
	kmod-fs-ext4 \
	kmod-fs-vfat \
	kmod-fs-exfat \
	kmod-fs-ntfs3 \
	kmod-nls-utf8 \
	kmod-nls-cp437 \
	kmod-nls-iso8859-1 \
	kmod-usb-net-rndis \
	kmod-usb-net-cdc-ncm \
	kmod-usb-net-cdc-ether
  SUPPORTED_DEVICES := skyworth,sk-d849n-cm
endef
TARGET_DEVICES += skyworth_sk-d849n-cm

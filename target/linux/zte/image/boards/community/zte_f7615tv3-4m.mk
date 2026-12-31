# SPDX-License-Identifier: GPL-2.0-only
#
# ZTE ZXHN F7615TV3 (China Telecom Wi-Fi 6 PON gateway, HW V3.0, vid=142)
# with the 4 MiB calibration flash layout.
#
# Same board and hardware as the sibling zte_f7615tv3 (2 MiB layout) target;
# only the read-only factory partition map in 0x00000000..0x01700000 differs:
#   partition       this 4 MiB layout       2 MiB layout (zte_f7615tv3)
#   parameter tags  4 MiB @ 0x500000        2 MiB @ 0x500000
#   wlan            4 MiB @ 0x900000        2 MiB @ 0x700000
#   usercfg         8 MiB @ 0xd00000        8 MiB @ 0x900000
#   dbus/middle     2 MiB @ 0x1500000       middle 6 MiB @ 0x1100000
# From 0x01700000 upward both layouts are identical: 16 MiB raw FIT kernel
# @ 0x1700000 + 216 MiB shared dynamic UBI @ 0x2700000 + the trailing 1 MiB
# bbt_reserved region.
#
# Identify the layout before flashing: `cat /proc/mtd` (or bootloader
# `mtdparts`) shows "parameter tags" as 4 MiB (0x400000) on this layout and
# 2 MiB (0x200000) on the zte_f7615tv3 layout. The two images are NOT
# interchangeable.
#
# 2.5G/1G ports, MT7916 Wi-Fi 6, PON, USB, front-panel LEDs and RESET key
# are identical to the zte_f7615tv3 target; see its board file for details.

define Device/zte_f7615tv3-4m
  $(Device/zte-xgpon-onu-nand-ubi)
  DEVICE_VENDOR := ZTE
  DEVICE_MODEL := ZXHN F7615TV3
  DEVICE_VARIANT := 4M layout
  DEVICE_DTS := zx279133-zte-f7615tv3-4m
  DEVICE_COMPAT_VERSION := 1.0
  DEVICE_COMPAT_MESSAGE := 4 MiB calibration layout (parameter tags 4 MiB @0x500000, wlan 4 MiB @0x900000); not interchangeable with the zte_f7615tv3 2 MiB layout image
  KERNEL_SIZE := 16384k
  DEVICE_PACKAGES += \
	kmod-mt7915e \
	kmod-mt7916-firmware \
	kmod-zte-nnp-wed \
	zte-nnp-wed-diag \
	wpad-openssl \
	zte-wlan-caldata \
	$(ZTE_WIFI_MESH_PACKAGES)
  SUPPORTED_DEVICES := zte,f7615tv3-4m
endef
TARGET_DEVICES += zte_f7615tv3-4m

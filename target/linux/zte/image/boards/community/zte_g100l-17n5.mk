# SPDX-License-Identifier: GPL-2.0-only
#
# ZTE ZXEN G100L-17N5 (ZX279133 + ZX279201 companion, 1 GiB DDR, 256 MiB
# SPI-NAND, MT7993 Wi-Fi 7, GN28L95 XG-PON + UX3326S FTTR mini-OLT).
#
# Live stock facts (192.168.1.1, vid=3):
#  - cmdline: console=ttyAMA0,115200n8 patch=bff70000 vid=3 mem=1024M
#  - /proc/mtd: u-boot 3M, others 2M, parameter tags 2M, wlan 2M,
#    usercfg 8M, middle 6M, kernel1/rootfs1 48M @0x1700000,
#    kernel2 48M @0x4700000, rootfs2 42.625M @0x4c60000, osgi1 44M,
#    osgi2 44M, plugin_data 49M.
#  - U-Boot V2.0.6P1N4 boots slot B: kernel @0x4700000 (0x560000 window),
#    rootfs2 @0x4c60000.
#  - 5 LAN: companion UNI57 2.5G (JL4201 @ MDIO0 PHY1) + 3x 1G internal
#    (SMAC0..2, PHY 0xa..0xc) + 1x 2.5G SMAC3/hw port 4 (RTL8226B, Candidate).
#
# Produces both initramfs.itb (U-Boot TFTP RAM boot) and
# squashfs-sysupgrade.bin (persistent write: kernel 16 MiB @0x4700000 +
# ubi 169 MiB @0x5700000). U-Boot needs the one-time bootcmd change:
#   setenv bootcmd 'mtd read kernel2 0x88000000 0 0x1000000; bootm 0x88000000#config-1'
#   saveenv
# KERNEL_SIZE 16384k = 0x1000000 (kernel FIT is ~7.2 MiB).

define Device/zte_g100l-17n5
  $(Device/zte-xgpon-onu-nand-ubi)
  DEVICE_VENDOR := ZTE
  DEVICE_MODEL := ZXEN G100L-17N5
  DEVICE_DTS := zx279133-zte-g100l-17n5
  KERNEL_SIZE := 16384k
  DEVICE_PACKAGES += \
	kmod-zte-zx279201 \
	kmod-jl4201 \
	kmod-mt7996e \
	kmod-mt7990-firmware \
	kmod-zte-nnp-wed \
	zte-nnp-wed-diag \
	zte-wlan-caldata \
	wpad-openssl \
	iw \
	iwinfo \
	zte-fttrd \
	luci-app-zte-fttr \
	$(ZTE_WIFI_MESH_PACKAGES)
  SUPPORTED_DEVICES := zte,g100l-17n5 zte,zxen-g100l-17n5
endef
TARGET_DEVICES += zte_g100l-17n5

# SPDX-License-Identifier: GPL-2.0-only
#
# Shared ZX279131 GPON / XG-PON ONU Device Templates
#
# "Add 2 Files & Run" workflow for new ZX279131 boards:
#   1. Add files/arch/arm64/boot/dts/zte/zx279131-<vendor>-<model>.dts
#      (#include "zx279131.dtsi") describing only board-specific memory,
#      flash partitions, Ethernet port/PHY map, optical BOSA GPIO/I2C, LEDs,
#      and keys.
#   2. Add image/boards/<vendor>_<model>.mk inheriting $(Device/zx279131-onu)
#      and add a matching board_name case in base-files/etc/board.d/02_network.

ZX279131_ONU_COMMON_PACKAGES := \
	kmod-zx279131-pon \
	zx279131-pon-tools \
	zx279131-tc-offload \
	tc-full \
	luci-app-zx279131-pon \
	luci-i18n-zx279131-pon-zh-cn \
	kmod-gpio-button-hotplug \
	dnsmasq-full \
	firewall4 \
	nftables-json \
	luci-base \
	luci-mod-admin-full \
	luci-app-firewall \
	luci-i18n-base-zh-cn \
	luci-i18n-firewall-zh-cn \
	luci-app-package-manager \
	luci-i18n-package-manager-zh-cn \
	luci-theme-bootstrap \
	luci-theme-design \
	luci-proto-ipv6 \
	luci-proto-ppp \
	ppp \
	ppp-mod-pppoe \
	odhcp6c \
	odhcpd-ipv6only \
	dropbear \
	uhttpd \
	uhttpd-mod-ubus \
	uhttpd-mod-ucode \
	rpcd \
	rpcd-mod-luci \
	rpcd-mod-ucode \
	rpcd-mod-file

define Device/zx279131-onu
  DEVICE_VENDOR := ZTE
  DEVICE_PACKAGES := $(ZX279131_ONU_COMMON_PACKAGES)
endef

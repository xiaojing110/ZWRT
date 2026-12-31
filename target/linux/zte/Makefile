# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

BOARD:=zte
BOARDNAME:=ZTE SoCs
SUBTARGETS:=zx279133 zx279132
FEATURES:=dt gpio ramdisk cpiogz squashfs usb nand pci pcie
KERNEL_PATCHVER:=7.3

DEVICE_TYPE:=basic

# Board recipes live in image/boards/; include/scan.mk only watches
# image/*.mk, so list them here or a new board is missed by a cached scan.
SCAN_DEPS = image/boards/*.mk image/boards/community/*.mk

define Target/Description
	Build images for the ZTE ZX279133 / ZX279132 SoC family (routers and XGPON/10G-EPON ONUs).
endef

include $(INCLUDE_DIR)/target.mk
include $(TOPDIR)/target/linux/zte/sr1010.mk

# Shared ZX279133 / ZX279132 SoC default hardware acceleration & diagnostics:
# 1. NPPT NPU L2/L3/VLAN/PPPoE/NAT44/NAT66/4in6 pure-nftables flowtable offload
# 2. Cross-family tunnel fastpath (DS-Lite/IPIP6, 6in4/6rd, IPIP, GRE, VXLAN)
# 3. BTTL SEC + TRNG hardware crypto & XFRM/IPsec ESP GRO offload
# 4. Userspace OpenSSL /dev/crypto + kTLS engine & benchmark utilities
# 5. Cortex-A53 multicore RPS/XPS steering & CPUFreq scaling
# 6. INET/INET6 sock_diag (inet/tcp/udp/raw_diag) for ss/proxy lookups
DEFAULT_PACKAGES += \
	kmod-nnp \
	kmod-tun \
	zte-core \
	zte-client-limits \
	zte-wan-ports \
	kmod-nf-flow \
	kmod-nft-offload \
	kmod-nf-nat6 \
	kmod-ipip \
	kmod-vxlan \
	ds-lite \
	6in4 \
	6rd \
	luci-proto-gre \
	ethtool \
	kmod-inet-diag \
	kmod-tcp-bbr \
	kmod-ipsec4 \
	kmod-ipsec6 \
	kmod-nft-xfrm \
	luci-proto-xfrm \
	kmod-tls \
	kmod-crypto-aead \
	kmod-crypto-authenc \
	kmod-crypto-cbc \
	kmod-crypto-ccm \
	kmod-crypto-cmac \
	kmod-crypto-ctr \
	kmod-crypto-des \
	kmod-crypto-ecb \
	kmod-crypto-echainiv \
	kmod-crypto-gcm \
	kmod-crypto-hmac \
	kmod-crypto-md5 \
	kmod-crypto-seqiv \
	kmod-crypto-sha1 \
	kmod-crypto-sha256 \
	kmod-crypto-sha512 \
	kmod-crypto-user \
	zx-sec-ctl \
	libopenssl-devcrypto \
	openssl-util \
	autocore \
	luci-app-cpufreq \
	luci-i18n-cpufreq-zh-cn

ifneq ($(DUMP),1)
  ifneq ($(call qstrip,$(CONFIG_EXTERNAL_KERNEL_TREE))$(call qstrip,$(CONFIG_KERNEL_GIT_CLONE_URI)),)
    $(error The ZTE target uses its Linux 7.3 patch series. Clear CONFIG_EXTERNAL_KERNEL_TREE and CONFIG_KERNEL_GIT_CLONE_URI)
  endif
endif

$(eval $(call BuildTarget))

# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=zmesh-agent
PKG_VERSION:=2.0.0
PKG_RELEASE:=6
PKG_LICENSE:=GPL-2.0-only
PKG_FILE_DEPENDS:=$(CURDIR)/include $(CURDIR)/src $(CURDIR)/files
PKG_CONFIG_DEPENDS:= \
	CONFIG_ZMESH_AGENT_NO_WSC \
	CONFIG_ZMESH_AGENT_MOD_ZWRT \
	CONFIG_ZMESH_AGENT_MOD_QWRT \
	CONFIG_ZMESH_AGENT_MOD_QWRT_QCOM \
	CONFIG_ZMESH_AGENT_MOD_MIWIFI

include $(INCLUDE_DIR)/package.mk

define Package/zmesh-agent
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Wireless
  TITLE:=ZMesh Controlled Router Micro-Agent (zmesh-agent)
  URL:=https://github.com/fxfall/zmesh-agent
endef

define Package/zmesh-agent/description
  Zero-dependency POSIX C11 controlled-node micro-agent with IEEE 1905.1a +
  EasyMesh R2 + WSC M1-M2 (optional pruning via -DZMESH_NO_WSC) + ZMesh-Ext v1
  (OUI 02:5A:4D), 5-state anti-force-takeover onboarding FSM, unified QWRT
  hardware compatibility layer, and optional Xiaomi MiWiFi dual-stack backend.
endef

define Package/zmesh-agent/config
	if PACKAGE_zmesh-agent
	config ZMESH_AGENT_MOD_ZWRT
		bool "Include native ZWRT OpenWrt 25.12 (mac80211/mt76) backend & FTTR adopt"
		default y
		help
		  Enables the native ZWRT OpenWrt 25.12 backend (mac80211/mt76/UCI/ubus)
		  and FTTR Sub-ONT 3-layer zero-false-positive auto-adoption (Scheme A).

	config ZMESH_AGENT_MOD_QWRT
		bool "Include unified qwrt compatibility backend (QWRT QCOM + MTK + AN7581)"
		default n
		help
		  Enables the unified qwrt hardware compatibility layer (with seamless
		  qwrt-qcom and qwrt-mtk aliases) covering QWRT Qualcomm QSDK 12.x
		  (qcawificfg80211 / NSS-ECM), QWRT MediaTek (mtwifi / mt_dbdc /
		  l1profile.dat / PPE-HNAT), and Airoha AN7581 routers.

	config ZMESH_AGENT_MOD_MIWIFI
		bool "Include Xiaomi MiWiFi / XiaoQiang OS (QCA + MTK) takeover backend"
		default n
		help
		  Enables the controlled-node takeover backend for stock Xiaomi MiWiFi
		  routers (Qualcomm QCA hostapd-wifiX + MediaTek mt_wifi iwpriv/apcli).

	config ZMESH_AGENT_NO_WSC
		bool "Strip WSC M1-M2 (DH-1536/AES-CBC) for ultra-small flash targets"
		default n
		help
		  Default retains standard WSC M1-M2 so any commercial EasyMesh
		  Controller can discover and onboard this agent out of the box.
		  Enable this option only on ultra-constrained flash targets that
		  exclusively pair with zmeshd via ZMesh-Ext v1 HMAC.
	endif
endef

TARGET_CPPFLAGS += -I$(PKG_BUILD_DIR)/include
TARGET_CFLAGS += -std=gnu11 -Wall -Wextra -Werror -Os -DZMESH_STATIC_ONLY \
	-Wframe-larger-than=1408 -ffunction-sections -fdata-sections
ifeq ($(CONFIG_ZMESH_AGENT_NO_WSC),y)
  TARGET_CFLAGS += -DZMESH_NO_WSC
endif
ifneq ($(or $(CONFIG_ZMESH_AGENT_MOD_QWRT),$(CONFIG_ZMESH_AGENT_MOD_QWRT_QCOM)),)
  TARGET_CFLAGS += -DZMESH_AGENT_MOD_QWRT
endif
ifneq ($(CONFIG_ZMESH_AGENT_MOD_ZWRT),)
  TARGET_CFLAGS += -DZMESH_AGENT_MOD_ZWRT
endif
ifneq ($(CONFIG_ZMESH_AGENT_MOD_MIWIFI),)
  TARGET_CFLAGS += -DZMESH_AGENT_MOD_MIWIFI
endif
TARGET_LDFLAGS += -Wl,--gc-sections

COMMON_SRCS := \
	$(PKG_BUILD_DIR)/src/common/zmesh_common.c \
	$(PKG_BUILD_DIR)/src/common/zmesh_crypto.c \
	$(PKG_BUILD_DIR)/src/common/zmesh_1905.c

AGENT_SRCS := \
	$(PKG_BUILD_DIR)/src/agent/zmesh_agent_core.c \
	$(PKG_BUILD_DIR)/src/agent/zmesh_agent_modules.c \
	$(PKG_BUILD_DIR)/src/agent/zmesh_agent_net.c \
	$(PKG_BUILD_DIR)/src/agent/zmesh_fttr_adopt.c \
	$(PKG_BUILD_DIR)/src/agent/zmesh_onboard_fsm.c \
	$(PKG_BUILD_DIR)/src/agent/zmesh_agent_main.c

ifneq ($(or $(CONFIG_ZMESH_AGENT_MOD_QWRT),$(CONFIG_ZMESH_AGENT_MOD_QWRT_QCOM)),)
  AGENT_SRCS += $(PKG_BUILD_DIR)/src/backends/backend_qwrt.c
endif
ifneq ($(CONFIG_ZMESH_AGENT_MOD_ZWRT),)
  AGENT_SRCS += $(PKG_BUILD_DIR)/src/backends/backend_zwrt.c \
	$(PKG_BUILD_DIR)/src/agent/zmesh_backhaul.c \
	$(PKG_BUILD_DIR)/src/agent/zmesh_backhaul_sys.c
endif
ifneq ($(CONFIG_ZMESH_AGENT_MOD_MIWIFI),)
  AGENT_SRCS += $(PKG_BUILD_DIR)/src/backends/backend_miwifi.c
endif

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./include ./src $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) \
		$(COMMON_SRCS) $(AGENT_SRCS) \
		$(TARGET_LDFLAGS) \
		-o $(PKG_BUILD_DIR)/zmesh-agent
endef

define Package/zmesh-agent/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/hotplug.d/button \
		$(1)/usr/share/zmesh-agent $(1)/lib/upgrade/keep.d
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/zmesh-agent $(1)/usr/sbin/zmesh-agent
	$(INSTALL_BIN) ./files/zmesh-agent.init $(1)/etc/init.d/zmesh-agent
	$(INSTALL_BIN) ./files/55-zmesh-agent-wps $(1)/etc/hotplug.d/button/55-zmesh-agent-wps
	$(INSTALL_BIN) ./files/miwifi-install.sh $(1)/usr/share/zmesh-agent/miwifi-install.sh
	echo /etc/zmesh/backhaul > $(1)/lib/upgrade/keep.d/zmesh-agent
endef

$(eval $(call BuildPackage,zmesh-agent))

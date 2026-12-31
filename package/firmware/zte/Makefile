# SPDX-License-Identifier: GPL-2.0-only
#
# OpenWrt packaging recipe for ZWRT NNP Precompiled Runtime Firmware (NNP v3.4.0).
# Note: This Makefile is licensed under GPL-2.0-only; the packaged binary
# firmware files under files/nnp/ are licensed separately under
# LicenseRef-ZWRT-NNP-Firmware (see LICENSE.nnp-firmware).
# Ships the unified dual-chip (`zx279133` & `zx279132`) NNP runtime tree:
#   `/lib/firmware/nnp/{LICENSE.nnp-firmware,SHA256SUMS}`
#   `/lib/firmware/nnp/<chip>/{nnp.bin,nnp-eth.bin,SHA256SUMS}`

include $(TOPDIR)/rules.mk

PKG_NAME:=nnp-firmware
PKG_VERSION:=3.4.0
PKG_RELEASE:=5
PKG_LICENSE:=LicenseRef-ZWRT-NNP-Firmware
PKG_LICENSE_FILES:=LICENSE.nnp-firmware

include $(INCLUDE_DIR)/package.mk

define Package/nnp-firmware
  SECTION:=firmware
  CATEGORY:=Firmware
  DEPENDS:=@TARGET_zte
  TITLE:=ZTE ZX279133/132 NNP Precompiled Runtime Firmware
endef

define Package/nnp-firmware/description
  Independently developed precompiled NNP runtime microcode binaries for
  kmod-nnp across ZX279133 and ZX279132
  (/lib/firmware/nnp/{LICENSE.nnp-firmware,SHA256SUMS} and
  /lib/firmware/nnp/<chip>/{nnp.bin,nnp-eth.bin,SHA256SUMS}),
  loaded by the GPL-2.0-only kernel driver via request_firmware().
  Redistributed in binary form under LicenseRef-ZWRT-NNP-Firmware
  (see LICENSE.nnp-firmware).
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./LICENSE.nnp-firmware $(PKG_BUILD_DIR)/LICENSE.nnp-firmware
endef

define Build/Compile
endef

NNP_DIST_DIR:=$(CURDIR)/files/nnp
PKG_FILE_DEPENDS:=$(NNP_DIST_DIR) $(CURDIR)/LICENSE.nnp-firmware

# The source lists can include probes that are not distributed. Generate
# chip-local lists from the installed runtime pair and check the release
# manifest before packaging. Leave the source distribution untouched.
define InstallNNPChip
	$(INSTALL_DIR) $(1)/lib/firmware/nnp/$(2)
	$(INSTALL_DATA) $(NNP_DIST_DIR)/$(2)/nnp.bin $(NNP_DIST_DIR)/$(2)/nnp-eth.bin $(1)/lib/firmware/nnp/$(2)/
	( cd $(1)/lib/firmware/nnp/$(2) && \
		$(MKHASH) -n sha256 nnp.bin nnp-eth.bin | sed 's/ /  /' | LC_ALL=C sort > SHA256SUMS && \
		sed -n 's!  $(2)/!  !p' ../SHA256SUMS | LC_ALL=C sort | cmp - SHA256SUMS )
endef

define Package/nnp-firmware/install
	$(INSTALL_DIR) $(1)/lib/firmware/nnp
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/LICENSE.nnp-firmware $(1)/lib/firmware/nnp/
	$(INSTALL_DATA) $(NNP_DIST_DIR)/SHA256SUMS $(1)/lib/firmware/nnp/
	$(call InstallNNPChip,$(1),zx279133)
	$(call InstallNNPChip,$(1),zx279132)
endef

$(eval $(call BuildPackage,nnp-firmware))

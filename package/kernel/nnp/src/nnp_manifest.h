/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * nnp_manifest.h — NNP Minimal 4-Interface Contract:
 *   - Interface 1: `"NNV2"` `128B` PipelineManifest + Full Firmware (Part A/B/C) Validator
 *   - Interface 2: `SDT0` 64-Port 128-bit Shadow & Transactional `word0`-Only RMW Hot-Switch
 *   - Interface 3: Zero-Drift `c11_abi_hash64` & `NNP_C11_ABI_HEADER_SHA256` Verifier
 *
 * Self-contained C11 / Linux Kernel C (`< 512B` stack frame per function,
 * zero V1 dynamic relocation / anchor / drain dependencies).
 */
#ifndef NNP_MANIFEST_H
#define NNP_MANIFEST_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#endif

#include "nnp_gen_hw_abi.h"
#include "nnp_base_hw_abi.h"
#include "nnp_xlate_hw_abi.h"

#define NNP_MANIFEST_MAGIC_LE       0x32564e4eU /* "NNV2" Little-Endian */
#define NNP_ABI_MAJOR               2U
#define NNP_ABI_MINOR               1U
#define NNP_ABI_MINOR_NNP         2U
#define NNP_ABI_MINOR_XLATE         4U

#define NNP_TLV_FLAG_CRITICAL       (1U << 0)
#define NNP_TLV_LOGICAL_TABLES      0x0301U
#define NNP_TLV_FEATURE_DEPS        0x0302U
#define NNP_TLV_PROBE_EXPECT        0x0303U
#define NNP_TLV_BUILD_PROVENANCE    0x0304U
#define NNP_TLV_FEATURE_GATE_PCS    0x0305U
#define NNP_TLV_EXT_HOOKS           0x0306U

#define NNP_EXT_HOOK_INGRESS_RAW    0U
#define NNP_EXT_HOOK_POST_L3        1U
#define NNP_EXT_HOOK_PRE_EGRESS     2U
#define NNP_EXT_HOOK_COUNT          3U
#define NNP_EXT_POOL_START_PC       4096U
#define NNP_EXT_POOL_END_PC         8176U
#define NNP_EXT_HOOK_FLAG_JMP       (1U << 0)

#define NNP_MF_FLAG_HAS_PON         (1U << 0)
#define NNP_MF_FLAG_IS_PROBE_FW     (1U << 1)
#define NNP_MF_FLAG_NO_SPA15_CSUM   (1U << 2) /* FG-139 mandatory on cleanroom nnp.bin */
#define NNP_MF_FLAG_Z3_PROVEN       (1U << 3)
#define NNP_MF_FLAG_TRIPLE_SIM_CERT (1U << 4)
#define NNP_MF_FLAGS_KNOWN_MASK     0x001fU

#ifndef NNP_TAIL80_EXPECTED_CRC32
#define NNP_TAIL80_EXPECTED_CRC32   0xd93c938fU /* FG-017 BE59 Tail-80 invariant */
#endif

#define NNP_SPA_TAG_DUP             0xccccccccU
#define NNP_SPA_TAG_PORT_FLOW       0xbbbbbbbbU
#define NNP_SPA_TAG_PKT_TYPE        0xbdbdbdbdU
#define NNP_SPA_TAG_SKIP            0xddddddddU
#define NNP_SPA_TAG_VERSION         0xaaaaaaaaU

#define NNP_MAX_LOGICAL_TABLES      32U
#define NNP_MAX_TLVS                32U
#define NNP_MAX_FEATURE_DEPS        16U
#define NNP_MAX_FEATURE_GATES       16U
#define NNP_MAX_PROBES              64U
#define NNP_SDT0_MAX_PORTS          64U

struct nnp_manifest_hdr {
	uint32_t abi_magic;                    /* +0x00: 0x32564e4e ("NNV2") */
	uint16_t abi_major;                    /* +0x04: 2 */
	uint16_t abi_minor;                    /* +0x06: >= 0 */
	uint16_t chip_id;                      /* +0x08: 0x9133 or 0x9132 */
	uint16_t max_pc;                       /* +0x0a: 12288 (133) or 16384 (132) */
	uint16_t pipeline_end_pc;              /* +0x0c: >0, %4==0, <= 8192 */
	uint16_t adapter_start_pc;             /* +0x0e: max_pc - 160 */
	uint16_t tail80_start_pc;              /* +0x10: max_pc - 80 */
	uint16_t pon_top_reserved_slots;       /* +0x12: 20 (HAS_PON=1) or 0 (HAS_PON=0) */
	uint8_t  sdt0_hw_no;                   /* +0x14: 0 */
	uint8_t  sdt0_feature_word_idx;        /* +0x15: 0 */
	uint8_t  max_fastpath_eram_lookups;    /* +0x16: <= 1 */
	uint8_t  max_fastpath_zcam_lookups;    /* +0x17: <= 2 */
	uint32_t sdt0_eram_base_blk;           /* +0x18: SMMU0 16B block base (20480) */
	uint32_t sdt0_eram_depth;              /* +0x1c: 8..64 (recommended 64) */
	uint32_t supported_feature_mask;       /* +0x20: compiled-in NNP_FEAT_* */
	uint32_t default_enabled_feature_mask; /* +0x24: subset of supported_feature_mask */
	uint16_t logical_table_count;          /* +0x28: 1..32 */
	uint16_t tlv_count;                    /* +0x2a: 1..32 */
	uint32_t pipeline_wcet_cycles;         /* +0x2c: static DAG WCET */
	uint32_t tlv_payload_byte_len;         /* +0x30: % 8 == 0 */
	uint16_t flags;                        /* +0x34: NNP_MF_FLAG_* */
	uint16_t reserved16;                   /* +0x36: MUST be 0 */
	uint32_t header_crc32;                 /* +0x38: CRC-32 with [0x38..0x3c) zeroed */
	uint32_t reserved32;                   /* +0x3c: MUST be 0 */
	uint8_t  iram_spa_sha256[32];          /* +0x40: SHA-256 of [Part A || Part B] */
	uint8_t  tlv_payload_sha256[32];       /* +0x60: SHA-256 of [0x80 .. 0x80 + tlv_len) */
};
NNP_STATIC_ASSERT(sizeof(struct nnp_manifest_hdr) == 128U,
		     "nnp_manifest_hdr MUST be 128 bytes");

struct nnp_logical_table_entry {
	uint16_t logical_table_id;   /* +0x00 */
	uint8_t  hw_sdt_no;          /* +0x02: 0..127 */
	uint8_t  storage_type;       /* +0x03: 1=ERAM, 3=ZCAM, 4=SE_PLCR (2=BANNED) */
	uint8_t  key_bytes;          /* +0x04: ERAM/PLCR=4; ZCAM=4..48 (%4==0) */
	uint8_t  row_bytes;          /* +0x05: ERAM={4,8,16}; PLCR=16; ZCAM={16,32} */
	uint8_t  zcam_tid5;          /* +0x06: 0..31 unique for ZCAM; 0xff for ERAM/PLCR */
	uint8_t  zcam_cell_mask5;    /* +0x07: 1..0x1f for ZCAM; 0 for ERAM/PLCR */
	uint32_t base_blk_or_cap;    /* +0x08: ERAM/PLCR base_blk or ZCAM max_entries_cap */
	uint32_t depth_entries;      /* +0x0c: ERAM/PLCR depth or ZCAM 256 */
	uint64_t c11_abi_hash64;     /* +0x10: Single-source nnp_gen_hw_abi.h lock */
	uint32_t table_flags;        /* +0x18 */
	uint32_t reserved32;         /* +0x1c: MUST be 0 */
};
NNP_STATIC_ASSERT(sizeof(struct nnp_logical_table_entry) == 32U,
		     "nnp_logical_table_entry MUST be 32 bytes");

struct nnp_feature_dep_entry {
	uint32_t feature_bit;
	uint32_t requires_mask;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_feature_dep_entry) == 8U,
		     "nnp_feature_dep_entry MUST be 8 bytes");

struct nnp_feature_gate_pc_entry {
	uint16_t feat_bit;
	uint16_t gate_cbr_pc;
	uint16_t bypass_target_pc;
	uint16_t module_slots;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_feature_gate_pc_entry) == 8U,
		     "nnp_feature_gate_pc_entry MUST be 8 bytes");

struct nnp_probe_expect_info {
	bool     present;
	uint16_t probe_count;
	uint16_t flags;
	uint8_t  golden_json_sha256[32];
};

struct nnp_ext_hooks_info {
	bool     present;
	uint16_t hook_pc[NNP_EXT_HOOK_COUNT];
	uint16_t hook_ret_pc[NNP_EXT_HOOK_COUNT];
	uint16_t ext_pool_start_pc;
	uint16_t ext_pool_end_pc;
	uint16_t flags;
};

struct nnp_parsed_manifest {
	struct nnp_manifest_hdr hdr;
	uint16_t table_count;
	uint16_t dep_count;
	uint16_t gate_count;
	uint16_t pad16;
	uint32_t total_zcam_quota;
	bool     has_se_plcr_sdt26;
	bool     provenance_verified;
	uint32_t unknown_noncrit_tlvs;
	struct nnp_probe_expect_info probe_info;
	struct nnp_ext_hooks_info ext_hooks;
	struct nnp_logical_table_entry tables[NNP_MAX_LOGICAL_TABLES];
	struct nnp_feature_dep_entry deps[NNP_MAX_FEATURE_DEPS];
	struct nnp_feature_gate_pc_entry gates[NNP_MAX_FEATURE_GATES];
};

/*
 * Interface 2: Per-Port 128-bit SDT0 Shadow Manager (`CP-W1->W2-M0-03` &
 * `CP-W1->W2-M2-01` Transactional Commit/Rollback Scratch in Heap/BSS, 0B Stack!)
 */
struct nnp_sdt0_shadow_mgr {
	uint8_t  rows[NNP_SDT0_MAX_PORTS][16];
	uint32_t active_feat_mask[NNP_SDT0_MAX_PORTS];
	uint32_t tx_saved_feat_mask[NNP_SDT0_MAX_PORTS];
	uint8_t  seeded[NNP_SDT0_MAX_PORTS];
};

/* Pure C11 Cryptographic & Checksum Primitives (`< 512B` stack frame) */
uint32_t nnp_crc32_ieee(const uint8_t *buf, size_t len);
uint32_t nnp_crc32_be59_words(const uint8_t *iram_le64, size_t slot_count);
void nnp_sha256(const uint8_t *data, size_t len, uint8_t out_digest[32]);

/* ERAM & SE_PLCR chip-exact boundary validators */
int nnp_validate_eram_region(bool is_zx279132, uint8_t row_bytes,
				uint32_t base_blk, uint32_t depth,
				uint32_t *out_blks);

int nnp_validate_se_plcr_sdt26(bool is_zx279132, uint8_t hw_sdt_no,
				  uint8_t key_bytes, uint8_t row_bytes,
				  uint8_t zcam_tid5, uint8_t zcam_cell_mask5,
				  uint32_t base_blk, uint32_t depth);

/*
 * Locate & audit Part A (IRAM) + Part B (FG-004 5160B/1064B SPA) + Part C ("NNV2")
 * inside a complete `nnp.bin` / `nnp-eth.bin` / `nnp-probe-v2.bin` image.
 */
int nnp_audit_and_locate_manifest(const uint8_t *fw_buf, size_t fw_len,
				     uint16_t expected_chip_id,
				     const uint8_t **out_manifest_ptr,
				     size_t *out_manifest_len,
				     uint8_t out_iram_spa_sha256[32]);

/*
 * Parse & validate Part C `PipelineManifest` ("NNV2").
 * When `verify_canonical_abi == true`, cross-checks every logical table against
 * `NNP_CANONICAL_TABLES[]` (`-EILSEQ` on any ABI drift).
 */
int nnp_parse_pipeline_manifest(const uint8_t *buf, size_t buf_len,
				   uint16_t expected_chip_id,
				   const uint8_t *opt_iram_spa_sha256,
				   bool verify_canonical_abi,
				   struct nnp_parsed_manifest *out);

/*
 * Cross-verify every `0x0305 NNP_TLV_FEATURE_GATE_PCS` entry against Part A
 * IRAM (`CP-W1->W2-M3-03` fix): `iram[gate_cbr_pc]` MUST decode to an exact
 * `0x0290 CBR13` (`CompactBranch`) instruction testing
 * `r28[20 + feat_bit] == 0 -> bypass_target_pc`.
 */
int nnp_verify_feature_gates_in_iram(
	const uint8_t *fw_buf, size_t fw_len,
	const struct nnp_parsed_manifest *mf);

const struct nnp_logical_table_entry *
nnp_find_logical_table(const struct nnp_parsed_manifest *mf,
			  uint16_t logical_table_id);

/*
 * Interface 2: `SDT0` ERAM 128-bit Row Builders & Transactional `word0`-Only RMW.
 * `nnp_sdt0_build_port_row` & `nnp_sdt0_preview_toggle_rmw` are pure
 * side-effect-free builders (`CP-W1->W2-M2-01` fix: software shadow commits
 * ONLY after hardware SMMU0 write + reverse-word readback succeed!).
 */
int nnp_sdt0_build_port_row(const struct nnp_parsed_manifest *mf,
			       uint8_t hw_port, uint32_t init_feature_mask,
			       uint16_t default_vid12,
			       uint16_t port_flags_qid16,
			       uint32_t default_policer_id,
			       uint16_t port_mtu16, uint16_t profile_epoch16,
			       uint8_t out_row16[16]);

int nnp_sdt0_preview_toggle_rmw(const struct nnp_sdt0_shadow_mgr *mgr,
				   const struct nnp_parsed_manifest *mf,
				   uint8_t hw_port, uint32_t toggle_bits,
				   bool enable, uint32_t *out_new_mask,
				   uint8_t out_row16[16]);

void nnp_sdt0_commit_shadow_row(struct nnp_sdt0_shadow_mgr *mgr,
				   uint8_t hw_port, uint32_t committed_mask,
				   const uint8_t row16[16]);

int nnp_sdt0_seed_port(struct nnp_sdt0_shadow_mgr *mgr,
			  const struct nnp_parsed_manifest *mf,
			  uint8_t hw_port, uint32_t init_feature_mask,
			  uint16_t default_vid12, uint16_t port_flags_qid16,
			  uint32_t default_policer_id, uint16_t port_mtu16,
			  uint16_t profile_epoch16, uint8_t out_row16[16]);

int nnp_sdt0_toggle_feature_rmw(struct nnp_sdt0_shadow_mgr *mgr,
				   const struct nnp_parsed_manifest *mf,
				   uint8_t hw_port, uint32_t toggle_bits,
				   bool enable, uint32_t *out_new_mask,
				   uint8_t out_row16[16]);

/* FG-139 Netdev TX HW CSUM Sanitizer */
#define NNP_NETIF_F_IP_CSUM   (1ULL << 0)
#define NNP_NETIF_F_IPV6_CSUM (1ULL << 1)
#define NNP_NETIF_F_HW_CSUM   (1ULL << 2)
#define NNP_NETIF_F_RXCSUM    (1ULL << 3)
#define NNP_NETIF_F_HW_TC     (1ULL << 4)

uint64_t nnp_sanitize_netdev_features(const struct nnp_parsed_manifest *mf,
					 uint64_t raw_features);

#endif /* NNP_MANIFEST_H */

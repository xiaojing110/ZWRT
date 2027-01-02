/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * AUTO-GENERATED CANONICAL ABI 2.4 (`0x00020400`, 21 tables) — DO NOT EDIT MANUALLY!
 * Single-source C11 hardware table & PipelineCtx ABI shared across:
 *   - `ppu-ir` canonical ABI 2.4 `nnp.bin` / `nnp-eth.bin` / `nnp-probe-v2-xlate.bin`
 *   - `nnp` V2 minimal 4-interface kernel driver
 *   - `nnp-ctl` V2 & `nnp-probe-runner` userspace utilities
 */
#ifndef NNP_GENERATED_HW_ABI_H
#define NNP_GENERATED_HW_ABI_H

#ifdef __KERNEL__
#include <linux/build_bug.h>
#include <linux/stddef.h>
#include <linux/types.h>
#define NNP_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#include <stddef.h>
#include <stdint.h>
#define NNP_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

#define NNP_SCHEMA_BUNDLE_VER        0x00020400U
#define NNP_CHIP_ZX279133            0x9133U
#define NNP_CHIP_ZX279132            0x9132U
#ifndef NNP_ZX279133_MAX_PC
#define NNP_ZX279133_MAX_PC          12288U
#endif
#ifndef NNP_ZX279132_MAX_PC
#define NNP_ZX279132_MAX_PC          16384U
#endif
#define NNP_PART_B_BYTES_ZX279133    5160U /* FG-004 DUP+PORT_FLOW+PKT_TYPE+SKIP+VER */
#define NNP_PART_B_BYTES_ZX279132    1064U /* FG-004 no PKT_TYPE on ZX279132 */
#define NNP_CBR13_WALL_PC            8192U
#define NNP_ADAPTER_SLOTS            80U
#ifndef NNP_TAIL80_SLOTS
#define NNP_TAIL80_SLOTS             80U
#endif
#define NNP_PON_TOP_RESERVED_SLOTS   20U
#define NNP_PPU_INST_IDLE_WORD       0x0018000000000040ULL
#ifndef NNP_PPU_VALID_59BIT_MASK
#define NNP_PPU_VALID_59BIT_MASK     0x07ffffffffffffffULL
#endif

/* Storage medium codes (`0x0301 NNP_TLV_LOGICAL_TABLES`) */
#define NNP_STORAGE_SMMU0_ERAM       1U
#define NNP_STORAGE_BANNED_SE_DDR    2U /* FG-106 PERMANENTLY BANNED */
#ifndef NNP_STORAGE_ZCAM_HASH
#define NNP_STORAGE_ZCAM_HASH        3U
#endif
#define NNP_STORAGE_SE_PLCR          4U /* SDT 26 344.064 MHz trTCM */

/* Physical ZCAM 5,120-Cell (`4 blocks x 5 cells x 256 addrs`) & 9-bit NH lock */
#define NNP_ZCAM_BLOCKS              4U
#define NNP_ZCAM_CELLS_PER_BLK       5U
#define NNP_ZCAM_ADDRS               256U
#define NNP_ZCAM_TOTAL_CELLS         5120U
#define NNP_ZCAM_MAX_WAYS            20U
#define NNP_ZCAM_MAX_CUCKOO_HOPS     8U
#define NNP_ZCAM_TID_NONE            0xffU
#define NNP_ZCAM_MAX_TID5            32U
#define NNP_MAX_NH_INDEX             511U /* 9-bit PipelineCtx r29[20:12] lock */
#define NNP_CANONICAL_ZCAM_QUOTA_SUM 5119U

/* SMMU0 ERAM & SE_PLCR chip boundaries (`FG-105/111`, `ZX279132` QMG hole `[12288..20480)`) */
#define NNP_ERAM_START_BLK_133       12288U
#define NNP_ERAM_START_BLK_132       10240U
#define NNP_ERAM_LIMIT_BLK           32768U
#define NNP_132_QMG_HOLE_START       12288U
#define NNP_132_QMG_HOLE_END         20480U
#define NNP_PLCR_SDT_NO              26U
#define NNP_PLCR_BASE_BLK_133        40960U
#define NNP_PLCR_BASE_BLK_132        45056U
#define NNP_PLCR_MAX_DEPTH           4096U

/* 12-Module `SDT0.word0[11:0]` <-> `PipelineCtx r28[31:20]` Feature Bitmask */
#define NNP_FEAT_INGRESS_PARSE       (1U << 0)
#define NNP_FEAT_PPPOE               (1U << 1)
#define NNP_FEAT_VLAN                (1U << 2)
#define NNP_FEAT_NAT_V4              (1U << 3)
#define NNP_FEAT_NAT_V6              (1U << 4)
#define NNP_FEAT_PON_EGRESS          (1U << 5)
#define NNP_FEAT_DDOS_ACL            (1U << 6)
#define NNP_FEAT_SQM                 (1U << 7)
#define NNP_FEAT_VXLAN               (1U << 8)
#define NNP_FEAT_TUN_FAKEIP          (1U << 9)
#define NNP_FEAT_WOE                 (1U << 10)
#define NNP_FEAT_WIRETAP             (1U << 11)
#define NNP_FEAT_ALL_12_MASK         0x00000fffU

/* Fastpath Flow (`SDT 2/3/9`) `word0` & Shared `SDT 4` Routed-WOE Bit Layout (`BIT(31)==0`!) */
#define NNP_FLOW_W0_PORT_MASK        0x0000003fU
#define NNP_FLOW_W0_DNAT_OR_HOPDEC   (1U << 6)
#define NNP_FLOW_W0_SNAT_OR_PPPOE    (1U << 7)
#define NNP_FLOW_W0_QID_SHIFT        8U
#define NNP_FLOW_W0_VLAN_OP_SHIFT    11U
#define NNP_FLOW_W0_HAS_NH           (1U << 13)
#define NNP_FLOW_W0_NH9_SHIFT        14U
#define NNP_FLOW_W0_NH9_MASK         0x01ffU /* bits[22:14] -> r29[20:12] */
#define NNP_FLOW_W0_WIRETAP_MIRROR   (1U << 23) /* 0-extra-ZCAM fastpath mirror */
#define NNP_FLOW_W0_GEN4_SHIFT       24U
#define NNP_FLOW_W0_SW_VALID         (1U << 30)
#define NNP_ZCAM_W0_HIT_SAFE_MASK    0x7fffffffU

#define NNP_NH_W0_PORT_MASK          0x0000003fU
#define NNP_NH_W0_REWRITE_MAC        (1U << 6)
#define NNP_NH_W0_VLAN_PUSH          (1U << 7)
#define NNP_NH_W0_VLAN_POP           (1U << 8)
#define NNP_NH_W0_VLAN_MANGLE        (1U << 9)
#define NNP_NH_W0_PPPOE_PUSH         (1U << 10)
#define NNP_NH_W0_QINQ_PUSH          (1U << 11)
#define NNP_NH_W0_PON_UPLINK         (1U << 12) /* mutually exclusive with WOE_ROUTED */
#define NNP_NH_W0_PON_QID9_SHIFT     13U        /* bits[21:13] when PON_UPLINK=1 */
#define NNP_NH_W0_WOE_ROUTED         (1U << 13) /* when PON_UPLINK=0 & vport in 7..63 */
#define NNP_NH_W0_WOE_USE_DSCP_TID   (1U << 14)
#define NNP_NH_W0_WOE_DEF_TID3_SHIFT 15U        /* bits[17:15] */
#define NNP_NH_W0_WOE_BA_MASK8_SHIFT 22U        /* bits[29:22] in-place BA bitmap! */
#define NNP_NH_W0_SW_VALID           (1U << 30)
#define NNP_WOE_MIN_VPORT            7U
#define NNP_WOE_VPORT_2G4            49U
#define NNP_WOE_VPORT_5G             50U
#define NNP_WOE_MAX_VPORT            63U
#define NNP_WOE_MAX_WCID             543U

/* === SDT 0 (`nnp_sdt0_port_cfg` — owner: `ingress-parse`) === */
#define NNP_SDT0_PORT_CFG_LOGICAL_ID       0U
#define NNP_SDT0_PORT_CFG_SDT_NO           0U
#define NNP_SDT0_PORT_CFG_STORAGE_TYPE     1U
#define NNP_SDT0_PORT_CFG_KEY_BYTES        4U
#define NNP_SDT0_PORT_CFG_ROW_BYTES        16U
#define NNP_SDT0_PORT_CFG_ZCAM_TID5        0xffU
#define NNP_SDT0_PORT_CFG_ZCAM_CELL_MASK5  0x00U
#define NNP_SDT0_PORT_CFG_BASE_OR_CAP_133  20480U
#define NNP_SDT0_PORT_CFG_BASE_OR_CAP_132  20480U
#define NNP_SDT0_PORT_CFG_DEPTH_ENTRIES    64U
#define NNP_SDT0_PORT_CFG_ABI_HASH64       0x5b3ff7494418a5dcULL

struct nnp_sdt0_port_cfg_key {
	uint32_t hw_port_idx;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt0_port_cfg_key) == 4U, "nnp_sdt0_port_cfg_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt0_port_cfg_key, hw_port_idx) == 0U, "nnp_sdt0_port_cfg_key.hw_port_idx offset mismatch");

struct nnp_sdt0_port_cfg_val {
	uint32_t valid_port6_feat24;
	uint16_t default_vid12;
	uint16_t port_flags_qid16;
	uint32_t default_policer_id;
	uint16_t port_mtu16;
	uint16_t profile_epoch16;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt0_port_cfg_val) == 16U, "nnp_sdt0_port_cfg_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt0_port_cfg_val, valid_port6_feat24) == 0U, "nnp_sdt0_port_cfg_val.valid_port6_feat24 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt0_port_cfg_val, default_vid12) == 4U, "nnp_sdt0_port_cfg_val.default_vid12 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt0_port_cfg_val, port_flags_qid16) == 6U, "nnp_sdt0_port_cfg_val.port_flags_qid16 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt0_port_cfg_val, default_policer_id) == 8U, "nnp_sdt0_port_cfg_val.default_policer_id offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt0_port_cfg_val, port_mtu16) == 12U, "nnp_sdt0_port_cfg_val.port_mtu16 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt0_port_cfg_val, profile_epoch16) == 14U, "nnp_sdt0_port_cfg_val.profile_epoch16 offset mismatch");

/* === SDT 1 (`nnp_sdt1_l2_fdb` — owner: `vlan`) === */
#define NNP_SDT1_L2_FDB_LOGICAL_ID       1U
#define NNP_SDT1_L2_FDB_SDT_NO           1U
#define NNP_SDT1_L2_FDB_STORAGE_TYPE     3U
#define NNP_SDT1_L2_FDB_KEY_BYTES        8U
#define NNP_SDT1_L2_FDB_ROW_BYTES        16U
#define NNP_SDT1_L2_FDB_ZCAM_TID5        0x01U
#define NNP_SDT1_L2_FDB_ZCAM_CELL_MASK5  0x1fU
#define NNP_SDT1_L2_FDB_BASE_OR_CAP_133  256U
#define NNP_SDT1_L2_FDB_BASE_OR_CAP_132  256U
#define NNP_SDT1_L2_FDB_DEPTH_ENTRIES    256U
#define NNP_SDT1_L2_FDB_ABI_HASH64       0xe6f606d887b2133eULL

struct nnp_sdt1_l2_fdb_key {
	uint8_t  dmac[6U];
	uint16_t vid12;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt1_l2_fdb_key) == 8U, "nnp_sdt1_l2_fdb_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt1_l2_fdb_key, dmac) == 0U, "nnp_sdt1_l2_fdb_key.dmac offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt1_l2_fdb_key, vid12) == 6U, "nnp_sdt1_l2_fdb_key.vid12 offset mismatch");

struct nnp_sdt1_l2_fdb_val {
	uint32_t dst_port_qid_flags31;
	uint16_t egress_tci16;
	uint16_t epoch16;
	uint32_t stat_slot;
	uint32_t aux_pon_or_mc_w3;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt1_l2_fdb_val) == 16U, "nnp_sdt1_l2_fdb_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt1_l2_fdb_val, dst_port_qid_flags31) == 0U, "nnp_sdt1_l2_fdb_val.dst_port_qid_flags31 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt1_l2_fdb_val, egress_tci16) == 4U, "nnp_sdt1_l2_fdb_val.egress_tci16 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt1_l2_fdb_val, epoch16) == 6U, "nnp_sdt1_l2_fdb_val.epoch16 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt1_l2_fdb_val, stat_slot) == 8U, "nnp_sdt1_l2_fdb_val.stat_slot offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt1_l2_fdb_val, aux_pon_or_mc_w3) == 12U, "nnp_sdt1_l2_fdb_val.aux_pon_or_mc_w3 offset mismatch");

/* === SDT 2 (`nnp_sdt2_ipv4_flow` — owner: `nat-v4`) === */
#define NNP_SDT2_IPV4_FLOW_LOGICAL_ID       2U
#define NNP_SDT2_IPV4_FLOW_SDT_NO           2U
#define NNP_SDT2_IPV4_FLOW_STORAGE_TYPE     3U
#define NNP_SDT2_IPV4_FLOW_KEY_BYTES        16U
#define NNP_SDT2_IPV4_FLOW_ROW_BYTES        32U
#define NNP_SDT2_IPV4_FLOW_ZCAM_TID5        0x02U
#define NNP_SDT2_IPV4_FLOW_ZCAM_CELL_MASK5  0x1fU
#define NNP_SDT2_IPV4_FLOW_BASE_OR_CAP_133  1536U
#define NNP_SDT2_IPV4_FLOW_BASE_OR_CAP_132  1536U
#define NNP_SDT2_IPV4_FLOW_DEPTH_ENTRIES    256U
#define NNP_SDT2_IPV4_FLOW_ABI_HASH64       0x9d473c1cabd9c093ULL

struct nnp_sdt2_ipv4_flow_key {
	uint32_t src_ip_le;
	uint32_t dst_ip_le;
	uint16_t dport_le;
	uint16_t sport_le;
	uint8_t  proto;
	uint8_t  pad_k0;
	uint16_t ingress_vid;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt2_ipv4_flow_key) == 16U, "nnp_sdt2_ipv4_flow_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_key, src_ip_le) == 0U, "nnp_sdt2_ipv4_flow_key.src_ip_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_key, dst_ip_le) == 4U, "nnp_sdt2_ipv4_flow_key.dst_ip_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_key, dport_le) == 8U, "nnp_sdt2_ipv4_flow_key.dport_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_key, sport_le) == 10U, "nnp_sdt2_ipv4_flow_key.sport_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_key, proto) == 12U, "nnp_sdt2_ipv4_flow_key.proto offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_key, pad_k0) == 13U, "nnp_sdt2_ipv4_flow_key.pad_k0 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_key, ingress_vid) == 14U, "nnp_sdt2_ipv4_flow_key.ingress_vid offset mismatch");

struct nnp_sdt2_ipv4_flow_val {
	uint32_t action_port_nh9_wiretap_gen31;
	uint32_t nat_ip_le;
	uint16_t nat_port_le;
	uint16_t l3_csum_delta16;
	uint16_t l4_csum_delta16;
	uint16_t epoch16;
	uint16_t egress_vlan_tci;
	uint16_t pppoe_sid_le;
	uint32_t stat_pkts;
	uint32_t stat_bytes;
	uint32_t plcr_or_meta_w7;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt2_ipv4_flow_val) == 32U, "nnp_sdt2_ipv4_flow_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_val, action_port_nh9_wiretap_gen31) == 0U, "nnp_sdt2_ipv4_flow_val.action_port_nh9_wiretap_gen31 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_val, nat_ip_le) == 4U, "nnp_sdt2_ipv4_flow_val.nat_ip_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_val, nat_port_le) == 8U, "nnp_sdt2_ipv4_flow_val.nat_port_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_val, l3_csum_delta16) == 10U, "nnp_sdt2_ipv4_flow_val.l3_csum_delta16 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_val, l4_csum_delta16) == 12U, "nnp_sdt2_ipv4_flow_val.l4_csum_delta16 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_val, epoch16) == 14U, "nnp_sdt2_ipv4_flow_val.epoch16 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_val, egress_vlan_tci) == 16U, "nnp_sdt2_ipv4_flow_val.egress_vlan_tci offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_val, pppoe_sid_le) == 18U, "nnp_sdt2_ipv4_flow_val.pppoe_sid_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_val, stat_pkts) == 20U, "nnp_sdt2_ipv4_flow_val.stat_pkts offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_val, stat_bytes) == 24U, "nnp_sdt2_ipv4_flow_val.stat_bytes offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt2_ipv4_flow_val, plcr_or_meta_w7) == 28U, "nnp_sdt2_ipv4_flow_val.plcr_or_meta_w7 offset mismatch");

/* === SDT 3 (`nnp_sdt3_ipv6_exact_flow` — owner: `nat-v6`) === */
#define NNP_SDT3_IPV6_EXACT_FLOW_LOGICAL_ID       3U
#define NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO           3U
#define NNP_SDT3_IPV6_EXACT_FLOW_STORAGE_TYPE     3U
#define NNP_SDT3_IPV6_EXACT_FLOW_KEY_BYTES        40U
#define NNP_SDT3_IPV6_EXACT_FLOW_ROW_BYTES        16U
#define NNP_SDT3_IPV6_EXACT_FLOW_ZCAM_TID5        0x03U
#define NNP_SDT3_IPV6_EXACT_FLOW_ZCAM_CELL_MASK5  0x1fU
#define NNP_SDT3_IPV6_EXACT_FLOW_BASE_OR_CAP_133  512U
#define NNP_SDT3_IPV6_EXACT_FLOW_BASE_OR_CAP_132  512U
#define NNP_SDT3_IPV6_EXACT_FLOW_DEPTH_ENTRIES    256U
#define NNP_SDT3_IPV6_EXACT_FLOW_ABI_HASH64       0xbabb0e1ad87928e0ULL

struct nnp_sdt3_ipv6_exact_flow_key {
	uint32_t sip_w0;
	uint32_t sip_w1;
	uint32_t sip_w2;
	uint32_t sip_w3;
	uint32_t dip_w0;
	uint32_t dip_w1;
	uint32_t dip_w2;
	uint32_t dip_w3;
	uint16_t dport_le;
	uint16_t sport_le;
	uint8_t  next_hdr;
	uint8_t  hop_flags;
	uint16_t ingress_vid;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt3_ipv6_exact_flow_key) == 40U, "nnp_sdt3_ipv6_exact_flow_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_key, sip_w0) == 0U, "nnp_sdt3_ipv6_exact_flow_key.sip_w0 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_key, sip_w1) == 4U, "nnp_sdt3_ipv6_exact_flow_key.sip_w1 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_key, sip_w2) == 8U, "nnp_sdt3_ipv6_exact_flow_key.sip_w2 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_key, sip_w3) == 12U, "nnp_sdt3_ipv6_exact_flow_key.sip_w3 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_key, dip_w0) == 16U, "nnp_sdt3_ipv6_exact_flow_key.dip_w0 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_key, dip_w1) == 20U, "nnp_sdt3_ipv6_exact_flow_key.dip_w1 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_key, dip_w2) == 24U, "nnp_sdt3_ipv6_exact_flow_key.dip_w2 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_key, dip_w3) == 28U, "nnp_sdt3_ipv6_exact_flow_key.dip_w3 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_key, dport_le) == 32U, "nnp_sdt3_ipv6_exact_flow_key.dport_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_key, sport_le) == 34U, "nnp_sdt3_ipv6_exact_flow_key.sport_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_key, next_hdr) == 36U, "nnp_sdt3_ipv6_exact_flow_key.next_hdr offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_key, hop_flags) == 37U, "nnp_sdt3_ipv6_exact_flow_key.hop_flags offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_key, ingress_vid) == 38U, "nnp_sdt3_ipv6_exact_flow_key.ingress_vid offset mismatch");

struct nnp_sdt3_ipv6_exact_flow_val {
	uint32_t action_port_nh9_wiretap_gen31;
	uint16_t egress_vlan_tci_be;
	uint16_t pppoe_sid_be;
	uint16_t epoch16;
	uint16_t nptv6_or_udp_delta16;
	uint32_t stat_pkts;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt3_ipv6_exact_flow_val) == 16U, "nnp_sdt3_ipv6_exact_flow_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_val, action_port_nh9_wiretap_gen31) == 0U, "nnp_sdt3_ipv6_exact_flow_val.action_port_nh9_wiretap_gen31 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_val, egress_vlan_tci_be) == 4U, "nnp_sdt3_ipv6_exact_flow_val.egress_vlan_tci_be offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_val, pppoe_sid_be) == 6U, "nnp_sdt3_ipv6_exact_flow_val.pppoe_sid_be offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_val, epoch16) == 8U, "nnp_sdt3_ipv6_exact_flow_val.epoch16 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_val, nptv6_or_udp_delta16) == 10U, "nnp_sdt3_ipv6_exact_flow_val.nptv6_or_udp_delta16 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt3_ipv6_exact_flow_val, stat_pkts) == 12U, "nnp_sdt3_ipv6_exact_flow_val.stat_pkts offset mismatch");

/* === SDT 4 (`nnp_sdt4_nh_encap` — owner: `pon-egress+pppoe+vlan+woe`) === */
#define NNP_SDT4_NH_ENCAP_LOGICAL_ID       4U
#define NNP_SDT4_NH_ENCAP_SDT_NO           4U
#define NNP_SDT4_NH_ENCAP_STORAGE_TYPE     3U
#define NNP_SDT4_NH_ENCAP_KEY_BYTES        4U
#define NNP_SDT4_NH_ENCAP_ROW_BYTES        32U
#define NNP_SDT4_NH_ENCAP_ZCAM_TID5        0x04U
#define NNP_SDT4_NH_ENCAP_ZCAM_CELL_MASK5  0x1fU
#define NNP_SDT4_NH_ENCAP_BASE_OR_CAP_133  511U
#define NNP_SDT4_NH_ENCAP_BASE_OR_CAP_132  511U
#define NNP_SDT4_NH_ENCAP_DEPTH_ENTRIES    256U
#define NNP_SDT4_NH_ENCAP_ABI_HASH64       0x6c33d985bcdc36deULL

struct nnp_sdt4_nh_encap_key {
	uint32_t nh_index;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt4_nh_encap_key) == 4U, "nnp_sdt4_nh_encap_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt4_nh_encap_key, nh_index) == 0U, "nnp_sdt4_nh_encap_key.nh_index offset mismatch");

struct nnp_sdt4_nh_encap_val {
	uint32_t encap_flags_port_pon_or_woe31;
	uint8_t  dmac[6U];
	uint8_t  smac[6U];
	uint16_t outer_tpid_be;
	uint16_t outer_tci_be;
	uint16_t pppoe_sid_be;
	uint16_t mtu16;
	uint32_t refcnt_shadow;
	uint32_t inner_tci16_and_gem_or_wcid16;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt4_nh_encap_val) == 32U, "nnp_sdt4_nh_encap_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt4_nh_encap_val, encap_flags_port_pon_or_woe31) == 0U, "nnp_sdt4_nh_encap_val.encap_flags_port_pon_or_woe31 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt4_nh_encap_val, dmac) == 4U, "nnp_sdt4_nh_encap_val.dmac offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt4_nh_encap_val, smac) == 10U, "nnp_sdt4_nh_encap_val.smac offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt4_nh_encap_val, outer_tpid_be) == 16U, "nnp_sdt4_nh_encap_val.outer_tpid_be offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt4_nh_encap_val, outer_tci_be) == 18U, "nnp_sdt4_nh_encap_val.outer_tci_be offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt4_nh_encap_val, pppoe_sid_be) == 20U, "nnp_sdt4_nh_encap_val.pppoe_sid_be offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt4_nh_encap_val, mtu16) == 22U, "nnp_sdt4_nh_encap_val.mtu16 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt4_nh_encap_val, refcnt_shadow) == 24U, "nnp_sdt4_nh_encap_val.refcnt_shadow offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt4_nh_encap_val, inner_tci16_and_gem_or_wcid16) == 28U, "nnp_sdt4_nh_encap_val.inner_tci16_and_gem_or_wcid16 offset mismatch");

/* === SDT 5 (`nnp_sdt5_pppoe_sess` — owner: `pppoe`) === */
#define NNP_SDT5_PPPOE_SESS_LOGICAL_ID       5U
#define NNP_SDT5_PPPOE_SESS_SDT_NO           5U
#define NNP_SDT5_PPPOE_SESS_STORAGE_TYPE     3U
#define NNP_SDT5_PPPOE_SESS_KEY_BYTES        8U
#define NNP_SDT5_PPPOE_SESS_ROW_BYTES        16U
#define NNP_SDT5_PPPOE_SESS_ZCAM_TID5        0x05U
#define NNP_SDT5_PPPOE_SESS_ZCAM_CELL_MASK5  0x1fU
#define NNP_SDT5_PPPOE_SESS_BASE_OR_CAP_133  64U
#define NNP_SDT5_PPPOE_SESS_BASE_OR_CAP_132  64U
#define NNP_SDT5_PPPOE_SESS_DEPTH_ENTRIES    256U
#define NNP_SDT5_PPPOE_SESS_ABI_HASH64       0x45813d64a2ec3e47ULL

struct nnp_sdt5_pppoe_sess_key {
	uint8_t  peer_mac[6U];
	uint16_t session_id_le;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt5_pppoe_sess_key) == 8U, "nnp_sdt5_pppoe_sess_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt5_pppoe_sess_key, peer_mac) == 0U, "nnp_sdt5_pppoe_sess_key.peer_mac offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt5_pppoe_sess_key, session_id_le) == 6U, "nnp_sdt5_pppoe_sess_key.session_id_le offset mismatch");

struct nnp_sdt5_pppoe_sess_val {
	uint32_t wan_port_flags31;
	uint16_t inner_vid16;
	uint16_t mru16;
	uint32_t rx_pkts;
	uint32_t tx_pkts;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt5_pppoe_sess_val) == 16U, "nnp_sdt5_pppoe_sess_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt5_pppoe_sess_val, wan_port_flags31) == 0U, "nnp_sdt5_pppoe_sess_val.wan_port_flags31 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt5_pppoe_sess_val, inner_vid16) == 4U, "nnp_sdt5_pppoe_sess_val.inner_vid16 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt5_pppoe_sess_val, mru16) == 6U, "nnp_sdt5_pppoe_sess_val.mru16 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt5_pppoe_sess_val, rx_pkts) == 8U, "nnp_sdt5_pppoe_sess_val.rx_pkts offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt5_pppoe_sess_val, tx_pkts) == 12U, "nnp_sdt5_pppoe_sess_val.tx_pkts offset mismatch");

/* === SDT 6 (`nnp_sdt6_vxlan_tep` — owner: `vxlan`) === */
#define NNP_SDT6_VXLAN_TEP_LOGICAL_ID       6U
#define NNP_SDT6_VXLAN_TEP_SDT_NO           6U
#define NNP_SDT6_VXLAN_TEP_STORAGE_TYPE     3U
#define NNP_SDT6_VXLAN_TEP_KEY_BYTES        16U
#define NNP_SDT6_VXLAN_TEP_ROW_BYTES        32U
#define NNP_SDT6_VXLAN_TEP_ZCAM_TID5        0x06U
#define NNP_SDT6_VXLAN_TEP_ZCAM_CELL_MASK5  0x1fU
#define NNP_SDT6_VXLAN_TEP_BASE_OR_CAP_133  128U
#define NNP_SDT6_VXLAN_TEP_BASE_OR_CAP_132  128U
#define NNP_SDT6_VXLAN_TEP_DEPTH_ENTRIES    256U
#define NNP_SDT6_VXLAN_TEP_ABI_HASH64       0x8f2bb784e0113dc3ULL

struct nnp_sdt6_vxlan_tep_key {
	uint32_t remote_vtep_ip;
	uint32_t local_vtep_ip;
	uint32_t vni24;
	uint16_t udp_dport_le;
	uint16_t pad16;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt6_vxlan_tep_key) == 16U, "nnp_sdt6_vxlan_tep_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt6_vxlan_tep_key, remote_vtep_ip) == 0U, "nnp_sdt6_vxlan_tep_key.remote_vtep_ip offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt6_vxlan_tep_key, local_vtep_ip) == 4U, "nnp_sdt6_vxlan_tep_key.local_vtep_ip offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt6_vxlan_tep_key, vni24) == 8U, "nnp_sdt6_vxlan_tep_key.vni24 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt6_vxlan_tep_key, udp_dport_le) == 12U, "nnp_sdt6_vxlan_tep_key.udp_dport_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt6_vxlan_tep_key, pad16) == 14U, "nnp_sdt6_vxlan_tep_key.pad16 offset mismatch");

struct nnp_sdt6_vxlan_tep_val {
	uint32_t bridge_port_flags31;
	uint32_t nh_encap_idx9;
	uint32_t decap_pkts;
	uint32_t encap_pkts;
	uint8_t  outer_vxlan_tmpl16[16U];
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt6_vxlan_tep_val) == 32U, "nnp_sdt6_vxlan_tep_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt6_vxlan_tep_val, bridge_port_flags31) == 0U, "nnp_sdt6_vxlan_tep_val.bridge_port_flags31 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt6_vxlan_tep_val, nh_encap_idx9) == 4U, "nnp_sdt6_vxlan_tep_val.nh_encap_idx9 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt6_vxlan_tep_val, decap_pkts) == 8U, "nnp_sdt6_vxlan_tep_val.decap_pkts offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt6_vxlan_tep_val, encap_pkts) == 12U, "nnp_sdt6_vxlan_tep_val.encap_pkts offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt6_vxlan_tep_val, outer_vxlan_tmpl16) == 16U, "nnp_sdt6_vxlan_tep_val.outer_vxlan_tmpl16 offset mismatch");

/* === SDT 7 (`nnp_sdt7_ddos_reason` — owner: `ddos-acl`) === */
#define NNP_SDT7_DDOS_REASON_LOGICAL_ID       7U
#define NNP_SDT7_DDOS_REASON_SDT_NO           7U
#define NNP_SDT7_DDOS_REASON_STORAGE_TYPE     1U
#define NNP_SDT7_DDOS_REASON_KEY_BYTES        4U
#define NNP_SDT7_DDOS_REASON_ROW_BYTES        16U
#define NNP_SDT7_DDOS_REASON_ZCAM_TID5        0xffU
#define NNP_SDT7_DDOS_REASON_ZCAM_CELL_MASK5  0x00U
#define NNP_SDT7_DDOS_REASON_BASE_OR_CAP_133  20736U
#define NNP_SDT7_DDOS_REASON_BASE_OR_CAP_132  20736U
#define NNP_SDT7_DDOS_REASON_DEPTH_ENTRIES    256U
#define NNP_SDT7_DDOS_REASON_ABI_HASH64       0x60a4de5042e7f8f8ULL

struct nnp_sdt7_ddos_reason_key {
	uint32_t reason_code8;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt7_ddos_reason_key) == 4U, "nnp_sdt7_ddos_reason_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt7_ddos_reason_key, reason_code8) == 0U, "nnp_sdt7_ddos_reason_key.reason_code8 offset mismatch");

struct nnp_sdt7_ddos_reason_val {
	uint32_t action_and_valid;
	uint32_t plcr_meter_id12;
	uint32_t drop_cnt_lo;
	uint32_t drop_cnt_hi;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt7_ddos_reason_val) == 16U, "nnp_sdt7_ddos_reason_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt7_ddos_reason_val, action_and_valid) == 0U, "nnp_sdt7_ddos_reason_val.action_and_valid offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt7_ddos_reason_val, plcr_meter_id12) == 4U, "nnp_sdt7_ddos_reason_val.plcr_meter_id12 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt7_ddos_reason_val, drop_cnt_lo) == 8U, "nnp_sdt7_ddos_reason_val.drop_cnt_lo offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt7_ddos_reason_val, drop_cnt_hi) == 12U, "nnp_sdt7_ddos_reason_val.drop_cnt_hi offset mismatch");

/* === SDT 8 (`nnp_sdt8_wiretap_rule` — owner: `wiretap`) === */
#define NNP_SDT8_WIRETAP_RULE_LOGICAL_ID       8U
#define NNP_SDT8_WIRETAP_RULE_SDT_NO           8U
#define NNP_SDT8_WIRETAP_RULE_STORAGE_TYPE     3U
#define NNP_SDT8_WIRETAP_RULE_KEY_BYTES        16U
#define NNP_SDT8_WIRETAP_RULE_ROW_BYTES        16U
#define NNP_SDT8_WIRETAP_RULE_ZCAM_TID5        0x08U
#define NNP_SDT8_WIRETAP_RULE_ZCAM_CELL_MASK5  0x1fU
#define NNP_SDT8_WIRETAP_RULE_BASE_OR_CAP_133  64U
#define NNP_SDT8_WIRETAP_RULE_BASE_OR_CAP_132  64U
#define NNP_SDT8_WIRETAP_RULE_DEPTH_ENTRIES    256U
#define NNP_SDT8_WIRETAP_RULE_ABI_HASH64       0x7b5db01fe33435b1ULL

struct nnp_sdt8_wiretap_rule_key {
	uint32_t match_ip_le;
	uint32_t match_mask_le;
	uint16_t match_dport_le;
	uint8_t  proto;
	uint8_t  in_port;
	uint32_t reserved_k;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt8_wiretap_rule_key) == 16U, "nnp_sdt8_wiretap_rule_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt8_wiretap_rule_key, match_ip_le) == 0U, "nnp_sdt8_wiretap_rule_key.match_ip_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt8_wiretap_rule_key, match_mask_le) == 4U, "nnp_sdt8_wiretap_rule_key.match_mask_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt8_wiretap_rule_key, match_dport_le) == 8U, "nnp_sdt8_wiretap_rule_key.match_dport_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt8_wiretap_rule_key, proto) == 10U, "nnp_sdt8_wiretap_rule_key.proto offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt8_wiretap_rule_key, in_port) == 11U, "nnp_sdt8_wiretap_rule_key.in_port offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt8_wiretap_rule_key, reserved_k) == 12U, "nnp_sdt8_wiretap_rule_key.reserved_k offset mismatch");

struct nnp_sdt8_wiretap_rule_val {
	uint32_t mirror_dst_tag31;
	uint32_t capture_tag_meta48;
	uint32_t hit_pkts;
	uint32_t reserved_v;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt8_wiretap_rule_val) == 16U, "nnp_sdt8_wiretap_rule_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt8_wiretap_rule_val, mirror_dst_tag31) == 0U, "nnp_sdt8_wiretap_rule_val.mirror_dst_tag31 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt8_wiretap_rule_val, capture_tag_meta48) == 4U, "nnp_sdt8_wiretap_rule_val.capture_tag_meta48 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt8_wiretap_rule_val, hit_pkts) == 8U, "nnp_sdt8_wiretap_rule_val.hit_pkts offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt8_wiretap_rule_val, reserved_v) == 12U, "nnp_sdt8_wiretap_rule_val.reserved_v offset mismatch");

/* === SDT 9 (`nnp_sdt9_ipv6_napt66` — owner: `nat-v6`) === */
#define NNP_SDT9_IPV6_NAPT66_LOGICAL_ID       9U
#define NNP_SDT9_IPV6_NAPT66_SDT_NO           9U
#define NNP_SDT9_IPV6_NAPT66_STORAGE_TYPE     3U
#define NNP_SDT9_IPV6_NAPT66_KEY_BYTES        28U
#define NNP_SDT9_IPV6_NAPT66_ROW_BYTES        32U
#define NNP_SDT9_IPV6_NAPT66_ZCAM_TID5        0x09U
#define NNP_SDT9_IPV6_NAPT66_ZCAM_CELL_MASK5  0x1fU
#define NNP_SDT9_IPV6_NAPT66_BASE_OR_CAP_133  256U
#define NNP_SDT9_IPV6_NAPT66_BASE_OR_CAP_132  256U
#define NNP_SDT9_IPV6_NAPT66_DEPTH_ENTRIES    256U
#define NNP_SDT9_IPV6_NAPT66_ABI_HASH64       0xaaf4d71177d343eaULL

struct nnp_sdt9_ipv6_napt66_key {
	uint32_t sip_fold64_lo;
	uint32_t sip_fold64_hi;
	uint32_t dip_pfx_fold32;
	uint32_t dip_iid_w2;
	uint32_t dip_iid_w3;
	uint16_t dport_le;
	uint16_t sport_le;
	uint8_t  next_hdr;
	uint8_t  nat66_dir_flags;
	uint16_t ingress_vid;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt9_ipv6_napt66_key) == 28U, "nnp_sdt9_ipv6_napt66_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_key, sip_fold64_lo) == 0U, "nnp_sdt9_ipv6_napt66_key.sip_fold64_lo offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_key, sip_fold64_hi) == 4U, "nnp_sdt9_ipv6_napt66_key.sip_fold64_hi offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_key, dip_pfx_fold32) == 8U, "nnp_sdt9_ipv6_napt66_key.dip_pfx_fold32 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_key, dip_iid_w2) == 12U, "nnp_sdt9_ipv6_napt66_key.dip_iid_w2 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_key, dip_iid_w3) == 16U, "nnp_sdt9_ipv6_napt66_key.dip_iid_w3 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_key, dport_le) == 20U, "nnp_sdt9_ipv6_napt66_key.dport_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_key, sport_le) == 22U, "nnp_sdt9_ipv6_napt66_key.sport_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_key, next_hdr) == 24U, "nnp_sdt9_ipv6_napt66_key.next_hdr offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_key, nat66_dir_flags) == 25U, "nnp_sdt9_ipv6_napt66_key.nat66_dir_flags offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_key, ingress_vid) == 26U, "nnp_sdt9_ipv6_napt66_key.ingress_vid offset mismatch");

struct nnp_sdt9_ipv6_napt66_val {
	uint32_t action_port_nh9_wiretap_gen31;
	uint32_t nat_ipv6_w0;
	uint32_t nat_ipv6_w1;
	uint32_t nat_ipv6_w2;
	uint32_t nat_ipv6_w3;
	uint16_t nat_port_le;
	uint16_t l4_csum_delta16;
	uint16_t epoch16;
	uint16_t egress_vlan_tci;
	uint16_t pppoe_sid_le;
	uint16_t stat_pkts16;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt9_ipv6_napt66_val) == 32U, "nnp_sdt9_ipv6_napt66_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_val, action_port_nh9_wiretap_gen31) == 0U, "nnp_sdt9_ipv6_napt66_val.action_port_nh9_wiretap_gen31 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_val, nat_ipv6_w0) == 4U, "nnp_sdt9_ipv6_napt66_val.nat_ipv6_w0 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_val, nat_ipv6_w1) == 8U, "nnp_sdt9_ipv6_napt66_val.nat_ipv6_w1 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_val, nat_ipv6_w2) == 12U, "nnp_sdt9_ipv6_napt66_val.nat_ipv6_w2 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_val, nat_ipv6_w3) == 16U, "nnp_sdt9_ipv6_napt66_val.nat_ipv6_w3 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_val, nat_port_le) == 20U, "nnp_sdt9_ipv6_napt66_val.nat_port_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_val, l4_csum_delta16) == 22U, "nnp_sdt9_ipv6_napt66_val.l4_csum_delta16 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_val, epoch16) == 24U, "nnp_sdt9_ipv6_napt66_val.epoch16 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_val, egress_vlan_tci) == 26U, "nnp_sdt9_ipv6_napt66_val.egress_vlan_tci offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_val, pppoe_sid_le) == 28U, "nnp_sdt9_ipv6_napt66_val.pppoe_sid_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_ipv6_napt66_val, stat_pkts16) == 30U, "nnp_sdt9_ipv6_napt66_val.stat_pkts16 offset mismatch");

/* === SDT 11 (`nnp_sdt11_sqm_dscp` — owner: `sqm`) === */
#define NNP_SDT11_SQM_DSCP_LOGICAL_ID       11U
#define NNP_SDT11_SQM_DSCP_SDT_NO           11U
#define NNP_SDT11_SQM_DSCP_STORAGE_TYPE     1U
#define NNP_SDT11_SQM_DSCP_KEY_BYTES        4U
#define NNP_SDT11_SQM_DSCP_ROW_BYTES        16U
#define NNP_SDT11_SQM_DSCP_ZCAM_TID5        0xffU
#define NNP_SDT11_SQM_DSCP_ZCAM_CELL_MASK5  0x00U
#define NNP_SDT11_SQM_DSCP_BASE_OR_CAP_133  21248U
#define NNP_SDT11_SQM_DSCP_BASE_OR_CAP_132  21248U
#define NNP_SDT11_SQM_DSCP_DEPTH_ENTRIES    64U
#define NNP_SDT11_SQM_DSCP_ABI_HASH64       0x84bd624b444d1789ULL

struct nnp_sdt11_sqm_dscp_key {
	uint32_t dscp6;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt11_sqm_dscp_key) == 4U, "nnp_sdt11_sqm_dscp_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt11_sqm_dscp_key, dscp6) == 0U, "nnp_sdt11_sqm_dscp_key.dscp6 offset mismatch");

struct nnp_sdt11_sqm_dscp_val {
	uint32_t valid_flags_new_dscp;
	uint32_t qid9_and_plcr_meter12;
	uint32_t pon_gem16_and_alt_port;
	uint32_t alt_pon_qid9;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt11_sqm_dscp_val) == 16U, "nnp_sdt11_sqm_dscp_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt11_sqm_dscp_val, valid_flags_new_dscp) == 0U, "nnp_sdt11_sqm_dscp_val.valid_flags_new_dscp offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt11_sqm_dscp_val, qid9_and_plcr_meter12) == 4U, "nnp_sdt11_sqm_dscp_val.qid9_and_plcr_meter12 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt11_sqm_dscp_val, pon_gem16_and_alt_port) == 8U, "nnp_sdt11_sqm_dscp_val.pon_gem16_and_alt_port offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt11_sqm_dscp_val, alt_pon_qid9) == 12U, "nnp_sdt11_sqm_dscp_val.alt_pon_qid9 offset mismatch");

/* === SDT 12 (`nnp_sdt12_woe_sta` — owner: `woe`) === */
#define NNP_SDT12_WOE_STA_LOGICAL_ID       12U
#define NNP_SDT12_WOE_STA_SDT_NO           12U
#define NNP_SDT12_WOE_STA_STORAGE_TYPE     3U
#define NNP_SDT12_WOE_STA_KEY_BYTES        8U
#define NNP_SDT12_WOE_STA_ROW_BYTES        16U
#define NNP_SDT12_WOE_STA_ZCAM_TID5        0x0cU
#define NNP_SDT12_WOE_STA_ZCAM_CELL_MASK5  0x1fU
#define NNP_SDT12_WOE_STA_BASE_OR_CAP_133  512U
#define NNP_SDT12_WOE_STA_BASE_OR_CAP_132  512U
#define NNP_SDT12_WOE_STA_DEPTH_ENTRIES    256U
#define NNP_SDT12_WOE_STA_ABI_HASH64       0xd83b081f065d8890ULL

struct nnp_sdt12_woe_sta_key {
	uint8_t  sta_dmac[6U];
	uint16_t bss_vid12;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt12_woe_sta_key) == 8U, "nnp_sdt12_woe_sta_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt12_woe_sta_key, sta_dmac) == 0U, "nnp_sdt12_woe_sta_key.sta_dmac offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt12_woe_sta_key, bss_vid12) == 6U, "nnp_sdt12_woe_sta_key.bss_vid12 offset mismatch");

struct nnp_sdt12_woe_sta_val {
	uint32_t vport_auth_tid_wcid31;
	uint32_t ba_mask8_bss8_plcr12;
	uint32_t tx_pkts;
	uint32_t reserved_w3;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt12_woe_sta_val) == 16U, "nnp_sdt12_woe_sta_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt12_woe_sta_val, vport_auth_tid_wcid31) == 0U, "nnp_sdt12_woe_sta_val.vport_auth_tid_wcid31 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt12_woe_sta_val, ba_mask8_bss8_plcr12) == 4U, "nnp_sdt12_woe_sta_val.ba_mask8_bss8_plcr12 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt12_woe_sta_val, tx_pkts) == 8U, "nnp_sdt12_woe_sta_val.tx_pkts offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt12_woe_sta_val, reserved_w3) == 12U, "nnp_sdt12_woe_sta_val.reserved_w3 offset mismatch");

/* === SDT 14 (`nnp_sdt14_acl_rule` — owner: `ddos-acl`) === */
#define NNP_SDT14_ACL_RULE_LOGICAL_ID       14U
#define NNP_SDT14_ACL_RULE_SDT_NO           14U
#define NNP_SDT14_ACL_RULE_STORAGE_TYPE     3U
#define NNP_SDT14_ACL_RULE_KEY_BYTES        16U
#define NNP_SDT14_ACL_RULE_ROW_BYTES        16U
#define NNP_SDT14_ACL_RULE_ZCAM_TID5        0x0eU
#define NNP_SDT14_ACL_RULE_ZCAM_CELL_MASK5  0x1fU
#define NNP_SDT14_ACL_RULE_BASE_OR_CAP_133  256U
#define NNP_SDT14_ACL_RULE_BASE_OR_CAP_132  256U
#define NNP_SDT14_ACL_RULE_DEPTH_ENTRIES    256U
#define NNP_SDT14_ACL_RULE_ABI_HASH64       0xae6301aa393afefbULL

struct nnp_sdt14_acl_rule_key {
	uint32_t kw0_sip_or_fold;
	uint32_t kw1_dip_or_fold;
	uint32_t kw2_ports_or_fold;
	uint32_t kw3_port_kind_proto;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt14_acl_rule_key) == 16U, "nnp_sdt14_acl_rule_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt14_acl_rule_key, kw0_sip_or_fold) == 0U, "nnp_sdt14_acl_rule_key.kw0_sip_or_fold offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt14_acl_rule_key, kw1_dip_or_fold) == 4U, "nnp_sdt14_acl_rule_key.kw1_dip_or_fold offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt14_acl_rule_key, kw2_ports_or_fold) == 8U, "nnp_sdt14_acl_rule_key.kw2_ports_or_fold offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt14_acl_rule_key, kw3_port_kind_proto) == 12U, "nnp_sdt14_acl_rule_key.kw3_port_kind_proto offset mismatch");

struct nnp_sdt14_acl_rule_val {
	uint32_t action_remark_plcr31;
	uint32_t dst_port_qid_meter;
	uint32_t acl_punt_tag32;
	uint32_t hit_pkts;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt14_acl_rule_val) == 16U, "nnp_sdt14_acl_rule_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt14_acl_rule_val, action_remark_plcr31) == 0U, "nnp_sdt14_acl_rule_val.action_remark_plcr31 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt14_acl_rule_val, dst_port_qid_meter) == 4U, "nnp_sdt14_acl_rule_val.dst_port_qid_meter offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt14_acl_rule_val, acl_punt_tag32) == 8U, "nnp_sdt14_acl_rule_val.acl_punt_tag32 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt14_acl_rule_val, hit_pkts) == 12U, "nnp_sdt14_acl_rule_val.hit_pkts offset mismatch");

/* === SDT 15 (`nnp_sdt15_fakeip_rss` — owner: `tun-fakeip`) === */
#define NNP_SDT15_FAKEIP_RSS_LOGICAL_ID       15U
#define NNP_SDT15_FAKEIP_RSS_SDT_NO           15U
#define NNP_SDT15_FAKEIP_RSS_STORAGE_TYPE     1U
#define NNP_SDT15_FAKEIP_RSS_KEY_BYTES        4U
#define NNP_SDT15_FAKEIP_RSS_ROW_BYTES        16U
#define NNP_SDT15_FAKEIP_RSS_ZCAM_TID5        0xffU
#define NNP_SDT15_FAKEIP_RSS_ZCAM_CELL_MASK5  0x00U
#define NNP_SDT15_FAKEIP_RSS_BASE_OR_CAP_133  21504U
#define NNP_SDT15_FAKEIP_RSS_BASE_OR_CAP_132  21504U
#define NNP_SDT15_FAKEIP_RSS_DEPTH_ENTRIES    64U
#define NNP_SDT15_FAKEIP_RSS_ABI_HASH64       0x254e3a44c7c17c8cULL

struct nnp_sdt15_fakeip_rss_key {
	uint32_t rss_bucket6;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt15_fakeip_rss_key) == 4U, "nnp_sdt15_fakeip_rss_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt15_fakeip_rss_key, rss_bucket6) == 0U, "nnp_sdt15_fakeip_rss_key.rss_bucket6 offset mismatch");

struct nnp_sdt15_fakeip_rss_val {
	uint32_t valid_and_cpu_qid4;
	uint32_t punt_tag32;
	uint32_t punt_pkts;
	uint32_t reserved_w3;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt15_fakeip_rss_val) == 16U, "nnp_sdt15_fakeip_rss_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt15_fakeip_rss_val, valid_and_cpu_qid4) == 0U, "nnp_sdt15_fakeip_rss_val.valid_and_cpu_qid4 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt15_fakeip_rss_val, punt_tag32) == 4U, "nnp_sdt15_fakeip_rss_val.punt_tag32 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt15_fakeip_rss_val, punt_pkts) == 8U, "nnp_sdt15_fakeip_rss_val.punt_pkts offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt15_fakeip_rss_val, reserved_w3) == 12U, "nnp_sdt15_fakeip_rss_val.reserved_w3 offset mismatch");

/* === SDT 26 (`nnp_sdt26_se_plcr` — owner: `sqm+ddos-acl`) === */
#define NNP_SDT26_SE_PLCR_LOGICAL_ID       26U
#define NNP_SDT26_SE_PLCR_SDT_NO           26U
#define NNP_SDT26_SE_PLCR_STORAGE_TYPE     4U
#define NNP_SDT26_SE_PLCR_KEY_BYTES        4U
#define NNP_SDT26_SE_PLCR_ROW_BYTES        16U
#define NNP_SDT26_SE_PLCR_ZCAM_TID5        0xffU
#define NNP_SDT26_SE_PLCR_ZCAM_CELL_MASK5  0x00U
#define NNP_SDT26_SE_PLCR_BASE_OR_CAP_133  40960U
#define NNP_SDT26_SE_PLCR_BASE_OR_CAP_132  45056U
#define NNP_SDT26_SE_PLCR_DEPTH_ENTRIES    4096U
#define NNP_SDT26_SE_PLCR_ABI_HASH64       0xe225c3e21249c2faULL

struct nnp_sdt26_se_plcr_key {
	uint32_t meter_id12;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt26_se_plcr_key) == 4U, "nnp_sdt26_se_plcr_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt26_se_plcr_key, meter_id12) == 0U, "nnp_sdt26_se_plcr_key.meter_id12 offset mismatch");

struct nnp_sdt26_se_plcr_val {
	uint32_t cir_tokens21;
	uint32_t cbs_bytes24;
	uint32_t pir_tokens21;
	uint32_t pbs_bytes24;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt26_se_plcr_val) == 16U, "nnp_sdt26_se_plcr_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt26_se_plcr_val, cir_tokens21) == 0U, "nnp_sdt26_se_plcr_val.cir_tokens21 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt26_se_plcr_val, cbs_bytes24) == 4U, "nnp_sdt26_se_plcr_val.cbs_bytes24 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt26_se_plcr_val, pir_tokens21) == 8U, "nnp_sdt26_se_plcr_val.pir_tokens21 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt26_se_plcr_val, pbs_bytes24) == 12U, "nnp_sdt26_se_plcr_val.pbs_bytes24 offset mismatch");


/* === Unified WED / Wi-Fi 7 / FTTR Extended Hardware ABI (SDT 13, 16..18) === */

/* Wi-Fi 7 WED `SDT 0` `word1` (`r33`) & `word2` (`r34`) extended hardware capability flags */
#define NNP_NNP_SDT0_W1_WOE_WCID_VFY_EN  (1U << 17)
#define NNP_NNP_SDT0_W1_TUN_DPORT_EN     (1U << 19)
#define NNP_NNP_SDT0_W1_WAN_DL_PIPE_EN   (1U << 20)
#define NNP_NNP_SDT0_W1_L4S_ECN_EN       (1U << 21)
#define NNP_NNP_SDT0_W1_PORT_ISOLATED    (1U << 22)
#define NNP_NNP_SDT0_W1_ISO_GROUP4_SHIFT 23U
#define NNP_NNP_SDT0_W1_ISO_GROUP4_MASK  (0x0fU << 23)
#define NNP_NNP_SDT0_W1_HAIRPIN_SHIFT    27U
#define NNP_NNP_SDT0_W1_HAIRPIN_MASK     (0x03U << 27)
#define NNP_NNP_HAIRPIN_DROP_OR_ISOLATE  0U
#define NNP_NNP_HAIRPIN_PUNT_CPU         1U
#define NNP_NNP_HAIRPIN_HW_FORWARD       2U
#define NNP_NNP_SDT0_W1_FTTR_ROAM_EN     (1U << 29)
#define NNP_NNP_SDT0_W1_UDP6_ZERO_DROP   (1U << 30)
#define NNP_NNP_SDT0_W1_WOE_HW_TXD_EN    (1U << 31)
#define NNP_NNP_SDT0_W2_ROAM_GEN4_SHIFT  16U
#define NNP_NNP_SDT0_W2_ROAM_GEN4_MASK   (0x0fU << 16)
#define NNP_NNP_SDT0_W2_WOE_CHIP_GEN_SHIFT 22U
#define NNP_NNP_SDT0_W2_WOE_CHIP_GEN_MASK  (0x03U << 22)

/* ABI 2.3 31-bit In-Place Wi-Fi 7 MLO Descriptor (`SDT 4.w6 / r38` & `SDT 12.w3 / r35`, 0 extra lookups!) */
#define NNP_WOE_MLO_SEC_WCID12_MASK           0x00000fffU
#define NNP_WOE_MLO_SEC_BAND2_SHIFT           12U
#define NNP_WOE_MLO_SEC_BSS6_SHIFT            14U
#define NNP_WOE_MLO_TID_MASK8_SHIFT           20U
#define NNP_WOE_CHIP_GEN2_SHIFT               28U
#define NNP_WOE_CHIP_GEN_CONNAC2              0U
#define NNP_WOE_CHIP_GEN_CONNAC3              1U
#define NNP_WOE_CHIP_GEN_ATH12K_32B           2U
#define NNP_WOE_MLO_SEC_VALID_BIT             (1U << 30)
#define NNP_WOE_SDT17_W0_VALID                (1U << 31)
#define NNP_WOE_SDT17_W0_AUTHORIZED           (1U << 30)
#define NNP_WOE_SDT17_W0_AP_ISOLATION         (1U << 29)
#define NNP_WOE_SDT17_W0_BRIDGE_PUNT_CPU      (1U << 28)
#define NNP_WOE_SDT17_W0_VID12_SHIFT          6U
#define NNP_WOE_SDT18_SLOT_VALID              (1U << 15)
#define NNP_WOE_SDT18_SLOT_MLO_SHARED         (1U << 14)
#define NNP_WOE_SDT18_SLOT_BYPASS_RRO         (1U << 13)
#define NNP_WOE_SDT18_SLOT_BAID6_MASK         0x003fU

/* `SDT 1` `word0` (`r32`) bridge client-isolation & single-target `mc2uc` flags */
#define NNP_NNP_SDT1_W0_DST_ISOLATED     (1U << 14)
#define NNP_NNP_SDT1_W0_ISO_GROUP4_SHIFT 15U
#define NNP_NNP_SDT1_W0_ISO_GROUP4_MASK  (0x0fU << 15)
#define NNP_NNP_SDT1_W0_IS_MC2UC         (1U << 19)
#define NNP_NNP_SDT1_W0_MC2UC_REWRITE    (1U << 20)

/* `SDT 13` FTTR `UNI 56`, `SDT 16` `TUN_DPORT`, SQM `PLCR 4095`, and Punt Tags */
#define NNP_NNP_FTTR_UNI_PORT            56U
#define NNP_NNP_FTTR_BC_GEM_ID           0x0ffeU
#define NNP_NNP_SDT13_W0_GEM16_MASK      0xffffU
#define NNP_NNP_SDT13_W0_CLIENT_ISOLATED (1U << 16)
#define NNP_NNP_SDT13_W0_ISO_GRP4_SHIFT  17U
#define NNP_NNP_SDT13_W0_ROAM_GEN4_SHIFT 21U
#define NNP_NNP_SDT13_W0_IS_MC2UC        (1U << 25)
#define NNP_NNP_SDT16_VALID_HDR          0x80000001U
#define NNP_NNP_SQM_WAN_DL_PIPE_METER    4095U
#define NNP_NNP_TAG_MCAST_CTRL           0x4d43544cU /* "MCTL" */
#define NNP_NNP_TAG_MCAST_DATA           0x4d434454U /* "MCDT" */
#define NNP_NNP_TAG_FTTR_ROAM            0x46545231U /* "FTR1" */
#define NNP_NNP_TAG_BRIDGE_HAIRPIN       0x42524850U /* "BRHP" */
#define NNP_NNP_TAG_WOE_RX_EXC           0x57525845U /* "WRXE" */

/* === SDT 13 (`nnp_sdt13_fttr_node` — owner: `fttr-uni56`) === */
#define NNP_SDT13_FTTR_NODE_LOGICAL_ID       13U
#define NNP_SDT13_FTTR_NODE_SDT_NO           13U
#define NNP_SDT13_FTTR_NODE_STORAGE_TYPE     3U
#define NNP_SDT13_FTTR_NODE_KEY_BYTES        8U
#define NNP_SDT13_FTTR_NODE_ROW_BYTES        16U
#define NNP_SDT13_FTTR_NODE_ZCAM_TID5        0x0dU
#define NNP_SDT13_FTTR_NODE_ZCAM_CELL_MASK5  0x1fU
#define NNP_SDT13_FTTR_NODE_BASE_OR_CAP_133  128U
#define NNP_SDT13_FTTR_NODE_BASE_OR_CAP_132  128U
#define NNP_SDT13_FTTR_NODE_DEPTH_ENTRIES    256U
#define NNP_SDT13_FTTR_NODE_ABI_HASH64       0xaf7baed6e0c77b34ULL

struct nnp_sdt13_fttr_node_key {
	uint8_t  node_mac[6U];
	uint16_t vid12;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt13_fttr_node_key) == 8U, "nnp_sdt13_fttr_node_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt13_fttr_node_key, node_mac) == 0U, "nnp_sdt13_fttr_node_key.node_mac offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt13_fttr_node_key, vid12) == 6U, "nnp_sdt13_fttr_node_key.vid12 offset mismatch");

struct nnp_sdt13_fttr_node_val {
	uint32_t gem16_iso_roam_flags31;
	uint32_t uc_dmac_be_hi32;
	uint32_t qid3_and_uc_dmac_be_lo16;
	uint32_t expected_in_gem16_and_stats;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt13_fttr_node_val) == 16U, "nnp_sdt13_fttr_node_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt13_fttr_node_val, gem16_iso_roam_flags31) == 0U, "nnp_sdt13_fttr_node_val.gem16_iso_roam_flags31 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt13_fttr_node_val, uc_dmac_be_hi32) == 4U, "nnp_sdt13_fttr_node_val.uc_dmac_be_hi32 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt13_fttr_node_val, qid3_and_uc_dmac_be_lo16) == 8U, "nnp_sdt13_fttr_node_val.qid3_and_uc_dmac_be_lo16 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt13_fttr_node_val, expected_in_gem16_and_stats) == 12U, "nnp_sdt13_fttr_node_val.expected_in_gem16_and_stats offset mismatch");

/* === SDT 16 (`nnp_sdt16_tun_dport_bitmap` — owner: `tun-fakeip`) === */
#define NNP_SDT16_TUN_DPORT_BITMAP_LOGICAL_ID       16U
#define NNP_SDT16_TUN_DPORT_BITMAP_SDT_NO           16U
#define NNP_SDT16_TUN_DPORT_BITMAP_STORAGE_TYPE     1U
#define NNP_SDT16_TUN_DPORT_BITMAP_KEY_BYTES        4U
#define NNP_SDT16_TUN_DPORT_BITMAP_ROW_BYTES        16U
#define NNP_SDT16_TUN_DPORT_BITMAP_ZCAM_TID5        0xffU
#define NNP_SDT16_TUN_DPORT_BITMAP_ZCAM_CELL_MASK5  0x00U
#define NNP_SDT16_TUN_DPORT_BITMAP_BASE_OR_CAP_133  21568U
#define NNP_SDT16_TUN_DPORT_BITMAP_BASE_OR_CAP_132  21568U
#define NNP_SDT16_TUN_DPORT_BITMAP_DEPTH_ENTRIES    2048U
#define NNP_SDT16_TUN_DPORT_BITMAP_ABI_HASH64       0xf0c1022d6685d07eULL

struct nnp_sdt16_tun_dport_bitmap_key {
	uint32_t proto_dport_slice11;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt16_tun_dport_bitmap_key) == 4U, "nnp_sdt16_tun_dport_bitmap_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt16_tun_dport_bitmap_key, proto_dport_slice11) == 0U, "nnp_sdt16_tun_dport_bitmap_key.proto_dport_slice11 offset mismatch");

struct nnp_sdt16_tun_dport_bitmap_val {
	uint32_t valid_hdr32;
	uint32_t allow_ports_lo32;
	uint32_t allow_ports_hi32;
	uint32_t reserved_w3;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt16_tun_dport_bitmap_val) == 16U, "nnp_sdt16_tun_dport_bitmap_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt16_tun_dport_bitmap_val, valid_hdr32) == 0U, "nnp_sdt16_tun_dport_bitmap_val.valid_hdr32 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt16_tun_dport_bitmap_val, allow_ports_lo32) == 4U, "nnp_sdt16_tun_dport_bitmap_val.allow_ports_lo32 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt16_tun_dport_bitmap_val, allow_ports_hi32) == 8U, "nnp_sdt16_tun_dport_bitmap_val.allow_ports_hi32 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt16_tun_dport_bitmap_val, reserved_w3) == 12U, "nnp_sdt16_tun_dport_bitmap_val.reserved_w3 offset mismatch");

/* === SDT 17 (`nnp_sdt17_woe_wcid_ctx` — owner: `woe-rx-stage1`) === */
#define NNP_SDT17_WOE_WCID_CTX_LOGICAL_ID       17U
#define NNP_SDT17_WOE_WCID_CTX_SDT_NO           17U
#define NNP_SDT17_WOE_WCID_CTX_STORAGE_TYPE     1U
#define NNP_SDT17_WOE_WCID_CTX_KEY_BYTES        4U
#define NNP_SDT17_WOE_WCID_CTX_ROW_BYTES        16U
#define NNP_SDT17_WOE_WCID_CTX_ZCAM_TID5        0xffU
#define NNP_SDT17_WOE_WCID_CTX_ZCAM_CELL_MASK5  0x00U
#define NNP_SDT17_WOE_WCID_CTX_BASE_OR_CAP_133  23616U
#define NNP_SDT17_WOE_WCID_CTX_BASE_OR_CAP_132  23616U
#define NNP_SDT17_WOE_WCID_CTX_DEPTH_ENTRIES    4096U
#define NNP_SDT17_WOE_WCID_CTX_ABI_HASH64       0x3e51d51f551b6878ULL

struct nnp_sdt17_woe_wcid_ctx_key {
	uint32_t wcid12;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt17_woe_wcid_ctx_key) == 4U, "nnp_sdt17_woe_wcid_ctx_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt17_woe_wcid_ctx_key, wcid12) == 0U, "nnp_sdt17_woe_wcid_ctx_key.wcid12 offset mismatch");

struct nnp_sdt17_woe_wcid_ctx_val {
	uint32_t valid_auth_iso_mld_vid_vport32;
	uint32_t bss8_gen2_band2_plcr12_bamask8;
	uint32_t rx_fast_pkts32;
	uint32_t peer_mac_lo32;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt17_woe_wcid_ctx_val) == 16U, "nnp_sdt17_woe_wcid_ctx_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt17_woe_wcid_ctx_val, valid_auth_iso_mld_vid_vport32) == 0U, "nnp_sdt17_woe_wcid_ctx_val.valid_auth_iso_mld_vid_vport32 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt17_woe_wcid_ctx_val, bss8_gen2_band2_plcr12_bamask8) == 4U, "nnp_sdt17_woe_wcid_ctx_val.bss8_gen2_band2_plcr12_bamask8 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt17_woe_wcid_ctx_val, rx_fast_pkts32) == 8U, "nnp_sdt17_woe_wcid_ctx_val.rx_fast_pkts32 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt17_woe_wcid_ctx_val, peer_mac_lo32) == 12U, "nnp_sdt17_woe_wcid_ctx_val.peer_mac_lo32 offset mismatch");

/* === SDT 18 (`nnp_sdt18_woe_rx_ba_map` — owner: `woe-rx-reord`) === */
#define NNP_SDT18_WOE_RX_BA_MAP_LOGICAL_ID       18U
#define NNP_SDT18_WOE_RX_BA_MAP_SDT_NO           18U
#define NNP_SDT18_WOE_RX_BA_MAP_STORAGE_TYPE     1U
#define NNP_SDT18_WOE_RX_BA_MAP_KEY_BYTES        4U
#define NNP_SDT18_WOE_RX_BA_MAP_ROW_BYTES        16U
#define NNP_SDT18_WOE_RX_BA_MAP_ZCAM_TID5        0xffU
#define NNP_SDT18_WOE_RX_BA_MAP_ZCAM_CELL_MASK5  0x00U
#define NNP_SDT18_WOE_RX_BA_MAP_BASE_OR_CAP_133  27712U
#define NNP_SDT18_WOE_RX_BA_MAP_BASE_OR_CAP_132  27712U
#define NNP_SDT18_WOE_RX_BA_MAP_DEPTH_ENTRIES    4096U
#define NNP_SDT18_WOE_RX_BA_MAP_ABI_HASH64       0x20e9a53b7cecb872ULL

struct nnp_sdt18_woe_rx_ba_map_key {
	uint32_t link_wcid12;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt18_woe_rx_ba_map_key) == 4U, "nnp_sdt18_woe_rx_ba_map_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt18_woe_rx_ba_map_key, link_wcid12) == 0U, "nnp_sdt18_woe_rx_ba_map_key.link_wcid12 offset mismatch");

struct nnp_sdt18_woe_rx_ba_map_val {
	uint32_t tid0_tid1_ba_map32;
	uint32_t tid2_tid3_ba_map32;
	uint32_t tid4_tid5_ba_map32;
	uint32_t tid6_tid7_ba_map32;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt18_woe_rx_ba_map_val) == 16U, "nnp_sdt18_woe_rx_ba_map_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt18_woe_rx_ba_map_val, tid0_tid1_ba_map32) == 0U, "nnp_sdt18_woe_rx_ba_map_val.tid0_tid1_ba_map32 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt18_woe_rx_ba_map_val, tid2_tid3_ba_map32) == 4U, "nnp_sdt18_woe_rx_ba_map_val.tid2_tid3_ba_map32 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt18_woe_rx_ba_map_val, tid4_tid5_ba_map32) == 8U, "nnp_sdt18_woe_rx_ba_map_val.tid4_tid5_ba_map32 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt18_woe_rx_ba_map_val, tid6_tid7_ba_map32) == 12U, "nnp_sdt18_woe_rx_ba_map_val.tid6_tid7_ba_map32 offset mismatch");


/* === Unified NAT46 / NAT64 / 4in6 Extended Hardware ABI (SDT 10, 19) === */

#define NNP_XLATE_SCHEMA_BUNDLE_VER        0x00020400U
#define NNP_XLATE_ABI_MAJOR                2U
#define NNP_XLATE_ABI_MINOR                4U
#define NNP_XLATE_TOTAL_ZCAM_QUOTA_133     5119U
#define NNP_XLATE_TOTAL_ZCAM_QUOTA_132     4095U
#define NNP_XLATE_ZCAM_MASK5_133           0x1fU /* 20-way 5,120 physical cells */
#define NNP_XLATE_ZCAM_MASK5_132           0x0fU /* 16-way 4,096 physical cells */

/* `SDT 0` `word2` zero-collision port enable flags (`FG-NAT46-15` + unified ABI 2.4) */
#define NNP_XLATE_SDT0_W2_XLATE46_EN       (1U << 24)
#define NNP_XLATE_SDT0_W2_XLATE64_EN       (1U << 25)
#define NNP_XLATE_SDT0_W2_TNL_RSS_EN       (1U << 26)

/* Flow `word0` (`r32`) cross-family / 4in6 flags preserving `BIT(30) == SW_VALID` & `BIT(31) == 0` (`FG-NAT46-18`) */
#define NNP_FLOW_W0_XLATE_AF               (1U << 28)
#define NNP_FLOW_W0_XLATE_DIR_NAT64        (1U << 29) /* 0=Stateless NAT46(CLAT/SIIT/MAP-T), 1=Stateful NAT64; when BIT(28)==0 on SDT10: 4in6 encap */
#define NNP_FLOW_W0_4IN6_ENCAP             (1U << 29) /* SDT 10: BIT(28)==0 && BIT(29)==1 -> DS-Lite / MAP-E 4in6 IPv6 encap */
#define NNP_SDT10_4IN6_SNAT_FLAG           (1U << 11) /* SDT 10 4in6: rewrite inner IPv4 src/sport (MAP-E) */
#define NNP_SDT19_TNL_4IN6_PEER_LOGICAL_ID 19U
#define NNP_SDT19_TNL_4IN6_PEER_SDT_NO     19U
#define NNP_SDT19_TNL_4IN6_PEER_BASE_BLK   31808U
#define NNP_SDT19_TNL_4IN6_PEER_DEPTH      128U       /* 64 tunnels x 2 rows (even=outer_src6, odd=outer_dst6) */
#define NNP_SDT19_TNL_4IN6_PEER_ABI_HASH64 0x6e1fe677c4d40c32ULL
#define NNP_SDT23_SOE_TNL_LOGICAL_ID       23U
#define NNP_SDT23_SOE_TNL_SDT_NO           23U
#define NNP_SDT23_SOE_TNL_BASE_BLK         31936U
#define NNP_SDT23_SOE_TNL_DEPTH            512U       /* 512 protocol-agnostic SOE tunnel rows (16B each) */
#define NNP_SDT23_SOE_TNL_ABI_HASH64       0x50e20a7b3c4d91f0ULL
#define NNP_FLOW_W0_CLEAR_DF               (1U << 11) /* SDT 9 6->4 RFC 7915 s5.1 <=1280B clear-DF mode (D2) */
#define NNP_SDT10_W0_P96_MODE_SHIFT        11U        /* bits[12:11] inline Prefix96 mode (D3) */
#define NNP_SDT10_W0_P96_MODE_MASK         (0x3U << 11)
#define NNP_P96_MODE_WKP_64FF9B            0U /* 64:ff9b::/96 (RFC 6052) */
#define NNP_P96_MODE_LOCAL_64FF9B_1        1U /* 64:ff9b:1::/96 (RFC 8215) */
#define NNP_P96_MODE_CARRIER_46            2U /* /46::/96 NSP in {w7[31:18], w6} + full 128b local_v6 */
#define NNP_P96_MODE_FULL_78_96            3U /* /78::/96 NSP in {w7[31:18], w6, w4} + /96 CLAT in w1..w3 */
#define NNP_XLATE_W7_AGE18_ZERO_MASK       0x0003ffffU /* MUST be 0 for SMMU0 18-bit HW aging (FG-LS-19) */
#define NNP_XLATE_W7_HI14_SHIFT            18U

/* === SDT 10 (`nnp_sdt10_xlate46_flow` — owner: `nat46+nat64`) === */
#define NNP_SDT10_XLATE46_FLOW_LOGICAL_ID       10U
#define NNP_SDT10_XLATE46_FLOW_SDT_NO           10U
#define NNP_SDT10_XLATE46_FLOW_STORAGE_TYPE     3U
#define NNP_SDT10_XLATE46_FLOW_KEY_BYTES        16U
#define NNP_SDT10_XLATE46_FLOW_ROW_BYTES        32U
#define NNP_SDT10_XLATE46_FLOW_ZCAM_TID5        0x0aU
#define NNP_SDT10_XLATE46_FLOW_ZCAM_CELL_MASK5_133 0x1fU
#define NNP_SDT10_XLATE46_FLOW_ZCAM_CELL_MASK5_132 0x0fU
#define NNP_SDT10_XLATE46_FLOW_BASE_OR_CAP_133  512U
#define NNP_SDT10_XLATE46_FLOW_BASE_OR_CAP_132  256U
#define NNP_SDT10_XLATE46_FLOW_DEPTH_ENTRIES    256U
#define NNP_SDT10_XLATE46_FLOW_ABI_HASH64       0x53d8790d572a44aaULL

struct nnp_sdt10_xlate46_flow_key {
	uint32_t src_ip_le;
	uint32_t dst_ip_le;
	uint16_t dport_le;
	uint16_t sport_le;
	uint8_t  proto;
	uint8_t  pad_k0;
	uint16_t ingress_vid;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt10_xlate46_flow_key) == 16U, "nnp_sdt10_xlate46_flow_key size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt10_xlate46_flow_key, src_ip_le) == 0U, "nnp_sdt10_xlate46_flow_key.src_ip_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt10_xlate46_flow_key, dst_ip_le) == 4U, "nnp_sdt10_xlate46_flow_key.dst_ip_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt10_xlate46_flow_key, dport_le) == 8U, "nnp_sdt10_xlate46_flow_key.dport_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt10_xlate46_flow_key, sport_le) == 10U, "nnp_sdt10_xlate46_flow_key.sport_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt10_xlate46_flow_key, proto) == 12U, "nnp_sdt10_xlate46_flow_key.proto offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt10_xlate46_flow_key, pad_k0) == 13U, "nnp_sdt10_xlate46_flow_key.pad_k0 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt10_xlate46_flow_key, ingress_vid) == 14U, "nnp_sdt10_xlate46_flow_key.ingress_vid offset mismatch");

struct nnp_sdt10_xlate46_flow_val {
	uint32_t action_nh9_p96_dir_gen31;
	uint32_t local_v6_w0;
	uint32_t local_v6_w1;
	uint32_t local_v6_w2;
	uint32_t local_v6_w3;
	uint16_t xlat_port_le;
	uint16_t l4_csum_delta16;
	uint32_t nsp_p96_w0_or_w1;
	uint32_t nsp_hi14_and_age18_zero;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt10_xlate46_flow_val) == 32U, "nnp_sdt10_xlate46_flow_val size mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt10_xlate46_flow_val, action_nh9_p96_dir_gen31) == 0U, "nnp_sdt10_xlate46_flow_val.action_nh9_p96_dir_gen31 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt10_xlate46_flow_val, local_v6_w0) == 4U, "nnp_sdt10_xlate46_flow_val.local_v6_w0 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt10_xlate46_flow_val, local_v6_w1) == 8U, "nnp_sdt10_xlate46_flow_val.local_v6_w1 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt10_xlate46_flow_val, local_v6_w2) == 12U, "nnp_sdt10_xlate46_flow_val.local_v6_w2 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt10_xlate46_flow_val, local_v6_w3) == 16U, "nnp_sdt10_xlate46_flow_val.local_v6_w3 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt10_xlate46_flow_val, xlat_port_le) == 20U, "nnp_sdt10_xlate46_flow_val.xlat_port_le offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt10_xlate46_flow_val, l4_csum_delta16) == 22U, "nnp_sdt10_xlate46_flow_val.l4_csum_delta16 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt10_xlate46_flow_val, nsp_p96_w0_or_w1) == 24U, "nnp_sdt10_xlate46_flow_val.nsp_p96_w0_or_w1 offset mismatch");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt10_xlate46_flow_val, nsp_hi14_and_age18_zero) == 28U, "nnp_sdt10_xlate46_flow_val.nsp_hi14_and_age18_zero offset mismatch");

NNP_STATIC_ASSERT(1U + sizeof(struct nnp_sdt10_xlate46_flow_key) + sizeof(struct nnp_sdt10_xlate46_flow_val) == 49U, "SDT 10 49B <= 64B ZCAM cell");

/* `SDT 9` 6->4 Cross-Family Value Overlay (`w0[28] == NNP_FLOW_W0_XLATE_AF == 1`, `1 + 28 + 32 = 61B <= 64B`) */
struct nnp_sdt9_xlate64_val {
	uint32_t action_nh9_df_dir_gen31;
	uint32_t new_v4_sip_le;
	uint32_t new_v4_dip_le;
	uint16_t k_fixed_l3_sum16;
	uint16_t ip_id_seed16;
	uint32_t sip6_verify_low32;
	uint16_t xlat_port_le;
	uint16_t l4_csum_delta16;
	uint16_t reserved_mtu0;
	uint16_t epoch16;
	uint32_t pair_slot14_and_age18_zero;
};
NNP_STATIC_ASSERT(sizeof(struct nnp_sdt9_xlate64_val) == 32U, "SDT 9 xlate64 32B val");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_xlate64_val, xlat_port_le) == 20U, "SDT 9 xlat_port_le aligned with NAPT66");
NNP_STATIC_ASSERT(offsetof(struct nnp_sdt9_xlate64_val, l4_csum_delta16) == 22U, "SDT 9 l4_csum_delta16 aligned with NAPT66");


struct nnp_abi_table_spec {
	uint16_t logical_table_id;
	uint8_t  hw_sdt_no;
	uint8_t  storage_type;
	uint8_t  key_bytes;
	uint8_t  row_bytes;
	uint8_t  zcam_tid5;
	uint8_t  zcam_cell_mask5_133;
	uint8_t  zcam_cell_mask5_132;
	uint32_t base_or_cap_133;
	uint32_t base_or_cap_132;
	uint32_t depth_entries;
	uint64_t c11_abi_hash64;
};

#define NNP_CANONICAL_TABLE_COUNT 22U
static const struct nnp_abi_table_spec NNP_CANONICAL_TABLES[NNP_CANONICAL_TABLE_COUNT] = {
	{ 0U, 0U, 1U, 4U, 16U, 0xffU, 0x00U, 0x00U, 20480U, 20480U, 64U, 0x5b3ff7494418a5dcULL },
	{ 1U, 1U, 3U, 8U, 16U, 0x01U, 0x1fU, 0x0fU, 1024U, 1024U, 256U, 0xe6f606d887b2133eULL },
	{ 2U, 2U, 3U, 16U, 32U, 0x02U, 0x1fU, 0x0fU, 1408U, 1024U, 256U, 0x9d473c1cabd9c093ULL },
	{ 3U, 3U, 3U, 40U, 16U, 0x03U, 0x1fU, 0x0fU, 256U, 128U, 256U, 0xbabb0e1ad87928e0ULL },
	{ 4U, 4U, 3U, 4U, 32U, 0x04U, 0x1fU, 0x0fU, 511U, 511U, 256U, 0x6c33d985bcdc36deULL },
	{ 5U, 5U, 3U, 8U, 16U, 0x05U, 0x1fU, 0x0fU, 64U, 64U, 256U, 0x45813d64a2ec3e47ULL },
	{ 6U, 6U, 3U, 16U, 32U, 0x06U, 0x1fU, 0x0fU, 128U, 128U, 256U, 0x8f2bb784e0113dc3ULL },
	{ 7U, 7U, 1U, 4U, 16U, 0xffU, 0x00U, 0x00U, 20736U, 20736U, 256U, 0x60a4de5042e7f8f8ULL },
	{ 8U, 8U, 3U, 16U, 16U, 0x08U, 0x1fU, 0x0fU, 64U, 64U, 256U, 0x7b5db01fe33435b1ULL },
	{ 9U, 9U, 3U, 28U, 32U, 0x09U, 0x1fU, 0x0fU, 512U, 128U, 256U, 0xaaf4d71177d343eaULL },
	{ 10U, 10U, 3U, 16U, 32U, 0x0aU, 0x1fU, 0x0fU, 256U, 128U, 256U, 0x53d8790d572a44aaULL },
	{ 11U, 11U, 1U, 4U, 16U, 0xffU, 0x00U, 0x00U, 21248U, 21248U, 64U, 0x84bd624b444d1789ULL },
	{ 12U, 12U, 3U, 8U, 16U, 0x0cU, 0x1fU, 0x0fU, 512U, 512U, 256U, 0xd83b081f065d8890ULL },
	{ 13U, 13U, 3U, 8U, 16U, 0x0dU, 0x1fU, 0x0fU, 128U, 128U, 256U, 0xaf7baed6e0c77b34ULL },
	{ 14U, 14U, 3U, 16U, 16U, 0x0eU, 0x1fU, 0x0fU, 256U, 256U, 256U, 0xae6301aa393afefbULL },
	{ 15U, 15U, 1U, 4U, 16U, 0xffU, 0x00U, 0x00U, 21504U, 21504U, 64U, 0x254e3a44c7c17c8cULL },
	{ 16U, 16U, 1U, 4U, 16U, 0xffU, 0x00U, 0x00U, 21568U, 21568U, 2048U, 0xf0c1022d6685d07eULL },
	{ 17U, 17U, 1U, 4U, 16U, 0xffU, 0x00U, 0x00U, 23616U, 23616U, 4096U, 0x3e51d51f551b6878ULL },
	{ 18U, 18U, 1U, 4U, 16U, 0xffU, 0x00U, 0x00U, 27712U, 27712U, 4096U, 0x20e9a53b7cecb872ULL },
	{ 19U, 19U, 1U, 4U, 16U, 0xffU, 0x00U, 0x00U, 31808U, 31808U, 128U, 0x6e1fe677c4d40c32ULL },
	{ 23U, 23U, 1U, 4U, 16U, 0xffU, 0x00U, 0x00U, 31936U, 31936U, 512U, 0x50e20a7b3c4d91f0ULL },
	{ 26U, 26U, 4U, 4U, 16U, 0xffU, 0x00U, 0x00U, 40960U, 45056U, 4096U, 0xe225c3e21249c2faULL },
};


static const uint8_t NNP_C11_ABI_HEADER_SHA256[32] = {
	0x33U, 0xfbU, 0x4cU, 0x67U, 0x79U, 0xa0U, 0x8bU, 0xfcU,
	0x68U, 0x1fU, 0xddU, 0x9bU, 0xd3U, 0xcbU, 0xe1U, 0xcfU,
	0x63U, 0x53U, 0x29U, 0xa3U, 0xb3U, 0x18U, 0xb9U, 0xebU,
	0x19U, 0x01U, 0xf0U, 0x8bU, 0x3cU, 0x09U, 0xa7U, 0x99U
};

#endif /* NNP_GENERATED_HW_ABI_H */

/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * nnp_drv_core.h — ZWRT NNP Minimal 4-Interface Decoupled Driver Core
 * (`nnp` V2, Zero Dynamic Relocator / Zero Anchor / Zero Drain).
 *
 * Implements the 4-Interface Architecture:
 *   1. `PipelineManifest` ("NNV2") Read-Only Firmware & SDT Auto-Binding (with V1 "NNBM"
 *      auto-detection returning `-EAGAIN` for 1-click A/B rollback safety);
 *   2. `SDT0` ERAM `word0[23:0]` Transactional Atomic `feature_mask` Hot-Switch (`word1..3`
 *      preserved + reverse-word `0x48024 + 4*(3-i)` SMMU0 readback check + multi-port
 *      dry-run precheck & `-EIO` reverse rollback, 0 IRAM writes, 0 drops);
 *   3. Single-Source `nnp_abi.h` Zero-Drift Schema & Provenance Lock;
 *   4. Strict 3-Subsystem Isolation (`nnp_pon_ctx`, `nnp_flow_offload` + M3 Dual-Stack /
 *      ACL / DDoS / SQM / 344.064 MHz PLCR, `nnp_netdev`).
 *
 * Every function strictly `< 512B` AArch64 stack frame (`-Wframe-larger-than=512`).
 */
#ifndef NNP_DRV_CORE_H
#define NNP_DRV_CORE_H

#include "nnp_zcam5120.h"

#define NNP_V1_LEGACY_NNBM_MAGIC_LE       0x4d424e4eU /* "NNBM" V1 rollback baseline */
#define NNP_PON_TOP_RST_RELEASE        0x007fffffU /* FG-142: 0x240000 |= 0x7fffff */
#define NNP_PON_SERDES_REG_0XE4        0x000000e4U
#define NNP_PON_SERDES_BIT_LOS         (1U << 0)   /* FG-142: BIT(0) == 1 -> LOS */
#define NNP_PON_SERDES_BIT_CDR         (1U << 1)   /* FG-142: BIT(1) == 1 -> CDR locked */
#define NNP_PON_MAX_UAPI_FLOWS         16U
#define NNP_PON_DEFAULT_OMCC_GEM_ID    0x03ffU     /* ITU-T G.987.3 OMCC Port-ID 1023 */
#define NNP_PON_DEFAULT_OMCC_USCH_QID  7U          /* High-priority OMCI management QID */
#define NNP_SDT0_W1_FLAG_NAT66_MODE    (1U << 0)   /* port_flags_qid16[0] = SDT0.word1[16] */
#define NNP_SDT0_W1_FLAG_SQM_DSCP_EN   (1U << 2)   /* port_flags_qid16[2] = SDT0.word1[18] */
/* ABI 2.2 `SDT 0` `port_flags_qid16` (`word1 >> 16`) bits */
#define NNP_SDT0_W1_FLAG_TUN_DPORT_EN   (1U << 3)  /* word1[19] */
#define NNP_SDT0_W1_FLAG_WAN_DL_PIPE_EN (1U << 4)  /* word1[20] */
#define NNP_SDT0_W1_FLAG_L4S_ECN_EN     (1U << 5)  /* word1[21] */
#define NNP_SDT0_W1_FLAG_PORT_ISOLATED  (1U << 6)  /* word1[22] */
#define NNP_SDT0_W1_FLAG_ISO_GRP4_SHIFT 7U         /* word1[26:23] */
#define NNP_SDT0_W1_FLAG_ISO_GRP4_MASK  (0x0fU << 7)
#define NNP_SDT0_W1_FLAG_HAIRPIN_SHIFT  11U        /* word1[28:27] */
#define NNP_SDT0_W1_FLAG_HAIRPIN_MASK   (0x03U << 11)
#define NNP_SDT0_W1_FLAG_FTTR_ROAM_EN   (1U << 13) /* word1[29] */
#define NNP_SDT0_W1_FLAG_UDP6_ZERO_DROP (1U << 14) /* word1[30] */
#define NNP_XLATE_SDT0_W2_XLATE_MASK    \
	(NNP_FW_BF_SDT0_W2_XLATE46_EN_MASK | NNP_FW_BF_SDT0_W2_XLATE64_EN_MASK)
#define NNP_XLATE_SDT0_W2_L2_BRIDGE_EN  NNP_FW_BF_SDT0_W2_L2_BRIDGE_EN_MASK /* SDT0.word2[27]: L3-miss L2 bridge */
#define NNP_XLATE_SDT0_W2_L2_NON_IP_DENY NNP_FW_BF_SDT0_W2_L2_NON_IP_DENY_MASK /* SDT0.word2[28]: unbridged non-IP punt */
#define NNP_XLATE_SDT0_W2_COMP_LAN_0703  NNP_FW_BF_SDT0_W2_COMP_LAN_0703_MASK /* SDT0.word2[29]: companion 0x0703 L2 bridge */
#define NNP_XLATE_SDT0_W2_FTTR_PHYS_PORT_SHIFT NNP_FW_BF_SDT0_W2_FTTR_PHYS_PORT_LSB
#define NNP_XLATE_SDT0_W2_FTTR_PHYS_PORT_MASK  NNP_FW_BF_SDT0_W2_FTTR_PHYS_PORT_MASK
#define NNP_XLATE_SDT0_W2_FTTR_COMPANION_0702  NNP_FW_BF_SDT0_W2_FTTR_COMPANION_0702_MASK /* SDT0.word2[31]: companion 0x0702 FTTR */

#define NNP_NNP_DROP_REASON_BRIDGE_ISO     NNP_FW_DROP_REASON_BRIDGE_ISO
#define NNP_NNP_DROP_REASON_UDP6_ZERO_CSUM NNP_FW_DROP_REASON_UDP6_ZERO_CSUM

enum nnp_fw_image_kind {
	NNP_FW_KIND_UNKNOWN        = 0,
	NNP_FW_KIND_FUSED_V2       = 1, /* Static LTO "NNV2" image */
	NNP_FW_KIND_LEGACY_V1_NNBM = 2, /* V1 "NNBM" control/rollback baseline */
};

/* Abstract hardware MMIO / indirect-table callbacks (real kernel MMIO or C11 ASan twin) */
struct nnp_hw_ops {
	/*
	 * Invoked ONLY AFTER Part A/B/C + `0x0305` IRAM feature-gate pre-flight
	 * checks succeed, right before hardware IRAM/SPA/SDT reprogramming begins.
	 */
	void (*pre_hw_reload)(void *hw_ctx);
	int (*iram_write64)(void *hw_ctx, uint16_t pc, uint64_t word59);
	/* Flush & readback-verify any partial 4-slot IRAM staging cluster (`CP-W1->W2-M6-01b`) */
	int (*iram_flush)(void *hw_ctx);
	/* Legacy unindexed SPA callback (NEVER receives SKIP/VERSION framing!) */
	int (*spa_write32)(void *hw_ctx, uint32_t tag, uint32_t val);
	/* Indexed SPA callback (`entry_idx` in `0..63` DUP/PF or `0..511` PKT_TYPE) */
	int (*spa_write_entry)(void *hw_ctx, uint32_t tag, uint16_t entry_idx,
			       uint32_t val);
	int (*sdt_bind_eram)(void *hw_ctx, uint8_t hw_sdt_no,
			     uint32_t base_blk16, uint32_t depth,
			     uint8_t row_bytes);
	int (*sdt_bind_zcam)(void *hw_ctx, uint8_t hw_sdt_no,
			     uint8_t zcam_tid5, uint8_t key_bytes,
			     uint8_t row_bytes);
	int (*plcr_init_sdt26)(void *hw_ctx, uint32_t base_blk, uint32_t depth);
	int (*plcr_write_meter16)(void *hw_ctx, uint32_t base_blk,
				  uint16_t meter_id12, const uint8_t row16[16]);
	/*
	 * Two-stage SE PLCR callbacks (ZX279133/ZX279132 native silicon):
	 *   Stage 1: 128 shared rate profiles (`pid7` in `0..127`)
	 *   Stage 2: 4096 independent meter bindings (`meter_id12` in `0..4095`)
	 * When both are wired, `nnp_drv_core` manages a reference-counted,
	 * deduplicated 128-profile pool across all 4096 meters with zero
	 * mod-128 collision and <=128-write live PLL/OC recalibration.
	 */
	int (*plcr_write_profile16)(void *hw_ctx, uint32_t base_blk,
				    uint8_t pid7, const uint8_t row16[16]);
	int (*plcr_bind_meter)(void *hw_ctx, uint32_t base_blk,
			       uint16_t meter_id12, uint8_t pid7, bool enable);
	int (*eram_write_row16)(void *hw_ctx, uint32_t base_blk16,
				uint32_t index, const uint8_t row16[16]);
	/*
	 * SMMU0 reverse-word readback (`0x48024 + 4*(3-i)` -> reconstructs `row16`
	 * so driver verifies silicon latched all 128 bits without tear!).
	 */
	int (*eram_read_row16_rev)(void *hw_ctx, uint32_t base_blk16,
				   uint32_t index, uint8_t out_row16[16]);
	nnp_zcam_hw_write_fn zcam_write_entry;

	/* Subsystem A (`nnp_pon_ctx`) FG-142 strictly ordered hardware hooks */
	int (*pon_clk_enable)(void *hw_ctx);
	int (*pon_top_rst_release_240000)(void *hw_ctx, uint32_t mask23);
	int (*pon_xgmac_init_58000)(void *hw_ctx);
};

/* Subsystem A: Isolated XG-PON / BOSA / SerDes / XGMAC / GEM UAPI state */
struct nnp_pon_uapi_flow {
	uint8_t  valid;
	uint8_t  pad0;
	uint16_t outer_vid12; /* 0 = untagged default BEARER, 1..4094 = VLAN service */
	uint16_t gem_id16;
	uint16_t usch_qid9;   /* ((tcont << 3) | qid) & 0x01ff */
};

struct nnp_pon_subsys {
	char     ifname[8];   /* FG-142: fixed "pon" */
	bool     present_in_fw;
	bool     pon_clk_enabled;
	uint32_t top_rst_240000_mask;
	bool     xgmac_58000_ready;
	bool     serdes_los;
	bool     serdes_cdr_locked;
	uint16_t omcc_gem_id16;   /* Default 0x03ff (1023) per ITU-T G.987.3 */
	uint16_t omcc_usch_qid9;  /* Default 7 (management high priority) */
	uint64_t netdev_features; /* NETIF_F_HW_TC set, NETIF_F_*_CSUM cleared! */
	uint32_t omci_tx_cnt;
	uint32_t eth_tx_cnt;
	uint32_t axi_guard_blocks;
	struct nnp_pon_uapi_flow uapi_flows[NNP_PON_MAX_UAPI_FLOWS];
};

/* Subsystem C: Isolated IDM Netdev RX/TX Metadata & Feature State */
struct nnp_netdev_subsys {
	uint64_t lan_features; /* FG-139: NETIF_F_{IP,IPV6,HW}_CSUM forcibly stripped */
	uint64_t rx_packets;
	uint64_t tx_packets;
	uint64_t rx_cpu_punts;
};

#define NNP_PLCR_PROFILE_SLOTS     128U

struct nnp_plcr_meter_shadow {
	uint8_t  active;
	uint8_t  pad0;
	uint16_t refcnt;
	uint16_t meter_id12;
	uint16_t pad1;
	uint32_t cir_kbps;
	uint32_t cbs_bytes;
	uint32_t pir_kbps;
	uint32_t pbs_bytes;
};

/* Top-Level Minimal V2 Driver Instance (heap/kzalloc allocated; 0 dynamic relocators!) */
struct nnp_driver {
	uint16_t expected_chip_id; /* 0x9133 or 0x9132 */
	uint8_t  pon_hw_port;      /* 6 on SG350H (primary=5); 0 on G7615 (primary=6) */
	uint64_t plcr_clk_hz;      /* Live SE PLCR tick clock Hz (#616 / p1376 OC) */
	bool     fw_loaded;
	bool     is_probe_mode;
	bool     forbid_probe_fw;
	uint8_t  ddos_reason_dirty[32];
	uint64_t sqm_dscp_dirty64;
	uint64_t fakeip_rss_dirty64;
	uint32_t iram_writes_boot;
	uint32_t iram_writes_runtime; /* MUST remain 0 across all feature/flow ops! */
	uint32_t sdt0_toggle_commits;
	uint32_t acl_rules_installed;
	uint32_t ddos_reasons_configured;
	uint32_t sqm_dscp_configured;
	uint32_t plcr_meters_configured;
	uint32_t l2_fdb_installed;
	uint32_t pppoe_sess_installed;
	uint32_t vxlan_teps_installed;
	uint32_t wiretap_rules_installed;
	uint32_t woe_stas_installed;
	uint32_t fakeip_rss_configured;
	uint32_t fttr_nodes_installed;
	uint32_t tun_dport_slices_configured;
	uint32_t tun_dport_fallback_noop;
	uint32_t fdb_lru_evictions;
	bool     wan_dl_pipe_enabled;
	uint64_t tun_dport_dirty[32];
	uint64_t sdts_bound_lo;
	uint64_t sdts_bound_hi;

	struct nnp_hw_ops hw_ops;
	void *hw_ctx;

	/* Interface 1: Active & Pre-Flight Staging `PipelineManifest` (heap, 0B stack!) */
	struct nnp_parsed_manifest manifest;
	struct nnp_parsed_manifest staging_manifest;
	/* Interface 2: 64-port 128-bit `SDT0` shadow (`word0`-only RMW) */
	struct nnp_sdt0_shadow_mgr sdt0_mgr;
	/* `SDT 15` 64-entry FakeIP ERAM RSS shadow (in heap struct, 0B stack!) */
	uint8_t  fakeip_rss_shadow[64][16];
	/* `SDT 16` 2,048-entry `TUN_DPORT` ERAM shadow (32 KiB in heap struct, 0B stack!) */
	uint8_t  tun_dport_shadow[2048][16];
	/* `SDT 26` 128-profile SE PLCR shadow for live PLL / OC recalibration (0B stack!) */
	struct nnp_plcr_meter_shadow plcr_shadow[NNP_PLCR_PROFILE_SLOTS];
	/* Per-meter bound profile index + 1 (`0` = inactive, `1..128` = `pid + 1`) */
	uint8_t  plcr_meter_pid_p1[NNP_PLCR_MAX_DEPTH];
	/* Interface 4B (`nnp_flow_offload`): Unified 5,120-cell 20-Way + Cuckoo MBB ledger */
	struct nnp_zcam5120_ledger zcam_ledger;
	/* Interface 4A (`nnp_pon_ctx`): Isolated XG-PON subsystem */
	struct nnp_pon_subsys pon;
	/* Interface 4C (`nnp_netdev`): Isolated IDM Netdev subsystem */
	struct nnp_netdev_subsys netdev;
};

/* M4 C11 12-Module `<= 1` ERAM + `<= 2` ZCAM Fastpath & Subsystem Twin I/O */
struct nnp_sim_pkt_in {
	uint8_t  in_port6;
	bool     has_in_vlan;
	uint16_t in_vid12;
	bool     has_in_pppoe;
	bool     is_ipv4;
	bool     is_ipv6;
	bool     prefer_woe_l2; /* Non-IP bridged frame targeting `SDT 12` WOE STA */
	uint8_t  proto;         /* 6=TCP, 17=UDP */
	uint8_t  dscp6;         /* 0..63 */
	uint16_t l2_hdr_len;    /* 14..34 */
	uint16_t l3_len;        /* IP total bytes */
	uint8_t  dmac[6];
	uint8_t  smac[6];
	uint16_t in_gem16;
	bool     is_udp_zero_csum;
	uint32_t v4_sip;
	uint32_t v4_dip;
	uint32_t v6_sip[4];
	uint32_t v6_dip[4];
	uint16_t sport;
	uint16_t dport;
	uint32_t vxlan_vni24;   /* When UDP dport == 4789 */
};

struct nnp_sim_pkt_out {
	uint8_t  eram_lookups;       /* Strictly `<= 1` on forwarded fastpath! */
	uint8_t  zcam_lookups;       /* Strictly `<= 2` on forwarded fastpath! */
	uint8_t  matched_sdt_no;     /* Primary Stage-2 SDT hit (1,2,3,6,9,12,15) */
	bool     nh_sdt4_resolved;
	bool     wiretap_mirrored;   /* 0-extra-ZCAM FLOW_W0_WIRETAP_MIRROR or SDT 8 */
	uint32_t wiretap_tag32;
	struct nnp_egress_tail_decision tail;
};

/* Lifecycle & Interface 1 Firmware Loader */
int nnp_drv_init(struct nnp_driver *drv, uint16_t expected_chip_id,
		    const struct nnp_hw_ops *ops, void *hw_ctx);

void nnp_drv_shutdown(struct nnp_driver *drv);

enum nnp_fw_image_kind nnp_drv_detect_fw_kind(const uint8_t *fw_buf,
						    size_t fw_len);

void nnp_drv_set_probe_policy(struct nnp_driver *drv,
				 bool allow_probe_fw);

int nnp_drv_load_firmware(struct nnp_driver *drv,
			     const uint8_t *fw_buf, size_t fw_len,
			     bool verify_canonical_abi);

/* Interface 2: Human-readable feature names & 0-drop Transactional `SDT0` hot-switch */
int nnp_feat_from_name(const char *name, uint32_t *out_feat_bit);
const char *nnp_feat_to_name(uint32_t single_feat_bit);

int nnp_drv_set_feature_ports(struct nnp_driver *drv,
				 uint64_t port_bitmap64,
				 uint32_t feat_bits, bool enable);

int nnp_drv_configure_port_attrs(struct nnp_driver *drv, uint8_t hw_port,
				    uint16_t default_vid12, bool nat66_mode,
				    uint32_t default_policer_id,
				    uint16_t port_mtu16);
int nnp_drv_set_port_w1_flag(struct nnp_driver *drv, uint8_t hw_port,
				uint16_t flag_bit, bool enable);
int nnp_drv_set_port_woe_chip_mode(struct nnp_driver *drv, uint8_t hw_port,
				      uint8_t chip_mode2);
int nnp_drv_set_port_xlate_enable(struct nnp_driver *drv, uint8_t hw_port,
				     bool xlate46_en, bool xlate64_en);
int nnp_drv_set_port_l2_bridge_enable(struct nnp_driver *drv, uint8_t hw_port,
				      bool enable);
int nnp_drv_set_port_l2_config_ex(struct nnp_driver *drv, uint8_t hw_port,
				  bool enable, bool comp_lan_0703,
				  bool strict_untagged,
				  uint16_t default_vid12, bool force);
int nnp_drv_set_port_l2_config(struct nnp_driver *drv, uint8_t hw_port,
			       bool enable, bool comp_lan_0703,
			       uint16_t default_vid12, bool force);
int nnp_drv_set_port_default_vid(struct nnp_driver *drv, uint8_t hw_port,
				 uint16_t default_vid12);
int nnp_drv_set_port_comp_lan_0703_enable(struct nnp_driver *drv,
					  uint8_t hw_port, bool enable);
int nnp_drv_set_port_tnl_rss_enable(struct nnp_driver *drv, uint8_t hw_port,
				    bool enable);

struct nnp_tnl_4in6_encap_spec {
	uint32_t sip_be;
	uint32_t dip_be;
	uint16_t sport_be;
	uint16_t dport_be;
	uint8_t  proto;          /* 6=TCP, 17=UDP */
	uint16_t ingress_vid12;
	uint8_t  peer_id6;       /* 0..63 index into SDT 19 */
	uint16_t nh_idx9;        /* SDT 4 outer IPv6 NH (DMAC/SMAC/VLAN/PPPoE/PON) */
	bool     snat_en;        /* true for MAP-E inner IPv4 SNAT, false for DS-Lite */
	uint32_t new_sip_be;
	uint16_t new_sport_be;
	uint16_t ip_csum_delta16;
	uint16_t l4_csum_delta16;
	uint8_t  egress_queue3;
	bool     wiretap_mirror;
	uint32_t stat_slot;      /* SDT 10 w6: SE_STAT fast-stat key0 (0=disabled) */
	uint16_t policer_id;     /* SDT 10 w7[29:18]: per-flow/client PLCR (0=none) */
};

int nnp_drv_tnl_4in6_peer_set(struct nnp_driver *drv, uint8_t peer_id6,
			      const uint32_t outer_src6_be[4],
			      const uint32_t outer_dst6_be[4]);
int nnp_drv_soe_tnl_set(struct nnp_driver *drv, uint16_t slot_idx9,
			uint8_t tnl_type3, uint8_t backend_id4,
			uint8_t rx_q4, uint8_t rss_mode4,
			uint8_t flags4, uint16_t tunnel_id12,
			uint32_t match_key_lo, uint32_t match_key_hi,
			uint32_t aux_meta);
int nnp_drv_soe_tnl_clear(struct nnp_driver *drv, uint16_t slot_idx9);
int nnp_drv_soe_tnl_flush_all(struct nnp_driver *drv);
int nnp_compile_sdt10_tnl_4in6_encap(
	const struct nnp_tnl_4in6_encap_spec *spec,
	uint8_t out_key_rw16[16], uint8_t out_val32[32]);
int nnp_drv_tnl_4in6_encap_upsert(struct nnp_driver *drv,
				  const struct nnp_tnl_4in6_encap_spec *spec);
int nnp_drv_tnl_4in6_encap_del(struct nnp_driver *drv,
			       uint32_t sip_be, uint32_t dip_be,
			       uint16_t sport_be, uint16_t dport_be,
			       uint8_t proto, uint16_t ingress_vid12);

/* Interface 4A: `nnp_pon_ctx` Subsystem (FG-140 / FG-141 / FG-142) */
int nnp_pon_bringup_hw(struct nnp_driver *drv);
int nnp_pon_guard_xgmac_58000_access(struct nnp_driver *drv);
void nnp_pon_poll_serdes_0xe4(struct nnp_driver *drv, uint32_t reg_0xe4);
int nnp_pon_set_omcc_channel(struct nnp_driver *drv,
				uint16_t omcc_gem_id16,
				uint16_t omcc_usch_qid9);
int nnp_pon_upsert_uapi_flow(struct nnp_driver *drv, uint16_t outer_vid12,
				uint16_t gem_id16, uint16_t usch_qid9);
int nnp_pon_lookup_gem_by_vlan(const struct nnp_driver *drv,
				  uint16_t outer_vid12, uint16_t *out_gem_id16,
				  uint16_t *out_usch_qid9);
int nnp_pon_prepare_cpu_tx(struct nnp_driver *drv,
			      uint8_t *bmu_frame, size_t bmu_cap,
			      uint16_t cur_l2_hdr_bytes, uint16_t l3_bytes,
			      bool is_omci_48b, uint16_t outer_vid12,
			      uint8_t *out_hw_meta20_port,
			      uint16_t *out_meta32_pkt_len,
			      uint16_t *out_gem_id16,
			      uint16_t *out_usch_qid9);

/* Interface 4B: `nnp_flow_offload` + Complete 15-Table Hardware Bindings */
int nnp_drv_flow_add_v4(struct nnp_driver *drv, uint64_t cookie,
			   uint8_t in_port, bool has_in_pppoe,
			   const struct nnp_ipv4_flow_spec *flow_in,
			   const struct nnp_nh_spec *opt_nh_in);

int nnp_drv_flow_add_v6_exact40(
	struct nnp_driver *drv, uint64_t cookie, uint8_t in_port,
	bool has_in_pppoe, const struct nnp_ipv6_exact40_spec *flow_in,
	const struct nnp_nh_spec *opt_nh_in);

int nnp_drv_flow_add_v6_napt66(
	struct nnp_driver *drv, uint64_t cookie, uint8_t in_port,
	bool has_in_pppoe, const struct nnp_ipv6_napt66_spec *flow_in,
	const struct nnp_nh_spec *opt_nh_in);

int nnp_drv_flow_del(struct nnp_driver *drv, uint64_t cookie);
int nnp_drv_flow_del_idempotent(struct nnp_driver *drv, uint64_t cookie);

int nnp_drv_acl_upsert(struct nnp_driver *drv,
			  const struct nnp_acl_rule_spec *spec);

int nnp_drv_acl_del(struct nnp_driver *drv,
		       const struct nnp_acl_rule_spec *spec);

int nnp_drv_ddos_reason_set(struct nnp_driver *drv,
			       const struct nnp_ddos_reason_spec *spec);

int nnp_drv_sqm_dscp_set(struct nnp_driver *drv,
			    const struct nnp_sqm_dscp_spec *spec);

int nnp_drv_plcr_meter_set(struct nnp_driver *drv, uint16_t meter_id12,
			      uint32_t cir_kbps, uint32_t cbs_bytes,
			      uint32_t pir_kbps, uint32_t pbs_bytes);
int nnp_drv_set_plcr_clk_hz(struct nnp_driver *drv, uint64_t plcr_clk_hz);

/* M4 Remaining 6 Canonical Table Driver APIs (`SDT 1, 5, 6, 8, 12, 15`) */
int nnp_drv_l2_fdb_upsert(struct nnp_driver *drv,
			     const struct nnp_l2_fdb_spec *spec);
int nnp_drv_l2_fdb_del(struct nnp_driver *drv,
			  const struct nnp_l2_fdb_spec *spec);

int nnp_drv_pppoe_sess_upsert(struct nnp_driver *drv,
				 const struct nnp_pppoe_sess_spec *spec);
int nnp_drv_pppoe_sess_del(struct nnp_driver *drv,
			      const struct nnp_pppoe_sess_spec *spec);

int nnp_drv_vxlan_tep_upsert(struct nnp_driver *drv,
				const struct nnp_vxlan_tep_spec *spec,
				const struct nnp_nh_spec *opt_nh_in);
int nnp_drv_vxlan_tep_del(struct nnp_driver *drv,
			     const struct nnp_vxlan_tep_spec *spec);

int nnp_drv_wiretap_rule_upsert(struct nnp_driver *drv,
				   const struct nnp_wiretap_rule_spec *spec);
int nnp_drv_wiretap_rule_del(struct nnp_driver *drv,
				const struct nnp_wiretap_rule_spec *spec);

int nnp_drv_woe_sta_upsert(struct nnp_driver *drv,
			      const struct nnp_woe_sta_spec *spec);
int nnp_drv_woe_sta_del(struct nnp_driver *drv,
			   const struct nnp_woe_sta_spec *spec);
int nnp_drv_woe_update_nh_ba_mask(struct nnp_driver *drv,
				     uint16_t nh_idx9, uint8_t new_ba_mask8);

int nnp_drv_fakeip_rss_set(struct nnp_driver *drv,
			      const struct nnp_fakeip_rss_spec *spec);

/* ABI 2.2 Driver APIs (`SDT 13` FTTR, `SDT 16` TUN_DPORT, `PLCR 4095`, Bridge Iso/Hairpin, FDB LRU) */
int nnp_drv_fttr_node_upsert(struct nnp_driver *drv,
				const struct nnp_fttr_node_spec *spec);
int nnp_drv_fttr_node_del(struct nnp_driver *drv,
			     const uint8_t node_mac[6], uint16_t vid12);
int nnp_drv_set_port_fttr_roam(struct nnp_driver *drv, uint8_t hw_port,
				  bool enable, uint8_t roam_gen4);
int nnp_drv_set_port_fttr_companion(struct nnp_driver *drv, uint8_t hw_port,
				    bool enable, uint8_t phys_port4);
int nnp_drv_tun_dport_set_port(struct nnp_driver *drv, bool is_udp,
				  uint16_t dport, bool allow_bypass,
				  bool *out_hw_applied);
int nnp_drv_tun_dport_clear_all(struct nnp_driver *drv);
int nnp_drv_tun_dport_apply_bitmap(struct nnp_driver *drv,
				   const uint32_t *bm_4096,
				   uint32_t *out_active_bits);
int nnp_drv_sqm_wan_pipe_set(struct nnp_driver *drv,
				uint64_t port_bitmap64, bool enable,
				bool l4s_ecn_en, uint32_t cir_kbps,
				uint32_t cbs_bytes, uint32_t pir_kbps,
				uint32_t pbs_bytes);
int nnp_drv_set_port_bridge_isolation(struct nnp_driver *drv,
					 uint8_t hw_port, bool isolated,
					 uint8_t iso_group4);
int nnp_drv_set_port_hairpin_mode(struct nnp_driver *drv,
				     uint8_t hw_port, uint8_t hairpin_mode2);
int nnp_drv_l2_fdb_upsert_lru(struct nnp_driver *drv,
				 const struct nnp_l2_fdb_spec *spec);

int nnp_drv_sim_fastpath_eval(const struct nnp_driver *drv,
				 const struct nnp_sim_pkt_in *pkt,
				 struct nnp_sim_pkt_out *out);

/* Interface 4C: `nnp_netdev` & Single-Line `nnp:` / `pon:` / `debugfs` Views */
uint64_t nnp_drv_netdev_features(const struct nnp_driver *drv,
				    bool is_pon_netdev, uint64_t raw_features);

int nnp_drv_format_nnp_log_line(const struct nnp_driver *drv,
				   char *buf, size_t cap);

int nnp_drv_format_pon_log_line(const struct nnp_driver *drv,
				   char *buf, size_t cap);

/* ============================================================================
 * M11 Mathematical Compression A/B Equivalence Auditor & Telemetry Comparator
 * (`FG-MC-21..24`, `< 512B` AArch64 stack frame)
 * ========================================================================== */
#define NNP_INST_NOP_WORD59  0x0000000000000000ULL
#define NNP_INST_IDLE_WORD59 0x0018000000000040ULL

struct nnp_fw_slot_metrics {
	uint16_t chip_id;
	uint16_t max_pc;
	uint16_t pipeline_end_pc;
	uint16_t nop_slots;       /* 0x0ULL slots inside [0 .. pipeline_end_pc) */
	uint16_t non_idle_pipe;   /* != IDLE inside [0 .. pipeline_end_pc) */
	uint16_t non_idle_total;  /* != IDLE inside [0 .. max_pc) */
	uint16_t nop_permille;    /* rounded permille of pipeline_end_pc */
	uint16_t flags;
	uint32_t wcet_cycles;
	uint32_t supported_feature_mask;
	uint32_t table_count;
	uint32_t total_bytes;
};

/* Heap-allocated manifest scratch (`0B` stack frame!) */
struct nnp_fw_compare_ws {
	struct nnp_parsed_manifest base_mf;
	struct nnp_parsed_manifest mc_mf;
};

struct nnp_fw_ab_report {
	struct nnp_fw_slot_metrics base;
	struct nnp_fw_slot_metrics mc;
	int32_t  delta_end_pc;
	int32_t  delta_nop_slots;
	int32_t  delta_nop_permille;
	int32_t  delta_wcet_cycles;
	int32_t  delta_total_bytes;
	int32_t  slot_saved_permille;
	int32_t  wcet_saved_permille;
	bool     abi_15table_identical;
	bool     provenance_identical;
	bool     feature_gates_equivalent;
};

int nnp_drv_compute_fw_slot_metrics(
	const uint8_t *fw_buf, size_t fw_len,
	const struct nnp_parsed_manifest *mf,
	struct nnp_fw_slot_metrics *out);

int nnp_drv_compare_firmwares(
	struct nnp_fw_compare_ws *ws,
	const uint8_t *base_buf, size_t base_len,
	const uint8_t *mc_buf, size_t mc_len,
	bool verify_canonical_abi,
	struct nnp_fw_ab_report *out_rep);

int nnp_drv_format_ab_report(
	const struct nnp_fw_ab_report *rep,
	bool json_mode, char *buf, size_t cap);

#endif /* NNP_DRV_CORE_H */

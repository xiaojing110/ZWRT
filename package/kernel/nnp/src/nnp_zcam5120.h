/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * nnp_zcam5120.h — NNP Unified 5,120-Cell (`4 blocks x 5 cells x 256 addrs`)
 * 20-Way + Bounded 8-Hop Make-Before-Break Cuckoo ZCAM Ledger,
 * 9-Bit Shared `SDT 4` Routed-WOE Folded NextHop Manager, Root-Last / Root-First
 * Flow Compiler (`SDT 2`, `40B SDT 3`, `28B+32B SDT 9`), `M3` Security/QoS
 * Table Compilers (`SDT 14` ACL, `SDT 7` DDoS, `SDT 11` SQM DSCP, `SDT 26`
 * `344.064 MHz` Fixed-Point trTCM PLCR), and `EGRESS_COMMON_TAIL` Twin.
 *
 * Strictly `< 512B` AArch64 stack frame per function (`-Wframe-larger-than=512`).
 */
#ifndef NNP_ZCAM5120_H
#define NNP_ZCAM5120_H

#include "nnp_manifest.h"

#define NNP_CUCKOO_BFS_CAP         128U
#define NNP_MAX_FLOW_TRACK         4096U
#define NNP_ZX279132_ZCAM_CELLS_PER_BLK 4U
#define NNP_ZX279132_ZCAM_TOTAL_CELLS   4096U

/* M3 Security (`06_ddos_acl`) & QoS (`07_sqm`) hardware bit definitions */
#define NNP_ACL_ACT_PERMIT         0U
#define NNP_ACL_ACT_DROP_CLEAN     1U
#define NNP_ACL_ACT_PUNT_CPU       2U
#define NNP_ACL_ACT_REDIRECT_PORT  3U

#define NNP_ACL_W0_ACTION_MASK     0x00000003U
#define NNP_ACL_W0_REMARK_EN       (1U << 2)
#define NNP_ACL_W0_PLCR_EN         (1U << 3)
#define NNP_ACL_W0_REASON4_SHIFT   4U  /* bits[7:4]: 0..13 per FG-118 */
#define NNP_ACL_W0_NEW_DSCP6_SHIFT 8U  /* bits[13:8] */
#define NNP_ACL_W0_CPU_Q4_SHIFT    16U /* bits[19:16] */
#define NNP_ACL_W0_SW_VALID        (1U << 30) /* BIT(31) MUST be 0 on ZCAM! */

#define NNP_DDOS_W0_ERAM_HIT       0x80000000U /* FG-105 ERAM HIT BIT(31)=1 */
#define NNP_DDOS_W0_ACT2_MASK      0x00000003U /* 0=PASS, 1=PUNT_CPU, 2=DROP */
#define NNP_DDOS_W0_DROP_R4_SHIFT  4U
#define NNP_DDOS_W0_PLCR_EN        (1U << 8)

#define NNP_SQM_W0_ERAM_HIT        0x80000000U /* FG-105 ERAM HIT BIT(31)=1 */
#define NNP_SQM_W0_REMARK_DSCP     (1U << 0)
#define NNP_SQM_W0_OVERRIDE_QID    (1U << 1)
#define NNP_SQM_W0_PLCR_EN         (1U << 2)
#define NNP_SQM_W0_PON_GEM_OVRD    (1U << 3)
#define NNP_SQM_W0_NEW_DSCP6_SHIFT 8U

/* `SDT 26` trTCM PLCR: `ppu_clk / 2` (`344.064 MHz` on ZX279133 nominal, `500 MHz` on ZX279132 nominal) */
#define NNP_PLCR_CLK_HZ            NNP_FW_PLCR_CLK_HZ_133
#define NNP_PLCR_CLK_HZ_132        NNP_FW_PLCR_CLK_HZ_132 /* pon_core (1000 MHz) / 2 nominal */
#define NNP_PLCR_CLK_HZ_132_OC1500 NNP_FW_PLCR_CLK_HZ_132_OC1500 /* pon_core (1500 MHz) / 2 at 1.5 GHz OC */
#define NNP_PLCR_TICK_DIV          NNP_FW_PLCR_TICK_DIV /* Matches NNP_PLCR_DEFAULT_DIV (0x280018) */
#define NNP_PLCR_RATE_DENOM        2752512ULL  /* (344,064,000 * 8) / 1000 */
#define NNP_PLCR_RATE_DENOM_132    4000000ULL  /* (500,000,000 * 8) / 1000 */
#define NNP_PLCR_TOKENS21_MAX      NNP_FW_PLCR_TOKENS21_MAX /* 21-bit token rate ceiling */
#define NNP_PLCR_BURST24_MAX       NNP_FW_PLCR_BURST24_MAX /* 24-bit burst byte ceiling */

struct nnp_zcam_coord {
	uint8_t  zblock;     /* 0..3 (even: poly 0x1021, odd: poly 0x8005) */
	uint8_t  zcell;      /* 0..4 (zaddr = (crc >> zcell) & 0xff, FG-128) */
	uint8_t  zaddr;      /* 0..255 */
	uint8_t  pad0;
	uint16_t linear_idx; /* ((zblock * 5 + zcell) * 256) + zaddr in 0..5119 */
};

typedef int (*nnp_zcam_hw_write_fn)(void *hw_ctx, uint8_t hw_sdt_no,
				       uint8_t zcam_tid5, uint8_t zblock,
				       uint8_t zcell, uint8_t zaddr,
				       const uint8_t *key_rw, uint8_t key_bytes,
				       const uint8_t *val_le, uint8_t row_bytes,
				       bool valid);

struct nnp_zcam5120_cell {
	uint8_t  occupied;
	uint8_t  pinned_no_cuckoo; /* 1 for shared SDT 4 NH while live flows point to it */
	uint8_t  owner_sdt_no;
	uint8_t  zcam_tid5;
	uint8_t  cell_mask5;
	uint8_t  key_bytes;
	uint8_t  row_bytes;
	uint8_t  pad1;
	uint8_t  key_rw[48];
	uint8_t  val_le[32];
};

struct nnp_nh_spec {
	uint8_t  dst_port6;       /* 1..5 LAN, 6 PON, 7..63 (49/50) MT7916 WOE */
	uint8_t  rewrite_mac;     /* 0 or 1 */
	uint8_t  vlan_op;         /* 0=NONE, 1=PUSH, 2=POP, 3=MANGLE */
	uint8_t  qinq_push;       /* 0 or 1 */
	uint8_t  pppoe_push;      /* 0 or 1 */
	uint8_t  pon_uplink;      /* 1 on PON port 6; mutually exclusive with woe_routed */
	uint8_t  woe_routed;      /* 1 on WOE vport 7..63 (`CP-W2->W1-M1-02b` SDT 4 fold!) */
	uint8_t  woe_use_dscp_tid;
	uint8_t  woe_default_tid3;
	uint8_t  woe_ba_mask8;    /* Active MT7916 TX A-MPDU BA bitmap (TIDs 0..7) */
	uint16_t woe_wcid12;      /* 1..543 MT7916 WTBL index */
	uint8_t  dmac[6];
	uint8_t  smac[6];
	uint16_t outer_tpid;
	uint16_t outer_tci;
	uint16_t inner_tci;
	uint16_t pppoe_sid;
	uint16_t mtu16;
	uint16_t pon_gem_id;
	uint16_t pon_qid9;
	uint8_t  woe_bss6;          /* ABI 2.3: SDT 4.w7[5:0] primary BSS index */
	uint8_t  pon_llid0;         /* Live EPON LLID index 0, not an unset GEM */
	uint32_t woe_mlo_ext32;     /* ABI 2.3: SDT 4.w6 31-bit 0-ERAM MLO & chip_gen2 */
	uint8_t  soe_redirect;      /* 1 on SOE TX redirect (dst_port6 == 62) */
	uint8_t  soe_base_q4;       /* IDM RX queue (e.g. 14=CPU0, 8=CPU1) */
	uint8_t  soe_rss_mode2;     /* 0=fixed base_q4, 1=2Q {14,8}, 2=4Q */
	uint8_t  soe_backend_id4;   /* SOE protocol plugin id (1..15) */
	uint16_t soe_tunnel_id12;   /* 0..4095 SOE tunnel/SA identifier */
};

#define NNP_WOE_MAX_WCID_V23         4095U

struct nnp_nh_slot {
	uint8_t  valid;
	uint8_t  pad0;
	uint16_t linear_cell;
	uint32_t refcnt;
	uint8_t  key_rw4[4];
	struct nnp_nh_spec spec;
};

struct nnp_flow_record {
	uint8_t  occupied;
	uint8_t  owner_sdt_no; /* 2=IPv4, 3=IPv6-Exact40, 9=IPv6-NAPT66 */
	uint8_t  key_bytes;
	uint8_t  in_port;
	uint8_t  out_port;
	uint8_t  pad0;
	uint16_t nh_idx9;      /* 0 or 1..511 */
	uint16_t epoch16;
	uint16_t pad1;
	uint64_t cookie;
	uint8_t  key_rw[48];
};

/* Heap/BSS-resident Cuckoo BFS & transactional rollback scratch workspace (< 256B stack!) */
struct nnp_cuckoo_workspace {
	uint16_t q_linear[NNP_CUCKOO_BFS_CAP];
	int16_t  q_parent[NNP_CUCKOO_BFS_CAP];
	uint8_t  q_depth[NNP_CUCKOO_BFS_CAP];
	uint8_t  rollback_cnt;
	uint16_t rollback_dst[NNP_ZCAM_MAX_CUCKOO_HOPS];
	struct nnp_zcam5120_cell rollback_prev[NNP_ZCAM_MAX_CUCKOO_HOPS];
	struct nnp_zcam5120_cell saved_root;
	struct nnp_zcam_coord alt_ways[NNP_ZCAM_MAX_WAYS];
};

struct nnp_zcam5120_ledger {
	uint32_t total_active;
	uint32_t total_quota_limit;
	uint32_t direct_inserts;
	uint32_t inplace_updates;
	uint32_t cuckoo_relocations;
	uint32_t cuckoo_step_writes;
	uint32_t collision_exhausted;
	uint32_t hw_write_calls;
	uint32_t hw_delete_calls;
	uint32_t hw_errors;
	uint16_t chip_id;
	uint16_t now_epoch16;
	uint8_t  active_gen4;
	uint8_t  bound_from_manifest;

	uint8_t  sdt_bound[128];
	uint8_t  sdt_tid5[128];
	uint8_t  sdt_cell_mask5[128];
	uint8_t  sdt_key_bytes[128];
	uint8_t  sdt_row_bytes[128];
	uint32_t sdt_cap[128];
	uint32_t sdt_active[128];

	struct nnp_zcam5120_cell cells[NNP_ZCAM_TOTAL_CELLS];
	struct nnp_nh_slot nh_slots[NNP_MAX_NH_INDEX + 1U];
	struct nnp_flow_record flows[NNP_MAX_FLOW_TRACK];
	struct nnp_cuckoo_workspace cuckoo_ws;
};

/* Ready-to-execute PPU `SE_STAT 0x1d` key word 0 (`0x34 << 23 | 2*id10`) */
#define NNP_SE_FAST_STAT_DEPTH          1024U
#define NNP_SE_FAST_STAT_KEY0(id10) \
	((0x34U << 23U) | (((uint32_t)(id10) & 0x3ffU) << 1U))

/* Spec inputs for V2 single-source table compilers */
struct nnp_ipv4_flow_spec {
	uint32_t src_ip;
	uint32_t dst_ip;
	uint16_t sport;
	uint16_t dport;
	uint8_t  proto;       /* 6=TCP, 17=UDP */
	uint8_t  in_ttl;      /* >1 required; ==1 rejected (-EOPNOTSUPP) */
	uint16_t ingress_vid; /* 0 on WAN VLAN+PPPoE per FG-142 */
	uint8_t  dst_port6;   /* 1..6 or 7..63 WOE */
	uint8_t  tm_qid3;
	uint8_t  vlan_op;
	uint8_t  is_snat;
	uint8_t  is_dnat;
	uint8_t  wiretap_mirror; /* Sets FLOW_W0_WIRETAP_MIRROR (0 extra ZCAM!) */
	uint16_t nh_idx9;     /* 0 or 1..511 (strictly 9-bit!) */
	uint32_t nat_ip;
	uint16_t nat_port;
	uint16_t egress_tci;
	uint16_t pppoe_sid;
	uint16_t policer_id;  /* Optional SDT 26 PLCR ID -> w7[29:18] (w7[17:0]==0) */
	uint32_t stat_key0;   /* Optional SE_STAT 0x1d key0 -> w5 (`r37`) */
};

struct nnp_ipv6_exact40_spec {
	uint32_t sip[4];      /* Full lossless 128-bit source IPv6! */
	uint32_t dip[4];      /* Full lossless 128-bit destination IPv6! */
	uint16_t sport;
	uint16_t dport;
	uint8_t  next_hdr;    /* 6=TCP, 17=UDP */
	uint8_t  in_hoplimit; /* >1 required */
	uint16_t ingress_vid; /* 0 on WAN VLAN+PPPoE per FG-142 */
	uint8_t  dst_port6;
	uint8_t  tm_qid3;
	uint8_t  vlan_op;
	uint8_t  wiretap_mirror;
	uint16_t nh_idx9;     /* 0 or 1..511 */
	uint16_t egress_tci;
	uint16_t pppoe_sid;
	uint16_t nptv6_or_udp_delta16;
	uint16_t policer_id;  /* Optional SDT 26 PLCR ID -> w3[29:18] (w3[17:0]==0) */
	uint32_t stat_key0;   /* Optional SE_STAT 0x1d key0 -> w1 (`r33`) */
	bool     is_udp_zero_csum; /* Rejected per RFC 8200 / FG-076 */
};

struct nnp_ipv6_napt66_spec {
	uint32_t sip[4];
	uint32_t dip[4];
	uint16_t sport;
	uint16_t dport;
	uint8_t  next_hdr;
	uint8_t  in_hoplimit;
	uint16_t ingress_vid;
	uint8_t  dst_port6;
	uint8_t  tm_qid3;
	uint8_t  vlan_op;
	uint8_t  is_snat66;
	uint8_t  is_dnat66;
	uint8_t  wiretap_mirror;
	uint16_t nh_idx9;     /* 0 or 1..511 */
	uint32_t nat_ipv6[4]; /* Full 128-bit translated IPv6 */
	uint16_t nat_port;
	uint16_t egress_tci;
	uint16_t pppoe_sid;
	uint32_t stat_key0;   /* Optional SE_STAT 0x1d key0 -> w6 (`r38`) */
	bool     is_udp_zero_csum;
};

/* M3 `06_ddos_acl` (`SDT 14` ZCAM + `SDT 7` ERAM) & `07_sqm` (`SDT 11` ERAM + `SDT 26` PLCR) specs */
struct nnp_acl_rule_spec {
	bool     is_ipv6;
	uint8_t  in_port6;
	uint8_t  proto;
	uint32_t v4_sip;
	uint32_t v4_dip;
	uint32_t v6_sip[4];
	uint32_t v6_dip[4];
	uint16_t sport;
	uint16_t dport;
	uint8_t  action;         /* NNP_ACL_ACT_* (0..3) */
	uint8_t  drop_reason4;   /* 0..13 per FG-118 */
	uint8_t  cpu_queue4;     /* 0..15 */
	uint8_t  redirect_port6; /* valid when action == REDIRECT_PORT */
	uint16_t redirect_qid9;
	bool     remark_dscp;
	uint8_t  new_dscp6;      /* 0..63 */
	bool     enable_plcr;
	uint16_t plcr_meter12;   /* 0..4095 */
	uint32_t punt_tag32;     /* Placed in `r25` -> `meta+48` on PUNT_CPU */
};

struct nnp_ddos_reason_spec {
	uint8_t  reason_code8;
	uint8_t  action_kind2;   /* 0=FWD, 1=PUNT_CPU, 2=DROP_CLEAN */
	uint8_t  drop_reason4;   /* 0..13 per FG-118 */
	bool     enable_plcr;
	uint16_t plcr_meter12;   /* 0..4095 */
};

struct nnp_sqm_dscp_spec {
	uint8_t  dscp6;          /* 0..63 ERAM index */
	bool     remark_dscp;
	uint8_t  new_dscp6;      /* 0..63 */
	bool     override_qid;
	uint16_t qid9;           /* 0..511 */
	bool     enable_plcr;
	uint16_t plcr_meter12;   /* 0..4095 */
	bool     override_pon_gem;
	uint16_t pon_gem16;
	uint16_t alt_pon_qid9;
};

/*
 * M4 Complete 15-Table Specs (`SDT 1` L2 FDB, `SDT 5` PPPoE Sess,
 * `SDT 6` VXLAN VTEP, `SDT 8` Wiretap Rule, `SDT 12` Bridged WOE STA,
 * `SDT 15` FakeIP 198.18.0.0/15 64-Entry ERAM RSS)
 */
#define NNP_FAKEIP_NET15_PREFIX    0xc6120000U /* 198.18.0.0 */
#define NNP_FAKEIP_NET15_MASK      0xfffe0000U /* /15 mask */
#define NNP_FAKEIP_PUNT_MAGIC_HI   0x46414b00U /* "FAK\0" | rss_bucket6 (FG-LS-16) */
#define NNP_FAKEIP_LEGACY_MAGIC_HI 0x464b4900U /* "FKI\0" legacy compat tag */
#define NNP_WIRETAP_DEFAULT_TAG    0x00004001U /* Safe meta+60/meta+48 capture tag */
#define NNP_WOE_BA_PUNT_MAGIC_HI   0x574f0000U /* "WO" << 16 | (tid3<<12) | wcid12 */

#define NNP_NNP_SDT1_W0_PUSH_COMP_0703 (1U << 21)
#define NNP_NNP_SDT1_W0_PON_UPLINK     (1U << 22)

struct nnp_l2_fdb_spec {
	uint8_t  dmac[6];
	uint16_t vid12;          /* 0..4094 */
	uint8_t  dst_port6;      /* 0/6 PON uplink, 1..6 wired, or 7..63 WOE/FTTR */
	uint8_t  tm_qid3;        /* 0..7 (non-PON egress) */
	uint8_t  vlan_op;        /* 0=KEEP, 1=PUSH, 2=POP, 3=MANGLE */
	bool     static_pin;
	uint16_t egress_tci;
	uint32_t stat_slot;
	/* ABI 2.2 bridge client isolation & single-target mc2uc */
	bool     dst_isolated;
	uint8_t  iso_group4;     /* 0..15 */
	bool     is_mc2uc;
	bool     mc2uc_rewrite_dmac;
	uint8_t  uc_dmac[6];
	bool     push_comp_0703; /* Push 4B 0x0703 0x0000 outer tag on companion-LAN egress */
	/* L2B PON uplink (`SDT1_W0_PON_UPLINK == 1`, mutually exclusive with mc2uc / 0x0703) */
	bool     pon_uplink;
	bool     pon_llid0;      /* EPON LLID=0 flag (requires pon_gem_id16==0 && pon_qid9<=15) */
	uint16_t pon_gem_id16;   /* 1..0xffff (or 0 when pon_llid0) */
	uint16_t pon_qid9;       /* 0..511 PON TCONT/queue ID */
};

struct nnp_pppoe_sess_spec {
	uint8_t  peer_mac[6];
	uint16_t session_id;     /* 1..0xfffe */
	uint8_t  wan_port6;      /* 1..6 (6 on PON) */
	bool     allow_ipv4;
	bool     allow_ipv6;
	bool     has_outer_vlan;
	uint16_t outer_vid12;    /* 1..4094 when has_outer_vlan */
	uint16_t mru16;          /* 0 -> 1492 default, <= 1500 */
	bool     punt_lcp_ctrl;  /* r32[6] (FG-LS-18) */
	uint8_t  tm_qid3;        /* r32[10:8] 0..7 (FG-LS-18) */
};

struct nnp_vxlan_tep_spec {
	uint32_t remote_vtep_ip;
	uint32_t local_vtep_ip;
	uint32_t vni24;          /* 1..0x00ffffff */
	uint16_t udp_dport;      /* 0 -> 4789 default (RFC 7348) */
	uint16_t udp_sport_base; /* 0 -> 49152 default */
	uint8_t  bridge_dst_port6;
	bool     decap_en;
	bool     encap_en;
	bool     wiretap_mirror;
	uint16_t inner_vid12;    /* 0..4094 */
	uint16_t nh_idx9;        /* 1..511 when encap_en, 0 allowed on pure decap */
	uint8_t  tm_qid3;        /* r32[10:8] 0..7 (FG-LS-18) */
};

struct nnp_wiretap_rule_spec {
	uint32_t match_ip;
	uint32_t match_mask;
	uint16_t match_dport;
	uint8_t  proto;
	uint8_t  in_port6;
	uint8_t  mirror_port_or_cpu6;
	bool     mirror_to_cpu;
	uint8_t  cpu_queue4;     /* 0..15 */
	uint16_t trunc_bytes14;  /* 0 = full frame, <= 16383 */
	uint32_t capture_tag32;  /* 0 -> 0x00004001 default */
};

struct nnp_woe_sta_spec {
	uint8_t  sta_dmac[6];
	uint16_t bss_vid12;      /* 0..4094 */
	uint8_t  woe_vport6;     /* 7..63 (49=2.4G, 50=5G) */
	bool     authorized_8021x;
	bool     use_dscp_tid;
	uint8_t  default_tid3;   /* 0..7 */
	uint16_t wcid12;         /* 1..543 MT7916 WTBL index */
	uint8_t  ba_mask8;       /* Active TX A-MPDU BA bitmap (TIDs 0..7) */
	uint8_t  bss_idx8;
	bool     enable_plcr;
	uint16_t plcr_meter12;   /* 0..4095 */
};

struct nnp_fakeip_rss_spec {
	uint8_t  rss_bucket6;    /* 0..63 */
	bool     enabled;
	uint8_t  cpu_qid4;       /* 0..15 */
	uint32_t punt_tag32;     /* 0 -> (0x46414b00 | rss_bucket6) (FG-LS-16) */
};

/* ABI 2.2 `SDT 13` FTTR Sub-ONU Node (`UNI 56`) Spec */
struct nnp_fttr_node_spec {
	uint8_t  node_mac[6];
	uint16_t vid12;          /* 0..4094 */
	uint16_t gem16;          /* 1..65535 */
	uint8_t  tm_qid3;        /* 0..7 */
	bool     client_isolated;
	uint8_t  iso_group4;     /* 0..15 */
	uint8_t  roam_gen4;      /* 0..15 */
	bool     is_mc2uc;
	uint8_t  uc_dmac[6];
	uint16_t expected_in_gem16;
};

/* EGRESS_COMMON_TAIL Bit-Exact Reference Output (`CP-W2->W1-M1-04b`) */
enum nnp_ctx_action_kind {
	NNP_ACT_FWD_PORT   = 0,
	NNP_ACT_PUNT_CPU   = 1,
	NNP_ACT_DROP_CLEAN = 2,
	NNP_ACT_UNDECIDED  = 3,
};

struct nnp_egress_tail_decision {
	uint8_t  final_action;       /* NNP_ACT_* */
	uint8_t  hw_meta20_port;     /* 0 for PON Eth TX, 1..5 LAN, 49/50 WOE, 0x0f CPU */
	uint16_t hw_qid_or_drop_code;/* USCH/SSCH/WOE qid, 0x193+q4 CPU, or 0x0040+(r<<5) drop */
	uint16_t final_meta32_len;   /* Includes 60B clamp + PON +4B FCS ONLY on FWD_PORT PON */
	uint16_t pon_meta44_gem_id;  /* Populated ONLY on FWD_PORT PON */
	uint32_t cpu_meta48_tag32;   /* Intact `r25` software tag on PUNT_CPU (`meta3_tag_armed`) */
	bool     bmu_pad_zeroed_to_60;
	bool     pon_fcs_plus4_applied;
};

/* Core ZCAM hashing, RW key packing & 64B hardware cell encoding */
uint16_t nnp_zcam_crc16_rev49_poly(uint8_t zcam_tid5, const uint8_t *key_rw,
				      uint8_t key_bytes, uint16_t poly);

int nnp_zcam_pack_key_rw(const uint8_t *logical_key, uint8_t key_bytes,
			    uint8_t row_bytes, uint8_t out_rw_key[48]);

int nnp_zcam_encode_hw_cell64(uint8_t zcam_tid5, const uint8_t *key_rw,
				 uint8_t key_bytes, const uint8_t *val_le,
				 uint8_t row_bytes, uint8_t out_cell64[64],
				 uint8_t *out_width_code, uint8_t *out_cell_bytes);

unsigned int nnp_zcam5120_compute_ways(
	uint8_t zcam_tid5, uint8_t cell_mask5,
	const uint8_t *key_rw, uint8_t key_bytes,
	struct nnp_zcam_coord out_ways[NNP_ZCAM_MAX_WAYS]);

unsigned int nnp_zcam5120_compute_ways_for_chip(
	uint16_t chip_id, uint8_t zcam_tid5, uint8_t cell_mask5,
	const uint8_t *key_rw, uint8_t key_bytes,
	struct nnp_zcam_coord out_ways[NNP_ZCAM_MAX_WAYS]);

int nnp_zcam_pack_aged_resp_checked(const uint8_t *resp_le,
				       uint8_t row_bytes,
				       uint32_t age_idx,
				       uint8_t out_le[32]);

/* Unified 5,120-Cell Ledger Lifecycle & 20-Way + 8-Hop MBB Cuckoo Engine */
int nnp_zcam5120_init_from_manifest(struct nnp_zcam5120_ledger *ledger,
				       const struct nnp_parsed_manifest *mf);

int nnp_zcam5120_upsert(struct nnp_zcam5120_ledger *ledger,
			   uint8_t hw_sdt_no, const uint8_t *key_rw,
			   uint8_t key_bytes, const uint8_t *val_le,
			   uint8_t row_bytes, bool pinned_no_cuckoo,
			   nnp_zcam_hw_write_fn hw_write, void *hw_ctx,
			   struct nnp_zcam_coord *out_coord);

int nnp_zcam5120_lookup_sim(const struct nnp_zcam5120_ledger *ledger,
			       uint8_t zcam_tid5, uint8_t cell_mask5,
			       const uint8_t *key_rw, uint8_t key_bytes,
			       uint8_t out_val_le[32],
			       struct nnp_zcam_coord *out_hit_coord);

int nnp_zcam5120_delete(struct nnp_zcam5120_ledger *ledger,
			   uint8_t hw_sdt_no, const uint8_t *key_rw,
			   uint8_t key_bytes,
			   nnp_zcam_hw_write_fn hw_write, void *hw_ctx);

/* 9-Bit Shared `SDT 4` (`1..511`, Routed-WOE Folded) & Root-Last/Root-First Flows */
int nnp_compile_sdt4_nh(uint16_t nh_idx9, const struct nnp_nh_spec *spec,
			   uint32_t refcnt_shadow, uint8_t out_key_rw4[4],
			   struct nnp_sdt4_nh_encap_val *out_val_le);

int nnp_nh_acquire(struct nnp_zcam5120_ledger *ledger,
		      const struct nnp_nh_spec *spec,
		      nnp_zcam_hw_write_fn hw_write, void *hw_ctx,
		      uint16_t *out_nh_idx9);

int nnp_nh_retain_existing(struct nnp_zcam5120_ledger *ledger,
			      uint16_t nh_idx9);

int nnp_nh_release(struct nnp_zcam5120_ledger *ledger, uint16_t nh_idx9,
		      nnp_zcam_hw_write_fn hw_write, void *hw_ctx);

int nnp_nh_update_woe_ba_mask_inplace(struct nnp_zcam5120_ledger *ledger,
					 uint16_t nh_idx9, uint8_t new_ba_mask8,
					 nnp_zcam_hw_write_fn hw_write,
					 void *hw_ctx);

int nnp_compile_sdt2_ipv4(const struct nnp_ipv4_flow_spec *spec,
			     uint8_t active_gen4, uint16_t epoch16,
			     uint8_t out_key_rw16[16],
			     struct nnp_sdt2_ipv4_flow_val *out_val_le);

int nnp_compile_sdt3_ipv6_exact40(
	const struct nnp_ipv6_exact40_spec *spec,
	uint8_t active_gen4, uint16_t epoch16,
	uint8_t out_key_rw40[40],
	struct nnp_sdt3_ipv6_exact_flow_val *out_val_le);

int nnp_compile_sdt9_ipv6_napt66(
	const struct nnp_ipv6_napt66_spec *spec,
	uint8_t active_gen4, uint16_t epoch16,
	uint8_t out_key_rw28[28],
	struct nnp_sdt9_ipv6_napt66_val *out_val_le);

/* M3 Single-Source Security & QoS Table Compilers (`SDT 14`, `SDT 7`, `SDT 11`, `SDT 26`) */
int nnp_compile_sdt14_acl(const struct nnp_acl_rule_spec *spec,
			     uint8_t out_key_rw16[16],
			     struct nnp_sdt14_acl_rule_val *out_val_le);

int nnp_compile_sdt7_ddos_reason(const struct nnp_ddos_reason_spec *spec,
				    uint8_t out_row16[16]);

int nnp_compile_sdt11_sqm_dscp(const struct nnp_sqm_dscp_spec *spec,
				  uint8_t out_row16[16]);

int nnp_compile_sdt26_plcr_hz(uint64_t plcr_clk_hz,
				 uint32_t cir_kbps, uint32_t cbs_bytes,
				 uint32_t pir_kbps, uint32_t pbs_bytes,
				 struct nnp_sdt26_se_plcr_val *out_val_le);
int nnp_compile_sdt26_plcr_344m(uint32_t cir_kbps, uint32_t cbs_bytes,
				   uint32_t pir_kbps, uint32_t pbs_bytes,
				   struct nnp_sdt26_se_plcr_val *out_val_le);
int nnp_compile_sdt26_plcr_for_chip(uint16_t chip_id,
				       uint32_t cir_kbps, uint32_t cbs_bytes,
				       uint32_t pir_kbps, uint32_t pbs_bytes,
				       struct nnp_sdt26_se_plcr_val *out_val_le);

/* M4 Remaining 6 Canonical Single-Source Table Compilers (`SDT 1, 5, 6, 8, 12, 15`) */
int nnp_compile_sdt1_l2_fdb(const struct nnp_l2_fdb_spec *spec,
			       uint16_t epoch16, uint8_t out_key_rw8[8],
			       struct nnp_sdt1_l2_fdb_val *out_val_le);

int nnp_compile_sdt5_pppoe_sess(const struct nnp_pppoe_sess_spec *spec,
				   uint8_t out_key_rw8[8],
				   struct nnp_sdt5_pppoe_sess_val *out_val_le);

int nnp_compile_sdt6_vxlan_tep(const struct nnp_vxlan_tep_spec *spec,
				  uint8_t out_key_rw16[16],
				  struct nnp_sdt6_vxlan_tep_val *out_val_le);

int nnp_compile_sdt8_wiretap_rule(
	const struct nnp_wiretap_rule_spec *spec,
	uint8_t out_key_rw16[16],
	struct nnp_sdt8_wiretap_rule_val *out_val_le);

int nnp_compile_sdt12_woe_sta(const struct nnp_woe_sta_spec *spec,
				 uint8_t out_key_rw8[8],
				 struct nnp_sdt12_woe_sta_val *out_val_le);

int nnp_compile_sdt15_fakeip_rss(const struct nnp_fakeip_rss_spec *spec,
				    uint8_t out_row16[16]);

bool nnp_fakeip_match_and_bucket6(uint32_t src_ip, uint32_t dst_ip,
				     uint16_t sport, uint16_t dport,
				     uint8_t *out_bucket6);

/* ABI 2.2 `SDT 13` FTTR Sub-ONU & `SDT 16` `2048x16B` TUN_DPORT Compilers */
int nnp_compile_sdt13_fttr_node(
	const struct nnp_fttr_node_spec *spec,
	uint8_t out_key_rw8[8],
	struct nnp_sdt13_fttr_node_val *out_val_le);

uint16_t nnp_tun_dport_slice_index(bool is_udp, uint16_t dport);

int nnp_compile_sdt16_tun_dport_slice(bool valid,
					 uint64_t allow_ports_mask64,
					 uint8_t out_row16[16]);

int nnp_flow_install_v4(struct nnp_zcam5120_ledger *ledger,
			   uint64_t cookie, uint8_t in_port,
			   const struct nnp_ipv4_flow_spec *flow_spec,
			   const struct nnp_nh_spec *opt_nh_spec,
			   nnp_zcam_hw_write_fn hw_write, void *hw_ctx);

int nnp_flow_install_v6_exact40(
	struct nnp_zcam5120_ledger *ledger, uint64_t cookie, uint8_t in_port,
	const struct nnp_ipv6_exact40_spec *flow_spec,
	const struct nnp_nh_spec *opt_nh_spec,
	nnp_zcam_hw_write_fn hw_write, void *hw_ctx);

int nnp_flow_install_v6_napt66(
	struct nnp_zcam5120_ledger *ledger, uint64_t cookie, uint8_t in_port,
	const struct nnp_ipv6_napt66_spec *flow_spec,
	const struct nnp_nh_spec *opt_nh_spec,
	nnp_zcam_hw_write_fn hw_write, void *hw_ctx);

int nnp_flow_delete(struct nnp_zcam5120_ledger *ledger, uint64_t cookie,
		       nnp_zcam_hw_write_fn hw_write, void *hw_ctx);

int nnp_flow_delete_idempotent(struct nnp_zcam5120_ledger *ledger,
				  uint64_t cookie,
				  nnp_zcam_hw_write_fn hw_write,
				  void *hw_ctx);

/* Hardened Egress Frame & `EGRESS_COMMON_TAIL` Reference Twin */
int nnp_finalize_egress_frame(uint8_t *bmu_frame, size_t bmu_cap,
				 uint16_t cur_l2_hdr_bytes,
				 uint16_t ip_or_l3_bytes,
				 bool push_pppoe, uint16_t pppoe_sid,
				 uint16_t ppp_proto, uint16_t nh_mtu16,
				 uint8_t logical_egress_port, bool is_omci_48b,
				 uint8_t *out_hw_meta20_port,
				 uint16_t *out_meta32_pkt_len,
				 uint16_t *out_pppoe_payload_len);

int nnp_eval_egress_common_tail(uint32_t r28_ctx0, uint32_t r29_ctx1,
				   uint32_t r25_aux32, uint16_t cur_l2_len,
				   bool is_omci_48b,
				   struct nnp_egress_tail_decision *out);

#endif /* NNP_ZCAM5120_H */

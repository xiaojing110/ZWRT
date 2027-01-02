/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * nnp_kmod.h — Shared Internal Contract for `nnp.ko`
 *
 * Bridges the clean-sheet bare-metal `struct nnp_priv` datapath (`nnp_hw.o`,
 * `nnp_xmac.o`, `nnp_pon_dev.o`, `nnp_pon_serdes.o`, `nnp_pon_uapi.o`) at
 * offset 0 with the NNP Minimal 4-Interface Static-LTO Driver Core
 * (`nnp_drv_core`, `nnp_zcam5120`, `nnp_manifest`, `nnp_probe`,
 * `nnp_probe_fixture`).
 *
 * Every function strictly `< 512B` AArch64 stack frame (`-Wframe-larger-than=512`).
 */
#ifndef __NNP_KMOD_H__
#define __NNP_KMOD_H__

#include <linux/build_bug.h>
#include <linux/jiffies.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/rwsem.h>
#include <linux/seq_file.h>
#include <linux/spinlock.h>
#include <linux/types.h>

#include "nnp_drv.h"
#include "nnp_pon_hw.h"
#include "nnp_flow_table.h"
#include "nnp_drv_core.h"
#include "nnp_probe_fixture.h"

#define NNP_PROBE_JSON_BUF_CAP 16384U

struct nnp_zcam_sdt_cfg {
	u8 valid;
	u8 zcam_tid5;
	u8 zcam_width;
	u8 key_bytes;
	u8 row_bytes;
	u8 age_en;
};

struct nnp_probe_cap {
	spinlock_t lock;
	bool armed;
	bool captured;
	u8 cpu_queue;
	u16 frame_len;
	u32 expected_meta3;
	u32 idm_meta3;
};

/*
 * Heap-allocated `TC_SETUP_FT` state & compile scratch (protected by
 * `base.datapath_lock`, keeping `nnp_flow_offload.c` stack `< 256B`).
 */
struct nnp_ft_parsed_acts {
	int in_ifindex;
	u8 ip_proto;
	u8 in_port;
	u8 out_port;
	u8 in_ttl;
	u8 dec_hoplimit;
	u8 egress_queue;
	u8 in_smac[ETH_ALEN];
	u16 wifi_tag16;
	u16 sport;
	u16 dport;
	u16 vid;
	u16 cvid;
	u16 in_pppoe_sid;
	u16 new_port;
	u32 new_ip;
	u32 new_ip6[4];
	bool is_snat;
	bool is_dnat;
	bool is_snat66;
	bool is_dnat66;
	bool has_in_pppoe;
	bool has_in_smac;
	bool has_police;
	bool is_4in6_encap;
	bool is_4in6_decap;
	bool is_soe_tx;
	u8   soe_base_q4;
	u16  soe_tunnel_id;
	u16  soe_mtu16;
	u32  police_cir_kbps;
	u32  police_cbs_bytes;
	u32  tnl_src6[4];
	u32  tnl_dst6[4];
	struct nnp_ft_l2_action_acc l2;
};

#define NNP_DDR_WAYS                4U
#define NNP_DDR_WAY_BUCKETS         65536U
#define NNP_DDR_TOTAL_BUCKETS       (NNP_DDR_WAYS * NNP_DDR_WAY_BUCKETS)
#define NNP_DDR_CHUNK_SHIFT         12U
#define NNP_DDR_CHUNK_SIZE          (1U << NNP_DDR_CHUNK_SHIFT) /* 4096 = 128 KiB */
#define NNP_DDR_MAX_CHUNKS          64U
#define NNP_DDR_AGE_BASE            5120U /* [0..5119] strictly reserved for ZCAM (132 max=4863) */
#define NNP_DDR_TIER_M_MAX_FLOWS    229376U /* 56 chunks = 114,688 bidir (512 MiB post-fnoffload) */
#define NNP_DDR_TIER_L_132_FLOWS    253952U /* 62 chunks, Bank-0 2:1 shared age (<131072) on 132 */
#define NNP_DDR_TIER_L_133_FLOWS    253952U /* 62 chunks, 1:1 < 262144-5120 on 133 */
#define NNP_DDR_POOL_CAP            NNP_DDR_TIER_L_133_FLOWS
#define NNP_DDR_COOKIE_HT_BITS      16U
#define NNP_DDR_COOKIE_HT_SIZE      (1U << NNP_DDR_COOKIE_HT_BITS)
#define NNP_DDR_HT_LOCKS            64U
#define NNP_DDR_WAY_LOCKS           64U
#define NNP_FT_PAR_SLOTS            8U
#define NNP_ZX279132_AGE_DEPTH      131072U
#define NNP_ZX279133_AGE_DEPTH      262144U
#define NNP_ZCAM_VICTIM_CAP_132     1408U /* SDT 2/3/9/10 shared victim sum (1024+128+128+128, SDT1=1024) */
#define NNP_ZCAM_VICTIM_CAP_133     2432U /* SDT 2/3/9/10 shared victim sum (1408+256+512+256, SDT1=1024) */
#define NNP_SDT_DDR_WAY1_NO         20U
#define NNP_SDT_DDR_WAY2_NO         21U
#define NNP_SDT_DDR_WAY3_NO         22U
#define NNP_SDT3_DDR_WAY1_NO        27U
#define NNP_SDT3_DDR_WAY2_NO        28U
#define NNP_SDT3_DDR_WAY3_NO        29U
#define NNP_SDT9_DDR_WAY1_NO        30U
#define NNP_SDT9_DDR_WAY2_NO        31U
#define NNP_SDT9_DDR_WAY3_NO        32U
#define NNP_SDT10_DDR_WAY1_NO       33U
#define NNP_SDT10_DDR_WAY2_NO       34U
#define NNP_SDT10_DDR_WAY3_NO       35U
#define NNP_DDR_WAY0_TID5           NNP_SDT2_IPV4_FLOW_ZCAM_TID5
#define NNP_DDR_WAY1_TID5           16U /* Bulk 4 sub 0 */
#define NNP_DDR_WAY2_TID5           20U /* Bulk 5 sub 0 */
#define NNP_DDR_WAY3_TID5           24U /* Bulk 6 sub 0 */
#define NNP_DDR_SDT_SLOTS           4U  /* 0=SDT2, 1=SDT3, 2=SDT9, 3=SDT10 */
#define NNP_DDR_MAX_KEY_BYTES       40U

/*
 * Map DDR flow_idx to a Bank-0-safe HW_AGE index in [NNP_DDR_AGE_BASE, age_depth - 1].
 * - ZX279133 (age_depth=262144, span=257024): 100% 1:1 for all 0..253951.
 * - ZX279132 (age_depth=131072, span=125952): 1:1 for 0..125951 (~63k bidir),
 *   then generation-shared 2:1 wrap strictly inside Bank-0 (< 131072) to avoid
 *   the Bank 1..3 SMMU_READY silicon lockup while unlocking 112k..127k+ bidir.
 */
static inline u32 nnp_ddr_flow_age_idx(u32 age_depth, u32 flow_idx)
{
	u32 span = (age_depth > NNP_DDR_AGE_BASE) ?
		   (age_depth - NNP_DDR_AGE_BASE) : 1U;
	u32 off = flow_idx;

	while (unlikely(off >= span))
		off -= span;
	return NNP_DDR_AGE_BASE + off;
}

static inline int nnp_ddr_sdt_to_slot(u8 sdt_no)
{
	switch (sdt_no) {
	case NNP_SDT2_IPV4_FLOW_SDT_NO:
		return 0;
	case NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO:
		return 1;
	case NNP_SDT9_IPV6_NAPT66_SDT_NO:
		return 2;
	case NNP_SDT10_XLATE46_FLOW_SDT_NO:
		return 3;
	default:
		return -1;
	}
}

static inline u8 nnp_ddr_sdt_key_bytes(u8 sdt_no)
{
	switch (sdt_no) {
	case NNP_SDT2_IPV4_FLOW_SDT_NO:
		return 16U;
	case NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO:
		return 40U;
	case NNP_SDT9_IPV6_NAPT66_SDT_NO:
		return 28U;
	case NNP_SDT10_XLATE46_FLOW_SDT_NO:
		return 16U;
	default:
		return 0U;
	}
}

static inline u8 nnp_ddr_sdt_row_bytes(u8 sdt_no)
{
	switch (sdt_no) {
	case NNP_SDT2_IPV4_FLOW_SDT_NO:
	case NNP_SDT9_IPV6_NAPT66_SDT_NO:
	case NNP_SDT10_XLATE46_FLOW_SDT_NO:
		return 32U;
	case NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO:
		return 16U;
	default:
		return 0U;
	}
}

static inline u8 nnp_ddr_sdt_way_tid5(u8 sdt_no, u8 way)
{
	static const u8 tab[NNP_DDR_SDT_SLOTS][NNP_DDR_WAYS] = {
		{ NNP_SDT2_IPV4_FLOW_ZCAM_TID5,    16U, 20U, 24U },
		{ NNP_SDT3_IPV6_EXACT_FLOW_ZCAM_TID5, 17U, 21U, 25U },
		{ NNP_SDT9_IPV6_NAPT66_ZCAM_TID5,  18U, 22U, 26U },
		{ NNP_SDT10_XLATE46_FLOW_ZCAM_TID5, 19U, 23U, 27U },
	};
	int slot = nnp_ddr_sdt_to_slot(sdt_no);

	if (slot < 0 || way >= NNP_DDR_WAYS)
		return 0xffU;
	return tab[slot][way];
}

static inline u8 nnp_ddr_sdt_way_sdt(u8 sdt_no, u8 way)
{
	static const u8 tab[NNP_DDR_SDT_SLOTS][NNP_DDR_WAYS] = {
		{ NNP_SDT2_IPV4_FLOW_SDT_NO,
		  NNP_SDT_DDR_WAY1_NO, NNP_SDT_DDR_WAY2_NO, NNP_SDT_DDR_WAY3_NO },
		{ NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO,
		  NNP_SDT3_DDR_WAY1_NO, NNP_SDT3_DDR_WAY2_NO, NNP_SDT3_DDR_WAY3_NO },
		{ NNP_SDT9_IPV6_NAPT66_SDT_NO,
		  NNP_SDT9_DDR_WAY1_NO, NNP_SDT9_DDR_WAY2_NO, NNP_SDT9_DDR_WAY3_NO },
		{ NNP_SDT10_XLATE46_FLOW_SDT_NO,
		  NNP_SDT10_DDR_WAY1_NO, NNP_SDT10_DDR_WAY2_NO, NNP_SDT10_DDR_WAY3_NO },
	};
	int slot = nnp_ddr_sdt_to_slot(sdt_no);

	if (slot < 0 || way >= NNP_DDR_WAYS)
		return 0xffU;
	return tab[slot][way];
}

#define NNP_FLOW_WIFI_WCID_MASK     0x0fffU
#define NNP_FLOW_WIFI_IN            (1U << 14)
#define NNP_FLOW_WIFI_OUT           (1U << 15)
#define NNP_FT_DEMOTE_RING_SIZE     1024U

/* `nnp_ddr_flow_entry.flags8` bit definitions (Zero C bitfields, FG-030) */
#define NNP_DDR_F_OCCUPIED          (1U << 0)
#define NNP_DDR_F_IN_ZCAM           (1U << 1)
#define NNP_DDR_F_WAY_SHIFT         2U
#define NNP_DDR_F_WAY_MASK          0x3U
#define NNP_DDR_F_HAS_PLCR          (1U << 4)
#define NNP_DDR_F_STAT_PRIV         (1U << 5)
#define NNP_DDR_F_HAS_4IN6_PEER     (1U << 6)
#define NNP_DDR_F_EXT_OWNED         (1U << 7)

struct nnp_ddr_flow_entry {
	u64 cookie;         /* [0..7]   8B: Linux nf_flow_table or xlate cookie */
	u32 hnext_plus1;    /* [8..11]  4B: cookie HT next (0 = end, flow_idx + 1) */
	u32 age_seen;       /* [12..15] 4B: last observed Bank-0 age generation */
	u16 ddr_bucket16;   /* [16..17] 2B: DDR bucket_in_way or ZCAM victim_slot16 */
	u16 nh_idx9;        /* [18..19] 2B: SDT 4 NextHop slot */
	u16 wifi_tag16;     /* [20..21] 2B: wcid12 | NNP_FLOW_WIFI_IN/OUT */
	u16 stat_id16;      /* [22..23] 2B: SE_STAT(0x1d) slot (0xffff = none) */
	u16 stat_grp16;     /* [24..25] 2B: stat_group or priv_bind idx (0xffff = none) */
	u8  in_port;        /* [26]     1B: ingress hardware port */
	u8  out_port;       /* [27]     1B: egress hardware port */
	u8  flags8;         /* [28]     1B: OCCUPIED | IN_ZCAM | (way<<2) | ... */
	u8  plcr_slot8;     /* [29]     1B: FLOW_PLCR pool slot (0xff = none) */
	u8  sdt_no;         /* [30]     1B: owning SDT (2/3/9/10) */
	u8  aux8;           /* [31]     1B: SDT 10 4in6 peer_id6 (0 if unused) */
};
static_assert(sizeof(struct nnp_ddr_flow_entry) == 32,
	      "nnp_ddr_flow_entry must be exact 32 bytes (2 per cacheline)");

struct nnp_ft_pcpu_stats {
	u64 stats_queries;
	u64 age_hits;
	u64 age_misses;
	u64 fast_v4_adds;
	u64 fast_v4_dels;
};

/* Heap-resident Cuckoo displacement workspace (protected by `ddr_cuckoo_lock`, <200B stack) */
struct nnp_cuckoo_scratch {
	u32 b[NNP_DDR_WAYS];
	u32 path_idx[16];
	u8  path_from_w[16];
	u8  path_to_w[16];
	u16 path_from_b[16];
	u16 path_to_b[16];
	u8  occ_key[NNP_DDR_MAX_KEY_BYTES];
	u8  mv_resp32[32];
};

/* Per-worker parallel rule-parse & compile workspace (<256B stack across 4 cores) */
struct nnp_ft_par_ctx {
	struct mutex lock;
	struct nnp_ft_parsed_acts pa;
	struct nnp_ft_nh_spec v1_nh;
	struct nnp_nh_spec v2_nh;
	struct nnp_ipv4_flow_spec v4;
	struct nnp_sdt2_ipv4_flow_val val_le;
	u8 key_rw16[16];
};

#include <linux/hashtable.h>
#include <linux/jhash.h>
#include <net/flow_offload.h>

#define NNP_STAT_GROUP_HT_BITS  6U
#define NNP_STAT_GROUP_HT_SIZE  (1U << NNP_STAT_GROUP_HT_BITS)
#define NNP_STAT_GROUPS_MAX     256U
#define NNP_PRIV_STAT_HT_BITS   10U
#define NNP_PRIV_STAT_HT_SIZE   (1U << NNP_PRIV_STAT_HT_BITS)
#define NNP_STAT_NONE           0xffffU
#define NNP_PLCR_SLOT_NONE      0xffU
/* Reserve 128 of 1024 SE_STAT(0x1d) counters for shared client fallback groups. */
#define NNP_STAT_SHARED_RESERVE 128U

struct nnp_stat_key {
	const void *owner;
	const void *domain;
	const void *src;
	const void *dst;
	u32 path[4];
	u16 frame_bytes;
};

struct nnp_stat_group {
	struct hlist_node hnode;
	struct list_head list;
	struct list_head flow_list;
	struct nnp_stat_key key;
	struct flow_stats_scope scope;
	bool active;
	u16 pool_idx;
	u16 id;
	u32 refs;
	u64 packets;
	u64 bytes;
	u64 pending_pkts;
	u64 pending_bytes;
	unsigned long last_collect_jiffies;
};

/* Static dedicated SE_STAT(0x1d) slot binding (0 runtime kzalloc) */
struct nnp_flow_stat_bind {
	struct hlist_node hnode;
	struct list_head flow_node;
	u64 cookie;
	struct nnp_stat_group *group;
	u16 stat_id;
	u8 active;
	u8 in_ddr;
	u8 out_port;
	u8 egress_queue;
	u16 policer_id;
	u8 tuple_key[16];
	u64 last_pkts;
	u64 last_bytes;
	u64 total_pkts;
	u64 total_bytes;
	/* Private (group-less) binds only: egress L2 overhead per packet. */
	u16 frame_bytes;
};

/* Automatic SDT5 upsert calls only, excluding manual writes and packet hits. */
struct nnp_pppoe_auto_stats {
	u64 attempts;
	u64 failures;
	int last_errno; /* Most recent failure, zero until the first failure. */
};

struct nnp_ft_state {
	struct list_head block_cb_list;
	struct nnp_kmod_priv *vpriv;
	struct delayed_work age_sweep_work;
	struct nnp_ft_pcpu_stats __percpu *pcpu;
	bool indr_registered;
	bool age_sweep_armed;
	u32 installed_v4;
	u32 installed_v6_exact;
	u32 installed_v6_napt66;
	u32 deleted_flows;
	u32 port_flushes;
	u32 cap_flushes;
	u32 rejected_fallback;
	u32 stats_queries;
	u32 age_hits;
	u32 age_misses;
	u64 last_me_out_sop;
	u64 last_cpu_pkts;
	unsigned long last_hw_active_jiffies;
	bool stats_primed;

	/* 2-Tier Demand-Paged 4-Bulk DDR (262k buckets) + ZCAM Victim CAM */
	bool ddr_enabled;
	u8  ddr_mem_tier; /* 1=Tier-M (512M), 2=Tier-L (1G+) */
	u8  ddr_ht_bits;
	u32 ddr_ht_mask;
	u32 ddr_max_flows;
	u32 ddr_chunks_max;
	u32 ddr_chunks_allocated;
	u32 ddr_high_water;
	u32 age_depth;
	u32 zcam_victim_cap;
	u32 ddr_active;
	u32 ddr_sdt_active[NNP_DDR_SDT_SLOTS];
	u32 ddr_way_active[NNP_DDR_WAYS];
	u32 ddr_cuckoo_moves;
	u32 ddr_cuckoo_fail;
	u32 zcam_victim_active;
	u32 zcam_victim_sdt[NNP_DDR_SDT_SLOTS];
	u32 zcam_victim_spills;
	u32 smmu_errors;
	u32 ddr_free_top;
	unsigned long last_age_sweep_jiffies;
	u32 ddr_crc32_nib[NNP_DDR_WAYS][16];
	u32 *age_last_gen;
	struct nnp_ddr_flow_entry *ddr_chunks[NNP_DDR_MAX_CHUNKS];
	s32 *ddr_owner;
	u32 *ddr_free_stack;
	u32 *ddr_cookie_head;
	DECLARE_BITMAP(zcam_victim_used, NNP_ZCAM_VICTIM_CAP_133);
	u8 (*zcam_victim_keys)[NNP_DDR_MAX_KEY_BYTES];
	struct rw_semaphore topology_rwsem;
	struct mutex meta_lock;
	spinlock_t ddr_cuckoo_lock;
	spinlock_t ddr_way_locks[NNP_DDR_WAY_LOCKS];
	spinlock_t ddr_ht_locks[NNP_DDR_HT_LOCKS];
	struct nnp_cuckoo_scratch cuckoo_scratch;
	struct nnp_ft_par_ctx *par_ctx;
	bool pppoe_cached_valid;
	struct nnp_pppoe_sess_spec pppoe_cached;
	u16 zcam_wifi_tag[NNP_MAX_FLOW_TRACK];
	u16 zcam_stat_id[NNP_MAX_FLOW_TRACK];
	u16 zcam_stat_grp[NNP_MAX_FLOW_TRACK];
	u8  zcam_stat_priv[NNP_MAX_FLOW_TRACK];
	u8  zcam_plcr_slot[NNP_MAX_FLOW_TRACK];
	spinlock_t demote_lock;
	u64 demote_ring[NNP_FT_DEMOTE_RING_SIZE];
	u32 demote_head;
	atomic_t demote_pending;
	u64 stale_ring[NNP_FT_DEMOTE_RING_SIZE];
	u32 stale_head;
	atomic_t stale_pending;

	/* Protected by `base.datapath_lock` */
	struct nnp_zcam_coord stats_ways[NNP_ZCAM_MAX_WAYS];
	struct nnp_ft_parsed_acts pa_scratch;
	struct nnp_ft_nh_spec v1_nh_scratch;
	struct nnp_nh_spec v2_nh_scratch;
	struct nnp_ipv4_flow_spec v4_scratch;
	struct nnp_ipv6_exact40_spec v6e_scratch;
	struct nnp_ipv6_napt66_spec v6n_scratch;
	struct nnp_pppoe_sess_spec ppp_scratch;
	struct nnp_pppoe_auto_stats pppoe_in;
	struct nnp_pppoe_auto_stats pppoe_push;

	/* Zero-SLAB Hardware SE_STAT(0x1d) Static Pool (preserves 310 & 317) */
	DECLARE_BITMAP(stat_used, NNP_SE_FAST_STAT_DEPTH);
	atomic_t stat_hw_reset_gen;
	u32 stat_sw_reset_gen;
	struct list_head stat_group_list;
	struct hlist_head stat_group_ht[NNP_STAT_GROUP_HT_SIZE];
	struct nnp_stat_group *stat_groups_pool;
	struct nnp_flow_stat_bind *priv_binds;
	struct hlist_head priv_cookie_ht[NNP_PRIV_STAT_HT_SIZE];
	u32 stat_used_cnt;
	u32 stat_groups_active;
	u32 stat_pf_active;
	u32 stat_priv_active;
	u64 stat_agg_calls;
	u64 stat_agg_pkts;
	u64 stat_agg_bytes;
	u64 stat_hw_errors;

	/* Disjoint 128-profile `SDT 26` PLCR shared pool (`705..736`, pid `65..96`) */
#define NNP_FLOW_PLCR_BASE   NNP_FW_FLOW_PLCR_BASE
#define NNP_FLOW_PLCR_COUNT  (NNP_FW_FLOW_PLCR_MAX - NNP_FW_FLOW_PLCR_BASE + 1U)
	struct {
		u32 refs;
		u32 cir_kbps;
		u32 cbs_bytes;
	} flow_plcr_pool[NNP_FLOW_PLCR_COUNT];

	/* 4in6 / DS-Lite / MAP-E (`SDT 19` peers + `SDT 10` encap flows) */
	struct {
		bool active;
		u32  refs;
		u32  src6[4];
		u32  dst6[4];
	} tnl_4in6_peers[64];
	struct {
		bool active;
		u64  cookie;
		u32  sip;
		u32  dip;
		u16  sport;
		u16  dport;
		u8   proto;
		u8   peer_id6;
		u8   stat_priv;
		u8   plcr_slot8;
		u16  stat_id16;
		u16  stat_grp16;
		u16  ingress_vid12;
		u16  nh_idx9;
		u8   in_port;
	} tnl_4in6_flows[256];
	struct {
		bool active;
		u8   peer_id6;
		u64  cookie;
	} tnl_4in6_decap_peers[256];
	struct nnp_tnl_4in6_encap_spec tnl46_scratch;
	struct nnp_nh_spec nh46_scratch;

	/* Linux `TC_SETUP_CLSFLOWER` offloaded rules (`SDT 14` ACL / `SDT 8` Wiretap / `SDT 6` VXLAN) */
#define NNP_TC_RULE_NONE     0U
#define NNP_TC_RULE_ACL      1U
#define NNP_TC_RULE_WIRETAP  2U
#define NNP_TC_RULE_VXLAN    3U
	struct {
		u8   kind;
		u8   has_plcr;
		u8   plcr_slot8;
		u8   pad0;
		u16  plcr_id;
		u64  cookie;
		union {
			struct nnp_acl_rule_spec acl;
			struct nnp_wiretap_rule_spec wt;
			struct nnp_vxlan_tep_spec vxlan;
		} u;
	} tc_rules[128];
	u32 tc_rules_active;
};

/* Single hardware capability descriptor isolating ZX279133 vs ZX279132 */
struct nnp_chip_caps {
	const char *chip_subdir;     /* "zx279133" vs "zx279132" */
	u16         chip_id;         /* NNP_CHIP_ZX279133 vs NNP_CHIP_ZX279132 */
	u8          zcam_ways;       /* 20 vs 16 */
	bool        spa_attr22_pkt_type; /* false (133) vs true (132 mem_id=64) */
	bool        fg082_clk_floor; /* true (133) vs false (132) */
	u16         iram_max_pc;     /* 12288 (133) vs 16384 (132) */
};

struct nnp_rx_group_stats {
	u64 poll_calls;
	u64 desc_hits;
	u64 desc_misses;
	u64 packets_ok;
	u64 runt_drops;
	u64 hw_csum_ok;
	u64 wiretap_frames;
	u64 fakeip_frames;
	u64 acl_audit_frames;
	u64 woe_warmup_frames;
	u32 last_dma;
	u32 last_w1;
	u32 last_m3;
	u8 poll_cursor;
} ____cacheline_aligned_in_smp;

struct nnp_kmod_priv {
	/*
	 * CRITICAL (`CP-DBG-01`): `base` MUST reside at offset 0 so
	 * `platform_set_drvdata(pdev, &vpriv->base)` satisfies `nnp_pon_probe`
	 * (`dev_get_drvdata(dev->parent)`) and all shared `nnp_*.o` helpers!
	 */
	struct nnp_priv base;
	const struct nnp_chip_caps *caps;
	bool boot_fw_locked;
	bool boot_fw_has_pon;

	bool clocks_enabled_by_us;
	struct clk *pon_clk;
	bool pon_clk_enabled_by_us;
	bool has_pon_hw;
	void __iomem *topcrm_base;
	void __iomem *pon_mmio_base;
	void __iomem *serdes_mmio_base;

	u64 iram_stage[4];
	u16 iram_stage_base;
	u8 iram_stage_mask;
	u8 age_rclr128_mode;
	u32 xlate_active_pairs;
	u32 saved_route_ctrl;
	struct nnp_zcam_sdt_cfg zcam_sdts[128];

	struct nnp_driver *v2_drv;
	struct nnp_ft_state *v2_ft;
	struct nnp_wifi_accel_state *wifi_accel;
	struct nnp_xlate_offload_state *xlate_offload;
	struct nnp_coord_state *coord;
	struct nnp_probe_workspace *probe_ws;
	char *probe_json_buf;
	size_t probe_json_len;
	struct nnp_probe_cap probe_cap;
	char active_fw_path[96];

	/* NNP Extended Fastpath & NAT46/NAT64 Telemetry */
	bool active_profile_is_mc;
	bool active_profile_is_nnp;
	bool active_profile_is_xlate;
	bool base_metrics_valid;
	bool mc_metrics_valid;
	bool nnp_metrics_valid;
	bool xlate_base_metrics_valid;
	bool xlate_mc_metrics_valid;
	bool switchdev_nb_registered;
	bool switchdev_blocking_nb_registered;
	bool netdev_nb_registered;
	int idm_irq;
	int l2_br_ifindex;
#define NNP_MAX_L2_BRIDGES     8U
#define NNP_L2B_H_MAX_VLANS    8U
#define NNP_L2B_H_MCAST_MAX    32U
#define NNP_L2_PSEUDO_VID_TOP  4094U
#define NNP_L2_PSEUDO_VID_MIN  4080U
	struct {
		bool active;
		bool is_primary;
		bool subif_only;
		bool is_pon_br;
		bool lan_strict_untagged;
		int  br_ifindex;
		u16  untagged_vid12;
		u16  pon_vid12;
		u16  pon_mcast_vid12;
		u16  lan_subif_vid12;
		u8   port_count;
	} l2_bridges[NNP_MAX_L2_BRIDGES];
	u64 l2_port_retry;
	u16 port_default_vid12[NNP_SDT0_MAX_PORTS];
	u8  port_strict_untagged[NNP_SDT0_MAX_PORTS];
	bool pon_l2b_enabled;
	u16 l2_subif_sink_vid12;
	u16 br_pseudo_vid_ref[16];
	struct {
		bool active;
		bool is_primary;
		bool subif_only;
		bool is_pon_br;
		bool lan_strict_untagged;
		int  br_ifindex;
		u16  untagged_vid12;
		u16  pon_vid12;
		u16  pon_mcast_vid12;
		u16  lan_subif_vid12;
		u8   port_count;
	} l2_sync_old[NNP_MAX_L2_BRIDGES], l2_sync_new[NNP_MAX_L2_BRIDGES];
	struct {
		int  br_ifindex;
		u8   direct_cnt;
		u8   subif_cnt;
		u8   pon_uc_cnt;
		u8   pon_mc_cnt;
		u16  subif_vid;
		u16  pon_uc_vid;
		u16  pon_mc_vid;
		bool mixed_subif_vid;
		bool vlan_filtering;
		u64  direct_hp_mask;
		u64  subif_hp_mask;
	} l2_sync_cands[NNP_MAX_L2_BRIDGES * 2U];
	seqlock_t l2b_h_snap_lock;
	struct {
		bool active;
		bool rx_only;
		bool sole_lan_untagged;
		int  br_ifindex;
		int  pon_ifindex;
		int  sole_lan_ifindex;
		u16  br_vid;
		u16  pon_vid;
		u16  lan_key_vid;
		u8   sole_lan_hp;
		u64  untagged_lan_hp_mask;
		u64  tagged_lan_hp_mask;
	} l2b_h_vlans[NNP_L2B_H_MAX_VLANS], l2b_h_sync_new[NNP_L2B_H_MAX_VLANS];
	u32 profile_switches;
	u32 rx_group_mask[3];
	bool local_napi_enabled;
	bool wifi_napi_enabled;
	struct napi_struct local_napi;
	struct napi_struct wifi_napi;
	spinlock_t rx_bp_lock;
	u64 rx_napi_polls[3];
	u64 rx_q_pkts[NNP_IDM_RX_QUEUES];
	struct nnp_rx_group_stats rx_gstats[3];
	struct notifier_block switchdev_nb;
	struct notifier_block switchdev_blocking_nb;
	struct notifier_block netdev_nb;
	struct workqueue_struct *l2_fdb_wq;
	struct work_struct l2_fdb_work;
	struct work_struct l2_fdb_resync_work;
	struct delayed_work l2_fdb_age_work;
	spinlock_t l2_fdb_q_lock;
	struct list_head l2_fdb_q;
	u32 l2_fdb_q_len;
	bool l2_fdb_work_busy;
	bool l2_flush_pending;
	struct {
		bool active;
		bool has_stat;
		bool ext_learned;
		bool pon_uplink;
		bool pon_llid0;
		u8   flush_failures;
		u8   vlan_op;
		u8   dmac[6];
		u16  vid12;
		u16  br_raw_vid;
		u16  egress_tci16;
		u16  pon_gem_id16;
		u16  pon_qid9;
		u8   hw_port;
		u16  stat_id;
		int  ifindex;
		int  br_ifindex;
		u64  last_pkts;
		unsigned long last_active_jiffies;
	} l2_fdb_shadow[1024];
	struct {
		bool active;
		bool pon_mcast;
		u8   addr[6];
		u8   flush_failures;
		u8   vlan_op;
		u16  vid12;
		u16  egress_tci16;
		int  br_ifindex;
		u64  port_mask;
		int  non_wired_ifidx[8];
	} mdb_shadow[32];
	/* `l2b_h` Q5 IGMPv2/v3 bypass multicast offload (RFC 2236 260s aging) */
	spinlock_t l2b_h_igmp_lock;
	struct list_head l2b_h_igmp_q;
	u32  l2b_h_igmp_q_len;
	struct work_struct l2b_h_igmp_work;
	struct {
		bool active;
		u8   dmac[6];
		u8   dst_hw_port;
		u8   vlan_op;
		u16  pon_vid;
		u16  br_vid;
		u16  egress_tci16;
		int  br_ifindex;
		unsigned long last_report_jiffies;
	} l2b_h_mcast[NNP_L2B_H_MCAST_MAX];
	/* ZX279201A FTTR (`fttr0`, `UNI 56`, TPID `0x0702`) HW offload state */
	spinlock_t fttr_fdb_lock;
	struct work_struct fttr_sync_work;
	bool fttr_sysfs_created;
	bool fttr_up_hw_req;
	bool fttr_up_hw_active;
	bool fttr_hairpin_en;
	bool fttr_onu_mask_set;
	u32  fttr_onu_mask;
	u8   fttr_roam_gen4;
	u16  fttr_onu_gem[32];
	atomic64_t fttr_hp_drops;
	atomic64_t fttr_hp_fanout;
#define NNP_FTTR_FDB_MAX 128U
	struct {
		bool active;
		bool hw_installed;
		bool dirty;
		bool del_pending;
		u8   mac[6];
		u16  vid12;
		u16  gem16;
		u8   onu_id;
		unsigned long last_jiffies;
	} fttr_fdb[NNP_FTTR_FDB_MAX];
	struct nnp_fw_slot_metrics last_base_metrics;
	struct nnp_fw_slot_metrics last_mc_metrics;
	struct nnp_fw_slot_metrics last_nnp_metrics;
	struct nnp_fw_slot_metrics last_xlate_base_metrics;
	struct nnp_fw_slot_metrics last_xlate_mc_metrics;
	struct notifier_block inetaddr_nb;
	bool inetaddr_nb_registered;
	struct notifier_block inet6addr_nb;
	bool inet6addr_nb_registered;
	struct notifier_block netevent_nb;
	bool netevent_nb_registered;

	/* SOE (Smart Offload Engine) zero-sk_buff datapath hooks */
	void *soe_ctx;
	bool (*soe_rx_cb)(void *soe_ctx, u8 idm_q, u16 rx_buf_idx,
			  u32 w1, u32 m3);
	void (*soe_rx_flush_cb)(void *soe_ctx, u8 idm_q);
	void (*soe_tx_reclaim_batch_cb)(void *soe_ctx,
					const u16 *slab_ids, u16 slab_cnt,
					const u16 *rx_ids, const u8 *rx_qs,
					u16 rx_cnt);
	u32 (*soe_napi_poll_cb)(void *soe_ctx, u8 group, u32 budget);
	bool (*soe_napi_arm_cb)(void *soe_ctx, u8 group);
	bool rx_irq_fired[3];
	bool rx_irq_masked[3];
	u32  rx_hot_mask[3];
};

struct nnp_soe_tx_desc {
	dma_addr_t dma;
	u16 len;
	u16 slab_idx;
	u8  dst_port6;
	u8  is_pon;
	u8  is_rx_pool;
	u8  idm_q;
	u32 meta4;
};

void nnp_idm_soe_repost_batch(struct nnp_kmod_priv *vpriv,
			      const u16 *buf_ids, u16 cnt);
u16 nnp_idm_tx_submit_soe_batch(struct nnp_kmod_priv *vpriv,
				const struct nnp_soe_tx_desc *descs,
				u16 count);
static_assert(offsetof(struct nnp_kmod_priv, base) == 0,
	      "nnp_kmod_priv.base must be at offset 0");

static inline struct nnp_kmod_priv *nnp_from_base(struct nnp_priv *priv)
{
	return container_of(priv, struct nnp_kmod_priv, base);
}

static inline const struct nnp_kmod_priv *
nnp_from_base_const(const struct nnp_priv *priv)
{
	return container_of(priv, struct nnp_kmod_priv, base);
}

static inline bool nnp_is_wifi_in_hw_port(const struct nnp_kmod_priv *vpriv,
					  u8 hw_port)
{
	if (vpriv->base.is_zx279132)
		return (hw_port >= 49U && hw_port <= 50U) ||
		       (hw_port >= 16U && hw_port <= 47U);
	return (hw_port >= 49U && hw_port <= 53U) ||
	       (hw_port >= 16U && hw_port <= 18U);
}

static inline u64 nnp_rx_sum_packets_ok(const struct nnp_kmod_priv *vpriv)
{
	u64 sum = 0ULL;
	unsigned int g;

	if (!vpriv)
		return 0ULL;
	for (g = 0U; g < ARRAY_SIZE(vpriv->rx_gstats); ++g)
		sum += READ_ONCE(vpriv->rx_gstats[g].packets_ok);
	return sum;
}

static inline u64 nnp_rx_sum_fakeip(const struct nnp_kmod_priv *vpriv)
{
	u64 sum = 0ULL;
	unsigned int g;

	if (!vpriv)
		return 0ULL;
	for (g = 0U; g < ARRAY_SIZE(vpriv->rx_gstats); ++g)
		sum += READ_ONCE(vpriv->rx_gstats[g].fakeip_frames);
	return sum;
}

static inline void nnp_rx_stats_sum(const struct nnp_kmod_priv *vpriv,
				    struct nnp_rx_group_stats *out)
{
	unsigned int g;

	memset(out, 0, sizeof(*out));
	if (!vpriv)
		return;
	for (g = 0U; g < ARRAY_SIZE(vpriv->rx_gstats); ++g) {
		const struct nnp_rx_group_stats *gs = &vpriv->rx_gstats[g];

		out->poll_calls += READ_ONCE(gs->poll_calls);
		out->desc_hits += READ_ONCE(gs->desc_hits);
		out->desc_misses += READ_ONCE(gs->desc_misses);
		out->packets_ok += READ_ONCE(gs->packets_ok);
		out->runt_drops += READ_ONCE(gs->runt_drops);
		out->hw_csum_ok += READ_ONCE(gs->hw_csum_ok);
		out->wiretap_frames += READ_ONCE(gs->wiretap_frames);
		out->fakeip_frames += READ_ONCE(gs->fakeip_frames);
		out->acl_audit_frames += READ_ONCE(gs->acl_audit_frames);
		out->woe_warmup_frames += READ_ONCE(gs->woe_warmup_frames);
		if (READ_ONCE(gs->last_dma) && !out->last_dma) {
			out->last_dma = READ_ONCE(gs->last_dma);
			out->last_w1 = READ_ONCE(gs->last_w1);
			out->last_m3 = READ_ONCE(gs->last_m3);
		}
	}
}

/* nnp_kmod.c */
u16 nnp_kmod_port_default_vid_get(const struct nnp_kmod_priv *vpriv,
				  u8 hw_port);
int nnp_se_age_read_clear(struct nnp_priv *priv, u32 age_idx, bool *used);
int nnp_se_fast_stat_init(struct nnp_priv *priv);
int nnp_se_fast_stat_read(struct nnp_priv *priv, u16 id,
			  u64 *packets, u64 *bytes);
int nnp_se_fast_stat_read_raw(struct nnp_priv *priv, u16 id,
			      u32 pkt_raw[4], u32 byt_raw[4]);
int nnp_se_age_sweep_bank0(struct nnp_kmod_priv *vpriv,
			   u32 *age_last_gen, u32 depth);
int nnp_se_ddr_write_entry(struct nnp_kmod_priv *vpriv, u8 sdt_no, u8 way,
			   u32 bucket_in_way, const u8 *key_rw, u8 key_bytes,
			   const u8 *resp_le, u8 row_bytes, u32 age_idx,
			   bool clear_age);
int nnp_se_ddr_unpack_entry(const struct nnp_kmod_priv *vpriv, u8 sdt_no,
			    u8 way, u32 bucket_in_way, u8 *out_key_rw,
			    u8 key_bytes, u8 *out_resp_le, u8 row_bytes,
			    u32 *out_age_idx);
void nnp_se_ddr_clear_bucket(struct nnp_kmod_priv *vpriv, u8 way,
			     u32 bucket_in_way);
int nnp_se_ddr_write_v4(struct nnp_kmod_priv *vpriv, u8 way,
			u32 bucket_in_way, const u8 key_rw16[16],
			const u8 resp_le32[32], u32 age_idx, bool clear_age);
int nnp_se_ddr_unpack_v4(const struct nnp_kmod_priv *vpriv, u8 way,
			 u32 bucket_in_way, u8 out_key_rw16[16],
			 u8 out_resp_le32[32], u32 *out_age_idx);
void nnp_se_ddr_clear_v4(struct nnp_kmod_priv *vpriv, u8 way,
			 u32 bucket_in_way);

/* nnp_flow_offload.c */
int nnp_ddr_ext_upsert_locked(struct nnp_kmod_priv *vpriv, u64 ext_cookie,
			      u8 sdt_no, const u8 *key_rw, u8 key_bytes,
			      const u8 *resp_le, u8 row_bytes,
			      u32 *out_age_idx, bool *out_in_ddr);
int nnp_ddr_ext_del_locked(struct nnp_kmod_priv *vpriv, u64 ext_cookie);
int nnp_flow_offload_init(struct nnp_kmod_priv *vpriv, bool enabled);
void nnp_flow_offload_fini(struct nnp_kmod_priv *vpriv);
void nnp_flow_stat_notify_hw_reset(struct nnp_kmod_priv *vpriv);
void nnp_ft_push_stale_cookie(struct nnp_kmod_priv *vpriv, u64 cookie);
u32 nnp_ft_stat_slot_alloc_locked(struct nnp_kmod_priv *vpriv,
				  u16 *out_stat_id, u64 *out_base_pkts);
void nnp_ft_stat_slot_free_locked(struct nnp_kmod_priv *vpriv, u16 stat_id);
u32 nnp_flow_offload_active_v4_locked(const struct nnp_kmod_priv *vpriv);
u32 nnp_flow_offload_active_v6_locked(const struct nnp_kmod_priv *vpriv);
int nnp_flow_offload_set_enabled(struct nnp_kmod_priv *vpriv, bool enabled);
int nnp_flow_offload_set_auto(struct nnp_kmod_priv *vpriv);
void nnp_flow_offload_flush_all_locked(struct nnp_kmod_priv *vpriv);
void nnp_flow_offload_flush_ports_mask_locked(struct nnp_kmod_priv *vpriv,
					      u64 hw_port_mask);
u32 nnp_flow_offload_flush_port_mask_bidir_locked(struct nnp_kmod_priv *vpriv,
						  u64 hw_port_mask);
u32 nnp_flow_offload_flush_ip4_locked(struct nnp_kmod_priv *vpriv, u32 ip4_h);
u32 nnp_flow_offload_flush_ip6_locked(struct nnp_kmod_priv *vpriv,
				      const u32 ip6_h[4]);
u32 nnp_flow_offload_evict_tun_conflicts_locked(struct nnp_kmod_priv *vpriv);
bool nnp_flow_offload_trace_lookup_locked(const struct nnp_kmod_priv *vpriv,
					  bool is_ipv6, u8 in_port, u8 proto,
					  u16 in_vid12, u32 sip4, u32 dip4,
					  const u32 sip6[4], const u32 dip6[4],
					  u16 sport, u16 dport,
					  u8 *out_sdt_no, bool *out_in_ddr,
					  u32 *out_slot, u16 *out_nh_idx9,
					  u8 *out_port, u8 *out_qid);
u32 nnp_flow_offload_evict_roam_locked(struct nnp_kmod_priv *vpriv,
				       const u8 sta_mac[ETH_ALEN],
				       u16 wcid_hint12, bool flush_all);
u16 nnp_ctl_lookup_client_plcr(const struct nnp_kmod_priv *vpriv,
			       const u8 *src_mac, const u8 *dst_mac);
bool nnp_ctl_tun_v2_rx_hook(struct nnp_kmod_priv *vpriv, struct sk_buff *skb,
			    bool hw_fakeip_hit, u32 m3);
bool nnp_ctl_tun_v2_is_fakeip_v4(const struct nnp_kmod_priv *vpriv,
				 __be32 dst_ip);
bool nnp_ctl_tun_v2_is_fakeip_v6(const struct nnp_kmod_priv *vpriv,
				 const struct in6_addr *dst_ip);
void nnp_ctl_tun_v2_debugfs_show(struct seq_file *m,
				 const struct nnp_kmod_priv *vpriv);
int nnp_flow_offload_debugfs_show(struct seq_file *m,
				  struct nnp_kmod_priv *vpriv);
u32 nnp_kmod_flush_pon_l2b_locked(struct nnp_kmod_priv *vpriv);
void nnp_kmod_queue_l2_fdb_resync(struct nnp_kmod_priv *vpriv);

#endif /* __NNP_KMOD_H__ */

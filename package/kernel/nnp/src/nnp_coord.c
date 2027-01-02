// SPDX-License-Identifier: GPL-2.0-only
/*
 * nnp_coord.c — Lightweight NNP Acceleration Coordination Module
 *
 * Consolidates lockless global pipeline snapshots (`seqlock_t`), zero-torn
 * proxy TUN shadow projections, and unified invalidation convergence into a
 * single low-overhead coordination layer built directly on top of the NNP
 * pure-L1 HAL (`nnp_fw_hal.h` / `nnp_abi.h`) and C11 driver shadows.
 *
 * Lock order:
 *   datapath_lock -> topology_rwsem(write) -> np_ind_lock ->
 *   leaf spinlocks (`q_lock`, `snap_lock` — strictly `_irqsave`, never `_bh`).
 *   `nf_flow_table_hw_resync(&init_net)` is ALWAYS called after releasing
 *   `datapath_lock`.
 */
#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/etherdevice.h>
#include <linux/in.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/seqlock.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <linux/workqueue.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_flow_table.h>

#include "nnp_kmod.h"
#include "nnp_fw_hal.h"
#include "nnp_ext_internal.h"
#include "nnp_uapi.h"
#include "nnp_coord.h"
#include "nnp_soe_ipsec.h"

static_assert(sizeof(struct nnp_pipeline_sdt_uapi) == 16U,
	      "nnp_pipeline_sdt_uapi must be 16 bytes");
static_assert(sizeof(struct nnp_pipeline_stage_uapi) == 16U,
	      "nnp_pipeline_stage_uapi must be 16 bytes");
static_assert(sizeof(struct nnp_pipeline_query_req) == 864U,
	      "nnp_pipeline_query_req must be exact 864 bytes");
static_assert(sizeof(struct nnp_coord_brief) <= 64U,
	      "nnp_coord_brief must stay <= 64 bytes for stack safety");

#define NNP_COORD_INVAL_RING_CAP	64U
#define NNP_COORD_DPORT_WORDS		1024U	/* 65536 / 64 */
#define NNP_COORD_SLICE_VALID_WORDS	32U	/* 2048 / 64 */

struct nnp_admit_slot {
	struct nnp_admit_ops ops;
	char name_buf[32];
	atomic64_t hits_allow;
	atomic64_t hits_tag;
	atomic64_t hits_defer;
	atomic64_t hits_deny;
};

struct nnp_admit_table {
	u8 count;
	struct nnp_admit_slot *slots[NNP_COORD_MAX_EXT_ADMIT];
};

struct nnp_coord_state {
	struct nnp_kmod_priv *vpriv;

	/* Leaf lock (`write_seqlock_irqsave` ONLY; zero nested locks inside) */
	seqlock_t snap_lock;
	struct nnp_coord_snap snap;
	struct nnp_coord_brief brief;

	atomic64_t policy_epoch;
	atomic64_t soe_outer_epoch;
	atomic64_t soe_sa_epoch;
	atomic64_t soe_inval_cnt;
	atomic_t   soe_active_tunnels;
	nnp_coord_soe_inval_fn soe_inval_cb;
	atomic64_t snap_gen;
	atomic64_t inval_events_total;
	atomic64_t inval_evicted_total;
	atomic64_t inval_overflow_cnt;
	atomic64_t pon_l2b_inval_gen;
	atomic64_t admit_allow_cnt;
	atomic64_t admit_tag_cnt;
	atomic64_t admit_defer_cnt;
	atomic64_t admit_deny_cnt;
	atomic64_t tun_guard_deny_cnt;

	/* 4-slot sorted RCU external admission hooks (fastpath skips if 0) */
	struct mutex ext_admit_lock;
	atomic_t ext_admit_cnt;
	struct nnp_admit_table __rcu *ext_admit_tbl;

	/* Zero-torn proxy TUN admission projection (heap bitmaps, 0B stack) */
	u8   tun_guard_mode;
	bool tun_guard_active;
	u64  port_fakeip_mask64;
	u64  port_tun_dport_mask64;
	u64 *tcp_dport_bits;	/* NNP_COORD_DPORT_WORDS (8 KiB) */
	u64 *udp_dport_bits;	/* NNP_COORD_DPORT_WORDS (8 KiB) */
	u64 *slice_valid_bits;	/* NNP_COORD_SLICE_VALID_WORDS (256 B) */

	/* Leaf lock (`spin_lock_irqsave` ONLY; safe in atomic_notifier) */
	spinlock_t q_lock;
	struct nnp_coord_inval_ev ring[NNP_COORD_INVAL_RING_CAP];
	u8   q_head;
	u8   q_tail;
	u8   q_count;
	bool overflow_resync;
	bool overflow_pon_l2b;
	bool overflow_soe_tunnel;
	u64  overflow_port_mask;
	bool stopping;

	struct workqueue_struct *inval_wq;
	struct work_struct inval_work;
};

static struct nnp_kmod_priv *g_coord_primary_vpriv;

struct nnp_kmod_priv *nnp_coord_get_primary_vpriv(void)
{
	return READ_ONCE(g_coord_primary_vpriv);
}

static u8 nnp_coord_sdt_kind(u8 sdt_no)
{
	if (nnp_fw_is_frozen_wed_sdt(sdt_no))
		return NNP_COORD_SDT_KIND_FROZEN_WED;
	switch (sdt_no) {
	case 0U:
	case 7U:
	case 8U:
	case 11U:
	case 14U:
	case 15U:
	case 16U:
	case 26U:
		return NNP_COORD_SDT_KIND_STATIC;
	case 6U:
		return NNP_COORD_SDT_KIND_HYBRID;
	default:
		return NNP_COORD_SDT_KIND_DYNAMIC;
	}
}

static u8 nnp_coord_sdt_stage(u8 sdt_no)
{
	switch (sdt_no) {
	case 0U:
	case 17U:
	case 18U:
		return 0U;
	case 7U:
		return 1U;
	case 1U:
	case 2U:
	case 3U:
	case 5U:
	case 6U:
	case 9U:
	case 10U:
	case 12U:
	case 13U:
	case 14U:
	case 15U:
	case 16U:
	case 19U:
		return 2U;
	case 4U:
		return 3U;
	case 8U:
	case 11U:
	case 26U:
		return 4U;
	default:
		return 5U;
	}
}

static u32 nnp_coord_sdt_active_ro(const struct nnp_kmod_priv *vpriv,
				   const struct nnp_driver *drv,
				   u8 sdt_no, u32 wifi_peers,
				   u32 tnl_4in6_active)
{
	const struct nnp_ft_state *st = vpriv->v2_ft;

	(void)tnl_4in6_active;
	if (!drv)
		return 0U;
	switch (sdt_no) {
	case 0U:
		return NNP_SDT0_MAX_PORTS;
	case 2U:
		return READ_ONCE(drv->zcam_ledger.sdt_active[2]) +
		       (st ? READ_ONCE(st->ddr_sdt_active[0]) : 0U);
	case 3U:
		return READ_ONCE(drv->zcam_ledger.sdt_active[3]) +
		       (st ? READ_ONCE(st->ddr_sdt_active[1]) : 0U);
	case 7U:
		return READ_ONCE(drv->ddos_reasons_configured);
	case 8U:
		return READ_ONCE(drv->wiretap_rules_installed);
	case 9U:
		return READ_ONCE(drv->zcam_ledger.sdt_active[9]) +
		       (st ? READ_ONCE(st->ddr_sdt_active[2]) : 0U);
	case 10U:
		return READ_ONCE(drv->zcam_ledger.sdt_active[10]) +
		       (st ? READ_ONCE(st->ddr_sdt_active[3]) : 0U);
	case 11U:
		return READ_ONCE(drv->sqm_dscp_configured);
	case 14U:
		return READ_ONCE(drv->acl_rules_installed);
	case 15U:
		return READ_ONCE(drv->fakeip_rss_configured);
	case 16U:
		return READ_ONCE(drv->tun_dport_slices_configured);
	case 17U:
	case 18U:
		return wifi_peers;
	case 26U:
		return READ_ONCE(drv->plcr_meters_configured);
	default:
		if (sdt_no < 128U)
			return READ_ONCE(drv->zcam_ledger.sdt_active[sdt_no]);
		return 0U;
	}
}

void nnp_coord_refresh_snapshot(struct nnp_kmod_priv *vpriv)
{
	struct nnp_coord_state *coord;
	const struct nnp_driver *drv;
	const struct nnp_ft_state *st;
	bool wifi_en = false, is_132, fw_loaded;
	u32 wifi_peers = 0U, tnl46 = 0U, ddr_act = 0U, ddr_cap = 0U;
	u32 zcam_act = 0U, zcam_cap = 0U, feat_or = 0U;
	u32 i;
	u64 gen, epoch, now_ns;
	unsigned long flags;

	if (!vpriv)
		return;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return;

	drv = vpriv->v2_drv;
	st = vpriv->v2_ft;
	is_132 = vpriv->base.is_zx279132;
	fw_loaded = drv && READ_ONCE(drv->fw_loaded);

	/* Gather helper stats BEFORE acquiring leaf `snap_lock` (zero nesting). */
	nnp_wifi_accel_get_summary(vpriv, &wifi_en, &wifi_peers);
	if (st) {
		for (i = 0U; i < ARRAY_SIZE(st->tnl_4in6_flows); ++i) {
			if (READ_ONCE(st->tnl_4in6_flows[i].active))
				tnl46++;
		}
	}
	if (drv && fw_loaded) {
		for (i = 0U; i < NNP_SDT0_MAX_PORTS; ++i) {
			if (READ_ONCE(drv->sdt0_mgr.seeded[i]))
				feat_or |= READ_ONCE(
					drv->sdt0_mgr.active_feat_mask[i]);
		}
		for (i = 0U; i < NNP_CANONICAL_TABLE_COUNT; ++i) {
			const struct nnp_abi_table_spec *ts =
				&NNP_CANONICAL_TABLES[i];

			if (ts->storage_type == 3U && ts->hw_sdt_no < 128U)
				zcam_act += READ_ONCE(
					drv->zcam_ledger.sdt_active[ts->hw_sdt_no]);
		}
	}

	zcam_cap = is_132 ? NNP_FW_ZCAM_BUDGET_132 : NNP_FW_ZCAM_BUDGET_133;
	if (st && READ_ONCE(st->ddr_enabled)) {
		ddr_act = READ_ONCE(st->ddr_active);
		ddr_cap = READ_ONCE(st->ddr_max_flows);
	}
	gen = (u64)atomic64_inc_return(&coord->snap_gen);
	epoch = (u64)atomic64_read(&coord->policy_epoch);
	now_ns = ktime_get_ns();

	write_seqlock_irqsave(&coord->snap_lock, flags);
	memset(&coord->snap, 0, sizeof(coord->snap));
	coord->snap.version = NNP_COORD_SNAP_VERSION;
	coord->snap.chip_id = is_132 ? 0x9132U : 0x9133U;
	if (drv && fw_loaded) {
		coord->snap.abi_major =
			READ_ONCE(drv->manifest.hdr.abi_major);
		coord->snap.abi_minor =
			READ_ONCE(drv->manifest.hdr.abi_minor);
		coord->snap.supported_feat_mask =
			READ_ONCE(drv->manifest.hdr.supported_feature_mask);
	}
	coord->snap.policy_epoch = epoch;
	coord->snap.snap_gen = gen;
	coord->snap.updated_ns = now_ns;
	coord->snap.active_feat_mask = feat_or;
	coord->snap.ddr_active = ddr_act;
	coord->snap.ddr_cap = ddr_cap;
	coord->snap.zcam_active = zcam_act;
	coord->snap.zcam_cap = zcam_cap;
	if (st) {
		coord->snap.zcam_victim_active =
			READ_ONCE(st->zcam_victim_active);
		coord->snap.zcam_victim_cap = READ_ONCE(st->zcam_victim_cap);
		/* Report live active flows (DDR + ZCAM), matching ft_stats. */
		coord->snap.installed_v4 =
			READ_ONCE(st->ddr_sdt_active[0]) +
			(drv ? READ_ONCE(drv->zcam_ledger.sdt_active[NNP_SDT2_IPV4_FLOW_SDT_NO]) : 0U);
		coord->snap.installed_v6_exact =
			READ_ONCE(st->ddr_sdt_active[1]) +
			(drv ? READ_ONCE(drv->zcam_ledger.sdt_active[NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO]) : 0U);
		coord->snap.installed_v6_napt66 =
			READ_ONCE(st->ddr_sdt_active[2]) +
			(drv ? READ_ONCE(drv->zcam_ledger.sdt_active[NNP_SDT9_IPV6_NAPT66_SDT_NO]) : 0U);
		coord->snap.tc_rules_active = READ_ONCE(st->tc_rules_active);
	}
	coord->snap.tnl_4in6_active = tnl46;
	coord->snap.xlate_active = READ_ONCE(vpriv->xlate_active_pairs);
	coord->snap.wifi_peers = wifi_peers;
	coord->snap.ext_admit_cnt = (u32)atomic_read(&coord->ext_admit_cnt);
	coord->snap.tun_guard_mode = READ_ONCE(coord->tun_guard_mode);
	coord->snap.ext_online_mask =
		(fw_loaded ? NNP_COORD_EXT_FW_LOADED : 0U) |
		(wifi_en ? NNP_COORD_EXT_WIFI_WOE : 0U) |
		(READ_ONCE(coord->tun_guard_active) ?
		 NNP_COORD_EXT_TUN_GUARD : 0U) |
		((st && READ_ONCE(st->ddr_enabled)) ?
		 NNP_COORD_EXT_DDR_4BULK : 0U);
	coord->snap.inval_events_total =
		(u64)atomic64_read(&coord->inval_events_total);
	coord->snap.inval_evicted_total =
		(u64)atomic64_read(&coord->inval_evicted_total);
	coord->snap.inval_overflow_cnt =
		(u64)atomic64_read(&coord->inval_overflow_cnt);
	coord->snap.admit_allow_cnt =
		(u64)atomic64_read(&coord->admit_allow_cnt);
	coord->snap.admit_tag_cnt =
		(u64)atomic64_read(&coord->admit_tag_cnt);
	coord->snap.admit_defer_cnt =
		(u64)atomic64_read(&coord->admit_defer_cnt);
	coord->snap.admit_deny_cnt =
		(u64)atomic64_read(&coord->admit_deny_cnt);
	coord->snap.tun_guard_deny_cnt =
		(u64)atomic64_read(&coord->tun_guard_deny_cnt);

	coord->snap.sdt_count = NNP_CANONICAL_TABLE_COUNT;
	for (i = 0U; i < NNP_CANONICAL_TABLE_COUNT; ++i) {
		const struct nnp_abi_table_spec *ts = &NNP_CANONICAL_TABLES[i];
		struct nnp_coord_sdt_snap *ds = &coord->snap.sdts[i];
		u8 sno = ts->hw_sdt_no;
		u32 cap;

		if (ts->storage_type == 3U) {
			cap = is_132 ? ts->base_or_cap_132 :
				       ts->base_or_cap_133;
			if (drv && sno < 128U &&
			    READ_ONCE(drv->zcam_ledger.sdt_cap[sno]) > 0U)
				cap = READ_ONCE(drv->zcam_ledger.sdt_cap[sno]);
		} else {
			cap = ts->depth_entries;
		}
		if ((sno == 2U || sno == 3U || sno == 9U || sno == 10U) &&
		    ddr_cap > 0U)
			cap += ddr_cap;

		ds->sdt_no = sno;
		ds->kind = nnp_coord_sdt_kind(sno);
		ds->stage = nnp_coord_sdt_stage(sno);
		ds->bound = (drv && fw_loaded && sno < 128U &&
			     (READ_ONCE(drv->zcam_ledger.sdt_bound[sno]) ||
			      ts->storage_type != 3U)) ? 1U : 0U;
		ds->active = nnp_coord_sdt_active_ro(vpriv, drv, sno,
						     wifi_peers, tnl46);
		ds->capacity = cap;
		ds->flags = (u32)ts->storage_type;
		if (nnp_fw_is_frozen_wed_sdt(sno))
			ds->flags |= NNP_COORD_SDT_F_FROZEN_WED;
	}

	/* Populate <= 64B stack-safe brief view simultaneously */
	coord->brief.policy_epoch = epoch;
	coord->brief.snap_gen = gen;
	coord->brief.active_feat_mask = feat_or;
	coord->brief.ddr_active = ddr_act;
	coord->brief.ddr_cap = ddr_cap;
	coord->brief.zcam_active = zcam_act;
	coord->brief.zcam_cap = zcam_cap;
	coord->brief.ext_online_mask = coord->snap.ext_online_mask;
	coord->brief.ddr_util_permille = (u16)(ddr_cap ?
		min_t(u64, 1000ULL, ((u64)ddr_act * 1000ULL) / ddr_cap) : 0U);
	coord->brief.zcam_util_permille = (u16)(zcam_cap ?
		min_t(u64, 1000ULL, ((u64)zcam_act * 1000ULL) / zcam_cap) : 0U);
	coord->brief.tun_guard_active =
		READ_ONCE(coord->tun_guard_active) ? 1U : 0U;
	coord->brief.fw_loaded = fw_loaded ? 1U : 0U;
	coord->brief.is_zx279132 = is_132 ? 1U : 0U;
	coord->brief.pad0 = 0U;
	write_sequnlock_irqrestore(&coord->snap_lock, flags);
}

int nnp_coord_read_snapshot(struct nnp_coord_snap *out)
{
	struct nnp_kmod_priv *vpriv;
	struct nnp_coord_state *coord;
	unsigned int seq;

	if (!out)
		return -EINVAL;
	rcu_read_lock();
	vpriv = READ_ONCE(g_coord_primary_vpriv);
	coord = vpriv ? READ_ONCE(vpriv->coord) : NULL;
	if (!coord) {
		rcu_read_unlock();
		return -ENODEV;
	}

	do {
		seq = read_seqbegin(&coord->snap_lock);
		*out = coord->snap;
	} while (read_seqretry(&coord->snap_lock, seq));
	rcu_read_unlock();

	return 0;
}
EXPORT_SYMBOL_GPL(nnp_coord_read_snapshot);

int nnp_coord_read_brief(struct nnp_coord_brief *out)
{
	struct nnp_kmod_priv *vpriv;
	struct nnp_coord_state *coord;
	unsigned int seq;

	if (!out)
		return -EINVAL;
	rcu_read_lock();
	vpriv = READ_ONCE(g_coord_primary_vpriv);
	coord = vpriv ? READ_ONCE(vpriv->coord) : NULL;
	if (!coord) {
		rcu_read_unlock();
		return -ENODEV;
	}

	do {
		seq = read_seqbegin(&coord->snap_lock);
		*out = coord->brief;
	} while (read_seqretry(&coord->snap_lock, seq));
	rcu_read_unlock();

	return 0;
}
EXPORT_SYMBOL_GPL(nnp_coord_read_brief);

/* Caller holds `vpriv->base.datapath_lock`. */
void nnp_coord_sync_tun_guard_locked(struct nnp_kmod_priv *vpriv)
{
	struct nnp_coord_state *coord;
	const struct nnp_driver *drv;
	u64 fakeip_mask = 0ULL, dport_mask = 0ULL;
	u32 p, s;
	unsigned long flags;

	if (!vpriv)
		return;
	coord = READ_ONCE(vpriv->coord);
	drv = vpriv->v2_drv;
	if (!coord || !drv)
		return;

	if (drv->fw_loaded) {
		for (p = 0U; p < NNP_SDT0_MAX_PORTS; ++p) {
			u32 w1;

			if (!drv->sdt0_mgr.seeded[p])
				continue;
			if ((drv->sdt0_mgr.active_feat_mask[p] &
			     NNP_FEAT_TUN_FAKEIP) != 0U)
				fakeip_mask |= BIT_ULL(p);
			w1 = get_unaligned_le32(&drv->sdt0_mgr.rows[p][4]);
			if (nnp_fw_unpack_sdt0_w1_tun_dport_en(w1) != 0U)
				dport_mask |= BIT_ULL(p);
		}
	}

	if (coord->tcp_dport_bits && coord->udp_dport_bits &&
	    coord->slice_valid_bits) {
		for (s = 0U; s < NNP_COORD_SLICE_VALID_WORDS; ++s) {
			u64 vword = 0ULL;
			u32 b;

			for (b = 0U; b < 64U; ++b) {
				u32 idx = s * 64U + b;
				const u8 *row = drv->tun_dport_shadow[idx];
				u32 w0 = get_unaligned_le32(&row[0]);
				u64 mask64 = 0ULL;

				if ((w0 & 0x80000000U) != 0U) {
					vword |= BIT_ULL(b);
					mask64 = (u64)get_unaligned_le32(&row[4]) |
						 ((u64)get_unaligned_le32(&row[8]) << 32);
				}
				if (idx < NNP_COORD_DPORT_WORDS)
					WRITE_ONCE(coord->tcp_dport_bits[idx],
						   mask64);
				else
					WRITE_ONCE(coord->udp_dport_bits[idx - NNP_COORD_DPORT_WORDS],
						   mask64);
			}
			WRITE_ONCE(coord->slice_valid_bits[s], vword);
		}
	}

	write_seqlock_irqsave(&coord->snap_lock, flags);
	coord->port_fakeip_mask64 = fakeip_mask;
	coord->port_tun_dport_mask64 = dport_mask;
	WRITE_ONCE(coord->tun_guard_active,
		   (fakeip_mask != 0ULL || dport_mask != 0ULL));
	write_sequnlock_irqrestore(&coord->snap_lock, flags);
}

u64 nnp_coord_bump_policy_epoch(struct nnp_kmod_priv *vpriv)
{
	struct nnp_coord_state *coord;

	if (!vpriv)
		return 0ULL;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return 0ULL;
	return (u64)atomic64_inc_return(&coord->policy_epoch);
}

u64 nnp_coord_get_policy_epoch(const struct nnp_kmod_priv *vpriv)
{
	struct nnp_coord_state *coord;

	if (!vpriv)
		return 0ULL;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return 0ULL;
	return (u64)atomic64_read(&coord->policy_epoch);
}

void nnp_coord_record_inval_stats(struct nnp_kmod_priv *vpriv, u32 evicted)
{
	struct nnp_coord_state *coord;

	if (!vpriv)
		return;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return;
	atomic64_inc(&coord->inval_events_total);
	if (evicted > 0U)
		atomic64_add((s64)evicted, &coord->inval_evicted_total);
}

static u8 nnp_coord_check_tun_shadow_ro(const struct nnp_kmod_priv *vpriv,
					const struct nnp_coord_state *coord,
					const struct nnp_admit_flow_ctx *ctx)
{
	u8 bucket6 = 0U;

	if (ctx->is_4in6)
		return NNP_ADMIT_REASON_NONE;

	if (ctx->is_ipv6) {
		struct in6_addr s6, d6;
		u32 k;

		for (k = 0U; k < 4U; ++k) {
			s6.s6_addr32[k] = htonl(ctx->sip6_h[k]);
			d6.s6_addr32[k] = htonl(ctx->dip6_h[k]);
		}
		if (nnp_ctl_tun_v2_is_fakeip_v6(vpriv, &d6) ||
		    nnp_ctl_tun_v2_is_fakeip_v6(vpriv, &s6))
			return NNP_ADMIT_REASON_TUN_FAKEIP;
		return NNP_ADMIT_REASON_NONE;
	}

	if (READ_ONCE(coord->tun_guard_active) && ctx->in_port < 64U) {
		u64 fakeip_mask, dport_mask;
		unsigned int seq;

		do {
			seq = read_seqbegin(&coord->snap_lock);
			fakeip_mask = coord->port_fakeip_mask64;
			dport_mask = coord->port_tun_dport_mask64;
		} while (read_seqretry(&coord->snap_lock, seq));

		if ((fakeip_mask & BIT_ULL(ctx->in_port)) != 0ULL &&
		    nnp_fakeip_match_and_bucket6(ctx->sip_h, ctx->dip_h,
						 ctx->sport, ctx->dport,
						 &bucket6)) {
			bool punt = true;
			bool dport_bypass = false;
			u8 reason = NNP_ADMIT_REASON_TUN_FAKEIP;

			if ((dport_mask & BIT_ULL(ctx->in_port)) != 0ULL &&
			    (ctx->proto == IPPROTO_TCP ||
			     ctx->proto == IPPROTO_UDP) &&
			    coord->tcp_dport_bits && coord->udp_dport_bits &&
			    coord->slice_valid_bits) {
				u16 slice11 = nnp_tun_dport_slice_index(
					ctx->proto == IPPROTO_UDP, ctx->dport);
				u64 vword = READ_ONCE(
					coord->slice_valid_bits[slice11 >> 6]);

				if (((vword >> (slice11 & 63U)) & 1ULL) != 0ULL) {
					u64 m64 = (slice11 < NNP_COORD_DPORT_WORDS) ?
						READ_ONCE(coord->tcp_dport_bits[slice11]) :
						READ_ONCE(coord->udp_dport_bits[slice11 - NNP_COORD_DPORT_WORDS]);

					punt = ((m64 >> (ctx->dport & 63U)) & 1ULL) != 0ULL;
					if (punt)
						reason = NNP_ADMIT_REASON_TUN_DPORT;
					else
						dport_bypass = true;
				}
			}
			if (punt)
				return reason;
			if (dport_bypass)
				return NNP_ADMIT_REASON_NONE;
		}
	}

	if (nnp_ctl_tun_v2_is_fakeip_v4(vpriv, htonl(ctx->dip_h)) ||
	    nnp_ctl_tun_v2_is_fakeip_v4(vpriv, htonl(ctx->sip_h)))
		return NNP_ADMIT_REASON_TUN_FAKEIP;

	return NNP_ADMIT_REASON_NONE;
}

enum nnp_admit_verdict nnp_coord_eval_admit(struct nnp_kmod_priv *vpriv,
					    const struct nnp_admit_flow_ctx *ctx,
					    struct nnp_admit_tags *out_tags,
					    bool dry_run,
					    u8 *out_reason)
{
	struct nnp_coord_state *coord;
	struct nnp_admit_tags merged;
	enum nnp_admit_verdict verdict = NNP_ADMIT_ALLOW;
	u8 mode, tun_reason;

	if (out_reason)
		*out_reason = NNP_ADMIT_REASON_NONE;
	if (out_tags)
		memset(out_tags, 0, sizeof(*out_tags));
	if (!vpriv || !ctx)
		return NNP_ADMIT_ALLOW;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return NNP_ADMIT_ALLOW;

	memset(&merged, 0, sizeof(merged));
	if (unlikely(atomic_read(&coord->soe_active_tunnels) > 0 &&
		     (ctx->proto == IPPROTO_ESP ||
		      (ctx->proto == IPPROTO_UDP &&
		       (ctx->dport == 4500U || ctx->sport == 4500U))))) {
		if (out_reason)
			*out_reason = NNP_ADMIT_REASON_SOE_TUNNEL;
		if (!dry_run)
			atomic64_inc(&coord->admit_deny_cnt);
		return NNP_ADMIT_DENY;
	}
	mode = READ_ONCE(coord->tun_guard_mode);
	if (mode != NNP_COORD_TUN_GUARD_OFF) {
		tun_reason = nnp_coord_check_tun_shadow_ro(vpriv, coord, ctx);
		if (tun_reason != NNP_ADMIT_REASON_NONE) {
			if (!dry_run)
				atomic64_inc(&coord->tun_guard_deny_cnt);
			if (out_reason)
				*out_reason = tun_reason;
			if (mode == NNP_COORD_TUN_GUARD_ENFORCE) {
				if (!dry_run)
					atomic64_inc(&coord->admit_deny_cnt);
				return NNP_ADMIT_DENY;
			}
		}
	}

	if (unlikely(atomic_read(&coord->ext_admit_cnt) > 0)) {
		const struct nnp_admit_table *tbl;
		bool saw_defer = false;
		u8 i;

		rcu_read_lock();
		tbl = rcu_dereference(coord->ext_admit_tbl);
		if (tbl) {
			for (i = 0U; i < tbl->count; ++i) {
				struct nnp_admit_slot *slot = tbl->slots[i];
				struct nnp_admit_tags local_tags;
				enum nnp_admit_verdict v;

				if (!slot || !slot->ops.check)
					continue;
				memset(&local_tags, 0, sizeof(local_tags));
				v = slot->ops.check(ctx, &local_tags,
						    slot->ops.priv);
				if (v == NNP_ADMIT_DENY) {
					if (!dry_run)
						atomic64_inc(&slot->hits_deny);
					verdict = NNP_ADMIT_DENY;
					if (out_reason)
						*out_reason = NNP_ADMIT_REASON_EXT_HOOK;
					break;
				}
				if (v == NNP_ADMIT_DEFER) {
					if (!dry_run)
						atomic64_inc(&slot->hits_defer);
					saw_defer = true;
					if (out_reason &&
					    *out_reason == NNP_ADMIT_REASON_NONE)
						*out_reason = NNP_ADMIT_REASON_EXT_HOOK;
					continue;
				}
				if (v == NNP_ADMIT_TAG) {
					if (!dry_run)
						atomic64_inc(&slot->hits_tag);
					if ((local_tags.mask & NNP_ADMIT_TAG_F_QUEUE) &&
					    !(merged.mask & NNP_ADMIT_TAG_F_QUEUE)) {
						merged.mask |= NNP_ADMIT_TAG_F_QUEUE;
						merged.egress_queue =
							local_tags.egress_queue;
					}
					if ((local_tags.mask & NNP_ADMIT_TAG_F_DSCP) &&
					    !(merged.mask & NNP_ADMIT_TAG_F_DSCP)) {
						merged.mask |= NNP_ADMIT_TAG_F_DSCP;
						merged.dscp = local_tags.dscp;
					}
					if ((local_tags.mask & NNP_ADMIT_TAG_F_PLCR) &&
					    !(merged.mask & NNP_ADMIT_TAG_F_PLCR)) {
						merged.mask |= NNP_ADMIT_TAG_F_PLCR;
						merged.plcr_cir_kbps =
							local_tags.plcr_cir_kbps;
					}
					continue;
				}
				if (!dry_run)
					atomic64_inc(&slot->hits_allow);
			}
		}
		rcu_read_unlock();

		if (verdict != NNP_ADMIT_DENY && saw_defer)
			verdict = NNP_ADMIT_DEFER;
	}

	if (verdict == NNP_ADMIT_ALLOW && merged.mask != 0U)
		verdict = NNP_ADMIT_TAG;
	if (out_tags && verdict == NNP_ADMIT_TAG)
		*out_tags = merged;

	if (!dry_run) {
		switch (verdict) {
		case NNP_ADMIT_TAG:
			atomic64_inc(&coord->admit_tag_cnt);
			break;
		case NNP_ADMIT_DEFER:
			atomic64_inc(&coord->admit_defer_cnt);
			break;
		case NNP_ADMIT_DENY:
			atomic64_inc(&coord->admit_deny_cnt);
			break;
		default:
			atomic64_inc(&coord->admit_allow_cnt);
			break;
		}
	}
	return verdict;
}

int nnp_coord_register_admit(const struct nnp_admit_ops *ops)
{
	struct nnp_kmod_priv *vpriv = READ_ONCE(g_coord_primary_vpriv);
	struct nnp_coord_state *coord;
	struct nnp_admit_table *old_tbl, *new_tbl;
	struct nnp_admit_slot *slot;
	u8 i, pos;

	if (!ops || !ops->name || !ops->name[0] || !ops->check)
		return -EINVAL;
	if (!vpriv)
		return -ENODEV;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return -ENODEV;

	mutex_lock(&coord->ext_admit_lock);
	old_tbl = rcu_dereference_protected(
		coord->ext_admit_tbl,
		lockdep_is_held(&coord->ext_admit_lock));
	if (old_tbl) {
		if (old_tbl->count >= NNP_COORD_MAX_EXT_ADMIT) {
			mutex_unlock(&coord->ext_admit_lock);
			return -ENOSPC;
		}
		for (i = 0U; i < old_tbl->count; ++i) {
			if (strcmp(old_tbl->slots[i]->name_buf,
				   ops->name) == 0) {
				mutex_unlock(&coord->ext_admit_lock);
				return -EEXIST;
			}
		}
	}

	slot = kzalloc(sizeof(*slot), GFP_KERNEL);
	new_tbl = kzalloc(sizeof(*new_tbl), GFP_KERNEL);
	if (!slot || !new_tbl) {
		kfree(new_tbl);
		kfree(slot);
		mutex_unlock(&coord->ext_admit_lock);
		return -ENOMEM;
	}
	strscpy(slot->name_buf, ops->name, sizeof(slot->name_buf));
	slot->ops = *ops;
	slot->ops.name = slot->name_buf;

	pos = 0U;
	if (old_tbl) {
		while (pos < old_tbl->count &&
		       old_tbl->slots[pos]->ops.priority <= ops->priority) {
			new_tbl->slots[pos] = old_tbl->slots[pos];
			pos++;
		}
		new_tbl->slots[pos] = slot;
		for (i = pos; i < old_tbl->count; ++i)
			new_tbl->slots[i + 1U] = old_tbl->slots[i];
		new_tbl->count = (u8)(old_tbl->count + 1U);
	} else {
		new_tbl->slots[0] = slot;
		new_tbl->count = 1U;
	}

	rcu_assign_pointer(coord->ext_admit_tbl, new_tbl);
	atomic_set(&coord->ext_admit_cnt, (int)new_tbl->count);
	mutex_unlock(&coord->ext_admit_lock);

	if (old_tbl) {
		synchronize_rcu();
		kfree(old_tbl);
	}
	nnp_coord_refresh_snapshot(vpriv);
	return 0;
}
EXPORT_SYMBOL_GPL(nnp_coord_register_admit);

void nnp_coord_unregister_admit(const char *name)
{
	struct nnp_kmod_priv *vpriv = READ_ONCE(g_coord_primary_vpriv);
	struct nnp_coord_state *coord;
	struct nnp_admit_table *old_tbl, *new_tbl = NULL;
	struct nnp_admit_slot *removed = NULL;
	u8 i, j = 0U;

	if (!name || !name[0] || !vpriv)
		return;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return;

	mutex_lock(&coord->ext_admit_lock);
	old_tbl = rcu_dereference_protected(
		coord->ext_admit_tbl,
		lockdep_is_held(&coord->ext_admit_lock));
	if (!old_tbl) {
		mutex_unlock(&coord->ext_admit_lock);
		return;
	}
	for (i = 0U; i < old_tbl->count; ++i) {
		if (strcmp(old_tbl->slots[i]->name_buf, name) == 0) {
			removed = old_tbl->slots[i];
			break;
		}
	}
	if (!removed) {
		mutex_unlock(&coord->ext_admit_lock);
		return;
	}
	if (old_tbl->count > 1U) {
		new_tbl = kzalloc(sizeof(*new_tbl), GFP_KERNEL);
		if (new_tbl) {
			for (i = 0U; i < old_tbl->count; ++i) {
				if (old_tbl->slots[i] != removed)
					new_tbl->slots[j++] = old_tbl->slots[i];
			}
			new_tbl->count = j;
		} else {
			/* OOM fallback: quiesce readers and compact old_tbl in place */
			rcu_assign_pointer(coord->ext_admit_tbl, NULL);
			synchronize_rcu();
			for (i = 0U; i < old_tbl->count; ++i) {
				if (old_tbl->slots[i] != removed)
					old_tbl->slots[j++] = old_tbl->slots[i];
			}
			old_tbl->count = j;
			rcu_assign_pointer(coord->ext_admit_tbl, old_tbl);
			atomic_set(&coord->ext_admit_cnt, (int)old_tbl->count);
			mutex_unlock(&coord->ext_admit_lock);
			kfree(removed);
			nnp_coord_refresh_snapshot(vpriv);
			return;
		}
	}
	rcu_assign_pointer(coord->ext_admit_tbl, new_tbl);
	atomic_set(&coord->ext_admit_cnt, new_tbl ? (int)new_tbl->count : 0);
	mutex_unlock(&coord->ext_admit_lock);

	synchronize_rcu();
	kfree(old_tbl);
	kfree(removed);
	nnp_coord_refresh_snapshot(vpriv);
}
EXPORT_SYMBOL_GPL(nnp_coord_unregister_admit);

int nnp_coord_set_tun_guard_mode(struct nnp_kmod_priv *vpriv, u8 mode)
{
	struct nnp_coord_state *coord;

	if (!vpriv || mode > NNP_COORD_TUN_GUARD_ENFORCE)
		return -EINVAL;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return -ENODEV;
	WRITE_ONCE(coord->tun_guard_mode, mode);
	nnp_coord_bump_policy_epoch(vpriv);
	nnp_coord_refresh_snapshot(vpriv);
	return 0;
}

u8 nnp_coord_get_tun_guard_mode(const struct nnp_kmod_priv *vpriv)
{
	struct nnp_coord_state *coord;

	if (!vpriv)
		return NNP_COORD_TUN_GUARD_OFF;
	coord = READ_ONCE(vpriv->coord);
	return coord ? READ_ONCE(coord->tun_guard_mode) :
		       NNP_COORD_TUN_GUARD_OFF;
}

void nnp_coord_admit_debugfs_show(struct seq_file *m,
				  struct nnp_kmod_priv *vpriv)
{
	struct nnp_coord_state *coord;
	const struct nnp_admit_table *tbl;
	const char *mstr;
	u8 mode, i;

	if (!m || !vpriv)
		return;
	coord = READ_ONCE(vpriv->coord);
	if (!coord) {
		seq_puts(m, "coord: uninitialized\n");
		return;
	}
	mode = READ_ONCE(coord->tun_guard_mode);
	mstr = (mode == NNP_COORD_TUN_GUARD_ENFORCE) ? "enforce" :
	       (mode == NNP_COORD_TUN_GUARD_DRY_RUN) ? "dry-run" : "off";

	seq_printf(m, "tun_shadow_guard: mode=%u (%s) active=%u deny=%lld\n",
		   mode, mstr, READ_ONCE(coord->tun_guard_active) ? 1U : 0U,
		   (long long)atomic64_read(&coord->tun_guard_deny_cnt));
	seq_printf(m, "verdicts: allow=%lld tag=%lld defer=%lld deny=%lld\n",
		   (long long)atomic64_read(&coord->admit_allow_cnt),
		   (long long)atomic64_read(&coord->admit_tag_cnt),
		   (long long)atomic64_read(&coord->admit_defer_cnt),
		   (long long)atomic64_read(&coord->admit_deny_cnt));
	seq_printf(m, "ext_hooks: %d / %u\n",
		   atomic_read(&coord->ext_admit_cnt),
		   NNP_COORD_MAX_EXT_ADMIT);

	rcu_read_lock();
	tbl = rcu_dereference(coord->ext_admit_tbl);
	if (tbl) {
		for (i = 0U; i < tbl->count; ++i) {
			const struct nnp_admit_slot *s = tbl->slots[i];

			if (!s)
				continue;
			seq_printf(m, "  [%u] name=%s prio=%u allow=%lld tag=%lld defer=%lld deny=%lld\n",
				   i, s->name_buf, s->ops.priority,
				   (long long)atomic64_read(&s->hits_allow),
				   (long long)atomic64_read(&s->hits_tag),
				   (long long)atomic64_read(&s->hits_defer),
				   (long long)atomic64_read(&s->hits_deny));
		}
	}
	rcu_read_unlock();
}

/*
 * Static invalidation dispatch (caller holds `vpriv->base.datapath_lock`).
 * Strictly preserves static policy tables (`SDT 11/14/15/16/26`) and frozen
 * WED tables (`SDT 17/18`).
 */
u32 nnp_coord_inval_locked(struct nnp_kmod_priv *vpriv,
			   const struct nnp_coord_inval_ev *ev,
			   bool *out_need_resync)
{
	u32 evicted = 0U;
	bool need_resync = false;

	if (!vpriv || !ev)
		return 0U;

	switch (ev->kind) {
	case NNP_COORD_INVAL_PORT_MASK:
		if (ev->port_mask != 0ULL) {
			nnp_coord_bump_soe_outer_epoch(vpriv);
			evicted += nnp_flow_offload_flush_port_mask_bidir_locked(
				vpriv, ev->port_mask);
			evicted += nnp_xlate_offload_flush_ports_mask_count_locked(
				vpriv, ev->port_mask);
			need_resync = evicted > 0U ||
				      (ev->flags & NNP_COORD_INVAL_F_RESYNC_FT);
		}
		break;
	case NNP_COORD_INVAL_MAC: {
		bool all = (ev->flags & NNP_COORD_INVAL_F_FLUSH_ALL) != 0U;

		evicted += nnp_flow_offload_evict_roam_locked(
			vpriv, ev->mac, ev->wcid12, all);
		need_resync = evicted > 0U ||
			      (ev->flags & NNP_COORD_INVAL_F_RESYNC_FT);
		break;
	}
	case NNP_COORD_INVAL_IP4:
		nnp_coord_bump_soe_outer_epoch(vpriv);
		evicted += nnp_flow_offload_flush_ip4_locked(vpriv, ev->ip4_h);
		evicted += nnp_xlate_offload_flush_ip4_locked(vpriv, ev->ip4_h);
		/* Hybrid SDT 6 VXLAN: warn/log only, never delete static TEP */
		if (vpriv->v2_drv && vpriv->v2_drv->vxlan_teps_installed > 0U &&
		    vpriv->base.dev)
			dev_dbg(vpriv->base.dev,
				"nnp_coord: IPv4 down with %u VXLAN TEPs active (static preserved)\n",
				vpriv->v2_drv->vxlan_teps_installed);
		need_resync = true;
		break;
	case NNP_COORD_INVAL_IP6:
		nnp_coord_bump_soe_outer_epoch(vpriv);
		evicted += nnp_flow_offload_flush_ip6_locked(vpriv, ev->ip6_h);
		evicted += nnp_xlate_offload_flush_ip6_locked(vpriv, ev->ip6_h);
		need_resync = true;
		break;
	case NNP_COORD_INVAL_POLICY_TUN:
		nnp_coord_bump_policy_epoch(vpriv);
		nnp_coord_sync_tun_guard_locked(vpriv);
		evicted += nnp_flow_offload_evict_tun_conflicts_locked(vpriv);
		need_resync = true;
		break;
	case NNP_COORD_INVAL_POLICY_QOS:
		nnp_coord_bump_policy_epoch(vpriv);
		need_resync = (ev->flags & NNP_COORD_INVAL_F_RESYNC_FT) != 0U;
		break;
	case NNP_COORD_INVAL_PON_L2B: {
		struct nnp_coord_state *coord = READ_ONCE(vpriv->coord);

		evicted += nnp_kmod_flush_pon_l2b_locked(vpriv);
		if (coord)
			atomic64_inc(&coord->pon_l2b_inval_gen);
		need_resync = false;
		break;
	}
	case NNP_COORD_INVAL_SOE_TUNNEL: {
		struct nnp_coord_state *coord = READ_ONCE(vpriv->coord);
		nnp_coord_soe_inval_fn cb = NULL;

		if (coord) {
			atomic64_inc(&coord->soe_inval_cnt);
			cb = READ_ONCE(coord->soe_inval_cb);
		}
		if (ev->flags & NNP_COORD_INVAL_F_SOE_SA) {
			evicted += nnp_flow_offload_flush_port_mask_bidir_locked(
				vpriv, BIT_ULL(NNP_FW_SOE_TX_VPORT));
			nnp_soe_ipsec_untrack_rx_all();
			need_resync = true;
		}
		if (cb)
			cb(vpriv, ev->flags);
		if (ev->flags & NNP_COORD_INVAL_F_RESYNC_FT)
			need_resync = true;
		break;
	}
	default:
		break;
	}

	nnp_coord_record_inval_stats(vpriv, evicted);
	if (out_need_resync)
		*out_need_resync = need_resync;
	return evicted;
}

void nnp_coord_inval_async(struct nnp_kmod_priv *vpriv,
			   const struct nnp_coord_inval_ev *ev)
{
	struct nnp_coord_state *coord;
	unsigned long flags;
	bool should_queue = false;

	if (!vpriv || !ev || ev->kind == NNP_COORD_INVAL_NONE)
		return;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return;

	spin_lock_irqsave(&coord->q_lock, flags);
	if (coord->stopping || !coord->inval_wq) {
		spin_unlock_irqrestore(&coord->q_lock, flags);
		return;
	}
	if (coord->q_count < NNP_COORD_INVAL_RING_CAP) {
		coord->ring[coord->q_tail] = *ev;
		coord->q_tail = (u8)((coord->q_tail + 1U) %
				     NNP_COORD_INVAL_RING_CAP);
		coord->q_count++;
		should_queue = true;
	} else {
		if (ev->kind == NNP_COORD_INVAL_PORT_MASK)
			coord->overflow_port_mask |= ev->port_mask;
		else if (ev->kind == NNP_COORD_INVAL_PON_L2B)
			coord->overflow_pon_l2b = true;
		else if (ev->kind == NNP_COORD_INVAL_SOE_TUNNEL)
			coord->overflow_soe_tunnel = true;
		coord->overflow_resync = true;
		atomic64_inc(&coord->inval_overflow_cnt);
		should_queue = true;
	}
	spin_unlock_irqrestore(&coord->q_lock, flags);

	if (should_queue)
		queue_work(coord->inval_wq, &coord->inval_work);
}

void nnp_coord_inval_pon_l2b_async(struct nnp_kmod_priv *vpriv)
{
	struct nnp_coord_inval_ev ev;

	if (!vpriv)
		return;
	memset(&ev, 0, sizeof(ev));
	ev.kind = NNP_COORD_INVAL_PON_L2B;
	nnp_coord_inval_async(vpriv, &ev);
}

u64 nnp_coord_get_pon_l2b_inval_gen(const struct nnp_kmod_priv *vpriv)
{
	const struct nnp_coord_state *coord;

	if (!vpriv)
		return 0ULL;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return 0ULL;
	return (u64)atomic64_read(&coord->pon_l2b_inval_gen);
}

u64 nnp_coord_bump_soe_outer_epoch(struct nnp_kmod_priv *vpriv)
{
	struct nnp_coord_state *coord;

	if (!vpriv)
		return 0ULL;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return 0ULL;
	return (u64)atomic64_inc_return(&coord->soe_outer_epoch);
}

u64 nnp_coord_get_soe_outer_epoch(const struct nnp_kmod_priv *vpriv)
{
	const struct nnp_coord_state *coord;

	if (!vpriv)
		return 0ULL;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return 0ULL;
	return (u64)atomic64_read(&coord->soe_outer_epoch);
}

u64 nnp_coord_bump_soe_sa_epoch(struct nnp_kmod_priv *vpriv)
{
	struct nnp_coord_state *coord;

	if (!vpriv)
		return 0ULL;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return 0ULL;
	return (u64)atomic64_inc_return(&coord->soe_sa_epoch);
}

u64 nnp_coord_get_soe_sa_epoch(const struct nnp_kmod_priv *vpriv)
{
	const struct nnp_coord_state *coord;

	if (!vpriv)
		return 0ULL;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return 0ULL;
	return (u64)atomic64_read(&coord->soe_sa_epoch);
}

void nnp_coord_inval_soe_async(struct nnp_kmod_priv *vpriv, u8 flags)
{
	struct nnp_coord_inval_ev ev;

	if (!vpriv)
		return;
	if ((flags & NNP_COORD_INVAL_F_SOE_OUTER) || !flags)
		nnp_coord_bump_soe_outer_epoch(vpriv);
	if (flags & NNP_COORD_INVAL_F_SOE_SA)
		nnp_coord_bump_soe_sa_epoch(vpriv);
	memset(&ev, 0, sizeof(ev));
	ev.kind = NNP_COORD_INVAL_SOE_TUNNEL;
	ev.flags = flags;
	nnp_coord_inval_async(vpriv, &ev);
}

void nnp_coord_set_soe_active_tunnels(struct nnp_kmod_priv *vpriv, int count)
{
	struct nnp_coord_state *coord;

	if (!vpriv)
		return;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return;
	atomic_set(&coord->soe_active_tunnels, count < 0 ? 0 : count);
}

void nnp_coord_register_soe_inval_cb(struct nnp_kmod_priv *vpriv,
				     nnp_coord_soe_inval_fn fn)
{
	struct nnp_coord_state *coord;

	if (!vpriv)
		return;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return;
	WRITE_ONCE(coord->soe_inval_cb, fn);
}

static void nnp_coord_inval_work_fn(struct work_struct *work)
{
	struct nnp_coord_state *coord =
		container_of(work, struct nnp_coord_state, inval_work);
	struct nnp_kmod_priv *vpriv = coord->vpriv;
	bool any_resync = false;
	bool any_pon_l2b = false;
	bool any_processed = false;

	if (!vpriv)
		return;

	for (;;) {
		struct nnp_coord_inval_ev ev;
		bool has_ev = false;
		bool ovf_resync = false;
		bool ovf_pon_l2b = false;
		bool ovf_soe_tunnel = false;
		u64 ovf_pmask = 0ULL;
		bool need_resync = false;
		unsigned long flags;

		spin_lock_irqsave(&coord->q_lock, flags);
		if (coord->q_count > 0U) {
			ev = coord->ring[coord->q_head];
			coord->q_head = (u8)((coord->q_head + 1U) %
					     NNP_COORD_INVAL_RING_CAP);
			coord->q_count--;
			has_ev = true;
		} else if (coord->overflow_resync ||
			   coord->overflow_pon_l2b ||
			   coord->overflow_soe_tunnel ||
			   coord->overflow_port_mask != 0ULL) {
			ovf_resync = coord->overflow_resync;
			ovf_pon_l2b = coord->overflow_pon_l2b;
			ovf_soe_tunnel = coord->overflow_soe_tunnel;
			ovf_pmask = coord->overflow_port_mask;
			coord->overflow_resync = false;
			coord->overflow_pon_l2b = false;
			coord->overflow_soe_tunnel = false;
			coord->overflow_port_mask = 0ULL;
		}
		spin_unlock_irqrestore(&coord->q_lock, flags);

		if (has_ev) {
			mutex_lock(&vpriv->base.datapath_lock);
			(void)nnp_coord_inval_locked(vpriv, &ev, &need_resync);
			mutex_unlock(&vpriv->base.datapath_lock);
			any_resync |= need_resync;
			if (ev.kind == NNP_COORD_INVAL_PON_L2B)
				any_pon_l2b = true;
			any_processed = true;
			continue;
		}
		if (ovf_soe_tunnel) {
			memset(&ev, 0, sizeof(ev));
			ev.kind = NNP_COORD_INVAL_SOE_TUNNEL;
			ev.flags = NNP_COORD_INVAL_F_SOE_OUTER |
				   NNP_COORD_INVAL_F_SOE_SA;
			mutex_lock(&vpriv->base.datapath_lock);
			(void)nnp_coord_inval_locked(vpriv, &ev, &need_resync);
			mutex_unlock(&vpriv->base.datapath_lock);
			any_resync |= need_resync;
			any_processed = true;
		}
		if (ovf_pon_l2b) {
			memset(&ev, 0, sizeof(ev));
			ev.kind = NNP_COORD_INVAL_PON_L2B;
			mutex_lock(&vpriv->base.datapath_lock);
			(void)nnp_coord_inval_locked(vpriv, &ev, &need_resync);
			mutex_unlock(&vpriv->base.datapath_lock);
			any_pon_l2b = true;
			any_processed = true;
		}
		if (ovf_pmask != 0ULL) {
			memset(&ev, 0, sizeof(ev));
			ev.kind = NNP_COORD_INVAL_PORT_MASK;
			ev.port_mask = ovf_pmask;
			ev.flags = NNP_COORD_INVAL_F_RESYNC_FT;
			mutex_lock(&vpriv->base.datapath_lock);
			(void)nnp_coord_inval_locked(vpriv, &ev, &need_resync);
			mutex_unlock(&vpriv->base.datapath_lock);
			any_resync = true;
			any_processed = true;
			continue;
		}
		if (ovf_resync)
			any_resync = true;
		break;
	}

	if (any_processed)
		nnp_coord_refresh_snapshot(vpriv);

	/* CRITICAL LOCK ORDER: ALWAYS invoke resync hooks outside `datapath_lock`! */
	if (any_pon_l2b)
		nnp_kmod_queue_l2_fdb_resync(vpriv);
	if (any_resync)
		nf_flow_table_hw_resync(&init_net);
}

int nnp_coord_init(struct nnp_kmod_priv *vpriv)
{
	struct nnp_coord_state *coord;

	if (!vpriv)
		return -EINVAL;
	if (vpriv->coord)
		return 0;

	coord = kzalloc(sizeof(*coord), GFP_KERNEL);
	if (!coord)
		return -ENOMEM;

	coord->tcp_dport_bits = kcalloc(NNP_COORD_DPORT_WORDS, sizeof(u64),
					GFP_KERNEL);
	coord->udp_dport_bits = kcalloc(NNP_COORD_DPORT_WORDS, sizeof(u64),
					GFP_KERNEL);
	coord->slice_valid_bits = kcalloc(NNP_COORD_SLICE_VALID_WORDS,
					  sizeof(u64), GFP_KERNEL);
	if (!coord->tcp_dport_bits || !coord->udp_dport_bits ||
	    !coord->slice_valid_bits) {
		kfree(coord->slice_valid_bits);
		kfree(coord->udp_dport_bits);
		kfree(coord->tcp_dport_bits);
		kfree(coord);
		return -ENOMEM;
	}

	coord->vpriv = vpriv;
	seqlock_init(&coord->snap_lock);
	spin_lock_init(&coord->q_lock);
	mutex_init(&coord->ext_admit_lock);
	atomic_set(&coord->ext_admit_cnt, 0);
	RCU_INIT_POINTER(coord->ext_admit_tbl, NULL);
	atomic64_set(&coord->policy_epoch, 1);
	atomic64_set(&coord->snap_gen, 0);
	atomic64_set(&coord->inval_events_total, 0);
	atomic64_set(&coord->inval_evicted_total, 0);
	atomic64_set(&coord->inval_overflow_cnt, 0);
	coord->tun_guard_mode = NNP_COORD_TUN_GUARD_ENFORCE;

	INIT_WORK(&coord->inval_work, nnp_coord_inval_work_fn);
	coord->inval_wq = alloc_ordered_workqueue("nnp-inval", 0);
	if (!coord->inval_wq) {
		kfree(coord->slice_valid_bits);
		kfree(coord->udp_dport_bits);
		kfree(coord->tcp_dport_bits);
		kfree(coord);
		return -ENOMEM;
	}

	WRITE_ONCE(vpriv->coord, coord);
	WRITE_ONCE(g_coord_primary_vpriv, vpriv);

	mutex_lock(&vpriv->base.datapath_lock);
	nnp_coord_sync_tun_guard_locked(vpriv);
	mutex_unlock(&vpriv->base.datapath_lock);
	nnp_coord_refresh_snapshot(vpriv);
	return 0;
}

/*
 * Phase A teardown: stop `inval_wq` & external admit hooks BEFORE `xlate` and
 * `flow_offload` are destroyed, while keeping `vpriv->coord` alive until
 * `flow_offload_fini` and `debugfs_remove_recursive` complete.
 */
void nnp_coord_quiesce(struct nnp_kmod_priv *vpriv)
{
	struct nnp_coord_state *coord;
	struct workqueue_struct *wq;
	struct nnp_admit_table *tbl;
	unsigned long flags;
	u8 i;

	if (!vpriv)
		return;
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return;

	if (READ_ONCE(g_coord_primary_vpriv) == vpriv)
		WRITE_ONCE(g_coord_primary_vpriv, NULL);

	spin_lock_irqsave(&coord->q_lock, flags);
	coord->stopping = true;
	wq = coord->inval_wq;
	coord->inval_wq = NULL;
	spin_unlock_irqrestore(&coord->q_lock, flags);

	if (wq) {
		flush_workqueue(wq);
		destroy_workqueue(wq);
	}

	mutex_lock(&coord->ext_admit_lock);
	tbl = rcu_dereference_protected(
		coord->ext_admit_tbl,
		lockdep_is_held(&coord->ext_admit_lock));
	RCU_INIT_POINTER(coord->ext_admit_tbl, NULL);
	atomic_set(&coord->ext_admit_cnt, 0);
	mutex_unlock(&coord->ext_admit_lock);
	if (tbl) {
		synchronize_rcu();
		for (i = 0U; i < tbl->count; ++i)
			kfree(tbl->slots[i]);
		kfree(tbl);
	}
}

/*
 * Phase B teardown: called AFTER `nnp_flow_offload_fini` and
 * `debugfs_remove_recursive` so no in-flight reader or work item can reference
 * `coord` across `kfree`.
 */
void nnp_coord_free(struct nnp_kmod_priv *vpriv)
{
	struct nnp_coord_state *coord;

	if (!vpriv)
		return;
	nnp_coord_quiesce(vpriv);
	coord = READ_ONCE(vpriv->coord);
	if (!coord)
		return;

	WRITE_ONCE(vpriv->coord, NULL);
	synchronize_rcu();

	kfree(coord->slice_valid_bits);
	kfree(coord->udp_dport_bits);
	kfree(coord->tcp_dport_bits);
	kfree(coord);
}

static void nnp_coord_fill_overview(struct nnp_pipeline_query_req *req,
				    const struct nnp_coord_snap *snap)
{
	u32 i, cnt;

	req->chip_id = snap->chip_id;
	req->abi_major = snap->abi_major;
	req->abi_minor = snap->abi_minor;
	req->supported_feat_mask = snap->supported_feat_mask;
	req->active_feat_mask = snap->active_feat_mask;
	req->ext_online_mask = snap->ext_online_mask;
	req->policy_epoch = snap->policy_epoch;
	req->snap_gen = snap->snap_gen;
	req->updated_ns = snap->updated_ns;
	req->ddr_active = snap->ddr_active;
	req->ddr_cap = snap->ddr_cap;
	req->zcam_active = snap->zcam_active;
	req->zcam_cap = snap->zcam_cap;
	req->zcam_victim_active = snap->zcam_victim_active;
	req->zcam_victim_cap = snap->zcam_victim_cap;
	req->installed_v4 = snap->installed_v4;
	req->installed_v6_exact = snap->installed_v6_exact;
	req->installed_v6_napt66 = snap->installed_v6_napt66;
	req->tnl_4in6_active = snap->tnl_4in6_active;
	req->xlate_active = snap->xlate_active;
	req->tc_rules_active = snap->tc_rules_active;
	req->wifi_peers = snap->wifi_peers;
	req->ext_admit_cnt = snap->ext_admit_cnt;
	req->tun_guard_mode = snap->tun_guard_mode;
	req->inval_events_total = snap->inval_events_total;
	req->inval_evicted_total = snap->inval_evicted_total;
	req->inval_overflow_cnt = snap->inval_overflow_cnt;
	req->admit_allow_cnt = snap->admit_allow_cnt;
	req->admit_tag_cnt = snap->admit_tag_cnt;
	req->admit_defer_cnt = snap->admit_defer_cnt;
	req->admit_deny_cnt = snap->admit_deny_cnt;
	req->tun_guard_deny_cnt = snap->tun_guard_deny_cnt;

	cnt = min_t(u32, snap->sdt_count, NNP_PIPELINE_MAX_SDTS);
	req->sdt_count = cnt;
	for (i = 0U; i < cnt; ++i) {
		req->sdts[i].sdt_no = snap->sdts[i].sdt_no;
		req->sdts[i].kind = snap->sdts[i].kind;
		req->sdts[i].bound = snap->sdts[i].bound;
		req->sdts[i].stage = snap->sdts[i].stage;
		req->sdts[i].active = snap->sdts[i].active;
		req->sdts[i].capacity = snap->sdts[i].capacity;
		req->sdts[i].flags = snap->sdts[i].flags;
	}
}

/*
 * RAM-shadow S0..S5 single-flow walk (`OP=TRACE`).
 * Caller holds `vpriv->base.datapath_lock` + `down_read(&v2_ft->topology_rwsem)`.
 * Zero MMIO, strictly `< 256B` stack frame.
 */
static void nnp_coord_trace_locked(struct nnp_kmod_priv *vpriv,
				   struct nnp_pipeline_query_req *req)
{
	const struct nnp_driver *drv = vpriv->v2_drv;
	const struct nnp_coord_state *coord = READ_ONCE(vpriv->coord);
	u32 feat_mask = 0U, sdt0_w1 = 0U;
	u16 eff_vid12 = req->in_vid12 & 0x0fffU;
	u16 nh_idx9 = 0U;
	u8 out_port = 0U, qid = 0U, s2_sdt = 0xffU;
	u32 s2_slot = 0U;
	bool s2_hit = false, s2_in_ddr = false, s2_punt_tun = false;
	bool woe_routed = false;
	u16 woe_wcid12 = 0U;
	u32 i;

	for (i = 0U; i < NNP_PIPELINE_MAX_STAGES; ++i) {
		req->stages[i].stage_id = (u8)i;
		req->stages[i].result = NNP_STAGE_RES_DISABLED;
		req->stages[i].matched_sdt = 0xffU;
	}
	req->trace_final_action = NNP_TRACE_ACT_MISS_CPU;
	if (!drv || !drv->fw_loaded)
		return;

	/* S0: SDT 0 ingress parse. Only Wi-Fi inputs use the WOE label. */
	if (req->in_port < NNP_SDT0_MAX_PORTS &&
	    drv->sdt0_mgr.seeded[req->in_port]) {
		feat_mask = drv->sdt0_mgr.active_feat_mask[req->in_port];
		sdt0_w1 = get_unaligned_le32(&drv->sdt0_mgr.rows[req->in_port][4]);
		if (eff_vid12 == 0U &&
		    (req->flags & NNP_PIPELINE_F_VID_EXPLICIT) == 0U)
			eff_vid12 = (u16)nnp_fw_unpack_sdt0_w1_default_vid12(sdt0_w1);
		req->stages[0].result = NNP_STAGE_RES_HIT;
		req->stages[0].matched_sdt =
			nnp_is_wifi_in_hw_port(vpriv, req->in_port) ?
			NNP_SDT17_WOE_WCID_CTX_SDT_NO : NNP_SDT0_PORT_CFG_SDT_NO;
		req->stages[0].slot_or_bucket = req->in_port;
		req->stages[0].detail_word = feat_mask;
	} else {
		req->stages[0].result = NNP_STAGE_RES_MISS;
		req->stages[0].matched_sdt = 0U;
	}

	/* S1: Stateless DDoS / malformed check (SDT 7) */
	req->stages[1].matched_sdt = 7U;
	req->stages[1].result = (feat_mask & NNP_FEAT_DDOS_ACL) ?
		NNP_STAGE_RES_BYPASS : NNP_STAGE_RES_DISABLED;
	req->stages[1].detail_word = drv->ddos_reasons_configured;

	/* S2 Fast Path: SDT 16/15 (IPv4/IPv6 FakeIP) BEFORE SDT 2/3, then XLATE/4in6 */
	if (coord) {
		struct nnp_admit_flow_ctx actx;
		u8 tun_r;

		memset(&actx, 0, sizeof(actx));
		if (req->is_ipv6) {
			memcpy(actx.sip6_h, req->sip6, sizeof(actx.sip6_h));
			memcpy(actx.dip6_h, req->dip6, sizeof(actx.dip6_h));
			actx.is_ipv6 = 1U;
		} else {
			actx.sip_h = req->sip4;
			actx.dip_h = req->dip4;
		}
		actx.sport = req->sport;
		actx.dport = req->dport;
		actx.in_vid12 = eff_vid12;
		actx.in_port = req->in_port;
		actx.proto = req->proto;
		tun_r = nnp_coord_check_tun_shadow_ro(vpriv, coord, &actx);
		if (tun_r != NNP_ADMIT_REASON_NONE) {
			s2_hit = true;
			s2_punt_tun = true;
			s2_sdt = (tun_r == NNP_ADMIT_REASON_TUN_DPORT) ? 16U : 15U;
			req->stages[2].result = NNP_STAGE_RES_HIT;
			req->stages[2].matched_sdt = s2_sdt;
			req->stages[2].flags = NNP_STAGE_F_PUNT_CPU;
			req->trace_final_action = NNP_TRACE_ACT_PUNT_TUN;
		}
	}

	if (!s2_hit) {
		if (nnp_xlate_offload_trace_lookup_locked(
			    vpriv, req->is_ipv6 != 0U, req->in_port, req->proto,
			    req->sip4, req->dip4, req->sip6, req->dip6,
			    req->sport, req->dport, &s2_sdt, &s2_in_ddr,
			    &s2_slot, &nh_idx9)) {
			s2_hit = true;
		} else if (nnp_flow_offload_trace_lookup_locked(
				   vpriv, req->is_ipv6 != 0U, req->in_port,
				   req->proto, eff_vid12, req->sip4, req->dip4,
				   req->sip6, req->dip6, req->sport, req->dport,
				   &s2_sdt, &s2_in_ddr, &s2_slot, &nh_idx9,
				   &out_port, &qid)) {
			s2_hit = true;
		}
		if (s2_hit) {
			req->stages[2].result = NNP_STAGE_RES_HIT;
			req->stages[2].matched_sdt = s2_sdt;
			req->stages[2].flags = s2_in_ddr ? NNP_STAGE_F_IN_DDR : 0U;
			req->stages[2].slot_or_bucket = s2_slot;
			req->stages[2].nh_idx9 = nh_idx9;
			req->stages[2].out_port = out_port;
			req->stages[2].egress_queue = qid;
			req->trace_final_action = NNP_TRACE_ACT_FWD;
		} else {
			struct nnp_admit_flow_ctx actx;
			u8 reason = NNP_ADMIT_REASON_NONE;
			enum nnp_admit_verdict v;

			req->stages[2].result = NNP_STAGE_RES_MISS;
			req->stages[2].matched_sdt = (drv->acl_rules_installed > 0U) ?
				14U : (req->is_ipv6 ? 3U : 2U);
			req->stages[2].flags = NNP_STAGE_F_PUNT_CPU;
			req->stages[2].detail_word = drv->acl_rules_installed;

			/* Module B dry-run admission prediction on S2 MISS */
			memset(&actx, 0, sizeof(actx));
			if (req->is_ipv6) {
				memcpy(actx.sip6_h, req->sip6,
				       sizeof(actx.sip6_h));
				memcpy(actx.dip6_h, req->dip6,
				       sizeof(actx.dip6_h));
			} else {
				actx.sip_h = req->sip4;
				actx.dip_h = req->dip4;
			}
			actx.sport = req->sport;
			actx.dport = req->dport;
			actx.in_vid12 = eff_vid12;
			actx.in_port = req->in_port;
			actx.proto = req->proto;
			actx.is_ipv6 = req->is_ipv6;
			v = nnp_coord_eval_admit(vpriv, &actx, NULL, true, &reason);
			req->trace_admit_verdict = (u8)v;
			req->trace_admit_reason = reason;
		}
	}

	/* S3: SDT 4 Shared NextHop */
	req->stages[3].matched_sdt = 4U;
	if (s2_hit && !s2_punt_tun && nh_idx9 > 0U && nh_idx9 <= NNP_MAX_NH_INDEX) {
		const struct nnp_nh_slot *nhs = &drv->zcam_ledger.nh_slots[nh_idx9];

		if (nhs->valid) {
			out_port = nhs->spec.dst_port6;
			woe_routed = nhs->spec.woe_routed != 0U;
			woe_wcid12 = nhs->spec.woe_wcid12;
			req->stages[3].result = NNP_STAGE_RES_HIT;
			req->stages[3].slot_or_bucket = nhs->linear_cell;
			req->stages[3].nh_idx9 = nh_idx9;
			req->stages[3].out_port = out_port;
			if (woe_routed)
				req->stages[3].flags |= NNP_STAGE_F_WOE_ROUTED;
			req->stages[3].detail_word = woe_wcid12;
		} else {
			req->stages[3].result = NNP_STAGE_RES_MISS;
		}
	} else {
		req->stages[3].result = s2_hit ? NNP_STAGE_RES_BYPASS :
						 NNP_STAGE_RES_DISABLED;
	}

	/* S4: SDT 11 SQM DSCP + SDT 26 PLCR */
	req->stages[4].matched_sdt = 11U;
	if (s2_hit && !s2_punt_tun) {
		bool sqm_en = nnp_fw_unpack_sdt0_w1_sqm_dscp_en(sdt0_w1) != 0U ||
			      (feat_mask & NNP_FEAT_SQM) != 0U;

		req->stages[4].result = (sqm_en && drv->sqm_dscp_configured > 0U) ?
			NNP_STAGE_RES_HIT : NNP_STAGE_RES_BYPASS;
		req->stages[4].detail_word = drv->plcr_meters_configured;
	}

	/* S5: EGRESS_TAIL (GE / PON / WOE TXD) */
	req->stages[5].matched_sdt = woe_routed ? 18U : 0xffU;
	if (s2_hit && !s2_punt_tun) {
		req->stages[5].result = NNP_STAGE_RES_HIT;
		req->stages[5].out_port = out_port;
		req->stages[5].egress_queue = qid;
		if (woe_routed)
			req->stages[5].flags |= NNP_STAGE_F_WOE_ROUTED;
	} else {
		req->stages[5].result = NNP_STAGE_RES_BYPASS;
		req->stages[5].flags |= NNP_STAGE_F_PUNT_CPU;
	}

	req->trace_out_port = out_port;
	req->trace_nh_idx9 = nh_idx9;
	req->trace_woe_wcid12 = woe_wcid12;
}

long nnp_coord_pipeline_query_ioctl(struct nnp_kmod_priv *vpriv,
				    void __user *argp)
{
	struct nnp_pipeline_query_req *req;
	long ret = 0;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	if (!vpriv || !argp)
		return -EINVAL;

	req = kzalloc(sizeof(*req), GFP_KERNEL);
	if (!req)
		return -ENOMEM;

	if (copy_from_user(req, argp, sizeof(*req))) {
		kfree(req);
		return -EFAULT;
	}
	if (req->version != NNP_PIPELINE_QUERY_VERSION ||
	    req->struct_size != sizeof(*req)) {
		kfree(req);
		return -EINVAL;
	}

	if (req->op == NNP_PIPELINE_OP_OVERVIEW) {
		struct nnp_coord_snap *snap = kzalloc(sizeof(*snap), GFP_KERNEL);

		if (!snap) {
			kfree(req);
			return -ENOMEM;
		}
		/* 100% lockless read: 0 datapath_lock, 0 topology_rwsem, 0 MMIO */
		ret = nnp_coord_read_snapshot(snap);
		if (!ret)
			nnp_coord_fill_overview(req, snap);
		kfree(snap);
	} else if (req->op == NNP_PIPELINE_OP_TRACE) {
		mutex_lock(&vpriv->base.datapath_lock);
		if (vpriv->v2_ft)
			down_read(&vpriv->v2_ft->topology_rwsem);
		nnp_coord_trace_locked(vpriv, req);
		if (vpriv->v2_ft)
			up_read(&vpriv->v2_ft->topology_rwsem);
		mutex_unlock(&vpriv->base.datapath_lock);
	} else {
		ret = -EINVAL;
	}

	if (!ret && copy_to_user(argp, req, sizeof(*req)))
		ret = -EFAULT;
	kfree(req);
	return ret;
}

void nnp_coord_pipeline_debugfs_show(struct seq_file *m,
				     struct nnp_kmod_priv *vpriv)
{
	struct nnp_coord_snap *snap;
	u32 i;

	if (!m || !vpriv)
		return;
	snap = kzalloc(sizeof(*snap), GFP_KERNEL);
	if (!snap) {
		seq_puts(m, "pipeline: oom\n");
		return;
	}
	if (nnp_coord_read_snapshot(snap) != 0) {
		seq_puts(m, "pipeline: uninitialized\n");
		kfree(snap);
		return;
	}

	seq_printf(m, "chip=0x%04x abi=%u.%u policy_epoch=%llu snap_gen=%llu feat=0x%08x/0x%08x ext_mask=0x%x\n",
		   snap->chip_id, snap->abi_major, snap->abi_minor,
		   (unsigned long long)snap->policy_epoch,
		   (unsigned long long)snap->snap_gen,
		   snap->active_feat_mask, snap->supported_feat_mask,
		   snap->ext_online_mask);
	seq_printf(m, "ddr=%u/%u zcam=%u/%u victim=%u/%u flows(v4=%u v6=%u napt66=%u 4in6=%u xlate=%u tc=%u wifi_peers=%u)\n",
		   snap->ddr_active, snap->ddr_cap,
		   snap->zcam_active, snap->zcam_cap,
		   snap->zcam_victim_active, snap->zcam_victim_cap,
		   snap->installed_v4, snap->installed_v6_exact,
		   snap->installed_v6_napt66, snap->tnl_4in6_active,
		   snap->xlate_active, snap->tc_rules_active,
		   snap->wifi_peers);
	seq_printf(m, "admit: tun_guard_mode=%u ext_hooks=%u allow=%llu tag=%llu defer=%llu deny=%llu tun_deny=%llu\n",
		   snap->tun_guard_mode, snap->ext_admit_cnt,
		   (unsigned long long)snap->admit_allow_cnt,
		   (unsigned long long)snap->admit_tag_cnt,
		   (unsigned long long)snap->admit_defer_cnt,
		   (unsigned long long)snap->admit_deny_cnt,
		   (unsigned long long)snap->tun_guard_deny_cnt);
	seq_printf(m, "inval: events=%llu evicted=%llu overflow=%llu pon_l2b_gen=%llu\n",
		   (unsigned long long)snap->inval_events_total,
		   (unsigned long long)snap->inval_evicted_total,
		   (unsigned long long)snap->inval_overflow_cnt,
		   (unsigned long long)nnp_coord_get_pon_l2b_inval_gen(vpriv));
	for (i = 0U; i < snap->sdt_count && i < NNP_COORD_MAX_SDT_SNAPS; ++i) {
		const struct nnp_coord_sdt_snap *s = &snap->sdts[i];
		const char *kstr =
			(s->kind == NNP_COORD_SDT_KIND_FROZEN_WED) ? "wed" :
			(s->kind == NNP_COORD_SDT_KIND_STATIC) ? "static" :
			(s->kind == NNP_COORD_SDT_KIND_HYBRID) ? "hybrid" :
			"dyn";

		seq_printf(m, "  S%u SDT%-2u [%s] bound=%u %u/%u\n",
			   s->stage, s->sdt_no, kstr, s->bound,
			   s->active, s->capacity);
	}
	kfree(snap);
}

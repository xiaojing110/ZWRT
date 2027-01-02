// SPDX-License-Identifier: GPL-2.0-only
/*
 * nnp_flow_offload.c — ZWRT NNP Linux 7.3.8 `TC_SETUP_FT` Hardware
 * 5,120-Cell ZCAM Flow Offload (`SDT 2` IPv4 NAT, `SDT 3` 40B Lossless IPv6,
 * `SDT 9` IPv6 NAPT66, `SDT 4` 9-Bit Shared NextHop + Routed-WOE, `SDT 5`
 * Ingress PPPoE Session) for `nnp.ko`.
 *
 * Exports the shared `nnp_ndo_setup_tc` and `nnp_flow_offload_*` symbols
 * expected by `nnp_xmac.o`, `nnp_pon_dev.o`, and `nnp_hw.o`, backed 100% by
 * `nnp_drv_core` + `nnp_zcam5120` (`<= 1` ERAM + `<= 2` ZCAM lookups,
 * `0` runtime IRAM writes, `< 512B` AArch64 stack frame per function).
 */
#include <linux/hash.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/jiffies.h>
#include <linux/mm.h>
#include <linux/percpu.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>
#include <net/arp.h>
#if IS_BUILTIN(CONFIG_NET_DSA)
#include <net/dsa.h>
#endif
#include <net/flow_offload.h>
#include <net/ip_tunnels.h>
#include <net/ndisc.h>
#include <net/neighbour.h>
#include <net/netfilter/nf_flow_table.h>
#include <net/pkt_cls.h>
#include <net/rtnetlink.h>

#include "nnp_kmod.h"
#include "nnp_ext_internal.h"
#include "nnp_coord.h"
#include "nnp_soe_ipsec.h"

#define NNP_RTL8372N_TRANSPORT_VID_BASE	55U
#define NNP_RTL8372N_USER_PORT_MIN	4U
#define NNP_RTL8372N_USER_PORT_MAX	7U

static_assert(sizeof(atomic_t) == sizeof(u32),
	      "atomic_t must match u32 for ARMv8.0 LL/SC counters");

static inline void nnp_u32_atomic_inc(u32 *v)
{
	atomic_inc((atomic_t *)v);
}

static inline void nnp_u32_atomic_dec(u32 *v)
{
	atomic_dec((atomic_t *)v);
}

void nnp_flow_stat_notify_hw_reset(struct nnp_kmod_priv *vpriv)
{
	if (vpriv && vpriv->v2_ft)
		atomic_inc(&vpriv->v2_ft->stat_hw_reset_gen);
}

u32 nnp_ft_stat_slot_alloc_locked(struct nnp_kmod_priv *vpriv,
				  u16 *out_stat_id, u64 *out_base_pkts)
{
	struct nnp_ft_state *st;
	u64 pkts = 0ULL, bytes = 0ULL;
	unsigned long bit;
	u32 key0 = 0U;

	if (!vpriv || !vpriv->v2_ft || !out_stat_id)
		return 0U;
	st = vpriv->v2_ft;
	mutex_lock(&st->meta_lock);
	if (st->stat_used_cnt + NNP_STAT_SHARED_RESERVE >= NNP_SE_FAST_STAT_DEPTH)
		goto out_unlock;
	bit = find_first_zero_bit(st->stat_used, NNP_SE_FAST_STAT_DEPTH);
	if (bit >= NNP_SE_FAST_STAT_DEPTH)
		goto out_unlock;
	if (nnp_se_fast_stat_read(&vpriv->base, (u16)bit, &pkts, &bytes) != 0) {
		st->stat_hw_errors++;
		goto out_unlock;
	}
	set_bit(bit, st->stat_used);
	st->stat_used_cnt++;
	*out_stat_id = (u16)bit;
	if (out_base_pkts)
		*out_base_pkts = pkts;
	key0 = NNP_SE_FAST_STAT_KEY0((u16)bit);
out_unlock:
	mutex_unlock(&st->meta_lock);
	return key0;
}

void nnp_ft_stat_slot_free_locked(struct nnp_kmod_priv *vpriv, u16 stat_id)
{
	struct nnp_ft_state *st;

	if (!vpriv || !vpriv->v2_ft || stat_id >= NNP_SE_FAST_STAT_DEPTH)
		return;
	st = vpriv->v2_ft;
	mutex_lock(&st->meta_lock);
	if (test_and_clear_bit(stat_id, st->stat_used) && st->stat_used_cnt > 0U)
		st->stat_used_cnt--;
	mutex_unlock(&st->meta_lock);
}

#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
static void nnp_flow_stat_sync_hw_reset_locked(struct nnp_ft_state *st)
{
	u32 hw_gen = (u32)atomic_read(&st->stat_hw_reset_gen);
	struct nnp_stat_group *g;
	u32 i;

	if (likely(hw_gen == st->stat_sw_reset_gen))
		return;
	st->stat_sw_reset_gen = hw_gen;
	list_for_each_entry(g, &st->stat_group_list, list) {
		g->packets = 0ULL;
		g->bytes = 0ULL;
	}
	if (st->priv_binds) {
		for (i = 0U; i < NNP_SE_FAST_STAT_DEPTH; ++i) {
			if (st->priv_binds[i].active) {
				st->priv_binds[i].last_pkts = 0ULL;
				st->priv_binds[i].last_bytes = 0ULL;
			}
		}
	}
}

static u32 nnp_stat_key_hash(const struct nnp_stat_key *k)
{
	return jhash(k, sizeof(*k), 0U) & (NNP_STAT_GROUP_HT_SIZE - 1U);
}

static u32 nnp_ipv6_nppt_crc32(u32 crc, const u8 *data, size_t len)
{
	while (len--) {
		int bit;

		crc ^= (u32)(*data++) << 24;
		for (bit = 0; bit < 8; bit++)
			crc = (crc & 0x80000000U) ? ((crc << 1) ^ 0x04c11db7U) :
						    (crc << 1);
	}
	return crc;
}

static void nnp_build_nppt_tuple_key(bool is_v6, u8 proto,
				     const u8 *src, const u8 *dst,
				     u16 sport, u16 dport, u8 key_out[16])
{
	u32 dip, sip;

	memset(key_out, 0, 16);
	key_out[3] = (u8)(dport & 0xffU);
	key_out[4] = (u8)((dport >> 8) & 0xffU);
	key_out[5] = (u8)(sport & 0xffU);
	key_out[6] = (u8)((sport >> 8) & 0xffU);
	if (!is_v6) {
		dip = ((u32)dst[0] << 24) | ((u32)dst[1] << 16) |
		      ((u32)dst[2] << 8) | (u32)dst[3];
		sip = ((u32)src[0] << 24) | ((u32)src[1] << 16) |
		      ((u32)src[2] << 8) | (u32)src[3];
	} else {
		dip = nnp_ipv6_nppt_crc32(0U, dst, 16);
		dip = nnp_ipv6_nppt_crc32(dip, src, 16);
		sip = nnp_ipv6_nppt_crc32(0U, src, 16);
		sip = nnp_ipv6_nppt_crc32(sip, dst, 16);
	}
	key_out[7]  = (u8)(dip & 0xffU);
	key_out[8]  = (u8)((dip >> 8) & 0xffU);
	key_out[9]  = (u8)((dip >> 16) & 0xffU);
	key_out[10] = (u8)((dip >> 24) & 0xffU);
	key_out[11] = (u8)(sip & 0xffU);
	key_out[12] = (u8)((sip >> 8) & 0xffU);
	key_out[13] = (u8)((sip >> 16) & 0xffU);
	key_out[14] = (u8)((sip >> 24) & 0xffU);
	key_out[15] = proto;
}

static int nnp_stat_group_collect_one_locked(struct nnp_kmod_priv *vpriv,
					     struct nnp_stat_group *g,
					     bool force)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	struct nnp_flow_stat_bind *b;
	unsigned long now = jiffies;
	u64 cur_pkts = 0ULL, cur_bytes = 0ULL;
	u64 sum_dp = 0ULL, sum_db = 0ULL;
	int ret = 0;

	nnp_flow_stat_sync_hw_reset_locked(st);
	if (!force && g->last_collect_jiffies &&
	    time_before(now, g->last_collect_jiffies + msecs_to_jiffies(250)))
		return 0;

	/* 1. Shared fallback slot for this group (handles overflow flows, 0 SLAB). */
	ret = nnp_se_fast_stat_read(&vpriv->base, g->id, &cur_pkts, &cur_bytes);
	if (ret) {
		st->stat_hw_errors++;
	} else if (cur_pkts < g->packets || cur_bytes < g->bytes) {
		g->packets = cur_pkts;
		g->bytes = cur_bytes;
	} else {
		u64 dp = cur_pkts - g->packets;
		u64 db = cur_bytes - g->bytes;

		g->packets = cur_pkts;
		g->bytes = cur_bytes;
		if (dp) {
			u64 ovh = dp * (u64)g->key.frame_bytes;

			db = (db > ovh) ? (db - ovh) : 0ULL;
			sum_dp += dp;
			sum_db += db;
		}
	}

	/* 2. Dedicated static per-flow SE_STAT(0x1d) slots owned by this group. */
	list_for_each_entry(b, &g->flow_list, flow_node) {
		u64 fp = 0ULL, fb = 0ULL;
		int err = nnp_se_fast_stat_read(&vpriv->base, b->stat_id,
						&fp, &fb);

		if (err) {
			st->stat_hw_errors++;
			if (!ret)
				ret = err;
			continue;
		}
		if (fp < b->last_pkts || fb < b->last_bytes) {
			b->last_pkts = fp;
			b->last_bytes = fb;
			continue;
		}
		{
			u64 fdp = fp - b->last_pkts;
			u64 fdb = fb - b->last_bytes;

			b->last_pkts = fp;
			b->last_bytes = fb;
			if (fdp) {
				u64 ovh = fdp * (u64)g->key.frame_bytes;

				fdb = (fdb > ovh) ? (fdb - ovh) : 0ULL;
				b->total_pkts += fdp;
				b->total_bytes += fdb;
				sum_dp += fdp;
				sum_db += fdb;
			}
		}
	}

	/* 3. Flush tail deltas from recently deleted dedicated per-flow slots. */
	if (g->pending_pkts || g->pending_bytes) {
		sum_dp += g->pending_pkts;
		sum_db += g->pending_bytes;
		g->pending_pkts = 0ULL;
		g->pending_bytes = 0ULL;
	}

	g->last_collect_jiffies = now;
	if (sum_dp) {
		st->stat_agg_pkts += sum_dp;
		st->stat_agg_bytes += sum_db;
		g->scope.account(&g->scope, sum_dp, sum_db);
	}
	return ret;
}

static void nnp_stat_group_put_ref_locked(struct nnp_kmod_priv *vpriv,
					  struct nnp_stat_group *g,
					  bool final_account)
{
	struct nnp_ft_state *st = vpriv->v2_ft;

	if (!g || !g->active)
		return;
	if (g->refs > 0U)
		g->refs--;
	if (g->refs == 0U) {
		if (final_account)
			(void)nnp_stat_group_collect_one_locked(vpriv, g, true);
		g->scope.put(&g->scope);
		clear_bit(g->id, st->stat_used);
		if (st->stat_used_cnt > 0U)
			st->stat_used_cnt--;
		hlist_del_init(&g->hnode);
		list_del_init(&g->list);
		if (st->stat_groups_active > 0U)
			st->stat_groups_active--;
		g->active = false;
	}
}

static void nnp_flow_stat_release_meta_locked(struct nnp_kmod_priv *vpriv,
					      u16 stat_id16, u16 stat_grp16,
					      bool is_priv, bool final_account)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	struct nnp_stat_group *g = NULL;

	if (!st || !st->priv_binds || !st->stat_groups_pool)
		return;
	nnp_flow_stat_sync_hw_reset_locked(st);
	if (stat_grp16 < NNP_STAT_GROUPS_MAX &&
	    st->stat_groups_pool[stat_grp16].active)
		g = &st->stat_groups_pool[stat_grp16];

	if (is_priv && stat_id16 < NNP_SE_FAST_STAT_DEPTH &&
	    st->priv_binds[stat_id16].active) {
		struct nnp_flow_stat_bind *b = &st->priv_binds[stat_id16];

		if (!g)
			g = b->group;
		if (final_account && g) {
			u64 fp = 0ULL, fb = 0ULL;

			if (nnp_se_fast_stat_read(&vpriv->base, b->stat_id,
						  &fp, &fb) == 0 &&
			    fp >= b->last_pkts && fb >= b->last_bytes) {
				u64 fdp = fp - b->last_pkts;
				u64 fdb = fb - b->last_bytes;

				if (fdp) {
					u64 ovh = fdp * (u64)g->key.frame_bytes;

					fdb = (fdb > ovh) ? (fdb - ovh) : 0ULL;
					g->pending_pkts += fdp;
					g->pending_bytes += fdb;
				}
			}
		}
		list_del_init(&b->flow_node);
		hlist_del_init(&b->hnode);
		b->active = 0U;
		b->cookie = 0ULL;
		b->group = NULL;
		clear_bit(stat_id16, st->stat_used);
		if (st->stat_used_cnt > 0U)
			st->stat_used_cnt--;
		if (st->stat_pf_active > 0U)
			st->stat_pf_active--;
		if (!g && st->stat_priv_active > 0U)
			st->stat_priv_active--;
	}
	if (g)
		nnp_stat_group_put_ref_locked(vpriv, g, final_account);
}

static void nnp_flow_stat_flush_all_locked(struct nnp_kmod_priv *vpriv,
					   bool final_account)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	u32 i;

	if (!st || !st->priv_binds || !st->stat_groups_pool)
		return;
	nnp_flow_stat_sync_hw_reset_locked(st);
	for (i = 0U; i < NNP_SE_FAST_STAT_DEPTH; ++i) {
		struct nnp_flow_stat_bind *b = &st->priv_binds[i];

		if (!b->active)
			continue;
		nnp_flow_stat_release_meta_locked(
			vpriv, (u16)i,
			b->group ? b->group->pool_idx : NNP_STAT_NONE,
			true, final_account);
	}
	for (i = 0U; i < NNP_STAT_GROUPS_MAX; ++i) {
		struct nnp_stat_group *g = &st->stat_groups_pool[i];

		if (!g->active)
			continue;
		g->refs = 1U;
		nnp_stat_group_put_ref_locked(vpriv, g, final_account);
	}
}

static u16 nnp_stat_egress_frame_bytes(const struct nnp_ft_parsed_acts *pa,
				       const struct nnp_nh_spec *opt_nh)
{
	u16 fb = ETH_HLEN;

	if (opt_nh && opt_nh->pppoe_push)
		fb += 8U;
	if (opt_nh && (opt_nh->vlan_op == NNP_VLAN_OP_PUSH ||
		       opt_nh->vlan_op == NNP_VLAN_OP_MANGLE)) {
		fb += opt_nh->qinq_push ? 8U : 4U;
	} else if (opt_nh && opt_nh->vlan_op == NNP_VLAN_OP_NONE &&
		   pa && pa->vid != 0U && !pa->has_in_pppoe) {
		fb += pa->cvid ? 8U : 4U;
	}
	return fb;
}

static u32 nnp_flow_stat_bind_private_locked(struct nnp_kmod_priv *vpriv,
					     u64 cookie, u16 frame_bytes,
					     u16 *out_stat_id,
					     u16 *out_stat_grp,
					     bool *out_is_priv,
					     struct nnp_flow_stat_bind **out_bind)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	struct nnp_flow_stat_bind *b;
	u64 pkts = 0ULL, bytes = 0ULL;
	unsigned long bit;

	if (st->stat_used_cnt + NNP_STAT_SHARED_RESERVE >= NNP_SE_FAST_STAT_DEPTH)
		return 0U;
	bit = find_first_zero_bit(st->stat_used, NNP_SE_FAST_STAT_DEPTH);
	if (bit >= NNP_SE_FAST_STAT_DEPTH)
		return 0U;
	if (nnp_se_fast_stat_read(&vpriv->base, (u16)bit, &pkts, &bytes) != 0) {
		st->stat_hw_errors++;
		return 0U;
	}
	b = &st->priv_binds[bit];
	memset(b, 0, sizeof(*b));
	INIT_LIST_HEAD(&b->flow_node);
	INIT_HLIST_NODE(&b->hnode);
	b->active = 1U;
	b->cookie = cookie;
	b->stat_id = (u16)bit;
	b->egress_queue = 4U;
	b->frame_bytes = frame_bytes;
	b->last_pkts = pkts;
	b->last_bytes = bytes;
	set_bit(bit, st->stat_used);
	st->stat_used_cnt++;
	st->stat_pf_active++;
	st->stat_priv_active++;
	hlist_add_head(&b->hnode,
		       &st->priv_cookie_ht[hash_64(cookie, NNP_PRIV_STAT_HT_BITS)]);
	*out_stat_id = (u16)bit;
	*out_stat_grp = NNP_STAT_NONE;
	*out_is_priv = true;
	if (out_bind)
		*out_bind = b;
	return NNP_SE_FAST_STAT_KEY0(b->stat_id);
}

/* Returns true when @cookie owns a group-less private bind (317 sqm_hw_probe). */
static bool nnp_flow_stat_priv_collect_locked(struct nnp_kmod_priv *vpriv,
					      u64 cookie, u64 *dp, u64 *db)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	struct nnp_flow_stat_bind *b;

	*dp = 0ULL;
	*db = 0ULL;
	if (!st || !st->priv_binds)
		return false;
	nnp_flow_stat_sync_hw_reset_locked(st);
	hlist_for_each_entry(b, &st->priv_cookie_ht[hash_64(cookie,
							    NNP_PRIV_STAT_HT_BITS)],
			     hnode) {
		u64 fp = 0ULL, fb = 0ULL, fdp, fdb;

		if (!b->active || b->cookie != cookie)
			continue;
		if (b->group)
			return false;
		if (nnp_se_fast_stat_read(&vpriv->base, b->stat_id, &fp, &fb)) {
			st->stat_hw_errors++;
			return true;
		}
		if (fp < b->last_pkts || fb < b->last_bytes) {
			b->last_pkts = fp;
			b->last_bytes = fb;
			return true;
		}
		fdp = fp - b->last_pkts;
		fdb = fb - b->last_bytes;
		b->last_pkts = fp;
		b->last_bytes = fb;
		if (fdp) {
			u64 ovh = fdp * (u64)b->frame_bytes;

			fdb = (fdb > ovh) ? (fdb - ovh) : 0ULL;
			b->total_pkts += fdp;
			b->total_bytes += fdb;
			st->stat_agg_pkts += fdp;
			st->stat_agg_bytes += fdb;
			*dp = fdp;
			*db = fdb;
		}
		return true;
	}
	return false;
}

static u32 nnp_flow_stat_bind_locked(struct nnp_kmod_priv *vpriv, u64 cookie,
				     const struct flow_stats_scope *scope,
				     u16 frame_bytes,
				     u16 *out_stat_id, u16 *out_stat_grp,
				     bool *out_is_priv,
				     struct nnp_flow_stat_bind **out_bind)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	struct nnp_stat_key key;
	struct nnp_stat_group *g = NULL, *cur;
	u32 gh, gi;
	unsigned long bit;

	*out_stat_id = NNP_STAT_NONE;
	*out_stat_grp = NNP_STAT_NONE;
	*out_is_priv = false;
	if (out_bind)
		*out_bind = NULL;
	if (!st || !st->priv_binds || !st->stat_groups_pool)
		return 0U;
	nnp_flow_stat_sync_hw_reset_locked(st);
	if (!scope || !scope->owner || !scope->get || !scope->put ||
	    !scope->account)
		return nnp_flow_stat_bind_private_locked(
			vpriv, cookie, frame_bytes, out_stat_id,
			out_stat_grp, out_is_priv, out_bind);

	memset(&key, 0, sizeof(key));
	key.owner = scope->owner;
	key.domain = scope->domain;
	key.src = scope->src;
	key.dst = scope->dst;
	memcpy(key.path, scope->path, sizeof(key.path));
	key.frame_bytes = frame_bytes;

	gh = nnp_stat_key_hash(&key);
	hlist_for_each_entry(cur, &st->stat_group_ht[gh], hnode) {
		if (cur->active && memcmp(&cur->key, &key, sizeof(key)) == 0) {
			g = cur;
			break;
		}
	}
	if (!g) {
		u64 base_pkts = 0ULL, base_bytes = 0ULL;
		u16 free_gi = NNP_STAT_NONE;

		for (gi = 0U; gi < NNP_STAT_GROUPS_MAX; ++gi) {
			if (!st->stat_groups_pool[gi].active) {
				free_gi = (u16)gi;
				break;
			}
		}
		if (free_gi == NNP_STAT_NONE)
			return 0U;
		bit = find_first_zero_bit(st->stat_used, NNP_SE_FAST_STAT_DEPTH);
		if (bit >= NNP_SE_FAST_STAT_DEPTH)
			return 0U;
		if (nnp_se_fast_stat_read(&vpriv->base, (u16)bit,
					  &base_pkts, &base_bytes) != 0) {
			st->stat_hw_errors++;
			return 0U;
		}
		g = &st->stat_groups_pool[free_gi];
		memset(g, 0, sizeof(*g));
		INIT_LIST_HEAD(&g->flow_list);
		INIT_LIST_HEAD(&g->list);
		INIT_HLIST_NODE(&g->hnode);
		g->active = true;
		g->pool_idx = free_gi;
		g->key = key;
		g->scope = *scope;
		g->id = (u16)bit;
		g->packets = base_pkts;
		g->bytes = base_bytes;
		g->last_collect_jiffies = jiffies;
		g->scope.get(&g->scope);
		set_bit(bit, st->stat_used);
		st->stat_used_cnt++;
		hlist_add_head(&g->hnode, &st->stat_group_ht[gh]);
		list_add_tail(&g->list, &st->stat_group_list);
		st->stat_groups_active++;
	}

	g->refs++;
	*out_stat_id = g->id;
	*out_stat_grp = g->pool_idx;

	/*
	 * Allocate a dedicated static SE_STAT(0x1d) slot when within the 896
	 * non-reserved budget; overflow flows (#897..#253,952) share `g->id`
	 * with ZERO `kzalloc` and ZERO `priv_binds` consumption!
	 */
	if (st->stat_used_cnt + NNP_STAT_SHARED_RESERVE < NNP_SE_FAST_STAT_DEPTH) {
		unsigned long pf_bit = find_first_zero_bit(
			st->stat_used, NNP_SE_FAST_STAT_DEPTH);

		if (pf_bit < NNP_SE_FAST_STAT_DEPTH) {
			u64 pf_pkts = 0ULL, pf_bytes = 0ULL;

			if (nnp_se_fast_stat_read(&vpriv->base, (u16)pf_bit,
						  &pf_pkts, &pf_bytes) == 0) {
				struct nnp_flow_stat_bind *b =
					&st->priv_binds[pf_bit];

				memset(b, 0, sizeof(*b));
				INIT_LIST_HEAD(&b->flow_node);
				INIT_HLIST_NODE(&b->hnode);
				b->active = 1U;
				b->cookie = cookie;
				b->group = g;
				b->stat_id = (u16)pf_bit;
				b->egress_queue = 4U;
				b->last_pkts = pf_pkts;
				b->last_bytes = pf_bytes;
				set_bit(pf_bit, st->stat_used);
				st->stat_used_cnt++;
				st->stat_pf_active++;
				list_add_tail(&b->flow_node, &g->flow_list);
				hlist_add_head(
					&b->hnode,
					&st->priv_cookie_ht[hash_64(
						cookie, NNP_PRIV_STAT_HT_BITS)]);
				*out_stat_id = (u16)pf_bit;
				*out_is_priv = true;
				if (out_bind)
					*out_bind = b;
			} else {
				st->stat_hw_errors++;
			}
		}
	}
	return NNP_SE_FAST_STAT_KEY0(*out_stat_id);
}

static int nnp_stat_groups_collect(struct nnp_kmod_priv *vpriv,
				   const void *domain)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	struct nnp_stat_group *g;
	int ret = 0;

	if (!st || !st->stat_groups_pool)
		return 0;
	down_read(&st->topology_rwsem);
	mutex_lock(&st->meta_lock);
	nnp_flow_stat_sync_hw_reset_locked(st);
	st->stat_agg_calls++;
	list_for_each_entry(g, &st->stat_group_list, list) {
		int err;

		if (domain && g->key.domain != domain)
			continue;
		err = nnp_stat_group_collect_one_locked(vpriv, g, false);
		if (err && !ret)
			ret = err;
	}
	mutex_unlock(&st->meta_lock);
	up_read(&st->topology_rwsem);
	return ret;
}
#else
static inline void nnp_flow_stat_release_meta_locked(struct nnp_kmod_priv *vpriv,
						     u16 stat_id16,
						     u16 stat_grp16,
						     bool is_priv,
						     bool final_account)
{
	(void)vpriv;
	(void)stat_id16;
	(void)stat_grp16;
	(void)is_priv;
	(void)final_account;
}
static inline void nnp_flow_stat_flush_all_locked(struct nnp_kmod_priv *vpriv,
						  bool final_account)
{
	(void)vpriv;
	(void)final_account;
}
#endif

static const u32 nnp_ft_ddr_crc_polys[NNP_DDR_WAYS] = {
	0x04c11db7U, /* Way 0 -> Bulk 0 / Bulk 2 */
	0xf4acfb13U, /* Way 1 -> Bulk 4 */
	0x20044009U, /* Way 2 -> Bulk 5 */
	0x00210801U, /* Way 3 -> Bulk 6 */
};

static void nnp_ft_4in6_peer_release_locked(struct nnp_kmod_priv *vpriv,
					    u8 peer_id6, bool hw_wiped);

static void nnp_ddr_init_crc_tables(struct nnp_ft_state *st)
{
	unsigned int w, n, b;

	for (w = 0U; w < NNP_DDR_WAYS; ++w) {
		u32 poly = nnp_ft_ddr_crc_polys[w];

		for (n = 0U; n < 16U; ++n) {
			u32 c = n << 28;

			for (b = 0U; b < 4U; ++b)
				c = (c & BIT(31)) ? ((c << 1) ^ poly) : (c << 1);
			st->ddr_crc32_nib[w][n] = c;
		}
	}
}

static u32 nnp_ddr_way_bucket_sdt(const struct nnp_ft_state *st, u8 sdt_no,
				  const u8 *key_rw, u8 key_bytes, u8 way)
{
	u8 in[49];
	u32 crc = 0U;
	size_t len = sizeof(in);
	const u32 *nib = st->ddr_crc32_nib[way];
	u8 tid5 = nnp_ddr_sdt_way_tid5(sdt_no, way);

	memset(in, 0, sizeof(in));
	in[0] = tid5 & 0x1fU;
	if (key_rw && key_bytes > 0U && key_bytes <= 48U)
		memcpy(in + 1, key_rw, key_bytes);
	while (len--) {
		u8 b = in[len];

		crc = (crc << 4) ^ nib[(crc >> 28) ^ (b >> 4)];
		crc = (crc << 4) ^ nib[(crc >> 28) ^ (b & 0xfU)];
	}
	return crc & (NNP_DDR_WAY_BUCKETS - 1U);
}

static inline struct nnp_ddr_flow_entry *
nnp_ddr_entry_at(const struct nnp_ft_state *st, u32 idx)
{
	u32 cid = idx >> NNP_DDR_CHUNK_SHIFT;
	struct nnp_ddr_flow_entry *chunk;

	if (unlikely(!st || idx >= st->ddr_max_flows ||
		     cid >= NNP_DDR_MAX_CHUNKS))
		return NULL;
	chunk = READ_ONCE(st->ddr_chunks[cid]);
	return chunk ? &chunk[idx & (NNP_DDR_CHUNK_SIZE - 1U)] : NULL;
}

static inline bool nnp_ddr_entry_occupied(const struct nnp_ddr_flow_entry *e)
{
	return e && ((READ_ONCE(e->flags8) & NNP_DDR_F_OCCUPIED) != 0U);
}

static inline bool nnp_ddr_entry_in_zcam(const struct nnp_ddr_flow_entry *e)
{
	return (READ_ONCE(e->flags8) & NNP_DDR_F_IN_ZCAM) != 0U;
}

static inline u8 nnp_ddr_entry_way(const struct nnp_ddr_flow_entry *e)
{
	return (u8)((READ_ONCE(e->flags8) >> NNP_DDR_F_WAY_SHIFT) &
		    NNP_DDR_F_WAY_MASK);
}

static inline s32 nnp_ddr_owner_get(const struct nnp_ft_state *st, u32 glob)
{
	if (unlikely(glob >= NNP_DDR_TOTAL_BUCKETS))
		return -1;
	return READ_ONCE(st->ddr_owner[glob]);
}

static inline void nnp_ddr_owner_set(struct nnp_ft_state *st, u32 glob, s32 val)
{
	if (unlikely(glob >= NNP_DDR_TOTAL_BUCKETS))
		return;
	WRITE_ONCE(st->ddr_owner[glob], val);
}

static inline u32 nnp_ddr_cookie_hash(const struct nnp_ft_state *st, u64 cookie)
{
	return (u32)hash_64(cookie, st->ddr_ht_bits) & st->ddr_ht_mask;
}

static struct nnp_ddr_flow_entry *
nnp_ddr_find_cookie_idx_locked(struct nnp_ft_state *st, u64 cookie,
			       u32 *out_idx)
{
	u32 h, cur_plus1, guard = 0U;

	if (!st || !st->ddr_enabled || !st->ddr_cookie_head)
		return NULL;
	h = nnp_ddr_cookie_hash(st, cookie);
	cur_plus1 = READ_ONCE(st->ddr_cookie_head[h]);
	while (cur_plus1 != 0U && guard++ < st->ddr_max_flows) {
		u32 idx = cur_plus1 - 1U;
		struct nnp_ddr_flow_entry *e = nnp_ddr_entry_at(st, idx);

		if (!e)
			break;
		if (nnp_ddr_entry_occupied(e) && e->cookie == cookie) {
			if (out_idx)
				*out_idx = idx;
			return e;
		}
		cur_plus1 = READ_ONCE(e->hnext_plus1);
	}
	return NULL;
}

static struct nnp_ddr_flow_entry *
nnp_ddr_find_cookie_locked(struct nnp_ft_state *st, u64 cookie)
{
	return nnp_ddr_find_cookie_idx_locked(st, cookie, NULL);
}

/* Caller holds `st->ddr_ht_locks[h & (NNP_DDR_HT_LOCKS - 1U)]` */
static void nnp_ddr_ht_unlink_locked(struct nnp_ft_state *st, u32 h, u32 idx)
{
	u32 *pp = &st->ddr_cookie_head[h];
	u32 cur_plus1, guard = 0U;

	while ((cur_plus1 = *pp) != 0U && guard++ < st->ddr_max_flows) {
		u32 cidx = cur_plus1 - 1U;
		struct nnp_ddr_flow_entry *ce = nnp_ddr_entry_at(st, cidx);

		if (!ce) {
			*pp = 0U;
			return;
		}
		if (cidx == idx) {
			*pp = ce->hnext_plus1;
			ce->hnext_plus1 = 0U;
			return;
		}
		pp = &ce->hnext_plus1;
	}
}

/*
 * Demand-paged `4096`-entry (`128 KiB`) chunk allocator.
 * MUST be called in sleepable process/workqueue context outside any spinlock.
 */
static int nnp_ddr_alloc_slot_locked(struct nnp_ft_state *st, u32 *out_idx)
{
	u32 idx, cid;

	if (st->ddr_free_top > 0U) {
		*out_idx = st->ddr_free_stack[--st->ddr_free_top];
		return 0;
	}
	if (st->ddr_high_water >= st->ddr_max_flows)
		return -ENOSPC;
	cid = st->ddr_high_water >> NNP_DDR_CHUNK_SHIFT;
	if (unlikely(cid >= NNP_DDR_MAX_CHUNKS))
		return -ENOSPC;
	if (!READ_ONCE(st->ddr_chunks[cid])) {
		struct nnp_ddr_flow_entry *chunk =
			vzalloc((size_t)NNP_DDR_CHUNK_SIZE * sizeof(*chunk));

		if (!chunk)
			return -ENOMEM;
		smp_wmb();
		WRITE_ONCE(st->ddr_chunks[cid], chunk);
		st->ddr_chunks_allocated++;
	}
	idx = st->ddr_high_water;
	WRITE_ONCE(st->ddr_high_water, idx + 1U);
	*out_idx = idx;
	return 0;
}

static bool nnp_ddr_resolve_age_idx(const struct nnp_kmod_priv *vpriv,
				    u32 flow_idx,
				    const struct nnp_ddr_flow_entry *e,
				    u32 *out_age_idx)
{
	const struct nnp_ft_state *st = vpriv->v2_ft;

	if (!nnp_ddr_entry_in_zcam(e)) {
		*out_age_idx = nnp_ddr_flow_age_idx(st->age_depth, flow_idx);
		return *out_age_idx < st->age_depth;
	}
	if (vpriv->v2_drv && st->zcam_victim_keys &&
	    e->ddr_bucket16 < st->zcam_victim_cap) {
		const struct nnp_zcam5120_ledger *lg =
			&vpriv->v2_drv->zcam_ledger;
		const u8 *vkey = st->zcam_victim_keys[e->ddr_bucket16];
		struct nnp_zcam_coord ways[NNP_ZCAM_MAX_WAYS];
		u8 sdt_no = e->sdt_no ? e->sdt_no : NNP_SDT2_IPV4_FLOW_SDT_NO;
		u8 kb = nnp_ddr_sdt_key_bytes(sdt_no);
		u8 tid5 = lg->sdt_tid5[sdt_no];
		u8 mask5 = lg->sdt_cell_mask5[sdt_no];
		unsigned int nw = kb ? nnp_zcam5120_compute_ways(
			tid5, mask5, vkey, kb, ways) : 0U;
		unsigned int i;

		for (i = 0U; i < nw; ++i) {
			const struct nnp_zcam5120_cell *c =
				&lg->cells[ways[i].linear_idx];

			if (c->occupied && c->zcam_tid5 == tid5 &&
			    c->key_bytes == kb &&
			    memcmp(c->key_rw, vkey, kb) == 0) {
				*out_age_idx = ways[i].linear_idx;
				return *out_age_idx < st->age_depth;
			}
		}
	}
	return false;
}

static void nnp_age_sweep_work_fn(struct work_struct *work)
{
	struct nnp_ft_state *st =
		container_of(to_delayed_work(work), struct nnp_ft_state,
			     age_sweep_work);
	struct nnp_kmod_priv *vpriv = st->vpriv;

	if (!vpriv || !READ_ONCE(st->ddr_enabled) || !st->age_last_gen)
		return;
	if (vpriv->age_rclr128_mode != 0U &&
	    (READ_ONCE(st->ddr_active) + READ_ONCE(st->zcam_victim_active) +
	     READ_ONCE(vpriv->xlate_active_pairs)) > 0U) {
		if (nnp_se_age_sweep_bank0(vpriv, st->age_last_gen,
					   st->age_depth) != 0)
			st->smmu_errors++;
		st->last_age_sweep_jiffies = jiffies;
	}
	nnp_coord_refresh_snapshot(vpriv);
	if (READ_ONCE(st->age_sweep_armed))
		schedule_delayed_work(&st->age_sweep_work,
				      msecs_to_jiffies(500));
}

static void nnp_ddr_reset_state_locked(struct nnp_kmod_priv *vpriv,
				       bool hw_already_wiped)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	struct nnp_driver *drv = vpriv->v2_drv;
	u32 i, hw;

	if (!st || !st->ddr_enabled)
		return;
	hw = READ_ONCE(st->ddr_high_water);
	if (!hw_already_wiped) {
		if (vpriv->base.se_hash_mem &&
		    vpriv->base.se_hash_size >= NNP_SE_HASH_REQ_SIZE) {
			memset_io(vpriv->base.se_hash_mem, 0,
				  NNP_SE_HASH_REQ_SIZE);
			wmb();
		}
		if (drv) {
			for (i = 0U; i < hw; ++i) {
				struct nnp_ddr_flow_entry *e =
					nnp_ddr_entry_at(st, i);
				u8 sdt_no, kb;

				if (!nnp_ddr_entry_occupied(e))
					continue;
				sdt_no = e->sdt_no ? e->sdt_no :
					 NNP_SDT2_IPV4_FLOW_SDT_NO;
				kb = nnp_ddr_sdt_key_bytes(sdt_no);
				if (nnp_ddr_entry_in_zcam(e) &&
				    st->zcam_victim_keys &&
				    e->ddr_bucket16 < st->zcam_victim_cap &&
				    kb > 0U)
					(void)nnp_zcam5120_delete(
						&drv->zcam_ledger, sdt_no,
						st->zcam_victim_keys[e->ddr_bucket16],
						kb,
						drv->hw_ops.zcam_write_entry,
						drv->hw_ctx);
				if (e->flags8 & NNP_DDR_F_HAS_4IN6_PEER)
					nnp_ft_4in6_peer_release_locked(
						vpriv, e->aux8, false);
				if (e->nh_idx9 != 0U &&
				    !(e->flags8 & NNP_DDR_F_EXT_OWNED))
					(void)nnp_nh_release(
						&drv->zcam_ledger, e->nh_idx9,
						drv->hw_ops.zcam_write_entry,
						drv->hw_ctx);
			}
		}
	}
	for (i = 0U; i < NNP_DDR_HT_LOCKS; ++i)
		spin_lock_bh(&st->ddr_ht_locks[i]);
	memset(st->ddr_cookie_head, 0,
	       ((size_t)(st->ddr_ht_mask + 1U)) * sizeof(*st->ddr_cookie_head));
	for (i = 0U; i < NNP_DDR_MAX_CHUNKS; ++i) {
		if (st->ddr_chunks[i])
			memset(st->ddr_chunks[i], 0,
			       (size_t)NNP_DDR_CHUNK_SIZE *
			       sizeof(*st->ddr_chunks[i]));
	}
	for (i = 0U; i < NNP_DDR_HT_LOCKS; ++i)
		spin_unlock_bh(&st->ddr_ht_locks[i]);
	memset(st->ddr_owner, 0xff,
	       (size_t)NNP_DDR_TOTAL_BUCKETS *
	       sizeof(*st->ddr_owner));
	bitmap_zero(st->zcam_victim_used, NNP_ZCAM_VICTIM_CAP_133);
	st->ddr_free_top = 0U;
	WRITE_ONCE(st->ddr_high_water, 0U);
	WRITE_ONCE(st->ddr_active, 0U);
	WRITE_ONCE(st->zcam_victim_active, 0U);
	for (i = 0U; i < NNP_DDR_SDT_SLOTS; ++i) {
		WRITE_ONCE(st->ddr_sdt_active[i], 0U);
		WRITE_ONCE(st->zcam_victim_sdt[i], 0U);
	}
	for (i = 0U; i < NNP_DDR_WAYS; ++i)
		st->ddr_way_active[i] = 0U;
	if (drv && drv->zcam_ledger.sdt_bound[NNP_SDT2_IPV4_FLOW_SDT_NO])
		drv->zcam_ledger.sdt_cap[NNP_SDT2_IPV4_FLOW_SDT_NO] =
			st->zcam_victim_cap;
}

static inline void nnp_ddr_lock_two_ways(struct nnp_ft_state *st,
					 u32 s1, u32 s2)
{
	if (s1 == s2) {
		spin_lock_bh(&st->ddr_way_locks[s1]);
	} else if (s1 < s2) {
		spin_lock_bh(&st->ddr_way_locks[s1]);
		spin_lock_nested(&st->ddr_way_locks[s2], SINGLE_DEPTH_NESTING);
	} else {
		spin_lock_bh(&st->ddr_way_locks[s2]);
		spin_lock_nested(&st->ddr_way_locks[s1], SINGLE_DEPTH_NESTING);
	}
}

static inline void nnp_ddr_unlock_two_ways(struct nnp_ft_state *st,
					   u32 s1, u32 s2)
{
	if (s1 == s2) {
		spin_unlock_bh(&st->ddr_way_locks[s1]);
	} else if (s1 < s2) {
		spin_unlock(&st->ddr_way_locks[s2]);
		spin_unlock_bh(&st->ddr_way_locks[s1]);
	} else {
		spin_unlock(&st->ddr_way_locks[s1]);
		spin_unlock_bh(&st->ddr_way_locks[s2]);
	}
}

static void nnp_ft_plcr_release_slot_locked(struct nnp_kmod_priv *vpriv,
					    u8 slot8, bool hw_wiped);

/*
 * Striped lock-safe DDR IPv4 flow deletion:
 *   - When `allow_zcam == false` (4-core `down_read(&topology_rwsem)` fast path),
 *     returns `-EAGAIN` if `cookie` lives in the on-chip ZCAM Victim table so
 *     the caller cleanly upgrades to `datapath_lock -> down_write`.
 *   - Protects against concurrent Cuckoo moves by locking the live bucket stripe
 *     `ddr_way_locks[bkt16 & 63]` and re-verifying `(e->ddr_bucket16 & 63) == s`.
 */
static int nnp_ddr_v4_del_striped(struct nnp_kmod_priv *vpriv, u64 cookie,
				  bool do_unbind, bool final_account,
				  bool allow_zcam, bool meta_already_locked)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	struct nnp_driver *drv = vpriv->v2_drv;
	struct nnp_ddr_flow_entry *e = NULL;
	u32 idx = 0U, h, cur_plus1, guard = 0U;
	u16 nh = 0U, zslot = 0U, sid = NNP_STAT_NONE, sgrp = NNP_STAT_NONE;
	u8 pslot = NNP_PLCR_SLOT_NONE, sdt_no = NNP_SDT2_IPV4_FLOW_SDT_NO;
	u8 aux8 = 0U;
	int sdt_slot;
	bool in_zcam = false, spriv = false, has_peer = false, ext_owned = false;
	spinlock_t *bl;

	if (!st || !st->ddr_enabled || !st->ddr_cookie_head)
		return -ENOENT;
	h = nnp_ddr_cookie_hash(st, cookie);
	bl = &st->ddr_ht_locks[h & (NNP_DDR_HT_LOCKS - 1U)];

	spin_lock_bh(bl);
	cur_plus1 = READ_ONCE(st->ddr_cookie_head[h]);
	while (cur_plus1 != 0U && guard++ < st->ddr_max_flows) {
		u32 cidx = cur_plus1 - 1U;
		struct nnp_ddr_flow_entry *ce = nnp_ddr_entry_at(st, cidx);

		if (!ce)
			break;
		if (nnp_ddr_entry_occupied(ce) && ce->cookie == cookie) {
			u8 flg = READ_ONCE(ce->flags8);

			in_zcam = (flg & NNP_DDR_F_IN_ZCAM) != 0U;
			has_peer = (flg & NNP_DDR_F_HAS_4IN6_PEER) != 0U;
			ext_owned = (flg & NNP_DDR_F_EXT_OWNED) != 0U;
			if (!allow_zcam && (in_zcam || has_peer || ext_owned)) {
				spin_unlock_bh(bl);
				return -EAGAIN;
			}
			e = ce;
			idx = cidx;
			zslot = ce->ddr_bucket16;
			nh = ce->nh_idx9;
			sid = ce->stat_id16;
			sgrp = ce->stat_grp16;
			spriv = (flg & NNP_DDR_F_STAT_PRIV) != 0U;
			pslot = ce->plcr_slot8;
			sdt_no = ce->sdt_no ? ce->sdt_no :
				 NNP_SDT2_IPV4_FLOW_SDT_NO;
			aux8 = ce->aux8;
			nnp_ddr_ht_unlink_locked(st, h, idx);
			if (in_zcam)
				WRITE_ONCE(ce->flags8, 0U);
			break;
		}
		cur_plus1 = READ_ONCE(ce->hnext_plus1);
	}
	spin_unlock_bh(bl);
	if (!e)
		return -ENOENT;

	sdt_slot = nnp_ddr_sdt_to_slot(sdt_no);
	if (in_zcam) {
		u8 kb = nnp_ddr_sdt_key_bytes(sdt_no);

		if (zslot < st->zcam_victim_cap) {
			if (drv && st->zcam_victim_keys && kb > 0U)
				(void)nnp_zcam5120_delete(
					&drv->zcam_ledger, sdt_no,
					st->zcam_victim_keys[zslot], kb,
					drv->hw_ops.zcam_write_entry,
					drv->hw_ctx);
			clear_bit(zslot, st->zcam_victim_used);
		}
		nnp_u32_atomic_dec(&st->zcam_victim_active);
		if (sdt_slot >= 0)
			nnp_u32_atomic_dec(&st->zcam_victim_sdt[sdt_slot]);
	} else {
		for (;;) {
			u16 bkt16 = READ_ONCE(e->ddr_bucket16);
			u32 s = (u32)bkt16 & (NNP_DDR_WAY_LOCKS - 1U);
			u32 glob;
			u8 way;

			spin_lock_bh(&st->ddr_way_locks[s]);
			bkt16 = READ_ONCE(e->ddr_bucket16);
			if (unlikely(((u32)bkt16 & (NNP_DDR_WAY_LOCKS - 1U)) != s)) {
				spin_unlock_bh(&st->ddr_way_locks[s]);
				continue;
			}
			way = nnp_ddr_entry_way(e);
			WRITE_ONCE(e->flags8, 0U);
			glob = (u32)way * NNP_DDR_WAY_BUCKETS + (u32)bkt16;
			nnp_se_ddr_clear_bucket(vpriv, way, (u32)bkt16);
			if (nnp_ddr_owner_get(st, glob) == (s32)idx)
				nnp_ddr_owner_set(st, glob, -1);
			nnp_u32_atomic_dec(&st->ddr_way_active[way]);
			nnp_u32_atomic_dec(&st->ddr_active);
			if (sdt_slot >= 0)
				nnp_u32_atomic_dec(&st->ddr_sdt_active[sdt_slot]);
			spin_unlock_bh(&st->ddr_way_locks[s]);
			break;
		}
	}

	if (!meta_already_locked)
		mutex_lock(&st->meta_lock);
	if (do_unbind && !ext_owned) {
		nnp_ft_plcr_release_slot_locked(vpriv, pslot, false);
		nnp_flow_stat_release_meta_locked(vpriv, sid, sgrp, spriv,
						  final_account);
	}
	memset(e, 0, sizeof(*e));
	e->stat_id16 = 0xffffU;
	e->stat_grp16 = 0xffffU;
	e->plcr_slot8 = 0xffU;
	if (st->ddr_free_top < st->ddr_max_flows)
		st->ddr_free_stack[st->ddr_free_top++] = idx;
	if (nh != 0U && !ext_owned && drv)
		(void)nnp_nh_release(&drv->zcam_ledger, nh,
				     drv->hw_ops.zcam_write_entry,
				     drv->hw_ctx);
	if (!meta_already_locked)
		mutex_unlock(&st->meta_lock);
	if (has_peer)
		nnp_ft_4in6_peer_release_locked(vpriv, aux8, false);
	return 0;
}

/*
 * Bounded 4-way DDR Cuckoo insertion (Make-Before-Break, <= 16 hops):
 *   - Direct 4-way empty-slot hit locks ONLY `ddr_way_locks[b & 63]` (0 Cuckoo
 *     lock contention across 4 CPU cores).
 *   - Cuckoo relocation uses heap-resident `st->cuckoo_scratch` under
 *     `ddr_cuckoo_lock` (< 200B stack frame!) and locks `(sf, st_idx)` stripes
 *     in ascending order.
 *   - Caller MUST pre-clear Bank-0 age bit in sleepable context when
 *     `age_rclr128_mode == 0U` so `nnp_se_ddr_write_v4(..., false)` is 100%
 *     atomic-safe inside spinlocks (`CP-M3-02`).
 */
static int nnp_ddr_cuckoo_place_striped(struct nnp_kmod_priv *vpriv,
					u32 new_idx,
					struct nnp_ddr_flow_entry *new_e,
					u8 base_flags8, u8 sdt_no,
					const u8 *key_rw, u8 key_bytes,
					const u8 *resp_le, u8 row_bytes,
					u32 age_idx)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	u32 b_loc[NNP_DDR_WAYS];
	u8 w;
	int ret;

	for (w = 0U; w < NNP_DDR_WAYS; ++w) {
		u32 bw = nnp_ddr_way_bucket_sdt(st, sdt_no, key_rw,
						key_bytes, w);
		u32 s = bw & (NNP_DDR_WAY_LOCKS - 1U);
		u32 glob = (u32)w * NNP_DDR_WAY_BUCKETS + bw;

		b_loc[w] = bw;
		spin_lock_bh(&st->ddr_way_locks[s]);
		if (nnp_ddr_owner_get(st, glob) < 0) {
			ret = nnp_se_ddr_write_entry(vpriv, sdt_no, w, bw,
						     key_rw, key_bytes,
						     resp_le, row_bytes,
						     age_idx, false);
			if (!ret) {
				new_e->ddr_bucket16 = (u16)bw;
				WRITE_ONCE(new_e->flags8,
					   (u8)(base_flags8 |
						((w & NNP_DDR_F_WAY_MASK) <<
						 NNP_DDR_F_WAY_SHIFT)));
				nnp_ddr_owner_set(st, glob, (s32)new_idx);
				nnp_u32_atomic_inc(&st->ddr_way_active[w]);
			}
			spin_unlock_bh(&st->ddr_way_locks[s]);
			return ret;
		}
		spin_unlock_bh(&st->ddr_way_locks[s]);
	}

	spin_lock_bh(&st->ddr_cuckoo_lock);
	{
		struct nnp_cuckoo_scratch *cs = &st->cuckoo_scratch;
		u32 cur_idx;
		u8 cur_way;
		s32 owner_s;
		unsigned int hop, n_hops = 0U;
		bool found = false;

		memcpy(cs->b, b_loc, sizeof(b_loc));
		cur_way = (u8)((cs->b[0] ^ cs->b[1] ^ new_idx) & 3U);
		owner_s = nnp_ddr_owner_get(
			st, (u32)cur_way * NNP_DDR_WAY_BUCKETS + cs->b[cur_way]);
		if (owner_s < 0) {
			spin_unlock_bh(&st->ddr_cuckoo_lock);
			return -ENOSPC;
		}
		cur_idx = (u32)owner_s;
		for (hop = 0U; hop < 16U; ++hop) {
			struct nnp_ddr_flow_entry *occ =
				nnp_ddr_entry_at(st, cur_idx);
			u8 occ_w, occ_sdt, occ_kb, occ_rb, alt_w, pick_w = 0U;
			u16 occ_b;
			u32 pick_b = 0U;
			bool free_found = false;

			if (!occ || !nnp_ddr_entry_occupied(occ) ||
			    nnp_ddr_entry_in_zcam(occ))
				break;
			occ_w = nnp_ddr_entry_way(occ);
			occ_b = READ_ONCE(occ->ddr_bucket16);
			occ_sdt = occ->sdt_no ? occ->sdt_no :
				  NNP_SDT2_IPV4_FLOW_SDT_NO;
			occ_kb = nnp_ddr_sdt_key_bytes(occ_sdt);
			occ_rb = nnp_ddr_sdt_row_bytes(occ_sdt);
			if (occ_kb == 0U || occ_rb == 0U ||
			    nnp_se_ddr_unpack_entry(vpriv, occ_sdt, occ_w,
						    occ_b, cs->occ_key, occ_kb,
						    NULL, occ_rb, NULL) != 0)
				break;

			for (alt_w = 0U; alt_w < NNP_DDR_WAYS; ++alt_w) {
				u32 ab, aglob;

				if (alt_w == occ_w)
					continue;
				ab = nnp_ddr_way_bucket_sdt(st, occ_sdt,
							    cs->occ_key, occ_kb,
							    alt_w);
				aglob = (u32)alt_w * NNP_DDR_WAY_BUCKETS + ab;
				if (nnp_ddr_owner_get(st, aglob) < 0) {
					pick_w = alt_w;
					pick_b = ab;
					free_found = true;
					break;
				}
			}
			if (free_found) {
				cs->path_idx[hop] = cur_idx;
				cs->path_from_w[hop] = occ_w;
				cs->path_from_b[hop] = occ_b;
				cs->path_to_w[hop] = pick_w;
				cs->path_to_b[hop] = (u16)pick_b;
				n_hops = hop + 1U;
				found = true;
				break;
			}
			pick_w = (u8)((occ_w + 1U + (hop & 1U)) & 3U);
			if (pick_w == occ_w)
				pick_w = (u8)((occ_w + 1U) & 3U);
			pick_b = nnp_ddr_way_bucket_sdt(st, occ_sdt,
							cs->occ_key, occ_kb,
							pick_w);
			{
				s32 next_id = nnp_ddr_owner_get(
					st, (u32)pick_w * NNP_DDR_WAY_BUCKETS +
					    pick_b);
				unsigned int k;
				bool loop = (next_id < 0);

				for (k = 0U; !loop && k < hop; ++k) {
					if (cs->path_idx[k] == (u32)next_id)
						loop = true;
				}
				if (loop || (u32)next_id == cur_idx)
					break;
				cs->path_idx[hop] = cur_idx;
				cs->path_from_w[hop] = occ_w;
				cs->path_from_b[hop] = occ_b;
				cs->path_to_w[hop] = pick_w;
				cs->path_to_b[hop] = (u16)pick_b;
				cur_idx = (u32)next_id;
			}
		}

		if (!found) {
			nnp_u32_atomic_inc(&st->ddr_cuckoo_fail);
			spin_unlock_bh(&st->ddr_cuckoo_lock);
			return -ENOSPC;
		}

		/* Make-Before-Break replay under ordered stripe locks (`CP-M3-03`). */
		for (hop = n_hops; hop > 0U; --hop) {
			u32 k = hop - 1U, mv_age = 0U;
			struct nnp_ddr_flow_entry *m =
				nnp_ddr_entry_at(st, cs->path_idx[k]);
			u8 fw = cs->path_from_w[k], tw = cs->path_to_w[k];
			u8 m_sdt, m_kb, m_rb;
			u32 fb = (u32)cs->path_from_b[k];
			u32 tb = (u32)cs->path_to_b[k];
			u32 sf = fb & (NNP_DDR_WAY_LOCKS - 1U);
			u32 st_idx = tb & (NNP_DDR_WAY_LOCKS - 1U);
			u32 fglob = (u32)fw * NNP_DDR_WAY_BUCKETS + fb;
			u32 tglob = (u32)tw * NNP_DDR_WAY_BUCKETS + tb;

			nnp_ddr_lock_two_ways(st, sf, st_idx);
			if (!m || !nnp_ddr_entry_occupied(m) ||
			    nnp_ddr_entry_in_zcam(m) ||
			    nnp_ddr_entry_way(m) != fw ||
			    m->ddr_bucket16 != (u16)fb ||
			    nnp_ddr_owner_get(st, fglob) != (s32)cs->path_idx[k] ||
			    nnp_ddr_owner_get(st, tglob) >= 0) {
				if (hop < n_hops && nnp_ddr_owner_get(st, tglob) < 0)
					nnp_se_ddr_clear_bucket(vpriv, tw, tb);
				nnp_ddr_unlock_two_ways(st, sf, st_idx);
				nnp_u32_atomic_inc(&st->ddr_cuckoo_fail);
				spin_unlock_bh(&st->ddr_cuckoo_lock);
				return -ENOSPC;
			}
			m_sdt = m->sdt_no ? m->sdt_no :
				NNP_SDT2_IPV4_FLOW_SDT_NO;
			m_kb = nnp_ddr_sdt_key_bytes(m_sdt);
			m_rb = nnp_ddr_sdt_row_bytes(m_sdt);
			ret = nnp_se_ddr_unpack_entry(vpriv, m_sdt, fw, fb,
						      cs->occ_key, m_kb,
						      cs->mv_resp32, m_rb,
						      &mv_age);
			if (!ret)
				ret = nnp_se_ddr_write_entry(
					vpriv, m_sdt, tw, tb, cs->occ_key,
					m_kb, cs->mv_resp32, m_rb, mv_age,
					false);
			if (ret) {
				if (hop < n_hops && nnp_ddr_owner_get(st, tglob) < 0)
					nnp_se_ddr_clear_bucket(vpriv, tw, tb);
				nnp_ddr_unlock_two_ways(st, sf, st_idx);
				spin_unlock_bh(&st->ddr_cuckoo_lock);
				return ret;
			}
			nnp_ddr_owner_set(st, tglob, (s32)cs->path_idx[k]);
			nnp_ddr_owner_set(st, fglob, -1);
			nnp_u32_atomic_inc(&st->ddr_way_active[tw]);
			nnp_u32_atomic_dec(&st->ddr_way_active[fw]);
			WRITE_ONCE(m->ddr_bucket16, (u16)tb);
			WRITE_ONCE(m->flags8,
				   (u8)((m->flags8 &
					 ~(NNP_DDR_F_WAY_MASK <<
					   NNP_DDR_F_WAY_SHIFT)) |
					((tw & NNP_DDR_F_WAY_MASK) <<
					 NNP_DDR_F_WAY_SHIFT)));
			nnp_u32_atomic_inc(&st->ddr_cuckoo_moves);
			nnp_ddr_unlock_two_ways(st, sf, st_idx);
		}
		/* Head slot `(cur_way, cs->b[cur_way])` now has `owner == -1`. */
		{
			u32 hb = cs->b[cur_way];
			u32 hs = hb & (NNP_DDR_WAY_LOCKS - 1U);
			u32 hglob = (u32)cur_way * NNP_DDR_WAY_BUCKETS + hb;

			spin_lock_bh(&st->ddr_way_locks[hs]);
			if (unlikely(nnp_ddr_owner_get(st, hglob) >= 0)) {
				spin_unlock_bh(&st->ddr_way_locks[hs]);
				nnp_u32_atomic_inc(&st->ddr_cuckoo_fail);
				spin_unlock_bh(&st->ddr_cuckoo_lock);
				return -ENOSPC;
			}
			ret = nnp_se_ddr_write_entry(vpriv, sdt_no, cur_way,
						     hb, key_rw, key_bytes,
						     resp_le, row_bytes,
						     age_idx, false);
			if (!ret) {
				new_e->ddr_bucket16 = (u16)hb;
				WRITE_ONCE(new_e->flags8,
					   (u8)(base_flags8 |
						((cur_way & NNP_DDR_F_WAY_MASK) <<
						 NNP_DDR_F_WAY_SHIFT)));
				nnp_ddr_owner_set(st, hglob, (s32)new_idx);
				nnp_u32_atomic_inc(&st->ddr_way_active[cur_way]);
			} else {
				nnp_se_ddr_clear_bucket(vpriv, cur_way, hb);
			}
			spin_unlock_bh(&st->ddr_way_locks[hs]);
		}
	}
	spin_unlock_bh(&st->ddr_cuckoo_lock);
	return ret;
}

static void nnp_ft_demote_push(struct nnp_ft_state *st, u64 cookie)
{
	unsigned long flags;
	int free_slot = -1;
	u32 i;

	if (!st || !cookie)
		return;
	spin_lock_irqsave(&st->demote_lock, flags);
	for (i = 0U; i < NNP_FT_DEMOTE_RING_SIZE; ++i) {
		if (st->demote_ring[i] == cookie) {
			spin_unlock_irqrestore(&st->demote_lock, flags);
			return;
		}
		if (free_slot < 0 && st->demote_ring[i] == 0ULL)
			free_slot = (int)i;
	}
	if (free_slot >= 0) {
		st->demote_ring[(u32)free_slot] = cookie;
		atomic_inc(&st->demote_pending);
	} else {
		st->demote_ring[st->demote_head & (NNP_FT_DEMOTE_RING_SIZE - 1U)] = cookie;
		st->demote_head++;
	}
	spin_unlock_irqrestore(&st->demote_lock, flags);
}

static bool nnp_ft_demote_consume(struct nnp_ft_state *st, u64 cookie)
{
	unsigned long flags;
	bool found = false;
	u32 i;

	if (!st || !cookie || !atomic_read(&st->demote_pending))
		return false;
	spin_lock_irqsave(&st->demote_lock, flags);
	if (atomic_read(&st->demote_pending)) {
		for (i = 0U; i < NNP_FT_DEMOTE_RING_SIZE; ++i) {
			if (st->demote_ring[i] == cookie) {
				st->demote_ring[i] = 0ULL;
				atomic_dec(&st->demote_pending);
				found = true;
				break;
			}
		}
	}
	spin_unlock_irqrestore(&st->demote_lock, flags);
	return found;
}

static void nnp_ft_stale_push(struct nnp_ft_state *st, u64 cookie)
{
	unsigned long flags;
	int free_slot = -1;
	u32 i;

	if (!st || !cookie)
		return;
	spin_lock_irqsave(&st->demote_lock, flags);
	for (i = 0U; i < NNP_FT_DEMOTE_RING_SIZE; ++i) {
		if (st->stale_ring[i] == cookie) {
			spin_unlock_irqrestore(&st->demote_lock, flags);
			return;
		}
		if (free_slot < 0 && st->stale_ring[i] == 0ULL)
			free_slot = (int)i;
	}
	if (free_slot >= 0) {
		st->stale_ring[(u32)free_slot] = cookie;
		atomic_inc(&st->stale_pending);
	} else {
		st->stale_ring[st->stale_head & (NNP_FT_DEMOTE_RING_SIZE - 1U)] = cookie;
		st->stale_head++;
	}
	spin_unlock_irqrestore(&st->demote_lock, flags);
}

static bool nnp_ft_stale_consume(struct nnp_ft_state *st, u64 cookie)
{
	unsigned long flags;
	bool found = false;
	u32 i;

	if (!st || !cookie || !atomic_read(&st->stale_pending))
		return false;
	spin_lock_irqsave(&st->demote_lock, flags);
	if (atomic_read(&st->stale_pending)) {
		for (i = 0U; i < NNP_FT_DEMOTE_RING_SIZE; ++i) {
			if (st->stale_ring[i] == cookie) {
				st->stale_ring[i] = 0ULL;
				atomic_dec(&st->stale_pending);
				found = true;
				break;
			}
		}
	}
	spin_unlock_irqrestore(&st->demote_lock, flags);
	return found;
}

void nnp_ft_push_stale_cookie(struct nnp_kmod_priv *vpriv, u64 cookie)
{
	if (vpriv && vpriv->v2_ft)
		nnp_ft_stale_push(vpriv->v2_ft, cookie);
}

static void nnp_zcam_attach_meta_locked(struct nnp_kmod_priv *vpriv,
					u64 cookie, u16 wifi_tag16,
					u16 stat_id16, u16 stat_grp16,
					bool stat_is_priv, u8 plcr_slot8)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	const struct nnp_zcam5120_ledger *lg = &vpriv->v2_drv->zcam_ledger;
	u32 i;

	for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
		if (lg->flows[i].occupied && lg->flows[i].cookie == cookie) {
			st->zcam_wifi_tag[i] = wifi_tag16;
			st->zcam_stat_id[i] = stat_id16;
			st->zcam_stat_grp[i] = stat_grp16;
			st->zcam_stat_priv[i] = stat_is_priv ? 1U : 0U;
			st->zcam_plcr_slot[i] = plcr_slot8;
			return;
		}
	}
}

static inline bool nnp_is_wifi_out_hw_port(const struct nnp_kmod_priv *vpriv,
					   u8 hw_port)
{
	if (vpriv->base.is_zx279132)
		return hw_port >= 49U && hw_port <= 50U;
	return hw_port >= 49U && hw_port <= 51U;
}

static int nnp_ddr_insert_raw(struct nnp_kmod_priv *vpriv, u64 cookie,
			      u8 sdt_no, u8 in_port, u8 out_port, u16 nh_idx9,
			      u16 wifi_tag16, u16 stat_id16, u16 stat_grp16,
			      bool stat_is_priv, u8 plcr_slot8,
			      u8 extra_flags8, u8 aux8,
			      const u8 *key_rw, u8 key_bytes,
			      const u8 *resp_le, u8 row_bytes,
			      bool allow_zcam_spill, u32 *out_age_idx,
			      bool *out_in_ddr)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	struct nnp_driver *drv = vpriv->v2_drv;
	struct nnp_zcam5120_ledger *lg = &drv->zcam_ledger;
	struct nnp_ddr_flow_entry *e;
	int sdt_slot = nnp_ddr_sdt_to_slot(sdt_no);
	u32 idx, age_idx, h;
	u8 base_flags8;
	spinlock_t *bl;
	int ret;

	if (!st || !st->ddr_enabled || !drv || sdt_slot < 0 ||
	    !lg->sdt_bound[sdt_no] || key_bytes != nnp_ddr_sdt_key_bytes(sdt_no) ||
	    row_bytes != nnp_ddr_sdt_row_bytes(sdt_no))
		return -EOPNOTSUPP;

	mutex_lock(&st->meta_lock);
	ret = nnp_ddr_alloc_slot_locked(st, &idx);
	mutex_unlock(&st->meta_lock);
	if (ret)
		return ret;

	age_idx = nnp_ddr_flow_age_idx(st->age_depth, idx);
	/*
	 * CP-M3-02: Clear Bank-0 age bit in sleepable context BEFORE spinlocks.
	 * Only safe when age_rclr128_mode==0 AND no 2:1 age_idx sharing has
	 * started yet (otherwise clearing could wipe a sibling flow's pending hit).
	 */
	if (unlikely(vpriv->age_rclr128_mode == 0U &&
		     st->age_depth > NNP_DDR_AGE_BASE &&
		     READ_ONCE(st->ddr_high_water) <=
		     (st->age_depth - NNP_DDR_AGE_BASE))) {
		bool dummy = false;

		(void)nnp_se_age_read_clear(&vpriv->base, age_idx, &dummy);
	}

	e = nnp_ddr_entry_at(st, idx);
	if (unlikely(!e)) {
		ret = -ENOMEM;
		goto err_release_slot;
	}
	memset(e, 0, sizeof(*e));
	e->cookie = cookie;
	e->age_seen = (st->age_last_gen && age_idx < st->age_depth) ?
		      READ_ONCE(st->age_last_gen[age_idx]) : 0U;
	e->nh_idx9 = nh_idx9;
	e->wifi_tag16 = wifi_tag16;
	e->stat_id16 = stat_id16;
	e->stat_grp16 = stat_grp16;
	e->in_port = in_port;
	e->out_port = out_port;
	e->plcr_slot8 = plcr_slot8;
	e->sdt_no = sdt_no;
	e->aux8 = aux8;
	base_flags8 = (u8)(NNP_DDR_F_OCCUPIED | extra_flags8 |
			   (plcr_slot8 < NNP_FLOW_PLCR_COUNT ?
			    NNP_DDR_F_HAS_PLCR : 0U) |
			   (stat_is_priv ? NNP_DDR_F_STAT_PRIV : 0U));

	ret = nnp_ddr_cuckoo_place_striped(vpriv, idx, e, base_flags8, sdt_no,
					   key_rw, key_bytes, resp_le,
					   row_bytes, age_idx);
	if (!ret) {
		h = nnp_ddr_cookie_hash(st, cookie);
		bl = &st->ddr_ht_locks[h & (NNP_DDR_HT_LOCKS - 1U)];
		spin_lock_bh(bl);
		e->hnext_plus1 = st->ddr_cookie_head[h];
		WRITE_ONCE(st->ddr_cookie_head[h], idx + 1U);
		spin_unlock_bh(bl);
		nnp_u32_atomic_inc(&st->ddr_active);
		nnp_u32_atomic_inc(&st->ddr_sdt_active[sdt_slot]);
		if (out_age_idx)
			*out_age_idx = age_idx;
		if (out_in_ddr)
			*out_in_ddr = true;
		return 0;
	}

	if (ret == -ENOSPC && allow_zcam_spill) {
		struct nnp_zcam_coord zcoord;
		unsigned long vbit;

		if (lg->sdt_cap[sdt_no] < st->zcam_victim_cap)
			lg->sdt_cap[sdt_no] = st->zcam_victim_cap;
		if (!st->zcam_victim_keys)
			st->zcam_victim_keys = vzalloc(
				(size_t)st->zcam_victim_cap *
				sizeof(*st->zcam_victim_keys));
		vbit = st->zcam_victim_keys ?
		       find_first_zero_bit(st->zcam_victim_used,
					   st->zcam_victim_cap) :
		       st->zcam_victim_cap;
		if (vbit < st->zcam_victim_cap) {
			ret = nnp_zcam5120_upsert(
				lg, sdt_no, key_rw, key_bytes,
				resp_le, row_bytes, true,
				drv->hw_ops.zcam_write_entry,
				drv->hw_ctx, &zcoord);
			if (!ret) {
				h = nnp_ddr_cookie_hash(st, cookie);
				bl = &st->ddr_ht_locks[h & (NNP_DDR_HT_LOCKS - 1U)];
				set_bit(vbit, st->zcam_victim_used);
				memset(st->zcam_victim_keys[vbit], 0,
				       NNP_DDR_MAX_KEY_BYTES);
				memcpy(st->zcam_victim_keys[vbit],
				       key_rw, key_bytes);
				e->age_seen =
					(st->age_last_gen &&
					 zcoord.linear_idx < st->age_depth) ?
					READ_ONCE(st->age_last_gen[zcoord.linear_idx]) :
					0U;
				e->ddr_bucket16 = (u16)vbit;
				spin_lock_bh(bl);
				e->hnext_plus1 = st->ddr_cookie_head[h];
				WRITE_ONCE(e->flags8,
					   (u8)(base_flags8 |
						NNP_DDR_F_IN_ZCAM));
				WRITE_ONCE(st->ddr_cookie_head[h], idx + 1U);
				spin_unlock_bh(bl);
				nnp_u32_atomic_inc(&st->zcam_victim_active);
				nnp_u32_atomic_inc(&st->zcam_victim_sdt[sdt_slot]);
				st->zcam_victim_spills++;
				if (out_age_idx)
					*out_age_idx = zcoord.linear_idx;
				if (out_in_ddr)
					*out_in_ddr = false;
				return 0;
			}
		}
	}

err_release_slot:
	mutex_lock(&st->meta_lock);
	if (e) {
		memset(e, 0, sizeof(*e));
		e->stat_id16 = 0xffffU;
		e->stat_grp16 = 0xffffU;
		e->plcr_slot8 = 0xffU;
	}
	st->ddr_free_stack[st->ddr_free_top++] = idx;
	mutex_unlock(&st->meta_lock);
	return ret;
}

static int nnp_ddr_v4_add_common(struct nnp_kmod_priv *vpriv, u64 cookie,
				 u8 in_port, u16 wifi_tag16,
				 u16 stat_id16, u16 stat_grp16,
				 bool stat_is_priv, u8 plcr_slot8,
				 const struct nnp_ipv4_flow_spec *fs,
				 const struct nnp_nh_spec *opt_nh,
				 bool allow_zcam_spill)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	struct nnp_driver *drv = vpriv->v2_drv;
	struct nnp_zcam5120_ledger *lg = &drv->zcam_ledger;
	struct nnp_ipv4_flow_spec loc = *fs;
	struct nnp_sdt2_ipv4_flow_val val_le;
	u8 key_rw16[16];
	u16 nh_idx9 = 0U;
	int ret;

	if (!st->ddr_enabled || !lg->sdt_bound[NNP_SDT2_IPV4_FLOW_SDT_NO])
		return -EOPNOTSUPP;

	if (opt_nh) {
		mutex_lock(&st->meta_lock);
		ret = nnp_nh_acquire(lg, opt_nh,
				     drv->hw_ops.zcam_write_entry,
				     drv->hw_ctx, &nh_idx9);
		mutex_unlock(&st->meta_lock);
		if (ret)
			return ret;
		loc.nh_idx9 = nh_idx9;
	}

	ret = nnp_compile_sdt2_ipv4(&loc, lg->active_gen4, lg->now_epoch16,
				    key_rw16, &val_le);
	if (!ret)
		ret = nnp_ddr_insert_raw(
			vpriv, cookie, NNP_SDT2_IPV4_FLOW_SDT_NO, in_port,
			loc.dst_port6, nh_idx9, wifi_tag16, stat_id16,
			stat_grp16, stat_is_priv, plcr_slot8, 0U, 0U,
			key_rw16, 16U, (const u8 *)&val_le, 32U,
			allow_zcam_spill, NULL, NULL);
	if (ret && nh_idx9 != 0U) {
		mutex_lock(&st->meta_lock);
		(void)nnp_nh_release(lg, nh_idx9,
				     drv->hw_ops.zcam_write_entry,
				     drv->hw_ctx);
		mutex_unlock(&st->meta_lock);
	}
	return ret;
}

static int nnp_ddr_v6_exact_add_locked(struct nnp_kmod_priv *vpriv, u64 cookie,
				       u8 in_port, bool has_in_pppoe,
				       u16 wifi_tag16, u16 stat_id16,
				       u16 stat_grp16, bool stat_is_priv,
				       u8 plcr_slot8,
				       struct nnp_ipv6_exact40_spec *fs,
				       const struct nnp_nh_spec *opt_nh)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	struct nnp_driver *drv = vpriv->v2_drv;
	struct nnp_zcam5120_ledger *lg = &drv->zcam_ledger;
	struct nnp_sdt3_ipv6_exact_flow_val val_le;
	u8 key_rw40[40];
	u16 nh_idx9 = 0U;
	int ret;

	if (!st->ddr_enabled ||
	    !lg->sdt_bound[NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO])
		return -EOPNOTSUPP;
	if (has_in_pppoe)
		fs->ingress_vid = 0U;

	(void)nnp_ddr_v4_del_striped(vpriv, cookie, true, true, true, false);
	if (opt_nh) {
		mutex_lock(&st->meta_lock);
		ret = nnp_nh_acquire(lg, opt_nh,
				     drv->hw_ops.zcam_write_entry,
				     drv->hw_ctx, &nh_idx9);
		mutex_unlock(&st->meta_lock);
		if (ret)
			return ret;
		fs->nh_idx9 = nh_idx9;
	}

	ret = nnp_compile_sdt3_ipv6_exact40(fs, lg->active_gen4,
					    lg->now_epoch16,
					    key_rw40, &val_le);
	if (!ret)
		ret = nnp_ddr_insert_raw(
			vpriv, cookie, NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO,
			in_port, fs->dst_port6, nh_idx9, wifi_tag16,
			stat_id16, stat_grp16, stat_is_priv, plcr_slot8,
			0U, 0U, key_rw40, 40U, (const u8 *)&val_le, 16U,
			true, NULL, NULL);
	if (ret && nh_idx9 != 0U) {
		mutex_lock(&st->meta_lock);
		(void)nnp_nh_release(lg, nh_idx9,
				     drv->hw_ops.zcam_write_entry,
				     drv->hw_ctx);
		mutex_unlock(&st->meta_lock);
	}
	return ret;
}

static int nnp_ddr_v6_napt66_add_locked(struct nnp_kmod_priv *vpriv, u64 cookie,
					u8 in_port, bool has_in_pppoe,
					u16 wifi_tag16, u16 stat_id16,
					u16 stat_grp16, bool stat_is_priv,
					u8 plcr_slot8,
					struct nnp_ipv6_napt66_spec *fs,
					const struct nnp_nh_spec *opt_nh)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	struct nnp_driver *drv = vpriv->v2_drv;
	struct nnp_zcam5120_ledger *lg = &drv->zcam_ledger;
	struct nnp_sdt9_ipv6_napt66_val val_le;
	u8 key_rw28[28];
	u16 nh_idx9 = 0U;
	int ret;

	if (!st->ddr_enabled || !lg->sdt_bound[NNP_SDT9_IPV6_NAPT66_SDT_NO])
		return -EOPNOTSUPP;
	if (has_in_pppoe)
		fs->ingress_vid = 0U;

	(void)nnp_ddr_v4_del_striped(vpriv, cookie, true, true, true, false);
	if (opt_nh) {
		mutex_lock(&st->meta_lock);
		ret = nnp_nh_acquire(lg, opt_nh,
				     drv->hw_ops.zcam_write_entry,
				     drv->hw_ctx, &nh_idx9);
		mutex_unlock(&st->meta_lock);
		if (ret)
			return ret;
		fs->nh_idx9 = nh_idx9;
	}

	ret = nnp_compile_sdt9_ipv6_napt66(fs, lg->active_gen4,
					   lg->now_epoch16,
					   key_rw28, &val_le);
	if (!ret)
		ret = nnp_ddr_insert_raw(
			vpriv, cookie, NNP_SDT9_IPV6_NAPT66_SDT_NO, in_port,
			fs->dst_port6, nh_idx9, wifi_tag16, stat_id16,
			stat_grp16, stat_is_priv, plcr_slot8, 0U, 0U,
			key_rw28, 28U, (const u8 *)&val_le, 32U, true,
			NULL, NULL);
	if (ret && nh_idx9 != 0U) {
		mutex_lock(&st->meta_lock);
		(void)nnp_nh_release(lg, nh_idx9,
				     drv->hw_ops.zcam_write_entry,
				     drv->hw_ctx);
		mutex_unlock(&st->meta_lock);
	}
	return ret;
}

static int nnp_ddr_4in6_add_locked(struct nnp_kmod_priv *vpriv, u64 cookie,
				   u8 in_port, u8 out_port, u16 nh_idx9,
				   u8 peer_id6, u16 wifi_tag16, u16 stat_id16,
				   u16 stat_grp16, bool stat_is_priv,
				   u8 plcr_slot8,
				   const struct nnp_tnl_4in6_encap_spec *es)
{
	u8 key_rw16[16];
	u8 val32[32];
	int ret;

	ret = nnp_compile_sdt10_tnl_4in6_encap(es, key_rw16, val32);
	if (ret)
		return ret;
	(void)nnp_ddr_v4_del_striped(vpriv, cookie, true, true, true, false);
	return nnp_ddr_insert_raw(
		vpriv, cookie, NNP_SDT10_XLATE46_FLOW_SDT_NO, in_port,
		out_port, nh_idx9, wifi_tag16, stat_id16, stat_grp16,
		stat_is_priv, plcr_slot8, NNP_DDR_F_HAS_4IN6_PEER, peer_id6,
		key_rw16, 16U, val32, 32U, true, NULL, NULL);
}

int nnp_ddr_ext_upsert_locked(struct nnp_kmod_priv *vpriv, u64 ext_cookie,
			      u8 sdt_no, const u8 *key_rw, u8 key_bytes,
			      const u8 *resp_le, u8 row_bytes,
			      u32 *out_age_idx, bool *out_in_ddr)
{
	if (!vpriv || !vpriv->v2_ft || !vpriv->v2_ft->ddr_enabled ||
	    !vpriv->v2_drv)
		return -EOPNOTSUPP;
	(void)nnp_ddr_v4_del_striped(vpriv, ext_cookie, false, false, true,
				     false);
	return nnp_ddr_insert_raw(
		vpriv, ext_cookie, sdt_no, 0U, 0U, 0U, 0U, NNP_STAT_NONE,
		NNP_STAT_NONE, false, NNP_PLCR_SLOT_NONE, NNP_DDR_F_EXT_OWNED,
		0U, key_rw, key_bytes, resp_le, row_bytes, true,
		out_age_idx, out_in_ddr);
}

int nnp_ddr_ext_del_locked(struct nnp_kmod_priv *vpriv, u64 ext_cookie)
{
	if (!vpriv || !vpriv->v2_ft || !vpriv->v2_ft->ddr_enabled)
		return -ENOENT;
	return nnp_ddr_v4_del_striped(vpriv, ext_cookie, false, false, true,
				      false);
}

static int nnp_ddr_v4_add_locked(struct nnp_kmod_priv *vpriv, u64 cookie,
				 u8 in_port, u16 wifi_tag16,
				 u16 stat_id16, u16 stat_grp16,
				 bool stat_is_priv, u8 plcr_slot8,
				 const struct nnp_ipv4_flow_spec *fs,
				 const struct nnp_nh_spec *opt_nh)
{
	(void)nnp_ddr_v4_del_striped(vpriv, cookie, true, true, true, false);
	return nnp_ddr_v4_add_common(vpriv, cookie, in_port, wifi_tag16,
				     stat_id16, stat_grp16, stat_is_priv,
				     plcr_slot8, fs, opt_nh, true);
}

static bool nnp_is_tunnel_or_noarp_dev(const struct net_device *dev)
{
	const char *kind;

	if (!dev)
		return true;
	kind = dev->rtnl_link_ops ? dev->rtnl_link_ops->kind : NULL;
	return nnp_ft_is_tunnel_or_noarp_netdev(dev->type, dev->flags, 0U, kind);
}

static bool nnp_match_single_dsa_lan_svid(const struct nnp_priv *priv,
					  const struct net_device *dev,
					  u16 *out_svid)
{
#if IS_BUILTIN(CONFIG_NET_DSA)
	struct net_device *lan_ndev;
	struct dsa_port *dp;

	if (!priv || !priv->has_lan_conduit || !dev)
		return false;
	lan_ndev = READ_ONCE(priv->lan_ndev);
	if (!lan_ndev || !dsa_user_dev_check(dev))
		return false;
	if (dev_get_iflink(dev) != lan_ndev->ifindex)
		return false;
	dp = dsa_port_from_netdev((struct net_device *)dev);
	if (IS_ERR_OR_NULL(dp) ||
	    dp->index < NNP_RTL8372N_USER_PORT_MIN ||
	    dp->index > NNP_RTL8372N_USER_PORT_MAX)
		return false;
	if (out_svid)
		*out_svid = (u16)(NNP_RTL8372N_TRANSPORT_VID_BASE + dp->index);
	return true;
#else
	(void)priv;
	(void)dev;
	(void)out_svid;
	return false;
#endif
}

static int nnp_match_single_netdev_hw_port(const struct nnp_priv *priv,
					   const struct net_device *dev,
					   u8 *out_hw_port)
{
	u32 i;

	if (dev == READ_ONCE(priv->primary_ndev)) {
		*out_hw_port = priv->primary_hw_port ?
			       priv->primary_hw_port :
			       NNP_DEFAULT_PRIMARY_HW_PORT;
		return 0;
	}
	if (nnp_match_single_dsa_lan_svid(priv, dev, NULL)) {
		*out_hw_port = NNP_LAN_CONDUIT_HW_PORT;
		return 0;
	}
	if (priv->companion_port &&
	    dev == READ_ONCE(priv->companion_lan_ndev)) {
		*out_hw_port = nnp_effective_comp_hw_port(priv);
		return 0;
	}
	if (priv->companion_port &&
	    dev == READ_ONCE(priv->companion_fttr_ndev)) {
		const struct nnp_kmod_priv *vpriv =
			container_of(priv, const struct nnp_kmod_priv, base);

		if (!READ_ONCE(vpriv->fttr_up_hw_active))
			return -EOPNOTSUPP;
		*out_hw_port = NNP_NNP_FTTR_UNI_PORT;
		return 0;
	}
	if (priv->has_pon_port && dev == READ_ONCE(priv->pon_ndev)) {
		*out_hw_port = priv->pon_hw_port;
		return 0;
	}
	for (i = 0U; i < priv->ge_port_count; ++i) {
		if (priv->ge_ports[i].active && priv->ge_ports[i].ndev == dev) {
			*out_hw_port = priv->ge_ports[i].hw_port;
			return 0;
		}
	}
	{
		const struct nnp_kmod_priv *vpriv =
			container_of(priv, const struct nnp_kmod_priv, base);
		bool rx_en = false;

		if (nnp_wifi_resolve_netdev_vport(vpriv, dev, NULL,
						  out_hw_port, &rx_en)) {
			/* HAL-09 symmetry: refuse Wi-Fi HW offload when WED RX is off! */
			return rx_en ? 0 : -EOPNOTSUPP;
		}
	}
	return -EOPNOTSUPP;
}

struct nnp_lower_walk_ctx {
	const struct nnp_priv *priv;
	u8 hw_port;
	bool found;
	bool aborted_tunnel;
};

static int nnp_lower_dev_walk_cb(struct net_device *lower_dev,
				 struct netdev_nested_priv *nested)
{
	struct nnp_lower_walk_ctx *ctx = nested->data;

	if (nnp_is_tunnel_or_noarp_dev(lower_dev)) {
		ctx->aborted_tunnel = true;
		ctx->found = false;
		return 1;
	}
	if (!nnp_match_single_netdev_hw_port(ctx->priv, lower_dev,
					     &ctx->hw_port)) {
		ctx->found = true;
		return 1;
	}
	return 0;
}

static int nnp_resolve_out_hw_port(const struct nnp_priv *priv,
				   const struct net_device *out_dev,
				   u8 *out_hw_port)
{
	struct nnp_lower_walk_ctx wctx;
	struct netdev_nested_priv nested;

	if (!priv || !out_dev || !out_hw_port)
		return -EOPNOTSUPP;
	/* CP-DRV-01: Never offload TUN / WireGuard / XFRM / IFF_NOARP / POINTOPOINT netdevs! */
	if (nnp_is_tunnel_or_noarp_dev(out_dev))
		return -EOPNOTSUPP;
	if (!nnp_match_single_netdev_hw_port(priv, out_dev, out_hw_port))
		return 0;

	wctx.priv = priv;
	wctx.hw_port = 0U;
	wctx.found = false;
	wctx.aborted_tunnel = false;
	nested.flags = 0;
	nested.data = &wctx;
	rcu_read_lock();
	netdev_walk_all_lower_dev_rcu((struct net_device *)out_dev,
				      nnp_lower_dev_walk_cb, &nested);
	rcu_read_unlock();
	if (wctx.found && !wctx.aborted_tunnel) {
		*out_hw_port = wctx.hw_port;
		return 0;
	}
	return -EOPNOTSUPP;
}

/* Caller holds `vpriv->base.datapath_lock` */
u32 nnp_flow_offload_active_v4_locked(const struct nnp_kmod_priv *vpriv)
{
	u32 cnt = 0U;

	if (!vpriv || !vpriv->v2_drv)
		return 0U;
	cnt = vpriv->v2_drv->zcam_ledger.sdt_active[NNP_SDT2_IPV4_FLOW_SDT_NO];
	if (vpriv->v2_ft && vpriv->v2_ft->ddr_enabled)
		cnt += READ_ONCE(vpriv->v2_ft->ddr_sdt_active[0]);
	return cnt;
}

/* Caller holds `vpriv->base.datapath_lock` */
u32 nnp_flow_offload_active_v6_locked(const struct nnp_kmod_priv *vpriv)
{
	u32 cnt = 0U;

	if (!vpriv || !vpriv->v2_drv)
		return 0U;
	cnt = vpriv->v2_drv->zcam_ledger.sdt_active[NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO] +
	      vpriv->v2_drv->zcam_ledger.sdt_active[NNP_SDT9_IPV6_NAPT66_SDT_NO];
	if (vpriv->v2_ft && vpriv->v2_ft->ddr_enabled)
		cnt += READ_ONCE(vpriv->v2_ft->ddr_sdt_active[1]) +
		       READ_ONCE(vpriv->v2_ft->ddr_sdt_active[2]);
	return cnt;
}

/*
 * Disjoint 128-profile SE PLCR shared rate-profile pool (`705..736`, pid `65..96`),
 * deduplicated by `(cir_kbps, cbs_bytes)` with exact reference counting.
 */
static u16 nnp_ft_plcr_acquire_locked(struct nnp_kmod_priv *vpriv,
				      u32 cir_kbps, u32 cbs_bytes,
				      u8 *out_slot8)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	u32 i, free_i = NNP_FLOW_PLCR_COUNT;
	u16 meter_id;
	int rc;

	if (out_slot8)
		*out_slot8 = NNP_PLCR_SLOT_NONE;
	if (!st || !vpriv->v2_drv || !vpriv->v2_drv->fw_loaded || cir_kbps == 0U)
		return 0U;
	if (cbs_bytes < 2048U)
		cbs_bytes = max_t(u32, 4096U, cir_kbps * 16U);

	for (i = 0U; i < NNP_FLOW_PLCR_COUNT; ++i) {
		if (st->flow_plcr_pool[i].refs > 0U) {
			if (st->flow_plcr_pool[i].cir_kbps == cir_kbps &&
			    st->flow_plcr_pool[i].cbs_bytes == cbs_bytes) {
				st->flow_plcr_pool[i].refs++;
				if (out_slot8)
					*out_slot8 = (u8)i;
				return (u16)(NNP_FLOW_PLCR_BASE + i);
			}
		} else if (free_i == NNP_FLOW_PLCR_COUNT) {
			free_i = i;
		}
	}
	if (free_i >= NNP_FLOW_PLCR_COUNT)
		return 0U;
	meter_id = (u16)(NNP_FLOW_PLCR_BASE + free_i);
	rc = nnp_drv_plcr_meter_set(vpriv->v2_drv, meter_id,
				    cir_kbps, cbs_bytes,
				    cir_kbps, cbs_bytes);
	if (rc != 0)
		return 0U;
	st->flow_plcr_pool[free_i].refs = 1U;
	st->flow_plcr_pool[free_i].cir_kbps = cir_kbps;
	st->flow_plcr_pool[free_i].cbs_bytes = cbs_bytes;
	if (out_slot8)
		*out_slot8 = (u8)free_i;
	return meter_id;
}

static void nnp_ft_plcr_release_slot_locked(struct nnp_kmod_priv *vpriv,
					    u8 slot8, bool hw_wiped)
{
	struct nnp_ft_state *st = vpriv->v2_ft;

	if (!st || slot8 >= NNP_FLOW_PLCR_COUNT ||
	    st->flow_plcr_pool[slot8].refs == 0U)
		return;
	st->flow_plcr_pool[slot8].refs--;
	if (st->flow_plcr_pool[slot8].refs == 0U) {
		if (!hw_wiped && vpriv->v2_drv && vpriv->v2_drv->fw_loaded)
			(void)nnp_drv_plcr_meter_set(
				vpriv->v2_drv,
				(u16)(NNP_FLOW_PLCR_BASE + slot8),
				0U, 0U, 0U, 0U);
		st->flow_plcr_pool[slot8].cir_kbps = 0U;
		st->flow_plcr_pool[slot8].cbs_bytes = 0U;
	}
}

#define NNP_4IN6_DECAP_MAX_PEERS	4U

static int nnp_ft_4in6_peer_acquire_locked(struct nnp_kmod_priv *vpriv,
					   const u32 src6[4], const u32 dst6[4],
					   bool prefer_decap, u8 *out_peer_id)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	int free_i = -1;
	int free_decap = -1;
	unsigned int i;
	int rc;

	if (!st || !vpriv->v2_drv || !vpriv->v2_drv->fw_loaded)
		return -EINVAL;
	for (i = 0U; i < ARRAY_SIZE(st->tnl_4in6_peers); ++i) {
		if (st->tnl_4in6_peers[i].active) {
			if (memcmp(st->tnl_4in6_peers[i].src6, src6, 16U) == 0 &&
			    memcmp(st->tnl_4in6_peers[i].dst6, dst6, 16U) == 0) {
				st->tnl_4in6_peers[i].refs++;
				*out_peer_id = (u8)i;
				return 0;
			}
		} else {
			if (free_i < 0)
				free_i = (int)i;
			if (i < NNP_4IN6_DECAP_MAX_PEERS && free_decap < 0)
				free_decap = (int)i;
		}
	}
	if (prefer_decap && free_decap >= 0)
		free_i = free_decap;
	if (free_i < 0)
		return -ENOSPC;
	rc = nnp_drv_tnl_4in6_peer_set(vpriv->v2_drv, (u8)free_i, src6, dst6);
	if (rc != 0)
		return rc;
	st->tnl_4in6_peers[free_i].active = true;
	st->tnl_4in6_peers[free_i].refs = 1U;
	memcpy(st->tnl_4in6_peers[free_i].src6, src6, 16U);
	memcpy(st->tnl_4in6_peers[free_i].dst6, dst6, 16U);
	*out_peer_id = (u8)free_i;
	return 0;
}

static void nnp_ft_4in6_peer_release_locked(struct nnp_kmod_priv *vpriv,
					    u8 peer_id6, bool hw_wiped)
{
	struct nnp_ft_state *st = vpriv->v2_ft;

	if (!st || peer_id6 >= ARRAY_SIZE(st->tnl_4in6_peers) ||
	    !st->tnl_4in6_peers[peer_id6].active)
		return;
	if (st->tnl_4in6_peers[peer_id6].refs > 1U) {
		st->tnl_4in6_peers[peer_id6].refs--;
		return;
	}
	st->tnl_4in6_peers[peer_id6].refs = 0U;
	st->tnl_4in6_peers[peer_id6].active = false;
	if (!hw_wiped && vpriv->v2_drv && vpriv->v2_drv->fw_loaded) {
		static const u32 z6[4] = { 0U, 0U, 0U, 0U };

		(void)nnp_drv_tnl_4in6_peer_set(vpriv->v2_drv, peer_id6, z6, z6);
	}
}

static void nnp_ft_4in6_decap_peer_release_locked(struct nnp_kmod_priv *vpriv,
						  u64 cookie, bool hw_wiped)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	unsigned int i;

	if (!st)
		return;
	for (i = 0U; i < ARRAY_SIZE(st->tnl_4in6_decap_peers); ++i) {
		if (!st->tnl_4in6_decap_peers[i].active ||
		    st->tnl_4in6_decap_peers[i].cookie != cookie)
			continue;
		nnp_ft_4in6_peer_release_locked(
			vpriv, st->tnl_4in6_decap_peers[i].peer_id6, hw_wiped);
		st->tnl_4in6_decap_peers[i].active = false;
		break;
	}
}

static int nnp_ft_4in6_flow_del_locked(struct nnp_kmod_priv *vpriv, u64 cookie,
				       bool hw_wiped)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	unsigned int i;

	if (!st)
		return -ENOENT;
	for (i = 0U; i < ARRAY_SIZE(st->tnl_4in6_flows); ++i) {
		if (!st->tnl_4in6_flows[i].active ||
		    st->tnl_4in6_flows[i].cookie != cookie)
			continue;
		if (!hw_wiped && vpriv->v2_drv && vpriv->v2_drv->fw_loaded) {
			(void)nnp_drv_tnl_4in6_encap_del(
				vpriv->v2_drv,
				st->tnl_4in6_flows[i].sip,
				st->tnl_4in6_flows[i].dip,
				st->tnl_4in6_flows[i].sport,
				st->tnl_4in6_flows[i].dport,
				st->tnl_4in6_flows[i].proto,
				st->tnl_4in6_flows[i].ingress_vid12);
			(void)nnp_nh_release(
				&vpriv->v2_drv->zcam_ledger,
				st->tnl_4in6_flows[i].nh_idx9,
				vpriv->v2_drv->hw_ops.zcam_write_entry,
				vpriv->v2_drv->hw_ctx);
		}
		nnp_ft_plcr_release_slot_locked(
			vpriv, st->tnl_4in6_flows[i].plcr_slot8, hw_wiped);
		nnp_flow_stat_release_meta_locked(
			vpriv, st->tnl_4in6_flows[i].stat_id16,
			st->tnl_4in6_flows[i].stat_grp16,
			st->tnl_4in6_flows[i].stat_priv != 0U, !hw_wiped);
		nnp_ft_4in6_peer_release_locked(
			vpriv, st->tnl_4in6_flows[i].peer_id6, hw_wiped);
		st->tnl_4in6_flows[i].active = false;
		return 0;
	}
	return -ENOENT;
}

static int nnp_ddr_v4_del_and_unbind_locked(struct nnp_kmod_priv *vpriv,
					    u64 cookie, bool final_account)
{
	return nnp_ddr_v4_del_striped(vpriv, cookie, true, final_account,
				      true, false);
}

static int nnp_zcam_flow_del_and_unbind_locked(struct nnp_kmod_priv *vpriv,
					       u64 cookie, bool final_account)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	const struct nnp_zcam5120_ledger *lg = &vpriv->v2_drv->zcam_ledger;
	u32 i;

	for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
		if (!lg->flows[i].occupied || lg->flows[i].cookie != cookie)
			continue;
		st->zcam_wifi_tag[i] = 0U;
		mutex_lock(&st->meta_lock);
		nnp_ft_plcr_release_slot_locked(
			vpriv, st->zcam_plcr_slot[i], false);
		st->zcam_plcr_slot[i] = NNP_PLCR_SLOT_NONE;
		nnp_flow_stat_release_meta_locked(
			vpriv, st->zcam_stat_id[i], st->zcam_stat_grp[i],
			st->zcam_stat_priv[i] != 0U, final_account);
		mutex_unlock(&st->meta_lock);
		st->zcam_stat_id[i] = NNP_STAT_NONE;
		st->zcam_stat_grp[i] = NNP_STAT_NONE;
		st->zcam_stat_priv[i] = 0U;
		return nnp_drv_flow_del(vpriv->v2_drv, cookie);
	}
	return -ENOENT;
}

static int nnp_flow_evict_cookie_locked(struct nnp_kmod_priv *vpriv,
					u64 cookie, bool final_account)
{
	int ret;

	if (unlikely(nnp_soe_ipsec_has_active_rx()))
		nnp_soe_ipsec_untrack_rx_cookie(cookie);
	nnp_ft_4in6_decap_peer_release_locked(vpriv, cookie, false);
	ret = nnp_ft_4in6_flow_del_locked(vpriv, cookie, false);
	if (ret == -ENOENT)
		ret = nnp_ddr_v4_del_and_unbind_locked(
			vpriv, cookie, final_account);
	if (ret == -ENOENT)
		ret = nnp_zcam_flow_del_and_unbind_locked(
			vpriv, cookie, final_account);
	return ret;
}

static u16 nnp_rfc1624_fold_delta(u32 sum)
{
	while (sum >> 16)
		sum = (sum & 0xffffU) + (sum >> 16);
	return (u16)(sum & 0xffffU);
}

static void nnp_tc_rules_flush_locked(struct nnp_kmod_priv *vpriv,
				      bool hw_wiped)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	unsigned int i;

	if (!st)
		return;
	for (i = 0U; i < ARRAY_SIZE(st->tc_rules); ++i) {
		if (st->tc_rules[i].kind == NNP_TC_RULE_NONE)
			continue;
		if (!hw_wiped && vpriv->v2_drv && vpriv->v2_drv->fw_loaded) {
			if (st->tc_rules[i].kind == NNP_TC_RULE_ACL)
				(void)nnp_drv_acl_del(vpriv->v2_drv,
						      &st->tc_rules[i].u.acl);
			else if (st->tc_rules[i].kind == NNP_TC_RULE_WIRETAP)
				(void)nnp_drv_wiretap_rule_del(
					vpriv->v2_drv, &st->tc_rules[i].u.wt);
			else if (st->tc_rules[i].kind == NNP_TC_RULE_VXLAN)
				(void)nnp_drv_vxlan_tep_del(
					vpriv->v2_drv,
					&st->tc_rules[i].u.vxlan);
		}
		if (st->tc_rules[i].has_plcr)
			nnp_ft_plcr_release_slot_locked(
				vpriv, st->tc_rules[i].plcr_slot8, hw_wiped);
		st->tc_rules[i].kind = NNP_TC_RULE_NONE;
		st->tc_rules[i].has_plcr = 0U;
		st->tc_rules[i].plcr_slot8 = NNP_PLCR_SLOT_NONE;
	}
	st->tc_rules_active = 0U;
}

/* Caller holds `vpriv->base.datapath_lock` */
static void nnp_flush_all_flows_locked(struct nnp_kmod_priv *vpriv,
				       bool hw_already_wiped)
{
	struct nnp_driver *drv = vpriv->v2_drv;
	struct nnp_ft_state *st = vpriv->v2_ft;
	u32 i;

	if (!drv)
		return;
	if (st)
		down_write(&st->topology_rwsem);
	if (st) {
		st->pppoe_cached_valid = false;
		for (i = 0U; i < ARRAY_SIZE(st->tnl_4in6_flows); ++i) {
			if (st->tnl_4in6_flows[i].active)
				(void)nnp_ft_4in6_flow_del_locked(
					vpriv, st->tnl_4in6_flows[i].cookie,
					hw_already_wiped);
		}
		for (i = 0U; i < ARRAY_SIZE(st->tnl_4in6_decap_peers); ++i) {
			if (st->tnl_4in6_decap_peers[i].active)
				nnp_ft_4in6_decap_peer_release_locked(
					vpriv,
					st->tnl_4in6_decap_peers[i].cookie,
					hw_already_wiped);
		}
		nnp_tc_rules_flush_locked(vpriv, hw_already_wiped);
		for (i = 0U; i < NNP_FLOW_PLCR_COUNT; ++i) {
			if (st->flow_plcr_pool[i].refs > 0U) {
				st->flow_plcr_pool[i].refs = 1U;
				nnp_ft_plcr_release_slot_locked(
					vpriv, (u8)i, hw_already_wiped);
			}
		}
		memset(st->zcam_wifi_tag, 0, sizeof(st->zcam_wifi_tag));
		memset(st->zcam_stat_id, 0xff, sizeof(st->zcam_stat_id));
		memset(st->zcam_stat_grp, 0xff, sizeof(st->zcam_stat_grp));
		memset(st->zcam_stat_priv, 0, sizeof(st->zcam_stat_priv));
		memset(st->zcam_plcr_slot, 0xff, sizeof(st->zcam_plcr_slot));
	}
	nnp_flow_stat_flush_all_locked(vpriv, !hw_already_wiped);
	nnp_ddr_reset_state_locked(vpriv, hw_already_wiped);
	if (st) {
		unsigned long dflags;

		spin_lock_irqsave(&st->demote_lock, dflags);
		memset(st->demote_ring, 0, sizeof(st->demote_ring));
		memset(st->stale_ring, 0, sizeof(st->stale_ring));
		st->demote_head = 0U;
		st->stale_head = 0U;
		atomic_set(&st->demote_pending, 0);
		atomic_set(&st->stale_pending, 0);
		spin_unlock_irqrestore(&st->demote_lock, dflags);
	}
	if (hw_already_wiped) {
		memset(drv->zcam_ledger.flows, 0,
		       sizeof(drv->zcam_ledger.flows));
		if (st)
			up_write(&st->topology_rwsem);
		return;
	}
	for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
		if (drv->zcam_ledger.flows[i].occupied)
			(void)nnp_drv_flow_del(
				drv, drv->zcam_ledger.flows[i].cookie);
	}
	if (st)
		up_write(&st->topology_rwsem);
}

void nnp_flow_offload_flush_all_locked(struct nnp_kmod_priv *vpriv)
{
	if (!vpriv || !vpriv->v2_ft)
		return;
	nnp_flush_all_flows_locked(vpriv, false);
}

struct nnp_companion_walk_ctx {
	const struct net_device *target;
	bool found;
};

static int nnp_companion_walk_cb(struct net_device *lower_dev,
				 struct netdev_nested_priv *nested)
{
	struct nnp_companion_walk_ctx *ctx = nested->data;

	if (lower_dev == ctx->target) {
		ctx->found = true;
		return 1;
	}
	return 0;
}

static bool nnp_dev_is_companion_lan(const struct nnp_priv *priv,
				     const struct net_device *dev)
{
	const struct net_device *cl;
	struct nnp_companion_walk_ctx ctx;
	struct netdev_nested_priv nested;

	if (!priv->companion_port || !dev)
		return false;
	cl = READ_ONCE(priv->companion_lan_ndev);
	if (!cl)
		return false;
	if (dev == cl)
		return true;
	ctx.target = cl;
	ctx.found = false;
	nested.data = &ctx;
	rcu_read_lock();
	netdev_walk_all_lower_dev_rcu((struct net_device *)dev,
				      nnp_companion_walk_cb, &nested);
	rcu_read_unlock();
	return ctx.found;
}

struct nnp_dsa_svid_walk_ctx {
	const struct nnp_priv *priv;
	u16 svid;
	bool found;
};

static int nnp_dsa_svid_walk_cb(struct net_device *lower_dev,
				struct netdev_nested_priv *nested)
{
	struct nnp_dsa_svid_walk_ctx *ctx = nested->data;

	if (nnp_match_single_dsa_lan_svid(ctx->priv, lower_dev, &ctx->svid)) {
		ctx->found = true;
		return 1;
	}
	return 0;
}

static u16 nnp_dev_get_dsa_lan_svid(const struct nnp_priv *priv,
				    const struct net_device *dev)
{
	struct nnp_dsa_svid_walk_ctx ctx;
	struct netdev_nested_priv nested;
	u16 svid = 0U;

	if (!priv || !priv->has_lan_conduit || !dev ||
	    !READ_ONCE(priv->lan_ndev) || netif_is_bridge_master(dev))
		return 0U;
	if (nnp_match_single_dsa_lan_svid(priv, dev, &svid))
		return svid;
	ctx.priv = priv;
	ctx.svid = 0U;
	ctx.found = false;
	nested.flags = 0;
	nested.data = &ctx;
	rcu_read_lock();
	netdev_walk_all_lower_dev_rcu((struct net_device *)dev,
				      nnp_dsa_svid_walk_cb, &nested);
	rcu_read_unlock();
	return ctx.found ? ctx.svid : 0U;
}

static struct net_device *nnp_find_in_l3_dev_rcu(const struct nnp_priv *priv,
						 u8 in_port)
{
	struct net_device *ndev = NULL, *upper;
	u32 i;

	if (priv->companion_port && priv->companion_fttr_ndev &&
	    in_port == NNP_NNP_FTTR_UNI_PORT)
		ndev = priv->companion_fttr_ndev;
	else if (priv->companion_port && priv->companion_lan_ndev &&
		 nnp_effective_comp_hw_port(priv) == in_port)
		ndev = priv->companion_lan_ndev;
	else if (priv->has_lan_conduit && READ_ONCE(priv->lan_ndev) &&
		 in_port == NNP_LAN_CONDUIT_HW_PORT)
		ndev = READ_ONCE(priv->lan_ndev);
	else if (priv->primary_ndev && priv->primary_hw_port == in_port)
		ndev = priv->primary_ndev;
	else if (priv->pon_ndev && priv->pon_hw_port == in_port)
		ndev = priv->pon_ndev;
	else {
		for (i = 0U; i < priv->ge_port_count && i < NNP_MAX_GE_PORTS; ++i) {
			if (priv->ge_ports[i].ndev &&
			    priv->ge_ports[i].hw_port == in_port) {
				ndev = priv->ge_ports[i].ndev;
				break;
			}
		}
	}
	if (!ndev && priv->ge_port_count > 0U && priv->ge_ports[0].ndev)
		ndev = priv->ge_ports[0].ndev;
	if (!ndev)
		return NULL;
	upper = netdev_master_upper_dev_get_rcu(ndev);
	return upper ? upper : ndev;
}

static struct net_device *
nnp_resolve_in_neigh_dev_rcu(const struct nnp_priv *priv, int in_ifindex,
			     u8 in_port, struct net_device **out_alt_dev)
{
	struct net_device *idev = NULL, *upper = NULL;

	*out_alt_dev = NULL;
	if (in_ifindex > 0) {
		idev = dev_get_by_index_rcu(&init_net, in_ifindex);
		if (idev) {
			upper = netdev_master_upper_dev_get_rcu(idev);
			if (upper) {
				*out_alt_dev = idev;
				return upper;
			}
			return idev;
		}
	}
	return nnp_find_in_l3_dev_rcu(priv, in_port);
}

static bool nnp_resolve_client_smac_v4(const struct nnp_priv *priv,
				       int in_ifindex, u8 in_port, __be32 saddr,
				       u8 out_mac[ETH_ALEN])
{
	struct net_device *l3_dev, *alt_dev = NULL;
	struct neighbour *n;
	bool ok = false;

	rcu_read_lock();
	l3_dev = nnp_resolve_in_neigh_dev_rcu(priv, in_ifindex, in_port,
					      &alt_dev);
	if (l3_dev) {
		n = __ipv4_neigh_lookup_noref(l3_dev, (__force u32)saddr);
		if ((!n || !(READ_ONCE(n->nud_state) & NUD_VALID)) && alt_dev) {
			l3_dev = alt_dev;
			n = __ipv4_neigh_lookup_noref(l3_dev, (__force u32)saddr);
		}
		if (n && (READ_ONCE(n->nud_state) & NUD_VALID)) {
			neigh_ha_snapshot(out_mac, n, l3_dev);
			ok = is_valid_ether_addr(out_mac);
		}
	}
	rcu_read_unlock();
	return ok;
}

static bool nnp_resolve_client_smac_v6(const struct nnp_priv *priv,
				       int in_ifindex, u8 in_port,
				       const struct in6_addr *saddr,
				       u8 out_mac[ETH_ALEN])
{
	struct net_device *l3_dev, *alt_dev = NULL;
	struct neighbour *n;
	bool ok = false;

	if (!saddr)
		return false;
	rcu_read_lock();
	l3_dev = nnp_resolve_in_neigh_dev_rcu(priv, in_ifindex, in_port,
					      &alt_dev);
	if (l3_dev) {
		n = __ipv6_neigh_lookup_noref(l3_dev, saddr);
		if ((!n || !(READ_ONCE(n->nud_state) & NUD_VALID)) && alt_dev) {
			l3_dev = alt_dev;
			n = __ipv6_neigh_lookup_noref(l3_dev, saddr);
		}
		if (n && (READ_ONCE(n->nud_state) & NUD_VALID)) {
			neigh_ha_snapshot(out_mac, n, l3_dev);
			ok = is_valid_ether_addr(out_mac);
		}
	}
	rcu_read_unlock();
	return ok;
}

/*
 * FG-SQM-01: nf_flow_sqm_rule_actions() emits an offset-0 MANGLE with val=0
 * that only clears IPv4 TOS (bits 23..16) / IPv6 Traffic Class (27..20) for
 * `wash_dscp_up/down`. The SDT 2/3 flow spec has no per-flow DSCP field and
 * the Linux SW fastpath never applies this action either, so refusing it only
 * evicts every flow (IPv6 previously) to SW without any wash effect. Accept
 * exactly this TOS/TC-only clear as a no-op; any other offset-0 rewrite is
 * still refused.
 */
static bool nnp_ft_is_dscp_wash(const struct flow_action_entry *act, bool ip6)
{
	u32 field = ip6 ? 0x0ff00000U : 0x00ff0000U;
	u32 clr = ~ntohl((__force __be32)act->mangle.mask);

	return act->mangle.offset == 0U && act->mangle.val == 0U &&
	       clr != 0U && (clr & ~field) == 0U;
}

/* Caller holds `down_read/write(&st->topology_rwsem)` */
static int nnp_parse_cls_rule_ctx(struct nnp_kmod_priv *vpriv,
				  int in_ifindex,
				  u8 in_hw_port,
				  bool in_is_companion_lan,
				  u16 in_dsa_svid,
				  struct flow_cls_offload *f,
				  struct nnp_ft_parsed_acts *pa,
				  struct nnp_ft_nh_spec *v1_nh,
				  struct nnp_nh_spec *v2_nh,
				  bool *out_is_ipv6,
				  bool *out_needs_nh)
{
	struct flow_rule *rule = flow_cls_offload_flow_rule(f);
	struct flow_match_basic basic;
	struct flow_match_ports ports;
	const struct flow_action_entry *act;
	u32 eth_w[3] = { 0U, 0U, 0U };
	u32 ip6_s[4] = { 0U, 0U, 0U, 0U };
	u32 ip6_d[4] = { 0U, 0U, 0U, 0U };
	u16 addr_type = 0U;
	bool has_redirect = false, needs_nh = false;
	bool out_is_companion_lan = false;
	u16 out_dsa_svid = 0U;
	bool in_wifi = nnp_is_wifi_in_hw_port(vpriv, in_hw_port);
	int i, ret;

	if (!flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_BASIC) ||
	    !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_PORTS))
		return -EOPNOTSUPP;

	memset(pa, 0, sizeof(*pa));
	pa->in_ifindex = in_ifindex;
	pa->in_port = in_hw_port;
	if (in_hw_port >= 49U &&
	    in_hw_port <= (vpriv->base.is_zx279132 ? 50U : 51U) &&
	    nnp_wifi_132_rx_pass2_active(vpriv))
		pa->in_port = nnp_wifi_132_rx_vport_for_band(
			vpriv, (u8)(in_hw_port - 49U));
	pa->in_ttl = 64U;

	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_CONTROL)) {
		struct flow_match_control ctrl;

		flow_rule_match_control(rule, &ctrl);
		addr_type = ctrl.key->addr_type;
	}
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_VLAN)) {
		struct flow_match_vlan vlan;

		flow_rule_match_vlan(rule, &vlan);
		pa->vid = vlan.key->vlan_id & 0x0fffU;
	}
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_CVLAN)) {
		struct flow_match_vlan cvlan;

		flow_rule_match_cvlan(rule, &cvlan);
		pa->cvid = cvlan.key->vlan_id & 0x0fffU;
	}
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_ETH_ADDRS)) {
		struct flow_match_eth_addrs ethm;

		flow_rule_match_eth_addrs(rule, &ethm);
		if (!is_zero_ether_addr(ethm.mask->src) &&
		    is_valid_ether_addr(ethm.key->src)) {
			ether_addr_copy(pa->in_smac, ethm.key->src);
			pa->has_in_smac = true;
		}
	}
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_PPPOE)) {
		struct flow_match_pppoe ppp;

		flow_rule_match_pppoe(rule, &ppp);
		pa->in_pppoe_sid = ntohs(ppp.key->session_id);
		if (pa->in_pppoe_sid == 0x0000U || pa->in_pppoe_sid == 0xffffU)
			return -EINVAL;
		pa->has_in_pppoe = true;
	}
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_IP)) {
		struct flow_match_ip ipm;

		flow_rule_match_ip(rule, &ipm);
		if (ipm.mask->ttl != 0U)
			pa->in_ttl = ipm.key->ttl;
	}

	flow_rule_match_basic(rule, &basic);
	if (basic.key->ip_proto != IPPROTO_TCP &&
	    basic.key->ip_proto != IPPROTO_UDP)
		return -EOPNOTSUPP;

	flow_rule_match_ports(rule, &ports);
	pa->ip_proto = basic.key->ip_proto;
	pa->sport = ntohs(ports.key->src);
	pa->dport = ntohs(ports.key->dst);
	pa->egress_queue = 4U;

	if (addr_type == FLOW_DISSECTOR_KEY_IPV6_ADDRS &&
	    flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_IPV6_ADDRS)) {
		struct flow_match_ipv6_addrs v6m;
		unsigned int k;

		flow_rule_match_ipv6_addrs(rule, &v6m);
		for (k = 0U; k < 4U; ++k) {
			ip6_s[k] = ntohl(v6m.key->src.s6_addr32[k]);
			ip6_d[k] = ntohl(v6m.key->dst.s6_addr32[k]);
		}
	}

	flow_action_for_each(i, act, &rule->action) {
		switch (act->id) {
		case FLOW_ACTION_REDIRECT:
			if (nnp_resolve_out_hw_port(&vpriv->base, act->dev,
						    &pa->out_port) == 0) {
				has_redirect = true;
				out_is_companion_lan = nnp_dev_is_companion_lan(
					&vpriv->base, act->dev);
				out_dsa_svid = nnp_dev_get_dsa_lan_svid(
					&vpriv->base, act->dev);
			}
			break;
		case FLOW_ACTION_ADD:
			if (act->mangle.htype == FLOW_ACT_MANGLE_HDR_TYPE_IP6)
				pa->dec_hoplimit = 1U;
			else if (act->mangle.htype != FLOW_ACT_MANGLE_HDR_TYPE_IP4)
				return -EOPNOTSUPP;
			break;
		case FLOW_ACTION_VLAN_PUSH:
			if (pa->l2.vlan_push_cnt == 1U) {
				pa->l2.inner_vlan_proto = pa->l2.vlan_proto;
				pa->l2.inner_vlan_vid = pa->l2.vlan_vid;
				pa->l2.inner_vlan_prio = pa->l2.vlan_prio;
			}
			pa->l2.vlan_push_cnt++;
			pa->l2.vlan_proto = ntohs(act->vlan.proto);
			pa->l2.vlan_vid = act->vlan.vid & 0x0fffU;
			pa->l2.vlan_prio = act->vlan.prio & 0x7U;
			break;
		case FLOW_ACTION_VLAN_POP:
			pa->l2.vlan_pop_cnt++;
			break;
		case FLOW_ACTION_VLAN_MANGLE:
			pa->l2.vlan_mangle_cnt++;
			pa->l2.vlan_proto = ntohs(act->vlan.proto);
			pa->l2.vlan_vid = act->vlan.vid & 0x0fffU;
			pa->l2.vlan_prio = act->vlan.prio & 0x7U;
			break;
		case FLOW_ACTION_PPPOE_PUSH:
			pa->l2.pppoe_push_cnt++;
			pa->l2.pppoe_sid = act->pppoe.sid;
			break;
		case FLOW_ACTION_MANGLE:
			if (act->mangle.htype == FLOW_ACT_MANGLE_HDR_TYPE_ETH) {
				u32 idx = act->mangle.offset / 4U;

				if (idx < 3U && (act->mangle.offset & 3U) == 0U) {
					eth_w[idx] = (eth_w[idx] & act->mangle.mask) |
						     (act->mangle.val & ~act->mangle.mask);
					pa->l2.rewrite_mac = 1U;
				}
			} else if (act->mangle.htype == FLOW_ACT_MANGLE_HDR_TYPE_IP4) {
				if (act->mangle.offset == offsetof(struct iphdr, saddr)) {
					pa->is_snat = true;
					pa->new_ip = ntohl((__force __be32)act->mangle.val);
				} else if (act->mangle.offset == offsetof(struct iphdr, daddr)) {
					pa->is_dnat = true;
					pa->new_ip = ntohl((__force __be32)act->mangle.val);
				} else if (!nnp_ft_is_dscp_wash(act, false)) {
					return -EOPNOTSUPP;
				}
			} else if (act->mangle.htype == FLOW_ACT_MANGLE_HDR_TYPE_IP6) {
				u32 off = act->mangle.offset;

				if (off >= offsetof(struct ipv6hdr, saddr) &&
				    off < offsetof(struct ipv6hdr, daddr) &&
				    ((off & 3U) == 0U)) {
					u32 w = (off - offsetof(struct ipv6hdr, saddr)) / 4U;
					u32 m_host = ntohl((__force __be32)act->mangle.mask);
					u32 v_host = ntohl((__force __be32)act->mangle.val);

					if (!pa->is_snat66)
						memcpy(pa->new_ip6, ip6_s, sizeof(ip6_s));
					pa->is_snat66 = true;
					pa->new_ip6[w] = (pa->new_ip6[w] & m_host) |
							 (v_host & ~m_host);
				} else if (off >= offsetof(struct ipv6hdr, daddr) &&
					   off < sizeof(struct ipv6hdr) &&
					   ((off & 3U) == 0U)) {
					u32 w = (off - offsetof(struct ipv6hdr, daddr)) / 4U;
					u32 m_host = ntohl((__force __be32)act->mangle.mask);
					u32 v_host = ntohl((__force __be32)act->mangle.val);

					if (!pa->is_dnat66)
						memcpy(pa->new_ip6, ip6_d, sizeof(ip6_d));
					pa->is_dnat66 = true;
					pa->new_ip6[w] = (pa->new_ip6[w] & m_host) |
							 (v_host & ~m_host);
				} else if (!nnp_ft_is_dscp_wash(act, true)) {
					return -EOPNOTSUPP;
				}
			} else if (act->mangle.htype == FLOW_ACT_MANGLE_HDR_TYPE_TCP ||
				   act->mangle.htype == FLOW_ACT_MANGLE_HDR_TYPE_UDP) {
				if (act->mangle.offset == 0U) {
					if ((act->mangle.mask & 0x0000ffffU) == 0U)
						pa->new_port = ntohs((__force __be16)(act->mangle.val & 0xffffU));
					else if ((act->mangle.mask & 0xffff0000U) == 0U)
						pa->new_port = ntohs((__force __be16)(act->mangle.val >> 16U));
				} else if (act->mangle.offset == 2U) {
					pa->new_port = ntohs((__force __be16)(act->mangle.val & 0xffffU));
				}
			}
			break;
		case FLOW_ACTION_CT_METADATA: {
			u32 m = act->ct_metadata.mark;

			if ((m & 0xffff0000U) == 0x53510000U)
				pa->egress_queue = (u8)(m & 7U);
			break;
		}
		case FLOW_ACTION_PRIORITY:
			/*
			 * FG-SQM-01: nf_flow_sqm_rule_actions() appends PRIORITY
			 * (SQM queue 0..7) for every explicit 0x5351 mark
			 * (PINNED/FAST/BT). Falling into default -EOPNOTSUPP cached
			 * NF_FLOW_HW_UNSUPPORTED and pinned all SQM-classified flows
			 * to the SW fastpath. NNP schedules per port (DWRR/PLCR),
			 * so the queue is only recorded for SE_STAT/SQM accounting.
			 */
			pa->egress_queue = (u8)(act->priority & 7U);
			break;
		case FLOW_ACTION_CSUM:
			break;
		case FLOW_ACTION_POLICE:
			if (act->police.rate_bytes_ps > 0ULL) {
				u64 kbps = div_u64(act->police.rate_bytes_ps * 8ULL,
						   1000ULL);
				pa->has_police = true;
				pa->police_cir_kbps = (u32)clamp_t(u64, kbps, 1ULL,
								   10000000ULL);
				pa->police_cbs_bytes =
					(u32)min_t(u64, act->police.burst,
						   4U * 1024U * 1024U);
			}
			break;
		case FLOW_ACTION_TUNNEL_ENCAP:
			if (!act->tunnel)
				return -EOPNOTSUPP;
			/* ZWRT-SOE outbound ESP hardware steer (`SDT 4 dst_port6=62`) */
			if (!(act->tunnel->mode & IP_TUNNEL_INFO_IPV6) &&
			    act->tunnel->key.tp_src == htons(IPPROTO_ESP) &&
			    act->tunnel->key.tp_dst == htons(0x534fU) &&
			    test_bit(IP_TUNNEL_KEY_BIT,
				     act->tunnel->key.tun_flags)) {
				u16 soe_tid = 0U, soe_mtu = 0U;
				u32 soe_ep = 0U;
				u8 soe_q4 = NNP_FW_SOE_RX_Q0;

				if (nnp_soe_ipsec_lookup_tx_by_handle(
					    be64_to_cpu(act->tunnel->key.tun_id),
					    &soe_tid, &soe_mtu, &soe_ep,
					    &soe_q4) != 0)
					return -EOPNOTSUPP;
				pa->is_soe_tx = true;
				pa->soe_tunnel_id = soe_tid;
				pa->soe_mtu16 = soe_mtu;
				pa->soe_base_q4 = soe_q4;
				break;
			}
			/* Native 4in6 / DS-Lite / MAP-E only (IPv4 inner, pure IPv6 outer, no UDP/VNI key) */
			if (!(act->tunnel->mode & IP_TUNNEL_INFO_IPV6) ||
			    basic.key->n_proto != htons(ETH_P_IP) ||
			    act->tunnel->key.tp_dst != 0 ||
			    test_bit(IP_TUNNEL_KEY_BIT,
				     act->tunnel->key.tun_flags))
				return -EOPNOTSUPP;
			pa->is_4in6_encap = true;
			{
				unsigned int k;

				for (k = 0U; k < 4U; ++k) {
					pa->tnl_src6[k] = ntohl(
						act->tunnel->key.u.ipv6.src.s6_addr32[k]);
					pa->tnl_dst6[k] = ntohl(
						act->tunnel->key.u.ipv6.dst.s6_addr32[k]);
				}
			}
			break;
		case FLOW_ACTION_TUNNEL_DECAP:
			/* Native 4in6 / DS-Lite / MAP-E decap only (IPv4 inner, pure IPv6 outer) */
			if (basic.key->n_proto != htons(ETH_P_IP) ||
			    !flow_rule_match_key(rule,
						 FLOW_DISSECTOR_KEY_ENC_IPV6_ADDRS) ||
			    flow_rule_match_key(rule,
						FLOW_DISSECTOR_KEY_ENC_KEYID) ||
			    flow_rule_match_key(rule,
						FLOW_DISSECTOR_KEY_ENC_PORTS))
				return -EOPNOTSUPP;
			pa->is_4in6_decap = true;
			{
				struct flow_match_ipv6_addrs enc6;
				unsigned int k;

				flow_rule_match_enc_ipv6_addrs(rule, &enc6);
				for (k = 0U; k < 4U; ++k) {
					pa->tnl_src6[k] = ntohl(
						enc6.key->src.s6_addr32[k]);
					pa->tnl_dst6[k] = ntohl(
						enc6.key->dst.s6_addr32[k]);
				}
			}
			break;
		default:
			return -EOPNOTSUPP;
		}
	}

	if (!has_redirect || (pa->is_snat && pa->is_dnat) ||
	    (pa->is_snat66 && pa->is_dnat66))
		return -EOPNOTSUPP;
	if (pa->out_port == NNP_NNP_FTTR_UNI_PORT)
		return -EOPNOTSUPP;

	if (pa->l2.rewrite_mac) {
		u8 eth_bytes[12];

		memcpy(eth_bytes, eth_w, sizeof(eth_bytes));
		memcpy(pa->l2.dmac, eth_bytes, ETH_ALEN);
		memcpy(pa->l2.smac, eth_bytes + ETH_ALEN, ETH_ALEN);
	}

	if (pa->is_soe_tx) {
		/* SOE TX steer bypasses L2/NAT rewrite; require pure routed flow */
		if (pa->is_snat || pa->is_dnat || pa->is_snat66 ||
		    pa->is_dnat66 || pa->is_4in6_encap || pa->is_4in6_decap)
			return -EOPNOTSUPP;
		pa->out_port = NNP_FW_SOE_TX_VPORT;
		memset(v2_nh, 0, sizeof(*v2_nh));
		v2_nh->dst_port6 = NNP_FW_SOE_TX_VPORT;
		v2_nh->soe_redirect = 1U;
		v2_nh->soe_base_q4 = pa->soe_base_q4;
		v2_nh->soe_rss_mode2 = 0U;
		v2_nh->soe_backend_id4 = NNP_FW_SOE_BACKEND_IPSEC_SEC;
		v2_nh->soe_tunnel_id12 = pa->soe_tunnel_id;
		v2_nh->mtu16 = pa->soe_mtu16;
		needs_nh = true;
	} else {
		ret = nnp_ft_compile_l2_encap_actions(&pa->l2, pa->out_port,
						      v1_nh, &needs_nh);
		if (ret)
			return ret;

		memset(v2_nh, 0, sizeof(*v2_nh));
		v2_nh->dst_port6 = v1_nh->dst_hw_port;
		v2_nh->rewrite_mac = v1_nh->rewrite_mac;
		v2_nh->vlan_op = v1_nh->vlan_op;
		v2_nh->qinq_push = v1_nh->qinq_push;
		v2_nh->pppoe_push = v1_nh->pppoe_push;
		memcpy(v2_nh->dmac, v1_nh->dmac, ETH_ALEN);
		memcpy(v2_nh->smac, v1_nh->smac, ETH_ALEN);
		v2_nh->outer_tpid = v1_nh->outer_tpid;
		v2_nh->outer_tci = v1_nh->outer_tci;
		v2_nh->inner_tci = v1_nh->inner_tci;
		v2_nh->pppoe_sid = v1_nh->pppoe_sid;
		v2_nh->mtu16 = v1_nh->mtu16;
	}

	if (unlikely(in_is_companion_lan || out_is_companion_lan)) {
		if (pa->is_soe_tx)
			out_is_companion_lan = false;
		if (in_is_companion_lan && out_is_companion_lan)
			return -EOPNOTSUPP;
		if (in_is_companion_lan) {
			/* SPA classifies 0x0703 TCI=0 as outer VLAN vid=0 */
			pa->vid = 0U;
		}
		if (out_is_companion_lan) {
			if (v2_nh->vlan_op == NNP_VLAN_OP_NONE ||
			    v2_nh->vlan_op == NNP_VLAN_OP_POP) {
				v2_nh->vlan_op = NNP_VLAN_OP_PUSH;
				v2_nh->outer_tpid = 0x0703U;
				v2_nh->outer_tci = 0U;
				v2_nh->qinq_push = 0U;
			} else if (!v2_nh->qinq_push &&
				   (v2_nh->vlan_op == NNP_VLAN_OP_PUSH ||
				    v2_nh->vlan_op == NNP_VLAN_OP_MANGLE)) {
				v2_nh->qinq_push = 1U;
				v2_nh->inner_tci = v2_nh->outer_tci;
				v2_nh->outer_tpid = 0x0703U;
				v2_nh->outer_tci = 0U;
				v2_nh->vlan_op = NNP_VLAN_OP_PUSH;
			} else {
				return -EOPNOTSUPP;
			}
			needs_nh = true;
		} else if (in_is_companion_lan &&
			   v2_nh->vlan_op == NNP_VLAN_OP_NONE) {
			/* Strip ZX279201 0x0703 outer tag onto non-companion egress */
			v2_nh->vlan_op = NNP_VLAN_OP_POP;
			needs_nh = true;
		}
	}

	if (vpriv->base.has_lan_conduit && READ_ONCE(vpriv->base.lan_ndev)) {
		if ((pa->in_port == NNP_LAN_CONDUIT_HW_PORT && !in_dsa_svid) ||
		    (pa->out_port == NNP_LAN_CONDUIT_HW_PORT && !out_dsa_svid))
			return -EOPNOTSUPP;
	}

	if (unlikely(in_dsa_svid || out_dsa_svid)) {
		if ((in_dsa_svid && out_dsa_svid) ||
		    in_is_companion_lan || out_is_companion_lan)
			return -EOPNOTSUPP;
		if (in_dsa_svid) {
			/*
			 * RTL8372N tags user port `p` (4..7) with outer 0x8100
			 * S-VID `55 + p` (59..62) toward XMAC0 (HW Port 5).
			 * Reject stacked customer VLANs on LAN ingress because
			 * SDT 2/3 keys match only a single outer VID.
			 */
			if (pa->vid || pa->cvid)
				return -EOPNOTSUPP;
			pa->vid = in_dsa_svid;
			if (v2_nh->vlan_op == NNP_VLAN_OP_NONE) {
				v2_nh->vlan_op = NNP_VLAN_OP_POP;
				needs_nh = true;
			} else if (v2_nh->vlan_op == NNP_VLAN_OP_PUSH &&
				   !v2_nh->qinq_push) {
				/* Collapse implicit POP(S-VID) + PUSH(WAN VID) */
				v2_nh->vlan_op = NNP_VLAN_OP_MANGLE;
				needs_nh = true;
			} else {
				return -EOPNOTSUPP;
			}
		} else {
			if (v2_nh->vlan_op == NNP_VLAN_OP_NONE) {
				v2_nh->vlan_op = NNP_VLAN_OP_PUSH;
				v2_nh->outer_tpid = ETH_P_8021Q;
				v2_nh->outer_tci = out_dsa_svid;
				v2_nh->qinq_push = 0U;
				needs_nh = true;
			} else if (v2_nh->vlan_op == NNP_VLAN_OP_POP) {
				/* Collapse POP(WAN VID) + PUSH(S-VID) */
				v2_nh->vlan_op = NNP_VLAN_OP_MANGLE;
				v2_nh->outer_tpid = ETH_P_8021Q;
				v2_nh->outer_tci = out_dsa_svid;
				v2_nh->qinq_push = 0U;
				needs_nh = true;
			} else if (v2_nh->vlan_op == NNP_VLAN_OP_PUSH &&
				   !v2_nh->qinq_push) {
				v2_nh->qinq_push = 1U;
				v2_nh->inner_tci = v2_nh->outer_tci;
				v2_nh->outer_tpid = ETH_P_8021Q;
				v2_nh->outer_tci = out_dsa_svid;
				v2_nh->vlan_op = NNP_VLAN_OP_PUSH;
				needs_nh = true;
			} else {
				return -EOPNOTSUPP;
			}
		}
	}

	if (pa->out_port == 51U && vpriv->base.is_zx279132)
		return -EOPNOTSUPP;
	if (pa->is_soe_tx) {
		/* SOE TX already configured SDT 4 vport=62; skip WOE/PON override */
	} else if (nnp_is_wifi_out_hw_port(vpriv, pa->out_port)) {
		u8 pri_vport6 = pa->out_port, pri_bss6 = 0U, ba_mask8 = 0U;
		u16 pri_wcid12 = 0U, eg_vid = 0U;
		u32 mlo_ext32 = 0U;
		u8 fb_band = (u8)(pa->out_port - 49U);

		/* Keep intra-WLAN hairpin on SW bridge; require authorized CAM STA (`FG-NNP-WED-28`) */
		if (in_wifi)
			return -EOPNOTSUPP;
		if (!pa->l2.rewrite_mac || !is_valid_ether_addr(v2_nh->dmac))
			return -EOPNOTSUPP;
		if (v2_nh->vlan_op == NNP_VLAN_OP_PUSH ||
		    v2_nh->vlan_op == NNP_VLAN_OP_MANGLE)
			eg_vid = v2_nh->outer_tci & 0x0fffU;
		else if (v2_nh->vlan_op == NNP_VLAN_OP_NONE)
			eg_vid = pa->vid & 0x0fffU;
		ret = nnp_wifi_check_flow_gate(vpriv, v2_nh->dmac, true,
					       fb_band, eg_vid, pa->ip_proto,
					       pa->sport, pa->dport,
					       &pri_vport6, &pri_wcid12,
					       &pri_bss6, &ba_mask8,
					       &mlo_ext32);
		if (ret)
			return (ret == -EAGAIN) ? -EAGAIN : -EOPNOTSUPP;
		pa->out_port = pri_vport6;
		pa->wifi_tag16 = (pri_wcid12 & NNP_FLOW_WIFI_WCID_MASK) |
				 NNP_FLOW_WIFI_OUT;
		v2_nh->dst_port6 = pri_vport6;
		v2_nh->woe_routed = 1U;
		v2_nh->woe_use_dscp_tid = 1U;
		v2_nh->woe_default_tid3 = 0U;
		v2_nh->woe_ba_mask8 = ba_mask8;
		v2_nh->woe_bss6 = pri_bss6;
		v2_nh->woe_wcid12 = pri_wcid12;
		v2_nh->woe_mlo_ext32 = mlo_ext32;
		needs_nh = true;
	} else if (vpriv->base.has_pon_port && pa->out_port == vpriv->base.pon_hw_port) {
		u16 qid9 = 0U, gem_id = 0U;

		ret = nnp_pon_resolve_offload_uplink(&vpriv->base,
						      v2_nh->outer_tci,
						      &qid9, &gem_id);
		/* Only the live EPON lookup can return a valid zero ID. */
		v2_nh->pon_llid0 = !ret && gem_id == 0U;
		if (ret)
			ret = nnp_pon_lookup_gem_by_vlan(
				vpriv->v2_drv, v2_nh->outer_tci & 0x0fffU,
				&gem_id, &qid9);
		if (ret)
			return ret;
		v2_nh->dst_port6 = pa->out_port;
		v2_nh->pon_uplink = 1U;
		v2_nh->pon_qid9 = qid9;
		v2_nh->pon_gem_id = gem_id;
		needs_nh = true;
	}

	if (addr_type == FLOW_DISSECTOR_KEY_IPV4_ADDRS &&
	    flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_IPV4_ADDRS)) {
		struct flow_match_ipv4_addrs mv4_chk;

		flow_rule_match_ipv4_addrs(rule, &mv4_chk);
		if (nnp_ctl_tun_v2_is_fakeip_v4(vpriv, mv4_chk.key->dst) ||
		    nnp_ctl_tun_v2_is_fakeip_v4(vpriv, mv4_chk.key->src))
			return -EOPNOTSUPP;
		*out_is_ipv6 = false;
	} else if (addr_type == FLOW_DISSECTOR_KEY_IPV6_ADDRS &&
		   flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_IPV6_ADDRS)) {
		struct flow_match_ipv6_addrs mv6_chk;

		flow_rule_match_ipv6_addrs(rule, &mv6_chk);
		if (nnp_ctl_tun_v2_is_fakeip_v6(vpriv, &mv6_chk.key->dst) ||
		    nnp_ctl_tun_v2_is_fakeip_v6(vpriv, &mv6_chk.key->src))
			return -EOPNOTSUPP;
		*out_is_ipv6 = true;
	} else {
		return -EOPNOTSUPP;
	}

	if (in_wifi) {
		u16 ul_wcid12 = 0U;

		if (!pa->has_in_smac) {
			if (!*out_is_ipv6) {
				struct flow_match_ipv4_addrs mv4;

				flow_rule_match_ipv4_addrs(rule, &mv4);
				if (!nnp_resolve_client_smac_v4(&vpriv->base,
								in_ifindex,
								in_hw_port,
								mv4.key->src,
								pa->in_smac))
					return -EAGAIN;
			} else {
				struct flow_match_ipv6_addrs mv6;

				flow_rule_match_ipv6_addrs(rule, &mv6);
				if (!nnp_resolve_client_smac_v6(&vpriv->base,
								in_ifindex,
								in_hw_port,
								&mv6.key->src,
								pa->in_smac))
					return -EAGAIN;
			}
			pa->has_in_smac = true;
		}
		ret = nnp_wifi_check_flow_gate(vpriv, pa->in_smac, false,
					       0U, pa->vid & 0x0fffU,
					       pa->ip_proto,
					       pa->sport, pa->dport,
					       NULL, &ul_wcid12,
					       NULL, NULL, NULL);
		if (ret)
			return (ret == -EAGAIN) ? -EAGAIN : -EOPNOTSUPP;
		pa->wifi_tag16 |= (ul_wcid12 & NNP_FLOW_WIFI_WCID_MASK) |
				  NNP_FLOW_WIFI_IN;
	}

	*out_needs_nh = needs_nh;
	return 0;
}

static bool nnp_pppoe_sess_is_cached(const struct nnp_ft_state *st,
				     const struct nnp_ft_parsed_acts *pa,
				     const struct nnp_nh_spec *opt_nh)
{
	if (pa->has_in_pppoe && pa->has_in_smac) {
		u16 ovid = (pa->cvid ? pa->cvid : pa->vid) & 0x0fffU;

		return READ_ONCE(st->pppoe_cached_valid) &&
		       st->pppoe_cached.session_id == pa->in_pppoe_sid &&
		       st->pppoe_cached.wan_port6 == pa->in_port &&
		       st->pppoe_cached.outer_vid12 == ovid &&
		       ether_addr_equal(st->pppoe_cached.peer_mac, pa->in_smac);
	}
	if (opt_nh && opt_nh->pppoe_push && opt_nh->rewrite_mac) {
		u16 ovid = opt_nh->outer_tci & 0x0fffU;

		return READ_ONCE(st->pppoe_cached_valid) &&
		       st->pppoe_cached.session_id == opt_nh->pppoe_sid &&
		       st->pppoe_cached.wan_port6 == opt_nh->dst_port6 &&
		       st->pppoe_cached.outer_vid12 == ovid &&
		       ether_addr_equal(st->pppoe_cached.peer_mac,
					opt_nh->dmac);
	}
	return true;
}

static inline u16
nnp_flow_eff_ingress_vid(const struct nnp_kmod_priv *vpriv,
			 const struct nnp_ft_parsed_acts *pa)
{
	if (pa->has_in_pppoe)
		return 0U;
	return pa->vid ? pa->vid :
	       nnp_kmod_port_default_vid_get(vpriv, pa->in_port);
}

/*
 * 4-Core Parallel IPv4 DDR Fast Commit (runs under `down_read(&topology_rwsem)`):
 * Zero `datapath_lock` contention across 4 Cortex-A53 cores on ZX279132 and
 * 2 Cortex-A53 cores on ZX279133. Returns `-ENOSPC` or `-EAGAIN` to fall back
 * cleanly to the `datapath_lock` ZCAM Victim spill slow path.
 */
static int nnp_commit_v4_ddr_fast(struct nnp_kmod_priv *vpriv,
				  struct flow_cls_offload *f,
				  struct nnp_ft_par_ctx *pctx,
				  bool needs_nh)
{
	struct flow_rule *rule = flow_cls_offload_flow_rule(f);
	struct nnp_ft_state *st = vpriv->v2_ft;
	struct nnp_ft_parsed_acts *pa = &pctx->pa;
	const struct nnp_nh_spec *opt_nh = &pctx->v2_nh;
	struct nnp_ipv4_flow_spec *fs = &pctx->v4;
	struct flow_match_ipv4_addrs v4;
	u32 feat_mask = vpriv->v2_drv->sdt0_mgr.active_feat_mask[pa->in_port];
	bool mirror = ((feat_mask & NNP_FEAT_WIRETAP) != 0U) &&
		      (vpriv->v2_drv->wiretap_rules_installed > 0U);
	u32 stat_key0 = 0U;
	u16 stat_id16 = NNP_STAT_NONE, stat_grp16 = NNP_STAT_NONE;
	u8 plcr_slot8 = NNP_PLCR_SLOT_NONE;
	bool stat_is_priv = false;
#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
	struct nnp_flow_stat_bind *stat_bind = NULL;
#endif
	int ret;

	(void)needs_nh;
	if (!vpriv->v2_drv->fw_loaded)
		return -ENODEV;
	if (!(feat_mask & NNP_FEAT_NAT_V4))
		return -EOPNOTSUPP;

	ret = nnp_ddr_v4_del_striped(vpriv, f->cookie, true, true, false, false);
	if (ret == -EAGAIN)
		return -EAGAIN;

	flow_rule_match_ipv4_addrs(rule, &v4);
	memset(fs, 0, sizeof(*fs));
	fs->src_ip = ntohl(v4.key->src);
	fs->dst_ip = ntohl(v4.key->dst);
	fs->sport = pa->sport;
	fs->dport = pa->dport;
	fs->proto = pa->ip_proto;
	fs->in_ttl = pa->in_ttl ? pa->in_ttl : 64U;
	fs->ingress_vid = nnp_flow_eff_ingress_vid(vpriv, pa);
	fs->dst_port6 = pa->out_port;
	fs->vlan_op = opt_nh->vlan_op;
	fs->is_snat = pa->is_snat ? 1U : 0U;
	fs->is_dnat = pa->is_dnat ? 1U : 0U;
	fs->wiretap_mirror = mirror ? 1U : 0U;
	fs->nat_ip = pa->new_ip;
	fs->nat_port = pa->new_port ? pa->new_port :
		       (pa->is_snat ? pa->sport : pa->dport);
	fs->egress_tci = opt_nh->outer_tci;
	fs->pppoe_sid = opt_nh->pppoe_sid;

	{
		u8 smac_buf[ETH_ALEN];
		const u8 *smac = pa->has_in_smac ? pa->in_smac : NULL;

		if (!smac &&
		    nnp_resolve_client_smac_v4(&vpriv->base, pa->in_ifindex,
					       pa->in_port, v4.key->src,
					       smac_buf))
			smac = smac_buf;
		fs->policer_id = nnp_ctl_lookup_client_plcr(
			vpriv, smac,
			pa->l2.rewrite_mac ? pa->l2.dmac : NULL);
	}

	mutex_lock(&st->meta_lock);
#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
	stat_key0 = nnp_flow_stat_bind_locked(
		vpriv, f->cookie, &f->stats_scope,
		nnp_stat_egress_frame_bytes(pa, opt_nh),
		&stat_id16, &stat_grp16, &stat_is_priv, &stat_bind);
	if (stat_bind) {
		stat_bind->out_port = pa->out_port;
		stat_bind->egress_queue = pa->egress_queue;
		stat_bind->in_ddr = 1U;
		nnp_build_nppt_tuple_key(false, pa->ip_proto,
					 (const u8 *)&v4.key->src,
					 (const u8 *)&v4.key->dst,
					 pa->sport, pa->dport,
					 stat_bind->tuple_key);
	}
#endif
	fs->stat_key0 = stat_key0;
	if (!fs->policer_id && pa->has_police)
		fs->policer_id = nnp_ft_plcr_acquire_locked(
			vpriv, pa->police_cir_kbps, pa->police_cbs_bytes,
			&plcr_slot8);
#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
	if (stat_bind)
		stat_bind->policer_id = fs->policer_id;
#endif
	mutex_unlock(&st->meta_lock);

	ret = nnp_ddr_v4_add_common(vpriv, f->cookie, pa->in_port,
				    pa->wifi_tag16, stat_id16, stat_grp16,
				    stat_is_priv, plcr_slot8, fs, opt_nh,
				    false);
	if (ret) {
		mutex_lock(&st->meta_lock);
		nnp_ft_plcr_release_slot_locked(vpriv, plcr_slot8, false);
		nnp_flow_stat_release_meta_locked(
			vpriv, stat_id16, stat_grp16, stat_is_priv, false);
		mutex_unlock(&st->meta_lock);
		return ret;
	}
	nnp_u32_atomic_inc(&st->installed_v4);
	if (unlikely(!pa->is_soe_tx && nnp_soe_ipsec_has_active_rx()))
		nnp_soe_ipsec_track_rx_v4(pa->in_port, pa->ip_proto,
					  fs->src_ip, fs->dst_ip,
					  pa->sport, pa->dport, f->cookie);
	if (st->pcpu)
		this_cpu_inc(st->pcpu->fast_v4_adds);
	return 0;
}

/* Serialized with the ft_stats reader by base.datapath_lock. */
static void nnp_pppoe_auto_upsert_locked(struct nnp_kmod_priv *vpriv,
					 struct nnp_pppoe_auto_stats *stats)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	int ret;

	stats->attempts++;
	ret = nnp_drv_pppoe_sess_upsert(vpriv->v2_drv, &st->ppp_scratch);
	if (ret) {
		stats->failures++;
		stats->last_errno = ret;
		return;
	}
	st->pppoe_cached = st->ppp_scratch;
	WRITE_ONCE(st->pppoe_cached_valid, true);
}

/* Caller holds `vpriv->base.datapath_lock` AND `down_write(&st->topology_rwsem)` */
static int nnp_commit_cls_flow_locked(struct nnp_kmod_priv *vpriv,
				      struct flow_cls_offload *f,
				      bool is_ipv6, bool needs_nh)
{
	struct flow_rule *rule = flow_cls_offload_flow_rule(f);
	struct nnp_ft_parsed_acts *pa = &vpriv->v2_ft->pa_scratch;
	const struct nnp_nh_spec *opt_nh = &vpriv->v2_ft->v2_nh_scratch;
	u32 feat_mask = vpriv->v2_drv->sdt0_mgr.active_feat_mask[pa->in_port];
	bool mirror = ((feat_mask & NNP_FEAT_WIRETAP) != 0U) &&
		      (vpriv->v2_drv->wiretap_rules_installed > 0U);
	u32 stat_key0 = 0U;
	u16 stat_id16 = NNP_STAT_NONE, stat_grp16 = NNP_STAT_NONE;
	u8 plcr_slot8 = NNP_PLCR_SLOT_NONE;
	bool stat_is_priv = false;
#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
	struct nnp_flow_stat_bind *stat_bind = NULL;
#endif
	int ret;

	(void)needs_nh;
	if (!vpriv->v2_drv->fw_loaded)
		return -ENODEV;

	/* Evict any existing flow with identical cookie before re-binding refs */
	(void)nnp_flow_evict_cookie_locked(vpriv, f->cookie, true);

#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
	stat_key0 = nnp_flow_stat_bind_locked(
		vpriv, f->cookie, &f->stats_scope,
		nnp_stat_egress_frame_bytes(pa, opt_nh),
		&stat_id16, &stat_grp16, &stat_is_priv, &stat_bind);
	if (stat_bind) {
		stat_bind->out_port = pa->out_port;
		stat_bind->egress_queue = pa->egress_queue;
	}
#endif

	if (!is_ipv6) {
		struct flow_match_ipv4_addrs v4;
		struct nnp_ipv4_flow_spec *fs = &vpriv->v2_ft->v4_scratch;

		if (!(feat_mask & NNP_FEAT_NAT_V4)) {
			nnp_flow_stat_release_meta_locked(
				vpriv, stat_id16, stat_grp16,
				stat_is_priv, false);
			return -EOPNOTSUPP;
		}
		flow_rule_match_ipv4_addrs(rule, &v4);
		memset(fs, 0, sizeof(*fs));
		fs->src_ip = ntohl(v4.key->src);
		fs->dst_ip = ntohl(v4.key->dst);
		fs->sport = pa->sport;
		fs->dport = pa->dport;
		fs->proto = pa->ip_proto;
		fs->in_ttl = pa->in_ttl ? pa->in_ttl : 64U;
		fs->ingress_vid = nnp_flow_eff_ingress_vid(vpriv, pa);
		fs->dst_port6 = pa->out_port;
		fs->vlan_op = vpriv->v2_ft->v2_nh_scratch.vlan_op;
		fs->is_snat = pa->is_snat ? 1U : 0U;
		fs->is_dnat = pa->is_dnat ? 1U : 0U;
		fs->wiretap_mirror = mirror ? 1U : 0U;
		fs->nat_ip = pa->new_ip;
		fs->nat_port = pa->new_port ? pa->new_port :
			       (pa->is_snat ? pa->sport : pa->dport);
		fs->egress_tci = vpriv->v2_ft->v2_nh_scratch.outer_tci;
		fs->pppoe_sid = vpriv->v2_ft->v2_nh_scratch.pppoe_sid;
		fs->stat_key0 = stat_key0;
		{
			u8 smac_buf[ETH_ALEN];
			const u8 *smac = pa->has_in_smac ? pa->in_smac : NULL;

			if (!smac &&
			    nnp_resolve_client_smac_v4(&vpriv->base, pa->in_ifindex,
						       pa->in_port, v4.key->src,
						       smac_buf))
				smac = smac_buf;
			fs->policer_id = nnp_ctl_lookup_client_plcr(
				vpriv, smac,
				pa->l2.rewrite_mac ? pa->l2.dmac : NULL);
			if (!fs->policer_id && pa->has_police)
				fs->policer_id = nnp_ft_plcr_acquire_locked(
					vpriv, pa->police_cir_kbps,
					pa->police_cbs_bytes, &plcr_slot8);
		}

		if (pa->is_4in6_encap) {
			struct nnp_tnl_4in6_encap_spec *es =
				&vpriv->v2_ft->tnl46_scratch;
			struct nnp_nh_spec *nh46 = &vpriv->v2_ft->nh46_scratch;
			u8 peer_id6 = 0U;
			u16 nh_idx9 = 0U;
			int fslot = -1;
			unsigned int fi;

			if (!opt_nh || !opt_nh->rewrite_mac || pa->is_dnat) {
				nnp_ft_plcr_release_slot_locked(
					vpriv, plcr_slot8, false);
				nnp_flow_stat_release_meta_locked(
					vpriv, stat_id16, stat_grp16,
					stat_is_priv, false);
				return -EOPNOTSUPP;
			}
			*nh46 = *opt_nh;
			if (nh46->vlan_op == NNP_VLAN_OP_NONE)
				nh46->vlan_op = NNP_VLAN_OP_POP;
			else if (nh46->vlan_op == NNP_VLAN_OP_MANGLE)
				nh46->vlan_op = NNP_VLAN_OP_PUSH;

			if (vpriv->v2_ft->ddr_enabled) {
				fslot = 0;
			} else {
				for (fi = 0U; fi < ARRAY_SIZE(vpriv->v2_ft->tnl_4in6_flows); ++fi) {
					if (!vpriv->v2_ft->tnl_4in6_flows[fi].active) {
						fslot = (int)fi;
						break;
					}
				}
			}
			if (fslot < 0) {
				ret = -ENOSPC;
			} else {
				ret = nnp_ft_4in6_peer_acquire_locked(
					vpriv, pa->tnl_src6, pa->tnl_dst6,
					true, &peer_id6);
			}
			if (!ret) {
				ret = nnp_nh_acquire(
					&vpriv->v2_drv->zcam_ledger, nh46,
					vpriv->v2_drv->hw_ops.zcam_write_entry,
					vpriv->v2_drv->hw_ctx, &nh_idx9);
				if (ret)
					nnp_ft_4in6_peer_release_locked(
						vpriv, peer_id6, false);
			}
			if (!ret) {
				u32 sip_h = ntohl(v4.key->src);
				u32 dip_h = ntohl(v4.key->dst);
				u16 sp_h = pa->sport;
				u16 dp_h = pa->dport;

				memset(es, 0, sizeof(*es));
				es->sip_be = sip_h;
				es->dip_be = dip_h;
				es->sport_be = sp_h;
				es->dport_be = dp_h;
				es->proto = pa->ip_proto;
				es->ingress_vid12 = nnp_flow_eff_ingress_vid(vpriv, pa);
				es->peer_id6 = peer_id6;
				es->nh_idx9 = nh_idx9;
				es->egress_queue3 = pa->egress_queue & 7U;
				es->wiretap_mirror = mirror;
				es->stat_slot = stat_key0;
				es->policer_id = fs->policer_id;
				if (pa->is_snat) {
					u32 old_s = sip_h;
					u32 new_s = pa->new_ip;
					u16 new_p = pa->new_port ? pa->new_port : sp_h;
					u32 ip_d = 0xfeffU +
						   ((~old_s >> 16) & 0xffffU) +
						   (~old_s & 0xffffU) +
						   ((new_s >> 16) & 0xffffU) +
						   (new_s & 0xffffU);
					u32 l4_d = ((~old_s >> 16) & 0xffffU) +
						   (~old_s & 0xffffU) +
						   ((new_s >> 16) & 0xffffU) +
						   (new_s & 0xffffU) +
						   ((~sp_h) & 0xffffU) +
						   new_p;

					es->snat_en = true;
					es->new_sip_be = new_s;
					es->new_sport_be = new_p;
					es->ip_csum_delta16 = nnp_rfc1624_fold_delta(ip_d);
					es->l4_csum_delta16 = nnp_rfc1624_fold_delta(l4_d);
				} else {
					es->ip_csum_delta16 = 0xfeffU;
				}
				(void)nnp_drv_set_port_xlate_enable(
					vpriv->v2_drv, pa->in_port, true,
					(vpriv->v2_drv->sdt0_mgr.rows[pa->in_port][11] & 0x02U) != 0U);
				if (vpriv->v2_ft->ddr_enabled) {
					ret = nnp_ddr_4in6_add_locked(
						vpriv, f->cookie, pa->in_port,
						pa->out_port, nh_idx9, peer_id6,
						pa->wifi_tag16, stat_id16,
						stat_grp16, stat_is_priv,
						plcr_slot8, es);
#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
					if (!ret && stat_bind) {
						stat_bind->in_ddr = 1U;
						stat_bind->policer_id = es->policer_id;
					}
#endif
				} else {
					ret = nnp_drv_tnl_4in6_encap_upsert(vpriv->v2_drv, es);
					if (!ret) {
						vpriv->v2_ft->tnl_4in6_flows[fslot].active = true;
						vpriv->v2_ft->tnl_4in6_flows[fslot].cookie = f->cookie;
						vpriv->v2_ft->tnl_4in6_flows[fslot].sip = sip_h;
						vpriv->v2_ft->tnl_4in6_flows[fslot].dip = dip_h;
						vpriv->v2_ft->tnl_4in6_flows[fslot].sport = sp_h;
						vpriv->v2_ft->tnl_4in6_flows[fslot].dport = dp_h;
						vpriv->v2_ft->tnl_4in6_flows[fslot].proto = pa->ip_proto;
						vpriv->v2_ft->tnl_4in6_flows[fslot].in_port = pa->in_port;
						vpriv->v2_ft->tnl_4in6_flows[fslot].ingress_vid12 = es->ingress_vid12;
						vpriv->v2_ft->tnl_4in6_flows[fslot].peer_id6 = peer_id6;
						vpriv->v2_ft->tnl_4in6_flows[fslot].nh_idx9 = nh_idx9;
						vpriv->v2_ft->tnl_4in6_flows[fslot].stat_id16 = stat_id16;
						vpriv->v2_ft->tnl_4in6_flows[fslot].stat_grp16 = stat_grp16;
						vpriv->v2_ft->tnl_4in6_flows[fslot].stat_priv = stat_is_priv ? 1U : 0U;
						vpriv->v2_ft->tnl_4in6_flows[fslot].plcr_slot8 = plcr_slot8;
					}
				}
				if (ret) {
					(void)nnp_nh_release(
						&vpriv->v2_drv->zcam_ledger, nh_idx9,
						vpriv->v2_drv->hw_ops.zcam_write_entry,
						vpriv->v2_drv->hw_ctx);
					nnp_ft_4in6_peer_release_locked(
						vpriv, peer_id6, false);
				}
			}
		} else {
			if (pa->is_4in6_decap) {
				u8 decap_peer = 0U;
				int dslot = -1;
				unsigned int di;

				for (di = 0U;
				     di < ARRAY_SIZE(vpriv->v2_ft->tnl_4in6_decap_peers);
				     ++di) {
					if (!vpriv->v2_ft->tnl_4in6_decap_peers[di].active) {
						dslot = (int)di;
						break;
					}
				}
				if (dslot < 0) {
					ret = -ENOSPC;
				} else {
					ret = nnp_ft_4in6_peer_acquire_locked(
						vpriv, pa->tnl_dst6,
						pa->tnl_src6, true,
						&decap_peer);
					if (!ret && decap_peer >= NNP_4IN6_DECAP_MAX_PEERS) {
						nnp_ft_4in6_peer_release_locked(
							vpriv, decap_peer, false);
						ret = -ENOSPC;
					}
				}
				if (!ret) {
					vpriv->v2_ft->tnl_4in6_decap_peers[dslot].active = true;
					vpriv->v2_ft->tnl_4in6_decap_peers[dslot].peer_id6 = decap_peer;
					vpriv->v2_ft->tnl_4in6_decap_peers[dslot].cookie = f->cookie;
					(void)nnp_drv_set_port_xlate_enable(
						vpriv->v2_drv, pa->in_port,
						(vpriv->v2_drv->sdt0_mgr.rows[pa->in_port][11] & 0x01U) != 0U,
						true);
				}
			}
			if (!ret) {
				if (vpriv->v2_ft->ddr_enabled && !pa->is_4in6_decap) {
					ret = nnp_ddr_v4_add_locked(
						vpriv, f->cookie, pa->in_port,
						pa->wifi_tag16, stat_id16,
						stat_grp16, stat_is_priv,
						plcr_slot8, fs, opt_nh);
				} else {
					ret = nnp_drv_flow_add_v4(
						vpriv->v2_drv, f->cookie,
						pa->in_port, pa->has_in_pppoe,
						fs, opt_nh);
					if (!ret)
						nnp_zcam_attach_meta_locked(
							vpriv, f->cookie,
							pa->wifi_tag16,
							stat_id16, stat_grp16,
							stat_is_priv,
							plcr_slot8);
				}
				if (ret && pa->is_4in6_decap)
					nnp_ft_4in6_decap_peer_release_locked(
						vpriv, f->cookie, false);
			}
		}
		if (!ret) {
#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
			if (stat_bind) {
				struct nnp_ddr_flow_entry *de =
					nnp_ddr_find_cookie_locked(vpriv->v2_ft,
								   f->cookie);

				stat_bind->in_ddr =
					(de && !nnp_ddr_entry_in_zcam(de)) ? 1U : 0U;
				stat_bind->policer_id = fs->policer_id;
				nnp_build_nppt_tuple_key(
					false, pa->ip_proto,
					(const u8 *)&v4.key->src,
					(const u8 *)&v4.key->dst,
					pa->sport, pa->dport,
					stat_bind->tuple_key);
			}
#endif
			nnp_u32_atomic_inc(&vpriv->v2_ft->installed_v4);
			if (unlikely(!pa->is_soe_tx &&
				     nnp_soe_ipsec_has_active_rx()))
				nnp_soe_ipsec_track_rx_v4(
					pa->in_port, pa->ip_proto,
					fs->src_ip, fs->dst_ip,
					pa->sport, pa->dport, f->cookie);
		}
	} else if (pa->is_snat66 || pa->is_dnat66) {
		struct flow_match_ipv6_addrs v6;
		struct nnp_ipv6_napt66_spec *fs = &vpriv->v2_ft->v6n_scratch;
		unsigned int k;

		if (!(feat_mask & NNP_FEAT_NAT_V6)) {
			nnp_flow_stat_release_meta_locked(
				vpriv, stat_id16, stat_grp16,
				stat_is_priv, false);
			return -EOPNOTSUPP;
		}
		(void)nnp_drv_set_port_w1_flag(
			vpriv->v2_drv, pa->in_port,
			NNP_SDT0_W1_FLAG_NAT66_MODE, true);
		flow_rule_match_ipv6_addrs(rule, &v6);
		memset(fs, 0, sizeof(*fs));
		for (k = 0U; k < 4U; ++k) {
			fs->sip[k] = ntohl(v6.key->src.s6_addr32[k]);
			fs->dip[k] = ntohl(v6.key->dst.s6_addr32[k]);
			fs->nat_ipv6[k] = pa->new_ip6[k];
		}
		fs->sport = pa->sport;
		fs->dport = pa->dport;
		fs->next_hdr = pa->ip_proto;
		fs->in_hoplimit = pa->in_ttl ? pa->in_ttl : 64U;
		fs->ingress_vid = nnp_flow_eff_ingress_vid(vpriv, pa);
		fs->dst_port6 = pa->out_port;
		fs->vlan_op = vpriv->v2_ft->v2_nh_scratch.vlan_op;
		fs->is_snat66 = pa->is_snat66 ? 1U : 0U;
		fs->is_dnat66 = pa->is_dnat66 ? 1U : 0U;
		fs->wiretap_mirror = mirror ? 1U : 0U;
		fs->nat_port = pa->new_port ? pa->new_port :
			       (pa->is_snat66 ? pa->sport : pa->dport);
		fs->egress_tci = vpriv->v2_ft->v2_nh_scratch.outer_tci;
		fs->pppoe_sid = vpriv->v2_ft->v2_nh_scratch.pppoe_sid;
		fs->stat_key0 = stat_key0;

		if (vpriv->v2_ft->ddr_enabled)
			ret = nnp_ddr_v6_napt66_add_locked(
				vpriv, f->cookie, pa->in_port,
				pa->has_in_pppoe, pa->wifi_tag16,
				stat_id16, stat_grp16, stat_is_priv,
				NNP_PLCR_SLOT_NONE, fs, opt_nh);
		else
			ret = nnp_drv_flow_add_v6_napt66(
				vpriv->v2_drv, f->cookie, pa->in_port,
				pa->has_in_pppoe, fs, opt_nh);
		if (!ret) {
			if (!vpriv->v2_ft->ddr_enabled)
				nnp_zcam_attach_meta_locked(
					vpriv, f->cookie, pa->wifi_tag16,
					stat_id16, stat_grp16, stat_is_priv,
					NNP_PLCR_SLOT_NONE);
#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
			if (stat_bind) {
				stat_bind->in_ddr = vpriv->v2_ft->ddr_enabled ? 1U : 0U;
				stat_bind->policer_id = 0U;
				nnp_build_nppt_tuple_key(
					true, pa->ip_proto,
					v6.key->src.s6_addr,
					v6.key->dst.s6_addr,
					pa->sport, pa->dport,
					stat_bind->tuple_key);
			}
#endif
			vpriv->v2_ft->installed_v6_napt66++;
		}
	} else {
		struct flow_match_ipv6_addrs v6;
		struct nnp_ipv6_exact40_spec *fs = &vpriv->v2_ft->v6e_scratch;
		unsigned int k;

		if (!(feat_mask & NNP_FEAT_NAT_V6) || pa->new_port) {
			nnp_flow_stat_release_meta_locked(
				vpriv, stat_id16, stat_grp16,
				stat_is_priv, false);
			return -EOPNOTSUPP;
		}
		(void)nnp_drv_set_port_w1_flag(
			vpriv->v2_drv, pa->in_port,
			NNP_SDT0_W1_FLAG_NAT66_MODE, true);
		flow_rule_match_ipv6_addrs(rule, &v6);
		memset(fs, 0, sizeof(*fs));
		for (k = 0U; k < 4U; ++k) {
			fs->sip[k] = ntohl(v6.key->src.s6_addr32[k]);
			fs->dip[k] = ntohl(v6.key->dst.s6_addr32[k]);
		}
		fs->sport = pa->sport;
		fs->dport = pa->dport;
		fs->next_hdr = pa->ip_proto;
		fs->in_hoplimit = pa->in_ttl ? pa->in_ttl : 64U;
		fs->ingress_vid = nnp_flow_eff_ingress_vid(vpriv, pa);
		fs->dst_port6 = pa->out_port;
		fs->vlan_op = vpriv->v2_ft->v2_nh_scratch.vlan_op;
		fs->wiretap_mirror = mirror ? 1U : 0U;
		fs->egress_tci = vpriv->v2_ft->v2_nh_scratch.outer_tci;
		fs->pppoe_sid = vpriv->v2_ft->v2_nh_scratch.pppoe_sid;
		fs->stat_key0 = stat_key0;
		{
			u8 smac_buf[ETH_ALEN];
			const u8 *smac = pa->has_in_smac ? pa->in_smac : NULL;

			if (!smac &&
			    nnp_resolve_client_smac_v6(&vpriv->base, pa->in_ifindex,
						       pa->in_port, &v6.key->src,
						       smac_buf))
				smac = smac_buf;
			fs->policer_id = nnp_ctl_lookup_client_plcr(
				vpriv, smac,
				pa->l2.rewrite_mac ? pa->l2.dmac : NULL);
			if (!fs->policer_id && pa->has_police)
				fs->policer_id = nnp_ft_plcr_acquire_locked(
					vpriv, pa->police_cir_kbps,
					pa->police_cbs_bytes, &plcr_slot8);
		}

		if (vpriv->v2_ft->ddr_enabled)
			ret = nnp_ddr_v6_exact_add_locked(
				vpriv, f->cookie, pa->in_port,
				pa->has_in_pppoe, pa->wifi_tag16,
				stat_id16, stat_grp16, stat_is_priv,
				plcr_slot8, fs, opt_nh);
		else
			ret = nnp_drv_flow_add_v6_exact40(
				vpriv->v2_drv, f->cookie, pa->in_port,
				pa->has_in_pppoe, fs, opt_nh);
		if (!ret) {
			if (!vpriv->v2_ft->ddr_enabled)
				nnp_zcam_attach_meta_locked(
					vpriv, f->cookie, pa->wifi_tag16,
					stat_id16, stat_grp16, stat_is_priv,
					plcr_slot8);
#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
			if (stat_bind) {
				stat_bind->in_ddr = vpriv->v2_ft->ddr_enabled ? 1U : 0U;
				stat_bind->policer_id = fs->policer_id;
				nnp_build_nppt_tuple_key(
					true, pa->ip_proto,
					v6.key->src.s6_addr,
					v6.key->dst.s6_addr,
					pa->sport, pa->dport,
					stat_bind->tuple_key);
			}
#endif
			vpriv->v2_ft->installed_v6_exact++;
			if (unlikely(!pa->is_soe_tx &&
				     nnp_soe_ipsec_has_active_rx()))
				nnp_soe_ipsec_track_rx_v6(
					pa->in_port, pa->ip_proto,
					fs->sip, fs->dip,
					pa->sport, pa->dport, f->cookie);
		}
	}

	if (ret) {
		nnp_ft_plcr_release_slot_locked(vpriv, plcr_slot8, false);
		nnp_flow_stat_release_meta_locked(
			vpriv, stat_id16, stat_grp16, stat_is_priv, false);
	}

	/* Auto-install `SDT 5` PPPoE session entry when Peer MAC + SID are known */
	if (!ret && pa->has_in_pppoe && pa->has_in_smac) {
		struct nnp_pppoe_sess_spec *ps = &vpriv->v2_ft->ppp_scratch;
		u16 ovid = pa->cvid ? pa->cvid : pa->vid;

		memset(ps, 0, sizeof(*ps));
		ether_addr_copy(ps->peer_mac, pa->in_smac);
		ps->session_id = pa->in_pppoe_sid;
		ps->wan_port6 = pa->in_port;
		ps->allow_ipv4 = true;
		ps->allow_ipv6 = true;
		ps->punt_lcp_ctrl = true;
		ps->has_outer_vlan = (ovid != 0U);
		ps->outer_vid12 = ovid & 0x0fffU;
		ps->mru16 = 1492U;
		nnp_pppoe_auto_upsert_locked(vpriv, &vpriv->v2_ft->pppoe_in);
	} else if (!ret && opt_nh && opt_nh->pppoe_push && opt_nh->rewrite_mac) {
		struct nnp_pppoe_sess_spec *ps = &vpriv->v2_ft->ppp_scratch;
		u16 ovid = opt_nh->outer_tci & 0x0fffU;

		memset(ps, 0, sizeof(*ps));
		ether_addr_copy(ps->peer_mac, opt_nh->dmac);
		ps->session_id = opt_nh->pppoe_sid;
		ps->wan_port6 = opt_nh->dst_port6;
		ps->allow_ipv4 = true;
		ps->allow_ipv6 = true;
		ps->punt_lcp_ctrl = true;
		ps->has_outer_vlan = (opt_nh->vlan_op == NNP_VLAN_OP_PUSH ||
				      opt_nh->vlan_op == NNP_VLAN_OP_MANGLE);
		ps->outer_vid12 = ovid;
		ps->mru16 = opt_nh->mtu16 ? opt_nh->mtu16 : 1492U;
		nnp_pppoe_auto_upsert_locked(vpriv, &vpriv->v2_ft->pppoe_push);
	}

	return ret;
}

static struct nnp_ft_par_ctx *nnp_ft_acquire_par_ctx(struct nnp_ft_state *st)
{
	unsigned int base, off;

	if (unlikely(!st || !st->par_ctx))
		return NULL;
	base = (unsigned int)raw_smp_processor_id() & (NNP_FT_PAR_SLOTS - 1U);
	for (off = 0U; off < NNP_FT_PAR_SLOTS; ++off) {
		struct nnp_ft_par_ctx *c =
			&st->par_ctx[(base + off) & (NNP_FT_PAR_SLOTS - 1U)];

		if (mutex_trylock(&c->lock))
			return c;
	}
	mutex_lock(&st->par_ctx[base].lock);
	return &st->par_ctx[base];
}

static void nnp_ft_apply_admit_tags(struct nnp_ft_parsed_acts *pa,
				    const struct nnp_admit_tags *tags)
{
	if (!pa || !tags || tags->mask == 0U)
		return;
	if ((tags->mask & NNP_ADMIT_TAG_F_QUEUE) != 0U)
		pa->egress_queue = tags->egress_queue & 7U;
	if ((tags->mask & NNP_ADMIT_TAG_F_PLCR) != 0U &&
	    tags->plcr_cir_kbps > 0U && !pa->has_police) {
		pa->has_police = true;
		pa->police_cir_kbps = tags->plcr_cir_kbps;
	}
}

static int nnp_ft_eval_coord_admit(struct nnp_kmod_priv *vpriv,
				   struct flow_cls_offload *f,
				   struct nnp_ft_parsed_acts *pa,
				   bool is_ipv6,
				   struct nnp_admit_tags *out_tags)
{
	struct flow_rule *rule = flow_cls_offload_flow_rule(f);
	struct nnp_admit_flow_ctx actx;
	enum nnp_admit_verdict v;

	memset(&actx, 0, sizeof(actx));
	actx.cookie = f->cookie;
	actx.in_ifindex = pa->in_ifindex;
	actx.sport = pa->sport;
	actx.dport = pa->dport;
	actx.in_vid12 = pa->vid & 0x0fffU;
	actx.in_port = pa->in_port;
	actx.out_port = pa->out_port;
	actx.proto = pa->ip_proto;
	actx.is_ipv6 = is_ipv6 ? 1U : 0U;
	actx.is_4in6 = (pa->is_4in6_encap || pa->is_4in6_decap) ? 1U : 0U;
	actx.has_snat = (pa->is_snat || pa->is_snat66) ? 1U : 0U;
	actx.has_dnat = (pa->is_dnat || pa->is_dnat66) ? 1U : 0U;

	if (!is_ipv6 && rule &&
	    flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_IPV4_ADDRS)) {
		struct flow_match_ipv4_addrs mv4;

		flow_rule_match_ipv4_addrs(rule, &mv4);
		actx.sip_h = ntohl(mv4.key->src);
		actx.dip_h = ntohl(mv4.key->dst);
	} else if (is_ipv6 && rule &&
		   flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_IPV6_ADDRS)) {
		struct flow_match_ipv6_addrs mv6;
		u32 k;

		flow_rule_match_ipv6_addrs(rule, &mv6);
		for (k = 0U; k < 4U; ++k) {
			actx.sip6_h[k] = ntohl(mv6.key->src.s6_addr32[k]);
			actx.dip6_h[k] = ntohl(mv6.key->dst.s6_addr32[k]);
		}
	}

	v = nnp_coord_eval_admit(vpriv, &actx, out_tags, false, NULL);
	if (v == NNP_ADMIT_DENY)
		return -EOPNOTSUPP;
	if (v == NNP_ADMIT_DEFER)
		return -EAGAIN;
	if (v == NNP_ADMIT_TAG)
		nnp_ft_apply_admit_tags(pa, out_tags);
	return 0;
}

static int nnp_ft_cls_replace(struct nnp_kmod_priv *vpriv, int in_ifindex,
			      u8 in_hw_port, bool in_is_companion_lan,
			      u16 in_dsa_svid, struct flow_cls_offload *f)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	struct nnp_ft_par_ctx *pctx;
	struct nnp_admit_tags admit_tags;
	bool is_ipv6 = false, needs_nh = false, admit_done = false;
	int ret;

	memset(&admit_tags, 0, sizeof(admit_tags));
	(void)nnp_ft_demote_consume(st, f->cookie);
	(void)nnp_ft_stale_consume(st, f->cookie);
	if (unlikely(nnp_soe_ipsec_has_active_rx()))
		nnp_soe_ipsec_untrack_rx_cookie(f->cookie);

	pctx = nnp_ft_acquire_par_ctx(st);
	if (likely(pctx != NULL)) {
		down_read(&st->topology_rwsem);
		ret = nnp_parse_cls_rule_ctx(vpriv, in_ifindex, in_hw_port,
					     in_is_companion_lan, in_dsa_svid,
					     f, &pctx->pa, &pctx->v1_nh,
					     &pctx->v2_nh, &is_ipv6,
					     &needs_nh);
		if (!ret) {
			ret = nnp_ft_eval_coord_admit(vpriv, f, &pctx->pa,
						      is_ipv6, &admit_tags);
			admit_done = true;
		}
		if (ret) {
			up_read(&st->topology_rwsem);
			mutex_unlock(&pctx->lock);
			if (ret != -EAGAIN)
				nnp_u32_atomic_inc(&st->rejected_fallback);
			return ret;
		}
		if (likely(!is_ipv6 && READ_ONCE(st->ddr_enabled) &&
			   !pctx->pa.is_4in6_encap && !pctx->pa.is_4in6_decap &&
			   nnp_pppoe_sess_is_cached(st, &pctx->pa,
						    &pctx->v2_nh))) {
			ret = nnp_commit_v4_ddr_fast(vpriv, f, pctx, needs_nh);
			up_read(&st->topology_rwsem);
			mutex_unlock(&pctx->lock);
			if (!ret)
				return 0;
			if (ret != -ENOSPC && ret != -EAGAIN) {
				nnp_u32_atomic_inc(&st->rejected_fallback);
				return ret;
			}
		} else {
			up_read(&st->topology_rwsem);
			mutex_unlock(&pctx->lock);
		}
	}

	/* Slow path (`datapath_lock -> down_write(&topology_rwsem)`): IPv6, 4in6, ZCAM spill */
	mutex_lock(&vpriv->base.datapath_lock);
	down_write(&st->topology_rwsem);
	ret = nnp_parse_cls_rule_ctx(vpriv, in_ifindex, in_hw_port,
				     in_is_companion_lan, in_dsa_svid, f,
				     &st->pa_scratch, &st->v1_nh_scratch,
				     &st->v2_nh_scratch, &is_ipv6, &needs_nh);
	if (!ret) {
		if (!admit_done) {
			ret = nnp_ft_eval_coord_admit(vpriv, f, &st->pa_scratch,
						      is_ipv6, &admit_tags);
			admit_done = true;
		} else if (admit_tags.mask != 0U) {
			nnp_ft_apply_admit_tags(&st->pa_scratch, &admit_tags);
		}
	}
	if (!ret)
		ret = nnp_commit_cls_flow_locked(vpriv, f, is_ipv6, needs_nh);
	if (ret && ret != -EAGAIN)
		nnp_u32_atomic_inc(&st->rejected_fallback);
	up_write(&st->topology_rwsem);
	mutex_unlock(&vpriv->base.datapath_lock);
	return ret;
}

static int nnp_ft_cls_destroy(struct nnp_kmod_priv *vpriv,
			      struct flow_cls_offload *f)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	int ret;

	(void)nnp_ft_demote_consume(st, f->cookie);
	(void)nnp_ft_stale_consume(st, f->cookie);
	if (unlikely(nnp_soe_ipsec_has_active_rx()))
		nnp_soe_ipsec_untrack_rx_cookie(f->cookie);

	if (likely(READ_ONCE(st->ddr_enabled))) {
		down_read(&st->topology_rwsem);
		ret = nnp_ddr_v4_del_striped(vpriv, f->cookie, true, true,
					     false, false);
		up_read(&st->topology_rwsem);
		if (!ret) {
			nnp_u32_atomic_inc(&st->deleted_flows);
			if (st->pcpu)
				this_cpu_inc(st->pcpu->fast_v4_dels);
			return 0;
		}
	}

	mutex_lock(&vpriv->base.datapath_lock);
	down_write(&st->topology_rwsem);
	ret = nnp_flow_evict_cookie_locked(vpriv, f->cookie, true);
	if (!ret)
		nnp_u32_atomic_inc(&st->deleted_flows);
	else if (ret == -ENOENT)
		ret = 0;
	up_write(&st->topology_rwsem);
	mutex_unlock(&vpriv->base.datapath_lock);
	return ret;
}

static u64 nnp_ft_read_me_out_sop_total(struct nnp_priv *priv)
{
	u64 total = 0ULL;
	u32 agclk;
	unsigned int me;

	if (!priv->pps_base)
		return 0ULL;
	mutex_lock(&priv->np_ind_lock);
	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_PPU_CORE);
	for (me = 0U; me < 8U; ++me) {
		void __iomem *mb = priv->pps_base + NNP_PPU_ME_CNT_BASE +
				   8U * me + 0x100U;
		u32 lo = readl(mb);
		u32 hi = readl(mb + 4U);

		total += ((u64)hi << 32) | (u64)lo;
	}
	nnp_pps_agclk_put(priv, agclk);
	mutex_unlock(&priv->np_ind_lock);
	return total;
}

static int nnp_ft_cls_stats(struct nnp_kmod_priv *vpriv,
			    struct flow_cls_offload *f)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	const struct nnp_zcam5120_ledger *lg;
	const struct nnp_flow_record *rec = NULL;
	u32 i;

	if (unlikely(nnp_ft_stale_consume(st, f->cookie)))
		return -ESTALE;
	if (unlikely(nnp_ft_demote_consume(st, f->cookie)))
		return -ECANCELED;

#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
	/*
	 * Scope-less (SQM probe) flows: report the private SE_STAT delta with
	 * real bytes under `down_read(&topology_rwsem) -> meta_lock`.
	 */
	if (READ_ONCE(st->stat_priv_active)) {
		u64 dp, db;
		bool priv;

		down_read(&st->topology_rwsem);
		mutex_lock(&st->meta_lock);
		priv = nnp_flow_stat_priv_collect_locked(vpriv, f->cookie,
							 &dp, &db);
		mutex_unlock(&st->meta_lock);
		up_read(&st->topology_rwsem);
		if (priv && dp) {
			flow_stats_update(&f->stats, db, dp, 0, jiffies,
					  FLOW_ACTION_HW_STATS_DELAYED);
			return 0;
		}
	}
#endif

	/*
	 * Zero-mutex striped-spinlock fast path for 4-Bulk DDR + ZCAM Victim
	 * IPv4 flows when Bank-0 RCLR128 batch sweep is active: zero
	 * `datapath_lock` contention, zero per-flow MMIO, zero shared counter
	 * cacheline bouncing across all 4 Cortex-A53 cores.
	 */
	if (likely(READ_ONCE(st->ddr_enabled) &&
		   vpriv->age_rclr128_mode != 0U && st->age_last_gen)) {
		u32 h = nnp_ddr_cookie_hash(st, f->cookie);
		spinlock_t *bl = &st->ddr_ht_locks[h & (NNP_DDR_HT_LOCKS - 1U)];
		u32 cur_plus1, guard = 0U;
		bool found = false, hit = false, zcam_slow = false;

		spin_lock(bl);
		cur_plus1 = READ_ONCE(st->ddr_cookie_head[h]);
		while (cur_plus1 != 0U && guard++ < st->ddr_max_flows) {
			u32 idx = cur_plus1 - 1U;
			struct nnp_ddr_flow_entry *de = nnp_ddr_entry_at(st, idx);

			if (!de)
				break;
			if (nnp_ddr_entry_occupied(de) &&
			    de->cookie == f->cookie) {
				if (unlikely(nnp_ddr_entry_in_zcam(de))) {
					zcam_slow = true;
				} else {
					u32 aidx = nnp_ddr_flow_age_idx(
						st->age_depth, idx);

					found = true;
					if (likely(aidx < st->age_depth)) {
						u32 gen = READ_ONCE(
							st->age_last_gen[aidx]);

						if (gen != de->age_seen) {
							de->age_seen = gen;
							hit = true;
						}
					}
				}
				break;
			}
			cur_plus1 = READ_ONCE(de->hnext_plus1);
		}
		spin_unlock(bl);
		if (likely(found && !zcam_slow)) {
			if (st->pcpu) {
				this_cpu_inc(st->pcpu->stats_queries);
				if (hit)
					this_cpu_inc(st->pcpu->age_hits);
				else
					this_cpu_inc(st->pcpu->age_misses);
			}
			if (hit)
				flow_stats_update(&f->stats, 0, 1, 0, jiffies,
						  FLOW_ACTION_HW_STATS_DELAYED);
			return 0;
		}
	}

	mutex_lock(&vpriv->base.datapath_lock);
	st->stats_queries++;
	{
		u32 fidx = 0U, aidx = 0U;
		struct nnp_ddr_flow_entry *de =
			nnp_ddr_find_cookie_idx_locked(st, f->cookie, &fidx);

		if (de && nnp_ddr_resolve_age_idx(vpriv, fidx, de, &aidx)) {
			if (vpriv->age_rclr128_mode != 0U && st->age_last_gen) {
				u32 gen = READ_ONCE(st->age_last_gen[aidx]);

				if (gen != de->age_seen) {
					de->age_seen = gen;
					st->age_hits++;
					flow_stats_update(
						&f->stats, 0, 1, 0, jiffies,
						FLOW_ACTION_HW_STATS_DELAYED);
				} else {
					st->age_misses++;
				}
			} else {
				bool used = false;
				int rc = nnp_se_age_read_clear(&vpriv->base,
							       aidx, &used);

				if (!rc) {
					if (used) {
						st->age_hits++;
						flow_stats_update(
							&f->stats, 0, 1, 0,
							jiffies,
							FLOW_ACTION_HW_STATS_DELAYED);
					} else {
						st->age_misses++;
					}
				} else {
					st->smmu_errors++;
				}
			}
			mutex_unlock(&vpriv->base.datapath_lock);
			return 0;
		}
	}
	lg = &vpriv->v2_drv->zcam_ledger;
	for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
		if (lg->flows[i].occupied && lg->flows[i].cookie == f->cookie) {
			rec = &lg->flows[i];
			break;
		}
	}
	if (!rec) {
		mutex_unlock(&vpriv->base.datapath_lock);
		return -ENOENT;
	}

	/*
	 * P0-4 per-flow hardware aging (`SE_PARSER age=1` + `READ_CLEAR`):
	 * Locate the flow's active physical ZCAM cell (tracking Cuckoo moves)
	 * and poll its dedicated 1-bit age entry instead of global ME counters.
	 */
	if (rec->owner_sdt_no < 128U &&
	    vpriv->zcam_sdts[rec->owner_sdt_no].age_en) {
		u8 tid5 = lg->sdt_tid5[rec->owner_sdt_no];
		u8 mask5 = lg->sdt_cell_mask5[rec->owner_sdt_no];
		unsigned int nways = nnp_zcam5120_compute_ways(
			tid5, mask5, rec->key_rw, rec->key_bytes,
			st->stats_ways);
		bool cell_found = false;
		u16 linear_idx = 0U;

		for (i = 0U; i < nways; ++i) {
			const struct nnp_zcam5120_cell *c =
				&lg->cells[st->stats_ways[i].linear_idx];

			if (c->occupied && c->zcam_tid5 == tid5 &&
			    c->key_bytes == rec->key_bytes &&
			    memcmp(c->key_rw, rec->key_rw,
				   rec->key_bytes) == 0) {
				linear_idx = st->stats_ways[i].linear_idx;
				cell_found = true;
				break;
			}
		}
		if (cell_found) {
			bool used = false;
			int rc = nnp_se_age_read_clear(&vpriv->base,
						       (u32)linear_idx, &used);

			if (!rc) {
				if (used) {
					st->age_hits++;
					flow_stats_update(
						&f->stats, 0, 1, 0, jiffies,
						FLOW_ACTION_HW_STATS_DELAYED);
				} else {
					st->age_misses++;
				}
				mutex_unlock(&vpriv->base.datapath_lock);
				return 0;
			}
		}
	}

	{
		u64 me_out = nnp_ft_read_me_out_sop_total(&vpriv->base);
		u64 cpu_pkts = READ_ONCE(vpriv->base.rx_packets_ok) +
			       READ_ONCE(vpriv->base.tx_packets_ok);

		if (!st->stats_primed) {
			st->last_me_out_sop = me_out;
			st->last_cpu_pkts = cpu_pkts;
			st->last_hw_active_jiffies = jiffies;
			st->stats_primed = true;
		} else {
			u64 d_me = (me_out >= st->last_me_out_sop) ?
				   (me_out - st->last_me_out_sop) : 0ULL;
			u64 d_cpu = (cpu_pkts >= st->last_cpu_pkts) ?
				    (cpu_pkts - st->last_cpu_pkts) : 0ULL;

			if (d_me > d_cpu + 16ULL)
				st->last_hw_active_jiffies = jiffies;
			st->last_me_out_sop = me_out;
			st->last_cpu_pkts = cpu_pkts;
		}
		if (time_before_eq(jiffies, st->last_hw_active_jiffies + HZ))
			flow_stats_update(&f->stats, 0, 1, 0, jiffies,
					  FLOW_ACTION_HW_STATS_DELAYED);
	}
	mutex_unlock(&vpriv->base.datapath_lock);
	return 0;
}

static int nnp_ft_block_cb(enum tc_setup_type type, void *type_data,
			   void *cb_priv)
{
	struct nnp_kmod_priv *vpriv = cb_priv;
	struct flow_cls_offload *f = type_data;

	if (!vpriv || !vpriv->v2_ft || !vpriv->v2_drv)
		return -EOPNOTSUPP;
	if (type != TC_SETUP_CLSFLOWER)
		return -EOPNOTSUPP;

	if (f->command == FLOW_CLS_DESTROY)
		return nnp_ft_cls_destroy(vpriv, f);
	if (!vpriv->base.hw_flow_offload_en)
		return -EOPNOTSUPP;

	switch (f->command) {
	case FLOW_CLS_REPLACE: {
		struct flow_rule *rule = flow_cls_offload_flow_rule(f);
		struct flow_match_meta meta;
		struct net_device *idev;
		u8 in_hw_port = 0U;
		bool in_is_companion_lan = false;
		u16 in_dsa_svid = 0U;
		int in_ifindex;
		int mret = -EOPNOTSUPP;

		/* HAL-09 / FG-NNP-WED-17: Mandatory ingress_ifindex verification! */
		if (!rule || !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_META))
			return -EOPNOTSUPP;
		flow_rule_match_meta(rule, &meta);
		if (meta.mask->ingress_ifindex == 0U)
			return -EOPNOTSUPP;
		in_ifindex = (int)(meta.key->ingress_ifindex &
				   meta.mask->ingress_ifindex);
		rcu_read_lock();
		idev = dev_get_by_index_rcu(&init_net, in_ifindex);
		if (idev) {
			mret = nnp_resolve_out_hw_port(&vpriv->base, idev,
						       &in_hw_port);
			if (!mret) {
				in_is_companion_lan = nnp_dev_is_companion_lan(
					&vpriv->base, idev);
				in_dsa_svid = nnp_dev_get_dsa_lan_svid(
					&vpriv->base, idev);
			}
		}
		rcu_read_unlock();
		if (mret)
			return -EOPNOTSUPP;
		return nnp_ft_cls_replace(vpriv, in_ifindex, in_hw_port,
					  in_is_companion_lan, in_dsa_svid, f);
	}
	case FLOW_CLS_STATS:
		return nnp_ft_cls_stats(vpriv, f);
#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
	case FLOW_CLS_STATS_AGGREGATE:
		f->aggregate_stats_supported = true;
		return nnp_stat_groups_collect(vpriv, f->stats_scope.domain);
#endif
	default:
		return -EOPNOTSUPP;
	}
}

static void nnp_tc_rule_del_slot_locked(struct nnp_kmod_priv *vpriv, int slot)
{
	struct nnp_ft_state *st = vpriv->v2_ft;

	if (!st || slot < 0 || slot >= (int)ARRAY_SIZE(st->tc_rules) ||
	    st->tc_rules[slot].kind == NNP_TC_RULE_NONE)
		return;
	if (vpriv->v2_drv && vpriv->v2_drv->fw_loaded) {
		if (st->tc_rules[slot].kind == NNP_TC_RULE_ACL)
			(void)nnp_drv_acl_del(vpriv->v2_drv,
					      &st->tc_rules[slot].u.acl);
		else if (st->tc_rules[slot].kind == NNP_TC_RULE_WIRETAP)
			(void)nnp_drv_wiretap_rule_del(
				vpriv->v2_drv, &st->tc_rules[slot].u.wt);
		else if (st->tc_rules[slot].kind == NNP_TC_RULE_VXLAN)
			(void)nnp_drv_vxlan_tep_del(
				vpriv->v2_drv, &st->tc_rules[slot].u.vxlan);
	}
	if (st->tc_rules[slot].has_plcr) {
		mutex_lock(&st->meta_lock);
		nnp_ft_plcr_release_slot_locked(
			vpriv, st->tc_rules[slot].plcr_slot8, false);
		mutex_unlock(&st->meta_lock);
	}
	st->tc_rules[slot].kind = NNP_TC_RULE_NONE;
	st->tc_rules[slot].has_plcr = 0U;
	st->tc_rules[slot].plcr_slot8 = NNP_PLCR_SLOT_NONE;
	st->tc_rules[slot].plcr_id = 0U;
	if (st->tc_rules_active > 0U)
		st->tc_rules_active--;
}

static int nnp_tc_flower_replace(struct nnp_kmod_priv *vpriv,
				 struct net_device *indev,
				 struct flow_cls_offload *f)
{
	struct flow_rule *rule = flow_cls_offload_flow_rule(f);
	struct flow_dissector *dissector = rule->match.dissector;
	struct nnp_ft_state *st = vpriv->v2_ft;
	const struct flow_action_entry *act;
	u8 in_hw_port = 0U;
	int slot = -1, i, rc = -EOPNOTSUPP;
	bool is_v6 = false, want_wt = false, want_vxlan = false;
	bool has_police = false;
	u32 cir_kbps = 0U, cbs_bytes = 0U;
	u16 plcr_id = 0U;

	if (!st || !vpriv->v2_drv || !vpriv->v2_drv->fw_loaded || !indev)
		return -EOPNOTSUPP;
	if (nnp_match_single_netdev_hw_port(&vpriv->base, indev, &in_hw_port) != 0)
		return -EOPNOTSUPP;

	flow_action_for_each(i, act, &rule->action) {
		switch (act->id) {
		case FLOW_ACTION_MIRRED:
			want_wt = true;
			break;
		case FLOW_ACTION_TUNNEL_DECAP:
			want_vxlan = true;
			break;
		case FLOW_ACTION_POLICE:
			if (act->police.rate_bytes_ps == 0ULL)
				return -EOPNOTSUPP;
			{
				u64 kbps = div_u64(act->police.rate_bytes_ps * 8ULL,
						   1000ULL);
				has_police = true;
				cir_kbps = (u32)clamp_t(u64, kbps, 1ULL,
							10000000ULL);
				cbs_bytes = (u32)min_t(u64, act->police.burst,
						       4U * 1024U * 1024U);
			}
			break;
		case FLOW_ACTION_DROP:
		case FLOW_ACTION_TRAP:
		case FLOW_ACTION_REDIRECT:
			break;
		default:
			return -EOPNOTSUPP;
		}
	}

	mutex_lock(&vpriv->base.datapath_lock);
	for (i = 0; i < (int)ARRAY_SIZE(st->tc_rules); ++i) {
		if (st->tc_rules[i].kind != NNP_TC_RULE_NONE &&
		    st->tc_rules[i].cookie == f->cookie) {
			slot = i;
			break;
		}
		if (st->tc_rules[i].kind == NNP_TC_RULE_NONE && slot < 0)
			slot = i;
	}
	if (slot < 0) {
		mutex_unlock(&vpriv->base.datapath_lock);
		return -ENOSPC;
	}

	if (want_vxlan &&
	    dissector_uses_key(dissector, FLOW_DISSECTOR_KEY_ENC_IPV4_ADDRS) &&
	    dissector_uses_key(dissector, FLOW_DISSECTOR_KEY_ENC_KEYID)) {
		static const unsigned long long vxlan_allowed =
			BIT_ULL(FLOW_DISSECTOR_KEY_CONTROL) |
			BIT_ULL(FLOW_DISSECTOR_KEY_BASIC) |
			BIT_ULL(FLOW_DISSECTOR_KEY_ENC_CONTROL) |
			BIT_ULL(FLOW_DISSECTOR_KEY_ENC_IPV4_ADDRS) |
			BIT_ULL(FLOW_DISSECTOR_KEY_ENC_KEYID) |
			BIT_ULL(FLOW_DISSECTOR_KEY_ENC_PORTS) |
			BIT_ULL(FLOW_DISSECTOR_KEY_ENC_IP);
		struct nnp_vxlan_tep_spec vs;
		struct flow_match_ipv4_addrs ev4;
		struct flow_match_enc_keyid ek;
		u8 out_p = 0U;

		if (dissector->used_keys & ~vxlan_allowed) {
			mutex_unlock(&vpriv->base.datapath_lock);
			return -EOPNOTSUPP;
		}
		memset(&vs, 0, sizeof(vs));
		flow_rule_match_enc_ipv4_addrs(rule, &ev4);
		flow_rule_match_enc_keyid(rule, &ek);
		if (ev4.mask->src != htonl(0xffffffffU) ||
		    ev4.mask->dst != htonl(0xffffffffU) ||
		    (ntohl(ek.mask->keyid) & 0x00ffffffU) != 0x00ffffffU) {
			mutex_unlock(&vpriv->base.datapath_lock);
			return -EOPNOTSUPP;
		}
		vs.remote_vtep_ip = ntohl(ev4.key->src);
		vs.local_vtep_ip = ntohl(ev4.key->dst);
		vs.vni24 = ntohl(ek.key->keyid) & 0x00ffffffU;
		if (dissector_uses_key(dissector, FLOW_DISSECTOR_KEY_ENC_PORTS)) {
			struct flow_match_ports ep;

			flow_rule_match_enc_ports(rule, &ep);
			if (ep.mask->dst != htons(0xffffU)) {
				mutex_unlock(&vpriv->base.datapath_lock);
				return -EOPNOTSUPP;
			}
			vs.udp_dport = ntohs(ep.key->dst);
		}
		flow_action_for_each(i, act, &rule->action) {
			if (act->id == FLOW_ACTION_REDIRECT && act->dev &&
			    nnp_match_single_netdev_hw_port(&vpriv->base, act->dev, &out_p) == 0)
				vs.bridge_dst_port6 = out_p;
		}
		vs.decap_en = true;
		if (st->tc_rules[slot].kind != NNP_TC_RULE_NONE)
			nnp_tc_rule_del_slot_locked(vpriv, slot);
		(void)nnp_drv_set_feature_ports(vpriv->v2_drv,
						BIT_ULL(in_hw_port),
						NNP_FEAT_VXLAN, true);
		rc = nnp_drv_vxlan_tep_upsert(vpriv->v2_drv, &vs, NULL);
		if (!rc) {
			st->tc_rules[slot].u.vxlan = vs;
			st->tc_rules[slot].kind = NNP_TC_RULE_VXLAN;
			st->tc_rules[slot].cookie = f->cookie;
			st->tc_rules_active++;
		}
		mutex_unlock(&vpriv->base.datapath_lock);
		return rc;
	}

	if (want_wt &&
	    dissector_uses_key(dissector, FLOW_DISSECTOR_KEY_IPV4_ADDRS)) {
		static const unsigned long long wt_allowed =
			BIT_ULL(FLOW_DISSECTOR_KEY_CONTROL) |
			BIT_ULL(FLOW_DISSECTOR_KEY_BASIC) |
			BIT_ULL(FLOW_DISSECTOR_KEY_IPV4_ADDRS) |
			BIT_ULL(FLOW_DISSECTOR_KEY_PORTS);
		struct nnp_wiretap_rule_spec ws;
		struct flow_match_ipv4_addrs mv4;

		if (dissector->used_keys & ~wt_allowed) {
			mutex_unlock(&vpriv->base.datapath_lock);
			return -EOPNOTSUPP;
		}
		memset(&ws, 0, sizeof(ws));
		flow_rule_match_ipv4_addrs(rule, &mv4);
		if (mv4.mask->src != 0) {
			mutex_unlock(&vpriv->base.datapath_lock);
			return -EOPNOTSUPP;
		}
		ws.match_ip = ntohl(mv4.key->dst);
		ws.match_mask = ntohl(mv4.mask->dst);
		ws.in_port6 = in_hw_port;
		if (dissector_uses_key(dissector, FLOW_DISSECTOR_KEY_BASIC)) {
			struct flow_match_basic mb;

			flow_rule_match_basic(rule, &mb);
			ws.proto = mb.key->ip_proto;
		}
		if (dissector_uses_key(dissector, FLOW_DISSECTOR_KEY_PORTS)) {
			struct flow_match_ports mp;

			flow_rule_match_ports(rule, &mp);
			if (mp.mask->src != 0 ||
			    (mp.mask->dst != 0 && mp.mask->dst != htons(0xffffU))) {
				mutex_unlock(&vpriv->base.datapath_lock);
				return -EOPNOTSUPP;
			}
			ws.match_dport = ntohs(mp.key->dst);
		}
		ws.mirror_to_cpu = true;
		ws.cpu_queue4 = 0U;
		flow_action_for_each(i, act, &rule->action) {
			u8 mp_out = 0U;

			if (act->id == FLOW_ACTION_MIRRED && act->dev &&
			    nnp_match_single_netdev_hw_port(&vpriv->base, act->dev, &mp_out) == 0) {
				ws.mirror_to_cpu = false;
				ws.mirror_port_or_cpu6 = mp_out;
			}
		}
		if (st->tc_rules[slot].kind != NNP_TC_RULE_NONE)
			nnp_tc_rule_del_slot_locked(vpriv, slot);
		(void)nnp_drv_set_feature_ports(vpriv->v2_drv,
						BIT_ULL(in_hw_port),
						NNP_FEAT_WIRETAP, true);
		rc = nnp_drv_wiretap_rule_upsert(vpriv->v2_drv, &ws);
		if (!rc) {
			st->tc_rules[slot].u.wt = ws;
			st->tc_rules[slot].kind = NNP_TC_RULE_WIRETAP;
			st->tc_rules[slot].cookie = f->cookie;
			st->tc_rules_active++;
		}
		mutex_unlock(&vpriv->base.datapath_lock);
		return rc;
	}

	/* Default: `SDT 14` exact-match hardware `ACL_RULE` (DROP / TRAP / REDIRECT / POLICE) */
	if (dissector_uses_key(dissector, FLOW_DISSECTOR_KEY_IPV4_ADDRS) ||
	    dissector_uses_key(dissector, FLOW_DISSECTOR_KEY_IPV6_ADDRS)) {
		static const unsigned long long acl_allowed =
			BIT_ULL(FLOW_DISSECTOR_KEY_CONTROL) |
			BIT_ULL(FLOW_DISSECTOR_KEY_BASIC) |
			BIT_ULL(FLOW_DISSECTOR_KEY_IPV4_ADDRS) |
			BIT_ULL(FLOW_DISSECTOR_KEY_IPV6_ADDRS) |
			BIT_ULL(FLOW_DISSECTOR_KEY_PORTS);
		struct nnp_acl_rule_spec as;
		bool act_ok = false;

		if (dissector->used_keys & ~acl_allowed) {
			mutex_unlock(&vpriv->base.datapath_lock);
			return -EOPNOTSUPP;
		}
		is_v6 = dissector_uses_key(dissector,
					   FLOW_DISSECTOR_KEY_IPV6_ADDRS);
		memset(&as, 0, sizeof(as));
		as.is_ipv6 = is_v6;
		as.in_port6 = in_hw_port;
		if (!dissector_uses_key(dissector, FLOW_DISSECTOR_KEY_BASIC)) {
			mutex_unlock(&vpriv->base.datapath_lock);
			return -EOPNOTSUPP;
		}
		{
			struct flow_match_basic mb;

			flow_rule_match_basic(rule, &mb);
			if (mb.mask->ip_proto != 0xffU) {
				mutex_unlock(&vpriv->base.datapath_lock);
				return -EOPNOTSUPP;
			}
			as.proto = mb.key->ip_proto;
		}
		if (!is_v6) {
			struct flow_match_ipv4_addrs mv4;

			flow_rule_match_ipv4_addrs(rule, &mv4);
			if (mv4.mask->src != htonl(0xffffffffU) ||
			    mv4.mask->dst != htonl(0xffffffffU)) {
				mutex_unlock(&vpriv->base.datapath_lock);
				return -EOPNOTSUPP;
			}
			as.v4_sip = ntohl(mv4.key->src);
			as.v4_dip = ntohl(mv4.key->dst);
		} else {
			struct flow_match_ipv6_addrs mv6;
			unsigned int k;

			flow_rule_match_ipv6_addrs(rule, &mv6);
			for (k = 0U; k < 4U; ++k) {
				if (mv6.mask->src.s6_addr32[k] != htonl(0xffffffffU) ||
				    mv6.mask->dst.s6_addr32[k] != htonl(0xffffffffU)) {
					mutex_unlock(&vpriv->base.datapath_lock);
					return -EOPNOTSUPP;
				}
				as.v6_sip[k] = ntohl(mv6.key->src.s6_addr32[k]);
				as.v6_dip[k] = ntohl(mv6.key->dst.s6_addr32[k]);
			}
		}
		if (dissector_uses_key(dissector, FLOW_DISSECTOR_KEY_PORTS)) {
			struct flow_match_ports mp;

			flow_rule_match_ports(rule, &mp);
			if (mp.mask->src != htons(0xffffU) ||
			    mp.mask->dst != htons(0xffffU)) {
				mutex_unlock(&vpriv->base.datapath_lock);
				return -EOPNOTSUPP;
			}
			as.sport = ntohs(mp.key->src);
			as.dport = ntohs(mp.key->dst);
		}
		flow_action_for_each(i, act, &rule->action) {
			u8 rp = 0U;

			switch (act->id) {
			case FLOW_ACTION_DROP:
				as.action = NNP_ACL_ACT_DROP;
				as.drop_reason4 = 2U;
				act_ok = true;
				break;
			case FLOW_ACTION_TRAP:
				as.action = NNP_ACL_ACT_PUNT_CPU;
				as.cpu_queue4 = 0U;
				act_ok = true;
				break;
			case FLOW_ACTION_REDIRECT:
				if (act->dev &&
				    nnp_match_single_netdev_hw_port(&vpriv->base, act->dev,
						       &rp) == 0) {
					as.action = NNP_ACL_ACT_REDIRECT_PORT;
					as.redirect_port6 = rp;
					act_ok = true;
				} else {
					mutex_unlock(&vpriv->base.datapath_lock);
					return -EOPNOTSUPP;
				}
				break;
			case FLOW_ACTION_POLICE:
				act_ok = true;
				break;
			default:
				mutex_unlock(&vpriv->base.datapath_lock);
				return -EOPNOTSUPP;
			}
		}
		if (!act_ok) {
			mutex_unlock(&vpriv->base.datapath_lock);
			return -EOPNOTSUPP;
		}
		if (st->tc_rules[slot].kind != NNP_TC_RULE_NONE)
			nnp_tc_rule_del_slot_locked(vpriv, slot);
		{
			u8 tc_pslot = NNP_PLCR_SLOT_NONE;

			if (has_police) {
				mutex_lock(&st->meta_lock);
				plcr_id = nnp_ft_plcr_acquire_locked(
					vpriv, cir_kbps, cbs_bytes, &tc_pslot);
				mutex_unlock(&st->meta_lock);
				if (!plcr_id) {
					mutex_unlock(&vpriv->base.datapath_lock);
					return -ENOSPC;
				}
				as.enable_plcr = true;
				as.plcr_meter12 = plcr_id;
			}
			(void)nnp_drv_set_feature_ports(vpriv->v2_drv,
							BIT_ULL(in_hw_port),
							NNP_FEAT_DDOS_ACL, true);
			rc = nnp_drv_acl_upsert(vpriv->v2_drv, &as);
			if (!rc) {
				st->tc_rules[slot].u.acl = as;
				st->tc_rules[slot].kind = NNP_TC_RULE_ACL;
				st->tc_rules[slot].cookie = f->cookie;
				st->tc_rules[slot].has_plcr = plcr_id ? 1U : 0U;
				st->tc_rules[slot].plcr_slot8 = tc_pslot;
				st->tc_rules[slot].plcr_id = plcr_id;
				st->tc_rules_active++;
			} else if (plcr_id) {
				mutex_lock(&st->meta_lock);
				nnp_ft_plcr_release_slot_locked(
					vpriv, tc_pslot, false);
				mutex_unlock(&st->meta_lock);
			}
		}
	}
	mutex_unlock(&vpriv->base.datapath_lock);
	return rc;
}

static int nnp_tc_flower_destroy(struct nnp_kmod_priv *vpriv,
				 struct flow_cls_offload *f)
{
	struct nnp_ft_state *st = vpriv->v2_ft;
	unsigned int i;
	int rc = 0;

	if (!st)
		return 0;
	mutex_lock(&vpriv->base.datapath_lock);
	for (i = 0U; i < ARRAY_SIZE(st->tc_rules); ++i) {
		if (st->tc_rules[i].kind == NNP_TC_RULE_NONE ||
		    st->tc_rules[i].cookie != f->cookie)
			continue;
		if (vpriv->v2_drv && vpriv->v2_drv->fw_loaded) {
			if (st->tc_rules[i].kind == NNP_TC_RULE_ACL)
				rc = nnp_drv_acl_del(vpriv->v2_drv,
						     &st->tc_rules[i].u.acl);
			else if (st->tc_rules[i].kind == NNP_TC_RULE_WIRETAP)
				rc = nnp_drv_wiretap_rule_del(
					vpriv->v2_drv, &st->tc_rules[i].u.wt);
			else if (st->tc_rules[i].kind == NNP_TC_RULE_VXLAN)
				rc = nnp_drv_vxlan_tep_del(
					vpriv->v2_drv,
					&st->tc_rules[i].u.vxlan);
		}
		if (st->tc_rules[i].has_plcr) {
			mutex_lock(&st->meta_lock);
			nnp_ft_plcr_release_slot_locked(
				vpriv, st->tc_rules[i].plcr_slot8, false);
			mutex_unlock(&st->meta_lock);
		}
		st->tc_rules[i].kind = NNP_TC_RULE_NONE;
		st->tc_rules[i].has_plcr = 0U;
		st->tc_rules[i].plcr_slot8 = NNP_PLCR_SLOT_NONE;
		if (st->tc_rules_active > 0U)
			st->tc_rules_active--;
		break;
	}
	mutex_unlock(&vpriv->base.datapath_lock);
	return rc;
}

static int nnp_tc_cls_block_cb(enum tc_setup_type type, void *type_data,
			       void *cb_priv)
{
	struct net_device *dev = cb_priv;
	struct nnp_netdev_priv *np = dev ? netdev_priv(dev) : NULL;
	struct nnp_priv *priv = np ? np->core : NULL;
	struct nnp_kmod_priv *vpriv = priv ? nnp_from_base(priv) : NULL;
	struct flow_cls_offload *f = type_data;

	if (!vpriv || !vpriv->v2_ft || type != TC_SETUP_CLSFLOWER || !f)
		return -EOPNOTSUPP;
	switch (f->command) {
	case FLOW_CLS_REPLACE:
		return nnp_tc_flower_replace(vpriv, dev, f);
	case FLOW_CLS_DESTROY:
		return nnp_tc_flower_destroy(vpriv, f);
	default:
		return -EOPNOTSUPP;
	}
}

int nnp_flow_offload_setup_ft(struct nnp_priv *priv, void *type_data)
{
	struct nnp_kmod_priv *vpriv = priv ? nnp_from_base(priv) : NULL;
	struct flow_block_offload *f = type_data;
	struct flow_block_cb *block_cb;

	if (!vpriv || !vpriv->v2_ft || !f)
		return -EOPNOTSUPP;

	/*
	 * Share a single block_cb per `f->block` across all NPU netdevs
	 * (lan1..lan5/pon/lan-cpu0) so `nf_flow_table` never invokes REPLACE/
	 * STATS/DESTROY multiple times per flow, while distinct `f->block`
	 * instances (such as `fw4` dry-run probe & atomic reload) still bind
	 * concurrently.
	 */
	switch (f->command) {
	case FLOW_BLOCK_BIND:
		block_cb = flow_block_cb_lookup(f->block, nnp_ft_block_cb,
						vpriv->v2_ft);
		if (block_cb) {
			flow_block_cb_incref(block_cb);
			return 0;
		}
		block_cb = flow_block_cb_alloc(nnp_ft_block_cb, vpriv->v2_ft,
					       vpriv, NULL);
		if (IS_ERR(block_cb))
			return PTR_ERR(block_cb);
		flow_block_cb_incref(block_cb);
		flow_block_cb_add(block_cb, f);
		list_add_tail(&block_cb->driver_list,
			      &vpriv->v2_ft->block_cb_list);
		return 0;
	case FLOW_BLOCK_UNBIND:
		block_cb = flow_block_cb_lookup(f->block, nnp_ft_block_cb,
						vpriv->v2_ft);
		if (!block_cb)
			return -ENOENT;
		if (!flow_block_cb_decref(block_cb)) {
			flow_block_cb_remove(block_cb, f);
			list_del(&block_cb->driver_list);
		}
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

/* Shared exported symbol for `nnp_netdev_ops` & `nnp_pon_netdev_ops` */
int nnp_ndo_setup_tc(struct net_device *dev, enum tc_setup_type type,
		      void *type_data)
{
	struct nnp_netdev_priv *np = netdev_priv(dev);
	struct nnp_priv *priv = np ? np->core : NULL;
	struct nnp_kmod_priv *vpriv = priv ? nnp_from_base(priv) : NULL;
	struct flow_block_offload *f = type_data;
	struct flow_block_cb *block_cb;

	if (!vpriv || !vpriv->v2_ft || !f)
		return -EOPNOTSUPP;
	if (type == TC_SETUP_BLOCK) {
		if (f->binder_type != FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS)
			return -EOPNOTSUPP;
		switch (f->command) {
		case FLOW_BLOCK_BIND:
			block_cb = flow_block_cb_lookup(f->block,
							nnp_tc_cls_block_cb,
							dev);
			if (block_cb) {
				flow_block_cb_incref(block_cb);
				return 0;
			}
			block_cb = flow_block_cb_alloc(nnp_tc_cls_block_cb,
						       dev, dev, NULL);
			if (IS_ERR(block_cb))
				return PTR_ERR(block_cb);
			flow_block_cb_incref(block_cb);
			flow_block_cb_add(block_cb, f);
			list_add_tail(&block_cb->driver_list,
				      &vpriv->v2_ft->block_cb_list);
			return 0;
		case FLOW_BLOCK_UNBIND:
			block_cb = flow_block_cb_lookup(f->block,
							nnp_tc_cls_block_cb,
							dev);
			if (!block_cb)
				return -ENOENT;
			if (!flow_block_cb_decref(block_cb)) {
				flow_block_cb_remove(block_cb, f);
				list_del(&block_cb->driver_list);
			}
			return 0;
		default:
			return -EOPNOTSUPP;
		}
	}
	if (type != TC_SETUP_FT)
		return -EOPNOTSUPP;
	return nnp_flow_offload_setup_ft(priv, type_data);
}

static bool nnp_nh_matches_port_mask(const struct nnp_driver *drv,
				     u16 nh_idx9, u64 hw_port_mask)
{
	const struct nnp_nh_slot *nhs;

	if (!drv || nh_idx9 == 0U || nh_idx9 > NNP_MAX_NH_INDEX)
		return false;
	nhs = &drv->zcam_ledger.nh_slots[nh_idx9];
	return nhs->valid && nhs->spec.dst_port6 < 64U &&
	       (hw_port_mask & BIT_ULL(nhs->spec.dst_port6)) != 0ULL;
}

/* Bidirectional port-mask flush (caller holds `vpriv->base.datapath_lock`). */
u32 nnp_flow_offload_flush_port_mask_bidir_locked(struct nnp_kmod_priv *vpriv,
						  u64 hw_port_mask)
{
	struct nnp_ft_state *st;
	struct nnp_driver *drv;
	u32 flushed = 0U, i;

	if (!vpriv || hw_port_mask == 0ULL)
		return 0U;
	st = vpriv->v2_ft;
	drv = vpriv->v2_drv;
	if (!st || !drv)
		return 0U;

	down_write(&st->topology_rwsem);
	if (st->ddr_enabled && (st->ddr_active + st->zcam_victim_active) > 0U) {
		u32 hw = READ_ONCE(st->ddr_high_water);

		for (i = 0U; i < hw; ++i) {
			struct nnp_ddr_flow_entry *e = nnp_ddr_entry_at(st, i);

			if (nnp_ddr_entry_occupied(e) &&
			    !(e->flags8 & NNP_DDR_F_EXT_OWNED) &&
			    ((e->in_port < 64U &&
			      (hw_port_mask & BIT_ULL(e->in_port)) != 0ULL) ||
			     (e->out_port < 64U &&
			      (hw_port_mask & BIT_ULL(e->out_port)) != 0ULL))) {
				u64 c = e->cookie;

				if (nnp_ddr_v4_del_and_unbind_locked(
					    vpriv, c, true) == 0) {
					nnp_ft_stale_push(st, c);
					flushed++;
				}
			}
		}
	}
	for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
		const struct nnp_flow_record *fr = &drv->zcam_ledger.flows[i];

		if (fr->occupied &&
		    ((fr->in_port < 64U &&
		      (hw_port_mask & BIT_ULL(fr->in_port)) != 0ULL) ||
		     (fr->out_port < 64U &&
		      (hw_port_mask & BIT_ULL(fr->out_port)) != 0ULL))) {
			u64 c = fr->cookie;

			if (nnp_zcam_flow_del_and_unbind_locked(
				    vpriv, c, true) == 0) {
				nnp_ft_stale_push(st, c);
				flushed++;
			}
		}
	}
	for (i = 0U; i < ARRAY_SIZE(st->tnl_4in6_flows); ++i) {
		if (!st->tnl_4in6_flows[i].active)
			continue;
		if ((st->tnl_4in6_flows[i].in_port < 64U &&
		     (hw_port_mask &
		      BIT_ULL(st->tnl_4in6_flows[i].in_port)) != 0ULL) ||
		    nnp_nh_matches_port_mask(drv,
					     st->tnl_4in6_flows[i].nh_idx9,
					     hw_port_mask)) {
			u64 c = st->tnl_4in6_flows[i].cookie;

			if (nnp_ft_4in6_flow_del_locked(vpriv, c, false) == 0) {
				nnp_ft_stale_push(st, c);
				flushed++;
			}
		}
	}
	if (flushed > 0U)
		st->port_flushes++;
	up_write(&st->topology_rwsem);
	return flushed;
}

/* Shared exported symbol called by `nnp_xmac.o`, `nnp_pon_dev.o`, and netdev stop */
void nnp_flow_offload_flush_port(struct nnp_priv *priv, u8 hw_port)
{
	struct nnp_kmod_priv *vpriv;
	u64 pmask;
	u32 flushed;

	if (!priv || hw_port == 0U || hw_port >= 64U)
		return;
	vpriv = nnp_from_base(priv);
	if (!vpriv->v2_ft || !vpriv->v2_drv)
		return;

	pmask = BIT_ULL(hw_port);
	mutex_lock(&priv->datapath_lock);
	flushed = nnp_flow_offload_flush_port_mask_bidir_locked(vpriv, pmask);
	flushed += nnp_xlate_offload_flush_ports_mask_count_locked(vpriv, pmask);
	nnp_coord_record_inval_stats(vpriv, flushed);
	mutex_unlock(&priv->datapath_lock);
}

static inline void nnp_ft_key_rw16_decode_v4(const u8 key_rw16[16],
					     u32 *out_sip, u32 *out_dip,
					     u16 *out_sport, u16 *out_dport)
{
	*out_sip = get_unaligned_le32(&key_rw16[12]);
	*out_dip = get_unaligned_le32(&key_rw16[8]);
	*out_dport = get_unaligned_le16(&key_rw16[4]);
	*out_sport = get_unaligned_le16(&key_rw16[6]);
}

static inline void nnp_ft_key_rw40_decode_v6(const u8 key_rw40[40],
					     u32 out_sip6[4], u32 out_dip6[4])
{
	out_sip6[0] = get_unaligned_le32(&key_rw40[36]);
	out_sip6[1] = get_unaligned_le32(&key_rw40[32]);
	out_sip6[2] = get_unaligned_le32(&key_rw40[28]);
	out_sip6[3] = get_unaligned_le32(&key_rw40[24]);
	out_dip6[0] = get_unaligned_le32(&key_rw40[20]);
	out_dip6[1] = get_unaligned_le32(&key_rw40[16]);
	out_dip6[2] = get_unaligned_le32(&key_rw40[12]);
	out_dip6[3] = get_unaligned_le32(&key_rw40[8]);
}

static noinline bool nnp_ft_ddr_decode_v4_key(const struct nnp_kmod_priv *vpriv,
					      const struct nnp_ft_state *st,
					      const struct nnp_ddr_flow_entry *e,
					      u32 *out_sip, u32 *out_dip,
					      u16 *out_sport, u16 *out_dport)
{
	u8 key_rw16[16];

	if (!e || e->sdt_no != NNP_SDT2_IPV4_FLOW_SDT_NO)
		return false;
	if (nnp_ddr_entry_in_zcam(e)) {
		if (!st->zcam_victim_keys ||
		    e->ddr_bucket16 >= st->zcam_victim_cap)
			return false;
		memcpy(key_rw16, st->zcam_victim_keys[e->ddr_bucket16], 16U);
	} else {
		u8 hdr_key[17];
		u32 glob, k;

		if (!vpriv->base.se_hash_mem)
			return false;
		glob = (u32)nnp_ddr_entry_way(e) * NNP_DDR_WAY_BUCKETS +
		       e->ddr_bucket16;
		memcpy_fromio(hdr_key,
			      vpriv->base.se_hash_mem + ((size_t)glob << 6),
			      sizeof(hdr_key));
		if ((hdr_key[0] & BIT(7)) == 0U)
			return false;
		for (k = 0U; k < 16U; ++k)
			key_rw16[k] = hdr_key[16U - k];
	}
	nnp_ft_key_rw16_decode_v4(key_rw16, out_sip, out_dip, out_sport,
				  out_dport);
	return true;
}

static noinline bool nnp_ft_ddr_decode_v6_key(const struct nnp_kmod_priv *vpriv,
					      const struct nnp_ft_state *st,
					      const struct nnp_ddr_flow_entry *e,
					      u32 out_sip6[4], u32 out_dip6[4])
{
	u8 key_rw40[40];

	if (!e || e->sdt_no != NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO)
		return false;
	if (nnp_ddr_entry_in_zcam(e)) {
		if (!st->zcam_victim_keys ||
		    e->ddr_bucket16 >= st->zcam_victim_cap)
			return false;
		memcpy(key_rw40, st->zcam_victim_keys[e->ddr_bucket16], 40U);
	} else {
		u8 hdr_key[41];
		u32 glob, k;

		if (!vpriv->base.se_hash_mem)
			return false;
		glob = (u32)nnp_ddr_entry_way(e) * NNP_DDR_WAY_BUCKETS +
		       e->ddr_bucket16;
		memcpy_fromio(hdr_key,
			      vpriv->base.se_hash_mem + ((size_t)glob << 6),
			      sizeof(hdr_key));
		if ((hdr_key[0] & BIT(7)) == 0U)
			return false;
		for (k = 0U; k < 40U; ++k)
			key_rw40[k] = hdr_key[40U - k];
	}
	nnp_ft_key_rw40_decode_v6(key_rw40, out_sip6, out_dip6);
	return true;
}

static bool nnp_ft_is_tun_conflict_v4(const struct nnp_kmod_priv *vpriv,
				      const struct nnp_driver *drv,
				      u32 sip, u32 dip, u16 sport, u16 dport)
{
	u8 bucket6 = 0U;

	if (drv->fakeip_rss_configured > 0U &&
	    nnp_fakeip_match_and_bucket6(sip, dip, sport, dport, &bucket6))
		return true;
	return nnp_ctl_tun_v2_is_fakeip_v4(vpriv, htonl(sip)) ||
	       nnp_ctl_tun_v2_is_fakeip_v4(vpriv, htonl(dip));
}

static bool nnp_ft_is_tun_conflict_v6(const struct nnp_kmod_priv *vpriv,
				      const u32 sip6[4], const u32 dip6[4])
{
	struct in6_addr s6, d6;
	u32 k;

	for (k = 0U; k < 4U; ++k) {
		s6.s6_addr32[k] = htonl(sip6[k]);
		d6.s6_addr32[k] = htonl(dip6[k]);
	}
	return nnp_ctl_tun_v2_is_fakeip_v6(vpriv, &s6) ||
	       nnp_ctl_tun_v2_is_fakeip_v6(vpriv, &d6);
}

/* Caller holds `vpriv->base.datapath_lock`. */
u32 nnp_flow_offload_flush_ip4_locked(struct nnp_kmod_priv *vpriv, u32 ip4_h)
{
	struct nnp_ft_state *st;
	struct nnp_driver *drv;
	u32 flushed = 0U, i;

	if (!vpriv || ip4_h == 0U)
		return 0U;
	st = vpriv->v2_ft;
	drv = vpriv->v2_drv;
	if (!st || !drv)
		return 0U;

	down_write(&st->topology_rwsem);
	if (st->ddr_enabled &&
	    (READ_ONCE(st->ddr_active) + READ_ONCE(st->zcam_victim_active)) > 0U) {
		u32 hw = READ_ONCE(st->ddr_high_water);

		for (i = 0U; i < hw; ++i) {
			struct nnp_ddr_flow_entry *e = nnp_ddr_entry_at(st, i);
			u32 sip = 0U, dip = 0U;
			u16 sport = 0U, dport = 0U;

			if (!nnp_ddr_entry_occupied(e) ||
			    (e->flags8 & NNP_DDR_F_EXT_OWNED) ||
			    e->sdt_no != NNP_SDT2_IPV4_FLOW_SDT_NO)
				continue;
			if (!nnp_ft_ddr_decode_v4_key(vpriv, st, e, &sip, &dip,
						      &sport, &dport))
				continue;
			if (sip == ip4_h || dip == ip4_h) {
				u64 c = e->cookie;

				if (nnp_ddr_v4_del_and_unbind_locked(
					    vpriv, c, true) == 0) {
					nnp_ft_stale_push(st, c);
					flushed++;
				}
			}
		}
	}
	for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
		const struct nnp_flow_record *fr = &drv->zcam_ledger.flows[i];
		u32 sip = 0U, dip = 0U;
		u16 sport = 0U, dport = 0U;

		if (!fr->occupied ||
		    fr->owner_sdt_no != NNP_SDT2_IPV4_FLOW_SDT_NO ||
		    fr->key_bytes != 16U)
			continue;
		nnp_ft_key_rw16_decode_v4(fr->key_rw, &sip, &dip, &sport,
					  &dport);
		if (sip == ip4_h || dip == ip4_h) {
			u64 c = fr->cookie;

			if (nnp_zcam_flow_del_and_unbind_locked(
				    vpriv, c, true) == 0) {
				nnp_ft_stale_push(st, c);
				flushed++;
			}
		}
	}
	for (i = 0U; i < ARRAY_SIZE(st->tnl_4in6_flows); ++i) {
		if (!st->tnl_4in6_flows[i].active)
			continue;
		if (st->tnl_4in6_flows[i].sip == ip4_h ||
		    st->tnl_4in6_flows[i].dip == ip4_h) {
			u64 c = st->tnl_4in6_flows[i].cookie;

			if (nnp_ft_4in6_flow_del_locked(vpriv, c, false) == 0) {
				nnp_ft_stale_push(st, c);
				flushed++;
			}
		}
	}
	up_write(&st->topology_rwsem);
	return flushed;
}

/* Caller holds `vpriv->base.datapath_lock`. */
u32 nnp_flow_offload_flush_ip6_locked(struct nnp_kmod_priv *vpriv,
				      const u32 ip6_h[4])
{
	struct nnp_ft_state *st;
	struct nnp_driver *drv;
	u32 flushed = 0U, i;

	if (!vpriv || !ip6_h)
		return 0U;
	st = vpriv->v2_ft;
	drv = vpriv->v2_drv;
	if (!st || !drv)
		return 0U;

	down_write(&st->topology_rwsem);
	if (st->ddr_enabled &&
	    (READ_ONCE(st->ddr_active) + READ_ONCE(st->zcam_victim_active)) > 0U) {
		u32 hw = READ_ONCE(st->ddr_high_water);

		for (i = 0U; i < hw; ++i) {
			struct nnp_ddr_flow_entry *e = nnp_ddr_entry_at(st, i);
			u32 sip6[4], dip6[4];

			if (!nnp_ddr_entry_occupied(e) ||
			    (e->flags8 & NNP_DDR_F_EXT_OWNED) ||
			    e->sdt_no != NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO)
				continue;
			if (!nnp_ft_ddr_decode_v6_key(vpriv, st, e, sip6, dip6))
				continue;
			if (memcmp(sip6, ip6_h, 16U) == 0 ||
			    memcmp(dip6, ip6_h, 16U) == 0) {
				u64 c = e->cookie;

				if (nnp_ddr_v4_del_and_unbind_locked(
					    vpriv, c, true) == 0) {
					nnp_ft_stale_push(st, c);
					flushed++;
				}
			}
		}
	}
	for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
		const struct nnp_flow_record *fr = &drv->zcam_ledger.flows[i];
		u32 sip6[4], dip6[4];

		if (!fr->occupied ||
		    fr->owner_sdt_no != NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO ||
		    fr->key_bytes != 40U)
			continue;
		nnp_ft_key_rw40_decode_v6(fr->key_rw, sip6, dip6);
		if (memcmp(sip6, ip6_h, 16U) == 0 ||
		    memcmp(dip6, ip6_h, 16U) == 0) {
			u64 c = fr->cookie;

			if (nnp_zcam_flow_del_and_unbind_locked(
				    vpriv, c, true) == 0) {
				nnp_ft_stale_push(st, c);
				flushed++;
			}
		}
	}
	for (i = 0U; i < ARRAY_SIZE(st->tnl_4in6_flows); ++i) {
		u8 pid;

		if (!st->tnl_4in6_flows[i].active)
			continue;
		pid = st->tnl_4in6_flows[i].peer_id6;
		if (pid < ARRAY_SIZE(st->tnl_4in6_peers) &&
		    st->tnl_4in6_peers[pid].active &&
		    (memcmp(st->tnl_4in6_peers[pid].src6, ip6_h, 16U) == 0 ||
		     memcmp(st->tnl_4in6_peers[pid].dst6, ip6_h, 16U) == 0)) {
			u64 c = st->tnl_4in6_flows[i].cookie;

			if (nnp_ft_4in6_flow_del_locked(vpriv, c, false) == 0) {
				nnp_ft_stale_push(st, c);
				flushed++;
			}
		}
	}
	up_write(&st->topology_rwsem);
	return flushed;
}

/* Caller holds `vpriv->base.datapath_lock`. */
u32 nnp_flow_offload_evict_tun_conflicts_locked(struct nnp_kmod_priv *vpriv)
{
	struct nnp_ft_state *st;
	struct nnp_driver *drv;
	u32 evicted = 0U, i;

	if (!vpriv)
		return 0U;
	st = vpriv->v2_ft;
	drv = vpriv->v2_drv;
	if (!st || !drv || !drv->fw_loaded)
		return 0U;

	down_write(&st->topology_rwsem);
	if (st->ddr_enabled &&
	    (READ_ONCE(st->ddr_active) + READ_ONCE(st->zcam_victim_active)) > 0U) {
		u32 hw = READ_ONCE(st->ddr_high_water);

		for (i = 0U; i < hw; ++i) {
			struct nnp_ddr_flow_entry *e = nnp_ddr_entry_at(st, i);
			bool hit = false;

			if (!nnp_ddr_entry_occupied(e) ||
			    (e->flags8 & NNP_DDR_F_EXT_OWNED))
				continue;
			if (e->sdt_no == NNP_SDT2_IPV4_FLOW_SDT_NO) {
				u32 sip = 0U, dip = 0U;
				u16 sport = 0U, dport = 0U;

				if (nnp_ft_ddr_decode_v4_key(vpriv, st, e,
							     &sip, &dip,
							     &sport, &dport) &&
				    nnp_ft_is_tun_conflict_v4(vpriv, drv, sip,
							      dip, sport,
							      dport))
					hit = true;
			} else if (e->sdt_no == NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO) {
				u32 sip6[4], dip6[4];

				if (nnp_ft_ddr_decode_v6_key(vpriv, st, e,
							     sip6, dip6) &&
				    nnp_ft_is_tun_conflict_v6(vpriv, sip6,
							      dip6))
					hit = true;
			}
			if (hit) {
				u64 c = e->cookie;

				if (nnp_ddr_v4_del_and_unbind_locked(
					    vpriv, c, true) == 0) {
					nnp_ft_stale_push(st, c);
					evicted++;
				}
			}
		}
	}
	for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
		const struct nnp_flow_record *fr = &drv->zcam_ledger.flows[i];
		bool hit = false;

		if (!fr->occupied)
			continue;
		if (fr->owner_sdt_no == NNP_SDT2_IPV4_FLOW_SDT_NO &&
		    fr->key_bytes == 16U) {
			u32 sip = 0U, dip = 0U;
			u16 sport = 0U, dport = 0U;

			nnp_ft_key_rw16_decode_v4(fr->key_rw, &sip, &dip,
						  &sport, &dport);
			hit = nnp_ft_is_tun_conflict_v4(vpriv, drv, sip, dip,
							sport, dport);
		} else if (fr->owner_sdt_no == NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO &&
			   fr->key_bytes == 40U) {
			u32 sip6[4], dip6[4];

			nnp_ft_key_rw40_decode_v6(fr->key_rw, sip6, dip6);
			hit = nnp_ft_is_tun_conflict_v6(vpriv, sip6, dip6);
		}
		if (hit) {
			u64 c = fr->cookie;

			if (nnp_zcam_flow_del_and_unbind_locked(
				    vpriv, c, true) == 0) {
				nnp_ft_stale_push(st, c);
				evicted++;
			}
		}
	}
	for (i = 0U; i < ARRAY_SIZE(st->tnl_4in6_flows); ++i) {
		u32 sip, dip;

		if (!st->tnl_4in6_flows[i].active)
			continue;
		sip = st->tnl_4in6_flows[i].sip;
		dip = st->tnl_4in6_flows[i].dip;
		if (nnp_ft_is_tun_conflict_v4(vpriv, drv, sip, dip,
					      st->tnl_4in6_flows[i].sport,
					      st->tnl_4in6_flows[i].dport)) {
			u64 c = st->tnl_4in6_flows[i].cookie;

			if (nnp_ft_4in6_flow_del_locked(vpriv, c, false) == 0) {
				nnp_ft_stale_push(st, c);
				evicted++;
			}
		}
	}
	up_write(&st->topology_rwsem);
	return evicted;
}

/*
 * Pure RAM-shadow single-flow lookup for `NNP_IOC_PIPELINE_QUERY(OP=TRACE)`.
 * Caller holds `vpriv->base.datapath_lock` + `down_read(&st->topology_rwsem)`.
 * Performs 0 MMIO reads and covers 4in6, SE-DDR 4-Bulk, and ZCAM flows.
 */
/*
 * Isolated noinline IPv6 SE-DDR / ZCAM trace helpers to keep per-function
 * stack frames well under 512 bytes while using exact hardware key compilers.
 */
static noinline bool nnp_ft_trace_lookup_v6_sdt3_locked(
	const struct nnp_kmod_priv *vpriv, u8 in_port, u8 proto, u16 in_vid12,
	const u32 sip6[4], const u32 dip6[4], u16 sport, u16 dport,
	u8 *out_sdt_no, bool *out_in_ddr, u32 *out_slot, u16 *out_nh_idx9,
	u8 *out_port, u8 *out_qid)
{
	const struct nnp_ft_state *st = vpriv->v2_ft;
	const struct nnp_driver *drv = vpriv->v2_drv;
	struct nnp_ipv6_exact40_spec spec;
	struct nnp_sdt3_ipv6_exact_flow_val val_le;
	u8 key_rw40[40];
	u32 i;

	if (!sip6 || !dip6 || (proto != 6U && proto != 17U))
		return false;

	memset(&spec, 0, sizeof(spec));
	for (i = 0U; i < 4U; ++i) {
		spec.sip[i] = sip6[i];
		spec.dip[i] = dip6[i];
	}
	spec.sport = sport;
	spec.dport = dport;
	spec.next_hdr = proto;
	spec.in_hoplimit = 64U;
	spec.ingress_vid = in_vid12 & 0x0fffU;
	spec.dst_port6 = 1U;
	if (nnp_compile_sdt3_ipv6_exact40(&spec, drv->zcam_ledger.active_gen4,
					  drv->zcam_ledger.now_epoch16,
					  key_rw40, &val_le) != 0)
		return false;

	/* 1. ZCAM exact match against compiled hardware key_rw40 */
	for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
		const struct nnp_flow_record *fr = &drv->zcam_ledger.flows[i];

		if (!fr->occupied ||
		    fr->owner_sdt_no != NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO ||
		    fr->key_bytes != 40U)
			continue;
		if (in_port != 0U && fr->in_port != in_port)
			continue;
		if (memcmp(fr->key_rw, key_rw40, 40U) == 0) {
			if (out_sdt_no)
				*out_sdt_no = NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO;
			if (out_in_ddr)
				*out_in_ddr = false;
			if (out_slot)
				*out_slot = i;
			if (out_nh_idx9)
				*out_nh_idx9 = fr->nh_idx9;
			if (out_port)
				*out_port = fr->out_port;
			if (out_qid)
				*out_qid = 0U;
			return true;
		}
	}

	/* 2. SE-DDR 4-Bulk exact 40B reversed key verification (0 MMIO regs) */
	if (st->ddr_enabled && READ_ONCE(st->ddr_sdt_active[1]) > 0U &&
	    vpriv->base.se_hash_mem) {
		u8 w;

		for (w = 0U; w < NNP_DDR_WAYS; ++w) {
			u32 bw = nnp_ddr_way_bucket_sdt(
				st, NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO,
				key_rw40, 40U, w);
			u32 glob = (u32)w * NNP_DDR_WAY_BUCKETS + bw;
			s32 idx = nnp_ddr_owner_get(st, glob);

			if (idx >= 0) {
				const struct nnp_ddr_flow_entry *e =
					nnp_ddr_entry_at(st, (u32)idx);
				u8 hdr_key[41];
				bool key_ok = true;
				u32 k;

				if (!e || !nnp_ddr_entry_occupied(e) ||
				    e->sdt_no != NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO ||
				    (in_port != 0U && e->in_port != in_port))
					continue;
				memcpy_fromio(
					hdr_key,
					vpriv->base.se_hash_mem +
						((size_t)glob << 6),
					sizeof(hdr_key));
				if ((hdr_key[0] & BIT(7)) == 0U)
					continue;
				for (k = 0U; k < 40U; ++k) {
					if (hdr_key[40U - k] != key_rw40[k]) {
						key_ok = false;
						break;
					}
				}
				if (!key_ok)
					continue;
				if (out_sdt_no)
					*out_sdt_no = NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO;
				if (out_in_ddr)
					*out_in_ddr = true;
				if (out_slot)
					*out_slot = glob;
				if (out_nh_idx9)
					*out_nh_idx9 = e->nh_idx9;
				if (out_port)
					*out_port = e->out_port;
				if (out_qid)
					*out_qid = 0U;
				return true;
			}
		}
	}
	return false;
}

static noinline bool nnp_ft_trace_lookup_v6_sdt9_locked(
	const struct nnp_kmod_priv *vpriv, u8 in_port, u8 proto, u16 in_vid12,
	const u32 sip6[4], const u32 dip6[4], u16 sport, u16 dport,
	u8 *out_sdt_no, bool *out_in_ddr, u32 *out_slot, u16 *out_nh_idx9,
	u8 *out_port, u8 *out_qid)
{
	const struct nnp_ft_state *st = vpriv->v2_ft;
	const struct nnp_driver *drv = vpriv->v2_drv;
	struct nnp_ipv6_napt66_spec spec;
	struct nnp_sdt9_ipv6_napt66_val val_le;
	u8 key_rw28[28];
	u32 i;

	if (!sip6 || !dip6 || (proto != 6U && proto != 17U))
		return false;

	memset(&spec, 0, sizeof(spec));
	for (i = 0U; i < 4U; ++i) {
		spec.sip[i] = sip6[i];
		spec.dip[i] = dip6[i];
	}
	spec.sport = sport;
	spec.dport = dport;
	spec.next_hdr = proto;
	spec.in_hoplimit = 64U;
	spec.ingress_vid = in_vid12 & 0x0fffU;
	spec.dst_port6 = 1U;
	/* SDT 9 key is direction-agnostic; set minimal valid NAT fields for key compile. */
	spec.is_snat66 = 1U;
	spec.nat_ipv6[0] = 1U;
	if (nnp_compile_sdt9_ipv6_napt66(&spec, drv->zcam_ledger.active_gen4,
					 drv->zcam_ledger.now_epoch16,
					 key_rw28, &val_le) != 0)
		return false;

	/* 1. ZCAM exact match against compiled hardware key_rw28 */
	for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
		const struct nnp_flow_record *fr = &drv->zcam_ledger.flows[i];

		if (!fr->occupied ||
		    fr->owner_sdt_no != NNP_SDT9_IPV6_NAPT66_SDT_NO ||
		    fr->key_bytes != 28U)
			continue;
		if (in_port != 0U && fr->in_port != in_port)
			continue;
		if (memcmp(fr->key_rw, key_rw28, 28U) == 0) {
			if (out_sdt_no)
				*out_sdt_no = NNP_SDT9_IPV6_NAPT66_SDT_NO;
			if (out_in_ddr)
				*out_in_ddr = false;
			if (out_slot)
				*out_slot = i;
			if (out_nh_idx9)
				*out_nh_idx9 = fr->nh_idx9;
			if (out_port)
				*out_port = fr->out_port;
			if (out_qid)
				*out_qid = 0U;
			return true;
		}
	}

	/* 2. SE-DDR 4-Bulk exact 28B reversed key verification (0 MMIO regs) */
	if (st->ddr_enabled && READ_ONCE(st->ddr_sdt_active[2]) > 0U &&
	    vpriv->base.se_hash_mem) {
		u8 w;

		for (w = 0U; w < NNP_DDR_WAYS; ++w) {
			u32 bw = nnp_ddr_way_bucket_sdt(
				st, NNP_SDT9_IPV6_NAPT66_SDT_NO,
				key_rw28, 28U, w);
			u32 glob = (u32)w * NNP_DDR_WAY_BUCKETS + bw;
			s32 idx = nnp_ddr_owner_get(st, glob);

			if (idx >= 0) {
				const struct nnp_ddr_flow_entry *e =
					nnp_ddr_entry_at(st, (u32)idx);
				u8 hdr_key[29];
				bool key_ok = true;
				u32 k;

				if (!e || !nnp_ddr_entry_occupied(e) ||
				    e->sdt_no != NNP_SDT9_IPV6_NAPT66_SDT_NO ||
				    (in_port != 0U && e->in_port != in_port))
					continue;
				memcpy_fromio(
					hdr_key,
					vpriv->base.se_hash_mem +
						((size_t)glob << 6),
					sizeof(hdr_key));
				if ((hdr_key[0] & BIT(7)) == 0U)
					continue;
				for (k = 0U; k < 28U; ++k) {
					if (hdr_key[28U - k] != key_rw28[k]) {
						key_ok = false;
						break;
					}
				}
				if (!key_ok)
					continue;
				if (out_sdt_no)
					*out_sdt_no = NNP_SDT9_IPV6_NAPT66_SDT_NO;
				if (out_in_ddr)
					*out_in_ddr = true;
				if (out_slot)
					*out_slot = glob;
				if (out_nh_idx9)
					*out_nh_idx9 = e->nh_idx9;
				if (out_port)
					*out_port = e->out_port;
				if (out_qid)
					*out_qid = 0U;
				return true;
			}
		}
	}
	return false;
}

bool nnp_flow_offload_trace_lookup_locked(const struct nnp_kmod_priv *vpriv,
					  bool is_ipv6, u8 in_port, u8 proto,
					  u16 in_vid12, u32 sip4, u32 dip4,
					  const u32 sip6[4], const u32 dip6[4],
					  u16 sport, u16 dport,
					  u8 *out_sdt_no, bool *out_in_ddr,
					  u32 *out_slot, u16 *out_nh_idx9,
					  u8 *out_port, u8 *out_qid)
{
	const struct nnp_ft_state *st;
	const struct nnp_driver *drv;
	u32 i;

	if (!vpriv || !vpriv->v2_ft || !vpriv->v2_drv)
		return false;
	st = vpriv->v2_ft;
	drv = vpriv->v2_drv;

	if (!is_ipv6) {
		struct nnp_ipv4_flow_spec spec;
		struct nnp_sdt2_ipv4_flow_val val_le;
		u8 key_rw16[16];

		/* 1. Check 4in6 encapsulated flows (`SDT 10` + `SDT 19`) */
		for (i = 0U; i < ARRAY_SIZE(st->tnl_4in6_flows); ++i) {
			if (!st->tnl_4in6_flows[i].active)
				continue;
			if (st->tnl_4in6_flows[i].sip == sip4 &&
			    st->tnl_4in6_flows[i].dip == dip4 &&
			    st->tnl_4in6_flows[i].sport == sport &&
			    st->tnl_4in6_flows[i].dport == dport &&
			    st->tnl_4in6_flows[i].proto == proto &&
			    (in_port == 0U ||
			     st->tnl_4in6_flows[i].in_port == in_port)) {
				if (out_sdt_no)
					*out_sdt_no = 10U;
				if (out_in_ddr)
					*out_in_ddr = false;
				if (out_slot)
					*out_slot = i;
				if (out_nh_idx9)
					*out_nh_idx9 = st->tnl_4in6_flows[i].nh_idx9;
				if (out_port)
					*out_port = 0U;
				if (out_qid)
					*out_qid = 0U;
				return true;
			}
		}

		/* Compile exact hardware SDT 2 16B key via HAL compiler */
		memset(&spec, 0, sizeof(spec));
		spec.src_ip = sip4;
		spec.dst_ip = dip4;
		spec.sport = sport;
		spec.dport = dport;
		spec.proto = proto;
		spec.in_ttl = 64U;
		spec.ingress_vid = in_vid12 & 0x0fffU;
		spec.dst_port6 = 1U;
		if (nnp_compile_sdt2_ipv4(&spec, drv->zcam_ledger.active_gen4,
					  drv->zcam_ledger.now_epoch16,
					  key_rw16, &val_le) != 0)
			return false;

		/* 2. Exact ZCAM lookup via HAL `nnp_zcam5120_lookup_sim` */
		if (drv->zcam_ledger.sdt_bound[2]) {
			struct nnp_zcam_coord coord;
			u8 hit_val_le[32];

			if (nnp_zcam5120_lookup_sim(
				    &drv->zcam_ledger,
				    drv->zcam_ledger.sdt_tid5[2],
				    drv->zcam_ledger.sdt_cell_mask5[2],
				    key_rw16, 16U, hit_val_le, &coord) == 0) {
				for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
					const struct nnp_flow_record *fr =
						&drv->zcam_ledger.flows[i];

					if (fr->occupied &&
					    fr->owner_sdt_no == 2U &&
					    (in_port == 0U ||
					     fr->in_port == in_port) &&
					    memcmp(fr->key_rw, key_rw16, 16U) == 0) {
						if (out_sdt_no)
							*out_sdt_no = 2U;
						if (out_in_ddr)
							*out_in_ddr = false;
						if (out_slot)
							*out_slot = coord.linear_idx;
						if (out_nh_idx9)
							*out_nh_idx9 = fr->nh_idx9;
						if (out_port)
							*out_port = fr->out_port;
						if (out_qid)
							*out_qid = 0U;
						return true;
					}
				}
			}
		}

		/* 3. SE-DDR 4-Bulk lookup with exact 16B key verification (0 MMIO regs) */
		if (st->ddr_enabled && st->ddr_active > 0U &&
		    vpriv->base.se_hash_mem) {
			u8 w;

			for (w = 0U; w < NNP_DDR_WAYS; ++w) {
				u32 bw = nnp_ddr_way_bucket_sdt(st, 2U, key_rw16,
								16U, w);
				u32 glob = (u32)w * NNP_DDR_WAY_BUCKETS + bw;
				s32 idx = nnp_ddr_owner_get(st, glob);

				if (idx >= 0) {
					const struct nnp_ddr_flow_entry *e =
						nnp_ddr_entry_at(st, (u32)idx);
					u8 hdr_key[17];
					bool key_ok = true;
					u32 k;

					if (!e || !nnp_ddr_entry_occupied(e) ||
					    e->sdt_no != 2U ||
					    (in_port != 0U &&
					     e->in_port != in_port))
						continue;
					memcpy_fromio(
						hdr_key,
						vpriv->base.se_hash_mem +
							((size_t)glob << 6),
						sizeof(hdr_key));
					if ((hdr_key[0] & BIT(7)) == 0U)
						continue;
					for (k = 0U; k < 16U; ++k) {
						if (hdr_key[16U - k] != key_rw16[k]) {
							key_ok = false;
							break;
						}
					}
					if (!key_ok)
						continue;
					if (out_sdt_no)
						*out_sdt_no = 2U;
					if (out_in_ddr)
						*out_in_ddr = true;
					if (out_slot)
						*out_slot = glob;
					if (out_nh_idx9)
						*out_nh_idx9 = e->nh_idx9;
					if (out_port)
						*out_port = e->out_port;
					if (out_qid)
						*out_qid = 0U;
					return true;
				}
			}
		}
		return false;
	}

	/* IPv6: exact 40B (`SDT 3`) then NAPT66 (`SDT 9`) across ZCAM + SE-DDR */
	if (nnp_ft_trace_lookup_v6_sdt3_locked(
		    vpriv, in_port, proto, in_vid12, sip6, dip6, sport, dport,
		    out_sdt_no, out_in_ddr, out_slot, out_nh_idx9, out_port,
		    out_qid))
		return true;
	return nnp_ft_trace_lookup_v6_sdt9_locked(
		vpriv, in_port, proto, in_vid12, sip6, dip6, sport, dport,
		out_sdt_no, out_in_ddr, out_slot, out_nh_idx9, out_port,
		out_qid);
}

/*
 * Selective ingress-port flow flush (caller holds `vpriv->base.datapath_lock`).
 * Evicts only dynamic L3 flows (`SDT 2/3/9/10` + NAT46/64 xlate) whose ingress
 * `in_port` matches `hw_port_mask`, and notifies `nf_flow_table` via
 * `stale_ring`. Never touches TC ACL, Wiretap, VXLAN TEP, or unrelated ports.
 */
void nnp_flow_offload_flush_ports_mask_locked(struct nnp_kmod_priv *vpriv,
					      u64 hw_port_mask)
{
	struct nnp_ft_state *st;
	struct nnp_driver *drv;
	u32 flushed = 0U, i;

	if (!vpriv || hw_port_mask == 0ULL)
		return;
	st = vpriv->v2_ft;
	drv = vpriv->v2_drv;
	if (st && drv) {
		down_write(&st->topology_rwsem);
		if (st->ddr_enabled &&
		    (st->ddr_active + st->zcam_victim_active) > 0U) {
			u32 hw = READ_ONCE(st->ddr_high_water);

			for (i = 0U; i < hw; ++i) {
				struct nnp_ddr_flow_entry *e =
					nnp_ddr_entry_at(st, i);

				if (nnp_ddr_entry_occupied(e) &&
				    !(e->flags8 & NNP_DDR_F_EXT_OWNED) &&
				    e->in_port < 64U &&
				    (hw_port_mask & BIT_ULL(e->in_port)) != 0ULL) {
					u64 c = e->cookie;

					if (nnp_ddr_v4_del_and_unbind_locked(
						    vpriv, c, true) == 0) {
						nnp_ft_stale_push(st, c);
						flushed++;
					}
				}
			}
		}
		for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
			const struct nnp_flow_record *fr =
				&drv->zcam_ledger.flows[i];

			if (fr->occupied && fr->in_port < 64U &&
			    (hw_port_mask & BIT_ULL(fr->in_port)) != 0ULL) {
				u64 c = fr->cookie;

				if (nnp_zcam_flow_del_and_unbind_locked(
					    vpriv, c, true) == 0) {
					nnp_ft_stale_push(st, c);
					flushed++;
				}
			}
		}
		for (i = 0U; i < ARRAY_SIZE(st->tnl_4in6_flows); ++i) {
			if (st->tnl_4in6_flows[i].active &&
			    st->tnl_4in6_flows[i].in_port < 64U &&
			    (hw_port_mask &
			     BIT_ULL(st->tnl_4in6_flows[i].in_port)) != 0ULL) {
				u64 c = st->tnl_4in6_flows[i].cookie;

				if (nnp_ft_4in6_flow_del_locked(
					    vpriv, c, false) == 0) {
					nnp_ft_stale_push(st, c);
					flushed++;
				}
			}
		}
		if (flushed > 0U)
			st->port_flushes++;
		up_write(&st->topology_rwsem);
	}
	nnp_xlate_offload_flush_ports_mask_locked(vpriv, hw_port_mask);
}

static bool nnp_wifi_peer_matches_flow(const struct nnp_driver *drv,
				       u16 wcid12, const u8 sta_mac[6],
				       const u8 mld_mac[6], bool is_mlo,
				       u16 wifi_tag16, u16 nh_idx9)
{
	if ((wifi_tag16 & (NNP_FLOW_WIFI_IN | NNP_FLOW_WIFI_OUT)) != 0U &&
	    wcid12 > 0U &&
	    (wifi_tag16 & NNP_FLOW_WIFI_WCID_MASK) == wcid12)
		return true;
	if (nh_idx9 > 0U && nh_idx9 <= NNP_MAX_NH_INDEX) {
		const struct nnp_nh_slot *nhs = &drv->zcam_ledger.nh_slots[nh_idx9];

		if (nhs->valid && nhs->spec.woe_routed &&
		    (nhs->spec.woe_wcid12 == wcid12 ||
		     (sta_mac && ether_addr_equal(nhs->spec.dmac, sta_mac)) ||
		     (is_mlo && mld_mac &&
		      ether_addr_equal(nhs->spec.dmac, mld_mac))))
			return true;
	}
	return false;
}

static u32 nnp_evict_wifi_peer_flows_locked(struct nnp_kmod_priv *vpriv,
					    u16 wcid12, const u8 sta_mac[6],
					    const u8 mld_mac[6], bool is_mlo,
					    bool soft_demote)
{
	struct nnp_driver *drv;
	struct nnp_ft_state *st;
	u32 evicted = 0U, i;

	if (!vpriv || !vpriv->v2_ft || !vpriv->v2_drv)
		return 0U;
	drv = vpriv->v2_drv;
	st = vpriv->v2_ft;
	down_write(&st->topology_rwsem);

	if (st->ddr_enabled && (st->ddr_active + st->zcam_victim_active) > 0U) {
		u32 hw = READ_ONCE(st->ddr_high_water);

		for (i = 0U; i < hw; ++i) {
			struct nnp_ddr_flow_entry *e = nnp_ddr_entry_at(st, i);
			u64 c;

			if (!nnp_ddr_entry_occupied(e))
				continue;
			if (!nnp_wifi_peer_matches_flow(drv, wcid12, sta_mac,
							mld_mac, is_mlo,
							e->wifi_tag16,
							e->nh_idx9))
				continue;
			c = e->cookie;
			if (nnp_ddr_v4_del_and_unbind_locked(
				    vpriv, c, true) == 0) {
				if (soft_demote)
					nnp_ft_demote_push(st, c);
				else
					nnp_ft_stale_push(st, c);
				evicted++;
			}
		}
	}

	for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
		const struct nnp_flow_record *fr = &drv->zcam_ledger.flows[i];
		u16 wtag = st->zcam_wifi_tag[i];
		u64 c;

		if (!fr->occupied)
			continue;
		if (!nnp_wifi_peer_matches_flow(drv, wcid12, sta_mac, mld_mac,
						is_mlo, wtag, fr->nh_idx9))
			continue;
		c = fr->cookie;
		if (nnp_zcam_flow_del_and_unbind_locked(vpriv, c, true) == 0) {
			if (soft_demote)
				nnp_ft_demote_push(st, c);
			else
				nnp_ft_stale_push(st, c);
			evicted++;
		}
	}

	for (i = 0U; i < ARRAY_SIZE(st->tnl_4in6_flows); ++i) {
		bool match;
		u64 c;

		if (!st->tnl_4in6_flows[i].active)
			continue;
		match = nnp_wifi_peer_matches_flow(drv, wcid12, sta_mac,
						   mld_mac, is_mlo, 0U,
						   st->tnl_4in6_flows[i].nh_idx9);
		if (!match)
			continue;
		c = st->tnl_4in6_flows[i].cookie;
		if (nnp_ft_4in6_flow_del_locked(vpriv, c, false) == 0) {
			if (soft_demote)
				nnp_ft_demote_push(st, c);
			else
				nnp_ft_stale_push(st, c);
			evicted++;
		}
	}
	up_write(&st->topology_rwsem);
	if (sta_mac)
		evicted += nnp_xlate_offload_flush_mac_locked(vpriv, sta_mac,
							      false);
	if (is_mlo && mld_mac && (!sta_mac || !ether_addr_equal(sta_mac, mld_mac)))
		evicted += nnp_xlate_offload_flush_mac_locked(vpriv, mld_mac,
							      false);
	nnp_coord_record_inval_stats(vpriv, evicted);
	return evicted;
}

/*
 * Flush both DDR (`st->ddr_pool`) and ZCAM (`drv->zcam_ledger.flows`) 5-tuple
 * UL + DL entries belonging to a disassociating Wi-Fi STA (`FG-NNP-WED-16/17`).
 * Caller holds `vpriv->base.datapath_lock`.
 */
void nnp_flow_offload_flush_wifi_peer_locked(struct nnp_kmod_priv *vpriv,
					     u16 wcid12, const u8 sta_mac[6],
					     const u8 mld_mac[6], bool is_mlo)
{
	(void)nnp_evict_wifi_peer_flows_locked(vpriv, wcid12, sta_mac,
					       mld_mac, is_mlo, false);
}

u32 nnp_flow_offload_demote_wifi_peer_locked(struct nnp_kmod_priv *vpriv,
					     u16 wcid12, const u8 sta_mac[6],
					     const u8 mld_mac[6], bool is_mlo)
{
	return nnp_evict_wifi_peer_flows_locked(vpriv, wcid12, sta_mac,
						mld_mac, is_mlo, true);
}

static bool nnp_roam_nh_matches(const struct nnp_driver *drv, u16 nh_idx9,
				const u8 sta_mac[ETH_ALEN])
{
	const struct nnp_nh_slot *nh;

	if (!sta_mac || nh_idx9 == 0U || nh_idx9 > NNP_MAX_NH_INDEX)
		return false;
	nh = &drv->zcam_ledger.nh_slots[nh_idx9];
	return nh->valid &&
	       (ether_addr_equal(nh->spec.dmac, sta_mac) ||
		ether_addr_equal(nh->spec.smac, sta_mac));
}

/*
 * Evict all DDR (4-Bulk + ZCAM Victim), ZCAM (`SDT 2/3/9`), and `SDT 10` 4in6
 * hardware flows referencing a roaming/backhaul STA MAC or WCID, cleanly
 * releasing `SE_STAT` + `FLOW_PLCR` + `SDT 4` refs and pushing evicted cookies
 * into `stale_ring` (`-ESTALE`) so Linux `nf_flow_table` tears down stale
 * hardware bindings immediately.
 * Caller holds `vpriv->base.datapath_lock`.
 */
u32 nnp_flow_offload_evict_roam_locked(struct nnp_kmod_priv *vpriv,
				       const u8 sta_mac[ETH_ALEN],
				       u16 wcid_hint12, bool flush_all)
{
	struct nnp_driver *drv;
	struct nnp_ft_state *st;
	u32 evicted = 0U, i;

	if (!vpriv || !vpriv->v2_ft || !vpriv->v2_drv)
		return 0U;
	drv = vpriv->v2_drv;
	st = vpriv->v2_ft;
	down_write(&st->topology_rwsem);

	if (st->ddr_enabled && (st->ddr_active + st->zcam_victim_active) > 0U) {
		u32 hw = READ_ONCE(st->ddr_high_water);

		for (i = 0U; i < hw; ++i) {
			struct nnp_ddr_flow_entry *e = nnp_ddr_entry_at(st, i);
			bool match = flush_all;
			u64 c;

			if (!nnp_ddr_entry_occupied(e))
				continue;
			if (!match)
				match = nnp_roam_nh_matches(drv, e->nh_idx9,
							    sta_mac) ||
					nnp_wifi_peer_matches_flow(
						drv, wcid_hint12, sta_mac,
						sta_mac, true, e->wifi_tag16,
						e->nh_idx9);
			if (!match)
				continue;
			c = e->cookie;
			if (nnp_ddr_v4_del_and_unbind_locked(
				    vpriv, c, true) == 0) {
				nnp_ft_stale_push(st, c);
				evicted++;
			}
		}
	}

	for (i = 0U; i < ARRAY_SIZE(st->tnl_4in6_flows); ++i) {
		bool match = flush_all;
		u64 c;

		if (!st->tnl_4in6_flows[i].active)
			continue;
		if (!match)
			match = nnp_roam_nh_matches(
				drv, st->tnl_4in6_flows[i].nh_idx9, sta_mac);
		if (!match)
			continue;
		c = st->tnl_4in6_flows[i].cookie;
		if (nnp_ft_4in6_flow_del_locked(vpriv, c, false) == 0) {
			nnp_ft_stale_push(st, c);
			evicted++;
		}
	}

	for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
		const struct nnp_flow_record *fr = &drv->zcam_ledger.flows[i];
		bool match = flush_all;
		u64 c;

		if (!fr->occupied)
			continue;
		if (!match)
			match = nnp_roam_nh_matches(drv, fr->nh_idx9,
						    sta_mac) ||
				nnp_wifi_peer_matches_flow(
					drv, wcid_hint12, sta_mac, sta_mac,
					true, st->zcam_wifi_tag[i],
					fr->nh_idx9);
		if (!match)
			continue;
		c = fr->cookie;
		if (nnp_zcam_flow_del_and_unbind_locked(vpriv, c, true) == 0) {
			nnp_ft_stale_push(st, c);
			evicted++;
		}
	}

	up_write(&st->topology_rwsem);
	evicted += nnp_xlate_offload_flush_mac_locked(vpriv, sta_mac,
						      flush_all);
	return evicted;
}

void nnp_flow_offload_count_wifi_flows_locked(const struct nnp_kmod_priv *vpriv,
					      u32 *out_ul, u32 *out_dl)
{
	const struct nnp_ft_state *st;
	const struct nnp_driver *drv;
	u32 ul = 0U, dl = 0U, i;

	if (out_ul)
		*out_ul = 0U;
	if (out_dl)
		*out_dl = 0U;
	if (!vpriv || !vpriv->v2_ft || !vpriv->v2_drv)
		return;
	st = vpriv->v2_ft;
	drv = vpriv->v2_drv;

	if (st->ddr_enabled && (st->ddr_active + st->zcam_victim_active) > 0U) {
		u32 hw = READ_ONCE(st->ddr_high_water);

		for (i = 0U; i < hw; ++i) {
			const struct nnp_ddr_flow_entry *e =
				nnp_ddr_entry_at(st, i);

			if (!nnp_ddr_entry_occupied(e))
				continue;
			if (e->wifi_tag16 & NNP_FLOW_WIFI_IN)
				ul++;
			if (e->wifi_tag16 & NNP_FLOW_WIFI_OUT)
				dl++;
		}
	}
	for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
		if (!drv->zcam_ledger.flows[i].occupied)
			continue;
		if (st->zcam_wifi_tag[i] & NNP_FLOW_WIFI_IN)
			ul++;
		if (st->zcam_wifi_tag[i] & NNP_FLOW_WIFI_OUT)
			dl++;
	}
	if (out_ul)
		*out_ul = ul;
	if (out_dl)
		*out_dl = dl;
}

int nnp_wifi_ft_setup_tc(struct nnp_kmod_priv *vpriv,
			 struct net_device *dev, u32 tc_type, void *type_data)
{
	struct flow_block_offload *f = type_data;
	struct flow_block_cb *block_cb;

	(void)dev;
	if (!vpriv || !vpriv->v2_ft || !f)
		return -EOPNOTSUPP;
	if ((enum tc_setup_type)tc_type != TC_SETUP_FT &&
	    (enum tc_setup_type)tc_type != TC_SETUP_BLOCK)
		return -EOPNOTSUPP;
	if (f->binder_type != FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS)
		return -EOPNOTSUPP;

	/*
	 * Share the exact single deduplicated `nnp_ft_block_cb` (`vpriv->v2_ft`)
	 * across all wired, PON, and Wi-Fi VAP devices in `nft_flowtable` so
	 * `nf_flow_table` invokes `REPLACE/STATS/DESTROY` once per flow.
	 */
	switch (f->command) {
	case FLOW_BLOCK_BIND:
		block_cb = flow_block_cb_lookup(f->block, nnp_ft_block_cb,
						vpriv->v2_ft);
		if (block_cb) {
			flow_block_cb_incref(block_cb);
			return 0;
		}
		block_cb = flow_block_cb_alloc(nnp_ft_block_cb, vpriv->v2_ft,
					       vpriv, NULL);
		if (IS_ERR(block_cb))
			return PTR_ERR(block_cb);
		flow_block_cb_incref(block_cb);
		flow_block_cb_add(block_cb, f);
		list_add_tail(&block_cb->driver_list,
			      &vpriv->v2_ft->block_cb_list);
		return 0;
	case FLOW_BLOCK_UNBIND:
		block_cb = flow_block_cb_lookup(f->block, nnp_ft_block_cb,
						vpriv->v2_ft);
		if (!block_cb)
			return -ENOENT;
		if (!flow_block_cb_decref(block_cb)) {
			flow_block_cb_remove(block_cb, f);
			list_del(&block_cb->driver_list);
		}
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

/* Shared exported symbol; caller holds `priv->datapath_lock` */
void nnp_flow_offload_sync_caps_locked(struct nnp_priv *priv,
					bool hw_already_wiped)
{
	struct nnp_kmod_priv *vpriv;
	bool has_nat = false, want_en;

	if (!priv)
		return;
	vpriv = nnp_from_base(priv);
	if (!vpriv->v2_ft || !vpriv->v2_drv)
		return;

	if (vpriv->v2_drv->fw_loaded && !vpriv->v2_drv->is_probe_mode) {
		u32 sup = vpriv->v2_drv->manifest.hdr.supported_feature_mask;

		has_nat = (sup & (NNP_FEAT_NAT_V4 |
				  NNP_FEAT_NAT_V6)) != 0U;
	}
	if (hw_already_wiped || !has_nat) {
		nnp_flush_all_flows_locked(vpriv, hw_already_wiped);
		vpriv->v2_ft->cap_flushes++;
	}
	want_en = has_nat && (priv->ft_ctl_override != 0);
	if (priv->hw_flow_offload_en != want_en) {
		priv->hw_flow_offload_en = want_en;
		vpriv->v2_ft->stats_primed = false;
	}
}

/* Shared exported symbol for `ethtool -S` */
void nnp_flow_offload_read_telemetry(struct nnp_priv *priv,
				      struct nnp_ft_telemetry *out)
{
	struct nnp_kmod_priv *vpriv;
	const struct nnp_zcam5120_ledger *lg;

	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	if (!priv)
		return;
	vpriv = nnp_from_base(priv);
	if (!vpriv->v2_ft || !vpriv->v2_drv)
		return;

	mutex_lock(&priv->datapath_lock);
	lg = &vpriv->v2_drv->zcam_ledger;
	out->active_v4 = nnp_flow_offload_active_v4_locked(vpriv);
	out->active_v6 = nnp_flow_offload_active_v6_locked(vpriv);
	out->active_nh = lg->sdt_active[NNP_SDT4_NH_ENCAP_SDT_NO];
	out->collisions = lg->collision_exhausted;
	out->port_flushes = vpriv->v2_ft->port_flushes;
	out->cap_flushes = vpriv->v2_ft->cap_flushes;
	mutex_unlock(&priv->datapath_lock);
}

struct nnp_indr_cb_ctx {
	struct nnp_kmod_priv *vpriv;
	struct flow_block *block;
	struct net_device *dev;
};

static int nnp_ft_indr_block_cb(enum tc_setup_type type, void *type_data,
				void *cb_priv);

/*
 * CP-M5-04: Deduplicated indirect flow_block ownership.
 * Caller (`nf_flow_offload_tuple`) holds `down_read(&flowtable->flow_block_lock)`.
 *  - If any direct NPU/Wi-Fi `ndo_setup_tc` registered `nnp_ft_block_cb` on
 *    `ctx->block`, that callback is the sole HW owner -> all indirect bindings
 *    act as non-masking secondary shims.
 *  - Otherwise (e.g., `flowtable` lists only `{ br-lan, pppoe-wan }` upper
 *    devices), the FIRST `nnp_ft_indr_block_cb` on `ctx->block->cb_list`
 *    acts as primary and delegates directly to `nnp_ft_block_cb`, executing
 *    REPLACE / STATS / DESTROY / STATS_AGGREGATE at most ONCE per flow.
 */
static bool nnp_indr_is_primary(const struct nnp_indr_cb_ctx *ctx)
{
	const struct flow_block_cb *bcb;

	if (!ctx || !ctx->block || !ctx->vpriv || !ctx->vpriv->v2_ft)
		return false;
	if (flow_block_cb_lookup(ctx->block, nnp_ft_block_cb,
				 ctx->vpriv->v2_ft))
		return false;
	list_for_each_entry(bcb, &ctx->block->cb_list, list) {
		if (bcb->cb == nnp_ft_indr_block_cb)
			return bcb->cb_priv == ctx;
	}
	return false;
}

static int nnp_ft_indr_block_cb(enum tc_setup_type type, void *type_data,
				void *cb_priv)
{
	struct nnp_indr_cb_ctx *ctx = cb_priv;
	struct flow_cls_offload *f = type_data;

	if (type != TC_SETUP_CLSFLOWER || !f || !ctx)
		return -EOPNOTSUPP;
	if (nnp_indr_is_primary(ctx))
		return nnp_ft_block_cb(type, type_data, ctx->vpriv);

	/*
	 * Secondary shim (`CP-M4-03` / `CP-M5-04`): NEVER return `0` on
	 * `FLOW_CLS_REPLACE` or `FLOW_CLS_STATS`! Returning `-EOPNOTSUPP`
	 * avoids incrementing `i++` in `nf_flow_offload_tuple`, preserving
	 * `-ECANCELED` / `-ESTALE` / `-ENOENT` / `-EAGAIN` from the primary
	 * HW callback regardless of callback list order.
	 */
	if (f->command == FLOW_CLS_DESTROY)
		return 0;
#ifdef CONFIG_NF_FLOW_TABLE_CLIENT_STATS
	if (f->command == FLOW_CLS_STATS_AGGREGATE) {
		f->aggregate_stats_supported = true;
		return 0;
	}
#endif
	return -EOPNOTSUPP;
}

static void nnp_ft_indr_release(void *cb_priv)
{
	kfree(cb_priv);
}

static bool nnp_indr_dev_supported(const struct nnp_kmod_priv *vpriv,
				   const struct net_device *dev)
{
	u8 hw_port = 0U;

	if (!vpriv || !dev)
		return false;
	/* Allow PPPoE upper devices (`pppoe-wan`: ARPHRD_PPP + IFF_NOARP) */
	if (dev->type == ARPHRD_PPP)
		return true;
	/* Reject TUN / WireGuard / XFRM / GRE / SIT / L2TP / loopback */
	if (nnp_is_tunnel_or_noarp_dev(dev))
		return false;
	if (netif_is_bridge_master(dev) || is_vlan_dev(dev) ||
	    dev->ieee80211_ptr != NULL)
		return true;
	return nnp_resolve_out_hw_port(&vpriv->base, dev, &hw_port) == 0;
}

static int nnp_ft_indr_cb(struct net_device *dev, struct Qdisc *sch,
			  void *cb_priv, enum tc_setup_type type,
			  void *type_data, void *data,
			  void (*cleanup)(struct flow_block_cb *block_cb))
{
	struct nnp_kmod_priv *vpriv = cb_priv;
	struct flow_block_offload *f = type_data;
	struct flow_block *block;
	struct flow_block_cb *block_cb;
	struct nnp_indr_cb_ctx *ctx;

	if (!vpriv || !vpriv->v2_ft || !nnp_indr_dev_supported(vpriv, dev))
		return -EOPNOTSUPP;
	if (type != TC_SETUP_FT || !f ||
	    f->binder_type != FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS)
		return -EOPNOTSUPP;

	/* `existing_qdiscs_register()` leaves `f->block == NULL`; fall back to `data` */
	block = f->block ? f->block :
		(data ? &((struct nf_flowtable *)data)->flow_block : NULL);
	if (!block)
		return -EOPNOTSUPP;

	switch (f->command) {
	case FLOW_BLOCK_BIND:
		if (flow_block_cb_lookup(block, nnp_ft_indr_block_cb, dev))
			return -EEXIST;
		ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
		if (!ctx)
			return -ENOMEM;
		ctx->vpriv = vpriv;
		ctx->block = block;
		ctx->dev = dev;
		block_cb = flow_indr_block_cb_alloc(nnp_ft_indr_block_cb,
						    dev, ctx,
						    nnp_ft_indr_release, f,
						    dev, sch, data, vpriv,
						    cleanup);
		if (IS_ERR(block_cb)) {
			kfree(ctx);
			return PTR_ERR(block_cb);
		}
		flow_block_cb_add(block_cb, f);
		list_add_tail(&block_cb->driver_list,
			      &vpriv->v2_ft->block_cb_list);
		return 0;
	case FLOW_BLOCK_UNBIND:
		block_cb = flow_block_cb_lookup(block,
						nnp_ft_indr_block_cb, dev);
		if (!block_cb)
			return -ENOENT;
		flow_indr_block_cb_remove(block_cb, f);
		list_del(&block_cb->driver_list);
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

int nnp_flow_offload_init(struct nnp_kmod_priv *vpriv, bool enabled)
{
	struct nnp_ft_state *st;

	st = devm_kzalloc(vpriv->base.dev, sizeof(*st), GFP_KERNEL);
	if (!st)
		return -ENOMEM;
	INIT_LIST_HEAD(&st->block_cb_list);
	INIT_LIST_HEAD(&st->stat_group_list);
	hash_init(st->stat_group_ht);
	hash_init(st->priv_cookie_ht);
	atomic_set(&st->stat_hw_reset_gen, 0);
	st->stat_groups_pool = vzalloc((size_t)NNP_STAT_GROUPS_MAX *
				       sizeof(*st->stat_groups_pool));
	st->priv_binds = vzalloc((size_t)NNP_SE_FAST_STAT_DEPTH *
				 sizeof(*st->priv_binds));
	memset(st->zcam_stat_id, 0xff, sizeof(st->zcam_stat_id));
	memset(st->zcam_stat_grp, 0xff, sizeof(st->zcam_stat_grp));
	memset(st->zcam_plcr_slot, 0xff, sizeof(st->zcam_plcr_slot));
	st->vpriv = vpriv;
	init_rwsem(&st->topology_rwsem);
	mutex_init(&st->meta_lock);
	spin_lock_init(&st->ddr_cuckoo_lock);
	INIT_DELAYED_WORK(&st->age_sweep_work, nnp_age_sweep_work_fn);
	spin_lock_init(&st->demote_lock);
	st->par_ctx = vzalloc((size_t)NNP_FT_PAR_SLOTS * sizeof(*st->par_ctx));
	{
		unsigned int li;

		if (st->par_ctx) {
			for (li = 0U; li < NNP_FT_PAR_SLOTS; ++li)
				mutex_init(&st->par_ctx[li].lock);
		}
		for (li = 0U; li < NNP_DDR_WAY_LOCKS; ++li)
			spin_lock_init(&st->ddr_way_locks[li]);
		for (li = 0U; li < NNP_DDR_HT_LOCKS; ++li)
			spin_lock_init(&st->ddr_ht_locks[li]);
	}
	st->pcpu = alloc_percpu(struct nnp_ft_pcpu_stats);
	if (vpriv->base.se_hash_mem &&
	    vpriv->base.se_hash_size >= NNP_SE_HASH_REQ_SIZE) {
		unsigned long ram_mib = (totalram_pages() << PAGE_SHIFT) >> 20;
		u32 age_d = vpriv->base.is_zx279132 ?
			    NNP_ZX279132_AGE_DEPTH : NNP_ZX279133_AGE_DEPTH;

		if (ram_mib <= 640UL) {
			st->ddr_mem_tier = 1U;
			st->ddr_max_flows = NNP_DDR_TIER_M_MAX_FLOWS;
			st->ddr_ht_bits = 16U;
		} else {
			st->ddr_mem_tier = 2U;
			st->ddr_max_flows = vpriv->base.is_zx279132 ?
					    NNP_DDR_TIER_L_132_FLOWS :
					    NNP_DDR_TIER_L_133_FLOWS;
			st->ddr_ht_bits = 16U;
		}
		st->ddr_ht_mask = (1U << st->ddr_ht_bits) - 1U;
		st->ddr_chunks_max = st->ddr_max_flows >> NNP_DDR_CHUNK_SHIFT;
		st->age_depth = age_d;
		st->zcam_victim_cap = vpriv->base.is_zx279132 ?
				      NNP_ZCAM_VICTIM_CAP_132 :
				      NNP_ZCAM_VICTIM_CAP_133;

		/* Cold boot allocates ONLY chunk #0 (128 KiB); remaining chunks grow on demand */
		st->ddr_chunks[0] = vzalloc((size_t)NNP_DDR_CHUNK_SIZE *
					    sizeof(*st->ddr_chunks[0]));
		if (st->ddr_chunks[0])
			st->ddr_chunks_allocated = 1U;
		st->ddr_owner = vmalloc((size_t)NNP_DDR_TOTAL_BUCKETS *
					sizeof(*st->ddr_owner));
		st->ddr_free_stack = vmalloc((size_t)st->ddr_max_flows *
					     sizeof(*st->ddr_free_stack));
		st->ddr_cookie_head = vzalloc(
			((size_t)(st->ddr_ht_mask + 1U)) *
			sizeof(*st->ddr_cookie_head));
		st->age_last_gen = vzalloc((size_t)age_d *
					   sizeof(*st->age_last_gen));
		if (st->ddr_chunks[0] && st->ddr_owner &&
		    st->ddr_free_stack && st->ddr_cookie_head &&
		    st->age_last_gen) {
			nnp_ddr_init_crc_tables(st);
			WRITE_ONCE(st->ddr_enabled, true);
			st->last_age_sweep_jiffies = jiffies;
			nnp_ddr_reset_state_locked(vpriv, true);
			WRITE_ONCE(st->age_sweep_armed, true);
			schedule_delayed_work(&st->age_sweep_work,
					      msecs_to_jiffies(500));
		} else {
			vfree(st->ddr_chunks[0]);
			vfree(st->ddr_owner);
			vfree(st->ddr_free_stack);
			vfree(st->ddr_cookie_head);
			vfree(st->age_last_gen);
			st->ddr_chunks[0] = NULL;
			st->ddr_chunks_allocated = 0U;
			st->ddr_owner = NULL;
			st->ddr_free_stack = NULL;
			st->ddr_cookie_head = NULL;
			st->age_last_gen = NULL;
		}
	}
	vpriv->v2_ft = st;
	vpriv->base.ft_ctl_override = enabled ? -1 : 0;
	vpriv->base.hw_flow_offload_en = enabled;

	if (flow_indr_dev_register(nnp_ft_indr_cb, vpriv) == 0)
		st->indr_registered = true;

	mutex_lock(&vpriv->base.datapath_lock);
	nnp_flow_offload_sync_caps_locked(&vpriv->base, true);
	mutex_unlock(&vpriv->base.datapath_lock);
	return 0;
}

void nnp_flow_offload_fini(struct nnp_kmod_priv *vpriv)
{
	struct nnp_ft_state *st;
	u32 ci;

	if (!vpriv || !vpriv->v2_ft)
		return;
	st = vpriv->v2_ft;
	if (st->indr_registered) {
		flow_indr_dev_unregister(nnp_ft_indr_cb, vpriv,
					 nnp_ft_indr_release);
		st->indr_registered = false;
	}
	WRITE_ONCE(st->age_sweep_armed, false);
	cancel_delayed_work_sync(&st->age_sweep_work);
	mutex_lock(&vpriv->base.datapath_lock);
	down_write(&st->topology_rwsem);
	nnp_flow_stat_flush_all_locked(vpriv, false);
	up_write(&st->topology_rwsem);
	mutex_unlock(&vpriv->base.datapath_lock);
	vfree(st->par_ctx);
	vfree(st->stat_groups_pool);
	vfree(st->priv_binds);
	st->par_ctx = NULL;
	st->stat_groups_pool = NULL;
	st->priv_binds = NULL;
	if (st->ddr_enabled) {
		WRITE_ONCE(st->ddr_enabled, false);
		for (ci = 0U; ci < NNP_DDR_MAX_CHUNKS; ++ci) {
			vfree(st->ddr_chunks[ci]);
			st->ddr_chunks[ci] = NULL;
		}
		st->ddr_chunks_allocated = 0U;
		vfree(st->ddr_owner);
		vfree(st->ddr_free_stack);
		vfree(st->ddr_cookie_head);
		vfree(st->zcam_victim_keys);
		vfree(st->age_last_gen);
		st->ddr_owner = NULL;
		st->ddr_free_stack = NULL;
		st->ddr_cookie_head = NULL;
		st->zcam_victim_keys = NULL;
		st->age_last_gen = NULL;
	}
	free_percpu(st->pcpu);
	st->pcpu = NULL;
}

int nnp_flow_offload_set_enabled(struct nnp_kmod_priv *vpriv, bool enabled)
{
	if (!vpriv || !vpriv->v2_ft || !vpriv->v2_drv)
		return -ENODEV;
	mutex_lock(&vpriv->base.datapath_lock);
	vpriv->base.ft_ctl_override = enabled ? 1 : 0;
	vpriv->base.hw_flow_offload_en = enabled;
	vpriv->v2_ft->stats_primed = false;
	if (!enabled) {
		nnp_flush_all_flows_locked(vpriv, false);
		vpriv->v2_ft->cap_flushes++;
	}
	mutex_unlock(&vpriv->base.datapath_lock);
	return 0;
}

int nnp_flow_offload_set_auto(struct nnp_kmod_priv *vpriv)
{
	if (!vpriv || !vpriv->v2_ft)
		return -ENODEV;
	mutex_lock(&vpriv->base.datapath_lock);
	vpriv->base.ft_ctl_override = -1;
	nnp_flow_offload_sync_caps_locked(&vpriv->base, false);
	mutex_unlock(&vpriv->base.datapath_lock);
	return 0;
}

int nnp_flow_offload_debugfs_show(struct seq_file *m,
				  struct nnp_kmod_priv *vpriv)
{
	const struct nnp_zcam5120_ledger *lg;
	const struct nnp_ft_state *st;

	if (!vpriv || !vpriv->v2_ft || !vpriv->v2_drv) {
		seq_puts(m, "enabled=0 state=uninitialized\n");
		return 0;
	}
	mutex_lock(&vpriv->base.datapath_lock);
	lg = &vpriv->v2_drv->zcam_ledger;
	st = vpriv->v2_ft;
	{
		u64 tot_stats = st->stats_queries;
		u64 tot_hits = st->age_hits;
		u64 tot_miss = st->age_misses;
		u64 tot_fast_add = 0ULL, tot_fast_del = 0ULL;
		int cpu;

		if (st->pcpu) {
			for_each_possible_cpu(cpu) {
				const struct nnp_ft_pcpu_stats *ps =
					per_cpu_ptr(st->pcpu, cpu);
				tot_stats += READ_ONCE(ps->stats_queries);
				tot_hits += READ_ONCE(ps->age_hits);
				tot_miss += READ_ONCE(ps->age_misses);
				tot_fast_add += READ_ONCE(ps->fast_v4_adds);
				tot_fast_del += READ_ONCE(ps->fast_v4_dels);
			}
		}
		seq_printf(m,
			   "ddr_tier=%u ddr_chunks=%u/%u ddr_max=%u ddr_active=%u ddr_sdt2=%u ddr_sdt3=%u ddr_sdt9=%u ddr_sdt10=%u zcam_sdt2=%u zcam_sdt3=%u zcam_sdt9=%u zcam_sdt10=%u fast_v4_add=%llu fast_v4_del=%llu\n",
			   st->ddr_mem_tier, st->ddr_chunks_allocated,
			   st->ddr_chunks_max, st->ddr_max_flows,
			   READ_ONCE(st->ddr_active),
			   READ_ONCE(st->ddr_sdt_active[0]),
			   READ_ONCE(st->ddr_sdt_active[1]),
			   READ_ONCE(st->ddr_sdt_active[2]),
			   READ_ONCE(st->ddr_sdt_active[3]),
			   lg->sdt_active[NNP_SDT2_IPV4_FLOW_SDT_NO],
			   lg->sdt_active[NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO],
			   lg->sdt_active[NNP_SDT9_IPV6_NAPT66_SDT_NO],
			   lg->sdt_active[NNP_SDT10_XLATE46_FLOW_SDT_NO],
			   tot_fast_add, tot_fast_del);
		seq_printf(m,
			   "enabled=%u gen4=%u epoch=%u active_v4=%u ddr_v4=%u/%u ddr_ways=%u/%u/%u/%u ddr_cuckoo=%u ddr_cfail=%u zcam_victim=%u/%u rclr128=%u smmu_err=%u active_v6_exact=%u active_v6_napt66=%u nh=%u ppp_sess=%u zcam_total=%u/%u cuckoo=%u coll=%u installed_v4=%u installed_v6=%u deleted=%u port_flush=%u cap_flush=%u rej=%u stats=%llu age_hit=%llu age_miss=%llu stat_grp=%u stat_pf=%u stat_agg=%llu stat_pkts=%llu stat_bytes=%llu stat_err=%llu stat_priv=%u\n",
			   vpriv->base.hw_flow_offload_en ? 1U : 0U,
			   lg->active_gen4, lg->now_epoch16,
			   READ_ONCE(st->ddr_sdt_active[0]) +
				lg->sdt_active[NNP_SDT2_IPV4_FLOW_SDT_NO],
			   READ_ONCE(st->ddr_sdt_active[0]),
			   st->ddr_enabled ? NNP_DDR_TOTAL_BUCKETS : 0U,
			   st->ddr_way_active[0], st->ddr_way_active[1],
			   st->ddr_way_active[2], st->ddr_way_active[3],
			   st->ddr_cuckoo_moves, st->ddr_cuckoo_fail,
			   READ_ONCE(st->zcam_victim_active),
			   st->zcam_victim_cap,
			   vpriv->age_rclr128_mode, st->smmu_errors,
			   READ_ONCE(st->ddr_sdt_active[1]) +
				lg->sdt_active[NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO],
			   READ_ONCE(st->ddr_sdt_active[2]) +
				lg->sdt_active[NNP_SDT9_IPV6_NAPT66_SDT_NO],
			   lg->sdt_active[NNP_SDT4_NH_ENCAP_SDT_NO],
			   lg->sdt_active[NNP_SDT5_PPPOE_SESS_SDT_NO],
			   lg->total_active, lg->total_quota_limit,
			   lg->cuckoo_relocations, lg->collision_exhausted,
			   st->installed_v4,
			   st->installed_v6_exact + st->installed_v6_napt66,
			   st->deleted_flows, st->port_flushes, st->cap_flushes,
			   st->rejected_fallback, tot_stats,
			   tot_hits, tot_miss,
			   st->stat_groups_active, st->stat_pf_active,
			   st->stat_agg_calls,
			   st->stat_agg_pkts, st->stat_agg_bytes,
			   st->stat_hw_errors, st->stat_priv_active);
		seq_printf(m,
			   "ppp_in_attempts=%llu ppp_in_failures=%llu ppp_in_last_errno=%d "
			   "ppp_push_attempts=%llu ppp_push_failures=%llu ppp_push_last_errno=%d\n",
			   st->pppoe_in.attempts, st->pppoe_in.failures,
			   st->pppoe_in.last_errno, st->pppoe_push.attempts,
			   st->pppoe_push.failures, st->pppoe_push.last_errno);
		if (st->stat_groups_active > 0U) {
			u32 pr[4] = { 0 }, br[4] = { 0 };

			if (nnp_se_fast_stat_read_raw(&vpriv->base, 0U,
						      pr, br) == 0)
				seq_printf(m,
					   "stat_raw0 pkt=%08x/%08x/%08x/%08x byt=%08x/%08x/%08x/%08x\n",
					   pr[0], pr[1], pr[2], pr[3],
					   br[0], br[1], br[2], br[3]);
		}
	}
	mutex_unlock(&vpriv->base.datapath_lock);
	return 0;
}

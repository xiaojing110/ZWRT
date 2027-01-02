// SPDX-License-Identifier: GPL-2.0-only
/*
 * nnp_soe_core.c — ZWRT-SOE Generic Zero-sk_buff Tunnel Bypass Core
 *
 * Manages IDM Q8/Q14 (plus Q9/Q10 4Q reservation) batch RX, 64-deep OOO
 * rx_pool repost, SOE_TX_MEM_WC write-combine TX slab pool, 70B outer
 * encapsulation template resolution, nnp_coord epoch invalidation, and
 * shared BTTL SEC PD1/PD2 Batch-32 dispatch.
 */
#include <linux/dma-mapping.h>
#include <linux/dma-map-ops.h>
#include <linux/cache.h>
#include <linux/etherdevice.h>
#include <linux/if_pppox.h>
#include <linux/if_vlan.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/netdevice.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/udp.h>
#include <net/dst.h>
#include <net/ip.h>
#include <net/ip6_route.h>
#include <net/neighbour.h>
#include <net/route.h>

#include "nnp_kmod.h"
#include "nnp_coord.h"
#include "nnp_pon_hw.h"
#include "nnp_soe_core.h"
#include "nnp_soe_ipsec.h"

static inline int nnp_soe_q_to_slot(u8 idm_q)
{
	switch (idm_q) {
	case NNP_FW_SOE_RX_Q0:
		return 0;
	case NNP_FW_SOE_RX_Q1:
		return 1;
	case NNP_FW_SOE_RX_Q2:
		return 2;
	case NNP_FW_SOE_RX_Q3:
		return 3;
	default:
		return -1;
	}
}

static void nnp_soe_coord_inval_cb(struct nnp_kmod_priv *vpriv, u8 flags)
{
	struct nnp_soe_core *core = vpriv ? vpriv->soe_ctx : NULL;
	u8 bid;

	if (!core)
		return;
	for (bid = 1U; bid < NNP_SOE_MAX_BACKENDS; bid++) {
		const struct nnp_soe_ops *ops = READ_ONCE(core->backends[bid]);
		void *bctx = READ_ONCE(core->backend_ctx[bid]);

		if (ops && ops->on_epoch_stale)
			ops->on_epoch_stale(bctx, core, flags);
	}
}

static void nnp_soe_sec_comp_cb(void *cb_priv,
				const struct zx_sec_soe_comp *comps,
				u32 count)
{
	struct nnp_soe_core *core = cb_priv;
	u32 start = 0U;

	if (unlikely(!core || !comps || !count))
		return;
	atomic64_add(count, &core->sec_completed);

	while (start < count) {
		u8 bid = comps[start].ctx.backend_id;
		u32 run = 1U;

		while (start + run < count &&
		       comps[start + run].ctx.backend_id == bid)
			run++;

		if (likely(bid > 0U && bid < NNP_SOE_MAX_BACKENDS)) {
			const struct nnp_soe_ops *ops =
				READ_ONCE(core->backends[bid]);
			void *bctx = READ_ONCE(core->backend_ctx[bid]);

			if (likely(ops && ops->complete_sec_batch)) {
				ops->complete_sec_batch(bctx, core,
							&comps[start], run);
				start += run;
				continue;
			}
		}

		/* Orphan completion fallback: release slab + repost rx_buf */
		{
			u16 repost[NNP_SOE_BATCH_SIZE];
			u16 n_rep = 0U;
			u32 i;

			for (i = 0U; i < run; i++) {
				const struct zx_sec_soe_ctx *c =
					&comps[start + i].ctx;

				if (c->tx_slab_idx < NNP_SOE_TX_SLAB_COUNT)
					nnp_soe_slab_free_one(core,
							      c->tx_slab_idx);
				if (c->rx_buf_idx < NNP_IDM_RX_BUF_COUNT)
					repost[n_rep++] = c->rx_buf_idx;
			}
			if (n_rep)
				nnp_soe_repost_rx_bufs(core, NNP_FW_SOE_RX_Q0,
						       repost, n_rep);
		}
		start += run;
	}
}

static void nnp_soe_flush_q_stage(struct nnp_soe_core *core, u8 idm_q,
				  struct nnp_soe_q_stage *qs)
{
	u16 start = 0U, n = qs->count;

	if (!n)
		return;
	qs->count = 0U;
	atomic_add((int)n, &qs->inflight);
	atomic64_add(n, &core->rx_enqueued);

	while (start < n) {
		u8 bid = qs->pkts[start].backend_id;
		u8 is_tx = qs->pkts[start].is_tx_redir;
		u16 run = 1U;
		u32 taken = 0U;

		while (start + run < n &&
		       qs->pkts[start + run].backend_id == bid &&
		       qs->pkts[start + run].is_tx_redir == is_tx)
			run++;

		if (likely(bid > 0U && bid < NNP_SOE_MAX_BACKENDS)) {
			const struct nnp_soe_ops *ops =
				READ_ONCE(core->backends[bid]);
			void *bctx = READ_ONCE(core->backend_ctx[bid]);

			if (likely(ops)) {
				if (is_tx && ops->submit_tx_batch)
					taken = ops->submit_tx_batch(
						bctx, core, &qs->pkts[start], run);
				else if (!is_tx && ops->submit_rx_batch)
					taken = ops->submit_rx_batch(
						bctx, core, &qs->pkts[start], run);
			}
		}

		if (unlikely(taken < run)) {
			u16 drop_ids[NNP_SOE_BATCH_SIZE];
			u16 i, nd = 0U;

			for (i = (u16)taken; i < run; i++)
				drop_ids[nd++] = qs->pkts[start + i].rx_buf_idx;
			nnp_soe_repost_rx_bufs(core, idm_q, drop_ids, nd);
		}
		start += run;
	}
}

static bool nnp_soe_rx_hook(void *soe_ctx, u8 idm_q, u16 rx_buf_idx,
			    u32 w1, u32 m3)
{
	struct nnp_soe_core *core = soe_ctx;
	int qslot;
	struct nnp_soe_q_stage *qs;
	struct nnp_soe_rx_pkt *p;
	u8 tag, bid;

	if (unlikely(!core || !READ_ONCE(core->sec_h)))
		return false;

	tag = nnp_fw_soe_m3_tag(m3);
	bid = nnp_fw_soe_m3_backend(m3);
	if (unlikely(bid == 0U || bid >= NNP_SOE_MAX_BACKENDS ||
		     !READ_ONCE(core->backends[bid])))
		return false;

	qslot = nnp_soe_q_to_slot(idm_q);
	if (unlikely(qslot < 0))
		qslot = 0;
	qs = &core->q_stage[qslot];

	if (unlikely(atomic_read(&qs->inflight) + (int)qs->count >=
		     (int)NNP_SOE_RX_INFLIGHT_CAP)) {
		atomic64_inc(&core->rx_backpressure);
		return false;
	}

	p = &qs->pkts[qs->count++];
	p->rx_buf_idx = rx_buf_idx;
	p->pkt_len = (u16)nnp_fw_idm_desc_len(w1);
	p->src_port6 = nnp_fw_idm_desc_src_port(w1);
	p->idm_q = idm_q;
	p->backend_id = bid;
	p->tnl_type = nnp_fw_soe_m3_tnl_type(m3);
	p->tunnel_id = nnp_fw_soe_m3_tunnel_id(m3);
	p->is_tx_redir = (tag == NNP_FW_SOE_M3_TAG_TX) ? 1U : 0U;
	p->m3 = m3;

	if (qs->count >= NNP_SOE_BATCH_SIZE)
		nnp_soe_flush_q_stage(core, idm_q, qs);
	return true;
}

static void nnp_soe_rx_flush_hook(void *soe_ctx, u8 idm_q)
{
	struct nnp_soe_core *core = soe_ctx;
	int qslot;

	if (unlikely(!core))
		return;
	qslot = nnp_soe_q_to_slot(idm_q);
	if (qslot < 0)
		return;
	if (core->q_stage[qslot].count)
		nnp_soe_flush_q_stage(core, idm_q, &core->q_stage[qslot]);
}

static void nnp_soe_repost_rx_bufs_impl(struct nnp_soe_core *core,
				      const u16 *buf_ids, u16 cnt,
				      const u16 q_debits[NNP_SOE_MAX_RX_QS],
				      bool skip_sync);

static void nnp_soe_tx_reclaim_batch_hook(void *soe_ctx,
					  const u16 *slab_ids, u16 slab_cnt,
					  const u16 *rx_ids, const u8 *rx_qs,
					  u16 rx_cnt)
{
	struct nnp_soe_core *core = soe_ctx;

	if (unlikely(!core))
		return;
	if (slab_cnt)
		nnp_soe_slab_free_batch(core, slab_ids, slab_cnt);
	if (rx_cnt) {
		u16 q_debits[NNP_SOE_MAX_RX_QS] = { 0 };
		u16 i;

		for (i = 0U; i < rx_cnt; i++) {
			int qslot = nnp_soe_q_to_slot(rx_qs[i]);

			q_debits[qslot >= 0 ? qslot : 0]++;
		}
		/* Zero-copy TX/RX already evicted CPU-touched cachelines before IDM TX */
		nnp_soe_repost_rx_bufs_impl(core, rx_ids, rx_cnt, q_debits, true);
	}
}

static void nnp_soe_tx_napi_wake(void *wake_priv)
{
	struct nnp_soe_core *core = wake_priv;

	if (likely(core && core->vpriv))
		napi_schedule_irqoff(&core->vpriv->base.napi);
}

static void nnp_soe_rx_napi_wake(void *wake_priv)
{
	struct nnp_soe_core *core = wake_priv;

	if (likely(core && core->vpriv && core->vpriv->local_napi_enabled))
		napi_schedule_irqoff(&core->vpriv->local_napi);
}

static u32 nnp_soe_napi_poll_hook(void *soe_ctx, u8 group, u32 budget)
{
	struct nnp_soe_core *core = soe_ctx;
	struct zx_sec_soe_handle *h;
	u8 dir = (group == 0U) ? ZX_SEC_SOE_ENC : ZX_SEC_SOE_DEC;
	u32 total = 0U;

	if (unlikely(!core || !READ_ONCE(core->napi_sec_poll)))
		return 0U;
	h = READ_ONCE(core->sec_h);
	if (unlikely(!h))
		return 0U;

	while (total < budget) {
		u32 want = min_t(u32, budget - total, NNP_SOE_BATCH_SIZE);
		u32 n = zx_sec_soe_drain_dir(h, dir, core->napi_comps[dir],
					     want);
		if (!n)
			break;
		nnp_soe_sec_comp_cb(core, core->napi_comps[dir], n);
		total += n;
		if (n < want)
			break;
	}
	return total;
}

static bool nnp_soe_napi_arm_hook(void *soe_ctx, u8 group)
{
	struct nnp_soe_core *core = soe_ctx;
	struct zx_sec_soe_handle *h;
	u8 dir = (group == 0U) ? ZX_SEC_SOE_ENC : ZX_SEC_SOE_DEC;

	if (unlikely(!core || !READ_ONCE(core->napi_sec_poll)))
		return false;
	h = READ_ONCE(core->sec_h);
	if (unlikely(!h))
		return false;
	return zx_sec_soe_arm_irq_if_inflight(h, dir);
}

int nnp_soe_slab_alloc_batch(struct nnp_soe_core *core, u16 *out_ids, u16 count)
{
	unsigned long flags;
	u16 taken = 0U;

	if (unlikely(!core || !out_ids || !count))
		return 0;

	spin_lock_irqsave(&core->slab_lock, flags);
	while (taken < count && core->slab_free_count > 0U) {
		out_ids[taken++] = core->slab_free_ring[core->slab_free_head];
		core->slab_free_head = (core->slab_free_head + 1U) &
				       (NNP_SOE_TX_SLAB_COUNT - 1U);
		core->slab_free_count--;
	}
	spin_unlock_irqrestore(&core->slab_lock, flags);

	if (unlikely(taken < count))
		atomic64_add(count - taken, &core->slab_alloc_fail);
	return (int)taken;
}

void nnp_soe_slab_free_one(struct nnp_soe_core *core, u16 slab_idx)
{
	unsigned long flags;

	if (unlikely(!core || slab_idx >= NNP_SOE_TX_SLAB_COUNT))
		return;

	spin_lock_irqsave(&core->slab_lock, flags);
	if (likely(core->slab_free_count < NNP_SOE_TX_SLAB_COUNT)) {
		core->slab_free_ring[core->slab_free_tail] = slab_idx;
		core->slab_free_tail = (core->slab_free_tail + 1U) &
				       (NNP_SOE_TX_SLAB_COUNT - 1U);
		core->slab_free_count++;
	}
	spin_unlock_irqrestore(&core->slab_lock, flags);
}

void nnp_soe_slab_free_batch(struct nnp_soe_core *core, const u16 *ids, u16 count)
{
	unsigned long flags;
	u16 i;

	if (unlikely(!core || !ids || !count))
		return;

	spin_lock_irqsave(&core->slab_lock, flags);
	for (i = 0U; i < count; i++) {
		if (unlikely(ids[i] >= NNP_SOE_TX_SLAB_COUNT))
			continue;
		if (likely(core->slab_free_count < NNP_SOE_TX_SLAB_COUNT)) {
			core->slab_free_ring[core->slab_free_tail] = ids[i];
			core->slab_free_tail = (core->slab_free_tail + 1U) &
					       (NNP_SOE_TX_SLAB_COUNT - 1U);
			core->slab_free_count++;
		}
	}
	spin_unlock_irqrestore(&core->slab_lock, flags);
}

static void nnp_soe_repost_rx_bufs_impl(struct nnp_soe_core *core,
				      const u16 *buf_ids, u16 cnt,
				      const u16 q_debits[NNP_SOE_MAX_RX_QS],
				      bool skip_sync)
{
	struct nnp_priv *priv;
	u16 i;

	if (unlikely(!core || !buf_ids || !cnt))
		return;
	priv = &core->vpriv->base;

	if (!skip_sync) {
		/*
		 * R1 ARM64 cache discipline: invalidate only the 128B header
		 * region touched by CPU before handing buffers back to IDM DMA.
		 */
		if (nnp_soe_use_dcache_batch(core)) {
			for (i = 0U; i < cnt; i++) {
				u16 idx = buf_ids[i];

				if (unlikely(idx >= NNP_IDM_RX_BUF_COUNT))
					continue;
				nnp_soe_dcache_inval_nosync(
					priv->rx_pool[idx].virt, 128U);
			}
			nnp_soe_dcache_sync();
		} else {
			for (i = 0U; i < cnt; i++) {
				u16 idx = buf_ids[i];

				if (unlikely(idx >= NNP_IDM_RX_BUF_COUNT))
					continue;
				dma_sync_single_for_device(
					priv->dev, priv->rx_pool[idx].dma,
					128U, DMA_FROM_DEVICE);
			}
		}
	}
	nnp_idm_soe_repost_batch(core->vpriv, buf_ids, cnt);
	atomic64_add(cnt, &core->rx_reposted);

	if (q_debits) {
		for (i = 0U; i < NNP_SOE_MAX_RX_QS; i++) {
			if (!q_debits[i])
				continue;
			if (unlikely(atomic_sub_return((int)q_debits[i],
						       &core->q_stage[i].inflight) < 0))
				atomic_set(&core->q_stage[i].inflight, 0);
		}
	}
}

void nnp_soe_repost_rx_bufs_multi(struct nnp_soe_core *core,
				  const u16 *buf_ids, u16 cnt,
				  const u16 q_debits[NNP_SOE_MAX_RX_QS])
{
	nnp_soe_repost_rx_bufs_impl(core, buf_ids, cnt, q_debits, false);
}

void nnp_soe_repost_rx_bufs(struct nnp_soe_core *core, u8 idm_q,
			    const u16 *buf_ids, u16 cnt)
{
	u16 q_debits[NNP_SOE_MAX_RX_QS] = { 0 };
	int qslot = nnp_soe_q_to_slot(idm_q);

	if (qslot >= 0)
		q_debits[qslot] = cnt;
	nnp_soe_repost_rx_bufs_multi(core, buf_ids, cnt, q_debits);
}

u32 nnp_soe_sec_submit_batch(struct nnp_soe_core *core,
			     const struct zx_sec_soe_req *reqs, u32 count)
{
	struct zx_sec_soe_handle *h;
	u32 sent;

	if (unlikely(!core || !reqs || !count))
		return 0U;
	h = READ_ONCE(core->sec_h);
	if (unlikely(!h))
		return 0U;
	sent = zx_sec_soe_submit_batch(h, reqs, count);
	atomic64_add(sent, &core->sec_submitted);
	if (unlikely(sent < count))
		atomic64_add(count - sent, &core->sec_ring_full);
	return sent;
}

u32 nnp_soe_sec_submit_dir(struct nnp_soe_core *core, u8 dir,
			   const struct zx_sec_soe_req *reqs, u32 count)
{
	struct zx_sec_soe_handle *h;
	u32 sent;

	if (unlikely(!core || !reqs || !count))
		return 0U;
	h = READ_ONCE(core->sec_h);
	if (unlikely(!h))
		return 0U;
	if (likely(READ_ONCE(core->napi_sec_poll)))
		sent = zx_sec_soe_submit_dir(h, dir, reqs, count);
	else
		sent = zx_sec_soe_submit_batch(h, reqs, count);
	atomic64_add(sent, &core->sec_submitted);
	if (unlikely(sent < count))
		atomic64_add(count - sent, &core->sec_ring_full);
	return sent;
}

u32 nnp_soe_sec_key_alloc(struct nnp_soe_core *core,
			  const u8 *cipher_key, u8 cipher_key_len,
			  const u8 *auth_key, u8 auth_key_len)
{
	struct zx_sec_soe_handle *h;

	if (unlikely(!core))
		return 0U;
	h = READ_ONCE(core->sec_h);
	if (unlikely(!h))
		return 0U;
	return zx_sec_soe_key_alloc(h, cipher_key, cipher_key_len,
				    auth_key, auth_key_len);
}

void nnp_soe_sec_key_free(struct nnp_soe_core *core, u32 key_phys)
{
	struct zx_sec_soe_handle *h;

	if (unlikely(!core || !key_phys))
		return;
	h = READ_ONCE(core->sec_h);
	if (likely(h))
		zx_sec_soe_key_free(h, key_phys);
}

void nnp_soe_sec_drain(struct nnp_soe_core *core)
{
	struct zx_sec_soe_handle *h;

	if (!core)
		return;
	if (READ_ONCE(core->napi_sec_poll)) {
		if (core->vpriv) {
			napi_schedule(&core->vpriv->base.napi);
			napi_schedule(&core->vpriv->local_napi);
		}
		return;
	}
	h = READ_ONCE(core->sec_h);
	if (h)
		(void)zx_sec_soe_drain(h);
}

u16 nnp_soe_idm_tx_batch(struct nnp_soe_core *core,
			 const struct nnp_soe_tx_desc *descs, u16 count)
{
	u16 sent;

	if (unlikely(!core || !descs || !count))
		return 0U;
	sent = nnp_idm_tx_submit_soe_batch(core->vpriv, descs, count);
	atomic64_add(sent, &core->tx_idm_submitted);
	if (unlikely(sent < count))
		atomic64_add(count - sent, &core->tx_idm_drops);
	return sent;
}

int nnp_soe_tunnel_acquire_sec(struct nnp_soe_core *core)
{
	int rc = 0;

	if (!core)
		return -EINVAL;
	mutex_lock(&core->sec_lock);
	if (core->active_tunnels == 0) {
		struct zx_sec_soe_handle *h =
			zx_sec_soe_acquire(nnp_soe_sec_comp_cb, core,
					   &core->sec_caps);
		if (!h) {
			rc = -ENODEV;
			goto out_unlock;
		}
		if (core->sec_caps.dedicated_dual_q) {
			if (zx_sec_soe_set_napi_wake(h, ZX_SEC_SOE_ENC,
						     nnp_soe_tx_napi_wake,
						     core) == 0 &&
			    zx_sec_soe_set_napi_wake(h, ZX_SEC_SOE_DEC,
						     nnp_soe_rx_napi_wake,
						     core) == 0) {
				WRITE_ONCE(core->napi_sec_poll, true);
			} else {
				(void)zx_sec_soe_set_napi_wake(
					h, ZX_SEC_SOE_ENC, NULL, NULL);
				(void)zx_sec_soe_set_napi_wake(
					h, ZX_SEC_SOE_DEC, NULL, NULL);
				WRITE_ONCE(core->napi_sec_poll, false);
			}
		} else {
			WRITE_ONCE(core->napi_sec_poll, false);
		}
		smp_wmb();
		WRITE_ONCE(core->sec_h, h);
		if (core->vpriv && core->vpriv->base.nppt_base)
			writel(200000U, core->vpriv->base.nppt_base +
					NNP_IDM_BASE + 0x0038U);
	}
	core->active_tunnels++;
	nnp_coord_set_soe_active_tunnels(core->vpriv, core->active_tunnels);
out_unlock:
	mutex_unlock(&core->sec_lock);
	return rc;
}

void nnp_soe_tunnel_release_sec(struct nnp_soe_core *core)
{
	struct zx_sec_soe_handle *h = NULL;

	if (!core)
		return;
	mutex_lock(&core->sec_lock);
	if (core->active_tunnels > 0)
		core->active_tunnels--;
	nnp_coord_set_soe_active_tunnels(core->vpriv, core->active_tunnels);
	if (core->active_tunnels == 0 && core->sec_h) {
		h = core->sec_h;
		WRITE_ONCE(core->napi_sec_poll, false);
		WRITE_ONCE(core->sec_h, NULL);
		smp_wmb();
		if (core->vpriv) {
			napi_synchronize(&core->vpriv->base.napi);
			if (core->vpriv->local_napi_enabled)
				napi_synchronize(&core->vpriv->local_napi);
		}
		if (core->vpriv && core->vpriv->base.nppt_base)
			writel(50000U, core->vpriv->base.nppt_base +
				       NNP_IDM_BASE + 0x0038U);
		zx_sec_soe_release(h);
	}
	mutex_unlock(&core->sec_lock);
}

int nnp_soe_register_backend(struct nnp_soe_core *core,
			     const struct nnp_soe_ops *ops, void *bctx)
{
	if (!core || !ops || ops->backend_id == 0U ||
	    ops->backend_id >= NNP_SOE_MAX_BACKENDS)
		return -EINVAL;
	if (ops->tx_mem_mode != SOE_TX_MEM_WC)
		return -EOPNOTSUPP;
	WRITE_ONCE(core->backend_ctx[ops->backend_id], bctx);
	smp_wmb();
	WRITE_ONCE(core->backends[ops->backend_id], ops);
	return 0;
}

void nnp_soe_unregister_backend(struct nnp_soe_core *core, u8 backend_id)
{
	if (!core || backend_id == 0U || backend_id >= NNP_SOE_MAX_BACKENDS)
		return;
	WRITE_ONCE(core->backends[backend_id], NULL);
	synchronize_rcu();
	WRITE_ONCE(core->backend_ctx[backend_id], NULL);
}

static bool nnp_soe_resolve_dev_hw_port(struct nnp_kmod_priv *vpriv,
					struct net_device *dev,
					u8 *out_port6, u8 *out_is_pon,
					u32 *out_meta4, u16 *out_vid)
{
	struct nnp_priv *priv = &vpriv->base;
	struct net_device *real = dev;
	u16 vid = 0U;
	unsigned int i;

	if (is_vlan_dev(real)) {
		vid = vlan_dev_vlan_id(real);
		real = vlan_dev_real_dev(real);
	}
	if (out_vid)
		*out_vid = vid;

	if (real == READ_ONCE(priv->pon_ndev) ||
	    (!READ_ONCE(priv->pon_ndev) && priv->has_pon_port &&
	     real == priv->primary_ndev &&
	     priv->primary_hw_port == priv->pon_hw_port)) {
		u16 qid9 = 0U, gem_id = 0U;
		int prc;

		*out_port6 = priv->has_pon_port ? priv->pon_hw_port :
			     NNP_FW_PON_UPLINK_HW_PORT;
		*out_is_pon = 1U;
		prc = nnp_pon_resolve_offload_uplink(priv, vid, &qid9, &gem_id);
		if (prc && vpriv->v2_drv)
			prc = nnp_pon_lookup_gem_by_vlan(vpriv->v2_drv,
							 vid & 0x0fffU,
							 &gem_id, &qid9);
		if (!prc)
			*out_meta4 = nnp_fw_pon_tx_meta4((u8)(qid9 >> 3),
							 (u8)(qid9 & 7U),
							 gem_id);
		else
			*out_meta4 = nnp_fw_pon_tx_meta4(0U, 0U, 0x0400U);
		return true;
	}
	if (real == priv->primary_ndev) {
		*out_port6 = priv->primary_hw_port;
		*out_is_pon = 0U;
		*out_meta4 = 0x08000000U;
		return true;
	}
	for (i = 0U; i < ARRAY_SIZE(priv->ge_ports); i++) {
		if (priv->ge_ports[i].ndev == real) {
			*out_port6 = priv->ge_ports[i].hw_port;
			*out_is_pon = 0U;
			*out_meta4 = 0x08000000U;
			return true;
		}
	}
	return false;
}

int nnp_soe_resolve_outer_hdr_v4(struct nnp_soe_core *core,
				 __be32 saddr, __be32 daddr, u8 proto,
				 __be16 sport, __be16 dport,
				 struct nnp_soe_outer_hdr *out)
{
	struct flowi4 fl4;
	struct rtable *rt;
	struct neighbour *n;
	struct net_device *dev;
	u8 port6 = 0U, is_pon = 0U;
	u32 meta4 = 0U;
	u16 vid = 0U;
	u8 *p;
	struct iphdr *iph;

	if (!core || !out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	memset(&fl4, 0, sizeof(fl4));
	fl4.saddr = saddr;
	fl4.daddr = daddr;
	fl4.flowi4_proto = proto;

	rt = ip_route_output_key(&init_net, &fl4);
	if (IS_ERR(rt))
		return PTR_ERR(rt);

	dev = rt->dst.dev;
	if (!dev || !nnp_soe_resolve_dev_hw_port(core->vpriv, dev,
						 &port6, &is_pon,
						 &meta4, &vid)) {
		ip_rt_put(rt);
		return -EOPNOTSUPP;
	}

	n = dst_neigh_lookup(&rt->dst, &daddr);
	if (!n || !(n->nud_state & NUD_VALID)) {
		if (n)
			neigh_release(n);
		ip_rt_put(rt);
		return -EHOSTUNREACH;
	}

	p = out->hdr;
	ether_addr_copy(p, n->ha);
	ether_addr_copy(p + ETH_ALEN, dev->dev_addr);
	p += 2 * ETH_ALEN;
	if (vid) {
		put_unaligned_be16(ETH_P_8021Q, p);
		put_unaligned_be16(vid, p + 2);
		p += 4;
	}
	put_unaligned_be16(ETH_P_IP, p);
	p += 2;

	out->l3_off = (u8)(p - out->hdr);
	iph = (struct iphdr *)p;
	iph->version = 4;
	iph->ihl = 5;
	iph->tos = 0;
	iph->tot_len = 0;
	iph->id = 0;
	iph->frag_off = htons(IP_DF);
	iph->ttl = 64;
	iph->protocol = proto;
	iph->check = 0;
	iph->saddr = saddr ? saddr : fl4.saddr;
	iph->daddr = daddr;
	p += sizeof(*iph);

	out->l4_off = (u8)(p - out->hdr);
	if (proto == IPPROTO_UDP) {
		struct udphdr *uh = (struct udphdr *)p;

		uh->source = sport;
		uh->dest = dport;
		uh->len = 0;
		uh->check = 0;
		p += sizeof(*uh);
		out->has_udp = 1U;
	}

	out->hdr_len = (u8)(p - out->hdr);
	out->dst_port6 = port6;
	out->is_pon = is_pon;
	out->is_ipv6 = 0U;
	out->tx_meta4 = meta4;
	out->outer_mtu = (u16)min_t(unsigned int, dev->mtu,
				    NNP_SOE_TX_SLAB_BYTES - out->l3_off);
	out->outer_epoch = nnp_coord_get_soe_outer_epoch(core->vpriv);
	out->valid = 1U;

	neigh_release(n);
	ip_rt_put(rt);
	return 0;
}

int nnp_soe_resolve_outer_hdr_v6(struct nnp_soe_core *core,
				 const struct in6_addr *saddr,
				 const struct in6_addr *daddr, u8 proto,
				 __be16 sport, __be16 dport,
				 struct nnp_soe_outer_hdr *out)
{
#if IS_ENABLED(CONFIG_IPV6)
	struct flowi6 fl6;
	struct dst_entry *dst;
	struct neighbour *n;
	struct net_device *dev;
	u8 port6 = 0U, is_pon = 0U;
	u32 meta4 = 0U;
	u16 vid = 0U;
	u8 *p;
	struct ipv6hdr *ip6h;

	if (!core || !saddr || !daddr || !out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	memset(&fl6, 0, sizeof(fl6));
	fl6.saddr = *saddr;
	fl6.daddr = *daddr;
	fl6.flowi6_proto = proto;

	dst = ip6_route_output(&init_net, NULL, &fl6);
	if (!dst || dst->error) {
		if (dst)
			dst_release(dst);
		return -EHOSTUNREACH;
	}

	dev = dst->dev;
	if (!dev || !nnp_soe_resolve_dev_hw_port(core->vpriv, dev,
						 &port6, &is_pon,
						 &meta4, &vid)) {
		dst_release(dst);
		return -EOPNOTSUPP;
	}

	n = dst_neigh_lookup(dst, daddr);
	if (!n || !(n->nud_state & NUD_VALID)) {
		if (n)
			neigh_release(n);
		dst_release(dst);
		return -EHOSTUNREACH;
	}

	p = out->hdr;
	ether_addr_copy(p, n->ha);
	ether_addr_copy(p + ETH_ALEN, dev->dev_addr);
	p += 2 * ETH_ALEN;
	if (vid) {
		put_unaligned_be16(ETH_P_8021Q, p);
		put_unaligned_be16(vid, p + 2);
		p += 4;
	}
	put_unaligned_be16(ETH_P_IPV6, p);
	p += 2;

	out->l3_off = (u8)(p - out->hdr);
	ip6h = (struct ipv6hdr *)p;
	ip6h->version = 6;
	ip6h->priority = 0;
	memset(ip6h->flow_lbl, 0, sizeof(ip6h->flow_lbl));
	ip6h->payload_len = 0;
	ip6h->nexthdr = proto;
	ip6h->hop_limit = 64;
	ip6h->saddr = *saddr;
	ip6h->daddr = *daddr;
	p += sizeof(*ip6h);

	out->l4_off = (u8)(p - out->hdr);
	if (proto == IPPROTO_UDP) {
		struct udphdr *uh = (struct udphdr *)p;

		uh->source = sport;
		uh->dest = dport;
		uh->len = 0;
		uh->check = 0;
		p += sizeof(*uh);
		out->has_udp = 1U;
	}

	out->hdr_len = (u8)(p - out->hdr);
	out->dst_port6 = port6;
	out->is_pon = is_pon;
	out->is_ipv6 = 1U;
	out->tx_meta4 = meta4;
	out->outer_mtu = (u16)min_t(unsigned int, dev->mtu,
				    NNP_SOE_TX_SLAB_BYTES - out->l3_off);
	out->outer_epoch = nnp_coord_get_soe_outer_epoch(core->vpriv);
	out->valid = 1U;

	neigh_release(n);
	dst_release(dst);
	return 0;
#else
	return -EOPNOTSUPP;
#endif
}

int nnp_soe_core_init(struct nnp_kmod_priv *vpriv)
{
	struct nnp_soe_core *core;
	size_t slab_bytes = (size_t)NNP_SOE_TX_SLAB_COUNT *
			    NNP_SOE_TX_SLAB_BYTES;
	u32 i;
	int rc;

	if (!vpriv || !vpriv->base.dev)
		return -EINVAL;

	core = kzalloc(sizeof(*core), GFP_KERNEL);
	if (!core)
		return -ENOMEM;

	core->vpriv = vpriv;
	core->dev = vpriv->base.dev;
	atomic_set(&core->soe_enabled, 1);
	atomic_set(&core->zerocopy_enabled, 1);
	core->dcache_batch_avail = IS_ENABLED(CONFIG_ARM64) &&
				   !dev_is_dma_coherent(core->dev) &&
				   cache_line_size() == 64U &&
				   !get_dma_ops(core->dev);
	atomic_set(&core->dcache_batch_enabled,
		   core->dcache_batch_avail ? 1 : 0);
	spin_lock_init(&core->slab_lock);
	mutex_init(&core->sec_lock);

	core->slab_free_ring = kcalloc(NNP_SOE_TX_SLAB_COUNT,
				       sizeof(*core->slab_free_ring),
				       GFP_KERNEL);
	if (!core->slab_free_ring) {
		kfree(core);
		return -ENOMEM;
	}
	for (i = 0U; i < NNP_SOE_TX_SLAB_COUNT; i++)
		core->slab_free_ring[i] = (u16)i;
	core->slab_free_count = NNP_SOE_TX_SLAB_COUNT;

	core->tx_slab_virt = dma_alloc_attrs(core->dev, slab_bytes,
					     &core->tx_slab_dma, GFP_KERNEL,
					     DMA_ATTR_WRITE_COMBINE);
	if (!core->tx_slab_virt || upper_32_bits(core->tx_slab_dma) != 0U) {
		if (core->tx_slab_virt)
			dma_free_attrs(core->dev, slab_bytes,
				       core->tx_slab_virt, core->tx_slab_dma,
				       DMA_ATTR_WRITE_COMBINE);
		kfree(core->slab_free_ring);
		kfree(core);
		return -ENOMEM;
	}

	WRITE_ONCE(vpriv->soe_ctx, core);
	WRITE_ONCE(vpriv->soe_tx_reclaim_batch_cb, nnp_soe_tx_reclaim_batch_hook);
	WRITE_ONCE(vpriv->soe_napi_poll_cb, nnp_soe_napi_poll_hook);
	WRITE_ONCE(vpriv->soe_napi_arm_cb, nnp_soe_napi_arm_hook);
	WRITE_ONCE(vpriv->soe_rx_flush_cb, nnp_soe_rx_flush_hook);
	smp_wmb();
	WRITE_ONCE(vpriv->soe_rx_cb, nnp_soe_rx_hook);
	nnp_coord_register_soe_inval_cb(vpriv, nnp_soe_coord_inval_cb);

	rc = nnp_soe_ipsec_init(vpriv, core);
	if (rc) {
		dev_warn(core->dev,
			 "nnp_soe_core: ipsec backend init failed (%d); core active without IPsec\n",
			 rc);
	}
	dev_info(core->dev,
		 "nnp_soe_core initialized: WC tx_slab=%u*%uB dma=%pad\n",
		 NNP_SOE_TX_SLAB_COUNT, NNP_SOE_TX_SLAB_BYTES,
		 &core->tx_slab_dma);
	return 0;
}

void nnp_soe_core_exit(struct nnp_kmod_priv *vpriv)
{
	struct nnp_soe_core *core;
	size_t slab_bytes = (size_t)NNP_SOE_TX_SLAB_COUNT *
			    NNP_SOE_TX_SLAB_BYTES;

	if (!vpriv)
		return;
	core = vpriv->soe_ctx;
	if (!core)
		return;

	nnp_coord_register_soe_inval_cb(vpriv, NULL);
	WRITE_ONCE(vpriv->soe_rx_cb, NULL);
	WRITE_ONCE(vpriv->soe_rx_flush_cb, NULL);
	WRITE_ONCE(vpriv->soe_napi_poll_cb, NULL);
	WRITE_ONCE(vpriv->soe_napi_arm_cb, NULL);
	WRITE_ONCE(core->napi_sec_poll, false);
	smp_wmb();
	napi_synchronize(&vpriv->base.napi);
	if (vpriv->local_napi_enabled)
		napi_synchronize(&vpriv->local_napi);
	synchronize_rcu();

	nnp_soe_ipsec_exit(vpriv, core);
	if (core->sec_h) {
		zx_sec_soe_release(core->sec_h);
		core->sec_h = NULL;
	}
	WRITE_ONCE(vpriv->soe_tx_reclaim_batch_cb, NULL);
	WRITE_ONCE(vpriv->soe_ctx, NULL);

	dma_free_attrs(core->dev, slab_bytes, core->tx_slab_virt,
		       core->tx_slab_dma, DMA_ATTR_WRITE_COMBINE);
	kfree(core->slab_free_ring);
	kfree(core);
}

void nnp_soe_core_set_enabled(struct nnp_kmod_priv *vpriv, bool enabled)
{
	struct nnp_soe_core *core = vpriv ? vpriv->soe_ctx : NULL;

	if (!core)
		return;
	atomic_set(&core->soe_enabled, enabled ? 1 : 0);
	nnp_coord_inval_soe_async(vpriv, NNP_COORD_INVAL_F_SOE_SA |
					 NNP_COORD_INVAL_F_RESYNC_FT);
}

bool nnp_soe_core_is_enabled(const struct nnp_soe_core *core)
{
	return core && atomic_read(&core->soe_enabled) != 0;
}

void nnp_soe_core_reset_stats(struct nnp_kmod_priv *vpriv)
{
	struct nnp_soe_core *core = vpriv ? vpriv->soe_ctx : NULL;

	if (!core)
		return;
	atomic64_set(&core->rx_enqueued, 0);
	atomic64_set(&core->rx_backpressure, 0);
	atomic64_set(&core->rx_reposted, 0);
	atomic64_set(&core->slab_alloc_fail, 0);
	atomic64_set(&core->sec_submitted, 0);
	atomic64_set(&core->sec_completed, 0);
	atomic64_set(&core->sec_ring_full, 0);
	atomic64_set(&core->tx_idm_submitted, 0);
	atomic64_set(&core->tx_idm_drops, 0);
	nnp_soe_ipsec_reset_stats();
}

ssize_t nnp_soe_core_debugfs_ctl_write(struct nnp_kmod_priv *vpriv,
				       const char *buf, size_t len)
{
	char cmd[32];
	size_t n = min(len, sizeof(cmd) - 1U);

	if (!vpriv || !vpriv->soe_ctx)
		return -ENODEV;
	memcpy(cmd, buf, n);
	cmd[n] = '\0';
	strim(cmd);

	if (!strcmp(cmd, "enable") || !strcmp(cmd, "1") || !strcmp(cmd, "on")) {
		nnp_soe_core_set_enabled(vpriv, true);
		return (ssize_t)len;
	}
	if (!strcmp(cmd, "disable") || !strcmp(cmd, "0") || !strcmp(cmd, "off")) {
		nnp_soe_core_set_enabled(vpriv, false);
		return (ssize_t)len;
	}
	if (!strcmp(cmd, "reset_stats") || !strcmp(cmd, "reset")) {
		nnp_soe_core_reset_stats(vpriv);
		return (ssize_t)len;
	}
	if (!strcmp(cmd, "zerocopy 1") || !strcmp(cmd, "zc 1")) {
		struct nnp_soe_core *core = vpriv->soe_ctx;

		atomic_set(&core->zerocopy_enabled, 1);
		return (ssize_t)len;
	}
	if (!strcmp(cmd, "zerocopy 0") || !strcmp(cmd, "zc 0")) {
		struct nnp_soe_core *core = vpriv->soe_ctx;

		atomic_set(&core->zerocopy_enabled, 0);
		return (ssize_t)len;
	}
	if (!strcmp(cmd, "dcache_batch 1") || !strcmp(cmd, "dcb 1")) {
		struct nnp_soe_core *core = vpriv->soe_ctx;

		atomic_set(&core->dcache_batch_enabled,
			   core->dcache_batch_avail ? 1 : 0);
		return (ssize_t)len;
	}
	if (!strcmp(cmd, "dcache_batch 0") || !strcmp(cmd, "dcb 0")) {
		struct nnp_soe_core *core = vpriv->soe_ctx;

		atomic_set(&core->dcache_batch_enabled, 0);
		return (ssize_t)len;
	}
	if (!strncmp(cmd, "idm_ticks ", 10)) {
		u32 ticks = 0U;

		if (kstrtou32(cmd + 10, 0, &ticks) == 0 &&
		    ticks >= 5000U && ticks <= 500000U &&
		    vpriv->base.nppt_base) {
			writel(ticks, vpriv->base.nppt_base + NNP_IDM_BASE +
				      0x0038U);
			return (ssize_t)len;
		}
		return -EINVAL;
	}
	return -EINVAL;
}

void nnp_soe_core_debugfs_show(struct seq_file *m, struct nnp_kmod_priv *vpriv)
{
	struct nnp_soe_core *core = vpriv ? vpriv->soe_ctx : NULL;

	if (!core) {
		seq_puts(m, "soe: inactive\n");
		return;
	}
	seq_printf(m,
		   "soe_core: enabled=%d zerocopy=%d dcache_batch=%d napi_sec=%u active_tunnels=%d outer_epoch=%llu sa_epoch=%llu slab_free=%u/%u\n"
		   "  sec: acquired=%u dual_q=%u enc_q=PD%u dec_q=PD%u mux=%u sub=%lld cmp=%lld full=%lld\n"
		   "  idm: rx_enq=%lld rx_bp=%lld rx_rep=%lld tx_sub=%lld tx_drop=%lld slab_fail=%lld\n"
		   "  q_inflight: Q14=%d Q8=%d Q9=%d Q10=%d\n",
		   atomic_read(&core->soe_enabled),
		   atomic_read(&core->zerocopy_enabled),
		   nnp_soe_use_dcache_batch(core) ? 1 : 0,
		   READ_ONCE(core->napi_sec_poll) ? 1U : 0U,
		   core->active_tunnels,
		   (unsigned long long)nnp_coord_get_soe_outer_epoch(vpriv),
		   (unsigned long long)nnp_coord_get_soe_sa_epoch(vpriv),
		   READ_ONCE(core->slab_free_count), NNP_SOE_TX_SLAB_COUNT,
		   core->sec_h ? 1U : 0U,
		   core->sec_caps.dedicated_dual_q ? 1U : 0U,
		   core->sec_caps.enc_hw_q, core->sec_caps.dec_hw_q,
		   core->sec_caps.mux_pd0 ? 1U : 0U,
		   (long long)atomic64_read(&core->sec_submitted),
		   (long long)atomic64_read(&core->sec_completed),
		   (long long)atomic64_read(&core->sec_ring_full),
		   (long long)atomic64_read(&core->rx_enqueued),
		   (long long)atomic64_read(&core->rx_backpressure),
		   (long long)atomic64_read(&core->rx_reposted),
		   (long long)atomic64_read(&core->tx_idm_submitted),
		   (long long)atomic64_read(&core->tx_idm_drops),
		   (long long)atomic64_read(&core->slab_alloc_fail),
		   atomic_read(&core->q_stage[0].inflight),
		   atomic_read(&core->q_stage[1].inflight),
		   atomic_read(&core->q_stage[2].inflight),
		   atomic_read(&core->q_stage[3].inflight));
	nnp_soe_ipsec_debugfs_show(m, core);
}

/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * nnp_soe_core.h — ZWRT-SOE Generic Zero-sk_buff Tunnel Bypass Core
 *
 * Protocol-agnostic datapath shell shared across Batch-32 protocol plugins:
 *   - Phase 1: `soe_ipsec_sec` (standard IPsec ESP via BTTL SEC PD1/PD2)
 *   - Reserved: `soe_easytier_sec` (UDP AES-GCM via BTTL SEC),
 *               `soe_wg_neon` (WireGuard via NEON + SOE_TX_MEM_CACHED)
 */
#ifndef NNP_SOE_CORE_H
#define NNP_SOE_CORE_H

#include <linux/atomic.h>
#include <linux/types.h>
#include <linux/spinlock.h>
#include <linux/zx279133-sec-soe.h>

struct nnp_kmod_priv;
struct seq_file;

#define NNP_SOE_BATCH_SIZE		32U
#define NNP_SOE_MAX_BACKENDS		4U
#define NNP_SOE_MAX_RX_QS		4U
#define NNP_SOE_RX_INFLIGHT_CAP		512U
#define NNP_SOE_TX_SLAB_COUNT		2048U
#define NNP_SOE_TX_SLAB_BYTES		2048U
#define NNP_SOE_OUTER_HDR_MAX		70U

enum nnp_soe_tx_mem_mode {
	SOE_TX_MEM_WC = 1,	/* DMA_ATTR_WRITE_COMBINE (BTTL SEC DMA dst) */
	SOE_TX_MEM_CACHED = 2,	/* Reserved for future CPU-inline NEON backends */
};

struct nnp_soe_rx_pkt {
	u16 rx_buf_idx;
	u16 pkt_len;
	u8  src_port6;
	u8  idm_q;
	u8  backend_id;
	u8  tnl_type;
	u16 tunnel_id;
	u8  is_tx_redir;
	u8  pad0;
	u32 m3;
};

struct nnp_soe_outer_hdr {
	u8  hdr[NNP_SOE_OUTER_HDR_MAX];
	u8  hdr_len;
	u8  l3_off;
	u8  l4_off;
	u8  dst_port6;
	u8  is_pon;
	u8  is_ipv6;
	u8  has_udp;
	u8  valid;
	u32 tx_meta4;
	u16 outer_mtu;
	u16 pad0;
	u64 outer_epoch;
};

struct nnp_soe_core;

struct nnp_soe_ops {
	u8 backend_id;
	enum nnp_soe_tx_mem_mode tx_mem_mode;
	u32 (*submit_tx_batch)(void *bctx, struct nnp_soe_core *core,
			       const struct nnp_soe_rx_pkt *pkts, u32 count);
	u32 (*submit_rx_batch)(void *bctx, struct nnp_soe_core *core,
			       const struct nnp_soe_rx_pkt *pkts, u32 count);
	void (*complete_sec_batch)(void *bctx, struct nnp_soe_core *core,
				   const struct zx_sec_soe_comp *comps,
				   u32 count);
	void (*on_epoch_stale)(void *bctx, struct nnp_soe_core *core,
			       u8 inval_flags);
};

struct nnp_soe_q_stage {
	struct nnp_soe_rx_pkt pkts[NNP_SOE_BATCH_SIZE];
	u16 count;
	u16 pad0;
	atomic_t inflight;
} ____cacheline_aligned_in_smp;

struct nnp_soe_core {
	struct nnp_kmod_priv *vpriv;
	struct device *dev;

	/* WC TX slab pool (SOE_TX_MEM_WC, zero dma_sync on SEC DMA dst) */
	u8 *tx_slab_virt;
	dma_addr_t tx_slab_dma;
	spinlock_t slab_lock;
	u16 *slab_free_ring;
	u32 slab_free_head;
	u32 slab_free_tail;
	u32 slab_free_count;

	/* Per-IDM-RX-queue staging (indexed 0..3 -> Q14, Q8, Q9, Q10) */
	struct nnp_soe_q_stage q_stage[NNP_SOE_MAX_RX_QS];

	/* Shared BTTL SEC PD1/PD2 async pool (lazily acquired on active tunnels) */
	struct mutex sec_lock;
	struct zx_sec_soe_handle *sec_h;
	struct zx_sec_soe_caps sec_caps;
	int active_tunnels;

	/* Registered Batch-32 protocol plugins (1..3) */
	const struct nnp_soe_ops *backends[NNP_SOE_MAX_BACKENDS];
	void *backend_ctx[NNP_SOE_MAX_BACKENDS];

	/* Runtime enable, zero-copy & batched dcache switches (1=active, 0=fallback) */
	atomic_t soe_enabled;
	atomic_t zerocopy_enabled;
	atomic_t dcache_batch_enabled;
	bool dcache_batch_avail;
	bool napi_sec_poll;
	struct zx_sec_soe_comp napi_comps[2][NNP_SOE_BATCH_SIZE];

	/* Counters */
	atomic64_t rx_enqueued;
	atomic64_t rx_backpressure;
	atomic64_t rx_reposted;
	atomic64_t slab_alloc_fail;
	atomic64_t sec_submitted;
	atomic64_t sec_completed;
	atomic64_t sec_ring_full;
	atomic64_t tx_idm_submitted;
	atomic64_t tx_idm_drops;
};

int nnp_soe_core_init(struct nnp_kmod_priv *vpriv);
void nnp_soe_core_exit(struct nnp_kmod_priv *vpriv);

int nnp_soe_register_backend(struct nnp_soe_core *core,
			     const struct nnp_soe_ops *ops, void *bctx);
void nnp_soe_unregister_backend(struct nnp_soe_core *core, u8 backend_id);

int nnp_soe_tunnel_acquire_sec(struct nnp_soe_core *core);
void nnp_soe_tunnel_release_sec(struct nnp_soe_core *core);

int nnp_soe_slab_alloc_batch(struct nnp_soe_core *core, u16 *out_ids, u16 count);
void nnp_soe_slab_free_one(struct nnp_soe_core *core, u16 slab_idx);
void nnp_soe_slab_free_batch(struct nnp_soe_core *core, const u16 *ids, u16 count);

static inline u8 *nnp_soe_slab_virt(struct nnp_soe_core *core, u16 slab_idx)
{
	return core->tx_slab_virt + ((size_t)slab_idx * NNP_SOE_TX_SLAB_BYTES);
}

static inline dma_addr_t nnp_soe_slab_dma(struct nnp_soe_core *core, u16 slab_idx)
{
	return core->tx_slab_dma + ((dma_addr_t)slab_idx * NNP_SOE_TX_SLAB_BYTES);
}

void nnp_soe_repost_rx_bufs(struct nnp_soe_core *core, u8 idm_q,
			    const u16 *buf_ids, u16 cnt);
void nnp_soe_repost_rx_bufs_multi(struct nnp_soe_core *core,
				  const u16 *buf_ids, u16 cnt,
				  const u16 q_debits[NNP_SOE_MAX_RX_QS]);
u32 nnp_soe_sec_submit_batch(struct nnp_soe_core *core,
			     const struct zx_sec_soe_req *reqs, u32 count);
u32 nnp_soe_sec_submit_dir(struct nnp_soe_core *core, u8 dir,
			   const struct zx_sec_soe_req *reqs, u32 count);
u32 nnp_soe_sec_key_alloc(struct nnp_soe_core *core,
			  const u8 *cipher_key, u8 cipher_key_len,
			  const u8 *auth_key, u8 auth_key_len);
void nnp_soe_sec_key_free(struct nnp_soe_core *core, u32 key_phys);
void nnp_soe_sec_drain(struct nnp_soe_core *core);
static inline bool nnp_soe_core_zerocopy_enabled(const struct nnp_soe_core *core)
{
	return core && atomic_read(&core->zerocopy_enabled) != 0;
}
u16 nnp_soe_idm_tx_batch(struct nnp_soe_core *core,
			 const struct nnp_soe_tx_desc *descs, u16 count);

int nnp_soe_resolve_outer_hdr_v4(struct nnp_soe_core *core,
				 __be32 saddr, __be32 daddr, u8 proto,
				 __be16 sport, __be16 dport,
				 struct nnp_soe_outer_hdr *out);
int nnp_soe_resolve_outer_hdr_v6(struct nnp_soe_core *core,
				 const struct in6_addr *saddr,
				 const struct in6_addr *daddr, u8 proto,
				 __be16 sport, __be16 dport,
				 struct nnp_soe_outer_hdr *out);

void nnp_soe_core_set_enabled(struct nnp_kmod_priv *vpriv, bool enabled);
bool nnp_soe_core_is_enabled(const struct nnp_soe_core *core);
void nnp_soe_core_reset_stats(struct nnp_kmod_priv *vpriv);
ssize_t nnp_soe_core_debugfs_ctl_write(struct nnp_kmod_priv *vpriv,
				       const char *buf, size_t len);
void nnp_soe_core_debugfs_show(struct seq_file *m, struct nnp_kmod_priv *vpriv);

static inline bool nnp_soe_use_dcache_batch(const struct nnp_soe_core *core)
{
	return IS_ENABLED(CONFIG_ARM64) && core && core->dcache_batch_avail &&
	       atomic_read(&core->dcache_batch_enabled) != 0;
}

/*
 * Batched ARM64 non-coherent DMA cache maintenance (64B CTR_EL0 line size).
 * Exact semantic equivalent of dma_sync_single_for_cpu/device on linear
 * dma_direct RAM, deferring the single trailing dsb(sy) to batch end.
 */
static inline void nnp_soe_dcache_inval_nosync(const void *va, size_t len)
{
#ifdef CONFIG_ARM64
	unsigned long start = (unsigned long)va;
	unsigned long end = start + len;

	if (unlikely(!len))
		return;
	if (start & 63UL) {
		unsigned long aligned = start & ~63UL;

		asm volatile("dc civac, %0" :: "r"(aligned) : "memory");
		start = aligned + 64UL;
	}
	if (start < end && (end & 63UL)) {
		unsigned long aligned = end & ~63UL;

		asm volatile("dc civac, %0" :: "r"(aligned) : "memory");
		end = aligned;
	}
	for (; start < end; start += 64UL)
		asm volatile("dc ivac, %0" :: "r"(start) : "memory");
#else
	(void)va;
	(void)len;
#endif
}

static inline void nnp_soe_dcache_clean_inval_nosync(const void *va, size_t len)
{
#ifdef CONFIG_ARM64
	unsigned long addr = (unsigned long)va & ~63UL;
	unsigned long end = (unsigned long)va + len;

	if (unlikely(!len))
		return;
	for (; addr < end; addr += 64UL)
		asm volatile("dc civac, %0" :: "r"(addr) : "memory");
#else
	(void)va;
	(void)len;
#endif
}

static inline void nnp_soe_dcache_sync(void)
{
#ifdef CONFIG_ARM64
	asm volatile("dsb sy" ::: "memory");
#endif
}

#endif /* NNP_SOE_CORE_H */

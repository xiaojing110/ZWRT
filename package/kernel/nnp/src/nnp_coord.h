// SPDX-License-Identifier: GPL-2.0-only
/*
 * nnp_coord.h — Internal Coordination Layer for NNP Acceleration Modules
 *
 * Provides:
 *   1. Dual-granularity seqlock_t read-only logical views (`nnp_coord_snap`
 *      and stack-safe `nnp_coord_brief`) with 0 MMIO and 0 datapath_lock.
 *   2. Zero-torn atomic projection for proxy FakeIP / TUN_DPORT admission.
 *   3. Unified static invalidation convergence (`nnp_coord_inval_async` for
 *      atomic/lockless producers and `nnp_coord_inval_locked` under
 *      `datapath_lock`) with lock-outside `nf_flow_table_hw_resync`.
 */
#ifndef __NNP_COORD_H__
#define __NNP_COORD_H__

#include <linux/types.h>
#include <linux/if_ether.h>

#include "nnp_ext_api.h"

struct nnp_kmod_priv;
struct seq_file;

enum nnp_coord_inval_kind {
	NNP_COORD_INVAL_NONE = 0,
	NNP_COORD_INVAL_PORT_MASK = 1,
	NNP_COORD_INVAL_MAC = 2,
	NNP_COORD_INVAL_IP4 = 3,
	NNP_COORD_INVAL_IP6 = 4,
	NNP_COORD_INVAL_POLICY_TUN = 5,
	NNP_COORD_INVAL_POLICY_QOS = 6,
	NNP_COORD_INVAL_PON_L2B = 7,
	NNP_COORD_INVAL_SOE_TUNNEL = 8,
};

#define NNP_COORD_INVAL_F_FLUSH_ALL	(1U << 0)
#define NNP_COORD_INVAL_F_RESYNC_FT	(1U << 1)
#define NNP_COORD_INVAL_F_SOE_OUTER	(1U << 2)
#define NNP_COORD_INVAL_F_SOE_SA	(1U << 3)
#define NNP_COORD_INVAL_F_SOE_OUTER_SOFT (1U << 4)

struct nnp_coord_inval_ev {
	u8  kind;
	u8  flags;
	u16 wcid12;
	u32 ip4_h;		/* Host byte order */
	u64 port_mask;
	u32 ip6_h[4];		/* Host byte order words */
	u8  mac[ETH_ALEN];
	u8  pad0[2];
};

#define NNP_COORD_TUN_GUARD_OFF		0U
#define NNP_COORD_TUN_GUARD_DRY_RUN	1U
#define NNP_COORD_TUN_GUARD_ENFORCE	2U

int nnp_coord_init(struct nnp_kmod_priv *vpriv);
void nnp_coord_quiesce(struct nnp_kmod_priv *vpriv);
void nnp_coord_free(struct nnp_kmod_priv *vpriv);

/* Lockless-reader snapshot refresh (pure RAM shadows, 0 MMIO, 0 RCLR128) */
void nnp_coord_refresh_snapshot(struct nnp_kmod_priv *vpriv);

/* Caller holds `vpriv->base.datapath_lock`. */
void nnp_coord_sync_tun_guard_locked(struct nnp_kmod_priv *vpriv);

u64 nnp_coord_bump_policy_epoch(struct nnp_kmod_priv *vpriv);
u64 nnp_coord_get_policy_epoch(const struct nnp_kmod_priv *vpriv);

/* Atomic-safe asynchronous invalidation enqueue (safe in atomic_notifier) */
void nnp_coord_inval_async(struct nnp_kmod_priv *vpriv,
			   const struct nnp_coord_inval_ev *ev);
void nnp_coord_inval_pon_l2b_async(struct nnp_kmod_priv *vpriv);
u64 nnp_coord_get_pon_l2b_inval_gen(const struct nnp_kmod_priv *vpriv);

typedef void (*nnp_coord_soe_inval_fn)(struct nnp_kmod_priv *vpriv, u8 flags);
u64 nnp_coord_bump_soe_outer_epoch(struct nnp_kmod_priv *vpriv);
u64 nnp_coord_get_soe_outer_epoch(const struct nnp_kmod_priv *vpriv);
u64 nnp_coord_bump_soe_sa_epoch(struct nnp_kmod_priv *vpriv);
u64 nnp_coord_get_soe_sa_epoch(const struct nnp_kmod_priv *vpriv);
void nnp_coord_inval_soe_async(struct nnp_kmod_priv *vpriv, u8 flags);
void nnp_coord_set_soe_active_tunnels(struct nnp_kmod_priv *vpriv, int count);
void nnp_coord_register_soe_inval_cb(struct nnp_kmod_priv *vpriv,
				     nnp_coord_soe_inval_fn fn);

/* Synchronous invalidation dispatch; caller holds `vpriv->base.datapath_lock`. */
u32 nnp_coord_inval_locked(struct nnp_kmod_priv *vpriv,
			   const struct nnp_coord_inval_ev *ev,
			   bool *out_need_resync);

void nnp_coord_record_inval_stats(struct nnp_kmod_priv *vpriv, u32 evicted);

/* Admission reasons returned via `out_reason` for TRACE dry-run & debugfs */
#define NNP_ADMIT_REASON_NONE		0U
#define NNP_ADMIT_REASON_TUN_FAKEIP	1U
#define NNP_ADMIT_REASON_TUN_DPORT	2U
#define NNP_ADMIT_REASON_EXT_HOOK	3U
#define NNP_ADMIT_REASON_SOE_TUNNEL	4U

enum nnp_admit_verdict nnp_coord_eval_admit(struct nnp_kmod_priv *vpriv,
					    const struct nnp_admit_flow_ctx *ctx,
					    struct nnp_admit_tags *out_tags,
					    bool dry_run,
					    u8 *out_reason);
int nnp_coord_set_tun_guard_mode(struct nnp_kmod_priv *vpriv, u8 mode);
u8 nnp_coord_get_tun_guard_mode(const struct nnp_kmod_priv *vpriv);
void nnp_coord_admit_debugfs_show(struct seq_file *m,
				  struct nnp_kmod_priv *vpriv);
void nnp_coord_pipeline_debugfs_show(struct seq_file *m,
				     struct nnp_kmod_priv *vpriv);
long nnp_coord_pipeline_query_ioctl(struct nnp_kmod_priv *vpriv,
				    void __user *argp);

/* Global singleton helper for external modules calling `nnp_ext_api.h` */
struct nnp_kmod_priv *nnp_coord_get_primary_vpriv(void);

#endif /* __NNP_COORD_H__ */

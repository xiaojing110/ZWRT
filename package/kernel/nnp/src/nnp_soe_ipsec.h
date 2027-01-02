/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * nnp_soe_ipsec.h — ZWRT-SOE Phase 1 IPsec ESP Hardware Offload Plugin
 * (`soe_ipsec_sec`, `xfrm_dev_ops` + BTTL SEC PD1/PD2 Batch-32 backend).
 */
#ifndef NNP_SOE_IPSEC_H
#define NNP_SOE_IPSEC_H

#include <linux/types.h>

struct net_device;
struct nnp_kmod_priv;
struct nnp_soe_core;
struct seq_file;

int nnp_soe_ipsec_init(struct nnp_kmod_priv *vpriv, struct nnp_soe_core *core);
void nnp_soe_ipsec_exit(struct nnp_kmod_priv *vpriv, struct nnp_soe_core *core);
void nnp_soe_ipsec_attach_netdev(struct nnp_kmod_priv *vpriv,
				 struct net_device *ndev);
int nnp_soe_ipsec_lookup_tx_by_handle(u64 offload_handle,
				      u16 *out_tunnel_id,
				      u16 *out_inner_mtu,
				      u32 *out_sa_epoch,
				      u8 *out_base_q4);
bool nnp_soe_ipsec_has_active_rx(void);
void nnp_soe_ipsec_track_rx_v4(u8 in_port, u8 proto, u32 sip_h, u32 dip_h,
			       u16 sport, u16 dport, u64 cookie);
void nnp_soe_ipsec_track_rx_v6(u8 in_port, u8 proto, const u32 sip_h[4],
			       const u32 dip_h[4], u16 sport, u16 dport,
			       u64 cookie);
void nnp_soe_ipsec_untrack_rx_cookie(u64 cookie);
void nnp_soe_ipsec_untrack_rx_all(void);
void nnp_soe_ipsec_reset_stats(void);
void nnp_soe_ipsec_debugfs_show(struct seq_file *m, struct nnp_soe_core *core);

#endif /* NNP_SOE_IPSEC_H */

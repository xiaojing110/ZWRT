// SPDX-License-Identifier: GPL-2.0-only
/*
 * nnp_kmod.c — ZWRT NNP Full Real-Hardware Bare-Metal Kernel Driver &
 * In-Kernel Silicon Probe Engine (`nnp.ko`).
 *
 * Architecture & Counter-Proof Closures:
 *   - `CP-DBG-01`: Full bare-metal NPPT/BMU/TM/SE cold bringup, 16-queue IDM RX/TX
 *     DMA + NAPI, `lan1` 2.5G XMAC0/XPCS0/Uni-SerDes `phylink` + `lan2..lan4`
 *     SMAC1..3, `pon` + `/dev/zte-pon` (`nnp_pon_dev`), `nnp-tap0`, and `TC_SETUP_FT`
 *     5,120-cell ZCAM flow offload (`base` at offset 0 of `nnp_kmod_priv`);
 *   - `CP-DBG-02`: `adapter_start_pc` (`12128` on `ZX279133` / `16224` on `ZX279132`)
 *     `SPA[0,1..6,10/12,14,15]` + `PKT_TYPE` finalizer + 12-slot `BIT(15)` OMCI RX
 *     trampoline at `adapter_base - 12` (`[12116..12128)` / `[16212..16224)`),
 *     preserving `ad80` (`ad80[7]` -> `cpu_tx_pon_fcs_tail_pc`) & `iram_rt == 0`;
 *   - `CP-DBG-03/06/08`: Live SMMU0 ERAM + 20-way/16-way ZCAM `PROBE-01..08`
 *     table fixture installer + real-silicon IDM `SPA[src_hw_port]` stimulus
 *     injector + NAPI `Q5` `0x02905008` punt observer + `probe_results.json`;
 *   - `FG-027/082/130/139/142`: Safe reverse teardown, ZX279133 1-ref NPPT clock
 *     floor, zero TX HW CSUM on LAN/`pon`, and guarded PON TOPCRM/XGMAC MMIO.
 *
 * Every function strictly `< 512B` AArch64 stack frame (`-Wframe-larger-than=512`).
 */
#include <linux/bitfield.h>
#include <linux/clk.h>
#include <linux/clk-provider.h>
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/etherdevice.h>
#include <linux/ethtool.h>
#include <linux/firmware.h>
#include <linux/hash.h>
#include <linux/if_vlan.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/log2.h>
#include <linux/mfd/syscon.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <net/netevent.h>
#include <net/neighbour.h>
#include <linux/of.h>
#include <linux/of_mdio.h>
#include <linux/of_net.h>
#include <linux/of_platform.h>
#include <linux/of_reserved_mem.h>
#include <linux/phy.h>
#include <linux/platform_device.h>
#include <linux/regmap.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <linux/vmalloc.h>

#include <linux/if_bridge.h>
#include <linux/inetdevice.h>
#include <linux/rtnetlink.h>
#include <linux/workqueue.h>
#if IS_ENABLED(CONFIG_IPV6)
#include <net/addrconf.h>
#include <net/ipv6.h>
#endif
#include <net/gso.h>
#include <net/switchdev.h>

#include "nnp_kmod.h"
#include "nnp_ext_internal.h"
#include "nnp_coord.h"
#include "nnp_soe_core.h"

static struct platform_driver nnp_platform_driver;
static void nnp_l2b_h_q5_igmp_tap(struct nnp_kmod_priv *vpriv,
				  struct net_device *rx_dev,
				  const struct sk_buff *skb);
static void nnp_kmod_seed_tnl_rss_locked(struct nnp_kmod_priv *vpriv);
#define NNP_FTTR_CB_MAGIC	0x46545000U
#define NNP_FTTR_CB_MAGIC_MASK	0xfffff000U
#define NNP_FTTR_NO_GEM		0x0fffU

static void nnp_fttr_learn_rx(struct nnp_kmod_priv *vpriv, const u8 *smac,
			      u16 vid12, u16 gem16);
static u16 nnp_fttr_lookup_tx_gem(struct nnp_kmod_priv *vpriv, const u8 *dmac,
				  u16 vid12);
static u16 nnp_fttr_lookup_sa_gem(struct nnp_kmod_priv *vpriv, const u8 *smac,
				  u16 vid12);
static u32 nnp_fttr_peer_onu_mask(struct nnp_kmod_priv *vpriv, u8 src_onu,
				  u16 in_gem, u16 peer_gems[32]);
static void nnp_fttr_skb_mark_ingress(struct sk_buff *skb, u16 gem16);
static u16 nnp_fttr_skb_take_ingress(struct sk_buff *skb,
				     const struct net_device *ndev);
static inline u8 nnp_fttr_gem_to_onu_id(u16 gem16);
static void nnp_fttr_fdb_evict_mac(struct nnp_kmod_priv *vpriv, const u8 *mac,
				   u16 vid12);
static int nnp_fttr_up_hw_sync_locked(struct nnp_kmod_priv *vpriv);
static void nnp_fttr_sync_work_fn(struct work_struct *work);
static bool nnp_l2_fdb_shadow_has_port_locked(const struct nnp_kmod_priv *vpriv,
					      const u8 *dmac, u16 vid12,
					      u8 hw_port);
static void nnp_fttr_restore_l2_fdb_slots(struct nnp_kmod_priv *vpriv,
					  const unsigned long *recheck);
static void nnp_l2_fdb_flush_port_locked(struct nnp_kmod_priv *vpriv,
					 u8 hw_port);

static int nnp_inetaddr_event(struct notifier_block *nb, unsigned long event,
			      void *ptr)
{
	struct nnp_kmod_priv *vpriv =
		container_of(nb, struct nnp_kmod_priv, inetaddr_nb);
	struct in_ifaddr *ifa = ptr;
	struct nnp_coord_inval_ev ev;

	if (event != NETDEV_DOWN || !ifa || !ifa->ifa_local ||
	    ipv4_is_loopback(ifa->ifa_local))
		return NOTIFY_DONE;

	memset(&ev, 0, sizeof(ev));
	ev.kind = NNP_COORD_INVAL_IP4;
	ev.flags = NNP_COORD_INVAL_F_RESYNC_FT;
	ev.ip4_h = ntohl(ifa->ifa_local);
	nnp_coord_inval_async(vpriv, &ev);
	return NOTIFY_DONE;
}

#if IS_ENABLED(CONFIG_IPV6)
/* Runs under atomic_notifier_chain: strictly non-blocking (`inval_async`). */
static int nnp_inet6addr_event(struct notifier_block *nb, unsigned long event,
			       void *ptr)
{
	struct nnp_kmod_priv *vpriv =
		container_of(nb, struct nnp_kmod_priv, inet6addr_nb);
	struct inet6_ifaddr *ifa6 = ptr;
	struct nnp_coord_inval_ev ev;
	int k;

	if (event != NETDEV_DOWN || !ifa6)
		return NOTIFY_DONE;
	if (ipv6_addr_type(&ifa6->addr) &
	    (IPV6_ADDR_LOOPBACK | IPV6_ADDR_LINKLOCAL))
		return NOTIFY_DONE;

	memset(&ev, 0, sizeof(ev));
	ev.kind = NNP_COORD_INVAL_IP6;
	ev.flags = NNP_COORD_INVAL_F_RESYNC_FT;
	for (k = 0; k < 4; ++k)
		ev.ip6_h[k] = ntohl(ifa6->addr.s6_addr32[k]);
	nnp_coord_inval_async(vpriv, &ev);
	return NOTIFY_DONE;
}
#endif

static const struct nnp_chip_caps nnp_chip_caps_133 = {
	.chip_subdir = "zx279133",
	.chip_id = NNP_CHIP_ZX279133,
	.zcam_ways = 20U,
	.spa_attr22_pkt_type = false,
	.fg082_clk_floor = true,
	.iram_max_pc = 12288U,
};

static const struct nnp_chip_caps nnp_chip_caps_132 = {
	.chip_subdir = "zx279132",
	.chip_id = NNP_CHIP_ZX279132,
	.zcam_ways = 16U,
	.spa_attr22_pkt_type = true,
	.fg082_clk_floor = false,
	.iram_max_pc = 16384U,
};

#define NNP_PON_TOP_RST_REG		0x240000U
#define NNP_PON_XGMAC_BASE		0x058000U
#define NNP_PON_RUNT_TX_140_REG		0x140140U
#define NNP_ZCAM_WR_DONE		0x050000U
#define NNP_ZCAM_WR_CMD			0x050004U
#define NNP_ZCAM_WR_DATA		0x050008U
#define NNP_ZCAM_RD_LAST		0x05008cU
#define NNP_PLCR_DEFAULT_DIV		62500U
#define NNP_PLCR_MODE3_BASE_133		40960U
#define NNP_PLCR_MODE3_BASE_132		45056U

#define NNP_DRV_NAME			"nnp"
#define NNP_DBG_DIR_NAME		"nnp"
#define NNP_FW_SUBDIR			"nnp"
#define NNP_IRQ_RX_NAME			"nnp-rx"
#define NNP_IRQ_LOCAL_NAME		"nnp-local"
#define NNP_IRQ_IDM_NAME		"nnp-idm"

/*
 * Silicon-proven disjoint IDM RX IRQ groups (identical across ZX279132 & ZX279133):
 *   - Group 0 (`rx_irq`, `0x0044`): Q0..Q3, Q12..Q15 (`0x0000f00f`, CPU0 + TX reclaim)
 *   - Group 1 (`local_irq`, `0x0050`): Q4..Q11 (`0x00000ff0`, CPU1)
 *   - Group 2 (`idm_irq`, `0x0048`): Q16..Q23 (`0x00ff0000`, WOE/Reorder traps, CPU2 on 4-core / CPU1 on 2-core)
 */
#define NNP_IDM_RX_GROUP0_MASK		0x0000f00fU
#define NNP_IDM_RX_GROUP1_MASK		0x00000ff0U
#define NNP_IDM_RX_GROUP2_MASK		0x00ff0000U
#define NNP_IDM_RX_IRQ_MASK		(NNP_IDM_RX_GROUP0_MASK | \
					 NNP_IDM_RX_GROUP1_MASK | \
					 NNP_IDM_RX_GROUP2_MASK)

enum nnp_fw_profile {
	NNP_PROF_BASELINE = 0,
	NNP_PROF_MC       = 1,
	NNP_PROF_NNP    = 2,
	NNP_PROF_XLATE    = 3,
	NNP_PROF_XLATE_MC = 4,
};

static char *fw_name;
module_param(fw_name, charp, 0444);
MODULE_PARM_DESC(fw_name, "NNP fused firmware path (" NNP_FW_SUBDIR "/zx279133/nnp.bin by default)");

static bool defer_fw;
module_param(defer_fw, bool, 0444);
MODULE_PARM_DESC(defer_fw, "Defer initial firmware load until debugfs load_fw command");

static bool hw_flow_offload = true;
module_param(hw_flow_offload, bool, 0644);
MODULE_PARM_DESC(hw_flow_offload, "Enable Linux TC_SETUP_FT 5,120-cell ZCAM flow offload (default: true)");

static bool fg082_keep_clk_floor = true;
module_param(fg082_keep_clk_floor, bool, 0644);
MODULE_PARM_DESC(fg082_keep_clk_floor,
		 "FG-082 ZX279133 erratum guard: keep 1-ref NPPT clock floor on rmmod");

static bool allow_probe_fw;
module_param(allow_probe_fw, bool, 0644);
MODULE_PARM_DESC(allow_probe_fw,
		 "Allow loading IS_PROBE_FW silicon probe firmware via load_fw");

static bool probe_force_all_tx;
module_param(probe_force_all_tx, bool, 0644);
MODULE_PARM_DESC(probe_force_all_tx,
		 "Force live IDM DMA TX injection on unplugged PON/LAN ports during run_probes");

static bool disable_tx;
module_param(disable_tx, bool, 0444);
MODULE_PARM_DESC(disable_tx,
		 "Keep PON optical laser dark at boot until activated via /dev/zte-pon");

static int initial_mode = -1;
module_param(initial_mode, int, 0444);
MODULE_PARM_DESC(initial_mode,
		 "Initial PON mode override (-1=SoC default, 0=gpon, 1=xgpon, 2=xgspon, 3..5=epon)");

bool nnp_pon_param_disable_tx(void)
{
	return READ_ONCE(disable_tx);
}

int nnp_pon_param_initial_mode(void)
{
	return READ_ONCE(initial_mode);
}

static const char * const nnp_clock_names[NNP_NUM_CLOCKS] = {
	"idm-aclk", "tm-aclk", "pclk", "smac-wclk", "woe1-wclk", "mac-wclk",
};

static void nnp_clocks_put_safe(struct nnp_kmod_priv *vpriv)
{
	struct nnp_priv *priv = &vpriv->base;
	u32 i;

	if (vpriv->pon_clk_enabled_by_us && vpriv->pon_clk) {
		clk_disable_unprepare(vpriv->pon_clk);
		vpriv->pon_clk_enabled_by_us = false;
	}
	if (!vpriv->clocks_enabled_by_us)
		return;
	vpriv->clocks_enabled_by_us = false;

	for (i = 0U; i < NNP_NUM_CLOCKS; ++i) {
		if (priv->clk_was_enabled[i] && priv->clocks[i].clk)
			clk_disable_unprepare(priv->clocks[i].clk);
		else if ((!vpriv->caps->fg082_clk_floor || !fg082_keep_clk_floor) &&
			 priv->clocks[i].clk)
			clk_disable_unprepare(priv->clocks[i].clk);
	}
}

static inline u32 nnp_idm_tx_doorbell_reg(unsigned int q)
{
	return q == 0U ? 0x0080U : 4U * (q + 39U);
}

static inline u32 nnp_idm_tx_done_reg(unsigned int q)
{
	return q == 0U ? 0x0084U : 4U * (q + 42U);
}

static struct net_device *nnp_ndev_for_hw_port(struct nnp_priv *priv,
					       u8 hw_port)
{
	struct nnp_kmod_priv *vpriv = nnp_from_base(priv);
	u8 prim = priv->primary_hw_port ?
		  priv->primary_hw_port : NNP_DEFAULT_PRIMARY_HW_PORT;
	struct net_device *pon_ndev = READ_ONCE(priv->pon_ndev);
	struct net_device *wifi_ndev = NULL;
	u32 i;

	if ((hw_port >= 16U && hw_port <= 47U) ||
	    (hw_port >= 49U && hw_port <= 53U)) {
		rcu_read_lock();
		wifi_ndev = nnp_wifi_ndev_for_vport_rcu(vpriv, hw_port);
		rcu_read_unlock();
		if (wifi_ndev)
			return wifi_ndev;
	}
	if (priv->companion_port && hw_port == NNP_NNP_FTTR_UNI_PORT) {
		struct net_device *fdev = READ_ONCE(priv->companion_fttr_ndev);

		if (fdev)
			return fdev;
	}
	if (pon_ndev && hw_port == priv->pon_hw_port)
		return pon_ndev;
	if (hw_port == prim)
		return priv->primary_ndev;
	for (i = 0U; i < priv->ge_port_count; ++i) {
		if (priv->ge_ports[i].active &&
		    priv->ge_ports[i].hw_port == hw_port)
			return priv->ge_ports[i].ndev;
	}
	return priv->primary_ndev;
}

static void nnp_q0_reclaim_locked(struct nnp_priv *priv)
{
	void __iomem *idm = priv->nppt_base + NNP_IDM_BASE;
	u16 hw_done = readl(idm + nnp_idm_tx_done_reg(NNP_IDM_OMCI_TX_QUEUE)) &
		      0xffffU;
	u16 delta = hw_done - priv->q0_tx_done_hw;

	/* Preserve the modulo-16-bit observation before the existing clamp.
	 * A backwards step alone cannot distinguish a wrap from a device reset.
	 */
	priv->q0_stats.done_delta += delta;
	if (hw_done < priv->q0_tx_done_hw)
		priv->q0_stats.done_wraps++;
	if (delta > priv->q0_tx_pending) {
		priv->q0_stats.excess_events++;
		priv->q0_stats.excess += delta - priv->q0_tx_pending;
		delta = priv->q0_tx_pending;
	}
	priv->q0_stats.reclaimed += delta;
	priv->q0_tx_done_hw = hw_done;
	priv->q0_tx_pending -= delta;
}

/* Shared exported symbol for `nnp_pon_uapi.o` */
int nnp_idm_q0_xmit_omci(struct nnp_priv *priv, const u8 *wire_in,
			  u16 wire_in_len, u16 omcc_gem_id, bool add_ppu_hdr)
{
	struct nnp_kmod_priv *vpriv;
	void __iomem *idm;
	struct nnp_idm_desc *desc;
	u32 addr0_le = 0U, body_le[7];
	u16 prod, slot_idx, dma_wire_len = 0U;
	u8 *slot_buf;
	dma_addr_t slot_dma;
	unsigned long flags;
	int err;

	if (!priv || !priv->hw_ready || !priv->q0_tx_buf || !wire_in)
		return -ENODEV;
	vpriv = nnp_from_base(priv);
	idm = priv->nppt_base + NNP_IDM_BASE;

	spin_lock_irqsave(&priv->q0_tx_lock, flags);
	nnp_q0_reclaim_locked(priv);
	if (priv->q0_tx_pending >= NNP_IDM_Q0_SLOTS) {
		priv->q0_stats.full++;
		spin_unlock_irqrestore(&priv->q0_tx_lock, flags);
		return -ENOSPC;
	}
	prod = priv->q0_tx_prod;
	slot_idx = prod & (NNP_IDM_Q0_SLOTS - 1U);
	slot_buf = priv->q0_tx_buf + (size_t)slot_idx * NNP_IDM_Q0_SLOT_BYTES;
	slot_dma = priv->q0_tx_dma +
		   (dma_addr_t)slot_idx * NNP_IDM_Q0_SLOT_BYTES;

	err = nnp_pon_stage_omci_q0_tx((u64)slot_dma, slot_buf,
				       NNP_IDM_Q0_SLOT_BYTES, wire_in,
				       wire_in_len, omcc_gem_id, add_ppu_hdr,
				       &dma_wire_len, &addr0_le, body_le);
	if (err) {
		spin_unlock_irqrestore(&priv->q0_tx_lock, flags);
		return err;
	}

	desc = &priv->tx_descs[NNP_IDM_OMCI_TX_QUEUE * NNP_IDM_TX_DEPTH + prod];
	WRITE_ONCE(desc->address, 0);
	WRITE_ONCE(desc->length_flags, (__force __le32)body_le[0]);
	memcpy(desc->metadata, &body_le[1], sizeof(desc->metadata));
	dma_wmb();
	WRITE_ONCE(desc->address, (__force __le32)addr0_le);

	priv->q0_tx_prod = (prod + 1U) & (NNP_IDM_TX_DEPTH - 1U);
	priv->q0_tx_pending++;
	priv->tx_q0_omci_frames++;
	if (vpriv->v2_drv)
		vpriv->v2_drv->pon.omci_tx_cnt++;
	dma_wmb();
	writel(1U << 17, idm + nnp_idm_tx_doorbell_reg(NNP_IDM_OMCI_TX_QUEUE));
	spin_unlock_irqrestore(&priv->q0_tx_lock, flags);
	return 0;
}

/* Shared exported symbol for `nnp_pon_dev.o` & `nnp_pon_uapi.o` */
int nnp_idm_q0_xmit_epon_oam(struct nnp_priv *priv, const u8 *oam_frame,
			      u16 frame_len, u16 llid_idx)
{
	void __iomem *idm;
	struct nnp_idm_desc *desc;
	u32 addr0_le = 0U, body_le[7];
	u16 prod, slot_idx, dma_wire_len = 0U;
	u8 *slot_buf;
	dma_addr_t slot_dma;
	unsigned long flags;
	int err;

	if (!priv || !priv->hw_ready || !priv->q0_tx_buf || !oam_frame)
		return -ENODEV;
	idm = priv->nppt_base + NNP_IDM_BASE;

	spin_lock_irqsave(&priv->q0_tx_lock, flags);
	nnp_q0_reclaim_locked(priv);
	if (priv->q0_tx_pending >= NNP_IDM_Q0_SLOTS) {
		priv->q0_stats.full++;
		spin_unlock_irqrestore(&priv->q0_tx_lock, flags);
		return -ENOSPC;
	}
	prod = priv->q0_tx_prod;
	slot_idx = prod & (NNP_IDM_Q0_SLOTS - 1U);
	slot_buf = priv->q0_tx_buf + (size_t)slot_idx * NNP_IDM_Q0_SLOT_BYTES;
	slot_dma = priv->q0_tx_dma +
		   (dma_addr_t)slot_idx * NNP_IDM_Q0_SLOT_BYTES;

	err = nnp_pon_stage_epon_oam_q0_tx((u64)slot_dma, slot_buf,
					   NNP_IDM_Q0_SLOT_BYTES, oam_frame,
					   frame_len, llid_idx, &dma_wire_len,
					   &addr0_le, body_le);
	if (err) {
		spin_unlock_irqrestore(&priv->q0_tx_lock, flags);
		return err;
	}

	desc = &priv->tx_descs[NNP_IDM_OMCI_TX_QUEUE * NNP_IDM_TX_DEPTH + prod];
	WRITE_ONCE(desc->address, 0);
	WRITE_ONCE(desc->length_flags, (__force __le32)body_le[0]);
	memcpy(desc->metadata, &body_le[1], sizeof(desc->metadata));
	dma_wmb();
	WRITE_ONCE(desc->address, (__force __le32)addr0_le);

	priv->q0_tx_prod = (prod + 1U) & (NNP_IDM_TX_DEPTH - 1U);
	priv->q0_tx_pending++;
	priv->tx_q0_oam_frames++;
	dma_wmb();
	writel(1U << 17, idm + nnp_idm_tx_doorbell_reg(NNP_IDM_OMCI_TX_QUEUE));
	spin_unlock_irqrestore(&priv->q0_tx_lock, flags);
	return 0;
}

#define NNP_TX_RECLAIM_BATCH		32U

struct nnp_tx_reclaim_batch {
	u16 slab_ids[NNP_TX_RECLAIM_BATCH];
	u16 rx_ids[NNP_TX_RECLAIM_BATCH];
	u8  rx_qs[NNP_TX_RECLAIM_BATCH];
	u16 slab_cnt;
	u16 rx_cnt;
};

static inline void nnp_tx_reclaim_flush(struct nnp_kmod_priv *vpriv,
					struct nnp_tx_reclaim_batch *rb)
{
	if (rb->slab_cnt || rb->rx_cnt) {
		if (likely(vpriv->soe_tx_reclaim_batch_cb))
			vpriv->soe_tx_reclaim_batch_cb(vpriv->soe_ctx,
						       rb->slab_ids,
						       rb->slab_cnt,
						       rb->rx_ids, rb->rx_qs,
						       rb->rx_cnt);
		rb->slab_cnt = 0U;
		rb->rx_cnt = 0U;
	}
}

static bool nnp_tx_reclaim_collect_locked(struct nnp_priv *priv,
					  struct nnp_tx_reclaim_batch *rb)
{
	void __iomem *idm = priv->nppt_base + NNP_IDM_BASE;
	u16 hw_done = readl(idm + nnp_idm_tx_done_reg(NNP_IDM_CPU_TX_QUEUE)) &
		      0xffffU;
	u16 delta = hw_done - priv->tx_done_hw;
	u16 done = 0U;

	if (delta > priv->tx_pending)
		delta = priv->tx_pending;

	while (done < delta) {
		struct nnp_tx_slot *sl = &priv->tx_slots[priv->tx_cons];

		if (sl->slot_type == NNP_TX_SLOT_SOE_SLAB) {
			if (rb->slab_cnt >= NNP_TX_RECLAIM_BATCH)
				break;
			rb->slab_ids[rb->slab_cnt++] = sl->soe_slab_idx;
		} else if (sl->slot_type == NNP_TX_SLOT_SOE_RX_POOL) {
			if (rb->rx_cnt >= NNP_TX_RECLAIM_BATCH)
				break;
			rb->rx_ids[rb->rx_cnt] = sl->soe_slab_idx;
			rb->rx_qs[rb->rx_cnt] = sl->soe_idm_q;
			rb->rx_cnt++;
		} else if (sl->skb) {
			dma_unmap_single(priv->dev, sl->dma, sl->len,
					 DMA_TO_DEVICE);
			dev_consume_skb_any(sl->skb);
		}
		sl->skb = NULL;
		sl->slot_type = NNP_TX_SLOT_SKB;
		priv->tx_cons = (priv->tx_cons + 1U) & (NNP_IDM_TX_DEPTH - 1U);
		priv->tx_pending--;
		done++;
	}
	priv->tx_done_hw += done;
	return done < delta;
}

static void nnp_tx_reclaim_locked(struct nnp_priv *priv)
{
	struct nnp_kmod_priv *vpriv = nnp_from_base(priv);
	struct nnp_tx_reclaim_batch rb = {};
	bool more;

	do {
		more = nnp_tx_reclaim_collect_locked(priv, &rb);
		nnp_tx_reclaim_flush(vpriv, &rb);
	} while (more);
}

static noinline void nnp_tx_reclaim_unlocked(struct nnp_kmod_priv *vpriv)
{
	struct nnp_priv *priv = &vpriv->base;
	struct nnp_tx_reclaim_batch rb = {};
	bool more;

	do {
		spin_lock_bh(&priv->tx_lock);
		more = nnp_tx_reclaim_collect_locked(priv, &rb);
		spin_unlock_bh(&priv->tx_lock);
		nnp_tx_reclaim_flush(vpriv, &rb);
	} while (more);
}

static void nnp_idm_post_rx_buf(struct nnp_priv *priv, unsigned int idx)
{
	struct nnp_rx_buf *rb = &priv->rx_pool[idx];

	WRITE_ONCE(priv->rx_normal_bp[priv->rx_bp_prod],
		   cpu_to_be32(lower_32_bits(rb->dma)));
	priv->rx_bp_prod = (priv->rx_bp_prod + 1U) &
			   (NNP_IDM_BP_RING_SIZE - 1U);
	WRITE_ONCE(rb->in_hw, true);
}

static void nnp_idm_repost_batch_flush(struct nnp_kmod_priv *vpriv,
				       void __iomem *idm,
				       const u16 *buf_ids, u16 *cnt)
{
	unsigned long flags;
	u16 i, n = *cnt;

	if (!n)
		return;
	spin_lock_irqsave(&vpriv->rx_bp_lock, flags);
	for (i = 0U; i < n; ++i)
		nnp_idm_post_rx_buf(&vpriv->base, buf_ids[i]);
	dma_wmb();
	writel((u32)n, idm + 0x0100U);
	spin_unlock_irqrestore(&vpriv->rx_bp_lock, flags);
	*cnt = 0U;
}

void nnp_idm_soe_repost_batch(struct nnp_kmod_priv *vpriv,
			      const u16 *buf_ids, u16 cnt)
{
	void __iomem *idm;
	u16 rem = cnt;

	if (unlikely(!vpriv || !buf_ids || !rem || !vpriv->base.hw_ready))
		return;
	idm = vpriv->base.nppt_base + NNP_IDM_BASE;
	nnp_idm_repost_batch_flush(vpriv, idm, buf_ids, &rem);
}

static inline u32 nnp_rx_dma_hash(u32 dma32)
{
	/* Separate RX mappings are at least one buffer size apart,
	 * even when the DMA base is only cache-line aligned.
	 */
	return hash_32(dma32 >> ilog2(NNP_RX_BUF_BYTES),
		       ilog2(NNP_RX_DMA_HT_SIZE));
}

static void nnp_rx_dma_ht_build(struct nnp_priv *priv)
{
	u32 i;

	memset(priv->rx_dma_ht, 0xff, sizeof(priv->rx_dma_ht));
	for (i = 0U; i < NNP_IDM_RX_BUF_COUNT; ++i) {
		u32 h = nnp_rx_dma_hash(lower_32_bits(priv->rx_pool[i].dma));

		while (priv->rx_dma_ht[h] != NNP_RX_DMA_HT_EMPTY)
			h = (h + 1U) & NNP_RX_DMA_HT_MASK;
		priv->rx_dma_ht[h] = (u16)i;
	}
}

static inline int nnp_rx_dma_ht_lookup(const struct nnp_priv *priv, u32 dma32)
{
	u32 h, probes;

	if (likely(priv->rx_chunks_ok)) {
		unsigned int c;

		for (c = 0U; c < NNP_RX_CHUNK_COUNT; ++c) {
			u32 off = dma32 - priv->rx_chunk_dma[c];

			if (off < (NNP_RX_CHUNK_BUFS << 12)) {
				u16 idx;

				if (unlikely((off & (NNP_RX_CHUNK_STRIDE - 1U)) != 0U))
					return -1;
				idx = (u16)((c << 8) | (off >> 12));
				return READ_ONCE(priv->rx_pool[idx].in_hw) ?
				       (int)idx : -1;
			}
		}
		return -1;
	}

	h = nnp_rx_dma_hash(dma32);
	for (probes = 0U; probes < NNP_RX_DMA_HT_SIZE; ++probes) {
		u16 idx = priv->rx_dma_ht[h];

		if (idx == NNP_RX_DMA_HT_EMPTY)
			return -1;
		if (READ_ONCE(priv->rx_pool[idx].in_hw) &&
		    lower_32_bits(priv->rx_pool[idx].dma) == dma32)
			return (int)idx;
		h = (h + 1U) & NNP_RX_DMA_HT_MASK;
	}
	return -1;
}

static int nnp_idm_rings_prepare(struct nnp_priv *priv)
{
	void __iomem *idm = priv->nppt_base + NNP_IDM_BASE;
	u32 val, i;

	memset(priv->rx_descs, 0,
	       sizeof(*priv->rx_descs) * NNP_IDM_RX_QUEUES *
	       NNP_IDM_RX_RING_SIZE);
	memset(priv->tx_descs, 0,
	       sizeof(*priv->tx_descs) * NNP_IDM_TX_QUEUES *
	       NNP_IDM_TX_DEPTH);
	memset(priv->rx_normal_bp, 0, 0x4000U);
	memset(priv->rx_cons, 0, sizeof(priv->rx_cons));
	priv->rx_bp_prod = 0U;

	val = readl(idm + 0x0000U) | 0x00000007U;
	val = ((val | 0x000f3000U) & 0xf00fffffU) | 0x00f00000U;
	writel(val, idm + 0x0000U);
	writel(0x06060606U, idm + 0x0054U);
	writel(0x00060606U, idm + 0x0058U);
	writel(0x07070707U, idm + 0x005cU);
	writel(0x07070707U, idm + 0x0060U);
	if (!priv->is_zx279132)
		writel(7U, idm + 0x05c0U);
	writel(20U, idm + 0x0090U);
	writel(1U, idm + 0x0094U);
	writel(0x00000f49U, idm + 0x03fcU);
	writel(0x00000210U, idm + 0x0074U);
	for (i = 0x14U; i <= 0x34U; i += 4U)
		writel(0x00800080U, idm + i);
	writel(50000U, idm + 0x0038U);
	writel(128U, idm + 0x0010U);
	writel(0U, idm + 0x0124U);
	writel(0x00003d00U, idm + 0x010cU);
	writel(0x00003d00U, idm + 0x0110U);
	if (!priv->is_zx279132)
		writel(0x00003d00U, idm + 0x040cU);

	writel(lower_32_bits(priv->rx_normal_bp_dma), idm + 0x0104U);
	writel(lower_32_bits(priv->idm_phys + NNP_IDM_FREE_RING1),
	       idm + 0x0108U);
	writel(lower_32_bits(priv->idm_phys + NNP_IDM_FREE_RING2),
	       idm + 0x0118U);
	writel(lower_32_bits(priv->idm_phys + NNP_IDM_FREE_RING3),
	       idm + 0x011cU);
	if (!priv->is_zx279132)
		writel(lower_32_bits(priv->idm_phys + NNP_IDM_FREE_RING4),
		       idm + 0x0408U);

	writel(0U, idm + 0x00c0U);
	writel((val & 0x8fffffffU) | (1U << 28), idm + 0x0000U);
	writel(NNP_IDM_RX_RING_SIZE - 1U, idm + 0x0070U);
	writel(lower_32_bits(priv->rx_descs_dma), idm + 0x0008U);
	writel(0U, idm + 0x000cU);
	writel(lower_32_bits(priv->tx_descs_dma), idm + 0x0004U);

	priv->tx_done_hw = readl(idm + nnp_idm_tx_done_reg(NNP_IDM_CPU_TX_QUEUE)) &
			   0xffffU;
	priv->tx_prod = priv->tx_done_hw & (NNP_IDM_TX_DEPTH - 1U);
	priv->tx_cons = priv->tx_prod;
	priv->tx_pending = 0U;
	priv->tx_notify_pending = 0U;

	priv->q0_tx_done_hw =
		readl(idm + nnp_idm_tx_done_reg(NNP_IDM_OMCI_TX_QUEUE)) &
		0xffffU;
	priv->q0_tx_prod = priv->q0_tx_done_hw & (NNP_IDM_TX_DEPTH - 1U);
	priv->q0_tx_pending = 0U;
	/* Probe only, before IRQ registration. PON reregistration keeps Q0. */
	priv->q0_stats.epoch = get_jiffies_64();

	nnp_rx_dma_ht_build(priv);
	for (i = 0U; i < NNP_IDM_RX_BUF_COUNT; ++i)
		nnp_idm_post_rx_buf(priv, i);
	dma_wmb();
	writel(NNP_IDM_RX_BUF_COUNT, idm + 0x0100U);

	struct nnp_kmod_priv *vpriv = nnp_from_base(priv);
	u32 g0 = vpriv->rx_group_mask[0];
	u32 g1 = vpriv->rx_group_mask[1];
	u32 g2 = vpriv->rx_group_mask[2];

	if (!g0 && !g1 && !g2) {
		g0 = NNP_IDM_RX_GROUP0_MASK;
		g1 = NNP_IDM_RX_GROUP1_MASK;
		g2 = NNP_IDM_RX_GROUP2_MASK;
	}
	priv->idm_int_mask = priv->is_zx279132 ? 0x03ffffffU : 0x07ffffffU;
	writel(priv->idm_int_mask, idm + 0x0040U);
	writel(g0, idm + 0x0044U);
	writel(g2, idm + 0x0048U);
	writel(priv->is_zx279132 ? GENMASK(25, 24) : GENMASK(26, 24),
	       idm + 0x004cU);
	writel(g1, idm + 0x0050U);
	if (!priv->is_zx279132)
		writel(0x000007c1U, idm + 0x006cU);
	return 0;
}

static bool nnp_try_capture_probe_punt(struct nnp_kmod_priv *vpriv,
				       u8 cpu_queue, u16 frame_len, u32 m3)
{
	unsigned long flags;
	bool intercepted = false;

	if (!READ_ONCE(vpriv->probe_cap.armed))
		return false;
	spin_lock_irqsave(&vpriv->probe_cap.lock, flags);
	if (vpriv->probe_cap.armed && !vpriv->probe_cap.captured) {
		if (vpriv->probe_cap.expected_meta3 == 0U ||
		    m3 == vpriv->probe_cap.expected_meta3) {
			vpriv->probe_cap.captured = true;
			vpriv->probe_cap.cpu_queue = cpu_queue;
			vpriv->probe_cap.frame_len = frame_len;
			vpriv->probe_cap.idm_meta3 = m3;
			intercepted = true;
		}
	}
	spin_unlock_irqrestore(&vpriv->probe_cap.lock, flags);
	return intercepted;
}

static noinline int nnp_napi_drain_soe_rx_q(struct nnp_priv *priv,
					    struct nnp_kmod_priv *vpriv,
					    struct nnp_rx_group_stats *gs,
					    unsigned int q, int q_cap)
{
	struct nnp_idm_desc *ring = &priv->rx_descs[q * NNP_IDM_RX_RING_SIZE];
	u32 cons = priv->rx_cons[q];
	int done = 0;

	while (done < q_cap) {
		u64 dw0[16];
		u32 m3[16];
		u32 base_cons = cons;
		int want = min_t(int, q_cap - done, 16);
		int k = 0, j;

		while (k < want) {
			u32 idx = (base_cons + (u32)k) &
				  (NNP_IDM_RX_RING_SIZE - 1U);
			u64 v = le64_to_cpu(READ_ONCE(*(const __le64 *)&ring[idx]));

			if (!(u32)v)
				break;
			dw0[k++] = v;
		}
		if (!k)
			break;
		/* Single barrier covers up to 16 ready descriptors */
		dma_rmb();
		for (j = 0; j < k; j++) {
			u32 idx = (base_cons + (u32)j) &
				  (NNP_IDM_RX_RING_SIZE - 1U);

			m3[j] = le32_to_cpu(READ_ONCE(ring[idx].metadata[3]));
		}
		for (j = 0; j < k; j++) {
			u32 idx = (base_cons + (u32)j) &
				  (NNP_IDM_RX_RING_SIZE - 1U);
			u32 dma32 = (u32)dw0[j];
			u32 w1 = (u32)(dw0[j] >> 32);
			u8 tag = nnp_fw_soe_m3_tag(m3[j]);
			int found;

			if (unlikely(tag != NNP_FW_SOE_M3_TAG_TX &&
				     tag != NNP_FW_SOE_M3_TAG_RX))
				goto out_partial;
			found = nnp_rx_dma_ht_lookup(priv, dma32);
			if (unlikely(found < 0))
				goto out_partial;
			WRITE_ONCE(priv->rx_pool[found].in_hw, false);
			if (unlikely(!vpriv->soe_rx_cb(vpriv->soe_ctx, (u8)q,
						       (u16)found, w1, m3[j]))) {
				WRITE_ONCE(priv->rx_pool[found].in_hw, true);
				goto out_partial;
			}
			WRITE_ONCE(ring[idx].address, 0);
			cons = (idx + 1U) & (NNP_IDM_RX_RING_SIZE - 1U);
			done++;
		}
		if (k < want)
			break;
	}
out_partial:
	if (done) {
		priv->rx_cons[q] = cons;
		vpriv->rx_q_pkts[q] += (u64)done;
		gs->desc_hits += (u64)done;
		gs->packets_ok += (u64)done;
	}
	return done;
}

static int nnp_napi_poll_group(struct nnp_priv *priv,
			       struct napi_struct *napi,
			       unsigned int group, int budget)
{
	struct nnp_kmod_priv *vpriv = nnp_from_base(priv);
	struct nnp_rx_group_stats *gs = &vpriv->rx_gstats[group];
	void __iomem *idm = priv->nppt_base + NNP_IDM_BASE;
	u32 gmask = vpriv->rx_group_mask[group];
	u32 active_mask, cold_mask = 0U;
	u16 repost_bufs[32];
	int work = 0, total_work;
	u32 sec_work = 0U;
	bool idm_fired = READ_ONCE(vpriv->rx_irq_fired[group]) ||
			 READ_ONCE(vpriv->rx_irq_masked[group]);

	gs->poll_calls++;
	vpriv->rx_napi_polls[group]++;

	if (idm_fired) {
		WRITE_ONCE(vpriv->rx_irq_fired[group], false);
		smp_rmb();
		if (unlikely(!vpriv->rx_hot_mask[group])) {
			vpriv->rx_hot_mask[0] = gmask & (BIT(0) | BIT(14));
			vpriv->rx_hot_mask[1] = vpriv->rx_group_mask[1] &
						(BIT(4) | BIT(5) | BIT(8));
			vpriv->rx_hot_mask[2] = vpriv->rx_group_mask[2];
			if (!vpriv->rx_hot_mask[group])
				vpriv->rx_hot_mask[group] = gmask;
		}
		if ((gs->poll_calls & 0x0fU) == 0U ||
		    vpriv->rx_hot_mask[group] == gmask) {
			active_mask = gmask;
		} else {
			active_mask = vpriv->rx_hot_mask[group];
			cold_mask = gmask & ~active_mask;
		}
	} else if ((group == 0U || group == 1U) && vpriv->soe_napi_poll_cb) {
		/* Woken by BTTL SEC completion only: skip scanning 7 empty queues */
		active_mask = (group == 0U) ? BIT(14) : BIT(8);
	} else {
		active_mask = gmask;
	}

	/* Drain completed BTTL SEC descriptors at NAPI entry (zero hard-IRQ path) */
	if ((group == 0U || group == 1U) && vpriv->soe_napi_poll_cb)
		sec_work += vpriv->soe_napi_poll_cb(vpriv->soe_ctx, (u8)group,
						    (u32)budget);

	while (active_mask && work < budget) {
		u32 start = (u32)gs->poll_cursor % NNP_IDM_RX_QUEUES;
		u32 pass_masks[2] = {
			active_mask & (~0U << start),
			start ? (active_mask & ((1U << start) - 1U)) : 0U,
		};
		u32 more_mask = 0U;
		unsigned int pi;

		for (pi = 0U; pi < 2U && work < budget; ++pi) {
			u32 qmask = pass_masks[pi];

			while (qmask && work < budget) {
				unsigned int q = (unsigned int)__ffs(qmask);
				int q_cap = (active_mask == BIT(q)) ? (budget - work) :
					    min_t(int, budget - work, 32);
				u16 q_work = 0U;
				u16 repost_cnt = 0U;
				u32 last_dma = 0U, last_w1 = 0U, last_m3 = 0U;

				qmask &= ~BIT(q);

				if (likely(vpriv->soe_rx_cb &&
					   (q == 14U || q == 8U))) {
					int soe_n = nnp_napi_drain_soe_rx_q(
						priv, vpriv, gs, q, q_cap);

					q_work += (u16)soe_n;
					work += soe_n;
				}

				while (q_work < (u16)q_cap) {
					struct nnp_idm_desc *desc =
						&priv->rx_descs[q * NNP_IDM_RX_RING_SIZE +
								priv->rx_cons[q]];
					u64 dw0 = le64_to_cpu(
						READ_ONCE(*(const __le64 *)desc));
					u32 dma32 = (u32)dw0;
					struct nnp_idm_rx_info rx_info;
					u32 w1, m0, m3;
					u8 trap_type;
					bool is_reo_trap;
					struct net_device *rx_dev;
					struct sk_buff *skb;
					int found;

					if (!dma32)
						break;
					priv->rx_cons[q] = (priv->rx_cons[q] + 1U) &
							   (NNP_IDM_RX_RING_SIZE - 1U);
					dma_rmb();
					w1 = (u32)(dw0 >> 32);
					m3 = le32_to_cpu(READ_ONCE(desc->metadata[3]));
					last_dma = dma32;
					last_w1 = w1;
					last_m3 = m3;

					/*
					 * Ultra-fast zero-sk_buff SOE intercept on Q14/Q8:
					 * skip uncached metadata[0] load, classify_rx_desc,
					 * probe punt, and Wi-Fi/wiretap branch tree.
					 */
					if (likely(vpriv->soe_rx_cb &&
						   (q == 14U || q == 8U) &&
						   (nnp_fw_soe_m3_tag(m3) == NNP_FW_SOE_M3_TAG_TX ||
						    nnp_fw_soe_m3_tag(m3) == NNP_FW_SOE_M3_TAG_RX))) {
						found = nnp_rx_dma_ht_lookup(priv, dma32);
						if (likely(found >= 0)) {
							WRITE_ONCE(priv->rx_pool[found].in_hw, false);
							if (likely(vpriv->soe_rx_cb(
									   vpriv->soe_ctx,
									   (u8)q, (u16)found,
									   w1, m3))) {
								vpriv->rx_q_pkts[q]++;
								gs->desc_hits++;
								gs->packets_ok++;
								WRITE_ONCE(desc->address, 0);
								q_work++;
								work++;
								continue;
							}
							WRITE_ONCE(priv->rx_pool[found].in_hw, true);
						}
					}

					m0 = le32_to_cpu(READ_ONCE(desc->metadata[0]));
					trap_type = (u8)(m0 & 0xffU);
					is_reo_trap = (w1 & BIT(29)) != 0U;
					(void)nnp_idm_classify_rx_desc(
						w1, m3, priv->primary_hw_port,
						NNP_RX_BUF_BYTES, &rx_info);
					if (rx_info.is_wiretap_mirror)
						gs->wiretap_frames++;

					vpriv->rx_q_pkts[q]++;
					found = nnp_rx_dma_ht_lookup(priv, dma32);
					if (found >= 0) {
						gs->desc_hits++;
						WRITE_ONCE(priv->rx_pool[found].in_hw, false);

						/* Intercept in-kernel `PROBE-08` `Q5` punt */
						if (unlikely(nnp_try_capture_probe_punt(
								     vpriv, (u8)q,
								     (u16)nnp_fw_idm_desc_len(w1),
								     m3)))
							goto repost_rx_buf;

						/* Intercept zero-sk_buff SOE TX-redirect / RX-tunnel frames */
						if (unlikely(vpriv->soe_rx_cb &&
							     (nnp_fw_soe_m3_tag(m3) == NNP_FW_SOE_M3_TAG_TX ||
							      nnp_fw_soe_m3_tag(m3) == NNP_FW_SOE_M3_TAG_RX))) {
							if (vpriv->soe_rx_cb(vpriv->soe_ctx,
									     (u8)q, (u16)found,
									     w1, m3)) {
								gs->packets_ok++;
								goto skip_repost_rx_buf;
							}
						}

						/* Intercept WOE raw 802.11 (`WRXE` 0x57525845) & Q16..23 Reorder / WED traps / vport 49..54 RX punts */
						if (unlikely(m3 == 0x57525845U ||
							     (!rx_info.is_woe_ba_warmup &&
							      ((priv->is_zx279132 &&
								(nnp_fw_idm_desc_src_port(w1) == NNP_FW_WOE_VPORT_2G4 ||
								 nnp_fw_idm_desc_src_port(w1) == NNP_FW_WOE_VPORT_5G)) ||
							       (nnp_wifi_rx_punt_active(vpriv) &&
								(is_reo_trap ||
								 q >= 16U ||
								 (q == NNP_FW_WED_TRAP_IDM_Q &&
								  (nnp_fw_idm_desc_src_port(w1) >= NNP_FW_WIFI_132_RX_VPORT_BASE) &&
								  (trap_type == NNP_FW_WED_TRAP_RX ||
								   trap_type == NNP_FW_WED_TRAP_COMP)) ||
								 (nnp_fw_idm_desc_src_port(w1) >= NNP_FW_WOE_VPORT_2G4 &&
								  nnp_fw_idm_desc_src_port(w1) <= 54U))))))) {
							u16 rlen = (u16)nnp_fw_idm_desc_len(w1);
							u8 hw_port = nnp_fw_idm_desc_src_port(w1);

							if (rlen >= 12U &&
							    rlen <= NNP_RX_BUF_BYTES) {
								dma_sync_single_for_cpu(
									priv->dev,
									priv->rx_pool[found].dma,
									ALIGN(rlen, 64U),
									DMA_FROM_DEVICE);
								nnp_wifi_dbg_record_rx(
									vpriv, (u8)q, w1, m3,
									priv->rx_pool[found].virt,
									rlen);
								skb = napi_alloc_skb(napi,
										     rlen + 64U);
								if (skb) {
									struct nnp_wifi_rx_punt_meta *pm;

									BUILD_BUG_ON(sizeof(*pm) >
										     sizeof(skb->cb));
									pm = (struct nnp_wifi_rx_punt_meta *)skb->cb;
									pm->magic = NNP_WIFI_RX_PUNT_CB_MAGIC;
									pm->w1 = w1;
									pm->m0 = m0;
									pm->m3 = m3;
									pm->cpu_q = (u8)q;
									skb_reserve(skb, 32U);
									skb_put_data(
										skb,
										priv->rx_pool[found].virt,
										rlen);
									if (nnp_wifi_rx_punt_deliver(
										    vpriv,
										    hw_port,
										    skb) == 0) {
										gs->packets_ok++;
										goto repost_rx_buf;
									}
									dev_kfree_skb_any(skb);
								}
							}
							gs->runt_drops++;
							goto repost_rx_buf;
						}

						/* Intercept 48B ITU-T G.988 OMCI (`BIT(15)`) & EPON OAM */
						if (priv->has_pon_port &&
						    ((w1 & NNP_PON_IDM_RX_OMCI_FLAG) ||
						     priv->pon_is_epon)) {
							struct nnp_pon_rx_ctrl_info cinfo;
							u32 pre_sync = ALIGN(
								min_t(u32, (w1 & 0x3fffU) + 64U,
								      NNP_RX_BUF_BYTES), 64U);

							dma_sync_single_for_cpu(
								priv->dev,
								priv->rx_pool[found].dma,
								pre_sync, DMA_FROM_DEVICE);
							(void)nnp_pon_classify_rx_ctrl(
								w1, priv->rx_pool[found].virt,
								NNP_RX_BUF_BYTES,
								priv->pon_is_epon, &cinfo);
							if (cinfo.kind == NNP_PON_RX_CTRL_ITU_OMCI ||
							    cinfo.kind == NNP_PON_RX_CTRL_EPON_OAM) {
								nnp_pon_rx_ctrl_ingest(
									priv, napi, &cinfo,
									(const u8 *)priv->rx_pool[found].virt +
									cinfo.payload_off, w1);
								goto repost_rx_buf;
							}
							if (cinfo.kind == NNP_PON_RX_CTRL_MALFORMED) {
								gs->runt_drops++;
								goto repost_rx_buf;
							}
						}

						if (rx_info.valid_frame) {
							u16 len = rx_info.frame_len;
							u8 eff_port = rx_info.src_hw_port;

							dma_sync_single_for_cpu(
								priv->dev,
								priv->rx_pool[found].dma,
								rx_info.sync_len64,
								DMA_FROM_DEVICE);
							nnp_wifi_dbg_record_rx(
								vpriv, (u8)q, w1, m3,
								priv->rx_pool[found].virt, len);
							{
								u8 raw_port = (u8)((w1 >> 16) & 0x3fU);

								if (unlikely(m3 == 0x46545232U &&
									     priv->companion_port))
									eff_port = NNP_NNP_FTTR_UNI_PORT;

								if (priv->has_pon_port &&
								    priv->pon_hw_port == 0U &&
								    raw_port == 0U &&
								    !(rx_info.is_wiretap_mirror &&
								      (m3 & 0x3fU) != 0U))
									eff_port = 0U;
								rx_dev = NULL;
								if (priv->has_lan_conduit &&
								    eff_port == NNP_LAN_CONDUIT_HW_PORT) {
									struct net_device *ldev =
										READ_ONCE(priv->lan_ndev);

									if (!ldev ||
									    !READ_ONCE(priv->lan_dsa_active) ||
									    !netif_running(ldev)) {
										gs->runt_drops++;
										goto repost_rx_buf;
									}
									rx_dev = ldev;
								}
								if (!rx_dev && len >= ETH_HLEN &&
								    ((eff_port >= 16U &&
								      eff_port <= 47U) ||
								     (eff_port >= 49U &&
								      eff_port <= 53U))) {
									rcu_read_lock();
									rx_dev = nnp_wifi_ndev_for_rx_rcu(
										vpriv, eff_port,
										(const u8 *)priv->rx_pool[found].virt +
										ETH_ALEN);
									rcu_read_unlock();
								}
								if (!rx_dev)
									rx_dev = nnp_ndev_for_hw_port(
										priv, eff_port);
							}
							skb = napi_alloc_skb(napi,
									     len + NET_IP_ALIGN);
							if (skb) {
								skb_reserve(skb, NET_IP_ALIGN);
								skb_put_data(
									skb,
									priv->rx_pool[found].virt,
									len);
								if (unlikely(priv->companion_port &&
									     eff_port == nnp_effective_comp_hw_port(priv))) {
									struct net_device *cdev = NULL;

									if (skb->len >= ETH_HLEN + 4U) {
										u16 ctpid = get_unaligned_be16(
											skb->data + 2U * ETH_ALEN);

										if (ctpid == 0x0703U) {
											cdev = READ_ONCE(priv->companion_lan_ndev);
											if (cdev) {
												memmove(skb->data + 4U, skb->data,
													2U * ETH_ALEN);
												skb_pull(skb, 4U);
												rx_dev = cdev;
											}
										} else if (ctpid == 0x0701U) {
											cdev = READ_ONCE(priv->companion_miniolt_ndev);
											if (cdev)
												rx_dev = cdev;
										} else if (ctpid == 0x0702U) {
											cdev = READ_ONCE(priv->companion_fttr_ndev);
											if (cdev) {
												u16 in_gem16 = get_unaligned_be16(
													skb->data + 2U * ETH_ALEN + 2U);
												u16 inner_vid12 = 0U;

												memmove(skb->data + 4U, skb->data,
													2U * ETH_ALEN);
												skb_pull(skb, 4U);
												if (skb->len >= ETH_HLEN + 4U) {
													u16 itpid = get_unaligned_be16(
														skb->data + 2U * ETH_ALEN);

													if (itpid == ETH_P_8021Q ||
													    itpid == ETH_P_8021AD)
														inner_vid12 = get_unaligned_be16(
															skb->data + 2U * ETH_ALEN + 2U) &
															0x0fffU;
												}
												nnp_fttr_learn_rx(
													vpriv,
													skb->data + ETH_ALEN,
													inner_vid12,
													in_gem16);
												nnp_fttr_skb_mark_ingress(
													skb,
													in_gem16);
												rx_dev = cdev;
											}
										}
									}
									if (priv->comp_own_xmac && !cdev) {
										dev_kfree_skb_any(skb);
										gs->runt_drops++;
										goto repost_rx_buf;
									}
								} else if (unlikely(m3 == 0x46545232U &&
										    rx_dev == READ_ONCE(priv->companion_fttr_ndev) &&
										    skb->len >= ETH_HLEN)) {
									u16 inner_vid12 = 0U;
									u16 sa_gem;

									if (skb->len >= ETH_HLEN + 4U) {
										u16 itpid = get_unaligned_be16(
											skb->data + 2U * ETH_ALEN);

										if (itpid == ETH_P_8021Q ||
										    itpid == ETH_P_8021AD)
											inner_vid12 = get_unaligned_be16(
												skb->data + 2U * ETH_ALEN + 2U) &
												0x0fffU;
									}
									sa_gem = nnp_fttr_lookup_sa_gem(
										vpriv,
										skb->data + ETH_ALEN,
										inner_vid12);
									nnp_fttr_skb_mark_ingress(
										skb,
										sa_gem ? sa_gem : NNP_FTTR_NO_GEM);
								}
								if (unlikely(rx_dev == READ_ONCE(priv->pon_ndev) &&
									     nnp_pon_should_drop_bcast_echo(priv, skb))) {
									dev_kfree_skb_any(skb);
									goto repost_rx_buf;
								}
								if (unlikely(rx_dev == READ_ONCE(priv->pon_ndev) &&
									     priv->pon_has_vlan_rewrite)) {
									if (nnp_pon_rx_vlan_fixup(priv, skb)) {
										dev_kfree_skb_any(skb);
										goto repost_rx_buf;
									}
								}
								{
									bool is_hw_fakeip =
										(m3 & 0xffffffc0U) == NNP_FAKEIP_PUNT_MAGIC_HI ||
										(m3 & 0xffffffc0U) == NNP_FAKEIP_LEGACY_MAGIC_HI ||
										m3 == 0x46414b45U ||
										rx_info.is_fakeip_tun;

									if (is_hw_fakeip) {
										gs->fakeip_frames++;
										skb->mark = m3;
									} else if (rx_info.is_acl_audit) {
										gs->acl_audit_frames++;
										skb->mark = rx_info.skb_mark;
									} else if (rx_info.is_woe_ba_warmup) {
										/*
										 * V1-1: Raw pre-NAT / pre-PPPoE ingress frame punted
										 * because target STA TID lacks TX BA. Fall through to
										 * ingress `rx_dev` `napi_gro_receive()` so Linux runs
										 * PPPoE decap / NAT / routing to the exact VAP and
										 * triggers mac80211 TX ADDBA cleanly.
										 */
										gs->woe_warmup_frames++;
									} else if (rx_info.is_mcast_punt ||
										   rx_info.is_fttr_roam_punt ||
										   rx_info.is_bridge_hairpin) {
										skb->mark = rx_info.skb_mark;
									}
									if (unlikely(rx_info.is_wiretap_mirror ||
										     m3 == NNP_WIRETAP_DEFAULT_TAG ||
										     (vpriv->v2_drv &&
										      vpriv->v2_drv->wiretap_rules_installed > 0U &&
										      m3 != 0U &&
										      !rx_info.is_fakeip_tun &&
										      !rx_info.is_acl_audit &&
										      !rx_info.is_woe_ba_warmup))) {
										struct net_device *tap =
											READ_ONCE(priv->tap_ndev);

										if (tap && (tap->flags & IFF_UP)) {
											struct sk_buff *tskb =
												skb_clone(skb, GFP_ATOMIC);

											if (tskb) {
												if (tap->tstats)
													dev_sw_netstats_rx_add(
														tap, tskb->len);
												tskb->protocol =
													eth_type_trans(tskb, tap);
												tskb->pkt_type =
													PACKET_OTHERHOST;
												netif_receive_skb(tskb);
											}
										}
									}
									if ((rx_dev->features & NETIF_F_RXCSUM) &&
									    !(w1 & BIT(15)) &&
									    nnp_idm_check_rx_l4_csum(skb->data, skb->len)) {
										skb->ip_summed = CHECKSUM_UNNECESSARY;
										gs->hw_csum_ok++;
									}
									if (unlikely(rx_info.is_mcast_punt))
										nnp_l2b_h_q5_igmp_tap(
											vpriv, rx_dev, skb);
									if (!rx_info.is_mcast_punt &&
									    !rx_info.is_acl_audit &&
									    !rx_info.is_woe_ba_warmup &&
									    !rx_info.is_fttr_roam_punt &&
									    !rx_info.is_bridge_hairpin &&
									    nnp_ctl_tun_v2_rx_hook(vpriv, skb, is_hw_fakeip, m3)) {
										gs->packets_ok++;
										goto repost_rx_buf;
									}
								}
								skb->protocol =
									eth_type_trans(skb, rx_dev);
								if (rx_dev->tstats)
									dev_sw_netstats_rx_add(
										rx_dev,
										skb->len + ETH_HLEN);
								gs->packets_ok++;
								napi_gro_receive(napi, skb);
							}
						} else {
							gs->runt_drops++;
						}
repost_rx_buf:
						dma_sync_single_for_device(
							priv->dev, priv->rx_pool[found].dma,
							NNP_RX_BUF_BYTES, DMA_FROM_DEVICE);
						repost_bufs[repost_cnt++] = (u16)found;
						if (repost_cnt == ARRAY_SIZE(repost_bufs))
							nnp_idm_repost_batch_flush(
								vpriv, idm, repost_bufs,
								&repost_cnt);
skip_repost_rx_buf:
						;
					} else {
						gs->desc_misses++;
					}
					WRITE_ONCE(desc->address, 0);
					q_work++;
					work++;
				}
				if (repost_cnt)
					nnp_idm_repost_batch_flush(vpriv, idm, repost_bufs,
								   &repost_cnt);
				if (q_work) {
					if (unlikely(!(vpriv->rx_hot_mask[group] & BIT(q))))
						vpriv->rx_hot_mask[group] |= BIT(q);
					WRITE_ONCE(gs->last_dma, last_dma);
					WRITE_ONCE(gs->last_w1, last_w1);
					WRITE_ONCE(gs->last_m3, last_m3);
					dma_wmb();
					writel((u32)q_work | (q << 12), idm + 0x0088U);
					gs->poll_cursor =
						(u8)((q + 1U) % NNP_IDM_RX_QUEUES);
					if (q_work >= (u16)q_cap)
						more_mask |= BIT(q);
					if (unlikely(vpriv->soe_rx_flush_cb))
						vpriv->soe_rx_flush_cb(vpriv->soe_ctx, (u8)q);
				}
			}
		}
		if (!more_mask && work == 0 && cold_mask) {
			active_mask = cold_mask;
			cold_mask = 0U;
		} else {
			active_mask = more_mask;
		}
	}

	/* Drain any BTTL SEC completions that finished during IDM RX submission */
	if ((group == 0U || group == 1U) && vpriv->soe_napi_poll_cb &&
	    sec_work < (u32)budget)
		sec_work += vpriv->soe_napi_poll_cb(vpriv->soe_ctx, (u8)group,
						    (u32)budget - sec_work);

	if (group == 0U || group == 1U) {
		u16 tp = READ_ONCE(priv->tx_pending);

		if (tp && (group == 0U || tp >= 32U ||
			   max_t(int, work, (int)sec_work) < budget))
			nnp_tx_reclaim_unlocked(vpriv);
		if (group == 0U && READ_ONCE(priv->q0_tx_pending)) {
			unsigned long q0_flags;

			spin_lock_irqsave(&priv->q0_tx_lock, q0_flags);
			nnp_q0_reclaim_locked(priv);
			spin_unlock_irqrestore(&priv->q0_tx_lock, q0_flags);
		}
	}

	total_work = min_t(int, budget, max_t(int, work, (int)sec_work));
	if (total_work < budget && napi_complete_done(napi, total_work)) {
		if (READ_ONCE(vpriv->rx_irq_masked[group])) {
			unsigned long flags;
			u32 unmask = vpriv->rx_group_mask[group];

			spin_lock_irqsave(&priv->irq_lock, flags);
			if (vpriv->rx_irq_masked[group]) {
				vpriv->rx_irq_masked[group] = false;
				priv->idm_int_mask &= ~unmask;
				writel(priv->idm_int_mask, idm + 0x0040U);
			}
			spin_unlock_irqrestore(&priv->irq_lock, flags);
		}

		if ((group == 0U || group == 1U) && vpriv->soe_napi_arm_cb &&
		    vpriv->soe_napi_arm_cb(vpriv->soe_ctx, (u8)group))
			napi_schedule(napi);
	}
	return total_work;
}

static int nnp_napi_poll(struct napi_struct *napi, int budget)
{
	struct nnp_priv *priv = container_of(napi, struct nnp_priv, napi);

	return nnp_napi_poll_group(priv, napi, 0U, budget);
}

static int nnp_local_napi_poll(struct napi_struct *napi, int budget)
{
	struct nnp_kmod_priv *vpriv =
		container_of(napi, struct nnp_kmod_priv, local_napi);

	return nnp_napi_poll_group(&vpriv->base, napi, 1U, budget);
}

static int nnp_wifi_napi_poll(struct napi_struct *napi, int budget)
{
	struct nnp_kmod_priv *vpriv =
		container_of(napi, struct nnp_kmod_priv, wifi_napi);

	return nnp_napi_poll_group(&vpriv->base, napi, 2U, budget);
}

static irqreturn_t nnp_rx_irq(int irq, void *data)
{
	struct nnp_priv *priv = data;
	struct nnp_kmod_priv *vpriv = nnp_from_base(priv);
	void __iomem *idm = priv->nppt_base + NNP_IDM_BASE;
	unsigned long flags;

	(void)irq;
	spin_lock_irqsave(&priv->irq_lock, flags);
	priv->idm_int_mask |= vpriv->rx_group_mask[0];
	writel(priv->idm_int_mask, idm + 0x0040U);
	vpriv->rx_irq_masked[0] = true;
	spin_unlock_irqrestore(&priv->irq_lock, flags);
	WRITE_ONCE(vpriv->rx_irq_fired[0], true);
	napi_schedule_irqoff(&priv->napi);
	return IRQ_HANDLED;
}

static irqreturn_t nnp_local_irq(int irq, void *data)
{
	struct nnp_priv *priv = data;
	struct nnp_kmod_priv *vpriv = nnp_from_base(priv);
	void __iomem *idm = priv->nppt_base + NNP_IDM_BASE;
	unsigned long flags;

	(void)irq;
	spin_lock_irqsave(&priv->irq_lock, flags);
	priv->idm_int_mask |= vpriv->rx_group_mask[1];
	writel(priv->idm_int_mask, idm + 0x0040U);
	vpriv->rx_irq_masked[1] = true;
	spin_unlock_irqrestore(&priv->irq_lock, flags);
	WRITE_ONCE(vpriv->rx_irq_fired[1], true);
	napi_schedule_irqoff(&vpriv->local_napi);
	return IRQ_HANDLED;
}

static irqreturn_t nnp_wifi_irq(int irq, void *data)
{
	struct nnp_priv *priv = data;
	struct nnp_kmod_priv *vpriv = nnp_from_base(priv);
	void __iomem *idm = priv->nppt_base + NNP_IDM_BASE;
	unsigned long flags;

	(void)irq;
	spin_lock_irqsave(&priv->irq_lock, flags);
	priv->idm_int_mask |= vpriv->rx_group_mask[2];
	writel(priv->idm_int_mask, idm + 0x0040U);
	vpriv->rx_irq_masked[2] = true;
	spin_unlock_irqrestore(&priv->irq_lock, flags);
	WRITE_ONCE(vpriv->rx_irq_fired[2], true);
	napi_schedule_irqoff(&vpriv->wifi_napi);
	return IRQ_HANDLED;
}

/*
 * Shared exported symbol (`nnp_netdev_xmit`) for LAN (`lan1..lan4`) & `pon`:
 * Enforces `FG-139` (`NO_SPA15_CSUM`): ALWAYS folds `CHECKSUM_PARTIAL` in
 * software via `skb_checksum_help` before `nnp_pon_tx_vlan_fixup` and before
 * `ETH_ZLEN` (`60B`) padding so `SPA[15]` never emits unchecksummed L4 frames!
 */
netdev_features_t nnp_features_check(struct sk_buff *skb,
				      struct net_device *dev,
				      netdev_features_t features)
{
	features = vlan_features_check(skb, features);
	/*
	 * IDM TX requires 1 linear frame per descriptor. Advertise NETIF_F_SG
	 * on dev->features so TCP/kTLS and stacked bridges (br-lan) keep GSO
	 * enabled, then strip NETIF_F_SG and GSO here so validate_xmit_skb()
	 * emits single-shot linear segments with netdev_xmit_more().
	 */
	features &= ~NETIF_F_SG;
	if (skb_is_gso(skb))
		features &= ~NETIF_F_GSO_MASK;
	return features;
}

static inline void nnp_idm_cpu_tx_flush_locked(struct nnp_priv *priv)
{
	u32 count = priv->tx_notify_pending;

	if (!count)
		return;
	dma_wmb();
	writel(count << 17,
	       priv->nppt_base + NNP_IDM_BASE +
	       nnp_idm_tx_doorbell_reg(NNP_IDM_CPU_TX_QUEUE));
	WRITE_ONCE(priv->tx_notify_pending, 0U);
}

static inline void nnp_idm_cpu_tx_flush(struct nnp_priv *priv)
{
	if (unlikely(priv->hw_ready && READ_ONCE(priv->tx_notify_pending))) {
		spin_lock_bh(&priv->tx_lock);
		nnp_idm_cpu_tx_flush_locked(priv);
		spin_unlock_bh(&priv->tx_lock);
	}
}

static netdev_tx_t nnp_xmit_one_linear_skb_tci(struct sk_buff *skb,
					       struct net_device *ndev,
					       bool has_forced_tci,
					       u16 forced_tci)
{
	struct nnp_netdev_priv *np = netdev_priv(ndev);
	struct nnp_priv *priv = np->core;
	struct nnp_kmod_priv *vpriv = nnp_from_base(priv);
	struct nnp_idm_desc *desc;
	dma_addr_t dma;
	u32 pon_meta4 = NNP_PON_TX_IDLE_META4;
	u32 addr0_le = 0U, body_le[7];
	u16 prod;
	int st_err;

	if (unlikely(!priv->hw_ready)) {
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}
	if (skb_linearize(skb)) {
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}

	if (unlikely(np->is_pon_port)) {
		if (priv->pon_is_epon && skb->len >= 18U &&
		    skb->data[12] == 0x88U && skb->data[13] == 0x09U &&
		    skb->data[14] == NNP_PON_SLOW_SUBTYPE_OAM) {
			if (!nnp_idm_q0_xmit_epon_oam(priv, skb->data,
						       (u16)skb->len, 0U) &&
			    ndev->tstats)
				dev_sw_netstats_tx_add(ndev, 1, skb->len);
			dev_consume_skb_any(skb);
			return NETDEV_TX_OK;
		}
		if (!nnp_pon_select_tx_meta4(priv, skb, &pon_meta4)) {
			dev_kfree_skb_any(skb);
			return NETDEV_TX_OK;
		}
	}

	/* FG-139: Unconditional software checksum fold before VLAN/pad */
	if (skb->ip_summed == CHECKSUM_PARTIAL) {
		if (skb_checksum_help(skb)) {
			dev_kfree_skb_any(skb);
			return NETDEV_TX_OK;
		}
		priv->tx_sw_csum_fallback++;
	}

	if (unlikely(np->is_pon_port && priv->pon_has_vlan_rewrite)) {
		if (nnp_pon_tx_vlan_fixup(priv, &skb)) {
			if (skb)
				dev_kfree_skb_any(skb);
			return NETDEV_TX_OK;
		}
	}

	if (unlikely(np->companion_tpid != 0U)) {
		if (np->companion_tpid == 0x0701U) {
			if (skb->len < ETH_HLEN + 4U ||
			    get_unaligned_be16(skb->data + 2U * ETH_ALEN) != 0x0701U) {
				dev_kfree_skb_any(skb);
				return NETDEV_TX_OK;
			}
		} else {
			u16 tx_tci = 0U;

			if (np->companion_tpid == 0x0702U) {
				if (has_forced_tci) {
					tx_tci = forced_tci;
				} else {
					u16 out_vid12 = 0U;

					if (skb_vlan_tag_present(skb)) {
						out_vid12 = skb_vlan_tag_get_id(skb) &
							    0x0fffU;
					} else if (skb->len >= ETH_HLEN + 4U) {
						u16 otpid = get_unaligned_be16(
							skb->data + 2U * ETH_ALEN);

						if (otpid == ETH_P_8021Q ||
						    otpid == ETH_P_8021AD)
							out_vid12 = get_unaligned_be16(
								skb->data + 2U * ETH_ALEN + 2U) &
								0x0fffU;
					}
					tx_tci = nnp_fttr_lookup_tx_gem(vpriv, skb->data,
									out_vid12);
				}
			}
			if (skb_cow_head(skb, 4U)) {
				dev_kfree_skb_any(skb);
				return NETDEV_TX_OK;
			}
			skb_push(skb, 4U);
			memmove(skb->data, skb->data + 4U, 2U * ETH_ALEN);
			put_unaligned_be16(np->companion_tpid,
					   skb->data + 2U * ETH_ALEN);
			put_unaligned_be16(tx_tci,
					   skb->data + 2U * ETH_ALEN + 2U);
		}
		if (skb->len < ETH_ZLEN + 4U) {
			if (skb_put_padto(skb, ETH_ZLEN + 4U))
				return NETDEV_TX_OK;
		}
	}

	if (skb->len < ETH_ZLEN) {
		if (skb_put_padto(skb, ETH_ZLEN))
			return NETDEV_TX_OK;
	}
	if (unlikely(np->is_pon_port))
		nnp_pon_record_bcast_tx(priv, skb);
	dma = dma_map_single(priv->dev, skb->data, skb->len, DMA_TO_DEVICE);
	if (dma_mapping_error(priv->dev, dma)) {
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}

	spin_lock_bh(&priv->tx_lock);
	if (priv->tx_pending >= 16U)
		nnp_tx_reclaim_locked(priv);
	if (priv->tx_pending >= NNP_IDM_TX_DEPTH - 1U) {
		nnp_idm_cpu_tx_flush_locked(priv);
		nnp_tx_reclaim_locked(priv);
		if (priv->tx_pending >= NNP_IDM_TX_DEPTH - 1U) {
			spin_unlock_bh(&priv->tx_lock);
			dma_unmap_single(priv->dev, dma, skb->len,
					 DMA_TO_DEVICE);
			return NETDEV_TX_BUSY;
		}
	}

	if (unlikely(np->is_pon_port))
		st_err = nnp_pon_stage_data_tx_desc(
			(u64)dma, (u16)skb->len, np->hw_port,
			pon_meta4, &addr0_le, body_le);
	else
		st_err = nnp_idm_stage_tx_desc_csum(
			(u64)dma, (u16)skb->len, np->hw_port,
			false, 0x08000000U, false, 0U, 0U,
			&addr0_le, body_le);
	if (unlikely(st_err != 0)) {
		nnp_idm_cpu_tx_flush_locked(priv);
		spin_unlock_bh(&priv->tx_lock);
		dma_unmap_single(priv->dev, dma, skb->len, DMA_TO_DEVICE);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}

	if (unlikely(np->is_pon_port)) {
		priv->tx_pon_data_frames++;
		if (vpriv->v2_drv)
			vpriv->v2_drv->pon.eth_tx_cnt++;
	}
	prod = priv->tx_prod;
	desc = &priv->tx_descs[NNP_IDM_CPU_TX_QUEUE * NNP_IDM_TX_DEPTH + prod];
	WRITE_ONCE(desc->address, 0);
	WRITE_ONCE(desc->length_flags, (__force __le32)body_le[0]);
	memcpy(desc->metadata, &body_le[1], sizeof(desc->metadata));
	dma_wmb();
	WRITE_ONCE(desc->address, (__force __le32)addr0_le);

	priv->tx_slots[prod].skb = skb;
	priv->tx_slots[prod].dma = dma;
	priv->tx_slots[prod].len = skb->len;
	priv->tx_prod = (prod + 1U) & (NNP_IDM_TX_DEPTH - 1U);
	priv->tx_pending++;
	priv->tx_xmit_calls++;
	priv->tx_packets_ok++;
	if (vpriv->v2_drv)
		vpriv->v2_drv->netdev.tx_packets++;

	if (ndev->tstats)
		dev_sw_netstats_tx_add(ndev, 1, skb->len);
	priv->tx_notify_pending++;
	if (!netdev_xmit_more() || priv->tx_notify_pending >= 16U ||
	    priv->tx_pending >= NNP_IDM_TX_DEPTH - 2U)
		nnp_idm_cpu_tx_flush_locked(priv);
	spin_unlock_bh(&priv->tx_lock);
	return NETDEV_TX_OK;
}

static netdev_tx_t nnp_xmit_one_linear_skb(struct sk_buff *skb,
					   struct net_device *ndev)
{
	struct nnp_netdev_priv *np = netdev_priv(ndev);

	/* Split-horizon guard for FTTR bridge hairpin (fttr0 -> br-lan -> fttr0):
	 * Shared broadcast GEM 0x0ffe delivers downstream to every ONU on the
	 * PON splitter including the originating ONU, which poisons the slave's
	 * bridge FDB, triggers 802.2 XID L2-Update roam kicks, and breaks
	 * IPv6 DAD / IPv4 ACD. Drop same-ONU reflections and replicate
	 * broadcast/multicast/unknown-unicast only to peer ONUs' unicast GEMs.
	 */
	if (unlikely(np->companion_tpid == 0x0702U &&
		     skb->skb_iif == ndev->ifindex)) {
		struct nnp_kmod_priv *vpriv = nnp_from_base(np->core);
		u16 out_vid12 = 0U, in_gem, dst_gem;
		bool local_routed_sa = false;

		if (skb->len < ETH_HLEN || skb_linearize(skb)) {
			dev_kfree_skb_any(skb);
			return NETDEV_TX_OK;
		}
		/* L3-routed frames (e.g. Hairpin NAT or inter-VLAN routing)
		 * preserve skb_iif=fttr0 across br_pass_frame_up(), but
		 * rewrite SMAC to the local router/bridge address.
		 */
		if (ether_addr_equal(skb->data + ETH_ALEN, ndev->dev_addr)) {
			local_routed_sa = true;
		} else {
			struct net_device *br;

			rcu_read_lock();
			br = netdev_master_upper_dev_get_rcu(ndev);
			if (br && ether_addr_equal(skb->data + ETH_ALEN,
						   br->dev_addr))
				local_routed_sa = true;
			rcu_read_unlock();
		}
		if (local_routed_sa) {
			(void)nnp_fttr_skb_take_ingress(skb, ndev);
			return nnp_xmit_one_linear_skb_tci(skb, ndev, false,
							   0U);
		}
		if (skb_vlan_tag_present(skb)) {
			out_vid12 = skb_vlan_tag_get_id(skb) & 0x0fffU;
		} else if (skb->len >= ETH_HLEN + 4U) {
			u16 otpid = get_unaligned_be16(skb->data + 2U * ETH_ALEN);

			if (otpid == ETH_P_8021Q || otpid == ETH_P_8021AD)
				out_vid12 = get_unaligned_be16(
					skb->data + 2U * ETH_ALEN + 2U) &
					0x0fffU;
		}
		in_gem = nnp_fttr_skb_take_ingress(skb, ndev);
		if (!in_gem && is_valid_ether_addr(skb->data + ETH_ALEN))
			in_gem = nnp_fttr_lookup_sa_gem(vpriv,
							skb->data + ETH_ALEN,
							out_vid12);
		if (!in_gem)
			in_gem = NNP_FTTR_NO_GEM;

		if (!READ_ONCE(vpriv->fttr_hairpin_en) ||
		    in_gem == NNP_FTTR_NO_GEM) {
			atomic64_inc(&vpriv->fttr_hp_drops);
			dev_kfree_skb_any(skb);
			return NETDEV_TX_OK;
		}

		dst_gem = nnp_fttr_lookup_tx_gem(vpriv, skb->data, out_vid12);
		if (dst_gem == in_gem) {
			atomic64_inc(&vpriv->fttr_hp_drops);
			dev_kfree_skb_any(skb);
			return NETDEV_TX_OK;
		}

		if (dst_gem == NNP_NNP_FTTR_BC_GEM_ID) {
			u16 peer_gems[32];
			u8 src_onu = nnp_fttr_gem_to_onu_id(in_gem);
			u32 peers = nnp_fttr_peer_onu_mask(vpriv, src_onu,
							   in_gem, peer_gems);
			bool sent_any = false;

			if (!peers) {
				atomic64_inc(&vpriv->fttr_hp_drops);
				dev_kfree_skb_any(skb);
				return NETDEV_TX_OK;
			}
			while (peers) {
				unsigned int bit = __ffs(peers);
				u16 pgem = peer_gems[bit];

				peers &= ~BIT(bit);
				if (peers) {
					struct sk_buff *cskb;

					cskb = skb_copy_expand(skb, 4U, 0U,
							       GFP_ATOMIC);
					if (!cskb)
						continue;
					atomic64_inc(&vpriv->fttr_hp_fanout);
					if (nnp_xmit_one_linear_skb_tci(
						    cskb, ndev, true, pgem) !=
					    NETDEV_TX_OK)
						dev_kfree_skb_any(cskb);
					else
						sent_any = true;
				} else {
					netdev_tx_t ret;

					atomic64_inc(&vpriv->fttr_hp_fanout);
					ret = nnp_xmit_one_linear_skb_tci(
						skb, ndev, true, pgem);
					if (sent_any && ret != NETDEV_TX_OK) {
						dev_kfree_skb_any(skb);
						return NETDEV_TX_OK;
					}
					return ret;
				}
			}
			dev_kfree_skb_any(skb);
			return NETDEV_TX_OK;
		}

		return nnp_xmit_one_linear_skb_tci(skb, ndev, true, dst_gem);
	}

	return nnp_xmit_one_linear_skb_tci(skb, ndev, false, 0U);
}

u16 nnp_idm_tx_submit_soe_batch(struct nnp_kmod_priv *vpriv,
				const struct nnp_soe_tx_desc *descs,
				u16 count)
{
	struct nnp_priv *priv;
	struct nnp_tx_reclaim_batch rb = {};
	u32 addr0_arr[32];
	u16 first_prod, i, sent = 0U;

	if (unlikely(!vpriv || !descs || !count || !vpriv->base.hw_ready))
		return 0U;
	if (count > 32U)
		count = 32U;
	priv = &vpriv->base;

	spin_lock_bh(&priv->tx_lock);
	if (priv->tx_pending >= 64U ||
	    priv->tx_pending + count >= NNP_IDM_TX_DEPTH - 2U)
		(void)nnp_tx_reclaim_collect_locked(priv, &rb);

	first_prod = priv->tx_prod;
	for (i = 0U; i < count; ++i) {
		const struct nnp_soe_tx_desc *d = &descs[i];
		struct nnp_idm_desc *hw_desc;
		u32 addr0_le = 0U, body_le[7];
		u16 prod;
		int st_err;

		if (unlikely(priv->tx_pending >= NNP_IDM_TX_DEPTH - 2U))
			break;

		if (d->meta4 & NNP_FW_SOE_LOOPBACK_META4_BIT) {
			st_err = nnp_idm_stage_tx_desc_csum(
				(u64)d->dma, d->len, d->dst_port6,
				false, d->meta4, false, 0U, 0U,
				&addr0_le, body_le);
		} else if (d->is_pon) {
			st_err = nnp_pon_stage_data_tx_desc(
				(u64)d->dma, d->len, d->dst_port6,
				d->meta4, &addr0_le, body_le);
		} else {
			st_err = nnp_idm_stage_tx_desc_csum(
				(u64)d->dma, d->len, d->dst_port6,
				false, d->meta4 ? d->meta4 : 0x08000000U,
				false, 0U, 0U, &addr0_le, body_le);
		}
		if (unlikely(st_err != 0))
			break;

		prod = priv->tx_prod;
		hw_desc = &priv->tx_descs[NNP_IDM_CPU_TX_QUEUE * NNP_IDM_TX_DEPTH + prod];
		WRITE_ONCE(hw_desc->address, 0);
		WRITE_ONCE(hw_desc->length_flags, (__force __le32)body_le[0]);
		memcpy(hw_desc->metadata, &body_le[1], sizeof(hw_desc->metadata));
		addr0_arr[sent] = addr0_le;

		priv->tx_slots[prod].skb = NULL;
		priv->tx_slots[prod].dma = d->dma;
		priv->tx_slots[prod].len = d->len;
		priv->tx_slots[prod].soe_slab_idx = d->slab_idx;
		priv->tx_slots[prod].slot_type = d->is_rx_pool ?
						 NNP_TX_SLOT_SOE_RX_POOL :
						 NNP_TX_SLOT_SOE_SLAB;
		priv->tx_slots[prod].soe_idm_q = d->idm_q;
		priv->tx_prod = (prod + 1U) & (NNP_IDM_TX_DEPTH - 1U);
		priv->tx_pending++;
		priv->tx_packets_ok++;
		priv->tx_notify_pending++;
		sent++;
	}

	if (sent) {
		dma_wmb();
		for (i = 0U; i < sent; ++i) {
			u16 prod = (first_prod + i) & (NNP_IDM_TX_DEPTH - 1U);
			struct nnp_idm_desc *hw_desc =
				&priv->tx_descs[NNP_IDM_CPU_TX_QUEUE *
						NNP_IDM_TX_DEPTH + prod];
			WRITE_ONCE(hw_desc->address,
				   (__force __le32)addr0_arr[i]);
		}
		nnp_idm_cpu_tx_flush_locked(priv);
	}
	spin_unlock_bh(&priv->tx_lock);

	nnp_tx_reclaim_flush(vpriv, &rb);
	return sent;
}

static netdev_tx_t nnp_lan_xmit_one_linear(struct nnp_priv *priv,
					   struct sk_buff *skb,
					   struct net_device *ndev)
{
	struct nnp_kmod_priv *vpriv = nnp_from_base(priv);
	struct zx279133_lan_netdev_priv *lpriv = netdev_priv(ndev);
	struct nnp_idm_desc *desc;
	dma_addr_t dma;
	u32 addr0_le = 0U, body_le[7];
	u16 prod;
	int st_err;

	if (unlikely(!priv->hw_ready || !READ_ONCE(priv->lan_datapath_ready))) {
		atomic64_inc(&lpriv->stats.tx_dropped);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}
	if (skb_linearize(skb)) {
		atomic64_inc(&lpriv->stats.tx_dropped);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}
	if (skb->ip_summed == CHECKSUM_PARTIAL) {
		if (skb_checksum_help(skb)) {
			atomic64_inc(&lpriv->stats.tx_dropped);
			dev_kfree_skb_any(skb);
			return NETDEV_TX_OK;
		}
		priv->tx_sw_csum_fallback++;
	}
	if (skb->len < ETH_ZLEN) {
		if (skb_put_padto(skb, ETH_ZLEN)) {
			atomic64_inc(&lpriv->stats.tx_dropped);
			return NETDEV_TX_OK;
		}
	}
	dma = dma_map_single(priv->dev, skb->data, skb->len, DMA_TO_DEVICE);
	if (dma_mapping_error(priv->dev, dma)) {
		atomic64_inc(&lpriv->stats.tx_dropped);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}

	spin_lock_bh(&priv->tx_lock);
	if (priv->tx_pending >= 16U)
		nnp_tx_reclaim_locked(priv);
	if (priv->tx_pending >= NNP_IDM_TX_DEPTH - 1U) {
		nnp_idm_cpu_tx_flush_locked(priv);
		nnp_tx_reclaim_locked(priv);
		if (priv->tx_pending >= NNP_IDM_TX_DEPTH - 1U) {
			spin_unlock_bh(&priv->tx_lock);
			dma_unmap_single(priv->dev, dma, skb->len,
					 DMA_TO_DEVICE);
			return NETDEV_TX_BUSY;
		}
	}

	st_err = nnp_idm_stage_tx_desc_csum(
		(u64)dma, (u16)skb->len, NNP_LAN_CONDUIT_HW_PORT,
		false, 0x08000000U, false, 0U, 0U,
		&addr0_le, body_le);
	if (unlikely(st_err != 0)) {
		nnp_idm_cpu_tx_flush_locked(priv);
		spin_unlock_bh(&priv->tx_lock);
		dma_unmap_single(priv->dev, dma, skb->len, DMA_TO_DEVICE);
		atomic64_inc(&lpriv->stats.tx_errors);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}

	prod = priv->tx_prod;
	desc = &priv->tx_descs[NNP_IDM_CPU_TX_QUEUE * NNP_IDM_TX_DEPTH + prod];
	WRITE_ONCE(desc->address, 0);
	WRITE_ONCE(desc->length_flags, (__force __le32)body_le[0]);
	memcpy(desc->metadata, &body_le[1], sizeof(desc->metadata));
	dma_wmb();
	WRITE_ONCE(desc->address, (__force __le32)addr0_le);

	priv->tx_slots[prod].skb = skb;
	priv->tx_slots[prod].dma = dma;
	priv->tx_slots[prod].len = skb->len;
	priv->tx_prod = (prod + 1U) & (NNP_IDM_TX_DEPTH - 1U);
	priv->tx_pending++;
	priv->tx_xmit_calls++;
	priv->tx_packets_ok++;
	if (vpriv->v2_drv)
		vpriv->v2_drv->netdev.tx_packets++;

	if (ndev->tstats)
		dev_sw_netstats_tx_add(ndev, 1, skb->len);
	priv->tx_notify_pending++;
	nnp_idm_cpu_tx_flush_locked(priv);
	spin_unlock_bh(&priv->tx_lock);
	return NETDEV_TX_OK;
}

static int nnp_lan_get_rxfh(struct zx279133_lan_service *service,
			    struct ethtool_rxfh_param *rxfh)
{
	return -EOPNOTSUPP;
}

static int nnp_lan_set_rxfh(struct zx279133_lan_service *service,
			    struct ethtool_rxfh_param *rxfh,
			    struct netlink_ext_ack *extack)
{
	return -EOPNOTSUPP;
}

static int nnp_lan_get_rxfh_fields(struct zx279133_lan_service *service,
				   struct ethtool_rxfh_fields *fields)
{
	return -EOPNOTSUPP;
}

static u32 nnp_lan_nppt_read(struct zx279133_lan_service *service, u32 offset)
{
	struct nnp_priv *priv = container_of(service, struct nnp_priv,
					     lan_service);

	return readl(priv->nppt_base + offset);
}

static void nnp_lan_nppt_write(struct zx279133_lan_service *service,
			       u32 offset, u32 value)
{
	struct nnp_priv *priv = container_of(service, struct nnp_priv,
					     lan_service);

	writel(value, priv->nppt_base + offset);
}

static void nnp_lan_xmac_lock(struct zx279133_lan_service *service)
{
	struct nnp_priv *priv = container_of(service, struct nnp_priv,
					     lan_service);

	mutex_lock(&priv->xmac_lock);
}

static void nnp_lan_xmac_unlock(struct zx279133_lan_service *service)
{
	struct nnp_priv *priv = container_of(service, struct nnp_priv,
					     lan_service);

	mutex_unlock(&priv->xmac_lock);
}

static int nnp_lan_datapath_get(struct zx279133_lan_service *service)
{
	struct nnp_priv *priv = container_of(service, struct nnp_priv,
					     lan_service);

	if (!priv->hw_ready)
		return -EPROBE_DEFER;
	atomic_inc(&priv->lan_datapath_refs);
	return 0;
}

static void nnp_lan_datapath_set_ready(struct zx279133_lan_service *service,
				       bool ready)
{
	struct nnp_priv *priv = container_of(service, struct nnp_priv,
					     lan_service);
	struct net_device *ldev;

	WRITE_ONCE(priv->lan_datapath_ready, ready);
	rcu_read_lock();
	ldev = READ_ONCE(priv->lan_ndev);
	if (ldev) {
		if (ready)
			netif_carrier_on(ldev);
		else
			netif_carrier_off(ldev);
	}
	rcu_read_unlock();
}

static int nnp_lan_datapath_quiesce(struct zx279133_lan_service *service)
{
	struct nnp_priv *priv = container_of(service, struct nnp_priv,
					     lan_service);

	WRITE_ONCE(priv->lan_datapath_ready, false);
	WRITE_ONCE(priv->lan_dsa_active, false);
	synchronize_net();
	return 0;
}

static void nnp_lan_datapath_put(struct zx279133_lan_service *service)
{
	struct nnp_priv *priv = container_of(service, struct nnp_priv,
					     lan_service);

	if (atomic_dec_and_test(&priv->lan_datapath_refs))
		WRITE_ONCE(priv->lan_datapath_ready, false);
}

static void nnp_lan_set_dsa_active(struct zx279133_lan_service *service,
				   bool active)
{
	struct nnp_priv *priv = container_of(service, struct nnp_priv,
					     lan_service);

	WRITE_ONCE(priv->lan_dsa_active, active);
}

static int nnp_lan_netdev_setup(struct zx279133_lan_service *service,
				struct net_device *ndev)
{
	struct nnp_priv *priv = container_of(service, struct nnp_priv,
					     lan_service);

	if (READ_ONCE(priv->lan_ndev))
		return -EBUSY;
	ndev->min_mtu = ETH_MIN_MTU;
	ndev->max_mtu = ZX279133_LAN_USER_MAX_MTU + VLAN_HLEN;
	ndev->hw_features |= NETIF_F_RXCSUM | NETIF_F_HW_TC;
	ndev->features |= NETIF_F_RXCSUM | NETIF_F_HW_TC;
	ndev->features &= ~NETIF_F_HW_VLAN_CTAG_FILTER;
	if (priv->primary_ndev &&
	    is_valid_ether_addr(priv->primary_ndev->dev_addr))
		eth_hw_addr_set(ndev, priv->primary_ndev->dev_addr);
	else
		eth_hw_addr_random(ndev);
	if (!READ_ONCE(priv->lan_datapath_ready))
		netif_carrier_off(ndev);
	WRITE_ONCE(priv->lan_ndev, ndev);
	return 0;
}

static void nnp_lan_netdev_teardown(struct zx279133_lan_service *service,
				    struct net_device *ndev)
{
	struct nnp_priv *priv = container_of(service, struct nnp_priv,
					     lan_service);

	if (READ_ONCE(priv->lan_ndev) == ndev) {
		WRITE_ONCE(priv->lan_dsa_active, false);
		WRITE_ONCE(priv->lan_ndev, NULL);
		synchronize_net();
	}
}

static int nnp_lan_netdev_open(struct zx279133_lan_service *service,
			       struct net_device *ndev)
{
	struct nnp_priv *priv = container_of(service, struct nnp_priv,
					     lan_service);

	if (READ_ONCE(priv->lan_datapath_ready))
		netif_carrier_on(ndev);
	else
		netif_carrier_off(ndev);
	netif_tx_start_all_queues(ndev);
	return 0;
}

static int nnp_lan_netdev_stop(struct zx279133_lan_service *service,
			       struct net_device *ndev)
{
	struct nnp_priv *priv = container_of(service, struct nnp_priv,
					     lan_service);

	netif_tx_stop_all_queues(ndev);
	netif_carrier_off(ndev);
	nnp_flow_offload_flush_port(priv, NNP_LAN_CONDUIT_HW_PORT);
	return 0;
}

static netdev_tx_t nnp_lan_netdev_xmit(struct zx279133_lan_service *service,
				       struct sk_buff *skb,
				       struct net_device *ndev)
{
	struct nnp_priv *priv = container_of(service, struct nnp_priv,
					     lan_service);
	struct zx279133_lan_netdev_priv *lpriv = netdev_priv(ndev);
	struct sk_buff *segs, *seg, *next;

	if (unlikely(!priv->hw_ready || !READ_ONCE(priv->lan_datapath_ready))) {
		atomic64_inc(&lpriv->stats.tx_dropped);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}
	if (unlikely(skb_is_gso(skb))) {
		segs = skb_gso_segment(skb, ndev->features & ~NETIF_F_GSO_MASK);
		if (IS_ERR_OR_NULL(segs)) {
			atomic64_inc(&lpriv->stats.tx_dropped);
			dev_kfree_skb_any(skb);
			return NETDEV_TX_OK;
		}
		dev_consume_skb_any(skb);
		skb_list_walk_safe(segs, seg, next) {
			skb_mark_not_on_list(seg);
			if (unlikely(nnp_lan_xmit_one_linear(priv, seg, ndev) ==
				     NETDEV_TX_BUSY)) {
				atomic64_inc(&lpriv->stats.tx_dropped);
				dev_kfree_skb_any(seg);
				while (next) {
					seg = next;
					next = next->next;
					skb_mark_not_on_list(seg);
					atomic64_inc(&lpriv->stats.tx_dropped);
					dev_kfree_skb_any(seg);
				}
				break;
			}
		}
		return NETDEV_TX_OK;
	}
	return nnp_lan_xmit_one_linear(priv, skb, ndev);
}

static void nnp_lan_netdev_tx_timeout(struct zx279133_lan_service *service,
				      struct net_device *ndev,
				      unsigned int txqueue)
{
	netdev_warn(ndev, "LAN conduit TX timeout on queue %u\n", txqueue);
	netif_tx_wake_all_queues(ndev);
}

static void nnp_lan_netdev_get_stats64(struct zx279133_lan_service *service,
				       struct net_device *ndev,
				       struct rtnl_link_stats64 *stats)
{
	struct zx279133_lan_netdev_priv *lpriv = netdev_priv(ndev);

	zx279133_fill_netdev_stats64(ndev, &lpriv->stats, stats);
}

static int nnp_lan_netdev_change_mtu(struct zx279133_lan_service *service,
				     struct net_device *ndev, int new_mtu)
{
	if (new_mtu < (int)ndev->min_mtu || new_mtu > (int)ndev->max_mtu)
		return -EINVAL;
	WRITE_ONCE(ndev->mtu, new_mtu);
	return 0;
}

static int nnp_lan_netdev_setup_tc(struct zx279133_lan_service *service,
				   struct net_device *ndev,
				   enum tc_setup_type type, void *type_data)
{
	struct nnp_priv *priv = container_of(service, struct nnp_priv,
					     lan_service);

	/*
	 * Only TC_SETUP_FT is forwarded here: lan-cpu0 uses
	 * zx279133_lan_netdev_priv, not nnp_netdev_priv, so TC_SETUP_BLOCK
	 * must not enter nnp_tc_cls_block_cb().
	 */
	if (type != TC_SETUP_FT)
		return -EOPNOTSUPP;
	return nnp_flow_offload_setup_ft(priv, type_data);
}

static const struct zx279133_lan_service_ops nnp_lan_service_ops = {
	.get_rxfh = nnp_lan_get_rxfh,
	.set_rxfh = nnp_lan_set_rxfh,
	.get_rxfh_fields = nnp_lan_get_rxfh_fields,
	.nppt_read = nnp_lan_nppt_read,
	.nppt_write = nnp_lan_nppt_write,
	.xmac_lock = nnp_lan_xmac_lock,
	.xmac_unlock = nnp_lan_xmac_unlock,
	.datapath_get = nnp_lan_datapath_get,
	.datapath_set_ready = nnp_lan_datapath_set_ready,
	.datapath_quiesce = nnp_lan_datapath_quiesce,
	.datapath_put = nnp_lan_datapath_put,
	.set_dsa_active = nnp_lan_set_dsa_active,
	.netdev_setup = nnp_lan_netdev_setup,
	.netdev_teardown = nnp_lan_netdev_teardown,
	.netdev_open = nnp_lan_netdev_open,
	.netdev_stop = nnp_lan_netdev_stop,
	.netdev_xmit = nnp_lan_netdev_xmit,
	.netdev_tx_timeout = nnp_lan_netdev_tx_timeout,
	.netdev_get_stats64 = nnp_lan_netdev_get_stats64,
	.netdev_change_mtu = nnp_lan_netdev_change_mtu,
	.netdev_setup_tc = nnp_lan_netdev_setup_tc,
};

struct zx279133_lan_service *nnp_get_lan_service(struct device *nppt_dev)
{
	struct nnp_priv *priv;

	if (!nppt_dev || nppt_dev->driver != &nnp_platform_driver.driver)
		return NULL;
	priv = dev_get_drvdata(nppt_dev);
	if (!priv || !priv->has_lan_conduit || !priv->lan_service.ops)
		return NULL;
	return &priv->lan_service;
}
EXPORT_SYMBOL_GPL(nnp_get_lan_service);

static void nnp_depopulate_lan_children(struct nnp_priv *priv)
{
	while (priv && priv->lan_child_count > 0U) {
		struct platform_device *pdev =
			priv->lan_child_pdevs[--priv->lan_child_count];

		priv->lan_child_pdevs[priv->lan_child_count] = NULL;
		if (pdev)
			of_platform_device_destroy(&pdev->dev, NULL);
	}
}

static int nnp_populate_lan_children(struct nnp_priv *priv)
{
	struct device_node *child;

	if (!priv || !priv->has_lan_conduit || !priv->dev)
		return 0;

	for_each_available_child_of_node(priv->dev->of_node, child) {
		struct platform_device *pdev;

		if (!of_device_is_compatible(child,
					     "zte,zx279133-lan-conduit") &&
		    !of_device_is_compatible(child, "zte,zx279133-rtl8372n"))
			continue;
		if (priv->lan_child_count >= ARRAY_SIZE(priv->lan_child_pdevs)) {
			of_node_put(child);
			break;
		}
		pdev = of_find_device_by_node(child);
		if (pdev) {
			put_device(&pdev->dev);
			continue;
		}
		pdev = of_platform_device_create(child, NULL, priv->dev);
		if (!pdev) {
			of_node_put(child);
			nnp_depopulate_lan_children(priv);
			return -ENOMEM;
		}
		priv->lan_child_pdevs[priv->lan_child_count++] = pdev;
	}
	return 0;
}

netdev_tx_t nnp_netdev_xmit(struct sk_buff *skb, struct net_device *ndev)
{
	struct nnp_netdev_priv *np = netdev_priv(ndev);
	struct nnp_priv *priv = np->core;
	struct sk_buff *segs, *seg, *next;

	if (unlikely(!priv->hw_ready)) {
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}
	/* FG-NNP-02: Never drop GSO skbs silently; segment in software if any reach xmit */
	if (unlikely(skb_is_gso(skb))) {
		segs = skb_gso_segment(skb, ndev->features & ~NETIF_F_GSO_MASK);
		if (IS_ERR_OR_NULL(segs)) {
			dev_kfree_skb_any(skb);
			return NETDEV_TX_OK;
		}
		dev_consume_skb_any(skb);
		skb_list_walk_safe(segs, seg, next) {
			skb_mark_not_on_list(seg);
			if (unlikely(nnp_xmit_one_linear_skb(seg, ndev) ==
				     NETDEV_TX_BUSY)) {
				dev_kfree_skb_any(seg);
				while (next) {
					seg = next;
					next = next->next;
					skb_mark_not_on_list(seg);
					dev_kfree_skb_any(seg);
				}
				break;
			}
		}
		nnp_idm_cpu_tx_flush(priv);
		priv->tx_gso_sw_segmented++;
		return NETDEV_TX_OK;
	}
	{
		bool more = netdev_xmit_more();
		netdev_tx_t ret = nnp_xmit_one_linear_skb(skb, ndev);

		if (unlikely(!more || ret != NETDEV_TX_OK))
			nnp_idm_cpu_tx_flush(priv);
		return ret;
	}
}

/* === `nnp_hw_ops` Bare-Metal MMIO Callbacks (`base.np_ind_lock` serialized) === */

static int nnp_cb_iram_flush(void *ctx)
{
	struct nnp_kmod_priv *vpriv = ctx;
	struct nnp_priv *priv = &vpriv->base;
	u16 base;
	u32 agclk;
	int ret;

	if (vpriv->iram_stage_mask == 0U)
		return 0;
	base = vpriv->iram_stage_base;
	vpriv->iram_stage_mask = 0U;

	mutex_lock(&priv->np_ind_lock);
	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_PPU_CORE);
	ret = nnp_ppu_write_block4_verified(priv, base, vpriv->iram_stage);
	nnp_pps_agclk_put(priv, agclk);
	mutex_unlock(&priv->np_ind_lock);
	return ret;
}

static int nnp_cb_iram_write64(void *ctx, uint16_t pc, uint64_t word59)
{
	struct nnp_kmod_priv *vpriv = ctx;
	u16 base = pc & (u16)(~3U);
	u8 lane = (u8)(pc & 3U);
	int ret;

	if (vpriv->iram_stage_mask != 0U && vpriv->iram_stage_base != base) {
		ret = nnp_cb_iram_flush(vpriv);
		if (ret)
			return ret;
	}
	if (vpriv->iram_stage_mask == 0U) {
		vpriv->iram_stage_base = base;
		vpriv->iram_stage[0] = NNP_PPU_INST_IDLE_WORD;
		vpriv->iram_stage[1] = NNP_PPU_INST_IDLE_WORD;
		vpriv->iram_stage[2] = NNP_PPU_INST_IDLE_WORD;
		vpriv->iram_stage[3] = NNP_PPU_INST_IDLE_WORD;
	}
	vpriv->iram_stage[lane] = word59 & NNP_PPU_VALID_59BIT_MASK;
	vpriv->iram_stage_mask |= (u8)(1U << lane);
	if (lane == 3U && vpriv->iram_stage_mask == 0x0fU)
		return nnp_cb_iram_flush(vpriv);
	return 0;
}

static int nnp_se_parser_bind_locked(struct nnp_priv *priv,
				     u8 sdt_no, const u32 node[2]);

static void nnp_cb_pre_hw_reload(void *ctx)
{
	struct nnp_kmod_priv *vpriv = ctx;
	struct nnp_priv *priv = &vpriv->base;
	u32 agclk;
	unsigned int m;

	memset(vpriv->zcam_sdts, 0, sizeof(vpriv->zcam_sdts));
	vpriv->iram_stage_mask = 0U;
	vpriv->iram_stage_base = 0U;
	priv->custom_sdt_count = 0U;

	mutex_lock(&priv->np_ind_lock);
	if (priv->hw_ready) {
		/*
		 * Quiesce ALL SPA PORT_FLOW ingress entries (wired + WOE vports 49..54/56)
		 * and drain every PPU micro-engine BEFORE streaming new IRAM/SPA live on both
		 * ZX279133 and ZX279132 (prevents half-written IRAM / QMG RED out_drop stall).
		 */
		for (m = 0U; m < 64U; ++m) {
			u32 sv = 0U;

			if (m == NNP_SPA_RESERVED_MEM_ID)
				continue;
			if (!nnp_spa_indirect_read(priv, m, 0U, &sv) &&
			    (sv & BIT(0)))
				(void)nnp_spa_indirect_write(priv, m, 0U,
							      sv & ~BIT(0));
		}
		if (!priv->is_zx279132) {
			u32 cur_rc = readl(priv->nppt_base + NNP_ROUTE_CTRL);

			if (cur_rc)
				vpriv->saved_route_ctrl = cur_rc;
			writel(0U, priv->nppt_base + NNP_ROUTE_CTRL);
		}
		if (priv->pps_base) {
			for (m = 0U; m < 200U; ++m) {
				if ((readl(priv->pps_base +
					   NNP_PPU_ME_NOT_IDLE) & 0xffU) == 0U)
					break;
				udelay(5);
			}
		}
		usleep_range(50, 100);
	}
	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_PPU_CORE);
	writel(readl(priv->pps_base + NNP_PPU_IKEY_AFULL) & ~GENMASK(4, 0),
	       priv->pps_base + NNP_PPU_IKEY_AFULL);
	if (!priv->is_zx279132) {
		for (m = 0U; m < NNP_PPU_CLUSTER_ME_WORDS; ++m)
			writel(1U, priv->pps_base + NNP_PPU_CLUSTER_ME_TABLE +
				   4U * m);
		writel(1U, priv->pps_base + NNP_PPU_PKT_TYPE_DETAIL);
	}
	nnp_pps_agclk_put(priv, agclk);
	/* P1-7 fix: mirror V1 `nnp_nnp_cb_quiesce_spa` clears before reload */
	if (priv->se_hash_mem) {
		memset_io(priv->se_hash_mem, 0, NNP_SE_HASH_REQ_SIZE);
		wmb();
	}
	writel(2047U, priv->pps_base + NNP_SE_PARSER_AGE_DEPTH);
	{
		static const u32 zero_node[2] = { 0U, 0U };

		for (m = 0U; m < NNP_MAX_CUSTOM_SDTS; ++m)
			(void)nnp_se_parser_bind_locked(priv, (u8)m, zero_node);
	}
	mutex_unlock(&priv->np_ind_lock);
}

static int nnp_cb_spa_write_entry(void *ctx, uint32_t tag,
				  uint16_t entry_idx, uint32_t val)
{
	struct nnp_kmod_priv *vpriv = ctx;
	struct nnp_priv *priv = &vpriv->base;
	int ret = 0;

	mutex_lock(&priv->np_ind_lock);
	if (tag == NNP_SPA_TAG_DUP) {
		u32 agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_PPU_REORDER);
		u32 dup_idx = (entry_idx < 64U) ? (u32)entry_idx :
			      ((val >> 24) & GENMASK(6, 0));
		u32 d_ent = val & BIT(23), rdy;

		if (val & BIT(23))
			d_ent |= ((val & BIT(22)) ? BIT(22) : 0U) |
				 ((val & 0xffffU) << 6) | ((val >> 16) & 0x3fU);
		ret = readl_poll_timeout_atomic(
			priv->pps_base + NNP_PPU_BLOCK_RDY,
			rdy, rdy & BIT(0), 1, 1000);
		if (!ret) {
			writel((readl(priv->pps_base + NNP_PPU_BLOCK_DATA) &
				~GENMASK(23, 0)) | (d_ent & GENMASK(23, 0)),
			       priv->pps_base + NNP_PPU_BLOCK_DATA);
			writel((readl(priv->pps_base + NNP_PPU_BLOCK_INDEX) &
				~GENMASK(6, 0)) | (dup_idx & GENMASK(6, 0)),
			       priv->pps_base + NNP_PPU_BLOCK_INDEX);
		}
		nnp_pps_agclk_put(priv, agclk);
	} else if (tag == NNP_SPA_TAG_PORT_FLOW) {
		u32 ent = priv->is_zx279132 ? (val >> 21) : (val >> 26);
		bool en = priv->is_zx279132 ? !!(val & BIT(20)) :
					      !!(val & BIT(25));
		u32 cur = 0U;

		if (ent < 64U && ent != NNP_SPA_RESERVED_MEM_ID) {
			ret = nnp_spa_indirect_read(priv, ent, 0U, &cur);
			if (!ret) {
				cur &= ~0x00ffffffU;
				if (en) {
					cur |= ((val & 0x3fffU) << 1) | BIT(0);
					if (!priv->is_zx279132) {
						cur |= (((val >> 16) & 0x3fU) << 15);
						cur |= (((val >> 22) & 0x7U) << 21);
					}
				}
				ret = nnp_spa_indirect_write(priv, ent, 0U, cur);
			}
		}
	} else if (tag == NNP_SPA_TAG_PKT_TYPE && !priv->is_zx279132) {
		u32 pt = 0U;

		if (entry_idx >= 512U) {
			ret = -ERANGE;
		} else {
			if (val & BIT(25))
				pt = (val & 0x3fffU) |
				     (((val >> 16) & 0x3fU) << 14) |
				     (((val >> 22) & 0x7U) << 20) | BIT(23);
			else if (val & BIT(22))
				pt = (val & 0x3fffU) | BIT(23);
			ret = nnp_spa_indirect_write(
				priv, NNP_SPA_PKT_TYPE_MEM_ID, entry_idx, pt);
		}
	}
	mutex_unlock(&priv->np_ind_lock);
	return ret;
}

#define NNP_SE_AGE_DEPTH_REG      0x0400c4U
#define NNP_SE_AGE_DEPTH_VAL      2047U
#define NNP_SE_AGE_MAX_IDX        262144U
#define NNP_SMMU0_CMD_READ_CLEAR  0x40000000U

static int nnp_se_parser_write1_locked(struct nnp_priv *priv,
				       u16 cmd, u32 val)
{
	u32 agclk, st, reg;
	unsigned int type = (cmd >> 9) & 7U;
	int ret;

	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_SE_PARSER);
	ret = readl_poll_timeout_atomic(priv->pps_base + NNP_SE_PARSER_STATUS,
					st, st & BIT(type), 1, 1000);
	if (!ret) {
		writel(val, priv->pps_base + NNP_SE_PARSER_WDATA);
		reg = readl(priv->pps_base + NNP_SE_PARSER_CMD);
		writel((reg & ~0xffffU) | (u32)cmd,
		       priv->pps_base + NNP_SE_PARSER_CMD);
	}
	nnp_pps_agclk_put(priv, agclk);
	return ret;
}

#ifndef NNP_SMMU0_WDATA
#define NNP_SMMU0_WDATA             0x4800cU
#endif
#ifndef NNP_SMMU0_CMD_WRITE
#define NNP_SMMU0_CMD_WRITE         0x8c000000U
#endif
#define NNP_SMMU0_CMD_READ_CLEAR128 0x4c000000U
#define NNP_SMMU0_CMD_READ64        0x08000000U
#define NNP_SMMU0_WORDS             4U
#define NNP_SE_FAST_STAT_SDT        0x1dU
#define NNP_SE_FAST_STAT_BASE_BLK   0x9081U /* Hardware STAT pool (36993..38016), zero overlap with SDT 26 (36864) & PLCR (40960/45056) */
#define NNP_SE_FAST_STAT_STRIDE     64U

static int nnp_smmu0_write128_locked(struct nnp_priv *priv, u32 addr_ind,
				     const u32 data[NNP_SMMU0_WORDS])
{
	u32 status, reg;
	unsigned int i;
	int ret;

	ret = readl_poll_timeout_atomic(priv->pps_base + NNP_SMMU0_RAM_DONE,
					status, status & NNP_SMMU0_RAM_MASK,
					1, 1000);
	if (ret)
		return ret;
	reg = readl(priv->pps_base + NNP_SMMU0_ADDR);
	writel((reg & ~NNP_SMMU0_ADDR_MASK) |
	       (addr_ind & NNP_SMMU0_ADDR_MASK),
	       priv->pps_base + NNP_SMMU0_ADDR);
	for (i = 0U; i < NNP_SMMU0_WORDS; ++i)
		writel(data[i], priv->pps_base + NNP_SMMU0_WDATA + 4U * i);
	reg = readl(priv->pps_base + NNP_SMMU0_CMD);
	writel((reg & ~NNP_SMMU0_CMD_MASK) |
	       (NNP_SMMU0_CMD_WRITE & NNP_SMMU0_CMD_MASK),
	       priv->pps_base + NNP_SMMU0_CMD);
	return readl_poll_timeout_atomic(priv->pps_base + NNP_SMMU0_RAM_DONE,
					 status, status & NNP_SMMU0_RAM_MASK,
					 1, 1000);
}

static int nnp_smmu0_read128_locked(struct nnp_priv *priv, u32 addr_ind,
				    u32 data[NNP_SMMU0_WORDS], u32 cmd)
{
	u32 status, reg;
	unsigned int i;
	int ret;

	ret = readl_poll_timeout_atomic(priv->pps_base + NNP_SMMU0_RAM_DONE,
					status, status & NNP_SMMU0_RAM_MASK,
					1, 1000);
	if (ret)
		return ret;
	reg = readl(priv->pps_base + NNP_SMMU0_ADDR);
	writel((reg & ~NNP_SMMU0_ADDR_MASK) |
	       (addr_ind & NNP_SMMU0_ADDR_MASK),
	       priv->pps_base + NNP_SMMU0_ADDR);
	reg = readl(priv->pps_base + NNP_SMMU0_CMD);
	writel((reg & ~NNP_SMMU0_CMD_MASK) |
	       (cmd & NNP_SMMU0_CMD_MASK),
	       priv->pps_base + NNP_SMMU0_CMD);
	ret = readl_poll_timeout_atomic(priv->pps_base + NNP_SMMU0_RAM_DONE,
					status, status & NNP_SMMU0_RAM_MASK,
					1, 1000);
	if (ret)
		return ret;
	for (i = 0U; i < NNP_SMMU0_WORDS; ++i)
		data[i] = readl(priv->pps_base + NNP_SMMU0_RDATA +
				4U * (NNP_SMMU0_WORDS - 1U - i));
	return 0;
}

static void nnp_age_rclr128_probe_locked(struct nnp_kmod_priv *vpriv)
{
	static const u32 zero_row[NNP_SMMU0_WORDS] = { 0U, 0U, 0U, 0U };
	static const u32 probe_bit1[NNP_SMMU0_WORDS] = { BIT(1), 0U, 0U, 0U };
	static const u32 probe_pair[NNP_SMMU0_WORDS] = { BIT(1), 0U, 0U, BIT(30) };
	static const struct { u32 age; u8 mode; } cands[] = {
		{ 1U, 1U }, { 126U, 2U }, { 97U, 3U }, { 30U, 4U },
	};
	struct nnp_priv *priv = &vpriv->base;
	u32 d1[NNP_SMMU0_WORDS], d2[NNP_SMMU0_WORDS];
	u32 agclk;
	u8 mode = 0U;
	unsigned int i;
	int ret;

	vpriv->age_rclr128_mode = 0U;
	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_SMMU0);
	ret = nnp_smmu0_write128_locked(priv, 0U, zero_row);
	if (!ret)
		ret = nnp_smmu0_write128_locked(priv, 0U, probe_bit1);
	for (i = 0U; !ret && i < ARRAY_SIZE(cands); ++i) {
		ret = nnp_smmu0_read128_locked(priv, cands[i].age, d1,
					       NNP_SMMU0_CMD_READ_CLEAR);
		if (!ret && (d1[3] >> 31)) {
			mode = cands[i].mode;
			break;
		}
	}
	if (!ret && mode) {
		ret = nnp_smmu0_write128_locked(priv, 0U, probe_pair);
		if (!ret)
			ret = nnp_smmu0_read128_locked(
				priv, 0U, d1, NNP_SMMU0_CMD_READ_CLEAR128);
		if (!ret)
			ret = nnp_smmu0_read128_locked(
				priv, 0U, d2, NNP_SMMU0_CMD_READ_CLEAR128);
		if (!ret &&
		    memcmp(d1, probe_pair, sizeof(d1)) == 0 &&
		    memcmp(d2, zero_row, sizeof(d2)) == 0) {
			vpriv->age_rclr128_mode = mode;
			dev_info(priv->dev,
				 "nnp HW_AGE Bank0 RCLR128 verified (bit_mode=%u)\n",
				 mode);
		}
	}
	(void)nnp_smmu0_write128_locked(priv, 0U, zero_row);
	nnp_pps_agclk_put(priv, agclk);
}

int nnp_se_age_sweep_bank0(struct nnp_kmod_priv *vpriv,
			   u32 *age_last_gen, u32 depth)
{
	struct nnp_priv *priv;
	u32 buf[16][NNP_SMMU0_WORDS];
	u32 max_depth, rows, row;
	u8 mode;
	int ret = 0;

	if (!vpriv || !age_last_gen)
		return -EINVAL;
	priv = &vpriv->base;
	mode = vpriv->age_rclr128_mode;
	if (!mode)
		return -EOPNOTSUPP;
	max_depth = priv->is_zx279132 ? NNP_ZX279132_AGE_DEPTH :
					NNP_ZX279133_AGE_DEPTH;
	if (!depth || depth > max_depth)
		depth = max_depth;
	/* Strictly Bank 0 on ZX279132 (rows 0..1023, 0..131071). */
	rows = DIV_ROUND_UP(depth, 128U);
	if (rows > (max_depth >> 7))
		rows = max_depth >> 7;

	for (row = 0U; row < rows; ) {
		u32 chunk = min_t(u32, ARRAY_SIZE(buf), rows - row);
		u32 agclk, c, w;

		mutex_lock(&priv->np_ind_lock);
		agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_SMMU0);
		for (c = 0U; c < chunk; ++c) {
			ret = nnp_smmu0_read128_locked(
				priv, (row + c) << 7, buf[c],
				NNP_SMMU0_CMD_READ_CLEAR128);
			if (ret)
				break;
		}
		nnp_pps_agclk_put(priv, agclk);
		mutex_unlock(&priv->np_ind_lock);
		if (ret)
			return ret;

		for (c = 0U; c < chunk; ++c) {
			u32 base_idx = (row + c) << 7;

			for (w = 0U; w < NNP_SMMU0_WORDS; ++w) {
				u32 word = buf[c][w];

				while (word) {
					u32 bit = __ffs(word);
					u32 b, idx;

					word &= word - 1U;
					switch (mode) {
					case 1U:
						b = (w << 5) | bit;
						break;
					case 2U:
						b = ((3U - w) << 5) | (31U - bit);
						break;
					case 3U:
						b = ((3U - w) << 5) | bit;
						break;
					default:
						b = (w << 5) | (31U - bit);
						break;
					}
					idx = base_idx + b;
					if (idx < depth)
						WRITE_ONCE(age_last_gen[idx],
							   age_last_gen[idx] + 1U);
				}
			}
		}
		row += chunk;
	}
	return 0;
}

static int nnp_se_fast_stat_init_locked(struct nnp_priv *priv);

static int nnp_se_age_init_locked(struct nnp_priv *priv)
{
	struct nnp_kmod_priv *vpriv = nnp_from_base(priv);
	u32 agclk;
	unsigned int i;
	int ret;

	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_SE_PARSER);
	writel(NNP_SE_AGE_DEPTH_VAL, priv->pps_base + NNP_SE_AGE_DEPTH_REG);
	nnp_pps_agclk_put(priv, agclk);

	for (i = 0U; i < 32U; ++i) {
		ret = nnp_se_parser_write1_locked(priv, (u16)(0x8400U | i), 0U);
		if (ret)
			return ret;
	}
	if (!vpriv->age_rclr128_mode)
		nnp_age_rclr128_probe_locked(vpriv);
	return 0;
}

static int nnp_smmu0_read_clear_once_locked(struct nnp_priv *priv,
					    u32 age_idx, bool *hit)
{
	u32 status, reg, rdata0;
	int ret;

	ret = readl_poll_timeout_atomic(priv->pps_base + NNP_SMMU0_RAM_DONE,
					status, status & NNP_SMMU0_RAM_MASK,
					1, 1000);
	if (ret)
		return ret;
	reg = readl(priv->pps_base + NNP_SMMU0_ADDR);
	writel((reg & ~NNP_SMMU0_ADDR_MASK) |
	       (age_idx & NNP_SMMU0_ADDR_MASK),
	       priv->pps_base + NNP_SMMU0_ADDR);
	reg = readl(priv->pps_base + NNP_SMMU0_CMD);
	writel((reg & ~NNP_SMMU0_CMD_MASK) |
	       (NNP_SMMU0_CMD_READ_CLEAR & NNP_SMMU0_CMD_MASK),
	       priv->pps_base + NNP_SMMU0_CMD);
	ret = readl_poll_timeout_atomic(priv->pps_base + NNP_SMMU0_RAM_DONE,
					status, status & NNP_SMMU0_RAM_MASK,
					1, 1000);
	if (ret)
		return ret;
	/*
	 * Hardware SMMU0 reversed word order:
	 * `data[3]` reads `NNP_SMMU0_RDATA + 0`, whose bit 31 is the age hit.
	 */
	rdata0 = readl(priv->pps_base + NNP_SMMU0_RDATA);
	*hit = (rdata0 >> 31) != 0U;
	return 0;
}

static int nnp_se_age_read_clear_locked(struct nnp_priv *priv,
					u32 age_idx, bool *used)
{
	u32 agclk;
	u32 max_age = (priv && priv->is_zx279132) ?
		      NNP_ZX279132_AGE_DEPTH : NNP_SE_AGE_MAX_IDX;
	bool first = false, second = false;
	int ret;

	if (!priv || !priv->pps_base || !used || age_idx >= max_age)
		return -EINVAL;
	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_SMMU0);
	ret = nnp_smmu0_read_clear_once_locked(priv, age_idx, &first);
	if (!ret)
		ret = nnp_smmu0_read_clear_once_locked(priv, age_idx, &second);
	nnp_pps_agclk_put(priv, agclk);
	if (!ret)
		*used = first || second;
	return ret;
}

int nnp_se_age_read_clear(struct nnp_priv *priv, u32 age_idx, bool *used)
{
	int ret;

	if (!priv || !used)
		return -EINVAL;
	mutex_lock(&priv->np_ind_lock);
	ret = nnp_se_age_read_clear_locked(priv, age_idx, used);
	mutex_unlock(&priv->np_ind_lock);
	return ret;
}

static int nnp_se_fast_stat_init_locked(struct nnp_priv *priv)
{
	/* SDT 0x1d: st_mode=2 (64-bit), 2048 counters (1024 pkt+byte pairs) = 1024 ERAM blocks */
	static const u32 stat_node[2] = {
		1024U << 12,
		(NNP_SE_FAST_STAT_BASE_BLK & 0xfffffU) |
			((0x40U | (2U << 1)) << 24),
	};
	u32 agclk, stat_done = 0U;
	unsigned int i;
	int ret = -ETIMEDOUT;

	if (!priv || !priv->pps_base)
		return -ENODEV;
	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_SE_STAT_PLCR);
	writel(stat_node[0], priv->pps_base + NNP_SE_STAT_SDT_W0);
	writel(stat_node[1], priv->pps_base + NNP_SE_STAT_SDT_W1);
	writel((NNP_SE_FAST_STAT_SDT & 0xffU) | 0x300U,
	       priv->pps_base + NNP_SE_STAT_SDT_CMD);
	for (i = 0U; i < 1000U; ++i) {
		stat_done = readl(priv->pps_base + NNP_SE_STAT_SDT_DONE);
		if (stat_done != 0U) {
			ret = 0;
			break;
		}
		udelay(1);
	}
	writel(readl(priv->pps_base + NNP_SE_STAT_RUNTIME_CFG) | GENMASK(7, 0),
	       priv->pps_base + NNP_SE_STAT_RUNTIME_CFG);
	nnp_pps_agclk_put(priv, agclk);
	if (!ret)
		nnp_flow_stat_notify_hw_reset(nnp_from_base(priv));
	return ret;
}

int nnp_se_fast_stat_init(struct nnp_priv *priv)
{
	int ret;

	if (!priv || !priv->pps_base)
		return -ENODEV;
	mutex_lock(&priv->np_ind_lock);
	ret = nnp_se_fast_stat_init_locked(priv);
	mutex_unlock(&priv->np_ind_lock);
	return ret;
}

int nnp_se_fast_stat_read(struct nnp_priv *priv, u16 id,
			  u64 *packets, u64 *bytes)
{
	u32 data[NNP_SMMU0_WORDS];
	u32 agclk, base_addr;
	int ret;

	if (!priv || !priv->pps_base || !packets || !bytes ||
	    id >= NNP_SE_FAST_STAT_DEPTH)
		return -EINVAL;
	base_addr = NNP_SE_FAST_STAT_BASE_BLK << 7;
	mutex_lock(&priv->np_ind_lock);
	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_SMMU0);
	ret = nnp_smmu0_read128_locked(
		priv, base_addr + (2U * (u32)id) * NNP_SE_FAST_STAT_STRIDE,
		data, NNP_SMMU0_CMD_READ64);
	if (!ret) {
		*packets = ((u64)data[3] << 32) | (u64)data[2];
		ret = nnp_smmu0_read128_locked(
			priv,
			base_addr + (2U * (u32)id + 1U) * NNP_SE_FAST_STAT_STRIDE,
			data, NNP_SMMU0_CMD_READ64);
		if (!ret)
			*bytes = ((u64)data[3] << 32) | (u64)data[2];
	}
	nnp_pps_agclk_put(priv, agclk);
	mutex_unlock(&priv->np_ind_lock);
	return ret;
}

int nnp_se_fast_stat_read_raw(struct nnp_priv *priv, u16 id,
			      u32 pkt_raw[4], u32 byt_raw[4])
{
	u32 agclk, base_addr;
	int ret;

	if (!priv || !priv->pps_base || !pkt_raw || !byt_raw ||
	    id >= NNP_SE_FAST_STAT_DEPTH)
		return -EINVAL;
	base_addr = NNP_SE_FAST_STAT_BASE_BLK << 7;
	mutex_lock(&priv->np_ind_lock);
	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_SMMU0);
	ret = nnp_smmu0_read128_locked(
		priv, base_addr + (2U * (u32)id) * NNP_SE_FAST_STAT_STRIDE,
		pkt_raw, NNP_SMMU0_CMD_READ64);
	if (!ret)
		ret = nnp_smmu0_read128_locked(
			priv,
			base_addr + (2U * (u32)id + 1U) * NNP_SE_FAST_STAT_STRIDE,
			byt_raw, NNP_SMMU0_CMD_READ64);
	nnp_pps_agclk_put(priv, agclk);
	mutex_unlock(&priv->np_ind_lock);
	return ret;
}

static bool nnp_sdt_uses_hw_age(uint8_t hw_sdt_no, uint8_t row_bytes)
{
	if (row_bytes != 16U && row_bytes != 32U)
		return false;
	return hw_sdt_no == NNP_SDT2_IPV4_FLOW_SDT_NO ||
	       hw_sdt_no == NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO ||
	       hw_sdt_no == NNP_SDT9_IPV6_NAPT66_SDT_NO ||
	       hw_sdt_no == NNP_SDT10_XLATE46_FLOW_SDT_NO;
}

/*
 * P0-4 hardware aging response shift:
 * When `SE_PARSER node[0] |= BIT(11)` (`age=1`) is enabled on a ZCAM SDT,
 * silicon strips an 18-bit `age_idx` right below the top HIT=0 bit and shifts
 * the remaining bits left by 18 before delivering `r32..r39` to PPU.
 * `SDT 2` (`w[7]`), `SDT 3` (`w[3]`), and `SDT 9` (`w[7]`) all have 32 unused
 * zero bits at the bottom of their response, so shifting right by 18 here is
 * 100% lossless and requires zero microcode changes.
 */
static void nnp_pack_aged_zcam_resp(const u8 *resp_le, u8 row_bytes,
				    u32 age_idx, u8 out_le[32])
{
	u8 rev[32];
	u8 packed[35];
	u32 rwords = (u32)row_bytes >> 2;
	u32 n = (u32)row_bytes;
	u32 tail, i, w;

	memset(rev, 0, sizeof(rev));
	memset(packed, 0, sizeof(packed));
	memset(out_le, 0, 32U);
	for (w = 0U; w < rwords; ++w)
		memcpy(&rev[(rwords - 1U - w) * 4U], &resp_le[w * 4U], 4U);
	for (i = 0U; i < n - 1U; ++i) {
		packed[i] |= (u8)((rev[i] & 0x03U) << 6);
		packed[i + 1U] |= (u8)(rev[i] >> 2);
	}
	tail = ((age_idx & 0x3ffffU) << 13) |
	       (((u32)rev[n - 1U] & 0x7fU) << 6);
	packed[n - 1U] = (u8)(packed[n - 1U] + (tail & 0xffU));
	packed[n] = (u8)((tail >> 8) & 0xffU);
	packed[n + 1U] = (u8)((tail >> 16) & 0xffU);
	packed[n + 2U] = (u8)((tail >> 24) & 0xffU);
	for (w = 0U; w < rwords; ++w)
		memcpy(&out_le[w * 4U],
		       &packed[3U + (rwords - 1U - w) * 4U], 4U);
}

int nnp_se_ddr_write_entry(struct nnp_kmod_priv *vpriv, u8 sdt_no, u8 way,
			   u32 bucket_in_way, const u8 *key_rw, u8 key_bytes,
			   const u8 *resp_le, u8 row_bytes, u32 age_idx,
			   bool clear_age)
{
	struct nnp_priv *priv;
	u32 max_age, bucket, rem, rwords, w;
	u8 tid5;
	u8 aged_resp[32];
	u8 cell[64];
	u8 ddr_table[64];
	u8 __iomem *dst;
	bool dummy = false;
	unsigned int i;

	if (!vpriv || way >= NNP_DDR_WAYS ||
	    bucket_in_way >= NNP_DDR_WAY_BUCKETS || !key_rw || !resp_le ||
	    key_bytes == 0U || key_bytes > 48U ||
	    (row_bytes != 16U && row_bytes != 32U) ||
	    (u32)key_bytes + (u32)row_bytes + 1U > 64U)
		return -EINVAL;
	tid5 = nnp_ddr_sdt_way_tid5(sdt_no, way);
	if (tid5 >= 32U || key_bytes != nnp_ddr_sdt_key_bytes(sdt_no) ||
	    row_bytes != nnp_ddr_sdt_row_bytes(sdt_no))
		return -EINVAL;
	priv = &vpriv->base;
	if (!priv->se_hash_mem || priv->se_hash_size < NNP_SE_HASH_REQ_SIZE)
		return -ENODEV;
	max_age = priv->is_zx279132 ? NNP_ZX279132_AGE_DEPTH :
				      NNP_ZX279133_AGE_DEPTH;
	if (age_idx >= max_age)
		return -EINVAL;
	/* FG-107 & FG-LS-19: top HIT bit == 0 & trailing 18 bits == 0 */
	if ((resp_le[3] & 0x80U) != 0U ||
	    (get_unaligned_le32(&resp_le[row_bytes - 4U]) & 0x3ffffU) != 0U)
		return -EINVAL;

	nnp_pack_aged_zcam_resp(resp_le, row_bytes, age_idx, aged_resp);

	rem = 64U - (u32)key_bytes;
	rwords = (u32)row_bytes >> 2;
	memset(cell, 0, sizeof(cell));
	cell[63] = (u8)(0x80U | (3U << 5) | (tid5 & 0x1fU));
	memcpy(&cell[rem - 1U], key_rw, key_bytes);
	for (w = 0U; w < rwords; ++w)
		put_unaligned_le32(get_unaligned_le32(aged_resp + 4U * w),
				   &cell[rem - 5U - 4U * w]);

	for (i = 0U; i < 64U; ++i)
		ddr_table[i] = cell[63U - i];
	ddr_table[0] &= ~BIT(7);

	if (clear_age) {
		mutex_lock(&priv->np_ind_lock);
		(void)nnp_se_age_read_clear_locked(priv, age_idx, &dummy);
		mutex_unlock(&priv->np_ind_lock);
	}

	bucket = (u32)way * NNP_DDR_WAY_BUCKETS + bucket_in_way;
	dst = priv->se_hash_mem + ((size_t)bucket << 6);
	memcpy_toio(dst, ddr_table, sizeof(ddr_table));
	/* Publish complete entry body before setting valid BIT(7). */
	wmb();
	writeb(ddr_table[0] | BIT(7), dst);
	wmb();
	return 0;
}

int nnp_se_ddr_write_v4(struct nnp_kmod_priv *vpriv, u8 way,
			u32 bucket_in_way, const u8 key_rw16[16],
			const u8 resp_le32[32], u32 age_idx, bool clear_age)
{
	return nnp_se_ddr_write_entry(vpriv, NNP_SDT2_IPV4_FLOW_SDT_NO, way,
				      bucket_in_way, key_rw16, 16U,
				      resp_le32, 32U, age_idx, clear_age);
}

static void nnp_unpack_aged_zcam_resp(const u8 *aged_le, u8 row_bytes,
				      u8 *out_resp_le, u32 *out_age_idx)
{
	u8 packed[35];
	u8 rev[32];
	u32 rwords = (u32)row_bytes >> 2;
	u32 n = (u32)row_bytes;
	u32 tail32, i, w;

	memset(packed, 0, sizeof(packed));
	memset(rev, 0, sizeof(rev));
	for (w = 0U; w < rwords; ++w)
		memcpy(&packed[3U + (rwords - 1U - w) * 4U],
		       &aged_le[w * 4U], 4U);
	for (i = 2U; i < n - 1U; ++i)
		rev[i] = (u8)(((packed[i] >> 6) & 0x03U) |
			      ((packed[i + 1U] & 0x3fU) << 2));
	tail32 = ((u32)(packed[n - 1U] & 0xc0U)) |
		 ((u32)packed[n] << 8) |
		 ((u32)packed[n + 1U] << 16) |
		 ((u32)packed[n + 2U] << 24);
	rev[n - 1U] = (u8)((tail32 >> 6) & 0x7fU);
	if (out_age_idx)
		*out_age_idx = (tail32 >> 13) & 0x3ffffU;
	for (w = 0U; w < rwords; ++w)
		memcpy(&out_resp_le[w * 4U],
		       &rev[(rwords - 1U - w) * 4U], 4U);
}

int nnp_se_ddr_unpack_entry(const struct nnp_kmod_priv *vpriv, u8 sdt_no,
			    u8 way, u32 bucket_in_way, u8 *out_key_rw,
			    u8 key_bytes, u8 *out_resp_le, u8 row_bytes,
			    u32 *out_age_idx)
{
	const struct nnp_priv *priv;
	const u8 __iomem *src;
	u8 ddr_table[64];
	u8 cell[64];
	u8 aged_resp[32];
	u8 tid5, expect_hdr;
	u32 bucket, rem, rwords, w, i;

	if (!vpriv || way >= NNP_DDR_WAYS ||
	    bucket_in_way >= NNP_DDR_WAY_BUCKETS ||
	    key_bytes == 0U || key_bytes > 48U ||
	    (row_bytes != 16U && row_bytes != 32U) ||
	    (u32)key_bytes + (u32)row_bytes + 1U > 64U)
		return -EINVAL;
	tid5 = nnp_ddr_sdt_way_tid5(sdt_no, way);
	if (tid5 >= 32U || key_bytes != nnp_ddr_sdt_key_bytes(sdt_no) ||
	    row_bytes != nnp_ddr_sdt_row_bytes(sdt_no))
		return -EINVAL;
	priv = &vpriv->base;
	if (!priv->se_hash_mem || priv->se_hash_size < NNP_SE_HASH_REQ_SIZE)
		return -ENODEV;

	bucket = (u32)way * NNP_DDR_WAY_BUCKETS + bucket_in_way;
	src = priv->se_hash_mem + ((size_t)bucket << 6);
	expect_hdr = (u8)(0x80U | (3U << 5) | (tid5 & 0x1fU));

	memcpy_fromio(ddr_table, src, sizeof(ddr_table));
	rmb();
	if (ddr_table[0] != expect_hdr || readb(src) != expect_hdr)
		return -ENOENT;

	rem = 64U - (u32)key_bytes;
	rwords = (u32)row_bytes >> 2;
	for (i = 0U; i < 64U; ++i)
		cell[i] = ddr_table[63U - i];
	if (out_key_rw)
		memcpy(out_key_rw, &cell[rem - 1U], key_bytes);
	if (out_resp_le || out_age_idx) {
		u8 resp_tmp[32];

		memset(aged_resp, 0, sizeof(aged_resp));
		for (w = 0U; w < rwords; ++w)
			put_unaligned_le32(
				get_unaligned_le32(&cell[rem - 5U - 4U * w]),
				aged_resp + 4U * w);
		nnp_unpack_aged_zcam_resp(
			aged_resp, row_bytes,
			out_resp_le ? out_resp_le : resp_tmp,
			out_age_idx);
	}
	return 0;
}

int nnp_se_ddr_unpack_v4(const struct nnp_kmod_priv *vpriv, u8 way,
			 u32 bucket_in_way, u8 out_key_rw16[16],
			 u8 out_resp_le32[32], u32 *out_age_idx)
{
	return nnp_se_ddr_unpack_entry(vpriv, NNP_SDT2_IPV4_FLOW_SDT_NO, way,
				       bucket_in_way, out_key_rw16, 16U,
				       out_resp_le32, 32U, out_age_idx);
}

void nnp_se_ddr_clear_bucket(struct nnp_kmod_priv *vpriv, u8 way,
			     u32 bucket_in_way)
{
	struct nnp_priv *priv;
	u32 bucket;
	u8 __iomem *dst;

	if (!vpriv || way >= NNP_DDR_WAYS ||
	    bucket_in_way >= NNP_DDR_WAY_BUCKETS)
		return;
	priv = &vpriv->base;
	if (!priv->se_hash_mem || priv->se_hash_size < NNP_SE_HASH_REQ_SIZE)
		return;
	bucket = (u32)way * NNP_DDR_WAY_BUCKETS + bucket_in_way;
	dst = priv->se_hash_mem + ((size_t)bucket << 6);
	writeb(0, dst);
	wmb();
	memset_io(dst + 1, 0, 63U);
	wmb();
	udelay(2);
}

void nnp_se_ddr_clear_v4(struct nnp_kmod_priv *vpriv, u8 way,
			 u32 bucket_in_way)
{
	nnp_se_ddr_clear_bucket(vpriv, way, bucket_in_way);
}

static int nnp_se_parser_bind_locked(struct nnp_priv *priv,
				     u8 sdt_no, const u32 node[2])
{
	u32 agclk, st, reg;
	u16 cmd = (u16)((u16)sdt_no | 0x8000U);
	unsigned int type = (cmd >> 9) & 7U;
	int ret;

	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_SE_PARSER);
	ret = readl_poll_timeout_atomic(priv->pps_base + NNP_SE_PARSER_STATUS,
					st, st & BIT(type), 1, 1000);
	if (!ret) {
		writel(node[0], priv->pps_base + NNP_SE_PARSER_WDATA);
		writel(node[1], priv->pps_base + NNP_SE_PARSER_WDATA + 4U);
		reg = readl(priv->pps_base + NNP_SE_PARSER_CMD);
		writel((reg & ~0xffffU) | (u32)cmd,
		       priv->pps_base + NNP_SE_PARSER_CMD);
	}
	nnp_pps_agclk_put(priv, agclk);
	return ret;
}

static int nnp_cb_sdt_bind_eram(void *ctx, uint8_t hw_sdt_no,
				uint32_t base_blk16, uint32_t depth,
				uint8_t row_bytes)
{
	struct nnp_kmod_priv *vpriv = ctx;
	struct nnp_priv *priv = &vpriv->base;
	u32 node[2], zero4[4] = { 0U, 0U, 0U, 0U }, b;
	int ret;

	if (hw_sdt_no >= 128U || row_bytes != 16U || depth == 0U)
		return -EINVAL;
	node[0] = depth << 2;
	node[1] = 0x16000000U | ((base_blk16 & 0xffffU) << 4);

	mutex_lock(&priv->np_ind_lock);
	ret = nnp_smmu0_write(priv, hw_sdt_no, node, 2U,
			       NNP_SMMU0_CMD_SDT_ERAM);
	if (!ret)
		ret = nnp_se_parser_bind_locked(priv, hw_sdt_no, node);
	for (b = 0U; !ret && b < depth; ++b) {
		ret = nnp_smmu0_write(priv,
				       ((base_blk16 + b) << 7) &
				       NNP_SMMU0_ADDR_MASK,
				       zero4, 4U, NNP_SMMU0_CMD_WRITE);
	}
	if (!ret && priv->custom_sdt_count < NNP_MAX_CUSTOM_SDTS) {
		struct nnp_parsed_sdt *ps =
			&priv->custom_sdts[priv->custom_sdt_count++];

		memset(ps, 0, sizeof(*ps));
		ps->active = true;
		ps->sdt_no = hw_sdt_no;
		ps->storage_kind = NNP_STORAGE_ERAM;
		ps->row_bytes = row_bytes;
		ps->key_bytes = 4U;
		ps->depth = depth;
		ps->base_blk = base_blk16;
		ps->node_w0 = node[0];
		ps->node_w1 = node[1];
	}
	mutex_unlock(&priv->np_ind_lock);
	return ret;
}

static int nnp_cb_sdt_bind_zcam(void *ctx, uint8_t hw_sdt_no, uint8_t zcam_tid5,
				uint8_t key_bytes, uint8_t row_bytes)
{
	static const u32 kbase_tab[4] = { 4U, 1U, 2U, 4U };
	struct nnp_kmod_priv *vpriv = ctx;
	struct nnp_priv *priv = &vpriv->base;
	u32 need = (u32)key_bytes + (u32)row_bytes + 1U;
	u32 width, rsp_code, kbase, field, node[2];
	int ret;

	if (hw_sdt_no >= 128U || zcam_tid5 >= 32U || key_bytes == 0U ||
	    key_bytes > 48U || need > 64U)
		return -EINVAL;
	width = (key_bytes <= 8U && need <= 16U) ? 1U :
		(key_bytes <= 16U && need <= 32U) ? 2U : 3U;
	rsp_code = (row_bytes >= 32U) ? 3U :
		   (row_bytes > 8U ? 2U : (row_bytes > 4U ? 1U : 0U));
	kbase = kbase_tab[width];
	field = ((key_bytes + kbase - 1U) / kbase) & 0xfU;

	bool age_en = nnp_sdt_uses_hw_age(hw_sdt_no, row_bytes);
	bool use_ddr4 = (nnp_ddr_sdt_to_slot(hw_sdt_no) >= 0) &&
			priv->se_hash_mem &&
			priv->se_hash_size >= NNP_SE_HASH_REQ_SIZE;

	node[0] = age_en ? BIT(11) : 0U;
	node[1] = 0x30000000U |
		  (use_ddr4 ? BIT(25) : 0U) |
		  (((field << 3) | (((u32)zcam_tid5 >> 2) & 7U)) << 16) |
		  ((width & 3U) << 23) |
		  (((rsp_code << 4) | (((u32)zcam_tid5 & 3U) << 6)) << 8);

	mutex_lock(&priv->np_ind_lock);
	vpriv->zcam_sdts[hw_sdt_no].valid = 1U;
	vpriv->zcam_sdts[hw_sdt_no].zcam_tid5 = zcam_tid5;
	vpriv->zcam_sdts[hw_sdt_no].zcam_width = (u8)width;
	vpriv->zcam_sdts[hw_sdt_no].key_bytes = key_bytes;
	vpriv->zcam_sdts[hw_sdt_no].row_bytes = row_bytes;
	vpriv->zcam_sdts[hw_sdt_no].age_en = age_en ? 1U : 0U;
	ret = age_en ? nnp_se_age_init_locked(priv) : 0;
	if (!ret)
		ret = nnp_se_parser_bind_locked(priv, hw_sdt_no, node);
	if (!ret && use_ddr4) {
		unsigned int w;

		for (w = 1U; w < NNP_DDR_WAYS && !ret; ++w) {
			u8 wsdt = nnp_ddr_sdt_way_sdt(hw_sdt_no, (u8)w);
			u8 wtid = nnp_ddr_sdt_way_tid5(hw_sdt_no, (u8)w);
			u32 wnode[2];

			if (wsdt >= 128U || wtid >= 32U) {
				ret = -EINVAL;
				break;
			}
			wnode[0] = BIT(11);
			wnode[1] = 0x30000000U | BIT(25) |
				   (((field << 3) | (((u32)wtid >> 2) & 7U)) << 16) |
				   ((width & 3U) << 23) |
				   (((rsp_code << 4) | (((u32)wtid & 3U) << 6)) << 8);
			vpriv->zcam_sdts[wsdt].valid = 1U;
			vpriv->zcam_sdts[wsdt].zcam_tid5 = wtid;
			vpriv->zcam_sdts[wsdt].zcam_width = (u8)width;
			vpriv->zcam_sdts[wsdt].key_bytes = key_bytes;
			vpriv->zcam_sdts[wsdt].row_bytes = row_bytes;
			vpriv->zcam_sdts[wsdt].age_en = 1U;
			ret = nnp_se_parser_bind_locked(priv, wsdt, wnode);
		}
	}
	if (!ret && priv->custom_sdt_count < NNP_MAX_CUSTOM_SDTS) {
		struct nnp_parsed_sdt *ps =
			&priv->custom_sdts[priv->custom_sdt_count++];

		memset(ps, 0, sizeof(*ps));
		ps->active = true;
		ps->sdt_no = hw_sdt_no;
		ps->storage_kind = NNP_STORAGE_ZCAM_HASH;
		ps->row_bytes = row_bytes;
		ps->key_bytes = key_bytes;
		ps->zcam_width = (u8)width;
		ps->zcam_tid = zcam_tid5;
		ps->depth = 256U;
		ps->node_w0 = node[0];
		ps->node_w1 = node[1];
	}
	mutex_unlock(&priv->np_ind_lock);
	return ret;
}

static int nnp_cb_eram_write_row16(void *ctx, uint32_t base_blk16,
				   uint32_t index, const uint8_t row16[16])
{
	struct nnp_kmod_priv *vpriv = ctx;
	struct nnp_priv *priv = &vpriv->base;
	u32 bit_addr = ((base_blk16 + index) << 7) & NNP_SMMU0_ADDR_MASK;
	u32 w[4];
	unsigned int k;
	int ret;

	for (k = 0U; k < 4U; ++k)
		w[3U - k] = get_unaligned_le32(&row16[4U * k]);
	mutex_lock(&priv->np_ind_lock);
	ret = nnp_smmu0_write(priv, bit_addr, w, 4U, NNP_SMMU0_CMD_WRITE);
	mutex_unlock(&priv->np_ind_lock);
	return ret;
}

static int nnp_cb_eram_read_row16_rev(void *ctx, uint32_t base_blk16,
				      uint32_t index, uint8_t out_row16[16])
{
	struct nnp_kmod_priv *vpriv = ctx;
	struct nnp_priv *priv = &vpriv->base;
	u32 bit_addr = ((base_blk16 + index) << 7) & NNP_SMMU0_ADDR_MASK;
	u32 rb[4];
	unsigned int k;
	int ret;

	mutex_lock(&priv->np_ind_lock);
	ret = nnp_smmu0_read_reversed(priv, bit_addr, rb, NNP_SMMU0_CMD_READ);
	mutex_unlock(&priv->np_ind_lock);
	if (ret)
		return ret;
	for (k = 0U; k < 4U; ++k)
		put_unaligned_le32(rb[3U - k], &out_row16[4U * k]);
	return 0;
}

static int nnp_cb_zcam_write_entry(void *ctx, uint8_t hw_sdt_no,
				   uint8_t zcam_tid5, uint8_t zblock,
				   uint8_t zcell, uint8_t zaddr,
				   const uint8_t *key_rw, uint8_t key_bytes,
				   const uint8_t *resp_le, uint8_t row_bytes,
				   bool valid)
{
	struct nnp_kmod_priv *vpriv = ctx;
	struct nnp_priv *priv = &vpriv->base;
	struct nnp_parsed_sdt sdt;
	int ret;

	if (hw_sdt_no >= 128U || !vpriv->zcam_sdts[hw_sdt_no].valid ||
	    vpriv->zcam_sdts[hw_sdt_no].zcam_tid5 != zcam_tid5 ||
	    zblock >= 4U || zcell >= (priv->is_zx279132 ? 4U : 5U))
		return -EINVAL;
	if (priv->is_zx279132 &&
	    ((((u32)zcell & 3U) << 8) | (((u32)zblock & 3U) << 10)) > 0x0f00U)
		return -EINVAL;

	memset(&sdt, 0, sizeof(sdt));
	sdt.active = true;
	sdt.sdt_no = hw_sdt_no;
	sdt.storage_kind = NNP_STORAGE_ZCAM_HASH;
	sdt.zcam_tid = zcam_tid5;
	sdt.zcam_width = vpriv->zcam_sdts[hw_sdt_no].zcam_width;
	sdt.key_bytes = key_bytes;
	sdt.row_bytes = row_bytes;

	const u8 *hw_resp = resp_le;
	u8 aged_resp[32];
	u32 age_idx = (((u32)zblock * NNP_ZCAM_CELLS_PER_BLK) +
		       (u32)zcell) * NNP_ZCAM_ADDRS + (u32)zaddr;
	bool age_en = vpriv->zcam_sdts[hw_sdt_no].age_en != 0U;

	if (valid && age_en) {
		/* FG-LS-19: Guard trailing LE32 low-18 bits before 18-bit age shift! */
		if (!resp_le || (row_bytes != 16U && row_bytes != 32U) ||
		    (resp_le[3] & 0x80U) != 0U ||
		    (get_unaligned_le32(&resp_le[row_bytes - 4U]) & 0x3ffffU) != 0U)
			return -EINVAL;
		nnp_pack_aged_zcam_resp(resp_le, row_bytes, age_idx, aged_resp);
		hw_resp = aged_resp;
	}

	mutex_lock(&priv->np_ind_lock);
	if (valid && age_en) {
		bool dummy = false;

		(void)nnp_se_age_read_clear_locked(priv, age_idx, &dummy);
	}
	ret = nnp_zcam_write_entry_slot(priv, &sdt, zblock, zcell, zaddr,
					 key_rw, hw_resp, valid);
	mutex_unlock(&priv->np_ind_lock);
	if (!valid && !ret)
		udelay(2);
	return ret;
}

static int nnp_cb_plcr_init_sdt26(void *ctx, uint32_t base_blk, uint32_t depth)
{
	static const struct { u32 addr; u32 val; } seq[] = {
		{ 0x280016U, 3U }, { 0x280018U, NNP_PLCR_DEFAULT_DIV },
		{ 0x280015U, 1U }, { 0x30000eU, 24U }, { 0x300010U, 8000U },
		{ 0x28001fU, 16000U }, { 0x280014U, 33000U },
	};
	struct nnp_kmod_priv *vpriv = ctx;
	struct nnp_priv *priv = &vpriv->base;
	u32 exp_base = priv->is_zx279132 ? NNP_PLCR_MODE3_BASE_132 :
					   NNP_PLCR_MODE3_BASE_133;
	u32 agclk, st = 0U;
	unsigned int i;

	if (base_blk != exp_base || depth == 0U || depth > 4096U)
		return -EINVAL;
	mutex_lock(&priv->np_ind_lock);
	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_SE_STAT_PLCR);
	writel(0x280017U, priv->pps_base + NNP_SE_PLCR_ADDR);
	writel(base_blk, priv->pps_base + NNP_SE_PLCR_WDATA);
	writel(1U, priv->pps_base + NNP_SE_PLCR_TRIG);
	for (i = 0U; i < ARRAY_SIZE(seq); ++i) {
		writel(seq[i].addr, priv->pps_base + NNP_SE_PLCR_ADDR);
		writel(seq[i].val, priv->pps_base + NNP_SE_PLCR_WDATA);
		writel(1U, priv->pps_base + NNP_SE_PLCR_TRIG);
	}
	for (i = 0U; i < 20U; ++i) {
		writel(0x30000fU | BIT(31), priv->pps_base + NNP_SE_PLCR_ADDR);
		writel(1U, priv->pps_base + NNP_SE_PLCR_TRIG);
		st = readl(priv->pps_base + NNP_SE_PLCR_RDATA);
		if (st & BIT(0))
			break;
		udelay(5);
	}
	if (st & BIT(0)) {
		/*
		 * ZX279133/279132 SDT 26 (PLCR, st_mode=3, depth=1, stat_base=9<<12):
		 * MUST be programmed via the SE_STAT SDT indirect window
		 * (PPS+0x58804..0x58818), NOT SE_PARSER (PPS+0x40004). On a
		 * cold boot (with uninitialized SE_STAT[26]), an empty
		 * SE_STAT[26] causes se_stat_003(26) to
		 * wedge all 8 MEs + IDM on the very first policed packet.
		 */
		static const u32 plcr_stat_node[2] = {
			1U << 12,
			(9U << 12) | ((0x40U | (3U << 1)) << 24),
		};
		u32 stat_done = 0U;
		int bind_rc = -ETIMEDOUT;

		writel(plcr_stat_node[0], priv->pps_base + NNP_SE_STAT_SDT_W0);
		writel(plcr_stat_node[1], priv->pps_base + NNP_SE_STAT_SDT_W1);
		writel((26U & 0xffU) | 0x300U,
		       priv->pps_base + NNP_SE_STAT_SDT_CMD);
		for (i = 0U; i < 1000U; ++i) {
			stat_done = readl(priv->pps_base +
					  NNP_SE_STAT_SDT_DONE);
			if (stat_done != 0U) {
				bind_rc = 0;
				break;
			}
			udelay(1);
		}
		writel(readl(priv->pps_base + NNP_SE_STAT_RUNTIME_CFG) |
		       GENMASK(7, 0),
		       priv->pps_base + NNP_SE_STAT_RUNTIME_CFG);
		if (bind_rc) {
			nnp_pps_agclk_put(priv, agclk);
			mutex_unlock(&priv->np_ind_lock);
			return bind_rc;
		}
	}
	nnp_pps_agclk_put(priv, agclk);
	/*
	 * Must program SE_STAT SDT 0x1d AFTER 0x280015=1 soft-init completes
	 * (init order: se_plcr_init -> se_sdt_create(0x1d) -> runtime_prepare).
	 */
	if (st & BIT(0)) {
		int stat_rc = nnp_se_fast_stat_init_locked(priv);

		if (stat_rc)
			dev_warn(priv->dev,
				 "nnp SE_STAT 0x1d post-PLCR bind failed: %d\n",
				 stat_rc);
	}
	mutex_unlock(&priv->np_ind_lock);
	return (st & BIT(0)) ? 0 : -ETIMEDOUT;
}

static void nnp_plcr_ind_write_locked(struct nnp_priv *priv, u32 addr, u32 val)
{
	writel(addr & 0xffffffU, priv->pps_base + NNP_SE_PLCR_ADDR);
	writel(val, priv->pps_base + NNP_SE_PLCR_WDATA);
	writel(1U, priv->pps_base + NNP_SE_PLCR_TRIG);
	udelay(2);
}

static u32 nnp_plcr_ind_read_locked(struct nnp_priv *priv, u32 addr)
{
	writel((addr & 0xffffffU) | BIT(31), priv->pps_base + NNP_SE_PLCR_ADDR);
	writel(1U, priv->pps_base + NNP_SE_PLCR_TRIG);
	udelay(2);
	return readl(priv->pps_base + NNP_SE_PLCR_RDATA);
}

static int nnp_cb_plcr_write_profile16(void *ctx, uint32_t base_blk,
				       uint8_t pid7,
				       const uint8_t row16[16])
{
	struct nnp_kmod_priv *vpriv = ctx;
	struct nnp_priv *priv = &vpriv->base;
	u32 exp_base = priv->is_zx279132 ? NNP_PLCR_MODE3_BASE_132 :
					   NNP_PLCR_MODE3_BASE_133;
	u32 cir_raw, cbs_raw, pir_raw, pbs_raw;
	u32 cir, cbs, eir, ebs, prof[3];
	u32 agclk;
	unsigned int k;
	int ret = 0;

	if (!row16 || base_blk != exp_base || base_blk < 32768U ||
	    pid7 >= NNP_PLCR_PROFILE_SLOTS)
		return -ERANGE;

	/*
	 * Stage 1 of ZX279133/279132 two-stage SE PLCR: write Profile 0..127
	 * at PLCR indirect 0x40000 + pid7*4 + 0..2 (CIR[17:0], CBS[26:0],
	 * EIR[17:0], EBS[26:0], cd_mode=2 trTCM) with readback verification.
	 */
	cir_raw = get_unaligned_le32(&row16[0]);
	cbs_raw = get_unaligned_le32(&row16[4]);
	pir_raw = get_unaligned_le32(&row16[8]);
	pbs_raw = get_unaligned_le32(&row16[12]);

	cir = min_t(u32, cir_raw, GENMASK(17, 0));
	cbs = min_t(u32, cbs_raw, GENMASK(26, 0));
	eir = (pir_raw > cir_raw) ?
	      min_t(u32, pir_raw - cir_raw, GENMASK(17, 0)) : 0U;
	ebs = (eir > 0U) ? min_t(u32, pbs_raw, GENMASK(26, 0)) : 0U;

	prof[0] = cir | (cbs << 18);
	prof[1] = (cbs >> 14) | (eir << 13) | (ebs << 31);
	prof[2] = (ebs >> 1) | (2U << 26); /* cd_mode=2 (trTCM) */

	mutex_lock(&priv->np_ind_lock);
	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_SE_STAT_PLCR);
	for (k = 0U; k < 3U; ++k)
		nnp_plcr_ind_write_locked(priv, 0x40000U + (u32)pid7 * 4U + k,
					  prof[k]);
	for (k = 0U; k < 3U; ++k) {
		u32 paddr = 0x40000U + (u32)pid7 * 4U + k;
		u32 rd = nnp_plcr_ind_read_locked(priv, paddr);
		u32 mask = (k == 2U) ? GENMASK(30, 0) : ~0U;

		if ((rd & mask) != (prof[k] & mask)) {
			dev_warn(priv->dev,
				 "plcr prof[%u] pid=%u wr=%#x rd=%#x\n",
				 k, pid7, prof[k], rd);
			ret = -EIO;
			break;
		}
	}
	nnp_pps_agclk_put(priv, agclk);
	mutex_unlock(&priv->np_ind_lock);
	return ret;
}

static int nnp_cb_plcr_bind_meter(void *ctx, uint32_t base_blk,
				  uint16_t meter_id12, uint8_t pid7,
				  bool enable)
{
	struct nnp_kmod_priv *vpriv = ctx;
	struct nnp_priv *priv = &vpriv->base;
	u32 exp_base = priv->is_zx279132 ? NNP_PLCR_MODE3_BASE_132 :
					   NNP_PLCR_MODE3_BASE_133;
	u32 bind_w3 = ((u32)pid7 << 15) | ((enable ? 1U : 0U) << 22);
	int ret = 0;

	if (base_blk != exp_base || base_blk < 32768U ||
	    meter_id12 >= 4096U || pid7 >= NNP_PLCR_PROFILE_SLOTS)
		return -ERANGE;

	/*
	 * Stage 2 of ZX279133/279132 two-stage SE PLCR: bind Flow 0..4095
	 * word3 = (pid7 << 15) | (enable << 22):
	 *   meter_id12 < 128  -> PLCR internal RAM (id*4 + 3)
	 *   meter_id12 >= 128 -> SMMU0 ERAM (base_blk + id)
	 * NEVER issue 0x280015=1 (SE_PLCR soft-init) at runtime: it wipes
	 * internal PLCR RAM bindings (0..127) and SE_STAT SDT 26 binding!
	 */
	mutex_lock(&priv->np_ind_lock);
	if (meter_id12 < 128U) {
		u32 agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_SE_STAT_PLCR);
		u32 baddr = (u32)meter_id12 * 4U + 3U;
		u32 rd;

		nnp_plcr_ind_write_locked(priv, baddr, bind_w3);
		rd = nnp_plcr_ind_read_locked(priv, baddr);
		if ((rd & GENMASK(22, 15)) != bind_w3) {
			dev_warn(priv->dev,
				 "plcr bind id=%u wr=%#x rd=%#x\n",
				 meter_id12, bind_w3, rd);
			ret = -EIO;
		}
		nnp_pps_agclk_put(priv, agclk);
	} else {
		u32 bit_addr = ((base_blk + (u32)meter_id12) << 7) &
			       NNP_SMMU0_ADDR_MASK;
		u32 w[4] = { 0U, 0U, 0U, bind_w3 };

		ret = nnp_smmu0_write(priv, bit_addr, w, 4U,
				      NNP_SMMU0_CMD_WRITE);
	}
	mutex_unlock(&priv->np_ind_lock);
	return ret;
}

static int nnp_cb_pon_clk_enable(void *ctx)
{
	struct nnp_kmod_priv *vpriv = ctx;
	u32 val, mux_mask;
	bool changed = false;
	int ret;

	if (!vpriv->has_pon_hw || !vpriv->topcrm_base || !vpriv->pon_mmio_base)
		return -ENODEV;
	if (vpriv->pon_clk && !vpriv->pon_clk_enabled_by_us) {
		ret = clk_prepare_enable(vpriv->pon_clk);
		if (ret)
			return ret;
		vpriv->pon_clk_enabled_by_us = true;
	}
	if (vpriv->base.is_zx279132) {
		val = readl(vpriv->topcrm_base + 0x04U);
		if ((val & 0x30U) != 0x30U) {
			writel(val | 0x30U, vpriv->topcrm_base + 0x04U);
			changed = true;
		}
		mux_mask = 0x07700033U;
	} else {
		mux_mask = 0x00000077U;
	}
	val = readl(vpriv->topcrm_base + 0x0cU);
	if ((val & mux_mask) != mux_mask) {
		writel(val | mux_mask, vpriv->topcrm_base + 0x0cU);
		changed = true;
	}
	val = readl(vpriv->topcrm_base + 0x44U);
	if (!(val & BIT(0))) {
		writel(val | BIT(0), vpriv->topcrm_base + 0x44U);
		changed = true;
	}
	val = readl(vpriv->topcrm_base + 0x48U);
	if ((val & 0x1fd7U) != 0x1fd7U) {
		writel(val | 0x1fd7U, vpriv->topcrm_base + 0x48U);
		changed = true;
	}
	val = readl(vpriv->topcrm_base + 0x60U);
	if (!(val & BIT(9))) {
		writel(val | BIT(9), vpriv->topcrm_base + 0x60U);
		changed = true;
	}
	val = readl(vpriv->topcrm_base + 0x70U);
	if ((val & (BIT(0) | BIT(1))) != (BIT(0) | BIT(1))) {
		writel(val | BIT(0) | BIT(1), vpriv->topcrm_base + 0x70U);
		changed = true;
	}
	if (changed)
		udelay(20);
	return 0;
}

static int nnp_cb_pon_top_rst_240000(void *ctx, uint32_t or_mask)
{
	struct nnp_kmod_priv *vpriv = ctx;
	u32 cur;

	if (!vpriv->has_pon_hw || !vpriv->pon_mmio_base)
		return -ENODEV;
	cur = readl(vpriv->pon_mmio_base + NNP_PON_TOP_RST_REG);
	if ((cur & or_mask) != or_mask) {
		writel(cur | or_mask, vpriv->pon_mmio_base + NNP_PON_TOP_RST_REG);
		(void)readl(vpriv->pon_mmio_base + NNP_PON_TOP_RST_REG);
		udelay(10);
	}
	return 0;
}

static bool nnp_pon_serdes_safe_to_read(struct nnp_kmod_priv *vpriv)
{
	struct nnp_pon_ctx *pon;

	if (!vpriv->has_pon_hw || !vpriv->serdes_mmio_base ||
	    !vpriv->topcrm_base)
		return false;
	if (!(readl(vpriv->topcrm_base + 0x44U) & BIT(0)) ||
	    (readl(vpriv->topcrm_base + 0x70U) & GENMASK(1, 0)) !=
	    GENMASK(1, 0))
		return false;
	pon = READ_ONCE(vpriv->base.pon);
	return pon && READ_ONCE(pon->mac_initialized);
}

static bool nnp_pon_xgmac_safe_to_read(struct nnp_kmod_priv *vpriv)
{
	struct nnp_pon_ctx *pon;

	if (!vpriv->has_pon_hw || !vpriv->pon_mmio_base)
		return false;
	pon = READ_ONCE(vpriv->base.pon);
	return pon && READ_ONCE(pon->mac_initialized) &&
	       nnp_pon_mode_is_xgmac(pon->pon_mode);
}

static int nnp_cb_pon_xgmac_58000(void *ctx)
{
	struct nnp_kmod_priv *vpriv = ctx;

	if (!vpriv->has_pon_hw || !vpriv->pon_mmio_base)
		return -ENODEV;
	/*
	 * Cold-boot AXI guard (both ZX279132 and ZX279133 open-U-Boot boards
	 * such as G7615AV5): PON PLL (0x10e100c0), AN1 PLL (0x16010000), and
	 * PON SerDes (0x16000054) stay uninitialized until nnp_pon_probe() /
	 * nnp_pon_serdes_apply(). Reading XGMAC (0x17058000) or SerDes
	 * (0x160000e4) before mac_initialized deadlocks the AXI bus.
	 */
	if (nnp_pon_xgmac_safe_to_read(vpriv))
		(void)readl(vpriv->pon_mmio_base + NNP_PON_XGMAC_BASE);
	if (nnp_pon_serdes_safe_to_read(vpriv)) {
		u32 e4 = readl(vpriv->serdes_mmio_base +
			       NNP_PON_SERDES_REG_0XE4);

		nnp_pon_poll_serdes_0xe4(vpriv->v2_drv, e4);
	} else {
		nnp_pon_poll_serdes_0xe4(vpriv->v2_drv,
					    NNP_PON_SERDES_BIT_LOS);
	}
	return 0;
}

static void nnp_populate_hw_ops(struct nnp_hw_ops *ops)
{
	memset(ops, 0, sizeof(*ops));
	ops->pre_hw_reload = nnp_cb_pre_hw_reload;
	ops->iram_write64 = nnp_cb_iram_write64;
	ops->iram_flush = nnp_cb_iram_flush;
	ops->spa_write_entry = nnp_cb_spa_write_entry;
	ops->sdt_bind_eram = nnp_cb_sdt_bind_eram;
	ops->sdt_bind_zcam = nnp_cb_sdt_bind_zcam;
	ops->eram_write_row16 = nnp_cb_eram_write_row16;
	ops->eram_read_row16_rev = nnp_cb_eram_read_row16_rev;
	ops->zcam_write_entry = nnp_cb_zcam_write_entry;
	ops->plcr_init_sdt26 = nnp_cb_plcr_init_sdt26;
	ops->plcr_write_profile16 = nnp_cb_plcr_write_profile16;
	ops->plcr_bind_meter = nnp_cb_plcr_bind_meter;
	ops->pon_clk_enable = nnp_cb_pon_clk_enable;
	ops->pon_top_rst_release_240000 = nnp_cb_pon_top_rst_240000;
	ops->pon_xgmac_init_58000 = nnp_cb_pon_xgmac_58000;
}

/*
 * `CP-DBG-02` Finalizer (called under `base.datapath_lock`):
 *   - Anchors strictly to V2 `manifest.hdr.adapter_start_pc` (`12128` on 133,
 *     `16224` on 132) — NEVER V1's 92-slot `12116` / `16212`!
 *   - Writes the 12-slot `BIT(15)` (`meta+8[31:26] = 0x19`) OMCI RX trampoline
 *     at `omci_rx_pc = adapter_base - 12` (`[12116..12128)` / `[16212..16224)`),
 *     leaving `ad80` (`[adapter_base .. tail_base)`) & `iram_writes_runtime`
 *     (`0`) completely untouched!
 *   - Finalizes `SPA[0, 1..6, 10/12, 14, 15]` and `PKT_TYPE[0,1,2,3,128,129,
 *     256,257,384,385]`, then releases NPPT/TM/ROUTE_CTRL (`hw_ready = true`).
 */
static int nnp_finalize_spa_and_omci_locked(struct nnp_kmod_priv *vpriv)
{
	static const u32 pt_cpu_idx[4] = { 0U, 1U, 128U, 129U };
	static const u32 pt_omci_idx[4] = { 256U, 257U, 384U, 385U };
	struct nnp_priv *priv = &vpriv->base;
	u32 adapter_base = vpriv->v2_drv->manifest.hdr.adapter_start_pc;
	u32 cpu_tx_pc = adapter_base;
	u32 comp_pc = adapter_base + 8U;
	u32 uni_in_pc = adapter_base + 14U;
	u32 uni_common_pc = adapter_base + 50U;
	u32 uni0_pc = adapter_base - 20U;
	u32 omci_rx_pc = adapter_base - 12U;
	u32 attr22 = priv->is_zx279132 ? 0U : 0x00c00000U;
	u8 comp_port = nnp_effective_comp_hw_port(priv);
	u32 comp_sel = (comp_port == 6U) ? 12U : 10U;
	u64 omci_w[NNP_PON_OMCI_TRAMPOLINE_SLOTS];
	u32 agclk, idx, cur = 0U;
	int ret = 0;

	if (adapter_base < 20U)
		return -EINVAL;

	mutex_lock(&priv->np_ind_lock);
	if (priv->has_pon_port) {
		nnp_pon_synthesize_omci_rx_trampoline12(omci_w);
		agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_PPU_CORE);
		for (idx = 0U; !ret && idx < NNP_PON_OMCI_TRAMPOLINE_SLOTS; idx += 4U)
			ret = nnp_ppu_write_block4_verified(
				priv, omci_rx_pc + idx, &omci_w[idx]);
		if (!ret && priv->pon_hw_port == 0U) {
			u64 uni0_w[NNP_PON_UNI0_STUB_SLOTS];

			nnp_pon_synthesize_uni0_stub8((u16)uni_common_pc,
						      uni0_w);
			for (idx = 0U; !ret && idx < NNP_PON_UNI0_STUB_SLOTS;
			     idx += 4U)
				ret = nnp_ppu_write_block4_verified(
					priv, uni0_pc + idx, &uni0_w[idx]);
		}
		nnp_pps_agclk_put(priv, agclk);
		if (ret)
			goto out_unlock;
	}

	/* SPA[1..6]: UNI & PON ingress entry PCs */
	for (idx = 1U; idx <= 6U; ++idx) {
		u32 port_pc = uni_in_pc + (idx - 1U) * 6U;
		bool en = (idx <= 5U) ?
			  (priv->multi_port_mode ||
			   idx == priv->primary_hw_port ||
			   (priv->has_lan_conduit &&
			    idx == NNP_LAN_CONDUIT_HW_PORT) ||
			   (priv->companion_port && idx == comp_port)) :
			  (priv->has_pon_port || idx == priv->primary_hw_port ||
			   (priv->companion_port && idx == comp_port));

		ret = nnp_spa_indirect_read(priv, idx, 0U, &cur);
		if (ret)
			goto out_unlock;
		cur &= ~0x00ffffffU;
		if (en)
			cur |= attr22 | ((port_pc & 0x3fffU) << 1) | BIT(0);
		ret = nnp_spa_indirect_write(priv, idx, 0U, cur);
		if (ret)
			goto out_unlock;
	}

	/* SPA[0]: PON downstream (`uni_in_pc+30` or `uni0_pc`) vs `cpu_tx_pc` */
	ret = nnp_spa_indirect_read(priv, 0U, 0U, &cur);
	if (ret)
		goto out_unlock;
	cur &= ~0x00ffffffU;
	if (priv->has_pon_port) {
		u32 pon_in_pc = (priv->pon_hw_port == 0U) ?
				uni0_pc : (uni_in_pc + 30U);

		cur |= attr22 | ((pon_in_pc & 0x3fffU) << 1) | BIT(0);
	} else {
		cur |= attr22 | ((cpu_tx_pc & 0x3fffU) << 1) | BIT(0);
	}
	ret = nnp_spa_indirect_write(priv, 0U, 0U, cur);
	if (ret)
		goto out_unlock;

	/* SPA[14]: ITU-T G.988 OMCI RX selector -> 12-slot `BIT(15)` trampoline */
	if (priv->has_pon_port) {
		ret = nnp_spa_indirect_read(priv, NNP_PON_OMCI_SPA_SELECTOR,
					     0U, &cur);
		if (ret)
			goto out_unlock;
		cur = (cur & ~0x00ffffffU) | attr22 |
		      ((omci_rx_pc & 0x3fffU) << 1) | BIT(0);
		ret = nnp_spa_indirect_write(priv, NNP_PON_OMCI_SPA_SELECTOR,
					      0U, cur);
		if (ret)
			goto out_unlock;
	}

	/* SPA[15]: IDM CPU TX selector -> `cpu_tx_pc` (`adapter_base`) */
	ret = nnp_spa_indirect_read(priv, NNP_IDM_TX_SELECTOR, 0U, &cur);
	if (ret)
		goto out_unlock;
	cur = (cur & ~0x00ffffffU) | (!priv->is_zx279132 ? BIT(15) : 0U) |
	      ((cpu_tx_pc & 0x3fffU) << 1) | BIT(0);
	ret = nnp_spa_indirect_write(priv, NNP_IDM_TX_SELECTOR, 0U, cur);
	if (ret)
		goto out_unlock;

	/* SPA[10 or 12]: Companion selector -> `comp_pc` (`adapter_base + 8`) */
	ret = nnp_spa_indirect_read(priv, comp_sel, 0U, &cur);
	if (ret)
		goto out_unlock;
	cur = (cur & ~0x00ffffffU) | attr22 |
	      ((comp_pc & 0x3fffU) << 1) | BIT(0);
	ret = nnp_spa_indirect_write(priv, comp_sel, 0U, cur);
	if (ret)
		goto out_unlock;

	/* ZX279133 `PKT_TYPE` (`mem_id = 64`) CPU TX + OMCI RX entries */
	if (!priv->is_zx279132) {
		u32 pt_cpu = 0x00f7c000U | (cpu_tx_pc & 0x3fffU);
		u32 pt_omci = 0x00f7c000U | (omci_rx_pc & 0x3fffU);

		ret = nnp_spa_indirect_write(priv, NNP_SPA_PKT_TYPE_MEM_ID,
					      2U, 0U);
		if (!ret)
			ret = nnp_spa_indirect_write(
				priv, NNP_SPA_PKT_TYPE_MEM_ID, 3U, 0U);
		for (idx = 0U; !ret && idx < 4U; ++idx)
			ret = nnp_spa_indirect_write(
				priv, NNP_SPA_PKT_TYPE_MEM_ID,
				pt_cpu_idx[idx], pt_cpu);
		if (priv->has_pon_port) {
			for (idx = 0U; !ret && idx < 4U; ++idx)
				ret = nnp_spa_indirect_write(
					priv, NNP_SPA_PKT_TYPE_MEM_ID,
					pt_omci_idx[idx], pt_omci);
		}
		if (ret)
			goto out_unlock;
	}

	/* Finalize SE_STAT 0x1d strictly after manifest binding & PLCR init, before datapath enable. */
	{
		int stat_rc = nnp_se_fast_stat_init_locked(priv);

		if (stat_rc)
			dev_warn(priv->dev,
				 "nnp SE_STAT 0x1d finalize failed: %d\n",
				 stat_rc);
		else
			dev_info(priv->dev,
				 "nnp SE_STAT 0x1d ready (base_blk=0x%x, groups=%u)\n",
				 NNP_SE_FAST_STAT_BASE_BLK,
				 NNP_SE_FAST_STAT_DEPTH);
	}

	if (!priv->hw_ready) {
		ret = nnp_hw_post_mcode_enable_locked(priv);
		if (ret)
			goto out_unlock;
		if (!priv->is_zx279132)
			vpriv->saved_route_ctrl =
				readl(priv->nppt_base + NNP_ROUTE_CTRL);
		priv->hw_ready = true;
	} else {
		if (!priv->is_zx279132) {
			u32 rc = vpriv->saved_route_ctrl;

			if (!rc)
				rc = 0x3U | (priv->has_pon_port ? BIT(2) : 0U);
			writel(rc, priv->nppt_base + NNP_ROUTE_CTRL);
		}
		ret = 0;
	}

	priv->fw_first_pc = vpriv->v2_drv->manifest.hdr.pipeline_end_pc;
	priv->fw_ver_major = vpriv->v2_drv->manifest.hdr.abi_major;
	priv->fw_ver_minor = vpriv->v2_drv->manifest.hdr.abi_minor;
	priv->manifest_wcet = vpriv->v2_drv->manifest.hdr.pipeline_wcet_cycles;
	priv->fw_crc32 = vpriv->v2_drv->manifest.hdr.header_crc32;
	priv->reload_generation++;

out_unlock:
	mutex_unlock(&priv->np_ind_lock);
	return ret;
}

/* === In-Kernel Real-Silicon `PROBE-01..08` Executor & IDM Stimulus Hooks === */

static int nnp_probe_hw_read_counters(void *hw_ctx, uint32_t *out_bmu_free,
				      uint32_t *out_pon_runt_140,
				      uint64_t *out_me_eop_sum)
{
	struct nnp_kmod_priv *vpriv = hw_ctx;
	struct nnp_priv *priv = &vpriv->base;
	struct nnp_pon_ctx *pon = READ_ONCE(priv->pon);
	u64 eop_sum = 0ULL;
	u32 agclk, bmu_free, runt140 = 0U;
	unsigned int me;

	mutex_lock(&priv->np_ind_lock);
	bmu_free = readl(priv->nppt_base + NNP_BMU_BPPE_CNT) & 0x3fffU;
	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_PPU_CORE);
	for (me = 0U; me < 8U; ++me) {
		void __iomem *mb = priv->pps_base + NNP_PPU_ME_CNT_BASE +
				   8U * me + 0x140U;
		u32 lo = readl(mb);
		u32 hi = readl(mb + 4U);

		eop_sum += ((u64)hi << 32) | (u64)lo;
	}
	nnp_pps_agclk_put(priv, agclk);

	if (pon && pon->pon_base && READ_ONCE(pon->mac_initialized))
		runt140 = readl(pon->pon_base + NNP_PON_RUNT_TX_140_REG);
	else if (!priv->is_zx279132 && vpriv->has_pon_hw &&
		 vpriv->pon_mmio_base && vpriv->v2_drv->pon.pon_clk_enabled &&
		 vpriv->v2_drv->pon.xgmac_58000_ready)
		runt140 = readl(vpriv->pon_mmio_base + NNP_PON_RUNT_TX_140_REG);
	mutex_unlock(&priv->np_ind_lock);

	if (out_bmu_free)
		*out_bmu_free = bmu_free;
	if (out_pon_runt_140)
		*out_pon_runt_140 = runt140;
	if (out_me_eop_sum)
		*out_me_eop_sum = eop_sum;
	return 0;
}

static bool nnp_probe_can_inject_live(struct nnp_kmod_priv *vpriv,
				      uint8_t probe_idx)
{
	struct nnp_priv *priv = &vpriv->base;
	struct nnp_pon_ctx *pon;
	struct net_device *lan2;

	if (!priv->hw_ready || !priv->tx_descs)
		return false;
	/*
	 * `PROBE-07` (`DROP_CLEAN` inside BMU) and `PROBE-08` (`PUNT_CPU` on
	 * `Q5` via `PC >= 8176` high-IRAM wall) never enter an external MAC
	 * egress queue, so they ALWAYS execute live on real silicon!
	 */
	if (probe_idx == 6U || probe_idx == 7U || probe_force_all_tx)
		return true;

	/* `PROBE-01,03,04` egress to PON (`hw_port=6`): require active O5 grant */
	if (probe_idx == 0U || probe_idx == 2U || probe_idx == 3U) {
		pon = READ_ONCE(priv->pon);
		return pon && READ_ONCE(pon->data_tx_enabled);
	}

	/* `PROBE-02,05,06` egress to `hw_port=2` (`lan2`): require link carrier */
	lan2 = nnp_ndev_for_hw_port(priv, 2U);
	return lan2 && netif_running(lan2) && netif_carrier_ok(lan2);
}

static int nnp_probe_hw_inject_and_observe(void *hw_ctx, uint8_t probe_idx,
					   uint8_t src_hw_port,
					   const uint8_t *pkt, uint16_t pkt_len,
					   bool expect_cpu_punt,
					   uint32_t expected_meta3,
					   struct nnp_probe_hw_obs *out_obs)
{
	struct nnp_kmod_priv *vpriv = hw_ctx;
	struct nnp_priv *priv = &vpriv->base;
	struct sk_buff *skb;
	struct nnp_idm_desc *desc;
	dma_addr_t dma;
	unsigned long flags;
	u32 bmu0 = 0U, bmu1 = 0U, runt0 = 0U, runt1 = 0U;
	u64 eop0 = 0ULL, eop1 = 0ULL;
	u32 len_flags, meta0, dma_map_len;
	u16 prod, wait_us;

	memset(out_obs, 0, sizeof(*out_obs));
	if (!nnp_probe_can_inject_live(vpriv, probe_idx))
		return 0;
	if (!pkt || pkt_len < 14U || pkt_len > 256U ||
	    src_hw_port < 1U || src_hw_port > 6U)
		return -EINVAL;

	(void)nnp_probe_hw_read_counters(vpriv, &bmu0, &runt0, &eop0);

	dma_map_len = max_t(u32, pkt_len, 64U);
	skb = alloc_skb(dma_map_len + 64U, GFP_KERNEL);
	if (!skb)
		return -ENOMEM;
	memset(skb_put(skb, dma_map_len), 0, dma_map_len);
	memcpy(skb->data, pkt, pkt_len);

	dma = dma_map_single(priv->dev, skb->data, dma_map_len, DMA_TO_DEVICE);
	if (dma_mapping_error(priv->dev, dma)) {
		dev_kfree_skb_any(skb);
		return -ENOMEM;
	}

	spin_lock_irqsave(&vpriv->probe_cap.lock, flags);
	vpriv->probe_cap.armed = expect_cpu_punt;
	vpriv->probe_cap.captured = false;
	vpriv->probe_cap.expected_meta3 = expected_meta3;
	vpriv->probe_cap.cpu_queue = 0U;
	vpriv->probe_cap.frame_len = 0U;
	vpriv->probe_cap.idm_meta3 = 0U;
	spin_unlock_irqrestore(&vpriv->probe_cap.lock, flags);

	spin_lock_bh(&priv->tx_lock);
	nnp_tx_reclaim_locked(priv);
	if (priv->tx_pending >= NNP_IDM_TX_DEPTH - 1U) {
		spin_unlock_bh(&priv->tx_lock);
		WRITE_ONCE(vpriv->probe_cap.armed, false);
		dma_unmap_single(priv->dev, dma, dma_map_len, DMA_TO_DEVICE);
		dev_kfree_skb_any(skb);
		return -ENOSPC;
	}

	/*
	 * Inject stimulus via IDM CPU TX while temporarily steering `SPA[15]`
	 * (and ZX279133 `PKT_TYPE` CPU TX entries `{0,1,128,129}`) to
	 * `ADAPTER_UNI_<src_hw_port>` (`adapter_base + 14 + (src_hw_port-1)*6`)
	 * so the hardware ME enters `PC 0 .. pipeline_end_pc` instead of
	 * bypassing straight out `ADAPTER_CPU_TX` (`12128`)!
	 */
	{
		static const u32 pt_cpu_idx[4] = { 0U, 1U, 128U, 129U };
		u32 adapter_base = priv->is_zx279132 ? 16224U : 12128U;
		u32 target_pc = adapter_base + 14U +
				((u32)(src_hw_port - 1U) * 6U);
		u32 attr22 = priv->is_zx279132 ? 0U : 0x00c00000U;
		u32 saved_spa15 = 0U, cur_spa15 = 0U;
		u32 saved_pt[4] = { 0U, 0U, 0U, 0U };
		bool spa_redirected = false;
		u32 k;

		if (vpriv->v2_drv && vpriv->v2_drv->manifest.hdr.adapter_start_pc)
			adapter_base = vpriv->v2_drv->manifest.hdr.adapter_start_pc;
		target_pc = adapter_base + 14U + ((u32)(src_hw_port - 1U) * 6U);

		if (nnp_spa_indirect_read(priv, NNP_IDM_TX_SELECTOR, 0U,
					   &saved_spa15) == 0) {
			cur_spa15 = (saved_spa15 & ~0x00ffffffU) | attr22 |
				    ((target_pc & 0x3fffU) << 1) | BIT(0);
			if (nnp_spa_indirect_write(priv, NNP_IDM_TX_SELECTOR,
						    0U, cur_spa15) == 0)
				spa_redirected = true;
		}
		if (spa_redirected && !priv->is_zx279132) {
			u32 pt_target = 0x00f7c000U | (target_pc & 0x3fffU);

			for (k = 0U; k < 4U; ++k) {
				(void)nnp_spa_indirect_read(
					priv, NNP_SPA_PKT_TYPE_MEM_ID,
					pt_cpu_idx[k], &saved_pt[k]);
				(void)nnp_spa_indirect_write(
					priv, NNP_SPA_PKT_TYPE_MEM_ID,
					pt_cpu_idx[k], pt_target);
			}
		}

		len_flags = ((u32)pkt_len << 1) | (((u32)src_hw_port & 0x3fU) << 24);
		meta0 = NNP_IDM_TX_CTRL_BASE | (((u32)src_hw_port & 0x3fU) << 16);
		prod = priv->tx_prod;
		desc = &priv->tx_descs[NNP_IDM_CPU_TX_QUEUE * NNP_IDM_TX_DEPTH + prod];
		WRITE_ONCE(desc->address, 0);
		WRITE_ONCE(desc->length_flags, cpu_to_le32(len_flags));
		memset(desc->metadata, 0, sizeof(desc->metadata));
		WRITE_ONCE(desc->metadata[0], cpu_to_le32(meta0));
		WRITE_ONCE(desc->metadata[4], cpu_to_le32(0x08000000U));
		dma_wmb();
		WRITE_ONCE(desc->address, cpu_to_le32(lower_32_bits(dma)));

		priv->tx_slots[prod].skb = skb;
		priv->tx_slots[prod].dma = dma;
		priv->tx_slots[prod].len = dma_map_len;
		priv->tx_prod = (prod + 1U) & (NNP_IDM_TX_DEPTH - 1U);
		priv->tx_pending++;
		priv->tx_notify_pending++;
		nnp_idm_cpu_tx_flush_locked(priv);
		spin_unlock_bh(&priv->tx_lock);

		for (wait_us = 0U; wait_us < 5000U; wait_us += 50U) {
			udelay(50);
			if (napi_schedule_prep(&priv->napi))
				__napi_schedule(&priv->napi);
			if (vpriv->local_napi_enabled &&
			    napi_schedule_prep(&vpriv->local_napi))
				__napi_schedule(&vpriv->local_napi);
			if (!expect_cpu_punt && wait_us >= 250U)
				break;
			if (expect_cpu_punt && READ_ONCE(vpriv->probe_cap.captured))
				break;
		}

		if (spa_redirected) {
			if (!priv->is_zx279132) {
				for (k = 0U; k < 4U; ++k)
					(void)nnp_spa_indirect_write(
						priv, NNP_SPA_PKT_TYPE_MEM_ID,
						pt_cpu_idx[k], saved_pt[k]);
			}
			(void)nnp_spa_indirect_write(
				priv, NNP_IDM_TX_SELECTOR, 0U, saved_spa15);
		}
	}

	spin_lock_bh(&priv->tx_lock);
	nnp_tx_reclaim_locked(priv);
	spin_unlock_bh(&priv->tx_lock);

	spin_lock_irqsave(&vpriv->probe_cap.lock, flags);
	vpriv->probe_cap.armed = false;
	out_obs->hw_executed = true;
	out_obs->punt_captured = vpriv->probe_cap.captured;
	out_obs->punt_cpu_queue = vpriv->probe_cap.cpu_queue;
	out_obs->punt_frame_len = vpriv->probe_cap.frame_len;
	out_obs->punt_idm_meta3 = vpriv->probe_cap.idm_meta3;
	spin_unlock_irqrestore(&vpriv->probe_cap.lock, flags);

	(void)nnp_probe_hw_read_counters(vpriv, &bmu1, &runt1, &eop1);
	out_obs->bmu_free_delta = (int32_t)bmu1 - (int32_t)bmu0;
	out_obs->pon_runt_tx_140 = (runt1 >= runt0) ? (runt1 - runt0) : 0U;
	out_obs->me_eop_delta = (eop1 >= eop0) ? (eop1 - eop0) : 0ULL;
	return 0;
}

/* Caller holds `vpriv->base.datapath_lock` */
static int nnp_run_silicon_probes_ext_locked(struct nnp_kmod_priv *vpriv,
					     const u8 *opt_fw,
					     size_t opt_fw_len)
{
	struct nnp_probe_hw_hooks hooks;
	size_t jlen = 0U;
	int ret;

	if (!vpriv->v2_drv->fw_loaded || !vpriv->v2_drv->is_probe_mode)
		return -EINVAL;
	if (!vpriv->probe_ws || !vpriv->probe_json_buf)
		return -ENOMEM;

	if (!vpriv->probe_ws->bucket_saturation_enospc_ok) {
		ret = nnp_probe_install_fixture(vpriv->v2_drv,
						   vpriv->probe_ws);
		if (ret)
			return ret;
	}

	memset(&hooks, 0, sizeof(hooks));
	hooks.hw_ctx = vpriv;
	hooks.read_bmu_and_runt = nnp_probe_hw_read_counters;
	hooks.inject_and_observe = nnp_probe_hw_inject_and_observe;

	ret = nnp_probe_execute_suite(vpriv->v2_drv, opt_fw, opt_fw_len,
					 vpriv->probe_ws, &hooks,
					 vpriv->probe_json_buf,
					 NNP_PROBE_JSON_BUF_CAP, &jlen);
	if (!ret)
		vpriv->probe_json_len = jlen;
	return ret;
}

static int nnp_run_silicon_probes_locked(struct nnp_kmod_priv *vpriv)
{
	return nnp_run_silicon_probes_ext_locked(vpriv, NULL, 0U);
}

static int nnp_kmod_validate_fw_relpath(const char *rel)
{
	size_t len;

	if (!rel || !rel[0] || rel[0] == '/')
		return -EINVAL;
	len = strlen(rel);
	if (len >= 96U || strstr(rel, "..") != NULL)
		return -EINVAL;
	return 0;
}

static int nnp_load_fw_from_fs(struct nnp_kmod_priv *vpriv,
			       const char *relpath, bool force_allow_probe)
{
	const struct firmware *fw = NULL;
	struct nnp_fw_slot_metrics cur_m;
	char log_line[160];
	int ret;

	ret = nnp_kmod_validate_fw_relpath(relpath);
	if (ret)
		return ret;
	ret = request_firmware(&fw, relpath, vpriv->base.dev);
	if (ret)
		return ret;

	mutex_lock(&vpriv->base.datapath_lock);
	{
		const uint8_t *mf_ptr = NULL;
		size_t mf_len = 0U;
		uint8_t iram_sha[32];
		bool cand_has_pon = false;

		if (nnp_audit_and_locate_manifest(
			    fw->data, fw->size, vpriv->caps->chip_id,
			    &mf_ptr, &mf_len, iram_sha) == 0 &&
		    mf_len >= 0x36U) {
			u16 mf_flags = (u16)mf_ptr[0x34] |
				       ((u16)mf_ptr[0x35] << 8);
			cand_has_pon = (mf_flags & NNP_MF_FLAG_HAS_PON) != 0U;
			if (vpriv->boot_fw_locked && !force_allow_probe &&
			    cand_has_pon != vpriv->boot_fw_has_pon) {
				dev_err(vpriv->base.dev,
					"nnp: runtime ETH<->PON hot-switch forbidden (#446): locked=%u req=%u\n",
					vpriv->boot_fw_has_pon ? 1U : 0U,
					cand_has_pon ? 1U : 0U);
				mutex_unlock(&vpriv->base.datapath_lock);
				release_firmware(fw);
				return -EOPNOTSUPP;
			}
		}
	}
	nnp_drv_set_probe_policy(vpriv->v2_drv,
				    force_allow_probe || allow_probe_fw);
	ret = nnp_drv_load_firmware(vpriv->v2_drv, fw->data, fw->size, true);
	if (!ret) {
		ret = nnp_finalize_spa_and_omci_locked(vpriv);
		if (ret)
			nnp_drv_shutdown(vpriv->v2_drv);
	}
	if (!ret && vpriv->v2_drv->pon.present_in_fw && vpriv->has_pon_hw) {
		ret = nnp_pon_bringup_hw(vpriv->v2_drv);
		if (ret) {
			nnp_drv_shutdown(vpriv->v2_drv);
			vpriv->active_fw_path[0] = '\0';
		}
	}
	if (!ret) {
		bool is_xlate = (strncmp(relpath, "nnp/", 4) == 0 ||
				 strstr(relpath, "nnp-xlate") != NULL ||
				 strstr(relpath, "xlate") != NULL);
		bool is_nnp = !is_xlate &&
			      (strstr(relpath, "nnp") != NULL);
		bool is_mc = is_xlate || (strstr(relpath, "-mc") != NULL);

		if (vpriv->v2_drv->is_probe_mode) {
			vpriv->probe_json_len = 0U;
			if (vpriv->probe_ws)
				memset(vpriv->probe_ws, 0,
				       sizeof(*vpriv->probe_ws));
		}
		if (nnp_drv_compute_fw_slot_metrics(
			    fw->data, fw->size, &vpriv->v2_drv->manifest,
			    &cur_m) == 0) {
			vpriv->active_profile_is_xlate = is_xlate;
			vpriv->active_profile_is_nnp = is_nnp;
			vpriv->active_profile_is_mc = is_mc;
			if (is_xlate && is_mc) {
				vpriv->last_xlate_mc_metrics = cur_m;
				vpriv->xlate_mc_metrics_valid = true;
			} else if (is_xlate) {
				vpriv->last_xlate_base_metrics = cur_m;
				vpriv->xlate_base_metrics_valid = true;
			} else if (is_nnp) {
				vpriv->last_nnp_metrics = cur_m;
				vpriv->nnp_metrics_valid = true;
			} else if (is_mc) {
				vpriv->last_mc_metrics = cur_m;
				vpriv->mc_metrics_valid = true;
			} else {
				vpriv->last_base_metrics = cur_m;
				vpriv->base_metrics_valid = true;
			}
		}
		nnp_flow_offload_sync_caps_locked(&vpriv->base, true);
		if (!vpriv->boot_fw_locked && !vpriv->v2_drv->is_probe_mode) {
			vpriv->boot_fw_locked = true;
			vpriv->boot_fw_has_pon =
				(vpriv->v2_drv->manifest.hdr.flags &
				 NNP_MF_FLAG_HAS_PON) != 0U;
		}
		(void)nnp_ext_hooks_sync_manifest(vpriv);
		nnp_wifi_accel_on_fw_reload(vpriv);
		nnp_kmod_sync_l2_bridge_ports_locked(vpriv);
		nnp_kmod_seed_tnl_rss_locked(vpriv);
		if (vpriv->l2_fdb_wq)
			queue_work(vpriv->l2_fdb_wq, &vpriv->l2_fdb_resync_work);
#ifdef NNP_HAS_XLATE_OFFLOAD
		nnp_xlate_offload_on_fw_reload(vpriv);
#endif
		strscpy(vpriv->active_fw_path, relpath,
			sizeof(vpriv->active_fw_path));
		if (vpriv->v2_drv->is_probe_mode) {
			ret = nnp_run_silicon_probes_ext_locked(
				vpriv, fw->data, fw->size);
			if (ret)
				dev_warn(vpriv->base.dev,
					 "nnp: probe fixture/run returned %d\n",
					 ret);
			ret = 0;
		}
		(void)nnp_drv_format_nnp_log_line(vpriv->v2_drv, log_line,
						     sizeof(log_line));
		dev_info(vpriv->base.dev, "%s", log_line);
		(void)nnp_drv_format_pon_log_line(vpriv->v2_drv, log_line,
						     sizeof(log_line));
		dev_info(vpriv->base.dev, "%s", log_line);
	}
	mutex_unlock(&vpriv->base.datapath_lock);
	release_firmware(fw);
	return ret;
}

static int nnp_switch_profile(struct nnp_kmod_priv *vpriv,
			      enum nnp_fw_profile prof)
{
	const char *sub = (prof == NNP_PROF_XLATE_MC) ? "nnp" :
			  ((prof == NNP_PROF_XLATE) ? "nnp" :
			   ((prof == NNP_PROF_NNP) ? "nnp" :
			    ((prof == NNP_PROF_MC) ? "nnp" : "nnp")));
	const char *chip = vpriv->base.is_zx279132 ? "zx279132" : "zx279133";
	const char *fn = vpriv->base.has_pon_port ? "nnp.bin" : "nnp-eth.bin";
	char rel[64];
	int ret;

	scnprintf(rel, sizeof(rel), "%s/%s/%s", sub, chip, fn);
	ret = nnp_load_fw_from_fs(vpriv, rel, false);
	if (!ret)
		WRITE_ONCE(vpriv->profile_switches,
			   READ_ONCE(vpriv->profile_switches) + 1U);
	return ret;
}

/* === Netdevs (`lan1..lan4`, `nnp-tap0`) & `nnp_ethtool_ops` === */

static void nnp_ge_adjust_link(struct net_device *ndev)
{
	struct nnp_netdev_priv *np = netdev_priv(ndev);
	struct phy_device *phydev = ndev->phydev;

	if (!phydev)
		return;
	if (phydev->link) {
		bool tx_pause = false, rx_pause = false;

		phy_get_pause(phydev, &tx_pause, &rx_pause);
		nnp_smac_link_up(np->core, np->mac_idx, phydev->speed,
				  phydev->duplex, rx_pause);
		netif_carrier_on(ndev);
	} else {
		netif_carrier_off(ndev);
		nnp_smac_link_down(np->core, np->mac_idx);
		nnp_flow_offload_flush_port(np->core, np->hw_port);
	}
}

static bool nnp_is_internal_ge_phy(const struct phy_device *phydev)
{
	u32 oui;

	if (!phydev || phydev->is_c45)
		return false;
	oui = phydev->phy_id & 0xfffffc00U;
	return oui != 0x001cc800U && oui != 0x4f51e800U &&
	       oui != 0x67c9dc00U && oui != 0x01410c00U && oui != 0x03a2a400U;
}

static void nnp_companion_pace_work_fn(struct work_struct *work)
{
	struct nnp_priv *priv =
		container_of(work, struct nnp_priv, companion_pace_work);
	struct net_device *fdev, *mdev;
	u8 ssch_port;
	bool link, fttr_active;
	int speed;
	u32 rate_kbps = 0U, cap_raw = 0U;

	if (!priv->companion_port || priv->comp_own_xmac || !priv->hw_ready)
		return;
	if (priv->primary_hw_port < NNP_TM_UNI_HW_PORT_MIN ||
	    priv->primary_hw_port > NNP_TM_UNI_HW_PORT_MAX)
		return;

	ssch_port = (u8)(priv->primary_hw_port - 1U);
	mutex_lock(&priv->datapath_lock);
	if (priv->ssch_port_user_override[ssch_port]) {
		mutex_unlock(&priv->datapath_lock);
		return;
	}

	fdev = READ_ONCE(priv->companion_fttr_ndev);
	mdev = READ_ONCE(priv->companion_miniolt_ndev);
	fttr_active = (fdev && netif_running(fdev)) ||
		      (mdev && netif_running(mdev));
	link = READ_ONCE(priv->companion_lan_link);
	speed = READ_ONCE(priv->companion_lan_speed);

	/*
	 * Pace the 10GBASE-R companion trunk to match the negotiated external
	 * RJ45 link rate with a compact burst bucket so hardware-offload bursts
	 * do not overrun the companion bridge's 10G->2.5G/1G/100M egress FIFO.
	 * Release the shaper automatically whenever FTTR/mini-OLT is active.
	 */
	if (!fttr_active && link && speed > 0 && speed < SPEED_10000) {
		switch (speed) {
		case SPEED_2500:
			rate_kbps = 2480000U;
			cap_raw = 16384U;
			break;
		case SPEED_1000:
			rate_kbps = 990000U;
			cap_raw = 16384U;
			break;
		case SPEED_100:
			rate_kbps = 99000U;
			cap_raw = 8192U;
			break;
		default:
			rate_kbps = 9900U;
			cap_raw = 4096U;
			break;
		}
	}

	if (rate_kbps != priv->ssch_port_rate_kbps[ssch_port] ||
	    cap_raw != priv->ssch_port_cap_raw[ssch_port])
		(void)nnp_tm_configure_port_shaper_cap_locked(
			priv, priv->primary_hw_port, rate_kbps, cap_raw);
	mutex_unlock(&priv->datapath_lock);
}

static void nnp_companion_lan_adjust_link(struct net_device *ndev)
{
	struct nnp_netdev_priv *np = netdev_priv(ndev);
	struct nnp_priv *priv = np->core;
	struct phy_device *phydev = ndev->phydev;

	if (!phydev)
		return;
	phy_print_status(phydev);
	if (priv->companion_port && !priv->comp_own_xmac) {
		WRITE_ONCE(priv->companion_lan_link, !!phydev->link);
		WRITE_ONCE(priv->companion_lan_speed, phydev->speed);
		schedule_work(&priv->companion_pace_work);
	}
}

static int nnp_netdev_open(struct net_device *ndev)
{
	struct nnp_netdev_priv *np = netdev_priv(ndev);
	struct nnp_priv *priv = np->core;
	u32 i;
	int ret;

	if (np->companion_tpid != 0U && priv->comp_own_xmac) {
		if (priv->comp_open_refs == 0U) {
			ret = nnp_comp_xmac_open(priv);
			if (ret)
				return ret;
		}
		priv->comp_open_refs++;
		if (np->companion_tpid == 0x0701U ||
		    READ_ONCE(priv->comp_link_up))
			netif_carrier_on(ndev);
		else
			netif_carrier_off(ndev);
	} else if (np->is_primary_xmac || np->companion_tpid != 0U) {
		if (priv->xmac_open_refs == 0U) {
			ret = nnp_xmac_open(priv, priv->primary_ndev);
			if (ret)
				return ret;
		}
		priv->xmac_open_refs++;
		if (np->companion_tpid == 0x0703U) {
			if (priv->companion_lan_phy_np && !ndev->phydev) {
				struct phy_device *p =
					of_phy_find_device(priv->companion_lan_phy_np);

				if (!p) {
					if (--priv->xmac_open_refs == 0U)
						nnp_xmac_stop(priv);
					return -EPROBE_DEFER;
				}
				if (phy_connect_direct(ndev, p,
						       nnp_companion_lan_adjust_link,
						       priv->companion_lan_phy_mode)) {
					put_device(&p->mdio.dev);
					if (--priv->xmac_open_refs == 0U)
						nnp_xmac_stop(priv);
					return -ENODEV;
				}
				put_device(&p->mdio.dev);
				priv->companion_lan_phydev = p;
			}
			if (ndev->phydev)
				phy_start(ndev->phydev);
			else
				netif_carrier_on(ndev);
		} else if (np->companion_tpid != 0U) {
			netif_carrier_on(ndev);
			if (priv->companion_port && !priv->comp_own_xmac)
				schedule_work(&priv->companion_pace_work);
		}
	} else {
		for (i = 0U; i < priv->ge_port_count; ++i) {
			struct nnp_ge_subport *gp = &priv->ge_ports[i];

			if (gp->ndev == ndev && gp->phy_np && !ndev->phydev) {
				struct phy_device *p =
					of_phy_find_device(gp->phy_np);

				if (!p)
					return -EPROBE_DEFER;
				if (phy_connect_direct(ndev, p,
						       nnp_ge_adjust_link,
						       gp->phy_mode)) {
					put_device(&p->mdio.dev);
					return -ENODEV;
				}
				put_device(&p->mdio.dev);
				gp->phydev = p;
				/* SMAC obeys RX PAUSE frames but does not transmit PAUSE */
				phy_support_asym_pause(p);
				if (nnp_is_internal_ge_phy(p)) {
					phy_write(p, 0x17, 0x2448);
					phy_write(p, 0x15, 0x0000);
					phy_modify(p, MII_BMCR, BMCR_PDOWN,
						   BMCR_ANENABLE |
						   BMCR_ANRESTART);
					phy_start_aneg(p);
				}
			}
		}
		if (ndev->phydev)
			phy_start(ndev->phydev);
	}
	netif_start_queue(ndev);
	return 0;
}

static int nnp_netdev_stop(struct net_device *ndev)
{
	struct nnp_netdev_priv *np = netdev_priv(ndev);
	struct nnp_priv *priv = np->core;
	u32 i;

	netif_stop_queue(ndev);
	if (np->companion_tpid != 0U && priv->comp_own_xmac) {
		if (priv->comp_open_refs > 0U && --priv->comp_open_refs == 0U)
			nnp_comp_xmac_stop(priv);
	} else if (np->is_primary_xmac || np->companion_tpid != 0U) {
		if (np->companion_tpid == 0x0703U && ndev->phydev) {
			phy_stop(ndev->phydev);
			phy_disconnect(ndev->phydev);
			priv->companion_lan_phydev = NULL;
		}
		if (priv->companion_port && !priv->comp_own_xmac) {
			if (np->companion_tpid == 0x0703U) {
				WRITE_ONCE(priv->companion_lan_link, false);
				WRITE_ONCE(priv->companion_lan_speed,
					   SPEED_UNKNOWN);
			}
			if (np->companion_tpid != 0U)
				schedule_work(&priv->companion_pace_work);
		}
		if (priv->xmac_open_refs > 0U && --priv->xmac_open_refs == 0U)
			nnp_xmac_stop(priv);
	} else if (ndev->phydev) {
		phy_stop(ndev->phydev);
		phy_disconnect(ndev->phydev);
		for (i = 0U; i < priv->ge_port_count; ++i) {
			if (priv->ge_ports[i].ndev == ndev)
				priv->ge_ports[i].phydev = NULL;
		}
	}
	netif_carrier_off(ndev);
	nnp_flow_offload_flush_port(priv, np->hw_port);
	return 0;
}

static const struct net_device_ops nnp_netdev_ops = {
	.ndo_open = nnp_netdev_open,
	.ndo_stop = nnp_netdev_stop,
	.ndo_start_xmit = nnp_netdev_xmit,
	.ndo_features_check = nnp_features_check,
	.ndo_get_stats64 = dev_get_tstats64,
	.ndo_set_mac_address = eth_mac_addr,
	.ndo_validate_addr = eth_validate_addr,
	.ndo_setup_tc = nnp_ndo_setup_tc,
};

static void nnp_setup_netdev_features(struct net_device *ndev)
{
	/*
	 * FG-139: ZERO TX CSUM (`NETIF_F_HW_CSUM`/`IP_CSUM` forbidden).
	 * Advertise `NETIF_F_SG` so TCP/kTLS and stacked bridges (`br-lan`)
	 * keep software GSO/TSO enabled; `nnp_features_check` strips SG/GSO
	 * before linear IDM TX submission.
	 */
	ndev->hw_features |= NETIF_F_RXCSUM | NETIF_F_SG | NETIF_F_HW_TC;
	ndev->features |= NETIF_F_RXCSUM | NETIF_F_SG | NETIF_F_HW_TC;
	ndev->vlan_features |= NETIF_F_RXCSUM | NETIF_F_SG;
	/*
	 * Allow baby-jumbo and non-standard ISP/VLAN MTUs (e.g. RFC 4638 1508,
	 * QinQ, custom L2B bridges) up to 1900B — safely within BMU usable
	 * buffer (1921B), NNP_RX_BUF_BYTES (2048B), and PON max_mtu (2000B).
	 */
	ndev->min_mtu = ETH_MIN_MTU;
	ndev->max_mtu = 1900U;
}

static int nnp_tap_open(struct net_device *ndev)
{
	netif_carrier_on(ndev);
	netif_start_queue(ndev);
	return 0;
}

static int nnp_tap_stop(struct net_device *ndev)
{
	netif_stop_queue(ndev);
	netif_carrier_off(ndev);
	return 0;
}

static netdev_tx_t nnp_tap_xmit(struct sk_buff *skb, struct net_device *ndev)
{
	ndev->stats.tx_dropped++;
	dev_kfree_skb_any(skb);
	return NETDEV_TX_OK;
}

static const struct net_device_ops nnp_tap_netdev_ops = {
	.ndo_open = nnp_tap_open,
	.ndo_stop = nnp_tap_stop,
	.ndo_start_xmit = nnp_tap_xmit,
	.ndo_get_stats64 = dev_get_tstats64,
	.ndo_set_mac_address = eth_mac_addr,
	.ndo_validate_addr = eth_validate_addr,
};

static int nnp_register_tap_netdev(struct nnp_priv *priv)
{
	struct net_device *tap;
	int ret;

	tap = alloc_etherdev(0);
	if (!tap)
		return -ENOMEM;
	SET_NETDEV_DEV(tap, priv->dev);
	strscpy(tap->name, "nnp-tap0", IFNAMSIZ);
	tap->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;
	eth_hw_addr_random(tap);
	tap->flags |= IFF_NOARP;
	tap->netdev_ops = &nnp_tap_netdev_ops;
	ret = register_netdev(tap);
	if (ret) {
		free_netdev(tap);
		return ret;
	}
	netif_carrier_off(tap);
	WRITE_ONCE(priv->tap_ndev, tap);
	return 0;
}

static int nnp_register_ge_ports(struct nnp_priv *priv)
{
	struct device_node *ge_np, *port_np;

	ge_np = of_get_child_by_name(priv->dev->of_node, "ge-ports");
	if (!ge_np || !of_device_is_available(ge_np)) {
		of_node_put(ge_np);
		return 0;
	}

	for_each_available_child_of_node(ge_np, port_np) {
		struct nnp_ge_subport *gp;
		struct nnp_netdev_priv *np;
		struct net_device *ndev;
		const char *label = NULL;
		u32 reg = 0U;
		u8 mac_idx, hw_port;

		if (!of_node_name_eq(port_np, "port") ||
		    priv->ge_port_count >= NNP_MAX_GE_PORTS)
			continue;
		if (of_property_read_u32(port_np, "reg", &reg) ||
		    reg > 3U)
			continue;

		mac_idx = (u8)reg;
		hw_port = (u8)(reg + 1U);

		ndev = alloc_etherdev(sizeof(*np));
		if (!ndev) {
			of_node_put(port_np);
			of_node_put(ge_np);
			return -ENOMEM;
		}
		SET_NETDEV_DEV(ndev, priv->dev);
		if (!of_property_read_string(port_np, "label", &label) &&
		    label && label[0] && dev_valid_name(label))
			strscpy(ndev->name, label, IFNAMSIZ);
		ndev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;
		eth_hw_addr_random(ndev);
		ndev->netdev_ops = &nnp_netdev_ops;
		ndev->ethtool_ops = &nnp_ethtool_ops;
		nnp_setup_netdev_features(ndev);
		np = netdev_priv(ndev);
		np->core = priv;
		np->hw_port = hw_port;
		np->mac_idx = mac_idx;
		np->is_primary_xmac = false;

		gp = &priv->ge_ports[priv->ge_port_count];
		gp->priv = priv;
		gp->ndev = ndev;
		gp->hw_port = hw_port;
		gp->mac_idx = mac_idx;
		if (of_get_phy_mode(port_np, &gp->phy_mode))
			gp->phy_mode = PHY_INTERFACE_MODE_GMII;
		gp->phy_np = of_parse_phandle(port_np, "phy-handle", 0);

		if (gp->phy_np)
			netif_carrier_off(ndev);
		if (register_netdev(ndev)) {
			of_node_put(gp->phy_np);
			gp->phy_np = NULL;
			free_netdev(ndev);
			gp->ndev = NULL;
			continue;
		}
		gp->active = true;
		priv->ge_port_count++;
	}
	of_node_put(ge_np);
	return 0;
}

static void nnp_unregister_ge_ports(struct nnp_priv *priv)
{
	u32 i;

	for (i = priv->ge_port_count; i > 0U; --i) {
		struct nnp_ge_subport *gp = &priv->ge_ports[i - 1U];
		struct net_device *ndev = gp->ndev;

		gp->active = false;
		if (ndev) {
			unregister_netdev(ndev);
			gp->ndev = NULL;
			gp->phydev = NULL;
			free_netdev(ndev);
		}
		of_node_put(gp->phy_np);
		gp->phy_np = NULL;
	}
	priv->ge_port_count = 0U;
}

static struct net_device *nnp_alloc_companion_ndev(struct nnp_priv *priv,
						   const char *name,
						   u16 tpid,
						   bool copy_primary_mac)
{
	struct net_device *ndev;
	struct nnp_netdev_priv *np;
	int ret;

	ndev = alloc_etherdev(sizeof(*np));
	if (!ndev)
		return ERR_PTR(-ENOMEM);
	SET_NETDEV_DEV(ndev, priv->dev);
	strscpy(ndev->name, name, IFNAMSIZ);
	ndev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;
	if (copy_primary_mac && priv->primary_ndev)
		eth_hw_addr_set(ndev, priv->primary_ndev->dev_addr);
	else
		eth_hw_addr_random(ndev);
	ndev->netdev_ops = &nnp_netdev_ops;
	ndev->ethtool_ops = &nnp_ethtool_ops;
	nnp_setup_netdev_features(ndev);
	np = netdev_priv(ndev);
	np->core = priv;
	np->hw_port = nnp_effective_comp_hw_port(priv);
	np->mac_idx = priv->comp_own_xmac ? priv->comp_xmac_idx :
					    (u8)priv->primary_xmac_idx;
	np->is_primary_xmac = false;
	np->companion_tpid = tpid;
	netif_carrier_off(ndev);
	ret = register_netdev(ndev);
	if (ret) {
		free_netdev(ndev);
		return ERR_PTR(ret);
	}
	return ndev;
}

static void nnp_unregister_companion_ports(struct nnp_priv *priv)
{
	struct net_device *ndev;

	ndev = READ_ONCE(priv->companion_fttr_ndev);
	WRITE_ONCE(priv->companion_fttr_ndev, NULL);
	if (ndev) {
		unregister_netdev(ndev);
		free_netdev(ndev);
	}
	ndev = READ_ONCE(priv->companion_miniolt_ndev);
	WRITE_ONCE(priv->companion_miniolt_ndev, NULL);
	if (ndev) {
		unregister_netdev(ndev);
		free_netdev(ndev);
	}
	ndev = READ_ONCE(priv->companion_lan_ndev);
	WRITE_ONCE(priv->companion_lan_ndev, NULL);
	if (ndev) {
		unregister_netdev(ndev);
		free_netdev(ndev);
	}
	of_node_put(priv->companion_lan_phy_np);
	priv->companion_lan_phy_np = NULL;
	priv->companion_port = false;
}

static int nnp_register_companion_ports(struct nnp_priv *priv)
{
	struct device_node *np = priv->dev->of_node;
	struct device_node *lan_np;
	const char *label = "lan1";
	struct net_device *ndev;

	if (!priv->companion_port)
		return 0;

	lan_np = of_parse_phandle(np, "zte,companion-lan", 0);
	if (lan_np) {
		if (!of_property_read_string(lan_np, "label", &label) &&
		    (!label || !label[0] || !dev_valid_name(label)))
			label = "lan1";
		if (of_get_phy_mode(lan_np, &priv->companion_lan_phy_mode))
			priv->companion_lan_phy_mode = PHY_INTERFACE_MODE_2500BASEX;
		priv->companion_lan_phy_np =
			of_parse_phandle(lan_np, "phy-handle", 0);
		of_node_put(lan_np);

		ndev = nnp_alloc_companion_ndev(priv, label, 0x0703U, true);
		if (IS_ERR(ndev)) {
			nnp_unregister_companion_ports(priv);
			return PTR_ERR(ndev);
		}
		WRITE_ONCE(priv->companion_lan_ndev, ndev);
	}
	if (of_property_read_bool(np, "zte,companion-miniolt")) {
		ndev = nnp_alloc_companion_ndev(priv, "mini-olt", 0x0701U, false);
		if (IS_ERR(ndev)) {
			nnp_unregister_companion_ports(priv);
			return PTR_ERR(ndev);
		}
		WRITE_ONCE(priv->companion_miniolt_ndev, ndev);
	}
	if (of_property_read_bool(np, "zte,companion-fttr")) {
		ndev = nnp_alloc_companion_ndev(priv, "fttr0", 0x0702U, true);
		if (IS_ERR(ndev)) {
			nnp_unregister_companion_ports(priv);
			return PTR_ERR(ndev);
		}
		WRITE_ONCE(priv->companion_fttr_ndev, ndev);
	}
	return 0;
}

static const char nnp_ethtool_stat_names[][ETH_GSTRING_LEN] = {
	"mac_tx_frames",
	"mac_tx_octets",
	"mac_rx_frames",
	"mac_rx_octets",
	"idm_rx_packets_ok",
	"idm_rx_desc_hits",
	"idm_rx_desc_misses",
	"idm_rx_runt_drops",
	"idm_rx_wiretap_frames",
	"idm_tx_packets_ok",
	"idm_tx_xmit_calls",
	"ppu_me_out_eop_total",
	"bmu_free_buffers",
	"v2_sdt0_toggles",
	"nnp_reload_gen",
	"ft_active_v4",
	"ft_active_v6",
	"ft_active_nh",
	"ft_zcam_collisions",
	"ft_port_flushes",
	"ft_cap_flushes",
	"idm_rx_hw_csum_ok",
	"idm_tx_hw_csum_ok",
	"idm_tx_sw_csum_fallback",
};

#define NNP_ETHTOOL_STATS_LEN ARRAY_SIZE(nnp_ethtool_stat_names)

static void nnp_ethtool_get_drvinfo(struct net_device *ndev,
				    struct ethtool_drvinfo *info)
{
	struct nnp_netdev_priv *np = netdev_priv(ndev);
	struct nnp_priv *priv = np->core;
	struct nnp_kmod_priv *vpriv = nnp_from_base(priv);

	strscpy(info->driver, "nnp", sizeof(info->driver));
	strscpy(info->version, "2.2.0-lto", sizeof(info->version));
	mutex_lock(&priv->datapath_lock);
	scnprintf(info->fw_version, sizeof(info->fw_version),
		  "nnv2#%u", priv->reload_generation);
	mutex_unlock(&priv->datapath_lock);
	strscpy(info->bus_info, dev_name(vpriv->base.dev),
		sizeof(info->bus_info));
}

static int nnp_ethtool_get_sset_count(struct net_device *ndev, int sset)
{
	(void)ndev;
	return (sset == ETH_SS_STATS) ? (int)NNP_ETHTOOL_STATS_LEN :
					-EOPNOTSUPP;
}

static void nnp_ethtool_get_strings(struct net_device *ndev, u32 sset, u8 *data)
{
	(void)ndev;
	if (sset == ETH_SS_STATS)
		memcpy(data, nnp_ethtool_stat_names,
		       sizeof(nnp_ethtool_stat_names));
}

static void nnp_ethtool_get_stats(struct net_device *ndev,
				  struct ethtool_stats *stats, u64 *data)
{
	struct nnp_netdev_priv *np = netdev_priv(ndev);
	struct nnp_priv *priv = np->core;
	struct nnp_kmod_priv *vpriv = nnp_from_base(priv);
	struct nnp_ft_telemetry ft;
	u64 me_eop_sum = 0ULL;
	u32 agclk, me;

	(void)stats;
	nnp_flow_offload_read_telemetry(priv, &ft);

	mutex_lock(&priv->np_ind_lock);
	if (np->is_pon_port) {
		data[0] = READ_ONCE(priv->tx_pon_data_frames);
		data[1] = 0ULL;
		data[2] = READ_ONCE(priv->rx_omci_frames);
		data[3] = 0ULL;
	} else if (np->is_primary_xmac || np->companion_tpid != 0U) {
		void __iomem *xm = priv->nppt_base +
			(np->mac_idx == 0U ? NNP_XMAC0_BASE : NNP_XMAC1_BASE);
		data[0] = readl(xm + NNP_XMAC_MMC_TX_FRAMES);
		data[1] = readl(xm + NNP_XMAC_MMC_TX_OCTETS);
		data[2] = readl(xm + NNP_XMAC_MMC_RX_FRAMES);
		data[3] = readl(xm + NNP_XMAC_MMC_RX_OCTETS);
	} else {
		void __iomem *sm = priv->nppt_base + NNP_SMAC_BASE(np->mac_idx);

		data[0] = readl(sm + NNP_SMAC_MMC_TX_FRAMES);
		data[1] = readl(sm + NNP_SMAC_MMC_TX_OCTETS);
		data[2] = readl(sm + NNP_SMAC_MMC_RX_FRAMES);
		data[3] = readl(sm + NNP_SMAC_MMC_RX_OCTETS);
	}

	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_PPU_CORE);
	for (me = 0U; me < 8U; ++me) {
		void __iomem *mb = priv->pps_base + NNP_PPU_ME_CNT_BASE +
				   8U * me;
		u32 lo = readl(mb + 0x140U);
		u32 hi = readl(mb + 0x144U);

		me_eop_sum += ((u64)hi << 32) | (u64)lo;
	}
	nnp_pps_agclk_put(priv, agclk);

	{
		struct nnp_rx_group_stats rxs;

		nnp_rx_stats_sum(vpriv, &rxs);
		data[4]  = rxs.packets_ok;
		data[5]  = rxs.desc_hits;
		data[6]  = rxs.desc_misses;
		data[7]  = rxs.runt_drops;
		data[8]  = rxs.wiretap_frames;
		data[9]  = READ_ONCE(priv->tx_packets_ok);
		data[10] = READ_ONCE(priv->tx_xmit_calls);
		data[11] = me_eop_sum;
		data[12] = readl(priv->nppt_base + NNP_BMU_BPPE_CNT) & 0x3fffU;
		data[13] = vpriv->v2_drv ? vpriv->v2_drv->sdt0_toggle_commits : 0U;
		data[14] = priv->reload_generation;
		mutex_unlock(&priv->np_ind_lock);

		data[15] = ft.active_v4;
		data[16] = ft.active_v6;
		data[17] = ft.active_nh;
		data[18] = ft.collisions;
		data[19] = ft.port_flushes;
		data[20] = ft.cap_flushes;
		data[21] = rxs.hw_csum_ok;
		data[22] = READ_ONCE(priv->tx_hw_csum_ok);
		data[23] = READ_ONCE(priv->tx_sw_csum_fallback);
	}
}

static int nnp_ethtool_get_link_ksettings(struct net_device *ndev,
					  struct ethtool_link_ksettings *cmd)
{
	struct nnp_netdev_priv *np = netdev_priv(ndev);

	if (np->is_primary_xmac) {
		if (np->core->phylink)
			return phylink_ethtool_ksettings_get(np->core->phylink,
							     cmd);
		if (READ_ONCE(np->core->combo_switching))
			return -EBUSY;
	}
	if (ndev->phydev) {
		phy_ethtool_ksettings_get(ndev->phydev, cmd);
		return 0;
	}
	return -EOPNOTSUPP;
}

static int nnp_ethtool_set_link_ksettings(struct net_device *ndev,
					  const struct ethtool_link_ksettings *cmd)
{
	struct nnp_netdev_priv *np = netdev_priv(ndev);

	if (np->is_primary_xmac) {
		if (np->core->phylink)
			return phylink_ethtool_ksettings_set(np->core->phylink,
							     cmd);
		if (READ_ONCE(np->core->combo_switching))
			return -EBUSY;
	}
	if (ndev->phydev)
		return phy_ethtool_ksettings_set(ndev->phydev, cmd);
	return -EOPNOTSUPP;
}

static int nnp_ethtool_nway_reset(struct net_device *ndev)
{
	struct nnp_netdev_priv *np = netdev_priv(ndev);

	if (np->is_primary_xmac) {
		if (np->core->phylink)
			return phylink_ethtool_nway_reset(np->core->phylink);
		if (READ_ONCE(np->core->combo_switching))
			return -EBUSY;
	}
	if (ndev->phydev)
		return phy_ethtool_nway_reset(ndev);
	return -EOPNOTSUPP;
}

static void nnp_ethtool_get_pauseparam(struct net_device *ndev,
				       struct ethtool_pauseparam *pause)
{
	struct nnp_netdev_priv *np = netdev_priv(ndev);

	pause->autoneg = 0;
	pause->rx_pause = 0;
	pause->tx_pause = 0;

	if (np->is_primary_xmac) {
		if (np->core->phylink) {
			phylink_ethtool_get_pauseparam(np->core->phylink, pause);
			return;
		}
		if (READ_ONCE(np->core->combo_switching))
			return;
	}
	if (np->is_pon_port || np->companion_tpid != 0U || !ndev->phydev)
		return;

	pause->autoneg = ndev->phydev->autoneg;
	if (ndev->phydev->autoneg == AUTONEG_ENABLE)
		pause->rx_pause = linkmode_test_bit(ETHTOOL_LINK_MODE_Pause_BIT,
						    ndev->phydev->advertising);
}

static int nnp_ethtool_set_pauseparam(struct net_device *ndev,
				      struct ethtool_pauseparam *pause)
{
	struct nnp_netdev_priv *np = netdev_priv(ndev);

	if (np->is_primary_xmac) {
		if (np->core->phylink)
			return phylink_ethtool_set_pauseparam(np->core->phylink,
							      pause);
		if (READ_ONCE(np->core->combo_switching))
			return -EBUSY;
	}
	if (np->is_pon_port || np->companion_tpid != 0U)
		return -EOPNOTSUPP;
	if (!ndev->phydev)
		return -ENODEV;
	if (pause->tx_pause)
		return -EOPNOTSUPP;
	if (!pause->autoneg || ndev->phydev->autoneg != AUTONEG_ENABLE ||
	    !phy_validate_pause(ndev->phydev, pause))
		return -EINVAL;

	phy_set_asym_pause(ndev->phydev, pause->rx_pause, false);
	return 0;
}

/* Shared exported symbol for `nnp_pon_dev.o` & `nnp_netdev_ops` */
const struct ethtool_ops nnp_ethtool_ops = {
	.get_drvinfo = nnp_ethtool_get_drvinfo,
	.get_link = ethtool_op_get_link,
	.get_link_ksettings = nnp_ethtool_get_link_ksettings,
	.set_link_ksettings = nnp_ethtool_set_link_ksettings,
	.nway_reset = nnp_ethtool_nway_reset,
	.get_pauseparam = nnp_ethtool_get_pauseparam,
	.set_pauseparam = nnp_ethtool_set_pauseparam,
	.get_sset_count = nnp_ethtool_get_sset_count,
	.get_strings = nnp_ethtool_get_strings,
	.get_ethtool_stats = nnp_ethtool_get_stats,
};

/* === `/sys/kernel/debug/nnp/` Complete Diagnostics & Control Plane === */

#ifdef CONFIG_DEBUG_FS
static inline u64 nnp_read_pair64(void __iomem *addr)
{
	u32 lo = readl(addr);
	u32 hi = readl(addr + 4U);

	return ((u64)hi << 32) | (u64)lo;
}

static void nnp_sync_pon_telemetry_locked(struct nnp_kmod_priv *vpriv)
{
	struct nnp_pon_ctx *pon = READ_ONCE(vpriv->base.pon);

	if (pon && pon->serdes_base && READ_ONCE(pon->mac_initialized)) {
		u32 e4 = readl(pon->serdes_base + NNP_PON_SERDES_REG_0XE4);

		vpriv->v2_drv->pon.pon_clk_enabled = true;
		vpriv->v2_drv->pon.xgmac_58000_ready = true;
		nnp_pon_poll_serdes_0xe4(vpriv->v2_drv, e4);
	} else if (nnp_pon_serdes_safe_to_read(vpriv) &&
		   vpriv->v2_drv->pon.pon_clk_enabled &&
		   vpriv->v2_drv->pon.xgmac_58000_ready) {
		u32 e4 = readl(vpriv->serdes_mmio_base +
			       NNP_PON_SERDES_REG_0XE4);

		nnp_pon_poll_serdes_0xe4(vpriv->v2_drv, e4);
	}
}

static int nnp_dbg_status_show(struct seq_file *m, void *unused)
{
	struct nnp_kmod_priv *vpriv = m->private;
	struct nnp_priv *priv = &vpriv->base;
	char line[160];
	unsigned int b;

	(void)unused;
	mutex_lock(&priv->datapath_lock);
	nnp_sync_pon_telemetry_locked(vpriv);
	(void)nnp_drv_format_nnp_log_line(vpriv->v2_drv, line, sizeof(line));
	seq_puts(m, line);
	(void)nnp_drv_format_pon_log_line(vpriv->v2_drv, line, sizeof(line));
	seq_puts(m, line);
	{
		bool wa_en = false;
		u32 wa_peers = 0U;
		u32 woe_cnt = vpriv->v2_drv->woe_stas_installed;

		nnp_wifi_accel_get_summary(vpriv, &wa_en, &wa_peers);
		if (!woe_cnt && wa_en)
			woe_cnt = wa_peers ? wa_peers : 1U;
		seq_printf(m,
			   "fw_loaded=%u hw_ready=%u probe_mode=%u path=%s abi=%u.%u spec_hash64=0x%016llx toggles=%u acl=%u ddos=%u sqm=%u plcr=%u l2=%u ppp=%u vxlan=%u tap=%u woe=%u fakeip=%u rx_ok=%llu tx_ok=%llu omci_rx=%llu omci_tx=%llu\n",
			   vpriv->v2_drv->fw_loaded ? 1U : 0U,
			   priv->hw_ready ? 1U : 0U,
			   vpriv->v2_drv->is_probe_mode ? 1U : 0U,
			   vpriv->active_fw_path[0] ? vpriv->active_fw_path : "<none>",
			   vpriv->v2_drv->manifest.hdr.abi_major,
			   vpriv->v2_drv->manifest.hdr.abi_minor,
			   vpriv->v2_drv->manifest.has_abi_spec_hash64 ?
				(unsigned long long)vpriv->v2_drv->manifest.abi_spec_hash64 :
				0ULL,
			   vpriv->v2_drv->sdt0_toggle_commits,
			   vpriv->v2_drv->acl_rules_installed,
			   vpriv->v2_drv->ddos_reasons_configured,
			   vpriv->v2_drv->sqm_dscp_configured,
			   vpriv->v2_drv->plcr_meters_configured,
			   vpriv->v2_drv->l2_fdb_installed,
			   vpriv->v2_drv->pppoe_sess_installed,
			   vpriv->v2_drv->vxlan_teps_installed,
			   vpriv->v2_drv->wiretap_rules_installed,
			   woe_cnt,
			   vpriv->v2_drv->fakeip_rss_configured,
			   nnp_rx_sum_packets_ok(vpriv),
			   READ_ONCE(priv->tx_packets_ok),
			   READ_ONCE(priv->rx_omci_frames),
			   READ_ONCE(priv->tx_q0_omci_frames));
	}
	for (b = 0U; b < 12U; ++b) {
		u32 bit = (1U << b);

		seq_printf(m, "feat[%2u] %-14s supported=%u port1_en=%u port5_en=%u port6_en=%u\n",
			   b, nnp_feat_to_name(bit),
			   (vpriv->v2_drv->manifest.hdr.supported_feature_mask &
			    bit) ? 1U : 0U,
			   (vpriv->v2_drv->sdt0_mgr.active_feat_mask[1] &
			    bit) ? 1U : 0U,
			   (vpriv->v2_drv->sdt0_mgr.active_feat_mask[5] &
			    bit) ? 1U : 0U,
			   (vpriv->v2_drv->sdt0_mgr.active_feat_mask[6] &
			    bit) ? 1U : 0U);
	}
	nnp_ctl_tun_v2_debugfs_show(m, vpriv);
	mutex_unlock(&priv->datapath_lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(nnp_dbg_status);

static int nnp_dbg_soe_show(struct seq_file *m, void *unused)
{
	struct nnp_kmod_priv *vpriv = m->private;

	nnp_soe_core_debugfs_show(m, vpriv);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(nnp_dbg_soe);

static int nnp_dbg_soe_ctl_show(struct seq_file *m, void *unused)
{
	struct nnp_kmod_priv *vpriv = m->private;

	seq_printf(m, "enabled=%d\n",
		   (vpriv && nnp_soe_core_is_enabled(vpriv->soe_ctx)) ? 1 : 0);
	return 0;
}

static int nnp_dbg_soe_ctl_open(struct inode *inode, struct file *file)
{
	return single_open(file, nnp_dbg_soe_ctl_show, inode->i_private);
}

static ssize_t nnp_dbg_soe_ctl_write(struct file *file,
				     const char __user *ubuf,
				     size_t count, loff_t *ppos)
{
	struct seq_file *m = file->private_data;
	struct nnp_kmod_priv *vpriv = m ? m->private : NULL;
	char kbuf[32];
	size_t n;
	ssize_t ret;

	if (!count || count >= sizeof(kbuf))
		return -EINVAL;
	n = count;
	if (copy_from_user(kbuf, ubuf, n))
		return -EFAULT;
	kbuf[n] = '\0';
	ret = nnp_soe_core_debugfs_ctl_write(vpriv, kbuf, n);
	if (ret < 0)
		return ret;
	*ppos += count;
	return count;
}

static const struct file_operations nnp_dbg_soe_ctl_fops = {
	.owner = THIS_MODULE,
	.open = nnp_dbg_soe_ctl_open,
	.read = seq_read,
	.write = nnp_dbg_soe_ctl_write,
	.llseek = seq_lseek,
	.release = single_release,
};

static int nnp_dbg_tables_show(struct seq_file *m, void *unused)
{
	struct nnp_kmod_priv *vpriv = m->private;
	const struct nnp_driver *drv;
	unsigned int i;

	(void)unused;
	mutex_lock(&vpriv->base.datapath_lock);
	drv = vpriv->v2_drv;
	seq_printf(m, "manifest_loaded=%u chip=0x%04x end_pc=%u adapter_pc=%u tail_pc=%u tables=%u gates=%u probe=%u probe_cnt=%u zcam_active=%u/%u cuckoo=%u\n",
		   drv->fw_loaded ? 1U : 0U,
		   drv->manifest.hdr.chip_id,
		   drv->manifest.hdr.pipeline_end_pc,
		   drv->manifest.hdr.adapter_start_pc,
		   drv->manifest.hdr.tail80_start_pc,
		   drv->manifest.table_count,
		   drv->manifest.gate_count,
		   drv->manifest.probe_info.present ? 1U : 0U,
		   drv->manifest.probe_info.probe_count,
		   drv->zcam_ledger.total_active,
		   drv->zcam_ledger.total_quota_limit,
		   drv->zcam_ledger.cuckoo_relocations);
	for (i = 0U; i < drv->manifest.table_count; ++i) {
		const struct nnp_logical_table_entry *t =
			&drv->manifest.tables[i];
		u32 act = (t->hw_sdt_no < 128U) ?
			  drv->zcam_ledger.sdt_active[t->hw_sdt_no] : 0U;

		seq_printf(m, "sdt[%2u] logical=%2u storage=%u key=%2uB row=%2uB tid5=0x%02x cap=%4u depth=%4u active=%u\n",
			   t->hw_sdt_no, t->logical_table_id, t->storage_type,
			   t->key_bytes, t->row_bytes, t->zcam_tid5,
			   t->base_blk_or_cap, t->depth_entries, act);
	}
	for (i = 0U; i < drv->manifest.gate_count; ++i) {
		const struct nnp_feature_gate_pc_entry *g =
			&drv->manifest.gates[i];

		seq_printf(m, "gate[%2u] feat_bit=%2u cbr_pc=%4u bypass_pc=%4u slots=%u\n",
			   i, g->feat_bit, g->gate_cbr_pc,
			   g->bypass_target_pc, g->module_slots);
	}
	for (i = 0U; i < 8U && i < drv->manifest.hdr.sdt0_eram_depth; ++i) {
		const u8 *r = drv->sdt0_mgr.rows[i];

		seq_printf(m, "sdt0_port[%u] w0=0x%08x w1=0x%08x w2=0x%08x w3=0x%08x\n",
			   i, get_unaligned_le32(&r[0]),
			   get_unaligned_le32(&r[4]),
			   get_unaligned_le32(&r[8]),
			   get_unaligned_le32(&r[12]));
	}
	for (i = 16U; i < 19U && i < drv->manifest.hdr.sdt0_eram_depth; ++i) {
		const u8 *r = drv->sdt0_mgr.rows[i];

		seq_printf(m, "sdt0_port[%u] w0=0x%08x w1=0x%08x w2=0x%08x w3=0x%08x\n",
			   i, get_unaligned_le32(&r[0]),
			   get_unaligned_le32(&r[4]),
			   get_unaligned_le32(&r[8]),
			   get_unaligned_le32(&r[12]));
	}
	for (i = 48U; i < 52U && i < drv->manifest.hdr.sdt0_eram_depth; ++i) {
		const u8 *r = drv->sdt0_mgr.rows[i];

		seq_printf(m, "sdt0_port[%u] w0=0x%08x w1=0x%08x w2=0x%08x w3=0x%08x\n",
			   i, get_unaligned_le32(&r[0]),
			   get_unaligned_le32(&r[4]),
			   get_unaligned_le32(&r[8]),
			   get_unaligned_le32(&r[12]));
	}
	mutex_unlock(&vpriv->base.datapath_lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(nnp_dbg_tables);

static int nnp_dbg_hw_snapshot_show(struct seq_file *m, void *unused)
{
	struct nnp_kmod_priv *vpriv = m->private;
	struct nnp_priv *priv = &vpriv->base;
	struct nnp_pon_ctx *pon;
	u32 agclk, nppt_gate, pps_agclk, ikey_afull, se_rt_cfg, bmu_free;
	u32 spa_v[7] = { 0 }, spa14 = 0U, spa15 = 0U, runt140 = 0U;
	int32_t bmu_delta = 0;
	unsigned int i;

	(void)unused;
	mutex_lock(&priv->datapath_lock);
	nnp_sync_pon_telemetry_locked(vpriv);
	if (vpriv->probe_ws)
		bmu_delta = (int32_t)vpriv->probe_ws->bmu_free_after -
			    (int32_t)vpriv->probe_ws->bmu_free_before;

	mutex_lock(&priv->np_ind_lock);
	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_PPU_CORE |
					 NNP_PPS_AGCLK_SE_STAT_PLCR);
	nppt_gate = readl(priv->nppt_base + NNP_NPPT_AUTO_GATE);
	pps_agclk = readl(priv->pps_base + NNP_PPS_AGCLK_CFG);
	ikey_afull = readl(priv->pps_base + NNP_PPU_IKEY_AFULL);
	se_rt_cfg = readl(priv->pps_base + NNP_SE_STAT_RUNTIME_CFG);
	bmu_free = readl(priv->nppt_base + NNP_BMU_BPPE_CNT) & 0x3fffU;
	nnp_pps_agclk_put(priv, agclk);

	for (i = 0U; i <= 6U; ++i)
		(void)nnp_spa_indirect_read(priv, i, 0U, &spa_v[i]);
	(void)nnp_spa_indirect_read(priv, NNP_PON_OMCI_SPA_SELECTOR,
				     0U, &spa14);
	(void)nnp_spa_indirect_read(priv, NNP_IDM_TX_SELECTOR, 0U, &spa15);
	mutex_unlock(&priv->np_ind_lock);

	pon = READ_ONCE(priv->pon);
	if (pon && pon->pon_base && READ_ONCE(pon->mac_initialized))
		runt140 = readl(pon->pon_base + NNP_PON_RUNT_TX_140_REG);

	seq_printf(m, "chip=%s fw_loaded=%u probe_mode=%u iram_boot=%u iram_rt=%u bmu_free=%u bmu_free_delta=%d pon_runt_tx_140=%u\n",
		   priv->is_zx279132 ? "zx279132" : "zx279133",
		   vpriv->v2_drv->fw_loaded ? 1U : 0U,
		   vpriv->v2_drv->is_probe_mode ? 1U : 0U,
		   vpriv->v2_drv->iram_writes_boot,
		   vpriv->v2_drv->iram_writes_runtime,
		   bmu_free, bmu_delta, runt140);
	seq_printf(m, "mmio nppt_auto_gate=0x%08x pps_agclk=0x%08x ppu_ikey_afull=0x%08x se_stat_rt_cfg=0x%08x route_ctrl=0x%08x\n",
		   nppt_gate, pps_agclk, ikey_afull, se_rt_cfg,
		   priv->is_zx279132 ? 0U :
				       readl(priv->nppt_base + NNP_ROUTE_CTRL));
	seq_printf(m, "spa s0=0x%08x s1=0x%08x s2=0x%08x s3=0x%08x s4=0x%08x s5=0x%08x s6=0x%08x s14=0x%08x s15=0x%08x\n",
		   spa_v[0], spa_v[1], spa_v[2], spa_v[3], spa_v[4],
		   spa_v[5], spa_v[6], spa14, spa15);
	{
		void __iomem *idm = priv->nppt_base + NNP_IDM_BASE;
		u32 r0 = readl(idm + 4U * 49U);
		u32 r1 = readl(idm + 4U * 50U);
		u32 r2 = readl(idm + 4U * 51U);
		u32 r3 = readl(idm + 4U * 52U);
		u32 w0 = readl(idm + 0x00e4U);
		u32 w1 = readl(idm + 0x00e8U);
		u32 w2 = readl(idm + 0x00ecU);
		u32 w3 = readl(idm + 0x00f0U);
		u64 qhi = 0U, qw = 0U;

		for (i = 8U; i < 16U; ++i)
			qhi += vpriv->rx_q_pkts[i];
		for (i = 16U; i < NNP_IDM_RX_QUEUES; ++i)
			qw += vpriv->rx_q_pkts[i];
		seq_printf(m, "red in_fwd=%u in_drop=%u out_fwd=%u out_drop=%u qmg_enq_drop=%u\n",
			   readl(priv->nppt_base + 0x20204U),
			   readl(priv->nppt_base + 0x20208U),
			   readl(priv->nppt_base + 0x20210U),
			   readl(priv->nppt_base + 0x20214U),
			   readl(priv->nppt_base + 0x240ccU) >> 16);
		seq_printf(m, "red_raw cfg=0x%x bmu=0x%x d0=0x%x d1=0x%x qf0=0x%x qf1=0x%x aful=0x%x wm=0x%x td0=0x%x td1=0x%x osd=0x%x\n",
			   readl(priv->nppt_base + 0x20004U),
			   readl(priv->nppt_base + 0x20098U),
			   readl(priv->nppt_base + 0x200b8U),
			   readl(priv->nppt_base + 0x200bcU),
			   readl(priv->nppt_base + 0x200c4U),
			   readl(priv->nppt_base + 0x200c8U),
			   readl(priv->nppt_base + 0x2014cU),
			   readl(priv->nppt_base + 0x20150U),
			   readl(priv->nppt_base + 0x201a0U),
			   readl(priv->nppt_base + 0x201a4U),
			   readl(priv->nppt_base + 0x203f0U));
		seq_printf(m, "qmg_raw wm=0x%x dout=0x%x din=0x%x sipc=0x%x smct=0x%x red88=0x%x\n",
			   readl(priv->nppt_base + 0x24014U),
			   readl(priv->nppt_base + 0x24018U),
			   readl(priv->nppt_base + 0x24060U),
			   readl(priv->nppt_base + 0x04000U),
			   readl(priv->nppt_base + 0x0c008U),
			   readl(priv->nppt_base + 0x20088U));
		{
			struct nnp_rx_group_stats rxs;

			nnp_rx_stats_sum(vpriv, &rxs);
			seq_printf(m, "idm_hw q0=%u q1=%u q2=%u q3=%u q4=%u q5=%u q6=%u q7=%u q16_23=%u/%u/%u/%u/%u/%u/%u/%u mask=0x%08x last=0x%08x/0x%08x/0x%08x\n",
				   r0 & 0xffffU, r0 >> 16, r1 & 0xffffU, r1 >> 16,
				   r2 & 0xffffU, r2 >> 16, r3 & 0xffffU, r3 >> 16,
				   w0 & 0xffffU, w0 >> 16, w1 & 0xffffU, w1 >> 16,
				   w2 & 0xffffU, w2 >> 16, w3 & 0xffffU, w3 >> 16,
				   readl(idm + 0x0040U), rxs.last_dma,
				   rxs.last_w1, rxs.last_m3);
		}
		seq_printf(m, "rx_q_sw q0=%llu q1=%llu q2=%llu q3=%llu q4=%llu q5=%llu q6=%llu q7=%llu q8_15=%llu q16_23=%llu\n",
			   vpriv->rx_q_pkts[0], vpriv->rx_q_pkts[1],
			   vpriv->rx_q_pkts[2], vpriv->rx_q_pkts[3],
			   vpriv->rx_q_pkts[4], vpriv->rx_q_pkts[5],
			   vpriv->rx_q_pkts[6], vpriv->rx_q_pkts[7], qhi, qw);
		{
			void __iomem *xm = priv->nppt_base +
				(priv->primary_xmac_idx == 0U ? NNP_XMAC0_BASE :
								NNP_XMAC1_BASE);

			seq_printf(m, "xmac_hw idx=%u p10=0x%x p44=0x%x p4c=0x%x p84=0x%x pb8=0x%x s342a8=0x%x s342c4=0x%x s343f0=0x%x s2c0004=0x%x\n",
				   priv->primary_xmac_idx,
				   readl(priv->nppt_base + 0x0010U),
				   readl(priv->nppt_base + 0x0044U),
				   readl(priv->nppt_base + 0x004cU),
				   readl(priv->nppt_base + 0x0084U),
				   readl(priv->nppt_base + 0x00b8U),
				   readl(priv->nppt_base + 0x342a8U),
				   readl(priv->nppt_base + 0x342c4U),
				   readl(priv->nppt_base + 0x343f0U),
				   readl(priv->nppt_base + 0x2c0004U));
			seq_printf(m, "xmac_regs tx0=0x%x r4=0x%x rx10=0x%x f20=0x%x fc1c0=0x%x rf240=0x%x m280=0x%x d500=0x%x misc3400=0x%x mmc_rx=%u/%u/%u/%u/%u\n",
				   readl(xm + 0x0000U), readl(xm + 0x0004U),
				   readl(xm + 0x0010U), readl(xm + 0x0020U),
				   readl(xm + 0x01c0U), readl(xm + 0x0240U),
				   readl(xm + 0x0280U), readl(xm + 0x0500U),
				   readl(xm + 0x3400U),
				   readl(xm + 0x2400U), readl(xm + 0x2430U),
				   readl(xm + 0x2440U), readl(xm + 0x2460U),
				   readl(xm + 0x2470U));
			if (priv->xpcs_mdiodev) {
				struct mdio_device *xd = priv->xpcs_mdiodev;

				seq_printf(m, "xpcs_regs p3_0=0x%x p3_1=0x%x p3_8=0x%x p3_20=0x%x p3_21=0x%x p3_8000=0x%x p3_8004=0x%x p3_8005=0x%x p3_8007=0x%x p3_8010=0x%x v31_0=0x%x v31_1=0x%x v31_8000=0x%x v31_8001=0x%x\n",
					   mdiodev_c45_read(xd, 3, 0x0),
					   mdiodev_c45_read(xd, 3, 0x1),
					   mdiodev_c45_read(xd, 3, 0x8),
					   mdiodev_c45_read(xd, 3, 0x20),
					   mdiodev_c45_read(xd, 3, 0x21),
					   mdiodev_c45_read(xd, 3, 0x8000),
					   mdiodev_c45_read(xd, 3, 0x8004),
					   mdiodev_c45_read(xd, 3, 0x8005),
					   mdiodev_c45_read(xd, 3, 0x8007),
					   mdiodev_c45_read(xd, 3, 0x8010),
					   mdiodev_c45_read(xd, 31, 0x0),
					   mdiodev_c45_read(xd, 31, 0x1),
					   mdiodev_c45_read(xd, 31, 0x8000),
					   mdiodev_c45_read(xd, 31, 0x8001));
				seq_printf(m, "xpcs_pma p1_0=0x%x p1_1=0x%x p1_7=0x%x p1_8=0x%x p3_7=0x%x\n",
					   mdiodev_c45_read(xd, 1, 0x0),
					   mdiodev_c45_read(xd, 1, 0x1),
					   mdiodev_c45_read(xd, 1, 0x7),
					   mdiodev_c45_read(xd, 1, 0x8),
					   mdiodev_c45_read(xd, 3, 0x7));
			}
			seq_printf(m, "nppt_mac p24=0x%x p28=0x%x p2c=0x%x p30=0x%x p48=0x%x p200018=0x%x p200020=0x%x p200024=0x%x\n",
				   readl(priv->nppt_base + 0x0024U),
				   readl(priv->nppt_base + 0x0028U),
				   readl(priv->nppt_base + 0x002cU),
				   readl(priv->nppt_base + 0x0030U),
				   readl(priv->nppt_base + 0x0048U),
				   readl(priv->nppt_base + 0x200018U),
				   readl(priv->nppt_base + 0x200020U),
				   readl(priv->nppt_base + 0x200024U));
			seq_puts(m, "xmac_mmc_nz");
			for (i = 0x2000U; i <= 0x2500U; i += 0x10U) {
				u32 mv = readl(xm + i);

				if (mv)
					seq_printf(m, " 0x%x=%u", i, mv);
			}
			seq_puts(m, "\n");
		}
	}

	if (vpriv->has_pon_hw && vpriv->pon_mmio_base &&
	    vpriv->v2_drv->pon.pon_clk_enabled &&
	    vpriv->v2_drv->pon.xgmac_58000_ready) {
		u32 top_rst = readl(vpriv->pon_mmio_base + NNP_PON_TOP_RST_REG);
		u32 xgmac0 = nnp_pon_xgmac_safe_to_read(vpriv) ?
			     readl(vpriv->pon_mmio_base + NNP_PON_XGMAC_BASE) :
			     0U;
		u32 e4 = nnp_pon_serdes_safe_to_read(vpriv) ?
			 readl(vpriv->serdes_mmio_base +
			       NNP_PON_SERDES_REG_0XE4) : 0U;

		seq_printf(m, "pon_hw top_rst_240000=0x%08x xgmac_58000=0x%08x serdes_0xe4=0x%08x los=%u cdr=%u onu_state=O%u omcc_gem=0x%04x\n",
			   top_rst, xgmac0, e4,
			   vpriv->v2_drv->pon.serdes_los ? 1U : 0U,
			   vpriv->v2_drv->pon.serdes_cdr_locked ? 1U : 0U,
			   pon ? READ_ONCE(pon->onu_state) : 1U,
			   vpriv->v2_drv->pon.omcc_gem_id16);
	} else {
		seq_printf(m, "pon_hw has_pon_hw=%u clk_en=%u xgmac_ready=%u axi_blocks=%u\n",
			   vpriv->has_pon_hw ? 1U : 0U,
			   vpriv->v2_drv->pon.pon_clk_enabled ? 1U : 0U,
			   vpriv->v2_drv->pon.xgmac_58000_ready ? 1U : 0U,
			   vpriv->v2_drv->pon.axi_guard_blocks);
	}
	for (i = 0U; i < NNP_PON_MAX_UAPI_FLOWS; ++i) {
		const struct nnp_pon_uapi_flow *uf =
			&vpriv->v2_drv->pon.uapi_flows[i];

		if (!uf->valid)
			continue;
		seq_printf(m, "pon_uapi[%2u] vid=%u gem=0x%04x usch_qid=0x%03x\n",
			   i, uf->outer_vid12, uf->gem_id16, uf->usch_qid9);
	}
	mutex_unlock(&priv->datapath_lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(nnp_dbg_hw_snapshot);

static int nnp_dbg_me_stats_show(struct seq_file *m, void *unused)
{
	struct nnp_kmod_priv *vpriv = m->private;
	struct nnp_priv *priv = &vpriv->base;
	void __iomem *xmac = priv->nppt_base +
		(priv->primary_xmac_idx == 0U ? NNP_XMAC0_BASE :
						NNP_XMAC1_BASE);
	void __iomem *idm = priv->nppt_base + NNP_IDM_BASE;
	u32 agclk, me_not_idle, glb_link, bmu_free;
	u64 thread_act, cluster_gnt;
	unsigned int me, sm;

	(void)unused;
	mutex_lock(&priv->np_ind_lock);
	agclk = nnp_pps_agclk_get(priv, NNP_PPS_AGCLK_PPU_CORE);
	me_not_idle = readl(priv->pps_base + NNP_PPU_ME_NOT_IDLE) & 0xffU;
	/*
	 * NNP_PPU_THREAD_ACTIVE_LO (PPS + 0x092720) is a ZX279133-specific
	 * 64-bit accumulating active counter (gated by PPS + 0x090448), NOT a
	 * 64-thread active bitmap. Keep the JSON field format unchanged for
	 * existing diagnostic parsers.
	 */
	thread_act = nnp_read_pair64(priv->pps_base +
				     NNP_PPU_THREAD_ACTIVE_LO);
	cluster_gnt = nnp_read_pair64(priv->pps_base +
				      NNP_PPU_CLUSTER_GRANT_LO);
	glb_link = readl(priv->nppt_base + NNP_GLB_LINK_STATUS);
	bmu_free = readl(priv->nppt_base + NNP_BMU_BPPE_CNT) & 0x3fffU;

	seq_printf(m,
		   "{\"schema\":\"nnp-me-stats-v1\",\"chip\":\"%s\","
		   "\"me_not_idle_mask\":\"0x%02x\","
		   "\"thread_active\":\"0x%016llx\","
		   "\"cluster_grant\":\"0x%016llx\","
		   "\"glb_link_status\":\"0x%08x\","
		   "\"bmu_free_buffers\":%u,\"bmu_capacity\":%u,\"me\":[",
		   priv->is_zx279132 ? "zx279132" : "zx279133",
		   me_not_idle, thread_act, cluster_gnt, glb_link,
		   bmu_free, priv->bmu_normal_count);
	for (me = 0U; me < 8U; ++me) {
		void __iomem *mb = priv->pps_base + NNP_PPU_ME_CNT_BASE +
				   8U * me;

		seq_printf(m,
			   "%s{\"id\":%u,\"in_sop\":%llu,\"in_eop\":%llu,"
			   "\"out_sop\":%llu,\"out_eop\":%llu}",
			   me ? "," : "", me,
			   nnp_read_pair64(mb + 0x40U),
			   nnp_read_pair64(mb + 0x80U),
			   nnp_read_pair64(mb + 0x100U),
			   nnp_read_pair64(mb + 0x140U));
	}
	nnp_pps_agclk_put(priv, agclk);

	seq_printf(m,
		   "],\"xmac%u\":{\"tx_frames\":%u,\"rx_frames\":%u},\"smac\":[",
		   priv->primary_xmac_idx,
		   readl(xmac + NNP_XMAC_MMC_TX_FRAMES),
		   readl(xmac + NNP_XMAC_MMC_RX_FRAMES));
	for (sm = 0U; sm <= 3U; ++sm) {
		void __iomem *sb = priv->nppt_base + NNP_SMAC_BASE(sm);

		seq_printf(m, "%s{\"idx\":%u,\"tx_frames\":%u,\"rx_frames\":%u}",
			   sm ? "," : "", sm,
			   readl(sb + NNP_SMAC_MMC_TX_FRAMES),
			   readl(sb + NNP_SMAC_MMC_RX_FRAMES));
	}
	{
		struct nnp_rx_group_stats rxs;

		nnp_rx_stats_sum(vpriv, &rxs);
		seq_printf(m,
			   "],\"idm\":{\"cfg0\":\"0x%08x\",\"int_mask\":\"0x%08x\","
			   "\"rx_poll\":%llu,\"rx_hits\":%llu,\"rx_misses\":%llu,"
			   "\"rx_wiretap\":%llu,\"rx_fakeip\":%llu,\"rx_acl_audit\":%llu,"
			   "\"rx_last_w1\":\"0x%08x\",\"rx_last_m3\":\"0x%08x\"}}\n",
			   readl(idm + 0x0000U), readl(idm + 0x0040U),
			   rxs.poll_calls, rxs.desc_hits,
			   rxs.desc_misses, rxs.wiretap_frames,
			   rxs.fakeip_frames, rxs.acl_audit_frames,
			   rxs.last_w1, rxs.last_m3);
	}
	mutex_unlock(&priv->np_ind_lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(nnp_dbg_me_stats);

static int nnp_dbg_ft_stats_show(struct seq_file *m, void *unused)
{
	struct nnp_kmod_priv *vpriv = m->private;

	(void)unused;
	return nnp_flow_offload_debugfs_show(m, vpriv);
}
DEFINE_SHOW_ATTRIBUTE(nnp_dbg_ft_stats);

static ssize_t nnp_dbg_ft_ctl_write(struct file *file, const char __user *ubuf,
				    size_t count, loff_t *ppos)
{
	struct nnp_kmod_priv *vpriv = file->private_data;
	char buf[32];
	int ret;

	(void)ppos;
	if (!count)
		return 0;
	if (count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';

	if (strncmp(buf, "1", 1) == 0 || strncmp(buf, "enable", 6) == 0)
		ret = nnp_flow_offload_set_enabled(vpriv, true);
	else if (strncmp(buf, "0", 1) == 0 || strncmp(buf, "disable", 7) == 0)
		ret = nnp_flow_offload_set_enabled(vpriv, false);
	else if (strncmp(buf, "auto", 4) == 0)
		ret = nnp_flow_offload_set_auto(vpriv);
	else
		ret = -EINVAL;
	return ret ? (ssize_t)ret : (ssize_t)count;
}

static const struct file_operations nnp_dbg_ft_ctl_fops = {
	.owner = THIS_MODULE,
	.open = simple_open,
	.write = nnp_dbg_ft_ctl_write,
	.llseek = noop_llseek,
};

static int nnp_dbg_probe_results_show(struct seq_file *m, void *unused)
{
	struct nnp_kmod_priv *vpriv = m->private;

	(void)unused;
	mutex_lock(&vpriv->base.datapath_lock);
	if (vpriv->probe_json_len == 0U &&
	    vpriv->v2_drv->fw_loaded && vpriv->v2_drv->is_probe_mode)
		(void)nnp_run_silicon_probes_locked(vpriv);
	if (vpriv->probe_json_buf && vpriv->probe_json_len > 0U)
		seq_write(m, vpriv->probe_json_buf, vpriv->probe_json_len);
	else
		seq_puts(m, "{}\n");
	mutex_unlock(&vpriv->base.datapath_lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(nnp_dbg_probe_results);

static int nnp_dbg_probe_hw_diag_show(struct seq_file *m, void *unused)
{
	struct nnp_kmod_priv *vpriv = m->private;
	const struct nnp_probe_workspace *ws;
	unsigned int i;

	(void)unused;
	mutex_lock(&vpriv->base.datapath_lock);
	ws = vpriv->probe_ws;
	if (!ws) {
		seq_puts(m, "probe_ws=unallocated\n");
		mutex_unlock(&vpriv->base.datapath_lock);
		return 0;
	}
	seq_printf(m,
		   "bucket_ways_installed=%u saturation_enospc_ok=%u sdt0_hotswitch_w1_3_ok=%u bmu_before=%u bmu_after=%u hw_injected=%u hw_punts=%u me_eop_delta=%llu\n",
		   ws->bucket_ways_installed,
		   ws->bucket_saturation_enospc_ok ? 1U : 0U,
		   ws->sdt0_hotswitch_w1_3_ok ? 1U : 0U,
		   ws->bmu_free_before, ws->bmu_free_after,
		   ws->hw_injected_count, ws->hw_punt_captured_count,
		   ws->hw_me_eop_total_delta);
	for (i = 0U; i < 8U; ++i) {
		const struct nnp_probe_hw_obs *ob = &ws->hw_obs[i];

		seq_printf(m,
			   "probe[%u] hw_exec=%u punt=%u cpu_q=%u len=%u meta3=0x%08x bmu_delta=%d runt140=%u me_eop=%llu\n",
			   i + 1U, ob->hw_executed ? 1U : 0U,
			   ob->punt_captured ? 1U : 0U, ob->punt_cpu_queue,
			   ob->punt_frame_len, ob->punt_idm_meta3,
			   ob->bmu_free_delta, ob->pon_runt_tx_140,
			   ob->me_eop_delta);
	}
	mutex_unlock(&vpriv->base.datapath_lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(nnp_dbg_probe_hw_diag);

static int nnp_dbg_ab_compare_show(struct seq_file *m, void *unused)
{
	struct nnp_kmod_priv *vpriv = m->private;
	const struct nnp_fw_slot_metrics *bm;
	const struct nnp_fw_slot_metrics *cm;

	(void)unused;
	mutex_lock(&vpriv->base.datapath_lock);
	bm = &vpriv->last_base_metrics;
	cm = &vpriv->last_mc_metrics;
	seq_printf(m,
		   "driver=%s active_profile=%s active_fw=%s switches=%u iram_rt=%u\n",
		   NNP_DRV_NAME,
		   vpriv->active_profile_is_xlate ?
		   (vpriv->active_profile_is_mc ? "xlate-mc" : "xlate") :
		   (vpriv->active_profile_is_nnp ? "nnp" :
		    (vpriv->active_profile_is_mc ? "compressed" : "baseline")),
		   vpriv->active_fw_path[0] ? vpriv->active_fw_path : "<none>",
		   READ_ONCE(vpriv->profile_switches),
		   vpriv->v2_drv ? vpriv->v2_drv->iram_writes_runtime : 0U);
	if (vpriv->nnp_metrics_valid) {
		const struct nnp_fw_slot_metrics *sm =
			&vpriv->last_nnp_metrics;

		seq_printf(m,
			   "nnp      end_pc=%u nop=%u(%u permille) wcet=%u bytes=%u feat=0x%03x tables=%u\n",
			   sm->pipeline_end_pc, sm->nop_slots,
			   sm->nop_permille, sm->wcet_cycles,
			   sm->total_bytes, sm->supported_feature_mask,
			   sm->table_count);
	}
	if (vpriv->base_metrics_valid)
		seq_printf(m,
			   "baseline   end_pc=%u nop=%u(%u permille) wcet=%u bytes=%u feat=0x%03x tables=%u\n",
			   bm->pipeline_end_pc, bm->nop_slots,
			   bm->nop_permille, bm->wcet_cycles,
			   bm->total_bytes, bm->supported_feature_mask,
			   bm->table_count);
	else
		seq_puts(m, "baseline   <not_sampled_yet>\n");
	if (vpriv->mc_metrics_valid)
		seq_printf(m,
			   "compressed end_pc=%u nop=%u(%u permille) wcet=%u bytes=%u feat=0x%03x tables=%u\n",
			   cm->pipeline_end_pc, cm->nop_slots,
			   cm->nop_permille, cm->wcet_cycles,
			   cm->total_bytes, cm->supported_feature_mask,
			   cm->table_count);
	else
		seq_puts(m, "compressed <not_sampled_yet>\n");
	if (vpriv->base_metrics_valid && vpriv->mc_metrics_valid) {
		int d_pc = (int)cm->pipeline_end_pc - (int)bm->pipeline_end_pc;
		int d_nop = (int)cm->nop_slots - (int)bm->nop_slots;
		int d_perm = (int)cm->nop_permille - (int)bm->nop_permille;
		int d_wcet = (int)cm->wcet_cycles - (int)bm->wcet_cycles;

		seq_printf(m,
			   "delta      end_pc=%d nop=%d(%d permille) wcet=%d abi_match=%u\n",
			   d_pc, d_nop, d_perm, d_wcet,
			   (bm->table_count == cm->table_count &&
			    bm->supported_feature_mask == cm->supported_feature_mask) ?
			   1U : 0U);
	}
	if (vpriv->xlate_base_metrics_valid) {
		const struct nnp_fw_slot_metrics *xb =
			&vpriv->last_xlate_base_metrics;

		seq_printf(m,
			   "xlate      end_pc=%u nop=%u(%u permille) wcet=%u bytes=%u feat=0x%03x tables=%u\n",
			   xb->pipeline_end_pc, xb->nop_slots,
			   xb->nop_permille, xb->wcet_cycles,
			   xb->total_bytes, xb->supported_feature_mask,
			   xb->table_count);
	}
	if (vpriv->xlate_mc_metrics_valid) {
		const struct nnp_fw_slot_metrics *xm =
			&vpriv->last_xlate_mc_metrics;

		seq_printf(m,
			   "xlate-mc   end_pc=%u nop=%u(%u permille) wcet=%u bytes=%u feat=0x%03x tables=%u\n",
			   xm->pipeline_end_pc, xm->nop_slots,
			   xm->nop_permille, xm->wcet_cycles,
			   xm->total_bytes, xm->supported_feature_mask,
			   xm->table_count);
	}
	if (vpriv->xlate_base_metrics_valid && vpriv->xlate_mc_metrics_valid) {
		const struct nnp_fw_slot_metrics *xb =
			&vpriv->last_xlate_base_metrics;
		const struct nnp_fw_slot_metrics *xm =
			&vpriv->last_xlate_mc_metrics;

		seq_printf(m,
			   "xlate_delta end_pc=%d nop=%d(%d permille) wcet=%d abi_match=%u\n",
			   (int)xm->pipeline_end_pc - (int)xb->pipeline_end_pc,
			   (int)xm->nop_slots - (int)xb->nop_slots,
			   (int)xm->nop_permille - (int)xb->nop_permille,
			   (int)xm->wcet_cycles - (int)xb->wcet_cycles,
			   (xb->table_count == xm->table_count &&
			    xb->supported_feature_mask == xm->supported_feature_mask) ?
			   1U : 0U);
	}
	mutex_unlock(&vpriv->base.datapath_lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(nnp_dbg_ab_compare);

static int nnp_dbg_fttr_fdb_show(struct seq_file *m, void *unused)
{
	struct nnp_kmod_priv *vpriv = m->private;
	struct nnp_priv *priv = &vpriv->base;
	unsigned long flags;
	unsigned int i, active_cnt = 0U, hw_cnt = 0U;

	(void)unused;
	spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
	for (i = 0U; i < NNP_FTTR_FDB_MAX; ++i) {
		if (!vpriv->fttr_fdb[i].active ||
		    vpriv->fttr_fdb[i].del_pending)
			continue;
		active_cnt++;
		if (vpriv->fttr_fdb[i].hw_installed)
			hw_cnt++;
	}
	seq_printf(m,
		   "comp_port=%u own_xmac=%u comp_xmac=%u comp_hw_port=%u link_up=%u up_hw_req=%u up_hw_active=%u hairpin=%u onu_mask=0x%08x roam_gen=%u active=%u hw_installed=%u hp_drops=%lld hp_fanout=%lld\n",
		   priv->companion_port ? 1U : 0U,
		   priv->comp_own_xmac ? 1U : 0U,
		   priv->comp_xmac_idx,
		   nnp_effective_comp_hw_port(priv),
		   READ_ONCE(priv->comp_link_up) ? 1U : 0U,
		   READ_ONCE(vpriv->fttr_up_hw_req) ? 1U : 0U,
		   READ_ONCE(vpriv->fttr_up_hw_active) ? 1U : 0U,
		   READ_ONCE(vpriv->fttr_hairpin_en) ? 1U : 0U,
		   READ_ONCE(vpriv->fttr_onu_mask),
		   READ_ONCE(vpriv->fttr_roam_gen4),
		   active_cnt, hw_cnt,
		   (long long)atomic64_read(&vpriv->fttr_hp_drops),
		   (long long)atomic64_read(&vpriv->fttr_hp_fanout));
	for (i = 0U; i < NNP_FTTR_FDB_MAX; ++i) {
		unsigned long age_ms;

		if (!vpriv->fttr_fdb[i].active ||
		    vpriv->fttr_fdb[i].del_pending)
			continue;
		age_ms = jiffies_to_msecs(jiffies -
					  vpriv->fttr_fdb[i].last_jiffies);
		seq_printf(m,
			   "slot[%3u] mac=%pM vid=%u gem=0x%04x onu=%u hw=%u dirty=%u age_ms=%lu\n",
			   i, vpriv->fttr_fdb[i].mac,
			   vpriv->fttr_fdb[i].vid12,
			   vpriv->fttr_fdb[i].gem16,
			   vpriv->fttr_fdb[i].onu_id,
			   vpriv->fttr_fdb[i].hw_installed ? 1U : 0U,
			   vpriv->fttr_fdb[i].dirty ? 1U : 0U,
			   age_ms);
	}
	spin_unlock_irqrestore(&vpriv->fttr_fdb_lock, flags);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(nnp_dbg_fttr_fdb);

/* Heap-resident `ctl` parser scratch (`< 160B` stack frame!) */
struct nnp_ctl_cmd_scratch {
	char kbuf[256];
	char mac_str[32];
	u8 mac[6];
	struct nnp_acl_rule_spec acl;
	struct nnp_ddos_reason_spec ddos;
	struct nnp_sqm_dscp_spec sqm;
	struct nnp_l2_fdb_spec fdb;
	struct nnp_pppoe_sess_spec ppp;
	struct nnp_vxlan_tep_spec vx;
	struct nnp_wiretap_rule_spec tap;
	struct nnp_woe_sta_spec woe;
	struct nnp_fakeip_rss_spec fk;
	struct nnp_fttr_node_spec fttr;
};

static int nnp_parse_mac_str(const char *s, u8 out_mac[6])
{
	u32 b[6];
	unsigned int i;

	if (!s || sscanf(s, "%x:%x:%x:%x:%x:%x",
			 &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
		return -EINVAL;
	for (i = 0U; i < 6U; ++i) {
		if (b[i] > 0xffU)
			return -EINVAL;
		out_mac[i] = (u8)b[i];
	}
	return 0;
}

static int nnp_exec_ctl_table_cmd(struct nnp_kmod_priv *vpriv,
				  const char *tok, char *cmd,
				  struct nnp_ctl_cmd_scratch *sc)
{
	u32 a = 0U, b = 0U, c = 0U, d = 0U, e = 0U, f = 0U, g = 0U, h = 0U;
	u32 i = 0U, j = 0U, k = 0U, l = 0U, m = 0U, n = 0U, o = 0U, p = 0U;
	int ret = -EINVAL;

	if (strcmp(tok, "port_cfg") == 0) {
		if (!cmd || sscanf(cmd, "%u %u %u %u %u",
				   &a, &b, &c, &d, &e) != 5)
			return -EINVAL;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_configure_port_attrs(
			vpriv->v2_drv, (u8)a, (u16)b, c != 0U, d, (u16)e);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "plcr") == 0) {
		if (!cmd || sscanf(cmd, "%u %u %u %u %u",
				   &a, &b, &c, &d, &e) != 5)
			return -EINVAL;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_plcr_meter_set(vpriv->v2_drv, (u16)a,
						b, c, d, e);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "pon_uapi") == 0) {
		if (!cmd || sscanf(cmd, "%u %i %i", &a, &b, &c) != 3)
			return -EINVAL;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_pon_upsert_uapi_flow(vpriv->v2_drv, (u16)a,
						  (u16)b, (u16)c);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "pon_omcc") == 0) {
		if (!cmd || sscanf(cmd, "%i %i", &a, &b) != 2)
			return -EINVAL;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_pon_set_omcc_channel(vpriv->v2_drv,
						  (u16)a, (u16)b);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "ddos_set") == 0) {
		if (!cmd || sscanf(cmd, "%u %u %u %u %u",
				   &a, &b, &c, &d, &e) != 5)
			return -EINVAL;
		sc->ddos.reason_code8 = (u8)a;
		sc->ddos.action_kind2 = (u8)b;
		sc->ddos.drop_reason4 = (u8)c;
		sc->ddos.enable_plcr = (d != 0U);
		sc->ddos.plcr_meter12 = (u16)e;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_ddos_reason_set(vpriv->v2_drv, &sc->ddos);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "sqm_dscp") == 0) {
		if (!cmd || sscanf(cmd, "%u %u %u %u %u %u %u %u %i %i",
				   &a, &b, &c, &d, &e, &f, &g, &h, &i, &j) != 10)
			return -EINVAL;
		sc->sqm.dscp6 = (u8)a;
		sc->sqm.remark_dscp = (b != 0U);
		sc->sqm.new_dscp6 = (u8)c;
		sc->sqm.override_qid = (d != 0U);
		sc->sqm.qid9 = (u16)e;
		sc->sqm.enable_plcr = (f != 0U);
		sc->sqm.plcr_meter12 = (u16)g;
		sc->sqm.override_pon_gem = (h != 0U);
		sc->sqm.pon_gem16 = (u16)i;
		sc->sqm.alt_pon_qid9 = (u16)j;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_sqm_dscp_set(vpriv->v2_drv, &sc->sqm);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "acl_v4_add") == 0) {
		if (!cmd || sscanf(cmd,
				   "%u %u %x %x %u %u %u %u %u %u %u %u %u %u %u %x",
				   &a, &b, &c, &d, &e, &f, &g, &h,
				   &i, &j, &k, &l, &m, &n, &o, &p) != 16)
			return -EINVAL;
		sc->acl.is_ipv6 = false;
		sc->acl.in_port6 = (u8)a;
		sc->acl.proto = (u8)b;
		sc->acl.v4_sip = c;
		sc->acl.v4_dip = d;
		sc->acl.sport = (u16)e;
		sc->acl.dport = (u16)f;
		sc->acl.action = (u8)g;
		sc->acl.drop_reason4 = (u8)h;
		sc->acl.cpu_queue4 = (u8)i;
		sc->acl.redirect_port6 = (u8)j;
		sc->acl.redirect_qid9 = (u16)k;
		sc->acl.remark_dscp = (l != 0U);
		sc->acl.new_dscp6 = (u8)m;
		sc->acl.enable_plcr = (n != 0U);
		sc->acl.plcr_meter12 = (u16)o;
		sc->acl.punt_tag32 = p;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_acl_upsert(vpriv->v2_drv, &sc->acl);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "acl_v4_del") == 0) {
		if (!cmd || sscanf(cmd, "%u %u %x %x %u %u",
				   &a, &b, &c, &d, &e, &f) != 6)
			return -EINVAL;
		sc->acl.is_ipv6 = false;
		sc->acl.in_port6 = (u8)a;
		sc->acl.proto = (u8)b;
		sc->acl.v4_sip = c;
		sc->acl.v4_dip = d;
		sc->acl.sport = (u16)e;
		sc->acl.dport = (u16)f;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_acl_del(vpriv->v2_drv, &sc->acl);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "fdb_add") == 0 || strcmp(tok, "fdb_del") == 0) {
		bool is_add = (strcmp(tok, "fdb_add") == 0);

		if (!cmd || (is_add && sscanf(cmd, "%31s %u %u %u %u %i",
					      sc->mac_str, &a, &b, &c, &d, &e) != 6) ||
		    (!is_add && sscanf(cmd, "%31s %u", sc->mac_str, &a) != 2))
			return -EINVAL;
		if (nnp_parse_mac_str(sc->mac_str, sc->fdb.dmac) != 0)
			return -EINVAL;
		sc->fdb.vid12 = (u16)a;
		sc->fdb.dst_port6 = (u8)b;
		sc->fdb.tm_qid3 = (u8)c;
		sc->fdb.vlan_op = (u8)d;
		sc->fdb.egress_tci = (u16)e;
		sc->fdb.static_pin = true;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = is_add ? nnp_drv_l2_fdb_upsert(vpriv->v2_drv, &sc->fdb) :
			       nnp_drv_l2_fdb_del(vpriv->v2_drv, &sc->fdb);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "pppoe_add") == 0 || strcmp(tok, "pppoe_del") == 0) {
		bool is_add = (strcmp(tok, "pppoe_add") == 0);

		if (!cmd || (is_add && sscanf(cmd, "%31s %i %u %u %u",
					      sc->mac_str, &a, &b, &c, &d) != 5) ||
		    (!is_add && sscanf(cmd, "%31s %i", sc->mac_str, &a) != 2))
			return -EINVAL;
		if (nnp_parse_mac_str(sc->mac_str, sc->ppp.peer_mac) != 0)
			return -EINVAL;
		sc->ppp.session_id = (u16)a;
		sc->ppp.wan_port6 = (u8)b;
		sc->ppp.allow_ipv4 = true;
		sc->ppp.allow_ipv6 = true;
		sc->ppp.punt_lcp_ctrl = true;
		sc->ppp.has_outer_vlan = (c != 0U);
		sc->ppp.outer_vid12 = (u16)c;
		sc->ppp.mru16 = (u16)d;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = is_add ?
		      nnp_drv_pppoe_sess_upsert(vpriv->v2_drv, &sc->ppp) :
		      nnp_drv_pppoe_sess_del(vpriv->v2_drv, &sc->ppp);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "vxlan_add") == 0 || strcmp(tok, "vxlan_del") == 0) {
		bool is_add = (strcmp(tok, "vxlan_add") == 0);

		if (!cmd || (is_add && sscanf(cmd, "%x %x %i %u %u %u %u %u",
					      &a, &b, &c, &d, &e, &f, &g, &h) != 8) ||
		    (!is_add && sscanf(cmd, "%x %x %i %u", &a, &b, &c, &d) != 4))
			return -EINVAL;
		sc->vx.remote_vtep_ip = a;
		sc->vx.local_vtep_ip = b;
		sc->vx.vni24 = c;
		sc->vx.udp_dport = (u16)d;
		sc->vx.bridge_dst_port6 = (u8)e;
		sc->vx.decap_en = (f != 0U);
		sc->vx.encap_en = (g != 0U);
		sc->vx.nh_idx9 = (u16)h;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = is_add ?
		      nnp_drv_vxlan_tep_upsert(vpriv->v2_drv, &sc->vx, NULL) :
		      nnp_drv_vxlan_tep_del(vpriv->v2_drv, &sc->vx);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "wiretap_add") == 0 || strcmp(tok, "wiretap_del") == 0) {
		bool is_add = (strcmp(tok, "wiretap_add") == 0);

		if (!cmd || (is_add && sscanf(cmd, "%x %x %u %u %u %u %u %x",
					      &a, &b, &c, &d, &e, &f, &g, &h) != 8) ||
		    (!is_add && sscanf(cmd, "%x %x %u %u %u",
				       &a, &b, &c, &d, &e) != 5))
			return -EINVAL;
		sc->tap.match_ip = a;
		sc->tap.match_mask = b;
		sc->tap.match_dport = (u16)c;
		sc->tap.proto = (u8)d;
		sc->tap.in_port6 = (u8)e;
		sc->tap.mirror_to_cpu = (f != 0U);
		if (sc->tap.mirror_to_cpu)
			sc->tap.cpu_queue4 = (u8)(g & 0x0fU);
		else
			sc->tap.mirror_port_or_cpu6 = (u8)g;
		sc->tap.capture_tag32 = h;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = is_add ?
		      nnp_drv_wiretap_rule_upsert(vpriv->v2_drv, &sc->tap) :
		      nnp_drv_wiretap_rule_del(vpriv->v2_drv, &sc->tap);
		mutex_unlock(&vpriv->base.datapath_lock);
		if (!ret)
			nnp_flow_offload_flush_port(&vpriv->base,
						     sc->tap.in_port6);
		return ret;
	}
	if (strcmp(tok, "woe_add") == 0 || strcmp(tok, "woe_del") == 0) {
		bool is_add = (strcmp(tok, "woe_add") == 0);

		if (!cmd || (is_add &&
			     sscanf(cmd, "%31s %u %u %u %u %u %u %x %u %u %u",
				    sc->mac_str, &a, &b, &c, &d, &e, &f,
				    &g, &h, &i, &j) != 11) ||
		    (!is_add && sscanf(cmd, "%31s %u", sc->mac_str, &a) != 2))
			return -EINVAL;
		if (nnp_parse_mac_str(sc->mac_str, sc->woe.sta_dmac) != 0)
			return -EINVAL;
		sc->woe.bss_vid12 = (u16)a;
		sc->woe.woe_vport6 = (u8)b;
		sc->woe.authorized_8021x = (c != 0U);
		sc->woe.use_dscp_tid = (d != 0U);
		sc->woe.default_tid3 = (u8)e;
		sc->woe.wcid12 = (u16)f;
		sc->woe.ba_mask8 = (u8)g;
		sc->woe.bss_idx8 = (u8)h;
		sc->woe.enable_plcr = (i != 0U);
		sc->woe.plcr_meter12 = (u16)j;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = is_add ?
		      nnp_drv_woe_sta_upsert(vpriv->v2_drv, &sc->woe) :
		      nnp_drv_woe_sta_del(vpriv->v2_drv, &sc->woe);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "woe_nh_ba") == 0) {
		if (!cmd || sscanf(cmd, "%u %x", &a, &b) != 2)
			return -EINVAL;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_woe_update_nh_ba_mask(
			vpriv->v2_drv, (u16)a, (u8)b);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "fakeip_set") == 0) {
		if (!cmd || sscanf(cmd, "%u %u %u %x", &a, &b, &c, &d) != 4)
			return -EINVAL;
		sc->fk.rss_bucket6 = (u8)a;
		sc->fk.enabled = (b != 0U);
		sc->fk.cpu_qid4 = (u8)c;
		sc->fk.punt_tag32 = d;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_fakeip_rss_set(vpriv->v2_drv, &sc->fk);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "fttr_add") == 0) {
		if (!cmd || sscanf(cmd, "%31s %u %u %u %u %u %u %u",
				   sc->mac_str, &a, &b, &c, &d, &e, &f, &g) != 8)
			return -EINVAL;
		if (nnp_parse_mac_str(sc->mac_str, sc->mac) != 0)
			return -EINVAL;
		memset(&sc->fttr, 0, sizeof(sc->fttr));
		memcpy(sc->fttr.node_mac, sc->mac, 6U);
		sc->fttr.vid12 = (u16)a;
		sc->fttr.gem16 = (u16)b;
		sc->fttr.tm_qid3 = (u8)c;
		sc->fttr.client_isolated = (d != 0U);
		sc->fttr.iso_group4 = (u8)e;
		sc->fttr.roam_gen4 = (u8)f;
		sc->fttr.expected_in_gem16 = (u16)g;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_fttr_node_upsert(vpriv->v2_drv, &sc->fttr);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "fttr_del") == 0) {
		if (!cmd || sscanf(cmd, "%31s %u", sc->mac_str, &a) != 2)
			return -EINVAL;
		if (nnp_parse_mac_str(sc->mac_str, sc->mac) != 0)
			return -EINVAL;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_fttr_node_del(vpriv->v2_drv, sc->mac, (u16)a);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "fttr_roam") == 0) {
		if (!cmd || sscanf(cmd, "%u %u %u", &a, &b, &c) != 3)
			return -EINVAL;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_set_port_fttr_roam(vpriv->v2_drv, (u8)a,
						    b != 0U, (u8)c);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "tun_dport_set") == 0) {
		if (!cmd || sscanf(cmd, "%u %u %u", &a, &b, &c) != 3)
			return -EINVAL;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_tun_dport_set_port(vpriv->v2_drv, a != 0U,
						    (u16)b, c != 0U, NULL);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "tun_dport_clear") == 0) {
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_tun_dport_clear_all(vpriv->v2_drv);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "wan_pipe") == 0) {
		u64 bmap64 = 0ULL;

		if (!cmd || sscanf(cmd, "%llx %u %u %u %u %u %u",
				   &bmap64, &a, &b, &c, &d, &e, &f) != 7)
			return -EINVAL;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_sqm_wan_pipe_set(vpriv->v2_drv, bmap64,
						  a != 0U, b != 0U,
						  c, d, e, f);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "port_iso") == 0) {
		if (!cmd || sscanf(cmd, "%u %u %u", &a, &b, &c) != 3)
			return -EINVAL;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_set_port_bridge_isolation(vpriv->v2_drv,
							   (u8)a, b != 0U, (u8)c);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "port_hairpin") == 0) {
		if (!cmd || sscanf(cmd, "%u %u", &a, &b) != 2)
			return -EINVAL;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_set_port_hairpin_mode(vpriv->v2_drv, (u8)a,
						       (u8)b);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "fdb_add_lru") == 0) {
		if (!cmd || sscanf(cmd, "%31s %u %u %u %u %u %x",
				   sc->mac_str, &a, &b, &c, &d, &e, &f) != 7)
			return -EINVAL;
		if (nnp_parse_mac_str(sc->mac_str, sc->mac) != 0)
			return -EINVAL;
		memset(&sc->fdb, 0, sizeof(sc->fdb));
		memcpy(sc->fdb.dmac, sc->mac, 6U);
		sc->fdb.vid12 = (u16)a;
		sc->fdb.dst_port6 = (u8)b;
		sc->fdb.tm_qid3 = (u8)c;
		sc->fdb.vlan_op = (u8)d;
		sc->fdb.static_pin = (e != 0U);
		sc->fdb.egress_tci = (u16)f;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_l2_fdb_upsert_lru(vpriv->v2_drv, &sc->fdb);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	return -EINVAL;
}

static int nnp_exec_ctl_cmd(struct nnp_kmod_priv *vpriv,
			    struct nnp_ctl_cmd_scratch *sc)
{
	char *cmd = sc->kbuf;
	char *tok = strsep(&cmd, " \t\r\n");

	if (!tok || !tok[0])
		return 0;

	if (strcmp(tok, "load_fw") == 0) {
		char *rel = strsep(&cmd, " \t\r\n");

		return nnp_load_fw_from_fs(vpriv, rel, false);
	}
	if (strcmp(tok, "load_probe_fw") == 0) {
		char *rel = strsep(&cmd, " \t\r\n");

		return nnp_load_fw_from_fs(vpriv, rel, true);
	}
	if (strcmp(tok, "profile") == 0) {
		char *prof = strsep(&cmd, " \t\r\n");

		if (!prof)
			return -EINVAL;
		if (strcmp(prof, "baseline") == 0)
			return nnp_switch_profile(vpriv, NNP_PROF_BASELINE);
		if (strcmp(prof, "compressed") == 0 || strcmp(prof, "mc") == 0)
			return nnp_switch_profile(vpriv, NNP_PROF_MC);
		if (strcmp(prof, "nnp") == 0)
			return nnp_switch_profile(vpriv, NNP_PROF_NNP);
		if (strcmp(prof, "xlate") == 0 || strcmp(prof, "nnp-xlate") == 0)
			return nnp_switch_profile(vpriv, NNP_PROF_XLATE);
		if (strcmp(prof, "xlate-mc") == 0 || strcmp(prof, "nnp") == 0)
			return nnp_switch_profile(vpriv, NNP_PROF_XLATE_MC);
		return -EINVAL;
	}
	if (strcmp(tok, "run_probes") == 0) {
		int ret;

		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_run_silicon_probes_locked(vpriv);
		mutex_unlock(&vpriv->base.datapath_lock);
		return ret;
	}
	if (strcmp(tok, "feature") == 0) {
		char *op = strsep(&cmd, " \t\r\n");
		char *fname = strsep(&cmd, " \t\r\n");
		char *pstr = strsep(&cmd, " \t\r\n");
		u64 bmap = 0x7eULL;
		u32 fbit = 0U;
		bool en;
		int ret;

		if (!op || !fname)
			return -EINVAL;
		if (strcmp(op, "enable") == 0)
			en = true;
		else if (strcmp(op, "disable") == 0)
			en = false;
		else
			return -EINVAL;
		if (pstr && pstr[0] && kstrtou64(pstr, 0, &bmap) != 0)
			return -EINVAL;
		ret = nnp_feat_from_name(fname, &fbit);
		if (ret)
			return ret;
		mutex_lock(&vpriv->base.datapath_lock);
		ret = nnp_drv_set_feature_ports(vpriv->v2_drv, bmap,
						   fbit, en);
		mutex_unlock(&vpriv->base.datapath_lock);
		if (!ret && (fbit & NNP_FEAT_WIRETAP)) {
			u8 p;

			for (p = 0U; p < 64U; ++p) {
				if (bmap & BIT_ULL(p))
					nnp_flow_offload_flush_port(
						&vpriv->base, p);
			}
		}
		return ret;
	}
	return nnp_exec_ctl_table_cmd(vpriv, tok, cmd, sc);
}

static ssize_t nnp_dbg_ctl_write(struct file *file, const char __user *ubuf,
				 size_t count, loff_t *ppos)
{
	struct nnp_kmod_priv *vpriv = file->private_data;
	struct nnp_ctl_cmd_scratch *sc;
	int ret;

	(void)ppos;
	/* FG-093: musl `writev` sends a 0-byte first iovec; MUST return 0! */
	if (count == 0U)
		return 0;
	if (count >= sizeof(sc->kbuf))
		return -EINVAL;
	sc = kzalloc(sizeof(*sc), GFP_KERNEL);
	if (!sc)
		return -ENOMEM;
	if (copy_from_user(sc->kbuf, ubuf, count)) {
		kfree(sc);
		return -EFAULT;
	}
	sc->kbuf[count] = '\0';
	ret = nnp_exec_ctl_cmd(vpriv, sc);
	kfree(sc);
	return ret ? (ssize_t)ret : (ssize_t)count;
}

static const struct file_operations nnp_dbg_ctl_fops = {
	.owner = THIS_MODULE,
	.open = simple_open,
	.write = nnp_dbg_ctl_write,
	.llseek = noop_llseek,
};
#endif /* CONFIG_DEBUG_FS */

static int nnp_map_rmem(struct device *dev, int idx, phys_addr_t min_sz,
			phys_addr_t *base_out, phys_addr_t *sz_out,
			void __iomem **mem_out)
{
	struct device_node *np =
		of_parse_phandle(dev->of_node, "memory-region", idx);
	struct reserved_mem *rm;

	if (!np)
		return -EINVAL;
	rm = of_reserved_mem_lookup(np);
	of_node_put(np);
	if (!rm || rm->size < min_sz || upper_32_bits(rm->base + rm->size - 1U))
		return -ERANGE;
	*base_out = rm->base;
	*sz_out = rm->size;
	*mem_out = devm_ioremap_wc(dev, rm->base, rm->size);
	return *mem_out ? 0 : -ENOMEM;
}

static int nnp_map_pon_hw_if_available(struct nnp_kmod_priv *vpriv)
{
	const char *compat = vpriv->base.is_zx279132 ? "zte,zx279132-pon" :
						       "zte,zx279133-pon";
	struct device_node *np = of_find_compatible_node(NULL, NULL, compat);

	if (!np) {
		if (vpriv->base.is_zx279132)
			vpriv->topcrm_base = devm_ioremap(vpriv->base.dev,
							  NNP_PON_TOPCRM_PHYS,
							  NNP_PON_TOPCRM_SIZE);
		return 0;
	}
	if (!of_device_is_available(np)) {
		of_node_put(np);
		if (vpriv->base.is_zx279132)
			vpriv->topcrm_base = devm_ioremap(vpriv->base.dev,
							  NNP_PON_TOPCRM_PHYS,
							  NNP_PON_TOPCRM_SIZE);
		return 0;
	}
	of_node_put(np);

	vpriv->topcrm_base = devm_ioremap(vpriv->base.dev,
					  NNP_PON_TOPCRM_PHYS,
					  NNP_PON_TOPCRM_SIZE);
	vpriv->pon_mmio_base = devm_ioremap(vpriv->base.dev,
					    NNP_PON_MAC_PHYS,
					    NNP_PON_MAC_SIZE);
	vpriv->serdes_mmio_base = devm_ioremap(vpriv->base.dev,
					       NNP_PON_SERDES_PHYS,
					       NNP_PON_SERDES_SIZE);
	if (!vpriv->topcrm_base || !vpriv->pon_mmio_base ||
	    !vpriv->serdes_mmio_base)
		return -ENOMEM;
	vpriv->has_pon_hw = true;
	return 0;
}

static void nnp_fttr_skb_mark_ingress(struct sk_buff *skb, u16 gem16)
{
	u32 *slot;

	BUILD_BUG_ON(sizeof(skb->cb) < sizeof(u32));
	if (!skb ||
	    !((gem16 >= 0x0100U && gem16 < 0x0ffdU) ||
	      gem16 == NNP_FTTR_NO_GEM))
		return;
	slot = (u32 *)&skb->cb[sizeof(skb->cb) - sizeof(u32)];
	*slot = NNP_FTTR_CB_MAGIC | (gem16 & 0x0fffU);
}

static u16 nnp_fttr_skb_take_ingress(struct sk_buff *skb,
				     const struct net_device *ndev)
{
	u32 *slot;
	u32 val;
	u16 gem;

	if (likely(skb->skb_iif != ndev->ifindex))
		return 0U;
	slot = (u32 *)&skb->cb[sizeof(skb->cb) - sizeof(u32)];
	val = *slot;
	if ((val & NNP_FTTR_CB_MAGIC_MASK) != NNP_FTTR_CB_MAGIC)
		return 0U;
	*slot = 0U;
	gem = (u16)(val & 0x0fffU);
	return ((gem >= 0x0100U && gem < 0x0ffdU) ||
		gem == NNP_FTTR_NO_GEM) ? gem : 0U;
}

static inline u8 nnp_fttr_gem_to_onu_id(u16 gem16)
{
	if (gem16 >= 0x0100U && gem16 < 0x0120U)
		return (u8)(gem16 - 0x0100U);
	return 0xffU;
}

static bool nnp_fttr_onu_allowed(const struct nnp_kmod_priv *vpriv, u8 onu_id)
{
	if (!READ_ONCE(vpriv->fttr_onu_mask_set) || onu_id >= 32U)
		return true;
	return (READ_ONCE(vpriv->fttr_onu_mask) & BIT(onu_id)) != 0U;
}

static void nnp_fttr_learn_rx(struct nnp_kmod_priv *vpriv, const u8 *smac,
			      u16 vid12, u16 gem16)
{
	unsigned long flags;
	unsigned int i, oldest_idx = 0U;
	int match_idx = -1, free_idx = -1;
	unsigned long oldest_j = jiffies;
	bool need_sync = false;
	u8 onu_id;

	if (!vpriv || !smac || !is_valid_ether_addr(smac) ||
	    gem16 == 0U || gem16 == NNP_NNP_FTTR_BC_GEM_ID)
		return;
	vid12 &= 0x0fffU;
	onu_id = nnp_fttr_gem_to_onu_id(gem16);

	spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
	if (onu_id < 32U)
		vpriv->fttr_onu_gem[onu_id] = gem16;
	for (i = 0U; i < NNP_FTTR_FDB_MAX; ++i) {
		if (!vpriv->fttr_fdb[i].active) {
			if (free_idx < 0)
				free_idx = (int)i;
			continue;
		}
		if (vpriv->fttr_fdb[i].vid12 == vid12 &&
		    ether_addr_equal(vpriv->fttr_fdb[i].mac, smac)) {
			match_idx = (int)i;
			break;
		}
		if (time_before(vpriv->fttr_fdb[i].last_jiffies, oldest_j)) {
			oldest_j = vpriv->fttr_fdb[i].last_jiffies;
			oldest_idx = i;
		}
	}
	if (match_idx >= 0) {
		vpriv->fttr_fdb[match_idx].last_jiffies = jiffies;
		if (vpriv->fttr_fdb[match_idx].gem16 != gem16 ||
		    vpriv->fttr_fdb[match_idx].del_pending ||
		    !vpriv->fttr_fdb[match_idx].hw_installed) {
			vpriv->fttr_fdb[match_idx].gem16 = gem16;
			vpriv->fttr_fdb[match_idx].onu_id = onu_id;
			vpriv->fttr_fdb[match_idx].del_pending = false;
			vpriv->fttr_fdb[match_idx].dirty = true;
			need_sync = true;
		}
	} else {
		unsigned int slot = (free_idx >= 0) ? (unsigned int)free_idx :
						      oldest_idx;

		vpriv->fttr_fdb[slot].active = true;
		vpriv->fttr_fdb[slot].hw_installed = false;
		vpriv->fttr_fdb[slot].dirty = true;
		vpriv->fttr_fdb[slot].del_pending = false;
		memcpy(vpriv->fttr_fdb[slot].mac, smac, ETH_ALEN);
		vpriv->fttr_fdb[slot].vid12 = vid12;
		vpriv->fttr_fdb[slot].gem16 = gem16;
		vpriv->fttr_fdb[slot].onu_id = onu_id;
		vpriv->fttr_fdb[slot].last_jiffies = jiffies;
		need_sync = true;
	}
	spin_unlock_irqrestore(&vpriv->fttr_fdb_lock, flags);

	if (need_sync && vpriv->l2_fdb_wq)
		queue_work(vpriv->l2_fdb_wq, &vpriv->fttr_sync_work);
}

static u16 nnp_fttr_lookup_tx_gem(struct nnp_kmod_priv *vpriv, const u8 *dmac,
				  u16 vid12)
{
	unsigned long flags;
	unsigned int i;
	u16 gem = NNP_NNP_FTTR_BC_GEM_ID;

	if (!vpriv || !dmac || is_multicast_ether_addr(dmac))
		return NNP_NNP_FTTR_BC_GEM_ID;
	vid12 &= 0x0fffU;

	spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
	for (i = 0U; i < NNP_FTTR_FDB_MAX; ++i) {
		if (vpriv->fttr_fdb[i].active &&
		    !vpriv->fttr_fdb[i].del_pending &&
		    vpriv->fttr_fdb[i].vid12 == vid12 &&
		    ether_addr_equal(vpriv->fttr_fdb[i].mac, dmac)) {
			gem = vpriv->fttr_fdb[i].gem16;
			break;
		}
	}
	spin_unlock_irqrestore(&vpriv->fttr_fdb_lock, flags);
	return gem ? gem : NNP_NNP_FTTR_BC_GEM_ID;
}

static u16 nnp_fttr_lookup_sa_gem(struct nnp_kmod_priv *vpriv, const u8 *smac,
				  u16 vid12)
{
	unsigned long flags;
	unsigned int i;
	u16 exact_gem = 0U, fallback_gem = 0U;

	if (!vpriv || !smac || !is_valid_ether_addr(smac))
		return 0U;
	vid12 &= 0x0fffU;

	spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
	for (i = 0U; i < NNP_FTTR_FDB_MAX; ++i) {
		if (!vpriv->fttr_fdb[i].active ||
		    vpriv->fttr_fdb[i].del_pending ||
		    !ether_addr_equal(vpriv->fttr_fdb[i].mac, smac))
			continue;
		if (vpriv->fttr_fdb[i].vid12 == vid12) {
			exact_gem = vpriv->fttr_fdb[i].gem16;
			break;
		}
		if (vid12 != 0U && vpriv->fttr_fdb[i].vid12 == 0U &&
		    !fallback_gem)
			fallback_gem = vpriv->fttr_fdb[i].gem16;
	}
	spin_unlock_irqrestore(&vpriv->fttr_fdb_lock, flags);
	return exact_gem ? exact_gem : fallback_gem;
}

static u32 nnp_fttr_peer_onu_mask(struct nnp_kmod_priv *vpriv, u8 src_onu,
				  u16 in_gem, u16 peer_gems[32])
{
	unsigned long flags;
	u32 fdb_mask = 0U, raw_peers, peers = 0U;
	unsigned int i, b;

	spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
	for (i = 0U; i < NNP_FTTR_FDB_MAX; ++i) {
		if (vpriv->fttr_fdb[i].active &&
		    !vpriv->fttr_fdb[i].del_pending &&
		    vpriv->fttr_fdb[i].onu_id < 32U)
			fdb_mask |= BIT(vpriv->fttr_fdb[i].onu_id);
	}
	raw_peers = READ_ONCE(vpriv->fttr_onu_mask_set) ?
		    READ_ONCE(vpriv->fttr_onu_mask) : fdb_mask;
	for (b = 0U; b < 32U; ++b) {
		u16 pgem;

		peer_gems[b] = 0U;
		if (!(raw_peers & BIT(b)) || b == src_onu)
			continue;
		pgem = vpriv->fttr_onu_gem[b] ?
		       vpriv->fttr_onu_gem[b] : (u16)(0x0100U | b);
		if (pgem == in_gem)
			continue;
		peer_gems[b] = pgem;
		peers |= BIT(b);
	}
	spin_unlock_irqrestore(&vpriv->fttr_fdb_lock, flags);
	return peers;
}

static void nnp_fttr_fdb_evict_mac(struct nnp_kmod_priv *vpriv, const u8 *mac,
				   u16 vid12)
{
	unsigned long flags;
	unsigned int i;
	bool need_sync = false;

	if (!vpriv || !mac || !is_valid_ether_addr(mac))
		return;
	vid12 &= 0x0fffU;

	spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
	for (i = 0U; i < NNP_FTTR_FDB_MAX; ++i) {
		if (vpriv->fttr_fdb[i].active &&
		    vpriv->fttr_fdb[i].vid12 == vid12 &&
		    ether_addr_equal(vpriv->fttr_fdb[i].mac, mac)) {
			vpriv->fttr_fdb[i].del_pending = true;
			vpriv->fttr_fdb[i].dirty = false;
			need_sync = true;
		}
	}
	spin_unlock_irqrestore(&vpriv->fttr_fdb_lock, flags);

	if (need_sync && vpriv->l2_fdb_wq)
		queue_work(vpriv->l2_fdb_wq, &vpriv->fttr_sync_work);
}

bool nnp_fttr_fdb_invalidate_mac_locked(struct nnp_kmod_priv *vpriv,
					const u8 *mac, u16 vid12,
					bool all_vids)
{
	u16 del_vids[8];
	unsigned int del_cnt, i;
	unsigned long flags;
	bool deleted_any = false, did_req_vid = false, more;

	if (!vpriv || !mac || !is_valid_ether_addr(mac))
		return false;
	vid12 &= 0x0fffU;

	do {
		del_cnt = 0U;
		more = false;
		spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
		for (i = 0U; i < NNP_FTTR_FDB_MAX; ++i) {
			if (!vpriv->fttr_fdb[i].active ||
			    !ether_addr_equal(vpriv->fttr_fdb[i].mac, mac))
				continue;
			if (!all_vids && vpriv->fttr_fdb[i].vid12 != vid12)
				continue;
			if (del_cnt >= ARRAY_SIZE(del_vids)) {
				more = true;
				break;
			}
			del_vids[del_cnt++] = vpriv->fttr_fdb[i].vid12;
			vpriv->fttr_fdb[i].active = false;
			vpriv->fttr_fdb[i].hw_installed = false;
			vpriv->fttr_fdb[i].dirty = false;
			vpriv->fttr_fdb[i].del_pending = false;
		}
		spin_unlock_irqrestore(&vpriv->fttr_fdb_lock, flags);

		if (vpriv->v2_drv && vpriv->v2_drv->fw_loaded) {
			for (i = 0U; i < del_cnt; ++i) {
				if (nnp_drv_fttr_node_del(vpriv->v2_drv, mac,
							  del_vids[i]) == 0)
					deleted_any = true;
				if (del_vids[i] != vid12)
					(void)nnp_l2_fdb_evict_mac_locked(
						vpriv, mac, del_vids[i]);
				else
					did_req_vid = true;
			}
		}
	} while (more);

	if (vpriv->v2_drv && vpriv->v2_drv->fw_loaded && !did_req_vid &&
	    nnp_drv_fttr_node_del(vpriv->v2_drv, mac, vid12) == 0)
		deleted_any = true;
	return deleted_any;
}

static void nnp_fttr_flush_onu_async(struct nnp_kmod_priv *vpriv, u8 onu_id)
{
	unsigned long flags;
	unsigned int i;
	bool need_sync = false;

	spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
	if (onu_id == 0xffU)
		memset(vpriv->fttr_onu_gem, 0, sizeof(vpriv->fttr_onu_gem));
	else if (onu_id < 32U)
		vpriv->fttr_onu_gem[onu_id] = 0U;
	for (i = 0U; i < NNP_FTTR_FDB_MAX; ++i) {
		if (!vpriv->fttr_fdb[i].active)
			continue;
		if (onu_id == 0xffU || vpriv->fttr_fdb[i].onu_id == onu_id) {
			vpriv->fttr_fdb[i].del_pending = true;
			vpriv->fttr_fdb[i].dirty = false;
			need_sync = true;
		}
	}
	spin_unlock_irqrestore(&vpriv->fttr_fdb_lock, flags);

	if (need_sync && vpriv->l2_fdb_wq)
		queue_work(vpriv->l2_fdb_wq, &vpriv->fttr_sync_work);
}

static void nnp_fttr_sync_work_fn(struct work_struct *work)
{
	struct nnp_kmod_priv *vpriv =
		container_of(work, struct nnp_kmod_priv, fttr_sync_work);
	DECLARE_BITMAP(recheck_slots, NNP_FTTR_FDB_MAX);
	unsigned int i;

	bitmap_zero(recheck_slots, NNP_FTTR_FDB_MAX);
	mutex_lock(&vpriv->base.datapath_lock);
	if (!vpriv->v2_drv || !vpriv->v2_drv->fw_loaded) {
		mutex_unlock(&vpriv->base.datapath_lock);
		return;
	}
	for (i = 0U; i < NNP_FTTR_FDB_MAX; ++i) {
		unsigned long flags;
		bool active, del_pending, dirty, hw_installed;
		u8 mac[ETH_ALEN];
		u16 vid12, gem16;
		u8 onu_id;

		spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
		active = vpriv->fttr_fdb[i].active;
		del_pending = vpriv->fttr_fdb[i].del_pending;
		dirty = vpriv->fttr_fdb[i].dirty;
		hw_installed = vpriv->fttr_fdb[i].hw_installed;
		memcpy(mac, vpriv->fttr_fdb[i].mac, ETH_ALEN);
		vid12 = vpriv->fttr_fdb[i].vid12;
		gem16 = vpriv->fttr_fdb[i].gem16;
		onu_id = vpriv->fttr_fdb[i].onu_id;
		spin_unlock_irqrestore(&vpriv->fttr_fdb_lock, flags);

		if (!active)
			continue;
		if (del_pending) {
			if (hw_installed)
				(void)nnp_drv_fttr_node_del(vpriv->v2_drv,
							    mac, vid12);
			nnp_l2_fdb_evict_mac_locked(vpriv, mac, vid12);
			spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
			if (vpriv->fttr_fdb[i].del_pending &&
			    ether_addr_equal(vpriv->fttr_fdb[i].mac, mac) &&
			    vpriv->fttr_fdb[i].vid12 == vid12) {
				vpriv->fttr_fdb[i].active = false;
				vpriv->fttr_fdb[i].hw_installed = false;
				vpriv->fttr_fdb[i].del_pending = false;
				vpriv->fttr_fdb[i].dirty = false;
			}
			spin_unlock_irqrestore(&vpriv->fttr_fdb_lock, flags);
			continue;
		}
		if (!dirty)
			continue;
		if (!READ_ONCE(vpriv->fttr_up_hw_active) ||
		    !nnp_fttr_onu_allowed(vpriv, onu_id)) {
			if (hw_installed) {
				(void)nnp_drv_fttr_node_del(vpriv->v2_drv,
							    mac, vid12);
				spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
				vpriv->fttr_fdb[i].hw_installed = false;
				vpriv->fttr_fdb[i].dirty = false;
				spin_unlock_irqrestore(&vpriv->fttr_fdb_lock,
						       flags);
			}
			continue;
		}
		{
			struct nnp_fttr_node_spec spec;
			int rc;

			memset(&spec, 0, sizeof(spec));
			memcpy(spec.node_mac, mac, ETH_ALEN);
			spec.vid12 = vid12;
			spec.gem16 = gem16;
			spec.expected_in_gem16 = gem16;
			spec.roam_gen4 = READ_ONCE(vpriv->fttr_roam_gen4);
			rc = nnp_drv_fttr_node_upsert(vpriv->v2_drv, &spec);
			if (rc == 0) {
				bool installed_now = false;

				spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
				if (vpriv->fttr_fdb[i].active &&
				    !vpriv->fttr_fdb[i].del_pending &&
				    ether_addr_equal(vpriv->fttr_fdb[i].mac, mac) &&
				    vpriv->fttr_fdb[i].vid12 == vid12 &&
				    vpriv->fttr_fdb[i].gem16 == gem16) {
					vpriv->fttr_fdb[i].hw_installed = true;
					vpriv->fttr_fdb[i].dirty = false;
					installed_now = true;
				}
				spin_unlock_irqrestore(&vpriv->fttr_fdb_lock,
						       flags);
				if (installed_now &&
				    !nnp_l2_fdb_shadow_has_port_locked(
					    vpriv, mac, vid12,
					    NNP_NNP_FTTR_UNI_PORT))
					set_bit(i, recheck_slots);
			}
		}
	}
	mutex_unlock(&vpriv->base.datapath_lock);
	nnp_fttr_restore_l2_fdb_slots(vpriv, recheck_slots);
}

static int nnp_fttr_up_hw_sync_locked(struct nnp_kmod_priv *vpriv)
{
	struct nnp_priv *priv = &vpriv->base;
	struct nnp_driver *drv = vpriv->v2_drv;
	struct net_device *fdev = READ_ONCE(priv->companion_fttr_ndev);
	bool want = READ_ONCE(vpriv->fttr_up_hw_req);
	u8 phys_port;
	int rc;

	if (!fdev || !drv || !drv->fw_loaded ||
	    !nnp_find_logical_table(&drv->manifest,
				    NNP_SDT13_FTTR_NODE_LOGICAL_ID)) {
		WRITE_ONCE(vpriv->fttr_up_hw_active, false);
		return want ? -EOPNOTSUPP : 0;
	}
	if (!(fdev->flags & IFF_UP)) {
		if (READ_ONCE(vpriv->fttr_up_hw_active)) {
			WRITE_ONCE(vpriv->fttr_up_hw_active, false);
			(void)nnp_drv_set_port_fttr_roam(
				drv, NNP_NNP_FTTR_UNI_PORT, false,
				vpriv->fttr_roam_gen4);
			(void)nnp_drv_set_port_fttr_companion(
				drv, NNP_NNP_FTTR_UNI_PORT, false, 0U);
			(void)nnp_drv_set_port_l2_bridge_enable(
				drv, NNP_NNP_FTTR_UNI_PORT, false);
			nnp_l2_fdb_flush_port_locked(vpriv,
						     NNP_NNP_FTTR_UNI_PORT);
		}
		return want ? -ENETDOWN : 0;
	}
	if (!want) {
		WRITE_ONCE(vpriv->fttr_up_hw_active, false);
		(void)nnp_drv_set_port_fttr_roam(drv, NNP_NNP_FTTR_UNI_PORT,
						 false, vpriv->fttr_roam_gen4);
		(void)nnp_drv_set_port_fttr_companion(
			drv, NNP_NNP_FTTR_UNI_PORT, false, 0U);
		(void)nnp_drv_set_port_l2_bridge_enable(
			drv, NNP_NNP_FTTR_UNI_PORT, false);
		nnp_l2_fdb_flush_port_locked(vpriv, NNP_NNP_FTTR_UNI_PORT);
		return 0;
	}

	phys_port = nnp_effective_comp_hw_port(priv);
	rc = nnp_drv_set_port_fttr_companion(drv, NNP_NNP_FTTR_UNI_PORT,
					     true, phys_port);
	if (rc != 0)
		return rc;
	rc = nnp_drv_set_port_fttr_roam(drv, NNP_NNP_FTTR_UNI_PORT,
					true, vpriv->fttr_roam_gen4);
	if (rc != 0) {
		(void)nnp_drv_set_port_fttr_companion(
			drv, NNP_NNP_FTTR_UNI_PORT, false, 0U);
		return rc;
	}
	/* Keep FTTR UNI 56 hardware hairpin at DROP_OR_ISOLATE (0): PPU
	 * same-port hit then punts to CPU Q0 with unambiguous FTR2 metadata on
	 * both ZX279132 and ZX279133 so fttr0 TX enforces per-ONU split-horizon
	 * (in_gem != dst_gem and peer-only broadcast fanout).
	 */
	(void)nnp_drv_set_port_hairpin_mode(
		drv, NNP_NNP_FTTR_UNI_PORT, NNP_NNP_HAIRPIN_DROP_OR_ISOLATE);
	WRITE_ONCE(vpriv->fttr_up_hw_active, true);
	nnp_kmod_sync_l2_bridge_ports_locked(vpriv);

	{
		unsigned long flags;
		unsigned int i;

		spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
		for (i = 0U; i < NNP_FTTR_FDB_MAX; ++i) {
			if (vpriv->fttr_fdb[i].active &&
			    !vpriv->fttr_fdb[i].del_pending)
				vpriv->fttr_fdb[i].dirty = true;
		}
		spin_unlock_irqrestore(&vpriv->fttr_fdb_lock, flags);
	}
	if (vpriv->l2_fdb_wq) {
		queue_work(vpriv->l2_fdb_wq, &vpriv->fttr_sync_work);
		queue_work(vpriv->l2_fdb_wq, &vpriv->l2_fdb_resync_work);
	}
	return 0;
}

static ssize_t fttr_up_hw_show(struct device *dev,
			       struct device_attribute *attr, char *buf)
{
	struct nnp_kmod_priv *vpriv = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%u\n",
			  READ_ONCE(vpriv->fttr_up_hw_req) ? 1U : 0U);
}

static ssize_t fttr_up_hw_store(struct device *dev,
				struct device_attribute *attr,
				const char *buf, size_t count)
{
	struct nnp_kmod_priv *vpriv = dev_get_drvdata(dev);
	bool val;
	int rc;

	rc = kstrtobool(buf, &val);
	if (rc)
		return rc;
	mutex_lock(&vpriv->base.datapath_lock);
	WRITE_ONCE(vpriv->fttr_up_hw_req, val);
	rc = nnp_fttr_up_hw_sync_locked(vpriv);
	mutex_unlock(&vpriv->base.datapath_lock);
	return rc ? rc : (ssize_t)count;
}
static DEVICE_ATTR_RW(fttr_up_hw);

static ssize_t fttr_up_hw_active_show(struct device *dev,
				      struct device_attribute *attr, char *buf)
{
	struct nnp_kmod_priv *vpriv = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%u\n",
			  READ_ONCE(vpriv->fttr_up_hw_active) ? 1U : 0U);
}
static DEVICE_ATTR_RO(fttr_up_hw_active);

static ssize_t fttr_hairpin_show(struct device *dev,
				 struct device_attribute *attr, char *buf)
{
	struct nnp_kmod_priv *vpriv = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%u\n",
			  READ_ONCE(vpriv->fttr_hairpin_en) ? 1U : 0U);
}

static ssize_t fttr_hairpin_store(struct device *dev,
				  struct device_attribute *attr,
				  const char *buf, size_t count)
{
	struct nnp_kmod_priv *vpriv = dev_get_drvdata(dev);
	bool val;
	int rc;

	rc = kstrtobool(buf, &val);
	if (rc)
		return rc;
	mutex_lock(&vpriv->base.datapath_lock);
	WRITE_ONCE(vpriv->fttr_hairpin_en, val);
	if (READ_ONCE(vpriv->fttr_up_hw_active) &&
	    vpriv->v2_drv && vpriv->v2_drv->fw_loaded)
		(void)nnp_drv_set_port_hairpin_mode(
			vpriv->v2_drv, NNP_NNP_FTTR_UNI_PORT,
			NNP_NNP_HAIRPIN_DROP_OR_ISOLATE);
	mutex_unlock(&vpriv->base.datapath_lock);
	return (ssize_t)count;
}
static DEVICE_ATTR_RW(fttr_hairpin);

static ssize_t fttr_onu_mask_show(struct device *dev,
				  struct device_attribute *attr, char *buf)
{
	struct nnp_kmod_priv *vpriv = dev_get_drvdata(dev);
	unsigned long flags;
	u32 fdb_mask = 0U;
	unsigned int i;

	spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
	for (i = 0U; i < NNP_FTTR_FDB_MAX; ++i) {
		if (vpriv->fttr_fdb[i].active &&
		    !vpriv->fttr_fdb[i].del_pending &&
		    vpriv->fttr_fdb[i].onu_id < 32U)
			fdb_mask |= BIT(vpriv->fttr_fdb[i].onu_id);
	}
	spin_unlock_irqrestore(&vpriv->fttr_fdb_lock, flags);
	return sysfs_emit(buf, "0x%08x\n",
			  READ_ONCE(vpriv->fttr_onu_mask) | fdb_mask);
}

static ssize_t fttr_onu_mask_store(struct device *dev,
				   struct device_attribute *attr,
				   const char *buf, size_t count)
{
	struct nnp_kmod_priv *vpriv = dev_get_drvdata(dev);
	u32 mask;
	unsigned long flags;
	unsigned int i;
	int rc;

	rc = kstrtou32(buf, 0, &mask);
	if (rc)
		return rc;
	WRITE_ONCE(vpriv->fttr_onu_mask, mask);
	WRITE_ONCE(vpriv->fttr_onu_mask_set, true);
	spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
	for (i = 0U; i < NNP_FTTR_FDB_MAX; ++i) {
		if (!vpriv->fttr_fdb[i].active ||
		    vpriv->fttr_fdb[i].del_pending)
			continue;
		vpriv->fttr_fdb[i].dirty = true;
	}
	spin_unlock_irqrestore(&vpriv->fttr_fdb_lock, flags);
	if (vpriv->l2_fdb_wq)
		queue_work(vpriv->l2_fdb_wq, &vpriv->fttr_sync_work);
	return (ssize_t)count;
}
static DEVICE_ATTR_RW(fttr_onu_mask);

static ssize_t fttr_flush_onu_store(struct device *dev,
				    struct device_attribute *attr,
				    const char *buf, size_t count)
{
	struct nnp_kmod_priv *vpriv = dev_get_drvdata(dev);
	u8 onu_id = 0xffU;

	if (sysfs_streq(buf, "all")) {
		onu_id = 0xffU;
	} else {
		int rc = kstrtou8(buf, 0, &onu_id);

		if (rc)
			return rc;
	}
	nnp_fttr_flush_onu_async(vpriv, onu_id);
	return (ssize_t)count;
}
static DEVICE_ATTR_WO(fttr_flush_onu);

static struct attribute *nnp_fttr_attrs[] = {
	&dev_attr_fttr_up_hw.attr,
	&dev_attr_fttr_up_hw_active.attr,
	&dev_attr_fttr_hairpin.attr,
	&dev_attr_fttr_onu_mask.attr,
	&dev_attr_fttr_flush_onu.attr,
	NULL,
};

static const struct attribute_group nnp_fttr_attr_group = {
	.attrs = nnp_fttr_attrs,
};

static ssize_t combo_media_show(struct device *dev,
				struct device_attribute *attr, char *buf)
{
	struct net_device *ndev = to_net_dev(dev);
	struct nnp_netdev_priv *np = netdev_priv(ndev);
	struct nnp_priv *priv = np->core;

	if (!priv || !np->is_primary_xmac || !priv->combo_capable)
		return -EOPNOTSUPP;
	return sysfs_emit(buf, "%s\n",
			  nnp_xmac_combo_media_name(READ_ONCE(priv->combo_media)));
}

static ssize_t combo_media_store(struct device *dev,
				 struct device_attribute *attr,
				 const char *buf, size_t count)
{
	struct net_device *ndev = to_net_dev(dev);
	struct nnp_netdev_priv *np = netdev_priv(ndev);
	struct nnp_priv *priv = np->core;
	u8 target;
	int ret;

	if (!priv || !np->is_primary_xmac || !priv->combo_capable)
		return -EOPNOTSUPP;
	if (sysfs_streq(buf, "sfp"))
		target = NNP_COMBO_MEDIA_SFP;
	else if (sysfs_streq(buf, "rj45"))
		target = NNP_COMBO_MEDIA_RJ45;
	else
		return -EINVAL;

	ret = nnp_xmac_set_combo_media(priv, target);
	return ret ? (ssize_t)ret : (ssize_t)count;
}
static DEVICE_ATTR_RW(combo_media);

static struct attribute *nnp_combo_attrs[] = {
	&dev_attr_combo_media.attr,
	NULL,
};

static const struct attribute_group nnp_combo_attr_group = {
	.attrs = nnp_combo_attrs,
};

u16 nnp_kmod_port_default_vid_get(const struct nnp_kmod_priv *vpriv,
				  u8 hw_port)
{
	if (!vpriv || hw_port >= NNP_SDT0_MAX_PORTS)
		return 0U;
	return READ_ONCE(vpriv->port_default_vid12[hw_port]) & 0x0fffU;
}

static bool nnp_owns_wired_lan_netdev_ex(const struct nnp_priv *priv,
					 const struct net_device *dev,
					 u8 *out_hw_port,
					 u16 *out_subif_vid)
{
	const struct net_device *real_dev;
	u16 vid;
	u32 i;

	if (out_subif_vid)
		*out_subif_vid = 0U;
	if (!priv || !dev)
		return false;
	if (dev == READ_ONCE(priv->primary_ndev)) {
		if (out_hw_port)
			*out_hw_port = priv->primary_hw_port ?
				       priv->primary_hw_port :
				       NNP_DEFAULT_PRIMARY_HW_PORT;
		return true;
	}
	if (priv->companion_port &&
	    dev == READ_ONCE(priv->companion_lan_ndev)) {
		if (out_hw_port)
			*out_hw_port = nnp_effective_comp_hw_port(priv);
		return true;
	}
	for (i = 0U; i < priv->ge_port_count; ++i) {
		if (priv->ge_ports[i].active && priv->ge_ports[i].ndev == dev) {
			if (out_hw_port)
				*out_hw_port = priv->ge_ports[i].hw_port;
			return true;
		}
	}
	if (!is_vlan_dev(dev) ||
	    vlan_dev_vlan_proto(dev) != htons(ETH_P_8021Q))
		return false;
	real_dev = vlan_dev_real_dev(dev);
	if (!real_dev || is_vlan_dev(real_dev))
		return false;
	if (priv->companion_port &&
	    real_dev == READ_ONCE(priv->companion_lan_ndev))
		return false;
	vid = vlan_dev_vlan_id(dev);
	if (vid == 0U || vid >= 0x0fffU)
		return false;
	if (real_dev == READ_ONCE(priv->primary_ndev)) {
		if (out_hw_port)
			*out_hw_port = priv->primary_hw_port ?
				       priv->primary_hw_port :
				       NNP_DEFAULT_PRIMARY_HW_PORT;
		if (out_subif_vid)
			*out_subif_vid = vid;
		return true;
	}
	for (i = 0U; i < priv->ge_port_count; ++i) {
		if (priv->ge_ports[i].active &&
		    priv->ge_ports[i].ndev == real_dev) {
			if (out_hw_port)
				*out_hw_port = priv->ge_ports[i].hw_port;
			if (out_subif_vid)
				*out_subif_vid = vid;
			return true;
		}
	}
	return false;
}

static bool nnp_is_pon_vlan_netdev(const struct nnp_priv *priv,
				   const struct net_device *dev,
				   u8 *out_hw_port,
				   u16 *out_pon_vid)
{
	const struct net_device *real_dev;
	const struct net_device *pon_ndev;
	u16 vid;

	if (out_pon_vid)
		*out_pon_vid = 0U;
	if (!priv || !dev || !priv->has_pon_port)
		return false;
	pon_ndev = READ_ONCE(priv->pon_ndev);
	if (!pon_ndev)
		return false;
	/* Only single-tag 802.1Q VLAN subinterfaces `pon.<vid>` (never bare `pon0` or QinQ). */
	if (!is_vlan_dev(dev) ||
	    vlan_dev_vlan_proto(dev) != htons(ETH_P_8021Q))
		return false;
	real_dev = vlan_dev_real_dev(dev);
	if (!real_dev || real_dev != pon_ndev || is_vlan_dev(real_dev))
		return false;
	vid = vlan_dev_vlan_id(dev);
	if (vid == 0U || vid >= 0x0fffU)
		return false;
	if (out_hw_port)
		*out_hw_port = priv->pon_hw_port;
	if (out_pon_vid)
		*out_pon_vid = vid;
	return true;
}

static bool nnp_owns_wired_lan_netdev(const struct nnp_priv *priv,
				      const struct net_device *dev,
				      u8 *out_hw_port)
{
	u16 subif_vid = 0U;

	return nnp_owns_wired_lan_netdev_ex(priv, dev, out_hw_port,
					    &subif_vid) &&
	       subif_vid == 0U;
}

static bool nnp_owns_netdev(const struct nnp_priv *priv,
			    const struct net_device *dev, u8 *out_hw_port)
{
	if (nnp_owns_wired_lan_netdev(priv, dev, out_hw_port))
		return true;
	if (priv->has_pon_port && dev == READ_ONCE(priv->pon_ndev)) {
		*out_hw_port = priv->pon_hw_port;
		return true;
	}
	return false;
}

struct nnp_l2_fdb_event {
	struct list_head node;
	bool is_add;
	bool any_port;
	bool push_comp_0703;
	bool is_pon;
	u8   dmac[6];
	u16  vid12;
	u16  br_raw_vid;
	u16  subif_vid;
	u8   hw_port;
	int  ifindex;
	int  br_ifindex;
};

static int nnp_l2b_h_find_by_br_vid_locked(const struct nnp_kmod_priv *vpriv,
					   int br_ifidx, u16 br_vid)
{
	unsigned int i;

	if (!vpriv || br_ifidx <= 0 || br_vid == 0U || br_vid >= 0x0fffU)
		return -1;
	for (i = 0U; i < NNP_L2B_H_MAX_VLANS; ++i) {
		if (vpriv->l2b_h_vlans[i].active &&
		    vpriv->l2b_h_vlans[i].br_ifindex == br_ifidx &&
		    vpriv->l2b_h_vlans[i].br_vid == br_vid)
			return (int)i;
	}
	return -1;
}

static bool nnp_l2b_h_is_pon_br_vid_lockless(const struct nnp_kmod_priv *vpriv,
					     int br_ifidx, u16 br_vid)
{
	unsigned int seq, i;
	bool hit;

	if (!vpriv || br_ifidx <= 0 || br_vid == 0U || br_vid >= 0x0fffU)
		return false;
	do {
		seq = read_seqbegin(&vpriv->l2b_h_snap_lock);
		hit = false;
		for (i = 0U; i < NNP_L2B_H_MAX_VLANS; ++i) {
			if (vpriv->l2b_h_vlans[i].active &&
			    vpriv->l2b_h_vlans[i].br_ifindex == br_ifidx &&
			    vpriv->l2b_h_vlans[i].br_vid == br_vid) {
				hit = true;
				break;
			}
		}
	} while (read_seqretry(&vpriv->l2b_h_snap_lock, seq));
	return hit;
}

static int nnp_l2_bridge_find_locked(const struct nnp_kmod_priv *vpriv,
				     int br_ifidx)
{
	unsigned int i;

	if (!vpriv || br_ifidx <= 0)
		return -1;
	for (i = 0U; i < NNP_MAX_L2_BRIDGES; ++i) {
		if (vpriv->l2_bridges[i].active &&
		    vpriv->l2_bridges[i].br_ifindex == br_ifidx)
			return (int)i;
	}
	return -1;
}

static bool nnp_l2_bridge_is_active_lockless(const struct nnp_kmod_priv *vpriv,
					     int br_ifidx)
{
	unsigned int i;

	if (!vpriv || br_ifidx <= 0)
		return false;
	for (i = 0U; i < NNP_MAX_L2_BRIDGES; ++i) {
		if (READ_ONCE(vpriv->l2_bridges[i].active) &&
		    READ_ONCE(vpriv->l2_bridges[i].br_ifindex) == br_ifidx)
			return true;
	}
	return false;
}

static bool nnp_l2_bridge_any_active_lockless(const struct nnp_kmod_priv *vpriv)
{
	unsigned int i;

	if (!vpriv)
		return false;
	for (i = 0U; i < NNP_MAX_L2_BRIDGES; ++i) {
		if (READ_ONCE(vpriv->l2_bridges[i].active))
			return true;
	}
	return false;
}

/* SDT 1 keys contain only effective VID and MAC. Check both kinds of live
 * entries before publishing a new bridge and when learning on an existing one.
 */
static bool nnp_l2_shadow_vid_busy_locked(const struct nnp_kmod_priv *vpriv,
					  int br_ifidx, u16 vid12)
{
	unsigned int i;

	for (i = 0U; i < ARRAY_SIZE(vpriv->l2_fdb_shadow); ++i) {
		if (vpriv->l2_fdb_shadow[i].active &&
		    vpriv->l2_fdb_shadow[i].vid12 == vid12 &&
		    vpriv->l2_fdb_shadow[i].br_ifindex != br_ifidx)
			return true;
	}
	for (i = 0U; i < ARRAY_SIZE(vpriv->mdb_shadow); ++i) {
		if (vpriv->mdb_shadow[i].active &&
		    vpriv->mdb_shadow[i].vid12 == vid12 &&
		    vpriv->mdb_shadow[i].br_ifindex != br_ifidx)
			return true;
	}
	return false;
}

static bool nnp_l2_bridge_vid_allowed_locked(const struct nnp_kmod_priv *vpriv,
					     int br_ifidx, u16 vid12)
{
	int bslot;
	u16 sink_vid;
	unsigned int i;

	bslot = nnp_l2_bridge_find_locked(vpriv, br_ifidx);
	if (bslot < 0)
		return false;
	vid12 &= 0x0fffU;
	if (vid12 == 0U)
		return vpriv->l2_bridges[bslot].is_primary;
	sink_vid = READ_ONCE(vpriv->l2_subif_sink_vid12);
	if (sink_vid != 0U && vid12 == sink_vid)
		return false;
	for (i = 0U; i < NNP_MAX_L2_BRIDGES; ++i) {
		if (!vpriv->l2_bridges[i].active ||
		    vpriv->l2_bridges[i].br_ifindex == br_ifidx)
			continue;
		if (vpriv->l2_bridges[i].untagged_vid12 == vid12)
			return false;
		if (vpriv->l2_bridges[i].is_pon_br &&
		    (vpriv->l2_bridges[i].pon_vid12 == vid12 ||
		     (vpriv->l2_bridges[i].pon_mcast_vid12 != 0U &&
		      vpriv->l2_bridges[i].pon_mcast_vid12 == vid12) ||
		     (vpriv->l2_bridges[i].lan_subif_vid12 != 0U &&
		      vpriv->l2_bridges[i].lan_subif_vid12 == vid12)))
			return false;
	}
	if (!vpriv->l2_bridges[bslot].is_primary) {
		for (i = 0U; i < NNP_L2B_H_MAX_VLANS; ++i) {
			if (!vpriv->l2b_h_vlans[i].active)
				continue;
			if (vpriv->l2b_h_vlans[i].pon_vid == vid12 ||
			    vpriv->l2b_h_vlans[i].lan_key_vid == vid12)
				return false;
		}
	}
	return !nnp_l2_shadow_vid_busy_locked(vpriv, br_ifidx, vid12);
}

static int nnp_kmod_find_primary_br_rcu(const struct nnp_kmod_priv *vpriv)
{
	const struct nnp_priv *priv = &vpriv->base;
	struct net_device *ndev, *br;
	u32 i;

	ndev = READ_ONCE(priv->primary_ndev);
	if (ndev && netif_is_bridge_port(ndev)) {
		br = netdev_master_upper_dev_get_rcu(ndev);
		if (br && netif_is_bridge_master(br))
			return br->ifindex;
	}
	if (priv->companion_port) {
		ndev = READ_ONCE(priv->companion_lan_ndev);
		if (ndev && netif_is_bridge_port(ndev)) {
			br = netdev_master_upper_dev_get_rcu(ndev);
			if (br && netif_is_bridge_master(br))
				return br->ifindex;
		}
	}
	for (i = 0U; i < priv->ge_port_count; ++i) {
		if (!priv->ge_ports[i].active || !priv->ge_ports[i].ndev)
			continue;
		ndev = priv->ge_ports[i].ndev;
		if (netif_is_bridge_port(ndev)) {
			br = netdev_master_upper_dev_get_rcu(ndev);
			if (br && netif_is_bridge_master(br))
				return br->ifindex;
		}
	}
	return 0;
}

static bool nnp_kmod_br_has_wired_lan_rcu(const struct nnp_kmod_priv *vpriv,
					  int br_ifidx)
{
	const struct nnp_priv *priv = &vpriv->base;
	struct net_device *ndev, *br;
	u32 i;

	if (br_ifidx <= 0)
		return false;
	br = dev_get_by_index_rcu(&init_net, br_ifidx);
	if (!br || !netif_is_bridge_master(br))
		return false;
	ndev = READ_ONCE(priv->primary_ndev);
	if (ndev && netif_is_bridge_port(ndev) &&
	    netdev_master_upper_dev_get_rcu(ndev) == br)
		return true;
	if (priv->companion_port) {
		ndev = READ_ONCE(priv->companion_lan_ndev);
		if (ndev && netif_is_bridge_port(ndev) &&
		    netdev_master_upper_dev_get_rcu(ndev) == br)
			return true;
	}
	for (i = 0U; i < priv->ge_port_count; ++i) {
		if (!priv->ge_ports[i].active || !priv->ge_ports[i].ndev)
			continue;
		ndev = priv->ge_ports[i].ndev;
		if (netif_is_bridge_port(ndev) &&
		    netdev_master_upper_dev_get_rcu(ndev) == br)
			return true;
	}
	return false;
}

/* Caller holds `vpriv->base.datapath_lock` */
static void nnp_l2_fdb_clear_slot_locked(struct nnp_kmod_priv *vpriv,
					 unsigned int idx)
{
	if (idx >= ARRAY_SIZE(vpriv->l2_fdb_shadow))
		return;
	if (vpriv->l2_fdb_shadow[idx].has_stat) {
		nnp_ft_stat_slot_free_locked(vpriv,
					     vpriv->l2_fdb_shadow[idx].stat_id);
		vpriv->l2_fdb_shadow[idx].has_stat = false;
	}
	vpriv->l2_fdb_shadow[idx].ext_learned = false;
	vpriv->l2_fdb_shadow[idx].flush_failures = 0U;
	vpriv->l2_fdb_shadow[idx].last_active_jiffies = 0UL;
	vpriv->l2_fdb_shadow[idx].br_ifindex = 0;
	vpriv->l2_fdb_shadow[idx].br_raw_vid = 0U;
	vpriv->l2_fdb_shadow[idx].active = false;
}

/* SDT1 may still own both the destination and its SE_STAT slot on a
 * failed hardware write. Try once now and at most once on each of the
 * next three age ticks. A later explicit flush can still retire the row.
 */
#define NNP_L2_FLUSH_ATTEMPTS 4U

static bool nnp_l2_drop_key_locked(struct nnp_kmod_priv *vpriv,
				   const u8 *mac, u16 vid12, bool mc2uc,
				   u8 *failures)
{
	struct nnp_l2_fdb_spec spec = {};
	int rc = 0;

	if (vpriv->v2_drv->fw_loaded) {
		memcpy(spec.dmac, mac, 6U);
		spec.vid12 = vid12;
		spec.is_mc2uc = mc2uc;
		rc = nnp_drv_l2_fdb_del(vpriv->v2_drv, &spec);
	}
	if (rc && rc != -ENOENT) {
		if (*failures < NNP_L2_FLUSH_ATTEMPTS)
			(*failures)++;
		vpriv->l2_flush_pending = true;
		return false;
	}
	*failures = 0U;
	return true;
}

static bool nnp_l2_fdb_drop_slot_locked(struct nnp_kmod_priv *vpriv,
					unsigned int i)
{
	if (!nnp_l2_drop_key_locked(vpriv, vpriv->l2_fdb_shadow[i].dmac,
				    vpriv->l2_fdb_shadow[i].vid12, false,
				    &vpriv->l2_fdb_shadow[i].flush_failures))
		return false;
	nnp_l2_fdb_clear_slot_locked(vpriv, i);
	return true;
}

static bool nnp_l2_mdb_drop_slot_locked(struct nnp_kmod_priv *vpriv,
					unsigned int i)
{
	if (!nnp_l2_drop_key_locked(vpriv, vpriv->mdb_shadow[i].addr,
				    vpriv->mdb_shadow[i].vid12, true,
				    &vpriv->mdb_shadow[i].flush_failures))
		return false;
	/* CPU replication still needs the current subscriber set. */
	if (!vpriv->mdb_shadow[i].port_mask &&
	    !memchr_inv(vpriv->mdb_shadow[i].non_wired_ifidx, 0,
			sizeof(vpriv->mdb_shadow[i].non_wired_ifidx))) {
		vpriv->mdb_shadow[i].active = false;
		vpriv->mdb_shadow[i].br_ifindex = 0;
	}
	return true;
}

static void nnp_l2_fdb_flush_domain_locked(struct nnp_kmod_priv *vpriv,
					   int br_ifidx)
{
	unsigned int i;

	if (!vpriv || !vpriv->v2_drv)
		return;
	for (i = 0U; i < ARRAY_SIZE(vpriv->l2_fdb_shadow); ++i) {
		if (vpriv->l2_fdb_shadow[i].active &&
		    (!br_ifidx || vpriv->l2_fdb_shadow[i].br_ifindex == br_ifidx))
			nnp_l2_fdb_drop_slot_locked(vpriv, i);
	}
	for (i = 0U; i < ARRAY_SIZE(vpriv->mdb_shadow); ++i) {
		if (!vpriv->mdb_shadow[i].active ||
		    (br_ifidx && vpriv->mdb_shadow[i].br_ifindex != br_ifidx))
			continue;
		/* The old members have left. Keep only the key until deletion. */
		vpriv->mdb_shadow[i].port_mask = 0ULL;
		memset(vpriv->mdb_shadow[i].non_wired_ifidx, 0,
		       sizeof(vpriv->mdb_shadow[i].non_wired_ifidx));
		nnp_l2_mdb_drop_slot_locked(vpriv, i);
	}
}

static void nnp_l2_fdb_flush_all_locked(struct nnp_kmod_priv *vpriv)
{
	nnp_l2_fdb_flush_domain_locked(vpriv, 0);
}

static void nnp_l2_fdb_flush_bridge_locked(struct nnp_kmod_priv *vpriv,
					   int br_ifidx)
{
	if (br_ifidx > 0)
		nnp_l2_fdb_flush_domain_locked(vpriv, br_ifidx);
}

static void nnp_l2_fdb_flush_ifindex_locked(struct nnp_kmod_priv *vpriv,
					    int ifindex)
{
	unsigned int i;

	if (!vpriv || !vpriv->v2_drv || ifindex <= 0)
		return;
	for (i = 0U; i < ARRAY_SIZE(vpriv->l2_fdb_shadow); ++i) {
		if (vpriv->l2_fdb_shadow[i].active &&
		    vpriv->l2_fdb_shadow[i].ifindex == ifindex)
			nnp_l2_fdb_drop_slot_locked(vpriv, i);
	}
}

/* The age worker is the only automatic retry source. Never reschedule
 * the resync worker from itself on a persistent I/O failure.
 */
static bool nnp_l2_retry_flushes_locked(struct nnp_kmod_priv *vpriv)
{
	bool retired = false;
	unsigned int i;

	if (!vpriv->l2_flush_pending)
		return false;
	vpriv->l2_flush_pending = false;
	for (i = 0U; i < ARRAY_SIZE(vpriv->l2_fdb_shadow); ++i) {
		u8 failures = vpriv->l2_fdb_shadow[i].flush_failures;

		if (!vpriv->l2_fdb_shadow[i].active || !failures)
			continue;
		if (failures >= NNP_L2_FLUSH_ATTEMPTS)
			vpriv->l2_flush_pending = true;
		else if (nnp_l2_fdb_drop_slot_locked(vpriv, i))
			retired = true;
	}
	for (i = 0U; i < ARRAY_SIZE(vpriv->mdb_shadow); ++i) {
		u8 failures = vpriv->mdb_shadow[i].flush_failures;

		if (!vpriv->mdb_shadow[i].active || !failures)
			continue;
		if (failures >= NNP_L2_FLUSH_ATTEMPTS)
			vpriv->l2_flush_pending = true;
		else if (nnp_l2_mdb_drop_slot_locked(vpriv, i))
			retired = true;
	}
	/* A replacement ADD or an explicit DEL can also release a key. */
	return retired || !vpriv->l2_flush_pending;
}

/*
 * Seed `SDT 15` (`FakeIpRssEram`, 64 buckets) through `nnp_drv_fakeip_rss_set()`
 * so driver shadow/dirty state stays 100% coherent with hardware ERAM, and
 * spread buckets across dedicated collision-free queues in BOTH silicon-proven
 * CPU RX NAPI groups (`Q12/Q13` on CPU0 Group 0, `Q6/Q7` on CPU1 Group 1;
 * completely avoiding `Q0` control, `Q1` hairpin, `Q2` mcast, `Q3` MTU,
 * `Q4` WOE BA warmup + FTTR roam, `Q5` IGMP/PROBE-08, `Q11` WOE RX, `Q15` LP).
 * Because `s2_tnl_rss_slow_cold` never loads `SDT 15 w1` or sets
 * `V2_CTX1_SPR[30]`, FakeIP's `0x46414b00|bkt` tag in `w1` never pollutes
 * WireGuard/ESP/GRE/IPIP/4in6 slow-path punts while FakeIP punts gain
 * multi-core NAPI scaling automatically.
 * Caller holds `vpriv->base.datapath_lock`.
 */
static void nnp_kmod_seed_tnl_rss_locked(struct nnp_kmod_priv *vpriv)
{
	static const u8 qs_1core[] = { 12U };
	static const u8 qs_2core[] = { 12U, 6U };
	static const u8 qs_4core[] = { 12U, 6U, 13U, 7U };
	const u8 *qs;
	unsigned int nq;
	struct nnp_driver *drv;
	unsigned int ncpus = num_online_cpus();
	unsigned int bkt;
	u32 i;

	if (!vpriv || !vpriv->v2_drv || !vpriv->v2_drv->fw_loaded ||
	    vpriv->v2_drv->is_probe_mode)
		return;
	drv = vpriv->v2_drv;
	if (!vpriv->local_napi_enabled || ncpus <= 1U) {
		qs = qs_1core;
		nq = ARRAY_SIZE(qs_1core);
	} else if (ncpus <= 2U) {
		qs = qs_2core;
		nq = ARRAY_SIZE(qs_2core);
	} else {
		qs = qs_4core;
		nq = ARRAY_SIZE(qs_4core);
	}

	if (drv->fakeip_rss_configured == 0U &&
	    (drv->manifest.hdr.supported_feature_mask &
	     NNP_FEAT_TUN_FAKEIP) != 0U) {
		for (bkt = 0U; bkt < 64U; ++bkt) {
			struct nnp_fakeip_rss_spec spec = {
				.rss_bucket6 = (u8)bkt,
				.enabled = true,
				.cpu_qid4 = qs[bkt % nq],
				.punt_tag32 = 0U,
			};

			if (nnp_drv_fakeip_rss_set(drv, &spec) != 0)
				break;
		}
	}
	if (vpriv->base.primary_ndev) {
		u8 hp = vpriv->base.primary_hw_port ?
			vpriv->base.primary_hw_port :
			NNP_DEFAULT_PRIMARY_HW_PORT;
		(void)nnp_drv_set_port_tnl_rss_enable(drv, hp, true);
	}
	for (i = 0U; i < vpriv->base.ge_port_count; ++i) {
		if (vpriv->base.ge_ports[i].active)
			(void)nnp_drv_set_port_tnl_rss_enable(
				drv, vpriv->base.ge_ports[i].hw_port, true);
	}
	if (vpriv->base.has_pon_port)
		(void)nnp_drv_set_port_tnl_rss_enable(
			drv, vpriv->base.pon_hw_port, true);
}

static int nnp_l2_br_snap_find(const struct nnp_kmod_priv *vpriv,
			       bool use_new, int br_ifidx)
{
	unsigned int i;

	if (br_ifidx <= 0)
		return -1;
	for (i = 0U; i < NNP_MAX_L2_BRIDGES; ++i) {
		if (use_new) {
			if (vpriv->l2_sync_new[i].active &&
			    vpriv->l2_sync_new[i].br_ifindex == br_ifidx)
				return (int)i;
		} else {
			if (vpriv->l2_sync_old[i].active &&
			    vpriv->l2_sync_old[i].br_ifindex == br_ifidx)
				return (int)i;
		}
	}
	return -1;
}

static bool nnp_l2_vid_retiring_locked(const struct nnp_kmod_priv *vpriv,
				       u16 vid12)
{
	unsigned int i;

	for (i = 0U; i < ARRAY_SIZE(vpriv->l2_fdb_shadow); ++i) {
		if (vpriv->l2_fdb_shadow[i].active &&
		    vpriv->l2_fdb_shadow[i].flush_failures &&
		    vpriv->l2_fdb_shadow[i].vid12 == vid12)
			return true;
	}
	for (i = 0U; i < ARRAY_SIZE(vpriv->mdb_shadow); ++i) {
		if (vpriv->mdb_shadow[i].active &&
		    vpriv->mdb_shadow[i].flush_failures &&
		    vpriv->mdb_shadow[i].vid12 == vid12)
			return true;
	}
	return false;
}

/* A VID that looked free during selection may still have an SDT1 owner
 * after the old bridge was flushed. Keep unchanged assignments, including
 * their ability to replace a failed key, but do not give it to a new one.
 */
static void nnp_l2_defer_retiring_vids_locked(struct nnp_kmod_priv *vpriv,
					      unsigned int cand_cnt,
					      u16 *sink, u64 *subif_mask)
{
	bool defer_sink = *sink && nnp_l2_vid_retiring_locked(vpriv, *sink);
	unsigned int i;

	if (defer_sink)
		*sink = 0U;
	for (i = 0U; i < NNP_MAX_L2_BRIDGES; ++i) {
		int oi;

		if (!vpriv->l2_sync_new[i].active)
			continue;
		oi = nnp_l2_br_snap_find(vpriv, false,
					 vpriv->l2_sync_new[i].br_ifindex);
		if (oi >= 0 && vpriv->l2_sync_old[oi].untagged_vid12 ==
			       vpriv->l2_sync_new[i].untagged_vid12 &&
		    vpriv->l2_sync_old[oi].subif_only ==
			    vpriv->l2_sync_new[i].subif_only)
			continue;
		if ((defer_sink && vpriv->l2_sync_new[i].subif_only) ||
		    nnp_l2_vid_retiring_locked(vpriv,
					       vpriv->l2_sync_new[i].untagged_vid12))
			vpriv->l2_sync_new[i].active = false;
	}
	/* Several Type B bridges may share a parent. */
	*subif_mask = 0ULL;
	for (i = 0U; i < cand_cnt; ++i) {
		int ni = nnp_l2_br_snap_find(vpriv, true,
					       vpriv->l2_sync_cands[i].br_ifindex);

		if (ni >= 0 && vpriv->l2_sync_new[ni].subif_only)
			*subif_mask |= vpriv->l2_sync_cands[i].subif_hp_mask;
	}
}

static bool nnp_l2_br_new_vid_used(const struct nnp_kmod_priv *vpriv, u16 vid12)
{
	unsigned int i;

	for (i = 0U; i < NNP_MAX_L2_BRIDGES; ++i) {
		if (!vpriv->l2_sync_new[i].active)
			continue;
		if (vpriv->l2_sync_new[i].untagged_vid12 == vid12)
			return true;
		if (vpriv->l2_sync_new[i].is_pon_br &&
		    (vpriv->l2_sync_new[i].pon_vid12 == vid12 ||
		     (vpriv->l2_sync_new[i].pon_mcast_vid12 != 0U &&
		      vpriv->l2_sync_new[i].pon_mcast_vid12 == vid12) ||
		     (vpriv->l2_sync_new[i].lan_subif_vid12 != 0U &&
		      vpriv->l2_sync_new[i].lan_subif_vid12 == vid12)))
			return true;
	}
	return false;
}

/* Fresh pseudo-VIDs and the no-FDB sink must avoid every live key.
 * Collect the occupied range once, outside the allocation loops.
 */
static u16 nnp_l2_shadow_pseudo_vid_mask_locked(const struct nnp_kmod_priv *vpriv)
{
	unsigned int i;
	u16 mask = 0U, vid;

	for (i = 0U; i < ARRAY_SIZE(vpriv->l2_fdb_shadow); ++i) {
		if (!vpriv->l2_fdb_shadow[i].active)
			continue;
		vid = vpriv->l2_fdb_shadow[i].vid12;
		if (vid >= NNP_L2_PSEUDO_VID_MIN && vid <= NNP_L2_PSEUDO_VID_TOP)
			mask |= (u16)(1U << (vid - NNP_L2_PSEUDO_VID_MIN));
	}
	for (i = 0U; i < ARRAY_SIZE(vpriv->mdb_shadow); ++i) {
		if (!vpriv->mdb_shadow[i].active)
			continue;
		vid = vpriv->mdb_shadow[i].vid12;
		if (vid >= NNP_L2_PSEUDO_VID_MIN && vid <= NNP_L2_PSEUDO_VID_TOP)
			mask |= (u16)(1U << (vid - NNP_L2_PSEUDO_VID_MIN));
	}
	return mask;
}

struct nnp_l2_port_updates {
	u64 changed_port_mask;
	u64 retry_port_mask;
};

/* Commit the L2 mode and its ingress VID as one SDT0 row. */
static void nnp_kmod_apply_l2_port_locked(struct nnp_kmod_priv *vpriv, u8 hp,
					 bool enable, bool comp_lan_0703,
					 bool strict_untagged,
					 u16 want_vid,
					 struct nnp_l2_port_updates *ports)
{
	struct nnp_driver *drv = vpriv->v2_drv;
	u16 prev_vid;
	u8 prev_strict;
	bool retry;
	int rc, disable_rc;

	if (hp >= NNP_SDT0_MAX_PORTS)
		return;
	prev_vid = READ_ONCE(vpriv->port_default_vid12[hp]);
	prev_strict = READ_ONCE(vpriv->port_strict_untagged[hp]);
	retry = (vpriv->l2_port_retry & BIT_ULL(hp)) != 0ULL;
	rc = nnp_drv_set_port_l2_config_ex(drv, hp, enable, comp_lan_0703,
					   strict_untagged, want_vid, retry);
	if (!rc) {
		WRITE_ONCE(vpriv->port_default_vid12[hp], want_vid);
		WRITE_ONCE(vpriv->port_strict_untagged[hp],
			   strict_untagged ? 1U : 0U);
		if (prev_vid != want_vid ||
		    prev_strict != (strict_untagged ? 1U : 0U))
			ports->changed_port_mask |= BIT_ULL(hp);
		return;
	}
	if (rc == -EINVAL || rc == -EOPNOTSUPP)
		return;

	/* A failed readback can leave the hardware ahead of the shadow.
	 * Force a disabled row even if it matches the last confirmed one.
	 */
	disable_rc = nnp_drv_set_port_l2_config_ex(drv, hp, false, false,
						   false, 0U, true);
	if (!disable_rc) {
		WRITE_ONCE(vpriv->port_default_vid12[hp], 0U);
		WRITE_ONCE(vpriv->port_strict_untagged[hp], 0U);
	}
	ports->changed_port_mask |= BIT_ULL(hp);
	ports->retry_port_mask |= BIT_ULL(hp);
	dev_warn_ratelimited(vpriv->base.dev,
			     "SDT0 port %u bridge update failed (%d), disable returned %d\n",
			     hp, rc, disable_rc);
}

static void nnp_l2b_h_mcast_flush_locked(struct nnp_kmod_priv *vpriv)
{
	unsigned int i;

	if (!vpriv || !vpriv->v2_drv)
		return;
	for (i = 0U; i < NNP_L2B_H_MCAST_MAX; ++i) {
		struct nnp_l2_fdb_spec spec;

		if (!vpriv->l2b_h_mcast[i].active)
			continue;
		memset(&spec, 0, sizeof(spec));
		memcpy(spec.dmac, vpriv->l2b_h_mcast[i].dmac, 6U);
		spec.vid12 = vpriv->l2b_h_mcast[i].pon_vid;
		spec.is_mc2uc = true;
		(void)nnp_drv_l2_fdb_del(vpriv->v2_drv, &spec);
		memset(&vpriv->l2b_h_mcast[i], 0, sizeof(vpriv->l2b_h_mcast[i]));
	}
}

struct nnp_l2b_h_igmp_ev {
	struct list_head node;
	bool is_join;
	int  br_ifindex;
	u16  br_vid;
	u16  pon_vid;
	u8   dst_hw_port;
	bool dst_untagged;
	u8   dmac[6];
};

static void nnp_l2b_h_igmp_enqueue(struct nnp_kmod_priv *vpriv,
				   bool is_join, int br_ifindex,
				   u16 br_vid, u16 pon_vid,
				   u8 dst_hw_port, bool dst_untagged,
				   u32 grp_h)
{
	struct nnp_l2b_h_igmp_ev *ev;
	unsigned long flags;

	/* Only IPv4 multicast 224.0.0.0/4 excluding link-local 224.0.0.0/24 */
	if ((grp_h & 0xf0000000U) != 0xe0000000U ||
	    (grp_h & 0xffffff00U) == 0xe0000000U)
		return;

	ev = kzalloc(sizeof(*ev), GFP_ATOMIC);
	if (!ev)
		return;
	ev->is_join = is_join;
	ev->br_ifindex = br_ifindex;
	ev->br_vid = br_vid;
	ev->pon_vid = pon_vid;
	ev->dst_hw_port = dst_hw_port;
	ev->dst_untagged = dst_untagged;
	ev->dmac[0] = 0x01U;
	ev->dmac[1] = 0x00U;
	ev->dmac[2] = 0x5eU;
	ev->dmac[3] = (u8)((grp_h >> 16) & 0x7fU);
	ev->dmac[4] = (u8)((grp_h >> 8) & 0xffU);
	ev->dmac[5] = (u8)(grp_h & 0xffU);

	spin_lock_irqsave(&vpriv->l2b_h_igmp_lock, flags);
	if (vpriv->l2b_h_igmp_q_len >= 64U) {
		spin_unlock_irqrestore(&vpriv->l2b_h_igmp_lock, flags);
		kfree(ev);
		return;
	}
	list_add_tail(&ev->node, &vpriv->l2b_h_igmp_q);
	vpriv->l2b_h_igmp_q_len++;
	spin_unlock_irqrestore(&vpriv->l2b_h_igmp_lock, flags);

	spin_lock_irqsave(&vpriv->l2_fdb_q_lock, flags);
	if (vpriv->l2_fdb_wq)
		queue_work(vpriv->l2_fdb_wq, &vpriv->l2b_h_igmp_work);
	spin_unlock_irqrestore(&vpriv->l2_fdb_q_lock, flags);
}

static void nnp_l2b_h_q5_igmp_tap(struct nnp_kmod_priv *vpriv,
				  struct net_device *rx_dev,
				  const struct sk_buff *skb)
{
	const u8 *data;
	unsigned int len, l2_len = ETH_HLEN, ihl, off, seq, i;
	u16 eth_type, tag_vid = 0U;
	bool has_tag = false;
	bool matched = false;
	int br_ifidx = 0;
	u16 br_vid = 0U, pon_vid = 0U;
	u8 sole_hp = 0U;
	bool sole_untag = false;
	u8 igmp_type;

	if (!vpriv || !rx_dev || !skb || !READ_ONCE(vpriv->pon_l2b_enabled))
		return;
	len = skb->len;
	if (len < ETH_HLEN + 20U + 8U)
		return;
	data = skb->data;
	eth_type = get_unaligned_be16(data + 12U);
	if (eth_type == ETH_P_8021Q) {
		if (len < ETH_HLEN + 4U + 20U + 8U)
			return;
		tag_vid = get_unaligned_be16(data + 14U) & 0x0fffU;
		eth_type = get_unaligned_be16(data + 16U);
		l2_len += 4U;
		has_tag = true;
	}
	if (eth_type != ETH_P_IP)
		return;
	if ((data[l2_len] >> 4) != 4U)
		return;
	ihl = (unsigned int)(data[l2_len] & 0x0fU) * 4U;
	if (ihl < 20U || l2_len + ihl + 8U > len)
		return;
	if (data[l2_len + 9U] != IPPROTO_IGMP)
		return;

	/* Lockless match against active `l2b_h` sole-LAN VLAN entries */
	do {
		seq = read_seqbegin(&vpriv->l2b_h_snap_lock);
		matched = false;
		for (i = 0U; i < NNP_L2B_H_MAX_VLANS; ++i) {
			if (!vpriv->l2b_h_vlans[i].active ||
			    vpriv->l2b_h_vlans[i].sole_lan_ifindex !=
			    rx_dev->ifindex)
				continue;
			if (!has_tag && !vpriv->l2b_h_vlans[i].sole_lan_untagged)
				continue;
			if (has_tag &&
			    (vpriv->l2b_h_vlans[i].sole_lan_untagged ||
			     vpriv->l2b_h_vlans[i].br_vid != tag_vid))
				continue;
			/* Prefer RX-only multicast `pon.<mcast_vid>` on same `br_vid` */
			if (!matched || vpriv->l2b_h_vlans[i].rx_only) {
				br_ifidx = vpriv->l2b_h_vlans[i].br_ifindex;
				br_vid = vpriv->l2b_h_vlans[i].br_vid;
				pon_vid = vpriv->l2b_h_vlans[i].pon_vid;
				sole_hp = vpriv->l2b_h_vlans[i].sole_lan_hp;
				sole_untag = vpriv->l2b_h_vlans[i].sole_lan_untagged;
				matched = true;
			}
		}
	} while (read_seqretry(&vpriv->l2b_h_snap_lock, seq));

	if (!matched)
		return;

	off = l2_len + ihl;
	igmp_type = data[off];
	if (igmp_type == 0x12U || igmp_type == 0x16U || igmp_type == 0x17U) {
		u32 grp_h = get_unaligned_be32(data + off + 4U);

		nnp_l2b_h_igmp_enqueue(vpriv, igmp_type != 0x17U, br_ifidx,
				       br_vid, pon_vid, sole_hp, sole_untag,
				       grp_h);
	} else if (igmp_type == 0x22U) {
		u16 nrec = get_unaligned_be16(data + off + 6U);
		unsigned int roff = off + 8U;
		u16 r;

		if (nrec > 8U)
			nrec = 8U;
		for (r = 0U; r < nrec && roff + 8U <= len; ++r) {
			u8 rtype = data[roff];
			u8 auxw = data[roff + 1U];
			u16 nsrc = get_unaligned_be16(data + roff + 2U);
			u32 grp_h = get_unaligned_be32(data + roff + 4U);
			unsigned int rec_len = 8U + (unsigned int)nsrc * 4U +
					       (unsigned int)auxw * 4U;

			if (roff + rec_len > len)
				break;
			if ((rtype == 1U || rtype == 3U) && nsrc == 0U) {
				nnp_l2b_h_igmp_enqueue(vpriv, false, br_ifidx,
						       br_vid, pon_vid, sole_hp,
						       sole_untag, grp_h);
			} else if (rtype == 2U || rtype == 4U ||
				   ((rtype == 1U || rtype == 3U || rtype == 5U) &&
				    nsrc > 0U)) {
				nnp_l2b_h_igmp_enqueue(vpriv, true, br_ifidx,
						       br_vid, pon_vid, sole_hp,
						       sole_untag, grp_h);
			}
			roff += rec_len;
		}
	}
}

static void nnp_l2b_h_igmp_work_fn(struct work_struct *work)
{
	struct nnp_kmod_priv *vpriv =
		container_of(work, struct nnp_kmod_priv, l2b_h_igmp_work);
	LIST_HEAD(batch);
	struct nnp_l2b_h_igmp_ev *ev, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&vpriv->l2b_h_igmp_lock, flags);
	list_splice_init(&vpriv->l2b_h_igmp_q, &batch);
	vpriv->l2b_h_igmp_q_len = 0U;
	spin_unlock_irqrestore(&vpriv->l2b_h_igmp_lock, flags);

	if (list_empty(&batch))
		return;

	mutex_lock(&vpriv->base.datapath_lock);
	list_for_each_entry_safe(ev, tmp, &batch, node) {
		struct nnp_l2_fdb_spec spec;
		struct net_device *br;
		bool snooping_on = false;
		bool still_valid = false;
		int match = -1, free_i = -1;
		unsigned int i;

		if (!vpriv->v2_drv || !vpriv->v2_drv->fw_loaded)
			goto next_ev;

		/* If standard Linux bridge IGMP snooping is on, defer to PORT_MDB */
		rcu_read_lock();
		br = dev_get_by_index_rcu(&init_net, ev->br_ifindex);
		if (br && netif_is_bridge_master(br))
			snooping_on = br_multicast_enabled(br);
		rcu_read_unlock();
		if (snooping_on)
			goto next_ev;

		for (i = 0U; i < NNP_L2B_H_MAX_VLANS; ++i) {
			if (vpriv->l2b_h_vlans[i].active &&
			    vpriv->l2b_h_vlans[i].br_ifindex == ev->br_ifindex &&
			    vpriv->l2b_h_vlans[i].br_vid == ev->br_vid &&
			    vpriv->l2b_h_vlans[i].pon_vid == ev->pon_vid &&
			    vpriv->l2b_h_vlans[i].sole_lan_ifindex > 0 &&
			    vpriv->l2b_h_vlans[i].sole_lan_hp == ev->dst_hw_port) {
				still_valid = true;
				break;
			}
		}
		if (!still_valid)
			goto next_ev;

		for (i = 0U; i < NNP_L2B_H_MCAST_MAX; ++i) {
			if (vpriv->l2b_h_mcast[i].active) {
				if (vpriv->l2b_h_mcast[i].pon_vid == ev->pon_vid &&
				    ether_addr_equal(vpriv->l2b_h_mcast[i].dmac,
						     ev->dmac)) {
					match = (int)i;
					break;
				}
			} else if (free_i < 0) {
				free_i = (int)i;
			}
		}

		memset(&spec, 0, sizeof(spec));
		memcpy(spec.dmac, ev->dmac, 6U);
		spec.vid12 = ev->pon_vid & 0x0fffU;
		if (ev->is_join) {
			int slot = match >= 0 ? match : free_i;

			if (slot < 0)
				goto next_ev;
			spec.dst_port6 = ev->dst_hw_port & 0x3fU;
			spec.is_mc2uc = true;
			spec.mc2uc_rewrite_dmac = false;
			if (ev->dst_untagged) {
				spec.vlan_op = 2U;
				spec.egress_tci = 0U;
			} else if (ev->br_vid != ev->pon_vid) {
				spec.vlan_op = 3U;
				spec.egress_tci = ev->br_vid;
			}
			if (nnp_drv_l2_fdb_upsert_lru(vpriv->v2_drv, &spec) == 0) {
				vpriv->l2b_h_mcast[slot].active = true;
				memcpy(vpriv->l2b_h_mcast[slot].dmac, ev->dmac, 6U);
				vpriv->l2b_h_mcast[slot].dst_hw_port = ev->dst_hw_port;
				vpriv->l2b_h_mcast[slot].vlan_op = spec.vlan_op;
				vpriv->l2b_h_mcast[slot].pon_vid = ev->pon_vid;
				vpriv->l2b_h_mcast[slot].br_vid = ev->br_vid;
				vpriv->l2b_h_mcast[slot].egress_tci16 = spec.egress_tci;
				vpriv->l2b_h_mcast[slot].br_ifindex = ev->br_ifindex;
				vpriv->l2b_h_mcast[slot].last_report_jiffies = jiffies;
			}
		} else if (match >= 0) {
			spec.is_mc2uc = true;
			(void)nnp_drv_l2_fdb_del(vpriv->v2_drv, &spec);
			memset(&vpriv->l2b_h_mcast[match], 0,
			       sizeof(vpriv->l2b_h_mcast[match]));
		}
next_ev:
		list_del(&ev->node);
		kfree(ev);
	}
	mutex_unlock(&vpriv->base.datapath_lock);
}

/*
 * Scan wired LAN membership for Slot-0 `l2b_h` (`br-lan` with `vlan_filtering=1`
 * containing one or more `pon.<vid>` ports), validate against secondary-bridge
 * VID collisions, and publish the snapshot locklessly via `l2b_h_snap_lock`.
 * Caller holds `vpriv->base.datapath_lock`.
 */
static bool nnp_kmod_sync_l2b_h_locked(struct nnp_kmod_priv *vpriv,
				       int br_ifidx, unsigned int l2b_h_cnt,
				       bool *out_changed)
{
	struct nnp_priv *priv = &vpriv->base;
	unsigned int i, j;
	bool any_active = false;
	bool changed = false;
	unsigned long flags;

	if (l2b_h_cnt > NNP_L2B_H_MAX_VLANS)
		l2b_h_cnt = NNP_L2B_H_MAX_VLANS;

	rcu_read_lock();
	for (i = 0U; i < l2b_h_cnt; ++i) {
		struct net_device *ndev;
		u64 untag_mask = 0ULL, tag_mask = 0ULL;
		u8 sole_hp = 0U;
		int sole_ifidx = 0;
		bool sole_untag = false;
		unsigned int lan_cnt = 0U;
		u16 br_vid = vpriv->l2b_h_sync_new[i].br_vid;
		u16 pon_vid = vpriv->l2b_h_sync_new[i].pon_vid;
		u32 gi;

		if (!vpriv->l2b_h_sync_new[i].active)
			continue;

		for (gi = 0U; gi <= priv->ge_port_count; ++gi) {
			struct net_device *br;
			struct bridge_vlan_info vinfo;
			u16 pvid = 0U;
			u8 hp;
			bool is_untag;

			if (gi == 0U) {
				ndev = READ_ONCE(priv->primary_ndev);
				hp = priv->primary_hw_port ?
				     priv->primary_hw_port :
				     NNP_DEFAULT_PRIMARY_HW_PORT;
			} else {
				if (!priv->ge_ports[gi - 1U].active)
					continue;
				ndev = priv->ge_ports[gi - 1U].ndev;
				hp = priv->ge_ports[gi - 1U].hw_port;
			}
			if (!ndev || hp >= 64U || !netif_is_bridge_port(ndev))
				continue;
			br = netdev_master_upper_dev_get_rcu(ndev);
			if (!br || br->ifindex != br_ifidx)
				continue;
			memset(&vinfo, 0, sizeof(vinfo));
			if (br_vlan_get_info_rcu(ndev, br_vid, &vinfo) != 0)
				continue;
			(void)br_vlan_get_pvid_rcu(ndev, &pvid);
			is_untag = ((vinfo.flags & BRIDGE_VLAN_INFO_UNTAGGED) != 0U) &&
				   (pvid == br_vid);
			if (is_untag)
				untag_mask |= BIT_ULL(hp);
			else
				tag_mask |= BIT_ULL(hp);
			lan_cnt++;
			if (lan_cnt == 1U) {
				sole_hp = hp;
				sole_ifidx = ndev->ifindex;
				sole_untag = is_untag;
			}
		}

		/*
		 * Require >= 1 LAN member and forbid mixed untagged+tagged LAN
		 * ports on the same `l2b_h` VLAN: a single SDT 1 PON FDB entry
		 * cannot apply both `VLAN_OP_PUSH` (untagged ingress) and
		 * `VLAN_OP_NONE` (tagged ingress) without double-tagging.
		 */
		if (lan_cnt == 0U ||
		    (untag_mask != 0ULL && tag_mask != 0ULL)) {
			vpriv->l2b_h_sync_new[i].active = false;
			continue;
		}
		vpriv->l2b_h_sync_new[i].untagged_lan_hp_mask = untag_mask;
		vpriv->l2b_h_sync_new[i].tagged_lan_hp_mask = tag_mask;
		vpriv->l2b_h_sync_new[i].lan_key_vid =
			(untag_mask == 0ULL && br_vid != pon_vid) ?
			br_vid : pon_vid;
		if (lan_cnt == 1U) {
			vpriv->l2b_h_sync_new[i].sole_lan_hp = sole_hp;
			vpriv->l2b_h_sync_new[i].sole_lan_ifindex = sole_ifidx;
			vpriv->l2b_h_sync_new[i].sole_lan_untagged = sole_untag;
		}

		/* Reject collision with any secondary bridge VID */
		for (j = 1U; j < NNP_MAX_L2_BRIDGES; ++j) {
			u16 lv = vpriv->l2b_h_sync_new[i].lan_key_vid;

			if (!vpriv->l2_sync_new[j].active)
				continue;
			if (vpriv->l2_sync_new[j].untagged_vid12 == pon_vid ||
			    vpriv->l2_sync_new[j].untagged_vid12 == lv ||
			    (vpriv->l2_sync_new[j].is_pon_br &&
			     (vpriv->l2_sync_new[j].pon_vid12 == pon_vid ||
			      vpriv->l2_sync_new[j].pon_vid12 == lv ||
			      vpriv->l2_sync_new[j].pon_mcast_vid12 == pon_vid ||
			      vpriv->l2_sync_new[j].lan_subif_vid12 == pon_vid ||
			      vpriv->l2_sync_new[j].lan_subif_vid12 == lv))) {
				vpriv->l2b_h_sync_new[i].active = false;
				break;
			}
		}
		if (vpriv->l2b_h_sync_new[i].active)
			any_active = true;
	}
	rcu_read_unlock();

	if (memcmp(vpriv->l2b_h_vlans, vpriv->l2b_h_sync_new,
		   sizeof(vpriv->l2b_h_vlans)) != 0)
		changed = true;

	write_seqlock_irqsave(&vpriv->l2b_h_snap_lock, flags);
	memcpy(vpriv->l2b_h_vlans, vpriv->l2b_h_sync_new,
	       sizeof(vpriv->l2b_h_vlans));
	write_sequnlock_irqrestore(&vpriv->l2b_h_snap_lock, flags);

	if (out_changed)
		*out_changed = changed;
	return any_active;
}

/* Caller holds `vpriv->base.datapath_lock` */
void nnp_kmod_sync_l2_bridge_ports_locked(struct nnp_kmod_priv *vpriv)
{
	struct nnp_priv *priv;
	struct nnp_l2_port_updates ports = {};
	unsigned int cand_cnt = 0U, next_slot = 1U, l2b_h_cnt = 0U;
	u16 sys_pseudo_vid_mask = 0U;
	u16 old_sink_vid = 0U, new_sink_vid = 0U;
	u64 direct_br_hp_mask = 0ULL;
	u64 subif_l2_en_mask = 0ULL;
	int br_ifidx, old_br_ifidx;
	bool notify_br_change = false;
	bool any_br_remapped = false;
	bool comp_lan_in_slot0 = false;
	bool primary_in_direct_br = false;
	bool shared_comp_blocks_subif = false;
	bool pon_l2b_en = false;
	bool l2b_h_active = false;
	bool l2b_h_changed = false;
	struct net_device *ndev, *dev;
	u8 primary_hp, comp_hp;
	u32 i;

	if (!vpriv || !vpriv->v2_drv || !vpriv->v2_drv->fw_loaded)
		return;
	priv = &vpriv->base;
	primary_hp = priv->primary_hw_port ?
		priv->primary_hw_port : NNP_DEFAULT_PRIMARY_HW_PORT;
	comp_hp = priv->companion_port ?
		nnp_effective_comp_hw_port(priv) : 0U;

	memcpy(vpriv->l2_sync_old, vpriv->l2_bridges,
	       sizeof(vpriv->l2_sync_old));
	memset(vpriv->l2_sync_new, 0, sizeof(vpriv->l2_sync_new));
	memset(vpriv->l2_sync_cands, 0, sizeof(vpriv->l2_sync_cands));
	memset(vpriv->l2b_h_sync_new, 0, sizeof(vpriv->l2b_h_sync_new));
	old_sink_vid = READ_ONCE(vpriv->l2_subif_sink_vid12);
	for (i = 0U; i <= (NNP_L2_PSEUDO_VID_TOP - NNP_L2_PSEUDO_VID_MIN); ++i) {
		if (vpriv->br_pseudo_vid_ref[i] > 0U)
			sys_pseudo_vid_mask |= (u16)(1U << i);
	}

	rcu_read_lock();
	old_br_ifidx = READ_ONCE(vpriv->l2_br_ifindex);
	br_ifidx = old_br_ifidx;
	if (br_ifidx <= 0 || !nnp_kmod_br_has_wired_lan_rcu(vpriv, br_ifidx))
		br_ifidx = nnp_kmod_find_primary_br_rcu(vpriv);
	if (br_ifidx != old_br_ifidx)
		notify_br_change = true;
	if (br_ifidx > 0) {
		vpriv->l2_sync_new[0].active = true;
		vpriv->l2_sync_new[0].is_primary = true;
		vpriv->l2_sync_new[0].subif_only = false;
		vpriv->l2_sync_new[0].br_ifindex = br_ifidx;
		vpriv->l2_sync_new[0].untagged_vid12 = 0U;
	}

	for_each_netdev_rcu(&init_net, dev) {
		struct net_device *br;
		u8 hp = 0U;
		u16 svid = 0U;
		bool is_comp_lan = false;
		bool is_fttr = false;
		bool is_pon_vlan = false;
		bool is_member = false;

		if (is_vlan_dev(dev) &&
		    vlan_dev_vlan_proto(dev) == htons(ETH_P_8021Q)) {
			u16 v = vlan_dev_vlan_id(dev);

			if (v >= NNP_L2_PSEUDO_VID_MIN &&
			    v <= NNP_L2_PSEUDO_VID_TOP)
				sys_pseudo_vid_mask |=
					(u16)(1U << (v - NNP_L2_PSEUDO_VID_MIN));
		}
		if (netif_is_bridge_master(dev) && br_vlan_enabled(dev)) {
			u16 pvid = 0U;

			if (br_vlan_get_pvid_rcu(dev, &pvid) == 0 &&
			    pvid >= NNP_L2_PSEUDO_VID_MIN &&
			    pvid <= NNP_L2_PSEUDO_VID_TOP)
				sys_pseudo_vid_mask |=
					(u16)(1U << (pvid - NNP_L2_PSEUDO_VID_MIN));
		}
		if (!netif_is_bridge_port(dev))
			continue;
		br = netdev_master_upper_dev_get_rcu(dev);
		if (!br || !netif_is_bridge_master(br))
			continue;
		if (br_vlan_enabled(br)) {
			u16 pvid = 0U;

			if (br_vlan_get_pvid_rcu(dev, &pvid) == 0 &&
			    pvid >= NNP_L2_PSEUDO_VID_MIN &&
			    pvid <= NNP_L2_PSEUDO_VID_TOP)
				sys_pseudo_vid_mask |=
					(u16)(1U << (pvid - NNP_L2_PSEUDO_VID_MIN));
		}

		if (nnp_owns_wired_lan_netdev_ex(priv, dev, &hp, &svid)) {
			if (priv->companion_port &&
			    dev == READ_ONCE(priv->companion_lan_ndev))
				is_comp_lan = true;
			is_member = true;
		} else if (priv->companion_port &&
			   dev == READ_ONCE(priv->companion_fttr_ndev) &&
			   READ_ONCE(vpriv->fttr_up_hw_active)) {
			hp = NNP_NNP_FTTR_UNI_PORT;
			svid = 0U;
			is_fttr = true;
			is_member = true;
		} else if (nnp_is_pon_vlan_netdev(priv, dev, &hp, &svid)) {
			is_pon_vlan = true;
			is_member = true;
		}
		if (!is_member)
			continue;

		if (br->ifindex == br_ifidx) {
			if (is_pon_vlan) {
				u16 pvid = 0U, qid9 = 0U, gem_id = 0U;
				u8 pcp = 0U;
				bool rx_only = false, pon_llid0 = false;
				int prc;

				/* `l2b_h`: `pon.<vid>` inside Slot 0 `br-lan` (`vlan_filtering=1`) */
				if (br_vlan_enabled(br) &&
				    br_vlan_get_pvid_rcu(dev, &pvid) == 0 &&
				    pvid != 0U && pvid < 0x0fffU &&
				    l2b_h_cnt < NNP_L2B_H_MAX_VLANS) {
					prc = nnp_pon_resolve_l2b_uplink(
						priv, svid, &qid9, &gem_id,
						&pcp, &rx_only, &pon_llid0);
					if (prc != -EOPNOTSUPP) {
						vpriv->l2b_h_sync_new[l2b_h_cnt].active = true;
						vpriv->l2b_h_sync_new[l2b_h_cnt].rx_only =
							(prc == 0 && rx_only);
						vpriv->l2b_h_sync_new[l2b_h_cnt].br_ifindex =
							br->ifindex;
						vpriv->l2b_h_sync_new[l2b_h_cnt].pon_ifindex =
							dev->ifindex;
						vpriv->l2b_h_sync_new[l2b_h_cnt].br_vid = pvid;
						vpriv->l2b_h_sync_new[l2b_h_cnt].pon_vid = svid;
						l2b_h_cnt++;
					}
				}
				continue;
			}
			if (svid == 0U) {
				if (vpriv->l2_sync_new[0].port_count < 255U)
					vpriv->l2_sync_new[0].port_count++;
				if (is_comp_lan)
					comp_lan_in_slot0 = true;
				else if (!is_fttr && hp < 64U)
					direct_br_hp_mask |= BIT_ULL(hp);
			}
			continue;
		}

		/*
		 * Companion LAN (TPID 0x0703, fixed vid=0) and FTTR UNI 56
		 * (TPID 0x0702 / SDT 13) are strictly restricted to Slot 0
		 * primary bridge and MUST NEVER enter secondary bridges.
		 */
		if (is_comp_lan || is_fttr)
			continue;

		{
			int ci = -1;
			unsigned int k;

			for (k = 0U; k < cand_cnt; ++k) {
				if (vpriv->l2_sync_cands[k].br_ifindex ==
				    br->ifindex) {
					ci = (int)k;
					break;
				}
			}
			if (ci < 0) {
				if (cand_cnt >= ARRAY_SIZE(vpriv->l2_sync_cands))
					continue;
				ci = (int)cand_cnt++;
				vpriv->l2_sync_cands[ci].br_ifindex = br->ifindex;
				vpriv->l2_sync_cands[ci].vlan_filtering =
					br_vlan_enabled(br);
			}
			if (is_pon_vlan) {
				u16 qid9 = 0U, gem_id = 0U;
				u8 pcp = 0U;
				bool rx_only = false, pon_llid0 = false;
				int prc = nnp_pon_resolve_l2b_uplink(
					priv, svid, &qid9, &gem_id,
					&pcp, &rx_only, &pon_llid0);

				if (prc == -EOPNOTSUPP) {
					/* Unsupported PON VLAN rewrite or invalid EPON LLID: keep on CPU */
					vpriv->l2_sync_cands[ci].pon_uc_cnt = 255U;
				} else if (prc == 0 && rx_only) {
					if (vpriv->l2_sync_cands[ci].pon_mc_cnt < 255U)
						vpriv->l2_sync_cands[ci].pon_mc_cnt++;
					if (vpriv->l2_sync_cands[ci].pon_mc_vid == 0U)
						vpriv->l2_sync_cands[ci].pon_mc_vid = svid;
				} else {
					if (vpriv->l2_sync_cands[ci].pon_uc_cnt < 255U)
						vpriv->l2_sync_cands[ci].pon_uc_cnt++;
					if (vpriv->l2_sync_cands[ci].pon_uc_vid == 0U)
						vpriv->l2_sync_cands[ci].pon_uc_vid = svid;
				}
			} else if (svid == 0U) {
				if (vpriv->l2_sync_cands[ci].direct_cnt < 255U)
					vpriv->l2_sync_cands[ci].direct_cnt++;
				if (hp < 64U)
					vpriv->l2_sync_cands[ci].direct_hp_mask |=
						BIT_ULL(hp);
			} else {
				if (vpriv->l2_sync_cands[ci].subif_cnt < 255U)
					vpriv->l2_sync_cands[ci].subif_cnt++;
				if (hp < 64U)
					vpriv->l2_sync_cands[ci].subif_hp_mask |=
						BIT_ULL(hp);
				if (vpriv->l2_sync_cands[ci].subif_vid == 0U)
					vpriv->l2_sync_cands[ci].subif_vid = svid;
				else if (vpriv->l2_sync_cands[ci].subif_vid != svid)
					vpriv->l2_sync_cands[ci].mixed_subif_vid =
						true;
			}
		}
	}

	/* Pass 1: Keep existing Type A secondary bridges with their pseudo-VID */
	for (i = 0U; i < cand_cnt && next_slot < NNP_MAX_L2_BRIDGES; ++i) {
		int oi;
		u16 old_vid;

		if (vpriv->l2_sync_cands[i].direct_cnt < 2U ||
		    vpriv->l2_sync_cands[i].subif_cnt != 0U ||
		    vpriv->l2_sync_cands[i].pon_uc_cnt != 0U ||
		    vpriv->l2_sync_cands[i].pon_mc_cnt != 0U)
			continue;
		oi = nnp_l2_br_snap_find(vpriv, false,
					 vpriv->l2_sync_cands[i].br_ifindex);
		if (oi < 0 || vpriv->l2_sync_old[oi].is_primary ||
		    vpriv->l2_sync_old[oi].subif_only)
			continue;
		old_vid = vpriv->l2_sync_old[oi].untagged_vid12;
		if (old_vid < NNP_L2_PSEUDO_VID_MIN ||
		    old_vid > NNP_L2_PSEUDO_VID_TOP)
			continue;
		if ((sys_pseudo_vid_mask &
		     (u16)(1U << (old_vid - NNP_L2_PSEUDO_VID_MIN))) != 0U)
			continue;
		if (nnp_l2_br_new_vid_used(vpriv, old_vid) ||
		    nnp_l2_shadow_vid_busy_locked(vpriv,
				vpriv->l2_sync_cands[i].br_ifindex, old_vid))
			continue;
		vpriv->l2_sync_new[next_slot].active = true;
		vpriv->l2_sync_new[next_slot].is_primary = false;
		vpriv->l2_sync_new[next_slot].subif_only = false;
		vpriv->l2_sync_new[next_slot].br_ifindex =
			vpriv->l2_sync_cands[i].br_ifindex;
		vpriv->l2_sync_new[next_slot].untagged_vid12 = old_vid;
		vpriv->l2_sync_new[next_slot].port_count =
			vpriv->l2_sync_cands[i].direct_cnt;
		direct_br_hp_mask |= vpriv->l2_sync_cands[i].direct_hp_mask;
		next_slot++;
	}

	if (cand_cnt && next_slot < NNP_MAX_L2_BRIDGES)
		sys_pseudo_vid_mask |= nnp_l2_shadow_pseudo_vid_mask_locked(vpriv);

	/* Pass 2: Allocate pseudo-VID (4094..4080) for new/migrated Type A bridges */
	for (i = 0U; i < cand_cnt && next_slot < NNP_MAX_L2_BRIDGES; ++i) {
		u16 cand_vid, chosen_vid = 0U;

		if (vpriv->l2_sync_cands[i].direct_cnt < 2U ||
		    vpriv->l2_sync_cands[i].subif_cnt != 0U ||
		    vpriv->l2_sync_cands[i].pon_uc_cnt != 0U ||
		    vpriv->l2_sync_cands[i].pon_mc_cnt != 0U)
			continue;
		if (nnp_l2_br_snap_find(vpriv, true,
					vpriv->l2_sync_cands[i].br_ifindex) >= 0)
			continue;
		for (cand_vid = NNP_L2_PSEUDO_VID_TOP;
		     cand_vid >= NNP_L2_PSEUDO_VID_MIN; --cand_vid) {
			if ((sys_pseudo_vid_mask &
			     (u16)(1U << (cand_vid - NNP_L2_PSEUDO_VID_MIN))) != 0U)
				continue;
			if (nnp_l2_br_new_vid_used(vpriv, cand_vid))
				continue;
			chosen_vid = cand_vid;
			break;
		}
		if (chosen_vid == 0U)
			continue;
		vpriv->l2_sync_new[next_slot].active = true;
		vpriv->l2_sync_new[next_slot].is_primary = false;
		vpriv->l2_sync_new[next_slot].subif_only = false;
		vpriv->l2_sync_new[next_slot].br_ifindex =
			vpriv->l2_sync_cands[i].br_ifindex;
		vpriv->l2_sync_new[next_slot].untagged_vid12 = chosen_vid;
		vpriv->l2_sync_new[next_slot].port_count =
			vpriv->l2_sync_cands[i].direct_cnt;
		direct_br_hp_mask |= vpriv->l2_sync_cands[i].direct_hp_mask;
		next_slot++;
	}

	primary_in_direct_br = (primary_hp < 64U &&
				(direct_br_hp_mask & BIT_ULL(primary_hp)) != 0ULL);
	shared_comp_blocks_subif = (priv->companion_port &&
				    comp_hp == primary_hp &&
				    comp_lan_in_slot0 &&
				    !primary_in_direct_br);

	/*
	 * Pass 3: Add Type B same-VID VLAN subinterface secondary bridges.
	 * Any bare physical parent port NOT directly bound to Slot 0 / Type A
	 * requires a dedicated no-FDB sink pseudo-VID (from 4094..4080) so
	 * untagged frames on that trunk parent port always miss SDT 1 and fall
	 * back to CPU instead of leaking into br-lan (vid=0).
	 */
	for (i = 0U; i < cand_cnt && next_slot < NNP_MAX_L2_BRIDGES; ++i) {
		u16 svid;
		bool needs_sink;

		if (vpriv->l2_sync_cands[i].subif_cnt < 2U ||
		    vpriv->l2_sync_cands[i].direct_cnt != 0U ||
		    vpriv->l2_sync_cands[i].mixed_subif_vid ||
		    vpriv->l2_sync_cands[i].pon_uc_cnt != 0U ||
		    vpriv->l2_sync_cands[i].pon_mc_cnt != 0U)
			continue;
		svid = vpriv->l2_sync_cands[i].subif_vid;
		if (svid == 0U || svid >= 0x0fffU)
			continue;
		if (shared_comp_blocks_subif && primary_hp < 64U &&
		    (vpriv->l2_sync_cands[i].subif_hp_mask &
		     BIT_ULL(primary_hp)) != 0ULL)
			continue;
		if (nnp_l2_br_snap_find(vpriv, true,
					vpriv->l2_sync_cands[i].br_ifindex) >= 0)
			continue;
		if (nnp_l2_br_new_vid_used(vpriv, svid) ||
		    nnp_l2_shadow_vid_busy_locked(vpriv,
				vpriv->l2_sync_cands[i].br_ifindex, svid))
			continue;
		if (new_sink_vid != 0U && svid == new_sink_vid)
			continue;

		needs_sink = ((vpriv->l2_sync_cands[i].subif_hp_mask &
			       ~direct_br_hp_mask) != 0ULL);
		if (needs_sink && new_sink_vid == 0U) {
			u16 cand_vid, chosen_sink = 0U;

			if (old_sink_vid >= NNP_L2_PSEUDO_VID_MIN &&
			    old_sink_vid <= NNP_L2_PSEUDO_VID_TOP &&
			    old_sink_vid != svid &&
			    (sys_pseudo_vid_mask &
			     (u16)(1U << (old_sink_vid - NNP_L2_PSEUDO_VID_MIN))) == 0U &&
			    !nnp_l2_br_new_vid_used(vpriv, old_sink_vid)) {
				chosen_sink = old_sink_vid;
			} else {
				for (cand_vid = NNP_L2_PSEUDO_VID_TOP;
				     cand_vid >= NNP_L2_PSEUDO_VID_MIN;
				     --cand_vid) {
					if (cand_vid == svid)
						continue;
					if ((sys_pseudo_vid_mask &
					     (u16)(1U << (cand_vid - NNP_L2_PSEUDO_VID_MIN))) != 0U)
						continue;
					if (nnp_l2_br_new_vid_used(vpriv,
								   cand_vid))
						continue;
					chosen_sink = cand_vid;
					break;
				}
			}
			if (chosen_sink == 0U)
				continue; /* No free sink VID -> safe CPU fallback */
			new_sink_vid = chosen_sink;
		}

		vpriv->l2_sync_new[next_slot].active = true;
		vpriv->l2_sync_new[next_slot].is_primary = false;
		vpriv->l2_sync_new[next_slot].subif_only = true;
		vpriv->l2_sync_new[next_slot].br_ifindex =
			vpriv->l2_sync_cands[i].br_ifindex;
		vpriv->l2_sync_new[next_slot].untagged_vid12 = svid;
		vpriv->l2_sync_new[next_slot].port_count =
			vpriv->l2_sync_cands[i].subif_cnt;
		subif_l2_en_mask |= vpriv->l2_sync_cands[i].subif_hp_mask;
		next_slot++;
	}

	/*
	 * Pass 4: Standalone PON VLAN bridges (`pon.<vid>` [+ optional RX-only
	 * `pon.<mcast_vid>`] + untagged wired LAN OR uniform tagged wired LAN).
	 */
	for (i = 0U; i < cand_cnt && next_slot < NNP_MAX_L2_BRIDGES; ++i) {
		u16 pvid, mvid = 0U, lvid = 0U;
		bool is_subif;

		if (vpriv->l2_sync_cands[i].vlan_filtering)
			continue;
		if (vpriv->l2_sync_cands[i].pon_uc_cnt > 1U ||
		    vpriv->l2_sync_cands[i].pon_mc_cnt > 1U ||
		    (vpriv->l2_sync_cands[i].pon_uc_cnt == 0U &&
		     vpriv->l2_sync_cands[i].pon_mc_cnt == 0U))
			continue;
		if (vpriv->l2_sync_cands[i].direct_cnt > 0U &&
		    vpriv->l2_sync_cands[i].subif_cnt > 0U)
			continue;
		is_subif = (vpriv->l2_sync_cands[i].subif_cnt > 0U);
		if (!is_subif && vpriv->l2_sync_cands[i].direct_cnt == 0U)
			continue;
		if (is_subif && vpriv->l2_sync_cands[i].mixed_subif_vid)
			continue;
		pvid = vpriv->l2_sync_cands[i].pon_uc_cnt ?
		       vpriv->l2_sync_cands[i].pon_uc_vid :
		       vpriv->l2_sync_cands[i].pon_mc_vid;
		if (vpriv->l2_sync_cands[i].pon_uc_cnt &&
		    vpriv->l2_sync_cands[i].pon_mc_cnt)
			mvid = vpriv->l2_sync_cands[i].pon_mc_vid;
		lvid = is_subif ? vpriv->l2_sync_cands[i].subif_vid : pvid;
		if (pvid == 0U || pvid >= 0x0fffU || lvid == 0U || lvid >= 0x0fffU)
			continue;
		if (mvid != 0U && (mvid >= 0x0fffU || mvid == pvid || mvid == lvid))
			continue;
		if (nnp_l2_br_snap_find(vpriv, true,
					vpriv->l2_sync_cands[i].br_ifindex) >= 0)
			continue;
		if (nnp_l2_br_new_vid_used(vpriv, pvid) ||
		    nnp_l2_br_new_vid_used(vpriv, lvid) ||
		    (mvid != 0U && nnp_l2_br_new_vid_used(vpriv, mvid)) ||
		    nnp_l2_shadow_vid_busy_locked(vpriv,
				vpriv->l2_sync_cands[i].br_ifindex, pvid) ||
		    (lvid != pvid && nnp_l2_shadow_vid_busy_locked(vpriv,
				vpriv->l2_sync_cands[i].br_ifindex, lvid)))
			continue;
		if (new_sink_vid != 0U &&
		    (pvid == new_sink_vid || lvid == new_sink_vid ||
		     mvid == new_sink_vid))
			continue;
		if (is_subif) {
			bool needs_sink;

			if (shared_comp_blocks_subif && primary_hp < 64U &&
			    (vpriv->l2_sync_cands[i].subif_hp_mask &
			     BIT_ULL(primary_hp)) != 0ULL)
				continue;
			needs_sink = ((vpriv->l2_sync_cands[i].subif_hp_mask &
				       ~direct_br_hp_mask) != 0ULL);
			if (needs_sink && new_sink_vid == 0U) {
				u16 cand_vid, chosen_sink = 0U;

				for (cand_vid = NNP_L2_PSEUDO_VID_TOP;
				     cand_vid >= NNP_L2_PSEUDO_VID_MIN;
				     --cand_vid) {
					if (cand_vid == pvid || cand_vid == lvid ||
					    cand_vid == mvid)
						continue;
					if ((sys_pseudo_vid_mask &
					     (u16)(1U << (cand_vid - NNP_L2_PSEUDO_VID_MIN))) != 0U)
						continue;
					if (nnp_l2_br_new_vid_used(vpriv, cand_vid))
						continue;
					chosen_sink = cand_vid;
					break;
				}
				if (chosen_sink == 0U)
					continue;
				new_sink_vid = chosen_sink;
			}
			subif_l2_en_mask |= vpriv->l2_sync_cands[i].subif_hp_mask;
		} else {
			direct_br_hp_mask |= vpriv->l2_sync_cands[i].direct_hp_mask;
		}

		vpriv->l2_sync_new[next_slot].active = true;
		vpriv->l2_sync_new[next_slot].is_primary = false;
		vpriv->l2_sync_new[next_slot].subif_only = is_subif;
		vpriv->l2_sync_new[next_slot].is_pon_br = true;
		vpriv->l2_sync_new[next_slot].lan_strict_untagged = !is_subif;
		vpriv->l2_sync_new[next_slot].br_ifindex =
			vpriv->l2_sync_cands[i].br_ifindex;
		vpriv->l2_sync_new[next_slot].untagged_vid12 = lvid;
		vpriv->l2_sync_new[next_slot].pon_vid12 = pvid;
		vpriv->l2_sync_new[next_slot].pon_mcast_vid12 = mvid;
		vpriv->l2_sync_new[next_slot].lan_subif_vid12 = is_subif ? lvid : 0U;
		vpriv->l2_sync_new[next_slot].port_count =
			is_subif ? vpriv->l2_sync_cands[i].subif_cnt :
				   vpriv->l2_sync_cands[i].direct_cnt;
		next_slot++;
	}
	rcu_read_unlock();

	/* Pass 5: `l2b_h` (`br-lan` VLAN-filtered PON bridge) membership & publish */
	l2b_h_active = nnp_kmod_sync_l2b_h_locked(vpriv, br_ifidx, l2b_h_cnt,
						  &l2b_h_changed);
	if (l2b_h_changed) {
		nnp_l2b_h_mcast_flush_locked(vpriv);
		if (priv->has_pon_port)
			(void)nnp_kmod_flush_pon_l2b_locked(vpriv);
		any_br_remapped = true;
	}

	/* Flush only bridges that disappeared or changed VID/type */
	for (i = 0U; i < NNP_MAX_L2_BRIDGES; ++i) {
		int ni;

		if (!vpriv->l2_sync_old[i].active)
			continue;
		ni = nnp_l2_br_snap_find(vpriv, true,
					 vpriv->l2_sync_old[i].br_ifindex);
		if (ni < 0 ||
		    vpriv->l2_sync_new[ni].untagged_vid12 !=
			    vpriv->l2_sync_old[i].untagged_vid12 ||
		    vpriv->l2_sync_new[ni].subif_only !=
			    vpriv->l2_sync_old[i].subif_only ||
		    vpriv->l2_sync_new[ni].is_pon_br !=
			    vpriv->l2_sync_old[i].is_pon_br ||
		    vpriv->l2_sync_new[ni].pon_vid12 !=
			    vpriv->l2_sync_old[i].pon_vid12 ||
		    vpriv->l2_sync_new[ni].pon_mcast_vid12 !=
			    vpriv->l2_sync_old[i].pon_mcast_vid12 ||
		    vpriv->l2_sync_new[ni].lan_subif_vid12 !=
			    vpriv->l2_sync_old[i].lan_subif_vid12) {
			nnp_l2_fdb_flush_bridge_locked(
				vpriv, vpriv->l2_sync_old[i].br_ifindex);
			if (ni >= 0 || (next_slot < NNP_MAX_L2_BRIDGES &&
					cand_cnt >= next_slot))
				any_br_remapped = true;
		}
	}

	if (vpriv->l2_flush_pending) {
		nnp_l2_defer_retiring_vids_locked(vpriv, cand_cnt, &new_sink_vid,
						  &subif_l2_en_mask);
		if (!vpriv->l2_sync_new[0].active) {
			br_ifidx = 0;
			notify_br_change = old_br_ifidx > 0;
		}
	}

	/* Publish updated multi-bridge table & no-FDB sink VID */
	WRITE_ONCE(vpriv->l2_subif_sink_vid12, new_sink_vid);
	for (i = 0U; i < NNP_MAX_L2_BRIDGES; ++i) {
		WRITE_ONCE(vpriv->l2_bridges[i].active, false);
		smp_wmb();
		WRITE_ONCE(vpriv->l2_bridges[i].is_primary,
			   vpriv->l2_sync_new[i].is_primary);
		WRITE_ONCE(vpriv->l2_bridges[i].subif_only,
			   vpriv->l2_sync_new[i].subif_only);
		WRITE_ONCE(vpriv->l2_bridges[i].is_pon_br,
			   vpriv->l2_sync_new[i].is_pon_br);
		WRITE_ONCE(vpriv->l2_bridges[i].lan_strict_untagged,
			   vpriv->l2_sync_new[i].lan_strict_untagged);
		WRITE_ONCE(vpriv->l2_bridges[i].br_ifindex,
			   vpriv->l2_sync_new[i].br_ifindex);
		WRITE_ONCE(vpriv->l2_bridges[i].untagged_vid12,
			   vpriv->l2_sync_new[i].untagged_vid12);
		WRITE_ONCE(vpriv->l2_bridges[i].pon_vid12,
			   vpriv->l2_sync_new[i].pon_vid12);
		WRITE_ONCE(vpriv->l2_bridges[i].pon_mcast_vid12,
			   vpriv->l2_sync_new[i].pon_mcast_vid12);
		WRITE_ONCE(vpriv->l2_bridges[i].lan_subif_vid12,
			   vpriv->l2_sync_new[i].lan_subif_vid12);
		WRITE_ONCE(vpriv->l2_bridges[i].port_count,
			   vpriv->l2_sync_new[i].port_count);
		smp_wmb();
		WRITE_ONCE(vpriv->l2_bridges[i].active,
			   vpriv->l2_sync_new[i].active);
		if (vpriv->l2_sync_new[i].active &&
		    vpriv->l2_sync_new[i].is_pon_br)
			pon_l2b_en = true;
	}
	if (l2b_h_active)
		pon_l2b_en = true;
	WRITE_ONCE(vpriv->l2_br_ifindex, br_ifidx);

	rcu_read_lock();
	{
		bool primary_direct_en = false;
		bool primary_subif_en = false;
		bool primary_en = false;
		bool primary_strict_untag = false;
		bool comp_lan_en = false;
		bool has_comp_lan = false;
		u16 primary_vid = 0U;

		ndev = READ_ONCE(priv->primary_ndev);
		if (ndev && netif_is_bridge_port(ndev)) {
			struct net_device *br =
				netdev_master_upper_dev_get_rcu(ndev);
			int bi = br ? nnp_l2_br_snap_find(vpriv, true,
							  br->ifindex) : -1;

			if (bi >= 0 && !vpriv->l2_sync_new[bi].subif_only) {
				primary_direct_en = true;
				primary_vid = vpriv->l2_sync_new[bi].untagged_vid12;
				primary_strict_untag =
					vpriv->l2_sync_new[bi].lan_strict_untagged;
				if (bi == 0 && l2b_h_active) {
					unsigned int hi;

					for (hi = 0U; hi < NNP_L2B_H_MAX_VLANS; ++hi) {
						if (vpriv->l2b_h_vlans[hi].active &&
						    primary_hp < 64U &&
						    (vpriv->l2b_h_vlans[hi].untagged_lan_hp_mask &
						     BIT_ULL(primary_hp)) != 0ULL) {
							primary_vid = vpriv->l2b_h_vlans[hi].pon_vid;
							break;
						}
					}
				}
			}
		}
		primary_subif_en = (primary_hp < 64U &&
				    (subif_l2_en_mask & BIT_ULL(primary_hp)) != 0ULL);
		primary_en = primary_direct_en || primary_subif_en;
		if (!primary_direct_en && primary_subif_en) {
			if (new_sink_vid == 0U) {
				primary_en = false;
				primary_vid = 0U;
			} else {
				primary_vid = new_sink_vid;
			}
		}

		if (priv->companion_port) {
			struct net_device *cndev =
				READ_ONCE(priv->companion_lan_ndev);

			has_comp_lan = (cndev != NULL);
			if (cndev && br_ifidx > 0 &&
			    netif_is_bridge_port(cndev)) {
				struct net_device *br =
					netdev_master_upper_dev_get_rcu(cndev);

				/* Companion LAN (0x0703) is Slot 0 primary only */
				comp_lan_en = (br && br->ifindex == br_ifidx);
			}
		}
		rcu_read_unlock();
		if (priv->companion_port && comp_hp == primary_hp) {
			bool l2_en = primary_en || comp_lan_en;
			u16 shared_vid = primary_direct_en ? primary_vid :
					 (comp_lan_en ? 0U : primary_vid);

			nnp_kmod_apply_l2_port_locked(vpriv, primary_hp, l2_en,
				comp_lan_en && !primary_direct_en,
				primary_strict_untag && !comp_lan_en,
				shared_vid, &ports);
		} else {
			if (ndev)
				nnp_kmod_apply_l2_port_locked(vpriv, primary_hp,
					primary_en, false, primary_strict_untag,
					primary_vid, &ports);
			if (has_comp_lan)
				nnp_kmod_apply_l2_port_locked(vpriv, comp_hp,
					comp_lan_en, comp_lan_en, false,
					0U, &ports);
		}
		rcu_read_lock();
	}
	for (i = 0U; i < priv->ge_port_count; ++i) {
		bool direct_en = false, subif_en = false, en = false;
		bool strict_untag = false;
		u16 want_vid = 0U;
		u8 hp;

		if (!priv->ge_ports[i].active || !priv->ge_ports[i].ndev)
			continue;
		ndev = priv->ge_ports[i].ndev;
		hp = priv->ge_ports[i].hw_port;
		if (netif_is_bridge_port(ndev)) {
			struct net_device *br =
				netdev_master_upper_dev_get_rcu(ndev);
			int bi = br ? nnp_l2_br_snap_find(vpriv, true,
							  br->ifindex) : -1;

			if (bi >= 0 && !vpriv->l2_sync_new[bi].subif_only) {
				direct_en = true;
				want_vid = vpriv->l2_sync_new[bi].untagged_vid12;
				strict_untag = vpriv->l2_sync_new[bi].lan_strict_untagged;
				if (bi == 0 && l2b_h_active) {
					unsigned int hi;

					for (hi = 0U; hi < NNP_L2B_H_MAX_VLANS; ++hi) {
						if (vpriv->l2b_h_vlans[hi].active &&
						    hp < 64U &&
						    (vpriv->l2b_h_vlans[hi].untagged_lan_hp_mask &
						     BIT_ULL(hp)) != 0ULL) {
							want_vid = vpriv->l2b_h_vlans[hi].pon_vid;
							break;
						}
					}
				}
			}
		}
		subif_en = (hp < 64U && (subif_l2_en_mask & BIT_ULL(hp)) != 0ULL);
		en = direct_en || subif_en;
		if (!direct_en && subif_en) {
			if (new_sink_vid == 0U) {
				en = false;
				want_vid = 0U;
			} else {
				want_vid = new_sink_vid;
			}
		}
		rcu_read_unlock();
		nnp_kmod_apply_l2_port_locked(vpriv, hp, en, false,
					      strict_untag, want_vid, &ports);
		rcu_read_lock();
	}
	rcu_read_unlock();

	if (priv->companion_port) {
		bool fttr_en = false;

		rcu_read_lock();
		ndev = READ_ONCE(priv->companion_fttr_ndev);
		if (ndev && READ_ONCE(vpriv->fttr_up_hw_active) &&
		    br_ifidx > 0 && netif_is_bridge_port(ndev)) {
			struct net_device *br =
				netdev_master_upper_dev_get_rcu(ndev);

			/* FTTR UNI 56 (0x0702 / SDT 13) is Slot 0 primary only */
			fttr_en = (br && br->ifindex == br_ifidx);
		}
		rcu_read_unlock();
		nnp_kmod_apply_l2_port_locked(vpriv, NNP_NNP_FTTR_UNI_PORT,
					      fttr_en, false, false, 0U, &ports);
	}

	/*
	 * PON `SDT 0`: enable `L2_BRIDGE_EN` only when a single-tag `pon.<vid>`
	 * bridge or `l2b_h` VLAN is active; ALWAYS lock `default_vid12 == 0` so
	 * L3 routed/XLATE flows on `pon_hw_port` remain 100% unaffected.
	 */
	if (priv->has_pon_port) {
		nnp_kmod_apply_l2_port_locked(vpriv, priv->pon_hw_port,
					      pon_l2b_en, false, false,
					      0U, &ports);
		WRITE_ONCE(vpriv->pon_l2b_enabled, pon_l2b_en);
	}

	WRITE_ONCE(vpriv->l2_port_retry, ports.retry_port_mask);
	if (ports.changed_port_mask)
		nnp_flow_offload_flush_ports_mask_locked(vpriv,
							 ports.changed_port_mask);
	if (any_br_remapped && vpriv->l2_fdb_wq)
		queue_work(vpriv->l2_fdb_wq, &vpriv->l2_fdb_resync_work);

	nnp_wifi_sync_l2_bridge_vports_locked(vpriv, br_ifidx);
	if (notify_br_change)
		nnp_wifi_notify_bridge_event(br_ifidx);
}

bool nnp_l2_fdb_evict_mac_locked(struct nnp_kmod_priv *vpriv,
				 const u8 *dmac, u16 vid12)
{
	struct nnp_l2_fdb_spec spec;
	int match_idx = -1;
	unsigned int i;
	int rc;

	if (!vpriv || !vpriv->v2_drv || !vpriv->v2_drv->fw_loaded ||
	    !dmac || !is_valid_ether_addr(dmac))
		return false;
	vid12 &= 0x0fffU;
	for (i = 0U; i < ARRAY_SIZE(vpriv->l2_fdb_shadow); ++i) {
		if (vpriv->l2_fdb_shadow[i].active &&
		    vpriv->l2_fdb_shadow[i].vid12 == vid12 &&
		    ether_addr_equal(vpriv->l2_fdb_shadow[i].dmac, dmac)) {
			match_idx = (int)i;
			break;
		}
	}
	if (match_idx < 0 && vpriv->v2_drv->l2_fdb_installed == 0U)
		return false;
	memset(&spec, 0, sizeof(spec));
	memcpy(spec.dmac, dmac, 6U);
	spec.vid12 = vid12;
	rc = nnp_drv_l2_fdb_del(vpriv->v2_drv, &spec);
	/* A failed SDT1 write can leave hardware counting into this slot. */
	if (match_idx >= 0 && (!rc || rc == -ENOENT))
		nnp_l2_fdb_clear_slot_locked(vpriv, (unsigned int)match_idx);
	return rc == 0;
}

/* Caller holds `vpriv->base.datapath_lock` */
static void nnp_l2_fdb_flush_port_locked(struct nnp_kmod_priv *vpriv,
					 u8 hw_port)
{
	unsigned int i;

	if (!vpriv || !vpriv->v2_drv)
		return;
	for (i = 0U; i < ARRAY_SIZE(vpriv->l2_fdb_shadow); ++i) {
		if (vpriv->l2_fdb_shadow[i].active &&
		    vpriv->l2_fdb_shadow[i].hw_port == hw_port)
			nnp_l2_fdb_drop_slot_locked(vpriv, i);
	}
}

void nnp_kmod_flush_port_l2_fdb(struct nnp_priv *priv, u8 hw_port)
{
	struct nnp_kmod_priv *vpriv;

	if (!priv || hw_port == 0U)
		return;
	vpriv = nnp_from_base(priv);
	mutex_lock(&priv->datapath_lock);
	nnp_l2_fdb_flush_port_locked(vpriv, hw_port);
	mutex_unlock(&priv->datapath_lock);
}

/* Caller holds `vpriv->base.datapath_lock`. Safe for ZX279132 (`pon_hw_port == 0`). */
u32 nnp_kmod_flush_pon_l2b_locked(struct nnp_kmod_priv *vpriv)
{
	u32 evicted = 0U;
	unsigned int i;

	if (!vpriv || !vpriv->v2_drv || !vpriv->base.has_pon_port)
		return 0U;
	for (i = 0U; i < ARRAY_SIZE(vpriv->l2_fdb_shadow); ++i) {
		if (vpriv->l2_fdb_shadow[i].active &&
		    vpriv->l2_fdb_shadow[i].hw_port == vpriv->base.pon_hw_port) {
			nnp_l2_fdb_drop_slot_locked(vpriv, i);
			evicted++;
		}
	}
	nnp_l2b_h_mcast_flush_locked(vpriv);
	return evicted;
}

void nnp_kmod_queue_l2_fdb_resync(struct nnp_kmod_priv *vpriv)
{
	unsigned long flags;

	if (!vpriv)
		return;
	spin_lock_irqsave(&vpriv->l2_fdb_q_lock, flags);
	if (vpriv->l2_fdb_wq)
		queue_work(vpriv->l2_fdb_wq, &vpriv->l2_fdb_resync_work);
	spin_unlock_irqrestore(&vpriv->l2_fdb_q_lock, flags);
}

static void nnp_l2_fdb_apply_one_locked(struct nnp_kmod_priv *vpriv,
					const struct nnp_l2_fdb_event *ev)
{
	struct nnp_l2_fdb_spec spec;
	int match_idx = -1, free_idx = -1;
	int bslot;
	u16 eff_vid12 = ev->vid12 & 0x0fffU;
	u16 alt_evict_vid12 = 0U;
	u8 want_vlan_op = 0U;
	u16 want_egress_tci = 0U;
	u16 want_pon_gem = 0U;
	u16 want_pon_qid9 = 0U;
	bool want_pon_uplink = false;
	bool want_pon_llid0 = false;
	unsigned int i;
	int rc;

	if (!vpriv->v2_drv || !vpriv->v2_drv->fw_loaded)
		return;

	bslot = nnp_l2_bridge_find_locked(vpriv, ev->br_ifindex);
	if (ev->is_add && bslot < 0 && ev->br_ifindex > 0 &&
	    READ_ONCE(vpriv->l2_br_ifindex) <= 0) {
		nnp_kmod_sync_l2_bridge_ports_locked(vpriv);
		bslot = nnp_l2_bridge_find_locked(vpriv, ev->br_ifindex);
	}

	if (bslot >= 0) {
		if (!ev->any_port &&
		    (ev->push_comp_0703 ||
		     ev->hw_port == NNP_NNP_FTTR_UNI_PORT) &&
		    !vpriv->l2_bridges[bslot].is_primary)
			return;
		if (vpriv->l2_bridges[bslot].is_pon_br) {
			u16 pvid = vpriv->l2_bridges[bslot].pon_vid12;
			u16 lvid = vpriv->l2_bridges[bslot].subif_only ?
				   vpriv->l2_bridges[bslot].lan_subif_vid12 :
				   pvid;

			if (ev->any_port) {
				eff_vid12 = pvid;
				if (lvid != pvid)
					alt_evict_vid12 = lvid;
			} else if (ev->is_pon) {
				if (ev->subif_vid != pvid)
					return;
				eff_vid12 = lvid;
				if (ev->is_add) {
					u8 pcp = 0U;
					bool rx_only = false;

					if (nnp_pon_resolve_l2b_uplink(
						    &vpriv->base, pvid,
						    &want_pon_qid9,
						    &want_pon_gem, &pcp,
						    &rx_only,
						    &want_pon_llid0) != 0 ||
					    rx_only)
						return;
					want_pon_uplink = true;
					if (!vpriv->l2_bridges[bslot].subif_only) {
						want_vlan_op = 1U;
						want_egress_tci =
							(u16)(((u16)pcp << 13) | pvid);
					} else if (lvid != pvid) {
						want_vlan_op = 3U;
						want_egress_tci =
							(u16)(((u16)pcp << 13) | pvid);
					}
				}
			} else {
				if (vpriv->l2_bridges[bslot].subif_only) {
					if (ev->subif_vid != lvid)
						return;
				} else if (ev->subif_vid != 0U) {
					return;
				}
				eff_vid12 = pvid;
				if (!vpriv->l2_bridges[bslot].subif_only) {
					want_vlan_op = 2U;
					want_egress_tci = 0U;
				} else if (lvid != pvid) {
					want_vlan_op = 3U;
					want_egress_tci = lvid;
				}
			}
		} else if (vpriv->l2_bridges[bslot].is_primary) {
			int hi = (ev->br_raw_vid != 0U) ?
				 nnp_l2b_h_find_by_br_vid_locked(
					 vpriv, ev->br_ifindex, ev->br_raw_vid) :
				 -1;

			if (hi >= 0) {
				u16 pvid = vpriv->l2b_h_vlans[hi].pon_vid;
				u16 lvid = vpriv->l2b_h_vlans[hi].lan_key_vid;
				u16 bvid = vpriv->l2b_h_vlans[hi].br_vid;

				if (ev->any_port) {
					eff_vid12 = pvid;
					if (lvid != pvid)
						alt_evict_vid12 = lvid;
				} else if (ev->is_pon) {
					if (vpriv->l2b_h_vlans[hi].rx_only ||
					    ev->subif_vid != pvid)
						return;
					eff_vid12 = lvid;
					if (ev->is_add) {
						u8 pcp = 0U;
						bool rx_only = false;

						if (nnp_pon_resolve_l2b_uplink(
							    &vpriv->base, pvid,
							    &want_pon_qid9,
							    &want_pon_gem, &pcp,
							    &rx_only,
							    &want_pon_llid0) != 0 ||
						    rx_only)
							return;
						want_pon_uplink = true;
						if (vpriv->l2b_h_vlans[hi].untagged_lan_hp_mask != 0ULL) {
							want_vlan_op = 1U;
							want_egress_tci =
								(u16)(((u16)pcp << 13) | pvid);
						} else if (bvid != pvid) {
							want_vlan_op = 3U;
							want_egress_tci =
								(u16)(((u16)pcp << 13) | pvid);
						}
					}
				} else {
					if (ev->subif_vid != 0U ||
					    ev->hw_port >= 64U)
						return;
					eff_vid12 = pvid;
					if ((vpriv->l2b_h_vlans[hi].untagged_lan_hp_mask &
					     BIT_ULL(ev->hw_port)) != 0ULL) {
						want_vlan_op = 2U;
						want_egress_tci = 0U;
					} else if ((vpriv->l2b_h_vlans[hi].tagged_lan_hp_mask &
						    BIT_ULL(ev->hw_port)) != 0ULL) {
						if (bvid != pvid) {
							want_vlan_op = 3U;
							want_egress_tci = bvid;
						}
					} else {
						return;
					}
				}
			} else {
				if (ev->is_pon)
					return;
				if (!ev->any_port && ev->subif_vid != 0U)
					return;
				eff_vid12 = (ev->vid12 != 0U) ?
					    (ev->vid12 & 0x0fffU) :
					    vpriv->l2_bridges[bslot].untagged_vid12;
			}
		} else if (vpriv->l2_bridges[bslot].subif_only) {
			if (ev->is_pon || ev->vid12 != 0U)
				return;
			if (!ev->any_port &&
			    ev->subif_vid !=
			    vpriv->l2_bridges[bslot].untagged_vid12)
				return;
			eff_vid12 = vpriv->l2_bridges[bslot].untagged_vid12;
		} else {
			if (ev->is_pon)
				return;
			if (!ev->any_port && ev->subif_vid != 0U)
				return;
			eff_vid12 = (ev->vid12 != 0U) ?
				    (ev->vid12 & 0x0fffU) :
				    vpriv->l2_bridges[bslot].untagged_vid12;
		}
	} else {
		if (ev->is_add || ev->any_port)
			return;
		/* The original bridge may have vanished before the queued
		 * DEL ran. A positive ifindex still identifies its owner.
		 */
		for (i = 0U; i < ARRAY_SIZE(vpriv->l2_fdb_shadow); ++i) {
			if (!vpriv->l2_fdb_shadow[i].active)
				continue;
			if (!ether_addr_equal(vpriv->l2_fdb_shadow[i].dmac,
					      ev->dmac))
				continue;
			if (ev->br_ifindex > 0 &&
			    vpriv->l2_fdb_shadow[i].br_ifindex != ev->br_ifindex)
				continue;
			if (vpriv->l2_fdb_shadow[i].hw_port != ev->hw_port ||
			    vpriv->l2_fdb_shadow[i].ifindex != ev->ifindex)
				continue;
			if (ev->subif_vid != 0U) {
				if (vpriv->l2_fdb_shadow[i].vid12 != ev->subif_vid ||
				    vpriv->l2_fdb_shadow[i].br_raw_vid != ev->br_raw_vid)
					continue;
			} else if (ev->vid12 != 0U) {
				if (vpriv->l2_fdb_shadow[i].vid12 != ev->vid12 ||
				    (ev->hw_port != NNP_NNP_FTTR_UNI_PORT &&
				     vpriv->l2_fdb_shadow[i].br_raw_vid != ev->br_raw_vid))
					continue;
			} else if (vpriv->l2_fdb_shadow[i].br_raw_vid !=
				   ev->br_raw_vid) {
				continue;
			}
			memset(&spec, 0, sizeof(spec));
			memcpy(spec.dmac, vpriv->l2_fdb_shadow[i].dmac, 6U);
			spec.vid12 = vpriv->l2_fdb_shadow[i].vid12;
			rc = nnp_drv_l2_fdb_del(vpriv->v2_drv, &spec);
			if (!rc || rc == -ENOENT)
				nnp_l2_fdb_clear_slot_locked(vpriv, i);
			return;
		}
		return;
	}

	for (i = 0U; i < ARRAY_SIZE(vpriv->l2_fdb_shadow); ++i) {
		if (vpriv->l2_fdb_shadow[i].active) {
			if (vpriv->l2_fdb_shadow[i].vid12 == eff_vid12 &&
			    ether_addr_equal(vpriv->l2_fdb_shadow[i].dmac,
					     ev->dmac)) {
				match_idx = (int)i;
				break;
			}
		} else if (free_idx < 0) {
			free_idx = (int)i;
		}
	}

	memset(&spec, 0, sizeof(spec));
	memcpy(spec.dmac, ev->dmac, 6U);
	spec.vid12 = eff_vid12 & 0x0fffU;
	spec.dst_port6 = ev->hw_port & 0x3fU;
	spec.tm_qid3 = 0U;
	spec.vlan_op = want_vlan_op;
	spec.egress_tci = want_egress_tci;
	spec.static_pin = false;
	spec.push_comp_0703 = ev->push_comp_0703;
	spec.pon_uplink = want_pon_uplink;
	spec.pon_llid0 = want_pon_llid0;
	spec.pon_gem_id16 = want_pon_gem;
	spec.pon_qid9 = want_pon_qid9;

	if (ev->is_add) {
		int slot = match_idx >= 0 ? match_idx : free_idx;
		u16 stat_id = 0U;
		u64 base_pkts = 0ULL;
		bool got_stat = false;

		if (!nnp_l2_bridge_vid_allowed_locked(vpriv, ev->br_ifindex,
						      eff_vid12))
			return;
		/* Never reuse a live destination's stat slot for a different
		 * key, including a destination waiting for SDT1 deletion.
		 */
		if (slot < 0)
			return;
		if (match_idx >= 0 && vpriv->l2_fdb_shadow[slot].has_stat) {
			stat_id = vpriv->l2_fdb_shadow[slot].stat_id;
			base_pkts = vpriv->l2_fdb_shadow[slot].last_pkts;
			spec.stat_slot = NNP_SE_FAST_STAT_KEY0(stat_id);
			got_stat = true;
		} else {
			if (match_idx < 0 && vpriv->l2_fdb_shadow[slot].has_stat)
				nnp_l2_fdb_clear_slot_locked(vpriv,
							     (unsigned int)slot);
			spec.stat_slot = nnp_ft_stat_slot_alloc_locked(
				vpriv, &stat_id, &base_pkts);
			got_stat = (spec.stat_slot != 0U);
		}
		rc = nnp_drv_l2_fdb_upsert_lru(vpriv->v2_drv, &spec);
		if (rc == 0) {
			bool keep_ext = (match_idx >= 0 &&
					 vpriv->l2_fdb_shadow[slot].hw_port ==
						 ev->hw_port &&
					 vpriv->l2_fdb_shadow[slot].ifindex ==
						 ev->ifindex &&
					 vpriv->l2_fdb_shadow[slot].br_ifindex ==
						 ev->br_ifindex &&
					 vpriv->l2_fdb_shadow[slot].br_raw_vid ==
						 ev->br_raw_vid &&
					 vpriv->l2_fdb_shadow[slot].ext_learned);

			vpriv->l2_fdb_shadow[slot].active = true;
			vpriv->l2_fdb_shadow[slot].flush_failures = 0U;
			vpriv->l2_fdb_shadow[slot].has_stat = got_stat;
			vpriv->l2_fdb_shadow[slot].ext_learned = keep_ext;
			vpriv->l2_fdb_shadow[slot].stat_id = stat_id;
			vpriv->l2_fdb_shadow[slot].last_pkts = base_pkts;
			vpriv->l2_fdb_shadow[slot].last_active_jiffies = jiffies;
			memcpy(vpriv->l2_fdb_shadow[slot].dmac, ev->dmac, 6U);
			vpriv->l2_fdb_shadow[slot].vid12 = spec.vid12;
			vpriv->l2_fdb_shadow[slot].br_raw_vid = ev->br_raw_vid;
			vpriv->l2_fdb_shadow[slot].hw_port = ev->hw_port;
			vpriv->l2_fdb_shadow[slot].ifindex = ev->ifindex;
			vpriv->l2_fdb_shadow[slot].br_ifindex = ev->br_ifindex;
			vpriv->l2_fdb_shadow[slot].pon_uplink = spec.pon_uplink;
			vpriv->l2_fdb_shadow[slot].pon_llid0 = spec.pon_llid0;
			vpriv->l2_fdb_shadow[slot].vlan_op = spec.vlan_op;
			vpriv->l2_fdb_shadow[slot].egress_tci16 = spec.egress_tci;
			vpriv->l2_fdb_shadow[slot].pon_gem_id16 = spec.pon_gem_id16;
			vpriv->l2_fdb_shadow[slot].pon_qid9 = spec.pon_qid9;
		} else if (got_stat && (match_idx < 0 ||
					!vpriv->l2_fdb_shadow[slot].has_stat)) {
			nnp_ft_stat_slot_free_locked(vpriv, stat_id);
		}
	} else if (ev->any_port) {
		if (match_idx >= 0) {
			if (vpriv->l2_fdb_shadow[match_idx].br_ifindex !=
			    ev->br_ifindex)
				return;
			rc = nnp_drv_l2_fdb_del(vpriv->v2_drv, &spec);
			if (!rc || rc == -ENOENT)
				nnp_l2_fdb_clear_slot_locked(vpriv, match_idx);
		} else if (vpriv->v2_drv->l2_fdb_installed > 0U &&
			   nnp_l2_bridge_vid_allowed_locked(vpriv,
							    ev->br_ifindex,
							    eff_vid12)) {
			(void)nnp_drv_l2_fdb_del(vpriv->v2_drv, &spec);
		}
		if (alt_evict_vid12 != 0U && alt_evict_vid12 != eff_vid12) {
			for (i = 0U; i < ARRAY_SIZE(vpriv->l2_fdb_shadow); ++i) {
				if (vpriv->l2_fdb_shadow[i].active &&
				    vpriv->l2_fdb_shadow[i].br_ifindex == ev->br_ifindex &&
				    vpriv->l2_fdb_shadow[i].vid12 == alt_evict_vid12 &&
				    ether_addr_equal(vpriv->l2_fdb_shadow[i].dmac, ev->dmac)) {
					nnp_l2_fdb_drop_slot_locked(vpriv, i);
					break;
				}
			}
		}
	} else {
		if (match_idx >= 0) {
			/* The same wired key can represent a PVID or raw zero.
			 * FTTR replay uses normalized VIDs and has its own GEM teardown.
			 */
			if (ev->hw_port != NNP_NNP_FTTR_UNI_PORT &&
			    vpriv->l2_fdb_shadow[match_idx].br_raw_vid != ev->br_raw_vid)
				return;
			if (vpriv->l2_fdb_shadow[match_idx].br_ifindex !=
				    ev->br_ifindex ||
			    vpriv->l2_fdb_shadow[match_idx].hw_port !=
				    ev->hw_port ||
			    vpriv->l2_fdb_shadow[match_idx].ifindex !=
				    ev->ifindex)
				return; /* MAC already moved or owned by another bridge */
			rc = nnp_drv_l2_fdb_del(vpriv->v2_drv, &spec);
			if (!rc || rc == -ENOENT)
				nnp_l2_fdb_clear_slot_locked(vpriv, match_idx);
		} else if (vpriv->v2_drv->l2_fdb_installed > 0U &&
			   nnp_l2_bridge_vid_allowed_locked(vpriv,
							    ev->br_ifindex,
							    eff_vid12)) {
			(void)nnp_drv_l2_fdb_del(vpriv->v2_drv, &spec);
		}
	}
}

/*
 * Periodically poll hardware `SE_STAT` counters on wired `SDT 1` L2-FDB
 * entries and refresh active MACs in Linux `br_fdb` via
 * `SWITCHDEV_FDB_ADD_TO_BRIDGE` so 0-CPU downlink (`SDT 12`) never allows
 * Linux bridge aging to evict live wired LAN/SFP devices from `SDT 1`.
 */
static void nnp_l2_fdb_age_work_fn(struct work_struct *work)
{
	struct nnp_kmod_priv *vpriv =
		container_of(to_delayed_work(work), struct nnp_kmod_priv,
			     l2_fdb_age_work);
	unsigned int i;

	if (!vpriv->v2_drv || !vpriv->v2_drv->fw_loaded)
		goto rearm;

	/* Retry on the next age tick, never from the resync itself. */
	if (READ_ONCE(vpriv->l2_port_retry) && vpriv->l2_fdb_wq)
		queue_work(vpriv->l2_fdb_wq, &vpriv->l2_fdb_resync_work);

	for (i = 0U; i < ARRAY_SIZE(vpriv->l2_fdb_shadow); ++i) {
		u8 dmac[6];
		u16 br_raw_vid = 0U;
		int ifindex = 0, br_ifindex = 0;
		bool refresh = false, expire = false;

		mutex_lock(&vpriv->base.datapath_lock);
		if (vpriv->l2_fdb_shadow[i].active &&
		    !vpriv->l2_fdb_shadow[i].flush_failures &&
		    vpriv->l2_fdb_shadow[i].has_stat &&
		    vpriv->l2_fdb_shadow[i].ifindex > 0) {
			u64 pkts = 0ULL, bytes = 0ULL;

			br_ifindex = vpriv->l2_fdb_shadow[i].br_ifindex;
			if (nnp_se_fast_stat_read(&vpriv->base,
						  vpriv->l2_fdb_shadow[i].stat_id,
						  &pkts, &bytes) == 0 &&
			    pkts > vpriv->l2_fdb_shadow[i].last_pkts) {
				vpriv->l2_fdb_shadow[i].last_pkts = pkts;
				vpriv->l2_fdb_shadow[i].last_active_jiffies = jiffies;
				vpriv->l2_fdb_shadow[i].ext_learned = true;
				memcpy(dmac, vpriv->l2_fdb_shadow[i].dmac, 6U);
				br_raw_vid = vpriv->l2_fdb_shadow[i].br_raw_vid;
				ifindex = vpriv->l2_fdb_shadow[i].ifindex;
				refresh = true;
			} else if (vpriv->l2_fdb_shadow[i].ext_learned &&
				   time_after(jiffies,
					      vpriv->l2_fdb_shadow[i].last_active_jiffies +
					      300UL * HZ)) {
				/*
				 * `SWITCHDEV_FDB_ADD_TO_BRIDGE` sets
				 * `BR_FDB_ADDED_BY_EXT_LEARN` (which disables
				 * Linux bridge aging). Age out HW-idle entries
				 * after 300s so unplugged wired hosts never
				 * stay permanently pinned in `br_fdb`/`SDT 1`.
				 */
				struct nnp_l2_fdb_spec spec;
				int rc;

				memset(&spec, 0, sizeof(spec));
				memcpy(spec.dmac, vpriv->l2_fdb_shadow[i].dmac, 6U);
				spec.vid12 = vpriv->l2_fdb_shadow[i].vid12;
				memcpy(dmac, vpriv->l2_fdb_shadow[i].dmac, 6U);
				br_raw_vid = vpriv->l2_fdb_shadow[i].br_raw_vid;
				ifindex = vpriv->l2_fdb_shadow[i].ifindex;
				rc = nnp_drv_l2_fdb_del(vpriv->v2_drv, &spec);
				if (!rc || rc == -ENOENT) {
					nnp_l2_fdb_clear_slot_locked(vpriv, i);
					expire = true;
				}
			}
		} else if (vpriv->l2_fdb_shadow[i].active &&
			   !vpriv->l2_fdb_shadow[i].flush_failures &&
			   !vpriv->l2_fdb_shadow[i].has_stat &&
			   time_after(jiffies,
				      vpriv->l2_fdb_shadow[i].last_active_jiffies +
				      300UL * HZ)) {
			/* Fallback 300s expiry when shared `SE_STAT` pool was exhausted. */
			struct nnp_l2_fdb_spec spec;
			int rc;

			memset(&spec, 0, sizeof(spec));
			memcpy(spec.dmac, vpriv->l2_fdb_shadow[i].dmac, 6U);
			spec.vid12 = vpriv->l2_fdb_shadow[i].vid12;
			rc = nnp_drv_l2_fdb_del(vpriv->v2_drv, &spec);
			if (!rc || rc == -ENOENT)
				nnp_l2_fdb_clear_slot_locked(vpriv, i);
		}
		mutex_unlock(&vpriv->base.datapath_lock);

		if (refresh || expire) {
			struct switchdev_notifier_fdb_info info = {
				.addr = dmac,
				.vid = br_raw_vid,
				.offloaded = refresh,
			};
			struct net_device *ndev;

			rcu_read_lock();
			ndev = dev_get_by_index_rcu(&init_net, ifindex);
			if (ndev && netif_is_bridge_port(ndev)) {
				struct net_device *br =
					netdev_master_upper_dev_get_rcu(ndev);

				/* The port may have moved while datapath_lock was dropped. */
				if (!br || !netif_is_bridge_master(br) ||
				    br->ifindex != br_ifindex) {
					rcu_read_unlock();
					continue;
				}

				/*
				 * Fallback when `br_raw_vid` is 0 on a bridge
				 * with `vlan_filtering=1`: resolve port PVID
				 * so Linux refreshes/deletes the real entry.
				 */
				if (info.vid == 0U && br_vlan_enabled(br)) {
					u16 pvid = 0U;

					if (br_vlan_get_pvid_rcu(ndev, &pvid) == 0 &&
					    pvid)
						info.vid = pvid;
				}
				call_switchdev_notifiers(
					refresh ? SWITCHDEV_FDB_ADD_TO_BRIDGE :
						  SWITCHDEV_FDB_DEL_TO_BRIDGE,
					ndev, &info.info, NULL);
			}
			rcu_read_unlock();
		}
	}

	mutex_lock(&vpriv->base.datapath_lock);
	if (nnp_l2_retry_flushes_locked(vpriv) && vpriv->l2_fdb_wq)
		queue_work(vpriv->l2_fdb_wq, &vpriv->l2_fdb_resync_work);
	mutex_unlock(&vpriv->base.datapath_lock);

rearm:
	/* RFC 2236 Group Membership Interval (260s) expiry for `l2b_h` Q5 IGMP entries */
	if (vpriv->v2_drv && vpriv->v2_drv->fw_loaded) {
		mutex_lock(&vpriv->base.datapath_lock);
		for (i = 0U; i < NNP_L2B_H_MCAST_MAX; ++i) {
			struct nnp_l2_fdb_spec spec;

			if (!vpriv->l2b_h_mcast[i].active)
				continue;
			if (!time_after(jiffies,
					vpriv->l2b_h_mcast[i].last_report_jiffies +
					260UL * HZ))
				continue;
			memset(&spec, 0, sizeof(spec));
			memcpy(spec.dmac, vpriv->l2b_h_mcast[i].dmac, 6U);
			spec.vid12 = vpriv->l2b_h_mcast[i].pon_vid;
			spec.is_mc2uc = true;
			(void)nnp_drv_l2_fdb_del(vpriv->v2_drv, &spec);
			memset(&vpriv->l2b_h_mcast[i], 0,
			       sizeof(vpriv->l2b_h_mcast[i]));
		}
		mutex_unlock(&vpriv->base.datapath_lock);
	}
	if (vpriv->l2_fdb_wq)
		queue_delayed_work(vpriv->l2_fdb_wq, &vpriv->l2_fdb_age_work,
				   msecs_to_jiffies(20000));
}

static void nnp_l2_fdb_work_fn(struct work_struct *work)
{
	struct nnp_kmod_priv *vpriv =
		container_of(work, struct nnp_kmod_priv, l2_fdb_work);
	LIST_HEAD(batch);
	struct nnp_l2_fdb_event *ev, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&vpriv->l2_fdb_q_lock, flags);
	list_splice_init(&vpriv->l2_fdb_q, &batch);
	vpriv->l2_fdb_q_len = 0U;
	if (!list_empty(&batch))
		WRITE_ONCE(vpriv->l2_fdb_work_busy, true);
	spin_unlock_irqrestore(&vpriv->l2_fdb_q_lock, flags);

	if (list_empty(&batch))
		return;

	mutex_lock(&vpriv->base.datapath_lock);
	list_for_each_entry_safe(ev, tmp, &batch, node) {
		nnp_l2_fdb_apply_one_locked(vpriv, ev);
		list_del(&ev->node);
		kfree(ev);
	}
	mutex_unlock(&vpriv->base.datapath_lock);

	spin_lock_irqsave(&vpriv->l2_fdb_q_lock, flags);
	WRITE_ONCE(vpriv->l2_fdb_work_busy, false);
	spin_unlock_irqrestore(&vpriv->l2_fdb_q_lock, flags);
}

static void nnp_l2_fdb_resync_work_fn(struct work_struct *work)
{
	struct nnp_kmod_priv *vpriv =
		container_of(work, struct nnp_kmod_priv, l2_fdb_resync_work);
	int br_ifidxs[NNP_MAX_L2_BRIDGES];
	unsigned int i, cnt = 0U;

	rtnl_lock();
	mutex_lock(&vpriv->base.datapath_lock);
	nnp_kmod_sync_l2_bridge_ports_locked(vpriv);
	for (i = 0U; i < NNP_MAX_L2_BRIDGES; ++i) {
		if (vpriv->l2_bridges[i].active &&
		    vpriv->l2_bridges[i].br_ifindex > 0)
			br_ifidxs[cnt++] = vpriv->l2_bridges[i].br_ifindex;
	}
	mutex_unlock(&vpriv->base.datapath_lock);
	for (i = 0U; i < cnt; ++i) {
		struct net_device *br =
			__dev_get_by_index(&init_net, br_ifidxs[i]);

		if (br && netif_is_bridge_master(br))
			(void)br_fdb_replay(br, &vpriv->switchdev_nb);
	}
	rtnl_unlock();
}

/*
 * Normalize bridge VLAN ID under RCU: when `vlan_filtering=1` and `raw_vid`
 * equals the port's (or bridge master's) PVID, map `PVID -> 0` so `SDT 1`
 * unicast FDB and `PORT_MDB` multicast keys match untagged frames (`vid12=0`).
 */
static u16 nnp_bridge_normalize_vid_rcu(const struct nnp_kmod_priv *vpriv,
					struct net_device *dev,
					struct net_device *br, u16 raw_vid)
{
	u16 vid12 = raw_vid & 0x0fffU;

	if (vid12 && br && br_vlan_enabled(br)) {
		u16 pvid = 0U;

		/* Never collapse `pon.<vid>` or active `l2b_h` PON VLAN PVIDs to 0. */
		if (vpriv &&
		    (nnp_is_pon_vlan_netdev(&vpriv->base, dev, NULL, NULL) ||
		     nnp_l2b_h_is_pon_br_vid_lockless(vpriv, br->ifindex,
						      vid12)))
			return vid12;
		if (br_vlan_get_pvid_rcu(dev, &pvid) == 0 && vid12 == pvid)
			vid12 = 0U;
	}
	return vid12;
}

static bool nnp_l2_fdb_shadow_has_mac_locked(const struct nnp_kmod_priv *vpriv,
					     const u8 *dmac, u16 vid12)
{
	unsigned int i;

	vid12 &= 0x0fffU;
	for (i = 0U; i < ARRAY_SIZE(vpriv->l2_fdb_shadow); ++i) {
		if (vpriv->l2_fdb_shadow[i].active &&
		    vpriv->l2_fdb_shadow[i].vid12 == vid12 &&
		    ether_addr_equal(vpriv->l2_fdb_shadow[i].dmac, dmac))
			return true;
	}
	return false;
}

static bool nnp_l2_fdb_shadow_has_port_locked(const struct nnp_kmod_priv *vpriv,
					      const u8 *dmac, u16 vid12,
					      u8 hw_port)
{
	unsigned int i;

	vid12 &= 0x0fffU;
	for (i = 0U; i < ARRAY_SIZE(vpriv->l2_fdb_shadow); ++i) {
		if (vpriv->l2_fdb_shadow[i].active &&
		    vpriv->l2_fdb_shadow[i].vid12 == vid12 &&
		    vpriv->l2_fdb_shadow[i].hw_port == hw_port &&
		    ether_addr_equal(vpriv->l2_fdb_shadow[i].dmac, dmac))
			return true;
	}
	return false;
}

struct nnp_fttr_l2_recheck_item {
	u8  mac[ETH_ALEN];
	u16 vid12;
	u8  slot;
	u8  state; /* bit0: confirmed on fttr0, bit1: local/moved elsewhere */
};

struct nnp_fttr_l2_recheck_ctx {
	struct notifier_block nb;
	struct net_device *br;
	struct net_device *fdev;
	struct nnp_fttr_l2_recheck_item *items;
	unsigned int count;
};

static int nnp_fttr_l2_recheck_cb(struct notifier_block *nb,
				  unsigned long event, void *ptr)
{
	struct nnp_fttr_l2_recheck_ctx *ctx =
		container_of(nb, struct nnp_fttr_l2_recheck_ctx, nb);
	struct switchdev_notifier_fdb_info *fdb_info = ptr;
	struct net_device *dev = switchdev_notifier_info_to_dev(ptr);
	unsigned int i;
	u16 norm_vid;

	if (event != SWITCHDEV_FDB_ADD_TO_DEVICE || !dev || !fdb_info ||
	    !fdb_info->addr)
		return NOTIFY_DONE;

	norm_vid = nnp_bridge_normalize_vid_rcu(NULL, dev, ctx->br, fdb_info->vid);
	for (i = 0U; i < ctx->count; ++i) {
		if (ctx->items[i].vid12 != norm_vid ||
		    !ether_addr_equal(ctx->items[i].mac, fdb_info->addr))
			continue;
		if (!fdb_info->is_local && dev == ctx->fdev)
			ctx->items[i].state |= BIT(0);
		else
			ctx->items[i].state |= BIT(1);
	}
	return NOTIFY_DONE;
}

static void nnp_fttr_restore_l2_fdb_slots(struct nnp_kmod_priv *vpriv,
					  const unsigned long *recheck)
{
	struct nnp_fttr_l2_recheck_ctx ctx;
	struct nnp_fttr_l2_recheck_item *items;
	struct net_device *br, *fdev;
	unsigned long flags;
	unsigned int cnt, idx = 0U, slot, i;
	int br_ifidx, fdev_ifidx;
	bool any_confirmed = false;

	cnt = bitmap_weight(recheck, NNP_FTTR_FDB_MAX);
	if (cnt == 0U)
		return;

	items = kcalloc(cnt, sizeof(*items), GFP_KERNEL);
	if (!items)
		return;

	spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
	for_each_set_bit(slot, recheck, NNP_FTTR_FDB_MAX) {
		if (idx >= cnt)
			break;
		if (!vpriv->fttr_fdb[slot].active ||
		    vpriv->fttr_fdb[slot].del_pending ||
		    !vpriv->fttr_fdb[slot].hw_installed)
			continue;
		memcpy(items[idx].mac, vpriv->fttr_fdb[slot].mac, ETH_ALEN);
		items[idx].vid12 = vpriv->fttr_fdb[slot].vid12;
		items[idx].slot = (u8)slot;
		idx++;
	}
	spin_unlock_irqrestore(&vpriv->fttr_fdb_lock, flags);
	if (idx == 0U) {
		kfree(items);
		return;
	}

	rtnl_lock();
	br_ifidx = READ_ONCE(vpriv->l2_br_ifindex);
	fdev = READ_ONCE(vpriv->base.companion_fttr_ndev);
	br = (br_ifidx > 0) ? __dev_get_by_index(&init_net, br_ifidx) : NULL;
	if (!br || !netif_is_bridge_master(br) || !fdev ||
	    !netif_is_bridge_port(fdev) ||
	    netdev_master_upper_dev_get(fdev) != br) {
		rtnl_unlock();
		kfree(items);
		return;
	}
	fdev_ifidx = fdev->ifindex;

	memset(&ctx, 0, sizeof(ctx));
	ctx.nb.notifier_call = nnp_fttr_l2_recheck_cb;
	ctx.br = br;
	ctx.fdev = fdev;
	ctx.items = items;
	ctx.count = idx;
	(void)br_fdb_replay(br, &ctx.nb);

	for (i = 0U; i < idx; ++i) {
		if ((items[i].state & (BIT(0) | BIT(1))) == BIT(0)) {
			any_confirmed = true;
			break;
		}
	}
	if (!any_confirmed) {
		rtnl_unlock();
		kfree(items);
		return;
	}

	/* Lock order matches nnp_l2_fdb_resync_work_fn(): rtnl_lock -> datapath_lock */
	mutex_lock(&vpriv->base.datapath_lock);
	if (!READ_ONCE(vpriv->fttr_up_hw_active) ||
	    READ_ONCE(vpriv->l2_br_ifindex) != br_ifidx ||
	    READ_ONCE(vpriv->base.companion_fttr_ndev) != fdev) {
		mutex_unlock(&vpriv->base.datapath_lock);
		rtnl_unlock();
		kfree(items);
		return;
	}
	for (i = 0U; i < idx; ++i) {
		struct nnp_l2_fdb_event ev;
		u8 onu_id = 0U;
		bool ok;

		if ((items[i].state & (BIT(0) | BIT(1))) != BIT(0))
			continue;
		if (nnp_l2_fdb_shadow_has_mac_locked(vpriv, items[i].mac,
						     items[i].vid12))
			continue;
		slot = items[i].slot;
		spin_lock_irqsave(&vpriv->fttr_fdb_lock, flags);
		ok = vpriv->fttr_fdb[slot].active &&
		     !vpriv->fttr_fdb[slot].del_pending &&
		     vpriv->fttr_fdb[slot].hw_installed &&
		     vpriv->fttr_fdb[slot].vid12 == items[i].vid12 &&
		     ether_addr_equal(vpriv->fttr_fdb[slot].mac, items[i].mac);
		if (ok)
			onu_id = vpriv->fttr_fdb[slot].onu_id;
		spin_unlock_irqrestore(&vpriv->fttr_fdb_lock, flags);
		if (!ok || !nnp_fttr_onu_allowed(vpriv, onu_id))
			continue;
		memset(&ev, 0, sizeof(ev));
		ev.is_add = true;
		ev.hw_port = NNP_NNP_FTTR_UNI_PORT;
		memcpy(ev.dmac, items[i].mac, ETH_ALEN);
		ev.vid12 = items[i].vid12;
		ev.br_raw_vid = items[i].vid12;
		ev.ifindex = fdev_ifidx;
		ev.br_ifindex = br_ifidx;
		nnp_l2_fdb_apply_one_locked(vpriv, &ev);
	}
	mutex_unlock(&vpriv->base.datapath_lock);
	rtnl_unlock();
	kfree(items);
}

static int nnp_switchdev_event(struct notifier_block *nb,
			       unsigned long event, void *ptr)
{
	struct nnp_kmod_priv *vpriv =
		container_of(nb, struct nnp_kmod_priv, switchdev_nb);
	struct net_device *dev = switchdev_notifier_info_to_dev(ptr);
	struct switchdev_notifier_fdb_info *fdb_info;
	struct net_device *br;
	struct nnp_l2_fdb_event *ev;
	unsigned long flags;
	bool is_wired, is_pon_vlan = false, evict_only;
	u8 hw_port = 0U;
	u16 vid12 = 0U, br_raw_vid = 0U, subif_vid = 0U;
	int br_ifindex = 0;

	if ((event != SWITCHDEV_FDB_ADD_TO_DEVICE &&
	     event != SWITCHDEV_FDB_DEL_TO_DEVICE) ||
	    !dev || !vpriv->l2_fdb_wq)
		return NOTIFY_DONE;

	fdb_info = ptr;
	if (!fdb_info || !is_valid_ether_addr(fdb_info->addr))
		return NOTIFY_DONE;

	is_wired = nnp_owns_wired_lan_netdev_ex(&vpriv->base, dev, &hw_port,
						&subif_vid);
	if (!is_wired && vpriv->base.companion_port &&
	    dev == READ_ONCE(vpriv->base.companion_fttr_ndev) &&
	    READ_ONCE(vpriv->fttr_up_hw_active)) {
		is_wired = true;
		hw_port = NNP_NNP_FTTR_UNI_PORT;
		subif_vid = 0U;
	}
	if (!is_wired &&
	    nnp_is_pon_vlan_netdev(&vpriv->base, dev, &hw_port, &subif_vid)) {
		is_wired = true;
		is_pon_vlan = true;
	}
	/*
	 * Linux `fdb_add_entry()` / `br_fdb_external_learn_add()` can move an
	 * FDB entry from a wired LAN port to a Wi-Fi VAP / non-wired port /
	 * bridge local entry without emitting `SWITCHDEV_FDB_DEL_TO_DEVICE`
	 * for the old wired port. Convert any such `ADD` on an active bridge
	 * into a wildcard-port `SDT 1` eviction.
	 */
	evict_only = (!is_wired || fdb_info->is_local);
	if (evict_only && event != SWITCHDEV_FDB_ADD_TO_DEVICE)
		return NOTIFY_DONE;

	br_raw_vid = fdb_info->vid & 0x0fffU;
	rcu_read_lock();
	if (netif_is_bridge_master(dev)) {
		br = dev;
		br_ifindex = br->ifindex;
		vid12 = nnp_bridge_normalize_vid_rcu(vpriv, br, br,
						     fdb_info->vid);
	} else if (netif_is_bridge_port(dev)) {
		br = netdev_master_upper_dev_get_rcu(dev);
		if (br && netif_is_bridge_master(br)) {
			br_ifindex = br->ifindex;
			vid12 = nnp_bridge_normalize_vid_rcu(vpriv, dev, br,
							     fdb_info->vid);
		}
	}
	rcu_read_unlock();

	if (evict_only) {
		if (br_ifindex <= 0 ||
		    !nnp_l2_bridge_is_active_lockless(vpriv, br_ifindex))
			return NOTIFY_DONE;
		if (vpriv->base.companion_port &&
		    READ_ONCE(vpriv->base.companion_fttr_ndev) &&
		    br_ifindex == READ_ONCE(vpriv->l2_br_ifindex))
			nnp_fttr_fdb_evict_mac(vpriv, fdb_info->addr, vid12);
		if (READ_ONCE(vpriv->l2_fdb_q_len) == 0U &&
		    !READ_ONCE(vpriv->l2_fdb_work_busy) &&
		    (!vpriv->v2_drv ||
		     READ_ONCE(vpriv->v2_drv->l2_fdb_installed) == 0U))
			return NOTIFY_DONE;
	} else {
		if (!is_pon_vlan && subif_vid != 0U && vid12 != 0U)
			return NOTIFY_DONE;
		if (vpriv->base.companion_port &&
		    READ_ONCE(vpriv->base.companion_fttr_ndev) &&
		    br_ifindex == READ_ONCE(vpriv->l2_br_ifindex) &&
		    ((event == SWITCHDEV_FDB_ADD_TO_DEVICE &&
		      hw_port != NNP_NNP_FTTR_UNI_PORT) ||
		     (event == SWITCHDEV_FDB_DEL_TO_DEVICE &&
		      hw_port == NNP_NNP_FTTR_UNI_PORT)))
			nnp_fttr_fdb_evict_mac(vpriv, fdb_info->addr, vid12);
		if (event == SWITCHDEV_FDB_ADD_TO_DEVICE) {
			if (br_ifindex <= 0)
				return NOTIFY_DONE;
			if (nnp_l2_bridge_any_active_lockless(vpriv) &&
			    !nnp_l2_bridge_is_active_lockless(vpriv,
							      br_ifindex))
				return NOTIFY_DONE;
		}
	}

	ev = kzalloc(sizeof(*ev), GFP_ATOMIC);
	if (!ev)
		return NOTIFY_DONE;
	ev->is_add = !evict_only && (event == SWITCHDEV_FDB_ADD_TO_DEVICE);
	ev->any_port = evict_only;
	ev->is_pon = !evict_only && is_pon_vlan;
	ev->push_comp_0703 = !evict_only && !is_pon_vlan && subif_vid == 0U &&
			     vpriv->base.companion_port &&
			     dev == READ_ONCE(vpriv->base.companion_lan_ndev);
	memcpy(ev->dmac, fdb_info->addr, 6U);
	ev->vid12 = vid12;
	ev->br_raw_vid = br_raw_vid;
	ev->subif_vid = subif_vid;
	ev->hw_port = hw_port;
	ev->ifindex = dev->ifindex;
	ev->br_ifindex = br_ifindex;

	spin_lock_irqsave(&vpriv->l2_fdb_q_lock, flags);
	if (vpriv->l2_fdb_q_len >= 512U) {
		spin_unlock_irqrestore(&vpriv->l2_fdb_q_lock, flags);
		kfree(ev);
		return NOTIFY_DONE;
	}
	list_add_tail(&ev->node, &vpriv->l2_fdb_q);
	vpriv->l2_fdb_q_len++;
	spin_unlock_irqrestore(&vpriv->l2_fdb_q_lock, flags);

	queue_work(vpriv->l2_fdb_wq, &vpriv->l2_fdb_work);
	return NOTIFY_DONE;
}

static int nnp_switchdev_blocking_event(struct notifier_block *nb,
					unsigned long event, void *ptr)
{
	struct nnp_kmod_priv *vpriv =
		container_of(nb, struct nnp_kmod_priv, switchdev_blocking_nb);
	struct net_device *dev = switchdev_notifier_info_to_dev(ptr);
	struct switchdev_notifier_port_attr_info *attr_info;
	const struct switchdev_attr *attr;
	u8 hw_port = 0U;

	if (!dev || !vpriv->v2_drv)
		return NOTIFY_DONE;
	if (event == SWITCHDEV_PORT_OBJ_ADD ||
	    event == SWITCHDEV_PORT_OBJ_DEL) {
		const struct switchdev_notifier_port_obj_info *obj_info = ptr;
		int pbr = READ_ONCE(vpriv->l2_br_ifindex);

		if (obj_info && obj_info->obj &&
		    obj_info->obj->id == SWITCHDEV_OBJ_ID_PORT_VLAN) {
			const struct switchdev_obj_port_vlan *vlan =
				SWITCHDEV_OBJ_PORT_VLAN(obj_info->obj);

			if ((pbr > 0 && dev->ifindex == pbr) ||
			    nnp_wifi_resolve_netdev_vport(vpriv, dev, NULL,
							  NULL, NULL))
				nnp_wifi_notify_bridge_event(pbr);

			if (vlan->vid >= NNP_L2_PSEUDO_VID_MIN &&
			    vlan->vid <= NNP_L2_PSEUDO_VID_TOP) {
				u16 vidx = vlan->vid - NNP_L2_PSEUDO_VID_MIN;
				bool edge = false;

				mutex_lock(&vpriv->base.datapath_lock);
				if (event == SWITCHDEV_PORT_OBJ_ADD &&
				    !vlan->changed) {
					if (vpriv->br_pseudo_vid_ref[vidx] == 0U)
						edge = true;
					if (vpriv->br_pseudo_vid_ref[vidx] < U16_MAX)
						vpriv->br_pseudo_vid_ref[vidx]++;
				} else if (event == SWITCHDEV_PORT_OBJ_DEL &&
					   vpriv->br_pseudo_vid_ref[vidx] > 0U) {
					vpriv->br_pseudo_vid_ref[vidx]--;
					if (vpriv->br_pseudo_vid_ref[vidx] == 0U)
						edge = true;
				}
				mutex_unlock(&vpriv->base.datapath_lock);
				if (edge)
					nnp_kmod_queue_l2_fdb_resync(vpriv);
			} else if (vpriv->base.has_pon_port &&
				   (nnp_is_pon_vlan_netdev(&vpriv->base, dev,
							   NULL, NULL) ||
				    (pbr > 0 && (dev->ifindex == pbr ||
						 nnp_owns_wired_lan_netdev_ex(
							 &vpriv->base, dev,
							 NULL, NULL))))) {
				/* Re-sync `l2b_h` (`br-lan` VLAN-filtered PON bridge) on VLAN edits */
				nnp_kmod_queue_l2_fdb_resync(vpriv);
			}
		} else if (obj_info && obj_info->obj &&
			 obj_info->obj->id == SWITCHDEV_OBJ_ID_PORT_MDB) {
			const struct switchdev_obj_port_mdb *mdb =
				SWITCHDEV_OBJ_PORT_MDB(obj_info->obj);
			u16 subif_vid = 0U;
			bool is_wired = nnp_owns_wired_lan_netdev_ex(
						&vpriv->base, dev, &hw_port,
						&subif_vid) &&
					!(vpriv->base.companion_port &&
					  dev == READ_ONCE(vpriv->base.companion_lan_ndev)) &&
					hw_port < 64U;
			bool is_add = (event == SWITCHDEV_PORT_OBJ_ADD);
			int br_ifindex = 0, bslot;
			int match = -1, free_i = -1;
			unsigned int mi, ni, nw_cnt = 0U;
			u16 norm_vid = mdb->vid & 0x0fffU;
			u16 mdb_vid12 = 0U;
			struct nnp_l2_fdb_spec spec;

			if (!is_multicast_ether_addr(mdb->addr) ||
			    is_broadcast_ether_addr(mdb->addr) ||
			    !netif_is_bridge_port(dev))
				return NOTIFY_DONE;
			/*
			 * Ignore `pon.<vid>` / `pon.<mcast_vid>` ports in `PORT_MDB`
			 * so uplink PON subinterfaces never pollute `non_wired_ifidx[]`
			 * and block 1-subscriber IPTV hardware offload.
			 */
			if (nnp_is_pon_vlan_netdev(&vpriv->base, dev, NULL, NULL))
				return NOTIFY_DONE;

			rcu_read_lock();
			{
				struct net_device *br =
					netdev_master_upper_dev_get_rcu(dev);

				if (br && netif_is_bridge_master(br)) {
					br_ifindex = br->ifindex;
					norm_vid = nnp_bridge_normalize_vid_rcu(
						vpriv, dev, br, mdb->vid);
				}
			}
			rcu_read_unlock();
			if (br_ifindex <= 0)
				return NOTIFY_DONE;

			mutex_lock(&vpriv->base.datapath_lock);
			bslot = nnp_l2_bridge_find_locked(vpriv, br_ifindex);
			if (bslot < 0) {
				mutex_unlock(&vpriv->base.datapath_lock);
				return NOTIFY_DONE;
			}
			{
				bool is_pon_mc = false;
				u8 mc_vlan_op = 0U;
				u16 mc_egress_tci = 0U;
				int l2b_h_idx = -1;

				if (vpriv->l2_bridges[bslot].is_pon_br) {
					u16 p_rx_vid =
						vpriv->l2_bridges[bslot].pon_mcast_vid12 ?
						vpriv->l2_bridges[bslot].pon_mcast_vid12 :
						vpriv->l2_bridges[bslot].pon_vid12;
					u16 l_vid = vpriv->l2_bridges[bslot].lan_subif_vid12;

					if (vpriv->l2_bridges[bslot].subif_only) {
						if (is_wired && subif_vid != l_vid) {
							mutex_unlock(&vpriv->base.datapath_lock);
							return NOTIFY_DONE;
						}
						if (l_vid != p_rx_vid) {
							mc_vlan_op = 3U;
							mc_egress_tci = l_vid;
						}
					} else {
						if (is_wired && subif_vid != 0U) {
							mutex_unlock(&vpriv->base.datapath_lock);
							return NOTIFY_DONE;
						}
						mc_vlan_op = 2U; /* POP PON mcast tag -> untagged STB */
					}
					mdb_vid12 = p_rx_vid;
					is_pon_mc = true;
				} else if (vpriv->l2_bridges[bslot].is_primary &&
					   (mdb->vid & 0x0fffU) != 0U) {
					u16 raw_mvid = mdb->vid & 0x0fffU;
					unsigned int hi;

					for (hi = 0U; hi < NNP_L2B_H_MAX_VLANS; ++hi) {
						if (!vpriv->l2b_h_vlans[hi].active ||
						    vpriv->l2b_h_vlans[hi].br_ifindex != br_ifindex ||
						    vpriv->l2b_h_vlans[hi].br_vid != raw_mvid)
							continue;
						if (l2b_h_idx < 0 ||
						    vpriv->l2b_h_vlans[hi].rx_only)
							l2b_h_idx = (int)hi;
					}
					if (l2b_h_idx >= 0) {
						if (is_wired && subif_vid != 0U) {
							mutex_unlock(&vpriv->base.datapath_lock);
							return NOTIFY_DONE;
						}
						mdb_vid12 = vpriv->l2b_h_vlans[l2b_h_idx].pon_vid;
						is_pon_mc = true;
					} else {
						if (is_wired && subif_vid != 0U) {
							mutex_unlock(&vpriv->base.datapath_lock);
							return NOTIFY_DONE;
						}
						mdb_vid12 = norm_vid ? norm_vid :
							    vpriv->l2_bridges[bslot].untagged_vid12;
					}
				} else if (vpriv->l2_bridges[bslot].subif_only) {
					if (norm_vid != 0U ||
					    (is_wired &&
					     subif_vid !=
					     vpriv->l2_bridges[bslot].untagged_vid12)) {
						mutex_unlock(&vpriv->base.datapath_lock);
						return NOTIFY_DONE;
					}
					mdb_vid12 = vpriv->l2_bridges[bslot].untagged_vid12;
				} else {
					if (is_wired && subif_vid != 0U) {
						mutex_unlock(&vpriv->base.datapath_lock);
						return NOTIFY_DONE;
					}
					mdb_vid12 = norm_vid ? norm_vid :
						    vpriv->l2_bridges[bslot].untagged_vid12;
				}
				if (!nnp_l2_bridge_vid_allowed_locked(vpriv, br_ifindex,
								      mdb_vid12)) {
					mutex_unlock(&vpriv->base.datapath_lock);
					return NOTIFY_DONE;
				}
				for (mi = 0U; mi < ARRAY_SIZE(vpriv->mdb_shadow); ++mi) {
					if (vpriv->mdb_shadow[mi].active) {
						if (vpriv->mdb_shadow[mi].vid12 ==
							    mdb_vid12 &&
						    vpriv->mdb_shadow[mi].br_ifindex ==
							    br_ifindex &&
						    ether_addr_equal(
							    vpriv->mdb_shadow[mi].addr,
							    mdb->addr)) {
							match = (int)mi;
							break;
						}
					} else if (free_i < 0) {
						free_i = (int)mi;
					}
				}
				if (match < 0 && is_add && free_i >= 0) {
					match = free_i;
					vpriv->mdb_shadow[match].active = true;
					vpriv->mdb_shadow[match].pon_mcast = is_pon_mc;
					vpriv->mdb_shadow[match].flush_failures = 0U;
					memcpy(vpriv->mdb_shadow[match].addr, mdb->addr, 6U);
					vpriv->mdb_shadow[match].vid12 = mdb_vid12;
					vpriv->mdb_shadow[match].br_ifindex = br_ifindex;
					vpriv->mdb_shadow[match].port_mask = 0ULL;
					memset(vpriv->mdb_shadow[match].non_wired_ifidx, 0,
					       sizeof(vpriv->mdb_shadow[match].non_wired_ifidx));
				}
				if (match >= 0) {
					u64 pm;

					if (is_wired) {
						if (is_add)
							vpriv->mdb_shadow[match].port_mask |=
								BIT_ULL(hw_port);
						else
							vpriv->mdb_shadow[match].port_mask &=
								~BIT_ULL(hw_port);
					} else if (dev->ifindex > 0) {
						int nfree = -1;
						bool found = false;

						for (ni = 0U;
						     ni < ARRAY_SIZE(vpriv->mdb_shadow[match].non_wired_ifidx);
						     ++ni) {
							int cur = vpriv->mdb_shadow[match].non_wired_ifidx[ni];

							if (cur == dev->ifindex) {
								found = true;
								if (!is_add)
									vpriv->mdb_shadow[match].non_wired_ifidx[ni] = 0;
								break;
							}
							if (cur == 0 && nfree < 0)
								nfree = (int)ni;
						}
						if (is_add && !found && nfree >= 0)
							vpriv->mdb_shadow[match].non_wired_ifidx[nfree] =
								dev->ifindex;
					}
					for (ni = 0U;
					     ni < ARRAY_SIZE(vpriv->mdb_shadow[match].non_wired_ifidx);
					     ++ni) {
						if (vpriv->mdb_shadow[match].non_wired_ifidx[ni] > 0)
							nw_cnt++;
					}
					pm = vpriv->mdb_shadow[match].port_mask;
					memset(&spec, 0, sizeof(spec));
					memcpy(spec.dmac, mdb->addr, 6U);
					spec.vid12 = mdb_vid12;
					if (hweight64(pm) == 1U && nw_cnt == 0U &&
					    vpriv->v2_drv->fw_loaded) {
						u8 dst_hp = (u8)__ffs64(pm);

						if (l2b_h_idx >= 0) {
							u16 bvid = vpriv->l2b_h_vlans[l2b_h_idx].br_vid;
							u16 pvid = vpriv->l2b_h_vlans[l2b_h_idx].pon_vid;

							if ((vpriv->l2b_h_vlans[l2b_h_idx].untagged_lan_hp_mask &
							     BIT_ULL(dst_hp)) != 0ULL) {
								mc_vlan_op = 2U;
								mc_egress_tci = 0U;
							} else if (bvid != pvid) {
								mc_vlan_op = 3U;
								mc_egress_tci = bvid;
							} else {
								mc_vlan_op = 0U;
								mc_egress_tci = 0U;
							}
						}
						/* DED-07: Strictly 1 wired-only subscriber -> HW L2 mcast */
						spec.dst_port6 = dst_hp;
						spec.is_mc2uc = true;
						spec.mc2uc_rewrite_dmac = false;
						spec.vlan_op = mc_vlan_op;
						spec.egress_tci = mc_egress_tci;
						vpriv->mdb_shadow[match].pon_mcast = is_pon_mc;
						vpriv->mdb_shadow[match].vlan_op = mc_vlan_op;
						vpriv->mdb_shadow[match].egress_tci16 = mc_egress_tci;
						if (!nnp_drv_l2_fdb_upsert_lru(vpriv->v2_drv,
									      &spec))
							vpriv->mdb_shadow[match].flush_failures = 0U;
					} else {
						/* 0, Wi-Fi, or >=2 subscribers -> Q2 MCDT CPU repl */
						nnp_l2_mdb_drop_slot_locked(vpriv, match);
					}
				}
			}
			mutex_unlock(&vpriv->base.datapath_lock);
		}
		return NOTIFY_DONE;
	}
	if (event != SWITCHDEV_PORT_ATTR_SET)
		return NOTIFY_DONE;
	attr_info = ptr;
	attr = attr_info->attr;
	if (!attr)
		return NOTIFY_DONE;
	if (attr->id == SWITCHDEV_ATTR_ID_BRIDGE_VLAN_FILTERING) {
		int pbr = READ_ONCE(vpriv->l2_br_ifindex);
		bool do_resync = false;

		mutex_lock(&vpriv->base.datapath_lock);
		if (nnp_l2_bridge_find_locked(vpriv, dev->ifindex) >= 0) {
			nnp_l2_fdb_flush_bridge_locked(vpriv, dev->ifindex);
			do_resync = true;
		} else if (pbr <= 0 && netif_is_bridge_master(dev)) {
			nnp_l2_fdb_flush_all_locked(vpriv);
			do_resync = true;
		}
		mutex_unlock(&vpriv->base.datapath_lock);
		if (do_resync) {
			if (vpriv->l2_fdb_wq)
				queue_work(vpriv->l2_fdb_wq,
					   &vpriv->l2_fdb_resync_work);
			if (pbr > 0 && dev->ifindex == pbr)
				nnp_wifi_notify_bridge_event(pbr);
		}
		return NOTIFY_DONE;
	}
	if (attr->id != SWITCHDEV_ATTR_ID_PORT_BRIDGE_FLAGS)
		return NOTIFY_DONE;
	if (!nnp_owns_netdev(&vpriv->base, dev, &hw_port)) {
		if ((attr->u.brport_flags.mask & BR_ISOLATED) &&
		    nnp_wifi_resolve_netdev_vport(vpriv, dev, NULL, NULL,
						  NULL))
			nnp_wifi_notify_bridge_event(
				READ_ONCE(vpriv->l2_br_ifindex));
		return NOTIFY_DONE;
	}
	if (attr->u.brport_flags.mask & ~(BR_ISOLATED | BR_HAIRPIN_MODE))
		return NOTIFY_DONE;

	mutex_lock(&vpriv->base.datapath_lock);
	if (attr->u.brport_flags.mask & BR_ISOLATED) {
		bool iso = (attr->u.brport_flags.val & BR_ISOLATED) != 0UL;

		(void)nnp_drv_set_port_bridge_isolation(
			vpriv->v2_drv, hw_port, iso, iso ? 1U : 0U);
	}
	if (attr->u.brport_flags.mask & BR_HAIRPIN_MODE) {
		u8 hm = (hw_port == NNP_NNP_FTTR_UNI_PORT) ?
			NNP_NNP_HAIRPIN_DROP_OR_ISOLATE :
			((attr->u.brport_flags.val & BR_HAIRPIN_MODE) ?
			 NNP_NNP_HAIRPIN_HW_FORWARD :
			 NNP_NNP_HAIRPIN_DROP_OR_ISOLATE);

		(void)nnp_drv_set_port_hairpin_mode(
			vpriv->v2_drv, hw_port, hm);
	}
	mutex_unlock(&vpriv->base.datapath_lock);
	attr_info->handled = true;
	return NOTIFY_OK;
}

static int nnp_netevent_cb(struct notifier_block *nb,
			   unsigned long event, void *ptr)
{
	struct nnp_kmod_priv *vpriv =
		container_of(nb, struct nnp_kmod_priv, netevent_nb);

	if (event == NETEVENT_NEIGH_UPDATE) {
		const struct neighbour *n = ptr;

		if (n && (n->nud_state & NUD_VALID) && !n->dead)
			nnp_coord_inval_soe_async(
				vpriv, NNP_COORD_INVAL_F_SOE_OUTER_SOFT);
		else
			nnp_coord_inval_soe_async(
				vpriv, NNP_COORD_INVAL_F_SOE_OUTER);
	}
	return NOTIFY_DONE;
}

static int nnp_netdev_event(struct notifier_block *nb,
			    unsigned long event, void *ptr)
{
	struct nnp_kmod_priv *vpriv =
		container_of(nb, struct nnp_kmod_priv, netdev_nb);
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	u8 hw_port = 0U;
	u16 subif_vid = 0U;
	bool is_wired_lan, is_wifi_vap, is_pon_vlan;

	if (!dev)
		return NOTIFY_DONE;
	if (event == NETDEV_UP || event == NETDEV_DOWN ||
	    event == NETDEV_CHANGE || event == NETDEV_CHANGEADDR ||
	    event == NETDEV_CHANGEMTU || event == NETDEV_GOING_DOWN ||
	    event == NETDEV_UNREGISTER)
		nnp_coord_inval_soe_async(vpriv, NNP_COORD_INVAL_F_SOE_OUTER);
	if ((event == NETDEV_REGISTER || event == NETDEV_UNREGISTER) &&
	    is_vlan_dev(dev) &&
	    vlan_dev_vlan_proto(dev) == htons(ETH_P_8021Q)) {
		u16 vid = vlan_dev_vlan_id(dev);

		if (vid >= NNP_L2_PSEUDO_VID_MIN &&
		    vid <= NNP_L2_PSEUDO_VID_TOP) {
			mutex_lock(&vpriv->base.datapath_lock);
			nnp_kmod_sync_l2_bridge_ports_locked(vpriv);
			mutex_unlock(&vpriv->base.datapath_lock);
		}
	}
	if (vpriv->base.companion_port &&
	    dev == READ_ONCE(vpriv->base.companion_fttr_ndev)) {
		if (event == NETDEV_UP || event == NETDEV_DOWN ||
		    event == NETDEV_UNREGISTER || event == NETDEV_CHANGEUPPER) {
			mutex_lock(&vpriv->base.datapath_lock);
			if (event == NETDEV_DOWN || event == NETDEV_UNREGISTER)
				nnp_l2_fdb_flush_port_locked(
					vpriv, NNP_NNP_FTTR_UNI_PORT);
			(void)nnp_fttr_up_hw_sync_locked(vpriv);
			mutex_unlock(&vpriv->base.datapath_lock);
		}
		return NOTIFY_DONE;
	}
	is_wired_lan = nnp_owns_wired_lan_netdev_ex(&vpriv->base, dev,
						    &hw_port, &subif_vid);
	is_wifi_vap = !is_wired_lan &&
		      (nnp_wifi_resolve_netdev_vport(vpriv, dev, NULL, NULL,
						     NULL) ||
		       dev->ieee80211_ptr != NULL);
	is_pon_vlan = !is_wired_lan && !is_wifi_vap &&
		      nnp_is_pon_vlan_netdev(&vpriv->base, dev, &hw_port,
					     &subif_vid);
	if (!is_wired_lan && !is_wifi_vap && !is_pon_vlan)
		return NOTIFY_DONE;

	switch (event) {
	case NETDEV_CHANGEUPPER: {
		struct netdev_notifier_changeupper_info *info = ptr;
		struct net_device *upper = info ? info->upper_dev : NULL;
		bool replay_upper = false;

		if (!upper || !netif_is_bridge_master(upper))
			break;
		mutex_lock(&vpriv->base.datapath_lock);
		if ((is_wired_lan || is_pon_vlan) && !info->linking)
			nnp_l2_fdb_flush_ifindex_locked(vpriv, dev->ifindex);
		nnp_kmod_sync_l2_bridge_ports_locked(vpriv);
		if ((is_wired_lan || is_pon_vlan) && info->linking &&
		    nnp_l2_bridge_find_locked(vpriv, upper->ifindex) >= 0)
			replay_upper = true;
		mutex_unlock(&vpriv->base.datapath_lock);
		if (is_wifi_vap)
			nnp_wifi_notify_bridge_event(
				READ_ONCE(vpriv->l2_br_ifindex));
		if (replay_upper)
			(void)br_fdb_replay(upper, &vpriv->switchdev_nb);
		break;
	}
	case NETDEV_DOWN:
	case NETDEV_UNREGISTER:
		if (is_wired_lan) {
			mutex_lock(&vpriv->base.datapath_lock);
			if (subif_vid != 0U)
				nnp_l2_fdb_flush_ifindex_locked(vpriv,
								dev->ifindex);
			else
				nnp_l2_fdb_flush_port_locked(vpriv, hw_port);
			mutex_unlock(&vpriv->base.datapath_lock);
		} else if (is_pon_vlan) {
			mutex_lock(&vpriv->base.datapath_lock);
			nnp_l2_fdb_flush_ifindex_locked(vpriv, dev->ifindex);
			nnp_kmod_sync_l2_bridge_ports_locked(vpriv);
			mutex_unlock(&vpriv->base.datapath_lock);
		}
		break;
	default:
		break;
	}
	return NOTIFY_DONE;
}

static u64 nnp_live_plcr_clk_hz(struct nnp_priv *priv)
{
	unsigned long vco = zx279133_p1376_rate_get();
	unsigned long stock_vco = zx279133_p1376_stock_rate_get();

	if (!priv)
		return NNP_PLCR_CLK_HZ;
	if (priv->is_zx279132) {
		struct nnp_kmod_priv *vpriv = nnp_from_base(priv);
		u32 pc_mux = 3U;

		/*
		 * ZX279132 SE PLCR ticks on pon_core_clk / 2:
		 *   pc_mux=3 -> pll_lsp/2 (1000 MHz) -> 500 MHz (default)
		 *   pc_mux=2 -> pll_2458m/2 (vco/2)  -> vco/4 (589.8..800 MHz OC)
		 *   pc_mux=0 -> 1100 MHz             -> 550 MHz
		 *   pc_mux=1 -> 125 MHz              -> 62.5 MHz
		 */
		if (vpriv->topcrm_base)
			pc_mux = (readl(vpriv->topcrm_base + 0x0cU) >> 4) & 3U;
		else if (vco && stock_vco &&
			 stock_vco != ZX279133_P1376_STOCK_HZ &&
			 vco != stock_vco)
			pc_mux = 2U;

		switch (pc_mux) {
		case 0U:
			return 550000000ULL;
		case 1U:
			return 62500000ULL;
		case 2U:
			if (!vco || !stock_vco ||
			    stock_vco == ZX279133_P1376_STOCK_HZ)
				return 614400000ULL;
			return (u64)(vco / 4UL);
		case 3U:
		default:
			return NNP_PLCR_CLK_HZ_132;
		}
	}
	if (!vco || !stock_vco || vco == stock_vco)
		return NNP_PLCR_CLK_HZ;
	return (u64)(vco / 4UL);
}

static int nnp_p1376_notifier_cb(struct notifier_block *nb,
				 unsigned long action, void *data)
{
	struct nnp_priv *priv = container_of(nb, struct nnp_priv, oc_nb);
	struct nnp_kmod_priv *vpriv = nnp_from_base(priv);

	(void)action;
	(void)data;
	mutex_lock(&priv->datapath_lock);
	if (priv->hw_ready && vpriv->v2_drv)
		(void)nnp_drv_set_plcr_clk_hz(vpriv->v2_drv,
					      nnp_live_plcr_clk_hz(priv));
	mutex_unlock(&priv->datapath_lock);

	if (READ_ONCE(priv->hw_ready))
		nnp_oc_recalibrate(priv);
	return NOTIFY_OK;
}

static int nnp_plat_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct device_node *child_np;
	struct nnp_kmod_priv *vpriv;
	struct nnp_priv *priv;
	struct net_device *ndev;
	struct nnp_netdev_priv *np;
	struct nnp_hw_ops hw_ops;
	const char *def_fw;
	const char *label = NULL;
	u32 prop_hw_port = 5U, prop_xmac = 0U, i;
	bool primary_registered = false;
	int ret;

	vpriv = devm_kzalloc(dev, sizeof(*vpriv), GFP_KERNEL);
	if (!vpriv)
		return -ENOMEM;
	priv = &vpriv->base;
	priv->dev = dev;

	vpriv->v2_drv = vzalloc(sizeof(*vpriv->v2_drv));
	vpriv->probe_ws = vzalloc(sizeof(*vpriv->probe_ws));
	vpriv->probe_json_buf = vzalloc(NNP_PROBE_JSON_BUF_CAP);
	if (!vpriv->v2_drv || !vpriv->probe_ws || !vpriv->probe_json_buf) {
		ret = -ENOMEM;
		goto err_vfree;
	}

	priv->is_zx279132 = of_device_is_compatible(dev->of_node,
						    "zte,zx279132-nppt");
	vpriv->caps = priv->is_zx279132 ? &nnp_chip_caps_132 :
					  &nnp_chip_caps_133;
	(void)of_property_read_u32(dev->of_node, "zte,primary-xmac",
				   &prop_xmac);
	priv->primary_xmac_idx = (prop_xmac <= 1U) ? prop_xmac : 0U;
	(void)of_property_read_u32(dev->of_node, "zte,primary-hw-port",
				   &prop_hw_port);
	priv->primary_hw_port = (prop_hw_port >= 1U && prop_hw_port <= 6U) ?
				(u8)prop_hw_port : NNP_DEFAULT_PRIMARY_HW_PORT;

	priv->multi_port_mode = of_property_read_bool(dev->of_node,
						      "zte,direct-multi-port");
	child_np = of_get_child_by_name(dev->of_node, "ge-ports");
	if (child_np && of_device_is_available(child_np))
		priv->multi_port_mode = true;
	of_node_put(child_np);

	child_np = of_get_child_by_name(dev->of_node, "pon");
	if (child_np && of_device_is_available(child_np))
		priv->has_pon_port = true;
	of_node_put(child_np);

	for_each_available_child_of_node(dev->of_node, child_np) {
		if (of_device_is_compatible(child_np,
					    "zte,zx279133-lan-conduit")) {
			priv->has_lan_conduit = true;
			of_node_put(child_np);
			break;
		}
	}
	if (priv->has_lan_conduit) {
		atomic_set(&priv->lan_datapath_refs, 0);
		priv->lan_service.ops = &nnp_lan_service_ops;
	}

	if (of_property_present(dev->of_node, "zte,companion-pcs-handle")) {
		u32 cx = 0U, cp = 5U;

		(void)of_property_read_u32(dev->of_node, "zte,companion-xmac",
					   &cx);
		(void)of_property_read_u32(dev->of_node,
					   "zte,companion-hw-port", &cp);
		if (cx > 1U || cx == priv->primary_xmac_idx ||
		    cp < 1U || cp > 6U || cp == priv->primary_hw_port) {
			dev_err(dev,
				"invalid companion XMAC%u/port%u (primary XMAC%u/port%u)\n",
				cx, cp, priv->primary_xmac_idx,
				priv->primary_hw_port);
			ret = -EINVAL;
			goto err_vfree;
		}
		priv->comp_own_xmac = true;
		priv->comp_xmac_idx = (u8)cx;
		priv->comp_hw_port = (u8)cp;
		priv->companion_port = true;
	} else {
		priv->comp_own_xmac = false;
		priv->comp_xmac_idx = (u8)priv->primary_xmac_idx;
		priv->comp_hw_port = priv->primary_hw_port;
		if (of_property_read_bool(dev->of_node, "zte,companion-port") ||
		    of_property_present(dev->of_node, "zte,companion-lan") ||
		    of_property_read_bool(dev->of_node,
					  "zte,companion-miniolt") ||
		    of_property_read_bool(dev->of_node, "zte,companion-fttr"))
			priv->companion_port = true;
	}

	(void)nnp_pon_resolve_hw_port(priv->primary_hw_port,
				      &priv->pon_hw_port);

	mutex_init(&priv->combo_lock);
	mutex_init(&priv->xmac_lock);
	mutex_init(&priv->datapath_lock);
	mutex_init(&priv->np_ind_lock);
	INIT_WORK(&priv->companion_pace_work, nnp_companion_pace_work_fn);
	spin_lock_init(&priv->gate_lock);
	spin_lock_init(&priv->tx_lock);
	spin_lock_init(&priv->q0_tx_lock);
	spin_lock_init(&priv->irq_lock);
	spin_lock_init(&vpriv->probe_cap.lock);

	for (i = 0U; i < NNP_NUM_CLOCKS; ++i)
		priv->clocks[i].id = nnp_clock_names[i];
	ret = devm_clk_bulk_get(dev, NNP_NUM_CLOCKS, priv->clocks);
	if (ret) {
		dev_err_probe(dev, ret, "failed to get NPPT clocks\n");
		goto err_vfree;
	}
	for (i = 0U; i < NNP_NUM_CLOCKS; ++i)
		priv->clk_was_enabled[i] =
			__clk_is_enabled(priv->clocks[i].clk);
	ret = clk_bulk_prepare_enable(NNP_NUM_CLOCKS, priv->clocks);
	if (ret)
		goto err_vfree;
	vpriv->clocks_enabled_by_us = true;

	priv->nppt_base = devm_platform_ioremap_resource(pdev, 0);
	if (IS_ERR(priv->nppt_base)) {
		ret = PTR_ERR(priv->nppt_base);
		goto err_clk;
	}
	priv->pps_base = devm_platform_ioremap_resource_byname(pdev, "pps");
	if (IS_ERR(priv->pps_base)) {
		ret = PTR_ERR(priv->pps_base);
		goto err_clk;
	}

	ret = nnp_map_rmem(dev, 0, NNP_BMU_MIN_MEM_SIZE, &priv->bmu_phys,
			   &priv->bmu_size, &priv->bmu_mem);
	if (ret)
		goto err_clk;
	priv->bmu_normal_count = (priv->bmu_size >= NNP_BMU_ONU_MEM_SIZE) ?
				 NNP_BMU_ONU_NORMAL_COUNT :
				 NNP_BMU_NORMAL_COUNT;

	ret = nnp_map_rmem(dev, 1, NNP_SE_HASH_REQ_SIZE, &priv->se_hash_phys,
			   &priv->se_hash_size, &priv->se_hash_mem);
	if (ret)
		goto err_clk;
	ret = nnp_map_rmem(dev, 2, NNP_IDM_REQ_SIZE, &priv->idm_phys,
			   &priv->idm_size, &priv->idm_mem);
	if (ret)
		goto err_clk;

	priv->pon_route = syscon_regmap_lookup_by_phandle(dev->of_node,
							  "zte,pon-route");
	if (IS_ERR(priv->pon_route))
		priv->pon_route = NULL;
	priv->idm_cci = syscon_regmap_lookup_by_phandle(dev->of_node,
							"zte,idm-cci");
	if (IS_ERR(priv->idm_cci))
		priv->idm_cci = NULL;

	ret = nnp_map_pon_hw_if_available(vpriv);
	if (ret)
		goto err_clk;
	if (vpriv->has_pon_hw)
		priv->has_pon_port = true;

	ret = dma_set_mask_and_coherent(dev, DMA_BIT_MASK(32));
	if (ret)
		goto err_clk;

	priv->rx_descs = dmam_alloc_coherent(
		dev,
		sizeof(*priv->rx_descs) * NNP_IDM_RX_QUEUES *
		NNP_IDM_RX_RING_SIZE,
		&priv->rx_descs_dma, GFP_KERNEL);
	priv->rx_normal_bp = dmam_alloc_coherent(
		dev, 0x4000U, &priv->rx_normal_bp_dma, GFP_KERNEL);
	priv->tx_descs = dmam_alloc_coherent(
		dev,
		sizeof(*priv->tx_descs) * NNP_IDM_TX_QUEUES *
		NNP_IDM_TX_DEPTH,
		&priv->tx_descs_dma, GFP_KERNEL);
	if (priv->has_pon_port) {
		priv->q0_tx_buf = dmam_alloc_coherent(
			dev, NNP_IDM_Q0_SLOTS * NNP_IDM_Q0_SLOT_BYTES,
			&priv->q0_tx_dma, GFP_KERNEL);
	}
	if (!priv->rx_descs || !priv->rx_normal_bp || !priv->tx_descs ||
	    (priv->has_pon_port && !priv->q0_tx_buf)) {
		ret = -ENOMEM;
		goto err_clk;
	}

	/*
	 * Allocate rx_pool as 8 contiguous 1 MiB (order-8) chunks for O(1)
	 * L1-resident DMA->index reverse lookup; fall back to kmalloc per buf.
	 */
	{
		unsigned int c;
		bool chunks_ok = true;
		const size_t chunk_bytes = (size_t)NNP_RX_CHUNK_BUFS *
					   NNP_RX_CHUNK_STRIDE;

		for (c = 0U; c < NNP_RX_CHUNK_COUNT; ++c) {
			void *cv = (void *)__get_free_pages(
				GFP_KERNEL | __GFP_NOWARN, NNP_RX_CHUNK_ORDER);
			dma_addr_t cd;

			if (!cv) {
				chunks_ok = false;
				break;
			}
			cd = dma_map_single(dev, cv, chunk_bytes,
					    DMA_BIDIRECTIONAL);
			if (dma_mapping_error(dev, cd) ||
			    upper_32_bits(cd) != 0U ||
			    upper_32_bits(cd + chunk_bytes - 1U) != 0U ||
			    nnp_idm_validate_rx_dma_buf(
				    (u64)(cd + NNP_RX_HEADROOM),
				    NNP_RX_BUF_BYTES) != 0) {
				if (!dma_mapping_error(dev, cd))
					dma_unmap_single(dev, cd, chunk_bytes,
							 DMA_BIDIRECTIONAL);
				free_pages((unsigned long)cv,
					   NNP_RX_CHUNK_ORDER);
				chunks_ok = false;
				break;
			}
			priv->rx_chunk_virt[c] = cv;
			priv->rx_chunk_dma_base[c] = cd;
			priv->rx_chunk_dma[c] = lower_32_bits(cd + NNP_RX_HEADROOM);
		}
		if (chunks_ok) {
			priv->rx_chunks_ok = true;
			for (c = 0U; c < NNP_RX_CHUNK_COUNT; ++c) {
				unsigned int j;

				for (j = 0U; j < NNP_RX_CHUNK_BUFS; ++j) {
					u32 idx = (c << 8) | j;
					size_t off = (size_t)j *
						     NNP_RX_CHUNK_STRIDE;

					priv->rx_pool[idx].base_virt =
						(u8 *)priv->rx_chunk_virt[c] + off;
					priv->rx_pool[idx].base_dma =
						priv->rx_chunk_dma_base[c] + off;
					priv->rx_pool[idx].virt =
						(u8 *)priv->rx_pool[idx].base_virt +
						NNP_RX_HEADROOM;
					priv->rx_pool[idx].dma =
						priv->rx_pool[idx].base_dma +
						NNP_RX_HEADROOM;
				}
			}
		} else {
			for (c = 0U; c < NNP_RX_CHUNK_COUNT; ++c) {
				if (priv->rx_chunk_virt[c]) {
					dma_unmap_single(
						dev, priv->rx_chunk_dma_base[c],
						chunk_bytes, DMA_BIDIRECTIONAL);
					free_pages((unsigned long)
							   priv->rx_chunk_virt[c],
						   NNP_RX_CHUNK_ORDER);
					priv->rx_chunk_virt[c] = NULL;
				}
			}
			for (i = 0U; i < NNP_IDM_RX_BUF_COUNT; ++i) {
				void *bvirt = kmalloc(NNP_RX_ALLOC_BYTES,
						      GFP_KERNEL);
				dma_addr_t bdma;

				if (!bvirt) {
					ret = -ENOMEM;
					goto err_rx_pool;
				}
				bdma = dma_map_single(dev, bvirt,
						      NNP_RX_ALLOC_BYTES,
						      DMA_BIDIRECTIONAL);
				if (dma_mapping_error(dev, bdma) ||
				    upper_32_bits(bdma) != 0U ||
				    upper_32_bits(bdma + NNP_RX_ALLOC_BYTES - 1U) != 0U ||
				    nnp_idm_validate_rx_dma_buf(
					    (u64)(bdma + NNP_RX_HEADROOM),
					    NNP_RX_BUF_BYTES) != 0) {
					if (!dma_mapping_error(dev, bdma))
						dma_unmap_single(
							dev, bdma,
							NNP_RX_ALLOC_BYTES,
							DMA_BIDIRECTIONAL);
					kfree(bvirt);
					ret = -ENOMEM;
					goto err_rx_pool;
				}
				priv->rx_pool[i].base_virt = bvirt;
				priv->rx_pool[i].base_dma = bdma;
				priv->rx_pool[i].virt = (u8 *)bvirt +
							NNP_RX_HEADROOM;
				priv->rx_pool[i].dma = bdma + NNP_RX_HEADROOM;
			}
		}
	}

	/* Bare-metal cold reset of NPPT / BMU / TM / SE / IRAM (`CP-DBG-01`) */
	mutex_lock(&priv->datapath_lock);
	mutex_lock(&priv->np_ind_lock);
	ret = nnp_hw_cold_reset_tm_se_locked(priv);
	if (!ret)
		nnp_hw_prepare_gephy_smac(priv);
	mutex_unlock(&priv->np_ind_lock);
	mutex_unlock(&priv->datapath_lock);
	if (ret) {
		dev_err(dev, "nnp bare-metal cold reset failed: %d\n", ret);
		goto err_rx_pool;
	}

	nnp_populate_hw_ops(&hw_ops);
	ret = nnp_drv_init(vpriv->v2_drv, vpriv->caps->chip_id,
			      &hw_ops, vpriv);
	if (ret)
		goto err_quiesce;
	vpriv->v2_drv->pon_hw_port = priv->pon_hw_port;
	(void)nnp_drv_set_plcr_clk_hz(vpriv->v2_drv,
				      nnp_live_plcr_clk_hz(priv));

	ret = nnp_ext_hooks_init(vpriv);
	if (ret)
		goto err_quiesce;

	ret = nnp_wifi_accel_init(vpriv);
	if (ret)
		goto err_quiesce;

#ifdef NNP_HAS_XLATE_OFFLOAD
	ret = nnp_xlate_offload_init(vpriv);
	if (ret)
		goto err_quiesce;
#endif

	if (fw_name && fw_name[0])
		def_fw = fw_name;
	else if (priv->has_pon_port)
		def_fw = priv->is_zx279132 ? NNP_FW_SUBDIR "/zx279132/nnp.bin" :
					     NNP_FW_SUBDIR "/zx279133/nnp.bin";
	else
		def_fw = priv->is_zx279132 ? NNP_FW_SUBDIR "/zx279132/nnp-eth.bin" :
					     NNP_FW_SUBDIR "/zx279133/nnp-eth.bin";

	if (!defer_fw) {
		ret = nnp_load_fw_from_fs(vpriv, def_fw, false);
		if (ret) {
			dev_err(dev, "failed to load V2 firmware '%s': %d\n",
				def_fw, ret);
			goto err_quiesce;
		}
	}

	ndev = alloc_etherdev(sizeof(*np));
	if (!ndev) {
		ret = -ENOMEM;
		goto err_quiesce;
	}
	SET_NETDEV_DEV(ndev, dev);
	if (!of_property_read_string(dev->of_node, "label", &label) &&
	    label && label[0] && dev_valid_name(label))
		strscpy(ndev->name, label, IFNAMSIZ);
	ndev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;
	if (of_get_ethdev_address(dev->of_node, ndev))
		eth_hw_addr_random(ndev);
	ndev->netdev_ops = &nnp_netdev_ops;
	ndev->ethtool_ops = &nnp_ethtool_ops;
	nnp_setup_netdev_features(ndev);
	np = netdev_priv(ndev);
	np->core = priv;
	np->hw_port = priv->primary_hw_port;
	np->mac_idx = (u8)priv->primary_xmac_idx;
	np->is_primary_xmac = true;
	priv->primary_ndev = ndev;

	ret = nnp_xmac_probe_init(priv, ndev);
	if (ret) {
		dev_err(dev, "nnp_xmac_probe_init failed: %d\n", ret);
		goto err_free_ndev;
	}
	ret = nnp_comp_xmac_probe_init(priv);
	if (ret) {
		nnp_xmac_remove_cleanup(priv);
		goto err_free_ndev;
	}

	spin_lock_init(&vpriv->rx_bp_lock);
	priv->rx_irq = platform_get_irq_byname(pdev, "rx");
	priv->local_irq = platform_get_irq_byname(pdev, "local-test");
	vpriv->idm_irq = platform_get_irq_byname(pdev, "idm");

	vpriv->rx_group_mask[0] = NNP_IDM_RX_GROUP0_MASK;
	vpriv->rx_group_mask[1] = (priv->local_irq > 0) ?
				  NNP_IDM_RX_GROUP1_MASK : 0U;
	vpriv->rx_group_mask[2] = (vpriv->idm_irq > 0) ?
				  NNP_IDM_RX_GROUP2_MASK : 0U;
	if (!vpriv->rx_group_mask[1])
		vpriv->rx_group_mask[0] |= NNP_IDM_RX_GROUP1_MASK;
	if (!vpriv->rx_group_mask[2])
		vpriv->rx_group_mask[0] |= NNP_IDM_RX_GROUP2_MASK;

	netif_napi_add_weight(ndev, &priv->napi, nnp_napi_poll, 128);
	napi_enable(&priv->napi);
	if (vpriv->rx_group_mask[1]) {
		netif_napi_add_weight(ndev, &vpriv->local_napi,
				      nnp_local_napi_poll, 128);
		napi_enable(&vpriv->local_napi);
		vpriv->local_napi_enabled = true;
	}
	if (vpriv->rx_group_mask[2]) {
		netif_napi_add_weight(ndev, &vpriv->wifi_napi,
				      nnp_wifi_napi_poll, 128);
		napi_enable(&vpriv->wifi_napi);
		vpriv->wifi_napi_enabled = true;
	}

	ret = nnp_idm_rings_prepare(priv);
	if (ret)
		goto err_napi;

	if (priv->rx_irq > 0) {
		ret = request_irq(priv->rx_irq, nnp_rx_irq, 0,
				  NNP_IRQ_RX_NAME, priv);
		if (ret) {
			priv->rx_irq = -1;
			goto err_napi;
		}
		irq_set_affinity_and_hint(
			priv->rx_irq,
			cpumask_of(cpumask_local_spread(0, dev_to_node(dev))));
	}
	if (priv->local_irq > 0) {
		ret = request_irq(priv->local_irq, nnp_local_irq, 0,
				  NNP_IRQ_LOCAL_NAME, priv);
		if (ret) {
			priv->local_irq = -1;
			goto err_rx_irq;
		}
		irq_set_affinity_and_hint(
			priv->local_irq,
			cpumask_of(cpumask_local_spread(
				num_online_cpus() > 1 ? 1 : 0,
				dev_to_node(dev))));
	}
	if (vpriv->idm_irq > 0) {
		ret = request_irq(vpriv->idm_irq, nnp_wifi_irq, 0,
				  NNP_IRQ_IDM_NAME, priv);
		if (ret) {
			vpriv->idm_irq = -1;
			goto err_local_irq;
		}
		irq_set_affinity_and_hint(
			vpriv->idm_irq,
			cpumask_of(cpumask_local_spread(
				num_online_cpus() > 2 ? 2 :
				(num_online_cpus() > 1 ? 1 : 0),
				dev_to_node(dev))));
	}
	/* FG-092: Initialize `v2_ft` BEFORE `register_netdev`! */
	ret = nnp_flow_offload_init(vpriv, hw_flow_offload);
	if (ret)
		goto err_idm_irq;

	ret = register_netdev(ndev);
	if (ret)
		goto err_idm_irq;
	primary_registered = true;
	if (priv->combo_capable) {
		if (sysfs_create_group(&ndev->dev.kobj,
				       &nnp_combo_attr_group) == 0)
			priv->combo_sysfs_created = true;
		else
			dev_warn(dev, "nnp: combo_media sysfs creation failed\n");
	}

	ret = nnp_register_ge_ports(priv);
	if (ret)
		goto err_unreg_primary;

	ret = nnp_register_companion_ports(priv);
	if (ret)
		goto err_unreg_primary;

	/* CRITICAL (`CP-DBG-01`): Store `&vpriv->base` for `nnp_pon_probe`! */
	platform_set_drvdata(pdev, priv);
	ret = nnp_pon_populate_child(priv);
	if (ret) {
		dev_err(dev, "nnp_pon_populate_child failed: %d\n", ret);
		goto err_unreg_primary;
	}
	ret = nnp_populate_lan_children(priv);
	if (ret) {
		dev_err(dev, "nnp_populate_lan_children failed: %d\n", ret);
		goto err_unreg_primary;
	}
	ret = nnp_register_tap_netdev(priv);
	if (ret)
		dev_warn(dev, "nnp-tap0 mirror netdev skipped: %d\n", ret);

	/* Unmask IDM RX IRQs only after all netdevs have allocated `tstats`. */
	{
		unsigned long irq_flags;

		spin_lock_irqsave(&priv->irq_lock, irq_flags);
		priv->idm_int_mask &= ~NNP_IDM_RX_IRQ_MASK;
		writel(priv->idm_int_mask,
		       priv->nppt_base + NNP_IDM_BASE + 0x0040U);
		spin_unlock_irqrestore(&priv->irq_lock, irq_flags);
	}

	spin_lock_init(&vpriv->fttr_fdb_lock);
	vpriv->fttr_hairpin_en = true;
	INIT_WORK(&vpriv->fttr_sync_work, nnp_fttr_sync_work_fn);
	if (READ_ONCE(priv->companion_fttr_ndev)) {
		if (sysfs_create_group(&dev->kobj, &nnp_fttr_attr_group) == 0)
			vpriv->fttr_sysfs_created = true;
		else
			dev_warn(dev, "nnp: FTTR sysfs group creation failed\n");
	}
	seqlock_init(&vpriv->l2b_h_snap_lock);
	spin_lock_init(&vpriv->l2b_h_igmp_lock);
	INIT_LIST_HEAD(&vpriv->l2b_h_igmp_q);
	INIT_WORK(&vpriv->l2b_h_igmp_work, nnp_l2b_h_igmp_work_fn);
	spin_lock_init(&vpriv->l2_fdb_q_lock);
	INIT_LIST_HEAD(&vpriv->l2_fdb_q);
	INIT_WORK(&vpriv->l2_fdb_work, nnp_l2_fdb_work_fn);
	INIT_WORK(&vpriv->l2_fdb_resync_work, nnp_l2_fdb_resync_work_fn);
	INIT_DELAYED_WORK(&vpriv->l2_fdb_age_work, nnp_l2_fdb_age_work_fn);
	vpriv->l2_fdb_wq = alloc_ordered_workqueue("nnp-l2fdb", 0);
	if (vpriv->l2_fdb_wq)
		queue_delayed_work(vpriv->l2_fdb_wq, &vpriv->l2_fdb_age_work,
				   msecs_to_jiffies(20000));
	vpriv->switchdev_nb.notifier_call = nnp_switchdev_event;
	if (register_switchdev_notifier(&vpriv->switchdev_nb) == 0)
		vpriv->switchdev_nb_registered = true;
	vpriv->switchdev_blocking_nb.notifier_call =
		nnp_switchdev_blocking_event;
	if (register_switchdev_blocking_notifier(
		    &vpriv->switchdev_blocking_nb) == 0)
		vpriv->switchdev_blocking_nb_registered = true;
	vpriv->netdev_nb.notifier_call = nnp_netdev_event;
	if (register_netdevice_notifier(&vpriv->netdev_nb) == 0)
		vpriv->netdev_nb_registered = true;
	if (nnp_coord_init(vpriv) == 0) {
		vpriv->inetaddr_nb.notifier_call = nnp_inetaddr_event;
		if (register_inetaddr_notifier(&vpriv->inetaddr_nb) == 0)
			vpriv->inetaddr_nb_registered = true;
#if IS_ENABLED(CONFIG_IPV6)
		vpriv->inet6addr_nb.notifier_call = nnp_inet6addr_event;
		if (register_inet6addr_notifier(&vpriv->inet6addr_nb) == 0)
			vpriv->inet6addr_nb_registered = true;
#endif
		vpriv->netevent_nb.notifier_call = nnp_netevent_cb;
		if (register_netevent_notifier(&vpriv->netevent_nb) == 0)
			vpriv->netevent_nb_registered = true;
		(void)nnp_soe_core_init(vpriv);
	}
	if (vpriv->v2_drv && vpriv->v2_drv->fw_loaded) {
		mutex_lock(&priv->datapath_lock);
		(void)nnp_drv_soe_tnl_flush_all(vpriv->v2_drv);
		nnp_kmod_sync_l2_bridge_ports_locked(vpriv);
		mutex_unlock(&priv->datapath_lock);
		if (vpriv->l2_fdb_wq)
			queue_work(vpriv->l2_fdb_wq,
				   &vpriv->l2_fdb_resync_work);
	}

#ifdef CONFIG_DEBUG_FS
	priv->dbg_dir = debugfs_create_dir(NNP_DBG_DIR_NAME, NULL);
	if (!IS_ERR_OR_NULL(priv->dbg_dir)) {
		debugfs_create_file("status", 0444, priv->dbg_dir,
				    vpriv, &nnp_dbg_status_fops);
		debugfs_create_file("soe", 0444, priv->dbg_dir,
				    vpriv, &nnp_dbg_soe_fops);
		debugfs_create_file("soe_ctl", 0644, priv->dbg_dir,
				    vpriv, &nnp_dbg_soe_ctl_fops);
		debugfs_create_file("tables", 0444, priv->dbg_dir,
				    vpriv, &nnp_dbg_tables_fops);
		debugfs_create_file("hw_snapshot", 0444, priv->dbg_dir,
				    vpriv, &nnp_dbg_hw_snapshot_fops);
		debugfs_create_file("me_stats", 0444, priv->dbg_dir,
				    vpriv, &nnp_dbg_me_stats_fops);
		debugfs_create_file("ft_stats", 0444, priv->dbg_dir,
				    vpriv, &nnp_dbg_ft_stats_fops);
		debugfs_create_file("ft_ctl", 0200, priv->dbg_dir,
				    vpriv, &nnp_dbg_ft_ctl_fops);
		debugfs_create_file("probe_results.json", 0444, priv->dbg_dir,
				    vpriv, &nnp_dbg_probe_results_fops);
		debugfs_create_file("probe_hw_diag", 0444, priv->dbg_dir,
				    vpriv, &nnp_dbg_probe_hw_diag_fops);
		debugfs_create_file("ab_compare", 0444, priv->dbg_dir,
				    vpriv, &nnp_dbg_ab_compare_fops);
		debugfs_create_file("fttr_fdb", 0444, priv->dbg_dir,
				    vpriv, &nnp_dbg_fttr_fdb_fops);
		debugfs_create_file("ctl", 0200, priv->dbg_dir,
				    vpriv, &nnp_dbg_ctl_fops);
		nnp_ctl_cdev_register_debugfs(vpriv, priv->dbg_dir);
	}
#endif
	ret = nnp_ctl_cdev_init(vpriv);
	if (ret)
		dev_warn(dev, "nnp: /dev/nnp registration failed: %d\n",
			 ret);

	priv->oc_nb.notifier_call = nnp_p1376_notifier_cb;
	if (zx279133_p1376_notifier_register(&priv->oc_nb) == 0) {
		priv->oc_nb_registered = true;
		mutex_lock(&priv->datapath_lock);
		(void)nnp_drv_set_plcr_clk_hz(vpriv->v2_drv,
					      nnp_live_plcr_clk_hz(priv));
		mutex_unlock(&priv->datapath_lock);
	}

	dev_info(dev,
		 "nnp: bare-metal ready fw=%s end_pc=%u adapter=%u sdts=%u ge=%u pon=%u\n",
		 vpriv->active_fw_path[0] ? vpriv->active_fw_path : "deferred",
		 vpriv->v2_drv->manifest.hdr.pipeline_end_pc,
		 vpriv->v2_drv->manifest.hdr.adapter_start_pc,
		 vpriv->v2_drv->manifest.table_count,
		 priv->ge_port_count, priv->pon_ndev ? 1U : 0U);
	return 0;

err_unreg_primary:
	/* Stop IDM IRQs and NAPI before unregister_netdev frees `tstats`. */
err_idm_irq:
	writel(0x07ffffffU, priv->nppt_base + NNP_IDM_BASE + 0x0040U);
	if (vpriv->idm_irq > 0) {
		irq_update_affinity_hint(vpriv->idm_irq, NULL);
		free_irq(vpriv->idm_irq, priv);
	}
err_local_irq:
	if (priv->local_irq > 0) {
		irq_update_affinity_hint(priv->local_irq, NULL);
		free_irq(priv->local_irq, priv);
	}
err_rx_irq:
	if (priv->rx_irq > 0) {
		irq_update_affinity_hint(priv->rx_irq, NULL);
		free_irq(priv->rx_irq, priv);
	}
err_napi:
	writel(0x07ffffffU, priv->nppt_base + NNP_IDM_BASE + 0x0040U);
	if (vpriv->wifi_napi_enabled) {
		napi_disable(&vpriv->wifi_napi);
		netif_napi_del(&vpriv->wifi_napi);
		vpriv->wifi_napi_enabled = false;
	}
	if (vpriv->local_napi_enabled) {
		napi_disable(&vpriv->local_napi);
		netif_napi_del(&vpriv->local_napi);
		vpriv->local_napi_enabled = false;
	}
	napi_disable(&priv->napi);
	netif_napi_del(&priv->napi);
	if (primary_registered) {
		nnp_depopulate_lan_children(priv);
		nnp_pon_depopulate_child(priv);
		nnp_unregister_companion_ports(priv);
		nnp_unregister_ge_ports(priv);
		if (priv->combo_sysfs_created) {
			sysfs_remove_group(&ndev->dev.kobj,
					   &nnp_combo_attr_group);
			priv->combo_sysfs_created = false;
		}
		unregister_netdev(ndev);
	}
	cancel_work_sync(&priv->companion_pace_work);
	nnp_comp_xmac_remove_cleanup(priv);
	nnp_xmac_remove_cleanup(priv);
err_free_ndev:
	free_netdev(ndev);
	priv->primary_ndev = NULL;
err_quiesce:
	if (priv->oc_nb_registered) {
		zx279133_p1376_notifier_unregister(&priv->oc_nb);
		priv->oc_nb_registered = false;
	}
	if (vpriv->netevent_nb_registered) {
		unregister_netevent_notifier(&vpriv->netevent_nb);
		vpriv->netevent_nb_registered = false;
	}
#if IS_ENABLED(CONFIG_IPV6)
	if (vpriv->inet6addr_nb_registered) {
		unregister_inet6addr_notifier(&vpriv->inet6addr_nb);
		vpriv->inet6addr_nb_registered = false;
	}
#endif
	if (vpriv->inetaddr_nb_registered) {
		unregister_inetaddr_notifier(&vpriv->inetaddr_nb);
		vpriv->inetaddr_nb_registered = false;
	}
	nnp_soe_core_exit(vpriv);
	nnp_coord_free(vpriv);
#ifdef NNP_HAS_XLATE_OFFLOAD
	nnp_xlate_offload_exit(vpriv);
#endif
	nnp_wifi_accel_exit(vpriv);
	nnp_ext_hooks_exit(vpriv);
	nnp_hw_quiesce(priv);
err_rx_pool:
	if (priv->rx_chunks_ok) {
		unsigned int c;
		const size_t chunk_bytes = (size_t)NNP_RX_CHUNK_BUFS *
					   NNP_RX_CHUNK_STRIDE;

		for (c = 0U; c < NNP_RX_CHUNK_COUNT; ++c) {
			if (priv->rx_chunk_virt[c]) {
				dma_unmap_single(dev, priv->rx_chunk_dma_base[c],
						 chunk_bytes, DMA_BIDIRECTIONAL);
				free_pages((unsigned long)priv->rx_chunk_virt[c],
					   NNP_RX_CHUNK_ORDER);
				priv->rx_chunk_virt[c] = NULL;
			}
		}
		priv->rx_chunks_ok = false;
	} else {
		for (i = 0U; i < NNP_IDM_RX_BUF_COUNT; ++i) {
			if (priv->rx_pool[i].base_virt) {
				dma_unmap_single(dev, priv->rx_pool[i].base_dma,
						 NNP_RX_ALLOC_BYTES,
						 DMA_BIDIRECTIONAL);
				kfree(priv->rx_pool[i].base_virt);
				priv->rx_pool[i].base_virt = NULL;
				priv->rx_pool[i].virt = NULL;
			}
		}
	}
err_clk:
	nnp_clocks_put_safe(vpriv);
err_vfree:
	vfree(vpriv->probe_json_buf);
	vfree(vpriv->probe_ws);
	vfree(vpriv->v2_drv);
	return ret;
}

static void nnp_remove(struct platform_device *pdev)
{
	struct nnp_priv *priv = platform_get_drvdata(pdev);
	struct nnp_kmod_priv *vpriv;
	struct net_device *tap;
	u32 i;

	if (!priv)
		return;
	vpriv = nnp_from_base(priv);

	if (priv->oc_nb_registered) {
		zx279133_p1376_notifier_unregister(&priv->oc_nb);
		priv->oc_nb_registered = false;
	}
	tap = READ_ONCE(priv->tap_ndev);
	WRITE_ONCE(priv->tap_ndev, NULL);
	if (vpriv->netdev_nb_registered) {
		unregister_netdevice_notifier(&vpriv->netdev_nb);
		vpriv->netdev_nb_registered = false;
	}
	if (vpriv->netevent_nb_registered) {
		unregister_netevent_notifier(&vpriv->netevent_nb);
		vpriv->netevent_nb_registered = false;
	}
#if IS_ENABLED(CONFIG_IPV6)
	if (vpriv->inet6addr_nb_registered) {
		unregister_inet6addr_notifier(&vpriv->inet6addr_nb);
		vpriv->inet6addr_nb_registered = false;
	}
#endif
	if (vpriv->inetaddr_nb_registered) {
		unregister_inetaddr_notifier(&vpriv->inetaddr_nb);
		vpriv->inetaddr_nb_registered = false;
	}
	if (vpriv->switchdev_blocking_nb_registered) {
		unregister_switchdev_blocking_notifier(
			&vpriv->switchdev_blocking_nb);
		vpriv->switchdev_blocking_nb_registered = false;
	}
	if (vpriv->switchdev_nb_registered) {
		unregister_switchdev_notifier(&vpriv->switchdev_nb);
		vpriv->switchdev_nb_registered = false;
	}
	if (vpriv->fttr_sysfs_created) {
		sysfs_remove_group(&pdev->dev.kobj, &nnp_fttr_attr_group);
		vpriv->fttr_sysfs_created = false;
	}
	if (vpriv->l2_fdb_wq) {
		struct workqueue_struct *wq;
		struct nnp_l2_fdb_event *ev, *tmp;
		unsigned long flags;

		spin_lock_irqsave(&vpriv->l2_fdb_q_lock, flags);
		wq = vpriv->l2_fdb_wq;
		vpriv->l2_fdb_wq = NULL;
		spin_unlock_irqrestore(&vpriv->l2_fdb_q_lock, flags);

		cancel_work_sync(&vpriv->fttr_sync_work);
		cancel_delayed_work_sync(&vpriv->l2_fdb_age_work);
		cancel_work_sync(&vpriv->l2_fdb_resync_work);
		cancel_work_sync(&vpriv->l2_fdb_work);
		cancel_work_sync(&vpriv->l2b_h_igmp_work);
		destroy_workqueue(wq);
		{
			struct nnp_l2b_h_igmp_ev *iev, *itmp;

			spin_lock_irqsave(&vpriv->l2b_h_igmp_lock, flags);
			list_for_each_entry_safe(iev, itmp,
						 &vpriv->l2b_h_igmp_q, node) {
				list_del(&iev->node);
				kfree(iev);
			}
			vpriv->l2b_h_igmp_q_len = 0U;
			spin_unlock_irqrestore(&vpriv->l2b_h_igmp_lock, flags);
		}
		spin_lock_irqsave(&vpriv->l2_fdb_q_lock, flags);
		list_for_each_entry_safe(ev, tmp, &vpriv->l2_fdb_q, node) {
			list_del(&ev->node);
			kfree(ev);
		}
		vpriv->l2_fdb_q_len = 0U;
		spin_unlock_irqrestore(&vpriv->l2_fdb_q_lock, flags);
	}
	nnp_ctl_cdev_exit(vpriv);
	nnp_soe_core_exit(vpriv);
	nnp_coord_quiesce(vpriv);
#ifdef NNP_HAS_XLATE_OFFLOAD
	nnp_xlate_offload_exit(vpriv);
#endif
	nnp_wifi_accel_exit(vpriv);
	nnp_ext_hooks_exit(vpriv);
	nnp_flow_offload_fini(vpriv);
#ifdef CONFIG_DEBUG_FS
	debugfs_remove_recursive(priv->dbg_dir);
	priv->dbg_dir = NULL;
#endif
	nnp_coord_free(vpriv);
	/* Stop IDM IRQs and NAPI before unregister_netdev frees `tstats`. */
	writel(0x07ffffffU, priv->nppt_base + NNP_IDM_BASE + 0x0040U);
	if (vpriv->idm_irq > 0) {
		irq_update_affinity_hint(vpriv->idm_irq, NULL);
		free_irq(vpriv->idm_irq, priv);
	}
	if (priv->local_irq > 0) {
		irq_update_affinity_hint(priv->local_irq, NULL);
		free_irq(priv->local_irq, priv);
	}
	if (priv->rx_irq > 0) {
		irq_update_affinity_hint(priv->rx_irq, NULL);
		free_irq(priv->rx_irq, priv);
	}

	if (vpriv->wifi_napi_enabled) {
		napi_disable(&vpriv->wifi_napi);
		netif_napi_del(&vpriv->wifi_napi);
		vpriv->wifi_napi_enabled = false;
	}
	if (vpriv->local_napi_enabled) {
		napi_disable(&vpriv->local_napi);
		netif_napi_del(&vpriv->local_napi);
		vpriv->local_napi_enabled = false;
	}
	napi_disable(&priv->napi);
	netif_napi_del(&priv->napi);

	if (tap)
		unregister_netdev(tap);
	nnp_depopulate_lan_children(priv);
	nnp_pon_depopulate_child(priv);
	nnp_unregister_companion_ports(priv);
	nnp_unregister_ge_ports(priv);
	if (priv->combo_sysfs_created && priv->primary_ndev) {
		sysfs_remove_group(&priv->primary_ndev->dev.kobj,
				   &nnp_combo_attr_group);
		priv->combo_sysfs_created = false;
	}
	if (priv->primary_ndev)
		unregister_netdev(priv->primary_ndev);
	cancel_work_sync(&priv->companion_pace_work);

	mutex_lock(&priv->datapath_lock);
	nnp_drv_shutdown(vpriv->v2_drv);
	mutex_unlock(&priv->datapath_lock);

	nnp_hw_quiesce(priv);
	nnp_comp_xmac_remove_cleanup(priv);
	nnp_xmac_remove_cleanup(priv);
	if (tap)
		free_netdev(tap);
	if (priv->primary_ndev) {
		free_netdev(priv->primary_ndev);
		priv->primary_ndev = NULL;
	}

	spin_lock_bh(&priv->tx_lock);
	for (i = 0U; i < NNP_IDM_TX_DEPTH; ++i) {
		if (priv->tx_slots[i].slot_type == NNP_TX_SLOT_SKB &&
		    priv->tx_slots[i].skb) {
			dma_unmap_single(priv->dev, priv->tx_slots[i].dma,
					 priv->tx_slots[i].len, DMA_TO_DEVICE);
			dev_kfree_skb_any(priv->tx_slots[i].skb);
			priv->tx_slots[i].skb = NULL;
		}
	}
	spin_unlock_bh(&priv->tx_lock);

	if (priv->rx_chunks_ok) {
		unsigned int c;
		const size_t chunk_bytes = (size_t)NNP_RX_CHUNK_BUFS *
					   NNP_RX_CHUNK_STRIDE;

		for (c = 0U; c < NNP_RX_CHUNK_COUNT; ++c) {
			if (priv->rx_chunk_virt[c]) {
				dma_unmap_single(priv->dev,
						 priv->rx_chunk_dma_base[c],
						 chunk_bytes, DMA_BIDIRECTIONAL);
				free_pages((unsigned long)priv->rx_chunk_virt[c],
					   NNP_RX_CHUNK_ORDER);
				priv->rx_chunk_virt[c] = NULL;
			}
		}
		priv->rx_chunks_ok = false;
	} else {
		for (i = 0U; i < NNP_IDM_RX_BUF_COUNT; ++i) {
			if (priv->rx_pool[i].base_virt) {
				dma_unmap_single(priv->dev,
						 priv->rx_pool[i].base_dma,
						 NNP_RX_ALLOC_BYTES,
						 DMA_BIDIRECTIONAL);
				kfree(priv->rx_pool[i].base_virt);
				priv->rx_pool[i].base_virt = NULL;
				priv->rx_pool[i].virt = NULL;
			}
		}
	}

	nnp_clocks_put_safe(vpriv);
	vfree(vpriv->probe_json_buf);
	vfree(vpriv->probe_ws);
	vfree(vpriv->v2_drv);
	vpriv->probe_json_buf = NULL;
	vpriv->probe_ws = NULL;
	vpriv->v2_drv = NULL;
}

static void nnp_shutdown(struct platform_device *pdev)
{
	struct nnp_priv *priv = platform_get_drvdata(pdev);

	if (priv)
		nnp_hw_quiesce(priv);
}

static const struct of_device_id nnp_of_match[] = {
	{ .compatible = "zte,zx279133-nppt" },
	{ .compatible = "zte,zx279132-nppt" },
	{ }
};
MODULE_DEVICE_TABLE(of, nnp_of_match);

static struct platform_driver nnp_platform_driver = {
	.probe = nnp_plat_probe,
	.remove = nnp_remove,
	.shutdown = nnp_shutdown,
	.driver = {
		.name = NNP_DRV_NAME,
		.of_match_table = nnp_of_match,
	},
};

/*
 * Strict mutual exclusion (`FG-MC-11`): prevents simultaneous binding of
 * conflicting NPU drivers on the same hardware device.
 */
static int __init nnp_module_init(void)
{
	static const char * const compats[] = {
		"zte,zx279133-nppt", "zte,zx279132-nppt",
		"zte,zx279133-pon", "zte,zx279132-pon",
	};
	unsigned int i;
	int ret;

	for (i = 0U; i < ARRAY_SIZE(compats); ++i) {
		struct device_node *np =
			of_find_compatible_node(NULL, NULL, compats[i]);

		if (!np)
			continue;
		if (of_device_is_available(np)) {
			struct platform_device *pdev =
				of_find_device_by_node(np);

			if (pdev) {
				bool busy = READ_ONCE(pdev->dev.driver) != NULL;

				put_device(&pdev->dev);
				if (busy) {
					of_node_put(np);
					pr_err(NNP_DRV_NAME ": NPPT/PON already bound; unbind/unload active NPU driver first\n");
					return -EBUSY;
				}
			}
		}
		of_node_put(np);
	}

	ret = nnp_pon_driver_register();
	if (ret)
		return ret;
	ret = platform_driver_register(&nnp_platform_driver);
	if (ret)
		nnp_pon_driver_unregister();
	return ret;
}

static void __exit nnp_module_exit(void)
{
	platform_driver_unregister(&nnp_platform_driver);
	nnp_pon_driver_unregister();
}

module_init(nnp_module_init);
module_exit(nnp_module_exit);

MODULE_FIRMWARE("nnp/zx279133/nnp.bin");
MODULE_FIRMWARE("nnp/zx279133/nnp-eth.bin");
MODULE_FIRMWARE("nnp/zx279132/nnp.bin");
MODULE_FIRMWARE("nnp/zx279132/nnp-eth.bin");
MODULE_DESCRIPTION("ZWRT NNP Full Bare-Metal Static-LTO NPU Driver & Silicon Probe Engine (" NNP_DRV_NAME ")");
MODULE_LICENSE("GPL");

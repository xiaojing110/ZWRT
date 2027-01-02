// SPDX-License-Identifier: GPL-2.0-only
/*
 * nnp_soe_ipsec.c — ZWRT-SOE Phase 1 IPsec ESP Hardware Offload Plugin
 *
 * Implements standard Linux `xfrm_dev_ops` (`NETIF_F_HW_ESP` only) backed by
 * `nnp_soe_core` Batch-32 zero-sk_buff pipeline and BTTL SEC PD1/PD2:
 *   - IPv4 & IPv6 ESP Tunnel & Transport
 *   - RFC 4106 AES-GCM-128/256 (32-bit Seq & 64-bit ESN)
 *   - AES-CBC-128/256 + HMAC-SHA256-128 (32-bit Seq; 64-bit ESN returns
 *     -EOPNOTSUPP for graceful fallback to standard XFRM PD0)
 *   - NAT-T UDP:4500 (IKEv2 SPI==0 & 1B 0xff keepalive bypassed in PPU)
 *   - Post-ICV 256-bit ESN anti-replay window (FG-ENT-04)
 *   - R1 ARM64 cache-line safe ESP trailer write on DMA_BIDIRECTIONAL rx_pool
 *   - R6 fast/slow split: established forwarded unicast takes zero-sk_buff
 *     r5[30]=1 -> PC 0 loopback; control/local/TCP-SYN-FIN-RST delivers via
 *     skb + secpath_set() for xfrm_policy_check() compatibility.
 */
#include <crypto/aes.h>
#include <linux/atomic.h>
#include <linux/dma-mapping.h>
#include <linux/etherdevice.h>
#include <linux/if_vlan.h>
#include <linux/io.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/jhash.h>
#include <linux/netdevice.h>
#include <linux/percpu.h>
#include <linux/random.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <net/checksum.h>
#include <net/dsfield.h>
#include <net/esp.h>
#include <net/ip.h>
#include <net/xfrm.h>

#include "nnp_kmod.h"
#include "nnp_coord.h"
#include "nnp_soe_core.h"
#include "nnp_soe_ipsec.h"

#define NNP_SOE_IPSEC_MAX_SAS		256U
#define NNP_SOE_REPLAY_WIN_BITS		256U
#define NNP_SOE_REPLAY_WIN_WORDS	4U
#define NNP_SOE_RX_TRACK_SLOTS		512U
#define NNP_SOE_RX_TRACK_MASK		(NNP_SOE_RX_TRACK_SLOTS - 1U)
#define NNP_SOE_CTX_F_ZEROCOPY		BIT(15)

struct nnp_soe_rx_track_slot {
	u64 tag64;
	u64 cookie;
};

struct nnp_soe_rx_v4_cache {
	u32 saddr;
	u32 daddr;
	u32 ports;
	u32 gen;
	u8  in_port;
	u8  proto;
};

struct nnp_soe_ipsec_pcpu {
	struct zx_sec_soe_req tx_reqs[NNP_SOE_BATCH_SIZE];
	struct zx_sec_soe_req rx_reqs[NNP_SOE_BATCH_SIZE];
	struct nnp_soe_tx_desc comp_tx_descs[NNP_SOE_BATCH_SIZE];
	struct nnp_soe_rx_v4_cache rx_v4_cache[4];
	u16 tx_slabs[NNP_SOE_BATCH_SIZE];
	u16 rx_slabs[NNP_SOE_BATCH_SIZE];
	u16 drop_rx[NNP_SOE_BATCH_SIZE];
	u16 rem_rx[NNP_SOE_BATCH_SIZE];
	u16 rem_slabs[NNP_SOE_BATCH_SIZE];
	u16 rep_ids[NNP_SOE_BATCH_SIZE];
	u16 free_slabs[NNP_SOE_BATCH_SIZE];
	u16 tx_pre_tail_s[NNP_SOE_BATCH_SIZE];
	u16 tx_pre_tail_e[NNP_SOE_BATCH_SIZE];
	u8 tx_out_hdr[96];
};

struct nnp_soe_ipsec_sa {
	struct rcu_head rcu;
	struct xfrm_state *x;
	struct nnp_soe_core *core;
	u16 tunnel_id;
	u16 sdt23_slot;
	u8  dir;		/* ZX_SEC_SOE_ENC / ZX_SEC_SOE_DEC */
	u8  alg;		/* ZX_SEC_SOE_ALG_AES_GCM / AES_CBC_SHA256 */
	u8  is_ipv6;
	u8  is_tunnel;
	u8  is_natt;
	u8  is_esn;
	u8  cipher_key_len;
	u8  auth_key_len;
	u8  icv_len;
	u8  iv_wire_len;	/* 8 for GCM, 16 for CBC */
	u8  loopback_src_port6;
	u8  rx_q4;
	__be32 spi_be;
	__be16 natt_sport;
	__be16 natt_dport;
	xfrm_address_t saddr;
	xfrm_address_t daddr;
	u32 sa_epoch;
	u32 sec_key_phys;
	u8  cipher_key[AES_MAX_KEY_SIZE];
	u8  auth_key[32];
	u8  salt[4];

	/* Outbound sequence & outer header template */
	atomic64_t tx_seq;
	struct nnp_soe_outer_hdr outer;
	struct work_struct outer_refresh_work;

	/* Inbound post-ICV 256-bit 64-bit ESN anti-replay window (FG-ENT-04) */
	spinlock_t replay_lock;
	u64 replay_max_seq;
	u64 replay_bitmap[NNP_SOE_REPLAY_WIN_WORDS];

	/* Lifecycle & accounting */
	atomic_t dying;
	atomic_t inflight;
	atomic64_t pkts;
	atomic64_t bytes;
};

struct nnp_soe_ipsec_ctx {
	struct nnp_kmod_priv *vpriv;
	struct nnp_soe_core *core;
	spinlock_t tbl_lock;
	struct nnp_soe_ipsec_sa __rcu *sas[NNP_SOE_IPSEC_MAX_SAS];
	struct nnp_soe_ipsec_sa *sdt23_owner[NNP_SDT23_SOE_TNL_DEPTH];

	/* Per-CPU batch scratch to keep stack < 512B and lock-free across CPUs */
	struct nnp_soe_ipsec_pcpu __percpu *pcpu;

	/* Lockless-read inner-flow presence table for safe RX fast loopback */
	struct nnp_soe_rx_track_slot *rx_track;
	spinlock_t rx_track_lock;
	atomic_t rx_active_sas;
	atomic_t rx_track_entries;
	atomic_t rx_track_gen;

	/* Slowpath RX skb delivery queue (process context outside SEC tasklet) */
	struct sk_buff_head slow_q;
	struct work_struct slow_work;

	atomic64_t tx_pkts ____cacheline_aligned_in_smp;
	atomic64_t tx_bytes;
	atomic64_t tx_drops;
	atomic64_t tx_mtu_drops;
	atomic64_t tx_outer_stale_drops;
	atomic64_t tx_sa_dying_drops;
	atomic64_t tx_flow_steer_ok;
	atomic64_t tx_flow_steer_rej;
	atomic64_t rx_pkts ____cacheline_aligned_in_smp;
	atomic64_t rx_bytes;
	atomic64_t rx_icv_err;
	atomic64_t rx_replay_drop;
	atomic64_t rx_bad_pad;
	atomic64_t rx_spi_miss;
	atomic64_t rx_len_err;
	atomic64_t rx_loopback_fast;
	atomic64_t rx_slowpath_skb;
	atomic64_t sa_add_ok ____cacheline_aligned_in_smp;
	atomic64_t sa_add_reject;
	atomic64_t outer_refresh_cnt;
};

static struct nnp_soe_ipsec_ctx *g_soe_ipsec;

/* Post-ICV 64-bit ESN anti-replay check (read-only pre-check) */
static bool nnp_soe_replay_precheck(const struct nnp_soe_ipsec_sa *sa,
				    u32 seq_lo, u32 *out_seq_hi)
{
	u64 max_seq = READ_ONCE(sa->replay_max_seq);
	u32 hi = (u32)(max_seq >> 32);
	u32 lo = (u32)max_seq;
	u64 full_seq;

	if (sa->is_esn) {
		if (unlikely(max_seq == 0ULL)) {
			hi = 0U;
			full_seq = seq_lo;
		} else {
			s32 delta = (s32)(seq_lo - lo);

			if (delta > 0) {
				if (seq_lo < lo) {
					if (unlikely(hi == U32_MAX))
						return false;
					hi++;
				}
			} else {
				u32 back = (u32)(lo - seq_lo);

				if (back >= NNP_SOE_REPLAY_WIN_BITS)
					return false;
				if (seq_lo > lo) {
					if (unlikely(hi == 0U))
						return false;
					hi--;
				}
			}
			full_seq = ((u64)hi << 32) | seq_lo;
		}
	} else {
		hi = 0U;
		full_seq = seq_lo;
	}
	*out_seq_hi = hi;

	if (unlikely(full_seq == 0ULL))
		return false;
	if (full_seq <= max_seq &&
	    (max_seq - full_seq) >= NNP_SOE_REPLAY_WIN_BITS)
		return false;
	return true;
}

/* Post-ICV anti-replay atomic commit (ONLY invoked after BTTL SEC ICV == 0) */
static bool nnp_soe_replay_commit(struct nnp_soe_ipsec_sa *sa, u64 full_seq)
{
	unsigned long flags;
	bool accept = false;

	if (unlikely(full_seq == 0ULL))
		return false;

	spin_lock_irqsave(&sa->replay_lock, flags);
	if (full_seq > sa->replay_max_seq) {
		u64 diff = full_seq - sa->replay_max_seq;

		if (diff >= NNP_SOE_REPLAY_WIN_BITS) {
			memset(sa->replay_bitmap, 0, sizeof(sa->replay_bitmap));
		} else {
			u32 wshift = (u32)(diff >> 6);
			u32 bshift = (u32)(diff & 63U);
			int w;

			for (w = (int)NNP_SOE_REPLAY_WIN_WORDS - 1; w >= 0; w--) {
				u64 v = 0ULL;

				if (w >= (int)wshift) {
					v = sa->replay_bitmap[w - (int)wshift] << bshift;
					if (bshift && w > (int)wshift)
						v |= sa->replay_bitmap[w - (int)wshift - 1] >>
						     (64U - bshift);
				}
				sa->replay_bitmap[w] = v;
			}
		}
		sa->replay_bitmap[0] |= 1ULL;
		sa->replay_max_seq = full_seq;
		accept = true;
	} else {
		u64 diff = sa->replay_max_seq - full_seq;

		if (diff < NNP_SOE_REPLAY_WIN_BITS) {
			u32 w = (u32)(diff >> 6);
			u64 bit = 1ULL << (diff & 63U);

			if (!(sa->replay_bitmap[w] & bit)) {
				sa->replay_bitmap[w] |= bit;
				accept = true;
			}
		}
	}
	spin_unlock_irqrestore(&sa->replay_lock, flags);
	return accept;
}

static void nnp_soe_ipsec_outer_refresh_fn(struct work_struct *work)
{
	struct nnp_soe_ipsec_sa *sa =
		container_of(work, struct nnp_soe_ipsec_sa, outer_refresh_work);
	struct nnp_soe_outer_hdr nh;
	u8 proto = sa->is_natt ? IPPROTO_UDP : IPPROTO_ESP;
	int rc;

	if (atomic_read(&sa->dying))
		return;

	if (sa->is_ipv6)
		rc = nnp_soe_resolve_outer_hdr_v6(
			sa->core,
			(const struct in6_addr *)&sa->saddr.a6,
			(const struct in6_addr *)&sa->daddr.a6,
			proto, sa->natt_sport, sa->natt_dport, &nh);
	else
		rc = nnp_soe_resolve_outer_hdr_v4(
			sa->core, sa->saddr.a4, sa->daddr.a4,
			proto, sa->natt_sport, sa->natt_dport, &nh);
	if (rc == 0 && !atomic_read(&sa->dying)) {
		bool changed = !sa->outer.valid ||
			       sa->outer.hdr_len != nh.hdr_len ||
			       sa->outer.dst_port6 != nh.dst_port6 ||
			       sa->outer.is_pon != nh.is_pon ||
			       sa->outer.tx_meta4 != nh.tx_meta4 ||
			       sa->outer.outer_mtu != nh.outer_mtu ||
			       memcmp(sa->outer.hdr, nh.hdr, nh.hdr_len) != 0;

		if (changed) {
			sa->outer = nh;
			smp_wmb();
			WRITE_ONCE(sa->outer.outer_epoch, nh.outer_epoch);
			if (g_soe_ipsec)
				atomic64_inc(&g_soe_ipsec->outer_refresh_cnt);
		} else if (READ_ONCE(sa->outer.outer_epoch) != nh.outer_epoch) {
			WRITE_ONCE(sa->outer.outer_epoch, nh.outer_epoch);
		}
	}
}

static u64 nnp_soe_rx_tag_v4(u8 in_port, u8 proto, u32 sip_h, u32 dip_h,
			     u16 sport, u16 dport)
{
	u32 ports = ((u32)sport << 16) | (u32)dport;
	u32 meta = ((u32)in_port << 8) | (u32)proto;
	u32 h1 = jhash_3words(sip_h, dip_h, ports, meta ^ 0x51a7b3c9U);
	u32 h2 = jhash_3words(dip_h, ports, sip_h, meta ^ 0x9e3779b1U);
	u64 tag = ((u64)h1 << 32) | (u64)h2;

	return tag ? tag : 1ULL;
}

static u64 nnp_soe_rx_tag_v6(u8 in_port, u8 proto, const u32 sip_h[4],
			     const u32 dip_h[4], u16 sport, u16 dport)
{
	u32 words[9];
	u32 meta = ((u32)in_port << 8) | (u32)proto | (1U << 16);
	u32 h1, h2;
	u64 tag;

	words[0] = sip_h[0];
	words[1] = sip_h[1];
	words[2] = sip_h[2];
	words[3] = sip_h[3];
	words[4] = dip_h[0];
	words[5] = dip_h[1];
	words[6] = dip_h[2];
	words[7] = dip_h[3];
	words[8] = ((u32)sport << 16) | (u32)dport;
	h1 = jhash2(words, 9U, meta ^ 0x51a7b3c9U);
	h2 = jhash2(words, 9U, meta ^ 0x9e3779b1U);
	tag = ((u64)h1 << 32) | (u64)h2;
	return tag ? tag : 1ULL;
}

static void nnp_soe_rx_track_insert(struct nnp_soe_ipsec_ctx *ictx,
				    u64 tag64, u64 cookie)
{
	unsigned long flags;
	u32 idx = (u32)(tag64 & NNP_SOE_RX_TRACK_MASK);
	u32 idx2 = (u32)((tag64 >> 16) & NNP_SOE_RX_TRACK_MASK);
	struct nnp_soe_rx_track_slot *s;

	if (!ictx || !ictx->rx_track)
		return;
	spin_lock_irqsave(&ictx->rx_track_lock, flags);
	s = &ictx->rx_track[idx];
	if (s->tag64 && s->tag64 != tag64 && !ictx->rx_track[idx2].tag64)
		s = &ictx->rx_track[idx2];
	if (!s->tag64)
		atomic_inc(&ictx->rx_track_entries);
	WRITE_ONCE(s->cookie, cookie);
	smp_wmb();
	WRITE_ONCE(s->tag64, tag64);
	spin_unlock_irqrestore(&ictx->rx_track_lock, flags);
}

static bool nnp_soe_rx_track_match(const struct nnp_soe_ipsec_ctx *ictx,
				   u64 tag64)
{
	u32 idx, idx2;

	if (unlikely(!ictx || !ictx->rx_track ||
		     atomic_read(&ictx->rx_track_entries) <= 0))
		return false;
	idx = (u32)(tag64 & NNP_SOE_RX_TRACK_MASK);
	if (READ_ONCE(ictx->rx_track[idx].tag64) == tag64)
		return true;
	idx2 = (u32)((tag64 >> 16) & NNP_SOE_RX_TRACK_MASK);
	return READ_ONCE(ictx->rx_track[idx2].tag64) == tag64;
}

bool nnp_soe_ipsec_has_active_rx(void)
{
	struct nnp_soe_ipsec_ctx *ictx = READ_ONCE(g_soe_ipsec);

	return ictx && atomic_read(&ictx->rx_active_sas) > 0;
}

void nnp_soe_ipsec_track_rx_v4(u8 in_port, u8 proto, u32 sip_h, u32 dip_h,
			       u16 sport, u16 dport, u64 cookie)
{
	struct nnp_soe_ipsec_ctx *ictx = READ_ONCE(g_soe_ipsec);

	if (!ictx || (proto != IPPROTO_TCP && proto != IPPROTO_UDP))
		return;
	nnp_soe_rx_track_insert(
		ictx, nnp_soe_rx_tag_v4(in_port, proto, sip_h, dip_h,
					sport, dport),
		cookie);
}

void nnp_soe_ipsec_track_rx_v6(u8 in_port, u8 proto, const u32 sip_h[4],
			       const u32 dip_h[4], u16 sport, u16 dport,
			       u64 cookie)
{
	struct nnp_soe_ipsec_ctx *ictx = READ_ONCE(g_soe_ipsec);

	if (!ictx || (proto != IPPROTO_TCP && proto != IPPROTO_UDP))
		return;
	nnp_soe_rx_track_insert(
		ictx, nnp_soe_rx_tag_v6(in_port, proto, sip_h, dip_h,
					sport, dport),
		cookie);
}

void nnp_soe_ipsec_untrack_rx_cookie(u64 cookie)
{
	struct nnp_soe_ipsec_ctx *ictx = READ_ONCE(g_soe_ipsec);
	unsigned long flags;
	u32 i;

	if (!ictx || !ictx->rx_track ||
	    atomic_read(&ictx->rx_track_entries) <= 0)
		return;
	spin_lock_irqsave(&ictx->rx_track_lock, flags);
	for (i = 0U; i < NNP_SOE_RX_TRACK_SLOTS; i++) {
		if (ictx->rx_track[i].tag64 &&
		    ictx->rx_track[i].cookie == cookie) {
			WRITE_ONCE(ictx->rx_track[i].tag64, 0ULL);
			ictx->rx_track[i].cookie = 0ULL;
			atomic_dec(&ictx->rx_track_entries);
		}
	}
	atomic_inc(&ictx->rx_track_gen);
	spin_unlock_irqrestore(&ictx->rx_track_lock, flags);
}

void nnp_soe_ipsec_untrack_rx_all(void)
{
	struct nnp_soe_ipsec_ctx *ictx = READ_ONCE(g_soe_ipsec);
	unsigned long flags;

	if (!ictx || !ictx->rx_track)
		return;
	spin_lock_irqsave(&ictx->rx_track_lock, flags);
	memset(ictx->rx_track, 0,
	       NNP_SOE_RX_TRACK_SLOTS * sizeof(*ictx->rx_track));
	atomic_set(&ictx->rx_track_entries, 0);
	atomic_inc(&ictx->rx_track_gen);
	spin_unlock_irqrestore(&ictx->rx_track_lock, flags);
}

static u16 nnp_soe_ipsec_calc_inner_mtu(const struct nnp_soe_ipsec_sa *sa)
{
	u16 outer_mtu = sa->outer.outer_mtu ? sa->outer.outer_mtu : 1500U;
	u16 outer_l3_l4 = (sa->outer.hdr_len > sa->outer.l3_off) ?
			  (u16)(sa->outer.hdr_len - sa->outer.l3_off) :
			  (sa->is_ipv6 ? 40U : 20U);
	u16 esp_oh = 8U + sa->iv_wire_len + sa->icv_len +
		     ((sa->alg == ZX_SEC_SOE_ALG_AES_GCM) ? 6U : 18U);
	u16 total_oh = outer_l3_l4 + esp_oh;
	u16 inner_mtu;

	if (outer_mtu <= total_oh + 576U)
		return 576U;
	inner_mtu = (u16)((outer_mtu - total_oh) & ~3U);
	return inner_mtu > 1500U ? 1500U : inner_mtu;
}

int nnp_soe_ipsec_lookup_tx_by_handle(u64 offload_handle,
				      u16 *out_tunnel_id,
				      u16 *out_inner_mtu,
				      u32 *out_sa_epoch,
				      u8 *out_base_q4)
{
	struct nnp_soe_ipsec_ctx *ictx = READ_ONCE(g_soe_ipsec);
	u32 i;

	if (!ictx || !ictx->core || !offload_handle ||
	    !nnp_soe_core_is_enabled(ictx->core)) {
		if (ictx)
			atomic64_inc(&ictx->tx_flow_steer_rej);
		return -EOPNOTSUPP;
	}

	rcu_read_lock();
	for (i = 0U; i < NNP_SOE_IPSEC_MAX_SAS; i++) {
		struct nnp_soe_ipsec_sa *sa = rcu_dereference(ictx->sas[i]);

		if (!sa || (u64)(uintptr_t)sa != offload_handle)
			continue;
		if (atomic_read(&sa->dying) || sa->dir != ZX_SEC_SOE_ENC ||
		    !sa->is_tunnel || !sa->outer.valid) {
			rcu_read_unlock();
			atomic64_inc(&ictx->tx_flow_steer_rej);
			return -EOPNOTSUPP;
		}
		if (out_tunnel_id)
			*out_tunnel_id = sa->tunnel_id;
		if (out_inner_mtu)
			*out_inner_mtu = nnp_soe_ipsec_calc_inner_mtu(sa);
		if (out_sa_epoch)
			*out_sa_epoch = sa->sa_epoch;
		if (out_base_q4)
			*out_base_q4 = NNP_FW_SOE_RX_Q0;
		rcu_read_unlock();
		atomic64_inc(&ictx->tx_flow_steer_ok);
		return 0;
	}
	rcu_read_unlock();
	atomic64_inc(&ictx->tx_flow_steer_rej);
	return -ENOENT;
}

static bool nnp_soe_ipsec_can_loopback_fast(const struct nnp_soe_ipsec_ctx *ictx,
					    struct nnp_soe_ipsec_pcpu *pcpu,
					    const struct nnp_soe_ipsec_sa *sa,
					    const u8 *ip_hdr, u16 ip_len,
					    bool is_v6, u8 *out_proto,
					    u8 *out_l4_off)
{
	if (unlikely(!sa || !sa->is_tunnel))
		return false;

	if (is_v6) {
		const struct ipv6hdr *ip6 = (const struct ipv6hdr *)ip_hdr;
		u32 sip[4], dip[4];
		u16 sport, dport;
		unsigned int k;

		if (unlikely(ip_len < sizeof(*ip6)))
			return false;
		if (ipv6_addr_is_multicast(&ip6->daddr))
			return false;
		if (ip6->nexthdr == IPPROTO_TCP &&
		    ip_len >= sizeof(*ip6) + sizeof(struct tcphdr)) {
			const struct tcphdr *th =
				(const struct tcphdr *)(ip_hdr + sizeof(*ip6));
			if (th->syn || th->fin || th->rst)
				return false;
			sport = ntohs(th->source);
			dport = ntohs(th->dest);
		} else if (ip6->nexthdr == IPPROTO_UDP &&
			   ip_len >= sizeof(*ip6) + sizeof(struct udphdr)) {
			const struct udphdr *uh =
				(const struct udphdr *)(ip_hdr + sizeof(*ip6));
			sport = ntohs(uh->source);
			dport = ntohs(uh->dest);
		} else {
			return false;
		}
		for (k = 0U; k < 4U; k++) {
			sip[k] = ntohl(ip6->saddr.s6_addr32[k]);
			dip[k] = ntohl(ip6->daddr.s6_addr32[k]);
		}
		if (!nnp_soe_rx_track_match(
			    ictx,
			    nnp_soe_rx_tag_v6(sa->loopback_src_port6,
					      ip6->nexthdr, sip, dip, sport,
					      dport)))
			return false;
		*out_proto = ip6->nexthdr;
		*out_l4_off = (u8)(ETH_HLEN + sizeof(*ip6));
		return true;
	} else {
		const struct iphdr *ip4 = (const struct iphdr *)ip_hdr;
		u16 ihl, sport, dport;

		if (unlikely(ip_len < sizeof(*ip4) || ip4->ihl < 5))
			return false;
		if (ipv4_is_multicast(ip4->daddr) ||
		    ipv4_is_lbcast(ip4->daddr))
			return false;
		ihl = (u16)ip4->ihl * 4U;
		if (ip4->protocol == IPPROTO_TCP &&
		    ip_len >= ihl + sizeof(struct tcphdr)) {
			const struct tcphdr *th =
				(const struct tcphdr *)(ip_hdr + ihl);
			if (th->syn || th->fin || th->rst)
				return false;
			sport = ntohs(th->source);
			dport = ntohs(th->dest);
		} else if (ip4->protocol == IPPROTO_UDP &&
			   ip_len >= ihl + sizeof(struct udphdr)) {
			const struct udphdr *uh =
				(const struct udphdr *)(ip_hdr + ihl);
			sport = ntohs(uh->source);
			dport = ntohs(uh->dest);
		} else {
			return false;
		}
		{
			u32 sip_h = ntohl(ip4->saddr);
			u32 dip_h = ntohl(ip4->daddr);
			u32 ports = ((u32)sport << 16) | (u32)dport;
			u32 gen = (u32)atomic_read(&ictx->rx_track_gen) + 1U;
			struct nnp_soe_rx_v4_cache *ce =
				&pcpu->rx_v4_cache[(sport ^ dport) & 3U];

			if (likely(ce->gen == gen &&
				   ce->saddr == sip_h &&
				   ce->daddr == dip_h &&
				   ce->ports == ports &&
				   ce->proto == ip4->protocol &&
				   ce->in_port == sa->loopback_src_port6)) {
				*out_proto = ip4->protocol;
				*out_l4_off = (u8)(ETH_HLEN + ihl);
				return true;
			}
			if (!nnp_soe_rx_track_match(
				    ictx,
				    nnp_soe_rx_tag_v4(sa->loopback_src_port6,
						      ip4->protocol, sip_h,
						      dip_h, sport, dport)))
				return false;
			ce->saddr = sip_h;
			ce->daddr = dip_h;
			ce->ports = ports;
			ce->in_port = sa->loopback_src_port6;
			ce->proto = ip4->protocol;
			ce->gen = gen;
		}
		*out_proto = ip4->protocol;
		*out_l4_off = (u8)(ETH_HLEN + ihl);
		return true;
	}
}

static void nnp_soe_ipsec_slow_work_fn(struct work_struct *work)
{
	struct nnp_soe_ipsec_ctx *ictx =
		container_of(work, struct nnp_soe_ipsec_ctx, slow_work);
	struct sk_buff *skb;

	while ((skb = skb_dequeue(&ictx->slow_q)) != NULL) {
		local_bh_disable();
		netif_rx(skb);
		local_bh_enable();
	}
}

static void nnp_soe_ipsec_deliver_slowpath_skb_ex(struct nnp_soe_core *core,
						  struct nnp_soe_ipsec_sa *sa,
						  const u8 *l3_hdr, u16 l3_hl,
						  const u8 *pay_data,
						  u16 pay_len, bool is_v6,
						  bool from_io)
{
	struct nnp_soe_ipsec_ctx *ictx = READ_ONCE(g_soe_ipsec);
	struct net_device *ndev = (sa->x && READ_ONCE(sa->x->xso.dev)) ?
				  READ_ONCE(sa->x->xso.dev) :
				  core->vpriv->base.primary_ndev;
	struct sk_buff *skb;
	struct ethhdr *eth;
	struct sec_path *sp;
	u16 ip_len = l3_hl + pay_len;

	if (unlikely(!ictx || !ndev || !netif_running(ndev) || !ip_len))
		return;
	skb = netdev_alloc_skb_ip_align(ndev, ETH_HLEN + ip_len);
	if (unlikely(!skb))
		return;

	eth = skb_put(skb, ETH_HLEN);
	ether_addr_copy(eth->h_dest, ndev->dev_addr);
	ether_addr_copy(eth->h_source, ndev->dev_addr);
	eth->h_proto = is_v6 ? htons(ETH_P_IPV6) : htons(ETH_P_IP);
	if (l3_hdr && l3_hl)
		memcpy(skb_put(skb, l3_hl), l3_hdr, l3_hl);
	if (pay_len) {
		if (from_io)
			memcpy_fromio(skb_put(skb, pay_len),
				      (const void __iomem *)pay_data, pay_len);
		else
			memcpy(skb_put(skb, pay_len), pay_data, pay_len);
	}
	skb->protocol = eth_type_trans(skb, ndev);
	skb_reset_network_header(skb);

	sp = secpath_set(skb);
	if (unlikely(!sp)) {
		kfree_skb(skb);
		return;
	}
	xfrm_state_hold(sa->x);
	sp->xvec[sp->len++] = sa->x;
	sp->olen = 0;

	if (unlikely(skb_queue_len(&ictx->slow_q) >= 1024U)) {
		kfree_skb(skb);
		return;
	}
	skb_queue_tail(&ictx->slow_q, skb);
	schedule_work(&ictx->slow_work);
}

static inline void nnp_soe_ipsec_deliver_slowpath_skb(
	struct nnp_soe_core *core, struct nnp_soe_ipsec_sa *sa,
	const u8 *ip_data, u16 ip_len, bool is_v6)
{
	nnp_soe_ipsec_deliver_slowpath_skb_ex(core, sa, NULL, 0U, ip_data,
					      ip_len, is_v6, true);
}

/* Skip up to 3 stacked L2 tags (companion 0x0701..0x0703, 802.1Q, 802.1AD) + PPPoE */
static inline u16 nnp_soe_parse_l3_off(const u8 *rx_va, u16 pkt_len)
{
	u16 off = ETH_HLEN;
	unsigned int tags = 0U;

	while (tags < 3U && off + 4U <= pkt_len) {
		u16 tpid = get_unaligned_be16(rx_va + off - 2U);

		if (tpid == 0x0701U || tpid == 0x0702U || tpid == 0x0703U ||
		    tpid == ETH_P_8021Q || tpid == ETH_P_8021AD) {
			off += 4U;
			tags++;
		} else {
			break;
		}
	}
	if (off + 8U <= pkt_len &&
	    get_unaligned_be16(rx_va + off - 2U) == ETH_P_PPP_SES)
		off += 8U;
	return off;
}

/* Allocate monotonic ESP sequence number synchronized with Linux XFRM state */
static inline u64 nnp_soe_alloc_tx_seq(struct nnp_soe_ipsec_sa *sa)
{
	struct xfrm_state *x = sa->x;
	u64 seq = 0ULL;

	if (likely(x)) {
		spin_lock_bh(&x->lock);
		if (x->replay_esn) {
			if (unlikely(x->replay_esn->oseq == U32_MAX)) {
				if (!sa->is_esn ||
				    x->replay_esn->oseq_hi == U32_MAX) {
					spin_unlock_bh(&x->lock);
					return 0ULL;
				}
				x->replay_esn->oseq = 0U;
				x->replay_esn->oseq_hi++;
			} else {
				x->replay_esn->oseq++;
			}
			seq = sa->is_esn ?
			      (((u64)x->replay_esn->oseq_hi << 32) |
			       x->replay_esn->oseq) :
			      (u64)x->replay_esn->oseq;
		} else {
			if (unlikely(x->replay.oseq == U32_MAX)) {
				spin_unlock_bh(&x->lock);
				return 0ULL;
			}
			seq = (u64)(++x->replay.oseq);
		}
		spin_unlock_bh(&x->lock);
		atomic64_set(&sa->tx_seq, (s64)seq);
		return seq;
	}
	return (u64)atomic64_inc_return(&sa->tx_seq);
}

static u64 nnp_soe_alloc_tx_seq_batch(struct nnp_soe_ipsec_sa *sa, u32 n)
{
	struct xfrm_state *x = sa->x;
	u64 first = 0ULL, last;

	if (unlikely(!n))
		return 0ULL;
	if (likely(x)) {
		spin_lock_bh(&x->lock);
		if (x->replay_esn) {
			if (!sa->is_esn) {
				if (unlikely((u64)x->replay_esn->oseq + n >
					     (u64)U32_MAX)) {
					spin_unlock_bh(&x->lock);
					return 0ULL;
				}
				first = (u64)x->replay_esn->oseq + 1ULL;
				x->replay_esn->oseq += n;
				last = (u64)x->replay_esn->oseq;
			} else {
				u64 cur = ((u64)x->replay_esn->oseq_hi << 32) |
					  x->replay_esn->oseq;

				if (unlikely(U64_MAX - cur < n)) {
					spin_unlock_bh(&x->lock);
					return 0ULL;
				}
				first = cur + 1ULL;
				last = cur + n;
				x->replay_esn->oseq = (u32)last;
				x->replay_esn->oseq_hi = (u32)(last >> 32);
			}
		} else {
			if (unlikely((u64)x->replay.oseq + n > (u64)U32_MAX)) {
				spin_unlock_bh(&x->lock);
				return 0ULL;
			}
			first = (u64)x->replay.oseq + 1ULL;
			x->replay.oseq += n;
			last = (u64)x->replay.oseq;
		}
		spin_unlock_bh(&x->lock);
		atomic64_set(&sa->tx_seq, (s64)last);
		return first;
	}
	return (u64)atomic64_add_return((s64)n, &sa->tx_seq) - (u64)n + 1ULL;
}

static inline void nnp_soe_q_debit_inc(u16 q_debits[NNP_SOE_MAX_RX_QS],
				       u8 idm_q)
{
	switch (idm_q) {
	case NNP_FW_SOE_RX_Q0: q_debits[0]++; break;
	case NNP_FW_SOE_RX_Q1: q_debits[1]++; break;
	case NNP_FW_SOE_RX_Q2: q_debits[2]++; break;
	case NNP_FW_SOE_RX_Q3: q_debits[3]++; break;
	default: q_debits[0]++; break;
	}
}

static u32 nnp_soe_ipsec_submit_tx_batch(void *bctx, struct nnp_soe_core *core,
					 const struct nnp_soe_rx_pkt *pkts,
					 u32 count)
{
	struct nnp_soe_ipsec_ctx *ictx = bctx;
	struct nnp_soe_ipsec_pcpu *pcpu;
	struct nnp_priv *priv = &core->vpriv->base;
	bool use_zc = nnp_soe_core_zerocopy_enabled(core);
	bool use_dcb = nnp_soe_use_dcache_batch(core);
	bool need_tx_sync = false;
	u16 *slabs, *drop_rx;
	u32 n_req = 0U, n_drop = 0U, i, sent;
	u64 cur_outer_epoch = nnp_coord_get_soe_outer_epoch(core->vpriv);
	u64 seq_batch_base = 0ULL;
	struct nnp_soe_ipsec_sa *batch_sa = NULL;
	int n_slabs;

	if (unlikely(!ictx || !ictx->pcpu || !count))
		return 0U;
	pcpu = this_cpu_ptr(ictx->pcpu);
	if (count > NNP_SOE_BATCH_SIZE)
		count = NNP_SOE_BATCH_SIZE;
	slabs = pcpu->tx_slabs;
	drop_rx = pcpu->drop_rx;

	if (likely(use_zc)) {
		n_slabs = (int)count;
	} else {
		n_slabs = nnp_soe_slab_alloc_batch(core, slabs, (u16)count);
		if (unlikely(n_slabs <= 0))
			return 0U;
	}

	rcu_read_lock();
	if (n_slabs > 1 && pkts[0].tunnel_id < NNP_SOE_IPSEC_MAX_SAS) {
		u16 tid0 = pkts[0].tunnel_id;
		bool same = true;

		for (i = 1U; i < (u32)n_slabs; i++) {
			if (pkts[i].tunnel_id != tid0) {
				same = false;
				break;
			}
		}
		if (likely(same)) {
			struct nnp_soe_ipsec_sa *sa0 =
				rcu_dereference(ictx->sas[tid0]);

			if (likely(sa0 && !atomic_read(&sa0->dying) &&
				   sa0->dir == ZX_SEC_SOE_ENC &&
				   sa0->outer.valid &&
				   READ_ONCE(sa0->outer.outer_epoch) ==
					   cur_outer_epoch)) {
				seq_batch_base = nnp_soe_alloc_tx_seq_batch(
					sa0, (u32)n_slabs);
				if (likely(seq_batch_base))
					batch_sa = sa0;
			}
		}
	}

	if (use_dcb) {
		for (i = 0U; i < (u32)n_slabs; i++) {
			u16 bidx = pkts[i].rx_buf_idx;

			pcpu->tx_pre_tail_s[i] = 0U;
			pcpu->tx_pre_tail_e[i] = 0U;
			if (likely(bidx < NNP_IDM_RX_BUF_COUNT)) {
				u8 *rva = priv->rx_pool[bidx].virt;
				u16 plen = pkts[i].pkt_len;

				nnp_soe_dcache_inval_nosync(rva, 64U);
				if (plen >= 48U && plen < NNP_RX_BUF_BYTES - 24U) {
					u16 ts = ALIGN_DOWN(plen - 4U, 64U);
					u16 te = min_t(u16, ALIGN(plen + 24U, 64U),
						       NNP_RX_BUF_BYTES);

					if (ts < 64U)
						ts = 64U;
					if (te > ts) {
						nnp_soe_dcache_inval_nosync(
							rva + ts, te - ts);
						pcpu->tx_pre_tail_s[i] = ts;
						pcpu->tx_pre_tail_e[i] = te;
					}
				}
			}
		}
		nnp_soe_dcache_sync();
		for (i = 0U; i < min_t(u32, (u32)n_slabs, 4U); i++) {
			u16 bidx = pkts[i].rx_buf_idx;

			if (likely(bidx < NNP_IDM_RX_BUF_COUNT))
				prefetch(priv->rx_pool[bidx].virt);
		}
	} else if (n_slabs > 1) {
		for (i = 0U; i < (u32)n_slabs; i++) {
			u16 bidx = pkts[i].rx_buf_idx;

			if (likely(bidx < NNP_IDM_RX_BUF_COUNT)) {
				dma_sync_single_for_cpu(priv->dev,
							priv->rx_pool[bidx].dma,
							64U, DMA_FROM_DEVICE);
				prefetch(priv->rx_pool[bidx].virt);
			}
		}
	}

	for (i = 0U; i < (u32)n_slabs; i++) {
		const struct nnp_soe_rx_pkt *p = &pkts[i];
		struct nnp_soe_ipsec_sa *sa;
		u8 *rx_va, *tx_va;
		dma_addr_t rx_dma, tx_dma;
		u16 l3_off = ETH_HLEN, pay_off, pay_len = 0U;
		u16 pad_align, pad_len, plain_len;
		u16 tail_off, tail_cl_start, tail_cl_len, outer_esp_len, wire_len;
		u16 tx_base_off = 0U, hdr_sync_len = 64U;
		u8 next_hdr, dscp = 0U;
		u64 seq;
		u32 seq_lo, seq_hi;
		struct zx_sec_soe_req *req;
		u16 j;

		if (unlikely(p->tunnel_id >= NNP_SOE_IPSEC_MAX_SAS ||
			     p->rx_buf_idx >= NNP_IDM_RX_BUF_COUNT)) {
			if (!use_zc)
				nnp_soe_slab_free_one(core, slabs[i]);
			drop_rx[n_drop++] = p->rx_buf_idx;
			continue;
		}
		sa = batch_sa ? batch_sa : rcu_dereference(ictx->sas[p->tunnel_id]);
		if (unlikely(!sa || atomic_read(&sa->dying) ||
			     sa->dir != ZX_SEC_SOE_ENC || !sa->outer.valid)) {
			atomic64_inc(&ictx->tx_sa_dying_drops);
			if (!use_zc)
				nnp_soe_slab_free_one(core, slabs[i]);
			drop_rx[n_drop++] = p->rx_buf_idx;
			continue;
		}
		if (unlikely(READ_ONCE(sa->outer.outer_epoch) != cur_outer_epoch)) {
			atomic64_inc(&ictx->tx_outer_stale_drops);
			schedule_work(&sa->outer_refresh_work);
			if (!use_zc)
				nnp_soe_slab_free_one(core, slabs[i]);
			drop_rx[n_drop++] = p->rx_buf_idx;
			continue;
		}

		rx_va = priv->rx_pool[p->rx_buf_idx].virt;
		rx_dma = priv->rx_pool[p->rx_buf_idx].dma;
		if (use_dcb && i + 4U < (u32)n_slabs) {
			u16 nb = pkts[i + 4U].rx_buf_idx;

			if (likely(nb < NNP_IDM_RX_BUF_COUNT))
				prefetch(priv->rx_pool[nb].virt);
		}
		if (!use_dcb && n_slabs == 1)
			dma_sync_single_for_cpu(priv->dev, rx_dma, 64U,
						DMA_FROM_DEVICE);

		if (p->pkt_len < ETH_HLEN + sizeof(struct iphdr)) {
			if (!use_zc)
				nnp_soe_slab_free_one(core, slabs[i]);
			drop_rx[n_drop++] = p->rx_buf_idx;
			continue;
		}
		l3_off = nnp_soe_parse_l3_off(rx_va, p->pkt_len);
		if (unlikely(l3_off + sizeof(struct iphdr) > p->pkt_len)) {
			if (!use_zc)
				nnp_soe_slab_free_one(core, slabs[i]);
			drop_rx[n_drop++] = p->rx_buf_idx;
			continue;
		}
		if (unlikely(l3_off + ((rx_va[l3_off] >> 4) == 6U ?
				       sizeof(struct ipv6hdr) : 60U) > 64U)) {
			dma_sync_single_for_cpu(priv->dev, rx_dma + 64U, 64U,
						DMA_FROM_DEVICE);
			hdr_sync_len = 128U;
		}

		if ((rx_va[l3_off] >> 4) == 4U) {
			const struct iphdr *iph = (const struct iphdr *)(rx_va + l3_off);
			u16 ip_len = ntohs(iph->tot_len);
			u16 ihl = (u16)iph->ihl * 4U;

			if (unlikely(ihl < sizeof(struct iphdr) ||
				     ip_len < ihl ||
				     (u32)l3_off + ip_len > p->pkt_len)) {
				if (!use_zc)
					nnp_soe_slab_free_one(core, slabs[i]);
				drop_rx[n_drop++] = p->rx_buf_idx;
				continue;
			}
			dscp = iph->tos;
			if (sa->is_tunnel) {
				pay_off = l3_off;
				pay_len = ip_len;
				next_hdr = IPPROTO_IPIP;
			} else {
				if (unlikely(ip_len <= ihl)) {
					if (!use_zc)
						nnp_soe_slab_free_one(core, slabs[i]);
					drop_rx[n_drop++] = p->rx_buf_idx;
					continue;
				}
				pay_off = l3_off + ihl;
				pay_len = ip_len - ihl;
				next_hdr = iph->protocol;
			}
		} else if ((rx_va[l3_off] >> 4) == 6U) {
			const struct ipv6hdr *ip6;
			u16 pl6;

			if (unlikely(l3_off + sizeof(*ip6) > p->pkt_len)) {
				if (!use_zc)
					nnp_soe_slab_free_one(core, slabs[i]);
				drop_rx[n_drop++] = p->rx_buf_idx;
				continue;
			}
			ip6 = (const struct ipv6hdr *)(rx_va + l3_off);
			pl6 = ntohs(ip6->payload_len);
			if (unlikely((u32)l3_off + sizeof(*ip6) + pl6 > p->pkt_len)) {
				if (!use_zc)
					nnp_soe_slab_free_one(core, slabs[i]);
				drop_rx[n_drop++] = p->rx_buf_idx;
				continue;
			}

			dscp = ipv6_get_dsfield(ip6);
			if (sa->is_tunnel) {
				pay_off = l3_off;
				pay_len = sizeof(*ip6) + pl6;
				next_hdr = IPPROTO_IPV6;
			} else {
				pay_off = l3_off + sizeof(*ip6);
				pay_len = pl6;
				next_hdr = ip6->nexthdr;
			}
		} else {
			if (!use_zc)
				nnp_soe_slab_free_one(core, slabs[i]);
			drop_rx[n_drop++] = p->rx_buf_idx;
			continue;
		}

		pad_align = (sa->alg == ZX_SEC_SOE_ALG_AES_GCM) ? 4U : 16U;
		pad_len = (u16)((pad_align - ((pay_len + 2U) & (pad_align - 1U))) &
				(pad_align - 1U));
		plain_len = pay_len + pad_len + 2U;
		outer_esp_len = sa->outer.hdr_len + 8U + sa->iv_wire_len;
		wire_len = outer_esp_len + plain_len + sa->icv_len;
		if (unlikely((u32)pay_off + plain_len + (use_zc ? sa->icv_len : 0U) >
				     NNP_RX_BUF_BYTES ||
			     wire_len > NNP_SOE_TX_SLAB_BYTES ||
			     outer_esp_len > 96U ||
			     (use_zc && outer_esp_len > NNP_RX_HEADROOM + pay_off) ||
			     (sa->outer.outer_mtu &&
			      (wire_len - sa->outer.l3_off) > sa->outer.outer_mtu))) {
			atomic64_inc(&ictx->tx_mtu_drops);
			if (!use_zc)
				nnp_soe_slab_free_one(core, slabs[i]);
			drop_rx[n_drop++] = p->rx_buf_idx;
			continue;
		}

		seq = batch_sa ? (seq_batch_base + i) : nnp_soe_alloc_tx_seq(sa);
		if (unlikely(seq == 0ULL)) {
			atomic64_inc(&ictx->tx_drops);
			if (!use_zc)
				nnp_soe_slab_free_one(core, slabs[i]);
			drop_rx[n_drop++] = p->rx_buf_idx;
			continue;
		}
		seq_lo = (u32)seq;
		seq_hi = (u32)(seq >> 32);

		/*
		 * R1 ARM64 cache-line aliasing closure:
		 * Sync ONLY the 1-2 tail cache lines from device BEFORE writing
		 * ESP trailer, then flush dirty trailer lines (BIDIRECTIONAL
		 * clean+inval for in-place ZC so BTTL SEC never aliases L1).
		 */
		tail_off = pay_off + pay_len;
		tail_cl_start = ALIGN_DOWN(tail_off, 64U);
		tail_cl_len = ALIGN(tail_off + pad_len + 2U, 64U) - tail_cl_start;
		if (use_dcb) {
			u16 tail_end = tail_cl_start + tail_cl_len;
			bool pre_ok = (tail_cl_start >= pcpu->tx_pre_tail_s[i] &&
				       tail_end <= pcpu->tx_pre_tail_e[i]) ||
				      (tail_end <= 64U);

			if (unlikely(!pre_ok)) {
				nnp_soe_dcache_inval_nosync(
					rx_va + tail_cl_start, tail_cl_len);
				nnp_soe_dcache_sync();
			}
			for (j = 0U; j < pad_len; j++)
				rx_va[tail_off + j] = (u8)(j + 1U);
			rx_va[tail_off + pad_len] = (u8)pad_len;
			rx_va[tail_off + pad_len + 1U] = next_hdr;
			nnp_soe_dcache_clean_inval_nosync(
				rx_va + tail_cl_start, tail_cl_len);
			need_tx_sync = true;
		} else {
			dma_sync_single_for_cpu(priv->dev, rx_dma + tail_cl_start,
						tail_cl_len, DMA_FROM_DEVICE);
			for (j = 0U; j < pad_len; j++)
				rx_va[tail_off + j] = (u8)(j + 1U);
			rx_va[tail_off + pad_len] = (u8)pad_len;
			rx_va[tail_off + pad_len + 1U] = next_hdr;
			dma_sync_single_for_device(priv->dev,
						   rx_dma + tail_cl_start,
						   tail_cl_len,
						   use_zc ? DMA_BIDIRECTIONAL :
							    DMA_TO_DEVICE);
		}

		if (!use_zc) {
			tx_va = nnp_soe_slab_virt(core, slabs[i]);
			tx_dma = nnp_soe_slab_dma(core, slabs[i]);
		} else {
			tx_base_off = (u16)(NNP_RX_HEADROOM + pay_off - outer_esp_len);
			tx_va = (u8 *)priv->rx_pool[p->rx_buf_idx].base_virt +
				tx_base_off;
			tx_dma = priv->rx_pool[p->rx_buf_idx].base_dma +
				 tx_base_off;
		}

		{
			u8 *out_hdr = pcpu->tx_out_hdr;

			memcpy(out_hdr, sa->outer.hdr, sa->outer.hdr_len);
			if (!sa->outer.is_ipv6) {
				struct iphdr *oip =
					(struct iphdr *)(out_hdr + sa->outer.l3_off);
				u16 oip_len = wire_len - sa->outer.l3_off;

				oip->tos = dscp;
				oip->tot_len = htons(oip_len);
				oip->id = htons((u16)seq_lo);
				oip->check = 0;
				oip->check = ip_fast_csum((const u8 *)oip, oip->ihl);
			} else {
				struct ipv6hdr *oip6 =
					(struct ipv6hdr *)(out_hdr + sa->outer.l3_off);
				u16 pl6 = wire_len - sa->outer.l3_off - sizeof(*oip6);

				oip6->payload_len = htons(pl6);
			}
			if (sa->outer.has_udp) {
				struct udphdr *ouh =
					(struct udphdr *)(out_hdr + sa->outer.l4_off);
				u16 ulen = wire_len - sa->outer.l4_off;

				ouh->len = htons(ulen);
				ouh->check = 0;
			}

			/* ESP header [SPI | Seq_lo | IV] */
			memcpy(out_hdr + sa->outer.hdr_len, &sa->spi_be, 4U);
			put_unaligned_be32(seq_lo, out_hdr + sa->outer.hdr_len + 4U);

			req = &pcpu->tx_reqs[n_req];
			req->alg = sa->alg;
			req->dir = ZX_SEC_SOE_ENC;
			req->pad0 = 0U;
			req->cstat_key_phys = sa->sec_key_phys;
			req->cipher_key = sa->cipher_key;
			req->cipher_key_len = sa->cipher_key_len;
			req->auth_key = sa->auth_key;
			req->auth_key_len = sa->auth_key_len;
			req->icv_len = sa->icv_len;
			req->src2_phys = (u32)(rx_dma + pay_off);
			req->src2_len = plain_len;
			req->dst_phys = use_zc ? (u32)(rx_dma + pay_off) :
						 (u32)(tx_dma + outer_esp_len);

			if (sa->alg == ZX_SEC_SOE_ALG_AES_GCM) {
				u8 iv8[8];

				put_unaligned_be32(seq_hi, iv8);
				put_unaligned_be32(seq_lo, iv8 + 4);
				memcpy(out_hdr + sa->outer.hdr_len + 8U, iv8, 8U);

				memcpy(req->iv, sa->salt, 4U);
				memcpy(req->iv + 4, iv8, 8U);
				put_unaligned_be32(1U, req->iv + 12);
				req->iv_len = (core->sec_caps.gcm_iv_mode == 1U) ? 16U : 12U;

				memcpy(req->inline_aad, &sa->spi_be, 4U);
				if (sa->is_esn) {
					put_unaligned_be32(seq_hi, req->inline_aad + 4);
					put_unaligned_be32(seq_lo, req->inline_aad + 8);
					req->inline_aad_len = 12U;
				} else {
					put_unaligned_be32(seq_lo, req->inline_aad + 4);
					req->inline_aad_len = 8U;
				}
				req->cipher_offset = req->inline_aad_len;
				req->cipher_len = plain_len;
				req->auth_offset = 0U;
				req->auth_len = req->inline_aad_len;
				req->icv_offset = plain_len;
			} else {
				/* AES-CBC + HMAC-SHA256 dual-DMA: 24B inline [SPI|Seq|IV] */
				u8 iv16[16];

				get_random_bytes(iv16, sizeof(iv16));
				memcpy(out_hdr + sa->outer.hdr_len + 8U, iv16, 16U);
				memcpy(req->iv, iv16, 16U);
				req->iv_len = 16U;

				memcpy(req->inline_aad, &sa->spi_be, 4U);
				put_unaligned_be32(seq_lo, req->inline_aad + 4);
				memcpy(req->inline_aad + 8, iv16, 16U);
				req->inline_aad_len = 24U;
				req->cipher_offset = 24U;
				req->cipher_len = plain_len;
				req->auth_offset = 0U;
				req->auth_len = 24U;
				req->icv_offset = 0xffffU;
			}
			if (use_zc) {
				size_t hdr_flush_len = (size_t)((rx_dma + hdr_sync_len) - tx_dma);

				memcpy(tx_va, out_hdr, outer_esp_len);
				/* Clean outer hdr + evict cached [0..hdr_sync_len) before in-place SEC DMA */
				if (use_dcb) {
					nnp_soe_dcache_clean_inval_nosync(
						tx_va, hdr_flush_len);
					need_tx_sync = true;
				} else {
					dma_sync_single_for_device(
						priv->dev, tx_dma,
						hdr_flush_len,
						DMA_BIDIRECTIONAL);
				}
			} else {
				memcpy_toio((void __iomem *)tx_va, out_hdr,
					    outer_esp_len);
			}
		}

		req->ctx.backend_id = NNP_FW_SOE_BACKEND_IPSEC_SEC;
		req->ctx.dir = ZX_SEC_SOE_ENC;
		req->ctx.tunnel_id = sa->tunnel_id;
		req->ctx.sa_epoch = sa->sa_epoch;
		req->ctx.rx_buf_idx = p->rx_buf_idx;
		req->ctx.tx_slab_idx = use_zc ? tx_base_off : slabs[i];
		req->ctx.inner_len = wire_len;
		if (use_zc) {
			req->ctx.flags = (u16)((p->idm_q & 0x0fU) |
					       NNP_SOE_CTX_F_ZEROCOPY);
		} else {
			/* Encode idm_q[3:0] + tail_cl_start(64B idx)[10:6] + tail_cl_cnt[13:11] */
			req->ctx.flags = (u16)((p->idm_q & 0x0fU) |
					       (((tail_cl_start >> 6) & 0x1fU) << 6) |
					       ((((tail_cl_len >> 6) & 0x07U) << 11)));
		}
		req->ctx.seq_lo = seq_lo;
		req->ctx.seq_hi = seq_hi;
		if (!batch_sa)
			atomic_inc(&sa->inflight);
		n_req++;
	}
	if (batch_sa && n_req)
		atomic_add((int)n_req, &batch_sa->inflight);
	rcu_read_unlock();
	if (need_tx_sync)
		nnp_soe_dcache_sync();

	if (unlikely(n_drop)) {
		atomic64_add(n_drop, &ictx->tx_drops);
		nnp_soe_repost_rx_bufs(core, pkts[0].idm_q, drop_rx, (u16)n_drop);
	}
	if (!n_req)
		return (u32)n_slabs;

	sent = nnp_soe_sec_submit_dir(core, ZX_SEC_SOE_ENC, pcpu->tx_reqs, n_req);
	if (unlikely(sent < n_req)) {
		u16 *rem_rx = pcpu->rem_rx;
		u16 *rem_slabs = pcpu->rem_slabs;
		u16 nr = 0U, ns = 0U;

		rcu_read_lock();
		for (i = sent; i < n_req; i++) {
			const struct zx_sec_soe_ctx *c = &pcpu->tx_reqs[i].ctx;
			struct nnp_soe_ipsec_sa *sa =
				rcu_dereference(ictx->sas[c->tunnel_id]);
			if (sa)
				atomic_dec(&sa->inflight);
			rem_rx[nr++] = c->rx_buf_idx;
			if (!use_zc)
				rem_slabs[ns++] = c->tx_slab_idx;
		}
		rcu_read_unlock();
		if (ns)
			nnp_soe_slab_free_batch(core, rem_slabs, ns);
		nnp_soe_repost_rx_bufs(core, pkts[0].idm_q, rem_rx, nr);
		atomic64_add(nr, &ictx->tx_drops);
	}
	return (u32)n_slabs;
}

static u32 nnp_soe_ipsec_submit_rx_batch(void *bctx, struct nnp_soe_core *core,
					 const struct nnp_soe_rx_pkt *pkts,
					 u32 count)
{
	struct nnp_soe_ipsec_ctx *ictx = bctx;
	struct nnp_soe_ipsec_pcpu *pcpu;
	struct nnp_priv *priv = &core->vpriv->base;
	bool use_zc = nnp_soe_core_zerocopy_enabled(core);
	bool use_dcb = nnp_soe_use_dcache_batch(core);
	u16 *slabs, *drop_rx;
	u32 n_req = 0U, n_drop = 0U, i, sent;
	int n_slabs;

	if (unlikely(!ictx || !ictx->pcpu || !count))
		return 0U;
	pcpu = this_cpu_ptr(ictx->pcpu);
	if (count > NNP_SOE_BATCH_SIZE)
		count = NNP_SOE_BATCH_SIZE;
	slabs = pcpu->rx_slabs;
	drop_rx = pcpu->drop_rx;

	if (likely(use_zc)) {
		n_slabs = (int)count;
	} else {
		n_slabs = nnp_soe_slab_alloc_batch(core, slabs, (u16)count);
		if (unlikely(n_slabs <= 0))
			return 0U;
	}

	rcu_read_lock();
	{
		struct nnp_soe_ipsec_sa *last_rx_sa = NULL;
		u32 last_rx_cnt = 0U;

	if (use_dcb) {
		for (i = 0U; i < (u32)n_slabs; i++) {
			u16 bidx = pkts[i].rx_buf_idx;

			if (likely(bidx < NNP_IDM_RX_BUF_COUNT))
				nnp_soe_dcache_inval_nosync(
					priv->rx_pool[bidx].virt, 128U);
		}
		nnp_soe_dcache_sync();
		for (i = 0U; i < min_t(u32, (u32)n_slabs, 4U); i++) {
			u16 bidx = pkts[i].rx_buf_idx;

			if (likely(bidx < NNP_IDM_RX_BUF_COUNT))
				prefetch(priv->rx_pool[bidx].virt);
		}
	} else if (n_slabs > 1) {
		for (i = 0U; i < (u32)n_slabs; i++) {
			u16 bidx = pkts[i].rx_buf_idx;

			if (likely(bidx < NNP_IDM_RX_BUF_COUNT)) {
				dma_sync_single_for_cpu(priv->dev,
							priv->rx_pool[bidx].dma,
							64U, DMA_FROM_DEVICE);
				prefetch(priv->rx_pool[bidx].virt);
			}
		}
	}

	for (i = 0U; i < (u32)n_slabs; i++) {
		const struct nnp_soe_rx_pkt *p = &pkts[i];
		struct nnp_soe_ipsec_sa *sa;
		u8 *rx_va, *tx_va;
		dma_addr_t rx_dma, tx_dma;
		u16 l3_off = ETH_HLEN, l3_hdr_len = 0U, dst_l3_off = 0U;
		u16 esp_off, ct_off, ct_len, ip_tot_len;
		u32 seq_lo, seq_hi = 0U;
		struct zx_sec_soe_req *req;
		u16 hdr_sync_len = 128U;

		if (unlikely(p->tunnel_id >= NNP_SOE_IPSEC_MAX_SAS ||
			     p->rx_buf_idx >= NNP_IDM_RX_BUF_COUNT)) {
			if (!use_zc)
				nnp_soe_slab_free_one(core, slabs[i]);
			drop_rx[n_drop++] = p->rx_buf_idx;
			continue;
		}
		sa = rcu_dereference(ictx->sas[p->tunnel_id]);
		if (unlikely(!sa || atomic_read(&sa->dying) ||
			     sa->dir != ZX_SEC_SOE_DEC)) {
			if (!use_zc)
				nnp_soe_slab_free_one(core, slabs[i]);
			drop_rx[n_drop++] = p->rx_buf_idx;
			continue;
		}

		rx_va = priv->rx_pool[p->rx_buf_idx].virt;
		rx_dma = priv->rx_pool[p->rx_buf_idx].dma;
		if (use_dcb) {
			if (i + 4U < (u32)n_slabs) {
				u16 nb = pkts[i + 4U].rx_buf_idx;

				if (likely(nb < NNP_IDM_RX_BUF_COUNT))
					prefetch(priv->rx_pool[nb].virt);
			}
		} else {
			hdr_sync_len = (sa->is_ipv6 || sa->is_natt ||
					sa->iv_wire_len > 8U) ? 128U : 64U;
			if (n_slabs == 1) {
				dma_sync_single_for_cpu(priv->dev, rx_dma,
							hdr_sync_len,
							DMA_FROM_DEVICE);
			} else if (unlikely(hdr_sync_len > 64U)) {
				dma_sync_single_for_cpu(priv->dev, rx_dma + 64U,
							64U, DMA_FROM_DEVICE);
			}
		}

		l3_off = nnp_soe_parse_l3_off(rx_va, p->pkt_len);
		if (unlikely(hdr_sync_len == 64U && l3_off > ETH_HLEN)) {
			dma_sync_single_for_cpu(priv->dev, rx_dma + 64U, 64U,
						DMA_FROM_DEVICE);
			hdr_sync_len = 128U;
		}
		if (unlikely(l3_off + (sa->is_ipv6 ? sizeof(struct ipv6hdr) :
						     sizeof(struct iphdr)) >
			     p->pkt_len)) {
			atomic64_inc(&ictx->rx_len_err);
			if (!use_zc)
				nnp_soe_slab_free_one(core, slabs[i]);
			drop_rx[n_drop++] = p->rx_buf_idx;
			continue;
		}

		if (!sa->is_ipv6) {
			const struct iphdr *iph =
				(const struct iphdr *)(rx_va + l3_off);
			u16 ihl = (u16)iph->ihl * 4U;

			l3_hdr_len = ihl;
			ip_tot_len = ntohs(iph->tot_len);
			esp_off = l3_off + ihl + (sa->is_natt ? 8U : 0U);
		} else {
			const struct ipv6hdr *ip6 =
				(const struct ipv6hdr *)(rx_va + l3_off);

			l3_hdr_len = (u16)sizeof(*ip6);
			ip_tot_len = sizeof(*ip6) + ntohs(ip6->payload_len);
			esp_off = l3_off + sizeof(*ip6) + (sa->is_natt ? 8U : 0U);
		}

		ct_off = esp_off + 8U + sa->iv_wire_len;
		if (unlikely(l3_off + ip_tot_len > p->pkt_len ||
			     ct_off + sa->icv_len + 4U > l3_off + ip_tot_len)) {
			atomic64_inc(&ictx->rx_len_err);
			if (!use_zc)
				nnp_soe_slab_free_one(core, slabs[i]);
			drop_rx[n_drop++] = p->rx_buf_idx;
			continue;
		}
		ct_len = (l3_off + ip_tot_len) - ct_off - sa->icv_len;
		if (sa->alg == ZX_SEC_SOE_ALG_AES_CBC_SHA256 && (ct_len & 15U)) {
			atomic64_inc(&ictx->rx_len_err);
			if (!use_zc)
				nnp_soe_slab_free_one(core, slabs[i]);
			drop_rx[n_drop++] = p->rx_buf_idx;
			continue;
		}

		/* Verify SPI & read-only pre-check anti-replay window */
		if (unlikely(memcmp(rx_va + esp_off, &sa->spi_be, 4U) != 0)) {
			atomic64_inc(&ictx->rx_spi_miss);
			if (!use_zc)
				nnp_soe_slab_free_one(core, slabs[i]);
			drop_rx[n_drop++] = p->rx_buf_idx;
			continue;
		}
		seq_lo = get_unaligned_be32(rx_va + esp_off + 4U);
		if (unlikely(!nnp_soe_replay_precheck(sa, seq_lo, &seq_hi))) {
			atomic64_inc(&ictx->rx_replay_drop);
			if (!use_zc)
				nnp_soe_slab_free_one(core, slabs[i]);
			drop_rx[n_drop++] = p->rx_buf_idx;
			continue;
		}

		if (use_zc) {
			if (!sa->is_tunnel &&
			    unlikely(l3_hdr_len < 20U || l3_hdr_len > 60U ||
				     (l3_hdr_len & 3U) != 0U ||
				     ct_off < ETH_HLEN + l3_hdr_len ||
				     l3_off < ETH_HLEN ||
				     ((l3_off - ETH_HLEN) & 3U) != 0U ||
				     ((l3_off - ETH_HLEN) >> 2) > 3U)) {
				atomic64_inc(&ictx->rx_len_err);
				drop_rx[n_drop++] = p->rx_buf_idx;
				continue;
			}
		} else {
			/* Pre-stage 14B Ethernet header (+ Transport IP header) safely into WC tx_slab */
			u8 pre_hdr[80];

			tx_va = nnp_soe_slab_virt(core, slabs[i]);
			tx_dma = nnp_soe_slab_dma(core, slabs[i]);
			memset(pre_hdr, 0, ETH_HLEN);
			if (priv->primary_ndev) {
				ether_addr_copy(pre_hdr,
						priv->primary_ndev->dev_addr);
				ether_addr_copy(pre_hdr + ETH_ALEN,
						priv->primary_ndev->dev_addr);
			}
			put_unaligned_be16(sa->is_ipv6 ? ETH_P_IPV6 : ETH_P_IP,
					   pre_hdr + 12);

			if (!sa->is_tunnel) {
				if (unlikely(l3_hdr_len < 20U || l3_hdr_len > 60U ||
					     (l3_hdr_len & 3U) != 0U ||
					     ETH_HLEN + l3_hdr_len + ct_len >
						     NNP_SOE_TX_SLAB_BYTES)) {
					atomic64_inc(&ictx->rx_len_err);
					nnp_soe_slab_free_one(core, slabs[i]);
					drop_rx[n_drop++] = p->rx_buf_idx;
					continue;
				}
				memcpy(pre_hdr + ETH_HLEN, rx_va + l3_off,
				       l3_hdr_len);
				dst_l3_off = l3_hdr_len;
			}
			memcpy_toio((void __iomem *)tx_va, pre_hdr,
				    ETH_HLEN + dst_l3_off);
		}

		req = &pcpu->rx_reqs[n_req];
		req->alg = sa->alg;
		req->dir = ZX_SEC_SOE_DEC;
		req->pad0 = 0U;
		req->cstat_key_phys = sa->sec_key_phys;
		req->cipher_key = sa->cipher_key;
		req->cipher_key_len = sa->cipher_key_len;
		req->auth_key = sa->auth_key;
		req->auth_key_len = sa->auth_key_len;
		req->icv_len = sa->icv_len;
		req->src2_phys = (u32)(rx_dma + ct_off);
		req->src2_len = ct_len + sa->icv_len;
		req->dst_phys = use_zc ? (u32)(rx_dma + ct_off) :
					 (u32)(tx_dma + ETH_HLEN + dst_l3_off);

		if (sa->alg == ZX_SEC_SOE_ALG_AES_GCM) {
			memcpy(req->iv, sa->salt, 4U);
			memcpy(req->iv + 4, rx_va + esp_off + 8U, 8U);
			put_unaligned_be32(1U, req->iv + 12);
			req->iv_len = (core->sec_caps.gcm_iv_mode == 1U) ? 16U : 12U;

			memcpy(req->inline_aad, &sa->spi_be, 4U);
			if (sa->is_esn) {
				put_unaligned_be32(seq_hi, req->inline_aad + 4);
				put_unaligned_be32(seq_lo, req->inline_aad + 8);
				req->inline_aad_len = 12U;
			} else {
				put_unaligned_be32(seq_lo, req->inline_aad + 4);
				req->inline_aad_len = 8U;
			}
			req->cipher_offset = req->inline_aad_len;
			req->cipher_len = ct_len;
			req->auth_offset = 0U;
			req->auth_len = req->inline_aad_len;
			req->icv_offset = req->inline_aad_len + ct_len;
		} else {
			memcpy(req->iv, rx_va + esp_off + 8U, 16U);
			req->iv_len = 16U;
			memcpy(req->inline_aad, rx_va + esp_off, 24U);
			req->inline_aad_len = 24U;
			req->cipher_offset = 24U;
			req->cipher_len = ct_len;
			req->auth_offset = 0U;
			req->auth_len = 24U;
			req->icv_offset = 24U + ct_len;
		}

		req->ctx.backend_id = NNP_FW_SOE_BACKEND_IPSEC_SEC;
		req->ctx.dir = ZX_SEC_SOE_DEC;
		req->ctx.tunnel_id = sa->tunnel_id;
		req->ctx.sa_epoch = sa->sa_epoch;
		req->ctx.rx_buf_idx = p->rx_buf_idx;
		req->ctx.tx_slab_idx = use_zc ? ct_off : slabs[i];
		req->ctx.inner_len = ct_len;
		if (use_zc) {
			u16 l3_tag_w = (u16)(((l3_off - ETH_HLEN) >> 2) & 0x03U);

			req->ctx.flags = (u16)((p->idm_q & 0x0fU) |
					       (l3_tag_w << 4) |
					       (((l3_hdr_len >> 2) & 0x0fU) << 8) |
					       NNP_SOE_CTX_F_ZEROCOPY);
		} else {
			req->ctx.flags = (u16)((p->idm_q & 0x0fU) |
					       ((((dst_l3_off >> 2) & 0x0fU) << 8)));
		}
		req->ctx.seq_lo = seq_lo;
		req->ctx.seq_hi = seq_hi;
		if (likely(sa == last_rx_sa)) {
			last_rx_cnt++;
		} else {
			if (last_rx_sa && last_rx_cnt)
				atomic_add((int)last_rx_cnt, &last_rx_sa->inflight);
			last_rx_sa = sa;
			last_rx_cnt = 1U;
		}
		n_req++;
	}
	if (last_rx_sa && last_rx_cnt)
		atomic_add((int)last_rx_cnt, &last_rx_sa->inflight);
	}
	rcu_read_unlock();

	if (unlikely(n_drop))
		nnp_soe_repost_rx_bufs(core, pkts[0].idm_q, drop_rx, (u16)n_drop);
	if (!n_req)
		return (u32)n_slabs;

	sent = nnp_soe_sec_submit_dir(core, ZX_SEC_SOE_DEC, pcpu->rx_reqs, n_req);
	if (unlikely(sent < n_req)) {
		u16 *rem_rx = pcpu->rem_rx;
		u16 *rem_slabs = pcpu->rem_slabs;
		u16 nr = 0U, ns = 0U;

		rcu_read_lock();
		for (i = sent; i < n_req; i++) {
			const struct zx_sec_soe_ctx *c = &pcpu->rx_reqs[i].ctx;
			struct nnp_soe_ipsec_sa *sa =
				rcu_dereference(ictx->sas[c->tunnel_id]);
			if (sa)
				atomic_dec(&sa->inflight);
			rem_rx[nr++] = c->rx_buf_idx;
			if (!use_zc)
				rem_slabs[ns++] = c->tx_slab_idx;
		}
		rcu_read_unlock();
		if (ns)
			nnp_soe_slab_free_batch(core, rem_slabs, ns);
		nnp_soe_repost_rx_bufs(core, pkts[0].idm_q, rem_rx, nr);
	}
	return (u32)n_slabs;
}

static void nnp_soe_ipsec_complete_sec_batch(void *bctx,
					     struct nnp_soe_core *core,
					     const struct zx_sec_soe_comp *comps,
					     u32 count)
{
	struct nnp_soe_ipsec_ctx *ictx = bctx;
	struct nnp_soe_ipsec_pcpu *pcpu;
	struct nnp_priv *priv = &core->vpriv->base;
	u16 *rep_ids, *free_slabs;
	u16 q_debits[NNP_SOE_MAX_RX_QS] = { 0 };
	u16 n_rep = 0U, n_free = 0U, n_tx = 0U, sent_tx;
	u32 tx_pkts_b = 0U, rx_pkts_b = 0U, rx_lb_b = 0U;
	u64 tx_bytes_b = 0ULL, rx_bytes_b = 0ULL;
	struct nnp_soe_ipsec_sa *acc_sa = NULL;
	u32 acc_dec = 0U, acc_pkts = 0U;
	u64 acc_bytes = 0ULL;
	bool use_dcb = nnp_soe_use_dcache_batch(core);
	bool zc_dec_pre = false;
	bool need_comp_sync = false;
	u32 i;

	if (unlikely(!ictx || !ictx->pcpu || !count))
		return;
	pcpu = this_cpu_ptr(ictx->pcpu);
	if (count > NNP_SOE_BATCH_SIZE)
		count = NNP_SOE_BATCH_SIZE;
	rep_ids = pcpu->rep_ids;
	free_slabs = pcpu->free_slabs;

	rcu_read_lock();
	/* Pipeline L1 cacheline invalidation + prefetch for ZC RX batches */
	if (comps[0].ctx.dir == ZX_SEC_SOE_DEC &&
	    (comps[0].ctx.flags & NNP_SOE_CTX_F_ZEROCOPY) &&
	    (use_dcb || count > 1U)) {
		zc_dec_pre = true;
		if (use_dcb) {
			for (i = 0U; i < count; i++) {
				const struct zx_sec_soe_ctx *c0 = &comps[i].ctx;
				u16 bidx = c0->rx_buf_idx;
				u16 coff = c0->tx_slab_idx;
				u16 plen = c0->inner_len;

				if (likely(comps[i].status == 0 &&
					   c0->dir == ZX_SEC_SOE_DEC &&
					   (c0->flags & NNP_SOE_CTX_F_ZEROCOPY) &&
					   bidx < NNP_IDM_RX_BUF_COUNT &&
					   coff >= ETH_HLEN && plen >= 2U &&
					   (u32)coff + plen <= NNP_RX_BUF_BYTES)) {
					u8 *rva = priv->rx_pool[bidx].virt;

					nnp_soe_dcache_inval_nosync(
						rva + coff,
						min_t(u16, plen, 64U));
					if (plen > 64U)
						nnp_soe_dcache_inval_nosync(
							rva + coff + plen - 2U, 2U);
				}
			}
			nnp_soe_dcache_sync();
			for (i = 0U; i < min_t(u32, count, 4U); i++) {
				const struct zx_sec_soe_ctx *c0 = &comps[i].ctx;
				u16 bidx = c0->rx_buf_idx;
				u16 coff = c0->tx_slab_idx;
				u16 plen = c0->inner_len;

				if (likely(comps[i].status == 0 &&
					   c0->dir == ZX_SEC_SOE_DEC &&
					   (c0->flags & NNP_SOE_CTX_F_ZEROCOPY) &&
					   bidx < NNP_IDM_RX_BUF_COUNT &&
					   coff >= ETH_HLEN && plen >= 2U &&
					   (u32)coff + plen <= NNP_RX_BUF_BYTES)) {
					u8 *rva = priv->rx_pool[bidx].virt;

					prefetch(rva + coff);
					if (plen > 64U)
						prefetch(rva + coff + plen - 2U);
				}
			}
		} else {
			for (i = 0U; i < count; i++) {
				const struct zx_sec_soe_ctx *c0 = &comps[i].ctx;
				u16 bidx = c0->rx_buf_idx;
				u16 coff = c0->tx_slab_idx;
				u16 plen = c0->inner_len;

				if (likely(comps[i].status == 0 &&
					   c0->dir == ZX_SEC_SOE_DEC &&
					   (c0->flags & NNP_SOE_CTX_F_ZEROCOPY) &&
					   bidx < NNP_IDM_RX_BUF_COUNT &&
					   coff >= ETH_HLEN && plen >= 2U &&
					   (u32)coff + plen <= NNP_RX_BUF_BYTES)) {
					dma_addr_t rdma = priv->rx_pool[bidx].dma;
					u8 *rva = priv->rx_pool[bidx].virt;

					dma_sync_single_for_cpu(
						priv->dev, rdma + coff,
						min_t(u16, plen, 64U),
						DMA_FROM_DEVICE);
					prefetch(rva + coff);
					if (plen > 64U) {
						dma_sync_single_for_cpu(
							priv->dev,
							rdma + coff + plen - 2U,
							2U, DMA_FROM_DEVICE);
						prefetch(rva + coff + plen - 2U);
					}
				}
			}
		}
	}
	for (i = 0U; i < count; i++) {
		const struct zx_sec_soe_ctx *c = &comps[i].ctx;
		struct nnp_soe_ipsec_sa *sa = NULL;
		u8 idm_q = (u8)(c->flags & 0x0fU);
		bool is_zc = (c->flags & NNP_SOE_CTX_F_ZEROCOPY) != 0U;

		if (!is_zc) {
			nnp_soe_q_debit_inc(q_debits, idm_q);
			/* R1 closure: invalidate dirty ENC trailer cache lines before rx_pool repost */
			if (c->dir == ZX_SEC_SOE_ENC &&
			    c->rx_buf_idx < NNP_IDM_RX_BUF_COUNT) {
				u16 tcl_off = (u16)(((c->flags >> 6) & 0x1fU) << 6);
				u16 tcl_len = (u16)(((c->flags >> 11) & 0x07U) << 6);

				if (tcl_len && (u32)tcl_off + tcl_len <= NNP_RX_BUF_BYTES)
					dma_sync_single_for_device(
						priv->dev,
						priv->rx_pool[c->rx_buf_idx].dma + tcl_off,
						tcl_len, DMA_FROM_DEVICE);
			}
			rep_ids[n_rep++] = c->rx_buf_idx;
		}

		if (likely(c->tunnel_id < NNP_SOE_IPSEC_MAX_SAS))
			sa = rcu_dereference(ictx->sas[c->tunnel_id]);
		if (unlikely(!sa || sa->sa_epoch != c->sa_epoch)) {
			if (is_zc) {
				rep_ids[n_rep++] = c->rx_buf_idx;
				nnp_soe_q_debit_inc(q_debits, idm_q);
			} else {
				free_slabs[n_free++] = c->tx_slab_idx;
			}
			continue;
		}
		if (likely(sa == acc_sa)) {
			acc_dec++;
		} else {
			if (acc_sa) {
				if (acc_pkts) {
					atomic64_add(acc_pkts, &acc_sa->pkts);
					atomic64_add(acc_bytes, &acc_sa->bytes);
				}
				atomic_sub((int)acc_dec, &acc_sa->inflight);
			}
			acc_sa = sa;
			acc_dec = 1U;
			acc_pkts = 0U;
			acc_bytes = 0ULL;
		}

		if (unlikely(comps[i].status != 0 || atomic_read(&sa->dying))) {
			if (c->dir == ZX_SEC_SOE_DEC && comps[i].status)
				atomic64_inc(&ictx->rx_icv_err);
			else if (c->dir == ZX_SEC_SOE_ENC)
				atomic64_inc(&ictx->tx_drops);
			if (is_zc) {
				rep_ids[n_rep++] = c->rx_buf_idx;
				nnp_soe_q_debit_inc(q_debits, idm_q);
			} else {
				free_slabs[n_free++] = c->tx_slab_idx;
			}
			continue;
		}

		if (c->dir == ZX_SEC_SOE_ENC) {
			struct nnp_soe_tx_desc *td = &pcpu->comp_tx_descs[n_tx++];

			if (is_zc) {
				if (unlikely(c->rx_buf_idx >= NNP_IDM_RX_BUF_COUNT)) {
					n_tx--;
					continue;
				}
				td->dma = priv->rx_pool[c->rx_buf_idx].base_dma +
					  c->tx_slab_idx;
				td->len = c->inner_len;
				td->slab_idx = c->rx_buf_idx;
				td->is_rx_pool = 1U;
				td->idm_q = idm_q;
			} else {
				td->dma = nnp_soe_slab_dma(core, c->tx_slab_idx);
				td->len = c->inner_len;
				td->slab_idx = c->tx_slab_idx;
				td->is_rx_pool = 0U;
				td->idm_q = 0U;
			}
			td->dst_port6 = sa->outer.dst_port6;
			td->is_pon = sa->outer.is_pon;
			td->meta4 = sa->outer.tx_meta4;

			acc_pkts++;
			acc_bytes += c->inner_len;
			tx_pkts_b++;
			tx_bytes_b += c->inner_len;
		} else if (is_zc) {
			u16 ct_off = c->tx_slab_idx;
			u16 plain_len = c->inner_len;
			u8 *rx_va, *ip_va;
			dma_addr_t rx_dma;
			u8 pad_len, next_hdr;
			u16 inner_len, l3_hl = 0U, l4_len = 0U;
			u8 l3_tmp[64];
			bool inner_v6;
			u64 full_seq = ((u64)c->seq_hi << 32) | c->seq_lo;

			if (unlikely(c->rx_buf_idx >= NNP_IDM_RX_BUF_COUNT ||
				     ct_off < ETH_HLEN ||
				     plain_len < 2U ||
				     (u32)ct_off + plain_len > NNP_RX_BUF_BYTES)) {
				atomic64_inc(&ictx->rx_len_err);
				rep_ids[n_rep++] = c->rx_buf_idx;
				nnp_soe_q_debit_inc(q_debits, idm_q);
				continue;
			}

			/* Post-ICV anti-replay commit (FG-ENT-04) */
			if (unlikely(!nnp_soe_replay_commit(sa, full_seq))) {
				atomic64_inc(&ictx->rx_replay_drop);
				rep_ids[n_rep++] = c->rx_buf_idx;
				nnp_soe_q_debit_inc(q_debits, idm_q);
				continue;
			}

			rx_va = priv->rx_pool[c->rx_buf_idx].virt;
			rx_dma = priv->rx_pool[c->rx_buf_idx].dma;
			ip_va = rx_va + ct_off;

			/* Invalidate decrypted L3+L4 head (<=64B) & trailer (skipped if pre-pipelined) */
			if (use_dcb && zc_dec_pre && i + 4U < count) {
				const struct zx_sec_soe_ctx *cn = &comps[i + 4U].ctx;
				u16 nb = cn->rx_buf_idx;
				u16 nc = cn->tx_slab_idx;
				u16 np = cn->inner_len;

				if (likely(comps[i + 4U].status == 0 &&
					   cn->dir == ZX_SEC_SOE_DEC &&
					   (cn->flags & NNP_SOE_CTX_F_ZEROCOPY) &&
					   nb < NNP_IDM_RX_BUF_COUNT &&
					   nc >= ETH_HLEN && np >= 2U &&
					   (u32)nc + np <= NNP_RX_BUF_BYTES)) {
					u8 *nva = priv->rx_pool[nb].virt;

					prefetch(nva + nc);
					if (np > 64U)
						prefetch(nva + nc + np - 2U);
				}
			}
			if (!zc_dec_pre) {
				dma_sync_single_for_cpu(priv->dev, rx_dma + ct_off,
							min_t(u16, plain_len, 64U),
							DMA_FROM_DEVICE);
				if (plain_len > 64U)
					dma_sync_single_for_cpu(
						priv->dev,
						rx_dma + ct_off + plain_len - 2U, 2U,
						DMA_FROM_DEVICE);
			}

			pad_len = ip_va[plain_len - 2U];
			next_hdr = ip_va[plain_len - 1U];
			if (plain_len > 64U) {
				if (use_dcb) {
					nnp_soe_dcache_inval_nosync(
						rx_va + ct_off + plain_len - 2U,
						2U);
					need_comp_sync = true;
				} else {
					dma_sync_single_for_device(
						priv->dev,
						rx_dma + ct_off + plain_len - 2U,
						2U, DMA_FROM_DEVICE);
				}
			}

			if (unlikely((u16)pad_len + 2U >= plain_len)) {
				atomic64_inc(&ictx->rx_bad_pad);
				dma_sync_single_for_device(
					priv->dev, rx_dma + ct_off,
					min_t(u16, plain_len, 64U),
					DMA_FROM_DEVICE);
				rep_ids[n_rep++] = c->rx_buf_idx;
				nnp_soe_q_debit_inc(q_debits, idm_q);
				continue;
			}

			if (!sa->is_tunnel) {
				u16 l3_off = ETH_HLEN +
					     (((c->flags >> 4) & 0x03U) << 2);

				l3_hl = (u16)(((c->flags >> 8) & 0x0fU) << 2);
				if (unlikely(l3_hl < 20U || l3_hl > 60U ||
					     l3_off + l3_hl > ct_off)) {
					atomic64_inc(&ictx->rx_bad_pad);
					dma_sync_single_for_device(
						priv->dev, rx_dma + ct_off,
						min_t(u16, plain_len, 64U),
						DMA_FROM_DEVICE);
					rep_ids[n_rep++] = c->rx_buf_idx;
					nnp_soe_q_debit_inc(q_debits, idm_q);
					continue;
				}
				l4_len = plain_len - (u16)pad_len - 2U;
				inner_len = l3_hl + l4_len;
				inner_v6 = (sa->is_ipv6 != 0U);
				memcpy(l3_tmp, rx_va + l3_off, l3_hl);
				if (!inner_v6) {
					struct iphdr *iph =
						(struct iphdr *)l3_tmp;

					iph->protocol = next_hdr;
					iph->tot_len = htons(inner_len);
					iph->check = 0;
					iph->check = ip_fast_csum(
						(const u8 *)iph, iph->ihl);
				} else {
					struct ipv6hdr *ip6 =
						(struct ipv6hdr *)l3_tmp;

					ip6->nexthdr = next_hdr;
					ip6->payload_len = htons(l4_len);
				}
			} else {
				u8 ver;

				if (unlikely(next_hdr != IPPROTO_IPIP &&
					     next_hdr != IPPROTO_IPV6)) {
					atomic64_inc(&ictx->rx_len_err);
					dma_sync_single_for_device(
						priv->dev, rx_dma + ct_off,
						min_t(u16, plain_len, 64U),
						DMA_FROM_DEVICE);
					rep_ids[n_rep++] = c->rx_buf_idx;
					nnp_soe_q_debit_inc(q_debits, idm_q);
					continue;
				}
				inner_len = plain_len - (u16)pad_len - 2U;
				inner_v6 = (next_hdr == IPPROTO_IPV6);
				ver = ip_va[0] >> 4;
				if (unlikely((inner_v6 && ver != 6U) ||
					     (!inner_v6 && ver != 4U) ||
					     inner_len < (inner_v6 ?
							  sizeof(struct ipv6hdr) :
							  sizeof(struct iphdr)))) {
					atomic64_inc(&ictx->rx_len_err);
					dma_sync_single_for_device(
						priv->dev, rx_dma + ct_off,
						min_t(u16, plain_len, 64U),
						DMA_FROM_DEVICE);
					rep_ids[n_rep++] = c->rx_buf_idx;
					nnp_soe_q_debit_inc(q_debits, idm_q);
					continue;
				}
				if (inner_v6) {
					const struct ipv6hdr *ip6 =
						(const struct ipv6hdr *)ip_va;

					if (unlikely(sizeof(*ip6) +
						     ntohs(ip6->payload_len) >
						     inner_len)) {
						atomic64_inc(&ictx->rx_len_err);
						dma_sync_single_for_device(
							priv->dev,
							rx_dma + ct_off,
							min_t(u16, plain_len, 64U),
							DMA_FROM_DEVICE);
						rep_ids[n_rep++] = c->rx_buf_idx;
						nnp_soe_q_debit_inc(q_debits, idm_q);
						continue;
					}
				} else {
					const struct iphdr *iph =
						(const struct iphdr *)ip_va;
					u16 ihl = (u16)iph->ihl * 4U;
					u16 tot = ntohs(iph->tot_len);

					if (unlikely(ihl < sizeof(*iph) ||
						     tot < ihl ||
						     tot > inner_len)) {
						atomic64_inc(&ictx->rx_len_err);
						dma_sync_single_for_device(
							priv->dev,
							rx_dma + ct_off,
							min_t(u16, plain_len, 64U),
							DMA_FROM_DEVICE);
						rep_ids[n_rep++] = c->rx_buf_idx;
						nnp_soe_q_debit_inc(q_debits, idm_q);
						continue;
					}
				}
			}

			acc_pkts++;
			acc_bytes += inner_len;
			rx_pkts_b++;
			rx_bytes_b += inner_len;

			{
				u8 lb_proto = 0U, lb_l4_off = 0U;

				if (nnp_soe_ipsec_can_loopback_fast(
					    ictx, pcpu, sa, ip_va, inner_len,
					    inner_v6, &lb_proto, &lb_l4_off)) {
					struct nnp_soe_tx_desc *td =
						&pcpu->comp_tx_descs[n_tx++];
					u8 *frame_va = ip_va - ETH_HLEN;
					dma_addr_t frame_dma = rx_dma + ct_off -
							       ETH_HLEN;

					if (likely(priv->primary_ndev)) {
						ether_addr_copy(
							frame_va,
							priv->primary_ndev->dev_addr);
						ether_addr_copy(
							frame_va + ETH_ALEN,
							priv->primary_ndev->dev_addr);
					} else {
						memset(frame_va, 0, ETH_ALEN * 2U);
					}
					put_unaligned_be16(
						inner_v6 ? ETH_P_IPV6 : ETH_P_IP,
						frame_va + 12);
					/* Evict [0..63] too if outer hdr pushed frame_dma past 64B */
					if (use_dcb) {
						if (unlikely(ct_off - ETH_HLEN >= 64U))
							nnp_soe_dcache_inval_nosync(
								rx_va, 64U);
						nnp_soe_dcache_clean_inval_nosync(
							frame_va,
							ETH_HLEN + min_t(u16, inner_len, 64U));
						need_comp_sync = true;
					} else {
						if (unlikely(ct_off - ETH_HLEN >= 64U))
							dma_sync_single_for_device(
								priv->dev, rx_dma, 64U,
								DMA_FROM_DEVICE);
						dma_sync_single_for_device(
							priv->dev, frame_dma,
							ETH_HLEN + min_t(u16, inner_len, 64U),
							DMA_BIDIRECTIONAL);
					}

					td->dma = frame_dma;
					td->len = ETH_HLEN + inner_len;
					td->slab_idx = c->rx_buf_idx;
					td->dst_port6 = sa->loopback_src_port6;
					td->is_pon = 0U;
					td->is_rx_pool = 1U;
					td->idm_q = idm_q;
					td->meta4 = nnp_fw_soe_loopback_meta4_ex(
						sa->loopback_src_port6, inner_v6,
						lb_proto, lb_l4_off);
					rx_lb_b++;
				} else {
					u16 pay_copy = sa->is_tunnel ? inner_len : l4_len;

					if (pay_copy > 64U)
						dma_sync_single_for_cpu(
							priv->dev,
							rx_dma + ct_off + 64U,
							pay_copy - 64U,
							DMA_FROM_DEVICE);
					nnp_soe_ipsec_deliver_slowpath_skb_ex(
						core, sa,
						sa->is_tunnel ? NULL : l3_tmp,
						sa->is_tunnel ? 0U : l3_hl,
						ip_va, pay_copy, inner_v6, false);
					dma_sync_single_for_device(
						priv->dev, rx_dma + ct_off,
						max_t(u16, pay_copy,
						      min_t(u16, plain_len, 64U)),
						DMA_FROM_DEVICE);
					rep_ids[n_rep++] = c->rx_buf_idx;
					nnp_soe_q_debit_inc(q_debits, idm_q);
					atomic64_inc(&ictx->rx_slowpath_skb);
				}
			}
		} else {
			u8 *tx_va;
			u8 *ip_va;
			u16 plain_len = c->inner_len;
			u8 pad_len, next_hdr;
			u16 inner_len;
			bool inner_v6;
			u64 full_seq = ((u64)c->seq_hi << 32) | c->seq_lo;

			if (unlikely(c->tx_slab_idx >= NNP_SOE_TX_SLAB_COUNT)) {
				atomic64_inc(&ictx->rx_len_err);
				continue;
			}
			tx_va = nnp_soe_slab_virt(core, c->tx_slab_idx);
			ip_va = tx_va + ETH_HLEN;

			/* Post-ICV anti-replay commit (FG-ENT-04) */
			if (unlikely(!nnp_soe_replay_commit(sa, full_seq))) {
				atomic64_inc(&ictx->rx_replay_drop);
				free_slabs[n_free++] = c->tx_slab_idx;
				continue;
			}

			dma_rmb();
			if (unlikely(plain_len < 2U ||
				     plain_len > NNP_SOE_TX_SLAB_BYTES - ETH_HLEN)) {
				atomic64_inc(&ictx->rx_bad_pad);
				free_slabs[n_free++] = c->tx_slab_idx;
				continue;
			}
			if (!sa->is_tunnel) {
				u16 l3_hl = (u16)(((c->flags >> 8) & 0x0fU) << 2);
				u8 *l4_va;
				u8 l3_tmp[64];
				u16 l4_len;

				if (unlikely(l3_hl < 20U || l3_hl > 60U ||
					     l3_hl + plain_len >
						     NNP_SOE_TX_SLAB_BYTES - ETH_HLEN)) {
					atomic64_inc(&ictx->rx_bad_pad);
					free_slabs[n_free++] = c->tx_slab_idx;
					continue;
				}
				l4_va = ip_va + l3_hl;
				pad_len = readb((const void __iomem *)(l4_va + plain_len - 2U));
				next_hdr = readb((const void __iomem *)(l4_va + plain_len - 1U));
				if (unlikely((u16)pad_len + 2U >= plain_len)) {
					atomic64_inc(&ictx->rx_bad_pad);
					free_slabs[n_free++] = c->tx_slab_idx;
					continue;
				}
				l4_len = plain_len - (u16)pad_len - 2U;
				inner_len = l3_hl + l4_len;
				inner_v6 = (sa->is_ipv6 != 0U);
				memcpy_fromio(l3_tmp, (const void __iomem *)ip_va,
					      l3_hl);
				if (!inner_v6) {
					struct iphdr *iph =
						(struct iphdr *)l3_tmp;

					iph->protocol = next_hdr;
					iph->tot_len = htons(inner_len);
					iph->check = 0;
					iph->check = ip_fast_csum(
						(const u8 *)iph, iph->ihl);
				} else {
					struct ipv6hdr *ip6 =
						(struct ipv6hdr *)l3_tmp;

					ip6->nexthdr = next_hdr;
					ip6->payload_len = htons(l4_len);
				}
				memcpy_toio((void __iomem *)ip_va, l3_tmp, l3_hl);
			} else {
				u8 ver;

				pad_len = readb((const void __iomem *)(ip_va + plain_len - 2U));
				next_hdr = readb((const void __iomem *)(ip_va + plain_len - 1U));
				if (unlikely((u16)pad_len + 2U >= plain_len)) {
					atomic64_inc(&ictx->rx_bad_pad);
					free_slabs[n_free++] = c->tx_slab_idx;
					continue;
				}
				if (unlikely(next_hdr != IPPROTO_IPIP &&
					     next_hdr != IPPROTO_IPV6)) {
					atomic64_inc(&ictx->rx_len_err);
					free_slabs[n_free++] = c->tx_slab_idx;
					continue;
				}
				inner_len = plain_len - (u16)pad_len - 2U;
				inner_v6 = (next_hdr == IPPROTO_IPV6);
				ver = readb((const void __iomem *)ip_va) >> 4;
				if (unlikely((inner_v6 && ver != 6U) ||
					     (!inner_v6 && ver != 4U))) {
					atomic64_inc(&ictx->rx_len_err);
					free_slabs[n_free++] = c->tx_slab_idx;
					continue;
				}
			}

			if (unlikely(inner_len <
				     (inner_v6 ? sizeof(struct ipv6hdr) :
						 sizeof(struct iphdr)))) {
				atomic64_inc(&ictx->rx_len_err);
				free_slabs[n_free++] = c->tx_slab_idx;
				continue;
			}

			{
				u32 hdr_aligned[16];
				u16 hcopy = min_t(u16, inner_len,
						  (u16)sizeof(hdr_aligned));
				u8 lb_proto = 0U, lb_l4_off = 0U;

				memcpy_fromio(hdr_aligned,
					      (const void __iomem *)ip_va, hcopy);
				if (inner_v6) {
					const struct ipv6hdr *ip6 =
						(const struct ipv6hdr *)hdr_aligned;

					if (unlikely(sizeof(*ip6) +
						     ntohs(ip6->payload_len) >
						     inner_len)) {
						atomic64_inc(&ictx->rx_len_err);
						free_slabs[n_free++] = c->tx_slab_idx;
						continue;
					}
				} else {
					const struct iphdr *iph =
						(const struct iphdr *)hdr_aligned;
					u16 ihl = (u16)iph->ihl * 4U;
					u16 tot = ntohs(iph->tot_len);

					if (unlikely(ihl < sizeof(*iph) ||
						     tot < ihl ||
						     tot > inner_len)) {
						atomic64_inc(&ictx->rx_len_err);
						free_slabs[n_free++] = c->tx_slab_idx;
						continue;
					}
				}

				acc_pkts++;
				acc_bytes += inner_len;
				rx_pkts_b++;
				rx_bytes_b += inner_len;

				if (nnp_soe_ipsec_can_loopback_fast(
					    ictx, pcpu, sa, (const u8 *)hdr_aligned,
					    inner_len, inner_v6, &lb_proto,
					    &lb_l4_off)) {
					struct nnp_soe_tx_desc *td =
						&pcpu->comp_tx_descs[n_tx++];
					__be16 etype = inner_v6 ?
						       htons(ETH_P_IPV6) :
						       htons(ETH_P_IP);

					memcpy_toio((void __iomem *)(tx_va + 12),
						    &etype, 2U);
					dma_wmb();
					td->dma = nnp_soe_slab_dma(core,
								   c->tx_slab_idx);
					td->len = ETH_HLEN + inner_len;
					td->slab_idx = c->tx_slab_idx;
					td->dst_port6 = sa->loopback_src_port6;
					td->is_pon = 0U;
					td->is_rx_pool = 0U;
					td->idm_q = 0U;
					td->meta4 = nnp_fw_soe_loopback_meta4_ex(
						sa->loopback_src_port6, inner_v6,
						lb_proto, lb_l4_off);
					rx_lb_b++;
				} else {
					/* R6 slowpath: deliver skb + secpath_set() */
					nnp_soe_ipsec_deliver_slowpath_skb(
						core, sa, ip_va, inner_len,
						inner_v6);
					free_slabs[n_free++] = c->tx_slab_idx;
					atomic64_inc(&ictx->rx_slowpath_skb);
				}
			}
		}
	}
	if (acc_sa) {
		if (acc_pkts) {
			atomic64_add(acc_pkts, &acc_sa->pkts);
			atomic64_add(acc_bytes, &acc_sa->bytes);
		}
		atomic_sub((int)acc_dec, &acc_sa->inflight);
	}
	rcu_read_unlock();

	if (tx_pkts_b) {
		atomic64_add(tx_pkts_b, &ictx->tx_pkts);
		atomic64_add(tx_bytes_b, &ictx->tx_bytes);
	}
	if (rx_pkts_b) {
		atomic64_add(rx_pkts_b, &ictx->rx_pkts);
		atomic64_add(rx_bytes_b, &ictx->rx_bytes);
		if (rx_lb_b)
			atomic64_add(rx_lb_b, &ictx->rx_loopback_fast);
	}
	if (need_comp_sync)
		nnp_soe_dcache_sync();

	if (n_tx) {
		sent_tx = nnp_soe_idm_tx_batch(core, pcpu->comp_tx_descs, n_tx);
		for (i = sent_tx; i < n_tx; i++) {
			const struct nnp_soe_tx_desc *td =
				&pcpu->comp_tx_descs[i];

			if (td->is_rx_pool) {
				rep_ids[n_rep++] = td->slab_idx;
				nnp_soe_q_debit_inc(q_debits, td->idm_q);
			} else {
				free_slabs[n_free++] = td->slab_idx;
			}
		}
	}
	if (n_free)
		nnp_soe_slab_free_batch(core, free_slabs, n_free);
	if (n_rep)
		nnp_soe_repost_rx_bufs_multi(core, rep_ids, n_rep, q_debits);
}

static void nnp_soe_ipsec_on_epoch_stale(void *bctx, struct nnp_soe_core *core,
					 u8 inval_flags)
{
	struct nnp_soe_ipsec_ctx *ictx = bctx;
	u32 i;

	if (!ictx)
		return;
	rcu_read_lock();
	for (i = 0U; i < NNP_SOE_IPSEC_MAX_SAS; i++) {
		struct nnp_soe_ipsec_sa *sa = rcu_dereference(ictx->sas[i]);

		if (sa && !atomic_read(&sa->dying) &&
		    sa->dir == ZX_SEC_SOE_ENC)
			schedule_work(&sa->outer_refresh_work);
	}
	rcu_read_unlock();
}

static const struct nnp_soe_ops nnp_soe_ipsec_ops = {
	.backend_id = NNP_FW_SOE_BACKEND_IPSEC_SEC,
	.tx_mem_mode = SOE_TX_MEM_WC,
	.submit_tx_batch = nnp_soe_ipsec_submit_tx_batch,
	.submit_rx_batch = nnp_soe_ipsec_submit_rx_batch,
	.complete_sec_batch = nnp_soe_ipsec_complete_sec_batch,
	.on_epoch_stale = nnp_soe_ipsec_on_epoch_stale,
};

#if IS_ENABLED(CONFIG_XFRM_OFFLOAD)
static int nnp_soe_xdo_state_add(struct net_device *dev,
				 struct xfrm_state *x,
				 struct netlink_ext_ack *extack)
{
	struct nnp_soe_ipsec_ctx *ictx = READ_ONCE(g_soe_ipsec);
	struct nnp_soe_ipsec_sa *sa;
	u8 alg = 0U, ckey_len = 0U, akey_len = 0U, iv_wire = 0U;
	bool is_esn = (x->props.flags & XFRM_STATE_ESN) != 0;
	bool is_v6 = (x->props.family == AF_INET6);
	bool is_in = (x->xso.dir == XFRM_DEV_OFFLOAD_IN);
	bool is_natt = false;
	u16 tnl_id = NNP_SOE_IPSEC_MAX_SAS, slot = 0U;
	unsigned long flags;
	u32 i;
	int rc;

	if (!ictx || !ictx->core || !ictx->vpriv->v2_drv ||
	    !ictx->vpriv->v2_drv->fw_loaded ||
	    !nnp_soe_core_is_enabled(ictx->core))
		return -EOPNOTSUPP;
	if (x->id.proto != IPPROTO_ESP ||
	    (x->props.mode != XFRM_MODE_TUNNEL &&
	     x->props.mode != XFRM_MODE_TRANSPORT) ||
	    (x->props.family != AF_INET && x->props.family != AF_INET6))
		goto reject;

	if (x->encap) {
		if (is_v6 ||
		    x->encap->encap_type != UDP_ENCAP_ESPINUDP ||
		    ntohs(x->encap->encap_dport) != 4500U)
			goto reject;
		is_natt = true;
	}

	if (x->aead) {
		if (strcmp(x->aead->alg_name, "rfc4106(gcm(aes))") != 0 ||
		    x->aead->alg_icv_len != 128U)
			goto reject;
		if (x->aead->alg_key_len == (16U + 4U) * 8U)
			ckey_len = 16U;
		else if (x->aead->alg_key_len == (32U + 4U) * 8U)
			ckey_len = 32U;
		else
			goto reject;
		alg = ZX_SEC_SOE_ALG_AES_GCM;
		iv_wire = 8U;
	} else if (x->ealg && x->aalg) {
		/* FG-ENT-03: CBC+HMAC+ESN returns -EOPNOTSUPP -> standard Linux XFRM PD0 */
		if (is_esn)
			goto reject;
		if (strcmp(x->ealg->alg_name, "cbc(aes)") != 0 ||
		    strcmp(x->aalg->alg_name, "hmac(sha256)") != 0)
			goto reject;
		if (x->aalg->alg_trunc_len != 128U ||
		    x->aalg->alg_key_len != 256U)
			goto reject;
		if (x->ealg->alg_key_len == 128U)
			ckey_len = 16U;
		else if (x->ealg->alg_key_len == 256U)
			ckey_len = 32U;
		else
			goto reject;
		alg = ZX_SEC_SOE_ALG_AES_CBC_SHA256;
		akey_len = 32U;
		iv_wire = 16U;
	} else {
		goto reject;
	}

	rc = nnp_soe_tunnel_acquire_sec(ictx->core);
	if (rc)
		goto reject;

	sa = kzalloc(sizeof(*sa), GFP_KERNEL);
	if (!sa) {
		nnp_soe_tunnel_release_sec(ictx->core);
		return -ENOMEM;
	}

	sa->x = x;
	sa->core = ictx->core;
	sa->dir = is_in ? ZX_SEC_SOE_DEC : ZX_SEC_SOE_ENC;
	sa->alg = alg;
	sa->is_ipv6 = is_v6 ? 1U : 0U;
	sa->is_tunnel = (x->props.mode == XFRM_MODE_TUNNEL) ? 1U : 0U;
	sa->is_natt = is_natt ? 1U : 0U;
	sa->is_esn = is_esn ? 1U : 0U;
	sa->cipher_key_len = ckey_len;
	sa->auth_key_len = akey_len;
	sa->icv_len = 16U;
	sa->iv_wire_len = iv_wire;
	sa->spi_be = x->id.spi;
	sa->natt_sport = is_natt ? x->encap->encap_sport : 0;
	sa->natt_dport = is_natt ? x->encap->encap_dport : 0;
	{
		struct net_device *real = dev;

		if (real && is_vlan_dev(real))
			real = vlan_dev_real_dev(real);
		sa->loopback_src_port6 = ictx->vpriv->base.primary_hw_port;
		if (real == READ_ONCE(ictx->vpriv->base.pon_ndev) &&
		    ictx->vpriv->base.has_pon_port) {
			sa->loopback_src_port6 = ictx->vpriv->base.pon_hw_port;
		} else if (real == ictx->vpriv->base.primary_ndev) {
			sa->loopback_src_port6 = ictx->vpriv->base.primary_hw_port;
		} else {
			for (i = 0U; i < ARRAY_SIZE(ictx->vpriv->base.ge_ports); i++) {
				if (ictx->vpriv->base.ge_ports[i].ndev == real &&
				    ictx->vpriv->base.ge_ports[i].hw_port > 0U) {
					sa->loopback_src_port6 =
						ictx->vpriv->base.ge_ports[i].hw_port;
					break;
				}
			}
		}
	}
	sa->rx_q4 = NNP_FW_SOE_RX_Q1; /* Q8 (CPU1) for RX decrypt */
	sa->saddr = x->props.saddr;
	sa->daddr = x->id.daddr;
	sa->sa_epoch = (u32)nnp_coord_bump_soe_sa_epoch(ictx->vpriv);
	spin_lock_init(&sa->replay_lock);
	INIT_WORK(&sa->outer_refresh_work, nnp_soe_ipsec_outer_refresh_fn);

	if (alg == ZX_SEC_SOE_ALG_AES_GCM) {
		memcpy(sa->cipher_key, x->aead->alg_key, ckey_len);
		memcpy(sa->salt, x->aead->alg_key + ckey_len, 4U);
	} else {
		if (is_in) {
			rc = zx_sec_soe_derive_aes_dec_key(
				(const u8 *)x->ealg->alg_key, ckey_len,
				sa->cipher_key);
			if (rc) {
				kfree(sa);
				nnp_soe_tunnel_release_sec(ictx->core);
				goto reject;
			}
		} else {
			memcpy(sa->cipher_key, x->ealg->alg_key, ckey_len);
		}
		memcpy(sa->auth_key, x->aalg->alg_key, akey_len);
	}

	/* Pre-stage static cipher+auth key in BTTL SEC coherent key pool */
	sa->sec_key_phys = nnp_soe_sec_key_alloc(ictx->core,
						 sa->cipher_key,
						 sa->cipher_key_len,
						 sa->auth_key,
						 sa->auth_key_len);

	if (!is_in) {
		u8 proto = is_natt ? IPPROTO_UDP : IPPROTO_ESP;

		if (is_v6)
			rc = nnp_soe_resolve_outer_hdr_v6(
				ictx->core,
				(const struct in6_addr *)&x->props.saddr.a6,
				(const struct in6_addr *)&x->id.daddr.a6,
				proto, sa->natt_sport, sa->natt_dport,
				&sa->outer);
		else
			rc = nnp_soe_resolve_outer_hdr_v4(
				ictx->core, x->props.saddr.a4, x->id.daddr.a4,
				proto, sa->natt_sport, sa->natt_dport,
				&sa->outer);
		if (rc)
			sa->outer.valid = 0U; /* Will refresh on neigh/route */
	}

	spin_lock_irqsave(&ictx->tbl_lock, flags);
	if (is_in) {
		struct nnp_soe_ipsec_sa *cur_owner;

		slot = nnp_fw_soe_spi_hash9(ntohl(x->id.spi));
		cur_owner = ictx->sdt23_owner[slot];
		if (cur_owner && !atomic_read(&cur_owner->dying)) {
			spin_unlock_irqrestore(&ictx->tbl_lock, flags);
			nnp_soe_sec_key_free(ictx->core, sa->sec_key_phys);
			memzero_explicit(sa->cipher_key, sizeof(sa->cipher_key));
			memzero_explicit(sa->auth_key, sizeof(sa->auth_key));
			kfree(sa);
			nnp_soe_tunnel_release_sec(ictx->core);
			return -ENOSPC;
		}
	}
	for (i = 0U; i < NNP_SOE_IPSEC_MAX_SAS; i++) {
		if (!rcu_access_pointer(ictx->sas[i])) {
			tnl_id = (u16)i;
			sa->tunnel_id = tnl_id;
			sa->sdt23_slot = slot;
			if (is_in)
				ictx->sdt23_owner[slot] = sa;
			rcu_assign_pointer(ictx->sas[i], sa);
			break;
		}
	}
	spin_unlock_irqrestore(&ictx->tbl_lock, flags);

	if (tnl_id >= NNP_SOE_IPSEC_MAX_SAS) {
		nnp_soe_sec_key_free(ictx->core, sa->sec_key_phys);
		memzero_explicit(sa->cipher_key, sizeof(sa->cipher_key));
		memzero_explicit(sa->auth_key, sizeof(sa->auth_key));
		kfree(sa);
		nnp_soe_tunnel_release_sec(ictx->core);
		return -ENOSPC;
	}

	if (is_in) {
		u8 tnl_type = is_natt ? NNP_FW_SOE_TNL_TYPE_ESP_NATT :
					NNP_FW_SOE_TNL_TYPE_ESP;
		u32 daddr_w = is_v6 ? ntohl(x->id.daddr.a6[3]) :
				      ntohl(x->id.daddr.a4);

		mutex_lock(&ictx->vpriv->base.datapath_lock);
		rc = nnp_drv_soe_tnl_set(ictx->vpriv->v2_drv, slot, tnl_type,
					 NNP_FW_SOE_BACKEND_IPSEC_SEC,
					 sa->rx_q4, 0U, is_v6 ? 1U : 0U,
					 tnl_id, ntohl(x->id.spi), daddr_w,
					 is_natt ? 4500U : 0U);
		mutex_unlock(&ictx->vpriv->base.datapath_lock);
		if (rc) {
			spin_lock_irqsave(&ictx->tbl_lock, flags);
			RCU_INIT_POINTER(ictx->sas[tnl_id], NULL);
			if (ictx->sdt23_owner[slot] == sa)
				ictx->sdt23_owner[slot] = NULL;
			spin_unlock_irqrestore(&ictx->tbl_lock, flags);
			synchronize_rcu();
			nnp_soe_sec_key_free(ictx->core, sa->sec_key_phys);
			memzero_explicit(sa->cipher_key, sizeof(sa->cipher_key));
			memzero_explicit(sa->auth_key, sizeof(sa->auth_key));
			kfree(sa);
			nnp_soe_tunnel_release_sec(ictx->core);
			return rc;
		}
		atomic_inc(&ictx->rx_active_sas);
	}

	x->xso.offload_handle = (unsigned long)sa;
	atomic64_inc(&ictx->sa_add_ok);
	return 0;

reject:
	if (ictx)
		atomic64_inc(&ictx->sa_add_reject);
	return -EOPNOTSUPP;
}

static void nnp_soe_xdo_state_delete(struct net_device *dev,
				     struct xfrm_state *x)
{
	struct nnp_soe_ipsec_ctx *ictx = READ_ONCE(g_soe_ipsec);
	struct nnp_soe_ipsec_sa *sa = (void *)x->xso.offload_handle;

	if (!ictx || !sa)
		return;

	/*
	 * xdo_dev_state_delete() may be invoked from softirq timer expiry
	 * under x->lock: never sleep or take mutex_lock here. Keep sas[tnl_id]
	 * populated until inflight reaches 0 in sleepable xdo_state_free().
	 */
	if (atomic_xchg(&sa->dying, 1) != 0)
		return;

	if (sa->dir == ZX_SEC_SOE_DEC)
		atomic_dec(&ictx->rx_active_sas);

	nnp_coord_inval_soe_async(ictx->vpriv, NNP_COORD_INVAL_F_SOE_SA |
					       NNP_COORD_INVAL_F_RESYNC_FT);
}

static void nnp_soe_xdo_state_free(struct net_device *dev,
				   struct xfrm_state *x)
{
	struct nnp_soe_ipsec_ctx *ictx = READ_ONCE(g_soe_ipsec);
	struct nnp_soe_ipsec_sa *sa = (void *)x->xso.offload_handle;
	unsigned long deadline, flags;

	if (!sa)
		return;
	x->xso.offload_handle = 0;

	if (atomic_xchg(&sa->dying, 1) == 0 && ictx &&
	    sa->dir == ZX_SEC_SOE_DEC)
		atomic_dec(&ictx->rx_active_sas);

	if (ictx && sa->dir == ZX_SEC_SOE_DEC &&
	    sa->sdt23_slot < NNP_SDT23_SOE_TNL_DEPTH) {
		bool clear_hw = false;

		mutex_lock(&ictx->vpriv->base.datapath_lock);
		spin_lock_irqsave(&ictx->tbl_lock, flags);
		if (ictx->sdt23_owner[sa->sdt23_slot] == sa) {
			ictx->sdt23_owner[sa->sdt23_slot] = NULL;
			clear_hw = true;
		}
		spin_unlock_irqrestore(&ictx->tbl_lock, flags);
		if (clear_hw && ictx->vpriv->v2_drv)
			(void)nnp_drv_soe_tnl_clear(ictx->vpriv->v2_drv,
						    sa->sdt23_slot);
		mutex_unlock(&ictx->vpriv->base.datapath_lock);
	}

	cancel_work_sync(&sa->outer_refresh_work);
	synchronize_rcu();

	deadline = jiffies + msecs_to_jiffies(200);
	while (atomic_read(&sa->inflight) > 0 && time_before(jiffies, deadline)) {
		if (ictx && ictx->core)
			nnp_soe_sec_drain(ictx->core);
		usleep_range(50, 200);
	}

	if (ictx && sa->tunnel_id < NNP_SOE_IPSEC_MAX_SAS) {
		spin_lock_irqsave(&ictx->tbl_lock, flags);
		if (rcu_access_pointer(ictx->sas[sa->tunnel_id]) == sa)
			RCU_INIT_POINTER(ictx->sas[sa->tunnel_id], NULL);
		spin_unlock_irqrestore(&ictx->tbl_lock, flags);
		synchronize_rcu();
	}

	x->curlft.packets += (u64)atomic64_read(&sa->pkts);
	x->curlft.bytes += (u64)atomic64_read(&sa->bytes);

	if (ictx && ictx->core && sa->sec_key_phys)
		nnp_soe_sec_key_free(ictx->core, sa->sec_key_phys);

	memzero_explicit(sa->cipher_key, sizeof(sa->cipher_key));
	memzero_explicit(sa->auth_key, sizeof(sa->auth_key));
	memzero_explicit(sa->salt, sizeof(sa->salt));
	kfree(sa);

	if (ictx && ictx->core)
		nnp_soe_tunnel_release_sec(ictx->core);
}

static bool nnp_soe_xdo_offload_ok(struct sk_buff *skb, struct xfrm_state *x)
{
	struct nnp_soe_ipsec_sa *sa = (void *)x->xso.offload_handle;

	if (unlikely(!sa || atomic_read(&sa->dying)))
		return false;
	/*
	 * Outbound SKBs traversing the Linux stack (local router traffic,
	 * first packets, control frames) fall back cleanly to standard PD0
	 * encryption so ndo_start_xmit never transmits plaintext; established
	 * forwarded flows traverse NPU SDT 4 -> Q14 -> PD1 zero-sk_buff SOE.
	 */
	if (x->xso.dir == XFRM_DEV_OFFLOAD_OUT)
		return false;
	if (skb_is_gso(skb))
		return false;
	return true;
}

static void nnp_soe_xdo_advance_esn(struct xfrm_state *x)
{
	/* SOE tracks 64-bit ESN seq_hi in hardware/post-ICV replay window */
	(void)x;
}

static const struct xfrmdev_ops nnp_soe_xfrmdev_ops = {
	.xdo_dev_state_add = nnp_soe_xdo_state_add,
	.xdo_dev_state_delete = nnp_soe_xdo_state_delete,
	.xdo_dev_state_free = nnp_soe_xdo_state_free,
	.xdo_dev_offload_ok = nnp_soe_xdo_offload_ok,
	.xdo_dev_state_advance_esn = nnp_soe_xdo_advance_esn,
};
#endif

void nnp_soe_ipsec_attach_netdev(struct nnp_kmod_priv *vpriv,
				 struct net_device *ndev)
{
#if IS_ENABLED(CONFIG_XFRM_OFFLOAD)
	if (!vpriv || !ndev)
		return;
	/* R9: Advertise NETIF_F_HW_ESP ONLY (never TX_CSUM or GSO_ESP) */
	if (ndev->reg_state == NETREG_REGISTERED) {
		rtnl_lock();
		ndev->xfrmdev_ops = &nnp_soe_xfrmdev_ops;
		ndev->hw_features |= NETIF_F_HW_ESP;
		ndev->wanted_features |= NETIF_F_HW_ESP;
		ndev->features |= NETIF_F_HW_ESP;
		netdev_update_features(ndev);
		rtnl_unlock();
	} else {
		ndev->xfrmdev_ops = &nnp_soe_xfrmdev_ops;
		ndev->hw_features |= NETIF_F_HW_ESP;
		ndev->wanted_features |= NETIF_F_HW_ESP;
		ndev->features |= NETIF_F_HW_ESP;
	}
#endif
}

static void nnp_soe_ipsec_detach_netdev(struct net_device *ndev)
{
#if IS_ENABLED(CONFIG_XFRM_OFFLOAD)
	if (!ndev || ndev->xfrmdev_ops != &nnp_soe_xfrmdev_ops)
		return;
	if (ndev->reg_state == NETREG_REGISTERED) {
		rtnl_lock();
		ndev->xfrmdev_ops = NULL;
		ndev->hw_features &= ~NETIF_F_HW_ESP;
		ndev->wanted_features &= ~NETIF_F_HW_ESP;
		ndev->features &= ~NETIF_F_HW_ESP;
		netdev_update_features(ndev);
		rtnl_unlock();
	} else {
		ndev->xfrmdev_ops = NULL;
		ndev->hw_features &= ~NETIF_F_HW_ESP;
		ndev->wanted_features &= ~NETIF_F_HW_ESP;
		ndev->features &= ~NETIF_F_HW_ESP;
	}
#endif
}

int nnp_soe_ipsec_init(struct nnp_kmod_priv *vpriv, struct nnp_soe_core *core)
{
	struct nnp_soe_ipsec_ctx *ictx;
	unsigned int i;
	int rc;

	if (!vpriv || !core)
		return -EINVAL;

	ictx = kzalloc(sizeof(*ictx), GFP_KERNEL);
	if (!ictx)
		return -ENOMEM;

	ictx->pcpu = alloc_percpu(struct nnp_soe_ipsec_pcpu);
	ictx->rx_track = kcalloc(NNP_SOE_RX_TRACK_SLOTS,
				 sizeof(*ictx->rx_track), GFP_KERNEL);
	if (!ictx->pcpu || !ictx->rx_track) {
		kfree(ictx->rx_track);
		free_percpu(ictx->pcpu);
		kfree(ictx);
		return -ENOMEM;
	}

	ictx->vpriv = vpriv;
	ictx->core = core;
	spin_lock_init(&ictx->tbl_lock);
	spin_lock_init(&ictx->rx_track_lock);
	skb_queue_head_init(&ictx->slow_q);
	INIT_WORK(&ictx->slow_work, nnp_soe_ipsec_slow_work_fn);

	rc = nnp_soe_register_backend(core, &nnp_soe_ipsec_ops, ictx);
	if (rc) {
		kfree(ictx->rx_track);
		free_percpu(ictx->pcpu);
		kfree(ictx);
		return rc;
	}
	WRITE_ONCE(g_soe_ipsec, ictx);

	if (vpriv->base.primary_ndev)
		nnp_soe_ipsec_attach_netdev(vpriv, vpriv->base.primary_ndev);
	if (READ_ONCE(vpriv->base.pon_ndev))
		nnp_soe_ipsec_attach_netdev(vpriv,
					    READ_ONCE(vpriv->base.pon_ndev));
	for (i = 0U; i < ARRAY_SIZE(vpriv->base.ge_ports); i++) {
		if (vpriv->base.ge_ports[i].ndev)
			nnp_soe_ipsec_attach_netdev(
				vpriv, vpriv->base.ge_ports[i].ndev);
	}
	return 0;
}

void nnp_soe_ipsec_exit(struct nnp_kmod_priv *vpriv, struct nnp_soe_core *core)
{
	struct nnp_soe_ipsec_ctx *ictx = READ_ONCE(g_soe_ipsec);
	unsigned int i;

	if (!ictx)
		return;
	if (vpriv) {
		nnp_soe_ipsec_detach_netdev(vpriv->base.primary_ndev);
		nnp_soe_ipsec_detach_netdev(READ_ONCE(vpriv->base.pon_ndev));
		for (i = 0U; i < ARRAY_SIZE(vpriv->base.ge_ports); i++)
			nnp_soe_ipsec_detach_netdev(
				vpriv->base.ge_ports[i].ndev);
	}
	WRITE_ONCE(g_soe_ipsec, NULL);
	nnp_soe_unregister_backend(core, NNP_FW_SOE_BACKEND_IPSEC_SEC);
	cancel_work_sync(&ictx->slow_work);
	skb_queue_purge(&ictx->slow_q);

	if (vpriv && vpriv->v2_drv && vpriv->v2_drv->fw_loaded) {
		mutex_lock(&vpriv->base.datapath_lock);
		(void)nnp_drv_soe_tnl_flush_all(vpriv->v2_drv);
		mutex_unlock(&vpriv->base.datapath_lock);
	}

	kfree(ictx->rx_track);
	free_percpu(ictx->pcpu);
	kfree(ictx);
}

void nnp_soe_ipsec_reset_stats(void)
{
	struct nnp_soe_ipsec_ctx *ictx = READ_ONCE(g_soe_ipsec);

	if (!ictx)
		return;
	atomic64_set(&ictx->tx_pkts, 0);
	atomic64_set(&ictx->tx_bytes, 0);
	atomic64_set(&ictx->tx_drops, 0);
	atomic64_set(&ictx->tx_mtu_drops, 0);
	atomic64_set(&ictx->tx_outer_stale_drops, 0);
	atomic64_set(&ictx->tx_sa_dying_drops, 0);
	atomic64_set(&ictx->tx_flow_steer_ok, 0);
	atomic64_set(&ictx->tx_flow_steer_rej, 0);
	atomic64_set(&ictx->rx_pkts, 0);
	atomic64_set(&ictx->rx_bytes, 0);
	atomic64_set(&ictx->rx_icv_err, 0);
	atomic64_set(&ictx->rx_replay_drop, 0);
	atomic64_set(&ictx->rx_bad_pad, 0);
	atomic64_set(&ictx->rx_spi_miss, 0);
	atomic64_set(&ictx->rx_len_err, 0);
	atomic64_set(&ictx->rx_loopback_fast, 0);
	atomic64_set(&ictx->rx_slowpath_skb, 0);
	atomic64_set(&ictx->sa_add_ok, 0);
	atomic64_set(&ictx->sa_add_reject, 0);
	atomic64_set(&ictx->outer_refresh_cnt, 0);
}

void nnp_soe_ipsec_debugfs_show(struct seq_file *m, struct nnp_soe_core *core)
{
	struct nnp_soe_ipsec_ctx *ictx = READ_ONCE(g_soe_ipsec);
	u64 cur_sa_ep, cur_out_ep;
	u32 i;

	if (!ictx) {
		seq_puts(m, "  ipsec: inactive\n");
		return;
	}
	cur_sa_ep = nnp_coord_get_soe_sa_epoch(core->vpriv);
	cur_out_ep = nnp_coord_get_soe_outer_epoch(core->vpriv);
	seq_printf(m,
		   "  ipsec: sa_ok=%lld sa_rej=%lld outer_ref=%lld rx_active=%d rx_track=%d steer_ok=%lld steer_rej=%lld\n"
		   "    tx: pkts=%lld bytes=%lld drops=%lld mtu_drop=%lld stale_drop=%lld dying_drop=%lld\n"
		   "    rx: pkts=%lld bytes=%lld fast_lb=%lld slow_skb=%lld icv_err=%lld replay=%lld bad_pad=%lld spi_miss=%lld len_err=%lld\n",
		   (long long)atomic64_read(&ictx->sa_add_ok),
		   (long long)atomic64_read(&ictx->sa_add_reject),
		   (long long)atomic64_read(&ictx->outer_refresh_cnt),
		   atomic_read(&ictx->rx_active_sas),
		   atomic_read(&ictx->rx_track_entries),
		   (long long)atomic64_read(&ictx->tx_flow_steer_ok),
		   (long long)atomic64_read(&ictx->tx_flow_steer_rej),
		   (long long)atomic64_read(&ictx->tx_pkts),
		   (long long)atomic64_read(&ictx->tx_bytes),
		   (long long)atomic64_read(&ictx->tx_drops),
		   (long long)atomic64_read(&ictx->tx_mtu_drops),
		   (long long)atomic64_read(&ictx->tx_outer_stale_drops),
		   (long long)atomic64_read(&ictx->tx_sa_dying_drops),
		   (long long)atomic64_read(&ictx->rx_pkts),
		   (long long)atomic64_read(&ictx->rx_bytes),
		   (long long)atomic64_read(&ictx->rx_loopback_fast),
		   (long long)atomic64_read(&ictx->rx_slowpath_skb),
		   (long long)atomic64_read(&ictx->rx_icv_err),
		   (long long)atomic64_read(&ictx->rx_replay_drop),
		   (long long)atomic64_read(&ictx->rx_bad_pad),
		   (long long)atomic64_read(&ictx->rx_spi_miss),
		   (long long)atomic64_read(&ictx->rx_len_err));

	rcu_read_lock();
	for (i = 0U; i < NNP_SOE_IPSEC_MAX_SAS; i++) {
		struct nnp_soe_ipsec_sa *sa = rcu_dereference(ictx->sas[i]);

		if (!sa)
			continue;
		seq_printf(m,
			   "    sa[%u]: dir=%s spi=0x%08x af=v%u mode=%s alg=%s-%u natt=%u esn=%u sdt23=%u lb_p=%u sa_ep=%u/%llu out_ok=%u out_mtu=%u out_ep=%llu/%llu dying=%d inflight=%d pkts=%lld bytes=%lld\n",
			   sa->tunnel_id,
			   sa->dir == ZX_SEC_SOE_DEC ? "IN" : "OUT",
			   ntohl(sa->spi_be),
			   sa->is_ipv6 ? 6U : 4U,
			   sa->is_tunnel ? "tun" : "trn",
			   sa->alg == ZX_SEC_SOE_ALG_AES_GCM ? "gcm" : "cbc",
			   sa->cipher_key_len * 8U,
			   sa->is_natt, sa->is_esn,
			   sa->dir == ZX_SEC_SOE_DEC ? sa->sdt23_slot : 0U,
			   sa->loopback_src_port6,
			   sa->sa_epoch, (unsigned long long)cur_sa_ep,
			   sa->outer.valid, sa->outer.outer_mtu,
			   (unsigned long long)READ_ONCE(sa->outer.outer_epoch),
			   (unsigned long long)cur_out_ep,
			   atomic_read(&sa->dying),
			   atomic_read(&sa->inflight),
			   (long long)atomic64_read(&sa->pkts),
			   (long long)atomic64_read(&sa->bytes));
	}
	rcu_read_unlock();
}

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify XGMAC downstream PLOAM carrier sync & PON L2B invalidation gating."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


def extract_fn(text: str, signature: str) -> str:
    start = text.index(signature)
    end = text.index("\n}\n", start) + 3
    return text[start:end]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "source",
        nargs="?",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "src",
        help="path to package/kernel/nnp/src",
    )
    args = parser.parse_args()
    src = args.source.resolve()
    hw = (src / "nnp_pon_hw.c").read_text(encoding="utf8")

    fn_prov_tcont = extract_fn(hw, "int nnp_pon_provision_tcont(")
    fn_poll_xgmac = extract_fn(hw, "static void nnp_pon_poll_xgmac_locked(")

    harness = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nnp_pon.h"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int spinlock_t;

#define BIT(nr) (1U << (nr))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define U8_MAX UINT8_MAX
#define min_t(type, x, y) ((type)(x) < (type)(y) ? (type)(x) : (type)(y))
#define time_after_eq(a, b) ((long)((a) - (b)) >= 0)
#define msecs_to_jiffies(m) ((unsigned long)(m))
#define spin_lock_irqsave(l, f) do { (void)(l); (f) = 0; } while (0)
#define spin_unlock_irqrestore(l, f) do { (void)(l); (void)(f); } while (0)
#define udelay(us) do { (void)(us); } while (0)
#define memzero_explicit(p, n) memset((p), 0, (n))
#define get_random_bytes(buf, n) memset((buf), 0x42, (n))
#define dev_info(dev, ...) do { (void)(dev); } while (0)
#define dev_warn(dev, ...) do { (void)(dev); } while (0)
#define dev_err(dev, ...) do { (void)(dev); } while (0)
#define dev_warn_ratelimited(dev, ...) do { (void)(dev); } while (0)

#define NNP_PON_OMCC_DEFAULT_GEM 0x03ffU

static unsigned long jiffies = 1000UL;

static inline u32 get_unaligned_be32(const void *p)
{
	const u8 *b = (const u8 *)p;
	return ((u32)b[0] << 24) | ((u32)b[1] << 16) |
	       ((u32)b[2] << 8) | (u32)b[3];
}

static inline void put_unaligned_be32(u32 v, void *p)
{
	u8 *b = (u8 *)p;
	b[0] = (u8)(v >> 24);
	b[1] = (u8)(v >> 16);
	b[2] = (u8)(v >> 8);
	b[3] = (u8)v;
}

struct nnp_pon_tcont_cfg {
	bool valid;
	u16 alloc_id;
};

struct nnp_pon_ctx {
	void *dev;
	u8 *pon_base;
	u8 *serdes_base;
	spinlock_t lock;
	bool mac_initialized;
	bool disabled;
	bool emergency_stop;
	bool tx_laser_enabled;
	bool data_tx_enabled;
	bool service_ready;
	bool pon_tag_valid;
	bool custom_msk_active;
	bool o5_5949c_primed;
	u8 pon_mode;
	u8 onu_state;
	u8 default_tcont;
	u8 o5_stall_consec;
	u8 o5_reinit_backoff_stage;
	u16 onu_id;
	u16 omcc_gem_id;
	u32 active_data_meta4;
	u32 hw_eqd;
	u32 o5_last_5949c;
	u32 o5_stall_recoveries;
	u32 ranging_timeouts;
	u32 ploam_rx_cnt;
	u32 ploam_tx_cnt;
	u32 sn_burst_tx_cnt;
	u32 deactivate_cnt;
	u32 disable_sn_cnt;
	unsigned long next_o5_wd_jiffies;
	unsigned long o5_reinit_not_before;
	unsigned long ranging_deadline;
	u8 sn8[8];
	u8 regid36[36];
	u8 pon_tag8[8];
	u8 custom_msk[16];
	struct nnp_pon_tcont_cfg tconts[NNP_PON_MAX_UOPC_DATA_TCONTS + 1U];
	struct nnp_pon_ploam_fsm ploam_fsm;
	struct nnp_pon_ploam_out ploam_out;
	struct nnp_pon_omci_sec_ctx omci_sec;
};

static u8 mock_pon_regs[0x60000];
static u8 mock_serdes_regs[0x200];

static inline u32 readl(const void *addr)
{
	u32 v = 0;
	memcpy(&v, addr, sizeof(v));
	return v;
}

static inline void writel(u32 v, void *addr)
{
	memcpy(addr, &v, sizeof(v));
}

#define nnp_pon_mode_name(m) ((m) == NNP_PON_MODE_XGSPON ? "xgspon" : "xgpon")

int nnp_idm_stage_tx_desc_csum(uint64_t dma_addr, uint16_t frame_len,
			       uint8_t dst_hw_port, bool is_pon_tx,
			       uint32_t pon_meta4, bool hw_csum,
			       uint8_t l3_off, uint8_t l4_off,
			       uint32_t *out_addr_le_word0,
			       uint32_t out_body_words1_to_7[7])
{
	(void)dma_addr; (void)frame_len; (void)dst_hw_port; (void)is_pon_tx;
	(void)pon_meta4; (void)hw_csum; (void)l3_off; (void)l4_off;
	(void)out_addr_le_word0; (void)out_body_words1_to_7;
	return 0;
}

/* Mock counters */
static u32 g_sync_carrier_cnt;
static u32 g_uapi_notify_cnt;
static u32 g_tcont_hw_write_cnt;
static u32 g_uc_key_write_cnt;
static u32 g_ploam_tx_send_cnt;
static u32 g_eqd_write_cnt;
static u32 g_clear_stale_cnt;

static void reset_counters(void)
{
	g_sync_carrier_cnt = 0;
	g_uapi_notify_cnt = 0;
	g_tcont_hw_write_cnt = 0;
	g_uc_key_write_cnt = 0;
	g_ploam_tx_send_cnt = 0;
	g_eqd_write_cnt = 0;
	g_clear_stale_cnt = 0;
}

static void nnp_pon_sync_carrier(struct nnp_pon_ctx *pon)
{
	(void)pon;
	g_sync_carrier_cnt++;
}

static void nnp_pon_uapi_notify_state(struct nnp_pon_ctx *pon)
{
	(void)pon;
	g_uapi_notify_cnt++;
}

static void nnp_pon_hw_write_tcont(struct nnp_pon_ctx *pon, u8 idx,
				   u16 alloc_id, bool en)
{
	(void)pon;
	(void)idx;
	(void)alloc_id;
	(void)en;
	g_tcont_hw_write_cnt++;
}

static void nnp_pon_check_xgpon_apd(struct nnp_pon_ctx *pon, u32 rx_stat)
{
	(void)pon;
	(void)rx_stat;
}

static int nnp_pon_hw_apply_mode(struct nnp_pon_ctx *pon, u8 mode, bool force)
{
	(void)pon;
	(void)mode;
	(void)force;
	return 0;
}

static void nnp_pon_hw_set_state(struct nnp_pon_ctx *pon, u8 st, u16 id)
{
	(void)pon;
	(void)st;
	(void)id;
}

static void nnp_pon_hw_update_sn_mic(struct nnp_pon_ctx *pon) { (void)pon; }
static void nnp_pon_hw_update_reg_mic(struct nnp_pon_ctx *pon, u8 s) { (void)pon; (void)s; }
static void nnp_pon_hw_update_ack_mic(struct nnp_pon_ctx *pon, u8 s) { (void)pon; (void)s; }
static void nnp_pon_set_tx_power(struct nnp_pon_ctx *pon, bool en) { pon->tx_laser_enabled = en; }
static void nnp_pon_hw_set_upstream(struct nnp_pon_ctx *pon, bool en) { (void)pon; (void)en; }
static void nnp_pon_hw_set_sn_alloc_en(struct nnp_pon_ctx *pon, bool en) { (void)pon; (void)en; }
static void nnp_pon_hw_set_profile(struct nnp_pon_ctx *pon, const u8 ds48[48]) { (void)pon; (void)ds48; }
static void nnp_pon_note_assignment_locked(struct nnp_pon_ctx *pon, u16 id) { (void)pon; (void)id; }
static void nnp_pon_clear_stale_data_hw(struct nnp_pon_ctx *pon) { (void)pon; g_clear_stale_cnt++; }
static void nnp_pon_hw_write_dgem(struct nnp_pon_ctx *pon, u16 g, u8 m) { (void)pon; (void)g; (void)m; }
static void nnp_pon_hw_write_ugem(struct nnp_pon_ctx *pon, u16 g, bool a) { (void)pon; (void)g; (void)a; }
static void nnp_pon_hw_init_omci_fifo(struct nnp_pon_ctx *pon) { (void)pon; }

static void nnp_pon_hw_set_eqd(struct nnp_pon_ctx *pon, u32 eqd, u8 flags)
{
	(void)flags;
	pon->hw_eqd = eqd;
	g_eqd_write_cnt++;
}

static void nnp_pon_hw_write_uc_and_ugem_key(struct nnp_pon_ctx *pon, u8 idx,
					     const u8 key16[16])
{
	(void)pon;
	(void)idx;
	(void)key16;
	g_uc_key_write_cnt++;
}

static void nnp_pon_hw_send_ploam48(struct nnp_pon_ctx *pon, const u8 msg48[48])
{
	(void)msg48;
	pon->ploam_tx_cnt++;
	g_ploam_tx_send_cnt++;
}
''' + fn_prov_tcont + "\n" + fn_poll_xgmac + r'''

static void push_ds_ploam(struct nnp_pon_ctx *pon, const u8 ds48[48])
{
	unsigned int i;

	for (i = 0; i < 12U; ++i)
		writel(get_unaligned_be32(&ds48[4U * i]),
		       pon->pon_base + 0x58520U + 4U * i);
	writel(1U, pon->pon_base + 0x5851cU);
}

static void sign_ds_ploam(const struct nnp_pon_ploam_fsm *fsm, u8 ds48[48],
			  bool unicast_derived)
{
	const uint8_t *ik = (unicast_derived && fsm->keys_derived) ?
			    fsm->pri_keys.ploam_ik : NULL;
	nnp_pon_calc_ploam_mic8(ik, ds48, 0x01U, ds48 + 40U);
}

static void make_ploam_hdr(u8 ds48[48], u16 onu_id, u8 msg_id, u8 seq)
{
	memset(ds48, 0, 48U);
	ds48[0] = (u8)((onu_id >> 8) & 0x03U);
	ds48[1] = (u8)(onu_id & 0xffU);
	ds48[2] = msg_id;
	ds48[3] = seq;
}

int main(void)
{
	struct nnp_pon_ctx pon;
	u8 ds48[48];
	u8 seq = 1U;

	memset(&pon, 0, sizeof(pon));
	memset(mock_pon_regs, 0, sizeof(mock_pon_regs));
	memset(mock_serdes_regs, 0, sizeof(mock_serdes_regs));
	pon.pon_base = mock_pon_regs;
	pon.serdes_base = mock_serdes_regs;
	pon.mac_initialized = true;
	pon.pon_mode = NNP_PON_MODE_XGPON;
	pon.onu_state = 1U;
	pon.onu_id = 0x3ffU;
	pon.omcc_gem_id = NNP_PON_OMCC_DEFAULT_GEM;
	memcpy(pon.sn8, "ZTEG1234", 8);
	memcpy(pon.pon_tag8, "\x11\x22\x33\x44\x55\x66\x77\x88", 8);
	pon.pon_tag_valid = true;
	nnp_pon_ploam_fsm_init(&pon.ploam_fsm, NNP_PON_MODE_XGPON);
	nnp_pon_ploam_set_credentials(&pon.ploam_fsm, pon.sn8, pon.regid36,
				      pon.pon_tag8);
	nnp_pon_omci_sec_init(&pon.omci_sec, pon.pon_mode);
	/* Keep O5 stall watchdog from firing during unit tests */
	pon.next_o5_wd_jiffies = jiffies + 100000UL;

	/* 1. O1 -> O3 activation transition must sync carrier */
	reset_counters();
	nnp_pon_poll_xgmac_locked(&pon);
	assert(pon.onu_state == 3U);
	assert(g_sync_carrier_cnt == 1U);
	assert(g_uapi_notify_cnt == 1U);

	/* 2. O3 -> O4 Assign_ONU-ID must sync carrier and notify state */
	reset_counters();
	make_ploam_hdr(ds48, NNP_PON_ONU_ID_BROADCAST_XGP,
		       NNP_PON_PLOAM_DS_ASSIGN_ONUID, seq++);
	ds48[4] = 0x00U;
	ds48[5] = 42U;
	memcpy(ds48 + 6U, pon.sn8, 8U);
	sign_ds_ploam(&pon.ploam_fsm, ds48, false);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(pon.onu_state == 4U);
	assert(pon.onu_id == 42U);
	assert(g_sync_carrier_cnt == 1U);
	assert(g_uapi_notify_cnt == 1U);

	/* 3. O4 -> O5 Ranging_Time must sync carrier and notify state */
	reset_counters();
	make_ploam_hdr(ds48, 42U, NNP_PON_PLOAM_DS_RANGING_TIME, seq++);
	ds48[4] = 0x01U; /* absolute EQD */
	put_unaligned_be32(12345U, ds48 + 5U);
	sign_ds_ploam(&pon.ploam_fsm, ds48, true);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(pon.onu_state == 5U);
	assert(pon.hw_eqd == 12345U);
	assert(g_sync_carrier_cnt == 1U);
	assert(g_uapi_notify_cnt == 1U);

	/* Mark data path active as in steady O5 pure-L2 bridge */
	pon.data_tx_enabled = true;
	pon.active_data_meta4 = 0x0808040dU;

	/* 4. Steady O5: broadcast Burst_Profile must NOT call sync_carrier */
	reset_counters();
	make_ploam_hdr(ds48, NNP_PON_ONU_ID_BROADCAST_XGP,
		       NNP_PON_PLOAM_DS_BURST_PROF, seq++);
	sign_ds_ploam(&pon.ploam_fsm, ds48, false);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(g_sync_carrier_cnt == 0U);
	assert(g_uapi_notify_cnt == 0U);

	/* 5. Steady O5: unicast Burst_Profile (sends ACK) must NOT sync_carrier */
	reset_counters();
	make_ploam_hdr(ds48, 42U, NNP_PON_PLOAM_DS_BURST_PROF, seq++);
	sign_ds_ploam(&pon.ploam_fsm, ds48, true);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(g_ploam_tx_send_cnt == 1U);
	assert(g_sync_carrier_cnt == 0U);

	/* 6. Steady O5: unknown/0x17 System_Profile must NOT sync_carrier */
	reset_counters();
	make_ploam_hdr(ds48, NNP_PON_ONU_ID_BROADCAST_XGP,
		       NNP_PON_PLOAM_DS_SYS_PROFILE, seq++);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(g_sync_carrier_cnt == 0U);

	/* 7. Steady O5: PLOAM addressed to another ONU must NOT sync_carrier */
	reset_counters();
	make_ploam_hdr(ds48, 99U, NNP_PON_PLOAM_DS_DEACTIVATE, seq++);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(pon.onu_state == 5U);
	assert(g_sync_carrier_cnt == 0U);

	/* 8. Steady O5: Ranging_Time EQD drift update must NOT sync_carrier */
	reset_counters();
	make_ploam_hdr(ds48, 42U, NNP_PON_PLOAM_DS_RANGING_TIME, seq++);
	ds48[4] = 0x00U;
	put_unaligned_be32(12400U, ds48 + 5U);
	sign_ds_ploam(&pon.ploam_fsm, ds48, true);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(pon.hw_eqd == 12400U);
	assert(g_eqd_write_cnt == 1U);
	assert(g_ploam_tx_send_cnt == 1U);
	assert(g_sync_carrier_cnt == 0U);

	/* 9. Steady O5: Request_Registration must NOT sync_carrier */
	reset_counters();
	make_ploam_hdr(ds48, 42U, NNP_PON_PLOAM_DS_REQ_REG, seq++);
	sign_ds_ploam(&pon.ploam_fsm, ds48, true);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(g_ploam_tx_send_cnt == 1U);
	assert(g_sync_carrier_cnt == 0U);

	/* 10. Steady O5: Key_Control (new + confirm) must NOT sync_carrier */
	reset_counters();
	make_ploam_hdr(ds48, 42U, NNP_PON_PLOAM_DS_KEY_CONTROL, seq++);
	ds48[5] = 0U; /* new key */
	ds48[6] = 1U; /* key_idx 1 */
	sign_ds_ploam(&pon.ploam_fsm, ds48, true);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(g_uc_key_write_cnt == 1U);
	assert(g_ploam_tx_send_cnt == 1U);
	assert(g_sync_carrier_cnt == 0U);

	reset_counters();
	make_ploam_hdr(ds48, 42U, NNP_PON_PLOAM_DS_KEY_CONTROL, seq++);
	ds48[5] = 1U; /* confirm existing key */
	ds48[6] = 1U;
	sign_ds_ploam(&pon.ploam_fsm, ds48, true);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(g_uc_key_write_cnt == 1U);
	assert(g_ploam_tx_send_cnt == 1U);
	assert(g_sync_carrier_cnt == 0U);

	/* 11. Steady O5: Assign_Alloc-ID (NEW alloc_id 1024) MUST sync_carrier */
	reset_counters();
	make_ploam_hdr(ds48, 42U, NNP_PON_PLOAM_DS_ASSIGN_ALLOC, seq++);
	ds48[4] = (u8)(1024U >> 8);
	ds48[5] = (u8)(1024U & 0xffU);
	ds48[6] = 1U; /* XGEM payload alloc */
	sign_ds_ploam(&pon.ploam_fsm, ds48, true);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(pon.tconts[1].valid && pon.tconts[1].alloc_id == 1024U);
	assert(pon.default_tcont == 1U);
	assert(g_tcont_hw_write_cnt == 1U);
	assert(g_sync_carrier_cnt == 1U);
	assert(g_uapi_notify_cnt == 0U);

	/* 12. Steady O5: duplicate Assign_Alloc-ID (1024) writes HW, NO sync_carrier */
	reset_counters();
	make_ploam_hdr(ds48, 42U, NNP_PON_PLOAM_DS_ASSIGN_ALLOC, seq++);
	ds48[4] = (u8)(1024U >> 8);
	ds48[5] = (u8)(1024U & 0xffU);
	ds48[6] = 1U;
	sign_ds_ploam(&pon.ploam_fsm, ds48, true);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(g_tcont_hw_write_cnt == 1U);
	assert(g_ploam_tx_send_cnt == 1U);
	assert(g_sync_carrier_cnt == 0U);

	/* 13. Edge case: default_tcont cleared (keep_tconts), re-assign MUST sync_carrier */
	pon.default_tcont = 0U;
	reset_counters();
	make_ploam_hdr(ds48, 42U, NNP_PON_PLOAM_DS_ASSIGN_ALLOC, seq++);
	ds48[4] = (u8)(1024U >> 8);
	ds48[5] = (u8)(1024U & 0xffU);
	ds48[6] = 1U;
	sign_ds_ploam(&pon.ploam_fsm, ds48, true);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(pon.default_tcont == 1U);
	assert(g_sync_carrier_cnt == 1U);

	/* 14. Steady O5: deallocate unknown Alloc-ID 2048 -> NO sync_carrier */
	reset_counters();
	make_ploam_hdr(ds48, 42U, NNP_PON_PLOAM_DS_ASSIGN_ALLOC, seq++);
	ds48[4] = (u8)(2048U >> 8);
	ds48[5] = (u8)(2048U & 0xffU);
	ds48[6] = 0xffU;
	sign_ds_ploam(&pon.ploam_fsm, ds48, true);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(g_ploam_tx_send_cnt == 1U);
	assert(g_sync_carrier_cnt == 0U);

	/* 15. Steady O5: deallocate existing Alloc-ID 1024 MUST sync_carrier */
	reset_counters();
	make_ploam_hdr(ds48, 42U, NNP_PON_PLOAM_DS_ASSIGN_ALLOC, seq++);
	ds48[4] = (u8)(1024U >> 8);
	ds48[5] = (u8)(1024U & 0xffU);
	ds48[6] = 0xffU;
	sign_ds_ploam(&pon.ploam_fsm, ds48, true);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(!pon.tconts[1].valid && pon.tconts[1].alloc_id == 0U);
	assert(g_tcont_hw_write_cnt == 1U);
	assert(g_sync_carrier_cnt == 1U);

	/* 16. Steady O5: Disable_Serial_Number (emergency stop) MUST sync_carrier */
	reset_counters();
	make_ploam_hdr(ds48, NNP_PON_ONU_ID_BROADCAST_XGP,
		       NNP_PON_PLOAM_DS_DISABLE_SN, seq++);
	ds48[4] = 0xffU;
	memcpy(ds48 + 5U, pon.sn8, 8U);
	sign_ds_ploam(&pon.ploam_fsm, ds48, false);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(pon.emergency_stop);
	assert(!pon.data_tx_enabled);
	assert(g_clear_stale_cnt == 1U);
	assert(g_sync_carrier_cnt == 1U);
	assert(g_uapi_notify_cnt == 1U);

	/* 17. Emergency stop -> Disable_Serial_Number (re-enable) MUST sync_carrier */
	reset_counters();
	make_ploam_hdr(ds48, NNP_PON_ONU_ID_BROADCAST_XGP,
		       NNP_PON_PLOAM_DS_DISABLE_SN, seq++);
	ds48[4] = 0x00U;
	memcpy(ds48 + 5U, pon.sn8, 8U);
	sign_ds_ploam(&pon.ploam_fsm, ds48, false);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(!pon.ploam_fsm.emergency_stop);
	assert(pon.onu_state == 1U);
	assert(g_sync_carrier_cnt == 1U);
	assert(g_uapi_notify_cnt == 1U);
	pon.emergency_stop = false;

	/* 18. Re-activate O1->O3->O4, then O4 ranging timeout MUST sync_carrier */
	reset_counters();
	nnp_pon_poll_xgmac_locked(&pon); /* O1 -> O3 */
	assert(pon.onu_state == 3U && g_sync_carrier_cnt == 1U);
	reset_counters();
	make_ploam_hdr(ds48, NNP_PON_ONU_ID_BROADCAST_XGP,
		       NNP_PON_PLOAM_DS_ASSIGN_ONUID, seq++);
	ds48[4] = 0x00U;
	ds48[5] = 43U;
	memcpy(ds48 + 6U, pon.sn8, 8U);
	sign_ds_ploam(&pon.ploam_fsm, ds48, false);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon); /* O3 -> O4 */
	assert(pon.onu_state == 4U && pon.onu_id == 43U);
	assert(g_sync_carrier_cnt == 1U);

	reset_counters();
	jiffies += 15000UL; /* expire 10s O4 ranging deadline */
	nnp_pon_poll_xgmac_locked(&pon);
	assert(pon.onu_state == 1U);
	assert(pon.ranging_timeouts == 1U);
	assert(g_sync_carrier_cnt == 1U);
	assert(g_uapi_notify_cnt == 1U);

	/* 19. Re-activate O1->O3->O4->O5, then Deactivate_ONU-ID MUST sync_carrier */
	nnp_pon_poll_xgmac_locked(&pon); /* O1 -> O3 */
	make_ploam_hdr(ds48, NNP_PON_ONU_ID_BROADCAST_XGP,
		       NNP_PON_PLOAM_DS_ASSIGN_ONUID, seq++);
	ds48[4] = 0x00U;
	ds48[5] = 44U;
	memcpy(ds48 + 6U, pon.sn8, 8U);
	sign_ds_ploam(&pon.ploam_fsm, ds48, false);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon); /* O3 -> O4 */
	make_ploam_hdr(ds48, 44U, NNP_PON_PLOAM_DS_RANGING_TIME, seq++);
	ds48[4] = 0x01U;
	put_unaligned_be32(20000U, ds48 + 5U);
	sign_ds_ploam(&pon.ploam_fsm, ds48, true);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon); /* O4 -> O5 */
	assert(pon.onu_state == 5U && pon.onu_id == 44U);
	pon.data_tx_enabled = true;

	reset_counters();
	make_ploam_hdr(ds48, 44U, NNP_PON_PLOAM_DS_DEACTIVATE, seq++);
	sign_ds_ploam(&pon.ploam_fsm, ds48, true);
	push_ds_ploam(&pon, ds48);
	nnp_pon_poll_xgmac_locked(&pon);
	assert(pon.onu_state == 1U);
	assert(!pon.data_tx_enabled);
	assert(g_clear_stale_cnt == 1U);
	assert(g_sync_carrier_cnt == 1U);
	assert(g_uapi_notify_cnt == 1U);

	puts("test_pon_ploam_carrier_sync: PASS (19 scenarios)");
	return 0;
}
'''

    cc = shlex.split(os.environ.get("CC", "cc"))
    with tempfile.TemporaryDirectory(prefix="nnp_pon_ploam_test_") as td:
        c_path = Path(td) / "test_pon_ploam_carrier_sync.c"
        bin_path = Path(td) / "test_pon_ploam_carrier_sync"
        c_path.write_text(harness, encoding="utf8")
        cmd = cc + [
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{src}",
            str(c_path),
            str(src / "nnp_pon.c"),
            "-o",
            str(bin_path),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run([str(bin_path)], check=True)


if __name__ == "__main__":
    main()

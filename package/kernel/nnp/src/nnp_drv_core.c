/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * nnp_drv_core.c — ZWRT NNP Minimal 4-Interface Decoupled Driver Core
 * (`nnp` V2).
 *
 * Strictly `< 512B` AArch64 stack frame per function (`-Wframe-larger-than=512`),
 * `-Wall -Wextra -Werror` zero warnings, zero dynamic microcode relocation.
 */
#include "nnp_drv_core.h"

#ifdef __KERNEL__
#include <linux/kernel.h>
#else
#include <stdio.h>
#endif

static uint16_t drv_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t drv_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t drv_le64(const uint8_t *p)
{
	return (uint64_t)drv_le32(p) | ((uint64_t)drv_le32(p + 4U) << 32);
}

static void drv_put_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static void drv_put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
	p[2] = (uint8_t)((v >> 16) & 0xffU);
	p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void drv_mark_sdt_bound(struct nnp_driver *drv, uint8_t sdt_no)
{
	if (sdt_no < 64U)
		drv->sdts_bound_lo |= (1ULL << sdt_no);
	else if (sdt_no < 128U)
		drv->sdts_bound_hi |= (1ULL << (sdt_no - 64U));
}

int nnp_drv_init(struct nnp_driver *drv, uint16_t expected_chip_id,
		    const struct nnp_hw_ops *ops, void *hw_ctx)
{
	if (!drv || !ops)
		return -EINVAL;
	if (expected_chip_id != 0U &&
	    expected_chip_id != NNP_CHIP_ZX279133 &&
	    expected_chip_id != NNP_CHIP_ZX279132)
		return -EINVAL;

	memset(drv, 0, sizeof(*drv));
	drv->expected_chip_id = expected_chip_id;
	drv->pon_hw_port = 6U;
	drv->plcr_clk_hz = (expected_chip_id == NNP_CHIP_ZX279132) ?
			   NNP_PLCR_CLK_HZ_132 : NNP_PLCR_CLK_HZ;
	drv->hw_ops = *ops;
	drv->hw_ctx = hw_ctx;
	/* FG-142: Canonical PON interface name MUST be `"pon"` */
	drv->pon.ifname[0] = 'p';
	drv->pon.ifname[1] = 'o';
	drv->pon.ifname[2] = 'n';
	drv->pon.ifname[3] = '\0';
	drv->pon.serdes_los = true;
	drv->pon.omcc_gem_id16 = NNP_PON_DEFAULT_OMCC_GEM_ID;
	drv->pon.omcc_usch_qid9 = NNP_PON_DEFAULT_OMCC_USCH_QID;
	return 0;
}

void nnp_drv_shutdown(struct nnp_driver *drv)
{
	if (!drv)
		return;
	drv->fw_loaded = false;
	drv->pon.xgmac_58000_ready = false;
}

enum nnp_fw_image_kind nnp_drv_detect_fw_kind(const uint8_t *fw_buf,
						    size_t fw_len)
{
	size_t off_133 = (size_t)NNP_ZX279133_MAX_PC * 8U +
			 NNP_PART_B_BYTES_ZX279133;
	size_t off_132 = (size_t)NNP_ZX279132_MAX_PC * 8U +
			 NNP_PART_B_BYTES_ZX279132;

	if (!fw_buf || fw_len < 128U)
		return NNP_FW_KIND_UNKNOWN;

	if ((fw_len >= off_133 + 128U &&
	     drv_le32(fw_buf + off_133) == NNP_MANIFEST_MAGIC_LE) ||
	    (fw_len >= off_132 + 128U &&
	     drv_le32(fw_buf + off_132) == NNP_MANIFEST_MAGIC_LE))
		return NNP_FW_KIND_FUSED_V2;

	if ((fw_len >= off_133 + 64U &&
	     drv_le32(fw_buf + off_133) == NNP_V1_LEGACY_NNBM_MAGIC_LE) ||
	    (fw_len >= off_132 + 64U &&
	     drv_le32(fw_buf + off_132) == NNP_V1_LEGACY_NNBM_MAGIC_LE))
		return NNP_FW_KIND_LEGACY_V1_NNBM;

	return NNP_FW_KIND_UNKNOWN;
}

static int drv_commit_and_verify_eram_row(struct nnp_driver *drv,
					  uint32_t base_blk16,
					  uint32_t index,
					  const uint8_t row16[16])
{
	uint8_t rb16[16];
	int rc;

	if (drv->hw_ops.eram_write_row16) {
		rc = drv->hw_ops.eram_write_row16(drv->hw_ctx, base_blk16,
						  index, row16);
		if (rc != 0)
			return rc;
	}
	if (drv->hw_ops.eram_read_row16_rev) {
		memset(rb16, 0, sizeof(rb16));
		rc = drv->hw_ops.eram_read_row16_rev(drv->hw_ctx, base_blk16,
						     index, rb16);
		if (rc != 0)
			return rc;
		if (memcmp(rb16, row16, 16U) != 0)
			return -EIO;
	}
	return 0;
}

static int drv_commit_and_verify_sdt0_row(struct nnp_driver *drv,
					  uint8_t hw_port,
					  const uint8_t row16[16])
{
	return drv_commit_and_verify_eram_row(
		drv, drv->manifest.hdr.sdt0_eram_base_blk, hw_port, row16);
}

static int drv_stream_iram_and_spa(struct nnp_driver *drv,
				   const uint8_t *fw_buf,
				   uint16_t max_pc, bool is_132)
{
	size_t part_a_len = (size_t)max_pc * 8U;
	size_t part_b_len = is_132 ? NNP_PART_B_BYTES_ZX279132 :
				     NNP_PART_B_BYTES_ZX279133;
	const uint8_t *spa = fw_buf + part_a_len;
	size_t off = 0U;
	uint16_t pc, dup_idx = 0U, pf_idx = 0U, pt_idx = 0U;
	int rc;

	if (drv->hw_ops.iram_write64) {
		for (pc = 0U; pc < max_pc; ++pc) {
			uint64_t w = drv_le64(fw_buf + (size_t)pc * 8U);

			rc = drv->hw_ops.iram_write64(drv->hw_ctx, pc, w);
			if (rc != 0)
				return rc;
			drv->iram_writes_boot++;
		}
		if (drv->hw_ops.iram_flush) {
			rc = drv->hw_ops.iram_flush(drv->hw_ctx);
			if (rc != 0)
				return rc;
		}
	}

	/*
	 * CP-W1->W2-M2-02c Fix:
	 *   1. Container framing markers `SKIP (0xdddddddd)` and `VERSION (0xaaaaaaaa)`
	 *      MUST NEVER be forwarded to hardware SPA MMIO (`spa_write_entry` / `spa_write32`);
	 *   2. Exact per-table `0..63` (`DUP`/`PORT_FLOW`) and `0..511` (`PKT_TYPE`)
	 *      indices are passed to `spa_write_entry`.
	 */
	while (off + 8U <= part_b_len) {
		uint32_t tag = drv_le32(spa + off);
		uint32_t val = drv_le32(spa + off + 4U);
		uint16_t entry_idx = 0U;

		if (tag == NNP_SPA_TAG_SKIP) {
			off += 24U;
			continue;
		}
		if (tag == NNP_SPA_TAG_VERSION) {
			off += 16U;
			continue;
		}
		if (tag == NNP_SPA_TAG_DUP)
			entry_idx = dup_idx++;
		else if (tag == NNP_SPA_TAG_PORT_FLOW)
			entry_idx = pf_idx++;
		else if (tag == NNP_SPA_TAG_PKT_TYPE)
			entry_idx = pt_idx++;

		if (drv->hw_ops.spa_write_entry) {
			rc = drv->hw_ops.spa_write_entry(drv->hw_ctx, tag,
							 entry_idx, val);
			if (rc != 0)
				return rc;
		} else if (drv->hw_ops.spa_write32) {
			rc = drv->hw_ops.spa_write32(drv->hw_ctx, tag, val);
			if (rc != 0)
				return rc;
		}
		off += 8U;
	}
	return 0;
}

static int drv_bind_manifest_tables(struct nnp_driver *drv)
{
	uint16_t i;
	uint8_t port;
	uint8_t row16[16];
	int rc;

	rc = nnp_zcam5120_init_from_manifest(&drv->zcam_ledger,
						&drv->manifest);
	if (rc != 0)
		return rc;

	drv->sdts_bound_lo = 0ULL;
	drv->sdts_bound_hi = 0ULL;

	for (i = 0U; i < drv->manifest.table_count; ++i) {
		const struct nnp_logical_table_entry *te =
			&drv->manifest.tables[i];

		if (te->storage_type == NNP_STORAGE_SMMU0_ERAM) {
			if (drv->hw_ops.sdt_bind_eram) {
				rc = drv->hw_ops.sdt_bind_eram(
					drv->hw_ctx, te->hw_sdt_no,
					te->base_blk_or_cap, te->depth_entries,
					te->row_bytes);
				if (rc != 0)
					return rc;
			}
		} else if (te->storage_type == NNP_STORAGE_ZCAM_HASH) {
			if (drv->hw_ops.sdt_bind_zcam) {
				rc = drv->hw_ops.sdt_bind_zcam(
					drv->hw_ctx, te->hw_sdt_no,
					te->zcam_tid5, te->key_bytes,
					te->row_bytes);
				if (rc != 0)
					return rc;
			}
		} else if (te->storage_type == NNP_STORAGE_SE_PLCR) {
			if (drv->hw_ops.plcr_init_sdt26) {
				rc = drv->hw_ops.plcr_init_sdt26(
					drv->hw_ctx, te->base_blk_or_cap,
					te->depth_entries);
				if (rc != 0)
					return rc;
			}
		}
		drv_mark_sdt_bound(drv, te->hw_sdt_no);
	}

	memset(&drv->sdt0_mgr, 0, sizeof(drv->sdt0_mgr));
	for (port = 0U; port < drv->manifest.hdr.sdt0_eram_depth; ++port) {
		rc = nnp_sdt0_build_port_row(
			&drv->manifest, port,
			drv->manifest.hdr.default_enabled_feature_mask,
			0U, 0U, 0U, 1500U, 1U, row16);
		if (rc != 0)
			return rc;
		rc = drv_commit_and_verify_sdt0_row(drv, port, row16);
		if (rc != 0)
			return rc;
		nnp_sdt0_commit_shadow_row(
			&drv->sdt0_mgr, port,
			drv->manifest.hdr.default_enabled_feature_mask, row16);
	}
	return 0;
}

static void drv_fail_closed_hw_reload(struct nnp_driver *drv)
{
	drv->fw_loaded = false;
	drv->is_probe_mode = false;
	drv->pon.present_in_fw = false;
	drv->pon.xgmac_58000_ready = false;
	drv->sdts_bound_lo = 0ULL;
	drv->sdts_bound_hi = 0ULL;
	memset(&drv->manifest, 0, sizeof(drv->manifest));
}

void nnp_drv_set_probe_policy(struct nnp_driver *drv,
				 bool allow_probe_fw)
{
	if (drv)
		drv->forbid_probe_fw = !allow_probe_fw;
}

/*
 * CP-W1->W2-M9-01 Fix: Before live hot-reload overwrites `drv->manifest` &
 * software `zcam_ledger`, physically invalidate every occupied ZCAM cell and
 * dirty ERAM table row in silicon SRAM, reset all `*_installed` counters, and
 * scrub `drv->pon.uapi_flows[]` so zero zombie hardware entries survive!
 */
static void drv_scrub_active_hw_tables_on_reload(struct nnp_driver *drv,
						 bool next_has_pon)
{
	uint8_t zero32[32];
	uint32_t i;

	memset(zero32, 0, sizeof(zero32));
	if (drv->hw_ops.zcam_write_entry) {
		for (i = 0U; i < NNP_ZCAM_TOTAL_CELLS; ++i) {
			struct nnp_zcam5120_cell *c =
				&drv->zcam_ledger.cells[i];
			uint16_t bc;
			uint8_t zb, zc, za;

			if (!c->occupied)
				continue;
			bc = (uint16_t)(i / NNP_ZCAM_ADDRS);
			zb = (uint8_t)(bc / NNP_ZCAM_CELLS_PER_BLK);
			zc = (uint8_t)(bc % NNP_ZCAM_CELLS_PER_BLK);
			za = (uint8_t)(i % NNP_ZCAM_ADDRS);
			(void)drv->hw_ops.zcam_write_entry(
				drv->hw_ctx, c->owner_sdt_no, c->zcam_tid5,
				zb, zc, za, c->key_rw, c->key_bytes,
				zero32, c->row_bytes, false);
			c->occupied = 0U;
		}
	}
	if (drv->hw_ops.eram_write_row16) {
		const struct nnp_logical_table_entry *t7 =
			nnp_find_logical_table(&drv->manifest,
						  NNP_SDT7_DDOS_REASON_LOGICAL_ID);
		const struct nnp_logical_table_entry *t11 =
			nnp_find_logical_table(&drv->manifest,
						  NNP_SDT11_SQM_DSCP_LOGICAL_ID);
		const struct nnp_logical_table_entry *t15 =
			nnp_find_logical_table(&drv->manifest,
						  NNP_SDT15_FAKEIP_RSS_LOGICAL_ID);

		if (t7) {
			for (i = 0U; i < 256U && i < t7->depth_entries; ++i) {
				if ((drv->ddos_reason_dirty[i >> 3] &
				     (1U << (i & 7U))) != 0U)
					(void)drv->hw_ops.eram_write_row16(
						drv->hw_ctx, t7->base_blk_or_cap,
						i, zero32);
			}
		}
		if (t11) {
			for (i = 0U; i < 64U && i < t11->depth_entries; ++i) {
				if ((drv->sqm_dscp_dirty64 & (1ULL << i)) != 0ULL)
					(void)drv->hw_ops.eram_write_row16(
						drv->hw_ctx, t11->base_blk_or_cap,
						i, zero32);
			}
		}
		if (t15) {
			for (i = 0U; i < 64U && i < t15->depth_entries; ++i) {
				if ((drv->fakeip_rss_dirty64 & (1ULL << i)) != 0ULL)
					(void)drv->hw_ops.eram_write_row16(
						drv->hw_ctx, t15->base_blk_or_cap,
						i, zero32);
			}
		}
		{
			const struct nnp_logical_table_entry *t16 =
				nnp_find_logical_table(
					&drv->manifest,
					NNP_SDT16_TUN_DPORT_BITMAP_LOGICAL_ID);

			if (t16) {
				for (i = 0U; i < 2048U && i < t16->depth_entries; ++i) {
					if ((drv->tun_dport_dirty[i >> 6] &
					     (1ULL << (i & 63U))) != 0ULL)
						(void)drv->hw_ops.eram_write_row16(
							drv->hw_ctx,
							t16->base_blk_or_cap,
							i, zero32);
				}
			}
		}
	}
	if (drv->hw_ops.plcr_write_profile16 && drv->hw_ops.plcr_bind_meter) {
		const struct nnp_logical_table_entry *t26 =
			nnp_find_logical_table(&drv->manifest,
						  NNP_SDT26_SE_PLCR_LOGICAL_ID);

		if (t26) {
			for (i = 0U; i < NNP_PLCR_MAX_DEPTH; ++i) {
				if (drv->plcr_meter_pid_p1[i] != 0U)
					(void)drv->hw_ops.plcr_bind_meter(
						drv->hw_ctx, t26->base_blk_or_cap,
						(uint16_t)i, 0U, false);
			}
			if (drv->wan_dl_pipe_enabled &&
			    drv->plcr_meter_pid_p1[NNP_NNP_SQM_WAN_DL_PIPE_METER] == 0U)
				(void)drv->hw_ops.plcr_bind_meter(
					drv->hw_ctx, t26->base_blk_or_cap,
					NNP_NNP_SQM_WAN_DL_PIPE_METER, 0U, false);
			for (i = 0U; i < NNP_PLCR_PROFILE_SLOTS; ++i) {
				if (drv->plcr_shadow[i].active)
					(void)drv->hw_ops.plcr_write_profile16(
						drv->hw_ctx, t26->base_blk_or_cap,
						(uint8_t)i, zero32);
			}
		}
	} else if (drv->hw_ops.plcr_write_meter16) {
		const struct nnp_logical_table_entry *t26 =
			nnp_find_logical_table(&drv->manifest,
						  NNP_SDT26_SE_PLCR_LOGICAL_ID);

		if (t26) {
			for (i = 0U; i < NNP_PLCR_MAX_DEPTH; ++i) {
				if (drv->plcr_meter_pid_p1[i] != 0U)
					(void)drv->hw_ops.plcr_write_meter16(
						drv->hw_ctx, t26->base_blk_or_cap,
						(uint16_t)i, zero32);
			}
			if (drv->wan_dl_pipe_enabled &&
			    drv->plcr_meter_pid_p1[NNP_NNP_SQM_WAN_DL_PIPE_METER] == 0U)
				(void)drv->hw_ops.plcr_write_meter16(
					drv->hw_ctx, t26->base_blk_or_cap,
					NNP_NNP_SQM_WAN_DL_PIPE_METER, zero32);
		}
	}

	drv->sdt0_toggle_commits = 0U;
	drv->acl_rules_installed = 0U;
	drv->ddos_reasons_configured = 0U;
	drv->sqm_dscp_configured = 0U;
	drv->plcr_meters_configured = 0U;
	drv->l2_fdb_installed = 0U;
	drv->pppoe_sess_installed = 0U;
	drv->vxlan_teps_installed = 0U;
	drv->wiretap_rules_installed = 0U;
	drv->woe_stas_installed = 0U;
	drv->fakeip_rss_configured = 0U;
	drv->fttr_nodes_installed = 0U;
	drv->tun_dport_slices_configured = 0U;
	drv->fdb_lru_evictions = 0U;
	drv->wan_dl_pipe_enabled = false;
	memset(drv->ddos_reason_dirty, 0, sizeof(drv->ddos_reason_dirty));
	memset(drv->tun_dport_dirty, 0, sizeof(drv->tun_dport_dirty));
	memset(drv->plcr_shadow, 0, sizeof(drv->plcr_shadow));
	memset(drv->plcr_meter_pid_p1, 0, sizeof(drv->plcr_meter_pid_p1));
	drv->sqm_dscp_dirty64 = 0ULL;
	drv->fakeip_rss_dirty64 = 0ULL;
	drv->pon.omci_tx_cnt = 0U;
	drv->pon.eth_tx_cnt = 0U;
	/* FG-V2-W1-068: Preserve live OMCI `uapi_flows[]` across PON->PON A/B hot-reload! */
	if (!next_has_pon || !drv->pon.present_in_fw) {
		memset(drv->pon.uapi_flows, 0, sizeof(drv->pon.uapi_flows));
	}
	if (!next_has_pon) {
		drv->pon.netdev_features = 0ULL;
		drv->pon.serdes_los = false;
		drv->pon.serdes_cdr_locked = false;
	}
}

int nnp_drv_load_firmware(struct nnp_driver *drv,
			     const uint8_t *fw_buf, size_t fw_len,
			     bool verify_canonical_abi)
{
	const uint8_t *mf_ptr = NULL;
	size_t mf_len = 0U;
	uint8_t iram_spa_sha[32];
	enum nnp_fw_image_kind kind;
	bool is_132;
	int rc;

	if (!drv || !fw_buf)
		return -EINVAL;

	kind = nnp_drv_detect_fw_kind(fw_buf, fw_len);
	if (kind == NNP_FW_KIND_LEGACY_V1_NNBM)
		return -EAGAIN;

	/*
	 * CP-W1->W2-M4-03 & CP-W1->W2-M4-01d Fix (FG-045 Non-Destructive Staging):
	 *   Phase 1: Audit Part A/B + parse Part C + cross-verify `0x0305` IRAM
	 *   `0x0290 CBR13` gates strictly into `drv->staging_manifest`.
	 *   If ANY pre-flight check fails, active `drv->manifest`, `drv->fw_loaded`,
	 *   and hardware `zcam_sdts` remain 100% untouched!
	 */
	rc = nnp_audit_and_locate_manifest(fw_buf, fw_len,
					      drv->expected_chip_id,
					      &mf_ptr, &mf_len, iram_spa_sha);
	if (rc != 0)
		return rc;

	memset(&drv->staging_manifest, 0, sizeof(drv->staging_manifest));
	rc = nnp_parse_pipeline_manifest(mf_ptr, mf_len,
					    drv->expected_chip_id,
					    iram_spa_sha,
					    verify_canonical_abi,
					    &drv->staging_manifest);
	if (rc != 0)
		return rc;

	/* CP-W1->W2-M7-02 Fix: Production policy guard against forged `IS_PROBE_FW` */
	if (drv->forbid_probe_fw &&
	    (drv->staging_manifest.hdr.flags & NNP_MF_FLAG_IS_PROBE_FW) != 0U)
		return -EPERM;

	rc = nnp_verify_feature_gates_in_iram(fw_buf, fw_len,
						 &drv->staging_manifest);
	if (rc != 0)
		return rc;

	/*
	 * Phase 2: Pre-flight passed -> scrub active hardware ZCAM/ERAM rows
	 * BEFORE `pre_hw_reload` resets kmod SDT bindings (`CP-W1->W2-M9-01`),
	 * then disarm `fw_loaded` and stream new IRAM + SPA!
	 */
	drv_scrub_active_hw_tables_on_reload(
		drv,
		(drv->staging_manifest.hdr.flags &
		 NNP_MF_FLAG_HAS_PON) != 0U);

	if (drv->hw_ops.pre_hw_reload)
		drv->hw_ops.pre_hw_reload(drv->hw_ctx);

	drv->fw_loaded = false;
	drv->pon.present_in_fw = false;
	drv->pon.xgmac_58000_ready = false;
	drv->sdts_bound_lo = 0ULL;
	drv->sdts_bound_hi = 0ULL;
	drv->manifest = drv->staging_manifest;

	is_132 = (drv->manifest.hdr.chip_id == NNP_CHIP_ZX279132);
	drv->iram_writes_boot = 0U;
	drv->iram_writes_runtime = 0U;
	memset(drv->fakeip_rss_shadow, 0, sizeof(drv->fakeip_rss_shadow));
	memset(drv->tun_dport_shadow, 0, sizeof(drv->tun_dport_shadow));

	rc = drv_stream_iram_and_spa(drv, fw_buf, drv->manifest.hdr.max_pc,
				     is_132);
	if (rc != 0) {
		drv_fail_closed_hw_reload(drv);
		return rc;
	}

	rc = drv_bind_manifest_tables(drv);
	if (rc != 0) {
		drv_fail_closed_hw_reload(drv);
		return rc;
	}

	drv->is_probe_mode =
		((drv->manifest.hdr.flags & NNP_MF_FLAG_IS_PROBE_FW) != 0U);
	drv->pon.present_in_fw =
		((drv->manifest.hdr.flags & NNP_MF_FLAG_HAS_PON) != 0U);
	drv->netdev.lan_features = nnp_sanitize_netdev_features(
		&drv->manifest,
		NNP_NETIF_F_IP_CSUM | NNP_NETIF_F_IPV6_CSUM |
		NNP_NETIF_F_HW_CSUM | NNP_NETIF_F_RXCSUM);
	drv->pon.netdev_features = drv->pon.present_in_fw ?
		(drv->netdev.lan_features | NNP_NETIF_F_HW_TC) : 0ULL;
	drv->fw_loaded = true;
	return 0;
}

static bool drv_str_eq(const char *a, const char *b)
{
	while (*a && *b) {
		if (*a != *b)
			return false;
		a++;
		b++;
	}
	return (*a == '\0' && *b == '\0');
}

int nnp_feat_from_name(const char *name, uint32_t *out_feat_bit)
{
	static const struct {
		const char *name;
		uint32_t    bit;
	} map[12] = {
		{ "ingress-parse", NNP_FEAT_INGRESS_PARSE },
		{ "pppoe",         NNP_FEAT_PPPOE },
		{ "vlan",          NNP_FEAT_VLAN },
		{ "nat-v4",        NNP_FEAT_NAT_V4 },
		{ "nat-v6",        NNP_FEAT_NAT_V6 },
		{ "pon-egress",    NNP_FEAT_PON_EGRESS },
		{ "ddos-acl",      NNP_FEAT_DDOS_ACL },
		{ "sqm",           NNP_FEAT_SQM },
		{ "vxlan",         NNP_FEAT_VXLAN },
		{ "tun-fakeip",    NNP_FEAT_TUN_FAKEIP },
		{ "woe",           NNP_FEAT_WOE },
		{ "wiretap",       NNP_FEAT_WIRETAP },
	};
	unsigned int i;

	if (!name || !out_feat_bit)
		return -EINVAL;
	for (i = 0U; i < 12U; ++i) {
		if (drv_str_eq(name, map[i].name)) {
			*out_feat_bit = map[i].bit;
			return 0;
		}
	}
	return -ENOENT;
}

const char *nnp_feat_to_name(uint32_t single_feat_bit)
{
	switch (single_feat_bit) {
	case NNP_FEAT_INGRESS_PARSE: return "ingress-parse";
	case NNP_FEAT_PPPOE:         return "pppoe";
	case NNP_FEAT_VLAN:          return "vlan";
	case NNP_FEAT_NAT_V4:        return "nat-v4";
	case NNP_FEAT_NAT_V6:        return "nat-v6";
	case NNP_FEAT_PON_EGRESS:    return "pon-egress";
	case NNP_FEAT_DDOS_ACL:      return "ddos-acl";
	case NNP_FEAT_SQM:           return "sqm";
	case NNP_FEAT_VXLAN:         return "vxlan";
	case NNP_FEAT_TUN_FAKEIP:    return "tun-fakeip";
	case NNP_FEAT_WOE:           return "woe";
	case NNP_FEAT_WIRETAP:       return "wiretap";
	default:                        return "unknown";
	}
}

static void drv_rollback_sdt0_ports(struct nnp_driver *drv,
				    uint64_t committed_bmap, int failed_port)
{
	uint8_t rb_row16[16];
	uint32_t base = drv->manifest.hdr.sdt0_eram_base_blk;
	int k;

	if (failed_port >= 0 && failed_port < (int)NNP_SDT0_MAX_PORTS &&
	    drv->hw_ops.eram_write_row16) {
		(void)drv->hw_ops.eram_write_row16(
			drv->hw_ctx, base, (uint32_t)failed_port,
			drv->sdt0_mgr.rows[failed_port]);
	}

	for (k = failed_port - 1; k >= 0; --k) {
		uint32_t saved_mask, w0;

		if ((committed_bmap & (1ULL << (unsigned int)k)) == 0ULL)
			continue;
		saved_mask = drv->sdt0_mgr.tx_saved_feat_mask[k];
		memcpy(rb_row16, drv->sdt0_mgr.rows[k], 16U);
		w0 = 0x80000000U | (((uint32_t)k & 0x3fU) << 24) |
		     (saved_mask & 0x00ffffffU);
		drv_put_le32(&rb_row16[0], w0);
		if (drv->hw_ops.eram_write_row16) {
			(void)drv->hw_ops.eram_write_row16(
				drv->hw_ctx, base, (uint32_t)k, rb_row16);
		}
		nnp_sdt0_commit_shadow_row(&drv->sdt0_mgr, (uint8_t)k,
					      saved_mask, rb_row16);
		if (drv->sdt0_toggle_commits > 0U)
			drv->sdt0_toggle_commits--;
	}
}

int nnp_drv_set_feature_ports(struct nnp_driver *drv,
				 uint64_t port_bitmap64,
				 uint32_t feat_bits, bool enable)
{
	uint8_t row16[16];
	uint64_t committed_bmap = 0ULL;
	uint32_t new_mask = 0U;
	uint8_t p;
	int rc;

	if (!drv || !drv->fw_loaded || port_bitmap64 == 0ULL || feat_bits == 0U)
		return -EINVAL;

	/*
	 * CP-W1->W2-M2-01 Fix (Phase 1 — Pure Dry-Run Pre-Validation):
	 * Verify EVERY port in `port_bitmap64` is `< sdt0_eram_depth` and
	 * satisfies `0x0302` dependencies BEFORE touching ANY low-port SMMU0
	 * hardware row or software shadow!
	 */
	for (p = 0U; p < 64U; ++p) {
		if ((port_bitmap64 & (1ULL << p)) == 0ULL)
			continue;
		if ((uint32_t)p >= drv->manifest.hdr.sdt0_eram_depth)
			return -ERANGE;
		rc = nnp_sdt0_preview_toggle_rmw(&drv->sdt0_mgr,
						    &drv->manifest, p,
						    feat_bits, enable,
						    &new_mask, row16);
		if (rc != 0)
			return rc;
	}

	/*
	 * CP-W1->W2-M2-01 Fix (Phase 2 — Transactional Commit + Reverse Rollback):
	 * Mutate `drv->sdt0_mgr` ONLY AFTER `drv_commit_and_verify_sdt0_row == 0`.
	 * If a port hits `-EIO`, leave its shadow untouched and reverse-rollback
	 * all previously committed ports!
	 */
	for (p = 0U; p < 64U; ++p) {
		if ((port_bitmap64 & (1ULL << p)) == 0ULL)
			continue;
		drv->sdt0_mgr.tx_saved_feat_mask[p] =
			drv->sdt0_mgr.active_feat_mask[p];
		rc = nnp_sdt0_preview_toggle_rmw(&drv->sdt0_mgr,
						    &drv->manifest, p,
						    feat_bits, enable,
						    &new_mask, row16);
		if (rc != 0) {
			drv_rollback_sdt0_ports(drv, committed_bmap, (int)p);
			return rc;
		}
		rc = drv_commit_and_verify_sdt0_row(drv, p, row16);
		if (rc != 0) {
			drv_rollback_sdt0_ports(drv, committed_bmap, (int)p);
			return rc;
		}
		nnp_sdt0_commit_shadow_row(&drv->sdt0_mgr, p, new_mask,
					      row16);
		committed_bmap |= (1ULL << p);
		drv->sdt0_toggle_commits++;
	}
	return 0;
}

int nnp_drv_configure_port_attrs(struct nnp_driver *drv, uint8_t hw_port,
				    uint16_t default_vid12, bool nat66_mode,
				    uint32_t default_policer_id,
				    uint16_t port_mtu16)
{
	uint8_t row16[16];
	uint16_t flags16, epoch16;
	uint32_t cur_mask;
	int rc;

	if (!drv || !drv->fw_loaded || hw_port >= NNP_SDT0_MAX_PORTS ||
	    (uint32_t)hw_port >= drv->manifest.hdr.sdt0_eram_depth ||
	    !drv->sdt0_mgr.seeded[hw_port])
		return -EINVAL;

	cur_mask = drv->sdt0_mgr.active_feat_mask[hw_port];
	flags16 = drv_le16(&drv->sdt0_mgr.rows[hw_port][6]);
	if (nat66_mode)
		flags16 |= NNP_SDT0_W1_FLAG_NAT66_MODE;
	else
		flags16 &= (uint16_t)(~NNP_SDT0_W1_FLAG_NAT66_MODE);
	epoch16 = (uint16_t)(drv_le16(&drv->sdt0_mgr.rows[hw_port][14]) + 1U);

	/* Preserve `word2[19:16]` (`roam_gen4`), `word2[23:22]` (`woe_chip_mode2`), `word2[25:24]` (`xlate_en`), & `word2[30:26]` (`tnl_rss/l2_bridge/non_ip_deny/comp_lan_0703/strict_untagged`) */
	{
		const uint32_t preserve_w2 = NNP_NNP_SDT0_W2_ROAM_GEN4_MASK |
					     NNP_XLATE_SDT0_W2_FTTR_PHYS_PORT_MASK |
					     NNP_XLATE_SDT0_W2_FTTR_COMPANION_0702 |
					     (0x3U << 22) |
					     NNP_XLATE_SDT0_W2_XLATE_MASK |
					     NNP_XLATE_SDT0_W2_TNL_RSS_EN |
					     NNP_XLATE_SDT0_W2_L2_BRIDGE_EN |
					     NNP_XLATE_SDT0_W2_L2_NON_IP_DENY |
					     NNP_XLATE_SDT0_W2_COMP_LAN_0703 |
					     NNP_FW_BF_SDT0_W2_L2_STRICT_UNTAGGED_MASK;
		uint32_t old_w2 = drv_le32(&drv->sdt0_mgr.rows[hw_port][8]);
		uint32_t eff_w2 = (old_w2 & preserve_w2) |
				  (default_policer_id & ~preserve_w2);

		rc = nnp_sdt0_build_port_row(&drv->manifest, hw_port, cur_mask,
						default_vid12, flags16,
						eff_w2, port_mtu16,
						epoch16, row16);
	}
	if (rc != 0)
		return rc;
	rc = drv_commit_and_verify_sdt0_row(drv, hw_port, row16);
	if (rc != 0) {
		if (drv->hw_ops.eram_write_row16) {
			(void)drv->hw_ops.eram_write_row16(
				drv->hw_ctx,
				drv->manifest.hdr.sdt0_eram_base_blk,
				hw_port, drv->sdt0_mgr.rows[hw_port]);
		}
		return rc;
	}
	nnp_sdt0_commit_shadow_row(&drv->sdt0_mgr, hw_port, cur_mask, row16);
	return 0;
}

int nnp_drv_set_port_w1_flag(struct nnp_driver *drv, uint8_t hw_port,
				uint16_t flag_bit, bool enable)
{
	uint8_t row16[16];
	uint16_t default_vid12, flags16, new_flags16, port_mtu16, epoch16;
	uint32_t cur_mask, default_policer_id;
	int rc;

	if (!drv || !drv->fw_loaded || hw_port >= NNP_SDT0_MAX_PORTS ||
	    (uint32_t)hw_port >= drv->manifest.hdr.sdt0_eram_depth ||
	    !drv->sdt0_mgr.seeded[hw_port])
		return -EINVAL;

	flags16 = drv_le16(&drv->sdt0_mgr.rows[hw_port][6]);
	new_flags16 = enable ? (uint16_t)(flags16 | flag_bit) :
			       (uint16_t)(flags16 & (uint16_t)(~flag_bit));
	if (new_flags16 == flags16)
		return 0;

	cur_mask = drv->sdt0_mgr.active_feat_mask[hw_port];
	default_vid12 = drv_le16(&drv->sdt0_mgr.rows[hw_port][4]);
	default_policer_id = drv_le32(&drv->sdt0_mgr.rows[hw_port][8]);
	port_mtu16 = drv_le16(&drv->sdt0_mgr.rows[hw_port][12]);
	epoch16 = (uint16_t)(drv_le16(&drv->sdt0_mgr.rows[hw_port][14]) + 1U);

	rc = nnp_sdt0_build_port_row(&drv->manifest, hw_port, cur_mask,
					default_vid12, new_flags16,
					default_policer_id, port_mtu16,
					epoch16, row16);
	if (rc != 0)
		return rc;
	rc = drv_commit_and_verify_sdt0_row(drv, hw_port, row16);
	if (rc != 0) {
		if (drv->hw_ops.eram_write_row16) {
			(void)drv->hw_ops.eram_write_row16(
				drv->hw_ctx,
				drv->manifest.hdr.sdt0_eram_base_blk,
				hw_port, drv->sdt0_mgr.rows[hw_port]);
		}
		return rc;
	}
	nnp_sdt0_commit_shadow_row(&drv->sdt0_mgr, hw_port, cur_mask, row16);
	return 0;
}

int nnp_drv_set_port_woe_chip_mode(struct nnp_driver *drv, uint8_t hw_port,
				      uint8_t chip_mode2)
{
	uint8_t row16[16];
	uint16_t default_vid12, flags16, port_mtu16, epoch16;
	uint32_t cur_mask, old_w2, new_w2;
	int rc;

	if (!drv || !drv->fw_loaded || hw_port >= NNP_SDT0_MAX_PORTS ||
	    (uint32_t)hw_port >= drv->manifest.hdr.sdt0_eram_depth ||
	    !drv->sdt0_mgr.seeded[hw_port] || chip_mode2 > 3U)
		return -EINVAL;

	old_w2 = drv_le32(&drv->sdt0_mgr.rows[hw_port][8]);
	new_w2 = (old_w2 & ~(0x3U << 22)) | (((uint32_t)chip_mode2 & 0x3U) << 22);
	if (new_w2 == old_w2)
		return 0;

	cur_mask = drv->sdt0_mgr.active_feat_mask[hw_port];
	default_vid12 = drv_le16(&drv->sdt0_mgr.rows[hw_port][4]);
	flags16 = drv_le16(&drv->sdt0_mgr.rows[hw_port][6]);
	port_mtu16 = drv_le16(&drv->sdt0_mgr.rows[hw_port][12]);
	epoch16 = (uint16_t)(drv_le16(&drv->sdt0_mgr.rows[hw_port][14]) + 1U);

	rc = nnp_sdt0_build_port_row(&drv->manifest, hw_port, cur_mask,
					default_vid12, flags16,
					new_w2, port_mtu16,
					epoch16, row16);
	if (rc != 0)
		return rc;
	rc = drv_commit_and_verify_sdt0_row(drv, hw_port, row16);
	if (rc != 0) {
		if (drv->hw_ops.eram_write_row16) {
			(void)drv->hw_ops.eram_write_row16(
				drv->hw_ctx,
				drv->manifest.hdr.sdt0_eram_base_blk,
				hw_port, drv->sdt0_mgr.rows[hw_port]);
		}
		return rc;
	}
	nnp_sdt0_commit_shadow_row(&drv->sdt0_mgr, hw_port, cur_mask, row16);
	return 0;
}

static int drv_sdt0_update_port(struct nnp_driver *drv, uint8_t hw_port,
				uint32_t clear_mask, uint32_t set_mask,
				const uint16_t *vid, bool force)
{
	uint8_t row16[16];
	uint16_t old_vid, default_vid12, flags16, port_mtu16, epoch16;
	uint32_t cur_mask, old_w2, new_w2;
	int rc;

	if (!drv || !drv->fw_loaded || hw_port >= NNP_SDT0_MAX_PORTS ||
	    (uint32_t)hw_port >= drv->manifest.hdr.sdt0_eram_depth ||
	    !drv->sdt0_mgr.seeded[hw_port] || (vid && *vid >= 0x0fffU))
		return -EINVAL;
	if (!nnp_fw_manifest_ver_is_abi24(drv->manifest.hdr.abi_major,
					  drv->manifest.hdr.abi_minor))
		return -EOPNOTSUPP;

	old_w2 = drv_le32(&drv->sdt0_mgr.rows[hw_port][8]);
	new_w2 = (old_w2 & ~clear_mask) | set_mask;
	old_vid = drv_le16(&drv->sdt0_mgr.rows[hw_port][4]);
	default_vid12 = vid ? *vid : old_vid;
	if (!force && new_w2 == old_w2 && old_vid == default_vid12)
		return 0;

	cur_mask = drv->sdt0_mgr.active_feat_mask[hw_port];
	flags16 = drv_le16(&drv->sdt0_mgr.rows[hw_port][6]);
	port_mtu16 = drv_le16(&drv->sdt0_mgr.rows[hw_port][12]);
	epoch16 = (uint16_t)(drv_le16(&drv->sdt0_mgr.rows[hw_port][14]) + 1U);

	rc = nnp_sdt0_build_port_row(&drv->manifest, hw_port, cur_mask,
				     default_vid12, flags16,
				     new_w2, port_mtu16,
				     epoch16, row16);
	if (rc != 0)
		return rc;
	rc = drv_commit_and_verify_sdt0_row(drv, hw_port, row16);
	if (rc != 0) {
		/* Do not re-enable the old bridge on a failed recovery write. */
		if (!force && drv->hw_ops.eram_write_row16) {
			(void)drv->hw_ops.eram_write_row16(
				drv->hw_ctx,
				drv->manifest.hdr.sdt0_eram_base_blk,
				hw_port, drv->sdt0_mgr.rows[hw_port]);
		}
		return rc;
	}
	nnp_sdt0_commit_shadow_row(&drv->sdt0_mgr, hw_port, cur_mask, row16);
	drv->sdt0_toggle_commits++;
	return 0;
}

static int drv_sdt0_update_w2_bits(struct nnp_driver *drv, uint8_t hw_port,
				   uint32_t clear_mask, uint32_t set_mask)
{
	return drv_sdt0_update_port(drv, hw_port, clear_mask, set_mask,
				    NULL, false);
}

int nnp_drv_set_port_xlate_enable(struct nnp_driver *drv, uint8_t hw_port,
				     bool xlate46_en, bool xlate64_en)
{
	uint32_t set_m = nnp_fw_pack_sdt0_w2_xlate46_en(xlate46_en ? 1U : 0U) |
			 nnp_fw_pack_sdt0_w2_xlate64_en(xlate64_en ? 1U : 0U);

	return drv_sdt0_update_w2_bits(drv, hw_port,
				       NNP_XLATE_SDT0_W2_XLATE_MASK, set_m);
}

int nnp_drv_set_port_l2_bridge_enable(struct nnp_driver *drv, uint8_t hw_port,
				      bool enable)
{
	uint32_t mask = NNP_FW_BF_SDT0_W2_L2_BRIDGE_EN_MASK |
			NNP_FW_BF_SDT0_W2_L2_NON_IP_DENY_MASK;
	uint32_t set_m = enable ? nnp_fw_pack_sdt0_w2_l2_bridge_en(1U) :
				  nnp_fw_pack_sdt0_w2_l2_non_ip_deny(1U);

	return drv_sdt0_update_w2_bits(drv, hw_port, mask, set_m);
}

int nnp_drv_set_port_default_vid(struct nnp_driver *drv, uint8_t hw_port,
				 uint16_t default_vid12)
{
	return drv_sdt0_update_port(drv, hw_port, 0U, 0U,
				    &default_vid12, false);
}

int nnp_drv_set_port_l2_config_ex(struct nnp_driver *drv, uint8_t hw_port,
				  bool enable, bool comp_lan_0703,
				  bool strict_untagged,
				  uint16_t default_vid12, bool force)
{
	uint32_t mask = NNP_FW_BF_SDT0_W2_L2_BRIDGE_EN_MASK |
			NNP_FW_BF_SDT0_W2_L2_NON_IP_DENY_MASK |
			NNP_FW_BF_SDT0_W2_COMP_LAN_0703_MASK |
			NNP_FW_BF_SDT0_W2_L2_STRICT_UNTAGGED_MASK;
	uint32_t set_m = enable ? nnp_fw_pack_sdt0_w2_l2_bridge_en(1U) :
				  nnp_fw_pack_sdt0_w2_l2_non_ip_deny(1U);

	if (enable && comp_lan_0703)
		set_m |= nnp_fw_pack_sdt0_w2_comp_lan_0703(1U);
	if (enable && strict_untagged)
		set_m |= nnp_fw_pack_sdt0_w2_l2_strict_untagged(1U);
	return drv_sdt0_update_port(drv, hw_port, mask, set_m,
				    &default_vid12, force);
}

int nnp_drv_set_port_l2_config(struct nnp_driver *drv, uint8_t hw_port,
			       bool enable, bool comp_lan_0703,
			       uint16_t default_vid12, bool force)
{
	return nnp_drv_set_port_l2_config_ex(drv, hw_port, enable,
					     comp_lan_0703, false,
					     default_vid12, force);
}

int nnp_drv_set_port_comp_lan_0703_enable(struct nnp_driver *drv,
					  uint8_t hw_port, bool enable)
{
	return drv_sdt0_update_w2_bits(
		drv, hw_port, NNP_FW_BF_SDT0_W2_COMP_LAN_0703_MASK,
		nnp_fw_pack_sdt0_w2_comp_lan_0703(enable ? 1U : 0U));
}

int nnp_drv_set_port_tnl_rss_enable(struct nnp_driver *drv, uint8_t hw_port,
				    bool enable)
{
	return drv_sdt0_update_w2_bits(drv, hw_port,
				       NNP_XLATE_SDT0_W2_TNL_RSS_EN,
				       enable ? NNP_XLATE_SDT0_W2_TNL_RSS_EN : 0U);
}

int nnp_drv_tnl_4in6_peer_set(struct nnp_driver *drv, uint8_t peer_id6,
			      const uint32_t outer_src6_be[4],
			      const uint32_t outer_dst6_be[4])
{
	const struct nnp_logical_table_entry *te;
	uint8_t row_src[16], row_dst[16];
	unsigned int i;
	int rc;

	if (!drv || !drv->fw_loaded || !outer_src6_be || !outer_dst6_be ||
	    peer_id6 >= 64U)
		return -EINVAL;
	te = nnp_find_logical_table(&drv->manifest,
				    NNP_SDT19_TNL_4IN6_PEER_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_SMMU0_ERAM)
		return -EOPNOTSUPP;
	if (!drv->hw_ops.eram_write_row16)
		return 0;

	for (i = 0U; i < 4U; ++i) {
		drv_put_le32(&row_src[i * 4U], outer_src6_be[i]);
		drv_put_le32(&row_dst[i * 4U], outer_dst6_be[i]);
	}
	rc = drv->hw_ops.eram_write_row16(drv->hw_ctx, te->base_blk_or_cap,
					  (uint32_t)peer_id6 * 2U, row_src);
	if (rc != 0)
		return rc;
	return drv->hw_ops.eram_write_row16(drv->hw_ctx, te->base_blk_or_cap,
					    (uint32_t)peer_id6 * 2U + 1U,
					    row_dst);
}

int nnp_drv_soe_tnl_set(struct nnp_driver *drv, uint16_t slot_idx9,
			uint8_t tnl_type3, uint8_t backend_id4,
			uint8_t rx_q4, uint8_t rss_mode4,
			uint8_t flags4, uint16_t tunnel_id12,
			uint32_t match_key_lo, uint32_t match_key_hi,
			uint32_t aux_meta)
{
	const struct nnp_logical_table_entry *te;
	uint8_t row[16];
	uint32_t w0;

	if (!drv || !drv->fw_loaded || slot_idx9 >= NNP_SDT23_SOE_TNL_DEPTH)
		return -EINVAL;
	te = nnp_find_logical_table(&drv->manifest,
				    NNP_SDT23_SOE_TNL_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_SMMU0_ERAM)
		return -EOPNOTSUPP;
	if (!drv->hw_ops.eram_write_row16)
		return 0;

	w0 = nnp_fw_encode_sdt23_w0(tnl_type3, backend_id4, rx_q4,
				    rss_mode4, flags4, tunnel_id12);
	drv_put_le32(&row[0], w0);
	drv_put_le32(&row[4], match_key_lo);
	drv_put_le32(&row[8], match_key_hi);
	drv_put_le32(&row[12], aux_meta);
	return drv_commit_and_verify_eram_row(drv, te->base_blk_or_cap,
					      slot_idx9, row);
}

int nnp_drv_soe_tnl_clear(struct nnp_driver *drv, uint16_t slot_idx9)
{
	const struct nnp_logical_table_entry *te;
	static const uint8_t zero16[16] = { 0 };

	if (!drv || !drv->fw_loaded || slot_idx9 >= NNP_SDT23_SOE_TNL_DEPTH)
		return -EINVAL;
	te = nnp_find_logical_table(&drv->manifest,
				    NNP_SDT23_SOE_TNL_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_SMMU0_ERAM)
		return -EOPNOTSUPP;
	if (!drv->hw_ops.eram_write_row16)
		return 0;

	return drv->hw_ops.eram_write_row16(drv->hw_ctx, te->base_blk_or_cap,
					    slot_idx9, zero16);
}

int nnp_drv_soe_tnl_flush_all(struct nnp_driver *drv)
{
	const struct nnp_logical_table_entry *te;
	static const uint8_t zero16[16] = { 0 };
	uint32_t i;
	int rc;

	if (!drv || !drv->fw_loaded)
		return -EINVAL;
	te = nnp_find_logical_table(&drv->manifest,
				    NNP_SDT23_SOE_TNL_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_SMMU0_ERAM)
		return -EOPNOTSUPP;
	if (!drv->hw_ops.eram_write_row16)
		return 0;

	for (i = 0U; i < te->depth_entries && i < NNP_SDT23_SOE_TNL_DEPTH; ++i) {
		rc = drv->hw_ops.eram_write_row16(drv->hw_ctx,
						  te->base_blk_or_cap,
						  i, zero16);
		if (rc != 0)
			return rc;
	}
	return 0;
}

static int drv_pack_sdt10_4in6_key(uint32_t sip_be, uint32_t dip_be,
				   uint16_t sport_be, uint16_t dport_be,
				   uint8_t proto, uint16_t ingress_vid12,
				   uint8_t out_key_rw16[16])
{
	struct nnp_sdt10_xlate46_flow_key k;
	uint8_t rw_tmp[48];
	int rc;

	if ((proto != 6U && proto != 17U) || ingress_vid12 >= 0x0fffU)
		return -EINVAL;
	memset(&k, 0, sizeof(k));
	drv_put_le32((uint8_t *)&k.src_ip_le, sip_be);
	drv_put_le32((uint8_t *)&k.dst_ip_le, dip_be);
	drv_put_le16((uint8_t *)&k.dport_le, dport_be);
	drv_put_le16((uint8_t *)&k.sport_le, sport_be);
	k.proto = proto;
	drv_put_le16((uint8_t *)&k.ingress_vid, ingress_vid12 & 0x0fffU);
	rc = nnp_zcam_pack_key_rw((const uint8_t *)&k, 16U, 32U, rw_tmp);
	if (rc != 0)
		return rc;
	memcpy(out_key_rw16, rw_tmp, 16U);
	return 0;
}

int nnp_compile_sdt10_tnl_4in6_encap(
	const struct nnp_tnl_4in6_encap_spec *spec,
	uint8_t out_key_rw16[16], uint8_t out_val32[32])
{
	uint32_t w0, w2, w5;
	int rc;

	if (!spec || !out_key_rw16 || !out_val32 || spec->peer_id6 >= 64U ||
	    spec->nh_idx9 == 0U || spec->nh_idx9 >= 512U)
		return -EINVAL;
	rc = drv_pack_sdt10_4in6_key(spec->sip_be, spec->dip_be,
				     spec->sport_be, spec->dport_be,
				     spec->proto, spec->ingress_vid12,
				     out_key_rw16);
	if (rc != 0)
		return rc;

	/* w0: BIT(30)=SW_VALID, BIT(29)=4IN6_ENCAP, BIT(28)=0 (distinct from NAT46) */
	w0 = NNP_FLOW_W0_SW_VALID |
	     NNP_FLOW_W0_4IN6_ENCAP |
	     (spec->wiretap_mirror ? NNP_FLOW_W0_WIRETAP_MIRROR : 0U) |
	     (((uint32_t)spec->nh_idx9 & 0x1ffU) << 14) |
	     (1U << 13) |
	     (spec->snat_en ? NNP_SDT10_4IN6_SNAT_FLAG : 0U) |
	     (((uint32_t)spec->egress_queue3 & 7U) << 8);
	w0 &= NNP_ZCAM_W0_HIT_SAFE_MASK;

	w2 = ((uint32_t)spec->ip_csum_delta16 & 0xffffU) |
	     (((uint32_t)spec->peer_id6 & 0x3fU) << 16);
	w5 = ((uint32_t)spec->new_sport_be & 0xffffU) |
	     (((uint32_t)spec->l4_csum_delta16 & 0xffffU) << 16);

	memset(out_val32, 0, 32U);
	drv_put_le32(&out_val32[0], w0);
	drv_put_le32(&out_val32[4], spec->snat_en ? spec->new_sip_be : 0U);
	drv_put_le32(&out_val32[8], w2);
	drv_put_le32(&out_val32[20], w5);
	drv_put_le32(&out_val32[24], spec->stat_slot);
	if (spec->policer_id != 0U)
		drv_put_le32(&out_val32[28],
			     ((uint32_t)spec->policer_id & 0x0fffU) << 18);
	return 0;
}

int nnp_drv_tnl_4in6_encap_upsert(struct nnp_driver *drv,
				  const struct nnp_tnl_4in6_encap_spec *spec)
{
	const struct nnp_logical_table_entry *te;
	uint8_t key_rw16[16];
	uint8_t val32[32];
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	te = nnp_find_logical_table(&drv->manifest,
				    NNP_SDT10_XLATE46_FLOW_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_ZCAM_HASH)
		return -EOPNOTSUPP;
	rc = nnp_compile_sdt10_tnl_4in6_encap(spec, key_rw16, val32);
	if (rc != 0)
		return rc;

	return nnp_zcam5120_upsert(&drv->zcam_ledger, te->hw_sdt_no,
				   key_rw16, 16U, val32, 32U, false,
				   drv->hw_ops.zcam_write_entry, drv->hw_ctx,
				   NULL);
}

int nnp_drv_tnl_4in6_encap_del(struct nnp_driver *drv,
			       uint32_t sip_be, uint32_t dip_be,
			       uint16_t sport_be, uint16_t dport_be,
			       uint8_t proto, uint16_t ingress_vid12)
{
	const struct nnp_logical_table_entry *te;
	uint8_t key_rw16[16];
	int rc;

	if (!drv || !drv->fw_loaded)
		return -EINVAL;
	te = nnp_find_logical_table(&drv->manifest,
				    NNP_SDT10_XLATE46_FLOW_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_ZCAM_HASH)
		return -EOPNOTSUPP;
	rc = drv_pack_sdt10_4in6_key(sip_be, dip_be, sport_be, dport_be,
				     proto, ingress_vid12, key_rw16);
	if (rc != 0)
		return rc;
	rc = nnp_zcam5120_delete(&drv->zcam_ledger, te->hw_sdt_no,
				 key_rw16, 16U,
				 drv->hw_ops.zcam_write_entry, drv->hw_ctx);
	return (rc == -ENOENT) ? 0 : rc;
}

/* ============================================================================
 * Interface 4A: `nnp_pon_ctx` Subsystem (FG-140 / FG-141 / FG-142)
 * ========================================================================== */
int nnp_pon_guard_xgmac_58000_access(struct nnp_driver *drv)
{
	if (!drv || !drv->pon.present_in_fw)
		return -ENODEV;
	if (!drv->pon.pon_clk_enabled ||
	    (drv->pon.top_rst_240000_mask & NNP_PON_TOP_RST_RELEASE) !=
	    NNP_PON_TOP_RST_RELEASE) {
		drv->pon.axi_guard_blocks++;
		return -EFAULT;
	}
	return 0;
}

int nnp_pon_bringup_hw(struct nnp_driver *drv)
{
	int rc;

	if (!drv || !drv->fw_loaded)
		return -EINVAL;
	if (!drv->pon.present_in_fw)
		return -ENODEV;

	if (drv->hw_ops.pon_clk_enable) {
		rc = drv->hw_ops.pon_clk_enable(drv->hw_ctx);
		if (rc != 0)
			return rc;
	}
	drv->pon.pon_clk_enabled = true;

	if (drv->hw_ops.pon_top_rst_release_240000) {
		rc = drv->hw_ops.pon_top_rst_release_240000(
			drv->hw_ctx, NNP_PON_TOP_RST_RELEASE);
		if (rc != 0)
			return rc;
	}
	drv->pon.top_rst_240000_mask |= NNP_PON_TOP_RST_RELEASE;

	rc = nnp_pon_guard_xgmac_58000_access(drv);
	if (rc != 0)
		return rc;
	if (drv->hw_ops.pon_xgmac_init_58000) {
		rc = drv->hw_ops.pon_xgmac_init_58000(drv->hw_ctx);
		if (rc != 0)
			return rc;
	}
	drv->pon.xgmac_58000_ready = true;
	return 0;
}

void nnp_pon_poll_serdes_0xe4(struct nnp_driver *drv, uint32_t reg_0xe4)
{
	if (!drv)
		return;
	drv->pon.serdes_los = ((reg_0xe4 & NNP_PON_SERDES_BIT_LOS) != 0U);
	drv->pon.serdes_cdr_locked =
		((reg_0xe4 & NNP_PON_SERDES_BIT_CDR) != 0U) &&
		!drv->pon.serdes_los;
}

int nnp_pon_set_omcc_channel(struct nnp_driver *drv,
				uint16_t omcc_gem_id16,
				uint16_t omcc_usch_qid9)
{
	if (!drv || !drv->pon.present_in_fw ||
	    omcc_gem_id16 == 0U || omcc_usch_qid9 > 0x01ffU)
		return -EINVAL;
	drv->pon.omcc_gem_id16 = omcc_gem_id16;
	drv->pon.omcc_usch_qid9 = omcc_usch_qid9;
	return 0;
}

int nnp_pon_upsert_uapi_flow(struct nnp_driver *drv, uint16_t outer_vid12,
				uint16_t gem_id16, uint16_t usch_qid9)
{
	unsigned int i, free_slot = NNP_PON_MAX_UAPI_FLOWS;

	if (!drv || !drv->pon.present_in_fw || outer_vid12 >= 0x0fffU ||
	    gem_id16 == 0U || usch_qid9 > 0x01ffU)
		return -EINVAL;

	for (i = 0U; i < NNP_PON_MAX_UAPI_FLOWS; ++i) {
		if (drv->pon.uapi_flows[i].valid &&
		    drv->pon.uapi_flows[i].outer_vid12 == outer_vid12) {
			drv->pon.uapi_flows[i].gem_id16 = gem_id16;
			drv->pon.uapi_flows[i].usch_qid9 = usch_qid9;
			return 0;
		}
		if (!drv->pon.uapi_flows[i].valid &&
		    free_slot == NNP_PON_MAX_UAPI_FLOWS)
			free_slot = i;
	}
	if (free_slot == NNP_PON_MAX_UAPI_FLOWS)
		return -ENOSPC;

	drv->pon.uapi_flows[free_slot].valid = 1U;
	drv->pon.uapi_flows[free_slot].outer_vid12 = outer_vid12;
	drv->pon.uapi_flows[free_slot].gem_id16 = gem_id16;
	drv->pon.uapi_flows[free_slot].usch_qid9 = usch_qid9;
	return 0;
}

int nnp_pon_lookup_gem_by_vlan(const struct nnp_driver *drv,
				  uint16_t outer_vid12, uint16_t *out_gem_id16,
				  uint16_t *out_usch_qid9)
{
	unsigned int i;
	int fallback = -1;

	if (!drv || !drv->pon.present_in_fw || !out_gem_id16 || !out_usch_qid9)
		return -EINVAL;

	for (i = 0U; i < NNP_PON_MAX_UAPI_FLOWS; ++i) {
		if (!drv->pon.uapi_flows[i].valid)
			continue;
		if (drv->pon.uapi_flows[i].outer_vid12 == outer_vid12) {
			*out_gem_id16 = drv->pon.uapi_flows[i].gem_id16;
			*out_usch_qid9 = drv->pon.uapi_flows[i].usch_qid9;
			return 0;
		}
		if (drv->pon.uapi_flows[i].outer_vid12 == 0U && fallback < 0)
			fallback = (int)i;
	}
	if (fallback >= 0) {
		*out_gem_id16 = drv->pon.uapi_flows[fallback].gem_id16;
		*out_usch_qid9 = drv->pon.uapi_flows[fallback].usch_qid9;
		return 0;
	}
	return -ENOENT;
}

int nnp_pon_prepare_cpu_tx(struct nnp_driver *drv,
			      uint8_t *bmu_frame, size_t bmu_cap,
			      uint16_t cur_l2_hdr_bytes, uint16_t l3_bytes,
			      bool is_omci_48b, uint16_t outer_vid12,
			      uint8_t *out_hw_meta20_port,
			      uint16_t *out_meta32_pkt_len,
			      uint16_t *out_gem_id16,
			      uint16_t *out_usch_qid9)
{
	int rc;

	if (!drv || !drv->fw_loaded || !out_gem_id16 || !out_usch_qid9)
		return -EINVAL;
	rc = nnp_pon_guard_xgmac_58000_access(drv);
	if (rc != 0)
		return rc;

	if (is_omci_48b) {
		rc = nnp_finalize_egress_frame(bmu_frame, bmu_cap,
						  cur_l2_hdr_bytes, l3_bytes,
						  false, 0U, 0U, 1500U, 6U,
						  true, out_hw_meta20_port,
						  out_meta32_pkt_len, NULL);
		if (rc == 0) {
			*out_gem_id16 = drv->pon.omcc_gem_id16;
			*out_usch_qid9 = drv->pon.omcc_usch_qid9;
			drv->pon.omci_tx_cnt++;
		}
		return rc;
	}

	rc = nnp_pon_lookup_gem_by_vlan(drv, outer_vid12,
					   out_gem_id16, out_usch_qid9);
	if (rc != 0)
		return rc;

	rc = nnp_finalize_egress_frame(bmu_frame, bmu_cap, cur_l2_hdr_bytes,
					  l3_bytes, false, 0U, 0U, 1500U, 6U,
					  false, out_hw_meta20_port,
					  out_meta32_pkt_len, NULL);
	if (rc == 0) {
		drv->pon.eth_tx_cnt++;
		drv->netdev.tx_packets++;
	}
	return rc;
}

/* ============================================================================
 * Interface 4B: `nnp_flow_offload` + M3 Dual-Stack / ACL / DDoS / SQM / PLCR
 * ========================================================================== */
static int drv_prepare_pon_nh_if_needed(const struct nnp_driver *drv,
					struct nnp_nh_spec *nh)
{
	uint16_t gem = 0U, qid9 = 0U;
	uint16_t vid12 = (uint16_t)(nh->outer_tci & 0x0fffU);
	int rc;

	if (!nh->pon_uplink && nh->dst_port6 != drv->pon_hw_port)
		return 0;
	if (!drv->pon.present_in_fw)
		return -ENODEV;
	nh->pon_uplink = 1U;
	if (nh->pon_gem_id == 0U && !nh->pon_llid0) {
		rc = nnp_pon_lookup_gem_by_vlan(drv, vid12, &gem, &qid9);
		if (rc != 0)
			return rc;
		nh->pon_gem_id = gem;
		nh->pon_qid9 = qid9;
	}
	return 0;
}

int nnp_drv_flow_add_v4(struct nnp_driver *drv, uint64_t cookie,
			   uint8_t in_port, bool has_in_pppoe,
			   const struct nnp_ipv4_flow_spec *flow_in,
			   const struct nnp_nh_spec *opt_nh_in)
{
	struct nnp_ipv4_flow_spec f;
	struct nnp_nh_spec nh;
	int rc;

	if (!drv || !drv->fw_loaded || !flow_in)
		return -EINVAL;
	if ((uint32_t)in_port >= drv->manifest.hdr.sdt0_eram_depth)
		return -ERANGE;
	if ((drv->manifest.hdr.supported_feature_mask & NNP_FEAT_NAT_V4) == 0U)
		return -EOPNOTSUPP;

	f = *flow_in;
	if (has_in_pppoe)
		f.ingress_vid = 0U;

	if (opt_nh_in) {
		nh = *opt_nh_in;
		rc = drv_prepare_pon_nh_if_needed(drv, &nh);
		if (rc != 0)
			return rc;
	}

	return nnp_flow_install_v4(&drv->zcam_ledger, cookie, in_port, &f,
				      opt_nh_in ? &nh : NULL,
				      drv->hw_ops.zcam_write_entry,
				      drv->hw_ctx);
}

int nnp_drv_flow_add_v6_exact40(
	struct nnp_driver *drv, uint64_t cookie, uint8_t in_port,
	bool has_in_pppoe, const struct nnp_ipv6_exact40_spec *flow_in,
	const struct nnp_nh_spec *opt_nh_in)
{
	struct nnp_ipv6_exact40_spec f;
	struct nnp_nh_spec nh;
	int rc;

	if (!drv || !drv->fw_loaded || !flow_in)
		return -EINVAL;
	if ((uint32_t)in_port >= drv->manifest.hdr.sdt0_eram_depth)
		return -ERANGE;
	if ((drv->manifest.hdr.supported_feature_mask & NNP_FEAT_NAT_V6) == 0U)
		return -EOPNOTSUPP;

	f = *flow_in;
	if (has_in_pppoe)
		f.ingress_vid = 0U;

	if (opt_nh_in) {
		nh = *opt_nh_in;
		rc = drv_prepare_pon_nh_if_needed(drv, &nh);
		if (rc != 0)
			return rc;
	}

	return nnp_flow_install_v6_exact40(&drv->zcam_ledger, cookie,
					      in_port, &f,
					      opt_nh_in ? &nh : NULL,
					      drv->hw_ops.zcam_write_entry,
					      drv->hw_ctx);
}

int nnp_drv_flow_add_v6_napt66(
	struct nnp_driver *drv, uint64_t cookie, uint8_t in_port,
	bool has_in_pppoe, const struct nnp_ipv6_napt66_spec *flow_in,
	const struct nnp_nh_spec *opt_nh_in)
{
	struct nnp_ipv6_napt66_spec f;
	struct nnp_nh_spec nh;
	int rc;

	if (!drv || !drv->fw_loaded || !flow_in)
		return -EINVAL;
	if ((uint32_t)in_port >= drv->manifest.hdr.sdt0_eram_depth)
		return -ERANGE;
	if ((drv->manifest.hdr.supported_feature_mask & NNP_FEAT_NAT_V6) == 0U)
		return -EOPNOTSUPP;

	f = *flow_in;
	if (has_in_pppoe)
		f.ingress_vid = 0U;

	if (opt_nh_in) {
		nh = *opt_nh_in;
		rc = drv_prepare_pon_nh_if_needed(drv, &nh);
		if (rc != 0)
			return rc;
	}

	return nnp_flow_install_v6_napt66(&drv->zcam_ledger, cookie,
					     in_port, &f,
					     opt_nh_in ? &nh : NULL,
					     drv->hw_ops.zcam_write_entry,
					     drv->hw_ctx);
}

int nnp_drv_flow_del(struct nnp_driver *drv, uint64_t cookie)
{
	if (!drv || !drv->fw_loaded)
		return -EINVAL;
	return nnp_flow_delete(&drv->zcam_ledger, cookie,
				  drv->hw_ops.zcam_write_entry, drv->hw_ctx);
}

int nnp_drv_flow_del_idempotent(struct nnp_driver *drv, uint64_t cookie)
{
	if (!drv || !drv->fw_loaded)
		return -EINVAL;
	return nnp_flow_delete_idempotent(&drv->zcam_ledger, cookie,
					     drv->hw_ops.zcam_write_entry,
					     drv->hw_ctx);
}

int nnp_drv_acl_upsert(struct nnp_driver *drv,
			  const struct nnp_acl_rule_spec *spec)
{
	const struct nnp_logical_table_entry *te;
	struct nnp_sdt14_acl_rule_val val_le;
	uint8_t key_rw16[16];
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	if ((uint32_t)spec->in_port6 >= drv->manifest.hdr.sdt0_eram_depth)
		return -ERANGE;
	if ((drv->manifest.hdr.supported_feature_mask &
	     NNP_FEAT_DDOS_ACL) == 0U)
		return -EOPNOTSUPP;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT14_ACL_RULE_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_ZCAM_HASH)
		return -EOPNOTSUPP;

	rc = nnp_compile_sdt14_acl(spec, key_rw16, &val_le);
	if (rc != 0)
		return rc;
	{
		uint8_t existing_val[32];
		bool existed = (nnp_zcam5120_lookup_sim(
			&drv->zcam_ledger, te->zcam_tid5,
			drv->zcam_ledger.sdt_cell_mask5[te->hw_sdt_no], key_rw16, 16U,
			existing_val, NULL) == 0);

		rc = nnp_zcam5120_upsert(&drv->zcam_ledger, te->hw_sdt_no,
					    key_rw16, 16U,
					    (const uint8_t *)&val_le,
					    16U, false,
					    drv->hw_ops.zcam_write_entry,
					    drv->hw_ctx, NULL);
		if (rc == 0 && !existed)
			drv->acl_rules_installed++;
	}
	return rc;
}

int nnp_drv_acl_del(struct nnp_driver *drv,
		       const struct nnp_acl_rule_spec *spec)
{
	const struct nnp_logical_table_entry *te;
	struct nnp_sdt14_acl_rule_val dummy_val;
	uint8_t key_rw16[16];
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT14_ACL_RULE_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_ZCAM_HASH)
		return -EOPNOTSUPP;

	rc = nnp_compile_sdt14_acl(spec, key_rw16, &dummy_val);
	if (rc != 0)
		return rc;
	rc = nnp_zcam5120_delete(&drv->zcam_ledger, te->hw_sdt_no,
				    key_rw16, 16U, drv->hw_ops.zcam_write_entry,
				    drv->hw_ctx);
	if (rc == 0 && drv->acl_rules_installed > 0U)
		drv->acl_rules_installed--;
	return rc;
}

int nnp_drv_ddos_reason_set(struct nnp_driver *drv,
			       const struct nnp_ddos_reason_spec *spec)
{
	const struct nnp_logical_table_entry *te;
	uint8_t row16[16];
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	if ((drv->manifest.hdr.supported_feature_mask &
	     NNP_FEAT_DDOS_ACL) == 0U)
		return -EOPNOTSUPP;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT7_DDOS_REASON_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_SMMU0_ERAM)
		return -EOPNOTSUPP;
	if ((uint32_t)spec->reason_code8 >= te->depth_entries)
		return -ERANGE;

	rc = nnp_compile_sdt7_ddos_reason(spec, row16);
	if (rc != 0)
		return rc;
	rc = drv_commit_and_verify_eram_row(drv, te->base_blk_or_cap,
					    spec->reason_code8, row16);
	if (rc == 0) {
		uint8_t idx = spec->reason_code8;

		if ((drv->ddos_reason_dirty[idx >> 3] & (1U << (idx & 7U))) == 0U) {
			drv->ddos_reason_dirty[idx >> 3] |= (uint8_t)(1U << (idx & 7U));
			drv->ddos_reasons_configured++;
		}
	}
	return rc;
}

int nnp_drv_sqm_dscp_set(struct nnp_driver *drv,
			    const struct nnp_sqm_dscp_spec *spec)
{
	const struct nnp_logical_table_entry *te;
	uint8_t row16[16];
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	if ((drv->manifest.hdr.supported_feature_mask & NNP_FEAT_SQM) == 0U)
		return -EOPNOTSUPP;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT11_SQM_DSCP_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_SMMU0_ERAM)
		return -EOPNOTSUPP;
	if ((uint32_t)spec->dscp6 >= te->depth_entries)
		return -ERANGE;

	rc = nnp_compile_sdt11_sqm_dscp(spec, row16);
	if (rc != 0)
		return rc;
	rc = drv_commit_and_verify_eram_row(drv, te->base_blk_or_cap,
					    spec->dscp6, row16);
	if (rc == 0 && (drv->sqm_dscp_dirty64 & (1ULL << spec->dscp6)) == 0ULL) {
		drv->sqm_dscp_dirty64 |= (1ULL << spec->dscp6);
		drv->sqm_dscp_configured++;
	}
	if (rc == 0) {
		uint8_t p;

		for (p = 0U; p < NNP_SDT0_MAX_PORTS &&
			     (uint32_t)p < drv->manifest.hdr.sdt0_eram_depth; ++p) {
			if (!drv->sdt0_mgr.seeded[p])
				continue;
			(void)nnp_drv_set_port_w1_flag(
				drv, p, NNP_SDT0_W1_FLAG_SQM_DSCP_EN, true);
		}
	}
	return rc;
}

int nnp_drv_plcr_meter_set(struct nnp_driver *drv, uint16_t meter_id12,
			      uint32_t cir_kbps, uint32_t cbs_bytes,
			      uint32_t pir_kbps, uint32_t pbs_bytes)
{
	const struct nnp_logical_table_entry *te;
	struct nnp_sdt26_se_plcr_val val_le;
	static const uint8_t zero16[16] = { 0 };
	uint64_t eff_hz;
	uint8_t old_p1, target_pid = 0U;
	bool is_disable, two_stage, need_prof_write = false;
	int rc;

	if (!drv || !drv->fw_loaded)
		return -EINVAL;
	if ((drv->manifest.hdr.supported_feature_mask &
	     (NNP_FEAT_SQM | NNP_FEAT_DDOS_ACL)) == 0U)
		return -EOPNOTSUPP;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT26_SE_PLCR_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_SE_PLCR)
		return -EOPNOTSUPP;
	if ((uint32_t)meter_id12 >= te->depth_entries ||
	    (uint32_t)meter_id12 >= NNP_PLCR_MAX_DEPTH)
		return -ERANGE;

	eff_hz = drv->plcr_clk_hz ? drv->plcr_clk_hz :
		 ((drv->expected_chip_id == NNP_CHIP_ZX279132) ?
		  NNP_PLCR_CLK_HZ_132 : NNP_PLCR_CLK_HZ);
	rc = nnp_compile_sdt26_plcr_hz(eff_hz, cir_kbps, cbs_bytes,
				       pir_kbps, pbs_bytes, &val_le);
	if (rc != 0)
		return rc;

	is_disable = (cir_kbps == 0U && cbs_bytes == 0U &&
		      pir_kbps == 0U && pbs_bytes == 0U);
	two_stage = (drv->hw_ops.plcr_write_profile16 != NULL &&
		     drv->hw_ops.plcr_bind_meter != NULL);
	old_p1 = drv->plcr_meter_pid_p1[meter_id12];

	if (is_disable) {
		if (two_stage) {
			rc = drv->hw_ops.plcr_bind_meter(
				drv->hw_ctx, te->base_blk_or_cap,
				meter_id12, 0U, false);
			if (rc != 0)
				return rc;
		} else if (drv->hw_ops.plcr_write_meter16) {
			rc = drv->hw_ops.plcr_write_meter16(
				drv->hw_ctx, te->base_blk_or_cap, meter_id12,
				(const uint8_t *)&val_le);
			if (rc != 0)
				return rc;
		}
		if (old_p1 != 0U) {
			uint8_t old_pid = (uint8_t)(old_p1 - 1U);

			drv->plcr_meter_pid_p1[meter_id12] = 0U;
			if (drv->plcr_meters_configured > 0U)
				drv->plcr_meters_configured--;
			if (drv->plcr_shadow[old_pid].refcnt > 0U)
				drv->plcr_shadow[old_pid].refcnt--;
			if (drv->plcr_shadow[old_pid].refcnt == 0U) {
				memset(&drv->plcr_shadow[old_pid], 0,
				       sizeof(drv->plcr_shadow[old_pid]));
				if (two_stage)
					(void)drv->hw_ops.plcr_write_profile16(
						drv->hw_ctx, te->base_blk_or_cap,
						old_pid, zero16);
			}
		}
		return 0;
	}

	if (two_stage) {
		uint32_t p;
		bool found = false;

		/* 1. Deduplicate against any active profile with identical rates */
		for (p = 0U; p < NNP_PLCR_PROFILE_SLOTS; ++p) {
			const struct nnp_plcr_meter_shadow *s =
				&drv->plcr_shadow[p];

			if (s->active && s->refcnt > 0U &&
			    s->cir_kbps == cir_kbps &&
			    s->cbs_bytes == cbs_bytes &&
			    s->pir_kbps == pir_kbps &&
			    s->pbs_bytes == pbs_bytes) {
				target_pid = (uint8_t)p;
				need_prof_write = false;
				found = true;
				break;
			}
		}
		/* 2. Else reuse own exclusive profile in-place */
		if (!found && old_p1 != 0U &&
		    drv->plcr_shadow[old_p1 - 1U].refcnt == 1U) {
			target_pid = (uint8_t)(old_p1 - 1U);
			need_prof_write = true;
			found = true;
		}
		/* 3. Else allocate free profile (prefer meter_id12 & 0x7f when free) */
		if (!found) {
			uint8_t pref = (uint8_t)(meter_id12 & 0x7fU);

			if (drv->plcr_shadow[pref].refcnt == 0U) {
				target_pid = pref;
				need_prof_write = true;
				found = true;
			} else {
				for (p = 0U; p < NNP_PLCR_PROFILE_SLOTS; ++p) {
					if (drv->plcr_shadow[p].refcnt == 0U) {
						target_pid = (uint8_t)p;
						need_prof_write = true;
						found = true;
						break;
					}
				}
			}
		}
		if (!found)
			return -ENOSPC;

		if (need_prof_write) {
			rc = drv->hw_ops.plcr_write_profile16(
				drv->hw_ctx, te->base_blk_or_cap,
				target_pid, (const uint8_t *)&val_le);
			if (rc != 0)
				return rc;
		}
		rc = drv->hw_ops.plcr_bind_meter(
			drv->hw_ctx, te->base_blk_or_cap,
			meter_id12, target_pid, true);
		if (rc != 0) {
			if (need_prof_write &&
			    drv->plcr_shadow[target_pid].refcnt == 0U)
				(void)drv->hw_ops.plcr_write_profile16(
					drv->hw_ctx, te->base_blk_or_cap,
					target_pid, zero16);
			return rc;
		}
	} else {
		target_pid = (uint8_t)(meter_id12 & 0x7fU);
		if (drv->hw_ops.plcr_write_meter16) {
			rc = drv->hw_ops.plcr_write_meter16(
				drv->hw_ctx, te->base_blk_or_cap, meter_id12,
				(const uint8_t *)&val_le);
			if (rc != 0)
				return rc;
		}
	}

	if (old_p1 == 0U) {
		drv->plcr_meters_configured++;
		drv->plcr_shadow[target_pid].refcnt++;
	} else {
		uint8_t old_pid = (uint8_t)(old_p1 - 1U);

		if (old_pid != target_pid) {
			drv->plcr_shadow[target_pid].refcnt++;
			if (drv->plcr_shadow[old_pid].refcnt > 0U)
				drv->plcr_shadow[old_pid].refcnt--;
			if (drv->plcr_shadow[old_pid].refcnt == 0U) {
				memset(&drv->plcr_shadow[old_pid], 0,
				       sizeof(drv->plcr_shadow[old_pid]));
				if (two_stage)
					(void)drv->hw_ops.plcr_write_profile16(
						drv->hw_ctx, te->base_blk_or_cap,
						old_pid, zero16);
			}
		}
	}
	drv->plcr_shadow[target_pid].active = 1U;
	drv->plcr_shadow[target_pid].pad0 = 0U;
	drv->plcr_shadow[target_pid].meter_id12 = meter_id12;
	drv->plcr_shadow[target_pid].pad1 = 0U;
	drv->plcr_shadow[target_pid].cir_kbps = cir_kbps;
	drv->plcr_shadow[target_pid].cbs_bytes = cbs_bytes;
	drv->plcr_shadow[target_pid].pir_kbps = pir_kbps;
	drv->plcr_shadow[target_pid].pbs_bytes = pbs_bytes;
	drv->plcr_meter_pid_p1[meter_id12] = (uint8_t)(target_pid + 1U);
	return 0;
}

int nnp_drv_set_plcr_clk_hz(struct nnp_driver *drv, uint64_t plcr_clk_hz)
{
	const struct nnp_logical_table_entry *te;
	bool two_stage;
	uint32_t pid;
	int rc;

	if (!drv || plcr_clk_hz < 1000000ULL)
		return -EINVAL;
	if (drv->plcr_clk_hz == plcr_clk_hz)
		return 0;
	drv->plcr_clk_hz = plcr_clk_hz;
	if (!drv->fw_loaded)
		return 0;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT26_SE_PLCR_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_SE_PLCR)
		return 0;
	two_stage = (drv->hw_ops.plcr_write_profile16 != NULL &&
		     drv->hw_ops.plcr_bind_meter != NULL);
	if (!two_stage && !drv->hw_ops.plcr_write_meter16)
		return 0;

	for (pid = 0U; pid < NNP_PLCR_PROFILE_SLOTS; ++pid) {
		const struct nnp_plcr_meter_shadow *s = &drv->plcr_shadow[pid];
		struct nnp_sdt26_se_plcr_val val_le;

		if (!s->active || s->refcnt == 0U)
			continue;
		rc = nnp_compile_sdt26_plcr_hz(plcr_clk_hz,
					       s->cir_kbps, s->cbs_bytes,
					       s->pir_kbps, s->pbs_bytes,
					       &val_le);
		if (rc != 0)
			return rc;
		if (two_stage)
			rc = drv->hw_ops.plcr_write_profile16(
				drv->hw_ctx, te->base_blk_or_cap,
				(uint8_t)pid, (const uint8_t *)&val_le);
		else
			rc = drv->hw_ops.plcr_write_meter16(
				drv->hw_ctx, te->base_blk_or_cap, s->meter_id12,
				(const uint8_t *)&val_le);
		if (rc != 0)
			return rc;
	}
	return 0;
}

/* ============================================================================
 * M4 Complete 15-Table Bindings (`SDT 1, 5, 6, 8, 12, 15`) & `<= 2` SE Twin
 * ========================================================================== */
int nnp_drv_l2_fdb_upsert(struct nnp_driver *drv,
			     const struct nnp_l2_fdb_spec *spec)
{
	const struct nnp_logical_table_entry *te;
	struct nnp_l2_fdb_spec eff_spec;
	struct nnp_sdt1_l2_fdb_val val_le;
	uint8_t key_rw8[8];
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	if ((drv->manifest.hdr.supported_feature_mask & NNP_FEAT_VLAN) == 0U)
		return -EOPNOTSUPP;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT1_L2_FDB_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_ZCAM_HASH)
		return -EOPNOTSUPP;

	/*
	 * Single source of truth for DED-05 bridge isolation: when the caller
	 * did not explicitly specify destination isolation, inherit `dst_port6`
	 * isolation state from `SDT 0` (`sdt0_mgr`) for both unicast FDB and
	 * `DED-07 mc2uc` rows.
	 */
	eff_spec = *spec;
	if (!eff_spec.dst_isolated && eff_spec.iso_group4 == 0U &&
	    eff_spec.dst_port6 < NNP_SDT0_MAX_PORTS &&
	    drv->sdt0_mgr.seeded[eff_spec.dst_port6]) {
		uint16_t dst_f =
			drv_le16(&drv->sdt0_mgr.rows[eff_spec.dst_port6][6]);

		eff_spec.dst_isolated =
			(dst_f & NNP_SDT0_W1_FLAG_PORT_ISOLATED) != 0U;
		eff_spec.iso_group4 = (uint8_t)(
			(dst_f & NNP_SDT0_W1_FLAG_ISO_GRP4_MASK) >>
			NNP_SDT0_W1_FLAG_ISO_GRP4_SHIFT);
	}

	rc = nnp_compile_sdt1_l2_fdb(&eff_spec, drv->zcam_ledger.now_epoch16,
					key_rw8, &val_le);
	if (rc != 0)
		return rc;
	{
		uint8_t existing_val[32];
		bool existed = (nnp_zcam5120_lookup_sim(
			&drv->zcam_ledger, te->zcam_tid5,
			drv->zcam_ledger.sdt_cell_mask5[te->hw_sdt_no], key_rw8, 8U,
			existing_val, NULL) == 0);

		rc = nnp_zcam5120_upsert(&drv->zcam_ledger, te->hw_sdt_no,
					    key_rw8, 8U,
					    (const uint8_t *)&val_le,
					    16U, false,
					    drv->hw_ops.zcam_write_entry,
					    drv->hw_ctx, NULL);
		if (rc == 0 && !existed)
			drv->l2_fdb_installed++;
	}
	return rc;
}

int nnp_drv_l2_fdb_del(struct nnp_driver *drv,
			  const struct nnp_l2_fdb_spec *spec)
{
	const struct nnp_logical_table_entry *te;
	struct nnp_l2_fdb_spec loc;
	struct nnp_sdt1_l2_fdb_val dummy_val;
	uint8_t key_rw8[8];
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT1_L2_FDB_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_ZCAM_HASH)
		return -EOPNOTSUPP;

	loc = *spec;
	if (loc.dst_port6 == 0U)
		loc.dst_port6 = 1U;
	rc = nnp_compile_sdt1_l2_fdb(&loc, 0U, key_rw8, &dummy_val);
	if (rc != 0)
		return rc;
	rc = nnp_zcam5120_delete(&drv->zcam_ledger, te->hw_sdt_no,
				    key_rw8, 8U, drv->hw_ops.zcam_write_entry,
				    drv->hw_ctx);
	if (rc == 0 && drv->l2_fdb_installed > 0U)
		drv->l2_fdb_installed--;
	return rc;
}

int nnp_drv_pppoe_sess_upsert(struct nnp_driver *drv,
				 const struct nnp_pppoe_sess_spec *spec)
{
	const struct nnp_logical_table_entry *te;
	struct nnp_sdt5_pppoe_sess_val val_le;
	uint8_t key_rw8[8];
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	if ((drv->manifest.hdr.supported_feature_mask & NNP_FEAT_PPPOE) == 0U)
		return -EOPNOTSUPP;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT5_PPPOE_SESS_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_ZCAM_HASH)
		return -EOPNOTSUPP;

	rc = nnp_compile_sdt5_pppoe_sess(spec, key_rw8, &val_le);
	if (rc != 0)
		return rc;
	{
		uint8_t existing_val[32];
		bool existed = (nnp_zcam5120_lookup_sim(
			&drv->zcam_ledger, te->zcam_tid5,
			drv->zcam_ledger.sdt_cell_mask5[te->hw_sdt_no], key_rw8, 8U,
			existing_val, NULL) == 0);

		rc = nnp_zcam5120_upsert(&drv->zcam_ledger, te->hw_sdt_no,
					    key_rw8, 8U,
					    (const uint8_t *)&val_le,
					    16U, false,
					    drv->hw_ops.zcam_write_entry,
					    drv->hw_ctx, NULL);
		if (rc == 0 && !existed)
			drv->pppoe_sess_installed++;
	}
	return rc;
}

int nnp_drv_pppoe_sess_del(struct nnp_driver *drv,
			      const struct nnp_pppoe_sess_spec *spec)
{
	const struct nnp_logical_table_entry *te;
	struct nnp_pppoe_sess_spec loc;
	struct nnp_sdt5_pppoe_sess_val dummy_val;
	uint8_t key_rw8[8];
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT5_PPPOE_SESS_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_ZCAM_HASH)
		return -EOPNOTSUPP;

	loc = *spec;
	if (loc.wan_port6 == 0U)
		loc.wan_port6 = 1U;
	if (!loc.allow_ipv4 && !loc.allow_ipv6)
		loc.allow_ipv4 = true;
	rc = nnp_compile_sdt5_pppoe_sess(&loc, key_rw8, &dummy_val);
	if (rc != 0)
		return rc;
	rc = nnp_zcam5120_delete(&drv->zcam_ledger, te->hw_sdt_no,
				    key_rw8, 8U, drv->hw_ops.zcam_write_entry,
				    drv->hw_ctx);
	if (rc == 0 && drv->pppoe_sess_installed > 0U)
		drv->pppoe_sess_installed--;
	return rc;
}

int nnp_drv_vxlan_tep_upsert(struct nnp_driver *drv,
				const struct nnp_vxlan_tep_spec *spec,
				const struct nnp_nh_spec *opt_nh_in)
{
	const struct nnp_logical_table_entry *te;
	struct nnp_vxlan_tep_spec loc;
	struct nnp_nh_spec nh;
	struct nnp_sdt6_vxlan_tep_val val_le;
	uint8_t key_rw16[16], hit_val[32];
	uint16_t nh_idx9 = 0U, old_nh9 = 0U;
	bool existed = false;
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	if ((drv->manifest.hdr.supported_feature_mask & NNP_FEAT_VXLAN) == 0U)
		return -EOPNOTSUPP;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT6_VXLAN_TEP_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_ZCAM_HASH)
		return -EOPNOTSUPP;

	loc = *spec;
	/* CP-W1->W2-M5-01 Fix: probe existing key before acquiring new NH slot */
	{
		struct nnp_vxlan_tep_spec probe = loc;

		if (probe.encap_en && probe.nh_idx9 == 0U)
			probe.nh_idx9 = 1U;
		if (nnp_compile_sdt6_vxlan_tep(&probe, key_rw16,
						  &val_le) == 0 &&
		    nnp_zcam5120_lookup_sim(&drv->zcam_ledger,
					       te->zcam_tid5,
					       drv->zcam_ledger.sdt_cell_mask5[te->hw_sdt_no],
					       key_rw16, 16U, hit_val,
					       NULL) == 0) {
			existed = true;
			old_nh9 = (uint16_t)(drv_le32(&hit_val[4]) & 0x01ffU);
		}
	}

	if (opt_nh_in) {
		nh = *opt_nh_in;
		rc = drv_prepare_pon_nh_if_needed(drv, &nh);
		if (rc != 0)
			return rc;
		rc = nnp_nh_acquire(&drv->zcam_ledger, &nh,
				       drv->hw_ops.zcam_write_entry,
				       drv->hw_ctx, &nh_idx9);
		if (rc != 0)
			return rc;
		loc.nh_idx9 = nh_idx9;
	} else if (loc.nh_idx9 != 0U) {
		/* CP-W1->W2-M7-01 Fix: Validate & retain raw `spec->nh_idx9`! */
		rc = nnp_nh_retain_existing(&drv->zcam_ledger, loc.nh_idx9);
		if (rc != 0)
			return rc;
		nh_idx9 = loc.nh_idx9;
	}

	rc = nnp_compile_sdt6_vxlan_tep(&loc, key_rw16, &val_le);
	if (rc == 0) {
		rc = nnp_zcam5120_upsert(
			&drv->zcam_ledger, te->hw_sdt_no, key_rw16, 16U,
			(const uint8_t *)&val_le, 32U, false,
			drv->hw_ops.zcam_write_entry, drv->hw_ctx, NULL);
	}
	if (rc != 0) {
		if (nh_idx9 != 0U)
			(void)nnp_nh_release(&drv->zcam_ledger, nh_idx9,
						drv->hw_ops.zcam_write_entry,
						drv->hw_ctx);
		return rc;
	}
	/* Release previous pinned SDT 4 slot after SDT 6 replacement succeeds */
	if (existed && old_nh9 != 0U)
		(void)nnp_nh_release(&drv->zcam_ledger, old_nh9,
					drv->hw_ops.zcam_write_entry,
					drv->hw_ctx);
	if (!existed)
		drv->vxlan_teps_installed++;
	return 0;
}

int nnp_drv_vxlan_tep_del(struct nnp_driver *drv,
			     const struct nnp_vxlan_tep_spec *spec)
{
	const struct nnp_logical_table_entry *te;
	struct nnp_vxlan_tep_spec loc;
	struct nnp_sdt6_vxlan_tep_val dummy_val;
	uint8_t key_rw16[16], hit_val[32];
	uint16_t old_nh9 = 0U;
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT6_VXLAN_TEP_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_ZCAM_HASH)
		return -EOPNOTSUPP;

	loc = *spec;
	if (!loc.decap_en && !loc.encap_en)
		loc.decap_en = true;
	if (loc.decap_en && loc.bridge_dst_port6 == 0U && loc.nh_idx9 == 0U)
		loc.bridge_dst_port6 = 1U;
	if (loc.encap_en && loc.nh_idx9 == 0U)
		loc.nh_idx9 = 1U;
	rc = nnp_compile_sdt6_vxlan_tep(&loc, key_rw16, &dummy_val);
	if (rc != 0)
		return rc;
	if (nnp_zcam5120_lookup_sim(&drv->zcam_ledger, te->zcam_tid5,
				       drv->zcam_ledger.sdt_cell_mask5[te->hw_sdt_no], key_rw16, 16U,
				       hit_val, NULL) == 0)
		old_nh9 = (uint16_t)(drv_le32(&hit_val[4]) & 0x01ffU);

	rc = nnp_zcam5120_delete(&drv->zcam_ledger, te->hw_sdt_no,
				    key_rw16, 16U, drv->hw_ops.zcam_write_entry,
				    drv->hw_ctx);
	if (rc != 0)
		return rc;
	if (old_nh9 != 0U)
		(void)nnp_nh_release(&drv->zcam_ledger, old_nh9,
					drv->hw_ops.zcam_write_entry,
					drv->hw_ctx);
	if (drv->vxlan_teps_installed > 0U)
		drv->vxlan_teps_installed--;
	return 0;
}

int nnp_drv_wiretap_rule_upsert(struct nnp_driver *drv,
				   const struct nnp_wiretap_rule_spec *spec)
{
	const struct nnp_logical_table_entry *te;
	struct nnp_sdt8_wiretap_rule_val val_le;
	uint8_t key_rw16[16];
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	if ((uint32_t)spec->in_port6 >= drv->manifest.hdr.sdt0_eram_depth)
		return -ERANGE;
	if ((drv->manifest.hdr.supported_feature_mask &
	     NNP_FEAT_WIRETAP) == 0U)
		return -EOPNOTSUPP;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT8_WIRETAP_RULE_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_ZCAM_HASH)
		return -EOPNOTSUPP;

	rc = nnp_compile_sdt8_wiretap_rule(spec, key_rw16, &val_le);
	if (rc != 0)
		return rc;
	{
		uint8_t existing_val[32];
		bool existed = (nnp_zcam5120_lookup_sim(
			&drv->zcam_ledger, te->zcam_tid5,
			drv->zcam_ledger.sdt_cell_mask5[te->hw_sdt_no], key_rw16, 16U,
			existing_val, NULL) == 0);

		rc = nnp_zcam5120_upsert(&drv->zcam_ledger, te->hw_sdt_no,
					    key_rw16, 16U,
					    (const uint8_t *)&val_le,
					    16U, false,
					    drv->hw_ops.zcam_write_entry,
					    drv->hw_ctx, NULL);
		if (rc == 0 && !existed)
			drv->wiretap_rules_installed++;
	}
	return rc;
}

int nnp_drv_wiretap_rule_del(struct nnp_driver *drv,
				const struct nnp_wiretap_rule_spec *spec)
{
	const struct nnp_logical_table_entry *te;
	struct nnp_wiretap_rule_spec loc;
	struct nnp_sdt8_wiretap_rule_val dummy_val;
	uint8_t key_rw16[16];
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT8_WIRETAP_RULE_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_ZCAM_HASH)
		return -EOPNOTSUPP;

	loc = *spec;
	if (!loc.mirror_to_cpu && loc.mirror_port_or_cpu6 == 0U)
		loc.mirror_to_cpu = true;
	rc = nnp_compile_sdt8_wiretap_rule(&loc, key_rw16, &dummy_val);
	if (rc != 0)
		return rc;
	rc = nnp_zcam5120_delete(&drv->zcam_ledger, te->hw_sdt_no,
				    key_rw16, 16U, drv->hw_ops.zcam_write_entry,
				    drv->hw_ctx);
	if (rc == 0 && drv->wiretap_rules_installed > 0U)
		drv->wiretap_rules_installed--;
	return rc;
}

int nnp_drv_woe_sta_upsert(struct nnp_driver *drv,
			      const struct nnp_woe_sta_spec *spec)
{
	const struct nnp_logical_table_entry *te;
	struct nnp_sdt12_woe_sta_val val_le;
	uint8_t key_rw8[8];
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	if ((drv->manifest.hdr.supported_feature_mask & NNP_FEAT_WOE) == 0U)
		return -EOPNOTSUPP;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT12_WOE_STA_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_ZCAM_HASH)
		return -EOPNOTSUPP;

	rc = nnp_compile_sdt12_woe_sta(spec, key_rw8, &val_le);
	if (rc != 0)
		return rc;
	{
		uint8_t existing_val[32];
		bool existed = (nnp_zcam5120_lookup_sim(
			&drv->zcam_ledger, te->zcam_tid5,
			drv->zcam_ledger.sdt_cell_mask5[te->hw_sdt_no], key_rw8, 8U,
			existing_val, NULL) == 0);

		rc = nnp_zcam5120_upsert(&drv->zcam_ledger, te->hw_sdt_no,
					    key_rw8, 8U,
					    (const uint8_t *)&val_le,
					    16U, false,
					    drv->hw_ops.zcam_write_entry,
					    drv->hw_ctx, NULL);
		if (rc == 0 && !existed)
			drv->woe_stas_installed++;
	}
	return rc;
}

int nnp_drv_woe_sta_del(struct nnp_driver *drv,
			   const struct nnp_woe_sta_spec *spec)
{
	const struct nnp_logical_table_entry *te;
	struct nnp_woe_sta_spec loc;
	struct nnp_sdt12_woe_sta_val dummy_val;
	uint8_t key_rw8[8];
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT12_WOE_STA_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_ZCAM_HASH)
		return -EOPNOTSUPP;

	loc = *spec;
	if (loc.woe_vport6 < NNP_WOE_MIN_VPORT ||
	    loc.woe_vport6 > NNP_WOE_MAX_VPORT)
		loc.woe_vport6 = NNP_WOE_MIN_VPORT;
	if (loc.wcid12 == 0U)
		loc.wcid12 = 1U;
	rc = nnp_compile_sdt12_woe_sta(&loc, key_rw8, &dummy_val);
	if (rc != 0)
		return rc;
	rc = nnp_zcam5120_delete(&drv->zcam_ledger, te->hw_sdt_no,
				    key_rw8, 8U, drv->hw_ops.zcam_write_entry,
				    drv->hw_ctx);
	if (rc == 0 && drv->woe_stas_installed > 0U)
		drv->woe_stas_installed--;
	return rc;
}

int nnp_drv_woe_update_nh_ba_mask(struct nnp_driver *drv,
				     uint16_t nh_idx9, uint8_t new_ba_mask8)
{
	if (!drv || !drv->fw_loaded)
		return -EINVAL;
	if ((drv->manifest.hdr.supported_feature_mask & NNP_FEAT_WOE) == 0U)
		return -EOPNOTSUPP;
	return nnp_nh_update_woe_ba_mask_inplace(
		&drv->zcam_ledger, nh_idx9, new_ba_mask8,
		drv->hw_ops.zcam_write_entry, drv->hw_ctx);
}

int nnp_drv_fakeip_rss_set(struct nnp_driver *drv,
			      const struct nnp_fakeip_rss_spec *spec)
{
	const struct nnp_logical_table_entry *te;
	uint8_t row16[16];
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	if ((drv->manifest.hdr.supported_feature_mask &
	     NNP_FEAT_TUN_FAKEIP) == 0U)
		return -EOPNOTSUPP;
	te = nnp_find_logical_table(&drv->manifest,
				       NNP_SDT15_FAKEIP_RSS_LOGICAL_ID);
	if (!te || te->storage_type != NNP_STORAGE_SMMU0_ERAM)
		return -EOPNOTSUPP;
	if ((uint32_t)spec->rss_bucket6 >= te->depth_entries)
		return -ERANGE;

	rc = nnp_compile_sdt15_fakeip_rss(spec, row16);
	if (rc != 0)
		return rc;
	rc = drv_commit_and_verify_eram_row(drv, te->base_blk_or_cap,
					    spec->rss_bucket6, row16);
	if (rc == 0) {
		memcpy(drv->fakeip_rss_shadow[spec->rss_bucket6], row16, 16U);
		if ((drv->fakeip_rss_dirty64 & (1ULL << spec->rss_bucket6)) == 0ULL) {
			drv->fakeip_rss_dirty64 |= (1ULL << spec->rss_bucket6);
			drv->fakeip_rss_configured++;
		}
	}
	return rc;
}

static int drv_sim_resolve_sdt4_nh(const struct nnp_driver *drv,
				   uint32_t feat_mask, uint16_t nh_idx9,
				   uint8_t dscp6, uint16_t in_l2_no_pppoe,
				   uint16_t l3_len, uint16_t *io_cur_len,
				   uint32_t *out_r28, uint32_t *out_r29,
				   uint32_t *out_r25, uint8_t *io_zcam_cnt)
{
	const struct nnp_logical_table_entry *te4;
	struct nnp_sdt4_nh_encap_key k4;
	uint8_t key_rw4[48], val32[32];
	uint32_t w0, w7, nh_mtu;
	uint16_t out_l2;
	uint8_t dst_port, in_tags, out_tags;
	bool vlan_feat, do_pppoe;
	int rc;

	te4 = nnp_find_logical_table(&drv->manifest,
					NNP_SDT4_NH_ENCAP_LOGICAL_ID);
	if (!te4)
		return -ENOENT;
	k4.nh_index = nh_idx9;
	drv_put_le32((uint8_t *)&k4.nh_index, (uint32_t)nh_idx9);
	rc = nnp_zcam_pack_key_rw((const uint8_t *)&k4, 4U, 32U, key_rw4);
	if (rc != 0)
		return rc;

	(*io_zcam_cnt)++;
	rc = nnp_zcam5120_lookup_sim(&drv->zcam_ledger, te4->zcam_tid5,
					drv->zcam_ledger.sdt_cell_mask5[te4->hw_sdt_no], key_rw4, 4U,
					val32, NULL);
	if (rc != 0)
		return rc;

	w0 = drv_le32(&val32[0]);
	nh_mtu = (uint32_t)drv_le16(&val32[22]);
	w7 = drv_le32(&val32[28]);
	dst_port = (uint8_t)(w0 & NNP_NH_W0_PORT_MASK);

	/* FG-040: PMTU guard BEFORE mutating packet length or forwarding! */
	if (nh_mtu != 0U && (uint32_t)l3_len > nh_mtu) {
		*out_r28 = (*out_r28 & ~(3U << 18)) |
			   ((uint32_t)NNP_ACT_PUNT_CPU << 18);
		*out_r29 = (*out_r29 & ~(0x01ffU << 12)) | (3U << 12);
		return 0;
	}

	/*
	 * CP-W1->W2-M4-02a Fix: Exact 4-mode `vlan_op` L2 synthesis (`0=KEEP`,
	 * `1=PUSH`, `2=POP`, `3=MANGLE`), gated by `FEAT_VLAN` only for tag
	 * push/pop/mangle while `SDT 4` PON/WOE/PPPoE resolution ALWAYS runs!
	 */
	in_tags = (in_l2_no_pppoe >= 22U) ? 2U :
		  ((in_l2_no_pppoe >= 18U) ? 1U : 0U);
	vlan_feat = (feat_mask & NNP_FEAT_VLAN) != 0U;
	if (!vlan_feat) {
		out_tags = in_tags;
	} else if ((w0 & NNP_NH_W0_VLAN_POP) != 0U) {
		out_tags = 0U;
	} else if ((w0 & NNP_NH_W0_VLAN_PUSH) != 0U) {
		out_tags = ((w0 & NNP_NH_W0_QINQ_PUSH) != 0U) ? 2U : 1U;
	} else if ((w0 & NNP_NH_W0_VLAN_MANGLE) != 0U) {
		out_tags = (((w0 & NNP_NH_W0_QINQ_PUSH) != 0U) ||
			    in_tags == 2U) ? 2U : 1U;
	} else {
		out_tags = in_tags;
	}
	do_pppoe = ((w0 & NNP_NH_W0_PPPOE_PUSH) != 0U) &&
		   ((feat_mask & NNP_FEAT_PPPOE) != 0U);
	out_l2 = (uint16_t)(14U + 4U * (uint16_t)out_tags +
			    (do_pppoe ? 8U : 0U));

	if ((w0 & NNP_NH_W0_PON_UPLINK) != 0U) {
		uint16_t pon_qid9 = (uint16_t)((w0 >> NNP_NH_W0_PON_QID9_SHIFT) &
					       0x01ffU);

		*io_cur_len = (uint16_t)(out_l2 + l3_len);
		*out_r28 = (*out_r28 & ~((0x3fU << 6) | (1U << 17) | (3U << 18))) |
			   (((uint32_t)dst_port & 0x3fU) << 6) | (1U << 17) |
			   ((uint32_t)NNP_ACT_FWD_PORT << 18);
		*out_r29 = (*out_r29 & ~(0x01ffU << 12)) |
			   ((uint32_t)pon_qid9 << 12);
		*out_r25 = (w7 >> 16) & 0xffffU; /* PON GEM ID */
		return 0;
	}

	if ((w0 & NNP_NH_W0_WOE_ROUTED) != 0U &&
	    (feat_mask & NNP_FEAT_WOE) != 0U) {
		bool use_dscp = (w0 & NNP_NH_W0_WOE_USE_DSCP_TID) != 0U;
		uint8_t def_tid = (uint8_t)((w0 >> NNP_NH_W0_WOE_DEF_TID3_SHIFT) &
					    7U);
		uint8_t tid3 = use_dscp ? (uint8_t)((dscp6 >> 3) & 7U) : def_tid;
		uint8_t ba8 = (uint8_t)((w0 >> NNP_NH_W0_WOE_BA_MASK8_SHIFT) &
					0xffU);
		uint16_t wcid12 = (uint16_t)((w7 >> 16) & 0x0fffU);

		if (((ba8 >> tid3) & 1U) == 0U) {
			/* Issue #190: No TX A-MPDU BA -> punt `0x574Fxxxx` to CPU q4 */
			*out_r28 = (*out_r28 & ~(3U << 18)) |
				   ((uint32_t)NNP_ACT_PUNT_CPU << 18);
			*out_r29 = (*out_r29 & ~(0x01ffU << 12)) |
				   (4U << 12) | (1U << 30);
			*out_r25 = NNP_WOE_BA_PUNT_MAGIC_HI |
				   ((uint32_t)tid3 << 12) | (uint32_t)wcid12;
			return 0;
		}
		*io_cur_len = (uint16_t)(out_l2 + l3_len);
		*out_r28 = (*out_r28 & ~((0x3fU << 6) | (1U << 17) | (3U << 18))) |
			   (((uint32_t)dst_port & 0x3fU) << 6) |
			   ((uint32_t)NNP_ACT_FWD_PORT << 18);
		*out_r29 = (*out_r29 & ~(0x01ffU << 12)) |
			   ((uint32_t)tid3 << 12);
		return 0;
	}

	*io_cur_len = (uint16_t)(out_l2 + l3_len);
	*out_r28 = (*out_r28 & ~((0x3fU << 6) | (1U << 17) | (3U << 18))) |
		   (((uint32_t)dst_port & 0x3fU) << 6) |
		   ((uint32_t)NNP_ACT_FWD_PORT << 18);
	return 0;
}

static bool drv_sim_s2_v4_or_vxlan(const struct nnp_driver *drv,
				   const struct nnp_sim_pkt_in *pkt,
				   uint32_t feat_mask, uint16_t eff_vid12,
				   struct nnp_sim_pkt_out *out,
				   uint32_t *out_flow_w0, uint16_t *out_nh9)
{
	uint8_t key_rw[16], val32[32];

	if (pkt->proto == 17U && pkt->dport == 4789U &&
	    (feat_mask & NNP_FEAT_VXLAN) != 0U) {
		const struct nnp_logical_table_entry *te6 =
			nnp_find_logical_table(&drv->manifest,
						  NNP_SDT6_VXLAN_TEP_LOGICAL_ID);
		struct nnp_vxlan_tep_spec ts;
		struct nnp_sdt6_vxlan_tep_val dv;

		if (!te6)
			return false;
		memset(&ts, 0, sizeof(ts));
		ts.remote_vtep_ip = pkt->v4_sip;
		ts.local_vtep_ip = pkt->v4_dip;
		ts.vni24 = pkt->vxlan_vni24;
		ts.udp_dport = 4789U;
		ts.bridge_dst_port6 = 1U;
		ts.decap_en = true;
		if (nnp_compile_sdt6_vxlan_tep(&ts, key_rw, &dv) != 0)
			return false;
		out->zcam_lookups++;
		if (nnp_zcam5120_lookup_sim(&drv->zcam_ledger, te6->zcam_tid5,
					       drv->zcam_ledger.sdt_cell_mask5[te6->hw_sdt_no], key_rw, 16U,
					       val32, NULL) != 0)
			return false;
		*out_flow_w0 = drv_le32(&val32[0]);
		*out_nh9 = (uint16_t)(drv_le32(&val32[4]) & 0x01ffU);
		out->matched_sdt_no = 6U;
		return true;
	}

	if ((feat_mask & NNP_FEAT_NAT_V4) != 0U) {
		const struct nnp_logical_table_entry *te2 =
			nnp_find_logical_table(&drv->manifest,
						  NNP_SDT2_IPV4_FLOW_LOGICAL_ID);
		struct nnp_ipv4_flow_spec fs;
		struct nnp_sdt2_ipv4_flow_val dv;

		if (!te2)
			return false;
		memset(&fs, 0, sizeof(fs));
		fs.src_ip = pkt->v4_sip;
		fs.dst_ip = pkt->v4_dip;
		fs.sport = pkt->sport;
		fs.dport = pkt->dport;
		fs.proto = pkt->proto;
		fs.in_ttl = 64U;
		fs.ingress_vid = eff_vid12;
		fs.dst_port6 = 1U;
		if (nnp_compile_sdt2_ipv4(&fs, 1U, 1U, key_rw, &dv) != 0)
			return false;
		out->zcam_lookups++;
		if (nnp_zcam5120_lookup_sim(&drv->zcam_ledger, te2->zcam_tid5,
					       drv->zcam_ledger.sdt_cell_mask5[te2->hw_sdt_no], key_rw, 16U,
					       val32, NULL) != 0)
			return false;
		*out_flow_w0 = drv_le32(&val32[0]);
		*out_nh9 = (uint16_t)((*out_flow_w0 >>
				       NNP_FLOW_W0_NH9_SHIFT) & 0x01ffU);
		out->matched_sdt_no = 2U;
		return true;
	}
	return false;
}

static bool drv_sim_s2_v6_exact40(const struct nnp_driver *drv,
				  const struct nnp_sim_pkt_in *pkt,
				  uint16_t eff_vid12,
				  struct nnp_sim_pkt_out *out,
				  uint32_t *out_flow_w0, uint16_t *out_nh9)
{
	const struct nnp_logical_table_entry *te3;
	struct nnp_ipv6_exact40_spec fs6;
	struct nnp_sdt3_ipv6_exact_flow_val dv6;
	uint8_t key_rw40[40], val32[32];

	te3 = nnp_find_logical_table(&drv->manifest,
					NNP_SDT3_IPV6_EXACT_FLOW_LOGICAL_ID);
	if (!te3)
		return false;
	memset(&fs6, 0, sizeof(fs6));
	memcpy(fs6.sip, pkt->v6_sip, sizeof(fs6.sip));
	memcpy(fs6.dip, pkt->v6_dip, sizeof(fs6.dip));
	fs6.sport = pkt->sport;
	fs6.dport = pkt->dport;
	fs6.next_hdr = pkt->proto;
	fs6.in_hoplimit = 64U;
	fs6.ingress_vid = eff_vid12;
	fs6.dst_port6 = 1U;
	if (nnp_compile_sdt3_ipv6_exact40(&fs6, 1U, 1U, key_rw40, &dv6) != 0)
		return false;
	out->zcam_lookups++;
	if (nnp_zcam5120_lookup_sim(&drv->zcam_ledger, te3->zcam_tid5,
				       drv->zcam_ledger.sdt_cell_mask5[te3->hw_sdt_no], key_rw40, 40U,
				       val32, NULL) != 0)
		return false;
	*out_flow_w0 = drv_le32(&val32[0]);
	*out_nh9 = (uint16_t)((*out_flow_w0 >> NNP_FLOW_W0_NH9_SHIFT) &
			      0x01ffU);
	out->matched_sdt_no = 3U;
	return true;
}

static bool drv_sim_s2_v6_napt66(const struct nnp_driver *drv,
				 const struct nnp_sim_pkt_in *pkt,
				 uint16_t eff_vid12,
				 struct nnp_sim_pkt_out *out,
				 uint32_t *out_flow_w0, uint16_t *out_nh9)
{
	const struct nnp_logical_table_entry *te9;
	struct nnp_ipv6_napt66_spec ns6;
	struct nnp_sdt9_ipv6_napt66_val nv6;
	uint8_t key_rw28[28], val32[32];

	te9 = nnp_find_logical_table(&drv->manifest,
					NNP_SDT9_IPV6_NAPT66_LOGICAL_ID);
	if (!te9)
		return false;
	memset(&ns6, 0, sizeof(ns6));
	memcpy(ns6.sip, pkt->v6_sip, sizeof(ns6.sip));
	memcpy(ns6.dip, pkt->v6_dip, sizeof(ns6.dip));
	ns6.sport = pkt->sport;
	ns6.dport = pkt->dport;
	ns6.next_hdr = pkt->proto;
	ns6.in_hoplimit = 64U;
	ns6.ingress_vid = eff_vid12;
	ns6.dst_port6 = 1U;
	ns6.is_snat66 = 1U;
	ns6.nat_ipv6[0] = 1U;
	if (nnp_compile_sdt9_ipv6_napt66(&ns6, 1U, 1U, key_rw28, &nv6) != 0)
		return false;
	out->zcam_lookups++;
	if (nnp_zcam5120_lookup_sim(&drv->zcam_ledger, te9->zcam_tid5,
				       drv->zcam_ledger.sdt_cell_mask5[te9->hw_sdt_no], key_rw28, 28U,
				       val32, NULL) != 0)
		return false;
	*out_flow_w0 = drv_le32(&val32[0]);
	*out_nh9 = (uint16_t)((*out_flow_w0 >> NNP_FLOW_W0_NH9_SHIFT) &
			      0x01ffU);
	out->matched_sdt_no = 9U;
	return true;
}

/* ============================================================================
 * ABI 2.2 Control-Plane & Fastpath APIs
 * ========================================================================== */
static int drv_update_port_w1_w2(struct nnp_driver *drv, uint8_t hw_port,
				 uint16_t clr_flags16, uint16_t set_flags16,
				 bool update_roam_gen4, uint8_t roam_gen4)
{
	uint8_t row16[16];
	uint16_t vid12, flags16, mtu16, epoch16;
	uint32_t cur_mask, w2;
	int rc;

	if (!drv || !drv->fw_loaded || hw_port >= NNP_SDT0_MAX_PORTS ||
	    (uint32_t)hw_port >= drv->manifest.hdr.sdt0_eram_depth ||
	    !drv->sdt0_mgr.seeded[hw_port])
		return -EINVAL;

	cur_mask = drv->sdt0_mgr.active_feat_mask[hw_port];
	vid12 = (uint16_t)(drv_le16(&drv->sdt0_mgr.rows[hw_port][4]) & 0x0fffU);
	flags16 = drv_le16(&drv->sdt0_mgr.rows[hw_port][6]);
	flags16 = (uint16_t)((flags16 & ~clr_flags16) | set_flags16);
	w2 = drv_le32(&drv->sdt0_mgr.rows[hw_port][8]);
	if (update_roam_gen4) {
		w2 = (w2 & ~NNP_NNP_SDT0_W2_ROAM_GEN4_MASK) |
		     (((uint32_t)roam_gen4 & 0x0fU) <<
		      NNP_NNP_SDT0_W2_ROAM_GEN4_SHIFT);
	}
	mtu16 = drv_le16(&drv->sdt0_mgr.rows[hw_port][12]);
	epoch16 = (uint16_t)(drv_le16(&drv->sdt0_mgr.rows[hw_port][14]) + 1U);

	rc = nnp_sdt0_build_port_row(&drv->manifest, hw_port, cur_mask,
					vid12, flags16, w2, mtu16, epoch16,
					row16);
	if (rc != 0)
		return rc;
	rc = drv_commit_and_verify_sdt0_row(drv, hw_port, row16);
	if (rc != 0) {
		if (drv->hw_ops.eram_write_row16)
			(void)drv->hw_ops.eram_write_row16(
				drv->hw_ctx,
				drv->manifest.hdr.sdt0_eram_base_blk,
				hw_port, drv->sdt0_mgr.rows[hw_port]);
		return rc;
	}
	nnp_sdt0_commit_shadow_row(&drv->sdt0_mgr, hw_port, cur_mask, row16);
	drv->sdt0_toggle_commits++;
	return 0;
}

int nnp_drv_fttr_node_upsert(struct nnp_driver *drv,
				const struct nnp_fttr_node_spec *spec)
{
	const struct nnp_logical_table_entry *te13;
	struct nnp_sdt13_fttr_node_val val_le;
	uint8_t key_rw8[8];
	uint32_t before;
	int rc;

	if (!drv || !drv->fw_loaded || !spec)
		return -EINVAL;
	te13 = nnp_find_logical_table(&drv->manifest,
					 NNP_SDT13_FTTR_NODE_LOGICAL_ID);
	if (!te13)
		return -EOPNOTSUPP;
	rc = nnp_compile_sdt13_fttr_node(spec, key_rw8, &val_le);
	if (rc != 0)
		return rc;
	before = drv->zcam_ledger.sdt_active[te13->hw_sdt_no];
	rc = nnp_zcam5120_upsert(&drv->zcam_ledger, te13->hw_sdt_no,
				    key_rw8, 8U, (const uint8_t *)&val_le,
				    16U, false, drv->hw_ops.zcam_write_entry,
				    drv->hw_ctx, NULL);
	if (rc == 0 && drv->zcam_ledger.sdt_active[te13->hw_sdt_no] > before)
		drv->fttr_nodes_installed++;
	return rc;
}

int nnp_drv_fttr_node_del(struct nnp_driver *drv,
			     const uint8_t node_mac[6], uint16_t vid12)
{
	const struct nnp_logical_table_entry *te13;
	struct nnp_fttr_node_spec probe;
	struct nnp_sdt13_fttr_node_val val_le;
	uint8_t key_rw8[8];
	int rc;

	if (!drv || !drv->fw_loaded || !node_mac)
		return -EINVAL;
	te13 = nnp_find_logical_table(&drv->manifest,
					 NNP_SDT13_FTTR_NODE_LOGICAL_ID);
	if (!te13)
		return -EOPNOTSUPP;
	memset(&probe, 0, sizeof(probe));
	memcpy(probe.node_mac, node_mac, 6U);
	probe.vid12 = vid12;
	probe.gem16 = 1U;
	if ((node_mac[0] & 0x01U) != 0U) {
		probe.is_mc2uc = true;
		probe.uc_dmac[0] = 0x02U;
		probe.uc_dmac[5] = 0x01U;
	}
	rc = nnp_compile_sdt13_fttr_node(&probe, key_rw8, &val_le);
	if (rc != 0)
		return rc;
	rc = nnp_zcam5120_delete(&drv->zcam_ledger, te13->hw_sdt_no,
				    key_rw8, 8U, drv->hw_ops.zcam_write_entry,
				    drv->hw_ctx);
	if (rc == 0 && drv->fttr_nodes_installed > 0U)
		drv->fttr_nodes_installed--;
	return rc;
}

int nnp_drv_set_port_fttr_roam(struct nnp_driver *drv, uint8_t hw_port,
				  bool enable, uint8_t roam_gen4)
{
	if (roam_gen4 > 0x0fU)
		return -EINVAL;
	return drv_update_port_w1_w2(
		drv, hw_port, NNP_SDT0_W1_FLAG_FTTR_ROAM_EN,
		enable ? NNP_SDT0_W1_FLAG_FTTR_ROAM_EN : 0U,
		true, roam_gen4);
}

int nnp_drv_set_port_fttr_companion(struct nnp_driver *drv, uint8_t hw_port,
				    bool enable, uint8_t phys_port4)
{
	uint32_t mask = NNP_FW_BF_SDT0_W2_FTTR_COMPANION_0702_MASK |
			NNP_FW_BF_SDT0_W2_FTTR_PHYS_PORT_MASK;
	uint32_t set_m = 0U;

	if (phys_port4 > 0x0fU)
		return -EINVAL;
	if (enable)
		set_m = nnp_fw_pack_sdt0_w2_fttr_companion_0702(1U) |
			nnp_fw_pack_sdt0_w2_fttr_phys_port((uint32_t)phys_port4);
	return drv_sdt0_update_w2_bits(drv, hw_port, mask, set_m);
}

int nnp_drv_tun_dport_set_port(struct nnp_driver *drv, bool is_udp,
				  uint16_t dport, bool allow_bypass,
				  bool *out_hw_applied)
{
	const struct nnp_logical_table_entry *te16;
	uint16_t slice11;
	uint64_t lo, hi, mask64, bit64;
	uint8_t row16[16];
	uint8_t p;
	int rc;

	if (out_hw_applied)
		*out_hw_applied = false;
	if (!drv || !drv->fw_loaded)
		return -EINVAL;

	/* #471 Graceful Fallback: On ABI <= 2.1 without SDT 16, return 0 without setting TUN_DPORT_EN */
	te16 = nnp_find_logical_table(&drv->manifest,
					 NNP_SDT16_TUN_DPORT_BITMAP_LOGICAL_ID);
	if (!te16) {
		drv->tun_dport_fallback_noop++;
		return 0;
	}

	slice11 = nnp_tun_dport_slice_index(is_udp, dport);
	if ((uint32_t)slice11 >= te16->depth_entries)
		return -ERANGE;

	lo = (uint64_t)drv_le32(&drv->tun_dport_shadow[slice11][4]);
	hi = (uint64_t)drv_le32(&drv->tun_dport_shadow[slice11][8]);
	mask64 = lo | (hi << 32);
	bit64 = 1ULL << (dport & 63U);
	if (allow_bypass)
		mask64 |= bit64;
	else
		mask64 &= ~bit64;

	rc = nnp_compile_sdt16_tun_dport_slice(true, mask64, row16);
	if (rc != 0)
		return rc;
	rc = drv_commit_and_verify_eram_row(drv, te16->base_blk_or_cap,
					    slice11, row16);
	if (rc != 0)
		return rc;
	if ((drv->tun_dport_dirty[slice11 >> 6] &
	     (1ULL << (slice11 & 63U))) == 0ULL) {
		drv->tun_dport_dirty[slice11 >> 6] |=
			(1ULL << (slice11 & 63U));
		drv->tun_dport_slices_configured++;
	}
	memcpy(drv->tun_dport_shadow[slice11], row16, 16U);

	for (p = 0U; p < NNP_SDT0_MAX_PORTS &&
		     (uint32_t)p < drv->manifest.hdr.sdt0_eram_depth; ++p) {
		if (drv->sdt0_mgr.seeded[p]) {
			rc = nnp_drv_set_port_w1_flag(
				drv, p, NNP_SDT0_W1_FLAG_TUN_DPORT_EN, true);
			if (rc != 0)
				return rc;
		}
	}
	if (out_hw_applied)
		*out_hw_applied = true;
	return 0;
}

int nnp_drv_tun_dport_clear_all(struct nnp_driver *drv)
{
	const struct nnp_logical_table_entry *te16;
	uint8_t zero16[16];
	uint32_t i;
	uint8_t p;
	int rc;

	if (!drv || !drv->fw_loaded)
		return -EINVAL;
	te16 = nnp_find_logical_table(&drv->manifest,
					 NNP_SDT16_TUN_DPORT_BITMAP_LOGICAL_ID);
	if (!te16) {
		drv->tun_dport_fallback_noop++;
		return 0;
	}

	/* Disarm SDT 0 TUN_DPORT_EN FIRST before clearing SDT 16 rows */
	for (p = 0U; p < NNP_SDT0_MAX_PORTS &&
		     (uint32_t)p < drv->manifest.hdr.sdt0_eram_depth; ++p) {
		if (!drv->sdt0_mgr.seeded[p])
			continue;
		if ((drv_le16(&drv->sdt0_mgr.rows[p][6]) &
		     NNP_SDT0_W1_FLAG_TUN_DPORT_EN) != 0U) {
			rc = nnp_drv_set_port_w1_flag(
				drv, p, NNP_SDT0_W1_FLAG_TUN_DPORT_EN, false);
			if (rc != 0)
				return rc;
		}
	}

	memset(zero16, 0, sizeof(zero16));
	for (i = 0U; i < 2048U && i < te16->depth_entries; ++i) {
		if ((drv->tun_dport_dirty[i >> 6] &
		     (1ULL << (i & 63U))) == 0ULL)
			continue;
		rc = drv_commit_and_verify_eram_row(drv, te16->base_blk_or_cap,
						    i, zero16);
		if (rc != 0)
			return rc;
	}
	memset(drv->tun_dport_shadow, 0, sizeof(drv->tun_dport_shadow));
	memset(drv->tun_dport_dirty, 0, sizeof(drv->tun_dport_dirty));
	drv->tun_dport_slices_configured = 0U;
	return 0;
}

int nnp_drv_tun_dport_apply_bitmap(struct nnp_driver *drv,
				   const uint32_t *bm_4096,
				   uint32_t *out_active_bits)
{
	const struct nnp_logical_table_entry *te16;
	uint32_t slice, active_bits = 0U;
	uint64_t seeded_bmap = 0ULL;
	uint8_t p;
	int rc;

	if (out_active_bits)
		*out_active_bits = 0U;
	if (!drv || !drv->fw_loaded || !bm_4096)
		return -EINVAL;
	te16 = nnp_find_logical_table(&drv->manifest,
				      NNP_SDT16_TUN_DPORT_BITMAP_LOGICAL_ID);
	if (!te16 || te16->storage_type != NNP_STORAGE_SMMU0_ERAM) {
		drv->tun_dport_fallback_noop++;
		return 0;
	}

	drv->tun_dport_slices_configured = 0U;
	memset(drv->tun_dport_dirty, 0, sizeof(drv->tun_dport_dirty));
	for (slice = 0U; slice < 2048U && slice < te16->depth_entries; ++slice) {
		uint64_t mask64 = (uint64_t)bm_4096[slice * 2U] |
				  ((uint64_t)bm_4096[slice * 2U + 1U] << 32);
		uint64_t m = mask64;
		uint8_t row16[16];

		rc = nnp_compile_sdt16_tun_dport_slice(true, mask64, row16);
		if (rc != 0)
			return rc;
		rc = drv_commit_and_verify_eram_row(drv, te16->base_blk_or_cap,
						    slice, row16);
		if (rc != 0)
			return rc;
		memcpy(drv->tun_dport_shadow[slice], row16, 16U);
		drv->tun_dport_dirty[slice >> 6] |= 1ULL << (slice & 63U);
		drv->tun_dport_slices_configured++;
		while (m) {
			m &= m - 1ULL;
			active_bits++;
		}
	}

	for (p = 0U; p < NNP_SDT0_MAX_PORTS &&
		     (uint32_t)p < drv->manifest.hdr.sdt0_eram_depth; ++p) {
		if (!drv->sdt0_mgr.seeded[p])
			continue;
		seeded_bmap |= 1ULL << p;
		rc = nnp_drv_set_port_w1_flag(
			drv, p, NNP_SDT0_W1_FLAG_TUN_DPORT_EN,
			active_bits > 0U);
		if (rc != 0)
			return rc;
	}
	if (active_bits > 0U && seeded_bmap != 0ULL &&
	    (drv->manifest.hdr.supported_feature_mask & NNP_FEAT_TUN_FAKEIP))
		(void)nnp_drv_set_feature_ports(drv, seeded_bmap,
						NNP_FEAT_TUN_FAKEIP, true);
	if (out_active_bits)
		*out_active_bits = active_bits;
	return 0;
}

int nnp_drv_sqm_wan_pipe_set(struct nnp_driver *drv,
				uint64_t port_bitmap64, bool enable,
				bool l4s_ecn_en, uint32_t cir_kbps,
				uint32_t cbs_bytes, uint32_t pir_kbps,
				uint32_t pbs_bytes)
{
	const struct nnp_logical_table_entry *te26;
	uint8_t zero16[16];
	uint8_t p;
	int rc;

	if (!drv || !drv->fw_loaded || port_bitmap64 == 0ULL)
		return -EINVAL;
	te26 = nnp_find_logical_table(&drv->manifest,
					 NNP_SDT26_SE_PLCR_LOGICAL_ID);
	if (!te26)
		return -EOPNOTSUPP;

	if (enable) {
		/* Make-Before-Enable: Program PLCR 4095 BEFORE arming SDT 0 WAN_DL_PIPE_EN! */
		rc = nnp_drv_plcr_meter_set(
			drv, NNP_NNP_SQM_WAN_DL_PIPE_METER,
			cir_kbps, cbs_bytes, pir_kbps, pbs_bytes);
		if (rc != 0)
			return rc;
		for (p = 0U; p < NNP_SDT0_MAX_PORTS; ++p) {
			uint16_t set_f;

			if ((port_bitmap64 & (1ULL << p)) == 0ULL)
				continue;
			set_f = NNP_SDT0_W1_FLAG_WAN_DL_PIPE_EN |
				(l4s_ecn_en ? NNP_SDT0_W1_FLAG_L4S_ECN_EN : 0U);
			rc = drv_update_port_w1_w2(
				drv, p,
				NNP_SDT0_W1_FLAG_WAN_DL_PIPE_EN |
				NNP_SDT0_W1_FLAG_L4S_ECN_EN,
				set_f, false, 0U);
			if (rc != 0)
				return rc;
		}
		drv->wan_dl_pipe_enabled = true;
		return 0;
	}

	/*
	 * FG-NNP-01 Break-Before-Release:
	 * Clear `WAN_DL_PIPE_EN | L4S_ECN_EN` in `SDT 0` across all targeted
	 * ports (with SMMU0 reverse-word readback!) FIRST, and ONLY THEN
	 * zero/release `PLCR 4095` if no port still references `WAN_DL_PIPE_EN`!
	 */
	for (p = 0U; p < NNP_SDT0_MAX_PORTS; ++p) {
		if ((port_bitmap64 & (1ULL << p)) == 0ULL)
			continue;
		if (!drv->sdt0_mgr.seeded[p])
			continue;
		rc = drv_update_port_w1_w2(
			drv, p,
			NNP_SDT0_W1_FLAG_WAN_DL_PIPE_EN |
			NNP_SDT0_W1_FLAG_L4S_ECN_EN,
			0U, false, 0U);
		if (rc != 0)
			return rc;
	}

	for (p = 0U; p < NNP_SDT0_MAX_PORTS &&
		     (uint32_t)p < drv->manifest.hdr.sdt0_eram_depth; ++p) {
		if (drv->sdt0_mgr.seeded[p] &&
		    (drv_le16(&drv->sdt0_mgr.rows[p][6]) &
		     NNP_SDT0_W1_FLAG_WAN_DL_PIPE_EN) != 0U)
			return 0; /* Another port still uses PLCR 4095 */
	}

	(void)zero16;
	rc = nnp_drv_plcr_meter_set(drv, NNP_NNP_SQM_WAN_DL_PIPE_METER,
				    0U, 0U, 0U, 0U);
	if (rc != 0)
		return rc;
	drv->wan_dl_pipe_enabled = false;
	return 0;
}

int nnp_drv_set_port_bridge_isolation(struct nnp_driver *drv,
					 uint8_t hw_port, bool isolated,
					 uint8_t iso_group4)
{
	const struct nnp_logical_table_entry *te1;
	uint16_t set_f;
	uint32_t iso_bits, i, max_cells;
	int rc;

	if (iso_group4 > 0x0fU)
		return -EINVAL;
	set_f = (isolated ? NNP_SDT0_W1_FLAG_PORT_ISOLATED : 0U) |
		((uint16_t)(iso_group4 & 0x0fU) <<
		 NNP_SDT0_W1_FLAG_ISO_GRP4_SHIFT);
	rc = drv_update_port_w1_w2(
		drv, hw_port,
		NNP_SDT0_W1_FLAG_PORT_ISOLATED |
		NNP_SDT0_W1_FLAG_ISO_GRP4_MASK,
		set_f, false, 0U);
	if (rc != 0)
		return rc;

	/*
	 * Propagate `SDT 0` port isolation change into all active `SDT 1`
	 * (unicast FDB + `DED-07 mc2uc`) rows targeting `hw_port` via in-place
	 * ZCAM atomic overwrite so DED-05 takes effect immediately without
	 * rebuilding FDB/MDB entries.
	 */
	if ((drv->manifest.hdr.supported_feature_mask & NNP_FEAT_VLAN) == 0U)
		return 0;
	te1 = nnp_find_logical_table(&drv->manifest,
				     NNP_SDT1_L2_FDB_LOGICAL_ID);
	if (!te1 || te1->storage_type != NNP_STORAGE_ZCAM_HASH)
		return 0;

	iso_bits = (isolated ? NNP_NNP_SDT1_W0_DST_ISOLATED : 0U) |
		   (((uint32_t)iso_group4 & 0x0fU) <<
		    NNP_NNP_SDT1_W0_ISO_GROUP4_SHIFT);
	max_cells = (drv->zcam_ledger.chip_id == NNP_CHIP_ZX279132) ?
		    NNP_ZX279132_ZCAM_TOTAL_CELLS : NNP_ZCAM_TOTAL_CELLS;
	for (i = 0U; i < max_cells; ++i) {
		const struct nnp_zcam5120_cell *c = &drv->zcam_ledger.cells[i];
		uint32_t old_w0, new_w0;
		uint8_t key8[8], val16[16];

		if (!c->occupied || c->owner_sdt_no != te1->hw_sdt_no)
			continue;
		old_w0 = drv_le32(&c->val_le[0]);
		if ((old_w0 & 0x3fU) != (uint32_t)hw_port)
			continue;
		new_w0 = ((old_w0 & ~(NNP_NNP_SDT1_W0_DST_ISOLATED |
				      NNP_NNP_SDT1_W0_ISO_GROUP4_MASK)) |
			  iso_bits) & NNP_ZCAM_W0_HIT_SAFE_MASK;
		if (new_w0 == old_w0)
			continue;

		memcpy(key8, c->key_rw, 8U);
		memcpy(val16, c->val_le, 16U);
		drv_put_le32(&val16[0], new_w0);
		rc = nnp_zcam5120_upsert(&drv->zcam_ledger, te1->hw_sdt_no,
					 key8, 8U, val16, 16U,
					 c->pinned_no_cuckoo != 0U,
					 drv->hw_ops.zcam_write_entry,
					 drv->hw_ctx, NULL);
		if (rc != 0)
			return rc;
	}
	return 0;
}

int nnp_drv_set_port_hairpin_mode(struct nnp_driver *drv,
				     uint8_t hw_port, uint8_t hairpin_mode2)
{
	if (hairpin_mode2 > NNP_NNP_HAIRPIN_HW_FORWARD)
		return -EINVAL;
	return drv_update_port_w1_w2(
		drv, hw_port, NNP_SDT0_W1_FLAG_HAIRPIN_MASK,
		(uint16_t)((uint16_t)hairpin_mode2 <<
			   NNP_SDT0_W1_FLAG_HAIRPIN_SHIFT),
		false, 0U);
}

int nnp_drv_l2_fdb_upsert_lru(struct nnp_driver *drv,
				 const struct nnp_l2_fdb_spec *spec)
{
	const struct nnp_logical_table_entry *te1;
	struct nnp_sdt1_l2_fdb_val val_le;
	struct nnp_zcam_coord ways[NNP_ZCAM_MAX_WAYS];
	uint8_t key_rw8[8], victim_key8[8];
	uint32_t i, max_cells;
	unsigned int nways, w;
	int victim_lin = -1;
	uint16_t best_age = 0U;
	bool found_victim = false;
	int rc;

	rc = nnp_drv_l2_fdb_upsert(drv, spec);
	if (rc != -ENOSPC)
		return rc;

	te1 = nnp_find_logical_table(&drv->manifest,
					NNP_SDT1_L2_FDB_LOGICAL_ID);
	if (!te1)
		return -EOPNOTSUPP;
	rc = nnp_compile_sdt1_l2_fdb(spec, drv->zcam_ledger.now_epoch16,
					key_rw8, &val_le);
	if (rc != 0)
		return rc;

	/*
	 * Prefer evicting the oldest non-static (`(w0 & (1<<13)) == 0`) SDT 1
	 * entry on the new key's candidate ways first; if SDT 1 quota is full,
	 * scan all SDT 1 cells. Static (`static_pin == true`) entries are NEVER evicted!
	 */
	nways = nnp_zcam5120_compute_ways_for_chip(
		drv->zcam_ledger.chip_id, te1->zcam_tid5,
		drv->zcam_ledger.sdt_cell_mask5[te1->hw_sdt_no],
		key_rw8, 8U, ways);
	for (w = 0U; w < nways; ++w) {
		const struct nnp_zcam5120_cell *c =
			&drv->zcam_ledger.cells[ways[w].linear_idx];
		uint32_t cw0;
		uint16_t cep, age;

		if (!c->occupied || c->owner_sdt_no != te1->hw_sdt_no ||
		    c->pinned_no_cuckoo)
			continue;
		cw0 = drv_le32(&c->val_le[0]);
		if ((cw0 & (1U << 13)) != 0U)
			continue; /* static_pin protected! */
		cep = drv_le16(&c->val_le[6]);
		age = (uint16_t)(drv->zcam_ledger.now_epoch16 - cep);
		if (!found_victim || age >= best_age) {
			found_victim = true;
			best_age = age;
			victim_lin = (int)ways[w].linear_idx;
		}
	}

	if (!found_victim &&
	    drv->zcam_ledger.sdt_active[te1->hw_sdt_no] >=
	    drv->zcam_ledger.sdt_cap[te1->hw_sdt_no]) {
		max_cells = (drv->zcam_ledger.chip_id == NNP_CHIP_ZX279132) ?
			    NNP_ZX279132_ZCAM_TOTAL_CELLS :
			    NNP_ZCAM_TOTAL_CELLS;
		for (i = 0U; i < max_cells; ++i) {
			const struct nnp_zcam5120_cell *c =
				&drv->zcam_ledger.cells[i];
			uint32_t cw0;
			uint16_t cep, age;

			if (!c->occupied || c->owner_sdt_no != te1->hw_sdt_no ||
			    c->pinned_no_cuckoo)
				continue;
			cw0 = drv_le32(&c->val_le[0]);
			if ((cw0 & (1U << 13)) != 0U)
				continue;
			cep = drv_le16(&c->val_le[6]);
			age = (uint16_t)(drv->zcam_ledger.now_epoch16 - cep);
			if (!found_victim || age > best_age) {
				found_victim = true;
				best_age = age;
				victim_lin = (int)i;
			}
		}
	}

	if (!found_victim || victim_lin < 0)
		return -ENOSPC;

	memcpy(victim_key8, drv->zcam_ledger.cells[victim_lin].key_rw, 8U);
	rc = nnp_zcam5120_delete(&drv->zcam_ledger, te1->hw_sdt_no,
				    victim_key8, 8U,
				    drv->hw_ops.zcam_write_entry, drv->hw_ctx);
	if (rc != 0)
		return rc;
	if (drv->l2_fdb_installed > 0U)
		drv->l2_fdb_installed--;
	drv->fdb_lru_evictions++;
	return nnp_drv_l2_fdb_upsert(drv, spec);
}

static bool drv_is_linklocal_ctrl_mcast(const struct nnp_sim_pkt_in *pkt)
{
	/* CP-ISA-15: IEEE 802.1D 01:80:C2:00:00:xx, IPv4 IGMP/224.0.0.0/24, IPv6 MLD/ND/ff02::/16 */
	if (pkt->dmac[0] == 0x01U && pkt->dmac[1] == 0x80U &&
	    pkt->dmac[2] == 0xc2U && pkt->dmac[3] == 0x00U &&
	    pkt->dmac[4] == 0x00U)
		return true;
	if (pkt->is_ipv4 &&
	    (pkt->proto == 2U || (pkt->v4_dip & 0xffffff00U) == 0xe0000000U))
		return true;
	if (pkt->is_ipv6 &&
	    (pkt->proto == 58U || (pkt->v6_dip[0] >> 16) == 0xff02U))
		return true;
	return false;
}

static bool drv_sim_s2_l2_or_woe(const struct nnp_driver *drv,
				 const struct nnp_sim_pkt_in *pkt,
				 uint32_t feat_mask, uint16_t eff_vid12,
				 struct nnp_sim_pkt_out *out,
				 uint32_t *io_r28, uint32_t *io_r29,
				 uint32_t *io_r25, bool *out_dst_iso,
				 uint8_t *out_dst_iso_grp)
{
	uint8_t key_rw8[8], val32[32];
	bool is_mcast = (pkt->dmac[0] & 0x01U) != 0U;
	bool is_bcast = (pkt->dmac[0] & pkt->dmac[1] & pkt->dmac[2] &
			 pkt->dmac[3] & pkt->dmac[4] & pkt->dmac[5]) == 0xffU;

	*out_dst_iso = false;
	*out_dst_iso_grp = 0U;

	if (is_mcast && !is_bcast &&
	    drv_is_linklocal_ctrl_mcast(pkt)) {
		*io_r28 = (*io_r28 & ~(3U << 18)) |
			  ((uint32_t)NNP_ACT_PUNT_CPU << 18);
		*io_r29 = (*io_r29 & ~(0x01ffU << 12)) |
			  (5U << 12) | (1U << 30);
		*io_r25 = NNP_NNP_TAG_MCAST_CTRL;
		return true;
	}

	if (pkt->prefer_woe_l2 && (feat_mask & NNP_FEAT_WOE) != 0U &&
	    !is_mcast) {
		const struct nnp_logical_table_entry *te12 =
			nnp_find_logical_table(&drv->manifest,
						  NNP_SDT12_WOE_STA_LOGICAL_ID);
		struct nnp_woe_sta_spec ws;
		struct nnp_sdt12_woe_sta_val wv;
		uint32_t ww0, ww1;
		uint8_t tid3, ba8;
		uint16_t wcid;

		if (!te12)
			return false;
		memset(&ws, 0, sizeof(ws));
		memcpy(ws.sta_dmac, pkt->dmac, 6U);
		ws.bss_vid12 = eff_vid12;
		ws.woe_vport6 = NNP_WOE_VPORT_5G;
		ws.wcid12 = 1U;
		if (nnp_compile_sdt12_woe_sta(&ws, key_rw8, &wv) != 0)
			return false;
		out->zcam_lookups++;
		if (nnp_zcam5120_lookup_sim(&drv->zcam_ledger, te12->zcam_tid5,
					       drv->zcam_ledger.sdt_cell_mask5[te12->hw_sdt_no], key_rw8, 8U,
					       val32, NULL) != 0)
			return false;
		ww0 = drv_le32(&val32[0]);
		ww1 = drv_le32(&val32[4]);
		tid3 = (uint8_t)((ww0 >> 8) & 7U);
		wcid = (uint16_t)((ww0 >> 16) & 0x0fffU);
		ba8 = (uint8_t)(ww1 & 0xffU);
		out->matched_sdt_no = 12U;
		if ((ww0 & (1U << 6)) == 0U) {
			*io_r28 = (*io_r28 & ~(3U << 18)) |
				  ((uint32_t)NNP_ACT_PUNT_CPU << 18);
		} else if (((ba8 >> tid3) & 1U) == 0U) {
			*io_r28 = (*io_r28 & ~(3U << 18)) |
				  ((uint32_t)NNP_ACT_PUNT_CPU << 18);
			*io_r29 = (*io_r29 & ~(0x01ffU << 12)) |
				  (4U << 12) | (1U << 30);
			*io_r25 = NNP_WOE_BA_PUNT_MAGIC_HI |
				  ((uint32_t)tid3 << 12) | wcid;
		} else {
			*io_r28 = (*io_r28 & ~((0x3fU << 6) | (3U << 18))) |
				  ((ww0 & 0x3fU) << 6) |
				  ((uint32_t)NNP_ACT_FWD_PORT << 18);
			*io_r29 = (*io_r29 & ~(0x01ffU << 12)) |
				  ((uint32_t)tid3 << 12);
			*io_r25 = (((ww1 >> 8) & 0x3fU) << 16) | wcid;
		}
		return true;
	}

	if ((feat_mask & NNP_FEAT_VLAN) != 0U && !is_bcast) {
		const struct nnp_logical_table_entry *te1 =
			nnp_find_logical_table(&drv->manifest,
						  NNP_SDT1_L2_FDB_LOGICAL_ID);
		struct nnp_l2_fdb_spec ls;
		struct nnp_sdt1_l2_fdb_val lv;
		uint32_t lw0;

		if (!te1)
			return false;
		memset(&ls, 0, sizeof(ls));
		memcpy(ls.dmac, pkt->dmac, 6U);
		ls.vid12 = eff_vid12;
		ls.dst_port6 = 1U;
		ls.is_mc2uc = is_mcast;
		if (nnp_compile_sdt1_l2_fdb(&ls, 1U, key_rw8, &lv) == 0) {
			out->zcam_lookups++;
			if (nnp_zcam5120_lookup_sim(
				    &drv->zcam_ledger, te1->zcam_tid5,
				    drv->zcam_ledger.sdt_cell_mask5[te1->hw_sdt_no],
				    key_rw8, 8U, val32, NULL) == 0) {
				lw0 = drv_le32(&val32[0]);
				if (!is_mcast ||
				    (lw0 & NNP_NNP_SDT1_W0_IS_MC2UC) != 0U) {
					out->matched_sdt_no = 1U;
					*out_dst_iso =
						(lw0 & NNP_NNP_SDT1_W0_DST_ISOLATED) != 0U;
					*out_dst_iso_grp = (uint8_t)(
						(lw0 >> NNP_NNP_SDT1_W0_ISO_GROUP4_SHIFT) &
						0x0fU);
					*io_r28 = (*io_r28 & ~((0x3fU << 6) | (3U << 18))) |
						  ((lw0 & 0x3fU) << 6) |
						  ((uint32_t)NNP_ACT_FWD_PORT << 18);
					*io_r29 = (*io_r29 & ~(0x01ffU << 12)) |
						  (((lw0 >> 8) & 7U) << 12);
					return true;
				}
			}
		}
	}

	if (is_mcast && !is_bcast) {
		*io_r28 = (*io_r28 & ~(3U << 18)) |
			  ((uint32_t)NNP_ACT_PUNT_CPU << 18);
		*io_r29 = (*io_r29 & ~(0x01ffU << 12)) |
			  (2U << 12) | (1U << 30);
		*io_r25 = NNP_NNP_TAG_MCAST_DATA;
		return true;
	}
	return false;
}

static bool drv_sim_check_fttr_upstream(const struct nnp_driver *drv,
					const struct nnp_sim_pkt_in *pkt,
					uint16_t eff_vid12, uint8_t exp_roam4,
					struct nnp_sim_pkt_out *out)
{
	const struct nnp_logical_table_entry *te13;
	struct nnp_fttr_node_spec fs;
	struct nnp_sdt13_fttr_node_val fv;
	uint8_t key_rw8[8], val32[32];
	uint32_t fw0, fw3;
	uint8_t node_roam4;
	uint16_t exp_in_gem;

	te13 = nnp_find_logical_table(&drv->manifest,
					 NNP_SDT13_FTTR_NODE_LOGICAL_ID);
	if (!te13)
		return false;
	memset(&fs, 0, sizeof(fs));
	memcpy(fs.node_mac, pkt->smac, 6U);
	fs.vid12 = eff_vid12;
	fs.gem16 = 1U;
	if (nnp_compile_sdt13_fttr_node(&fs, key_rw8, &fv) != 0)
		return false;
	out->zcam_lookups++;
	if (nnp_zcam5120_lookup_sim(
		    &drv->zcam_ledger, te13->zcam_tid5,
		    drv->zcam_ledger.sdt_cell_mask5[te13->hw_sdt_no],
		    key_rw8, 8U, val32, NULL) != 0)
		return false;
	fw0 = drv_le32(&val32[0]);
	fw3 = drv_le32(&val32[12]);
	node_roam4 = (uint8_t)((fw0 >> NNP_NNP_SDT13_W0_ROAM_GEN4_SHIFT) &
			       0x0fU);
	exp_in_gem = (uint16_t)(fw3 & 0xffffU);
	if (node_roam4 != exp_roam4)
		return false;
	if (exp_in_gem != 0U && pkt->in_gem16 != exp_in_gem)
		return false;
	return true;
}

static uint16_t drv_sim_resolve_fttr_downstream_gem(
	const struct nnp_driver *drv, const struct nnp_sim_pkt_in *pkt,
	uint16_t eff_vid12, struct nnp_sim_pkt_out *out,
	bool *io_dst_iso, uint8_t *io_dst_iso_grp)
{
	const struct nnp_logical_table_entry *te13;
	struct nnp_fttr_node_spec fs;
	struct nnp_sdt13_fttr_node_val fv;
	uint8_t key_rw8[8], val32[32];
	uint32_t fw0;
	bool has_pon = (drv->manifest.hdr.flags & NNP_MF_FLAG_HAS_PON) != 0U;

	te13 = nnp_find_logical_table(&drv->manifest,
					 NNP_SDT13_FTTR_NODE_LOGICAL_ID);
	if (!te13)
		return has_pon ? NNP_NNP_FTTR_BC_GEM_ID : 0U;
	memset(&fs, 0, sizeof(fs));
	memcpy(fs.node_mac, pkt->dmac, 6U);
	fs.vid12 = eff_vid12;
	fs.gem16 = 1U;
	if ((pkt->dmac[0] & 0x01U) != 0U) {
		fs.is_mc2uc = true;
		fs.uc_dmac[0] = 0x02U;
		fs.uc_dmac[5] = 0x01U;
	}
	if (nnp_compile_sdt13_fttr_node(&fs, key_rw8, &fv) == 0) {
		out->zcam_lookups++;
		if (nnp_zcam5120_lookup_sim(
			    &drv->zcam_ledger, te13->zcam_tid5,
			    drv->zcam_ledger.sdt_cell_mask5[te13->hw_sdt_no],
			    key_rw8, 8U, val32, NULL) == 0) {
			fw0 = drv_le32(&val32[0]);
			out->matched_sdt_no = 13U;
			if ((fw0 & NNP_NNP_SDT13_W0_CLIENT_ISOLATED) != 0U) {
				*io_dst_iso = true;
				*io_dst_iso_grp = (uint8_t)(
					(fw0 >> NNP_NNP_SDT13_W0_ISO_GRP4_SHIFT) &
					0x0fU);
			}
			return has_pon ?
			       (uint16_t)(fw0 & NNP_NNP_SDT13_W0_GEM16_MASK) :
			       0U;
		}
	}
	return has_pon ? NNP_NNP_FTTR_BC_GEM_ID : 0U;
}

int nnp_drv_sim_fastpath_eval(const struct nnp_driver *drv,
				 const struct nnp_sim_pkt_in *pkt,
				 struct nnp_sim_pkt_out *out)
{
	const uint8_t *sdt0_row;
	uint32_t sdt0_w0, sdt0_w2, feat_mask, r28, r29, r25 = 0U, flow_w0 = 0U;
	uint16_t sdt0_vid12, sdt0_flags16, eff_vid12, cur_len, nh_idx9 = 0U;
	bool nat66_mode, flow_hit = false, is_nnp;
	bool in_iso, dst_iso = false, tun_allow_fakeip = true;
	uint8_t in_iso_grp, dst_iso_grp = 0U, hairpin_mode, bucket6 = 0U;

	if (!drv || !drv->fw_loaded || !pkt || !out)
		return -EINVAL;
	if ((uint32_t)pkt->in_port6 >= drv->manifest.hdr.sdt0_eram_depth ||
	    pkt->l2_hdr_len < 14U || pkt->l2_hdr_len > 34U)
		return -EINVAL;

	memset(out, 0, sizeof(*out));
	is_nnp = true;

	/* Stage S0: Single CSE `SDT 0` ERAM lookup (`eram_lookups = 1`) */
	sdt0_row = drv->sdt0_mgr.rows[pkt->in_port6];
	out->eram_lookups = 1U;
	sdt0_w0 = drv_le32(&sdt0_row[0]);
	sdt0_w2 = drv_le32(&sdt0_row[8]);
	feat_mask = sdt0_w0 & NNP_FEAT_ALL_12_MASK;
	sdt0_vid12 = (uint16_t)(drv_le16(&sdt0_row[4]) & 0x0fffU);
	sdt0_flags16 = drv_le16(&sdt0_row[6]);
	nat66_mode = (sdt0_flags16 & NNP_SDT0_W1_FLAG_NAT66_MODE) != 0U;
	in_iso = is_nnp &&
		 ((sdt0_flags16 & NNP_SDT0_W1_FLAG_PORT_ISOLATED) != 0U);
	in_iso_grp = (uint8_t)((sdt0_flags16 >>
				NNP_SDT0_W1_FLAG_ISO_GRP4_SHIFT) & 0x0fU);
	hairpin_mode = (uint8_t)((sdt0_flags16 >>
				  NNP_SDT0_W1_FLAG_HAIRPIN_SHIFT) & 0x03U);
	eff_vid12 = pkt->has_in_pppoe ? 0U :
		    (pkt->has_in_vlan ? (uint16_t)(pkt->in_vid12 & 0x0fffU) :
					sdt0_vid12);

	r28 = ((uint32_t)pkt->in_port6 & 0x3fU) |
	      ((uint32_t)NNP_ACT_UNDECIDED << 18) | (feat_mask << 20);
	r29 = ((uint32_t)eff_vid12 & 0x0fffU) |
	      (((uint32_t)pkt->dscp6 & 0x3fU) << 21);
	cur_len = (uint16_t)(pkt->l2_hdr_len + pkt->l3_len);

	/* DED-06: Upstream FTTR UNI 56 roam / GEM authentication guard */
	if (is_nnp && pkt->in_port6 == NNP_NNP_FTTR_UNI_PORT &&
	    (sdt0_flags16 & NNP_SDT0_W1_FLAG_FTTR_ROAM_EN) != 0U) {
		uint8_t exp_roam4 = (uint8_t)(
			(sdt0_w2 >> NNP_NNP_SDT0_W2_ROAM_GEN4_SHIFT) &
			0x0fU);

		if (!drv_sim_check_fttr_upstream(drv, pkt, eff_vid12,
						 exp_roam4, out)) {
			r28 = (r28 & ~(3U << 18)) |
			      ((uint32_t)NNP_ACT_PUNT_CPU << 18);
			r29 = (r29 & ~(0x01ffU << 12)) | (4U << 12) | (1U << 30);
			r25 = NNP_NNP_TAG_FTTR_ROAM;
			return nnp_eval_egress_common_tail(
				r28, r29, r25, cur_len, false, &out->tail);
		}
	}

	/* DED-01: RFC 8200 IPv6 UDP zero-checksum guard (`UDP6_ZERO_DROP` vs CPU punt) */
	if (is_nnp && pkt->is_ipv6 && pkt->proto == 17U &&
	    pkt->is_udp_zero_csum) {
		if ((sdt0_flags16 & NNP_SDT0_W1_FLAG_UDP6_ZERO_DROP) != 0U) {
			r28 = (r28 & ~(3U << 18)) |
			      ((uint32_t)NNP_ACT_DROP_CLEAN << 18);
			r29 = (r29 & ~(0x01ffU << 12)) |
			      ((uint32_t)NNP_NNP_DROP_REASON_UDP6_ZERO_CSUM << 12);
		} else {
			r28 = (r28 & ~(3U << 18)) |
			      ((uint32_t)NNP_ACT_PUNT_CPU << 18);
		}
		return nnp_eval_egress_common_tail(r28, r29, r25, cur_len,
						      false, &out->tail);
	}

	/* Stage S2: FakeIP `198.18.0.0/15` + optional `SDT 16` `TUN_DPORT` filter */
	if (pkt->is_ipv4 && (feat_mask & NNP_FEAT_TUN_FAKEIP) != 0U &&
	    nnp_fakeip_match_and_bucket6(pkt->v4_sip, pkt->v4_dip,
					    pkt->sport, pkt->dport, &bucket6)) {
		if (is_nnp &&
		    (sdt0_flags16 & NNP_SDT0_W1_FLAG_TUN_DPORT_EN) != 0U &&
		    (pkt->proto == 6U || pkt->proto == 17U)) {
			uint16_t slice11 = nnp_tun_dport_slice_index(
				pkt->proto == 17U, pkt->dport);
			const uint8_t *trow = drv->tun_dport_shadow[slice11];
			uint32_t tw0 = drv_le32(&trow[0]);

			out->eram_lookups++;
			if ((tw0 & 0x80000000U) != 0U) {
				uint64_t mask64 =
					(uint64_t)drv_le32(&trow[4]) |
					((uint64_t)drv_le32(&trow[8]) << 32);

				tun_allow_fakeip =
					((mask64 >> (pkt->dport & 63U)) & 1ULL) != 0ULL;
			}
		}

		if (tun_allow_fakeip) {
			const uint8_t *f_row = drv->fakeip_rss_shadow[bucket6];
			uint32_t fw0 = drv_le32(&f_row[0]);
			bool f_hit = (fw0 & 0x80000000U) != 0U;
			uint8_t q4 = f_hit ? (uint8_t)(fw0 & 0x0fU) : 0U;

			out->eram_lookups++;
			out->matched_sdt_no = NNP_SDT15_FAKEIP_RSS_SDT_NO;
			r28 = (r28 & ~(3U << 18)) |
			      ((uint32_t)NNP_ACT_PUNT_CPU << 18);
			r29 = (r29 & ~(0x01ffU << 12)) |
			      ((uint32_t)q4 << 12) | (1U << 30);
			r25 = (f_hit && drv_le32(&f_row[4]) != 0U) ?
			      drv_le32(&f_row[4]) :
			      (NNP_FAKEIP_PUNT_MAGIC_HI | (uint32_t)bucket6);
			return nnp_eval_egress_common_tail(
				r28, r29, r25, cur_len, false, &out->tail);
		}
	}

	if (pkt->is_ipv4 && (pkt->dmac[0] & 0x01U) != 0U && is_nnp) {
		(void)drv_sim_s2_l2_or_woe(drv, pkt, feat_mask, eff_vid12, out,
					   &r28, &r29, &r25, &dst_iso,
					   &dst_iso_grp);
		if (((r28 >> 18) & 3U) != (uint32_t)NNP_ACT_FWD_PORT)
			return nnp_eval_egress_common_tail(
				r28, r29, r25, cur_len, false, &out->tail);
		flow_hit = false;
		goto l2_post_checks;
	} else if (pkt->is_ipv6 && (pkt->dmac[0] & 0x01U) != 0U && is_nnp) {
		(void)drv_sim_s2_l2_or_woe(drv, pkt, feat_mask, eff_vid12, out,
					   &r28, &r29, &r25, &dst_iso,
					   &dst_iso_grp);
		if (((r28 >> 18) & 3U) != (uint32_t)NNP_ACT_FWD_PORT)
			return nnp_eval_egress_common_tail(
				r28, r29, r25, cur_len, false, &out->tail);
		flow_hit = false;
		goto l2_post_checks;
	} else if (pkt->is_ipv4) {
		flow_hit = drv_sim_s2_v4_or_vxlan(drv, pkt, feat_mask,
						  eff_vid12, out,
						  &flow_w0, &nh_idx9);
	} else if (pkt->is_ipv6 && !nat66_mode &&
		   (feat_mask & NNP_FEAT_NAT_V6) != 0U) {
		flow_hit = drv_sim_s2_v6_exact40(drv, pkt, eff_vid12, out,
						 &flow_w0, &nh_idx9);
	} else if (pkt->is_ipv6 && nat66_mode &&
		   (feat_mask & NNP_FEAT_NAT_V6) != 0U) {
		flow_hit = drv_sim_s2_v6_napt66(drv, pkt, eff_vid12, out,
						&flow_w0, &nh_idx9);
	} else if (!pkt->is_ipv4 && !pkt->is_ipv6) {
		(void)drv_sim_s2_l2_or_woe(drv, pkt, feat_mask, eff_vid12,
					   out, &r28, &r29, &r25, &dst_iso,
					   &dst_iso_grp);
l2_post_checks:
		if (((r28 >> 18) & 3U) == (uint32_t)NNP_ACT_FWD_PORT) {
			uint8_t dp = (uint8_t)((r28 >> 6) & 0x3fU);

			if (is_nnp && dp == NNP_NNP_FTTR_UNI_PORT) {
				uint16_t gem = drv_sim_resolve_fttr_downstream_gem(
					drv, pkt, eff_vid12, out,
					&dst_iso, &dst_iso_grp);

				r25 = (r25 & 0xffff0000U) | gem;
			}
			if (dp != pkt->in_port6 && in_iso && dst_iso &&
			    in_iso_grp == dst_iso_grp) {
				r28 = (r28 & ~((1U << 17) | (3U << 18))) |
				      ((uint32_t)NNP_ACT_DROP_CLEAN << 18);
				r29 = (r29 & ~(0x01ffU << 12)) |
				      ((uint32_t)NNP_NNP_DROP_REASON_BRIDGE_ISO << 12);
			} else if (dp == pkt->in_port6) {
				if (!is_nnp) {
					r28 = (r28 & ~((1U << 17) | (3U << 18))) |
					      ((uint32_t)NNP_ACT_PUNT_CPU << 18);
					r29 &= ~(0x01ffU << 12);
				} else if (hairpin_mode ==
					   NNP_NNP_HAIRPIN_HW_FORWARD) {
					/* Keep NNP_ACT_FWD_PORT */
				} else if (hairpin_mode ==
					   NNP_NNP_HAIRPIN_PUNT_CPU) {
					r28 = (r28 & ~((1U << 17) | (3U << 18))) |
					      ((uint32_t)NNP_ACT_PUNT_CPU << 18);
					r29 = (r29 & ~(0x01ffU << 12)) |
					      (1U << 12) | (1U << 30);
					r25 = NNP_NNP_TAG_BRIDGE_HAIRPIN;
				} else {
					r28 = (r28 & ~((1U << 17) | (3U << 18))) |
					      ((uint32_t)NNP_ACT_DROP_CLEAN << 18);
					r29 = (r29 & ~(0x01ffU << 12)) |
					      ((uint32_t)NNP_NNP_DROP_REASON_BRIDGE_ISO << 12);
				}
			} else if (dp == 6U) {
				r28 |= (1U << 17);
				if ((r25 & 0xffffU) == 0U)
					r25 = (r25 & 0xffff0000U) | 0x0401U;
			}
		}
		return nnp_eval_egress_common_tail(r28, r29, r25, cur_len,
						      false, &out->tail);
	}

	if (!flow_hit)
		return nnp_eval_egress_common_tail(r28, r29, r25, cur_len,
						      false, &out->tail);

	/* Stage S4 Fastpath Wiretap bit (0 extra ZCAM lookups!) */
	if ((feat_mask & NNP_FEAT_WIRETAP) != 0U &&
	    (flow_w0 & NNP_FLOW_W0_WIRETAP_MIRROR) != 0U) {
		out->wiretap_mirrored = true;
		out->wiretap_tag32 = NNP_WIRETAP_DEFAULT_TAG;
	}

	/*
	 * Stage S3 (`CP-W1->W2-M4-02a` Fix): Shared 9-bit `SDT 4` NextHop
	 * ALWAYS resolves when `nh_idx9 != 0U` (even if `FEAT_VLAN` is OFF!)
	 */
	if (nh_idx9 != 0U) {
		uint16_t in_l2_no_ppp =
			(pkt->has_in_pppoe && pkt->l2_hdr_len >= 22U) ?
			(uint16_t)(pkt->l2_hdr_len - 8U) : pkt->l2_hdr_len;

		if (drv_sim_resolve_sdt4_nh(drv, feat_mask, nh_idx9,
					    pkt->dscp6, in_l2_no_ppp,
					    pkt->l3_len, &cur_len, &r28, &r29,
					    &r25, &out->zcam_lookups) == 0) {
			out->nh_sdt4_resolved = true;
		} else {
			r28 = (r28 & ~(3U << 18)) |
			      ((uint32_t)NNP_ACT_PUNT_CPU << 18);
		}
	} else {
		uint8_t dp = (uint8_t)(flow_w0 & NNP_FLOW_W0_PORT_MASK);

		r28 = (r28 & ~((0x3fU << 6) | (1U << 17) | (3U << 18))) |
		      ((uint32_t)dp << 6) |
		      ((dp == 6U) ? (1U << 17) : 0U) |
		      ((uint32_t)NNP_ACT_FWD_PORT << 18);
	}

	/* CP-W1->W2-M7-03 Fix: FG-048 same-port reflection & default PON GEM 0x0401 */
	if (((r28 >> 18) & 3U) == (uint32_t)NNP_ACT_FWD_PORT) {
		uint8_t dp = (uint8_t)((r28 >> 6) & 0x3fU);

		if (dp == pkt->in_port6) {
			r28 = (r28 & ~((1U << 17) | (3U << 18))) |
			      ((uint32_t)NNP_ACT_PUNT_CPU << 18);
			r29 &= ~(0x01ffU << 12);
		} else if (dp == 6U) {
			r28 |= (1U << 17);
			if ((r25 & 0xffffU) == 0U)
				r25 = (r25 & 0xffff0000U) | 0x0401U;
		} else if (is_nnp && dp == NNP_NNP_FTTR_UNI_PORT) {
			uint16_t gem = drv_sim_resolve_fttr_downstream_gem(
				drv, pkt, eff_vid12, out,
				&dst_iso, &dst_iso_grp);

			r25 = (r25 & 0xffff0000U) | gem;
		}
	}

	return nnp_eval_egress_common_tail(r28, r29, r25, cur_len,
					      false, &out->tail);
}

/* ============================================================================
 * Interface 4C: `nnp_netdev` & Concise `nnp:` / `pon:` Status Lines
 * ========================================================================== */
uint64_t nnp_drv_netdev_features(const struct nnp_driver *drv,
				    bool is_pon_netdev, uint64_t raw_features)
{
	uint64_t clean;

	if (!drv || !drv->fw_loaded)
		return raw_features & ~(NNP_NETIF_F_IP_CSUM |
					NNP_NETIF_F_IPV6_CSUM |
					NNP_NETIF_F_HW_CSUM);
	clean = nnp_sanitize_netdev_features(&drv->manifest, raw_features);
	if (is_pon_netdev)
		clean |= NNP_NETIF_F_HW_TC;
	return clean;
}

int nnp_drv_format_nnp_log_line(const struct nnp_driver *drv,
				   char *buf, size_t cap)
{
	if (!drv || !buf || cap == 0U)
		return -EINVAL;
#ifdef __KERNEL__
	return scnprintf(
		buf, cap,
		"nnp: v2 chip=0x%04x end_pc=%u feat=0x%03x zcam=%u/%u cuckoo=%u iram_rt=%u\n",
		drv->manifest.hdr.chip_id, drv->manifest.hdr.pipeline_end_pc,
		drv->sdt0_mgr.active_feat_mask[1], drv->zcam_ledger.total_active,
		drv->zcam_ledger.total_quota_limit,
		drv->zcam_ledger.cuckoo_relocations, drv->iram_writes_runtime);
#else
	return snprintf(
		buf, cap,
		"nnp: v2 chip=0x%04x end_pc=%u feat=0x%03x zcam=%u/%u cuckoo=%u iram_rt=%u\n",
		drv->manifest.hdr.chip_id, drv->manifest.hdr.pipeline_end_pc,
		drv->sdt0_mgr.active_feat_mask[1], drv->zcam_ledger.total_active,
		drv->zcam_ledger.total_quota_limit,
		drv->zcam_ledger.cuckoo_relocations, drv->iram_writes_runtime);
#endif
}

int nnp_drv_format_pon_log_line(const struct nnp_driver *drv,
				   char *buf, size_t cap)
{
	if (!drv || !buf || cap == 0U)
		return -EINVAL;
#ifdef __KERNEL__
	return scnprintf(
		buf, cap,
		"pon: dev=%s present=%u clk=%u xgmac=%u los=%u cdr=%u eth_tx=%u omci_tx=%u\n",
		drv->pon.ifname, drv->pon.present_in_fw ? 1U : 0U,
		drv->pon.pon_clk_enabled ? 1U : 0U,
		drv->pon.xgmac_58000_ready ? 1U : 0U,
		drv->pon.serdes_los ? 1U : 0U,
		drv->pon.serdes_cdr_locked ? 1U : 0U,
		drv->pon.eth_tx_cnt, drv->pon.omci_tx_cnt);
#else
	return snprintf(
		buf, cap,
		"pon: dev=%s present=%u clk=%u xgmac=%u los=%u cdr=%u eth_tx=%u omci_tx=%u\n",
		drv->pon.ifname, drv->pon.present_in_fw ? 1U : 0U,
		drv->pon.pon_clk_enabled ? 1U : 0U,
		drv->pon.xgmac_58000_ready ? 1U : 0U,
		drv->pon.serdes_los ? 1U : 0U,
		drv->pon.serdes_cdr_locked ? 1U : 0U,
		drv->pon.eth_tx_cnt, drv->pon.omci_tx_cnt);
#endif
}

/* ============================================================================
 * M11 Mathematical Compression Firmware A/B Equivalence & Telemetry Comparator
 * ========================================================================== */
int nnp_drv_compute_fw_slot_metrics(
	const uint8_t *fw_buf, size_t fw_len,
	const struct nnp_parsed_manifest *mf,
	struct nnp_fw_slot_metrics *out)
{
	uint16_t max_pc, end_pc, pc;
	uint16_t nops = 0U, non_idle_p = 0U, non_idle_t = 0U;

	if (!fw_buf || !mf || !out)
		return -EINVAL;
	max_pc = mf->hdr.max_pc;
	end_pc = mf->hdr.pipeline_end_pc;
	if (max_pc == 0U || end_pc == 0U || end_pc > max_pc ||
	    fw_len < (size_t)max_pc * 8U)
		return -EINVAL;

	for (pc = 0U; pc < max_pc; ++pc) {
		uint64_t w = drv_le64(fw_buf + (size_t)pc * 8U);

		if (w != NNP_INST_IDLE_WORD59) {
			non_idle_t++;
			if (pc < end_pc) {
				non_idle_p++;
				if (w == NNP_INST_NOP_WORD59)
					nops++;
			}
		}
	}

	memset(out, 0, sizeof(*out));
	out->chip_id = mf->hdr.chip_id;
	out->max_pc = max_pc;
	out->pipeline_end_pc = end_pc;
	out->nop_slots = nops;
	out->non_idle_pipe = non_idle_p;
	out->non_idle_total = non_idle_t;
	out->nop_permille = (uint16_t)(((uint32_t)nops * 1000U +
					((uint32_t)end_pc / 2U)) /
				       (uint32_t)end_pc);
	out->flags = mf->hdr.flags;
	out->wcet_cycles = mf->hdr.pipeline_wcet_cycles;
	out->supported_feature_mask = mf->hdr.supported_feature_mask;
	out->table_count = mf->table_count;
	out->total_bytes = (uint32_t)fw_len;
	return 0;
}

static bool drv_logical_tables_abi_equal(
	const struct nnp_parsed_manifest *a,
	const struct nnp_parsed_manifest *b)
{
	uint16_t i;

	if (a->table_count != b->table_count)
		return false;
	for (i = 0U; i < a->table_count; ++i) {
		const struct nnp_logical_table_entry *ta = &a->tables[i];
		const struct nnp_logical_table_entry *tb = &b->tables[i];

		if (ta->logical_table_id != tb->logical_table_id ||
		    ta->hw_sdt_no != tb->hw_sdt_no ||
		    ta->storage_type != tb->storage_type ||
		    ta->key_bytes != tb->key_bytes ||
		    ta->row_bytes != tb->row_bytes ||
		    ta->zcam_tid5 != tb->zcam_tid5 ||
		    ta->zcam_cell_mask5 != tb->zcam_cell_mask5 ||
		    ta->base_blk_or_cap != tb->base_blk_or_cap ||
		    ta->depth_entries != tb->depth_entries ||
		    ta->c11_abi_hash64 != tb->c11_abi_hash64)
			return false;
	}
	return true;
}

static uint32_t drv_collect_gate_feat_mask(
	const struct nnp_parsed_manifest *mf)
{
	uint32_t mask = 0U;
	uint16_t i;

	for (i = 0U; i < mf->gate_count; ++i) {
		if (mf->gates[i].feat_bit < 32U)
			mask |= (1U << mf->gates[i].feat_bit);
	}
	return mask;
}

int nnp_drv_compare_firmwares(
	struct nnp_fw_compare_ws *ws,
	const uint8_t *base_buf, size_t base_len,
	const uint8_t *mc_buf, size_t mc_len,
	bool verify_canonical_abi,
	struct nnp_fw_ab_report *out_rep)
{
	const uint8_t *bmf_ptr = NULL, *mmf_ptr = NULL;
	size_t bmf_len = 0U, mmf_len = 0U;
	uint8_t b_sha[32], m_sha[32];
	uint16_t mode_mask;
	int rc;

	if (!ws || !base_buf || !mc_buf || !out_rep)
		return -EINVAL;

	memset(ws, 0, sizeof(*ws));
	memset(out_rep, 0, sizeof(*out_rep));

	/* Gate 1: Full Part A/B/C cryptographic + 0x0305 IRAM CBR13 audit on BOTH images */
	rc = nnp_audit_and_locate_manifest(base_buf, base_len, 0U,
					      &bmf_ptr, &bmf_len, b_sha);
	if (rc != 0)
		return rc;
	rc = nnp_parse_pipeline_manifest(bmf_ptr, bmf_len, 0U, b_sha,
					    verify_canonical_abi, &ws->base_mf);
	if (rc != 0)
		return rc;
	rc = nnp_verify_feature_gates_in_iram(base_buf, base_len,
						 &ws->base_mf);
	if (rc != 0)
		return rc;

	rc = nnp_audit_and_locate_manifest(mc_buf, mc_len, 0U,
					      &mmf_ptr, &mmf_len, m_sha);
	if (rc != 0)
		return rc;
	rc = nnp_parse_pipeline_manifest(mmf_ptr, mmf_len, 0U, m_sha,
					    verify_canonical_abi, &ws->mc_mf);
	if (rc != 0)
		return rc;
	rc = nnp_verify_feature_gates_in_iram(mc_buf, mc_len, &ws->mc_mf);
	if (rc != 0)
		return rc;

	/* Gate 2: Target SoC chip_id equivalence (`FG-MC-21`) */
	if (ws->base_mf.hdr.chip_id != ws->mc_mf.hdr.chip_id)
		return -EXDEV;

	/* Gate 3: Mode flags equivalence (PON vs ETH, Prod vs Probe, NO_SPA15_CSUM) */
	mode_mask = (uint16_t)(NNP_MF_FLAG_HAS_PON |
			       NNP_MF_FLAG_IS_PROBE_FW |
			       NNP_MF_FLAG_NO_SPA15_CSUM);
	if (((ws->base_mf.hdr.flags ^ ws->mc_mf.hdr.flags) & mode_mask) != 0U)
		return -EINVAL;

	/* Gate 4: Supported & default enabled feature masks equivalence */
	if (ws->base_mf.hdr.supported_feature_mask !=
	    ws->mc_mf.hdr.supported_feature_mask ||
	    ws->base_mf.hdr.default_enabled_feature_mask !=
	    ws->mc_mf.hdr.default_enabled_feature_mask)
		return -EPROTO;

	/* Gate 5: 15-table `0x0301` schema & `c11_abi_hash64` equivalence */
	if (!drv_logical_tables_abi_equal(&ws->base_mf, &ws->mc_mf))
		return -EILSEQ;

	/* Gate 6: `0x0304` C11 ABI header provenance lock equivalence */
	if (ws->base_mf.provenance_verified != ws->mc_mf.provenance_verified ||
	    (verify_canonical_abi && !ws->mc_mf.provenance_verified))
		return -EILSEQ;

	/* Gate 7: `0x0305` feature-gate PC descriptor set equivalence */
	if (ws->base_mf.gate_count != ws->mc_mf.gate_count ||
	    drv_collect_gate_feat_mask(&ws->base_mf) !=
	    drv_collect_gate_feat_mask(&ws->mc_mf))
		return -EPROTO;

	rc = nnp_drv_compute_fw_slot_metrics(base_buf, base_len,
						&ws->base_mf, &out_rep->base);
	if (rc != 0)
		return rc;
	rc = nnp_drv_compute_fw_slot_metrics(mc_buf, mc_len,
						&ws->mc_mf, &out_rep->mc);
	if (rc != 0)
		return rc;

	out_rep->delta_end_pc =
		(int32_t)out_rep->mc.pipeline_end_pc -
		(int32_t)out_rep->base.pipeline_end_pc;
	out_rep->delta_nop_slots =
		(int32_t)out_rep->mc.nop_slots -
		(int32_t)out_rep->base.nop_slots;
	out_rep->delta_nop_permille =
		(int32_t)out_rep->mc.nop_permille -
		(int32_t)out_rep->base.nop_permille;
	out_rep->delta_wcet_cycles =
		(int32_t)out_rep->mc.wcet_cycles -
		(int32_t)out_rep->base.wcet_cycles;
	out_rep->delta_total_bytes =
		(int32_t)out_rep->mc.total_bytes -
		(int32_t)out_rep->base.total_bytes;
	out_rep->slot_saved_permille =
		((int32_t)out_rep->base.pipeline_end_pc -
		 (int32_t)out_rep->mc.pipeline_end_pc) * 1000 /
		(int32_t)out_rep->base.pipeline_end_pc;
	out_rep->wcet_saved_permille =
		(out_rep->base.wcet_cycles > 0U) ?
		(((int32_t)out_rep->base.wcet_cycles -
		  (int32_t)out_rep->mc.wcet_cycles) * 1000 /
		 (int32_t)out_rep->base.wcet_cycles) : 0;
	out_rep->abi_15table_identical = true;
	out_rep->provenance_identical = ws->mc_mf.provenance_verified;
	out_rep->feature_gates_equivalent = true;
	return 0;
}

int nnp_drv_format_ab_report(
	const struct nnp_fw_ab_report *rep,
	bool json_mode, char *buf, size_t cap)
{
#ifdef __KERNEL__
#define NNP_FMT_BUF scnprintf
#else
#define NNP_FMT_BUF snprintf
#endif
	if (!rep || !buf || cap == 0U)
		return -EINVAL;
	if (json_mode) {
		return NNP_FMT_BUF(
			buf, cap,
			"{\n"
			"  \"chip_id\": \"0x%04x\",\n"
			"  \"has_pon\": %s,\n"
			"  \"is_probe_fw\": %s,\n"
			"  \"supported_feature_mask\": \"0x%03x\",\n"
			"  \"table_count\": %u,\n"
			"  \"abi_15table_identical\": %s,\n"
			"  \"provenance_identical\": %s,\n"
			"  \"feature_gates_equivalent\": %s,\n"
			"  \"baseline\": { \"end_pc\": %u, \"nop_slots\": %u, \"nop_permille\": %u, \"wcet_cycles\": %u, \"total_bytes\": %u },\n"
			"  \"compressed\": { \"end_pc\": %u, \"nop_slots\": %u, \"nop_permille\": %u, \"wcet_cycles\": %u, \"total_bytes\": %u },\n"
			"  \"delta\": { \"end_pc\": %d, \"nop_slots\": %d, \"nop_permille\": %d, \"wcet_cycles\": %d, \"total_bytes\": %d, \"slot_saved_permille\": %d, \"wcet_saved_permille\": %d }\n"
			"}\n",
			rep->base.chip_id,
			((rep->base.flags & NNP_MF_FLAG_HAS_PON) != 0U) ? "true" : "false",
			((rep->base.flags & NNP_MF_FLAG_IS_PROBE_FW) != 0U) ? "true" : "false",
			rep->base.supported_feature_mask,
			rep->base.table_count,
			rep->abi_15table_identical ? "true" : "false",
			rep->provenance_identical ? "true" : "false",
			rep->feature_gates_equivalent ? "true" : "false",
			rep->base.pipeline_end_pc, rep->base.nop_slots,
			rep->base.nop_permille, rep->base.wcet_cycles,
			rep->base.total_bytes,
			rep->mc.pipeline_end_pc, rep->mc.nop_slots,
			rep->mc.nop_permille, rep->mc.wcet_cycles,
			rep->mc.total_bytes,
			rep->delta_end_pc, rep->delta_nop_slots,
			rep->delta_nop_permille, rep->delta_wcet_cycles,
			rep->delta_total_bytes, rep->slot_saved_permille,
			rep->wcet_saved_permille);
	}
	return NNP_FMT_BUF(
		buf, cap,
		"ab_compare chip=0x%04x pon=%u probe=%u feat=0x%03x tables=%u abi_ok=%u gates_ok=%u | "
		"end_pc=%u->%u (%d, -%d.%d%%) | nop=%u(%u permille)->%u(%u permille) (%d permille) | "
		"wcet=%u->%u (%d, -%d.%d%%) | bytes=%u->%u (%d)\n",
		rep->base.chip_id,
		((rep->base.flags & NNP_MF_FLAG_HAS_PON) != 0U) ? 1U : 0U,
		((rep->base.flags & NNP_MF_FLAG_IS_PROBE_FW) != 0U) ? 1U : 0U,
		rep->base.supported_feature_mask,
		rep->base.table_count,
		rep->abi_15table_identical ? 1U : 0U,
		rep->feature_gates_equivalent ? 1U : 0U,
		rep->base.pipeline_end_pc, rep->mc.pipeline_end_pc,
		rep->delta_end_pc,
		rep->slot_saved_permille / 10,
		(rep->slot_saved_permille >= 0) ? (rep->slot_saved_permille % 10) : 0,
		rep->base.nop_slots, rep->base.nop_permille,
		rep->mc.nop_slots, rep->mc.nop_permille,
		rep->delta_nop_permille,
		rep->base.wcet_cycles, rep->mc.wcet_cycles,
		rep->delta_wcet_cycles,
		rep->wcet_saved_permille / 10,
		(rep->wcet_saved_permille >= 0) ? (rep->wcet_saved_permille % 10) : 0,
		rep->base.total_bytes, rep->mc.total_bytes,
		rep->delta_total_bytes);
#undef NNP_FMT_BUF
}

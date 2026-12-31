/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * nnp_zcam5120.c — NNP Unified 5,120-Cell 20-Way + Bounded 8-Hop MBB
 * Cuckoo ZCAM Ledger, 9-Bit Shared `SDT 4` (Routed-WOE Folded), Root-Last /
 * Root-First Flow Compiler (`SDT 2/3/9`), `M3` Security/QoS Table Compilers
 * (`SDT 14` ACL, `SDT 7` DDoS, `SDT 11` SQM DSCP, `SDT 26` `344.064 MHz` PLCR),
 * and `EGRESS_COMMON_TAIL` Twin.
 *
 * Strictly `< 512B` AArch64 stack frame per function (`-Wframe-larger-than=512`).
 */
#include "nnp_zcam5120.h"

static uint16_t z_le16_mem(uint16_t v)
{
	uint8_t b[2];
	uint16_t out;

	b[0] = (uint8_t)(v & 0xffU);
	b[1] = (uint8_t)(v >> 8);
	memcpy(&out, b, sizeof(out));
	return out;
}

static uint16_t z_be16_mem(uint16_t v)
{
	uint8_t b[2];
	uint16_t out;

	b[0] = (uint8_t)(v >> 8);
	b[1] = (uint8_t)(v & 0xffU);
	memcpy(&out, b, sizeof(out));
	return out;
}

static uint32_t z_le32_mem(uint32_t v)
{
	uint8_t b[4];
	uint32_t out;

	b[0] = (uint8_t)(v & 0xffU);
	b[1] = (uint8_t)((v >> 8) & 0xffU);
	b[2] = (uint8_t)((v >> 16) & 0xffU);
	b[3] = (uint8_t)((v >> 24) & 0xffU);
	memcpy(&out, b, sizeof(out));
	return out;
}

static void z_put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
	p[2] = (uint8_t)((v >> 16) & 0xffU);
	p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static uint32_t z_rotl32(uint32_t x, unsigned int sh)
{
	return (x << sh) | (x >> (32U - sh));
}

static uint16_t z_ones_comp_add16(uint16_t a, uint16_t b)
{
	uint32_t s = (uint32_t)a + (uint32_t)b;

	s = (s & 0xffffU) + (s >> 16);
	s = (s & 0xffffU) + (s >> 16);
	return (uint16_t)s;
}

static uint16_t z_rfc1624_addend16(const uint16_t *old_w, const uint16_t *new_w,
				   size_t cnt)
{
	uint16_t acc = 0U;
	size_t i;

	for (i = 0U; i < cnt; ++i) {
		acc = z_ones_comp_add16(acc, (uint16_t)(~old_w[i]));
		acc = z_ones_comp_add16(acc, new_w[i]);
	}
	return (acc == 0xffffU) ? 0U : acc;
}

uint16_t nnp_zcam_crc16_rev49_poly(uint8_t zcam_tid5, const uint8_t *key_rw,
				      uint8_t key_bytes, uint16_t poly)
{
	uint8_t in[49];
	uint16_t crc = 0U;
	int i, b;

	memset(in, 0, sizeof(in));
	in[0] = (uint8_t)(zcam_tid5 & 0x1fU);
	if (key_rw && key_bytes > 0U && key_bytes <= 48U)
		memcpy(&in[1], key_rw, key_bytes);

	for (i = 48; i >= 0; --i) {
		crc ^= (uint16_t)((uint16_t)in[i] << 8);
		for (b = 0; b < 8; ++b)
			crc = (crc & 0x8000U) ? (uint16_t)((crc << 1) ^ poly) :
						(uint16_t)(crc << 1);
	}
	return crc;
}

int nnp_zcam_pack_key_rw(const uint8_t *logical_key, uint8_t key_bytes,
			    uint8_t row_bytes, uint8_t out_rw_key[48])
{
	uint8_t nwords, w;

	if (!logical_key || !out_rw_key)
		return -EINVAL;
	if (key_bytes == 0U || (key_bytes & 3U) != 0U || key_bytes > 48U ||
	    (row_bytes != 16U && row_bytes != 32U))
		return -EINVAL;
	/* FG-107 / FG-119: 1B tag + key_bytes + row_bytes <= 64B physical cell */
	if (1U + (uint32_t)key_bytes + (uint32_t)row_bytes > 64U)
		return -EMSGSIZE;

	memset(out_rw_key, 0, 48U);
	nwords = (uint8_t)(key_bytes >> 2);
	for (w = 0U; w < nwords; ++w) {
		uint8_t src_w = (uint8_t)(nwords - 1U - w);

		memcpy(out_rw_key + (size_t)w * 4U,
		       logical_key + (size_t)src_w * 4U, 4U);
	}
	return 0;
}

int nnp_zcam_encode_hw_cell64(uint8_t zcam_tid5, const uint8_t *key_rw,
				 uint8_t key_bytes, const uint8_t *val_le,
				 uint8_t row_bytes, uint8_t out_cell64[64],
				 uint8_t *out_width_code, uint8_t *out_cell_bytes)
{
	uint32_t need, cell_bytes, rem, rwords, w;
	uint8_t width_code;

	if (!key_rw || !val_le || !out_cell64 || zcam_tid5 >= 32U)
		return -EINVAL;
	if (key_bytes == 0U || (key_bytes & 3U) != 0U || key_bytes > 48U ||
	    (row_bytes != 16U && row_bytes != 32U))
		return -EINVAL;
	need = 1U + (uint32_t)key_bytes + (uint32_t)row_bytes;
	if (need > 64U)
		return -EMSGSIZE;
	/* FG-107: ZCAM HIT clears word0[31] == 0 (`val_le[3] & 0x80`) */
	if ((val_le[3] & 0x80U) != 0U)
		return -EINVAL;

	width_code = (key_bytes <= 8U && need <= 16U) ? 1U :
		     (key_bytes <= 16U && need <= 32U) ? 2U : 3U;
	cell_bytes = 16U << (width_code - 1U);
	rem = cell_bytes - (uint32_t)key_bytes;
	rwords = (uint32_t)row_bytes >> 2;

	memset(out_cell64, 0, 64U);
	out_cell64[cell_bytes - 1U] = (uint8_t)(0x80U |
						((width_code & 3U) << 5) |
						(zcam_tid5 & 0x1fU));
	memcpy(out_cell64 + (rem - 1U), key_rw, key_bytes);
	for (w = 0U; w < rwords; ++w) {
		uint32_t pos = rem - 5U - 4U * w;

		memcpy(out_cell64 + pos, val_le + 4U * w, 4U);
	}
	if (out_width_code)
		*out_width_code = width_code;
	if (out_cell_bytes)
		*out_cell_bytes = (uint8_t)cell_bytes;
	return 0;
}

static uint16_t z_linear_idx(uint8_t zblock, uint8_t zcell, uint8_t zaddr)
{
	return (uint16_t)((((uint16_t)zblock * NNP_ZCAM_CELLS_PER_BLK) +
			   (uint16_t)zcell) * NNP_ZCAM_ADDRS +
			  (uint16_t)zaddr);
}

static struct nnp_zcam_coord z_coord_from_linear(uint16_t lin)
{
	struct nnp_zcam_coord c;
	uint16_t bc = (uint16_t)(lin / NNP_ZCAM_ADDRS);

	c.zblock = (uint8_t)(bc / NNP_ZCAM_CELLS_PER_BLK);
	c.zcell = (uint8_t)(bc % NNP_ZCAM_CELLS_PER_BLK);
	c.zaddr = (uint8_t)(lin % NNP_ZCAM_ADDRS);
	c.pad0 = 0U;
	c.linear_idx = lin;
	return c;
}

unsigned int nnp_zcam5120_compute_ways_for_chip(
	uint16_t chip_id, uint8_t zcam_tid5, uint8_t cell_mask5,
	const uint8_t *key_rw, uint8_t key_bytes,
	struct nnp_zcam_coord out_ways[NNP_ZCAM_MAX_WAYS])
{
	bool is_132 = (chip_id == NNP_CHIP_ZX279132);
	uint8_t max_zc = is_132 ? NNP_ZX279132_ZCAM_CELLS_PER_BLK :
				  NNP_ZCAM_CELLS_PER_BLK;
	uint8_t eff_mask5 = (uint8_t)(cell_mask5 & (is_132 ? 0x0fU : 0x1fU));
	uint16_t crc_even = nnp_zcam_crc16_rev49_poly(zcam_tid5, key_rw,
							 key_bytes, 0x1021U);
	uint16_t crc_odd = nnp_zcam_crc16_rev49_poly(zcam_tid5, key_rw,
							key_bytes, 0x8005U);
	unsigned int n = 0U;
	uint8_t zc, zb;

	for (zc = 0U; zc < max_zc; ++zc) {
		if ((eff_mask5 & (1U << zc)) == 0U)
			continue;
		for (zb = 0U; zb < NNP_ZCAM_BLOCKS; ++zb) {
			uint16_t crc = ((zb & 1U) == 0U) ? crc_even : crc_odd;
			uint8_t za = (uint8_t)((crc >> zc) & 0xffU);
			uint16_t lin = z_linear_idx(zb, zc, za);
			bool dup = false;
			unsigned int k;

			for (k = 0U; k < n; ++k) {
				if (out_ways[k].linear_idx == lin) {
					dup = true;
					break;
				}
			}
			if (!dup) {
				out_ways[n].zblock = zb;
				out_ways[n].zcell = zc;
				out_ways[n].zaddr = za;
				out_ways[n].pad0 = 0U;
				out_ways[n].linear_idx = lin;
				n++;
			}
		}
	}
	return n;
}

unsigned int nnp_zcam5120_compute_ways(
	uint8_t zcam_tid5, uint8_t cell_mask5,
	const uint8_t *key_rw, uint8_t key_bytes,
	struct nnp_zcam_coord out_ways[NNP_ZCAM_MAX_WAYS])
{
	return nnp_zcam5120_compute_ways_for_chip(
		NNP_CHIP_ZX279133, zcam_tid5, cell_mask5, key_rw, key_bytes,
		out_ways);
}

int nnp_zcam_pack_aged_resp_checked(const uint8_t *resp_le,
				       uint8_t row_bytes,
				       uint32_t age_idx,
				       uint8_t out_le[32])
{
	uint8_t rev[32], packed[35];
	uint32_t rwords, n, tail, trailing_w, i, w;

	if (!resp_le || !out_le || (row_bytes != 16U && row_bytes != 32U) ||
	    (resp_le[3] & 0x80U) != 0U)
		return -EINVAL;
	trailing_w = (uint32_t)resp_le[row_bytes - 4U] |
		     ((uint32_t)resp_le[row_bytes - 3U] << 8) |
		     ((uint32_t)resp_le[row_bytes - 2U] << 16) |
		     ((uint32_t)resp_le[row_bytes - 1U] << 24);
	if ((trailing_w & 0x3ffffU) != 0U)
		return -EINVAL;

	rwords = (uint32_t)row_bytes >> 2;
	n = (uint32_t)row_bytes;
	memset(rev, 0, sizeof(rev));
	memset(packed, 0, sizeof(packed));
	memset(out_le, 0, 32U);
	for (w = 0U; w < rwords; ++w)
		memcpy(&rev[(rwords - 1U - w) * 4U], &resp_le[w * 4U], 4U);
	for (i = 0U; i < n - 1U; ++i) {
		packed[i] |= (uint8_t)((rev[i] & 0x03U) << 6);
		packed[i + 1U] |= (uint8_t)(rev[i] >> 2);
	}
	tail = ((age_idx & 0x3ffffU) << 13) |
	       (((uint32_t)rev[n - 1U] & 0x7fU) << 6);
	packed[n - 1U] = (uint8_t)(packed[n - 1U] + (tail & 0xffU));
	packed[n] = (uint8_t)((tail >> 8) & 0xffU);
	packed[n + 1U] = (uint8_t)((tail >> 16) & 0xffU);
	packed[n + 2U] = (uint8_t)((tail >> 24) & 0xffU);
	for (w = 0U; w < rwords; ++w)
		memcpy(&out_le[w * 4U],
		       &packed[3U + (rwords - 1U - w) * 4U], 4U);
	return 0;
}

int nnp_zcam5120_init_from_manifest(struct nnp_zcam5120_ledger *ledger,
				       const struct nnp_parsed_manifest *mf)
{
	bool is_132;
	uint32_t chip_max_cells;
	uint16_t i;

	if (!ledger || !mf)
		return -EINVAL;
	is_132 = (mf->hdr.chip_id == NNP_CHIP_ZX279132);
	chip_max_cells = is_132 ? NNP_ZX279132_ZCAM_TOTAL_CELLS :
				  NNP_ZCAM_TOTAL_CELLS;
	if (mf->total_zcam_quota > chip_max_cells)
		return -ENOSPC;

	memset(ledger, 0, sizeof(*ledger));
	ledger->chip_id = mf->hdr.chip_id;
	ledger->now_epoch16 = 1U;
	ledger->active_gen4 = 1U;
	ledger->total_quota_limit = mf->total_zcam_quota;

	for (i = 0U; i < mf->table_count; ++i) {
		const struct nnp_logical_table_entry *te = &mf->tables[i];
		uint8_t sdt = te->hw_sdt_no;
		uint8_t eff_mask5;

		if (te->storage_type != NNP_STORAGE_ZCAM_HASH)
			continue;
		if (sdt >= 128U)
			return -EINVAL;
		/* CP-W1->W2-M9-02: ZX279132 silicon is 16-Way (zcell 0..3, no zcell 4)! */
		eff_mask5 = (uint8_t)(te->zcam_cell_mask5 &
				      (is_132 ? 0x0fU : 0x1fU));
		if (eff_mask5 == 0U)
			return -EINVAL;
		ledger->sdt_bound[sdt] = 1U;
		ledger->sdt_tid5[sdt] = te->zcam_tid5;
		ledger->sdt_cell_mask5[sdt] = eff_mask5;
		ledger->sdt_key_bytes[sdt] = te->key_bytes;
		ledger->sdt_row_bytes[sdt] = te->row_bytes;
		ledger->sdt_cap[sdt] = te->base_blk_or_cap;
	}
	ledger->bound_from_manifest = 1U;
	return 0;
}

static void z_cuckoo_rollback_mbb(struct nnp_zcam5120_ledger *ledger,
				  nnp_zcam_hw_write_fn hw_write,
				  void *hw_ctx)
{
	struct nnp_cuckoo_workspace *ws = &ledger->cuckoo_ws;
	uint8_t zero32[32];
	int m;

	memset(zero32, 0, sizeof(zero32));
	for (m = (int)ws->rollback_cnt - 1; m >= 0; --m) {
		uint16_t d_lin = ws->rollback_dst[m];
		const struct nnp_zcam5120_cell *prev = &ws->rollback_prev[m];
		const struct nnp_zcam5120_cell *cur = &ledger->cells[d_lin];
		struct nnp_zcam_coord dc = z_coord_from_linear(d_lin);

		if (prev->occupied) {
			if (hw_write) {
				(void)hw_write(hw_ctx, prev->owner_sdt_no,
					       prev->zcam_tid5, dc.zblock,
					       dc.zcell, dc.zaddr,
					       prev->key_rw, prev->key_bytes,
					       prev->val_le, prev->row_bytes,
					       true);
			}
			ledger->cells[d_lin] = *prev;
		} else {
			if (hw_write && cur->occupied) {
				(void)hw_write(hw_ctx, cur->owner_sdt_no,
					       cur->zcam_tid5, dc.zblock,
					       dc.zcell, dc.zaddr,
					       cur->key_rw, cur->key_bytes,
					       zero32, cur->row_bytes, false);
				ledger->hw_delete_calls++;
			}
			memset(&ledger->cells[d_lin], 0,
			       sizeof(ledger->cells[d_lin]));
		}
	}
	ws->rollback_cnt = 0U;
}

static int z_cuckoo_relocate_mbb(
	struct nnp_zcam5120_ledger *ledger,
	const struct nnp_zcam_coord *root_ways, unsigned int nroot,
	nnp_zcam_hw_write_fn hw_write, void *hw_ctx,
	struct nnp_zcam_coord *out_freed)
{
	struct nnp_cuckoo_workspace *ws = &ledger->cuckoo_ws;
	unsigned int head = 0U, tail = 0U, i, w, k;

	ws->rollback_cnt = 0U;
	for (i = 0U; i < nroot && tail < NNP_CUCKOO_BFS_CAP; ++i) {
		uint16_t lin = root_ways[i].linear_idx;

		if (ledger->cells[lin].pinned_no_cuckoo)
			continue;
		ws->q_linear[tail] = lin;
		ws->q_parent[tail] = -1;
		ws->q_depth[tail] = 1U;
		tail++;
	}

	while (head < tail) {
		uint16_t cur_lin = ws->q_linear[head];
		uint8_t cur_depth = ws->q_depth[head];
		const struct nnp_zcam5120_cell *cur = &ledger->cells[cur_lin];
		int cur_qidx = (int)head;
		unsigned int nalt;

		head++;
		if (cur_depth > NNP_ZCAM_MAX_CUCKOO_HOPS)
			continue;

		nalt = nnp_zcam5120_compute_ways_for_chip(
			ledger->chip_id, cur->zcam_tid5, cur->cell_mask5,
			cur->key_rw, cur->key_bytes, ws->alt_ways);
		for (w = 0U; w < nalt; ++w) {
			uint16_t cand_lin = ws->alt_ways[w].linear_idx;
			bool visited = false;

			for (k = 0U; k < tail; ++k) {
				if (ws->q_linear[k] == cand_lin) {
					visited = true;
					break;
				}
			}
			if (visited)
				continue;

			if (!ledger->cells[cand_lin].occupied) {
				uint16_t dst_lin = cand_lin;
				int p = cur_qidx;

				while (p >= 0) {
					uint16_t src_lin = ws->q_linear[(unsigned int)p];
					const struct nnp_zcam5120_cell *src =
						&ledger->cells[src_lin];
					struct nnp_zcam_coord dc =
						z_coord_from_linear(dst_lin);
					uint8_t rb_idx = ws->rollback_cnt;

					ws->rollback_dst[rb_idx] = dst_lin;
					ws->rollback_prev[rb_idx] = ledger->cells[dst_lin];

					if (hw_write) {
						int rc = hw_write(
							hw_ctx,
							src->owner_sdt_no,
							src->zcam_tid5,
							dc.zblock, dc.zcell,
							dc.zaddr,
							src->key_rw,
							src->key_bytes,
							src->val_le,
							src->row_bytes, true);
						if (rc != 0) {
							ledger->hw_errors++;
							z_cuckoo_rollback_mbb(
								ledger,
								hw_write,
								hw_ctx);
							return rc;
						}
						ledger->hw_write_calls++;
					}
					ledger->cells[dst_lin] = *src;
					ws->rollback_cnt++;
					ledger->cuckoo_step_writes++;
					dst_lin = src_lin;
					p = (int)ws->q_parent[(unsigned int)p];
				}

				ws->saved_root = ledger->cells[dst_lin];
				memset(&ledger->cells[dst_lin], 0,
				       sizeof(ledger->cells[dst_lin]));
				ledger->cuckoo_relocations++;
				*out_freed = z_coord_from_linear(dst_lin);
				return 0;
			}

			if (!ledger->cells[cand_lin].pinned_no_cuckoo &&
			    cur_depth < NNP_ZCAM_MAX_CUCKOO_HOPS &&
			    tail < NNP_CUCKOO_BFS_CAP) {
				ws->q_linear[tail] = cand_lin;
				ws->q_parent[tail] = (int16_t)cur_qidx;
				ws->q_depth[tail] = (uint8_t)(cur_depth + 1U);
				tail++;
			}
		}
	}

	return -ENOSPC;
}

int nnp_zcam5120_upsert(struct nnp_zcam5120_ledger *ledger,
			   uint8_t hw_sdt_no, const uint8_t *key_rw,
			   uint8_t key_bytes, const uint8_t *val_le,
			   uint8_t row_bytes, bool pinned_no_cuckoo,
			   nnp_zcam_hw_write_fn hw_write, void *hw_ctx,
			   struct nnp_zcam_coord *out_coord)
{
	struct nnp_zcam_coord ways[NNP_ZCAM_MAX_WAYS];
	struct nnp_zcam_coord chosen;
	uint8_t tid5, mask5;
	unsigned int nways, i;
	bool found_free = false;
	int rc;

	if (!ledger || !ledger->bound_from_manifest || !key_rw || !val_le ||
	    hw_sdt_no >= 128U || !ledger->sdt_bound[hw_sdt_no])
		return -EINVAL;
	if (key_bytes != ledger->sdt_key_bytes[hw_sdt_no] ||
	    row_bytes != ledger->sdt_row_bytes[hw_sdt_no])
		return -EINVAL;
	if ((val_le[3] & 0x80U) != 0U)
		return -EINVAL; /* FG-107 */

	tid5 = ledger->sdt_tid5[hw_sdt_no];
	mask5 = ledger->sdt_cell_mask5[hw_sdt_no];
	nways = nnp_zcam5120_compute_ways_for_chip(ledger->chip_id, tid5,
						      mask5, key_rw, key_bytes,
						      ways);
	if (nways == 0U)
		return -EINVAL;

	/* 1. In-place atomic overwrite if `(zcam_tid5, key_bytes, key_rw)` already active */
	for (i = 0U; i < nways; ++i) {
		struct nnp_zcam5120_cell *c = &ledger->cells[ways[i].linear_idx];

		if (c->occupied && c->zcam_tid5 == tid5 &&
		    c->key_bytes == key_bytes &&
		    memcmp(c->key_rw, key_rw, key_bytes) == 0) {
			if (hw_write) {
				rc = hw_write(hw_ctx, hw_sdt_no, tid5,
					      ways[i].zblock, ways[i].zcell,
					      ways[i].zaddr, key_rw, key_bytes,
					      val_le, row_bytes, true);
				if (rc != 0) {
					ledger->hw_errors++;
					return rc;
				}
				ledger->hw_write_calls++;
			}
			c->pinned_no_cuckoo = pinned_no_cuckoo ? 1U : 0U;
			memset(c->val_le, 0, sizeof(c->val_le));
			memcpy(c->val_le, val_le, row_bytes);
			ledger->inplace_updates++;
			if (out_coord)
				*out_coord = ways[i];
			return 0;
		}
	}

	if (ledger->sdt_active[hw_sdt_no] >= ledger->sdt_cap[hw_sdt_no] ||
	    ledger->total_active >=
	    ((ledger->chip_id == NNP_CHIP_ZX279132) ?
	     NNP_ZX279132_ZCAM_TOTAL_CELLS : NNP_ZCAM_TOTAL_CELLS))
		return -ENOSPC;

	for (i = 0U; i < nways; ++i) {
		if (!ledger->cells[ways[i].linear_idx].occupied) {
			chosen = ways[i];
			found_free = true;
			break;
		}
	}

	if (!found_free) {
		rc = z_cuckoo_relocate_mbb(ledger, ways, nways, hw_write,
					   hw_ctx, &chosen);
		if (rc != 0) {
			if (rc == -ENOSPC)
				ledger->collision_exhausted++;
			return rc;
		}
	} else {
		ledger->cuckoo_ws.rollback_cnt = 0U;
		ledger->direct_inserts++;
	}

	if (hw_write) {
		rc = hw_write(hw_ctx, hw_sdt_no, tid5, chosen.zblock,
			      chosen.zcell, chosen.zaddr, key_rw, key_bytes,
			      val_le, row_bytes, true);
		if (rc != 0) {
			ledger->hw_errors++;
			if (!found_free) {
				ledger->cells[chosen.linear_idx] =
					ledger->cuckoo_ws.saved_root;
				if (ledger->cuckoo_relocations > 0U)
					ledger->cuckoo_relocations--;
				z_cuckoo_rollback_mbb(ledger, hw_write, hw_ctx);
			}
			return rc;
		}
		ledger->hw_write_calls++;
	}
	ledger->cuckoo_ws.rollback_cnt = 0U;

	{
		struct nnp_zcam5120_cell *dst = &ledger->cells[chosen.linear_idx];

		memset(dst, 0, sizeof(*dst));
		dst->occupied = 1U;
		dst->pinned_no_cuckoo = pinned_no_cuckoo ? 1U : 0U;
		dst->owner_sdt_no = hw_sdt_no;
		dst->zcam_tid5 = tid5;
		dst->cell_mask5 = mask5;
		dst->key_bytes = key_bytes;
		dst->row_bytes = row_bytes;
		memcpy(dst->key_rw, key_rw, key_bytes);
		memcpy(dst->val_le, val_le, row_bytes);
	}
	ledger->sdt_active[hw_sdt_no]++;
	ledger->total_active++;
	if (out_coord)
		*out_coord = chosen;
	return 0;
}

int nnp_zcam5120_lookup_sim(const struct nnp_zcam5120_ledger *ledger,
			       uint8_t zcam_tid5, uint8_t cell_mask5,
			       const uint8_t *key_rw, uint8_t key_bytes,
			       uint8_t out_val_le[32],
			       struct nnp_zcam_coord *out_hit_coord)
{
	struct nnp_zcam_coord ways[NNP_ZCAM_MAX_WAYS];
	unsigned int nways, i;

	if (!ledger || !key_rw || !out_val_le || zcam_tid5 >= 32U ||
	    key_bytes == 0U || key_bytes > 48U)
		return -EINVAL;

	nways = nnp_zcam5120_compute_ways_for_chip(ledger->chip_id,
						      zcam_tid5, cell_mask5,
						      key_rw, key_bytes, ways);
	for (i = 0U; i < nways; ++i) {
		const struct nnp_zcam5120_cell *c =
			&ledger->cells[ways[i].linear_idx];

		if (c->occupied && c->zcam_tid5 == zcam_tid5 &&
		    c->key_bytes == key_bytes &&
		    memcmp(c->key_rw, key_rw, key_bytes) == 0) {
			memset(out_val_le, 0, 32U);
			memcpy(out_val_le, c->val_le, c->row_bytes);
			out_val_le[3] &= 0x7fU; /* FG-107: ZCAM HIT clears BIT(31)=0 */
			if (out_hit_coord)
				*out_hit_coord = ways[i];
			return 0;
		}
	}

	/* FG-107: ZCAM MISS returns `0xc0000000` in word 0 */
	memset(out_val_le, 0, 32U);
	z_put_le32(out_val_le, 0xc0000000U);
	return -ENOENT;
}

int nnp_zcam5120_delete(struct nnp_zcam5120_ledger *ledger,
			   uint8_t hw_sdt_no, const uint8_t *key_rw,
			   uint8_t key_bytes,
			   nnp_zcam_hw_write_fn hw_write, void *hw_ctx)
{
	struct nnp_zcam_coord ways[NNP_ZCAM_MAX_WAYS];
	uint8_t zero32[32];
	uint8_t tid5, mask5;
	unsigned int nways, i;

	if (!ledger || !ledger->bound_from_manifest || !key_rw ||
	    hw_sdt_no >= 128U || !ledger->sdt_bound[hw_sdt_no] ||
	    key_bytes != ledger->sdt_key_bytes[hw_sdt_no])
		return -EINVAL;

	tid5 = ledger->sdt_tid5[hw_sdt_no];
	mask5 = ledger->sdt_cell_mask5[hw_sdt_no];
	nways = nnp_zcam5120_compute_ways_for_chip(ledger->chip_id, tid5,
						      mask5, key_rw, key_bytes,
						      ways);

	for (i = 0U; i < nways; ++i) {
		struct nnp_zcam5120_cell *c = &ledger->cells[ways[i].linear_idx];

		if (c->occupied && c->owner_sdt_no == hw_sdt_no &&
		    c->zcam_tid5 == tid5 && c->key_bytes == key_bytes &&
		    memcmp(c->key_rw, key_rw, key_bytes) == 0) {
			if (hw_write) {
				int rc;

				memset(zero32, 0, sizeof(zero32));
				rc = hw_write(hw_ctx, hw_sdt_no, tid5,
					      ways[i].zblock, ways[i].zcell,
					      ways[i].zaddr, key_rw, key_bytes,
					      zero32, c->row_bytes, false);
				if (rc != 0) {
					ledger->hw_errors++;
					return rc;
				}
				ledger->hw_delete_calls++;
			}
			memset(c, 0, sizeof(*c));
			if (ledger->sdt_active[hw_sdt_no] > 0U)
				ledger->sdt_active[hw_sdt_no]--;
			if (ledger->total_active > 0U)
				ledger->total_active--;
			return 0;
		}
	}
	return -ENOENT;
}

static bool z_is_legal_dst_port(uint8_t dst_port6)
{
	return (dst_port6 >= 1U && dst_port6 <= 6U) ||
	       (dst_port6 >= NNP_WOE_MIN_VPORT &&
		dst_port6 <= NNP_WOE_MAX_VPORT);
}

int nnp_compile_sdt4_nh(uint16_t nh_idx9, const struct nnp_nh_spec *spec,
			   uint32_t refcnt_shadow, uint8_t out_key_rw4[4],
			   struct nnp_sdt4_nh_encap_val *out_val_le)
{
	uint8_t rw_tmp[48];
	struct nnp_sdt4_nh_encap_key k;
	struct nnp_sdt4_nh_encap_val v;
	uint32_t w0, w7, mac_w1, mac_w2, mac_w3, le1, le2, le3;
	uint16_t mtu;
	int rc;

	if (!spec || !out_key_rw4 || !out_val_le)
		return -EINVAL;
	if (nh_idx9 == 0U || nh_idx9 > NNP_MAX_NH_INDEX)
		return -EINVAL;
	if (!z_is_legal_dst_port(spec->dst_port6) &&
	    !(spec->pon_uplink && spec->dst_port6 == 0U))
		return -EINVAL;
	if (spec->vlan_op > 3U)
		return -EINVAL;
	if (spec->pon_uplink && spec->woe_routed)
		return -EINVAL;
	if (spec->pon_uplink &&
	    ((spec->dst_port6 != 6U && spec->dst_port6 != 0U) ||
	     spec->pon_qid9 > 0x01ffU ||
	     spec->pon_gem_id == 0U))
		return -EINVAL;
	if (spec->woe_routed &&
	    (spec->dst_port6 < NNP_WOE_MIN_VPORT ||
	     spec->dst_port6 > NNP_WOE_MAX_VPORT ||
	     spec->woe_wcid12 == 0U || spec->woe_wcid12 > NNP_WOE_MAX_WCID_V23 ||
	     spec->woe_default_tid3 > 7U))
		return -EINVAL;
	if (spec->pppoe_push &&
	    (spec->pppoe_sid == 0U || spec->pppoe_sid == 0xffffU))
		return -EINVAL;
	if (spec->qinq_push &&
	    (spec->vlan_op != 1U || (spec->inner_tci & 0x0fffU) == 0U ||
	     (spec->inner_tci & 0x0fffU) == 0x0fffU))
		return -EINVAL;

	k.nh_index = z_le32_mem((uint32_t)nh_idx9);
	rc = nnp_zcam_pack_key_rw((const uint8_t *)&k, 4U, 32U, rw_tmp);
	if (rc != 0)
		return rc;
	memcpy(out_key_rw4, rw_tmp, 4U);

	w0 = ((uint32_t)spec->dst_port6 & NNP_NH_W0_PORT_MASK) |
	     (spec->rewrite_mac ? NNP_NH_W0_REWRITE_MAC : 0U) |
	     ((spec->vlan_op == 1U) ? NNP_NH_W0_VLAN_PUSH : 0U) |
	     ((spec->vlan_op == 2U) ? NNP_NH_W0_VLAN_POP : 0U) |
	     ((spec->vlan_op == 3U) ? NNP_NH_W0_VLAN_MANGLE : 0U) |
	     (spec->pppoe_push ? NNP_NH_W0_PPPOE_PUSH : 0U) |
	     (spec->qinq_push ? NNP_NH_W0_QINQ_PUSH : 0U) |
	     NNP_NH_W0_SW_VALID;
	if (spec->pon_uplink) {
		w0 |= NNP_NH_W0_PON_UPLINK |
		      (((uint32_t)spec->pon_qid9 & 0x01ffU) <<
		       NNP_NH_W0_PON_QID9_SHIFT);
	} else if (spec->woe_routed) {
		w0 |= NNP_NH_W0_WOE_ROUTED |
		      (spec->woe_use_dscp_tid ? NNP_NH_W0_WOE_USE_DSCP_TID : 0U) |
		      (((uint32_t)spec->woe_default_tid3 & 7U) <<
		       NNP_NH_W0_WOE_DEF_TID3_SHIFT) |
		      ((uint32_t)spec->woe_ba_mask8 <<
		       NNP_NH_W0_WOE_BA_MASK8_SHIFT);
	}
	w0 &= NNP_ZCAM_W0_HIT_SAFE_MASK;

	mtu = spec->mtu16 ? spec->mtu16 : (spec->pppoe_push ? 1492U : 1500U);
	memset(&v, 0, sizeof(v));
	v.encap_flags_port_pon_or_woe31 = z_le32_mem(w0);

	mac_w1 = ((uint32_t)spec->dmac[0] << 24) | ((uint32_t)spec->dmac[1] << 16) |
		 ((uint32_t)spec->dmac[2] << 8) | (uint32_t)spec->dmac[3];
	mac_w2 = ((uint32_t)spec->dmac[4] << 24) | ((uint32_t)spec->dmac[5] << 16) |
		 ((uint32_t)spec->smac[0] << 8) | (uint32_t)spec->smac[1];
	mac_w3 = ((uint32_t)spec->smac[2] << 24) | ((uint32_t)spec->smac[3] << 16) |
		 ((uint32_t)spec->smac[4] << 8) | (uint32_t)spec->smac[5];
	le1 = z_le32_mem(mac_w1);
	le2 = z_le32_mem(mac_w2);
	le3 = z_le32_mem(mac_w3);
	memcpy(v.dmac, &le1, 4U);
	memcpy(v.dmac + 4U, &le2, 2U);
	memcpy(v.smac, ((const uint8_t *)&le2) + 2U, 2U);
	memcpy(v.smac + 2U, &le3, 4U);

	v.outer_tpid_be = z_be16_mem(spec->outer_tpid);
	v.outer_tci_be = z_be16_mem(spec->outer_tci);
	v.pppoe_sid_be = z_be16_mem(spec->pppoe_sid);
	v.mtu16 = z_le16_mem(mtu);
	v.refcnt_shadow = z_le32_mem(spec->woe_routed ?
				     (spec->woe_mlo_ext32 & 0x7fffffffU) :
				     refcnt_shadow);

	w7 = (spec->qinq_push ? (uint32_t)spec->inner_tci :
	      (spec->woe_routed ? ((uint32_t)spec->woe_bss6 & 0x3fU) : 0U)) |
	     (spec->pon_uplink ? ((uint32_t)spec->pon_gem_id << 16) :
	      (spec->woe_routed ?
	       ((((uint32_t)spec->woe_wcid12 & 0x0fffU) << 16) |
		(((uint32_t)spec->woe_bss6 & 0x0fU) << 28)) :
	       0U));
	v.inner_tci16_and_gem_or_wcid16 = z_le32_mem(w7);

	if ((((const uint8_t *)&v)[3] & 0x80U) != 0U)
		return -EINVAL;
	*out_val_le = v;
	return 0;
}

static bool z_nh_spec_equal(const struct nnp_nh_spec *a,
			    const struct nnp_nh_spec *b)
{
	return memcmp(a, b, sizeof(*a)) == 0;
}

int nnp_nh_acquire(struct nnp_zcam5120_ledger *ledger,
		      const struct nnp_nh_spec *spec,
		      nnp_zcam_hw_write_fn hw_write, void *hw_ctx,
		      uint16_t *out_nh_idx9)
{
	struct nnp_sdt4_nh_encap_val val_le;
	struct nnp_zcam_coord coord;
	uint8_t key_rw4[4];
	uint16_t idx;
	int rc;

	if (!ledger || !spec || !out_nh_idx9)
		return -EINVAL;
	if (!ledger->sdt_bound[NNP_SDT4_NH_ENCAP_SDT_NO])
		return -EOPNOTSUPP;

	for (idx = 1U; idx <= NNP_MAX_NH_INDEX; ++idx) {
		struct nnp_nh_slot *s = &ledger->nh_slots[idx];

		if (s->valid && z_nh_spec_equal(&s->spec, spec)) {
			if (s->refcnt == 0xffffffffU)
				return -EOVERFLOW;
			s->refcnt++;
			*out_nh_idx9 = idx;
			return 0;
		}
	}

	for (idx = 1U; idx <= NNP_MAX_NH_INDEX; ++idx) {
		struct nnp_nh_slot *s = &ledger->nh_slots[idx];

		if (s->valid)
			continue;
		rc = nnp_compile_sdt4_nh(idx, spec, 1U, key_rw4, &val_le);
		if (rc != 0)
			return rc;
		rc = nnp_zcam5120_upsert(ledger, NNP_SDT4_NH_ENCAP_SDT_NO,
					    key_rw4, 4U,
					    (const uint8_t *)&val_le, 32U,
					    true, hw_write, hw_ctx, &coord);
		if (rc == -ENOSPC)
			continue;
		if (rc != 0)
			return rc;

		s->valid = 1U;
		s->linear_cell = coord.linear_idx;
		s->refcnt = 1U;
		memcpy(s->key_rw4, key_rw4, 4U);
		s->spec = *spec;
		*out_nh_idx9 = idx;
		return 0;
	}
	return -ENOSPC;
}

int nnp_nh_retain_existing(struct nnp_zcam5120_ledger *ledger,
			      uint16_t nh_idx9)
{
	struct nnp_nh_slot *s;

	if (!ledger || nh_idx9 == 0U || nh_idx9 > NNP_MAX_NH_INDEX)
		return -EINVAL;
	s = &ledger->nh_slots[nh_idx9];
	if (!s->valid || s->refcnt == 0U)
		return -ENOENT;
	if (s->refcnt == 0xffffffffU)
		return -EOVERFLOW;
	s->refcnt++;
	return 0;
}

int nnp_nh_release(struct nnp_zcam5120_ledger *ledger, uint16_t nh_idx9,
		      nnp_zcam_hw_write_fn hw_write, void *hw_ctx)
{
	struct nnp_nh_slot *s;
	int rc;

	if (!ledger || nh_idx9 == 0U || nh_idx9 > NNP_MAX_NH_INDEX)
		return -EINVAL;
	s = &ledger->nh_slots[nh_idx9];
	if (!s->valid || s->refcnt == 0U)
		return -ENOENT;

	if (s->refcnt > 1U) {
		s->refcnt--;
		return 0;
	}

	/*
	 * CP-W1->W2-M3-02 Fix: Only clear `nh_slots[nh_idx9]` AFTER hardware
	 * ZCAM delete succeeds (`rc == 0`), so `-EIO` never orphans a pinned
	 * `SDT 4` ZCAM cell!
	 */
	rc = nnp_zcam5120_delete(ledger, NNP_SDT4_NH_ENCAP_SDT_NO,
				    s->key_rw4, 4U, hw_write, hw_ctx);
	if (rc != 0)
		return rc;
	memset(s, 0, sizeof(*s));
	return 0;
}

int nnp_nh_update_woe_ba_mask_inplace(struct nnp_zcam5120_ledger *ledger,
					 uint16_t nh_idx9, uint8_t new_ba_mask8,
					 nnp_zcam_hw_write_fn hw_write,
					 void *hw_ctx)
{
	struct nnp_nh_slot *s;
	struct nnp_nh_spec updated;
	struct nnp_sdt4_nh_encap_val val_le;
	uint8_t key_rw4[4];
	int rc;

	if (!ledger || nh_idx9 == 0U || nh_idx9 > NNP_MAX_NH_INDEX)
		return -EINVAL;
	s = &ledger->nh_slots[nh_idx9];
	if (!s->valid || !s->spec.woe_routed)
		return -ENOENT;

	updated = s->spec;
	updated.woe_ba_mask8 = new_ba_mask8;
	rc = nnp_compile_sdt4_nh(nh_idx9, &updated, s->refcnt,
				    key_rw4, &val_le);
	if (rc != 0)
		return rc;
	rc = nnp_zcam5120_upsert(ledger, NNP_SDT4_NH_ENCAP_SDT_NO,
				    key_rw4, 4U, (const uint8_t *)&val_le, 32U,
				    true, hw_write, hw_ctx, NULL);
	if (rc == 0)
		s->spec.woe_ba_mask8 = new_ba_mask8;
	return rc;
}

static uint32_t z_build_flow_w0(uint8_t dst_port6, bool flag_a, bool flag_b,
				uint8_t tm_qid3, uint8_t vlan_op,
				uint16_t nh_idx9, bool wiretap_mirror,
				uint8_t active_gen4)
{
	uint32_t w0 = ((uint32_t)dst_port6 & NNP_FLOW_W0_PORT_MASK) |
		      (flag_a ? NNP_FLOW_W0_DNAT_OR_HOPDEC : 0U) |
		      (flag_b ? NNP_FLOW_W0_SNAT_OR_PPPOE : 0U) |
		      (((uint32_t)tm_qid3 & 7U) << NNP_FLOW_W0_QID_SHIFT) |
		      (((uint32_t)vlan_op & 3U) << NNP_FLOW_W0_VLAN_OP_SHIFT) |
		      ((nh_idx9 != 0U) ? NNP_FLOW_W0_HAS_NH : 0U) |
		      (((uint32_t)nh_idx9 & NNP_FLOW_W0_NH9_MASK) <<
		       NNP_FLOW_W0_NH9_SHIFT) |
		      (wiretap_mirror ? NNP_FLOW_W0_WIRETAP_MIRROR : 0U) |
		      (((uint32_t)active_gen4 & 0x0fU) <<
		       NNP_FLOW_W0_GEN4_SHIFT) |
		      NNP_FLOW_W0_SW_VALID;

	return w0 & NNP_ZCAM_W0_HIT_SAFE_MASK;
}

int nnp_compile_sdt2_ipv4(const struct nnp_ipv4_flow_spec *spec,
			     uint8_t active_gen4, uint16_t epoch16,
			     uint8_t out_key_rw16[16],
			     struct nnp_sdt2_ipv4_flow_val *out_val_le)
{
	uint8_t rw_tmp[48];
	struct nnp_sdt2_ipv4_flow_key k;
	struct nnp_sdt2_ipv4_flow_val v;
	uint16_t old_l3[3], new_l3[3], old_l4[3], new_l4[3];
	uint32_t old_ip, target_ip, w0;
	uint16_t old_port, target_port, l3_delta, l4_delta;
	int rc;

	if (!spec || !out_key_rw16 || !out_val_le)
		return -EINVAL;
	if ((spec->proto != 6U && spec->proto != 17U) ||
	    (!z_is_legal_dst_port(spec->dst_port6) &&
	     !(spec->dst_port6 == 0U && spec->nh_idx9 != 0U)) ||
	    (spec->is_snat && spec->is_dnat) ||
	    spec->nh_idx9 > NNP_MAX_NH_INDEX || spec->vlan_op > 3U)
		return -EINVAL;
	if (spec->in_ttl <= 1U)
		return -EOPNOTSUPP;

	memset(&k, 0, sizeof(k));
	k.src_ip_le = z_le32_mem(spec->src_ip);
	k.dst_ip_le = z_le32_mem(spec->dst_ip);
	k.dport_le = z_le16_mem(spec->dport);
	k.sport_le = z_le16_mem(spec->sport);
	k.proto = spec->proto;
	k.pad_k0 = 0U;
	k.ingress_vid = z_le16_mem((uint16_t)(spec->ingress_vid & 0x0fffU));

	rc = nnp_zcam_pack_key_rw((const uint8_t *)&k, 16U, 32U, rw_tmp);
	if (rc != 0)
		return rc;
	memcpy(out_key_rw16, rw_tmp, 16U);

	old_ip = spec->is_snat ? spec->src_ip :
		 (spec->is_dnat ? spec->dst_ip : spec->src_ip);
	target_ip = (spec->is_snat || spec->is_dnat) ? spec->nat_ip : old_ip;
	old_port = spec->is_snat ? spec->sport :
		   (spec->is_dnat ? spec->dport : spec->sport);
	target_port = (spec->is_snat || spec->is_dnat) ?
		      (spec->nat_port ? spec->nat_port : old_port) : old_port;

	old_l3[0] = (uint16_t)(0x4000U | spec->proto);
	new_l3[0] = (uint16_t)(0x3f00U | spec->proto);
	old_l3[1] = (uint16_t)(old_ip >> 16);
	old_l3[2] = (uint16_t)(old_ip & 0xffffU);
	new_l3[1] = (uint16_t)(target_ip >> 16);
	new_l3[2] = (uint16_t)(target_ip & 0xffffU);
	l3_delta = z_rfc1624_addend16(old_l3, new_l3, 3U);

	if (spec->is_snat || spec->is_dnat) {
		old_l4[0] = old_l3[1];
		old_l4[1] = old_l3[2];
		old_l4[2] = old_port;
		new_l4[0] = new_l3[1];
		new_l4[1] = new_l3[2];
		new_l4[2] = target_port;
		l4_delta = z_rfc1624_addend16(old_l4, new_l4, 3U);
	} else {
		l4_delta = 0U;
	}

	w0 = z_build_flow_w0(spec->dst_port6, spec->is_dnat != 0U,
			     spec->is_snat != 0U, spec->tm_qid3, spec->vlan_op,
			     spec->nh_idx9, spec->wiretap_mirror != 0U,
			     active_gen4);

	memset(&v, 0, sizeof(v));
	v.action_port_nh9_wiretap_gen31 = z_le32_mem(w0);
	v.nat_ip_le = z_le32_mem((spec->is_snat || spec->is_dnat) ? target_ip : 0U);
	v.nat_port_le = z_le16_mem((spec->is_snat || spec->is_dnat) ? target_port : 0U);
	v.l3_csum_delta16 = z_le16_mem(l3_delta);
	v.l4_csum_delta16 = z_le16_mem(l4_delta);
	v.epoch16 = z_le16_mem(epoch16);
	v.egress_vlan_tci = z_le16_mem(spec->egress_tci);
	v.pppoe_sid_le = z_le16_mem(spec->pppoe_sid);
	v.stat_pkts = z_le32_mem(spec->stat_key0);
	v.plcr_or_meta_w7 = z_le32_mem(((uint32_t)(spec->policer_id & 0x0fffU)) << 18U);

	*out_val_le = v;
	return 0;
}

int nnp_compile_sdt3_ipv6_exact40(
	const struct nnp_ipv6_exact40_spec *spec,
	uint8_t active_gen4, uint16_t epoch16,
	uint8_t out_key_rw40[40],
	struct nnp_sdt3_ipv6_exact_flow_val *out_val_le)
{
	uint8_t rw_tmp[48];
	struct nnp_sdt3_ipv6_exact_flow_key k;
	struct nnp_sdt3_ipv6_exact_flow_val v;
	uint32_t w0;
	int rc;

	if (!spec || !out_key_rw40 || !out_val_le)
		return -EINVAL;
	if ((spec->next_hdr != 6U && spec->next_hdr != 17U) ||
	    (!z_is_legal_dst_port(spec->dst_port6) &&
	     !(spec->dst_port6 == 0U && spec->nh_idx9 != 0U)) ||
	    spec->nh_idx9 > NNP_MAX_NH_INDEX || spec->vlan_op > 3U)
		return -EINVAL;
	if (spec->in_hoplimit <= 1U)
		return -EOPNOTSUPP;
	if (spec->next_hdr == 17U && spec->is_udp_zero_csum)
		return -EINVAL; /* FG-076 / RFC 8200 */

	memset(&k, 0, sizeof(k));
	k.sip_w0 = z_le32_mem(spec->sip[0]);
	k.sip_w1 = z_le32_mem(spec->sip[1]);
	k.sip_w2 = z_le32_mem(spec->sip[2]);
	k.sip_w3 = z_le32_mem(spec->sip[3]);
	k.dip_w0 = z_le32_mem(spec->dip[0]);
	k.dip_w1 = z_le32_mem(spec->dip[1]);
	k.dip_w2 = z_le32_mem(spec->dip[2]);
	k.dip_w3 = z_le32_mem(spec->dip[3]);
	k.dport_le = z_le16_mem(spec->dport);
	k.sport_le = z_le16_mem(spec->sport);
	k.next_hdr = spec->next_hdr;
	k.hop_flags = 1U;
	k.ingress_vid = z_le16_mem((uint16_t)(spec->ingress_vid & 0x0fffU));

	rc = nnp_zcam_pack_key_rw((const uint8_t *)&k, 40U, 16U, rw_tmp);
	if (rc != 0)
		return rc;
	memcpy(out_key_rw40, rw_tmp, 40U);

	w0 = z_build_flow_w0(spec->dst_port6, true, spec->pppoe_sid != 0U,
			     spec->tm_qid3, spec->vlan_op, spec->nh_idx9,
			     spec->wiretap_mirror != 0U, active_gen4);

	memset(&v, 0, sizeof(v));
	v.action_port_nh9_wiretap_gen31 = z_le32_mem(w0);
	v.egress_vlan_tci_be = z_le16_mem((uint16_t)(spec->stat_key0 & 0xffffU));
	v.pppoe_sid_be = z_le16_mem((uint16_t)(spec->stat_key0 >> 16U));
	v.epoch16 = z_le16_mem(epoch16);
	v.nptv6_or_udp_delta16 = z_le16_mem(spec->nptv6_or_udp_delta16);
	v.stat_pkts = z_le32_mem(((uint32_t)(spec->policer_id & 0x0fffU)) << 18U);

	*out_val_le = v;
	return 0;
}

int nnp_compile_sdt9_ipv6_napt66(
	const struct nnp_ipv6_napt66_spec *spec,
	uint8_t active_gen4, uint16_t epoch16,
	uint8_t out_key_rw28[28],
	struct nnp_sdt9_ipv6_napt66_val *out_val_le)
{
	uint8_t rw_tmp[48];
	struct nnp_sdt9_ipv6_napt66_key k;
	struct nnp_sdt9_ipv6_napt66_val v;
	uint16_t old_l4[9], new_l4[9];
	const uint32_t *old_ip6;
	uint16_t old_port, target_port, l4_delta;
	uint32_t w0;
	unsigned int i;
	int rc;

	if (!spec || !out_key_rw28 || !out_val_le)
		return -EINVAL;
	(void)epoch16;
	if ((spec->next_hdr != 6U && spec->next_hdr != 17U) ||
	    (!z_is_legal_dst_port(spec->dst_port6) &&
	     !(spec->dst_port6 == 0U && spec->nh_idx9 != 0U)) ||
	    (spec->is_snat66 == 0U && spec->is_dnat66 == 0U) ||
	    (spec->is_snat66 != 0U && spec->is_dnat66 != 0U) ||
	    ((spec->nat_ipv6[0] | spec->nat_ipv6[1] |
	      spec->nat_ipv6[2] | spec->nat_ipv6[3]) == 0U) ||
	    spec->nh_idx9 > NNP_MAX_NH_INDEX || spec->vlan_op > 3U)
		return -EINVAL;
	if (spec->in_hoplimit <= 1U)
		return -EOPNOTSUPP;
	if (spec->next_hdr == 17U && spec->is_udp_zero_csum)
		return -EINVAL;

	memset(&k, 0, sizeof(k));
	k.sip_fold64_lo = z_le32_mem(spec->sip[0] ^ z_rotl32(spec->sip[2], 7U));
	k.sip_fold64_hi = z_le32_mem(spec->sip[1] ^ spec->sip[3]);
	k.dip_pfx_fold32 = z_le32_mem(spec->dip[0] ^ spec->dip[1]);
	k.dip_iid_w2 = z_le32_mem(spec->dip[2]);
	k.dip_iid_w3 = z_le32_mem(spec->dip[3]);
	k.dport_le = z_le16_mem(spec->dport);
	k.sport_le = z_le16_mem(spec->sport);
	k.next_hdr = spec->next_hdr;
	/*
	 * CP-W1->W2-M3-01a Fix: Keep `nat66_dir_flags = 0` (direction-agnostic
	 * 5-tuple + `ingress_vid`) so LAN Hairpin DNAT66 (`in_port=2` hitting
	 * `is_dnat66=1`) matches 100% cleanly without leaking output action
	 * into the lookup key!
	 */
	k.nat66_dir_flags = 0U;
	k.ingress_vid = z_le16_mem((uint16_t)(spec->ingress_vid & 0x0fffU));

	rc = nnp_zcam_pack_key_rw((const uint8_t *)&k, 28U, 32U, rw_tmp);
	if (rc != 0)
		return rc;
	memcpy(out_key_rw28, rw_tmp, 28U);

	old_ip6 = spec->is_snat66 ? spec->sip : spec->dip;
	old_port = spec->is_snat66 ? spec->sport : spec->dport;
	target_port = spec->nat_port ? spec->nat_port : old_port;
	for (i = 0U; i < 4U; ++i) {
		old_l4[i * 2U] = (uint16_t)(old_ip6[i] >> 16);
		old_l4[i * 2U + 1U] = (uint16_t)(old_ip6[i] & 0xffffU);
		new_l4[i * 2U] = (uint16_t)(spec->nat_ipv6[i] >> 16);
		new_l4[i * 2U + 1U] = (uint16_t)(spec->nat_ipv6[i] & 0xffffU);
	}
	old_l4[8] = old_port;
	new_l4[8] = target_port;
	l4_delta = z_rfc1624_addend16(old_l4, new_l4, 9U);

	w0 = z_build_flow_w0(spec->dst_port6, spec->is_dnat66 != 0U,
			     spec->is_snat66 != 0U, spec->tm_qid3, spec->vlan_op,
			     spec->nh_idx9, spec->wiretap_mirror != 0U,
			     active_gen4);

	memset(&v, 0, sizeof(v));
	v.action_port_nh9_wiretap_gen31 = z_le32_mem(w0);
	v.nat_ipv6_w0 = z_le32_mem(spec->nat_ipv6[0]);
	v.nat_ipv6_w1 = z_le32_mem(spec->nat_ipv6[1]);
	v.nat_ipv6_w2 = z_le32_mem(spec->nat_ipv6[2]);
	v.nat_ipv6_w3 = z_le32_mem(spec->nat_ipv6[3]);
	v.nat_port_le = z_le16_mem(target_port);
	v.l4_csum_delta16 = z_le16_mem(l4_delta);
	v.epoch16 = z_le16_mem((uint16_t)(spec->stat_key0 & 0xffffU));
	v.egress_vlan_tci = z_le16_mem((uint16_t)(spec->stat_key0 >> 16U));
	v.pppoe_sid_le = z_le16_mem(spec->pppoe_sid);

	*out_val_le = v;
	return 0;
}

/* ============================================================================
 * M3 Security (`06_ddos_acl`: SDT 14 + SDT 7) & QoS (`07_sqm`: SDT 11 + SDT 26)
 * ========================================================================== */
int nnp_compile_sdt14_acl(const struct nnp_acl_rule_spec *spec,
			     uint8_t out_key_rw16[16],
			     struct nnp_sdt14_acl_rule_val *out_val_le)
{
	uint8_t rw_tmp[48];
	struct nnp_sdt14_acl_rule_key k;
	struct nnp_sdt14_acl_rule_val v;
	uint32_t sip32, dip32, ports32, kw3, w0, w1;
	int rc;

	if (!spec || !out_key_rw16 || !out_val_le)
		return -EINVAL;
	if (spec->in_port6 >= NNP_SDT0_MAX_PORTS ||
	    spec->action > NNP_ACL_ACT_REDIRECT_PORT ||
	    spec->drop_reason4 > 13U || /* FG-118 <= 13 */
	    spec->cpu_queue4 > 15U ||
	    (spec->remark_dscp && spec->new_dscp6 >= 64U) ||
	    (spec->enable_plcr && spec->plcr_meter12 >= NNP_PLCR_MAX_DEPTH))
		return -EINVAL;
	if (spec->action == NNP_ACL_ACT_REDIRECT_PORT &&
	    (!z_is_legal_dst_port(spec->redirect_port6) ||
	     spec->redirect_qid9 > 0x01ffU))
		return -EINVAL;

	if (spec->is_ipv6) {
		sip32 = spec->v6_sip[0] ^ z_rotl32(spec->v6_sip[1], 5U) ^
			z_rotl32(spec->v6_sip[2], 11U) ^ spec->v6_sip[3];
		dip32 = spec->v6_dip[0] ^ z_rotl32(spec->v6_dip[1], 5U) ^
			z_rotl32(spec->v6_dip[2], 11U) ^ spec->v6_dip[3];
	} else {
		sip32 = spec->v4_sip;
		dip32 = spec->v4_dip;
	}
	/*
	 * CP-W1->W2-M3-01b Fix: Pack `(sport << 16) | dport` matching hardware
	 * `0x3000 ld_pkt32_l4_zero`, `06_ddos_acl.nnp-ir`, and `SDT 2/3/9`!
	 */
	ports32 = ((uint32_t)spec->sport << 16) | (uint32_t)spec->dport;
	kw3 = (((uint32_t)spec->in_port6 & 0x3fU) << 16) |
	      (spec->is_ipv6 ? (1U << 8) : 0U) |
	      (uint32_t)spec->proto;

	k.kw0_sip_or_fold = z_le32_mem(sip32);
	k.kw1_dip_or_fold = z_le32_mem(dip32);
	k.kw2_ports_or_fold = z_le32_mem(ports32);
	k.kw3_port_kind_proto = z_le32_mem(kw3);

	rc = nnp_zcam_pack_key_rw((const uint8_t *)&k, 16U, 16U, rw_tmp);
	if (rc != 0)
		return rc;
	memcpy(out_key_rw16, rw_tmp, 16U);

	w0 = ((uint32_t)spec->action & NNP_ACL_W0_ACTION_MASK) |
	     (spec->remark_dscp ? NNP_ACL_W0_REMARK_EN : 0U) |
	     (spec->enable_plcr ? NNP_ACL_W0_PLCR_EN : 0U) |
	     (((uint32_t)spec->drop_reason4 & 0x0fU) <<
	      NNP_ACL_W0_REASON4_SHIFT) |
	     (((uint32_t)spec->new_dscp6 & 0x3fU) <<
	      NNP_ACL_W0_NEW_DSCP6_SHIFT) |
	     (((uint32_t)spec->cpu_queue4 & 0x0fU) <<
	      NNP_ACL_W0_CPU_Q4_SHIFT) |
	     NNP_ACL_W0_SW_VALID;
	w0 &= NNP_ZCAM_W0_HIT_SAFE_MASK; /* FG-107: ZCAM HIT BIT(31)==0! */

	w1 = ((uint32_t)spec->redirect_port6 & 0x3fU) |
	     (((uint32_t)spec->redirect_qid9 & 0x01ffU) << 6) |
	     (((uint32_t)spec->plcr_meter12 & 0x0fffU) << 16);

	memset(&v, 0, sizeof(v));
	v.action_remark_plcr31 = z_le32_mem(w0);
	v.dst_port_qid_meter = z_le32_mem(w1);
	v.acl_punt_tag32 = z_le32_mem(spec->punt_tag32);
	v.hit_pkts = 0U;

	*out_val_le = v;
	return 0;
}

int nnp_compile_sdt7_ddos_reason(const struct nnp_ddos_reason_spec *spec,
				    uint8_t out_row16[16])
{
	uint32_t w0, w1;

	if (!spec || !out_row16)
		return -EINVAL;
	if (spec->action_kind2 > NNP_ACT_DROP_CLEAN ||
	    spec->drop_reason4 > 13U || /* FG-118 <= 13 */
	    (spec->enable_plcr && spec->plcr_meter12 >= NNP_PLCR_MAX_DEPTH))
		return -EINVAL;

	/* FG-105: SMMU0 ERAM HIT sets BIT(31) = 1 */
	w0 = NNP_DDOS_W0_ERAM_HIT |
	     ((uint32_t)spec->action_kind2 & NNP_DDOS_W0_ACT2_MASK) |
	     (((uint32_t)spec->drop_reason4 & 0x0fU) <<
	      NNP_DDOS_W0_DROP_R4_SHIFT) |
	     (spec->enable_plcr ? NNP_DDOS_W0_PLCR_EN : 0U);
	w1 = spec->enable_plcr ? ((uint32_t)spec->plcr_meter12 & 0x0fffU) : 0U;

	memset(out_row16, 0, 16U);
	z_put_le32(&out_row16[0], w0);
	z_put_le32(&out_row16[4], w1);
	return 0;
}

int nnp_compile_sdt11_sqm_dscp(const struct nnp_sqm_dscp_spec *spec,
				  uint8_t out_row16[16])
{
	uint32_t w0, w1, w2, w3;

	if (!spec || !out_row16)
		return -EINVAL;
	if (spec->dscp6 >= 64U ||
	    (spec->remark_dscp && spec->new_dscp6 >= 64U) ||
	    (spec->override_qid && spec->qid9 > 0x01ffU) ||
	    (spec->enable_plcr && spec->plcr_meter12 >= NNP_PLCR_MAX_DEPTH) ||
	    (spec->override_pon_gem &&
	     (spec->pon_gem16 == 0U || spec->alt_pon_qid9 > 0x01ffU)))
		return -EINVAL;

	/* FG-105: SMMU0 ERAM HIT sets BIT(31) = 1 */
	w0 = NNP_SQM_W0_ERAM_HIT |
	     (spec->remark_dscp ? NNP_SQM_W0_REMARK_DSCP : 0U) |
	     (spec->override_qid ? NNP_SQM_W0_OVERRIDE_QID : 0U) |
	     (spec->enable_plcr ? NNP_SQM_W0_PLCR_EN : 0U) |
	     (spec->override_pon_gem ? NNP_SQM_W0_PON_GEM_OVRD : 0U) |
	     (((uint32_t)(spec->remark_dscp ? spec->new_dscp6 : spec->dscp6) &
	       0x3fU) << NNP_SQM_W0_NEW_DSCP6_SHIFT);
	w1 = ((uint32_t)spec->qid9 & 0x01ffU) |
	     (((uint32_t)spec->plcr_meter12 & 0x0fffU) << 16);
	w2 = (uint32_t)spec->pon_gem16;
	w3 = (uint32_t)spec->alt_pon_qid9 & 0x01ffU;

	z_put_le32(&out_row16[0], w0);
	z_put_le32(&out_row16[4], w1);
	z_put_le32(&out_row16[8], w2);
	z_put_le32(&out_row16[12], w3);
	return 0;
}

int nnp_compile_sdt26_plcr_hz(uint64_t plcr_clk_hz,
				 uint32_t cir_kbps, uint32_t cbs_bytes,
				 uint32_t pir_kbps, uint32_t pbs_bytes,
				 struct nnp_sdt26_se_plcr_val *out_val_le)
{
	uint64_t denom, cir_tok, pir_tok;
	struct nnp_sdt26_se_plcr_val v;

	if (!out_val_le || plcr_clk_hz < 1000000ULL)
		return -EINVAL;
	if (cir_kbps == 0U && cbs_bytes == 0U &&
	    pir_kbps == 0U && pbs_bytes == 0U) {
		memset(out_val_le, 0, sizeof(*out_val_le));
		return 0;
	}
	if (cir_kbps == 0U || cbs_bytes == 0U ||
	    pir_kbps < cir_kbps || pbs_bytes < cbs_bytes)
		return -EINVAL;
	if (cbs_bytes > NNP_PLCR_BURST24_MAX ||
	    pbs_bytes > NNP_PLCR_BURST24_MAX)
		return -ERANGE;

	denom = (plcr_clk_hz * 8ULL) / 1000ULL;
	if (denom == 0ULL)
		return -EINVAL;

	cir_tok = ((uint64_t)cir_kbps * NNP_PLCR_TICK_DIV + (denom - 1ULL)) /
		  denom;
	pir_tok = ((uint64_t)pir_kbps * NNP_PLCR_TICK_DIV + (denom - 1ULL)) /
		  denom;
	if (cir_tok == 0ULL)
		cir_tok = 1ULL;
	if (pir_tok < cir_tok)
		pir_tok = cir_tok;
	if (cir_tok > (uint64_t)NNP_PLCR_TOKENS21_MAX ||
	    pir_tok > (uint64_t)NNP_PLCR_TOKENS21_MAX)
		return -ERANGE;

	v.cir_tokens21 = z_le32_mem((uint32_t)cir_tok);
	v.cbs_bytes24 = z_le32_mem(cbs_bytes);
	v.pir_tokens21 = z_le32_mem((uint32_t)pir_tok);
	v.pbs_bytes24 = z_le32_mem(pbs_bytes);
	*out_val_le = v;
	return 0;
}

int nnp_compile_sdt26_plcr_for_chip(uint16_t chip_id,
				       uint32_t cir_kbps, uint32_t cbs_bytes,
				       uint32_t pir_kbps, uint32_t pbs_bytes,
				       struct nnp_sdt26_se_plcr_val *out_val_le)
{
	uint64_t clk_hz = (chip_id == NNP_CHIP_ZX279132) ?
			  NNP_PLCR_CLK_HZ_132 : NNP_PLCR_CLK_HZ;

	return nnp_compile_sdt26_plcr_hz(clk_hz, cir_kbps, cbs_bytes,
					 pir_kbps, pbs_bytes, out_val_le);
}

int nnp_compile_sdt26_plcr_344m(uint32_t cir_kbps, uint32_t cbs_bytes,
				   uint32_t pir_kbps, uint32_t pbs_bytes,
				   struct nnp_sdt26_se_plcr_val *out_val_le)
{
	return nnp_compile_sdt26_plcr_hz(NNP_PLCR_CLK_HZ,
					 cir_kbps, cbs_bytes,
					 pir_kbps, pbs_bytes,
					 out_val_le);
}

/* ============================================================================
 * M4 Complete 15-Table Single-Source Compilers (`SDT 1, 5, 6, 8, 12, 15`)
 * ========================================================================== */
static bool z_mac_is_zero_or_mcast(const uint8_t mac[6])
{
	uint8_t or_all = (uint8_t)(mac[0] | mac[1] | mac[2] |
				   mac[3] | mac[4] | mac[5]);

	return (or_all == 0U) || ((mac[0] & 0x01U) != 0U);
}

static bool z_mac_is_non_bcast_mcast(const uint8_t mac[6])
{
	uint8_t and_all = (uint8_t)(mac[0] & mac[1] & mac[2] &
				    mac[3] & mac[4] & mac[5]);
	return ((mac[0] & 0x01U) != 0U) && (and_all != 0xffU);
}

int nnp_compile_sdt1_l2_fdb(const struct nnp_l2_fdb_spec *spec,
			       uint16_t epoch16, uint8_t out_key_rw8[8],
			       struct nnp_sdt1_l2_fdb_val *out_val_le)
{
	uint8_t rw_tmp[48];
	struct nnp_sdt1_l2_fdb_key k;
	struct nnp_sdt1_l2_fdb_val v;
	uint32_t w0;
	int rc;

	if (!spec || !out_key_rw8 || !out_val_le)
		return -EINVAL;
	if (spec->vid12 >= 0x0fffU ||
	    !z_is_legal_dst_port(spec->dst_port6) || spec->tm_qid3 > 7U ||
	    spec->vlan_op > 3U || spec->iso_group4 > 0x0fU)
		return -EINVAL;
	if (spec->is_mc2uc) {
		if (spec->push_comp_0703)
			return -EINVAL;
		if (!z_mac_is_non_bcast_mcast(spec->dmac))
			return -EINVAL;
		if (spec->mc2uc_rewrite_dmac &&
		    z_mac_is_zero_or_mcast(spec->uc_dmac))
			return -EINVAL;
	} else {
		if (z_mac_is_zero_or_mcast(spec->dmac) ||
		    spec->mc2uc_rewrite_dmac)
			return -EINVAL;
	}

	memset(&k, 0, sizeof(k));
	memcpy(k.dmac, spec->dmac, 6U);
	k.vid12 = z_le16_mem(spec->vid12);
	rc = nnp_zcam_pack_key_rw((const uint8_t *)&k, 8U, 16U, rw_tmp);
	if (rc != 0)
		return rc;
	memcpy(out_key_rw8, rw_tmp, 8U);

	w0 = ((uint32_t)spec->dst_port6 & 0x3fU) |
	     (((uint32_t)spec->tm_qid3 & 7U) << 8) |
	     (((uint32_t)spec->vlan_op & 3U) << 11) |
	     (spec->static_pin ? (1U << 13) : 0U) |
	     (spec->dst_isolated ? NNP_NNP_SDT1_W0_DST_ISOLATED : 0U) |
	     (((uint32_t)spec->iso_group4 & 0x0fU) <<
	      NNP_NNP_SDT1_W0_ISO_GROUP4_SHIFT) |
	     (spec->is_mc2uc ? NNP_NNP_SDT1_W0_IS_MC2UC : 0U) |
	     ((spec->is_mc2uc && spec->mc2uc_rewrite_dmac) ?
	      NNP_NNP_SDT1_W0_MC2UC_REWRITE : 0U) |
	     (spec->push_comp_0703 ? NNP_NNP_SDT1_W0_PUSH_COMP_0703 : 0U) |
	     NNP_FLOW_W0_SW_VALID;
	w0 &= NNP_ZCAM_W0_HIT_SAFE_MASK;

	memset(&v, 0, sizeof(v));
	v.dst_port_qid_flags31 = z_le32_mem(w0);
	v.egress_tci16 = z_le16_mem(spec->egress_tci);
	v.epoch16 = z_le16_mem(epoch16);
	if (spec->is_mc2uc && spec->mc2uc_rewrite_dmac) {
		uint32_t hi32 = ((uint32_t)spec->uc_dmac[0] << 24) |
				((uint32_t)spec->uc_dmac[1] << 16) |
				((uint32_t)spec->uc_dmac[2] << 8) |
				(uint32_t)spec->uc_dmac[3];
		uint32_t lo16 = ((uint32_t)spec->uc_dmac[4] << 24) |
				((uint32_t)spec->uc_dmac[5] << 16);

		v.stat_slot = z_le32_mem(hi32);
		v.reserved_w3 = z_le32_mem(lo16);
	} else {
		v.stat_slot = z_le32_mem(spec->stat_slot);
	}
	*out_val_le = v;
	return 0;
}

int nnp_compile_sdt5_pppoe_sess(const struct nnp_pppoe_sess_spec *spec,
				   uint8_t out_key_rw8[8],
				   struct nnp_sdt5_pppoe_sess_val *out_val_le)
{
	uint8_t rw_tmp[48];
	struct nnp_sdt5_pppoe_sess_key k;
	struct nnp_sdt5_pppoe_sess_val v;
	uint16_t eff_mru;
	uint32_t w0;
	int rc;

	if (!spec || !out_key_rw8 || !out_val_le)
		return -EINVAL;
	eff_mru = spec->mru16 ? spec->mru16 : 1492U;
	if (z_mac_is_zero_or_mcast(spec->peer_mac) ||
	    spec->session_id == 0U || spec->session_id == 0xffffU ||
	    spec->wan_port6 > 6U ||
	    spec->tm_qid3 > 7U ||
	    (!spec->allow_ipv4 && !spec->allow_ipv6) ||
	    (spec->has_outer_vlan &&
	     (spec->outer_vid12 == 0U || spec->outer_vid12 >= 0x0fffU)) ||
	    eff_mru < 68U || eff_mru > 1500U)
		return -EINVAL;

	memset(&k, 0, sizeof(k));
	memcpy(k.peer_mac, spec->peer_mac, 6U);
	k.session_id_le = z_le16_mem(spec->session_id);
	rc = nnp_zcam_pack_key_rw((const uint8_t *)&k, 8U, 16U, rw_tmp);
	if (rc != 0)
		return rc;
	memcpy(out_key_rw8, rw_tmp, 8U);

	/* FG-LS-18: Match PPU `m8_final_fuser` `r32[6]=punt_lcp_ctrl, r32[10:8]=tm_qid3` */
	w0 = ((uint32_t)spec->wan_port6 & 0x3fU) |
	     (spec->punt_lcp_ctrl ? (1U << 6) : 0U) |
	     (((uint32_t)spec->tm_qid3 & 7U) << 8) |
	     (spec->allow_ipv4 ? (1U << 11) : 0U) |
	     (spec->allow_ipv6 ? (1U << 12) : 0U) |
	     (spec->has_outer_vlan ? (1U << 13) : 0U) |
	     NNP_FLOW_W0_SW_VALID;
	w0 &= NNP_ZCAM_W0_HIT_SAFE_MASK;

	memset(&v, 0, sizeof(v));
	v.wan_port_flags31 = z_le32_mem(w0);
	v.inner_vid16 = z_le16_mem(spec->has_outer_vlan ? spec->outer_vid12 : 0U);
	v.mru16 = z_le16_mem(eff_mru);
	*out_val_le = v;
	return 0;
}

int nnp_compile_sdt6_vxlan_tep(const struct nnp_vxlan_tep_spec *spec,
				  uint8_t out_key_rw16[16],
				  struct nnp_sdt6_vxlan_tep_val *out_val_le)
{
	uint8_t rw_tmp[48];
	struct nnp_sdt6_vxlan_tep_key k;
	struct nnp_sdt6_vxlan_tep_val v;
	uint16_t eff_dport, eff_sport;
	uint32_t w0;
	int rc;

	if (!spec || !out_key_rw16 || !out_val_le)
		return -EINVAL;
	eff_dport = spec->udp_dport ? spec->udp_dport : 4789U;
	eff_sport = spec->udp_sport_base ? spec->udp_sport_base : 49152U;
	if (spec->remote_vtep_ip == 0U || spec->remote_vtep_ip == 0xffffffffU ||
	    spec->local_vtep_ip == 0U || spec->local_vtep_ip == 0xffffffffU ||
	    spec->remote_vtep_ip == spec->local_vtep_ip ||
	    spec->vni24 == 0U || spec->vni24 > 0x00ffffffU ||
	    (!spec->decap_en && !spec->encap_en) ||
	    !z_is_legal_dst_port(spec->bridge_dst_port6) ||
	    spec->tm_qid3 > 7U ||
	    spec->inner_vid12 >= 0x0fffU ||
	    spec->nh_idx9 > NNP_MAX_NH_INDEX ||
	    (spec->encap_en && spec->nh_idx9 == 0U))
		return -EINVAL;

	memset(&k, 0, sizeof(k));
	k.remote_vtep_ip = z_le32_mem(spec->remote_vtep_ip);
	k.local_vtep_ip = z_le32_mem(spec->local_vtep_ip);
	k.vni24 = z_le32_mem(spec->vni24);
	k.udp_dport_le = z_le16_mem(eff_dport);
	rc = nnp_zcam_pack_key_rw((const uint8_t *)&k, 16U, 32U, rw_tmp);
	if (rc != 0)
		return rc;
	memcpy(out_key_rw16, rw_tmp, 16U);

	/* FG-LS-18: Match PPU `m8_final_fuser` `r32[10:8]=tm_qid3, r32[23]=wiretap_mirror` */
	w0 = ((uint32_t)spec->bridge_dst_port6 & 0x3fU) |
	     (spec->decap_en ? (1U << 6) : 0U) |
	     (spec->encap_en ? (1U << 7) : 0U) |
	     (((uint32_t)spec->tm_qid3 & 7U) << 8) |
	     (((uint32_t)spec->inner_vid12 & 0x0fffU) << 11) |
	     (spec->wiretap_mirror ? NNP_FLOW_W0_WIRETAP_MIRROR : 0U) |
	     ((spec->nh_idx9 != 0U) ? (1U << 24) : 0U) |
	     NNP_FLOW_W0_SW_VALID;
	w0 &= NNP_ZCAM_W0_HIT_SAFE_MASK;

	memset(&v, 0, sizeof(v));
	v.bridge_port_flags31 = z_le32_mem(w0);
	v.nh_encap_idx9 = z_le32_mem(spec->nh_idx9);
	v.outer_vxlan_tmpl16[0] = (uint8_t)(eff_sport >> 8);
	v.outer_vxlan_tmpl16[1] = (uint8_t)(eff_sport & 0xffU);
	v.outer_vxlan_tmpl16[2] = (uint8_t)(eff_dport >> 8);
	v.outer_vxlan_tmpl16[3] = (uint8_t)(eff_dport & 0xffU);
	v.outer_vxlan_tmpl16[8] = 0x08U; /* RFC 7348 I=1 VNI valid */
	v.outer_vxlan_tmpl16[12] = (uint8_t)((spec->vni24 >> 16) & 0xffU);
	v.outer_vxlan_tmpl16[13] = (uint8_t)((spec->vni24 >> 8) & 0xffU);
	v.outer_vxlan_tmpl16[14] = (uint8_t)(spec->vni24 & 0xffU);
	*out_val_le = v;
	return 0;
}

int nnp_compile_sdt8_wiretap_rule(
	const struct nnp_wiretap_rule_spec *spec,
	uint8_t out_key_rw16[16],
	struct nnp_sdt8_wiretap_rule_val *out_val_le)
{
	uint8_t rw_tmp[48];
	struct nnp_sdt8_wiretap_rule_key k;
	struct nnp_sdt8_wiretap_rule_val v;
	uint32_t tag32, w0;
	int rc;

	if (!spec || !out_key_rw16 || !out_val_le)
		return -EINVAL;
	if (spec->in_port6 >= NNP_SDT0_MAX_PORTS ||
	    spec->cpu_queue4 > 15U || spec->trunc_bytes14 > 16383U ||
	    (spec->match_mask == 0U && spec->match_dport == 0U &&
	     spec->proto == 0U) ||
	    (!spec->mirror_to_cpu &&
	     !z_is_legal_dst_port(spec->mirror_port_or_cpu6)))
		return -EINVAL;

	memset(&k, 0, sizeof(k));
	k.match_ip_le = z_le32_mem(spec->match_ip & spec->match_mask);
	k.match_mask_le = z_le32_mem(spec->match_mask);
	k.match_dport_le = z_le16_mem(spec->match_dport);
	k.proto = spec->proto;
	k.in_port = spec->in_port6;
	rc = nnp_zcam_pack_key_rw((const uint8_t *)&k, 16U, 16U, rw_tmp);
	if (rc != 0)
		return rc;
	memcpy(out_key_rw16, rw_tmp, 16U);

	tag32 = spec->capture_tag32 ? spec->capture_tag32 :
				      NNP_WIRETAP_DEFAULT_TAG;
	w0 = ((uint32_t)(spec->mirror_to_cpu ? 0x0fU :
			 spec->mirror_port_or_cpu6) & 0x3fU) |
	     (spec->mirror_to_cpu ? (1U << 6) : 0U) |
	     (((uint32_t)spec->cpu_queue4 & 0x0fU) << 8) |
	     (((uint32_t)spec->trunc_bytes14 & 0x3fffU) << 12) |
	     NNP_FLOW_W0_SW_VALID;
	w0 &= NNP_ZCAM_W0_HIT_SAFE_MASK;

	memset(&v, 0, sizeof(v));
	v.mirror_dst_tag31 = z_le32_mem(w0);
	v.capture_tag_meta48 = z_le32_mem(tag32);
	*out_val_le = v;
	return 0;
}

int nnp_compile_sdt12_woe_sta(const struct nnp_woe_sta_spec *spec,
				 uint8_t out_key_rw8[8],
				 struct nnp_sdt12_woe_sta_val *out_val_le)
{
	uint8_t rw_tmp[48];
	struct nnp_sdt12_woe_sta_key k;
	struct nnp_sdt12_woe_sta_val v;
	uint32_t w0, w1;
	int rc;

	if (!spec || !out_key_rw8 || !out_val_le)
		return -EINVAL;
	if (z_mac_is_zero_or_mcast(spec->sta_dmac) ||
	    spec->bss_vid12 >= 0x0fffU ||
	    spec->woe_vport6 < NNP_WOE_MIN_VPORT ||
	    spec->woe_vport6 > NNP_WOE_MAX_VPORT ||
	    spec->wcid12 == 0U || spec->wcid12 > NNP_WOE_MAX_WCID_V23 ||
	    spec->default_tid3 > 7U ||
	    (spec->enable_plcr && spec->plcr_meter12 >= NNP_PLCR_MAX_DEPTH))
		return -EINVAL;

	memset(&k, 0, sizeof(k));
	memcpy(k.sta_dmac, spec->sta_dmac, 6U);
	k.bss_vid12 = z_le16_mem(spec->bss_vid12);
	rc = nnp_zcam_pack_key_rw((const uint8_t *)&k, 8U, 16U, rw_tmp);
	if (rc != 0)
		return rc;
	memcpy(out_key_rw8, rw_tmp, 8U);

	/* FG-LS-17: Match PPU `m8_final_fuser` `r32[11]=enable_plcr, r32[27:16]=wcid12` */
	w0 = ((uint32_t)spec->woe_vport6 & 0x3fU) |
	     (spec->authorized_8021x ? (1U << 6) : 0U) |
	     (spec->use_dscp_tid ? (1U << 7) : 0U) |
	     (((uint32_t)spec->default_tid3 & 7U) << 8) |
	     (spec->enable_plcr ? (1U << 11) : 0U) |
	     (((uint32_t)spec->wcid12 & 0x0fffU) << 16) |
	     NNP_FLOW_W0_SW_VALID;
	w0 &= NNP_ZCAM_W0_HIT_SAFE_MASK;
	w1 = (uint32_t)spec->ba_mask8 |
	     ((uint32_t)spec->bss_idx8 << 8) |
	     (((uint32_t)(spec->enable_plcr ? spec->plcr_meter12 : 0U) &
	       0x0fffU) << 16);

	memset(&v, 0, sizeof(v));
	v.vport_auth_tid_wcid31 = z_le32_mem(w0);
	v.ba_mask8_bss8_plcr12 = z_le32_mem(w1);
	*out_val_le = v;
	return 0;
}

int nnp_compile_sdt15_fakeip_rss(const struct nnp_fakeip_rss_spec *spec,
				    uint8_t out_row16[16])
{
	uint32_t w0, w1;

	if (!spec || !out_row16)
		return -EINVAL;
	if (spec->rss_bucket6 >= 64U || spec->cpu_qid4 > 15U)
		return -EINVAL;

	/* FG-LS-16 & FG-105: `r32[31]=1` iff enabled, `r32[3:0]=cpu_qid4`, default `0x46414b00|bkt` */
	if (!spec->enabled) {
		w0 = 0U;
		w1 = 0U;
	} else {
		w0 = 0x80000000U | ((uint32_t)spec->cpu_qid4 & 0x0fU);
		w1 = spec->punt_tag32 ? spec->punt_tag32 :
					(NNP_FAKEIP_PUNT_MAGIC_HI |
					 (uint32_t)spec->rss_bucket6);
	}

	memset(out_row16, 0, 16U);
	z_put_le32(&out_row16[0], w0);
	z_put_le32(&out_row16[4], w1);
	return 0;
}

bool nnp_fakeip_match_and_bucket6(uint32_t src_ip, uint32_t dst_ip,
				     uint16_t sport, uint16_t dport,
				     uint8_t *out_bucket6)
{
	uint32_t mix;

	if ((dst_ip & NNP_FAKEIP_NET15_MASK) != NNP_FAKEIP_NET15_PREFIX)
		return false;
	mix = src_ip ^ dst_ip ^ (((uint32_t)sport << 16) | (uint32_t)dport);
	mix ^= (mix >> 16) ^ (mix >> 6);
	if (out_bucket6)
		*out_bucket6 = (uint8_t)(mix & 0x3fU);
	return true;
}

int nnp_compile_sdt13_fttr_node(
	const struct nnp_fttr_node_spec *spec,
	uint8_t out_key_rw8[8],
	struct nnp_sdt13_fttr_node_val *out_val_le)
{
	uint8_t rw_tmp[48];
	struct nnp_sdt13_fttr_node_key k;
	struct nnp_sdt13_fttr_node_val v;
	uint32_t w0, w1 = 0U, w2, w3;
	int rc;

	if (!spec || !out_key_rw8 || !out_val_le)
		return -EINVAL;
	if (spec->vid12 >= 0x0fffU || spec->gem16 == 0U ||
	    spec->tm_qid3 > 7U || spec->iso_group4 > 0x0fU ||
	    spec->roam_gen4 > 0x0fU)
		return -EINVAL;
	if (spec->is_mc2uc) {
		if (!z_mac_is_non_bcast_mcast(spec->node_mac) ||
		    z_mac_is_zero_or_mcast(spec->uc_dmac))
			return -EINVAL;
	} else if (z_mac_is_zero_or_mcast(spec->node_mac)) {
		return -EINVAL;
	}

	memset(&k, 0, sizeof(k));
	memcpy(k.node_mac, spec->node_mac, 6U);
	k.vid12 = z_le16_mem(spec->vid12);
	rc = nnp_zcam_pack_key_rw((const uint8_t *)&k, 8U, 16U, rw_tmp);
	if (rc != 0)
		return rc;
	memcpy(out_key_rw8, rw_tmp, 8U);

	w0 = ((uint32_t)spec->gem16 & NNP_NNP_SDT13_W0_GEM16_MASK) |
	     (spec->client_isolated ? NNP_NNP_SDT13_W0_CLIENT_ISOLATED : 0U) |
	     (((uint32_t)spec->iso_group4 & 0x0fU) <<
	      NNP_NNP_SDT13_W0_ISO_GRP4_SHIFT) |
	     (((uint32_t)spec->roam_gen4 & 0x0fU) <<
	      NNP_NNP_SDT13_W0_ROAM_GEN4_SHIFT) |
	     (spec->is_mc2uc ? NNP_NNP_SDT13_W0_IS_MC2UC : 0U) |
	     NNP_FLOW_W0_SW_VALID;
	w0 &= NNP_ZCAM_W0_HIT_SAFE_MASK;
	w2 = (uint32_t)spec->tm_qid3 & 7U;
	if (spec->is_mc2uc) {
		w1 = ((uint32_t)spec->uc_dmac[0] << 24) |
		     ((uint32_t)spec->uc_dmac[1] << 16) |
		     ((uint32_t)spec->uc_dmac[2] << 8) |
		     (uint32_t)spec->uc_dmac[3];
		w2 |= ((uint32_t)spec->uc_dmac[4] << 24) |
		      ((uint32_t)spec->uc_dmac[5] << 16);
	}
	w3 = (uint32_t)spec->expected_in_gem16;

	memset(&v, 0, sizeof(v));
	v.gem16_iso_roam_flags31 = z_le32_mem(w0);
	v.uc_dmac_be_hi32 = z_le32_mem(w1);
	v.qid3_and_uc_dmac_be_lo16 = z_le32_mem(w2);
	v.expected_in_gem16_and_stats = z_le32_mem(w3);
	*out_val_le = v;
	return 0;
}

uint16_t nnp_tun_dport_slice_index(bool is_udp, uint16_t dport)
{
	return (uint16_t)(((is_udp ? 1U : 0U) << 10) |
			  (((uint32_t)dport >> 6) & 0x03ffU));
}

int nnp_compile_sdt16_tun_dport_slice(bool valid,
					 uint64_t allow_ports_mask64,
					 uint8_t out_row16[16])
{
	uint32_t w0, w1, w2;

	if (!out_row16)
		return -EINVAL;
	if (!valid) {
		memset(out_row16, 0, 16U);
		return 0;
	}
	w0 = NNP_NNP_SDT16_VALID_HDR;
	w1 = (uint32_t)(allow_ports_mask64 & 0xffffffffULL);
	w2 = (uint32_t)(allow_ports_mask64 >> 32);
	z_put_le32(&out_row16[0], w0);
	z_put_le32(&out_row16[4], w1);
	z_put_le32(&out_row16[8], w2);
	z_put_le32(&out_row16[12], 0U);
	return 0;
}

static int z_find_flow_by_cookie(const struct nnp_zcam5120_ledger *ledger,
				 uint64_t cookie)
{
	uint32_t i;

	for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
		if (ledger->flows[i].occupied &&
		    ledger->flows[i].cookie == cookie)
			return (int)i;
	}
	return -1;
}

static int z_find_flow_by_key(const struct nnp_zcam5120_ledger *ledger,
			      uint8_t owner_sdt_no, const uint8_t *key_rw,
			      uint8_t key_bytes)
{
	uint32_t i;

	for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
		const struct nnp_flow_record *fr = &ledger->flows[i];

		if (fr->occupied && fr->owner_sdt_no == owner_sdt_no &&
		    fr->key_bytes == key_bytes &&
		    memcmp(fr->key_rw, key_rw, key_bytes) == 0)
			return (int)i;
	}
	return -1;
}

static int z_find_free_flow_record(const struct nnp_zcam5120_ledger *ledger)
{
	uint32_t i;

	for (i = 0U; i < NNP_MAX_FLOW_TRACK; ++i) {
		if (!ledger->flows[i].occupied)
			return (int)i;
	}
	return -1;
}

static int z_commit_root_last_flow(
	struct nnp_zcam5120_ledger *ledger, uint64_t cookie,
	uint8_t owner_sdt_no, uint8_t in_port, uint8_t out_port,
	const uint8_t *key_rw, uint8_t key_bytes,
	const uint8_t *val_le, uint8_t row_bytes, uint16_t new_nh_idx9,
	nnp_zcam_hw_write_fn hw_write, void *hw_ctx)
{
	int by_cookie = z_find_flow_by_cookie(ledger, cookie);
	int by_key = z_find_flow_by_key(ledger, owner_sdt_no, key_rw, key_bytes);
	int rec_idx = (by_cookie >= 0) ? by_cookie :
		      ((by_key >= 0) ? by_key : z_find_free_flow_record(ledger));
	int rc;

	if (rec_idx < 0)
		return -ENOSPC;

	rc = nnp_zcam5120_upsert(ledger, owner_sdt_no, key_rw, key_bytes,
				    val_le, row_bytes, false, hw_write, hw_ctx,
				    NULL);
	if (rc != 0)
		return rc;

	/* CP-W1->W2-M9-03 Fix: Bijective `(owner_sdt_no, key_rw) <-> flows[]` dedup! */
	if (by_cookie >= 0) {
		struct nnp_flow_record *old_c = &ledger->flows[by_cookie];

		if (old_c->owner_sdt_no != owner_sdt_no ||
		    old_c->key_bytes != key_bytes ||
		    memcmp(old_c->key_rw, key_rw, key_bytes) != 0) {
			(void)nnp_zcam5120_delete(ledger, old_c->owner_sdt_no,
						     old_c->key_rw,
						     old_c->key_bytes,
						     hw_write, hw_ctx);
		}
		if (old_c->nh_idx9 != 0U)
			(void)nnp_nh_release(ledger, old_c->nh_idx9,
						hw_write, hw_ctx);
	}
	if (by_key >= 0 && by_key != by_cookie) {
		struct nnp_flow_record *old_k = &ledger->flows[by_key];

		if (old_k->nh_idx9 != 0U)
			(void)nnp_nh_release(ledger, old_k->nh_idx9,
						hw_write, hw_ctx);
		memset(old_k, 0, sizeof(*old_k));
	}

	{
		struct nnp_flow_record *fr = &ledger->flows[rec_idx];

		memset(fr, 0, sizeof(*fr));
		fr->occupied = 1U;
		fr->owner_sdt_no = owner_sdt_no;
		fr->key_bytes = key_bytes;
		fr->in_port = in_port;
		fr->out_port = out_port;
		fr->nh_idx9 = new_nh_idx9;
		fr->epoch16 = ledger->now_epoch16;
		fr->cookie = cookie;
		memcpy(fr->key_rw, key_rw, key_bytes);
	}
	return 0;
}

static int z_acquire_or_reuse_flow_nh(
	struct nnp_zcam5120_ledger *ledger, uint64_t cookie,
	uint8_t owner_sdt_no, const uint8_t *probe_key_rw, uint8_t key_bytes,
	const struct nnp_nh_spec *opt_nh_spec,
	nnp_zcam_hw_write_fn hw_write, void *hw_ctx,
	uint16_t *out_nh_idx9, struct nnp_nh_spec *out_prev_spec,
	bool *out_reused_inplace)
{
	int rc, by_c, by_k, victim;
	uint16_t old_nh;
	struct nnp_nh_slot *s;
	struct nnp_sdt4_nh_encap_val val_le;
	uint8_t key_rw4[4];

	*out_reused_inplace = false;
	rc = nnp_nh_acquire(ledger, opt_nh_spec, hw_write, hw_ctx,
			       out_nh_idx9);
	if (rc != -ENOSPC)
		return rc;

	/* FG-V2-W1-070: At 511/511 NH saturation, reuse exclusive replaced NH in-place! */
	by_c = z_find_flow_by_cookie(ledger, cookie);
	by_k = z_find_flow_by_key(ledger, owner_sdt_no, probe_key_rw, key_bytes);
	victim = (by_c >= 0) ? by_c : by_k;
	if (victim < 0)
		return -ENOSPC;
	old_nh = ledger->flows[victim].nh_idx9;
	if (old_nh == 0U || old_nh > NNP_MAX_NH_INDEX)
		return -ENOSPC;
	s = &ledger->nh_slots[old_nh];
	if (!s->valid || s->refcnt != 1U)
		return -ENOSPC;

	rc = nnp_compile_sdt4_nh(old_nh, opt_nh_spec, 1U, key_rw4, &val_le);
	if (rc != 0)
		return rc;
	rc = nnp_zcam5120_upsert(ledger, NNP_SDT4_NH_ENCAP_SDT_NO,
				    key_rw4, 4U, (const uint8_t *)&val_le, 32U,
				    true, hw_write, hw_ctx, NULL);
	if (rc != 0)
		return rc;
	*out_prev_spec = s->spec;
	s->spec = *opt_nh_spec;
	s->refcnt++;
	*out_nh_idx9 = old_nh;
	*out_reused_inplace = true;
	return 0;
}

static void z_rollback_reused_flow_nh(
	struct nnp_zcam5120_ledger *ledger, uint16_t nh_idx9,
	const struct nnp_nh_spec *prev_spec,
	nnp_zcam_hw_write_fn hw_write, void *hw_ctx)
{
	struct nnp_nh_slot *s = &ledger->nh_slots[nh_idx9];
	struct nnp_sdt4_nh_encap_val val_le;
	uint8_t key_rw4[4];

	s->spec = *prev_spec;
	if (s->refcnt > 1U)
		s->refcnt--;
	if (nnp_compile_sdt4_nh(nh_idx9, prev_spec, s->refcnt, key_rw4,
				    &val_le) == 0) {
		(void)nnp_zcam5120_upsert(ledger, NNP_SDT4_NH_ENCAP_SDT_NO,
					     key_rw4, 4U,
					     (const uint8_t *)&val_le, 32U,
					     true, hw_write, hw_ctx, NULL);
	}
}

int nnp_flow_install_v4(struct nnp_zcam5120_ledger *ledger,
			   uint64_t cookie, uint8_t in_port,
			   const struct nnp_ipv4_flow_spec *flow_spec,
			   const struct nnp_nh_spec *opt_nh_spec,
			   nnp_zcam_hw_write_fn hw_write, void *hw_ctx)
{
	struct nnp_ipv4_flow_spec loc;
	struct nnp_nh_spec prev_nh;
	struct nnp_sdt2_ipv4_flow_val val_le;
	uint8_t key_rw16[16];
	uint16_t nh_idx9 = 0U;
	bool reused_nh = false;
	int rc;

	if (!ledger || !flow_spec)
		return -EINVAL;
	if (!ledger->sdt_bound[NNP_SDT2_IPV4_FLOW_SDT_NO])
		return -EOPNOTSUPP;

	loc = *flow_spec;
	if (opt_nh_spec)
		/*
		 * Placeholder non-zero NH index for pre-compile key extraction
		 * and validation (allows ZX279132 PON dst_port6==0 when an NH
		 * is about to be acquired); overwritten with real nh_idx9 below.
		 */
		loc.nh_idx9 = 1U;
	rc = nnp_compile_sdt2_ipv4(&loc, ledger->active_gen4,
				      ledger->now_epoch16, key_rw16, &val_le);
	if (rc != 0)
		return rc;

	if (opt_nh_spec) {
		rc = z_acquire_or_reuse_flow_nh(
			ledger, cookie, NNP_SDT2_IPV4_FLOW_SDT_NO,
			key_rw16, 16U, opt_nh_spec, hw_write, hw_ctx,
			&nh_idx9, &prev_nh, &reused_nh);
		if (rc != 0)
			return rc;
		loc.nh_idx9 = nh_idx9;
		rc = nnp_compile_sdt2_ipv4(&loc, ledger->active_gen4,
					      ledger->now_epoch16, key_rw16,
					      &val_le);
	} else if (flow_spec->nh_idx9 != 0U) {
		rc = nnp_nh_retain_existing(ledger, flow_spec->nh_idx9);
		if (rc != 0)
			return rc;
		nh_idx9 = flow_spec->nh_idx9;
	}

	if (rc == 0) {
		rc = z_commit_root_last_flow(
			ledger, cookie, NNP_SDT2_IPV4_FLOW_SDT_NO, in_port,
			loc.dst_port6, key_rw16, 16U,
			(const uint8_t *)&val_le, 32U, nh_idx9,
			hw_write, hw_ctx);
	}
	if (rc != 0 && nh_idx9 != 0U) {
		if (reused_nh)
			z_rollback_reused_flow_nh(ledger, nh_idx9, &prev_nh,
						  hw_write, hw_ctx);
		else
			(void)nnp_nh_release(ledger, nh_idx9, hw_write, hw_ctx);
	}
	return rc;
}

int nnp_flow_install_v6_exact40(
	struct nnp_zcam5120_ledger *ledger, uint64_t cookie, uint8_t in_port,
	const struct nnp_ipv6_exact40_spec *flow_spec,
	const struct nnp_nh_spec *opt_nh_spec,
	nnp_zcam_hw_write_fn hw_write, void *hw_ctx)
{
	struct nnp_ipv6_exact40_spec loc;
	struct nnp_nh_spec prev_nh;
	struct nnp_sdt3_ipv6_exact_flow_val val_le;
	uint8_t key_rw40[40];
	uint16_t nh_idx9 = 0U;
	bool reused_nh = false;
	int rc;

	if (!ledger || !flow_spec)
		return -EINVAL;
	if (!ledger->sdt_bound[NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO])
		return -EOPNOTSUPP;

	loc = *flow_spec;
	if (opt_nh_spec)
		/* Placeholder non-zero NH index until z_acquire_or_reuse_flow_nh. */
		loc.nh_idx9 = 1U;
	rc = nnp_compile_sdt3_ipv6_exact40(&loc, ledger->active_gen4,
					      ledger->now_epoch16, key_rw40,
					      &val_le);
	if (rc != 0)
		return rc;

	if (opt_nh_spec) {
		rc = z_acquire_or_reuse_flow_nh(
			ledger, cookie, NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO,
			key_rw40, 40U, opt_nh_spec, hw_write, hw_ctx,
			&nh_idx9, &prev_nh, &reused_nh);
		if (rc != 0)
			return rc;
		loc.nh_idx9 = nh_idx9;
		rc = nnp_compile_sdt3_ipv6_exact40(
			&loc, ledger->active_gen4, ledger->now_epoch16,
			key_rw40, &val_le);
	} else if (flow_spec->nh_idx9 != 0U) {
		rc = nnp_nh_retain_existing(ledger, flow_spec->nh_idx9);
		if (rc != 0)
			return rc;
		nh_idx9 = flow_spec->nh_idx9;
	}

	if (rc == 0) {
		rc = z_commit_root_last_flow(
			ledger, cookie, NNP_SDT3_IPV6_EXACT_FLOW_SDT_NO,
			in_port, loc.dst_port6, key_rw40, 40U,
			(const uint8_t *)&val_le, 16U, nh_idx9,
			hw_write, hw_ctx);
	}
	if (rc != 0 && nh_idx9 != 0U) {
		if (reused_nh)
			z_rollback_reused_flow_nh(ledger, nh_idx9, &prev_nh,
						  hw_write, hw_ctx);
		else
			(void)nnp_nh_release(ledger, nh_idx9, hw_write, hw_ctx);
	}
	return rc;
}

int nnp_flow_install_v6_napt66(
	struct nnp_zcam5120_ledger *ledger, uint64_t cookie, uint8_t in_port,
	const struct nnp_ipv6_napt66_spec *flow_spec,
	const struct nnp_nh_spec *opt_nh_spec,
	nnp_zcam_hw_write_fn hw_write, void *hw_ctx)
{
	struct nnp_ipv6_napt66_spec loc;
	struct nnp_nh_spec prev_nh;
	struct nnp_sdt9_ipv6_napt66_val val_le;
	uint8_t key_rw28[28];
	uint16_t nh_idx9 = 0U;
	bool reused_nh = false;
	int rc;

	if (!ledger || !flow_spec)
		return -EINVAL;
	if (!ledger->sdt_bound[NNP_SDT9_IPV6_NAPT66_SDT_NO])
		return -EOPNOTSUPP;

	loc = *flow_spec;
	if (opt_nh_spec)
		/* Placeholder non-zero NH index until z_acquire_or_reuse_flow_nh. */
		loc.nh_idx9 = 1U;
	rc = nnp_compile_sdt9_ipv6_napt66(&loc, ledger->active_gen4,
					     ledger->now_epoch16, key_rw28,
					     &val_le);
	if (rc != 0)
		return rc;

	if (opt_nh_spec) {
		rc = z_acquire_or_reuse_flow_nh(
			ledger, cookie, NNP_SDT9_IPV6_NAPT66_SDT_NO,
			key_rw28, 28U, opt_nh_spec, hw_write, hw_ctx,
			&nh_idx9, &prev_nh, &reused_nh);
		if (rc != 0)
			return rc;
		loc.nh_idx9 = nh_idx9;
		rc = nnp_compile_sdt9_ipv6_napt66(
			&loc, ledger->active_gen4, ledger->now_epoch16,
			key_rw28, &val_le);
	} else if (flow_spec->nh_idx9 != 0U) {
		rc = nnp_nh_retain_existing(ledger, flow_spec->nh_idx9);
		if (rc != 0)
			return rc;
		nh_idx9 = flow_spec->nh_idx9;
	}

	if (rc == 0) {
		rc = z_commit_root_last_flow(
			ledger, cookie, NNP_SDT9_IPV6_NAPT66_SDT_NO,
			in_port, loc.dst_port6, key_rw28, 28U,
			(const uint8_t *)&val_le, 32U, nh_idx9,
			hw_write, hw_ctx);
	}
	if (rc != 0 && nh_idx9 != 0U) {
		if (reused_nh)
			z_rollback_reused_flow_nh(ledger, nh_idx9, &prev_nh,
						  hw_write, hw_ctx);
		else
			(void)nnp_nh_release(ledger, nh_idx9, hw_write, hw_ctx);
	}
	return rc;
}

int nnp_flow_delete(struct nnp_zcam5120_ledger *ledger, uint64_t cookie,
		       nnp_zcam_hw_write_fn hw_write, void *hw_ctx)
{
	struct nnp_flow_record *fr;
	uint16_t nh_idx9;
	int idx, rc;

	if (!ledger)
		return -EINVAL;
	idx = z_find_flow_by_cookie(ledger, cookie);
	if (idx < 0)
		return -ENOENT;
	fr = &ledger->flows[idx];
	nh_idx9 = fr->nh_idx9;

	/*
	 * FG-078 & CP-W1->W2-M3-02 Fix: Strict Root-First Delete!
	 * If root flow ZCAM delete fails (`rc != 0`), abort immediately:
	 * NEVER touch leaf `SDT 4` while root flow is still live in silicon,
	 * and NEVER wipe `flows[idx]` so the caller can retry `flow_del`!
	 */
	rc = nnp_zcam5120_delete(ledger, fr->owner_sdt_no, fr->key_rw,
				    fr->key_bytes, hw_write, hw_ctx);
	if (rc != 0)
		return rc;
	if (nh_idx9 != 0U)
		(void)nnp_nh_release(ledger, nh_idx9, hw_write, hw_ctx);
	memset(fr, 0, sizeof(*fr));
	return 0;
}

int nnp_flow_delete_idempotent(struct nnp_zcam5120_ledger *ledger,
				  uint64_t cookie,
				  nnp_zcam_hw_write_fn hw_write,
				  void *hw_ctx)
{
	int rc = nnp_flow_delete(ledger, cookie, hw_write, hw_ctx);

	return (rc == -ENOENT) ? 0 : rc;
}

int nnp_finalize_egress_frame(uint8_t *bmu_frame, size_t bmu_cap,
				 uint16_t cur_l2_hdr_bytes,
				 uint16_t ip_or_l3_bytes,
				 bool push_pppoe, uint16_t pppoe_sid,
				 uint16_t ppp_proto, uint16_t nh_mtu16,
				 uint8_t logical_egress_port, bool is_omci_48b,
				 uint8_t *out_hw_meta20_port,
				 uint16_t *out_meta32_pkt_len,
				 uint16_t *out_pppoe_payload_len)
{
	uint32_t eff_mtu32, true_len32;

	if (!bmu_frame || !out_hw_meta20_port || !out_meta32_pkt_len)
		return -EINVAL;

	if (is_omci_48b) {
		/*
		 * CP-W1->W2-M2-03a Fix: 48B OMCI (`FG-140/141` exemption) MUST
		 * carry exact `cur_l2_hdr_bytes == 48 && ip_or_l3_bytes == 0`
		 * AND `bmu_cap >= 48` so a `<48B` buffer can NEVER trigger
		 * 32B TX DMA over-read!
		 */
		if ((logical_egress_port != 6U && logical_egress_port != 0U) ||
		    cur_l2_hdr_bytes != 48U || ip_or_l3_bytes != 0U ||
		    push_pppoe)
			return -EINVAL;
		if (bmu_cap < 48U)
			return -EMSGSIZE;
		*out_hw_meta20_port = 0U;
		*out_meta32_pkt_len = 48U;
		if (out_pppoe_payload_len)
			*out_pppoe_payload_len = 0U;
		return 0;
	}

	if (!z_is_legal_dst_port(logical_egress_port) ||
	    cur_l2_hdr_bytes < 14U || cur_l2_hdr_bytes > 34U)
		return -EINVAL;

	eff_mtu32 = nh_mtu16 ? (uint32_t)nh_mtu16 :
			       (push_pppoe ? 1492U : 1500U);
	if ((uint32_t)ip_or_l3_bytes > eff_mtu32)
		return -EMSGSIZE;

	true_len32 = (uint32_t)cur_l2_hdr_bytes + (uint32_t)ip_or_l3_bytes;
	if (true_len32 > 16379U)
		return -EMSGSIZE;

	if (push_pppoe) {
		uint32_t ppp_plen32 = (uint32_t)ip_or_l3_bytes + 2U;
		uint16_t ppp_plen;
		uint16_t ppp_off;
		bool legal_ppp_l3 =
			(ppp_proto == 0x0021U && ip_or_l3_bytes >= 20U) ||
			(ppp_proto == 0x0057U && ip_or_l3_bytes >= 40U);

		/*
		 * CP-W1->W2-M3-04 Fix: Reject `ppp_proto == 0` / truncated L3
		 * payloads (`< 20B` IPv4 or `< 40B` IPv6) on RFC 2516 push!
		 */
		if (!legal_ppp_l3 || pppoe_sid == 0U || pppoe_sid == 0xffffU ||
		    cur_l2_hdr_bytes < 14U || ppp_plen32 > 0xffffU ||
		    true_len32 + 8U > 16379U ||
		    (size_t)(true_len32 + 8U) > bmu_cap)
			return (true_len32 + 8U > bmu_cap ||
				true_len32 + 8U > 16379U) ?
			       -EMSGSIZE : -EINVAL;
		ppp_plen = (uint16_t)ppp_plen32;
		ppp_off = (uint16_t)(cur_l2_hdr_bytes - 2U);
		memmove(&bmu_frame[(size_t)cur_l2_hdr_bytes + 8U],
			&bmu_frame[cur_l2_hdr_bytes], ip_or_l3_bytes);
		bmu_frame[ppp_off + 0U] = 0x88U;
		bmu_frame[ppp_off + 1U] = 0x64U;
		bmu_frame[ppp_off + 2U] = 0x11U;
		bmu_frame[ppp_off + 3U] = 0x00U;
		bmu_frame[ppp_off + 4U] = (uint8_t)(pppoe_sid >> 8);
		bmu_frame[ppp_off + 5U] = (uint8_t)(pppoe_sid & 0xffU);
		bmu_frame[ppp_off + 6U] = (uint8_t)(ppp_plen >> 8);
		bmu_frame[ppp_off + 7U] = (uint8_t)(ppp_plen & 0xffU);
		bmu_frame[ppp_off + 8U] = (uint8_t)(ppp_proto >> 8);
		bmu_frame[ppp_off + 9U] = (uint8_t)(ppp_proto & 0xffU);
		true_len32 += 8U;
		if (out_pppoe_payload_len)
			*out_pppoe_payload_len = ppp_plen;
	} else if (out_pppoe_payload_len) {
		*out_pppoe_payload_len = 0U;
	}

	if ((size_t)true_len32 > bmu_cap || bmu_cap < 64U)
		return -EMSGSIZE;

	if (true_len32 < 60U) {
		memset(&bmu_frame[true_len32], 0, (size_t)(60U - true_len32));
		true_len32 = 60U;
	}

	if (logical_egress_port == 6U) {
		/* FG-140: PON hardware out_port == 0; FG-141: +4B FCS */
		*out_hw_meta20_port = 0U;
		*out_meta32_pkt_len = (uint16_t)(true_len32 + 4U);
	} else {
		/* LAN 1..5 AND MT7916 WOE vports 7..63 (49/50): NEVER add +4B FCS! */
		*out_hw_meta20_port = logical_egress_port;
		*out_meta32_pkt_len = (uint16_t)true_len32;
	}
	return 0;
}

int nnp_eval_egress_common_tail(uint32_t r28_ctx0, uint32_t r29_ctx1,
				   uint32_t r25_aux32, uint16_t cur_l2_len,
				   bool is_omci_48b,
				   struct nnp_egress_tail_decision *out)
{
	uint8_t dst_port6 = (uint8_t)((r28_ctx0 >> 6) & 0x3fU);
	bool pon_eth_tx = ((r28_ctx0 >> 17) & 1U) != 0U;
	uint8_t act2 = (uint8_t)((r28_ctx0 >> 18) & 3U);
	uint16_t qid9 = (uint16_t)((r29_ctx1 >> 12) & 0x01ffU);
	bool meta3_armed = ((r29_ctx1 >> 30) & 1U) != 0U;

	if (!out || cur_l2_len == 0U)
		return -EINVAL;
	memset(out, 0, sizeof(*out));

	if (act2 == NNP_ACT_DROP_CLEAN) {
		uint16_t reason4 = (qid9 > 13U) ? 13U : qid9; /* FG-118 <= 13 */

		out->final_action = NNP_ACT_DROP_CLEAN;
		out->hw_meta20_port = 0U;
		out->hw_qid_or_drop_code = (uint16_t)(0x0040U + (reason4 << 5));
		out->final_meta32_len = cur_l2_len;
		return 0;
	}

	if (act2 == NNP_ACT_PUNT_CPU || act2 == NNP_ACT_UNDECIDED) {
		uint16_t cpu_q4 = (act2 == NNP_ACT_UNDECIDED) ?
				  0U : (uint16_t)(qid9 & 0x0fU);

		out->final_action = NNP_ACT_PUNT_CPU;
		out->hw_meta20_port = 0x0fU;
		out->hw_qid_or_drop_code = (uint16_t)(0x0193U + cpu_q4); /* FG-135 */
		out->final_meta32_len = cur_l2_len;
		out->cpu_meta48_tag32 = meta3_armed ? r25_aux32 :
					(uint32_t)(r28_ctx0 & 0x3fU);
		return 0;
	}

	out->final_action = NNP_ACT_FWD_PORT;
	if (is_omci_48b) {
		out->hw_meta20_port = 0U;
		out->hw_qid_or_drop_code = qid9;
		out->final_meta32_len = 48U;
		return 0;
	}

	if (!z_is_legal_dst_port(dst_port6))
		return -EINVAL;

	if (cur_l2_len < 60U) {
		out->bmu_pad_zeroed_to_60 = true;
		cur_l2_len = 60U;
	}

	if (dst_port6 == 6U || pon_eth_tx) {
		if (dst_port6 != 6U)
			return -EINVAL;
		out->hw_meta20_port = 0U; /* FG-140 */
		out->hw_qid_or_drop_code = qid9;
		out->final_meta32_len = (uint16_t)(cur_l2_len + 4U); /* FG-141 */
		out->pon_meta44_gem_id = (uint16_t)(r25_aux32 & 0xffffU);
		out->pon_fcs_plus4_applied = true;
	} else if (dst_port6 == NNP_NNP_FTTR_UNI_PORT) {
		/* CP-ISA-10 & CP-ISA-12: FTTR UNI 56 carries GEM16 in meta+44 without +4B PON FCS */
		out->hw_meta20_port = dst_port6;
		out->hw_qid_or_drop_code = qid9;
		out->final_meta32_len = cur_l2_len;
		out->pon_meta44_gem_id = (uint16_t)(r25_aux32 & 0xffffU);
	} else {
		out->hw_meta20_port = dst_port6;
		out->hw_qid_or_drop_code = qid9;
		out->final_meta32_len = cur_l2_len;
	}
	return 0;
}

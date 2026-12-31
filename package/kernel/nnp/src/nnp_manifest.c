/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * nnp_manifest.c — Hardened V2 PipelineManifest ("NNV2") Full-Firmware &
 * TLV Validator + `SDT0` 64-Port 128-bit Shadow `word0`-Only RMW Engine.
 *
 * Strictly `< 512B` AArch64 stack frame per function (`-Wframe-larger-than=512`),
 * zero dynamic memory allocation, shared across kernel & userspace.
 */
#include "nnp_manifest.h"

#if defined(__GNUC__) || defined(__clang__)
#define NNP_NOINLINE __attribute__((__noinline__))
#else
#define NNP_NOINLINE
#endif

static uint16_t v2_get_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t v2_get_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t v2_get_le64(const uint8_t *p)
{
	return (uint64_t)v2_get_le32(p) |
	       ((uint64_t)v2_get_le32(p + 4U) << 32);
}

static void v2_put_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static void v2_put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
	p[2] = (uint8_t)((v >> 16) & 0xffU);
	p[3] = (uint8_t)((v >> 24) & 0xffU);
}

uint32_t nnp_crc32_ieee(const uint8_t *buf, size_t len)
{
	uint32_t crc = 0xffffffffU;
	size_t i;
	unsigned int b;

	for (i = 0U; i < len; ++i) {
		crc ^= (uint32_t)buf[i];
		for (b = 0U; b < 8U; ++b)
			crc = (crc & 1U) ? ((crc >> 1) ^ 0xedb88320U) :
					   (crc >> 1);
	}
	return ~crc;
}

uint32_t nnp_crc32_be59_words(const uint8_t *iram_le64, size_t slot_count)
{
	uint32_t crc = 0xffffffffU;
	size_t i;
	unsigned int byte_i, bit;

	for (i = 0U; i < slot_count; ++i) {
		uint64_t w = v2_get_le64(iram_le64 + i * 8U) &
			     NNP_PPU_VALID_59BIT_MASK;

		for (byte_i = 0U; byte_i < 8U; ++byte_i) {
			uint8_t b = (uint8_t)((w >> (56U - 8U * byte_i)) & 0xffU);

			crc ^= (uint32_t)b;
			for (bit = 0U; bit < 8U; ++bit)
				crc = (crc & 1U) ? ((crc >> 1) ^ 0xedb88320U) :
						   (crc >> 1);
		}
	}
	return ~crc;
}

/* Compact `< 384B`-stack SHA-256 block compressor (16-word rolling message schedule!) */
static uint32_t sha_rotr(uint32_t x, unsigned int n)
{
	return (x >> n) | (x << (32U - n));
}

static void v2_sha256_block(uint32_t st[8], const uint8_t blk[64])
{
	static const uint32_t k256[64] = {
		0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
		0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
		0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
		0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
		0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
		0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
		0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
		0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
		0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
		0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
		0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
		0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
		0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
		0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
		0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
		0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
	};
	uint32_t w[16]; /* Only 64 bytes on stack instead of 256 bytes! */
	uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
	uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
	unsigned int i;

	for (i = 0U; i < 16U; ++i) {
		w[i] = ((uint32_t)blk[i * 4U] << 24) |
		       ((uint32_t)blk[i * 4U + 1U] << 16) |
		       ((uint32_t)blk[i * 4U + 2U] << 8) |
		       (uint32_t)blk[i * 4U + 3U];
	}
	for (i = 0U; i < 64U; ++i) {
		uint32_t wi, s0, s1, ch, maj, t1, t2;

		if (i >= 16U) {
			uint32_t w15 = w[(i - 15U) & 15U];
			uint32_t w2 = w[(i - 2U) & 15U];
			uint32_t g0 = sha_rotr(w15, 7U) ^ sha_rotr(w15, 18U) ^ (w15 >> 3);
			uint32_t g1 = sha_rotr(w2, 17U) ^ sha_rotr(w2, 19U) ^ (w2 >> 10);

			w[i & 15U] = w[i & 15U] + g0 + w[(i - 7U) & 15U] + g1;
		}
		wi = w[i & 15U];
		s1 = sha_rotr(e, 6U) ^ sha_rotr(e, 11U) ^ sha_rotr(e, 25U);
		ch = (e & f) ^ ((~e) & g);
		t1 = h + s1 + ch + k256[i] + wi;
		s0 = sha_rotr(a, 2U) ^ sha_rotr(a, 13U) ^ sha_rotr(a, 22U);
		maj = (a & b) ^ (a & c) ^ (b & c);
		t2 = s0 + maj;

		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}
	st[0] += a;
	st[1] += b;
	st[2] += c;
	st[3] += d;
	st[4] += e;
	st[5] += f;
	st[6] += g;
	st[7] += h;
}

NNP_NOINLINE void nnp_sha256(const uint8_t *data, size_t len, uint8_t out_digest[32])
{
	uint32_t st[8] = {
		0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
		0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
	};
	uint8_t tail[64];
	uint64_t bit_len = (uint64_t)len * 8ULL;
	size_t off = 0U, rem;
	unsigned int i;

	while (len - off >= 64U) {
		v2_sha256_block(st, data + off);
		off += 64U;
	}
	rem = len - off;
	memset(tail, 0, sizeof(tail));
	if (rem > 0U)
		memcpy(tail, data + off, rem);
	tail[rem] = 0x80U;
	if (rem >= 56U) {
		v2_sha256_block(st, tail);
		memset(tail, 0, sizeof(tail));
	}
	for (i = 0U; i < 8U; ++i)
		tail[56U + i] = (uint8_t)((bit_len >> (56U - 8U * i)) & 0xffU);
	v2_sha256_block(st, tail);

	for (i = 0U; i < 8U; ++i) {
		out_digest[i * 4U] = (uint8_t)((st[i] >> 24) & 0xffU);
		out_digest[i * 4U + 1U] = (uint8_t)((st[i] >> 16) & 0xffU);
		out_digest[i * 4U + 2U] = (uint8_t)((st[i] >> 8) & 0xffU);
		out_digest[i * 4U + 3U] = (uint8_t)(st[i] & 0xffU);
	}
}

int nnp_validate_eram_region(bool is_zx279132, uint8_t row_bytes,
				uint32_t base_blk, uint32_t depth,
				uint32_t *out_blks)
{
	uint32_t rows_per_blk, blks, min_blk;
	uint64_t end_blk;

	if (depth == 0U)
		return -EINVAL;
	if (row_bytes != 4U && row_bytes != 8U && row_bytes != 16U)
		return -EOPNOTSUPP; /* FG-111: >16B ERAM banned */

	rows_per_blk = 16U / (uint32_t)row_bytes;
	blks = (depth + rows_per_blk - 1U) / rows_per_blk;
	min_blk = is_zx279132 ? NNP_ERAM_START_BLK_132 :
				NNP_ERAM_START_BLK_133;
	end_blk = (uint64_t)base_blk + (uint64_t)blks;

	if (base_blk < min_blk || end_blk > (uint64_t)NNP_ERAM_LIMIT_BLK)
		return -ERANGE;
	if (is_zx279132 &&
	    base_blk < NNP_132_QMG_HOLE_END &&
	    end_blk > (uint64_t)NNP_132_QMG_HOLE_START)
		return -ERANGE;

	if (out_blks)
		*out_blks = blks;
	return 0;
}

int nnp_validate_se_plcr_sdt26(bool is_zx279132, uint8_t hw_sdt_no,
				  uint8_t key_bytes, uint8_t row_bytes,
				  uint8_t zcam_tid5, uint8_t zcam_cell_mask5,
				  uint32_t base_blk, uint32_t depth)
{
	uint32_t exp_base = nnp_fw_sdt26_base_blk(is_zx279132);

	if (hw_sdt_no != NNP_FW_SDT_NO_PLCR_RTLMT)
		return -EINVAL;
	if (key_bytes != 4U || row_bytes != 16U ||
	    zcam_tid5 != NNP_ZCAM_TID_NONE || zcam_cell_mask5 != 0U)
		return -EINVAL;
	if (base_blk != exp_base || depth == 0U || depth > NNP_FW_SDT26_DEPTH)
		return -ERANGE;
	return 0;
}

static int v2_audit_part_b_spa(const uint8_t *spa, size_t spa_len, bool is_132,
			       uint16_t tail_pc)
{
	size_t off = 0U;
	uint32_t dup_cnt = 0U, pf_cnt = 0U, pt_cnt = 0U;
	bool saw_skip = false, saw_ver = false;

	while (off + 8U <= spa_len) {
		uint32_t tag = v2_get_le32(spa + off);
		uint32_t val = v2_get_le32(spa + off + 4U);

		if (tag == NNP_SPA_TAG_DUP) {
			if ((val >> 24) >= 64U)
				return -EINVAL;
			dup_cnt++;
			off += 8U;
		} else if (tag == NNP_SPA_TAG_PORT_FLOW) {
			uint32_t entry = is_132 ? (val >> 21) : (val >> 26);
			bool en = is_132 ? ((val & (1U << 20)) != 0U) :
					   ((val & (1U << 25)) != 0U);
			uint32_t start_pc = val & 0x3fffU;

			if (entry >= 64U)
				return -EINVAL;
			/* FG-004: SPA reserved mem_id=62 MUST never be enabled! */
			if (entry == 62U && en)
				return -EPERM;
			/*
			 * CP-W1->W2-M2-02b Fix: Enabled `PORT_FLOW` entry PC MUST
			 * land strictly below `tail80_start_pc` (`max_pc - 80`)!
			 */
			if (en && start_pc >= (uint32_t)tail_pc)
				return -ERANGE;
			pf_cnt++;
			off += 8U;
		} else if (tag == NNP_SPA_TAG_PKT_TYPE) {
			bool en = ((val & (1U << 22)) != 0U);
			uint32_t start_pc = val & 0x3fffU;

			if (is_132)
				return -EINVAL; /* ZX279132 has 0 PKT_TYPE entries! */
			/*
			 * CP-W1->W2-M2-02b Fix: Enabled `PKT_TYPE` entry PC MUST
			 * land strictly below `tail80_start_pc` (`max_pc - 80`)!
			 */
			if (en && start_pc >= (uint32_t)tail_pc)
				return -ERANGE;
			pt_cnt++;
			off += 8U;
		} else if (tag == NNP_SPA_TAG_SKIP) {
			if (off + 24U > spa_len)
				return -EINVAL;
			saw_skip = true;
			off += 24U;
		} else if (tag == NNP_SPA_TAG_VERSION) {
			if (off + 16U > spa_len)
				return -EINVAL;
			saw_ver = true;
			off += 16U;
		} else {
			return -EILSEQ;
		}
	}

	if (off != spa_len || dup_cnt != 64U || pf_cnt != 64U ||
	    (!is_132 && pt_cnt != 512U) || !saw_skip || !saw_ver)
		return -EINVAL;
	return 0;
}

int nnp_audit_and_locate_manifest(const uint8_t *fw_buf, size_t fw_len,
				     uint16_t expected_chip_id,
				     const uint8_t **out_manifest_ptr,
				     size_t *out_manifest_len,
				     uint8_t out_iram_spa_sha256[32])
{
	size_t off_133 = (size_t)NNP_ZX279133_MAX_PC * 8U +
			 NNP_PART_B_BYTES_ZX279133; /* 98304 + 5160 = 103464 */
	size_t off_132 = (size_t)NNP_ZX279132_MAX_PC * 8U +
			 NNP_PART_B_BYTES_ZX279132; /* 131072 + 1064 = 132136 */
	size_t part_a_len, part_b_len, part_c_off;
	uint16_t chip_id, max_pc, pipe_end, adapter_pc, tail_pc, pon_res, flags;
	bool is_132;
	uint32_t s, idle_end, tail_crc;
	int rc;

	if (!fw_buf || !out_manifest_ptr || !out_manifest_len || !out_iram_spa_sha256)
		return -EINVAL;

	/* Locate exact Part C `"NNV2"` boundary using FG-004 Part B sizes (`CP-W1->W2-M0-05`) */
	if (fw_len >= off_133 + 128U &&
	    v2_get_le32(fw_buf + off_133) == NNP_MANIFEST_MAGIC_LE &&
	    v2_get_le16(fw_buf + off_133 + 0x08U) == NNP_CHIP_ZX279133) {
		is_132 = false;
		max_pc = NNP_ZX279133_MAX_PC;
		part_a_len = (size_t)NNP_ZX279133_MAX_PC * 8U;
		part_b_len = NNP_PART_B_BYTES_ZX279133;
		part_c_off = off_133;
	} else if (fw_len >= off_132 + 128U &&
		   v2_get_le32(fw_buf + off_132) == NNP_MANIFEST_MAGIC_LE &&
		   v2_get_le16(fw_buf + off_132 + 0x08U) == NNP_CHIP_ZX279132) {
		is_132 = true;
		max_pc = NNP_ZX279132_MAX_PC;
		part_a_len = (size_t)NNP_ZX279132_MAX_PC * 8U;
		part_b_len = NNP_PART_B_BYTES_ZX279132;
		part_c_off = off_132;
	} else {
		return -ENOEXEC;
	}

	chip_id = v2_get_le16(fw_buf + part_c_off + 0x08U);
	if (expected_chip_id != 0U && chip_id != expected_chip_id)
		return -EXDEV;

	pipe_end = v2_get_le16(fw_buf + part_c_off + 0x0cU);
	adapter_pc = v2_get_le16(fw_buf + part_c_off + 0x0eU);
	tail_pc = v2_get_le16(fw_buf + part_c_off + 0x10U);
	pon_res = v2_get_le16(fw_buf + part_c_off + 0x12U);
	flags = v2_get_le16(fw_buf + part_c_off + 0x34U);

	if (adapter_pc != max_pc - 160U || tail_pc != max_pc - 80U ||
	    pipe_end == 0U || pipe_end > adapter_pc ||
	    pon_res > adapter_pc - pipe_end)
		return -EINVAL;

	/*
	 * 1. FG-003 / FG-019 / FG-033 (`CP-W1->W2-M1-03b` & `CP-W1->W2-M2-02a` Fix):
	 *    - Every IRAM slot `[0..max_pc)` MUST have `bits[63:59] == 0`;
	 *    - `0x0080` (`TRAP`) and unassigned `op16 < 0x0008` (except `0` NOP) are illegal;
	 *    - On `ZX279132`, fused `0x0533` ERAM and ANY SE / KeyCopy (`0x0540..0x057f`) /
	 *      Header-Store (`0x0400..0x047f`) / CBR (`0x0200..0x02bf`) / ALU (`0x0600..0x067f`) /
	 *      BranchReg (`0x0680..0x06bf`, `rhs_reg` at `bits[29:24]`) access to physically
	 *      absent `SPR[48..51]` (`bank2`) MUST be rejected with `-EILSEQ`!
	 */
	for (s = 0U; s < max_pc; ++s) {
		uint64_t w = v2_get_le64(fw_buf + (size_t)s * 8U);
		uint16_t op16 = (uint16_t)(w >> 48);

		if ((w & ~NNP_PPU_VALID_59BIT_MASK) != 0ULL)
			return -EILSEQ;
		if (op16 == 0x0080U || (w != 0ULL && op16 < 0x0008U))
			return -EILSEQ;
		if (is_132) {
			uint64_t low12 = w & 0xfffULL;

			if (low12 == 0x533ULL)
				return -EILSEQ;
			if (op16 == 0x0018U &&
			    (low12 == 2ULL || low12 == 3ULL || low12 == 4ULL)) {
				uint32_t bit25 = (uint32_t)((w >> 25) & 1ULL);
				uint32_t off3 = (uint32_t)((w >> 22) & 7ULL);
				uint32_t rb = 32U + 16U * bit25 + 2U * off3;
				uint32_t span = (low12 == 4ULL) ? 8U : 4U;

				if (rb <= 51U && rb + span > 48U)
					return -EILSEQ;
			}
			if ((op16 >= 0x0500U && op16 <= 0x057fU) ||
			    (op16 >= 0x0200U && op16 <= 0x02bfU) ||
			    (op16 >= 0x0400U && op16 <= 0x047fU) ||
			    (op16 >= 0x0600U && op16 <= 0x06bfU)) {
				uint32_t sr = (uint32_t)((w >> 35) & 0x3fULL);

				if (sr >= 48U && sr <= 51U)
					return -EILSEQ;
				/*
				 * Covers both 2-operand ALU (`0x0600..0x067f`) AND
				 * `BranchReg` (`0x0680..0x06bf`) `rhs_reg` at `[29:24]`!
				 */
				if (op16 >= 0x0600U && op16 <= 0x06bfU) {
					uint32_t sb = (uint32_t)((w >> 24) & 0x3fULL);

					if (sb >= 48U && sb <= 51U)
						return -EILSEQ;
				}
			}
		}
	}

	/*
	 * 2. FG-011 & CP-W2->W1-M1-01b:
	 *    - Free pool `[pipeline_end_pc .. adapter_start_pc - pon_top_reserved_slots)`
	 *      MUST be 100% `IDLE (0x0018000000000040)`.
	 *    - When `HAS_PON == 1` (`pon_res == 20`), `[adapter_start_pc - 20 .. adapter_start_pc)`
	 *      MUST contain pre-baked `uni0_stub8 + omci_rx_trampoline12`.
	 */
	idle_end = (uint32_t)adapter_pc - (uint32_t)pon_res;
	for (s = pipe_end; s < idle_end; ++s) {
		if (v2_get_le64(fw_buf + (size_t)s * 8U) != NNP_PPU_INST_IDLE_WORD)
			return -EILSEQ;
	}
	if ((flags & NNP_MF_FLAG_HAS_PON) != 0U) {
		uint64_t uni0_entry = v2_get_le64(fw_buf + (size_t)(adapter_pc - 20U) * 8U);
		uint64_t omci_entry = v2_get_le64(fw_buf + (size_t)(adapter_pc - 12U) * 8U);

		if (pon_res != 20U ||
		    uni0_entry == NNP_PPU_INST_IDLE_WORD ||
		    omci_entry == NNP_PPU_INST_IDLE_WORD)
			return -EILSEQ;
	}

	/* 3. FG-017: Tail-80 BE59 CRC-32 MUST equal `0xd93c938f` */
	tail_crc = nnp_crc32_be59_words(fw_buf + (size_t)tail_pc * 8U,
					   NNP_TAIL80_SLOTS);
	if (tail_crc != NNP_TAIL80_EXPECTED_CRC32)
		return -EBADMSG;

	/* 4. FG-004 & CP-W1->W2-M2-02b: Part B SPA Trailer structure & PC bounds audit */
	rc = v2_audit_part_b_spa(fw_buf + part_a_len, part_b_len, is_132,
				 tail_pc);
	if (rc != 0)
		return rc;

	nnp_sha256(fw_buf, part_c_off, out_iram_spa_sha256);
	*out_manifest_ptr = fw_buf + part_c_off;
	*out_manifest_len = fw_len - part_c_off;
	return 0;
}

static NNP_NOINLINE int
v2_check_canonical_table_abi(const struct nnp_logical_table_entry *te,
			     bool is_132, uint16_t abi_minor)
{
	unsigned int i;

	if (!nnp_fw_manifest_ver_is_abi24(NNP_FW_ABI_MAJOR, abi_minor))
		return -EPROTONOSUPPORT;

	for (i = 0U; i < NNP_CANONICAL_TABLE_COUNT; ++i) {
		const struct nnp_abi_table_spec *sp = &NNP_CANONICAL_TABLES[i];

		if (sp->logical_table_id != te->logical_table_id)
			continue;
		if (sp->hw_sdt_no != te->hw_sdt_no ||
		    sp->storage_type != te->storage_type ||
		    sp->key_bytes != te->key_bytes ||
		    sp->row_bytes != te->row_bytes ||
		    sp->c11_abi_hash64 != te->c11_abi_hash64)
			return -EILSEQ;
		if (te->storage_type == NNP_STORAGE_ZCAM_HASH) {
			uint32_t exp_cap = is_132 ? sp->base_or_cap_132 :
						    sp->base_or_cap_133;

			if (te->base_blk_or_cap != exp_cap)
				return -EILSEQ;
		} else if (te->storage_type == NNP_STORAGE_SE_PLCR) {
			uint32_t exp_base = is_132 ? sp->base_or_cap_132 :
						     sp->base_or_cap_133;

			if (te->base_blk_or_cap != exp_base)
				return -EILSEQ;
		}
		return 0;
	}
	return -EILSEQ;
}

static NNP_NOINLINE int
v2_parse_logical_tables_tlv(const uint8_t *body, uint32_t tlv_len,
				       bool is_132, bool verify_canonical_abi,
				       struct nnp_parsed_manifest *out,
				       bool *out_saw_sdt0)
{
	uint64_t seen_sdt_lo = 0ULL, seen_sdt_hi = 0ULL;
	uint32_t seen_zcam_tids = 0U, sum_zcam_cap = 0U;
	uint16_t cnt, r16, ti, tj;

	if (tlv_len < 4U)
		return -EINVAL;
	cnt = v2_get_le16(&body[0]);
	r16 = v2_get_le16(&body[2]);
	if (r16 != 0U || cnt != out->hdr.logical_table_count ||
	    4ULL + (uint64_t)cnt * 32ULL != (uint64_t)tlv_len)
		return -EINVAL;

	out->table_count = cnt;
	*out_saw_sdt0 = false;

	for (ti = 0U; ti < cnt; ++ti) {
		const uint8_t *ep = &body[4U + (size_t)ti * 32U];
		struct nnp_logical_table_entry *te = &out->tables[ti];
		int rc;

		te->logical_table_id = v2_get_le16(&ep[0x00]);
		te->hw_sdt_no = ep[0x02];
		te->storage_type = ep[0x03];
		te->key_bytes = ep[0x04];
		te->row_bytes = ep[0x05];
		te->zcam_tid5 = ep[0x06];
		te->zcam_cell_mask5 = ep[0x07];
		te->base_blk_or_cap = v2_get_le32(&ep[0x08]);
		te->depth_entries = v2_get_le32(&ep[0x0c]);
		te->c11_abi_hash64 = v2_get_le64(&ep[0x10]);
		te->table_flags = v2_get_le32(&ep[0x18]);
		te->reserved32 = v2_get_le32(&ep[0x1c]);

		if (te->hw_sdt_no >= 128U || te->reserved32 != 0U)
			return -EINVAL;
		if (te->hw_sdt_no < 64U) {
			if ((seen_sdt_lo & (1ULL << te->hw_sdt_no)) != 0ULL)
				return -EINVAL;
			seen_sdt_lo |= (1ULL << te->hw_sdt_no);
		} else {
			if ((seen_sdt_hi & (1ULL << (te->hw_sdt_no - 64U))) != 0ULL)
				return -EINVAL;
			seen_sdt_hi |= (1ULL << (te->hw_sdt_no - 64U));
		}

		/* CP-W1->W2-M1-02a: Reject duplicate logical_table_id */
		for (tj = 0U; tj < ti; ++tj) {
			if (out->tables[tj].logical_table_id == te->logical_table_id)
				return -EINVAL;
		}
		/* CP-W1->W2-M1-02b: Reject zero c11_abi_hash64 even in relaxed mode */
		if (te->c11_abi_hash64 == 0ULL)
			return -EILSEQ;

		if (te->storage_type == NNP_STORAGE_BANNED_SE_DDR)
			return -EOPNOTSUPP; /* FG-106 */

		if (te->storage_type == NNP_STORAGE_SMMU0_ERAM) {
			uint32_t tblks_i = 0U;
			uint64_t start_i, end_i;

			if (te->key_bytes != 4U ||
			    (te->row_bytes != 4U && te->row_bytes != 8U &&
			     te->row_bytes != 16U) ||
			    te->zcam_tid5 != NNP_ZCAM_TID_NONE ||
			    te->zcam_cell_mask5 != 0U)
				return -EINVAL;
			if (nnp_validate_eram_region(is_132, te->row_bytes,
							te->base_blk_or_cap,
							te->depth_entries,
							&tblks_i) != 0)
				return -EINVAL;

			/*
			 * CP-W1->W2-M0-01 Fix: Pairwise SMMU0 ERAM `[base, base+blks)`
			 * non-overlap check across all previously parsed ERAM tables!
			 */
			start_i = (uint64_t)te->base_blk_or_cap;
			end_i = start_i + (uint64_t)tblks_i;
			for (tj = 0U; tj < ti; ++tj) {
				const struct nnp_logical_table_entry *prev =
					&out->tables[tj];
				uint32_t tblks_j = 0U;
				uint64_t start_j, end_j;

				if (prev->storage_type != NNP_STORAGE_SMMU0_ERAM)
					continue;
				(void)nnp_validate_eram_region(
					is_132, prev->row_bytes,
					prev->base_blk_or_cap,
					prev->depth_entries, &tblks_j);
				start_j = (uint64_t)prev->base_blk_or_cap;
				end_j = start_j + (uint64_t)tblks_j;
				if (!(end_i <= start_j || end_j <= start_i))
					return -EINVAL;
			}

			if (te->hw_sdt_no == 0U) {
				if (te->base_blk_or_cap != out->hdr.sdt0_eram_base_blk ||
				    te->depth_entries != out->hdr.sdt0_eram_depth ||
				    te->row_bytes != 16U)
					return -EINVAL;
				*out_saw_sdt0 = true;
			}
		} else if (te->storage_type == NNP_STORAGE_ZCAM_HASH) {
			uint32_t cell_need = 1U + (uint32_t)te->key_bytes +
					     (uint32_t)te->row_bytes;

			if (te->key_bytes == 0U || te->key_bytes > 48U ||
			    (te->key_bytes & 3U) != 0U ||
			    (te->row_bytes != 16U && te->row_bytes != 32U) ||
			    cell_need > 64U)
				return -EMSGSIZE;
			if (te->zcam_tid5 >= NNP_ZCAM_MAX_TID5 ||
			    (seen_zcam_tids & (1U << te->zcam_tid5)) != 0U)
				return -EINVAL;
			if (te->zcam_cell_mask5 == 0U ||
			    (te->zcam_cell_mask5 & ~0x1fU) != 0U ||
			    (te->zcam_cell_mask5 & (is_132 ? 0x0fU : 0x1fU)) == 0U ||
			    te->depth_entries != 256U ||
			    te->base_blk_or_cap == 0U)
				return -EINVAL;

			/*
			 * CP-W1->W2-M0-02 & CP-W1->W2-M9-02 Fix:
			 * Enforce chip-exact global ZCAM ceiling (`4,096` on 16-Way ZX279132,
			 * `5,120` on 20-Way ZX279133)!
			 */
			{
				uint32_t max_zcam = is_132 ? 4096U :
						    NNP_ZCAM_TOTAL_CELLS;

				if (te->base_blk_or_cap > max_zcam ||
				    sum_zcam_cap + te->base_blk_or_cap > max_zcam)
					return -ENOSPC;
			}
			sum_zcam_cap += te->base_blk_or_cap;
			seen_zcam_tids |= (1U << te->zcam_tid5);
		} else if (te->storage_type == NNP_STORAGE_SE_PLCR) {
			/*
			 * CP-W1->W2-M0-02b & CP-W2->W1-M1-03 Fix:
			 * Dedicated `SDT 26 SE_PLCR` (`40960` on 133 / `45056` on 132) gate!
			 */
			rc = nnp_validate_se_plcr_sdt26(
				is_132, te->hw_sdt_no, te->key_bytes,
				te->row_bytes, te->zcam_tid5,
				te->zcam_cell_mask5, te->base_blk_or_cap,
				te->depth_entries);
			if (rc != 0)
				return rc;
			out->has_se_plcr_sdt26 = true;
		} else {
			return -EOPNOTSUPP;
		}

		if (verify_canonical_abi) {
			rc = v2_check_canonical_table_abi(te, is_132,
							  out->hdr.abi_minor);
			if (rc != 0)
				return rc;
		}
	}

	out->total_zcam_quota = sum_zcam_cap;
	return 0;
}

static NNP_NOINLINE uint32_t v2_calc_manifest_hdr_crc32(const uint8_t *buf)
{
	uint8_t hdr_copy[128];

	memcpy(hdr_copy, buf, sizeof(hdr_copy));
	memset(&hdr_copy[0x38], 0, 4U);
	return nnp_crc32_ieee(hdr_copy, sizeof(hdr_copy));
}

static NNP_NOINLINE int
v2_parse_manifest_tlvs(const uint8_t *buf, size_t buf_len, bool is_132,
		       bool verify_canonical_abi,
		       struct nnp_parsed_manifest *out);

int nnp_parse_pipeline_manifest(const uint8_t *buf, size_t buf_len,
				   uint16_t expected_chip_id,
				   const uint8_t *opt_iram_spa_sha256,
				   bool verify_canonical_abi,
				   struct nnp_parsed_manifest *out)
{
	uint8_t digest[32];
	bool is_132;
	uint16_t exp_max_pc;
	uint32_t calc_crc;

	if (!buf || !out || buf_len < sizeof(struct nnp_manifest_hdr))
		return -EINVAL;

	memset(out, 0, sizeof(*out));
	calc_crc = v2_calc_manifest_hdr_crc32(buf);

	out->hdr.abi_magic = v2_get_le32(&buf[0x00]);
	out->hdr.abi_major = v2_get_le16(&buf[0x04]);
	out->hdr.abi_minor = v2_get_le16(&buf[0x06]);
	out->hdr.chip_id = v2_get_le16(&buf[0x08]);
	out->hdr.max_pc = v2_get_le16(&buf[0x0a]);
	out->hdr.pipeline_end_pc = v2_get_le16(&buf[0x0c]);
	out->hdr.adapter_start_pc = v2_get_le16(&buf[0x0e]);
	out->hdr.tail80_start_pc = v2_get_le16(&buf[0x10]);
	out->hdr.pon_top_reserved_slots = v2_get_le16(&buf[0x12]);
	out->hdr.sdt0_hw_no = buf[0x14];
	out->hdr.sdt0_feature_word_idx = buf[0x15];
	out->hdr.max_fastpath_eram_lookups = buf[0x16];
	out->hdr.max_fastpath_zcam_lookups = buf[0x17];
	out->hdr.sdt0_eram_base_blk = v2_get_le32(&buf[0x18]);
	out->hdr.sdt0_eram_depth = v2_get_le32(&buf[0x1c]);
	out->hdr.supported_feature_mask = v2_get_le32(&buf[0x20]);
	out->hdr.default_enabled_feature_mask = v2_get_le32(&buf[0x24]);
	out->hdr.logical_table_count = v2_get_le16(&buf[0x28]);
	out->hdr.tlv_count = v2_get_le16(&buf[0x2a]);
	out->hdr.pipeline_wcet_cycles = v2_get_le32(&buf[0x2c]);
	out->hdr.tlv_payload_byte_len = v2_get_le32(&buf[0x30]);
	out->hdr.flags = v2_get_le16(&buf[0x34]);
	out->hdr.reserved16 = v2_get_le16(&buf[0x36]);
	out->hdr.header_crc32 = v2_get_le32(&buf[0x38]);
	out->hdr.reserved32 = v2_get_le32(&buf[0x3c]);
	memcpy(out->hdr.iram_spa_sha256, &buf[0x40], 32U);
	memcpy(out->hdr.tlv_payload_sha256, &buf[0x60], 32U);

	if (out->hdr.abi_magic != NNP_MANIFEST_MAGIC_LE)
		return -ENOEXEC;
	if (calc_crc != out->hdr.header_crc32)
		return -EBADMSG;
	if (!nnp_fw_manifest_ver_is_abi24(out->hdr.abi_major,
					  out->hdr.abi_minor))
		return -EPROTONOSUPPORT;
	if (out->hdr.chip_id != NNP_CHIP_ZX279133 &&
	    out->hdr.chip_id != NNP_CHIP_ZX279132)
		return -EINVAL;
	if (expected_chip_id != 0U && out->hdr.chip_id != expected_chip_id)
		return -EXDEV;

	if ((out->hdr.tlv_payload_byte_len & 7U) != 0U ||
	    128ULL + (uint64_t)out->hdr.tlv_payload_byte_len != (uint64_t)buf_len)
		return -EINVAL;

	if (out->hdr.reserved16 != 0U || out->hdr.reserved32 != 0U ||
	    (out->hdr.flags & ~NNP_MF_FLAGS_KNOWN_MASK) != 0U)
		return -EINVAL;

	/* FG-139: Cleanroom V2 nnp.bin MUST declare NO_SPA15_CSUM */
	if ((out->hdr.flags & NNP_MF_FLAG_NO_SPA15_CSUM) == 0U)
		return -EINVAL;

	is_132 = (out->hdr.chip_id == NNP_CHIP_ZX279132);
	exp_max_pc = is_132 ? NNP_ZX279132_MAX_PC : NNP_ZX279133_MAX_PC;
	if (out->hdr.max_pc != exp_max_pc ||
	    out->hdr.tail80_start_pc != exp_max_pc - NNP_TAIL80_SLOTS ||
	    out->hdr.adapter_start_pc !=
	    exp_max_pc - NNP_TAIL80_SLOTS - NNP_ADAPTER_SLOTS)
		return -EINVAL;

	if (out->hdr.pipeline_end_pc == 0U ||
	    (out->hdr.pipeline_end_pc & 3U) != 0U ||
	    out->hdr.pipeline_end_pc > NNP_CBR13_WALL_PC ||
	    out->hdr.pipeline_end_pc >
	    out->hdr.adapter_start_pc - out->hdr.pon_top_reserved_slots)
		return -EINVAL;

	if ((out->hdr.flags & NNP_MF_FLAG_HAS_PON) != 0U) {
		if (out->hdr.pon_top_reserved_slots != NNP_PON_TOP_RESERVED_SLOTS)
			return -EINVAL;
	} else if (out->hdr.pon_top_reserved_slots != 0U ||
		   (out->hdr.supported_feature_mask & NNP_FEAT_PON_EGRESS) != 0U) {
		/* SG-14: Non-PON `nnp-eth.bin` MUST eliminate PON top slots & `FEAT_PON_EGRESS` */
		return -EINVAL;
	}

	if (out->hdr.max_fastpath_eram_lookups > 1U ||
	    out->hdr.max_fastpath_zcam_lookups > 2U)
		return -EINVAL;

	if ((out->hdr.supported_feature_mask & ~NNP_FEAT_ALL_12_MASK) != 0U ||
	    (out->hdr.supported_feature_mask & NNP_FEAT_INGRESS_PARSE) == 0U ||
	    (out->hdr.default_enabled_feature_mask &
	     ~out->hdr.supported_feature_mask) != 0U ||
	    out->hdr.sdt0_hw_no != 0U ||
	    out->hdr.sdt0_feature_word_idx != 0U ||
	    out->hdr.sdt0_eram_depth < 8U ||
	    out->hdr.sdt0_eram_depth > NNP_SDT0_MAX_PORTS)
		return -EINVAL;
	if (nnp_validate_eram_region(is_132, 16U, out->hdr.sdt0_eram_base_blk,
					out->hdr.sdt0_eram_depth, NULL) != 0)
		return -EINVAL;

	if (out->hdr.logical_table_count == 0U ||
	    out->hdr.logical_table_count > NNP_MAX_LOGICAL_TABLES ||
	    out->hdr.tlv_count == 0U || out->hdr.tlv_count > NNP_MAX_TLVS)
		return -EINVAL;

	nnp_sha256(&buf[128], out->hdr.tlv_payload_byte_len, digest);
	if (memcmp(digest, out->hdr.tlv_payload_sha256, 32U) != 0)
		return -EBADMSG;
	if (opt_iram_spa_sha256 &&
	    memcmp(opt_iram_spa_sha256, out->hdr.iram_spa_sha256, 32U) != 0)
		return -EBADMSG;

	return v2_parse_manifest_tlvs(buf, buf_len, is_132,
				      verify_canonical_abi, out);
}

static NNP_NOINLINE int
v2_parse_manifest_tlvs(const uint8_t *buf, size_t buf_len, bool is_132,
		       bool verify_canonical_abi,
		       struct nnp_parsed_manifest *out)
{
	bool saw_tables = false, saw_deps = false, saw_sdt0 = false;
	bool saw_probe = false, saw_prov = false, saw_gates = false, saw_ext_hooks = false;
	uint16_t parsed_tlvs = 0U;
	size_t off = 128U;

	while (off < buf_len) {
		uint16_t tlv_type, tlv_flags;
		uint32_t tlv_len;
		uint64_t aligned_len, next_off;
		size_t p;
		int rc;

		if (buf_len - off < 8U)
			return -EINVAL;
		tlv_type = v2_get_le16(&buf[off]);
		tlv_flags = v2_get_le16(&buf[off + 2U]);
		tlv_len = v2_get_le32(&buf[off + 4U]);
		aligned_len = ((uint64_t)tlv_len + 7ULL) & ~7ULL;
		next_off = (uint64_t)off + 8ULL + aligned_len;
		if (next_off > (uint64_t)buf_len)
			return -EINVAL;

		for (p = off + 8U + (size_t)tlv_len; p < (size_t)next_off; ++p) {
			if (buf[p] != 0U)
				return -EINVAL;
		}
		parsed_tlvs++;

		if (tlv_type == NNP_TLV_LOGICAL_TABLES) {
			if (saw_tables)
				return -EINVAL;
			saw_tables = true;
			rc = v2_parse_logical_tables_tlv(&buf[off + 8U], tlv_len,
							 is_132,
							 verify_canonical_abi,
							 out, &saw_sdt0);
			if (rc != 0)
				return rc;
		} else if (tlv_type == NNP_TLV_FEATURE_DEPS) {
			uint16_t dcnt, di;
			const uint8_t *body = &buf[off + 8U];

			if (saw_deps || (tlv_len & 7U) != 0U ||
			    tlv_len > NNP_MAX_FEATURE_DEPS * 8U)
				return -EINVAL;
			saw_deps = true;
			dcnt = (uint16_t)(tlv_len / 8U);
			out->dep_count = dcnt;
			for (di = 0U; di < dcnt; ++di) {
				uint32_t fb = v2_get_le32(&body[di * 8U]);
				uint32_t req = v2_get_le32(&body[di * 8U + 4U]);

				if (fb == 0U || (fb & (fb - 1U)) != 0U ||
				    (fb & ~out->hdr.supported_feature_mask) != 0U ||
				    (req & ~out->hdr.supported_feature_mask) != 0U ||
				    ((out->hdr.default_enabled_feature_mask & fb) != 0U &&
				     (out->hdr.default_enabled_feature_mask & req) != req))
					return -EINVAL;
				out->deps[di].feature_bit = fb;
				out->deps[di].requires_mask = req;
			}
		} else if (tlv_type == NNP_TLV_PROBE_EXPECT) {
			const uint8_t *body = &buf[off + 8U];
			bool is_probe_fw = ((out->hdr.flags &
					     NNP_MF_FLAG_IS_PROBE_FW) != 0U);
			uint8_t sha_or = 0U;
			unsigned int si;

			if (saw_probe || tlv_len != 36U)
				return -EINVAL;
			/* FG-V2-W1-074 / CP-W1->W2-M7-02: `0x0303` iff `IS_PROBE_FW` */
			if (!is_probe_fw)
				return -EPROTO;
			if ((tlv_flags & NNP_TLV_FLAG_CRITICAL) == 0U)
				return -EINVAL;
			saw_probe = true;
			out->probe_info.present = true;
			out->probe_info.probe_count = v2_get_le16(&body[0]);
			out->probe_info.flags = v2_get_le16(&body[2]);
			memcpy(out->probe_info.golden_json_sha256, &body[4], 32U);
			for (si = 0U; si < 32U; ++si)
				sha_or |= out->probe_info.golden_json_sha256[si];
			if (out->probe_info.probe_count == 0U ||
			    out->probe_info.probe_count > NNP_MAX_PROBES ||
			    out->probe_info.flags != 0U ||
			    (is_probe_fw && sha_or == 0U))
				return -EINVAL;
		} else if (tlv_type == NNP_TLV_BUILD_PROVENANCE) {
			const uint8_t *body = &buf[off + 8U];

			if (saw_prov || tlv_len < 32U)
				return -EINVAL;
			saw_prov = true;
			if (verify_canonical_abi &&
			    memcmp(body, NNP_C11_ABI_HEADER_SHA256, 32U) != 0)
				return -EILSEQ;
			out->provenance_verified = true;
		} else if (tlv_type == NNP_TLV_FEATURE_GATE_PCS) {
			uint16_t gcnt, gi;
			uint32_t seen_gate_bits = 0U;
			const uint8_t *body = &buf[off + 8U];

			if (saw_gates || (tlv_len & 7U) != 0U ||
			    tlv_len > NNP_MAX_FEATURE_GATES * 8U)
				return -EINVAL;
			saw_gates = true;
			gcnt = (uint16_t)(tlv_len / 8U);
			out->gate_count = gcnt;
			for (gi = 0U; gi < gcnt; ++gi) {
				struct nnp_feature_gate_pc_entry *ge =
					&out->gates[gi];
				uint32_t gmask;

				ge->feat_bit = v2_get_le16(&body[gi * 8U]);
				ge->gate_cbr_pc = v2_get_le16(&body[gi * 8U + 2U]);
				ge->bypass_target_pc =
					v2_get_le16(&body[gi * 8U + 4U]);
				ge->module_slots =
					v2_get_le16(&body[gi * 8U + 6U]);
				if (ge->feat_bit >= 12U ||
				    ge->module_slots == 0U)
					return -EINVAL;
				gmask = 1U << ge->feat_bit;
				if ((gmask & out->hdr.supported_feature_mask) == 0U ||
				    (seen_gate_bits & gmask) != 0U)
					return -EINVAL;
				seen_gate_bits |= gmask;
				if (ge->gate_cbr_pc >= out->hdr.pipeline_end_pc ||
				    ge->bypass_target_pc >= out->hdr.pipeline_end_pc ||
				    ge->bypass_target_pc <= ge->gate_cbr_pc)
					return -EINVAL;
			}
		} else if (tlv_type == NNP_TLV_EXT_HOOKS) {
			const uint8_t *body = &buf[off + 8U];
			uint16_t hi, rsv;

			if (saw_ext_hooks || tlv_len != 20U)
				return -EINVAL;
			saw_ext_hooks = true;
			for (hi = 0U; hi < NNP_EXT_HOOK_COUNT; ++hi) {
				out->ext_hooks.hook_pc[hi] = v2_get_le16(&body[hi * 2U]);
				out->ext_hooks.hook_ret_pc[hi] = v2_get_le16(&body[6U + hi * 2U]);
				if (out->ext_hooks.hook_pc[hi] >= out->hdr.pipeline_end_pc ||
				    out->ext_hooks.hook_ret_pc[hi] >= out->hdr.pipeline_end_pc ||
				    out->ext_hooks.hook_ret_pc[hi] <= out->ext_hooks.hook_pc[hi])
					return -EINVAL;
			}
			out->ext_hooks.ext_pool_start_pc = v2_get_le16(&body[12U]);
			out->ext_hooks.ext_pool_end_pc = v2_get_le16(&body[14U]);
			out->ext_hooks.flags = v2_get_le16(&body[16U]);
			rsv = v2_get_le16(&body[18U]);
			if (rsv != 0U ||
			    (out->ext_hooks.ext_pool_start_pc & 3U) != 0U ||
			    (out->ext_hooks.ext_pool_end_pc & 3U) != 0U ||
			    out->ext_hooks.ext_pool_start_pc >= out->ext_hooks.ext_pool_end_pc ||
			    out->ext_hooks.ext_pool_end_pc > NNP_EXT_POOL_END_PC)
				return -EINVAL;
			out->ext_hooks.present = true;
		} else if (tlv_type == NNP_FW_TLV_ABI_SPEC_HASH64) {
			const uint8_t *body = &buf[off + 8U];
			uint64_t spec_h64;

			if (out->has_abi_spec_hash64 ||
			    (tlv_flags & NNP_TLV_FLAG_CRITICAL) != 0U ||
			    tlv_len != NNP_FW_TLV_ABI_SPEC_HASH64_LEN)
				return -EINVAL;
			spec_h64 = (uint64_t)v2_get_le32(&body[0]) |
				   ((uint64_t)v2_get_le32(&body[4]) << 32);
			if (spec_h64 == 0ULL)
				return -EINVAL;
			out->has_abi_spec_hash64 = true;
			out->abi_spec_hash64 = spec_h64;
		} else {
			if ((tlv_flags & NNP_TLV_FLAG_CRITICAL) != 0U)
				return -EOPNOTSUPP;
			out->unknown_noncrit_tlvs++;
		}

		off = (size_t)next_off;
	}

	if (parsed_tlvs != out->hdr.tlv_count || !saw_tables || !saw_sdt0)
		return -EINVAL;
	if ((out->hdr.flags & NNP_MF_FLAG_IS_PROBE_FW) != 0U && !saw_probe)
		return -EINVAL;
	return 0;
}

static NNP_NOINLINE bool
v2_is_valid_cbr13_gate_word(uint64_t word, uint16_t feat_bit,
			    uint16_t bypass_pc)
{
	uint64_t p48 = word & 0xffffffffffffULL;
	uint32_t target13 = (uint32_t)((((p48 >> 41) & 0x7fULL) << 6) |
				       ((p48 >> 13) & 0x3fULL));
	uint32_t imm16 = (uint32_t)((((p48 >> 19) & 0x7ffULL) << 5) |
				    ((p48 >> 5) & 0x1fULL));

	if ((word & ~NNP_PPU_VALID_59BIT_MASK) != 0ULL)
		return false;
	if (((word >> 48) & 0xffffULL) != 0x0290ULL)
		return false;
	if (((p48 >> 35) & 0x3fULL) != 28ULL)
		return false;
	if (((p48 >> 30) & 0x1fULL) != (uint64_t)(20U + feat_bit))
		return false;
	if (imm16 != 0U || ((p48 >> 10) & 0x7ULL) != 0ULL ||
	    (p48 & 0x1fULL) != 0ULL)
		return false;
	return target13 == (uint32_t)bypass_pc;
}

int nnp_verify_feature_gates_in_iram(
	const uint8_t *fw_buf, size_t fw_len,
	const struct nnp_parsed_manifest *mf)
{
	uint32_t seen_bits = 0U;
	uint16_t gi;

	if (!fw_buf || !mf || fw_len < (size_t)mf->hdr.max_pc * 8U)
		return -EINVAL;

	for (gi = 0U; gi < mf->gate_count; ++gi) {
		const struct nnp_feature_gate_pc_entry *ge = &mf->gates[gi];
		uint32_t gmask;
		uint64_t word;
		size_t pc_off;

		if (ge->feat_bit >= 12U || ge->module_slots == 0U)
			return -EINVAL;
		gmask = 1U << ge->feat_bit;
		if ((gmask & mf->hdr.supported_feature_mask) == 0U ||
		    (seen_bits & gmask) != 0U ||
		    ge->gate_cbr_pc >= mf->hdr.pipeline_end_pc ||
		    ge->bypass_target_pc >= mf->hdr.pipeline_end_pc ||
		    ge->bypass_target_pc <= ge->gate_cbr_pc ||
		    ge->gate_cbr_pc >= mf->hdr.max_pc)
			return -EINVAL;
		seen_bits |= gmask;

		pc_off = (size_t)ge->gate_cbr_pc * 8U;
		word = (uint64_t)v2_get_le32(&fw_buf[pc_off]) |
		       ((uint64_t)v2_get_le32(&fw_buf[pc_off + 4U]) << 32);
		if (!v2_is_valid_cbr13_gate_word(word, ge->feat_bit,
						 ge->bypass_target_pc))
			return -EILSEQ;
	}

	/*
	 * CP-W1->W2-M5-03 & CP-W1->W2-M7-02 Fix: Enforce `0x0305` completeness
	 * unconditionally across ALL V2 firmware images (including `IS_PROBE_FW`!)
	 * so forging `IS_PROBE_FW=1` can NEVER bypass `0x0305` gate checks!
	 */
	{
		uint32_t req_bits = mf->hdr.supported_feature_mask &
				    ~NNP_FEAT_INGRESS_PARSE;

		if (seen_bits != req_bits &&
		    seen_bits != mf->hdr.supported_feature_mask)
			return -EILSEQ;
	}
	return 0;
}

const struct nnp_logical_table_entry *
nnp_find_logical_table(const struct nnp_parsed_manifest *mf,
			  uint16_t logical_table_id)
{
	uint16_t i;

	if (!mf)
		return NULL;
	for (i = 0U; i < mf->table_count; ++i) {
		if (mf->tables[i].logical_table_id == logical_table_id)
			return &mf->tables[i];
	}
	return NULL;
}

int nnp_sdt0_build_port_row(const struct nnp_parsed_manifest *mf,
			       uint8_t hw_port, uint32_t init_feature_mask,
			       uint16_t default_vid12,
			       uint16_t port_flags_qid16,
			       uint32_t default_policer_id,
			       uint16_t port_mtu16, uint16_t profile_epoch16,
			       uint8_t out_row16[16])
{
	uint32_t w0;
	uint16_t i;

	if (!mf || !out_row16 || hw_port >= NNP_SDT0_MAX_PORTS ||
	    (uint32_t)hw_port >= mf->hdr.sdt0_eram_depth ||
	    default_vid12 >= 0x0fffU)
		return -EINVAL;
	if ((init_feature_mask & ~mf->hdr.supported_feature_mask) != 0U ||
	    (init_feature_mask & NNP_FEAT_INGRESS_PARSE) == 0U)
		return -EOPNOTSUPP;

	for (i = 0U; i < mf->dep_count; ++i) {
		if ((init_feature_mask & mf->deps[i].feature_bit) != 0U &&
		    (init_feature_mask & mf->deps[i].requires_mask) !=
		    mf->deps[i].requires_mask)
			return -EDOM;
	}

	/*
	 * FG-105 & CP-W1->W2-M0-03:
	 *   word0: BIT(31)=1 (ERAM HIT) | bits[29:24]=hw_port6 | bits[23:0]=feat_mask
	 *   word1: default_vid12 (u16) + port_flags_qid16 (u16)
	 *   word2: default_policer_id (u32)
	 *   word3: port_mtu16 (u16) + profile_epoch16 (u16)
	 */
	w0 = 0x80000000U | (((uint32_t)hw_port & 0x3fU) << 24) |
	     (init_feature_mask & 0x00ffffffU);
	v2_put_le32(&out_row16[0], w0);
	v2_put_le16(&out_row16[4], (uint16_t)(default_vid12 & 0x0fffU));
	v2_put_le16(&out_row16[6], port_flags_qid16);
	v2_put_le32(&out_row16[8], default_policer_id);
	v2_put_le16(&out_row16[12], port_mtu16);
	v2_put_le16(&out_row16[14], profile_epoch16);
	return 0;
}

int nnp_sdt0_preview_toggle_rmw(const struct nnp_sdt0_shadow_mgr *mgr,
				   const struct nnp_parsed_manifest *mf,
				   uint8_t hw_port, uint32_t toggle_bits,
				   bool enable, uint32_t *out_new_mask,
				   uint8_t out_row16[16])
{
	uint32_t cur_mask, next_mask, w0;
	uint16_t i;

	if (!mgr || !mf || !out_new_mask || !out_row16 || toggle_bits == 0U ||
	    hw_port >= NNP_SDT0_MAX_PORTS ||
	    (uint32_t)hw_port >= mf->hdr.sdt0_eram_depth)
		return -EINVAL;
	if (!mgr->seeded[hw_port])
		return -ESTALE;
	if ((toggle_bits & ~mf->hdr.supported_feature_mask) != 0U)
		return -EOPNOTSUPP;
	if (!enable && (toggle_bits & NNP_FEAT_INGRESS_PARSE) != 0U)
		return -EPERM;

	cur_mask = mgr->active_feat_mask[hw_port];
	next_mask = enable ? (cur_mask | toggle_bits) : (cur_mask & ~toggle_bits);

	for (i = 0U; i < mf->dep_count; ++i) {
		if ((next_mask & mf->deps[i].feature_bit) != 0U &&
		    (next_mask & mf->deps[i].requires_mask) !=
		    mf->deps[i].requires_mask)
			return -EDOM;
	}

	/*
	 * Pure preview (`CP-W1->W2-M2-01` Fix): copy `rows[hw_port][0..15]` into
	 * `out_row16` and rewrite ONLY `out_row16[0..3]` (`word0`), leaving
	 * `mgr->rows[hw_port]` and `mgr->active_feat_mask[hw_port]` 100% untouched
	 * until hardware SMMU0 write + reverse-word readback succeed!
	 */
	memcpy(out_row16, mgr->rows[hw_port], 16U);
	w0 = 0x80000000U | (((uint32_t)hw_port & 0x3fU) << 24) |
	     (next_mask & 0x00ffffffU);
	v2_put_le32(&out_row16[0], w0);
	*out_new_mask = next_mask;
	return 0;
}

void nnp_sdt0_commit_shadow_row(struct nnp_sdt0_shadow_mgr *mgr,
				   uint8_t hw_port, uint32_t committed_mask,
				   const uint8_t row16[16])
{
	if (!mgr || !row16 || hw_port >= NNP_SDT0_MAX_PORTS)
		return;
	memcpy(mgr->rows[hw_port], row16, 16U);
	mgr->active_feat_mask[hw_port] = committed_mask;
	mgr->seeded[hw_port] = 1U;
}

int nnp_sdt0_seed_port(struct nnp_sdt0_shadow_mgr *mgr,
			  const struct nnp_parsed_manifest *mf,
			  uint8_t hw_port, uint32_t init_feature_mask,
			  uint16_t default_vid12, uint16_t port_flags_qid16,
			  uint32_t default_policer_id, uint16_t port_mtu16,
			  uint16_t profile_epoch16, uint8_t out_row16[16])
{
	uint8_t tmp16[16];
	int rc;

	if (!mgr)
		return -EINVAL;
	rc = nnp_sdt0_build_port_row(mf, hw_port, init_feature_mask,
					default_vid12, port_flags_qid16,
					default_policer_id, port_mtu16,
					profile_epoch16, tmp16);
	if (rc != 0)
		return rc;
	nnp_sdt0_commit_shadow_row(mgr, hw_port, init_feature_mask, tmp16);
	if (out_row16)
		memcpy(out_row16, tmp16, 16U);
	return 0;
}

int nnp_sdt0_toggle_feature_rmw(struct nnp_sdt0_shadow_mgr *mgr,
				   const struct nnp_parsed_manifest *mf,
				   uint8_t hw_port, uint32_t toggle_bits,
				   bool enable, uint32_t *out_new_mask,
				   uint8_t out_row16[16])
{
	int rc;

	rc = nnp_sdt0_preview_toggle_rmw(mgr, mf, hw_port, toggle_bits,
					    enable, out_new_mask, out_row16);
	if (rc != 0)
		return rc;
	nnp_sdt0_commit_shadow_row(mgr, hw_port, *out_new_mask, out_row16);
	return 0;
}

uint64_t nnp_sanitize_netdev_features(const struct nnp_parsed_manifest *mf,
					 uint64_t raw_features)
{
	if (!mf || (mf->hdr.flags & NNP_MF_FLAG_NO_SPA15_CSUM) != 0U) {
		raw_features &= ~(NNP_NETIF_F_IP_CSUM |
				  NNP_NETIF_F_IPV6_CSUM |
				  NNP_NETIF_F_HW_CSUM);
	}
	return raw_features;
}

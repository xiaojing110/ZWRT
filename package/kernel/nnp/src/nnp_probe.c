/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * nnp_probe.c — ZWRT NNP Silicon Probe (`PROBE-01..08`) Golden JSON
 * Verifier, `0x0303 PROBE_EXPECT` Cryptographic Binder & Dual-Chip Probe Builder.
 *
 * Pure C11, zero external libraries, zero recursion, strictly `< 512B` AArch64
 * stack frame per function (`-Wframe-larger-than=512`).
 */
#include "nnp_probe.h"

#ifdef __KERNEL__
#include <linux/limits.h>
#ifndef UINT64_MAX
#define UINT64_MAX U64_MAX
#endif
#ifndef INT64_MAX
#define INT64_MAX S64_MAX
#endif
#ifndef INT64_MIN
#define INT64_MIN S64_MIN
#endif
#else
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static void pb_put_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static void pb_put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
	p[2] = (uint8_t)((v >> 16) & 0xffU);
	p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void pb_put_le64(uint8_t *p, uint64_t v)
{
	pb_put_le32(p, (uint32_t)(v & 0xffffffffULL));
	pb_put_le32(p + 4U, (uint32_t)(v >> 32));
}
#endif

const char *nnp_probe_verdict_name(uint8_t verdict)
{
	switch (verdict) {
	case NNP_PVERDICT_FWD_PORT:   return "FWD_PORT";
	case NNP_PVERDICT_PUNT_CPU:   return "PUNT_CPU";
	case NNP_PVERDICT_DROP_CLEAN: return "DROP_CLEAN";
	case NNP_PVERDICT_INVARIANT:  return "INVARIANT";
	default:                         return "UNKNOWN";
	}
}

void nnp_hex_encode32(const uint8_t digest[32], char out_hex65[65])
{
	static const char lut[16] = {
		'0', '1', '2', '3', '4', '5', '6', '7',
		'8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
	};
	unsigned int i;

	for (i = 0U; i < 32U; ++i) {
		out_hex65[i * 2U] = lut[(digest[i] >> 4) & 0x0fU];
		out_hex65[i * 2U + 1U] = lut[digest[i] & 0x0fU];
	}
	out_hex65[64] = '\0';
}

static int pb_hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return (int)(c - '0');
	if (c >= 'a' && c <= 'f')
		return 10 + (int)(c - 'a');
	if (c >= 'A' && c <= 'F')
		return 10 + (int)(c - 'A');
	return -1;
}

int nnp_hex_decode32(const char *hex, size_t hex_len,
			uint8_t out_digest[32])
{
	unsigned int i;

	if (!hex || !out_digest)
		return -EINVAL;
	if (hex_len == 66U && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) {
		hex += 2;
		hex_len = 64U;
	}
	if (hex_len != 64U)
		return -EINVAL;
	for (i = 0U; i < 32U; ++i) {
		int hi = pb_hex_nibble(hex[i * 2U]);
		int lo = pb_hex_nibble(hex[i * 2U + 1U]);

		if (hi < 0 || lo < 0)
			return -EINVAL;
		out_digest[i] = (uint8_t)(((unsigned int)hi << 4) |
					  (unsigned int)lo);
	}
	return 0;
}

/* ============================================================================
 * Zero-Recursion `< 256B`-Stack JSON Cursor for `nnp-probe-v2-golden.json`
 * ========================================================================== */
struct pb_jcur {
	const char *buf;
	size_t      len;
	size_t      pos;
};

static void pb_skip_ws(struct pb_jcur *c)
{
	while (c->pos < c->len) {
		char ch = c->buf[c->pos];

		if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n')
			c->pos++;
		else
			break;
	}
}

static int pb_parse_str(struct pb_jcur *c, char *out, size_t cap,
			size_t *opt_raw_len)
{
	size_t w = 0U;

	pb_skip_ws(c);
	if (c->pos >= c->len || c->buf[c->pos] != '"')
		return -EINVAL;
	c->pos++;
	while (c->pos < c->len) {
		char ch = c->buf[c->pos++];

		if (ch == '"') {
			if (out && cap > 0U)
				out[w < cap ? w : (cap - 1U)] = '\0';
			if (opt_raw_len)
				*opt_raw_len = w;
			return 0;
		}
		if (ch == '\\') {
			if (c->pos >= c->len)
				return -EINVAL;
			ch = c->buf[c->pos++];
		}
		if (out && w + 1U < cap)
			out[w] = ch;
		w++;
	}
	return -EINVAL;
}

static int pb_skip_value(struct pb_jcur *c)
{
	int depth = 0;
	bool in_str = false;

	pb_skip_ws(c);
	if (c->pos >= c->len)
		return -EINVAL;

	if (c->buf[c->pos] == '"')
		return pb_parse_str(c, NULL, 0U, NULL);

	if (c->buf[c->pos] == '{' || c->buf[c->pos] == '[') {
		while (c->pos < c->len) {
			char ch = c->buf[c->pos++];

			if (in_str) {
				if (ch == '\\') {
					if (c->pos >= c->len)
						return -EINVAL;
					c->pos++;
				} else if (ch == '"') {
					in_str = false;
				}
				continue;
			}
			if (ch == '"') {
				in_str = true;
			} else if (ch == '{' || ch == '[') {
				depth++;
				if (depth > 32)
					return -E2BIG;
			} else if (ch == '}' || ch == ']') {
				depth--;
				if (depth == 0)
					return 0;
			}
		}
		return -EINVAL;
	}

	while (c->pos < c->len) {
		char ch = c->buf[c->pos];

		if (ch == ',' || ch == '}' || ch == ']' ||
		    ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n')
			break;
		c->pos++;
	}
	return 0;
}

static int pb_parse_int64_or_hex(struct pb_jcur *c, int64_t *out_val)
{
	char tok[40];
	size_t i = 0U, idx = 0U;
	bool neg = false;
	uint64_t acc = 0ULL, base = 10ULL;

	pb_skip_ws(c);
	if (c->pos >= c->len)
		return -EINVAL;

	if (c->buf[c->pos] == '"') {
		if (pb_parse_str(c, tok, sizeof(tok), &i) != 0 || i == 0U ||
		    i >= sizeof(tok))
			return -EINVAL;
	} else {
		while (c->pos < c->len && i + 1U < sizeof(tok)) {
			char ch = c->buf[c->pos];

			if (ch == ',' || ch == '}' || ch == ']' ||
			    ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n')
				break;
			tok[i++] = ch;
			c->pos++;
		}
		tok[i] = '\0';
		if (i == 0U)
			return -EINVAL;
	}

	if (strcmp(tok, "true") == 0) {
		*out_val = 1;
		return 0;
	}
	if (strcmp(tok, "false") == 0) {
		*out_val = 0;
		return 0;
	}

	if (tok[idx] == '-') {
		neg = true;
		idx++;
	} else if (tok[idx] == '+') {
		idx++;
	}
	if (tok[idx] == '0' && (tok[idx + 1U] == 'x' || tok[idx + 1U] == 'X')) {
		base = 16ULL;
		idx += 2U;
	}
	if (tok[idx] == '\0')
		return -EINVAL;

	while (tok[idx] != '\0') {
		int nib = pb_hex_nibble(tok[idx]);

		if (nib < 0 || (uint64_t)nib >= base)
			return -EINVAL;
		/* CP-W1->W2-M8-01b Fix: Strict 64-bit overflow & -INT64_MIN UB guard */
		if (acc > (UINT64_MAX - (uint64_t)nib) / base)
			return -ERANGE;
		acc = acc * base + (uint64_t)nib;
		idx++;
	}
	if (neg) {
		const uint64_t lim = (uint64_t)INT64_MAX + 1ULL;

		if (acc > lim)
			return -ERANGE;
		*out_val = (acc == lim) ? INT64_MIN : -(int64_t)acc;
	} else {
		if (acc > (uint64_t)INT64_MAX)
			return -ERANGE;
		*out_val = (int64_t)acc;
	}
	return 0;
}

static void pb_extract_u16_tag(const char *s, const char *tag,
			       uint16_t max_val, uint16_t *out_u16,
			       uint32_t *io_mask, uint32_t bit)
{
	const char *p = strstr(s, tag);
	uint32_t acc = 0U;
	bool any = false;

	if (!p)
		return;
	p += strlen(tag);
	while (*p >= '0' && *p <= '9') {
		acc = acc * 10U + (uint32_t)(*p - '0');
		any = true;
		p++;
	}
	if (any && acc <= (uint32_t)max_val) {
		*out_u16 = (uint16_t)acc;
		*io_mask |= bit;
	}
}

static int pb_parse_verdict_into_case(struct pb_jcur *c,
				      struct nnp_probe_case *pc)
{
	pb_skip_ws(c);
	if (c->pos < c->len && c->buf[c->pos] == '"') {
		char s[48];
		uint16_t p16 = 0U;

		if (pb_parse_str(c, s, sizeof(s), NULL) != 0)
			return -EINVAL;
		if (strncmp(s, "FWD_PORT", 8U) == 0 ||
		    strncmp(s, "Forwarded", 9U) == 0) {
			pc->verdict = NNP_PVERDICT_FWD_PORT;
			pb_extract_u16_tag(s, "port=", 63U, &p16,
					   &pc->present_mask,
					   NNP_PFIELD_HW_OUT_PORT);
			if (pc->present_mask & NNP_PFIELD_HW_OUT_PORT)
				pc->hw_out_port = (uint8_t)p16;
			pb_extract_u16_tag(s, "qid=", 0x01ffU, &pc->qid9,
					   &pc->present_mask,
					   NNP_PFIELD_QID9);
		} else if (strncmp(s, "PUNT_CPU", 8U) == 0 ||
			   strncmp(s, "PuntedToCpu", 11U) == 0) {
			pc->verdict = NNP_PVERDICT_PUNT_CPU;
			pb_extract_u16_tag(s, "q=", 15U, &pc->qid9,
					   &pc->present_mask,
					   NNP_PFIELD_QID9);
			pb_extract_u16_tag(s, "qid=", 15U, &pc->qid9,
					   &pc->present_mask,
					   NNP_PFIELD_QID9);
		} else if (strncmp(s, "DROP_CLEAN", 10U) == 0 ||
			   strncmp(s, "DroppedClean", 12U) == 0) {
			pc->verdict = NNP_PVERDICT_DROP_CLEAN;
			pb_extract_u16_tag(s, "r=", 15U, &pc->qid9,
					   &pc->present_mask,
					   NNP_PFIELD_QID9);
			pb_extract_u16_tag(s, "reason=", 15U, &pc->qid9,
					   &pc->present_mask,
					   NNP_PFIELD_QID9);
		} else if (strcmp(s, "INVARIANT") == 0 ||
			   strcmp(s, "PASS") == 0) {
			pc->verdict = NNP_PVERDICT_INVARIANT;
		} else {
			return -EINVAL;
		}
		pc->present_mask |= NNP_PFIELD_VERDICT;
		return 0;
	}
	{
		int64_t v = 0;

		if (pb_parse_int64_or_hex(c, &v) != 0 || v < 0 || v > 3)
			return -EINVAL;
		pc->verdict = (uint8_t)v;
		pc->present_mask |= NNP_PFIELD_VERDICT;
		return 0;
	}
}

static __attribute__((__noinline__)) int
pb_parse_one_probe_obj(struct pb_jcur *c, struct nnp_probe_case *pc)
{
	char key[32];
	char hex68[68];
	size_t raw_len = 0U;
	int64_t val = 0;

	memset(pc, 0, sizeof(*pc));
	pb_skip_ws(c);
	if (c->pos >= c->len || c->buf[c->pos] != '{')
		return -EINVAL;
	c->pos++;

	for (;;) {
		int rc;

		pb_skip_ws(c);
		if (c->pos >= c->len)
			return -EINVAL;
		if (c->buf[c->pos] == '}') {
			c->pos++;
			break;
		}
		if (pb_parse_str(c, key, sizeof(key), NULL) != 0)
			return -EINVAL;
		pb_skip_ws(c);
		if (c->pos >= c->len || c->buf[c->pos] != ':')
			return -EINVAL;
		c->pos++;

		if (strcmp(key, "id") == 0 || strcmp(key, "probe_id") == 0) {
			rc = pb_parse_str(c, pc->id, sizeof(pc->id), &raw_len);
			if (rc != 0 || raw_len == 0U ||
			    raw_len >= sizeof(pc->id))
				return -EINVAL;
		} else if (strcmp(key, "title") == 0 ||
			   strcmp(key, "name") == 0 ||
			   strcmp(key, "gate_ref") == 0) {
			rc = pb_parse_str(c, pc->title, sizeof(pc->title), NULL);
			if (rc != 0)
				return rc;
		} else if (strcmp(key, "verdict") == 0 ||
			   strcmp(key, "expected_verdict") == 0) {
			rc = pb_parse_verdict_into_case(c, pc);
			if (rc != 0)
				return rc;
		} else if (strcmp(key, "hw_out_port") == 0 ||
			   strcmp(key, "dst_hw_port") == 0) {
			rc = pb_parse_int64_or_hex(c, &val);
			if (rc != 0 || val < 0 || val > 63)
				return -EINVAL;
			pc->hw_out_port = (uint8_t)val;
			pc->present_mask |= NNP_PFIELD_HW_OUT_PORT;
		} else if (strcmp(key, "qid9") == 0 ||
			   strcmp(key, "queue") == 0) {
			rc = pb_parse_int64_or_hex(c, &val);
			if (rc != 0 || val < 0 || val > 0x01ff)
				return -EINVAL;
			pc->qid9 = (uint16_t)val;
			pc->present_mask |= NNP_PFIELD_QID9;
		} else if (strcmp(key, "pon_gem_id16") == 0 ||
			   strcmp(key, "pon_gem_id") == 0 ||
			   strcmp(key, "expected_pon_gem16_hex") == 0) {
			rc = pb_parse_int64_or_hex(c, &val);
			if (rc != 0 || val < 0 || val > 0xffff)
				return -EINVAL;
			pc->pon_gem_id16 = (uint16_t)val;
			pc->present_mask |= NNP_PFIELD_PON_GEM_ID16;
		} else if (strcmp(key, "tx_pkt_len") == 0 ||
			   strcmp(key, "tx_len") == 0 ||
			   strcmp(key, "expected_tx_pkt_len14") == 0) {
			rc = pb_parse_int64_or_hex(c, &val);
			if (rc != 0 || val < 0 || val > 16383)
				return -EINVAL;
			pc->tx_pkt_len = (uint16_t)val;
			pc->present_mask |= NNP_PFIELD_TX_PKT_LEN;
		} else if (strcmp(key, "spr28") == 0 ||
			   strcmp(key, "ctx_r28") == 0 ||
			   strcmp(key, "expected_r28_hex") == 0) {
			rc = pb_parse_int64_or_hex(c, &val);
			if (rc != 0 || val < 0 || val > 0xffffffffLL)
				return -EINVAL;
			pc->spr28 = (uint32_t)val;
			pc->present_mask |= NNP_PFIELD_SPR28;
		} else if (strcmp(key, "spr29") == 0 ||
			   strcmp(key, "ctx_r29") == 0 ||
			   strcmp(key, "expected_r29_hex") == 0) {
			rc = pb_parse_int64_or_hex(c, &val);
			if (rc != 0 || val < 0 || val > 0xffffffffLL)
				return -EINVAL;
			pc->spr29 = (uint32_t)val;
			pc->present_mask |= NNP_PFIELD_SPR29;
		} else if (strcmp(key, "spr25") == 0 ||
			   strcmp(key, "aux_r25") == 0 ||
			   strcmp(key, "expected_meta48_tag_hex") == 0) {
			rc = pb_parse_int64_or_hex(c, &val);
			if (rc != 0 || val < 0 || val > 0xffffffffLL)
				return -EINVAL;
			pc->spr25 = (uint32_t)val;
			pc->present_mask |= NNP_PFIELD_SPR25;
		} else if (strcmp(key, "bmu_free_delta") == 0 ||
			   strcmp(key, "expected_bmu_free_delta") == 0) {
			rc = pb_parse_int64_or_hex(c, &val);
			if (rc != 0 || val < -65536 || val > 65536)
				return -EINVAL;
			pc->bmu_free_delta = (int32_t)val;
			pc->present_mask |= NNP_PFIELD_BMU_FREE_DELTA;
		} else if (strcmp(key, "pon_runt_tx_140") == 0) {
			rc = pb_parse_int64_or_hex(c, &val);
			if (rc != 0 || val < 0 || val > 0xffffffffLL)
				return -EINVAL;
			pc->pon_runt_tx_140 = (uint32_t)val;
			pc->present_mask |= NNP_PFIELD_PON_RUNT_TX_140;
		} else if (strcmp(key, "sdt0_word1_3_preserved") == 0) {
			rc = pb_parse_int64_or_hex(c, &val);
			if (rc != 0 || (val != 0 && val != 1))
				return -EINVAL;
			pc->sdt0_word1_3_preserved = (uint8_t)val;
			pc->present_mask |= NNP_PFIELD_SDT0_W1_3_PRESERVED;
		} else if (strcmp(key, "iram_writes_runtime") == 0) {
			rc = pb_parse_int64_or_hex(c, &val);
			if (rc != 0 || val < 0 || val > 0xffffffffLL)
				return -EINVAL;
			pc->iram_writes_runtime = (uint32_t)val;
			pc->present_mask |= NNP_PFIELD_IRAM_WRITES_RT;
		} else if (strcmp(key, "frame_sha256") == 0 ||
			   strcmp(key, "expected_wire_sha256") == 0) {
			rc = pb_parse_str(c, hex68, sizeof(hex68), &raw_len);
			if (rc != 0 ||
			    nnp_hex_decode32(hex68, raw_len,
						pc->frame_sha256) != 0)
				return -EINVAL;
			pc->present_mask |= NNP_PFIELD_FRAME_SHA256;
		} else if (strcmp(key, "packet_hex") == 0 ||
			   strcmp(key, "src_hw_port") == 0 ||
			   strcmp(key, "idm_meta3_hex") == 0 ||
			   strcmp(key, "description") == 0 ||
			   strcmp(key, "notes") == 0 ||
			   strcmp(key, "gate") == 0 ||
			   strcmp(key, "silicon_gate") == 0) {
			rc = pb_skip_value(c);
			if (rc != 0)
				return rc;
		} else {
			/* CP-W1->W2-M8-01a Fix: Reject unknown/typo keys */
			return -EINVAL;
		}

		pb_skip_ws(c);
		if (c->pos < c->len && c->buf[c->pos] == ',') {
			c->pos++;
			continue;
		}
		if (c->pos < c->len && c->buf[c->pos] == '}') {
			c->pos++;
			break;
		}
		return -EINVAL;
	}

	/* CP-W1->W2-M8-01a Fix: Require id, verdict, AND >=1 assertion field */
	if (!pc->id[0] ||
	    (pc->present_mask & NNP_PFIELD_VERDICT) == 0U ||
	    (pc->present_mask & ~NNP_PFIELD_VERDICT) == 0U)
		return -EINVAL;
	return 0;
}

static __attribute__((__noinline__)) int
pb_parse_probes_array(struct pb_jcur *c, struct nnp_probe_suite *out_suite)
{
	uint16_t j;

	pb_skip_ws(c);
	if (c->pos >= c->len || c->buf[c->pos] != '[')
		return -EINVAL;
	c->pos++;

	for (;;) {
		struct nnp_probe_case *dst;
		int rc;

		pb_skip_ws(c);
		if (c->pos >= c->len)
			return -EINVAL;
		if (c->buf[c->pos] == ']') {
			c->pos++;
			break;
		}
		if (out_suite->probe_count >= NNP_MAX_PROBES)
			return -E2BIG;

		dst = &out_suite->cases[out_suite->probe_count];
		rc = pb_parse_one_probe_obj(c, dst);
		if (rc != 0)
			return rc;

		/* Reject duplicate probe IDs inside a suite */
		for (j = 0U; j < out_suite->probe_count; ++j) {
			if (strcmp(out_suite->cases[j].id, dst->id) == 0)
				return -EINVAL;
		}
		out_suite->probe_count++;

		pb_skip_ws(c);
		if (c->pos < c->len && c->buf[c->pos] == ',') {
			c->pos++;
			continue;
		}
		if (c->pos < c->len && c->buf[c->pos] == ']') {
			c->pos++;
			break;
		}
		return -EINVAL;
	}

	return (out_suite->probe_count > 0U) ? 0 : -EINVAL;
}

int nnp_probe_parse_suite_json(const char *json_buf, size_t json_len,
				  struct nnp_probe_suite *out_suite)
{
	struct pb_jcur c;
	char key[32];
	char chip_str[24];
	bool saw_probes = false;
	int rc;

	if (!json_buf || json_len == 0U || !out_suite)
		return -EINVAL;

	memset(out_suite, 0, sizeof(*out_suite));
	c.buf = json_buf;
	c.len = json_len;
	c.pos = 0U;

	pb_skip_ws(&c);
	if (c.pos >= c.len)
		return -EINVAL;

	if (c.buf[c.pos] == '[') {
		rc = pb_parse_probes_array(&c, out_suite);
		if (rc != 0)
			return rc;
		pb_skip_ws(&c);
		return (c.pos == c.len) ? 0 : -EINVAL;
	}

	if (c.buf[c.pos] != '{')
		return -EINVAL;
	c.pos++;

	for (;;) {
		pb_skip_ws(&c);
		if (c.pos >= c.len)
			return -EINVAL;
		if (c.buf[c.pos] == '}') {
			c.pos++;
			break;
		}
		if (pb_parse_str(&c, key, sizeof(key), NULL) != 0)
			return -EINVAL;
		pb_skip_ws(&c);
		if (c.pos >= c.len || c.buf[c.pos] != ':')
			return -EINVAL;
		c.pos++;

		if (strcmp(key, "chip_id") == 0 ||
		    strcmp(key, "chip_id_hex") == 0) {
			int64_t cv = 0;

			if (pb_parse_int64_or_hex(&c, &cv) != 0 ||
			    (cv != (int64_t)NNP_CHIP_ZX279133 &&
			     cv != (int64_t)NNP_CHIP_ZX279132))
				return -EINVAL;
			out_suite->chip_id = (uint16_t)cv;
		} else if (strcmp(key, "chip") == 0) {
			if (pb_parse_str(&c, chip_str, sizeof(chip_str),
					 NULL) != 0)
				return -EINVAL;
			if (strcmp(chip_str, "zx279133") == 0 ||
			    strcmp(chip_str, "ZX279133") == 0)
				out_suite->chip_id = NNP_CHIP_ZX279133;
			else if (strcmp(chip_str, "zx279132") == 0 ||
				 strcmp(chip_str, "ZX279132") == 0)
				out_suite->chip_id = NNP_CHIP_ZX279132;
			else
				return -EINVAL;
		} else if (strcmp(key, "probes") == 0) {
			if (saw_probes)
				return -EINVAL;
			saw_probes = true;
			rc = pb_parse_probes_array(&c, out_suite);
			if (rc != 0)
				return rc;
		} else {
			rc = pb_skip_value(&c);
			if (rc != 0)
				return rc;
		}

		pb_skip_ws(&c);
		if (c.pos < c.len && c.buf[c.pos] == ',') {
			c.pos++;
			continue;
		}
		if (c.pos < c.len && c.buf[c.pos] == '}') {
			c.pos++;
			break;
		}
		return -EINVAL;
	}

	pb_skip_ws(&c);
	if (!saw_probes || c.pos != c.len)
		return -EINVAL;
	return 0;
}

int nnp_probe_audit_firmware_and_golden(
	const uint8_t *fw_buf, size_t fw_len,
	const char *golden_json, size_t golden_len,
	uint16_t expected_chip_id,
	struct nnp_driver *work_drv,
	struct nnp_probe_suite *out_golden)
{
	struct nnp_hw_ops ops;
	uint8_t golden_sha[32];
	int rc;

	if (!fw_buf || !golden_json || golden_len == 0U ||
	    !work_drv || !out_golden)
		return -EINVAL;

	memset(&ops, 0, sizeof(ops));
	rc = nnp_drv_init(work_drv, expected_chip_id, &ops, NULL);
	if (rc != 0)
		return rc;

	/* CP-W1->W2-M8-02 Fix: Lock canonical 15-table ABI & 0x0304 matching kmod */
	rc = nnp_drv_load_firmware(work_drv, fw_buf, fw_len, true);
	if (rc != 0)
		return rc;

	if (!work_drv->is_probe_mode ||
	    (work_drv->manifest.hdr.flags & NNP_MF_FLAG_IS_PROBE_FW) == 0U ||
	    !work_drv->manifest.probe_info.present)
		return -EPROTO;

	nnp_sha256((const uint8_t *)golden_json, golden_len, golden_sha);
	if (memcmp(golden_sha,
		   work_drv->manifest.probe_info.golden_json_sha256,
		   32U) != 0)
		return -EBADMSG;

	rc = nnp_probe_parse_suite_json(golden_json, golden_len, out_golden);
	if (rc != 0)
		return rc;

	if (out_golden->chip_id != 0U &&
	    out_golden->chip_id != work_drv->manifest.hdr.chip_id)
		return -EXDEV;
	if (out_golden->probe_count !=
	    work_drv->manifest.probe_info.probe_count)
		return -EPROTO;

	return 0;
}

static const struct nnp_probe_case *
pb_find_case_by_id(const struct nnp_probe_suite *suite, const char *id)
{
	uint16_t i;

	for (i = 0U; i < suite->probe_count; ++i) {
		if (strcmp(suite->cases[i].id, id) == 0)
			return &suite->cases[i];
	}
	return NULL;
}

int nnp_probe_compare_suite(const struct nnp_probe_suite *golden,
			       const struct nnp_probe_suite *observed,
			       struct nnp_probe_eval_report *out_report)
{
	uint16_t i;

	if (!golden || !observed || !out_report || golden->probe_count == 0U)
		return -EINVAL;

	memset(out_report, 0, sizeof(*out_report));
	out_report->total_probes = golden->probe_count;

	for (i = 0U; i < golden->probe_count; ++i) {
		const struct nnp_probe_case *exp = &golden->cases[i];
		const struct nnp_probe_case *obs =
			pb_find_case_by_id(observed, exp->id);
		struct nnp_probe_item_report *rep = &out_report->items[i];
		uint32_t fmask = 0U;

		memcpy(rep->id, exp->id, sizeof(rep->id));
		rep->exp_verdict = exp->verdict;
		rep->exp_tx_len = exp->tx_pkt_len;
		rep->exp_gem_id = exp->pon_gem_id16;
		rep->exp_spr28 = exp->spr28;

		if (!obs) {
			rep->passed = false;
			rep->fail_mask = NNP_PFAIL_MISSING_OBSERVED;
			out_report->failed_probes++;
			continue;
		}

		rep->obs_verdict = obs->verdict;
		rep->obs_tx_len = obs->tx_pkt_len;
		rep->obs_gem_id = obs->pon_gem_id16;
		rep->obs_spr28 = obs->spr28;

		/* CP-W1->W2-M8-01a Fix: Never pass empty/partial 0-mask golden structs! */
		if ((exp->present_mask & NNP_PFIELD_VERDICT) == 0U ||
		    (exp->present_mask & ~NNP_PFIELD_VERDICT) == 0U ||
		    (obs->present_mask & NNP_PFIELD_VERDICT) == 0U ||
		    obs->verdict != exp->verdict)
			fmask |= NNP_PFAIL_VERDICT;

		if ((exp->present_mask & NNP_PFIELD_HW_OUT_PORT) != 0U &&
		    (!(obs->present_mask & NNP_PFIELD_HW_OUT_PORT) ||
		     obs->hw_out_port != exp->hw_out_port))
			fmask |= NNP_PFAIL_HW_OUT_PORT;

		if ((exp->present_mask & NNP_PFIELD_QID9) != 0U &&
		    (!(obs->present_mask & NNP_PFIELD_QID9) ||
		     obs->qid9 != exp->qid9))
			fmask |= NNP_PFAIL_QID9;

		if ((exp->present_mask & NNP_PFIELD_PON_GEM_ID16) != 0U &&
		    (!(obs->present_mask & NNP_PFIELD_PON_GEM_ID16) ||
		     obs->pon_gem_id16 != exp->pon_gem_id16))
			fmask |= NNP_PFAIL_PON_GEM_ID16;

		if ((exp->present_mask & NNP_PFIELD_TX_PKT_LEN) != 0U &&
		    (!(obs->present_mask & NNP_PFIELD_TX_PKT_LEN) ||
		     obs->tx_pkt_len != exp->tx_pkt_len))
			fmask |= NNP_PFAIL_TX_PKT_LEN;

		if ((exp->present_mask & NNP_PFIELD_SPR28) != 0U &&
		    (!(obs->present_mask & NNP_PFIELD_SPR28) ||
		     obs->spr28 != exp->spr28))
			fmask |= NNP_PFAIL_SPR28;

		if ((exp->present_mask & NNP_PFIELD_SPR29) != 0U &&
		    (!(obs->present_mask & NNP_PFIELD_SPR29) ||
		     obs->spr29 != exp->spr29))
			fmask |= NNP_PFAIL_SPR29;

		if ((exp->present_mask & NNP_PFIELD_SPR25) != 0U &&
		    (!(obs->present_mask & NNP_PFIELD_SPR25) ||
		     obs->spr25 != exp->spr25))
			fmask |= NNP_PFAIL_SPR25;

		if ((exp->present_mask & NNP_PFIELD_FRAME_SHA256) != 0U &&
		    (!(obs->present_mask & NNP_PFIELD_FRAME_SHA256) ||
		     memcmp(obs->frame_sha256, exp->frame_sha256, 32U) != 0))
			fmask |= NNP_PFAIL_FRAME_SHA256;

		/*
		 * Hard Silicon Gates (`SG-02`, `FG-141`, `PROBE-02`, `PROBE-07`,
		 * `CP-W1->W2-M8-01a`): Unconditionally enforce `bmu_free_delta == 0`,
		 * `pon_runt_tx_140 == 0`, and `iram_writes_runtime == 0`!
		 */
		{
			int32_t exp_bmu = (exp->present_mask & NNP_PFIELD_BMU_FREE_DELTA) ?
					  exp->bmu_free_delta : 0;
			uint32_t exp_runt = (exp->present_mask & NNP_PFIELD_PON_RUNT_TX_140) ?
					    exp->pon_runt_tx_140 : 0U;
			uint32_t exp_irt = (exp->present_mask & NNP_PFIELD_IRAM_WRITES_RT) ?
					   exp->iram_writes_runtime : 0U;

			if (obs->bmu_free_delta != exp_bmu)
				fmask |= NNP_PFAIL_BMU_LEAK;
			if (obs->pon_runt_tx_140 != exp_runt)
				fmask |= NNP_PFAIL_PON_RUNT_140;
			if (obs->iram_writes_runtime != exp_irt)
				fmask |= NNP_PFAIL_RUNTIME_IRAM_WRITE;
		}
		if ((exp->present_mask & NNP_PFIELD_SDT0_W1_3_PRESERVED) != 0U &&
		    (!(obs->present_mask & NNP_PFIELD_SDT0_W1_3_PRESERVED) ||
		     obs->sdt0_word1_3_preserved != 1U))
			fmask |= NNP_PFAIL_SDT0_CLOBBER;

		rep->fail_mask = fmask;
		rep->passed = (fmask == 0U);
		if (rep->passed)
			out_report->passed_probes++;
		else
			out_report->failed_probes++;
	}

	out_report->all_passed =
		(out_report->failed_probes == 0U &&
		 out_report->passed_probes == out_report->total_probes);
	return out_report->all_passed ? 0 : -EILSEQ;
}

#ifndef __KERNEL__
int nnp_probe_format_canonical_golden_json(uint16_t chip_id,
					      char *out_buf, size_t cap,
					      size_t *out_len)
{
	const char *chip_name;
	int n;

	if (!out_buf || cap == 0U || !out_len)
		return -EINVAL;
	if (chip_id == NNP_CHIP_ZX279133)
		chip_name = "zx279133";
	else if (chip_id == NNP_CHIP_ZX279132)
		chip_name = "zx279132";
	else
		return -EINVAL;

	n = snprintf(
		out_buf, cap,
		"{\n"
		"  \"schema\": \"nnp-probe-v2-golden/2.1\",\n"
		"  \"chip\": \"%s\",\n"
		"  \"chip_id\": \"0x%04x\",\n"
		"  \"probes\": [\n"
		"    {\"id\":\"PROBE-01\",\"title\":\"CBR13_WALL_8191_ALL_CMP\",\"verdict\":\"FWD_PORT\",\"hw_out_port\":2,\"qid9\":3,\"tx_pkt_len\":64,\"spr28\":\"0xfff00081\",\"bmu_free_delta\":0,\"pon_runt_tx_140\":0},\n"
		"    {\"id\":\"PROBE-02\",\"title\":\"SDT0_1CYCLE_ATOMIC_HOTSWITCH\",\"verdict\":\"FWD_PORT\",\"hw_out_port\":2,\"qid9\":6,\"tx_pkt_len\":64,\"sdt0_word1_3_preserved\":1,\"iram_writes_runtime\":0,\"bmu_free_delta\":0},\n"
		"    {\"id\":\"PROBE-03\",\"title\":\"TAIL_BR_96B_CTX_ZERO_CALL\",\"verdict\":\"FWD_PORT\",\"hw_out_port\":0,\"qid9\":259,\"pon_gem_id16\":\"0x0411\",\"tx_pkt_len\":76,\"spr28\":\"0xfff21181\",\"spr29\":\"0x2010300a\",\"spr25\":\"0x01030411\",\"bmu_free_delta\":0,\"pon_runt_tx_140\":0},\n"
		"    {\"id\":\"PROBE-04\",\"title\":\"FG139_142_PON_60B_RFC2516_AND_48B_OMCI\",\"verdict\":\"FWD_PORT\",\"hw_out_port\":0,\"qid9\":7,\"pon_gem_id16\":\"0x03ff\",\"tx_pkt_len\":48,\"bmu_free_delta\":0,\"pon_runt_tx_140\":0},\n"
		"    {\"id\":\"PROBE-05\",\"title\":\"ZCAM5120_20WAY_40B_V6_AND_TID5\",\"verdict\":\"FWD_PORT\",\"hw_out_port\":0,\"qid9\":259,\"pon_gem_id16\":\"0x0411\",\"tx_pkt_len\":90,\"bmu_free_delta\":0,\"pon_runt_tx_140\":0},\n"
		"    {\"id\":\"PROBE-06\",\"title\":\"SE_SPR32_47_WINDOW_REUSE\",\"verdict\":\"FWD_PORT\",\"hw_out_port\":50,\"qid9\":5,\"tx_pkt_len\":64,\"bmu_free_delta\":0,\"pon_runt_tx_140\":0},\n"
		"    {\"id\":\"PROBE-07\",\"title\":\"BMU_8160_CONSERVATION_ALL_EXITS\",\"verdict\":\"DROP_CLEAN\",\"qid9\":13,\"bmu_free_delta\":0,\"pon_runt_tx_140\":0},\n"
		"    {\"id\":\"PROBE-08\",\"title\":\"CHIP_SPLIT_NO533_QMG_HOLE_SAFE\",\"verdict\":\"PUNT_CPU\",\"hw_out_port\":15,\"qid9\":4,\"spr25\":\"0x574f6145\",\"bmu_free_delta\":0,\"pon_runt_tx_140\":0}\n"
		"  ]\n"
		"}\n",
		chip_name, chip_id);
	if (n < 0 || (size_t)n >= cap)
		return -ENOSPC;
	*out_len = (size_t)n;
	return 0;
}

static uint64_t pb_encode_cbr13_gate_word(uint16_t feat_bit,
					  uint16_t bypass_pc)
{
	uint64_t t_hi = ((uint64_t)bypass_pc >> 6) & 0x7fULL;
	uint64_t t_lo = (uint64_t)bypass_pc & 0x3fULL;
	uint64_t lsb = (uint64_t)(20U + feat_bit) & 0x1fULL;
	uint64_t p48 = (t_hi << 41) | (28ULL << 35) | (lsb << 30) |
		       (t_lo << 13);

	return (0x0290ULL << 48) | p48;
}

static void pb_synth_tail80_words(uint8_t *tail_le)
{
	uint64_t k;

	for (k = 0ULL; k < 32ULL; ++k)
		pb_put_le64(tail_le + k * 8U,
			    0x0098000018000007ULL + (k << 44) + (k << 20));
	for (k = 0ULL; k < 32ULL; ++k)
		pb_put_le64(tail_le + (32ULL + k) * 8U,
			    0x02fa000800000007ULL + (k << 44) + (k << 36));
	pb_put_le64(tail_le + 64U * 8U, 0x0094000000000001ULL);
	pb_put_le64(tail_le + 65U * 8U, 0x0088000000000000ULL);
	for (k = 0ULL; k < 14ULL; ++k)
		pb_put_le64(tail_le + (66ULL + k) * 8U,
			    NNP_PPU_INST_IDLE_WORD + (k << 5));
}

uint8_t *nnp_probe_build_synthetic_fw(uint16_t chip_id,
					 const char *golden_json,
					 size_t golden_len,
					 uint16_t probe_count,
					 size_t *out_fw_len)
{
	bool is_132 = (chip_id == NNP_CHIP_ZX279132);
	uint16_t max_pc = is_132 ? NNP_ZX279132_MAX_PC :
				   NNP_ZX279133_MAX_PC;
	size_t part_a = (size_t)max_pc * 8U;
	size_t part_b = is_132 ? NNP_PART_B_BYTES_ZX279132 :
				 NNP_PART_B_BYTES_ZX279133;
	size_t tlv1_len = 4U + (size_t)NNP_CANONICAL_TABLE_COUNT * 32U;
	size_t tlv1_aln = (tlv1_len + 7U) & ~(size_t)7U;
	size_t tlv3_len = 36U;
	size_t tlv3_aln = 40U;
	size_t tlv4_len = 32U;
	size_t tlv5_len = 11U * 8U;
	size_t tlv_bytes = (8U + tlv1_aln) + (8U + tlv3_aln) +
			   (8U + tlv4_len) + (8U + tlv5_len);
	size_t mf_total = 128U + tlv_bytes;
	uint8_t *buf, *spa, *mf;
	uint8_t sha_ab[32], sha_tlv[32], sha_gold[32];
	size_t off;
	uint32_t i;

	if (!golden_json || golden_len == 0U || probe_count == 0U ||
	    probe_count > NNP_MAX_PROBES || !out_fw_len ||
	    (chip_id != NNP_CHIP_ZX279133 &&
	     chip_id != NNP_CHIP_ZX279132))
		return NULL;

	buf = (uint8_t *)calloc(1U, part_a + part_b + mf_total);
	if (!buf)
		return NULL;

	/*
	 * CP-W1->W2-M8-03 Fix: Populate clean CPU-punt baseline pipeline,
	 * all 11 `0x0290 CBR13` feature gates, live `SiliconAdapter` [max_pc-160..max_pc-80),
	 * enabled `PORT_FLOW` ports {0,1..5,14}, and `FG-137` OMCI `PKT_TYPE`!
	 */
	for (i = 0U; i < (uint32_t)(max_pc - 80U); ++i)
		pb_put_le64(buf + (size_t)i * 8U, NNP_PPU_INST_IDLE_WORD);
	pb_put_le64(buf + 0U, 0x0088000000000000ULL);
	for (i = 1U; i <= 11U; ++i) {
		uint16_t g_pc = (uint16_t)(8U + (i - 1U) * 4U);

		pb_put_le64(buf + (size_t)g_pc * 8U,
			    pb_encode_cbr13_gate_word((uint16_t)i,
						      (uint16_t)(g_pc + 2U)));
		pb_put_le64(buf + (size_t)(g_pc + 2U) * 8U,
			    0x0088000000000000ULL);
	}
	pb_put_le64(buf + (size_t)(max_pc - 180U) * 8U, 0x0088000000000000ULL);
	pb_put_le64(buf + (size_t)(max_pc - 172U) * 8U, 0x0088000000000000ULL);
	for (i = (uint32_t)(max_pc - 160U); i < (uint32_t)(max_pc - 80U); ++i)
		pb_put_le64(buf + (size_t)i * 8U, 0x0088000000000000ULL);
	pb_synth_tail80_words(buf + (size_t)(max_pc - 80U) * 8U);

	spa = buf + part_a;
	for (i = 0U; i < 64U; ++i)
		pb_put_le32(spa + (size_t)i * 8U, NNP_SPA_TAG_DUP);
	for (i = 0U; i < 64U; ++i) {
		bool en_pf = (i == 0U || (i >= 1U && i <= 5U) || i == 14U);
		uint16_t epc = (i == 14U) ? (uint16_t)(max_pc - 172U) :
			       ((i == 0U) ? (uint16_t)(max_pc - 180U) : 8U);
		uint32_t pf_val = is_132 ?
			((i << 21) | (en_pf ? ((1U << 20) | epc) : 0U)) :
			((i << 26) | (en_pf ? ((1U << 25) | epc) : 0U));

		pb_put_le32(spa + 512U + (size_t)i * 8U,
			    NNP_SPA_TAG_PORT_FLOW);
		pb_put_le32(spa + 512U + (size_t)i * 8U + 4U, pf_val);
	}
	if (!is_132) {
		for (i = 0U; i < 512U; ++i) {
			bool omci = (i == 256U || i == 257U ||
				     i == 384U || i == 385U);
			uint32_t ptv = omci ?
				((1U << 22) | (uint32_t)(max_pc - 172U)) : 0U;

			pb_put_le32(spa + 1024U + (size_t)i * 8U,
				    NNP_SPA_TAG_PKT_TYPE);
			pb_put_le32(spa + 1024U + (size_t)i * 8U + 4U, ptv);
		}
		pb_put_le32(spa + 5120U, NNP_SPA_TAG_SKIP);
		pb_put_le32(spa + 5144U, NNP_SPA_TAG_VERSION);
		pb_put_le32(spa + 5148U, 2U);
	} else {
		pb_put_le32(spa + 1024U, NNP_SPA_TAG_SKIP);
		pb_put_le32(spa + 1048U, NNP_SPA_TAG_VERSION);
		pb_put_le32(spa + 1052U, 2U);
	}

	nnp_sha256((const uint8_t *)golden_json, golden_len, sha_gold);

	mf = buf + part_a + part_b;
	off = 128U;
	pb_put_le16(mf + off + 0U, NNP_TLV_LOGICAL_TABLES);
	pb_put_le16(mf + off + 2U, NNP_TLV_FLAG_CRITICAL);
	pb_put_le32(mf + off + 4U, (uint32_t)tlv1_len);
	pb_put_le16(mf + off + 8U, NNP_CANONICAL_TABLE_COUNT);
	pb_put_le16(mf + off + 10U, 0U);
	off += 12U;
	for (i = 0U; i < NNP_CANONICAL_TABLE_COUNT; ++i) {
		const struct nnp_abi_table_spec *s =
			&NNP_CANONICAL_TABLES[i];
		uint32_t bc = is_132 ? s->base_or_cap_132 : s->base_or_cap_133;

		pb_put_le16(mf + off + 0x00U, s->logical_table_id);
		mf[off + 0x02U] = s->hw_sdt_no;
		mf[off + 0x03U] = s->storage_type;
		mf[off + 0x04U] = s->key_bytes;
		mf[off + 0x05U] = s->row_bytes;
		mf[off + 0x06U] = s->zcam_tid5;
		mf[off + 0x07U] = is_132 ? s->zcam_cell_mask5_132 :
					   s->zcam_cell_mask5_133;
		pb_put_le32(mf + off + 0x08U, bc);
		pb_put_le32(mf + off + 0x0cU, s->depth_entries);
		pb_put_le64(mf + off + 0x10U, s->c11_abi_hash64);
		off += 32U;
	}
	off += (tlv1_aln - tlv1_len);

	/* `0x0303 NNP_TLV_PROBE_EXPECT` (`CRITICAL` on `IS_PROBE_FW=1`!) */
	pb_put_le16(mf + off + 0U, NNP_TLV_PROBE_EXPECT);
	pb_put_le16(mf + off + 2U, NNP_TLV_FLAG_CRITICAL);
	pb_put_le32(mf + off + 4U, (uint32_t)tlv3_len);
	pb_put_le16(mf + off + 8U, probe_count);
	pb_put_le16(mf + off + 10U, 0U);
	memcpy(mf + off + 12U, sha_gold, 32U);
	off += 8U + tlv3_aln;

	pb_put_le16(mf + off + 0U, NNP_TLV_BUILD_PROVENANCE);
	pb_put_le16(mf + off + 2U, 0U);
	pb_put_le32(mf + off + 4U, (uint32_t)tlv4_len);
	memcpy(mf + off + 8U, NNP_C11_ABI_HEADER_SHA256, 32U);
	off += 8U + tlv4_len;

	pb_put_le16(mf + off + 0U, NNP_TLV_FEATURE_GATE_PCS);
	pb_put_le16(mf + off + 2U, 0U);
	pb_put_le32(mf + off + 4U, (uint32_t)tlv5_len);
	off += 8U;
	for (i = 1U; i <= 11U; ++i) {
		uint16_t g_pc = (uint16_t)(8U + (i - 1U) * 4U);

		pb_put_le16(mf + off + 0U, (uint16_t)i);
		pb_put_le16(mf + off + 2U, g_pc);
		pb_put_le16(mf + off + 4U, (uint16_t)(g_pc + 2U));
		pb_put_le16(mf + off + 6U, 2U);
		off += 8U;
	}

	pb_put_le32(mf + 0x00U, NNP_MANIFEST_MAGIC_LE);
	pb_put_le16(mf + 0x04U, NNP_ABI_MAJOR);
	pb_put_le16(mf + 0x06U, NNP_ABI_MINOR);
	pb_put_le16(mf + 0x08U, chip_id);
	pb_put_le16(mf + 0x0aU, max_pc);
	pb_put_le16(mf + 0x0cU, 320U);
	pb_put_le16(mf + 0x0eU, (uint16_t)(max_pc - 160U));
	pb_put_le16(mf + 0x10U, (uint16_t)(max_pc - 80U));
	pb_put_le16(mf + 0x12U, NNP_PON_TOP_RESERVED_SLOTS);
	mf[0x14U] = 0U;
	mf[0x15U] = 0U;
	mf[0x16U] = 1U;
	mf[0x17U] = 2U;
	pb_put_le32(mf + 0x18U, 20480U);
	pb_put_le32(mf + 0x1cU, 64U);
	pb_put_le32(mf + 0x20U, NNP_FEAT_ALL_12_MASK);
	pb_put_le32(mf + 0x24U, NNP_FEAT_ALL_12_MASK);
	pb_put_le16(mf + 0x28U, NNP_CANONICAL_TABLE_COUNT);
	pb_put_le16(mf + 0x2aU, 4U);
	pb_put_le32(mf + 0x2cU, 160U);
	pb_put_le32(mf + 0x30U, (uint32_t)tlv_bytes);
	pb_put_le16(mf + 0x34U, NNP_MF_FLAG_HAS_PON |
				NNP_MF_FLAG_IS_PROBE_FW |
				NNP_MF_FLAG_NO_SPA15_CSUM);

	nnp_sha256(buf, part_a + part_b, sha_ab);
	nnp_sha256(mf + 128U, tlv_bytes, sha_tlv);
	memcpy(mf + 0x40U, sha_ab, 32U);
	memcpy(mf + 0x60U, sha_tlv, 32U);
	pb_put_le32(mf + 0x38U, nnp_crc32_ieee(mf, 128U));
	*out_fw_len = part_a + part_b + mf_total;
	return buf;
}
#endif /* !__KERNEL__ */

/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * nnp_xlate.c — ZWRT NNP NAT46 (464XLAT CLAT / RFC 6052 SIIT / MAP-T) &
 * NAT64 (RFC 6146 /96 Prefix64) Pure-C11 Table Codec, Leaf-First / Root-First
 * Atomic Pair Transaction Manager, and Dual-AF SMMU0 Aging Keepalive Engine.
 *
 * Every function strictly `< 512B` AArch64 stack frame (`-Wframe-larger-than=512`),
 * `-Wall -Wextra -Werror -pedantic` zero warnings.
 */
#include "nnp_xlate.h"

#if defined(__GNUC__) || defined(__clang__)
#define NNP_XLATE_NOINLINE __attribute__((__noinline__))
#else
#define NNP_XLATE_NOINLINE
#endif

static uint16_t xl_le16_mem(uint16_t v)
{
	uint8_t b[2];
	uint16_t out;

	b[0] = (uint8_t)(v & 0xffU);
	b[1] = (uint8_t)(v >> 8);
	memcpy(&out, b, sizeof(out));
	return out;
}

static uint32_t xl_le32_mem(uint32_t v)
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

static uint32_t xl_rotl32(uint32_t x, unsigned int sh)
{
	return (x << sh) | (x >> (32U - sh));
}

static uint16_t xl_ones_comp_add16(uint16_t a, uint16_t b)
{
	uint32_t s = (uint32_t)a + (uint32_t)b;

	s = (s & 0xffffU) + (s >> 16);
	s = (s & 0xffffU) + (s >> 16);
	return (uint16_t)s;
}

static uint16_t xl_rfc1624_addend16(const uint16_t *old_w,
				    const uint16_t *new_w, size_t cnt)
{
	uint16_t acc = 0U;
	size_t i;

	for (i = 0U; i < cnt; ++i) {
		acc = xl_ones_comp_add16(acc, (uint16_t)(~old_w[i]));
		acc = xl_ones_comp_add16(acc, new_w[i]);
	}
	return (acc == 0xffffU) ? 0U : acc;
}

static bool xl_is_legal_port(uint8_t port6)
{
	return (port6 >= 1U && port6 <= 6U) ||
	       (port6 >= NNP_WOE_MIN_VPORT && port6 <= NNP_WOE_MAX_VPORT);
}

uint16_t nnp_xlate_compute_k_fixed16(uint8_t next_hdr,
					uint32_t new_v4_sip,
					uint32_t new_v4_dip)
{
	uint16_t acc = 0x4500U;

	acc = xl_ones_comp_add16(acc, (uint16_t)next_hdr);
	acc = xl_ones_comp_add16(acc, (uint16_t)(new_v4_sip >> 16));
	acc = xl_ones_comp_add16(acc, (uint16_t)(new_v4_sip & 0xffffU));
	acc = xl_ones_comp_add16(acc, (uint16_t)(new_v4_dip >> 16));
	acc = xl_ones_comp_add16(acc, (uint16_t)(new_v4_dip & 0xffffU));
	/* FG-NAT46-20: Normalize `-0 (0xffff)` to `+0 (0x0000)` */
	return (acc == 0xffffU) ? 0U : acc;
}

int nnp_xlate_classify_p96_mode(bool is_stateful_nat64,
				   uint32_t v4_sip,
				   const uint32_t local_v6[4],
				   const uint32_t prefix96[3],
				   uint8_t *out_p96_mode2)
{
	if (!local_v6 || !prefix96 || !out_p96_mode2)
		return -EINVAL;
	if ((prefix96[0] | prefix96[1] | prefix96[2]) == 0U ||
	    (prefix96[0] >> 24) == 0xffU)
		return -EINVAL;
	if ((local_v6[0] | local_v6[1] | local_v6[2] | local_v6[3]) == 0U ||
	    (local_v6[0] >> 24) == 0xffU)
		return -EINVAL;
	if (is_stateful_nat64 &&
	    (local_v6[0] | local_v6[1] | local_v6[2]) == 0U)
		return -EINVAL;

	/* Decision D3 Mode 0: RFC 6052 Well-Known Prefix `64:ff9b::/96` */
	if (prefix96[0] == 0x0064ff9bU && prefix96[1] == 0U &&
	    prefix96[2] == 0U) {
		*out_p96_mode2 = NNP_P96_MODE_WKP_64FF9B;
		return 0;
	}
	/* Decision D3 Mode 1: RFC 8215 Local-Use Prefix `64:ff9b:1::/96` */
	if (prefix96[0] == 0x0064ff9bU && prefix96[1] == 0x00010000U &&
	    prefix96[2] == 0U) {
		*out_p96_mode2 = NNP_P96_MODE_LOCAL_64FF9B_1;
		return 0;
	}
	/* Decision D3 Mode 2: Carrier `/32..46::/96` NSP (`w7[17:0] == 0` FG-LS-19) */
	if ((prefix96[1] & NNP_XLATE_W7_AGE18_ZERO_MASK) == 0U &&
	    prefix96[2] == 0U) {
		*out_p96_mode2 = NNP_P96_MODE_CARRIER_46;
		return 0;
	}
	/*
	 * Decision D3 Mode 3: `/47..78::/96` NSP (`prefix96[2][17:0] == 0`) +
	 * `/96` SIIT/CLAT source (`src_v6 = {local_v6[0..2], v4_sip}`).
	 * Out-of-envelope combinations return `-EOPNOTSUPP`!
	 */
	if ((prefix96[2] & NNP_XLATE_W7_AGE18_ZERO_MASK) == 0U &&
	    !is_stateful_nat64 &&
	    (local_v6[3] == 0U || local_v6[3] == v4_sip)) {
		*out_p96_mode2 = NNP_P96_MODE_FULL_78_96;
		return 0;
	}
	return -EOPNOTSUPP;
}

int nnp_xlate_validate_nh_spec(const struct nnp_nh_spec *nh)
{
	if (!nh)
		return -EINVAL;
	/*
	 * FG-NAT46-02: Cross-family translation MUST rewrite Ethernet MACs
	 * (`rewrite_mac == 1`) and use explicit `vlan_op` in `{1 (PUSH), 2 (POP)}`
	 * (`0=KEEP` and `3=MANGLE` are rejected so `MC-THM-02` `0 x 0x0408` never
	 * reads stale ingress L2 tags!).
	 */
	if (nh->rewrite_mac == 0U ||
	    (nh->vlan_op != 1U && nh->vlan_op != 2U))
		return -EINVAL;
	if (!xl_is_legal_port(nh->dst_port6) &&
	    !(nh->pon_uplink && nh->dst_port6 == 0U))
		return -EINVAL;
	if ((nh->dmac[0] | nh->dmac[1] | nh->dmac[2] |
	     nh->dmac[3] | nh->dmac[4] | nh->dmac[5]) == 0U ||
	    (nh->dmac[0] & 0x01U) != 0U)
		return -EINVAL;
	if ((nh->smac[0] | nh->smac[1] | nh->smac[2] |
	     nh->smac[3] | nh->smac[4] | nh->smac[5]) == 0U ||
	    (nh->smac[0] & 0x01U) != 0U)
		return -EINVAL;
	return 0;
}

NNP_XLATE_NOINLINE int
nnp_compile_sdt10_xlate46(const struct nnp_xlate46_spec *spec,
			     uint8_t active_gen4,
			     uint8_t out_key_rw16[16],
			     struct nnp_sdt10_xlate46_flow_val *out_val_le,
			     uint8_t *out_p96_mode2,
			     uint16_t *out_l4_delta16)
{
	uint8_t rw_tmp[48];
	struct nnp_sdt10_xlate46_flow_key k;
	struct nnp_sdt10_xlate46_flow_val v;
	uint32_t src_v6[4], dst_v6[4];
	uint16_t old_l4[17], new_l4[17];
	uint32_t w0, w4, w6, w7;
	uint16_t new_sport, l4_delta;
	uint8_t p96_mode = 0U;
	unsigned int i;
	int rc;

	if (!spec || !out_key_rw16 || !out_val_le)
		return -EINVAL;
	if ((spec->proto != 6U && spec->proto != 17U) ||
	    spec->src_ip == 0U || spec->dst_ip == 0U ||
	    spec->sport == 0U || spec->dport == 0U ||
	    !xl_is_legal_port(spec->dst_port6) ||
	    spec->tm_qid3 > 7U ||
	    spec->ingress_vid12 >= 0x0fffU ||
	    spec->nh_idx9 == 0U || spec->nh_idx9 > NNP_MAX_NH_INDEX)
		return -EINVAL;

	rc = nnp_xlate_classify_p96_mode(spec->is_stateful_nat64,
					    spec->src_ip, spec->local_v6,
					    spec->prefix96, &p96_mode);
	if (rc != 0)
		return rc;

	memset(&k, 0, sizeof(k));
	k.src_ip_le = xl_le32_mem(spec->src_ip);
	k.dst_ip_le = xl_le32_mem(spec->dst_ip);
	k.dport_le = xl_le16_mem(spec->dport);
	k.sport_le = xl_le16_mem(spec->sport);
	k.proto = spec->proto;
	k.pad_k0 = 0U;
	k.ingress_vid = xl_le16_mem((uint16_t)(spec->ingress_vid12 & 0x0fffU));

	rc = nnp_zcam_pack_key_rw((const uint8_t *)&k, 16U, 32U, rw_tmp);
	if (rc != 0)
		return rc;
	memcpy(out_key_rw16, rw_tmp, 16U);

#define NNP_FLOW_W0_XLATE_NAT46_NAPT (1U << 6)

	{
		uint32_t local_v6[4], p96[3];
		uint16_t new_l4_port;
		bool is_nat46_napt = (!spec->is_stateful_nat64 &&
				      spec->xlat_port != 0U &&
				      spec->xlat_port != spec->sport);

		local_v6[0] = spec->local_v6[0];
		local_v6[1] = spec->local_v6[1];
		local_v6[2] = spec->local_v6[2];
		if (p96_mode == NNP_P96_MODE_FULL_78_96 ||
		    (!spec->is_stateful_nat64 && spec->local_v6[3] == 0U))
			local_v6[3] = spec->src_ip;
		else
			local_v6[3] = spec->local_v6[3];

		switch (p96_mode) {
		case NNP_P96_MODE_WKP_64FF9B:
			p96[0] = 0x0064ff9bU;
			p96[1] = 0U;
			p96[2] = 0U;
			w4 = (!spec->is_stateful_nat64 && spec->local_v6[3] == 0U) ?
			     0U : local_v6[3];
			w6 = 0U;
			w7 = 0U;
			break;
		case NNP_P96_MODE_LOCAL_64FF9B_1:
			p96[0] = 0x0064ff9bU;
			p96[1] = 0x00010000U;
			p96[2] = 0U;
			w4 = (!spec->is_stateful_nat64 && spec->local_v6[3] == 0U) ?
			     0U : local_v6[3];
			w6 = 0U;
			w7 = 0U;
			break;
		case NNP_P96_MODE_CARRIER_46:
			p96[0] = spec->prefix96[0];
			p96[1] = spec->prefix96[1] & 0xfffc0000U;
			p96[2] = 0U;
			w4 = (!spec->is_stateful_nat64 && spec->local_v6[3] == 0U) ?
			     0U : local_v6[3];
			w6 = spec->prefix96[0];
			w7 = spec->prefix96[1] & 0xfffc0000U;
			break;
		default:
			p96[0] = spec->prefix96[0];
			p96[1] = spec->prefix96[1];
			p96[2] = spec->prefix96[2] & 0xfffc0000U;
			w4 = spec->prefix96[1];
			w6 = spec->prefix96[0];
			w7 = spec->prefix96[2] & 0xfffc0000U;
			break;
		}
		if (spec->is_stateful_nat64) {
			/* RFC 6146 NAT64 `4->6` reply: `src_v6 = Prefix96||orig_sip4`, `dst_v6 = client_v6`, `dport = xlat_port` */
			src_v6[0] = p96[0];
			src_v6[1] = p96[1];
			src_v6[2] = p96[2];
			src_v6[3] = spec->src_ip;
			memcpy(dst_v6, local_v6, sizeof(dst_v6));
			new_l4_port = (spec->xlat_port != 0U) ? spec->xlat_port : spec->dport;
		} else {
			/* NAT46 / 464XLAT / SIIT / MAP-T: `src_v6 = local_v6`, `dst_v6 = Prefix96||orig_dip4` (+ optional PSID `sport` rewrite) */
			memcpy(src_v6, local_v6, sizeof(src_v6));
			dst_v6[0] = p96[0];
			dst_v6[1] = p96[1];
			dst_v6[2] = p96[2];
			dst_v6[3] = spec->dst_ip;
			new_l4_port = is_nat46_napt ? spec->xlat_port : spec->sport;
		}
		new_sport = new_l4_port;

		memset(old_l4, 0, sizeof(old_l4));
		old_l4[0] = (uint16_t)(spec->src_ip >> 16);
		old_l4[1] = (uint16_t)(spec->src_ip & 0xffffU);
		old_l4[2] = (uint16_t)(spec->dst_ip >> 16);
		old_l4[3] = (uint16_t)(spec->dst_ip & 0xffffU);
		old_l4[4] = spec->is_stateful_nat64 ? spec->dport :
			    (is_nat46_napt ? spec->sport : 0U);

		for (i = 0U; i < 4U; ++i) {
			new_l4[i * 2U] = (uint16_t)(src_v6[i] >> 16);
			new_l4[i * 2U + 1U] = (uint16_t)(src_v6[i] & 0xffffU);
			new_l4[8U + i * 2U] = (uint16_t)(dst_v6[i] >> 16);
			new_l4[8U + i * 2U + 1U] = (uint16_t)(dst_v6[i] & 0xffffU);
		}
		new_l4[16] = (spec->is_stateful_nat64 || is_nat46_napt) ?
			     new_sport : 0U;
		l4_delta = xl_rfc1624_addend16(old_l4, new_l4, 17U);

		w0 = ((uint32_t)spec->dst_port6 & 0x3fU) |
		     (is_nat46_napt ? NNP_FLOW_W0_XLATE_NAT46_NAPT : 0U) |
		     (((uint32_t)spec->tm_qid3 & 7U) << NNP_FLOW_W0_QID_SHIFT) |
		     (((uint32_t)p96_mode & 3U) << NNP_SDT10_W0_P96_MODE_SHIFT) |
		     NNP_FLOW_W0_HAS_NH |
		     (((uint32_t)spec->nh_idx9 & NNP_FLOW_W0_NH9_MASK) <<
		      NNP_FLOW_W0_NH9_SHIFT) |
		     (spec->wiretap_mirror ? NNP_FLOW_W0_WIRETAP_MIRROR : 0U) |
		     (((uint32_t)active_gen4 & 0x0fU) << NNP_FLOW_W0_GEN4_SHIFT) |
		     NNP_FLOW_W0_XLATE_AF |
		     (spec->is_stateful_nat64 ? NNP_FLOW_W0_XLATE_DIR_NAT64 : 0U) |
		     NNP_FLOW_W0_SW_VALID;
	}
	w0 &= NNP_ZCAM_W0_HIT_SAFE_MASK;

	/* FG-LS-19: `w7[17:0]` MUST be 0 for SMMU0 18-bit hardware aging! */
	if ((w7 & NNP_XLATE_W7_AGE18_ZERO_MASK) != 0U)
		return -EINVAL;

	memset(&v, 0, sizeof(v));
	v.action_nh9_p96_dir_gen31 = xl_le32_mem(w0);
	v.local_v6_w0 = xl_le32_mem(spec->local_v6[0]);
	v.local_v6_w1 = xl_le32_mem(spec->local_v6[1]);
	v.local_v6_w2 = xl_le32_mem(spec->local_v6[2]);
	v.local_v6_w3 = xl_le32_mem(w4);
	v.xlat_port_le = xl_le16_mem(new_sport);
	v.l4_csum_delta16 = xl_le16_mem(l4_delta);
	v.nsp_p96_w0_or_w1 = xl_le32_mem(w6);
	v.nsp_hi14_and_age18_zero = xl_le32_mem(w7);

	*out_val_le = v;
	if (out_p96_mode2)
		*out_p96_mode2 = p96_mode;
	if (out_l4_delta16)
		*out_l4_delta16 = l4_delta;
	return 0;
}

NNP_XLATE_NOINLINE int
nnp_compile_sdt9_xlate64(const struct nnp_xlate64_spec *spec,
			    uint8_t active_gen4, uint16_t epoch16,
			    uint8_t out_key_rw28[28],
			    struct nnp_sdt9_xlate64_val *out_val_le,
			    uint16_t *out_k_fixed16,
			    uint16_t *out_l4_delta16)
{
	uint8_t rw_tmp[48];
	struct nnp_sdt9_ipv6_napt66_key k;
	struct nnp_sdt9_xlate64_val v;
	uint16_t old_l4[17], new_l4[17];
	uint16_t new_dport, k_fixed, l4_delta;
	uint32_t w0, w7;
	unsigned int i;
	int rc;

	if (!spec || !out_key_rw28 || !out_val_le)
		return -EINVAL;
	if ((spec->next_hdr != 6U && spec->next_hdr != 17U) ||
	    ((spec->orig_sip6[0] | spec->orig_sip6[1] |
	      spec->orig_sip6[2] | spec->orig_sip6[3]) == 0U) ||
	    ((spec->orig_dip6[0] | spec->orig_dip6[1] |
	      spec->orig_dip6[2] | spec->orig_dip6[3]) == 0U) ||
	    spec->new_v4_sip == 0U || spec->new_v4_dip == 0U ||
	    spec->sport == 0U || spec->dport == 0U ||
	    !xl_is_legal_port(spec->dst_port6) ||
	    spec->tm_qid3 > 7U ||
	    spec->ingress_vid12 >= 0x0fffU ||
	    spec->nh_idx9 == 0U || spec->nh_idx9 > NNP_MAX_NH_INDEX ||
	    spec->pair_slot14 > 0x3fffU)
		return -EINVAL;

	memset(&k, 0, sizeof(k));
	k.sip_fold64_lo = xl_le32_mem(
		spec->orig_sip6[0] ^ xl_rotl32(spec->orig_sip6[2], 7U));
	k.sip_fold64_hi = xl_le32_mem(spec->orig_sip6[1] ^ spec->orig_sip6[3]);
	k.dip_pfx_fold32 = xl_le32_mem(spec->orig_dip6[0] ^ spec->orig_dip6[1]);
	k.dip_iid_w2 = xl_le32_mem(spec->orig_dip6[2]);
	k.dip_iid_w3 = xl_le32_mem(spec->orig_dip6[3]);
	k.dport_le = xl_le16_mem(spec->dport);
	k.sport_le = xl_le16_mem(spec->sport);
	k.next_hdr = spec->next_hdr;
	k.nat66_dir_flags = 0U;
	k.ingress_vid = xl_le16_mem((uint16_t)(spec->ingress_vid12 & 0x0fffU));

	rc = nnp_zcam_pack_key_rw((const uint8_t *)&k, 28U, 32U, rw_tmp);
	if (rc != 0)
		return rc;
	memcpy(out_key_rw28, rw_tmp, 28U);

	{
		bool is_nat46_napt = (!spec->is_stateful_nat64 &&
				      spec->xlat_port != 0U &&
				      spec->xlat_port != spec->dport);

		/*
		 * RFC 6146 NAT64 `6->4` outbound rewrites `sport` -> `xlat_port` (BIB port).
		 * MAP-T CE `6->4` return rewrites `dport` -> `xlat_port` (LAN client port).
		 */
		new_dport = spec->is_stateful_nat64 ?
			    (spec->xlat_port ? spec->xlat_port : spec->sport) :
			    (is_nat46_napt ? spec->xlat_port : spec->dport);
		for (i = 0U; i < 4U; ++i) {
			old_l4[i * 2U] = (uint16_t)(spec->orig_sip6[i] >> 16);
			old_l4[i * 2U + 1U] = (uint16_t)(spec->orig_sip6[i] & 0xffffU);
			old_l4[8U + i * 2U] = (uint16_t)(spec->orig_dip6[i] >> 16);
			old_l4[8U + i * 2U + 1U] = (uint16_t)(spec->orig_dip6[i] & 0xffffU);
		}
		old_l4[16] = spec->is_stateful_nat64 ? spec->sport :
			     (is_nat46_napt ? spec->dport : 0U);

		memset(new_l4, 0, sizeof(new_l4));
		new_l4[0] = (uint16_t)(spec->new_v4_sip >> 16);
		new_l4[1] = (uint16_t)(spec->new_v4_sip & 0xffffU);
		new_l4[2] = (uint16_t)(spec->new_v4_dip >> 16);
		new_l4[3] = (uint16_t)(spec->new_v4_dip & 0xffffU);
		new_l4[4] = (spec->is_stateful_nat64 || is_nat46_napt) ?
			    new_dport : 0U;

		l4_delta = xl_rfc1624_addend16(old_l4, new_l4, 17U);
		k_fixed = nnp_xlate_compute_k_fixed16(spec->next_hdr,
							 spec->new_v4_sip,
							 spec->new_v4_dip);

		w0 = ((uint32_t)spec->dst_port6 & 0x3fU) |
		     (is_nat46_napt ? NNP_FLOW_W0_XLATE_NAT46_NAPT : 0U) |
		     (((uint32_t)spec->tm_qid3 & 7U) << NNP_FLOW_W0_QID_SHIFT) |
		     (spec->clear_df_le1280 ? NNP_FLOW_W0_CLEAR_DF : 0U) |
		     NNP_FLOW_W0_HAS_NH |
		     (((uint32_t)spec->nh_idx9 & NNP_FLOW_W0_NH9_MASK) <<
		      NNP_FLOW_W0_NH9_SHIFT) |
		     (spec->wiretap_mirror ? NNP_FLOW_W0_WIRETAP_MIRROR : 0U) |
		     (((uint32_t)active_gen4 & 0x0fU) << NNP_FLOW_W0_GEN4_SHIFT) |
		     NNP_FLOW_W0_XLATE_AF |
		     (spec->is_stateful_nat64 ? NNP_FLOW_W0_XLATE_DIR_NAT64 : 0U) |
		     NNP_FLOW_W0_SW_VALID;
	}
	w0 &= NNP_ZCAM_W0_HIT_SAFE_MASK;
	w7 = ((uint32_t)spec->pair_slot14 & 0x3fffU) << NNP_XLATE_W7_HI14_SHIFT;

	memset(&v, 0, sizeof(v));
	v.action_nh9_df_dir_gen31 = xl_le32_mem(w0);
	v.new_v4_sip_le = xl_le32_mem(spec->new_v4_sip);
	v.new_v4_dip_le = xl_le32_mem(spec->new_v4_dip);
	v.k_fixed_l3_sum16 = xl_le16_mem(k_fixed);
	v.ip_id_seed16 = xl_le16_mem(spec->ip_id_seed16);
	v.sip6_verify_low32 = xl_le32_mem(spec->orig_sip6[3]);
	v.xlat_port_le = xl_le16_mem(new_dport);
	v.l4_csum_delta16 = xl_le16_mem(l4_delta);
	v.reserved_mtu0 = 0U;
	v.epoch16 = xl_le16_mem(epoch16);
	v.pair_slot14_and_age18_zero = xl_le32_mem(w7);

	*out_val_le = v;
	if (out_k_fixed16)
		*out_k_fixed16 = k_fixed;
	if (out_l4_delta16)
		*out_l4_delta16 = l4_delta;
	return 0;
}

int nnp_xlate_sim_unpack_aged_resp(const uint8_t packed_le[32],
				      uint8_t row_bytes,
				      uint32_t *out_age_idx18,
				      uint8_t out_restored_le[32])
{
	uint8_t packed[35], rev[32];
	uint32_t rwords, n, tail, i, w;

	if (!packed_le || !out_age_idx18 || !out_restored_le ||
	    (row_bytes != 16U && row_bytes != 32U))
		return -EINVAL;

	rwords = (uint32_t)row_bytes >> 2;
	n = (uint32_t)row_bytes;
	memset(packed, 0, sizeof(packed));
	memset(rev, 0, sizeof(rev));
	memset(out_restored_le, 0, 32U);

	for (w = 0U; w < rwords; ++w)
		memcpy(&packed[3U + (rwords - 1U - w) * 4U],
		       &packed_le[w * 4U], 4U);

	/* Silicon checks top bit `packed[n + 2] & 0x80` == 0 (ZCAM HIT) */
	if ((packed[n + 2U] & 0x80U) != 0U)
		return -EINVAL;

	tail = (uint32_t)packed[n - 1U] |
	       ((uint32_t)packed[n] << 8) |
	       ((uint32_t)packed[n + 1U] << 16) |
	       ((uint32_t)packed[n + 2U] << 24);
	*out_age_idx18 = (tail >> 13) & 0x3ffffU;

	/* Strip 18-bit `age_idx` below HIT=0 and shift remaining 237/109 bits left by 18 */
	rev[n - 1U] = (uint8_t)(((tail >> 6) & 0x7fU));
	for (i = n - 1U; i > 0U; --i) {
		uint8_t low2 = (uint8_t)((packed[i - 1U] >> 6) & 0x03U);
		uint8_t hi6 = (uint8_t)((packed[i] & 0x3fU) << 2);

		rev[i - 1U] = (uint8_t)(hi6 | low2);
	}
	/* Low 18 bits of `rev[0..2]` (`w7[17:0]`) are zero-filled by hardware left-shift! */
	rev[0] = 0U;
	rev[1] = 0U;
	rev[2] &= 0xfcU;

	for (w = 0U; w < rwords; ++w)
		memcpy(&out_restored_le[w * 4U],
		       &rev[(rwords - 1U - w) * 4U], 4U);
	return 0;
}

void nnp_xlate_mgr_init(struct nnp_xlate_mgr *mgr,
			   uint32_t timeout_ticks)
{
	if (!mgr)
		return;
	memset(mgr, 0, sizeof(*mgr));
	mgr->timeout_ticks = timeout_ticks;
}

static NNP_XLATE_NOINLINE int
xl_prepare_nh_pon(const struct nnp_driver *drv,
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
	if (nh->dst_port6 == 0U)
		nh->dst_port6 = drv->pon_hw_port;
	if (nh->pon_gem_id == 0U && !nh->pon_llid0) {
		rc = nnp_pon_lookup_gem_by_vlan(drv, vid12, &gem, &qid9);
		if (rc != 0)
			return rc;
		nh->pon_gem_id = gem;
		nh->pon_qid9 = qid9;
	}
	return 0;
}

static NNP_XLATE_NOINLINE int
xl_enable_port_bit(struct nnp_driver *drv, uint8_t hw_port,
		   bool add_46, bool add_64)
{
	const uint8_t *r;
	uint32_t w2;
	bool en46, en64;

	if (hw_port >= NNP_SDT0_MAX_PORTS ||
	    (uint32_t)hw_port >= drv->manifest.hdr.sdt0_eram_depth ||
	    !drv->sdt0_mgr.seeded[hw_port])
		return -ERANGE;
	r = drv->sdt0_mgr.rows[hw_port];
	w2 = (uint32_t)r[8] | ((uint32_t)r[9] << 8) |
	     ((uint32_t)r[10] << 16) | ((uint32_t)r[11] << 24);
	en46 = ((w2 & NNP_XLATE_SDT0_W2_XLATE46_EN) != 0U) || add_46;
	en64 = ((w2 & NNP_XLATE_SDT0_W2_XLATE64_EN) != 0U) || add_64;
	return nnp_drv_set_port_xlate_enable(drv, hw_port, en46, en64);
}

static NNP_XLATE_NOINLINE int
xl_find_pair_slot(const struct nnp_xlate_mgr *mgr,
			     const uint8_t *opt_key_rw16,
			     const uint8_t *opt_key_rw28,
			     int *out_existing)
{
	unsigned int i;
	int free_idx = -1;

	*out_existing = -1;
	for (i = 0U; i < NNP_XLATE_MAX_PAIRS; ++i) {
		const struct nnp_xlate_pair_entry *pe = &mgr->pairs[i];

		if (!pe->occupied) {
			if (free_idx < 0)
				free_idx = (int)i;
			continue;
		}
		if (opt_key_rw16 && pe->has_46 &&
		    memcmp(pe->key_rw16, opt_key_rw16, 16U) == 0) {
			*out_existing = (int)i;
			return (int)i;
		}
		if (opt_key_rw28 && pe->has_64 &&
		    memcmp(pe->key_rw28, opt_key_rw28, 28U) == 0) {
			*out_existing = (int)i;
			return (int)i;
		}
	}
	return free_idx;
}

static NNP_XLATE_NOINLINE void
xl_derive_default_64_tuple(const struct nnp_xlate_pair_spec *spec,
				       uint8_t p96_mode,
				       struct nnp_xlate64_spec *s64)
{
	uint32_t src_v6_w3, p96[3];
	uint16_t eff_v4_sport = (spec->is_stateful_nat64 && spec->v4_xlat_port != 0U) ?
				spec->v4_xlat_port : spec->v4_sport;

	if (p96_mode == NNP_P96_MODE_FULL_78_96 ||
	    (!spec->is_stateful_nat64 && spec->local_v6[3] == 0U))
		src_v6_w3 = spec->v4_sip;
	else
		src_v6_w3 = spec->local_v6[3];

	switch (p96_mode) {
	case NNP_P96_MODE_WKP_64FF9B:
		p96[0] = 0x0064ff9bU; p96[1] = 0U; p96[2] = 0U;
		break;
	case NNP_P96_MODE_LOCAL_64FF9B_1:
		p96[0] = 0x0064ff9bU; p96[1] = 0x00010000U; p96[2] = 0U;
		break;
	case NNP_P96_MODE_CARRIER_46:
		p96[0] = spec->prefix96[0];
		p96[1] = spec->prefix96[1] & 0xfffc0000U;
		p96[2] = 0U;
		break;
	default:
		p96[0] = spec->prefix96[0];
		p96[1] = spec->prefix96[1];
		p96[2] = spec->prefix96[2] & 0xfffc0000U;
		break;
	}

	if ((spec->v6_sip[0] | spec->v6_sip[1] |
	     spec->v6_sip[2] | spec->v6_sip[3]) != 0U) {
		memcpy(s64->orig_sip6, spec->v6_sip, sizeof(s64->orig_sip6));
	} else if (spec->is_stateful_nat64) {
		s64->orig_sip6[0] = spec->local_v6[0];
		s64->orig_sip6[1] = spec->local_v6[1];
		s64->orig_sip6[2] = spec->local_v6[2];
		s64->orig_sip6[3] = src_v6_w3;
	} else {
		s64->orig_sip6[0] = p96[0];
		s64->orig_sip6[1] = p96[1];
		s64->orig_sip6[2] = p96[2];
		s64->orig_sip6[3] = spec->v4_dip;
	}
	if ((spec->v6_dip[0] | spec->v6_dip[1] |
	     spec->v6_dip[2] | spec->v6_dip[3]) != 0U) {
		memcpy(s64->orig_dip6, spec->v6_dip, sizeof(s64->orig_dip6));
	} else if (spec->is_stateful_nat64) {
		s64->orig_dip6[0] = p96[0];
		s64->orig_dip6[1] = p96[1];
		s64->orig_dip6[2] = p96[2];
		s64->orig_dip6[3] = spec->v4_sip;
	} else {
		s64->orig_dip6[0] = spec->local_v6[0];
		s64->orig_dip6[1] = spec->local_v6[1];
		s64->orig_dip6[2] = spec->local_v6[2];
		s64->orig_dip6[3] = src_v6_w3;
	}
	if (spec->is_stateful_nat64) {
		s64->sport = spec->v6_sport ? spec->v6_sport :
			     (spec->v4_xlat_port ? spec->v4_xlat_port : spec->v4_dport);
		s64->dport = spec->v6_dport ? spec->v6_dport : spec->v4_sport;
		s64->xlat_port = spec->v6_xlat_port ? spec->v6_xlat_port : spec->v4_dport;
	} else {
		s64->sport = spec->v6_sport ? spec->v6_sport : spec->v4_dport;
		s64->dport = spec->v6_dport ? spec->v6_dport : eff_v4_sport;
		s64->xlat_port = spec->v6_xlat_port;
	}
	s64->new_v4_sip = spec->new_v4_sip ? spec->new_v4_sip : spec->v4_dip;
	s64->new_v4_dip = spec->new_v4_dip ? spec->new_v4_dip : spec->v4_sip;
}

static NNP_XLATE_NOINLINE void
xl_commit_pair_slot(struct nnp_driver *drv,
		    struct nnp_xlate_mgr *mgr,
		    const struct nnp_xlate_pair_spec *spec,
		    int slot);

static int xl_entry_upsert(struct nnp_driver *drv, struct nnp_xlate_mgr *mgr,
			   uint64_t ext_cookie, uint8_t sdt_no,
			   const uint8_t *key_rw, uint8_t key_bytes,
			   const uint8_t *val_le, uint8_t row_bytes,
			   struct nnp_zcam_coord *out_coord,
			   uint32_t *out_age_idx, uint8_t *out_in_ddr)
{
	if (mgr->ddr_ops.upsert) {
		uint32_t age = 0U;
		bool in_ddr = false;
		int rc = mgr->ddr_ops.upsert(mgr->ddr_ops.ctx, ext_cookie,
					     sdt_no, key_rw, key_bytes,
					     val_le, row_bytes, &age, &in_ddr);
		if (rc == 0) {
			if (out_age_idx)
				*out_age_idx = age;
			if (out_in_ddr)
				*out_in_ddr = in_ddr ? 1U : 0U;
			return 0;
		}
		if (rc != -EOPNOTSUPP)
			return rc;
	}
	{
		struct nnp_zcam_coord coord;
		int rc = nnp_zcam5120_upsert(
			&drv->zcam_ledger, sdt_no, key_rw, key_bytes,
			val_le, row_bytes, false,
			drv->hw_ops.zcam_write_entry, drv->hw_ctx, &coord);
		if (rc == 0) {
			if (out_coord)
				*out_coord = coord;
			if (out_age_idx)
				*out_age_idx = coord.linear_idx;
			if (out_in_ddr)
				*out_in_ddr = 0U;
		}
		return rc;
	}
}

static int xl_entry_del(struct nnp_driver *drv, struct nnp_xlate_mgr *mgr,
			uint64_t ext_cookie, uint8_t sdt_no,
			const uint8_t *key_rw, uint8_t key_bytes,
			uint8_t was_in_ddr)
{
	if (mgr->ddr_ops.del) {
		int rc = mgr->ddr_ops.del(mgr->ddr_ops.ctx, ext_cookie);
		if (rc == 0 || was_in_ddr)
			return rc;
	}
	return nnp_zcam5120_delete(&drv->zcam_ledger, sdt_no, key_rw,
				   key_bytes, drv->hw_ops.zcam_write_entry,
				   drv->hw_ctx);
}

NNP_XLATE_NOINLINE int
nnp_xlate_upsert_pair(struct nnp_driver *drv,
			 struct nnp_xlate_mgr *mgr,
			 const struct nnp_xlate_pair_spec *spec,
			 uint16_t *out_pair_id,
			 uint8_t *out_p96_mode2)
{
	struct nnp_xlate_op_scratch *sc;
	int slot, rc;
	bool had_prev_46 = false;

	if (!drv || !mgr || !spec)
		return -EINVAL;
	if (!drv->fw_loaded ||
	    drv->manifest.hdr.abi_minor != NNP_ABI_MINOR ||
	    !drv->zcam_ledger.sdt_bound[NNP_SDT10_XLATE46_FLOW_SDT_NO] ||
	    !drv->zcam_ledger.sdt_bound[NNP_SDT9_IPV6_NAPT66_SDT_NO] ||
	    ((drv->manifest.hdr.supported_feature_mask &
	      (NNP_FEAT_NAT_V4 | NNP_FEAT_NAT_V6 | NNP_FEAT_VLAN)) !=
	     (NNP_FEAT_NAT_V4 | NNP_FEAT_NAT_V6 | NNP_FEAT_VLAN))) {
		mgr->rejected_eopnotsupp++;
		return -EOPNOTSUPP;
	}
	if ((uint32_t)spec->v4_in_port6 >= drv->manifest.hdr.sdt0_eram_depth ||
	    (uint32_t)spec->v6_in_port6 >= drv->manifest.hdr.sdt0_eram_depth) {
		mgr->rejected_einval++;
		return -ERANGE;
	}

	sc = &mgr->op_scratch;
	memset(sc, 0, sizeof(*sc));
	sc->existing = -1;
	sc->nh6 = spec->nh_v6_egress;
	sc->nh4 = spec->nh_v4_egress;
	rc = nnp_xlate_validate_nh_spec(&sc->nh6);
	if (rc == 0)
		rc = nnp_xlate_validate_nh_spec(&sc->nh4);
	if (rc == 0)
		rc = xl_prepare_nh_pon(drv, &sc->nh6);
	if (rc == 0)
		rc = xl_prepare_nh_pon(drv, &sc->nh4);
	if (rc != 0) {
		mgr->rejected_einval++;
		return rc;
	}

	sc->s46.src_ip = spec->v4_sip;
	sc->s46.dst_ip = spec->v4_dip;
	sc->s46.sport = spec->v4_sport;
	sc->s46.dport = spec->v4_dport;
	sc->s46.proto = spec->proto;
	sc->s46.dst_port6 = sc->nh6.dst_port6;
	sc->s46.tm_qid3 = spec->tm_qid3;
	sc->s46.wiretap_mirror = spec->wiretap_mirror ? 1U : 0U;
	sc->s46.ingress_vid12 = spec->v4_ingress_vid12;
	sc->s46.nh_idx9 = 1U; /* Dry-run pre-validation before NH allocation */
	sc->s46.is_stateful_nat64 = spec->is_stateful_nat64;
	sc->s46.xlat_port = spec->v4_xlat_port;
	memcpy(sc->s46.local_v6, spec->local_v6, sizeof(sc->s46.local_v6));
	memcpy(sc->s46.prefix96, spec->prefix96, sizeof(sc->s46.prefix96));

	rc = nnp_compile_sdt10_xlate46(&sc->s46, drv->zcam_ledger.active_gen4,
					  sc->key_rw16, &sc->val46,
					  &sc->p96_mode, &sc->d46);
	if (rc != 0) {
		if (rc == -EOPNOTSUPP)
			mgr->rejected_eopnotsupp++;
		else
			mgr->rejected_einval++;
		return rc;
	}

	xl_derive_default_64_tuple(spec, sc->p96_mode, &sc->s64);
	sc->s64.next_hdr = spec->proto;
	sc->s64.dst_port6 = sc->nh4.dst_port6;
	sc->s64.tm_qid3 = spec->tm_qid3;
	sc->s64.wiretap_mirror = spec->wiretap_mirror ? 1U : 0U;
	sc->s64.ingress_vid12 = spec->v6_ingress_vid12;
	sc->s64.nh_idx9 = 1U;
	sc->s64.clear_df_le1280 = spec->clear_df_le1280;
	sc->s64.is_stateful_nat64 = spec->is_stateful_nat64;
	sc->s64.ip_id_seed16 = spec->ip_id_seed16 ? spec->ip_id_seed16 : 0x5a5aU;
	sc->s64.pair_slot14 = 1U;

	rc = nnp_compile_sdt9_xlate64(&sc->s64, drv->zcam_ledger.active_gen4,
					 drv->zcam_ledger.now_epoch16,
					 sc->key_rw28, &sc->val64,
					 &sc->k_fixed, &sc->d64);
	if (rc != 0) {
		mgr->rejected_einval++;
		return rc;
	}

	slot = xl_find_pair_slot(mgr, sc->key_rw16, sc->key_rw28, &sc->existing);
	if (slot < 0)
		return -ENOSPC;

	/*
	 * Reject collision if `key_rw16` matches one pair while `key_rw28`
	 * matches a DIFFERENT live pair!
	 */
	if (sc->existing >= 0) {
		unsigned int k;

		for (k = 0U; k < NNP_XLATE_MAX_PAIRS; ++k) {
			if ((int)k == sc->existing || !mgr->pairs[k].occupied)
				continue;
			if ((mgr->pairs[k].has_46 &&
			     memcmp(mgr->pairs[k].key_rw16, sc->key_rw16, 16U) == 0) ||
			    (mgr->pairs[k].has_64 &&
			     memcmp(mgr->pairs[k].key_rw28, sc->key_rw28, 28U) == 0))
				return -EEXIST;
		}
	}

	/* Step 1 (`FG-078` Leaf-First): Acquire both `SDT 4` NextHops FIRST */
	rc = nnp_nh_acquire(&drv->zcam_ledger, &sc->nh6,
			       drv->hw_ops.zcam_write_entry, drv->hw_ctx,
			       &sc->nh_v6);
	if (rc != 0)
		return rc;
	rc = nnp_nh_acquire(&drv->zcam_ledger, &sc->nh4,
			       drv->hw_ops.zcam_write_entry, drv->hw_ctx,
			       &sc->nh_v4);
	if (rc != 0) {
		(void)nnp_nh_release(&drv->zcam_ledger, sc->nh_v6,
					drv->hw_ops.zcam_write_entry,
					drv->hw_ctx);
		return rc;
	}

	sc->s46.nh_idx9 = sc->nh_v6;
	sc->s64.nh_idx9 = sc->nh_v4;
	sc->s64.pair_slot14 = (uint16_t)(slot + 1);
	(void)nnp_compile_sdt10_xlate46(&sc->s46, drv->zcam_ledger.active_gen4,
					   sc->key_rw16, &sc->val46,
					   &sc->p96_mode, &sc->d46);
	(void)nnp_compile_sdt9_xlate64(&sc->s64, drv->zcam_ledger.active_gen4,
					  drv->zcam_ledger.now_epoch16,
					  sc->key_rw28, &sc->val64,
					  &sc->k_fixed, &sc->d64);

	if (sc->existing >= 0 && mgr->pairs[sc->existing].has_46 &&
	    memcmp(mgr->pairs[sc->existing].key_rw16, sc->key_rw16, 16U) == 0) {
		had_prev_46 = true;
		memcpy(sc->saved_val46, mgr->pairs[sc->existing].val46_le, 32U);
	}

	/* Step 2: Install Root #1 (`SDT 10` `4->6`) */
	rc = xl_entry_upsert(drv, mgr, NNP_XLATE_DDR_COOKIE_46(slot),
			     NNP_SDT10_XLATE46_FLOW_SDT_NO,
			     sc->key_rw16, 16U,
			     (const uint8_t *)&sc->val46, 32U,
			     &sc->coord46, &sc->age46, &sc->in_ddr46);
	if (rc != 0) {
		(void)nnp_nh_release(&drv->zcam_ledger, sc->nh_v4,
					drv->hw_ops.zcam_write_entry,
					drv->hw_ctx);
		(void)nnp_nh_release(&drv->zcam_ledger, sc->nh_v6,
					drv->hw_ops.zcam_write_entry,
					drv->hw_ctx);
		return rc;
	}

	/*
	 * Step 3: Install Root #2 (`SDT 9` `6->4`).
	 * CRITICAL (`M4-A2`): On ANY failure (`-ENOSPC` on 16-way `ZX279132`
	 * saturated bucket or `-EIO`), roll back `SDT 10` AND release both
	 * `SDT 4` NextHops so zero half-installed state or NH leak remains!
	 */
	rc = xl_entry_upsert(drv, mgr, NNP_XLATE_DDR_COOKIE_64(slot),
			     NNP_SDT9_IPV6_NAPT66_SDT_NO,
			     sc->key_rw28, 28U,
			     (const uint8_t *)&sc->val64, 32U,
			     &sc->coord64, &sc->age64, &sc->in_ddr64);
	if (rc != 0) {
		mgr->rollback_on_sdt9_fail++;
		if (had_prev_46) {
			(void)xl_entry_upsert(
				drv, mgr, NNP_XLATE_DDR_COOKIE_46(slot),
				NNP_SDT10_XLATE46_FLOW_SDT_NO,
				sc->key_rw16, 16U, sc->saved_val46, 32U,
				NULL, NULL, NULL);
		} else {
			(void)xl_entry_del(
				drv, mgr, NNP_XLATE_DDR_COOKIE_46(slot),
				NNP_SDT10_XLATE46_FLOW_SDT_NO,
				sc->key_rw16, 16U, sc->in_ddr46);
		}
		(void)nnp_nh_release(&drv->zcam_ledger, sc->nh_v4,
					drv->hw_ops.zcam_write_entry,
					drv->hw_ctx);
		(void)nnp_nh_release(&drv->zcam_ledger, sc->nh_v6,
					drv->hw_ops.zcam_write_entry,
					drv->hw_ctx);
		return rc;
	}

	xl_commit_pair_slot(drv, mgr, spec, slot);
	if (out_pair_id)
		*out_pair_id = (uint16_t)(slot + 1);
	if (out_p96_mode2)
		*out_p96_mode2 = sc->p96_mode;
	return 0;
}

static NNP_XLATE_NOINLINE void
xl_commit_pair_slot(struct nnp_driver *drv,
		    struct nnp_xlate_mgr *mgr,
		    const struct nnp_xlate_pair_spec *spec,
		    int slot)
{
	struct nnp_xlate_op_scratch *sc = &mgr->op_scratch;
	struct nnp_xlate_pair_entry *pe = &mgr->pairs[slot];

	/* Clean up replaced keys/NHs if updating an existing pair slot */
	if (sc->existing >= 0) {
		if (pe->has_46 && !pe->in_ddr_46 &&
		    memcmp(pe->key_rw16, sc->key_rw16, 16U) != 0) {
			(void)nnp_zcam5120_delete(
				&drv->zcam_ledger,
				NNP_SDT10_XLATE46_FLOW_SDT_NO,
				pe->key_rw16, 16U,
				drv->hw_ops.zcam_write_entry, drv->hw_ctx);
		}
		if (pe->has_64 && !pe->in_ddr_64 &&
		    memcmp(pe->key_rw28, sc->key_rw28, 28U) != 0) {
			(void)nnp_zcam5120_delete(
				&drv->zcam_ledger,
				NNP_SDT9_IPV6_NAPT66_SDT_NO,
				pe->key_rw28, 28U,
				drv->hw_ops.zcam_write_entry, drv->hw_ctx);
		}
		if (pe->nh_v6_idx9 != 0U)
			(void)nnp_nh_release(&drv->zcam_ledger, pe->nh_v6_idx9,
						drv->hw_ops.zcam_write_entry,
						drv->hw_ctx);
		if (pe->nh_v4_idx9 != 0U)
			(void)nnp_nh_release(&drv->zcam_ledger, pe->nh_v4_idx9,
						drv->hw_ops.zcam_write_entry,
						drv->hw_ctx);
		if (!pe->has_46)
			mgr->active_46_legs++;
		if (!pe->has_64)
			mgr->active_64_legs++;
	} else {
		mgr->active_pairs++;
		mgr->active_46_legs++;
		mgr->active_64_legs++;
	}

	/* Arm cross-AF port gates in `SDT 0.w2[25:24]` */
	(void)xl_enable_port_bit(drv, spec->v4_in_port6, true, false);
	(void)xl_enable_port_bit(drv, spec->v6_in_port6, false, true);

	memset(pe, 0, sizeof(*pe));
	pe->occupied = 1U;
	pe->has_46 = 1U;
	pe->has_64 = 1U;
	pe->p96_mode2 = sc->p96_mode;
	pe->is_stateful_nat64 = spec->is_stateful_nat64 ? 1U : 0U;
	pe->proto = spec->proto;
	pe->v4_in_port6 = spec->v4_in_port6;
	pe->v6_in_port6 = spec->v6_in_port6;
	pe->pair_id = (uint16_t)(slot + 1);
	pe->nh_v6_idx9 = sc->nh_v6;
	pe->nh_v4_idx9 = sc->nh_v4;
	pe->in_ddr_46 = sc->in_ddr46;
	pe->in_ddr_64 = sc->in_ddr64;
	pe->age_idx_46 = sc->age46;
	pe->age_idx_64 = sc->age64;
	pe->k_fixed16 = sc->k_fixed;
	pe->l4_delta_46 = sc->d46;
	pe->l4_delta_64 = sc->d64;
	pe->v4_sport = sc->s46.sport;
	pe->v4_dport = sc->s46.dport;
	pe->v6_sport = sc->s64.sport;
	pe->v6_dport = sc->s64.dport;
	pe->v4_sip = sc->s46.src_ip;
	pe->v4_dip = sc->s46.dst_ip;
	pe->new_v4_sip = sc->s64.new_v4_sip;
	pe->new_v4_dip = sc->s64.new_v4_dip;
	memcpy(pe->local_v6, spec->local_v6, sizeof(pe->local_v6));
	memcpy(pe->prefix96, spec->prefix96, sizeof(pe->prefix96));
	memcpy(pe->key_rw16, sc->key_rw16, 16U);
	memcpy(pe->key_rw28, sc->key_rw28, 28U);
	memcpy(pe->val46_le, &sc->val46, 32U);
	memcpy(pe->val64_le, &sc->val64, 32U);

	mgr->total_pair_installs++;
}

NNP_XLATE_NOINLINE int
nnp_xlate_upsert_46_only(struct nnp_driver *drv,
			    struct nnp_xlate_mgr *mgr,
			    uint8_t v4_in_port6,
			    const struct nnp_xlate46_spec *s46,
			    const struct nnp_nh_spec *nh_v6_egress,
			    uint16_t *out_pair_id,
			    uint8_t *out_p96_mode2)
{
	struct nnp_xlate_op_scratch *sc;
	struct nnp_xlate_pair_entry *pe;
	int slot, rc;

	if (!drv || !mgr || !s46 || !nh_v6_egress)
		return -EINVAL;
	if (!drv->fw_loaded ||
	    drv->manifest.hdr.abi_minor != NNP_ABI_MINOR ||
	    !drv->zcam_ledger.sdt_bound[NNP_SDT10_XLATE46_FLOW_SDT_NO]) {
		mgr->rejected_eopnotsupp++;
		return -EOPNOTSUPP;
	}
	if ((uint32_t)v4_in_port6 >= drv->manifest.hdr.sdt0_eram_depth)
		return -ERANGE;

	sc = &mgr->op_scratch;
	memset(sc, 0, sizeof(*sc));
	sc->existing = -1;
	sc->nh6 = *nh_v6_egress;
	rc = nnp_xlate_validate_nh_spec(&sc->nh6);
	if (rc == 0)
		rc = xl_prepare_nh_pon(drv, &sc->nh6);
	if (rc != 0) {
		mgr->rejected_einval++;
		return rc;
	}

	sc->s46 = *s46;
	sc->s46.dst_port6 = sc->nh6.dst_port6;
	sc->s46.nh_idx9 = 1U;
	rc = nnp_compile_sdt10_xlate46(&sc->s46, drv->zcam_ledger.active_gen4,
					  sc->key_rw16, &sc->val46,
					  &sc->p96_mode, &sc->d46);
	if (rc != 0) {
		if (rc == -EOPNOTSUPP)
			mgr->rejected_eopnotsupp++;
		else
			mgr->rejected_einval++;
		return rc;
	}

	slot = xl_find_pair_slot(mgr, sc->key_rw16, NULL, &sc->existing);
	if (slot < 0)
		return -ENOSPC;

	rc = nnp_nh_acquire(&drv->zcam_ledger, &sc->nh6,
			       drv->hw_ops.zcam_write_entry, drv->hw_ctx,
			       &sc->nh_v6);
	if (rc != 0)
		return rc;

	sc->s46.nh_idx9 = sc->nh_v6;
	(void)nnp_compile_sdt10_xlate46(&sc->s46, drv->zcam_ledger.active_gen4,
					   sc->key_rw16, &sc->val46,
					   &sc->p96_mode, &sc->d46);
	rc = xl_entry_upsert(drv, mgr, NNP_XLATE_DDR_COOKIE_46(slot),
			     NNP_SDT10_XLATE46_FLOW_SDT_NO,
			     sc->key_rw16, 16U,
			     (const uint8_t *)&sc->val46, 32U,
			     &sc->coord46, &sc->age46, &sc->in_ddr46);
	if (rc != 0) {
		(void)nnp_nh_release(&drv->zcam_ledger, sc->nh_v6,
					drv->hw_ops.zcam_write_entry,
					drv->hw_ctx);
		return rc;
	}

	pe = &mgr->pairs[slot];
	if (sc->existing >= 0) {
		if (pe->has_64) {
			(void)xl_entry_del(
				drv, mgr, NNP_XLATE_DDR_COOKIE_64(slot),
				NNP_SDT9_IPV6_NAPT66_SDT_NO,
				pe->key_rw28, 28U, pe->in_ddr_64);
			if (mgr->active_64_legs > 0U)
				mgr->active_64_legs--;
		}
		if (pe->nh_v6_idx9 != 0U)
			(void)nnp_nh_release(&drv->zcam_ledger, pe->nh_v6_idx9,
						drv->hw_ops.zcam_write_entry,
						drv->hw_ctx);
		if (pe->nh_v4_idx9 != 0U)
			(void)nnp_nh_release(&drv->zcam_ledger, pe->nh_v4_idx9,
						drv->hw_ops.zcam_write_entry,
						drv->hw_ctx);
		if (!pe->has_46)
			mgr->active_46_legs++;
	} else {
		mgr->active_pairs++;
		mgr->active_46_legs++;
	}

	(void)xl_enable_port_bit(drv, v4_in_port6, true, false);
	memset(pe, 0, sizeof(*pe));
	pe->occupied = 1U;
	pe->has_46 = 1U;
	pe->p96_mode2 = sc->p96_mode;
	pe->is_stateful_nat64 = sc->s46.is_stateful_nat64 ? 1U : 0U;
	pe->proto = sc->s46.proto;
	pe->v4_in_port6 = v4_in_port6;
	pe->pair_id = (uint16_t)(slot + 1);
	pe->nh_v6_idx9 = sc->nh_v6;
	pe->in_ddr_46 = sc->in_ddr46;
	pe->age_idx_46 = sc->age46;
	pe->l4_delta_46 = sc->d46;
	pe->v4_sport = sc->s46.sport;
	pe->v4_dport = sc->s46.dport;
	pe->v4_sip = sc->s46.src_ip;
	pe->v4_dip = sc->s46.dst_ip;
	memcpy(pe->local_v6, sc->s46.local_v6, sizeof(pe->local_v6));
	memcpy(pe->prefix96, sc->s46.prefix96, sizeof(pe->prefix96));
	memcpy(pe->key_rw16, sc->key_rw16, 16U);
	memcpy(pe->val46_le, &sc->val46, 32U);

	mgr->total_pair_installs++;
	if (out_pair_id)
		*out_pair_id = pe->pair_id;
	if (out_p96_mode2)
		*out_p96_mode2 = sc->p96_mode;
	return 0;
}

NNP_XLATE_NOINLINE int
nnp_xlate_upsert_64_only(struct nnp_driver *drv,
			    struct nnp_xlate_mgr *mgr,
			    uint8_t v6_in_port6,
			    const struct nnp_xlate64_spec *s64,
			    const struct nnp_nh_spec *nh_v4_egress,
			    uint16_t *out_pair_id)
{
	struct nnp_xlate_op_scratch *sc;
	struct nnp_xlate_pair_entry *pe;
	int slot, rc;

	if (!drv || !mgr || !s64 || !nh_v4_egress)
		return -EINVAL;
	if (!drv->fw_loaded ||
	    drv->manifest.hdr.abi_minor != NNP_ABI_MINOR ||
	    !drv->zcam_ledger.sdt_bound[NNP_SDT9_IPV6_NAPT66_SDT_NO]) {
		mgr->rejected_eopnotsupp++;
		return -EOPNOTSUPP;
	}
	if ((uint32_t)v6_in_port6 >= drv->manifest.hdr.sdt0_eram_depth)
		return -ERANGE;

	sc = &mgr->op_scratch;
	memset(sc, 0, sizeof(*sc));
	sc->existing = -1;
	sc->nh4 = *nh_v4_egress;
	rc = nnp_xlate_validate_nh_spec(&sc->nh4);
	if (rc == 0)
		rc = xl_prepare_nh_pon(drv, &sc->nh4);
	if (rc != 0) {
		mgr->rejected_einval++;
		return rc;
	}

	sc->s64 = *s64;
	sc->s64.dst_port6 = sc->nh4.dst_port6;
	sc->s64.nh_idx9 = 1U;
	sc->s64.pair_slot14 = 1U;
	rc = nnp_compile_sdt9_xlate64(&sc->s64, drv->zcam_ledger.active_gen4,
					 drv->zcam_ledger.now_epoch16,
					 sc->key_rw28, &sc->val64,
					 &sc->k_fixed, &sc->d64);
	if (rc != 0) {
		mgr->rejected_einval++;
		return rc;
	}

	slot = xl_find_pair_slot(mgr, NULL, sc->key_rw28, &sc->existing);
	if (slot < 0)
		return -ENOSPC;

	rc = nnp_nh_acquire(&drv->zcam_ledger, &sc->nh4,
			       drv->hw_ops.zcam_write_entry, drv->hw_ctx,
			       &sc->nh_v4);
	if (rc != 0)
		return rc;

	sc->s64.nh_idx9 = sc->nh_v4;
	sc->s64.pair_slot14 = (uint16_t)(slot + 1);
	(void)nnp_compile_sdt9_xlate64(&sc->s64, drv->zcam_ledger.active_gen4,
					  drv->zcam_ledger.now_epoch16,
					  sc->key_rw28, &sc->val64,
					  &sc->k_fixed, &sc->d64);
	rc = xl_entry_upsert(drv, mgr, NNP_XLATE_DDR_COOKIE_64(slot),
			     NNP_SDT9_IPV6_NAPT66_SDT_NO,
			     sc->key_rw28, 28U,
			     (const uint8_t *)&sc->val64, 32U,
			     &sc->coord64, &sc->age64, &sc->in_ddr64);
	if (rc != 0) {
		(void)nnp_nh_release(&drv->zcam_ledger, sc->nh_v4,
					drv->hw_ops.zcam_write_entry,
					drv->hw_ctx);
		return rc;
	}

	pe = &mgr->pairs[slot];
	if (sc->existing >= 0) {
		if (pe->has_46) {
			(void)xl_entry_del(
				drv, mgr, NNP_XLATE_DDR_COOKIE_46(slot),
				NNP_SDT10_XLATE46_FLOW_SDT_NO,
				pe->key_rw16, 16U, pe->in_ddr_46);
			if (mgr->active_46_legs > 0U)
				mgr->active_46_legs--;
		}
		if (pe->nh_v6_idx9 != 0U)
			(void)nnp_nh_release(&drv->zcam_ledger, pe->nh_v6_idx9,
						drv->hw_ops.zcam_write_entry,
						drv->hw_ctx);
		if (pe->nh_v4_idx9 != 0U)
			(void)nnp_nh_release(&drv->zcam_ledger, pe->nh_v4_idx9,
						drv->hw_ops.zcam_write_entry,
						drv->hw_ctx);
		if (!pe->has_64)
			mgr->active_64_legs++;
	} else {
		mgr->active_pairs++;
		mgr->active_64_legs++;
	}

	(void)xl_enable_port_bit(drv, v6_in_port6, false, true);
	memset(pe, 0, sizeof(*pe));
	pe->occupied = 1U;
	pe->has_64 = 1U;
	pe->is_stateful_nat64 = sc->s64.is_stateful_nat64 ? 1U : 0U;
	pe->proto = sc->s64.next_hdr;
	pe->v6_in_port6 = v6_in_port6;
	pe->pair_id = (uint16_t)(slot + 1);
	pe->nh_v4_idx9 = sc->nh_v4;
	pe->in_ddr_64 = sc->in_ddr64;
	pe->age_idx_64 = sc->age64;
	pe->k_fixed16 = sc->k_fixed;
	pe->l4_delta_64 = sc->d64;
	pe->v6_sport = sc->s64.sport;
	pe->v6_dport = sc->s64.dport;
	pe->new_v4_sip = sc->s64.new_v4_sip;
	pe->new_v4_dip = sc->s64.new_v4_dip;
	memcpy(pe->key_rw28, sc->key_rw28, 28U);
	memcpy(pe->val64_le, &sc->val64, 32U);

	mgr->total_pair_installs++;
	if (out_pair_id)
		*out_pair_id = pe->pair_id;
	return 0;
}

NNP_XLATE_NOINLINE int
nnp_xlate_delete_pair(struct nnp_driver *drv,
			 struct nnp_xlate_mgr *mgr,
			 uint16_t pair_id)
{
	struct nnp_xlate_pair_entry *pe;
	unsigned int slot;
	int rc;

	if (!drv || !mgr || pair_id == 0U || pair_id > NNP_XLATE_MAX_PAIRS)
		return -EINVAL;
	slot = (unsigned int)(pair_id - 1U);
	pe = &mgr->pairs[slot];
	if (!pe->occupied)
		return -ENOENT;

	/*
	 * FG-078 Strict Root-First Delete:
	 *   1. Invalidate root `SDT 10` (`4->6`) & root `SDT 9` (`6->4`) FIRST;
	 *   2. Release leaf `SDT 4` (`nh_v6_idx9`, `nh_v4_idx9`) ONLY AFTER
	 *      both root flow entries are dead in hardware!
	 */
	if (pe->has_46) {
		rc = xl_entry_del(drv, mgr, NNP_XLATE_DDR_COOKIE_46(slot),
				  NNP_SDT10_XLATE46_FLOW_SDT_NO,
				  pe->key_rw16, 16U, pe->in_ddr_46);
		if (rc != 0 && rc != -ENOENT)
			return rc;
		pe->has_46 = 0U;
		if (mgr->active_46_legs > 0U)
			mgr->active_46_legs--;
	}
	if (pe->has_64) {
		rc = xl_entry_del(drv, mgr, NNP_XLATE_DDR_COOKIE_64(slot),
				  NNP_SDT9_IPV6_NAPT66_SDT_NO,
				  pe->key_rw28, 28U, pe->in_ddr_64);
		if (rc != 0 && rc != -ENOENT)
			return rc;
		pe->has_64 = 0U;
		if (mgr->active_64_legs > 0U)
			mgr->active_64_legs--;
	}

	if (pe->nh_v6_idx9 != 0U)
		(void)nnp_nh_release(&drv->zcam_ledger, pe->nh_v6_idx9,
					drv->hw_ops.zcam_write_entry,
					drv->hw_ctx);
	if (pe->nh_v4_idx9 != 0U)
		(void)nnp_nh_release(&drv->zcam_ledger, pe->nh_v4_idx9,
					drv->hw_ops.zcam_write_entry,
					drv->hw_ctx);

	mgr->keepalive_bitmap[slot >> 5] &= ~(1U << (slot & 31U));
	memset(pe, 0, sizeof(*pe));
	if (mgr->active_pairs > 0U)
		mgr->active_pairs--;
	mgr->total_pair_deletes++;
	return 0;
}

NNP_XLATE_NOINLINE int
nnp_xlate_flush_all(struct nnp_driver *drv,
		       struct nnp_xlate_mgr *mgr)
{
	unsigned int i;
	int first_err = 0;

	if (!drv || !mgr)
		return -EINVAL;
	for (i = 0U; i < NNP_XLATE_MAX_PAIRS; ++i) {
		if (!mgr->pairs[i].occupied)
			continue;
		{
			int rc = nnp_xlate_delete_pair(drv, mgr,
							  (uint16_t)(i + 1U));
			if (rc != 0 && first_err == 0)
				first_err = rc;
		}
	}
	return first_err;
}

NNP_XLATE_NOINLINE int
nnp_xlate_age_sweep(struct nnp_driver *drv,
		       struct nnp_xlate_mgr *mgr,
		       nnp_xlate_age_read_clear_fn age_read_clear,
		       void *age_ctx,
		       uint32_t *out_keepalives,
		       uint32_t *out_evictions)
{
	uint32_t ka = 0U, ev = 0U;
	unsigned int i;

	if (!drv || !mgr || !age_read_clear)
		return -EINVAL;

	mgr->age_sweeps++;
	for (i = 0U; i < NNP_XLATE_MAX_PAIRS; ++i) {
		struct nnp_xlate_pair_entry *pe = &mgr->pairs[i];
		bool hit46 = false, hit64 = false;
		uint8_t mask = 0U;
		int rc;

		if (!pe->occupied)
			continue;
		if (pe->has_46) {
			rc = age_read_clear(age_ctx, pe->age_idx_46, &hit46);
			if (rc != 0)
				return rc;
			if (hit46)
				mask |= NNP_XLATE_AGE_HIT_46;
		}
		if (pe->has_64) {
			rc = age_read_clear(age_ctx, pe->age_idx_64, &hit64);
			if (rc != 0)
				return rc;
			if (hit64)
				mask |= NNP_XLATE_AGE_HIT_64;
		}

		pe->last_age_mask = mask;
		/*
		 * Dual-AF OR Keepalive: traffic in EITHER `4->6` (`SDT 10`) OR
		 * `6->4` (`SDT 9`) refreshes the pair's idle timer AND flags
		 * `keepalive_bitmap` so userspace `nnp-xlated` refreshes
		 * `Jool` BIB/session & `conntrack` without false eviction!
		 */
		if (mask != 0U) {
			pe->idle_ticks = 0U;
			pe->keepalive_hits++;
			mgr->keepalive_bitmap[i >> 5] |= (1U << (i & 31U));
			mgr->age_keepalives++;
			ka++;
		} else {
			pe->idle_ticks++;
			if (mgr->timeout_ticks > 0U &&
			    pe->idle_ticks >= mgr->timeout_ticks) {
				rc = nnp_xlate_delete_pair(
					drv, mgr, (uint16_t)(i + 1U));
				if (rc != 0)
					return rc;
				mgr->aged_evictions++;
				ev++;
			}
		}
	}

	if (out_keepalives)
		*out_keepalives = ka;
	if (out_evictions)
		*out_evictions = ev;
	return 0;
}

void nnp_xlate_drain_keepalive_bitmap(
	struct nnp_xlate_mgr *mgr,
	uint32_t out_bitmap[NNP_XLATE_PAIR_BITMAP_WORDS])
{
	if (!mgr || !out_bitmap)
		return;
	memcpy(out_bitmap, mgr->keepalive_bitmap, sizeof(mgr->keepalive_bitmap));
	memset(mgr->keepalive_bitmap, 0, sizeof(mgr->keepalive_bitmap));
}

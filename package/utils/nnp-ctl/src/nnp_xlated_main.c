/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * nnp_xlated_main.c — ZWRT NNP Cross-AF NAT46 (`kmod-nat46` 464XLAT CLAT /
 * RFC 6052 SIIT / RFC 7599 MAP-T) & NAT64 (`Jool` RFC 6146 `/96`) Userspace
 * Control-Plane Sync & SMMU0 Keepalive Refresh Daemon (`nnp-xlated`).
 *
 * Bridges Linux software translation state (`/proc/net/nat46/control`,
 * `/proc/net/nf_conntrack`, `Jool` CSV BIB/session output, `/proc/net/arp`,
 * `/proc/net/ipv6_neigh`) into `/dev/nnp` ABI 2.4 IOCTLs `0x10`/`0x11`
 * without touching Linux `nf_flow_table` (`FG-NAT46-18`).
 *
 * Pure C11, zero `libm`, zero floating-point, all buffers heap-allocated so
 * every function strictly obeys `< 512B` AArch64 stack usage (`-fstack-usage`).
 */
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <fcntl.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>
#endif

#include "nnp_xlate.h"

#define NNP_XLATED_DEV_PATH             "/dev/nnp"
#define NNP_XLATED_IOC_MAGIC            'V'
#define NNP_XLATED_UAPI_VERSION         2U

#define NNP_XLATED_OP_UPSERT_PAIR       1U
#define NNP_XLATED_OP_DEL_PAIR          4U
#define NNP_XLATED_OP_FLUSH_ALL         5U
#define NNP_XLATED_OP_DUMP_PAIRS        6U
#define NNP_XLATED_OP_AGE_SWEEP_NOW     7U
#define NNP_XLATED_OP_SET_PORT_ENABLE   8U

#define NNP_XLATED_F_STATEFUL_NAT64     (1U << 0)
#define NNP_XLATED_F_CLEAR_DF_LE1280    (1U << 1)
#define NNP_XLATED_F_WIRETAP_MIRROR     (1U << 2)
#define NNP_XLATED_F_PORT_EN_46         (1U << 3)
#define NNP_XLATED_F_PORT_EN_64         (1U << 4)

#define NNP_XLATED_MAX_RULES            16U
#define NNP_XLATED_MAX_NEIGH            128U
#define NNP_XLATED_MAX_TRACKED          512U
#define NNP_XLATED_LINE_CAP             1024U

#if defined(__GNUC__) || defined(__clang__)
#define XLATED_NOINLINE __attribute__((__noinline__))
#else
#define XLATED_NOINLINE
#endif

/* Exact binary mirror of `nnp_uapi.h` (`0x10` / `0x11` Magic `'V'`) */
struct xlated_uapi_nh {
	uint8_t  dst_port6;
	uint8_t  rewrite_mac;
	uint8_t  vlan_op;
	uint8_t  pppoe_push;
	uint16_t outer_tci;
	uint16_t inner_tci;
	uint16_t pppoe_sid;
	uint8_t  pon_uplink;
	uint8_t  reserved0;
	uint16_t pon_gem_id;
	uint16_t pon_qid9;
	uint8_t  dmac[6];
	uint8_t  smac[6];
};

struct xlated_uapi_flow_op_req {
	uint32_t version;
	uint32_t op;
	uint32_t flags;
	uint16_t pair_id;
	uint8_t  proto;
	uint8_t  filter_sdt;
	uint8_t  v4_in_port6;
	uint8_t  v6_in_port6;
	uint8_t  tm_qid3;
	uint8_t  out_p96_mode2;
	uint16_t v4_ingress_vid12;
	uint16_t v6_ingress_vid12;
	uint16_t v4_sport;
	uint16_t v4_dport;
	uint16_t v4_xlat_port;
	uint16_t ip_id_seed16;
	uint16_t v6_sport;
	uint16_t v6_dport;
	uint16_t v6_xlat_port;
	uint16_t out_pair_id;
	uint32_t v4_sip;
	uint32_t v4_dip;
	uint32_t new_v4_sip;
	uint32_t new_v4_dip;
	uint32_t local_v6[4];
	uint32_t prefix96[3];
	uint32_t v6_orig_sip[4];
	uint32_t v6_orig_dip[4];
	struct xlated_uapi_nh nh_v6_egress;
	struct xlated_uapi_nh nh_v4_egress;
	uint32_t timeout_ticks;
	uint32_t max_records;
	uint32_t out_count;
	uint32_t active_pairs;
	uint32_t out_keepalives;
	uint32_t out_evictions;
	uint64_t records_ptr;
};

struct xlated_uapi_stats_req {
	uint32_t version;
	uint16_t abi_minor;
	uint16_t chip_id;
	uint8_t  active_profile_is_xlate;
	uint8_t  active_profile_is_mc;
	uint8_t  drain_keepalive_bitmap;
	uint8_t  reserved0;
	uint32_t active_pairs;
	uint32_t active_46_legs;
	uint32_t active_64_legs;
	uint32_t sdt10_active;
	uint32_t sdt10_quota;
	uint32_t sdt9_active;
	uint32_t sdt9_quota;
	uint32_t total_pair_installs;
	uint32_t total_pair_deletes;
	uint32_t rollback_on_sdt9_fail;
	uint32_t age_sweeps;
	uint32_t age_keepalives;
	uint32_t aged_evictions;
	uint32_t rejected_eopnotsupp;
	uint32_t rejected_einval;
	uint32_t timeout_ticks;
	uint32_t sweep_period_ms;
	uint32_t keepalive_bitmap[16];
};

_Static_assert(sizeof(struct xlated_uapi_nh) == 28U,
	       "xlated_uapi_nh must be 28 bytes");
_Static_assert(sizeof(struct xlated_uapi_flow_op_req) == 208U,
	       "xlated_uapi_flow_op_req must be 208 bytes");
_Static_assert(sizeof(struct xlated_uapi_stats_req) == 144U,
	       "xlated_uapi_stats_req must be 144 bytes");

enum xlated_local_style {
	XLATED_STYLE_NONE = 0,
	XLATED_STYLE_RFC6052 = 1,
	XLATED_STYLE_MAP = 2
};

struct xlated_nat46_rule {
	bool     valid;
	char     dev[16];
	uint32_t local_v4;
	uint8_t  local_v4_plen;
	uint32_t local_v6[4];
	uint8_t  local_v6_plen;
	uint8_t  local_style;
	uint8_t  ea_len;
	uint8_t  psid_offset;
	uint32_t remote_v4;
	uint8_t  remote_v4_plen;
	uint32_t remote_v6[4];
	uint8_t  remote_v6_plen;
	uint8_t  remote_style;
};

struct xlated_neigh_v4 {
	uint32_t ip4;
	uint8_t  mac[6];
	uint8_t  valid;
	uint8_t  pad0;
};

struct xlated_neigh_v6 {
	uint32_t ip6[4];
	uint8_t  mac[6];
	uint8_t  valid;
	uint8_t  pad0;
};

struct xlated_candidate {
	bool     is_stateful_nat64;
	uint8_t  proto;
	uint16_t v4_sport;
	uint16_t v4_dport;
	uint16_t v4_xlat_port;
	uint16_t v6_sport;
	uint16_t v6_dport;
	uint16_t v6_xlat_port;
	uint32_t v4_sip;
	uint32_t v4_dip;
	uint32_t new_v4_sip;
	uint32_t new_v4_dip;
	uint32_t local_v6[4];
	uint32_t prefix96[3];
	uint32_t v6_orig_sip[4];
	uint32_t v6_orig_dip[4];
	uint8_t  dmac_v6_egress[6];
	uint8_t  dmac_v4_egress[6];
};

struct xlated_tracked_session {
	uint8_t  occupied;
	uint8_t  seen_this_tick;
	uint8_t  sw_fallback;
	uint8_t  is_stateful_nat64;
	uint8_t  proto;
	uint8_t  p96_mode2;
	uint16_t hw_pair_id;
	uint32_t v4_sip;
	uint32_t v4_dip;
	uint16_t v4_sport;
	uint16_t v4_dport;
	uint32_t new_v4_sip;
	uint16_t v4_xlat_port;
	uint16_t pad0;
	uint32_t last_hw_active_tick;
	uint32_t hw_keepalive_refreshes;
};

struct xlated_cfg {
	const char *dev_path;
	const char *nat46_ctl_path;
	const char *conntrack_path;
	const char *jool_csv_path;
	const char *arp_path;
	const char *nd_path;
	const char *keepalive_log_path;
	uint32_t    interval_ms;
	uint32_t    max_ticks;
	uint8_t     lan_port6;
	uint8_t     wan_port6;
	uint8_t     tm_qid3;
	bool        clear_df_le1280;
	bool        wan_is_pon;
	bool        wan_pppoe_push;
	uint16_t    lan_vid12;
	uint16_t    wan_vid12;
	uint16_t    wan_pppoe_sid;
	uint16_t    wan_pon_gem_id;
	uint16_t    wan_pon_qid9;
	uint16_t    ip_id_seed16;
	uint8_t     lan_smac[6];
	uint8_t     wan_smac[6];
	uint8_t     default_wan_dmac[6];
	bool        has_default_wan_dmac;
	uint32_t    wan_gw_v6[4];
	bool        has_wan_gw_v6;
	uint32_t    wan_gw_v4;
	bool        has_wan_gw_v4;
	bool        verbose;
};

/* Backend abstraction so `--selftest` runs bit-exact against `nnp_xlate` */
typedef int (*xlated_flow_op_fn)(void *ctx, struct xlated_uapi_flow_op_req *req);
typedef int (*xlated_stats_op_fn)(void *ctx, struct xlated_uapi_stats_req *req);

struct xlated_ctx {
	struct xlated_cfg cfg;
	xlated_flow_op_fn flow_op;
	xlated_stats_op_fn stats_op;
	void *backend_ctx;

	uint32_t tick_seq;
	uint32_t rule_count;
	uint32_t neigh4_count;
	uint32_t neigh6_count;

	uint32_t stat_upserts_ok;
	uint32_t stat_deletes_ok;
	uint32_t stat_eopnotsupp_fallback;
	uint32_t stat_enospc_fallback;
	uint32_t stat_neigh_pending;
	uint32_t stat_State_skipped;
	uint32_t stat_keepalive_refreshes;

	char line_buf[NNP_XLATED_LINE_CAP];
	char tok_buf[NNP_XLATED_LINE_CAP];
	struct xlated_candidate cand_scratch;
	struct xlated_uapi_flow_op_req req_scratch;
	struct xlated_uapi_stats_req stats_scratch;
	struct xlated_nat46_rule rules[NNP_XLATED_MAX_RULES];
	struct xlated_neigh_v4 neigh4[NNP_XLATED_MAX_NEIGH];
	struct xlated_neigh_v6 neigh6[NNP_XLATED_MAX_NEIGH];
	struct xlated_tracked_session sessions[NNP_XLATED_MAX_TRACKED];
};

/* ============================================================================
 * Pure-C11 Zero-Stack-Bloat IPv4 / IPv6 / CIDR / MAC Parsers
 * ========================================================================== */
static int xl_hex_nib(char c)
{
	if (c >= '0' && c <= '9')
		return (int)(c - '0');
	if (c >= 'a' && c <= 'f')
		return 10 + (int)(c - 'a');
	if (c >= 'A' && c <= 'F')
		return 10 + (int)(c - 'A');
	return -1;
}

static int xl_parse_u32(const char *s, uint32_t *out)
{
	char *endp = NULL;
	unsigned long v;

	if (!s || !s[0] || !out)
		return -EINVAL;
	errno = 0;
	v = strtoul(s, &endp, 0);
	if (errno != 0 || !endp || *endp != '\0' || v > 0xffffffffUL)
		return -EINVAL;
	*out = (uint32_t)v;
	return 0;
}

static int xl_parse_mac(const char *s, uint8_t out[6], bool *out_nonzero)
{
	unsigned int i;
	uint8_t or_acc = 0U;

	if (!s || !out)
		return -EINVAL;
	for (i = 0U; i < 6U; ++i) {
		int hi = xl_hex_nib(s[i * 3U]);
		int lo = xl_hex_nib(s[i * 3U + 1U]);

		if (hi < 0 || lo < 0)
			return -EINVAL;
		if (i < 5U && s[i * 3U + 2U] != ':')
			return -EINVAL;
		out[i] = (uint8_t)(((unsigned int)hi << 4) | (unsigned int)lo);
		or_acc |= out[i];
	}
	if (s[17] != '\0')
		return -EINVAL;
	if (out_nonzero)
		*out_nonzero = (or_acc != 0U);
	return 0;
}

static int xl_parse_ipv4(const char *s, uint32_t *out_ip)
{
	uint32_t acc = 0U, cur = 0U;
	unsigned int dots = 0U, digits = 0U;
	const char *p = s;

	if (!s || !s[0] || !out_ip)
		return -EINVAL;
	for (; *p != '\0'; ++p) {
		if (*p == '.') {
			if (digits == 0U || cur > 255U || dots >= 3U)
				return -EINVAL;
			acc = (acc << 8) | cur;
			cur = 0U;
			digits = 0U;
			dots++;
		} else if (*p >= '0' && *p <= '9') {
			cur = cur * 10U + (uint32_t)(*p - '0');
			digits++;
			if (digits > 3U || cur > 255U)
				return -EINVAL;
		} else {
			return -EINVAL;
		}
	}
	if (dots != 3U || digits == 0U || cur > 255U)
		return -EINVAL;
	*out_ip = (acc << 8) | cur;
	return 0;
}

static int xl_parse_ipv4_cidr(const char *s, uint32_t *out_ip, uint8_t *out_plen)
{
	char tmp[32];
	const char *slash;
	size_t n;
	uint32_t plen = 32U;

	if (!s || !out_ip || !out_plen)
		return -EINVAL;
	slash = strchr(s, '/');
	if (!slash) {
		if (xl_parse_ipv4(s, out_ip) != 0)
			return -EINVAL;
		*out_plen = 32U;
		return 0;
	}
	n = (size_t)(slash - s);
	if (n == 0U || n >= sizeof(tmp))
		return -EINVAL;
	memcpy(tmp, s, n);
	tmp[n] = '\0';
	if (xl_parse_ipv4(tmp, out_ip) != 0 ||
	    xl_parse_u32(slash + 1, &plen) != 0 || plen > 32U)
		return -EINVAL;
	*out_plen = (uint8_t)plen;
	return 0;
}

static XLATED_NOINLINE int
xl_parse_ipv6(const char *s, uint32_t out_v6[4])
{
	uint16_t head[8], tail[8];
	unsigned int hcnt = 0U, tcnt = 0U, i;
	bool has_dc = false;
	const char *p = s;

	if (!s || !s[0] || !out_v6)
		return -EINVAL;
	if (p[0] == ':') {
		if (p[1] != ':')
			return -EINVAL;
		has_dc = true;
		p += 2;
	}
	while (*p != '\0') {
		uint32_t val = 0U;
		unsigned int digs = 0U;

		while (*p != '\0' && *p != ':') {
			int nib = xl_hex_nib(*p);

			if (nib < 0 || digs >= 4U)
				return -EINVAL;
			val = (val << 4) | (uint32_t)nib;
			digs++;
			p++;
		}
		if (digs == 0U)
			return -EINVAL;
		if (!has_dc) {
			if (hcnt >= 8U)
				return -EINVAL;
			head[hcnt++] = (uint16_t)val;
		} else {
			if (tcnt >= 8U)
				return -EINVAL;
			tail[tcnt++] = (uint16_t)val;
		}
		if (*p == ':') {
			if (p[1] == ':') {
				if (has_dc)
					return -EINVAL;
				has_dc = true;
				p += 2;
				if (*p == '\0')
					break;
			} else {
				p++;
				if (*p == '\0')
					return -EINVAL;
			}
		}
	}
	if (!has_dc && hcnt != 8U)
		return -EINVAL;
	if (has_dc && (hcnt + tcnt) > 8U)
		return -EINVAL;

	{
		uint16_t full[8];
		unsigned int zpad = 8U - (hcnt + tcnt);

		memset(full, 0, sizeof(full));
		for (i = 0U; i < hcnt; ++i)
			full[i] = head[i];
		for (i = 0U; i < tcnt; ++i)
			full[hcnt + zpad + i] = tail[i];
		for (i = 0U; i < 4U; ++i)
			out_v6[i] = ((uint32_t)full[i * 2U] << 16) |
				    (uint32_t)full[i * 2U + 1U];
	}
	return 0;
}

static int xl_parse_ipv6_cidr(const char *s, uint32_t out_v6[4], uint8_t *out_plen)
{
	char tmp[64];
	const char *slash;
	size_t n;
	uint32_t plen = 128U;

	if (!s || !out_v6 || !out_plen)
		return -EINVAL;
	slash = strchr(s, '/');
	if (!slash) {
		if (xl_parse_ipv6(s, out_v6) != 0)
			return -EINVAL;
		*out_plen = 128U;
		return 0;
	}
	n = (size_t)(slash - s);
	if (n == 0U || n >= sizeof(tmp))
		return -EINVAL;
	memcpy(tmp, s, n);
	tmp[n] = '\0';
	if (xl_parse_ipv6(tmp, out_v6) != 0 ||
	    xl_parse_u32(slash + 1, &plen) != 0 || plen > 128U)
		return -EINVAL;
	*out_plen = (uint8_t)plen;
	return 0;
}

static uint32_t xl_ipv4_mask(uint8_t plen)
{
	if (plen == 0U)
		return 0U;
	if (plen >= 32U)
		return 0xffffffffU;
	return 0xffffffffU << (32U - plen);
}

static bool xl_ipv4_in_prefix(uint32_t ip, uint32_t pfx, uint8_t plen)
{
	uint32_t m = xl_ipv4_mask(plen);

	return (ip & m) == (pfx & m);
}

/* ============================================================================
 * 1. Neighbor Table Parsers (`/proc/net/arp` & `/proc/net/ipv6_neigh`)
 * ========================================================================== */
static XLATED_NOINLINE void
xl_load_arp_table(struct xlated_ctx *ctx)
{
	FILE *fp;

	ctx->neigh4_count = 0U;
	if (!ctx->cfg.arp_path || !ctx->cfg.arp_path[0])
		return;
	fp = fopen(ctx->cfg.arp_path, "rb");
	if (!fp)
		return;
	while (fgets(ctx->line_buf, (int)sizeof(ctx->line_buf), fp) != NULL) {
		char *save = NULL;
		char *ip_s, *hw_t, *flg_s, *mac_s;
		uint32_t ip4 = 0U, flg = 0U;
		uint8_t mac[6];
		bool nz = false;

		ip_s = strtok_r(ctx->line_buf, " \t\r\n", &save);
		hw_t = strtok_r(NULL, " \t\r\n", &save);
		flg_s = strtok_r(NULL, " \t\r\n", &save);
		mac_s = strtok_r(NULL, " \t\r\n", &save);
		if (!ip_s || !hw_t || !flg_s || !mac_s)
			continue;
		if (xl_parse_ipv4(ip_s, &ip4) != 0 ||
		    xl_parse_u32(flg_s, &flg) != 0 ||
		    (flg & 0x2U) == 0U || /* ATF_COM (complete) required! */
		    xl_parse_mac(mac_s, mac, &nz) != 0 || !nz)
			continue;
		if (ctx->neigh4_count < NNP_XLATED_MAX_NEIGH) {
			struct xlated_neigh_v4 *n =
				&ctx->neigh4[ctx->neigh4_count++];
			n->ip4 = ip4;
			memcpy(n->mac, mac, 6U);
			n->valid = 1U;
		}
	}
	fclose(fp);
}

static XLATED_NOINLINE void
xl_load_nd_table(struct xlated_ctx *ctx)
{
	FILE *fp;

	ctx->neigh6_count = 0U;
	if (!ctx->cfg.nd_path || !ctx->cfg.nd_path[0])
		return;
	fp = fopen(ctx->cfg.nd_path, "rb");
	if (!fp)
		return;
	/*
	 * Accepts both `ip -6 neigh` format:
	 *   `<ipv6> dev <if> lladdr <mac> REACHABLE|STALE|PERMANENT`
	 * and simple whitespace `<ipv6> <mac> [REACHABLE|PERMANENT]` format.
	 */
	while (fgets(ctx->line_buf, (int)sizeof(ctx->line_buf), fp) != NULL) {
		char *save = NULL;
		char *tok, *ip_s = NULL, *mac_s = NULL, *state_s = NULL;
		uint32_t ip6[4];
		uint8_t mac[6];
		bool nz = false;

		tok = strtok_r(ctx->line_buf, " \t\r\n", &save);
		if (!tok || tok[0] == '#')
			continue;
		ip_s = tok;
		while ((tok = strtok_r(NULL, " \t\r\n", &save)) != NULL) {
			if (strcmp(tok, "lladdr") == 0) {
				mac_s = strtok_r(NULL, " \t\r\n", &save);
			} else if (!mac_s && strchr(tok, ':') != NULL &&
				   strlen(tok) == 17U) {
				mac_s = tok;
			} else {
				state_s = tok;
			}
		}
		if (!ip_s || !mac_s)
			continue;
		if (state_s &&
		    (strcmp(state_s, "INCOMPLETE") == 0 ||
		     strcmp(state_s, "FAILED") == 0))
			continue;
		if (xl_parse_ipv6(ip_s, ip6) != 0 ||
		    xl_parse_mac(mac_s, mac, &nz) != 0 || !nz)
			continue;
		if (ctx->neigh6_count < NNP_XLATED_MAX_NEIGH) {
			struct xlated_neigh_v6 *n =
				&ctx->neigh6[ctx->neigh6_count++];
			memcpy(n->ip6, ip6, sizeof(n->ip6));
			memcpy(n->mac, mac, 6U);
			n->valid = 1U;
		}
	}
	fclose(fp);
}

static bool xl_resolve_v4_dmac(const struct xlated_ctx *ctx, uint32_t dip4,
			       bool is_wan_egress, uint8_t out_mac[6])
{
	uint32_t i;

	for (i = 0U; i < ctx->neigh4_count; ++i) {
		if (ctx->neigh4[i].valid && ctx->neigh4[i].ip4 == dip4) {
			memcpy(out_mac, ctx->neigh4[i].mac, 6U);
			return true;
		}
	}
	if (is_wan_egress && ctx->cfg.has_wan_gw_v4) {
		for (i = 0U; i < ctx->neigh4_count; ++i) {
			if (ctx->neigh4[i].valid &&
			    ctx->neigh4[i].ip4 == ctx->cfg.wan_gw_v4) {
				memcpy(out_mac, ctx->neigh4[i].mac, 6U);
				return true;
			}
		}
	}
	if (is_wan_egress && ctx->cfg.has_default_wan_dmac) {
		memcpy(out_mac, ctx->cfg.default_wan_dmac, 6U);
		return true;
	}
	return false;
}

static bool xl_resolve_v6_dmac(const struct xlated_ctx *ctx,
			       const uint32_t dip6[4], bool is_wan_egress,
			       uint8_t out_mac[6])
{
	uint32_t i;

	if (is_wan_egress && (ctx->cfg.wan_is_pon || ctx->cfg.wan_pppoe_push)) {
		if (ctx->cfg.has_default_wan_dmac) {
			memcpy(out_mac, ctx->cfg.default_wan_dmac, 6U);
			return true;
		}
	}
	for (i = 0U; i < ctx->neigh6_count; ++i) {
		if (ctx->neigh6[i].valid &&
		    memcmp(ctx->neigh6[i].ip6, dip6, 16U) == 0) {
			memcpy(out_mac, ctx->neigh6[i].mac, 6U);
			return true;
		}
	}
	if (is_wan_egress && ctx->cfg.has_wan_gw_v6) {
		for (i = 0U; i < ctx->neigh6_count; ++i) {
			if (ctx->neigh6[i].valid &&
			    memcmp(ctx->neigh6[i].ip6, ctx->cfg.wan_gw_v6,
				   16U) == 0) {
				memcpy(out_mac, ctx->neigh6[i].mac, 6U);
				return true;
			}
		}
	}
	if (is_wan_egress && ctx->cfg.has_default_wan_dmac) {
		memcpy(out_mac, ctx->cfg.default_wan_dmac, 6U);
		return true;
	}
	return false;
}

/* ============================================================================
 * 2. `kmod-nat46` Rule Parser (`/proc/net/nat46/control`) & RFC 7599 MAP-T Synthesis
 * ========================================================================== */
static XLATED_NOINLINE void
xl_load_nat46_rules(struct xlated_ctx *ctx)
{
	FILE *fp;

	ctx->rule_count = 0U;
	if (!ctx->cfg.nat46_ctl_path || !ctx->cfg.nat46_ctl_path[0])
		return;
	fp = fopen(ctx->cfg.nat46_ctl_path, "rb");
	if (!fp)
		return;

	while (fgets(ctx->line_buf, (int)sizeof(ctx->line_buf), fp) != NULL) {
		char *save = NULL;
		char *verb, *dev, *k, *v;
		struct xlated_nat46_rule r;

		memset(&r, 0, sizeof(r));
		r.remote_style = XLATED_STYLE_RFC6052;
		r.remote_v6_plen = 96U;
		verb = strtok_r(ctx->line_buf, " \t\r\n", &save);
		if (!verb || (strcmp(verb, "config") != 0 &&
			      strcmp(verb, "insert") != 0))
			continue;
		dev = strtok_r(NULL, " \t\r\n", &save);
		if (!dev)
			continue;
		snprintf(r.dev, sizeof(r.dev), "%s", dev);

		while ((k = strtok_r(NULL, " \t\r\n", &save)) != NULL) {
			v = strtok_r(NULL, " \t\r\n", &save);
			if (!v)
				break;
			if (strcmp(k, "local.v4") == 0) {
				(void)xl_parse_ipv4_cidr(v, &r.local_v4,
							 &r.local_v4_plen);
			} else if (strcmp(k, "local.v6") == 0) {
				(void)xl_parse_ipv6_cidr(v, r.local_v6,
							 &r.local_v6_plen);
			} else if (strcmp(k, "local.style") == 0) {
				if (strcmp(v, "MAP") == 0 ||
				    strcmp(v, "MAP-T") == 0)
					r.local_style = XLATED_STYLE_MAP;
				else if (strcmp(v, "RFC6052") == 0)
					r.local_style = XLATED_STYLE_RFC6052;
				else
					r.local_style = XLATED_STYLE_NONE;
			} else if (strcmp(k, "local.ea-len") == 0) {
				uint32_t ea = 0U;
				if (xl_parse_u32(v, &ea) == 0 && ea <= 48U)
					r.ea_len = (uint8_t)ea;
			} else if (strcmp(k, "local.psid-offset") == 0) {
				uint32_t po = 0U;
				if (xl_parse_u32(v, &po) == 0 && po <= 16U)
					r.psid_offset = (uint8_t)po;
			} else if (strcmp(k, "remote.v4") == 0) {
				(void)xl_parse_ipv4_cidr(v, &r.remote_v4,
							 &r.remote_v4_plen);
			} else if (strcmp(k, "remote.v6") == 0) {
				(void)xl_parse_ipv6_cidr(v, r.remote_v6,
							 &r.remote_v6_plen);
			} else if (strcmp(k, "remote.style") == 0) {
				if (strcmp(v, "RFC6052") == 0)
					r.remote_style = XLATED_STYLE_RFC6052;
			}
		}
		if (r.remote_v6_plen == 96U &&
		    ctx->rule_count < NNP_XLATED_MAX_RULES) {
			r.valid = true;
			ctx->rules[ctx->rule_count++] = r;
		}
	}
	fclose(fp);
}

static void xl_set_prefix_bits128(uint32_t v6[4], uint8_t bit_pos,
				  uint8_t bit_len, uint32_t val)
{
	uint8_t i;

	for (i = 0U; i < bit_len; ++i) {
		uint8_t b = (uint8_t)(bit_pos + i);
		uint32_t bit = (val >> (bit_len - 1U - i)) & 1U;
		uint8_t wi = (uint8_t)(b / 32U);
		uint8_t sh = (uint8_t)(31U - (b % 32U));

		if (wi < 4U) {
			v6[wi] = (v6[wi] & ~(1U << sh)) | (bit << sh);
		}
	}
}

/*
 * Translate a `kmod-nat46` rule + IPv4 5-tuple (`v4_sip, v4_dip, sport, dport`)
 * into local 128-bit IPv6 address & `/96` Prefix64 (supporting 464XLAT CLAT,
 * `/96` SIIT, and RFC 7599 §6 MAP-T CE with PSID port-set verification).
 */
static XLATED_NOINLINE bool
xl_match_nat46_rule(const struct xlated_nat46_rule *r,
		    uint32_t xlat_v4_sip, uint32_t v4_dip,
		    uint16_t xlat_v4_sport,
		    uint32_t out_local_v6[4], uint32_t out_p96[3])
{
	if (!r->valid)
		return false;
	if (!xl_ipv4_in_prefix(xlat_v4_sip, r->local_v4, r->local_v4_plen) ||
	    !xl_ipv4_in_prefix(v4_dip, r->remote_v4, r->remote_v4_plen))
		return false;

	out_p96[0] = r->remote_v6[0];
	out_p96[1] = r->remote_v6[1];
	out_p96[2] = r->remote_v6[2];
	memcpy(out_local_v6, r->local_v6, 16U);

	if (r->local_style == XLATED_STYLE_MAP) {
		uint8_t v4_sfx_bits = (uint8_t)(32U - r->local_v4_plen);
		uint8_t psid_len = (r->ea_len > v4_sfx_bits) ?
				   (uint8_t)(r->ea_len - v4_sfx_bits) : 0U;
		uint32_t v4_sfx = (v4_sfx_bits == 0U) ? 0U :
				  (xlat_v4_sip & ((1U << v4_sfx_bits) - 1U));
		uint16_t psid = 0U;

		if (r->local_v6_plen + r->ea_len > 64U)
			return false;
		if (psid_len > 0U) {
			uint8_t a_bits = r->psid_offset;

			if (a_bits + psid_len > 16U)
				return false;
			if (a_bits > 0U &&
			    (xlat_v4_sport >> (16U - a_bits)) == 0U)
				return false; /* RFC 7599 reserved system ports */
			psid = (uint16_t)((xlat_v4_sport >>
					   (16U - a_bits - psid_len)) &
					  ((1U << psid_len) - 1U));
		}
		if (v4_sfx_bits > 0U)
			xl_set_prefix_bits128(out_local_v6, r->local_v6_plen,
					      v4_sfx_bits, v4_sfx);
		if (psid_len > 0U)
			xl_set_prefix_bits128(
				out_local_v6,
				(uint8_t)(r->local_v6_plen + v4_sfx_bits),
				psid_len, psid);
		/* RFC 7599 §6 64-bit MAP-T Interface-ID: `0000 : IPv4(32b) : PSID(16b)` */
		out_local_v6[2] = (xlat_v4_sip >> 16) & 0x0000ffffU;
		out_local_v6[3] = ((xlat_v4_sip & 0xffffU) << 16) |
				  (uint32_t)psid;
		return true;
	}

	if (r->local_v6_plen == 96U)
		out_local_v6[3] = xlat_v4_sip;
	return true;
}

/* ============================================================================
 * 3. Session Tracking, IOCTL `0x10` Upsert/Delete & IOCTL `0x11` Keepalive Drain
 * ========================================================================== */
static int xl_find_tracked(const struct xlated_ctx *ctx,
			   uint8_t proto, uint32_t v4_sip, uint32_t v4_dip,
			   uint16_t v4_sport, uint16_t v4_dport)
{
	uint32_t i;

	for (i = 0U; i < NNP_XLATED_MAX_TRACKED; ++i) {
		const struct xlated_tracked_session *s = &ctx->sessions[i];

		if (s->occupied && s->proto == proto &&
		    s->v4_sip == v4_sip && s->v4_dip == v4_dip &&
		    s->v4_sport == v4_sport && s->v4_dport == v4_dport)
			return (int)i;
	}
	return -1;
}

static int xl_alloc_tracked(struct xlated_ctx *ctx)
{
	uint32_t i;

	for (i = 0U; i < NNP_XLATED_MAX_TRACKED; ++i) {
		if (!ctx->sessions[i].occupied)
			return (int)i;
	}
	return -1;
}

static XLATED_NOINLINE void
xl_install_or_refresh_candidate(struct xlated_ctx *ctx,
				const struct xlated_candidate *cand)
{
	struct xlated_uapi_flow_op_req *req = &ctx->req_scratch;
	int idx, rc;

	idx = xl_find_tracked(ctx, cand->proto, cand->v4_sip, cand->v4_dip,
			      cand->v4_sport, cand->v4_dport);
	if (idx >= 0) {
		ctx->sessions[idx].seen_this_tick = 1U;
		if (ctx->sessions[idx].sw_fallback ||
		    ctx->sessions[idx].hw_pair_id != 0U)
			return;
	} else {
		idx = xl_alloc_tracked(ctx);
		if (idx < 0)
			return;
		memset(&ctx->sessions[idx], 0, sizeof(ctx->sessions[idx]));
		ctx->sessions[idx].occupied = 1U;
		ctx->sessions[idx].seen_this_tick = 1U;
		ctx->sessions[idx].is_stateful_nat64 =
			cand->is_stateful_nat64 ? 1U : 0U;
		ctx->sessions[idx].proto = cand->proto;
		ctx->sessions[idx].v4_sip = cand->v4_sip;
		ctx->sessions[idx].v4_dip = cand->v4_dip;
		ctx->sessions[idx].v4_sport = cand->v4_sport;
		ctx->sessions[idx].v4_dport = cand->v4_dport;
		ctx->sessions[idx].new_v4_sip = cand->new_v4_sip;
		ctx->sessions[idx].v4_xlat_port = cand->v4_xlat_port;
		ctx->sessions[idx].last_hw_active_tick = ctx->tick_seq;
	}

	memset(req, 0, sizeof(*req));
	req->version = NNP_XLATED_UAPI_VERSION;
	req->op = NNP_XLATED_OP_UPSERT_PAIR;
	req->flags = (cand->is_stateful_nat64 ?
		      NNP_XLATED_F_STATEFUL_NAT64 : 0U) |
		     (ctx->cfg.clear_df_le1280 ?
		      NNP_XLATED_F_CLEAR_DF_LE1280 : 0U);
	req->proto = cand->proto;
	req->tm_qid3 = ctx->cfg.tm_qid3;
	if (cand->is_stateful_nat64) {
		/* RFC 6146 NAT64: IPv6 client on LAN -> IPv4 server on WAN */
		req->v4_in_port6 = ctx->cfg.wan_port6;
		req->v6_in_port6 = ctx->cfg.lan_port6;
		req->v4_ingress_vid12 = ctx->cfg.wan_pppoe_push ? 0U : ctx->cfg.wan_vid12;
		req->v6_ingress_vid12 = ctx->cfg.lan_vid12;
	} else {
		/* NAT46 / 464XLAT / SIIT / MAP-T: IPv4 client on LAN -> IPv6 WAN */
		req->v4_in_port6 = ctx->cfg.lan_port6;
		req->v6_in_port6 = ctx->cfg.wan_port6;
		req->v4_ingress_vid12 = ctx->cfg.lan_vid12;
		req->v6_ingress_vid12 = ctx->cfg.wan_pppoe_push ? 0U : ctx->cfg.wan_vid12;
	}
	req->v4_sport = cand->v4_sport;
	req->v4_dport = cand->v4_dport;
	req->v4_xlat_port = cand->v4_xlat_port;
	req->ip_id_seed16 = ctx->cfg.ip_id_seed16;
	req->v4_sip = cand->v4_sip;
	req->v4_dip = cand->v4_dip;
	req->new_v4_sip = cand->new_v4_sip;
	req->new_v4_dip = cand->new_v4_dip;
	req->v6_sport = cand->v6_sport;
	req->v6_dport = cand->v6_dport;
	req->v6_xlat_port = cand->v6_xlat_port;
	memcpy(req->local_v6, cand->local_v6, sizeof(req->local_v6));
	memcpy(req->prefix96, cand->prefix96, sizeof(req->prefix96));
	memcpy(req->v6_orig_sip, cand->v6_orig_sip, sizeof(req->v6_orig_sip));
	memcpy(req->v6_orig_dip, cand->v6_orig_dip, sizeof(req->v6_orig_dip));

	/* `FG-NAT46-02`: Cross-AF NextHops always set `rewrite_mac=1` & `vlan_op in {1,2}` */
	if (cand->is_stateful_nat64) {
		req->nh_v6_egress.dst_port6 = ctx->cfg.lan_port6;
		req->nh_v6_egress.rewrite_mac = 1U;
		req->nh_v6_egress.vlan_op = (ctx->cfg.lan_vid12 != 0U) ? 1U : 2U;
		req->nh_v6_egress.outer_tci = ctx->cfg.lan_vid12;
		memcpy(req->nh_v6_egress.dmac, cand->dmac_v6_egress, 6U);
		memcpy(req->nh_v6_egress.smac, ctx->cfg.lan_smac, 6U);

		req->nh_v4_egress.dst_port6 = ctx->cfg.wan_port6;
		req->nh_v4_egress.rewrite_mac = 1U;
		req->nh_v4_egress.vlan_op = (ctx->cfg.wan_vid12 != 0U) ? 1U : 2U;
		req->nh_v4_egress.outer_tci = ctx->cfg.wan_vid12;
		req->nh_v4_egress.pppoe_push = ctx->cfg.wan_pppoe_push ? 1U : 0U;
		req->nh_v4_egress.pppoe_sid = ctx->cfg.wan_pppoe_sid;
		req->nh_v4_egress.pon_uplink = ctx->cfg.wan_is_pon ? 1U : 0U;
		req->nh_v4_egress.pon_gem_id = ctx->cfg.wan_pon_gem_id;
		req->nh_v4_egress.pon_qid9 = ctx->cfg.wan_pon_qid9;
		memcpy(req->nh_v4_egress.dmac, cand->dmac_v4_egress, 6U);
		memcpy(req->nh_v4_egress.smac, ctx->cfg.wan_smac, 6U);
	} else {
		req->nh_v6_egress.dst_port6 = ctx->cfg.wan_port6;
		req->nh_v6_egress.rewrite_mac = 1U;
		req->nh_v6_egress.vlan_op = (ctx->cfg.wan_vid12 != 0U) ? 1U : 2U;
		req->nh_v6_egress.outer_tci = ctx->cfg.wan_vid12;
		req->nh_v6_egress.pppoe_push = ctx->cfg.wan_pppoe_push ? 1U : 0U;
		req->nh_v6_egress.pppoe_sid = ctx->cfg.wan_pppoe_sid;
		req->nh_v6_egress.pon_uplink = ctx->cfg.wan_is_pon ? 1U : 0U;
		req->nh_v6_egress.pon_gem_id = ctx->cfg.wan_pon_gem_id;
		req->nh_v6_egress.pon_qid9 = ctx->cfg.wan_pon_qid9;
		memcpy(req->nh_v6_egress.dmac, cand->dmac_v6_egress, 6U);
		memcpy(req->nh_v6_egress.smac, ctx->cfg.wan_smac, 6U);

		req->nh_v4_egress.dst_port6 = ctx->cfg.lan_port6;
		req->nh_v4_egress.rewrite_mac = 1U;
		req->nh_v4_egress.vlan_op = (ctx->cfg.lan_vid12 != 0U) ? 1U : 2U;
		req->nh_v4_egress.outer_tci = ctx->cfg.lan_vid12;
		memcpy(req->nh_v4_egress.dmac, cand->dmac_v4_egress, 6U);
		memcpy(req->nh_v4_egress.smac, ctx->cfg.lan_smac, 6U);
	}

	rc = ctx->flow_op(ctx->backend_ctx, req);
	if (rc == 0) {
		ctx->sessions[idx].hw_pair_id = req->out_pair_id;
		ctx->sessions[idx].p96_mode2 = req->out_p96_mode2;
		ctx->stat_upserts_ok++;
	} else if (rc == -EOPNOTSUPP) {
		/* D3 out-of-envelope prefix -> clean software fallback (`0` retry storm) */
		ctx->sessions[idx].sw_fallback = 1U;
		ctx->stat_eopnotsupp_fallback++;
	} else if (rc == -ENOSPC) {
		ctx->sessions[idx].sw_fallback = 1U;
		ctx->stat_enospc_fallback++;
	}
}

/* ============================================================================
 * 4. `/proc/net/nf_conntrack` (`kmod-nat46`) & `Jool` CSV Session Scanners
 * ========================================================================== */
static XLATED_NOINLINE void
xl_scan_nf_conntrack(struct xlated_ctx *ctx)
{
	FILE *fp;

	if (ctx->rule_count == 0U || !ctx->cfg.conntrack_path ||
	    !ctx->cfg.conntrack_path[0])
		return;
	fp = fopen(ctx->cfg.conntrack_path, "rb");
	if (!fp)
		return;

	while (fgets(ctx->line_buf, (int)sizeof(ctx->line_buf), fp) != NULL) {
		char *save = NULL, *tok;
		uint8_t proto = 0U;
		bool is_estab = false, is_assured = false;
		uint32_t sip[2] = { 0U, 0U }, dip[2] = { 0U, 0U };
		uint32_t sp[2] = { 0U, 0U }, dp[2] = { 0U, 0U };
		unsigned int s_cnt = 0U, d_cnt = 0U, sp_cnt = 0U, dp_cnt = 0U;
		uint32_t ri;

		tok = strtok_r(ctx->line_buf, " \t\r\n", &save);
		if (!tok || strcmp(tok, "ipv4") != 0)
			continue;
		while ((tok = strtok_r(NULL, " \t\r\n", &save)) != NULL) {
			if (strcmp(tok, "tcp") == 0)
				proto = 6U;
			else if (strcmp(tok, "udp") == 0)
				proto = 17U;
			else if (strcmp(tok, "ESTABLISHED") == 0)
				is_estab = true;
			else if (strcmp(tok, "[ASSURED]") == 0)
				is_assured = true;
			else if (strncmp(tok, "src=", 4U) == 0 && s_cnt < 2U)
				(void)xl_parse_ipv4(tok + 4U, &sip[s_cnt++]);
			else if (strncmp(tok, "dst=", 4U) == 0 && d_cnt < 2U)
				(void)xl_parse_ipv4(tok + 4U, &dip[d_cnt++]);
			else if (strncmp(tok, "sport=", 6U) == 0 && sp_cnt < 2U)
				(void)xl_parse_u32(tok + 6U, &sp[sp_cnt++]);
			else if (strncmp(tok, "dport=", 6U) == 0 && dp_cnt < 2U)
				(void)xl_parse_u32(tok + 6U, &dp[dp_cnt++]);
		}
		if ((proto != 6U && proto != 17U) || s_cnt < 2U || d_cnt < 2U ||
		    sp_cnt < 2U || dp_cnt < 2U)
			continue;
		/* `FG-134`: TCP requires ESTABLISHED; UDP requires [ASSURED] */
		if ((proto == 6U && !is_estab) ||
		    (proto == 17U && !is_assured)) {
			ctx->stat_State_skipped++;
			continue;
		}

		/*
		 * Support both un-SNATted CLAT (`dip[1] == sip[0]`) and
		 * post-SNAT MAP-T CE (`dip[1]` is the public CE IPv4 + `dp[1]` is the PSID port!).
		 */
		for (ri = 0U; ri < ctx->rule_count; ++ri) {
			struct xlated_candidate *c = &ctx->cand_scratch;
			uint32_t eff_v4_sip = dip[1];
			uint16_t eff_v4_sp = (uint16_t)dp[1];
			uint32_t rem_v6[4];

			memset(c, 0, sizeof(*c));
			if (!xl_match_nat46_rule(&ctx->rules[ri], eff_v4_sip,
						 dip[0], eff_v4_sp,
						 c->local_v6, c->prefix96))
				continue;
			rem_v6[0] = c->prefix96[0];
			rem_v6[1] = c->prefix96[1];
			rem_v6[2] = c->prefix96[2];
			rem_v6[3] = dip[0];
			if (!xl_resolve_v4_dmac(ctx, sip[0], false, c->dmac_v4_egress) ||
			    !xl_resolve_v6_dmac(ctx, rem_v6, true, c->dmac_v6_egress)) {
				ctx->stat_neigh_pending++;
				break;
			}
			/*
			 * NAT46/464XLAT/SIIT/MAP-T: `is_stateful_nat64 = false`.
			 * If MAP-T CE SNAT rewrites the L4 source port (`eff_v4_sp != sp[0]`),
			 * `v4_xlat_port`/`v6_xlat_port` trigger `W0_XLATE_NAT46_NAPT` (`bit 6`).
			 */
			c->is_stateful_nat64 = false;
			c->proto = proto;
			c->v4_sip = sip[0];
			c->v4_dip = dip[0];
			c->v4_sport = (uint16_t)sp[0];
			c->v4_dport = (uint16_t)dp[0];
			c->v4_xlat_port = (eff_v4_sp != (uint16_t)sp[0]) ? eff_v4_sp : 0U;
			c->v6_sport = (uint16_t)sp[1];
			c->v6_dport = eff_v4_sp;
			c->v6_xlat_port = (eff_v4_sp != (uint16_t)sp[0]) ? (uint16_t)sp[0] : 0U;
			c->new_v4_sip = sip[1];
			c->new_v4_dip = sip[0];
			memcpy(c->v6_orig_sip, rem_v6, 16U);
			memcpy(c->v6_orig_dip, c->local_v6, 16U);
			xl_install_or_refresh_candidate(ctx, c);
			break;
		}
	}
	fclose(fp);
}

static int xl_split_addr_port(const char *ap, char *addr_out, size_t addr_cap,
			      uint16_t *port_out)
{
	const char *sep = strrchr(ap, '#');
	uint32_t pv = 0U;
	size_t n;

	if (!sep)
		return -EINVAL;
	n = (size_t)(sep - ap);
	if (n == 0U || n >= addr_cap || xl_parse_u32(sep + 1, &pv) != 0 ||
	    pv == 0U || pv > 65535U)
		return -EINVAL;
	memcpy(addr_out, ap, n);
	addr_out[n] = '\0';
	*port_out = (uint16_t)pv;
	return 0;
}

/*
 * Parse `Jool` (`RFC 6146`) stateful NAT64 session CSV:
 *   `TCP,<v6_remote>#<v6_sport>,<v6_local_p96_v4>#<v6_dport>,<v4_pool_local>#<bib_port>,<v4_remote>#<v4_dport>[,<exp_ms>]`
 * In Jool NAT64:
 *   - IPv6 client (`v6_remote`, on LAN/CLAT side or IPv6 network) talks to `Prefix64||v4_remote`:
 *     - `6->4` leg (`SDT 9`): `v6_remote:v6_sport -> (Prefix64||v4_remote):v6_dport`
 *       translates to `v4_pool_local:bib_port -> v4_remote:v4_dport`? Wait:
 *       Notice `ABI 2.4` `SDT 10` (`4->6`) & `SDT 9` (`6->4`) pair geometry:
 *       - `4->6` leg (`SDT 10`): `v4_sip:v4_sport -> v4_dip:v4_dport` translates to
 *         `src_v6 = local_v6`, `sport = xlat_port`, `dst_v6 = Prefix96 || v4_dip`, `dport = v4_dport`!
 *       - `6->4` leg (`SDT 9`): `orig_sip6:v6_sport -> orig_dip6:v6_dport` translates to
 *         `new_v4_sip`, `sport = v6_sport`, `new_v4_dip`, `dport = v6_xlat_port`!
 *       Both `4->6` stateful NAT64 (IPv4 client -> IPv6 server via pool64 + BIB port, or IPv4 server
 *       replying to IPv6 client via `Prefix64` + BIB port!) fit this exact symmetric pair contract!
 */
static XLATED_NOINLINE void
xl_scan_jool_csv(struct xlated_ctx *ctx)
{
	FILE *fp;

	if (!ctx->cfg.jool_csv_path || !ctx->cfg.jool_csv_path[0])
		return;
	fp = fopen(ctx->cfg.jool_csv_path, "rb");
	if (!fp)
		return;

	while (fgets(ctx->line_buf, (int)sizeof(ctx->line_buf), fp) != NULL) {
		char *save = NULL;
		char *t[10];
		struct xlated_candidate *c = &ctx->cand_scratch;
		uint8_t proto = 0U;
		uint16_t v6_rem_p = 0U, v6_loc_p = 0U, v4_loc_p = 0U, v4_rem_p = 0U;
		uint32_t v6_rem[4], v6_loc[4], v4_loc = 0U, v4_rem = 0U;
		uint32_t tc = 0U, ptmp = 0U;

		if (ctx->line_buf[0] == '#' || ctx->line_buf[0] == '\n' ||
		    ctx->line_buf[0] == '\r')
			continue;
		while (tc < 10U) {
			t[tc] = strtok_r((tc == 0U) ? ctx->line_buf : NULL,
					 ",\r\n", &save);
			if (!t[tc])
				break;
			tc++;
		}
		if (tc < 5U)
			continue;
		if (strcmp(t[0], "TCP") == 0 || strcmp(t[0], "tcp") == 0 ||
		    strcmp(t[0], "6") == 0)
			proto = 6U;
		else if (strcmp(t[0], "UDP") == 0 || strcmp(t[0], "udp") == 0 ||
			 strcmp(t[0], "17") == 0)
			proto = 17U;
		else
			continue;

		if (tc >= 9U && strchr(t[1], '#') == NULL) {
			/*
			 * Jool 4.1.15 `session display --csv` 10-column format:
			 * Protocol,IPv6 Rem,Port,IPv6 Loc,Port,IPv4 Loc,Port,IPv4 Rem,Port,Exp
			 */
			if (xl_parse_ipv6(t[1], v6_rem) != 0 ||
			    xl_parse_u32(t[2], &ptmp) != 0 || ptmp == 0U || ptmp > 65535U)
				continue;
			v6_rem_p = (uint16_t)ptmp;
			if (xl_parse_ipv6(t[3], v6_loc) != 0 ||
			    xl_parse_u32(t[4], &ptmp) != 0 || ptmp == 0U || ptmp > 65535U)
				continue;
			v6_loc_p = (uint16_t)ptmp;
			if (xl_parse_ipv4(t[5], &v4_loc) != 0 ||
			    xl_parse_u32(t[6], &ptmp) != 0 || ptmp == 0U || ptmp > 65535U)
				continue;
			v4_loc_p = (uint16_t)ptmp;
			if (xl_parse_ipv4(t[7], &v4_rem) != 0 ||
			    xl_parse_u32(t[8], &ptmp) != 0 || ptmp == 0U || ptmp > 65535U)
				continue;
			v4_rem_p = (uint16_t)ptmp;
		} else {
			/* Legacy 5-column `#` format: proto,v6_rem#p,v6_loc#p,v4_loc#p,v4_rem#p */
			if (xl_split_addr_port(t[1], ctx->tok_buf, 128U, &v6_rem_p) != 0 ||
			    xl_parse_ipv6(ctx->tok_buf, v6_rem) != 0)
				continue;
			if (xl_split_addr_port(t[2], ctx->tok_buf, 128U, &v6_loc_p) != 0 ||
			    xl_parse_ipv6(ctx->tok_buf, v6_loc) != 0)
				continue;
			if (xl_split_addr_port(t[3], ctx->tok_buf, 128U, &v4_loc_p) != 0 ||
			    xl_parse_ipv4(ctx->tok_buf, &v4_loc) != 0)
				continue;
			if (xl_split_addr_port(t[4], ctx->tok_buf, 128U, &v4_rem_p) != 0 ||
			    xl_parse_ipv4(ctx->tok_buf, &v4_rem) != 0)
				continue;
		}

		memset(c, 0, sizeof(*c));
		c->is_stateful_nat64 = true;
		c->proto = proto;
		/*
		 * True RFC 6146 Stateful NAT64 (`Jool`, IPv6 LAN <-> IPv4 WAN):
		 *  - `SDT 9` (`6->4`, LAN IPv6 client -> WAN IPv4 server):
		 *      `v6_rem:v6_rem_p -> v6_loc:v6_loc_p` => `v4_loc:v4_loc_p -> v4_rem:v4_rem_p`
		 *      (rewrites `sport: v6_rem_p -> v4_loc_p` BIB port)
		 *  - `SDT 10` (`4->6`, WAN IPv4 server -> LAN IPv6 client):
		 *      `v4_rem:v4_rem_p -> v4_loc:v4_loc_p` => `(Prefix96||v4_rem):v4_rem_p -> v6_rem:v6_rem_p`
		 *      (rewrites `dport: v4_loc_p -> v6_rem_p`)
		 */
		c->v4_sip = v4_rem;
		c->v4_sport = v4_rem_p;
		c->v4_dip = v4_loc;
		c->v4_dport = v4_loc_p;
		c->v4_xlat_port = v6_rem_p;
		memcpy(c->local_v6, v6_rem, 16U);
		c->prefix96[0] = v6_loc[0];
		c->prefix96[1] = v6_loc[1];
		c->prefix96[2] = v6_loc[2];
		memcpy(c->v6_orig_sip, v6_rem, 16U);
		memcpy(c->v6_orig_dip, v6_loc, 16U);
		c->v6_sport = v6_rem_p;
		c->v6_dport = v6_loc_p;
		c->v6_xlat_port = v4_loc_p;
		c->new_v4_sip = v4_loc;
		c->new_v4_dip = v4_rem;

		if (!xl_resolve_v4_dmac(ctx, v4_rem, true, c->dmac_v4_egress) ||
		    !xl_resolve_v6_dmac(ctx, v6_rem, false, c->dmac_v6_egress)) {
			ctx->stat_neigh_pending++;
			continue;
		}
		xl_install_or_refresh_candidate(ctx, c);
	}
	fclose(fp);
}

/*
 * Drain hardware `SMMU0` `keepalive_bitmap` via IOCTL `0x11` (`drain_keepalive_bitmap = 1`)
 * and evict any tracked pair that disappeared or left `ESTABLISHED` in software!
 */
static XLATED_NOINLINE void
xl_reconcile_and_drain_keepalives(struct xlated_ctx *ctx)
{
	struct xlated_uapi_stats_req *st = &ctx->stats_scratch;
	struct xlated_uapi_flow_op_req *req = &ctx->req_scratch;
	FILE *ka_fp = NULL;
	uint32_t i;

	memset(st, 0, sizeof(*st));
	st->version = NNP_XLATED_UAPI_VERSION;
	st->drain_keepalive_bitmap = 1U;
	if (ctx->stats_op(ctx->backend_ctx, st) == 0) {
		if (ctx->cfg.keepalive_log_path &&
		    ctx->cfg.keepalive_log_path[0])
			ka_fp = fopen(ctx->cfg.keepalive_log_path, "ab");

		for (i = 0U; i < NNP_XLATED_MAX_TRACKED; ++i) {
			struct xlated_tracked_session *s = &ctx->sessions[i];
			uint16_t pid = s->hw_pair_id;

			if (!s->occupied || pid == 0U || pid > 512U)
				continue;
			if ((st->keepalive_bitmap[(pid - 1U) / 32U] &
			     (1U << ((pid - 1U) % 32U))) != 0U) {
				s->last_hw_active_tick = ctx->tick_seq;
				s->hw_keepalive_refreshes++;
				ctx->stat_keepalive_refreshes++;
				if (ka_fp)
					fprintf(ka_fp,
						"tick=%u pair_id=%u proto=%u v4=%08x:%u->%08x:%u refreshes=%u\n",
						ctx->tick_seq, pid, s->proto,
						s->v4_sip, s->v4_sport,
						s->v4_dip, s->v4_dport,
						s->hw_keepalive_refreshes);
			}
		}
		if (ka_fp)
			fclose(ka_fp);
	}

	/* Evict flows no longer in ESTABLISHED/ASSURED software tables (`FG-134`) */
	for (i = 0U; i < NNP_XLATED_MAX_TRACKED; ++i) {
		struct xlated_tracked_session *s = &ctx->sessions[i];

		if (!s->occupied || s->seen_this_tick)
			continue;
		if (s->hw_pair_id != 0U) {
			memset(req, 0, sizeof(*req));
			req->version = NNP_XLATED_UAPI_VERSION;
			req->op = NNP_XLATED_OP_DEL_PAIR;
			req->pair_id = s->hw_pair_id;
			if (ctx->flow_op(ctx->backend_ctx, req) == 0)
				ctx->stat_deletes_ok++;
		}
		memset(s, 0, sizeof(*s));
	}
}

static XLATED_NOINLINE void
xl_run_one_sync_tick(struct xlated_ctx *ctx)
{
	uint32_t i;

	ctx->tick_seq++;
	for (i = 0U; i < NNP_XLATED_MAX_TRACKED; ++i)
		ctx->sessions[i].seen_this_tick = 0U;

	xl_load_arp_table(ctx);
	xl_load_nd_table(ctx);
	xl_load_nat46_rules(ctx);
	xl_scan_nf_conntrack(ctx);
	xl_scan_jool_csv(ctx);
	xl_reconcile_and_drain_keepalives(ctx);
}

/* ============================================================================
 * 5. Real Linux `/dev/nnp` IOCTL `0x10` / `0x11` Backend
 * ========================================================================== */
struct xlated_kern_backend {
	int fd;
};

static int xl_kern_flow_op(void *bctx, struct xlated_uapi_flow_op_req *req)
{
#ifdef __linux__
	struct xlated_kern_backend *kb = (struct xlated_kern_backend *)bctx;
	unsigned long cmd = (3UL << 30) |
		((unsigned long)sizeof(*req) << 16) |
		((unsigned long)NNP_XLATED_IOC_MAGIC << 8) | 0x10UL;

	if (!kb || kb->fd < 0)
		return -ENODEV;
	if (ioctl(kb->fd, cmd, req) < 0)
		return -errno;
	return 0;
#else
	(void)bctx;
	(void)req;
	return -ENOTSUP;
#endif
}

static int xl_kern_stats_op(void *bctx, struct xlated_uapi_stats_req *req)
{
#ifdef __linux__
	struct xlated_kern_backend *kb = (struct xlated_kern_backend *)bctx;
	unsigned long cmd = (3UL << 30) |
		((unsigned long)sizeof(*req) << 16) |
		((unsigned long)NNP_XLATED_IOC_MAGIC << 8) | 0x11UL;

	if (!kb || kb->fd < 0)
		return -ENODEV;
	if (ioctl(kb->fd, cmd, req) < 0)
		return -errno;
	return 0;
#else
	(void)bctx;
	(void)req;
	return -ENOTSUP;
#endif
}

/* ============================================================================
 * 6. In-Process Silicon-Exact `--selftest` Counter-Proof Twin (`ST-01..ST-07`)
 * ========================================================================== */
struct xlated_mock_hw {
	struct nnp_driver drv;
	struct nnp_xlate_mgr mgr;
	uint8_t age_bits[5120];
};

static void xl_put_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static void xl_put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
	p[2] = (uint8_t)((v >> 16) & 0xffU);
	p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void xl_put_le64(uint8_t *p, uint64_t v)
{
	xl_put_le32(p, (uint32_t)(v & 0xffffffffULL));
	xl_put_le32(p + 4U, (uint32_t)(v >> 32));
}

static uint64_t xl_encode_cbr13_gate(uint16_t feat_bit, uint16_t bypass_pc)
{
	uint64_t t_hi = ((uint64_t)bypass_pc >> 6) & 0x7fULL;
	uint64_t t_lo = (uint64_t)bypass_pc & 0x3fULL;
	uint64_t lsb = (uint64_t)(20U + feat_bit) & 0x1fULL;

	return (0x0290ULL << 48) | (t_hi << 41) | (28ULL << 35) |
	       (lsb << 30) | (t_lo << 13);
}

static XLATED_NOINLINE uint8_t *
xl_build_abi24_selftest_fw(uint16_t chip_id, size_t *out_len)
{
	bool is_132 = (chip_id == NNP_CHIP_ZX279132);
	uint16_t max_pc = is_132 ? NNP_ZX279132_MAX_PC :
				   NNP_ZX279133_MAX_PC;
	size_t part_a = (size_t)max_pc * 8U;
	size_t part_b = is_132 ? NNP_PART_B_BYTES_ZX279132 :
				 NNP_PART_B_BYTES_ZX279133;
	size_t tlv1_len = 4U + (size_t)NNP_CANONICAL_TABLE_COUNT * 32U;
	size_t tlv1_aln = (tlv1_len + 7U) & ~(size_t)7U;
	size_t tlv4_len = 32U;
	size_t tlv5_len = 11U * 8U;
	size_t tlv_bytes = (8U + tlv1_aln) + (8U + tlv4_len) + (8U + tlv5_len);
	uint8_t *buf, *spa, *mf, *tail_le;
	uint8_t sha_ab[32], sha_tlv[32];
	size_t off;
	uint32_t i;
	uint64_t k;

	buf = (uint8_t *)calloc(1U, part_a + part_b + 128U + tlv_bytes);
	if (!buf)
		return NULL;

	for (i = 0U; i < (uint32_t)(max_pc - 80U); ++i)
		xl_put_le64(buf + (size_t)i * 8U, NNP_PPU_INST_IDLE_WORD);
	for (i = 1U; i <= 11U; ++i) {
		uint16_t g_pc = (uint16_t)(8U + (i - 1U) * 4U);

		xl_put_le64(buf + (size_t)g_pc * 8U,
			    xl_encode_cbr13_gate((uint16_t)i,
						 (uint16_t)(g_pc + 2U)));
	}
	xl_put_le64(buf + (size_t)(max_pc - 180U) * 8U, 0x0088000000000000ULL);
	xl_put_le64(buf + (size_t)(max_pc - 172U) * 8U, 0x0088000000000000ULL);
	tail_le = buf + (size_t)(max_pc - 80U) * 8U;
	for (k = 0ULL; k < 32ULL; ++k)
		xl_put_le64(tail_le + k * 8U,
			    0x0098000018000007ULL + (k << 44) + (k << 20));
	for (k = 0ULL; k < 32ULL; ++k)
		xl_put_le64(tail_le + (32ULL + k) * 8U,
			    0x02fa000800000007ULL + (k << 44) + (k << 36));
	xl_put_le64(tail_le + 64U * 8U, 0x0094000000000001ULL);
	xl_put_le64(tail_le + 65U * 8U, 0x0088000000000000ULL);
	for (k = 0ULL; k < 14ULL; ++k)
		xl_put_le64(tail_le + (66ULL + k) * 8U,
			    NNP_PPU_INST_IDLE_WORD + (k << 5));

	spa = buf + part_a;
	for (i = 0U; i < 64U; ++i)
		xl_put_le32(spa + (size_t)i * 8U, NNP_SPA_TAG_DUP);
	for (i = 0U; i < 64U; ++i) {
		xl_put_le32(spa + 512U + (size_t)i * 8U,
			    NNP_SPA_TAG_PORT_FLOW);
		xl_put_le32(spa + 512U + (size_t)i * 8U + 4U,
			    is_132 ? (i << 21) : (i << 26));
	}
	if (!is_132) {
		for (i = 0U; i < 512U; ++i)
			xl_put_le32(spa + 1024U + (size_t)i * 8U,
				    NNP_SPA_TAG_PKT_TYPE);
		xl_put_le32(spa + 5120U, NNP_SPA_TAG_SKIP);
		xl_put_le32(spa + 5144U, NNP_SPA_TAG_VERSION);
		xl_put_le32(spa + 5148U, 2U);
	} else {
		xl_put_le32(spa + 1024U, NNP_SPA_TAG_SKIP);
		xl_put_le32(spa + 1048U, NNP_SPA_TAG_VERSION);
		xl_put_le32(spa + 1052U, 2U);
	}

	mf = buf + part_a + part_b;
	off = 128U;
	xl_put_le16(mf + off + 0U, NNP_TLV_LOGICAL_TABLES);
	xl_put_le16(mf + off + 2U, NNP_TLV_FLAG_CRITICAL);
	xl_put_le32(mf + off + 4U, (uint32_t)tlv1_len);
	xl_put_le16(mf + off + 8U, NNP_CANONICAL_TABLE_COUNT);
	xl_put_le16(mf + off + 10U, 0U);
	off += 12U;
	for (i = 0U; i < NNP_CANONICAL_TABLE_COUNT; ++i) {
		const struct nnp_abi_table_spec *s =
			&NNP_CANONICAL_TABLES[i];

		xl_put_le16(mf + off + 0x00U, s->logical_table_id);
		mf[off + 0x02U] = s->hw_sdt_no;
		mf[off + 0x03U] = s->storage_type;
		mf[off + 0x04U] = s->key_bytes;
		mf[off + 0x05U] = s->row_bytes;
		mf[off + 0x06U] = s->zcam_tid5;
		mf[off + 0x07U] = is_132 ?
			s->zcam_cell_mask5_132 : s->zcam_cell_mask5_133;
		xl_put_le32(mf + off + 0x08U,
			    is_132 ? s->base_or_cap_132 : s->base_or_cap_133);
		xl_put_le32(mf + off + 0x0cU, s->depth_entries);
		xl_put_le64(mf + off + 0x10U, s->c11_abi_hash64);
		off += 32U;
	}
	off += (tlv1_aln - tlv1_len);

	xl_put_le16(mf + off + 0U, NNP_TLV_BUILD_PROVENANCE);
	xl_put_le16(mf + off + 2U, 0U);
	xl_put_le32(mf + off + 4U, (uint32_t)tlv4_len);
	memcpy(mf + off + 8U, NNP_C11_ABI_HEADER_SHA256, 32U);
	off += 8U + tlv4_len;

	xl_put_le16(mf + off + 0U, NNP_TLV_FEATURE_GATE_PCS);
	xl_put_le16(mf + off + 2U, 0U);
	xl_put_le32(mf + off + 4U, (uint32_t)tlv5_len);
	off += 8U;
	for (i = 1U; i <= 11U; ++i) {
		uint16_t g_pc = (uint16_t)(8U + (i - 1U) * 4U);

		xl_put_le16(mf + off + 0U, (uint16_t)i);
		xl_put_le16(mf + off + 2U, g_pc);
		xl_put_le16(mf + off + 4U, (uint16_t)(g_pc + 2U));
		xl_put_le16(mf + off + 6U, 2U);
		off += 8U;
	}

	xl_put_le32(mf + 0x00U, NNP_MANIFEST_MAGIC_LE);
	xl_put_le16(mf + 0x04U, NNP_ABI_MAJOR);
	xl_put_le16(mf + 0x06U, NNP_ABI_MINOR);
	xl_put_le16(mf + 0x08U, chip_id);
	xl_put_le16(mf + 0x0aU, max_pc);
	xl_put_le16(mf + 0x0cU, 420U);
	xl_put_le16(mf + 0x0eU, (uint16_t)(max_pc - 160U));
	xl_put_le16(mf + 0x10U, (uint16_t)(max_pc - 80U));
	xl_put_le16(mf + 0x12U, NNP_PON_TOP_RESERVED_SLOTS);
	mf[0x16U] = 1U;
	mf[0x17U] = 2U;
	xl_put_le32(mf + 0x18U, 20480U);
	xl_put_le32(mf + 0x1cU, 64U);
	xl_put_le32(mf + 0x20U, NNP_FEAT_ALL_12_MASK);
	xl_put_le32(mf + 0x24U, NNP_FEAT_ALL_12_MASK);
	xl_put_le16(mf + 0x28U, NNP_CANONICAL_TABLE_COUNT);
	xl_put_le16(mf + 0x2aU, 3U);
	xl_put_le32(mf + 0x2cU, 238U);
	xl_put_le32(mf + 0x30U, (uint32_t)tlv_bytes);
	xl_put_le16(mf + 0x34U, NNP_MF_FLAG_HAS_PON |
				NNP_MF_FLAG_NO_SPA15_CSUM);

	nnp_sha256(buf, part_a + part_b, sha_ab);
	nnp_sha256(mf + 128U, tlv_bytes, sha_tlv);
	memcpy(mf + 0x40U, sha_ab, 32U);
	memcpy(mf + 0x60U, sha_tlv, 32U);
	xl_put_le32(mf + 0x38U, nnp_crc32_ieee(mf, 128U));
	*out_len = part_a + part_b + 128U + tlv_bytes;
	return buf;
}

static int xl_mock_age_cb(void *actx, uint32_t age_idx, bool *out_used)
{
	struct xlated_mock_hw *m = (struct xlated_mock_hw *)actx;

	if (age_idx >= 5120U)
		return -ERANGE;
	*out_used = (m->age_bits[age_idx] != 0U);
	m->age_bits[age_idx] = 0U;
	return 0;
}

static void xl_uapi_to_nh_spec(const struct xlated_uapi_nh *u,
			       struct nnp_nh_spec *nh)
{
	memset(nh, 0, sizeof(*nh));
	nh->dst_port6 = u->dst_port6;
	nh->rewrite_mac = u->rewrite_mac;
	nh->vlan_op = u->vlan_op;
	nh->pppoe_push = u->pppoe_push;
	nh->outer_tci = u->outer_tci;
	nh->inner_tci = u->inner_tci;
	nh->pppoe_sid = u->pppoe_sid;
	nh->pon_uplink = u->pon_uplink;
	nh->pon_gem_id = u->pon_gem_id;
	nh->pon_qid9 = u->pon_qid9;
	memcpy(nh->dmac, u->dmac, 6U);
	memcpy(nh->smac, u->smac, 6U);
}

static XLATED_NOINLINE int
xl_mock_flow_op(void *bctx, struct xlated_uapi_flow_op_req *req)
{
	struct xlated_mock_hw *m = (struct xlated_mock_hw *)bctx;

	if (req->op == NNP_XLATED_OP_UPSERT_PAIR) {
		struct nnp_xlate_pair_spec *ps =
			(struct nnp_xlate_pair_spec *)calloc(1U, sizeof(*ps));
		uint16_t pid = 0U;
		uint8_t mode = 0U;
		int rc;

		if (!ps)
			return -ENOMEM;
		ps->is_stateful_nat64 = !!(req->flags & NNP_XLATED_F_STATEFUL_NAT64);
		ps->clear_df_le1280 = !!(req->flags & NNP_XLATED_F_CLEAR_DF_LE1280);
		ps->proto = req->proto;
		ps->v4_in_port6 = req->v4_in_port6;
		ps->v6_in_port6 = req->v6_in_port6;
		ps->tm_qid3 = req->tm_qid3;
		ps->v4_ingress_vid12 = req->v4_ingress_vid12;
		ps->v6_ingress_vid12 = req->v6_ingress_vid12;
		ps->v4_sport = req->v4_sport;
		ps->v4_dport = req->v4_dport;
		ps->v4_xlat_port = req->v4_xlat_port;
		ps->ip_id_seed16 = req->ip_id_seed16;
		ps->v4_sip = req->v4_sip;
		ps->v4_dip = req->v4_dip;
		memcpy(ps->local_v6, req->local_v6, sizeof(ps->local_v6));
		memcpy(ps->prefix96, req->prefix96, sizeof(ps->prefix96));
		memcpy(ps->v6_sip, req->v6_orig_sip, sizeof(ps->v6_sip));
		memcpy(ps->v6_dip, req->v6_orig_dip, sizeof(ps->v6_dip));
		ps->v6_sport = req->v6_sport;
		ps->v6_dport = req->v6_dport;
		ps->v6_xlat_port = req->v6_xlat_port;
		ps->new_v4_sip = req->new_v4_sip;
		ps->new_v4_dip = req->new_v4_dip;
		xl_uapi_to_nh_spec(&req->nh_v6_egress, &ps->nh_v6_egress);
		xl_uapi_to_nh_spec(&req->nh_v4_egress, &ps->nh_v4_egress);

		rc = nnp_xlate_upsert_pair(&m->drv, &m->mgr, ps, &pid, &mode);
		req->out_pair_id = pid;
		req->out_p96_mode2 = mode;
		req->active_pairs = m->mgr.active_pairs;
		free(ps);
		return rc;
	}
	if (req->op == NNP_XLATED_OP_DEL_PAIR) {
		int rc = nnp_xlate_delete_pair(&m->drv, &m->mgr, req->pair_id);
		req->active_pairs = m->mgr.active_pairs;
		return rc;
	}
	if (req->op == NNP_XLATED_OP_FLUSH_ALL) {
		int rc = nnp_xlate_flush_all(&m->drv, &m->mgr);
		req->active_pairs = m->mgr.active_pairs;
		return rc;
	}
	return -EINVAL;
}

static int xl_mock_stats_op(void *bctx, struct xlated_uapi_stats_req *req)
{
	struct xlated_mock_hw *m = (struct xlated_mock_hw *)bctx;

	req->active_pairs = m->mgr.active_pairs;
	if (req->drain_keepalive_bitmap)
		nnp_xlate_drain_keepalive_bitmap(&m->mgr,
						    req->keepalive_bitmap);
	else
		memcpy(req->keepalive_bitmap, m->mgr.keepalive_bitmap,
		       sizeof(req->keepalive_bitmap));
	return 0;
}

static int xl_write_text_file(const char *path, const char *txt)
{
	FILE *fp = fopen(path, "wb");

	if (!fp)
		return -errno;
	if (fputs(txt, fp) < 0 || fclose(fp) != 0)
		return -EIO;
	return 0;
}

static XLATED_NOINLINE int
xl_selftest_chip(uint16_t chip_id)
{
	const char *p_nat46 = "/tmp/nnp_xlated_st_nat46_ctl";
	const char *p_ct = "/tmp/nnp_xlated_st_conntrack";
	const char *p_jool = "/tmp/nnp_xlated_st_jool.csv";
	const char *p_arp = "/tmp/nnp_xlated_st_arp";
	const char *p_nd = "/tmp/nnp_xlated_st_nd";
	const char *p_ka = "/tmp/nnp_xlated_st_ka.log";
	struct xlated_mock_hw *m = NULL;
	struct xlated_ctx *ctx = NULL;
	struct nnp_hw_ops ops;
	uint8_t *fw = NULL;
	size_t fw_len = 0U;
	uint32_t ka = 0U, ev = 0U;
	int rc = -ENOMEM;

	m = (struct xlated_mock_hw *)calloc(1U, sizeof(*m));
	ctx = (struct xlated_ctx *)calloc(1U, sizeof(*ctx));
	fw = xl_build_abi24_selftest_fw(chip_id, &fw_len);
	if (!m || !ctx || !fw)
		goto out;

	memset(&ops, 0, sizeof(ops));
	rc = nnp_drv_init(&m->drv, chip_id, &ops, NULL);
	if (rc == 0)
		rc = nnp_drv_load_firmware(&m->drv, fw, fw_len, true);
	if (rc != 0)
		goto out;
	nnp_xlate_mgr_init(&m->mgr, 2U);

	/* Prepare mock `/proc` + `Jool` files covering ST-01..ST-06 */
	(void)remove(p_ka);
	if (xl_write_text_file(
		    p_arp,
		    "IP address       HW type     Flags       HW address            Mask     Device\n"
		    "192.168.1.10     0x1         0x2         02:11:22:33:44:10     *        br-lan\n"
		    "192.168.1.20     0x1         0x2         02:11:22:33:44:20     *        br-lan\n"
		    "192.168.1.30     0x1         0x2         02:11:22:33:44:30     *        br-lan\n"
		    "8.8.4.4          0x1         0x2         00:90:d0:aa:bb:04     *        eth1\n"
		    "192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        br-lan\n") != 0)
		goto out;
	if (xl_write_text_file(
		    p_nd,
		    "fe80::1 dev eth1 lladdr 00:90:d0:aa:bb:01 REACHABLE\n"
		    "240e:3a1:100::30 dev br-lan lladdr 02:11:22:33:44:30 REACHABLE\n") != 0)
		goto out;

	/*
	 * Rule 0: 464XLAT CLAT (`192.0.0.2/32` -> `240e:3a1:100::2/128`, `64:ff9b::/96` Mode 0)
	 * Rule 1: RFC 7599 MAP-T CE (`203.0.113.0/24` -> `2001:db8:4000::/40`, `ea-len=12`, `psid-offset=6` -> `psid_len=4`, `240e:3a1:ff00::/96` Mode 2)
	 * Rule 2: Out-of-envelope D3 prefix (`198.51.100.2/32` -> `2001:db8:1:2:3:4::/96` non-zero low18 bits -> `-EOPNOTSUPP`!)
	 */
	if (xl_write_text_file(
		    p_nat46,
		    "config clat0 local.v4 192.0.0.2/32 local.v6 240e:3a1:100::2/128 local.style NONE remote.v4 0.0.0.0/0 remote.v6 64:ff9b::/96 remote.style RFC6052\n"
		    "config map0 local.v4 203.0.113.0/24 local.v6 2001:db8:4000::/40 local.style MAP local.ea-len 12 local.psid-offset 6 remote.v4 0.0.0.0/0 remote.v6 240e:3a1:ff00::/96 remote.style RFC6052\n"
		    "config bad0 local.v4 198.51.100.2/32 local.v6 240e:3a1:100::9/128 local.style NONE remote.v4 0.0.0.0/0 remote.v6 2001:db8:1:2:3:4::/96 remote.style RFC6052\n") != 0)
		goto out;

	/*
	 * Conntrack entries:
	 *  1) CLAT ESTABLISHED TCP (`192.168.1.10:51000 -> 1.1.1.1:443` SNATted to `192.0.0.2:51000`) -> OFF-LOADED!
	 *  2) CLAT SYN_SENT TCP (`192.168.1.10:51001 -> 1.1.1.1:443`) -> SKIPPED (`FG-134`)!
	 *  3) CLAT incomplete ARP (`192.168.1.99:51002 -> 1.1.1.1:443`) -> NEIGH PENDING SKIPPED!
	 *  4) MAP-T ASSURED UDP (`192.168.1.20:52000 -> 8.8.8.8:53` SNATted to `203.0.113.5:4368` where `4368 = 0x1110`: `a_bits=0x04 != 0`, `psid=0x4`) -> OFF-LOADED!
	 *  5) MAP-T reserved system port (`sport=64` -> `a_bits == 0`) -> REJECTED BY MAP-T PSID GUARD!
	 *  6) Out-of-envelope D3 prefix (`192.168.1.30:53000 -> 9.9.9.9:443` SNATted to `198.51.100.2:53000`) -> `-EOPNOTSUPP` SW FALLBACK!
	 */
	if (xl_write_text_file(
		    p_ct,
		    "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.10 dst=1.1.1.1 sport=51000 dport=443 src=1.1.1.1 dst=192.0.0.2 sport=443 dport=51000 [ASSURED] mark=0 use=2\n"
		    "ipv4     2 tcp      6 119 SYN_SENT src=192.168.1.10 dst=1.1.1.1 sport=51001 dport=443 src=1.1.1.1 dst=192.0.0.2 sport=443 dport=51001 mark=0 use=2\n"
		    "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.99 dst=1.1.1.1 sport=51002 dport=443 src=1.1.1.1 dst=192.0.0.2 sport=443 dport=51002 [ASSURED] mark=0 use=2\n"
		    "ipv4     2 udp      17 179 src=192.168.1.20 dst=8.8.8.8 sport=52000 dport=53 src=8.8.8.8 dst=203.0.113.5 sport=53 dport=4368 [ASSURED] mark=0 use=2\n"
		    "ipv4     2 udp      17 179 src=192.168.1.20 dst=8.8.8.8 sport=52001 dport=53 src=8.8.8.8 dst=203.0.113.5 sport=53 dport=64 [ASSURED] mark=0 use=2\n"
		    "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.30 dst=9.9.9.9 sport=53000 dport=443 src=9.9.9.9 dst=198.51.100.2 sport=443 dport=53000 [ASSURED] mark=0 use=2\n") != 0)
		goto out;

	/* Jool 4.1.15 10-col CSV Stateful NAT64 session (`ST-03`: `64:ff9b:1::808:404` Mode 1) */
	if (xl_write_text_file(
		    p_jool,
		    "Protocol,IPv6 Remote Address,IPv6 Remote L4-ID,IPv6 Local Address,IPv6 Local L4-ID,IPv4 Local Address,IPv4 Local L4-ID,IPv4 Remote Address,IPv4 Remote L4-ID,Expiration\n"
		    "TCP,240e:3a1:100::30,61000,64:ff9b:1::808:404,853,192.0.0.1,62500,8.8.4.4,853,4m 55s\n") != 0)
		goto out;

	ctx->cfg.nat46_ctl_path = p_nat46;
	ctx->cfg.conntrack_path = p_ct;
	ctx->cfg.jool_csv_path = p_jool;
	ctx->cfg.arp_path = p_arp;
	ctx->cfg.nd_path = p_nd;
	ctx->cfg.keepalive_log_path = p_ka;
	ctx->cfg.lan_port6 = 1U;
	ctx->cfg.wan_port6 = 6U;
	ctx->cfg.tm_qid3 = 2U;
	ctx->cfg.clear_df_le1280 = true;
	ctx->cfg.wan_is_pon = true;
	ctx->cfg.wan_pppoe_push = true;
	ctx->cfg.lan_vid12 = 10U;
	ctx->cfg.wan_vid12 = 41U;
	ctx->cfg.wan_pppoe_sid = 0x1234U;
	ctx->cfg.wan_pon_gem_id = 0x0401U;
	ctx->cfg.wan_pon_qid9 = 0x0103U;
	ctx->cfg.ip_id_seed16 = 0x5a3cU;
	ctx->cfg.lan_smac[0] = 0x02U; ctx->cfg.lan_smac[5] = 0x01U;
	ctx->cfg.wan_smac[0] = 0x02U; ctx->cfg.wan_smac[5] = 0x06U;
	ctx->cfg.has_wan_gw_v6 = (xl_parse_ipv6("fe80::1", ctx->cfg.wan_gw_v6) == 0);
	ctx->flow_op = xl_mock_flow_op;
	ctx->stats_op = xl_mock_stats_op;
	ctx->backend_ctx = m;

	/* Tick 1: Verify exact 3 offloaded pairs (CLAT TCP + MAP-T UDP + Jool NAT64 TCP) & 1 -EOPNOTSUPP fallback */
	xl_run_one_sync_tick(ctx);
	if (m->mgr.active_pairs != 3U || ctx->stat_upserts_ok != 3U ||
	    ctx->stat_eopnotsupp_fallback != 1U ||
	    ctx->stat_neigh_pending != 1U ||
	    ctx->stat_State_skipped != 1U) {
		fprintf(stderr,
			"[FAIL] ST-01..04 chip=0x%04x active=%u upserts=%u eop=%u neigh=%u skip=%u\n",
			chip_id, m->mgr.active_pairs, ctx->stat_upserts_ok,
			ctx->stat_eopnotsupp_fallback, ctx->stat_neigh_pending,
			ctx->stat_State_skipped);
		rc = -EPROTO;
		goto out;
	}

	/* ST-05 (`FG-NAT46-12`): Simulate `6->4` reply-only hardware SMMU0 hit on Pair 1 */
	m->age_bits[m->mgr.pairs[0].age_idx_64] = 1U;
	rc = nnp_xlate_age_sweep(&m->drv, &m->mgr, xl_mock_age_cb, m,
				    &ka, &ev);
	if (rc != 0 || ka != 1U || ev != 0U) {
		rc = -EPROTO;
		goto out;
	}
	/* Tick 2: Drain `keepalive_bitmap` -> refresh Pair 1 + verify 0 retry storm on `-EOPNOTSUPP` */
	xl_run_one_sync_tick(ctx);
	if (ctx->stat_keepalive_refreshes != 1U ||
	    ctx->stat_eopnotsupp_fallback != 1U ||
	    m->mgr.active_pairs != 3U) {
		fprintf(stderr,
			"[FAIL] ST-05 keepalive drain chip=0x%04x ka_ref=%u eop=%u active=%u\n",
			chip_id, ctx->stat_keepalive_refreshes,
			ctx->stat_eopnotsupp_fallback, m->mgr.active_pairs);
		rc = -EPROTO;
		goto out;
	}

	/* ST-06 (`FG-134`): Transition CLAT TCP flow from `ESTABLISHED` -> `TIME_WAIT` (`FIN`) */
	if (xl_write_text_file(
		    p_ct,
		    "ipv4     2 tcp      6 119 TIME_WAIT src=192.168.1.10 dst=1.1.1.1 sport=51000 dport=443 src=1.1.1.1 dst=192.0.0.2 sport=443 dport=51000 [ASSURED] mark=0 use=2\n"
		    "ipv4     2 udp      17 179 src=192.168.1.20 dst=8.8.8.8 sport=52000 dport=53 src=8.8.8.8 dst=203.0.113.5 sport=53 dport=4368 [ASSURED] mark=0 use=2\n") != 0)
		goto out;
	xl_run_one_sync_tick(ctx);
	if (m->mgr.active_pairs != 2U || ctx->stat_deletes_ok != 1U) {
		fprintf(stderr,
			"[FAIL] ST-06 FIN/TIME_WAIT eviction chip=0x%04x active=%u del=%u\n",
			chip_id, m->mgr.active_pairs, ctx->stat_deletes_ok);
		rc = -EPROTO;
		goto out;
	}

	/* ST-07: Empty tables -> clean teardown to 0 active ZCAM entries & 0 SDT 4 leaks */
	(void)xl_write_text_file(p_ct, "");
	(void)xl_write_text_file(p_jool, "");
	xl_run_one_sync_tick(ctx);
	if (m->mgr.active_pairs != 0U || ctx->stat_deletes_ok != 3U ||
	    m->drv.zcam_ledger.sdt_active[NNP_SDT10_XLATE46_FLOW_SDT_NO] != 0U ||
	    m->drv.zcam_ledger.sdt_active[NNP_SDT9_IPV6_NAPT66_SDT_NO] != 0U ||
	    m->drv.zcam_ledger.sdt_active[NNP_SDT4_NH_ENCAP_SDT_NO] != 0U) {
		fprintf(stderr,
			"[FAIL] ST-07 teardown leak chip=0x%04x active=%u sdt10=%u sdt9=%u sdt4=%u\n",
			chip_id, m->mgr.active_pairs,
			m->drv.zcam_ledger.sdt_active[NNP_SDT10_XLATE46_FLOW_SDT_NO],
			m->drv.zcam_ledger.sdt_active[NNP_SDT9_IPV6_NAPT66_SDT_NO],
			m->drv.zcam_ledger.sdt_active[NNP_SDT4_NH_ENCAP_SDT_NO]);
		rc = -EPROTO;
		goto out;
	}
	rc = 0;

out:
	(void)remove(p_nat46);
	(void)remove(p_ct);
	(void)remove(p_jool);
	(void)remove(p_arp);
	(void)remove(p_nd);
	(void)remove(p_ka);
	free(fw);
	free(ctx);
	free(m);
	return rc;
}

static XLATED_NOINLINE int cmd_selftest(void)
{
	int rc;

	rc = xl_selftest_chip(NNP_CHIP_ZX279133);
	if (rc != 0) {
		fprintf(stderr, "[FAIL] nnp-xlated --selftest (0x9133) rc=%d\n", rc);
		return 1;
	}
	rc = xl_selftest_chip(NNP_CHIP_ZX279132);
	if (rc != 0) {
		fprintf(stderr, "[FAIL] nnp-xlated --selftest (0x9132) rc=%d\n", rc);
		return 1;
	}
	printf("[PASS] nnp-xlated --selftest (ST-01..07: kmod-nat46 CLAT/MAP-T + Jool NAT64 + D3 -EOPNOTSUPP fallback + SMMU0 keepalive drain + FIN eviction + ZX279133/ZX279132 0-leak teardown)\n");
	return 0;
}

static void print_usage(void)
{
	fprintf(stderr,
		"usage: nnp-xlated [options]\n"
		"  --selftest                   Run 7-gate dual-chip C11 control-plane counter-proof suite\n"
		"  --once                       Execute a single sync & keepalive-drain sweep and exit\n"
		"  --dev <path>                 NPU V2 char device (default /dev/nnp)\n"
		"  --nat46-ctl <path>           kmod-nat46 rule file (default /proc/net/nat46/control)\n"
		"  --conntrack <path>           nf_conntrack file (default /proc/net/nf_conntrack)\n"
		"  --jool-csv <path>            Jool session CSV snapshot path\n"
		"  --arp-file <path>            IPv4 ARP table (default /proc/net/arp)\n"
		"  --nd-file <path>             IPv6 neighbor table\n"
		"  --keepalive-log <path>       Append SMMU0 keepalive refreshes to log file\n"
		"  --interval-ms <ms>           Sweep interval in ms (default 5000)\n"
		"  --lan-port <1..63>           LAN hardware port (default 1)\n"
		"  --wan-port <0..63>           WAN hardware port (default 6)\n"
		"  --lan-vid <0..4095>          LAN egress VLAN ID (default 10)\n"
		"  --wan-vid <0..4095>          WAN egress VLAN ID (default 41)\n"
		"  --wan-pppoe-sid <sid>        Push WAN PPPoE header with session ID\n"
		"  --wan-pon-gem <gem>          Enable PON uplink with GEM ID\n"
		"  --lan-smac <xx:..:xx>        LAN gateway source MAC\n"
		"  --wan-smac <xx:..:xx>        WAN gateway source MAC\n"
		"  --wan-dmac <xx:..:xx>        WAN next-hop / PPPoE peer MAC\n"
		"  --wan-gw-v6 <ipv6>           WAN IPv6 default gateway for ND lookup\n"
		"  --clear-df-le1280            Enable Decision D2 RFC 7915 s5.1 <=1280B DF=0 + IP_ID\n");
}

static XLATED_NOINLINE int
xl_parse_cli_args(int argc, char **argv, struct xlated_cfg *cfg)
{
	int i;
	uint32_t v = 0U;
	bool nz = false;

	cfg->dev_path = NNP_XLATED_DEV_PATH;
	cfg->nat46_ctl_path = "/proc/net/nat46/control";
	cfg->conntrack_path = "/proc/net/nf_conntrack";
	cfg->arp_path = "/proc/net/arp";
	cfg->interval_ms = 5000U;
	cfg->lan_port6 = 1U;
	cfg->wan_port6 = 6U;
	cfg->tm_qid3 = 2U;
	cfg->lan_vid12 = 10U;
	cfg->wan_vid12 = 41U;
	cfg->ip_id_seed16 = 0x4e36U;
	cfg->lan_smac[0] = 0x02U; cfg->lan_smac[1] = 0x5aU; cfg->lan_smac[5] = 0x01U;
	cfg->wan_smac[0] = 0x02U; cfg->wan_smac[1] = 0x5aU; cfg->wan_smac[5] = 0x06U;

	for (i = 1; i < argc; ++i) {
		if (strcmp(argv[i], "--once") == 0) {
			cfg->max_ticks = 1U;
		} else if (strcmp(argv[i], "--clear-df-le1280") == 0) {
			cfg->clear_df_le1280 = true;
		} else if (strcmp(argv[i], "--verbose") == 0) {
			cfg->verbose = true;
		} else if (i + 1 < argc) {
			const char *k = argv[i++];
			const char *val = argv[i];

			if (strcmp(k, "--dev") == 0) {
				cfg->dev_path = val;
			} else if (strcmp(k, "--nat46-ctl") == 0) {
				cfg->nat46_ctl_path = val;
			} else if (strcmp(k, "--conntrack") == 0) {
				cfg->conntrack_path = val;
			} else if (strcmp(k, "--jool-csv") == 0) {
				cfg->jool_csv_path = val;
			} else if (strcmp(k, "--arp-file") == 0) {
				cfg->arp_path = val;
			} else if (strcmp(k, "--nd-file") == 0) {
				cfg->nd_path = val;
			} else if (strcmp(k, "--keepalive-log") == 0) {
				cfg->keepalive_log_path = val;
			} else if (strcmp(k, "--interval-ms") == 0) {
				if (xl_parse_u32(val, &cfg->interval_ms) != 0 ||
				    cfg->interval_ms == 0U)
					return -EINVAL;
			} else if (strcmp(k, "--lan-port") == 0) {
				if (xl_parse_u32(val, &v) != 0 || v > 63U)
					return -EINVAL;
				cfg->lan_port6 = (uint8_t)v;
			} else if (strcmp(k, "--wan-port") == 0) {
				if (xl_parse_u32(val, &v) != 0 || v > 63U)
					return -EINVAL;
				cfg->wan_port6 = (uint8_t)v;
			} else if (strcmp(k, "--lan-vid") == 0) {
				if (xl_parse_u32(val, &v) != 0 || v > 4095U)
					return -EINVAL;
				cfg->lan_vid12 = (uint16_t)v;
			} else if (strcmp(k, "--wan-vid") == 0) {
				if (xl_parse_u32(val, &v) != 0 || v > 4095U)
					return -EINVAL;
				cfg->wan_vid12 = (uint16_t)v;
			} else if (strcmp(k, "--wan-pppoe-sid") == 0) {
				if (xl_parse_u32(val, &v) != 0 || v == 0U ||
				    v > 65535U)
					return -EINVAL;
				cfg->wan_pppoe_push = true;
				cfg->wan_pppoe_sid = (uint16_t)v;
			} else if (strcmp(k, "--wan-pon-gem") == 0) {
				if (xl_parse_u32(val, &v) != 0 || v > 65535U)
					return -EINVAL;
				cfg->wan_is_pon = true;
				cfg->wan_pon_gem_id = (uint16_t)v;
				cfg->wan_pon_qid9 = 0x0103U;
			} else if (strcmp(k, "--lan-smac") == 0) {
				if (xl_parse_mac(val, cfg->lan_smac, &nz) != 0 || !nz)
					return -EINVAL;
			} else if (strcmp(k, "--wan-smac") == 0) {
				if (xl_parse_mac(val, cfg->wan_smac, &nz) != 0 || !nz)
					return -EINVAL;
			} else if (strcmp(k, "--wan-dmac") == 0) {
				if (xl_parse_mac(val, cfg->default_wan_dmac, &nz) != 0 || !nz)
					return -EINVAL;
				cfg->has_default_wan_dmac = true;
			} else if (strcmp(k, "--wan-gw-v6") == 0) {
				if (xl_parse_ipv6(val, cfg->wan_gw_v6) != 0)
					return -EINVAL;
				cfg->has_wan_gw_v6 = true;
			} else if (strcmp(k, "--wan-gw-v4") == 0) {
				if (xl_parse_ipv4(val, &cfg->wan_gw_v4) != 0)
					return -EINVAL;
				cfg->has_wan_gw_v4 = true;
			} else {
				return -EINVAL;
			}
		} else {
			return -EINVAL;
		}
	}
	return 0;
}

int main(int argc, char **argv)
{
	struct xlated_ctx *ctx;
	struct xlated_kern_backend kb;
	int rc = 0;

	if (argc == 2 && strcmp(argv[1], "--selftest") == 0)
		return cmd_selftest();
	if (argc == 2 && (strcmp(argv[1], "--help") == 0 ||
			  strcmp(argv[1], "-h") == 0)) {
		print_usage();
		return 0;
	}

	ctx = (struct xlated_ctx *)calloc(1U, sizeof(*ctx));
	if (!ctx)
		return 1;
	if (xl_parse_cli_args(argc, argv, &ctx->cfg) != 0) {
		print_usage();
		free(ctx);
		return 2;
	}

#ifdef __linux__
	kb.fd = open(ctx->cfg.dev_path, O_RDWR);
	if (kb.fd < 0) {
		fprintf(stderr, "nnp-xlated: cannot open '%s' (%s)\n",
			ctx->cfg.dev_path, strerror(errno));
		free(ctx);
		return 1;
	}
	ctx->flow_op = xl_kern_flow_op;
	ctx->stats_op = xl_kern_stats_op;
	ctx->backend_ctx = &kb;

	/*
	 * Enable cross-AF port gates on LAN & WAN:
	 *  - NAT46/464XLAT/MAP-T: LAN needs XLATE46_EN, WAN needs XLATE64_EN
	 *  - NAT64 (`--jool-csv`): LAN needs XLATE64_EN, WAN needs XLATE46_EN
	 */
	{
		bool has_jool = (ctx->cfg.jool_csv_path && ctx->cfg.jool_csv_path[0]);

		memset(&ctx->req_scratch, 0, sizeof(ctx->req_scratch));
		ctx->req_scratch.version = NNP_XLATED_UAPI_VERSION;
		ctx->req_scratch.op = NNP_XLATED_OP_SET_PORT_ENABLE;
		ctx->req_scratch.v4_in_port6 = ctx->cfg.lan_port6;
		ctx->req_scratch.flags = NNP_XLATED_F_PORT_EN_46 |
					 (has_jool ? NNP_XLATED_F_PORT_EN_64 : 0U);
		(void)xl_kern_flow_op(&kb, &ctx->req_scratch);

		memset(&ctx->req_scratch, 0, sizeof(ctx->req_scratch));
		ctx->req_scratch.version = NNP_XLATED_UAPI_VERSION;
		ctx->req_scratch.op = NNP_XLATED_OP_SET_PORT_ENABLE;
		ctx->req_scratch.v4_in_port6 = ctx->cfg.wan_port6;
		ctx->req_scratch.flags = NNP_XLATED_F_PORT_EN_64 |
					 (has_jool ? NNP_XLATED_F_PORT_EN_46 : 0U);
		(void)xl_kern_flow_op(&kb, &ctx->req_scratch);
	}

	for (;;) {
		struct timespec ts;

		xl_run_one_sync_tick(ctx);
		if (ctx->cfg.verbose || ctx->cfg.max_ticks == 1U) {
			printf("nnp-xlated: tick=%u rules=%u upserts=%u deletes=%u ka_refreshes=%u eopnotsupp_fb=%u neigh_pending=%u\n",
			       ctx->tick_seq, ctx->rule_count,
			       ctx->stat_upserts_ok, ctx->stat_deletes_ok,
			       ctx->stat_keepalive_refreshes,
			       ctx->stat_eopnotsupp_fallback,
			       ctx->stat_neigh_pending);
		}
		if (ctx->cfg.max_ticks != 0U &&
		    ctx->tick_seq >= ctx->cfg.max_ticks)
			break;
		ts.tv_sec = (time_t)(ctx->cfg.interval_ms / 1000U);
		ts.tv_nsec = (long)((ctx->cfg.interval_ms % 1000U) * 1000000UL);
		(void)nanosleep(&ts, NULL);
	}
	close(kb.fd);
#else
	(void)kb;
	(void)xl_kern_flow_op;
	(void)xl_kern_stats_op;
	fprintf(stderr, "nnp-xlated: live /dev/nnp daemon requires Linux (use --selftest on host)\n");
	rc = 1;
#endif

	free(ctx);
	return rc;
}

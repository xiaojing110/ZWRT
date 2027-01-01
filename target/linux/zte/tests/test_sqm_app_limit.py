#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay the SQM flow bind, cap selection and MAC quota paths for #908.

    python3 target/linux/zte/tests/test_sqm_app_limit.py [317.patch | nf_flow_table_sqm.c]

Uses $CC (default cc). Synthetic conntrack tags are inputs. No network, hardware
or kernel headers are needed. The action checks stop before NNP programming.
"""
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

patch = (Path(__file__).resolve().parents[1] /
         "patches-7.3/317-netfilter-flowtable-sqm-learn.patch")
source = (Path(sys.argv[1]) if len(sys.argv) > 1 else patch).read_text(encoding="utf-8")
if "+++ b/net/netfilter/nf_flow_table_sqm.c" in source:
    # The patch adds the entire translation unit.
    unit = source.split("+++ b/net/netfilter/nf_flow_table_sqm.c\n", 1)[1]
    unit = unit.split("\n--- ", 1)[0]
    source = "".join(line[1:] for line in unit.splitlines(True) if line.startswith("+"))


def section(start, end, text=source):
    pos = text.index(start)
    return text[pos:text.index(end, pos)].rstrip() + "\n"


def function(name):
    match = re.search(r"^[\w \t]+\b" + name + r"\([^;{}]*\)\n\{.*?^\}\n",
                      source, re.M | re.S)
    if not match:
        sys.exit("Missing SQM function: " + name)
    return match[0]


code = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;
typedef uint64_t u64; typedef int64_t s64; typedef uint32_t __be32;
#define ETH_ALEN 6
#define BIT(n) (1U << (n))
#undef static_assert
#define static_assert(c) _Static_assert(c, #c)
#define U32_MAX UINT32_MAX
#define U64_MAX UINT64_MAX
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define unlikely(x) (x)
#define min_t(t,a,b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define clamp_t(t,x,l,h) ((t)(x) < (l) ? (l) : min_t(t,x,h))
#define ether_addr_equal(a,b) (!memcmp(a,b,ETH_ALEN))
#define jiffies 1000UL
#define HZ 100
#define time_after_eq(a,b) ((a) >= (b))
struct hlist_node { int unused; };
struct nf_sqm_addr { union { u32 v4; u32 v6[4]; }; };
"""
code += section("#define NF_SQM_QUEUES", "enum nf_sqm_ds_mode")
code += section("enum nf_sqm_cap_scope {", "struct nf_sqm_sig_entry {")
code += section("struct nf_sqm_flow_cap {", "struct nf_sqm_ep_cache_entry {")
code += section("struct nf_sqm_mac_app_slot {", "struct nf_sqm_audit_entry {")
code += r"""
struct nf_sqm_net {
	u32 enabled, domains_count, sigs_count, mac_rules_count, active_probes;
	u32 cap_active_count, cap_hw_dirs_used, elephant_bytes;
	struct { u32 flows; } qstats[NF_SQM_QUEUES];
	struct nf_sqm_flow_cap flow_caps[NF_SQM_MAX_FLOW_CAPS];
	struct nf_sqm_mac_entry macs_pool[NF_SQM_MAX_MACS];
	struct nf_sqm_mac_policy_rule mac_rules[2];
};
struct net { struct { struct nf_sqm_net *sqm; } ft; };
struct nf_flowtable { struct net *net; };
struct nf_conn {
	u32 mark;
	u8 sqm_mac_slot, sqm_cat_id, hash_queue;
	u16 sqm_mac_gen, sqm_app_id;
};
enum flow_offload_tuple_dir { FLOW_OFFLOAD_DIR_ORIGINAL, FLOW_OFFLOAD_DIR_REPLY };
struct flow_offload_tuple {
	int xmit_type;
	void *dst_cache;
	struct { u8 h_dest[ETH_ALEN]; } out;
};
struct flow_offload {
	struct nf_conn *ct;
	struct { struct flow_offload_tuple tuple; } tuplehash[2];
	bool sqm_bound, sqm_hw_probe, sqm_web_probe;
	u8 sqm_cat_id, sqm_mac_slot, sqm_bound_queue, sqm_mac_pol_applied, sqm_hw_demoted;
	u16 sqm_app_id, sqm_mac_gen, sqm_cap_id, sqm_cap_cookie;
	u32 sqm_pre_pol_mark, sqm_probe_polls;
	unsigned long sqm_probe_ts, sqm_mac_flush_ts;
};
#define spin_lock_bh(p) ((void)0)
#define spin_unlock_bh(p) ((void)0)
#define rcu_dereference_raw(p) (p)
#define read_pnet(p) (*(p))
#define atomic_inc_return(p) (++*(p))
#define atomic_inc(p) (++*(p))
#define atomic_dec(p) (--*(p))
#define nf_sqm_ct_hash_q8(ct) ((ct)->hash_queue)
#define nf_sqm_local_clock_cached(s,d,w,m,i,c) do { \
	*(d) = 1; *(w) = 1; *(m) = 30; *(i) = 1; *(c) = true; \
} while (0)
#define nf_sqm_mono_sec() 100U
#define nf_sqm_mac_rule_time_match(r,w,m,c) ((void)(w), (void)(m), (c))

/* Endpoints are fixed; exercise global rules without a neighbor lookup. */
enum { NFPROTO_IPV4 = 2, NFPROTO_IPV6 = 10, FLOW_OFFLOAD_XMIT_DIRECT = 1,
       FLOW_OFFLOAD_XMIT_NEIGH = 2, NUD_VALID = 1 };
struct neighbour { int nud_state; struct { int addr_len; } *dev; u8 ha[ETH_ALEN]; };
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
#define read_lock_bh(p) ((void)0)
#define read_unlock_bh(p) ((void)0)
#define dst_neigh_lookup(dev,a) ((void)(a), NULL)
#define neigh_release(n) ((void)0)
#define is_valid_ether_addr(a) ((a)[0] != 0)
#define ether_addr_copy(a,b) memcpy(a,b,ETH_ALEN)
#define nf_sqm_tuple_egress_is_wan(...) true
#define nf_sqm_extract_endpoints_ct(ct,wan,f,l,p,r,t,a) do { \
	(void)(wan); *(f) = NFPROTO_IPV4; (l)->v4 = 0; (r)->v4 = 1; \
	*(p) = 12000; *(t) = 443; *(a) = 6; \
} while (0)
#define nf_sqm_addr_equal(f,a,b) ((a)->v4 == (b)->v4)
#define nf_sqm_mac_get_slot_locked(...) 0
#define nf_sqm_mac_eval_policy_locked(...) NF_SQM_MAC_POL_NONE
#define nf_sqm_mac_eval_l7_locked(...) NF_SQM_MAC_POL_NONE
#define nf_sqm_ensure_l7_low_cap_locked(s,m,c,a,u,d,n) ((void)(u), (void)(d), assert(0))
#define nf_sqm_ensure_mac_low_cap_locked(...) assert(0)
#define flow_offload_teardown(...) assert(0)
#define schedule_work(...) assert(0)
"""
functions = [
    "nf_sqm_split_active", "nf_sqm_mark_is_explicit", "nf_sqm_encode_final_mark",
    "nf_sqm_decode_mark", "nf_sqm_flow_queue", "nf_sqm_ct_tag_load",
    "nf_sqm_mac_slot_valid_locked", "nf_sqm_rule_has_l7_filter",
    "nf_sqm_rule_l7_matches", "nf_sqm_rule_quota_ready", "nf_sqm_mac_acct_locked",
    "nf_sqm_cap_dirs", "nf_sqm_reap_caps_locked", "nf_sqm_match_flow_cap_locked",
    "nf_sqm_flow_sync_cap", "nf_flow_sqm_flow_bind",
]
logic = "".join(function(name) for name in functions)
if "nf_sqm_default_cat_for_queue(" in logic:
    code += function("nf_sqm_default_cat_for_queue")
code += logic
code += r"""
enum { FLOW_ACTION_POLICE = 1, FLOW_ACTION_HW_STATS_ANY, FLOW_ACTION_DROP, FLOW_ACTION_PIPE };
struct flow_action_entry {
	u32 id, hw_stats, hw_index;
	struct { u64 rate_bytes_ps; u32 burst; struct { u32 act_id; } exceed, notexceed; } police;
};
#define nf_flow_sqm_action_next(rule) (rule)
static int cap_action(struct nf_sqm_net *sqm, const struct flow_offload *flow,
		      bool egress_wan, struct flow_action_entry *flow_rule)
{
	struct flow_action_entry *act;
	u16 cap_id = flow->sqm_cap_id, cap_cookie = flow->sqm_cap_cookie;
	bool cap_policed = false;
"""
code += section("if (cap_id > 0 && cap_id <= NF_SQM_MAX_FLOW_CAPS)",
                "if (!cap_policed && pcq_pir", function("nf_flow_sqm_rule_actions"))
code += r"""
	return cap_policed;
}

static struct nf_sqm_net sqm;
static struct net net = { .ft.sqm = &sqm };
static struct nf_flowtable table = { .net = &net };
static int failures;
#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "line %d: %s\n", __LINE__, #x); ++failures; \
} } while (0)

static void bind_case(bool split, u32 mark, u8 queue, u8 cat, u16 app, bool hit)
{
	struct nf_conn ct = { .mark = mark, .hash_queue = queue, .sqm_cat_id = cat,
			      .sqm_app_id = app };
	struct flow_offload flow = { .ct = &ct };
	struct flow_action_entry up = {}, down = {};
	struct nf_sqm_flow_cap *c = &sqm.flow_caps[0];

	memset(&sqm, 0, sizeof(sqm));
	sqm.enabled = 1;
	sqm.domains_count = split;
	sqm.cap_active_count = 1;
	/* al_all_c4: group any, 1024/1024000 kbit/s, no expiry. */
	*c = (struct nf_sqm_flow_cap) {
		.used = true, .any_lan = true, .scope = NF_SQM_CAP_GROUP,
		.cat_id = 4, .cookie = 11, .up_rate_bytes_ps = 128000,
		.down_rate_bytes_ps = 128000000
	};
	nf_flow_sqm_flow_bind(&table, &flow);
	CHECK(flow.sqm_bound && flow.sqm_bound_queue == queue);
	CHECK(flow.sqm_cat_id == cat && flow.sqm_app_id == app);
	CHECK(flow.sqm_cap_id == hit && c->bound_flows == hit);
	CHECK(cap_action(&sqm, &flow, true, &up) == hit);
	CHECK(cap_action(&sqm, &flow, false, &down) == hit);
	if (hit) {
		CHECK(up.id == FLOW_ACTION_POLICE && up.police.rate_bytes_ps == 128000);
		CHECK(down.id == FLOW_ACTION_POLICE && down.police.rate_bytes_ps == 128000000);
		CHECK(up.police.burst == 32768 && down.police.burst == 4194304);
		CHECK((up.hw_index ^ down.hw_index) == 1);
		c->down_rate_bytes_ps = 0;
		CHECK(cap_action(&sqm, &flow, false, &down) == 0);
		CHECK(cap_action(&sqm, &flow, true, &up) == 1);
	} else if (!cat && !app) {
		/* A later classifier result can still attach this live flow. */
		ct.sqm_cat_id = 4;
		nf_sqm_flow_sync_cap(&net, &sqm, &flow);
		CHECK(flow.sqm_cap_id == 1 && c->bound_flows == 1);
	}

	/* Reuse and clearing must both invalidate the old binding. */
	c->cookie++;
	CHECK(cap_action(&sqm, &flow, true, &up) == 0);
	memset(c, 0, sizeof(*c));
	sqm.cap_active_count = 0;
	CHECK(cap_action(&sqm, &flow, true, &up) == 0);
	nf_sqm_flow_sync_cap(&net, &sqm, &flow);
	CHECK(flow.sqm_cap_id == 0 && flow.sqm_cap_cookie == 0);
}

static void quota_case(void)
{
	struct nf_sqm_mac_entry *m = &sqm.macs_pool[0];
	struct nf_sqm_mac_policy_rule *video = &sqm.mac_rules[0], *all = video + 1;
	const u64 mib = 1ULL << 20;

	memset(&sqm, 0, sizeof(sqm));
	sqm.mac_rules_count = 2;
	m->used = video->used = all->used = true;
	video->quota_mb = all->quota_mb = 1;
	video->cat_mask = BIT(4);
	nf_sqm_mac_acct_locked(&sqm, 1, false, 4, 0, 0, 1, mib, false, jiffies);
	CHECK(m->apps[0].cat_id == NF_SQM_CAT_UNKNOWN && m->apps[0].bytes == mib);
	CHECK(video->day_bytes == 0 && video->day_sec == 0);
	CHECK(!nf_sqm_rule_quota_ready(video, 1, true, NULL));
	CHECK(all->day_bytes == mib && all->day_sec == 1);
	CHECK(nf_sqm_rule_quota_ready(all, 1, true, NULL));
	nf_sqm_mac_acct_locked(&sqm, 1, true, 5, 4, 0, 1, mib, true, jiffies);
	CHECK(m->apps[1].cat_id == NF_SQM_CAT_VIDEO && m->apps[1].bytes == mib);
	CHECK(video->day_bytes == mib && video->day_sec == 1);
	CHECK(nf_sqm_rule_quota_ready(video, 1, true, NULL));
	CHECK(m->rx_bytes == mib && m->tx_bytes == mib && m->slot_bytes[1] == 2 * mib);
	CHECK(all->day_bytes == 2 * mib);
}

int main(void)
{
	u32 miss = nf_sqm_encode_final_mark(4, 0, NF_SQM_TAG_BITS(NF_SQM_TAG_DEFAULT));

	bind_case(true, miss, 4, 0, 0, false);
	bind_case(true, 0, 4, 0, 0, false);
	bind_case(true, NF_SQM_LEGACY_PREFIX | 4, 4, 0, 0, false);
	bind_case(true, NF_SQM_LEGACY_PREFIX | 5, 5, 0, 0, false);
	for (u8 q = 0; q < NF_SQM_QUEUES; ++q)
		bind_case(false, miss, q, 0, 0, false);
	bind_case(true, miss, 4, NF_SQM_CAT_WEB, 0, false);
	bind_case(true, miss, 4, 0, 123, false);
	bind_case(true, miss, 4, NF_SQM_CAT_VIDEO, 0, true);
	bind_case(true, NF_SQM_LEGACY_PREFIX | 3, 3, NF_SQM_CAT_VIDEO, 123, true);
	quota_case();
	if (failures)
		return 1;
	puts("PASS SQM queue hints, category caps, direction, clear and MAC quotas");
	return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    c = Path(tmp) / "sqm.c"
    exe = Path(tmp) / ("test.exe" if os.name == "nt" else "test")
    c.write_text(code, encoding="utf-8")
    cc = shlex.split(os.environ.get("CC", "cc"))
    subprocess.run(cc + ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-o", exe, c], check=True)
    subprocess.run([exe], check=True)

# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the two automatic PPPoE writes, cache and ft_stats output on a host."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path, help='path to package/kernel/nnp/src')
src = parser.parse_args().source.resolve()
flow = (src / 'nnp_flow_offload.c').read_text(encoding='utf8')
header = (src / 'nnp_kmod.h').read_text(encoding='utf8')


def function(signature):
    start = flow.index(signature)
    return flow[start:flow.index('\n}', start) + 2]


# Run the same harness on the parent. Its commit tail still writes the
# sessions directly, and the missing debugfs line must fail at runtime.
stats = helper = ''
if 'struct nnp_pppoe_auto_stats {' in header:
    start = header.index('struct nnp_pppoe_auto_stats {')
    stats = header[start:header.index('\n};', start) + 3]
    helper = function('static void nnp_pppoe_auto_upsert_locked(')
start = header.index('struct nnp_pppoe_sess_spec ppp_scratch;')
fields = header[start:header.index('\n\n', start)]
cached = function('static bool nnp_pppoe_sess_is_cached(')
commit = function('static int nnp_commit_cls_flow_locked(')
tail = commit[commit.index('/* Auto-install '):]
show = function('int nnp_flow_offload_debugfs_show(')
start = show.index('\n', show.index('st->stat_hw_errors, st->stat_priv_active);'))
debug = show[start:show.index('if (st->stat_groups_active > 0U)', start)]

harness = r'''
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include "nnp_flow_table.h"
#include "nnp_drv_core.h"

typedef uint16_t u16;
typedef unsigned long long u64;
#define ether_addr_copy(d,s) memcpy((d),(s),6)
#define ether_addr_equal(a,b) (memcmp((a),(b),6) == 0)
#define READ_ONCE(v) (v)
#define WRITE_ONCE(v,x) ((v) = (x))
#define seq_printf(m,...) snprintf((m), sizeof(m), __VA_ARGS__)

struct nnp_ft_parsed_acts {
    bool has_in_pppoe, has_in_smac;
    uint8_t in_port, in_smac[6];
    u16 in_pppoe_sid, vid, cvid;
};
''' + stats + r'''
struct nnp_ft_state {
    bool pppoe_cached_valid;
    struct nnp_pppoe_sess_spec pppoe_cached;
    ''' + fields + r'''
};
struct nnp_kmod_priv { struct nnp_driver *v2_drv; struct nnp_ft_state *v2_ft; };
static struct nnp_pppoe_sess_spec written;
static unsigned calls;
static int result;

int nnp_drv_pppoe_sess_upsert(struct nnp_driver *drv,
                              const struct nnp_pppoe_sess_spec *spec)
{
    assert(!drv);
    written = *spec;
    calls++;
    return result;
}

''' + cached + '\n' + helper + r'''

static int finish(struct nnp_kmod_priv *vpriv, const struct nnp_ft_parsed_acts *pa,
                  const struct nnp_nh_spec *opt_nh, int ret)
{
    ''' + tail + r'''

static void check(const struct nnp_ft_state *st, u64 a, u64 f, int e,
                  u64 push_a, u64 push_f, int push_e)
{
    char m[256] = {0}, expected[256];
    (void)st;
    ''' + debug + r'''
    snprintf(expected, sizeof(expected),
             "ppp_in_attempts=%llu ppp_in_failures=%llu ppp_in_last_errno=%d "
             "ppp_push_attempts=%llu ppp_push_failures=%llu ppp_push_last_errno=%d\n",
             a, f, e, push_a, push_f, push_e);
    if (strcmp(m, expected))
        fprintf(stderr, "SDT5 ft_stats expected %sactual %s\n", expected, m);
    assert(!strcmp(m, expected));
    assert(a + push_a == calls);
}

int main(void)
{
    struct nnp_ft_state st = {0};
    struct nnp_kmod_priv v = {.v2_ft = &st};
    struct nnp_ft_parsed_acts pa = {.has_in_pppoe = true, .in_port = 6,
        .in_smac = {2,0,0,0,0,1}, .in_pppoe_sid = 5};
    struct nnp_nh_spec nh = {.pppoe_push = true, .rewrite_mac = true,
        .dst_port6 = 6, .dmac = {2,0,0,0,0,2}, .pppoe_sid = 7,
        .vlan_op = NNP_VLAN_OP_PUSH, .outer_tci = 42, .mtu16 = 1480};

    assert(!finish(&v, &pa, NULL, 0));
    pa.has_in_smac = true;
    assert(finish(&v, &pa, &nh, -EAGAIN) == -EAGAIN);
    assert(!calls && !st.pppoe_cached_valid);

    result = -EIO;
    assert(!finish(&v, &pa, &nh, 0));
    assert(calls == 1 && written.session_id == 5 && !written.has_outer_vlan);
    assert(!st.pppoe_cached_valid && !nnp_pppoe_sess_is_cached(&st, &pa, &nh));
    check(&st, 1, 1, -EIO, 0, 0, 0);
    result = 0;
    assert(!finish(&v, &pa, NULL, 0));
    assert(nnp_pppoe_sess_is_cached(&st, &pa, NULL));
    check(&st, 2, 1, -EIO, 0, 0, 0);

    struct nnp_ft_parsed_acts lan = {0};
    result = -ENOSPC;
    assert(!finish(&v, &lan, &nh, 0));
    assert(written.session_id == 7 && written.has_outer_vlan);
    assert(written.outer_vid12 == 42 && written.mru16 == 1480);
    assert(nnp_pppoe_sess_is_cached(&st, &pa, NULL));
    assert(!nnp_pppoe_sess_is_cached(&st, &lan, &nh));
    check(&st, 2, 1, -EIO, 1, 1, -ENOSPC);
    result = -EINVAL;
    assert(!finish(&v, &lan, &nh, 0));
    result = 0;
    assert(!finish(&v, &lan, &nh, 0));
    assert(nnp_pppoe_sess_is_cached(&st, &lan, &nh));
    assert(!nnp_pppoe_sess_is_cached(&st, &pa, NULL));
    check(&st, 2, 1, -EIO, 3, 2, -EINVAL);
    puts("PASS automatic SDT5 writes, failure counters, cache and ft_stats");
}
'''

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path / 'test.c').write_text(harness, encoding='utf8')
    subprocess.run([os.getenv('CC', 'cc'), '-std=gnu11', '-O2', '-Wall', '-Wextra',
                    '-Werror', '-I', str(src), 'test.c', '-o', 'test'], cwd=path, check=True)
    subprocess.run([str(path / 'test')], cwd=path, check=True)

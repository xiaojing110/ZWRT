# SPDX-License-Identifier: GPL-2.0-only
"""Inject SDT1 delete errors into the live FDB/MDB flush and replay paths."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path, help='path to package/kernel/nnp/src')
src = parser.parse_args().source
c = (src / 'nnp_kmod.c').read_text(encoding='utf8')
h = (src / 'nnp_kmod.h').read_text(encoding='utf8')


def section(text, start, stop):
    a = text.index(start)
    return text[a:text.index(stop, a)]


def function(start):
    return section(c, start, '\n}') + '\n}\n'


code = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "nnp_zcam5120.h"
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define READ_ONCE(v) (v)
#define jiffies 100UL
#define ether_addr_equal(a,b) (!memcmp((a), (b), 6))
#define hweight64(v) __builtin_popcountll(v)
#define __ffs64(v) __builtin_ctzll(v)
struct nnp_driver { bool fw_loaded; unsigned l2_fdb_installed; };
struct list_head { int unused; };
struct nnp_kmod_priv {
    struct nnp_driver *v2_drv;
'''
code += section(h, 'int l2_br_ifindex;', 'u32 profile_switches;')
code += section(h, 'bool l2_fdb_work_busy;', '/* ZX279201A FTTR')
code += '};\n'
code += section(c, 'struct nnp_l2_fdb_event {', '\n};') + '\n};\n'
code += r'''
static struct nnp_driver drv;
static struct nnp_kmod_priv dev;
static int del_rc, add_rc;
static unsigned freed, deletes, writes;
static const u8 mac[] = {2, 0, 0, 0, 0, 1};
static const u8 group[] = {1, 0, 94, 0, 0, 3};
#define unicast dev.l2_fdb_shadow[0]
#define multicast dev.mdb_shadow[0]
#define nnp_ft_stat_slot_free_locked(d, id) do { assert((id) == 7); ++freed; } while (0)
#define nnp_ft_stat_slot_alloc_locked(d, id, base) (*(id) = 7, *(base) = 123, NNP_SE_FAST_STAT_KEY0(7))
#define nnp_kmod_sync_l2_bridge_ports_locked(d) assert(false)
#define nnp_l2_bridge_vid_allowed_locked(d, br, vid) true
static int nnp_drv_l2_fdb_del(struct nnp_driver *d, const struct nnp_l2_fdb_spec *s)
{
    struct nnp_l2_fdb_spec loc = *s;
    struct nnp_sdt1_l2_fdb_val val;
    u8 key[8];
    /* Mirror nnp_drv_l2_fdb_del's placeholder port, then use the real
     * compiler: an ordinary unicast spec rejects multicast destinations. */
    if (!loc.dst_port6)
        loc.dst_port6 = 1;
    assert(nnp_compile_sdt1_l2_fdb(&loc, 0, key, &val) == 0);
    assert(s->is_mc2uc == !!(s->dmac[0] & 1));
    assert(d == &drv && drv.fw_loaded);
    assert(ether_addr_equal(s->dmac, mac) || ether_addr_equal(s->dmac, group));
    ++deletes;
    return del_rc;
}
static int nnp_drv_l2_fdb_upsert_lru(struct nnp_driver *d, const struct nnp_l2_fdb_spec *s)
{
    struct nnp_sdt1_l2_fdb_val val;
    u8 key[8];
    assert(d == &drv && drv.fw_loaded && s->dst_port6 == 4);
    assert(nnp_compile_sdt1_l2_fdb(s, 0, key, &val) == 0);
    assert(s->is_mc2uc || s->stat_slot == NNP_SE_FAST_STAT_KEY0(7));
    ++writes;
    return add_rc;
}
'''
if 'nnp_l2_drop_key_locked(' in c:
    code += r'''
static const void *memchr_inv(const void *p, int value, size_t len)
{
    const u8 *b = p;
    for (size_t i = 0; i < len; ++i)
        if (b[i] != value)
            return b + i;
    return NULL;
}
'''
    code += section(c, 'static int nnp_l2_br_snap_find(', 'static bool nnp_l2_br_new_vid_used(')
code += section(c, 'static void nnp_l2_fdb_clear_slot_locked(', '/*\n * Seed ')
code += section(c[c.rindex('static void nnp_l2_fdb_flush_port_locked('):],
    'static void nnp_l2_fdb_flush_port_locked(', 'void nnp_kmod_flush_port_l2_fdb(')
code += function('static int nnp_l2_bridge_find_locked(')
code += function('static void nnp_l2_fdb_apply_one_locked(')
code += r'''
static void notify_group(struct nnp_kmod_priv *vpriv, u64 pm, unsigned nw_cnt)
{
    int match = 0;
    struct nnp_l2_fdb_spec spec = { .vid12 = multicast.vid12 };
    memcpy(spec.dmac, group, 6);
    multicast.port_mask = pm;
    multicast.non_wired_ifidx[0] = nw_cnt ? 11 : 0;
'''
code += section(c, 'if (hweight64(pm) == 1U && nw_cnt == 0U &&',
                '\n\t\t\t}\n\t\t\tmutex_unlock(')
code += r'''
}

static void seed(u16 vid)
{
    memset(&dev, 0, sizeof(dev));
    drv = (struct nnp_driver){ .fw_loaded = true, .l2_fdb_installed = 1 };
    dev.v2_drv = &drv;
    dev.l2_br_ifindex = 1;
    dev.l2_bridges[0].active = dev.l2_bridges[0].is_primary = true;
    dev.l2_bridges[0].br_ifindex = 1;
    unicast.active = unicast.has_stat = true;
    unicast.stat_id = 7;
    unicast.vid12 = unicast.br_raw_vid = vid;
    unicast.br_ifindex = 1;
    unicast.hw_port = NNP_NNP_FTTR_UNI_PORT;
    unicast.ifindex = 9;
    memcpy(unicast.dmac, mac, 6);
    multicast.vid12 = vid;
    multicast.br_ifindex = 1;
    memcpy(multicast.addr, group, 6);
    deletes = writes = freed = add_rc = 0;
    del_rc = -EIO;
}

static void flush(unsigned which)
{
    switch (which) {
    case 0: nnp_l2_fdb_flush_bridge_locked(&dev, 1); break;
    case 1: nnp_l2_fdb_flush_ifindex_locked(&dev, 9); break;
    case 2: nnp_l2_fdb_flush_port_locked(&dev, NNP_NNP_FTTR_UNI_PORT); break;
    case 3: nnp_l2_fdb_flush_all_locked(&dev); break;
    default: assert(false);
    }
}

static void capacity(bool full)
{
    struct nnp_l2_fdb_event ev = {
        .is_add = true, .br_ifindex = 1, .ifindex = 8,
        .hw_port = 4, .vid12 = 23, .br_raw_vid = 23
    };
    seed(23);
    memcpy(ev.dmac, mac, 6);
    if (full) {
        for (unsigned i = 1; i < ARRAY_SIZE(dev.l2_fdb_shadow); ++i) {
            dev.l2_fdb_shadow[i].active = true;
            dev.l2_fdb_shadow[i].vid12 = 23 + i;
        }
        ev.dmac[5] = 2;
    } else {
        /* Matching key without a stat. The tentative new slot is ours
         * to release on error, but its old destination stays live. */
        unicast.has_stat = false;
    }
    add_rc = -EIO;
    nnp_l2_fdb_apply_one_locked(&dev, &ev);
    assert(unicast.active && unicast.has_stat == full && unicast.hw_port == 56);
    assert(ether_addr_equal(unicast.dmac, mac));
    assert(writes == !full && freed == !full && !deletes);
}

int main(void)
{
    capacity(true);
    capacity(false);
    for (unsigned i = 0; i < 4; ++i) {
        seed(23);
        flush(i);
        assert(deletes == 1 && !freed && unicast.active && unicast.has_stat);
        assert(unicast.stat_id == 7 && unicast.br_ifindex == 1 && unicast.vid12 == 23);
        del_rc = i % 2 ? 0 : -ENOENT;
        flush(i);
        flush(i);
        assert(deletes == 2 && freed == 1 && !unicast.active && !unicast.has_stat);
    }
    seed(23);
    multicast.active = true;
    notify_group(&dev, 0, 0);
    assert(multicast.active && multicast.br_ifindex == 1 && deletes == 1);

#ifdef NNP_L2_FLUSH_ATTEMPTS
    /* A fresh switchdev ADD can replace the old SDT1 key, but only if
     * the hardware actually accepted it. */
    for (int fail = 0; fail < 2; ++fail) {
        struct nnp_l2_fdb_event ev = {
            .is_add = true, .br_ifindex = 1, .ifindex = 8,
            .hw_port = 4, .vid12 = 23, .br_raw_vid = 23
        };
        seed(23);
        flush(1);
        memcpy(ev.dmac, mac, 6);
        add_rc = fail ? -EIO : 0;
        nnp_l2_fdb_apply_one_locked(&dev, &ev);
        assert(writes == 1 && !freed);
        del_rc = 0;
        assert(nnp_l2_retry_flushes_locked(&dev));
        assert(!nnp_l2_retry_flushes_locked(&dev));
        assert(deletes == 1U + fail && freed == (unsigned)fail);
        assert(unicast.active == !fail);
        if (!fail)
            assert(unicast.hw_port == 4 && unicast.stat_id == 7 &&
                   unicast.has_stat && unicast.last_active_jiffies == jiffies);
    }
    /* Exhausted retries retain ownership. A later explicit delete works. */
    seed(23);
    flush(3);
    for (unsigned i = 0; i < 20; ++i)
        assert(!nnp_l2_retry_flushes_locked(&dev));
    assert(deletes == 4 && !freed && unicast.active && dev.l2_flush_pending);
    del_rc = -ENOENT;
    flush(1);
    assert(freed == 1 && !unicast.active && deletes == 5);

    seed(23);
    unicast.has_stat = false;
    flush(2);
    del_rc = 0;
    assert(nnp_l2_retry_flushes_locked(&dev) && !unicast.active && !freed);

    for (int hardware = 0; hardware < 2; ++hardware) {
        seed(23);
        unicast.active = false;
        multicast.active = true;
        multicast.port_mask = 1ULL << 3;
        multicast.non_wired_ifidx[0] = 17;
        flush(0);
        assert(multicast.active && multicast.br_ifindex == 1 && !multicast.port_mask);
        assert(!multicast.non_wired_ifidx[0] && nnp_l2_vid_retiring_locked(&dev, 23));
        notify_group(&dev, 1ULL << 4, !hardware);
        del_rc = 0;
        assert(nnp_l2_retry_flushes_locked(&dev));
        assert(multicast.active && multicast.port_mask == (1ULL << 4));
        assert(deletes == (hardware ? 1U : 3U) && writes == (unsigned)hardware);
        notify_group(&dev, 0, 0);
        assert(!multicast.active);
    }
    /* An old VID cannot become a new primary, a trunk or its no-FDB sink. */
    for (int kind = 0; kind < 4; ++kind) {
        u16 vid = kind == 0 ? 0 : 4094;
        u16 sink = kind == 2 ? vid : 4090;
        u64 mask = 0x18;
        seed(vid);
        if (kind == 3) {
            unicast.active = false;
            multicast.active = true;
        }
        flush(0);
        dev.l2_sync_new[0].active = true;
        dev.l2_sync_new[0].br_ifindex = 2;
        dev.l2_sync_new[0].untagged_vid12 = kind == 2 ? 23 : vid;
        dev.l2_sync_new[0].subif_only = kind != 0;
        dev.l2_sync_cands[0].br_ifindex = 2;
        dev.l2_sync_cands[0].subif_hp_mask = 0x18;
        dev.l2_sync_new[1].active = dev.l2_sync_new[1].subif_only = true;
        dev.l2_sync_new[1].br_ifindex = 3;
        dev.l2_sync_new[1].untagged_vid12 = 25;
        dev.l2_sync_old[1] = dev.l2_sync_new[1];
        dev.l2_sync_cands[1].br_ifindex = 3;
        dev.l2_sync_cands[1].subif_hp_mask = 0x10;
        nnp_l2_defer_retiring_vids_locked(&dev, 2, &sink, &mask);
        assert(!dev.l2_sync_new[0].active && dev.l2_sync_new[1].active);
        assert(mask == 0x10 && sink == (kind == 2 ? 0 : 4090));
        del_rc = 0;
        assert(nnp_l2_retry_flushes_locked(&dev));
        assert(!dev.l2_flush_pending && !nnp_l2_vid_retiring_locked(&dev, vid));
    }
#endif
    puts("PASS SDT1 FDB/MDB delete, bounded retry, replacement and VID ownership");
}
'''
with tempfile.TemporaryDirectory() as temp:
    binary = str(Path(temp) / 'test_l2_flush')
    subprocess.run([*shlex.split(os.environ.get('CC', 'cc')), '-std=gnu11',
                    '-Wall', '-Werror', '-O2', '-I', str(src), '-x', 'c', '-',
                    str(src / 'nnp_zcam5120.c'), '-o', binary],
                   input=code, text=True, check=True)
    subprocess.run([binary], check=True)

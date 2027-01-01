# SPDX-License-Identifier: GPL-2.0-only
"""Exercise wired FDB deletion and ageing with changing Linux bridge owners."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path, help='path to package/kernel/nnp/src')
src = parser.parse_args().source
kmod = (src / 'nnp_kmod.c').read_text(encoding='utf8')
state = (src / 'nnp_kmod.h').read_text(encoding='utf8')


def section(text, first, last):
    start = text.index(first)
    return text[start:text.index(last, start) + len(last)] + '\n'


harness = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint64_t u64;
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define READ_ONCE(x) (x)
#define ether_addr_equal(a,b) (!memcmp(a, b, 6))
#define NNP_NNP_FTTR_UNI_PORT 56U
#define NNP_SE_FAST_STAT_KEY0(id) (id)
struct list_head { void *next, *prev; };
struct work_struct { int dummy; };
struct delayed_work { struct work_struct work; };
struct nnp_l2_fdb_spec {
    u8 dmac[6], dst_port6, tm_qid3, vlan_op;
    u16 vid12, stat_slot;
    bool static_pin, push_comp_0703, is_mc2uc;
};
struct driver { bool fw_loaded; unsigned l2_fdb_installed; };
struct nnp_kmod_priv {
    struct { int datapath_lock; } base;
    struct driver *v2_drv;
    struct delayed_work l2_fdb_age_work;
    void *l2_fdb_wq;
    u16 l2_subif_sink_vid12;
'''
harness += state[state.index('int l2_br_ifindex;'):state.index('u16 port_default_vid12[')]
harness += section(state, 'bool l2_fdb_work_busy;', '} mdb_shadow[32];')
harness += '};\n'
harness += section(kmod, 'struct nnp_l2_fdb_event {', '\n};')
harness += r'''
enum { PVID = 17, SUBIF = 23, OLD = 2, NEW = 3, LAN = 5, HZ = 100 };
static struct driver drv = { true, 1 };
static struct nnp_kmod_priv dev;
static unsigned long jiffies;
static int deletes, freed, refreshes, expires, failures, rcu;
static u16 key;
#define nnp_kmod_sync_l2_bridge_ports_locked(p) assert(0)
#define nnp_ft_stat_slot_alloc_locked(p,id,pkts) (*(id) = 7, *(pkts) = 0, 7)
#define nnp_ft_stat_slot_free_locked(p,id) do { assert((id) == 7); ++freed; } while (0)
#define nnp_drv_l2_fdb_upsert_lru(d,s) (assert((s)->vid12 == key), 0)
#define nnp_drv_l2_fdb_del(d,s) (assert((s)->vid12 == key), ++deletes, 0)
#define nnp_se_fast_stat_read(p,id,pkts,bytes) (*(pkts) = 1, *(bytes) = 64, 0)
#define container_of(p,t,m) ((t *)((char *)(p) - offsetof(t, m)))
#define to_delayed_work(w) container_of(w, struct delayed_work, work)
#define time_after(a,b) ((long)((b) - (a)) < 0)
#define queue_work(q,w) assert(0) /* No resync expected for these entries. */
#define queue_delayed_work(q,w,t) ((void)0)
struct net_device { int ifindex; struct net_device *master; };
static struct net_device old_br = { OLD, NULL }, new_br = { NEW, NULL }, port = { LAN, NULL };
static bool move_on_unlock;
#define mutex_lock(l) assert(++*(l) == 1)
#define mutex_unlock(l) do { assert(--*(l) == 0); if (move_on_unlock) port.master = &new_br; } while (0)
#define rcu_read_lock() assert(++rcu == 1)
#define rcu_read_unlock() assert(--rcu == 0)
static struct net_device *lookup(int ifindex) { assert(rcu && ifindex == LAN); return &port; }
#define dev_get_by_index_rcu(ns,i) lookup(i)
#define netif_is_bridge_port(d) ((d)->master != NULL)
#define netdev_master_upper_dev_get_rcu(d) ((d)->master)
#define netif_is_bridge_master(d) ((d) == &old_br || (d) == &new_br)
#define br_vlan_enabled(d) true
#define br_vlan_get_pvid_rcu(d,v) (*(v) = PVID, 0)
enum { SWITCHDEV_FDB_ADD_TO_BRIDGE, SWITCHDEV_FDB_DEL_TO_BRIDGE };
struct switchdev_notifier_fdb_info { int info; const u8 *addr; u16 vid; bool offloaded; };
static void call_switchdev_notifiers(int event, struct net_device *ndev, int *p, void *extack)
{
    struct switchdev_notifier_fdb_info *info = container_of(p, struct switchdev_notifier_fdb_info, info);
    assert(rcu && !dev.base.datapath_lock && ndev == &port && !extack);
    assert(info->vid == PVID && info->addr[0] == 2);
    if (event == SWITCHDEV_FDB_ADD_TO_BRIDGE) { assert(info->offloaded); ++refreshes; }
    else { assert(!info->offloaded && event == SWITCHDEV_FDB_DEL_TO_BRIDGE); ++expires; }
}
'''
if 'static bool nnp_l2_shadow_vid_busy_locked(' in kmod:
    harness += section(kmod, 'static bool nnp_l2_shadow_vid_busy_locked(', '\n}')
harness += section(kmod, 'static int nnp_l2_bridge_find_locked(', '\n}')
harness += section(kmod, 'static bool nnp_l2_bridge_vid_allowed_locked(', '\n}')
harness += section(kmod, 'static void nnp_l2_fdb_clear_slot_locked(', '\n}')
if 'static bool nnp_l2_retry_flushes_locked(' in kmod:
    harness += r'''
static const void *memchr_inv(const void *ptr, int byte, size_t len)
{
    const unsigned char *p = ptr;
    for (size_t i = 0; i < len; ++i)
        if (p[i] != (unsigned char)byte) return p + i;
    return NULL;
}
'''
    harness += section(kmod, '#define NNP_L2_FLUSH_ATTEMPTS', '\n')
    for name in ('nnp_l2_drop_key_locked', 'nnp_l2_fdb_drop_slot_locked',
                 'nnp_l2_mdb_drop_slot_locked', 'nnp_l2_retry_flushes_locked'):
        harness += section(kmod, 'static bool ' + name + '(', '\n}')
harness += section(kmod, 'static void nnp_l2_fdb_apply_one_locked(', '\n}')
harness += section(kmod, 'static void nnp_l2_fdb_age_work_fn(', '\n}')

harness += r'''
static struct nnp_l2_fdb_event seed(bool subif)
{
    struct nnp_l2_fdb_event ev = { .is_add = true, .dmac = {2}, .hw_port = LAN,
        .ifindex = LAN, .br_ifindex = OLD, .br_raw_vid = PVID, .subif_vid = subif ? SUBIF : 0 };
    memset(&dev, 0, sizeof(dev));
    dev.v2_drv = &drv;
    dev.l2_br_ifindex = 1;
    dev.l2_bridges[0].active = dev.l2_bridges[0].is_primary = true;
    dev.l2_bridges[0].br_ifindex = 1;
    dev.l2_bridges[1].active = true;
    dev.l2_bridges[1].br_ifindex = OLD;
    dev.l2_bridges[1].subif_only = subif;
    dev.l2_bridges[1].untagged_vid12 = key = subif ? SUBIF : NNP_L2_PSEUDO_VID_TOP;
    deletes = freed = refreshes = expires = 0;
    jiffies = 10;
    port.master = &old_br;
    move_on_unlock = false;
    nnp_l2_fdb_apply_one_locked(&dev, &ev);
    assert(dev.l2_fdb_shadow[0].active && dev.l2_fdb_shadow[0].br_raw_vid == PVID);
    return ev;
}

static void check_del(bool subif, bool detached)
{
    struct nnp_l2_fdb_event ev = seed(subif);
    /* Same hardware key, new Linux row. The DEL for the old PVID arrives late. */
    ev.br_raw_vid = 0;
    nnp_l2_fdb_apply_one_locked(&dev, &ev);
    assert(dev.l2_fdb_shadow[0].vid12 == key && !dev.l2_fdb_shadow[0].br_raw_vid);
    ev.is_add = false;
    ev.br_raw_vid = PVID;
    if (detached) ev.br_ifindex = 0;
    nnp_l2_fdb_apply_one_locked(&dev, &ev);
    if (deletes || freed || !dev.l2_fdb_shadow[0].active) {
        fprintf(stderr, "FAIL stale DEL (subif=%d detached=%d)\n", subif, detached);
        ++failures;
        return;
    }
    ev.br_raw_vid = 0;
    nnp_l2_fdb_apply_one_locked(&dev, &ev);
    assert(deletes == 1 && freed == 1 && !dev.l2_fdb_shadow[0].active);
}

static void check_retired_bridge(bool subif)
{
    struct nnp_l2_fdb_event ev = seed(subif);
    /* Port and effective key are unchanged, but the bridge is now NEW. */
    dev.l2_bridges[1].br_ifindex = NEW;
    dev.l2_fdb_shadow[0].br_ifindex = NEW;
    ev.is_add = false;
    nnp_l2_fdb_apply_one_locked(&dev, &ev);
    if (deletes || freed || !dev.l2_fdb_shadow[0].active) {
        fprintf(stderr, "FAIL retired bridge DEL (subif=%d)\n", subif);
        ++failures;
        return;
    }
    ev.br_ifindex = NEW;
    nnp_l2_fdb_apply_one_locked(&dev, &ev);
    assert(deletes == 1 && freed == 1 && !dev.l2_fdb_shadow[0].active);
}

static void check_retired_tag(void)
{
    struct nnp_l2_fdb_event ev = seed(false);
    /* The bridge is gone, but a PVID row still owns its pseudo-VID.
     * A late tagged DEL with the same hardware key is not its owner. */
    dev.l2_bridges[1].active = false;
    ev.is_add = false;
    ev.vid12 = ev.br_raw_vid = key;
    nnp_l2_fdb_apply_one_locked(&dev, &ev);
    if (deletes || freed || !dev.l2_fdb_shadow[0].active) {
        fprintf(stderr, "FAIL retired bridge tagged DEL\n");
        ++failures;
        return;
    }
    ev.vid12 = 0;
    ev.br_raw_vid = PVID;
    nnp_l2_fdb_apply_one_locked(&dev, &ev);
    assert(deletes == 1 && freed == 1 && !dev.l2_fdb_shadow[0].active);
}

static void check_age(bool moved)
{
    seed(false);
    move_on_unlock = moved;
    nnp_l2_fdb_age_work_fn(&dev.l2_fdb_age_work.work);
    assert(!rcu && !deletes && dev.l2_fdb_shadow[0].ext_learned);
    jiffies += 300 * HZ + 1;
    nnp_l2_fdb_age_work_fn(&dev.l2_fdb_age_work.work);
    assert(!rcu && deletes == 1 && freed == 1);
    if (refreshes != !moved || expires != !moved) {
        fprintf(stderr, "FAIL bridge owner (moved=%d refreshes=%d expires=%d)\n", moved, refreshes, expires);
        ++failures;
    }
}

int main(void)
{
    check_del(false, false);
    check_del(false, true);
    check_del(true, false);
    check_del(true, true);
    check_retired_bridge(false);
    check_retired_bridge(true);
    check_retired_tag();
    check_age(false);
    check_age(true);
    if (failures) return 1;
    puts("PASS wired FDB raw VID ownership and bridge ageing");
}
'''

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path / 'test.c').write_text(harness, encoding='utf8')
    subprocess.run([os.getenv('CC', 'cc'), '-std=gnu11', '-O2', '-Wall', '-Wextra',
                    '-Werror', 'test.c', '-o', 'test'], cwd=path, check=True)
    subprocess.run([str(path / 'test')], cwd=path, check=True)

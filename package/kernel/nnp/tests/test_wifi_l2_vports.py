# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the live Wi-Fi bridge sync against recorded SDT0 port writes."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path, help='path to package/kernel/nnp/src')
src = parser.parse_args().source
api = (src / 'nnp_ext_api.h').read_text(encoding='utf8')
wifi = (src / 'nnp_wifi_accel.c').read_text(encoding='utf8')


def section(text, start, stop):
    pos = text.index(start)
    return text[pos:text.index(stop, pos)]


harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define BIT_ULL(n) (1ULL << (n))
'''
harness += section(api, '#define NNP_WIFI_VPORT_BAND0', '#define NNP_WIFI_MAX_MLO_LINKS')
harness += section(api, '#define NNP_WIFI_132_RX_VPORT_BASE', '\n') + '\n'
harness += section(wifi, 'struct nnp_wifi_vport_state {', 'struct nnp_wifi_peer_entry {')
harness += r'''
struct nnp_wifi_accel_state {
    struct nnp_wifi_vport_state vports[NNP_WIFI_MAX_BANDS];
    struct nnp_wifi_vap_entry vaps[NNP_WIFI_MAX_VAPS];
};
struct nnp_driver { bool fw_loaded; };
struct nnp_kmod_priv {
    struct { bool is_zx279132; } base;
    struct nnp_wifi_accel_state *wifi_accel;
    struct nnp_driver *v2_drv;
};
static struct nnp_wifi_accel_state st;
static struct nnp_driver drv = { .fw_loaded = true };
static struct nnp_kmod_priv dev = { .wifi_accel = &st, .v2_drv = &drv };

struct list_head { struct net_device *dev; struct list_head *next; };
struct net_device {
    int ifindex;
    bool ieee80211_ptr, is_bridge;
    struct net_device *bridge;
    struct list_head *lower;
};
static struct net_device net[6];
static int init_net, rcu;
#define rcu_read_lock() assert(++rcu == 1)
#define rcu_read_unlock() assert(--rcu == 0)
#define netif_is_bridge_port(d) ((d)->bridge != NULL)
#define netif_is_bridge_master(d) ((d)->is_bridge)
#define netdev_master_upper_dev_get_rcu(d) ((d)->bridge)
#define netdev_for_each_lower_dev(br, d, it) \
    for ((it) = (br)->lower; (it) && ((d) = (it)->dev); (it) = (it)->next)

static struct net_device *dev_get_by_index_rcu(int *ns, int index)
{
    assert(ns == &init_net && rcu);
    return index > 0 && index < 6 ? &net[index] : NULL;
}

static uint64_t written[2], enabled[2];
static int record(struct nnp_driver *d, unsigned reg, u8 port, bool on)
{
    assert(d == &drv && !rcu && port < 64);
    written[reg] |= BIT_ULL(port);
    if (on) enabled[reg] |= BIT_ULL(port);
    else enabled[reg] &= ~BIT_ULL(port);
    return 0;
}

static int nnp_drv_set_port_l2_bridge_enable(struct nnp_driver *d, u8 p, bool on)
{
    return record(d, 0, p, on);
}

static int nnp_drv_set_port_tnl_rss_enable(struct nnp_driver *d, u8 p, bool on)
{
    return record(d, 1, p, on);
}

'''
harness += section(wifi, 'void nnp_wifi_sync_l2_bridge_vports_locked(', '\n}') + '\n}\n'
harness += r'''
static void check(int bridge, uint64_t expected)
{
    uint64_t ports = BIT_ULL(49) | BIT_ULL(50) | BIT_ULL(51) | BIT_ULL(16) | BIT_ULL(17);
    if (!dev.base.is_zx279132) ports |= BIT_ULL(53) | BIT_ULL(18);
    written[0] = written[1] = 0;
    nnp_wifi_sync_l2_bridge_vports_locked(&dev, bridge);
    assert(!rcu);
    for (unsigned i = 0; i < 2; ++i) {
        assert(written[i] == ports);
        assert((enabled[i] & BIT_ULL(51)) == (expected & BIT_ULL(51)));
        assert(enabled[i] == expected);
    }
}

int main(void)
{
    const uint64_t b0 = BIT_ULL(49) | BIT_ULL(16);
    const uint64_t b1 = BIT_ULL(50) | BIT_ULL(17);
    const uint64_t rx1 = BIT_ULL(51);
    const uint64_t rx2 = BIT_ULL(53) | BIT_ULL(18);
    struct list_head lower = { .dev = &net[3] };

    net[1] = (struct net_device){ .ifindex = 1, .is_bridge = true, .lower = &lower };
    net[2] = (struct net_device){ .ifindex = 2, .is_bridge = true };
    for (unsigned b = 0; b < 3; ++b) {
        net[3 + b].bridge = &net[1];
        net[3 + b].ieee80211_ptr = true;
        st.vports[b].registered = b < 2;
        st.vports[b].hw_port = NNP_WIFI_VPORT_BAND0 + b;
        st.vports[b].ifindex = 3 + b;
    }
    check(1, b0 | b1 | rx1);
    check(0, 0);
    st.vports[0].registered = 0;
    check(1, b1 | rx1);
    net[4].bridge = &net[2]; /* Only a guest bridge on band 1. */
    check(1, 0);
    st.vaps[0] = (struct nnp_wifi_vap_entry){ .active = 1, .band_idx = 1, .ifindex = 5 };
    check(1, b1 | rx1);
    st.vaps[0].active = 0;
    st.vports[1].ifindex = 0; /* No primary netdev yet, use the wireless lower. */
    check(1, b1 | rx1);

    st.vports[1].ifindex = 4;
    net[4].bridge = &net[1];
    st.vports[0].registered = st.vports[2].registered = 1;
    check(1, b0 | b1 | rx1 | rx2);
    net[5].bridge = &net[2]; /* Registered band 2 still controls logical port 51. */
    check(1, b0 | b1);
    net[5].bridge = &net[1];
    check(1, b0 | b1 | rx1 | rx2);
    st.vports[2].registered = 0;
    check(1, b0 | b1 | rx1); /* Drop 53 and 18 without clearing band 1 RX. */
    st.vports[0].registered = st.vports[1].registered = 0;
    check(1, 0);
    dev.base.is_zx279132 = true;
    st.vports[0].registered = st.vports[1].registered = 1;
    check(1, b0 | b1);
    check(0, 0);
    puts("PASS Wi-Fi L2/TNL port sync: dual, VAP, guest, tri, teardown and ZX279132");
}
'''

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path / 'test.c').write_text(harness, encoding='utf8')
    subprocess.run([os.getenv('CC', 'cc'), '-std=gnu11', '-O2', '-Wall', '-Wextra',
                    '-Werror', 'test.c', '-o', 'test'], cwd=path, check=True)
    subprocess.run([str(path / 'test')], cwd=path, check=True)

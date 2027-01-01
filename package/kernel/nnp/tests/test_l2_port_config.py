# SPDX-License-Identifier: GPL-2.0-only
"""Fault-inject wired bridge SDT0 updates, including the PON reset path."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path, help='path to package/kernel/nnp/src')
src = parser.parse_args().source.resolve()
kmod = (src / 'nnp_kmod.c').read_text(encoding='utf8')
core = (src / 'nnp_drv_core.c').read_text(encoding='utf8')
manifest = (src / 'nnp_manifest.c').read_text(encoding='utf8')


def section(text, begin, end):
    start = text.index(begin)
    return text[start:text.index(end, start)] + '\n'


def function(text, begin):
    return section(text, begin, '\n}') + '}\n'


harness = r'''
#include <assert.h>
#include <stdio.h>
#include "nnp_drv_core.h"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint64_t u64;
#define READ_ONCE(v) (v)
#define WRITE_ONCE(v, n) ((v) = (n))
#define BIT_ULL(p) (1ULL << (p))
#define dev_warn_ratelimited(...) ((void)0)
struct nnp_priv { u8 pon_hw_port; bool has_pon_port; };
struct nnp_kmod_priv {
    struct nnp_driver *v2_drv;
    u16 port_default_vid12[NNP_SDT0_MAX_PORTS];
    u64 l2_port_retry;
};
static struct nnp_driver driver;
static struct nnp_kmod_priv dev;
static u64 changed;
'''
harness += section(core, 'static uint16_t drv_le16(', 'static uint64_t drv_le64(')
harness += section(core, 'static int drv_commit_and_verify_eram_row(', 'static int drv_stream_iram')
harness += section(manifest, 'static void v2_put_le16(', 'uint32_t nnp_crc32_ieee(')
harness += function(manifest, 'int nnp_sdt0_build_port_row(')
harness += function(manifest, 'void nnp_sdt0_commit_shadow_row(')
harness += section(core, 'static int drv_sdt0_update_', 'int nnp_drv_set_port_tnl_rss_enable(')
sync = function(kmod, 'void nnp_kmod_sync_l2_bridge_ports_locked(')
combined = 'struct nnp_l2_port_updates {' in kmod
if combined:
    harness += section(kmod, 'struct nnp_l2_port_updates {', '};') + '};\n'
    harness += function(kmod, 'static void nnp_kmod_apply_l2_port_locked(')
else:
    harness += function(kmod, 'static void nnp_kmod_apply_port_default_vid_locked(')
harness += r'''
static void apply(u8 hp, bool en, bool comp, u16 want_vid, bool pon)
{
    struct nnp_kmod_priv *vpriv = &dev;
    struct nnp_priv p = { hp, pon }, *priv = &p;
'''
if combined:
    harness += '    struct nnp_l2_port_updates ports = {0};\n'
    harness += '    if (!pon) nnp_kmod_apply_l2_port_locked(vpriv, hp, en, comp, want_vid, &ports);\n'
    harness += section(sync, 'if (priv->has_pon_port)', 'if (ports.changed_port_mask)')
    harness += '    changed = ports.changed_port_mask;\n'
else:
    # Feed the original GE and PON call sites the same requested values.
    harness += r'''
    struct nnp_driver *drv = vpriv->v2_drv;
    u64 changed_port_mask = 0;
    if (!pon) {
        if (comp) nnp_drv_set_port_comp_lan_0703_enable(drv, hp, true);
'''
    harness += section(sync, '(void)nnp_drv_set_port_l2_bridge_enable(drv, hp, en);', 'rcu_read_lock();')
    harness += '    }\n'
    harness += section(sync, 'if (priv->has_pon_port)', 'if (changed_port_mask != 0ULL)')
    harness += '    changed = changed_port_mask;\n'

harness += r'''
}
#define EN NNP_FW_BF_SDT0_W2_L2_BRIDGE_EN_MASK
#define DENY NNP_FW_BF_SDT0_W2_L2_NON_IP_DENY_MASK
#define COMP NNP_FW_BF_SDT0_W2_COMP_LAN_0703_MASK
#define OTHER 0x87d5a321U /* FTTR, xlate, WOE, roam, physical port, policer */
enum fault { NONE, WRITE_VID, STALE_READ, DEAD, BAD_READ };
static enum fault fault;
static u8 row[16], port;
static unsigned writes, reads;
static u16 target;

static int write_row(void *ctx, uint32_t base, uint32_t index, const u8 data[16])
{
    assert(ctx == &dev && base == 5 && index == port);
    ++writes;
    if (fault == DEAD || (fault == WRITE_VID && drv_le16(data + 4) == target))
        return -EIO;
    memcpy(row, data, sizeof(row));
    return 0;
}

static int read_row(void *ctx, uint32_t base, uint32_t index, u8 data[16])
{
    assert(ctx == &dev && base == 5 && index == port);
    ++reads;
    memcpy(data, row, sizeof(row));
    if (fault == BAD_READ || (fault == STALE_READ && reads == 1))
        data[4] ^= 1;
    return 0;
}

static void seed(u8 hp, uint32_t bits, u16 vid)
{
    struct nnp_parsed_manifest *mf = &driver.manifest;
    memset(&driver, 0, sizeof(driver));
    memset(&dev, 0, sizeof(dev));
    dev.v2_drv = &driver;
    dev.port_default_vid12[hp] = vid;
    driver.fw_loaded = true;
    driver.hw_ctx = &dev;
    driver.hw_ops.eram_write_row16 = write_row;
    driver.hw_ops.eram_read_row16_rev = read_row;
    mf->hdr.abi_major = NNP_FW_ABI_MAJOR;
    mf->hdr.abi_minor = NNP_FW_ABI_MINOR;
    mf->hdr.sdt0_eram_depth = NNP_SDT0_MAX_PORTS;
    mf->hdr.sdt0_eram_base_blk = 5;
    mf->hdr.supported_feature_mask = NNP_FEAT_INGRESS_PARSE;
    assert(!nnp_sdt0_build_port_row(mf, hp, NNP_FEAT_INGRESS_PARSE,
                                    vid, 0x8175, OTHER | bits, 1536, 11, row));
    nnp_sdt0_commit_shadow_row(&driver.sdt0_mgr, hp, NNP_FEAT_INGRESS_PARSE, row);
    writes = reads = 0;
    fault = NONE;
    port = hp;
}

static void check(uint32_t bits, u16 vid, unsigned commits)
{
    assert(drv_le32(row + 8) == (OTHER | bits));
    assert(drv_le16(row + 4) == vid && dev.port_default_vid12[port] == vid);
    assert(!memcmp(row, driver.sdt0_mgr.rows[port], sizeof(row)));
    assert(drv_le16(row + 6) == 0x8175 && drv_le16(row + 12) == 1536);
    assert(drv_le16(row + 14) == 11 + commits);
    assert(driver.sdt0_mgr.active_feat_mask[port] == NNP_FEAT_INGRESS_PARSE);
    assert(driver.sdt0_toggle_commits == commits);
}

int main(void)
{
    /* A secondary bridge or sink VID must never come up on stale VID zero. */
    seed(3, DENY, 0);
    target = 4094;
    fault = WRITE_VID;
    apply(port, true, false, target, false);
    assert(!(drv_le32(row + 8) & EN));
    check(DENY, 0, 1);
    assert(changed == BIT_ULL(port) && dev.l2_port_retry == changed);
    fault = NONE;
    writes = reads = 0;
    apply(port, true, false, target, false);
    check(EN, target, 2);
    assert(!dev.l2_port_retry && changed == BIT_ULL(port));
    apply(port, true, false, target, false);
    check(EN, target, 2);
    assert(writes == 1 && reads == 1 && !changed);

    seed(4, EN, 23);
    fault = STALE_READ;
    apply(port, true, false, 4093, false);
    check(DENY, 0, 1);
    assert(dev.l2_port_retry == BIT_ULL(port) && changed == BIT_ULL(port));

    /* Readback and the recovery readback both fail. Keep the last confirmed
     * software state, leave the disabled row in place and force a fresh write
     * even if the next request matches the shadow. */
    seed(5, EN, 4089);
    fault = BAD_READ;
    apply(port, true, false, 4093, false);
    assert(!(drv_le32(row + 8) & EN));
    assert(dev.port_default_vid12[port] == 4089 && !driver.sdt0_toggle_commits);
    assert(dev.l2_port_retry == BIT_ULL(port) && changed == BIT_ULL(port));
    fault = NONE;
    writes = reads = 0;
    apply(port, true, false, 4089, false);
    check(EN, 4089, 1);
    assert(writes == 1 && reads == 1 && !dev.l2_port_retry);

    seed(6, EN, 23);
    fault = DEAD;
    apply(port, false, false, 0, true);
    check(EN, 23, 0);
    assert(dev.l2_port_retry == BIT_ULL(port) && changed == BIT_ULL(port));
    fault = NONE;
    apply(port, false, false, 0, true);
    check(DENY, 0, 1);
    assert(!dev.l2_port_retry);

    seed(1, DENY, 4091);
    apply(port, true, true, 0, false);
    check(EN | COMP, 0, 1);
    assert(writes == 1 && reads == 1);
    apply(port, true, false, 4094, false);
    check(EN, 4094, 2);
    assert(writes == 2 && reads == 2);

    seed(56, DENY, 0);
    apply(port, true, false, 0, false);
    check(EN, 0, 1);
    assert(nnp_drv_set_port_default_vid(&driver, port, 4095) == -EINVAL);
    assert(nnp_drv_set_port_default_vid(&driver, 64, 0) == -EINVAL);
    assert(!nnp_drv_set_port_l2_bridge_enable(&driver, port, false));
    check(DENY, 0, 2);
    puts("PASS SDT0 bridge row, VID, 0703, FTTR, PON, write/read faults and retry");
}
'''

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path / 'test.c').write_text(harness, encoding='utf8')
    subprocess.run([*shlex.split(os.getenv('CC', 'cc')), '-std=gnu11', '-O2',
                    '-Wall', '-Wextra', '-Werror', '-I', str(src), 'test.c',
                    '-o', 'test'], cwd=path, check=True)
    subprocess.run([str(path / 'test')], cwd=path, check=True)

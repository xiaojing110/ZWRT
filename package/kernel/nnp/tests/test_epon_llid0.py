# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the live PON resolver, offload parser and SDT4 encoder on a host."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path, help='path to package/kernel/nnp/src')
src = parser.parse_args().source.resolve()


def function(name, signature):
    text = (src / name).read_text(encoding='utf8')
    start = text.index(signature)
    return text[start:text.index('\n}', start) + 2]


# Extract the kernel-only PON branch, including the fallback path. Exercise
# both direct SDT4 encoding and the non-DDR driver's next-hop preparation.
flow = (src / 'nnp_flow_offload.c').read_text(encoding='utf8')
start = flow.index('u16 qid9 = 0U, gem_id = 0U;', flow.index('pa->out_port == vpriv->base.pon_hw_port'))
branch = flow[start:flow.index('\n\t}', start)]
harness = r'''
#include <assert.h>
#include <stdio.h>
#include "nnp_pon.h"
#include "nnp_drv_core.h"
#include "zte_pon_uapi.h"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define NNP_PON_MAX_GEMS 2U
#define NNP_XLATE_NOINLINE
#define spin_lock_irqsave(l, f) do { (f) = 0; assert(!(*(l))++); } while (0)
#define spin_unlock_irqrestore(l, f) assert(!(f) && --(*(l)) == 0)
#define nnp_pon_sync_carrier(p) assert(!(p)->lock)
struct nnp_pon_gem_cfg { bool valid, upstream_en; u16 gem_port_id, tcont_idx, prio_qid; };
struct nnp_pon_ctx {
    int lock;
    u8 pon_mode, epon_llid_idx, onu_state;
    bool mac_initialized, disabled, emergency_stop, service_ready, data_tx_enabled;
    u16 epon_assigned_llid, default_data_gem, default_tcont, default_qid, flow_count;
    u32 active_data_meta4;
    struct zte_pon_flow uapi_flows[ZTE_PON_MAX_FLOWS];
    struct nnp_pon_gem_cfg gems[NNP_PON_MAX_GEMS];
};
struct nnp_priv { bool has_pon_port; struct nnp_pon_ctx *pon; };
struct ctx { struct nnp_priv base; const struct nnp_driver *v2_drv; };
''' + function('nnp_pon.c', 'int nnp_pon_encode_epon_tx_meta4(') + '\n' + \
    function('nnp_drv_core.c', 'int nnp_pon_upsert_uapi_flow(') + '\n' + \
    function('nnp_drv_core.c', 'int nnp_pon_lookup_gem_by_vlan(') + '\n' + \
    function('nnp_drv_core.c', 'static int drv_prepare_pon_nh_if_needed(') + '\n' + \
    function('nnp_xlate.c', 'static NNP_XLATE_NOINLINE int\nxl_prepare_nh_pon(') + '\n' + \
    function('nnp_pon_hw.c', 'void nnp_pon_epon_sync_data_tx_locked(') + '\n' + \
    function('nnp_pon_hw.c', 'int nnp_pon_resolve_offload_uplink(') + r'''

static int parse(struct ctx *vpriv, struct nnp_nh_spec *v2_nh)
{
    struct { u8 out_port; } port = {6}, *pa = &port;
    bool needs_nh = false;
    int ret;
    ''' + branch + r'''
    assert(needs_nh);
    return 0;
}

static int encode(const struct nnp_nh_spec *nh)
{
    struct nnp_sdt4_nh_encap_val row;
    u8 key[4];
    int rc = nnp_compile_sdt4_nh(1, nh, 1, key, &row);
    if (!rc) {
        const u8 *p = (const u8 *)&row;
        u32 w0 = p[0] | (p[1] << 8) | (p[2] << 16) | ((u32)p[3] << 24);
        assert(w0 == (NNP_NH_W0_SW_VALID | NNP_NH_W0_PON_UPLINK | NNP_NH_W0_PPPOE_PUSH |
                      NNP_NH_W0_VLAN_PUSH | ((u32)nh->pon_qid9 << NNP_NH_W0_PON_QID9_SHIFT) |
                      (nh->pon_llid0 ? NNP_FW_BF_NH_W0_PON_LLID0_MASK : 0U) | 6U));
        assert((p[30] | (p[31] << 8)) == nh->pon_gem_id);
    }
    return rc;
}

int main(void)
{
    const u8 epon[] = {NNP_PON_MODE_10GEPON_ASYM, NNP_PON_MODE_EPON, NNP_PON_MODE_10GEPON_SYM};
    const u8 itu[] = {NNP_PON_MODE_GPON, NNP_PON_MODE_XGPON, NNP_PON_MODE_XGSPON};
    struct nnp_pon_ctx p = {.mac_initialized = true, .service_ready = true, .onu_state = 5};
    static struct nnp_driver drv;
    struct ctx ctx = {.base = {true, &p}, .v2_drv = &drv};
    struct nnp_nh_spec nh = {.outer_tci = 41, .vlan_op = 1, .pppoe_push = 1, .pppoe_sid = 1};
    struct nnp_nh_spec unset = nh;
    u16 qid, gem;

    drv.pon_hw_port = 6;
    drv.pon.present_in_fw = true;
    unset.dst_port6 = 6;
    unset.pon_uplink = 1;
    assert(encode(&unset) == -EINVAL);
    assert(drv_prepare_pon_nh_if_needed(&drv, &unset) == -ENOENT);
    for (unsigned m = 0; m < sizeof(epon); m++) {
        p.pon_mode = epon[m];
        for (p.epon_llid_idx = 0; p.epon_llid_idx < 8; p.epon_llid_idx++) {
            nnp_pon_epon_sync_data_tx_locked(&p);
            assert(!parse(&ctx, &nh));
            assert(nh.pon_gem_id == p.epon_llid_idx && nh.pon_qid9 == p.epon_llid_idx * 16);
            assert(!encode(&nh));
            assert(!drv_prepare_pon_nh_if_needed(&drv, &nh) && !encode(&nh));
            assert(!xl_prepare_nh_pon(&drv, &nh) && !encode(&nh));
        }
    }
    p.epon_llid_idx = 0;
    nnp_pon_epon_sync_data_tx_locked(&p);
    p.default_qid = 15;
    assert(!parse(&ctx, &nh) && !encode(&nh));
    nh.pon_qid9 = 16;
    assert(encode(&nh) == -EINVAL);
    assert(!parse(&ctx, &nh));
    nh.pon_gem_id = 1;
    assert(encode(&nh) == -EINVAL);
    p.default_tcont = 1;
    assert(!parse(&ctx, &nh) && encode(&nh) == -EINVAL);
    p.default_tcont = p.default_qid = 0;
    assert(!parse(&ctx, &nh) && !encode(&nh));
    nh.woe_routed = 1;
    assert(encode(&nh) == -EINVAL);
    nh.woe_routed = 0;
    nh.dst_port6 = 1;
    assert(encode(&nh) == -EINVAL);
    nh.dst_port6 = 6;
    nh.pon_qid9 = 512;
    assert(encode(&nh) == -EINVAL);

    for (unsigned m = 0; m < sizeof(itu); m++) {
        p.pon_mode = itu[m];
        p.default_data_gem = 0;
        assert(nnp_pon_resolve_offload_uplink(&ctx.base, 41, &qid, &gem) == -EAGAIN);
        p.default_data_gem = 0xffff;
        assert(nnp_pon_resolve_offload_uplink(&ctx.base, 41, &qid, &gem) == -EAGAIN);
        p.default_data_gem = 0x123;
        assert(!parse(&ctx, &nh) && nh.pon_gem_id == 0x123 && !encode(&nh));
    }
    p.pon_mode = epon[0];
    nnp_pon_epon_sync_data_tx_locked(&p);
    assert(!parse(&ctx, &nh) && !encode(&nh));
    assert(nnp_pon_upsert_uapi_flow(&drv, 41, 0, 0) == -EINVAL);
    assert(!nnp_pon_upsert_uapi_flow(&drv, 41, 0x321, 7));
    assert(!drv_prepare_pon_nh_if_needed(&drv, &nh));
    assert(nh.pon_gem_id == 0 && nh.pon_qid9 == 0 && !encode(&nh));
    assert(!xl_prepare_nh_pon(&drv, &nh));
    assert(nh.pon_gem_id == 0 && nh.pon_qid9 == 0 && !encode(&nh));
    {
        struct nnp_nh_spec xl_unset = unset;
        assert(!xl_prepare_nh_pon(&drv, &xl_unset));
        assert(xl_unset.pon_gem_id == 0x321 && xl_unset.pon_qid9 == 7 && !encode(&xl_unset));
    }
    assert(!drv_prepare_pon_nh_if_needed(&drv, &unset));
    assert(unset.pon_gem_id == 0x321 && unset.pon_qid9 == 7 && !encode(&unset));
    p.service_ready = false;
    nnp_pon_epon_sync_data_tx_locked(&p);
    assert(!parse(&ctx, &nh) && nh.pon_gem_id == 0x321 && nh.pon_qid9 == 7 && !encode(&nh));
    drv.pon.uapi_flows[0].valid = 0;
    assert(parse(&ctx, &nh) == -ENOENT);
    drv.pon.uapi_flows[0].valid = 1;
    drv.pon.uapi_flows[0].gem_id16 = 0;
    assert(!parse(&ctx, &nh) && encode(&nh) == -EINVAL);
    puts("PASS EPON LLID 0..7, ITU GEM guards, queue, WOE, non-DDR and VLAN fallback");
}
'''

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path / 'test.c').write_text(harness, encoding='utf8')
    subprocess.run([os.getenv('CC', 'cc'), '-std=gnu11', '-O2', '-Wall', '-Wextra',
                    '-Werror', '-I', str(src), 'test.c', str(src / 'nnp_zcam5120.c'),
                    '-o', 'test'], cwd=path, check=True)
    subprocess.run([str(path / 'test')], cwd=path, check=True)

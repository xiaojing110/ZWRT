# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the live pipeline trace S0 labels for both SoCs."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path, help='path to package/kernel/nnp/src')
src = parser.parse_args().source
coord = (src / 'nnp_coord.c').read_text(encoding='utf8')
ports = '\n'.join((src / f).read_text(encoding='utf8')
                  for f in ('nnp_kmod.h', 'nnp_flow_offload.c'))
abi = (src / 'nnp_abi.h').read_text(encoding='utf8')

start = coord.index('static void nnp_coord_trace_locked(')
start = coord.index('if (req->in_port < NNP_SDT0_MAX_PORTS', start)
s0 = coord[start:coord.index('/* S1:', start)]
start = ports.index('static inline bool nnp_is_wifi_in_hw_port(')
wifi = ports[start:ports.index('\n}', start) + 2]
harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
typedef uint8_t u8;
typedef uint16_t u16;
struct nnp_kmod_priv { struct { bool is_zx279132; } base; };
struct request {
    u8 in_port, flags;
    struct { u8 result, matched_sdt, slot_or_bucket; unsigned detail_word; } stages[1];
};
#define NNP_SDT0_MAX_PORTS 64U
#define NNP_PIPELINE_F_VID_EXPLICIT 1U
#define NNP_STAGE_RES_MISS 2U
#define NNP_STAGE_RES_HIT 3U
#define get_unaligned_le32(p) (*(p))
#define nnp_fw_unpack_sdt0_w1_default_vid12(w) (w)
'''
for name in ('NNP_SDT0_PORT_CFG_SDT_NO', 'NNP_SDT17_WOE_WCID_CTX_SDT_NO',
             'NNP_NNP_FTTR_UNI_PORT'):
    harness += re.search(r'^#define ' + name + r'\s+.*$', abi, re.M)[0] + '\n'
harness += wifi + r'''

static void check(bool is132, u8 port, bool seeded, bool wireless)
{
    struct nnp_kmod_priv device = { .base.is_zx279132 = is132 };
    const struct nnp_kmod_priv *vpriv = &device;
    struct request r = { .in_port = port }, *req = &r;
    struct { struct {
        bool seeded[64];
        unsigned active_feat_mask[64];
        u8 rows[64][16];
    } sdt0_mgr; } mock = {0}, *drv = &mock;
    unsigned feat_mask = 0, sdt0_w1 = 0;
    u16 eff_vid12 = 0;

    assert(nnp_is_wifi_in_hw_port(vpriv, port) == wireless);
    drv->sdt0_mgr.seeded[port] = seeded;
''' + s0 + r'''
    assert(r.stages[0].matched_sdt == (seeded && wireless ? 17U : 0U));
    assert(r.stages[0].result == (seeded ? NNP_STAGE_RES_HIT : NNP_STAGE_RES_MISS));
    if (seeded)
        assert(r.stages[0].slot_or_bucket == port);
}

int main(void)
{
    for (int is132 = 0; is132 <= 1; ++is132) {
        check(is132, NNP_NNP_FTTR_UNI_PORT, true, false);
        for (int p = 0; p < 64; ++p) {
            bool wifi = (p >= 16 && p <= (is132 ? 47 : 18)) ||
                        (p >= 49 && p <= (is132 ? 50 : 53));
            check(is132, p, false, wifi);
            check(is132, p, true, wifi);
        }
    }
    puts("PASS trace S0: FTTR UNI, wired and Wi-Fi inputs on ZX279132/133");
}
'''
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path / 'test.c').write_text(harness, encoding='utf8')
    subprocess.run([os.getenv('CC', 'cc'), '-std=gnu11', '-O2', '-Wall', '-Wextra',
                    '-Werror', 'test.c', '-o', 'test'], cwd=path, check=True)
    subprocess.run([str(path / 'test')], cwd=path, check=True)

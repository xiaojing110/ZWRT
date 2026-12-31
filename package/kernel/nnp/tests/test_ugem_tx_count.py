# SPDX-License-Identifier: GPL-2.0-only
"""Check the driver's OMCC monitor reads and selector writes in each PON mode."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path, help='path to package/kernel/nnp/src')
src = parser.parse_args().source.resolve()
hw = (src / 'nnp_pon_hw.c').read_text(encoding='utf8')
start = hw.index('void nnp_pon_read_ugem_tx_cnt(')
reader = hw[start:hw.index('\n}', start) + 2]

harness = r'''
#include <assert.h>
#include <stdio.h>
#include "nnp_pon.h"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define READ_ONCE(x) (x)
struct nnp_pon_ctx {
    u8 *pon_base;
    bool mac_initialized;
    u8 pon_mode;
    u16 onu_id, omcc_gem_id;
};

static u8 regs[0x9c0a8];
static u32 selector;
static const char *ops;

static u32 readl(const u8 *addr)
{
    if (addr == regs + 0x9c0a4) {
        assert(*ops++ == 'G');
        return 11;
    }
    if (addr == regs + 0x5a25c) {
        assert(*ops++ == 'S');
        return selector;
    }
    assert(addr == regs + 0x5a488 && *ops++ == 'X');
    return 29;
}

static void writel(u32 value, u8 *addr)
{
    assert(addr == regs + 0x5a25c && *ops++ == 'W');
    selector = value;
}

''' + reader + r'''

static void check(struct nnp_pon_ctx *pon, const char *expected, u32 count)
{
    u32 result = UINT32_MAX;
    ops = expected;
    nnp_pon_read_ugem_tx_cnt(pon, &result);
    assert(!*ops && result == count);
}

int main(void)
{
    const u8 other[] = { NNP_PON_MODE_EPON, NNP_PON_MODE_10GEPON_ASYM,
                         NNP_PON_MODE_10GEPON_SYM, 0xff };
    const u8 xg[] = { NNP_PON_MODE_XGPON, NNP_PON_MODE_XGSPON };
    struct nnp_pon_ctx pon = { .pon_mode = NNP_PON_MODE_XGPON, .onu_id = 7 };

    check(NULL, "", 0);
    check(&pon, "", 0);
    pon.pon_base = regs;
    check(&pon, "", 0);
    pon.mac_initialized = true;
    nnp_pon_read_ugem_tx_cnt(&pon, NULL);

    for (size_t i = 0; i < sizeof(other); i++) {
        pon.pon_mode = other[i];
        check(&pon, "", 0);
    }
    pon.pon_mode = NNP_PON_MODE_GPON;
    check(&pon, "G", 11);
    for (size_t i = 0; i < sizeof(xg); i++) {
        pon.pon_mode = xg[i];
        pon.onu_id = 0;
        pon.omcc_gem_id = 12;
        selector = 0x80000000U;
        check(&pon, "SX", 29);
        pon.onu_id = 0x3fd;
        check(&pon, "SWX", 29);
        assert(selector == 0x3fd);
        pon.onu_id = 0x3fe;
        check(&pon, "SWX", 29);
        assert(selector == 12);
        pon.omcc_gem_id = 0x3fe;
        check(&pon, "", 0);
        pon.onu_id = 0x3ff;
        pon.omcc_gem_id = NNP_PON_OMCC_DEFAULT_GEM;
        check(&pon, "", 0);
    }
    puts("PASS UGEM OMCC counter, PON modes, selector and broadcast IDs");
}
'''

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path / 'test.c').write_text(harness, encoding='utf8')
    subprocess.run([os.getenv('CC', 'cc'), '-std=gnu11', '-O2', '-Wall', '-Wextra',
                    '-Werror', '-I', str(src), 'test.c', '-o', 'test'], cwd=path, check=True)
    subprocess.run([str(path / 'test')], cwd=path, check=True)

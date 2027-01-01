# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the NNP RX DMA index with synthetic buffer layouts, without hardware."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path, help='path to package/kernel/nnp/src')
src = parser.parse_args().source
drv = (src / 'nnp_drv.h').read_text(encoding='utf8')
flow = (src / 'nnp_flow_table.h').read_text(encoding='utf8')
mod = (src / 'nnp_kmod.c').read_text(encoding='utf8')


def section(text, start, end='\n}'):
    pos = text.index(start)
    return text[pos:text.index(end, pos) + len(end)] + '\n'


harness = r'''
#include <arpa/inet.h>
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t dma_addr_t;
#define lower_32_bits(x) ((u32)(x))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define cpu_to_be32(x) htonl(x)
/* Host equivalents of ilog2 on these constants and generic linux/hash.h. */
#define ilog2(n) (31U - (unsigned)__builtin_clz((u32)(n)))
#define hash_32(x, bits) (((u32)(x) * UINT32_C(0x61c88647)) >> (32U - (bits)))
'''
for name in ('IDM_BP_RING_SIZE', 'IDM_RX_BUF_COUNT', 'RX_DMA_HT_SIZE',
             'RX_DMA_HT_MASK', 'RX_DMA_HT_EMPTY', 'RX_BUF_BYTES'):
    harness += section(drv, '#define NNP_' + name, '\n')
harness += section(flow, '#define NNP_IDM_CACHELINE_BYTES', '\n')
harness += section(drv, 'struct nnp_rx_buf {', '\n};')
harness += r'''
struct nnp_priv {
    struct nnp_rx_buf rx_pool[NNP_IDM_RX_BUF_COUNT];
    u16 rx_dma_ht[NNP_RX_DMA_HT_SIZE];
    u32 rx_normal_bp[NNP_IDM_BP_RING_SIZE];
    u32 rx_bp_prod;
};
static struct nnp_priv dev;
'''
for signature in ('static void nnp_idm_post_rx_buf(',
                  'static inline u32 nnp_rx_dma_hash(',
                  'static void nnp_rx_dma_ht_build(',
                  'static inline int nnp_rx_dma_ht_lookup('):
    harness += section(mod, signature)

harness += r'''
/* Use disjoint, synthetic buffers. No CPU or device address is read. */
static void layout(u32 base, u32 run, u32 stride)
{
    for (u32 i = 0; i < NNP_IDM_RX_BUF_COUNT; i++) {
        dev.rx_pool[i].dma = base + (i / run) * stride + (i % run) * NNP_RX_BUF_BYTES;
        dev.rx_pool[i].in_hw = false;
    }
}

static int check(const char *name, bool linear)
{
    u32 total = 0, worst = 0, occupied = 0;

    /* Leave the previous table intact so that the real builder must reset it. */
    nnp_rx_dma_ht_build(&dev);
    for (u32 slot = 0; slot < NNP_RX_DMA_HT_SIZE; slot++) {
        u16 i = dev.rx_dma_ht[slot];
        if (i == NNP_RX_DMA_HT_EMPTY)
            continue;
        assert(i < NNP_IDM_RX_BUF_COUNT);
        occupied++;
        /* With linear probing and no deletion, the distance to the stored
         * slot plus one is the cost of a successful lookup for this buffer. */
        u32 home = nnp_rx_dma_hash(lower_32_bits(dev.rx_pool[i].dma));
        assert(home < NNP_RX_DMA_HT_SIZE);
        u32 probes = ((slot - home) & NNP_RX_DMA_HT_MASK) + 1U;
        total += probes;
        if (probes > worst)
            worst = probes;
    }
    assert(occupied == NNP_IDM_RX_BUF_COUNT);
    for (u32 i = 0; i < NNP_IDM_RX_BUF_COUNT; i++)
        nnp_idm_post_rx_buf(&dev, i);
    for (u32 i = 0; i < NNP_IDM_RX_BUF_COUNT; i++) {
        u32 key = lower_32_bits(dev.rx_pool[i].dma);
        assert(nnp_rx_dma_ht_lookup(&dev, key) == (int)i);
        /* Interior addresses may select the same initial slot. */
        assert(nnp_rx_dma_ht_lookup(&dev, key + NNP_IDM_CACHELINE_BYTES) == -1);
        assert(nnp_rx_dma_ht_lookup(&dev, key) == (int)i);
        dev.rx_pool[i].in_hw = false;
        assert(nnp_rx_dma_ht_lookup(&dev, key) == -1);
        nnp_idm_post_rx_buf(&dev, i);
        assert(nnp_rx_dma_ht_lookup(&dev, key) == (int)i);
    }
    assert(nnp_rx_dma_ht_lookup(&dev, 0) == -1);
    assert(nnp_rx_dma_ht_lookup(&dev, UINT32_MAX) == -1);

    /* Sequential layouts should require one probe per hit. For split
     * layouts at 25% occupancy allow one extra slot on average and at most one
     * cache line's worth of u16 indices per hit in these fixtures. These
     * are bounds on work, not elapsed time or a guaranteed line fill count. */
    printf("%s: %u buffers, %u probes, max %u\n", name, occupied, total, worst);
    return (linear && total != occupied) || total > 2U * occupied ||
           worst > NNP_IDM_CACHELINE_BYTES / sizeof(dev.rx_dma_ht[0]);
}

static void wrap(void)
{
    u32 keys[3], n = 0;

    /* Derive three distinct synthetic keys for the last bucket under either
     * implementation. Keep this range separate from the other buffers. */
    for (u32 i = 0; i < 16U * NNP_RX_DMA_HT_SIZE && n < 3; i++) {
        u32 key = 0x20000000U + i * NNP_RX_BUF_BYTES;
        if (nnp_rx_dma_hash(key) == NNP_RX_DMA_HT_MASK)
            keys[n++] = key;
    }
    assert(n == 3);
    layout(0x04000000U, NNP_IDM_RX_BUF_COUNT, 0);
    dev.rx_pool[0].dma = keys[0];
    dev.rx_pool[1].dma = keys[1];
    dev.rx_pool[2].dma = NNP_IDM_CACHELINE_BYTES;
    dev.rx_pool[3].dma = UINT32_MAX - (NNP_RX_BUF_BYTES - 1U);
    nnp_rx_dma_ht_build(&dev);
    assert(dev.rx_dma_ht[NNP_RX_DMA_HT_MASK] == 0);
    assert(dev.rx_dma_ht[0] == 1);
    for (u32 i = 0; i < 4; i++)
        nnp_idm_post_rx_buf(&dev, i);
    dev.rx_pool[0].in_hw = false;
    assert(nnp_rx_dma_ht_lookup(&dev, keys[0]) == -1);
    assert(nnp_rx_dma_ht_lookup(&dev, keys[1]) == 1);
    assert(nnp_rx_dma_ht_lookup(&dev, keys[2]) == -1);
    assert(nnp_rx_dma_ht_lookup(&dev, NNP_IDM_CACHELINE_BYTES) == 2);
    assert(nnp_rx_dma_ht_lookup(&dev, UINT32_MAX - (NNP_RX_BUF_BYTES - 1U)) == 3);
    nnp_idm_post_rx_buf(&dev, 0);
    assert(nnp_rx_dma_ht_lookup(&dev, keys[0]) == 0);
    assert(nnp_rx_dma_ht_lookup(&dev, keys[1]) == 1);
}

int main(void)
{
    int failed = 0;

    layout(0x01000000U, NNP_IDM_RX_BUF_COUNT, 0);
    failed += check("contiguous", true);
    layout(0x02000000U + NNP_IDM_CACHELINE_BYTES, NNP_IDM_RX_BUF_COUNT, 0);
    failed += check("cacheline aligned", true);
    /* Four 1 MiB runs at the same offsets in successive 16 MiB windows
     * used to compete for the same 512 initial slots. */
    layout(0x04000000U, (1U << 20) / NNP_RX_BUF_BYTES, 1U << 24);
    failed += check("clustered", false);
    wrap();
    if (failed) {
        fprintf(stderr, "RX DMA probe budget exceeded in %d layout(s)\n", failed);
        return 1;
    }
    puts("PASS RX DMA lookup, probe counts, ownership, wrap and repost");
    return 0;
}
'''

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path / 'test.c').write_text(harness, encoding='utf8')
    subprocess.run([os.getenv('CC', 'cc'), '-std=gnu11', '-O2', '-Wall', '-Wextra',
                    '-Werror', 'test.c', '-o', 'test'], cwd=path, check=True)
    subprocess.run([str(path / 'test')], cwd=path, check=True, timeout=30)

# SPDX-License-Identifier: GPL-2.0-only
"""Exercise IDM queue 0 submission, completion accounting and read-only debugfs."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path, help='path to package/kernel/nnp/src')
src = parser.parse_args().source.resolve()


def section(text, begin, end='\n}'):
    start = text.index(begin)
    return text[start:text.index(end, start) + len(end)]


drv = (src / 'nnp_drv.h').read_text(encoding='utf8')
pon = (src / 'nnp_pon.c').read_text(encoding='utf8')
kmod = (src / 'nnp_kmod.c').read_text(encoding='utf8')
ctl = (src / 'nnp_ctl_cdev.c').read_text(encoding='utf8')
prepare = section(kmod, 'static int nnp_idm_rings_prepare(')
seed = section(prepare, 'priv->q0_tx_done_hw =', 'priv->q0_stats.epoch = get_jiffies_64();')
constants = ''.join(section(drv, '#define NNP_IDM_' + name, '\n') for name in
                    ('BASE', 'TX_DEPTH', 'OMCI_TX_QUEUE', 'Q0_SLOTS', 'Q0_SLOT_BYTES'))

harness = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "nnp_pon.h"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32, __le32;
typedef unsigned long long u64, dma_addr_t;
#define __iomem
#define __force
#define WRITE_ONCE(dst, val) ((dst) = (val))
#define dma_wmb() ((void)0)
''' + constants + section(drv, 'struct nnp_idm_desc {', '\n};') + '\n' + \
    section(drv, 'struct nnp_q0_stats {', '\n};') + r'''

struct nnp_priv {
    u8 *nppt_base, *q0_tx_buf;
    struct nnp_idm_desc *tx_descs;
    bool hw_ready;
    int q0_tx_lock;
    dma_addr_t q0_tx_dma;
    u16 q0_tx_prod, q0_tx_pending, q0_tx_done_hw;
    u64 tx_q0_omci_frames, tx_q0_oam_frames;
    struct nnp_q0_stats q0_stats;
};
struct nnp_kmod_priv {
    struct nnp_priv base;
    struct { struct { u32 omci_tx_cnt; } pon; } *v2_drv;
};
static struct nnp_kmod_priv dev;
static u8 regs[NNP_IDM_BASE + 0x88], slots[NNP_IDM_Q0_SLOTS * NNP_IDM_Q0_SLOT_BYTES];
static struct nnp_idm_desc descs[NNP_IDM_TX_DEPTH];
static u32 hw_done, reads, bells;
static u64 ticks;
#define get_jiffies_64() ticks
#define nnp_from_base(p) ((struct nnp_kmod_priv *)(p))
#define spin_lock_irqsave(l, f) do { assert(!*(l)); *(l) = 1; (f) = 7; } while (0)
#define spin_unlock_irqrestore(l, f) do { assert(*(l) && (f) == 7); *(l) = 0; } while (0)
struct seq_file { char line[512]; };
#define seq_printf(m, ...) do { \
    assert(!dev.base.q0_tx_lock); \
    int n = snprintf((m)->line, sizeof((m)->line), __VA_ARGS__); \
    assert(n > 0 && (size_t)n < sizeof((m)->line)); \
} while (0)

static u32 readl(const void *addr)
{
    assert(addr == regs + NNP_IDM_BASE + 0x84);
    assert(dev.base.q0_tx_lock || !dev.base.hw_ready);
    reads++;
    return hw_done;
}

static void writel(u32 value, void *addr)
{
    assert(dev.base.q0_tx_lock && addr == regs + NNP_IDM_BASE + 0x80);
    assert(value == (1U << 17));
    bells++;
}

'''

for text, signatures in (
    (pon, ('static uint32_t nnp_pon_le32_mem(', 'static uint16_t nnp_pon_load_be16(',
           'int nnp_pon_stage_omci_q0_tx(', 'int nnp_pon_stage_epon_oam_q0_tx(')),
    (kmod, ('static inline u32 nnp_idm_tx_doorbell_reg(', 'static inline u32 nnp_idm_tx_done_reg(',
            'static void nnp_q0_reclaim_locked(', 'int nnp_idm_q0_xmit_omci(',
            'int nnp_idm_q0_xmit_epon_oam(')),
    (ctl, ('static void nnp_dbg_q0_show(',)),
):
    for signature in signatures:
        harness += section(text, signature) + '\n'

harness += r'''
static void probe(struct nnp_priv *priv)
{
    void *idm = regs + NNP_IDM_BASE;

    *priv = (struct nnp_priv){ .nppt_base = regs, .q0_tx_buf = slots,
                              .q0_tx_dma = 0x10000, .tx_descs = descs };
    ''' + seed + r'''
    priv->hw_ready = true;
}

static void reclaim(u16 done)
{
    unsigned long flags;
    hw_done = done;
    spin_lock_irqsave(&dev.base.q0_tx_lock, flags);
    nnp_q0_reclaim_locked(&dev.base);
    spin_unlock_irqrestore(&dev.base.q0_tx_lock, flags);
}

static void snapshot(const char *want)
{
    struct seq_file out = {};
    struct nnp_priv before;
    memcpy(&before, &dev.base, sizeof(before));
    u32 old_reads = reads, old_bells = bells;
    nnp_dbg_q0_show(&out, &dev.base);
    assert(!strcmp(out.line, want));
    assert(reads == old_reads && bells == old_bells);
    assert(!memcmp(&before, &dev.base, sizeof(before)));
}

int main(void)
{
    struct nnp_priv *priv = &dev.base;
    const u8 omci[48] = { [3] = 0x0a };
    const u8 oam[64] = { [12] = 0x88, [13] = 9, [14] = 3 };
    struct nnp_q0_stats *s = &priv->q0_stats;

    ticks = 10;
    hw_done = 0xffff;
    probe(priv);
    assert(priv->q0_tx_prod == NNP_IDM_TX_DEPTH - 1);
    assert(nnp_idm_q0_xmit_omci(priv, omci, sizeof(omci), 8, false) == 0);
    assert(priv->q0_tx_prod == 0);
    assert(nnp_idm_q0_xmit_epon_oam(priv, oam, sizeof(oam), 0) == 0);
    assert(nnp_idm_q0_xmit_omci(priv, omci, 1, 8, false) == -EMSGSIZE);
    assert(nnp_idm_q0_xmit_epon_oam(priv, oam, sizeof(oam), 8) == -ERANGE);
    assert(reads == 5 && bells == 2);

    /* A debugfs read must leave even a newly available completion untouched. */
    hw_done = 0x10001;
    snapshot("q0_epoch=10 q0_submitted=2 q0_omci=1 q0_oam=1 q0_pending=2 q0_full=0 "
             "q0_done16=65535 q0_done_wraps=0 q0_done_delta=0 q0_reclaimed=0 "
             "q0_excess_events=0 q0_excess=0\n");
    assert(nnp_idm_q0_xmit_omci(priv, omci, sizeof(omci), 8, false) == 0);
    assert(priv->q0_tx_pending == 1 && s->done_wraps == 1 && s->reclaimed == 2);
    reclaim(6); /* five observed, only one pending */
    reclaim(7); /* one observed on an empty queue */
    reclaim(7);
    snapshot("q0_epoch=10 q0_submitted=3 q0_omci=2 q0_oam=1 q0_pending=0 q0_full=0 "
             "q0_done16=7 q0_done_wraps=1 q0_done_delta=8 q0_reclaimed=3 "
             "q0_excess_events=2 q0_excess=5\n");

    for (unsigned i = 0; i < NNP_IDM_Q0_SLOTS; i++)
        assert(nnp_idm_q0_xmit_omci(priv, omci, sizeof(omci), 8, false) == 0);
    assert(nnp_idm_q0_xmit_omci(priv, omci, sizeof(omci), 8, false) == -ENOSPC);
    assert(nnp_idm_q0_xmit_epon_oam(priv, oam, sizeof(oam), 0) == -ENOSPC);
    assert(s->full == 2 && bells == 3 + NNP_IDM_Q0_SLOTS);
    hw_done = 8;
    assert(nnp_idm_q0_xmit_epon_oam(priv, oam, sizeof(oam), 0) == 0);
    assert(priv->q0_tx_pending == NNP_IDM_Q0_SLOTS && s->full == 2);
    reclaim(8 + NNP_IDM_Q0_SLOTS);
    assert(!priv->q0_tx_pending && s->reclaimed == bells);
    assert(s->done_delta == s->reclaimed + s->excess);
    assert(bells == priv->tx_q0_omci_frames + priv->tx_q0_oam_frames);

    ticks = 20;
    probe(priv);
    assert(s->epoch == 20 && !s->done_delta && !s->full && !s->done_wraps);
    puts("PASS Q0 OMCI/OAM, ring and counter wrap, excess, full, snapshot, reprobe");
}
'''

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path / 'test.c').write_text(harness, encoding='utf8')
    subprocess.run([os.getenv('CC', 'cc'), '-std=gnu11', '-O2', '-Wall', '-Wextra',
                    '-Werror', '-I', str(src), 'test.c', '-o', 'test'], cwd=path, check=True)
    subprocess.run([str(path / 'test')], cwd=path, check=True)

"""Check WOE TX seed lock boundaries and the order of hardware publication."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path, help='path to zte-nnp-wed/src')
src = parser.parse_args().source.resolve()
core = (src / 'zte_nnp_woe_core.h').read_text(encoding='utf8')
tx = (src / 'zte_nnp_woe_tx.c').read_text(encoding='utf8')


def function(signature):
    start = tx.index(signature)
    return tx[start:tx.index('\n}', start) + 2]


types = core[core.index('#define ZTE_NNP_WOE_MAX_BANDS'):core.index('#define ZTE_NNP_WOE_BA_BAR_SLOTS')]
writers = tx[tx.index('static inline void zte_woe_write_be32('):tx.index('void zte_nnp_woe_tx_clear_token_map(')]
ser = function('void zte_nnp_woe_tx_band_enter_ser(')
quiesce = function('void zte_nnp_woe_tx_band_quiesce(')
seed = function('int zte_nnp_woe_tx_band_seed(')

harness = r'''
#include <assert.h>
#include <endian.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "zte_nnp_woe_regs.h"

#define __iomem
#define __force
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x) = (v))
#define unlikely(x) (x)
#define memset_io memset
#define __raw_writel(v,p) (*(p) = (v))
#define __raw_writew(v,p) (*(p) = (v))
#define cpu_to_be32 htobe32
#define cpu_to_be16 htobe16
#define cpu_to_le32 htole32
#define cpu_to_le16 htole16
typedef int spinlock_t;
#define spin_lock_irqsave(l,f) do { (f) = 0; assert(!*(l)); *(l) = 1; } while (0)
#define spin_unlock_irqrestore(l,f) do { (void)(f); assert(*(l)); *(l) = 0; } while (0)
struct delayed_work { int unused; };
struct sk_buff;
''' + types + writers + r'''
static struct zte_nnp_woe_dev {
    u8 *regs;
    bool is_zx279132, ser_in_progress;
    struct zte_nnp_woe_ddr_ledger ledger;
} chip;
static struct zte_nnp_woe_band_ctx band;
static u8 mmio[2 * ZX132_WOE_CORE_STRIDE];
static u32 buffers[ZTE_NNP_WOE_133_BUF_RING_DEPTH];
static u16 tokens[ZTE_NNP_WOE_133_TOK_RING_DEPTH];
static struct zte_nnp_wfdma_desc desc[ZTE_NNP_WOE_CPU_DMAD_DEPTH];
static enum { OK, FAIL_BP, SER, QUIESCE, DETACH, SMALL_POOL } action;
static enum { INIT, DEPTH, FILLED, RESET, RD, SYNC, PUBLISHED } phase;
static unsigned resets;
static void wmb(void) {
    assert(band.tx_lock && phase == (chip.is_zx279132 ? INIT : DEPTH));
    phase = FILLED;
}

static u32 readl(const u8 *reg) {
    assert(band.tx_lock && reg == mmio + ZX133_WOE_TOK_SYNC_BARRIER && phase == RD);
    phase = SYNC;
    return 0;
}
static void writel(u32 value, u8 *reg) {
    assert(band.tx_lock);
    if (chip.is_zx279132) {
        if (reg == mmio + ZX132_WOE_CORE_STRIDE + ZX132_WOE_TX_BUF_RING_WR) {
            assert(phase == FILLED && value == 2047);
            phase = RD;
        } else if (reg == mmio + ZX132_WOE_CORE_STRIDE + ZX132_WOE_TX_TOK_RING_WR) {
            assert(phase == RD && value == 2047);
            phase = PUBLISHED;
        }
    } else if (reg == mmio + ZX133_WOE_TX_TOK_RING_DEPTH(band.band_idx)) {
        assert(phase == INIT && value == 4096);
        phase = DEPTH;
    } else if (reg == mmio + ZX133_WOE_TX_TOK_RING_RD(band.band_idx)) {
        assert(phase == RESET && value == 0);
        phase = RD;
    } else if (reg == mmio + ZX133_WOE_TX_TOK_RING_WR(band.band_idx)) {
        assert(phase == SYNC && value == band.token_count && action == OK);
        phase = PUBLISHED;
    } else assert(0);
}
''' + ser + '\n' + quiesce + r'''
static int nnp_wifi_hw_bp_reset_band(u8 idx, u16 rd, u32 refill) {
    assert(!band.tx_lock);
    assert(!chip.is_zx279132 && idx == band.band_idx && rd == 0);
    assert(refill == band.token_count - 1U && band.buf_prod == refill);
    assert(phase == FILLED && !band.tx_seeded);
    for (unsigned i = 0; i < band.token_count; ++i) {
        assert(be32toh(buffers[i]) == 4096U + i * ZTE_NNP_WOE_TX_SLOT_BYTES);
        assert(be16toh(tokens[i]) == band.token_start + i);
    }
    assert(!buffers[band.token_count] && !tokens[band.token_count]);
    resets++;
    phase = RESET;
    if (action == FAIL_BP) return -EIO;
    /* A full reset can begin and end while this sleepable call is in progress. */
    if (action == SER) {
        chip.ser_in_progress = true;
        zte_nnp_woe_tx_band_enter_ser(&band);
        chip.ser_in_progress = false;
    }
    if (action == QUIESCE) zte_nnp_woe_tx_band_quiesce(&band);
    if (action == DETACH) band.attached = false;
    return 0;
}
''' + seed + r'''
static void check(bool zx132, u8 idx, u16 first, u16 count, int fault) {
    chip = (struct zte_nnp_woe_dev){ .regs = mmio, .is_zx279132 = zx132 };
    chip.ledger.bands[idx] = (struct zte_nnp_woe_band_rings){
        .tx_pool_bytes = count * ZTE_NNP_WOE_TX_SLOT_BYTES - (fault == SMALL_POOL),
        .tx_pool_pa = 4096, .buf_ring_va = buffers, .tok_ring_va = tokens, .cpu_dmad_va = desc
    };
    band = (struct zte_nnp_woe_band_ctx){
        .parent = &chip, .band_idx = idx, .token_count = count, .token_start = first,
        .attached = true, .tx_ring_ready = true, .started = true
    };
    memset(buffers, 0xff, sizeof(buffers));
    memset(tokens, 0xff, sizeof(tokens));
    phase = INIT;
    resets = 0;
    action = fault;
    int rc = zte_nnp_woe_tx_band_seed(&band);
    if (fault == SMALL_POOL) {
        assert(rc == -ERANGE && !band.tx_lock && !band.tx_seeded && !resets);
        assert(phase == INIT && buffers[0] == 0xffffffffU && tokens[0] == 0xffffU);
        return;
    }
    assert(!band.tx_lock && resets == (zx132 ? 0U : 1U));
    if (fault != OK) {
        assert(rc == (fault == FAIL_BP ? -EIO : -EAGAIN));
        assert(!band.tx_seeded && phase == RESET);
        return;
    }
    assert(rc == 0 && band.tx_seeded && phase == PUBLISHED);
    assert(band.tok_free == count && !band.tok_inflight && !band.tok_quarantined);
    if (zx132) {
        assert(band.has_rsv_pair && band.rsv_tok == first + 2047);
        assert(le32toh(buffers[0]) == 4096 && le16toh(tokens[0]) == first);
    } else {
        assert(!band.has_rsv_pair && !band.rsv_tok && band.tok_prod == count);
        assert(!buffers[4095] && !tokens[4095]);
    }
}
int main(void) {
    /* Pin the actual two-band layout as well as the simulated register writes. */
    assert(ZTE_NNP_WOE_133_TOK_RING_DEPTH == 4096);
    assert(ZTE_NNP_133_CONNAC2_B0_TOK_START == 4096 && ZTE_NNP_133_CONNAC2_B0_TOK_COUNT == 1024);
    assert(ZTE_NNP_133_CONNAC2_B1_TOK_START == 5120 && ZTE_NNP_133_CONNAC2_B1_TOK_COUNT == 3072);
    assert(ZTE_NNP_CONNAC3_2B_B0_TOK_START == 8192 && ZTE_NNP_CONNAC3_2B_B0_TOK_COUNT == 2048);
    assert(ZTE_NNP_CONNAC3_2B_B1_TOK_START == 10240 && ZTE_NNP_CONNAC3_2B_B1_TOK_COUNT == 2048);
    for (int fault = OK; fault <= SMALL_POOL; ++fault) {
        check(false, 0, 4096, 1024, fault);  /* ZX133 Connac2 band 0 */
        check(false, 1, 5120, 3072, fault);  /* ZX133 Connac2 band 1 */
        check(false, 0, 8192, 2048, fault);  /* ZX133 Connac3 band 0 */
        check(false, 1, 10240, 2048, fault); /* ZX133 Connac3 band 1 */
    }
    check(true, 1, 6144, 2048, OK);
    puts("PASS WOE TX seed: BP unlocked, order, failure, SER, quiesce, detach, pool bounds, ZX133 and ZX132");
}
'''

with tempfile.TemporaryDirectory() as temp:
    path = Path(temp)
    (path / 'test.c').write_text(harness, encoding='utf8')
    subprocess.run([os.getenv('CC', 'cc'), '-std=gnu11', '-O2', '-Wall', '-Wextra',
                    '-Werror', '-I', str(src), 'test.c', '-o', 'test'], cwd=path, check=True)
    subprocess.run([str(path / 'test')], check=True)

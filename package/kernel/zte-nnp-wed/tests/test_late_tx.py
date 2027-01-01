"""Check late WED TX setup with the driver's actual setup and enable paths."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path, help='path to zte-nnp-wed/src')
src = parser.parse_args().source.resolve()


def function(file, signature):
    text = (src / file).read_text(encoding='utf8')
    start = text.index(signature)
    return text[start:text.index('\n}', start) + 2]


enable = function('zte_nnp_woe_core.c', 'void zte_nnp_woe_hw_band_set_enable(')
if 'zte_woe_rx_ungate_locked(' in enable:
    # RX recovery shares the real register sequence with the first enable.
    enable = function('zte_nnp_woe_core.c', 'static void zte_woe_rx_ungate_locked(') + '\n' + enable
setup = function('zte_nnp_wed_ops.c', 'static int zte_nnp_wed_tx_ring_setup(')
start = function('zte_nnp_wed_ops.c', 'static void zte_nnp_wed_start(')
harness = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "zte_nnp_woe_regs.h"

#define __iomem
#define BIT(i) (1U << (i))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x) = (v))
#define MTK_WED_TX_QUEUES 2
#define MTK_WED_RING_CONFIGURED 1
#define ZTE_WFDMA_RING_CIDX_OFF 8
#define ZTE_WFDMA_RING_DIDX_OFF 12
#define upper_32_bits(a) ((u32)((a) >> 32))
#define lower_32_bits(a) ((u32)(a))
#define memset_io memset
#define wmb() ((void)0)
#define readl(p) (*(u32 *)(p))
#define writel(v,p) (*(u32 *)(p) = (v))

static unsigned drop_calls[2];
static bool band_drop[2];
static int nnp_wifi_hw_tx_band_drop(u8 band, bool drop) {
    assert(band < 2);
    drop_calls[band]++;
    band_drop[band] = drop;
    return 0;
}

struct mtk_wed_ring { u64 desc_phys; int size; u32 flags, reg_base; void *wpdma; };
struct mtk_wed_device {
    struct mtk_wed_ring tx_ring[2];
    bool running;
    struct { int (*offload_enable)(struct mtk_wed_device *); } wlan;
};
struct zte_nnp_woe_band_rings {
    u32 wfdma_tx_dmad_pa;
    void *wfdma_tx_dmad_va, *ext_dmad_va, *cpu_dmad_va, *txwi_bounce_va, *txd_ring_va;
};
struct zte_nnp_woe_band_ctx {
    struct zte_nnp_woe_dev *parent;
    struct mtk_wed_device *wed;
    u32 band_idx, hw_ring_idx, tx_reg_off, tx_ring_depth, wfdma_tx_desc_pa;
    u32 wfdma_tx_wr_bus, wfdma_tx_rd_bus, pcie_bar0_bus_base;
    void *wfdma_tx_regs, *wfdma_rx_regs;
    u32 irq_mask, wfdma_rx_desc_pa, rx_ring_depth;
    bool rx_seeded;
    bool attached, started, tx_ring_ready, tx_seeded, rx_ring_ready, rx_offload_en;
};
static struct zte_nnp_woe_dev {
    u8 *regs;
    bool is_zx279132, ser_in_progress;
    bool ext_rx_spa_active;
    u32 max_bands, active_num_bands;
    struct zte_nnp_woe_band_ctx bands[2];
    struct { struct zte_nnp_woe_band_rings bands[2]; } ledger;
} chip;
static u32 mmio[2 * ZX132_WOE_CORE_STRIDE / 4];
#define REG(offset) mmio[(offset) / 4]
#define zte_wed_ring_to_band(dev,ring) (&chip.bands[ring])
#define zte_wed_calc_reg_off(dev,wr,regs) 0x310U

/* Only the actual enable helper takes the MMIO lock in this fixture. */
static unsigned enables;
static bool checking, applied, seeded, fail_seed, stop_before_lock;
static void lock_mmio(void) {
    if (!checking) return;
    assert(seeded);
    enables++;
    if (stop_before_lock) chip.bands[1].started = false;
}
#define spin_lock_irqsave(l,f) do { (f) = 0; lock_mmio(); } while (0)
#define spin_unlock_irqrestore(l,f) ((void)(f))
static void zte_nnp_woe_hw_band_apply_rings(struct zte_nnp_woe_band_ctx *b) {
    assert(b == &chip.bands[1] && b->tx_ring_ready);
    applied = true;
}
static int zte_nnp_woe_tx_band_seed(struct zte_nnp_woe_band_ctx *b) {
    assert(applied);
    if (fail_seed) return -ENOMEM;
    seeded = b->tx_seeded = true;
    return 0;
}
static int zte_nnp_woe_rx_band_seed(struct zte_nnp_woe_band_ctx *b) {
    assert(b->rx_ring_ready && !b->rx_seeded);
    b->rx_seeded = true;
    return 0;
}
static unsigned services;
#define zte_nnp_woe_get_singleton() (&chip)
#define dev_err(...) ((void)0)
#define smp_wmb() ((void)0)
#define zte_nnp_wed_ba_bar_rearm(w) (services++)
#define zte_nnp_woe_rx_napi_enable(w) (services++)
#define zte_nnp_woe_rx_didx_timer_start(w) (services++)
#define schedule_delayed_work(work,delay) (services++)
''' + enable + '\n' + setup + '\n' + start + r'''

static struct mtk_wed_device dev;
static int configure(bool reset) {
    static u32 regs[4];
    applied = seeded = false;
    enables = 0;
    checking = true;
    int rc = zte_nnp_wed_tx_ring_setup(&dev, 1, regs, reset);
    checking = false;
    return rc;
}
static void check(bool zx132) {
    struct zte_nnp_woe_band_ctx *b = &chip.bands[1];
    memset(mmio, 0, sizeof(mmio));
    memset(drop_calls, 0, sizeof(drop_calls));
    memset(band_drop, 0, sizeof(band_drop));
    chip = (struct zte_nnp_woe_dev){.regs = (u8 *)mmio, .is_zx279132 = zx132, .max_bands = 2};
    dev.tx_ring[1] = (struct mtk_wed_ring){.desc_phys = 4096, .size = 256};
    if (!zx132) {
        REG(ZX133_WOE_RX_RING_SER_EN) = BIT(0) | BIT(2) | BIT(4);
        REG(ZX133_WOE_PTR_SET_EN) = BIT(0) | BIT(2) | BIT(4);
        REG(ZX133_WOE_RX_SER_CTRL) = BIT(12) | BIT(14) | BIT(16);
    }
    /* Both RX rings are live before the secondary TX ring arrives. */
    for (unsigned i = 0; i < 2; i++) {
        chip.bands[i] = (struct zte_nnp_woe_band_ctx){
            .parent = &chip, .wed = &dev, .band_idx = i, .hw_ring_idx = zx132 ? i : 2 * i,
            .attached = true, .started = true, .rx_ring_ready = true, .rx_seeded = true,
            .rx_offload_en = true, .tx_ring_ready = !i, .tx_seeded = !i
        };
        zte_nnp_woe_hw_band_set_enable(&chip.bands[i], true);
    }
    if (zx132) {
        assert(!REG(ZX132_WOE_CORE_STRIDE + ZX132_WOE_TX_INT_CFG));
        assert(REG(ZX132_WOE_CORE_STRIDE + ZX132_WOE_RX_INT_CFG) == BIT(1));
    } else {
        assert(REG(ZX133_WOE_TX_RING_EN) == 0x1041);
        assert(REG(ZX133_WOE_RX_RING_EN) == 5);
        assert(REG(ZX133_WOE_RX_RING_SER_EN) == BIT(4));
        assert(REG(ZX133_WOE_PTR_SET_EN) == BIT(4));
        assert(REG(ZX133_WOE_RX_SER_CTRL) == BIT(16));
    }
    assert(configure(false) == 0);
    if (zx132) {
        assert(!drop_calls[0] && !drop_calls[1]);
        assert(REG(ZX132_WOE_CTRL) == 7);
        assert(REG(ZX132_WOE_CORE_STRIDE + ZX132_WOE_CTRL) == 7);
        assert(REG(ZX132_WOE_CORE_STRIDE + ZX132_WOE_TX_INT_CFG) == BIT(1));
        assert(REG(ZX132_WOE_CORE_STRIDE + ZX132_WOE_RX_INT_CFG) == BIT(1));
    } else {
        assert(drop_calls[0] == 1 && drop_calls[1] == 2);
        assert(!band_drop[0] && !band_drop[1]);
        assert(REG(ZX133_WOE_TX_RING_EN) == 0x3145);
        assert(REG(ZX133_WOE_RX_RING_EN) == 5);
    }
    assert(enables == 1 && seeded);
    assert(configure(false) == 0 && !enables);
    b->tx_ring_ready = b->tx_seeded = false;
    b->started = false;
    assert(configure(false) == 0 && !enables);
    b->started = true;
    b->tx_ring_ready = b->tx_seeded = false;
    assert(configure(true) == 0 && !enables);
    b->tx_ring_ready = b->tx_seeded = false;
    chip.ser_in_progress = true;
    assert(configure(false) == 0 && !enables);
    chip.ser_in_progress = false;
    b->tx_ring_ready = b->tx_seeded = false;
    struct mtk_wed_device other = {0};
    b->wed = &other;
    dev.tx_ring[1].flags = 0;
    assert(configure(false) == -EINVAL && !applied && !seeded && !enables);
    assert(!b->tx_ring_ready && !dev.tx_ring[1].flags);
    b->wed = &dev;
    fail_seed = true;
    assert(configure(false) == -ENOMEM && !enables && !b->tx_ring_ready);
    assert(!(dev.tx_ring[1].flags & MTK_WED_RING_CONFIGURED));
    fail_seed = false;
    assert(configure(false) == 0 && enables == 1);
    assert(dev.tx_ring[1].flags & MTK_WED_RING_CONFIGURED);

    /* A late setup passed the outer started check but then lost to stop. */
    zte_nnp_woe_hw_band_set_enable(b, false);
    unsigned drops = drop_calls[1];
    b->tx_ring_ready = b->tx_seeded = false;
    stop_before_lock = true;
    assert(configure(false) == 0 && enables == 1 && !b->started);
    assert(drop_calls[1] == drops && (zx132 || band_drop[1]));
    stop_before_lock = false;
    if (zx132) assert(REG(ZX132_WOE_CORE_STRIDE + ZX132_WOE_CTRL) == 0);
    else assert(REG(ZX133_WOE_TX_RING_EN) == 0x1041);

    /* With only this band attached, failed initialization must stay stopped. */
    chip.bands[0].attached = false;
    chip.active_num_bands = 2;
    dev.running = true;
    b->tx_seeded = b->rx_seeded = false;
    services = 0;
    fail_seed = true;
    zte_nnp_wed_start(&dev, 0);
    assert(!dev.running && !b->started && !services);
    assert(!b->rx_seeded);
    fail_seed = false;
    zte_nnp_wed_start(&dev, 0);
    assert(dev.running && b->started && b->tx_seeded && services == (zx132 ? 3U : 4U));
    assert(b->rx_seeded);
}
int main(void) {
    check(false);
    check(true);
    puts("PASS late WED TX: both chips, registration order, reset, SER and seed retry");
}
'''

with tempfile.TemporaryDirectory() as temp:
    path = Path(temp)
    (path / 'test.c').write_text(harness, encoding='utf8')
    subprocess.run([os.getenv('CC', 'cc'), '-std=gnu11', '-O2', '-Wall', '-Wextra',
                    '-Werror', '-I', str(src), 'test.c', '-o', 'test'], cwd=path, check=True)
    subprocess.run([str(path / 'test')], check=True)

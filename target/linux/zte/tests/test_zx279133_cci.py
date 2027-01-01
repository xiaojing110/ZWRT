#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the patched ZX279133 CCI sysfs writers on simulated registers.

    python3 target/linux/zte/tests/test_zx279133_cci.py <patched kernel tree>

Use CC to select the host compiler. This never accesses device clocks.
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

src = (Path(sys.argv[1]) / "drivers/clk/clk-zx279133.c").read_text()


def function(name):
    start = re.search(r"^static \w+ " + name + r"\(", src, re.M).start()
    return src[start:src.index("\n}", start) + 2]


start = src.index("struct zx279133_p1376_entry {")
table = src[start:src.index("\n};", src.index("zx279133_p1376_table[]", start)) + 3]

model = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>

typedef uint32_t u32;
struct device;
struct device_attribute;
struct zx279133_topcrm_clk {
    u32 *base, *p1376_pll_base;
};
static u32 muxes[4], pll[2], writes[4], nr;
static bool zx279133_oc_is_132, fail_lock, zx279133_oc_cci_fixed;
static unsigned long zx279133_p1376_vco_hz = 1376256000UL, zx279133_nppt_cur_hz;
static struct zx279133_topcrm_clk ctl = { .base = muxes, .p1376_pll_base = pll };

#define ZX279133_TOPCRM_CPU_CCI_MUX_CTRL 0
#define ZX279133_TOPCRM_PON_NPPT_WCLK_MUX_CTRL 1
#define ZX279133_CPU_PLL_CONFIG0 0
#define ZX279133_CPU_PLL_CONFIG1 1
#define ZX279133_CPU_PLL_LOCK (1U << 30)
#define ZX279133_CPU_PLL_POWERDOWN (1U << 28)
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, y) ((x) = (y))
#define dev_get_drvdata(d) (&ctl)
#define dev_info(...) ((void)0)
#define dev_err(...) ((void)0)
static int locked;
#define mutex_lock(l) assert(locked++ == 0)
#define mutex_unlock(l) assert(--locked == 0)
#define ZX279133_TOPCRM_SYS_MUX_CTRL 2
#define ZX279133_TOPCRM_MISC_DIV_CTRL 3
#define ZX279133_P1376_STOCK_HZ 1376256000UL
#define ZX279133_NPPT_STOCK_HZ 416666666UL
#define ZX279132_NPPT_STOCK_HZ 500000000UL
static unsigned long zx279133_p1376_stock_hz = ZX279133_P1376_STOCK_HZ;
typedef uint64_t u64;
#define div64_u64(a, b) ((a) / (b))
#define sysfs_emit(b, ...) (assert(locked), snprintf(b, 512, __VA_ARGS__))
#define zx279133_cpu_pll_transition_lock() ((void)0)
#define zx279133_cpu_pll_transition_unlock() ((void)0)
#define udelay(t) ((void)0)
#define blocking_notifier_call_chain(...) ((void)0)
#define zx279132_p2458_set_freq(...) (-ENOSYS)
#define sysfs_streq(a,b) (!strcmp((a),(b)))
#define kstrtou32(s,b,p) (sscanf(s, "%u", p) == 1 ? 0 : -EINVAL)
#define writel(v,p) (*(p) = (v))

static u32 readl(u32 *p)
{
    return *p | ((p == pll && !fail_lock) ? ZX279133_CPU_PLL_LOCK : 0);
}

static void zx279133_topcrm_update_bits(u32 *p, u32 mask, u32 val, bool flush)
{
    *p = (*p & ~mask) | (val & mask);
    if (p == muxes && (mask & 0x70)) {
        assert(nr < ARRAY_SIZE(writes));
        writes[nr++] = (*p >> 4) & 7;
    }
}
"""

cases = r"""
#define ppu(s) npu_freq_mhz_store(NULL, NULL, s, strlen(s))
#define mode(s) cci_mode_store(NULL, NULL, s, strlen(s))

static void change(const char *mhz, u32 target)
{
    nr = 0;
    assert(ppu(mhz) == (ssize_t)strlen(mhz));
    /* First park on 500 MHz. Check every write, before a second sysfs call. */
    assert(nr == 2 && writes[0] == 7 && writes[1] == target);
}

static void select_mode(const char *name, u32 target)
{
    nr = 0;
    assert(mode(name) == (ssize_t)strlen(name));
    assert(nr == 1 && writes[0] == target);
}

static void check_status(const char *expected)
{
    char buf[512];

    assert(oc_status_show(NULL, NULL, buf) > 0);
    assert(!locked);
    if (expected) {
        assert(strstr(buf, "cci_khz=500000 cci_mux=7 "));
        assert(strstr(buf, expected));
    } else {
        assert(strstr(buf, "soc=zx279132 ") && !strstr(buf, "cci_fixed="));
    }
}

int main(void)
{
    const char *rates[] = { "750", "800", "900", "1000", "1100", "1200", "688" };
    const u32 expected[] = { 7, 7, 7, 7, 4, 4, 6 };

    muxes[0] = 6 << 4;
    for (size_t i = 0; i < ARRAY_SIZE(rates); i++)
        change(rates[i], expected[i]);
    for (size_t i = 0; i < ARRAY_SIZE(rates); i++) {
        change(rates[i], expected[i]);
        select_mode("auto", expected[i]);
    }
    change("800", 7);
    check_status("cci_fixed=0");
    select_mode("500", 7);
    check_status("cci_fixed=1");
    select_mode("auto", 7);
    check_status("cci_fixed=0");
    change("688", 6);
    select_mode("500", 7);
    change("1100", 7);
    assert(mode("sync") == -EINVAL);
    change("688", 7);
    select_mode("400", 5);
    change("800", 5);
    assert(mode("half") == -EINVAL);
    fail_lock = true;
    nr = 0;
    assert(ppu("900") == -ETIMEDOUT);
    assert(nr == 2 && writes[0] == 7 && writes[1] == 5);
    assert(zx279133_p1376_vco_hz == 1600000000UL);
    fail_lock = false;
    change("750", 5);
    select_mode("auto", 7);
    change("1100", 4);
    select_mode("half", 4);
    change("800", 7);
    select_mode("sync", 6);
    change("750", 7);
    change("688", 6);
    nr = 0;
    assert(ppu("801") == -EINVAL && mode("bad") == -EINVAL && !nr);
    zx279133_oc_is_132 = true;
    muxes[0] = 0;
    select_mode("auto", 3);
    select_mode("500", 2);
    select_mode("half", 1);
    select_mode("sync", 3);
    check_status(NULL);
    puts("PASS: automatic CCI, fixed overrides, lock failure and ZX279132 modes");
    return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "cci"
    status = src[src.index("static u32 zx279132_oc_sys_khz("):
                 src.index("static u32 zx279133_oc_best_cci_mux(")]
    code = "\n".join([model, table, status, function("zx279133_oc_best_cci_mux"),
                      function("zx279133_oc_status_locked"), function("oc_status_show"),
                      function("npu_freq_mhz_store"), function("cci_mode_store"), cases])
    subprocess.run([os.getenv("CC", "cc"), "-std=gnu11", "-Wall", "-Werror",
                    "-O2", "-x", "c", "-", "-o", exe], input=code, text=True, check=True)
    subprocess.run([exe], check=True)

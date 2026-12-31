# SPDX-License-Identifier: GPL-2.0-only
"""Run the real WED PS/link reporting blocks from mt7915 and mt7996."""

import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile


def read_source(source, name):
    if source.is_dir():
        return (source / name).read_text(encoding='utf8')
    # Also accept patch 240 directly. Do not combine partial hunks.
    parts = []
    match = False
    for line in source.read_text(encoding='utf8').splitlines():
        if line.startswith('+++ '):
            match = line.split()[1] == 'b/' + name
        elif match:
            if line.startswith('@@ '):
                parts.append('/* next hunk */')
            elif line.startswith(('+', ' ')):
                parts.append(line[1:])
    return '\n'.join(parts)


def report_block(source, chip):
    code = read_source(source, f'mt{chip}/mac.c')
    start, = re.finditer(r'(?m)^\s*in_ps\s*=\s*test_bit\(MT_WCID_FLAG_PS,', code)
    end = code.index('} else if (run_aql) {', start.start()) + 1
    body = code[start.start():end]
    if '/* next hunk */' in body or 'mt76_wed_sta_meta_update(' not in body:
        raise ValueError(f'mt{chip}: incomplete WED station update block')
    return body


def wake_block(source):
    code = read_source(source, 'mt7915/mac.c')
    start = code.index('void mt7915_plcr_wake_work(')
    start = code.index('if (!test_bit(MT_WCID_FLAG_PS,', start)
    end = code.index('\n\t}\n\tmutex_unlock(', start)
    body = code[start:end]
    if '/* next hunk */' in body or 'mt76_wed_sta_set_plcr(' not in body:
        raise ValueError('incomplete mt7915 PLCR wake block')
    return body


PRELUDE = r'''
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
typedef int8_t s8;
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define BIT(n) (1UL << (n))
#define HZ 1000UL
#define msecs_to_jiffies(ms) ((unsigned long)(ms))
#define time_after_eq(a, b) ((long)((a) - (b)) >= 0)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, y) ((x) = (y))
#define MT_WCID_FLAG_PS 3
#define test_bit(n, p) (!!(*(p) & BIT(n)))
#define ewma_avg_signal_read(v) (*(v))
#define cfg80211_calculate_bitrate(v) (*(v))
#define rcu_read_unlock() ((void)0)
#define mt7915_mac_sta_hw_rx_air_active(dev, sta) (hw_active)

struct station {
    struct { unsigned flowid_mask, btwt_mask; } twt;
    unsigned long ps_since, weak_since, woe_meta_last_ts;
#if CHIP == 7915
    u32 ps_prev_rx_airtime;
#else
    u64 ps_prev_rx_airtime;
#endif
    int avg_ack_signal;
    s8 ack_signal, woe_last_rssi;
    u8 woe_last_link_flags, woe_awake_samples;
    u32 plcr_last_kbps;
    bool woe_rel_slow;
};
struct wcid { unsigned long flags; u8 phy_idx; u16 idx; u32 rate; };
struct band { u8 band_idx; };
struct phy { struct band *mt76; };
struct device { struct { int wed; } mmio; };
struct fixture {
    struct station sta;
    struct wcid wcid;
    bool fail;
    unsigned tries, updates;
    u8 flags;
    u32 kbps;
    u16 burst;
};
static struct fixture f;
static struct device device;
static struct band band = { .band_idx = 1 };
static struct phy radio = { .mt76 = &band };
static unsigned errors;

#define CHECK(x) do { \
    if (!(x) && errors++ < 8) \
        fprintf(stderr, "mt%d line %d: %s\n", CHIP, __LINE__, #x); \
} while (0)

static int mt76_wed_sta_meta_update(int *wed, struct mt76_wed_sta_meta_msg *m)
{
    CHECK(wed == &device.mmio.wed && m->wcid == f.wcid.idx);
    CHECK(m->band_idx == band.band_idx && m->rssi == -f.sta.avg_ack_signal);
    CHECK(m->link_flags & MT76_WED_STA_FLAG_LINK_UPDATE);
    f.tries++;
    if (f.fail)
        return -1;
    f.updates++;
    f.flags = m->link_flags & ~MT76_WED_STA_FLAG_LINK_UPDATE;
    return 0;
}

static int mt76_wed_sta_set_plcr(struct device *d, u16 idx, u32 kbps, u16 burst)
{
    CHECK(d == &device && idx == f.wcid.idx);
    f.kbps = kbps;
    f.burst = burst;
    return 0;
}

static void reset(void)
{
    f = (struct fixture) {
        .sta = { .avg_ack_signal = 50, .woe_last_rssi = -50 },
        .wcid = { .idx = 37, .phy_idx = 1, .rate = 1500 }
    };
}

#if CHIP == 7915
#define jiffies 23101UL
static void wake_work(bool ps)
{
    struct station *msta = &f.sta;
    struct device *mdev = &device;
    struct wcid *wcid = &f.wcid;

    wcid->flags = ps ? BIT(MT_WCID_FLAG_PS) : 0;
    /* WAKE BLOCK */
}
#endif

/* Kernel time and the raw counters are inputs, as of one station sweep. */
static void sample(unsigned long now, bool ps, u64 air, bool hw_active)
{
    struct wcid *wcid = &f.wcid;
    struct phy *phy = &radio;
    struct device *mdev = &device;
    u32 want_kbps = 0;
    u16 want_burst = 20;
    bool in_ps, in_twt;
    u8 link_flags;
    s8 rssi;
#if CHIP == 7915
    struct station *msta = &f.sta;
    u32 rx_air = (u32)air;
    bool hw_act;
#else
    struct station *slink = &f.sta;
    u64 rx_air = air;
    u32 weak_phy_100k = 0;
    int avg_sig = 0;
    (void)hw_active;
#endif
    wcid->flags = ps ? BIT(MT_WCID_FLAG_PS) : 0;
    /* Insert the driver's own per-link policy, notification and clamp. */
'''

CASES = r'''
    CHECK(f.sta.woe_last_link_flags == f.flags);
    CHECK(f.sta.plcr_last_kbps == f.kbps);
}

#define PS MT76_WED_STA_FLAG_PS
#define TWT MT76_WED_STA_FLAG_TWT
#define WEAK MT76_WED_STA_FLAG_WEAK_LINK

static void fast_ps(bool hardware_only)
{
    unsigned long t = 1000;
    u64 air = UINT32_MAX - 2ULL;

    reset();
    sample(t, false, air, false);
    CHECK(!f.flags && !f.tries);
    /* Capture PS at the first sweep, even if the RX counters advanced. */
    sample(t += 50, true, ++air, true);
    CHECK(f.flags == PS && f.updates == 1 && f.tries == 1);
    sample(t += 50, true, air, false);
    CHECK(f.flags == PS && f.tries == 1);
    /* 12s of retransmissions keep renewing the silence timer. */
    for (unsigned i = 0; i < 24; ++i) {
        t += i % 2 ? 800 : 200;
        air += !hardware_only;
        sample(t, true, air, hardware_only);
        CHECK(f.flags == PS && !f.kbps);
    }
    CHECK(f.updates < 6); /* metadata refresh, not a change per retry */
    unsigned before = f.updates;
    for (unsigned i = 0; i < 2; ++i) {
        sample(t += 100, false, air, false);
        CHECK(f.flags == PS && !f.sta.ps_since && f.updates == before);
    }
    sample(t += 100, false, air, false);
    CHECK(!f.flags && !f.sta.ps_since && f.updates == before + 1);
    sample(t + 50, false, air, false);
    CHECK(f.updates == before + 1);
}

/* Brief wakes between PS reports must not churn all active flow pairs. */
static void brief_wakes(void)
{
    unsigned long t = 1000;

    reset();
    sample(t, true, t, false);
    for (unsigned i = 0; i < 60; ++i) {
        bool ps = i % 3 == 2;
        t += 100;
        sample(t, ps, t, false);
        CHECK(f.flags == PS && !f.kbps);
        if (!ps)
            CHECK(!f.sta.ps_since);
    }
    CHECK(f.updates == 2); /* initial report and five-second refresh */
    for (unsigned i = 0; i < 3; ++i) {
        t += 100;
        sample(t, false, t, false);
        CHECK(f.flags == (i < 2 ? PS : 0));
    }
    sample(t + 100, true, t + 100, false);
    sample(t + 200, false, t + 200, false);
    CHECK(f.flags == PS && !f.kbps);
    /* A new station must not inherit an in-progress wake. */
    reset();
    sample(t + 300, false, t + 300, false);
    CHECK(!f.flags && f.tries == 1 && f.sta.woe_meta_last_ts == t + 300);
}

static void notify_retry(void)
{
    reset();
    f.fail = true;
    sample(1000, true, 1, false);
    CHECK(f.tries == 1 && !f.flags && !f.sta.woe_meta_last_ts);
    f.fail = false;
    sample(1250, true, 2, false);
    CHECK(f.tries == 2 && f.flags == PS && f.sta.woe_meta_last_ts == 1250);
    sample(1350, false, 3, false);
    sample(1450, false, 4, false);
    CHECK(f.tries == 2 && f.flags == PS);
    f.fail = true;
    for (unsigned i = 0; i < 260; ++i) {
        sample(1550 + i * 100, false, 5, false);
        CHECK(f.tries == 3 + i && f.flags == PS && f.sta.woe_meta_last_ts == 1250);
    }
    f.fail = false;
    sample(27550, false, 6, false);
    CHECK(f.tries == 263 && !f.flags && f.sta.woe_meta_last_ts == 27550);
}

static void idle_and_wake(void)
{
    reset();
    sample(1000, false, 0, false);
    sample(12000, false, 0, false);
    CHECK(!f.flags && !f.sta.ps_since && !f.kbps);
    sample(13000, true, 1, false);
    sample(15999, true, 1, false);
    CHECK(f.flags == PS && !f.kbps);
    sample(16000, true, 1, false);
    CHECK(f.flags == PS && f.kbps == 512 && f.burst == 128);
    sample(23000, true, 1, false);
    CHECK(f.flags == PS && f.kbps == 512);
#if CHIP == 7915
    wake_work(true);
    CHECK(f.flags == PS && f.kbps == 512);
    wake_work(false);
    CHECK(f.flags == PS && !f.kbps && !f.burst && !f.sta.plcr_last_kbps);
#endif
    sample(23100, false, 1, false);
    CHECK(f.flags == PS && !f.kbps && !f.burst && !f.sta.ps_since);
    sample(23200, false, 1, false);
    CHECK(f.flags == PS);
    sample(23300, false, 1, false);
    CHECK(!f.flags && !f.kbps && !f.burst && !f.sta.ps_since);
}

static void weak_link(void)
{
    reset();
    f.sta.avg_ack_signal = 90;
    f.wcid.rate = 900;
    sample(1000, false, 1, false);
    sample(3999, false, 2, false);
    CHECK(!f.flags);
    sample(4000, false, 3, false);
    CHECK(f.flags == WEAK);
    sample(4050, true, 4, false);
    CHECK(f.flags == (PS | WEAK));
    sample(4100, false, 5, false);
    CHECK(f.flags == (PS | WEAK));
    f.wcid.rate = 1200;
    sample(4200, false, 6, false);
    CHECK(f.flags == PS);
    sample(4300, false, 7, false);
    CHECK(!f.flags);
}

static void twt(bool broadcast)
{
    reset();
    f.sta.twt.btwt_mask = broadcast;
    f.sta.twt.flowid_mask = !broadcast;
    sample(1000, false, 1, false);
    sample(1500, false, 2, false);
    u8 active = f.flags;
    sample(11499, false, 2, false);
    u8 before = f.flags;
    sample(11500, false, 2, false);
    u8 idle = f.flags;
    sample(12000, false, 3, false);
    u8 resumed = f.flags;
    printf("mt%d %s active/before10s/idle/resumed: %u/%u/%u/%u\n",
           CHIP, broadcast ? "BTWT" : "TWT", active, before, idle, resumed);
    CHECK(!((active | before | idle | resumed) & ~TWT));
    CHECK(!active && !before && idle == TWT && !resumed);
    sample(12050, true, 4, false);
    CHECK(f.flags & PS);
    f.sta.twt.btwt_mask = f.sta.twt.flowid_mask = 0;
    sample(12100, false, 5, false);
    CHECK(f.flags == PS && !f.kbps);
    sample(12200, false, 6, false);
    CHECK(f.flags == PS);
    sample(12300, false, 7, false);
    CHECK(!f.flags && !f.kbps);
}

int main(void)
{
    fast_ps(false);
    if (CHIP == 7915)
        fast_ps(true);
    brief_wakes();
    notify_retry();
    idle_and_wake();
    weak_link();
    twt(false);
    if (CHIP == 7996)
        twt(true);
    printf("%s mt%d WED station PS reporting: %u failures\n",
           errors ? "FAIL" : "PASS", CHIP, errors);
    return errors != 0;
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='patched mt76 tree or patch 240')
    args = parser.parse_args()
    header = read_source(args.source, 'mt76.h')
    flags = re.findall(r'^#define MT76_WED_STA_FLAG_\w+\s+BIT\(\d+\)', header, re.M)
    meta = re.search(r'^struct mt76_wed_sta_meta_msg \{.*?^\};', header, re.M | re.S)
    if not meta or len(flags) < 4:
        raise ValueError('WED station flags or metadata layout missing from mt76.h')
    prelude = PRELUDE.replace('struct station {', '\n'.join(flags) + '\n' +
                              meta.group() + '\nstruct station {')
    helper = re.search(r'^static inline bool mt76_wed_report_ps\(.*?^\}', header,
                       re.M | re.S)
    if helper:  # Permit running the regression against the old driver too.
        prelude = prelude.replace('struct station {', helper.group() + '\nstruct station {')
    prelude = prelude.replace('/* WAKE BLOCK */', wake_block(args.source))
    cc = shlex.split(os.environ.get('CC', 'cc'))
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        for chip in (7915, 7996):
            program = prelude + report_block(args.source, chip) + CASES
            src = Path(tmp) / f'ps{chip}.c'
            exe = src.with_suffix('')
            src.write_text(program, encoding='utf8')
            subprocess.run([*cc, '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                            *shlex.split(os.environ.get('CFLAGS', '')), f'-DCHIP={chip}', str(src),
                            '-o', str(exe)], check=True)
            failures += subprocess.run([str(exe)]).returncode != 0
    return int(failures > 0)


if __name__ == '__main__':
    raise SystemExit(main())

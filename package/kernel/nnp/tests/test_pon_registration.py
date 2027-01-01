# SPDX-License-Identifier: GPL-2.0-only
"""Exercise local assignment accounting and the GET/CLEAR_PEERS ioctl cases."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path, help='path to package/kernel/nnp/src')
parser.add_argument('--peers', type=Path, help='optional path to zte-pon-tools/src/pon_peers.c')
args = parser.parse_args()
src = args.source.resolve()
fsm = (src / 'nnp_pon.c').read_text(encoding='utf8')
hw = (src / 'nnp_pon_hw.c').read_text(encoding='utf8')
head = (src / 'nnp_pon_hw.h').read_text(encoding='utf8')
api = (src / 'nnp_pon_uapi.c').read_text(encoding='utf8')


def part(text, start, end='\n}'):
    i = text.index(start)
    return text[i:text.index(end, i) + len(end)] + '\n'


harness = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <sys/stat.h>
#include <time.h>
#include "zte_pon_uapi.h"
#include "nnp_pon.h"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define NSEC_PER_SEC 1000000000ULL
#define U32_MAX UINT32_MAX
static u64 now = 1;
static bool admin = true;
static bool fail_alloc, fail_copy;
#define capable(x) admin
static u64 ktime_get_boottime_ns(void) { return now; }
#define lockdep_assert_held(ptr) assert(*(ptr) == 1)
#define mutex_lock(ptr) do { assert(!*(ptr)); *(ptr) = 1; } while (0)
#define mutex_unlock(ptr) do { assert(*(ptr) == 1); *(ptr) = 0; } while (0)
#define kzalloc(n, flags) (fail_alloc ? NULL : calloc(1, n))
#define kfree free
#define copy_to_user(d,s,n) (assert(!pon->cfg_lock), fail_copy ? 1 : (memcpy(d,s,n), 0))
'''
xg = part(hw, 'static void nnp_pon_poll_xgmac_locked(')
gp = part(hw, 'static void nnp_pon_poll_gpon_locked(')
present = 'struct nnp_pon_registration {' in head
if present:
    harness += '#define HAVE_REGISTRATION\n'
    harness += part(head, 'struct nnp_pon_registration {', '\n};')
harness += r'''
struct nnp_pon_ctx {
    int cfg_lock;
    u8 pon_mode, onu_state, sn8[8];
    struct nnp_pon_ploam_fsm ploam_fsm;
#ifdef HAVE_REGISTRATION
    struct nnp_pon_registration registration;
#endif
};
'''
if present:
    harness += part(head, 'static inline void nnp_pon_reset_registration_locked(')
    harness += part(hw, 'static void nnp_pon_note_assignment_locked(')
    harness += part(api, 'static void nnp_pon_fill_peers_locked(')
    # Both callers sit inside the existing accepted assignment paths.
    assert hw.count('nnp_pon_note_assignment_locked(pon,') == 2
    assert xg.index('if (act & NNP_PON_ACT_PROG_ONUID_OMCC)') < xg.index(
        'nnp_pon_note_assignment_locked(pon, nid);') < xg.index('pon->onu_id = nid;')
    assert gp.index('case 0x03: /* Assign_ONU-ID') < gp.index(
        'nnp_pon_note_assignment_locked(pon, new_id);') < gp.index('case 0x04:')
    assert 'pon->registration.epoch = get_random_u64();' in hw
    assert 'if (prev_mode != mode)\n\t\tnnp_pon_reset_registration_locked(pon);' in hw
    assert 'if (sn_in[0] && memcmp(pon->sn8, sn8, sizeof(sn8)))\n' \
           '\t\t\tnnp_pon_reset_registration_locked(pon);' in api

harness += r'''
static int request(struct nnp_pon_ctx *pon, unsigned int cmd, struct zte_pon_peers *uarg)
{
    int ret = 0;
    switch (cmd) {
'''
harness += api[api.index('\tcase ZTE_PON_IOC_GET_PEERS:'):api.index(
    '\n\tdefault:', api.index('\tcase ZTE_PON_IOC_CLEAR_PEERS:'))]
harness += r'''
    default: return -ENOTTY;
    }
    assert(!pon->cfg_lock);
    return ret;
}

/* Input is an already validated local assignment, with no raw frames. */
static int xg_assignment(struct nnp_pon_ploam_fsm *fsm, u16 new_id,
                         struct nnp_pon_ploam_out *out)
{
'''
# Keep the driver's O3 gate and accepted transition, excluding frame handling.
xs = part(fsm, 'case NNP_PON_PLOAM_DS_ASSIGN_ONUID:', '\n\t}')
harness += part(xs, 'if (fsm->onu_state', 'return 0;')
harness += part(xs, 'fsm->onu_id = new_id;', 'return 0;')
harness += r'''
}
static void nnp_pon_gpon_set_state_locked(struct nnp_pon_ctx *pon, u8 state, u16 id)
{
    (void)id;
    pon->onu_state = state;
}
static void offer(struct nnp_pon_ctx *pon, u16 new_id)
{
    mutex_lock(&pon->cfg_lock);
    if (pon->pon_mode == ZTE_PON_MODE_GPON) {
'''
gs = part(gp, 'case 0x03: /* Assign_ONU-ID', 'case 0x04:')
gcond = gs[gs.index('if (pon->onu_state'):gs.index(' &&')]
harness += gcond + ') {\n'
if present:
    harness += part(gs, 'nnp_pon_note_assignment_locked(', ';')
harness += part(gs, 'nnp_pon_gpon_set_state_locked(', ';')
harness += r'''
        }
    } else {
        struct nnp_pon_ploam_out out = {0};
        pon->ploam_fsm.onu_state = pon->onu_state;
        assert(!xg_assignment(&pon->ploam_fsm, new_id, &out));
        u32 act = out.hw_actions;
'''
harness += part(xg, 'if (act & NNP_PON_ACT_PROG_ONUID_OMCC) {', 'u16 nid = pon->ploam_fsm.onu_id;')
if present:
    harness += part(xg, 'nnp_pon_note_assignment_locked(', ';')
harness += r'''
            (void)nid;
        }
        pon->onu_state = pon->ploam_fsm.onu_state;
    }
    mutex_unlock(&pon->cfg_lock);
}
static void accept(struct nnp_pon_ctx *pon, u16 id)
{
    pon->onu_state = 3;
    offer(pon, id);
    assert(pon->onu_state == 4);
}
static void run(u8 mode)
{
    struct nnp_pon_ctx p = {.pon_mode = mode};
    struct zte_pon_peers out;
    const unsigned int get = ZTE_PON_IOC_GET_PEERS, clear = ZTE_PON_IOC_CLEAR_PEERS;
    u64 first = now;
    for (unsigned int i = 0; i < sizeof(p.sn8); ++i)
        p.sn8[i] = (u8)(i + 1);
    memset(&out, 0xa5, sizeof(out));
    assert(!request(&p, get, &out) && !out.count && !out.assign_rx);
    u64 epoch = out.epoch;
    accept(&p, 0);
    assert(!request(&p, get, &out) && out.count == 1 && out.assign_rx == 1);
    assert(!memcmp(p.sn8, out.peers[0].sn, sizeof(p.sn8)));
    assert(out.peers[0].pon_mode == mode && out.peers[0].onu_id == 0);
    assert(out.peers[0].first_ns == first && out.peers[0].reg_cnt == 1);
    /* Copies at O4 and O5 cannot create, or extend, an assignment. */
    now += 10;
    offer(&p, 0);
    assert(p.onu_state == 4);
    assert(!request(&p, get, &out) && out.assign_rx == 1 && out.peers[0].reg_cnt == 1);
    assert(out.peers[0].last_ns == first);
    p.onu_state = 5;
    now += 10;
    offer(&p, 0);
    assert(p.onu_state == 5);
    assert(!request(&p, get, &out) && out.assign_rx == 1 && out.peers[0].reg_cnt == 1);
    assert(out.peers[0].last_ns == first);
    /* A fresh O3 can assign the same ID within a second. */
    now += 10;
    accept(&p, 0);
    assert(now - first < NSEC_PER_SEC);
    assert(!request(&p, get, &out) && out.assign_rx == 2 && out.peers[0].reg_cnt == 2);
    assert(out.peers[0].first_ns == first && out.peers[0].last_ns == now);
    accept(&p, 1);
    for (int i = 0; i < 3; ++i) {
        assert(!request(&p, get, &out) && out.epoch == epoch && out.now_ns == now);
        assert(out.count == 1 && out.assign_rx == 3 && out.peers[0].reg_cnt == 3);
        assert(out.peers[0].first_ns == first && out.peers[0].last_ns == now);
        assert(out.peers[0].onu_id == 1 && !out.foreign_rx && !out.unconfirmed);
    }
    admin = false;
    assert(request(&p, clear, NULL) == -EPERM && request(&p, get, &out) == -EPERM);
    admin = true;
    fail_alloc = true;
    assert(request(&p, get, &out) == -ENOMEM);
    fail_alloc = false;
    fail_copy = true;
    assert(request(&p, get, &out) == -EFAULT);
    fail_copy = false;
    assert(!request(&p, get, &out) && out.peers[0].reg_cnt == 3);
    assert(!request(&p, clear, NULL));
    assert(!request(&p, get, &out) && !out.count && !out.assign_rx && out.epoch != epoch);
    assert(!out.peers[0].reg_cnt && !out.peers[0].last_ns);
    accept(&p, 1);
    assert(!request(&p, get, &out) && out.count == 1 && out.peers[0].reg_cnt == 1);
    assert(out.peers[0].first_ns == now);
#ifdef HAVE_REGISTRATION
    p.registration.reg_cnt = U32_MAX - 1;
    accept(&p, 1);
    assert(!request(&p, get, &out) && out.assign_rx == U32_MAX);
    assert(out.peers[0].reg_cnt == U32_MAX);
    ++now;
    accept(&p, 2);
    assert(!request(&p, get, &out) && out.assign_rx == U32_MAX);
    assert(out.peers[0].reg_cnt == U32_MAX && out.peers[0].onu_id == 2);
    assert(out.peers[0].last_ns == now);
#endif
}
'''
if args.peers:
    peers = args.peers.read_text(encoding='utf8')
    daemon = args.peers.with_name('main.c').read_text(encoding='utf8')
    harness += r'''
#include <fcntl.h>
/* Only the one synthetic, in-memory unit exists. Never use files or devices. */
static struct nnp_pon_ctx *line;
static bool removed;
#define zte_mode_is_epon nnp_pon_mode_is_epon
#define zte_parse_sn_8b(src,dst) ((void)(src), memcpy(dst, line->sn8, 8), true)
static int nonblock_lock = 42;
#define peers_lock(wait) ((wait) ? 42 : nonblock_lock)
#define close(fd) assert((fd) == 42)
#define unlink(path) (removed = true, 0)
static int fake_ioctl(int fd, unsigned int cmd)
{
    assert(fd == 7 && cmd == ZTE_PON_IOC_CLEAR_PEERS);
    int rc = request(line, cmd, NULL);
    if (rc < 0) {
        errno = -rc;
        return -1;
    }
    return 0;
}
#define ioctl(fd,cmd) fake_ioctl(fd,cmd)
'''
    harness += part(peers, '#define PEERS_MAX', '\n};')
    harness += part(peers, 'struct peer_db {', '\n};')
    if 'static uint32_t peer_total(' in peers:
        harness += '#define HAVE_PEER_TOTAL\n'
        harness += part(peers, 'static uint32_t peer_total(')
        for printer in ('static void peers_format_json(', 'static void peers_print('):
            assert 'peer_total(r)' in part(peers, printer)
    for name in ('static bool peer_same_channel(', 'static struct peer_rec *peer_find(',
                 'static struct peer_rec *peer_add(', 'static void peer_set_id(',
                 'static void peers_merge(', 'int zte_peers_clear('):
        harness += part(peers, name)
    harness += r'''
#undef ioctl
#undef close
#undef unlink
static void history(void)
{
    static struct nnp_pon_ctx p = {.pon_mode = ZTE_PON_MODE_XGPON};
    struct zte_pon_info info = {.pon_mode = p.pon_mode, .onu_state = 5, .onu_id = 3};
    struct zte_pon_peers out;
    struct peer_db db = {.epoch = 1};
    int64_t wall = 1000;
    line = &p;
    for (unsigned int i = 0; i < sizeof(p.sn8); ++i)
        p.sn8[i] = (u8)(i + 1);
    struct peer_rec *r = peer_add(&db, p.sn8);
    r->mode = p.pon_mode;
    r->regs_prev = 2;
    r->regs_cur = 4;
    r->first = wall - 10;
    r->last = wall - 9;
    accept(&p, 3);
    for (int i = 0; i < 3; ++i) {
        assert(!request(&p, ZTE_PON_IOC_GET_PEERS, &out));
        peers_merge(&db, &out, &info, wall);
        assert(db.count == 1 && r->self && !r->replaced && r->onu_id == 3);
        assert(r->regs_prev == 6 && r->regs_cur == 1 && r->first == wall - 10);
    }
    now += 3 * NSEC_PER_SEC;
    accept(&p, 3);
    assert(!request(&p, ZTE_PON_IOC_GET_PEERS, &out));
    peers_merge(&db, &out, &info, wall + 3);
    assert(r->regs_prev == 6 && r->regs_cur == 2 && r->last == wall + 3);

    /* Rejected clears preserve the file. Success also clears the driver. */
    p.pon_mode = ZTE_PON_MODE_EPON;
    assert(zte_peers_clear(7) == -EOPNOTSUPP && !removed);
    p.pon_mode = info.pon_mode;
    admin = false;
    assert(zte_peers_clear(7) == -EPERM && !removed);
    admin = true;
    assert(!zte_peers_clear(7) && removed);
    memset(&db, 0, sizeof(db));
    for (int i = 0; i < 2; ++i) {
        assert(!request(&p, ZTE_PON_IOC_GET_PEERS, &out));
        peers_merge(&db, &out, &info, wall + 4);
        assert(db.count == 1 && r->self && r->onu_id == 3);
        assert(!r->regs_prev && !r->regs_cur);
    }
    accept(&p, 3);
    assert(!request(&p, ZTE_PON_IOC_GET_PEERS, &out));
    peers_merge(&db, &out, &info, wall + 4);
    assert(!r->regs_prev && r->regs_cur == 1);
#ifdef HAVE_REGISTRATION
    /* Saved rows follow the SN across modes. Only the driver count resets. */
    const u8 modes[] = {ZTE_PON_MODE_GPON, ZTE_PON_MODE_XGPON, ZTE_PON_MODE_XGSPON};
    for (unsigned i = 0; i < sizeof(modes); ++i) {
        u64 old_epoch = out.epoch;
        mutex_lock(&p.cfg_lock);
        nnp_pon_reset_registration_locked(&p);
        p.pon_mode = info.pon_mode = modes[i];
        mutex_unlock(&p.cfg_lock);
        assert(!request(&p, ZTE_PON_IOC_GET_PEERS, &out));
        assert(out.epoch != old_epoch && !out.assign_rx && !out.count);
        accept(&p, 3);
        assert(!request(&p, ZTE_PON_IOC_GET_PEERS, &out));
        assert(out.assign_rx == 1 && out.peers[0].pon_mode == modes[i]);
        for (int j = 0; j < 2; ++j) {
            peers_merge(&db, &out, &info, wall + 5 + i);
            assert(db.count == 1 && r->self && !r->replaced && r->mode == modes[i]);
            assert(r->regs_prev == i + 1 && r->regs_cur == 1);
        }
    }
#endif
    /* Previous and current counts share the same 32-bit history field
     * once the epoch changes. The accumulated count must never wrap. */
    r->regs_prev = UINT32_MAX - 1;
    r->regs_cur = 2;
#ifdef HAVE_PEER_TOTAL
    assert(peer_total(r) == UINT32_MAX);
#endif
    ++out.epoch;
    peers_merge(&db, &out, &info, wall + 4);
    assert(r->regs_prev == UINT32_MAX && r->regs_cur == 1);
    puts("PASS userspace history, old epoch, saturation, O5 and clears");
}

/* Drive the real update and save policy with scripted, in-memory snapshots. */
static struct zte_pon_info states[3];
static struct zte_pon_peers samples[2];
static struct peer_db saved;
static unsigned calls, fail_at, loads, writes, unlocks;
static u32 seen_state_seq[8];
static time_t wall = 10000, mtime;
static int read_snapshot(int fd, unsigned int cmd, void *out)
{
    unsigned i = calls++;
    assert((fd == 7 || fd == 0) && i < 5);
    if (calls == fail_at) {
        errno = EIO;
        return -1;
    }
    if (i % 2 == 0) {
        assert(cmd == ZTE_PON_IOC_GET_INFO);
        *(struct zte_pon_info *)out = states[i / 2];
        seen_state_seq[fd] = states[i / 2].state_seq;
    } else {
        assert(cmd == ZTE_PON_IOC_GET_PEERS);
        *(struct zte_pon_peers *)out = samples[i / 2];
    }
    return 0;
}
#define ioctl(fd,cmd,arg) read_snapshot(fd,cmd,arg)
#define close(fd) do { assert((fd) == 42); ++unlocks; } while (0)
#define ZTE_PON_PEERS_FILE "in-memory"
#define time(t) wall
#define stat(path,s) ((void)(path), (s)->st_mtime = mtime, 0)
#define peers_load(db,path) do { ++loads; *(db) = saved; } while (0)
#define peers_save(db,path) (++writes, saved = *(db), mtime = wall, 0)
'''
    if 'static int peers_snapshot(' in peers:
        harness += part(peers, 'static int peers_snapshot(')
    harness += part(peers, 'static bool peers_save_due(')
    harness += part(peers, 'static int peers_update(')
    harness += part(peers, 'int zte_peers_sync(')
    harness += part(daemon, '#define ZTE_PEERS_SYNC_MS', '\n')
    harness += r'''
#undef ioctl
#undef close
#undef time
#undef stat
static void update(int expected, unsigned n, unsigned saves, unsigned count)
{
    struct zte_pon_info info;
    struct zte_pon_peers *k;
    struct peer_db *db;
    calls = loads = writes = unlocks = 0;
    assert(peers_update(7, true, false, &db, &k, &info) == expected);
    assert(calls == n && unlocks == 1 && writes == saves);
    if (expected) {
        assert(!db && !k && !loads);
        return;
    }
    assert(loads == 1 && db && k && db->count == 1);
    assert(info.onu_id == 4 && db->recs[0].onu_id == 4 && db->recs[0].self);
    assert(db->recs[0].regs_cur == count && k->assign_rx == count);
    free(db);
    free(k);
    saved.dirty = saved.dirty_minor = false;
}
/* Exercise the real timer block, with a separate file description per open. */
static int observer;
static unsigned opens, closes;
#define dev_path "custom-pon"
#define open(path,flags) (assert(!strcmp((path), "custom-pon")), \
    assert((flags) == (O_RDONLY | O_NONBLOCK | O_CLOEXEC)), ++opens, observer)
#define close(fd) do { assert((fd) == 0); ++closes; } while (0)
static void tick(int master, u8 mode, u64 deadline)
{
    struct loop {
        int pon_fd;
        u64 next_peers_sync_ms;
        struct { u8 pon_mode; } cfg;
    } state = {master, deadline, {mode}}, *ctx = &state;
    const u64 now_ms = 1000;
    opens = closes = calls = loads = writes = unlocks = 0;
'''
    harness += part(daemon, 'if (ctx->pon_fd >= 0 && now_ms >= ctx->next_peers_sync_ms) {',
                    '\n\t\t}')
    harness += r'''
}
#undef open
#undef close
#undef dev_path
static void snapshots(void)
{
    static struct nnp_pon_ctx p = {.pon_mode = ZTE_PON_MODE_XGPON, .sn8 = {1}};
    const struct zte_pon_info stable = {.pon_mode = p.pon_mode,
        .onu_state = 5, .onu_id = 4, .sn = "mock"};
    line = &p;
    for (int i = 0; i < 2; ++i) {
        accept(&p, 4);
        assert(!request(&p, ZTE_PON_IOC_GET_PEERS, &samples[i]));
    }
    /* Old O5 ID and new table. The retry must also reread the table. */
    states[0] = states[1] = states[2] = stable;
    states[0].onu_id = 3;
    update(0, 5, 1, 2);
    assert(saved.recs[0].onu_id == 4 && saved.recs[0].regs_cur == 2);

    /* Repeated transitions cannot reach the file, even without a seq bump. */
    for (int i = 0; i < 5; ++i) {
        states[0] = states[1] = states[2] = stable;
        switch (i) {
        case 0: ++states[1].state_seq; break;
        case 1: states[1].pon_mode = ZTE_PON_MODE_GPON; break;
        case 2: states[1].onu_state = 4; break;
        case 3: states[1].onu_id = 3; break;
        case 4: states[1].sn[0] = 'x'; break;
        }
        update(-EAGAIN, 5, 0, 0);
    }
    for (fail_at = 1; fail_at <= 5; ++fail_at)
        update(-EIO, fail_at, 0, 0);
    fail_at = 0;

    /* Changing traffic counters does not invalidate an assignment. Keep
     * the existing one-hour throttle when only its count has changed. */
    states[1] = stable;
    ++states[1].omci_rx_cnt;
    accept(&p, 4);
    assert(!request(&p, ZTE_PON_IOC_GET_PEERS, &samples[0]));
    wall += PEERS_MINOR_SAVE_S - 1;
    update(0, 3, 0, 3);
    assert(saved.recs[0].regs_cur == 2);
    ++wall;
    update(0, 3, 1, 3);
    assert(saved.recs[0].regs_cur == 3);
    puts("PASS stable reads, bounded retry, no torn writes and save throttle");

    /* O4 -> O5 between INFO and PEERS. The tail INFO and retry must leave
     * POLLPRI pending on the daemon's master, including when fd 0 is free. */
    states[0].onu_state = 4;
    states[0].state_seq = seen_state_seq[7] = 1;
    states[1].state_seq = states[2].state_seq = 2;
    samples[1] = samples[0];
    observer = 0;
    tick(7, p.pon_mode, 1000);
    assert(seen_state_seq[7] == 1 && seen_state_seq[0] == 2);
    assert(opens == 1 && closes == 1 && calls == 5 && loads == 1 && unlocks == 1);
    fail_at = 3;
    tick(7, p.pon_mode, 1000);
    assert(opens == 1 && closes == 1 && calls == 3 && !loads && !writes && unlocks == 1);
    fail_at = 0;
    nonblock_lock = -EWOULDBLOCK;
    tick(7, p.pon_mode, 1000);
    assert(opens == 1 && closes == 1 && !calls && !unlocks);
    nonblock_lock = 42;
    observer = -1;
    tick(7, p.pon_mode, 1000);
    assert(opens == 1 && !closes && !calls && !unlocks);
    tick(-1, p.pon_mode, 1000);
    assert(!opens && !closes && !calls);
    tick(7, p.pon_mode, 1001);
    assert(!opens && !closes && !calls);
    tick(7, ZTE_PON_MODE_EPON, 1000);
    assert(!opens && !closes && !calls && seen_state_seq[7] == 1);
    puts("PASS independent periodic snapshot, pending master POLLPRI and observer cleanup");
}
'''
else:
    harness += '#define history() ((void)0)\n#define snapshots() ((void)0)\n'
harness += r'''
int main(void)
{
    const u8 modes[] = {ZTE_PON_MODE_EPON, ZTE_PON_MODE_10GEPON_SYM, ZTE_PON_MODE_10GEPON_ASYM};
    run(ZTE_PON_MODE_GPON);
    run(ZTE_PON_MODE_XGPON);
    run(ZTE_PON_MODE_XGSPON);
    for (unsigned int i = 0; i < sizeof(modes); ++i) {
        struct nnp_pon_ctx p = {.pon_mode = modes[i]};
        struct zte_pon_peers out;
        assert(request(&p, ZTE_PON_IOC_GET_PEERS, &out) == -EOPNOTSUPP);
        assert(request(&p, ZTE_PON_IOC_CLEAR_PEERS, NULL) == -EOPNOTSUPP);
    }
    snapshots();
    history();
    puts("PASS O3 reassignment, O4/O5 duplicates, snapshots, clear, saturation and EPON");
}
'''
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path / 'test.c').write_text(harness, encoding='utf8')
    subprocess.run([*shlex.split(os.getenv('CC', 'cc')), '-std=gnu11', '-Wall', '-Wextra',
                    '-Werror', '-O2', '-I', str(src), 'test.c', '-o', 'test'], cwd=path, check=True)
    subprocess.run([str(path / 'test')], cwd=path, check=True)

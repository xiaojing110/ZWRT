/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Static DBA host test. Keep the actual register, indirect write and commit
 * paths, with a single entry and a fault at the requested ioctl.
 *   cc -std=gnu11 -Wall -Wextra -Werror -ffunction-sections -fdata-sections \
 *      test_zx201_bwmap.c -Wl,--gc-sections -o test_zx201_bwmap
 */
#include <assert.h>
#include <sys/ioctl.h>

struct zx201_kreq;
static int sim_ioctl(int fd, unsigned long cmd, struct zx201_kreq *req);
#define ioctl sim_ioctl
#include "../src/zx201_olt.c"
#undef ioctl

static struct fttr_ctx ctx;
static const struct zx201_bwm_entry entry = { .hi = 0x100000U, .lo = 0x40005fU };
enum { CLAIM, COMMAND, HIGH, LOW, CYCLES, SWITCH, COMPLETE };
static unsigned int fault, writes;
static bool active_b, busy, fail_release, released;

static uint32_t word(const uint8_t *p)
{
	uint32_t v;

	memcpy(&v, p, sizeof(v));
	return be32toh(v);
}

static int sim_ioctl(int fd, unsigned long cmd, struct zx201_kreq *req)
{
	const uint32_t reg = word(req->address) >> 7;
	const uint32_t val = word(req->data);
	const uint32_t expected[][2] = {
		[CLAIM] = { ZX201_REG_DBA_CPU_CTRL, 2U },
		[COMMAND] = { ZX201_REG_DBA_BWMCMD, active_b ? 0U : 1U << 20 },
		[HIGH] = { ZX201_REG_DBA_BWMDAT1, entry.hi },
		[LOW] = { ZX201_REG_DBA_BWMDAT0, entry.lo },
		[CYCLES] = { active_b ? ZX201_REG_DBA_CYCMAPA_G : ZX201_REG_DBA_CYCMAPB_G, 3U },
		[SWITCH] = { ZX201_REG_DBA_CBAC, 0x00010101U },
	};

	assert(fd == ctx.periph_fd && !released);
	if (cmd == ZX201_IOC_READ) {
		switch (reg) {
		case ZX201_REG_DBA_CHS: req->result_le = htole32(!busy); break;
		case ZX201_REG_DBA_BWMST: req->result_le = htole32(1U); break;
		case ZX201_REG_DBA_CBAS: req->result_le = htole32(active_b ? 1U << 16 : 0U); break;
		case ZX201_REG_DBA_CBAC:
		case ZX201_REG_DBA_CYCMAPA_G:
		case ZX201_REG_DBA_CYCMAPB_G: req->result_le = 0; break;
		default: assert(0);
		}
		return 0;
	}
	assert(cmd == ZX201_IOC_WRITE);
	if (reg == ZX201_REG_DBA_CPU_CTRL && !val) {
		released = true;
		if (!fail_release)
			return 0;
		errno = EPIPE;
		return -1;
	}
	assert(writes < COMPLETE && reg == expected[writes][0] && val == expected[writes][1]);
	if (writes++ != fault)
		return 0;
	errno = EREMOTEIO;
	return -1;
}

static void check(unsigned int fail_at, bool release_error, int rc)
{
	fault = fail_at;
	fail_release = release_error;
	released = false;
	writes = 0;
	ctx.dba_active = true;
	ctx.dba_fail_streak = 1;
	assert(zx201_dba_commit_bwmap(&ctx, &entry, 1, 3) == rc);
	assert(released && writes == (busy ? 1U : fault == COMPLETE ? COMPLETE : fault + 1U));
	assert(ctx.dba_active == (rc == 0));
	assert(ctx.dba_fail_streak == (rc ? 2U : 0U));
}

int main(void)
{
	ctx.hw_ready = true;
	assert(zx201_dba_commit_bwmap(&ctx, &entry, 0, 0) == -EINVAL);
	ctx.dba_hw = true;
	assert(zx201_dba_commit_bwmap(&ctx, &entry, 1, 0) == -EBUSY);
	assert(!writes && !released && !ctx.dba_fail_streak);
	ctx.dba_hw = false;
	for (int bank = 0; bank < 2; bank++) {
		active_b = bank;
		check(COMPLETE, false, 0);
		check(CLAIM, false, -EREMOTEIO);
		check(LOW, true, -EIO);
		check(CYCLES, false, -EREMOTEIO);
		check(SWITCH, true, -EREMOTEIO);
		check(COMPLETE, true, -EPIPE);
	}
	busy = true;
	check(COMPLETE, true, -EBUSY);

	/* A failed release must not clear the streak just because the
	 * switch succeeded. Keep recovery inside its existing cooldown.
	 */
	busy = false;
	const unsigned int streaks[] = { 2U, 255U };
	for (unsigned int i = 0; i < 2; i++) {
		unsigned int n = streaks[i];
		fault = COMPLETE;
		fail_release = true;
		released = false;
		writes = 0;
		ctx.dba_active = true;
		ctx.dba_recover_mono = fttr_mono_sec();
		ctx.dba_fail_streak = n;
		assert(zx201_dba_commit_bwmap(&ctx, &entry, 1, 3) == -EPIPE);
		assert(released && writes == COMPLETE && !ctx.dba_active);
		assert(ctx.dba_fail_streak == (n == 255 ? 255 : 3));
	}
	check(COMPLETE, false, 0);
	return 0;
}

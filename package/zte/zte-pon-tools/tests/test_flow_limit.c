/* SPDX-License-Identifier: GPL-2.0-only */
/* Synthetic T-CONT, GEM CTP and IWTP entries, with no bridge. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/zte_pond.h"

static unsigned int warnings;

void zte_pond_log_event(struct zte_pond_ctx *ctx, const char *type,
			const char *fmt, ...)
{
	(void)ctx;
	(void)type;
	(void)fmt;
}

void zte_pond_log_event_prio(struct zte_pond_ctx *ctx, int prio,
			     const char *type, const char *fmt, ...)
{
	(void)ctx;
	if (prio == LOG_WARNING && !strcmp(type, "datapath") &&
	    strstr(fmt, "flow limit"))
		warnings++;
}

static void set_ctp(struct zte_pond_ctx *ctx, unsigned int i, uint8_t gem)
{
	struct zte_omci_me *ctp = &ctx->mibs[1 + i * 2];
	struct zte_omci_me *iw = ctp + 1;

	ctp->used = iw->used = true;
	ctp->class_id = 268;
	ctp->entity_id = i + 1;
	ctp->attrs[1].val[1] = gem;
	ctp->attrs[2].val[1] = 1;
	ctp->attrs[3].val[0] = 3;
	iw->class_id = 266;
	iw->entity_id = i + 1;
	iw->attrs[1].val[1] = ctp->entity_id;
	ctx->mib_count = 3 + 2 * i;
}

static void check(struct zte_pond_ctx *ctx, unsigned int expected_warnings)
{
	zte_omci_resolve_flows(ctx);
	assert(ctx->flow_count == ZTE_PON_MAX_FLOWS);
	assert(ctx->service_ready && ctx->active_gem_id == 1);
	for (unsigned int i = 0; i < ctx->flow_count; i++) {
		assert(!ctx->flows[i].multicast);
		assert(ctx->flows[i].gem_id == 1 + i);
	}
	assert(warnings == expected_warnings);
}

int main(void)
{
	struct zte_pond_ctx *ctx = calloc(1, sizeof(*ctx));
	struct zte_omci_me *prof;
	unsigned int n = ZTE_PON_MAX_FLOWS;

	assert(ctx && n + 2 <= 64 && 1 + 2 * (n + 2) <= ZTE_MAX_MIBS);
	ctx->last_onu_state = 5;
	ctx->mibs[0].used = true;
	ctx->mibs[0].class_id = 262;
	ctx->mibs[0].entity_id = 1;
	ctx->mibs[0].attrs[1].val[1] = 1;
	for (unsigned int i = 0; i < n; i++)
		set_ctp(ctx, i, i + 1);
	check(ctx, 0);
	set_ctp(ctx, n, 1); /* A duplicate at capacity is harmless. */
	ctx->mibs[1 + 2 * n].attrs[10].val[0] = 1;
	check(ctx, 0);
	assert(ctx->flows[0].aes_enable);
	set_ctp(ctx, n, n + 1);
	set_ctp(ctx, n + 1, n + 2);
	check(ctx, 1);
	check(ctx, 1);
	/* A dropped flow must not block a later merge into a kept flow. */
	set_ctp(ctx, n + 1, 1);
	ctx->mibs[1 + 2 * (n + 1)].attrs[10].val[0] = 1;
	check(ctx, 1);
	assert(ctx->flows[0].aes_enable);
	ctx->mib_count = 1 + 2 * n;
	check(ctx, 1);
	assert(!ctx->flows[0].aes_enable);
	set_ctp(ctx, n, n + 1);
	check(ctx, 2);
	ctx->flow_count = 0; /* The datapath was cleared before re-registration. */
	check(ctx, 3);
	check(ctx, 3);
	ctx->mib_count = 0;
	zte_omci_resolve_flows(ctx);
	assert(!ctx->flow_count && !ctx->service_ready && warnings == 3);

	/* ME 281 and a downstream MVLAN in ME 309 share the unicast limit. */
	set_ctp(ctx, n, 1);
	ctx->mibs[2 + 2 * n].class_id = 281;
	prof = &ctx->mibs[ctx->mib_count++];
	memset(prof, 0, sizeof(*prof));
	prof->used = true;
	prof->class_id = 309;
	prof->entity_id = 1;
	prof->attrs[16].val[0] = 3;
	prof->attrs[16].val[2] = 85;
	check(ctx, 4);
	ctx->mibs[2 * n].used = false; /* Remove the last unicast IWTP. */
	zte_omci_resolve_flows(ctx);
	assert(ctx->flow_count == n && warnings == 4);
	assert(ctx->flows[n - 1].multicast && ctx->flows[n - 1].gem_id == 1);
	assert(ctx->flows[n - 1].ani_vid == 85);
	ctx->mibs[2 * n].used = true;
	check(ctx, 5);

	/* An OLT reset may be followed by another oversized MIB before the
	 * next resolve. The first warning of the new MIB must still fire. */
	{
		size_t count = ctx->mib_count;
		size_t len = count * sizeof(ctx->mibs[0]);
		struct zte_omci_me *entries = malloc(len);

		assert(entries && ctx->flow_truncated);
		memcpy(entries, ctx->mibs, len);
		zte_omci_mib_reset(ctx);
		assert(!ctx->flow_truncated && ctx->flow_count == n);
		memcpy(ctx->mibs, entries, len);
		ctx->mib_count = count;
		free(entries);
		check(ctx, 6);
		check(ctx, 6);
	}
	free(ctx);
	puts("OMCI flow limit tests passed");
	return 0;
}

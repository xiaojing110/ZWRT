/* SPDX-License-Identifier: GPL-2.0-only */
/* Host regression for the v1 GET_DIAG_SNAP fallback in zte-ponctl. */
#include <assert.h>

#define main ponctl_main
#include "../src/ponctl.c"
#undef main

static void check_kernel_datapath(void)
{
	struct zte_pon_diag_snap snap = { .version = ZTE_PON_DIAG_SNAP_VERSION };
	struct zte_strbuf sb;

	sb_init(&sb, 256);
	assert(format_kernel_datapath_json(&sb, &snap, false));
	assert(strstr(sb.buf, "\"count\":0,\"candidates\":[]"));
	sb_free(&sb);

	sb_init(&sb, 256);
	snap.version++;
	assert(!format_kernel_datapath_json(&sb, &snap, false));
	snap.version = ZTE_PON_DIAG_SNAP_VERSION;
	snap.flow_count = ZTE_PON_MAX_FLOWS + 1;
	assert(!format_kernel_datapath_json(&sb, &snap, false));
	snap.flow_count = 2;
	assert(!format_kernel_datapath_json(&sb, &snap, true));
	assert(!sb.len);
	snap.flows[0] = (struct zte_pon_diag_flow) {
		.alloc_id = 420, .gem_id = 1100, .tcont_idx = 3,
		.uni_vid = 33, .ani_vid = 61, .vlan_act = ZTE_PON_VLAN_TRANSLATE
	};
	assert(!format_kernel_datapath_json(&sb, &snap, true));
	snap.flows[1] = (struct zte_pon_diag_flow) {
		.gem_id = 4095, .multicast = 1, .tcont_idx = 0xff,
		.uni_vid = ZTE_PON_VLAN_UNTAGGED, .ani_vid = 55
	};
	assert(format_kernel_datapath_json(&sb, &snap, true));
	assert(strstr(sb.buf, "\"service_ready\":true,\"source\":\"kernel\",\"count\":2"));
	assert(strstr(sb.buf, "\"alloc_id\":420,\"gem_id\":1100,\"tcont\":3,\"vlan_id\":33"));
	assert(strstr(sb.buf, "\"gem_id\":4095,\"tcont\":null,\"vlan_id\":55"));
	assert(strstr(sb.buf, "\"pbit_mask\":null,\"multicast\":true"));
	sb_free(&sb);

#ifdef ZTE_PON_DIAG_F_DATAPATH
	sb_init(&sb, 256);
	snap.flags = ZTE_PON_DIAG_F_DATAPATH;
	snap.flow_count = 1;
	memset(snap.flows, 0, sizeof(snap.flows));
	assert(format_kernel_datapath_json(&sb, &snap, true));
	assert(strstr(sb.buf, "\"service_ready\":false,\"source\":\"kernel\",\"count\":1"));
	sb_free(&sb);

	sb_init(&sb, 256);
	snap.flags |= ZTE_PON_DIAG_F_SERVICE_READY;
	assert(format_kernel_datapath_json(&sb, &snap, false));
	assert(strstr(sb.buf, "\"service_ready\":true,\"source\":\"kernel\",\"count\":1"));
	sb_free(&sb);
#endif
}

int main(int argc, char **argv)
{
	if (argc > 1)
		return ponctl_main(argc, argv);
	check_kernel_datapath();
	puts("PASS: zte-ponctl kernel datapath snapshots");
	return 0;
}

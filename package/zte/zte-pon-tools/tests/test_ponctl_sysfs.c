/* SPDX-License-Identifier: GPL-2.0-only */
/* Exercise the pon_status reader without opening a device. */
#include <assert.h>
#include <stdio.h>
#include <string.h>

static char *pon_status;

static FILE *test_fopen(const char *path, const char *mode)
{
	assert(!strcmp(path, "/sys/class/net/pon/device/pon_status"));
	assert(!strcmp(mode, "r"));
	return fmemopen(pon_status, strlen(pon_status), mode);
}

#define fopen test_fopen
#define main ponctl_main
#include "../src/ponctl.c"
#undef main
#undef fopen

int main(void)
{
	struct pon_sysfs_extra ex;
	char nnp[] = "serdes_seq: probe-idle\nsn_burst_tx: 18\nirq_cnt: 123456\n";
	char legacy[] = "serdes_sequence=legacy\nsn_burst_tx_cnt=7\nirq_cnt=99\n";
	char missing[] = "serdes_seq_other: ignored\nsn_burst_tx_other: 42\n";

	pon_status = nnp;
	load_sysfs_extra("pon", &ex);
	assert(ex.sn_burst_tx_cnt == 18);
	assert(!strcmp(ex.serdes_sequence, "probe-idle"));
	assert(ex.irq_cnt == 123456);

	pon_status = legacy;
	load_sysfs_extra("pon", &ex);
	assert(ex.sn_burst_tx_cnt == 7);
	assert(!strcmp(ex.serdes_sequence, "legacy"));
	assert(ex.irq_cnt == 99);

	pon_status = missing;
	load_sysfs_extra("pon", &ex);
	assert(ex.sn_burst_tx_cnt == 0);
	assert(!strcmp(ex.serdes_sequence, "native"));
	assert(ex.irq_cnt == 0);

	puts("PASS: zte-ponctl NNP and legacy pon_status fields");
	return 0;
}

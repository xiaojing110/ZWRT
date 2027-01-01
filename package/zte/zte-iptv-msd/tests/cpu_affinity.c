// SPDX-License-Identifier: GPL-2.0-only
/* Linux startup tests. No real pinning or network listeners. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <sched.h>
#include <syslog.h>

static int selected = -1, warnings, offline;

static int test_affinity(pid_t pid, size_t bytes, const cpu_set_t *set)
{
	assert(pid == 0 && bytes == sizeof(*set) && CPU_COUNT(set) == 1);
	for (int i = 0; i < CPU_SETSIZE; i++)
		if (CPU_ISSET(i, set))
			selected = i;
	if (!offline)
		return 0;
	errno = EINVAL;
	return -1;
}

static void test_log(int priority, const char *format, ...)
{
	assert(priority == LOG_WARNING && *format);
	warnings++;
}

#define main msd_main
#define sched_setaffinity test_affinity
#define syslog test_log
#include "../src/zte_iptv_msd.c"
#undef main

int main(void)
{
	const char *bad[] = { "", "-1", "+1", " 1", "cpu1", "1x", "1024",
			      "4294967296", "18446744073709551616", NULL };
	for (int i = 0; bad[i]; i++) {
		warnings = 0;
		bind_to_cpu(bad[i]);
		assert(selected == -1 && warnings == 1);
	}
	warnings = 0;
	bind_to_cpu("0");
	assert(selected == 0 && !warnings);
	bind_to_cpu("1");
	assert(selected == 1 && !warnings);
	offline = 1;
	bind_to_cpu("2");
	assert(selected == 2 && warnings == 1);
	puts("PASS MSD -C parsing and CPU hotplug warning");
	return 0;
}

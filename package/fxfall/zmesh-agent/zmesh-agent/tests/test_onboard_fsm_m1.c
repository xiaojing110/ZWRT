/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * test_onboard_fsm_m1.c — 14-Scenario Counter-Proof Digital-Twin Suite for M1
 *                         5-State Normative Anti-Force-Takeover Onboarding FSM
 *                         & Full-Button Hotplug Gate (`55-zmesh-agent-wps`).
 *
 * Verifies FG-ZMA-07 .. FG-ZMA-12 & FG-ZMA-15:
 *   S01: OpenWrt 23.05 factory reset (`wifi-device.disabled='1'`) -> FACTORY_UNCONFIGURED
 *   S02: OpenWrt 25.12 factory reset (`wifi-iface.disabled='1'`)  -> FACTORY_UNCONFIGURED
 *   S03: QWRT factory reset with pre-salted `/rom/etc/shadow` & `192.168.2.1` -> FACTORY_UNCONFIGURED
 *   S04: QWRT modified root password (`/etc/shadow != /rom/etc/shadow`) -> STANDALONE_LOCKED
 *   S05: ext4 rootfs without `/rom` & without baseline -> Fail-Closed STANDALONE_LOCKED;
 *        with `/etc/zmesh-factory-baseline` -> FACTORY_UNCONFIGURED
 *   S06: `sysupgrade -c` preserved DHCP static lease (`config host`) -> STANDALONE_LOCKED
 *   S07: `sysupgrade -c` preserved firewall redirect (`config redirect`) -> STANDALONE_LOCKED
 *   S08: Configured router running WireGuard / OpenClash -> STANDALONE_LOCKED
 *   S09: User configured custom SSID+PSK then disabled Wi-Fi -> STANDALONE_LOCKED
 *   S10: Xiaomi MiWiFi factory reset (`INITTED='0'`) -> FACTORY_UNCONFIGURED
 *   S11: Xiaomi MiWiFi configured router (`INITTED='YES'`) -> STANDALONE_LOCKED
 *   S12: Xiaomi MiWiFi stock Mesh master (`NETMODE='whc_cap'`) -> YIELDED_CONTROLLER
 *   S13: Configured router + 120s pair_window (`until_ms=` & `expire_mono=`) ->
 *        PAIRING_WINDOW_120S -> persist_bound -> BOUND_AGENT -> clear_bound -> STANDALONE_LOCKED
 *   S14: Live execution of `files/55-zmesh-agent-wps` across `reset >=5s` (ignored),
 *        active-WAN `wlan` 1s tap (ignored, FG-ZMA-12), `wlan` 3s hold (120s pair),
 *        and Xiaomi `mesh` button -> C `zmesh_onboard_evaluate()` end-to-end clock parity!
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "zmesh_agent.h"
#include "zmesh_fttr_adopt.h"
#include "zmesh_onboard_fsm.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_root[160];
static char g_wdir[160];

static void mkdir_p(const char *dir)
{
	char tmp[240];
	size_t i, len = strlen(dir);

	assert(len < sizeof(tmp));
	memcpy(tmp, dir, len + 1U);
	for (i = 1U; i < len; ++i) {
		if (tmp[i] == '/') {
			tmp[i] = '\0';
			(void)mkdir(tmp, 0755);
			tmp[i] = '/';
		}
	}
	(void)mkdir(tmp, 0755);
}

static void write_rel(const char *rel, const char *txt, mode_t mode)
{
	char full[256], dir[256], *slash;
	FILE *fp;

	(void)snprintf(full, sizeof(full), "%s%s", g_root, rel);
	memcpy(dir, full, strlen(full) + 1U);
	slash = strrchr(dir, '/');
	if (slash && slash != dir) {
		*slash = '\0';
		mkdir_p(dir);
	}
	fp = fopen(full, "wb");
	assert(fp != NULL);
	if (txt && txt[0])
		assert(fwrite(txt, 1U, strlen(txt), fp) == strlen(txt));
	assert(fclose(fp) == 0);
	(void)chmod(full, mode);
}

static void reset_twin(const char *tag)
{
	char cmd[240];

	if (g_root[0]) {
		(void)snprintf(cmd, sizeof(cmd), "rm -rf \"%s\"", g_root);
		(void)system(cmd);
	}
	(void)snprintf(g_root, sizeof(g_root), "/tmp/zma-m1-%s-%d", tag, (int)getpid());
	(void)snprintf(g_wdir, sizeof(g_wdir), "/tmp/zmesh-agent");
	mkdir_p(g_root);
}

static void test_s01_s02_openwrt_2305_vs_2512_factory(void)
{
	struct zmesh_onboard_verdict v;

	/* S01: OpenWrt 23.05 factory state (wifi-device.disabled='1') */
	reset_twin("owrt2305");
	write_rel("/rom/etc/shadow", "root:::0:99999:7:::\n", 0600);
	write_rel("/etc/shadow", "root:::0:99999:7:::\n", 0600);
	write_rel("/etc/config/network",
		  "config interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.168.1.1'\n"
		  "config interface 'wan'\n\toption device 'wan'\n\toption proto 'dhcp'\n", 0644);
	write_rel("/etc/config/wireless",
		  "config wifi-device 'radio0'\n\toption band '2g'\n\toption disabled '1'\n"
		  "config wifi-iface 'default_radio0'\n\toption device 'radio0'\n"
		  "\toption mode 'ap'\n\toption ssid 'OpenWrt'\n\toption encryption 'none'\n", 0644);

	zmesh_onboard_evaluate(g_root, g_wdir, "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_FACTORY_UNCONFIGURED);
	assert(v.os_flavor == ZMESH_OS_OPENWRT);
	assert(v.adopt_allowed && v.has_rom_baseline);

	/* S02: OpenWrt 25.12 factory state (wifi-iface.disabled='1', commit 4305911) */
	reset_twin("owrt2512");
	write_rel("/rom/etc/shadow", "root:::0:99999:7:::\n", 0600);
	write_rel("/etc/shadow", "root:::0:99999:7:::\n", 0600);
	write_rel("/etc/config/network",
		  "config interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.168.1.1'\n", 0644);
	write_rel("/etc/config/wireless",
		  "config wifi-device 'radio0'\n\toption band '5g'\n\toption disabled '0'\n"
		  "config wifi-iface 'default_radio0'\n\toption device 'radio0'\n"
		  "\toption disabled '1'\n\toption mode 'ap'\n\toption ssid 'ImmortalWrt'\n", 0644);

	zmesh_onboard_evaluate(g_root, g_wdir, "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_FACTORY_UNCONFIGURED);
	assert(v.adopt_allowed);
	printf("[PASS] S01-S02: OpenWrt 23.05 (wifi-device.disabled) & 25.12 (wifi-iface.disabled) factory states verified\n");
}

static void test_s03_s04_qwrt_salted_rom_shadow_diff(void)
{
	struct zmesh_onboard_verdict v;

	/* S03: QWRT ships pre-salted password hash in /rom/etc/shadow & 192.168.2.1 in /rom/etc/config/network */
	reset_twin("qwrt");
	write_rel("/etc/openwrt_release", "DISTRIB_ID='QWRT'\n", 0644);
	write_rel("/rom/etc/shadow", "root:$1$qwrtsalt$FactoryDefaultHash0001:19800:0:99999:7:::\n", 0600);
	write_rel("/etc/shadow", "root:$1$qwrtsalt$FactoryDefaultHash0001:19800:0:99999:7:::\n", 0600);
	write_rel("/rom/etc/config/network",
		  "config interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.168.2.1'\n", 0644);
	write_rel("/etc/config/network",
		  "config interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.168.2.1'\n", 0644);
	write_rel("/etc/config/wireless",
		  "config wifi-iface 'ath0'\n\toption mode 'ap'\n\toption ssid 'QWRT-5G'\n", 0644);

	zmesh_onboard_evaluate(g_root, g_wdir, "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.os_flavor == ZMESH_OS_QWRT);
	assert(v.state == ZMESH_ONBOARD_FACTORY_UNCONFIGURED);
	assert(v.adopt_allowed);

	/* S04: User changes QWRT root password -> hash differs from /rom -> STANDALONE_LOCKED */
	write_rel("/etc/shadow", "root:$6$usersalt$UserCustomPasswordHash9999:19950:0:99999:7:::\n", 0600);
	zmesh_onboard_evaluate(g_root, g_wdir, "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_STANDALONE_LOCKED);
	assert(!v.adopt_allowed);
	assert(strstr(v.reason, "root password") != NULL);
	printf("[PASS] S03-S04: FG-ZMA-07 QWRT /rom/etc/shadow differential baseline & modified password lock verified\n");
}

static void test_s05_ext4_fail_closed_guard(void)
{
	struct zmesh_onboard_verdict v;

	/* S05: x86 / eMMC ext4 rootfs without /rom MUST Fail-Closed to STANDALONE_LOCKED! */
	reset_twin("ext4");
	write_rel("/proc/mounts", "/dev/mmcblk0p2 / ext4 rw,relatime 0 0\n", 0644);
	write_rel("/etc/shadow", "root:::0:99999:7:::\n", 0600);
	write_rel("/etc/config/network",
		  "config interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.168.1.1'\n", 0644);

	zmesh_onboard_evaluate(g_root, g_wdir, "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.is_ext4_no_rom && !v.has_rom_baseline);
	assert(v.state == ZMESH_ONBOARD_STANDALONE_LOCKED);
	assert(!v.adopt_allowed);
	assert(strstr(v.reason, "ext4 rootfs") != NULL);

	/* With explicit first-boot empty-config sentinel -> FACTORY_UNCONFIGURED */
	write_rel("/etc/zmesh-factory-baseline", "firstboot_clean=1\n", 0644);
	zmesh_onboard_evaluate(g_root, g_wdir, "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_FACTORY_UNCONFIGURED);
	assert(v.adopt_allowed);
	printf("[PASS] S05: FG-ZMA-08 ext4 no-/rom Fail-Closed anti-hijack guard verified\n");
}

static void test_s06_to_s09_sysupgrade_and_custom_fingerprints(void)
{
	struct zmesh_onboard_verdict v;

	reset_twin("sysup");
	write_rel("/rom/etc/shadow", "root:::0:99999:7:::\n", 0600);
	write_rel("/etc/shadow", "root:::0:99999:7:::\n", 0600);
	write_rel("/etc/config/network",
		  "config interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.168.1.1'\n", 0644);

	/* S06: DHCP static host lease */
	write_rel("/etc/config/dhcp",
		  "config dhcp 'lan'\n\toption start '100'\n"
		  "config host\n\toption name 'nas'\n\toption ip '192.168.1.10'\n", 0644);
	zmesh_onboard_evaluate(g_root, g_wdir, "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_STANDALONE_LOCKED && !v.adopt_allowed);
	assert(strstr(v.reason, "dhcp static host") != NULL);
	write_rel("/etc/config/dhcp", "config dhcp 'lan'\n\toption start '100'\n", 0644);

	/* S07: Firewall port redirect */
	write_rel("/etc/config/firewall",
		  "config defaults\nconfig redirect\n\toption src_dport '8443'\n", 0644);
	zmesh_onboard_evaluate(g_root, g_wdir, "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_STANDALONE_LOCKED && !v.adopt_allowed);
	assert(strstr(v.reason, "firewall redirect") != NULL);
	write_rel("/etc/config/firewall", "config defaults\n", 0644);

	/* S08: Active OpenClash / WireGuard */
	write_rel("/etc/config/openclash", "config openclash 'config'\n\toption enable '1'\n", 0644);
	zmesh_onboard_evaluate(g_root, g_wdir, "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_STANDALONE_LOCKED && !v.adopt_allowed);
	assert(strstr(v.reason, "vpn/proxy") != NULL);
	write_rel("/etc/config/openclash", "config openclash 'config'\n\toption enable '0'\n", 0644);

	/* S09: User configured custom SSID+Key then temporarily disabled Wi-Fi */
	write_rel("/etc/config/wireless",
		  "config wifi-device 'radio0'\n\toption disabled '1'\n"
		  "config wifi-iface 'default_radio0'\n\toption device 'radio0'\n"
		  "\toption ssid 'FamilyHome'\n\toption key 'HomePass8888'\n", 0644);
	zmesh_onboard_evaluate(g_root, g_wdir, "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_STANDALONE_LOCKED && !v.adopt_allowed);
	printf("[PASS] S06-S09: FG-ZMA-09 sysupgrade -c DHCP/Firewall/Proxy & disabled-custom-Wi-Fi locks verified\n");
}

static void test_s10_to_s12_xiaomi_miwifi_states(void)
{
	struct zmesh_onboard_verdict v;

	/* S10: Xiaomi MiWiFi factory unconfigured (INITTED='0') */
	reset_twin("miwifi");
	write_rel("/etc/xiaoqiang_version", "option ROM '3.0.46'\noption HARDWARE 'RD03'\n", 0644);
	write_rel("/etc/config/xiaoqiang",
		  "config core 'common'\n\toption INITTED '0'\n", 0644);

	zmesh_onboard_evaluate(g_root, "/data/zmesh-agent", "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.os_flavor == ZMESH_OS_MIWIFI);
	assert(v.state == ZMESH_ONBOARD_FACTORY_UNCONFIGURED);
	assert(v.adopt_allowed);

	/* S11: Xiaomi MiWiFi user completed setup (INITTED='YES') -> STANDALONE_LOCKED! */
	write_rel("/etc/config/xiaoqiang",
		  "config core 'common'\n\toption INITTED 'YES'\n", 0644);
	zmesh_onboard_evaluate(g_root, "/data/zmesh-agent", "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_STANDALONE_LOCKED);
	assert(!v.adopt_allowed);

	/* S12: Xiaomi MiWiFi stock Mesh master (NETMODE='whc_cap') -> YIELDED_CONTROLLER! */
	write_rel("/etc/config/xiaoqiang",
		  "config core 'common'\n\toption INITTED 'YES'\n\toption NETMODE 'whc_cap'\n", 0644);
	zmesh_onboard_evaluate(g_root, "/data/zmesh-agent", "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_YIELDED_CONTROLLER);
	assert(!v.adopt_allowed);
	printf("[PASS] S10-S12: FG-ZMA-15 Xiaomi MiWiFi INITTED=0/YES & NETMODE=whc_cap states verified\n");
}

static void test_s13_pair_window_and_binding_transitions(void)
{
	struct zmesh_onboard_verdict v;
	const uint8_t ctrl_mac[6] = { 0x02, 0x5A, 0x4D, 0x11, 0x22, 0x33 };
	char exp_line[64];

	/* Start from configured Xiaomi router (STANDALONE_LOCKED) */
	reset_twin("pair");
	write_rel("/etc/xiaoqiang_version", "option HARDWARE 'RB06'\n", 0644);
	write_rel("/etc/config/xiaoqiang",
		  "config core 'common'\n\toption INITTED 'YES'\n", 0644);

	zmesh_onboard_evaluate(g_root, "/data/zmesh-agent", "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_STANDALONE_LOCKED && !v.adopt_allowed);

	/* Open 120s pair window via C API (`until_ms=`) -> PAIRING_WINDOW_120S */
	assert(zmesh_fttr_open_pair_window(g_root, "/data/zmesh-agent", 120U));
	zmesh_onboard_evaluate(g_root, "/data/zmesh-agent", "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_PAIRING_WINDOW_120S && v.adopt_allowed);
	assert(v.pair_window_active && v.pair_remaining_sec >= 115U);

	/* Also verify `expire_mono=` compatibility */
	(void)snprintf(exp_line, sizeof(exp_line), "expire_mono=%llu\n",
		       (unsigned long long)(zmesh_mono_ms() / 1000ULL + 90ULL));
	write_rel("/data/zmesh-agent/pair_window", exp_line, 0600);
	zmesh_onboard_evaluate(g_root, "/data/zmesh-agent", "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_PAIRING_WINDOW_120S && v.adopt_allowed);

	/* Persist binding & close pair window -> BOUND_AGENT */
	assert(zmesh_onboard_persist_bound(g_root, "/data/zmesh-agent", ctrl_mac));
	zmesh_fttr_close_pair_window(g_root, "/data/zmesh-agent");
	zmesh_onboard_evaluate(g_root, "/data/zmesh-agent", "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_BOUND_AGENT && v.adopt_allowed);

	/* Clear binding -> returns cleanly to STANDALONE_LOCKED */
	zmesh_onboard_clear_bound(g_root, "/data/zmesh-agent");
	zmesh_onboard_evaluate(g_root, "/data/zmesh-agent", "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_STANDALONE_LOCKED && !v.adopt_allowed);
	printf("[PASS] S13: PAIRING_WINDOW_120S (`until_ms`+`expire_mono`) <-> BOUND_AGENT <-> STANDALONE_LOCKED verified\n");
}

static void test_s14_hotplug_button_script_e2e(void)
{
	struct zmesh_onboard_verdict v;
	char mock_bin[256], script_cmd[768], wdir_full[224], mock_sh[512];

	reset_twin("btn");
	write_rel("/etc/xiaoqiang_version", "option HARDWARE 'RD03'\n", 0644);
	write_rel("/etc/config/xiaoqiang",
		  "config core 'common'\n\toption INITTED 'YES'\n", 0644);
	write_rel("/proc/net/route",
		  "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
		  "eth1\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n", 0644);
	write_rel("/proc/uptime", "100.50 200.00\n", 0644);

	/* Mock zmesh-agent binary writes exact `until_ms=<zmesh_mono_ms() + 120000>` */
	(void)snprintf(mock_sh, sizeof(mock_sh),
		       "#!/bin/sh\n"
		       "WD=\"\"\n"
		       "while [ $# -gt 0 ]; do\n"
		       "  case \"$1\" in\n"
		       "    --work-dir) WD=\"$2\"; shift 2 ;;\n"
		       "    --open-pair) mkdir -p \"$WD\"; printf 'until_ms=%llu\\n' > \"$WD/pair_window\"; exit 0 ;;\n"
		       "    *) shift ;;\n"
		       "  esac\n"
		       "done\n",
		       (unsigned long long)(zmesh_mono_ms() + 120000ULL));
	write_rel("/data/zmesh-agent/zmesh-agent", mock_sh, 0755);
	(void)snprintf(mock_bin, sizeof(mock_bin), "%s/data/zmesh-agent/zmesh-agent", g_root);
	(void)snprintf(wdir_full, sizeof(wdir_full), "%s/data/zmesh-agent", g_root);

	/* 1. BUTTON=reset SEEN=6 -> MUST be ignored */
	(void)snprintf(script_cmd, sizeof(script_cmd),
		       "ACTION=released BUTTON=reset SEEN=6 ZMESH_BTN_SYNC=1 "
		       "ZMESH_BTN_ROOT=\"%s\" ZMESH_AGENT_BIN=\"%s\" ZMESH_WORK_DIR=\"%s\" "
		       "/bin/sh files/55-zmesh-agent-wps",
		       g_root, mock_bin, wdir_full);
	assert(system(script_cmd) == 0);
	zmesh_onboard_evaluate(g_root, "/data/zmesh-agent", "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_STANDALONE_LOCKED);

	/* 2. FG-ZMA-12: BUTTON=wlan SEEN=1 on active-WAN router -> MUST be ignored */
	write_rel("/proc/uptime", "105.00 210.00\n", 0644);
	(void)snprintf(script_cmd, sizeof(script_cmd),
		       "ACTION=released BUTTON=wlan SEEN=1 ZMESH_BTN_SYNC=1 "
		       "ZMESH_BTN_ROOT=\"%s\" ZMESH_AGENT_BIN=\"%s\" ZMESH_WORK_DIR=\"%s\" "
		       "/bin/sh files/55-zmesh-agent-wps",
		       g_root, mock_bin, wdir_full);
	assert(system(script_cmd) == 0);
	zmesh_onboard_evaluate(g_root, "/data/zmesh-agent", "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_STANDALONE_LOCKED);

	/* 3. FG-ZMA-12: BUTTON=wlan SEEN=3 on active-WAN router -> opens 120s pair window! */
	write_rel("/proc/uptime", "110.00 220.00\n", 0644);
	(void)snprintf(script_cmd, sizeof(script_cmd),
		       "ACTION=released BUTTON=wlan SEEN=3 ZMESH_BTN_SYNC=1 "
		       "ZMESH_BTN_ROOT=\"%s\" ZMESH_AGENT_BIN=\"%s\" ZMESH_WORK_DIR=\"%s\" "
		       "/bin/sh files/55-zmesh-agent-wps",
		       g_root, mock_bin, wdir_full);
	assert(system(script_cmd) == 0);
	zmesh_onboard_evaluate(g_root, "/data/zmesh-agent", "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_PAIRING_WINDOW_120S && v.adopt_allowed);

	/* 4. Close pair window, advance uptime, press Xiaomi `mesh` button (SEEN=1) -> opens 120s pair window! */
	zmesh_fttr_close_pair_window(g_root, "/data/zmesh-agent");
	write_rel("/proc/uptime", "115.00 230.00\n", 0644);
	(void)snprintf(script_cmd, sizeof(script_cmd),
		       "ACTION=released BUTTON=mesh SEEN=1 ZMESH_BTN_SYNC=1 "
		       "ZMESH_BTN_ROOT=\"%s\" ZMESH_AGENT_BIN=\"%s\" ZMESH_WORK_DIR=\"%s\" "
		       "/bin/sh files/55-zmesh-agent-wps",
		       g_root, mock_bin, wdir_full);
	assert(system(script_cmd) == 0);
	zmesh_onboard_evaluate(g_root, "/data/zmesh-agent", "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_PAIRING_WINDOW_120S && v.adopt_allowed);

	printf("[PASS] S14: 55-zmesh-agent-wps full-button hotplug (`reset`/`wlan` 2..4s/`mesh`) & C clock parity verified\n");
}

int main(void)
{
	char cmd[240];

	test_s01_s02_openwrt_2305_vs_2512_factory();
	test_s03_s04_qwrt_salted_rom_shadow_diff();
	test_s05_ext4_fail_closed_guard();
	test_s06_to_s09_sysupgrade_and_custom_fingerprints();
	test_s10_to_s12_xiaomi_miwifi_states();
	test_s13_pair_window_and_binding_transitions();
	test_s14_hotplug_button_script_e2e();

	if (g_root[0]) {
		(void)snprintf(cmd, sizeof(cmd), "rm -rf \"%s\"", g_root);
		(void)system(cmd);
	}
	printf("[PASS] All 14 M1 Normative Anti-Hijack Onboarding FSM scenarios passed!\n");
	return 0;
}

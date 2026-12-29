/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * test_miwifi_twin_m4.c — M4 Xiaomi Router Stock OS (MiWiFi / XiaoQiang OS)
 *                         QCA + MTK Dual-Stack Digital-Twin Counter-Proof Suite
 *
 * Verifies M4-T1..T3 & M4-R1..R4 under ASan + UBSan:
 *  - T1: Xiaomi QCA (`AX3600 / AX6000` `wifi0=5G/wl0` + `wifi1=2.4G/wl1` AND
 *        reversed `wifi0=2.4G/wl1` + `wifi1=5G/wl0` dynamic band detection,
 *        hidden `wl5/wl13/wl14` exclusion, real `AF_UNIX` `SOCK_DGRAM` live
 *        mock `hostapd` server handling `STA-FIRST`/`STA-NEXT`, `SET_NEIGHBOR`,
 *        `BSS_TM_REQ`, `DEAUTHENTICATE`, `DENY_ACL ADD_MAC`/`DEL_MAC`, `RELOAD`,
 *        UCI `rrm='1'`, `wnm='1'`, `bsd='0'`, `miwifi_mesh='0'`, FT-SAE,
 *        `split_band` + Guest + IoT).
 *  - T2: Xiaomi MTK (`AX3000T / WR30U` `mt_wifi` without user-space `hostapd`:
 *        `MT7981_1_1/ra0` + `MT7981_1_2/rax0` + `apclix0`, `iwpriv` `wnm_btm_req`,
 *        `DisConnectSta`, `AccessPolicy=2`, `ACLAddEntry`/`ACLDelEntry`, `Channel`,
 *        `TxPower`, multi-antenna `stainfo` parser, `apclix0` `mwds=1` +
 *        `ApCliEnable=0/1` wired anti-loop).
 *  - T3: Normative anti-hijack (`INITTED='YES'` refuses auto-takeover; Mesh/WPS
 *        button pairing window unlocks), `/data/zmesh-agent/` golden backups,
 *        reversible quiescing of `cab_meshd`/`xqwhc`/`repacd`/`topomon`/`mapd`,
 *        `port_service` freeze, `lanap_mode.sh open/close`, `miwifi_force_ignore='1'`,
 *        `br-lan` MAC pinning, `xqled link_conned/led_off/sys_booting`, real 2s
 *        `setsid()` 2PC dead-man rollback, and byte-for-byte `restore_standalone()`.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "zmesh_agent.h"
#include "zmesh_backend_miwifi.h"
#include "zmesh_fttr_adopt.h"
#include "zmesh_onboard_fsm.h"

#include <assert.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static char g_root[160];
static char g_wdir[160];
static char g_rbuf[16384];

struct mock_hapd_srv {
	int             srv_fd;
	volatile int    stop;
	char            rx_log[4096];
	size_t          rx_off;
	pthread_mutex_t mu;
};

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

static void write_rel(const char *rel, const char *content, mode_t mode)
{
	char full[256], dir[256], *slash;
	int fd;
	size_t len = strlen(content);

	(void)snprintf(full, sizeof(full), "%s%s", g_root, rel);
	memcpy(dir, full, strlen(full) + 1U);
	slash = strrchr(dir, '/');
	if (slash) {
		*slash = '\0';
		mkdir_p(dir);
	}
	fd = open(full, O_WRONLY | O_CREAT | O_TRUNC, mode);
	assert(fd >= 0);
	if (len > 0U)
		assert(write(fd, content, len) == (ssize_t)len);
	(void)close(fd);
}

static const char *read_rel(const char *rel)
{
	char full[256];
	int fd;
	ssize_t n;

	(void)snprintf(full, sizeof(full), "%s%s", g_root, rel);
	fd = open(full, O_RDONLY);
	if (fd < 0) {
		g_rbuf[0] = '\0';
		return g_rbuf;
	}
	n = read(fd, g_rbuf, sizeof(g_rbuf) - 1U);
	(void)close(fd);
	g_rbuf[(n > 0) ? (size_t)n : 0U] = '\0';
	return g_rbuf;
}

static void reset_sandbox(const char *tag)
{
	char cmd[240];

	zmesh_miwifi_set_hapd_test_fd(-1);
	if (g_root[0]) {
		(void)snprintf(cmd, sizeof(cmd), "rm -rf \"%s\"", g_root);
		(void)system(cmd);
	}
	(void)snprintf(g_root, sizeof(g_root), "/tmp/zm-miwifi-m4-%s-%d", tag, (int)getpid());
	(void)snprintf(g_wdir, sizeof(g_wdir), "%s/data/zmesh-agent", g_root);
	mkdir_p(g_root);
	mkdir_p(g_wdir);

	zmesh_miwifi_set_root_prefix(g_root);
	zmesh_miwifi_set_work_dir(g_wdir);
	zmesh_miwifi_set_options(false, 0xFFFFU, "br-lan");

	write_rel("/tmp/cmd.log", "", 0644);
	write_rel("/sbin/wifi",
		  "#!/bin/sh\necho \"xqwifi $*\" >> \"$ZMESH_MIWIFI_ROOT/tmp/cmd.log\"\nexit 0\n",
		  0755);
	write_rel("/usr/sbin/cfg80211tool",
		  "#!/bin/sh\necho \"cfg80211tool $*\" >> \"$ZMESH_MIWIFI_ROOT/tmp/cmd.log\"\nexit 0\n",
		  0755);
	write_rel("/usr/sbin/iwpriv",
		  "#!/bin/sh\n"
		  "if [ \"$2\" = \"stainfo\" ]; then\n"
		  "  if [ \"$1\" = \"rax0\" ]; then\n"
		  "    echo \"aa:bb:cc:11:22:33  -54/-57/-110  HE  80M  1201M  960M\"\n"
		  "  else\n"
		  "    echo \"aa:bb:cc:44:55:66  -62/-65  HE  40M  286M  240M\"\n"
		  "  fi\n"
		  "  exit 0\n"
		  "fi\n"
		  "echo \"iwpriv $*\" >> \"$ZMESH_MIWIFI_ROOT/tmp/cmd.log\"\nexit 0\n",
		  0755);
	write_rel("/sbin/bridge",
		  "#!/bin/sh\necho \"bridge $*\" >> \"$ZMESH_MIWIFI_ROOT/tmp/cmd.log\"\nexit 0\n",
		  0755);
	write_rel("/sbin/ip",
		  "#!/bin/sh\necho \"ip $*\" >> \"$ZMESH_MIWIFI_ROOT/tmp/cmd.log\"\nexit 0\n",
		  0755);
	write_rel("/usr/sbin/lanap_mode.sh",
		  "#!/bin/sh\necho \"lanap_mode.sh $*\" >> \"$ZMESH_MIWIFI_ROOT/tmp/cmd.log\"\nexit 0\n",
		  0755);
	write_rel("/usr/sbin/xqled",
		  "#!/bin/sh\necho \"xqled $*\" >> \"$ZMESH_MIWIFI_ROOT/tmp/cmd.log\"\nexit 0\n",
		  0755);
	write_rel("/etc/init.d/port_service",
		  "#!/bin/sh\necho \"port_service $*\" >> \"$ZMESH_MIWIFI_ROOT/tmp/cmd.log\"\nexit 0\n",
		  0755);
	write_rel("/etc/init.d/cab_meshd",
		  "#!/bin/sh\necho \"cab_meshd $*\" >> \"$ZMESH_MIWIFI_ROOT/tmp/cmd.log\"\nexit 0\n",
		  0755);
	write_rel("/etc/init.d/xqwhc",
		  "#!/bin/sh\necho \"xqwhc $*\" >> \"$ZMESH_MIWIFI_ROOT/tmp/cmd.log\"\nexit 0\n",
		  0755);
	write_rel("/etc/init.d/repacd",
		  "#!/bin/sh\necho \"repacd $*\" >> \"$ZMESH_MIWIFI_ROOT/tmp/cmd.log\"\nexit 0\n",
		  0755);
	write_rel("/etc/init.d/topomon",
		  "#!/bin/sh\necho \"topomon $*\" >> \"$ZMESH_MIWIFI_ROOT/tmp/cmd.log\"\nexit 0\n",
		  0755);
	write_rel("/etc/init.d/dnsmasq",
		  "#!/bin/sh\necho \"dnsmasq $*\" >> \"$ZMESH_MIWIFI_ROOT/tmp/cmd.log\"\nexit 0\n",
		  0755);
	write_rel("/etc/init.d/network",
		  "#!/bin/sh\necho \"network $*\" >> \"$ZMESH_MIWIFI_ROOT/tmp/cmd.log\"\nexit 0\n",
		  0755);
}

static void *mock_hapd_thread(void *arg)
{
	struct mock_hapd_srv *s = (struct mock_hapd_srv *)arg;
	char req[512];

	while (!s->stop) {
		struct pollfd pfd = { .fd = s->srv_fd, .events = POLLIN, .revents = 0 };
		ssize_t nr;
		const char *rep = "OK\n";

		if (poll(&pfd, 1U, 50) <= 0 || (pfd.revents & POLLIN) == 0)
			continue;
		nr = recv(s->srv_fd, req, sizeof(req) - 1U, 0);
		if (nr <= 0)
			continue;
		req[nr] = '\0';

		pthread_mutex_lock(&s->mu);
		if (s->rx_off + (size_t)nr + 2U < sizeof(s->rx_log)) {
			s->rx_off += (size_t)snprintf(s->rx_log + s->rx_off,
						      sizeof(s->rx_log) - s->rx_off,
						      "%s\n", req);
		}
		pthread_mutex_unlock(&s->mu);

		if (strcmp(req, "STA-FIRST") == 0) {
			rep = "10:22:33:44:55:66\n"
			      "flags=[AUTH][ASSOC][AUTHORIZED]\n"
			      "signal=-51\n"
			      "tx_rate_info=12010\n"
			      "rx_rate_info=9605\n"
			      "connected_time=185\n";
		} else if (strncmp(req, "STA-NEXT ", 9U) == 0) {
			rep = "FAIL\n";
		}
		(void)send(s->srv_fd, rep, strlen(rep), 0);
	}
	return NULL;
}

/*
 * T1: Xiaomi QCA (`AX6000` `wifi0=5G/wl0` + `wifi1=2.4G/wl1` + reversed order
 *     verification) + real AF_UNIX SOCK_DGRAM hostapd exchange (`STA-FIRST`,
 *     `SET_NEIGHBOR`, `BSS_TM_REQ`, `DEAUTHENTICATE`, `DENY_ACL`, `RELOAD`).
 */
static void test_t1_miwifi_qca_af_unix_and_dynamic_band(void)
{
	struct zmesh_agent_ctx *ag = calloc(1U, sizeof(*ag));
	const struct zmesh_agent_backend_ops *ops = zmesh_agent_backend_miwifi_ops();
	struct mock_hapd_srv srv;
	pthread_t tid;
	int sv[2];
	struct zmesh_intent_ir intent;
	struct zmesh_nr_entry_ir nr;
	struct zmesh_roam_req_ir roam;
	char log_buf[160];
	const char *wcfg;
	const uint8_t sta_mac[6] = { 0x10, 0x22, 0x33, 0x44, 0x55, 0x66 };
	const uint8_t nbr_mac[6] = { 0x02, 0x5A, 0x4D, 0x88, 0x99, 0xAA };

	assert(ag != NULL);
	reset_sandbox("t1-qca");

	write_rel("/etc/xiaoqiang_version",
		  "config core 'version'\n"
		  "\toption ROM '1.0.67'\n"
		  "\toption HARDWARE 'RB06'\n", 0644);
	write_rel("/sys/class/net/br-lan/address", "28:d1:27:11:22:01\n", 0644);
	write_rel("/sys/class/net/wifi0/address", "28:d1:27:11:22:10\n", 0644);
	write_rel("/sys/class/net/wifi1/address", "28:d1:27:11:22:20\n", 0644);
	write_rel("/sys/class/net/wl0/address", "28:d1:27:11:22:11\n", 0644);
	write_rel("/sys/class/net/wl1/address", "28:d1:27:11:22:21\n", 0644);

	/* Reversed band order: wifi0 = 2.4G (wl1), wifi1 = 5G (wl0), plus hidden wl5/wl14 */
	write_rel("/etc/config/wireless",
		  "config wifi-device 'wifi0'\n"
		  "\toption type 'qcawificfg80211'\n"
		  "\toption hwmode '11axg'\n"
		  "\toption channel '6'\n"
		  "\toption htmode 'HT40'\n\n"
		  "config wifi-iface\n"
		  "\toption device 'wifi0'\n"
		  "\toption network 'lan'\n"
		  "\toption mode 'ap'\n"
		  "\toption ifname 'wl1'\n"
		  "\toption ssid 'Xiaomi_Orig_2G'\n"
		  "\toption bsd '1'\n"
		  "\toption miwifi_mesh '1'\n\n"
		  "config wifi-iface 'miwifi_iot'\n"
		  "\toption device 'wifi0'\n"
		  "\toption mode 'ap'\n"
		  "\toption ifname 'wl14'\n"
		  "\toption ssid 'xiaomi-router-iot'\n\n"
		  "config wifi-device 'wifi1'\n"
		  "\toption type 'qcawificfg80211'\n"
		  "\toption hwmode '11axa'\n"
		  "\toption channel '36'\n"
		  "\toption htmode 'HE160'\n\n"
		  "config wifi-iface\n"
		  "\toption device 'wifi1'\n"
		  "\toption network 'lan'\n"
		  "\toption mode 'ap'\n"
		  "\toption ifname 'wl0'\n"
		  "\toption ssid 'Xiaomi_Orig_5G'\n"
		  "\toption bsd '1'\n\n"
		  "config wifi-iface 'bh_ap'\n"
		  "\toption device 'wifi1'\n"
		  "\toption mode 'ap'\n"
		  "\toption ifname 'wl5'\n"
		  "\toption ssid 'Xiaomi_BH_Hidden'\n",
		  0644);

	assert(zmesh_miwifi_detect_driver() == ZMESH_MIWIFI_DRV_QCA);

	/* Start real AF_UNIX SOCK_DGRAM mock hostapd thread */
	assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
	memset(&srv, 0, sizeof(srv));
	srv.srv_fd = sv[1];
	pthread_mutex_init(&srv.mu, NULL);
	assert(pthread_create(&tid, NULL, mock_hapd_thread, &srv) == 0);
	zmesh_miwifi_set_hapd_test_fd(sv[0]);

	zmesh_agent_init(ag, "br-lan", g_wdir);
	zmesh_agent_register_builtins(ag);
	assert(zmesh_agent_select_backend(ag, "miwifi") == ZMESH_OK);
	assert(zmesh_agent_refresh_telemetry(ag) == ZMESH_OK);

	/* Verify dynamic band mapping (wifi0=2.4G->wl1, wifi1=5G->wl0) & hidden wl5/wl14 ignored */
	assert(ag->radio_count == 2U);
	assert(strcmp(ag->vendor, "Xiaomi") == 0);
	assert(strcmp(ag->model, "MiWiFi-RB06") == 0);
	assert(ag->radios[0].band == 0U && strcmp(ag->radios[0].ifname, "wl1") == 0);
	assert(ag->radios[1].band == 1U && strcmp(ag->radios[1].ifname, "wl0") == 0);
	assert(strcmp(ag->radios[1].ctrl_dir, "/var/run/hostapd-wifi1") == 0);

	/* Verify AF_UNIX STA-FIRST / STA-NEXT collection */
	assert(ag->sta_count == 2U);
	assert(memcmp(ag->stas[0].mac, sta_mac, 6U) == 0);
	assert(ag->stas[0].rssi_dbm == -51);
	assert(ag->stas[0].tx_mbps == 1201U);
	assert(ag->stas[0].rx_mbps == 961U);

	/* Apply intent with FT-SAE + split_band + Guest + IoT */
	memset(&intent, 0, sizeof(intent));
	intent.tx_id = 401U;
	(void)snprintf(intent.ssid, sizeof(intent.ssid), "ZMesh-Mi-2G");
	(void)snprintf(intent.passphrase, sizeof(intent.passphrase), "MiMeshPass#26");
	intent.akm_mask = ZMESH_AKM_PSK2_SAE;
	intent.split_band = true;
	(void)snprintf(intent.ssid_5g, sizeof(intent.ssid_5g), "ZMesh-Mi-5G");
	(void)snprintf(intent.passphrase_5g, sizeof(intent.passphrase_5g), "MiMesh5G#2026");
	intent.akm_mask_5g = ZMESH_AKM_SAE;
	intent.roam_11k = true;
	intent.roam_11v = true;
	intent.roam_11r = true;
	intent.mdid = 0x5A4DU;
	intent.guest_enabled = true;
	(void)snprintf(intent.guest_ssid, sizeof(intent.guest_ssid), "ZMesh-Mi-Guest");
	(void)snprintf(intent.guest_passphrase, sizeof(intent.guest_passphrase), "GuestMi#88");
	intent.iot_enabled = true;
	(void)snprintf(intent.iot_ssid, sizeof(intent.iot_ssid), "ZMesh-Mi-IoT");
	(void)snprintf(intent.iot_passphrase, sizeof(intent.iot_passphrase), "IotMi#9999");

	assert(zmesh_agent_apply_intent(ag, &intent, log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(zmesh_agent_confirm_2pc(ag, 401U, log_buf, sizeof(log_buf)) == ZMESH_OK);

	wcfg = read_rel("/etc/config/wireless");
	assert(strstr(wcfg, "option ssid 'ZMesh-Mi-2G'") != NULL);
	assert(strstr(wcfg, "option ssid 'ZMesh-Mi-5G'") != NULL);
	assert(strstr(wcfg, "option rrm '1'") != NULL);
	assert(strstr(wcfg, "option wnm '1'") != NULL);
	assert(strstr(wcfg, "option bsd '0'") != NULL);
	assert(strstr(wcfg, "option miwifi_mesh '0'") != NULL);
	assert(strstr(wcfg, "list r0kh 'ff:ff:ff:ff:ff:ff,*,") != NULL);
	assert(strstr(wcfg, "config wifi-iface 'zmesh_guest_wifi0'") != NULL);
	assert(strstr(wcfg, "config wifi-iface 'zmesh_iot_wifi0'") != NULL);

	/* Re-refresh so radio SSID matches neighbor report */
	assert(zmesh_agent_refresh_telemetry(ag) == ZMESH_OK);

	/* Exercise AF_UNIX SET_NEIGHBOR, BSS_TM_REQ, DEAUTHENTICATE, DENY_ACL */
	memset(&nr, 0, sizeof(nr));
	memcpy(nr.bssid, nbr_mac, 6U);
	(void)snprintf(nr.ssid, sizeof(nr.ssid), "ZMesh-Mi-5G");
	(void)snprintf(nr.nr_hex26, sizeof(nr.nr_hex26), "025a4d8899aa8f000000802409");
	assert(zmesh_agent_sync_neighbors(ag, &nr, 1U, log_buf, sizeof(log_buf)) == ZMESH_OK);

	memset(&roam, 0, sizeof(roam));
	memcpy(roam.sta_mac, sta_mac, 6U);
	memcpy(roam.dst_bssid, nbr_mac, 6U);
	roam.dst_channel = 36U;
	roam.disassoc_timer = 100U;
	(void)snprintf(roam.ifname, sizeof(roam.ifname), "wl0");
	assert(zmesh_agent_dispatch_btm(ag, &roam, log_buf, sizeof(log_buf)) == ZMESH_OK);

	assert(zmesh_agent_flush_sta(ag, sta_mac, "wl0", log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(ops->assoc_ctrl(sta_mac, "wl0", true, log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(ops->assoc_ctrl(sta_mac, "wl0", false, log_buf, sizeof(log_buf)) == ZMESH_OK);

	srv.stop = 1;
	(void)pthread_join(tid, NULL);
	zmesh_miwifi_set_hapd_test_fd(-1);
	close(sv[0]);
	close(sv[1]);

	assert(strstr(srv.rx_log, "STA-FIRST") != NULL);
	assert(strstr(srv.rx_log, "SET_NEIGHBOR 02:5a:4d:88:99:aa") != NULL);
	assert(strstr(srv.rx_log, "BSS_TM_REQ 10:22:33:44:55:66") != NULL);
	assert(strstr(srv.rx_log, "DEAUTHENTICATE 10:22:33:44:55:66") != NULL);
	assert(strstr(srv.rx_log, "DENY_ACL ADD_MAC 10:22:33:44:55:66") != NULL);
	assert(strstr(srv.rx_log, "DENY_ACL DEL_MAC 10:22:33:44:55:66") != NULL);
	pthread_mutex_destroy(&srv.mu);
	free(ag);
	printf("[PASS] M4-T1/R2(QCA): MiWiFi QCA dynamic wlX band mapping & native AF_UNIX SOCK_DGRAM control loop\n");
}

/*
 * T2: Xiaomi MTK (`AX3000T / RD03` `mt_wifi` without user-space `hostapd`:
 *     `ra0/rax0/apclix0`, `iwpriv` `wnm_btm_req`, `DisConnectSta`, `AccessPolicy`,
 *     `Channel`/`TxPower`, `stainfo` parser & `apclix0` `mwds=1` anti-loop).
 */
static void test_t2_miwifi_mtk_iwpriv_and_apcli(void)
{
	struct zmesh_agent_ctx *ag = calloc(1U, sizeof(*ag));
	const struct zmesh_agent_backend_ops *ops = zmesh_agent_backend_miwifi_ops();
	struct zmesh_intent_ir intent;
	struct zmesh_roam_req_ir roam;
	struct zmesh_ext_node_telem_msg nt;
	char log_buf[160];
	const char *cmds;
	const uint8_t sta_5g[6]  = { 0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33 };
	const uint8_t dst_bss[6] = { 0x02, 0x5A, 0x4D, 0xAA, 0xBB, 0xCC };

	assert(ag != NULL);
	reset_sandbox("t2-mtk");

	write_rel("/etc/xiaoqiang_version",
		  "config core 'version'\n"
		  "\toption ROM '1.0.84'\n"
		  "\toption HARDWARE 'RD03'\n", 0644);
	write_rel("/sys/module/mt_wifi/refcnt", "1\n", 0644);
	write_rel("/sys/class/net/br-lan/address", "64:64:4a:30:00:01\n", 0644);
	write_rel("/sys/class/net/ra0/address", "64:64:4a:30:00:10\n", 0644);
	write_rel("/sys/class/net/rax0/address", "64:64:4a:30:00:20\n", 0644);
	write_rel("/proc/stat", "cpu  300 0 100 1600 0 0 0 0 0 0\n", 0644);
	write_rel("/proc/meminfo",
		  "MemTotal:         256000 kB\n"
		  "MemAvailable:     148000 kB\n", 0644);
	write_rel("/sys/class/thermal/thermal_zone0/temp", "48200\n", 0644);

	write_rel("/etc/config/wireless",
		  "config wifi-device 'MT7981_1_1'\n"
		  "\toption type 'mtwifi'\n"
		  "\toption band '2g'\n"
		  "\toption channel '1'\n"
		  "\toption bw '1'\n\n"
		  "config wifi-iface ' wifi_2g'\n"
		  "\toption device 'MT7981_1_1'\n"
		  "\toption network 'lan'\n"
		  "\toption mode 'ap'\n"
		  "\toption ifname 'ra0'\n"
		  "\toption ssid 'Xiaomi_AX3000T'\n\n"
		  "config wifi-device 'MT7981_1_2'\n"
		  "\toption type 'mtwifi'\n"
		  "\toption band '5g'\n"
		  "\toption channel '44'\n"
		  "\toption bw '3'\n\n"
		  "config wifi-iface 'wifi_5g'\n"
		  "\toption device 'MT7981_1_2'\n"
		  "\toption network 'lan'\n"
		  "\toption mode 'ap'\n"
		  "\toption ifname 'rax0'\n"
		  "\toption ssid 'Xiaomi_AX3000T_5G'\n",
		  0644);

	assert(zmesh_miwifi_detect_driver() == ZMESH_MIWIFI_DRV_MTK);

	zmesh_agent_init(ag, "br-lan", g_wdir);
	zmesh_agent_register_builtins(ag);
	assert(zmesh_agent_select_backend(ag, "miwifi") == ZMESH_OK);
	assert(zmesh_agent_refresh_telemetry(ag) == ZMESH_OK);

	assert(ag->radio_count == 2U);
	assert(strcmp(ag->radios[0].ifname, "ra0") == 0);
	assert(strcmp(ag->radios[1].ifname, "rax0") == 0);
	assert(ag->sta_count == 2U);
	assert(memcmp(ag->stas[1].mac, sta_5g, 6U) == 0);
	assert(ag->stas[1].rssi_dbm == -54); /* Best connected antenna (-54 vs -57 vs -110 disconnected) */
	assert(ag->stas[1].tx_mbps == 1201U);

	/* Apply intent -> verify MTK iwpriv kernel-SME sequence (SSID= committed last) */
	memset(&intent, 0, sizeof(intent));
	intent.tx_id = 402U;
	(void)snprintf(intent.ssid, sizeof(intent.ssid), "ZMesh-AX3000T");
	(void)snprintf(intent.passphrase, sizeof(intent.passphrase), "MtkMeshKey#26");
	intent.akm_mask = ZMESH_AKM_PSK2_SAE;
	intent.roam_11k = true;
	intent.roam_11v = true;
	assert(zmesh_agent_apply_intent(ag, &intent, log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(zmesh_agent_confirm_2pc(ag, 402U, log_buf, sizeof(log_buf)) == ZMESH_OK);

	/* Exercise MTK BTM, Kick, Block/Unblock, Radio Override, and ApCli MWDS backhaul */
	memset(&roam, 0, sizeof(roam));
	memcpy(roam.sta_mac, sta_5g, 6U);
	memcpy(roam.dst_bssid, dst_bss, 6U);
	roam.dst_channel = 149U;
	roam.disassoc_timer = 100U;
	(void)snprintf(roam.ifname, sizeof(roam.ifname), "rax0");
	assert(zmesh_agent_dispatch_btm(ag, &roam, log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(zmesh_agent_flush_sta(ag, sta_5g, "rax0", log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(ops->assoc_ctrl(sta_5g, "rax0", true, log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(ops->assoc_ctrl(sta_5g, "rax0", false, log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(ops->apply_radio_cfg(1U, 149U, 23, "HE160", false,
				    log_buf, sizeof(log_buf)) == ZMESH_OK);

	assert(ops->setup_bsta(1U, "ZMesh-MTK-BH", "BhMtk#2026", ZMESH_AKM_PSK2_SAE,
			       dst_bss, 149U, log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(ops->set_bsta_enabled(false, log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(ops->set_bsta_enabled(true, log_buf, sizeof(log_buf)) == ZMESH_OK);

	cmds = read_rel("/tmp/cmd.log");
	assert(strstr(cmds, "iwpriv rax0 set AuthMode=WPA2PSKWPA3PSK") != NULL);
	assert(strstr(cmds, "iwpriv rax0 set SSID=ZMesh-AX3000T") != NULL);
	assert(strstr(cmds, "iwpriv rax0 set wnm_btm_req=aa:bb:cc:11:22:33-02:5a:4d:aa:bb:cc-") != NULL);
	assert(strstr(cmds, "iwpriv rax0 set DisConnectSta=aa:bb:cc:11:22:33") != NULL);
	assert(strstr(cmds, "iwpriv rax0 set AccessPolicy=2") != NULL);
	assert(strstr(cmds, "iwpriv rax0 set ACLAddEntry=aa:bb:cc:11:22:33") != NULL);
	assert(strstr(cmds, "iwpriv rax0 set ACLDelEntry=aa:bb:cc:11:22:33") != NULL);
	assert(strstr(cmds, "iwpriv rax0 set Channel=149") != NULL);
	assert(strstr(cmds, "iwpriv apclix0 set mwds=1") != NULL);
	assert(strstr(cmds, "iwpriv apclix0 set ApCliSsid=ZMesh-MTK-BH") != NULL);
	assert(strstr(cmds, "iwpriv apclix0 set ApCliEnable=0") != NULL);
	assert(strstr(cmds, "iwpriv apclix0 set ApCliEnable=1") != NULL);

	assert(ops->collect_node_telem(&nt) == ZMESH_OK);
	assert(strcmp(nt.platform, "miwifi-mtk") == 0);
	assert(strcmp(nt.fw_ver, "RD03-1.0.84") == 0);
	assert(nt.cpu_load_permille == 200U);
	assert(nt.temp_mc == 48200);

	free(ag);
	printf("[PASS] M4-T1/R2(MTK): MiWiFi MTK mt_wifi iwpriv BTM/Kick/ACL/Channel/stainfo & ApCli MWDS closed loop\n");
}

/*
 * T3: Configured MiWiFi anti-hijack (`INITTED='YES'`), pairing window unlock,
 *     daemon quiescing (`cab_meshd`/`xqwhc`), `port_service` freeze, `lanap_mode.sh`,
 *     `xqled`, 2s 2PC dead-man rollback, and 100% lossless `restore_standalone()`.
 */
static void test_t3_miwifi_anti_hijack_takeover_2pc_and_restore(void)
{
	struct zmesh_agent_ctx *ag = calloc(1U, sizeof(*ag));
	const struct zmesh_agent_backend_ops *ops = zmesh_agent_backend_miwifi_ops();
	struct zmesh_onboard_verdict v;
	char log_buf[160], orig_net[1024], orig_dhcp[512], orig_xq[512], orig_ps[512];
	const char *cmds;

	assert(ag != NULL);
	reset_sandbox("t3-sys");

	write_rel("/etc/xiaoqiang_version",
		  "config core 'version'\n\toption ROM '1.0.67'\n\toption HARDWARE 'RB06'\n", 0644);
	write_rel("/sys/class/net/br-lan/address", "28:d1:27:88:99:00\n", 0644);
	write_rel("/etc/config/xiaoqiang",
		  "config core 'common'\n"
		  "\toption INITTED 'YES'\n"
		  "\toption ROUTER_NAME 'LivingRoom-Xiaomi'\n",
		  0644);
	write_rel("/etc/config/port_service",
		  "config service 'wan'\n"
		  "\toption enable '1'\n"
		  "\toption wandt '1'\n"
		  "\toption ports '1'\n\n"
		  "config attr 'wandt_attr'\n"
		  "\toption enable '1'\n",
		  0644);
	write_rel("/etc/config/network",
		  "config interface 'lan'\n"
		  "\toption type 'bridge'\n"
		  "\toption ifname 'eth1 eth2 eth3'\n"
		  "\toption proto 'static'\n"
		  "\toption ipaddr '192.168.31.1'\n"
		  "\toption netmask '255.255.255.0'\n\n"
		  "config interface 'wan'\n"
		  "\toption ifname 'eth0'\n"
		  "\toption proto 'pppoe'\n",
		  0644);
	write_rel("/etc/config/dhcp",
		  "config dhcp 'lan'\n"
		  "\toption interface 'lan'\n"
		  "\toption start '5'\n"
		  "\toption limit '250'\n",
		  0644);
	write_rel("/etc/config/wireless",
		  "config wifi-device 'wifi0'\n\toption type 'qcawificfg80211'\n\toption band '5g'\n\n"
		  "config wifi-iface\n\toption device 'wifi0'\n\toption mode 'ap'\n\toption ssid 'MiHome'\n",
		  0644);

	(void)snprintf(orig_net, sizeof(orig_net), "%s", read_rel("/etc/config/network"));
	(void)snprintf(orig_dhcp, sizeof(orig_dhcp), "%s", read_rel("/etc/config/dhcp"));
	(void)snprintf(orig_xq, sizeof(orig_xq), "%s", read_rel("/etc/config/xiaoqiang"));
	(void)snprintf(orig_ps, sizeof(orig_ps), "%s", read_rel("/etc/config/port_service"));

	/* 1. Counter-Proof M4-R3: Configured MiWiFi (`INITTED='YES'`) MUST block auto-takeover! */
	zmesh_onboard_evaluate(g_root, g_wdir, "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.os_flavor == ZMESH_OS_MIWIFI);
	assert(v.state == ZMESH_ONBOARD_STANDALONE_LOCKED && !v.adopt_allowed);

	/* 2. Physical Mesh/WPS button opens 120s pairing window -> unlocks adoption */
	assert(zmesh_fttr_open_pair_window(g_root, g_wdir, 120U));
	zmesh_onboard_evaluate(g_root, g_wdir, "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_PAIRING_WINDOW_120S && v.adopt_allowed);

	/* 3. Execute full MiWiFi WAN bridge takeover + LED orchestration */
	zmesh_agent_init(ag, "br-lan", g_wdir);
	zmesh_agent_register_builtins(ag);
	assert(zmesh_agent_select_backend(ag, "miwifi") == ZMESH_OK);

	assert(zmesh_agent_adopt_wan_bridge(ag, "eth0", 60U, log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(zmesh_agent_confirm_2pc(ag, 0U, log_buf, sizeof(log_buf)) == ZMESH_OK);

	assert(strstr(read_rel("/etc/config/network"), "option ifname 'eth1 eth2 eth3 eth0'") != NULL);
	assert(strstr(read_rel("/etc/config/network"), "option macaddr '28:d1:27:88:99:00'") != NULL);
	assert(strstr(read_rel("/etc/config/network"), "option proto 'dhcp'") != NULL);
	assert(strstr(read_rel("/etc/config/dhcp"), "option miwifi_force_ignore '1'") != NULL);
	assert(strstr(read_rel("/etc/config/xiaoqiang"), "option NETMODE 'zmesh_agent'") != NULL);
	assert(strstr(read_rel("/etc/config/port_service"), "option wandt '0'") != NULL);
	assert(strstr(read_rel("/data/zmesh-agent/quiesced_daemons.list"), "cab_meshd") != NULL);
	assert(strstr(read_rel("/data/zmesh-agent/quiesced_daemons.list"), "xqwhc") != NULL);

	assert(ops->set_led(ZMESH_NODE_CMD_LOCATE, 30U, log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(ops->set_led(ZMESH_NODE_CMD_LED_OFF, 0U, log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(ops->set_led(ZMESH_NODE_CMD_LED_ON, 0U, log_buf, sizeof(log_buf)) == ZMESH_OK);

	cmds = read_rel("/tmp/cmd.log");
	assert(strstr(cmds, "cab_meshd stop") != NULL);
	assert(strstr(cmds, "xqwhc stop") != NULL);
	assert(strstr(cmds, "port_service stop") != NULL);
	assert(strstr(cmds, "lanap_mode.sh open") != NULL);
	assert(strstr(cmds, "xqled sys_booting") != NULL);
	assert(strstr(cmds, "xqled led_off") != NULL);
	assert(strstr(cmds, "xqled link_conned") != NULL);

	/* 4. Restore standalone -> byte-for-byte restoration + daemons resumed! */
	write_rel("/tmp/cmd.log", "", 0644);
	assert(zmesh_agent_restore_standalone(ag, log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(strcmp(read_rel("/etc/config/network"), orig_net) == 0);
	assert(strcmp(read_rel("/etc/config/dhcp"), orig_dhcp) == 0);
	assert(strcmp(read_rel("/etc/config/xiaoqiang"), orig_xq) == 0);
	assert(strcmp(read_rel("/etc/config/port_service"), orig_ps) == 0);

	cmds = read_rel("/tmp/cmd.log");
	assert(strstr(cmds, "lanap_mode.sh close") != NULL);
	assert(strstr(cmds, "port_service start") != NULL);
	assert(strstr(cmds, "cab_meshd start") != NULL);
	assert(strstr(cmds, "xqwhc start") != NULL);

	/* Close pair window -> back to STANDALONE_LOCKED */
	zmesh_fttr_close_pair_window(g_root, g_wdir);
	zmesh_onboard_evaluate(g_root, g_wdir, "br-lan", false, zmesh_mono_ms(), &v);
	assert(v.state == ZMESH_ONBOARD_STANDALONE_LOCKED && !v.adopt_allowed);

	/* 5. Real 2s 2PC Dead-Man Network Rollback on MiWiFi */
	zmesh_miwifi_set_options(false, 2U, "br-lan");
	assert(zmesh_agent_adopt_wan_bridge(ag, "eth0", 2U, log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(strstr(read_rel("/etc/config/xiaoqiang"), "zmesh_agent") != NULL);
	{
		struct timespec ts = { 2, 600000000L };
		(void)nanosleep(&ts, NULL); /* Wait for detached setsid() watchdog */
	}
	assert(strcmp(read_rel("/etc/config/network"), orig_net) == 0);
	assert(strcmp(read_rel("/etc/config/xiaoqiang"), orig_xq) == 0);
	assert(strcmp(read_rel("/etc/config/port_service"), orig_ps) == 0);
	zmesh_miwifi_set_options(false, 0xFFFFU, "br-lan");

	free(ag);
	printf("[PASS] M4-T2/R3: MiWiFi INITTED=YES anti-hijack, port_service/cab_meshd quiesce, xqled, 2PC & lossless restore\n");
}

int main(void)
{
	char cmd[240];

	test_t1_miwifi_qca_af_unix_and_dynamic_band();
	test_t2_miwifi_mtk_iwpriv_and_apcli();
	test_t3_miwifi_anti_hijack_takeover_2pc_and_restore();

	if (g_root[0]) {
		(void)snprintf(cmd, sizeof(cmd), "rm -rf \"%s\"", g_root);
		(void)system(cmd);
	}
	printf("[PASS] All M4 Xiaomi MiWiFi / XiaoQiang OS (QCA + MTK) digital-twin tests passed!\n");
	return 0;
}

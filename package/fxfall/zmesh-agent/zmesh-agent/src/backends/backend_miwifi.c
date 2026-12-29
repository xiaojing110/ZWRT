/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * backend_miwifi.c — Xiaomi Router Stock OS (MiWiFi / XiaoQiang OS)
 *                    Qualcomm QCA + MediaTek mt_wifi Dual-Stack Takeover Backend.
 *
 * Strictly POSIX C11, -Wall -Wextra -Werror, -Wframe-larger-than=1536,
 * zero external libraries, zero floating-point math, zero shell injection.
 *
 * Counter-Proved Rules Enforced:
 *  - FG-ZMA-15: Authoritative XiaoQiang OS detection via /etc/xiaoqiang_version
 *               & /etc/config/xiaoqiang (INITTED / CONFIGURED / NETMODE).
 *  - FG-ZMA-16: Persistence under /data/zmesh-agent/ surviving RB06/RD03 rootfs check.
 *  - FG-ZMA-17: Freeze port_service auto-WAN detect + lanap_mode.sh +
 *               miwifi_force_ignore + br-lan MAC pinning + 2PC dead-man rollback.
 *  - FG-ZMA-18: Reversible quiescing of cab_meshd, xqwhc, repacd, topomon,
 *               miwifi-discovery, smartcontroller, ssid_steering, 1905daemon, mapd.
 *  - FG-ZMA-19: Dynamic UCI radio/VAP band resolution (never hardcoding wl0=5G);
 *               native AF_UNIX SOCK_DGRAM to /var/run/hostapd-wifiX/wlY on QCA,
 *               and kernel-SME iwpriv/xqwifi + apcli MWDS on MTK mt_wifi.
 *  - FG-ZMA-20: xqled status (link_conned / led_off / sys_booting) orchestration.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "zmesh_backend_miwifi.h"
#include "zmesh_onboard_fsm.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__GNUC__) || defined(__clang__)
#define ZMESH_NOINLINE __attribute__((noinline))
#else
#define ZMESH_NOINLINE
#endif

#define MIWIFI_MAX_IFACES 24U

struct miwifi_radio_cfg {
	char               uci_name[24];
	char               drv_type[24];
	char               htmode[16];
	uint8_t            band;        /* 0=2.4G, 1=5G, 2=6G */
	uint8_t            channel;
	uint16_t           bw_mhz;
	int8_t             txpower_dbm;
	bool               disabled;
	zmesh_miwifi_drv_t drv;
};

struct miwifi_iface_cfg {
	char    uci_name[32];
	char    device[24];
	char    network[24];
	char    mode[16];
	char    ifname[20];
	char    ssid[36];
	char    encryption[24];
	char    key[68];
	char    mobility_domain[8];
	char    ft_psk_gen[4];
	char    r0kh[64];
	bool    ieee80211r;
	bool    disabled;
	bool    is_aux_hidden;
};

static const char *const k_miwifi_competing_svcs[] = {
	"cab_meshd",
	"xqwhc",
	"repacd",
	"topomon",
	"miwifi-discovery",
	"smartcontroller",
	"ssid_steering",
	"1905daemon",
	"mapd"
};

static const char *const k_miwifi_backup_cfgs[] = {
	"network",
	"dhcp",
	"wireless",
	"xiaoqiang",
	"port_service",
	"firewall",
	"system"
};

struct zmesh_miwifi_state {
	char                    work_dir[96];
	char                    root_prefix[96];
	char                    bridge[16];
	bool                    dry_run;
	uint16_t                deadman_override;
	int                     hapd_test_fd;
	int8_t                  led_state;
	uint32_t                unix_seq;
	uint64_t                prev_cpu_total;
	uint64_t                prev_cpu_busy;
	struct miwifi_radio_cfg radios[ZMESH_MAX_RADIOS];
	struct miwifi_iface_cfg ifaces[MIWIFI_MAX_IFACES];
	struct zmesh_radio_ir   probe_cache[ZMESH_MAX_RADIOS];
	uint8_t                 prev_nr[ZMESH_MAX_RADIOS][ZMESH_MAX_NR_ENTRIES][6];
	uint8_t                 prev_nr_cnt[ZMESH_MAX_RADIOS];
	char                    file_buf[16384];
	char                    out_buf[24576];
	char                    net_buf[16384];
	char                    dev_lines[1024];
	char                    cmd_out[32768];
	char                    hapd_reply[4096];
};

/* Zero-initialized in .bss so .data stays tiny and stack frames stay < 1024 B */
static struct zmesh_miwifi_state g_mw;

static const char *mw_work_dir(void)
{
	return g_mw.work_dir[0] ? g_mw.work_dir : "/data/zmesh-agent";
}

static const char *mw_bridge(void)
{
	return g_mw.bridge[0] ? g_mw.bridge : "br-lan";
}

void zmesh_miwifi_set_work_dir(const char *work_dir)
{
	if (work_dir && work_dir[0])
		(void)snprintf(g_mw.work_dir, sizeof(g_mw.work_dir), "%.95s", work_dir);
}

void zmesh_miwifi_set_options(bool dry_run, uint16_t deadman_sec_override, const char *bridge)
{
	g_mw.dry_run = dry_run;
	g_mw.deadman_override = deadman_sec_override;
	if (bridge && bridge[0])
		(void)snprintf(g_mw.bridge, sizeof(g_mw.bridge), "%.15s", bridge);
}

void zmesh_miwifi_set_root_prefix(const char *root_prefix)
{
	if (root_prefix)
		(void)snprintf(g_mw.root_prefix, sizeof(g_mw.root_prefix), "%.95s", root_prefix);
	else
		g_mw.root_prefix[0] = '\0';
	memset(g_mw.prev_nr_cnt, 0, sizeof(g_mw.prev_nr_cnt));
}

void zmesh_miwifi_set_hapd_test_fd(int fd)
{
	g_mw.hapd_test_fd = (fd >= 0) ? (fd + 1) : 0; /* +1 so zero-init means unset */
}

static int mw_get_test_fd(void)
{
	return (g_mw.hapd_test_fd > 0) ? (g_mw.hapd_test_fd - 1) : -1;
}

static ZMESH_NOINLINE void mw_build_path(char *dst, size_t cap, const char *rel)
{
	if (g_mw.root_prefix[0])
		(void)snprintf(dst, cap, "%.95s%s%.140s",
			       g_mw.root_prefix, (rel[0] == '/') ? "" : "/", rel);
	else
		(void)snprintf(dst, cap, "%.235s", rel);
}

static ZMESH_NOINLINE void mw_ensure_dir_p(const char *dir)
{
	char tmp[240];
	size_t i, len;

	if (!dir || !dir[0])
		return;
	len = strlen(dir);
	if (len >= sizeof(tmp))
		return;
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

static ZMESH_NOINLINE bool mw_read_small_file(const char *path, char *buf, size_t cap)
{
	FILE *fp;
	size_t n;

	if (!path || !buf || cap < 2U)
		return false;
	fp = fopen(path, "rb");
	if (!fp)
		return false;
	n = fread(buf, 1U, cap - 1U, fp);
	fclose(fp);
	buf[n] = '\0';
	while (n > 0U && (buf[n - 1U] == '\n' || buf[n - 1U] == '\r' || buf[n - 1U] == ' '))
		buf[--n] = '\0';
	return n > 0U;
}

static ZMESH_NOINLINE bool mw_write_small_file(const char *path, const char *val)
{
	FILE *fp;
	size_t len;

	if (!path || !val)
		return false;
	fp = fopen(path, "wb");
	if (!fp)
		return false;
	len = strlen(val);
	if (len > 0U && fwrite(val, 1U, len, fp) != len) {
		fclose(fp);
		return false;
	}
	return fclose(fp) == 0;
}

static ZMESH_NOINLINE bool mw_copy_file_raw(const char *src, const char *dst)
{
	FILE *in, *out;
	size_t n;

	in = fopen(src, "rb");
	if (!in)
		return false;
	out = fopen(dst, "wb");
	if (!out) {
		fclose(in);
		return false;
	}
	while ((n = fread(g_mw.file_buf, 1U, sizeof(g_mw.file_buf), in)) > 0U) {
		if (fwrite(g_mw.file_buf, 1U, n, out) != n) {
			fclose(in);
			fclose(out);
			return false;
		}
	}
	fclose(in);
	return fclose(out) == 0;
}

static void mw_strip_quotes(char *s)
{
	size_t len;

	if (!s)
		return;
	while (*s == ' ' || *s == '\t')
		memmove(s, s + 1, strlen(s));
	len = strlen(s);
	while (len > 0U && (s[len - 1U] == ' ' || s[len - 1U] == '\t' ||
			    s[len - 1U] == '\r' || s[len - 1U] == '\n'))
		s[--len] = '\0';
	if (len >= 2U && ((s[0] == '\'' && s[len - 1U] == '\'') ||
			  (s[0] == '"' && s[len - 1U] == '"'))) {
		s[len - 1U] = '\0';
		memmove(s, s + 1, len - 1U);
	}
}

static bool mw_is_safe_uci_val(const char *s)
{
	if (!s)
		return false;
	for (; *s; ++s) {
		unsigned char c = (unsigned char)*s;
		if (c < 0x20U || c == 0x7FU || c == '\'')
			return false;
	}
	return true;
}

static uint16_t mw_htmode_to_bw(const char *ht)
{
	if (!ht || !ht[0])
		return 20U;
	if (strstr(ht, "320"))
		return 320U;
	if (strstr(ht, "160"))
		return 160U;
	if (strstr(ht, "80"))
		return 80U;
	if (strstr(ht, "40") || strcmp(ht, "1") == 0)
		return 40U;
	if (strcmp(ht, "2") == 0)
		return 80U;
	if (strcmp(ht, "3") == 0)
		return 160U;
	return 20U;
}

static ZMESH_NOINLINE bool mw_resolve_exec(const char *cmd, char *resolved, size_t cap)
{
	static const char *const k_dirs[] = { "/bin", "/sbin", "/usr/bin", "/usr/sbin" };
	size_t i;

	if (!cmd || !cmd[0] || !resolved || cap < 8U)
		return false;
	if (g_mw.root_prefix[0] == '\0') {
		(void)snprintf(resolved, cap, "%s", cmd);
		return true;
	}
	if (cmd[0] == '/') {
		(void)snprintf(resolved, cap, "%.95s%.140s", g_mw.root_prefix, cmd);
		return access(resolved, X_OK) == 0;
	}
	for (i = 0U; i < sizeof(k_dirs) / sizeof(k_dirs[0]); ++i) {
		(void)snprintf(resolved, cap, "%.95s%s/%.48s",
			       g_mw.root_prefix, k_dirs[i], cmd);
		if (access(resolved, X_OK) == 0)
			return true;
	}
	return false;
}

static ZMESH_NOINLINE int mw_run_exec_sync(char *const argv[])
{
	char bin_path[256];
	pid_t pid;
	int st = 0;

	if (g_mw.dry_run || !argv || !argv[0])
		return 0;
	if (!mw_resolve_exec(argv[0], bin_path, sizeof(bin_path)))
		return (g_mw.root_prefix[0] != '\0') ? 0 : -1;

	pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		int fd = open("/dev/null", O_RDWR);
		if (g_mw.root_prefix[0] != '\0') {
			(void)setenv("ZMESH_MIWIFI_ROOT", g_mw.root_prefix, 1);
			(void)setenv("ZMESH_OPENWRT_ROOT", g_mw.root_prefix, 1);
		}
		if (fd >= 0) {
			(void)dup2(fd, STDIN_FILENO);
			(void)dup2(fd, STDOUT_FILENO);
			(void)dup2(fd, STDERR_FILENO);
			if (fd > 2)
				close(fd);
		}
		if (g_mw.root_prefix[0] != '\0')
			execv(bin_path, argv);
		else
			execvp(bin_path, argv);
		_exit(127);
	}
	{
		pid_t wr;
		do {
			wr = waitpid(pid, &st, 0);
		} while (wr < 0 && errno == EINTR);
		if (wr < 0)
			return -1;
	}
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static ZMESH_NOINLINE void mw_spawn_exec_detached(char *const argv[])
{
	char bin_path[256];
	pid_t pid;

	if (g_mw.dry_run || !argv || !argv[0])
		return;
	if (!mw_resolve_exec(argv[0], bin_path, sizeof(bin_path)))
		return;

	pid = fork();
	if (pid < 0)
		return;
	if (pid == 0) {
		pid_t grand;
		int fd;

		(void)setsid();
		grand = fork();
		if (grand < 0)
			_exit(127);
		if (grand > 0)
			_exit(0);

		if (g_mw.root_prefix[0] != '\0') {
			(void)setenv("ZMESH_MIWIFI_ROOT", g_mw.root_prefix, 1);
			(void)setenv("ZMESH_OPENWRT_ROOT", g_mw.root_prefix, 1);
		}
		fd = open("/dev/null", O_RDWR);
		if (fd >= 0) {
			(void)dup2(fd, STDIN_FILENO);
			(void)dup2(fd, STDOUT_FILENO);
			(void)dup2(fd, STDERR_FILENO);
			if (fd > 2)
				close(fd);
		}
		if (g_mw.root_prefix[0] != '\0')
			execv(bin_path, argv);
		else
			execvp(bin_path, argv);
		_exit(127);
	}
	{
		int st = 0;
		while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
			;
	}
}

static ZMESH_NOINLINE int mw_run_exec_capture(char *const argv[], char *out, size_t out_cap)
{
	char bin_path[256];
	int pfd[2];
	pid_t pid;
	size_t used = 0U;
	int st = 0;

	if (!out || out_cap == 0U || !argv || !argv[0])
		return -1;
	out[0] = '\0';
	if (g_mw.dry_run)
		return 0;
	if (!mw_resolve_exec(argv[0], bin_path, sizeof(bin_path)))
		return (g_mw.root_prefix[0] != '\0') ? 0 : -1;
	if (pipe(pfd) < 0)
		return -1;

	pid = fork();
	if (pid < 0) {
		close(pfd[0]);
		close(pfd[1]);
		return -1;
	}
	if (pid == 0) {
		int fd = open("/dev/null", O_RDWR);
		close(pfd[0]);
		if (g_mw.root_prefix[0] != '\0') {
			(void)setenv("ZMESH_MIWIFI_ROOT", g_mw.root_prefix, 1);
			(void)setenv("ZMESH_OPENWRT_ROOT", g_mw.root_prefix, 1);
		}
		(void)dup2(pfd[1], STDOUT_FILENO);
		if (fd >= 0) {
			(void)dup2(fd, STDIN_FILENO);
			(void)dup2(fd, STDERR_FILENO);
			if (fd > 2)
				close(fd);
		}
		if (pfd[1] > 2)
			close(pfd[1]);
		if (g_mw.root_prefix[0] != '\0')
			execv(bin_path, argv);
		else
			execvp(bin_path, argv);
		_exit(127);
	}
	close(pfd[1]);
	while (used + 1U < out_cap) {
		ssize_t nr = read(pfd[0], out + used, out_cap - 1U - used);
		if (nr > 0)
			used += (size_t)nr;
		else if (nr < 0 && errno == EINTR)
			continue;
		else
			break;
	}
	out[used] = '\0';
	close(pfd[0]);
	{
		pid_t wr;
		do {
			wr = waitpid(pid, &st, 0);
		} while (wr < 0 && errno == EINTR);
		if (wr < 0)
			return -1;
	}
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void mw_iwpriv_set(const char *ifn, const char *kv)
{
	char if_c[20], kv_c[160];
	char *av[5];

	if (!ifn || !ifn[0] || !kv || !kv[0])
		return;
	(void)snprintf(if_c, sizeof(if_c), "%.19s", ifn);
	(void)snprintf(kv_c, sizeof(kv_c), "%.159s", kv);
	av[0] = "iwpriv";
	av[1] = if_c;
	av[2] = "set";
	av[3] = kv_c;
	av[4] = NULL;
	(void)mw_run_exec_sync(av);
}

static void mw_qca_tool(const char *ifn, const char *key, const char *val)
{
	char if_c[20], k_c[40], v_c[96];
	char *av[5];

	if (!ifn || !ifn[0] || !key || !val)
		return;
	(void)snprintf(if_c, sizeof(if_c), "%.19s", ifn);
	(void)snprintf(k_c, sizeof(k_c), "%.39s", key);
	(void)snprintf(v_c, sizeof(v_c), "%.95s", val);
	av[0] = "cfg80211tool";
	av[1] = if_c;
	av[2] = k_c;
	av[3] = v_c;
	av[4] = NULL;
	(void)mw_run_exec_sync(av);
}

static void mw_reload_wifi(void)
{
	char *av[2] = { "/sbin/wifi", NULL };
	if (g_mw.dry_run)
		return;
	if (g_mw.root_prefix[0] != '\0')
		(void)mw_run_exec_sync(av);
	else
		mw_spawn_exec_detached(av);
}

/* ---------------- Native C11 AF_UNIX SOCK_DGRAM Hostapd Fast-Path ---------------- */

ZMESH_NOINLINE bool
zmesh_miwifi_hapd_exchange_fd(int fd, const char *cmd,
			      char *reply_out, size_t reply_cap)
{
	struct pollfd pfd;
	ssize_t nr;

	if (fd < 0 || !cmd || !cmd[0] || !reply_out || reply_cap < 8U)
		return false;
	reply_out[0] = '\0';
	if (send(fd, cmd, strlen(cmd), 0) < 0)
		return false;
	pfd.fd = fd;
	pfd.events = POLLIN;
	pfd.revents = 0;
	if (poll(&pfd, 1U, 800) > 0 && (pfd.revents & POLLIN) != 0) {
		nr = recv(fd, reply_out, reply_cap - 1U, 0);
		if (nr > 0)
			reply_out[nr] = '\0';
	}
	return (reply_out[0] != '\0');
}

static ZMESH_NOINLINE bool
mw_hapd_unix_request(const char *ctrl_dir_rel, const char *ifname,
		     const char *cmd, char *reply_out, size_t reply_cap)
{
	struct sockaddr_un local_su, peer_su;
	struct stat st;
	char ctrl_abs[256];
	int fd, n, test_fd;
	bool ok;

	if (g_mw.dry_run || !ifname || !cmd || !reply_out || reply_cap < 8U)
		return false;

	test_fd = mw_get_test_fd();
	if (test_fd >= 0)
		return zmesh_miwifi_hapd_exchange_fd(test_fd, cmd, reply_out, reply_cap);

	if (!ctrl_dir_rel || !ctrl_dir_rel[0])
		return false;
	mw_build_path(ctrl_abs, sizeof(ctrl_abs), ctrl_dir_rel);

	memset(&peer_su, 0, sizeof(peer_su));
	peer_su.sun_family = AF_UNIX;
	n = snprintf(peer_su.sun_path, sizeof(peer_su.sun_path), "%s/%s", ctrl_abs, ifname);
	if (n <= 0 || (size_t)n >= sizeof(peer_su.sun_path))
		return false;
	if (stat(peer_su.sun_path, &st) != 0 || !S_ISSOCK(st.st_mode))
		return false;

	memset(&local_su, 0, sizeof(local_su));
	local_su.sun_family = AF_UNIX;
	n = snprintf(local_su.sun_path, sizeof(local_su.sun_path),
		     "/tmp/zmmw.%d.%u", (int)getpid(), (unsigned)(++g_mw.unix_seq));
	if (n <= 0 || (size_t)n >= sizeof(local_su.sun_path))
		return false;

	fd = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (fd < 0)
		return false;
	(void)unlink(local_su.sun_path);
	if (bind(fd, (const struct sockaddr *)&local_su, (socklen_t)sizeof(local_su)) != 0 ||
	    connect(fd, (const struct sockaddr *)&peer_su, (socklen_t)sizeof(peer_su)) != 0) {
		(void)close(fd);
		(void)unlink(local_su.sun_path);
		return false;
	}
	ok = zmesh_miwifi_hapd_exchange_fd(fd, cmd, reply_out, reply_cap);
	(void)close(fd);
	(void)unlink(local_su.sun_path);
	return ok;
}

/* ---------------- Dynamic MiWiFi QCA + MTK UCI & Sysfs Discovery ---------------- */

static zmesh_miwifi_drv_t classify_uci_drv(const char *uci_name, const char *drv_type)
{
	if (drv_type && drv_type[0]) {
		if (strstr(drv_type, "qca") != NULL || strstr(drv_type, "ath") != NULL)
			return ZMESH_MIWIFI_DRV_QCA;
		if (strstr(drv_type, "mt") != NULL || strstr(drv_type, "RT") != NULL ||
		    strstr(drv_type, "rt") != NULL)
			return ZMESH_MIWIFI_DRV_MTK;
	}
	if (uci_name && uci_name[0]) {
		if (strncmp(uci_name, "wifi", 4U) == 0 && isdigit((unsigned char)uci_name[4]))
			return ZMESH_MIWIFI_DRV_QCA;
		if (strncasecmp(uci_name, "mt", 2U) == 0 ||
		    strncasecmp(uci_name, "ra", 2U) == 0)
			return ZMESH_MIWIFI_DRV_MTK;
	}
	return ZMESH_MIWIFI_DRV_NONE;
}

static bool is_miwifi_aux_vap(const char *sec_name, const char *ifname, const char *mode)
{
	if (mode && mode[0] && strcmp(mode, "ap") != 0)
		return true;
	if (sec_name && (strstr(sec_name, "guest") != NULL ||
			 strstr(sec_name, "iot") != NULL ||
			 strstr(sec_name, "bh_ap") != NULL ||
			 strstr(sec_name, "backhaul") != NULL ||
			 strncmp(sec_name, "bsta_", 5U) == 0))
		return true;
	if (ifname && (strcmp(ifname, "wl5") == 0 ||
		       strcmp(ifname, "wl9") == 0 ||
		       strcmp(ifname, "wl13") == 0 ||
		       strcmp(ifname, "wl14") == 0 ||
		       strncmp(ifname, "apcli", 5U) == 0 ||
		       strncmp(ifname, "bsta", 4U) == 0))
		return true;
	return false;
}

static ZMESH_NOINLINE void mw_parse_wireless_uci(size_t *n_radios, size_t *n_ifaces)
{
	char path[256], line[256];
	FILE *fp;
	int cur_kind = 0;
	size_t rc = 0U, ic = 0U;

	*n_radios = 0U;
	*n_ifaces = 0U;
	memset(g_mw.radios, 0, sizeof(g_mw.radios));
	memset(g_mw.ifaces, 0, sizeof(g_mw.ifaces));

	mw_build_path(path, sizeof(path), "/etc/config/wireless");
	fp = fopen(path, "rb");
	if (!fp)
		return;

	while (fgets(line, sizeof(line), fp)) {
		char *p = line;
		char tok1[32], tok2[32], rest[160];

		while (*p == ' ' || *p == '\t')
			p++;
		if (*p == '#' || *p == '\0' || *p == '\n' || *p == '\r')
			continue;
		tok1[0] = tok2[0] = rest[0] = '\0';
		if (sscanf(p, "%31s %31s %159[^\n]", tok1, tok2, rest) < 2)
			continue;
		mw_strip_quotes(tok2);
		mw_strip_quotes(rest);

		if (strcmp(tok1, "config") == 0) {
			if (strcmp(tok2, "wifi-device") == 0 && rc < ZMESH_MAX_RADIOS) {
				cur_kind = 1;
				rc++;
				(void)snprintf(g_mw.radios[rc - 1U].uci_name,
					       sizeof(g_mw.radios[rc - 1U].uci_name),
					       "%.23s", rest[0] ? rest : "wifi0");
				g_mw.radios[rc - 1U].bw_mhz = 80U;
				g_mw.radios[rc - 1U].txpower_dbm = 23;
				g_mw.radios[rc - 1U].drv =
					classify_uci_drv(g_mw.radios[rc - 1U].uci_name, NULL);
			} else if (strcmp(tok2, "wifi-iface") == 0 && ic < MIWIFI_MAX_IFACES) {
				cur_kind = 2;
				ic++;
				(void)snprintf(g_mw.ifaces[ic - 1U].uci_name,
					       sizeof(g_mw.ifaces[ic - 1U].uci_name),
					       "%.31s", rest);
			} else {
				cur_kind = 0;
			}
			continue;
		}
		if (strcmp(tok1, "list") == 0) {
			if (cur_kind == 2 && ic > 0U && strcmp(tok2, "r0kh") == 0)
				(void)snprintf(g_mw.ifaces[ic - 1U].r0kh,
					       sizeof(g_mw.ifaces[ic - 1U].r0kh), "%.63s", rest);
			continue;
		}
		if (strcmp(tok1, "option") != 0)
			continue;

		if (cur_kind == 1 && rc > 0U) {
			struct miwifi_radio_cfg *r = &g_mw.radios[rc - 1U];
			if (strcmp(tok2, "type") == 0) {
				(void)snprintf(r->drv_type, sizeof(r->drv_type), "%.23s", rest);
				r->drv = classify_uci_drv(r->uci_name, r->drv_type);
			} else if (strcmp(tok2, "band") == 0) {
				if (strncasecmp(rest, "5g", 2U) == 0)
					r->band = 1U;
				else if (strncasecmp(rest, "6g", 2U) == 0)
					r->band = 2U;
				else if (strncasecmp(rest, "2", 1U) == 0)
					r->band = 0U;
			} else if (strcmp(tok2, "hwmode") == 0 || strcmp(tok2, "wirelessmode") == 0) {
				if (strstr(rest, "a") != NULL || strcmp(rest, "14") == 0 ||
				    strcmp(rest, "15") == 0 || strcmp(rest, "17") == 0)
					r->band = 1U;
				else if (strstr(rest, "g") != NULL || strcmp(rest, "9") == 0 ||
					 strcmp(rest, "16") == 0)
					r->band = 0U;
			} else if (strcmp(tok2, "channel") == 0 && isdigit((unsigned char)rest[0])) {
				int ch = atoi(rest);
				if (ch > 0 && ch <= 233) {
					r->channel = (uint8_t)ch;
					if (ch > 14)
						r->band = 1U;
					else if (ch >= 1 && ch <= 14)
						r->band = 0U;
				}
			} else if (strcmp(tok2, "htmode") == 0 || strcmp(tok2, "bw") == 0) {
				(void)snprintf(r->htmode, sizeof(r->htmode), "%.15s", rest);
				r->bw_mhz = mw_htmode_to_bw(rest);
			} else if (strcmp(tok2, "txpwr") == 0 || strcmp(tok2, "txpower") == 0) {
				int tp = atoi(rest);
				if (tp > 0 && tp <= 36)
					r->txpower_dbm = (int8_t)tp;
			} else if (strcmp(tok2, "disabled") == 0) {
				r->disabled = (strcmp(rest, "1") == 0);
			}
		} else if (cur_kind == 2 && ic > 0U) {
			struct miwifi_iface_cfg *vi = &g_mw.ifaces[ic - 1U];
			if (strcmp(tok2, "device") == 0)
				(void)snprintf(vi->device, sizeof(vi->device), "%.23s", rest);
			else if (strcmp(tok2, "network") == 0)
				(void)snprintf(vi->network, sizeof(vi->network), "%.23s", rest);
			else if (strcmp(tok2, "mode") == 0)
				(void)snprintf(vi->mode, sizeof(vi->mode), "%.15s", rest);
			else if (strcmp(tok2, "ifname") == 0)
				(void)snprintf(vi->ifname, sizeof(vi->ifname), "%.19s", rest);
			else if (strcmp(tok2, "ssid") == 0)
				(void)snprintf(vi->ssid, sizeof(vi->ssid), "%.35s", rest);
			else if (strcmp(tok2, "encryption") == 0)
				(void)snprintf(vi->encryption, sizeof(vi->encryption), "%.23s", rest);
			else if (strcmp(tok2, "key") == 0)
				(void)snprintf(vi->key, sizeof(vi->key), "%.67s", rest);
			else if (strcmp(tok2, "ieee80211r") == 0)
				vi->ieee80211r = (strcmp(rest, "1") == 0);
			else if (strcmp(tok2, "mobility_domain") == 0)
				(void)snprintf(vi->mobility_domain, sizeof(vi->mobility_domain), "%.7s", rest);
			else if (strcmp(tok2, "ft_psk_generate_local") == 0)
				(void)snprintf(vi->ft_psk_gen, sizeof(vi->ft_psk_gen), "%.3s", rest);
			else if (strcmp(tok2, "disabled") == 0)
				vi->disabled = (strcmp(rest, "1") == 0);
		}
	}
	fclose(fp);

	{
		size_t j;
		for (j = 0U; j < ic; ++j) {
			g_mw.ifaces[j].is_aux_hidden =
				is_miwifi_aux_vap(g_mw.ifaces[j].uci_name,
						  g_mw.ifaces[j].ifname,
						  g_mw.ifaces[j].mode);
			if (g_mw.ifaces[j].ifname[0]) {
				size_t r;
				for (r = 0U; r < rc; ++r) {
					if (strcmp(g_mw.radios[r].uci_name,
						   g_mw.ifaces[j].device) == 0 &&
					    g_mw.radios[r].drv == ZMESH_MIWIFI_DRV_NONE) {
						if (strncmp(g_mw.ifaces[j].ifname, "ra", 2U) == 0)
							g_mw.radios[r].drv = ZMESH_MIWIFI_DRV_MTK;
						else if (strncmp(g_mw.ifaces[j].ifname, "wl", 2U) == 0)
							g_mw.radios[r].drv = ZMESH_MIWIFI_DRV_QCA;
					}
				}
			}
		}
	}
	*n_radios = rc;
	*n_ifaces = ic;
}

zmesh_miwifi_drv_t zmesh_miwifi_detect_driver(void)
{
	size_t n_rad = 0U, n_if = 0U, i;
	char p[256];

	mw_parse_wireless_uci(&n_rad, &n_if);
	for (i = 0U; i < n_rad; ++i) {
		if (g_mw.radios[i].drv != ZMESH_MIWIFI_DRV_NONE)
			return g_mw.radios[i].drv;
	}
	mw_build_path(p, sizeof(p), "/sys/module/mt_wifi");
	if (access(p, F_OK) == 0)
		return ZMESH_MIWIFI_DRV_MTK;
	mw_build_path(p, sizeof(p), "/sys/class/net/ra0");
	if (access(p, F_OK) == 0)
		return ZMESH_MIWIFI_DRV_MTK;
	mw_build_path(p, sizeof(p), "/sys/class/net/wifi0");
	if (access(p, F_OK) == 0)
		return ZMESH_MIWIFI_DRV_QCA;
	return ZMESH_MIWIFI_DRV_NONE;
}

static void mw_resolve_radio_vap(size_t ridx, size_t n_if, zmesh_miwifi_drv_t drv,
				 char *out_if, size_t out_sz,
				 char *out_ctrl, size_t ctrl_sz)
{
	size_t j;
	char net_dir[192], p_par[256], par_val[32];
	DIR *dir;
	struct dirent *de;

	out_if[0] = '\0';
	out_ctrl[0] = '\0';

	for (j = 0U; j < n_if; ++j) {
		const struct miwifi_iface_cfg *vi = &g_mw.ifaces[j];
		if (vi->is_aux_hidden)
			continue;
		if (strcmp(vi->device, g_mw.radios[ridx].uci_name) == 0 &&
		    vi->ifname[0] != '\0') {
			(void)snprintf(out_if, out_sz, "%.15s", vi->ifname);
			break;
		}
	}

	if (!out_if[0] && drv == ZMESH_MIWIFI_DRV_QCA) {
		mw_build_path(net_dir, sizeof(net_dir), "/sys/class/net");
		dir = opendir(net_dir);
		if (dir) {
			while ((de = readdir(dir)) != NULL) {
				if (de->d_name[0] == '.' ||
				    is_miwifi_aux_vap(NULL, de->d_name, "ap"))
					continue;
				(void)snprintf(p_par, sizeof(p_par), "%.150s/%.24s/parent",
					       net_dir, de->d_name);
				if (mw_read_small_file(p_par, par_val, sizeof(par_val)) &&
				    strcmp(par_val, g_mw.radios[ridx].uci_name) == 0) {
					(void)snprintf(out_if, out_sz, "%.15s", de->d_name);
					break;
				}
			}
			closedir(dir);
		}
	}

	if (!out_if[0]) {
		if (drv == ZMESH_MIWIFI_DRV_MTK)
			(void)snprintf(out_if, out_sz, "%s",
				       (g_mw.radios[ridx].band == 0U) ? "ra0" : "rax0");
		else
			(void)snprintf(out_if, out_sz, "wl%u", (unsigned)(ridx & 0xFU));
	}

	if (drv == ZMESH_MIWIFI_DRV_QCA) {
		(void)snprintf(out_ctrl, ctrl_sz, "/var/run/hostapd-%.23s",
			       g_mw.radios[ridx].uci_name);
	} else {
		(void)snprintf(out_ctrl, ctrl_sz, "/var/run/hostapd");
	}
}

static ZMESH_NOINLINE zmesh_err_t
miwifi_probe_radios(struct zmesh_radio_ir *radios, size_t max_radios,
		    size_t *count_out, char *vendor_out, size_t vendor_sz,
		    char *model_out, size_t model_sz)
{
	size_t n_rad = 0U, n_if = 0U, i, j, out_n = 0U;
	zmesh_miwifi_drv_t sys_drv;
	char p[256], mbuf[64];

	if (!radios || !count_out || max_radios == 0U)
		return ZMESH_ERR_INVAL;

	sys_drv = zmesh_miwifi_detect_driver();
	mw_parse_wireless_uci(&n_rad, &n_if);

	for (i = 0U; i < n_rad && out_n < max_radios; ++i) {
		struct zmesh_radio_ir *dst = &radios[out_n];
		zmesh_miwifi_drv_t rdrv = (g_mw.radios[i].drv != ZMESH_MIWIFI_DRV_NONE) ?
					  g_mw.radios[i].drv : sys_drv;
		uint8_t mac[6];

		memset(dst, 0, sizeof(*dst));
		dst->band = g_mw.radios[i].band;
		dst->subband_mask = (dst->band == 0U) ? ZMESH_SUBBAND_2G :
				    (dst->band == 1U) ? (ZMESH_SUBBAND_5GL | ZMESH_SUBBAND_5GH) :
				    ZMESH_SUBBAND_6G;
		dst->channel = g_mw.radios[i].channel ? g_mw.radios[i].channel :
			       ((dst->band == 0U) ? 6U : 36U);
		dst->bw_mhz = g_mw.radios[i].bw_mhz ? g_mw.radios[i].bw_mhz : 80U;
		dst->max_nss = 2U;
		dst->txpower_dbm = g_mw.radios[i].txpower_dbm ? g_mw.radios[i].txpower_dbm : 23;
		dst->dialect = (rdrv == ZMESH_MIWIFI_DRV_MTK) ?
			       ZMESH_DIALECT_MTWIFI_JEDI : ZMESH_DIALECT_QCAWIFI_CFG80211;
		(void)snprintf(dst->phy_name, sizeof(dst->phy_name), "%.15s",
			       g_mw.radios[i].uci_name);
		mw_resolve_radio_vap(i, n_if, rdrv, dst->ifname, sizeof(dst->ifname),
				     dst->ctrl_dir, sizeof(dst->ctrl_dir));

		(void)snprintf(p, sizeof(p), "%.95s/sys/class/net/%.23s/address",
			       g_mw.root_prefix, g_mw.radios[i].uci_name);
		if (mw_read_small_file(p, mbuf, sizeof(mbuf)) &&
		    zmesh_parse_mac(mbuf, mac) && !zmesh_mac_is_zero(mac))
			memcpy(dst->ruid, mac, 6U);

		(void)snprintf(p, sizeof(p), "%.95s/sys/class/net/%.15s/address",
			       g_mw.root_prefix, dst->ifname);
		if (mw_read_small_file(p, mbuf, sizeof(mbuf)) &&
		    zmesh_parse_mac(mbuf, mac) && !zmesh_mac_is_zero(mac)) {
			memcpy(dst->bssid, mac, 6U);
			if (zmesh_mac_is_zero(dst->ruid))
				memcpy(dst->ruid, mac, 6U);
		}
		if (zmesh_mac_is_zero(dst->bssid)) {
			(void)snprintf(p, sizeof(p), "%.95s/sys/class/net/%.15s/address",
				       g_mw.root_prefix, mw_bridge());
			if (mw_read_small_file(p, mbuf, sizeof(mbuf)) &&
			    zmesh_parse_mac(mbuf, mac)) {
				mac[5] = (uint8_t)(mac[5] + (uint8_t)(i + 1U));
				memcpy(dst->ruid, mac, 6U);
				memcpy(dst->bssid, mac, 6U);
			}
		}

		for (j = 0U; j < n_if; ++j) {
			if (!g_mw.ifaces[j].is_aux_hidden &&
			    strcmp(g_mw.ifaces[j].device, g_mw.radios[i].uci_name) == 0) {
				(void)snprintf(dst->ssid, sizeof(dst->ssid),
					       "%.32s", g_mw.ifaces[j].ssid);
				break;
			}
		}
		out_n++;
	}
	*count_out = out_n;

	if (vendor_out && vendor_sz > 0U)
		(void)snprintf(vendor_out, vendor_sz, "Xiaomi");
	if (model_out && model_sz > 0U) {
		char hw[32] = "";
		FILE *fp;
		mw_build_path(p, sizeof(p), "/etc/xiaoqiang_version");
		fp = fopen(p, "rb");
		if (fp) {
			char line[160];
			while (fgets(line, sizeof(line), fp)) {
				char t1[24], t2[24], rest[96];
				t1[0] = t2[0] = rest[0] = '\0';
				if (sscanf(line, "%23s %23s %95[^\n]", t1, t2, rest) >= 3 &&
				    strcmp(t1, "option") == 0) {
					mw_strip_quotes(t2);
					mw_strip_quotes(rest);
					if (strcmp(t2, "HARDWARE") == 0) {
						(void)snprintf(hw, sizeof(hw), "%.31s", rest);
						break;
					}
				}
			}
			fclose(fp);
		}
		if (hw[0])
			(void)snprintf(model_out, model_sz, "MiWiFi-%s", hw);
		else
			(void)snprintf(model_out, model_sz, "MiWiFi-Router");
	}
	return (out_n > 0U) ? ZMESH_OK : ZMESH_ERR_NOENT;
}

static zmesh_err_t miwifi_probe_radio(struct zmesh_radio_ir *out)
{
	size_t n = 0U, i;

	if (!out)
		return ZMESH_ERR_INVAL;
	if (miwifi_probe_radios(g_mw.probe_cache, ZMESH_MAX_RADIOS, &n,
				NULL, 0U, NULL, 0U) != ZMESH_OK || n == 0U)
		return ZMESH_ERR_NOENT;
	for (i = 0U; i < n; ++i) {
		if (g_mw.probe_cache[i].band == 1U) {
			*out = g_mw.probe_cache[i];
			return ZMESH_OK;
		}
	}
	*out = g_mw.probe_cache[0];
	return ZMESH_OK;
}

/* ---------------- Golden Backups, Daemon Quiescing & Wireless Intent ---------------- */

static ZMESH_NOINLINE void mw_ensure_golden_backups(void)
{
	char bdir[160], src[256], dst[192];
	size_t i;

	if (g_mw.dry_run)
		return;
	(void)snprintf(bdir, sizeof(bdir), "%.95s/backup", mw_work_dir());
	mw_ensure_dir_p(bdir);
	for (i = 0U; i < sizeof(k_miwifi_backup_cfgs) / sizeof(k_miwifi_backup_cfgs[0]); ++i) {
		char rel[64];
		(void)snprintf(rel, sizeof(rel), "/etc/config/%s", k_miwifi_backup_cfgs[i]);
		mw_build_path(src, sizeof(src), rel);
		(void)snprintf(dst, sizeof(dst), "%.128s/%s.orig", bdir, k_miwifi_backup_cfgs[i]);
		if (access(src, F_OK) == 0 && access(dst, F_OK) != 0)
			(void)mw_copy_file_raw(src, dst);
	}
}

static ZMESH_NOINLINE zmesh_err_t
miwifi_preempt(bool restore, char *log_buf, size_t log_sz)
{
	char qpath[192], init_rel[64], init_abs[256];
	size_t i, count = 0U;

	mw_ensure_dir_p(mw_work_dir());
	(void)snprintf(qpath, sizeof(qpath), "%.95s/quiesced_daemons.list", mw_work_dir());

	if (restore) {
		FILE *fp = fopen(qpath, "rb");
		char line[64];
		if (fp) {
			while (fgets(line, sizeof(line), fp)) {
				mw_strip_quotes(line);
				if (!line[0])
					continue;
				(void)snprintf(init_rel, sizeof(init_rel), "/etc/init.d/%.40s", line);
				mw_build_path(init_abs, sizeof(init_abs), init_rel);
				if (access(init_abs, X_OK) == 0 && !g_mw.dry_run) {
					char *av[3] = { init_rel, "start", NULL };
					(void)mw_run_exec_sync(av);
					count++;
				}
			}
			fclose(fp);
		}
		if (!g_mw.dry_run)
			(void)unlink(qpath);
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "miwifi: resumed %zu daemons", count);
		return ZMESH_OK;
	}

	/* Quiesce competing MiWiFi daemons & record list (FG-ZMA-18) */
	{
		size_t off = 0U;
		g_mw.out_buf[0] = '\0';
		for (i = 0U; i < sizeof(k_miwifi_competing_svcs) / sizeof(k_miwifi_competing_svcs[0]); ++i) {
			const char *svc = k_miwifi_competing_svcs[i];
			(void)snprintf(init_rel, sizeof(init_rel), "/etc/init.d/%s", svc);
			mw_build_path(init_abs, sizeof(init_abs), init_rel);
			if (access(init_abs, X_OK) == 0) {
				if (!g_mw.dry_run) {
					char *av[3] = { init_rel, "stop", NULL };
					(void)mw_run_exec_sync(av);
				}
				off += (size_t)snprintf(g_mw.out_buf + off,
							sizeof(g_mw.out_buf) - off, "%s\n", svc);
				count++;
			}
		}
		if (!g_mw.dry_run && off > 0U && access(qpath, F_OK) != 0)
			(void)mw_write_small_file(qpath, g_mw.out_buf);
	}

	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "miwifi: quiesced %zu competing daemons", count);
	return ZMESH_OK;
}

static const char *mw_akm_to_uci_enc(uint8_t akm_mask, const char *psk)
{
	if (!psk || !psk[0] || akm_mask == ZMESH_AKM_OPEN)
		return "none";
	if (akm_mask == ZMESH_AKM_SAE)
		return "ccmp"; /* MiWiFi uses sae='1' or psk2+ccmp/sae-mixed */
	if (akm_mask == ZMESH_AKM_PSK2)
		return "psk2+ccmp";
	return "sae-mixed";
}

static const char *mw_mtk_auth_token(uint8_t akm_mask, const char *psk)
{
	if (!psk || !psk[0] || akm_mask == ZMESH_AKM_OPEN)
		return "OPEN";
	if (akm_mask == ZMESH_AKM_SAE)
		return "WPA3PSK";
	if (akm_mask == ZMESH_AKM_PSK2)
		return "WPA2PSK";
	return "WPA2PSKWPA3PSK";
}

static int mw_find_radio_by_name(const char *dev, size_t n_rad)
{
	size_t i;

	if (!dev || !dev[0])
		return -1;
	for (i = 0U; i < n_rad; ++i) {
		if (strcmp(g_mw.radios[i].uci_name, dev) == 0)
			return (int)i;
	}
	return -1;
}

static void mw_intent_for_band(const struct zmesh_intent_ir *intent,
			       uint8_t band,
			       const char **ssid_out,
			       const char **psk_out,
			       uint8_t *akm_out,
			       const char **enc_out)
{
	const char *ssid = intent->ssid;
	const char *psk  = intent->passphrase;
	uint8_t akm      = intent->akm_mask ? intent->akm_mask :
			   (psk[0] ? ZMESH_AKM_PSK2_SAE : ZMESH_AKM_OPEN);

	if (band >= 1U && intent->split_band && intent->ssid_5g[0] != '\0') {
		ssid = intent->ssid_5g;
		if (intent->passphrase_5g[0] != '\0')
			psk = intent->passphrase_5g;
		if (intent->akm_mask_5g != 0U)
			akm = intent->akm_mask_5g;
	}
	if (band == 2U && akm != ZMESH_AKM_OPEN && akm != ZMESH_AKM_OWE)
		akm = ZMESH_AKM_SAE;
	*ssid_out = ssid;
	*psk_out  = psk;
	*akm_out  = akm;
	*enc_out  = mw_akm_to_uci_enc(akm, psk);
}

static size_t mw_emit_iface_mesh_opts(char *buf, size_t cap, size_t off,
				      const struct zmesh_intent_ir *intent,
				      const char *ssid, const char *psk,
				      uint8_t akm)
{
	uint16_t mdid = intent->mdid ? intent->mdid : 0x5A4DU;
	bool can_ft = intent->roam_11r && akm != ZMESH_AKM_OPEN && strlen(psk) >= 8U;
	bool has_sae = ((akm & ZMESH_AKM_SAE) != 0U);

	/* FG-ZMA-19: Force RRM/WNM on and disable Xiaomi BSD / MiWiFi proprietary mesh IE */
	off += (size_t)snprintf(buf + off, cap - off,
				"\toption rrm '%u'\n"
				"\toption wnm '%u'\n"
				"\toption ieee80211k '%u'\n"
				"\toption bss_transition '%u'\n"
				"\toption bsd '0'\n"
				"\toption miwifi_mesh '0'\n",
				intent->roam_11k ? 1U : 0U,
				intent->roam_11v ? 1U : 0U,
				intent->roam_11k ? 1U : 0U,
				intent->roam_11v ? 1U : 0U);
	if (has_sae)
		off += (size_t)snprintf(buf + off, cap - off, "\toption sae '1'\n");
	if (can_ft) {
		off += (size_t)snprintf(buf + off, cap - off,
					"\toption ieee80211r '1'\n"
					"\toption mobility_domain '%04x'\n"
					"\toption ft_over_ds '0'\n",
					(unsigned)mdid);
		if (has_sae) {
			char kh[33];
			if (zmesh_derive_ft_kh_key(psk, mdid, ssid, kh)) {
				off += (size_t)snprintf(
					buf + off, cap - off,
					"\toption ft_psk_generate_local '0'\n"
					"\tlist r0kh 'ff:ff:ff:ff:ff:ff,*,%s'\n"
					"\tlist r1kh '00:00:00:00:00:00,00:00:00:00:00:00,%s'\n",
					kh, kh);
			}
		} else {
			off += (size_t)snprintf(buf + off, cap - off,
						"\toption ft_psk_generate_local '1'\n");
		}
	} else {
		off += (size_t)snprintf(buf + off, cap - off, "\toption ieee80211r '0'\n");
	}
	return off;
}

static ZMESH_NOINLINE bool
mw_rewrite_wireless_uci(const struct zmesh_intent_ir *intent, size_t n_rad)
{
	char path[256], line[256];
	FILE *fp;
	size_t off = 0U, i, iface_ord = 0U;
	bool in_dev = false, in_if = false, skip_sec = false;
	bool w_ssid = false, w_enc = false, w_key = false, w_dis = false;
	uint8_t cur_band = 0U, cur_akm = ZMESH_AKM_PSK2_SAE;
	const char *cur_ssid = intent->ssid, *cur_psk = intent->passphrase, *cur_enc = "sae-mixed";

	mw_build_path(path, sizeof(path), "/etc/config/wireless");
	fp = fopen(path, "rb");
	if (!fp)
		return false;

	g_mw.out_buf[0] = '\0';
	while (fgets(line, sizeof(line), fp)) {
		char *p = line;
		char t1[32], t2[32], rest[160];

		while (*p == ' ' || *p == '\t')
			p++;
		t1[0] = t2[0] = rest[0] = '\0';
		if (*p != '#' &&
		    sscanf(p, "%31s %31s %159[^\n]", t1, t2, rest) >= 2 &&
		    strcmp(t1, "config") == 0) {
			if (in_if) {
				if (!w_ssid)
					off += (size_t)snprintf(g_mw.out_buf + off,
								sizeof(g_mw.out_buf) - off,
								"\toption ssid '%s'\n", cur_ssid);
				if (!w_enc)
					off += (size_t)snprintf(g_mw.out_buf + off,
								sizeof(g_mw.out_buf) - off,
								"\toption encryption '%s'\n", cur_enc);
				if (!w_key && cur_akm != ZMESH_AKM_OPEN && cur_psk[0])
					off += (size_t)snprintf(g_mw.out_buf + off,
								sizeof(g_mw.out_buf) - off,
								"\toption key '%s'\n", cur_psk);
				if (!w_dis)
					off += (size_t)snprintf(g_mw.out_buf + off,
								sizeof(g_mw.out_buf) - off,
								"\toption disabled '0'\n");
				off = mw_emit_iface_mesh_opts(g_mw.out_buf, sizeof(g_mw.out_buf),
							      off, intent, cur_ssid, cur_psk, cur_akm);
			}
			in_dev = in_if = skip_sec = false;
			w_ssid = w_enc = w_key = w_dis = false;
			mw_strip_quotes(t2);
			mw_strip_quotes(rest);

			if (strcmp(t2, "wifi-device") == 0) {
				int ridx = mw_find_radio_by_name(rest, n_rad);
				if (ridx >= 0 &&
				    (intent->band_mask == 0U ||
				     (intent->band_mask & (uint8_t)(1U << g_mw.radios[ridx].band)) != 0U)) {
					in_dev = true;
					cur_band = g_mw.radios[ridx].band;
				}
			} else if (strcmp(t2, "wifi-iface") == 0) {
				size_t idx = iface_ord++;
				if (strncmp(rest, "zmesh_guest_", 12U) == 0 ||
				    strncmp(rest, "zmesh_iot_", 10U) == 0) {
					skip_sec = true;
					continue;
				}
				if (idx < MIWIFI_MAX_IFACES && !g_mw.ifaces[idx].is_aux_hidden) {
					int ridx = mw_find_radio_by_name(g_mw.ifaces[idx].device, n_rad);
					cur_band = (ridx >= 0) ? g_mw.radios[ridx].band : 0U;
					if (intent->band_mask == 0U ||
					    (intent->band_mask & (uint8_t)(1U << cur_band)) != 0U) {
						mw_intent_for_band(intent, cur_band,
								   &cur_ssid, &cur_psk,
								   &cur_akm, &cur_enc);
						in_if = true;
					}
				}
			}
			off += (size_t)snprintf(g_mw.out_buf + off,
						sizeof(g_mw.out_buf) - off, "%s", line);
			continue;
		}
		if (skip_sec)
			continue;

		if (in_dev && strcmp(t1, "option") == 0) {
			mw_strip_quotes(t2);
			if (strcmp(t2, "disabled") == 0) {
				off += (size_t)snprintf(g_mw.out_buf + off,
							sizeof(g_mw.out_buf) - off,
							"\toption disabled '0'\n");
				continue;
			}
			if (strcmp(t2, "channel") == 0) {
				uint8_t ch_o = (cur_band == 0U) ? intent->channel_2g :
					       ((cur_band == 1U) ? intent->channel_5g : 0U);
				if (ch_o > 0U) {
					off += (size_t)snprintf(g_mw.out_buf + off,
								sizeof(g_mw.out_buf) - off,
								"\toption channel '%u'\n",
								(unsigned)ch_o);
					continue;
				}
			}
		}

		if (in_if && (strcmp(t1, "option") == 0 || strcmp(t1, "list") == 0)) {
			mw_strip_quotes(t2);
			if (strcmp(t2, "rrm") == 0 || strcmp(t2, "wnm") == 0 ||
			    strcmp(t2, "ieee80211k") == 0 || strcmp(t2, "bss_transition") == 0 ||
			    strcmp(t2, "bsd") == 0 || strcmp(t2, "miwifi_mesh") == 0 ||
			    strcmp(t2, "sae") == 0 || strcmp(t2, "ieee80211r") == 0 ||
			    strcmp(t2, "mobility_domain") == 0 || strcmp(t2, "ft_over_ds") == 0 ||
			    strcmp(t2, "ft_psk_generate_local") == 0 ||
			    strcmp(t2, "r0kh") == 0 || strcmp(t2, "r1kh") == 0) {
				continue;
			}
		}
		if (in_if && strcmp(t1, "option") == 0) {
			mw_strip_quotes(t2);
			if (strcmp(t2, "ssid") == 0) {
				off += (size_t)snprintf(g_mw.out_buf + off,
							sizeof(g_mw.out_buf) - off,
							"\toption ssid '%s'\n", cur_ssid);
				w_ssid = true;
				continue;
			}
			if (strcmp(t2, "encryption") == 0) {
				off += (size_t)snprintf(g_mw.out_buf + off,
							sizeof(g_mw.out_buf) - off,
							"\toption encryption '%s'\n", cur_enc);
				w_enc = true;
				continue;
			}
			if (strcmp(t2, "key") == 0) {
				if (cur_akm != ZMESH_AKM_OPEN && cur_psk[0])
					off += (size_t)snprintf(g_mw.out_buf + off,
								sizeof(g_mw.out_buf) - off,
								"\toption key '%s'\n", cur_psk);
				w_key = true;
				continue;
			}
			if (strcmp(t2, "disabled") == 0) {
				off += (size_t)snprintf(g_mw.out_buf + off,
							sizeof(g_mw.out_buf) - off,
							"\toption disabled '0'\n");
				w_dis = true;
				continue;
			}
		}
		if (off + strlen(line) + 1U < sizeof(g_mw.out_buf))
			off += (size_t)snprintf(g_mw.out_buf + off,
						sizeof(g_mw.out_buf) - off, "%s", line);
	}

	if (in_if) {
		if (!w_ssid)
			off += (size_t)snprintf(g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
						"\toption ssid '%s'\n", cur_ssid);
		if (!w_enc)
			off += (size_t)snprintf(g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
						"\toption encryption '%s'\n", cur_enc);
		if (!w_key && cur_akm != ZMESH_AKM_OPEN && cur_psk[0])
			off += (size_t)snprintf(g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
						"\toption key '%s'\n", cur_psk);
		if (!w_dis)
			off += (size_t)snprintf(g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
						"\toption disabled '0'\n");
		off = mw_emit_iface_mesh_opts(g_mw.out_buf, sizeof(g_mw.out_buf),
					      off, intent, cur_ssid, cur_psk, cur_akm);
	}
	fclose(fp);

	/* Append Guest & IoT extra BSS sections if requested */
	if (intent->guest_enabled && intent->guest_ssid[0] &&
	    mw_is_safe_uci_val(intent->guest_ssid) &&
	    mw_is_safe_uci_val(intent->guest_passphrase)) {
		uint8_t gakm = intent->guest_akm_mask ? intent->guest_akm_mask :
			       (intent->guest_passphrase[0] ? ZMESH_AKM_PSK2 : ZMESH_AKM_OPEN);
		const char *genc = mw_akm_to_uci_enc(gakm, intent->guest_passphrase);
		for (i = 0U; i < n_rad; ++i) {
			if (off + 360U >= sizeof(g_mw.out_buf))
				break;
			off += (size_t)snprintf(
				g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
				"\nconfig wifi-iface 'zmesh_guest_%.23s'\n"
				"\toption device '%.23s'\n"
				"\toption network 'lan'\n"
				"\toption mode 'ap'\n"
				"\toption ssid '%s'\n"
				"\toption encryption '%s'\n"
				"%s%s%s"
				"\toption isolate '1'\n"
				"\toption disabled '0'\n",
				g_mw.radios[i].uci_name, g_mw.radios[i].uci_name,
				intent->guest_ssid, genc,
				intent->guest_passphrase[0] ? "\toption key '" : "",
				intent->guest_passphrase[0] ? intent->guest_passphrase : "",
				intent->guest_passphrase[0] ? "'\n" : "");
		}
	}
	if (intent->iot_enabled && intent->iot_ssid[0] &&
	    mw_is_safe_uci_val(intent->iot_ssid) &&
	    mw_is_safe_uci_val(intent->iot_passphrase)) {
		const char *ienc = intent->iot_passphrase[0] ? "psk2+ccmp" : "none";
		for (i = 0U; i < n_rad; ++i) {
			if (g_mw.radios[i].band != 0U || off + 360U >= sizeof(g_mw.out_buf))
				continue;
			off += (size_t)snprintf(
				g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
				"\nconfig wifi-iface 'zmesh_iot_%.23s'\n"
				"\toption device '%.23s'\n"
				"\toption network 'lan'\n"
				"\toption mode 'ap'\n"
				"\toption ssid '%s'\n"
				"\toption encryption '%s'\n"
				"%s%s%s"
				"\toption disabled '0'\n",
				g_mw.radios[i].uci_name, g_mw.radios[i].uci_name,
				intent->iot_ssid, ienc,
				intent->iot_passphrase[0] ? "\toption key '" : "",
				intent->iot_passphrase[0] ? intent->iot_passphrase : "",
				intent->iot_passphrase[0] ? "'\n" : "");
		}
	}

	return mw_write_small_file(path, g_mw.out_buf);
}

static ZMESH_NOINLINE void mw_spawn_wifi_deadman(uint32_t tx_id, uint16_t timeout_sec)
{
	char pend[160], bak[160], dst[256];
	pid_t pid;

	if (g_mw.dry_run || timeout_sec == 0U || timeout_sec == 0xFFFFU)
		return;
	(void)snprintf(pend, sizeof(pend), "%.95s/miwifi-tx-pending.%u",
		       mw_work_dir(), (unsigned)tx_id);
	(void)snprintf(bak, sizeof(bak), "%.95s/miwifi-wireless.bak.%u",
		       mw_work_dir(), (unsigned)tx_id);
	mw_build_path(dst, sizeof(dst), "/etc/config/wireless");

	pid = fork();
	if (pid < 0)
		return;
	if (pid == 0) {
		pid_t grand;
		int fd;

		(void)setsid();
		grand = fork();
		if (grand < 0)
			_exit(127);
		if (grand > 0)
			_exit(0);

		fd = open("/dev/null", O_RDWR);
		if (fd >= 0) {
			(void)dup2(fd, STDIN_FILENO);
			(void)dup2(fd, STDOUT_FILENO);
			(void)dup2(fd, STDERR_FILENO);
			if (fd > 2)
				close(fd);
		}
		(void)sleep(timeout_sec);
		if (access(pend, F_OK) == 0) {
			(void)mw_copy_file_raw(bak, dst);
			(void)unlink(pend);
			(void)unlink(bak);
			mw_reload_wifi();
		}
		_exit(0);
	}
	{
		int st = 0;
		while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
			;
	}
}

static zmesh_err_t miwifi_apply_intent(const struct zmesh_intent_ir *intent,
				       char *log_buf, size_t log_sz)
{
	size_t n_rad = 0U, n_if = 0U, rcnt = 0U, i;
	zmesh_miwifi_drv_t drv;
	char src_p[256], bak_p[160], pend_p[160];
	uint16_t dm;

	if (!intent || !intent->ssid[0])
		return ZMESH_ERR_INVAL;
	if (!mw_is_safe_uci_val(intent->ssid) || !mw_is_safe_uci_val(intent->passphrase))
		return ZMESH_ERR_INVAL;
	if (intent->split_band &&
	    (!mw_is_safe_uci_val(intent->ssid_5g) || !mw_is_safe_uci_val(intent->passphrase_5g)))
		return ZMESH_ERR_INVAL;

	drv = zmesh_miwifi_detect_driver();
	mw_parse_wireless_uci(&n_rad, &n_if);
	if (n_rad == 0U)
		return ZMESH_ERR_NOENT;

	mw_ensure_dir_p(mw_work_dir());
	mw_ensure_golden_backups();

	mw_build_path(src_p, sizeof(src_p), "/etc/config/wireless");
	(void)snprintf(bak_p, sizeof(bak_p), "%.95s/miwifi-wireless.bak.%u",
		       mw_work_dir(), (unsigned)intent->tx_id);
	(void)snprintf(pend_p, sizeof(pend_p), "%.95s/miwifi-tx-pending.%u",
		       mw_work_dir(), (unsigned)intent->tx_id);

	if (!g_mw.dry_run) {
		(void)mw_copy_file_raw(src_p, bak_p);
		(void)mw_write_small_file(pend_p, "1\n");
		if (!mw_rewrite_wireless_uci(intent, n_rad))
			return ZMESH_ERR_IO;
	}

	/* Apply live driver settings (MTK iwpriv kernel-SME vs QCA cfg80211tool + xqwifi) */
	if (!g_mw.dry_run &&
	    miwifi_probe_radios(g_mw.probe_cache, ZMESH_MAX_RADIOS, &rcnt,
				NULL, 0U, NULL, 0U) == ZMESH_OK) {
		for (i = 0U; i < rcnt; ++i) {
			const struct zmesh_radio_ir *r = &g_mw.probe_cache[i];
			const char *w_ssid, *w_psk, *w_enc;
			uint8_t w_akm;
			uint8_t ch_o = (r->band == 0U) ? intent->channel_2g :
				       ((r->band == 1U) ? intent->channel_5g : 0U);

			if (intent->band_mask != 0U &&
			    (intent->band_mask & (uint8_t)(1U << r->band)) == 0U)
				continue;
			mw_intent_for_band(intent, r->band, &w_ssid, &w_psk, &w_akm, &w_enc);

			if (r->dialect == ZMESH_DIALECT_MTWIFI_JEDI) {
				char kv[140];
				mw_iwpriv_set(r->ifname, "NoForwarding=0");
				mw_iwpriv_set(r->ifname, "HideSSID=0");
				mw_iwpriv_set(r->ifname, "MwdsEnable=1");
				mw_iwpriv_set(r->ifname, intent->roam_11k ? "RrmEnable=1" : "RrmEnable=0");
				mw_iwpriv_set(r->ifname, intent->roam_11v ?
					      "BssTransitionManAble=1" : "BssTransitionManAble=0");
				(void)snprintf(kv, sizeof(kv), "AuthMode=%s",
					       mw_mtk_auth_token(w_akm, w_psk));
				mw_iwpriv_set(r->ifname, kv);
				(void)snprintf(kv, sizeof(kv), "EncrypType=%s",
					       (w_akm == ZMESH_AKM_OPEN || !w_psk[0]) ? "NONE" : "AES");
				mw_iwpriv_set(r->ifname, kv);
				if (w_akm != ZMESH_AKM_OPEN && w_psk[0]) {
					(void)snprintf(kv, sizeof(kv), "WPAPSK=%.64s", w_psk);
					mw_iwpriv_set(r->ifname, kv);
				}
				if (ch_o > 0U) {
					(void)snprintf(kv, sizeof(kv), "Channel=%u", (unsigned)ch_o);
					mw_iwpriv_set(r->ifname, kv);
				}
				(void)snprintf(kv, sizeof(kv), "SSID=%.32s", w_ssid);
				mw_iwpriv_set(r->ifname, kv);
			} else {
				mw_qca_tool(r->ifname, "wds", "1");
				mw_qca_tool(r->ifname, "rrm", intent->roam_11k ? "1" : "0");
				mw_qca_tool(r->ifname, "wnm", intent->roam_11v ? "1" : "0");
				(void)mw_hapd_unix_request(r->ctrl_dir, r->ifname, "RELOAD",
							   g_mw.hapd_reply, sizeof(g_mw.hapd_reply));
			}
		}
		mw_reload_wifi();
	}

	dm = g_mw.deadman_override ? g_mw.deadman_override : 45U;
	mw_spawn_wifi_deadman(intent->tx_id, dm);

	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz,
			       "miwifi(%s): applied ssid=%s tx=%u",
			       (drv == ZMESH_MIWIFI_DRV_MTK) ? "mtk" : "qca",
			       intent->ssid, (unsigned)intent->tx_id);
	return ZMESH_OK;
}

static zmesh_err_t miwifi_confirm_2pc(uint32_t tx_id, char *log_buf, size_t log_sz)
{
	char pend[160], bak[160], net_p[160];

	(void)snprintf(pend, sizeof(pend), "%.95s/miwifi-tx-pending.%u",
		       mw_work_dir(), (unsigned)tx_id);
	(void)snprintf(bak, sizeof(bak), "%.95s/miwifi-wireless.bak.%u",
		       mw_work_dir(), (unsigned)tx_id);
	(void)snprintf(net_p, sizeof(net_p), "%.95s/net-adopt.pending", mw_work_dir());
	(void)unlink(pend);
	(void)unlink(bak);
	(void)unlink(net_p);
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "miwifi: confirmed 2pc tx=%u", (unsigned)tx_id);
	return ZMESH_OK;
}

static zmesh_err_t miwifi_rollback(uint32_t tx_id, char *log_buf, size_t log_sz)
{
	char pend[160], bak[160], dst[256];

	(void)snprintf(pend, sizeof(pend), "%.95s/miwifi-tx-pending.%u",
		       mw_work_dir(), (unsigned)tx_id);
	(void)snprintf(bak, sizeof(bak), "%.95s/miwifi-wireless.bak.%u",
		       mw_work_dir(), (unsigned)tx_id);
	mw_build_path(dst, sizeof(dst), "/etc/config/wireless");

	if (!mw_copy_file_raw(bak, dst))
		return ZMESH_ERR_NOENT;
	(void)unlink(pend);
	(void)unlink(bak);
	mw_reload_wifi();
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "miwifi: rolled back tx=%u", (unsigned)tx_id);
	return ZMESH_OK;
}

/* ---------------- Dual-Driver BTM, Neighbors, Kick/ACL & STA Telemetry ---------------- */

static const struct zmesh_radio_ir *mw_pick_radio_for_if(const char *ifname, size_t rcnt)
{
	size_t i;

	if (ifname && ifname[0]) {
		for (i = 0U; i < rcnt; ++i) {
			if (strcmp(g_mw.probe_cache[i].ifname, ifname) == 0)
				return &g_mw.probe_cache[i];
		}
	}
	return (rcnt > 0U) ? &g_mw.probe_cache[0] : NULL;
}

static void mw_ssid_to_hex(const char *ssid, char *hex_out, size_t hex_cap)
{
	static const char lut[] = "0123456789abcdef";
	size_t i, n;

	if (!hex_out || hex_cap == 0U)
		return;
	hex_out[0] = '\0';
	if (!ssid)
		return;
	n = strnlen(ssid, 32U);
	if (n * 2U + 1U > hex_cap)
		n = (hex_cap - 1U) / 2U;
	for (i = 0U; i < n; ++i) {
		uint8_t b = (uint8_t)ssid[i];
		hex_out[i * 2U]      = lut[(b >> 4) & 0x0FU];
		hex_out[i * 2U + 1U] = lut[b & 0x0FU];
	}
	hex_out[n * 2U] = '\0';
}

static zmesh_err_t miwifi_send_btm(const struct zmesh_roam_req_ir *req,
				   char *log_buf, size_t log_sz)
{
	size_t rcnt = 0U;
	const struct zmesh_radio_ir *r;
	char sta_s[18], dst_s[18], if_c[20], cmd[320];
	uint8_t ch, opclass;
	uint16_t timer_tu;
	bool is_soft;

	if (!req || zmesh_mac_is_zero(req->sta_mac))
		return ZMESH_ERR_INVAL;

	(void)miwifi_probe_radios(g_mw.probe_cache, ZMESH_MAX_RADIOS, &rcnt, NULL, 0U, NULL, 0U);
	r = mw_pick_radio_for_if(req->ifname, rcnt);
	(void)snprintf(if_c, sizeof(if_c), "%.19s",
		       req->ifname[0] ? req->ifname : (r ? r->ifname : "wl0"));

	zmesh_format_mac(req->sta_mac, sta_s);
	zmesh_format_mac(req->dst_bssid, dst_s);
	is_soft = ((req->steer_flags & ZMESH_STEER_F_SOFT) != 0U) &&
		  ((req->steer_flags & ZMESH_STEER_F_HARD) == 0U);
	ch = req->dst_channel ? req->dst_channel : 36U;
	opclass = req->dst_op_class ? req->dst_op_class :
		  zmesh_channel_to_opclass_20m(ch, (ch <= 14U) ? 0U : 1U);
	timer_tu = is_soft ? 0U : (req->disassoc_timer ? req->disassoc_timer : 100U);

	if ((r && r->dialect == ZMESH_DIALECT_MTWIFI_JEDI) || strncmp(if_c, "ra", 2U) == 0) {
		(void)snprintf(cmd, sizeof(cmd), "wnm_btm_req=%s-%s-%u-%u-%u",
			       sta_s, dst_s, (unsigned)opclass, (unsigned)ch, (unsigned)timer_tu);
		mw_iwpriv_set(if_c, cmd);
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "miwifi(mtk): BTM %s -> %s ch=%u",
				       sta_s, dst_s, (unsigned)ch);
		return ZMESH_OK;
	}

	(void)snprintf(cmd, sizeof(cmd),
		       "BSS_TM_REQ %s disassoc_imminent=%u abridged=1 pref=1 disassoc_timer=%u"
		       " neighbor=%s,0x1f,%u,%u,9",
		       sta_s, is_soft ? 0U : 1U, (unsigned)timer_tu,
		       dst_s, (unsigned)opclass, (unsigned)ch);
	if (mw_hapd_unix_request(r ? r->ctrl_dir : "/var/run/hostapd-wifi0",
				 if_c, cmd, g_mw.hapd_reply, sizeof(g_mw.hapd_reply)) &&
	    strstr(g_mw.hapd_reply, "FAIL") == NULL) {
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "miwifi(qca-unix): BTM %s -> %s ch=%u",
				       sta_s, dst_s, (unsigned)ch);
		return ZMESH_OK;
	}

	{
		char ctrl_abs[256], nbr_arg[64], imm_s[28], tmr_s[28];
		char *av[12];
		mw_build_path(ctrl_abs, sizeof(ctrl_abs),
			      r ? r->ctrl_dir : "/var/run/hostapd-wifi0");
		(void)snprintf(nbr_arg, sizeof(nbr_arg), "neighbor=%s,0x1f,%u,%u,9",
			       dst_s, (unsigned)opclass, (unsigned)ch);
		(void)snprintf(imm_s, sizeof(imm_s), "disassoc_imminent=%u", is_soft ? 0U : 1U);
		(void)snprintf(tmr_s, sizeof(tmr_s), "disassoc_timer=%u", (unsigned)timer_tu);
		av[0] = "hostapd_cli";
		av[1] = "-p";
		av[2] = ctrl_abs;
		av[3] = "-i";
		av[4] = if_c;
		av[5] = "bss_tm_req";
		av[6] = sta_s;
		av[7] = nbr_arg;
		av[8] = imm_s;
		av[9] = "abridged=1";
		av[10] = tmr_s;
		av[11] = NULL;
		(void)mw_run_exec_sync(av);
	}
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "miwifi(qca): BTM %s -> %s ch=%u",
			       sta_s, dst_s, (unsigned)ch);
	return ZMESH_OK;
}

static zmesh_err_t miwifi_sync_neighbors(const struct zmesh_nr_entry_ir *entries,
					 size_t count, char *log_buf, size_t log_sz)
{
	size_t rcnt = 0U, r, i, j, vaps = 0U;
	char cmd[192], bmac[18], hex_ssid[68];

	if (count > 0U && !entries)
		return ZMESH_ERR_INVAL;
	if (miwifi_probe_radios(g_mw.probe_cache, ZMESH_MAX_RADIOS, &rcnt,
				NULL, 0U, NULL, 0U) != ZMESH_OK || rcnt == 0U)
		return ZMESH_ERR_NOENT;

	for (r = 0U; r < rcnt && r < ZMESH_MAX_RADIOS; ++r) {
		const struct zmesh_radio_ir *rad = &g_mw.probe_cache[r];
		uint8_t new_cnt = 0U;

		if (!rad->ifname[0])
			continue;

		if (rad->dialect == ZMESH_DIALECT_MTWIFI_JEDI) {
			for (j = 0U; j < count && new_cnt < ZMESH_MAX_NR_ENTRIES; ++j) {
				const struct zmesh_nr_entry_ir *e = &entries[j];
				if (!e->nr_hex26[0] || !e->ssid[0])
					continue;
				if (!zmesh_mac_is_zero(rad->bssid) &&
				    memcmp(rad->bssid, e->bssid, 6U) == 0)
					continue;
				zmesh_format_mac(e->bssid, bmac);
				(void)snprintf(cmd, sizeof(cmd), "rrm_nr=%s,%.32s",
					       bmac, e->nr_hex26);
				mw_iwpriv_set(rad->ifname, cmd);
				new_cnt++;
			}
			vaps++;
			continue;
		}

		for (i = 0U; i < g_mw.prev_nr_cnt[r]; ++i) {
			bool keep = false;
			for (j = 0U; j < count && j < ZMESH_MAX_NR_ENTRIES; ++j) {
				if (memcmp(g_mw.prev_nr[r][i], entries[j].bssid, 6U) == 0) {
					keep = true;
					break;
				}
			}
			if (!keep) {
				zmesh_format_mac(g_mw.prev_nr[r][i], bmac);
				(void)snprintf(cmd, sizeof(cmd), "REMOVE_NEIGHBOR %s", bmac);
				(void)mw_hapd_unix_request(rad->ctrl_dir, rad->ifname, cmd,
							   g_mw.hapd_reply, sizeof(g_mw.hapd_reply));
			}
		}

		for (j = 0U; j < count && new_cnt < ZMESH_MAX_NR_ENTRIES; ++j) {
			const struct zmesh_nr_entry_ir *e = &entries[j];
			if (!e->nr_hex26[0] || !e->ssid[0])
				continue;
			if (!zmesh_mac_is_zero(rad->bssid) &&
			    memcmp(rad->bssid, e->bssid, 6U) == 0)
				continue;
			if (rad->ssid[0] && strcmp(rad->ssid, e->ssid) != 0)
				continue;
			zmesh_format_mac(e->bssid, bmac);
			mw_ssid_to_hex(e->ssid, hex_ssid, sizeof(hex_ssid));
			(void)snprintf(cmd, sizeof(cmd), "SET_NEIGHBOR %s ssid=%s nr=%.32s",
				       bmac, hex_ssid, e->nr_hex26);
			(void)mw_hapd_unix_request(rad->ctrl_dir, rad->ifname, cmd,
						   g_mw.hapd_reply, sizeof(g_mw.hapd_reply));
			memcpy(g_mw.prev_nr[r][new_cnt++], e->bssid, 6U);
		}
		g_mw.prev_nr_cnt[r] = new_cnt;
		vaps++;
	}
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "miwifi: synced %zu neighbors across %zu VAPs",
			       count, vaps);
	return ZMESH_OK;
}

static zmesh_err_t miwifi_flush_sta(const uint8_t sta_mac[6], const char *old_ifname,
				    char *log_buf, size_t log_sz)
{
	size_t rcnt = 0U, i;
	char sta_s[18], cmd[96], ecm_p[256];

	if (!sta_mac)
		return ZMESH_ERR_INVAL;
	zmesh_format_mac(sta_mac, sta_s);
	(void)miwifi_probe_radios(g_mw.probe_cache, ZMESH_MAX_RADIOS, &rcnt, NULL, 0U, NULL, 0U);

	for (i = 0U; i < rcnt; ++i) {
		const struct zmesh_radio_ir *r = &g_mw.probe_cache[i];
		char if_c[20];

		if (!r->ifname[0])
			continue;
		if (old_ifname && old_ifname[0] && strcmp(old_ifname, r->ifname) != 0)
			continue;
		(void)snprintf(if_c, sizeof(if_c), "%.19s", r->ifname);

		if (r->dialect == ZMESH_DIALECT_MTWIFI_JEDI) {
			(void)snprintf(cmd, sizeof(cmd), "DisConnectSta=%s", sta_s);
			mw_iwpriv_set(if_c, cmd);
			mw_iwpriv_set(if_c, "hnat_clear=1");
		} else {
			(void)snprintf(cmd, sizeof(cmd), "DEAUTHENTICATE %s reason=3", sta_s);
			if (!mw_hapd_unix_request(r->ctrl_dir, if_c, cmd,
						  g_mw.hapd_reply, sizeof(g_mw.hapd_reply)))
				mw_qca_tool(if_c, "kickmac", sta_s);
		}
		{
			char *av[8] = { "bridge", "fdb", "del", sta_s, "dev", if_c, "master", NULL };
			(void)mw_run_exec_sync(av);
		}
	}

	mw_build_path(ecm_p, sizeof(ecm_p), "/sys/kernel/debug/ecm/ecm_db/defunct_all");
	if (!g_mw.dry_run && access(ecm_p, W_OK) == 0)
		(void)mw_write_small_file(ecm_p, "1\n");

	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "miwifi: flushed sta %s", sta_s);
	return ZMESH_OK;
}

static zmesh_err_t miwifi_assoc_ctrl(const uint8_t sta_mac[6], const char *ifname,
				     bool block_sta, char *log_buf, size_t log_sz)
{
	size_t rcnt = 0U, i;
	char sta_s[18], cmd[96];

	if (!sta_mac)
		return ZMESH_ERR_INVAL;
	zmesh_format_mac(sta_mac, sta_s);
	(void)miwifi_probe_radios(g_mw.probe_cache, ZMESH_MAX_RADIOS, &rcnt, NULL, 0U, NULL, 0U);

	for (i = 0U; i < rcnt; ++i) {
		const struct zmesh_radio_ir *r = &g_mw.probe_cache[i];
		if (!r->ifname[0])
			continue;
		if (ifname && ifname[0] && strcmp(ifname, r->ifname) != 0)
			continue;

		if (r->dialect == ZMESH_DIALECT_MTWIFI_JEDI) {
			if (block_sta) {
				mw_iwpriv_set(r->ifname, "AccessPolicy=2");
				(void)snprintf(cmd, sizeof(cmd), "ACLAddEntry=%s", sta_s);
				mw_iwpriv_set(r->ifname, cmd);
				(void)snprintf(cmd, sizeof(cmd), "DisConnectSta=%s", sta_s);
				mw_iwpriv_set(r->ifname, cmd);
			} else {
				(void)snprintf(cmd, sizeof(cmd), "ACLDelEntry=%s", sta_s);
				mw_iwpriv_set(r->ifname, cmd);
			}
		} else {
			if (block_sta) {
				(void)snprintf(cmd, sizeof(cmd), "DENY_ACL ADD_MAC %s 15", sta_s);
				(void)mw_hapd_unix_request(r->ctrl_dir, r->ifname, cmd,
							   g_mw.hapd_reply, sizeof(g_mw.hapd_reply));
				mw_qca_tool(r->ifname, "maccmd", "2");
				mw_qca_tool(r->ifname, "addmac", sta_s);
			} else {
				(void)snprintf(cmd, sizeof(cmd), "DENY_ACL DEL_MAC %s", sta_s);
				(void)mw_hapd_unix_request(r->ctrl_dir, r->ifname, cmd,
							   g_mw.hapd_reply, sizeof(g_mw.hapd_reply));
				mw_qca_tool(r->ifname, "delmac", sta_s);
			}
		}
	}
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "miwifi: assoc_ctrl %s block=%d",
			       sta_s, block_sta ? 1 : 0);
	return ZMESH_OK;
}

static uint8_t mw_rssi_to_rcpi(int8_t dbm)
{
	int v = ((int)dbm + 110) * 2;
	if (v < 0)
		return 0U;
	if (v > 220)
		return 220U;
	return (uint8_t)v;
}

/* Parse hostapd `STA-FIRST` / `STA-NEXT <mac>` reply into a STA metric (0 float!) */
static bool mw_parse_hapd_sta_reply(const char *reply, const char *ifname,
				    const uint8_t bssid[6], uint8_t band,
				    struct zmesh_sta_metric_ir *out,
				    char next_mac_s[18])
{
	const char *p = reply;
	char first_line[32];
	size_t fl = 0U;

	if (!reply || !reply[0] || strncmp(reply, "FAIL", 4U) == 0)
		return false;
	while (p[fl] && p[fl] != '\n' && p[fl] != '\r' && fl + 1U < sizeof(first_line)) {
		first_line[fl] = p[fl];
		fl++;
	}
	first_line[fl] = '\0';

	memset(out, 0, sizeof(*out));
	if (!zmesh_parse_mac(first_line, out->mac) || zmesh_mac_is_zero(out->mac))
		return false;
	zmesh_format_mac(out->mac, next_mac_s);
	memcpy(out->bssid, bssid, 6U);
	(void)snprintf(out->ifname, sizeof(out->ifname), "%.15s", ifname);
	out->band = band;
	out->rssi_dbm = -60;
	out->rcpi = mw_rssi_to_rcpi(out->rssi_dbm);
	out->tx_mbps = 400U;
	out->rx_mbps = 400U;
	out->online_sec = 60U;

	while (*p) {
		const char *eol = strchr(p, '\n');
		size_t len = eol ? (size_t)(eol - p) : strlen(p);
		if (len >= 8U && strncmp(p, "signal=", 7U) == 0) {
			int sig = atoi(p + 7U);
			if (sig < 0 && sig >= -115) {
				out->rssi_dbm = (int8_t)sig;
				out->rcpi = mw_rssi_to_rcpi(out->rssi_dbm);
			}
		} else if (len >= 13U && strncmp(p, "tx_rate_info=", 13U) == 0) {
			/* hostapd reports 100 kbps units (e.g. 12009 -> 1201 Mbps) */
			long r100k = strtol(p + 13U, NULL, 10);
			if (r100k > 0L)
				out->tx_mbps = (uint16_t)((r100k >= 2000L) ? ((r100k + 5L) / 10L) : r100k);
		} else if (len >= 13U && strncmp(p, "rx_rate_info=", 13U) == 0) {
			long r100k = strtol(p + 13U, NULL, 10);
			if (r100k > 0L)
				out->rx_mbps = (uint16_t)((r100k >= 2000L) ? ((r100k + 5L) / 10L) : r100k);
		} else if (len >= 15U && strncmp(p, "connected_time=", 15U) == 0) {
			long ct = strtol(p + 15U, NULL, 10);
			if (ct >= 0L)
				out->online_sec = (uint32_t)ct;
		}
		if (!eol)
			break;
		p = eol + 1;
	}
	return true;
}

/* Parse MTK `iwpriv <raX> stainfo` output (0 float!) */
static bool mw_is_bw_token_val(uint16_t v)
{
	return (v == 20U || v == 40U || v == 80U || v == 160U || v == 320U);
}

static size_t mw_parse_mtk_stainfo(const char *text, const char *ifname,
				   const uint8_t bssid[6], uint8_t band,
				   struct zmesh_sta_metric_ir *out, size_t max_out)
{
	const char *p = text;
	size_t cnt = 0U;

	while (p && *p && cnt < max_out) {
		const char *eol = strchr(p, '\n');
		size_t llen = eol ? (size_t)(eol - p) : strlen(p);
		char line[256], *toks[16], *cur;
		size_t nt = 0U, k;
		uint8_t mac[6];

		if (llen >= sizeof(line))
			llen = sizeof(line) - 1U;
		memcpy(line, p, llen);
		line[llen] = '\0';
		cur = line;
		while (*cur && nt < 16U) {
			while (*cur == ' ' || *cur == '\t' || *cur == '\r')
				cur++;
			if (!*cur)
				break;
			toks[nt++] = cur;
			while (*cur && *cur != ' ' && *cur != '\t' && *cur != '\r')
				cur++;
			if (*cur)
				*cur++ = '\0';
		}

		if (nt >= 4U && zmesh_parse_mac(toks[0], mac) && !zmesh_mac_is_zero(mac)) {
			struct zmesh_sta_metric_ir *st = &out[cnt++];
			int8_t best_rssi = -65;
			bool got_rssi = false;
			uint16_t m_vals[6];
			size_t m_cnt = 0U;

			memset(st, 0, sizeof(*st));
			memcpy(st->mac, mac, 6U);
			memcpy(st->bssid, bssid, 6U);
			(void)snprintf(st->ifname, sizeof(st->ifname), "%.15s", ifname);
			st->band = band;
			st->tx_mbps = (band == 0U) ? 286U : 866U;
			st->rx_mbps = st->tx_mbps;
			st->online_sec = 60U;

			for (k = 1U; k < nt; ++k) {
				const char *tk = toks[k];
				if (!got_rssi && (tk[0] == '-' || strchr(tk, '/') != NULL)) {
					const char *rp = tk;
					while (*rp) {
						char *ep = NULL;
						long rv = strtol(rp, &ep, 10);
						if (ep == rp)
							break;
						if (rv < 0L && rv >= -109L) {
							if (!got_rssi || (int8_t)rv > best_rssi) {
								best_rssi = (int8_t)rv;
								got_rssi = true;
							}
						}
						if (*ep != '/')
							break;
						rp = ep + 1;
					}
				} else if (isdigit((unsigned char)tk[0])) {
					size_t tl = strlen(tk);
					char u = (char)toupper((unsigned char)tk[tl - 1U]);
					if (u == 'M' || u == 'G') {
						long v = strtol(tk, NULL, 10);
						if (u == 'G')
							v *= 1000L;
						if (v > 0L && v < 65535L && m_cnt < 6U)
							m_vals[m_cnt++] = (uint16_t)v;
					}
				}
			}
			if (m_cnt >= 3U && mw_is_bw_token_val(m_vals[0])) {
				st->tx_mbps = m_vals[1];
				st->rx_mbps = m_vals[2];
			} else if (m_cnt == 2U) {
				if (mw_is_bw_token_val(m_vals[0]) && m_vals[1] > m_vals[0]) {
					st->tx_mbps = m_vals[1];
					st->rx_mbps = m_vals[1];
				} else {
					st->tx_mbps = m_vals[0];
					st->rx_mbps = m_vals[1];
				}
			} else if (m_cnt == 1U) {
				st->tx_mbps = m_vals[0];
				st->rx_mbps = m_vals[0];
			}
			st->rssi_dbm = best_rssi;
			st->rcpi = mw_rssi_to_rcpi(best_rssi);
		}
		if (!eol)
			break;
		p = eol + 1;
	}
	return cnt;
}

static ZMESH_NOINLINE zmesh_err_t
miwifi_collect_stas(struct zmesh_sta_metric_ir *stas, size_t max_stas, size_t *count_out)
{
	size_t rcnt = 0U, total = 0U, i;

	if (count_out)
		*count_out = 0U;
	if (!stas || max_stas == 0U)
		return ZMESH_ERR_INVAL;
	if (miwifi_probe_radios(g_mw.probe_cache, ZMESH_MAX_RADIOS, &rcnt,
				NULL, 0U, NULL, 0U) != ZMESH_OK)
		return ZMESH_OK;

	for (i = 0U; i < rcnt && total < max_stas; ++i) {
		const struct zmesh_radio_ir *r = &g_mw.probe_cache[i];
		char if_c[20];

		if (!r->ifname[0])
			continue;
		(void)snprintf(if_c, sizeof(if_c), "%.19s", r->ifname);

		if (r->dialect == ZMESH_DIALECT_MTWIFI_JEDI) {
			char *av[4] = { "iwpriv", if_c, "stainfo", NULL };
			if (mw_run_exec_capture(av, g_mw.cmd_out, sizeof(g_mw.cmd_out)) == 0 &&
			    g_mw.cmd_out[0]) {
				total += mw_parse_mtk_stainfo(g_mw.cmd_out, if_c, r->bssid,
							      r->band, stas + total,
							      max_stas - total);
			}
		} else {
			char next_mac[18] = "", cmd[48];
			bool got_unix = false;

			if (mw_hapd_unix_request(r->ctrl_dir, if_c, "STA-FIRST",
						 g_mw.hapd_reply, sizeof(g_mw.hapd_reply))) {
				got_unix = true;
				while (total < max_stas &&
				       mw_parse_hapd_sta_reply(g_mw.hapd_reply, if_c, r->bssid,
							       r->band, &stas[total], next_mac)) {
					total++;
					(void)snprintf(cmd, sizeof(cmd), "STA-NEXT %s", next_mac);
					if (!mw_hapd_unix_request(r->ctrl_dir, if_c, cmd,
								  g_mw.hapd_reply,
								  sizeof(g_mw.hapd_reply)))
						break;
				}
			}
			if (!got_unix) {
				char *av[5] = { "wlanconfig", if_c, "list", "sta", NULL };
				if (mw_run_exec_capture(av, g_mw.cmd_out, sizeof(g_mw.cmd_out)) == 0 &&
				    g_mw.cmd_out[0]) {
					total += mw_parse_mtk_stainfo(g_mw.cmd_out, if_c, r->bssid,
								      r->band, stas + total,
								      max_stas - total);
				}
			}
		}
	}
	if (count_out)
		*count_out = total;
	return ZMESH_OK;
}

/* ---------------- System-Level MiWiFi WAN Bridge Takeover, bSTA, LED & Restore ---------------- */

static bool mw_resolve_pinned_bridge_mac(char *mac_out, size_t cap)
{
	char bmac_f[192], sys_p[256], tmp[32];
	uint8_t m[6];
	static const char *const k_fb[] = { "eth0", "eth1", "lan1", "wl0", "ra0" };
	size_t i;

	(void)snprintf(bmac_f, sizeof(bmac_f), "%.95s/backup/br_mac.orig", mw_work_dir());
	if (mw_read_small_file(bmac_f, tmp, sizeof(tmp)) && zmesh_parse_mac(tmp, m)) {
		(void)snprintf(mac_out, cap, "%.17s", tmp);
		return true;
	}
	(void)snprintf(sys_p, sizeof(sys_p), "%.95s/sys/class/net/%.15s/address",
		       g_mw.root_prefix, mw_bridge());
	if (mw_read_small_file(sys_p, tmp, sizeof(tmp)) && zmesh_parse_mac(tmp, m) &&
	    !zmesh_mac_is_zero(m)) {
		if (!g_mw.dry_run)
			(void)mw_write_small_file(bmac_f, tmp);
		(void)snprintf(mac_out, cap, "%.17s", tmp);
		return true;
	}
	for (i = 0U; i < sizeof(k_fb) / sizeof(k_fb[0]); ++i) {
		(void)snprintf(sys_p, sizeof(sys_p), "%.95s/sys/class/net/%s/address",
			       g_mw.root_prefix, k_fb[i]);
		if (mw_read_small_file(sys_p, tmp, sizeof(tmp)) && zmesh_parse_mac(tmp, m) &&
		    !zmesh_mac_is_zero(m)) {
			if (!g_mw.dry_run)
				(void)mw_write_small_file(bmac_f, tmp);
			(void)snprintf(mac_out, cap, "%.17s", tmp);
			return true;
		}
	}
	return false;
}

static bool mw_token_in_list(const char *list, const char *tok)
{
	const char *p = list;
	size_t tlen = tok ? strlen(tok) : 0U;

	if (!list || !tlen)
		return false;
	while (*p) {
		while (*p == ' ' || *p == '\t')
			p++;
		if (strncmp(p, tok, tlen) == 0 &&
		    (p[tlen] == '\0' || p[tlen] == ' ' || p[tlen] == '\t'))
			return true;
		while (*p && *p != ' ' && *p != '\t')
			p++;
	}
	return false;
}

/* FG-ZMA-17: Freeze Xiaomi port_service auto-WAN steal + set xiaoqiang NETMODE & dhcp ignore */
static ZMESH_NOINLINE void mw_freeze_miwifi_services_and_dhcp(void)
{
	char path[256], line[256];
	FILE *fp;
	size_t off;

	/* 1. Freeze /etc/config/port_service (wan.enable='0', wan.wandt='0', wandt_attr.enable='0') */
	mw_build_path(path, sizeof(path), "/etc/config/port_service");
	fp = fopen(path, "rb");
	if (fp) {
		int sec = 0; /* 1=wan, 2=wandt_attr */
		off = 0U;
		g_mw.out_buf[0] = '\0';
		for (;;) {
			bool eof = (fgets(line, sizeof(line), fp) == NULL);
			char *p = line;
			char t1[32], t2[32], rest[160];
			bool is_cfg = false;

			t1[0] = t2[0] = rest[0] = '\0';
			if (!eof) {
				while (*p == ' ' || *p == '\t')
					p++;
				if (*p != '#' &&
				    sscanf(p, "%31s %31s %159[^\n]", t1, t2, rest) >= 2) {
					mw_strip_quotes(t2);
					mw_strip_quotes(rest);
					is_cfg = (strcmp(t1, "config") == 0);
				}
			}
			if (eof || is_cfg) {
				if (sec == 1)
					off += (size_t)snprintf(
						g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
						"\toption enable '0'\n\toption wandt '0'\n");
				else if (sec == 2)
					off += (size_t)snprintf(
						g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
						"\toption enable '0'\n");
				if (eof)
					break;
				sec = (strcmp(rest, "wan") == 0) ? 1 :
				      ((strcmp(rest, "wandt_attr") == 0) ? 2 : 0);
				off += (size_t)snprintf(g_mw.out_buf + off,
							sizeof(g_mw.out_buf) - off, "%s", line);
				continue;
			}
			if ((sec == 1 && strcmp(t1, "option") == 0 &&
			     (strcmp(t2, "enable") == 0 || strcmp(t2, "wandt") == 0)) ||
			    (sec == 2 && strcmp(t1, "option") == 0 && strcmp(t2, "enable") == 0))
				continue;
			if (off + strlen(line) + 1U < sizeof(g_mw.out_buf))
				off += (size_t)snprintf(g_mw.out_buf + off,
							sizeof(g_mw.out_buf) - off, "%s", line);
		}
		fclose(fp);
		(void)mw_write_small_file(path, g_mw.out_buf);
	}
	{
		char *av_ps[3] = { "/etc/init.d/port_service", "stop", NULL };
		(void)mw_run_exec_sync(av_ps);
	}

	/* 2. Mark /etc/config/xiaoqiang `option NETMODE 'zmesh_agent'` */
	mw_build_path(path, sizeof(path), "/etc/config/xiaoqiang");
	fp = fopen(path, "rb");
	if (fp) {
		bool in_common = false, wrote_nm = false;
		off = 0U;
		g_mw.out_buf[0] = '\0';
		for (;;) {
			bool eof = (fgets(line, sizeof(line), fp) == NULL);
			char *p = line;
			char t1[32], t2[32], rest[160];
			bool is_cfg = false;

			t1[0] = t2[0] = rest[0] = '\0';
			if (!eof) {
				while (*p == ' ' || *p == '\t')
					p++;
				if (*p != '#' &&
				    sscanf(p, "%31s %31s %159[^\n]", t1, t2, rest) >= 2) {
					mw_strip_quotes(t2);
					mw_strip_quotes(rest);
					is_cfg = (strcmp(t1, "config") == 0);
				}
			}
			if (eof || is_cfg) {
				if (in_common && !wrote_nm)
					off += (size_t)snprintf(
						g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
						"\toption NETMODE 'zmesh_agent'\n");
				if (eof)
					break;
				in_common = (strcmp(rest, "common") == 0);
				wrote_nm = false;
				off += (size_t)snprintf(g_mw.out_buf + off,
							sizeof(g_mw.out_buf) - off, "%s", line);
				continue;
			}
			if (in_common && strcmp(t1, "option") == 0 && strcmp(t2, "NETMODE") == 0) {
				off += (size_t)snprintf(g_mw.out_buf + off,
							sizeof(g_mw.out_buf) - off,
							"\toption NETMODE 'zmesh_agent'\n");
				wrote_nm = true;
				continue;
			}
			if (off + strlen(line) + 1U < sizeof(g_mw.out_buf))
				off += (size_t)snprintf(g_mw.out_buf + off,
							sizeof(g_mw.out_buf) - off, "%s", line);
		}
		fclose(fp);
		(void)mw_write_small_file(path, g_mw.out_buf);
	}

	/* 3. /etc/config/dhcp: set ignore='1' + miwifi_force_ignore='1' */
	mw_build_path(path, sizeof(path), "/etc/config/dhcp");
	fp = fopen(path, "rb");
	if (fp) {
		bool in_lan = false;
		off = 0U;
		g_mw.out_buf[0] = '\0';
		for (;;) {
			bool eof = (fgets(line, sizeof(line), fp) == NULL);
			char *p = line;
			char t1[32], t2[32], rest[160];
			bool is_cfg = false;

			t1[0] = t2[0] = rest[0] = '\0';
			if (!eof) {
				while (*p == ' ' || *p == '\t')
					p++;
				if (*p != '#' &&
				    sscanf(p, "%31s %31s %159[^\n]", t1, t2, rest) >= 2) {
					mw_strip_quotes(t2);
					mw_strip_quotes(rest);
					is_cfg = (strcmp(t1, "config") == 0);
				}
			}
			if (eof || is_cfg) {
				if (in_lan)
					off += (size_t)snprintf(
						g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
						"\toption ignore '1'\n"
						"\toption miwifi_force_ignore '1'\n"
						"\toption dhcpv6 'disabled'\n"
						"\toption ra 'disabled'\n");
				if (eof)
					break;
				in_lan = (strcmp(t2, "dhcp") == 0 && strcmp(rest, "lan") == 0);
				off += (size_t)snprintf(g_mw.out_buf + off,
							sizeof(g_mw.out_buf) - off, "%s", line);
				continue;
			}
			if (in_lan && strcmp(t1, "option") == 0 &&
			    (strcmp(t2, "ignore") == 0 ||
			     strcmp(t2, "miwifi_force_ignore") == 0 ||
			     strcmp(t2, "dhcpv6") == 0 || strcmp(t2, "ra") == 0))
				continue;
			if (off + strlen(line) + 1U < sizeof(g_mw.out_buf))
				off += (size_t)snprintf(g_mw.out_buf + off,
							sizeof(g_mw.out_buf) - off, "%s", line);
		}
		fclose(fp);
		(void)mw_write_small_file(path, g_mw.out_buf);
	}
}

static ZMESH_NOINLINE bool
mw_rewrite_network_lanap(const char *wan_ifname, const char *pinned_mac)
{
	char path[256], line[256];
	FILE *fp;
	bool has_dsa = false;
	size_t out_off = 0U;

	mw_build_path(path, sizeof(path), "/etc/config/network");
	fp = fopen(path, "rb");
	if (!fp)
		return false;

	{
		bool in_dev = false;
		while (fgets(line, sizeof(line), fp)) {
			char *p = line;
			char t1[32], t2[32], rest[160];
			while (*p == ' ' || *p == '\t')
				p++;
			t1[0] = t2[0] = rest[0] = '\0';
			if (sscanf(p, "%31s %31s %159[^\n]", t1, t2, rest) < 2)
				continue;
			mw_strip_quotes(t2);
			mw_strip_quotes(rest);
			if (strcmp(t1, "config") == 0) {
				in_dev = (strcmp(t2, "device") == 0);
				continue;
			}
			if (in_dev && strcmp(t1, "option") == 0 &&
			    strcmp(t2, "name") == 0 && strcmp(rest, mw_bridge()) == 0) {
				has_dsa = true;
				break;
			}
		}
	}

	rewind(fp);
	g_mw.net_buf[0] = '\0';
	{
		int sec_kind = 0; /* 1=device, 2=lan, 3=wan/wan6(drop), 0=other */
		bool dev_is_br = false, dev_had_wan = false, dev_w_mac = false;
		bool lan_w_proto = false, lan_w_ifn = false, lan_w_mac = false;
		size_t dev_off = 0U;

		g_mw.dev_lines[0] = '\0';
		for (;;) {
			bool eof = (fgets(line, sizeof(line), fp) == NULL);
			char *p = line;
			char t1[32], t2[32], rest[160];
			bool is_cfg = false;

			t1[0] = t2[0] = rest[0] = '\0';
			if (!eof) {
				while (*p == ' ' || *p == '\t')
					p++;
				if (*p != '#' &&
				    sscanf(p, "%31s %31s %159[^\n]", t1, t2, rest) >= 2) {
					mw_strip_quotes(t2);
					mw_strip_quotes(rest);
					is_cfg = (strcmp(t1, "config") == 0);
				}
			}
			if (eof || is_cfg) {
				if (sec_kind == 1) {
					if (dev_is_br) {
						if (!dev_had_wan && wan_ifname && wan_ifname[0])
							dev_off += (size_t)snprintf(
								g_mw.dev_lines + dev_off,
								sizeof(g_mw.dev_lines) - dev_off,
								"\tlist ports '%s'\n", wan_ifname);
						if (!dev_w_mac && pinned_mac && pinned_mac[0])
							dev_off += (size_t)snprintf(
								g_mw.dev_lines + dev_off,
								sizeof(g_mw.dev_lines) - dev_off,
								"\toption macaddr '%s'\n", pinned_mac);
					}
					out_off += (size_t)snprintf(g_mw.net_buf + out_off,
								    sizeof(g_mw.net_buf) - out_off,
								    "%s", g_mw.dev_lines);
					g_mw.dev_lines[0] = '\0';
					dev_off = 0U;
				} else if (sec_kind == 2) {
					if (!lan_w_proto)
						out_off += (size_t)snprintf(
							g_mw.net_buf + out_off,
							sizeof(g_mw.net_buf) - out_off,
							"\toption proto 'dhcp'\n");
					if (!has_dsa) {
						if (!lan_w_ifn && wan_ifname && wan_ifname[0])
							out_off += (size_t)snprintf(
								g_mw.net_buf + out_off,
								sizeof(g_mw.net_buf) - out_off,
								"\toption type 'bridge'\n"
								"\toption ifname '%s'\n", wan_ifname);
						if (!lan_w_mac && pinned_mac && pinned_mac[0])
							out_off += (size_t)snprintf(
								g_mw.net_buf + out_off,
								sizeof(g_mw.net_buf) - out_off,
								"\toption macaddr '%s'\n", pinned_mac);
					}
				}
				if (eof)
					break;

				dev_is_br = dev_had_wan = dev_w_mac = false;
				lan_w_proto = lan_w_ifn = lan_w_mac = false;
				if (strcmp(t2, "device") == 0) {
					sec_kind = 1;
					dev_off = (size_t)snprintf(g_mw.dev_lines,
								   sizeof(g_mw.dev_lines), "%s", line);
					continue;
				} else if (strcmp(t2, "interface") == 0 && strcmp(rest, "lan") == 0) {
					sec_kind = 2;
				} else if (strcmp(t2, "interface") == 0 &&
					   (strcmp(rest, "wan") == 0 || strcmp(rest, "wan6") == 0)) {
					sec_kind = 3;
					continue;
				} else {
					sec_kind = 0;
				}
				out_off += (size_t)snprintf(g_mw.net_buf + out_off,
							    sizeof(g_mw.net_buf) - out_off, "%s", line);
				continue;
			}
			if (sec_kind == 3)
				continue;
			if (sec_kind == 1) {
				if (strcmp(t1, "option") == 0 && strcmp(t2, "name") == 0 &&
				    strcmp(rest, mw_bridge()) == 0)
					dev_is_br = true;
				else if (strcmp(t1, "list") == 0 && strcmp(t2, "ports") == 0 &&
					 wan_ifname && strcmp(rest, wan_ifname) == 0)
					dev_had_wan = true;
				else if (dev_is_br && strcmp(t1, "option") == 0 &&
					 strcmp(t2, "macaddr") == 0 && pinned_mac && pinned_mac[0]) {
					dev_off += (size_t)snprintf(g_mw.dev_lines + dev_off,
								    sizeof(g_mw.dev_lines) - dev_off,
								    "\toption macaddr '%s'\n", pinned_mac);
					dev_w_mac = true;
					continue;
				}
				if (dev_off + strlen(line) + 1U < sizeof(g_mw.dev_lines))
					dev_off += (size_t)snprintf(g_mw.dev_lines + dev_off,
								    sizeof(g_mw.dev_lines) - dev_off,
								    "%s", line);
				continue;
			}
			if (sec_kind == 2 && strcmp(t1, "option") == 0) {
				if (strcmp(t2, "ipaddr") == 0 || strcmp(t2, "netmask") == 0 ||
				    strcmp(t2, "gateway") == 0 || strcmp(t2, "ip6assign") == 0)
					continue;
				if (strcmp(t2, "proto") == 0) {
					out_off += (size_t)snprintf(g_mw.net_buf + out_off,
								    sizeof(g_mw.net_buf) - out_off,
								    "\toption proto 'dhcp'\n");
					lan_w_proto = true;
					continue;
				}
				if (!has_dsa && strcmp(t2, "ifname") == 0) {
					if (wan_ifname && wan_ifname[0] &&
					    !mw_token_in_list(rest, wan_ifname))
						out_off += (size_t)snprintf(
							g_mw.net_buf + out_off,
							sizeof(g_mw.net_buf) - out_off,
							"\toption ifname '%s %s'\n", rest, wan_ifname);
					else
						out_off += (size_t)snprintf(
							g_mw.net_buf + out_off,
							sizeof(g_mw.net_buf) - out_off,
							"\toption ifname '%s'\n", rest);
					lan_w_ifn = true;
					continue;
				}
				if (!has_dsa && strcmp(t2, "macaddr") == 0 &&
				    pinned_mac && pinned_mac[0]) {
					out_off += (size_t)snprintf(g_mw.net_buf + out_off,
								    sizeof(g_mw.net_buf) - out_off,
								    "\toption macaddr '%s'\n", pinned_mac);
					lan_w_mac = true;
					continue;
				}
			}
			if (out_off + strlen(line) + 1U < sizeof(g_mw.net_buf))
				out_off += (size_t)snprintf(g_mw.net_buf + out_off,
							    sizeof(g_mw.net_buf) - out_off, "%s", line);
		}
	}
	fclose(fp);
	return mw_write_small_file(path, g_mw.net_buf);
}

static void mw_reload_net_services(void)
{
	char *av_dns[3] = { "/etc/init.d/dnsmasq", "reload", NULL };
	char *av_net[3] = { "/etc/init.d/network", "reload", NULL };

	(void)mw_run_exec_sync(av_dns);
	(void)mw_run_exec_sync(av_net);
}

static ZMESH_NOINLINE void mw_spawn_net_deadman(uint16_t timeout_sec)
{
	char pend[160], bdir[160];
	pid_t pid;

	if (g_mw.dry_run || timeout_sec == 0U || timeout_sec == 0xFFFFU)
		return;
	(void)snprintf(pend, sizeof(pend), "%.95s/net-adopt.pending", mw_work_dir());
	(void)snprintf(bdir, sizeof(bdir), "%.95s/backup", mw_work_dir());
	(void)mw_write_small_file(pend, "armed=1\n");

	pid = fork();
	if (pid < 0)
		return;
	if (pid == 0) {
		pid_t grand;
		int fd;

		(void)setsid();
		grand = fork();
		if (grand < 0)
			_exit(127);
		if (grand > 0)
			_exit(0);

		fd = open("/dev/null", O_RDWR);
		if (fd >= 0) {
			(void)dup2(fd, STDIN_FILENO);
			(void)dup2(fd, STDOUT_FILENO);
			(void)dup2(fd, STDERR_FILENO);
			if (fd > 2)
				close(fd);
		}
		(void)sleep(timeout_sec);
		if (access(pend, F_OK) == 0) {
			size_t i;
			for (i = 0U; i < sizeof(k_miwifi_backup_cfgs) / sizeof(k_miwifi_backup_cfgs[0]); ++i) {
				char src[192], dst[256], rel[64];
				(void)snprintf(src, sizeof(src), "%.128s/%s.orig",
					       bdir, k_miwifi_backup_cfgs[i]);
				(void)snprintf(rel, sizeof(rel), "/etc/config/%s",
					       k_miwifi_backup_cfgs[i]);
				mw_build_path(dst, sizeof(dst), rel);
				if (access(src, F_OK) == 0)
					(void)mw_copy_file_raw(src, dst);
			}
			(void)unlink(pend);
			zmesh_onboard_clear_bound(g_mw.root_prefix, mw_work_dir());
			{
				char *av_close[3] = { "/usr/sbin/lanap_mode.sh", "close", NULL };
				char *av_ps[3]    = { "/etc/init.d/port_service", "start", NULL };
				(void)mw_run_exec_sync(av_close);
				(void)mw_run_exec_sync(av_ps);
			}
			mw_reload_net_services();
		}
		_exit(0);
	}
	{
		int st = 0;
		while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
			;
	}
}

static zmesh_err_t miwifi_adopt_wan_bridge(const char *wan_ifname,
					   uint16_t deadman_sec,
					   char *log_buf, size_t log_sz)
{
	char pinned_mac[24] = "", dummy_log[64];
	uint16_t dm;

	if (!wan_ifname || !wan_ifname[0] || !mw_is_safe_uci_val(wan_ifname))
		return ZMESH_ERR_INVAL;

	mw_ensure_dir_p(mw_work_dir());
	mw_ensure_golden_backups();
	(void)mw_resolve_pinned_bridge_mac(pinned_mac, sizeof(pinned_mac));

	if (!g_mw.dry_run) {
		(void)miwifi_preempt(false, dummy_log, sizeof(dummy_log));
		mw_freeze_miwifi_services_and_dhcp();
		if (!mw_rewrite_network_lanap(wan_ifname, pinned_mac))
			return ZMESH_ERR_IO;
		{
			char *av_lanap[3] = { "/usr/sbin/lanap_mode.sh", "open", NULL };
			(void)mw_run_exec_sync(av_lanap);
		}
		(void)zmesh_onboard_persist_bound(g_mw.root_prefix, mw_work_dir(), NULL);
		mw_reload_net_services();
		dm = g_mw.deadman_override ? g_mw.deadman_override :
		     (deadman_sec ? deadman_sec : 60U);
		mw_spawn_net_deadman(dm);
	}
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz,
			       "miwifi: bridged %s -> %s (pinned_mac=%s, port_service=frozen)",
			       wan_ifname, mw_bridge(),
			       pinned_mac[0] ? pinned_mac : "auto");
	return ZMESH_OK;
}

static zmesh_err_t miwifi_restore_standalone(char *log_buf, size_t log_sz)
{
	char bdir[160], pend[160], dummy_log[64];
	size_t i, restored = 0U;

	(void)snprintf(pend, sizeof(pend), "%.95s/net-adopt.pending", mw_work_dir());
	(void)unlink(pend);
	zmesh_onboard_clear_bound(g_mw.root_prefix, mw_work_dir());

	(void)snprintf(bdir, sizeof(bdir), "%.95s/backup", mw_work_dir());
	if (!g_mw.dry_run) {
		for (i = 0U; i < sizeof(k_miwifi_backup_cfgs) / sizeof(k_miwifi_backup_cfgs[0]); ++i) {
			char src[192], dst[256], rel[64];
			(void)snprintf(src, sizeof(src), "%.128s/%s.orig",
				       bdir, k_miwifi_backup_cfgs[i]);
			(void)snprintf(rel, sizeof(rel), "/etc/config/%s",
				       k_miwifi_backup_cfgs[i]);
			mw_build_path(dst, sizeof(dst), rel);
			if (access(src, F_OK) == 0 && mw_copy_file_raw(src, dst))
				restored++;
		}
		{
			char *av_close[3] = { "/usr/sbin/lanap_mode.sh", "close", NULL };
			char *av_ps[3]    = { "/etc/init.d/port_service", "start", NULL };
			(void)mw_run_exec_sync(av_close);
			(void)mw_run_exec_sync(av_ps);
		}
		mw_reload_net_services();
		mw_reload_wifi();
		(void)miwifi_preempt(true, dummy_log, sizeof(dummy_log));
	}
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz,
			       "miwifi: restored standalone (%zu config backups + daemons)",
			       restored);
	return (restored > 0U || g_mw.dry_run) ? ZMESH_OK : ZMESH_ERR_NOENT;
}

static ZMESH_NOINLINE zmesh_err_t
miwifi_setup_bsta(uint8_t band, const char *ssid, const char *passphrase,
		  uint8_t akm_mask, const uint8_t target_bssid[6],
		  uint8_t channel, char *log_buf, size_t log_sz)
{
	size_t n_rad = 0U, n_if = 0U, i, pick = 0U;
	bool found = false;
	zmesh_miwifi_drv_t drv;
	char wpath[256], line[256], bsta_if[20], bssid_s[18] = "";
	const char *enc;
	FILE *fp;
	size_t off = 0U;

	if (!ssid || !ssid[0] || !mw_is_safe_uci_val(ssid))
		return ZMESH_ERR_INVAL;
	if (passphrase && !mw_is_safe_uci_val(passphrase))
		return ZMESH_ERR_INVAL;

	drv = zmesh_miwifi_detect_driver();
	mw_parse_wireless_uci(&n_rad, &n_if);
	if (n_rad == 0U)
		return ZMESH_ERR_NOENT;
	for (i = 0U; i < n_rad; ++i) {
		if (g_mw.radios[i].band == band) {
			pick = i;
			found = true;
			break;
		}
	}
	if (!found) {
		for (i = 0U; i < n_rad; ++i) {
			if (g_mw.radios[i].band == 1U) {
				pick = i;
				break;
			}
		}
	}

	mw_ensure_dir_p(mw_work_dir());
	mw_ensure_golden_backups();
	if (target_bssid && !zmesh_mac_is_zero(target_bssid))
		zmesh_format_mac(target_bssid, bssid_s);
	enc = mw_akm_to_uci_enc(akm_mask, passphrase);

	if (drv == ZMESH_MIWIFI_DRV_MTK || g_mw.radios[pick].drv == ZMESH_MIWIFI_DRV_MTK)
		(void)snprintf(bsta_if, sizeof(bsta_if), "%s",
			       (g_mw.radios[pick].band == 0U) ? "apcli0" : "apclix0");
	else
		(void)snprintf(bsta_if, sizeof(bsta_if), "bsta-%.12s", g_mw.radios[pick].uci_name);

	if (!g_mw.dry_run) {
		mw_build_path(wpath, sizeof(wpath), "/etc/config/wireless");
		fp = fopen(wpath, "rb");
		if (!fp)
			return ZMESH_ERR_IO;
		g_mw.out_buf[0] = '\0';
		{
			bool skip_old = false;
			while (fgets(line, sizeof(line), fp)) {
				char *p = line;
				char t1[32], t2[32], rest[160];
				while (*p == ' ' || *p == '\t')
					p++;
				t1[0] = t2[0] = rest[0] = '\0';
				if (*p != '#' &&
				    sscanf(p, "%31s %31s %159[^\n]", t1, t2, rest) >= 2 &&
				    strcmp(t1, "config") == 0) {
					mw_strip_quotes(t2);
					mw_strip_quotes(rest);
					skip_old = (strcmp(t2, "wifi-iface") == 0 &&
						    strncmp(rest, "bsta_", 5U) == 0);
					if (skip_old)
						continue;
				}
				if (!skip_old && off + strlen(line) + 1U < sizeof(g_mw.out_buf))
					off += (size_t)snprintf(g_mw.out_buf + off,
								sizeof(g_mw.out_buf) - off, "%s", line);
			}
		}
		fclose(fp);

		off += (size_t)snprintf(
			g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
			"\nconfig wifi-iface 'bsta_%.23s'\n"
			"\toption device '%.23s'\n"
			"\toption network 'lan'\n"
			"\toption mode 'sta'\n"
			"\toption ifname '%s'\n"
			"\toption wds '1'\n"
			"\toption multi_ap '1'\n"
			"\toption ssid '%s'\n"
			"\toption encryption '%s'\n",
			g_mw.radios[pick].uci_name, g_mw.radios[pick].uci_name,
			bsta_if, ssid, enc);
		if (passphrase && passphrase[0] && akm_mask != ZMESH_AKM_OPEN)
			off += (size_t)snprintf(g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
						"\toption key '%s'\n", passphrase);
		if (bssid_s[0])
			off += (size_t)snprintf(g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
						"\toption bssid '%s'\n", bssid_s);
		off += (size_t)snprintf(g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
					"\toption disabled '0'\n");
		(void)mw_write_small_file(wpath, g_mw.out_buf);

		if (strncmp(bsta_if, "apcli", 5U) == 0) {
			char kv[128];
			mw_iwpriv_set(bsta_if, "ApCliEnable=0");
			mw_iwpriv_set(bsta_if, "MACRepeaterEn=0");
			mw_iwpriv_set(bsta_if, "mwds=1");
			(void)snprintf(kv, sizeof(kv), "ApCliAuthMode=%s",
				       mw_mtk_auth_token(akm_mask, passphrase));
			mw_iwpriv_set(bsta_if, kv);
			(void)snprintf(kv, sizeof(kv), "ApCliEncrypType=%s",
				       (akm_mask == ZMESH_AKM_OPEN || !passphrase || !passphrase[0]) ?
				       "NONE" : "AES");
			mw_iwpriv_set(bsta_if, kv);
			if (passphrase && passphrase[0] && akm_mask != ZMESH_AKM_OPEN) {
				(void)snprintf(kv, sizeof(kv), "ApCliWPAPSK=%.64s", passphrase);
				mw_iwpriv_set(bsta_if, kv);
			}
			(void)snprintf(kv, sizeof(kv), "ApCliSsid=%.32s", ssid);
			mw_iwpriv_set(bsta_if, kv);
			mw_iwpriv_set(bsta_if, "ApCliEnable=1");
		} else {
			mw_qca_tool(g_mw.radios[pick].uci_name, "samessid_disable", "1");
			mw_reload_wifi();
		}
	}

	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz,
			       "miwifi: setup bSTA %s on %s (ssid=%s ch=%u)",
			       bsta_if, g_mw.radios[pick].uci_name, ssid, (unsigned)channel);
	return ZMESH_OK;
}

static ZMESH_NOINLINE zmesh_err_t
miwifi_set_bsta_enabled(bool enabled, char *log_buf, size_t log_sz)
{
	char wpath[256], line[256], bsta_if[20] = "";
	FILE *fp;
	size_t off = 0U;
	bool found = false;

	mw_build_path(wpath, sizeof(wpath), "/etc/config/wireless");
	fp = fopen(wpath, "rb");
	if (!fp)
		return ZMESH_ERR_NOENT;

	g_mw.out_buf[0] = '\0';
	{
		bool in_bsta = false, w_dis = false;
		for (;;) {
			bool eof = (fgets(line, sizeof(line), fp) == NULL);
			char *p = line;
			char t1[32], t2[32], rest[160];
			bool is_cfg = false;

			t1[0] = t2[0] = rest[0] = '\0';
			if (!eof) {
				while (*p == ' ' || *p == '\t')
					p++;
				if (*p != '#' &&
				    sscanf(p, "%31s %31s %159[^\n]", t1, t2, rest) >= 2) {
					mw_strip_quotes(t2);
					mw_strip_quotes(rest);
					is_cfg = (strcmp(t1, "config") == 0);
				}
			}
			if (eof || is_cfg) {
				if (in_bsta && !w_dis)
					off += (size_t)snprintf(g_mw.out_buf + off,
								sizeof(g_mw.out_buf) - off,
								"\toption disabled '%c'\n",
								enabled ? '0' : '1');
				if (eof)
					break;
				in_bsta = (strcmp(t2, "wifi-iface") == 0 &&
					   strncmp(rest, "bsta_", 5U) == 0);
				if (in_bsta)
					found = true;
				w_dis = false;
				off += (size_t)snprintf(g_mw.out_buf + off,
							sizeof(g_mw.out_buf) - off, "%s", line);
				continue;
			}
			if (in_bsta && strcmp(t1, "option") == 0) {
				if (strcmp(t2, "ifname") == 0 && !bsta_if[0])
					(void)snprintf(bsta_if, sizeof(bsta_if), "%.19s", rest);
				if (strcmp(t2, "disabled") == 0) {
					off += (size_t)snprintf(g_mw.out_buf + off,
								sizeof(g_mw.out_buf) - off,
								"\toption disabled '%c'\n",
								enabled ? '0' : '1');
					w_dis = true;
					continue;
				}
			}
			if (off + strlen(line) + 1U < sizeof(g_mw.out_buf))
				off += (size_t)snprintf(g_mw.out_buf + off,
							sizeof(g_mw.out_buf) - off, "%s", line);
		}
	}
	fclose(fp);

	if (!found)
		return ZMESH_ERR_NOENT;
	if (!g_mw.dry_run) {
		(void)mw_write_small_file(wpath, g_mw.out_buf);
		if (strncmp(bsta_if, "apcli", 5U) == 0) {
			mw_iwpriv_set(bsta_if, enabled ? "ApCliEnable=1" : "ApCliEnable=0");
		} else if (bsta_if[0]) {
			char *av[6] = { "ip", "link", "set", bsta_if, enabled ? "up" : "down", NULL };
			(void)mw_run_exec_sync(av);
		}
	}
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "miwifi: bSTA %s (%s)",
			       enabled ? "enabled" : "muted", bsta_if);
	return ZMESH_OK;
}

static ZMESH_NOINLINE zmesh_err_t
miwifi_apply_radio_cfg(uint8_t band, uint8_t channel, int8_t txpower_dbm,
		       const char *htmode, bool disabled,
		       char *log_buf, size_t log_sz)
{
	size_t n_rad = 0U, n_if = 0U, rcnt = 0U, i, hits = 0U;
	char wpath[256], line[256];
	FILE *fp;
	size_t off = 0U;

	if (htmode && htmode[0] && !mw_is_safe_uci_val(htmode))
		return ZMESH_ERR_INVAL;
	mw_parse_wireless_uci(&n_rad, &n_if);
	for (i = 0U; i < n_rad; ++i) {
		if (g_mw.radios[i].band == band)
			hits++;
	}
	if (hits == 0U)
		return ZMESH_ERR_NOENT;

	mw_ensure_dir_p(mw_work_dir());
	mw_ensure_golden_backups();

	if (!g_mw.dry_run) {
		mw_build_path(wpath, sizeof(wpath), "/etc/config/wireless");
		fp = fopen(wpath, "rb");
		if (!fp)
			return ZMESH_ERR_IO;
		g_mw.out_buf[0] = '\0';
		{
			bool in_rad = false, w_ch = false, w_tp = false, w_ht = false, w_dis = false;
			for (;;) {
				bool eof = (fgets(line, sizeof(line), fp) == NULL);
				char *p = line;
				char t1[32], t2[32], rest[160];
				bool is_cfg = false;

				t1[0] = t2[0] = rest[0] = '\0';
				if (!eof) {
					while (*p == ' ' || *p == '\t')
						p++;
					if (*p != '#' &&
					    sscanf(p, "%31s %31s %159[^\n]", t1, t2, rest) >= 2) {
						mw_strip_quotes(t2);
						mw_strip_quotes(rest);
						is_cfg = (strcmp(t1, "config") == 0);
					}
				}
				if (eof || is_cfg) {
					if (in_rad) {
						if (!w_ch && channel > 0U)
							off += (size_t)snprintf(
								g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
								"\toption channel '%u'\n", (unsigned)channel);
						if (!w_tp && txpower_dbm > 0)
							off += (size_t)snprintf(
								g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
								"\toption txpwr '%d'\n", (int)txpower_dbm);
						if (!w_ht && htmode && htmode[0] && strcmp(htmode, "auto") != 0)
							off += (size_t)snprintf(
								g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
								"\toption htmode '%s'\n", htmode);
						if (!w_dis)
							off += (size_t)snprintf(
								g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
								"\toption disabled '%c'\n", disabled ? '1' : '0');
					}
					if (eof)
						break;
					in_rad = w_ch = w_tp = w_ht = w_dis = false;
					if (strcmp(t2, "wifi-device") == 0) {
						int ridx = mw_find_radio_by_name(rest, n_rad);
						if (ridx >= 0 && g_mw.radios[ridx].band == band)
							in_rad = true;
					}
					off += (size_t)snprintf(g_mw.out_buf + off,
								sizeof(g_mw.out_buf) - off, "%s", line);
					continue;
				}
				if (in_rad && strcmp(t1, "option") == 0) {
					if (strcmp(t2, "channel") == 0) {
						if (channel == 0U)
							off += (size_t)snprintf(
								g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
								"\toption channel '0'\n");
						else
							off += (size_t)snprintf(
								g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
								"\toption channel '%u'\n", (unsigned)channel);
						w_ch = true;
						continue;
					}
					if ((strcmp(t2, "txpwr") == 0 || strcmp(t2, "txpower") == 0) &&
					    txpower_dbm > 0) {
						off += (size_t)snprintf(
							g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
							"\toption %s '%d'\n", t2, (int)txpower_dbm);
						w_tp = true;
						continue;
					}
					if ((strcmp(t2, "htmode") == 0 || strcmp(t2, "bw") == 0) &&
					    htmode && htmode[0] && strcmp(htmode, "auto") != 0) {
						off += (size_t)snprintf(
							g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
							"\toption htmode '%s'\n", htmode);
						w_ht = true;
						continue;
					}
					if (strcmp(t2, "disabled") == 0) {
						off += (size_t)snprintf(
							g_mw.out_buf + off, sizeof(g_mw.out_buf) - off,
							"\toption disabled '%c'\n", disabled ? '1' : '0');
						w_dis = true;
						continue;
					}
				}
				if (off + strlen(line) + 1U < sizeof(g_mw.out_buf))
					off += (size_t)snprintf(g_mw.out_buf + off,
								sizeof(g_mw.out_buf) - off, "%s", line);
			}
		}
		fclose(fp);
		(void)mw_write_small_file(wpath, g_mw.out_buf);

		if (miwifi_probe_radios(g_mw.probe_cache, ZMESH_MAX_RADIOS, &rcnt,
					NULL, 0U, NULL, 0U) == ZMESH_OK) {
			for (i = 0U; i < rcnt; ++i) {
				const struct zmesh_radio_ir *r = &g_mw.probe_cache[i];
				char kv[48];
				if (r->band != band)
					continue;
				if (r->dialect == ZMESH_DIALECT_MTWIFI_JEDI) {
					if (channel > 0U) {
						(void)snprintf(kv, sizeof(kv), "Channel=%u", (unsigned)channel);
						mw_iwpriv_set(r->ifname, kv);
					}
					if (txpower_dbm > 0) {
						int pct = (txpower_dbm >= 23) ? 100 :
							  ((txpower_dbm >= 18) ? 75 : 50);
						(void)snprintf(kv, sizeof(kv), "TxPower=%d", pct);
						mw_iwpriv_set(r->ifname, kv);
					}
				}
			}
		}
		mw_reload_wifi();
	}

	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz,
			       "miwifi: radio band=%u ch=%u txp=%d ht=%s dis=%d",
			       (unsigned)band, (unsigned)channel, (int)txpower_dbm,
			       (htmode && htmode[0]) ? htmode : "keep", disabled ? 1 : 0);
	return ZMESH_OK;
}

/* FG-ZMA-20: Xiaomi `/usr/sbin/xqled` status / off / locate blink orchestration */
static ZMESH_NOINLINE zmesh_err_t
miwifi_set_led(uint8_t mode, uint16_t duration_sec, char *log_buf, size_t log_sz)
{
	const char *xq_state = "link_conned";
	char *av[3];

	(void)duration_sec;
	if (mode == ZMESH_NODE_CMD_LED_OFF)
		xq_state = "led_off";
	else if (mode == ZMESH_NODE_CMD_LOCATE)
		xq_state = "sys_booting";

	av[0] = "/usr/sbin/xqled";
	av[1] = (char *)(uintptr_t)xq_state;
	av[2] = NULL;
	(void)mw_run_exec_sync(av);

	g_mw.led_state = (mode == ZMESH_NODE_CMD_LED_OFF) ? 0 :
			 ((mode == ZMESH_NODE_CMD_LOCATE) ? 2 : 1);
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "miwifi: xqled %s", xq_state);
	return ZMESH_OK;
}

static ZMESH_NOINLINE zmesh_err_t
miwifi_exec_node_ctrl(uint8_t cmd, const char *arg1, const char *arg2,
		      char *log_buf, size_t log_sz)
{
	if (cmd == ZMESH_NODE_CMD_LED_ON ||
	    cmd == ZMESH_NODE_CMD_LED_OFF ||
	    cmd == ZMESH_NODE_CMD_LOCATE)
		return miwifi_set_led(cmd, 30U, log_buf, log_sz);

	if (cmd == ZMESH_NODE_CMD_REBOOT) {
		char rfile[192];
		mw_ensure_dir_p(mw_work_dir());
		(void)snprintf(rfile, sizeof(rfile), "%.95s/reboot.requested", mw_work_dir());
		if (!g_mw.dry_run) {
			(void)mw_write_small_file(rfile, "1\n");
			{
				char *av[2] = { "/sbin/reboot", NULL };
				mw_spawn_exec_detached(av);
			}
		}
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "miwifi: reboot scheduled");
		return ZMESH_OK;
	}

	if (cmd == ZMESH_NODE_CMD_SYS_SYNC) {
		char spath[256], hpath[256];
		if ((arg1 && !mw_is_safe_uci_val(arg1)) || (arg2 && !mw_is_safe_uci_val(arg2)))
			return ZMESH_ERR_INVAL;
		mw_ensure_dir_p(mw_work_dir());
		mw_ensure_golden_backups();
		if (!g_mw.dry_run) {
			mw_build_path(spath, sizeof(spath), "/etc/config");
			mw_ensure_dir_p(spath);
			mw_build_path(spath, sizeof(spath), "/etc/config/system");
			(void)snprintf(g_mw.out_buf, sizeof(g_mw.out_buf),
				       "config system\n"
				       "\toption hostname '%s'\n"
				       "\toption timezone '%s'\n",
				       (arg1 && arg1[0]) ? arg1 : "MiWiFi-Agent",
				       (arg2 && arg2[0]) ? arg2 : "CST-8");
			(void)mw_write_small_file(spath, g_mw.out_buf);
			if (arg1 && arg1[0]) {
				mw_build_path(hpath, sizeof(hpath), "/proc/sys/kernel");
				mw_ensure_dir_p(hpath);
				mw_build_path(hpath, sizeof(hpath), "/proc/sys/kernel/hostname");
				(void)mw_write_small_file(hpath, arg1);
			}
		}
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "miwifi: sys_sync host=%s tz=%s",
				       arg1 ? arg1 : "", arg2 ? arg2 : "");
		return ZMESH_OK;
	}
	return ZMESH_ERR_UNSUPPORTED;
}

static zmesh_backhaul_tier_t
miwifi_detect_backhaul(const uint8_t ctrl_mac[6], char *uplink_if, size_t if_sz)
{
	char path[256], pbuf[32];
	FILE *fp;
	uint16_t found_port = 0U;

	if (uplink_if && if_sz > 0U)
		uplink_if[0] = '\0';
	if (!ctrl_mac)
		return ZMESH_LINK_WIRED;

	(void)snprintf(path, sizeof(path), "%.95s/sys/class/net/%.15s/brforward",
		       g_mw.root_prefix, mw_bridge());
	fp = fopen(path, "rb");
	if (fp) {
		uint8_t fdb[256];
		size_t nr, k;
		while ((nr = fread(fdb, 1U, sizeof(fdb), fp)) >= 16U) {
			size_t cnt = nr / 16U;
			for (k = 0U; k < cnt; ++k) {
				const uint8_t *e = fdb + (k * 16U);
				if (e[7] == 0U && memcmp(e, ctrl_mac, 6U) == 0) {
					found_port = (uint16_t)((uint16_t)e[6] |
								((uint16_t)e[12] << 8));
					break;
				}
			}
			if (found_port != 0U)
				break;
		}
		fclose(fp);
	}

	if (found_port != 0U) {
		DIR *dir;
		struct dirent *de;
		(void)snprintf(path, sizeof(path), "%.95s/sys/class/net/%.15s/brif",
			       g_mw.root_prefix, mw_bridge());
		dir = opendir(path);
		if (dir) {
			while ((de = readdir(dir)) != NULL) {
				if (de->d_name[0] == '.')
					continue;
				(void)snprintf(path, sizeof(path),
					       "%.95s/sys/class/net/%.15s/brif/%.32s/port_no",
					       g_mw.root_prefix, mw_bridge(), de->d_name);
				if (mw_read_small_file(path, pbuf, sizeof(pbuf)) &&
				    (uint16_t)strtoul(pbuf, NULL, 0) == found_port) {
					zmesh_backhaul_tier_t t = ZMESH_LINK_WIRED;
					if (strncmp(de->d_name, "apcli", 5U) == 0)
						t = ZMESH_LINK_WIFI_MTK_IE;
					else if (strncmp(de->d_name, "bsta", 4U) == 0 ||
						 strncmp(de->d_name, "wl", 2U) == 0)
						t = ZMESH_LINK_WIFI_4ADDR;
					if (uplink_if && if_sz > 0U)
						(void)snprintf(uplink_if, if_sz, "%.15s", de->d_name);
					closedir(dir);
					return t;
				}
			}
			closedir(dir);
		}
	}
	return ZMESH_LINK_WIRED;
}

static ZMESH_NOINLINE zmesh_err_t
miwifi_probe_ports(struct zmesh_port_ir *ports, size_t max_ports, size_t *count_out)
{
	char netdir[160], path[224], buf[32];
	DIR *dir;
	struct dirent *de;
	size_t n = 0U;

	if (!ports || !count_out || max_ports == 0U)
		return ZMESH_ERR_INVAL;
	*count_out = 0U;

	(void)snprintf(netdir, sizeof(netdir), "%.95s/sys/class/net", g_mw.root_prefix);
	dir = opendir(netdir);
	if (!dir)
		return ZMESH_OK;

	while ((de = readdir(dir)) != NULL && n < max_ports) {
		struct zmesh_port_ir *p;
		if (!((strncmp(de->d_name, "eth", 3U) == 0 && isdigit((unsigned char)de->d_name[3])) ||
		      (strncmp(de->d_name, "lan", 3U) == 0 && isdigit((unsigned char)de->d_name[3])) ||
		      strcmp(de->d_name, "wan") == 0))
			continue;
		p = &ports[n++];
		memset(p, 0, sizeof(*p));
		p->slot = (uint8_t)n;
		(void)snprintf(p->ifname, sizeof(p->ifname), "%.15s", de->d_name);
		(void)snprintf(p->label, sizeof(p->label), "%.15s", de->d_name);
		(void)snprintf(p->role, sizeof(p->role), "%s",
			       strcmp(de->d_name, "wan") == 0 ? "wan" : "lan");
		(void)snprintf(path, sizeof(path), "%.95s/sys/class/net/%.15s/carrier",
			       g_mw.root_prefix, p->ifname);
		if (mw_read_small_file(path, buf, sizeof(buf)) && buf[0] == '1') {
			p->up = true;
			p->speed_mbps = 1000U;
			(void)snprintf(path, sizeof(path), "%.95s/sys/class/net/%.15s/speed",
				       g_mw.root_prefix, p->ifname);
			if (mw_read_small_file(path, buf, sizeof(buf)) && atoi(buf) > 0)
				p->speed_mbps = (uint32_t)atoi(buf);
			(void)snprintf(p->duplex, sizeof(p->duplex), "full");
		}
		p->max_speed_mbps = (p->speed_mbps > 1000U) ? p->speed_mbps : 1000U;
	}
	closedir(dir);
	*count_out = n;
	return ZMESH_OK;
}

static ZMESH_NOINLINE zmesh_err_t
miwifi_collect_node_telem(struct zmesh_ext_node_telem_msg *out)
{
	char path[256], line[256];
	FILE *fp;
	zmesh_miwifi_drv_t drv;

	if (!out)
		return ZMESH_ERR_INVAL;
	memset(out, 0, sizeof(*out));
	drv = zmesh_miwifi_detect_driver();
	out->temp_mc   = -1;
	out->led_state = g_mw.led_state ? g_mw.led_state : 1;
	out->caps_mask = (uint16_t)(ZMESH_CAP_LED | ZMESH_CAP_REBOOT |
				    ZMESH_CAP_RADIO_OVERRIDE | ZMESH_CAP_STEER |
				    ZMESH_CAP_KICK | ZMESH_CAP_PORTS |
				    ZMESH_CAP_LOCATE | ZMESH_CAP_11R_FT);
	(void)snprintf(out->platform, sizeof(out->platform), "%s",
		       (drv == ZMESH_MIWIFI_DRV_MTK) ? "miwifi-mtk" : "miwifi-qca");
	(void)snprintf(out->fw_ver, sizeof(out->fw_ver), "MiWiFi");

	mw_build_path(path, sizeof(path), "/proc/stat");
	fp = fopen(path, "rb");
	if (fp) {
		if (fgets(line, sizeof(line), fp) && strncmp(line, "cpu ", 4U) == 0) {
			unsigned long long u = 0, n = 0, s = 0, id = 0, io = 0, irq = 0, sirq = 0, st = 0;
			if (sscanf(line + 4U, "%llu %llu %llu %llu %llu %llu %llu %llu",
				   &u, &n, &s, &id, &io, &irq, &sirq, &st) >= 4) {
				uint64_t busy = (uint64_t)(u + n + s + irq + sirq + st);
				uint64_t tot  = busy + (uint64_t)(id + io);
				if (g_mw.prev_cpu_total > 0ULL && tot > g_mw.prev_cpu_total) {
					uint64_t dt = tot - g_mw.prev_cpu_total;
					uint64_t db = (busy >= g_mw.prev_cpu_busy) ?
						      (busy - g_mw.prev_cpu_busy) : 0ULL;
					uint64_t pm = (db * 1000ULL) / dt;
					out->cpu_load_permille = (uint16_t)((pm > 1000ULL) ? 1000ULL : pm);
				} else if (tot > 0ULL) {
					uint64_t pm = (busy * 1000ULL) / tot;
					out->cpu_load_permille = (uint16_t)((pm > 1000ULL) ? 1000ULL : pm);
				}
				g_mw.prev_cpu_total = tot;
				g_mw.prev_cpu_busy  = busy;
			}
		}
		fclose(fp);
	}

	mw_build_path(path, sizeof(path), "/proc/meminfo");
	fp = fopen(path, "rb");
	if (fp) {
		uint32_t mf = 0U, mb = 0U, mc = 0U;
		bool has_av = false;
		while (fgets(line, sizeof(line), fp)) {
			unsigned long v = 0UL;
			if (sscanf(line, "MemTotal: %lu", &v) == 1)
				out->mem_total_kb = (uint32_t)v;
			else if (sscanf(line, "MemAvailable: %lu", &v) == 1) {
				out->mem_avail_kb = (uint32_t)v;
				has_av = true;
			} else if (sscanf(line, "MemFree: %lu", &v) == 1)
				mf = (uint32_t)v;
			else if (sscanf(line, "Buffers: %lu", &v) == 1)
				mb = (uint32_t)v;
			else if (sscanf(line, "Cached: %lu", &v) == 1)
				mc = (uint32_t)v;
		}
		fclose(fp);
		if (!has_av)
			out->mem_avail_kb = mf + mb + mc;
	}

	mw_build_path(path, sizeof(path), "/sys/class/thermal/thermal_zone0/temp");
	if (mw_read_small_file(path, line, sizeof(line)) &&
	    (isdigit((unsigned char)line[0]) || line[0] == '-')) {
		long tv = strtol(line, NULL, 10);
		if (tv > -40000L && tv < 200000L)
			out->temp_mc = (int32_t)((tv < 250L && tv > -40L) ? (tv * 1000L) : tv);
	}

	mw_build_path(path, sizeof(path), "/etc/xiaoqiang_version");
	fp = fopen(path, "rb");
	if (fp) {
		char rom[24] = "", hw[16] = "";
		while (fgets(line, sizeof(line), fp)) {
			char t1[24], t2[24], rest[96];
			t1[0] = t2[0] = rest[0] = '\0';
			if (sscanf(line, "%23s %23s %95[^\n]", t1, t2, rest) >= 3 &&
			    strcmp(t1, "option") == 0) {
				mw_strip_quotes(t2);
				mw_strip_quotes(rest);
				if (strcmp(t2, "ROM") == 0)
					(void)snprintf(rom, sizeof(rom), "%.23s", rest);
				else if (strcmp(t2, "HARDWARE") == 0)
					(void)snprintf(hw, sizeof(hw), "%.15s", rest);
			}
		}
		fclose(fp);
		if (rom[0] && hw[0])
			(void)snprintf(out->fw_ver, sizeof(out->fw_ver), "%.15s-%.14s", hw, rom);
		else if (rom[0])
			(void)snprintf(out->fw_ver, sizeof(out->fw_ver), "%.31s", rom);
	}
	return ZMESH_OK;
}

static const struct zmesh_agent_backend_ops g_miwifi_ops = {
	.id                 = "miwifi",
	.name               = "Xiaomi MiWiFi / XiaoQiang OS (QCA + MTK Dual-Stack)",
	.probe_radio        = miwifi_probe_radio,
	.apply_intent       = miwifi_apply_intent,
	.send_btm           = miwifi_send_btm,
	.rollback           = miwifi_rollback,
	.probe_radios       = miwifi_probe_radios,
	.collect_stas       = miwifi_collect_stas,
	.preempt            = miwifi_preempt,
	.confirm_2pc        = miwifi_confirm_2pc,
	.flush_sta          = miwifi_flush_sta,
	.assoc_ctrl         = miwifi_assoc_ctrl,
	.detect_backhaul    = miwifi_detect_backhaul,
	.probe_ports        = miwifi_probe_ports,
	.sync_neighbors     = miwifi_sync_neighbors,
	.apply_radio_cfg    = miwifi_apply_radio_cfg,
	.setup_bsta         = miwifi_setup_bsta,
	.set_bsta_enabled   = miwifi_set_bsta_enabled,
	.adopt_wan_bridge   = miwifi_adopt_wan_bridge,
	.restore_standalone = miwifi_restore_standalone,
	.set_led            = miwifi_set_led,
	.exec_node_ctrl     = miwifi_exec_node_ctrl,
	.collect_node_telem = miwifi_collect_node_telem
};

const struct zmesh_agent_backend_ops *zmesh_agent_backend_miwifi_ops(void)
{
	return &g_miwifi_ops;
}

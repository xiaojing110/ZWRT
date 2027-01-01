/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * backend_zwrt.c — Native ZWRT OpenWrt 25.12 (mac80211 / mt76 / UCI / ubus) backend.
 *
 * Strictly POSIX C11, -Wall -Wextra -Werror, -Wframe-larger-than=1536,
 * zero external libraries, zero floating-point math, zero shell injection.
 */
#define _GNU_SOURCE
#include "zmesh_backend_zwrt.h"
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
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/ioctl.h>
#endif

/* Leave the original local interface budget available alongside every AC slot. */
#define ZWRT_MAX_IFACES (16U + ZMESH_MAX_RADIOS * ZMESH_WIRE_MAX_AC_VAPS)
#define ZWRT_MAX_BSS    (1U + ZMESH_MAX_EXTRA_BSS)
#define ZWRT_MAX_RANGES 4U

#ifndef ZWRT_WIFI_CMD
#define ZWRT_WIFI_CMD "/sbin/wifi"
#endif
#ifndef ZWRT_NETWORK_CMD
#define ZWRT_NETWORK_CMD "/etc/init.d/network"
#endif

/* Options of a wifi-device that the controller can set */
enum { OPT_CHANNEL, OPT_HTMODE, OPT_TXPOWER, OPT_DISABLED, OPT_MAX };

struct zwrt_radio_cfg {
	char    uci_name[24];
	uint8_t band;        /* 0=2.4G, 1=5G, 2=6G */
	uint8_t channel;     /* 0 = auto */
	bool    disabled;
	bool    has_sub;     /* "option radio": one of several radios of one wiphy */
	uint8_t sub;
	char    phy[16];
	char    path[96];
	/* Raw values, "" when absent; orig, wrote: our zmesh_orig_*, zmesh_set_* */
	char    opt[OPT_MAX][16];
	char    orig[OPT_MAX][16];
	char    wrote[OPT_MAX][16];
};

/* What runs on a radio, see live_update() */
struct zwrt_live {
	char     uci_name[24];
	char     phy[16];
	uint8_t  ruid[6];
	bool     has_ruid;
	/* netifd */
	bool     pending;
	bool     has_sta;    /* a client interface */
	uint8_t  gen;
	uint8_t  n_ap;
	struct zmesh_bss_ir ap[ZWRT_MAX_BSS]; /* the main one first */
	/* iw dev, hostapd; channel 0: no AP is running */
	uint8_t  channel;
	uint16_t bw_mhz;
	uint16_t freq;
	int8_t   txpower;
	bool     has_txpower;
	bool     cac;
	/* survey */
	uint64_t active_ms;
	uint64_t busy_ms;
	uint8_t  util;
	bool     has_util;
	/* what it can do, 0 = not known (yet) */
	uint32_t modes;
	uint64_t chans;
	int8_t   chan_power[64]; /* dBm by zmesh_chan_bit() */
	uint32_t range[ZWRT_MAX_RANGES][2]; /* kHz: its part of a shared wiphy */
	uint8_t  n_range;
	/* the last settings */
	uint8_t  cfg_err;
	bool     cfg_planned;
	uint8_t  cfg_wait;       /* RW_* */
	uint8_t  cfg_sub;        /* radio_subband() they were taken for */
};

/* Settings that wait: for the tables above, for which 5 GHz radio is which */
#define RW_TABLES  0x01U
#define RW_SUBBAND 0x02U

struct zwrt_iface_cfg {
	char uci_name[32];
	char device[24];
	bool network_seen;
	bool non_lan;
	char mode[16];
	char ssid[36];
	char encryption[24];
	char key[68];
	char mobility_domain[8];
	char ft_psk_gen[4];
	char r0kh[64];
	bool ieee80211r;
	char ieee80211k[4];     /* "" when absent, as the next one */
	char bss_transition[4];
	char acl[20];           /* our zmesh_acl, see acl_mark() */
	bool ac_managed;
	bool disabled;
	bool isolated;
	bool mlo;
	bool primary;
	bool pending_default;
};

static char     g_work_dir[96]    = "/tmp/zmesh-agent";
static char     g_root_prefix[96] = "";
static char     g_bridge[16]      = "br-lan";
static bool     g_dry_run         = false;
static uint16_t g_deadman_override = 0U;
static bool     g_root_commands;   /* host test: run commands in a root prefix */

/* Off-stack scratch buffers to stay far below -Wframe-larger-than=1536 */
static struct zwrt_radio_cfg g_radios[ZMESH_MAX_RADIOS];
static struct zwrt_iface_cfg g_ifaces[ZWRT_MAX_IFACES];
static size_t g_n_ifaces;
static char g_file_buf[16384];
static char g_out_buf[16384];
static char g_cmd_buf[65536];
static struct zwrt_live g_live[ZMESH_MAX_RADIOS];

static void live_reset(void);

void zmesh_zwrt_set_work_dir(const char *work_dir)
{
	if (work_dir && work_dir[0])
		(void)snprintf(g_work_dir, sizeof(g_work_dir), "%.95s", work_dir);
}

void zmesh_zwrt_set_options(bool dry_run, uint16_t deadman_sec_override, const char *bridge)
{
	g_dry_run = dry_run;
	g_deadman_override = deadman_sec_override;
	if (bridge && bridge[0])
		(void)snprintf(g_bridge, sizeof(g_bridge), "%.15s", bridge);
}

void zmesh_zwrt_set_root_prefix(const char *root_prefix)
{
	if (root_prefix)
		(void)snprintf(g_root_prefix, sizeof(g_root_prefix), "%.95s", root_prefix);
	else
		g_root_prefix[0] = '\0';
	live_reset();
}

static bool no_commands(void)
{
	return g_dry_run || (g_root_prefix[0] != '\0' && !g_root_commands);
}

static void build_path(char *dst, size_t cap, const char *rel)
{
	if (g_root_prefix[0])
		(void)snprintf(dst, cap, "%.95s%.127s", g_root_prefix, rel);
	else
		(void)snprintf(dst, cap, "%.220s", rel);
}

static bool read_small_file(const char *path, char *buf, size_t cap)
{
	FILE *fp;
	size_t n;

	if (!path || !buf || cap < 2U)
		return false;
	fp = fopen(path, "r");
	if (!fp)
		return false;
	n = fread(buf, 1U, cap - 1U, fp);
	fclose(fp);
	buf[n] = '\0';
	while (n > 0U && (buf[n - 1U] == '\n' || buf[n - 1U] == '\r' || buf[n - 1U] == ' '))
		buf[--n] = '\0';
	return n > 0U;
}

static bool copy_file_raw(const char *src, const char *dst)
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
	while ((n = fread(g_file_buf, 1U, sizeof(g_file_buf), in)) > 0U) {
		if (fwrite(g_file_buf, 1U, n, out) != n) {
			fclose(in);
			fclose(out);
			return false;
		}
	}
	if (ferror(in)) {
		fclose(in);
		fclose(out);
		return false;
	}
	fclose(in);
	return fclose(out) == 0;
}

/* 1 restored, 0 not part of the transaction, -1 keep the backup for retry. */
static __attribute__((noinline)) int restore_tx_file(const char *bak, const char *dst)
{
	char tmp[280];
	struct stat st;
	int fd;

	if (access(bak, F_OK) != 0)
		return errno == ENOENT ? 0 : -1;
	(void)snprintf(tmp, sizeof(tmp), "%.255s.rollback.XXXXXX", dst);
	fd = mkstemp(tmp);
	if (fd < 0)
		return -1;
	if (lstat(dst, &st) == 0 && (!S_ISREG(st.st_mode) || fchmod(fd, st.st_mode & 0777) != 0)) {
		close(fd);
		(void)unlink(tmp);
		return -1;
	}
	close(fd);
	if (!copy_file_raw(bak, tmp) || rename(tmp, dst) != 0) {
		(void)unlink(tmp);
		return -1;
	}
	(void)unlink(bak);
	return 1;
}

static void strip_quotes(char *s)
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
	/* uci writes a ' in a value as '\'' */
	while ((s = strstr(s, "'\\''")) != NULL) {
		memmove(s + 1, s + 4, strlen(s + 4) + 1U);
		s++;
	}
}

/* Raw values of the options the controller can set, and our markers of them */
static void parse_radio_opt(struct zwrt_radio_cfg *r, const char *name, const char *val)
{
	static const char *const names[OPT_MAX] = { "channel", "htmode", "txpower", "disabled" };
	char (*to)[16] = r->opt;
	unsigned int o;

	if (strncmp(name, "zmesh_orig_", 11U) == 0) {
		to = r->orig;
		name += 11;
	} else if (strncmp(name, "zmesh_set_", 10U) == 0) {
		to = r->wrote;
		name += 10;
	}
	for (o = 0U; o < OPT_MAX; ++o) {
		if (strcmp(name, names[o]) == 0)
			(void)snprintf(to[o], sizeof(to[o]), "%.15s", val);
	}
}

static bool is_lan_ap(const struct zwrt_iface_cfg *vi)
{
	return vi->uci_name[0] && strcmp(vi->mode, "ap") == 0 && !vi->non_lan;
}

/* Match the controller's primary AP. A retained zmesh_ap_<radio> may
 * carry the old managed flag. Other managed VAPs belong to AC_VAP_PLAN. */
static unsigned int ap_priority(const char *name, const char *radio, bool managed)
{
	if (!strncmp(name, "zmesh_ap_", 9U) && !strcmp(name + 9U, radio))
		return 2U;
	if (managed || !strncmp(name, "zmesh_", 6U))
		return 0U;
	return !strncmp(name, "default_", 8U) && !strcmp(name + 8U, radio) ? 3U : 1U;
}

static void select_primary_aps(size_t n_rad, size_t n_if)
{
	size_t i, j;

	for (i = 0U; i < n_rad; ++i) {
		const char *dev = g_radios[i].uci_name;
		unsigned int best = 0U;
		struct zwrt_iface_cfg *primary = NULL, *pending = NULL;

		for (j = 0U; j < n_if; ++j) {
			struct zwrt_iface_cfg *vi = &g_ifaces[j];
			unsigned int rank;

			if (!is_lan_ap(vi) || vi->isolated || vi->mlo || strcmp(dev, vi->device))
				continue;
			rank = ap_priority(vi->uci_name, dev, vi->ac_managed);
			/* OpenWrt 25.12 can ship a disabled default wifi-iface.
			 * Never displace a live AP or revive a user profile. */
			if (vi->disabled) {
				if (rank == 3U && !vi->key[0] &&
				    (!vi->encryption[0] || !strcmp(vi->encryption, "none")) &&
				    zmesh_onboard_default_ssid(vi->ssid))
					pending = vi;
				continue;
			}
			if (rank > best) {
				primary = vi;
				best = rank;
			}
		}
		if (primary)
			primary->primary = true;
		else if (pending)
			pending->pending_default = true;
	}
}

static void parse_wireless_uci(size_t *n_radios, size_t *n_ifaces)
{
	char path[256];
	FILE *fp;
	char line[256];
	int cur_kind = 0; /* 1=wifi-device, 2=wifi-iface */
	size_t rc = 0U, ic = 0U;

	*n_radios = 0U;
	*n_ifaces = 0U;
	memset(g_radios, 0, sizeof(g_radios));
	/* Only the previously populated entries need clearing between probes. */
	memset(g_ifaces, 0, g_n_ifaces * sizeof(g_ifaces[0]));
	g_n_ifaces = 0U;

	build_path(path, sizeof(path), "/etc/config/wireless");
	fp = fopen(path, "r");
	if (!fp)
		return;

	while (fgets(line, sizeof(line), fp)) {
		char *p = line;
		char tok1[32], tok2[32], rest[160];

		while (*p == ' ' || *p == '\t')
			p++;
		if (*p == '#' || *p == '\0' || *p == '\n')
			continue;

		tok1[0] = tok2[0] = rest[0] = '\0';
		if (sscanf(p, "%31s %31s %159[^\n]", tok1, tok2, rest) < 2)
			continue;
		strip_quotes(tok2);
		strip_quotes(rest);

		if (strcmp(tok1, "config") == 0) {
			if (strcmp(tok2, "wifi-device") == 0 && rc < ZMESH_MAX_RADIOS) {
				cur_kind = 1;
				rc++;
				(void)snprintf(g_radios[rc - 1U].uci_name,
					       sizeof(g_radios[rc - 1U].uci_name),
					       "%.23s", rest[0] ? rest : "radio0");
			} else if (strcmp(tok2, "wifi-iface") == 0 && ic < ZWRT_MAX_IFACES) {
				cur_kind = 2;
				ic++;
				(void)snprintf(g_ifaces[ic - 1U].uci_name,
					       sizeof(g_ifaces[ic - 1U].uci_name),
					       "%.31s", rest);
			} else {
				cur_kind = 0;
			}
			continue;
		}
		/* UCI exports a single network as either a scalar or a list.
		 * Missing network keeps the legacy default. Multiple networks
		 * must never receive the main LAN profile or its MAC policy. */
		if (cur_kind == 2 && ic > 0U && strcmp(tok2, "network") == 0 &&
		    (strcmp(tok1, "option") == 0 || strcmp(tok1, "list") == 0)) {
			struct zwrt_iface_cfg *vi = &g_ifaces[ic - 1U];

			vi->non_lan = vi->network_seen || (rest[0] && strcmp(rest, "lan") != 0);
			vi->network_seen = true;
			continue;
		}
		if (cur_kind == 2 && ic > 0U && strcmp(tok2, "device") == 0 &&
		    (strcmp(tok1, "option") == 0 || strcmp(tok1, "list") == 0)) {
			struct zwrt_iface_cfg *vi = &g_ifaces[ic - 1U];

			if (vi->device[0])
				vi->mlo = true;
			else
				(void)snprintf(vi->device, sizeof(vi->device), "%.23s", rest);
			continue;
		}
		if (strcmp(tok1, "list") == 0) {
			if (cur_kind == 2 && ic > 0U && strcmp(tok2, "r0kh") == 0) {
				(void)snprintf(g_ifaces[ic - 1U].r0kh,
					       sizeof(g_ifaces[ic - 1U].r0kh), "%.63s", rest);
			}
			continue;
		}
		if (strcmp(tok1, "option") != 0)
			continue;

		if (cur_kind == 1 && rc > 0U) {
			struct zwrt_radio_cfg *r = &g_radios[rc - 1U];

			parse_radio_opt(r, tok2, rest);
			if (strcmp(tok2, "band") == 0) {
				if (strcmp(rest, "5g") == 0)
					r->band = 1U;
				else if (strcmp(rest, "6g") == 0)
					r->band = 2U;
				else
					r->band = 0U;
			} else if (strcmp(tok2, "channel") == 0) {
				if (isdigit((unsigned char)rest[0]))
					r->channel = (uint8_t)atoi(rest);
			} else if (strcmp(tok2, "phy") == 0) {
				(void)snprintf(r->phy, sizeof(r->phy), "%.15s", rest);
			} else if (strcmp(tok2, "path") == 0) {
				(void)snprintf(r->path, sizeof(r->path), "%.95s", rest);
			} else if (strcmp(tok2, "disabled") == 0) {
				r->disabled = zmesh_uci_opt_true(rest);
			} else if (strcmp(tok2, "radio") == 0) {
				/* "-1" is the whole wiphy, as without the option */
				r->has_sub = (rest[0] >= '0' && rest[0] <= '9' && rest[1] == '\0');
				r->sub = r->has_sub ? (uint8_t)(rest[0] - '0') : 0U;
			}
		} else if (cur_kind == 2 && ic > 0U) {
			struct zwrt_iface_cfg *vi = &g_ifaces[ic - 1U];
			if (strcmp(tok2, "isolate") == 0)
				vi->isolated = zmesh_uci_opt_true(rest);
			else if (!strcmp(tok2, "mld") || (!strcmp(tok2, "mlo") && zmesh_uci_opt_true(rest)))
				vi->mlo = true;
			else if (strcmp(tok2, "mode") == 0)
				(void)snprintf(vi->mode, sizeof(vi->mode), "%.15s", rest);
			else if (strcmp(tok2, "ssid") == 0)
				(void)snprintf(vi->ssid, sizeof(vi->ssid), "%.35s", rest);
			else if (strcmp(tok2, "encryption") == 0)
				(void)snprintf(vi->encryption, sizeof(vi->encryption), "%.23s", rest);
			else if (strcmp(tok2, "key") == 0)
				(void)snprintf(vi->key, sizeof(vi->key), "%.67s", rest);
			else if (strcmp(tok2, "ieee80211r") == 0)
				vi->ieee80211r = (strcmp(rest, "1") == 0);
			else if (strcmp(tok2, "ieee80211k") == 0)
				(void)snprintf(vi->ieee80211k, sizeof(vi->ieee80211k), "%.3s", rest);
			else if (strcmp(tok2, "bss_transition") == 0)
				(void)snprintf(vi->bss_transition, sizeof(vi->bss_transition), "%.3s", rest);
			else if (strcmp(tok2, "mobility_domain") == 0)
				(void)snprintf(vi->mobility_domain, sizeof(vi->mobility_domain), "%.7s", rest);
			else if (strcmp(tok2, "ft_psk_generate_local") == 0)
				(void)snprintf(vi->ft_psk_gen, sizeof(vi->ft_psk_gen), "%.3s", rest);
			else if (strcmp(tok2, "zmesh_acl") == 0)
				(void)snprintf(vi->acl, sizeof(vi->acl), "%.19s", rest);
			else if (strcmp(tok2, "zmesh_managed") == 0)
				vi->ac_managed = zmesh_uci_opt_true(rest);
			else if (strcmp(tok2, "disabled") == 0)
				vi->disabled = zmesh_uci_opt_true(rest);
		}
	}
	fclose(fp);
	*n_radios = rc;
	select_primary_aps(rc, ic);
	g_n_ifaces = ic;
	*n_ifaces = ic;
}

static void spawn_exec_detached(char *const argv[])
{
	pid_t pid;

	if (no_commands())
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

		fd = open("/dev/null", O_RDWR);
		if (fd >= 0) {
			(void)dup2(fd, STDIN_FILENO);
			(void)dup2(fd, STDOUT_FILENO);
			(void)dup2(fd, STDERR_FILENO);
			if (fd > 2)
				close(fd);
		}
		execvp(argv[0], argv);
		_exit(127);
	}
	{
		int st = 0;
		while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
			;
	}
}

static int run_exec_sync(char *const argv[])
{
	pid_t pid;
	int st = 0;

	if (no_commands())
		return 0;
	pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		int fd = open("/dev/null", O_RDWR);
		if (fd >= 0) {
			(void)dup2(fd, STDIN_FILENO);
			(void)dup2(fd, STDOUT_FILENO);
			(void)dup2(fd, STDERR_FILENO);
			if (fd > 2)
				close(fd);
		}
		execvp(argv[0], argv);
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

/* Start argv with its output on a pipe; the read end, or -1 */
static int spawn_reader(char *const argv[], pid_t *pid)
{
	int pfd[2];

	if (pipe(pfd) < 0)
		return -1;
	*pid = fork();
	if (*pid < 0) {
		close(pfd[0]);
		close(pfd[1]);
		return -1;
	}
	if (*pid == 0) {
		int fd = open("/dev/null", O_RDWR);
		close(pfd[0]);
		(void)dup2(pfd[1], STDOUT_FILENO);
		if (fd >= 0) {
			(void)dup2(fd, STDIN_FILENO);
			(void)dup2(fd, STDERR_FILENO);
			if (fd > 2)
				close(fd);
		}
		if (pfd[1] > 2)
			close(pfd[1]);
		execvp(argv[0], argv);
		_exit(127);
	}
	close(pfd[1]);
	return pfd[0];
}

static int reap_exit(pid_t pid)
{
	int st = 0;
	pid_t wr;

	do {
		wr = waitpid(pid, &st, 0);
	} while (wr < 0 && errno == EINTR);
	return (wr >= 0 && WIFEXITED(st)) ? WEXITSTATUS(st) : -1;
}

/* Exit code of argv, its output in out; -1 also when it does not fit */
static int run_exec_capture(char *const argv[], char *out, size_t out_cap)
{
	char rest[256];
	size_t used = 0U;
	bool cut_off = false;
	pid_t pid;
	int fd, rc;

	if (!out || out_cap == 0U)
		return -1;
	out[0] = '\0';
	if (no_commands())
		return 0;
	fd = spawn_reader(argv, &pid);
	if (fd < 0)
		return -1;
	for (;;) {
		bool full = used + 1U >= out_cap;
		ssize_t nr = full ? read(fd, rest, sizeof(rest)) :
				    read(fd, out + used, out_cap - 1U - used);

		if (nr < 0 && errno == EINTR)
			continue;
		if (nr <= 0)
			break;
		if (full)
			cut_off = true;
		else
			used += (size_t)nr;
	}
	out[used] = '\0';
	close(fd);
	rc = reap_exit(pid);
	return cut_off ? -1 : rc;
}

/* The same with every line of the output given to fn, however long it all is */
static int run_exec_lines(char *const argv[], void (*fn)(char *line, void *arg), void *arg)
{
	char line[256];
	FILE *fp;
	pid_t pid;
	int fd;

	if (no_commands())
		return 0;
	fd = spawn_reader(argv, &pid);
	if (fd < 0)
		return -1;
	fp = fdopen(fd, "r");
	if (!fp) {
		close(fd);
		(void)reap_exit(pid);
		return -1;
	}
	while (fgets(line, sizeof(line), fp)) {
		line[strcspn(line, "\n")] = '\0';
		fn(line, arg);
	}
	fclose(fp);
	return reap_exit(pid);
}

/* ---------------- JSON of ubus and board.json ---------------- */

static const char *js_ws(const char *p)
{
	while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
		p++;
	return p;
}

/* Behind the value at @p, NULL when the text ends in it */
static const char *js_skip(const char *p)
{
	int depth = 0;

	p = js_ws(p);
	do {
		if (*p == '\0')
			return NULL;
		if (*p == '"') {
			for (p++; *p != '"'; p++) {
				if (*p == '\\')
					p++;
				if (*p == '\0')
					return NULL;
			}
			p++;
		} else if (*p == '{' || *p == '[') {
			depth++;
			p++;
		} else if (*p == '}' || *p == ']') {
			depth--;
			p++;
		} else if (*p == ',' || *p == ':' || isspace((unsigned char)*p)) {
			p++;
		} else {
			while (*p && !strchr(",:]}\"", *p) && !isspace((unsigned char)*p))
				p++;
		}
	} while (depth > 0);
	return p;
}

/* A string without its escapes, or a number or bool as it is */
static bool js_str(const char *v, char *out, size_t cap)
{
	size_t n = 0U;

	out[0] = '\0';
	if (!v)
		return false;
	v = js_ws(v);
	if (*v != '"') {
		while (*v && !strchr(",]}[{", *v) && !isspace((unsigned char)*v) && n + 1U < cap)
			out[n++] = *v++;
		out[n] = '\0';
		return n > 0U;
	}
	for (v++; *v && *v != '"' && n + 1U < cap; v++) {
		if (*v == '\\') {
			v++;
			if (!*v)
				break;
			out[n++] = (*v == 'n') ? '\n' : (*v == 't') ? '\t' : *v;
		} else {
			out[n++] = *v;
		}
	}
	out[n] = '\0';
	return true;
}

/*
 * Next member of an object or array: *it starts at the value itself. Returns
 * the member's value; key (may be NULL) gets its name in an object.
 */
static const char *js_next(const char **it, bool first, char *key, size_t cap)
{
	const char *p = *it, *v;
	bool obj = key != NULL;

	if (!p)
		return NULL;
	p = js_ws(p);
	if (first) {
		if (*p != (obj ? '{' : '['))
			return NULL;
		p++;
	} else if (*p == ',') {
		p++;
	} else {
		return NULL;
	}
	p = js_ws(p);
	if (*p == '\0' || *p == '}' || *p == ']')
		return NULL;
	if (obj) {
		if (*p != '"' || !js_str(p, key, cap))
			return NULL;
		p = js_skip(p);
		if (!p)
			return NULL;
		p = js_ws(p);
		if (*p != ':')
			return NULL;
		p++;
	}
	v = js_ws(p);
	*it = js_skip(v);
	return *it ? v : NULL;
}

static const char *js_get(const char *obj, const char *key)
{
	const char *it = obj, *v;
	char name[48];
	bool first = true;

	while ((v = js_next(&it, first, name, sizeof(name))) != NULL) {
		if (strcmp(name, key) == 0)
			return v;
		first = false;
	}
	return NULL;
}

static bool js_true(const char *v)
{
	return v && strncmp(v, "true", 4U) == 0;
}

/* ---------------- Live state of the radios ---------------- */

/*
 * What the running system says, never what is wished for. The daemon asks
 * every second or more often, so each source has its own pace:
 *   netifd (which interface is on which radio)       10 s, 3 s while not settled
 *   iw dev (channel, width, power; one call for all)  3 s
 *   iw survey (channel load between two calls)        5 s
 *   board.json, iw phy channels (what it can do)     60 s, 10 s while settings wait
 */
#define LIVE_STATUS_MS   10000ULL
#define LIVE_IW_MS       3000ULL
#define LIVE_SURVEY_MS   5000ULL
#define LIVE_CAPS_MS     60000ULL
#define LIVE_CAPS_WAIT_MS 10000ULL
#define LIVE_STA_MS      800ULL
#define STA_CAPS_MS      200ULL  /* shared by all optional get_clients calls per poll */
#define LIVE_SETTLE_MS   60000ULL

static struct {
	uint64_t status, iw, survey, caps, sta; /* when to ask again */
	uint64_t settle;                        /* a reload is going on until here */
} g_due;

static struct zmesh_sta_metric_ir g_sta_cache[ZMESH_MAX_AGENT_STAS];
static size_t g_sta_cached;
static char g_uplink_if[16]; /* bridge port the controller was last seen on */

/* Mesh and client interfaces on the air: each may be the way to the controller */
static struct { char phy[16]; uint8_t band, channel; } g_uplinks[4];
static size_t g_uplink_n;
static uint8_t g_uplink_reserved; /* 5 GHz channel of a backhaul to come, 0: none */

void zmesh_zwrt_reserve_uplink(uint8_t channel)
{
	g_uplink_reserved = channel;
}

static void live_reset(void)
{
	memset(g_live, 0, sizeof(g_live));
	memset(&g_due, 0, sizeof(g_due));
	g_sta_cached = 0U;
	g_uplink_if[0] = '\0';
	g_uplink_n = 0U;
}

/* "HE80" -> generation and width; false: none, legacy or unknown */
static bool parse_htmode(const char *s, uint8_t *gen, uint16_t *width)
{
	static const char *const names[4] = { "HT", "VHT", "HE", "EHT" };
	unsigned int i;

	for (i = 0U; i < 4U; ++i) {
		size_t n = strlen(names[i]);

		if (strncmp(s, names[i], n) != 0 || !isdigit((unsigned char)s[n]))
			continue;
		*gen = (uint8_t)i;
		*width = (uint16_t)strtoul(s + n, NULL, 10);
		return true;
	}
	return false;
}

static int width_idx(uint16_t width)
{
	static const uint16_t w[5] = { 20U, 40U, 80U, 160U, 320U };
	int i;

	for (i = 0; i < 5; ++i) {
		if (w[i] == width)
			return i;
	}
	return -1;
}

static bool netdev_mac(const char *ifname, uint8_t mac[6])
{
	char path[160], s[32];

	(void)snprintf(path, sizeof(path), "%.95s/sys/class/net/%.15s/address",
		       g_root_prefix, ifname);
	return read_small_file(path, s, sizeof(s)) && zmesh_parse_mac(s, mac) &&
	       !zmesh_mac_is_zero(mac);
}

static bool netdev_phy(const char *ifname, char *phy, size_t cap)
{
	char path[160];

	(void)snprintf(path, sizeof(path), "%.95s/sys/class/net/%.15s/phy80211/name",
		       g_root_prefix, ifname);
	return read_small_file(path, phy, cap);
}

static bool net_is_lan(const char *v)
{
	const char *it = v;
	char s[24];

	if (!v)
		return true;
	if (*v == '[') {
		v = js_next(&it, true, NULL, 0U);
		if (!v || js_next(&it, false, NULL, 0U))
			return false;
	}
	return js_str(v, s, sizeof(s)) && strcmp(s, "lan") == 0;
}

static bool multiple_devices(const char *cfg)
{
	const char *v = js_get(cfg, "device");

	return v && *v == '[' && js_next(&v, true, NULL, 0U) && js_next(&v, false, NULL, 0U);
}

static bool ap_option(const char *cfg, const char *key)
{
	char s[12];

	return js_str(js_get(cfg, key), s, sizeof(s)) && zmesh_uci_opt_true(s);
}

/* Keep the main BSSID first, even if a guest or AC VAP came up earlier. */
static void live_parse_status(struct zwrt_live *l, const char *obj, const char *radio)
{
	const char *it = js_get(obj, "interfaces"), *v;
	bool first = true;
	unsigned int best = 0U;
	char s[48];

	l->pending = js_true(js_get(obj, "pending"));
	l->gen = ZMESH_GEN_NONE;
	if (js_str(js_get(js_get(obj, "config"), "htmode"), s, sizeof(s))) {
		uint16_t w;

		(void)parse_htmode(s, &l->gen, &w);
	}
	l->n_ap = 0U;
	l->has_sta = false;
	for (; (v = js_next(&it, first, NULL, 0U)) != NULL; first = false) {
		const char *cfg = js_get(v, "config");
		struct zmesh_bss_ir b;
		unsigned int rank = 0U;

		memset(&b, 0, sizeof(b));
		if (!js_str(js_get(v, "ifname"), b.ifname, sizeof(b.ifname)) || !b.ifname[0])
			continue;
		(void)js_str(js_get(cfg, "mode"), s, sizeof(s));
		if (strcmp(s, "sta") == 0)
			l->has_sta = true;
		if (strcmp(s, "ap") != 0 || !netdev_mac(b.ifname, b.bssid))
			continue;
		(void)js_str(js_get(cfg, "ssid"), b.ssid, sizeof(b.ssid));
		if (net_is_lan(js_get(cfg, "network"))) {
			rank = 1U;
			if (js_str(js_get(v, "section"), s, sizeof(s)) &&
			    !ap_option(cfg, "disabled") && !ap_option(cfg, "isolate") &&
			    !ap_option(cfg, "mlo") && !js_get(cfg, "mld") && !multiple_devices(cfg))
				rank += ap_priority(s, radio, ap_option(cfg, "zmesh_managed"));
		}
		if (rank > best) {
			best = rank;
			if (l->n_ap < ZWRT_MAX_BSS)
				l->n_ap++;
			memmove(&l->ap[1], &l->ap[0], (l->n_ap - 1U) * sizeof(l->ap[0]));
			l->ap[0] = b;
		} else if (l->n_ap < ZWRT_MAX_BSS) {
			l->ap[l->n_ap++] = b;
		}
	}
}

static void live_status(size_t n_rad)
{
	char *av[] = { "ubus", "-t", "2", "call", "network.wireless", "status", NULL };
	size_t i;

	if (run_exec_capture(av, g_cmd_buf, sizeof(g_cmd_buf)) != 0)
		return;
	for (i = 0U; i < n_rad; ++i) {
		const char *o = js_get(g_cmd_buf, g_radios[i].uci_name);

		if (o)
			live_parse_status(&g_live[i], o, g_radios[i].uci_name);
	}
}

static struct zwrt_live *live_by_ifname(size_t n_rad, const char *ifname)
{
	size_t i;

	for (i = 0U; i < n_rad; ++i) {
		if (g_live[i].n_ap > 0U && strcmp(g_live[i].ap[0].ifname, ifname) == 0)
			return &g_live[i];
	}
	return NULL;
}

/* "28.00 dBm" -> 28 */
static int dbm_round(const char *s)
{
	char *end;
	long v = strtol(s, &end, 10);

	if (*end == '.' && end[1] >= '5')
		v += (v < 0) ? -1 : 1;
	return (int)v;
}

static uint8_t freq_band(unsigned long mhz)
{
	return (mhz < 3000UL) ? 0U : (mhz < 5925UL) ? 1U : 2U;
}

static void live_iw_dev(size_t n_rad)
{
	char *av[] = { "iw", "dev", NULL };
	struct zwrt_live *l = NULL;
	char *line, *save = NULL, *p, ifname[16] = "";
	bool uplink = false;
	size_t i;

	if (run_exec_capture(av, g_cmd_buf, sizeof(g_cmd_buf)) != 0)
		return;
	for (i = 0U; i < n_rad; ++i) {
		g_live[i].channel = 0U;
		g_live[i].has_txpower = false;
	}
	g_uplink_n = 0U;
	for (line = strtok_r(g_cmd_buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		unsigned int ch, freq, bw;

		p = line + strspn(line, " \t");
		if (strncmp(p, "phy#", 4U) == 0) {
			l = NULL;
		} else if (strncmp(p, "Interface ", 10U) == 0) {
			l = live_by_ifname(n_rad, p + 10);
			(void)snprintf(ifname, sizeof(ifname), "%.15s", p + 10);
			uplink = false;
		} else if (strncmp(p, "type ", 5U) == 0) {
			uplink = strncmp(p + 5, "mesh", 4U) == 0 ||
				 strncmp(p + 5, "managed", 7U) == 0;
		} else if (uplink && sscanf(p, "channel %u (%u MHz)", &ch, &freq) == 2) {
			/* A client without a connection has no channel */
			if (ch == 0U || ch > 255U ||
			    g_uplink_n >= sizeof(g_uplinks) / sizeof(g_uplinks[0]))
				continue;
			g_uplinks[g_uplink_n].band = freq_band(freq);
			g_uplinks[g_uplink_n].channel = (uint8_t)ch;
			if (!netdev_phy(ifname, g_uplinks[g_uplink_n].phy,
					sizeof(g_uplinks[0].phy)))
				g_uplinks[g_uplink_n].phy[0] = '\0';
			g_uplink_n++;
		} else if (l && sscanf(p, "channel %u (%u MHz), width: %u", &ch, &freq, &bw) == 3 &&
			   ch > 0U && ch < 256U) {
			l->channel = (uint8_t)ch;
			if (l->freq != freq) {
				l->freq = (uint16_t)freq;
				l->has_util = false;
				l->active_ms = 0ULL;
			}
			l->bw_mhz = (uint16_t)bw;
		} else if (l && strncmp(p, "txpower ", 8U) == 0) {
			l->txpower = (int8_t)dbm_round(p + 8);
			l->has_txpower = true;
		}
	}
}

/*
 * With radar channels only: hostapd knows whether it still listens before
 * sending. 160 MHz on 36-48 reach up to 64.
 */
static void live_cac(struct zwrt_live *l)
{
	char obj[32];
	char *av[] = { "ubus", "-t", "2", "call", obj, "get_status", NULL };

	l->cac = false;
	if (l->channel < ((l->bw_mhz >= 160U) ? 36U : 52U) || l->channel > 144U ||
	    l->freq < 5000U || l->freq > 5900U)
		return;
	(void)snprintf(obj, sizeof(obj), "hostapd.%.15s", l->ap[0].ifname);
	if (run_exec_capture(av, g_cmd_buf, sizeof(g_cmd_buf)) == 0)
		l->cac = js_true(js_get(js_get(g_cmd_buf, "dfs"), "cac_active"));
}

static void live_survey(struct zwrt_live *l)
{
	char *av[] = { "iw", "dev", l->ap[0].ifname, "survey", "dump", NULL };
	unsigned long long active = 0ULL, busy = 0ULL;
	bool in_use = false, has_busy = false;
	char *line, *save = NULL, *p;

	if (run_exec_capture(av, g_cmd_buf, sizeof(g_cmd_buf)) != 0) {
		l->has_util = false;
		return;
	}
	for (line = strtok_r(g_cmd_buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		p = line + strspn(line, " \t");
		if (strncmp(p, "frequency:", 10U) == 0) {
			in_use = strstr(p, "[in use]") != NULL &&
				 strtoul(p + 10, NULL, 10) == l->freq;
		} else if (in_use && strncmp(p, "channel active time:", 20U) == 0) {
			active = strtoull(p + 20, NULL, 10);
		} else if (in_use && strncmp(p, "channel busy time:", 18U) == 0) {
			busy = strtoull(p + 18, NULL, 10);
			has_busy = true;
		}
	}
	if (!has_busy || active == 0ULL) {
		l->has_util = false;
		return;
	}
	if (l->active_ms > 0ULL && active > l->active_ms && busy >= l->busy_ms) {
		unsigned long long da = active - l->active_ms, db = busy - l->busy_ms;

		l->util = (uint8_t)((db >= da) ? 255ULL : db * 255ULL / da);
		l->has_util = true;
	} else if (active < l->active_ms || busy < l->busy_ms) {
		l->has_util = false; /* counters restarted */
	}
	l->active_ms = active;
	l->busy_ms = busy;
}

/* Of the radios of one wiphy each has its part of the band */
static bool in_range(const struct zwrt_live *l, unsigned long mhz)
{
	uint8_t i;

	for (i = 0U; i < l->n_range; ++i) {
		if (mhz * 1000UL >= l->range[i][0] && mhz * 1000UL <= l->range[i][1])
			return true;
	}
	return l->n_range == 0U;
}

/* "Band 2:\n * 5180 MHz [36]\n Maximum TX power: 23.0 dBm ..." of this radio */
static void live_channels(struct zwrt_live *l, uint8_t band)
{
	char *av[] = { "iw", "phy", l->phy, "channels", NULL };
	char *line, *save = NULL, *p;
	uint64_t chans = 0ULL;
	int bit = -1;

	if (!l->phy[0] || run_exec_capture(av, g_cmd_buf, sizeof(g_cmd_buf)) != 0)
		return;
	memset(l->chan_power, 0, sizeof(l->chan_power));
	for (line = strtok_r(g_cmd_buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		p = line + strspn(line, " \t");
		if (p[0] == '*' && p[1] == ' ') {
			unsigned long freq = strtoul(p + 2, NULL, 10);
			const char *b = strchr(p, '[');

			bit = -1;
			if (!b || freq_band(freq) != band || !in_range(l, freq) || strstr(p, "(disabled)"))
				continue;
			bit = zmesh_chan_bit(band, (uint8_t)strtoul(b + 1, NULL, 10));
			if (bit >= 0)
				chans |= 1ULL << bit;
		} else if (bit >= 0 && strncmp(p, "Maximum TX power:", 17U) == 0) {
			l->chan_power[bit] = (int8_t)dbm_round(p + 17);
		}
	}
	l->chans = chans;
}

/* "radios": [ { "index": 0, "freq_ranges": [ [ 2401000, 2495000 ] ] }, ... ] */
static void live_ranges(struct zwrt_live *l, uint8_t sub, const char *radios)
{
	const char *v, *r, *e;
	bool first = true, f2;
	char s[16];

	l->n_range = 0U;
	for (; (v = js_next(&radios, first, NULL, 0U)) != NULL; first = false) {
		if (!js_str(js_get(v, "index"), s, sizeof(s)) || strtoul(s, NULL, 10) != sub)
			continue;
		r = js_get(v, "freq_ranges");
		for (f2 = true; l->n_range < ZWRT_MAX_RANGES &&
				(v = js_next(&r, f2, NULL, 0U)) != NULL; f2 = false) {
			uint32_t *to = l->range[l->n_range];

			e = js_next(&v, true, NULL, 0U);
			if (!js_str(e, s, sizeof(s)))
				continue;
			to[0] = (uint32_t)strtoul(s, NULL, 10);
			e = js_next(&v, false, NULL, 0U);
			if (!js_str(e, s, sizeof(s)))
				continue;
			to[1] = (uint32_t)strtoul(s, NULL, 10);
			l->n_range++;
		}
		return;
	}
}

/* Another radio on the same band of the same wiphy: the band says too little */
static bool shares_band(size_t idx, size_t n_rad)
{
	size_t i;

	for (i = 0U; i < n_rad; ++i) {
		if (i != idx && g_radios[i].has_sub && g_radios[i].band == g_radios[idx].band &&
		    strcmp(g_live[i].phy, g_live[idx].phy) == 0)
			return true;
	}
	return false;
}

static void live_caps(size_t n_rad)
{
	static const char *const bands[3] = { "2G", "5G", "6G" };
	char path[160], key[24], s[16];
	const char *wlan, *it, *v;
	size_t i;

	build_path(path, sizeof(path), "/etc/board.json");
	if (!read_small_file(path, g_cmd_buf, sizeof(g_cmd_buf)))
		g_cmd_buf[0] = '\0';
	wlan = js_get(g_cmd_buf, "wlan");
	for (i = 0U; i < n_rad; ++i) {
		struct zwrt_live *l = &g_live[i];
		uint32_t modes = 0U;
		bool first = true;
		char phy[16];

		(void)snprintf(phy, sizeof(phy), "%s", l->phy);

		/* The phy: from the netdev, else as the config names it */
		if (l->n_ap == 0U || !netdev_phy(l->ap[0].ifname, l->phy, sizeof(l->phy))) {
			(void)snprintf(l->phy, sizeof(l->phy), "%s",
				       g_radios[i].phy[0] ? g_radios[i].phy : phy);
			for (it = wlan; g_radios[i].path[0] &&
			     (v = js_next(&it, first, key, sizeof(key))) != NULL; first = false) {
				char bp[96];

				if (js_str(js_get(v, "path"), bp, sizeof(bp)) &&
				    strcmp(bp, g_radios[i].path) == 0) {
					(void)snprintf(l->phy, sizeof(l->phy), "%.15s", key);
					break;
				}
			}
		}
		if (strcmp(phy, l->phy) != 0) {
			l->modes = 0U;
			l->chans = 0ULL;
			memset(l->chan_power, 0, sizeof(l->chan_power));
		}
		v = js_get(js_get(wlan, l->phy), "info");
		if (g_radios[i].has_sub && v)
			live_ranges(l, g_radios[i].sub, js_get(v, "radios"));
		it = js_get(js_get(js_get(v, "bands"), bands[g_radios[i].band]), "modes");
		for (first = true; (v = js_next(&it, first, NULL, 0U)) != NULL; first = false) {
			uint16_t w;
			uint8_t gen;

			if (js_str(v, s, sizeof(s)) && parse_htmode(s, &gen, &w) &&
			    width_idx(w) >= 0)
				modes |= (uint32_t)ZMESH_MODE_BIT(gen, (unsigned int)width_idx(w));
		}
		if (modes)
			l->modes = modes;
	}
	for (i = 0U; i < n_rad; ++i) {
		if (g_radios[i].has_sub && g_live[i].n_range == 0U && shares_band(i, n_rad))
			g_live[i].chans = 0ULL;
		else
			live_channels(&g_live[i], g_radios[i].band);
	}
}

/* The radio was configured to run but does not (yet) */
static bool live_settled(size_t n_rad)
{
	size_t i;

	for (i = 0U; i < n_rad; ++i) {
		if (!g_radios[i].disabled && (g_live[i].channel == 0U || g_live[i].cac))
			return false;
	}
	return true;
}

static void live_update(size_t n_rad)
{
	uint64_t now = zmesh_mono_ms();
	bool status = false;
	size_t i;

	for (i = 0U; i < n_rad; ++i) {
		if (strcmp(g_live[i].uci_name, g_radios[i].uci_name) == 0)
			continue;
		memset(&g_live[i], 0, sizeof(g_live[i]));
		(void)snprintf(g_live[i].uci_name, sizeof(g_live[i].uci_name), "%.23s",
			       g_radios[i].uci_name);
		g_live[i].gen = ZMESH_GEN_NONE;
		g_due.status = g_due.caps = 0ULL;
	}
	for (; i < ZMESH_MAX_RADIOS; ++i)
		memset(&g_live[i], 0, sizeof(g_live[i]));
	if (no_commands())
		return;
	if (now >= g_due.status) {
		live_status(n_rad);
		status = true;
	}
	if (status || now >= g_due.iw) {
		live_iw_dev(n_rad);
		for (i = 0U; i < n_rad; ++i)
			live_cac(&g_live[i]);
		g_due.iw = now + LIVE_IW_MS;
	}
	if (status)
		g_due.status = now + ((now < g_due.settle || !live_settled(n_rad)) ?
				      LIVE_IW_MS : LIVE_STATUS_MS);
	if (now >= g_due.survey) {
		for (i = 0U; i < n_rad; ++i) {
			if (g_live[i].channel)
				live_survey(&g_live[i]);
		}
		g_due.survey = now + LIVE_SURVEY_MS;
	}
	if (now >= g_due.caps) {
		live_caps(n_rad);
		g_due.caps = now + LIVE_CAPS_MS;
		for (i = 0U; i < n_rad; ++i) {
			if (g_live[i].cfg_wait)
				g_due.caps = now + LIVE_CAPS_WAIT_MS;
		}
	}
}

/* Ask everything again soon: the Wi-Fi was reloaded */
static void live_expire(void)
{
	uint64_t now = zmesh_mono_ms();

	memset(&g_due, 0, sizeof(g_due));
	g_due.settle = now + LIVE_SETTLE_MS;
}

static bool lookup_phy_mac(size_t idx, const char *phy, uint8_t sub, uint8_t mac_out[6])
{
	char path[256], mac_s[32];
	struct zwrt_live *l = &g_live[idx];

	if (l->has_ruid) {
		memcpy(mac_out, l->ruid, 6U);
		return true;
	}
	(void)snprintf(path, sizeof(path), "%.95s/sys/class/ieee80211/%.15s/macaddress",
		       g_root_prefix, phy);
	if (read_small_file(path, mac_s, sizeof(mac_s)) &&
	    zmesh_parse_mac(mac_s, mac_out)) {
		/* Radios of one wiphy share its address */
		mac_out[5] = (uint8_t)(mac_out[5] + sub);
	} else if (netdev_mac(g_bridge, mac_out)) {
		mac_out[5] = (uint8_t)(mac_out[5] + (uint8_t)(idx + 1U));
	} else {
		return false;
	}
	/* Kept: another ID later would be another radio for the controller */
	memcpy(l->ruid, mac_out, 6U);
	l->has_ruid = true;
	return true;
}

#define CHANS_5GL 0xFFULL	/* zmesh_chan_bit() of channels 36-64 */

/* The two 5 GHz radios of the unit, in the order of the config */
static bool pair_5g(size_t *a, size_t *b)
{
	size_t i, n = 0U;

	for (i = 0U; i < ZMESH_MAX_RADIOS && n < 2U; ++i) {
		if (!g_radios[i].uci_name[0] || g_radios[i].band != 1U)
			continue;
		*(n ? b : a) = i;
		n++;
	}
	return n == 2U;
}

/*
 * 1: the high one of two 5 GHz radios ("5gh"), by its channels. While these
 * are not known, and with the same channels on both, the second one in the
 * config.
 */
static uint8_t radio_subband(size_t idx)
{
	size_t a = 0U, b = 0U;
	uint64_t ca, cb;
	bool swap;

	if (!pair_5g(&a, &b) || g_radios[idx].band != 1U)
		return 0U;
	if (idx != a && idx != b)
		return 1U;
	ca = g_live[a].chans;
	cb = g_live[b].chans;
	if (ca && cb && (ca & -ca) != (cb & -cb))	/* the lowest channel */
		swap = (ca & -ca) > (cb & -cb);
	else if (ca && cb)
		swap = ca > cb;
	else
		swap = (ca && (ca & CHANS_5GL) == 0ULL) || (cb && (cb & ~CHANS_5GL) == 0ULL);
	return ((idx == a) == swap) ? 1U : 0U;
}

/* Nothing says yet which of two 5 GHz radios is which */
static bool subband_open(size_t idx)
{
	size_t a = 0U, b = 0U;

	return g_radios[idx].band == 1U && pair_5g(&a, &b) &&
	       !g_live[a].chans && !g_live[b].chans;
}

static void fill_radio(struct zmesh_radio_ir *dst, size_t i, size_t n_if)
{
	const struct zwrt_radio_cfg *rc = &g_radios[i];
	const struct zwrt_live *l = &g_live[i];
	size_t j, aps = 0U, off = 0U, main_if = n_if;
	uint16_t w = 0U;
	int bit;

	memset(dst, 0, sizeof(*dst));
	dst->band = rc->band;
	dst->subband = radio_subband(i);
	dst->subband_mask = (dst->band == 0U) ? ZMESH_SUBBAND_2G :
			    (dst->band == 1U) ? (ZMESH_SUBBAND_5GL | ZMESH_SUBBAND_5GH) :
			    ZMESH_SUBBAND_6G;
	dst->dialect = ZMESH_DIALECT_NL80211;
	(void)snprintf(dst->ctrl_dir, sizeof(dst->ctrl_dir), "/var/run/hostapd");

	for (j = 0U; j < n_if; ++j) {
		if (strcmp(g_ifaces[j].device, rc->uci_name) != 0 ||
		    strcmp(g_ifaces[j].mode, "ap") != 0)
			continue;
		aps++;
		off += g_ifaces[j].disabled ? 1U : 0U;
		if (main_if == n_if || g_ifaces[j].primary ||
		    (!is_lan_ap(&g_ifaces[main_if]) && is_lan_ap(&g_ifaces[j])))
			main_if = j;
	}
	dst->disabled = rc->disabled || (aps > 0U && off == aps);

	if (l->phy[0])
		(void)snprintf(dst->phy_name, sizeof(dst->phy_name), "%s", l->phy);
	else
		(void)snprintf(dst->phy_name, sizeof(dst->phy_name), "phy%zu",
			       rc->has_sub ? (size_t)0U : i);
	if (l->n_ap > 0U) {
		(void)snprintf(dst->ifname, sizeof(dst->ifname), "%s", l->ap[0].ifname);
		(void)snprintf(dst->ssid, sizeof(dst->ssid), "%s", l->ap[0].ssid);
	} else {
		/* As mac80211.sh names them; MT7993: phy0.0-ap0, phy0.1-ap0 */
		if (rc->has_sub)
			(void)snprintf(dst->ifname, sizeof(dst->ifname), "%.8s.%u-ap0",
				       dst->phy_name, (unsigned)rc->sub % 10U);
		else
			(void)snprintf(dst->ifname, sizeof(dst->ifname), "%.11s-ap0",
				       dst->phy_name);
		if (main_if < n_if)
			(void)snprintf(dst->ssid, sizeof(dst->ssid), "%.32s",
				       g_ifaces[main_if].ssid);
	}
	(void)lookup_phy_mac(i, dst->phy_name, rc->has_sub ? rc->sub : 0U, dst->ruid);
	/*
	 * The AP's own address, the one its client reports carry: zmeshd drops
	 * a BSSID that no radio of the node has. No netdev, no BSSID.
	 */
	(void)netdev_mac(dst->ifname, dst->bssid);

	/* Settings */
	dst->cfg_channel = rc->channel;
	dst->cfg_gen = ZMESH_GEN_NONE;
	if (parse_htmode(rc->opt[OPT_HTMODE], &dst->cfg_gen, &w))
		dst->cfg_width = w;
	dst->cfg_txpower = (int8_t)atoi(rc->opt[OPT_TXPOWER]);
	dst->cfg_err = l->cfg_err;

	/* Live values */
	dst->valid = ZMESH_RV_STATE;
	dst->gen = ZMESH_GEN_NONE;
	dst->modes = l->modes;
	dst->chans = l->chans;
	for (bit = 0; bit < 60; ++bit) {
		if (l->chan_power[bit] > dst->max_txpower)
			dst->max_txpower = l->chan_power[bit];
	}
	dst->up = !rc->disabled && l->n_ap > 0U && l->channel > 0U && !l->cac &&
		  !zmesh_mac_is_zero(dst->bssid);
	dst->starting = !dst->up && !dst->disabled && (l->pending || l->cac);
	if (!dst->up)
		return;
	dst->channel = l->channel;
	dst->bw_mhz = l->bw_mhz;
	dst->gen = l->gen;
	dst->valid |= ZMESH_RV_CHANNEL | ZMESH_RV_BW;
	if (l->has_txpower) {
		dst->txpower_dbm = l->txpower;
		dst->valid |= ZMESH_RV_TXPOWER;
	}
	if (l->has_util) {
		dst->util = l->util;
		dst->valid |= ZMESH_RV_UTIL;
	}
	for (j = 1U; j < l->n_ap && dst->extra_count < ZMESH_MAX_EXTRA_BSS; ++j)
		dst->extra[dst->extra_count++] = l->ap[j];
}

static zmesh_err_t zwrt_probe_radios(struct zmesh_radio_ir *radios, size_t max_radios,
				     size_t *count_out, char *vendor_out, size_t vendor_sz,
				     char *model_out, size_t model_sz)
{
	size_t n_rad = 0U, n_if = 0U, i, out_n = 0U;
	char path[256], model_buf[64];

	if (!radios || !count_out || max_radios == 0U)
		return ZMESH_ERR_INVAL;

	parse_wireless_uci(&n_rad, &n_if);
	live_update(n_rad);
	for (i = 0U; i < n_rad && out_n < max_radios; ++i)
		fill_radio(&radios[out_n++], i, n_if);
	*count_out = out_n;

	if (vendor_out && vendor_sz > 0U)
		(void)snprintf(vendor_out, vendor_sz, "ZWRT");
	if (model_out && model_sz > 0U) {
		build_path(path, sizeof(path), "/tmp/sysinfo/model");
		if (read_small_file(path, model_buf, sizeof(model_buf)))
			(void)snprintf(model_out, model_sz, "%.47s", model_buf);
		else
			(void)snprintf(model_out, model_sz, "ZWRT-Router");
	}
	return (out_n > 0U) ? ZMESH_OK : ZMESH_ERR_NOENT;
}

static zmesh_err_t zwrt_probe_radio(struct zmesh_radio_ir *out)
{
	size_t n = 0U;

	if (!out)
		return ZMESH_ERR_INVAL;
	return zwrt_probe_radios(out, 1U, &n, NULL, 0U, NULL, 0U);
}

static const char *akm_to_uci_enc(const struct zmesh_intent_ir *intent)
{
	if (!intent || !intent->passphrase[0] || intent->akm_mask == ZMESH_AKM_OPEN)
		return "none";
	if (intent->akm_mask == ZMESH_AKM_SAE)
		return "sae";
	if (intent->akm_mask == ZMESH_AKM_PSK2)
		return "psk2+ccmp";
	return "sae-mixed";
}

static bool radio_matches_band_mask(const char *dev_name, size_t n_rad, uint8_t band_mask)
{
	size_t i;

	if (band_mask == 0U)
		return true;
	if (band_mask == ZMESH_BAND_NONE)
		return false;
	for (i = 0U; i < n_rad; ++i) {
		if (strcmp(g_radios[i].uci_name, dev_name) == 0) {
			uint8_t bit = (uint8_t)(1U << g_radios[i].band);
			return (band_mask & bit) != 0U;
		}
	}
	return true;
}

static uint8_t zwrt_dbm_to_rcpi(int8_t dbm)
{
	int v = ((int)dbm + 110) * 2;
	if (v < 0)
		return 0U;
	if (v > 220)
		return 220U;
	return (uint8_t)v;
}

/* "iw station dump", fed line by line */
struct sta_parse {
	const struct zmesh_bss_ir *bss;
	uint8_t band;
	struct zmesh_sta_metric_ir *out;
	size_t  max, count;
	struct zmesh_sta_metric_ir cur;
	bool    have, auth, assoc, avg;
};

static void sta_flush(struct sta_parse *sp)
{
	if (sp->have && sp->auth && sp->assoc && sp->count < sp->max)
		sp->out[sp->count++] = sp->cur;
	memset(&sp->cur, 0, sizeof(sp->cur));
	sp->have = sp->avg = false;
	sp->auth = sp->assoc = true;
}

static void sta_line(char *line, void *arg)
{
	struct sta_parse *sp = arg;
	struct zmesh_sta_metric_ir *cur = &sp->cur;
	const char *p = line + strspn(line, " \t");
	long v;

	if (strncmp(p, "Station ", 8U) == 0) {
		char mac_s[18];

		sta_flush(sp);
		/* "Station aa:bb:cc:dd:ee:ff (on phy0-ap0)" */
		(void)snprintf(mac_s, sizeof(mac_s), "%.17s", p + 8U);
		if (zmesh_parse_mac(mac_s, cur->mac)) {
			memcpy(cur->bssid, sp->bss->bssid, 6U);
			(void)snprintf(cur->ifname, sizeof(cur->ifname), "%s", sp->bss->ifname);
			cur->band = sp->band;
			sp->have = true;
		}
		return;
	}
	if (!sp->have)
		return;
	if (strncmp(p, "authorized:", 11U) == 0) {
		sp->auth = (strstr(p + 11U, "yes") != NULL);
	} else if (strncmp(p, "associated:", 11U) == 0) {
		sp->assoc = (strstr(p + 11U, "yes") != NULL);
	} else if (strncmp(p, "signal:", 7U) == 0) {
		/* Prefer instantaneous signal for timely roaming; signal avg lags while walking */
		v = strtol(p + 7U, NULL, 10);
		if (v < 0L && v >= -120L) {
			cur->rssi_dbm = (int8_t)v;
			cur->rcpi = zwrt_dbm_to_rcpi(cur->rssi_dbm);
			sp->avg = true;
		}
	} else if (strncmp(p, "signal avg:", 11U) == 0 && !sp->avg) {
		v = strtol(p + 11U, NULL, 10);
		if (v < 0L && v >= -120L) {
			cur->rssi_dbm = (int8_t)v;
			cur->rcpi = zwrt_dbm_to_rcpi(cur->rssi_dbm);
		}
	} else if (strncmp(p, "tx bitrate:", 11U) == 0) {
		v = strtol(p + 11U, NULL, 10);
		if (v > 0L && v <= 65535L)
			cur->tx_mbps = (uint16_t)v;
	} else if (strncmp(p, "rx bitrate:", 11U) == 0) {
		v = strtol(p + 11U, NULL, 10);
		if (v > 0L && v <= 65535L)
			cur->rx_mbps = (uint16_t)v;
	} else if (strncmp(p, "connected time:", 15U) == 0) {
		v = strtol(p + 15U, NULL, 10);
		if (v > 0L)
			cur->online_sec = (uint32_t)v;
	}
}

static zmesh_err_t dump_stations(const struct zmesh_bss_ir *bss, uint8_t band,
				 struct zmesh_sta_metric_ir *out, size_t max, size_t *count)
{
	char ifn[16];
	char *av[] = { "iw", "dev", ifn, "station", "dump", NULL };
	struct sta_parse sp;

	memset(&sp, 0, sizeof(sp));
	sp.bss = bss;
	sp.band = band;
	sp.out = out + *count;
	sp.max = max - *count;
	sta_flush(&sp);
	(void)snprintf(ifn, sizeof(ifn), "%s", bss->ifname);
	if (run_exec_lines(av, sta_line, &sp) != 0)
		return ZMESH_ERR_IO;
	sta_flush(&sp);
	*count += sp.count;
	return ZMESH_OK;
}

/* ubus -t takes whole seconds. Enforce a shorter shared deadline even if
 * hostapd is busy, the pipe stalls or the child closes stdout before exit. */
static bool sta_read_clients(const char *ifname, uint64_t deadline)
{
	char obj[32];
	char *av[] = { "ubus", "-S", "-t", "1", "call", obj, "get_clients", NULL };
	struct pollfd p = { .events = POLLIN };
	size_t used = 0U;
	pid_t pid;

	if (no_commands() || zmesh_mono_ms() >= deadline)
		return false;
	(void)snprintf(obj, sizeof(obj), "hostapd.%.15s", ifname);
	p.fd = spawn_reader(av, &pid);
	if (p.fd < 0)
		return false;
	for (;;) {
		uint64_t now = zmesh_mono_ms();
		ssize_t nr;
		int rc;

		if (!now || now >= deadline)
			break;
		if (p.fd < 0) {
			int st;
			pid_t wr = waitpid(pid, &st, WNOHANG);

			if (wr == pid)
				return WIFEXITED(st) && WEXITSTATUS(st) == 0;
			if (wr < 0 && errno != EINTR)
				return false;
			(void)poll(NULL, 0, 1);
			continue;
		}
		rc = poll(&p, 1, (int)(deadline - now));
		if (rc < 0 && errno == EINTR)
			continue;
		if (rc <= 0 || !(p.revents & (POLLIN | POLLHUP)))
			break;
		nr = read(p.fd, g_cmd_buf + used, sizeof(g_cmd_buf) - used);
		if (nr < 0 && errno == EINTR)
			continue;
		if (nr < 0 || (size_t)nr >= sizeof(g_cmd_buf) - used ||
		    memchr(g_cmd_buf + used, '\0', (size_t)nr))
			break;
		if (nr == 0) {
			g_cmd_buf[used] = '\0';
			close(p.fd);
			p.fd = -1;
		}
		used += (size_t)nr;
	}
	if (p.fd >= 0)
		close(p.fd);
	(void)kill(pid, SIGKILL);
	(void)reap_exit(pid);
	return false;
}

/* get_clients returns booleans and arrays of unsigned octets. */
static bool sta_true(const char *v)
{
	return js_true(v) && (*js_ws(v + 4) == ',' || *js_ws(v + 4) == '}');
}

static bool sta_octet_at(const char *it, unsigned which, unsigned *out)
{
	const char *v;
	unsigned i = 0U, result = 0U;
	bool found = false;

	while ((v = js_next(&it, i == 0U, NULL, 0U)) != NULL) {
		unsigned long value;
		char *end;

		if (!isdigit((unsigned char)*v) || (*v == '0' && isdigit((unsigned char)v[1])))
			return false;
		value = strtoul(v, &end, 10);
		if (end != it || value > 255U)
			return false;
		if (i++ == which) {
			result = (unsigned)value;
			found = true;
		}
	}
	if (!found || !it || *js_ws(it) != ']')
		return false;
	if (out)
		*out = result;
	return true;
}

/* Only enrich the authorized iw rows of this BSS. The AP's PHY and the
 * instantaneous bitrate do not establish a client's association capabilities. */
static void sta_client_caps(const char *json, struct zmesh_sta_metric_ir *stas, size_t n)
{
	const char *end = js_skip(json), *it, *row;
	char key[24];
	bool first = true;

	if (!end || *js_ws(json) != '{' || end[-1] != '}' || *js_ws(end))
		return;
	it = js_get(json, "clients");
	for (; (row = js_next(&it, first, key, sizeof(key))) != NULL; first = false) {
		const char *assoc, *auth;
		unsigned rrm_b0 = 0U, ext_b2 = 0U;
		uint8_t mac[6];
		size_t i;

		if (*row != '{' || strlen(key) != 17U || !zmesh_parse_mac(key, mac))
			continue;
		for (i = 0U; i < n && memcmp(stas[i].mac, mac, 6U) != 0; ++i)
			;
		if (i == n)
			continue;
		assoc = js_get(row, "assoc");
		auth = js_get(row, "authorized");
		if ((assoc && !sta_true(assoc)) || (auth && !sta_true(auth)))
			continue;
		stas[i].wifi_gen = sta_true(js_get(row, "eht")) ? 7U :
				   sta_true(js_get(row, "he")) ? 6U :
				   sta_true(js_get(row, "vht")) ? 5U :
				   sta_true(js_get(row, "ht")) ? 4U : 0U;
		stas[i].rrm_capable = sta_octet_at(js_get(row, "rrm"), 0U, &rrm_b0) && rrm_b0 != 0U;
		if (sta_octet_at(js_get(row, "extended_capabilities"), 2U, &ext_b2)) {
			stas[i].btm_cap_known = true;
			stas[i].btm_capable = (ext_b2 & 8U) != 0U;
		} else {
			stas[i].btm_cap_known = false;
			stas[i].btm_capable = false;
		}
	}
}

/* Clients of every running AP. An error means "ask again", not "nobody is here" */
static zmesh_err_t zwrt_collect_stas(struct zmesh_sta_metric_ir *stas,
				     size_t max_stas, size_t *count_out)
{
	uint64_t now = zmesh_mono_ms();
	size_t n = 0U, i;
	uint8_t k;

	if (count_out)
		*count_out = 0U;
	if (!stas || max_stas == 0U)
		return ZMESH_ERR_INVAL;
	if (now >= g_due.sta) {
		for (i = 0U; i < ZMESH_MAX_RADIOS; ++i) {
			const struct zwrt_live *l = &g_live[i];

			for (k = 0U; k < l->n_ap && l->channel; ++k) {
				uint8_t mac[6];
				size_t first = n;

				if (dump_stations(&l->ap[k], g_radios[i].band, g_sta_cache,
						  ZMESH_MAX_AGENT_STAS, &n) == ZMESH_OK) {
					if (n > first && sta_read_clients(l->ap[k].ifname, now + STA_CAPS_MS))
						sta_client_caps(g_cmd_buf, g_sta_cache + first, n - first);
					continue;
				}
				/* Gone since the last look (a reload): so are its clients */
				g_due.status = 0ULL;
				if (netdev_mac(l->ap[k].ifname, mac))
					return ZMESH_ERR_IO;
			}
		}
		g_sta_cached = n;
		g_due.sta = now + LIVE_STA_MS;
	}
	n = (g_sta_cached < max_stas) ? g_sta_cached : max_stas;
	memcpy(stas, g_sta_cache, n * sizeof(stas[0]));
	if (count_out)
		*count_out = n;
	return ZMESH_OK;
}

static bool is_safe_uci_val(const char *s)
{
	if (!s)
		return false;
	for (; *s; ++s) {
		unsigned char c = (unsigned char)*s;
		if (c < 0x20U || c == 0x7FU)
			return false;
	}
	return true;
}

static bool g_uci_failed; /* a uci write since the last commit went wrong */

/* No shell here: uci gets the value as it is, also with a quote in it */
static void uci_run(char *const argv[])
{
	if (run_exec_sync(argv) != 0)
		g_uci_failed = true;
}

static void uci_set_kv(const char *key, const char *val)
{
	char expr[176];
	char *argv[4] = { "uci", "set", expr, NULL };

	if (!is_safe_uci_val(val))
		return;
	(void)snprintf(expr, sizeof(expr), "%.79s=%.90s", key, val);
	uci_run(argv);
}

static void uci_del_k(const char *key)
{
	char *av[5] = { "uci", "-q", "delete", (char *)key, NULL };
	(void)run_exec_sync(av); /* not there: fine */
}

static void uci_add_list_kv(const char *key, const char *val)
{
	char expr[176];
	char *argv[4] = { "uci", "add_list", expr, NULL };

	if (!is_safe_uci_val(val))
		return;
	(void)snprintf(expr, sizeof(expr), "%.79s=%.90s", key, val);
	uci_run(argv);
}

/* One commit for everything written above, or nothing of it */
static bool uci_commit_wireless(void)
{
	char *commit[] = { "uci", "commit", "wireless", NULL };
	char *revert[] = { "uci", "-q", "revert", "wireless", NULL };

	if (!g_uci_failed)
		uci_run(commit);
	if (!g_uci_failed)
		return true;
	(void)run_exec_sync(revert);
	return false;
}

/* ---------------- Radio settings from the controller ---------------- */

#define UCI_UNSET "__unset__"

static const char *const g_opt_names[OPT_MAX] = { "channel", "htmode", "txpower", "disabled" };

/* What becomes of one option of a wifi-device */
enum { RP_KEEP, RP_SET, RP_RESTORE, RP_FORGET };
struct radio_plan {
	uint8_t act[OPT_MAX];
	char    val[OPT_MAX][16]; /* RP_SET: new value, "" removes the option */
};
static struct radio_plan g_plan[ZMESH_MAX_RADIOS];

/* All 20 MHz channels that @width needs around @ch exist on the radio, l->chans is known */
static bool chan_width_ok(const struct zwrt_live *l, uint8_t band, uint8_t ch, uint16_t width)
{
	int bit = zmesh_chan_bit(band, ch), base = 0, end, n, i;

	if (bit < 0 || (l->chans & (1ULL << bit)) == 0U)
		return false;
	if (band == 0U)
		return width <= 40U;
	n = width / 20;
	if (band == 1U) {
		/* 36-64, 100-144, 149-177: a block does not cross them */
		base = (bit < 8) ? 0 : (bit < 20) ? 8 : 20;
		end  = (bit < 8) ? 8 : (bit < 20) ? 20 : 28;
	} else {
		end = 59;
	}
	base += (bit - base) / n * n;
	if (base + n > end)
		return false;
	for (i = base; i < base + n; ++i) {
		if ((l->chans & (1ULL << i)) == 0U)
			return false;
	}
	return true;
}

/* Can @phy ("" = not known) on this channel be this radio? Unknown counts as yes */
static bool radio_on_channel(size_t i, const char *phy, uint8_t band, uint8_t ch)
{
	const struct zwrt_live *l = &g_live[i];
	int bit = zmesh_chan_bit(band, ch);

	return g_radios[i].band == band &&
	       (!phy[0] || !l->phy[0] || strcmp(phy, l->phy) == 0) &&
	       (!l->chans || bit < 0 || (l->chans & (1ULL << bit)) != 0U);
}

/* Is the way to the controller perhaps a mesh or client interface of this radio? */
static bool radio_has_uplink(size_t i)
{
	const struct zwrt_live *l = &g_live[i];
	size_t j;

	/* As configured: also while a reload has taken the interface away */
	for (j = 0U; j < g_n_ifaces && !g_radios[i].disabled; ++j) {
		if (strcmp(g_ifaces[j].device, g_radios[i].uci_name) == 0 &&
		    !g_ifaces[j].disabled && (strcmp(g_ifaces[j].mode, "sta") == 0 ||
					      strcmp(g_ifaces[j].mode, "mesh") == 0))
			return true;
	}
	if (l->has_sta)
		return true;
	/* As it runs: one made at run time is in no config */
	for (j = 0U; j < g_uplink_n; ++j) {
		if (radio_on_channel(i, g_uplinks[j].phy, g_uplinks[j].band,
				     g_uplinks[j].channel))
			return true;
	}
	return g_uplink_reserved && radio_on_channel(i, "", 1U, g_uplink_reserved);
}

/*
 * Power limit in dBm of channel @ch, 0 = not known. With channel auto the
 * lowest (or @highest) of all usable channels, not the one of the running
 * channel: that changes, and without an AP there is none.
 */
static int power_limit(const struct zwrt_live *l, uint8_t band, uint8_t ch, bool highest)
{
	int bit = zmesh_chan_bit(band, ch), max = 0, i;

	if (ch != 0U)
		return (bit >= 0) ? l->chan_power[bit] : 0;
	for (i = 0; i < 64; ++i) {
		int p = l->chan_power[i];

		if (p > 0 && (max == 0 || (highest ? p > max : p < max)))
			max = p;
	}
	return max;
}

/* What option txpower @val gives on a radio with limit @max (0 = not known) */
static int power_of(const char *val, int max)
{
	int v = (val[0] && strcmp(val, UCI_UNSET) != 0) ? atoi(val) : INT8_MAX;

	return (max > 0 && v > max) ? max : v;
}

static void plan_set(struct radio_plan *p, unsigned int o, const char *val)
{
	p->act[o] = RP_SET;
	(void)snprintf(p->val[o], sizeof(p->val[o]), "%s", val);
}

/*
 * One radio: @c what the controller manages (NULL: nothing). Anything not
 * managed goes back to the value it had before, unless the user has changed
 * it here meanwhile. What the radio cannot do is refused and stays as it is.
 * What cannot be checked yet stays as it is too, with *wait set: it is planned
 * again once it can, see zwrt_radio_cfg_due().
 */
static uint8_t plan_radio(size_t i, const struct zmesh_radio_cfg_ir *c, struct radio_plan *p,
			  uint8_t *wait)
{
	static const char *const gens[4] = { "HT", "VHT", "HE", "EHT" };
	const struct zwrt_radio_cfg *r = &g_radios[i];
	const struct zwrt_live *l = &g_live[i];
	const bool known = l->chans && l->modes;
	uint8_t set = c ? c->set : 0U, err = ZMESH_RCFG_OK, gen = ZMESH_GEN_NONE, ch;
	bool uplink = radio_has_uplink(i);
	uint16_t width = 0U;
	char val[16];
	unsigned int o;
	int w;

	memset(p, 0, sizeof(*p));
	*wait = 0U;
	if ((set || r->orig[0][0] || r->orig[1][0] || r->orig[2][0] || r->orig[3][0]) &&
	    subband_open(i)) {
		*wait = RW_SUBBAND;
		return ZMESH_RCFG_WAIT;
	}
	for (o = 0U; o < OPT_MAX; ++o) {
		if (!r->orig[o][0])
			continue;
		p->act[o] = (r->wrote[o][0] &&
			     strcmp(r->wrote[o], r->opt[o][0] ? r->opt[o] : UCI_UNSET) != 0) ?
			    RP_FORGET : RP_RESTORE;
	}

	if (set & ZMESH_SET_HTMODE) {
		p->act[OPT_HTMODE] = RP_KEEP;
		w = width_idx(c->width);
		if (c->gen > ZMESH_GEN_EHT || w < 0) {
			err = ZMESH_RCFG_ERR_MODE;
		} else if (!known) {
			*wait = RW_TABLES;
		} else if ((l->modes & ZMESH_MODE_BIT(c->gen, (unsigned int)w)) == 0U) {
			err = ZMESH_RCFG_ERR_MODE;
		} else {
			(void)snprintf(val, sizeof(val), "%s%u", gens[c->gen], (unsigned)c->width);
			plan_set(p, OPT_HTMODE, val);
		}
	}
	if (set & ZMESH_SET_CHANNEL) {
		p->act[OPT_CHANNEL] = RP_KEEP;
		if (c->channel != 0U && zmesh_chan_bit(r->band, c->channel) < 0) {
			err = ZMESH_RCFG_ERR_CHANNEL;
		} else if (c->channel != 0U && !known) {
			*wait = RW_TABLES;
		} else if (c->channel != 0U && !chan_width_ok(l, r->band, c->channel, 20U)) {
			err = ZMESH_RCFG_ERR_CHANNEL;
		} else {
			(void)snprintf(val, sizeof(val), "%u", (unsigned)c->channel);
			plan_set(p, OPT_CHANNEL, c->channel ? val : "auto");
		}
	}
	if (*wait) /* for both, they belong together */
		p->act[OPT_CHANNEL] = p->act[OPT_HTMODE] = RP_KEEP;
	/* Both together, one of them may be the unit's own */
	ch = (p->act[OPT_CHANNEL] == RP_SET) ? c->channel :
	     (uint8_t)strtoul((p->act[OPT_CHANNEL] == RP_RESTORE) ? r->orig[OPT_CHANNEL] :
			      r->opt[OPT_CHANNEL], NULL, 10);
	(void)parse_htmode((p->act[OPT_HTMODE] == RP_SET) ? p->val[OPT_HTMODE] :
			   (p->act[OPT_HTMODE] == RP_RESTORE) ? r->orig[OPT_HTMODE] :
			   r->opt[OPT_HTMODE], &gen, &width);
	if (ch != 0U && width != 0U &&
	    (p->act[OPT_CHANNEL] == RP_SET || p->act[OPT_HTMODE] == RP_SET) &&
	    !chan_width_ok(l, r->band, ch, width)) {
		err = (p->act[OPT_HTMODE] == RP_SET) ? ZMESH_RCFG_ERR_MODE : ZMESH_RCFG_ERR_CHANNEL;
		p->act[OPT_CHANNEL] = p->act[OPT_HTMODE] = RP_KEEP;
		ch = r->channel;
	}
	if (uplink)
		ch = r->channel; /* stays, see below */

	if (set & ZMESH_SET_TXPOWER) {
		p->act[OPT_TXPOWER] = RP_KEEP;
		if (c->txpower_dbm < 1 || c->txpower_dbm > 36) {
			err = err ? err : ZMESH_RCFG_ERR_WRITE;
		} else {
			(void)snprintf(val, sizeof(val), "%d", (int)c->txpower_dbm);
			plan_set(p, OPT_TXPOWER, val);
		}
	} else if (set & ZMESH_SET_POWER_LEVEL) {
		int max = power_limit(l, r->band, ch, false);

		p->act[OPT_TXPOWER] = RP_KEEP;
		if (c->power_level == 1U) {
			plan_set(p, OPT_TXPOWER, "");
		} else if (!l->chans) {
			*wait = RW_TABLES;
		} else if (max <= 0 || (c->power_level != 2U && c->power_level != 3U)) {
			/* The limit of the channel is not known: 6 dB less than what? */
			err = err ? err : ZMESH_RCFG_ERR_WRITE;
		} else {
			max -= (c->power_level == 2U) ? 6 : 12;
			(void)snprintf(val, sizeof(val), "%d", max < 1 ? 1 : max);
			plan_set(p, OPT_TXPOWER, val);
		}
	}
	if (set & ZMESH_SET_DISABLED)
		plan_set(p, OPT_DISABLED, c->disabled ? "1" : "0");

	/* No option is written twice, and none that is not there needs a "0" */
	for (o = 0U; o < OPT_MAX; ++o) {
		if (p->act[o] == RP_SET &&
		    (strcmp(p->val[o], r->opt[o]) == 0 ||
		     (o == OPT_DISABLED && p->val[o][0] == '0' && !r->disabled) ||
		     (o == OPT_CHANNEL && r->channel == 0U && strcmp(p->val[o], "auto") == 0)))
			p->act[o] = RP_KEEP;
	}
	/* Moving or stopping this radio, or less power, would cut the unit off */
	if (uplink) {
		int max = power_limit(l, r->band, ch, true);

		for (o = 0U; o < OPT_MAX; ++o) {
			if (p->act[o] == RP_KEEP || p->act[o] == RP_FORGET)
				continue;
			if (o == OPT_TXPOWER &&
			    power_of((p->act[o] == RP_SET) ? p->val[o] : r->orig[o], max) >=
			    power_of(r->opt[o], max))
				continue;
			p->act[o] = RP_KEEP;
			err = ZMESH_RCFG_ERR_BACKHAUL;
		}
	}
	return (err == ZMESH_RCFG_OK && *wait) ? ZMESH_RCFG_WAIT : err;
}

/* Plan for all radios; returns how many get another setting */
static size_t plan_radios(const struct zmesh_radio_cfg_set *rs, size_t n_rad, bool *write)
{
	size_t i, changed = 0U;
	unsigned int k, o;

	*write = false;
	memset(g_plan, 0, sizeof(g_plan));
	if (!rs->present)
		return 0U;
	for (i = 0U; i < n_rad; ++i) {
		const struct zmesh_radio_cfg_ir *c = NULL;
		bool diff = false;

		for (k = 0U; k < rs->count && k < ZMESH_MAX_RADIO_CFG; ++k) {
			if (rs->r[k].band == g_radios[i].band &&
			    rs->r[k].subband == radio_subband(i))
				c = &rs->r[k];
		}
		g_live[i].cfg_err = plan_radio(i, c, &g_plan[i], &g_live[i].cfg_wait);
		g_live[i].cfg_sub = radio_subband(i);
		g_live[i].cfg_planned = true;
		if (g_live[i].cfg_wait)
			g_due.caps = 0ULL;
		for (o = 0U; o < OPT_MAX; ++o) {
			if (g_plan[i].act[o] != RP_KEEP)
				*write = true;
			diff = diff || g_plan[i].act[o] == RP_SET || g_plan[i].act[o] == RP_RESTORE;
		}
		changed += diff ? 1U : 0U;
	}
	return changed;
}

/*
 * Would another plan of the same settings give more than the last one: what a
 * radio waited for is there, it is new, or the 5 GHz radios have swapped. No
 * loop, each plan sets all of this anew.
 */
static bool zwrt_radio_cfg_due(void)
{
	size_t i;

	for (i = 0U; i < ZMESH_MAX_RADIOS && g_radios[i].uci_name[0]; ++i) {
		const struct zwrt_live *l = &g_live[i];

		if (strcmp(l->uci_name, g_radios[i].uci_name) != 0)
			continue;
		if (!l->cfg_planned || l->cfg_sub != radio_subband(i) ||
		    ((l->cfg_wait & RW_TABLES) && l->chans && l->modes) ||
		    ((l->cfg_wait & RW_SUBBAND) && !subband_open(i)))
			return true;
	}
	return false;
}

static void uci_dev_opt(const char *dev, const char *prefix, const char *opt, const char *val)
{
	char key[80];

	(void)snprintf(key, sizeof(key), "wireless.%.23s.%s%s", dev, prefix, opt);
	if (val && val[0])
		uci_set_kv(key, val);
	else
		uci_del_k(key);
}

/* zmesh_orig_<opt>: the value before us, zmesh_set_<opt>: what we wrote */
static void write_radio_plan(size_t n_rad)
{
	unsigned int o;
	size_t i;

	for (i = 0U; i < n_rad; ++i) {
		const struct zwrt_radio_cfg *r = &g_radios[i];
		const struct radio_plan *p = &g_plan[i];

		for (o = 0U; o < OPT_MAX; ++o) {
			const char *name = g_opt_names[o];

			if (p->act[o] == RP_KEEP)
				continue;
			if (p->act[o] == RP_SET) {
				if (!r->orig[o][0])
					uci_dev_opt(r->uci_name, "zmesh_orig_", name,
						    r->opt[o][0] ? r->opt[o] : UCI_UNSET);
				uci_dev_opt(r->uci_name, "", name, p->val[o]);
				uci_dev_opt(r->uci_name, "zmesh_set_", name,
					    p->val[o][0] ? p->val[o] : UCI_UNSET);
				continue;
			}
			if (p->act[o] == RP_RESTORE)
				uci_dev_opt(r->uci_name, "", name,
					    strcmp(r->orig[o], UCI_UNSET) ? r->orig[o] : "");
			uci_dev_opt(r->uci_name, "zmesh_orig_", name, NULL);
			uci_dev_opt(r->uci_name, "zmesh_set_", name, NULL);
		}
	}
}

/* "\toption <name> '<val>'" as uci writes it */
static size_t put_sandbox_opt(size_t off, const char *name, const char *val)
{
	char q[272];
	size_t n = 0U;

	for (; *val && n + 5U < sizeof(q); ++val) {
		if (*val == '\'') {
			memcpy(q + n, "'\\''", 4U);
			n += 4U;
		} else {
			q[n++] = *val;
		}
	}
	q[n] = '\0';
	return off + (size_t)snprintf(g_out_buf + off, sizeof(g_out_buf) - off,
				      "\toption %s '%s'\n", name, q);
}

/* zmesh_acl on an AP whose MAC filter is the controller's: which list, "" for none */
static void acl_mark(const struct zmesh_wsc_acl *acl, char out[20])
{
	uint32_t h = 2166136261U;
	size_t i;

	out[0] = '\0';
	if (acl->policy == ZMESH_WSC_ACL_OFF || acl->count == 0U)
		return;
	for (i = 0U; i < (size_t)acl->count * 6U; ++i)
		h = (h ^ acl->macs[i / 6U][i % 6U]) * 16777619U;
	(void)snprintf(out, 20U, "%u-%u-%08lx", (unsigned)acl->policy,
		       (unsigned)acl->count, (unsigned long)h);
}

static void uci_rename_opt(const char *sec, const char *from, const char *to)
{
	char expr[96];
	char *av[5] = { "uci", "-q", "rename", expr, NULL };

	(void)snprintf(expr, sizeof(expr), "wireless.%.31s.%s=%s", sec, from, to);
	(void)run_exec_sync(av); /* not there: fine */
}

/* The MAC list on one AP; the user's own filter is kept as zmesh_acl_* */
static void write_acl(const char *sec, bool marked, const struct zmesh_wsc_acl *acl)
{
	char mode_k[64], list_k[64], mark_k[64], mark[20], mac[18];
	uint8_t i;

	(void)snprintf(mode_k, sizeof(mode_k), "wireless.%.31s.macfilter", sec);
	(void)snprintf(list_k, sizeof(list_k), "wireless.%.31s.maclist", sec);
	(void)snprintf(mark_k, sizeof(mark_k), "wireless.%.31s.zmesh_acl", sec);
	acl_mark(acl, mark);
	if (marked) {
		uci_del_k(mode_k);
		uci_del_k(list_k);
	} else {
		uci_rename_opt(sec, "macfilter", "zmesh_acl_macfilter");
		uci_rename_opt(sec, "maclist", "zmesh_acl_maclist");
	}
	if (!mark[0]) {
		uci_del_k(mark_k);
		uci_rename_opt(sec, "zmesh_acl_macfilter", "macfilter");
		uci_rename_opt(sec, "zmesh_acl_maclist", "maclist");
		return;
	}
	uci_set_kv(mode_k, acl->policy == ZMESH_WSC_ACL_ALLOW ? "allow" : "deny");
	for (i = 0U; i < acl->count; ++i) {
		zmesh_format_mac(acl->macs[i], mac);
		uci_add_list_kv(list_k, mac);
	}
	uci_set_kv(mark_k, mark);
}

static size_t emit_sandbox_roam_opts(char *buf, size_t cap, size_t off,
				     const struct zmesh_intent_ir *intent,
				     const char *enc)
{
	uint16_t mdid = intent->mdid ? intent->mdid : 0x5A4DU;
	bool can_ft = intent->roam_11r && strcmp(enc, "none") != 0 &&
		      strlen(intent->passphrase) >= 8U;
	bool is_sae = (strcmp(enc, "sae") == 0 || strcmp(enc, "sae-mixed") == 0);

	off += (size_t)snprintf(buf + off, cap - off,
				"\toption ieee80211k '%u'\n\toption bss_transition '%u'\n",
				intent->roam_11k ? 1U : 0U,
				intent->roam_11v ? 1U : 0U);
	if (can_ft) {
		off += (size_t)snprintf(buf + off, cap - off,
					"\toption ieee80211r '1'\n"
					"\toption mobility_domain '%04x'\n"
					"\toption ft_over_ds '0'\n",
					(unsigned)mdid);
		if (is_sae) {
			char kh[33];
			if (zmesh_derive_ft_kh_key(intent->passphrase, mdid,
						   intent->ssid, kh)) {
				off += (size_t)snprintf(buf + off, cap - off,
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
		off += (size_t)snprintf(buf + off, cap - off,
					"\toption ieee80211r '0'\n");
	}
	return off;
}

static __attribute__((noinline)) bool rewrite_sandbox_wireless(
	const struct zmesh_intent_ir *intent,
	size_t n_rad, const char *enc)
{
	char path[256];
	FILE *fp;
	char line[256];
	size_t out_off = 0U;
	bool in_target_iface = false;
	bool wrote_ssid = false, wrote_enc = false, wrote_key = false;
	char cur_sec[32] = "";
	size_t i;

	build_path(path, sizeof(path), "/etc/config/wireless");
	fp = fopen(path, "r");
	if (!fp)
		return false;

	g_out_buf[0] = '\0';
	while (fgets(line, sizeof(line), fp)) {
		char *p = line;
		char tok1[32], tok2[32], rest[160];

		while (*p == ' ' || *p == '\t')
			p++;
		tok1[0] = tok2[0] = rest[0] = '\0';
		if (sscanf(p, "%31s %31s %159[^\n]", tok1, tok2, rest) >= 2 &&
		    strcmp(tok1, "config") == 0) {
			if (in_target_iface) {
				if (!wrote_ssid)
					out_off = put_sandbox_opt(out_off, "ssid", intent->ssid);
				if (!wrote_enc)
					out_off = put_sandbox_opt(out_off, "encryption", enc);
				if (!wrote_key && strcmp(enc, "none") != 0 && intent->passphrase[0])
					out_off = put_sandbox_opt(out_off, "key", intent->passphrase);
				out_off = emit_sandbox_roam_opts(g_out_buf, sizeof(g_out_buf),
								 out_off, intent, enc);
			}
			in_target_iface = false;
			wrote_ssid = wrote_enc = wrote_key = false;
			cur_sec[0] = '\0';
			strip_quotes(tok2);
			strip_quotes(rest);
			if (strcmp(tok2, "wifi-iface") == 0) {
				(void)snprintf(cur_sec, sizeof(cur_sec), "%.31s", rest);
				for (i = 0U; i < g_n_ifaces; ++i) {
					if (g_ifaces[i].primary &&
					    strcmp(g_ifaces[i].uci_name, cur_sec) == 0 &&
					    radio_matches_band_mask(g_ifaces[i].device, n_rad,
								    intent->band_mask)) {
						in_target_iface = true;
						break;
					}
				}
			}
			out_off += (size_t)snprintf(g_out_buf + out_off,
						    sizeof(g_out_buf) - out_off, "%s", line);
			continue;
		}
		if (in_target_iface && (strcmp(tok1, "option") == 0 || strcmp(tok1, "list") == 0)) {
			strip_quotes(tok2);
			if (strcmp(tok2, "ieee80211k") == 0 ||
			    strcmp(tok2, "bss_transition") == 0 ||
			    strcmp(tok2, "ieee80211r") == 0 ||
			    strcmp(tok2, "mobility_domain") == 0 ||
			    strcmp(tok2, "ft_over_ds") == 0 ||
			    strcmp(tok2, "ft_psk_generate_local") == 0 ||
			    strcmp(tok2, "r0kh") == 0 ||
			    strcmp(tok2, "r1kh") == 0) {
				continue;
			}
		}
		if (in_target_iface && strcmp(tok1, "option") == 0) {
			strip_quotes(tok2);
			if (strcmp(tok2, "ssid") == 0) {
				out_off = put_sandbox_opt(out_off, "ssid", intent->ssid);
				wrote_ssid = true;
				continue;
			}
			if (strcmp(tok2, "encryption") == 0) {
				out_off = put_sandbox_opt(out_off, "encryption", enc);
				wrote_enc = true;
				continue;
			}
			if (strcmp(tok2, "key") == 0) {
				if (strcmp(enc, "none") != 0 && intent->passphrase[0])
					out_off = put_sandbox_opt(out_off, "key", intent->passphrase);
				wrote_key = true;
				continue;
			}
			if (strcmp(tok2, "disabled") == 0) {
				out_off += (size_t)snprintf(g_out_buf + out_off,
							    sizeof(g_out_buf) - out_off,
							    "\toption disabled '0'\n");
				continue;
			}
		}
		if (out_off + strlen(line) + 1U < sizeof(g_out_buf))
			out_off += (size_t)snprintf(g_out_buf + out_off,
						    sizeof(g_out_buf) - out_off, "%s", line);
	}
	if (in_target_iface) {
		if (!wrote_ssid)
			out_off = put_sandbox_opt(out_off, "ssid", intent->ssid);
		if (!wrote_enc)
			out_off = put_sandbox_opt(out_off, "encryption", enc);
		if (!wrote_key && strcmp(enc, "none") != 0 && intent->passphrase[0])
			out_off = put_sandbox_opt(out_off, "key", intent->passphrase);
		out_off = emit_sandbox_roam_opts(g_out_buf, sizeof(g_out_buf),
						 out_off, intent, enc);
	}
	fclose(fp);

	fp = fopen(path, "wb");
	if (!fp)
		return false;
	(void)fwrite(g_out_buf, 1U, out_off, fp);
	return fclose(fp) == 0;
}

/*
 * @token is what this transaction wrote into its pending file. Numbers start
 * again with the agent, so the name alone could be a newer one's.
 */
static __attribute__((noinline)) void spawn_2pc_deadman(uint32_t tx_id, uint16_t timeout_sec,
							const char *token)
{
	char pend_path[160], bak_path[160], net_bak_path[160];
	char dst_path[256], net_dst_path[256], now_tok[64];
	pid_t pid;

	if (g_dry_run || timeout_sec == 0U)
		return;
	(void)snprintf(pend_path, sizeof(pend_path), "%.95s/zwrt-tx-pending.%u",
		       g_work_dir, (unsigned)tx_id);
	(void)snprintf(bak_path, sizeof(bak_path), "%.95s/zwrt-wireless.bak.%u",
		       g_work_dir, (unsigned)tx_id);
	(void)snprintf(net_bak_path, sizeof(net_bak_path), "%.95s/zwrt-network.bak.%u",
		       g_work_dir, (unsigned)tx_id);
	build_path(dst_path, sizeof(dst_path), "/etc/config/wireless");
	build_path(net_dst_path, sizeof(net_dst_path), "/etc/config/network");

	pid = fork();
	if (pid < 0)
		return;
	if (pid == 0) {
		int devnull;
		pid_t grand;

		(void)setsid();
		grand = fork();
		if (grand < 0)
			_exit(127);
		if (grand > 0)
			_exit(0);

		/* FG-ZRM-47: Close inherited stdio pipes so 45s/60s timer never hangs parent pipes */
		devnull = open("/dev/null", O_RDWR);
		if (devnull >= 0) {
			(void)dup2(devnull, STDIN_FILENO);
			(void)dup2(devnull, STDOUT_FILENO);
			(void)dup2(devnull, STDERR_FILENO);
			if (devnull > 2)
				(void)close(devnull);
		}
		(void)sleep(timeout_sec);
		if (read_small_file(pend_path, now_tok, sizeof(now_tok)) &&
		    strcmp(now_tok, token) == 0) {
			int had_wifi = restore_tx_file(bak_path, dst_path);
			int had_net  = restore_tx_file(net_bak_path, net_dst_path);
			if (had_wifi >= 0 && had_net >= 0)
				(void)unlink(pend_path);
			if (g_root_prefix[0] == '\0') {
				if (had_net > 0) {
					pid_t np = fork();
					if (np == 0) {
						char *nav[3] = { ZWRT_NETWORK_CMD, "reload", NULL };
						execvp(nav[0], nav);
						_exit(127);
					}
					if (np > 0)
						(void)waitpid(np, NULL, 0);
				}
				if (had_wifi > 0) {
					char *av[3] = { ZWRT_WIFI_CMD, "reload", NULL };
					execvp(av[0], av);
				}
			}
		}
		_exit(0);
	}
	{
		int status = 0;
		while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
			;
	}
}

static zmesh_err_t zwrt_apply_intent(const struct zmesh_intent_ir *intent,
				     char *log_buf, size_t log_sz)
{
	static uint32_t tok_seq;
	size_t n_rad = 0U, n_if = 0U, i, matched = 0U, changed = 0U, radios;
	const char *enc;
	char acl[20];
	char src_path[256], bak_path[160], pend_path[160];
	char token[64];
	bool radio_write, acl_target = false;
	bool checked_defaults = false, allow_defaults = false;
	size_t acl_changed = 0U;
	uint16_t dm_sec;

	if (!intent || !intent->ssid[0])
		return ZMESH_ERR_INVAL;
	if (!is_safe_uci_val(intent->ssid) || !is_safe_uci_val(intent->passphrase))
		return ZMESH_ERR_INVAL;

	parse_wireless_uci(&n_rad, &n_if);
	enc = akm_to_uci_enc(intent);
	acl_mark(&intent->acl, acl);

	{
		uint16_t want_mdid = intent->mdid ? intent->mdid : 0x5A4DU;
		char want_md_s[8], want_r0[64] = "";
		bool want_ft = intent->roam_11r && strcmp(enc, "none") != 0 &&
			       strlen(intent->passphrase) >= 8U;
		bool want_sae = (strcmp(enc, "sae") == 0 || strcmp(enc, "sae-mixed") == 0);
		(void)snprintf(want_md_s, sizeof(want_md_s), "%04x", (unsigned)want_mdid);
		if (want_ft && want_sae) {
			char kh[33];
			if (zmesh_derive_ft_kh_key(intent->passphrase, want_mdid, intent->ssid, kh))
				(void)snprintf(want_r0, sizeof(want_r0), "ff:ff:ff:ff:ff:ff,*,%s", kh);
		}
		for (i = 0U; i < n_if; ++i) {
			struct zwrt_iface_cfg *vi = &g_ifaces[i];
			if (!is_lan_ap(vi))
				continue;
			if (!radio_matches_band_mask(vi->device, n_rad, intent->band_mask))
				continue;
			if (vi->pending_default) {
				/* Inspect onboarding state only when a write needs this fallback. */
				if (!checked_defaults) {
					struct zmesh_onboard_verdict verdict;
					const size_t prefix = strlen(g_root_prefix);
					const char *work = g_work_dir;

					if (prefix && !strncmp(work, g_root_prefix, prefix) && work[prefix] == '/')
						work += prefix;
					zmesh_onboard_evaluate(g_root_prefix, work, g_bridge, false,
							       zmesh_mono_ms(), &verdict);
					allow_defaults = verdict.adopt_allowed;
					checked_defaults = true;
				}
				vi->primary = allow_defaults;
			}
			/* The MAC list is shared by LAN APs, including the AC's VAPs. */
			if (intent->acl.present) {
				acl_target = true;
				if (strcmp(vi->acl, acl) != 0)
					acl_changed++;
			}
			if (!vi->primary)
				continue;
			matched++;
			if (vi->disabled || strcmp(vi->ssid, intent->ssid) != 0 ||
			    strcmp(vi->encryption, enc) != 0 ||
			    (strcmp(enc, "none") != 0 && strcmp(vi->key, intent->passphrase) != 0) ||
			    vi->ieee80211r != want_ft ||
			    strcmp(vi->ieee80211k, intent->roam_11k ? "1" : "0") != 0 ||
			    strcmp(vi->bss_transition, intent->roam_11v ? "1" : "0") != 0 ||
			    (want_ft && strcasecmp(vi->mobility_domain, want_md_s) != 0) ||
			    (want_ft && want_sae && (strcmp(vi->ft_psk_gen, "0") != 0 || strcmp(vi->r0kh, want_r0) != 0)) ||
			    (!want_ft && (vi->r0kh[0] != '\0' || vi->mobility_domain[0] != '\0'))) {
				changed++;
			}
		}
	}

	if (intent->radio_cfg.present)
		live_update(n_rad);
	radios = plan_radios(&intent->radio_cfg, n_rad, &radio_write);

	if (matched == 0U && !acl_target && !radio_write) {
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "zwrt: no matching ap wifi-iface");
		return ZMESH_ERR_NOENT;
	}
	if (changed == 0U && !acl_changed && !radio_write) {
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz,
				       "zwrt: idempotent skip (ssid=%s enc=%s matched=%zu)",
				       intent->ssid, enc, matched);
		return ZMESH_OK;
	}

	(void)mkdir(g_work_dir, 0755);
	build_path(src_path, sizeof(src_path), "/etc/config/wireless");
	(void)snprintf(bak_path, sizeof(bak_path), "%.95s/zwrt-wireless.bak.%u",
		       g_work_dir, (unsigned)intent->tx_id);
	(void)snprintf(pend_path, sizeof(pend_path), "%.95s/zwrt-tx-pending.%u",
		       g_work_dir, (unsigned)intent->tx_id);

	if (!g_dry_run) {
		FILE *pf;
		(void)copy_file_raw(src_path, bak_path);
		(void)snprintf(token, sizeof(token), "tx=%u %u.%llu.%u", (unsigned)intent->tx_id,
			       (unsigned)getpid(), (unsigned long long)zmesh_mono_ms(),
			       (unsigned)++tok_seq);
		pf = fopen(pend_path, "wb");
		if (pf) {
			fprintf(pf, "%s\n", token);
			fclose(pf);
		}
	}

	if (g_root_prefix[0] != '\0' && !g_root_commands) {
		if (changed && !rewrite_sandbox_wireless(intent, n_rad, enc))
			return ZMESH_ERR_IO;
	} else if (!g_dry_run) {
		uint16_t mdid = intent->mdid ? intent->mdid : 0x5A4DU;
		bool can_ft = intent->roam_11r && strcmp(enc, "none") != 0 &&
			      strlen(intent->passphrase) >= 8U;
		bool is_sae = (strcmp(enc, "sae") == 0 || strcmp(enc, "sae-mixed") == 0);
		char md_s[8], kh[33] = "";
		(void)snprintf(md_s, sizeof(md_s), "%04x", (unsigned)mdid);
		if (can_ft && is_sae)
			(void)zmesh_derive_ft_kh_key(intent->passphrase, mdid, intent->ssid, kh);

		g_uci_failed = false;
		write_radio_plan(n_rad);
		for (i = 0U; i < n_if && (changed || acl_changed); ++i) {
			const struct zwrt_iface_cfg *vi = &g_ifaces[i];
			char key_buf[80];
			if (!is_lan_ap(vi))
				continue;
			if (!radio_matches_band_mask(vi->device, n_rad, intent->band_mask))
				continue;

			if (acl_changed && strcmp(vi->acl, acl) != 0)
				write_acl(vi->uci_name, vi->acl[0] != 0, &intent->acl);
			if (!changed || !vi->primary)
				continue;

			(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.ssid", vi->uci_name);
			uci_set_kv(key_buf, intent->ssid);
			(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.encryption", vi->uci_name);
			uci_set_kv(key_buf, enc);
			(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.key", vi->uci_name);
			if (strcmp(enc, "none") != 0 && intent->passphrase[0])
				uci_set_kv(key_buf, intent->passphrase);
			else
				uci_del_k(key_buf);
			(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.disabled", vi->uci_name);
			uci_set_kv(key_buf, "0");
			(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.ieee80211k", vi->uci_name);
			uci_set_kv(key_buf, intent->roam_11k ? "1" : "0");
			(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.bss_transition", vi->uci_name);
			uci_set_kv(key_buf, intent->roam_11v ? "1" : "0");

			(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.r0kh", vi->uci_name);
			uci_del_k(key_buf);
			(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.r1kh", vi->uci_name);
			uci_del_k(key_buf);

			if (can_ft) {
				(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.ieee80211r", vi->uci_name);
				uci_set_kv(key_buf, "1");
				(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.mobility_domain", vi->uci_name);
				uci_set_kv(key_buf, md_s);
				(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.ft_over_ds", vi->uci_name);
				uci_set_kv(key_buf, "0");
				(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.ft_psk_generate_local", vi->uci_name);
				uci_set_kv(key_buf, is_sae ? "0" : "1");
				if (is_sae && kh[0]) {
					char kh_val[80];
					(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.r0kh", vi->uci_name);
					(void)snprintf(kh_val, sizeof(kh_val), "ff:ff:ff:ff:ff:ff,*,%s", kh);
					uci_add_list_kv(key_buf, kh_val);
					(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.r1kh", vi->uci_name);
					(void)snprintf(kh_val, sizeof(kh_val), "00:00:00:00:00:00,00:00:00:00:00:00,%s", kh);
					uci_add_list_kv(key_buf, kh_val);
				}
			} else {
				/* FG-ZRM-32: Explicitly set ieee80211r='0' and purge all 11r keys when disabled */
				(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.ieee80211r", vi->uci_name);
				uci_set_kv(key_buf, "0");
				(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.mobility_domain", vi->uci_name);
				uci_del_k(key_buf);
				(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.ft_over_ds", vi->uci_name);
				uci_del_k(key_buf);
				(void)snprintf(key_buf, sizeof(key_buf), "wireless.%.31s.ft_psk_generate_local", vi->uci_name);
				uci_del_k(key_buf);
			}
		}
		{
			char *av_reload[3] = { ZWRT_WIFI_CMD, "reload", NULL };

			if (!uci_commit_wireless()) {
				(void)unlink(pend_path);
				(void)unlink(bak_path);
				for (i = 0U; i < n_rad && radio_write; ++i)
					g_live[i].cfg_err = ZMESH_RCFG_ERR_WRITE;
				if (log_buf && log_sz > 0U)
					(void)snprintf(log_buf, log_sz,
						       "zwrt: /etc/config/wireless could not be written");
				return ZMESH_ERR_IO;
			}
			/* Only markers of ours went away: nothing to reload for */
			if (changed + acl_changed + radios > 0U) {
				spawn_exec_detached(av_reload);
				live_expire();
			}
		}
	}

	dm_sec = g_deadman_override ? g_deadman_override : 45U;
	if (!g_dry_run)
		spawn_2pc_deadman(intent->tx_id, dm_sec, token);

	if (log_buf && log_sz > 0U) {
		(void)snprintf(log_buf, log_sz,
			       "zwrt: applied ssid=%s enc=%s band_mask=0x%x changed=%zu/%zu radios=%zu acl=%zu%s",
			       intent->ssid, enc, (unsigned)intent->band_mask,
			       changed, matched, radios, acl_changed, g_dry_run ? " (dry-run)" : "");
	}
	return ZMESH_OK;
}

static void zwrt_drop_tx(uint32_t tx_id)
{
	char pend_path[160], bak_path[160], net_bak_path[160];

	(void)snprintf(pend_path, sizeof(pend_path), "%.95s/zwrt-tx-pending.%u",
		       g_work_dir, (unsigned)tx_id);
	(void)snprintf(bak_path, sizeof(bak_path), "%.95s/zwrt-wireless.bak.%u",
		       g_work_dir, (unsigned)tx_id);
	(void)snprintf(net_bak_path, sizeof(net_bak_path), "%.95s/zwrt-network.bak.%u",
		       g_work_dir, (unsigned)tx_id);
	(void)unlink(pend_path);
	(void)unlink(bak_path);
	(void)unlink(net_bak_path);
}

static zmesh_err_t zwrt_confirm_2pc(uint32_t tx_id, char *log_buf, size_t log_sz)
{
	char pend_path[160];

	if (tx_id == 0U) {
		/* Whatever is still pending, from before a restart of the agent */
		DIR *d = opendir(g_work_dir);
		struct dirent *de;

		while (d && (de = readdir(d)) != NULL) {
			if (strncmp(de->d_name, "zwrt-tx-pending.", 16U) != 0 &&
			    strncmp(de->d_name, "zwrt-wireless.bak.", 18U) != 0 &&
			    strncmp(de->d_name, "zwrt-network.bak.", 17U) != 0)
				continue;
			(void)snprintf(pend_path, sizeof(pend_path), "%.95s/%.40s",
				       g_work_dir, de->d_name);
			(void)unlink(pend_path);
		}
		if (d)
			(void)closedir(d);
		return ZMESH_OK;
	}
	zwrt_drop_tx(tx_id);
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "zwrt: 2pc confirmed tx=%u", (unsigned)tx_id);
	return ZMESH_OK;
}

static zmesh_err_t zwrt_rollback(uint32_t tx_id, char *log_buf, size_t log_sz)
{
	char pend_path[160], bak_path[160], net_bak_path[160];
	char dst_path[256], net_dst_path[256];
	int ok_wifi, ok_net;

	(void)snprintf(pend_path, sizeof(pend_path), "%.95s/zwrt-tx-pending.%u",
		       g_work_dir, (unsigned)tx_id);
	(void)snprintf(bak_path, sizeof(bak_path), "%.95s/zwrt-wireless.bak.%u",
		       g_work_dir, (unsigned)tx_id);
	(void)snprintf(net_bak_path, sizeof(net_bak_path), "%.95s/zwrt-network.bak.%u",
		       g_work_dir, (unsigned)tx_id);
	build_path(dst_path, sizeof(dst_path), "/etc/config/wireless");
	build_path(net_dst_path, sizeof(net_dst_path), "/etc/config/network");

	ok_wifi = restore_tx_file(bak_path, dst_path);
	ok_net  = restore_tx_file(net_bak_path, net_dst_path);
	if (!ok_wifi && !ok_net)
		return ZMESH_ERR_NOENT;
	if (ok_net > 0) {
		char *av_net[3] = { ZWRT_NETWORK_CMD, "reload", NULL };
		spawn_exec_detached(av_net);
	}
	if (ok_wifi > 0) {
		char *av_reload[3] = { ZWRT_WIFI_CMD, "reload", NULL };
		spawn_exec_detached(av_reload);
		live_expire();
	}
	if (ok_net < 0 || ok_wifi < 0) {
		if (log_buf && log_sz)
			(void)snprintf(log_buf, log_sz, "zwrt: rollback incomplete tx=%u", (unsigned)tx_id);
		return ZMESH_ERR_IO;
	}
	(void)unlink(pend_path);
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "zwrt: rolled back tx=%u", (unsigned)tx_id);
	return ZMESH_OK;
}

/* The AP a client is on, else the first one that runs */
static const char *sta_ap(const char *ifname, const uint8_t sta_mac[6])
{
	size_t i;

	if (ifname && ifname[0])
		return ifname;
	for (i = 0U; i < g_sta_cached; ++i) {
		if (memcmp(g_sta_cache[i].mac, sta_mac, 6U) == 0)
			return g_sta_cache[i].ifname;
	}
	for (i = 0U; i < ZMESH_MAX_RADIOS; ++i) {
		if (g_live[i].n_ap > 0U)
			return g_live[i].ap[0].ifname;
	}
	return "phy0-ap0";
}

static zmesh_err_t zwrt_send_btm(const struct zmesh_roam_req_ir *req,
				 char *log_buf, size_t log_sz)
{
	char obj[48], payload[384], nbrs[160], sta_s[18], dst_s[18];
	char *av[6];
	bool is_soft;
	unsigned tmr;
	size_t npos = 0U;
	uint8_t ci, added = 0U;
	int n, rc;

	if (!req || zmesh_mac_is_zero(req->sta_mac) || req->cand_count > ZMESH_MAX_BTM_CANDS ||
	    !memchr(req->ifname, '\0', sizeof(req->ifname)))
		goto invalid;
	is_soft = ((req->steer_flags & ZMESH_STEER_F_SOFT) != 0U) &&
		  ((req->steer_flags & ZMESH_STEER_F_HARD) == 0U);
	tmr = is_soft ? 0U : (unsigned)(req->disassoc_timer ? req->disassoc_timer : 100U);
	zmesh_format_mac(req->sta_mac, sta_s);
	zmesh_format_mac(req->dst_bssid, dst_s);
	(void)snprintf(obj, sizeof(obj), "hostapd.%.15s",
		       sta_ap(req->ifname, req->sta_mac));

	nbrs[0] = '\0';
	for (ci = 0U; ci < req->cand_count; ++ci) {
		const char *hx = req->cand_nr_hex[ci];
		size_t len = strnlen(hx, sizeof(req->cand_nr_hex[ci]));

		/* A 13-byte report, optionally followed by Candidate Preference (03 01 xx). */
		if ((len != 26U && len != 32U) ||
		    strspn(hx, "0123456789abcdefABCDEF") != len ||
		    (len == 32U && memcmp(hx + 26U, "0301", 4U) != 0))
			goto invalid;
		n = snprintf(nbrs + npos, sizeof(nbrs) - npos, "%s\"%s\"", added ? "," : "", hx);
		if (n <= 0 || (size_t)n >= sizeof(nbrs) - npos)
			goto no_space;
		npos += (size_t)n;
		added++;
	}
	/* Only the primary channel is known here: as a 20 MHz BSS */
	if (added == 0U && req->dst_channel != 0U &&
	    zmesh_is_verified_unicast_bssid(req->dst_bssid)) {
		char one_hex[34];
		uint8_t ch = req->dst_channel;
		if (zmesh_build_11k_nr_body(req->dst_bssid, (ch <= 14U) ? 0U : 1U,
					    ch, 20U, true, false, true, 0xFFU,
					    NULL, 0U, one_hex, sizeof(one_hex)) != 16U)
			goto invalid;
		n = snprintf(nbrs, sizeof(nbrs), "\"%s\"", one_hex);
		if (n <= 0 || (size_t)n >= sizeof(nbrs))
			goto no_space;
		added = 1U;
	}

	if (added > 0U) {
		n = snprintf(payload, sizeof(payload),
			     "{\"addr\":\"%s\",\"neighbors\":[%s],"
			     "\"disassociation_imminent\":%s,"
			     "\"disassociation_timer\":%u,\"abridged\":true}",
			     sta_s, nbrs, is_soft ? "false" : "true", tmr);
	} else {
		n = snprintf(payload, sizeof(payload),
			     "{\"addr\":\"%s\",\"disassociation_imminent\":%s,"
			     "\"disassociation_timer\":%u,\"abridged\":true}",
			     sta_s, is_soft ? "false" : "true", tmr);
	}
	if (n <= 0 || (size_t)n >= sizeof(payload))
		goto no_space;
	av[0] = "ubus";
	av[1] = "call";
	av[2] = obj;
	av[3] = "bss_transition_request";
	av[4] = payload;
	av[5] = NULL;
	rc = run_exec_sync(av);
	if (rc != 0) {
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "zwrt: ubus BTM failed rc=%d", rc);
		return ZMESH_ERR_IO;
	}
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "zwrt: %s-btm %s -> %s ch=%u cands=%u",
			       is_soft ? "soft" : "hard", sta_s, dst_s,
			       (unsigned)req->dst_channel, (unsigned)added);
	return ZMESH_OK;

invalid:
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "zwrt: invalid BTM request");
	return ZMESH_ERR_INVAL;
no_space:
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "zwrt: BTM request too long");
	return ZMESH_ERR_NOSPC;
}

static void zwrt_flush_one_if(const char *ifn, const char *sta_s)
{
	char obj[48], payload[96], if_copy[16];
	char *av[8];

	if (!ifn || !ifn[0] || !sta_s)
		return;
	(void)snprintf(if_copy, sizeof(if_copy), "%.15s", ifn);
	(void)snprintf(obj, sizeof(obj), "hostapd.%s", if_copy);
	(void)snprintf(payload, sizeof(payload),
		       "{\"addr\":\"%s\",\"reason\":3,\"deauth\":true,\"ban_time\":0}", sta_s);
	av[0] = "ubus";
	av[1] = "call";
	av[2] = obj;
	av[3] = "del_client";
	av[4] = payload;
	av[5] = NULL;
	(void)run_exec_sync(av);

	av[0] = "bridge";
	av[1] = "fdb";
	av[2] = "del";
	av[3] = (char *)sta_s;
	av[4] = "dev";
	av[5] = if_copy;
	av[6] = "master";
	av[7] = NULL;
	(void)run_exec_sync(av);

	av[6] = "self";
	(void)run_exec_sync(av);
}

static void zwrt_flush_npu_roam(const uint8_t sta_mac[6])
{
#ifdef __linux__
	struct zwrt_npu_roam_req {
		uint8_t  sta_mac[6];
		uint16_t vid;
		uint32_t new_ifindex;
		uint32_t flags;
		uint32_t flushed_fdb;
		uint32_t flushed_flows;
	} req;
	int fd = open("/dev/nnp", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		fd = open("/dev/zx279133-ctl", O_RDWR | O_CLOEXEC);
	if (fd >= 0) {
		memset(&req, 0, sizeof(req));
		memcpy(req.sta_mac, sta_mac, 6U);
		req.flags = 0U; /* FG-ZRM-26: STRICTLY 0 — never ALL_BACKHAUL */
		(void)ioctl(fd, (unsigned long)_IOWR('N', 0x0b, struct zwrt_npu_roam_req), &req);
		(void)close(fd);
	}
#else
	(void)sta_mac;
#endif
}

static zmesh_err_t zwrt_flush_sta(const uint8_t sta_mac[6], const char *old_ifname,
				  char *log_buf, size_t log_sz)
{
	char sta_s[18];
	unsigned flushed_ifs = 0U;

	if (!sta_mac)
		return ZMESH_ERR_INVAL;
	zmesh_format_mac(sta_mac, sta_s);

	if (old_ifname && old_ifname[0]) {
		zwrt_flush_one_if(old_ifname, sta_s);
		flushed_ifs = 1U;
	} else {
		DIR *d = opendir("/var/run/hostapd");
		if (d) {
			struct dirent *de;
			while ((de = readdir(d)) != NULL) {
				if (de->d_name[0] == '.' || strcmp(de->d_name, "global") == 0)
					continue;
				zwrt_flush_one_if(de->d_name, sta_s);
				flushed_ifs++;
			}
			(void)closedir(d);
		}
		if (flushed_ifs == 0U) {
			zwrt_flush_one_if("phy0-ap0", sta_s);
			zwrt_flush_one_if("phy1-ap0", sta_s);
			flushed_ifs = 2U;
		}
	}

	zwrt_flush_npu_roam(sta_mac);
	g_due.sta = 0ULL;

	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "zwrt: flushed sta %s (%u ifs + npu)",
			       sta_s, flushed_ifs);
	return ZMESH_OK;
}

static zmesh_err_t zwrt_assoc_ctrl(const uint8_t sta_mac[6], const char *ifname,
				   bool block_sta, char *log_buf, size_t log_sz)
{
	char obj[48], payload[96], sta_s[18];
	char *av[6];

	if (!sta_mac)
		return ZMESH_ERR_INVAL;
	zmesh_format_mac(sta_mac, sta_s);
	(void)snprintf(obj, sizeof(obj), "hostapd.%.15s",
		       sta_ap(ifname, sta_mac));
	if (block_sta) {
		(void)snprintf(payload, sizeof(payload),
			       "{\"addr\":\"%s\",\"reason\":5,\"deauth\":true,\"ban_time\":15000}",
			       sta_s);
		av[0] = "ubus";
		av[1] = "call";
		av[2] = obj;
		av[3] = "del_client";
		av[4] = payload;
		av[5] = NULL;
		(void)run_exec_sync(av);
	}
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "zwrt: assoc_ctrl %s block=%d",
			       sta_s, block_sta ? 1 : 0);
	return ZMESH_OK;
}

static zmesh_backhaul_tier_t zwrt_detect_backhaul(const uint8_t ctrl_mac[6],
						  char *uplink_if, size_t if_sz)
{
	char path[256], pbuf[32];
	FILE *fp;
	uint16_t found_port = 0U;
	struct {
		uint8_t  mac_addr[6];
		uint8_t  port_no;
		uint8_t  is_local;
		uint32_t ageing_timer_value;
		uint8_t  port_hi;
		uint8_t  pad0;
		uint16_t unused;
	} fdb[16];
	size_t n, i;
	DIR *dir;
	struct dirent *de;

	if (uplink_if && if_sz > 0U)
		uplink_if[0] = '\0';
	if (!ctrl_mac)
		return ZMESH_LINK_WIRED;

	(void)snprintf(path, sizeof(path), "%.95s/sys/class/net/%.15s/brforward",
		       g_root_prefix, g_bridge);
	fp = fopen(path, "rb");
	if (fp) {
		while ((n = fread(fdb, sizeof(fdb[0]), 16U, fp)) > 0U) {
			for (i = 0U; i < n; ++i) {
				if (fdb[i].is_local)
					continue;
				if (memcmp(fdb[i].mac_addr, ctrl_mac, 6U) == 0) {
					found_port = (uint16_t)((uint16_t)fdb[i].port_no |
								((uint16_t)fdb[i].port_hi << 8));
					break;
				}
			}
			if (found_port != 0U)
				break;
		}
		fclose(fp);
	}

	if (found_port != 0U) {
		(void)snprintf(path, sizeof(path), "%.95s/sys/class/net/%.15s/brif",
			       g_root_prefix, g_bridge);
		dir = opendir(path);
		if (dir) {
			while ((de = readdir(dir)) != NULL) {
				if (de->d_name[0] == '.')
					continue;
				(void)snprintf(path, sizeof(path),
					       "%.95s/sys/class/net/%.15s/brif/%.32s/port_no",
					       g_root_prefix, g_bridge, de->d_name);
				if (read_small_file(path, pbuf, sizeof(pbuf)) &&
				    (uint16_t)strtoul(pbuf, NULL, 0) == found_port) {
					zmesh_backhaul_tier_t tier =
						strncmp(de->d_name, "mesh", 4U) == 0 ?
						ZMESH_LINK_80211S :
						(strstr(de->d_name, "-sta") != NULL ||
						 strncmp(de->d_name, "sta", 3U) == 0) ?
						ZMESH_LINK_WIFI_4ADDR : ZMESH_LINK_WIRED;
					if (uplink_if && if_sz > 0U)
						(void)snprintf(uplink_if, if_sz, "%.15s",
							       de->d_name);
					(void)snprintf(g_uplink_if, sizeof(g_uplink_if), "%.15s",
						       de->d_name);
					closedir(dir);
					return tier;
				}
			}
			closedir(dir);
		}
	}

	/* Fallback: if `pon` is already bridged into br-lan, report optical wired backhaul */
	(void)snprintf(path, sizeof(path), "%.95s/sys/class/net/%.15s/brif/pon",
		       g_root_prefix, g_bridge);
	if (access(path, F_OK) == 0) {
		if (uplink_if && if_sz > 0U)
			(void)snprintf(uplink_if, if_sz, "pon");
		return ZMESH_LINK_WIRED;
	}
	return ZMESH_LINK_WIRED;
}

static bool read_sysfs_line(const char *path, char *out, size_t out_sz)
{
	FILE *fp;
	size_t n;

	if (!path || !out || out_sz == 0U)
		return false;
	out[0] = '\0';
	fp = fopen(path, "r");
	if (!fp)
		return false;
	if (!fgets(out, (int)out_sz, fp)) {
		fclose(fp);
		return false;
	}
	fclose(fp);
	n = strlen(out);
	while (n > 0U && (out[n - 1U] == '\n' || out[n - 1U] == '\r' || out[n - 1U] == ' '))
		out[--n] = '\0';
	return out[0] != '\0';
}

static bool is_physical_lan_port_name(const char *name)
{
	if (!name || !name[0])
		return false;
	if (strncmp(name, "lan", 3U) == 0 && name[3] >= '0' && name[3] <= '9')
		return true;
	if (strcmp(name, "wan") == 0 ||
	    (strncmp(name, "wan", 3U) == 0 && name[3] >= '0' && name[3] <= '9'))
		return true;
	return false;
}

static int cmp_port_name(const void *a, const void *b)
{
	const struct zmesh_port_ir *pa = (const struct zmesh_port_ir *)a;
	const struct zmesh_port_ir *pb = (const struct zmesh_port_ir *)b;
	return strcmp(pa->ifname, pb->ifname);
}

static __attribute__((noinline)) zmesh_err_t zwrt_probe_ports(struct zmesh_port_ir *ports,
							      size_t max_ports,
							      size_t *count_out)
{
	char netdir[160], path[192], buf[32];
	DIR *dir;
	struct dirent *de;
	size_t n = 0U, eth_start = 0U, i;
	bool has_pon_uplink = false;

	if (!ports || !count_out || max_ports == 0U)
		return ZMESH_ERR_INVAL;
	*count_out = 0U;

	/* 1. Check optical FTTR uplink (`pon` bridged into br-lan or carrier=1) */
	(void)snprintf(path, sizeof(path), "%.95s/sys/class/net/%.15s/brif/pon",
		       g_root_prefix, g_bridge);
	if (access(path, F_OK) == 0) {
		has_pon_uplink = true;
	} else {
		(void)snprintf(path, sizeof(path), "%.95s/sys/class/net/pon/carrier",
			       g_root_prefix);
		if (read_sysfs_line(path, buf, sizeof(buf)) && buf[0] == '1')
			has_pon_uplink = true;
	}
	if (has_pon_uplink && n < max_ports) {
		struct zmesh_port_ir *p = &ports[n++];
		bool up = false;

		memset(p, 0, sizeof(*p));
		(void)snprintf(path, sizeof(path), "%.95s/sys/class/net/pon/carrier",
			       g_root_prefix);
		if (read_sysfs_line(path, buf, sizeof(buf)) && buf[0] == '1')
			up = true;
		p->slot = 0U;
		(void)snprintf(p->ifname, sizeof(p->ifname), "fttr0");
		(void)snprintf(p->label, sizeof(p->label), "FTTR0");
		p->up = up;
		/* Unless the controller was found behind another port */
		p->is_uplink = !g_uplink_if[0] || strcmp(g_uplink_if, "pon") == 0;
		(void)snprintf(p->role, sizeof(p->role), "%s", p->is_uplink ? "uplink" : "lan");
		p->speed_mbps = up ? 2500U : 0U;
		p->max_speed_mbps = 2500U;
		(void)snprintf(p->duplex, sizeof(p->duplex), "full");
		eth_start = n;
	}

	/* 2. Enumerate real physical Ethernet LAN/WAN ports from /sys/class/net */
	(void)snprintf(netdir, sizeof(netdir), "%.95s/sys/class/net", g_root_prefix);
	dir = opendir(netdir);
	if (dir) {
		while ((de = readdir(dir)) != NULL && n < max_ports) {
			struct zmesh_port_ir *p;
			int spd = 0;
			size_t j;

			if (!is_physical_lan_port_name(de->d_name))
				continue;
			p = &ports[n++];
			memset(p, 0, sizeof(*p));
			(void)snprintf(p->ifname, sizeof(p->ifname), "%.15s", de->d_name);
			for (j = 0U; p->ifname[j] && j + 1U < sizeof(p->label); ++j) {
				char c = p->ifname[j];
				p->label[j] = (c >= 'a' && c <= 'z') ? (char)(c - 32) : c;
			}
			/* A WAN port in the LAN bridge is a LAN port */
			(void)snprintf(path, sizeof(path), "%.95s/sys/class/net/%.15s/brif/%.15s",
				       g_root_prefix, g_bridge, p->ifname);
			p->is_uplink = strcmp(g_uplink_if, p->ifname) == 0;
			(void)snprintf(p->role, sizeof(p->role), "%s",
				       p->is_uplink ? "uplink" :
				       (strncmp(p->ifname, "wan", 3U) == 0 &&
					access(path, F_OK) != 0) ? "wan" : "lan");

			(void)snprintf(path, sizeof(path), "%.95s/sys/class/net/%.15s/carrier",
				       g_root_prefix, p->ifname);
			if (read_sysfs_line(path, buf, sizeof(buf)) && buf[0] == '1')
				p->up = true;

			if (p->up) {
				(void)snprintf(path, sizeof(path), "%.95s/sys/class/net/%.15s/speed",
					       g_root_prefix, p->ifname);
				if (read_sysfs_line(path, buf, sizeof(buf))) {
					spd = atoi(buf);
					if (spd > 0)
						p->speed_mbps = (uint32_t)spd;
				}
				(void)snprintf(path, sizeof(path), "%.95s/sys/class/net/%.15s/duplex",
					       g_root_prefix, p->ifname);
				if (read_sysfs_line(path, buf, sizeof(buf))) {
					if (strncmp(buf, "full", 4U) == 0)
						(void)snprintf(p->duplex, sizeof(p->duplex), "full");
					else if (strncmp(buf, "half", 4U) == 0)
						(void)snprintf(p->duplex, sizeof(p->duplex), "half");
				}
			}
			p->max_speed_mbps = (p->speed_mbps > 1000U) ? p->speed_mbps : 1000U;
		}
		closedir(dir);
	}

	if (n > eth_start + 1U)
		qsort(&ports[eth_start], n - eth_start, sizeof(ports[0]), cmp_port_name);
	for (i = eth_start; i < n; ++i)
		ports[i].slot = (uint8_t)(i - eth_start + 1U);

	*count_out = n;
	return ZMESH_OK;
}

static char g_zwrt_nr_json[2048];
static struct zmesh_radio_ir g_zwrt_nr_radios[ZMESH_MAX_RADIOS];

static bool push_neighbors(const char *ifname, const uint8_t bssid[6], const char *ssid,
			   const struct zmesh_nr_entry_ir *entries, size_t count)
{
	char obj[48];
	char *av[6] = { "ubus", "call", obj, "rrm_nr_set", g_zwrt_nr_json, NULL };
	size_t pos, added = 0U, i;
	int n;

	pos = (size_t)snprintf(g_zwrt_nr_json, sizeof(g_zwrt_nr_json), "{\"list\":[");
	for (i = 0U; i < count && i < ZMESH_MAX_NR_ENTRIES; ++i) {
		const struct zmesh_nr_entry_ir *e = &entries[i];
		char bmac[18], essid[136];

		if (!e->nr_hex26[0] || !e->ssid[0])
			continue;
		if (!zmesh_mac_is_zero(bssid) && memcmp(bssid, e->bssid, 6U) == 0)
			continue;
		/* FG-ZRM-31: strict exact SSID match when local VAP SSID is known */
		if (ssid[0] && strcmp(ssid, e->ssid) != 0)
			continue;

		zmesh_format_mac(e->bssid, bmac);
		zmesh_json_escape(essid, sizeof(essid), e->ssid);
		n = snprintf(g_zwrt_nr_json + pos, sizeof(g_zwrt_nr_json) - pos,
			     "%s[\"%s\",\"%s\",\"%s\"]",
			     (added > 0U) ? "," : "", bmac, essid, e->nr_hex26);
		if (n <= 0 || pos + (size_t)n + 4U >= sizeof(g_zwrt_nr_json))
			break;
		pos += (size_t)n;
		added++;
	}
	(void)snprintf(g_zwrt_nr_json + pos, sizeof(g_zwrt_nr_json) - pos, "]}");
	(void)snprintf(obj, sizeof(obj), "hostapd.%.15s", ifname);
	return run_exec_sync(av) == 0;
}

static zmesh_err_t zwrt_sync_neighbors(const struct zmesh_nr_entry_ir *entries,
				       size_t count, char *log_buf, size_t log_sz)
{
	size_t rcnt = 0U, r, pushed_vaps = 0U, failed = 0U;
	uint8_t k;

	if (count > 0U && !entries)
		return ZMESH_ERR_INVAL;
	if (zwrt_probe_radios(g_zwrt_nr_radios, ZMESH_MAX_RADIOS, &rcnt,
			      NULL, 0U, NULL, 0U) != ZMESH_OK)
		return ZMESH_ERR_NOENT;

	for (r = 0U; r < rcnt && r < ZMESH_MAX_RADIOS; ++r) {
		const struct zmesh_radio_ir *rad = &g_zwrt_nr_radios[r];

		if (!rad->up && !no_commands())
			continue;
		for (k = 0U; k <= rad->extra_count; ++k) {
			const char *ifn = k ? rad->extra[k - 1U].ifname : rad->ifname;

			if (push_neighbors(ifn, k ? rad->extra[k - 1U].bssid : rad->bssid,
					   k ? rad->extra[k - 1U].ssid : rad->ssid,
					   entries, count))
				pushed_vaps++;
			else
				failed++;
		}
	}

	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "zwrt: synced %zu neighbors across %zu VAPs",
			       count, pushed_vaps);
	/* All off: they get the list when they come up, see refresh_telemetry */
	return (failed > 0U) ? ZMESH_ERR_IO : ZMESH_OK;
}

/* After a restart, M2 needs the roaming options of the main profile. */
static bool zwrt_load_roam(struct zmesh_intent_ir *out)
{
	size_t n_rad = 0U, n_if = 0U, i;

	parse_wireless_uci(&n_rad, &n_if);
	for (i = 0U; i < n_if; ++i) {
		const struct zwrt_iface_cfg *vi = &g_ifaces[i];

		if (!vi->primary || !vi->ieee80211k[0] || !vi->bss_transition[0])
			continue;
		out->roam_11k = vi->ieee80211k[0] == '1';
		out->roam_11v = vi->bss_transition[0] == '1';
		out->roam_11r = vi->ieee80211r;
		out->mdid = (uint16_t)strtoul(vi->mobility_domain, NULL, 16);
		return true;
	}
	return false;
}

/* ======================================================================
 * v3.1 M3 Enterprise AC Execution Plane (802.1Q Multi-VAP, DSA Port VLAN
 * with brforward Uplink Anti-Lockout FG-AC-05, and QoS Rate Limit)
 * ====================================================================== */

static struct zmesh_port_ir g_zwrt_ac_ports[ZMESH_MAX_PORTS];
static char g_zwrt_ac_net_buf[16384];
static char g_zwrt_ac_wifi_buf[16384];

static bool zwrt_is_safe_ifname(const char *s)
{
	size_t i;

	if (!s || !s[0])
		return false;
	for (i = 0U; s[i]; ++i) {
		unsigned char c = (unsigned char)s[i];
		if (i >= 15U)
			return false;
		if (!isalnum(c) && c != '.' && c != '_' && c != '-')
			return false;
	}
	return true;
}

static __attribute__((noinline)) bool zwrt_arm_ac_2pc_snapshot(uint32_t tx_id,
							       char token_out[64], bool wifi, bool net)
{
	static uint32_t ac_tok_seq;
	char w_src[256], n_src[256], w_bak[160], n_bak[160], pend[160];
	FILE *pf;

	token_out[0] = '\0';
	if (g_dry_run)
		return true;
	(void)mkdir(g_work_dir, 0755);
	build_path(w_src, sizeof(w_src), "/etc/config/wireless");
	build_path(n_src, sizeof(n_src), "/etc/config/network");
	(void)snprintf(w_bak, sizeof(w_bak), "%.95s/zwrt-wireless.bak.%u",
		       g_work_dir, (unsigned)tx_id);
	(void)snprintf(n_bak, sizeof(n_bak), "%.95s/zwrt-network.bak.%u",
		       g_work_dir, (unsigned)tx_id);
	(void)snprintf(pend, sizeof(pend), "%.95s/zwrt-tx-pending.%u",
		       g_work_dir, (unsigned)tx_id);
	if ((wifi && !copy_file_raw(w_src, w_bak)) || (net && !copy_file_raw(n_src, n_bak)))
		goto fail;
	if (!wifi)
		(void)unlink(w_bak);
	if (!net)
		(void)unlink(n_bak);
	if (!tx_id)
		return true;
	(void)snprintf(token_out, 64U, "ac_tx=%u %u.%llu.%u",
		       (unsigned)tx_id, (unsigned)getpid(),
		       (unsigned long long)zmesh_mono_ms(),
		       (unsigned)++ac_tok_seq);
	pf = fopen(pend, "wb");
	if (pf) {
		bool ok = fprintf(pf, "%s\n", token_out) > 0;

		if (fclose(pf) == 0 && ok)
			return true;
	}
fail:
	zwrt_drop_tx(tx_id);
	return false;
}

static const char *zwrt_ac_akm_enc(uint8_t akm_mask, const char *pass)
{
	if (!pass || !pass[0] || akm_mask == ZMESH_AKM_OPEN)
		return "none";
	if (akm_mask == ZMESH_AKM_SAE)
		return "sae";
	if (akm_mask == ZMESH_AKM_PSK2)
		return "psk2+ccmp";
	return "sae-mixed";
}

static __attribute__((noinline)) size_t zwrt_strip_uci_prefix_sections(const char *path,
					     const char *p1, const char *p2,
					     char *dst, size_t dst_cap)
{
	FILE *fp;
	char line[256];
	size_t off = 0U;
	bool skip = false;

	dst[0] = '\0';
	fp = fopen(path, "r");
	if (!fp)
		return 0U;
	while (fgets(line, sizeof(line), fp)) {
		char *p = line;
		char t1[32], t2[32], t3[96];

		while (*p == ' ' || *p == '\t')
			p++;
		t1[0] = t2[0] = t3[0] = '\0';
		if (sscanf(p, "%31s %31s %95[^\n]", t1, t2, t3) >= 2 &&
		    strcmp(t1, "config") == 0) {
			strip_quotes(t3);
			skip = (p1 && strncmp(t3, p1, strlen(p1)) == 0) ||
			       (p2 && strncmp(t3, p2, strlen(p2)) == 0);
		}
		if (!skip && off + strlen(line) + 1U < dst_cap)
			off += (size_t)snprintf(dst + off, dst_cap - off, "%s", line);
	}
	fclose(fp);
	return off;
}

static void zwrt_add_unique_vid(uint16_t *vids, size_t *cnt, size_t cap, uint16_t vid)
{
	size_t i;

	if (vid == 0U || vid > 4094U || *cnt >= cap)
		return;
	for (i = 0U; i < *cnt; ++i) {
		if (vids[i] == vid)
			return;
	}
	vids[(*cnt)++] = vid;
}

static bool zwrt_uci_bool_true(const char *v)
{
	return v &&
	       (strcmp(v, "1") == 0 || strcasecmp(v, "true") == 0 ||
		strcasecmp(v, "yes") == 0 || strcasecmp(v, "on") == 0 ||
		strcasecmp(v, "enabled") == 0);
}

static bool zwrt_port_in_list(const char *list, const char *ifname)
{
	const char *p = list;
	size_t nlen;

	if (!list || !ifname || !ifname[0])
		return false;
	nlen = strlen(ifname);
	while (*p) {
		const char *tok;
		size_t tlen;

		while (*p == ' ' || *p == '\t' || *p == ',')
			++p;
		if (!*p)
			break;
		tok = p;
		while (*p && *p != ' ' && *p != '\t' && *p != ',')
			++p;
		tlen = (size_t)(p - tok);
		if (tlen == nlen && memcmp(tok, ifname, nlen) == 0)
			return true;
	}
	return false;
}

static __attribute__((noinline)) void zwrt_iptv_read_state(bool *enabled_out,
							   bool *hybrid_out,
							   char *ports_out,
							   size_t ports_sz)
{
	char path[256], line[256], key[48], val[128];
	bool in_main = false;
	size_t plen = 0U;
	FILE *fp;

	if (enabled_out)
		*enabled_out = false;
	if (hybrid_out)
		*hybrid_out = false;
	if (ports_out && ports_sz > 0U)
		ports_out[0] = '\0';

	build_path(path, sizeof(path), "/etc/config/zte_iptv");
	fp = fopen(path, "r");
	if (!fp)
		return;
	while (fgets(line, sizeof(line), fp)) {
		char *p = line;

		while (*p == ' ' || *p == '\t')
			++p;
		if (*p == '\0' || *p == '\n' || *p == '#')
			continue;
		if (strncmp(p, "config ", 7U) == 0) {
			size_t ki = 0U, vi = 0U;
			char q = '\0';

			p += 7;
			while (*p == ' ' || *p == '\t')
				++p;
			while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r' &&
			       ki + 1U < sizeof(key))
				key[ki++] = *p++;
			key[ki] = '\0';
			while (*p == ' ' || *p == '\t')
				++p;
			if (*p == '\'' || *p == '"')
				q = *p++;
			while (*p && *p != '\n' && *p != '\r' &&
			       (q ? (*p != q) : (*p != ' ' && *p != '\t' && *p != '#')) &&
			       vi + 1U < sizeof(val))
				val[vi++] = *p++;
			val[vi] = '\0';
			in_main = (strcmp(key, "iptv") == 0 && strcmp(val, "main") == 0);
			continue;
		}
		if (!in_main)
			continue;
		if (strncmp(p, "option ", 7U) != 0 && strncmp(p, "list ", 5U) != 0)
			continue;
		p = (p[0] == 'o') ? (p + 7) : (p + 5);
		while (*p == ' ' || *p == '\t')
			++p;
		{
			size_t ki = 0U, vi = 0U;
			char q = '\0';

			while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r' &&
			       ki + 1U < sizeof(key))
				key[ki++] = *p++;
			key[ki] = '\0';
			while (*p == ' ' || *p == '\t')
				++p;
			if (*p == '\'' || *p == '"')
				q = *p++;
			while (*p && *p != '\n' && *p != '\r' &&
			       (q ? (*p != q) : (*p != ' ' && *p != '\t' && *p != '#')) &&
			       vi + 1U < sizeof(val))
				val[vi++] = *p++;
			val[vi] = '\0';
		}
		if (strcmp(key, "enabled") == 0 && enabled_out) {
			*enabled_out = zwrt_uci_bool_true(val);
		} else if (strcmp(key, "mode") == 0 && hybrid_out) {
			*hybrid_out = (strcmp(val, "ipoe_bridge_hybrid") == 0);
		} else if (strcmp(key, "lan_ports") == 0 && ports_out && ports_sz > 0U && val[0]) {
			int w = snprintf(ports_out + plen, ports_sz - plen,
					 "%s%s", plen ? " " : "", val);
			if (w > 0 && (size_t)w < ports_sz - plen)
				plen += (size_t)w;
		}
	}
	fclose(fp);
}

static __attribute__((noinline)) zmesh_err_t
zwrt_apply_ac_port_vlan(const uint8_t ctrl_mac[6],
			const struct zmesh_ext_ac_port_vlan_msg *pv,
			char *log_buf, size_t log_sz)
{
	char uplink_if[16] = "";
	char iptv_ports[128] = "";
	char resolved_if[ZMESH_WIRE_MAX_AC_PORTS][16];
	uint16_t vids[32];
	size_t vid_cnt = 0U, n_ports = 0U, i, j, v;
	uint16_t mgmt_vid, dm_sec;
	bool iptv_enabled = false, iptv_hybrid = false;
	char token[64];

	if (!pv || pv->port_count > ZMESH_WIRE_MAX_AC_PORTS)
		return ZMESH_ERR_INVAL;

	mgmt_vid = pv->mgmt_vid ? pv->mgmt_vid : 1U;
	if (mgmt_vid > 4094U)
		return ZMESH_ERR_INVAL;

	zwrt_iptv_read_state(&iptv_enabled, &iptv_hybrid, iptv_ports, sizeof(iptv_ports));
	/*
	 * IPTV A+B hybrid mode (zte_iptv.main.mode='ipoe_bridge_hybrid') owns
	 * br-lan runtime bridge VLAN filtering without UCI bridge-vlan entries;
	 * running `network reload` here would wipe all runtime IPTV VLANs.
	 */
	if (iptv_enabled && iptv_hybrid && strcmp(g_bridge, "br-lan") == 0) {
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz,
				       "zwrt: reject port_vlan on br-lan while zte_iptv ipoe_bridge_hybrid is active");
		return ZMESH_ERR_INVAL;
	}

	(void)zwrt_detect_backhaul(ctrl_mac, uplink_if, sizeof(uplink_if));
	(void)zwrt_probe_ports(g_zwrt_ac_ports, ZMESH_MAX_PORTS, &n_ports);

	memset(resolved_if, 0, sizeof(resolved_if));
	zwrt_add_unique_vid(vids, &vid_cnt, 32U, mgmt_vid);

	/* FG-AC-05: Hard Uplink & Port-Ownership Verification BEFORE touching disk */
	for (i = 0U; i < (size_t)pv->port_count; ++i) {
		const struct zmesh_wire_ac_port_vlan *pe = &pv->ports[i];
		bool is_uplink = false;
		const char *ifn = pe->ifname;

		if (pe->mode > 2U || pe->tagged_count > 8U || pe->pvid > 4094U)
			return ZMESH_ERR_INVAL;
		if (!ifn[0]) {
			for (j = 0U; j < n_ports; ++j) {
				if (g_zwrt_ac_ports[j].slot == pe->port_slot) {
					ifn = g_zwrt_ac_ports[j].ifname;
					break;
				}
			}
		}
		if (!zwrt_is_safe_ifname(ifn))
			return ZMESH_ERR_INVAL;
		if (iptv_enabled && zwrt_port_in_list(iptv_ports, ifn)) {
			if (log_buf && log_sz > 0U)
				(void)snprintf(log_buf, log_sz,
					       "zwrt: reject port_vlan on IPTV-owned port %s", ifn);
			return ZMESH_ERR_INVAL;
		}
		if (strcmp(ifn, "fttr0") == 0 && strcmp(uplink_if, "pon") != 0) {
			if (log_buf && log_sz > 0U)
				(void)snprintf(log_buf, log_sz,
					       "zwrt: reject port_vlan on optical FTTR port fttr0");
			return ZMESH_ERR_INVAL;
		}
		(void)snprintf(resolved_if[i], sizeof(resolved_if[i]), "%.15s", ifn);

		if (uplink_if[0] && (strcmp(ifn, uplink_if) == 0 ||
		    (strcmp(uplink_if, "pon") == 0 && strcmp(ifn, "fttr0") == 0)))
			is_uplink = true;
		for (j = 0U; j < n_ports; ++j) {
			if (strcmp(g_zwrt_ac_ports[j].ifname, ifn) == 0 &&
			    g_zwrt_ac_ports[j].is_uplink)
				is_uplink = true;
		}
		if (is_uplink) {
			uint16_t eff_pvid = pe->pvid ? pe->pvid : 1U;
			if (pe->poe_admin == 2U) {
				if (log_buf && log_sz > 0U)
					(void)snprintf(log_buf, log_sz,
						       "zwrt: FG-AC-05 reject PoE off on uplink %s", ifn);
				return ZMESH_ERR_INVAL;
			}
			if (pe->mode != 0U && eff_pvid != mgmt_vid) {
				if (log_buf && log_sz > 0U)
					(void)snprintf(log_buf, log_sz,
						       "zwrt: FG-AC-05 reject uplink %s pvid=%u != mgmt_vid=%u",
						       ifn, (unsigned)eff_pvid, (unsigned)mgmt_vid);
				return ZMESH_ERR_INVAL;
			}
		}
		if (pe->mode != 0U && pe->pvid > 0U)
			zwrt_add_unique_vid(vids, &vid_cnt, 32U, pe->pvid);
		if (pe->mode == 2U) {
			for (j = 0U; j < (size_t)pe->tagged_count; ++j) {
				if (pe->tagged_vids[j] < 2U || pe->tagged_vids[j] > 4094U)
					return ZMESH_ERR_INVAL;
				zwrt_add_unique_vid(vids, &vid_cnt, 32U, pe->tagged_vids[j]);
			}
		}
	}

	if (pv->tx_id && !zwrt_arm_ac_2pc_snapshot(pv->tx_id, token, false, true))
		return ZMESH_ERR_IO;

	if (no_commands()) {
		char net_path[256];
		size_t off;
		FILE *fp;

		if (g_dry_run)
			return ZMESH_OK;
		build_path(net_path, sizeof(net_path), "/etc/config/network");
		off = zwrt_strip_uci_prefix_sections(net_path, "zmesh_pvbv_", NULL,
						     g_zwrt_ac_net_buf, sizeof(g_zwrt_ac_net_buf));
		for (v = 0U; v < vid_cnt; ++v) {
			uint16_t vid = vids[v];
			bool up_added = false;

			off += (size_t)snprintf(g_zwrt_ac_net_buf + off,
						sizeof(g_zwrt_ac_net_buf) - off,
						"\nconfig bridge-vlan 'zmesh_pvbv_%u'\n"
						"\toption device '%s'\n"
						"\toption vlan '%u'\n",
						(unsigned)vid, g_bridge, (unsigned)vid);
			if (uplink_if[0] && zwrt_is_safe_ifname(uplink_if)) {
				off += (size_t)snprintf(g_zwrt_ac_net_buf + off,
							sizeof(g_zwrt_ac_net_buf) - off,
							"\tlist ports '%s:%s'\n",
							uplink_if,
							(vid == mgmt_vid) ? "u*" : "t");
				up_added = true;
			}
			for (i = 0U; i < (size_t)pv->port_count; ++i) {
				const struct zmesh_wire_ac_port_vlan *pe = &pv->ports[i];
				uint16_t eff_pvid = pe->pvid ? pe->pvid : mgmt_vid;

				if (up_added &&
				    (strcmp(resolved_if[i], uplink_if) == 0 ||
				     (strcmp(uplink_if, "pon") == 0 &&
				      strcmp(resolved_if[i], "fttr0") == 0)))
					continue;
				if (pe->mode == 0U) {
					if (vid == mgmt_vid)
						off += (size_t)snprintf(g_zwrt_ac_net_buf + off,
									sizeof(g_zwrt_ac_net_buf) - off,
									"\tlist ports '%s:u*'\n",
									resolved_if[i]);
				} else if (eff_pvid == vid) {
					off += (size_t)snprintf(g_zwrt_ac_net_buf + off,
								sizeof(g_zwrt_ac_net_buf) - off,
								"\tlist ports '%s:u*'\n",
								resolved_if[i]);
				} else if (pe->mode == 2U) {
					for (j = 0U; j < (size_t)pe->tagged_count; ++j) {
						if (pe->tagged_vids[j] == vid) {
							off += (size_t)snprintf(
								g_zwrt_ac_net_buf + off,
								sizeof(g_zwrt_ac_net_buf) - off,
								"\tlist ports '%s:t'\n",
								resolved_if[i]);
							break;
						}
					}
				}
			}
		}
		fp = fopen(net_path, "wb");
		if (!fp)
			return ZMESH_ERR_IO;
		(void)fwrite(g_zwrt_ac_net_buf, 1U, off, fp);
		if (fclose(fp) != 0)
			return ZMESH_ERR_IO;
	} else {
		g_uci_failed = false;
		for (v = 0U; v < vid_cnt; ++v) {
			uint16_t vid = vids[v];
			char kbuf[80], vbuf[32];
			bool up_added = false;

			(void)snprintf(kbuf, sizeof(kbuf), "network.zmesh_pvbv_%u", (unsigned)vid);
			uci_set_kv(kbuf, "bridge-vlan");
			(void)snprintf(kbuf, sizeof(kbuf), "network.zmesh_pvbv_%u.device", (unsigned)vid);
			uci_set_kv(kbuf, g_bridge);
			(void)snprintf(kbuf, sizeof(kbuf), "network.zmesh_pvbv_%u.vlan", (unsigned)vid);
			(void)snprintf(vbuf, sizeof(vbuf), "%u", (unsigned)vid);
			uci_set_kv(kbuf, vbuf);
			(void)snprintf(kbuf, sizeof(kbuf), "network.zmesh_pvbv_%u.ports", (unsigned)vid);
			uci_del_k(kbuf);
			if (uplink_if[0] && zwrt_is_safe_ifname(uplink_if)) {
				(void)snprintf(vbuf, sizeof(vbuf), "%.15s:%s", uplink_if,
					       (vid == mgmt_vid) ? "u*" : "t");
				uci_add_list_kv(kbuf, vbuf);
				up_added = true;
			}
			for (i = 0U; i < (size_t)pv->port_count; ++i) {
				const struct zmesh_wire_ac_port_vlan *pe = &pv->ports[i];
				uint16_t eff_pvid = pe->pvid ? pe->pvid : mgmt_vid;

				if (up_added &&
				    (strcmp(resolved_if[i], uplink_if) == 0 ||
				     (strcmp(uplink_if, "pon") == 0 &&
				      strcmp(resolved_if[i], "fttr0") == 0)))
					continue;
				if ((pe->mode == 0U && vid == mgmt_vid) ||
				    (pe->mode != 0U && eff_pvid == vid)) {
					(void)snprintf(vbuf, sizeof(vbuf), "%.15s:u*", resolved_if[i]);
					uci_add_list_kv(kbuf, vbuf);
				} else if (pe->mode == 2U) {
					for (j = 0U; j < (size_t)pe->tagged_count; ++j) {
						if (pe->tagged_vids[j] == vid) {
							(void)snprintf(vbuf, sizeof(vbuf), "%.15s:t",
								       resolved_if[i]);
							uci_add_list_kv(kbuf, vbuf);
							break;
						}
					}
				}
			}
		}
		{
			char *av_commit[4] = { "/sbin/uci", "commit", "network", NULL };
			char *av_reload[3] = { "/etc/init.d/network", "reload", NULL };
			uci_run(av_commit);
			if (g_uci_failed)
				return ZMESH_ERR_IO;
			spawn_exec_detached(av_reload);
		}
	}

	dm_sec = g_deadman_override ? g_deadman_override : 60U;
	if (!g_dry_run && pv->tx_id != 0U)
		spawn_2pc_deadman(pv->tx_id, dm_sec, token);
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz,
			       "zwrt: applied port_vlan ports=%u vids=%zu uplink=%s",
			       (unsigned)pv->port_count, vid_cnt,
			       uplink_if[0] ? uplink_if : "none");
	return ZMESH_OK;
}

/* AC_VAP_PLAN has no MAC list. A later plan replaces whole sections, so
 * recover the active controller list before deleting them. Ignore unmarked
 * (local) filters and never copy a list across radios or onto a tagged VLAN.
 */
static bool read_radio_acl(const char *dev, size_t n_if, struct zmesh_wsc_acl *acl)
{
	const struct zwrt_iface_cfg *src = NULL;
	char key[80], mark[20], *token, *save;
	char *argv[] = { "uci", "-q", "get", key, NULL };
	size_t i;

	memset(acl, 0, sizeof(*acl));
	for (i = 0U; i < n_if; ++i) {
		const struct zwrt_iface_cfg *vi = &g_ifaces[i];

		if (!is_lan_ap(vi) || strcmp(dev, vi->device) != 0)
			continue;
		if (vi->primary) {
			src = vi;
			break;
		}
		if (!src && vi->acl[0])
			src = vi;
	}
	if (!src || !src->acl[0])
		return true;
	(void)snprintf(key, sizeof(key), "wireless.%.31s.macfilter", src->uci_name);
	if (run_exec_capture(argv, g_cmd_buf, sizeof(g_cmd_buf)) != 0)
		return false;
	g_cmd_buf[strcspn(g_cmd_buf, "\r\n")] = '\0';
	if (strcmp(g_cmd_buf, "allow") == 0)
		acl->policy = ZMESH_WSC_ACL_ALLOW;
	else if (strcmp(g_cmd_buf, "deny") == 0)
		acl->policy = ZMESH_WSC_ACL_DENY;
	else
		return false;

	(void)snprintf(key, sizeof(key), "wireless.%.31s.maclist", src->uci_name);
	if (run_exec_capture(argv, g_cmd_buf, sizeof(g_cmd_buf)) != 0)
		return false;
	for (token = strtok_r(g_cmd_buf, " \t\r\n", &save); token;
	     token = strtok_r(NULL, " \t\r\n", &save)) {
		if (acl->count == ZMESH_WSC_MAX_ACL || strlen(token) != 17U ||
		    !zmesh_parse_mac(token, acl->macs[acl->count]))
			return false;
		acl->count++;
	}
	acl_mark(acl, mark);
	acl->present = strcmp(src->acl, mark) == 0;
	return acl->present;
}

/* Rebuilding a section discards both the user's MAC filter and the one
 * hidden by write_acl(). Restore only the exact same managed profile.
 * The old export is complete even when the radio inventory was full. */
static __attribute__((noinline)) bool
restore_vap_filter(const char *old, const char *sec, const char *dev,
		   const struct zmesh_wire_ac_vap *vp, bool controller_acl)
{
	char header[72], net[24], line[256], key[32], val[256], op[16], dst[80];
	const char *p, *start, *src;
	bool managed = false, ap = false, device = false, ssid = false;
	bool network = false, marked = false;
	unsigned int pass, networks = 0U;

	(void)snprintf(header, sizeof(header), "\nconfig wifi-iface '%s'\n", sec);
	start = strstr(old, header);
	if (!start)
		return true;
	start += strlen(header);
	if (vp->vlan_id)
		(void)snprintf(net, sizeof(net), "zmesh_vlan_%u", (unsigned)vp->vlan_id);
	else
		(void)snprintf(net, sizeof(net), "lan");

	/* UCI can put the identity and controller mark after the list. */
	for (pass = 0U; pass < 2U; ++pass) {
		src = marked ? "zmesh_acl_" : "";
		for (p = start; *p == '\t'; ) {
			size_t n = strcspn(p, "\n");
			const char *opt;
			if (n >= sizeof(line))
				return false;
			memcpy(line, p, n);
			line[n] = '\0';
			p += n;
			if (*p)
				++p;
			if (sscanf(line, "%15s %31s %255[^\n]", op, key, val) != 3)
				continue;
			strip_quotes(val);
			if (!pass) {
				if (!strcmp(key, "network")) {
					/* One list entry and a scalar select the same network. */
					network = ++networks == 1U && !strcmp(val, net);
					continue;
				}
				if (strcmp(op, "option") != 0)
					continue;
				if (!strcmp(key, "zmesh_managed")) managed = !strcmp(val, "1");
				if (!strcmp(key, "mode")) ap = !strcmp(val, "ap");
				if (!strcmp(key, "device")) device = !strcmp(val, dev);
				if (!strcmp(key, "ssid")) ssid = !strcmp(val, vp->ssid);
				if (!strcmp(key, "zmesh_acl")) marked = val[0] != '\0';
				continue;
			}
			if (strncmp(key, src, strlen(src)))
				continue;
			opt = key + strlen(src);
			if (strcmp(opt, "macfilter") && strcmp(opt, "maclist"))
				continue;
			if (!is_safe_uci_val(val) || strlen(val) > 90U)
				return false;
			(void)snprintf(dst, sizeof(dst), "wireless.%.31s.%s%.9s",
				       sec, controller_acl ? "zmesh_acl_" : "", opt);
			if (!strcmp(op, "list"))
				uci_add_list_kv(dst, val);
			else
				uci_set_kv(dst, val);
		}
		if (!managed || !ap || !device || !network || !ssid)
			break;
	}
	return true;
}

static bool ac_vap_on_radio(const struct zmesh_wire_ac_vap *vp, size_t r, size_t n_rad)
{
	const uint8_t mask = vp->band_mask;

	/* AC uses four bits. Its 5G bit covers both radios and 5GH only
	 * the high one. WSC uses the same bit as 5GH for 6 GHz. */
	if (r >= n_rad)
		return false;
	if (!mask)
		return true;
	switch (g_radios[r].band) {
	case 0U:
		return (mask & ZMESH_SUBBAND_2G) != 0U;
	case 1U:
		return (mask & ZMESH_SUBBAND_5GL) != 0U ||
		       ((mask & ZMESH_SUBBAND_5GH) != 0U && radio_subband(r) != 0U);
	case 2U:
		return (mask & ZMESH_SUBBAND_6G) != 0U;
	default:
		return false;
	}
}

static __attribute__((noinline)) zmesh_err_t
zwrt_apply_ac_vap_plan(const struct zmesh_ext_ac_vap_plan_msg *plan,
		       char *log_buf, size_t log_sz)
{
	static struct zmesh_wsc_acl saved_acl[ZMESH_MAX_RADIOS];
	size_t n_rad = 0U, n_if = 0U, r, k;
	uint16_t tagged_vids[ZMESH_WIRE_MAX_AC_VAPS];
	size_t n_tvid = 0U, emitted = 0U;
	bool net_changed, net_committed = false;
	uint16_t dm_sec;
	char token[64];

	if (!plan || plan->vap_count > ZMESH_WIRE_MAX_AC_VAPS)
		return ZMESH_ERR_INVAL;
	for (k = 0U; k < (size_t)plan->vap_count; ++k) {
		const struct zmesh_wire_ac_vap *vp = &plan->vaps[k];
		if (!vp->ssid[0] || !is_safe_uci_val(vp->ssid) || !is_safe_uci_val(vp->passphrase))
			return ZMESH_ERR_INVAL;
		if (vp->vlan_id == 1U || vp->vlan_id > 4094U)
			return ZMESH_ERR_INVAL;
		if (vp->vlan_id >= 2U)
			zwrt_add_unique_vid(tagged_vids, &n_tvid, ZMESH_WIRE_MAX_AC_VAPS, vp->vlan_id);
	}

	if (n_tvid > 0U && strcmp(g_bridge, "br-lan") == 0) {
		bool iptv_en = false, iptv_hy = false;

		zwrt_iptv_read_state(&iptv_en, &iptv_hy, NULL, 0U);
		if (iptv_en && iptv_hy) {
			if (log_buf && log_sz > 0U)
				(void)snprintf(log_buf, log_sz,
					       "zwrt: reject vlan vap_plan on br-lan while zte_iptv ipoe_bridge_hybrid is active");
			return ZMESH_ERR_INVAL;
		}
	}

	parse_wireless_uci(&n_rad, &n_if);
	if (!no_commands()) {
		for (r = 0U; r < n_rad; ++r) {
			for (k = 0U; k < (size_t)plan->vap_count; ++k) {
				const struct zmesh_wire_ac_vap *vp = &plan->vaps[k];

				if (vp->vlan_id || !ac_vap_on_radio(vp, r, n_rad))
					continue;
				if (!read_radio_acl(g_radios[r].uci_name, n_if, &saved_acl[r])) {
					if (log_buf && log_sz)
						(void)snprintf(log_buf, log_sz, "zwrt: cannot read MAC list for %s",
							       g_radios[r].uci_name);
					return ZMESH_ERR_IO;
				}
				break;
			}
		}
	}
	/* Nothing below uses the capture buffer until the sections are rebuilt. */
	if (plan->vap_count && !no_commands()) {
		char *av[] = { "uci", "-q", "export", "wireless", NULL };

		if (run_exec_capture(av, g_cmd_buf, sizeof(g_cmd_buf)) != 0)
			return ZMESH_ERR_IO;
	}
	net_changed = n_tvid != 0U;
	if (!net_changed && no_commands()) {
		char net_path[256];

		/* The sandbox also removes previously generated VLAN sections. */
		build_path(net_path, sizeof(net_path), "/etc/config/network");
		net_changed = access(net_path, F_OK) == 0;
	}
	if (!zwrt_arm_ac_2pc_snapshot(plan->tx_id, token, true, net_changed))
		return ZMESH_ERR_IO;

	if (no_commands()) {
		char net_path[256], wifi_path[256];
		size_t noff, woff;
		FILE *fp;

		if (g_dry_run)
			return ZMESH_OK;
		build_path(net_path, sizeof(net_path), "/etc/config/network");
		noff = zwrt_strip_uci_prefix_sections(net_path, "zmesh_vlan_", "zmesh_vapbv_",
						      g_zwrt_ac_net_buf, sizeof(g_zwrt_ac_net_buf));
		if (noff + 256U * n_tvid >= sizeof(g_zwrt_ac_net_buf))
			goto restore;
		for (k = 0U; k < n_tvid; ++k) {
			uint16_t vid = tagged_vids[k];
			noff += (size_t)snprintf(g_zwrt_ac_net_buf + noff,
						 sizeof(g_zwrt_ac_net_buf) - noff,
						 "\nconfig bridge-vlan 'zmesh_vapbv_%u'\n"
						 "\toption device '%s'\n"
						 "\toption vlan '%u'\n",
						 (unsigned)vid, g_bridge, (unsigned)vid);
			if (g_uplink_if[0] && zwrt_is_safe_ifname(g_uplink_if))
				noff += (size_t)snprintf(g_zwrt_ac_net_buf + noff,
							 sizeof(g_zwrt_ac_net_buf) - noff,
							 "\tlist ports '%s:t'\n", g_uplink_if);
			noff += (size_t)snprintf(g_zwrt_ac_net_buf + noff,
						 sizeof(g_zwrt_ac_net_buf) - noff,
						 "\nconfig interface 'zmesh_vlan_%u'\n"
						 "\toption proto 'none'\n"
						 "\toption device '%s.%u'\n",
						 (unsigned)vid, g_bridge, (unsigned)vid);
		}
		if (net_changed) {
			fp = fopen(net_path, "wb");
			if (!fp)
				goto restore;
			size_t written = fwrite(g_zwrt_ac_net_buf, 1U, noff, fp);
			if (fclose(fp) != 0 || written != noff)
				goto restore;
		}

		build_path(wifi_path, sizeof(wifi_path), "/etc/config/wireless");
		woff = zwrt_strip_uci_prefix_sections(wifi_path, "zmesh_ac_", NULL,
						      g_zwrt_ac_wifi_buf, sizeof(g_zwrt_ac_wifi_buf));
		for (r = 0U; r < n_rad; ++r) {
			for (k = 0U; k < (size_t)plan->vap_count; ++k) {
				const struct zmesh_wire_ac_vap *vp = &plan->vaps[k];
				const char *enc;
				char net_name[24], md_s[8], kh[33] = "";
				uint16_t mdid;
				bool can_ft, is_sae;

				if (!ac_vap_on_radio(vp, r, n_rad))
					continue;
				enc = zwrt_ac_akm_enc(vp->akm_mask, vp->passphrase);
				if (vp->vlan_id >= 2U)
					(void)snprintf(net_name, sizeof(net_name), "zmesh_vlan_%u",
						       (unsigned)vp->vlan_id);
				else
					(void)snprintf(net_name, sizeof(net_name), "lan");

				mdid = vp->mdid ? vp->mdid : (uint16_t)(0x5A00U ^ vp->vlan_id ^ vp->slot_idx);
				(void)snprintf(md_s, sizeof(md_s), "%04x", (unsigned)mdid);
				can_ft = ((vp->vap_flags & ZMESH_VAP_F_11R) != 0U) &&
					 strcmp(enc, "none") != 0 && strlen(vp->passphrase) >= 8U;
				is_sae = (strcmp(enc, "sae") == 0 || strcmp(enc, "sae-mixed") == 0);
				if (can_ft && is_sae)
					(void)zmesh_derive_ft_kh_key(vp->passphrase, mdid, vp->ssid, kh);

				if (woff + 1024U >= sizeof(g_zwrt_ac_wifi_buf))
					goto restore;
				woff += (size_t)snprintf(
					g_zwrt_ac_wifi_buf + woff, sizeof(g_zwrt_ac_wifi_buf) - woff,
					"\nconfig wifi-iface 'zmesh_ac_r%zu_s%u'\n"
					"\toption device '%s'\n"
					"\toption mode 'ap'\n"
					"\toption network '%s'\n"
					"\toption ssid '%s'\n"
					"\toption encryption '%s'\n"
					"\toption hidden '%u'\n"
					"\toption isolate '%u'\n"
					"\toption ieee80211k '%u'\n"
					"\toption bss_transition '%u'\n"
					"\toption ieee80211r '%u'\n"
					"\toption zmesh_managed '1'\n",
					r, (unsigned)vp->slot_idx, g_radios[r].uci_name,
					net_name, vp->ssid, enc,
					(vp->vap_flags & 0x01U) ? 1U : 0U,
					(vp->vap_flags & ZMESH_VAP_F_L2_ISOLATE) ? 1U : 0U,
					(vp->vap_flags & ZMESH_VAP_F_11K) ? 1U : 0U,
					(vp->vap_flags & ZMESH_VAP_F_11V) ? 1U : 0U,
					can_ft ? 1U : 0U);
				if (strcmp(enc, "none") != 0 && vp->passphrase[0])
					woff += (size_t)snprintf(g_zwrt_ac_wifi_buf + woff,
								 sizeof(g_zwrt_ac_wifi_buf) - woff,
								 "\toption key '%s'\n", vp->passphrase);
				if (vp->max_sta > 0U)
					woff += (size_t)snprintf(g_zwrt_ac_wifi_buf + woff,
								 sizeof(g_zwrt_ac_wifi_buf) - woff,
								 "\toption maxassoc '%u'\n",
								 (unsigned)vp->max_sta);
				if (can_ft) {
					woff += (size_t)snprintf(
						g_zwrt_ac_wifi_buf + woff,
						sizeof(g_zwrt_ac_wifi_buf) - woff,
						"\toption mobility_domain '%s'\n"
						"\toption ft_over_ds '0'\n"
						"\toption ft_psk_generate_local '%u'\n",
						md_s, is_sae ? 0U : 1U);
					if (is_sae && kh[0])
						woff += (size_t)snprintf(
							g_zwrt_ac_wifi_buf + woff,
							sizeof(g_zwrt_ac_wifi_buf) - woff,
							"\tlist r0kh 'ff:ff:ff:ff:ff:ff,*,%s'\n"
							"\tlist r1kh '00:00:00:00:00:00,00:00:00:00:00:00,%s'\n",
							kh, kh);
				}
				emitted++;
			}
		}
		fp = fopen(wifi_path, "wb");
		if (!fp)
			goto restore;
		size_t written = fwrite(g_zwrt_ac_wifi_buf, 1U, woff, fp);
		if (fclose(fp) != 0 || written != woff)
			goto restore;
	} else {
		g_uci_failed = false;
		for (k = 0U; k < n_tvid; ++k) {
			uint16_t vid = tagged_vids[k];
			char kbuf[80], vbuf[40];

			(void)snprintf(kbuf, sizeof(kbuf), "network.zmesh_vapbv_%u", (unsigned)vid);
			uci_set_kv(kbuf, "bridge-vlan");
			(void)snprintf(kbuf, sizeof(kbuf), "network.zmesh_vapbv_%u.device", (unsigned)vid);
			uci_set_kv(kbuf, g_bridge);
			(void)snprintf(kbuf, sizeof(kbuf), "network.zmesh_vapbv_%u.vlan", (unsigned)vid);
			(void)snprintf(vbuf, sizeof(vbuf), "%u", (unsigned)vid);
			uci_set_kv(kbuf, vbuf);
			if (g_uplink_if[0] && zwrt_is_safe_ifname(g_uplink_if)) {
				(void)snprintf(kbuf, sizeof(kbuf), "network.zmesh_vapbv_%u.ports",
					       (unsigned)vid);
				uci_del_k(kbuf);
				(void)snprintf(vbuf, sizeof(vbuf), "%.15s:t", g_uplink_if);
				uci_add_list_kv(kbuf, vbuf);
			}
			(void)snprintf(kbuf, sizeof(kbuf), "network.zmesh_vlan_%u", (unsigned)vid);
			uci_set_kv(kbuf, "interface");
			(void)snprintf(kbuf, sizeof(kbuf), "network.zmesh_vlan_%u.proto", (unsigned)vid);
			uci_set_kv(kbuf, "none");
			(void)snprintf(kbuf, sizeof(kbuf), "network.zmesh_vlan_%u.device", (unsigned)vid);
			(void)snprintf(vbuf, sizeof(vbuf), "%.15s.%u", g_bridge, (unsigned)vid);
			uci_set_kv(kbuf, vbuf);
		}
		for (r = 0U; r < n_rad; ++r) {
			for (k = 0U; k < 8U; ++k) {
				char kbuf[64];
				(void)snprintf(kbuf, sizeof(kbuf), "wireless.zmesh_ac_r%zu_s%zu", r, k);
				uci_del_k(kbuf);
			}
		}
		for (r = 0U; r < n_rad; ++r) {
			for (k = 0U; k < (size_t)plan->vap_count; ++k) {
				const struct zmesh_wire_ac_vap *vp = &plan->vaps[k];
				const char *enc;
				char sec[40], kbuf[80], vbuf[80], md_s[8], kh[33] = "";
				uint16_t mdid;
				bool can_ft, is_sae;

				if (!ac_vap_on_radio(vp, r, n_rad))
					continue;
				enc = zwrt_ac_akm_enc(vp->akm_mask, vp->passphrase);

				(void)snprintf(sec, sizeof(sec), "zmesh_ac_r%zu_s%u",
					       r, (unsigned)vp->slot_idx);
				(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s", sec);
				uci_set_kv(kbuf, "wifi-iface");
				(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.device", sec);
				uci_set_kv(kbuf, g_radios[r].uci_name);
				(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.mode", sec);
				uci_set_kv(kbuf, "ap");
				(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.network", sec);
				if (vp->vlan_id >= 2U) {
					(void)snprintf(vbuf, sizeof(vbuf), "zmesh_vlan_%u",
						       (unsigned)vp->vlan_id);
					uci_set_kv(kbuf, vbuf);
				} else {
					uci_set_kv(kbuf, "lan");
				}
				(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.ssid", sec);
				uci_set_kv(kbuf, vp->ssid);
				(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.encryption", sec);
				uci_set_kv(kbuf, enc);
				if (strcmp(enc, "none") != 0 && vp->passphrase[0]) {
					(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.key", sec);
					uci_set_kv(kbuf, vp->passphrase);
				}
				(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.hidden", sec);
				uci_set_kv(kbuf, (vp->vap_flags & 0x01U) ? "1" : "0");
				(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.isolate", sec);
				uci_set_kv(kbuf, (vp->vap_flags & ZMESH_VAP_F_L2_ISOLATE) ? "1" : "0");
				(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.ieee80211k", sec);
				uci_set_kv(kbuf, (vp->vap_flags & ZMESH_VAP_F_11K) ? "1" : "0");
				(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.bss_transition", sec);
				uci_set_kv(kbuf, (vp->vap_flags & ZMESH_VAP_F_11V) ? "1" : "0");
				if (vp->max_sta > 0U) {
					(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.maxassoc", sec);
					(void)snprintf(vbuf, sizeof(vbuf), "%u", (unsigned)vp->max_sta);
					uci_set_kv(kbuf, vbuf);
				}
				mdid = vp->mdid ? vp->mdid : (uint16_t)(0x5A00U ^ vp->vlan_id ^ vp->slot_idx);
				(void)snprintf(md_s, sizeof(md_s), "%04x", (unsigned)mdid);
				can_ft = ((vp->vap_flags & ZMESH_VAP_F_11R) != 0U) &&
					 strcmp(enc, "none") != 0 && strlen(vp->passphrase) >= 8U;
				is_sae = (strcmp(enc, "sae") == 0 || strcmp(enc, "sae-mixed") == 0);
				(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.ieee80211r", sec);
				uci_set_kv(kbuf, can_ft ? "1" : "0");
				if (can_ft) {
					(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.mobility_domain", sec);
					uci_set_kv(kbuf, md_s);
					(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.ft_over_ds", sec);
					uci_set_kv(kbuf, "0");
					(void)snprintf(kbuf, sizeof(kbuf),
						       "wireless.%s.ft_psk_generate_local", sec);
					uci_set_kv(kbuf, is_sae ? "0" : "1");
					if (is_sae &&
					    zmesh_derive_ft_kh_key(vp->passphrase, mdid, vp->ssid, kh)) {
						(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.r0kh", sec);
						(void)snprintf(vbuf, sizeof(vbuf), "ff:ff:ff:ff:ff:ff,*,%s", kh);
						uci_add_list_kv(kbuf, vbuf);
						(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.r1kh", sec);
						(void)snprintf(vbuf, sizeof(vbuf),
							       "00:00:00:00:00:00,00:00:00:00:00:00,%s", kh);
						uci_add_list_kv(kbuf, vbuf);
					}
				}
				(void)snprintf(kbuf, sizeof(kbuf), "wireless.%s.zmesh_managed", sec);
				uci_set_kv(kbuf, "1");
				if (!vp->vlan_id && saved_acl[r].present)
					write_acl(sec, false, &saved_acl[r]);
				if (!restore_vap_filter(g_cmd_buf, sec, g_radios[r].uci_name, vp,
							!vp->vlan_id && saved_acl[r].present))
					g_uci_failed = true;
				emitted++;
			}
		}
		if (net_changed && !g_uci_failed) {
			char *commit[] = { "uci", "commit", "network", NULL };

			uci_run(commit);
			net_committed = !g_uci_failed;
		}
		if (!uci_commit_wireless()) {
			if (net_changed) {
				char *revert[] = { "uci", "-q", "revert", "network", NULL };

				(void)run_exec_sync(revert);
			}
			if (net_committed) {
				char bak[160], dst[256];

				(void)snprintf(bak, sizeof(bak), "%.95s/zwrt-network.bak.%u",
					       g_work_dir, (unsigned)plan->tx_id);
				build_path(dst, sizeof(dst), "/etc/config/network");
				if (restore_tx_file(bak, dst) != 1) {
					if (log_buf && log_sz)
						(void)snprintf(log_buf, log_sz, "zwrt: cannot restore network from %s", bak);
					return ZMESH_ERR_IO;
				}
			}
			zwrt_drop_tx(plan->tx_id);
			return ZMESH_ERR_IO;
		}
		if (net_changed) {
			char *av_nr[] = { ZWRT_NETWORK_CMD, "reload", NULL };

			spawn_exec_detached(av_nr);
		}
		{
			char *av_wr[3] = { ZWRT_WIFI_CMD, "reload", NULL };
			spawn_exec_detached(av_wr);
			live_expire();
		}
	}

	if (!plan->tx_id)
		zwrt_drop_tx(0U);
	dm_sec = g_deadman_override ? g_deadman_override : 60U;
	if (!g_dry_run && plan->tx_id != 0U)
		spawn_2pc_deadman(plan->tx_id, dm_sec, token);
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz,
			       "zwrt: applied ac_vap_plan vaps=%u emitted=%zu tagged_vids=%zu",
			       (unsigned)plan->vap_count, emitted, n_tvid);
	return ZMESH_OK;
restore:
	(void)zwrt_rollback(plan->tx_id, NULL, 0U);
	return ZMESH_ERR_IO;
}

static __attribute__((noinline)) zmesh_err_t
zwrt_apply_ac_qos_limit(const struct zmesh_ext_ac_qos_limit_msg *qos,
			char *log_buf, size_t log_sz)
{
	char qpath[160], mac_s[18], ul_s[24], dl_s[24];
	FILE *fp;

	if (!qos || qos->scope > 2U)
		return ZMESH_ERR_INVAL;

	zmesh_format_mac(qos->sta_mac, mac_s);
	(void)mkdir(g_work_dir, 0755);
	(void)snprintf(qpath, sizeof(qpath), "%.95s/ac-qos.conf", g_work_dir);
	if (!g_dry_run) {
		fp = fopen(qpath, "wb");
		if (!fp)
			return ZMESH_ERR_IO;
		fprintf(fp, "tx_id=%u\nscope=%u\nvap_slot=%u\nsta_mac=%s\nul_kbps=%u\ndl_kbps=%u\n",
			(unsigned)qos->tx_id, (unsigned)qos->scope, (unsigned)qos->vap_slot,
			mac_s, (unsigned)qos->ul_kbps, (unsigned)qos->dl_kbps);
		if (fclose(fp) != 0)
			return ZMESH_ERR_IO;
	}

	if (!no_commands() && access("/usr/libexec/zmesh/10-ac-ratelimit.sh", X_OK) == 0) {
		(void)snprintf(ul_s, sizeof(ul_s), "%u", (unsigned)qos->ul_kbps);
		(void)snprintf(dl_s, sizeof(dl_s), "%u", (unsigned)qos->dl_kbps);
		if (qos->scope == 2U) {
			char *av[7] = { "/usr/libexec/zmesh/10-ac-ratelimit.sh",
					"apply-sta", g_bridge, mac_s, ul_s, dl_s, NULL };
			(void)run_exec_sync(av);
		} else {
			char *av[6] = { "/usr/libexec/zmesh/10-ac-ratelimit.sh",
					(qos->ul_kbps == 0U && qos->dl_kbps == 0U) ? "clear" : "apply-if",
					g_bridge, ul_s, dl_s, NULL };
			(void)run_exec_sync(av);
		}
	}

	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz,
			       "zwrt: applied qos scope=%u ul=%u dl=%u",
			       (unsigned)qos->scope, (unsigned)qos->ul_kbps,
			       (unsigned)qos->dl_kbps);
	return ZMESH_OK;
}

static bool ext_htmode_safe(const char *s)
{
	const char *p;

	if (!s || !s[0] || strlen(s) > 15U)
		return false;
	for (p = s; *p; ++p) {
		if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-')
			return false;
	}
	return true;
}

static __attribute__((noinline)) zmesh_err_t
zwrt_apply_ext_radio_cfg(const struct zmesh_ext_radio_cfg_msg *cfg,
			 char *log_buf, size_t log_sz)
{
	size_t n_rad = 0U, n_if = 0U, i;
	struct zwrt_radio_cfg *r = NULL;
	bool changed = false;
	char key_buf[96], val_buf[16];

	if (!cfg || cfg->band_bit > 2U)
		return ZMESH_ERR_INVAL;
	parse_wireless_uci(&n_rad, &n_if);
	for (i = 0U; i < n_rad && i < ZMESH_MAX_RADIOS; ++i) {
		if (g_radios[i].band == cfg->band_bit) {
			r = &g_radios[i];
			break;
		}
	}
	if (!r || !r->uci_name[0]) {
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "zwrt: no radio on band %u",
				       (unsigned)cfg->band_bit);
		return ZMESH_ERR_NOENT;
	}
	if ((cfg->mask & ZMESH_EXT_RCFG_HAS_HTMODE) &&
	    cfg->htmode[0] != '\0' && strcmp(cfg->htmode, "auto") != 0 &&
	    !ext_htmode_safe(cfg->htmode))
		return ZMESH_ERR_INVAL;
	if ((cfg->mask & ZMESH_EXT_RCFG_HAS_POWER) && cfg->power_dbm > 30U)
		return ZMESH_ERR_INVAL;

	if (no_commands()) {
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "zwrt: ext_radio_cfg dry band=%u",
				       (unsigned)cfg->band_bit);
		return ZMESH_OK;
	}

	g_uci_failed = false;
	if (cfg->mask & ZMESH_EXT_RCFG_HAS_CHANNEL) {
		(void)snprintf(key_buf, sizeof(key_buf), "wireless.%s.channel", r->uci_name);
		if (cfg->channel == 0U) {
			uci_set_kv(key_buf, "auto");
		} else {
			(void)snprintf(val_buf, sizeof(val_buf), "%u", (unsigned)cfg->channel);
			uci_set_kv(key_buf, val_buf);
		}
		changed = true;
	}
	if (cfg->mask & ZMESH_EXT_RCFG_HAS_HTMODE) {
		(void)snprintf(key_buf, sizeof(key_buf), "wireless.%s.htmode", r->uci_name);
		if (cfg->htmode[0] == '\0' || strcmp(cfg->htmode, "auto") == 0)
			uci_del_k(key_buf);
		else
			uci_set_kv(key_buf, cfg->htmode);
		changed = true;
	}
	if (cfg->mask & ZMESH_EXT_RCFG_HAS_POWER) {
		(void)snprintf(key_buf, sizeof(key_buf), "wireless.%s.txpower", r->uci_name);
		if (cfg->power_dbm == 0U)
			uci_del_k(key_buf);
		else {
			(void)snprintf(val_buf, sizeof(val_buf), "%u", (unsigned)cfg->power_dbm);
			uci_set_kv(key_buf, val_buf);
		}
		changed = true;
	}
	if (cfg->mask & ZMESH_EXT_RCFG_HAS_DISABLED) {
		(void)snprintf(key_buf, sizeof(key_buf), "wireless.%s.disabled", r->uci_name);
		if (cfg->disabled)
			uci_set_kv(key_buf, "1");
		else
			uci_del_k(key_buf);
		changed = true;
	}
	if (changed) {
		char *av_commit[4] = { "/sbin/uci", "commit", "wireless", NULL };
		char *av_reload[3] = { ZWRT_WIFI_CMD, "reload", NULL };
		uci_run(av_commit);
		if (g_uci_failed)
			return ZMESH_ERR_IO;
		spawn_exec_detached(av_reload);
	}
	if (log_buf && log_sz > 0U)
		(void)snprintf(log_buf, log_sz, "zwrt: ext_radio_cfg band=%u mask=0x%02x",
			       (unsigned)cfg->band_bit, (unsigned)cfg->mask);
	return ZMESH_OK;
}

static const struct zmesh_agent_backend_ops g_zwrt_ops = {
	.id                 = "zwrt",
	.name               = "ZWRT OpenWrt 25.12 (mac80211/mt76)",
	.probe_radio        = zwrt_probe_radio,
	.apply_intent       = zwrt_apply_intent,
	.send_btm           = zwrt_send_btm,
	.rollback           = zwrt_rollback,
	.probe_radios       = zwrt_probe_radios,
	.collect_stas       = zwrt_collect_stas,
	.preempt            = NULL,
	.confirm_2pc        = zwrt_confirm_2pc,
	.flush_sta          = zwrt_flush_sta,
	.assoc_ctrl         = zwrt_assoc_ctrl,
	.detect_backhaul    = zwrt_detect_backhaul,
	.probe_ports        = zwrt_probe_ports,
	.load_roam          = zwrt_load_roam,
	.radio_cfg          = true,
	.mac_acl            = true,
	.radio_cfg_due      = zwrt_radio_cfg_due,
	.sync_neighbors     = zwrt_sync_neighbors,
	.apply_ac_vap_plan  = zwrt_apply_ac_vap_plan,
	.apply_ac_port_vlan = zwrt_apply_ac_port_vlan,
	.apply_ac_qos_limit = zwrt_apply_ac_qos_limit,
	.apply_ext_radio_cfg = zwrt_apply_ext_radio_cfg
};

const struct zmesh_agent_backend_ops *zmesh_agent_backend_zwrt_ops(void)
{
	return &g_zwrt_ops;
}

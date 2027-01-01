/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * zmeshd_local_hapd.c — Zero-libubus Native AF_UNIX hostapd Control Adapter
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "zmeshd_local_hapd.h"
#include "zmesh_btm.h"
#include "zmesh_common.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sys/wait.h>
#include <signal.h>

#if defined(__GNUC__) || defined(__clang__)
#define ZMESH_NOINLINE __attribute__((noinline))
#else
#define ZMESH_NOINLINE
#endif

#ifndef MSG_DONTWAIT
#define MSG_DONTWAIT 0
#endif

void zmesh_ssid_to_hex(const char *ssid, char *hex_out, size_t hex_cap)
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

static void close_vap_slot(struct zmeshd_hapd_vap *v)
{
	if (!v)
		return;
	if (v->ev_fd >= 0) {
		if (v->attached)
			(void)send(v->ev_fd, "DETACH", 6U, 0);
		(void)close(v->ev_fd);
		v->ev_fd = -1;
	}
	if (v->cmd_fd >= 0) {
		(void)close(v->cmd_fd);
		v->cmd_fd = -1;
	}
	if (v->cmd_sock_path[0]) {
		(void)unlink(v->cmd_sock_path);
		v->cmd_sock_path[0] = '\0';
	}
	if (v->ev_sock_path[0]) {
		(void)unlink(v->ev_sock_path);
		v->ev_sock_path[0] = '\0';
	}
	v->active = false;
	v->attached = false;
	v->is_twin = false;
	v->pushed_count = 0U;
	v->nr_boot_pruned = false;
	v->last_nr_hash = 0U;
}

void zmeshd_local_hapd_init(struct zmeshd_local_hapd *lh,
			    const char *ctrl_dir,
			    const char *client_dir)
{
	size_t i;

	if (!lh)
		return;
	memset(lh, 0, sizeof(*lh));
	(void)snprintf(lh->ctrl_dir, sizeof(lh->ctrl_dir), "%s",
		       (ctrl_dir && ctrl_dir[0]) ? ctrl_dir : "/var/run/hostapd");
	(void)snprintf(lh->client_dir, sizeof(lh->client_dir), "%s",
		       (client_dir && client_dir[0]) ? client_dir : "/var/run/zmesh");
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		lh->vaps[i].cmd_fd = -1;
		lh->vaps[i].ev_fd  = -1;
	}
}

void zmeshd_local_hapd_close(struct zmeshd_local_hapd *lh)
{
	size_t i;

	if (!lh)
		return;
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i)
		close_vap_slot(&lh->vaps[i]);
	lh->radio_count = 0U;
	lh->client_count = 0U;
}

static void set_nonblock_cloexec(int fd)
{
	int fl;

	if (fd < 0)
		return;
	fl = fcntl(fd, F_GETFL, 0);
	if (fl >= 0)
		(void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	fl = fcntl(fd, F_GETFD, 0);
	if (fl >= 0)
		(void)fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
}

int zmeshd_local_hapd_inject_twin_vap(struct zmeshd_local_hapd *lh,
				      const char *ifname,
				      int cmd_fd, int ev_fd,
				      const char *opt_cmd_sock_path,
				      const char *opt_ev_sock_path)
{
	size_t i, slot = ZMESHD_LOCAL_MAX_VAPS;
	struct zmeshd_hapd_vap *v;

	if (!lh || !ifname || !ifname[0] || cmd_fd < 0)
		return -1;
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		if (lh->vaps[i].active && strcmp(lh->vaps[i].ifname, ifname) == 0) {
			close_vap_slot(&lh->vaps[i]);
			slot = i;
			break;
		}
		if (!lh->vaps[i].active && slot == ZMESHD_LOCAL_MAX_VAPS)
			slot = i;
	}
	if (slot >= ZMESHD_LOCAL_MAX_VAPS)
		return -1;

	v = &lh->vaps[slot];
	memset(v, 0, sizeof(*v));
	v->active = true;
	v->is_twin = true;
	(void)snprintf(v->ifname, sizeof(v->ifname), "%.15s", ifname);
	v->cmd_fd = cmd_fd;
	v->ev_fd  = ev_fd;
	set_nonblock_cloexec(cmd_fd);
	if (ev_fd >= 0)
		set_nonblock_cloexec(ev_fd);
	if (opt_cmd_sock_path && opt_cmd_sock_path[0])
		(void)snprintf(v->cmd_sock_path, sizeof(v->cmd_sock_path), "%.107s",
			       opt_cmd_sock_path);
	if (opt_ev_sock_path && opt_ev_sock_path[0])
		(void)snprintf(v->ev_sock_path, sizeof(v->ev_sock_path), "%.107s",
			       opt_ev_sock_path);
	if (slot + 1U > lh->radio_count)
		lh->radio_count = (uint8_t)(slot + 1U);
	return (int)slot;
}

static bool is_valid_hapd_ap_name(const char *name)
{
	if (!name || !name[0] || name[0] == '.')
		return false;
	if (strcmp(name, "global") == 0)
		return false;
	if (strncmp(name, "apcli", 5U) == 0 ||
	    strncmp(name, "wds", 3U) == 0 ||
	    strstr(name, ".sta") != NULL ||
	    strstr(name, "-sta") != NULL)
		return false;
	return true;
}

static int open_bound_unix_dgram(const char *client_dir, const char *tag,
				 unsigned slot, const char *dst_path,
				 char *bound_out, size_t bound_cap)
{
	struct sockaddr_un local_su, peer_su;
	int fd;

	if (!client_dir || !dst_path || !bound_out)
		return -1;
	(void)mkdir(client_dir, 0755);
	(void)chmod(client_dir, 0755);
	fd = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (fd < 0)
		return -1;
	set_nonblock_cloexec(fd);

	memset(&local_su, 0, sizeof(local_su));
	local_su.sun_family = AF_UNIX;
	(void)snprintf(local_su.sun_path, sizeof(local_su.sun_path),
		       "%.64s/hapd_%s_%d_%u.sock",
		       client_dir, tag, (int)getpid(), slot);
	(void)unlink(local_su.sun_path);
	if (bind(fd, (struct sockaddr *)&local_su, (socklen_t)sizeof(local_su)) < 0) {
		(void)close(fd);
		return -1;
	}
	/* OpenWrt 25.12 runs hostapd under user/group 'network'; allow replies */
	{
		struct group *gr = getgrnam("network");
		if (gr && chown(local_su.sun_path, (uid_t)-1, gr->gr_gid) == 0)
			(void)chmod(local_su.sun_path, 0660);
		else
			(void)chmod(local_su.sun_path, 0666);
	}

	memset(&peer_su, 0, sizeof(peer_su));
	peer_su.sun_family = AF_UNIX;
	(void)snprintf(peer_su.sun_path, sizeof(peer_su.sun_path), "%.*s",
		       (int)(sizeof(peer_su.sun_path) - 1U), dst_path);
	if (connect(fd, (struct sockaddr *)&peer_su, (socklen_t)sizeof(peer_su)) < 0) {
		(void)unlink(local_su.sun_path);
		(void)close(fd);
		return -1;
	}
	(void)snprintf(bound_out, bound_cap, "%s", local_su.sun_path);
	return fd;
}

/* A child that ends (SIGCHLD) interrupts poll(): that is no missing answer */
static int poll_answer(struct pollfd *pfd, int tmo_ms)
{
	int rc;

	do {
		rc = poll(pfd, 1U, tmo_ms);
	} while (rc < 0 && errno == EINTR);
	return rc;
}

static ssize_t hapd_cmd_request(struct zmeshd_local_hapd *lh,
				struct zmeshd_hapd_vap *v,
				const char *cmd,
				char *out_buf, size_t out_cap)
{
	struct pollfd pfd;
	ssize_t n;
	size_t clen;

	if (!lh || !v || !v->active || v->cmd_fd < 0 || !cmd || !out_buf || out_cap < 2U)
		return -1;

	/* Drain any stale unread datagrams on cmd_fd first */
	while (recv(v->cmd_fd, out_buf, out_cap - 1U, MSG_DONTWAIT) > 0) {
	}

	clen = strlen(cmd);
	if (send(v->cmd_fd, cmd, clen, 0) < 0) {
		if (errno != EAGAIN && errno != EWOULDBLOCK) {
			close_vap_slot(v);
			lh->reconnects++;
		}
		return -1;
	}

	pfd.fd = v->cmd_fd;
	pfd.events = POLLIN;
	pfd.revents = 0;
	if (poll_answer(&pfd, 30) <= 0)
		return -1;
	if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
	    (pfd.revents & POLLIN) == 0) {
		close_vap_slot(v);
		lh->reconnects++;
		return -1;
	}
	n = recv(v->cmd_fd, out_buf, out_cap - 1U, MSG_DONTWAIT);
	if (n < 0) {
		if (errno != EAGAIN && errno != EWOULDBLOCK) {
			close_vap_slot(v);
			lh->reconnects++;
		}
		return -1;
	}
	/* SOCK_DGRAM n == 0 is a valid empty reply (e.g., STA-FIRST/STA-NEXT end-of-list) */
	out_buf[n] = '\0';
	return n;
}

ZMESH_NOINLINE
static void scan_vap_sockets(struct zmeshd_local_hapd *lh, const char *dir_path)
{
	DIR *d;
	struct dirent *de;

	d = opendir(dir_path);
	if (!d)
		return;

	while ((de = readdir(d)) != NULL) {
		char dst_path[160];
		struct stat st_buf;
		size_t i, free_slot = ZMESHD_LOCAL_MAX_VAPS;
		bool already = false;
		struct zmeshd_hapd_vap *v;

		if (!is_valid_hapd_ap_name(de->d_name))
			continue;
		(void)snprintf(dst_path, sizeof(dst_path), "%.95s/%.32s",
			       dir_path, de->d_name);
		if (stat(dst_path, &st_buf) != 0 || !S_ISSOCK(st_buf.st_mode))
			continue;

		for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
			if (lh->vaps[i].active &&
			    strcmp(lh->vaps[i].ifname, de->d_name) == 0) {
				already = true;
				break;
			}
			if (!lh->vaps[i].active && free_slot == ZMESHD_LOCAL_MAX_VAPS)
				free_slot = i;
		}
		if (already || free_slot >= ZMESHD_LOCAL_MAX_VAPS)
			continue;

		v = &lh->vaps[free_slot];
		memset(v, 0, sizeof(*v));
		v->cmd_fd = open_bound_unix_dgram(lh->client_dir, "cmd",
						  (unsigned)free_slot, dst_path,
						  v->cmd_sock_path,
						  sizeof(v->cmd_sock_path));
		if (v->cmd_fd < 0)
			continue;
		v->ev_fd = open_bound_unix_dgram(lh->client_dir, "ev",
						 (unsigned)free_slot, dst_path,
						 v->ev_sock_path,
						 sizeof(v->ev_sock_path));
		v->active = true;
		(void)snprintf(v->ifname, sizeof(v->ifname), "%.15s", de->d_name);
		{
			const char *base = strrchr(dir_path, '/');

			base = base ? base + 1 : dir_path;
			if (strncmp(base, "hostapd-", 8U) == 0 && base[8] != '\0') {
				(void)snprintf(v->parent_dev, sizeof(v->parent_dev), "%.31s", base + 8U);
			} else {
				char sysp[96];
				FILE *pf;

				(void)snprintf(sysp, sizeof(sysp), "/sys/class/net/%.15s/parent", v->ifname);
				pf = fopen(sysp, "r");
				if (pf) {
					if (fgets(v->parent_dev, (int)sizeof(v->parent_dev), pf)) {
						size_t pl = strlen(v->parent_dev);

						while (pl > 0U && (v->parent_dev[pl - 1U] == '\n' ||
								   v->parent_dev[pl - 1U] == '\r'))
							v->parent_dev[--pl] = '\0';
					}
					(void)fclose(pf);
				}
			}
		}
		if (free_slot + 1U > lh->radio_count)
			lh->radio_count = (uint8_t)(free_slot + 1U);
	}
	(void)closedir(d);
}

/* QSDK wpad exposes one hostapd control directory per radio. */
static void scan_radio_ctrl_dirs(struct zmeshd_local_hapd *lh, const char *run_dir)
{
	DIR *dir = opendir(run_dir);
	struct dirent *de;

	if (!dir)
		return;
	while ((de = readdir(dir)) != NULL) {
		char path[160];
		int len;

		if (strncmp(de->d_name, "hostapd-", 8U) != 0)
			continue;
		len = snprintf(path, sizeof(path), "%s/%s", run_dir, de->d_name);
		if (len > 0 && (size_t)len < sizeof(path))
			scan_vap_sockets(lh, path);
	}
	(void)closedir(dir);
}

ZMESH_NOINLINE
static void scan_ctrl_dir(struct zmeshd_local_hapd *lh)
{
	const char *suffix = strrchr(lh->ctrl_dir, '/');
	char run_dir[sizeof(lh->ctrl_dir)];

	scan_vap_sockets(lh, lh->ctrl_dir);
	if (!suffix || strcmp(suffix, "/hostapd") != 0 || suffix == lh->ctrl_dir)
		return;
	(void)snprintf(run_dir, sizeof(run_dir), "%.*s",
		       (int)(suffix - lh->ctrl_dir), lh->ctrl_dir);
	scan_radio_ctrl_dirs(lh, run_dir);
	{
		char wpad_dir[sizeof(lh->ctrl_dir) + 8U];

		(void)snprintf(wpad_dir, sizeof(wpad_dir), "%s/wpad", run_dir);
		scan_radio_ctrl_dirs(lh, wpad_dir);
	}
}

static void unescape_hapd_ssid(const char *src, char *dst, size_t dst_cap)
{
	size_t si = 0U, di = 0U;

	if (!dst || dst_cap == 0U)
		return;
	dst[0] = '\0';
	if (!src)
		return;
	while (src[si] && src[si] != '\r' && src[si] != '\n' && di + 1U < dst_cap) {
		if (src[si] == '\\' && src[si + 1U] == 'x' &&
		    isxdigit((unsigned char)src[si + 2U]) &&
		    isxdigit((unsigned char)src[si + 3U])) {
			char hx[3] = { src[si + 2U], src[si + 3U], '\0' };
			dst[di++] = (char)strtoul(hx, NULL, 16);
			si += 4U;
		} else if (src[si] == '\\' && src[si + 1U]) {
			si++;
			dst[di++] = src[si++];
		} else {
			dst[di++] = src[si++];
		}
	}
	dst[di] = '\0';
}

/*
 * hostapd lists all BSSs of a radio in its STATUS, whichever socket is asked.
 * Use index 0 for old replies without a BSS list. If there is a list,
 * never substitute the first BSS for a missing (or truncated) entry.
 */
static int status_bss_index(const char *status, const char *ifname)
{
	const char *p = status;
	size_t n = strlen(ifname);
	bool listed = false;

	while ((p = strstr(p, "bss[")) != NULL) {
		char *end;
		unsigned long i;

		if (p == status || p[-1] == '\n' || p[-1] == '\r') {
			listed = true;
			i = strtoul(p + 4, &end, 10);
			if (isdigit((unsigned char)p[4]) && i <= INT_MAX &&
			    strncmp(end, "]=", 2U) == 0 && strncmp(end + 2, ifname, n) == 0 &&
			    (end[2U + n] == '\n' || end[2U + n] == '\r' || end[2U + n] == '\0'))
				return (int)i;
		}
		p += 4;
	}
	return listed ? -1 : 0;
}

ZMESH_NOINLINE
static void poll_one_vap_status(struct zmeshd_local_hapd *lh, size_t slot)
{
	struct zmeshd_hapd_vap *v = &lh->vaps[slot];
	struct zmesh_radio_ir *r = &lh->radios[slot];
	char *line, *savep = NULL;
	int freq = 0, ch = 0, chwidth = -1, sec_ch = 0;
	int ieee80211be = 0, ieee80211ax = 0, ieee80211ac = 0;
	char k_bssid[24], k_ssid[24], k_num[24];
	int bi;
	bool enabled = false;

	/* A STATUS reply is a snapshot. Do not carry a BSSID or channel over
	 * from a previous poll while hostapd is bringing the AP back up. */
	memset(r, 0, sizeof(*r));
	if (!v->active)
		return;

	if (v->ev_fd >= 0 && !v->attached) {
		struct pollfd pfd = { .fd = v->ev_fd, .events = POLLIN, .revents = 0 };
		if (send(v->ev_fd, "ATTACH", 6U, 0) == 6 && poll_answer(&pfd, 20) > 0) {
			char ack[32];
			ssize_t an = recv(v->ev_fd, ack, sizeof(ack) - 1U, MSG_DONTWAIT);
			if (an >= 2 && strncmp(ack, "OK", 2U) == 0)
				v->attached = true;
		}
	}

	if (hapd_cmd_request(lh, v, "STATUS", lh->rx_buf, sizeof(lh->rx_buf)) <= 0 ||
	    (bi = status_bss_index(lh->rx_buf, v->ifname)) < 0) {
		v->last_nr_hash = 0U;
		return;
	}

	memcpy(r->ifname, v->ifname, sizeof(r->ifname));
	r->ifname[sizeof(r->ifname) - 1U] = '\0';
	r->valid = ZMESH_RV_CHANNEL | ZMESH_RV_BW | ZMESH_RV_STA;
	(void)snprintf(k_bssid, sizeof(k_bssid), "bssid[%d]=", bi);
	(void)snprintf(k_ssid, sizeof(k_ssid), "ssid[%d]=", bi);
	(void)snprintf(k_num, sizeof(k_num), "num_sta[%d]=", bi);

	for (line = strtok_r(lh->rx_buf, "\r\n", &savep);
	     line != NULL;
	     line = strtok_r(NULL, "\r\n", &savep)) {
		if (strncmp(line, "state=", 6U) == 0) {
			/* DFS (CAC), ACS and other startup states cannot take a roam. */
			r->valid |= ZMESH_RV_STATE;
			enabled = strcmp(line + 6U, "ENABLED") == 0;
		} else if (strncmp(line, k_bssid, strlen(k_bssid)) == 0 ||
			   strncmp(line, "bssid=", 6U) == 0) {
			const char *val = strchr(line, '=') + 1;
			uint8_t mac[6];
			if (zmesh_parse_mac(val, mac)) {
				memcpy(r->bssid, mac, 6U);
				memcpy(r->ruid, mac, 6U);
				r->bssid_verified = zmesh_is_verified_unicast_bssid(mac);
			}
		} else if (strncmp(line, k_ssid, strlen(k_ssid)) == 0 ||
			   strncmp(line, "ssid=", 5U) == 0) {
			const char *val = strchr(line, '=') + 1;
			unescape_hapd_ssid(val, r->ssid, sizeof(r->ssid));
		} else if (strncmp(line, "freq=", 5U) == 0) {
			freq = atoi(line + 5U);
		} else if (strncmp(line, "channel=", 8U) == 0) {
			ch = atoi(line + 8U);
		} else if (strncmp(line, "eht_oper_chwidth=", 17U) == 0 ||
			   strncmp(line, "he_oper_chwidth=", 16U) == 0 ||
			   strncmp(line, "vht_oper_chwidth=", 17U) == 0) {
			int w = atoi(strchr(line, '=') + 1);
			if (w > chwidth)
				chwidth = w;
		} else if (strncmp(line, "secondary_channel=", 18U) == 0) {
			sec_ch = atoi(line + 18U);
		} else if (strncmp(line, "ieee80211ax=", 12U) == 0) {
			ieee80211ax = atoi(line + 12U);
		} else if (strncmp(line, "ieee80211ac=", 12U) == 0) {
			ieee80211ac = atoi(line + 12U);
		} else if (strncmp(line, "ieee80211be=", 12U) == 0) {
			ieee80211be = atoi(line + 12U);
		} else if (strncmp(line, "chan_util_avg=", 14U) == 0) {
			int u = atoi(line + 14U);	/* 0..255 as in the BSS Load element */

			if (u >= 0 && u <= 255) {
				r->chan_util_pct = (uint8_t)((u * 100 + 127) / 255);
				r->valid |= ZMESH_RV_UTIL;
			}
		} else if (strncmp(line, k_num, strlen(k_num)) == 0) {
			int ns = atoi(strchr(line, '=') + 1);
			if (ns >= 0)
				r->sta_count = (uint16_t)ns;
		}
	}

	r->present = (r->valid & ZMESH_RV_STATE) != 0U;
	r->disabled = !enabled;
	r->up = enabled;
	if (!enabled)
		v->last_nr_hash = 0U;
	r->nr_hash = v->last_nr_hash;
	if (ch > 0 && ch <= 255)
		r->channel = (uint8_t)ch;
	if (freq >= 5925)
		r->band = 2U;
	else if (freq >= 5000 || r->channel > 14U)
		r->band = 1U;
	else
		r->band = 0U;

	/* enum oper_chan_width: 8 is 40 MHz in the 6 GHz band, 9 is 320 MHz */
	if (chwidth == 9)
		r->bw_mhz = 320U;
	else if (chwidth == 2 || chwidth == 3)
		r->bw_mhz = 160U;
	else if (chwidth == 1)
		r->bw_mhz = 80U;
	else if (sec_ch != 0 || chwidth == 8)
		r->bw_mhz = 40U;
	else
		r->bw_mhz = 20U;

	(void)snprintf(r->htmode, sizeof(r->htmode), "%s%u",
		       ieee80211be ? "EHT" : ieee80211ax ? "HE" : (ieee80211ac ? "VHT" : "HT"),
		       (unsigned)r->bw_mhz);
}

static bool parse_akm_is_ft(const char *val)
{
	unsigned long sel;
	char *endp = NULL;

	if (!val)
		return false;
	while (*val == ' ' || *val == '\t')
		val++;
	if (strncasecmp(val, "00-0f-ac-", 9U) != 0)
		return false;
	val += 9U;
	if (!isdigit((unsigned char)*val))
		return false;
	sel = strtoul(val, &endp, 10);
	if (!endp || (*endp != '\0' && *endp != '\r' && *endp != '\n' &&
		      *endp != ' ' && *endp != '\t'))
		return false;
	return (sel == 3UL || sel == 4UL || sel == 9UL || sel == 13UL ||
		sel == 19UL || sel == 22UL || sel == 23UL);
}

bool zmeshd_local_hapd_parse_ext_capab_btm(const char *hex, bool *known_out)
{
	/* IEEE 802.11 Extended Capabilities octet 3 (0-indexed byte 2) bit 3 (0x08) = BSS Transition */
	char b2[3];
	unsigned val;
	size_t i;

	if (known_out)
		*known_out = false;
	if (!hex || strlen(hex) < 6U)
		return false;
	for (i = 0U; i < 6U; ++i) {
		if (!isxdigit((unsigned char)hex[i]))
			return false;
	}
	if (known_out)
		*known_out = true;
	b2[0] = hex[4];
	b2[1] = hex[5];
	b2[2] = '\0';
	val = (unsigned)strtoul(b2, NULL, 16);
	return (val & 0x08U) != 0U;
}

ZMESH_NOINLINE
static bool parse_one_sta_block(const struct zmesh_radio_ir *r,
				char *blk,
				struct zmesh_client_ir *cli_out,
				char *mac_str_out, bool *authorized)
{
	char *line, *savep = NULL;
	uint8_t mac[6];

	line = strtok_r(blk, "\n", &savep);
	if (!line || strncmp(line, "FAIL", 4U) == 0 || !zmesh_parse_mac(line, mac))
		return false;

	*authorized = false;
	memset(cli_out, 0, sizeof(*cli_out));
	memcpy(cli_out->mac, mac, 6U);
	memcpy(cli_out->bssid, r->bssid, 6U);
	zmesh_format_mac(mac, mac_str_out);
	(void)snprintf(cli_out->conn_type, sizeof(cli_out->conn_type), "wifi");
	(void)snprintf(cli_out->band, sizeof(cli_out->band), "%s",
		       (r->band == 0U) ? "2.4G" : ((r->band == 2U) ? "6G" : "5G"));
	(void)snprintf(cli_out->vap_role, sizeof(cli_out->vap_role), "main");
	cli_out->source_bit = ZMESH_CLI_SRC_LOCAL_HAPD;

	while ((line = strtok_r(NULL, "\n", &savep)) != NULL) {
		if (strncmp(line, "signal=", 7U) == 0) {
			int sig = atoi(line + 7U);
			if (sig < 0 && sig >= -120)
				cli_out->signal_dbm = (int8_t)sig;
		} else if (strncmp(line, "tx_rate_info=", 13U) == 0) {
			int mbps = atoi(line + 13U) / 10;
			if (mbps > 0 && mbps <= 65535)
				cli_out->tx_mbps = (uint16_t)mbps;
		} else if (strncmp(line, "rx_rate_info=", 13U) == 0) {
			int mbps = atoi(line + 13U) / 10;
			if (mbps > 0 && mbps <= 65535)
				cli_out->rx_mbps = (uint16_t)mbps;
		} else if (strncmp(line, "connected_time=", 15U) == 0) {
			long ct = atol(line + 15U);
			if (ct >= 0L)
				cli_out->online_sec = (uint32_t)ct;
		} else if (strncmp(line, "flags=", 6U) == 0) {
			*authorized = strstr(line, "[AUTHORIZED]") != NULL;
			(void)snprintf(cli_out->phy_mode, sizeof(cli_out->phy_mode), "%s",
				       strstr(line, "[EHT]") ? "11be" :
				       strstr(line, "[HE]") ? "11ax" :
				       strstr(line, "[VHT]") ? "11ac" :
				       strstr(line, "[HT]") ? "11n" : "");
		} else if (strncmp(line, "ext_capab=", 10U) == 0) {
			cli_out->btm_capable = zmeshd_local_hapd_parse_ext_capab_btm(line + 10U, &cli_out->btm_cap_known);
		} else if (strncmp(line, "rrm_caps=", 9U) == 0) {
			cli_out->rrm_capable = true;
		} else if (strncmp(line, "AKMSuiteSelector=", 17U) == 0) {
			cli_out->ft_capable = parse_akm_is_ft(line + 17U);
		}
	}
	return true;
}

static uint16_t parse_wlanconfig_rate_mbps(const char *tok)
{
	uint64_t int_part = 0ULL, frac_part = 0ULL, frac_scale = 1ULL;
	bool seen_dot = false, seen_digit = false;
	const char *p = tok;
	uint64_t mbps = 0ULL;

	if (!p || !*p)
		return 0U;
	while (*p != '\0') {
		if (isdigit((unsigned char)*p)) {
			unsigned d = (unsigned)(*p - '0');
			seen_digit = true;
			if (!seen_dot) {
				if (int_part < 1000000ULL)
					int_part = int_part * 10ULL + d;
			} else if (frac_scale < 1000ULL) {
				frac_part = frac_part * 10ULL + d;
				frac_scale *= 10ULL;
			}
		} else if (*p == '.' && !seen_dot) {
			seen_dot = true;
		} else {
			break;
		}
		p++;
	}
	if (!seen_digit)
		return 0U;
	if (*p == 'G' || *p == 'g') {
		mbps = int_part * 1000ULL + (frac_part * 1000ULL + frac_scale / 2ULL) / frac_scale;
	} else if (*p == 'K' || *p == 'k') {
		mbps = (int_part + 500ULL) / 1000ULL;
	} else if (*p == 'M' || *p == 'm' || *p == '\0') {
		mbps = int_part + (frac_part + frac_scale / 2ULL) / frac_scale;
	} else {
		return 0U;
	}
	if (mbps > 65535ULL)
		mbps = 65535ULL;
	return (uint16_t)mbps;
}

ZMESH_NOINLINE
void zmeshd_local_hapd_overlay_wlanconfig(const char *text,
					  struct zmesh_client_ir *clients,
					  size_t count)
{
	const char *p = text;
	int last_matched_idx = -1;

	if (!text || !clients || count == 0U)
		return;

	while (*p != '\0') {
		const char *eol = strchr(p, '\n');
		size_t llen = eol ? (size_t)(eol - p) : strlen(p);
		char line[256];
		char *toks[8];
		size_t ntok = 0U;
		char *cur;
		uint8_t mac[6];

		if (llen >= sizeof(line))
			llen = sizeof(line) - 1U;
		memcpy(line, p, llen);
		line[llen] = '\0';

		cur = line;
		while (*cur != '\0' && ntok < 8U) {
			while (*cur == ' ' || *cur == '\t')
				cur++;
			if (*cur == '\0')
				break;
			toks[ntok++] = cur;
			while (*cur != '\0' && *cur != ' ' && *cur != '\t')
				cur++;
			if (*cur != '\0')
				*cur++ = '\0';
		}

		if (ntok >= 6U && zmesh_parse_mac(toks[0], mac) && !zmesh_mac_is_zero(mac)) {
			size_t i;
			last_matched_idx = -1;
			for (i = 0U; i < count; ++i) {
				uint16_t tx, rx;
				if (memcmp(clients[i].mac, mac, 6U) != 0)
					continue;
				last_matched_idx = (int)i;
				if (toks[5][0] == '-') {
					int sig = atoi(toks[5]);
					if (sig < 0 && sig >= -120)
						clients[i].signal_dbm = (int8_t)sig;
				} else if (isdigit((unsigned char)toks[5][0])) {
					int snr = atoi(toks[5]);
					if (snr > 0 && snr <= 95)
						clients[i].signal_dbm = (int8_t)(snr - 95);
				}
				tx = parse_wlanconfig_rate_mbps(toks[3]);
				rx = parse_wlanconfig_rate_mbps(toks[4]);
				if (tx > 0U)
					clients[i].tx_mbps = tx;
				if (rx > 0U)
					clients[i].rx_mbps = rx;
				break;
			}
		} else if (last_matched_idx >= 0) {
			size_t ti;
			for (ti = 0U; ti < ntok; ++ti) {
				if (strcmp(toks[ti], "BRP") == 0 ||
				    strcmp(toks[ti], "BRA") == 0 ||
				    strcmp(toks[ti], "BRT") == 0) {
					clients[last_matched_idx].rrm_capable = true;
					break;
				}
			}
		}

		if (!eol)
			break;
		p = eol + 1;
	}
}

static void close_wlanconfig_fds(void)
{
	int fd;

	for (fd = 3; fd < 64; ++fd)
		(void)close(fd);
}

static ZMESH_NOINLINE void overlay_qsdk_wlanconfig_stas(struct zmeshd_local_hapd *lh,
							const char *ifname,
							size_t start_idx,
							size_t count)
{
	static char qca_wl_buf[8192];
	size_t used = 0U;
	int pfd[2];
	pid_t pid;
	int fl, st = 0;
	uint64_t deadline;

	if (!ifname || !ifname[0] || count == 0U ||
	    access("/usr/sbin/wlanconfig", X_OK) != 0)
		return;

	if (pipe(pfd) != 0)
		return;

	pid = fork();
	if (pid < 0) {
		(void)close(pfd[0]);
		(void)close(pfd[1]);
		return;
	}
	if (pid == 0) {
		char *argv[5];
		int devnull = open("/dev/null", O_RDWR);

		(void)close(pfd[0]);
		if (devnull >= 0) {
			(void)dup2(devnull, STDIN_FILENO);
			(void)dup2(devnull, STDERR_FILENO);
			if (devnull > STDERR_FILENO)
				(void)close(devnull);
		}
		(void)dup2(pfd[1], STDOUT_FILENO);
		if (pfd[1] > STDOUT_FILENO)
			(void)close(pfd[1]);

		argv[0] = "wlanconfig";
		argv[1] = (char *)ifname;
		argv[2] = "list";
		argv[3] = "sta";
		argv[4] = NULL;
		close_wlanconfig_fds();
		(void)execv("/usr/sbin/wlanconfig", argv);
		_exit(127);
	}

	(void)close(pfd[1]);
	fl = fcntl(pfd[0], F_GETFL, 0);
	if (fl >= 0)
		(void)fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);

	qca_wl_buf[0] = '\0';
	/* Bound by a monotonic deadline, not by a read/poll iteration count:
	 * SIGCHLD (SA_RESTART unset in zmeshd_main.c) can interrupt poll() and
	 * must not consume the budget meant for real output chunks. */
	deadline = zmesh_mono_ms() + 800ULL;
	for (;;) {
		struct pollfd pf;
		ssize_t nr;
		int pr, wait_ms;
		uint64_t now, left;

		if (used + 1U >= sizeof(qca_wl_buf))
			break;
		now = zmesh_mono_ms();
		if (now >= deadline)
			break;
		left = deadline - now;
		wait_ms = (left < 50ULL) ? (int)left : 50;

		pf.fd = pfd[0];
		pf.events = POLLIN;
		pf.revents = 0;
		pr = poll(&pf, 1U, wait_ms);
		if (pr < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (pr == 0)
			continue;
		nr = read(pfd[0], qca_wl_buf + used, sizeof(qca_wl_buf) - 1U - used);
		if (nr > 0) {
			used += (size_t)nr;
		} else if (nr == 0) {
			break;
		} else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
			break;
		}
	}
	qca_wl_buf[used] = '\0';
	(void)close(pfd[0]);

	{
		int wr;

		do {
			wr = waitpid(pid, &st, WNOHANG);
		} while (wr < 0 && errno == EINTR);
		if (wr == 0) {
			(void)kill(pid, SIGKILL);
			while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
				;
		}
	}

	if (used > 0U)
		zmeshd_local_hapd_overlay_wlanconfig(qca_wl_buf,
						     &lh->clients[start_idx], count);
}

ZMESH_NOINLINE
static void poll_one_vap_stas(struct zmeshd_local_hapd *lh, size_t slot)
{
	struct zmeshd_hapd_vap *v = &lh->vaps[slot];
	struct zmesh_radio_ir *r = &lh->radios[slot];
	char cur_mac[18] = "";
	unsigned guard = 0U;
	uint16_t vap_stas = 0U;
	size_t start_idx = lh->client_count;

	if (!v->active || !r->present || r->disabled)
		return;

	for (guard = 0U; guard < ZMESHD_LOCAL_MAX_STAS; ++guard) {
		struct zmesh_client_ir cli;
		bool authorized;

		if (guard == 0U)
			(void)snprintf(lh->cmd_buf, sizeof(lh->cmd_buf), "STA-FIRST");
		else
			(void)snprintf(lh->cmd_buf, sizeof(lh->cmd_buf), "STA-NEXT %s", cur_mac);

		if (hapd_cmd_request(lh, v, lh->cmd_buf,
				     lh->sta_buf, sizeof(lh->sta_buf)) <= 0)
			break;
		if (!parse_one_sta_block(r, lh->sta_buf, &cli, cur_mac, &authorized))
			break;
		/* Listed too: who only tried to connect, or failed the handshake */
		if (!authorized)
			continue;
		vap_stas++;
		if (lh->client_count < ZMESHD_LOCAL_MAX_STAS)
			lh->clients[lh->client_count++] = cli;
	}
	if (!v->is_twin && lh->client_count > start_idx)
		overlay_qsdk_wlanconfig_stas(lh, v->ifname, start_idx,
					     lh->client_count - start_idx);
	r->sta_count = vap_stas;
}

void zmeshd_local_hapd_poll(struct zmeshd_local_hapd *lh, uint64_t now_ms)
{
	size_t i;

	if (!lh)
		return;
	if (lh->last_scan_ms == 0ULL || now_ms < lh->last_scan_ms ||
	    now_ms - lh->last_scan_ms >= 5000ULL) {
		scan_ctrl_dir(lh);
		lh->last_scan_ms = now_ms;
	}

	lh->client_count = 0U;
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		if (!lh->vaps[i].active) {
			lh->radios[i].present = false;
			continue;
		}
		poll_one_vap_status(lh, i);
		if (lh->vaps[i].active && lh->radios[i].present)
			poll_one_vap_stas(lh, i);
	}
	lh->last_poll_ms = now_ms;
}

size_t zmeshd_local_hapd_fill_pfds(const struct zmeshd_local_hapd *lh,
				   int *fds_out, size_t max_slots)
{
	size_t i, n = 0U;

	if (!lh || !fds_out)
		return 0U;
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS && n < max_slots; ++i) {
		if (lh->vaps[i].active && lh->vaps[i].ev_fd >= 0)
			fds_out[n++] = lh->vaps[i].ev_fd;
	}
	return n;
}

static bool parse_mac_prefix(const char *s, uint8_t out[6])
{
	char tmp[18];
	size_t i;

	if (!s || !out)
		return false;
	for (i = 0U; i < 17U; ++i) {
		if (s[i] == '\0')
			return false;
		tmp[i] = s[i];
	}
	if (s[17] != '\0' && s[17] != ' ' && s[17] != '\t' &&
	    s[17] != '\r' && s[17] != '\n')
		return false;
	tmp[17] = '\0';
	return zmesh_parse_mac(tmp, out);
}

ZMESH_NOINLINE
static void dispatch_hapd_event_line(struct zmeshd_local_hapd *lh,
				     size_t slot, const char *ev)
{
	const char *p = ev;
	uint8_t sta_mac[6];

	if (*p == '<') {
		const char *gt = strchr(p, '>');
		if (gt)
			p = gt + 1;
	}

	if (strncmp(p, "AP-STA-CONNECTED ", 17U) == 0) {
		if (parse_mac_prefix(p + 17U, sta_mac) && lh->on_sta_ev)
			lh->on_sta_ev(sta_mac, lh->radios[slot].bssid,
				      lh->vaps[slot].ifname, true, lh->cb_ctx);
	} else if (strncmp(p, "AP-STA-DISCONNECTED ", 20U) == 0) {
		if (parse_mac_prefix(p + 20U, sta_mac) && lh->on_sta_ev)
			lh->on_sta_ev(sta_mac, lh->radios[slot].bssid,
				      lh->vaps[slot].ifname, false, lh->cb_ctx);
	} else if (strncmp(p, "BSS-TM-RESP ", 12U) == 0) {
		if (parse_mac_prefix(p + 12U, sta_mac) && lh->on_btm_resp) {
			const char *sc = strstr(p + 12U, "status_code=");
			const char *tb = strstr(p + 12U, "target_bssid=");
			uint8_t status_code = sc ? (uint8_t)atoi(sc + 12U) : 1U;
			uint8_t target_bss[6] = { 0, 0, 0, 0, 0, 0 };
			if (tb)
				(void)parse_mac_prefix(tb + 13U, target_bss);
			lh->on_btm_resp(sta_mac, lh->radios[slot].bssid,
					status_code, target_bss, lh->cb_ctx);
		}
	} else if (strncmp(p, "BEACON-RESP-RX ", 15U) == 0) {
		/* <mac> <token> <mode, hex> <report, hex: RCPI is byte 13, BSSID 15..20> */
		uint8_t rcpi = 0U, bssid[6];
		unsigned int token = 0U, mode = 0U, v[7], i;
		int at = 0;

		if (!parse_mac_prefix(p + 15U, sta_mac) || !lh->on_beacon_resp ||
		    sscanf(p + 15U + 17U, " %u %x%n", &token, &mode, &at) != 2 ||
		    at <= 0 || token > 255U || mode > 255U)
			return;
		p += 15U + 17U + (size_t)at;
		if (*p != '\0' && !isspace((unsigned char)*p))
			return;
		while (isspace((unsigned char)*p))
			p++;
		if (mode != 0U) {
			lh->on_beacon_resp(sta_mac, (uint8_t)token, (uint8_t)mode,
					   NULL, 0U, lh->cb_ctx);
			return;
		}
		for (i = 0U; i < 42U && p[i] != '\0'; ++i) {
			if (!isxdigit((unsigned char)p[i]))
				break;
		}
		if (i < 42U) {
			/* Reject non-hex garbage; only forward as nothing-heard if empty/hex */
			if (p[i] != '\0' && !isspace((unsigned char)p[i]))
				return;
			lh->on_beacon_resp(sta_mac, (uint8_t)token, 0U,
					   NULL, 0U, lh->cb_ctx);
			return;
		}
		if (sscanf(p + 26U, "%2x", &v[6]) != 1 ||
		    sscanf(p + 30U, "%2x%2x%2x%2x%2x%2x", &v[0], &v[1], &v[2],
			   &v[3], &v[4], &v[5]) != 6)
			return;
		rcpi = (uint8_t)v[6];
		for (i = 0U; i < 6U; ++i)
			bssid[i] = (uint8_t)v[i];
		lh->on_beacon_resp(sta_mac, (uint8_t)token, 0U, bssid, rcpi, lh->cb_ctx);
	}
}

zmesh_err_t zmeshd_local_hapd_req_beacon(struct zmeshd_local_hapd *lh,
					 const uint8_t sta_mac[6],
					 const uint8_t bssid[6],
					 uint8_t op_class, uint8_t channel,
					 const char *ssid, uint8_t *token_out)
{
	char smac[18], hex_ssid[68];
	size_t i;
	int token;

	if (!lh || !sta_mac || !bssid || !ssid || !ssid[0] || !token_out)
		return ZMESH_ERR_INVAL;
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i)
		if (lh->vaps[i].active && lh->radios[i].present &&
		    memcmp(lh->radios[i].bssid, bssid, 6U) == 0)
			break;
	if (i == ZMESHD_LOCAL_MAX_VAPS)
		return ZMESH_ERR_NOENT;
	zmesh_format_mac(sta_mac, smac);
	zmesh_ssid_to_hex(ssid, hex_ssid, sizeof(hex_ssid));
	/*
	 * No random delay, 100 TU, active, any BSSID; subelements: the SSID,
	 * and reports without the elements of the beacon
	 */
	(void)snprintf(lh->cmd_buf, sizeof(lh->cmd_buf),
		       "REQ_BEACON %s %02x%02x0000640001ffffffffffff00%02x%s020100",
		       smac, (unsigned)op_class, (unsigned)channel,
		       (unsigned)(strlen(hex_ssid) / 2U), hex_ssid);
	if (hapd_cmd_request(lh, &lh->vaps[i], lh->cmd_buf,
			     lh->rx_buf, sizeof(lh->rx_buf)) <= 0)
		return ZMESH_ERR_IO;
	/* The answer is the number of the request, FAIL when the STA cannot do it */
	token = atoi(lh->rx_buf);
	if (token < 1 || token > 255)
		return ZMESH_ERR_UNSUPPORTED;
	*token_out = (uint8_t)token;
	return ZMESH_OK;
}

void zmeshd_local_hapd_pump_events(struct zmeshd_local_hapd *lh)
{
	size_t i;

	if (!lh)
		return;
	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		struct zmeshd_hapd_vap *v = &lh->vaps[i];
		if (!v->active || v->ev_fd < 0)
			continue;
		for (;;) {
			ssize_t n = recv(v->ev_fd, lh->rx_buf, sizeof(lh->rx_buf) - 1U,
					 MSG_DONTWAIT);
			if (n < 0) {
				if (errno == EAGAIN || errno == EWOULDBLOCK)
					break;
				close_vap_slot(v);
				lh->reconnects++;
				break;
			}
			if (n == 0)
				continue;
			lh->rx_buf[n] = '\0';
			dispatch_hapd_event_line(lh, i, lh->rx_buf);
		}
	}
}

ZMESH_NOINLINE
zmesh_err_t zmeshd_local_hapd_sync_neighbors(struct zmeshd_local_hapd *lh,
					     uint8_t radio_idx,
					     const struct zmesh_nr_entry_ir *entries,
					     size_t count)
{
	struct zmeshd_hapd_vap *v;
	size_t i, j;
	char bmac[18], hex_ssid[68];

	if (!lh || radio_idx >= ZMESHD_LOCAL_MAX_VAPS)
		return ZMESH_ERR_INVAL;
	v = &lh->vaps[radio_idx];
	if (!v->active || v->cmd_fd < 0)
		return ZMESH_ERR_IO;

	/* 0. On first sync after (re)start, prune pre-existing stale hostapd neighbors */
	if (!v->nr_boot_pruned && !v->is_twin) {
		if (hapd_cmd_request(lh, v, "SHOW_NEIGHBOR",
				     lh->rx_buf, sizeof(lh->rx_buf)) > 0 &&
		    strncmp(lh->rx_buf, "FAIL", 4U) != 0) {
			const char *line = lh->sta_buf;
			size_t slen = strnlen(lh->rx_buf, sizeof(lh->sta_buf) - 1U);

			memcpy(lh->sta_buf, lh->rx_buf, slen);
			lh->sta_buf[slen] = '\0';
			while (*line != '\0') {
				const char *eol = strchr(line, '\n');
				uint8_t nbss[6];

				if (parse_mac_prefix(line, nbss)) {
					bool keep = (!zmesh_mac_is_zero(lh->radios[radio_idx].bssid) &&
						     memcmp(nbss, lh->radios[radio_idx].bssid, 6U) == 0);
					for (j = 0U; !keep && entries && j < count && j < ZMESH_MAX_NR_ENTRIES; ++j) {
						if (memcmp(nbss, entries[j].bssid, 6U) == 0)
							keep = true;
					}
					if (!keep) {
						zmesh_format_mac(nbss, bmac);
						(void)snprintf(lh->cmd_buf, sizeof(lh->cmd_buf),
							       "REMOVE_NEIGHBOR %s", bmac);
						(void)hapd_cmd_request(lh, v, lh->cmd_buf,
								       lh->rx_buf, sizeof(lh->rx_buf));
						lh->nr_remove_calls++;
						if (!v->active)
							return ZMESH_ERR_IO;
					}
				}
				if (!eol)
					break;
				line = eol + 1;
			}
		}
		v->nr_boot_pruned = true;
	}

	/* 1. Differential REMOVE_NEIGHBOR for stale / offline BSSIDs (M2-R3) */
	for (i = 0U; i < v->pushed_count; ++i) {
		bool still_present = false;
		for (j = 0U; entries && j < count && j < ZMESH_MAX_NR_ENTRIES; ++j) {
			if (memcmp(v->pushed_bssids[i], entries[j].bssid, 6U) == 0) {
				still_present = true;
				break;
			}
		}
		if (!still_present) {
			zmesh_format_mac(v->pushed_bssids[i], bmac);
			(void)snprintf(lh->cmd_buf, sizeof(lh->cmd_buf),
				       "REMOVE_NEIGHBOR %s", bmac);
			(void)hapd_cmd_request(lh, v, lh->cmd_buf,
					       lh->rx_buf, sizeof(lh->rx_buf));
			lh->nr_remove_calls++;
			if (!v->active)
				return ZMESH_ERR_IO;
		}
	}

	/* 2. SET_NEIGHBOR <bssid> ssid=<hex_ssid> nr=<nr_hex26> (immune to quotes/spaces/UTF-8) */
	v->pushed_count = 0U;
	for (j = 0U; entries && j < count && v->pushed_count < ZMESH_MAX_NR_ENTRIES; ++j) {
		const struct zmesh_nr_entry_ir *e = &entries[j];
		if (!e->nr_hex26[0] || !e->ssid[0])
			continue;
		zmesh_format_mac(e->bssid, bmac);
		zmesh_ssid_to_hex(e->ssid, hex_ssid, sizeof(hex_ssid));
		(void)snprintf(lh->cmd_buf, sizeof(lh->cmd_buf),
			       "SET_NEIGHBOR %s ssid=%s nr=%s",
			       bmac, hex_ssid, e->nr_hex26);
		if (hapd_cmd_request(lh, v, lh->cmd_buf,
				     lh->rx_buf, sizeof(lh->rx_buf)) <= 0)
			return ZMESH_ERR_IO;
		lh->nr_set_calls++;
		memcpy(v->pushed_bssids[v->pushed_count++], e->bssid, 6U);
	}
	return ZMESH_OK;
}

ZMESH_NOINLINE
zmesh_err_t zmeshd_local_hapd_send_btm(struct zmeshd_local_hapd *lh,
				       const struct zmesh_roam_req_ir *req)
{
	size_t i, pos;
	int slot = -1;
	char smac[18], fallback[34];
	bool is_soft;
	int n;

	if (!lh || !req || zmesh_mac_is_zero(req->sta_mac) ||
	    req->cand_count > ZMESH_MAX_BTM_CANDS)
		return ZMESH_ERR_INVAL;

	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		if (!lh->vaps[i].active || !lh->radios[i].present)
			continue;
		if (!zmesh_mac_is_zero(req->src_bssid) &&
		    memcmp(lh->radios[i].bssid, req->src_bssid, 6U) == 0) {
			slot = (int)i;
			break;
		}
	}
	if (slot < 0) {
		for (i = 0U; i < lh->client_count; ++i) {
			if (memcmp(lh->clients[i].mac, req->sta_mac, 6U) == 0) {
				size_t k;
				for (k = 0U; k < ZMESHD_LOCAL_MAX_VAPS; ++k) {
					if (lh->vaps[k].active &&
					    memcmp(lh->radios[k].bssid, lh->clients[i].bssid, 6U) == 0) {
						slot = (int)k;
						break;
					}
				}
				break;
			}
		}
	}
	if (slot < 0)
		return ZMESH_ERR_NOENT;

	is_soft = ((req->steer_flags & ZMESH_STEER_F_SOFT) != 0U) &&
		  ((req->steer_flags & ZMESH_STEER_F_HARD) == 0U);
	zmesh_format_mac(req->sta_mac, smac);
	n = snprintf(lh->cmd_buf, sizeof(lh->cmd_buf),
		     "BSS_TM_REQ %s disassoc_imminent=%u disassoc_timer=%u abridged=1 pref=1",
		     smac, is_soft ? 0U : 1U,
		     is_soft ? 0U : (unsigned)(req->disassoc_timer ? req->disassoc_timer : 100U));
	if (n <= 0 || (size_t)n >= sizeof(lh->cmd_buf))
		return ZMESH_ERR_NOSPC;
	pos = (size_t)n;

	if (!req->cand_count) {
		uint8_t ch = req->dst_channel ? req->dst_channel : 36U;
		uint8_t band = (ch <= 14U) ? 0U : 1U;

		if (req->dst_op_class >= 131U && req->dst_op_class <= 137U)
			band = 2U;
		if (!zmesh_is_verified_unicast_bssid(req->dst_bssid) ||
		    zmesh_build_11k_nr_body(req->dst_bssid, band, ch, 80U, true, false,
					     false, 0U, NULL, 0U, fallback, sizeof(fallback)) != 13U)
			return ZMESH_ERR_INVAL;
	}
	for (i = 0U; i < (req->cand_count ? req->cand_count : 1U); ++i) {
		char arg[64];
		zmesh_err_t rc = zmesh_format_btm_neighbor(
			req->cand_count ? req->cand_nr_hex[i] : fallback,
			req->cand_count ? 0U : req->dst_op_class, arg, sizeof(arg));

		if (rc != ZMESH_OK)
			return rc;
		n = snprintf(lh->cmd_buf + pos, sizeof(lh->cmd_buf) - pos, " %s", arg);
		if (n <= 0 || (size_t)n >= sizeof(lh->cmd_buf) - pos)
			return ZMESH_ERR_NOSPC;
		pos += (size_t)n;
	}

	if (hapd_cmd_request(lh, &lh->vaps[slot], lh->cmd_buf,
			     lh->rx_buf, sizeof(lh->rx_buf)) <= 0)
		return ZMESH_ERR_IO;
	if (strncmp(lh->rx_buf, "OK", 2U) != 0)
		return ZMESH_ERR_IO;
	lh->btm_sent++;
	return ZMESH_OK;
}

void zmeshd_local_hapd_note_assoc(struct zmeshd_local_hapd *lh,
				  const uint8_t sta_mac[6],
				  const uint8_t bssid[6],
				  const char *ifname,
				  uint64_t now_ms)
{
	size_t i, slot = ZMESHD_LOCAL_RECENT_ASSOCS, oldest = 0U;

	if (!lh || !sta_mac || zmesh_mac_is_zero(sta_mac))
		return;
	for (i = 0U; i < ZMESHD_LOCAL_RECENT_ASSOCS; ++i) {
		if (lh->recent_assocs[i].used &&
		    memcmp(lh->recent_assocs[i].mac, sta_mac, 6U) == 0) {
			slot = i;
			break;
		}
		if (!lh->recent_assocs[i].used && slot == ZMESHD_LOCAL_RECENT_ASSOCS)
			slot = i;
		if (lh->recent_assocs[i].assoc_ms < lh->recent_assocs[oldest].assoc_ms)
			oldest = i;
	}
	if (slot == ZMESHD_LOCAL_RECENT_ASSOCS)
		slot = oldest;
	lh->recent_assocs[slot].used = true;
	memcpy(lh->recent_assocs[slot].mac, sta_mac, 6U);
	if (bssid)
		memcpy(lh->recent_assocs[slot].bssid, bssid, 6U);
	else
		memset(lh->recent_assocs[slot].bssid, 0, 6U);
	(void)snprintf(lh->recent_assocs[slot].ifname,
		       sizeof(lh->recent_assocs[slot].ifname),
		       "%s", ifname ? ifname : "");
	lh->recent_assocs[slot].assoc_ms = now_ms;
}

void zmeshd_local_hapd_clear_assoc(struct zmeshd_local_hapd *lh,
				   const uint8_t sta_mac[6],
				   const uint8_t opt_bssid[6])
{
	size_t i;
	bool has_bss;

	if (!lh || !sta_mac)
		return;
	has_bss = (opt_bssid != NULL && !zmesh_mac_is_zero(opt_bssid));
	for (i = 0U; i < ZMESHD_LOCAL_RECENT_ASSOCS; ++i) {
		if (!lh->recent_assocs[i].used)
			continue;
		if (memcmp(lh->recent_assocs[i].mac, sta_mac, 6U) != 0)
			continue;
		if (has_bss && memcmp(lh->recent_assocs[i].bssid, opt_bssid, 6U) != 0)
			continue;
		memset(&lh->recent_assocs[i], 0, sizeof(lh->recent_assocs[i]));
	}
}

bool zmeshd_local_hapd_is_recent_assoc(const struct zmeshd_local_hapd *lh,
				       const uint8_t sta_mac[6],
				       const char *opt_ifname,
				       uint64_t now_ms,
				       uint64_t window_ms)
{
	size_t i;
	bool has_if;

	if (!lh || !sta_mac || zmesh_mac_is_zero(sta_mac))
		return false;
	has_if = (opt_ifname != NULL && opt_ifname[0] != '\0');
	for (i = 0U; i < ZMESHD_LOCAL_RECENT_ASSOCS; ++i) {
		const struct zmeshd_local_assoc_rec *rec = &lh->recent_assocs[i];
		if (!rec->used || memcmp(rec->mac, sta_mac, 6U) != 0)
			continue;
		if (has_if && strcmp(rec->ifname, opt_ifname) != 0)
			continue;
		if (now_ms >= rec->assoc_ms && now_ms - rec->assoc_ms < window_ms)
			return true;
	}
	return false;
}

static ZMESH_NOINLINE bool kick_qsdk_sta_nonblock(const char *ifname, const char *smac)
{
	pid_t pid;
	int st = 0;
	unsigned waited = 0U;

	if (!ifname || !ifname[0] || !smac || !smac[0] ||
	    access("/usr/sbin/cfg80211tool", X_OK) != 0)
		return false;
	pid = fork();
	if (pid < 0)
		return false;
	if (pid == 0) {
		int dn = open("/dev/null", O_RDWR);
		char *argv[5];
		if (dn >= 0) {
			(void)dup2(dn, STDIN_FILENO);
			(void)dup2(dn, STDOUT_FILENO);
			(void)dup2(dn, STDERR_FILENO);
			if (dn > 2)
				(void)close(dn);
		}
		for (int fd = 3; fd < 64; ++fd) (void)close(fd);
		argv[0] = "/usr/sbin/cfg80211tool";
		argv[1] = (char *)ifname;
		argv[2] = "kickmac";
		argv[3] = (char *)smac;
		argv[4] = NULL;
		execv(argv[0], argv);
		_exit(127);
	}
	while (waited < 300U) {
		pid_t r = waitpid(pid, &st, WNOHANG);
		if (r == pid || r < 0)
			return (r == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
		(void)poll(NULL, 0, 10);
		waited += 10U;
	}
	(void)kill(pid, SIGKILL);
	(void)waitpid(pid, &st, 0);
	return false;
}

ZMESH_NOINLINE
zmesh_err_t zmeshd_local_hapd_del_client(struct zmeshd_local_hapd *lh,
					 const char *opt_ifname,
					 const uint8_t opt_bssid[6],
					 const uint8_t sta_mac[6])
{
	char smac[18];
	size_t i;
	uint8_t c = 0U;
	bool has_if, has_bss, kicked = false;

	if (!lh || !sta_mac || zmesh_mac_is_zero(sta_mac))
		return ZMESH_ERR_INVAL;

	has_if  = (opt_ifname != NULL && opt_ifname[0] != '\0');
	has_bss = (opt_bssid != NULL && !zmesh_mac_is_zero(opt_bssid));
	zmesh_format_mac(sta_mac, smac);

	for (i = 0U; i < ZMESHD_LOCAL_MAX_VAPS; ++i) {
		if (!lh->vaps[i].active)
			continue;
		if (has_if && strcmp(lh->vaps[i].ifname, opt_ifname) != 0)
			continue;
		if (!has_if && has_bss &&
		    memcmp(lh->radios[i].bssid, opt_bssid, 6U) != 0)
			continue;
		(void)snprintf(lh->cmd_buf, sizeof(lh->cmd_buf),
			       "DEAUTHENTICATE %s reason=3", smac);
		if (hapd_cmd_request(lh, &lh->vaps[i], lh->cmd_buf,
				     lh->rx_buf, sizeof(lh->rx_buf)) > 0 &&
		    strncmp(lh->rx_buf, "OK", 2U) == 0) {
			kicked = true;
		}
		if (!lh->vaps[i].is_twin &&
		    kick_qsdk_sta_nonblock(lh->vaps[i].ifname, smac)) {
			kicked = true;
		}
	}

	zmeshd_local_hapd_clear_assoc(lh, sta_mac, has_bss ? opt_bssid : NULL);
	while (c < lh->client_count) {
		if (memcmp(lh->clients[c].mac, sta_mac, 6U) == 0 &&
		    (!has_bss || memcmp(lh->clients[c].bssid, opt_bssid, 6U) == 0)) {
			if (c + 1U < lh->client_count) {
				memmove(&lh->clients[c], &lh->clients[c + 1U],
					(size_t)(lh->client_count - c - 1U) *
					sizeof(lh->clients[0]));
			}
			lh->client_count--;
		} else {
			c++;
		}
	}
	return kicked ? ZMESH_OK : ZMESH_ERR_NOENT;
}

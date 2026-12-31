/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * zmesh_onboard_fsm.c — 5-State Normative Anti-Force-Takeover Onboarding Gate
 *
 * Implements counter-proved rules FG-ZMA-07 .. FG-ZMA-12 & FG-ZMA-15:
 *   - FG-ZMA-07: /rom/etc/shadow vs /etc/shadow differential root hash comparison
 *                (supports QWRT pre-salted factory root hashes without false lock).
 *   - FG-ZMA-08: ext4 rootfs without /rom fails CLOSED to STANDALONE_LOCKED unless
 *                an explicit /etc/zmesh-factory-baseline sentinel exists.
 *   - FG-ZMA-09: sysupgrade -c / configured router detection across network (WAN/LAN),
 *                active /proc/net/route default gateway, wireless, dhcp (@host static
 *                leases), firewall (@redirect port forwards), and active VPN/proxy UCI.
 *   - FG-ZMA-10: OpenWrt 23.05/24.10 wifi-device.disabled='1' AND 25.12
 *                wifi-iface.disabled='1' dual-generation awareness.
 *   - FG-ZMA-15: Xiaomi MiWiFi authoritative /etc/xiaoqiang_version +
 *                /etc/config/xiaoqiang (INITTED / CONFIGURED / NETMODE).
 *
 * Strictly POSIX C11, zero heap allocations, zero float/double, .su <= 1024 B.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "zmesh_onboard_fsm.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

const char *zmesh_onboard_state_name(zmesh_onboard_state_t st)
{
	switch (st) {
	case ZMESH_ONBOARD_YIELDED_CONTROLLER:   return "yielded_controller";
	case ZMESH_ONBOARD_BOUND_AGENT:          return "bound_agent";
	case ZMESH_ONBOARD_PAIRING_WINDOW_120S:  return "pairing_window_120s";
	case ZMESH_ONBOARD_FACTORY_UNCONFIGURED: return "factory_unconfigured";
	case ZMESH_ONBOARD_STANDALONE_LOCKED:    return "standalone_locked";
	default:                                 return "standalone_locked";
	}
}

const char *zmesh_os_flavor_name(zmesh_os_flavor_t fl)
{
	switch (fl) {
	case ZMESH_OS_OPENWRT: return "openwrt";
	case ZMESH_OS_QWRT:    return "qwrt";
	case ZMESH_OS_MIWIFI:  return "miwifi";
	default:               return "openwrt";
	}
}

static void fsm_mk_path(const char *root_prefix, char *dst, size_t cap, const char *rel)
{
	if (root_prefix && root_prefix[0]) {
		size_t rplen = strlen(root_prefix);
		if (strncmp(rel, root_prefix, rplen) == 0 &&
		    (rel[rplen] == '/' || rel[rplen] == '\0')) {
			(void)snprintf(dst, cap, "%.240s", rel);
			return;
		}
		(void)snprintf(dst, cap, "%.95s%s%.140s",
			       root_prefix, (rel[0] == '/') ? "" : "/", rel);
	} else {
		(void)snprintf(dst, cap, "%.240s", rel);
	}
}

static bool fsm_file_exists(const char *root_prefix, const char *rel)
{
	char path[256];

	fsm_mk_path(root_prefix, path, sizeof(path), rel);
	return access(path, F_OK) == 0;
}

static bool fsm_dir_exists(const char *root_prefix, const char *rel)
{
	char path[256];
	struct stat st;

	fsm_mk_path(root_prefix, path, sizeof(path), rel);
	return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool fsm_read_first_line(const char *path, char *buf, size_t cap)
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
	for (size_t i = 0U; i < n; ++i) {
		if (buf[i] == '\n' || buf[i] == '\r') {
			buf[i] = '\0';
			n = i;
			break;
		}
	}
	while (n > 0U && (buf[n - 1U] == ' ' || buf[n - 1U] == '\t'))
		buf[--n] = '\0';
	return n > 0U;
}

static void fsm_strip_quotes(char *s)
{
	size_t len;

	if (!s)
		return;
	len = strlen(s);
	while (len > 0U && (s[len - 1U] == '\r' || s[len - 1U] == '\n' ||
			    s[len - 1U] == ' ' || s[len - 1U] == '\t'))
		s[--len] = '\0';
	if (len >= 2U && ((s[0] == '\'' && s[len - 1U] == '\'') ||
			  (s[0] == '"' && s[len - 1U] == '"'))) {
		memmove(s, s + 1, len - 2U);
		s[len - 2U] = '\0';
	}
}

static bool fsm_parse_uci_line(const char *line, char *t1, size_t s1,
			       char *t2, size_t s2, char *rest, size_t sr)
{
	const char *p = line;
	size_t n;

	t1[0] = t2[0] = rest[0] = '\0';
	while (*p == ' ' || *p == '\t')
		p++;
	if (!*p || *p == '#')
		return false;
	n = 0U;
	while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
		if (n + 1U < s1)
			t1[n++] = *p;
		p++;
	}
	t1[n] = '\0';
	while (*p == ' ' || *p == '\t')
		p++;
	n = 0U;
	while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
		if (n + 1U < s2)
			t2[n++] = *p;
		p++;
	}
	t2[n] = '\0';
	while (*p == ' ' || *p == '\t')
		p++;
	(void)snprintf(rest, sr, "%s", p);
	fsm_strip_quotes(t2);
	fsm_strip_quotes(rest);
	return t1[0] != '\0';
}

static bool fsm_opt_false(const char *s)
{
	return s && (strcmp(s, "0") == 0 || strcasecmp(s, "false") == 0 ||
		     strcasecmp(s, "no") == 0 || strcasecmp(s, "off") == 0 ||
		     strcasecmp(s, "disabled") == 0);
}

static bool fsm_has_ci_substr(const char *hay, const char *needle)
{
	size_t nlen;

	if (!hay || !needle || !needle[0])
		return false;
	nlen = strlen(needle);
	for (; *hay; ++hay) {
		if (strncasecmp(hay, needle, nlen) == 0)
			return true;
	}
	return false;
}

static bool fsm_read_uci_opt(const char *root_prefix, const char *cfg_rel,
			     const char *opt_name, char *out, size_t cap)
{
	char path[256], line[256], t1[24], t2[48], rest[128];
	FILE *fp;

	if (!opt_name || !out || cap < 2U)
		return false;
	out[0] = '\0';
	fsm_mk_path(root_prefix, path, sizeof(path), cfg_rel);
	fp = fopen(path, "rb");
	if (!fp)
		return false;
	while (fgets(line, sizeof(line), fp) != NULL) {
		if (!fsm_parse_uci_line(line, t1, sizeof(t1), t2, sizeof(t2),
					rest, sizeof(rest)))
			continue;
		if (strcmp(t1, "option") == 0 && strcmp(t2, opt_name) == 0) {
			(void)snprintf(out, cap, "%.*s", (int)(cap - 1U), rest);
			fclose(fp);
			return true;
		}
	}
	fclose(fp);
	return false;
}

static bool fsm_read_mesh_opt(const char *root_prefix, const char *opt_name,
			      char *out, size_t cap)
{
	if (fsm_read_uci_opt(root_prefix, "/etc/config/zmesh", opt_name, out, cap))
		return true;
	return fsm_read_uci_opt(root_prefix, "/etc/config/zte_mesh", opt_name, out, cap);
}

static zmesh_os_flavor_t detect_os_flavor(const char *root_prefix)
{
	char path[256], line[192];
	FILE *fp;

	if (fsm_file_exists(root_prefix, "/etc/xiaoqiang_version") ||
	    fsm_file_exists(root_prefix, "/etc/config/xiaoqiang"))
		return ZMESH_OS_MIWIFI;

	fsm_mk_path(root_prefix, path, sizeof(path), "/etc/openwrt_release");
	fp = fopen(path, "rb");
	if (fp) {
		while (fgets(line, sizeof(line), fp) != NULL) {
			if (fsm_has_ci_substr(line, "QWRT")) {
				fclose(fp);
				return ZMESH_OS_QWRT;
			}
		}
		fclose(fp);
	}
	if (fsm_file_exists(root_prefix, "/etc/Wireless/l1profile.dat") ||
	    fsm_file_exists(root_prefix, "/etc/config/aimesh"))
		return ZMESH_OS_QWRT;
	return ZMESH_OS_OPENWRT;
}

/*
 * Check pair_window file in work_dir (supports `until_ms=<mono_ms>` primary
 * and `expire_mono=<mono_sec>` fallback so C CLI & shell scripts never drift).
 */
static bool check_pair_window(const char *root_prefix, const char *work_dir,
			      uint64_t now_ms, uint32_t *rem_sec_out)
{
	const char *wd = (work_dir && work_dir[0]) ? work_dir : "/tmp/zmesh-agent";
	char rel[160], path[256], line[64];
	unsigned long long until_ms = 0ULL;

	if (rem_sec_out)
		*rem_sec_out = 0U;
	(void)snprintf(rel, sizeof(rel), "%.120s/pair_window", wd);
	fsm_mk_path(root_prefix, path, sizeof(path), rel);
	if (!fsm_read_first_line(path, line, sizeof(line)))
		return false;

	if (strncmp(line, "until_ms=", 9U) == 0) {
		until_ms = strtoull(line + 9, NULL, 10);
	} else if (strncmp(line, "expire_mono=", 12U) == 0) {
		until_ms = strtoull(line + 12, NULL, 10) * 1000ULL;
	} else {
		return false;
	}

	if (until_ms <= (unsigned long long)now_ms) {
		(void)unlink(path);
		return false;
	}
	if (rem_sec_out) {
		uint64_t diff = (uint64_t)until_ms - now_ms;
		uint64_t rem = (diff + 999ULL) / 1000ULL;
		*rem_sec_out = (rem > 0ULL) ? (uint32_t)rem : 1U;
	}
	return true;
}

static bool check_binding_file(const char *root_prefix, const char *work_dir)
{
	const char *wd = (work_dir && work_dir[0]) ? work_dir : "/tmp/zmesh-agent";
	char rel[160], path[256], line[96];

	(void)snprintf(rel, sizeof(rel), "%.120s/binding.state", wd);
	fsm_mk_path(root_prefix, path, sizeof(path), rel);
	if (fsm_read_first_line(path, line, sizeof(line)) &&
	    strncmp(line, "bound=1", 7U) == 0)
		return true;

	fsm_mk_path(root_prefix, path, sizeof(path), "/data/zmesh-agent/binding.state");
	if (fsm_read_first_line(path, line, sizeof(line)) &&
	    strncmp(line, "bound=1", 7U) == 0)
		return true;
	return false;
}

static bool check_lan_fttr_slave(const char *root_prefix)
{
	char path[256], line[256], t1[24], t2[32], rest[128];
	bool in_lan = false;
	FILE *fp;

	fsm_mk_path(root_prefix, path, sizeof(path), "/etc/config/network");
	fp = fopen(path, "rb");
	if (!fp)
		return false;
	while (fgets(line, sizeof(line), fp) != NULL) {
		if (!fsm_parse_uci_line(line, t1, sizeof(t1), t2, sizeof(t2),
					rest, sizeof(rest)))
			continue;
		if (strcmp(t1, "config") == 0) {
			in_lan = (strcmp(t2, "interface") == 0 && strcmp(rest, "lan") == 0);
			continue;
		}
		if (in_lan && strcmp(t1, "option") == 0 &&
		    strcmp(t2, "fttr_slave") == 0 && zmesh_uci_opt_true(rest)) {
			fclose(fp);
			return true;
		}
	}
	fclose(fp);
	return false;
}

static __attribute__((noinline)) bool
check_active_wan_default_route(const char *root_prefix, const char *bridge)
{
	char path[256], line[256];
	char iface[32], dest[32], gw[32], mask[32];
	const char *br = (bridge && bridge[0]) ? bridge : "br-lan";
	unsigned int flags = 0U;
	bool first = true;
	FILE *fp;

	fsm_mk_path(root_prefix, path, sizeof(path), "/proc/net/route");
	fp = fopen(path, "rb");
	if (!fp)
		return false;
	while (fgets(line, sizeof(line), fp) != NULL) {
		if (first) {
			first = false;
			continue;
		}
		if (sscanf(line, "%31s %31s %31s %x %*s %*s %*s %31s",
			   iface, dest, gw, &flags, mask) != 5)
			continue;
		if (strcmp(dest, "00000000") != 0 || strcmp(mask, "00000000") != 0)
			continue;
		if ((flags & 3U) != 3U)
			continue;
		if (strcmp(iface, "lo") == 0 || strcmp(iface, br) == 0 ||
		    fsm_has_ci_substr(iface, "mgmt"))
			continue;
		fclose(fp);
		return true;
	}
	fclose(fp);
	return false;
}

static bool factory_ssid_matches(const char *ssid, bool allow_suffix)
{
	static const char *const k_pfx[] = {
		"ZWRT", "OpenWrt", "ImmortalWrt", "QWRT", "LEDE", "ZMesh", "Xiaomi", "Redmi"
	};
	size_t i;

	if (!ssid || !ssid[0])
		return allow_suffix;
	for (i = 0U; i < sizeof(k_pfx) / sizeof(k_pfx[0]); ++i) {
		size_t plen = strlen(k_pfx[i]);
		if (strncasecmp(ssid, k_pfx[i], plen) == 0) {
			char next = ssid[plen];
			if (next == '\0' || (allow_suffix && (next == '-' || next == '_' || next == ' ')))
				return true;
		}
	}
	return false;
}

bool zmesh_onboard_default_ssid(const char *ssid)
{
	return factory_ssid_matches(ssid, false);
}

/*
 * FG-ZMA-10: Dual-generation OpenWrt wireless check.
 * Tracks `wifi-device` disabled state (OpenWrt 23.05/24.10) AND `wifi-iface`
 * disabled state (OpenWrt 25.12 commit 4305911).
 */
struct fsm_wdev {
	char name[24];
	bool disabled;
};

static __attribute__((noinline)) bool
has_custom_openwrt_wireless(const char *root_prefix, char *reason, size_t rsz)
{
	struct fsm_wdev devs[8];
	size_t dev_cnt = 0U;
	char path[256], line[256], t1[24], t2[32], rest[128];
	FILE *fp;

	fsm_mk_path(root_prefix, path, sizeof(path), "/etc/config/wireless");
	fp = fopen(path, "rb");
	if (!fp)
		return false;

	memset(devs, 0, sizeof(devs));
	/* Pass 1: collect wifi-device disabled flags */
	{
		int cur_dev = -1;
		while (fgets(line, sizeof(line), fp) != NULL) {
			if (!fsm_parse_uci_line(line, t1, sizeof(t1), t2, sizeof(t2),
						rest, sizeof(rest)))
				continue;
			if (strcmp(t1, "config") == 0) {
				if (strcmp(t2, "wifi-device") == 0 && rest[0] && dev_cnt < 8U) {
					cur_dev = (int)dev_cnt++;
					(void)snprintf(devs[cur_dev].name,
						       sizeof(devs[cur_dev].name), "%.23s", rest);
					devs[cur_dev].disabled = false;
				} else {
					cur_dev = -1;
				}
				continue;
			}
			if (cur_dev >= 0 && strcmp(t1, "option") == 0 &&
			    strcmp(t2, "disabled") == 0) {
				devs[cur_dev].disabled = zmesh_uci_opt_true(rest);
			}
		}
	}

	/* Pass 2: inspect wifi-iface sections */
	rewind(fp);
	{
		bool in_iface = false, if_disabled = false;
		char dev_ref[24] = "", ssid[64] = "", key[64] = "";

		for (;;) {
			bool eof = (fgets(line, sizeof(line), fp) == NULL);
			bool new_sec = false;

			if (!eof) {
				if (!fsm_parse_uci_line(line, t1, sizeof(t1), t2, sizeof(t2),
							rest, sizeof(rest)))
					continue;
				new_sec = (strcmp(t1, "config") == 0);
			}
			if (eof || new_sec) {
				if (in_iface) {
					bool dev_dis = false;
					for (size_t i = 0U; i < dev_cnt; ++i) {
						if (strcmp(devs[i].name, dev_ref) == 0) {
							dev_dis = devs[i].disabled;
							break;
						}
					}
					if (!if_disabled && !dev_dis) {
						if (key[0] != '\0') {
							fclose(fp);
							(void)snprintf(reason, rsz,
								       "normal mode: custom wireless key");
							return true;
						}
						if (ssid[0] != '\0' && !factory_ssid_matches(ssid, true)) {
							fclose(fp);
							(void)snprintf(reason, rsz,
								       "normal mode: custom wireless ssid");
							return true;
						}
					} else if (key[0] != '\0' && ssid[0] != '\0' &&
						   !factory_ssid_matches(ssid, true)) {
						/* User configured custom SSID+Key then disabled Wi-Fi */
						fclose(fp);
						(void)snprintf(reason, rsz,
							       "normal mode: custom wireless key");
						return true;
					}
				}
				if (eof)
					break;
				in_iface = (strcmp(t2, "wifi-iface") == 0);
				if_disabled = false;
				dev_ref[0] = ssid[0] = key[0] = '\0';
				continue;
			}
			if (!in_iface || strcmp(t1, "option") != 0)
				continue;
			if (strcmp(t2, "disabled") == 0)
				if_disabled = zmesh_uci_opt_true(rest);
			else if (strcmp(t2, "device") == 0)
				(void)snprintf(dev_ref, sizeof(dev_ref), "%.23s", rest);
			else if (strcmp(t2, "ssid") == 0)
				(void)snprintf(ssid, sizeof(ssid), "%.63s", rest);
			else if (strcmp(t2, "key") == 0)
				(void)snprintf(key, sizeof(key), "%.63s", rest);
		}
	}
	fclose(fp);
	return false;
}

static bool is_ignored_wan_sec(const char *name)
{
	if (!name || !name[0])
		return true;
	if (strcasecmp(name, "loopback") == 0 || strcasecmp(name, "lan") == 0)
		return true;
	if (strncasecmp(name, "lan", 3U) == 0 &&
	    (name[3] == '\0' || name[3] == '_' || name[3] == '6'))
		return true;
	if (strncasecmp(name, "zte_iptv", 8U) == 0 || strncasecmp(name, "iptv", 4U) == 0 ||
	    strncasecmp(name, "tr069", 5U) == 0 || strncasecmp(name, "voip", 4U) == 0)
		return true;
	if (fsm_has_ci_substr(name, "mgmt"))
		return true;
	return false;
}

static bool read_rom_lan_ip(const char *root_prefix, char *ip_out, size_t cap)
{
	char path[256], line[256], t1[24], t2[32], rest[128];
	bool in_lan = false;
	FILE *fp;

	(void)snprintf(ip_out, cap, "192.168.1.1");
	fsm_mk_path(root_prefix, path, sizeof(path), "/rom/etc/config/network");
	fp = fopen(path, "rb");
	if (!fp)
		return false;
	while (fgets(line, sizeof(line), fp) != NULL) {
		if (!fsm_parse_uci_line(line, t1, sizeof(t1), t2, sizeof(t2),
					rest, sizeof(rest)))
			continue;
		if (strcmp(t1, "config") == 0) {
			in_lan = (strcmp(t2, "interface") == 0 && strcmp(rest, "lan") == 0);
			continue;
		}
		if (in_lan && strcmp(t1, "option") == 0 &&
		    strcmp(t2, "ipaddr") == 0 && rest[0]) {
			(void)snprintf(ip_out, cap, "%.*s", (int)(cap - 1U), rest);
			fclose(fp);
			return true;
		}
	}
	fclose(fp);
	return false;
}

static __attribute__((noinline)) bool
has_custom_openwrt_network(const char *root_prefix, char *reason, size_t rsz)
{
	char path[256], line[256], t1[24], t2[32], rest[128];
	char def_lan_ip[48], sec_name[32], proto[20], ipaddr[48], gateway[48];
	bool in_iface = false, off = false, mgmt = false, fttr_slave = false;
	FILE *fp;

	(void)read_rom_lan_ip(root_prefix, def_lan_ip, sizeof(def_lan_ip));
	fsm_mk_path(root_prefix, path, sizeof(path), "/etc/config/network");
	fp = fopen(path, "rb");
	if (!fp)
		return false;

	sec_name[0] = proto[0] = ipaddr[0] = gateway[0] = '\0';
	for (;;) {
		bool eof = (fgets(line, sizeof(line), fp) == NULL);
		bool new_sec = false;

		if (!eof) {
			if (!fsm_parse_uci_line(line, t1, sizeof(t1), t2, sizeof(t2),
						rest, sizeof(rest)))
				continue;
			new_sec = (strcmp(t1, "config") == 0);
		}
		if (eof || new_sec) {
			if (in_iface) {
				if (strcmp(proto, "wireguard") == 0 ||
				    strcmp(proto, "openvpn") == 0 ||
				    strcmp(proto, "l2tp") == 0 ||
				    strcmp(proto, "pptp") == 0) {
					fclose(fp);
					(void)snprintf(reason, rsz,
						       "normal mode: active vpn/proxy config");
					return true;
				}
				if (strcmp(sec_name, "lan") == 0 && !fttr_slave) {
					if (gateway[0] != '\0') {
						fclose(fp);
						(void)snprintf(reason, rsz,
							       "normal mode: lan gateway configured");
						return true;
					}
					if ((proto[0] == '\0' || strcmp(proto, "static") == 0) &&
					    ipaddr[0] != '\0' && strcmp(ipaddr, def_lan_ip) != 0) {
						fclose(fp);
						(void)snprintf(reason, rsz,
							       "normal mode: custom lan ip");
						return true;
					}
				} else if (!is_ignored_wan_sec(sec_name) && !off && !mgmt &&
					   (strcmp(proto, "pppoe") == 0 ||
					    strcmp(proto, "static") == 0)) {
					fclose(fp);
					(void)snprintf(reason, rsz,
						       "normal mode: configured wan (%s)", proto);
					return true;
				}
			}
			if (eof)
				break;
			in_iface = (strcmp(t2, "interface") == 0);
			(void)snprintf(sec_name, sizeof(sec_name), "%.31s", rest);
			proto[0] = ipaddr[0] = gateway[0] = '\0';
			off = mgmt = fttr_slave = false;
			continue;
		}
		if (!in_iface || strcmp(t1, "option") != 0)
			continue;
		if (strcmp(t2, "proto") == 0)
			(void)snprintf(proto, sizeof(proto), "%.19s", rest);
		else if (strcmp(t2, "ipaddr") == 0)
			(void)snprintf(ipaddr, sizeof(ipaddr), "%.47s", rest);
		else if (strcmp(t2, "gateway") == 0)
			(void)snprintf(gateway, sizeof(gateway), "%.47s", rest);
		else if (strcmp(t2, "fttr_slave") == 0)
			fttr_slave = zmesh_uci_opt_true(rest);
		else if ((strcmp(t2, "auto") == 0 || strcmp(t2, "defaultroute") == 0) &&
			 fsm_opt_false(rest))
			off = true;
		else if (strcmp(t2, "disabled") == 0 && zmesh_uci_opt_true(rest))
			off = true;
		else if ((strcmp(t2, "zte_pon_mgmt") == 0 || strcmp(t2, "zte_fttr_mgmt") == 0) &&
			 zmesh_uci_opt_true(rest))
			mgmt = true;
	}
	fclose(fp);
	return false;
}

/* FG-ZMA-09: Detect DHCP static leases, firewall redirects, or enabled VPN/proxy */
static bool has_uci_section_type(const char *root_prefix, const char *cfg_rel,
				 const char *sec_type)
{
	char path[256], line[256], t1[24], t2[32], rest[128];
	FILE *fp;

	fsm_mk_path(root_prefix, path, sizeof(path), cfg_rel);
	fp = fopen(path, "rb");
	if (!fp)
		return false;
	while (fgets(line, sizeof(line), fp) != NULL) {
		if (!fsm_parse_uci_line(line, t1, sizeof(t1), t2, sizeof(t2),
					rest, sizeof(rest)))
			continue;
		if (strcmp(t1, "config") == 0 && strcmp(t2, sec_type) == 0) {
			fclose(fp);
			return true;
		}
	}
	fclose(fp);
	return false;
}

static __attribute__((noinline)) bool
has_custom_services_or_rules(const char *root_prefix, char *reason, size_t rsz)
{
	static const char *const k_proxy_cfgs[] = {
		"/etc/config/openclash",
		"/etc/config/passwall",
		"/etc/config/passwall2",
		"/etc/config/homeproxy",
		"/etc/config/shadowsocksr",
		"/etc/config/tailscale",
		"/etc/config/zerotier"
	};
	char val[16];

	if (has_uci_section_type(root_prefix, "/etc/config/dhcp", "host")) {
		(void)snprintf(reason, rsz, "normal mode: custom dhcp static host");
		return true;
	}
	if (has_uci_section_type(root_prefix, "/etc/config/firewall", "redirect")) {
		(void)snprintf(reason, rsz, "normal mode: custom firewall redirect");
		return true;
	}
	for (size_t i = 0U; i < sizeof(k_proxy_cfgs) / sizeof(k_proxy_cfgs[0]); ++i) {
		if (fsm_read_uci_opt(root_prefix, k_proxy_cfgs[i], "enabled",
				     val, sizeof(val)) && zmesh_uci_opt_true(val)) {
			(void)snprintf(reason, rsz, "normal mode: active vpn/proxy config");
			return true;
		}
		if (fsm_read_uci_opt(root_prefix, k_proxy_cfgs[i], "enable",
				     val, sizeof(val)) && zmesh_uci_opt_true(val)) {
			(void)snprintf(reason, rsz, "normal mode: active vpn/proxy config");
			return true;
		}
	}
	return false;
}

static bool extract_root_shadow_hash(const char *path, char *hash_out, size_t cap)
{
	char line[256];
	FILE *fp;

	hash_out[0] = '\0';
	fp = fopen(path, "rb");
	if (!fp)
		return false;
	while (fgets(line, sizeof(line), fp) != NULL) {
		const char *p, *q;
		size_t hlen;

		if (strncmp(line, "root:", 5U) != 0)
			continue;
		p = line + 5;
		q = strchr(p, ':');
		if (!q)
			break;
		hlen = (size_t)(q - p);
		if (hlen >= cap)
			hlen = cap - 1U;
		memcpy(hash_out, p, hlen);
		hash_out[hlen] = '\0';
		fclose(fp);
		return true;
	}
	fclose(fp);
	return false;
}

/*
 * FG-ZMA-07 & FG-ZMA-08:
 *   - If /rom/etc/shadow exists, compare live root hash against /rom/etc/shadow.
 *     QWRT factory-salted root password matches /rom -> NOT user-modified!
 *   - If /proc/mounts shows ext4 rootfs without /rom and without
 *     /etc/zmesh-factory-baseline -> Fail-Closed (STANDALONE_LOCKED)!
 */
static bool is_ext4_rootfs_without_rom(const char *root_prefix)
{
	char path[256], line[256];
	FILE *fp;

	if (fsm_dir_exists(root_prefix, "/rom"))
		return false;
	fsm_mk_path(root_prefix, path, sizeof(path), "/proc/mounts");
	fp = fopen(path, "rb");
	if (!fp)
		return false;
	while (fgets(line, sizeof(line), fp) != NULL) {
		char dev[64], mnt[64], fstype[32];
		if (sscanf(line, "%63s %63s %31s", dev, mnt, fstype) == 3 &&
		    strcmp(mnt, "/") == 0) {
			if (strcmp(fstype, "ext4") == 0 || strcmp(fstype, "f2fs") == 0 ||
			    strcmp(fstype, "btrfs") == 0 || strcmp(fstype, "xfs") == 0) {
				fclose(fp);
				return true;
			}
		}
	}
	fclose(fp);
	return false;
}

static __attribute__((noinline)) bool
has_modified_root_password(const char *root_prefix)
{
	char cur_path[256], rom_path[256];
	char cur_hash[144], rom_hash[144];
	size_t hlen;

	fsm_mk_path(root_prefix, cur_path, sizeof(cur_path), "/etc/shadow");
	if (!extract_root_shadow_hash(cur_path, cur_hash, sizeof(cur_hash)))
		return false;

	fsm_mk_path(root_prefix, rom_path, sizeof(rom_path), "/rom/etc/shadow");
	if (extract_root_shadow_hash(rom_path, rom_hash, sizeof(rom_hash))) {
		/* Differential check (FG-ZMA-07): identical to /rom means factory state */
		return strcmp(cur_hash, rom_hash) != 0;
	}

	hlen = strlen(cur_hash);
	return (hlen >= 3U && cur_hash[0] != '*' && cur_hash[0] != '!');
}

/* FG-ZMA-15: Authoritative Xiaomi MiWiFi / XiaoQiang state evaluator */
static __attribute__((noinline)) void
evaluate_miwifi_state(const char *root_prefix,
		      const char *bridge,
		      struct zmesh_onboard_verdict *out)
{
	char initted[24] = "", configured[24] = "", netmode[32] = "";

	(void)fsm_read_uci_opt(root_prefix, "/etc/config/xiaoqiang",
			       "INITTED", initted, sizeof(initted));
	(void)fsm_read_uci_opt(root_prefix, "/etc/config/xiaoqiang",
			       "CONFIGURED", configured, sizeof(configured));
	(void)fsm_read_uci_opt(root_prefix, "/etc/config/xiaoqiang",
			       "NETMODE", netmode, sizeof(netmode));

	if (strcasecmp(netmode, "whc_cap") == 0 || strcasecmp(netmode, "cap") == 0) {
		out->state = ZMESH_ONBOARD_YIELDED_CONTROLLER;
		out->adopt_allowed = false;
		(void)snprintf(out->reason, sizeof(out->reason),
			       "miwifi NETMODE=%s controller", netmode);
		return;
	}
	if (strcasecmp(netmode, "zmesh_agent") == 0) {
		out->state = ZMESH_ONBOARD_BOUND_AGENT;
		out->adopt_allowed = true;
		(void)snprintf(out->reason, sizeof(out->reason), "miwifi bound zmesh_agent");
		return;
	}
	if (zmesh_uci_opt_true(initted) || zmesh_uci_opt_true(configured) || netmode[0] != '\0') {
		out->state = ZMESH_ONBOARD_STANDALONE_LOCKED;
		out->adopt_allowed = false;
		(void)snprintf(out->reason, sizeof(out->reason),
			       "miwifi configured (INITTED=%s NETMODE=%s)",
			       initted[0] ? initted : "0",
			       netmode[0] ? netmode : "router");
		return;
	}
	if (check_active_wan_default_route(root_prefix, bridge)) {
		out->state = ZMESH_ONBOARD_STANDALONE_LOCKED;
		out->adopt_allowed = false;
		(void)snprintf(out->reason, sizeof(out->reason),
			       "normal mode: active wan route");
		return;
	}

	out->state = ZMESH_ONBOARD_FACTORY_UNCONFIGURED;
	out->adopt_allowed = true;
	(void)snprintf(out->reason, sizeof(out->reason),
		       "miwifi factory unconfigured (INITTED=0)");
}

void zmesh_onboard_evaluate(const char *root_prefix,
			    const char *work_dir,
			    const char *bridge,
			    bool fttrd_master_active,
			    uint64_t now_ms,
			    struct zmesh_onboard_verdict *out)
{
	char en[24], role[24], slave[24], onb[24];
	uint32_t rem = 0U;
	bool is_slave, is_agent_role;

	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	out->state = ZMESH_ONBOARD_STANDALONE_LOCKED;
	out->os_flavor = detect_os_flavor(root_prefix);
	out->has_rom_baseline = fsm_dir_exists(root_prefix, "/rom");
	out->is_ext4_no_rom = is_ext4_rootfs_without_rom(root_prefix);

	/* 1. Local prplMesh or active FTTR OLT Master ALWAYS yields */
	if (fsm_read_uci_opt(root_prefix, "/etc/config/prplmesh", "enabled",
			     en, sizeof(en)) && strcmp(en, "1") == 0) {
		out->state = ZMESH_ONBOARD_YIELDED_CONTROLLER;
		(void)snprintf(out->reason, sizeof(out->reason), "local prplmesh enabled");
		return;
	}
	if (fttrd_master_active) {
		out->state = ZMESH_ONBOARD_YIELDED_CONTROLLER;
		(void)snprintf(out->reason, sizeof(out->reason), "local zte-fttrd active Master");
		return;
	}
	if (out->os_flavor == ZMESH_OS_MIWIFI) {
		char nm[32] = "";
		if (fsm_read_uci_opt(root_prefix, "/etc/config/xiaoqiang", "NETMODE",
				     nm, sizeof(nm)) &&
		    (strcasecmp(nm, "whc_cap") == 0 || strcasecmp(nm, "cap") == 0)) {
			out->state = ZMESH_ONBOARD_YIELDED_CONTROLLER;
			(void)snprintf(out->reason, sizeof(out->reason),
				       "miwifi NETMODE=%s controller", nm);
			return;
		}
	}

	/* 2. Active 120s physical button / --open-pair pairing window */
	if (check_pair_window(root_prefix, work_dir, now_ms, &rem)) {
		out->state = ZMESH_ONBOARD_PAIRING_WINDOW_120S;
		out->adopt_allowed = true;
		out->pair_window_active = true;
		out->pair_remaining_sec = rem;
		(void)snprintf(out->reason, sizeof(out->reason),
			       "pairing window active (%us)", (unsigned)rem);
		return;
	}

	/* 3. Explicit user_disabled / agent_disabled yields when pair window is closed */
	if (fsm_read_mesh_opt(root_prefix, "user_disabled", en, sizeof(en)) &&
	    zmesh_uci_opt_true(en)) {
		out->state = ZMESH_ONBOARD_YIELDED_CONTROLLER;
		(void)snprintf(out->reason, sizeof(out->reason), "local zmesh user_disabled=1");
		return;
	}
	if (fsm_read_mesh_opt(root_prefix, "agent_disabled", en, sizeof(en)) &&
	    zmesh_uci_opt_true(en)) {
		out->state = ZMESH_ONBOARD_YIELDED_CONTROLLER;
		(void)snprintf(out->reason, sizeof(out->reason), "local zmesh agent_disabled=1");
		return;
	}

	/* 4. Persisted Bound Agent role */
	is_slave = (fsm_read_mesh_opt(root_prefix, "fttr_slave", slave, sizeof(slave)) &&
		    strcmp(slave, "1") == 0) ||
		   check_lan_fttr_slave(root_prefix);
	is_agent_role = fsm_read_uci_opt(root_prefix, "/etc/config/zmesh", "role",
					 role, sizeof(role)) &&
			strcmp(role, "agent") == 0;
	if (is_slave || check_binding_file(root_prefix, work_dir)) {
		out->state = ZMESH_ONBOARD_BOUND_AGENT;
		out->adopt_allowed = true;
		(void)snprintf(out->reason, sizeof(out->reason), "bound agent ready");
		return;
	}
	if (is_agent_role) {
		onb[0] = '\0';
		(void)fsm_read_uci_opt(root_prefix, "/etc/config/zmesh", "onboard_state",
				       onb, sizeof(onb));
		if (strcmp(onb, "unconfigured") == 0) {
			out->state = ZMESH_ONBOARD_FACTORY_UNCONFIGURED;
			out->adopt_allowed = true;
			(void)snprintf(out->reason, sizeof(out->reason),
				       "factory unconfigured agent");
		} else {
			out->state = ZMESH_ONBOARD_BOUND_AGENT;
			out->adopt_allowed = true;
			(void)snprintf(out->reason, sizeof(out->reason), "role=agent ready");
		}
		return;
	}

	/* 5. Local ZMesh / ZTE-Mesh controller disabled or configured */
	if (fsm_read_uci_opt(root_prefix, "/etc/config/zmesh", "enabled",
			     en, sizeof(en)) && strcmp(en, "0") == 0) {
		out->state = ZMESH_ONBOARD_YIELDED_CONTROLLER;
		(void)snprintf(out->reason, sizeof(out->reason), "local zmesh enabled=0");
		return;
	}
	if (fsm_read_uci_opt(root_prefix, "/etc/config/zte_mesh", "enabled",
			     en, sizeof(en)) && strcmp(en, "1") == 0 &&
	    fsm_read_uci_opt(root_prefix, "/etc/config/zte_mesh", "role",
			     role, sizeof(role)) && strcmp(role, "controller") == 0) {
		out->state = ZMESH_ONBOARD_YIELDED_CONTROLLER;
		(void)snprintf(out->reason, sizeof(out->reason),
			       "local zte_mesh role=controller");
		return;
	}
	if (fsm_read_uci_opt(root_prefix, "/etc/config/zmesh", "enabled",
			     en, sizeof(en)) && strcmp(en, "1") == 0) {
		bool has_role = fsm_read_uci_opt(root_prefix, "/etc/config/zmesh",
						 "role", role, sizeof(role));
		if (has_role && strcmp(role, "master") == 0) {
			out->state = ZMESH_ONBOARD_YIELDED_CONTROLLER;
			(void)snprintf(out->reason, sizeof(out->reason),
				       "local zmesh role=master");
			return;
		}
		if (!has_role || strcmp(role, "controller") == 0) {
			char val[64];
			bool configured_ctrl = false;

			if (fsm_read_uci_opt(root_prefix, "/etc/config/zmesh",
					     "passphrase", val, sizeof(val)) && val[0] != '\0')
				configured_ctrl = true;
			else if (fsm_read_uci_opt(root_prefix, "/etc/config/zmesh",
						  "key", val, sizeof(val)) && val[0] != '\0')
				configured_ctrl = true;
			else if (fsm_read_uci_opt(root_prefix, "/etc/config/zmesh",
						  "ssid", val, sizeof(val)) &&
				 val[0] != '\0' && strcmp(val, "ZMesh") != 0)
				configured_ctrl = true;
			else if (fsm_read_uci_opt(root_prefix, "/etc/config/zmesh",
						  "mesh_token", val, sizeof(val)) && val[0] != '\0')
				configured_ctrl = true;
			else if (fsm_read_uci_opt(root_prefix, "/etc/config/zmesh",
						  "mesh_key", val, sizeof(val)) && val[0] != '\0')
				configured_ctrl = true;
			else if (fsm_read_uci_opt(root_prefix, "/etc/config/zmesh",
						  "onboard_state", val, sizeof(val)) &&
				 strcmp(val, "configured") == 0)
				configured_ctrl = true;

			if (configured_ctrl) {
				out->state = ZMESH_ONBOARD_YIELDED_CONTROLLER;
				(void)snprintf(out->reason, sizeof(out->reason),
					       "local zmesh role=controller");
				return;
			}
		}
	}

	/* 6. Xiaomi MiWiFi OS factory vs configured check (FG-ZMA-15) */
	if (out->os_flavor == ZMESH_OS_MIWIFI) {
		evaluate_miwifi_state(root_prefix, bridge, out);
		return;
	}

	/* 7. FG-ZMA-08: ext4 rootfs without /rom fails CLOSED unless factory baseline exists */
	if (out->is_ext4_no_rom &&
	    !fsm_file_exists(root_prefix, "/etc/zmesh-factory-baseline")) {
		out->state = ZMESH_ONBOARD_STANDALONE_LOCKED;
		out->adopt_allowed = false;
		(void)snprintf(out->reason, sizeof(out->reason),
			       "normal mode: ext4 rootfs without factory baseline");
		return;
	}

	/* 8. OpenWrt / QWRT / ZWRT normal-mode anti-hijack fingerprint checks */
	if (has_custom_openwrt_wireless(root_prefix, out->reason, sizeof(out->reason)) ||
	    has_custom_openwrt_network(root_prefix, out->reason, sizeof(out->reason))) {
		out->state = ZMESH_ONBOARD_STANDALONE_LOCKED;
		out->adopt_allowed = false;
		return;
	}
	if (check_active_wan_default_route(root_prefix, bridge)) {
		out->state = ZMESH_ONBOARD_STANDALONE_LOCKED;
		out->adopt_allowed = false;
		(void)snprintf(out->reason, sizeof(out->reason),
			       "normal mode: active wan route");
		return;
	}
	if (has_custom_services_or_rules(root_prefix, out->reason, sizeof(out->reason))) {
		out->state = ZMESH_ONBOARD_STANDALONE_LOCKED;
		out->adopt_allowed = false;
		return;
	}
	if (has_modified_root_password(root_prefix)) {
		out->state = ZMESH_ONBOARD_STANDALONE_LOCKED;
		out->adopt_allowed = false;
		(void)snprintf(out->reason, sizeof(out->reason),
			       "normal mode: root password set");
		return;
	}

	/* All factory-blank invariants verified -> Zero-Touch Onboarding Allowed */
	out->state = ZMESH_ONBOARD_FACTORY_UNCONFIGURED;
	out->adopt_allowed = true;
	(void)snprintf(out->reason, sizeof(out->reason), "factory unconfigured");
}

static void fsm_ensure_dir(const char *dir)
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
			(void)mkdir(tmp, 0700);
			tmp[i] = '/';
		}
	}
	(void)mkdir(tmp, 0700);
}

bool zmesh_onboard_persist_bound(const char *root_prefix,
				 const char *work_dir,
				 const uint8_t ctrl_mac[6])
{
	const char *wd = (work_dir && work_dir[0]) ? work_dir : "/tmp/zmesh-agent";
	char rel[160], path[256], dir_path[256], mac_s[18] = "00:00:00:00:00:00";
	char *slash;
	FILE *fp;

	if (ctrl_mac)
		zmesh_format_mac(ctrl_mac, mac_s);
	(void)snprintf(rel, sizeof(rel), "%.120s/binding.state", wd);
	fsm_mk_path(root_prefix, path, sizeof(path), rel);
	(void)snprintf(dir_path, sizeof(dir_path), "%s", path);
	slash = strrchr(dir_path, '/');
	if (slash && slash != dir_path) {
		*slash = '\0';
		fsm_ensure_dir(dir_path);
	}
	fp = fopen(path, "wb");
	if (!fp)
		return false;
	(void)fprintf(fp, "bound=1\ncontroller_mac=%s\n", mac_s);
	return fclose(fp) == 0;
}

void zmesh_onboard_clear_bound(const char *root_prefix,
			       const char *work_dir)
{
	const char *wd = (work_dir && work_dir[0]) ? work_dir : "/tmp/zmesh-agent";
	char rel[160], path[256];

	(void)snprintf(rel, sizeof(rel), "%.120s/binding.state", wd);
	fsm_mk_path(root_prefix, path, sizeof(path), rel);
	(void)unlink(path);

	fsm_mk_path(root_prefix, path, sizeof(path), "/data/zmesh-agent/binding.state");
	(void)unlink(path);
}

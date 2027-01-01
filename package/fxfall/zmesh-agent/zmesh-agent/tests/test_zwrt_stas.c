/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * test_zwrt_stas.c - what a ZWRT agent reads from its Wi-Fi (clients, live
 * state of the radios) and how it applies radio settings: with fake iw, ubus
 * and wifi commands and the real uci on a config of its own.
 */
#define ZWRT_WIFI_CMD "zt-wifi"
#define ZWRT_NETWORK_CMD "zt-network"
#include "../src/backends/backend_zwrt.c"

#include <assert.h>

/* A fake iw in PATH: clients on one netdev only, in the format of iw 6.x */
static const char g_iw[] =
	"#!/bin/sh\n"
	"[ \"$1 $3 $4\" = \"dev station dump\" ] || exit 1\n"
	"[ \"$2\" = \"$ZT_IF\" ] || exit 237\n"
	"printf 'Station 02:00:00:00:00:a1 (on %s)\\n' \"$2\"\n"
	"printf '\\tinactive time:\\t10 ms\\n\\tsignal:  \\t-48 [-50, -52] dBm\\n'\n"
	"printf '\\tsignal avg:\\t-47 [-49, -51] dBm\\n\\ttx bitrate:\\t1201.0 MBit/s 80MHz HE-MCS 11\\n'\n"
	"printf '\\trx bitrate:\\t864.8 MBit/s\\n\\tauthorized:\\tyes\\n\\tassociated:\\tyes\\n'\n"
	"printf '\\tconnected time:\\t77 seconds\\n'\n"
	"printf 'Station 02:00:00:00:00:a2 (on %s)\\n\\tsignal:  \\t-60 dBm\\n' \"$2\"\n"
	"printf '\\tauthorized:\\tno\\n\\tassociated:\\tyes\\n'\n"
	"printf 'Station 02:00:00:00:00:a3 (on %s)\\n\\tsignal:  \\t-61 dBm\\n' \"$2\"\n"
	"printf '\\tauthorized:\\tyes\\n\\tassociated:\\tyes\\n'\n";

static void put(const char *path, const char *txt, mode_t mode)
{
	FILE *fp = fopen(path, "w");

	assert(fp);
	fputs(txt, fp);
	assert(fclose(fp) == 0);
	assert(chmod(path, mode) == 0);
}

static size_t dump(const char *ifname, struct zmesh_sta_metric_ir *stas, size_t max)
{
	struct zmesh_bss_ir b = { .bssid = { 0x02, 0U, 0U, 0U, 0U, 0xB1 } };
	size_t n = 0U;

	(void)snprintf(b.ifname, sizeof(b.ifname), "%s", ifname);
	if (dump_stations(&b, 1U, stas, max, &n) != ZMESH_OK)
		return 0U;
	return n;
}

static void check_dump(void)
{
	struct zmesh_sta_metric_ir s[4];

	memset(s, 0, sizeof(s));
	assert(dump("phy1-ap0", s, 4U) == 2U);	/* a2 is not authorized */
	assert(s[0].mac[5] == 0xA1U && s[1].mac[5] == 0xA3U);
	assert(s[0].bssid[5] == 0xB1U && s[0].band == 1U);
	assert(strcmp(s[0].ifname, "phy1-ap0") == 0);
	assert(s[0].rssi_dbm == -48 && s[1].rssi_dbm == -61);
	assert(s[0].tx_mbps == 1201U && s[0].rx_mbps == 864U && s[0].online_sec == 77U);
	assert(dump("phy1-ap0", s, 1U) == 1U);
	assert(dump("phy9-ap0", s, 4U) == 0U);
}

static void probe(const char *root, const char *radio0, const char *radio1,
		  const char *if0, const char *if1)
{
	struct zmesh_radio_ir r[ZMESH_MAX_RADIOS];
	char path[192], txt[512];
	size_t n = 0U;

	(void)snprintf(path, sizeof(path), "%s/etc/config/wireless", root);
	(void)snprintf(txt, sizeof(txt),
		       "config wifi-device 'radio0'\n\toption band '2g'\n%s"
		       "config wifi-device 'radio1'\n\toption band '5g'\n%s", radio0, radio1);
	put(path, txt, 0600);
	zmesh_zwrt_set_root_prefix(root);
	assert(zwrt_probe_radios(r, ZMESH_MAX_RADIOS, &n, NULL, 0U, NULL, 0U) == ZMESH_OK);
	assert(n == 2U);
	assert(strcmp(r[0].ifname, if0) == 0 && strcmp(r[1].ifname, if1) == 0);
	(void)unlink(path);
	zmesh_zwrt_set_root_prefix("");
}

/* The BSSID of a radio is the address of its AP, not the one of the wiphy */
static void probe_bssid(const char *root)
{
	static const char *const dirs[] = {
		"/sys", "/sys/class", "/sys/class/ieee80211", "/sys/class/ieee80211/phy0",
		"/sys/class/net", "/sys/class/net/br-lan", "/sys/class/net/phy0.1-ap0"
	};
	static const uint8_t wiphy[6] = { 0x02, 0U, 0U, 0U, 0x10, 0U };
	static const uint8_t ap[6] = { 0x02, 0U, 0U, 0U, 0x10, 0x0AU };
	struct zmesh_radio_ir r[ZMESH_MAX_RADIOS];
	char path[192];
	size_t i, n = 0U;

	for (i = 0U; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
		(void)snprintf(path, sizeof(path), "%s%s", root, dirs[i]);
		assert(mkdir(path, 0700) == 0);
	}
	(void)snprintf(path, sizeof(path), "%s/sys/class/ieee80211/phy0/macaddress", root);
	put(path, "02:00:00:00:10:00\n", 0600);
	(void)snprintf(path, sizeof(path), "%s/sys/class/net/br-lan/address", root);
	put(path, "02:00:00:00:20:00\n", 0600);
	(void)snprintf(path, sizeof(path), "%s/sys/class/net/phy0.1-ap0/address", root);
	put(path, "02:00:00:00:10:0a\n", 0600);
	(void)snprintf(path, sizeof(path), "%s/etc/config/wireless", root);
	put(path, "config wifi-device 'radio0'\n\toption band '2g'\n\toption radio '0'\n"
	    "config wifi-device 'radio1'\n\toption band '5g'\n\toption radio '1'\n", 0600);
	zmesh_zwrt_set_root_prefix(root);
	assert(zwrt_probe_radios(r, ZMESH_MAX_RADIOS, &n, NULL, 0U, NULL, 0U) == ZMESH_OK);
	assert(n == 2U);
	/* radio0 has no netdev (AP off): no BSSID. Both have an ID of their own */
	assert(zmesh_mac_is_zero(r[0].bssid) && memcmp(r[0].ruid, wiphy, 6U) == 0);
	assert(memcmp(r[1].bssid, ap, 6U) == 0 && memcmp(r[1].ruid, wiphy, 5U) == 0);
	assert(r[1].ruid[5] == 1U && !r[0].up && r[0].valid == ZMESH_RV_STATE);
	zmesh_zwrt_set_root_prefix("");

	(void)unlink(path);
	(void)snprintf(path, sizeof(path), "%s/sys/class/ieee80211/phy0/macaddress", root);
	(void)unlink(path);
	(void)snprintf(path, sizeof(path), "%s/sys/class/net/br-lan/address", root);
	(void)unlink(path);
	(void)snprintf(path, sizeof(path), "%s/sys/class/net/phy0.1-ap0/address", root);
	(void)unlink(path);
	for (i = sizeof(dirs) / sizeof(dirs[0]); i > 0U; --i) {
		(void)snprintf(path, sizeof(path), "%s%s", root, dirs[i - 1U]);
		assert(rmdir(path) == 0);
	}
}

/* ---------------- Live state and settings, with fake commands ---------------- */

static char g_zt[64]; /* root prefix; $ZT in the scripts below */

static const char g_fake_iw[] =
	"#!/bin/sh\n"
	"echo \"iw $*\" >> $ZT/log\n"
	"case \"$*\" in\n"
	"dev) cat $ZT/iwdev ;;\n"
	"*\"survey dump\") cat $ZT/survey ;;\n"
	"*\"station dump\") [ ! -e $ZT/iw_error ] || exit 1\n"
	" [ -e $ZT/sta.$2 ] && cat $ZT/sta.$2; exit 0 ;;\n"
	"phy*channels) cat $ZT/channels ;;\n"
	"*) exit 1 ;;\n"
	"esac\n";
static const char g_fake_ubus[] =
	"#!/bin/sh\n"
	"echo \"ubus $*\" >> $ZT/log\n"
	"case \"$*\" in\n"
	"\"call hostapd.\"*\" bss_transition_request \"*) [ ! -e $ZT/btm_fail ] || exit 7 ;;\n"
	"*\"call network.wireless status\") cat $ZT/status ;;\n"
	"*get_status) cat $ZT/hapd ;;\n"
	"*get_clients) echo x >> $ZT/client_calls\n"
	" [ \"$1 $2 $3 $4\" = '-S -t 1 call' ] || exit 1\n"
	" [ ! -e $ZT/hang ] || exec sleep 3\n"
	" cat \"$ZT/$5\" || exit 1\n"
	" [ ! -e $ZT/late ] || { exec 1>&-; exec sleep 3; }\n"
	" [ ! -e $ZT/long ] || printf '  '\n"
	" [ ! -e $ZT/fail ] ;;\n"
	"esac\n";
static const char g_fake_uci[] =
	"#!/bin/sh\n"
	"[ \"$1\" = commit ] && { [ -e $ZT/full ] || [ -e $ZT/full.$2 ]; } && exit 1\n"
	"[ \"$1\" = set ] && [ \"$2\" = network.zmesh_vlan_20.proto=none ] && [ -e $ZT/fail_proto ] && exit 1\n"
	"PATH=${PATH#*:}\n"	/* not this one again */
	"exec uci -c $ZT/etc/config -t $ZT/uci \"$@\"\n";
static const char g_fake_wifi[] = "#!/bin/sh\necho x >> $ZT/reloads\n";

static const char g_status[] =
	"{\"radio0\":{\"up\":true,\"pending\":false,\"disabled\":false,"
	"\"config\":{\"band\":\"2g\",\"channel\":\"auto\",\"htmode\":\"HE40\",\"x\":[\"}\",\"\\\"\"]},"
	"\"interfaces\":[{\"section\":\"guest0\",\"ifname\":\"phy0.0-ap1\",\"config\":"
	"{\"mode\":\"ap\",\"ssid\":\"Guest\",\"network\":[\"guest\"]},\"vlans\":[],\"stations\":[]},"
	"{\"section\":\"ap0\",\"ifname\":\"phy0.0-ap0\",\"config\":"
	"{\"mode\":\"ap\",\"ssid\":\"Tom's \\\"Net\\\"\",\"network\":[\"lan\"]}}]},\n"
	"\"radio1\":{\"up\":true,\"pending\":false,\"config\":{\"band\":\"5g\",\"htmode\":\"EHT160\"},"
	"\"interfaces\":[{\"section\":\"ap1\",\"ifname\":\"phy0.1-ap0\",\"config\":"
	"{\"mode\":\"ap\",\"ssid\":\"Home\",\"network\":[\"lan\"]}}]},\n"
	"\"radio2\":{\"up\":false,\"pending\":false,\"disabled\":true,\"config\":{},\"interfaces\":[]}}\n";
static const char g_iwdev[] =
	"phy#0\n"
	"\tInterface phy0.1-ap0\n\t\tifindex 21\n\t\ttype AP\n"
	"\t\tchannel 36 (5180 MHz), width: 160 MHz, center1: 5250 MHz\n\t\ttxpower 25.50 dBm\n"
	"\tInterface phy0.0-ap1\n\t\ttype AP\n"
	"\t\tchannel 9 (2452 MHz), width: 20 MHz, center1: 2452 MHz\n\t\ttxpower 3.00 dBm\n"
	"\tInterface phy0.0-ap0\n\t\ttype AP\n"
	"\t\tchannel 9 (2452 MHz), width: 20 MHz, center1: 2452 MHz\n\t\ttxpower 26.00 dBm\n";
static const char g_channels[] =
	"Band 1:\n"
	"\t* 2412 MHz [1] \n\t  Maximum TX power: 20.0 dBm\n\t  Channel widths: 20MHz HT40+\n"
	"\t* 2432 MHz [5] \n\t  Maximum TX power: 20.0 dBm\n"
	"\t* 2452 MHz [9] \n\t  Maximum TX power: 20.0 dBm\n"
	"\t* 2484 MHz [14] (disabled)\n"
	"Band 2:\n"
	"\t* 5180 MHz [36] \n\t  Maximum TX power: 23.0 dBm\n"
	"\t* 5200 MHz [40] \n\t  Maximum TX power: 23.0 dBm\n"
	"\t* 5220 MHz [44] \n\t  Maximum TX power: 23.0 dBm\n"
	"\t* 5240 MHz [48] \n\t  Maximum TX power: 23.0 dBm\n"
	"\t* 5260 MHz [52] (disabled)\n"
	"\t* 5745 MHz [149] \n\t  Maximum TX power: 30.0 dBm\n"
	"\t* 5825 MHz [165] \n\t  Maximum TX power: 30.0 dBm\n";
static const char g_board[] =
	"{\"model\":{\"id\":\"x\"},\"wlan\":{\"phy0\":{\"path\":\"soc/pcie\",\"info\":{\"bands\":{"
	"\"2G\":{\"ht\":true,\"modes\":[\"NOHT\",\"HT20\",\"HE20\",\"HE40\"],\"default_channel\":1},"
	"\"5G\":{\"modes\":[\"VHT80\",\"HE20\",\"HE80\",\"EHT160\"]}},"
	"\"radios\":[{\"index\":0,\"freq_ranges\":[[2401000,2495000]],\"bands\":{}},"
	"{\"index\":1,\"freq_ranges\":[[5150000,5350000],[5725000,5895000]],\"bands\":{}},"
	"{\"index\":2,\"freq_ranges\":[[5470000,5725000]],\"bands\":{}}]}}}}\n";
static const char g_wireless[] =
	"config wifi-device 'radio0'\n\toption band '2g'\n\toption path 'soc/pcie'\n"
	"\toption radio '0'\n\toption channel 'auto'\n\toption htmode 'HE40'\n"
	"config wifi-iface 'ap0'\n\toption device 'radio0'\n\toption mode 'ap'\n"
	"\toption network 'lan'\n\toption ssid 'Tom'\\''s \"Net\"'\n\toption encryption 'none'\n"
	"config wifi-device 'radio1'\n\toption band '5g'\n\toption path 'soc/pcie'\n"
	"\toption radio '1'\n\toption channel '149'\n\toption htmode 'HE20'\n\toption txpower '18'\n"
	"config wifi-iface 'ap1'\n\toption device 'radio1'\n\toption mode 'ap'\n"
	"\toption network 'lan'\n\toption ssid 'Home'\n\toption encryption 'none'\n"
	"config wifi-device 'radio2'\n\toption band '5g'\n\toption path 'soc/pcie'\n"
	"\toption radio '2'\n\toption disabled '1'\n";

static void zput(const char *rel, const char *txt)
{
	char p[192];

	(void)snprintf(p, sizeof(p), "%s/%s", g_zt, rel);
	put(p, txt, strncmp(rel, "bin/", 4U) ? 0600 : 0700);
}

/* JSON as a unit prints it: over many lines */
static void put_pretty(const char *rel, const char *js)
{
	static char out[8192];
	size_t n = 0U;
	bool str = false;

	for (; *js && n + 4U < sizeof(out); ++js) {
		out[n++] = *js;
		if (str && *js == '\\') {
			out[n++] = *++js;
		} else if (*js == '"') {
			str = !str;
		} else if (!str && strchr("{[,:", *js)) {
			out[n++] = (*js == ':') ? ' ' : '\n';
			out[n++] = '\t';
		}
	}
	out[n] = '\0';
	zput(rel, out);
}

/* Lines of a file, 0 without one; it is emptied */
static size_t zlines(const char *rel)
{
	char p[192];
	size_t n = 0U;
	FILE *fp;
	int c;

	(void)snprintf(p, sizeof(p), "%s/%s", g_zt, rel);
	fp = fopen(p, "r");
	while (fp && (c = fgetc(fp)) != EOF)
		n += c == '\n';
	if (fp)
		fclose(fp);
	(void)unlink(p);
	return n;
}

static __attribute__((noinline)) void check_btm(void)
{
	static struct zmesh_agent_ctx ag;
	struct zmesh_roam_req_ir req = {
		.sta_mac = { 2, 0, 0, 0, 0, 1 }, .ifname = "phy0.0-ap0",
		.dst_bssid = { 2, 0, 0, 0, 0, 2 }, .dst_channel = 36U,
		.steer_flags = ZMESH_STEER_F_SOFT, .cand_count = 3U,
		.cand_nr_hex = { "0200000000028658000073240e0301FF",
				 "0200000000038648000051060e",
				 "0200000000048e5c0000732c0e030100" }
	};
	char path[192], log[128], cmd[384];

	zmesh_agent_init(&ag, "br-lan", g_zt);
	assert(zmesh_agent_register_backend(&ag, zmesh_agent_backend_zwrt_ops()) == ZMESH_OK);
	ag.radio_count = 1U;
	(void)snprintf(path, sizeof(path), "%s/log", g_zt);
	(void)zlines("log");
	assert(zmesh_agent_dispatch_btm(&ag, &req, log, sizeof(log)) == ZMESH_OK);
	assert(ag.btms_dispatched == 1U && read_small_file(path, cmd, sizeof(cmd)));
	assert(strstr(cmd, "ubus call hostapd.phy0.0-ap0 bss_transition_request "));
	assert(strstr(cmd, "\"neighbors\":[\"0200000000028658000073240e0301FF\","
			   "\"0200000000038648000051060e\",\"0200000000048e5c0000732c0e030100\"]"));
	assert(strstr(cmd, "\"disassociation_imminent\":false") && zlines("log") == 1U);

	zput("btm_fail", "");
	assert(zmesh_agent_dispatch_btm(&ag, &req, log, sizeof(log)) == ZMESH_ERR_IO);
	assert(ag.btms_dispatched == 1U && strstr(ag.last_log, "ubus") && strstr(ag.last_log, "rc=7"));
	assert(zlines("log") == 1U);
	(void)zlines("btm_fail");

	/* A bad list must not become a partial request or a target-only fallback. */
	req.cand_count = ZMESH_MAX_BTM_CANDS + 1U;
	assert(zmesh_agent_dispatch_btm(&ag, &req, log, sizeof(log)) == ZMESH_ERR_INVAL);
	req.cand_count = 3U;
	req.cand_nr_hex[2][27] = '4';
	assert(zmesh_agent_dispatch_btm(&ag, &req, log, sizeof(log)) == ZMESH_ERR_INVAL);
	req.cand_nr_hex[2][27] = '3';
	req.cand_nr_hex[2][31] = '"';
	assert(zmesh_agent_dispatch_btm(&ag, &req, log, sizeof(log)) == ZMESH_ERR_INVAL);
	req.cand_nr_hex[2][31] = '\0';
	assert(zmesh_agent_dispatch_btm(&ag, &req, log, sizeof(log)) == ZMESH_ERR_INVAL);
	memset(req.cand_nr_hex[2], '0', sizeof(req.cand_nr_hex[2]));
	assert(zmesh_agent_dispatch_btm(&ag, &req, log, sizeof(log)) == ZMESH_ERR_INVAL);
	assert(ag.btms_dispatched == 1U && zlines("log") == 0U);

	req.cand_count = 0U;
	assert(zmesh_agent_dispatch_btm(&ag, &req, log, sizeof(log)) == ZMESH_OK);
	assert(ag.btms_dispatched == 2U && read_small_file(path, cmd, sizeof(cmd)));
	assert(strstr(cmd, "\"neighbors\":[\"020000000002") && strstr(cmd, "73240e0301ff\"]"));
	assert(zlines("log") == 1U);
}

/* The reload runs detached. A second one would come at the same time */
static size_t reloads(void)
{
	char p[192];
	unsigned int i;

	(void)snprintf(p, sizeof(p), "%s/reloads", g_zt);
	for (i = 0U; i < 20U && access(p, F_OK) != 0; ++i)
		(void)usleep(50000);
	(void)usleep(200000);
	return zlines("reloads");
}

static bool cfg_is(const char *sec, const char *opt, const char *want)
{
	char key[80], out[96];
	char *av[] = { "uci", "-q", "get", key, NULL };
	int rc;

	(void)snprintf(key, sizeof(key), "wireless.%s.%s", sec, opt);
	rc = run_exec_capture(av, out, sizeof(out));
	out[strcspn(out, "\n")] = '\0';
	return want ? (rc == 0 && strcmp(out, want) == 0) : rc != 0;
}

/* The interfaces as ever and one more */
static void put_iwdev(const char *more)
{
	char txt[1024];

	(void)snprintf(txt, sizeof(txt), "%s%s", g_iwdev, more);
	zput("iwdev", txt);
}

static void probe_all(struct zmesh_radio_ir *r)
{
	size_t n = 0U;

	assert(zwrt_probe_radios(r, ZMESH_MAX_RADIOS, &n, NULL, 0U, NULL, 0U) == ZMESH_OK);
	assert(n == 3U);
}

static void check_live(void)
{
	static struct zmesh_radio_ir r[ZMESH_MAX_RADIOS];
	static struct zmesh_sta_metric_ir st[ZMESH_MAX_AGENT_STAS];
	static char big[100U * 128U];
	size_t n = 0U, off = 0U;
	unsigned int i;

	probe_all(r);
	/* Configured auto / HE40, running on 9 with 20 MHz */
	assert(r[0].up && !r[0].disabled && r[0].channel == 9U && r[0].bw_mhz == 20U);
	assert(r[0].gen == ZMESH_GEN_HE && r[0].txpower_dbm == 26);
	assert(r[0].cfg_channel == 0U && r[0].cfg_width == 40U && r[0].cfg_gen == ZMESH_GEN_HE);
	assert(strcmp(r[0].ifname, "phy0.0-ap0") == 0 && strcmp(r[0].ssid, "Tom's \"Net\"") == 0);
	assert(r[0].bssid[5] == 0x01U && r[0].extra_count == 1U);
	assert(strcmp(r[0].extra[0].ssid, "Guest") == 0 && r[0].extra[0].bssid[5] == 0x02U);
	assert(r[0].modes == (ZMESH_MODE_BIT(0U, 0U) | ZMESH_MODE_BIT(2U, 0U) | ZMESH_MODE_BIT(2U, 1U)));
	assert(r[0].chans == ((1ULL << 0) | (1ULL << 4) | (1ULL << 8)));
	assert(r[1].up && r[1].channel == 36U && r[1].bw_mhz == 160U && r[1].gen == ZMESH_GEN_EHT);
	assert(r[1].txpower_dbm == 26 && r[1].cfg_channel == 149U && r[1].cfg_txpower == 18);
	assert(r[1].max_txpower == 30 && r[1].subband == 0U);
	/* The load needs two samples */
	assert((r[0].valid & ZMESH_RV_UTIL) == 0U);
	/* Off: listed, with nothing but that */
	assert(r[2].disabled && !r[2].up && r[2].valid == ZMESH_RV_STATE);
	/* It has only channels that are not allowed here: none, not those of radio1 */
	assert(r[2].chans == 0ULL && r[1].chans == ((0xFULL << 0) | (1ULL << 20) | (1ULL << 24)));
	assert(r[2].subband == 1U && r[2].channel == 0U && zmesh_mac_is_zero(r[2].bssid));
	assert(memcmp(r[0].ruid, r[1].ruid, 6U) != 0 && memcmp(r[1].ruid, r[2].ruid, 6U) != 0);

	/* Nothing is asked again at once */
	(void)zlines("log");
	for (i = 0U; i < 20U; ++i)
		probe_all(r);
	assert(zlines("log") == 0U);

	zput("survey", "Survey data from phy0.0-ap0\n\tfrequency:\t\t\t2412 MHz\n"
	     "\tchannel active time:\t\t9 ms\n\tchannel busy time:\t\t9 ms\n"
	     "\tfrequency:\t\t\t2452 MHz [in use]\n\tnoise:\t\t\t\t-90 dBm\n"
	     "\tchannel active time:\t\t3000 ms\n\tchannel busy time:\t\t1000 ms\n");
	g_due.survey = 0ULL;
	probe_all(r);
	assert((r[0].valid & ZMESH_RV_UTIL) != 0U && r[0].util == 102U); /* 800 of 2000 */
	assert((r[1].valid & ZMESH_RV_UTIL) == 0U);

	/* Listening for radar: not up yet */
	zput("iwdev", "\tInterface phy0.1-ap0\n"
	     "\t\tchannel 100 (5500 MHz), width: 80 MHz, center1: 5530 MHz\n");
	zput("hapd", "{\"status\":\"DFS\",\"dfs\":{\"cac_seconds\":60,\"cac_active\":true}}\n");
	g_due.iw = 0ULL;
	probe_all(r);
	assert(!r[1].up && r[1].starting && r[1].valid == ZMESH_RV_STATE && !r[0].up);
	/* 160 MHz on channel 36 have radar channels too */
	zput("iwdev", g_iwdev);
	g_due.iw = 0ULL;
	probe_all(r);
	assert(r[0].up && !r[1].up && r[1].starting);
	zput("hapd", "{\"status\":\"ENABLED\"}\n");
	g_due.iw = 0ULL;
	probe_all(r);
	assert(r[0].up && r[1].up);

	/* Clients of the second AP too, and more output than any buffer holds */
	zput("sta.phy0.0-ap1", "Station 02:00:00:00:00:a1 (on phy0.0-ap1)\n\tsignal:\t-50 dBm\n");
	for (i = 0U; i < 100U; ++i)
		off += (size_t)snprintf(big + off, sizeof(big) - off,
					"Station 02:00:00:00:01:%02x (on phy0.1-ap0)\n"
					"\tsignal:\t-60 dBm\n\tauthorized:\tyes\n", i);
	zput("sta.phy0.1-ap0", big);
	assert(zwrt_collect_stas(st, ZMESH_MAX_AGENT_STAS, &n) == ZMESH_OK);
	assert(n == ZMESH_MAX_AGENT_STAS);
	assert(st[0].mac[5] == 0xA1U && st[0].bssid[5] == 0x02U && st[1].bssid[5] == 0x03U);
	(void)zlines("sta.phy0.0-ap1");
	(void)zlines("sta.phy0.1-ap0");
	printf("[PASS] live state: netifd names, channel, width, power, load, CAC, off, clients\n");
}

static void sample_clients(struct zmesh_sta_metric_ir *st, size_t want)
{
	size_t n;

	g_due.sta = 0ULL;
	assert(zwrt_collect_stas(st, ZMESH_MAX_AGENT_STAS, &n) == ZMESH_OK && n == want);
	if (n) {
		assert(st[0].rssi_dbm == -58 && st[0].online_sec == 31U);
		assert(st[0].tx_mbps == 1201U && st[0].rx_mbps == 864U);
	}
}

/* Real collect_stas failure, through both standard query handlers. */
static __attribute__((noinline)) void check_failed_sample(void)
{
	static struct zmesh_agent_ctx ag;
	static struct zmesh_tlv_index tlvs;
	static uint8_t reply[ZMESH_1905_MTU];
	const uint8_t ctrl[6] = { 2, 0, 0, 0, 0, 1 };
	uint8_t saved[2][26];
	unsigned round;

	zmesh_agent_init(&ag, "br-lan", g_zt);
	assert(zmesh_agent_register_backend(&ag, zmesh_agent_backend_zwrt_ops()) == ZMESH_OK);
	for (round = 0U; round < 4U; round++) {
		const bool failed = round == 1U || round == 2U;
		const uint16_t type = round < 2U ? ZMESH_CMDU_AP_METRICS_QUERY : ZMESH_CMDU_ASSOC_STA_METRICS_Q;
		struct zmesh_cmdu_writer w;
		struct zmesh_cmdu_hdr hdr;
		const uint8_t *caps;
		uint8_t query[32];
		size_t qlen, len, plen, i, count = 0U;

		if (round == 1U)
			zput("iw_error", "");
		if (round == 3U)
			(void)zlines("iw_error");
		g_due.sta = 0ULL;
		zmesh_cmdu_init(&w, query, sizeof(query), type, 1U, ZMESH_1905_FLAG_LAST_FRAG);
		assert(zmesh_cmdu_finish(&w, &qlen) == ZMESH_OK);
		assert(zmesh_agent_handle_cmdu(&ag, ctrl, query, qlen, reply, sizeof(reply), &len) == ZMESH_OK);
		assert(ag.sta_count == 2U && ag.stas[0].rssi_dbm == -58 && ag.stas[0].online_sec == 31U);
		assert(zmesh_cmdu_parse(reply, len, &hdr, &tlvs) == ZMESH_OK);
		assert(hdr.msg_type == (round < 2U ? ZMESH_CMDU_AP_METRICS_RESP : ZMESH_CMDU_ASSOC_STA_METRICS_R));
		caps = zmesh_ext_find_sub(&tlvs, ZMESH_EXT_SUB_STA_CAPS, NULL, &plen);
		if (failed)
			assert(!caps);
		else
			assert(caps && plen == 2U && caps[0] == (6U | ZMESH_STA_RRM | ZMESH_STA_BTM) && caps[1] == 5U);
		for (i = 0U; i < tlvs.count; i++) {
			const struct zmesh_tlv_span *t = &tlvs.items[i];

			if (t->type != ZMESH_TLV_ASSOC_STA_LINK_METRIC)
				continue;
			assert(count < 2U && t->len == sizeof(saved[0]));
			if (!round)
				memcpy(saved[count], t->val, t->len);
			else
				assert(memcmp(saved[count], t->val, t->len) == 0);
			count++;
		}
		assert(count == 2U);
	}
	printf("[PASS] failed iw sample: keep standard metrics, drop display capabilities until recovery\n");
}

static __attribute__((noinline)) void check_client_caps(void)
{
	static struct zmesh_sta_metric_ir st[ZMESH_MAX_AGENT_STAS];
	uint8_t addr[] = { 2, 0, 0, 0, 1, 12 };
	static const char *const bad[] = {
		"\"assoc\":false,\"he\":true", "\"authorized\":false,\"ht\":true",
		"\"ht\":\"true\",\"vht\":1,\"he\":trueish,\"eht\":false",
		"\"rrm\":[-1],\"extended_capabilities\":[0,0,264]",
		"\"rrm\":[1.2],\"extended_capabilities\":[0,0,\"8\"]",
		"\"rrm\":[0,1],\"extended_capabilities\":[8,8]", "\"signal\":-45"
	};
	static char rows[256], reply[384];
	char mac[18], other[18];
	uint64_t start;
	size_t i, n;

	(void)zlines("client_calls");
	sample_clients(st, 0U);
	assert(zlines("client_calls") == 0U);
	zmesh_format_mac(addr, mac);
	addr[5]++;
	zmesh_format_mac(addr, other);
	(void)snprintf(rows, sizeof(rows), "Station %s\n\tauthorized: yes\n\tassociated: yes\n"
		       "\tsignal: -58 dBm\n\ttx bitrate: 1201.0 MBit/s HE-MCS 11\n"
		       "\trx bitrate: 864.0 MBit/s\n\tconnected time: 31 seconds\n", mac);
	zput("sta.phy0.0-ap0", rows);
	zput("sta.phy0.0-ap1", rows);
	(void)snprintf(reply, sizeof(reply), "{\"clients\":{\"%s\":{\"eht\":true},"
		       "\"%s\":{\"assoc\":true,\"authorized\":true,\"ht\":true,\"vht\":true,"
		       "\"he\":true,\"rrm\":[2,0],\"extended_capabilities\":[0,0,8]}}}", other, mac);
	put_pretty("hostapd.phy0.0-ap0", reply);
	(void)snprintf(reply, sizeof(reply), "{\"clients\":{\"%s\":{\"ht\":true,\"vht\":true,"
		       "\"rrm\":[0],\"extended_capabilities\":[0,0,16]}}}", mac);
	zput("hostapd.phy0.0-ap1", reply);
	sample_clients(st, 2U);
	assert(zlines("client_calls") == 2U);
	assert(st[0].wifi_gen == 6U && st[0].rrm_capable && st[0].btm_cap_known && st[0].btm_capable);
	assert(st[1].wifi_gen == 5U && !st[1].rrm_capable && st[1].btm_cap_known && !st[1].btm_capable);
	assert(zwrt_collect_stas(st, ZMESH_MAX_AGENT_STAS, &n) == ZMESH_OK && n == 2U);
	assert(zlines("client_calls") == 0U);
	check_failed_sample();

	/* Same client on two interfaces. Do not reuse the first one's flags. */
	(void)snprintf(reply, sizeof(reply), "{\"clients\":{\"%s\":{\"ht\":true,\"rrm\":[1]}}}", mac);
	zput("hostapd.phy0.0-ap0", reply);
	(void)snprintf(reply, sizeof(reply), "{\"clients\":{\"%s\":{\"eht\":true,\"he\":true,"
		       "\"extended_capabilities\":[0,1,40]}}}", mac);
	zput("hostapd.phy0.0-ap1", reply);
	sample_clients(st, 2U);
	assert(st[0].wifi_gen == 4U && st[0].rrm_capable && !st[0].btm_cap_known && !st[0].btm_capable);
	assert(st[1].wifi_gen == 7U && !st[1].rrm_capable && st[1].btm_cap_known && st[1].btm_capable);
	(void)zlines("sta.phy0.0-ap1");
	(void)snprintf(reply, sizeof(reply), "{\"clients\":{\"%s\":{\"he\":true}}}", other);
	zput("hostapd.phy0.0-ap0", reply);
	sample_clients(st, 1U);
	assert(!st[0].wifi_gen && !st[0].rrm_capable && !st[0].btm_cap_known && !st[0].btm_capable);
	for (i = 0U; i < sizeof(bad) / sizeof(bad[0]); ++i) {
		(void)snprintf(reply, sizeof(reply), "{\"clients\":{\"%s\":{%s}}}", mac, bad[i]);
		zput("hostapd.phy0.0-ap0", reply);
		sample_clients(st, 1U);
		assert(!st[0].wifi_gen && !st[0].rrm_capable && !st[0].btm_cap_known && !st[0].btm_capable);
	}
	(void)snprintf(reply, sizeof(reply), "{\"clients\":{\"%s\":{\"he\":true}}}", mac);
	zput("hostapd.phy0.0-ap0", reply);
	zput("fail", "");
	sample_clients(st, 1U);
	assert(!st[0].wifi_gen);
	(void)zlines("fail");
	zput("late", "");
	start = zmesh_mono_ms();
	sample_clients(st, 1U);
	assert(!st[0].wifi_gen && zmesh_mono_ms() - start < 1500U);
	(void)zlines("late");
	/* The beginning is a valid reply, but it must not be accepted if cut off. */
	memset(g_cmd_buf, ' ', sizeof(g_cmd_buf));
	memcpy(g_cmd_buf, reply, strlen(reply));
	g_cmd_buf[sizeof(g_cmd_buf) - 1U] = '\0';
	zput("hostapd.phy0.0-ap0", g_cmd_buf);
	sample_clients(st, 1U);
	assert(st[0].wifi_gen == 6U);
	zput("long", "");
	sample_clients(st, 1U);
	assert(!st[0].wifi_gen);
	(void)zlines("long");
	reply[strlen(reply) - 1U] = '\0';
	zput("hostapd.phy0.0-ap0", reply);
	sample_clients(st, 1U);
	assert(!st[0].wifi_gen);
	zput("hang", "");
	start = zmesh_mono_ms();
	sample_clients(st, 1U);
	assert(!st[0].wifi_gen && zmesh_mono_ms() - start < 1500U);
	(void)zlines("hang");
	(void)zlines("sta.phy0.0-ap0");
	printf("[PASS] client capabilities: per BSS, live association, missing and invalid reports\n");
}


/* Real backend_zwrt ubus parsing -> 1905 STA_CAPS encoding across fixed HE cases,
 * legacy controller fallback, controller switch reset, and failed iw refresh. */
static __attribute__((noinline)) void check_btm_known_he_wire(void)
{
	static struct zmesh_agent_ctx ag;
	static struct zmesh_tlv_index tlvs;
	static uint8_t req[256], reply[ZMESH_1905_MTU];
	static char rows[256], ubus_js[256];
	const uint8_t addr[6] = { 2, 0, 0, 0, 1, 12 };
	const uint8_t ctrl_new[6] = { 2, 0, 0, 0, 0, 1 };
	const uint8_t ctrl_old[6] = { 2, 0, 0, 0, 0, 2 };
	char mac[18];
	struct zmesh_ext_caps_msg ec;
	struct zmesh_cmdu_hdr hdr;
	const uint8_t *caps;
	size_t rlen = 0U, len = 0U, plen = 0U, c;
	static const struct {
		const char *label;
		const char *fields;
		uint8_t want_gen;
		bool want_known;
		bool want_btm;
		bool want_new_tlv;
		uint8_t want_new_byte;
		bool want_old_tlv;
		uint8_t want_old_byte;
	} cases[] = {
		{ "HE missing ext_capab", "\"he\":true",
		  6U, false, false, true, 6U, true, 6U },
		{ "HE short ext_capab", "\"he\":true,\"extended_capabilities\":[0,0]",
		  6U, false, false, true, 6U, true, 6U },
		{ "HE explicit unsupported", "\"he\":true,\"extended_capabilities\":[0,0,16]",
		  6U, true, false, true, (uint8_t)(6U | ZMESH_STA_BTM_KNOWN), true, 6U },
		{ "HE explicit supported", "\"he\":true,\"extended_capabilities\":[0,0,8]",
		  6U, true, true, true, (uint8_t)(6U | ZMESH_STA_BTM | ZMESH_STA_BTM_KNOWN),
		  true, (uint8_t)(6U | ZMESH_STA_BTM) },
		{ "non-HT explicit unsupported", "\"extended_capabilities\":[0,0,0]",
		  0U, true, false, true, ZMESH_STA_BTM_KNOWN, false, 0U },
	};
	unsigned mode;

	zmesh_format_mac(addr, mac);
	(void)snprintf(rows, sizeof(rows),
		       "Station %s\n\tauthorized: yes\n\tassociated: yes\n"
		       "\tsignal: -58 dBm\n\ttx bitrate: 1201.0 MBit/s HE-MCS 11\n"
		       "\trx bitrate: 864.0 MBit/s\n\tconnected time: 31 seconds\n", mac);
	zput("sta.phy0.0-ap0", rows);
	(void)zlines("sta.phy0.0-ap1");
	(void)zlines("hostapd.phy0.0-ap1");

	for (mode = 0U; mode < 2U; ++mode) {
		const bool neg = (mode == 0U);
		const uint8_t *ctrl = neg ? ctrl_new : ctrl_old;

		zmesh_agent_init(&ag, "br-lan", g_zt);
		assert(zmesh_agent_register_backend(&ag, zmesh_agent_backend_zwrt_ops()) == ZMESH_OK);
		memset(&ec, 0, sizeof(ec));
		ec.caps_bitmap = ZMESH_EXT_CAP_CONTROLLER_READY |
				 (neg ? ZMESH_EXT_CAP_STA_BTM_KNOWN : 0U);
		ec.role = ZMESH_ROLE_CONTROLLER;
		ec.proto_mode = ZMESH_PROTO_MODE_ZMESH_EXT;
		assert(zmesh_1905_build_autocfg_resp(req, sizeof(req), &rlen, 1U,
						     ZMESH_1905_BAND_5G, &ec) == ZMESH_OK);
		assert(zmesh_agent_handle_cmdu(&ag, ctrl, req, rlen, reply, sizeof(reply), &len) == ZMESH_OK);
		if (neg)
			assert((ag.controller_ext_caps & ZMESH_EXT_CAP_STA_BTM_KNOWN) != 0U);
		else
			assert((ag.controller_ext_caps & ZMESH_EXT_CAP_STA_BTM_KNOWN) == 0U);

		for (c = 0U; c < sizeof(cases) / sizeof(cases[0]); ++c) {
			struct zmesh_cmdu_writer w;
			unsigned q;

			(void)snprintf(ubus_js, sizeof(ubus_js), "{\"clients\":{\"%s\":{%s}}}",
				       mac, cases[c].fields);
			zput("hostapd.phy0.0-ap0", ubus_js);
			for (q = 0U; q < 2U; ++q) {
				uint16_t qt = (q == 0U) ? ZMESH_CMDU_AP_METRICS_QUERY : ZMESH_CMDU_ASSOC_STA_METRICS_Q;
				bool want_tlv = neg ? cases[c].want_new_tlv : cases[c].want_old_tlv;
				uint8_t want_byte = neg ? cases[c].want_new_byte : cases[c].want_old_byte;

				g_due.sta = 0ULL;
				zmesh_cmdu_init(&w, req, sizeof(req), qt, (uint16_t)(10U + q),
						ZMESH_1905_FLAG_LAST_FRAG);
				assert(zmesh_cmdu_finish(&w, &rlen) == ZMESH_OK);
				assert(zmesh_agent_handle_cmdu(&ag, ctrl, req, rlen,
							       reply, sizeof(reply), &len) == ZMESH_OK);
				assert(ag.sta_count == 1U);
				assert(ag.stas[0].wifi_gen == cases[c].want_gen);
				assert(ag.stas[0].btm_cap_known == cases[c].want_known);
				assert(ag.stas[0].btm_capable == cases[c].want_btm);
				assert(zmesh_cmdu_parse(reply, len, &hdr, &tlvs) == ZMESH_OK);
				caps = zmesh_ext_find_sub(&tlvs, ZMESH_EXT_SUB_STA_CAPS, NULL, &plen);
				if (want_tlv)
					assert(caps && plen == 1U && caps[0] == want_byte);
				else
					assert(!caps);
			}
		}

		/* While ctrl_new is pinned with bit 27, queries from a different/legacy
		 * src_mac must not receive reserved bit 6 (0x06 vs 0x46). */
		if (neg) {
			struct zmesh_cmdu_writer w;
			unsigned q;

			(void)snprintf(ubus_js, sizeof(ubus_js),
				       "{\"clients\":{\"%s\":{\"he\":true,\"extended_capabilities\":[0,0,16]}}}", mac);
			zput("hostapd.phy0.0-ap0", ubus_js);
			for (q = 0U; q < 2U; ++q) {
				uint16_t qt = (q == 0U) ? ZMESH_CMDU_AP_METRICS_QUERY : ZMESH_CMDU_ASSOC_STA_METRICS_Q;

				g_due.sta = 0ULL;
				zmesh_cmdu_init(&w, req, sizeof(req), qt, (uint16_t)(60U + q),
						ZMESH_1905_FLAG_LAST_FRAG);
				assert(zmesh_cmdu_finish(&w, &rlen) == ZMESH_OK);
				assert(zmesh_agent_handle_cmdu(&ag, ctrl_old, req, rlen,
							       reply, sizeof(reply), &len) == ZMESH_OK);
				assert(zmesh_cmdu_parse(reply, len, &hdr, &tlvs) == ZMESH_OK);
				caps = zmesh_ext_find_sub(&tlvs, ZMESH_EXT_SUB_STA_CAPS, NULL, &plen);
				assert(caps && plen == 1U && caps[0] == 6U);

				g_due.sta = 0ULL;
				zmesh_cmdu_init(&w, req, sizeof(req), qt, (uint16_t)(70U + q),
						ZMESH_1905_FLAG_LAST_FRAG);
				assert(zmesh_cmdu_finish(&w, &rlen) == ZMESH_OK);
				assert(zmesh_agent_handle_cmdu(&ag, ctrl_new, req, rlen,
							       reply, sizeof(reply), &len) == ZMESH_OK);
				assert(zmesh_cmdu_parse(reply, len, &hdr, &tlvs) == ZMESH_OK);
				caps = zmesh_ext_find_sub(&tlvs, ZMESH_EXT_SUB_STA_CAPS, NULL, &plen);
				assert(caps && plen == 1U && caps[0] == (uint8_t)(6U | ZMESH_STA_BTM_KNOWN));
			}

			/* Verify failed iw refresh clears btm_cap_known as well. */
			assert(ag.stas[0].btm_cap_known);
			zput("iw_error", "");
			g_due.sta = 0ULL;
			zmesh_cmdu_init(&w, req, sizeof(req), ZMESH_CMDU_ASSOC_STA_METRICS_Q, 99U,
					ZMESH_1905_FLAG_LAST_FRAG);
			assert(zmesh_cmdu_finish(&w, &rlen) == ZMESH_OK);
			assert(zmesh_agent_handle_cmdu(&ag, ctrl, req, rlen,
						       reply, sizeof(reply), &len) == ZMESH_OK);
			assert(!ag.stas[0].btm_cap_known && !ag.stas[0].btm_capable && !ag.stas[0].wifi_gen);
			(void)zlines("iw_error");

			/* Switching/releasing controller clears negotiated EXT_CAPS. */
			zmesh_agent_release_controller(&ag);
			assert(ag.controller_ext_caps == 0U);
			memset(&ec, 0, sizeof(ec));
			ec.caps_bitmap = ZMESH_EXT_CAP_CONTROLLER_READY;
			ec.role = ZMESH_ROLE_CONTROLLER;
			ec.proto_mode = ZMESH_PROTO_MODE_ZMESH_EXT;
			assert(zmesh_1905_build_autocfg_resp(req, sizeof(req), &rlen, 2U,
							     ZMESH_1905_BAND_5G, &ec) == ZMESH_OK);
			assert(zmesh_agent_handle_cmdu(&ag, ctrl_old, req, rlen,
						       reply, sizeof(reply), &len) == ZMESH_OK);
			assert((ag.controller_ext_caps & ZMESH_EXT_CAP_STA_BTM_KNOWN) == 0U);
			(void)snprintf(ubus_js, sizeof(ubus_js),
				       "{\"clients\":{\"%s\":{\"he\":true,\"extended_capabilities\":[0,0,16]}}}", mac);
			zput("hostapd.phy0.0-ap0", ubus_js);
			g_due.sta = 0ULL;
			zmesh_cmdu_init(&w, req, sizeof(req), ZMESH_CMDU_ASSOC_STA_METRICS_Q, 100U,
					ZMESH_1905_FLAG_LAST_FRAG);
			assert(zmesh_cmdu_finish(&w, &rlen) == ZMESH_OK);
			assert(zmesh_agent_handle_cmdu(&ag, ctrl_old, req, rlen,
						       reply, sizeof(reply), &len) == ZMESH_OK);
			assert(zmesh_cmdu_parse(reply, len, &hdr, &tlvs) == ZMESH_OK);
			caps = zmesh_ext_find_sub(&tlvs, ZMESH_EXT_SUB_STA_CAPS, NULL, &plen);
			assert(caps && plen == 1U && caps[0] == 6U);
		}
	}
	(void)zlines("sta.phy0.0-ap0");
	(void)zlines("hostapd.phy0.0-ap0");
	printf("[PASS] BTM_KNOWN HE wire matrix: missing/short/unsupported/supported/legacy/release/iw-error\n");
}

static struct zmesh_radio_cfg_ir *set_radio(struct zmesh_intent_ir *in, uint8_t band, uint8_t set)
{
	struct zmesh_radio_cfg_ir *c = &in->radio_cfg.r[in->radio_cfg.count++];

	memset(c, 0, sizeof(*c));
	c->band = band;
	c->set = set;
	return c;
}

static void apply_cfg(struct zmesh_intent_ir *in, zmesh_err_t want)
{
	char log[160] = "";

	in->tx_id++;
	assert(zwrt_apply_intent(in, log, sizeof(log)) == want);
	(void)zwrt_confirm_2pc(in->tx_id, NULL, 0U);
}

/* AC has a separate 5 GHz High bit. WSC uses the same bit for 6 GHz. */
static void check_ac_vap_bands(void)
{
	static const char dual[] =
		"config wifi-device 'radio0'\n\toption band '2g'\n"
		"config wifi-device 'radio1'\n\toption band '5g'\n";
	static const struct zmesh_ext_ac_vap_plan_msg plan = {
		.tx_id = 810U, .vap_count = 4U, .vaps = {
			{ .slot_idx = 0U, .band_mask = 1U, .akm_mask = ZMESH_AKM_OPEN, .ssid = "Only2" },
			{ .slot_idx = 1U, .band_mask = 2U, .akm_mask = ZMESH_AKM_OPEN, .ssid = "Both5" },
			{ .slot_idx = 2U, .band_mask = 4U, .akm_mask = ZMESH_AKM_OPEN, .ssid = "Only5High" },
			{ .slot_idx = 3U, .band_mask = 8U, .akm_mask = ZMESH_AKM_SAE,
			  .ssid = "Only6", .passphrase = "OnlyFor6GHz" }
		}
	};
	struct zmesh_wire_ac_vap vp = { 0 };
	char cfg[320];
	size_t nr, ni;

	live_reset();
	zput("etc/config/wireless", dual);
	assert(zwrt_apply_ac_vap_plan(&plan, NULL, 0U) == ZMESH_OK);
	assert(zwrt_confirm_2pc(plan.tx_id, NULL, 0U) == ZMESH_OK);
	parse_wireless_uci(&nr, &ni);
	assert(nr == 2U && ni == 2U);
	assert(strcmp(g_ifaces[0].ssid, "Only2") == 0 && strcmp(g_ifaces[1].ssid, "Both5") == 0);

	/* On a shared wiphy the high radio may come first in the config. */
	(void)snprintf(cfg, sizeof(cfg), "%sconfig wifi-device 'radio2'\n\toption band '5g'\n"
		       "config wifi-device 'radio3'\n\toption band '6g'\n", dual);
	zput("etc/config/wireless", cfg);
	g_live[1].chans = 1ULL << 20;
	g_live[2].chans = 1ULL;
	assert(zwrt_apply_ac_vap_plan(&plan, NULL, 0U) == ZMESH_OK);
	assert(zwrt_confirm_2pc(plan.tx_id, NULL, 0U) == ZMESH_OK);
	parse_wireless_uci(&nr, &ni);
	assert(nr == 4U && ni == 5U);
	assert(strcmp(g_ifaces[1].ssid, "Both5") == 0 && strcmp(g_ifaces[3].ssid, "Both5") == 0);
	assert(strcmp(g_ifaces[2].ssid, "Only5High") == 0 && strcmp(g_ifaces[2].device, "radio1") == 0);
	assert(strcmp(g_ifaces[4].ssid, "Only6") == 0 && strcmp(g_ifaces[4].device, "radio3") == 0);
	assert(ac_vap_on_radio(&vp, 3U, nr) && !ac_vap_on_radio(&vp, nr, nr));
	vp.band_mask = 0x07U;
	assert(ac_vap_on_radio(&vp, 1U, nr) && !ac_vap_on_radio(&vp, 3U, nr));
	assert(radio_matches_band_mask("radio3", nr, 4U) && !radio_matches_band_mask("radio1", nr, 4U));
	if (g_root_commands) {
		assert(cfg_is("zmesh_ac_r2_s2", "ssid", NULL) && cfg_is("zmesh_ac_r3_s2", "ssid", NULL));
		assert(cfg_is("zmesh_ac_r1_s2", "ssid", "Only5High") && cfg_is("zmesh_ac_r3_s3", "ssid", "Only6"));
		(void)reloads();
	}
	live_reset();
	printf("[PASS] AC profiles select 2G, 5G, 5G High and 6G (%s)\n", g_root_commands ? "uci" : "sandbox");
}

/* WSC and FT share a radio and LAN with the AC's independent IoT profile. */
static void check_managed_vap(void)
{
	static const char iot[] =
		"config wifi-device 'radio0'\n\toption band '2g'\n"
		"config wifi-iface 'zmesh_ac_r0_s1'\n\toption device 'radio0'\n"
		"\toption mode 'ap'\n\toption network 'lan'\n\toption zmesh_managed '1'\n"
		"\toption ssid 'IoT'\n\toption encryption 'psk2'\n\toption key 'OnlyForIoT'\n"
		"\toption macfilter 'allow'\n\tlist maclist '10:00:00:00:00:99'\n"
		"\toption ieee80211k '0'\n\toption bss_transition '0'\n\toption ieee80211r '0'\n";
	static struct zmesh_intent_ir in = {
		.ssid = "Main", .passphrase = "MainOnly", .akm_mask = ZMESH_AKM_PSK2_SAE,
		.roam_11r = true, .band_mask = 0x01U, .tx_id = 300U,
	};
	static struct zmesh_intent_ir old;
	char cfg[640], log[160];
	size_t nr, ni;

	(void)snprintf(cfg, sizeof(cfg), "%sconfig wifi-iface 'ap0'\n\toption device 'radio0'\n"
		       "\toption mode 'ap'\n\toption network 'lan'\n\toption zmesh_managed '0'\n"
		       "\toption ssid 'Old'\n", iot);
	zput("etc/config/wireless", cfg);
	apply_cfg(&in, ZMESH_OK);
	parse_wireless_uci(&nr, &ni);
	assert(nr == 1U && ni == 2U);
	assert(strcmp(g_ifaces[1].ssid, "Main") == 0 && g_ifaces[1].ieee80211r);
	assert(strcmp(g_ifaces[0].ssid, "IoT") == 0 && !g_ifaces[0].ieee80211r);
	assert(strcmp(g_ifaces[0].encryption, "psk2") == 0 && strcmp(g_ifaces[0].key, "OnlyForIoT") == 0);
	assert(!g_ifaces[0].mobility_domain[0] && !g_ifaces[0].r0kh[0]);
	assert(zwrt_apply_intent(&in, log, sizeof(log)) == ZMESH_OK);
	assert(strstr(log, "idempotent skip"));
	/* After a restart the first M2 must recover the main AP's FT settings. */
	assert(zwrt_load_roam(&old) && old.roam_11r && old.mdid == 0x5A4DU);

	if (g_root_commands) {
		/* Only the MAC list changed. It still applies to both LAN APs. */
		in.acl.present = true;
		in.acl.policy = ZMESH_WSC_ACL_DENY;
		in.acl.count = 1U;
		memcpy(in.acl.macs, "\x10\0\0\0\0\x01", 6U);
		apply_cfg(&in, ZMESH_OK);
		assert(cfg_is("ap0", "macfilter", "deny"));
		assert(cfg_is("zmesh_ac_r0_s1", "macfilter", "deny"));
		assert(cfg_is("zmesh_ac_r0_s1", "maclist", "10:00:00:00:00:01"));
		assert(cfg_is("zmesh_ac_r0_s1", "ssid", "IoT") && cfg_is("zmesh_ac_r0_s1", "ieee80211r", "0"));
		in.acl.present = false;
		apply_cfg(&in, ZMESH_OK);
		assert(cfg_is("zmesh_ac_r0_s1", "macfilter", "deny"));
	}

	/* An AC-only radio has no target for the main profile. */
	zput("etc/config/wireless", iot);
	apply_cfg(&in, ZMESH_ERR_NOENT);
	assert(!zwrt_load_roam(&old));
	if (g_root_commands) {
		/* Even without a main AP, apply and revoke the controller's list. */
		in.acl.present = true;
		apply_cfg(&in, ZMESH_OK);
		assert(cfg_is("zmesh_ac_r0_s1", "macfilter", "deny"));
		assert(zwrt_apply_intent(&in, log, sizeof(log)) == ZMESH_OK);
		assert(strstr(log, "idempotent skip"));
		memset(&in.acl, 0, sizeof(in.acl));
		in.acl.present = true;
		apply_cfg(&in, ZMESH_OK);
		assert(cfg_is("zmesh_ac_r0_s1", "macfilter", "allow"));
		assert(cfg_is("zmesh_ac_r0_s1", "maclist", "10:00:00:00:00:99"));
		assert(cfg_is("zmesh_ac_r0_s1", "zmesh_acl", NULL));
		assert(cfg_is("zmesh_ac_r0_s1", "key", "OnlyForIoT") && cfg_is("zmesh_ac_r0_s1", "ieee80211r", "0"));
		in.acl.present = false;
	}
	printf("[PASS] main SSID and FT leave the AC VAP alone (%s)\n", g_root_commands ? "uci" : "sandbox");
}

/* Multiple active LAN APs, including a primary from an older installation.
 * The global ACL still reaches each LAN AP. M2 and FT belong to just one. */
static void check_primary_ap(void)
{
	static struct zmesh_intent_ir in = {
		.tx_id = 760U, .ssid = "Updated", .passphrase = "test-wireless",
		.akm_mask = ZMESH_AKM_PSK2, .band_mask = 0x01U, .roam_11r = true,
		.acl = { .present = true, .policy = ZMESH_WSC_ACL_DENY, .count = 1U,
			 .macs = { { 0x10, 0, 0, 0, 0, 1 } } }
	};
	static struct zmesh_intent_ir saved;
	static const struct {
		const char *section, *uci, *json;
		bool with_default;
		unsigned int main;
	} cases[] = {
		{ "zmesh_ap_radio0", "", "", true, 2U },
		{ "zmesh_iot_radio0", "", "", true, 2U },
		{ "zmesh_iot_radio0", "", "", false, 0U },
		{ "zmesh_ap_radio0", "", "", false, 1U },
		{ "zmesh_ap_radio0", "\toption zmesh_managed '1'\n", ",\"zmesh_managed\":\"1\"", false, 1U },
		{ "zmesh_ap_radio1", "", "", false, 0U },
		{ "zmesh_ap_radio0", "\toption isolate '1'\n", ",\"isolate\":true", false, 0U },
		{ "zmesh_ap_radio0", "\toption disabled '1'\n", ",\"disabled\":\"1\"", false, 0U },
		{ "zmesh_ap_radio0", "\toption mlo '1'\n", ",\"mlo\":1", false, 0U },
		{ "zmesh_ap_radio0", "\toption isolate 'Yes'\n", ",\"isolate\":\"Yes\"", false, 0U },
		{ "zmesh_ap_radio0", "\toption disabled 'true'\n", ",\"disabled\":\"true\"", false, 0U },
		{ "zmesh_ap_radio0", "\toption mlo 'on'\n", ",\"mlo\":\"on\"", false, 0U },
		{ "default_radio0", "\toption zmesh_managed 'enabled'\n", ",\"zmesh_managed\":\"enabled\"", false, 0U },
		{ "zmesh_ap_radio0", "\tlist device 'radio1'\n", ",\"device\":[\"radio0\",\"radio1\"]", false, 0U }
	};
	static const char *const names[] = { "Spare", "Old", "Default" };
	static const char *const ifnames[] = { "phy0.0-ap1", "phy0.0-ap0", "phy0.1-ap0" };
	static char cfg[1536];
	size_t nr, ni, i, j;

	for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
		(void)snprintf(cfg, sizeof(cfg),
			"config wifi-device 'radio0'\n\toption band '2g'\n"
			"config wifi-iface 'custom'\n\toption device 'radio0'\n\toption mode 'ap'\n"
			"\toption network 'lan'\n\toption ssid 'Spare'\n"
			"\toption ieee80211k '0'\n\toption bss_transition '0'\n"
			"config wifi-iface '%s'\n\tlist device 'radio0'\n\toption mode 'ap'\n"
			"\tlist network 'lan'\n\toption ssid 'Old'\n%s%s", cases[i].section, cases[i].uci,
			cases[i].with_default ?
			"config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n"
			"\toption network 'lan'\n\toption ssid 'Default'\n" : "");
		zput("etc/config/wireless", cfg);
		parse_wireless_uci(&nr, &ni);
		assert(nr == 1U && ni == (cases[i].with_default ? 3U : 2U));
		if (g_root_commands) {
			(void)snprintf(cfg, sizeof(cfg),
				"{\"radio0\":{\"interfaces\":[{\"section\":\"custom\",\"ifname\":\"phy0.0-ap1\","
				"\"config\":{\"mode\":\"ap\",\"network\":\"lan\",\"ssid\":\"Spare\"}},"
				"{\"section\":\"%s\",\"ifname\":\"phy0.0-ap0\","
				"\"config\":{\"mode\":\"ap\",\"network\":[\"lan\"],\"ssid\":\"Old\"%s}}%s]}}",
				cases[i].section, cases[i].json, cases[i].with_default ?
				",{\"section\":\"default_radio0\",\"ifname\":\"phy0.1-ap0\","
				"\"config\":{\"mode\":\"ap\",\"network\":[\"lan\"],\"ssid\":\"Default\"}}" : "");
			zput("status", cfg);
			live_status(nr);
			assert(g_live[0].n_ap == ni);
			assert(!strcmp(g_live[0].ap[0].ifname, ifnames[cases[i].main]));
		}
		apply_cfg(&in, ZMESH_OK);
		parse_wireless_uci(&nr, &ni);
		for (j = 0U; j < ni; j++) {
			assert(!strcmp(g_ifaces[j].ssid, j == cases[i].main ? "Updated" : names[j]));
			assert(g_ifaces[j].ieee80211r == (j == cases[i].main));
			assert(!strcmp(g_ifaces[j].key, j == cases[i].main ? in.passphrase : ""));
			if (g_root_commands)
				assert(cfg_is(g_ifaces[j].uci_name, "macfilter", "deny"));
		}
		assert(zwrt_load_roam(&saved) && saved.roam_11r && saved.mdid == 0x5a4dU);
	}
	live_reset();
	printf("[PASS] primary BSSID, M2 and FT follow default, legacy, then other LAN AP (%s)\n",
	       g_root_commands ? "uci" : "sandbox");
}

/* A new AC plan recreates the sections, even when the MAC list did not change. */
static void check_rebuilt_acl(void)
{
	static struct zmesh_intent_ir in = {
		.ssid = "Main", .akm_mask = ZMESH_AKM_OPEN, .band_mask = 0x01U, .tx_id = 400U,
		.acl = {
			.present = true, .policy = ZMESH_WSC_ACL_DENY, .count = 2U,
			.macs = { { 0x10, 0, 0, 0, 0, 1 }, { 0x10, 0, 0, 0, 0, 2 } }
		}
	};
	static struct zmesh_ext_ac_vap_plan_msg plan = {
		.tx_id = 500U, .vap_count = 1U,
		.vaps = { { .slot_idx = 1U, .band_mask = 0x03U, .akm_mask = ZMESH_AKM_PSK2,
			    .ssid = "IoT", .passphrase = "OnlyForIoT" } }
	};
	char log[160];

	zput("etc/config/wireless", g_wireless);
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("ap0", "macfilter", "deny") && cfg_is("ap1", "macfilter", NULL));
	assert(zwrt_apply_ac_vap_plan(&plan, log, sizeof(log)) == ZMESH_OK);
	assert(zwrt_confirm_2pc(plan.tx_id, NULL, 0U) == ZMESH_OK);
	assert(cfg_is("zmesh_ac_r0_s1", "ssid", "IoT"));
	assert(cfg_is("zmesh_ac_r0_s1", "macfilter", "deny"));
	assert(cfg_is("zmesh_ac_r0_s1", "maclist", "10:00:00:00:00:01 10:00:00:00:00:02"));
	assert(cfg_is("zmesh_ac_r1_s1", "macfilter", NULL));
	assert(zwrt_apply_intent(&in, log, sizeof(log)) == ZMESH_OK);
	assert(strstr(log, "idempotent skip"));
	/* A locally edited list no longer matches the controller's marker.
	 * Reject it before deleting the existing VAP or copying that list. */
	assert(system("uci add_list wireless.ap0.maclist=10:00:00:00:00:03 && uci commit wireless") == 0);
	plan.tx_id++;
	assert(zwrt_apply_ac_vap_plan(&plan, log, sizeof(log)) == ZMESH_ERR_IO);
	assert(cfg_is("zmesh_ac_r0_s1", "maclist", "10:00:00:00:00:01 10:00:00:00:00:02"));
	assert(system("uci del_list wireless.ap0.maclist=10:00:00:00:00:03 && uci commit wireless") == 0);
	memset(&in.acl, 0, sizeof(in.acl));
	in.acl.present = true;
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("zmesh_ac_r0_s1", "macfilter", NULL));
	assert(cfg_is("zmesh_ac_r0_s1", "zmesh_acl", NULL));
	assert(cfg_is("zmesh_ac_r0_s1", "key", "OnlyForIoT"));
	printf("[PASS] new AC VAP takes the MAC list of its own radio\n");

	/* A filter local to the IoT AP survives a rebuild, including while
	 * the controller's list is active. It must not follow another profile. */
	assert(system("uci delete wireless.zmesh_ac_r0_s1.network && "
		      "uci add_list wireless.zmesh_ac_r0_s1.network=lan && "
		      "uci set wireless.zmesh_ac_r0_s1.macfilter=allow && "
		      "uci add_list wireless.zmesh_ac_r0_s1.maclist=10:00:00:00:00:98 && "
		      "uci add_list wireless.zmesh_ac_r0_s1.maclist=10:00:00:00:00:99 && uci commit wireless") == 0);
	plan.tx_id++;
	plan.vaps[0].vap_flags = ZMESH_VAP_F_11R;
	assert(zwrt_apply_ac_vap_plan(&plan, log, sizeof(log)) == ZMESH_OK);
	assert(zwrt_confirm_2pc(plan.tx_id++, NULL, 0U) == ZMESH_OK);
	assert(cfg_is("zmesh_ac_r0_s1", "macfilter", "allow"));
	assert(cfg_is("zmesh_ac_r1_s1", "macfilter", NULL));
	in.acl.policy = ZMESH_WSC_ACL_DENY;
	in.acl.count = 1U;
	memcpy(in.acl.macs, "\x10\0\0\0\0\x01", 6U);
	apply_cfg(&in, ZMESH_OK);
	assert(zwrt_apply_ac_vap_plan(&plan, log, sizeof(log)) == ZMESH_OK);
	assert(zwrt_confirm_2pc(plan.tx_id++, NULL, 0U) == ZMESH_OK);
	assert(cfg_is("zmesh_ac_r0_s1", "macfilter", "deny"));
	assert(cfg_is("zmesh_ac_r0_s1", "zmesh_acl_macfilter", "allow"));
	memset(&in.acl, 0, sizeof(in.acl));
	in.acl.present = true;
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("zmesh_ac_r0_s1", "macfilter", "allow"));
	assert(cfg_is("zmesh_ac_r0_s1", "maclist", "10:00:00:00:00:98 10:00:00:00:00:99"));
	assert(cfg_is("zmesh_ac_r0_s1", "zmesh_acl_maclist", NULL));
	for (unsigned int i = 0U; i < 5U; i++) {
		static const char *const change[] = {
			"uci set wireless.zmesh_ac_r0_s1.ssid=Other",
			"uci set wireless.zmesh_ac_r0_s1.network=guest",
			"uci add_list wireless.zmesh_ac_r0_s1.network=guest",
			"uci set wireless.zmesh_ac_r0_s1.device=radio1",
			"uci rename wireless.zmesh_ac_r0_s1=zmesh_ac_r0_s2"
		};
		assert(system("uci set wireless.zmesh_ac_r0_s1.macfilter=allow && "
			      "uci add_list wireless.zmesh_ac_r0_s1.maclist=10:00:00:00:00:99") == 0);
		assert(system(change[i]) == 0 && system("uci commit wireless") == 0);
		assert(zwrt_apply_ac_vap_plan(&plan, log, sizeof(log)) == ZMESH_OK);
		assert(zwrt_confirm_2pc(plan.tx_id++, NULL, 0U) == ZMESH_OK);
		assert(cfg_is("zmesh_ac_r0_s1", "macfilter", NULL));
		assert(cfg_is("zmesh_ac_r0_s1", "maclist", NULL));
	}
	printf("[PASS] AC rebuild keeps local filters on the original profile only\n");
}

/* A failed prepare gets no 2PC timer. Neither file may change or reload. */
static void check_vap_failures(void)
{
	static const char *const faults[] = { NULL, "fail_proto", "full.network", "full.wireless" };
	static const char *const paths[] = { "zwrt-tx-pending", "zwrt-wireless.bak", "zwrt-network.bak" };
	static struct zmesh_ext_ac_vap_plan_msg plan = {
		.tx_id = 610U, .vap_count = 1U,
		.vaps = { { .slot_idx = 1U, .band_mask = 1U, .ssid = "IoT", .vlan_id = 20U } }
	};
	static const char old[] =
		"config wifi-device 'radio0'\n\toption band '2g'\n"
		"config wifi-iface 'zmesh_ac_r0_s1'\n\toption device 'radio0'\n"
		"\toption mode 'ap'\n\toption network 'zmesh_vlan_20'\n"
		"\toption ssid 'IoT'\n\toption zmesh_managed '1'\n\toption macfilter 'allow'\n";
	static char cfg[640];
	size_t i, j;
	char path[192];

	zput("etc/config/network", "config interface 'lan'\n\toption proto 'static'\n");
	(void)reloads();
	for (i = 0U; i < sizeof(faults) / sizeof(faults[0]); i++) {
		/* A long scalar cannot go through the normal 90-byte option writer. */
		(void)snprintf(cfg, sizeof(cfg), "%s\toption maclist '%s'\n", old,
			       faults[i] ? "10:00:00:00:00:01" :
			       "10:00:00:00:00:01 10:00:00:00:00:02 10:00:00:00:00:03 "
			       "10:00:00:00:00:04 10:00:00:00:00:05 10:00:00:00:00:06");
		zput("etc/config/wireless", cfg);
		assert(system("cp $ZT/etc/config/wireless $ZT/old_wifi && cp $ZT/etc/config/network $ZT/old_net") == 0);
		if (faults[i])
			zput(faults[i], "");
		assert(zwrt_apply_ac_vap_plan(&plan, NULL, 0U) == ZMESH_ERR_IO);
		if (faults[i]) {
			(void)snprintf(path, sizeof(path), "%s/%s", g_zt, faults[i]);
			assert(unlink(path) == 0);
		}
		assert(system("cmp $ZT/old_wifi $ZT/etc/config/wireless && cmp $ZT/old_net $ZT/etc/config/network && "
			      "uci changes wireless >$ZT/changes && uci changes network >>$ZT/changes && [ ! -s $ZT/changes ]") == 0);
		for (j = 0U; j < sizeof(paths) / sizeof(paths[0]); j++) {
			(void)snprintf(path, sizeof(path), "%s/%s.%u", g_work_dir, paths[j], (unsigned)plan.tx_id);
			assert(access(path, F_OK) != 0 && errno == ENOENT);
		}
		plan.tx_id++;
	}
	assert(!reloads() && !zlines("net_reload"));
	assert(zwrt_apply_ac_vap_plan(&plan, NULL, 0U) == ZMESH_OK);
	assert(zwrt_confirm_2pc(plan.tx_id, NULL, 0U) == ZMESH_OK);
	assert(reloads() == 1U && zlines("net_reload") == 1U);
	assert(cfg_is("zmesh_ac_r0_s1", "macfilter", "allow"));
	assert(cfg_is("zmesh_ac_r0_s1", "maclist", "10:00:00:00:00:01"));
	assert(system("[ \"$(uci get network.zmesh_vlan_20.device)\" = br-lan.20 ]") == 0);
	printf("[PASS] tagged AC failures preserve network and wireless, then retry once\n");
}

/* Two default APs plus eight AC slots per radio exceed the old 16 entries. */
static void check_full_ac_slots(void)
{
	static struct zmesh_ext_ac_vap_plan_msg plan = {
		.tx_id = 710U, .vap_count = ZMESH_WIRE_MAX_AC_VAPS
	};
	static struct zmesh_intent_ir in = {
		.tx_id = 720U, .ssid = "Main", .akm_mask = ZMESH_AKM_OPEN, .band_mask = 3U,
		.acl = {
			.present = true, .policy = ZMESH_WSC_ACL_DENY, .count = 1U,
			.macs = { { 0x10, 0, 0, 0, 0, 1 } }
		}
	};
	size_t i, nr, ni;

	zput("etc/config/wireless",
	     "config wifi-device 'radio0'\n\toption band '2g'\n"
	     "config wifi-device 'radio1'\n\toption band '5g'\n"
	     "config wifi-iface 'ap0'\n\toption device 'radio0'\n\toption mode 'ap'\n"
	     "\toption network 'lan'\n\toption ssid 'Main'\n"
	     "config wifi-iface 'ap1'\n\toption device 'radio1'\n\toption mode 'ap'\n"
	     "\toption network 'lan'\n\toption ssid 'Main'\n");
	for (i = 0U; i < plan.vap_count; ++i) {
		struct zmesh_wire_ac_vap *vap = &plan.vaps[i];

		vap->slot_idx = (uint8_t)i;
		vap->band_mask = 3U;
		vap->akm_mask = ZMESH_AKM_OPEN;
		(void)snprintf(vap->ssid, sizeof(vap->ssid), "VAP%zu", i);
	}
	assert(zwrt_apply_ac_vap_plan(&plan, NULL, 0U) == ZMESH_OK);
	assert(zwrt_confirm_2pc(plan.tx_id, NULL, 0U) == ZMESH_OK);
	assert(cfg_is("zmesh_ac_r1_s7", "ssid", "VAP7"));
	assert(system("uci set wireless.zmesh_ac_r1_s7.macfilter=allow && "
		      "uci add_list wireless.zmesh_ac_r1_s7.maclist=10:00:00:00:00:99 && uci commit wireless") == 0);
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("zmesh_ac_r1_s7", "macfilter", "deny"));
	parse_wireless_uci(&nr, &ni);
	assert(nr == 2U && ni == 2U + 2U * plan.vap_count);
	for (i = 0U; i < ni; ++i)
		assert(g_ifaces[i].acl[0]);
	memset(&in.acl, 0, sizeof(in.acl));
	in.acl.present = true;
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("zmesh_ac_r1_s6", "macfilter", NULL) && cfg_is("zmesh_ac_r1_s6", "ssid", "VAP6"));
	assert(cfg_is("zmesh_ac_r1_s7", "macfilter", "allow") && cfg_is("zmesh_ac_r1_s7", "ssid", "VAP7"));
	assert(cfg_is("zmesh_ac_r1_s7", "maclist", "10:00:00:00:00:99"));
	printf("[PASS] global MAC list reaches all AC slots and restores the last local filter\n");
}

static void check_settings(void)
{
	static struct zmesh_radio_ir r[ZMESH_MAX_RADIOS];
	static struct zmesh_intent_ir in;
	struct zmesh_radio_cfg_ir *c;
	char p[192];

	memset(&in, 0, sizeof(in));
	(void)snprintf(in.ssid, sizeof(in.ssid), "It's \"Me\"");
	(void)snprintf(in.passphrase, sizeof(in.passphrase), "pass'word");
	in.akm_mask = ZMESH_AKM_PSK2;
	in.roam_11k = in.roam_11v = true;
	(void)reloads();

	/* Names only, no extension: the radios stay as they are. Quotes survive */
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("ap0", "ssid", "It's \"Me\"") && cfg_is("ap1", "key", "pass'word"));
	assert(cfg_is("radio1", "channel", "149") && reloads() == 1U);
	apply_cfg(&in, ZMESH_OK);
	assert(reloads() == 0U);
	/* 802.11v alone is a change */
	in.roam_11v = false;
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("ap0", "bss_transition", "0") && reloads() == 1U);
	{
		struct zmesh_intent_ir old = { .mdid = 0U };

		assert(zwrt_load_roam(&old) && old.roam_11k && !old.roam_11v && !old.roam_11r);
	}

	/* Settings and a new name: one reload */
	in.radio_cfg.present = true;
	(void)snprintf(in.ssid, sizeof(in.ssid), "Home2");
	c = set_radio(&in, 1U, ZMESH_SET_CHANNEL | ZMESH_SET_HTMODE | ZMESH_SET_POWER_LEVEL);
	c->channel = 36U;
	c->gen = ZMESH_GEN_HE;
	c->width = 80U;
	c->power_level = 2U;
	c = set_radio(&in, 0U, ZMESH_SET_DISABLED);
	c->disabled = true;
	apply_cfg(&in, ZMESH_OK);
	assert(reloads() == 1U && cfg_is("ap1", "ssid", "Home2"));
	assert(cfg_is("radio1", "channel", "36") && cfg_is("radio1", "htmode", "HE80"));
	assert(cfg_is("radio1", "txpower", "17"));	/* 23 - 6 */
	assert(cfg_is("radio1", "zmesh_orig_channel", "149"));
	assert(cfg_is("radio0", "disabled", "1") && cfg_is("radio0", "zmesh_orig_disabled", "__unset__"));
	probe_all(r);
	assert(r[1].cfg_channel == 36U && r[1].cfg_width == 80U && r[1].cfg_txpower == 17);
	assert(r[0].disabled && r[1].cfg_err == ZMESH_RCFG_OK);
	apply_cfg(&in, ZMESH_OK);
	assert(reloads() == 0U);

	/* Not possible: refused, the rest of it still done */
	in.radio_cfg.count = 0U;
	c = set_radio(&in, 1U, ZMESH_SET_CHANNEL | ZMESH_SET_HTMODE | ZMESH_SET_TXPOWER);
	c->channel = 52U;	/* disabled here */
	c->gen = ZMESH_GEN_HE;
	c->width = 80U;
	c->txpower_dbm = 12;
	apply_cfg(&in, ZMESH_OK);
	probe_all(r);
	assert(r[1].cfg_err == ZMESH_RCFG_ERR_CHANNEL);
	assert(cfg_is("radio1", "channel", "36") && cfg_is("radio1", "txpower", "12"));
	/* The setting for the 2.4 GHz radio is gone: back to what it was */
	assert(cfg_is("radio0", "disabled", NULL) && cfg_is("radio0", "zmesh_orig_disabled", NULL));
	c->channel = 165U;	/* no 80 MHz around it */
	apply_cfg(&in, ZMESH_OK);
	assert(g_live[1].cfg_err == ZMESH_RCFG_ERR_MODE && cfg_is("radio1", "channel", "36"));
	c->channel = 36U;
	c->gen = ZMESH_GEN_VHT;
	c->width = 160U;
	apply_cfg(&in, ZMESH_OK);
	assert(g_live[1].cfg_err == ZMESH_RCFG_ERR_MODE && cfg_is("radio1", "htmode", "HE80"));

	/* A level with channel auto: no matter which channel is running, or none */
	{
		static const char *const chan[] = { "36 (5180", "149 (5745", NULL };
		char txt[128];
		size_t i;

		c = &in.radio_cfg.r[0];
		c->set = ZMESH_SET_CHANNEL | ZMESH_SET_POWER_LEVEL;
		c->channel = 0U;
		c->power_level = 2U;
		(void)reloads();
		for (i = 0U; i < 3U; ++i) {
			txt[0] = '\0';
			if (chan[i])
				(void)snprintf(txt, sizeof(txt), "\tInterface phy0.1-ap0\n"
					       "\t\tchannel %s MHz), width: 20 MHz\n", chan[i]);
			zput("iwdev", txt);
			live_expire();
			apply_cfg(&in, ZMESH_OK);
			assert(g_live[1].cfg_err == ZMESH_RCFG_OK);
			assert(g_live[1].channel == (i == 0U ? 36U : i == 1U ? 149U : 0U));
			assert(cfg_is("radio1", "txpower", "17"));	/* 23 - 6 */
			assert(reloads() == (i ? 0U : 1U));
		}
		c->power_level = 3U;
		apply_cfg(&in, ZMESH_OK);
		assert(cfg_is("radio1", "txpower", "11"));
		zput("iwdev", g_iwdev);
		live_expire();
		c->set = ZMESH_SET_CHANNEL | ZMESH_SET_HTMODE | ZMESH_SET_TXPOWER;
		c->channel = 36U;
		c->width = 80U;
		c->gen = ZMESH_GEN_HE;
		c->txpower_dbm = 12;
		apply_cfg(&in, ZMESH_OK);
	}

	/* Backhaul on 5 GHz: only more power is allowed */
	put_iwdev("\tInterface mesh0\n\t\ttype mesh point\n"
		  "\t\tchannel 36 (5180 MHz), width: 80 MHz, center1: 5210 MHz\n");
	live_expire();
	c->txpower_dbm = 10;
	apply_cfg(&in, ZMESH_OK);
	assert(g_live[1].cfg_err == ZMESH_RCFG_ERR_BACKHAUL && cfg_is("radio1", "txpower", "12"));
	c->txpower_dbm = 20;
	apply_cfg(&in, ZMESH_OK);
	assert(g_live[1].cfg_err == ZMESH_RCFG_OK && cfg_is("radio1", "txpower", "20"));
	c->set = ZMESH_SET_CHANNEL | ZMESH_SET_HTMODE | ZMESH_SET_POWER_LEVEL;
	c->power_level = 3U;
	apply_cfg(&in, ZMESH_OK);
	assert(g_live[1].cfg_err == ZMESH_RCFG_ERR_BACKHAUL && cfg_is("radio1", "txpower", "20"));
	c->power_level = 1U;
	apply_cfg(&in, ZMESH_OK);
	assert(g_live[1].cfg_err == ZMESH_RCFG_OK && cfg_is("radio1", "txpower", NULL));
	/* No longer managed, but the 18 dBm from before are less */
	c->set = ZMESH_SET_CHANNEL | ZMESH_SET_HTMODE;
	apply_cfg(&in, ZMESH_OK);
	assert(g_live[1].cfg_err == ZMESH_RCFG_ERR_BACKHAUL && cfg_is("radio1", "txpower", NULL));
	assert(cfg_is("radio1", "zmesh_orig_txpower", "18"));
	c->set = ZMESH_SET_CHANNEL | ZMESH_SET_HTMODE | ZMESH_SET_TXPOWER;
	c->width = 20U;
	c->txpower_dbm = 23;	/* the limit of the channel: as much as before */
	apply_cfg(&in, ZMESH_OK);
	assert(g_live[1].cfg_err == ZMESH_RCFG_ERR_BACKHAUL);
	assert(cfg_is("radio1", "htmode", "HE80") && cfg_is("radio1", "txpower", "23"));
	c->txpower_dbm = 10;
	zput("iwdev", g_iwdev);
	live_expire();

	/* A full flash: an error, nothing staged, and it works the next time */
	(void)reloads();
	zput("full", "");
	apply_cfg(&in, ZMESH_ERR_IO);
	assert(g_live[1].cfg_err == ZMESH_RCFG_ERR_WRITE && reloads() == 0U);
	assert(cfg_is("radio1", "htmode", "HE80"));
	(void)zlines("full");
	(void)snprintf(p, sizeof(p), "%s/full", g_zt);
	(void)unlink(p);
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("radio1", "htmode", "HE20") && g_live[1].cfg_err == ZMESH_RCFG_OK);

	/* No longer managed: restored, but not the channel the user has changed */
	{
		char *av[] = { "uci", "set", "wireless.radio1.channel=40", NULL };
		char *ac[] = { "uci", "commit", "wireless", NULL };

		assert(run_exec_sync(av) == 0 && run_exec_sync(ac) == 0);
	}
	in.radio_cfg.count = 0U;
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("radio1", "channel", "40") && cfg_is("radio1", "htmode", "HE20"));
	assert(cfg_is("radio1", "txpower", "18"));
	assert(cfg_is("radio1", "zmesh_orig_channel", NULL) && cfg_is("radio1", "zmesh_set_channel", NULL));
	assert(cfg_is("radio1", "zmesh_orig_txpower", NULL));
	(void)reloads();

	/* An old deadman does not undo a newer change with the same number */
	zmesh_zwrt_set_options(false, 1U, "br-lan");
	(void)snprintf(in.ssid, sizeof(in.ssid), "Old");
	in.tx_id = 7U;
	assert(zwrt_apply_intent(&in, NULL, 0U) == ZMESH_OK);
	(void)zwrt_confirm_2pc(7U, NULL, 0U);
	zmesh_zwrt_set_options(false, 60U, "br-lan");
	(void)snprintf(in.ssid, sizeof(in.ssid), "New");
	assert(zwrt_apply_intent(&in, NULL, 0U) == ZMESH_OK);
	(void)sleep(2U);
	assert(cfg_is("ap1", "ssid", "New"));
	/* Unconfirmed, it does its work, radio settings included */
	(void)zwrt_confirm_2pc(0U, NULL, 0U);
	zmesh_zwrt_set_options(false, 1U, "br-lan");
	c = set_radio(&in, 1U, ZMESH_SET_CHANNEL);
	c->channel = 44U;
	in.tx_id = 8U;
	assert(zwrt_apply_intent(&in, NULL, 0U) == ZMESH_OK && cfg_is("radio1", "channel", "44"));
	(void)sleep(2U);
	assert(cfg_is("radio1", "channel", "40") && cfg_is("radio1", "zmesh_orig_channel", NULL));
	printf("[PASS] radio settings: one reload, refused values, backhaul, restore, write error, rollback\n");
}

static void check_list_networks(void)
{
	static struct zmesh_intent_ir in = {
		.tx_id = 730U, .ssid = "Updated", .akm_mask = ZMESH_AKM_OPEN, .band_mask = 1U,
		.acl = { .present = true, .policy = ZMESH_WSC_ACL_DENY, .count = 1U,
			 .macs = { { 0x10, 0, 0, 0, 0, 1 } } }
	};

	zput("etc/config/wireless",
	     "config wifi-device 'radio0'\n\toption band '2g'\n"
	     "config wifi-iface 'home'\n\toption device 'radio0'\n\toption mode 'ap'\n"
	     "\tlist network 'lan'\n\toption ssid 'Home'\n"
	     "config wifi-iface 'guest'\n\toption device 'radio0'\n\toption mode 'ap'\n"
	     "\tlist network 'guest'\n\toption ssid 'Guest'\n"
	     "config wifi-iface 'mixed'\n\toption device 'radio0'\n\toption mode 'ap'\n"
	     "\tlist network 'lan'\n\tlist network 'guest'\n\toption ssid 'Mixed'\n");
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("home", "ssid", "Updated") && cfg_is("home", "macfilter", "deny"));
	assert(cfg_is("guest", "ssid", "Guest") && cfg_is("guest", "macfilter", NULL));
	assert(cfg_is("mixed", "ssid", "Mixed") && cfg_is("mixed", "macfilter", NULL));
	printf("[PASS] single LAN list, guest and multi-network APs\n");
}

/* The MAC list of the controller on the APs, the user's own one is kept */
static void check_acl(void)
{
	static struct zmesh_intent_ir in;
	char cmd[512];

	memset(&in, 0, sizeof(in));
	zput("etc/config/wireless", g_wireless);
	(void)snprintf(cmd, sizeof(cmd), "uci set wireless.ap1.macfilter=deny && "
		       "uci add_list wireless.ap1.maclist=10:00:00:00:00:99 && uci commit wireless");
	assert(system(cmd) == 0);
	(void)snprintf(in.ssid, sizeof(in.ssid), "Home");
	in.akm_mask = ZMESH_AKM_OPEN;
	in.tx_id = 50U;
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("ap0", "macfilter", NULL) && cfg_is("ap1", "maclist", "10:00:00:00:00:99"));
	(void)reloads();

	in.acl.present = true;
	in.acl.policy = ZMESH_WSC_ACL_ALLOW;
	in.acl.count = 2U;
	memcpy(in.acl.macs, "\x10\0\0\0\0\x01\x10\0\0\0\0\x02", 12U);
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("ap0", "macfilter", "allow") && cfg_is("ap1", "macfilter", "allow"));
	assert(cfg_is("ap0", "maclist", "10:00:00:00:00:01 10:00:00:00:00:02"));
	assert(cfg_is("ap1", "maclist", "10:00:00:00:00:01 10:00:00:00:00:02") && reloads() == 1U);
	apply_cfg(&in, ZMESH_OK);
	assert(reloads() == 0U);
	/* Another list; one that is not in the M2 stays */
	in.acl.policy = ZMESH_WSC_ACL_DENY;
	in.acl.count = 1U;
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("ap1", "macfilter", "deny") && cfg_is("ap1", "maclist", "10:00:00:00:00:01"));
	in.acl.present = false;
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("ap0", "maclist", "10:00:00:00:00:01") && reloads() == 1U);
	/* Off: as before */
	memset(&in.acl, 0, sizeof(in.acl));
	in.acl.present = true;
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("ap0", "macfilter", NULL) && cfg_is("ap0", "maclist", NULL) &&
	       cfg_is("ap0", "zmesh_acl", NULL));
	assert(cfg_is("ap1", "macfilter", "deny") && cfg_is("ap1", "maclist", "10:00:00:00:00:99") &&
	       cfg_is("ap1", "zmesh_acl_maclist", NULL) && reloads() == 1U);
	apply_cfg(&in, ZMESH_OK);
	assert(reloads() == 0U);
	printf("[PASS] MAC list of the controller on the APs\n");
}

/*
 * What a radio can do is not known (just started, driver without an answer):
 * nothing unchecked is written, nothing else waits for it, and it is done later.
 */
static void check_waiting(void)
{
	static struct zmesh_radio_ir r[ZMESH_MAX_RADIOS];
	static struct zmesh_intent_ir in;
	struct zmesh_radio_cfg_ir *c;
	unsigned int i;

	memset(&in, 0, sizeof(in));
	zput("etc/config/wireless", g_wireless);
	(void)snprintf(in.ssid, sizeof(in.ssid), "Wait");
	in.akm_mask = ZMESH_AKM_OPEN;
	in.tx_id = 100U;
	in.radio_cfg.present = true;
	c = set_radio(&in, 0U, ZMESH_SET_CHANNEL | ZMESH_SET_HTMODE);
	c->channel = 5U;
	c->gen = ZMESH_GEN_HE;
	c->width = 20U;
	c = set_radio(&in, 1U, ZMESH_SET_CHANNEL | ZMESH_SET_HTMODE | ZMESH_SET_TXPOWER);
	c->channel = 36U;
	c->gen = ZMESH_GEN_HE;
	c->width = 80U;
	c->txpower_dbm = 12;

	/* 2.4 GHz answers, 5 GHz does not */
	zput("channels", "Band 1:\n\t* 2432 MHz [5] \n\t  Maximum TX power: 20.0 dBm\n");
	live_reset();
	(void)reloads();
	assert(!zwrt_radio_cfg_due());
	apply_cfg(&in, ZMESH_OK);
	assert(reloads() == 1U && cfg_is("ap0", "ssid", "Wait") && cfg_is("ap1", "ssid", "Wait"));
	assert(cfg_is("radio0", "channel", "5") && cfg_is("radio0", "htmode", "HE20"));
	assert(g_live[0].cfg_err == ZMESH_RCFG_OK);
	/* Both 5 GHz radios without channels: not even clear which one is meant */
	assert(g_live[1].cfg_err == ZMESH_RCFG_WAIT);
	assert(cfg_is("radio1", "channel", "149") && cfg_is("radio1", "htmode", "HE20"));
	assert(cfg_is("radio1", "txpower", "18") && cfg_is("radio1", "zmesh_orig_channel", NULL));
	/* Said so, asked again now and then, not applied again and again */
	for (i = 0U; i < 5U; ++i) {
		probe_all(r);
		assert(r[1].cfg_err == ZMESH_RCFG_WAIT && !zwrt_radio_cfg_due());
	}
	assert(g_due.caps <= zmesh_mono_ms() + LIVE_CAPS_WAIT_MS);

	/* The channels, but not the modes: what needs neither is done */
	zput("channels", g_channels);
	put_pretty("etc/board.json", "{\"wlan\":{\"phy0\":{\"path\":\"soc/pcie\",\"info\":{\"bands\":{},"
		   "\"radios\":[{\"index\":1,\"freq_ranges\":[[5150000,5350000]]},"
		   "{\"index\":2,\"freq_ranges\":[[5470000,5725000]]}]}}}}\n");
	live_reset();
	probe_all(r);
	assert(r[1].modes == 0U && zwrt_radio_cfg_due());
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("radio1", "channel", "149") && g_live[1].cfg_err == ZMESH_RCFG_WAIT);
	assert(cfg_is("radio1", "txpower", "12") && cfg_is("radio1", "zmesh_orig_channel", NULL));
	c->channel = 200U;	/* on no 5 GHz radio: no need to wait for that */
	apply_cfg(&in, ZMESH_OK);
	assert(g_live[1].cfg_err == ZMESH_RCFG_ERR_CHANNEL && cfg_is("radio1", "channel", "149"));
	c->channel = 36U;
	in.radio_cfg.r[1].set |= ZMESH_SET_DISABLED;
	apply_cfg(&in, ZMESH_OK);
	assert(!zwrt_radio_cfg_due());

	/* All there: once more, and then no more */
	put_pretty("etc/board.json", g_board);
	g_due.caps = 0ULL;
	probe_all(r);
	assert(zwrt_radio_cfg_due());
	(void)reloads();
	in.band_mask = ZMESH_BAND_NONE;
	(void)snprintf(in.ssid, sizeof(in.ssid), "Not this");
	apply_cfg(&in, ZMESH_OK);
	assert(reloads() == 1U && !zwrt_radio_cfg_due() && cfg_is("ap1", "ssid", "Wait"));
	assert(cfg_is("radio1", "channel", "36") && cfg_is("radio1", "htmode", "HE80"));
	assert(cfg_is("radio1", "txpower", "12") && cfg_is("radio1", "zmesh_orig_channel", "149"));
	assert(g_live[1].cfg_err == ZMESH_RCFG_OK);

	/* A failed query later: what was known stays known */
	(void)zlines("channels");
	g_due.caps = 0ULL;
	probe_all(r);
	assert(r[1].chans != 0ULL && r[1].cfg_err == ZMESH_RCFG_OK && !zwrt_radio_cfg_due());

	/* A power level is a part of a limit that is not known either */
	live_reset();
	in.radio_cfg.count = 0U;
	c = set_radio(&in, 0U, ZMESH_SET_POWER_LEVEL);
	c->power_level = 2U;
	apply_cfg(&in, ZMESH_OK);
	assert(g_live[0].cfg_err == ZMESH_RCFG_WAIT && cfg_is("radio0", "txpower", NULL));
	zput("channels", g_channels);
	g_due.caps = 0ULL;
	probe_all(r);
	assert(zwrt_radio_cfg_due());
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("radio0", "txpower", "14") && !zwrt_radio_cfg_due());
	(void)reloads();
	printf("[PASS] settings wait while the channels or modes of a radio are not known\n");
}

#define RADIO_5G(n, sub, more) \
	"config wifi-device '" n "'\n\toption band '5g'\n\toption path 'soc/pcie'\n" \
	"\toption radio '" sub "'\n\toption channel 'auto'\n\toption htmode 'HE20'\n" more

/* Two 5 GHz radios of one wiphy, the high one first in the config */
static void check_dual_5g(void)
{
	static const char board[] =
		"{\"wlan\":{\"phy0\":{\"path\":\"soc/pcie\",\"info\":{\"bands\":{"
		"\"5G\":{\"modes\":[\"HE20\",\"HE80\"]}},\"radios\":["
		"{\"index\":1,\"freq_ranges\":[[5490000,5895000]]},"
		"{\"index\":0,\"freq_ranges\":[[5170000,5330000]]}]}}}}\n";
	static struct zmesh_radio_ir r[ZMESH_MAX_RADIOS];
	static struct zmesh_intent_ir in;
	struct zmesh_radio_cfg_ir *c;
	size_t n = 0U;

	memset(&in, 0, sizeof(in));
	(void)snprintf(in.ssid, sizeof(in.ssid), "Dual");
	in.band_mask = ZMESH_BAND_NONE;
	in.radio_cfg.present = true;
	in.tx_id = 200U;
	put_pretty("status", "{}");
	zput("iwdev", "");
	zput("channels", g_channels);
	put_pretty("etc/board.json", board);
	zput("etc/config/wireless", RADIO_5G("high", "1", "") RADIO_5G("low", "0", ""));
	live_reset();
	assert(zwrt_probe_radios(r, ZMESH_MAX_RADIOS, &n, NULL, 0U, NULL, 0U) == ZMESH_OK && n == 2U);
	assert(r[0].chans == ((1ULL << 20) | (1ULL << 24)) && r[1].chans == 0xFULL);
	assert(r[0].subband == 1U && r[1].subband == 0U);
	assert(r[0].max_txpower == 30 && r[1].max_txpower == 23);
	c = set_radio(&in, 1U, ZMESH_SET_CHANNEL);
	c->channel = 40U;
	c = set_radio(&in, 1U, ZMESH_SET_CHANNEL);
	c->subband = 1U;
	c->channel = 149U;
	apply_cfg(&in, ZMESH_OK);
	assert(cfg_is("low", "channel", "40") && cfg_is("high", "channel", "149"));
	/* A channel of the other one is not possible */
	c->channel = 44U;
	apply_cfg(&in, ZMESH_ERR_NOENT);
	assert(g_live[0].cfg_err == ZMESH_RCFG_ERR_CHANNEL && cfg_is("high", "channel", "149"));
	assert(!zwrt_radio_cfg_due());

	/* A client or mesh interface on 40 is on the low one, the other is free */
	zput("iwdev", "\tInterface up0\n\t\ttype managed\n"
	     "\t\tchannel 40 (5200 MHz), width: 20 MHz, center1: 5200 MHz\n");
	live_expire();
	in.radio_cfg.r[0].channel = 36U;
	c->channel = 165U;
	apply_cfg(&in, ZMESH_OK);
	assert(g_live[1].cfg_err == ZMESH_RCFG_ERR_BACKHAUL && cfg_is("low", "channel", "40"));
	assert(g_live[0].cfg_err == ZMESH_RCFG_OK && cfg_is("high", "channel", "165"));
	/* Not connected; but configured, and only just not there */
	zput("iwdev", "\tInterface up0\n\t\ttype managed\n");
	zput("etc/config/wireless", RADIO_5G("high", "1", "") RADIO_5G("low", "0", "")
	     "config wifi-iface 'up'\n\toption device 'low'\n\toption mode 'sta'\n");
	live_expire();
	apply_cfg(&in, ZMESH_OK);
	assert(g_live[1].cfg_err == ZMESH_RCFG_ERR_BACKHAUL && cfg_is("low", "channel", "auto"));
	assert(g_live[0].cfg_err == ZMESH_RCFG_OK && cfg_is("high", "channel", "165"));

	/* Reserved for a mesh0 that is not there yet */
	zput("iwdev", "");
	zput("etc/config/wireless", RADIO_5G("high", "1", "") RADIO_5G("low", "0", ""));
	live_expire();
	zmesh_zwrt_reserve_uplink(44U);
	apply_cfg(&in, ZMESH_OK);
	assert(g_live[1].cfg_err == ZMESH_RCFG_ERR_BACKHAUL && cfg_is("low", "channel", "auto"));
	assert(g_live[0].cfg_err == ZMESH_RCFG_OK && cfg_is("high", "channel", "165"));
	zmesh_zwrt_reserve_uplink(0U);
	apply_cfg(&in, ZMESH_OK);
	assert(g_live[1].cfg_err == ZMESH_RCFG_OK && cfg_is("low", "channel", "36"));

	/* The part of each radio is not known: no channel is taken for its own */
	put_pretty("etc/board.json", "{\"wlan\":{\"phy0\":{\"path\":\"soc/pcie\",\"info\":{\"bands\":{"
		   "\"5G\":{\"modes\":[\"HE20\"]}}}}}}\n");
	zput("etc/config/wireless", RADIO_5G("high", "1", "") RADIO_5G("low", "0", ""));
	live_reset();
	apply_cfg(&in, ZMESH_ERR_NOENT);
	assert(g_live[0].chans == 0ULL && g_live[1].chans == 0ULL);
	assert(g_live[0].cfg_err == ZMESH_RCFG_WAIT && g_live[1].cfg_err == ZMESH_RCFG_WAIT);
	/* One of them known is enough to tell them apart */
	g_live[1].chans = 0xFULL;
	assert(radio_subband(0U) == 1U && radio_subband(1U) == 0U && zwrt_radio_cfg_due());
	g_live[1].chans = 0ULL;
	g_live[0].chans = 0xFULL << 20;
	assert(radio_subband(0U) == 1U && radio_subband(1U) == 0U);
	/* The same channels on both: the order of the config, as ever */
	g_live[1].chans = g_live[0].chans;
	assert(radio_subband(0U) == 0U && radio_subband(1U) == 1U);
	(void)reloads();
	printf("[PASS] two 5 GHz radios of one wiphy: channels, order, uplink\n");
}

static void check_fakes(const char *dir)
{
	static const char *const macs[] = { "phy0.0-ap0", "phy0.0-ap1", "phy0.1-ap0" };
	static char env[4096];
	char cmd[512], rel[64], mac[32];
	unsigned int i;

	(void)snprintf(g_zt, sizeof(g_zt), "%.50s/live", dir);
	(void)snprintf(cmd, sizeof(cmd),
		       "mkdir -p %s/bin %s/work %s/uci %s/etc/config %s/sys/class/ieee80211/phy0 "
		       "%s/sys/class/net/phy0.0-ap0 %s/sys/class/net/phy0.0-ap1 "
		       "%s/sys/class/net/phy0.1-ap0", g_zt, g_zt, g_zt, g_zt, g_zt, g_zt, g_zt, g_zt);
	assert(system(cmd) == 0);
	(void)snprintf(env, sizeof(env), "%s/bin:%s", g_zt, getenv("PATH"));
	assert(setenv("PATH", env, 1) == 0 && setenv("ZT", g_zt, 1) == 0);
	zput("bin/iw", g_fake_iw);
	zput("bin/ubus", g_fake_ubus);
	zput("bin/uci", g_fake_uci);
	zput("bin/zt-wifi", g_fake_wifi);
	zput("bin/zt-network", "#!/bin/sh\necho x >> $ZT/net_reload\n");
	put_pretty("status", g_status);
	zput("iwdev", g_iwdev);
	zput("channels", g_channels);
	zput("hapd", "{\"status\":\"ENABLED\"}\n");
	zput("survey", "\tfrequency:\t\t\t2452 MHz [in use]\n"
	     "\tchannel active time:\t\t1000 ms\n\tchannel busy time:\t\t200 ms\n");
	put_pretty("etc/board.json", g_board);
	zput("etc/config/wireless", g_wireless);
	zput("sys/class/ieee80211/phy0/macaddress", "02:00:00:00:10:00\n");
	for (i = 0U; i < 3U; ++i) {
		(void)snprintf(rel, sizeof(rel), "sys/class/net/%s/address", macs[i]);
		(void)snprintf(mac, sizeof(mac), "02:00:00:00:30:0%u\n", i + 1U);
		zput(rel, mac);
	}
	(void)snprintf(cmd, sizeof(cmd), "%.60s/work", g_zt);
	zmesh_zwrt_set_work_dir(cmd);
	zmesh_zwrt_set_options(false, 60U, "br-lan");
	zmesh_zwrt_set_root_prefix(g_zt);
	g_root_commands = true;
	check_live();
	check_client_caps();
	check_btm_known_he_wire();
	check_btm();
	if (system("uci -q show wireless >/dev/null") == 0) {
		check_settings();
		check_acl();
		check_waiting();
		check_dual_5g();
		check_ac_vap_bands();
		check_managed_vap();
		check_primary_ap();
		check_rebuilt_acl();
		check_vap_failures();
		check_full_ac_slots();
		check_list_networks();
	} else {
		printf("[SKIP] radio settings: no uci on this host\n");
	}
	g_root_commands = false;
	check_ac_vap_bands();
	check_managed_vap();
	check_primary_ap();
	zmesh_zwrt_set_root_prefix("");
	(void)snprintf(cmd, sizeof(cmd), "rm -rf %s", g_zt);
	assert(system(cmd) == 0);
}

int main(void)
{
	static char env[4096];
	char dir[64], p[128];

	(void)snprintf(dir, sizeof(dir), "/tmp/zmesh-zwrt-stas.%d", (int)getpid());
	assert(mkdir(dir, 0700) == 0);
	(void)snprintf(p, sizeof(p), "%s/iw", dir);
	put(p, g_iw, 0700);
	(void)snprintf(env, sizeof(env), "%s:%s", dir, getenv("PATH") ? getenv("PATH") : "/bin");
	assert(setenv("PATH", env, 1) == 0 && setenv("ZT_IF", "phy1-ap0", 1) == 0);

	check_dump();
	printf("[PASS] iw station dump: clients, signal, rates\n");
	(void)unlink(p);

	(void)snprintf(p, sizeof(p), "%s/etc", dir);
	assert(mkdir(p, 0700) == 0);
	(void)snprintf(p, sizeof(p), "%s/etc/config", dir);
	assert(mkdir(p, 0700) == 0);
	probe(dir, "", "", "phy0-ap0", "phy1-ap0");
	probe(dir, "\toption radio '-1'\n", "\toption radio '-1'\n", "phy0-ap0", "phy1-ap0");
	probe(dir, "\toption radio '0'\n", "\toption radio '1'\n", "phy0.0-ap0", "phy0.1-ap0");
	printf("[PASS] AP netdev names: one wiphy per radio, one wiphy for all\n");
	probe_bssid(dir);
	printf("[PASS] BSSID of a radio: the address of its AP\n");
	(void)rmdir(p);
	(void)snprintf(p, sizeof(p), "%s/etc", dir);
	(void)rmdir(p);
	check_fakes(dir);
	(void)rmdir(dir);
	printf("test_zwrt_stas: all passed\n");
	return 0;
}

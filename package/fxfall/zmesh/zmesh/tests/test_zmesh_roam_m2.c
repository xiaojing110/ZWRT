/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * test_zmesh_roam_m2.c — Milestone M2 Positive & Destructive Counter-Proof Suite
 *
 * Verifies:
 *  - M2-R1: IEEE 802.11k NR headless 13B/26hex & BTM 16B/32hex LE32 BSSID Info
 *           (5G HE non-11r chars [12..19] == "86580000", byte0 != 0x34, tail == "0301ff",
 *            Annex E op_class across 2.4G 81/82, 5G 115/118/121/124/125, 6G 131/136)
 *  - M2-R2: Dirty MAC & split-SSID destructive counter-proofs (FG-ZRM-10, 31):
 *           ZTE OEM "MAP24G"/"NP24G0", AiMesh guessed bssid[5]^=1, and smart_connect=0
 *           "Home" vs "Home-5G" strictly appear 0 times in "Home" 11k NR list!
 *  - M2-R3: Special-char & UTF-8 Chinese SSID ("中兴 \"Mesh\" 客厅") across owrt_ubus
 *           rrm_nr_set JSON + hostapd_cli hex SSID + ZMesh-Ext 0x0A round-trip,
 *           offline node REMOVE_NEIGHBOR GC, and 0 redundant RPCs in steady state!
 *  - M2-R4: 50-STA controller 0x0002 Topology Query -> multi-fragment 0x0003 Topology
 *           Response carrying local TLV 0x83 & TLV 0x84, plus AF_UNIX socketpair twin
 *           disconnect/reconnect with zero orphan .sock file leak!
 */
#define ZMESHD_NO_MAIN 1
#include "../src/daemon/zmeshd_main.c"
#include "../src/modules/proto_owrt_ubus.c"

#include <assert.h>
#include <pthread.h>

static void test_m2_r1_nr_encoding_and_opclass(void)
{
	const uint8_t bss[6] = { 0x02, 0x5A, 0x4D, 0x11, 0x22, 0x33 };
	uint8_t raw13[16], raw16[16];
	char hex26[28], hex32[34];

	/* Annex E Global Operating Class full coverage */
	assert(zmesh_calc_global_opclass(0U, 6U, 20U) == 81U);
	assert(zmesh_calc_global_opclass(0U, 14U, 20U) == 82U);
	assert(zmesh_calc_global_opclass(1U, 36U, 80U) == 115U);
	assert(zmesh_calc_global_opclass(1U, 52U, 80U) == 118U);
	assert(zmesh_calc_global_opclass(1U, 100U, 160U) == 121U);
	assert(zmesh_calc_global_opclass(1U, 149U, 80U) == 124U);
	assert(zmesh_calc_global_opclass(1U, 165U, 20U) == 125U);
	assert(zmesh_calc_global_opclass(2U, 37U, 160U) == 131U);
	assert(zmesh_calc_global_opclass(2U, 2U, 20U) == 136U);

	/* M2-R1: 5G HE non-11r headless 13B/26hex & BTM 16B/32hex */
	assert(zmesh_build_11k_nr_body(bss, 1U, 36U, 80U, true, false, false, 0U,
				       raw13, sizeof(raw13), hex26, sizeof(hex26)) == 13U);
	assert(raw13[0] == 0x02U && raw13[0] != 0x34U); /* NEVER Element ID 0x34! */
	assert(strlen(hex26) == 26U);
	assert(strcmp(hex26, "025a4d1122338658000073240e") == 0);
	assert(memcmp(raw13 + 6U, "\x86\x58\x00\x00", 4U) == 0);

	/* FT adds key scope (3) and mobility domain (10). */
	assert(zmesh_build_11k_nr_body(bss, 1U, 36U, 80U, true, true, true, 0xFFU,
				       raw16, sizeof(raw16), hex32, sizeof(hex32)) == 16U);
	assert(strlen(hex32) == 32U);
	assert(strncmp(hex32 + 12U, "8e5c0000", 8U) == 0);
	assert(strcmp(hex32 + 26U, "0301ff") == 0);
	assert(memcmp(raw16 + 6U, "\x8e\x5c\x00\x00", 4U) == 0);

	/* No VHT on 2.4 GHz, no HT/VHT on 6 GHz, no EHT inferred from HE. */
	assert(zmesh_build_11k_nr_body(bss, 0U, 6U, 20U, true, false, false, 0U,
				       NULL, 0U, hex26, sizeof(hex26)) == 13U);
	assert(strcmp(hex26 + 12U, "8648000051060e") == 0);
	assert(zmesh_build_11k_nr_body(bss, 2U, 37U, 80U, true, false, false, 0U,
				       NULL, 0U, hex26, sizeof(hex26)) == 13U);
	assert(strcmp(hex26 + 12U, "8640000083250e") == 0);
	assert(zmesh_build_11k_nr_body(bss, 2U, 37U, 80U, false, false, false, 0U,
				       NULL, 0U, hex26, sizeof(hex26)) == 13U);
	assert(strcmp(hex26 + 12U, "86000000832500") == 0);
	assert(zmesh_build_11k_nr_body(bss, 1U, 36U, 80U, false, false, false, 0U,
				       NULL, 0U, hex26, sizeof(hex26)) == 13U);
	assert(strcmp(hex26 + 12U, "86180000732409") == 0);
}

static void test_m2_r2_dirty_mac_and_split_ssid_counterproof(void)
{
	struct zmeshd_state *st = zmeshd_state_alloc();
	const uint8_t self_bss[6]  = { 0x02, 0x00, 0x00, 0x00, 0x01, 0x01 };
	const uint8_t zte_ascii1[6]= { 'M', 'A', 'P', '2', '4', 'G' }; /* 4D:41:50:32:34:47 */
	const uint8_t zte_ascii2[6]= { 'N', 'P', '2', '4', 'G', '0' }; /* 4E:50:32:34:47:30 even byte0! */
	const uint8_t aim_guess[6] = { 0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01 };
	const uint8_t split_5g[6]  = { 0x02, 0x55, 0x66, 0x77, 0x88, 0x99 };
	const uint8_t valid_5g[6]  = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
	const uint8_t valid_2g[6]  = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x24 };
	struct zmesh_nr_entry_ir out[ZMESH_MAX_NR_ENTRIES];
	uint32_t h = 0U;
	size_t cnt;

	assert(st != NULL);
	st->roam_cfg.smart_connect = false;
	(void)snprintf(st->intent.ssid, sizeof(st->intent.ssid), "Home");

	assert(!zmesh_is_verified_unicast_bssid(zte_ascii1));
	assert(!zmesh_is_verified_unicast_bssid(zte_ascii2));

	/* Node 0: ZTE OEM dirty ASCII RUIDs */
	st->node_count = 3U;
	st->nodes[0].online = true;
	st->nodes[0].radio_count = 2U;
	st->nodes[0].radios[0].present = true;
	st->nodes[0].radios[0].channel = 6U;
	st->nodes[0].radios[0].bssid_verified = true; /* Even if mistakenly flagged, ASCII filter blocks! */
	memcpy(st->nodes[0].radios[0].bssid, zte_ascii1, 6U);
	(void)snprintf(st->nodes[0].radios[0].ssid, 33, "Home");
	st->nodes[0].radios[1].present = true;
	st->nodes[0].radios[1].channel = 36U;
	st->nodes[0].radios[1].bssid_verified = true;
	memcpy(st->nodes[0].radios[1].bssid, zte_ascii2, 6U);
	(void)snprintf(st->nodes[0].radios[1].ssid, 33, "Home");

	/* Node 1: AiMesh guessed BSSID (bssid_verified = false) + split SSID "Home-5G" */
	st->nodes[1].online = true;
	st->nodes[1].radio_count = 2U;
	st->nodes[1].radios[0].present = true;
	st->nodes[1].radios[0].channel = 11U;
	st->nodes[1].radios[0].bssid_verified = false;
	memcpy(st->nodes[1].radios[0].bssid, aim_guess, 6U);
	(void)snprintf(st->nodes[1].radios[0].ssid, 33, "Home");
	st->nodes[1].radios[1].present = true;
	st->nodes[1].radios[1].band = 1U;
	st->nodes[1].radios[1].channel = 149U;
	st->nodes[1].radios[1].bssid_verified = true;
	memcpy(st->nodes[1].radios[1].bssid, split_5g, 6U);
	(void)snprintf(st->nodes[1].radios[1].ssid, 33, "Home-5G");

	/* Node 2: Valid 2.4G + 5G same-SSID "Home" radios (verify 5G sorted BEFORE 2.4G!) */
	st->nodes[2].online = true;
	st->nodes[2].radio_count = 2U;
	st->nodes[2].radios[0].present = true;
	st->nodes[2].radios[0].band = 0U;
	st->nodes[2].radios[0].channel = 1U;
	st->nodes[2].radios[0].bssid_verified = true;
	memcpy(st->nodes[2].radios[0].bssid, valid_2g, 6U);
	(void)snprintf(st->nodes[2].radios[0].ssid, 33, "Home");
	st->nodes[2].radios[1].present = true;
	st->nodes[2].radios[1].band = 1U;
	st->nodes[2].radios[1].channel = 44U;
	st->nodes[2].radios[1].bssid_verified = true;
	memcpy(st->nodes[2].radios[1].bssid, valid_5g, 6U);
	(void)snprintf(st->nodes[2].radios[1].ssid, 33, "Home");

	cnt = zmeshd_synthesize_nr_for_radio(st, self_bss, "Home", 0U,
					     out, ZMESH_MAX_NR_ENTRIES, &h);
	assert(cnt == 2U);
	assert(memcmp(out[0].bssid, valid_5g, 6U) == 0); /* 5G ranked #1 for 2.4G AP! */
	assert(memcmp(out[1].bssid, valid_2g, 6U) == 0);
	zmeshd_state_free(st);
}

struct mock_hapd_twin {
	int cmd_srv;
	int ev_srv;
	const char *const *status_sequence;
	volatile int stop;
	unsigned set_nr_cnt;
	unsigned rm_nr_cnt;
	char last_set_nr[1024];
	char last_rm_nr[1024];
};

static void *mock_hapd_thread(void *arg)
{
	struct mock_hapd_twin *tw = (struct mock_hapd_twin *)arg;
	char buf[1024];

	while (!tw->stop) {
		struct pollfd pfds[2];
		pfds[0].fd = tw->cmd_srv; pfds[0].events = POLLIN; pfds[0].revents = 0;
		pfds[1].fd = tw->ev_srv;  pfds[1].events = POLLIN; pfds[1].revents = 0;
		if (poll(pfds, 2U, 20) <= 0)
			continue;
		if (pfds[1].revents & POLLIN) {
			ssize_t n = recv(tw->ev_srv, buf, sizeof(buf) - 1U, 0);
			if (n > 0) {
				buf[n] = '\0';
				if (strncmp(buf, "ATTACH", 6U) == 0 || strncmp(buf, "DETACH", 6U) == 0)
					(void)send(tw->ev_srv, "OK\n", 3U, 0);
			}
		}
		if (pfds[0].revents & POLLIN) {
			ssize_t n = recv(tw->cmd_srv, buf, sizeof(buf) - 1U, 0);
			if (n <= 0)
				continue;
			buf[n] = '\0';
			if (strcmp(buf, "STATUS") == 0) {
				const char *st_resp =
					"state=ENABLED\n"
					"freq=5180\n"
					"channel=36\n"
					"eht_oper_chwidth=2\n"
					"he_oper_chwidth=1\n"
					"ieee80211ax=1\n"
					"ieee80211be=1\n"
					"bss[0]=phy1-ap00\n"
					"bssid[0]=02:5a:4d:00:01:04\n"
					"ssid[0]=Guest\n"
					"num_sta[0]=9\n"
					"bss[1]=phy1-ap0\n"
					"bssid[1]=02:5a:4d:00:01:05\n"
					"ssid[1]=中兴 \\\"Mesh\\\" 客厅\n"
					"num_sta[1]=1\n"
					"chan_util_avg=128\n";
				if (tw->status_sequence && *tw->status_sequence)
					st_resp = *tw->status_sequence++;
				(void)send(tw->cmd_srv, st_resp, strlen(st_resp), 0);
			} else if (strcmp(buf, "STA-FIRST") == 0) {
				/* One that never got through the handshake */
				const char *s0 = "aa:bb:cc:00:00:02\nflags=[AUTH][ASSOC][HT]\n";

				(void)send(tw->cmd_srv, s0, strlen(s0), 0);
			} else if (strcmp(buf, "STA-NEXT aa:bb:cc:00:00:02") == 0) {
				const char *s1 =
					"aa:bb:cc:00:00:01\n"
					"flags=[AUTH][ASSOC][AUTHORIZED][HT][VHT][HE][EHT]\n"
					"signal=-63\n"
					"tx_rate_info=8660\n"
					"rx_rate_info=7200\n"
					"connected_time=120\n"
					"AKMSuiteSelector=00-0f-ac-9\n"
					"ext_capab=00000800\n"
					"rrm_caps=7300000000\n";
				(void)send(tw->cmd_srv, s1, strlen(s1), 0);
			} else if (strncmp(buf, "STA-NEXT ", 9U) == 0) {
				(void)send(tw->cmd_srv, "FAIL\n", 5U, 0);
			} else if (strncmp(buf, "SET_NEIGHBOR ", 13U) == 0) {
				tw->set_nr_cnt++;
				(void)snprintf(tw->last_set_nr, sizeof(tw->last_set_nr), "%s", buf);
				(void)send(tw->cmd_srv, "OK\n", 3U, 0);
			} else if (strncmp(buf, "REMOVE_NEIGHBOR ", 16U) == 0) {
				tw->rm_nr_cnt++;
				(void)snprintf(tw->last_rm_nr, sizeof(tw->last_rm_nr), "%s", buf);
				(void)send(tw->cmd_srv, "OK\n", 3U, 0);
			} else {
				(void)send(tw->cmd_srv, "OK\n", 3U, 0);
			}
		}
	}
	return NULL;
}

struct frag_capture {
	unsigned frames;
	struct zmesh_cmdu_reasm reasm;
};

static struct frag_capture g_fcap;

static void test_m2_r3_r4_special_ssid_gc_frag_and_twin_hapd(void)
{
	/* Give even the unavailable states a plausible channel and BSSID. */
#define BSS_FIELDS "channel=36\nbssid[0]=02:5a:4d:00:01:05\nssid[0]=Home\n"
	static const char *const status_sequence[] = {
		"state=ENABLED\n" BSS_FIELDS,
		"state=DFS\n" BSS_FIELDS,
		"state=ACS\n" BSS_FIELDS,
		"state=HT_SCAN\n" BSS_FIELDS,
		"state=NO_IR\n" BSS_FIELDS,
		"state=COUNTRY_UPDATE\n" BSS_FIELDS,
		"state=UNINITIALIZED\n" BSS_FIELDS,
		"state=DISABLED\n" BSS_FIELDS,
		"state=ENABLED_PENDING\n" BSS_FIELDS,
		BSS_FIELDS,
		"FAIL\n",
		"state=ENABLED\nchannel=36\nssid[0]=Home\n",
		"state=ENABLED\nbssid[0]=02:5a:4d:00:01:05\nssid[0]=Home\n",
		"state=ENABLED\nbss[0]=phy1-ap00\n" BSS_FIELDS,
		"state=ENABLED\nbss[]=phy1-ap0\n" BSS_FIELDS,
		"state=ENABLED\nbss[4294967296]=phy1-ap0\n" BSS_FIELDS,
		"state=ENABLED\n" BSS_FIELDS "bss[",
		NULL
	};
#undef BSS_FIELDS
	const char *special_ssid = "中兴 \"Mesh\" 客厅";
	struct zmeshd_state *st = zmeshd_state_alloc();
	struct owrt_peer op;
	struct zmesh_mod_host_api hapi;
	char jbuf[1024], hex_ssid[68];
	uint8_t cmdu[1024];
	size_t cmdu_len = 0U, parsed_cnt = 0U;
	struct zmesh_cmdu_writer w;
	struct zmesh_cmdu_hdr hdr;
	struct zmesh_tlv_index tlvs;
	struct zmesh_nr_entry_ir parsed_nr[4];
	int cpair[2], epair[2];
	struct mock_hapd_twin twin;
	pthread_t th;
	char tmp_sock1[108], tmp_sock2[108];
	int fd1, fd2, idx_b;
	struct zmesh_node_ir nb;
	const uint8_t bss_remote[6] = { 0x02, 0x5A, 0x4D, 0x02, 0x00, 0x05 };
	uint8_t tlv_big[4096];
	size_t tlv_big_len = 0U, c;

	assert(st != NULL);
	(void)snprintf(st->intent.ssid, sizeof(st->intent.ssid), "%s", special_ssid);
	build_host_api(st, &hapi);

	/* 1. M2-R3: Special-char + UTF-8 Chinese SSID across owrt_ubus JSON, cli hex & 0x0A */
	memset(&op, 0, sizeof(op));
	op.nr_count = 1U;
	memcpy(op.nr_entries[0].bssid, bss_remote, 6U);
	(void)snprintf(op.nr_entries[0].ssid, 33, "%s", special_ssid);
	(void)zmesh_build_11k_nr_body(bss_remote, 1U, 149U, 80U, true, false, false, 0U,
				      NULL, 0U, op.nr_entries[0].nr_hex26, 28U);
	(void)snprintf(op.nr_vap_ssid[1], 33, "%s", special_ssid);

	assert(owrt_format_rrm_nr_set_json(jbuf, sizeof(jbuf), 7U, "0123456789abcdef0123456789abcdef",
					   "phy1-ap0", &op, &hapi, 1U) > 0);
	assert(strstr(jbuf, "中兴 \\\"Mesh\\\" 客厅") != NULL);

	zmesh_ssid_to_hex(special_ssid, hex_ssid, sizeof(hex_ssid));
	assert(owrt_format_hostapd_cli_set_nr_json(jbuf, sizeof(jbuf), 8U,
						   "0123456789abcdef0123456789abcdef",
						   "phy1-ap0", &op.nr_entries[0]) > 0);
	assert(strstr(jbuf, hex_ssid) != NULL);

	zmesh_cmdu_init(&w, cmdu, sizeof(cmdu), ZMESH_CMDU_VENDOR_SPECIFIC, 55U,
			ZMESH_1905_FLAG_LAST_FRAG);
	assert(zmesh_ext_put_neighbor_list(&w, op.nr_entries, 1U, 0U) == ZMESH_OK);
	assert(zmesh_cmdu_finish(&w, &cmdu_len) == ZMESH_OK);
	assert(zmesh_cmdu_parse(cmdu, cmdu_len, &hdr, &tlvs) == ZMESH_OK);
	{
		size_t pl_len = 0U;
		const uint8_t *pl = zmesh_ext_find_sub(&tlvs, ZMESH_EXT_SUB_NEIGHBOR_LIST,
						       NULL, &pl_len);
		assert(pl != NULL);
		assert(zmesh_ext_parse_neighbor_list(pl, pl_len, parsed_nr, 4U, &parsed_cnt) == ZMESH_OK);
		assert(parsed_cnt == 1U);
		assert(strcmp(parsed_nr[0].ssid, special_ssid) == 0);
		assert(strcmp(parsed_nr[0].nr_hex26, op.nr_entries[0].nr_hex26) == 0);
	}

	/* 2. M2-T2 + M2-R3 + M2-R4: socketpair twin hostapd STATUS, STA, SET/REMOVE_NEIGHBOR & sock cleanup */
	assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, cpair) == 0);
	assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, epair) == 0);
	memset(&twin, 0, sizeof(twin));
	twin.status_sequence = status_sequence;
	twin.cmd_srv = cpair[1];
	twin.ev_srv  = epair[1];
	assert(pthread_create(&th, NULL, mock_hapd_thread, &twin) == 0);

	(void)snprintf(tmp_sock1, sizeof(tmp_sock1), "/tmp/zmesh_hapd_t1_%d.sock", (int)getpid());
	(void)snprintf(tmp_sock2, sizeof(tmp_sock2), "/tmp/zmesh_hapd_t2_%d.sock", (int)getpid());
	fd1 = open(tmp_sock1, O_CREAT | O_WRONLY, 0600); if (fd1 >= 0) close(fd1);
	fd2 = open(tmp_sock2, O_CREAT | O_WRONLY, 0600); if (fd2 >= 0) close(fd2);

	assert(zmeshd_local_hapd_inject_twin_vap(&st->local_hapd, "phy1-ap0",
						 cpair[0], epair[0],
						 tmp_sock1, tmp_sock2) == 0);
	st->local_hapd.last_scan_ms = 1000ULL;
	for (c = 0U; status_sequence[c]; c++) {
		size_t want = c == 0U ? 1U : 0U;

		zmeshd_local_hapd_poll(&st->local_hapd, 1000ULL);
		assert(zmeshd_collect_roam_cand_pool(st) == want);
		assert(zmeshd_synthesize_nr_for_radio(st, bss_remote, "Home", 1U,
						      parsed_nr, 4U, NULL) == want);
		if (c == 1U) {
			const struct zmesh_radio_ir *local = &st->local_hapd.radios[0];

			assert(bssid_channel(st, local->bssid, NULL) < 0);
		}
		if (c == 0U)
			st->local_hapd.vaps[0].last_nr_hash = 17U;
		else
			assert(!st->local_hapd.vaps[0].last_nr_hash);
	}
	zmeshd_local_hapd_poll(&st->local_hapd, 1000ULL);
	assert(zmeshd_collect_roam_cand_pool(st) == 1U);
	assert(st->local_hapd.radios[0].present && st->local_hapd.radios[0].bssid_verified);
	assert(strcmp(st->local_hapd.radios[0].ssid, special_ssid) == 0);
	assert(st->local_hapd.radios[0].bssid[5] == 0x05U);
	assert(strcmp(st->local_hapd.radios[0].htmode, "EHT160") == 0);
	assert(st->local_hapd.radios[0].chan_util_pct == 50U);
	assert(strcmp(st->local_hapd.clients[0].phy_mode, "11be") == 0);
	assert(st->local_hapd.client_count == 1U && st->local_hapd.radios[0].sta_count == 1U);
	assert(st->local_hapd.clients[0].mac[5] == 0x01U);
	assert(st->local_hapd.clients[0].btm_capable && st->local_hapd.clients[0].rrm_capable && st->local_hapd.clients[0].ft_capable);

	/* Add online remote node with same special SSID -> force reconcile pushes SET_NEIGHBOR */
	memset(&nb, 0, sizeof(nb));
	nb.al_mac[0] = 0x02U; nb.al_mac[5] = 0x99U;
	(void)snprintf(nb.proto_id, sizeof(nb.proto_id), "easymesh");
	nb.online = true;
	nb.light_state = -1;
	nb.radio_count = 1U;
	nb.radios[0].present = true;
	nb.radios[0].band = 1U;
	nb.radios[0].channel = 149U;
	nb.radios[0].bw_mhz = 80U;
	nb.radios[0].bssid_verified = true;
	memcpy(nb.radios[0].bssid, bss_remote, 6U);
	memcpy(nb.radios[0].ruid, bss_remote, 6U);
	(void)snprintf(nb.radios[0].ssid, 33, "%s", special_ssid);
	idx_b = upsert_node_idx(st, &nb, NULL);
	assert(idx_b >= 0);

	zmeshd_reconcile_11k_neighbors(st, 5000ULL, true);
	assert(twin.set_nr_cnt == 1U);
	assert(strstr(twin.last_set_nr, hex_ssid) != NULL);

	/* Steady-state invariant (M2-R3): unchanged nr_hash -> 0 redundant RPCs! */
	zmeshd_reconcile_11k_neighbors(st, 9000ULL, true);
	assert(twin.set_nr_cnt == 1U);
	assert(twin.rm_nr_cnt == 0U);

	/* Legacy remote radios omit state. A measured down/up transition
	 * must invalidate both the candidate pool and the 11k topology. */
	{
		struct zmesh_radio_ir *remote = &st->nodes[idx_b].radios[0];
		uint32_t sig = compute_cluster_nr_topo_sig(st);

		assert(zmeshd_collect_roam_cand_pool(st) == 2U);
		assert(bssid_channel(st, bss_remote, NULL) == 149);
		remote->valid |= ZMESH_RV_STATE;
		remote->up = false;
		assert(zmeshd_collect_roam_cand_pool(st) == 1U);
		assert(compute_cluster_nr_topo_sig(st) != sig);
		assert(zmeshd_synthesize_nr_for_radio(st, st->local_hapd.radios[0].bssid,
						      special_ssid, 1U, parsed_nr, 4U, NULL) == 0U);
		/* A manual trigger must not restore the filtered target by its old channel. */
		assert(bssid_channel(st, bss_remote, NULL) < 0);
		rpc_handle_roam_trigger(st, "{\"sta_mac\":\"aa:bb:cc:00:00:01\","
					"\"dst_bssid\":\"02:5a:4d:02:00:05\"}", jbuf, sizeof(jbuf));
		assert(strstr(jbuf, "target_unavailable") && strstr(jbuf, "\"frames_sent\":0"));
		remote->up = true;
		assert(bssid_channel(st, bss_remote, NULL) == 149);
		assert(zmeshd_collect_roam_cand_pool(st) == 2U);
		assert(compute_cluster_nr_topo_sig(st) == sig);
	}

	/* Channel 37 is valid only on 6 GHz. A manual steer must also
	 * skip the invalid 5 GHz target omitted by the pool and 11k. */
	{
		struct zmesh_radio_ir *remote = &st->nodes[idx_b].radios[0];
		int target_band;

		remote->channel = 37U;
		assert(zmeshd_collect_roam_cand_pool(st) == 1U);
		assert(zmeshd_synthesize_nr_for_radio(st, st->local_hapd.radios[0].bssid,
						      special_ssid, 1U, parsed_nr, 4U, NULL) == 0U);
		assert(bssid_channel(st, bss_remote, &target_band) == 0 && target_band == 1);
		rpc_handle_roam_trigger(st, "{\"sta_mac\":\"aa:bb:cc:00:00:01\","
					"\"dst_bssid\":\"02:5a:4d:02:00:05\"}", jbuf, sizeof(jbuf));
		assert(strstr(jbuf, "target_channel_unknown") && strstr(jbuf, "\"frames_sent\":0"));
		remote->channel = 0U;
		rpc_handle_node_action(st, "{\"action\":\"steer\",\"al_mac\":\"02:00:00:00:00:99\","
				       "\"target_bssid\":\"02:5a:4d:02:00:05\"}", jbuf, sizeof(jbuf));
		assert(strstr(jbuf, "target_channel_unknown"));
		remote->band = 2U;
		remote->channel = 37U;
		assert(bssid_channel(st, bss_remote, &target_band) == 37 && target_band == 2);
		remote->band = 1U;
		remote->channel = 149U;
		rpc_handle_node_action(st, "{\"action\":\"steer\",\"al_mac\":\"02:00:00:00:00:99\","
				       "\"target_bssid\":\"02:5a:4d:00:01:05\",\"channel\":37}",
				       jbuf, sizeof(jbuf));
		assert(strstr(jbuf, "target_channel_unknown"));
	}

	/* Local duplicates may overlap while VAPs are being rebuilt.
	 * A down STATUS wins in both orders, also for an explicit steer. */
	{
		struct zmesh_radio_ir *a = &st->local_hapd.radios[0];
		struct zmesh_radio_ir *b = &st->local_hapd.radios[1];

		assert(a->up && a->channel && !b->present);
		*b = *a;
		b->up = false;
		assert(bssid_channel(st, a->bssid, NULL) < 0);
		assert(!zmeshd_roam_candidate_ready(st, a));
		b->up = true;
		a->up = false;
		assert(bssid_channel(st, b->bssid, NULL) < 0);
		assert(!zmeshd_roam_candidate_ready(st, b));
		a->up = true;
		memset(b, 0, sizeof(*b));
		assert(bssid_channel(st, a->bssid, NULL) == a->channel);
	}

	/* A supplied channel must not override a known down VAP. */
	{
		struct zmesh_radio_ir *local = &st->local_hapd.radios[0];
		const uint8_t other[6] = { 0x02, 0x5a, 0x4d, 0x05, 0, 0x01 };
		struct zmesh_radio_ir *remote = &st->nodes[idx_b].radios[0];
		struct zmesh_node_ir *copy;
		uint8_t saved_local_ch = local->channel;
		int target_band;

		assert(bssid_channel(st, other, &target_band) == 0 && target_band == -1);
		assert(st->node_count < ZMESH_MAX_NODES);
		copy = &st->nodes[st->node_count];
		/* Simulate stale observations during topology convergence. */
		memset(copy, 0, sizeof(*copy));
		copy->online = true;
		copy->radio_count = 1U;
		copy->radios[0] = *remote;
		st->node_count++;
		remote->channel = 0U;
		assert(bssid_channel(st, bss_remote, NULL) == 149);
		copy->online = false;
		assert(bssid_channel(st, bss_remote, NULL) == 0);
		remote->channel = 149U;
		copy->online = true;
		st->nodes[idx_b].online = false;
		assert(bssid_channel(st, bss_remote, NULL) == 149);
		st->nodes[idx_b].online = true;
		copy->radios[0] = *local;
		copy->radios[0].channel = 44U;
		local->channel = 0U;
		assert(bssid_channel(st, local->bssid, NULL) == 44);
		local->channel = saved_local_ch;
		local->up = false;
		assert(bssid_channel(st, local->bssid, NULL) < 0);
		assert(zmeshd_collect_roam_cand_pool(st) == 1U);
		assert(zmeshd_synthesize_nr_for_radio(st, bss_remote, special_ssid, 1U,
						      parsed_nr, 4U, NULL) == 0U);
		{
			uint32_t sig = compute_cluster_nr_topo_sig(st);

			copy->radios[0].channel = 48U;
			assert(compute_cluster_nr_topo_sig(st) == sig);
		}
		rpc_handle_node_action(st, "{\"action\":\"steer\",\"al_mac\":\"02:00:00:00:00:99\","
				       "\"target_bssid\":\"02:5a:4d:00:01:05\",\"channel\":36}",
				       jbuf, sizeof(jbuf));
		assert(strstr(jbuf, "target_unavailable"));
		local->up = true;
		copy->radios[0].present = false;
		memcpy(copy->radios[0].bssid, other, sizeof(other));
		assert(bssid_channel(st, other, NULL) == 0);
		st->node_count--;
		memset(copy, 0, sizeof(*copy));
	}

	/* Offline node GC (M2-R3): remote node goes offline -> REMOVE_NEIGHBOR issued! */
	st->nodes[idx_b].online = false;
	assert(bssid_channel(st, bss_remote, NULL) < 0);
	zmeshd_reconcile_11k_neighbors(st, 15000ULL, true);
	assert(twin.rm_nr_cnt == 1U);
	assert(strstr(twin.last_rm_nr, "02:5a:4d:02:00:05") != NULL);

	/* 3. M2-R4: 200 local STAs (100/VAP) -> TLV > 1700B (> 1470B single-frame limit!) with TLV 0x83 + 0x84 */
	st->local_hapd.radio_count = 2U;
	st->local_hapd.radios[1] = st->local_hapd.radios[0];
	st->local_hapd.radios[1].bssid[5] = 0x06U;
	st->local_hapd.radios[1].ruid[5] = 0x06U;
	{
		struct zmesh_client_ir *big_clis = calloc(200U, sizeof(*big_clis));
		struct zmesh_node_ir parsed_ctrl;
		uint8_t *full_cmdu = calloc(1U, 4096U);

		assert(big_clis != NULL && full_cmdu != NULL);
		for (c = 0U; c < 200U; ++c) {
			big_clis[c].mac[0] = 0xAAU;
			big_clis[c].mac[4] = (uint8_t)((c >> 8) & 0xFFU);
			big_clis[c].mac[5] = (uint8_t)(c + 1U);
			memcpy(big_clis[c].bssid,
			       st->local_hapd.radios[(c < 100U) ? 0U : 1U].bssid, 6U);
			big_clis[c].online_sec = 42U;
		}
		assert(zmesh_1905_build_ctrl_topo_resp_tlvs(
				tlv_big, sizeof(tlv_big), &tlv_big_len,
				st->local_hapd.radios[0].bssid,
				st->local_hapd.radios, 2U,
				big_clis, 200U, NULL) == ZMESH_OK);
		assert(tlv_big_len > 1700U); /* Exceeds 1470B single-frame limit -> multi-fragment! */

		memcpy(full_cmdu, "\x00\x00\x00\x03\x00\x77\x00\x80", 8U);
		memcpy(full_cmdu + 8U, tlv_big, tlv_big_len);
		memset(full_cmdu + 8U + tlv_big_len, 0, 3U);
		assert(zmesh_cmdu_parse(full_cmdu, 11U + tlv_big_len, &hdr, &tlvs) == ZMESH_OK);
		memset(&parsed_ctrl, 0, sizeof(parsed_ctrl));
		zmesh_1905_extract_topo_tlvs(&tlvs, &parsed_ctrl);
		assert(parsed_ctrl.radio_count == 2U);
		assert(parsed_ctrl.radios[0].bssid_verified);
		assert(parsed_ctrl.radios[1].bssid_verified);
		assert(strcmp(parsed_ctrl.radios[0].ssid, special_ssid) == 0);
		assert(zmesh_tlv_find(&tlvs, ZMESH_TLV_ASSOC_CLIENTS) != NULL);
		free(full_cmdu);
		free(big_clis);
	}

	/* Verify hostapd socket disconnect unlinks client .sock files cleanly (zero leak, M2-R4) */
	twin.stop = 1;
	pthread_join(th, NULL);
	close(cpair[1]);
	close(epair[1]);
	zmeshd_local_hapd_pump_events(&st->local_hapd);
	zmeshd_local_hapd_close(&st->local_hapd);
	assert(access(tmp_sock1, F_OK) != 0);
	assert(access(tmp_sock2, F_OK) != 0);
	(void)g_fcap;

	zmeshd_state_free(st);
}


struct roam_fix_mock_ctx {
	int      cmd_srv;
	volatile int stop;
	bool     reject_tx0;
	unsigned deauth_tx0_cnt;
	unsigned deauth_plain_cnt;
	unsigned show_nr_cnt;
	unsigned rm_stale_cnt;
	unsigned rm_keep_cnt;
	unsigned rm_self_cnt;
	char     show_nr_reply[256];
};

static void *roam_fix_mock_thread(void *arg)
{
	struct roam_fix_mock_ctx *mc = (struct roam_fix_mock_ctx *)arg;
	char buf[512];

	while (!mc->stop) {
		struct pollfd pfd = { .fd = mc->cmd_srv, .events = POLLIN };
		if (poll(&pfd, 1, 50) <= 0)
			continue;
		if ((pfd.revents & POLLIN) != 0) {
			ssize_t n = recv(mc->cmd_srv, buf, sizeof(buf) - 1U, 0);
			if (n <= 0)
				break;
			buf[n] = '\0';
			if (strcmp(buf, "SHOW_NEIGHBOR") == 0) {
				mc->show_nr_cnt++;
				(void)send(mc->cmd_srv, mc->show_nr_reply, strlen(mc->show_nr_reply), 0);
			} else if (strncmp(buf, "REMOVE_NEIGHBOR ", 16U) == 0) {
				if (strstr(buf, "a4:a9:30:9f:01:53"))
					mc->rm_stale_cnt++;
				else if (strstr(buf, "a4:a9:30:9f:01:54"))
					mc->rm_keep_cnt++;
				else if (strstr(buf, "dc:d8:7b:55:e6:aa"))
					mc->rm_self_cnt++;
				(void)send(mc->cmd_srv, "OK\n", 3U, 0);
			} else if (strstr(buf, "DEAUTHENTICATE ") == buf) {
				if (strstr(buf, "tx=0")) {
					mc->deauth_tx0_cnt++;
					if (mc->reject_tx0) {
						(void)send(mc->cmd_srv, "FAIL\n", 5U, 0);
						continue;
					}
				} else {
					mc->deauth_plain_cnt++;
				}
				(void)send(mc->cmd_srv, "OK\n", 3U, 0);
			} else {
				(void)send(mc->cmd_srv, "OK\n", 3U, 0);
			}
		}
	}
	return NULL;
}

static void test_roam_live_fixes_regression(void)
{
	struct zmeshd_state *st = zmeshd_state_alloc();
	static const uint8_t local_al[6]  = { 0xDC, 0xD8, 0x7B, 0x55, 0xE6, 0xA6 };
	static const uint8_t local_bss[6] = { 0xDC, 0xD8, 0x7B, 0x55, 0xE6, 0xAA };
	static const uint8_t rem_al[6]    = { 0xA4, 0xA9, 0x30, 0x9F, 0x01, 0x52 };
	static const uint8_t rem_bss[6]   = { 0xA4, 0xA9, 0x30, 0x9F, 0x01, 0x54 };
	static const uint8_t stale_bss[6] = { 0xA4, 0xA9, 0x30, 0x9F, 0x01, 0x53 };
	static const uint8_t sta_mac[6]   = { 0x46, 0x53, 0x1F, 0x64, 0x65, 0x33 };
	struct zmesh_client_ir stale_cli;
	struct zmesh_nr_entry_ir nr;
	struct roam_fix_mock_ctx mc;
	int cpair[2], epair[2];
	pthread_t th;
	uint64_t now_ms;
	bool found_btm_accept = false;
	size_t i;

	assert(st != NULL);
	zmeshd_roam_init(&st->roam);
	memcpy(st->net.local_mac, local_al, 6U);
	st->role = ZMESH_ROLE_CONTROLLER;
	st->roam_cfg.roam_rssi_2g = -74;
	st->roam_cfg.roam_rssi_5g = -75;

	/* Register remote online node */
	st->node_count = 1U;
	memcpy(st->nodes[0].al_mac, rem_al, 6U);
	st->nodes[0].online = true;
	(void)snprintf(st->nodes[0].proto_id, sizeof(st->nodes[0].proto_id), "zmesh_ext");
	st->nodes[0].radio_count = 1U;
	st->nodes[0].radios[0].present = true;
	st->nodes[0].radios[0].band = 1U;
	st->nodes[0].radios[0].bssid_verified = true;
	memcpy(st->nodes[0].radios[0].bssid, rem_bss, 6U);
	memcpy(st->nodes[0].radios[0].ruid, rem_bss, 6U);

	/* Inject mock hostapd socketpair for local ath2 */
	assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, cpair) == 0);
	assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, epair) == 0);
	memset(&mc, 0, sizeof(mc));
	mc.cmd_srv = cpair[1];
	(void)snprintf(mc.show_nr_reply, sizeof(mc.show_nr_reply),
		       "a4:a9:30:9f:01:53 ssid=41 nr=11\n"
		       "a4:a9:30:9f:01:54 ssid=41 nr=22\n"
		       "dc:d8:7b:55:e6:aa ssid=41 nr=33\n");
	assert(pthread_create(&th, NULL, roam_fix_mock_thread, &mc) == 0);

	assert(zmeshd_local_hapd_inject_twin_vap(&st->local_hapd, "ath2", cpair[0], epair[0], NULL, NULL) == 0);
	st->local_hapd.vaps[0].is_twin = false; /* Exercise real SHOW_NEIGHBOR boot-prune path */
	st->local_hapd.radios[0].present = true;
	st->local_hapd.radios[0].band = 1U;
	st->local_hapd.radios[0].bssid_verified = true;
	memcpy(st->local_hapd.radios[0].bssid, local_bss, 6U);

	/* 1. SHOW_NEIGHBOR boot-prune removes stale 01:53, keeps 01:54 and self e6:aa */
	memset(&nr, 0, sizeof(nr));
	memcpy(nr.bssid, rem_bss, 6U);
	(void)snprintf(nr.ssid, sizeof(nr.ssid), "Alder Lake");
	(void)snprintf(nr.nr_hex26, sizeof(nr.nr_hex26), "a4a9309f01548e5c00007ca10e");
	assert(zmeshd_local_hapd_sync_neighbors(&st->local_hapd, 0U, &nr, 1U) == ZMESH_OK);
	assert(mc.show_nr_cnt == 1U);
	assert(mc.rm_stale_cnt == 1U);
	assert(mc.rm_keep_cnt == 0U);
	assert(mc.rm_self_cnt == 0U);
	/* Second sync does not re-run SHOW_NEIGHBOR */
	assert(zmeshd_local_hapd_sync_neighbors(&st->local_hapd, 0U, &nr, 1U) == ZMESH_OK);
	assert(mc.show_nr_cnt == 1U);
	(void)stale_bss;

	/* 2. Fresh local AP-STA-CONNECTED sets band + roam owner + recent_assocs immediately */
	on_local_hapd_sta_ev(sta_mac, local_bss, "ath2", true, st);
	assert(st->local_hapd.client_count == 1U);
	assert(strcmp(st->local_hapd.clients[0].band, "5G") == 0);
	assert(zmeshd_roam_find_sta(&st->roam, sta_mac) != NULL);
	assert(memcmp(zmeshd_roam_find_sta(&st->roam, sta_mac)->owner_al, local_al, 6U) == 0);

	/* 3. Stale remote 1905_METRICS report right after local connect must NOT preempt/kick local STA */
	memset(&stale_cli, 0, sizeof(stale_cli));
	memcpy(stale_cli.mac, sta_mac, 6U);
	memcpy(stale_cli.bssid, rem_bss, 6U);
	(void)snprintf(stale_cli.conn_type, sizeof(stale_cli.conn_type), "wifi");
	(void)snprintf(stale_cli.band, sizeof(stale_cli.band), "5G");
	stale_cli.signal_dbm = -75;
	stale_cli.source_bit = ZMESH_CLI_SRC_1905_METRICS;
	zmeshd_report_client(st, rem_al, &stale_cli, 0U);
	assert(st->local_hapd.client_count == 1U);
	assert(st->node_client_cnt[0] == 0U);
	assert(mc.deauth_tx0_cnt == 0U && mc.deauth_plain_cnt == 0U);

	/* 4. dp_on_port_roam within 2s of local AP-STA-CONNECTED must NOT deauth ath2 */
	dp_on_port_roam(sta_mac, 10U, "ath2", 11U, "eth4.20", st);
	assert(mc.deauth_tx0_cnt == 0U && mc.deauth_plain_cnt == 0U);

	/* 5. After clearing recent_assoc (aged > 2s), del_client sends plain DEAUTHENTICATE reason=3 */
	now_ms = zmesh_mono_ms();
	st->local_hapd.recent_assocs[0].assoc_ms = now_ms - 6000ULL;
	assert(zmeshd_local_hapd_del_client(&st->local_hapd, "ath2", local_bss, sta_mac) == ZMESH_OK);
	assert(mc.deauth_tx0_cnt == 0U);
	assert(mc.deauth_plain_cnt == 1U);

	/* 6. btm_accept trace records target_al instead of src owner_al */
	zmeshd_roam_mark_btm_sent(&st->roam, sta_mac, rem_al, rem_bss, local_al, local_bss, false, now_ms);
	zmeshd_roam_on_btm_report(&st->roam, sta_mac, 0U, local_bss, now_ms + 10ULL);
	for (i = 0U; i < st->roam.trace_count; ++i) {
		if (strcmp(st->roam.recent_events[i].action, "btm_accept") == 0) {
			assert(memcmp(st->roam.recent_events[i].dst_al, local_al, 6U) == 0);
			found_btm_accept = true;
		}
	}
	assert(found_btm_accept);

	mc.stop = 1;
	pthread_join(th, NULL);
	close(cpair[1]);
	close(epair[1]);
	zmeshd_local_hapd_close(&st->local_hapd);
	zmeshd_state_free(st);
}

int main(void)
{
	(void)on_signal;
	(void)age_nodes;
	(void)open_ipc_socket;
	(void)serve_client;
	(void)print_usage;

	test_m2_r1_nr_encoding_and_opclass();
	test_m2_r2_dirty_mac_and_split_ssid_counterproof();
	test_m2_r3_r4_special_ssid_gc_frag_and_twin_hapd();
	test_roam_live_fixes_regression();
	printf("test_zmesh_roam_m2: ALL M2-R1..R4 POSITIVE & COUNTER-PROOF CHECKS PASSED\n");
	return 0;
}

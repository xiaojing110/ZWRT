/* SPDX-License-Identifier: GPL-2.0-only */
/* Follow a real AC group through reconciliation to the two UCI requests.
 * No get_node_cred callback is installed, so the peer never dials out. */
#include "zmeshd_internal.h"
#include "../src/modules/proto_owrt_ubus.c"

#include <assert.h>

static void reload(struct zmeshd_state *st, const char *json)
{
	assert(zmesh_mgmt_reload_json(st->mgmt, json, strlen(json)) == ZMESH_OK);
	zmesh_reconcile_tick(st, 10000ULL * st->mgmt->reload_count);
}

static void sync_ft(struct zmeshd_state *st, bool enable, uint16_t mdid)
{
	struct zmesh_action_ir act = {
		.kind = ZMESH_ACT_SYNC_FT, .ft_enable = enable, .mdid = mdid
	};

	assert(zmeshd_ir_exec_action(&st->ir, &st->poll_host_api, &st->nodes[0], &act) == ZMESH_OK);
}

static void check_pair(struct owrt_peer *p, const struct zmesh_mod_host_api *h,
		       uint16_t low, uint16_t high)
{
	const struct zmesh_node_cred cred = { .host = "twin:ft" };
	uint8_t b;

	for (b = 0U; b < 2U; ++b) {
		uint16_t md = b ? high : low;
		enum owrt_rpc_step step = b ? OWRT_STEP_UCI_SET_5G : OWRT_STEP_UCI_SET_2G;
		enum owrt_rpc_step del = b ? OWRT_STEP_UCI_DEL_FT_5G : OWRT_STEP_UCI_DEL_FT_2G;
		char expected[48], kh[33];
		const char *first;

		assert(build_ubus_http_req(p, h, &cred, step));
		assert((next_write_step(p, step) == del) == !md);
		if (!md) {
			assert(strstr(p->tx_buf, "\"ieee80211r\":\"0\""));
			assert(!strstr(p->tx_buf, "\"mobility_domain\""));
			continue;
		}
		assert(strstr(p->tx_buf, "\"ieee80211r\":\"1\""));
		snprintf(expected, sizeof(expected), "\"mobility_domain\":\"%04x\"", (unsigned)md);
		assert(strstr(p->tx_buf, expected));
		assert(zmesh_derive_ft_kh_key(b && h->split_band ? h->passphrase_5g : h->passphrase,
					      md, b && h->split_band ? h->ssid_5g : h->ssid, kh));
		first = strstr(p->tx_buf, kh);
		assert(first && strstr(first + strlen(kh), kh)); /* R0KH and R1KH */
	}
}

/* Existing sections must use the same AP group as a newly added VAP.
 * Global credentials may be different, or 5 GHz may be open there. */
static void check_group_cred(struct owrt_peer *p, struct zmesh_mod_host_api *h,
			     uint16_t high)
{
	const struct zmesh_node_cred cred = { .host = "twin:ft" };
	struct zmesh_nr_entry_ir nr = { .ssid = "High", .nr_hex26 = "0102030405060708090a0b0c0d" };
	char kh[33];

	strcpy(h->ssid_5g, "Flat-5");
	strcpy(h->passphrase_5g, "GlobalPass5");
	h->akm_mask_5g = ZMESH_AKM_OPEN;
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_SET_5G));
	assert(strstr(p->tx_buf, "\"ssid\":\"High\"") && strstr(p->tx_buf, "\"key\":\"TestPass5\""));
	assert(strstr(p->tx_buf, "\"encryption\":\"sae-mixed\""));
	assert(!strstr(p->tx_buf, "Flat-5") && !strstr(p->tx_buf, "GlobalPass5"));
	assert(zmesh_derive_ft_kh_key("TestPass5", high, "High", kh));
	assert(strstr(p->tx_buf, kh));
	assert(owrt_entry_matches_band(p, h, 1U, &nr));
	strcpy(h->ssid_5g, "High");
	strcpy(h->passphrase_5g, "TestPass5");
	h->akm_mask_5g = ZMESH_AKM_SAE;
}

static void check_primary_slot(struct zmeshd_state *st, struct owrt_peer *p)
{
	static const char cfg[] =
		"{\"profiles\":["
		"{\"id\":\"iot\",\"kind\":\"iot\",\"ssid\":\"IoT\",\"passphrase\":\"SensorPass\","
		"\"bands\":\"5g\",\"roam_11r\":\"off\"},"
		"{\"id\":\"high\",\"ssid\":\"Office\",\"passphrase\":\"StaffPass\","
		"\"bands\":\"5g\",\"encryption\":\"psk2\",\"roam_11r\":\"on\"}]}";
	const struct zmesh_mod_host_api *h = &st->poll_host_api;
	const struct zmesh_node_cred cred = { .host = "twin:ft" };
	struct zmesh_wlan_profile *pr;
	uint64_t now;
	uint32_t tx;

	reload(st, cfg);
	pr = st->mgmt->active->profiles;
	now = 10000ULL * st->mgmt->reload_count;
	assert(next_write_step(p, OWRT_STEP_IDLE) == OWRT_STEP_UCI_SET_5G);
	assert(!build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_SET_2G));
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_SET_5G));
	assert(strstr(p->tx_buf, "\"ssid\":\"Office\"") && strstr(p->tx_buf, "\"key\":\"StaffPass\""));
	assert(strstr(p->tx_buf, "\"ft_psk_generate_local\":\"1\""));
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_AC_VAP_ADD));
	assert(strstr(p->tx_buf, "\"ssid\":\"IoT\""));
	tx = p->ac_vap_plan.tx_id;
	pr[0].bss_kind = ZMESH_HOST_BSS_PRIMARY;
	zmesh_reconcile_tick(st, now + 1000ULL);
	assert(p->ac_vap_plan.tx_id != tx);
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_SET_5G));
	assert(strstr(p->tx_buf, "\"ssid\":\"IoT\"") && strstr(p->tx_buf, "\"ieee80211r\":\"0\""));
	pr[0].akm_mask = ZMESH_AKM_OWE;
	zmesh_reconcile_tick(st, now + 2000ULL);
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_SET_5G));
	assert(strstr(p->tx_buf, "\"encryption\":\"owe\"") && strstr(p->tx_buf, "\"key\":\"\""));
	assert(!strstr(p->tx_buf, "SensorPass"));
}

static void check_aux_ft(struct zmeshd_state *st, struct owrt_peer *p)
{
	static const char empty[] = "{\"values\":{}}";
	static const char moved[] =
		"{\"profiles\":[{\"id\":\"new\",\"ssid\":\"Staff\",\"passphrase\":\"StaffPass\","
		"\"bands\":\"5g\",\"roam_11r\":\"on\"}]}";
	static const char ok[] = "{\"result\":[0,{}]}";
	const struct zmesh_node_cred offline = { 0 };
	static const char wireless[] =
		"{\"values\":{\"radio1\":{\".type\":\"wifi-device\",\"band\":\"5g\"},"
		"\"zmesh_ac_0_1\":{\".type\":\"wifi-iface\",\"device\":\"radio1\",\"mode\":\"ap\","
		"\"ssid\":\"IoT\"},\"high\":{\".type\":\"wifi-iface\",\"device\":\"radio1\","
		"\"mode\":\"ap\",\"ssid\":\"Office\"}}}";
	static const char cfg[] =
		"{\"profiles\":["
		"{\"id\":\"iot\",\"kind\":\"iot\",\"ssid\":\"IoT\",\"passphrase\":\"SensorPass\","
		"\"bands\":\"5g\",\"roam_11r\":\"on\"},"
		"{\"id\":\"main\",\"ssid\":\"Office\",\"passphrase\":\"StaffPass\","
		"\"bands\":\"5g\",\"roam_11r\":\"on\"}]}";
	const struct zmesh_mod_host_api *h = &st->poll_host_api;
	const struct zmesh_node_cred cred = { .host = "twin:ft" };
	struct zmesh_wlan_profile *pr;
	uint32_t tx;
	uint64_t now;

	sync_ft(st, true, 0x1234);
	reload(st, cfg);
	now = 10000ULL * st->mgmt->reload_count;
	pr = st->mgmt->active->profiles;
	tx = p->ac_vap_plan.tx_id;
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_AC_VAP_ADD));
	assert(strstr(p->tx_buf, "\"ssid\":\"IoT\"") && strstr(p->tx_buf, "\"ieee80211r\":\"1\""));
	assert(strstr(p->tx_buf, "\"name\":\"zmesh_ac_0_1\""));
	/* On reconnect the generated section comes first. It must never be
	 * reused for the primary or receive a second uci.add with list values. */
	p->uci_sec_5g[0] = '\0';
	parse_uci_wireless(p, &st->nodes[0], wireless, wireless + sizeof(wireless) - 1U);
	assert(!strcmp(p->uci_sec_5g, "high"));
	p->pending_ac_vap = false;
	pr[1].roam_11r_mode = ZMESH_11R_OFF;
	zmesh_reconcile_tick(st, now + 1000ULL);
	assert(!p->pending_ac_vap && p->ac_vap_plan.tx_id == tx);
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_SET_5G));
	assert(strstr(p->tx_buf, "\"ssid\":\"Office\"") && strstr(p->tx_buf, "\"ieee80211r\":\"0\""));

	/* The primary is already off. A manual global toggle must still update
	 * the existing named IoT section, even when it precedes the primary. */
	st->roam_cfg.global_11r_off = true;
	sync_ft(st, false, 0x1234);
	zmesh_reconcile_tick(st, now + 2000ULL);
	assert(p->pending_ac_vap && p->ac_vap_plan.tx_id != tx);
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_AC_VAP_ADD));
	assert(strstr(p->tx_buf, "\"ssid\":\"IoT\"") && strstr(p->tx_buf, "\"ieee80211r\":\"0\""));
	assert(strstr(p->tx_buf, "\"section\":\"zmesh_ac_0_1\"") && strstr(p->tx_buf, "\"uci\",\"set\""));
	tx = p->ac_vap_plan.tx_id;
	p->pending_ac_vap = false;
	st->roam_cfg.global_11r_off = false;
	sync_ft(st, true, 0x1234);
	zmesh_reconcile_tick(st, now + 3000ULL);
	assert(p->pending_ac_vap && p->ac_vap_plan.tx_id != tx);
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_AC_VAP_ADD));
	assert(strstr(p->tx_buf, "\"ssid\":\"IoT\"") && strstr(p->tx_buf, "\"ieee80211r\":\"1\""));
	assert(strstr(p->tx_buf, "\"section\":\"zmesh_ac_0_1\"") && strstr(p->tx_buf, "\"r0kh\":["));

	/* Reusing the previous guest's slot for a missing main needs a full
	 * network and isolation update before using the shorter FT-only SET. */
	p->uci_sec_5g[0] = '\0';
	reload(st, moved);
	assert(next_write_step(p, OWRT_STEP_IDLE) == OWRT_STEP_UCI_AC_VAP_ADD);
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_AC_VAP_ADD));
	assert(strstr(p->tx_buf, "\"section\":\"zmesh_ac_0_1\"") && strstr(p->tx_buf, "\"network\":\"lan\""));
	assert(strstr(p->tx_buf, "\"isolate\":\"0\"") && strstr(p->tx_buf, "\"ssid\":\"Staff\""));
	p->step = OWRT_STEP_UCI_AC_VAP_ADD;
	handle_rpc_response(p, h, &offline, &st->nodes[0], ok, sizeof(ok) - 1U);
	owrt_writes_applied(p);
	sync_ft(st, false, 0x1234);
	assert(!strcmp(p->uci_sec_5g, "zmesh_ac_0_1"));
	assert(next_write_step(p, OWRT_STEP_IDLE) == OWRT_STEP_UCI_SET_5G);
	parse_uci_wireless(p, &st->nodes[0], wireless, wireless + sizeof(wireless) - 1U);
	assert(!strcmp(p->uci_sec_5g, "high"));
	parse_uci_wireless(p, &st->nodes[0], empty, empty + sizeof(empty) - 1U);
}

/* The controller still has a main network, but it belongs to another
 * group. Disabling the last assigned SSID must not push it to this node. */
static void check_empty_group(struct zmeshd_state *st, struct owrt_peer *p,
			      const char *flat, const char *grouped)
{
	static const char no_main[] =
		"{\"profiles\":["
		"{\"id\":\"other\",\"ssid\":\"Other\",\"passphrase\":\"OtherPass\"},"
		"{\"id\":\"unused\",\"enabled\":false}],"
		"\"groups\":[{\"id\":\"default\",\"profiles\":[\"unused\"]},"
		"{\"id\":\"elsewhere\",\"profiles\":[\"other\"]}]}";
	const struct zmesh_mod_host_api *h = &st->poll_host_api;
	const struct zmesh_node_cred cred = { .host = "twin:ft" };
	unsigned int mode;

	for (mode = 0U; mode < 3U; ++mode) {
		uint64_t now;

		reload(st, grouped);
		assert(p->pending_sync && p->pending_ac_vap);
		assert(zmesh_mgmt_reload_json(st->mgmt, no_main, strlen(no_main)) == ZMESH_OK);
		now = 10000ULL * st->mgmt->reload_count;
		if (mode == 1U)
			zmesh_reconcile_force(st, NULL, now);
		else if (mode == 2U)
			zmesh_mgmt_mark_node_reconnected(st->mgmt, st->nodes[0].al_mac);
		zmesh_reconcile_tick(st, now);
		assert(!p->pending_sync && !p->pending_ac_vap);
		assert(!p->ac_vap_plan.vap_count);
		assert(!p->ac_vap_plan.vaps[0].ssid[0] && !p->ac_vap_plan.vaps[1].passphrase[0]);
		sync_ft(st, true, 0x1234);
		assert(next_write_step(p, OWRT_STEP_IDLE) == OWRT_STEP_IDLE);
		assert(!build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_SET_2G));
		assert(!build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_SET_5G));
		reload(st, flat);
		assert(next_write_step(p, OWRT_STEP_IDLE) == OWRT_STEP_UCI_SET_2G);
		assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_SET_5G));
		assert(strstr(p->tx_buf, "\"ssid\":\"High\""));
	}
}

/* The first plan can arrive before rpcd reports any wifi-device. There
 * is no VLAN here to keep the untagged IoT and missing main AP queued. */
static void check_initial_discovery(struct zmeshd_state *st, struct owrt_peer *p)
{
	static const char config[] =
		"{\"profiles\":["
		"{\"id\":\"main\",\"ssid\":\"Staff\",\"passphrase\":\"StaffPass\",\"bands\":\"5g\"},"
		"{\"id\":\"iot\",\"kind\":\"iot\",\"ssid\":\"Sensor\",\"passphrase\":\"SensorPass\","
		"\"bands\":\"5g\"}]}";
	static const char wireless[] =
		"{\"values\":{\"radio1\":{\".type\":\"wifi-device\",\"band\":\"5g\"}}}";
	static const char status[] =
		"{\"result\":[0,{\"radio1\":{\"config\":{\"band\":\"5g\"},\"interfaces\":[]}}]}";
	const struct zmesh_node_cred cred = { 0 };
	const struct zmesh_mod_host_api *h = &st->poll_host_api;
	struct zmesh_node_ir *nd = &st->nodes[0];

	p->uci_sec_2g[0] = p->uci_sec_5g[0] = '\0';
	p->uci_dev[0][0] = p->uci_dev[1][0] = '\0';
	reload(st, config);
	assert(p->ac_vap_plan.vap_count == 2U);
	assert(next_write_step(p, OWRT_STEP_IDLE) == OWRT_STEP_IDLE);
	p->board_done = true;
	strcpy(p->sid, "first-session");
	parse_uci_wireless(p, nd, wireless, wireless + sizeof(wireless) - 1U);
	p->step = OWRT_STEP_WIFI_STATUS;
	handle_rpc_response(p, h, &cred, nd, status, sizeof(status) - 1U);
	assert(!strcmp(p->uci_dev[1], "radio1"));
	assert(p->pending_ac_vap && next_write_step(p, OWRT_STEP_IDLE) == OWRT_STEP_UCI_AC_VAP_ADD);
	assert(strstr(p->tx_buf, "\"ssid\":\"Staff\"") && strstr(p->tx_buf, "\"key\":\"StaffPass\""));
	p->ac_vap_cursor++;
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_AC_VAP_ADD));
	assert(strstr(p->tx_buf, "\"ssid\":\"Sensor\"") && strstr(p->tx_buf, "\"key\":\"SensorPass\""));
	strcpy(p->uci_sec_2g, "low");
	strcpy(p->uci_sec_5g, "high");
	strcpy(p->uci_dev[0], "radio0");
	p->sid[0] = '\0';
	p->board_done = false;
}

/* If radio1 has no main wifi-iface yet, its primary network is an
 * outstanding UCI add. FT changes must not restart the guest/VLAN work. */
static void check_pending_add(struct zmeshd_state *st, struct owrt_peer *p,
			      const char *grouped, const char *local)
{
	static const char mixed[] =
		"{\"base_mobility_domain\":\"1234\",\"profiles\":["
		"{\"id\":\"corp_main\",\"ssid\":\"Low\",\"passphrase\":\"TestPass2\","
		"\"bands\":\"2g 5g\",\"roam_11r\":\"on\"},"
		"{\"id\":\"extra\",\"ssid\":\"Extra\",\"passphrase\":\"TestPass3\","
		"\"bands\":\"5g\",\"roam_11r\":\"on\"}]}";
	const struct zmesh_mod_host_api *h = &st->poll_host_api;
	const struct zmesh_node_cred cred = { .host = "twin:ft" };
	struct zmesh_action_ir late = { .kind = ZMESH_ACT_SYNC_FT };
	struct zmesh_ext_ac_vap_plan_msg *old = &st->ac_vap_msg_scratch;
	struct zmesh_wlan_profile *high;
	uint32_t tx;
	uint64_t now;

	p->uci_sec_5g[0] = '\0';
	sync_ft(st, true, 0x1234);
	reload(st, grouped);
	high = &st->mgmt->active->profiles[1];
	tx = p->ac_vap_plan.tx_id;
	assert(tx && p->pending_ac_vap);
	p->ac_net_vid_cursor = p->ac_vap_plan.vap_count;
	p->ac_vap_cursor = 3U; /* the first slot (guest) was already added */
	now = 10000ULL * st->mgmt->reload_count;
	high->roam_11r_mode = ZMESH_11R_OFF;
	zmesh_reconcile_tick(st, now + 1000ULL);
	assert(p->ac_vap_plan.tx_id == tx && p->ac_vap_cursor == 3U);
	assert(!owrt_has_more_ac_net_vlan(p));
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_AC_VAP_ADD));
	assert(strstr(p->tx_buf, "\"ssid\":\"High\"") && !strstr(p->tx_buf, "\"ieee80211r\":\"1\""));

	high->roam_11r_mode = ZMESH_11R_ON;
	high->derived_mdid = 0x3456;
	zmesh_reconcile_tick(st, now + 2000ULL);
	assert(p->ac_vap_plan.tx_id == tx && p->ac_vap_cursor == 3U);
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_AC_VAP_ADD));
	assert(strstr(p->tx_buf, "\"mobility_domain\":\"3456\""));
	sync_ft(st, false, 0x1234);
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_AC_VAP_ADD));
	assert(!strstr(p->tx_buf, "\"ieee80211r\":\"1\"") && !strstr(p->tx_buf, "\"mobility_domain\""));

	/* A delayed FT action cannot update another slot or a replacement plan. */
	assert(old->tx_id == tx && old->cfg_rev && old->vaps[1].slot_idx == 1U);
	late.ac_payload = old;
	old->vaps[1].mdid = 0x4321;
	old->vaps[1].slot_idx = 2U;
	assert(owrt_ubus_exec_action(h, &st->nodes[0], &late) == ZMESH_OK);
	assert(p->ft_profile_mdid[1] == 0x3456);
	old->vaps[1].slot_idx = 1U;
	old->tx_id = tx + 1U;
	assert(owrt_ubus_exec_action(h, &st->nodes[0], &late) == ZMESH_OK);
	assert(p->ft_profile_mdid[1] == 0x3456);
	old->tx_id = tx;
	old->cfg_rev--;
	assert(owrt_ubus_exec_action(h, &st->nodes[0], &late) == ZMESH_OK);
	assert(p->ft_profile_mdid[1] == 0x3456);

	/* A scalar update reaches the missing default main, never the second
	 * untagged SSID on that radio or a non-default group's only VAP. */
	reload(st, mixed);
	sync_ft(st, true, 0x7777);
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_AC_VAP_ADD));
	assert(strstr(p->tx_buf, "\"ssid\":\"Low\"") && strstr(p->tx_buf, "\"mobility_domain\":\"7777\""));
	p->ac_vap_cursor++;
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_AC_VAP_ADD));
	assert(strstr(p->tx_buf, "\"ssid\":\"Extra\"") && strstr(p->tx_buf, "\"mobility_domain\""));
	assert(!strstr(p->tx_buf, "\"mobility_domain\":\"7777\""));
	sync_ft(st, false, 0x7777);
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_AC_VAP_ADD));
	assert(!strstr(p->tx_buf, "\"mobility_domain\""));
	reload(st, local);
	sync_ft(st, true, 0x7777);
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_AC_VAP_ADD));
	assert(strstr(p->tx_buf, "\"mobility_domain\"") && !strstr(p->tx_buf, "\"mobility_domain\":\"7777\""));
}

static void login_again(struct owrt_peer *p, const struct zmesh_mod_host_api *h,
			const struct zmesh_node_cred *cred, struct zmesh_node_ir *nd)
{
	const char login[] = "{\"result\":[0,{\"ubus_rpc_session\":\"fresh-session-id\"}]}";

	assert(!p->sid[0] && !p->auth_locked && p->fd < 0 && p->step == OWRT_STEP_IDLE);
	assert(pick_next_step(p, OWRT_STEP_IDLE) == OWRT_STEP_LOGIN);
	p->step = OWRT_STEP_LOGIN;
	handle_rpc_response(p, h, cred, nd, login, sizeof(login) - 1U);
	assert(strstr(p->tx_buf, "\"fresh-session-id\"") && !strstr(p->tx_buf, "test-session"));
}

/* Build an RPC, reload before the reply and let the actual scheduler
 * construct the next request. An empty host prevents dialing out. */
static void check_inflight(struct zmeshd_state *st, struct owrt_peer *p,
			   const char *flat, const char *grouped)
{
	static const char high_only[] =
		"{\"profiles\":[{\"id\":\"high\",\"ssid\":\"OnlyHigh\",\"bands\":\"5g\","
		"\"passphrase\":\"HighPass\",\"roam_11r\":\"on\"}]}";
	const struct zmesh_node_cred cred = { 0 };
	struct zmesh_mod_host_api *h = &st->poll_host_api;
	struct zmesh_node_ir *nd = &st->nodes[0];
	const char ok[] = "{\"result\":[0,{}]}";
	const char denied[] = "{\"result\":[6]}";
	const char no_data[] = "{\"result\":[5]}";
	const struct zmesh_ext_ac_port_vlan_msg ports = { .mgmt_vid = 33U };
	const struct zmesh_action_ir pv = { .kind = ZMESH_ACT_APPLY_PORT_VLAN, .ac_payload = &ports };
	int fds[2];
	uint8_t slot;

	strcpy(p->uci_sec_5g, "high");
	strcpy(p->sid, "test-session");
	p->board_done = true;
	reload(st, flat);
	strcpy(h->ssid, "Flat-2");
	h->akm_mask = ZMESH_AKM_OPEN;
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_SET_2G));
	assert(strstr(p->tx_buf, "\"ssid\":\"Flat-2\"") && strstr(p->tx_buf, "\"key\":\"\""));
	assert(!strstr(p->tx_buf, "TestPass2") && !strstr(p->tx_buf, "\"mobility_domain\""));
	p->step = OWRT_STEP_UCI_SET_2G;
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	p->fd = fds[0];
	assert(write(fds[1], denied, sizeof(denied)) == (ssize_t)sizeof(denied));
	reload(st, grouped);
	assert(p->fd < 0 && !p->tx_len && !p->rx_len && !p->auth_locked);
	close(fds[1]);
	login_again(p, h, &cred, nd);
	assert(strstr(p->tx_buf, "\"ssid\":\"Low\"") && strstr(p->tx_buf, "\"key\":\"TestPass2\""));

	/* An FT-only sync must not replay the guest addition just accepted. */
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_AC_VAP_ADD));
	slot = p->ac_vap_cursor;
	p->step = OWRT_STEP_UCI_AC_VAP_ADD;
	sync_ft(st, false, 0x1234);
	handle_rpc_response(p, h, &cred, nd, ok, sizeof(ok) - 1U);
	assert(p->ac_vap_cursor == slot + 1U);
	assert(!strcmp(p->sid, "fresh-session-id"));
	assert(strstr(p->tx_buf, "\"ssid\":\"Low\"") && strstr(p->tx_buf, "\"ieee80211r\":\"0\""));

	/* A retired guest may have reached the old rpcd savedir already. */
	strcpy(p->sid, "test-session");
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_AC_VAP_ADD));
	p->step = OWRT_STEP_UCI_AC_VAP_ADD;
	reload(st, flat);
	login_again(p, h, &cred, nd);
	assert(!p->ac_vap_cursor && !p->ac_net_vid_cursor);
	assert(!strstr(p->tx_buf, "Guest") && !p->pending_ac_vap);

	/* No SET can overwrite the discarded low band. The new session must
	 * also replay any radio and port changes staged in the old session. */
	strcpy(p->sid, "test-session");
	p->pending_radio[1].set = ZMESH_SET_CHANNEL;
	p->pending_radio[1].channel = 36U;
	p->pending_ac_pv = true;
	p->ac_pv_vid_count = 2U;
	p->ac_pv_vid_cursor = 1U;
	p->ac_pv_vids[0] = 1U;
	p->ac_pv_vids[1] = 19U;
	p->step = OWRT_STEP_UCI_SET_2G;
	reload(st, high_only);
	login_again(p, h, &cred, nd);
	assert(strstr(p->tx_buf, "\"ssid\":\"OnlyHigh\"") && !strstr(p->tx_buf, "Flat-2"));
	assert(!p->ac_pv_vid_cursor && p->pending_ac_pv);
	assert(next_write_step(p, OWRT_STEP_IDLE) == OWRT_STEP_UCI_SET_5G);
	assert(next_write_step(p, OWRT_STEP_UCI_DEL_FT_5G) == OWRT_STEP_UCI_SET_RADIO_5G);
	assert(next_write_step(p, OWRT_STEP_UCI_SET_RADIO_5G) == OWRT_STEP_UCI_AC_PVLAN_ADD);
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_AC_PVLAN_ADD));
	assert(strstr(p->tx_buf, "\"zmesh_bv_1\""));

	/* Losing the session mid-batch also invalidates completed adds. */
	reload(st, grouped);
	p->ac_pv_vid_cursor = p->ac_net_vid_cursor = p->ac_vap_cursor = 1U;
	p->step = OWRT_STEP_UCI_AC_PVLAN_ADD;
	handle_rpc_response(p, h, &cred, nd, denied, sizeof(denied) - 1U);
	assert(!p->ac_pv_vid_cursor && !p->ac_net_vid_cursor && !p->ac_vap_cursor);
	assert(p->pending_ac_vap && p->pending_ac_pv && p->pending_radio[1].set);
	login_again(p, h, &cred, nd);
	assert(strstr(p->tx_buf, "\"ssid\":\"Low\""));

	/* An already dispatched APPLY keeps its SID. NO_DATA and an actual
	 * 2PC apply both leave any later plan queued. */
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_APPLY));
	p->step = OWRT_STEP_UCI_APPLY;
	reload(st, flat);
	assert(owrt_ubus_exec_action(h, nd, &pv) == ZMESH_OK);
	handle_rpc_response(p, h, &cred, nd, no_data, sizeof(no_data) - 1U);
	assert(!p->pending_confirm && p->pending_sync && !p->pending_ac_vap);
	assert(p->pending_ac_pv && !p->ac_pv_vid_cursor && p->ac_pv_vids[0] == 33U);
	assert(!strcmp(p->sid, "fresh-session-id"));
	assert(build_ubus_http_req(p, h, &cred, OWRT_STEP_UCI_APPLY));
	p->step = OWRT_STEP_UCI_APPLY;
	reload(st, grouped);
	assert(owrt_ubus_exec_action(h, nd, &pv) == ZMESH_OK);
	handle_rpc_response(p, h, &cred, nd, ok, sizeof(ok) - 1U);
	assert(p->pending_confirm && p->pending_sync && p->pending_ac_vap);
	assert(p->pending_ac_pv && !p->ac_pv_vid_cursor);
	assert(!strcmp(p->sid, "fresh-session-id"));
	assert(pick_next_step(p, OWRT_STEP_IDLE) == OWRT_STEP_UCI_CONFIRM);
	assert(pick_next_step(p, OWRT_STEP_UCI_CONFIRM) == OWRT_STEP_UCI_SET_2G);
	p->step = OWRT_STEP_UCI_CONFIRM;
	handle_rpc_response(p, h, &cred, nd, ok, sizeof(ok) - 1U);
	assert(!p->pending_confirm && strstr(p->tx_buf, "\"ssid\":\"Low\""));

	/* A superseded APPLY that failed cannot drop the new plan or port. */
	p->step = OWRT_STEP_UCI_APPLY;
	reload(st, high_only);
	handle_rpc_response(p, h, &cred, nd, "{}", 2U);
	assert(!p->sid[0] && p->pending_sync && p->pending_ac_pv && !p->write_tries);
	login_again(p, h, &cred, nd);
	assert(strstr(p->tx_buf, "\"ssid\":\"OnlyHigh\""));

	/* A rejected replacement login locks the peer, never reuses its SID. */
	p->step = OWRT_STEP_UCI_AC_NET_VLAN;
	reload(st, flat);
	assert(!p->sid[0]);
	p->step = OWRT_STEP_LOGIN;
	handle_rpc_response(p, h, &cred, nd, denied, sizeof(denied) - 1U);
	assert(p->auth_locked && !p->sid[0] && p->pending_sync && nd->need_re_pair);
}

int main(void)
{
	static const char grouped[] =
		"{\"base_mobility_domain\":\"1234\",\"profiles\":["
		"{\"id\":\"corp_main\",\"ssid\":\"Low\",\"passphrase\":\"TestPass2\","
		"\"bands\":\"2g\",\"roam_11r\":\"on\"},"
		"{\"id\":\"corp_5g\",\"ssid\":\"High\",\"passphrase\":\"TestPass5\","
		"\"bands\":\"5g\",\"roam_11r\":\"on\"},"
		"{\"id\":\"guest\",\"ssid\":\"Guest\",\"vlan_id\":19,\"roam_11r\":\"off\"}],"
		"\"groups\":[{\"id\":\"default\",\"profiles\":[\"guest\",\"corp_5g\",\"corp_main\"]}]}";
	static const char flat[] =
		"{\"ssid\":\"Low\",\"passphrase\":\"TestPass2\",\"smart_connect\":false,"
		"\"ssid_5g\":\"High\",\"passphrase_5g\":\"TestPass5\","
		"\"roam_11r\":\"on\",\"mobility_domain\":\"1234\"}";
	static const char split[] =
		"{\"base_mobility_domain\":\"1234\",\"profiles\":["
		"{\"id\":\"corp_main\",\"ssid\":\"Low\",\"passphrase\":\"TestPass2\","
		"\"bands\":\"2g\",\"roam_11r\":\"on\"},"
		"{\"id\":\"corp_5g\",\"ssid\":\"High\",\"passphrase\":\"TestPass5\","
		"\"bands\":\"5g\",\"roam_11r\":\"on\"}]}";
	static const char local[] =
		"{\"base_mobility_domain\":\"1234\",\"profiles\":["
		"{\"id\":\"corp_main\",\"ssid\":\"Other\",\"passphrase\":\"TestPass2\","
		"\"roam_11r\":\"on\"},"
		"{\"id\":\"local\",\"ssid\":\"Low\",\"passphrase\":\"TestPass2\","
		"\"bands\":\"2g 5g\",\"roam_11r\":\"on\"}],"
		"\"groups\":[{\"id\":\"default\",\"profiles\":[\"local\"]}]}";
	static const char common[] =
		"{\"base_mobility_domain\":\"1234\",\"profiles\":["
		"{\"id\":\"corp_main\",\"ssid\":\"Low\",\"passphrase\":\"TestPass2\","
		"\"bands\":\"2g 5g\",\"roam_11r\":\"on\"}]}";
	struct zmeshd_state *st = calloc(1, sizeof(*st));
	struct zmesh_mod_host_api *h;
	struct zmesh_wlan_profile *profiles;
	struct owrt_peer *p;
	uint16_t lo, hi, group_md;
	uint32_t tx_id;

	assert(st);
	st->net.l2_fd = -1;
	st->role = ZMESH_ROLE_CONTROLLER;
	st->node_count = 1U;
	st->nodes[0].online = true;
	st->nodes[0].al_mac[0] = 2U;
	strcpy(st->nodes[0].proto_id, "owrt_ubus");
	zmeshd_ir_init(&st->ir);
	zmeshd_ir_register_builtins(&st->ir);
	st->mgmt = zmesh_mgmt_create();
	assert(st->mgmt);
	h = &st->poll_host_api;
	h->split_band = true;
	strcpy(h->ssid, "Low");
	strcpy(h->ssid_5g, "High");
	strcpy(h->passphrase, "TestPass2");
	strcpy(h->passphrase_5g, "TestPass5");
	h->akm_mask = h->akm_mask_5g = ZMESH_AKM_SAE;
	p = get_or_alloc_peer(st->nodes[0].al_mac);
	assert(p);
	strcpy(p->uci_sec_2g, "low");
	strcpy(p->uci_sec_5g, "high");
	strcpy(p->uci_dev[0], "radio0");
	strcpy(p->uci_dev[1], "radio1");

	sync_ft(st, true, 0U);
	check_pair(p, h, 0x5A4D, 0x5A4D);
	sync_ft(st, true, 0x1234);
	reload(st, grouped);
	profiles = st->mgmt->active->profiles;
	lo = profiles[0].derived_mdid;
	hi = profiles[1].derived_mdid;
	assert(lo == 0x1234 && hi && hi != lo);
	check_pair(p, h, lo, hi);
	check_group_cred(p, h, hi);
	sync_ft(st, false, lo);
	check_pair(p, h, 0U, 0U);
	sync_ft(st, true, lo);
	check_pair(p, h, lo, hi);

	/* FT-only changes must not queue another AC VAP add. */
	tx_id = p->ac_vap_plan.tx_id;
	assert(tx_id && p->pending_ac_vap);
	p->ac_net_vid_cursor = p->ac_vap_plan.vap_count;
	p->ac_vap_cursor = 2U * p->ac_vap_plan.vap_count;
	p->pending_ac_vap = false;
	p->pending_sync = false;
	profiles[1].roam_11r_mode = ZMESH_11R_OFF;
	zmesh_reconcile_tick(st, 13000ULL);
	assert(p->pending_sync);
	check_pair(p, h, lo, 0U);
	p->pending_sync = false;
	profiles[0].roam_11r_mode = ZMESH_11R_OFF;
	profiles[1].roam_11r_mode = ZMESH_11R_ON;
	zmesh_reconcile_tick(st, 14000ULL);
	assert(p->pending_sync);
	check_pair(p, h, 0U, hi);
	assert(!p->pending_ac_vap && !owrt_has_more_ac_net_vlan(p) && !owrt_has_more_ac_vaps(p));
	assert(p->ac_vap_plan.tx_id == tx_id);
	p->pending_sync = false;
	zmesh_reconcile_tick(st, 15000ULL);
	assert(!p->pending_sync && !p->pending_ac_vap);

	/* Explicit AC split profiles have distinct domains even with no guest. */
	reload(st, split);
	check_pair(p, h, lo, hi);
	sync_ft(st, true, lo);
	check_pair(p, h, lo, hi);

	/* The simple Wi-Fi script uses one domain, even for split SSIDs. */
	reload(st, flat);
	check_pair(p, h, lo, lo);
	sync_ft(st, true, 0x7777);
	check_pair(p, h, 0x7777, 0x7777);

	/* Retiring AC before the first send must not leak queued VLAN or
	 * guest additions into the next plain wireless sync. */
	reload(st, grouped);
	check_pair(p, h, lo, hi);
	assert(owrt_has_more_ac_net_vlan(p) && owrt_has_more_ac_vaps(p));
	reload(st, flat);
	check_pair(p, h, 0x7777, 0x7777);
	assert(!p->pending_ac_vap && !owrt_has_more_ac_net_vlan(p) && !owrt_has_more_ac_vaps(p));
	assert(next_write_step(p, OWRT_STEP_UCI_SET_5G) == OWRT_STEP_UCI_APPLY);

	/* Both bands can use a single non-default group profile. It must
	 * survive a global toggle even if the numbers temporarily coincide. */
	h->split_band = false;
	sync_ft(st, true, lo);
	reload(st, local);
	group_md = st->mgmt->active->profiles[1].derived_mdid;
	assert(group_md && group_md != lo);
	/* Old plugins only see the scalar first-profile domain. */
	assert(st->ac_act_scratch.kind == ZMESH_ACT_SYNC_FT);
	assert(st->ac_act_scratch.mdid == group_md);
	check_pair(p, h, group_md, group_md);
	sync_ft(st, false, lo);
	check_pair(p, h, 0U, 0U);
	sync_ft(st, true, lo);
	check_pair(p, h, group_md, group_md);
	sync_ft(st, true, group_md);
	sync_ft(st, true, lo);
	check_pair(p, h, group_md, group_md);

	/* The primary unified profile does follow the runtime domain. */
	reload(st, common);
	check_pair(p, h, lo, lo);
	sync_ft(st, true, 0x7777);
	check_pair(p, h, 0x7777, 0x7777);
	h->split_band = true;
	check_primary_slot(st, p);
	check_aux_ft(st, p);
	check_empty_group(st, p, flat, grouped);
	check_initial_discovery(st, p);
	check_pending_add(st, p, grouped, local);
	check_inflight(st, p, flat, grouped);
	wipe_peer(p);
	zmesh_mgmt_destroy(st->mgmt);
	zmeshd_ir_destroy(&st->ir);
	free(st);
	puts("test_owrt_ubus_ft: per-band mobility domains and FT gating passed");
	return 0;
}

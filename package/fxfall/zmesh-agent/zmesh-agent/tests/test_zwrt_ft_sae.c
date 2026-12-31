/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * test_zwrt_ft_sae.c — Sandbox-safe M5-R1 & M5-R2 ZWRT Backend FT-SAE & SubType 0x0B Test
 *
 * Verifies:
 *  1. ZMesh-Ext SubType 0x02 (INTENT_DELTA) + SubType 0x0B (FT_CONFIG) on backend_zwrt:
 *     sae-mixed writes ieee80211r='1', mobility_domain='a1b2', ft_over_ds='0',
 *     ft_psk_generate_local='0', and comma-separated (0 spaces) list r0kh / list r1kh.
 *  2. Standalone FT_CONFIG off and back on preserves sae-mixed and 11k/v on
 *     both radios, removes/restores r0kh/r1kh and immediately disarms 2PC.
 *  3. Pure psk2 writes ft_psk_generate_local='1' and omits r0kh/r1kh.
 */
#include "zmesh_1905.h"
#include "zmesh_agent.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern void zmesh_zwrt_set_work_dir(const char *work_dir);
extern void zmesh_zwrt_set_options(bool dry_run, uint16_t deadman_sec_override, const char *bridge);
extern void zmesh_zwrt_set_root_prefix(const char *root_prefix);

/* Check each AP separately. A match on radio0 must not hide a stale radio1. */
static void check_radios(const char *path, const struct zmesh_intent_ir *intent, bool ft)
{
	static char buf[8192];
	const bool mixed = intent->akm_mask == ZMESH_AKM_PSK2_SAE;
	char kh[33], r0_line[80], r1_line[96];
	FILE *fp = fopen(path, "rb");
	size_t n;

	assert(fp);
	n = fread(buf, 1U, sizeof(buf) - 1U, fp);
	assert(feof(fp) && !ferror(fp));
	fclose(fp);
	buf[n] = '\0';
	if (ft && mixed) {
		assert(zmesh_derive_ft_kh_key(intent->passphrase, intent->mdid, intent->ssid, kh));
		(void)snprintf(r0_line, sizeof(r0_line), "list r0kh 'ff:ff:ff:ff:ff:ff,*,%s'", kh);
		(void)snprintf(r1_line, sizeof(r1_line), "list r1kh '00:00:00:00:00:00,00:00:00:00:00:00,%s'", kh);
	}
	for (unsigned i = 0; i < 2; ++i) {
		char header[64], *ap, *end;

		(void)snprintf(header, sizeof(header), "config wifi-iface 'default_radio%u'", i);
		ap = strstr(buf, header);
		assert(ap);
		end = strstr(ap, "\nconfig ");
		if (end)
			*end = '\0';
		assert(strstr(ap, mixed ? "option encryption 'sae-mixed'" : "option encryption 'psk2+ccmp'"));
		assert(strstr(ap, "option ieee80211k '1'"));
		assert(strstr(ap, "option bss_transition '1'"));
		assert(strstr(ap, ft ? "option ieee80211r '1'" : "option ieee80211r '0'"));
		if (ft) {
			assert(strstr(ap, "option mobility_domain 'a1b2'"));
			assert(strstr(ap, "option ft_over_ds '0'"));
			assert(strstr(ap, mixed ? "option ft_psk_generate_local '0'" : "option ft_psk_generate_local '1'"));
		} else {
			assert(!strstr(ap, "option mobility_domain"));
			assert(!strstr(ap, "option ft_over_ds"));
			assert(!strstr(ap, "option ft_psk_generate_local"));
		}
		if (ft && mixed) {
			assert(strstr(ap, r0_line));
			assert(strstr(ap, r1_line));
		} else {
			assert(!strstr(ap, "list r0kh"));
			assert(!strstr(ap, "list r1kh"));
		}
		if (end)
			*end = '\n';
	}
}

int main(void)
{
	char root[] = "/tmp/zmesh-zwrt-ft-sae-XXXXXX";
	const uint8_t ctrl_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
	char etc[64], etc_cfg[64], wpath[64], pend_path[80];
	FILE *fp;
	struct zmesh_agent_ctx *ag;
	static struct zmesh_intent_ir intent;
	struct zmesh_ext_2pc_msg tpc;
	struct zmesh_ext_ft_config_msg ftm;
	struct zmesh_cmdu_writer w;
	static uint8_t cmdu[512], reply[1536];
	size_t clen = 0U, rlen = 0U;

	assert(mkdtemp(root));
	(void)snprintf(etc, sizeof(etc), "%s/etc", root);
	(void)snprintf(etc_cfg, sizeof(etc_cfg), "%s/etc/config", root);
	(void)snprintf(wpath, sizeof(wpath), "%s/etc/config/wireless", root);
	assert(mkdir(etc, 0700) == 0);
	assert(mkdir(etc_cfg, 0700) == 0);
	fp = fopen(wpath, "wb");
	assert(fp != NULL);
	fputs("config wifi-device 'radio0'\n"
	      "\toption type 'mac80211'\n"
	      "\toption band '2g'\n"
	      "\toption channel '6'\n"
	      "\toption htmode 'HE40'\n\n"
	      "config wifi-iface 'default_radio0'\n"
	      "\toption device 'radio0'\n"
	      "\toption network 'lan'\n"
	      "\toption mode 'ap'\n"
	      "\toption ssid 'Init2G'\n"
	      "\toption encryption 'psk2'\n"
	      "\toption key '12345678'\n\n"
	      "config wifi-device 'radio1'\n"
	      "\toption type 'mac80211'\n"
	      "\toption band '5g'\n"
	      "\toption channel '36'\n"
	      "\toption htmode 'HE160'\n\n"
	      "config wifi-iface 'default_radio1'\n"
	      "\toption device 'radio1'\n"
	      "\toption network 'lan'\n"
	      "\toption mode 'ap'\n"
	      "\toption ssid 'Init5G'\n"
	      "\toption encryption 'psk2'\n"
	      "\toption key '12345678'\n", fp);
	fclose(fp);

	zmesh_zwrt_set_root_prefix(root);
	zmesh_zwrt_set_work_dir(root);
	zmesh_zwrt_set_options(false, 2U, "br-lan");

	ag = (struct zmesh_agent_ctx *)calloc(1U, sizeof(*ag));
	assert(ag != NULL);
	zmesh_agent_init(ag, "br-lan", root);
	zmesh_agent_register_builtins(ag);
	assert(zmesh_agent_select_backend(ag, "zwrt") == ZMESH_OK);
	assert(zmesh_agent_refresh_telemetry(ag) == ZMESH_OK);

	/* Pair through the same controller discovery path as a newly booted agent. */
	assert(zmesh_1905_build_autocfg_resp(cmdu, sizeof(cmdu), &clen, 10U,
					     ZMESH_1905_BAND_5G, NULL) == ZMESH_OK);
	assert(zmesh_agent_handle_cmdu(ag, ctrl_mac, cmdu, clen, reply, sizeof(reply), &rlen) == ZMESH_OK);
	assert(ag->controller_pinned && memcmp(ag->controller_mac, ctrl_mac, 6U) == 0);

	/* 1. Send 0x02 INTENT_DELTA (sae-mixed, roam_11r=1) + 0x0B FT_CONFIG (mdid=0xa1b2) + 0x03 2PC */
	memset(&intent, 0, sizeof(intent));
	intent.tx_id = 101U;
	(void)snprintf(intent.ssid, sizeof(intent.ssid), "ZMesh-ZWRT-FT");
	(void)snprintf(intent.passphrase, sizeof(intent.passphrase), "ZwrtPass#2026");
	intent.akm_mask = ZMESH_AKM_PSK2_SAE;
	intent.roam_11k = true;
	intent.roam_11v = true;
	intent.roam_11r = true;
	intent.mdid     = 0xA1B2U;

	memset(&ftm, 0, sizeof(ftm));
	ftm.enable = true;
	ftm.mdid   = 0xA1B2U;

	memset(&tpc, 0, sizeof(tpc));
	tpc.tx_id        = 101U;
	tpc.phase        = ZMESH_2PC_PREPARE;
	tpc.deadline_sec = 2U;

	zmesh_cmdu_init(&w, cmdu, sizeof(cmdu), ZMESH_CMDU_VENDOR_SPECIFIC, 1U,
			ZMESH_1905_FLAG_LAST_FRAG);
	assert(zmesh_ext_put_intent(&w, &intent, ZMESH_EXT_FLAG_ACK_REQ) == ZMESH_OK);
	assert(zmesh_ext_put_ft_config(&w, &ftm, 0U) == ZMESH_OK);
	assert(zmesh_ext_put_2pc(&w, &tpc, ZMESH_EXT_FLAG_ACK_REQ) == ZMESH_OK);
	assert(zmesh_cmdu_finish(&w, &clen) == ZMESH_OK);
	assert(zmesh_agent_handle_cmdu(ag, ctrl_mac, cmdu, clen, reply, sizeof(reply), &rlen) == ZMESH_OK);

	tpc.phase = ZMESH_2PC_COMMIT;
	zmesh_cmdu_init(&w, cmdu, sizeof(cmdu), ZMESH_CMDU_VENDOR_SPECIFIC, 2U,
			ZMESH_1905_FLAG_LAST_FRAG);
	assert(zmesh_ext_put_2pc(&w, &tpc, 0U) == ZMESH_OK);
	assert(zmesh_cmdu_finish(&w, &clen) == ZMESH_OK);
	assert(zmesh_agent_handle_cmdu(ag, ctrl_mac, cmdu, clen, reply, sizeof(reply), &rlen) == ZMESH_OK);

	check_radios(wpath, &intent, true);

	/* 2. Toggle FT without sending credentials again. */
	for (unsigned on = 0; on < 2; ++on) {
		ftm.enable = on != 0;
		zmesh_cmdu_init(&w, cmdu, sizeof(cmdu), ZMESH_CMDU_VENDOR_SPECIFIC, 3U + on,
				ZMESH_1905_FLAG_LAST_FRAG);
		assert(zmesh_ext_put_ft_config(&w, &ftm, 0U) == ZMESH_OK);
		assert(zmesh_cmdu_finish(&w, &clen) == ZMESH_OK);
		assert(zmesh_agent_handle_cmdu(ag, ctrl_mac, cmdu, clen, reply, sizeof(reply), &rlen) == ZMESH_OK);
		check_radios(wpath, &intent, ftm.enable);
		assert(!ag->pending_2pc_armed);
		(void)snprintf(pend_path, sizeof(pend_path), "%s/zwrt-tx-pending.%u",
			       root, (unsigned)ag->current_intent.tx_id);
		assert(access(pend_path, F_OK) != 0);
	}

	/* 3. Pure psk2 + 11r=1 -> ft_psk_generate_local='1' and zero r0kh/r1kh */
	intent.tx_id = 105U;
	intent.akm_mask = ZMESH_AKM_PSK2;
	intent.roam_11r = true;
	assert(zmesh_agent_apply_intent(ag, &intent, NULL, 0U) == ZMESH_OK);
	assert(zmesh_agent_confirm_2pc(ag, 105U, NULL, 0U) == ZMESH_OK);
	check_radios(wpath, &intent, true);

	free(ag);
	assert(unlink(wpath) == 0);
	assert(rmdir(etc_cfg) == 0);
	assert(rmdir(etc) == 0);
	assert(rmdir(root) == 0);
	printf("[PASS] M5-R2: both radios keep SAE mixed and 11k/v across FT on/off/on, then switch to PSK2\n");
	return 0;
}

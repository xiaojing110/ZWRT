/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * zmesh_agent_core.c — Controlled Router Micro-Agent Base & Dual-Mode
 *                      EasyMesh R2 + ZMesh-Ext v1 Protocol Engine
 *
 * Strictly zero dlopen, zero heap allocation, stack-frame safe (<= 1536 B).
 */
#include "zmesh_agent.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

static void read_first_line(const char *path, char *out, size_t out_sz)
{
	int fd;
	ssize_t n;
	size_t i;

	if (!out || out_sz == 0U)
		return;
	out[0] = '\0';
	if (!path)
		return;
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return;
	n = read(fd, out, out_sz - 1U);
	(void)close(fd);
	if (n <= 0) {
		out[0] = '\0';
		return;
	}
	out[n] = '\0';
	for (i = 0U; out[i] != '\0'; ++i) {
		if (out[i] == '\r' || out[i] == '\n') {
			out[i] = '\0';
			break;
		}
	}
}

void zmesh_agent_init(struct zmesh_agent_ctx *ag,
		      const char *bridge, const char *work_dir)
{
	char sys_mac_path[96];
	char mac_str[32];
	uint8_t parsed_mac[6];

	if (!ag)
		return;
	memset(ag, 0, sizeof(*ag));
	ag->al_mac[0] = 0x02U;
	ag->al_mac[1] = 0x5AU;
	ag->al_mac[2] = 0x4DU;
	ag->al_mac[3] = 0xAAU;
	ag->al_mac[4] = 0x00U;
	ag->al_mac[5] = 0x01U;
	ag->proto_mode = ZMESH_PROTO_MODE_EASYMESH_STD;
	ag->boot_ms = zmesh_mono_ms();
	(void)snprintf(ag->lan_bridge, sizeof(ag->lan_bridge), "%s",
		       (bridge && bridge[0]) ? bridge : "br-lan");
	(void)snprintf(ag->work_dir, sizeof(ag->work_dir), "%s",
		       (work_dir && work_dir[0]) ? work_dir : "/tmp/zmesh-agent");

	/* FG-QWRT-013: Read real bridge MAC on Linux routers to avoid multi-node AL-MAC collision */
	(void)snprintf(sys_mac_path, sizeof(sys_mac_path),
		       "/sys/class/net/%s/address", ag->lan_bridge);
	read_first_line(sys_mac_path, mac_str, sizeof(mac_str));
	if (zmesh_parse_mac(mac_str, parsed_mac) && !zmesh_mac_is_zero(parsed_mac))
		memcpy(ag->al_mac, parsed_mac, 6U);

	read_first_line("/proc/sys/kernel/hostname", ag->dev_name, sizeof(ag->dev_name));
	zmesh_read_os_version(ag->fw_ver, sizeof(ag->fw_ver));
}

void zmesh_agent_set_psk(struct zmesh_agent_ctx *ag,
			 const uint8_t *psk, size_t psk_len)
{
	if (!ag)
		return;
	zmesh_wipe_secret(ag->ext_psk, sizeof(ag->ext_psk));
	ag->ext_psk_len = 0U;
	if (psk && psk_len > 0U) {
		if (psk_len > sizeof(ag->ext_psk))
			psk_len = sizeof(ag->ext_psk);
		memcpy(ag->ext_psk, psk, psk_len);
		ag->ext_psk_len = psk_len;
	}
}

zmesh_err_t zmesh_agent_register_backend(struct zmesh_agent_ctx *ag,
					 const struct zmesh_agent_backend_ops *ops)
{
	size_t i;

	if (!ag || !ops || !ops->id || !ops->id[0] || !ops->name)
		return ZMESH_ERR_INVAL;
	if (ag->backend_count >= ZMESH_AGENT_MAX_BACKENDS)
		return ZMESH_ERR_NOSPC;
	for (i = 0U; i < ag->backend_count; ++i) {
		if (strcmp(ag->backends[i]->id, ops->id) == 0)
			return ZMESH_ERR_EXIST;
	}
	ag->backends[ag->backend_count++] = ops;
	if (!ag->active_backend[0])
		(void)snprintf(ag->active_backend, sizeof(ag->active_backend), "%s", ops->id);
	return ZMESH_OK;
}

static bool is_qwrt_alias_id(const char *id)
{
	return (strcmp(id, "qwrt") == 0 ||
		strcmp(id, "qwrt-qcom") == 0 ||
		strcmp(id, "qwrt-mtk") == 0);
}

static bool is_openwrt_alias_id(const char *id)
{
	return (strcmp(id, "openwrt") == 0 ||
		strcmp(id, "generic") == 0 ||
		strcmp(id, "mac80211") == 0 ||
		strcmp(id, "zwrt") == 0);
}

const struct zmesh_agent_backend_ops *
zmesh_agent_find_backend(const struct zmesh_agent_ctx *ag, const char *id)
{
	size_t i;

	if (!ag || !id || !id[0])
		return NULL;
	for (i = 0U; i < ag->backend_count; ++i) {
		if (strcmp(ag->backends[i]->id, id) == 0)
			return ag->backends[i];
	}
	/* FG-QMESH-12: Seamlessly alias legacy qwrt-qcom / qwrt-mtk <-> unified qwrt */
	if (is_qwrt_alias_id(id)) {
		for (i = 0U; i < ag->backend_count; ++i) {
			if (is_qwrt_alias_id(ag->backends[i]->id))
				return ag->backends[i];
		}
	}
	/* Alias standard openwrt / generic / mac80211 <-> native OpenWrt backend */
	if (is_openwrt_alias_id(id)) {
		for (i = 0U; i < ag->backend_count; ++i) {
			if (is_openwrt_alias_id(ag->backends[i]->id))
				return ag->backends[i];
		}
	}
	return NULL;
}

zmesh_err_t zmesh_agent_select_backend(struct zmesh_agent_ctx *ag, const char *id)
{
	const struct zmesh_agent_backend_ops *ops;

	if (!ag || !id || !id[0])
		return ZMESH_ERR_INVAL;
	ops = zmesh_agent_find_backend(ag, id);
	if (!ops)
		return ZMESH_ERR_NOENT;
	(void)snprintf(ag->active_backend, sizeof(ag->active_backend), "%s", ops->id);
	return ZMESH_OK;
}

static const struct zmesh_agent_backend_ops *active_ops(const struct zmesh_agent_ctx *ag)
{
	if (!ag || !ag->active_backend[0])
		return NULL;
	return zmesh_agent_find_backend(ag, ag->active_backend);
}

static void count_radio_stas(struct zmesh_agent_ctx *ag)
{
	size_t i, j;
	uint8_t k;

	for (i = 0U; i < ag->radio_count; ++i) {
		struct zmesh_radio_ir *r = &ag->radios[i];

		if ((r->valid & ZMESH_RV_STATE) == 0U || !r->up)
			continue;
		r->sta_count = 0U;
		r->valid |= ZMESH_RV_STA;
		for (j = 0U; j < ag->sta_count; ++j) {
			bool here = memcmp(ag->stas[j].bssid, r->bssid, 6U) == 0;

			for (k = 0U; k < r->extra_count && !here; ++k)
				here = memcmp(ag->stas[j].bssid, r->extra[k].bssid, 6U) == 0;
			r->sta_count = (uint16_t)(r->sta_count + (here ? 1U : 0U));
		}
	}
}

zmesh_err_t zmesh_agent_refresh_telemetry(struct zmesh_agent_ctx *ag)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc = ZMESH_ERR_UNSUPPORTED;

	if (!ag)
		return ZMESH_ERR_INVAL;
	if (!ops)
		return ZMESH_ERR_UNSUPPORTED;

	if (ops->probe_radios) {
		size_t rcnt = 0U, i;
		uint8_t was_up = 0U;

		for (i = 0U; i < ag->radio_count; ++i)
			was_up |= ag->radios[i].up ? (uint8_t)(1U << i) : 0U;
		rc = ops->probe_radios(ag->radios, ZMESH_MAX_RADIOS, &rcnt,
				       ag->vendor, sizeof(ag->vendor),
				       ag->model, sizeof(ag->model));
		if (rc == ZMESH_OK)
			ag->radio_count = rcnt;
		/* A new hostapd interface starts without the 802.11k neighbour list */
		for (i = 0U; i < ag->radio_count && ag->rx_nr_count > 0U; ++i) {
			if (!ag->radios[i].up || (was_up & (1U << i)) != 0U)
				continue;
			ag->nr_due    = true;
			ag->nr_due_ms = zmesh_mono_ms() + 3000ULL;
		}
	} else if (ops->probe_radio) {
		memset(&ag->radios[0], 0, sizeof(ag->radios[0]));
		rc = ops->probe_radio(&ag->radios[0]);
		if (rc == ZMESH_OK) {
			if (zmesh_mac_is_zero(ag->radios[0].ruid)) {
				memcpy(ag->radios[0].ruid, ag->al_mac, 6U);
				ag->radios[0].ruid[5] ^= 0x10U;
			}
			if (zmesh_mac_is_zero(ag->radios[0].bssid))
				memcpy(ag->radios[0].bssid, ag->radios[0].ruid, 6U);
			ag->radio_count = 1U;
		}
	}

	if (ops->collect_stas) {
		size_t scnt = 0U;
		/* On an error the list stays: nobody left because of it */
		if (ops->collect_stas(ag->stas, ZMESH_MAX_AGENT_STAS, &scnt) == ZMESH_OK) {
			ag->sta_count = scnt;
			count_radio_stas(ag);
		} else {
			/* Keep the last standard metrics, but do not advertise old association capabilities. */
			size_t i;

			for (i = 0U; i < ag->sta_count && i < ZMESH_MAX_AGENT_STAS; ++i) {
				ag->stas[i].wifi_gen = 0U;
				ag->stas[i].rrm_capable = false;
				ag->stas[i].btm_capable = false;
				ag->stas[i].ft_capable = false;
				ag->stas[i].btm_cap_known = false;
			}
		}
	}
	if (ops->probe_ports) {
		size_t pcnt = 0U;
		if (ops->probe_ports(ag->ports, ZMESH_MAX_PORTS, &pcnt) == ZMESH_OK)
			ag->port_count = pcnt;
	}
	return rc;
}

zmesh_err_t zmesh_agent_probe_radio(struct zmesh_agent_ctx *ag,
				    struct zmesh_radio_ir *out)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc;

	if (!ag || !out)
		return ZMESH_ERR_INVAL;
	if (!ops || (!ops->probe_radio && !ops->probe_radios))
		return ZMESH_ERR_UNSUPPORTED;
	rc = zmesh_agent_refresh_telemetry(ag);
	if (rc == ZMESH_OK && ag->radio_count > 0U) {
		*out = ag->radios[0];
		return ZMESH_OK;
	}
	if (ops->probe_radio)
		return ops->probe_radio(out);
	return rc;
}

zmesh_err_t zmesh_agent_preempt(struct zmesh_agent_ctx *ag, bool restore,
				char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);

	if (!ag)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->preempt) {
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "preempt no-op");
		return ZMESH_OK;
	}
	return ops->preempt(restore, log_buf, log_sz);
}

static void run_uci_argv(const char *a1, const char *a2, const char *a3)
{
	pid_t pid;
	int st;

	pid = fork();
	if (pid < 0)
		return;
	if (pid == 0) {
		if (a3)
			execlp("uci", "uci", a1, a2, a3, (char *)NULL);
		else if (a2)
			execlp("uci", "uci", a1, a2, (char *)NULL);
		else
			execlp("uci", "uci", a1, (char *)NULL);
		_exit(127);
	}
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
}

/*
 * Write the delivered controller profile back into uci zmesh.global so
 * LuCI (which reads uci) shows the real agent SSID / onboard state and
 * the next role switch does not resurrect stale pre-onboarding values.
 */
static void sync_global_uci(const struct zmesh_agent_ctx *ag,
			    const struct zmesh_intent_ir *intent)
{
	const char *dry = getenv("ZMESH_DRY_RUN");
	char kv[160], mac_s[18];
	uint8_t bm;

	if (!ag || !intent || !intent->ssid[0])
		return;
	if (dry && strcmp(dry, "1") == 0)
		return;
	if (access("/etc/config/zmesh", F_OK) != 0 || access("/sbin/uci", X_OK) != 0)
		return;
	bm = intent->band_mask;
	if (bm == 0U || (bm & 0x01U) != 0U) {
		(void)snprintf(kv, sizeof(kv), "zmesh.global.ssid=%s", intent->ssid);
		run_uci_argv("set", kv, NULL);
	}
	if (bm == 0U || (bm & 0x06U) != 0U) {
		(void)snprintf(kv, sizeof(kv), "zmesh.global.ssid_5g=%s", intent->ssid);
		run_uci_argv("set", kv, NULL);
	}
	if ((bm & 0x04U) != 0U) {
		(void)snprintf(kv, sizeof(kv), "zmesh.global.ssid_5gh=%s", intent->ssid);
		run_uci_argv("set", kv, NULL);
	}
	run_uci_argv("set", "zmesh.global.onboard_state=configured", NULL);
	if (!zmesh_mac_is_zero(ag->controller_mac)) {
		zmesh_format_mac(ag->controller_mac, mac_s);
		(void)snprintf(kv, sizeof(kv), "zmesh.global.controller_id=%s", mac_s);
		run_uci_argv("set", kv, NULL);
	}
	run_uci_argv("commit", "zmesh", NULL);
}

zmesh_err_t zmesh_agent_apply_intent(struct zmesh_agent_ctx *ag,
				     const struct zmesh_intent_ir *intent,
				     char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc;

	if (!ag || !intent)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->apply_intent) {
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "no backend module registered");
		return ZMESH_ERR_UNSUPPORTED;
	}
	rc = ops->apply_intent(intent, log_buf, log_sz);
	if (log_buf && log_sz > 0U && log_buf[0])
		(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
	if (rc == ZMESH_OK) {
		ag->intents_applied++;
		ag->configured = true;
		ag->controller_new = false;
		ag->config_due = false;
		sync_global_uci(ag, intent);
		/* A reload takes the 802.11k neighbour list away from hostapd */
		if (ag->rx_nr_count > 0U && !(log_buf && strstr(log_buf, "idempotent"))) {
			ag->nr_due    = true;
			ag->nr_due_ms = zmesh_mono_ms() + 15000ULL;
		}
		(void)zmesh_agent_refresh_telemetry(ag);
	}
	return rc;
}

zmesh_err_t zmesh_agent_confirm_2pc(struct zmesh_agent_ctx *ag, uint32_t tx_id,
				    char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc = ZMESH_OK;

	if (!ag)
		return ZMESH_ERR_INVAL;
	if (ops && ops->confirm_2pc)
		rc = ops->confirm_2pc(tx_id, log_buf, log_sz);
	if (rc == ZMESH_OK) {
		ag->pending_2pc_armed = false;
		ag->commits_run++;
		if (log_buf && log_sz > 0U && log_buf[0])
			(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
	}
	return rc;
}

/*
 * The controller sent something newer than the change its 2PC still waits for:
 * it got through that change. Left pending, its deadman would bring back the
 * config from before both.
 */
static void confirm_pending(struct zmesh_agent_ctx *ag)
{
	char cbuf[64] = "";

	if (!ag->pending_2pc_armed)
		return;
	(void)zmesh_agent_confirm_2pc(ag, ag->pending_tx_id, cbuf, sizeof(cbuf));
	ag->pending_2pc_armed = false;
}

static void resolve_roam_ifname(struct zmesh_agent_ctx *ag,
				struct zmesh_roam_req_ir *req)
{
	size_t i;

	if (!ag || !req || req->ifname[0] != '\0')
		return;
	if (!zmesh_mac_is_zero(req->src_bssid)) {
		for (i = 0U; i < ag->radio_count; ++i) {
			if ((memcmp(ag->radios[i].bssid, req->src_bssid, 6U) == 0 ||
			     memcmp(ag->radios[i].ruid, req->src_bssid, 6U) == 0) &&
			    ag->radios[i].ifname[0] != '\0') {
				(void)snprintf(req->ifname, sizeof(req->ifname), "%s",
					       ag->radios[i].ifname);
				return;
			}
		}
	}
	for (i = 0U; i < ag->sta_count; ++i) {
		if (memcmp(ag->stas[i].mac, req->sta_mac, 6U) == 0 &&
		    ag->stas[i].ifname[0] != '\0') {
			(void)snprintf(req->ifname, sizeof(req->ifname), "%s",
				       ag->stas[i].ifname);
			return;
		}
	}
}

zmesh_err_t zmesh_agent_dispatch_btm(struct zmesh_agent_ctx *ag,
				     const struct zmesh_roam_req_ir *req,
				     char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	struct zmesh_roam_req_ir resolved;
	zmesh_err_t rc;

	if (!ag || !req)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->send_btm) {
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "no backend module registered");
		return ZMESH_ERR_UNSUPPORTED;
	}
	if (ag->radio_count == 0U)
		(void)zmesh_agent_refresh_telemetry(ag);
	resolved = *req;
	resolve_roam_ifname(ag, &resolved);
	rc = ops->send_btm(&resolved, log_buf, log_sz);
	if (log_buf && log_sz > 0U && log_buf[0])
		(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
	if (rc == ZMESH_OK)
		ag->btms_dispatched++;
	return rc;
}

zmesh_err_t zmesh_agent_flush_sta(struct zmesh_agent_ctx *ag,
				  const uint8_t sta_mac[6], const char *old_ifname,
				  char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);

	if (!ag || !sta_mac)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->flush_sta)
		return ZMESH_ERR_UNSUPPORTED;
	return ops->flush_sta(sta_mac, old_ifname, log_buf, log_sz);
}

zmesh_err_t zmesh_agent_sync_neighbors(struct zmesh_agent_ctx *ag,
				       const struct zmesh_nr_entry_ir *entries,
				       size_t count, char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc;

	if (!ag || (count > 0U && !entries))
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->sync_neighbors)
		return ZMESH_ERR_UNSUPPORTED;
	rc = ops->sync_neighbors(entries, count, log_buf, log_sz);
	/* An AP that is not up yet has not taken it: again later */
	ag->nr_due    = (rc != ZMESH_OK && count > 0U);
	ag->nr_due_ms = zmesh_mono_ms() + 5000ULL;
	if (rc == ZMESH_OK) {
		ag->nr_syncs_applied++;
		if (log_buf && log_sz > 0U && log_buf[0])
			(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
	}
	return rc;
}

zmesh_err_t zmesh_agent_rollback(struct zmesh_agent_ctx *ag, uint32_t tx_id,
				 char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc;

	if (!ag)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->rollback) {
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "no backend module registered");
		return ZMESH_ERR_UNSUPPORTED;
	}
	rc = ops->rollback(tx_id, log_buf, log_sz);
	ag->pending_2pc_armed = false;
	if (log_buf && log_sz > 0U && log_buf[0])
		(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
	if (rc == ZMESH_OK)
		ag->rollbacks_run++;
	return rc;
}

zmesh_err_t zmesh_agent_apply_radio_cfg(struct zmesh_agent_ctx *ag, uint8_t band,
					uint8_t channel, int8_t txpower_dbm,
					const char *htmode, bool disabled,
					char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc;

	if (!ag)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->apply_radio_cfg)
		return ZMESH_ERR_UNSUPPORTED;
	rc = ops->apply_radio_cfg(band, channel, txpower_dbm, htmode, disabled,
				  log_buf, log_sz);
	if (log_buf && log_sz > 0U && log_buf[0])
		(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
	return rc;
}

zmesh_err_t zmesh_agent_apply_ext_radio_cfg(struct zmesh_agent_ctx *ag,
					    const struct zmesh_ext_radio_cfg_msg *cfg,
					    char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc;

	if (!ag || !cfg)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->apply_ext_radio_cfg)
		return ZMESH_ERR_UNSUPPORTED;
	rc = ops->apply_ext_radio_cfg(cfg, log_buf, log_sz);
	if (log_buf && log_sz > 0U && log_buf[0])
		(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
	return rc;
}

zmesh_err_t zmesh_agent_setup_bsta(struct zmesh_agent_ctx *ag, uint8_t band,
				   const char *ssid, const char *passphrase,
				   uint8_t akm_mask, const uint8_t target_bssid[6],
				   uint8_t channel, char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);

	if (!ag)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->setup_bsta)
		return ZMESH_ERR_UNSUPPORTED;
	return ops->setup_bsta(band, ssid, passphrase, akm_mask, target_bssid,
			       channel, log_buf, log_sz);
}

zmesh_err_t zmesh_agent_set_bsta_enabled(struct zmesh_agent_ctx *ag, bool enabled,
					 char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);

	if (!ag)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->set_bsta_enabled)
		return ZMESH_ERR_UNSUPPORTED;
	return ops->set_bsta_enabled(enabled, log_buf, log_sz);
}

zmesh_err_t zmesh_agent_adopt_wan_bridge(struct zmesh_agent_ctx *ag,
					 const char *wan_ifname, uint16_t deadman_sec,
					 char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc;

	if (!ag)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->adopt_wan_bridge)
		return ZMESH_ERR_UNSUPPORTED;
	rc = ops->adopt_wan_bridge(wan_ifname, deadman_sec, log_buf, log_sz);
	if (log_buf && log_sz > 0U && log_buf[0])
		(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
	return rc;
}

zmesh_err_t zmesh_agent_restore_standalone(struct zmesh_agent_ctx *ag,
					   char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc;

	if (!ag)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->restore_standalone)
		return ZMESH_ERR_UNSUPPORTED;
	rc = ops->restore_standalone(log_buf, log_sz);
	if (rc == ZMESH_OK)
		zmesh_agent_release_controller(ag);
	if (log_buf && log_sz > 0U && log_buf[0])
		(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
	return rc;
}

zmesh_err_t zmesh_agent_set_led(struct zmesh_agent_ctx *ag, uint8_t mode,
				uint16_t duration_sec, char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);

	if (!ag)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->set_led)
		return ZMESH_ERR_UNSUPPORTED;
	return ops->set_led(mode, duration_sec, log_buf, log_sz);
}

zmesh_err_t zmesh_agent_exec_node_ctrl(struct zmesh_agent_ctx *ag, uint8_t cmd,
				       const char *arg1, const char *arg2,
				       char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);

	if (!ag)
		return ZMESH_ERR_INVAL;
	if (cmd == ZMESH_NODE_CMD_UNBIND_RESTORE && ops && ops->restore_standalone)
		return zmesh_agent_restore_standalone(ag, log_buf, log_sz);
	if (!ops || !ops->exec_node_ctrl)
		return ZMESH_ERR_UNSUPPORTED;
	return ops->exec_node_ctrl(cmd, arg1, arg2, log_buf, log_sz);
}

/*
 * Controller pin. The first AP-Autoconfig Response/Renew pins controller_mac
 * and the same messages from any other MAC are rejected while the pin is live.
 * Once the pinned controller has been silent for ZMESH_AGENT_CTRL_PIN_TIMEOUT_MS
 * the pin is stale: another controller may take it over with a Response/Renew,
 * and nothing else changes. controller_mac is kept, so the same controller
 * coming back can steer at once: any frame from it makes the pin live again.
 *
 * While the pin is stale the agent searches again (zmesh_agent_needs_search):
 * a controller sends its Renew only at start and on a sync, so the one of a
 * replacement that started before the timeout was rejected and is not
 * repeated. After a takeover it goes on until the new controller has sent a
 * config, since its WSC gate may refuse the M1 until a pairing window opens.
 *
 * The same controller coming back may have changed its config meanwhile, and
 * the M1 or M2 that follows a Renew may get lost: config_due keeps the Search
 * going until a config arrived, for ZMESH_AGENT_CONFIG_DUE_MS at most, so a
 * controller that hands out none is not asked forever. A config equal to the
 * running one changes nothing (the backends skip it).
 */
static bool pin_blocks(const struct zmesh_agent_ctx *ag, const uint8_t src_mac[6])
{
	return ag->controller_pinned && !ag->controller_pin_stale &&
	       memcmp(ag->controller_mac, src_mac, 6U) != 0;
}

static void pin_controller(struct zmesh_agent_ctx *ag, const uint8_t src_mac[6],
			   uint64_t now_ms)
{
	if (memcmp(ag->controller_mac, src_mac, 6U) != 0) {
		if (ag->controller_pinned)
			ag->controller_new = true;
		ag->controller_ext_caps = 0U;
	}
	memcpy(ag->controller_mac, src_mac, 6U);
	ag->controller_pinned    = true;
	ag->controller_pin_stale = false;
	ag->controller_seen_ms   = now_ms;
}

static void set_config_due(struct zmesh_agent_ctx *ag, uint64_t now_ms)
{
	ag->config_due    = true;
	ag->config_due_ms = now_ms;
}

static void note_controller_alive(struct zmesh_agent_ctx *ag,
				  const uint8_t src_mac[6], uint64_t now_ms)
{
	if (ag->controller_pinned && memcmp(ag->controller_mac, src_mac, 6U) == 0) {
		if (ag->controller_pin_stale)
			set_config_due(ag, now_ms);
		ag->controller_pin_stale = false;
		ag->controller_seen_ms   = now_ms;
	}
}

void zmesh_agent_expire_controller_pin(struct zmesh_agent_ctx *ag)
{
	if (ag && ag->controller_pinned)
		ag->controller_pin_stale = true;
}

void zmesh_agent_release_controller(struct zmesh_agent_ctx *ag)
{
	if (!ag)
		return;
	zmesh_agent_expire_controller_pin(ag);
	/*
	 * The unit's own Wi-Fi comes back (an FTTR unbind also resets the names)
	 * while this process stays: a later rejoin has to ask for the config again.
	 */
	ag->configured = false;
	ag->controller_ext_caps = 0U;
}

bool zmesh_agent_needs_search(const struct zmesh_agent_ctx *ag)
{
	return ag && (!ag->configured || ag->controller_new || ag->config_due ||
		      (ag->controller_pinned && ag->controller_pin_stale));
}

/*
 * A Renew is answered with an M1 and sets config_due. A Search sent before the
 * M2 is here would bring a Response after it, and with that a second WSC run
 * for the same config.
 */
bool zmesh_agent_search_due(const struct zmesh_agent_ctx *ag, uint64_t now_ms)
{
	return zmesh_agent_needs_search(ag) && now_ms >= ag->wsc_inflight_until_ms;
}

/*
 * Radio settings of the last M2 that could not be checked then: the controller
 * has no reason to send them again. Same way as an M2, the names stay.
 */
static void apply_waiting_radio_cfg(struct zmesh_agent_ctx *ag, uint64_t now_ms)
{
	static struct zmesh_intent_ir in;
	char log_buf[160] = "";
	zmesh_err_t rc;

	in = ag->current_intent;
	in.band_mask = ZMESH_BAND_NONE;
	rc = zmesh_agent_apply_intent(ag, &in, log_buf, sizeof(log_buf));
	if (rc == ZMESH_OK)
		(void)zmesh_agent_confirm_2pc(ag, in.tx_id, NULL, 0U);
	else if (rc == ZMESH_ERR_IO || active_ops(ag)->radio_cfg_due())
		set_config_due(ag, now_ms); /* and not again in every tick */
	zmesh_wipe_secret(&in, sizeof(in));
}

void zmesh_agent_tick(struct zmesh_agent_ctx *ag, uint64_t now_ms)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	size_t i;

	if (!ag)
		return;
	if (ag->controller_pinned && !ag->controller_pin_stale) {
		if (ag->controller_seen_ms == 0ULL)
			ag->controller_seen_ms = now_ms;
		else if (now_ms > ag->controller_seen_ms &&
			 now_ms - ag->controller_seen_ms >= ZMESH_AGENT_CTRL_PIN_TIMEOUT_MS)
			zmesh_agent_expire_controller_pin(ag);
	}
	if (ag->config_due && now_ms > ag->config_due_ms &&
	    now_ms - ag->config_due_ms >= ZMESH_AGENT_CONFIG_DUE_MS)
		ag->config_due = false;
	if (ag->nr_due && now_ms >= ag->nr_due_ms)
		(void)zmesh_agent_sync_neighbors(ag, ag->rx_nr_entries, ag->rx_nr_count, NULL, 0U);
	if (ag->configured && !ag->controller_new && !ag->config_due && !ag->pending_2pc_armed &&
	    ag->current_intent.radio_cfg.present && ops && ops->radio_cfg_due &&
	    ops->radio_cfg_due())
		apply_waiting_radio_cfg(ag, now_ms);
	/* Auto-expire 0x8016 temporary deny-ACL entries (FG-MIR-029 <= 30s safety) */
	for (i = 0U; i < ZMESH_AGENT_MAX_ACL_BLOCKS; ++i) {
		struct zmesh_acl_block_slot *s = &ag->acl_blocks[i];
		if (!s->active)
			continue;
		if (now_ms >= s->expire_ms) {
			if (ops && ops->assoc_ctrl)
				(void)ops->assoc_ctrl(s->sta_mac, s->ifname, false, NULL, 0U);
			s->active = false;
		}
	}
}

/* ---------------- Dual-Mode Protocol Engine ---------------- */

#include "zmesh_agent_node_cmds.inc"

uint32_t zmesh_agent_local_ext_caps(const struct zmesh_agent_ctx *ag)
{
	const struct zmesh_agent_backend_ops *ops =
		ag ? zmesh_agent_find_backend(ag, ag->active_backend) : NULL;
	uint32_t caps = ZMESH_EXT_CAP_EASYMESH_R2 |
			ZMESH_EXT_CAP_IR_DELTA |
			ZMESH_EXT_CAP_2PC_ROLLBACK |
			ZMESH_EXT_CAP_ROAM_STEER |
			ZMESH_EXT_CAP_MULTI_SSID_VLAN |
			ZMESH_EXT_CAP_UDP_FALLBACK |
			ZMESH_EXT_CAP_REBOOT;

	{
		bool has_leds = false;
		bool leds_on = agent_panel_leds_state(&has_leds);
		if (has_leds) {
			caps |= ZMESH_EXT_CAP_LED | ZMESH_EXT_CAP_LOCATE |
				ZMESH_EXT_CAP_LED_STATE_VALID;
			if (leds_on)
				caps |= ZMESH_EXT_CAP_LED_STATE_ON;
		}
	}
	if (agent_has_fw_upgrade())
		caps |= ZMESH_EXT_CAP_FW_UPGRADE;
	if (ops && ops->req_beacon)
		caps |= ZMESH_EXT_CAP_BEACON_REPORT;

#ifndef ZMESH_NO_WSC
	/* Each WSC TLV of an M2 is applied to the radios of its RF Bands */
	caps |= ZMESH_EXT_CAP_WSC_M1M2 | ZMESH_EXT_CAP_WSC_PER_BAND;
	if (ops && ops->mac_acl)
		caps |= ZMESH_EXT_CAP_ACL;
	if (ag && ag->backhaul_capable)
		caps |= ZMESH_EXT_CAP_BACKHAUL;
	if (ops && ops->radio_cfg)
		caps |= ZMESH_EXT_CAP_RADIO_CFG;
#endif
	if (ops) {
		if (ops->apply_radio_cfg)
			caps |= ZMESH_EXT_CAP_RADIO_CFG;
		if (ops->setup_bsta)
			caps |= ZMESH_EXT_CAP_BSTA_CFG;
		if (ops->adopt_wan_bridge)
			caps |= ZMESH_EXT_CAP_WAN_ADOPT;
		if (ops->set_led)
			caps |= ZMESH_EXT_CAP_LED_CTRL;
		if (ops->exec_node_ctrl || ops->restore_standalone)
			caps |= ZMESH_EXT_CAP_NODE_CTRL;
		if (ops->apply_ac_vap_plan)
			caps |= ZMESH_EXT_CAP_8021Q_VAP;
		if (ops->apply_ac_port_vlan)
			caps |= ZMESH_EXT_CAP_PORT_VLAN;
		if (ops->apply_ac_qos_limit)
			caps |= ZMESH_EXT_CAP_QOS_RATELIMIT;
	}
	return caps;
}

#ifndef ZMESH_NO_WSC
/*
 * 802.11k/v/r of an M2: from the radio settings extension, else as they are
 * known here, else (agent restarted) as the config has them. A first M2 on a
 * fresh unit keeps the defaults until the controller syncs its policy.
 */
static void m2_roam_policy(const struct zmesh_agent_ctx *ag,
			   const struct zmesh_agent_backend_ops *ops,
			   struct zmesh_intent_ir *intent)
{
	const struct zmesh_radio_cfg_set *rs = &ag->wsc.rcfg;
	static struct zmesh_intent_ir old;

	if (rs->present && (rs->policy & ZMESH_ROAM_VALID) != 0U) {
		intent->roam_11k = (rs->policy & ZMESH_ROAM_11K) != 0U;
		intent->roam_11v = (rs->policy & ZMESH_ROAM_11V) != 0U;
		intent->roam_11r = (rs->policy & ZMESH_ROAM_11R) != 0U;
		intent->mdid     = rs->mdid;
		return;
	}
	memset(&old, 0, sizeof(old));
	if (ag->configured)
		old = ag->current_intent;
	else if (!ops || !ops->load_roam || !ops->load_roam(&old))
		return;
	intent->roam_11k = old.roam_11k;
	intent->roam_11v = old.roam_11v;
	intent->roam_11r = old.roam_11r;
	if (old.mdid != 0U)
		intent->mdid = old.mdid;
	zmesh_wipe_secret(&old, sizeof(old));
}
#endif

static void fill_local_ext_caps(const struct zmesh_agent_ctx *ag,
				struct zmesh_ext_caps_msg *out)
{
	memset(out, 0, sizeof(*out));
	out->caps_bitmap = zmesh_agent_local_ext_caps(ag);
	out->role        = (uint8_t)ZMESH_ROLE_AGENT;
	out->proto_mode  = (uint8_t)ag->proto_mode;
	(void)snprintf(out->backend_id, sizeof(out->backend_id), "%s",
		       ag->active_backend[0] ? ag->active_backend : "none");
	(void)snprintf(out->fw_ver, sizeof(out->fw_ver), "%s", ag->fw_ver);
}

static void fill_local_telemetry(const struct zmesh_agent_ctx *ag,
				 struct zmesh_ext_telemetry_msg *tel)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	size_t i;
	uint8_t min_rcpi = 220U;
	uint64_t now = zmesh_mono_ms();

	memset(tel, 0, sizeof(*tel));
	tel->radio_count = (uint8_t)ag->radio_count;
	tel->sta_count   = (uint8_t)ag->sta_count;
	/* The busiest channel in percent, 0 while nothing is measured */
	for (i = 0U; i < ag->radio_count; ++i) {
		uint8_t pct = (uint8_t)(((uint16_t)ag->radios[i].util * 100U + 127U) / 255U);

		if ((ag->radios[i].valid & ZMESH_RV_UTIL) != 0U && pct > tel->chan_util)
			tel->chan_util = pct;
	}
	for (i = 0U; i < ag->sta_count; ++i) {
		if (ag->stas[i].rcpi > 0U && ag->stas[i].rcpi < min_rcpi)
			min_rcpi = ag->stas[i].rcpi;
	}
	tel->min_rcpi  = (int8_t)((ag->sta_count > 0U) ? (min_rcpi / 2U) : 0U);
	if (ops && ops->detect_backhaul) {
		tel->link_tier = (uint8_t)ops->detect_backhaul(
			ag->controller_pinned ? ag->controller_mac : NULL,
			NULL, 0U);
	} else {
		tel->link_tier = (uint8_t)ZMESH_LINK_WIRED;
	}
	tel->uptime_s  = (uint32_t)((now >= ag->boot_ms) ? ((now - ag->boot_ms) / 1000ULL) : 0ULL);
}

zmesh_err_t zmesh_agent_build_discovery(struct zmesh_agent_ctx *ag,
					uint8_t *out, size_t out_cap, size_t *out_len)
{
	struct zmesh_ext_caps_msg ext;
	zmesh_err_t rc;

	if (!ag || !out)
		return ZMESH_ERR_INVAL;
	fill_local_ext_caps(ag, &ext);
	rc = zmesh_1905_build_discovery(out, out_cap, out_len, ++ag->mid_seq,
					ag->al_mac, ag->al_mac, &ext);
	if (rc == ZMESH_OK)
		ag->tx_frames++;
	return rc;
}

zmesh_err_t zmesh_agent_build_autocfg_search(struct zmesh_agent_ctx *ag, uint8_t band,
					     uint8_t *out, size_t out_cap, size_t *out_len)
{
	struct zmesh_ext_caps_msg ext;
	zmesh_err_t rc;

	if (!ag || !out)
		return ZMESH_ERR_INVAL;
	fill_local_ext_caps(ag, &ext);
	rc = zmesh_1905_build_autocfg_search(out, out_cap, out_len, ++ag->mid_seq,
					     ag->al_mac, band, &ext);
	if (rc == ZMESH_OK)
		ag->tx_frames++;
	return rc;
}

static void check_peer_ext_upgrade(struct zmesh_agent_ctx *ag,
				   const uint8_t src_mac[6],
				   const struct zmesh_tlv_index *tlvs)
{
	const uint8_t *p;
	size_t plen = 0U;
	struct zmesh_ext_caps_msg peer_caps;

	if (!src_mac || pin_blocks(ag, src_mac) ||
	    (ag->controller_pinned && memcmp(ag->controller_mac, src_mac, 6U) != 0))
		return;
	p = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_CAPS, NULL, &plen);
	if (!p || zmesh_ext_parse_caps(p, plen, &peer_caps) != ZMESH_OK)
		return;
	ag->controller_ext_caps = peer_caps.caps_bitmap;
	if ((peer_caps.caps_bitmap & ZMESH_EXT_CAP_CONTROLLER_READY) != 0U) {
		if (ag->proto_mode != ZMESH_PROTO_MODE_ZMESH_EXT) {
			ag->proto_mode = ZMESH_PROTO_MODE_ZMESH_EXT;
			ag->ext_upgrades++;
		}
	}
}

static void record_applied_intent(struct zmesh_agent_ctx *ag,
				  const struct zmesh_intent_ir *intent)
{
	size_t b;

	ag->current_intent = *intent;
	if (intent->band_mask == 0U) {
		for (b = 0U; b < 3U; ++b)
			ag->band_intent_valid[b] = false;
		return;
	}
	for (b = 0U; b < 3U; ++b) {
		if ((intent->band_mask & (uint8_t)(1U << b)) != 0U) {
			ag->band_intents[b] = *intent;
			ag->band_intents[b].band_mask = (uint8_t)(1U << b);
			ag->band_intent_valid[b] = true;
		}
	}
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static zmesh_err_t apply_ext_band_intent(struct zmesh_agent_ctx *ag,
					 const struct zmesh_intent_ir *intent,
					 uint8_t block_idx,
					 const struct zmesh_radio_cfg_set *rcfg,
					 char *log_buf, size_t log_sz)
{
	struct zmesh_intent_ir band_intent = *intent;
	const struct zmesh_intent_band_cred *bc = &intent->band_creds[block_idx];

	if (bc->band_bit > 2U)
		return ZMESH_ERR_INVAL;
	band_intent.band_mask    = (uint8_t)(1U << bc->band_bit);
	band_intent.akm_mask     = bc->akm_mask ? bc->akm_mask : intent->akm_mask;
	(void)snprintf(band_intent.ssid, sizeof(band_intent.ssid),
		       "%s", bc->ssid);
	(void)snprintf(band_intent.passphrase, sizeof(band_intent.passphrase),
		       "%s", bc->passphrase);
	band_intent.n_band_creds = 0U;
	record_applied_intent(ag, &band_intent);
	if (rcfg)
		ag->current_intent.radio_cfg = *rcfg;
	return zmesh_agent_apply_intent(ag, &band_intent, log_buf, log_sz);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static zmesh_err_t handle_ext_intent_delta(struct zmesh_agent_ctx *ag,
					   const struct zmesh_cmdu_hdr *hdr,
					   const struct zmesh_tlv_index *tlvs,
					   const uint8_t *p_int, size_t int_len,
					   bool has_2pc, const struct zmesh_ext_2pc_msg *tpc,
					   uint8_t *reply_buf, size_t reply_cap,
					   size_t *reply_len)
{
	struct zmesh_intent_ir intent;
	struct zmesh_radio_cfg_set rcfg;
	struct zmesh_cmdu_writer w;
	struct zmesh_ext_2pc_msg ack;
	const uint8_t *p_ft;
	size_t ft_len = 0U;
	struct zmesh_ext_ft_config_msg ftc;
	char log_buf[96];
	zmesh_err_t arc;

	if (zmesh_ext_parse_intent(p_int, int_len, &intent) != ZMESH_OK)
		return ZMESH_ERR_PARSE;

	p_ft = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_FT_CONFIG, NULL, &ft_len);
	if (p_ft && zmesh_ext_parse_ft_config(p_ft, ft_len, &ftc) == ZMESH_OK) {
		intent.roam_11r = ftc.enable;
		intent.mdid     = ftc.mdid;
	} else if (intent.mdid == 0U) {
		intent.mdid = 0x5A4DU;
	}

	confirm_pending(ag);
	if (has_2pc && tpc && tpc->phase == ZMESH_2PC_PREPARE) {
		ag->pending_2pc_armed    = true;
		ag->pending_tx_id        = intent.tx_id;
		ag->pending_deadline_sec = tpc->deadline_sec ? tpc->deadline_sec : 45U;
		ag->pending_armed_ms     = zmesh_mono_ms();
	}

	log_buf[0] = '\0';
	rcfg = ag->current_intent.radio_cfg;
	if (intent.n_band_creds > 0U) {
		uint8_t b;

		arc = ZMESH_OK;
		for (b = 0U; b < intent.n_band_creds; ++b) {
			zmesh_err_t barc = apply_ext_band_intent(ag, &intent, b,
								 &rcfg, log_buf,
								 sizeof(log_buf));
			if (barc != ZMESH_OK)
				arc = barc;
		}
	} else {
		record_applied_intent(ag, &intent);
		ag->current_intent.radio_cfg = rcfg; /* not in it, may still wait */
		arc = zmesh_agent_apply_intent(ag, &intent, log_buf, sizeof(log_buf));
	}
	if (arc != ZMESH_OK)
		ag->pending_2pc_armed = false;

	memset(&ack, 0, sizeof(ack));
	ack.tx_id        = intent.tx_id;
	ack.phase        = (arc == ZMESH_OK) ? ZMESH_2PC_ACK : ZMESH_2PC_NACK;
	ack.err_code     = (arc == ZMESH_OK) ? 0U : 1U;
	ack.deadline_sec = ag->pending_deadline_sec;
	if (reply_buf && reply_cap >= 64U) {
		zmesh_cmdu_init(&w, reply_buf, reply_cap, ZMESH_CMDU_VENDOR_SPECIFIC,
				hdr->mid, ZMESH_1905_FLAG_LAST_FRAG);
		(void)zmesh_ext_put_2pc(&w, &ack, 0U);
		if (zmesh_cmdu_finish(&w, reply_len) == ZMESH_OK)
			ag->tx_frames++;
	}
	return ZMESH_OK;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static zmesh_err_t handle_ext_vendor_cmd(struct zmesh_agent_ctx *ag,
					 const uint8_t src_mac[6],
					 const uint8_t *cmdu, size_t cmdu_len,
					 const struct zmesh_cmdu_hdr *hdr,
					 const struct zmesh_tlv_index *tlvs,
					 uint8_t *reply_buf, size_t reply_cap,
					 size_t *reply_len)
{
	const uint8_t *p_int, *p_2pc, *p_roam, *p_rej;
	size_t int_len = 0U, tpc_len = 0U, roam_len = 0U, rej_len = 0U;
	struct zmesh_ext_2pc_msg tpc;
	struct zmesh_roam_req_ir roam;
	bool has_2pc = false;
	char log_buf[96];

	/* Controller refused our WSC M1 (OS v1.1 SubType 0x0D) */
	p_rej = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_WSC_REJECT, NULL, &rej_len);
	if (p_rej && rej_len >= 2U) {
		if (!ag->controller_pinned ||
		    memcmp(src_mac, ag->controller_mac, 6U) == 0) {
			const char *rs = (p_rej[0] == 1U) ? "pairing_closed" :
					 ((p_rej[0] == 2U) ? "no_profile" : "rejected");
			ag->pairing_required = (p_rej[0] == 1U);
			(void)snprintf(ag->last_reject, sizeof(ag->last_reject), "%s", rs);
			(void)snprintf(ag->last_log, sizeof(ag->last_log),
				       "controller rejected WSC M1: %s%s",
				       rs, p_rej[1] ? ", wps_gate_1905=1" : "");
		}
		return ZMESH_OK;
	}

	if (ag->ext_psk_len > 0U) {
		uint32_t new_seq = 0U;
		zmesh_err_t vrc = zmesh_ext_verify_cmdu(cmdu, cmdu_len, tlvs,
							ag->ext_psk, ag->ext_psk_len,
							ag->last_ext_seq, &new_seq);
		if (vrc != ZMESH_OK)
			return vrc;
		ag->last_ext_seq = new_seq;
		note_controller_alive(ag, src_mac, zmesh_mono_ms());
	} else if (!ag->controller_pinned ||
		   memcmp(src_mac, ag->controller_mac, 6U) != 0) {
		/* Without a controller nobody may change the Wi-Fi of this unit */
		return ZMESH_ERR_AUTH;
	}

	/* OS v1.1 LED_CTRL (0x0E) / NODE_REBOOT (0x0F) / FW_UPGRADE (0x10) */
	{
		int hrc = handle_node_cmd(ag, src_mac, hdr, tlvs,
					  reply_buf, reply_cap, reply_len);
		if (hrc == -2)
			return ZMESH_ERR_INVAL;
		if (hrc < 0)
			return ZMESH_ERR_AUTH;
		if (hrc > 0)
			return ZMESH_OK;
	}

	/* QWRT-037: Parse optional co-bundled EXT_2PC_CTRL before EXT_INTENT_DELTA */
	p_2pc = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_2PC_CTRL, NULL, &tpc_len);
	if (p_2pc && zmesh_ext_parse_2pc(p_2pc, tpc_len, &tpc) == ZMESH_OK)
		has_2pc = true;

	p_int = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_INTENT_DELTA, NULL, &int_len);
	if (p_int) {
		zmesh_err_t irc = handle_ext_intent_delta(ag, hdr, tlvs, p_int, int_len,
							  has_2pc, has_2pc ? &tpc : NULL,
							  reply_buf, reply_cap, reply_len);
		if (irc == ZMESH_OK)
			return ZMESH_OK;
	}

	if (has_2pc && (tpc.phase == ZMESH_2PC_ROLLBACK || tpc.phase == ZMESH_2PC_COMMIT)) {
		log_buf[0] = '\0';
		if (tpc.phase == ZMESH_2PC_ROLLBACK)
			(void)zmesh_agent_rollback(ag, tpc.tx_id, log_buf, sizeof(log_buf));
		else
			(void)zmesh_agent_confirm_2pc(ag, tpc.tx_id, log_buf, sizeof(log_buf));
		return ZMESH_OK;
	}

	p_roam = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_ROAM_STEER, NULL, &roam_len);
	if (p_roam && zmesh_ext_parse_roam(p_roam, roam_len, &roam) == ZMESH_OK) {
		log_buf[0] = '\0';
		(void)zmesh_agent_dispatch_btm(ag, &roam, log_buf, sizeof(log_buf));
		return ZMESH_OK;
	}

	{
		const uint8_t *p_fl;
		size_t fl_len = 0U;
		struct zmesh_ext_roam_flush_msg fl;

		p_fl = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_ROAM_FLUSH, NULL, &fl_len);
		if (p_fl && zmesh_ext_parse_roam_flush(p_fl, fl_len, &fl) == ZMESH_OK) {
			bool self_is_new_owner = (!zmesh_mac_is_zero(fl.new_owner_al) &&
						  memcmp(fl.new_owner_al, ag->al_mac, 6U) == 0);
			size_t ri, si = 0U;

			if (ag->radio_count == 0U)
				(void)zmesh_agent_refresh_telemetry(ag);

			if (ag->radio_count > 0U) {
				for (ri = 0U; ri < ag->radio_count && ri < ZMESH_MAX_RADIOS; ++ri) {
					const struct zmesh_radio_ir *rd = &ag->radios[ri];
					if (!rd->ifname[0])
						continue;
					if (!zmesh_mac_is_zero(fl.new_bssid) &&
					    !zmesh_mac_is_zero(rd->bssid) &&
					    memcmp(rd->bssid, fl.new_bssid, 6U) == 0)
						continue;
					if (self_is_new_owner && zmesh_mac_is_zero(fl.new_bssid))
						continue;
					log_buf[0] = '\0';
					(void)zmesh_agent_flush_sta(ag, fl.sta_mac, rd->ifname,
								    log_buf, sizeof(log_buf));
				}
			} else if (!self_is_new_owner) {
				log_buf[0] = '\0';
				(void)zmesh_agent_flush_sta(ag, fl.sta_mac, NULL,
							    log_buf, sizeof(log_buf));
			}

			/* Purge stale local STA cache entry unless still on new_bssid here */
			while (si < ag->sta_count) {
				if (memcmp(ag->stas[si].mac, fl.sta_mac, 6U) == 0 &&
				    (!self_is_new_owner ||
				     (!zmesh_mac_is_zero(fl.new_bssid) &&
				      memcmp(ag->stas[si].bssid, fl.new_bssid, 6U) != 0))) {
					if (si + 1U < ag->sta_count) {
						memmove(&ag->stas[si], &ag->stas[si + 1U],
							(ag->sta_count - si - 1U) *
							sizeof(ag->stas[0]));
					}
					ag->sta_count--;
				} else {
					si++;
				}
			}
			if (log_buf[0])
				(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
			return ZMESH_OK;
		}
	}

	{
		const uint8_t *p_nr;
		size_t nr_len = 0U, nr_cnt = 0U;

		p_nr = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_NEIGHBOR_LIST, NULL, &nr_len);
		if (p_nr && zmesh_ext_parse_neighbor_list(p_nr, nr_len, ag->rx_nr_entries,
							  ZMESH_MAX_NR_ENTRIES,
							  &nr_cnt) == ZMESH_OK) {
			ag->rx_nr_count = nr_cnt;
			log_buf[0] = '\0';
			(void)zmesh_agent_sync_neighbors(ag, ag->rx_nr_entries, nr_cnt,
							 log_buf, sizeof(log_buf));
			return ZMESH_OK;
		}
	}

	{
		const uint8_t *p_ft;
		size_t ft_len = 0U;
		struct zmesh_ext_ft_config_msg ftc;

		p_ft = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_FT_CONFIG, NULL, &ft_len);
		if (p_ft && zmesh_ext_parse_ft_config(p_ft, ft_len, &ftc) == ZMESH_OK) {
			bool changed = (ag->current_intent.roam_11r != ftc.enable) ||
				       (ag->current_intent.mdid != ftc.mdid);
			bool has_per_band = false;
			size_t b;

			for (b = 0U; b < 3U; ++b) {
				if (!ag->band_intent_valid[b])
					continue;
				has_per_band = true;
				if (ag->band_intents[b].roam_11r != ftc.enable ||
				    ag->band_intents[b].mdid != ftc.mdid)
					changed = true;
			}
			confirm_pending(ag);
			ag->current_intent.roam_11r = ftc.enable;
			ag->current_intent.mdid     = ftc.mdid;
			for (b = 0U; b < 3U; ++b) {
				if (ag->band_intent_valid[b]) {
					ag->band_intents[b].roam_11r = ftc.enable;
					ag->band_intents[b].mdid     = ftc.mdid;
				}
			}
			if (changed && ag->configured && ag->current_intent.ssid[0]) {
				/* The names and keys applied here are the ones we had */
				bool was_new = ag->controller_new, was_due = ag->config_due;

				if (has_per_band) {
					for (b = 0U; b < 3U; ++b) {
						char cbuf[64] = "";
						if (!ag->band_intent_valid[b] ||
						    !ag->band_intents[b].ssid[0])
							continue;
						ag->band_intents[b].tx_id = ++ag->current_intent.tx_id;
						log_buf[0] = '\0';
						if (zmesh_agent_apply_intent(ag, &ag->band_intents[b],
									     log_buf, sizeof(log_buf)) == ZMESH_OK) {
							(void)zmesh_agent_confirm_2pc(ag, ag->band_intents[b].tx_id,
										      cbuf, sizeof(cbuf));
						}
					}
				} else {
					char cbuf[64] = "";
					ag->current_intent.tx_id++;
					log_buf[0] = '\0';
					if (zmesh_agent_apply_intent(ag, &ag->current_intent,
								     log_buf, sizeof(log_buf)) == ZMESH_OK) {
						/* Immediately disarm 2PC deadman on standalone FT toggle */
						(void)zmesh_agent_confirm_2pc(ag, ag->current_intent.tx_id,
									      cbuf, sizeof(cbuf));
					}
				}
				ag->controller_new = was_new;
				ag->config_due     = was_due;
			}
			return ZMESH_OK;
		}
	}

	/* OS v1.1 SubType 0x0C (direct RADIO_CFG) & 0x12/0x13 (802.11k BEACON_REQ/REP) */
	{
		const uint8_t *p_rcfg;
		size_t rcfg_len = 0U;
		struct zmesh_ext_radio_cfg_msg rcfg;

		p_rcfg = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_RADIO_CFG, NULL, &rcfg_len);
		if (p_rcfg && zmesh_ext_parse_radio_cfg(p_rcfg, rcfg_len, &rcfg) == ZMESH_OK) {
			log_buf[0] = '\0';
			(void)zmesh_agent_apply_ext_radio_cfg(ag, &rcfg, log_buf, sizeof(log_buf));
			return ZMESH_OK;
		}
	}
	{
		const uint8_t *p_bq;
		size_t bq_len = 0U;
		struct zmesh_beacon_req_ir breq;

		p_bq = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_BEACON_REQ, NULL, &bq_len);
		if (p_bq && zmesh_ext_parse_beacon_req(p_bq, bq_len, &breq) == ZMESH_OK) {
			const struct zmesh_agent_backend_ops *bops = active_ops(ag);
			struct zmesh_beacon_rep_ir brep;
			memset(&brep, 0, sizeof(brep));
			if (bops && bops->req_beacon) {
				log_buf[0] = '\0';
				(void)bops->req_beacon(&breq, &brep, log_buf, sizeof(log_buf));
				if (log_buf[0])
					(void)snprintf(ag->last_log, sizeof(ag->last_log),
						       "%s", log_buf);
			}
			if (brep.count > 0U && reply_buf && reply_cap >= 128U && reply_len) {
				struct zmesh_cmdu_writer rw;
				zmesh_cmdu_init(&rw, reply_buf, reply_cap,
						ZMESH_CMDU_VENDOR_SPECIFIC,
						hdr->mid, ZMESH_1905_FLAG_LAST_FRAG);
				if (zmesh_ext_put_beacon_rep(&rw, &brep, 0U) == ZMESH_OK &&
				    zmesh_cmdu_finish(&rw, reply_len) == ZMESH_OK)
					ag->tx_frames++;
			}
			return ZMESH_OK;
		}
	}

	/* v3.1 M0/M3: Handle ZMesh-Ext SubTypes 0x19..0x1F and AC SubTypes 0x14..0x16 */
	{
		const struct zmesh_agent_backend_ops *ops = active_ops(ag);
		const uint8_t *p;
		size_t plen = 0U;
		bool handled = false;
		uint32_t ack_tx = has_2pc ? tpc.tx_id : 0U;
		zmesh_err_t xrc = ZMESH_ERR_UNSUPPORTED;

		p = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_RADIO_CTRL, NULL, &plen);
		if (p) {
			struct zmesh_ext_radio_ctrl_msg rcm;
			if (zmesh_ext_parse_radio_ctrl(p, plen, &rcm) == ZMESH_OK) {
				ack_tx = rcm.tx_id;
				log_buf[0] = '\0';
				xrc = zmesh_agent_apply_radio_cfg(ag, rcm.band, rcm.channel,
								  rcm.txpower_dbm, rcm.htmode,
								  rcm.disabled, log_buf,
								  sizeof(log_buf));
				handled = true;
			}
		}
		p = !handled ? zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_BSTA_CFG, NULL, &plen) : NULL;
		if (p) {
			struct zmesh_ext_bsta_cfg_msg bcm;
			if (zmesh_ext_parse_bsta_cfg(p, plen, &bcm) == ZMESH_OK) {
				ack_tx = bcm.tx_id;
				log_buf[0] = '\0';
				if (bcm.ssid[0])
					xrc = zmesh_agent_setup_bsta(ag, bcm.band, bcm.ssid,
								     bcm.passphrase, bcm.akm_mask,
								     bcm.target_bssid, bcm.channel,
								     log_buf, sizeof(log_buf));
				else
					xrc = zmesh_agent_set_bsta_enabled(ag, bcm.enable,
									   log_buf, sizeof(log_buf));
				handled = true;
			}
		}
		p = !handled ? zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_LED_CTRL_V2, NULL, &plen) : NULL;
		if (p) {
			struct zmesh_ext_led_ctrl_msg lcm;
			if (zmesh_ext_parse_led_ctrl_v2(p, plen, &lcm) == ZMESH_OK) {
				log_buf[0] = '\0';
				xrc = zmesh_agent_set_led(ag, lcm.mode, lcm.duration_sec,
							  log_buf, sizeof(log_buf));
				handled = true;
			}
		}
		p = !handled ? zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_NODE_CTRL, NULL, &plen) : NULL;
		if (p) {
			struct zmesh_ext_node_ctrl_msg ncm;
			if (zmesh_ext_parse_node_ctrl(p, plen, &ncm) == ZMESH_OK) {
				ack_tx = ncm.tx_id;
				log_buf[0] = '\0';
				if (ncm.cmd == ZMESH_NODE_CMD_ADOPT_WAN)
					xrc = zmesh_agent_adopt_wan_bridge(ag, ncm.arg1,
									   ncm.deadman_sec,
									   log_buf, sizeof(log_buf));
				else
					xrc = zmesh_agent_exec_node_ctrl(ag, ncm.cmd, ncm.arg1,
									 ncm.arg2, log_buf,
									 sizeof(log_buf));
				handled = true;
			}
		}
		p = !handled ? zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_AC_VAP_PLAN, NULL, &plen) : NULL;
		if (p) {
			static struct zmesh_ext_ac_vap_plan_msg g_rx_vap_plan;
			if (zmesh_ext_parse_ac_vap_plan(p, plen, &g_rx_vap_plan) == ZMESH_OK) {
				ack_tx = g_rx_vap_plan.tx_id;
				log_buf[0] = '\0';
				xrc = (ops && ops->apply_ac_vap_plan) ?
				      ops->apply_ac_vap_plan(&g_rx_vap_plan, log_buf, sizeof(log_buf)) :
				      ZMESH_ERR_UNSUPPORTED;
				zmesh_wipe_secret(&g_rx_vap_plan, sizeof(g_rx_vap_plan));
				handled = true;
			}
		}
		p = !handled ? zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_AC_PORT_VLAN, NULL, &plen) : NULL;
		if (p) {
			static struct zmesh_ext_ac_port_vlan_msg g_rx_port_vlan;
			if (zmesh_ext_parse_ac_port_vlan(p, plen, &g_rx_port_vlan) == ZMESH_OK) {
				ack_tx = g_rx_port_vlan.tx_id;
				log_buf[0] = '\0';
				xrc = (ops && ops->apply_ac_port_vlan) ?
				      ops->apply_ac_port_vlan(src_mac, &g_rx_port_vlan,
							      log_buf, sizeof(log_buf)) :
				      ZMESH_ERR_UNSUPPORTED;
				handled = true;
			}
		}
		p = !handled ? zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_AC_QOS_LIMIT, NULL, &plen) : NULL;
		if (p) {
			struct zmesh_ext_ac_qos_limit_msg qm;
			if (zmesh_ext_parse_ac_qos_limit(p, plen, &qm) == ZMESH_OK) {
				ack_tx = qm.tx_id;
				log_buf[0] = '\0';
				xrc = (ops && ops->apply_ac_qos_limit) ?
				      ops->apply_ac_qos_limit(&qm, log_buf, sizeof(log_buf)) :
				      ZMESH_ERR_UNSUPPORTED;
				handled = true;
			}
		}
		if (handled) {
			if (has_2pc && tpc.phase == ZMESH_2PC_PREPARE && xrc == ZMESH_OK) {
				confirm_pending(ag);
				ag->pending_2pc_armed    = true;
				ag->pending_tx_id        = ack_tx;
				ag->pending_deadline_sec = tpc.deadline_sec ? tpc.deadline_sec : 60U;
				ag->pending_armed_ms     = zmesh_mono_ms();
			}
			if ((has_2pc || ack_tx != 0U) && reply_buf && reply_cap >= 64U) {
				struct zmesh_cmdu_writer w;
				struct zmesh_ext_2pc_msg ack;
				memset(&ack, 0, sizeof(ack));
				ack.tx_id        = ack_tx;
				ack.phase        = (xrc == ZMESH_OK) ? ZMESH_2PC_ACK : ZMESH_2PC_NACK;
				ack.err_code     = (xrc == ZMESH_OK) ? 0U : 1U;
				ack.deadline_sec = ag->pending_deadline_sec;
				zmesh_cmdu_init(&w, reply_buf, reply_cap, ZMESH_CMDU_VENDOR_SPECIFIC,
						hdr->mid, ZMESH_1905_FLAG_LAST_FRAG);
				(void)zmesh_ext_put_2pc(&w, &ack, 0U);
				if (zmesh_cmdu_finish(&w, reply_len) == ZMESH_OK)
					ag->tx_frames++;
			}
		}
	}

	return ZMESH_OK;
}

static void handle_assoc_ctrl_tlv(struct zmesh_agent_ctx *ag,
				  const struct zmesh_tlv_span *tlv)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	char ifname[16] = "";
	uint8_t ctrl;
	uint16_t valid_sec;
	uint8_t nsta, k;
	size_t pos = 10U, i;
	uint64_t now_ms;

	if (!ag || !tlv || tlv->len < 16U)
		return;
	if (ag->radio_count == 0U)
		(void)zmesh_agent_refresh_telemetry(ag);

	for (i = 0U; i < ag->radio_count; ++i) {
		if (memcmp(ag->radios[i].bssid, tlv->val, 6U) == 0 ||
		    memcmp(ag->radios[i].ruid, tlv->val, 6U) == 0) {
			(void)snprintf(ifname, sizeof(ifname), "%s", ag->radios[i].ifname);
			break;
		}
	}
	ctrl = tlv->val[6]; /* 0x00=Block, 0x01=Unblock, 0x02=TimedBlock */
	valid_sec = (uint16_t)(((uint16_t)tlv->val[7] << 8) | tlv->val[8]);
	if (valid_sec == 0U || valid_sec > 30U)
		valid_sec = 30U;
	nsta = tlv->val[9];
	now_ms = zmesh_mono_ms();

	for (k = 0U; k < nsta && pos + 6U <= tlv->len; ++k, pos += 6U) {
		const uint8_t *smac = tlv->val + pos;
		bool block = (ctrl != 0x01U);

		if (ops && ops->assoc_ctrl)
			(void)ops->assoc_ctrl(smac, ifname, block, NULL, 0U);
		for (i = 0U; i < ZMESH_AGENT_MAX_ACL_BLOCKS; ++i) {
			struct zmesh_acl_block_slot *s = &ag->acl_blocks[i];
			if (s->active && memcmp(s->sta_mac, smac, 6U) == 0) {
				if (!block) {
					s->active = false;
				} else {
					s->expire_ms = now_ms + ((uint64_t)valid_sec * 1000ULL);
				}
				break;
			}
		}
		if (block) {
			for (i = 0U; i < ZMESH_AGENT_MAX_ACL_BLOCKS; ++i) {
				if (!ag->acl_blocks[i].active) {
					ag->acl_blocks[i].active = true;
					memcpy(ag->acl_blocks[i].sta_mac, smac, 6U);
					(void)snprintf(ag->acl_blocks[i].ifname,
						       sizeof(ag->acl_blocks[i].ifname),
						       "%s", ifname);
					ag->acl_blocks[i].expire_ms =
						now_ms + ((uint64_t)valid_sec * 1000ULL);
					break;
				}
			}
		}
	}
}

zmesh_err_t zmesh_agent_handle_cmdu(struct zmesh_agent_ctx *ag,
				    const uint8_t src_mac[6],
				    const uint8_t *cmdu, size_t cmdu_len,
				    uint8_t *reply_buf, size_t reply_cap,
				    size_t *reply_len)
{
	struct zmesh_cmdu_hdr hdr;
	struct zmesh_tlv_index *tlvs;
	struct zmesh_ext_caps_msg ext;
	uint64_t now_ms;
	bool pin_was_stale;
	zmesh_err_t rc;

	if (reply_len)
		*reply_len = 0U;
	if (!ag || !src_mac || !cmdu || cmdu_len < ZMESH_1905_HDR_LEN)
		return ZMESH_ERR_INVAL;
	tlvs = &ag->rx_tlvs;

	rc = zmesh_cmdu_parse(cmdu, cmdu_len, &hdr, tlvs);
	if (rc != ZMESH_OK)
		return rc;

	now_ms = zmesh_mono_ms();
	ag->rx_frames++;
	pin_was_stale = ag->controller_pin_stale;
	/* With a pairing key, vendor frames count only once their HMAC is verified */
	if (hdr.msg_type != ZMESH_CMDU_VENDOR_SPECIFIC || ag->ext_psk_len == 0U)
		note_controller_alive(ag, src_mac, now_ms);
	check_peer_ext_upgrade(ag, src_mac, tlvs);

	/*
	 * FG-MIR-039: Post-apply controller liveness survivorship auto-commits 2PC
	 * when paired with stock commercial EasyMesh / prplMesh controllers!
	 */
	if (ag->pending_2pc_armed && ag->controller_pinned &&
	    memcmp(src_mac, ag->controller_mac, 6U) == 0 &&
	    hdr.msg_type != ZMESH_CMDU_VENDOR_SPECIFIC &&
	    now_ms >= ag->pending_armed_ms + 3000ULL) {
		char cbuf[96];
		(void)zmesh_agent_confirm_2pc(ag, ag->pending_tx_id, cbuf, sizeof(cbuf));
	}

	if (hdr.msg_type == ZMESH_CMDU_TOPO_QUERY) {
		struct zmesh_ext_telemetry_msg tel;
		bool send_tel;

		if (!reply_buf || reply_cap == 0U)
			return ZMESH_OK;
		if (reply_cap > ZMESH_1905_MTU)
			reply_cap = ZMESH_1905_MTU;
		(void)zmesh_agent_refresh_telemetry(ag);
		fill_local_ext_caps(ag, &ext);
		fill_local_telemetry(ag, &tel);
		send_tel = (ag->proto_mode == ZMESH_PROTO_MODE_ZMESH_EXT);
		rc = zmesh_1905_build_topo_resp_full(reply_buf, reply_cap, reply_len,
						     hdr.mid, ag->al_mac,
						     ZMESH_MAP_SVC_AGENT,
						     ag->dev_name, ag->vendor, ag->model,
						     ag->radios, ag->radio_count,
						     ag->stas, ag->sta_count,
						     &ext, send_tel ? &tel : NULL);
		if (rc == ZMESH_OK && (ag->port_count > 0U || ag->gpon_sn[0] != '\0') && reply_len)
			(void)zmesh_1905_append_port_state(reply_buf, reply_cap, reply_len,
							   ag->ports, ag->port_count, ag->gpon_sn);
		if (rc == ZMESH_OK && send_tel && reply_len && *reply_len >= 11U) {
			const struct zmesh_agent_backend_ops *ops = active_ops(ag);
			struct zmesh_ext_node_telem_msg nt;
			if (ops && ops->collect_node_telem &&
			    ops->collect_node_telem(&nt) == ZMESH_OK) {
				struct zmesh_cmdu_writer tw;
				size_t cur = *reply_len;
				if (reply_buf[cur - 3U] == 0U && reply_buf[cur - 2U] == 0U &&
				    reply_buf[cur - 1U] == 0U)
					cur -= 3U;
				tw.buf = reply_buf;
				tw.cap = reply_cap;
				tw.len = cur;
				tw.overflow = false;
				if (zmesh_ext_put_node_telem(&tw, &nt, 0U) == ZMESH_OK)
					(void)zmesh_cmdu_finish(&tw, reply_len);
			}
		}
		if (rc == ZMESH_OK)
			ag->tx_frames++;
		return rc;
	}

	if (hdr.msg_type == ZMESH_CMDU_AP_AUTOCFG_RESP) {
		if (pin_blocks(ag, src_mac))
			return ZMESH_ERR_AUTH;
		if (pin_was_stale)
			ag->controller_ext_caps = 0U;
		pin_controller(ag, src_mac, now_ms);
		check_peer_ext_upgrade(ag, src_mac, tlvs);
#ifndef ZMESH_NO_WSC
		/* QWRT-038: 5s inflight guard prevents dual-band 0x0008 overwriting active DH keypair */
		if (ag->wsc.active && now_ms < ag->wsc_inflight_until_ms)
			return ZMESH_OK;
		if (reply_buf && reply_cap >= 512U) {
			const uint8_t *ruid = (ag->radio_count > 0U &&
					       !zmesh_mac_is_zero(ag->radios[0].ruid)) ?
					      ag->radios[0].ruid : ag->al_mac;
			fill_local_ext_caps(ag, &ext);
			zmesh_wsc_set_device_info(ag->vendor, ag->model, ag->gpon_sn);
			rc = zmesh_wsc_build_m1_cmdu(&ag->wsc, ag->al_mac, ruid,
						     ag->radio_count ? &ag->radios[0] : NULL,
						     ++ag->mid_seq, &ext,
						     reply_buf, reply_cap, reply_len);
			if (rc == ZMESH_OK) {
				ag->wsc_inflight_until_ms = now_ms + 5000ULL;
				ag->tx_frames++;
			}
			return rc;
		}
#endif
		return ZMESH_OK;
	}

	/* QWRT-032: Handle 0x000A AP-Autoconfig Renew from Controller */
	if (hdr.msg_type == ZMESH_CMDU_AP_AUTOCFG_RENEW) {
		const struct zmesh_tlv_span *fb =
			zmesh_tlv_find(tlvs, ZMESH_TLV_SUPPORTED_FREQ_BAND);
		uint8_t band = (fb && fb->len >= 1U) ? fb->val[0] : ZMESH_1905_BAND_5G;

		/* Reject spoofed Renew from non-controller peers once pinned */
		if (pin_blocks(ag, src_mac))
			return ZMESH_ERR_AUTH;

		set_config_due(ag, now_ms);

		/* Debounce back-to-back Renews so in-flight WSC DH keypair is not overwritten */
		if (ag->controller_pinned &&
		    memcmp(ag->controller_mac, src_mac, 6U) == 0 &&
		    ag->wsc_inflight_until_ms > now_ms)
			return ZMESH_OK;

		pin_controller(ag, src_mac, now_ms);
		check_peer_ext_upgrade(ag, src_mac, tlvs);
		ag->wsc_inflight_until_ms = 0ULL;
#ifndef ZMESH_NO_WSC
		if (reply_buf && reply_cap >= 512U) {
			const uint8_t *ruid = (ag->radio_count > 0U &&
					       !zmesh_mac_is_zero(ag->radios[0].ruid)) ?
					      ag->radios[0].ruid : ag->al_mac;
			fill_local_ext_caps(ag, &ext);
			zmesh_wsc_set_device_info(ag->vendor, ag->model, ag->gpon_sn);
			rc = zmesh_wsc_build_m1_cmdu(&ag->wsc, ag->al_mac, ruid,
						     ag->radio_count ? &ag->radios[0] : NULL,
						     ++ag->mid_seq, &ext,
						     reply_buf, reply_cap, reply_len);
			if (rc == ZMESH_OK) {
				ag->wsc_inflight_until_ms = now_ms + 5000ULL;
				ag->tx_frames++;
			}
			return rc;
		}
#endif
		if (reply_buf && reply_cap >= 128U)
			return zmesh_agent_build_autocfg_search(ag, band, reply_buf,
								reply_cap, reply_len);
		return ZMESH_OK;
	}

#ifndef ZMESH_NO_WSC
	if (hdr.msg_type == ZMESH_CMDU_AP_AUTOCFG_WSC) {
		const struct zmesh_agent_backend_ops *ops = active_ops(ag);
		struct zmesh_intent_ir intent;
		char log_buf[128];
		size_t ti, applied = 0U, found = 0U;
		zmesh_err_t last_err = ZMESH_ERR_PARSE;
		bool was_due = ag->config_due, retry = false;

		memset(&ag->wsc.rcfg, 0, sizeof(ag->wsc.rcfg));
		memset(&ag->wsc.acl, 0, sizeof(ag->wsc.acl));
		for (ti = 0U; ti < tlvs->count; ++ti) {
			if (tlvs->items[ti].type != ZMESH_TLV_WSC)
				continue;
			found++;
			rc = zmesh_wsc_parse_m2_tlv(&ag->wsc,
						    tlvs->items[ti].val,
						    tlvs->items[ti].len,
						    &intent);
			if (rc == ZMESH_ERR_UNSUPPORTED)
				continue; /* Skip Multi-AP teardown / backhaul-only BSS */
			if (rc != ZMESH_OK) {
				last_err = rc;
				continue;
			}
			if (applied == 0U) {
				/* An authenticated M2 proves that the controller is still reached */
				confirm_pending(ag);
				if (!ag->configured && ops && ops->radio_cfg && ops->confirm_2pc)
					(void)ops->confirm_2pc(0U, NULL, 0U); /* also from before a restart */
			}
			m2_roam_policy(ag, ops, &intent);
			intent.radio_cfg = ag->wsc.rcfg;
			intent.acl = ag->wsc.acl;
			intent.tx_id = (uint32_t)(++ag->wsc_completed);
			record_applied_intent(ag, &intent);
			ag->wsc_inflight_until_ms = 0ULL;
			ag->pending_2pc_armed = true;
			ag->pending_tx_id = intent.tx_id;
			ag->pending_deadline_sec = 45U;
			ag->pending_armed_ms = now_ms;
			rc = zmesh_agent_apply_intent(ag, &intent, log_buf, sizeof(log_buf));
			if (rc == ZMESH_OK) {
				/* WSC M2 has no 2PC_COMMIT phase from controller; disarm deadman immediately */
				char cbuf[64] = "";
				(void)zmesh_agent_confirm_2pc(ag, intent.tx_id, cbuf, sizeof(cbuf));
				ag->pending_2pc_armed = false;
			} else {
				ag->pending_2pc_armed = false;
				/* No radio for it or not a valid config: the next M2 is no better */
				if (rc != ZMESH_ERR_NOENT && rc != ZMESH_ERR_INVAL &&
				    rc != ZMESH_ERR_UNSUPPORTED)
					retry = true;
			}
			applied++;
		}
		if (applied > 0U && ag->backhaul_capable) {
			/* Every M2 carries them, unless there is nothing to use */
			ag->backhaul     = ag->wsc.bh;
			ag->backhaul_new = true;
		}
		/* One band done does not make up for another one that failed */
		if (retry) {
			if (!was_due)
				ag->config_due_ms = now_ms;
			ag->config_due = true;
		}
		if (found == 0U)
			return ZMESH_ERR_PARSE;
		if (applied == 0U)
			return last_err;
		zmesh_wsc_session_clear(&ag->wsc);
		return ZMESH_OK;
	}
#endif

	if (hdr.msg_type == ZMESH_CMDU_AP_CAP_QUERY) {
		if (!reply_buf || reply_cap == 0U)
			return ZMESH_OK;
		(void)zmesh_agent_refresh_telemetry(ag);
		rc = zmesh_1905_build_ap_cap_report(reply_buf, reply_cap, reply_len,
						    hdr.mid, ag->radios, ag->radio_count);
		if (rc == ZMESH_OK)
			ag->tx_frames++;
		return rc;
	}

	if (hdr.msg_type == ZMESH_CMDU_CHAN_SEL_REQ) {
		if (!reply_buf || reply_cap == 0U)
			return ZMESH_OK;
		(void)zmesh_agent_refresh_telemetry(ag);
		rc = zmesh_1905_build_chan_sel_resp(reply_buf, reply_cap, reply_len,
						    hdr.mid, ag->radios, ag->radio_count);
		if (rc == ZMESH_OK)
			ag->tx_frames++;
		return rc;
	}

	if (hdr.msg_type == ZMESH_CMDU_AP_METRICS_QUERY) {
		if (!reply_buf || reply_cap == 0U)
			return ZMESH_OK;
		(void)zmesh_agent_refresh_telemetry(ag);
		{
			uint8_t extra_sta_caps = 0U;

			if (src_mac && ag->controller_pinned &&
			    memcmp(src_mac, ag->controller_mac, 6U) == 0) {
				if ((ag->controller_ext_caps & ZMESH_EXT_CAP_STA_FT) != 0U)
					extra_sta_caps |= ZMESH_STA_FT;
				if ((ag->controller_ext_caps & ZMESH_EXT_CAP_STA_BTM_KNOWN) != 0U)
					extra_sta_caps |= ZMESH_STA_BTM_KNOWN;
			}
			rc = zmesh_1905_build_ap_metrics_resp_ex(
				reply_buf, reply_cap, reply_len, hdr.mid,
				ag->radios, ag->radio_count,
				ag->stas, ag->sta_count, extra_sta_caps);
		}
		if (rc == ZMESH_OK)
			ag->tx_frames++;
		return rc;
	}

	if (hdr.msg_type == ZMESH_CMDU_ASSOC_STA_METRICS_Q) {
		/*
		 * Per-STA link metric query (0x800D): answer with 0x800E
		 * carrying one 0x96 TLV per matched STA (same 26-byte layout
		 * as zmesh_1905_build_ap_metrics_resp). TLV 0x95 selects a
		 * single STA; an absent or zero MAC answers for all STAs.
		 */
		const struct zmesh_tlv_span *qm = zmesh_tlv_find(tlvs,
								 ZMESH_TLV_STA_MAC_ADDR);
		const uint8_t *filter = (qm && qm->len >= 6U) ? qm->val : NULL;

		if (!reply_buf || reply_cap == 0U)
			return ZMESH_OK;
		(void)zmesh_agent_refresh_telemetry(ag);
		{
			uint8_t extra_sta_caps = 0U;

			if (src_mac && ag->controller_pinned &&
			    memcmp(src_mac, ag->controller_mac, 6U) == 0) {
				if ((ag->controller_ext_caps & ZMESH_EXT_CAP_STA_FT) != 0U)
					extra_sta_caps |= ZMESH_STA_FT;
				if ((ag->controller_ext_caps & ZMESH_EXT_CAP_STA_BTM_KNOWN) != 0U)
					extra_sta_caps |= ZMESH_STA_BTM_KNOWN;
			}
			rc = zmesh_1905_build_sta_metrics_resp_ex(
				reply_buf, reply_cap, reply_len, hdr.mid,
				ag->stas, ag->sta_count, filter, extra_sta_caps);
		}
		if (rc == ZMESH_OK)
			ag->tx_frames++;
		return rc;
	}

	if (hdr.msg_type == ZMESH_CMDU_CLIENT_STEER_REQ) {
		const struct zmesh_tlv_span *st = zmesh_tlv_find(tlvs, ZMESH_TLV_STEERING_REQ);
		struct zmesh_roam_req_ir roam;
		const uint8_t *p_roam;
		size_t roam_len = 0U;
		char log_buf[128];

		if (!ag->controller_pinned ||
		    memcmp(ag->controller_mac, src_mac, 6U) != 0)
			return ZMESH_ERR_AUTH;

		/* zmeshd adds its candidate list; 0x9B has one target and no details */
		p_roam = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_ROAM_STEER, NULL, &roam_len);
		if (p_roam && zmesh_ext_parse_roam(p_roam, roam_len, &roam) == ZMESH_OK &&
		    !zmesh_mac_is_zero(roam.sta_mac)) {
			(void)zmesh_agent_dispatch_btm(ag, &roam, log_buf, sizeof(log_buf));
		} else if (st && st->len >= 27U) {
			memset(&roam, 0, sizeof(roam));
			memcpy(roam.src_bssid, st->val, 6U);
			roam.steer_flags = ((st->val[6] & 0x40U) != 0U) ?
					   ZMESH_STEER_F_HARD : ZMESH_STEER_F_SOFT;
			roam.disassoc_timer = (uint16_t)(((uint16_t)st->val[9] << 8) | st->val[10]);
			memcpy(roam.sta_mac, st->val + 12, 6U);
			memcpy(roam.dst_bssid, st->val + 19, 6U);
			roam.dst_channel = st->val[26];
			(void)zmesh_agent_dispatch_btm(ag, &roam, log_buf, sizeof(log_buf));
		}
		if (reply_buf && reply_cap >= 32U) {
			if (zmesh_1905_build_ack(reply_buf, reply_cap, reply_len, hdr.mid) == ZMESH_OK)
				ag->tx_frames++;
		}
		return ZMESH_OK;
	}

	if (hdr.msg_type == ZMESH_CMDU_CLIENT_ASSOC_CTRL) {
		const struct zmesh_tlv_span *ac =
			zmesh_tlv_find(tlvs, ZMESH_TLV_CLIENT_ASSOC_CTRL);
		if (!ag->controller_pinned ||
		    memcmp(ag->controller_mac, src_mac, 6U) != 0)
			return ZMESH_ERR_AUTH;
		if (ac)
			handle_assoc_ctrl_tlv(ag, ac);
		if (reply_buf && reply_cap >= 32U) {
			if (zmesh_1905_build_ack(reply_buf, reply_cap, reply_len, hdr.mid) == ZMESH_OK)
				ag->tx_frames++;
		}
		return ZMESH_OK;
	}

	if (hdr.msg_type == ZMESH_CMDU_VENDOR_SPECIFIC) {
		return handle_ext_vendor_cmd(ag, src_mac, cmdu, cmdu_len, &hdr, tlvs,
					     reply_buf, reply_cap, reply_len);
	}

	return ZMESH_OK;
}

size_t zmesh_agent_list_backends_json(const struct zmesh_agent_ctx *ag,
				      char *out, size_t out_sz)
{
	size_t pos = 0U, i;
	int n;

	if (!ag || !out || out_sz == 0U)
		return 0U;
	n = snprintf(out, out_sz,
		     "{\"version\":\"%s\",\"static_only\":true,\"wsc_enabled\":%s,"
		     "\"proto_mode\":\"%s\",\"ext_caps\":\"0x%08x\","
		     "\"active_backend\":\"%s\",\"backends\":[",
		     ZMESH_VERSION_STR,
#ifdef ZMESH_NO_WSC
		     "false",
#else
		     "true",
#endif
		     (ag->proto_mode == ZMESH_PROTO_MODE_ZMESH_EXT) ? "zmesh_ext" : "easymesh_std",
		     (unsigned)zmesh_agent_local_ext_caps(ag),
		     ag->active_backend);
	if (n < 0 || (size_t)n >= out_sz)
		return 0U;
	pos = (size_t)n;

	for (i = 0U; i < ag->backend_count; ++i) {
		char esc[96];
		zmesh_json_escape(esc, sizeof(esc), ag->backends[i]->name);
		n = snprintf(out + pos, out_sz - pos,
			     "%s{\"id\":\"%s\",\"name\":\"%s\"}",
			     (i > 0U) ? "," : "", ag->backends[i]->id, esc);
		if (n < 0 || (size_t)n >= out_sz - pos)
			break;
		pos += (size_t)n;
	}
	if (pos + 3U < out_sz) {
		memcpy(out + pos, "]}", 3U);
		pos += 2U;
	}
	return pos;
}

size_t zmesh_agent_dump_status_json(const struct zmesh_agent_ctx *ag,
				    char *out, size_t out_sz)
{
	const struct zmesh_agent_backend_ops *ops;
	char al_s[18], ctrl_s[18], elog[192], emod[96];
	char erej[64], eup[32] = "", efw[96], ecfw[96], eumsg[128];
	const char *ustage = "idle";
	uint8_t bh_tier = ZMESH_LINK_WIRED;
	size_t pos = 0U, i;
	int n;

	if (!ag || !out || out_sz < 64U)
		return 0U;
	zmesh_format_mac(ag->al_mac, al_s);
	zmesh_format_mac(ag->controller_mac, ctrl_s);
	zmesh_json_escape(elog, sizeof(elog), ag->last_log);
	zmesh_json_escape(emod, sizeof(emod), ag->model);
	zmesh_json_escape(erej, sizeof(erej), ag->last_reject);
	zmesh_json_escape(efw, sizeof(efw), ag->fw_ver);
	zmesh_json_escape(ecfw, sizeof(ecfw), ag->controller_fw);
	zmesh_json_escape(eumsg, sizeof(eumsg), ag->upgrade_msg);
	if (ag->upgrade_stage == 1U) ustage = "downloading";
	else if (ag->upgrade_stage == 2U) ustage = "verifying";
	else if (ag->upgrade_stage == 3U) ustage = "flashing";
	else if (ag->upgrade_stage == 4U) ustage = "error";
	ops = active_ops(ag);
	if (ops && ops->detect_backhaul) {
		char up[16] = "";
		bh_tier = (uint8_t)ops->detect_backhaul(
			ag->controller_pinned ? ag->controller_mac : NULL,
			up, sizeof(up));
		zmesh_json_escape(eup, sizeof(eup), up);
	}

	n = snprintf(out, out_sz,
		     "{\"al_mac\":\"%s\",\"controller_mac\":\"%s\","
		     "\"controller_pinned\":%s,\"configured\":%s,"
		     "\"pairing_required\":%s,\"last_reject\":\"%s\","
		     "\"backhaul\":\"%s\",\"uplink_if\":\"%s\","
		     "\"fw_ver\":\"%s\",\"controller_fw\":\"%s\","
		     "\"upgrade_state\":\"%s\",\"upgrade_error\":\"%s\","
		     "\"upgrade_message\":\"%s\","
		     "\"proto_mode\":\"%s\",\"controller_ext_caps\":%u,\"backend\":\"%s\",\"model\":\"%s\","
		     "\"pending_2pc\":%s,\"pending_tx_id\":%u,"
		     "\"rx_frames\":%llu,\"tx_frames\":%llu,\"wsc_completed\":%llu,"
		     "\"ext_upgrades\":%llu,\"intents_applied\":%llu,"
		     "\"btms_dispatched\":%llu,\"rollbacks_run\":%llu,"
		     "\"commits_run\":%llu,\"last_log\":\"%s\",\"radios\":[",
		     al_s, ctrl_s,
		     ag->controller_pinned ? "true" : "false",
		     ag->configured ? "true" : "false",
		     ag->pairing_required ? "true" : "false", erej,
		     (bh_tier == ZMESH_LINK_WIRED) ? "wired" : "wifi", eup,
		     efw, ecfw, ustage, ag->upgrade_err ? eumsg : "", eumsg,
		     (ag->proto_mode == ZMESH_PROTO_MODE_ZMESH_EXT) ? "zmesh_ext" : "easymesh_std",
		     (unsigned)ag->controller_ext_caps,
		     ag->active_backend, emod,
		     ag->pending_2pc_armed ? "true" : "false",
		     (unsigned)ag->pending_tx_id,
		     (unsigned long long)ag->rx_frames,
		     (unsigned long long)ag->tx_frames,
		     (unsigned long long)ag->wsc_completed,
		     (unsigned long long)ag->ext_upgrades,
		     (unsigned long long)ag->intents_applied,
		     (unsigned long long)ag->btms_dispatched,
		     (unsigned long long)ag->rollbacks_run,
		     (unsigned long long)ag->commits_run, elog);
	if (n < 0 || (size_t)n >= out_sz - 16U)
		return 0U;
	pos = (size_t)n;

	for (i = 0U; i < ag->radio_count; ++i) {
		const struct zmesh_radio_ir *r = &ag->radios[i];
		char ruid_s[18], bssid_s[18], essid[72];

		zmesh_format_mac(r->ruid, ruid_s);
		zmesh_format_mac(r->bssid, bssid_s);
		zmesh_json_escape(essid, sizeof(essid), r->ssid);
		n = snprintf(out + pos, out_sz - pos,
			     "%s{\"phy\":\"%s\",\"ifname\":\"%s\",\"ruid\":\"%s\","
			     "\"bssid\":\"%s\",\"band\":%u,\"subband\":%u,"
			     "\"channel\":%u,\"bw_mhz\":%u,\"nss\":%u,\"ssid\":\"%s\"}",
			     (i > 0U) ? "," : "", r->phy_name, r->ifname,
			     ruid_s, bssid_s, (unsigned)r->band,
			     (unsigned)r->subband_mask, (unsigned)r->channel,
			     (unsigned)r->bw_mhz, (unsigned)r->max_nss, essid);
		if (n < 0 || (size_t)n >= out_sz - pos - 16U)
			break;
		pos += (size_t)n;
	}

	n = snprintf(out + pos, out_sz - pos, "],\"sta_count\":%zu}\n", ag->sta_count);
	if (n > 0 && (size_t)n < out_sz - pos)
		pos += (size_t)n;
	return pos;
}

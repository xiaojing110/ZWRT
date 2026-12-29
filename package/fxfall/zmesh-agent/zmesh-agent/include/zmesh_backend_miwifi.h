/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * zmesh_backend_miwifi.h — Xiaomi Router Stock OS (MiWiFi / XiaoQiang OS)
 *                          Qualcomm QCA + MediaTek mt_wifi Dual-Stack Backend.
 *
 * Strictly POSIX C11, zero external libraries, zero float/double, .su <= 1536 B.
 * Enforces counter-proved rules FG-ZMA-15 .. FG-ZMA-21:
 *  - Authoritative detection via /etc/xiaoqiang_version & /etc/config/xiaoqiang.
 *  - Persistence under /data/zmesh-agent/ (survives RB06/RD03 rootfs check).
 *  - Reversible quiescing of cab_meshd, xqwhc, repacd, topomon, mapd, etc.
 *  - port_service freeze + lanap_mode.sh + miwifi_force_ignore + AL-MAC pin + 2PC.
 *  - Dual wireless driver: QCA AF_UNIX /var/run/hostapd-wifiX/wlY + MTK iwpriv/xqwifi.
 *  - xqled status / off / locate blink orchestration.
 */
#ifndef ZMESH_BACKEND_MIWIFI_H
#define ZMESH_BACKEND_MIWIFI_H

#include "zmesh_agent.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
	ZMESH_MIWIFI_DRV_NONE = 0,
	ZMESH_MIWIFI_DRV_QCA  = 1, /* qcawificfg80211: wifi0..N + wl0..M + hostapd-wifiX */
	ZMESH_MIWIFI_DRV_MTK  = 2  /* mt_wifi kernel SME: ra0/rax0 + apcli0/apclix0 + iwpriv */
} zmesh_miwifi_drv_t;

const struct zmesh_agent_backend_ops *zmesh_agent_backend_miwifi_ops(void);

void zmesh_miwifi_set_work_dir(const char *work_dir);
void zmesh_miwifi_set_options(bool dry_run, uint16_t deadman_sec_override, const char *bridge);
void zmesh_miwifi_set_root_prefix(const char *root_prefix);
void zmesh_miwifi_set_hapd_test_fd(int fd);

zmesh_miwifi_drv_t zmesh_miwifi_detect_driver(void);
bool zmesh_miwifi_hapd_exchange_fd(int fd, const char *cmd, char *reply_out, size_t reply_cap);

#ifdef __cplusplus
}
#endif

#endif /* ZMESH_BACKEND_MIWIFI_H */

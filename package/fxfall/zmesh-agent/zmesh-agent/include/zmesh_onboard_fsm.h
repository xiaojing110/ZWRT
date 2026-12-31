/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * zmesh_onboard_fsm.h — 5-State Normative Anti-Force-Takeover Onboarding Gate
 *
 * Enforces strict industry-standard Mesh onboarding compliance across OpenWrt
 * (23.05 / 24.10 / 25.12 / ImmortalWrt / ZWRT / QWRT) and Xiaomi Router stock OS
 * (MiWiFi / XiaoQiang QCA + MTK):
 *
 *   NEVER forcibly adopt, bridge WAN, mute DHCP, or overwrite Wi-Fi on an
 *   already-configured standalone router!
 *
 * Adoption (`adopt_allowed == true`) is permitted ONLY when the node is in:
 *   1. ZMESH_ONBOARD_BOUND_AGENT        — previously bound/adopted Agent role
 *   2. ZMESH_ONBOARD_PAIRING_WINDOW_120S— physical WPS/Mesh/Wireless button or
 *                                         explicit `--open-pair` 120s window
 *   3. ZMESH_ONBOARD_FACTORY_UNCONFIGURED— verified untouched factory-reset state
 *
 * Otherwise the node enters:
 *   - ZMESH_ONBOARD_YIELDED_CONTROLLER  — local Controller / FTTR Master / disabled
 *   - ZMESH_ONBOARD_STANDALONE_LOCKED   — configured router (zero-touch blocked!)
 */
#ifndef ZMESH_ONBOARD_FSM_H
#define ZMESH_ONBOARD_FSM_H

#include "zmesh_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
	ZMESH_ONBOARD_YIELDED_CONTROLLER   = 0,
	ZMESH_ONBOARD_BOUND_AGENT          = 1,
	ZMESH_ONBOARD_PAIRING_WINDOW_120S  = 2,
	ZMESH_ONBOARD_FACTORY_UNCONFIGURED = 3,
	ZMESH_ONBOARD_STANDALONE_LOCKED    = 4
} zmesh_onboard_state_t;

typedef enum {
	ZMESH_OS_OPENWRT = 0,
	ZMESH_OS_QWRT    = 1,
	ZMESH_OS_MIWIFI  = 2
} zmesh_os_flavor_t;

struct zmesh_onboard_verdict {
	zmesh_onboard_state_t state;
	zmesh_os_flavor_t     os_flavor;
	bool                  adopt_allowed;
	bool                  pair_window_active;
	bool                  has_rom_baseline;
	bool                  is_ext4_no_rom;
	uint32_t              pair_remaining_sec;
	char                  reason[96];
};

const char *zmesh_onboard_state_name(zmesh_onboard_state_t st);
const char *zmesh_os_flavor_name(zmesh_os_flavor_t fl);

/* A disabled default interface needs an exact factory name, not just a prefix. */
bool zmesh_onboard_default_ssid(const char *ssid);

/*
 * Evaluate the 5-state anti-hijack onboarding FSM against `root_prefix`
 * ("" for live "/", or a digital-twin sandbox directory for host unit tests)
 * and `work_dir` ("/tmp/zmesh-agent" on OpenWrt, "/data/zmesh-agent" on MiWiFi).
 *
 * `fttrd_master_active`: true if local FTTR OLT master is active and cascade=0.
 * `bridge`: LAN bridge name (e.g. "br-lan") excluded from WAN default-route check.
 */
void zmesh_onboard_evaluate(const char *root_prefix,
			    const char *work_dir,
			    const char *bridge,
			    bool fttrd_master_active,
			    uint64_t now_ms,
			    struct zmesh_onboard_verdict *out);

/* Persist explicit Agent binding token so reboots resume in BOUND_AGENT state. */
bool zmesh_onboard_persist_bound(const char *root_prefix,
				 const char *work_dir,
				 const uint8_t ctrl_mac[6]);

/* Clear persisted Agent binding token (used during unbind / restore_standalone). */
void zmesh_onboard_clear_bound(const char *root_prefix,
			       const char *work_dir);

#ifdef __cplusplus
}
#endif

#endif /* ZMESH_ONBOARD_FSM_H */

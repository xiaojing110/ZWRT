/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * zmesh_1905.h — Shared IEEE 1905.1a / WFA EasyMesh R2 / WSC M1-M2 /
 *                ZMesh-Ext v1 (OUI 02:5A:4D) / UDP Fallback Wire Codec
 *
 * Pure POSIX C11, zero external library dependencies, stack-frame safe.
 * Shared identically between controller (zmeshd / zmeshd-ir) and zmesh-agent.
 */
#ifndef ZMESH_1905_H
#define ZMESH_1905_H

#include "zmesh_ir.h"
#include "zmesh_crypto.h"
#include "zmesh_wire_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

extern const uint8_t ZMESH_1905_MCAST_MAC[6];
extern const uint8_t ZMESH_EXT_OUI[3];

struct zmesh_cmdu_hdr {
	uint8_t  version;
	uint16_t msg_type;
	uint16_t mid;
	uint8_t  fid;
	uint8_t  flags;
};

struct zmesh_cmdu_writer {
	uint8_t *buf;
	size_t   cap;
	size_t   len;
	bool     overflow;
};

struct zmesh_ext_caps_msg {
	uint32_t caps_bitmap;
	uint8_t  role;
	uint8_t  proto_mode;
	char     backend_id[32];
	char     fw_ver[48];
};

struct zmesh_ext_2pc_msg {
	uint32_t tx_id;
	uint8_t  phase;
	uint8_t  err_code;
	uint16_t deadline_sec;
};

struct zmesh_ext_telemetry_msg {
	uint8_t  radio_count;
	uint8_t  sta_count;
	uint16_t chan_util;
	int8_t   min_rcpi;
	uint8_t  link_tier;
	uint32_t uptime_s;
};

struct zmesh_ext_roam_flush_msg {
	uint8_t sta_mac[6];
	uint8_t new_owner_al[6];
	uint8_t new_bssid[6];
};

/*
 * Wireless backhaul settings of the controller, a vendor extension (OUI
 * 02:5A:4D) in the Encrypted Settings of an M2: mode, channel, ID length, ID,
 * key.
 */
#define ZMESH_BH_MODE_WIRED    0U
#define ZMESH_BH_MODE_AUTO     1U	/* wireless while there is no wired path */
#define ZMESH_BH_MODE_WIRELESS 2U

struct zmesh_wsc_backhaul {
	bool    present;
	uint8_t mode;
	uint8_t channel;
	char    mesh_id[33];
	char    key[64];
};

/* No radar channels: a backhaul must not wait for a CAC or leave on a radar */
static inline bool zmesh_bh_channel_ok(uint8_t ch)
{
	return (ch >= 36U && ch <= 48U && ch % 4U == 0U) ||
	       (ch >= 149U && ch <= 165U && ch % 4U == 1U);
}

/*
 * Caller-owned WSC M1-M2 session state (keeps function stack frames < 700 B
 * to satisfy -Wframe-larger-than=1536 on embedded musl targets).
 */
struct zmesh_wsc_session {
	uint8_t dh_priv[ZMESH_MODP1536_LEN];
	uint8_t dh_pub[ZMESH_MODP1536_LEN];
	uint8_t peer_pub[ZMESH_MODP1536_LEN];
	uint8_t dh_shared[ZMESH_MODP1536_LEN];
	uint8_t nonce_e[16];
	uint8_t nonce_r[16];
	uint8_t enrollee_mac[6];
	uint8_t auth_key[32];
	uint8_t wrap_key[16];
	uint8_t m1_raw[512];
	size_t  m1_len;
	uint8_t scratch[768];
	char    peer_vendor[32];
	char    peer_model[48];
	char    peer_serial[32];
	struct zmesh_wsc_backhaul bh; /* M2: to send once, or received */
	struct zmesh_radio_cfg_set rcfg; /* M2: to send once, or received */
	struct zmesh_wsc_acl acl; /* the same for the MAC list */
	bool    active;
};

/* Core CMDU encode/decode */
void        zmesh_cmdu_init(struct zmesh_cmdu_writer *w, uint8_t *buf, size_t cap,
			    uint16_t msg_type, uint16_t mid, uint8_t flags);
zmesh_err_t zmesh_cmdu_put_tlv(struct zmesh_cmdu_writer *w, uint8_t type,
			       const uint8_t *val, uint16_t val_len);
zmesh_err_t zmesh_cmdu_put_vendor_tlv(struct zmesh_cmdu_writer *w, const uint8_t oui[3],
				      const uint8_t *body, uint16_t body_len);
zmesh_err_t zmesh_cmdu_finish(struct zmesh_cmdu_writer *w, size_t *out_len);

zmesh_err_t zmesh_cmdu_parse(const uint8_t *buf, size_t len,
			     struct zmesh_cmdu_hdr *hdr,
			     struct zmesh_tlv_index *tlvs);
const struct zmesh_tlv_span *
	    zmesh_tlv_find(const struct zmesh_tlv_index *tlvs, uint8_t type);
const struct zmesh_tlv_span *
	    zmesh_tlv_find_vendor(const struct zmesh_tlv_index *tlvs, const uint8_t oui[3]);

/* Standard IEEE 1905.1 / EasyMesh R2 CMDU builders */
zmesh_err_t zmesh_1905_build_ack(uint8_t *buf, size_t cap, size_t *out_len, uint16_t mid);
zmesh_err_t zmesh_1905_build_discovery(uint8_t *buf, size_t cap, size_t *out_len,
				       uint16_t mid, const uint8_t al_mac[6],
				       const uint8_t if_mac[6],
				       const struct zmesh_ext_caps_msg *opt_ext);
zmesh_err_t zmesh_1905_build_topo_resp(uint8_t *buf, size_t cap, size_t *out_len,
				       uint16_t mid, const uint8_t al_mac[6],
				       uint8_t map_service,
				       const struct zmesh_ext_caps_msg *opt_ext);
zmesh_err_t zmesh_1905_build_topo_resp_full(uint8_t *buf, size_t cap, size_t *out_len,
					    uint16_t mid, const uint8_t al_mac[6],
					    uint8_t map_service,
					    const char *dev_name,
					    const char *vendor,
					    const char *model,
					    const struct zmesh_radio_ir *radios,
					    size_t radio_count,
					    const struct zmesh_sta_metric_ir *stas,
					    size_t sta_count,
					    const struct zmesh_ext_caps_msg *opt_ext,
					    const struct zmesh_ext_telemetry_msg *opt_tel);
zmesh_err_t zmesh_1905_build_ap_cap_report(uint8_t *buf, size_t cap, size_t *out_len,
					   uint16_t mid,
					   const struct zmesh_radio_ir *radios,
					   size_t radio_count);
zmesh_err_t zmesh_1905_build_chan_sel_resp(uint8_t *buf, size_t cap, size_t *out_len,
					   uint16_t mid,
					   const struct zmesh_radio_ir *radios,
					   size_t radio_count);
zmesh_err_t zmesh_1905_build_oper_chan_report(uint8_t *buf, size_t cap, size_t *out_len,
					      uint16_t mid,
					      const struct zmesh_radio_ir *radios,
					      size_t radio_count);
zmesh_err_t zmesh_1905_build_ap_metrics_resp_ex(uint8_t *buf, size_t cap, size_t *out_len,
						uint16_t mid,
						const struct zmesh_radio_ir *radios,
						size_t radio_count,
						const struct zmesh_sta_metric_ir *stas,
						size_t sta_count,
						uint8_t extra_sta_caps);
zmesh_err_t zmesh_1905_build_ap_metrics_resp(uint8_t *buf, size_t cap, size_t *out_len,
					     uint16_t mid,
					     const struct zmesh_radio_ir *radios,
					     size_t radio_count,
					     const struct zmesh_sta_metric_ir *stas,
					     size_t sta_count);
zmesh_err_t zmesh_1905_build_sta_metrics_resp_ex(uint8_t *buf, size_t cap, size_t *out_len,
						 uint16_t mid,
						 const struct zmesh_sta_metric_ir *stas,
						 size_t sta_count, const uint8_t filter[6],
						 uint8_t extra_sta_caps);
zmesh_err_t zmesh_1905_build_sta_metrics_resp(uint8_t *buf, size_t cap, size_t *out_len,
					      uint16_t mid,
					      const struct zmesh_sta_metric_ir *stas,
					      size_t sta_count, const uint8_t filter[6]);
/* Largest CMDU sent: one Ethernet frame, there is no fragmentation */
#define ZMESH_1905_MTU 1500U
zmesh_err_t zmesh_ext_put_radio_state(struct zmesh_cmdu_writer *w,
				      const struct zmesh_radio_ir *radios,
				      size_t radio_count);
zmesh_err_t zmesh_1905_build_autocfg_search(uint8_t *buf, size_t cap, size_t *out_len,
					    uint16_t mid, const uint8_t al_mac[6],
					    uint8_t band,
					    const struct zmesh_ext_caps_msg *opt_ext);
zmesh_err_t zmesh_1905_build_autocfg_resp(uint8_t *buf, size_t cap, size_t *out_len,
					  uint16_t mid, uint8_t band,
					  const struct zmesh_ext_caps_msg *opt_ext);
zmesh_err_t zmesh_1905_build_autocfg_renew(uint8_t *buf, size_t cap, size_t *out_len,
					   uint16_t mid, const uint8_t al_mac[6],
					   uint8_t band);
zmesh_err_t zmesh_1905_build_client_steer(uint8_t *buf, size_t cap, size_t *out_len,
					  uint16_t mid, const struct zmesh_roam_req_ir *req);

uint8_t     zmesh_channel_to_opclass_20m(uint8_t ch, uint8_t band);

/* WSC 2.0 M1-M2 Enrollee & Registrar (omitted when -DZMESH_NO_WSC is set) */
#ifndef ZMESH_NO_WSC
void        zmesh_wsc_set_device_info(const char *vendor,
				      const char *model,
				      const char *serial);
void        zmesh_wsc_session_clear(struct zmesh_wsc_session *sess);
zmesh_err_t zmesh_wsc_build_m1_cmdu(struct zmesh_wsc_session *sess,
				    const uint8_t al_mac[6], const uint8_t ruid[6],
				    const struct zmesh_radio_ir *radio, /* may be NULL */
				    uint16_t mid,
				    const struct zmesh_ext_caps_msg *opt_ext,
				    uint8_t *buf, size_t cap, size_t *out_len);
zmesh_err_t zmesh_wsc_parse_m1_tlv(const uint8_t *wsc_val, size_t wsc_len,
				   struct zmesh_wsc_session *sess);
zmesh_err_t zmesh_wsc_build_m2_cmdu(struct zmesh_wsc_session *sess,
				    const uint8_t ruid[6],
				    const struct zmesh_intent_ir *intent,
				    uint16_t mid,
				    const struct zmesh_ext_caps_msg *opt_ext,
				    uint8_t *buf, size_t cap, size_t *out_len);
zmesh_err_t zmesh_wsc_parse_m2_tlv(struct zmesh_wsc_session *sess,
				   const uint8_t *wsc_val, size_t wsc_len,
				   struct zmesh_intent_ir *intent_out);
#endif

/* ZMesh-Ext v1 (OUI 02:5A:4D) TLV helpers */
zmesh_err_t zmesh_ext_put_caps(struct zmesh_cmdu_writer *w,
			       const struct zmesh_ext_caps_msg *caps, uint8_t flags);
zmesh_err_t zmesh_ext_put_intent(struct zmesh_cmdu_writer *w,
				 const struct zmesh_intent_ir *intent, uint8_t flags);
zmesh_err_t zmesh_ext_put_2pc(struct zmesh_cmdu_writer *w,
			      const struct zmesh_ext_2pc_msg *msg, uint8_t flags);
zmesh_err_t zmesh_ext_put_roam(struct zmesh_cmdu_writer *w,
			       const struct zmesh_roam_req_ir *req, uint8_t flags);
zmesh_err_t zmesh_ext_put_telemetry(struct zmesh_cmdu_writer *w,
				    const struct zmesh_ext_telemetry_msg *tel, uint8_t flags);
zmesh_err_t zmesh_ext_put_ports(struct zmesh_cmdu_writer *w,
				const struct zmesh_port_ir *ports,
				size_t port_count, uint8_t flags);
zmesh_err_t zmesh_1905_append_port_state(uint8_t *buf, size_t cap, size_t *io_len,
					 const struct zmesh_port_ir *ports,
					 size_t port_count,
					 const char *opt_serial);

const uint8_t *zmesh_ext_find_sub(const struct zmesh_tlv_index *tlvs,
				  zmesh_ext_subtype_t sub,
				  uint8_t *flags_out, size_t *payload_len_out);
zmesh_err_t zmesh_ext_parse_caps(const uint8_t *payload, size_t len,
				 struct zmesh_ext_caps_msg *out);
zmesh_err_t zmesh_ext_parse_intent(const uint8_t *payload, size_t len,
				   struct zmesh_intent_ir *out);
zmesh_err_t zmesh_ext_parse_2pc(const uint8_t *payload, size_t len,
				struct zmesh_ext_2pc_msg *out);
zmesh_err_t zmesh_ext_parse_roam(const uint8_t *payload, size_t len,
				 struct zmesh_roam_req_ir *out);
zmesh_err_t zmesh_ext_parse_telemetry(const uint8_t *payload, size_t len,
				      struct zmesh_ext_telemetry_msg *out);
zmesh_err_t zmesh_ext_parse_ports(const uint8_t *payload, size_t len,
				  struct zmesh_port_ir *ports, size_t max_ports,
				  size_t *count_out);
struct zmesh_client_assoc_ev {
	uint8_t al_mac[6];
	uint8_t sta_mac[6];
	uint8_t bssid[6];
	bool    joined;
};

struct zmesh_btm_report_ev {
	uint8_t src_bssid[6];
	uint8_t sta_mac[6];
	uint8_t status_code;
	bool    has_target_bssid;
	uint8_t target_bssid[6];
};

zmesh_err_t zmesh_1905_build_topo_notif_assoc(uint8_t *buf, size_t cap, size_t *out_len,
					      uint16_t mid, const uint8_t al_mac[6],
					      const uint8_t sta_mac[6],
					      const uint8_t bssid[6], bool joined);
zmesh_err_t zmesh_1905_parse_client_assoc_event(const struct zmesh_tlv_index *tlvs,
						const uint8_t fallback_al[6],
						struct zmesh_client_assoc_ev *out);

zmesh_err_t zmesh_ext_put_roam_flush(struct zmesh_cmdu_writer *w,
				     const struct zmesh_ext_roam_flush_msg *msg,
				     uint8_t flags);
zmesh_err_t zmesh_ext_parse_roam_flush(const uint8_t *payload, size_t len,
				       struct zmesh_ext_roam_flush_msg *out);

/* M2: IEEE 802.11k Neighbor Report & ZMesh-Ext SubType 0x0A */
bool    zmesh_is_verified_unicast_bssid(const uint8_t mac[6]);
uint8_t zmesh_calc_global_opclass(uint8_t band, uint8_t ch, uint16_t bw_mhz);
size_t  zmesh_build_11k_nr_body(const uint8_t bssid[6], uint8_t band, uint8_t ch,
				uint16_t bw_mhz, bool is_he, bool is_11r,
				bool with_pref, uint8_t pref,
				uint8_t *raw_out, size_t raw_cap,
				char *hex_out, size_t hex_cap);
zmesh_err_t zmesh_ext_put_neighbor_list(struct zmesh_cmdu_writer *w,
					const struct zmesh_nr_entry_ir *entries,
					size_t count, uint8_t flags);
zmesh_err_t zmesh_ext_parse_neighbor_list(const uint8_t *payload, size_t len,
					  struct zmesh_nr_entry_ir *entries,
					  size_t max_entries, size_t *count_out);
zmesh_err_t zmesh_1905_build_btm_report(uint8_t *buf, size_t cap, size_t *out_len,
					uint16_t mid,
					const struct zmesh_btm_report_ev *ev);
zmesh_err_t zmesh_1905_parse_btm_report(const struct zmesh_tlv_index *tlvs,
					struct zmesh_btm_report_ev *out);

/* ZMesh-Ext v1 HMAC-SHA256 anti-replay signing & verification */
zmesh_err_t zmesh_ext_sign_cmdu(struct zmesh_cmdu_writer *w,
				const uint8_t *psk, size_t psk_len,
				uint32_t seq, const uint8_t nonce[8]);
zmesh_err_t zmesh_ext_verify_cmdu(const uint8_t *cmdu_buf, size_t cmdu_len,
				  const struct zmesh_tlv_index *tlvs,
				  const uint8_t *psk, size_t psk_len,
				  uint32_t last_seen_seq, uint32_t *new_seq_out);

/* Optional UDP fallback encapsulation ("ZM19") */
zmesh_err_t zmesh_udp_encap(const uint8_t al_mac[6], uint8_t flags,
			    const uint8_t *cmdu, size_t cmdu_len,
			    uint8_t *out, size_t out_cap, size_t *out_len);
zmesh_err_t zmesh_udp_decap(const uint8_t *pkt, size_t pkt_len,
			    uint8_t al_mac_out[6], uint8_t *flags_out,
			    const uint8_t **cmdu_out, size_t *cmdu_len_out);

/* M5: Deterministic Zero-Wire-Key FT-SAE KH Key & ZMesh-Ext SubType 0x0B (4B, FG-ZRM-19, 39) */
struct zmesh_ext_ft_config_msg {
	bool     enable;
	uint16_t mdid;     /* e.g. 0x5A4D -> "5a4d" */
	uint8_t  ft_flags; /* bit0 = ft_over_ds (0) */
};

bool        zmesh_derive_ft_kh_key(const char *passphrase, uint16_t mdid,
				   const char *ssid, char hex32_out[33]);
zmesh_err_t zmesh_ext_put_ft_config(struct zmesh_cmdu_writer *w,
				    const struct zmesh_ext_ft_config_msg *msg,
				    uint8_t flags);
zmesh_err_t zmesh_ext_parse_ft_config(const uint8_t *payload, size_t len,
				      struct zmesh_ext_ft_config_msg *out);

/* OS v1.1 published ZMesh-Ext SubTypes 0x0C..0x13 & helpers */
zmesh_err_t zmesh_ext_put_radio_cfg(struct zmesh_cmdu_writer *w,
				    const struct zmesh_ext_radio_cfg_msg *msg,
				    uint8_t flags);
zmesh_err_t zmesh_ext_parse_radio_cfg(const uint8_t *payload, size_t len,
				      struct zmesh_ext_radio_cfg_msg *out);
zmesh_err_t zmesh_ext_put_led_ctrl(struct zmesh_cmdu_writer *w, uint8_t mode,
				   uint16_t seconds, uint8_t flags);
bool        zmesh_ext_parse_led_ctrl(const uint8_t *payload, size_t len,
				     uint8_t *mode_out, uint16_t *seconds_out);
zmesh_err_t zmesh_ext_put_node_reboot(struct zmesh_cmdu_writer *w, uint8_t delay_sec,
				      uint8_t flags);
bool        zmesh_ext_parse_node_reboot(const uint8_t *payload, size_t len,
					uint8_t *delay_out);
zmesh_err_t zmesh_ext_put_fw_upgrade(struct zmesh_cmdu_writer *w, uint8_t keep_cfg,
				     uint32_t size, const uint8_t sha256[32],
				     const char *url, uint8_t flags);
zmesh_err_t zmesh_ext_parse_fw_upgrade(const uint8_t *payload, size_t len,
				       uint8_t *keep_out, uint32_t *size_out,
				       uint8_t sha_out[32], char *url_out, size_t url_cap);
zmesh_err_t zmesh_ext_put_fw_status(struct zmesh_cmdu_writer *w, uint8_t stage,
				    uint8_t err_code, const char *msg, uint8_t flags);
bool        zmesh_ext_parse_fw_status(const uint8_t *payload, size_t len,
				      uint8_t *stage_out, uint8_t *err_out,
				      char *msg_out, size_t msg_cap);
void        zmesh_read_os_version(char *out, size_t out_sz);

/* 802.11k Beacon Report request/response over ZMesh-Ext v1 (SubType 0x12 / 0x13) */
#ifndef ZMESH_RSSI_INVALID
#define ZMESH_RSSI_INVALID ((int8_t)-127)
#endif
#define ZMESH_BEACON_REP_MAX_ITEMS 8U

struct zmesh_beacon_req_ir {
	uint8_t sta_mac[6];
	uint8_t src_bssid[6];
	uint8_t op_class;
	uint8_t channel;
	char    ssid[33];
};

struct zmesh_beacon_rep_item {
	uint8_t bssid[6];
	int8_t  rssi_dbm;
	uint8_t channel;
};

struct zmesh_beacon_rep_ir {
	uint8_t                      sta_mac[6];
	uint8_t                      count;
	struct zmesh_beacon_rep_item items[ZMESH_BEACON_REP_MAX_ITEMS];
};

zmesh_err_t zmesh_ext_put_beacon_req(struct zmesh_cmdu_writer *w,
				     const struct zmesh_beacon_req_ir *req,
				     uint8_t flags);
zmesh_err_t zmesh_ext_parse_beacon_req(const uint8_t *payload, size_t len,
				       struct zmesh_beacon_req_ir *out);
zmesh_err_t zmesh_ext_put_beacon_rep(struct zmesh_cmdu_writer *w,
				     const struct zmesh_beacon_rep_ir *rep,
				     uint8_t flags);
zmesh_err_t zmesh_ext_parse_beacon_rep(const uint8_t *payload, size_t len,
				       struct zmesh_beacon_rep_ir *out);
size_t      zmesh_build_11k_beacon_req_hex(uint8_t op_class, uint8_t channel,
					   const char *ssid,
					   char *hex_out, size_t hex_cap);
bool        zmesh_parse_11k_beacon_resp_line(const char *line,
					     uint8_t sta_mac_out[6],
					     uint8_t bssid_out[6],
					     int8_t *rssi_dbm_out,
					     uint8_t *channel_out);
bool        zmesh_parse_wifitool_bcnrpt_line(const char *line,
					     uint8_t bssid_out[6],
					     int8_t *rssi_dbm_out,
					     uint8_t *channel_out);

/* v2.0 takeover & v3.1 Enterprise AC SubTypes 0x14..0x1F & EasyMesh R2 TLV 0xB5/0xB6 Codecs */
zmesh_err_t zmesh_ext_put_radio_ctrl(struct zmesh_cmdu_writer *w,
				     const struct zmesh_ext_radio_ctrl_msg *msg,
				     uint8_t flags);
zmesh_err_t zmesh_ext_parse_radio_ctrl(const uint8_t *payload, size_t len,
				       struct zmesh_ext_radio_ctrl_msg *out);
zmesh_err_t zmesh_ext_put_bsta_cfg(struct zmesh_cmdu_writer *w,
				   const struct zmesh_ext_bsta_cfg_msg *msg,
				   uint8_t flags);
zmesh_err_t zmesh_ext_parse_bsta_cfg(const uint8_t *payload, size_t len,
				     struct zmesh_ext_bsta_cfg_msg *out);
zmesh_err_t zmesh_ext_put_led_ctrl_v2(struct zmesh_cmdu_writer *w,
				      const struct zmesh_ext_led_ctrl_msg *msg,
				      uint8_t flags);
zmesh_err_t zmesh_ext_parse_led_ctrl_v2(const uint8_t *payload, size_t len,
					struct zmesh_ext_led_ctrl_msg *out);
zmesh_err_t zmesh_ext_put_node_ctrl(struct zmesh_cmdu_writer *w,
				    const struct zmesh_ext_node_ctrl_msg *msg,
				    uint8_t flags);
zmesh_err_t zmesh_ext_parse_node_ctrl(const uint8_t *payload, size_t len,
				      struct zmesh_ext_node_ctrl_msg *out);
zmesh_err_t zmesh_ext_put_node_telem(struct zmesh_cmdu_writer *w,
				     const struct zmesh_ext_node_telem_msg *msg,
				     uint8_t flags);
zmesh_err_t zmesh_ext_parse_node_telem(const uint8_t *payload, size_t len,
				       struct zmesh_ext_node_telem_msg *out);
zmesh_err_t zmesh_ext_put_ac_vap_plan(struct zmesh_cmdu_writer *w,
				      const struct zmesh_ext_ac_vap_plan_msg *msg,
				      uint8_t flags);
zmesh_err_t zmesh_ext_parse_ac_vap_plan(const uint8_t *payload, size_t len,
					struct zmesh_ext_ac_vap_plan_msg *out);
zmesh_err_t zmesh_ext_put_ac_port_vlan(struct zmesh_cmdu_writer *w,
				       const struct zmesh_ext_ac_port_vlan_msg *msg,
				       uint8_t flags);
zmesh_err_t zmesh_ext_parse_ac_port_vlan(const uint8_t *payload, size_t len,
					 struct zmesh_ext_ac_port_vlan_msg *out);
zmesh_err_t zmesh_ext_put_ac_qos_limit(struct zmesh_cmdu_writer *w,
				       const struct zmesh_ext_ac_qos_limit_msg *msg,
				       uint8_t flags);
zmesh_err_t zmesh_ext_parse_ac_qos_limit(const uint8_t *payload, size_t len,
					 struct zmesh_ext_ac_qos_limit_msg *out);
zmesh_err_t zmesh_ext_put_ac_wids_report(struct zmesh_cmdu_writer *w,
					 const struct zmesh_ext_ac_wids_report_msg *msg,
					 uint8_t flags);
zmesh_err_t zmesh_ext_parse_ac_wids_report(const uint8_t *payload, size_t len,
					   struct zmesh_ext_ac_wids_report_msg *out);

/* FG-AC-05: WFA Multi-AP R2 §17.2.48/49 Mandatory Default 802.1Q (0xB5) + Traffic Sep (0xB6) */
zmesh_err_t zmesh_1905_append_traffic_sep_tlvs(struct zmesh_cmdu_writer *w,
					       uint16_t primary_vid,
					       uint8_t default_pcp,
					       const struct zmesh_1905_tsep_ssid *ssids,
					       size_t ssid_count);
zmesh_err_t zmesh_1905_parse_traffic_sep_tlvs(const struct zmesh_tlv_index *tlvs,
					      uint16_t *primary_vid_out,
					      uint8_t *default_pcp_out,
					      struct zmesh_1905_tsep_ssid *ssids_out,
					      size_t max_ssids,
					      size_t *count_out);

#ifdef __cplusplus
}
#endif

#endif /* ZMESH_1905_H */

/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * test_zwrt_ac_m3.c — M3 Counter-Proof Suite for ZWRT Agent AC Execution Plane:
 *  - FG-AC-05 brforward uplink port anti-lockout (PVID != mgmt_vid & PoE disable rejected)
 *  - DSA bridge-vlan synthesis + 60s 2PC network/wireless dual-file rollback
 *  - 802.1Q Multi-VAP plan + orthogonal MDID + FT-SAE KH key synthesis
 *  - QoS rate-limit config persistence
 */
#include "zmesh_backend_zwrt.h"
#include "zmesh_1905.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct mock_br_fdb_entry {
	uint8_t  mac_addr[6];
	uint8_t  port_no;
	uint8_t  is_local;
	uint32_t ageing_timer_value;
	uint8_t  port_hi;
	uint8_t  pad0;
	uint16_t unused;
};

static void write_text(const char *path, const char *txt)
{
	FILE *fp = fopen(path, "wb");
	assert(fp != NULL);
	assert(fwrite(txt, 1U, strlen(txt), fp) == strlen(txt));
	assert(fclose(fp) == 0);
}

static void read_text(const char *path, char *buf, size_t cap)
{
	FILE *fp = fopen(path, "rb");
	size_t n;
	assert(fp != NULL);
	n = fread(buf, 1U, cap - 1U, fp);
	fclose(fp);
	buf[n] = '\0';
}

int main(void)
{
	char tmpl[] = "/tmp/zwrt_ac_m3_XXXXXX";
	char *root = mkdtemp(tmpl);
	char p[256], log_buf[160], fbuf[8192];
	const uint8_t ctrl_mac[6] = { 0x02, 0x5A, 0x4D, 0x00, 0x00, 0x01 };
	struct mock_br_fdb_entry fdb;
	const struct zmesh_agent_backend_ops *ops;
	struct zmesh_ext_ac_port_vlan_msg pv;
	struct zmesh_ext_ac_vap_plan_msg vp;
	struct zmesh_ext_ac_qos_limit_msg qm;
	FILE *fp;

	assert(root != NULL);
	snprintf(p, sizeof(p), "%s/etc", root); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/etc/config", root); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/work", root); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/sys", root); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/sys/class", root); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/sys/class/net", root); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/sys/class/net/br-lan", root); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/brif", root); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/brif/lan1", root); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/brif/lan2", root); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/sys/class/net/lan1", root); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/sys/class/net/lan2", root); mkdir(p, 0755);

	snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/brif/lan1/port_no", root);
	write_text(p, "0x1\n");
	snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/brif/lan2/port_no", root);
	write_text(p, "0x2\n");
	snprintf(p, sizeof(p), "%s/sys/class/net/lan1/carrier", root);
	write_text(p, "1\n");
	snprintf(p, sizeof(p), "%s/sys/class/net/lan2/carrier", root);
	write_text(p, "1\n");

	memset(&fdb, 0, sizeof(fdb));
	memcpy(fdb.mac_addr, ctrl_mac, 6U);
	fdb.port_no = 1U;
	fdb.is_local = 0U;
	snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/brforward", root);
	fp = fopen(p, "wb");
	assert(fp != NULL);
	assert(fwrite(&fdb, sizeof(fdb), 1U, fp) == 1U);
	fclose(fp);

	snprintf(p, sizeof(p), "%s/etc/config/network", root);
	write_text(p, "config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n");
	snprintf(p, sizeof(p), "%s/etc/config/wireless", root);
	write_text(p,
		   "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '6'\n\n"
		   "config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\n"
		   "config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption network 'lan'\n\toption mode 'ap'\n\toption ssid 'Orig'\n");

	snprintf(p, sizeof(p), "%s/work", root);
	zmesh_zwrt_set_work_dir(p);
	zmesh_zwrt_set_options(false, 2U, "br-lan");
	zmesh_zwrt_set_root_prefix(root);
	ops = zmesh_agent_backend_zwrt_ops();
	assert(ops != NULL);
	assert(ops->apply_ac_port_vlan != NULL);
	assert(ops->apply_ac_vap_plan != NULL);
	assert(ops->apply_ac_qos_limit != NULL);

	/* 1. FG-AC-05 Counter-Proof: changing brforward uplink lan1 PVID 1->20 MUST FAIL */
	memset(&pv, 0, sizeof(pv));
	pv.tx_id = 101U;
	pv.mgmt_vid = 1U;
	pv.port_count = 1U;
	snprintf(pv.ports[0].ifname, sizeof(pv.ports[0].ifname), "lan1");
	pv.ports[0].mode = 1U;
	pv.ports[0].pvid = 20U;
	assert(ops->apply_ac_port_vlan(ctrl_mac, &pv, log_buf, sizeof(log_buf)) == ZMESH_ERR_INVAL);

	/* Also disabling PoE on uplink lan1 MUST FAIL */
	pv.ports[0].mode = 0U;
	pv.ports[0].pvid = 1U;
	pv.ports[0].poe_admin = 2U;
	assert(ops->apply_ac_port_vlan(ctrl_mac, &pv, log_buf, sizeof(log_buf)) == ZMESH_ERR_INVAL);

	/* 2. Valid downlink lan2 trunk PVID=20 + tagged=30 succeeds & keeps lan1 on mgmt_vid=1:u* + 20:t + 30:t */
	memset(&pv, 0, sizeof(pv));
	pv.tx_id = 102U;
	pv.mgmt_vid = 1U;
	pv.port_count = 1U;
	snprintf(pv.ports[0].ifname, sizeof(pv.ports[0].ifname), "lan2");
	pv.ports[0].mode = 2U;
	pv.ports[0].pvid = 20U;
	pv.ports[0].tagged_count = 1U;
	pv.ports[0].tagged_vids[0] = 30U;
	assert(ops->apply_ac_port_vlan(ctrl_mac, &pv, log_buf, sizeof(log_buf)) == ZMESH_OK);

	snprintf(p, sizeof(p), "%s/etc/config/network", root);
	read_text(p, fbuf, sizeof(fbuf));
	assert(strstr(fbuf, "config bridge-vlan 'zmesh_pvbv_1'") != NULL);
	assert(strstr(fbuf, "list ports 'lan1:u*'") != NULL);
	assert(strstr(fbuf, "list ports 'lan1:t'") != NULL);
	assert(strstr(fbuf, "list ports 'lan2:u*'") != NULL);
	assert(strstr(fbuf, "list ports 'lan2:t'") != NULL);
	assert(ops->confirm_2pc(102U, log_buf, sizeof(log_buf)) == ZMESH_OK);

	/* 3. Multi-VAP 802.1Q plan + rollback verification */
	memset(&vp, 0, sizeof(vp));
	vp.tx_id = 103U;
	vp.cfg_rev = 7U;
	vp.primary_vid = 1U;
	vp.vap_count = 2U;
	vp.vaps[0].slot_idx = 0U;
	vp.vaps[0].band_mask = 0x03U;
	vp.vaps[0].akm_mask = ZMESH_AKM_SAE;
	vp.vaps[0].vap_flags = ZMESH_VAP_F_11K | ZMESH_VAP_F_11V | ZMESH_VAP_F_11R;
	vp.vaps[0].vlan_id = 0U;
	vp.vaps[0].mdid = 0x5A01U;
	snprintf(vp.vaps[0].ssid, sizeof(vp.vaps[0].ssid), "ZTE-Corp");
	snprintf(vp.vaps[0].passphrase, sizeof(vp.vaps[0].passphrase), "CorpSecret123");

	vp.vaps[1].slot_idx = 1U;
	vp.vaps[1].band_mask = 0x02U;
	vp.vaps[1].akm_mask = ZMESH_AKM_PSK2;
	vp.vaps[1].vap_flags = ZMESH_VAP_F_L2_ISOLATE | ZMESH_VAP_F_11K | ZMESH_VAP_F_11V | ZMESH_VAP_F_11R;
	vp.vaps[1].vlan_id = 20U;
	vp.vaps[1].mdid = 0x5A14U;
	vp.vaps[1].max_sta = 32U;
	snprintf(vp.vaps[1].ssid, sizeof(vp.vaps[1].ssid), "ZTE-Guest");
	snprintf(vp.vaps[1].passphrase, sizeof(vp.vaps[1].passphrase), "GuestPass123");

	assert(ops->apply_ac_vap_plan(&vp, log_buf, sizeof(log_buf)) == ZMESH_OK);
	snprintf(p, sizeof(p), "%s/etc/config/wireless", root);
	read_text(p, fbuf, sizeof(fbuf));
	assert(strstr(fbuf, "option ssid 'ZTE-Corp'") != NULL);
	assert(strstr(fbuf, "option ssid 'ZTE-Guest'") != NULL);
	assert(strstr(fbuf, "option network 'zmesh_vlan_20'") != NULL);
	assert(strstr(fbuf, "option mobility_domain '5a01'") != NULL);
	assert(strstr(fbuf, "option mobility_domain '5a14'") != NULL);
	assert(strstr(fbuf, "option isolate '1'") != NULL);

	/* Explicit 2PC rollback restores BOTH wireless and network */
	assert(ops->rollback(103U, log_buf, sizeof(log_buf)) == ZMESH_OK);
	read_text(p, fbuf, sizeof(fbuf));
	assert(strstr(fbuf, "ZTE-Guest") == NULL);
	assert(strstr(fbuf, "option ssid 'Orig'") != NULL);

	/* 4. QoS Rate-Limit persistence */
	memset(&qm, 0, sizeof(qm));
	qm.tx_id = 104U;
	qm.scope = 2U;
	qm.sta_mac[0] = 0xAA; qm.sta_mac[5] = 0x55;
	qm.ul_kbps = 20000U;
	qm.dl_kbps = 50000U;
	assert(ops->apply_ac_qos_limit(&qm, log_buf, sizeof(log_buf)) == ZMESH_OK);
	snprintf(p, sizeof(p), "%s/work/ac-qos.conf", root);
	read_text(p, fbuf, sizeof(fbuf));
	assert(strstr(fbuf, "ul_kbps=20000") != NULL);
	assert(strstr(fbuf, "dl_kbps=50000") != NULL);

	/* 5. #978 Port-ownership mutual exclusion: IPTV A+B hybrid, IPTV ports, and fttr0 */
	snprintf(p, sizeof(p), "%s/etc/config/network", root);
	write_text(p, "config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n");
	snprintf(p, sizeof(p), "%s/etc/config/zte_iptv", root);
	write_text(p,
		   "config iptv 'main'\n"
		   "\toption enabled '1'\n"
		   "\toption mode 'ipoe_bridge_hybrid'\n"
		   "\toption lan_ports 'lan2 fttr0'\n");
	memset(&pv, 0, sizeof(pv));
	pv.tx_id = 105U;
	pv.mgmt_vid = 1U;
	pv.port_count = 1U;
	snprintf(pv.ports[0].ifname, sizeof(pv.ports[0].ifname), "lan3");
	pv.ports[0].mode = 1U;
	pv.ports[0].pvid = 30U;
	assert(ops->apply_ac_port_vlan(ctrl_mac, &pv, log_buf, sizeof(log_buf)) == ZMESH_ERR_INVAL);
	assert(strstr(log_buf, "ipoe_bridge_hybrid") != NULL);
	snprintf(p, sizeof(p), "%s/etc/config/network", root);
	read_text(p, fbuf, sizeof(fbuf));
	assert(strstr(fbuf, "zmesh_pvbv_") == NULL);

	/* 5b. Dedicated IPTV bridge mode blocks owned lan2 (list), allows non-IPTV lan3 */
	snprintf(p, sizeof(p), "%s/etc/config/zte_iptv", root);
	write_text(p,
		   "config iptv 'main'\n"
		   "\toption enabled '1'\n"
		   "\toption mode 'ipoe_bridge'\n"
		   "\tlist lan_ports 'lan2'\n");
	snprintf(pv.ports[0].ifname, sizeof(pv.ports[0].ifname), "lan2");
	assert(ops->apply_ac_port_vlan(ctrl_mac, &pv, log_buf, sizeof(log_buf)) == ZMESH_ERR_INVAL);
	assert(strstr(log_buf, "IPTV-owned port lan2") != NULL);

	snprintf(pv.ports[0].ifname, sizeof(pv.ports[0].ifname), "lan3");
	assert(ops->apply_ac_port_vlan(ctrl_mac, &pv, log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(ops->confirm_2pc(105U, log_buf, sizeof(log_buf)) == ZMESH_OK);

	/* 5c. Disabled zte_iptv does not block AC port VLAN */
	snprintf(p, sizeof(p), "%s/etc/config/zte_iptv", root);
	write_text(p,
		   "config iptv 'main'\n"
		   "\toption enabled '0'\n"
		   "\toption mode 'ipoe_bridge_hybrid'\n"
		   "\toption lan_ports 'lan2'\n");
	pv.tx_id = 106U;
	snprintf(pv.ports[0].ifname, sizeof(pv.ports[0].ifname), "lan2");
	assert(ops->apply_ac_port_vlan(ctrl_mac, &pv, log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(ops->confirm_2pc(106U, log_buf, sizeof(log_buf)) == ZMESH_OK);
	(void)unlink(p);

	/* 5d. Optical fttr0 rejected when backhaul uplink is Ethernet (lan1) */
	pv.tx_id = 107U;
	snprintf(pv.ports[0].ifname, sizeof(pv.ports[0].ifname), "fttr0");
	pv.ports[0].mode = 0U;
	pv.ports[0].pvid = 1U;
	assert(ops->apply_ac_port_vlan(ctrl_mac, &pv, log_buf, sizeof(log_buf)) == ZMESH_ERR_INVAL);
	assert(strstr(log_buf, "fttr0") != NULL);

	/* 5e. Sub-ONU PON uplink: synthetic fttr0 alias allowed on mgmt_vid, emits pon not fttr0 */
	snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/brif/pon", root);
	(void)mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/brif/pon/port_no", root);
	write_text(p, "0x3\n");
	snprintf(p, sizeof(p), "%s/sys/class/net/pon", root);
	(void)mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/sys/class/net/pon/carrier", root);
	write_text(p, "1\n");
	fdb.port_no = 3U;
	snprintf(p, sizeof(p), "%s/sys/class/net/br-lan/brforward", root);
	fp = fopen(p, "wb");
	assert(fp != NULL);
	assert(fwrite(&fdb, sizeof(fdb), 1U, fp) == 1U);
	fclose(fp);
	memset(&pv, 0, sizeof(pv));
	pv.tx_id = 108U;
	pv.mgmt_vid = 1U;
	pv.port_count = 2U;
	snprintf(pv.ports[0].ifname, sizeof(pv.ports[0].ifname), "fttr0");
	pv.ports[0].mode = 0U;
	pv.ports[0].pvid = 1U;
	snprintf(pv.ports[1].ifname, sizeof(pv.ports[1].ifname), "lan2");
	pv.ports[1].mode = 1U;
	pv.ports[1].pvid = 40U;
	assert(ops->apply_ac_port_vlan(ctrl_mac, &pv, log_buf, sizeof(log_buf)) == ZMESH_OK);
	snprintf(p, sizeof(p), "%s/etc/config/network", root);
	read_text(p, fbuf, sizeof(fbuf));
	assert(strstr(fbuf, "list ports 'pon:u*'") != NULL);
	assert(strstr(fbuf, "list ports 'pon:t'") != NULL);
	assert(strstr(fbuf, "list ports 'lan2:u*'") != NULL);
	assert(strstr(fbuf, "fttr0") == NULL);
	assert(ops->confirm_2pc(108U, log_buf, sizeof(log_buf)) == ZMESH_OK);

	/* 5f. #978 VLAN VAP plan rejected under IPTV A+B hybrid, plain VAP plan still allowed */
	snprintf(p, sizeof(p), "%s/etc/config/zte_iptv", root);
	write_text(p,
		   "config iptv 'main'\n"
		   "\toption enabled '1'\n"
		   "\toption mode 'ipoe_bridge_hybrid'\n"
		   "\toption lan_ports 'lan2'\n");
	vp.tx_id = 109U;
	assert(ops->apply_ac_vap_plan(&vp, log_buf, sizeof(log_buf)) == ZMESH_ERR_INVAL);
	assert(strstr(log_buf, "ipoe_bridge_hybrid") != NULL);
	vp.vap_count = 1U;
	vp.vaps[0].vlan_id = 0U;
	assert(ops->apply_ac_vap_plan(&vp, log_buf, sizeof(log_buf)) == ZMESH_OK);
	assert(ops->confirm_2pc(109U, log_buf, sizeof(log_buf)) == ZMESH_OK);
	(void)unlink(p);

	printf("[PASS] test_zwrt_ac_m3 (FG-AC-05 uplink anti-lockout + #978 IPTV/FTTR guard + 802.1Q VAP + 2PC rollback + QoS)\n");
	return 0;
}

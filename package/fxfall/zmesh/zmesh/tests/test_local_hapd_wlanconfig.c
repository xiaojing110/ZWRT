/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Unit tests for the QSDK `wlanconfig <if> list sta` RSSI/rate overlay.
 * The sample layout is taken from a QCN9000/QCA driver (HE160, two clients,
 * continuation capability line, follow-up detail lines).
 */
#include "zmeshd_local_hapd.h"
#include "zmesh_ir.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void set_client(struct zmesh_client_ir *c, uint8_t last)
{
	memset(c, 0, sizeof(*c));
	c->mac[0] = 0x02U;
	c->mac[5] = last;
	c->signal_dbm = -54;      /* plausible-looking wrong hostapd value */
	c->tx_mbps = 64352U;      /* dirty hostapd rate */
	c->rx_mbps = 42604U;
	c->source_bit = ZMESH_CLI_SRC_LOCAL_HAPD;
	(void)snprintf(c->phy_mode, sizeof(c->phy_mode), "%s", "11be");
	(void)snprintf(c->band, sizeof(c->band), "%s", "5G");
}

static void test_he160_and_fields_preserved(void)
{
	static const char sample[] =
		"ADDR               AID CHAN TXRATE RXRATE RSSI MINRSSI MAXRSSI IDLE  TXSEQ  RXSEQ  CAPS XCAPS ACAPS     ERP    STATE MAXRATE(DOT11) HTCAPS   VHTCAPS ASSOCTIME    IEs   MODE RXNSS TXNSS                   PSMODE\n"
		"02:00:00:00:00:01    1   36 2401M   2401M  -36     -63     -29    0      0   65535   EPR  cEWB NULL    0          b        2401900          AWPGSM          LgGTRs 00:15:46     RSN WME IEEE80211_MODE_11AXA_HE160  2 2   1  \n"
		"      LM NR BRP BRA BRT \n"
		" RSSI is combined over chains in dBm\n"
		" Minimum Tx Power\t\t: 5\n"
		" Maximum Tx Power\t\t: 30\n"
		" HT Capability\t\t\t: Yes\n"
		" VHT Capability\t\t\t: Yes\n"
		" MU capable\t\t\t: Yes\n"
		" SNR\t\t\t\t: 59\n"
		" Operating band\t\t\t: 5GHz\n"
		" Current Operating class\t: 129\n"
		" Max STA phymode\t\t: IEEE80211_MODE_11AXA_HE160 \n"
		" MLO\t\t\t\t: No \n"
		"\n"
		"02:00:00:00:00:02    2   36 2882M   2161M  -48     -57     -35    0      0   65535   EPR  EWBO NULL    0          b        2401900           AWPSM           gGTRs 00:15:03     RSN WME IEEE80211_MODE_11AXA_HE160  2 2   0  \n"
		"      LM NR BRP BRA BRT LCIM FTMRR \n"
		" HT Capability\t\t\t: Yes\n"
		"\n";
	struct zmesh_client_ir c[2];

	set_client(&c[0], 0x01U);
	c[0].btm_capable = true;
	c[0].rrm_capable = false;
	c[0].ft_capable = true;
	set_client(&c[1], 0x02U);
	c[1].btm_capable = false;
	c[1].rrm_capable = false;
	(void)snprintf(c[1].phy_mode, sizeof(c[1].phy_mode), "%s", "11ax");

	zmeshd_local_hapd_overlay_wlanconfig(sample, c, 2U);

	/* True wlanconfig RSSI/rate replaces hostapd's -54 / 64352 / 42604 */
	assert(c[0].signal_dbm == -36);
	assert(c[0].tx_mbps == 2401U && c[0].rx_mbps == 2401U);
	assert(c[1].signal_dbm == -48);
	assert(c[1].tx_mbps == 2882U && c[1].rx_mbps == 2161U);

	/* Capabilities parsed from hostapd and Wi-Fi generation must survive */
	assert(c[0].btm_capable && c[0].rrm_capable && c[0].ft_capable);
	assert(!c[1].btm_capable);
	assert(c[0].rrm_capable && c[1].rrm_capable);
	assert(strcmp(c[0].phy_mode, "11be") == 0);
	assert(strcmp(c[1].phy_mode, "11ax") == 0);
	assert(c[0].source_bit == ZMESH_CLI_SRC_LOCAL_HAPD);
	assert(strcmp(c[0].band, "5G") == 0);
	printf("[PASS] wlanconfig overlay: HE160 2401M/2882M, BTM/RRM/phy_mode preserved\n");
}

static void test_ht40_150m_and_6m(void)
{
	static const char sample[] =
		"02:00:00:00:00:03    3    1  150M     6M  -67     -70     -40    0      0   65535   EPR  cEWB NULL    0          b        2401900          AWPGSM          LgGTRs 00:01:46     RSN WME IEEE80211_MODE_11AXA_HT40  2 2   1  \n"
		"      LM NR \n"
		"\n";
	struct zmesh_client_ir c;

	set_client(&c, 0x03U);
	c.btm_capable = true;
	c.rrm_capable = true;
	zmeshd_local_hapd_overlay_wlanconfig(sample, &c, 1U);
	assert(c.signal_dbm == -67);
	assert(c.tx_mbps == 150U && c.rx_mbps == 6U);
	assert(c.btm_capable && c.rrm_capable);
	printf("[PASS] wlanconfig overlay: HT40 150M / 6M\n");
}

static void test_info_line_not_treated_as_sta(void)
{
	static const char sample[] =
		" Two different MACs can differ by 1; details below\n"
		" Minimum Tx Power\t\t: 5\n"
		" 02:00:00:00:00:04    4   36 1201M   1201M  -55     -63     -29    0      0   65535   EPR  cEWB NULL    0          b        2401900\n";
	struct zmesh_client_ir c;

	/* "Two different..." first token is not a MAC: must not match, and the
	 * valid row after it (no trailing newline) must still be parsed. */
	set_client(&c, 0x04U);
	c.btm_capable = false;
	c.rrm_capable = false;
	zmeshd_local_hapd_overlay_wlanconfig(sample, &c, 1U);
	assert(c.signal_dbm == -55);
	assert(c.tx_mbps == 1201U && c.rx_mbps == 1201U);
	assert(!c.btm_capable && !c.rrm_capable);
	printf("[PASS] wlanconfig overlay: non-STA lines ignored, final line without newline parsed\n");
}

static void test_empty_and_truncated(void)
{
	struct zmesh_client_ir c;
	char truncated[512];

	set_client(&c, 0x05U);
	c.btm_capable = true;
	c.rrm_capable = true;

	/* Empty / header-only list leaves the hostapd client untouched */
	zmeshd_local_hapd_overlay_wlanconfig("", &c, 1U);
	assert(c.signal_dbm == -54 && c.tx_mbps == 64352U && c.rx_mbps == 42604U);
	zmeshd_local_hapd_overlay_wlanconfig(
		"ADDR               AID CHAN TXRATE RXRATE RSSI\n\n", &c, 1U);
	assert(c.signal_dbm == -54 && c.tx_mbps == 64352U && c.rx_mbps == 42604U);
	zmeshd_local_hapd_overlay_wlanconfig(NULL, &c, 1U);
	zmeshd_local_hapd_overlay_wlanconfig("x\n", NULL, 1U);
	zmeshd_local_hapd_overlay_wlanconfig("x\n", &c, 0U);
	assert(c.signal_dbm == -54);

	/* A row cut in the middle: fewer than 6 tokens, no partial update */
	zmeshd_local_hapd_overlay_wlanconfig(
		"02:00:00:00:00:05    5   36 1201M   1201M\n", &c, 1U);
	assert(c.signal_dbm == -54 && c.tx_mbps == 64352U && c.rx_mbps == 42604U);

	/* An over-long line is cut at the 256-byte window: the MAC is beyond the
	 * window, so no partial match and no client mutation, and no overflow. */
	memset(truncated, ' ', sizeof(truncated) - 1U);
	memcpy(truncated + 254U, "02:00:00:00:00:05 5 36 1201M 1201M -40\n", 40U);
	truncated[sizeof(truncated) - 1U] = '\0';
	zmeshd_local_hapd_overlay_wlanconfig(truncated, &c, 1U);
	assert(c.signal_dbm == -54 && c.tx_mbps == 64352U && c.rx_mbps == 42604U);
	zmeshd_local_hapd_overlay_wlanconfig("zz:zz:zz 1 2 3 4 5 6 7\n", &c, 1U);
	assert(c.signal_dbm == -54 && c.tx_mbps == 64352U && c.rx_mbps == 42604U);
	assert(c.btm_capable && c.rrm_capable);
	printf("[PASS] wlanconfig overlay: empty, truncated and garbage input safe\n");
}

int main(void)
{
	test_he160_and_fields_preserved();
	test_ht40_150m_and_6m();
	test_info_line_not_treated_as_sta();
	test_empty_and_truncated();
	printf("test_local_hapd_wlanconfig: all passed\n");
	return 0;
}

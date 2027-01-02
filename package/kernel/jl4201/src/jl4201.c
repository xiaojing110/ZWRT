// SPDX-License-Identifier: GPL-2.0-only
/*
 * JLSemi JL4201 2.5Gbps Ethernet PHY driver (C45-only).
 *
 * On G100L-17N5 the lan1 2.5G RJ45 port hangs off the ZX279201
 * companion XMAC3, with a JL4201 (0x937c4050) at mdio0 addr 1.
 *
 * Quirks handled here:
 *  - the device never answers C22 frames; phylib created the phy_device
 *    from the c45 DT node, but the boot-time ID read returns 0 because
 *    the chip is still down while the ZX279201 deferred probe brings up
 *    the XMAC3 serdes; match by live C45 ID read instead;
 *  - the serdes option lives at dev 30 reg 0x697a (low 6 bits); the
 *    vendor plat_132 layer writes option 1 (2500BASE-X + SGMII) before
 *    the copper ANEG runs - without it the link resolves at 100M and
 *    the system-side RX path stays dead.
 */

#include <linux/module.h>
#include <linux/phy.h>

#define JL4201_PHY_ID			0x937c4050
#define JL4201_PHY_ID_MASK		0xffffffff

#define JL4201_DEV_SERDES		30
#define JL4201_SERDES_OPTION		0x697a
#define JL4201_SERDES_OPT_2500BX_SGMII	1

static bool jl4201_id_matches(struct phy_device *phydev)
{
	int id1, id2;

	id1 = phy_read_mmd(phydev, MDIO_MMD_PMAPMD, MII_PHYSID1);
	if (id1 < 0)
		return false;
	id2 = phy_read_mmd(phydev, MDIO_MMD_PMAPMD, MII_PHYSID2);
	if (id2 < 0)
		return false;

	return ((id1 << 16) | id2) == JL4201_PHY_ID;
}

static int jl4201_match_phy_device(struct phy_device *phydev,
				   const struct phy_driver *drv)
{
	return jl4201_id_matches(phydev);
}

static int jl4201_serdes_option_apply(struct phy_device *phydev, int opt)
{
	int val;

	val = phy_read_mmd(phydev, JL4201_DEV_SERDES, JL4201_SERDES_OPTION);
	if (val < 0)
		return val;

	if ((val & 0x3f) == opt)
		return 0;

	return phy_write_mmd(phydev, JL4201_DEV_SERDES, JL4201_SERDES_OPTION,
			     (val & ~0x3f) | opt);
}

static int jl4201_config_init(struct phy_device *phydev)
{
	int ret;

	phydev->phy_id = JL4201_PHY_ID;

	/*
	 * The vendor interface_mode_set() power-cycles the PHY around the
	 * serdes option write (enable_set 0 -> write option -> enable_set 1,
	 * where enable_set toggles the BMCR power-down bit); replicate that
	 * with the standard suspend/resume helpers.
	 */
	ret = genphy_suspend(phydev);
	if (ret)
		return ret;

	ret = jl4201_serdes_option_apply(phydev,
					 JL4201_SERDES_OPT_2500BX_SGMII);
	if (ret)
		return ret;

	return genphy_resume(phydev);
}

static int jl4201_read_status(struct phy_device *phydev)
{
	return genphy_c45_read_status(phydev);
}

static struct phy_driver jl4201_drivers[] = { {
	PHY_ID_MATCH_MODEL(JL4201_PHY_ID),
	.name			= "JLSemi JL4201",
	.match_phy_device	= jl4201_match_phy_device,
	.config_init		= jl4201_config_init,
	.config_aneg		= genphy_config_aneg,
	.read_status		= jl4201_read_status,
	.suspend		= genphy_suspend,
	.resume			= genphy_resume,
} };

module_phy_driver(jl4201_drivers);

static struct mdio_device_id __maybe_unused jl4201_tbl[] = {
	{ JL4201_PHY_ID, JL4201_PHY_ID_MASK },
	{ }
};

MODULE_DEVICE_TABLE(mdio, jl4201_tbl);
MODULE_DESCRIPTION("JLSemi JL4201 2.5G PHY driver (C45-only)");
MODULE_LICENSE("GPL");

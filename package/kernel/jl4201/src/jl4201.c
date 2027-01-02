// SPDX-License-Identifier: GPL-2.0-only
/*
 * JLSemi JL4201 2.5Gbps Ethernet PHY driver (C45-only).
 *
 * On G100L-17N5 the lan1 2.5G RJ45 port hangs off the ZX279201
 * companion XMAC3, with a JL4201 (0x937c4050) at mdio0 addr 1.
 *
 * Vendor probe sequence (reverse-engineered from jl4201.ko 0x9540):
 *   bsp_xgphy_reset(1, 0)         assert reset on GPIO16
 *   udelay-loop x51 (~0.8s)
 *   bsp_xgphy_reset(0, 0)         release reset
 *   udelay-loop x301 (~4.8s)
 *   then MDIO reads work (ID 0x937c/0x4050)
 *
 * The ZWRT mdio driver's 50ms reset pulse is far too short - the chip
 * needs ~1s assertion and ~5s recovery before MDIO responds.
 *
 * Quirks:
 *  - C45-only: the device never answers C22 frames
 *  - phylib creates the phy_device from the c45 DT node but the
 *    boot-time ID read returns 0 (chip still down), so the driver
 *    matches by live C45 ID read
 *  - the serdes option lives at dev 30 reg 0x697a (low 6 bits); the
 *    vendor writes option 1 (2500BASE-X + SGMII) before the copper
 *    ANEG runs
 */

#include <linux/module.h>
#include <linux/phy.h>
#include <linux/gpio.h>
#include <linux/delay.h>

#define JL4201_PHY_ID			0x937c4050
#define JL4201_PHY_ID_MASK		0xffffffff

#define JL4201_DEV_SERDES		30
#define JL4201_SERDES_OPTION		0x697a
#define JL4201_SERDES_OPT_2500BX_SGMII	1

#define JL4201_RESET_GPIO		16
#define JL4201_RESET_ASSERT_MS		800
#define JL4201_RESET_RELEASE_MS		4800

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

static void jl4201_reset_cycle(void)
{
	struct gpio_desc *rst;

	rst = gpio_to_desc(JL4201_RESET_GPIO);
	if (!rst)
		return;

	/* assert reset (low) */
	gpiod_set_raw_value_cansleep(rst, 0);
	msleep(JL4201_RESET_ASSERT_MS);

	/* release reset (high) */
	gpiod_set_raw_value_cansleep(rst, 1);
	msleep(JL4201_RESET_RELEASE_MS);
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

	jl4201_reset_cycle();

	ret = jl4201_serdes_option_apply(phydev,
					 JL4201_SERDES_OPT_2500BX_SGMII);
	if (ret)
		return ret;

	return 0;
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

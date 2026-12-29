// SPDX-License-Identifier: GPL-2.0-only
/* One-shot, uncalibrated diagnostics. No UX3326 configuration writes. */
#include <linux/i2c.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/unaligned.h>

#define UX_COMPAT "zte,g7615-ct105-ux3326"

static int g7615_ux_read(struct i2c_client *client, u8 reg, u8 *val)
{
	struct i2c_msg msgs[] = {
		{ .addr = client->addr, .len = 1, .buf = &reg },
		{ .addr = client->addr, .flags = I2C_M_RD, .len = 1, .buf = val },
	};
	int ret;

	ret = i2c_transfer(client->adapter, msgs, ARRAY_SIZE(msgs));
	if (ret < 0)
		return ret;
	return ret == ARRAY_SIZE(msgs) ? 0 : -EIO;
}

static int g7615_ux_probe(struct i2c_client *client)
{
	struct device *dev = &client->dev;
	struct resource res;
	u8 raw[8];
	int i, ret;

	if (of_address_to_resource(client->adapter->dev.of_node, 0, &res) ||
	    res.start != 0x14f04000 ||
	    !of_device_is_compatible(dev->of_node, UX_COMPAT) ||
	    client->addr != 0x60 || client->flags & I2C_CLIENT_TEN)
		return -ENODEV;
	if (!i2c_check_functionality(client->adapter, I2C_FUNC_I2C))
		return -EOPNOTSUPP;

	for (i = 0; i < ARRAY_SIZE(raw); i++) {
		ret = g7615_ux_read(client, 0x2e + i, &raw[i]);
		if (ret)
			return dev_err_probe(dev, ret, "DDM read failed\n");
	}
	if (!memchr_inv(raw, 0, sizeof(raw)) ||
	    !memchr_inv(raw, 0xff, sizeof(raw)))
		return -EIO;

	dev_info(dev, "UX3326 raw temperature=%04x supply=%04x bias=%04x power=%04x\n",
		 get_unaligned_be16(raw), get_unaligned_be16(raw + 2),
		 get_unaligned_be16(raw + 4), get_unaligned_be16(raw + 6));
	return 0;
}

static const struct of_device_id g7615_ux_of[] = {
	{ .compatible = UX_COMPAT },
	{}
};
MODULE_DEVICE_TABLE(of, g7615_ux_of);

static struct i2c_driver g7615_ux_driver = {
	.driver = {
		.name = "g7615-ux3326",
		.of_match_table = g7615_ux_of,
	},
	.probe = g7615_ux_probe,
};
module_i2c_driver(g7615_ux_driver);

MODULE_DESCRIPTION("G7615 CT VID 105 downstream UX3326 raw diagnostics");
MODULE_LICENSE("GPL");

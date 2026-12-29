// SPDX-License-Identifier: GPL-2.0-only
/* G7615 V1 CT VID 105 external Pango FPGA. No optical TX control. */
#include <crypto/sha2.h>
#include <linux/delay.h>
#include <linux/firmware.h>
#include <linux/gpio/consumer.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/spi/spi.h>
#include <linux/unaligned.h>

#define G7615_FW "zte/g7615/pg2l100h-zg.bin"
#define G7615_COMPAT "zte,g7615-ct105-fpga"

static bool load;
module_param(load, bool, 0400);
MODULE_PARM_DESC(load, "Configure the FPGA at probe (default: status reads only)");

/* Only the image used for the documented TX-inhibited boot. */
static const u8 zg_digest[SHA256_DIGEST_SIZE] = {
	0xfc, 0xf0, 0x18, 0xaf, 0x25, 0x82, 0xe8, 0x3d,
	0x19, 0xa5, 0x6c, 0x21, 0x07, 0xa3, 0x20, 0xd3,
	0xcc, 0x4a, 0x98, 0x97, 0x49, 0x13, 0x57, 0xb8,
	0x30, 0xa9, 0x56, 0xee, 0x4a, 0xc1, 0x14, 0xd1,
};

/* SSP0 uses a two-byte word address, a dummy byte and a BE32 reply. */
static int g7615_read(struct spi_device *spi, u16 reg, u32 *value)
{
	u8 *buf = spi_get_drvdata(spi);
	struct spi_transfer xfer = {
		.tx_buf = buf,
		.rx_buf = buf + 8,
		.len = 7,
		.bits_per_word = 8,
		.speed_hz = 1000000,
	};
	int ret;

	put_unaligned_be16(reg, buf);
	ret = spi_sync_transfer(spi, &xfer, 1);
	if (!ret)
		*value = get_unaligned_be32(buf + 11);

	return ret;
}

static int g7615_check(struct spi_device *spi)
{
	u32 ver, again, init, done, tx;
	int ret;

	/* p2-3 belongs to upstream pon_ben. Never request a DONE GPIO. */
	ret = g7615_read(spi, 0x4400, &tx);
	if (ret)
		return ret;
	if ((tx & 3) != 1)
		return -EPERM;
	ret = g7615_read(spi, 0, &ver);
	if (ret)
		return ret;
	ret = g7615_read(spi, 0, &again);
	if (ret)
		return ret;
	if (!ver || ver == U32_MAX || ver != again)
		return -EIO;
	ret = g7615_read(spi, 0x0005, &init);
	if (ret)
		return ret;
	ret = g7615_read(spi, 0x4035, &done);
	if (ret)
		return ret;
	if ((init & 0x15) != 0x15 || !(done & BIT(0)))
		return -EIO;

	dev_info(&spi->dev, "FPGA version %#x init %#x GPON %#x TX config %#x\n",
		 ver, init, done, tx);
	return 0;
}

static int g7615_stream(struct gpio_desc *din, struct gpio_desc *clk,
			 const struct firmware *fw)
{
	size_t i;
	int bit, ret;

	for (i = 0; i < fw->size; i++) {
		for (bit = 7; bit >= 0; bit--) {
			ret = gpiod_set_value(din, !!(fw->data[i] & BIT(bit)));
			if (ret)
				return ret;
			ret = gpiod_set_value(clk, 1);
			if (ret)
				return ret;
			ret = gpiod_set_value(clk, 0);
			if (ret)
				return ret;
		}
		if (!(i & 0xfff))
			cond_resched();
	}
	return 0;
}

static int g7615_configure(struct spi_device *spi, const struct firmware *fw)
{
	struct device *dev = &spi->dev;
	struct gpio_desc *prog, *clk, *din;
	u8 digest[SHA256_DIGEST_SIZE];
	int ret;

	if (fw->size != 3789476)
		return -EINVAL;
	sha256(fw->data, fw->size, digest);
	if (memcmp(digest, zg_digest, sizeof(digest)))
		return -EBADMSG;

	prog = devm_gpiod_get(dev, "prog", GPIOD_ASIS);
	if (IS_ERR(prog))
		return PTR_ERR(prog);
	clk = devm_gpiod_get(dev, "cclk", GPIOD_ASIS);
	if (IS_ERR(clk))
		return PTR_ERR(clk);
	din = devm_gpiod_get(dev, "din", GPIOD_ASIS);
	if (IS_ERR(din))
		return PTR_ERR(din);
	if (!gpiod_is_active_low(prog) || gpiod_is_active_low(clk) ||
	    gpiod_is_active_low(din) || gpiod_cansleep(prog) ||
	    gpiod_cansleep(clk) || gpiod_cansleep(din))
		return -EINVAL;

	/* Assert active-low PROG_B while setting up the serial lines. */
	ret = gpiod_direction_output(prog, 1);
	if (ret)
		return ret;
	ret = gpiod_direction_output(clk, 0);
	if (ret)
		return ret;
	ret = gpiod_direction_output(din, 1);
	if (ret)
		return ret;
	usleep_range(10000, 11000);
	ret = gpiod_set_value(prog, 0);
	if (ret)
		return ret;
	msleep(100);
	ret = g7615_stream(din, clk, fw);
	if (!ret) {
		msleep(50);
		ret = g7615_check(spi);
	}
	if (ret && gpiod_set_value(prog, 1))
		dev_err(dev, "failed to reassert PROG_B\n");
	return ret;
}

static int g7615_probe(struct spi_device *spi)
{
	struct device *dev = &spi->dev;
	struct resource res;
	const struct firmware *fw;
	u8 *buf;
	int ret;

	if (of_address_to_resource(spi->controller->dev.of_node, 0, &res) ||
	    res.start != 0x14f05000 ||
	    !of_device_is_compatible(dev->of_node, G7615_COMPAT) ||
	    spi_get_chipselect(spi, 0) != 0 || spi->mode != SPI_MODE_0 ||
	    spi->max_speed_hz != 1000000)
		return -EINVAL;

	buf = devm_kzalloc(dev, 16, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	spi_set_drvdata(spi, buf);
	if (!load)
		return g7615_check(spi);

	ret = request_firmware_direct(&fw, G7615_FW, dev);
	if (ret)
		return dev_err_probe(dev, ret, "missing %s\n", G7615_FW);
	ret = g7615_configure(spi, fw);
	release_firmware(fw);
	if (ret)
		return dev_err_probe(dev, ret, "FPGA configuration failed\n");
	return 0;
}

static const struct of_device_id g7615_of[] = {
	{ .compatible = G7615_COMPAT },
	{}
};
MODULE_DEVICE_TABLE(of, g7615_of);

static const struct spi_device_id g7615_ids[] = {
	{ "g7615-ct105-fpga" },
	{}
};
MODULE_DEVICE_TABLE(spi, g7615_ids);

static struct spi_driver g7615_driver = {
	.driver = {
		.name = "g7615-fpga",
		.of_match_table = g7615_of,
	},
	.id_table = g7615_ids,
	.probe = g7615_probe,
};
module_spi_driver(g7615_driver);

MODULE_DESCRIPTION("G7615 CT VID 105 downstream FPGA configuration and status");
MODULE_LICENSE("GPL");

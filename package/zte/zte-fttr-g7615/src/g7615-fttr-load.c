// SPDX-License-Identifier: GPL-2.0-only
/*
 * g7615-fttr-load - bring up the G7615 V1 (ZX279132) FTTR downlink.
 *
 * 1. Load the downlink config FPGA bitstream through SSP1 (spi1.0):
 *      GPIO63 FPGA_CFG_PROG_B pulse (1 -> 0 -> 1), then write
 *      fpga_firmware_zg_5.bin (fpgatype 3) in 16-byte FIFO chunks,
 *      then check GPIO28 FPGA_CFG_DONE == 1.
 * 2. Reset the UX3326 BOSA (GPIO52 BOB_CHIP_RESET, GPIO53 GPIO_BOB_EN)
 *      and push the first 0x28 bytes of bob_ux3326.bin to i2c1 @ 0x60.
 *
 * Register map reverse engineered from the stock 4.19 bspdriver.ko /
 * fpga_download.ko / UX3326.ko modules.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <linux/i2c-dev.h>
#include <linux/spi/spidev.h>

#define GPIO_FPGA_PROG_B	63	/* FPGA_CFG_PROG_B, gpio3.15 */
#define GPIO_FPGA_DONE		28	/* FPGA_CFG_DONE,   gpio1.12 */
#define GPIO_FPGA_RST_N		66	/* FPGA_RST_N,      gpio4.2  */
#define GPIO_BOB_RST		52	/* BOB_CHIP_RESET,  gpio3.4  */
#define GPIO_BOB_EN		53	/* GPIO_BOB_EN,     gpio3.5  */

#define FPGA_FW_DEFAULT		"/usr/lib/firmware/fpga_firmware_zg_5.bin"
#define BOB_CAL_DEFAULT		"/etc/zte-fttr-g7615/bob_ux3326.bin"
#define SPI_DEV_DEFAULT		"/dev/spidev1.0"
#define I2C_DEV_DEFAULT		"/dev/i2c-1"

#define SPI_CHUNK		16	/* zx279133 SSP FIFO depth */
#define BOB_ADDR		0x60	/* UX3326 7-bit i2c address */
#define BOB_CAL_BYTES		0x28	/* calibration block written to regs 0..0x27 */

static int verbose = 1;

static void msg(const char *fmt, ...)
{
	va_list ap;

	if (!verbose)
		return;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
}

/* ---------------- sysfs GPIO helpers ---------------- */

static int gpio_export(int gpio)
{
	char path[64], num[16];
	int fd, n;

	snprintf(path, sizeof(path), "/sys/class/gpio/gpio%d", gpio);
	if (access(path, F_OK) == 0)
		return 0;

	fd = open("/sys/class/gpio/export", O_WRONLY);
	if (fd < 0) {
		fprintf(stderr, "export gpio%d: %s\n", gpio, strerror(errno));
		return -1;
	}
	n = snprintf(num, sizeof(num), "%d", gpio);
	if (write(fd, num, n) != n) {
		fprintf(stderr, "export gpio%d: %s\n", gpio, strerror(errno));
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

static int gpio_set_dir(int gpio, int out)
{
	char path[64];
	int fd, ret;

	snprintf(path, sizeof(path), "/sys/class/gpio/gpio%d/direction", gpio);
	fd = open(path, O_WRONLY);
	if (fd < 0)
		return -1;
	ret = write(fd, out ? "out" : "in", out ? 3 : 2) > 0 ? 0 : -1;
	close(fd);
	return ret;
}

static int gpio_write(int gpio, int val)
{
	char path[64];
	int fd, ret;

	snprintf(path, sizeof(path), "/sys/class/gpio/gpio%d/value", gpio);
	fd = open(path, O_WRONLY);
	if (fd < 0)
		return -1;
	ret = write(fd, val ? "1" : "0", 1) == 1 ? 0 : -1;
	close(fd);
	return ret;
}

static int gpio_read(int gpio)
{
	char path[64], c;
	int fd;

	snprintf(path, sizeof(path), "/sys/class/gpio/gpio%d/value", gpio);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	if (read(fd, &c, 1) != 1) {
		close(fd);
		return -1;
	}
	close(fd);
	return c == '1';
}

/* ---------------- FPGA bitstream load ---------------- */

static int spi_write_chunks(int fd, const uint8_t *buf, size_t len,
			    uint32_t speed_hz)
{
	size_t off;

	for (off = 0; off < len; off += SPI_CHUNK) {
		size_t n = len - off < SPI_CHUNK ? len - off : SPI_CHUNK;
		struct spi_ioc_transfer tr;

		memset(&tr, 0, sizeof(tr));
		tr.tx_buf = (unsigned long)(buf + off);
		tr.len = (uint32_t)n;
		tr.speed_hz = speed_hz;
		tr.bits_per_word = 8;
		if (ioctl(fd, SPI_IOC_MESSAGE(1), &tr) < 0) {
			fprintf(stderr, "spi write at 0x%zx: %s\n", off,
				strerror(errno));
			return -1;
		}
	}
	return 0;
}

static int fpga_load(const char *fw_path, const char *spi_dev,
		     uint32_t speed_hz)
{
	uint8_t *fw = NULL;
	struct stat st;
	FILE *f = NULL;
	int fd = -1, ret = -1, done;
	uint8_t mode = 0, bits = 8;

	/* release FPGA reset, then pulse PROG_B (1 -> 0 -> 1) */
	if (gpio_export(GPIO_FPGA_RST_N) == 0) {
		gpio_set_dir(GPIO_FPGA_RST_N, 1);
		gpio_write(GPIO_FPGA_RST_N, 1);
	}
	if (gpio_export(GPIO_FPGA_PROG_B) < 0 ||
	    gpio_set_dir(GPIO_FPGA_PROG_B, 1) < 0) {
		fprintf(stderr, "gpio%d (PROG_B) unavailable\n", GPIO_FPGA_PROG_B);
		return -1;
	}
	gpio_write(GPIO_FPGA_PROG_B, 1);
	usleep(10000);
	gpio_write(GPIO_FPGA_PROG_B, 0);
	usleep(10000);
	gpio_write(GPIO_FPGA_PROG_B, 1);
	usleep(10000);

	f = fopen(fw_path, "rb");
	if (!f) {
		fprintf(stderr, "open %s: %s\n", fw_path, strerror(errno));
		return -1;
	}
	if (fstat(fileno(f), &st) < 0 || st.st_size <= 0 ||
	    st.st_size > (8 << 20)) {
		fprintf(stderr, "%s: bad size\n", fw_path);
		goto out;
	}
	fw = malloc(st.st_size);
	if (!fw || fread(fw, 1, st.st_size, f) != (size_t)st.st_size) {
		fprintf(stderr, "%s: read failed\n", fw_path);
		goto out;
	}
	msg("fpga: %s, %ld bytes\n", fw_path, (long)st.st_size);

	fd = open(spi_dev, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\n", spi_dev, strerror(errno));
		goto out;
	}
	if (ioctl(fd, SPI_IOC_WR_MODE, &mode) < 0 ||
	    ioctl(fd, SPI_IOC_WR_BITS_PER_WORD, &bits) < 0 ||
	    ioctl(fd, SPI_IOC_WR_MAX_SPEED_HZ, &speed_hz) < 0) {
		fprintf(stderr, "%s: spi setup failed: %s\n", spi_dev,
			strerror(errno));
		goto out;
	}
	if (spi_write_chunks(fd, fw, st.st_size, speed_hz) < 0)
		goto out;

	usleep(10000);
	done = gpio_read(GPIO_FPGA_DONE);
	if (done != 1) {
		fprintf(stderr, "fpga: DONE=%d, bitstream not loaded\n", done);
		goto out;
	}
	msg("fpga: DONE=1, bitstream loaded\n");
	ret = 0;
out:
	if (fd >= 0)
		close(fd);
	if (f)
		fclose(f);
	free(fw);
	return ret;
}

/* ---------------- UX3326 BOSA init ---------------- */

static int i2c_write_block(int fd, uint8_t addr, uint8_t reg,
			   const uint8_t *buf, int len)
{
	uint8_t tmp[64];

	if (len + 1 > (int)sizeof(tmp))
		return -1;
	tmp[0] = reg;
	memcpy(tmp + 1, buf, len);
	if (ioctl(fd, I2C_SLAVE, addr) < 0)
		return -1;
	return write(fd, tmp, len + 1) == len + 1 ? 0 : -1;
}

static int i2c_read_reg(int fd, uint8_t addr, uint8_t reg)
{
	uint8_t val;

	if (ioctl(fd, I2C_SLAVE, addr) < 0)
		return -1;
	if (write(fd, &reg, 1) != 1)
		return -1;
	if (read(fd, &val, 1) != 1)
		return -1;
	return val;
}

static int ux3326_init(const char *cal_path, const char *i2c_dev)
{
	uint8_t cal[BOB_CAL_BYTES];
	FILE *f;
	int fd = -1, ret = -1, v;

	/* BoB power enable + chip reset */
	if (gpio_export(GPIO_BOB_EN) == 0) {
		gpio_set_dir(GPIO_BOB_EN, 1);
		gpio_write(GPIO_BOB_EN, 1);
	}
	if (gpio_export(GPIO_BOB_RST) < 0 ||
	    gpio_set_dir(GPIO_BOB_RST, 1) < 0) {
		fprintf(stderr, "gpio%d (BOB_CHIP_RESET) unavailable\n",
			GPIO_BOB_RST);
		return -1;
	}
	gpio_write(GPIO_BOB_RST, 1);
	usleep(20000);
	gpio_write(GPIO_BOB_RST, 0);
	usleep(20000);

	fd = open(i2c_dev, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\n", i2c_dev, strerror(errno));
		return -1;
	}
	v = i2c_read_reg(fd, BOB_ADDR, 0x00);
	if (v < 0) {
		fprintf(stderr, "ux3326: no response at 0x%02x\n", BOB_ADDR);
		goto out;
	}
	if (v == 0xff) {
		fprintf(stderr, "ux3326: probe returned 0xff\n");
		goto out;
	}
	msg("ux3326: present, reg0=0x%02x\n", v);

	f = fopen(cal_path, "rb");
	if (!f) {
		fprintf(stderr, "open %s: %s\n", cal_path, strerror(errno));
		goto out;
	}
	if (fread(cal, 1, sizeof(cal), f) != sizeof(cal)) {
		fprintf(stderr, "%s: short read\n", cal_path);
		fclose(f);
		goto out;
	}
	fclose(f);
	if (i2c_write_block(fd, BOB_ADDR, 0x00, cal, sizeof(cal)) < 0) {
		fprintf(stderr, "ux3326: calibration write failed: %s\n",
			strerror(errno));
		goto out;
	}
	msg("ux3326: calibration written (%d bytes)\n", (int)sizeof(cal));
	ret = 0;
out:
	if (fd >= 0)
		close(fd);
	return ret;
}

int main(int argc, char **argv)
{
	const char *fw = FPGA_FW_DEFAULT;
	const char *cal = BOB_CAL_DEFAULT;
	const char *spi_dev = SPI_DEV_DEFAULT;
	const char *i2c_dev = I2C_DEV_DEFAULT;
	uint32_t speed = 8000000;
	int i, do_fpga = 1, do_bob = 1, ret = 0;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-q"))
			verbose = 0;
		else if (!strcmp(argv[i], "--no-fpga"))
			do_fpga = 0;
		else if (!strcmp(argv[i], "--no-bob"))
			do_bob = 0;
		else if (!strcmp(argv[i], "-s") && i + 1 < argc)
			speed = strtoul(argv[++i], NULL, 0);
		else if (!strcmp(argv[i], "-f") && i + 1 < argc)
			fw = argv[++i];
		else if (!strcmp(argv[i], "-c") && i + 1 < argc)
			cal = argv[++i];
		else if (!strcmp(argv[i], "-h")) {
			fprintf(stderr,
				"usage: %s [-q] [--no-fpga] [--no-bob] [-s hz] [-f fw] [-c cal]\n",
				argv[0]);
			return 0;
		}
	}

	if (do_fpga && fpga_load(fw, spi_dev, speed) < 0)
		ret = 1;
	if (do_bob && ux3326_init(cal, i2c_dev) < 0)
		ret = 1;
	return ret;
}

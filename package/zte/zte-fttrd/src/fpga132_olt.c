/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ZTE ZX279132 Downstream FTTR External SRAM FPGA OLT Hardware Abstraction Layer
 * (G7615 V1, G7615A, CMDC/ZTE HX5-FM1Pro, G100, G301)
 *
 * Interacts with the open-source ZX279132 FPGA peripheral char/sysfs ABI
 * (package/kernel/g7615-fttr):
 *  - 16-byte struct fpga132_kreq, 7-byte read (0x35) & 7-byte write (0x36) with
 *    trailing latch clock byte, plus _IOWR('z', 0x37, uint32_t) laser lease
 *  - 15-bit FPGA word register space (0x0000..0x4eff): native 1.244G CDR
 *    receiver, Mod 3 0x0807 gii_cfg=0x3 2.5G GMII bridge enable, Mod 1
 *    0x0102..0x0106 ETH_WRAP, Mod 4 0x2005..0x2313 URSM, Mod 5 0x4030..0x4eff
 *    GREG/GURX/GDTX/TDMDBA.
 *
 * Zero ZX279201 (zx201_olt.c) ASIC code or 25-bit <<7 SPI framing is used here.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "fpga132_olt.h"

#ifndef FPGA132_SYSFS_DIR
#define FPGA132_SYSFS_DIR	"/sys/class/misc/peripheral/device"
#endif
#ifndef FPGA132_PERIPH_DEV
#define FPGA132_PERIPH_DEV	"/dev/peripheral"
#endif
#ifndef FPGA132_DBA_SAVE
#define FPGA132_DBA_SAVE	"/var/run/zte-fttrd.fpga132-dba-hw.orig"
#endif
#ifndef FPGA132_DBA_GUARD
#define FPGA132_DBA_GUARD	"/etc/zte_fttr.fpga132_hw_dba.arming"
#endif

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static uint32_t get_le32_val(uint32_t raw_le)
{
	const uint8_t *b = (const uint8_t *)&raw_le;

	return (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
	       ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

static bool read_trim_file(const char *path, char *buf, size_t sz)
{
	int fd;
	ssize_t n;

	if (!sz)
		return false;
	buf[0] = '\0';
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	n = read(fd, buf, sz - 1U);
	close(fd);
	if (n <= 0)
		return false;
	buf[n] = '\0';
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
			 buf[n - 1] == ' ' || buf[n - 1] == '\t'))
		buf[--n] = '\0';
	return n > 0;
}

bool fpga132_detect_platform(void)
{
	char buf[64];

	if (read_trim_file(FPGA132_SYSFS_DIR "/olt_type", buf, sizeof(buf)) &&
	    strcmp(buf, "zx279132-fpga") == 0)
		return true;
	if (access("/sys/firmware/devicetree/base/soc/spi@14f05000/fpga-olt@0/compatible",
		   F_OK) == 0 ||
	    access("/proc/device-tree/soc/spi@14f05000/fpga-olt@0/compatible",
		   F_OK) == 0)
		return true;
	return false;
}

static int64_t fpga132_xadc_raw_to_mc(uint32_t raw)
{
	return (((int64_t)(raw >> 20) * 503975LL) >> 12) - 273150LL;
}

void fpga132_refresh_sysfs_telemetry(struct fttr_ctx *ctx)
{
	char buf[64];

	if (!read_trim_file(FPGA132_SYSFS_DIR "/fpga_state",
			    ctx->fpga_state, sizeof(ctx->fpga_state))) {
		if (!ctx->fpga_state[0])
			snprintf(ctx->fpga_state, sizeof(ctx->fpga_state),
				 ctx->hw_ready ? "ready" : "missing_bitstream");
	}
	if (!read_trim_file(FPGA132_SYSFS_DIR "/fpga_vendor",
			    ctx->fpga_vendor, sizeof(ctx->fpga_vendor))) {
		if (!ctx->fpga_vendor[0])
			snprintf(ctx->fpga_vendor, sizeof(ctx->fpga_vendor), "none");
	}
	if (!read_trim_file(FPGA132_SYSFS_DIR "/fpga_version",
			    ctx->fpga_version_str, sizeof(ctx->fpga_version_str))) {
		if (!ctx->fpga_version_str[0])
			snprintf(ctx->fpga_version_str, sizeof(ctx->fpga_version_str),
				 "0x%08x", ctx->chip_id);
	}
	if (!read_trim_file(FPGA132_SYSFS_DIR "/fpga_uid",
			    ctx->fpga_uid_str, sizeof(ctx->fpga_uid_str))) {
		if (!ctx->fpga_uid_str[0])
			snprintf(ctx->fpga_uid_str, sizeof(ctx->fpga_uid_str),
				 "000000000000000000000000");
	}
	if (read_trim_file(FPGA132_SYSFS_DIR "/fpga_temp_mc", buf, sizeof(buf))) {
		char *end = NULL;
		long mc = strtol(buf, &end, 10);

		if (end && *end == '\0' && mc > -100000L && mc < 200000L) {
			ctx->fpga_temp_mc = (int32_t)mc;
			ctx->fpga_temp_valid = true;
			return;
		}
	}
	if (ctx->hw_ready && ctx->periph_fd >= 0) {
		uint32_t raw = 0;

		if (fpga132_reg_read(ctx, FPGA132_REG_XADC_TEMP, &raw) == 0 &&
		    raw != 0U && raw != 0xffffffffU) {
			ctx->fpga_temp_mc = (int32_t)fpga132_xadc_raw_to_mc(raw);
			ctx->fpga_temp_valid = true;
			return;
		}
	}
	ctx->fpga_temp_valid = false;
}

int fpga132_reg_read(struct fttr_ctx *ctx, uint32_t reg, uint32_t *val)
{
	struct fpga132_kreq req;

	if (!val)
		return -EINVAL;
	if (ctx->periph_fd < 0)
		return -EBADF;
	if (reg > FPGA132_MAX_REG)
		return -EACCES;

	memset(&req, 0, sizeof(req));
	req.frame[0] = (uint8_t)((reg >> 8) & 0x7fU);
	req.frame[1] = (uint8_t)(reg & 0xffU);
	req.frame[2] = 0x00U; /* Mandatory turnaround dummy byte */
	if (ioctl(ctx->periph_fd, FPGA132_IOC_READ, &req) < 0)
		return -errno;

	*val = get_le32_val(req.val_le);
	return 0;
}

int fpga132_reg_write(struct fttr_ctx *ctx, uint32_t reg, uint32_t val)
{
	struct fpga132_kreq req;

	if (ctx->periph_fd < 0)
		return -EBADF;
	if (reg > FPGA132_MAX_REG)
		return -EACCES;

	memset(&req, 0, sizeof(req));
	req.frame[0] = (uint8_t)(0x80U | ((reg >> 8) & 0x7fU));
	req.frame[1] = (uint8_t)(reg & 0xffU);
	put_be32(&req.frame[2], val);
	req.frame[6] = 0x00U; /* Mandatory 7th trailing SPI latch clock byte */
	return ioctl(ctx->periph_fd, FPGA132_IOC_WRITE, &req) < 0 ? -errno : 0;
}

static int fpga132_write_checked(struct fttr_ctx *ctx, uint32_t reg,
				 uint32_t val, uint32_t expected_ver,
				 const char *name)
{
	uint32_t ver_now = 0;
	int rc = fpga132_reg_write(ctx, reg, val);

	if (rc < 0) {
		fprintf(stderr, "zte-fttrd: fpga132 write FAILED reg=0x%04x (%s) val=0x%08x rc=%d\n",
			reg, name, val, rc);
		return rc;
	}
	if (fpga132_reg_read(ctx, FPGA132_REG_VERSION_DATA, &ver_now) < 0 ||
	    ver_now != expected_ver) {
		fprintf(stderr, "zte-fttrd: fpga132 SPI health lost after reg=0x%04x (%s) ver=0x%08x->0x%08x\n",
			reg, name, expected_ver, ver_now);
		return -EIO;
	}
	return 0;
}

static int fpga132_rmw_checked(struct fttr_ctx *ctx, uint32_t reg,
			       uint32_t mask, uint32_t val,
			       uint32_t expected_ver, const char *name)
{
	uint32_t cur = 0;

	if (fpga132_reg_read(ctx, reg, &cur) < 0)
		return -EIO;
	return fpga132_write_checked(ctx, reg, (cur & ~mask) | (val & mask),
				     expected_ver, name);
}

static int fpga132_rmw(struct fttr_ctx *ctx, uint32_t reg, uint32_t mask,
		       uint32_t val)
{
	uint32_t cur = 0;

	if (fpga132_reg_read(ctx, reg, &cur) < 0)
		return -EIO;
	return fpga132_reg_write(ctx, reg, (cur & ~mask) | (val & mask));
}

int fpga132_olt_diag(void)
{
	static const struct {
		uint32_t reg;
		const char *name;
	} probes[] = {
		{ FPGA132_REG_VERSION_DATA, "version_data" },
		{ FPGA132_REG_INIT_STA, "init_sta" },
		{ FPGA132_REG_SERDES_RST_STA, "serdes_rst_sta" },
		{ FPGA132_REG_OPTICAL_STA, "optical_sta" },
		{ FPGA132_REG_XADC_TEMP, "xadc_temp" },
		{ FPGA132_REG_UID0, "fpga_uid0" },
		{ FPGA132_REG_UID1, "fpga_uid1" },
		{ FPGA132_REG_UID2, "fpga_uid2" },
		{ FPGA132_REG_OMCI_CFG_DAH, "omci_cfg_dah" },
		{ FPGA132_REG_OMCI_CFG_DAL_SAH, "omci_cfg_dal_sah" },
		{ FPGA132_REG_OMCI_CFG_SAL, "omci_cfg_sal" },
		{ FPGA132_REG_OMCI_CFG_TPID, "omci_cfg_tpid" },
		{ FPGA132_REG_ETH_CFG_TPID, "eth_cfg_tpid" },
		{ FPGA132_REG_XMAC_SOP_EOP_CNT, "xmac_sop_eop_cnt" },
		{ FPGA132_REG_PCS_STATUS_VEC, "pcs_status_vec" },
		{ FPGA132_REG_GII_CFG, "gii_cfg" },
		{ FPGA132_REG_2P5G_PKT_CNT, "2p5g_pkt_cnt" },
		{ FPGA132_REG_RSMCON_0, "rsmcon_0" },
		{ FPGA132_REG_MOPC_EN, "mopc_en" },
		{ FPGA132_REG_GPON_INIT_DONE, "gpon_initial_done" },
		{ FPGA132_REG_GREG_XGPON_SEL, "greg_xgpon_sel" },
		{ FPGA132_REG_GIANT_FRAME_EN, "giant_frame_en" },
		{ FPGA132_REG_OPT_CTRL_CFG, "opt_ctrl_cfg" },
		{ FPGA132_REG_URX_INIT_DONE, "urx_init_done" },
		{ FPGA132_REG_URX_TRDIS, "trdis" },
		{ FPGA132_REG_URX_RXCFG, "rxcfg" },
		{ FPGA132_REG_URX_ALARMCFG, "alarmcfg" },
		{ FPGA132_REG_URX_DEL_CFG0, "delcfg" },
		{ FPGA132_REG_URX_WIN_CFG, "wincfg" },
		{ FPGA132_REG_URX_PONRST, "ponrst" },
		{ FPGA132_REG_PLOAMU_ERR, "plm_crc_err_cnt" },
		{ FPGA132_REG_PLOAMU_OK, "plm_crc_ok_cnt" },
		{ FPGA132_REG_UGTC_BURST_CNT, "ugtc_burst_cnt" },
		{ FPGA132_REG_UGTC_PLOAM_CNT, "ugtc_ploam_cnt" },
		{ FPGA132_REG_UPPPFDTS, "upppfdts" },
		{ FPGA132_REG_DTX_TX_CFG, "dtx_tx_cfg" },
		{ FPGA132_REG_DTX_SUPERCNT, "dtx_supercnt" },
		{ FPGA132_REG_DTX_TX_STA, "dtx_tx_sta" },
		{ FPGA132_REG_DTX_PSYNC_CFG, "psync_cfg" },
		{ FPGA132_REG_PLOAMD_CTRL, "dplm_ctl" },
		{ FPGA132_REG_PLOAMD_STA, "cpu_sendplm_cnt" },
		{ FPGA132_REG_DBA_CBAC, "dba_cbac" },
		{ FPGA132_REG_DBA_TMCTRL, "dba_tmctrl" },
		{ FPGA132_REG_DBA_CBAS, "dba_cbas" },
		{ FPGA132_REG_DBA_CPU_CTRL, "dba_cpu_ctrl" },
		{ FPGA132_REG_DBA_CHS, "dba_chs" },
	};
	struct fttr_ctx tmp;

	memset(&tmp, 0, sizeof(tmp));
	tmp.is_fpga132 = true;
	tmp.periph_fd = -1;
	fpga132_refresh_sysfs_telemetry(&tmp);
	printf("=== ZX279132 External FPGA OLT Read-Only Diagnostic ===\n");
	printf("  fpga_state  = %s\n", tmp.fpga_state);
	printf("  fpga_vendor = %s\n", tmp.fpga_vendor);
	printf("  fpga_ver    = %s\n", tmp.fpga_version_str);
	printf("  fpga_uid    = %s\n", tmp.fpga_uid_str);
	if (tmp.fpga_temp_valid)
		printf("  fpga_temp   = %.2f C\n", (double)tmp.fpga_temp_mc / 1000.0);

	if (strcmp(tmp.fpga_state, "ready") != 0) {
		printf("  bitstream not loaded (STANDBY); skipping SPI0 register dump\n");
		return 0;
	}

	tmp.periph_fd = open(FPGA132_PERIPH_DEV, O_RDWR | O_CLOEXEC);
	if (tmp.periph_fd < 0) {
		fprintf(stderr, "fpga132_diag: open %s failed: %s\n",
			FPGA132_PERIPH_DEV, strerror(errno));
		return -errno;
	}
	for (size_t i = 0; i < sizeof(probes) / sizeof(probes[0]); i++) {
		uint32_t v = 0;
		int rc = fpga132_reg_read(&tmp, probes[i].reg, &v);

		if (rc == 0)
			printf("  0x%04x %-18s = 0x%08x\n",
			       probes[i].reg, probes[i].name, v);
		else
			printf("  0x%04x %-18s = ERR (%d)\n",
			       probes[i].reg, probes[i].name, rc);
	}
	close(tmp.periph_fd);
	return 0;
}

const char *fpga132_native_profile(const struct fttr_ctx *ctx)
{
	(void)ctx;
	return "fpga132";
}

/* Indirect table helpers over 15-bit FPP command/status/data words */
static int fpga132_ind_write1(struct fttr_ctx *ctx, uint32_t cmd_reg,
			      uint32_t sta_reg, uint32_t data0_reg,
			      uint32_t mem_id, uint32_t addr, uint32_t val)
{
	uint32_t cmd = ((mem_id & 0x0fU) << 20) | (addr & 0xfffffU);
	uint32_t sta = 0;

	if (fpga132_reg_write(ctx, cmd_reg, cmd) < 0 ||
	    fpga132_reg_write(ctx, data0_reg, val) < 0)
		return -EIO;
	for (int i = 0; i < 200; i++) {
		if (fpga132_reg_read(ctx, sta_reg, &sta) == 0 && (sta & 1U))
			return 0;
		usleep(20);
	}
	return -ETIMEDOUT;
}

static int fpga132_ind_write2(struct fttr_ctx *ctx, uint32_t cmd_reg,
			      uint32_t sta_reg, uint32_t data0_reg,
			      uint32_t data1_reg, uint32_t mem_id,
			      uint32_t addr, uint32_t hi, uint32_t lo)
{
	uint32_t cmd = ((mem_id & 0x0fU) << 20) | (addr & 0xfffffU);
	uint32_t sta = 0;

	if (fpga132_reg_write(ctx, cmd_reg, cmd) < 0 ||
	    fpga132_reg_write(ctx, data1_reg, hi) < 0 ||
	    fpga132_reg_write(ctx, data0_reg, lo) < 0)
		return -EIO;
	for (int i = 0; i < 200; i++) {
		if (fpga132_reg_read(ctx, sta_reg, &sta) == 0 && (sta & 1U))
			return 0;
		usleep(20);
	}
	return -ETIMEDOUT;
}

static int fpga132_ind_read1(struct fttr_ctx *ctx, uint32_t cmd_reg,
			     uint32_t sta_reg, uint32_t data0_reg,
			     uint32_t mem_id, uint32_t addr, uint32_t *val)
{
	uint32_t cmd = ZX201_URX_IND_RD | ((mem_id & 0x0fU) << 20) |
		       (addr & 0xfffffU);
	uint32_t sta = 0;

	if (fpga132_reg_write(ctx, cmd_reg, cmd) < 0)
		return -EIO;
	for (int i = 0; i < 200; i++) {
		if (fpga132_reg_read(ctx, sta_reg, &sta) == 0 && (sta & 1U))
			return fpga132_reg_read(ctx, data0_reg, val) < 0 ? -EIO : 0;
		usleep(20);
	}
	return -ETIMEDOUT;
}

static int fpga132_urx_read(struct fttr_ctx *ctx, uint32_t mem_id,
			    uint32_t addr, uint32_t *val)
{
	return fpga132_ind_read1(ctx, FPGA132_REG_URX_IND_CMD,
				 FPGA132_REG_URX_IND_STA,
				 FPGA132_REG_URX_IND_DATA0,
				 mem_id, addr, val);
}

static int fpga132_set_tcont_entry(struct fttr_ctx *ctx, uint16_t alloc_id,
				   uint8_t onu_id, bool enable)
{
	uint32_t val = (enable ? (1U << 8) : 0U) | (uint32_t)onu_id;

	return fpga132_ind_write1(ctx, FPGA132_REG_URX_IND_CMD,
				  FPGA132_REG_URX_IND_STA,
				  FPGA132_REG_URX_IND_DATA0,
				  ZX201_URX_MEM_TCONT, alloc_id, val);
}

static int fpga132_set_gem_dest(struct fttr_ctx *ctx, uint16_t gem_port,
				uint8_t dest)
{
	return fpga132_ind_write1(ctx, FPGA132_REG_URSM_IND_CMD,
				  FPGA132_REG_URSM_IND_STA,
				  FPGA132_REG_URSM_IND_DATA0,
				  0x01U, gem_port & 0x07ffU, dest & 0x7U);
}

static int fpga132_send_ploamd_checked(struct fttr_ctx *ctx, uint8_t onu_id,
				       uint8_t msg_id, const uint8_t payload[10],
				       uint32_t expected_ver)
{
	uint32_t d0 = ((uint32_t)onu_id << 24) | ((uint32_t)msg_id << 16) |
		      ((uint32_t)payload[0] << 8) | payload[1];
	uint32_t d1 = ((uint32_t)payload[2] << 24) | ((uint32_t)payload[3] << 16) |
		      ((uint32_t)payload[4] << 8) | payload[5];
	uint32_t d2 = ((uint32_t)payload[6] << 24) | ((uint32_t)payload[7] << 16) |
		      ((uint32_t)payload[8] << 8) | payload[9];

	if (fpga132_write_checked(ctx, FPGA132_REG_PLOAMD_DATA0, d0, expected_ver, "dplm_data0") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_PLOAMD_DATA1, d1, expected_ver, "dplm_data1") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_PLOAMD_DATA2, d2, expected_ver, "dplm_data2") < 0)
		return -EIO;
	return fpga132_write_checked(ctx, FPGA132_REG_PLOAMD_CTRL, 0x00000007U,
				     expected_ver, "dplm_ctl");
}

static int fpga132_send_ploamd(struct fttr_ctx *ctx, uint8_t onu_id,
			       uint8_t msg_id, const uint8_t payload[10])
{
	uint32_t ctl = 0;
	uint32_t d0 = ((uint32_t)onu_id << 24) | ((uint32_t)msg_id << 16) |
		      ((uint32_t)payload[0] << 8) | payload[1];
	uint32_t d1 = ((uint32_t)payload[2] << 24) | ((uint32_t)payload[3] << 16) |
		      ((uint32_t)payload[4] << 8) | payload[5];
	uint32_t d2 = ((uint32_t)payload[6] << 24) | ((uint32_t)payload[7] << 16) |
		      ((uint32_t)payload[8] << 8) | payload[9];

	for (int i = 0; i < 50; i++) {
		if (fpga132_reg_read(ctx, FPGA132_REG_PLOAMD_CTRL, &ctl) == 0 &&
		    !(ctl & 1U))
			break;
		usleep(200);
	}
	if (fpga132_reg_write(ctx, FPGA132_REG_PLOAMD_DATA0, d0) < 0 ||
	    fpga132_reg_write(ctx, FPGA132_REG_PLOAMD_DATA1, d1) < 0 ||
	    fpga132_reg_write(ctx, FPGA132_REG_PLOAMD_DATA2, d2) < 0)
		return -EIO;
	return fpga132_reg_write(ctx, FPGA132_REG_PLOAMD_CTRL, 0x00000007U);
}

static void fpga132_send_ploamd_repeat(struct fttr_ctx *ctx, uint8_t onu_id,
				       uint8_t msg_id, const uint8_t payload[10])
{
	(void)fpga132_send_ploamd(ctx, onu_id, msg_id, payload);
	usleep(500);
}

/* Kernel dead-man laser lease ioctl (_IOWR('z', 0x37, uint32_t)) */
static int fpga132_lease_ioctl(struct fttr_ctx *ctx, uint32_t ms)
{
	uint32_t arg = ms;

	if (ctx->periph_fd < 0)
		return -EBADF;
	return ioctl(ctx->periph_fd, FPGA132_IOC_LASER_LEASE, &arg) < 0 ? -errno : 0;
}

static void fpga132_lease_result(struct fttr_ctx *ctx, int rc)
{
	ctx->lease_fed_ms = fttr_mono_ms();
	if (rc == 0) {
		ctx->lease_state = FTTR_LEASE_ARMED;
		ctx->lease_err = 0;
		return;
	}
	if (rc == -ENOTTY) {
		ctx->lease_state = FTTR_LEASE_UNSUPPORTED;
		return;
	}
	if (rc == -ETIMEDOUT) {
		if (!ctx->lease_lost) {
			ctx->lease_lost = true;
			ctx->lease_forced++;
			fprintf(stderr, "zte-fttrd: fpga132 kernel lease expired, 1490nm laser forced off\n");
		}
		return;
	}
	ctx->lease_state = FTTR_LEASE_ERROR;
	ctx->lease_err = rc;
}

static void fpga132_lease_arm(struct fttr_ctx *ctx)
{
	if (ctx->lease_state == FTTR_LEASE_UNSUPPORTED || ctx->periph_fd < 0)
		return;
	fpga132_lease_result(ctx, fpga132_lease_ioctl(ctx, FTTR_LASER_LEASE_MS));
}

static void fpga132_lease_disarm(struct fttr_ctx *ctx)
{
	int rc;

	if (ctx->lease_state == FTTR_LEASE_UNSUPPORTED || ctx->periph_fd < 0)
		return;
	rc = fpga132_lease_ioctl(ctx, 0U);
	if (rc == -ENOTTY) {
		ctx->lease_state = FTTR_LEASE_UNSUPPORTED;
		return;
	}
	ctx->lease_state = FTTR_LEASE_IDLE;
	ctx->lease_err = 0;
	ctx->lease_lost = false;
}

void fpga132_laser_lease_feed(struct fttr_ctx *ctx)
{
	int64_t now;

	if (!ctx->laser_on || ctx->lease_lost || ctx->periph_fd < 0 ||
	    ctx->lease_state == FTTR_LEASE_UNSUPPORTED)
		return;
	now = fttr_mono_ms();
	if (ctx->lease_fed_ms && now - ctx->lease_fed_ms < FTTR_LASER_LEASE_GAP_MS)
		return;
	fpga132_lease_result(ctx, fpga132_lease_ioctl(ctx, FTTR_LASER_LEASE_MS));
}

const char *fpga132_laser_lease_name(const struct fttr_ctx *ctx)
{
	if (ctx->lease_lost)
		return "forced_off";
	switch (ctx->lease_state) {
	case FTTR_LEASE_ARMED: return "armed";
	case FTTR_LEASE_ERROR: return "error";
	case FTTR_LEASE_UNSUPPORTED: return "unsupported";
	default: return "idle";
	}
}

bool fpga132_olt_is_laser_dark(struct fttr_ctx *ctx, uint32_t *raw_out)
{
	uint32_t v = 0;

	if (ctx->periph_fd < 0)
		return false;
	if (fpga132_reg_read(ctx, FPGA132_REG_DTX_TX_CFG, &v) != 0)
		return false;
	if (raw_out)
		*raw_out = v;
	return (v & (FPGA132_DTX_TXEN | FPGA132_DTX_PONDIS_SOFT)) ==
	       FPGA132_DTX_PONDIS_SOFT;
}

int fpga132_olt_set_laser(struct fttr_ctx *ctx, bool on)
{
	uint32_t cur = 0, next;
	int rc;

	if (on && (!ctx->hw_ready || ctx->periph_fd < 0))
		return -ENODEV;

	if (ctx->periph_fd < 0) {
		ctx->laser_on = false;
		fpga132_led_update(ctx);
		return 0;
	}

	rc = fpga132_reg_read(ctx, FPGA132_REG_DTX_TX_CFG, &cur);
	if (rc < 0) {
		if (on)
			return rc;
		cur = FPGA132_DTX_LASER_OFF_SAFE;
	}
	if (on)
		next = (cur | FPGA132_DTX_LASER_ON_CFG) & ~0x09U;
	else if (cur == 0U || cur == 0xffffffffU)
		next = FPGA132_DTX_LASER_OFF_SAFE;
	else
		next = ((cur & ~FPGA132_DTX_TXEN) | FPGA132_DTX_PONDIS_SOFT | 0x04U);

	rc = fpga132_reg_write(ctx, FPGA132_REG_DTX_TX_CFG, next);
	if (rc < 0 && on)
		return rc;

	ctx->laser_on = on;
	if (!on) {
		ctx->dba_dark = true;
		for (int i = 0; i < FTTR_MAX_ONUS; i++)
			ctx->onus[i].los_armed = false;
	}
	if (on)
		fpga132_lease_arm(ctx);
	else if (rc == 0)
		fpga132_lease_disarm(ctx);

	fpga132_led_update(ctx);
	return rc;
}

/* 64-bit TDMDBA GPON BWmap entry */
#define FPGA132_BWM_FIRST_OF_BURST	(1U << 31)
#define FPGA132_BWM_LAST_OF_BURST	(1U << 30)
#define FPGA132_BWM_EMPTY_ACCESS	(1U << 29)
#define FPGA132_BWM_SN_ACCESS		(1U << 28)
#define FPGA132_BWM_RANG_ACCESS		(1U << 27)
#define FPGA132_BWM_RANG_WIN		(1U << 26)
#define FPGA132_BWM_END_OF_MAP		(1U << 25)
#define FPGA132_BWM_END_OF_FRM		(1U << 24)
#define FPGA132_BWM_PLOAM_EN		(1U << 10)

struct fpga132_bwm_entry {
	uint32_t hi;
	uint32_t lo;
};

static struct fpga132_bwm_entry fpga132_make_bwm(uint16_t alloc_id,
						 uint16_t start, uint16_t stop,
						 uint32_t flags)
{
	struct fpga132_bwm_entry e;

	e.hi = flags | (((uint32_t)alloc_id & 0xfffU) << 12);
	e.lo = ((uint32_t)start << 16) | (uint32_t)stop;
	return e;
}

static bool fpga132_dba_wait(struct fttr_ctx *ctx, uint32_t reg, uint32_t mask,
			     uint32_t want)
{
	uint32_t v = 0;

	for (int i = 0; i < 200; i++) {
		if (fpga132_reg_read(ctx, reg, &v) == 0 && (v & mask) == want)
			return true;
		usleep(100);
	}
	return false;
}

static const uint32_t fpga132_dba_reg_addrs[13] = {
	FPGA132_REG_DBA_TMCTRL,
	FPGA132_REG_DBA_CBAC,
	FPGA132_REG_DBA_SU_CFG1,
	FPGA132_REG_DBA_NEW_HEADER,
	FPGA132_REG_DBA_OCFG,
	FPGA132_REG_DBA_EOM_EOF_CNT,
	FPGA132_REG_DBA_SWITCH_REQ_ACK,
	FPGA132_REG_DBA_CTRL_STA1,
	FPGA132_REG_DBA_CTRL_STA2,
	FPGA132_REG_DBA_ASC_STA3,
	FPGA132_REG_DBA_SU_ALARM,
	FPGA132_REG_DBA_SU_DBG2,
	FPGA132_REG_DBA_BR_STA1,
};

uint32_t fpga132_dba_reg_addr(unsigned int i)
{
	return i < 13U ? fpga132_dba_reg_addrs[i] : 0U;
}

static int fpga132_dba_init_maps(struct fttr_ctx *ctx, uint32_t ver, bool *ready);

static void fpga132_dba_try_recover(struct fttr_ctx *ctx)
{
	int64_t now = fttr_mono_sec();

	if (!ctx->hw_ready || ctx->dba_hw || ctx->dba_fail_streak < 3U)
		return;
	if (ctx->dba_recover_mono && now - ctx->dba_recover_mono < 30LL)
		return;
	ctx->dba_recover_mono = now;
	ctx->dba_active = false;
	if (fpga132_dba_init_maps(ctx, ctx->chip_id, NULL) < 0)
		return;
	(void)fpga132_write_checked(ctx, FPGA132_REG_DBA_PLOAM_CTRL, 0x00000011U,
				    ctx->chip_id, "dba_ploam_ctrl");
	(void)fpga132_write_checked(ctx, FPGA132_REG_DBA_TMCTRL, 0x00020000U,
				    ctx->chip_id, "dba_tmctrl_off");
}

static int fpga132_dba_commit_bwmap(struct fttr_ctx *ctx,
				    const struct fpga132_bwm_entry *entries,
				    int count, uint16_t cycles)
{
	uint32_t cbas = 0;
	int rc = -EBUSY;

	if (count <= 0 || ctx->dba_hw)
		return -EINVAL;

	(void)fpga132_reg_write(ctx, FPGA132_REG_DBA_CPU_CTRL, 0x00000002U);
	if (!fpga132_dba_wait(ctx, FPGA132_REG_DBA_CHS, 1U, 1U))
		goto release;
	if (!fpga132_dba_wait(ctx, FPGA132_REG_DBA_CBAC, 1U << 8, 0U))
		goto release;
	if (fpga132_reg_read(ctx, FPGA132_REG_DBA_CBAS, &cbas) < 0) {
		rc = -EIO;
		goto release;
	}
	{
		bool act_b = (cbas & (1U << 16)) != 0;
		uint32_t target_mem = act_b ? 0x00U : 0x01U;
		uint32_t act_cyc = act_b ? FPGA132_REG_DBA_CYCMAPB_G :
					   FPGA132_REG_DBA_CYCMAPA_G;
		uint32_t cyc_reg = act_b ? FPGA132_REG_DBA_CYCMAPA_G :
					   FPGA132_REG_DBA_CYCMAPB_G;

		if (!fpga132_dba_wait(ctx, act_cyc, 0x0fff0000U, 0U))
			goto release;

		for (int i = 0; i < count; i++) {
			rc = fpga132_ind_write2(ctx, FPGA132_REG_DBA_BWMCMD,
						FPGA132_REG_DBA_BWMST,
						FPGA132_REG_DBA_BWMDAT0,
						FPGA132_REG_DBA_BWMDAT1,
						target_mem, (uint32_t)i,
						entries[i].hi, entries[i].lo);
			if (rc < 0)
				goto release;
		}
		(void)fpga132_reg_write(ctx, cyc_reg, (uint32_t)cycles);
		(void)fpga132_reg_write(ctx, FPGA132_REG_DBA_CBAC, 0x00010101U);
		ctx->dba_active = true;
		ctx->dba_fail_streak = 0;
		rc = 0;
	}

release:
	(void)fpga132_reg_write(ctx, FPGA132_REG_DBA_CPU_CTRL, 0x00000000U);
	if (rc < 0) {
		ctx->dba_active = false;
		if (ctx->dba_fail_streak < 255U)
			ctx->dba_fail_streak++;
		fpga132_dba_try_recover(ctx);
	}
	return rc;
}

static int fpga132_dba_init_maps(struct fttr_ctx *ctx, uint32_t ver, bool *ready)
{
	const struct fpga132_bwm_entry idle =
		fpga132_make_bwm(0x0fffU, 0, 0,
				 FPGA132_BWM_EMPTY_ACCESS |
				 FPGA132_BWM_END_OF_FRM |
				 FPGA132_BWM_END_OF_MAP);
	bool rdy;

	if (fpga132_write_checked(ctx, FPGA132_REG_DBA_CPU_CTRL, 0x00000001U,
				  ver, "dba_force_on") < 0)
		return -EIO;
	if (fpga132_write_checked(ctx, FPGA132_REG_DBA_CBAC, 0x00000000U,
				  ver, "dba_cbac_off") < 0)
		goto err;
	for (uint32_t bank = 0; bank < 2U; bank++) {
		if (fpga132_ind_write2(ctx, FPGA132_REG_DBA_BWMCMD,
				       FPGA132_REG_DBA_BWMST,
				       FPGA132_REG_DBA_BWMDAT0,
				       FPGA132_REG_DBA_BWMDAT1,
				       bank, 0, idle.hi, idle.lo) < 0)
			goto err;
	}
	if (fpga132_write_checked(ctx, FPGA132_REG_DBA_CYCMAPA_G, 0U, ver, "dba_cycmapa_g") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_DBA_CYCMAPB_G, 0U, ver, "dba_cycmapb_g") < 0)
		goto err;
	rdy = fpga132_dba_wait(ctx, FPGA132_REG_DBA_CBAC, 1U << 16, 1U << 16);
	if (ready)
		*ready = rdy;
	if (fpga132_write_checked(ctx, FPGA132_REG_DBA_CBAC, 0x00010001U, ver, "dba_cbac_on") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_DBA_CPU_CTRL, 0U, ver, "dba_force_off") < 0)
		goto err;
	return 0;

err:
	(void)fpga132_reg_write(ctx, FPGA132_REG_DBA_CPU_CTRL, 0U);
	return -EIO;
}

static void fpga132_dba_static_map(struct fttr_ctx *ctx)
{
	struct fpga132_bwm_entry map[FTTR_MAX_ONUS * 2 + 2];
	int online_slots[FTTR_MAX_ONUS];
	int n_on = 0, n_svc = 0;

	for (int i = 0; i < FTTR_MAX_ONUS; i++) {
		if (!ctx->onus[i].present || !ctx->onus[i].online ||
		    ctx->onus[i].blocked)
			continue;
		online_slots[n_on++] = i;
		n_svc += fttr_onu_service_open(ctx, &ctx->onus[i]);
	}

	if (n_on == 0) {
		map[0] = fpga132_make_bwm(0x0fffU, 0, 0,
					  FPGA132_BWM_EMPTY_ACCESS |
					  FPGA132_BWM_END_OF_FRM |
					  FPGA132_BWM_END_OF_MAP);
		(void)fpga132_dba_commit_bwmap(ctx, map, 1, 0);
		return;
	}

	{
		const uint16_t omci_len = 256U;
		const uint16_t omcc_only = omci_len + FTTR_BURST_GAP;
		const uint16_t share = n_svc ?
			(uint16_t)((19300U - 64U - (uint32_t)(n_on - n_svc) * omcc_only) /
				   (uint32_t)n_svc) : omcc_only;
		uint16_t s1 = 64U;
		int idx = 0;

		for (int k = 0; k < n_on; k++) {
			struct fttr_onu *o = &ctx->onus[online_slots[k]];
			uint16_t s2 = (uint16_t)(s1 + omci_len);
			uint16_t e2 = (uint16_t)(s1 + share - FTTR_BURST_GAP - 1U);
			uint32_t f2 = FPGA132_BWM_LAST_OF_BURST;

			if (k == n_on - 1)
				f2 |= FPGA132_BWM_END_OF_FRM | FPGA132_BWM_END_OF_MAP;
			if (!fttr_onu_service_open(ctx, o)) {
				map[idx++] = fpga132_make_bwm(o->onu_id, s1,
							      (uint16_t)(s2 - 1U),
							      FPGA132_BWM_FIRST_OF_BURST |
							      FPGA132_BWM_PLOAM_EN | f2);
				s1 = (uint16_t)(s1 + omcc_only);
				continue;
			}
			map[idx++] = fpga132_make_bwm(o->onu_id, s1,
						      (uint16_t)(s2 - 1U),
						      FPGA132_BWM_FIRST_OF_BURST |
						      FPGA132_BWM_PLOAM_EN);
			map[idx++] = fpga132_make_bwm(o->alloc_id, s2, e2, f2);
			s1 = (uint16_t)(s1 + share);
		}
		(void)fpga132_dba_commit_bwmap(ctx, map, idx, 0);
	}
}

/* Optional Hardware SR-DBA over 15-bit 0x4a05..0x4b15 */
static uint16_t fpga132_dba_slot_alloc(unsigned int slot)
{
	return slot < FTTR_MAX_ONUS ? (uint16_t)slot :
	       (uint16_t)(0x100U + slot - FTTR_MAX_ONUS);
}

static bool fpga132_dba_ind_done(struct fttr_ctx *ctx)
{
	uint32_t sta = 0;

	for (int i = 0; i < 200; i++) {
		if (fpga132_reg_read(ctx, FPGA132_REG_DBA_BWMST, &sta) == 0 &&
		    (sta & 1U))
			return true;
		usleep(20);
	}
	return false;
}

static int fpga132_dba_tbl_write(struct fttr_ctx *ctx, uint16_t alloc,
				 const uint32_t w[FTTR_DBA_WORDS])
{
	if (fpga132_reg_write(ctx, FPGA132_REG_DBA_BWMCMD,
			      (ZX201_DBA_MEM_TCONT_CFG << 20) | alloc) < 0)
		return -EIO;
	for (unsigned int i = FTTR_DBA_WORDS; i-- > 0;) {
		if (fpga132_reg_write(ctx, FPGA132_REG_DBA_BWMDAT(i), w[i]) < 0)
			return -EIO;
	}
	return fpga132_dba_ind_done(ctx) ? 0 : -ETIMEDOUT;
}

static int fpga132_dba_dyn_write(struct fttr_ctx *ctx, uint16_t alloc,
				 uint32_t val)
{
	return fpga132_ind_write1(ctx, FPGA132_REG_DBA_BWMCMD,
				  FPGA132_REG_DBA_BWMST,
				  FPGA132_REG_DBA_BWMDAT0,
				  ZX201_DBA_MEM_TCONT_DYN, alloc, val);
}

static void fpga132_dba_forget(struct fttr_ctx *ctx)
{
	memset(ctx->dba_en, 0, sizeof(ctx->dba_en));
	memset(ctx->dba_written, 0, sizeof(ctx->dba_written));
	memset(ctx->dba_shadow, 0, sizeof(ctx->dba_shadow));
	memset(&ctx->dba_table, 0, sizeof(ctx->dba_table));
	ctx->dba_table.gap_head = FTTR_DBA_NONE;
	ctx->dba_table.new_head = FTTR_DBA_NONE;
	ctx->dba_gap_head = FTTR_DBA_NONE;
	ctx->dba_new_head = FTTR_DBA_NONE;
	ctx->dba_gap_num = 0;
	ctx->dba_regs_valid = false;
	ctx->dba_eom_have = false;
	ctx->dba_eom_seen = false;
	ctx->dba_eom_still = 0;
	ctx->dba_tbl_fail_streak = 0;
	ctx->dba_sn_fail_streak = 0;
	ctx->dba_fresh_strikes = 0;
}

static int fpga132_dba_static_start(struct fttr_ctx *ctx, uint32_t ver)
{
	(void)fpga132_rmw(ctx, FPGA132_REG_DBA_TCONT_EN, 1U, 0U);
	if (fpga132_dba_init_maps(ctx, ver, NULL) < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_DBA_PLOAM_CTRL, 0x00000011U,
				  ver, "dba_ploam_ctrl") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_DBA_TMCTRL, 0x00020000U,
				  ver, "dba_tmctrl_off") < 0)
		return -EIO;
	return 0;
}

static int fpga132_dba_hw_start(struct fttr_ctx *ctx, uint32_t ver)
{
	uint32_t tm = 0;
	bool ready = false;
	int rc;

	fpga132_dba_forget(ctx);
	rc = fpga132_rmw_checked(ctx, FPGA132_REG_DBA_SU_CFG3,
				 (1U << 20) | 0xfffffU, FTTR_DBA_SLEFT1,
				 ver, "dba_su_cfg3");
	if (!rc)
		rc = fpga132_rmw_checked(ctx, FPGA132_REG_DBA_SU_CFG2,
					 (1U << 20) | 0xfffffU,
					 (1U << 20) | FTTR_DBA_SLEFT0,
					 ver, "dba_su_cfg2");
	if (!rc)
		rc = fpga132_rmw_checked(ctx, FPGA132_REG_DBA_ACCESS1,
					 (0x7ffU << 11) | (0x3ffU << 1),
					 (FTTR_DBA_BURST_GAP << 11) |
					 (FTTR_DBA_MAX_ACCESS << 1),
					 ver, "dba_access1");
	if (!rc)
		rc = fpga132_rmw_checked(ctx, FPGA132_REG_DBA_ACCESS2,
					 0xff0000ffU,
					 (FTTR_DBA_FEC_LEN << 24) |
					 FTTR_DBA_MIN_ACCESS,
					 ver, "dba_access2");
	if (!rc)
		rc = fpga132_rmw_checked(ctx, FPGA132_REG_DBA_ASC_CFG,
					 (0x3ffffU << 6) | 0x3fU,
					 (FTTR_FRAME_BYTES << 6) |
					 FTTR_DBA_FRAMES_PER_MAP,
					 ver, "dba_asc_cfg");
	if (!rc)
		rc = fpga132_rmw_checked(ctx, FPGA132_REG_DBA_SU_CFG1,
					 (0x1fffU << 8) | 0xffU,
					 (FTTR_DBA_NONE << 8) |
					 (FTTR_DBA_RND << 4) | FTTR_DBA_RND,
					 ver, "dba_su_cfg1");
	if (!rc)
		rc = fpga132_rmw_checked(ctx, FPGA132_REG_DBA_BR_CFG0, 0xfU,
					 1U, ver, "dba_br_cfg0");
	if (!rc)
		rc = fpga132_rmw_checked(ctx, FPGA132_REG_DBA_BR_CFG1,
					 0x7U << 6, 3U << 6, ver, "dba_br_cfg1");
	if (!rc)
		rc = fpga132_rmw_checked(ctx, FPGA132_REG_DBA_SYM_GPON_CFG,
					 0x3U, 0U, ver, "dba_sym_gpon_cfg");
	if (!rc)
		rc = fpga132_write_checked(ctx, FPGA132_REG_DBA_PLOAM_CTRL,
					   0x00000003U, ver, "dba_ploam_ctrl");
	if (!rc)
		rc = fpga132_rmw_checked(ctx, FPGA132_REG_DBA_CPU_CTRL,
					 0x17U, 0U, ver, "dba_cpu_ctrl");
	if (!rc)
		rc = fpga132_rmw_checked(ctx, FPGA132_REG_DBA_OCFG,
					 0x1fffU, 0U, ver, "dba_ocfg");
	if (!rc)
		rc = fpga132_rmw_checked(ctx, FPGA132_REG_DBA_NEW_HEADER,
					 0x1fffU, FTTR_DBA_NONE,
					 ver, "dba_new_header");
	if (rc < 0)
		return rc;

	for (unsigned int s = 0; s < FTTR_DBA_SLOTS; s++)
		(void)fpga132_dba_dyn_write(ctx, fpga132_dba_slot_alloc(s), 0U);
	if (fpga132_rmw_checked(ctx, FPGA132_REG_DBA_TCONT_EN, 1U, 1U,
				ver, "dba_tcont_en") < 0)
		return -EIO;
	if (fpga132_dba_init_maps(ctx, ver, &ready) < 0)
		return -EIO;
	if (!ready) {
		(void)fpga132_rmw(ctx, FPGA132_REG_DBA_TCONT_EN, 1U, 0U);
		ctx->dba_reason = FTTR_DBA_R_CBARDY;
		return 1;
	}
	if (fpga132_reg_read(ctx, FPGA132_REG_DBA_TMCTRL, &tm) < 0)
		return -EIO;
	tm &= 2U;
	if (fpga132_write_checked(ctx, FPGA132_REG_DBA_TMCTRL, tm, ver, "dba_tmren_0") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_DBA_TMCTRL, tm | 1U, ver, "dba_tmren_1") < 0 ||
	    fpga132_rmw_checked(ctx, FPGA132_REG_DBA_CBAC, 1U, 1U, ver, "dba_cbae") < 0)
		return -EIO;

	ctx->dba_hw = true;
	ctx->dba_active = true;
	ctx->dba_reason = FTTR_DBA_R_NONE;
	return 0;
}

static void fpga132_dba_fallback(struct fttr_ctx *ctx, uint8_t reason)
{
	if (!ctx->dba_hw)
		return;
	for (unsigned int s = 0; s < FTTR_DBA_SLOTS; s++) {
		if (ctx->dba_en[s])
			(void)fpga132_dba_dyn_write(ctx, fpga132_dba_slot_alloc(s), 0U);
	}
	(void)fpga132_reg_write(ctx, FPGA132_REG_DBA_TMCTRL, 0x00020000U);
	(void)fpga132_rmw(ctx, FPGA132_REG_DBA_TCONT_EN, 1U, 0U);
	fpga132_dba_forget(ctx);
	ctx->dba_hw = false;
	ctx->dba_reason = reason;
	ctx->dba_test_block = false;
	if (ctx->dba_fallbacks < UINT32_MAX)
		ctx->dba_fallbacks++;
	(void)fpga132_dba_static_start(ctx, ctx->chip_id);
	fpga132_dba_static_map(ctx);
}

static int fpga132_dba_sync(struct fttr_ctx *ctx)
{
	struct fttr_dba_in in[FTTR_MAX_ONUS];
	struct fttr_dba_table t;
	bool want[FTTR_DBA_SLOTS] = { false };
	unsigned int n_in = 0;
	bool change = false;
	int rc = 0;

	if (!ctx->dba_hw)
		return 0;
	for (int i = 0; i < FTTR_MAX_ONUS; i++) {
		const struct fttr_onu *o = &ctx->onus[i];

		if (!o->present || !o->online || o->blocked)
			continue;
		in[n_in].onu_id = o->onu_id;
		in[n_in].rate = FTTR_RATE_GPON;
		in[n_in].data = fttr_onu_service_open(ctx, o);
		n_in++;
	}
	fttr_dba_build(in, n_in, ctx->cfg.guaranteed_mbps, ctx->cfg.max_mbps, &t);
	for (unsigned int k = 0; k < t.n; k++)
		want[t.e[k].slot] = true;

	for (unsigned int s = 0; s < FTTR_DBA_SLOTS; s++) {
		if (ctx->dba_en[s] && (!want[s] || ctx->dba_test_block)) {
			(void)fpga132_dba_dyn_write(ctx, fpga132_dba_slot_alloc(s), 0U);
			ctx->dba_en[s] = false;
		}
	}
	for (unsigned int k = 0; k < t.n; k++) {
		const struct fttr_dba_entry *e = &t.e[k];

		if (!ctx->dba_written[e->slot] ||
		    memcmp(ctx->dba_shadow[e->slot], e->w, sizeof(e->w)) ||
		    (!ctx->dba_en[e->slot] && !ctx->dba_test_block))
			change = true;
	}
	if (t.gap_head != ctx->dba_gap_head || t.new_head != ctx->dba_new_head ||
	    t.n != ctx->dba_gap_num)
		change = true;
	if (!change)
		return 0;

	if (fpga132_rmw(ctx, FPGA132_REG_DBA_CPU_CTRL, ZX201_DBA_CPU_TBL_REQ,
			ZX201_DBA_CPU_TBL_REQ) < 0 ||
	    !fpga132_dba_wait(ctx, FPGA132_REG_DBA_CHS, ZX201_DBA_CHS_TBL_ACK,
			      ZX201_DBA_CHS_TBL_ACK)) {
		(void)fpga132_rmw(ctx, FPGA132_REG_DBA_CPU_CTRL,
				  ZX201_DBA_CPU_TBL_REQ, 0U);
		ctx->dba_tbl_timeouts++;
		if (++ctx->dba_tbl_fail_streak >= FTTR_DBA_TBL_FAIL_MAX)
			fpga132_dba_fallback(ctx, FTTR_DBA_R_TABLE);
		return -ETIMEDOUT;
	}

	for (unsigned int k = t.n; k-- > 0 && !rc;) {
		const struct fttr_dba_entry *e = &t.e[k];
		const unsigned int s = e->slot;

		if (!ctx->dba_written[s] ||
		    memcmp(ctx->dba_shadow[s], e->w, sizeof(e->w))) {
			rc = fpga132_dba_tbl_write(ctx, e->alloc, e->w);
			if (rc)
				break;
			memcpy(ctx->dba_shadow[s], e->w, sizeof(e->w));
			ctx->dba_written[s] = true;
		}
		if (ctx->dba_en[s] || ctx->dba_test_block)
			continue;
		rc = fpga132_dba_dyn_write(ctx, e->alloc, 0U);
		if (!rc)
			rc = fpga132_dba_dyn_write(ctx, e->alloc, ZX201_DBA_ALLOC_EN);
		if (!rc)
			ctx->dba_en[s] = true;
	}
	if (!rc)
		rc = fpga132_rmw(ctx, FPGA132_REG_DBA_NEW_HEADER, 0x1fffU, t.new_head);
	if (!rc)
		rc = fpga132_rmw(ctx, FPGA132_REG_DBA_SU_CFG1, 0x1fffU << 8,
				 (uint32_t)t.gap_head << 8);
	if (!rc)
		rc = fpga132_rmw(ctx, FPGA132_REG_DBA_OCFG, 0x1fffU, t.n);
	(void)fpga132_rmw(ctx, FPGA132_REG_DBA_CPU_CTRL, ZX201_DBA_CPU_TBL_REQ, 0U);
	if (rc) {
		memset(ctx->dba_written, 0, sizeof(ctx->dba_written));
		ctx->dba_gap_num = 0xffffU;
		ctx->dba_tbl_timeouts++;
		if (++ctx->dba_tbl_fail_streak >= FTTR_DBA_TBL_FAIL_MAX)
			fpga132_dba_fallback(ctx, FTTR_DBA_R_TABLE);
		return rc;
	}
	ctx->dba_gap_head = t.gap_head;
	ctx->dba_new_head = t.new_head;
	ctx->dba_gap_num = (uint16_t)t.n;
	ctx->dba_table = t;
	ctx->dba_tbl_fail_streak = 0;
	ctx->dba_tbl_writes++;
	return 0;
}

static void fpga132_dba_rebuild_steady_map(struct fttr_ctx *ctx)
{
	if (ctx->dba_hw)
		(void)fpga132_dba_sync(ctx);
	else
		fpga132_dba_static_map(ctx);
}

static void fpga132_dba_sn_window(struct fttr_ctx *ctx,
				  const struct fpga132_bwm_entry *e,
				  unsigned int n)
{
	uint32_t cc = 0;

	(void)fpga132_dba_wait(ctx, FPGA132_REG_DBA_CPU_CTRL,
			       ZX201_DBA_CPU_SN_START, 0U);
	for (unsigned int i = 0; i < n; i++) {
		if (fpga132_ind_write2(ctx, FPGA132_REG_DBA_BWMCMD,
				       FPGA132_REG_DBA_BWMST,
				       FPGA132_REG_DBA_BWMDAT0,
				       FPGA132_REG_DBA_BWMDAT1,
				       ZX201_DBA_MEM_SN, i, e[i].hi, e[i].lo) < 0)
			goto stuck;
	}
	if (fpga132_reg_read(ctx, FPGA132_REG_DBA_CPU_CTRL, &cc) < 0)
		goto stuck;
	cc &= ~((0xfffU << 11) | (0x3fU << 5));
	cc |= (1U << 11) | ((n - 1U) << 5) | ZX201_DBA_CPU_SN_START;
	if (fpga132_reg_write(ctx, FPGA132_REG_DBA_CPU_CTRL, cc) < 0)
		goto stuck;
	ctx->dba_sn_windows++;
	if (fpga132_dba_wait(ctx, FPGA132_REG_DBA_CPU_CTRL,
			     ZX201_DBA_CPU_SN_START, 0U)) {
		ctx->dba_sn_fail_streak = 0;
		return;
	}
stuck:
	ctx->dba_sn_timeouts++;
	if (++ctx->dba_sn_fail_streak >= FTTR_DBA_SN_FAIL_MAX)
		fpga132_dba_fallback(ctx, FTTR_DBA_R_SN_WINDOW);
}

static void fpga132_dba_open_quiet_window(struct fttr_ctx *ctx,
					  uint16_t alloc_id, bool is_sn)
{
	struct fpga132_bwm_entry qwin[4];
	uint32_t f_grant = FPGA132_BWM_FIRST_OF_BURST |
			   FPGA132_BWM_LAST_OF_BURST |
			   FPGA132_BWM_PLOAM_EN |
			   (is_sn ? FPGA132_BWM_SN_ACCESS :
				    FPGA132_BWM_RANG_ACCESS);

	qwin[0] = fpga132_make_bwm(0x00ffU, 30, 19439,
				   FPGA132_BWM_FIRST_OF_BURST |
				   FPGA132_BWM_RANG_WIN |
				   FPGA132_BWM_END_OF_FRM);
	qwin[1] = fpga132_make_bwm(0x00ffU, 0, 14200, FPGA132_BWM_RANG_WIN);
	qwin[2] = fpga132_make_bwm(alloc_id, 14201, 14213, f_grant);
	qwin[3] = fpga132_make_bwm(0x00ffU, 14214, 19400,
				   FPGA132_BWM_LAST_OF_BURST |
				   FPGA132_BWM_RANG_WIN |
				   FPGA132_BWM_END_OF_FRM |
				   FPGA132_BWM_END_OF_MAP);
	if (ctx->dba_hw) {
		fpga132_dba_sn_window(ctx, qwin, 4U);
		usleep(FTTR_DBA_SN_LEAD_US + 3500U);
		return;
	}
	(void)fpga132_dba_commit_bwmap(ctx, qwin, 4, FTTR_QWIN_CYCLES);
	usleep(FTTR_QWIN_CYCLES * 250U + 4000U);
}

void fpga132_dba_guard_reset(void)
{
	(void)unlink(FPGA132_DBA_GUARD);
}

void fpga132_dba_cfg_changed(struct fttr_ctx *ctx)
{
	if (ctx->hw_ready && ctx->dba_hw)
		(void)fpga132_dba_sync(ctx);
}

int fpga132_dba_manual_static(struct fttr_ctx *ctx)
{
	if (!ctx->hw_ready || !ctx->dba_hw)
		return -EALREADY;
	fpga132_dba_fallback(ctx, FTTR_DBA_R_MANUAL);
	return 0;
}

int fpga132_dba_test_block(struct fttr_ctx *ctx)
{
	if (!ctx->hw_ready || !ctx->dba_hw)
		return -EALREADY;
	ctx->dba_test_block = true;
	(void)fpga132_dba_sync(ctx);
	return 0;
}

/*
 * ZX279132 external FPGA OLT (native 1.244G CDR receiver) initialization
 * sequence. Enters quiet STANDBY (returning 0 with hw_ready=false) if the user
 * has not yet loaded an FPGA bitstream into /lib/firmware/zte/.
 */
int fpga132_olt_hw_init(struct fttr_ctx *ctx)
{
	uint32_t ver1 = 0, ver2 = 0, init_sta = 0, gpon_done = 0, urx_done = 0;
	uint32_t pcs_vec = 0, u0 = 0, u1 = 0, u2 = 0, raw_temp = 0;
	int rrc;
	static const uint8_t overhead[10] = {
		0x20, 0x00, 0x00, 0xaa, 0xab, 0x59, 0x83, 0x20, 0x00, 0x00
	};
	static const uint8_t ext_burst[10] = {
		FTTR_T3_PRERANGED, FTTR_T3_RANGED
	};

	ctx->is_fpga132 = true;
	ctx->olt_open_service = fpga132_olt_open_service;
	ctx->hw_ready = false;
	ctx->urx_2x = false;
	ctx->urx_prof = FTTR_URX_STOCK;
	ctx->native_set = FTTR_NATIVE_STOCK;

	fpga132_refresh_sysfs_telemetry(ctx);
	if (ctx->fpga_state[0] && strcmp(ctx->fpga_state, "ready") != 0) {
		fprintf(stderr, "zte-fttrd: ZX279132 FPGA in STANDBY (fpga_state=%s); awaiting bitstream\n",
			ctx->fpga_state);
		return 0;
	}

	if (ctx->periph_fd >= 0) {
		close(ctx->periph_fd);
		ctx->periph_fd = -1;
	}
	ctx->periph_fd = open(FPGA132_PERIPH_DEV, O_RDWR | O_CLOEXEC);
	if (ctx->periph_fd < 0) {
		int err = -errno;

		if (err == -ENOENT || err == -ENODEV) {
			snprintf(ctx->fpga_state, sizeof(ctx->fpga_state),
				 "missing_bitstream");
			return 0;
		}
		fprintf(stderr, "zte-fttrd: open %s failed: %s\n",
			FPGA132_PERIPH_DEV, strerror(-err));
		return err;
	}

	/* 4-register readiness check (0x0000 x2, 0x0005, 0x4035) */
	rrc = fpga132_reg_read(ctx, FPGA132_REG_VERSION_DATA, &ver1);
	if (rrc < 0) {
		close(ctx->periph_fd);
		ctx->periph_fd = -1;
		if (rrc == -ENODEV) {
			fpga132_refresh_sysfs_telemetry(ctx);
			return 0;
		}
		return -EIO;
	}
	if (fpga132_reg_read(ctx, FPGA132_REG_VERSION_DATA, &ver2) < 0 ||
	    ver1 == 0U || ver1 == 0xffffffffU || ver1 != ver2 ||
	    fpga132_reg_read(ctx, FPGA132_REG_INIT_STA, &init_sta) < 0 ||
	    (init_sta & FPGA132_INIT_STA_READY_MASK) != FPGA132_INIT_STA_READY_MASK) {
		fprintf(stderr, "zte-fttrd: fpga132 readiness failed (ver=0x%08x/0x%08x init_sta=0x%08x)\n",
			ver1, ver2, init_sta);
		goto fail;
	}

	ctx->chip_id = ver1;
	snprintf(ctx->fpga_state, sizeof(ctx->fpga_state), "ready");
	snprintf(ctx->fpga_version_str, sizeof(ctx->fpga_version_str), "0x%08x", ver1);
	if (fpga132_reg_read(ctx, FPGA132_REG_UID0, &u0) == 0 &&
	    fpga132_reg_read(ctx, FPGA132_REG_UID1, &u1) == 0 &&
	    fpga132_reg_read(ctx, FPGA132_REG_UID2, &u2) == 0)
		snprintf(ctx->fpga_uid_str, sizeof(ctx->fpga_uid_str),
			 "%08x%08x%08x", u0, u1, u2);
	if (fpga132_reg_read(ctx, FPGA132_REG_XADC_TEMP, &raw_temp) == 0 &&
	    raw_temp != 0U && raw_temp != 0xffffffffU) {
		ctx->fpga_temp_mc = (int32_t)fpga132_xadc_raw_to_mc(raw_temp);
		ctx->fpga_temp_valid = true;
	}

	/* 1. Fail-closed optical TX inhibit on 0x4400 before MAC configuration */
	if (fpga132_write_checked(ctx, FPGA132_REG_DTX_TX_CFG,
				  FPGA132_DTX_LASER_OFF_SAFE, ver1,
				  "dtx_tx_cfg_off") < 0)
		goto fail;
	ctx->laser_on = false;

	/* 2. Release GPON hardware & soft resets (active-high: 0 = released) and verify initialization done */
	if (fpga132_write_checked(ctx, FPGA132_REG_GPON_RST_HW, 0x00000000U,
				  ver1, "gpon_glrst_hw") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_GPON_RST_SOFT, 0x00000000U,
				  ver1, "gpon_glrst_soft") < 0)
		goto fail;
	for (int i = 0; i < 50; i++) {
		(void)fpga132_reg_read(ctx, FPGA132_REG_GPON_INIT_DONE, &gpon_done);
		(void)fpga132_reg_read(ctx, FPGA132_REG_URX_INIT_DONE, &urx_done);
		if ((gpon_done & 1U) && (urx_done & 3U) == 3U)
			break;
		usleep(1000);
	}
	if (!(gpon_done & 1U)) {
		fprintf(stderr, "zte-fttrd: fpga132 gpon_initial_done timeout (0x%08x)\n",
			gpon_done);
		goto fail;
	}

	/* 3. Mod 1 ETH_WRAP (0x0102..0x0106) + Mod 3 0x0807 gii_cfg=0x3 (CRITICAL!) */
	{
		uint32_t dah = ((uint32_t)ctx->host_mac[0] << 8) | ctx->host_mac[1];
		uint32_t dal_sah = ((uint32_t)ctx->host_mac[2] << 24) |
				   ((uint32_t)ctx->host_mac[3] << 16) |
				   ((uint32_t)ctx->host_mac[4] << 8) |
				   ctx->host_mac[5];

		if (fpga132_write_checked(ctx, FPGA132_REG_OMCI_CFG_DAH, dah, ver1, "omci_dah") < 0 ||
		    fpga132_write_checked(ctx, FPGA132_REG_OMCI_CFG_DAL_SAH, dal_sah, ver1, "omci_dal_sah") < 0 ||
		    fpga132_write_checked(ctx, FPGA132_REG_OMCI_CFG_SAL, 0x5a544501U, ver1, "omci_sal") < 0 ||
		    fpga132_write_checked(ctx, FPGA132_REG_OMCI_CFG_TPID, 0x070188b5U, ver1, "omci_tpid") < 0 ||
		    fpga132_write_checked(ctx, FPGA132_REG_ETH_CFG_TPID, 0x07020000U, ver1, "eth_tpid") < 0 ||
		    fpga132_write_checked(ctx, FPGA132_REG_GII_CFG, FPGA132_GII_CFG_TX_RX_EN, ver1, "gii_cfg") < 0)
			goto fail;
	}
	(void)fpga132_reg_read(ctx, FPGA132_REG_PCS_STATUS_VEC, &pcs_vec);

	/* 4. GREG / DTX / GURX native 1.244G receiver parameters */
	if (fpga132_write_checked(ctx, FPGA132_REG_GIANT_FRAME_EN, 1U, ver1, "giant_frame_en") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_OPT_CTRL_CFG, 0x08U, ver1, "opt_ctrl_cfg") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_DTX_PSYNC_CFG, 0xb6ab31e0U, ver1, "psync_cfg") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_URX_TRDIS, FTTR_TEQD_FRAMES, ver1, "trdis") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_URX_DEL_CFG0, 0x2fab5983U, ver1, "delcfg") < 0 ||
	    fpga132_rmw_checked(ctx, FPGA132_REG_URX_PON_201, 1U << 18, 0U, ver1, "pon_201") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_URX_OPT_RSTCFG, 0U, ver1, "opt_rstcfg") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_URX_BCDR_RSTCFG, 0U, ver1, "bcdr_rstcfg") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_URX_ALARMCFG, 0x00000334U, ver1, "alarmcfg") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_URX_PLM_CRC_FIL_EN, 1U, ver1, "plm_crc_fil_en") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_URX_RXCFG, 0x0000010cU, ver1, "rxcfg") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_URX_NBCDR, 0x00010400U, ver1, "nbcdr") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_URX_WIN_CFG, 0x00041f1bU, ver1, "wincfg") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_URX_PONRST, 0xa62c9937U, ver1, "ponrst") < 0 ||
	    fpga132_rmw_checked(ctx, FPGA132_REG_RSSI_TRIG, 1U << 30, 1U << 30, ver1, "pon_power") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_URX_HUNT_TIME, 0x00007f80U, ver1, "hunt_time") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_URX_AES_SM4, 0U, ver1, "aes_sm4") < 0 ||
	    fpga132_rmw_checked(ctx, FPGA132_REG_GREG_XGPON_SEL,
				(3U << 10) | (1U << 8), 1U << 8, ver1, "xgpon_sel") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_DBA_PLO_BYTE_G, 0x31013100U, ver1, "plo_byte_g") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_ROGUE_CFG0, 0U, ver1, "rogue_cfg0") < 0)
		goto fail;

	/* 5. Clean SRAM indirect tables (GURX T-CONT & URSM rsm_des_0) */
	for (uint16_t i = 0; i < FTTR_MAX_ONUS; i++) {
		(void)fpga132_set_tcont_entry(ctx, i, (uint8_t)i, false);
		(void)fpga132_set_tcont_entry(ctx, (uint16_t)(0x0100U + i), (uint8_t)i, false);
	}
	for (uint16_t g = 0; g < 128U; g++)
		(void)fpga132_set_gem_dest(ctx, g, 0U);
	for (uint16_t i = 0; i < FTTR_MAX_ONUS; i++)
		(void)fpga132_set_gem_dest(ctx, (uint16_t)(0x0100U + i), 0U);
	(void)fpga132_set_gem_dest(ctx, 0x0ffdU, 0U);
	(void)fpga132_set_gem_dest(ctx, 0x0ffeU, 0U);

	(void)fpga132_set_tcont_entry(ctx, 0x00feU, 0xfeU, true);
	{
		uint32_t v1 = 0, v2 = 0xffffffffU;

		ctx->urx_ind_ok =
			fpga132_set_tcont_entry(ctx, 0x00fdU, 0U, false) == 0 &&
			fpga132_urx_read(ctx, ZX201_URX_MEM_TCONT, 0x00feU, &v1) == 0 &&
			(v1 & 0x1ffU) == 0x1feU &&
			fpga132_urx_read(ctx, ZX201_URX_MEM_TCONT, 0x00fdU, &v2) == 0 &&
			(v2 & 0x1ffU) == 0U;
	}

	/* 6. Enable URSM reassembly + OMCI CRC (0x2009=0x11) and MOPC egress (0x2313=1) */
	if (fpga132_write_checked(ctx, FPGA132_REG_RSMCON_0, 0x00000011U, ver1, "rsmcon_0") < 0 ||
	    fpga132_write_checked(ctx, FPGA132_REG_MOPC_EN, 1U, ver1, "mopc_en") < 0)
		goto fail;

	/* 7. TDMDBA initialization (static BWMAP default, optional hw SR-DBA) */
	ctx->dba_active = false;
	ctx->dba_fail_streak = 0;
	ctx->dba_recover_mono = 0;
	ctx->dba_hw = false;
	ctx->dba_reason = ctx->cfg.dba_mode == FTTR_DBA_STATIC ?
			  FTTR_DBA_R_CONFIG : FTTR_DBA_R_NATIVE;
	if (ctx->cfg.dba_mode == FTTR_DBA_HW) {
		int drc = fpga132_dba_hw_start(ctx, ver1);

		if (drc < 0)
			goto fail;
	}
	if (!ctx->dba_hw && fpga132_dba_static_start(ctx, ver1) < 0)
		goto fail;

	/* 8. Broadcast Upstream_Overhead (0x01) + Extended_Burst_Length (0x14) */
	if (fpga132_send_ploamd_checked(ctx, 0xffU, 0x01U, overhead, ver1) < 0 ||
	    fpga132_send_ploamd_checked(ctx, 0xffU, 0x14U, ext_burst, ver1) < 0)
		goto fail;

	ctx->hw_ready = true;
	fprintf(stderr, "zte-fttrd: ZX279132 FPGA OLT init OK (ver=0x%08x pcs=0x%04x gii=0x3 urx_ind=%d)\n",
		ver1, pcs_vec & 0xffffU, ctx->urx_ind_ok ? 1 : 0);
	return 0;

fail:
	close(ctx->periph_fd);
	ctx->periph_fd = -1;
	return -EIO;
}

bool fpga132_olt_poll_standby(struct fttr_ctx *ctx)
{
	fpga132_refresh_sysfs_telemetry(ctx);
	if (ctx->hw_ready || strcmp(ctx->fpga_state, "ready") != 0)
		return false;
	if (fpga132_olt_hw_init(ctx) != 0 || !ctx->hw_ready)
		return false;
	if (ctx->cfg.enabled && ctx->bosa.calibrated) {
		fpga132_olt_relock_reset(ctx);
		(void)fpga132_olt_set_laser(ctx, true);
	}
	return true;
}

static void format_gpon_sn(const uint8_t raw[8], char out[17])
{
	bool ascii_vendor = true;

	for (int i = 0; i < 4; i++) {
		if (raw[i] < 'A' || raw[i] > 'Z')
			ascii_vendor = false;
	}
	if (ascii_vendor)
		snprintf(out, 17, "%c%c%c%c%02X%02X%02X%02X",
			 raw[0], raw[1], raw[2], raw[3],
			 raw[4], raw[5], raw[6], raw[7]);
	else
		snprintf(out, 17, "%02X%02X%02X%02X%02X%02X%02X%02X",
			 raw[0], raw[1], raw[2], raw[3],
			 raw[4], raw[5], raw[6], raw[7]);
}

static struct fttr_onu *fpga132_alloc_or_find_onu(struct fttr_ctx *ctx,
						  const char *sn,
						  const uint8_t raw_sn[8])
{
	int free_slot = -1;

	for (int i = 0; i < FTTR_MAX_ONUS; i++) {
		if (ctx->onus[i].present && strcmp(ctx->onus[i].sn, sn) == 0) {
			memcpy(ctx->onus[i].raw_sn, raw_sn, 8);
			return &ctx->onus[i];
		}
		if (!ctx->onus[i].present && free_slot < 0)
			free_slot = i;
	}
	for (int i = 0; i < FTTR_MAX_ONUS && free_slot < 0; i++) {
		if (!ctx->onus[i].whitelisted && !ctx->onus[i].blocked &&
		    !ctx->onus[i].online && ctx->onus[i].state == ONU_STATE_OFFLINE)
			free_slot = i;
	}
	if (free_slot < 0)
		return NULL;

	{
		struct fttr_onu *o = &ctx->onus[free_slot];

		memset(o, 0, sizeof(*o));
		o->present = true;
		o->onu_id = (uint8_t)free_slot;
		o->omci_gem = (uint16_t)free_slot;
		o->data_gem = (uint16_t)(0x0100U + free_slot);
		o->alloc_id = (uint16_t)(0x0100U + free_slot);
		memcpy(o->raw_sn, raw_sn, 8);
		snprintf(o->sn, sizeof(o->sn), "%s", sn);
		snprintf(o->alias, sizeof(o->alias), "FTTR-ONU-%d", free_slot + 1);
		snprintf(o->model, sizeof(o->model), "ZTE-FTTR-ONU");
		return o;
	}
}

static int fpga132_online_count(const struct fttr_ctx *ctx)
{
	int n = 0;

	for (int i = 0; i < FTTR_MAX_ONUS; i++)
		n += ctx->onus[i].present && ctx->onus[i].online &&
		     !ctx->onus[i].blocked;
	return n;
}

static void fpga132_send_assign_alloc(struct fttr_ctx *ctx,
				      const struct fttr_onu *o)
{
	uint8_t aa_pl[10] = { 0 };

	aa_pl[0] = (uint8_t)((o->alloc_id >> 4) & 0xffU);
	aa_pl[1] = (uint8_t)((o->alloc_id & 0x0fU) << 4);
	aa_pl[2] = 0x01U;
	fpga132_send_ploamd_repeat(ctx, o->onu_id, 0x0aU, aa_pl);
}

static void fpga132_set_service_gems(struct fttr_ctx *ctx,
				     const struct fttr_onu *o, bool svc)
{
	const uint8_t shared = svc && ctx->cfg.loid_mode == FTTR_LOID_LEGACY ?
			       1U : 0U;

	(void)fpga132_set_gem_dest(ctx, o->data_gem, svc ? 1U : 0U);
	(void)fpga132_set_gem_dest(ctx, 0x0ffdU, shared);
	(void)fpga132_set_gem_dest(ctx, 0x0ffeU, shared);
}

static void fpga132_send_ranging_time(struct fttr_ctx *ctx,
				      const struct fttr_onu *o)
{
	uint8_t pl[10] = { 0 };

	put_be32(&pl[1], o->eqd_bits + o->eqd_adj);
	fpga132_send_ploamd_repeat(ctx, o->onu_id, 0x04U, pl);
}

static void fpga132_send_burst_length(struct fttr_ctx *ctx, uint8_t onu_id,
				      uint8_t t3)
{
	const uint8_t pl[10] = { FTTR_T3_PRERANGED, t3 };

	fpga132_send_ploamd_repeat(ctx, onu_id, 0x14U, pl);
}

static uint32_t fpga132_calc_eqd(uint32_t info3, uint32_t info4)
{
	uint32_t exp_frm = info3 & 0x0fU;
	uint32_t act_frm = (info3 >> 4) & 0x0fU;
	uint32_t bit_shift = (info3 >> 13) & 0x07U;
	uint32_t exp_start = (info4 >> 16) & 0xffffU;
	uint32_t act_start = info4 & 0xffffU;
	int64_t eqd;

	if (act_frm < exp_frm)
		act_frm += 16U;
	exp_frm += FTTR_TEQD_FRAMES;

	eqd = ((int64_t)exp_frm - act_frm) * FTTR_FRAME_BITS +
	      ((int64_t)exp_start - act_start) * 8 - bit_shift;
	return eqd > 0 ? (uint32_t)eqd : 0U;
}

static int fpga132_onu_burst_read(struct fttr_ctx *ctx, struct fttr_onu *o,
				  uint32_t *raw)
{
	uint32_t base = (uint32_t)o->onu_id * ZX201_URX_ONU_INFO_WORDS;
	uint32_t v = 0;

	if (!ctx->urx_ind_ok ||
	    fpga132_urx_read(ctx, ZX201_URX_MEM_ONU_INFO,
			     base + ZX201_URX_INFO_BURST, &v) < 0)
		return -EIO;
	o->burst_det_pend += v >> 16;
	o->stats_burst_det += v >> 16;
	o->stats_burst_lost += v & 0xffffU;
	if (v >> 16)
		o->los_scans = 0;
	if (raw)
		*raw = v;
	return 0;
}

static int fpga132_onu_bip_read(struct fttr_ctx *ctx, struct fttr_onu *o,
				uint32_t *raw)
{
	uint32_t base = (uint32_t)o->onu_id * ZX201_URX_ONU_INFO_WORDS;
	uint32_t v = 0;

	if (fpga132_urx_read(ctx, ZX201_URX_MEM_ONU_INFO,
			     base + ZX201_URX_INFO_BIP, &v) < 0)
		return -EIO;
	o->stats_bip += v;
	if (raw)
		*raw = v;
	return 0;
}

static void fpga132_onu_burst_reset(struct fttr_ctx *ctx, struct fttr_onu *o)
{
	if (ctx->urx_ind_ok) {
		(void)fpga132_onu_burst_read(ctx, o, NULL);
		(void)fpga132_onu_bip_read(ctx, o, NULL);
	}
	o->los_armed = false;
	o->los_scans = 0;
	o->gasp_mono = 0;
	o->offline_why = FTTR_OFFLINE_OTHER;
	o->burst_valid = false;
	o->burst_det_pend = 0;
	o->burst_det_delta = 0;
	o->burst_det_o5 = 0;
	o->stats_burst_det = 0;
	o->stats_burst_lost = 0;
	o->stats_bip = 0;
}

static void fpga132_burst_tick(struct fttr_ctx *ctx)
{
	const int64_t mono_now = fttr_mono_sec();

	for (int i = 0; i < FTTR_MAX_ONUS; i++) {
		struct fttr_onu *o = &ctx->onus[i];

		if (!o->present || !o->online || o->blocked)
			continue;
		o->burst_valid = fpga132_onu_burst_read(ctx, o, NULL) == 0;
		o->burst_det_delta = o->burst_valid ? o->burst_det_pend : 0U;
		o->burst_det_pend = 0;
		o->burst_det_o5 += o->burst_det_delta;
		if (o->burst_det_delta)
			o->burst_seen_mono = mono_now;
	}
}

static void fpga132_onu_offline(struct fttr_ctx *ctx, struct fttr_onu *o)
{
	static const uint8_t none[10];

	fpga132_send_ploamd_repeat(ctx, o->onu_id, 0x05U, none);
	o->online = false;
	o->state = ONU_STATE_OFFLINE;
	o->offline_why = FTTR_OFFLINE_OTHER;
	o->online_since_mono = 0;
	fttr_onu_auth_reset(ctx, o);
	omci_olt_onu_forget(o);
	(void)fpga132_set_tcont_entry(ctx, o->alloc_id, o->onu_id, false);
	(void)fpga132_set_gem_dest(ctx, o->omci_gem, 0U);
	(void)fpga132_set_gem_dest(ctx, o->data_gem, 0U);
	fttr_flush_onu_datapath(o->onu_id);
	fpga132_dba_rebuild_steady_map(ctx);
}

static void fpga132_onu_silent(struct fttr_ctx *ctx, struct fttr_onu *o)
{
	const bool gasp = o->gasp_mono &&
			  o->last_seen_mono <= o->gasp_mono + FTTR_GASP_SEC;
	const bool dark = o->los_scans >= FTTR_LOS_SCANS ||
			  (o->burst_valid && o->burst_det_o5 &&
			   fttr_mono_sec() - o->burst_seen_mono >= FTTR_DARK_SEC);

	fpga132_onu_offline(ctx, o);
	if (dark)
		o->offline_why = gasp ? FTTR_OFFLINE_POWER : FTTR_OFFLINE_SILENT;
}

static bool fpga132_other_onu_in_service(const struct fttr_ctx *ctx,
					 const struct fttr_onu *o)
{
	for (int i = 0; i < FTTR_MAX_ONUS; i++) {
		const struct fttr_onu *n = &ctx->onus[i];

		if (n != o && fttr_onu_service_open(ctx, n) &&
		    n->state == ONU_STATE_OMCI_SYNCED)
			return true;
	}
	return false;
}

void fpga132_olt_relock_reset(struct fttr_ctx *ctx)
{
	ctx->relocks = 0;
	ctx->relock_mono = 0;
	ctx->relock_wait = 0;
	ctx->bringup_mono = 0;
	ctx->tune_mono = 0;
	ctx->tune_wait = 0;
	for (int i = 0; i < FTTR_MAX_ONUS; i++)
		ctx->onus[i].omci_relocks = 0;
}

static bool fpga132_relock(struct fttr_ctx *ctx, struct fttr_onu *o,
			   int64_t mono_now)
{
	bool bringup = ctx->bringup_mono > 0 &&
		       mono_now - ctx->bringup_mono < FTTR_RELOCK_BRINGUP_SEC;
	uint8_t max_relocks = bringup ? FTTR_MAX_RELOCKS_BRINGUP : FTTR_MAX_RELOCKS;
	int online = fpga132_online_count(ctx);
	int64_t wait;

	if (online <= 0 || fpga132_other_onu_in_service(ctx, o) ||
	    (o->state == ONU_STATE_OMCI_SYNCED && online > 1) ||
	    ctx->relocks >= max_relocks || ctx->relight_pending)
		return false;
	if (!bringup && ctx->relock_mono > 0 &&
	    mono_now - ctx->relock_mono < ctx->relock_wait)
		return false;

	ctx->relocks++;
	ctx->relock_mono = mono_now;
	wait = ctx->relock_wait > 0 ? ctx->relock_wait * 2 : FTTR_RELOCK_MIN_SEC;
	if (wait > FTTR_RELOCK_MAX_SEC)
		wait = FTTR_RELOCK_MAX_SEC;
	ctx->relock_wait = wait;
	if (bringup)
		ctx->bringup_mono = mono_now;
	ctx->drift_disturbed = true;

	for (int i = 0; i < FTTR_MAX_ONUS; i++) {
		struct fttr_onu *o2 = &ctx->onus[i];

		if (o2->present && (o2->online || o2->state == ONU_STATE_O4_RANGING))
			fpga132_onu_offline(ctx, o2);
	}
	(void)fpga132_olt_set_laser(ctx, false);
	ctx->relight_pending = true;
	fttr_schedule_relight(ctx, (int)FTTR_RELOCK_MS);
	return true;
}

static int fpga132_pop_ploamu(struct fttr_ctx *ctx, uint8_t *onu_id,
			      uint8_t *msg_id, uint8_t data[10],
			      uint32_t *info3, uint32_t *info4)
{
	uint32_t sta = 0, d0 = 0, d1 = 0, d2 = 0, i3 = 0, i4 = 0;

	if (fpga132_reg_read(ctx, FPGA132_REG_UPPPFDTS, &sta) < 0 || !(sta & 1U))
		return 0;

	(void)fpga132_reg_read(ctx, FPGA132_REG_UPPPFDT0, &d0);
	(void)fpga132_reg_read(ctx, FPGA132_REG_UPPPFDT1, &d1);
	(void)fpga132_reg_read(ctx, FPGA132_REG_UPPPFDT2, &d2);
	(void)fpga132_reg_read(ctx, FPGA132_REG_UPPPFDT3, &i3);
	(void)fpga132_reg_read(ctx, FPGA132_REG_UPPPFDT4, &i4);
	(void)fpga132_reg_write(ctx, FPGA132_REG_UPPPFDTS, 1U);

	if (i3 & (1U << 9))
		return -1;

	*onu_id = (uint8_t)((d0 >> 24) & 0xffU);
	*msg_id = (uint8_t)((d0 >> 16) & 0xffU);
	data[0] = (uint8_t)((d0 >> 8) & 0xffU);
	data[1] = (uint8_t)(d0 & 0xffU);
	data[2] = (uint8_t)((d1 >> 24) & 0xffU);
	data[3] = (uint8_t)((d1 >> 16) & 0xffU);
	data[4] = (uint8_t)((d1 >> 8) & 0xffU);
	data[5] = (uint8_t)(d1 & 0xffU);
	data[6] = (uint8_t)((d2 >> 24) & 0xffU);
	data[7] = (uint8_t)((d2 >> 16) & 0xffU);
	data[8] = (uint8_t)((d2 >> 8) & 0xffU);
	data[9] = (uint8_t)(d2 & 0xffU);
	*info3 = i3;
	*info4 = i4;
	return 1;
}

static bool fpga132_drain_ploamu(struct fttr_ctx *ctx, bool *mask_changed)
{
	uint8_t onu_id = 0, msg_id = 0, data[10];
	uint32_t info3 = 0, info4 = 0;
	bool got_any = false;
	int64_t mono_now = fttr_mono_sec();

	for (int n = 0; n < 256; n++) {
		int prc = fpga132_pop_ploamu(ctx, &onu_id, &msg_id, data,
					     &info3, &info4);

		if (prc == 0)
			break;
		if (prc < 0)
			continue;
		got_any = true;

		if (msg_id == 0x01U && (info3 & (1U << 10))) {
			char sn_str[17];
			struct fttr_onu *o;
			uint8_t assign_pl[10] = { 0 };

			format_gpon_sn(data, sn_str);
			o = fpga132_alloc_or_find_onu(ctx, sn_str, data);
			if (!o || o->blocked || (!ctx->cfg.auto_auth && !o->whitelisted))
				continue;
			o->enable_sn_left = 0;
			o->last_seen_mono = mono_now;
			if (o->state == ONU_STATE_O4_RANGING && o->assign_mono == mono_now)
				continue;
			if (o->online) {
				fpga132_onu_offline(ctx, o);
				*mask_changed = true;
			}
			o->assign_mono = mono_now;
			o->state = ONU_STATE_O4_RANGING;
			assign_pl[0] = o->onu_id;
			memcpy(&assign_pl[1], o->raw_sn, 8);
			fpga132_send_ploamd_repeat(ctx, 0xffU, 0x03U, assign_pl);
			(void)fpga132_set_tcont_entry(ctx, o->onu_id, o->onu_id, true);
			fprintf(stderr, "zte-fttrd: [fpga132] O3->O4 discovered SN=%s -> Assign_ONU-ID=%u\n",
				o->sn, o->onu_id);
		} else if (msg_id == 0x01U && (info3 & (1U << 8)) &&
			   onu_id < FTTR_MAX_ONUS) {
			struct fttr_onu *o = &ctx->onus[onu_id];
			uint32_t eqd;
			uint8_t cp_pl[10] = { 0 };
			bool svc;

			if (!o->present || o->blocked)
				continue;
			if (o->state != ONU_STATE_O4_RANGING) {
				o->last_seen_mono = mono_now;
				continue;
			}
			eqd = fpga132_calc_eqd(info3, info4);
			o->eqd_bits = eqd;
			o->eqd_adj = 0U;
			o->t3_ranged = FTTR_T3_RANGED;
			o->distance_m = (eqd < FTTR_EQD_AT_ZERO_M) ?
					((double)(FTTR_EQD_AT_ZERO_M - eqd) * 0.0804) : 0.0;
			o->last_seen_mono = mono_now;
			if (!fpga132_online_count(ctx) &&
			    (ctx->relock_mono <= 0 ||
			     mono_now - ctx->relock_mono > FTTR_RELOCK_REJOIN_SEC)) {
				ctx->bringup_mono = mono_now;
				if (ctx->relocks > 0 &&
				    mono_now - ctx->relock_mono >= ctx->relock_wait)
					ctx->relocks = 0;
			}
			if (!o->online)
				o->online_since_mono = mono_now;
			o->online = true;
			o->state = ONU_STATE_O5_OPERATION;
			o->drift_net = 0;
			o->drift_steps = 0;
			o->drift_no_dowi = 0;
			o->drift_both = 0;
			o->drift_read_ms = 0;
			o->drift_capped = false;
			fpga132_onu_burst_reset(ctx, o);
			o->burst_seen_mono = mono_now;

			fpga132_send_burst_length(ctx, o->onu_id, o->t3_ranged);
			fpga132_send_ranging_time(ctx, o);

			fttr_onu_auth_reset(ctx, o);
			omci_olt_onu_forget(o);
			svc = fttr_onu_service_open(ctx, o);

			cp_pl[0] = 0x01U;
			cp_pl[1] = (uint8_t)((o->omci_gem >> 4) & 0xffU);
			cp_pl[2] = (uint8_t)((o->omci_gem & 0x0fU) << 4);
			fpga132_send_ploamd_repeat(ctx, o->onu_id, 0x0eU, cp_pl);
			if (svc)
				fpga132_send_assign_alloc(ctx, o);

			(void)fpga132_set_tcont_entry(ctx, o->onu_id, o->onu_id, true);
			(void)fpga132_set_tcont_entry(ctx, o->alloc_id, o->onu_id, svc);
			(void)fpga132_set_gem_dest(ctx, o->omci_gem, 2U);
			fpga132_set_service_gems(ctx, o, svc);
			fpga132_dba_rebuild_steady_map(ctx);

			ctx->bip_watch_valid = false;
			ctx->bip_clean_since_mono = mono_now;
			o->prov_tries = 0;
			o->omci_timeouts = 0;
			o->omci_loss = 0;
			o->sync_unanswered = 0;
			if (svc)
				(void)omci_olt_provision_onu(ctx, o);
			else
				omci_olt_auth_start(ctx, o);
			*mask_changed = true;
			fprintf(stderr, "zte-fttrd: [fpga132] O4->O5 ONLINE onu=%u SN=%s EqD=%u bits (~%.1fm)\n",
				o->onu_id, o->sn, eqd, o->distance_m);
		} else if (msg_id == 0x03U && onu_id < FTTR_MAX_ONUS &&
			   ctx->onus[onu_id].present) {
			ctx->onus[onu_id].gasp_mono = mono_now;
		} else if (onu_id < FTTR_MAX_ONUS && ctx->onus[onu_id].present) {
			ctx->onus[onu_id].last_seen_mono = mono_now;
		}
	}
	return got_any;
}

static void fpga132_repeat_enable_sn(struct fttr_ctx *ctx)
{
	static const uint8_t none[10];

	for (int i = 0; i < FTTR_MAX_ONUS; i++) {
		struct fttr_onu *o = &ctx->onus[i];
		uint8_t msg[10] = { 0x00U };

		if (!o->present || o->blocked || o->online || !o->enable_sn_left)
			continue;
		o->enable_sn_left--;
		memcpy(msg + 1, o->raw_sn, 8);
		fpga132_send_ploamd_repeat(ctx, 0xffU, 0x06U, msg);
		fpga132_send_ploamd_repeat(ctx, o->onu_id, 0x05U, none);
	}
}

static void fpga132_dba_poll(struct fttr_ctx *ctx)
{
	bool ok = true;

	if (!ctx->dba_hw)
		return;
	(void)fpga132_dba_sync(ctx);
	if (!ctx->dba_hw)
		return;
	for (unsigned int i = 0; i < 13U; i++)
		ok = fpga132_reg_read(ctx, fpga132_dba_reg_addrs[i],
				      &ctx->dba_regs[i]) == 0 && ok;
	ctx->dba_regs_valid = ok;
	if (ok && ctx->laser_on) {
		const uint32_t v = ctx->dba_regs[5];

		if (ctx->dba_eom_have && v != ctx->dba_eom_last) {
			ctx->dba_eom_seen = true;
			ctx->dba_eom_still = 0;
		} else if (ctx->dba_eom_have && ctx->dba_eom_seen &&
			   ++ctx->dba_eom_still >= FTTR_DBA_EOM_STILL_MAX) {
			fpga132_dba_fallback(ctx, FTTR_DBA_R_STALLED);
			return;
		}
		ctx->dba_eom_last = v;
		ctx->dba_eom_have = true;
	}
}

static void fpga132_watch_upstream(struct fttr_ctx *ctx)
{
	uint32_t online = (uint32_t)fpga132_online_count(ctx);
	uint32_t bip = 0;

	if (!online || ctx->relight_pending) {
		ctx->bip_watch_valid = false;
		ctx->bip_watch_online = 0;
		return;
	}
	if (fpga132_reg_read(ctx, FPGA132_REG_URX_BIP_ERR, &bip) != 0)
		return;
	if (!ctx->bip_watch_valid || ctx->bip_watch_online != online) {
		ctx->bip_watch_prev = bip;
		ctx->bip_watch_online = online;
		ctx->bip_watch_valid = true;
		ctx->bip_watch_last_delta = 0;
		return;
	}
	ctx->bip_watch_last_delta = (bip - ctx->bip_watch_prev) & 0xffffffU;
	ctx->bip_watch_prev = bip;
	ctx->bip_watch_total += ctx->bip_watch_last_delta;
}

bool fpga132_olt_poll_ploam_and_ranging(struct fttr_ctx *ctx)
{
	static const uint8_t overhead[10] = {
		0x20, 0x00, 0x00, 0xaa, 0xab, 0x59, 0x83, 0x20, 0x00, 0x00
	};
	uint32_t ploam_cnt = 0;
	bool mask_changed = false, active = false, has_ranging = false;
	int64_t mono_now = fttr_mono_sec();

	fpga132_refresh_sysfs_telemetry(ctx);
	if (!ctx->hw_ready || !ctx->laser_on)
		return false;

	ctx->poll_tick++;

	if (fpga132_drain_ploamu(ctx, &mask_changed))
		active = true;

	for (int i = 0; i < FTTR_MAX_ONUS && !ctx->relight_pending; i++) {
		struct fttr_onu *o = &ctx->onus[i];

		if (!o->present || o->blocked || o->state != ONU_STATE_O4_RANGING)
			continue;
		if (mono_now - o->assign_mono > FTTR_ONU_RANGING_SEC) {
			fpga132_onu_offline(ctx, o);
			mask_changed = true;
			continue;
		}
		has_ranging = true;
		active = true;
		for (int n = 0; n < 2 && o->state == ONU_STATE_O4_RANGING &&
		     !ctx->relight_pending; n++) {
			fpga132_dba_open_quiet_window(ctx, o->onu_id, false);
			(void)fpga132_drain_ploamu(ctx, &mask_changed);
			if (!ctx->relight_pending)
				fpga132_dba_rebuild_steady_map(ctx);
		}
	}

	if (!has_ranging && !ctx->relight_pending &&
	    (ctx->poll_tick % 3U == 1U ||
	     (!ctx->dba_active && ctx->dba_fail_streak < 3U))) {
		int tries = fpga132_online_count(ctx) ? 1 : 2;

		fpga132_repeat_enable_sn(ctx);
		fpga132_send_ploamd_repeat(ctx, 0xffU, 0x01U, overhead);
		fpga132_send_burst_length(ctx, 0xffU, FTTR_T3_RANGED);
		for (int n = 0; n < tries && !has_ranging && !ctx->relight_pending; n++) {
			fpga132_dba_open_quiet_window(ctx, 0x00feU, true);
			if (fpga132_drain_ploamu(ctx, &mask_changed))
				active = true;
			if (!ctx->relight_pending)
				fpga132_dba_rebuild_steady_map(ctx);
			for (int i = 0; i < FTTR_MAX_ONUS; i++)
				has_ranging |= ctx->onus[i].present &&
					       ctx->onus[i].state == ONU_STATE_O4_RANGING;
		}
	}

	if (fpga132_reg_read(ctx, FPGA132_REG_PLOAMU_OK, &ploam_cnt) == 0 &&
	    (ploam_cnt & 0xffffU) > 0)
		active = true;

	fpga132_burst_tick(ctx);

	for (int i = 0; i < FTTR_MAX_ONUS && !ctx->relight_pending; i++) {
		struct fttr_onu *o = &ctx->onus[i];

		if (!o->present || !o->online)
			continue;
		if (o->last_seen_mono > 0 &&
		    (mono_now - o->last_seen_mono) > FTTR_ONU_STALE_SEC) {
			fttr_loid_released(ctx, o);
			fpga132_onu_silent(ctx, o);
			mask_changed = true;
			continue;
		}
		active = true;
		if (fttr_rereg_due(o, mono_now) &&
		    fpga132_other_onu_in_service(ctx, o)) {
			o->reregs++;
			o->rereg_mono = mono_now;
			ctx->rereg_mono = mono_now;
			fpga132_onu_offline(ctx, o);
			mask_changed = true;
			continue;
		}
		if (o->state == ONU_STATE_O5_OPERATION && !o->prov_phase &&
		    fttr_onu_service_open(ctx, o) &&
		    o->omci_timeouts >= FTTR_REREG_TIMEOUTS &&
		    o->omci_relocks < FTTR_MAX_RELOCKS &&
		    !fpga132_other_onu_in_service(ctx, o) &&
		    fpga132_relock(ctx, o, mono_now)) {
			o->omci_relocks++;
			mask_changed = true;
			continue;
		}
		(void)fpga132_reg_write(ctx, FPGA132_REG_RSSI_TRIG,
					0xc100002bU | ((uint32_t)o->onu_id << 8));
		usleep(1000);
		o->olt_rx_dbm = ux3326_sample_burst_rssi_dbm(ctx);

		if (o->state == ONU_STATE_O5_OPERATION && !o->prov_phase &&
		    fttr_onu_service_open(ctx, o) &&
		    o->prov_tries < FTTR_OMCI_MAX_TRIES &&
		    mono_now - o->provision_mono >=
		    (FTTR_OMCI_RETRY_SEC << (o->prov_tries ? o->prov_tries - 1U : 0U))) {
			(void)omci_olt_provision_onu(ctx, o);
		} else if (ctx->cfg.loid_mode != FTTR_LOID_LEGACY &&
			   o->state == ONU_STATE_O5_OPERATION && !o->prov_phase &&
			   (o->auth_state == FTTR_AUTH_PENDING ||
			    o->auth_state == FTTR_AUTH_REJECTED) &&
			   mono_now >= o->auth_retry_mono) {
			omci_olt_auth_start(ctx, o);
		}
		(void)omci_olt_poll_onu_telemetry(ctx, o);
	}

	fpga132_dba_poll(ctx);
	fpga132_watch_upstream(ctx);

	if (mask_changed)
		fttr_sync_datapath_sysfs(ctx, false);
	fpga132_led_update(ctx);
	return active;
}

int fpga132_olt_onu_stats(struct fttr_ctx *ctx, unsigned int id,
			  struct zx201_onu_stats *stats)
{
	struct zx201_onu_stats s = {};
	uint32_t hdr = 0, base;
	struct fttr_onu *o;
	const struct {
		uint32_t word;
		uint32_t *val;
	} rx[] = {
		{ ZX201_URX_INFO_PLOAM_VLD, &s.up_ploam_valid },
		{ ZX201_URX_INFO_PLOAM_ERR, &s.up_ploam_errors },
		{ ZX201_URX_INFO_PLOAM_FULL, &s.up_ploam_fifo_full },
		{ ZX201_URX_INFO_FEC_ERR_BLK, &s.up_fec_error_blocks },
		{ ZX201_URX_INFO_FEC_ERR_BIT, &s.up_fec_error_bits },
		{ ZX201_URX_INFO_FEC_COR_BLK, &s.up_fec_corrected_blocks },
		{ ZX201_URX_INFO_FEC_BLK, &s.up_fec_code_blocks },
		{ ZX201_URX_INFO_GEM_HDR, &hdr },
		{ ZX201_URX_INFO_GEM_BYTES, &s.up_gem_bytes },
	};

	if (id >= FTTR_MAX_ONUS || !stats)
		return -EINVAL;
	if (!ctx->cfg.enabled || !ctx->hw_ready || !ctx->laser_on)
		return -ENETDOWN;
	if (!ctx->urx_ind_ok)
		return -EOPNOTSUPP;
	o = &ctx->onus[id];
	if (!o->present || !o->online)
		return -ENOENT;

	base = (uint32_t)o->onu_id * ZX201_URX_ONU_INFO_WORDS;
	for (size_t i = 0; i < sizeof(rx) / sizeof(rx[0]); i++) {
		if (fpga132_urx_read(ctx, ZX201_URX_MEM_ONU_INFO,
				     base + rx[i].word, rx[i].val) < 0)
			return -EIO;
	}
	s.up_gem_ocg = hdr & 0xffffU;
	s.up_gem_ogsl = hdr >> 16;

	base = (uint32_t)o->onu_id * 2U;
	if (fpga132_ind_read1(ctx, FPGA132_REG_DTX_IND_CMD,
			      FPGA132_REG_DTX_IND_STA,
			      FPGA132_REG_DTX_IND_DATA0,
			      ZX201_DTX_MEM_ONU, base, &s.down_gem_frames) < 0 ||
	    fpga132_ind_read1(ctx, FPGA132_REG_DTX_IND_CMD,
			      FPGA132_REG_DTX_IND_STA,
			      FPGA132_REG_DTX_IND_DATA0,
			      ZX201_DTX_MEM_ONU, base + 1U, &s.down_payload_bytes) < 0)
		return -EIO;

	if (fpga132_onu_burst_read(ctx, o, NULL) < 0 ||
	    fpga132_onu_bip_read(ctx, o, NULL) < 0)
		return -EIO;
	s.up_burst_detected = o->stats_burst_det;
	s.up_burst_lost = o->stats_burst_lost;
	s.up_bip_errors = o->stats_bip;
	o->stats_burst_det = 0;
	o->stats_burst_lost = 0;
	o->stats_bip = 0;

	*stats = s;
	return 0;
}

void fpga132_olt_open_service(struct fttr_ctx *ctx, struct fttr_onu *o)
{
	if (!fttr_onu_service_open(ctx, o))
		return;
	fpga132_send_assign_alloc(ctx, o);
	(void)fpga132_set_tcont_entry(ctx, o->alloc_id, o->onu_id, true);
	fpga132_set_service_gems(ctx, o, true);
	fpga132_dba_rebuild_steady_map(ctx);
	fttr_sync_datapath_sysfs(ctx, false);
}

void fpga132_olt_auth_policy_changed(struct fttr_ctx *ctx)
{
	bool any = false;

	for (int i = 0; i < FTTR_MAX_ONUS; i++) {
		struct fttr_onu *o = &ctx->onus[i];

		if (!o->present || !o->online)
			continue;
		fpga132_onu_offline(ctx, o);
		any = true;
	}
	if (ctx->cfg.loid_mode != FTTR_LOID_LEGACY) {
		(void)fpga132_set_gem_dest(ctx, 0x0ffdU, 0U);
		(void)fpga132_set_gem_dest(ctx, 0x0ffeU, 0U);
	}
	if (any)
		fttr_sync_datapath_sysfs(ctx, false);
}

int fpga132_olt_reauth(struct fttr_ctx *ctx, int onu_id)
{
	bool found = false, changed = false;

	if (ctx->cfg.loid_mode == FTTR_LOID_LEGACY)
		return -EINVAL;
	if (onu_id >= FTTR_MAX_ONUS)
		return -ENOENT;
	for (int i = 0; i < FTTR_MAX_ONUS; i++) {
		struct fttr_onu *o = &ctx->onus[i];

		if ((onu_id >= 0 && i != onu_id) || !o->present || !o->online ||
		    o->blocked)
			continue;
		found = true;
		if (o->auth_state == FTTR_AUTH_OK) {
			fpga132_onu_offline(ctx, o);
			changed = true;
			continue;
		}
		if (o->state != ONU_STATE_O5_OPERATION || o->prov_phase)
			continue;
		o->auth_backoff = ctx->cfg.loid_retry_sec;
		o->auth_retry_mono = 0;
		omci_olt_auth_start(ctx, o);
	}
	if (changed)
		fttr_sync_datapath_sysfs(ctx, false);
	return found ? 0 : -ENOENT;
}

void fpga132_olt_drift_tick(struct fttr_ctx *ctx)
{
	int64_t now_ms = fttr_mono_ms();
	bool disturbed = ctx->drift_disturbed;
	uint8_t mode = ctx->cfg.drift_mode == FTTR_DRIFT_AUTO ?
		       FTTR_DRIFT_ON : ctx->cfg.drift_mode;

	ctx->drift_disturbed = false;
	if (!ctx->hw_ready || !ctx->laser_on || !ctx->urx_ind_ok ||
	    mode == FTTR_DRIFT_OFF)
		return;

	for (int i = 0; i < FTTR_MAX_ONUS; i++) {
		struct fttr_onu *o = &ctx->onus[i];
		const uint32_t lim = ctx->cfg.drift_limit >> 1;
		const uint32_t base = (uint32_t)o->onu_id * ZX201_URX_ONU_INFO_WORDS;
		uint32_t pos = 0, neg = 0, alm = 0, tot, avg_p, avg_n;
		uint32_t sig;
		bool fresh;
		int step;

		if (!o->present || !o->online || o->blocked) {
			o->drift_read_ms = 0;
			continue;
		}
		if (fpga132_urx_read(ctx, ZX201_URX_MEM_ONU_INFO,
				     base + ZX201_URX_INFO_DRIFT_POS, &pos) < 0 ||
		    fpga132_urx_read(ctx, ZX201_URX_MEM_ONU_INFO,
				     base + ZX201_URX_INFO_DRIFT_NEG, &neg) < 0) {
			o->drift_read_ms = 0;
			continue;
		}
		sig = o->eqd_bits + o->eqd_adj;
		fresh = disturbed || !o->drift_read_ms || o->drift_sig != sig ||
			now_ms - o->drift_read_ms > FTTR_DRIFT_STALE_MS;
		o->drift_read_ms = now_ms;
		o->drift_sig = sig;
		if (fresh)
			continue;

		tot = (pos >> 16) + (neg >> 16);
		avg_p = tot ? (pos & 0xffffU) / tot : 0U;
		avg_n = tot ? (neg & 0xffffU) / tot : 0U;
		o->drift_avg_pos = (uint16_t)avg_p;
		o->drift_avg_neg = (uint16_t)avg_n;
		if (mode != FTTR_DRIFT_ON || (!avg_p && !avg_n))
			continue;

		if (avg_p >= lim && avg_n <= lim)
			step = -(int)lim;
		else if (avg_p <= lim && avg_n >= lim)
			step = (int)lim;
		else
			continue;

		if (fpga132_urx_read(ctx, ZX201_URX_MEM_ONU_ALARM, o->onu_id, &alm) < 0)
			continue;
		o->drift_dowi = (alm & ZX201_URX_ALARM_DOWI) != 0;
		if (!o->drift_dowi) {
			o->drift_no_dowi++;
			continue;
		}
		if (o->drift_net + step > FTTR_DRIFT_MAX_NET ||
		    o->drift_net + step < -FTTR_DRIFT_MAX_NET ||
		    (step < 0 && o->eqd_bits < lim)) {
			o->drift_capped = true;
			continue;
		}
		o->eqd_bits = (uint32_t)((int64_t)o->eqd_bits + step);
		o->drift_net += step;
		o->drift_steps++;
		o->drift_sig = o->eqd_bits + o->eqd_adj;
		fpga132_send_ranging_time(ctx, o);
		ctx->drift_step_mono = fttr_mono_sec();
	}
}

int fpga132_olt_eqd_nudge(struct fttr_ctx *ctx, int onu_id, int bits)
{
	struct fttr_onu *o;

	if (onu_id < 0 || onu_id >= FTTR_MAX_ONUS || bits < -32 || bits > 32)
		return -EINVAL;
	o = &ctx->onus[onu_id];
	if (!o->online || (bits < 0 && o->eqd_bits < (uint32_t)-bits))
		return -ENODEV;
	o->eqd_bits = (uint32_t)((int64_t)o->eqd_bits + bits);
	fpga132_send_ranging_time(ctx, o);
	ctx->drift_step_mono = fttr_mono_sec();
	ctx->drift_hold_ticks = 0;
	return 0;
}

void fpga132_olt_relight_complete(struct fttr_ctx *ctx)
{
	if (!ctx->relight_pending)
		return;
	ctx->relight_pending = false;
	ctx->garbled_streak = 0;
	if (!ctx->hw_ready || !ctx->cfg.enabled || !ctx->bosa.calibrated)
		return;
	(void)fpga132_olt_set_laser(ctx, true);
}

void fpga132_olt_drop_onus(struct fttr_ctx *ctx)
{
	for (int i = 0; i < FTTR_MAX_ONUS; i++) {
		if (ctx->onus[i].online)
			fpga132_onu_offline(ctx, &ctx->onus[i]);
	}
}

void fpga132_olt_laser_lease_lost(struct fttr_ctx *ctx)
{
	bool relight = ctx->laser_on;

	fpga132_olt_drop_onus(ctx);
	(void)fpga132_olt_set_laser(ctx, false);
	if (!relight || !ctx->hw_ready || !ctx->cfg.enabled ||
	    !ctx->bosa.calibrated)
		return;
	fpga132_olt_relock_reset(ctx);
	ctx->relight_pending = true;
	fttr_schedule_relight(ctx, (int)FTTR_RELOCK_MS);
}

void fpga132_olt_los_tick(struct fttr_ctx *ctx)
{
	const int64_t mono_now = fttr_mono_sec();
	uint32_t gasp = 0;
	bool changed = false;

	if (!ctx->hw_ready || !ctx->laser_on || ctx->relight_pending ||
	    !ctx->urx_ind_ok)
		return;
	if (fpga132_reg_read(ctx, FPGA132_REG_URX_GASP, &gasp) == 0 && gasp)
		(void)fpga132_reg_write(ctx, FPGA132_REG_URX_GASP, gasp);

	for (int i = 0; i < FTTR_MAX_ONUS; i++) {
		struct fttr_onu *o = &ctx->onus[i];
		uint32_t alm = 0;

		if (!o->present || !o->online)
			continue;
		if (gasp & (1U << o->onu_id))
			o->gasp_mono = mono_now;
		if (fpga132_urx_read(ctx, ZX201_URX_MEM_ONU_ALARM, o->onu_id, &alm) < 0) {
			o->los_scans = 0;
			continue;
		}
		if (!(alm & (ZX201_URX_ALARM_LOSI | ZX201_URX_ALARM_LOFI))) {
			o->los_scans = 0;
			if (o->burst_det_o5)
				o->los_armed = true;
			continue;
		}
		if (!o->los_armed || o->blocked || o->state != ONU_STATE_OMCI_SYNCED)
			continue;
		if (!o->los_scans)
			o->los_mono = mono_now;
		o->los_scans++;
		if (fpga132_onu_burst_read(ctx, o, NULL) < 0 ||
		    o->last_seen_mono >= o->los_mono)
			o->los_scans = 0;
		if (o->los_scans >= FTTR_LOS_SCANS) {
			fttr_loid_released(ctx, o);
			fpga132_onu_silent(ctx, o);
			changed = true;
		}
	}
	if (changed) {
		fttr_sync_datapath_sysfs(ctx, false);
		fpga132_led_update(ctx);
	}
}

int fpga132_olt_isolate_onu(struct fttr_ctx *ctx, uint8_t onu_id, bool isolate)
{
	struct fttr_onu *o;
	uint8_t msg[10] = { isolate ? 0xffU : 0x00U };
	bool was_blocked;

	if (onu_id >= FTTR_MAX_ONUS || !ctx->onus[onu_id].present)
		return -ENOENT;
	o = &ctx->onus[onu_id];
	if (!o->raw_sn[0] && !o->raw_sn[1] && o->sn[0])
		zx201_parse_gpon_sn(o->sn, o->raw_sn);
	memcpy(msg + 1, o->raw_sn, 8);

	was_blocked = o->blocked;
	o->blocked = isolate;
	o->enable_sn_left = (!isolate && was_blocked && !o->online) ? 120U : 0U;
	if (isolate) {
		fttr_loid_released(ctx, o);
		o->online = false;
		o->online_since_mono = 0;
		o->state = ONU_STATE_ROGUE_ISOLATED;
		(void)fpga132_set_tcont_entry(ctx, o->alloc_id, o->onu_id, false);
		(void)fpga132_set_gem_dest(ctx, o->omci_gem, 0U);
		(void)fpga132_set_gem_dest(ctx, o->data_gem, 0U);
		omci_olt_onu_forget(o);
		fttr_flush_onu_datapath(onu_id);
	} else {
		o->state = ONU_STATE_OFFLINE;
	}
	fpga132_dba_rebuild_steady_map(ctx);
	fttr_sync_datapath_sysfs(ctx, false);
	if (!ctx->hw_ready)
		return 0;
	fpga132_send_ploamd_repeat(ctx, 0xffU, 0x06U, msg);
	return fpga132_send_ploamd(ctx, 0xffU, 0x06U, msg);
}

int fpga132_olt_reboot_onu(struct fttr_ctx *ctx, uint8_t onu_id)
{
	uint8_t msg[10] = { 0 };
	struct fttr_onu *o;

	if (onu_id >= FTTR_MAX_ONUS || !ctx->onus[onu_id].present)
		return -ENOENT;
	o = &ctx->onus[onu_id];
	o->online = false;
	o->online_since_mono = 0;
	o->state = ONU_STATE_OFFLINE;
	(void)fpga132_set_tcont_entry(ctx, o->alloc_id, o->onu_id, false);
	(void)fpga132_set_gem_dest(ctx, o->omci_gem, 0U);
	(void)fpga132_set_gem_dest(ctx, o->data_gem, 0U);
	omci_olt_onu_forget(o);
	fttr_flush_onu_datapath(onu_id);
	fpga132_dba_rebuild_steady_map(ctx);
	fttr_sync_datapath_sysfs(ctx, false);
	if (!ctx->hw_ready)
		return -ENODEV;
	return fpga132_send_ploamd(ctx, onu_id, 0x05U, msg);
}

void fpga132_led_update(struct fttr_ctx *ctx)
{
	static int last_val = -1;
	bool muted = (access("/var/run/zte-leds-muted", F_OK) == 0);
	bool any_online = false;
	bool g301_manual = false;
	int want, fd = -1;

	for (int i = 0; i < FTTR_MAX_ONUS; i++) {
		if (ctx->onus[i].present && ctx->onus[i].online) {
			any_online = true;
			break;
		}
	}
	want = (!muted && ctx->laser_on && any_online) ? 1 : 0;
	if (want == last_val)
		return;

	fd = open("/sys/class/leds/green:fttr/brightness", O_WRONLY | O_CLOEXEC);
	if (fd < 0) {
		g301_manual = fttr_g301_olt_led_manual_assigned();
		if (!g301_manual)
			fd = open("/sys/class/leds/green:olt/brightness",
				  O_WRONLY | O_CLOEXEC);
	}
	if (fd < 0 && !g301_manual && fttr_g301_auto_olt_led())
		fd = open("/sys/class/leds/:olt/brightness", O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return;
	if (write(fd, want ? "1" : "0", 1) == 1)
		last_val = want;
	close(fd);
}

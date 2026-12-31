/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Host unit test for ZX279132 External SRAM FPGA OLT HAL (fpga132_olt.c):
 *   cc -std=gnu11 -Wall -Wextra -Werror -fsanitize=address,undefined \
 *      -I../src test_fpga132_olt.c ../src/loid_auth.c ../src/zx201_dba.c
 *
 * Verifies:
 *  1. 16-byte struct fpga132_kreq + 7-byte READ (0x35) & 7-byte WRITE (0x36)
 *     byte-exact SPI framing (including 7th trailing latch clock byte = 0x00)
 *     and strict 15-bit 0x0000..0x4eff address bound (-EACCES on > 0x4eff / 25-bit).
 *  2. Quiet STANDBY when bitstream is missing and hot STANDBY -> READY activation
 *     via fpga132_olt_poll_standby() once sysfs fpga_state becomes "ready".
 *  3. Full ZX279132 FPGA OLT (native 1.244G CDR) hardware initialization sequence:
 *     - Fail-closed 0x4400 = 0x00000005 before MAC reset release
 *     - Mod 1 ETH_WRAP (0x0102..0x0106) + Mod 3 0x0807 == 0x00000003 (gii_cfg)
 *     - Mod 4 URSM (0x2009=0x11, 0x2313=1) + Mod 5 GREG/GURX/GDTX/TDMDBA
 *     - Zero access to ZX279201 registers (0x0038 GPIO_OUT, 0x004c, 0x0600xx)
 *  4. Kernel dead-man laser lease (_IOWR('z', 0x37, uint32_t)) arm/feed/expiry/disarm.
 *  5. End-to-end GPON PLOAM O3 -> O4 -> O5 ranging + EqD + LOID auth callback
 *     (ctx->olt_open_service -> fpga132_olt_open_service) + OMCI MIB provisioning
 *     + onu_stats + drift control + hardware SR-DBA mode.
 */
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define TEST_SYSFS_DIR	"test_fpga132_sysfs.dir"
#define FPGA132_SYSFS_DIR TEST_SYSFS_DIR
#define FPGA132_DBA_SAVE "test_fpga132.dba-hw.orig"
#define FPGA132_DBA_GUARD "test_fpga132.dba-hw.arming"

static int sim_open(const char *path, int flags, ...);
static int sim_access(const char *path, int mode);
static int sim_close(int fd);
static int sim_ioctl(int fd, unsigned long cmd, ...);
static int sim_usleep(unsigned int us);
static int sim_clock(int id, struct timespec *ts);
static ssize_t sim_send(int fd, const void *buf, size_t n, int flags);
static ssize_t sim_recv(int fd, void *buf, size_t n, int flags);

#define open sim_open
#define access sim_access
#define close sim_close
#define ioctl sim_ioctl
#define usleep sim_usleep
#define clock_gettime sim_clock
#define send sim_send
#define recv sim_recv
#include "../src/fpga132_olt.c"
#include "../src/omci_olt.c"
#undef open
#undef access
#undef close
#undef ioctl
#undef usleep
#undef clock_gettime
#undef send
#undef recv

#define SIM_PERIPH_FD	88

static struct fttr_ctx ctx;
static int64_t now_us = 1000000000LL;
static uint32_t regs[FPGA132_MAX_REG + 1U];
static uint32_t urx_tcont[0x1000];
static uint8_t ursm_gem_dest[0x1000];
static uint32_t urx_info[FTTR_MAX_ONUS * ZX201_URX_ONU_INFO_WORDS];
static uint32_t urx_alarm[FTTR_MAX_ONUS];
static uint32_t dtx_onu_cnt[FTTR_MAX_ONUS * 2U];

static struct {
	uint8_t cmd_byte0;
	uint8_t frame[7];
	uint16_t reg;
	uint32_t val;
} wlog[4096];
static unsigned int wlog_n;
static unsigned int rlog_n;

static bool sim_periph_ready = true;
static bool sim_lease_expire_next;
static uint32_t sim_last_lease_ms;
static unsigned int sim_lease_calls;
static uint32_t sim_last_datapath_mask;
static unsigned int sim_relight_sched;
static const char *sim_led_path;
static bool sim_led_auto;
static bool sim_led_manual;
static unsigned int sim_led_manual_calls;
static unsigned int sim_led_auto_calls;
static bool sim_muted;

static struct {
	bool here;
	uint8_t st; /* 3=O3, 4=O4, 5=O5 */
	uint8_t id;
	uint8_t sn[8];
	uint8_t sync;
	int64_t said_us;
	uint32_t ranged_eqd;
} slave;

static struct zx201_omci_frame rxq[64];
static unsigned int rxn;
static int rx_error;
static bool rx_short;
static int tx_error;
static bool tx_short;

static void put_le32_bytes(uint32_t *dst_le, uint32_t val)
{
	uint8_t b[4] = {
		(uint8_t)(val & 0xffU),
		(uint8_t)((val >> 8) & 0xffU),
		(uint8_t)((val >> 16) & 0xffU),
		(uint8_t)((val >> 24) & 0xffU),
	};

	memcpy(dst_le, b, sizeof(b));
}

static void write_host_file(const char *name, const char *val)
{
	char path[256];
	int fd;

	(void)mkdir(TEST_SYSFS_DIR, 0700);
	snprintf(path, sizeof(path), "%s/%s", TEST_SYSFS_DIR, name);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	assert(fd >= 0);
	assert(write(fd, val, strlen(val)) == (ssize_t)strlen(val));
	close(fd);
}

static void cleanup_sysfs_dir(void)
{
	static const char * const files[] = {
		"olt_type", "fpga_state", "fpga_vendor",
		"fpga_version", "fpga_uid", "fpga_temp_mc", "brightness", NULL
	};
	char path[256];

	for (int i = 0; files[i]; i++) {
		snprintf(path, sizeof(path), "%s/%s", TEST_SYSFS_DIR, files[i]);
		(void)unlink(path);
	}
	(void)rmdir(TEST_SYSFS_DIR);
	(void)unlink(FPGA132_DBA_SAVE);
	(void)unlink(FPGA132_DBA_GUARD);
}

static int sim_open(const char *path, int flags, ...)
{
	if (strcmp(path, FPGA132_PERIPH_DEV) == 0) {
		if (!sim_periph_ready) {
			errno = ENODEV;
			return -1;
		}
		return SIM_PERIPH_FD;
	}
	/* Disallow touching real host /sys/class/leds during unit tests */
	if (strncmp(path, "/sys/class/leds/", 16) == 0) {
		if (sim_led_path && !strcmp(path, sim_led_path))
			return open(TEST_SYSFS_DIR "/brightness", flags);
		errno = ENOENT;
		return -1;
	}
	return open(path, flags);
}

static int sim_access(const char *path, int mode)
{
	if (!strcmp(path, "/var/run/zte-leds-muted"))
		return sim_muted ? 0 : -1;
	return access(path, mode);
}

bool fttr_g301_auto_olt_led(void)
{
	sim_led_auto_calls++;
	return sim_led_auto;
}

bool fttr_g301_olt_led_manual_assigned(void)
{
	sim_led_manual_calls++;
	return sim_led_manual;
}

static int sim_close(int fd)
{
	if (fd == SIM_PERIPH_FD)
		return 0;
	return close(fd);
}

static int sim_clock(int id, struct timespec *ts)
{
	(void)id;
	ts->tv_sec = now_us / 1000000LL;
	ts->tv_nsec = (long)((now_us % 1000000LL) * 1000LL);
	return 0;
}

static int sim_usleep(unsigned int us)
{
	now_us += us;
	regs[FPGA132_REG_DTX_SUPERCNT] += us / 125U + 1U;
	if (slave.here && slave.st == 5U && ctx.laser_on) {
		uint32_t idx = (uint32_t)slave.id * ZX201_URX_ONU_INFO_WORDS +
			       ZX201_URX_INFO_BURST;
		uint32_t det = (urx_info[idx] >> 16) + 1U;

		if (det > 0xffffU)
			det = 0xffffU;
		urx_info[idx] = (det << 16) | (urx_info[idx] & 0xffffU);
	}
	return 0;
}

static void sim_handle_ploamd(void)
{
	uint32_t d0 = regs[FPGA132_REG_PLOAMD_DATA0];
	uint32_t d1 = regs[FPGA132_REG_PLOAMD_DATA1];
	uint32_t d2 = regs[FPGA132_REG_PLOAMD_DATA2];
	uint8_t onu = (uint8_t)(d0 >> 24);
	uint8_t msg = (uint8_t)((d0 >> 16) & 0xffU);
	uint8_t sn[8] = {
		(uint8_t)d0,
		(uint8_t)(d1 >> 24), (uint8_t)(d1 >> 16),
		(uint8_t)(d1 >> 8), (uint8_t)d1,
		(uint8_t)(d2 >> 24), (uint8_t)(d2 >> 16),
		(uint8_t)(d2 >> 8),
	};

	if (!slave.here)
		return;
	if (msg == 0x03U && onu == 0xffU && slave.st == 3U &&
	    memcmp(sn, slave.sn, 8) == 0) {
		slave.id = (uint8_t)((d0 >> 8) & 0xffU);
		slave.st = 4U;
	} else if (msg == 0x04U && onu == slave.id) {
		slave.ranged_eqd = ((d0 & 0xffU) << 24) | (d1 >> 8);
	} else if (msg == 0x05U && (onu == slave.id || onu == 0xffU) &&
		   slave.st > 3U) {
		slave.st = 3U;
	}
}

static uint32_t sim_pop_ploamu(void)
{
	const uint8_t *n = slave.sn;

	if (!slave.here || !ctx.laser_on || (slave.st != 3U && slave.st != 4U))
		return 0U;
	if (now_us < slave.said_us + 50000LL)
		return 0U;
	slave.said_us = now_us;

	regs[FPGA132_REG_UPPPFDT0] =
		(slave.st == 4U ? ((uint32_t)slave.id << 24) : 0xff000000U) |
		0x010000U | ((uint32_t)n[0] << 8) | n[1];
	regs[FPGA132_REG_UPPPFDT1] =
		((uint32_t)n[2] << 24) | ((uint32_t)n[3] << 16) |
		((uint32_t)n[4] << 8) | n[5];
	regs[FPGA132_REG_UPPPFDT2] =
		((uint32_t)n[6] << 24) | ((uint32_t)n[7] << 16);
	/* O3: SN bit10=1 (0x4410); O4: ranging bit8=1 (0x4110) */
	regs[FPGA132_REG_UPPPFDT3] = slave.st == 4U ? 0x4110U : 0x4410U;
	/* ~12 m fibre delay */
	regs[FPGA132_REG_UPPPFDT4] = (14201U << 16) | 13650U;
	if (slave.st == 4U)
		slave.st = 5U;
	return 1U;
}

static int sim_ioctl(int fd, unsigned long cmd, ...)
{
	va_list ap;

	assert(fd == SIM_PERIPH_FD);
	va_start(ap, cmd);

	if (cmd == (unsigned long)FPGA132_IOC_LASER_LEASE) {
		uint32_t *ms = va_arg(ap, uint32_t *);

		va_end(ap);
		assert(ms != NULL);
		sim_lease_calls++;
		sim_last_lease_ms = *ms;
		if (sim_lease_expire_next && *ms > 0U) {
			sim_lease_expire_next = false;
			/* Kernel dead-man watchdog already forced 0x4400 dark */
			regs[FPGA132_REG_DTX_TX_CFG] = FPGA132_DTX_LASER_OFF_SAFE;
			errno = ETIMEDOUT;
			return -1;
		}
		return 0;
	}

	assert(cmd == FPGA132_IOC_READ || cmd == FPGA132_IOC_WRITE);
	{
		struct fpga132_kreq *req = va_arg(ap, struct fpga132_kreq *);
		uint16_t reg;
		uint32_t val;

		va_end(ap);
		assert(req != NULL);
		if (!sim_periph_ready) {
			errno = ENODEV;
			return -1;
		}

		/* Verify never polluted by ZX279201 25-bit <<7 framing */
		reg = (uint16_t)(((uint16_t)(req->frame[0] & 0x7fU) << 8) |
				 req->frame[1]);
		assert(reg <= FPGA132_MAX_REG);
		assert(reg != ZX201_REG_GPIO_OUT);
		assert(reg != ZX201_REG_CHIP_ID);

		if (cmd == FPGA132_IOC_WRITE) {
			/* MSB=1 write bit and 7th trailing latch clock byte == 0x00 */
			assert((req->frame[0] & 0x80U) == 0x80U);
			assert(req->frame[6] == 0x00U);
			val = ((uint32_t)req->frame[2] << 24) |
			      ((uint32_t)req->frame[3] << 16) |
			      ((uint32_t)req->frame[4] << 8) |
			      (uint32_t)req->frame[5];

			if (wlog_n < sizeof(wlog) / sizeof(wlog[0])) {
				wlog[wlog_n].cmd_byte0 = req->frame[0];
				memcpy(wlog[wlog_n].frame, req->frame, 7);
				wlog[wlog_n].reg = reg;
				wlog[wlog_n].val = val;
				wlog_n++;
			}

			if (reg == FPGA132_REG_URX_GASP)
				regs[reg] &= ~val;
			else
				regs[reg] = val;

			if (reg == FPGA132_REG_PLOAMD_CTRL && (val & 1U)) {
				sim_handle_ploamd();
				regs[FPGA132_REG_PLOAMD_CTRL] = 0U;
			}
			if (reg == FPGA132_REG_URX_IND_DATA0) {
				uint32_t icmd = regs[FPGA132_REG_URX_IND_CMD];
				uint32_t mem = (icmd >> 20) & 0x0fU;
				uint32_t addr = icmd & 0xfffU;

				if (!(icmd & ZX201_URX_IND_RD) &&
				    mem == ZX201_URX_MEM_TCONT)
					urx_tcont[addr] = val;
			}
			if (reg == FPGA132_REG_URSM_IND_DATA0) {
				uint32_t icmd = regs[FPGA132_REG_URSM_IND_CMD];
				uint32_t mem = (icmd >> 20) & 0x0fU;
				uint32_t addr = icmd & 0xfffU;

				if (mem == 0x01U)
					ursm_gem_dest[addr] = (uint8_t)(val & 0x7U);
			}
			if (reg == FPGA132_REG_URX_IND_CMD &&
			    (val & ZX201_URX_IND_RD)) {
				uint32_t mem = (val >> 20) & 0x0fU;
				uint32_t addr = val & 0xfffU;

				if (mem == ZX201_URX_MEM_TCONT) {
					regs[FPGA132_REG_URX_IND_DATA0] = urx_tcont[addr];
				} else if (mem == ZX201_URX_MEM_ONU_ALARM) {
					regs[FPGA132_REG_URX_IND_DATA0] =
						addr < FTTR_MAX_ONUS ? urx_alarm[addr] : 0U;
				} else if (mem == ZX201_URX_MEM_ONU_INFO &&
					   addr < sizeof(urx_info) / sizeof(urx_info[0])) {
					regs[FPGA132_REG_URX_IND_DATA0] = urx_info[addr];
					urx_info[addr] = 0U; /* clear-on-read */
				} else {
					regs[FPGA132_REG_URX_IND_DATA0] = 0U;
				}
			}
			if (reg == FPGA132_REG_DTX_IND_CMD &&
			    (val & ZX201_URX_IND_RD)) {
				uint32_t mem = (val >> 20) & 0x0fU;
				uint32_t addr = val & 0xfffU;

				if (mem == ZX201_DTX_MEM_ONU &&
				    addr < sizeof(dtx_onu_cnt) / sizeof(dtx_onu_cnt[0])) {
					regs[FPGA132_REG_DTX_IND_DATA0] = dtx_onu_cnt[addr];
					dtx_onu_cnt[addr] = 0U;
				}
			}
			return 0;
		}

		/* READ (0x35): MSB=0 and 3rd turnaround byte == 0x00 */
		assert((req->frame[0] & 0x80U) == 0U);
		assert(req->frame[2] == 0x00U);
		rlog_n++;

		switch (reg) {
		case FPGA132_REG_URX_IND_STA:
		case FPGA132_REG_URSM_IND_STA:
		case FPGA132_REG_DTX_IND_STA:
		case FPGA132_REG_DBA_BWMST:
			val = 1U;
			break;
		case FPGA132_REG_DBA_CHS:
			val = 7U;
			break;
		case FPGA132_REG_DBA_CPU_CTRL:
			val = regs[reg] & ~ZX201_DBA_CPU_SN_START;
			break;
		case FPGA132_REG_DBA_CBAC:
			val = (regs[reg] & ~(1U << 8)) | (1U << 16);
			break;
		case FPGA132_REG_DBA_EOM_EOF_CNT:
			val = ((uint32_t)(now_us / 500LL)) << 16;
			break;
		case FPGA132_REG_UPPPFDTS:
			val = sim_pop_ploamu();
			break;
		default:
			val = regs[reg];
			break;
		}
		put_le32_bytes(&req->val_le, val);
	}
	return 0;
}

static ssize_t sim_send(int fd, const void *buf, size_t n, int flags)
{
	struct zx201_omci_frame f;

	(void)fd;
	(void)flags;
	assert(n == sizeof(f));
	if (tx_error) {
		errno = tx_error;
		return -1;
	}
	if (tx_short)
		return (ssize_t)n - 1;
	memcpy(&f, buf, n);
	if (!slave.here || slave.st != 5U || ntohs(f.gem_be) != slave.id)
		return (ssize_t)n;

	assert(rxn < sizeof(rxq) / sizeof(rxq[0]));
	memset(f.content, 0, sizeof(f.content));
	if ((f.msg_type & 0x1fU) == 9U && ntohs(f.me_class_be) == 65530U) {
		/* CTC LOID GET (mask 0x4000) or Password GET (mask 0x2000) */
		struct omci_req r;

		if (omci_prov_req(&ctx.onus[slave.id], &r) && r.c[0] == 0x20U) {
			f.content[1] = 0x20U;
			memcpy(&f.content[3], FTTR_CT_FTTR_LOID_PW,
			       sizeof(FTTR_CT_FTTR_LOID_PW) - 1U);
		} else {
			f.content[1] = 0x40U;
			memcpy(&f.content[3], FTTR_CT_FTTR_LOID,
			       sizeof(FTTR_CT_FTTR_LOID) - 1U);
		}
	} else if ((f.msg_type & 0x1fU) == 9U && ntohs(f.me_class_be) == 2U) {
		f.content[3] = slave.sync;
	}
	f.msg_type = (uint8_t)(0x20U | (f.msg_type & 0x1fU));
	rxq[rxn++] = f;
	return (ssize_t)n;
}

static ssize_t sim_recv(int fd, void *buf, size_t n, int flags)
{
	(void)fd;
	(void)flags;
	if (rx_error) {
		errno = rx_error;
		rx_error = 0;
		return -1;
	}
	if (rx_short) {
		rx_short = false;
		memset(buf, 0, n - 1);
		return (ssize_t)n - 1;
	}
	if (!rxn) {
		errno = EAGAIN;
		return -1;
	}
	memcpy(buf, &rxq[0], n);
	memmove(&rxq[0], &rxq[1], --rxn * sizeof(rxq[0]));
	return (ssize_t)n;
}

/* Stubs required by fpga132_olt.c / omci_olt.c without linking zx201_olt.c */
void fttr_sync_datapath_sysfs(struct fttr_ctx *c, bool force)
{
	uint32_t mask = 0;

	(void)force;
	for (int i = 0; i < FTTR_MAX_ONUS; i++) {
		if (fttr_onu_service_open(c, &c->onus[i]))
			mask |= (1U << c->onus[i].onu_id);
	}
	sim_last_datapath_mask = mask;
}

void fttr_flush_onu_datapath(uint8_t onu_id)
{
	(void)onu_id;
}

void fttr_schedule_relight(struct fttr_ctx *c, int delay_ms)
{
	(void)c;
	(void)delay_ms;
	sim_relight_sched++;
}

double ux3326_sample_burst_rssi_dbm(struct fttr_ctx *c)
{
	(void)c;
	return -18.5;
}

void zx201_parse_gpon_sn(const char *sn_str, uint8_t raw[8])
{
	memset(raw, 0, 8);
	if (strlen(sn_str) == 12) {
		memcpy(raw, sn_str, 4);
		for (int i = 0; i < 4; i++) {
			char byte_hex[3] = { sn_str[4 + i * 2], sn_str[5 + i * 2], 0 };

			raw[4 + i] = (uint8_t)strtoul(byte_hex, NULL, 16);
		}
	}
}

void zx201_olt_open_service(struct fttr_ctx *c, struct fttr_onu *o)
{
	(void)c;
	(void)o;
	/* Must NEVER be called when ctx.is_fpga132 is active! */
	assert(!"zx201_olt_open_service must never be invoked on ZX279132 FPGA!");
}

static void reset_sim_hw(void)
{
	memset(&ctx, 0, sizeof(ctx));
	memset(regs, 0, sizeof(regs));
	memset(urx_tcont, 0, sizeof(urx_tcont));
	memset(ursm_gem_dest, 0, sizeof(ursm_gem_dest));
	memset(urx_info, 0, sizeof(urx_info));
	memset(urx_alarm, 0, sizeof(urx_alarm));
	memset(dtx_onu_cnt, 0, sizeof(dtx_onu_cnt));
	memset(&slave, 0, sizeof(slave));
	wlog_n = 0;
	rlog_n = 0;
	rxn = 0;
	rx_error = 0;
	rx_short = false;
	tx_error = 0;
	tx_short = false;
	sim_periph_ready = true;
	sim_lease_expire_next = false;
	sim_last_lease_ms = 0;
	sim_lease_calls = 0;
	sim_last_datapath_mask = 0;
	sim_relight_sched = 0;
	sim_led_path = NULL;
	sim_led_auto = false;
	sim_led_manual = false;
	sim_led_manual_calls = 0;
	sim_led_auto_calls = 0;
	sim_muted = false;

	ctx.periph_fd = -1;
	ctx.omci_sock = 9;
	ctx.host_mac[0] = 0x02;
	ctx.host_mac[1] = 0x11;
	ctx.host_mac[2] = 0x22;
	ctx.host_mac[3] = 0x33;
	ctx.host_mac[4] = 0x44;
	ctx.host_mac[5] = 0x55;

	/* Seed ZX279132 FPGA readiness & telemetry registers */
	regs[FPGA132_REG_VERSION_DATA] = 0x23091501U;
	regs[FPGA132_REG_INIT_STA] = 0x00000017U;
	regs[FPGA132_REG_GPON_INIT_DONE] = 0x00000001U;
	regs[FPGA132_REG_URX_INIT_DONE] = 0x00000003U;
	regs[FPGA132_REG_PCS_STATUS_VEC] = 0x00001001U;
	regs[FPGA132_REG_UID0] = 0x1320a5a5U;
	regs[FPGA132_REG_UID1] = 0x5a5a0761U;
	regs[FPGA132_REG_UID2] = 0x0100cafeU;
	/* XADC raw ~51.8 C: ((2635 * 503975) >> 12) - 273150 = 51023 mC */
	regs[FPGA132_REG_XADC_TEMP] = 2635U << 20;
	regs[FPGA132_REG_GREG_XGPON_SEL] = 0x00000c00U;
	regs[FPGA132_REG_URX_PON_201] = 0x000407ffU;
}

static void test_spi_7b_framing_and_bounds(void)
{
	uint32_t v = 0;

	reset_sim_hw();
	ctx.periph_fd = SIM_PERIPH_FD;

	/* 1. Reject > 0x4eff (including ZX279201 25-bit 0x030030) with -EACCES */
	assert(fpga132_reg_read(&ctx, 0x4f00U, &v) == -EACCES);
	assert(fpga132_reg_write(&ctx, 0x4f00U, 1U) == -EACCES);
	assert(fpga132_reg_read(&ctx, 0x030030U, &v) == -EACCES);
	assert(fpga132_reg_write(&ctx, 0x030400U, 1U) == -EACCES);
	assert(wlog_n == 0U && rlog_n == 0U);

	/* 2. Exact 7-byte write frame {0x80|hi7, lo8, be32[0..3], 0x00} */
	assert(fpga132_reg_write(&ctx, FPGA132_REG_GII_CFG, 0x00000003U) == 0);
	assert(wlog_n == 1U);
	assert(wlog[0].frame[0] == 0x88U);
	assert(wlog[0].frame[1] == 0x07U);
	assert(wlog[0].frame[2] == 0x00U);
	assert(wlog[0].frame[3] == 0x00U);
	assert(wlog[0].frame[4] == 0x00U);
	assert(wlog[0].frame[5] == 0x03U);
	assert(wlog[0].frame[6] == 0x00U);

	/* 3. Exact 7-byte read frame {hi7, lo8, 0x00, rx[0..3]} */
	regs[0x4effU] = 0xdeadbeefU;
	assert(fpga132_reg_read(&ctx, 0x4effU, &v) == 0);
	assert(v == 0xdeadbeefU);
}

static void test_standby_and_hot_activation(void)
{
	reset_sim_hw();
	sim_periph_ready = false;
	write_host_file("olt_type", "zx279132-fpga\n");
	write_host_file("fpga_state", "missing_bitstream\n");
	write_host_file("fpga_vendor", "none\n");

	ctx.cfg.enabled = true;
	ctx.cfg.auto_auth = true;
	ctx.cfg.dba_mode = FTTR_DBA_STATIC;
	ctx.bosa.calibrated = true;

	assert(fpga132_detect_platform());
	assert(fpga132_olt_hw_init(&ctx) == 0);
	assert(!ctx.hw_ready && !ctx.laser_on);
	assert(strcmp(ctx.fpga_state, "missing_bitstream") == 0);
	assert(wlog_n == 0U && rlog_n == 0U);
	assert(!fpga132_olt_poll_standby(&ctx));

	/* User uploads fpga_firmware_zg.bin -> kernel transitions to "ready" */
	sim_periph_ready = true;
	write_host_file("fpga_state", "ready\n");
	write_host_file("fpga_vendor", "pango-zg\n");
	write_host_file("fpga_version", "0x23091501\n");
	write_host_file("fpga_uid", "1320a5a55a5a07610100cafe\n");
	write_host_file("fpga_temp_mc", "48750\n");

	assert(fpga132_olt_poll_standby(&ctx));
	assert(ctx.hw_ready && ctx.laser_on && ctx.urx_ind_ok);
	assert(ctx.is_fpga132 && !ctx.urx_2x);
	assert(fttr_urx_watched(&ctx));
	assert(strcmp(ctx.fpga_vendor, "pango-zg") == 0);
	assert(strcmp(ctx.fpga_uid_str, "1320a5a55a5a07610100cafe") == 0);
	assert(ctx.fpga_temp_valid);

	/* Verify critical ZX279132 FPGA registers written during hw_init */
	assert(wlog[0].reg == FPGA132_REG_DTX_TX_CFG &&
	       wlog[0].val == FPGA132_DTX_LASER_OFF_SAFE);
	assert(regs[FPGA132_REG_GII_CFG] == FPGA132_GII_CFG_TX_RX_EN);
	assert(regs[FPGA132_REG_OMCI_CFG_DAH] == 0x00000211U);
	assert(regs[FPGA132_REG_OMCI_CFG_DAL_SAH] == 0x22334455U);
	assert(regs[FPGA132_REG_OMCI_CFG_SAL] == 0x5a544501U);
	assert(regs[FPGA132_REG_OMCI_CFG_TPID] == 0x070188b5U);
	assert(regs[FPGA132_REG_ETH_CFG_TPID] == 0x07020000U);
	assert(regs[FPGA132_REG_RSMCON_0] == 0x00000011U);
	assert(regs[FPGA132_REG_MOPC_EN] == 1U);
	assert((regs[FPGA132_REG_GREG_XGPON_SEL] & ((3U << 10) | (1U << 8))) == (1U << 8));
	assert((regs[FPGA132_REG_URX_PON_201] & (1U << 18)) == 0U);
	/* Laser lit after standby poll */
	assert(!fpga132_olt_is_laser_dark(&ctx, NULL));
	assert((regs[FPGA132_REG_DTX_TX_CFG] &
		(FPGA132_DTX_TXEN | FPGA132_DTX_PONDIS_SOFT)) == FPGA132_DTX_TXEN);
	assert(ctx.lease_state == FTTR_LEASE_ARMED);
	assert(sim_last_lease_ms == FTTR_LASER_LEASE_MS);
}

static void test_laser_lease_and_shutoff(void)
{
	uint32_t raw_tx = 0;

	/* Force kernel lease expiration on next feed */
	now_us += (FTTR_LASER_LEASE_GAP_MS + 100LL) * 1000LL;
	sim_lease_expire_next = true;
	fpga132_laser_lease_feed(&ctx);
	assert(ctx.lease_lost && ctx.lease_forced == 1U);
	assert(strcmp(fpga132_laser_lease_name(&ctx), "forced_off") == 0);

	fpga132_olt_laser_lease_lost(&ctx);
	assert(!ctx.laser_on && ctx.relight_pending && sim_relight_sched == 1U);
	assert(fpga132_olt_is_laser_dark(&ctx, &raw_tx));
	assert((raw_tx & (FPGA132_DTX_TXEN | FPGA132_DTX_PONDIS_SOFT)) ==
	       FPGA132_DTX_PONDIS_SOFT);

	/* Relight completes cleanly and re-arms lease */
	fpga132_olt_relight_complete(&ctx);
	assert(ctx.laser_on && !ctx.relight_pending);
	assert(ctx.lease_state == FTTR_LEASE_ARMED);
	assert(!fpga132_olt_is_laser_dark(&ctx, NULL));

	/* Explicit shutoff disarms lease (0 ms) */
	assert(fpga132_olt_set_laser(&ctx, false) == 0);
	assert(!ctx.laser_on && ctx.lease_state == FTTR_LEASE_IDLE);
	assert(sim_last_lease_ms == 0U);
	assert(fpga132_olt_is_laser_dark(&ctx, NULL));
}

static void test_omci_rx_counters(void)
{
	const struct fttr_omci_rx *rx = &ctx.omci_rx;
	struct fttr_onu *o = &ctx.onus[0];
	struct zx201_omci_frame reset;

	reset_sim_hw();
	o->present = o->online = true;
	o->state = ONU_STATE_O5_OPERATION;
	o->auth_state = FTTR_AUTH_OPEN;
	ctx.cfg.loid_mode = FTTR_LOID_LEGACY;
	slave.here = true;
	slave.st = 5U;
	assert(omci_olt_provision_onu(&ctx, o) == 0);
	assert(rxn == 1U && o->prov_phase == OMCI_PROV_RESET);
	reset = rxq[0];
	slave.here = false; /* no further replies from the simulator */

	/* A mixed batch on ETH_P_ALL. Only a late reply passes the filters. */
	rx_error = EINTR;
	rx_short = true;
	rxn = 8U;
	for (unsigned int i = 0; i < rxn; i++)
		rxq[i] = reset;
	rxq[0].tpid_be = htons(0x86ddU);
	rxq[1].dev_id = 0U;
	rxq[2].trailer_len_be = 0U;
	rxq[3].msg_type = OMCI_ACT_MIB_RESET; /* our request */
	rxq[4].msg_type = 0x10U; /* autonomous notification */
	rxq[5].gem_be = htons(FTTR_MAX_ONUS);
	rxq[6].gem_be = htons(1U); /* absent ONU */
	rxq[7].tc_id_be ^= htons(1U);
	omci_olt_handle_rx(&ctx);
	assert(!rxn && !rx->socket_errors && rx->socket_frames == 9U);
	assert(rx->short_frames == 1U && rx->other_tpid == 1U && rx->bad_format == 2U);
	assert(rx->non_response == 2U && rx->unknown_gem == 2U);
	assert(rx->responses == 1U && !rx->provision_matches);
	assert(o->prov_phase == OMCI_PROV_RESET);

	/* A Reset reply can be followed by an Upload timeout at 0/0. */
	rxq[rxn++] = reset;
	omci_olt_handle_rx(&ctx);
	assert(o->prov_phase == OMCI_PROV_UPLOAD);
	for (unsigned int i = 0; i <= OMCI_RESENDS; i++) {
		sim_usleep(OMCI_TIMEOUT_SLOW_MS * 1000U);
		(void)omci_olt_provision_tick(&ctx);
	}
	assert(o->prov_phase == OMCI_PROV_CONFIG && !o->prov_total);
	rx_error = EIO;
	omci_olt_handle_rx(&ctx);
	assert(rx->socket_errors == 1U && rx->socket_frames == 10U);
	assert(rx->responses == 2U && rx->provision_matches == 1U);
}

static void test_omci_tx_counters(void)
{
	const struct fttr_omci_tx *tx = &ctx.omci_tx;
	struct fttr_onu *o = &ctx.onus[0];
	const unsigned int errors[] = { 0, EAGAIN, EBADF, EIO };

	for (unsigned int i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
		unsigned int err = errors[i];
		uint16_t tid, seq;

		reset_sim_hw();
		o->present = o->online = true;
		o->state = ONU_STATE_O5_OPERATION;
		o->auth_state = FTTR_AUTH_OPEN;
		ctx.cfg.loid_mode = FTTR_LOID_LEGACY;
		if (err == EBADF)
			ctx.omci_sock = -1;
		tx_error = err == EAGAIN ? EAGAIN : 0;
		tx_short = err == EIO;
		assert(!tx->provision_attempts && !tx->provision_errors && !tx->last_errno);

		/* All attempts use the same timer. Only a sent Reset can time out. */
		assert(omci_olt_provision_onu(&ctx, o) == 0);
		tid = o->prov_tid;
		seq = ctx.omci_tid_seq;
		for (unsigned int j = 0; j <= OMCI_RESENDS; j++) {
			assert(o->prov_tid == tid && ctx.omci_tid_seq == seq);
			assert(o->prov_phase == OMCI_PROV_RESET);
			assert(o->prov_resends == j && o->prov_sent == (err ? 0U : j + 1U));
			assert(tx->provision_attempts == j + 1U);
			assert(tx->provision_errors == (err ? j + 1U : 0U));
			assert(tx->last_errno == err);
			sim_usleep(OMCI_TIMEOUT_SLOW_MS * 1000U);
			assert(omci_olt_provision_tick(&ctx) == (j < OMCI_RESENDS));
		}
		assert(o->prov_phase == OMCI_PROV_IDLE && o->omci_timeouts == (err ? 0U : 1U));
		assert(!ctx.omci_rx.socket_errors && !ctx.omci_rx.socket_frames);

		/* Polls are independent, and a successful new run keeps the totals. */
		o->telemetry_turn = 1U;
		assert(omci_olt_poll_onu_telemetry(&ctx, o) == -(int)err);
		assert(o->sync_unanswered == (err ? 0U : 1U));
		assert(tx->provision_attempts == OMCI_RESENDS + 1U);
		ctx.omci_sock = 9;
		tx_error = 0;
		tx_short = false;
		slave.here = true;
		slave.st = 5U;
		assert(omci_olt_provision_onu(&ctx, o) == 0);
		assert(rxn == 1U);
		slave.here = false;
		omci_olt_handle_rx(&ctx);
		assert(o->prov_phase == OMCI_PROV_UPLOAD && ctx.omci_rx.provision_matches == 1U);
		assert(tx->provision_attempts == OMCI_RESENDS + 3U);
		assert(tx->provision_errors == (err ? OMCI_RESENDS + 1U : 0U));
		assert(tx->last_errno == err);
	}
}

static void run_daemon_loop(int steps)
{
	for (int s = 0; s < steps; s++) {
		sim_usleep(250000U);
		omci_olt_handle_rx(&ctx);
		(void)omci_olt_provision_tick(&ctx);
		omci_olt_handle_rx(&ctx);
		(void)fpga132_olt_poll_ploam_and_ranging(&ctx);
		omci_olt_handle_rx(&ctx);
	}
}

static void check_led(char expected)
{
	char value;
	int fd;

	fpga132_led_update(&ctx);
	fd = open(TEST_SYSFS_DIR "/brightness", O_RDONLY);
	assert(fd >= 0);
	assert(read(fd, &value, 1) == 1);
	close(fd);
	assert(value == expected);
}

static void test_online_leds(void)
{
	/* G301: function = "olt" without a color. Don't claim a manual LED. */
	sim_led_path = "/sys/class/leds/:olt/brightness";
	write_host_file("brightness", "?");
	check_led('?');
	sim_led_auto = true;
	check_led('1');
	sim_muted = true;
	check_led('0');
	sim_muted = false;
	check_led('1');
	ctx.onus[0].online = false;
	check_led('0');
	ctx.onus[0].online = true;
	check_led('1');
	ctx.laser_on = false;
	check_led('0');
	ctx.laser_on = true;

	sim_led_auto = false;
	sim_led_manual = true;
	sim_led_manual_calls = 0;
	sim_led_auto_calls = 0;
	sim_led_path = "/sys/class/leds/green:olt/brightness";
	write_host_file("brightness", "?");
	check_led('?');
	assert(sim_led_manual_calls == 1U);
	assert(sim_led_auto_calls == 0U);
	sim_led_manual = false;
	check_led('1');
	sim_muted = true;
	check_led('0');
	sim_muted = false;
	sim_led_path = "/sys/class/leds/green:fttr/brightness";
	check_led('1');
	sim_led_path = NULL;
}

static void test_ranging_loid_omci_stats_and_hwdba(void)
{
	const struct fttr_loid_opts lo = {
		.auth = "loid_pw",
		.profile = "ct_fttr",
	};
	struct zx201_onu_stats st;

	reset_sim_hw();
	write_host_file("olt_type", "zx279132-fpga\n");
	write_host_file("fpga_state", "ready\n");
	write_host_file("fpga_vendor", "xilinx\n");

	assert(fttr_loid_parse_cfg(&ctx.cfg, &lo) == NULL);
	ctx.cfg.enabled = true;
	ctx.cfg.auto_auth = true;
	ctx.cfg.dba_mode = FTTR_DBA_HW;
	ctx.cfg.drift_mode = FTTR_DRIFT_ON;
	ctx.cfg.drift_limit = FTTR_DRIFT_LIMIT;
	ctx.bosa.calibrated = true;

	assert(fpga132_olt_hw_init(&ctx) == 0);
	assert(ctx.hw_ready && ctx.dba_hw);
	assert(ctx.olt_open_service == fpga132_olt_open_service);
	assert(fpga132_olt_set_laser(&ctx, true) == 0);

	/* Bring slave SN=ZTEG12345678 online in O3 */
	slave.here = true;
	slave.st = 3U;
	slave.sync = 1U;
	memcpy(slave.sn, "ZTEG\x12\x34\x56\x78", 8);

	run_daemon_loop(40);

	assert(ctx.onus[0].present && ctx.onus[0].online);
	assert(strcmp(ctx.onus[0].sn, "ZTEG12345678") == 0);
	assert(ctx.onus[0].auth_state == FTTR_AUTH_OK);
	assert(ctx.onus[0].state == ONU_STATE_OMCI_SYNCED);
	assert(slave.ranged_eqd == ctx.onus[0].eqd_bits);
	assert(sim_last_datapath_mask == 0x00000001U);
	test_online_leds();
	/* OMCC GEM 0 -> CPU (2), Data GEM 0x100 -> GE/NPU (1) */
	assert(ursm_gem_dest[0] == 2U);
	assert(ursm_gem_dest[0x100] == 1U);
	assert((urx_tcont[0x100] & 0x1ffU) == 0x100U);
	/* Hardware SR-DBA enabled both OMCC (slot 0) and data (slot 16) */
	assert(ctx.dba_en[0] && ctx.dba_en[FTTR_MAX_ONUS]);

	/* Verify per-ONU clear-on-read statistics over 15-bit indirect URX/DTX */
	urx_info[ZX201_URX_INFO_PLOAM_VLD] = 12U;
	urx_info[ZX201_URX_INFO_FEC_COR_BLK] = 3U;
	urx_info[ZX201_URX_INFO_GEM_HDR] = (7U << 16) | 99U;
	urx_info[ZX201_URX_INFO_GEM_BYTES] = 64000U;
	urx_info[ZX201_URX_INFO_BURST] = (250U << 16) | 2U;
	urx_info[ZX201_URX_INFO_BIP] = 4U;
	dtx_onu_cnt[0] = 180U;
	dtx_onu_cnt[1] = 128000U;

	assert(fpga132_olt_onu_stats(&ctx, 0U, &st) == 0);
	assert(st.up_ploam_valid == 12U);
	assert(st.up_fec_corrected_blocks == 3U);
	assert(st.up_gem_ogsl == 7U && st.up_gem_ocg == 99U);
	assert(st.up_gem_bytes == 64000U);
	assert(st.up_burst_detected >= 250U && st.up_burst_lost == 2U);
	assert(st.up_bip_errors == 4U);
	assert(st.down_gem_frames == 180U && st.down_payload_bytes == 128000U);

	/* Verify DOWi drift control step updates EqD and sends Ranging_Time */
	{
		uint32_t eqd_before = ctx.onus[0].eqd_bits;

		fpga132_olt_drift_tick(&ctx); /* start drift window */
		sim_usleep(120000U);
		urx_info[ZX201_URX_INFO_DRIFT_POS] = (10U << 16) | 60U; /* avg_pos = 6 >= 4 */
		urx_info[ZX201_URX_INFO_DRIFT_NEG] = 0U;
		urx_alarm[0] = ZX201_URX_ALARM_DOWI;
		fpga132_olt_drift_tick(&ctx);
		assert(ctx.onus[0].eqd_bits == eqd_before - 4U);
		assert(slave.ranged_eqd == ctx.onus[0].eqd_bits);
	}

	/* Verify manual fallback from hw DBA -> static BWMAP */
	assert(fpga132_dba_manual_static(&ctx) == 0);
	assert(!ctx.dba_hw && ctx.dba_active);

	/* Verify isolate & unisolate */
	assert(fpga132_olt_isolate_onu(&ctx, 0U, true) == 0);
	assert(ctx.onus[0].blocked &&
	       ctx.onus[0].state == ONU_STATE_ROGUE_ISOLATED);
	assert(sim_last_datapath_mask == 0U);
	assert(fpga132_olt_isolate_onu(&ctx, 0U, false) == 0);
	assert(!ctx.onus[0].blocked && ctx.onus[0].enable_sn_left == 120U);
}

int main(void)
{
	test_spi_7b_framing_and_bounds();
	test_standby_and_hot_activation();
	test_laser_lease_and_shutoff();
	test_omci_rx_counters();
	test_omci_tx_counters();
	test_ranging_loid_omci_stats_and_hwdba();
	cleanup_sysfs_dir();
	printf("test_fpga132_olt: all passed\n");
	return 0;
}

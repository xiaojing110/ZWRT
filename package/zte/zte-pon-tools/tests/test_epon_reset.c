/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Host tests of CTC ResetONU and churning events, from the OAM frame
 * to the ioctl. The kernel is replaced by __wrap_ioctl().
 * Built by run_tests.sh.
 */
#include <assert.h>
#include <stdarg.h>
#include <syslog.h>

/* Keep simulated daemon events out of the host's system log. */
static unsigned int log_count[LOG_DEBUG + 1];

static void __attribute__((format(printf, 2, 3)))
test_syslog(int priority, const char *fmt, ...)
{
	(void)fmt;
	log_count[LOG_PRI(priority)]++;
}

int zte_pond_main(int argc, char **argv);
#undef syslog
#define syslog test_syslog
#define main zte_pond_main
#include "../src/main.c"
#undef main
#undef syslog

#define FULL	0x80U	/* "no parameter" width of a CTC action */

static struct zte_pon_datapath *capture_dp;
static struct zte_pon_info k_info;
static struct zte_pon_epon_info k_epon;
static unsigned int k_rereg;
static bool k_info_fails;
static unsigned int k_churning;
static bool k_churning_fails;

int __wrap_ioctl(int fd, unsigned long req, ...);
int __wrap_ioctl(int fd, unsigned long req, ...)
{
	va_list ap;
	void *arg;

	(void)fd;
	va_start(ap, req);
	arg = va_arg(ap, void *);
	va_end(ap);

	if (req == ZTE_PON_IOC_GET_INFO) {
		if (k_info_fails) {
			errno = EIO;
			return -1;
		}
		memcpy(arg, &k_info, sizeof(k_info));
		return 0;
	}
	if (req == ZTE_PON_IOC_GET_EPON_INFO) {
		memcpy(arg, &k_epon, sizeof(k_epon));
		return 0;
	}
	if (req == ZTE_PON_IOC_SET_EPON_CHURNING) {
		k_churning++;
		if (k_churning_fails) {
			errno = EIO;
			return -1;
		}
		return 0;
	}
	if (req == ZTE_PON_IOC_SET_CONFIG) {
		const struct zte_pon_config *c = arg;

		assert(c->flags == ZTE_PON_CFG_F_REREGISTER);
		k_rereg++;
		k_info.onu_state = 1;
		k_info.state_seq++;
		return 0;
	}
	if (req == ZTE_PON_IOC_SET_DATAPATH && capture_dp) {
		memcpy(capture_dp, arg, sizeof(*capture_dp));
		return 0;
	}
	errno = EINVAL;
	return -1;
}

static int k_out;	/* what zte-pond writes to /dev/zte-pon */

static void olt_frame(struct zte_pond_ctx *ctx, uint16_t flags, uint8_t code,
		      const uint8_t *body, size_t len)
{
	uint8_t f[64] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x02,
			  0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
			  0x88, 0x09, 0x03 };

	assert(18U + len <= sizeof(f));
	f[15] = (uint8_t)(flags >> 8);
	f[16] = (uint8_t)flags;
	f[17] = code;
	memcpy(&f[18], body, len);
	zte_oam_process_frame(ctx, f, sizeof(f));
}

/* Send one CTC Set for @branch/@leaf, return the status in the response */
static uint8_t ctc_set(struct zte_pond_ctx *ctx, uint8_t branch, uint16_t leaf,
		       uint8_t width)
{
	uint8_t p[32] = { 0x11, 0x11, 0x11, 0x03, branch,
			  (uint8_t)(leaf >> 8), (uint8_t)leaf, width };
	uint8_t r[256];
	ssize_t n;

	olt_frame(ctx, 0x0050U, 0xfeU, p, sizeof(p));
	n = read(k_out, r, sizeof(r));
	assert(n >= 64);
	assert(r[17] == 0xfeU && r[21] == 0x04U);
	assert(r[22] == branch && r[23] == p[5] && r[24] == p[6]);
	return r[25];
}

static void test_churning_events(int fd, uint8_t mode)
{
	struct zte_pond_ctx *ctx = calloc(1, sizeof(*ctx));
	uint8_t req[] = { 0x11, 0x11, 0x11, 0x09, 0, 0 };
	uint8_t reply[64];

	assert(ctx);
	ctx->pon_fd = fd;
	ctx->oam_fd = -1;
	ctx->cfg.pon_mode = mode;
	ctx->auth_status = -1;
	k_churning = 0;
	memset(log_count, 0, sizeof(log_count));

	/* Ordinary requests must not fill the event ring or lose replies. */
	for (unsigned int i = 1; i <= 200U; i++) {
		req[5] ^= 1U;
		olt_frame(ctx, 0x0050U, 0xfeU, req, sizeof(req));
		assert(k_churning == i && ctx->oam_churning_cnt == i);
		assert(ctx->tx_messages == i);
		assert(read(k_out, reply, sizeof(reply)) == 64);
		assert(ctx->event_seq == (i < 3U ? i : 3U + i / 100U));
		assert(log_count[LOG_INFO] == ctx->event_seq);
	}
	assert(log_count[LOG_ERR] == 0U);
	assert(strstr(ctx->events[0].detail, "total=1)"));
	assert(strstr(ctx->events[3].detail, "total=100)"));
	assert(strstr(ctx->events[4].detail, "total=200)"));

	/* Service transitions and failures between samples are still visible. */
	ctx->oam_discovery_complete = true;
	olt_frame(ctx, 0x0050U, 0xfeU, req, sizeof(req));
	assert(ctx->tx_messages == 201U);
	assert(read(k_out, reply, sizeof(reply)) == 64);
	assert(ctx->service_ready && ctx->event_seq == 6U);
	assert(log_count[LOG_NOTICE] == 1U && log_count[LOG_ERR] == 0U);
	assert(strstr(ctx->events[5].detail, "EPON service ready"));
	k_churning_fails = true;
	olt_frame(ctx, 0x0050U, 0xfeU, req, sizeof(req));
	k_churning_fails = false;
	assert(ctx->tx_messages == 202U);
	assert(read(k_out, reply, sizeof(reply)) == 64);
	assert(ctx->event_seq == 7U && ctx->oam_churning_cnt == 202U);
	assert(log_count[LOG_INFO] == 5U && log_count[LOG_ERR] == 1U);
	assert(strstr(ctx->events[6].detail, "EPON churning ioctl failed"));
	free(ctx);
}

static void link_up(struct zte_pond_ctx *ctx, uint8_t mode)
{
	memset(&k_info, 0, sizeof(k_info));
	k_info.pon_mode = mode;
	k_info.initialized = 1;
	k_info.ds_synced = 1;
	k_info.onu_state = 5;
	sync_kernel_state(ctx);
	assert(ctx->cfg.pon_mode == mode && ctx->last_onu_state == 5U);
	if (zte_mode_is_epon(mode)) {
		ctx->oam_remote_seen = true;
		ctx->oam_remote_stable = true;
		ctx->channel_available = true;
	}
}

/* CTC Port VLAN on one UNI or the all-ports selector. A Get echoes the
 * saved value, while a Set returns its result indication in the same byte.
 */
static uint8_t ctc_vlan(struct zte_pond_ctx *ctx, uint8_t port, bool set,
			const uint8_t *val, size_t width)
{
	uint8_t p[46] = { 0x11, 0x11, 0x11, set ? 0x03 : 0x01,
			  0x36, 0, 1, 1, port, 0xc7, 0, 0x21 };
	uint8_t r[256];
	ssize_t n;

	assert(13U + width <= sizeof(p));
	if (set) {
		p[12] = (uint8_t)width;
		memcpy(&p[13], val, width);
	}
	olt_frame(ctx, 0x0050U, 0xfeU, p, set ? 13U + width : 12U);
	n = read(k_out, r, sizeof(r));
	assert(n >= 64 && r[17] == 0xfeU && r[21] == (set ? 0x04 : 0x02));
	assert(!memcmp(&r[22], &p[4], 8));
	if (!set && val) {
		assert(r[30] == width && (size_t)n >= 31U + width);
		assert(!memcmp(&r[31], val, width));
	}
	return r[30];
}

static void test_port_vlan(int fd, uint8_t mode)
{
	static const uint8_t tag4092[] = { 1, 0x81, 0, 0x0f, 0xfc };
	static const uint8_t tag100[] = { 1, 0x81, 0, 0, 100 };
	static const uint8_t transparent[] = { 0 };
	static const uint8_t translate[] = { 2, 0x81, 0, 0, 1,
					    0x81, 0, 0, 30, 0x81, 0, 0, 40 };
	static const uint8_t translate2[] = { 2, 0x81, 0, 0, 1,
					     0x81, 0, 0, 50, 0x81, 0, 0, 60 };
	static const uint8_t opaque[] = { 3, 0x81, 0, 0, 1 };
	uint8_t trunk[5 + 5 * 4] = { 4, 0x81, 0, 0, 1 };
	struct zte_pond_ctx *ctx = calloc(1, sizeof(*ctx));
	struct zte_strbuf sb;
	struct zte_pon_datapath k_dp = { 0 };

	assert(ctx);
	capture_dp = &k_dp;
	ctx->pon_fd = fd;
	ctx->oam_fd = -1;
	ctx->cfg.pon_mode = mode;
	ctx->channel_available = true;
	ctx->oam_discovery_complete = true;
	ctx->auth_status = -1;

	/* A Set replaces this port's previous value in both views. */
	assert(ctc_vlan(ctx, 1, true, tag4092, sizeof(tag4092)) == 0x80);
	assert(ctx->flow_count == 1 && ctx->flows[0].uni_vid == 4092);
	assert(ctc_vlan(ctx, 1, true, tag100, sizeof(tag100)) == 0x80);
	ctc_vlan(ctx, 1, false, tag100, sizeof(tag100));
	assert(ctx->flow_count == 1 && ctx->flows[0].uni_vid == 100);
	assert(ctx->unicast_vid_cnt == 1 && ctx->unicast_vids[0] == 100);
	assert(ctx->vlan_rule_count == 1 && ctx->datapath_dirty);
	sb_init(&sb, 512);
	zte_pond_format_datapath_json(ctx, &sb);
	assert(strstr(sb.buf, "\"uni_vid\":100,") && !strstr(sb.buf, "4092"));
	assert(strstr(sb.buf, "\"held\":false"));
	sb_free(&sb);
	push_datapath_to_kernel(ctx);
	assert(k_dp.service_ready && k_dp.count == 1);
	assert(k_dp.flows[0].ani_vid == 100 &&
	       k_dp.flows[0].vlan_act == ZTE_PON_VLAN_PASS);

	/* A shared rule lives until the last port goes transparent. */
	assert(ctc_vlan(ctx, 2, true, tag100, sizeof(tag100)) == 0x80);
	assert(ctx->flow_count == 1);
	assert(ctc_vlan(ctx, 1, true, transparent, 1) == 0x80);
	assert(ctx->flow_count == 1 && ctx->flows[0].uni_vid == 100);
	assert(ctc_vlan(ctx, 2, true, transparent, 1) == 0x80);
	assert(!ctx->flow_count && !ctx->unicast_vid_cnt && !ctx->vlan_rule_count);
	push_datapath_to_kernel(ctx);
	assert(k_dp.service_ready && !k_dp.count);

	/* A partial translation pair must not overwrite the old mapping. */
	assert(ctc_vlan(ctx, 1, true, translate, sizeof(translate)) == 0x80);
	push_datapath_to_kernel(ctx);
	assert(k_dp.count == 1 && k_dp.flows[0].vlan_act == ZTE_PON_VLAN_TRANSLATE);
	assert(k_dp.flows[0].uni_vid == 30 && k_dp.flows[0].ani_vid == 40);
	assert(ctc_vlan(ctx, 1, true, translate, sizeof(translate) - 1) > 0x80);
	ctc_vlan(ctx, 1, false, translate, sizeof(translate));
	assert(!ctx->datapath_dirty && ctx->flow_count == 1);
	assert(!memcmp(ctx->flows, k_dp.flows, sizeof(ctx->flows[0])));

	assert(ctc_vlan(ctx, 1, true, translate, 5) == 0x86);
	ctc_vlan(ctx, 1, false, translate, sizeof(translate));
	assert(!ctx->datapath_dirty);

	/* The first translation wins. Replacing another port must not
	 * change the priority of a surviving rule.
	 */
	assert(ctc_vlan(ctx, 1, true, transparent, 1) == 0x80);
	assert(ctc_vlan(ctx, 2, true, translate, sizeof(translate)) == 0x80);
	assert(ctc_vlan(ctx, 1, true, translate2, sizeof(translate2)) == 0x80);
	assert(ctc_vlan(ctx, 1, true, translate2, sizeof(translate2)) == 0x80);
	push_datapath_to_kernel(ctx);
	assert(k_dp.count == 2 && k_dp.flows[0].uni_vid == 30 &&
	       k_dp.flows[1].uni_vid == 50);
	assert(ctc_vlan(ctx, 2, true, transparent, 1) == 0x80);
	push_datapath_to_kernel(ctx);
	assert(k_dp.count == 1 && k_dp.flows[0].uni_vid == 50);
	assert(ctc_vlan(ctx, 1, true, opaque, sizeof(opaque)) == 0x80);
	ctc_vlan(ctx, 1, false, opaque, sizeof(opaque));
	assert(!ctx->flow_count);

	/* Default is four GE ports. A wildcard must not create four more. */
	assert(ctc_vlan(ctx, 0xff, true, tag4092, sizeof(tag4092)) == 0x80);
	for (uint8_t port = 1; port <= 4; port++)
		assert(ctc_vlan(ctx, port, true, tag100, sizeof(tag100)) == 0x80);
	assert(ctx->flow_count == 1 && ctx->flows[0].uni_vid == 100);
	assert(ctc_vlan(ctx, 5, true, tag4092, sizeof(tag4092)) == 0x86);
	assert(ctc_vlan(ctx, 5, false, NULL, 0) == 0x86);
	assert(ctc_vlan(ctx, 0xff, true, transparent, 1) == 0x80);
	assert(!ctx->flow_count);
	ctx->cfg.ge_ports = 8;
	ctc_vlan(ctx, 5, false, transparent, 1);

	/* Eight four-tag trunks fill the flow table. The fifth tag on
	 * port 8 fits only when another port already supplies that VID.
	 */
	for (uint8_t port = 1; port <= 8; port++) {
		for (size_t i = 0; i < 5; i++) {
			trunk[5 + 4 * i] = 0x81;
			trunk[8 + 4 * i] = (uint8_t)(4 * port + i);
		}
		assert(ctc_vlan(ctx, port, true, trunk, sizeof(trunk) - 4) == 0x80);
		assert(ctx->flow_count == 4U * port);
	}
	push_datapath_to_kernel(ctx);
	assert(k_dp.count == ZTE_PON_MAX_FLOWS);
	for (size_t i = 0; i < k_dp.count; i++)
		assert(k_dp.flows[i].vlan_act == ZTE_PON_VLAN_PASS);
	assert(ctc_vlan(ctx, 8, true, trunk, sizeof(trunk)) > 0x80);
	ctc_vlan(ctx, 8, false, trunk, sizeof(trunk) - 4);
	assert(!ctx->datapath_dirty && ctx->flow_count == k_dp.count);
	assert(!memcmp(ctx->flows, k_dp.flows, sizeof(k_dp.flows)));
	trunk[sizeof(trunk) - 1] = 4;
	assert(ctc_vlan(ctx, 8, true, trunk, sizeof(trunk)) == 0x80);
	ctc_vlan(ctx, 8, false, trunk, sizeof(trunk));
	assert(ctx->flow_count == ZTE_PON_MAX_FLOWS);
	assert(ctc_vlan(ctx, 0xff, true, transparent, 1) == 0x80);
	assert(!ctx->flow_count && !ctx->unicast_vid_cnt && !ctx->vlan_rule_count);
	capture_dp = NULL;
	free(ctx);
}

int main(void)
{
	static const uint8_t modes[] = { ZTE_PON_MODE_EPON,
					 ZTE_PON_MODE_10GEPON_ASYM,
					 ZTE_PON_MODE_10GEPON_SYM };
	static const uint8_t local_info[16] = { 0x01, 0x10, 0x01 };
	struct zte_pond_ctx *ctx = calloc(1, sizeof(*ctx));
	uint64_t now = 1000000ULL, due;
	uint8_t junk[256];
	int fds[2];

	assert(ctx && pipe(fds) == 0);
	k_out = fds[0];
	ctx->pon_fd = fds[1];
	ctx->oam_fd = -1;
	ctx->auth_status = -1;

	for (unsigned int i = 0; i < 3; i++)
		test_port_vlan(fds[1], modes[i]);
	puts("epon port VLAN replacement: ok");

	/* Every EPON mode: answered with Set_OK, registered again once */
	for (unsigned int i = 0; i < 3; i++) {
		k_rereg = 0;
		link_up(ctx, modes[i]);
		assert(ctc_set(ctx, 0xc9U, 0x0001U, i ? FULL : 0U) == 0x80U);
		due = ctx->olt_reboot_due_ms;
		assert(due > zte_mono_ms() && k_rereg == 0U);
		/* A repeated request does not push the time out */
		assert(ctc_set(ctx, 0xc9U, 0x0001U, FULL) == 0x80U);
		assert(ctx->olt_reboot_due_ms == due);
		run_olt_reboot(ctx, now);
		assert(k_rereg == 1U && ctx->olt_reboot_due_ms == 0U);
		/* The old session is gone in zte-pond as well */
		assert(ctx->last_onu_state == 1U && !ctx->channel_available &&
		       !ctx->oam_remote_seen);
		/* Nothing left to do */
		run_olt_reboot(ctx, now);
		assert(k_rereg == 1U);
	}

	/* That were three: the next one is answered only, OMCI included */
	k_rereg = 0;
	link_up(ctx, ZTE_PON_MODE_EPON);
	assert(ctc_set(ctx, 0xc9U, 0x0001U, FULL) == 0x80U);
	run_olt_reboot(ctx, now + 1000U);
	assert(k_rereg == 0U && ctx->channel_available);
	link_up(ctx, ZTE_PON_MODE_XGPON);
	zte_olt_reboot_request(ctx);
	run_olt_reboot(ctx, now + 2000U);
	assert(k_rereg == 0U && ctx->olt_reboot_due_ms == 0U);
	now += ZTE_OLT_REBOOT_WINDOW_MS;
	zte_olt_reboot_request(ctx);
	run_olt_reboot(ctx, now);
	assert(k_rereg == 1U && !ctx->channel_available);

	/* OAM discovery restarted by the OLT: the request still stands */
	k_rereg = 0;
	link_up(ctx, ZTE_PON_MODE_EPON);
	assert(ctc_set(ctx, 0xc9U, 0x0001U, FULL) == 0x80U);
	olt_frame(ctx, 0x0008U, 0x00U, local_info, sizeof(local_info));
	assert(read(k_out, junk, sizeof(junk)) >= 64);
	assert(!ctx->channel_available && ctx->olt_reboot_due_ms);
	run_olt_reboot(ctx, now);
	assert(k_rereg == 1U);

	/* Link lost or laser off in the meantime: must not be undone */
	k_rereg = 0;
	for (unsigned int i = 0; i < 3; i++) {
		link_up(ctx, ZTE_PON_MODE_EPON);
		assert(ctc_set(ctx, 0xc9U, 0x0001U, FULL) == 0x80U);
		if (i == 0U)
			k_info.rx_los = 1;
		else if (i == 1U)
			k_info.initialized = 0;
		else
			k_info.onu_state = 1;
		run_olt_reboot(ctx, now);
		assert(k_rereg == 0U && ctx->olt_reboot_due_ms == 0U);
		k_info.onu_state = 1;
		sync_kernel_state(ctx);
	}

	/* Registered again by the OLT in the meantime: the session is over */
	link_up(ctx, ZTE_PON_MODE_EPON);
	assert(ctc_set(ctx, 0xc9U, 0x0001U, FULL) == 0x80U);
	k_epon.mpcp_dereg_cnt++;
	run_olt_reboot(ctx, now);
	assert(k_rereg == 0U && ctx->olt_reboot_due_ms == 0U);

	/* Kernel state unknown: fail closed, and not tried again later */
	link_up(ctx, ZTE_PON_MODE_EPON);
	assert(ctc_set(ctx, 0xc9U, 0x0001U, FULL) == 0x80U);
	k_info_fails = true;
	run_olt_reboot(ctx, now);
	k_info_fails = false;
	assert(k_rereg == 0U && ctx->olt_reboot_due_ms == 0U);
	run_olt_reboot(ctx, now);
	assert(k_rereg == 0U);

	/* PON mode changed: the request does not reach the new mode */
	assert(ctc_set(ctx, 0xc9U, 0x0001U, FULL) == 0x80U);
	assert(ctx->olt_reboot_due_ms);
	k_info.pon_mode = ZTE_PON_MODE_XGPON;
	run_olt_reboot(ctx, now);
	assert(ctx->cfg.pon_mode == ZTE_PON_MODE_XGPON &&
	       ctx->channel_available);
	assert(k_rereg == 0U && ctx->olt_reboot_due_ms == 0U);

	/* Device closed: dropped */
	link_up(ctx, ZTE_PON_MODE_EPON);
	zte_olt_reboot_request(ctx);
	ctx->pon_fd = -1;
	run_olt_reboot(ctx, now);
	ctx->pon_fd = fds[1];
	assert(k_rereg == 0U && ctx->olt_reboot_due_ms == 0U);

	/* Other actions do not touch the link */
	assert(ctc_set(ctx, 0xc9U, 0x0002U, 0U) == 0x80U);
	assert(ctc_set(ctx, 0x09U, 0x000bU, FULL) == 0x80U);
	assert(ctx->olt_reboot_due_ms == 0U);

	free(ctx);
	puts("epon reset: ok");
	for (unsigned int i = 0; i < 3; i++)
		test_churning_events(fds[1], modes[i]);
	puts("epon churning events: ok");
	return 0;
}

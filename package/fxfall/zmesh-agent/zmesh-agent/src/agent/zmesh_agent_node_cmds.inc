/* SPDX-License-Identifier: GPL-2.0-only */
/* OS v1.1 LED/Locate/Reboot/FW-Upgrade helpers (included by zmesh_agent_core.c) */
static void agent_close_inherited_fds(void)
{
	int fd;

	for (fd = 3; fd < 64; ++fd)
		(void)close(fd);
}


static bool agent_led_name_exempt(const char *nm)
{
	if (!nm)
		return true;
	if (strstr(nm, "los"))
		return true;
	if (strncmp(nm, "red:", 4U) == 0)
		return true;
	return false;
}

static bool agent_panel_leds_state(bool *has_leds_out)
{
	DIR *d = opendir("/sys/class/leds");
	struct dirent *de;
	bool found = false, any_on = false;

	if (has_leds_out)
		*has_leds_out = false;
	if (!d)
		return false;
	while ((de = readdir(d)) != NULL) {
		char path[160], buf[24];
		FILE *fp;
		if (de->d_name[0] == '.' || agent_led_name_exempt(de->d_name))
			continue;
		(void)snprintf(path, sizeof(path), "/sys/class/leds/%.60s/brightness",
			       de->d_name);
		fp = fopen(path, "r");
		if (!fp)
			continue;
		found = true;
		if (fgets(buf, sizeof(buf), fp) && atoi(buf) > 0)
			any_on = true;
		(void)fclose(fp);
		if (any_on)
			break;
	}
	closedir(d);
	if (has_leds_out)
		*has_leds_out = found;
	return any_on;
}

static bool agent_has_panel_leds(void)
{
	bool has_leds = false;
	(void)agent_panel_leds_state(&has_leds);
	return has_leds;
}

static bool agent_has_fw_upgrade(void)
{
	if (access("/sbin/sysupgrade", X_OK) != 0)
		return false;
	return access("/usr/bin/wget", X_OK) == 0 ||
	       access("/usr/bin/uclient-fetch", X_OK) == 0 ||
	       access("/usr/bin/curl", X_OK) == 0;
}


static bool agent_read_str_file(const char *path, char *out, size_t out_sz)
{
	FILE *fp;
	size_t n;

	if (!out || out_sz == 0U)
		return false;
	out[0] = '\0';
	fp = fopen(path, "r");
	if (!fp)
		return false;
	if (!fgets(out, (int)out_sz, fp)) {
		fclose(fp);
		out[0] = '\0';
		return false;
	}
	fclose(fp);
	n = strlen(out);
	while (n > 0U && (out[n - 1U] == '\n' || out[n - 1U] == '\r'))
		out[--n] = '\0';
	return true;
}

static void agent_write_str_file(const char *path, const char *val)
{
	FILE *fp = fopen(path, "w");
	if (!fp)
		return;
	if (val)
		(void)fputs(val, fp);
	fclose(fp);
}

static void agent_led_trigger_active(const char *name, char *out, size_t out_sz)
{
	char path[192], buf[192];
	char *lb, *rb;

	if (!out || out_sz == 0U)
		return;
	out[0] = '\0';
	(void)snprintf(path, sizeof(path), "/sys/class/leds/%.60s/trigger", name);
	if (!agent_read_str_file(path, buf, sizeof(buf)))
		return;
	lb = strchr(buf, '[');
	rb = lb ? strchr(lb, ']') : NULL;
	if (lb && rb && rb > lb + 1) {
		size_t n = (size_t)(rb - lb - 1);
		if (n >= out_sz)
			n = out_sz - 1U;
		memcpy(out, lb + 1, n);
		out[n] = '\0';
	} else {
		(void)snprintf(out, out_sz, "%.*s", (int)(out_sz - 1U), buf);
	}
}

static bool agent_led_attr_skip(const char *nm)
{
	if (!nm)
		return true;
	return strcmp(nm, "brightness") == 0 ||
	       strcmp(nm, "trigger") == 0 ||
	       strcmp(nm, "max_brightness") == 0 ||
	       strcmp(nm, "uevent") == 0 ||
	       strcmp(nm, "device") == 0 ||
	       strcmp(nm, "subsystem") == 0 ||
	       strcmp(nm, "power") == 0;
}

static void agent_led_snapshot_attr(FILE *fp, const char *led,
				    const char *rel, const char *path, int depth)
{
	char val[64], *vp;
	DIR *sd;
	struct dirent *se;

	if (depth > 2 || access(path, W_OK) != 0)
		return;
	if (agent_read_str_file(path, val, sizeof(val))) {
		if (!val[0])
			return;
		for (vp = val; *vp; ++vp) {
			if (*vp == '\t' || *vp == '\n' || *vp == '\r')
				*vp = ' ';
		}
		fprintf(fp, "A\t%s\t%s\t%s\n", led, rel, val);
		return;
	}
	/* Trigger attribute directory (e.g. usbport's ports/<port> files). */
	sd = opendir(path);
	if (!sd)
		return;
	while ((se = readdir(sd)) != NULL) {
		char cpath[256], crel[96];

		if (se->d_name[0] == '.')
			continue;
		(void)snprintf(cpath, sizeof(cpath), "%.160s/%.60s", path, se->d_name);
		(void)snprintf(crel, sizeof(crel), "%.60s/%.31s", rel, se->d_name);
		agent_led_snapshot_attr(fp, led, crel, cpath, depth + 1);
	}
	closedir(sd);
}

/*
 * Snapshot the complete per-LED state before turning panel LEDs off:
 *   L <led> <active-trigger> <brightness>
 *   A <led> <trigger-attribute> <value>
 * Trigger attributes (netdev device_name/link/tx/rx/interval, usbport ports,
 * etc.) are required to re-activate the original trigger correctly; writing
 * only the trigger name would leave the LED stuck at trigger=none and make
 * every LED light up on restore.
 */
static void agent_led_snapshot_capture(const char *snap)
{
	DIR *d;
	struct dirent *de;
	FILE *fp;

	if (access(snap, F_OK) == 0)
		return;
	fp = fopen(snap, "w");
	if (!fp)
		return;
	d = opendir("/sys/class/leds");
	if (d) {
		while ((de = readdir(d)) != NULL) {
			char lpath[192], ldir[192], trig[64], bright[32];
			DIR *ad;
			struct dirent *ae;

			if (de->d_name[0] == '.' || agent_led_name_exempt(de->d_name))
				continue;
			(void)snprintf(lpath, sizeof(lpath),
				       "/sys/class/leds/%.60s/brightness", de->d_name);
			if (access(lpath, F_OK) != 0)
				continue;
			agent_led_trigger_active(de->d_name, trig, sizeof(trig));
			if (!agent_read_str_file(lpath, bright, sizeof(bright)))
				(void)snprintf(bright, sizeof(bright), "0");
			fprintf(fp, "L\t%s\t%s\t%s\n", de->d_name,
				trig[0] ? trig : "none", bright);

			(void)snprintf(ldir, sizeof(ldir), "/sys/class/leds/%.60s", de->d_name);
			ad = opendir(ldir);
			if (!ad)
				continue;
			while ((ae = readdir(ad)) != NULL) {
				char apath[256];

				if (ae->d_name[0] == '.' || agent_led_attr_skip(ae->d_name))
					continue;
				(void)snprintf(apath, sizeof(apath), "%.160s/%.60s",
					       ldir, ae->d_name);
				agent_led_snapshot_attr(fp, de->d_name, ae->d_name,
							apath, 0);
			}
			closedir(ad);
		}
		closedir(d);
	}
	fclose(fp);
}

static void agent_led_apply_all(bool on)
{
	DIR *d = opendir("/sys/class/leds");
	struct dirent *de;

	if (!d)
		return;
	while ((de = readdir(d)) != NULL) {
		char path[192], mb[32];
		if (de->d_name[0] == '.' || agent_led_name_exempt(de->d_name))
			continue;
		(void)snprintf(path, sizeof(path), "/sys/class/leds/%.60s/brightness",
			       de->d_name);
		if (access(path, F_OK) != 0)
			continue;
		(void)snprintf(path, sizeof(path),
			       "/sys/class/leds/%.60s/max_brightness", de->d_name);
		if (!agent_read_str_file(path, mb, sizeof(mb)) || !mb[0])
			(void)snprintf(mb, sizeof(mb), "1");
		(void)snprintf(path, sizeof(path), "/sys/class/leds/%.60s/trigger",
			       de->d_name);
		agent_write_str_file(path, "none");
		(void)snprintf(path, sizeof(path), "/sys/class/leds/%.60s/brightness",
			       de->d_name);
		agent_write_str_file(path, on ? mb : "0");
	}
	closedir(d);
}

static bool agent_led_restore_pass(const char *snap, char tag, bool only_devname)
{
	FILE *fp = fopen(snap, "r");
	char line[256];

	if (!fp)
		return false;
	while (fgets(line, sizeof(line), fp)) {
		char name[64], key[64], val[64], path[192];
		int n;

		if (tag == 'L')
			n = sscanf(line, "L\t%63[^\t]\t%63[^\t]\t%63[^\n]",
				   name, key, val);
		else
			n = sscanf(line, "A\t%63[^\t]\t%63[^\t]\t%63[^\n]",
				   name, key, val);
		if (n != 3)
			continue;
		if (tag == 'L') {
			/* key = trigger, val = brightness */
			if (strcmp(key, "none") != 0) {
				(void)snprintf(path, sizeof(path),
					       "/sys/class/leds/%.60s/trigger", name);
				agent_write_str_file(path, key);
			}
		} else {
			bool is_devname = (strcmp(key, "device_name") == 0);

			if (only_devname != is_devname)
				continue;
			(void)snprintf(path, sizeof(path),
				       "/sys/class/leds/%.60s/%.60s", name, key);
			agent_write_str_file(path, val);
		}
	}
	fclose(fp);
	return true;
}

static void agent_led_restore_brightness(const char *snap)
{
	FILE *fp = fopen(snap, "r");
	char line[256];

	if (!fp)
		return;
	while (fgets(line, sizeof(line), fp)) {
		char name[64], trig[64], bright[64], path[192];

		if (sscanf(line, "L\t%63[^\t]\t%63[^\t]\t%63[^\n]",
			   name, trig, bright) != 3)
			continue;
		(void)snprintf(path, sizeof(path),
			       "/sys/class/leds/%.60s/brightness", name);
		agent_write_str_file(path, bright);
	}
	fclose(fp);
}

static void agent_led_restore_snapshot(const char *snap)
{
	/*
	 * All triggers are currently "none" (apply_all/off or locate child).
	 * Restore brightness first (writing brightness while a netdev trigger is
	 * active resets the trigger to none on some kernels), then activate the
	 * original triggers, then restore trigger attrs (device_name first, then
	 * link/tx/rx/ports/...). Do not write brightness again afterwards.
	 */
	agent_led_restore_brightness(snap);
	(void)agent_led_restore_pass(snap, 'L', false);
	(void)agent_led_restore_pass(snap, 'A', true);
	(void)agent_led_restore_pass(snap, 'A', false);
}

static void agent_led_locate_child(const char *snap, unsigned int secs)
{
	unsigned int cycles = secs * 4U;
	unsigned int i;
	bool on = true;

	agent_close_inherited_fds();
	setsid();
	if (cycles < 4U)
		cycles = 4U;
	for (i = 0U; i < cycles; ++i) {
		agent_led_apply_all(on);
		on = !on;
		usleep(250000U);
	}
	agent_led_restore_snapshot(snap);
	(void)unlink(snap);
	_exit(0);
}

static zmesh_err_t agent_led_ctrl(const struct zmesh_agent_ctx *ag, uint8_t mode,
				  uint16_t secs, char *log, size_t log_sz)
{
	char snap[128], pidp[128], pidbuf[32];
	pid_t pid;

	if (!agent_has_panel_leds()) {
		if (log && log_sz)
			(void)snprintf(log, log_sz, "led: no panel leds");
		return ZMESH_ERR_UNSUPPORTED;
	}
	(void)snprintf(snap, sizeof(snap), "%s/led-snap", ag->work_dir);
	(void)snprintf(pidp, sizeof(pidp), "%s/led-locate.pid", ag->work_dir);
	if (agent_read_str_file(pidp, pidbuf, sizeof(pidbuf))) {
		pid_t old = (pid_t)strtol(pidbuf, NULL, 10);
		if (old > 1)
			(void)kill(old, SIGTERM);
		(void)unlink(pidp);
	}
	if (mode == 2U) {
		agent_led_snapshot_capture(snap);
		if (secs == 0U)
			secs = 8U;
		if (secs > 60U)
			secs = 60U;
		pid = fork();
		if (pid == 0)
			agent_led_locate_child(snap, secs);
		if (pid > 0) {
			char pb[24];
			(void)snprintf(pb, sizeof(pb), "%ld\n", (long)pid);
			agent_write_str_file(pidp, pb);
			if (log && log_sz)
				(void)snprintf(log, log_sz, "led: locate blink %us", (unsigned)secs);
			return ZMESH_OK;
		}
		return ZMESH_ERR_IO;
	}
	if (mode == 1U) {
		if (access(snap, F_OK) == 0) {
			agent_led_restore_snapshot(snap);
			(void)unlink(snap);
		} else {
			agent_led_apply_all(true);
		}
	} else {
		agent_led_snapshot_capture(snap);
		agent_led_apply_all(false);
	}
	if (log && log_sz)
		(void)snprintf(log, log_sz, "led: %s", (mode == 1U) ? "on" : "off");
	return ZMESH_OK;
}

static int agent_run_exec_wait(char *const argv[])
{
	pid_t pid;
	int st;

	pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		int fd = open("/dev/null", O_RDWR);
		if (fd >= 0) {
			(void)dup2(fd, STDIN_FILENO);
			(void)dup2(fd, STDOUT_FILENO);
			(void)dup2(fd, STDERR_FILENO);
			if (fd > 2)
				(void)close(fd);
		}
		agent_close_inherited_fds();
		execvp(argv[0], argv);
		_exit(127);
	}
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	if (WIFEXITED(st))
		return WEXITSTATUS(st);
	return 1;
}

static void agent_reboot_node(uint8_t delay_sec)
{
	pid_t pid;

	sync();
	pid = fork();
	if (pid != 0)
		return;
	agent_close_inherited_fds();
	setsid();
	sleep(delay_sec ? delay_sec : 1U);
	if (access("/sbin/reboot", X_OK) == 0)
		execl("/sbin/reboot", "reboot", (char *)NULL);
	execl("/bin/busybox", "busybox", "reboot", (char *)NULL);
	_exit(127);
}

static bool agent_sha256_file(const char *path, uint8_t out[32])
{
	struct zmesh_hash256_state hs;
	uint8_t buf[512];
	FILE *fp;
	size_t n;

	fp = fopen(path, "rb");
	if (!fp)
		return false;
	zmesh_hash256_reset(&hs);
	while ((n = fread(buf, 1U, sizeof(buf), fp)) > 0U)
		zmesh_hash256_feed(&hs, buf, n);
	fclose(fp);
	zmesh_hash256_finish(&hs, out);
	return true;
}

static void agent_fw_set_state(struct zmesh_agent_ctx *ag, uint8_t stage,
			       uint8_t err, const char *msg)
{
	ag->upgrade_stage = stage;
	ag->upgrade_err = err;
	ag->upgrade_stage_ms = zmesh_mono_ms();
	(void)snprintf(ag->upgrade_msg, sizeof(ag->upgrade_msg), "%s",
		       msg ? msg : "");
}

static bool agent_url_safe_http(const char *url)
{
	size_t i;

	if (!url || strncmp(url, "http://", 7U) != 0 || url[7] == '\0')
		return false;
	for (i = 0U; url[i] != '\0'; ++i) {
		unsigned char c = (unsigned char)url[i];
		if (c <= 0x20U || c >= 0x7FU)
			return false;
	}
	return true;
}

static bool agent_fw_upgrade_start(struct zmesh_agent_ctx *ag, uint8_t keep_cfg,
				   uint32_t size, const uint8_t sha[32],
				   const char *url)
{
	char dst[160];
	struct stat st;
	struct statvfs vfs;
	uint8_t digest[32];
	uint64_t now_ms = zmesh_mono_ms();
	int rc;

	if (ag->upgrade_stage == 3U &&
	    now_ms >= ag->upgrade_stage_ms &&
	    now_ms - ag->upgrade_stage_ms < 180000ULL)
		return false;
	if (size < 65536U || size > 100663296U || !agent_url_safe_http(url)) {
		agent_fw_set_state(ag, 4U, 3U, "invalid upgrade parameters");
		return true;
	}
	if (statvfs(ag->work_dir, &vfs) == 0) {
		uint64_t avail = (uint64_t)vfs.f_bavail * (uint64_t)vfs.f_frsize;
		if (avail < (uint64_t)size + 1048576ULL) {
			agent_fw_set_state(ag, 4U, 2U, "insufficient tmpfs space");
			return true;
		}
	}
	(void)snprintf(dst, sizeof(dst), "%s/fw.bin", ag->work_dir);
	(void)unlink(dst);
	agent_fw_set_state(ag, 1U, 0U, "downloading firmware");
	if (access("/usr/bin/wget", X_OK) == 0) {
		char *av[8] = { "/usr/bin/wget", "-T", "30", "-q", "-O", dst,
				(char *)url, NULL };
		rc = agent_run_exec_wait(av);
	} else if (access("/usr/bin/uclient-fetch", X_OK) == 0) {
		char *av[9] = { "/usr/bin/uclient-fetch", "-T", "30", "-q", "-O", dst,
				(char *)url, NULL };
		rc = agent_run_exec_wait(av);
	} else {
		char *av[11] = { "/usr/bin/curl", "-fsSL", "--connect-timeout", "15",
				 "--max-time", "120", "-o", dst, (char *)url, NULL };
		rc = agent_run_exec_wait(av);
	}
	if (rc != 0 || stat(dst, &st) != 0 || st.st_size < 0 ||
	    (uint32_t)st.st_size != size) {
		(void)unlink(dst);
		agent_fw_set_state(ag, 4U, (rc != 0) ? 2U : 3U,
				   (rc != 0) ? "download failed" : "size mismatch");
		return true;
	}
	agent_fw_set_state(ag, 2U, 0U, "verifying firmware");
	if (!agent_sha256_file(dst, digest) || memcmp(digest, sha, 32U) != 0) {
		(void)unlink(dst);
		agent_fw_set_state(ag, 4U, 4U, "sha256 mismatch");
		return true;
	}
	{
		char *tav[4] = { "/sbin/sysupgrade", "-T", dst, NULL };
		rc = agent_run_exec_wait(tav);
	}
	if (rc != 0) {
		(void)unlink(dst);
		agent_fw_set_state(ag, 4U, 5U, "sysupgrade -T rejected image");
		return true;
	}
	agent_fw_set_state(ag, 3U, 0U, "flashing firmware");
	{
		pid_t pid = fork();
		if (pid == 0) {
			agent_close_inherited_fds();
			setsid();
			sleep(2);
			if (keep_cfg)
				execl("/sbin/sysupgrade", "sysupgrade", dst, (char *)NULL);
			else
				execl("/sbin/sysupgrade", "sysupgrade", "-n", dst, (char *)NULL);
			_exit(127);
		}
		if (pid < 0)
			agent_fw_set_state(ag, 4U, 6U, "failed to spawn sysupgrade");
	}
	return true;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static int handle_node_cmd(struct zmesh_agent_ctx *ag, const uint8_t src_mac[6],
			   const struct zmesh_cmdu_hdr *hdr,
			   const struct zmesh_tlv_index *tlvs,
			   uint8_t *reply_buf, size_t reply_cap, size_t *reply_len)
{
	const uint8_t *p;
	size_t plen = 0U;
	char log_buf[96];

	if (!ag || !tlvs || !hdr)
		return 0;
	p = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_LED_CTRL, NULL, &plen);
	if (p) {
		uint8_t mode = 0U;
		uint16_t secs = 0U;
		zmesh_err_t rc;
		if (!ag->controller_pinned ||
		    memcmp(src_mac, ag->controller_mac, 6U) != 0)
			return -1;
		log_buf[0] = '\0';
		if (zmesh_ext_parse_led_ctrl(p, plen, &mode, &secs))
			rc = agent_led_ctrl(ag, mode, secs, log_buf, sizeof(log_buf));
		else
			rc = ZMESH_ERR_INVAL;
		if (log_buf[0])
			(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
		if (rc == ZMESH_ERR_INVAL)
			return -2;
		if (reply_buf && reply_cap >= 32U &&
		    zmesh_1905_build_ack(reply_buf, reply_cap, reply_len, hdr->mid) == ZMESH_OK)
			ag->tx_frames++;
		return 1;
	}
	p = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_NODE_REBOOT, NULL, &plen);
	if (p) {
		uint8_t delay = 1U;
		if (!ag->controller_pinned ||
		    memcmp(src_mac, ag->controller_mac, 6U) != 0)
			return -1;
		(void)zmesh_ext_parse_node_reboot(p, plen, &delay);
		(void)snprintf(ag->last_log, sizeof(ag->last_log),
			       "node reboot in %us", (unsigned)(delay ? delay : 1U));
		if (reply_buf && reply_cap >= 32U &&
		    zmesh_1905_build_ack(reply_buf, reply_cap, reply_len, hdr->mid) == ZMESH_OK)
			ag->tx_frames++;
		agent_reboot_node(delay);
		return 1;
	}
	p = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_FW_UPGRADE, NULL, &plen);
	if (p) {
		uint8_t keep = 1U, stage, err;
		uint32_t size = 0U;
		uint8_t sha[32];
		char url[192] = "";
		const char *reply_msg;
		if (!ag->controller_pinned ||
		    memcmp(src_mac, ag->controller_mac, 6U) != 0)
			return -1;
		if (zmesh_ext_parse_fw_upgrade(p, plen, &keep, &size, sha,
					       url, sizeof(url)) != ZMESH_OK) {
			agent_fw_set_state(ag, 4U, 3U, "invalid fw upgrade payload");
			stage = ag->upgrade_stage;
			err = ag->upgrade_err;
			reply_msg = ag->upgrade_msg;
		} else if (!agent_fw_upgrade_start(ag, keep, size, sha, url)) {
			stage = 4U;
			err = 7U;
			reply_msg = "upgrade already in progress";
		} else {
			stage = ag->upgrade_stage;
			err = ag->upgrade_err;
			reply_msg = ag->upgrade_msg;
		}
		(void)snprintf(ag->last_log, sizeof(ag->last_log),
			       "fw upgrade stage=%u err=%u %s",
			       (unsigned)stage, (unsigned)err, reply_msg);
		if (reply_buf && reply_cap >= 128U) {
			struct zmesh_cmdu_writer w;
			zmesh_cmdu_init(&w, reply_buf, reply_cap,
					ZMESH_CMDU_VENDOR_SPECIFIC, hdr->mid,
					ZMESH_1905_FLAG_LAST_FRAG);
			(void)zmesh_ext_put_fw_status(&w, stage, err,
						      reply_msg, 0U);
			if (zmesh_cmdu_finish(&w, reply_len) == ZMESH_OK)
				ag->tx_frames++;
		}
		return 1;
	}
	return 0;
}


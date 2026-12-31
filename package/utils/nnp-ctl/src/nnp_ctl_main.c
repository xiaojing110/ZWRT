/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * nnp_ctl_main.c — ZWRT NNP Pure-C11 Control & Board Debug CLI (`nnp-ctl`)
 *
 * Pure C11, zero `libm`, zero dynamic microcode relocator, zero `.nnp` fragment
 * allocator, strictly `< 512B` AArch64 stack frame per function.
 */
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <fcntl.h>
#include <sys/ioctl.h>
#include <unistd.h>
#endif

#include "nnp_drv_core.h"

#define NNP_DEFAULT_DBG_DIR       "/sys/kernel/debug/nnp"
#define NNP_DEFAULT_MC_DBG_DIR    "/sys/kernel/debug/nnp"
#define NNP_DEFAULT_NNP_DBG_DIR "/sys/kernel/debug/nnp"

static void put_le16_u(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static void put_le32_u(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
	p[2] = (uint8_t)((v >> 16) & 0xffU);
	p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void put_le64_u(uint8_t *p, uint64_t v)
{
	put_le32_u(p, (uint32_t)(v & 0xffffffffULL));
	put_le32_u(p + 4U, (uint32_t)(v >> 32));
}

static uint64_t encode_cbr13_gate_word(uint16_t feat_bit, uint16_t bypass_pc)
{
	uint64_t t_hi = ((uint64_t)bypass_pc >> 6) & 0x7fULL;
	uint64_t t_lo = (uint64_t)bypass_pc & 0x3fULL;
	uint64_t lsb = (uint64_t)(20U + feat_bit) & 0x1fULL;
	uint64_t p48 = (t_hi << 41) | (28ULL << 35) | (lsb << 30) |
		       (t_lo << 13);

	return (0x0290ULL << 48) | p48;
}

static uint8_t *read_whole_file(const char *path, size_t *out_len)
{
	FILE *fp;
	long sz;
	uint8_t *buf;

	fp = fopen(path, "rb");
	if (!fp)
		return NULL;
	if (fseek(fp, 0L, SEEK_END) != 0) {
		fclose(fp);
		return NULL;
	}
	sz = ftell(fp);
	if (sz <= 0L || sz > (64L * 1024L * 1024L)) {
		fclose(fp);
		return NULL;
	}
	rewind(fp);
	buf = (uint8_t *)malloc((size_t)sz);
	if (!buf) {
		fclose(fp);
		return NULL;
	}
	if (fread(buf, 1U, (size_t)sz, fp) != (size_t)sz) {
		free(buf);
		fclose(fp);
		return NULL;
	}
	fclose(fp);
	*out_len = (size_t)sz;
	return buf;
}

static int parse_u32_str(const char *s, uint32_t *out)
{
	char *endp = NULL;
	unsigned long v;

	if (!s || !s[0] || !out)
		return -EINVAL;
	errno = 0;
	v = strtoul(s, &endp, 0);
	if (errno != 0 || !endp || *endp != '\0' || v > 0xffffffffUL)
		return -EINVAL;
	*out = (uint32_t)v;
	return 0;
}

static int parse_u64_str(const char *s, uint64_t *out)
{
	char *endp = NULL;
	unsigned long long v;

	if (!s || !s[0] || !out)
		return -EINVAL;
	errno = 0;
	v = strtoull(s, &endp, 0);
	if (errno != 0 || !endp || *endp != '\0')
		return -EINVAL;
	*out = (uint64_t)v;
	return 0;
}

static int write_ctl_line(const char *ctl_path, const char *line)
{
	FILE *fp = fopen(ctl_path, "wb");
	int wr_err;

	if (!fp) {
		fprintf(stderr, "error: cannot open '%s'\n", ctl_path);
		return 1;
	}
	if (fprintf(fp, "%s\n", line) < 0) {
		fclose(fp);
		return 1;
	}
	wr_err = (fflush(fp) != 0 || ferror(fp) != 0) ? 1 : 0;
	if (fclose(fp) != 0 || wr_err != 0)
		return 1;
	return 0;
}

static int cat_debugfs_leaf(const char *def_path, const char *flag_name,
			    int argc, char **argv)
{
	const char *path = def_path;
	char alt_path[192];
	char buf[256];
	FILE *fp;
	size_t n;

	if (argc != 0 &&
	    !(argc == 2 && (strcmp(argv[0], flag_name) == 0 ||
			    strcmp(argv[0], "--file") == 0))) {
		fprintf(stderr, "usage: nnp-ctl <cmd> [%s <path>]\n",
			flag_name);
		return 2;
	}
	if (argc == 2)
		path = argv[1];
	fp = fopen(path, "rb");
	if (!fp && argc == 0) {
		const size_t pfx_len = strlen(NNP_DEFAULT_DBG_DIR);

		if (strncmp(path, NNP_DEFAULT_DBG_DIR "/", pfx_len + 1U) == 0) {
			const char *leaf = path + pfx_len + 1U;
			const char *alts[2] = {
				NNP_DEFAULT_NNP_DBG_DIR,
				NNP_DEFAULT_MC_DBG_DIR
			};
			size_t i;

			for (i = 0U; i < 2U && !fp; ++i) {
				snprintf(alt_path, sizeof(alt_path), "%s/%s", alts[i], leaf);
				fp = fopen(alt_path, "rb");
				if (fp)
					path = alt_path;
			}
		}
	}
	if (!fp) {
		fprintf(stderr, "error: cannot read '%s'\n", path);
		return 1;
	}
	while ((n = fread(buf, 1U, sizeof(buf), fp)) > 0U)
		(void)fwrite(buf, 1U, n, stdout);
	fclose(fp);
	return 0;
}

static __attribute__((__noinline__)) int cmd_inspect_fw(int argc, char **argv)
{
	struct nnp_driver *drv;
	struct nnp_hw_ops ops;
	uint8_t *fw_buf;
	size_t fw_len = 0U;
	uint16_t chip = 0U, i;
	int rc;

	if (argc != 1 && !(argc == 3 && strcmp(argv[1], "--chip") == 0)) {
		fprintf(stderr, "usage: nnp-ctl inspect-fw <fw.bin> [--chip 0x9133|0x9132]\n");
		return 2;
	}
	if (argc == 3) {
		uint32_t cv = 0U;

		if (parse_u32_str(argv[2], &cv) != 0)
			return 2;
		chip = (uint16_t)cv;
	}

	fw_buf = read_whole_file(argv[0], &fw_len);
	if (!fw_buf) {
		fprintf(stderr, "error: cannot read '%s'\n", argv[0]);
		return 1;
	}

	drv = (struct nnp_driver *)calloc(1U, sizeof(*drv));
	if (!drv) {
		free(fw_buf);
		return 1;
	}
	memset(&ops, 0, sizeof(ops));
	rc = nnp_drv_init(drv, chip, &ops, NULL);
	if (rc == 0)
		rc = nnp_drv_load_firmware(drv, fw_buf, fw_len, true);
	if (rc != 0) {
		fprintf(stderr, "error: V2 manifest audit failed (%d)\n", rc);
		free(drv);
		free(fw_buf);
		return 1;
	}

	printf("chip_id=0x%04x max_pc=%u end_pc=%u adapter_pc=%u tail_pc=%u wcet=%u feat=0x%03x def_feat=0x%03x pon=%u probe=%u tables=%u gates=%u zcam_quota=%u\n",
	       drv->manifest.hdr.chip_id,
	       drv->manifest.hdr.max_pc,
	       drv->manifest.hdr.pipeline_end_pc,
	       drv->manifest.hdr.adapter_start_pc,
	       drv->manifest.hdr.tail80_start_pc,
	       drv->manifest.hdr.pipeline_wcet_cycles,
	       drv->manifest.hdr.supported_feature_mask,
	       drv->manifest.hdr.default_enabled_feature_mask,
	       drv->pon.present_in_fw ? 1U : 0U,
	       drv->is_probe_mode ? 1U : 0U,
	       drv->manifest.table_count,
	       drv->manifest.gate_count,
	       drv->zcam_ledger.total_quota_limit);
	for (i = 0U; i < drv->manifest.table_count; ++i) {
		const struct nnp_logical_table_entry *t =
			&drv->manifest.tables[i];

		printf("  table[%2u] logical=%2u sdt=%2u storage=%u key=%2uB row=%2uB tid5=0x%02x base_or_cap=%u depth=%u\n",
		       i, t->logical_table_id, t->hw_sdt_no, t->storage_type,
		       t->key_bytes, t->row_bytes, t->zcam_tid5,
		       t->base_blk_or_cap, t->depth_entries);
	}

	free(drv);
	free(fw_buf);
	return 0;
}

static __attribute__((__noinline__)) int cmd_compare_fw(int argc, char **argv)
{
	struct nnp_fw_compare_ws *ws;
	struct nnp_fw_ab_report *rep;
	char *out_buf;
	uint8_t *base_buf = NULL, *mc_buf = NULL;
	size_t base_len = 0U, mc_len = 0U;
	bool json_mode = false;
	int rc;

	if (argc != 2 && !(argc == 3 && strcmp(argv[2], "--json") == 0)) {
		fprintf(stderr,
			"usage: nnp-ctl compare-fw <baseline.bin> <compressed.bin> [--json]\n");
		return 2;
	}
	if (argc == 3)
		json_mode = true;

	base_buf = read_whole_file(argv[0], &base_len);
	mc_buf = read_whole_file(argv[1], &mc_len);
	ws = (struct nnp_fw_compare_ws *)calloc(1U, sizeof(*ws));
	rep = (struct nnp_fw_ab_report *)calloc(1U, sizeof(*rep));
	out_buf = (char *)calloc(1U, 2048U);
	if (!base_buf || !mc_buf || !ws || !rep || !out_buf) {
		fprintf(stderr, "error: failed to read '%s' / '%s' or OOM\n",
			argv[0], argv[1]);
		free(out_buf);
		free(rep);
		free(ws);
		free(mc_buf);
		free(base_buf);
		return 1;
	}

	rc = nnp_drv_compare_firmwares(ws, base_buf, base_len,
					  mc_buf, mc_len, true, rep);
	if (rc != 0) {
		fprintf(stderr, "error: compare-fw equivalence gate failed (%d)\n",
			rc);
		free(out_buf);
		free(rep);
		free(ws);
		free(mc_buf);
		free(base_buf);
		return 1;
	}
	(void)nnp_drv_format_ab_report(rep, json_mode, out_buf, 2048U);
	fputs(out_buf, stdout);
	free(out_buf);
	free(rep);
	free(ws);
	free(mc_buf);
	free(base_buf);
	return 0;
}

static __attribute__((__noinline__)) int cmd_profile(int argc, char **argv)
{
	const char *ctl_path = NULL;
	char line[64];
	FILE *probe_fp;

	if (argc != 1 && !(argc == 3 && strcmp(argv[1], "--debugfs-ctl") == 0)) {
		fprintf(stderr,
			"usage: nnp-ctl profile <baseline|compressed> [--debugfs-ctl <path>]\n");
		return 2;
	}
	if (strcmp(argv[0], "baseline") != 0 &&
	    strcmp(argv[0], "compressed") != 0 &&
	    strcmp(argv[0], "mc") != 0 &&
	    strcmp(argv[0], "nnp") != 0 &&
	    strcmp(argv[0], "xlate") != 0 &&
	    strcmp(argv[0], "xlate-mc") != 0) {
		fprintf(stderr, "error: profile must be 'baseline', 'compressed', 'nnp', 'xlate', or 'xlate-mc'\n");
		return 2;
	}
	if (argc == 3) {
		ctl_path = argv[2];
	} else {
		probe_fp = fopen(NNP_DEFAULT_DBG_DIR "/status", "rb");
		if (probe_fp) {
			fclose(probe_fp);
			ctl_path = NNP_DEFAULT_DBG_DIR "/ctl";
		} else {
			probe_fp = fopen(NNP_DEFAULT_NNP_DBG_DIR "/status", "rb");
			if (probe_fp) {
				fclose(probe_fp);
				ctl_path = NNP_DEFAULT_NNP_DBG_DIR "/ctl";
			} else {
				ctl_path = NNP_DEFAULT_MC_DBG_DIR "/ctl";
			}
		}
	}
	snprintf(line, sizeof(line), "profile %s", argv[0]);
	return write_ctl_line(ctl_path, line);
}

static __attribute__((__noinline__)) int cmd_ab_compare(int argc, char **argv)
{
	FILE *fp;
	const char *def_p = NNP_DEFAULT_DBG_DIR "/ab_compare";

	if (argc == 0) {
		fp = fopen(def_p, "rb");
		if (fp) {
			fclose(fp);
		} else {
			fp = fopen(NNP_DEFAULT_NNP_DBG_DIR "/ab_compare", "rb");
			if (fp) {
				fclose(fp);
				def_p = NNP_DEFAULT_NNP_DBG_DIR "/ab_compare";
			} else {
				def_p = NNP_DEFAULT_MC_DBG_DIR "/ab_compare";
			}
		}
	}
	return cat_debugfs_leaf(def_p, "--file", argc, argv);
}

static __attribute__((__noinline__)) int cmd_feature(int argc, char **argv)
{
	const char *ctl_path = NNP_DEFAULT_DBG_DIR "/ctl";
	uint64_t port_bmap = 0x7eULL;
	uint32_t fbit = 0U;
	char line[128];
	unsigned int b;
	int i;

	if (argc < 1)
		return 2;
	if (strcmp(argv[0], "list") == 0) {
		if (argc != 1)
			return 2;
		for (b = 0U; b < 12U; ++b)
			printf("bit[%2u] 0x%03x %s\n",
			       b, (1U << b), nnp_feat_to_name(1U << b));
		return 0;
	}
	if (argc < 2 ||
	    (strcmp(argv[0], "enable") != 0 &&
	     strcmp(argv[0], "disable") != 0)) {
		fprintf(stderr, "usage: nnp-ctl feature <list|enable|disable> [name] [--ports 0x7e] [--debugfs-ctl <path>]\n");
		return 2;
	}
	if (nnp_feat_from_name(argv[1], &fbit) != 0) {
		fprintf(stderr, "error: unknown V2 feature '%s'\n", argv[1]);
		return 2;
	}
	if (((argc - 2) & 1) != 0) {
		fprintf(stderr, "error: missing argument for '%s'\n",
			argv[argc - 1]);
		return 2;
	}
	for (i = 2; i + 1 < argc; i += 2) {
		if (strcmp(argv[i], "--ports") == 0) {
			if (parse_u64_str(argv[i + 1], &port_bmap) != 0 ||
			    port_bmap == 0ULL)
				return 2;
		} else if (strcmp(argv[i], "--debugfs-ctl") == 0) {
			if (!argv[i + 1] || !argv[i + 1][0])
				return 2;
			ctl_path = argv[i + 1];
		} else {
			return 2;
		}
	}

	snprintf(line, sizeof(line), "feature %s %s 0x%llx",
		 argv[0], argv[1], (unsigned long long)port_bmap);
	if (write_ctl_line(ctl_path, line) != 0)
		return 1;
	printf("nnp-ctl: %s %s (0x%03x) ports=0x%llx\n",
	       argv[0], argv[1], fbit, (unsigned long long)port_bmap);
	return 0;
}

static __attribute__((__noinline__)) int
cmd_load_fw_common(const char *verb, int argc, char **argv)
{
	const char *ctl_path = NNP_DEFAULT_DBG_DIR "/ctl";
	char line[160];

	if (argc != 1 &&
	    !(argc == 3 && strcmp(argv[1], "--debugfs-ctl") == 0)) {
		fprintf(stderr, "usage: nnp-ctl %s <relpath> [--debugfs-ctl <path>]\n",
			strcmp(verb, "load_probe_fw") == 0 ?
			"load-probe-fw" : "load-fw");
		return 2;
	}
	if (!argv[0] || !argv[0][0] || argv[0][0] == '/' ||
	    strstr(argv[0], "..") != NULL || strlen(argv[0]) >= 96U) {
		fprintf(stderr, "error: invalid relative firmware path '%s'\n",
			argv[0] ? argv[0] : "");
		return 2;
	}
	if (argc == 3)
		ctl_path = argv[2];

	snprintf(line, sizeof(line), "%s %s", verb, argv[0]);
	if (write_ctl_line(ctl_path, line) != 0)
		return 1;
	printf("nnp-ctl: %s %s\n", verb, argv[0]);
	return 0;
}

static __attribute__((__noinline__)) int cmd_run_probes(int argc, char **argv)
{
	const char *ctl_path = NNP_DEFAULT_DBG_DIR "/ctl";

	if (argc != 0 &&
	    !(argc == 2 && strcmp(argv[0], "--debugfs-ctl") == 0)) {
		fprintf(stderr, "usage: nnp-ctl run-probes [--debugfs-ctl <path>]\n");
		return 2;
	}
	if (argc == 2)
		ctl_path = argv[1];
	if (write_ctl_line(ctl_path, "run_probes") != 0)
		return 1;
	printf("nnp-ctl: run_probes triggered\n");
	return 0;
}

static __attribute__((__noinline__)) int cmd_ft_ctl(int argc, char **argv)
{
	const char *ft_path = NNP_DEFAULT_DBG_DIR "/ft_ctl";

	if (argc != 1 && !(argc == 3 && strcmp(argv[1], "--file") == 0)) {
		fprintf(stderr, "usage: nnp-ctl ft-ctl <enable|disable|auto> [--file <path>]\n");
		return 2;
	}
	if (strcmp(argv[0], "enable") != 0 &&
	    strcmp(argv[0], "disable") != 0 &&
	    strcmp(argv[0], "auto") != 0)
		return 2;
	if (argc == 3)
		ft_path = argv[2];
	if (write_ctl_line(ft_path, argv[0]) != 0)
		return 1;
	printf("nnp-ctl: ft_ctl %s\n", argv[0]);
	return 0;
}

/*
 * Generic passthrough formatter for all 15-table debugfs `ctl` mutations:
 * `nnp-ctl raw-ctl <ctl_verb> <args...> [--debugfs-ctl <path>]`
 * and dedicated subcommands (`plcr-set`, `port-cfg`, `ddos-set`, `sqm-dscp`,
 * `pon-uapi`, `pon-omcc`, `fdb-add`, `fdb-del`, `pppoe-add`, `pppoe-del`,
 * `vxlan-add`, `vxlan-del`, `wiretap-add`, `wiretap-del`, `woe-add`,
 * `woe-del`, `woe-nh-ba`, `acl-v4-add`, `acl-v4-del`, `fakeip-set`).
 */
static __attribute__((__noinline__)) int
cmd_forward_ctl_args(const char *kern_verb, int min_args,
		     int argc, char **argv)
{
	const char *ctl_path = NNP_DEFAULT_DBG_DIR "/ctl";
	char line[240];
	size_t off = 0U;
	int eff_argc = argc, i, n;

	if (eff_argc >= 2 && strcmp(argv[eff_argc - 2], "--debugfs-ctl") == 0) {
		ctl_path = argv[eff_argc - 1];
		eff_argc -= 2;
	}
	if (eff_argc != min_args) {
		fprintf(stderr, "error: '%s' expects %d argument(s)\n",
			kern_verb, min_args);
		return 2;
	}
	n = snprintf(line, sizeof(line), "%s", kern_verb);
	if (n < 0 || (size_t)n >= sizeof(line))
		return 2;
	off = (size_t)n;

	for (i = 0; i < eff_argc; ++i) {
		n = snprintf(line + off, sizeof(line) - off, " %s", argv[i]);
		if (n < 0 || (size_t)n >= sizeof(line) - off)
			return 2;
		off += (size_t)n;
	}
	if (write_ctl_line(ctl_path, line) != 0)
		return 1;
	printf("nnp-ctl: %s\n", line);
	return 0;
}

static __attribute__((__noinline__)) int cmd_plcr_compile(int argc, char **argv)
{
	struct nnp_sdt26_se_plcr_val val;
	uint32_t cir = 0U, cbs = 0U, pir = 0U, pbs = 0U;
	int rc;

	if (argc != 4 ||
	    parse_u32_str(argv[0], &cir) != 0 ||
	    parse_u32_str(argv[1], &cbs) != 0 ||
	    parse_u32_str(argv[2], &pir) != 0 ||
	    parse_u32_str(argv[3], &pbs) != 0) {
		fprintf(stderr, "usage: nnp-ctl plcr-compile <cir_kbps> <cbs_bytes> <pir_kbps> <pbs_bytes>\n");
		return 2;
	}
	rc = nnp_compile_sdt26_plcr_344m(cir, cbs, pir, pbs, &val);
	if (rc != 0) {
		fprintf(stderr, "error: PLCR compile failed (%d)\n", rc);
		return 1;
	}
	printf("cir_tokens21=%u cbs_bytes24=%u pir_tokens21=%u pbs_bytes24=%u\n",
	       val.cir_tokens21, val.cbs_bytes24,
	       val.pir_tokens21, val.pbs_bytes24);
	return 0;
}

static void synth_tail80_words(uint8_t *tail_le)
{
	uint64_t k;

	for (k = 0ULL; k < 32ULL; ++k)
		put_le64_u(tail_le + k * 8U,
			   0x0098000018000007ULL + (k << 44) + (k << 20));
	for (k = 0ULL; k < 32ULL; ++k)
		put_le64_u(tail_le + (32ULL + k) * 8U,
			   0x02fa000800000007ULL + (k << 44) + (k << 36));
	put_le64_u(tail_le + 64U * 8U, 0x0094000000000001ULL);
	put_le64_u(tail_le + 65U * 8U, 0x0088000000000000ULL);
	for (k = 0ULL; k < 14ULL; ++k)
		put_le64_u(tail_le + (66ULL + k) * 8U,
			   NNP_PPU_INST_IDLE_WORD + (k << 5));
}

static __attribute__((__noinline__)) uint8_t *
build_minimal_selftest_fw133(size_t *out_len)
{
	const size_t part_a = (size_t)NNP_ZX279133_MAX_PC * 8U;
	const size_t part_b = NNP_PART_B_BYTES_ZX279133;
	const size_t tlv1_len = 4U + (size_t)NNP_CANONICAL_TABLE_COUNT * 32U;
	const size_t tlv1_aln = (tlv1_len + 7U) & ~(size_t)7U;
	const size_t tlv4_len = 32U;
	const size_t tlv5_len = 11U * 8U;
	const size_t tlv_bytes = (8U + tlv1_aln) + (8U + tlv4_len) +
				 (8U + tlv5_len);
	const size_t mf_total = 128U + tlv_bytes;
	uint8_t *buf;
	uint8_t sha_ab[32], sha_tlv[32];
	uint8_t *spa, *mf;
	size_t off;
	uint32_t i;

	buf = (uint8_t *)calloc(1U, part_a + part_b + mf_total);
	if (!buf)
		return NULL;

	for (i = 0U; i < NNP_ZX279133_MAX_PC - 80U; ++i)
		put_le64_u(buf + (size_t)i * 8U, NNP_PPU_INST_IDLE_WORD);
	for (i = 1U; i <= 11U; ++i) {
		uint16_t g_pc = (uint16_t)(8U + (i - 1U) * 4U);

		put_le64_u(buf + (size_t)g_pc * 8U,
			   encode_cbr13_gate_word((uint16_t)i,
						  (uint16_t)(g_pc + 2U)));
	}
	put_le64_u(buf + (size_t)(NNP_ZX279133_MAX_PC - 180U) * 8U,
		   0x0088000000000000ULL);
	put_le64_u(buf + (size_t)(NNP_ZX279133_MAX_PC - 172U) * 8U,
		   0x0088000000000000ULL);
	synth_tail80_words(buf + (size_t)(NNP_ZX279133_MAX_PC - 80U) * 8U);

	spa = buf + part_a;
	for (i = 0U; i < 64U; ++i)
		put_le32_u(spa + (size_t)i * 8U, NNP_SPA_TAG_DUP);
	for (i = 0U; i < 64U; ++i) {
		put_le32_u(spa + 512U + (size_t)i * 8U,
			   NNP_SPA_TAG_PORT_FLOW);
		put_le32_u(spa + 512U + (size_t)i * 8U + 4U, (i << 26));
	}
	for (i = 0U; i < 512U; ++i)
		put_le32_u(spa + 1024U + (size_t)i * 8U,
			   NNP_SPA_TAG_PKT_TYPE);
	put_le32_u(spa + 5120U, NNP_SPA_TAG_SKIP);
	put_le32_u(spa + 5144U, NNP_SPA_TAG_VERSION);
	put_le32_u(spa + 5148U, 2U);

	mf = buf + part_a + part_b;
	off = 128U;
	put_le16_u(mf + off + 0U, NNP_TLV_LOGICAL_TABLES);
	put_le16_u(mf + off + 2U, NNP_TLV_FLAG_CRITICAL);
	put_le32_u(mf + off + 4U, (uint32_t)tlv1_len);
	put_le16_u(mf + off + 8U, NNP_CANONICAL_TABLE_COUNT);
	put_le16_u(mf + off + 10U, 0U);
	off += 12U;
	for (i = 0U; i < NNP_CANONICAL_TABLE_COUNT; ++i) {
		const struct nnp_abi_table_spec *s =
			&NNP_CANONICAL_TABLES[i];

		put_le16_u(mf + off + 0x00U, s->logical_table_id);
		mf[off + 0x02U] = s->hw_sdt_no;
		mf[off + 0x03U] = s->storage_type;
		mf[off + 0x04U] = s->key_bytes;
		mf[off + 0x05U] = s->row_bytes;
		mf[off + 0x06U] = s->zcam_tid5;
		mf[off + 0x07U] = s->zcam_cell_mask5_133;
		put_le32_u(mf + off + 0x08U, s->base_or_cap_133);
		put_le32_u(mf + off + 0x0cU, s->depth_entries);
		put_le64_u(mf + off + 0x10U, s->c11_abi_hash64);
		off += 32U;
	}
	off += (tlv1_aln - tlv1_len);

	put_le16_u(mf + off + 0U, NNP_TLV_BUILD_PROVENANCE);
	put_le16_u(mf + off + 2U, 0U);
	put_le32_u(mf + off + 4U, (uint32_t)tlv4_len);
	memcpy(mf + off + 8U, NNP_C11_ABI_HEADER_SHA256, 32U);
	off += 8U + tlv4_len;

	put_le16_u(mf + off + 0U, NNP_TLV_FEATURE_GATE_PCS);
	put_le16_u(mf + off + 2U, 0U);
	put_le32_u(mf + off + 4U, (uint32_t)tlv5_len);
	off += 8U;
	for (i = 1U; i <= 11U; ++i) {
		uint16_t g_pc = (uint16_t)(8U + (i - 1U) * 4U);

		put_le16_u(mf + off + 0U, (uint16_t)i);
		put_le16_u(mf + off + 2U, g_pc);
		put_le16_u(mf + off + 4U, (uint16_t)(g_pc + 2U));
		put_le16_u(mf + off + 6U, 2U);
		off += 8U;
	}

	put_le32_u(mf + 0x00U, NNP_MANIFEST_MAGIC_LE);
	put_le16_u(mf + 0x04U, NNP_ABI_MAJOR);
	put_le16_u(mf + 0x06U, NNP_ABI_MINOR);
	put_le16_u(mf + 0x08U, NNP_CHIP_ZX279133);
	put_le16_u(mf + 0x0aU, NNP_ZX279133_MAX_PC);
	put_le16_u(mf + 0x0cU, 420U);
	put_le16_u(mf + 0x0eU, NNP_ZX279133_MAX_PC - 160U);
	put_le16_u(mf + 0x10U, NNP_ZX279133_MAX_PC - 80U);
	put_le16_u(mf + 0x12U, NNP_PON_TOP_RESERVED_SLOTS);
	mf[0x14U] = 0U;
	mf[0x15U] = 0U;
	mf[0x16U] = 1U;
	mf[0x17U] = 2U;
	put_le32_u(mf + 0x18U, 20480U);
	put_le32_u(mf + 0x1cU, 64U);
	put_le32_u(mf + 0x20U, NNP_FEAT_ALL_12_MASK);
	put_le32_u(mf + 0x24U, NNP_FEAT_ALL_12_MASK);
	put_le16_u(mf + 0x28U, NNP_CANONICAL_TABLE_COUNT);
	put_le16_u(mf + 0x2aU, 3U);
	put_le32_u(mf + 0x2cU, 180U);
	put_le32_u(mf + 0x30U, (uint32_t)tlv_bytes);
	put_le16_u(mf + 0x34U, NNP_MF_FLAG_HAS_PON |
			       NNP_MF_FLAG_NO_SPA15_CSUM);

	nnp_sha256(buf, part_a + part_b, sha_ab);
	nnp_sha256(mf + 128U, tlv_bytes, sha_tlv);
	memcpy(mf + 0x40U, sha_ab, 32U);
	memcpy(mf + 0x60U, sha_tlv, 32U);
	put_le32_u(mf + 0x38U, nnp_crc32_ieee(mf, 128U));
	*out_len = part_a + part_b + mf_total;
	return buf;
}

static __attribute__((__noinline__)) int
selftest_m4_extra(struct nnp_driver *drv)
{
	struct nnp_l2_fdb_spec fdb;
	struct nnp_pppoe_sess_spec ppp;
	struct nnp_vxlan_tep_spec vx;
	struct nnp_wiretap_rule_spec tap;
	struct nnp_woe_sta_spec ws;
	struct nnp_fakeip_rss_spec fk;
	int rc;

	memset(&fdb, 0, sizeof(fdb));
	fdb.dmac[0] = 0x02U;
	fdb.dmac[5] = 0x11U;
	fdb.vid12 = 10U;
	fdb.dst_port6 = 2U;
	fdb.static_pin = true;
	rc = nnp_drv_l2_fdb_upsert(drv, &fdb);
	if (rc != 0)
		return rc;

	memset(&ppp, 0, sizeof(ppp));
	ppp.peer_mac[0] = 0x00U;
	ppp.peer_mac[1] = 0x11U;
	ppp.peer_mac[5] = 0x77U;
	ppp.session_id = 0x1234U;
	ppp.wan_port6 = 6U;
	ppp.allow_ipv4 = true;
	ppp.allow_ipv6 = true;
	ppp.has_outer_vlan = true;
	ppp.outer_vid12 = 77U;
	ppp.mru16 = 1492U;
	rc = nnp_drv_pppoe_sess_upsert(drv, &ppp);
	if (rc != 0)
		return rc;

	memset(&vx, 0, sizeof(vx));
	vx.remote_vtep_ip = 0x0a000002U;
	vx.local_vtep_ip = 0x0a000001U;
	vx.vni24 = 100U;
	vx.bridge_dst_port6 = 2U;
	vx.decap_en = true;
	rc = nnp_drv_vxlan_tep_upsert(drv, &vx, NULL);
	if (rc != 0)
		return rc;

	memset(&tap, 0, sizeof(tap));
	tap.match_ip = 0xc0a80101U;
	tap.match_mask = 0xffffffffU;
	tap.match_dport = 443U;
	tap.proto = 6U;
	tap.in_port6 = 1U;
	tap.mirror_to_cpu = true;
	tap.cpu_queue4 = 4U;
	rc = nnp_drv_wiretap_rule_upsert(drv, &tap);
	if (rc != 0)
		return rc;

	memset(&ws, 0, sizeof(ws));
	ws.sta_dmac[0] = 0x02U;
	ws.sta_dmac[5] = 0x55U;
	ws.bss_vid12 = 1U;
	ws.woe_vport6 = NNP_WOE_VPORT_5G;
	ws.authorized_8021x = true;
	ws.wcid12 = 12U;
	ws.ba_mask8 = 0xffU;
	rc = nnp_drv_woe_sta_upsert(drv, &ws);
	if (rc != 0)
		return rc;

	memset(&fk, 0, sizeof(fk));
	fk.rss_bucket6 = 0U;
	fk.enabled = true;
	fk.cpu_qid4 = 2U;
	return nnp_drv_fakeip_rss_set(drv, &fk);
}

static __attribute__((__noinline__)) int cmd_selftest(void)
{
	struct nnp_driver *drv;
	struct nnp_hw_ops ops;
	struct nnp_acl_rule_spec acl;
	struct nnp_ddos_reason_spec ddos;
	struct nnp_sqm_dscp_spec sqm;
	struct nnp_ipv6_napt66_spec f6;
	uint8_t *fw_buf;
	size_t fw_len = 0U;
	int rc;

	fw_buf = build_minimal_selftest_fw133(&fw_len);
	if (!fw_buf)
		return 1;
	drv = (struct nnp_driver *)calloc(1U, sizeof(*drv));
	if (!drv) {
		free(fw_buf);
		return 1;
	}
	memset(&ops, 0, sizeof(ops));
	rc = nnp_drv_init(drv, NNP_CHIP_ZX279133, &ops, NULL);
	if (rc == 0)
		rc = nnp_drv_load_firmware(drv, fw_buf, fw_len, true);
	if (rc == 0)
		rc = nnp_drv_set_feature_ports(drv, 0x7eULL,
						  NNP_FEAT_SQM, false);
	if (rc == 0)
		rc = nnp_drv_set_feature_ports(drv, 0x7eULL,
						  NNP_FEAT_SQM, true);
	if (rc == 0) {
		memset(&f6, 0, sizeof(f6));
		f6.sip[0] = 0xfd000000U;
		f6.dip[0] = 0x20010db8U;
		f6.nat_ipv6[0] = 0x240e0001U;
		f6.sport = 51234U;
		f6.dport = 443U;
		f6.nat_port = 61234U;
		f6.next_hdr = 6U;
		f6.in_hoplimit = 64U;
		f6.dst_port6 = 5U;
		f6.is_snat66 = 1U;
		rc = nnp_drv_flow_add_v6_napt66(drv, 0x9001ULL, 1U,
						   false, &f6, NULL);
	}
	if (rc == 0) {
		memset(&acl, 0, sizeof(acl));
		acl.is_ipv6 = false;
		acl.in_port6 = 6U;
		acl.proto = 17U;
		acl.v4_sip = 0xc6336401U;
		acl.v4_dip = 0xcb007102U;
		acl.sport = 53U;
		acl.dport = 53000U;
		acl.action = NNP_ACL_ACT_DROP_CLEAN;
		acl.drop_reason4 = 5U;
		rc = nnp_drv_acl_upsert(drv, &acl);
	}
	if (rc == 0) {
		memset(&ddos, 0, sizeof(ddos));
		ddos.reason_code8 = 3U;
		ddos.action_kind2 = 2U;
		ddos.drop_reason4 = 3U;
		rc = nnp_drv_ddos_reason_set(drv, &ddos);
	}
	if (rc == 0) {
		memset(&sqm, 0, sizeof(sqm));
		sqm.dscp6 = 46U;
		sqm.override_qid = true;
		sqm.qid9 = 6U;
		sqm.enable_plcr = true;
		sqm.plcr_meter12 = 1U;
		rc = nnp_drv_sqm_dscp_set(drv, &sqm);
	}
	if (rc == 0)
		rc = nnp_drv_plcr_meter_set(drv, 1U, 100000U, 65536U,
					       200000U, 131072U);
	if (rc == 0)
		rc = selftest_m4_extra(drv);

	free(drv);
	free(fw_buf);
	if (rc != 0) {
		fprintf(stderr, "[FAIL] nnp-ctl --selftest rc=%d\n", rc);
		return 1;
	}
	printf("[PASS] nnp-ctl --selftest (NNV2 15-table ABI + 0x0305 CBR13 gates + SDT0 0-drop + NAPT66 + ACL/DDoS/SQM/PLCR + FDB/PPPoE/VXLAN/Wiretap/WOE/FakeIP)\n");
	return 0;
}


struct ctl_xlate_nh_uapi {
	uint8_t  dst_port6;
	uint8_t  rewrite_mac;
	uint8_t  vlan_op;
	uint8_t  pppoe_push;
	uint16_t outer_tci;
	uint16_t inner_tci;
	uint16_t pppoe_sid;
	uint8_t  pon_uplink;
	uint8_t  reserved0;
	uint16_t pon_gem_id;
	uint16_t pon_qid9;
	uint8_t  dmac[6];
	uint8_t  smac[6];
};

struct ctl_xlate_pair_dump_rec_uapi {
	uint16_t pair_id;
	uint8_t  has_46;
	uint8_t  has_64;
	uint8_t  p96_mode2;
	uint8_t  is_stateful_nat64;
	uint8_t  proto;
	uint8_t  last_age_mask;
	uint8_t  v4_in_port6;
	uint8_t  v6_in_port6;
	uint16_t nh_v6_idx9;
	uint16_t nh_v4_idx9;
	uint16_t age_idx_46;
	uint16_t age_idx_64;
	uint16_t k_fixed16;
	uint16_t l4_delta_46;
	uint16_t l4_delta_64;
	uint16_t v4_sport;
	uint16_t v4_dport;
	uint16_t v6_sport;
	uint16_t v6_dport;
	uint32_t v4_sip;
	uint32_t v4_dip;
	uint32_t new_v4_sip;
	uint32_t new_v4_dip;
	uint32_t idle_ticks;
	uint32_t keepalive_hits;
	uint32_t local_v6[4];
	uint32_t prefix96[3];
};

struct ctl_xlate_flow_op_uapi {
	uint32_t version;
	uint32_t op;
	uint32_t flags;
	uint16_t pair_id;
	uint8_t  proto;
	uint8_t  filter_sdt;
	uint8_t  v4_in_port6;
	uint8_t  v6_in_port6;
	uint8_t  tm_qid3;
	uint8_t  out_p96_mode2;
	uint16_t v4_ingress_vid12;
	uint16_t v6_ingress_vid12;
	uint16_t v4_sport;
	uint16_t v4_dport;
	uint16_t v4_xlat_port;
	uint16_t ip_id_seed16;
	uint16_t v6_sport;
	uint16_t v6_dport;
	uint16_t v6_xlat_port;
	uint16_t out_pair_id;
	uint32_t v4_sip;
	uint32_t v4_dip;
	uint32_t new_v4_sip;
	uint32_t new_v4_dip;
	uint32_t local_v6[4];
	uint32_t prefix96[3];
	uint32_t v6_orig_sip[4];
	uint32_t v6_orig_dip[4];
	struct ctl_xlate_nh_uapi nh_v6_egress;
	struct ctl_xlate_nh_uapi nh_v4_egress;
	uint32_t timeout_ticks;
	uint32_t max_records;
	uint32_t out_count;
	uint32_t active_pairs;
	uint32_t out_keepalives;
	uint32_t out_evictions;
	uint64_t records_ptr;
};

struct ctl_xlate_stats_uapi {
	uint32_t version;
	uint16_t abi_minor;
	uint16_t chip_id;
	uint8_t  active_profile_is_xlate;
	uint8_t  active_profile_is_mc;
	uint8_t  drain_keepalive_bitmap;
	uint8_t  reserved0;
	uint32_t active_pairs;
	uint32_t active_46_legs;
	uint32_t active_64_legs;
	uint32_t sdt10_active;
	uint32_t sdt10_quota;
	uint32_t sdt9_active;
	uint32_t sdt9_quota;
	uint32_t total_pair_installs;
	uint32_t total_pair_deletes;
	uint32_t rollback_on_sdt9_fail;
	uint32_t age_sweeps;
	uint32_t age_keepalives;
	uint32_t aged_evictions;
	uint32_t rejected_eopnotsupp;
	uint32_t rejected_einval;
	uint32_t timeout_ticks;
	uint32_t sweep_period_ms;
	uint32_t keepalive_bitmap[16];
};

_Static_assert(sizeof(struct ctl_xlate_pair_dump_rec_uapi) == 84U,
	       "ctl_xlate_pair_dump_rec_uapi must be 84 bytes");
_Static_assert(sizeof(struct ctl_xlate_flow_op_uapi) == 208U,
	       "ctl_xlate_flow_op_uapi must be 208 bytes");
_Static_assert(sizeof(struct ctl_xlate_stats_uapi) == 144U,
	       "ctl_xlate_stats_uapi must be 144 bytes");

static const char *ctl_p96_mode_name(uint8_t m)
{
	switch (m & 3U) {
	case 0U: return "WKP_64FF9B";
	case 1U: return "LUP_64FF9B_1";
	case 2U: return "CARRIER46";
	default: return "FULL78_96";
	}
}

static __attribute__((__noinline__)) void
ctl_print_xlate_pair_rec(FILE *out, const struct ctl_xlate_pair_dump_rec_uapi *d,
			 bool json_mode, bool is_last)
{
	const char *p_name = (d->proto == 6U) ? "TCP" :
			     ((d->proto == 17U) ? "UDP" : "OTHER");

	if (json_mode) {
		fprintf(out,
			"    {\"pair_id\":%u,\"mode\":\"%s\",\"p96_mode\":\"%s\",\"proto\":\"%s\","
			"\"has_46\":%u,\"has_64\":%u,\"v4_in_port\":%u,\"v6_in_port\":%u,",
			d->pair_id,
			d->is_stateful_nat64 ? "NAT64" : "NAT46",
			ctl_p96_mode_name(d->p96_mode2), p_name,
			d->has_46, d->has_64, d->v4_in_port6, d->v6_in_port6);
		fprintf(out,
			"\"v4_src\":\"%u.%u.%u.%u:%u\",\"v4_dst\":\"%u.%u.%u.%u:%u\",",
			(d->v4_sip >> 24) & 0xffU, (d->v4_sip >> 16) & 0xffU,
			(d->v4_sip >> 8) & 0xffU, d->v4_sip & 0xffU, d->v4_sport,
			(d->v4_dip >> 24) & 0xffU, (d->v4_dip >> 16) & 0xffU,
			(d->v4_dip >> 8) & 0xffU, d->v4_dip & 0xffU, d->v4_dport);
		fprintf(out,
			"\"new_v4_src\":\"%u.%u.%u.%u\",\"new_v4_dst\":\"%u.%u.%u.%u\",",
			(d->new_v4_sip >> 24) & 0xffU, (d->new_v4_sip >> 16) & 0xffU,
			(d->new_v4_sip >> 8) & 0xffU, d->new_v4_sip & 0xffU,
			(d->new_v4_dip >> 24) & 0xffU, (d->new_v4_dip >> 16) & 0xffU,
			(d->new_v4_dip >> 8) & 0xffU, d->new_v4_dip & 0xffU);
		fprintf(out,
			"\"prefix96\":\"%04x:%04x:%04x:%04x:%04x:%04x::/96\",",
			(d->prefix96[0] >> 16) & 0xffffU, d->prefix96[0] & 0xffffU,
			(d->prefix96[1] >> 16) & 0xffffU, d->prefix96[1] & 0xffffU,
			(d->prefix96[2] >> 16) & 0xffffU, d->prefix96[2] & 0xffffU);
		fprintf(out,
			"\"local_v6\":\"%04x:%04x:%04x:%04x:%04x:%04x:%04x:%04x\",",
			(d->local_v6[0] >> 16) & 0xffffU, d->local_v6[0] & 0xffffU,
			(d->local_v6[1] >> 16) & 0xffffU, d->local_v6[1] & 0xffffU,
			(d->local_v6[2] >> 16) & 0xffffU, d->local_v6[2] & 0xffffU,
			(d->local_v6[3] >> 16) & 0xffffU, d->local_v6[3] & 0xffffU);
		fprintf(out,
			"\"k_fixed16\":\"0x%04x\",\"l4_delta_46\":\"0x%04x\",\"l4_delta_64\":\"0x%04x\","
			"\"nh_v6\":%u,\"nh_v4\":%u,\"age_46\":%u,\"age_64\":%u,",
			d->k_fixed16, d->l4_delta_46, d->l4_delta_64,
			d->nh_v6_idx9, d->nh_v4_idx9, d->age_idx_46, d->age_idx_64);
		fprintf(out,
			"\"age_mask\":%u,\"idle_ticks\":%u,\"keepalive_hits\":%u}%s\n",
			d->last_age_mask, d->idle_ticks, d->keepalive_hits,
			is_last ? "" : ",");
		return;
	}

	fprintf(out,
		"pair[%3u] %-5s %-12s %-3s legs=%u/%u in=p%u/p%u ",
		d->pair_id,
		d->is_stateful_nat64 ? "NAT64" : "NAT46",
		ctl_p96_mode_name(d->p96_mode2), p_name,
		d->has_46, d->has_64, d->v4_in_port6, d->v6_in_port6);
	fprintf(out,
		"v4=%u.%u.%u.%u:%u->%u.%u.%u.%u:%u ",
		(d->v4_sip >> 24) & 0xffU, (d->v4_sip >> 16) & 0xffU,
		(d->v4_sip >> 8) & 0xffU, d->v4_sip & 0xffU, d->v4_sport,
		(d->v4_dip >> 24) & 0xffU, (d->v4_dip >> 16) & 0xffU,
		(d->v4_dip >> 8) & 0xffU, d->v4_dip & 0xffU, d->v4_dport);
	fprintf(out,
		"xlat4=%u.%u.%u.%u->%u.%u.%u.%u ",
		(d->new_v4_sip >> 24) & 0xffU, (d->new_v4_sip >> 16) & 0xffU,
		(d->new_v4_sip >> 8) & 0xffU, d->new_v4_sip & 0xffU,
		(d->new_v4_dip >> 24) & 0xffU, (d->new_v4_dip >> 16) & 0xffU,
		(d->new_v4_dip >> 8) & 0xffU, d->new_v4_dip & 0xffU);
	fprintf(out,
		"pfx96=%04x:%04x:%04x:%04x:%04x:%04x::/96 ",
		(d->prefix96[0] >> 16) & 0xffffU, d->prefix96[0] & 0xffffU,
		(d->prefix96[1] >> 16) & 0xffffU, d->prefix96[1] & 0xffffU,
		(d->prefix96[2] >> 16) & 0xffffU, d->prefix96[2] & 0xffffU);
	fprintf(out,
		"lv6=%04x:%04x:%04x:%04x:%04x:%04x:%04x:%04x ",
		(d->local_v6[0] >> 16) & 0xffffU, d->local_v6[0] & 0xffffU,
		(d->local_v6[1] >> 16) & 0xffffU, d->local_v6[1] & 0xffffU,
		(d->local_v6[2] >> 16) & 0xffffU, d->local_v6[2] & 0xffffU,
		(d->local_v6[3] >> 16) & 0xffffU, d->local_v6[3] & 0xffffU);
	fprintf(out,
		"kf=0x%04x d46=0x%04x d64=0x%04x nh=(%u,%u) age=(%u,%u,m=0x%x) idle=%u ka=%u\n",
		d->k_fixed16, d->l4_delta_46, d->l4_delta_64,
		d->nh_v6_idx9, d->nh_v4_idx9, d->age_idx_46, d->age_idx_64,
		d->last_age_mask, d->idle_ticks, d->keepalive_hits);
}

static __attribute__((__noinline__)) int cmd_xlate_dump(int argc, char **argv)
{
	const char *path = NNP_DEFAULT_NNP_DBG_DIR "/xlate_flows";
	bool explicit_file = false, json_mode = false;
	uint32_t filter_sdt = 0U;
	char *line;
	FILE *fp;
	int i;

	for (i = 0; i < argc; ++i) {
		if (strcmp(argv[i], "--json") == 0) {
			json_mode = true;
		} else if (strcmp(argv[i], "--sdt") == 0 && i + 1 < argc) {
			if (parse_u32_str(argv[++i], &filter_sdt) != 0 ||
			    (filter_sdt != 9U && filter_sdt != 10U))
				return 2;
		} else if (strcmp(argv[i], "--file") == 0 && i + 1 < argc) {
			path = argv[++i];
			explicit_file = true;
		} else {
			return 2;
		}
	}

#ifdef __linux__
	if (!explicit_file) {
		int fd = open("/dev/nnp", O_RDWR);

		if (fd >= 0) {
			struct ctl_xlate_flow_op_uapi *req =
				(struct ctl_xlate_flow_op_uapi *)calloc(1U, sizeof(*req));
			struct ctl_xlate_pair_dump_rec_uapi *recs =
				(struct ctl_xlate_pair_dump_rec_uapi *)calloc(
					512U, sizeof(*recs));
			unsigned long cmd = (3UL << 30) |
				((unsigned long)sizeof(*req) << 16) |
				((unsigned long)'V' << 8) | 0x10UL;

			if (!req || !recs) {
				free(recs);
				free(req);
				close(fd);
				return 1;
			}
			req->version = 2U;
			req->op = 6U; /* NNP_XLATE_OP_DUMP_PAIRS */
			req->filter_sdt = (uint8_t)filter_sdt;
			req->max_records = 512U;
			req->records_ptr = (uint64_t)(uintptr_t)recs;
			if (ioctl(fd, cmd, req) == 0) {
				uint32_t k;

				if (json_mode) {
					printf("{\n  \"active_pairs\": %u,\n  \"returned\": %u,\n  \"filter_sdt\": %u,\n  \"pairs\": [\n",
					       req->active_pairs, req->out_count,
					       filter_sdt);
				} else {
					printf("xlate_dump: active_pairs=%u returned=%u filter_sdt=%u\n",
					       req->active_pairs, req->out_count,
					       filter_sdt);
				}
				for (k = 0U; k < req->out_count; ++k)
					ctl_print_xlate_pair_rec(
						stdout, &recs[k], json_mode,
						(k + 1U) == req->out_count);
				if (json_mode)
					printf("  ]\n}\n");
				free(recs);
				free(req);
				close(fd);
				return 0;
			}
			free(recs);
			free(req);
			close(fd);
		}
	}
#else
	if (explicit_file && json_mode) {
		struct ctl_xlate_pair_dump_rec_uapi *d =
			(struct ctl_xlate_pair_dump_rec_uapi *)calloc(1U, sizeof(*d));
		FILE *nul = fopen("/dev/null", "wb");

		if (d && nul) {
			d->pair_id = 1U;
			d->proto = 6U;
			d->p96_mode2 = 2U;
			ctl_print_xlate_pair_rec(nul, d, true, true);
			ctl_print_xlate_pair_rec(nul, d, false, true);
		}
		if (nul)
			fclose(nul);
		free(d);
	}
#endif

	fp = fopen(path, "rb");
	if (!fp) {
		fprintf(stderr, "error: cannot read '%s'\n", path);
		return 1;
	}
	line = (char *)malloc(256U);
	if (!line) {
		fclose(fp);
		return 1;
	}
	while (fgets(line, 256, fp) != NULL) {
		if (filter_sdt == 10U && strstr(line, "pair[") != NULL &&
		    strstr(line, "46=1") == NULL)
			continue;
		if (filter_sdt == 9U && strstr(line, "pair[") != NULL &&
		    strstr(line, "64=1") == NULL)
			continue;
		fputs(line, stdout);
	}
	free(line);
	fclose(fp);
	return 0;
}

static __attribute__((__noinline__)) int cmd_xlate_stats(int argc, char **argv)
{
	const char *dbg_p = NNP_DEFAULT_NNP_DBG_DIR "/xlate_flows";
	bool drain = false;
	int i;

	for (i = 0; i < argc; ++i) {
		if (strcmp(argv[i], "--drain") == 0) {
			drain = true;
		} else if (strcmp(argv[i], "--file") == 0 && i + 1 < argc) {
			dbg_p = argv[++i];
		} else {
			return 2;
		}
	}
#ifdef __linux__
	{
		int fd = open("/dev/nnp", O_RDWR);

		if (fd >= 0) {
			struct ctl_xlate_stats_uapi *st =
				(struct ctl_xlate_stats_uapi *)calloc(1U, sizeof(*st));
			unsigned long cmd = (3UL << 30) |
				((unsigned long)sizeof(*st) << 16) |
				((unsigned long)'V' << 8) | 0x11UL;

			if (!st) {
				close(fd);
				return 1;
			}
			st->drain_keepalive_bitmap = drain ? 1U : 0U;
			if (ioctl(fd, cmd, st) == 0) {
				printf("chip=0x%04x abi=2.%u xlate=%u mc=%u pairs=%u legs46=%u(%u/%u) legs64=%u(%u/%u) installs=%u deletes=%u rollback=%u sweeps=%u ka=%u evict=%u eopnotsupp=%u einval=%u bmap0=0x%08x\n",
				       st->chip_id, st->abi_minor,
				       st->active_profile_is_xlate, st->active_profile_is_mc,
				       st->active_pairs, st->active_46_legs,
				       st->sdt10_active, st->sdt10_quota,
				       st->active_64_legs, st->sdt9_active, st->sdt9_quota,
				       st->total_pair_installs, st->total_pair_deletes,
				       st->rollback_on_sdt9_fail, st->age_sweeps,
				       st->age_keepalives, st->aged_evictions,
				       st->rejected_eopnotsupp, st->rejected_einval,
				       st->keepalive_bitmap[0]);
				free(st);
				close(fd);
				return 0;
			}
			free(st);
			close(fd);
		}
	}
#else
	(void)drain;
#endif
	return cat_debugfs_leaf(dbg_p, "--file", 0, NULL);
}

static void print_usage(void)
{
	fprintf(stderr,
		"usage: nnp-ctl <subcommand> ...\n"
		"  inspect-fw <fw.bin> [--chip 0x9133|0x9132]\n"
		"  compare-fw <baseline.bin> <compressed.bin> [--json]\n"
		"  profile <baseline|compressed|nnp> [--debugfs-ctl <path>]\n"
		"  ab-compare [--file <path>]\n"
		"  load-fw <relpath> [--debugfs-ctl <path>]\n"
		"  load-probe-fw <relpath> [--debugfs-ctl <path>]\n"
		"  run-probes [--debugfs-ctl <path>]\n"
		"  feature <list|enable|disable> [name] [--ports 0x7e] [--debugfs-ctl <path>]\n"
		"  status [--status-file <path>]\n"
		"  tables [--file <path>]\n"
		"  hw-snapshot [--file <path>]\n"
		"  me-stats [--file <path>]\n"
		"  ft-stats [--file <path>]\n"
		"  fttr-fdb [--file <path>]\n"
		"  ft-ctl <enable|disable|auto> [--file <path>]\n"
		"  probe-diag [--file <path>]\n"
		"  plcr-compile <cir_kbps> <cbs_bytes> <pir_kbps> <pbs_bytes>\n"
		"  plcr-set <meter12> <cir_kbps> <cbs_bytes> <pir_kbps> <pbs_bytes> [--debugfs-ctl <p>]\n"
		"  port-cfg <hw_port> <vid12> <nat66> <policer_id> <mtu16> [--debugfs-ctl <p>]\n"
		"  pon-uapi <vid12> <gem16> <usch_qid9> [--debugfs-ctl <p>]\n"
		"  pon-omcc <gem16> <usch_qid9> [--debugfs-ctl <p>]\n"
		"  ddos-set / sqm-dscp / acl-v4-add / acl-v4-del / fdb-add / fdb-del /\n"
		"  pppoe-add / pppoe-del / vxlan-add / vxlan-del / wiretap-add / wiretap-del /\n"
		"  woe-add / woe-del / woe-nh-ba / fakeip-set / fttr-add / fttr-del /\n"
		"  fttr-roam / tun-dport-set / tun-dport-clear / wan-pipe / port-iso /\n"
		"  port-hairpin / fdb-add-lru / --selftest\n");
}

int main(int argc, char **argv)
{
	const char *sub;

	if (argc < 2) {
		print_usage();
		return 2;
	}
	sub = argv[1];
	if (strcmp(sub, "--selftest") == 0)
		return (argc == 2) ? cmd_selftest() : 2;
	if (strcmp(sub, "inspect-fw") == 0)
		return cmd_inspect_fw(argc - 2, argv + 2);
	if (strcmp(sub, "compare-fw") == 0)
		return cmd_compare_fw(argc - 2, argv + 2);
	if (strcmp(sub, "profile") == 0)
		return cmd_profile(argc - 2, argv + 2);
	if (strcmp(sub, "ab-compare") == 0)
		return cmd_ab_compare(argc - 2, argv + 2);
	if (strcmp(sub, "xlate-dump") == 0)
		return cmd_xlate_dump(argc - 2, argv + 2);
	if (strcmp(sub, "xlate-stats") == 0)
		return cmd_xlate_stats(argc - 2, argv + 2);
	if (strcmp(sub, "load-fw") == 0)
		return cmd_load_fw_common("load_fw", argc - 2, argv + 2);
	if (strcmp(sub, "load-probe-fw") == 0)
		return cmd_load_fw_common("load_probe_fw", argc - 2, argv + 2);
	if (strcmp(sub, "run-probes") == 0)
		return cmd_run_probes(argc - 2, argv + 2);
	if (strcmp(sub, "feature") == 0)
		return cmd_feature(argc - 2, argv + 2);
	if (strcmp(sub, "status") == 0)
		return cat_debugfs_leaf(NNP_DEFAULT_DBG_DIR "/status",
					"--status-file", argc - 2, argv + 2);
	if (strcmp(sub, "tables") == 0)
		return cat_debugfs_leaf(NNP_DEFAULT_DBG_DIR "/tables",
					"--tables-file", argc - 2, argv + 2);
	if (strcmp(sub, "hw-snapshot") == 0)
		return cat_debugfs_leaf(NNP_DEFAULT_DBG_DIR "/hw_snapshot",
					"--snapshot-file", argc - 2, argv + 2);
	if (strcmp(sub, "me-stats") == 0)
		return cat_debugfs_leaf(NNP_DEFAULT_DBG_DIR "/me_stats",
					"--me-file", argc - 2, argv + 2);
	if (strcmp(sub, "ft-stats") == 0)
		return cat_debugfs_leaf(NNP_DEFAULT_DBG_DIR "/ft_stats",
					"--ft-file", argc - 2, argv + 2);
	if (strcmp(sub, "fttr-fdb") == 0)
		return cat_debugfs_leaf(NNP_DEFAULT_DBG_DIR "/fttr_fdb",
					"--fttr-file", argc - 2, argv + 2);
	if (strcmp(sub, "probe-diag") == 0)
		return cat_debugfs_leaf(NNP_DEFAULT_DBG_DIR "/probe_hw_diag",
					"--diag-file", argc - 2, argv + 2);
	if (strcmp(sub, "ft-ctl") == 0)
		return cmd_ft_ctl(argc - 2, argv + 2);
	if (strcmp(sub, "plcr-compile") == 0)
		return cmd_plcr_compile(argc - 2, argv + 2);
	if (strcmp(sub, "plcr-set") == 0)
		return cmd_forward_ctl_args("plcr", 5, argc - 2, argv + 2);
	if (strcmp(sub, "port-cfg") == 0)
		return cmd_forward_ctl_args("port_cfg", 5, argc - 2, argv + 2);
	if (strcmp(sub, "pon-uapi") == 0)
		return cmd_forward_ctl_args("pon_uapi", 3, argc - 2, argv + 2);
	if (strcmp(sub, "pon-omcc") == 0)
		return cmd_forward_ctl_args("pon_omcc", 2, argc - 2, argv + 2);
	if (strcmp(sub, "ddos-set") == 0)
		return cmd_forward_ctl_args("ddos_set", 5, argc - 2, argv + 2);
	if (strcmp(sub, "sqm-dscp") == 0)
		return cmd_forward_ctl_args("sqm_dscp", 10, argc - 2, argv + 2);
	if (strcmp(sub, "acl-v4-add") == 0)
		return cmd_forward_ctl_args("acl_v4_add", 16, argc - 2, argv + 2);
	if (strcmp(sub, "acl-v4-del") == 0)
		return cmd_forward_ctl_args("acl_v4_del", 6, argc - 2, argv + 2);
	if (strcmp(sub, "fdb-add") == 0)
		return cmd_forward_ctl_args("fdb_add", 6, argc - 2, argv + 2);
	if (strcmp(sub, "fdb-del") == 0)
		return cmd_forward_ctl_args("fdb_del", 2, argc - 2, argv + 2);
	if (strcmp(sub, "pppoe-add") == 0)
		return cmd_forward_ctl_args("pppoe_add", 5, argc - 2, argv + 2);
	if (strcmp(sub, "pppoe-del") == 0)
		return cmd_forward_ctl_args("pppoe_del", 2, argc - 2, argv + 2);
	if (strcmp(sub, "vxlan-add") == 0)
		return cmd_forward_ctl_args("vxlan_add", 8, argc - 2, argv + 2);
	if (strcmp(sub, "vxlan-del") == 0)
		return cmd_forward_ctl_args("vxlan_del", 4, argc - 2, argv + 2);
	if (strcmp(sub, "wiretap-add") == 0)
		return cmd_forward_ctl_args("wiretap_add", 8, argc - 2, argv + 2);
	if (strcmp(sub, "wiretap-del") == 0)
		return cmd_forward_ctl_args("wiretap_del", 5, argc - 2, argv + 2);
	if (strcmp(sub, "woe-add") == 0)
		return cmd_forward_ctl_args("woe_add", 11, argc - 2, argv + 2);
	if (strcmp(sub, "woe-del") == 0)
		return cmd_forward_ctl_args("woe_del", 2, argc - 2, argv + 2);
	if (strcmp(sub, "woe-nh-ba") == 0)
		return cmd_forward_ctl_args("woe_nh_ba", 2, argc - 2, argv + 2);
	if (strcmp(sub, "fakeip-set") == 0)
		return cmd_forward_ctl_args("fakeip_set", 4, argc - 2, argv + 2);
	if (strcmp(sub, "fttr-add") == 0)
		return cmd_forward_ctl_args("fttr_add", 8, argc - 2, argv + 2);
	if (strcmp(sub, "fttr-del") == 0)
		return cmd_forward_ctl_args("fttr_del", 2, argc - 2, argv + 2);
	if (strcmp(sub, "fttr-roam") == 0)
		return cmd_forward_ctl_args("fttr_roam", 3, argc - 2, argv + 2);
	if (strcmp(sub, "tun-dport-set") == 0)
		return cmd_forward_ctl_args("tun_dport_set", 3, argc - 2, argv + 2);
	if (strcmp(sub, "tun-dport-clear") == 0)
		return cmd_forward_ctl_args("tun_dport_clear", 0, argc - 2, argv + 2);
	if (strcmp(sub, "wan-pipe") == 0)
		return cmd_forward_ctl_args("wan_pipe", 7, argc - 2, argv + 2);
	if (strcmp(sub, "port-iso") == 0)
		return cmd_forward_ctl_args("port_iso", 3, argc - 2, argv + 2);
	if (strcmp(sub, "port-hairpin") == 0)
		return cmd_forward_ctl_args("port_hairpin", 2, argc - 2, argv + 2);
	if (strcmp(sub, "fdb-add-lru") == 0)
		return cmd_forward_ctl_args("fdb_add_lru", 7, argc - 2, argv + 2);

	fprintf(stderr, "error: unknown subcommand '%s'\n", sub);
	return 2;
}

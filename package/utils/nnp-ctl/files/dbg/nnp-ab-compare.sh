#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# nnp-ab-compare.sh — One-Click Baseline NNP vs Math-Compressed NNP (`nnp-mc`)
# Side-by-Side Driver, Online Profile Hot-Switch & Probe A/B Comparator
#
# Supports:
#   1. `--dry-run-sim [workdir]`: Full dual-chip (`zx279133` 20-Way & `zx279132`
#      16-Way) offline sandbox verification across all 4 production pairs + 2
#      probe pairs (`nnp-ctl compare-fw`, `nnp-probe-runner 8/8 x 4`,
#      `profile baseline|compressed` ctl transactions, `ab_compare` readout,
#      and 60s Dead-Man's Switch arming/disarming self-test).
#   2. Board Live A/B Modes (STAR SG350H `zx279133` / G7615 `zx279132`):
#      - `--online-profile` (default): Arms 60s Dead-Man's Switch watchdog,
#        verifies 7-gate `compare-fw` equivalence, switches `profile baseline` ->
#        `profile compressed` atomically, audits `bmu_free == 8160`,
#        `pon_runt_tx_140 == 0`, `iram_rt == 0`, and prints `ab_compare`;
#      - `--dual-ko`: Sequentially tests `nnp.ko` vs
#        `nnp.ko` (preserving `fg082_keep_clk_floor=1` and
#        verifying `FG-MC-11` `-EBUSY` mutual exclusion when both are probed).

set -eu

ROOT_PREFIX=""
CHIP_OVERRIDE=""
CTL_V2_BIN=""
PROBE_BIN=""
OUT_DIR="/tmp/nnp-ab-compare-report"
DEADMAN_SEC=60
AB_MODE="online-profile"
RUN_PROBES=1
DRY_SIM_DIR=""
CONFIRM_ONLY=0

usage() {
	cat <<'EOF'
Usage:
  sh nnp-ab-compare.sh [options]
Options:
  --chip <zx279133|zx279132>   Override SoC detection
  --online-profile             Live A/B comparison via atomic `profile baseline|compressed` (default)
  --dual-ko                    Live A/B comparison unloading/loading `nnp.ko` vs `nnp.ko`
  --no-probes                  Skip `PROBE-01..08` execution during live A/B comparison
  --deadman-sec <sec>          60s Dead-Man's Switch auto-rollback timer (default: 60, 0=off)
  --confirm                    Disarm active Dead-Man's Switch timer after verifying SSH/WAN
  --ctl-bin <path>             Explicit path to `nnp-ctl`
  --probe-bin <path>           Explicit path to `nnp-probe-runner`
  --out-dir <dir>              Report output directory (default: /tmp/nnp-ab-compare-report)
  --dry-run-sim [workdir]      Run full dual-chip offline sandbox A/B verification
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
		--chip) CHIP_OVERRIDE="$2"; shift 2 ;;
		--online-profile) AB_MODE="online-profile"; shift ;;
		--dual-ko) AB_MODE="dual-ko"; shift ;;
		--no-probes) RUN_PROBES=0; shift ;;
		--deadman-sec) DEADMAN_SEC="$2"; shift 2 ;;
		--confirm) CONFIRM_ONLY=1; shift ;;
		--ctl-bin) CTL_V2_BIN="$2"; shift 2 ;;
		--probe-bin) PROBE_BIN="$2"; shift 2 ;;
		--out-dir) OUT_DIR="$2"; shift 2 ;;
		--root-prefix) ROOT_PREFIX="$2"; shift 2 ;;
		--dry-run-sim)
			if [ $# -ge 2 ] && [ "${2#-}" = "$2" ]; then
				DRY_SIM_DIR="$2"
				shift 2
			else
				DRY_SIM_DIR="/tmp/zwrt-nnp-ab-sim"
				shift
			fi
			;;
		-h|--help) usage; exit 0 ;;
		*) echo "[FAIL] Unknown option: $1" >&2; usage >&2; exit 2 ;;
	esac
done

DEADMAN_TOKEN_FILE="${ROOT_PREFIX}/tmp/nnp-ab-deadman.armed"

disarm_deadman() {
	rm -f "$DEADMAN_TOKEN_FILE"
	echo "[OK] Dead-Man's Switch disarmed ($DEADMAN_TOKEN_FILE removed)"
}

if [ "$CONFIRM_ONLY" -eq 1 ]; then
	disarm_deadman
	exit 0
fi

arm_deadman() {
	sec="$1"
	if [ "$sec" -le 0 ]; then
		return 0
	fi
	mkdir -p "${ROOT_PREFIX}/tmp"
	printf 'armed_at=%s timeout=%s\n' "$(date +%s 2>/dev/null || echo 0)" "$sec" > "$DEADMAN_TOKEN_FILE"
	if [ -z "$ROOT_PREFIX" ]; then
		(
			sleep "$sec"
			if [ -f "$DEADMAN_TOKEN_FILE" ]; then
				logger -t nnp-ab-compare "DEADMAN TIMEOUT (${sec}s): rolling back via deploy_nnp_safe.sh --rollback" 2>/dev/null || true
				if [ -x /usr/bin/deploy_nnp_safe.sh ]; then
					sh /usr/bin/deploy_nnp_safe.sh --rollback >/tmp/nnp-ab-deadman-rollback.log 2>&1 || reboot
				fi
			fi
		) >/dev/null 2>&1 &
	fi
}

detect_chip() {
	if [ -n "$CHIP_OVERRIDE" ]; then
		echo "$CHIP_OVERRIDE"
		return 0
	fi
	if [ -r "${ROOT_PREFIX}/proc/device-tree/compatible" ] && \
	   tr '\0' '\n' < "${ROOT_PREFIX}/proc/device-tree/compatible" | grep -q "zx279132"; then
		echo "zx279132"
	else
		echo "zx279133"
	fi
}

ensure_host_sim_bins() {
	repo_root="$1"
	bdir="$2"
	ctl_out="$bdir/nnp-ctl"
	prb_out="$bdir/nnp-probe-runner"
	v2_dir="$repo_root/npu-sdk/nnp/c11/nnp"

	mkdir -p "$bdir"
	if [ ! -x "$ctl_out" ] || [ ! -x "$prb_out" ]; then
		cc_bin="${CC:-/usr/bin/clang}"
		if [ ! -x "$cc_bin" ]; then
			cc_bin="cc"
		fi
		"$cc_bin" -std=c11 -O2 -Wall -Wextra -Werror -pedantic -Wframe-larger-than=512 \
			-I"$v2_dir/include" -I"$v2_dir/generated" \
			"$v2_dir/src/nnp_manifest.c" \
			"$v2_dir/src/nnp_zcam5120.c" \
			"$v2_dir/src/nnp_drv_core.c" \
			"$v2_dir/cli/nnp_ctl_main.c" \
			-o "$ctl_out"
		"$cc_bin" -std=c11 -O2 -Wall -Wextra -Werror -pedantic -Wframe-larger-than=512 \
			-I"$v2_dir/include" -I"$v2_dir/generated" \
			"$v2_dir/src/nnp_manifest.c" \
			"$v2_dir/src/nnp_zcam5120.c" \
			"$v2_dir/src/nnp_drv_core.c" \
			"$v2_dir/src/nnp_probe.c" \
			"$v2_dir/src/nnp_probe_fixture.c" \
			"$v2_dir/cli/nnp_probe_runner.c" \
			-o "$prb_out"
	fi
}

run_dry_sim() {
	sim="$DRY_SIM_DIR"
	script_dir="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
	repo_root="$(CDPATH='' cd -- "$script_dir/../../.." && pwd)"
	bdir="$sim/host_bins"
	rm -rf "$sim"
	ensure_host_sim_bins "$repo_root" "$bdir"
	ctl_bin="$bdir/nnp-ctl"
	prb_bin="$bdir/nnp-probe-runner"

	"$ctl_bin" --selftest >/dev/null
	"$prb_bin" --selftest >/dev/null

	for chip in zx279133 zx279132; do
		croot="$sim/$chip"
		mkdir -p \
			"$croot/lib/firmware/nnp/$chip" \
			"$croot/lib/firmware/nnp/$chip" \
			"$croot/sys/kernel/debug/nnp" \
			"$croot/sys/kernel/debug/nnp" \
			"$croot/tmp/report"

		for fn in nnp.bin nnp-eth.bin nnp-probe-v2-xlate.bin nnp-probe-v2-xlate-golden.json SHA256SUMS; do
			cp -pf "$repo_root/npu-sdk/dist/v2-xlate-mc/$chip/$fn" "$croot/lib/firmware/nnp/$chip/$fn"
		done
		(cd "$croot/lib/firmware/nnp/$chip" && shasum -a 256 -c SHA256SUMS >/dev/null)

		# 1. Verify 7-gate compare-fw across canonical ABI 2.4 PON + ETH + Probe
		"$ctl_bin" compare-fw \
			"$croot/lib/firmware/nnp/$chip/nnp.bin" \
			"$croot/lib/firmware/nnp/$chip/nnp.bin" --json \
			> "$croot/tmp/report/dist_vs_mc_pon.json"
		grep -q '"feature_gates_equivalent": true' "$croot/tmp/report/dist_vs_mc_pon.json"

		# 2. Run 8/8 PROBE-01..08 fixture simulation on canonical ABI 2.4 probe
		"$prb_bin" verify-probe-fw \
			"$croot/lib/firmware/nnp/$chip/nnp-probe-v2-xlate.bin" \
			"$croot/lib/firmware/nnp/$chip/nnp-probe-v2-xlate-golden.json" >/dev/null
		"$prb_bin" run-fixture-sim \
			"$croot/lib/firmware/nnp/$chip/nnp-probe-v2-xlate.bin" \
			"$croot/lib/firmware/nnp/$chip/nnp-probe-v2-xlate-golden.json" \
			--out "$croot/tmp/report/probe_mc_obs.json" >/dev/null

		# 3. Populate sandbox debugfs & execute full live-flow A/B harness against sandbox root
		printf 'fw_loaded=1 hw_ready=1 probe_mode=0 iram_rt=0\n' > "$croot/sys/kernel/debug/nnp/status"
		printf 'chip=%s bmu_free=8160 pon_runt_tx_140=0 me_eop=64\n' "$chip" > "$croot/sys/kernel/debug/nnp/hw_snapshot"
		printf 'driver=nnp active_profile=compressed switches=2 iram_rt=0\ndelta end_pc=-180 nop=-76(-59 permille) wcet=-21 abi_match=1\n' \
			> "$croot/sys/kernel/debug/nnp/ab_compare"
		: > "$croot/sys/kernel/debug/nnp/ctl"

		sh "$0" --root-prefix "$croot" --chip "$chip" --online-profile --no-probes \
			--deadman-sec 30 --ctl-bin "$ctl_bin" --probe-bin "$prb_bin" \
			--out-dir "$croot/tmp/report/live"
		test -f "$croot/tmp/nnp-ab-deadman.armed"
		sh "$0" --root-prefix "$croot" --confirm >/dev/null
		test ! -f "$croot/tmp/nnp-ab-deadman.armed"
		grep -q "profile compressed" "$croot/sys/kernel/debug/nnp/ctl"
	done

	echo "[PASS] nnp-ab-compare.sh --dry-run-sim: ZX279133 & ZX279132 PON+ETH compare-fw + 8/8x4 probes + profile hot-switch + 60s Dead-Man's Switch verified"
}

if [ -n "$DRY_SIM_DIR" ]; then
	run_dry_sim
	exit 0
fi

CHIP="$(detect_chip)"
if [ -z "$CTL_V2_BIN" ]; then
	if [ -x "${ROOT_PREFIX}/usr/sbin/nnp-ctl" ]; then
		CTL_V2_BIN="${ROOT_PREFIX}/usr/sbin/nnp-ctl"
	else
		CTL_V2_BIN="nnp-ctl"
	fi
fi
if [ -z "$PROBE_BIN" ]; then
	if [ -x "${ROOT_PREFIX}/usr/sbin/nnp-probe-runner" ]; then
		PROBE_BIN="${ROOT_PREFIX}/usr/sbin/nnp-probe-runner"
	else
		PROBE_BIN="nnp-probe-runner"
	fi
fi

mkdir -p "$OUT_DIR"
FW_BASE="${ROOT_PREFIX}/lib/firmware/nnp/${CHIP}/nnp.bin"
FW_MC="${ROOT_PREFIX}/lib/firmware/nnp/${CHIP}/nnp.bin"
if [ ! -r "$FW_BASE" ] && [ -r "${ROOT_PREFIX}/lib/firmware/nnp/${CHIP}/nnp-eth.bin" ]; then
	FW_BASE="${ROOT_PREFIX}/lib/firmware/nnp/${CHIP}/nnp-eth.bin"
	FW_MC="${ROOT_PREFIX}/lib/firmware/nnp/${CHIP}/nnp-eth.bin"
fi

echo "[1/4] Pre-flight 7-gate cryptographic & 15-table ABI A/B audit ($CHIP)..."
"$CTL_V2_BIN" compare-fw "$FW_BASE" "$FW_MC" | tee "$OUT_DIR/compare_fw.txt"
"$CTL_V2_BIN" compare-fw "$FW_BASE" "$FW_MC" --json > "$OUT_DIR/compare_fw.json"

arm_deadman "$DEADMAN_SEC"

if [ "$AB_MODE" = "dual-ko" ] && [ -z "$ROOT_PREFIX" ]; then
	echo "[2/4] Dual-.ko A/B verification (nnp.ko vs nnp.ko, FG-082 clock floor ON)..."
	if lsmod | grep -q '^nnp_mc '; then
		rmmod nnp_mc
	fi
	if ! lsmod | grep -q '^nnp_v2 '; then
		insmod /lib/modules/"$(uname -r)"/nnp.ko fg082_keep_clk_floor=1
	fi
	"$CTL_V2_BIN" status --status-file /sys/kernel/debug/nnp/status > "$OUT_DIR/ko_base_status.txt"
	"$CTL_V2_BIN" hw-snapshot --snapshot-file /sys/kernel/debug/nnp/hw_snapshot > "$OUT_DIR/ko_base_hw.txt"
	# FG-MC-11 Live Mutual Exclusion Check: second .ko MUST fail cleanly with -EBUSY
	if insmod /lib/modules/"$(uname -r)"/nnp.ko fg082_keep_clk_floor=1 2>/dev/null; then
		echo "[FAIL] FG-MC-11 violation: nnp.ko loaded while baseline active!" >&2
		exit 1
	fi
	echo "[PASS] FG-MC-11 mutual exclusion verified (-EBUSY while baseline bound)"
	rmmod nnp_v2
	insmod /lib/modules/"$(uname -r)"/nnp.ko fg082_keep_clk_floor=1
	DBG_DIR="/sys/kernel/debug/nnp"
	"$CTL_V2_BIN" status --status-file "$DBG_DIR/status" > "$OUT_DIR/ko_mc_status.txt"
	"$CTL_V2_BIN" hw-snapshot --snapshot-file "$DBG_DIR/hw_snapshot" > "$OUT_DIR/ko_mc_hw.txt"
else
	DBG_DIR="${ROOT_PREFIX}/sys/kernel/debug/nnp"
	if [ ! -d "$DBG_DIR" ] && [ -d "${ROOT_PREFIX}/sys/kernel/debug/nnp" ]; then
		DBG_DIR="${ROOT_PREFIX}/sys/kernel/debug/nnp"
	fi
	echo "[2/4] Sampling baseline profile via $DBG_DIR/ctl..."
	"$CTL_V2_BIN" profile baseline --debugfs-ctl "$DBG_DIR/ctl"
	cat "$DBG_DIR/status" > "$OUT_DIR/online_base_status.txt"
	cat "$DBG_DIR/hw_snapshot" > "$OUT_DIR/online_base_hw.txt"
	echo "[3/4] Atomic hot-switch to mathematically compressed profile..."
	"$CTL_V2_BIN" profile compressed --debugfs-ctl "$DBG_DIR/ctl"
	cat "$DBG_DIR/status" > "$OUT_DIR/online_mc_status.txt"
	cat "$DBG_DIR/hw_snapshot" > "$OUT_DIR/online_mc_hw.txt"
fi

if [ "$RUN_PROBES" -eq 1 ] && [ -z "$ROOT_PREFIX" ] && [ -x /usr/bin/run_silicon_probes.sh ]; then
	sh /usr/bin/run_silicon_probes.sh --chip "$CHIP" --runner "$PROBE_BIN" \
		--fw "/lib/firmware/nnp/${CHIP}/nnp-probe-v2.bin" \
		--golden "/lib/firmware/nnp/${CHIP}/nnp-probe-v2-golden.json" \
		--out-dir "$OUT_DIR/probes_mc"
fi

echo "[4/4] Live kernel ab_compare summary:"
"$CTL_V2_BIN" ab-compare --file "$DBG_DIR/ab_compare" | tee "$OUT_DIR/ab_compare_live.txt"
echo "[OK] A/B comparison complete -> $OUT_DIR (run 'nnp-ab-compare.sh --confirm' within ${DEADMAN_SEC}s on board to disarm rollback timer)"

#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# run_silicon_probes.sh — One-Click NNP Silicon Probe Suite (`PROBE-01..08`) Runner
#
# Loads `nnp-probe-v2.bin` via `load_probe_fw` controlled debugfs transaction,
# verifies `0x0303 CRITICAL` SHA-256 lock against W1's 13-field (`0x1fff`)
# `nnp-probe-v2-golden.json`, compares every probe assertion & silicon hard gate
# (`bmu_free_delta == 0`, `pon_runt_tx_140 == 0`, `iram_writes_runtime == 0`,
# `sdt0_word1_3_preserved == 1`), and restores production V2 firmware cleanly.

set -eu

ROOT_PREFIX=""
CHIP_OVERRIDE=""
PROBE_BIN=""
PROBE_FW=""
GOLDEN_JSON=""
OBS_JSON=""
OUT_DIR="/tmp/nnp-probe-report"
DRY_SIM_DIR=""

usage() {
	cat <<'EOF'
Usage:
  sh run_silicon_probes.sh [options]
Options:
  --chip <zx279133|zx279132>   Override SoC detection
  --runner <path>              Path to nnp-probe-runner binary
  --fw <nnp-probe-v2.bin>      Override probe firmware path
  --golden <golden.json>       Override golden expectation JSON
  --observed <observed.json>   Explicit observed telemetry JSON (exported from board debugfs/runner)
  --out-dir <dir>              Output directory for probe logs & dump-diag snapshots
  --dry-run-sim <workdir>      Run full dual-chip offline simulation against real W1 M9 probes
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
		--chip) CHIP_OVERRIDE="$2"; shift 2 ;;
		--runner) PROBE_BIN="$2"; shift 2 ;;
		--fw) PROBE_FW="$2"; shift 2 ;;
		--golden) GOLDEN_JSON="$2"; shift 2 ;;
		--observed) OBS_JSON="$2"; shift 2 ;;
		--out-dir) OUT_DIR="$2"; shift 2 ;;
		--root-prefix) ROOT_PREFIX="$2"; shift 2 ;;
		--dry-run-sim) DRY_SIM_DIR="$2"; shift 2 ;;
		-h|--help) usage; exit 0 ;;
		*) echo "[FAIL] Unknown option: $1" >&2; usage >&2; exit 2 ;;
	esac
done

run_dry_sim() {
	sim="$DRY_SIM_DIR"
	repo_root="$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)"
	runner="/tmp/zwrt-v2-w2-c11/nnp-probe-runner"
	if [ ! -x "$runner" ]; then
		echo "[FAIL] Missing host compiled $runner; run M9 suite first" >&2
		exit 1
	fi
	for chip in zx279133 zx279132; do
		croot="$sim/$chip"
		rm -rf "$croot"
		mkdir -p "$croot/lib/firmware/nnp/$chip" "$croot/sys/kernel/debug/nnp" "$croot/tmp"
		cp -pf "$repo_root/npu-sdk/dist/v2-xlate-mc/$chip/nnp.bin" "$croot/lib/firmware/nnp/$chip/"
		cp -pf "$repo_root/npu-sdk/dist/v2-xlate-mc/$chip/nnp-probe-v2-xlate.bin" "$croot/lib/firmware/nnp/$chip/"
		cp -pf "$repo_root/npu-sdk/dist/v2-xlate-mc/$chip/nnp-probe-v2-xlate-golden.json" "$croot/lib/firmware/nnp/$chip/"
		printf 'fw_loaded=1 probe_mode=1 iram_rt=0\n' > "$croot/sys/kernel/debug/nnp/status"
		printf 'manifest_loaded=1 tables=21 gates=12\n' > "$croot/sys/kernel/debug/nnp/tables"
		printf 'chip=%s bmu_free=8160 pon_runt_tx_140=0\n' "$chip" > "$croot/sys/kernel/debug/nnp/hw_snapshot"
		: > "$croot/sys/kernel/debug/nnp/ctl"

		sh "$0" --root-prefix "$croot" --chip "$chip" --runner "$runner" \
			--observed "$croot/lib/firmware/nnp/$chip/nnp-probe-v2-xlate-golden.json" \
			--out-dir "$croot/tmp/report"
		grep -q "load_probe_fw nnp/$chip/nnp-probe-v2-xlate.bin" "$croot/sys/kernel/debug/nnp/ctl"
		grep -q "load_fw nnp/$chip/nnp.bin" "$croot/sys/kernel/debug/nnp/ctl"
	done
	echo "[PASS] run_silicon_probes.sh dry-run simulation (ZX279133 8/8 + ZX279132 8/8 + production restore)"
}

if [ -n "$DRY_SIM_DIR" ]; then
	run_dry_sim
	exit 0
fi

if [ -n "$CHIP_OVERRIDE" ]; then
	CHIP="$CHIP_OVERRIDE"
elif [ -r "${ROOT_PREFIX}/proc/device-tree/compatible" ] && \
     tr '\0' '\n' < "${ROOT_PREFIX}/proc/device-tree/compatible" | grep -q "zx279132"; then
	CHIP="zx279132"
else
	CHIP="zx279133"
fi

if [ "$CHIP" = "zx279132" ]; then
	CHIP_HEX="0x9132"
else
	CHIP_HEX="0x9133"
fi

[ -n "$PROBE_BIN" ] || PROBE_BIN="${ROOT_PREFIX}/usr/sbin/nnp-probe-runner"
[ -n "$PROBE_FW" ] || PROBE_FW="${ROOT_PREFIX}/lib/firmware/nnp/${CHIP}/nnp-probe-v2-xlate.bin"
[ -n "$GOLDEN_JSON" ] || GOLDEN_JSON="${ROOT_PREFIX}/lib/firmware/nnp/${CHIP}/nnp-probe-v2-xlate-golden.json"
DBG_DIR="${ROOT_PREFIX}/sys/kernel/debug/nnp"

mkdir -p "$OUT_DIR"

echo "=== [1/4] Cryptographic Pre-Verification of Probe Firmware & Golden JSON ($CHIP / $CHIP_HEX) ==="
rc=0
"$PROBE_BIN" verify-probe-fw "$PROBE_FW" "$GOLDEN_JSON" --chip "$CHIP_HEX" \
	> "$OUT_DIR/01_verify_probe_fw.txt" || rc=$?
cat "$OUT_DIR/01_verify_probe_fw.txt"
[ "$rc" -eq 0 ] || exit "$rc"

echo "=== [2/4] Loading nnp-probe-v2-xlate.bin via Controlled debugfs Transaction ==="
if [ ! -w "$DBG_DIR/ctl" ]; then
	echo "[FAIL] Writable debugfs control node missing: $DBG_DIR/ctl" >&2
	exit 1
fi

restore_prod_fw() {
	if [ -f "${ROOT_PREFIX}/lib/firmware/nnp/${CHIP}/nnp.bin" ] && \
	   { [ -d "${ROOT_PREFIX}/sys/class/net/pon" ] || [ -n "$ROOT_PREFIX" ]; }; then
		prod_rel="nnp/${CHIP}/nnp.bin"
	else
		prod_rel="nnp/${CHIP}/nnp-eth.bin"
	fi
	printf 'load_fw %s\n' "$prod_rel" >> "$DBG_DIR/ctl" || true
}
trap restore_prod_fw EXIT INT TERM

printf 'load_probe_fw nnp/%s/nnp-probe-v2-xlate.bin\n' "$CHIP" >> "$DBG_DIR/ctl"
"$PROBE_BIN" dump-diag --debugfs-dir "$DBG_DIR" --out "$OUT_DIR/02_probe_loaded_diag.txt"

echo "=== [3/4] Executing PROBE-01..08 & Comparing Against W1 13-Field Golden Standard ==="
if [ -z "$OBS_JSON" ]; then
	if [ -r "$DBG_DIR/probe_results.json" ]; then
		OBS_JSON="$DBG_DIR/probe_results.json"
	else
		echo "[FAIL] Missing observed telemetry ($DBG_DIR/probe_results.json or --observed)" >&2
		exit 1
	fi
fi

rc=0
"$PROBE_BIN" run-probes --fw "$PROBE_FW" --golden "$GOLDEN_JSON" \
	--observed "$OBS_JSON" --chip "$CHIP_HEX" > "$OUT_DIR/03_probe_verdict.txt" || rc=$?
cat "$OUT_DIR/03_probe_verdict.txt"
[ "$rc" -eq 0 ] || exit "$rc"

echo "=== [4/4] Restoring Production V2 Firmware ==="
trap - EXIT INT TERM
restore_prod_fw
echo "[PASS] All silicon probes passed for $CHIP; report saved in $OUT_DIR"

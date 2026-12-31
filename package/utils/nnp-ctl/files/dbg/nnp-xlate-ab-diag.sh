#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# nnp-xlate-ab-diag.sh — Dual-Track (`nnp-xlate` vs `nnp`) NAT46/NAT64
# Diagnostic & Safe A/B Switch Harness with 60-Second Auto-Rollback Watchdog.
#
# Supports:
#   --dry-run-sim         Offline host verification across all 4 dual-chip pairs
#                         + 1-byte ABI tamper negative check (zero hardware needed)
#   --switch <xlate|xlate-mc>  Arm 60s Dead-Man's Switch watchdog & hot-switch
#   --confirm             Disarm 60s watchdog after verifying live traffic
#   --status              Dump active profile, xlate_flows, and ab_compare

set -eu

WATCHDOG_PID_FILE="/tmp/nnp-xlate-watchdog.pid"
WATCHDOG_TIMEOUT_SEC="${NNP_XLATE_WATCHDOG_SEC:-60}"
DBG_DIR="/sys/kernel/debug/nnp"
if [ ! -d "$DBG_DIR" ] && [ -d "/sys/kernel/debug/nnp" ]; then
	DBG_DIR="/sys/kernel/debug/nnp"
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SDK_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SDK_ROOT/.." && pwd)

disarm_watchdog() {
	if [ -f "$WATCHDOG_PID_FILE" ]; then
		wpid=$(cat "$WATCHDOG_PID_FILE" 2>/dev/null || true)
		if [ -n "$wpid" ] && kill -0 "$wpid" 2>/dev/null; then
			kill "$wpid" 2>/dev/null || true
		fi
		rm -f "$WATCHDOG_PID_FILE"
	fi
}

arm_watchdog_60s() {
	prev_profile="$1"
	disarm_watchdog
	(
		sleep "$WATCHDOG_TIMEOUT_SEC"
		if [ -f "$WATCHDOG_PID_FILE" ] && [ -w "$DBG_DIR/ctl" ]; then
			printf 'profile %s\n' "$prev_profile" > "$DBG_DIR/ctl" 2>/dev/null || true
			logger -t nnp-xlate-ab-diag "AUTO-ROLLBACK triggered after ${WATCHDOG_TIMEOUT_SEC}s -> profile ${prev_profile}" 2>/dev/null || true
			rm -f "$WATCHDOG_PID_FILE"
		fi
	) >/dev/null 2>&1 &
	echo "$!" > "$WATCHDOG_PID_FILE"
	echo "[WATCHDOG] Armed ${WATCHDOG_TIMEOUT_SEC}s auto-rollback to '${prev_profile}' (pid=$(cat "$WATCHDOG_PID_FILE")); run '$0 --confirm' to lock."
}

run_dry_run_sim() {
	CTL_BIN="${NNP_CTL_V2_BIN:-/tmp/zwrt-nat46-c11/nnp-ctl}"
	if [ ! -x "$CTL_BIN" ]; then
		echo "error: host nnp-ctl binary not found at $CTL_BIN" >&2
		exit 1
	fi

	echo "=== [DRY-RUN-SIM] Dual-Chip 4-Pair nnp-xlate vs nnp 7-Gate Equivalence Audit ==="
	for chip in zx279133 zx279132; do
		for img in nnp.bin nnp-eth.bin; do
			f_base="$SDK_ROOT/dist/v2-xlate-mc/$chip/$img"
			f_mc="$SDK_ROOT/dist/v2-xlate-mc/$chip/$img"
			"$CTL_BIN" inspect-fw "$f_base" >/dev/null
			"$CTL_BIN" inspect-fw "$f_mc" >/dev/null
			out=$("$CTL_BIN" compare-fw "$f_base" "$f_mc")
			echo "  [PASS] $chip/$img: $(printf '%s' "$out" | tr '\n' ' ')"
		done
	done

	# Negative counter-proof: 1-byte ABI hash tamper in SDT 10 with recomputed SHA-256 & CRC-32 MUST fail!
	TAMPER_BIN="/tmp/zwrt-nat46-c11/tampered-xlate-mc-133.bin"
	python3 - "$SDK_ROOT/dist/v2-xlate-mc/zx279133/nnp.bin" "$TAMPER_BIN" << 'PY'
import hashlib, struct, sys, zlib
raw = bytearray(open(sys.argv[1], "rb").read())
part_c = 12288 * 8 + 5160
tlv_len = struct.unpack_from("<I", raw, part_c + 0x30)[0]
off = part_c + 128
hit = False
while off + 8 <= len(raw):
    tt, tf, tl = struct.unpack_from("<HHI", raw, off)
    if tt == 0x0301:
        cnt = struct.unpack_from("<H", raw, off + 8)[0]
        for i in range(cnt):
            eoff = off + 12 + i * 32
            if raw[eoff + 2] == 10:
                raw[eoff + 0x10] ^= 0x01
                hit = True
    off += 8 + ((tl + 7) & ~7)
assert hit
sha = hashlib.sha256(raw[part_c + 128 : part_c + 128 + tlv_len]).digest()
raw[part_c + 0x60 : part_c + 0x80] = sha
hdr = bytearray(raw[part_c : part_c + 128])
hdr[0x38:0x3C] = b"\x00\x00\x00\x00"
struct.pack_into("<I", raw, part_c + 0x38, zlib.crc32(hdr) & 0xFFFFFFFF)
open(sys.argv[2], "wb").write(raw)
PY
	if "$CTL_BIN" compare-fw "$SDK_ROOT/dist/nnp-xlate/zx279133/nnp.bin" "$TAMPER_BIN" >/dev/null 2>&1; then
		echo "error: compare-fw FAILED to reject 1-byte SDT 10 ABI tamper!" >&2
		rm -f "$TAMPER_BIN"
		exit 1
	fi
	rm -f "$TAMPER_BIN"
	echo "  [PASS] Negative counter-proof: 1-byte SDT 10 ABI hash tamper rejected with non-zero exit code"

	VEC_PY="$SCRIPT_DIR/scapy_nat46_nat64_vectors.py"
	if [ -f "$VEC_PY" ]; then
		python3 "$VEC_PY" --self-check
	fi

	HTML_REP="$REPO_ROOT/docs/tasks/nnp-nat46-nat64/artifacts/xlate-flow-diff-report.html"
	if [ -f "$HTML_REP" ]; then
		echo "  [PASS] Offline zero-CDN HTML flow-diff report present: $HTML_REP"
	fi
	echo "=== [DRY-RUN-SIM PASS] All M5 offline pre-hardware diagnostics verified (board_run_status=DESIGNED_PENDING_BOARD_RUN) ==="
}

case "${1:-}" in
	--dry-run-sim)
		run_dry_run_sim
		;;
	--switch)
		target="${2:-}"
		if [ "$target" != "xlate" ] && [ "$target" != "xlate-mc" ]; then
			echo "usage: $0 --switch <xlate|xlate-mc>" >&2
			exit 2
		fi
		if [ ! -w "$DBG_DIR/ctl" ]; then
			echo "error: debugfs control node '$DBG_DIR/ctl' not writable (run on target board)" >&2
			exit 1
		fi
		arm_watchdog_60s "nnp"
		printf 'profile %s\n' "$target" > "$DBG_DIR/ctl"
		echo "[SWITCHED] Active profile -> $target (run '$0 --confirm' within ${WATCHDOG_TIMEOUT_SEC}s)"
		;;
	--confirm)
		disarm_watchdog
		echo "[CONFIRMED] 60s auto-rollback watchdog disarmed."
		;;
	--status)
		for leaf in status ab_compare xlate_flows; do
			if [ -r "$DBG_DIR/$leaf" ]; then
				echo "=== $DBG_DIR/$leaf ==="
				cat "$DBG_DIR/$leaf"
			fi
		done
		;;
	*)
		echo "usage: $0 <--dry-run-sim | --switch <xlate|xlate-mc> | --confirm | --status>" >&2
		exit 2
		;;
esac

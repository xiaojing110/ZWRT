#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Native NPU Programmable Microcode Offload (`nnp-selftest.sh` v3.2.0 ABI 2.4)
# Preserves 60s Dead-Man's Switch, dynamic 19000000.ethernet handover,
# and dual-chip unified ABI 2.4 firmware integrity check (nnp.bin + nnp-eth.bin).
set -eu

CTL_BIN="${NNP_CTL_BIN:-nnp-ctl}"
WATCHDOG_SEC="${NNP_WATCHDOG_SEC:-60}"
DBG="${NNP_DBG_DIR:-/sys/kernel/debug/nnp}"
FW_ROOT="${NNP_FW_ROOT:-/lib/firmware/nnp}"
ALIVE_FLAG="${NNP_ALIVE_FLAG:-/tmp/nnp_alive_confirmed}"
WD_PID_FILE="${NNP_WD_PID_FILE:-/tmp/nnp_watchdog.pid}"

FW_BINS="nnp.bin nnp-eth.bin"

resolve_nppt_pdev() {
	for d in /sys/bus/platform/devices/*; do
		[ -f "$d/of_node/compatible" ] || continue
		if tr '\0' '\n' <"$d/of_node/compatible" | grep -qE '^zte,zx27913[23]-nppt$'; then
			basename "$d"
			return 0
		fi
	done
	return 1
}

rollback_legacy_now() {
	rmmod nnp 2>/dev/null || true
	NPPT_PDEV="$(resolve_nppt_pdev || true)"
	if [ -n "$NPPT_PDEV" ] && [ -d "/sys/bus/platform/drivers/zx279133-eth" ] && \
	   [ ! -e "/sys/bus/platform/devices/$NPPT_PDEV/driver" ]; then
		printf '%s' "$NPPT_PDEV" >/sys/bus/platform/drivers/zx279133-eth/bind 2>/dev/null || true
	fi
	for iface in lan1 lan2 lan3 lan4; do
		if [ -d "/sys/class/net/$iface" ] && [ -d "/sys/class/net/br-lan" ]; then
			ip link set "$iface" master br-lan 2>/dev/null || true
			ip link set "$iface" up 2>/dev/null || true
		fi
	done
	ip link set br-lan up 2>/dev/null || true
}

verify_chip_fw() {
	chip="$1"
	case "$chip" in
	zx279133) chip_hex="0x9133" ;;
	zx279132) chip_hex="0x9132" ;;
	*)
		echo "[ERR] unsupported chip '$chip' (expected zx279133 or zx279132)" >&2
		return 2
		;;
	esac
	cdir="$FW_ROOT/$chip"
	[ -d "$cdir" ] || { echo "[ERR] missing firmware directory: $cdir" >&2; return 1; }
	[ -f "$cdir/SHA256SUMS" ] || { echo "[ERR] missing $cdir/SHA256SUMS" >&2; return 1; }

	if command -v sha256sum >/dev/null 2>&1; then
		(cd "$cdir" && sha256sum -c SHA256SUMS >/dev/null)
	elif command -v shasum >/dev/null 2>&1; then
		(cd "$cdir" && shasum -a 256 -c SHA256SUMS >/dev/null)
	fi

	for b in $FW_BINS; do
		[ -f "$cdir/$b" ] || { echo "[ERR] missing firmware image: $cdir/$b" >&2; return 1; }
		"$CTL_BIN" inspect-fw "$cdir/$b" --chip "$chip_hex" >/dev/null
	done
	echo "[OK] $chip: nnp.bin + nnp-eth.bin + SHA256SUMS verified."
}

arm_watchdog() {
	rm -f "$ALIVE_FLAG"
	(
		sleep "$WATCHDOG_SEC"
		if [ ! -f "$ALIVE_FLAG" ]; then
			logger -t nnp-watchdog "Dead-Man's Switch expired (${WATCHDOG_SEC}s), rolling back to legacy zx279133-eth" 2>/dev/null || true
			rollback_legacy_now
		fi
	) >/dev/null 2>&1 &
	printf '%s\n' "$!" >"$WD_PID_FILE"
	echo "[OK] Armed ${WATCHDOG_SEC}s Dead-Man's Switch (pid=$(cat "$WD_PID_FILE"))."
}

confirm_alive() {
	: >"$ALIVE_FLAG"
	if [ -f "$WD_PID_FILE" ]; then
		kill "$(cat "$WD_PID_FILE")" 2>/dev/null || true
		rm -f "$WD_PID_FILE"
	fi
	echo "[OK] Confirmed alive; Dead-Man's Switch disarmed."
}

case "${1:-}" in
--rollback-now)
	rollback_legacy_now
	exit 0
	;;
--dry-run)
	"$CTL_BIN" --selftest
	exit 0
	;;
--verify-fw)
	target_chip="${2:-all}"
	if [ "$target_chip" = "all" ]; then
		if [ -f "$FW_ROOT/SHA256SUMS" ]; then
			if command -v sha256sum >/dev/null 2>&1; then
				(cd "$FW_ROOT" && sha256sum -c SHA256SUMS >/dev/null)
			elif command -v shasum >/dev/null 2>&1; then
				(cd "$FW_ROOT" && shasum -a 256 -c SHA256SUMS >/dev/null)
			fi
		fi
		verify_chip_fw zx279133
		verify_chip_fw zx279132
	else
		verify_chip_fw "$target_chip"
	fi
	exit 0
	;;
--arm-watchdog)
	arm_watchdog
	exit 0
	;;
--confirm-alive)
	confirm_alive
	exit 0
	;;
*)
	echo "Usage: $0 {--dry-run|--verify-fw [zx279133|zx279132|all]|--arm-watchdog|--confirm-alive|--rollback-now}"
	exit 2
	;;
esac

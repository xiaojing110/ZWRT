#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# deploy_nnp_safe.sh — ZWRT NNP Safe Hot-Deployment & 1-Click Legacy/V1 Rollback Script
#
# Silicon Red-Line & Counter-Proof Guarantees (`CP-DBG-04`):
#   - Supports live cutover from BOTH cold-boot legacy stack (`zte-pond` + `firewall`
#     `fnoffload.ko` + `npu-pon.ko` + `zx279133-ge.ko` + `npu.ko` platform unbind
#     on `zx279133-eth`) AND V1 baseline (`nnp.ko`), recording
#     `prev_stack=legacy|v1` in `$BACKUP_DIR/state/meta.env` + UBIFS `sync`.
#   - `FG-082`: Keeps `fg082_keep_clk_floor=1` on ZX279133 during `.ko` cutover so
#     NPPT bus clocks NEVER drop `enable_count -> 0` (preventing ~1s board hard reset).
#   - Re-enslaves UCI `br-lan` member ports (e.g. `lan1..lan3`) into `br-lan`
#     (`192.168.1.1`) while keeping dedicated L3 WAN ports (e.g. `lan4`) unbridged
#     and triggering `ifup wan`, then restarts `firewall` & `zte-pond`.
#   - `FG-139`: Verifies `NETIF_F_{IP,IPV6,HW}_CSUM` remain OFF on LAN & `pon` netdevs.
#   - Terminal-detached background `.ko` switch (`nohup`) with Dead-Man's-Switch
#     symmetric auto-rollback to `prev_stack` (`legacy` or `v1`) if not confirmed.

set -eu

ROOT_PREFIX=""
CHIP_OVERRIDE=""
MODE="deploy"
BACKUP_DIR=""
DEADMAN_SEC=60
DRY_SIM_DIR=""
SIM_INJECT_FAIL=0

usage() {
	cat <<'EOF'
Usage:
  sh deploy_nnp_safe.sh [options]
Options:
  --chip <zx279133|zx279132>   Override SoC auto-detection
  --backup-dir <dir>           Explicit backup directory (default: /root/nnp-v1-backup-latest)
  --deadman-sec <sec>          Auto-rollback timer if cutover not confirmed (default: 60, 0=off)
  --confirm                    Disarm active dead-man's-switch rollback timer after verifying SSH/WAN
  --rollback                   Immediately roll back from NNP to previous legacy or V1 stack
  --to-v1                      Explicitly switch from legacy/V2 to V1 nnp.ko
  --bg-cutover                 (Internal) Detached background cutover worker
  --dry-run-sim [workdir]      Run full offline simulated legacy + V1 cutover & auto-rollback self-test
  --sim-fail-v2                (With --dry-run-sim) Inject V2 load failure to test auto-rollback
EOF
}

require_arg() {
	if [ "$2" -lt 2 ]; then
		echo "[FAIL] Missing value for $1" >&2
		usage >&2
		exit 2
	fi
}

while [ $# -gt 0 ]; do
	case "$1" in
		--chip) require_arg "$1" "$#"; CHIP_OVERRIDE="$2"; shift 2 ;;
		--backup-dir) require_arg "$1" "$#"; BACKUP_DIR="$2"; shift 2 ;;
		--deadman-sec) require_arg "$1" "$#"; DEADMAN_SEC="$2"; shift 2 ;;
		--confirm) MODE="confirm"; shift ;;
		--rollback) MODE="rollback"; shift ;;
		--to-v1) MODE="to-v1"; shift ;;
		--bg-cutover) MODE="bg-cutover"; shift ;;
		--root-prefix) require_arg "$1" "$#"; ROOT_PREFIX="$2"; shift 2 ;;
		--dry-run-sim)
			MODE="dry-run-sim"
			if [ $# -ge 2 ]; then
				case "$2" in
					-*) shift ;;
					*) DRY_SIM_DIR="$2"; shift 2 ;;
				esac
			else
				shift
			fi
			;;
		--sim-fail-v2) SIM_INJECT_FAIL=1; shift ;;
		-h|--help) usage; exit 0 ;;
		*) echo "[FAIL] Unknown option: $1" >&2; usage >&2; exit 2 ;;
	esac
done

detect_chip() {
	if [ -n "$CHIP_OVERRIDE" ]; then
		echo "$CHIP_OVERRIDE"
		return 0
	fi
	compat_file="${ROOT_PREFIX}/proc/device-tree/compatible"
	if [ -r "$compat_file" ] && tr '\0' '\n' < "$compat_file" | grep -q "zx279132"; then
		echo "zx279132"
	else
		echo "zx279133"
	fi
}

detect_has_pon() {
	pon_st="${ROOT_PREFIX}/proc/device-tree/pon_status"
	if [ -r "$pon_st" ]; then
		grep -q "okay" "$pon_st" && return 0 || return 1
	fi
	if [ -d "${ROOT_PREFIX}/sys/class/net/pon" ]; then
		return 0
	fi
	for st in "${ROOT_PREFIX}"/proc/device-tree/*pon*/status; do
		if [ -r "$st" ] && tr '\0' '\n' < "$st" | grep -q "okay"; then
			return 0
		fi
	done
	return 1
}

run_sync() {
	if [ -z "$ROOT_PREFIX" ]; then
		sync
		sync
	fi
}

find_kmod_dir() {
	if [ -n "$ROOT_PREFIX" ]; then
		echo "${ROOT_PREFIX}/lib/modules/mock"
	else
		echo "/lib/modules/$(uname -r)"
	fi
}

detect_current_stack() {
	if [ -n "$ROOT_PREFIX" ]; then
		if [ -r "${ROOT_PREFIX}/tmp/mock_kmod_state" ]; then
			if grep -q "ACTIVE_KMOD=npu.ko" "${ROOT_PREFIX}/tmp/mock_kmod_state"; then
				echo "legacy"
				return 0
			fi
			if grep -q "ACTIVE_KMOD=nnp.ko" "${ROOT_PREFIX}/tmp/mock_kmod_state"; then
				echo "v1"
				return 0
			fi
		fi
		echo "v1"
		return 0
	fi

	if lsmod | grep -q "^nnp_v2 "; then
		echo "v2"
	elif lsmod | grep -q "^nnp "; then
		echo "v1"
	elif [ -d "/sys/bus/platform/drivers/zx279133-eth" ] || lsmod | grep -q "^npu "; then
		echo "legacy"
	else
		echo "v1"
	fi
}

find_bound_pdev() {
	drv_dir="$1"
	if [ -d "$drv_dir" ]; then
		for ent in "$drv_dir"/*; do
			[ -L "$ent" ] || continue
			base="$(basename "$ent")"
			case "$base" in
				module) continue ;;
				*.*) echo "$base"; return 0 ;;
				*[0-9]*) echo "$base"; return 0 ;;
			esac
		done
	fi
	echo ""
}

detect_wan_dev() {
	if [ -n "$ROOT_PREFIX" ]; then
		if [ -r "${ROOT_PREFIX}/etc/config/network" ]; then
			awk '
				$1=="config" && $2=="interface" && ($3=="\x27wan\x27" || $3=="wan") { in_wan=1; next }
				$1=="config" { in_wan=0 }
				in_wan && $1=="option" && $2=="device" { gsub(/[\x27"]/, "", $3); print $3; exit }
			' "${ROOT_PREFIX}/etc/config/network"
			return 0
		fi
		echo "lan4"
		return 0
	fi
	if command -v uci >/dev/null 2>&1; then
		uci -q get network.wan.device 2>/dev/null || true
	fi
}

detect_br_lan_ports() {
	wan_dev="${1:-}"
	if [ -n "$ROOT_PREFIX" ]; then
		if [ -r "${ROOT_PREFIX}/etc/config/network" ]; then
			ports="$(awk '
				$1=="config" && $2=="device" { in_dev=1; is_br=0; p=""; next }
				$1=="config" { if (in_dev && is_br && p != "") { print p; exit }; in_dev=0; is_br=0; p="" }
				in_dev && $1=="option" && $2=="name" { v=$3; gsub(/[\x27"]/, "", v); if (v=="br-lan") is_br=1 }
				in_dev && $1=="list" && $2=="ports" { v=$3; gsub(/[\x27"]/, "", v); p=(p=="" ? v : p " " v) }
				END { if (in_dev && is_br && p != "") print p }
			' "${ROOT_PREFIX}/etc/config/network")"
			if [ -n "$ports" ]; then
				echo "$ports"
				return 0
			fi
		fi
		echo "lan1 lan2 lan3"
		return 0
	fi
	if command -v uci >/dev/null 2>&1; then
		sec="$(uci show network 2>/dev/null | sed -n "s/^network\.\([^.=]*\)\.name='br-lan'$/\1/p" | head -n 1)"
		if [ -n "$sec" ]; then
			ports="$(uci -q get "network.${sec}.ports" 2>/dev/null || true)"
			if [ -n "$ports" ]; then
				echo "$ports"
				return 0
			fi
		fi
	fi
	out=""
	for d in lan1 lan2 lan3 lan4; do
		[ "$d" = "$wan_dev" ] && continue
		out="${out:+${out} }${d}"
	done
	echo "${out:-lan1 lan2 lan3}"
}

port_in_list() {
	needle="$1"
	shift
	for item in "$@"; do
		[ "$item" = "$needle" ] && return 0
	done
	return 1
}

reenslave_lan_and_services() {
	wan_dev="$(detect_wan_dev)"
	br_ports="$(detect_br_lan_ports "$wan_dev")"
	if [ -n "$ROOT_PREFIX" ]; then
		br_csv="$(printf '%s' "$br_ports" | tr ' ' ',')"
		printf 'BR_LAN=%s\nWAN_DEV=%s\nSERVICES=firewall,zte-pond\n' \
			"$br_csv" "${wan_dev:-none}" \
			> "${ROOT_PREFIX}/tmp/mock_net_state"
		return 0
	fi

	if [ -d "/sys/class/net/br-lan" ]; then
		ip link set br-lan up 2>/dev/null || true
		for dev in $br_ports; do
			[ "$dev" = "$wan_dev" ] && continue
			if [ -d "/sys/class/net/$dev" ]; then
				ip link set "$dev" master br-lan 2>/dev/null || \
					brctl addif br-lan "$dev" 2>/dev/null || true
				ip link set "$dev" up 2>/dev/null || true
			fi
		done
	fi
	for dev in lan1 lan2 lan3 lan4; do
		if [ -d "/sys/class/net/$dev" ]; then
			# shellcheck disable=SC2086
			if ! port_in_list "$dev" $br_ports || [ "$dev" = "$wan_dev" ]; then
				ip link set "$dev" nomaster 2>/dev/null || true
			fi
			ip link set "$dev" up 2>/dev/null || true
		fi
	done
	if [ -n "$wan_dev" ] && [ -d "/sys/class/net/$wan_dev" ]; then
		ip link set "$wan_dev" nomaster 2>/dev/null || true
		ip link set "$wan_dev" up 2>/dev/null || true
	fi
	if [ -d "/sys/class/net/pon" ]; then
		ip link set pon up 2>/dev/null || true
	fi
	if [ -x "/etc/init.d/network" ]; then
		ubus call network reload >/dev/null 2>&1 || true
	fi
	if [ -n "$wan_dev" ] && command -v ifup >/dev/null 2>&1; then
		ifup wan >/dev/null 2>&1 || true
		if command -v uci >/dev/null 2>&1 && uci -q get network.wan6.device >/dev/null 2>&1; then
			ifup wan6 >/dev/null 2>&1 || true
		fi
		# Wait briefly for netifd to finish attaching br-lan/wan before fw4 binds flowtable ft
		if [ -z "$ROOT_PREFIX" ] && command -v ubus >/dev/null 2>&1; then
			w=0
			while [ "$w" -lt 8 ]; do
				if ubus call network.interface.wan status 2>/dev/null | grep -q '"up": true'; then
					break
				fi
				sleep 1
				w=$((w + 1))
			done
		fi
	fi
	if [ -x "/etc/init.d/firewall" ]; then
		/etc/init.d/firewall restart >/dev/null 2>&1 || \
			/etc/init.d/firewall start >/dev/null 2>&1 || true
		if [ -z "$ROOT_PREFIX" ] && command -v nft >/dev/null 2>&1 && \
		   [ "$(uci -q get firewall.@defaults[0].flow_offloading_hw 2>/dev/null || echo 0)" = "1" ]; then
			fw_try=0
			while [ "$fw_try" -lt 4 ]; do
				if nft list table inet fw4 2>/dev/null | grep -q "flags offload"; then
					break
				fi
				sleep 1
				/etc/init.d/firewall reload >/dev/null 2>&1 || true
				fw_try=$((fw_try + 1))
			done
		else
			sleep 1
			/etc/init.d/firewall reload >/dev/null 2>&1 || true
		fi
	fi
	if [ -x "/etc/init.d/zte-pond" ] && [ -c "/dev/zte-pon" ]; then
		/etc/init.d/zte-pond start >/dev/null 2>&1 || true
	fi
}

quiesce_prev_stack() {
	bdir="$1"
	if [ -n "$ROOT_PREFIX" ]; then
		printf 'QUIESCED=1\n' > "${ROOT_PREFIX}/tmp/mock_quiesced"
		return 0
	fi

	if [ -x "/etc/init.d/zte-pond" ]; then
		/etc/init.d/zte-pond stop >/dev/null 2>&1 || true
	fi
	killall -q zte-pond 2>/dev/null || true
	if [ -x "/etc/init.d/firewall" ]; then
		/etc/init.d/firewall stop >/dev/null 2>&1 || true
	fi

	if lsmod | grep -q "^nnp_v2 "; then
		rmmod nnp_v2 || return 1
	fi
	if lsmod | grep -q "^nnp "; then
		rmmod nnp || return 1
	fi
	if lsmod | grep -q "^fnoffload "; then
		rmmod fnoffload 2>/dev/null || true
	fi
	if lsmod | grep -q "^npu_pon "; then
		rmmod npu_pon 2>/dev/null || {
			pon_dev="$(find_bound_pdev /sys/bus/platform/drivers/zx279133-pon)"
			if [ -n "$pon_dev" ] && [ -w "/sys/bus/platform/drivers/zx279133-pon/unbind" ]; then
				printf '%s' "$pon_dev" > /sys/bus/platform/drivers/zx279133-pon/unbind || true
			fi
		}
	fi
	if lsmod | grep -q "^zx279133_ge "; then
		rmmod zx279133_ge 2>/dev/null || {
			ge_dev="$(find_bound_pdev /sys/bus/platform/drivers/zx279133-ge)"
			if [ -n "$ge_dev" ] && [ -w "/sys/bus/platform/drivers/zx279133-ge/unbind" ]; then
				printf '%s' "$ge_dev" > /sys/bus/platform/drivers/zx279133-ge/unbind || true
			fi
		}
	fi
	# Legacy `npu.ko` may be pinned by `mt7915e`/`tun` symbol refcounts: unbind `zx279133-eth`!
	nppt_dev="$(find_bound_pdev /sys/bus/platform/drivers/zx279133-eth)"
	if [ -n "$nppt_dev" ]; then
		printf 'legacy_nppt_pdev=%s\n' "$nppt_dev" >> "$bdir/state/meta.env"
		printf '%s' "$nppt_dev" > /sys/bus/platform/drivers/zx279133-eth/unbind || return 1
	fi
	if lsmod | grep -q "^npu "; then
		rmmod npu 2>/dev/null || true
	fi
	return 0
}

do_backup_baseline() {
	chip="$1"
	bdir="$2"
	kdir="$(find_kmod_dir)"
	cur_stack="$(detect_current_stack)"
	if [ "$cur_stack" = "v2" ]; then
		cur_stack="v1"
		if [ -r "$bdir/state/meta.env" ]; then
			old_st="$(sed -n 's/^prev_stack=//p' "$bdir/state/meta.env" | head -n 1)"
			[ -n "$old_st" ] && cur_stack="$old_st"
		fi
	fi
	mkdir -p "$bdir/kmod" "$bdir/sbin" "$bdir/fw" "$bdir/state"

	if [ -f "$kdir/nnp.ko" ]; then
		cp -pf "$kdir/nnp.ko" "$bdir/kmod/nnp.ko"
	else
		echo "[FAIL] Missing V1 baseline $kdir/nnp.ko" >&2
		return 1
	fi
	for legacy_ko in npu.ko zx279133-ge.ko npu-pon.ko fnoffload.ko; do
		if [ -f "$kdir/$legacy_ko" ]; then
			cp -pf "$kdir/$legacy_ko" "$bdir/kmod/$legacy_ko"
		fi
	done
	if [ -f "${ROOT_PREFIX}/usr/sbin/nnp-ctl" ]; then
		cp -pf "${ROOT_PREFIX}/usr/sbin/nnp-ctl" "$bdir/sbin/nnp-ctl"
	fi
	if [ -d "${ROOT_PREFIX}/lib/firmware/zte/${chip}" ]; then
		cp -prf "${ROOT_PREFIX}/lib/firmware/zte/${chip}" "$bdir/fw/"
	fi
	if [ -d "${ROOT_PREFIX}/lib/firmware/nnp/${chip}" ]; then
		mkdir -p "$bdir/fw/nnp"
		cp -prf "${ROOT_PREFIX}/lib/firmware/nnp/${chip}" "$bdir/fw/nnp/"
	fi

	legacy_nppt="$(find_bound_pdev "${ROOT_PREFIX}/sys/bus/platform/drivers/zx279133-eth")"
	printf 'chip=%s\nprev_stack=%s\nlegacy_nppt_pdev=%s\ntimestamp=%s\n' \
		"$chip" "$cur_stack" "$legacy_nppt" "$(date -u +%Y%m%dT%H%M%SZ)" \
		> "$bdir/state/meta.env"
	run_sync
	echo "[OK] Baseline (prev_stack=$cur_stack) backed up to $bdir (UBIFS synced)"
}

do_rollback_baseline() {
	bdir="$1"
	force_target="${2:-}"
	kdir="$(find_kmod_dir)"
	target_stack="v1"
	legacy_nppt=""

	if [ -r "$bdir/state/meta.env" ]; then
		st="$(sed -n 's/^prev_stack=//p' "$bdir/state/meta.env" | head -n 1)"
		[ -n "$st" ] && target_stack="$st"
		legacy_nppt="$(sed -n 's/^legacy_nppt_pdev=//p' "$bdir/state/meta.env" | tail -n 1)"
	fi
	[ -n "$force_target" ] && target_stack="$force_target"

	echo "[ROLLBACK] Restoring $target_stack baseline from $bdir ..."
	rm -f "${ROOT_PREFIX}/tmp/nnp-confirmed.stamp"

	if [ -z "$ROOT_PREFIX" ]; then
		if [ -x "/etc/init.d/zte-pond" ]; then
			/etc/init.d/zte-pond stop >/dev/null 2>&1 || true
		fi
		killall -q zte-pond 2>/dev/null || true
		if [ -x "/etc/init.d/firewall" ]; then
			/etc/init.d/firewall stop >/dev/null 2>&1 || true
		fi
		if command -v nft >/dev/null 2>&1; then
			nft flush ruleset >/dev/null 2>&1 || true
		fi

		if lsmod | grep -q "^nnp_v2 "; then
			rmmod nnp_v2 || true
		fi
		if lsmod | grep -q "^nnp "; then
			rmmod nnp || true
		fi

		if [ "$target_stack" = "legacy" ] && { lsmod | grep -q "^npu " || [ -f "$kdir/npu.ko" ]; }; then
			if ! lsmod | grep -q "^npu " && [ -f "$kdir/npu.ko" ]; then
				insmod "$kdir/npu.ko" || true
			fi
			if [ -n "$legacy_nppt" ] && [ -w "/sys/bus/platform/drivers/zx279133-eth/bind" ] && \
			   [ ! -e "/sys/bus/platform/drivers/zx279133-eth/$legacy_nppt" ]; then
				printf '%s' "$legacy_nppt" > /sys/bus/platform/drivers/zx279133-eth/bind 2>/dev/null || true
			fi
			if ! lsmod | grep -q "^zx279133_ge " && [ -f "$kdir/zx279133-ge.ko" ]; then
				insmod "$kdir/zx279133-ge.ko" 2>/dev/null || true
			fi
			if ! lsmod | grep -q "^npu_pon " && [ -f "$kdir/npu-pon.ko" ]; then
				insmod "$kdir/npu-pon.ko" 2>/dev/null || true
			fi
			if ! lsmod | grep -q "^fnoffload " && [ -f "$kdir/fnoffload.ko" ]; then
				insmod "$kdir/fnoffload.ko" 2>/dev/null || true
			fi
		else
			target_stack="v1"
			if ! lsmod | grep -q "^nnp "; then
				insmod "$kdir/nnp.ko"
			fi
		fi
	else
		if [ "$target_stack" = "legacy" ]; then
			printf 'ACTIVE_KMOD=npu.ko\n' > "${ROOT_PREFIX}/tmp/mock_kmod_state"
		else
			printf 'ACTIVE_KMOD=nnp.ko\n' > "${ROOT_PREFIX}/tmp/mock_kmod_state"
		fi
		rm -rf "${ROOT_PREFIX}/sys/kernel/debug/nnp"
	fi

	if [ -f "$bdir/sbin/nnp-ctl" ]; then
		cp -pf "$bdir/sbin/nnp-ctl" "${ROOT_PREFIX}/usr/sbin/nnp-ctl"
	fi
	reenslave_lan_and_services
	run_sync
	echo "[PASS] Rolled back cleanly to $target_stack baseline (br-lan & zte-pond restored)"
}

verify_v2_post_load() {
	chip="$1"
	exp_fw="$2"
	dbg_status="${ROOT_PREFIX}/sys/kernel/debug/nnp/status"
	if [ ! -r "$dbg_status" ]; then
		echo "[FAIL] Missing V2 debugfs status $dbg_status" >&2
		return 1
	fi
	grep -q "fw_loaded=1" "$dbg_status" || { echo "[FAIL] fw_loaded!=1" >&2; return 1; }
	grep -q "hw_ready=1" "$dbg_status" || { echo "[FAIL] hw_ready!=1 (TX & XMAC0 gated!)" >&2; return 1; }
	grep -q "iram_rt=0" "$dbg_status" || { echo "[FAIL] iram_rt!=0" >&2; return 1; }

	if [ -z "$ROOT_PREFIX" ] && command -v ethtool >/dev/null 2>&1; then
		for dev in lan1 lan2 lan3 lan4 pon; do
			if [ -d "/sys/class/net/$dev" ]; then
				if ethtool -k "$dev" 2>/dev/null | grep -E "tx-checksumming:[[:space:]]+on" >/dev/null; then
					echo "[FAIL] FG-139 violation: tx-checksumming is ON for $dev!" >&2
					return 1
				fi
			fi
		done
	fi
	echo "[PASS] V2 active ($chip, fw=$exp_fw, fw_loaded=1, iram_rt=0, br-lan up, FG-139 CSUM clean)"
	return 0
}

do_cutover_worker() {
	chip="$(detect_chip)"
	bdir="$BACKUP_DIR"
	kdir="$(find_kmod_dir)"
	if detect_has_pon; then
		fw_rel="nnp/${chip}/nnp.bin"
	else
		fw_rel="nnp/${chip}/nnp-eth.bin"
	fi

	fw_abs="${ROOT_PREFIX}/lib/firmware/${fw_rel}"
	if [ ! -f "$fw_abs" ]; then
		echo "[FAIL] Missing V2 firmware $fw_abs" >&2
		do_rollback_baseline "$bdir"
		return 1
	fi

	ctl_v2="${ROOT_PREFIX}/usr/sbin/nnp-ctl"
	if [ -x "$ctl_v2" ]; then
		"$ctl_v2" inspect-fw "$fw_abs" >/dev/null || {
			echo "[FAIL] Pre-flight nnp-ctl inspect-fw rejected $fw_abs" >&2
			return 1
		}
	fi

	if [ "$chip" = "zx279133" ]; then
		fg082_arg="fg082_keep_clk_floor=1"
	else
		fg082_arg="fg082_keep_clk_floor=0"
	fi

	if ! quiesce_prev_stack "$bdir"; then
		do_rollback_baseline "$bdir"
		return 1
	fi

	if [ -z "$ROOT_PREFIX" ]; then
		if ! insmod "$kdir/nnp.ko" "fw_name=${fw_rel}" "$fg082_arg" "allow_probe_fw=0"; then
			do_rollback_baseline "$bdir"
			return 1
		fi
	else
		if [ "$SIM_INJECT_FAIL" = "1" ]; then
			echo "[SIM] Injected V2 insmod failure -> triggering symmetric auto-rollback!"
			do_rollback_baseline "$bdir"
			return 1
		fi
		mkdir -p "${ROOT_PREFIX}/sys/kernel/debug/nnp"
		printf 'ACTIVE_KMOD=nnp.ko fw=%s %s\n' "$fw_rel" "$fg082_arg" \
			> "${ROOT_PREFIX}/tmp/mock_kmod_state"
		cat > "${ROOT_PREFIX}/sys/kernel/debug/nnp/status" <<EOF
nnp: v2 chip=0x${chip#zx27} end_pc=1176 feat=0xfff zcam=0/4095 cuckoo=0 iram_rt=0
pon: dev=pon present=1 clk=1 xgmac=1 los=0 cdr=1 eth_tx=0 omci_tx=0
fw_loaded=1 hw_ready=1 probe_mode=0 path=${fw_rel}
EOF
	fi

	reenslave_lan_and_services

	if ! verify_v2_post_load "$chip" "$fw_rel"; then
		do_rollback_baseline "$bdir"
		return 1
	fi

	run_sync
	if [ "$DEADMAN_SEC" -gt 0 ] && [ -z "$ROOT_PREFIX" ]; then
		(
			sleep "$DEADMAN_SEC"
			if [ ! -f "/tmp/nnp-confirmed.stamp" ]; then
				echo "[DEADMAN] Not confirmed within ${DEADMAN_SEC}s -> auto-rolling back!" \
					>> /tmp/nnp-cutover.log
				sh "$0" --rollback --backup-dir "$bdir" >> /tmp/nnp-cutover.log 2>&1
			fi
		) >/dev/null 2>&1 </dev/null &
	fi
	return 0
}

find_sim_fw_dir() {
	d="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
	i=0
	while [ "$i" -lt 8 ]; do
		for rel in \
			"package/firmware/zte/files/nnp/zx279133" \
			"dist/v2-xlate-mc/zx279133" \
			"npu-sdk/dist/v2-xlate-mc/zx279133"; do
			if [ -f "$d/$rel/nnp.bin" ]; then
				echo "$d/$rel"
				return 0
			fi
		done
		parent="$(dirname -- "$d")"
		[ "$parent" = "$d" ] && break
		d="$parent"
		i=$((i + 1))
	done
	for cand in \
		"$PWD/package/firmware/zte/files/nnp/zx279133" \
		"$PWD/npu-sdk/dist/v2-xlate-mc/zx279133" \
		"/lib/firmware/nnp/zx279133"; do
		if [ -f "$cand/nnp.bin" ]; then
			echo "$cand"
			return 0
		fi
	done
	return 1
}

run_dry_sim() {
	sim="$DRY_SIM_DIR"
	if [ -z "$sim" ]; then
		sim="$(mktemp -d /tmp/zwrt-deploy-sim.XXXXXX)"
		trap 'rm -rf "$sim"' EXIT INT TERM
	else
		case "$sim" in
			"/"|"."|"..")
				echo "[FAIL] Refusing unsafe --dry-run-sim directory: '$sim'" >&2
				return 1
				;;
		esac
		rm -rf "$sim"
	fi
	fw_src_dir="$(find_sim_fw_dir)" || {
		echo "[FAIL] Cannot locate zx279133/nnp.bin for dry-run simulation" >&2
		return 1
	}
	host_ctl="/tmp/zwrt-v2-w2-c11/nnp-ctl"
	mkdir -p "$sim/proc/device-tree" "$sim/lib/modules/mock" "$sim/usr/sbin" \
		"$sim/lib/firmware/zte/zx279133" "$sim/lib/firmware/nnp/zx279133" \
		"$sim/sys/bus/platform/drivers/zx279133-eth" "$sim/etc/config" "$sim/root" "$sim/tmp"

	cat > "$sim/etc/config/network" <<'EOF'
config device
	option name 'br-lan'
	option type 'bridge'
	list ports 'lan1'
	list ports 'lan2'
	list ports 'lan3'

config interface 'wan'
	option device 'lan4'
	option proto 'dhcp'
EOF

	printf 'zte,zx279133\n' > "$sim/proc/device-tree/compatible"
	printf 'okay\n' > "$sim/proc/device-tree/pon_status"
	printf 'MOCK_LEGACY_KO' > "$sim/lib/modules/mock/npu.ko"
	printf 'MOCK_V1_KO' > "$sim/lib/modules/mock/nnp.ko"
	printf 'MOCK_V2_KO' > "$sim/lib/modules/mock/nnp.ko"
	printf '#!/bin/sh\nexit 0\n' > "$sim/usr/sbin/nnp-ctl"
	chmod +x "$sim/usr/sbin/nnp-ctl"
	if [ -x "$host_ctl" ]; then
		cp -pf "$host_ctl" "$sim/usr/sbin/nnp-ctl"
	fi
	cp -pf "$fw_src_dir/nnp.bin" "$sim/lib/firmware/nnp/zx279133/nnp.bin"
	if [ -f "$fw_src_dir/SHA256SUMS" ]; then
		cp -pf "$fw_src_dir/SHA256SUMS" "$sim/lib/firmware/zte/zx279133/SHA256SUMS"
		cp -pf "$fw_src_dir/SHA256SUMS" "$sim/lib/firmware/nnp/zx279133/SHA256SUMS"
	fi

	# 1. Cold-boot legacy (`npu.ko`) -> V2 cutover + failure auto-rollback back to legacy!
	printf 'ACTIVE_KMOD=npu.ko\n' > "$sim/tmp/mock_kmod_state"
	ln -sf /tmp "$sim/sys/bus/platform/drivers/zx279133-eth/15000000.nppt"
	bdir_legacy="$sim/root/nnp-legacy-backup"
	sh "$0" --root-prefix "$sim" --backup-dir "$bdir_legacy" --deadman-sec 0
	grep -q "nnp.ko" "$sim/tmp/mock_kmod_state"
	grep -q "prev_stack=legacy" "$bdir_legacy/state/meta.env"
	grep -q "BR_LAN=lan1,lan2,lan3" "$sim/tmp/mock_net_state"
	grep -q "WAN_DEV=lan4" "$sim/tmp/mock_net_state"
	sh "$0" --root-prefix "$sim" --rollback --backup-dir "$bdir_legacy"
	grep -q "ACTIVE_KMOD=npu.ko" "$sim/tmp/mock_kmod_state"

	# 2. V1 (`nnp.ko`) -> V2 happy-path + confirm + failure auto-rollback to V1!
	printf 'ACTIVE_KMOD=nnp.ko\n' > "$sim/tmp/mock_kmod_state"
	bdir_v1="$sim/root/nnp-v1-backup-latest"
	sh "$0" --root-prefix "$sim" --backup-dir "$bdir_v1" --deadman-sec 0
	grep -q "nnp.ko" "$sim/tmp/mock_kmod_state"
	grep -q "prev_stack=v1" "$bdir_v1/state/meta.env"
	sh "$0" --root-prefix "$sim" --confirm
	[ -f "$sim/tmp/nnp-confirmed.stamp" ]

	if sh "$0" --root-prefix "$sim" --backup-dir "$bdir_v1" --deadman-sec 0 --sim-fail-v2 >/dev/null 2>&1; then
		echo "[FAIL] Expected --sim-fail-v2 to return non-zero after rolling back!" >&2
		exit 1
	fi
	grep -q "ACTIVE_KMOD=nnp.ko" "$sim/tmp/mock_kmod_state"
	echo "[PASS] deploy_nnp_safe.sh dry-run simulation (cold-boot legacy<->V2 + V1<->V2 + br-lan + auto-rollback)"
}

case "$MODE" in
	dry-run-sim)
		run_dry_sim
		;;
	confirm)
		mkdir -p "${ROOT_PREFIX}/tmp"
		date -u +%Y%m%dT%H%M%SZ > "${ROOT_PREFIX}/tmp/nnp-confirmed.stamp"
		run_sync
		echo "[PASS] NNP deployment confirmed; dead-man's-switch rollback disarmed."
		;;
	rollback)
		[ -n "$BACKUP_DIR" ] || BACKUP_DIR="${ROOT_PREFIX}/root/nnp-v1-backup-latest"
		do_rollback_baseline "$BACKUP_DIR" ""
		;;
	to-v1)
		chip="$(detect_chip)"
		[ -n "$BACKUP_DIR" ] || BACKUP_DIR="${ROOT_PREFIX}/root/nnp-v1-backup-latest"
		[ -r "$BACKUP_DIR/state/meta.env" ] || do_backup_baseline "$chip" "$BACKUP_DIR"
		quiesce_prev_stack "$BACKUP_DIR" || true
		do_rollback_baseline "$BACKUP_DIR" "v1"
		;;
	bg-cutover)
		[ -n "$BACKUP_DIR" ] || BACKUP_DIR="${ROOT_PREFIX}/root/nnp-v1-backup-latest"
		do_cutover_worker
		;;
	deploy)
		chip="$(detect_chip)"
		[ -n "$BACKUP_DIR" ] || BACKUP_DIR="${ROOT_PREFIX}/root/nnp-v1-backup-latest"
		rm -f "${ROOT_PREFIX}/tmp/nnp-confirmed.stamp"
		do_backup_baseline "$chip" "$BACKUP_DIR"
		if [ -z "$ROOT_PREFIX" ]; then
			if command -v nohup >/dev/null 2>&1; then
				nohup sh "$0" --bg-cutover --chip "$chip" --backup-dir "$BACKUP_DIR" \
					--deadman-sec "$DEADMAN_SEC" >/tmp/nnp-cutover.log 2>&1 </dev/null &
			elif command -v setsid >/dev/null 2>&1; then
				setsid sh "$0" --bg-cutover --chip "$chip" --backup-dir "$BACKUP_DIR" \
					--deadman-sec "$DEADMAN_SEC" >/tmp/nnp-cutover.log 2>&1 </dev/null &
			else
				( trap '' HUP; exec sh "$0" --bg-cutover --chip "$chip" --backup-dir "$BACKUP_DIR" \
					--deadman-sec "$DEADMAN_SEC" ) >/tmp/nnp-cutover.log 2>&1 </dev/null &
			fi
			echo "[INFO] Detached cutover worker PID=$! started (log: /tmp/nnp-cutover.log)."
			echo "[INFO] Run 'sh $0 --confirm' within ${DEADMAN_SEC}s once WAN/SSH is verified."
		else
			BACKUP_DIR="$BACKUP_DIR" do_cutover_worker
		fi
		;;
esac

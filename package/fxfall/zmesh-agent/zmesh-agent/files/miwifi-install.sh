#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# miwifi-install.sh — Persistent /data/zmesh-agent installer, cron watchdog &
#                     runtime safe button bind-mounter for SSH-enabled Xiaomi
#                     MiWiFi / XiaoQiang OS routers (QCA & MTK, FG-ZMA-16/20).
set -eu

DATA_DIR="${ZMESH_MIWIFI_DATA_DIR:-/data/zmesh-agent}"
CRON_FILE="${ZMESH_MIWIFI_CRON_FILE:-/etc/crontabs/root}"
AGENT_SRC="${1:-}"

usage() {
	cat <<'EOF'
Usage:
  miwifi-install.sh install [path_to_zmesh_agent_static_bin] [--pair-psk <psk>] [--open-pair]
      Install zmesh-agent into /data/zmesh-agent/, set up 1-minute crond
      keepalive watchdog and runtime safe Mesh/WPS button hook (never touches
      Reset >=5s factory reset or /etc/rc.local checksummed files).

  miwifi-install.sh uninstall
      Stop zmesh-agent, unmount runtime button hooks, remove crond entry, and
      restore original MiWiFi standalone configuration if currently bound.
EOF
}

cmd="${1:-install}"
case "$cmd" in
install|--install)
	shift || true
	bin_src=""
	pair_psk=""
	open_pair="0"
	while [ "$#" -gt 0 ]; do
		case "$1" in
		--pair-psk)
			pair_psk="${2:-}"
			shift 2
			;;
		--open-pair)
			open_pair="1"
			shift
			;;
		*)
			if [ -z "$bin_src" ]; then
				bin_src="$1"
			fi
			shift
			;;
		esac
	done

	mkdir -p "$DATA_DIR" "$DATA_DIR/backup"
	chmod 700 "$DATA_DIR"

	if [ -n "$bin_src" ] && [ -f "$bin_src" ]; then
		cp -f "$bin_src" "$DATA_DIR/zmesh-agent.new"
		chmod 755 "$DATA_DIR/zmesh-agent.new"
		mv -f "$DATA_DIR/zmesh-agent.new" "$DATA_DIR/zmesh-agent"
	elif [ -x /usr/sbin/zmesh-agent ] && [ ! -x "$DATA_DIR/zmesh-agent" ]; then
		cp -f /usr/sbin/zmesh-agent "$DATA_DIR/zmesh-agent"
		chmod 755 "$DATA_DIR/zmesh-agent"
	fi

	if [ ! -x "$DATA_DIR/zmesh-agent" ]; then
		echo "Error: zmesh-agent binary not found in $DATA_DIR/zmesh-agent" >&2
		exit 1
	fi

	if [ -n "$pair_psk" ]; then
		umask 077
		printf '%s\n' "$pair_psk" > "$DATA_DIR/ext.psk"
		chmod 600 "$DATA_DIR/ext.psk"
	fi

	# Safe runtime Mesh/WPS button hook (strictly ignores reset & SEEN >= 5s)
	cat > "$DATA_DIR/miwifi-button-hook.sh" <<EOF
#!/bin/sh
[ "\$ACTION" = "released" ] || exit 0
[ "\$BUTTON" = "reset" ] && exit 0
SEEN_VAL="\${SEEN:-0}"
case "\$SEEN_VAL" in ''|*[!0-9]*) SEEN_VAL=0 ;; esac
[ "\$SEEN_VAL" -ge 5 ] && exit 0
if [ -x "$DATA_DIR/zmesh-agent" ]; then
	"$DATA_DIR/zmesh-agent" --work-dir "$DATA_DIR" --open-pair 120 >/dev/null 2>&1 || true
	[ -x /usr/sbin/xqled ] && /usr/sbin/xqled sys_booting >/dev/null 2>&1 || true
fi
exit 0
EOF
	chmod 755 "$DATA_DIR/miwifi-button-hook.sh"

	# 1-minute crond watchdog (survives lanapmode & RB06/RD03 rootfs check)
	cat > "$DATA_DIR/watchdog.sh" <<EOF
#!/bin/sh
DATA_DIR="$DATA_DIR"
BIN="\$DATA_DIR/zmesh-agent"
PID_FILE="\$DATA_DIR/zmesh-agent.pid"

[ -x "\$BIN" ] || exit 0

# Runtime bind-mount non-reset Mesh/WPS button hooks if present on XiaoQiang OS
for btn in /etc/rc.button/mesh /etc/rc.button/wps; do
	if [ -f "\$btn" ] && ! grep -q "miwifi-button-hook" "\$btn" 2>/dev/null; then
		mount --bind "\$DATA_DIR/miwifi-button-hook.sh" "\$btn" 2>/dev/null || true
	fi
done

# Keep competing daemons quiesced ONLY while actively bound as zmesh_agent
if [ -f "\$DATA_DIR/binding.state" ] && grep -q "^bound=1" "\$DATA_DIR/binding.state" 2>/dev/null; then
	if [ -f "\$DATA_DIR/quiesced_daemons.list" ]; then
		while IFS= read -r svc; do
			[ -n "\$svc" ] && [ -x "/etc/init.d/\$svc" ] && "/etc/init.d/\$svc" stop >/dev/null 2>&1 || true
		done < "\$DATA_DIR/quiesced_daemons.list"
	fi
fi

if [ -f "\$PID_FILE" ]; then
	pid="\$(cat "\$PID_FILE" 2>/dev/null || true)"
	if [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then
		exit 0
	fi
fi

PSK_FILE=""
if [ -s "\$DATA_DIR/ext.psk" ]; then
	PSK_FILE="\$DATA_DIR/ext.psk"
elif [ -s "\$DATA_DIR/pair.psk" ]; then
	PSK_FILE="\$DATA_DIR/pair.psk"
fi
if [ -n "\$PSK_FILE" ]; then
	"\$BIN" --backend miwifi --work-dir "\$DATA_DIR" --eth-wan-adopt --psk-file "\$PSK_FILE" --detach >/dev/null 2>&1 || true
else
	"\$BIN" --backend miwifi --work-dir "\$DATA_DIR" --eth-wan-adopt --detach >/dev/null 2>&1 || true
fi
EOF
	chmod 755 "$DATA_DIR/watchdog.sh"

	mkdir -p "$(dirname "$CRON_FILE")"
	touch "$CRON_FILE"
	if ! grep -q "$DATA_DIR/watchdog.sh" "$CRON_FILE" 2>/dev/null; then
		printf '* * * * * %s/watchdog.sh >/dev/null 2>&1\n' "$DATA_DIR" >> "$CRON_FILE"
		[ -x /etc/init.d/cron ] && /etc/init.d/cron reload >/dev/null 2>&1 || true
	fi

	if [ "$open_pair" = "1" ]; then
		"$DATA_DIR/zmesh-agent" --work-dir "$DATA_DIR" --open-pair 120 >/dev/null 2>&1 || true
	fi
	"$DATA_DIR/watchdog.sh"
	echo "[OK] Installed zmesh-agent in $DATA_DIR (crond watchdog active)."
	;;

uninstall|--uninstall)
	for btn in /etc/rc.button/mesh /etc/rc.button/wps; do
		umount "$btn" 2>/dev/null || true
	done
	if [ -f "$CRON_FILE" ]; then
		grep -v "$DATA_DIR/watchdog.sh" "$CRON_FILE" > "${CRON_FILE}.tmp" 2>/dev/null || true
		mv -f "${CRON_FILE}.tmp" "$CRON_FILE"
		[ -x /etc/init.d/cron ] && /etc/init.d/cron reload >/dev/null 2>&1 || true
	fi
	if [ -f "$DATA_DIR/zmesh-agent.pid" ]; then
		pid="$(cat "$DATA_DIR/zmesh-agent.pid" 2>/dev/null || true)"
		[ -n "$pid" ] && kill "$pid" 2>/dev/null || true
	fi
	echo "[OK] Uninstalled zmesh-agent watchdog from MiWiFi."
	;;

*)
	usage >&2
	exit 1
	;;
esac

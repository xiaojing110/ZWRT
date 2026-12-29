#!/bin/sh
# WPS session feedback lamp helper. One-shot, not a resident daemon: the
# WPS lamp blinks while any hostapd BSS is in a PBC session, and goes out on
# success, on session end, or after the hard fallback cap. The LED classdev
# and hostapd objects are discovered at runtime, so this script carries no
# fixed board name or radio phy name.
#
# Subcommands:
#   precheck  exit 1 if a PBC session is already Active (drop the repeat
#             press before wps_start); exit 0 otherwise.
#   on        start the blinking watcher. Single-instance: a repeat press
#             keeps the ongoing watcher (drop-new); no second concurrent
#             watcher that would fight over the LED is started.
#   off       extinguish the lamp.
#   watch_session  internal poll loop detached by `on`.

BLINK_MS=250
MAX_SEC=150
POLL_SEC=2
PIDFILE=/tmp/wps-led.watch.pid

LED=""

discover_led() {
	LED=""
	for cand in /sys/class/leds/*:wps; do
		[ -e "$cand" ] && { LED="$cand"; break; }
	done
}

led_on() {
	echo timer > "$LED/trigger"
	echo "$BLINK_MS" > "$LED/delay_on"
	echo "$BLINK_MS" > "$LED/delay_off"
	echo 1 > "$LED/brightness"
}

led_off() {
	echo none > "$LED/trigger"
	echo 0 > "$LED/brightness"
}

wps_active() {
	local obj st
	for obj in $(ubus -S list hostapd.* 2>/dev/null); do
		st="$(ubus -S call "$obj" wps_status 2>/dev/null)"
		# Normalize spacing so the match works for both the compact
		# `ubus -S` output and the spaced multi-line form.
		st="${st// /}"
		case "$st" in
			*'"pbc_status":"Active"'*) return 0 ;;
		esac
	done
	return 1
}

watch_alive() {
	[ -f "$PIDFILE" ] || return 1
	local pid
	pid="$(cat "$PIDFILE" 2>/dev/null)"
	[ -n "$pid" ] || return 1
	kill -0 "$pid" 2>/dev/null
}

watch_session() {
	echo $$ > "$PIDFILE"
	trap 'rm -f "$PIDFILE"' EXIT

	local start ever_active=0
	start=$(date +%s)

	while :; do
		if wps_active; then
			ever_active=1
		elif [ "$ever_active" -eq 1 ]; then
			break
		fi
		[ $(( $(date +%s) - start )) -ge "$MAX_SEC" ] && break
		sleep "$POLL_SEC"
	done

	led_off
}

case "$1" in
	precheck)
		wps_active && exit 1
		exit 0
		;;
	on)
		discover_led
		[ -n "$LED" ] || exit 0
		if watch_alive; then
			exit 0
		fi
		led_on
		setsid sh "$0" watch_session </dev/null >/dev/null 2>&1 &
		;;
	off)
		discover_led
		[ -n "$LED" ] || exit 0
		led_off
		;;
	watch_session)
		discover_led
		watch_session
		;;
esac

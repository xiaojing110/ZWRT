#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Run on a Linux build host with sh tests/cpu_affinity.sh.
set -eu
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Exercise the actual procd command construction against synthetic sysfs/procfs.
mkdir -p "$tmp/proc/irq/20"
sed -e '/^\. \/lib\/functions\/network.sh$/d' \
	-e "s|/sys/devices/system/cpu/online|$tmp/online|g" \
	-e "s|/proc/|$tmp/proc/|g" ../files/zte-iptv-msd.init >"$tmp/init"
. "$tmp/init"
STATE_DIR="$tmp/state"
logger() { echo "$*" >>"$tmp/log"; }
uci() { return 1; }
config_get() {
	if [ "$1" = bind_cpu ]; then
		bind_cpu="${setting:-$4}"
	else
		export "$1=${4-}"
	fi
}
config_get_bool() { config_get "$@"; }
resolve_auto_mcast_dev() { echo pon.85; }
resolve_auto_ucast_dev() { echo pon.45; }
configure_receiver_sysctls() { :; }
write_fw4_input_hook() { :; }
procd_open_instance() { :; }
procd_close_instance() { :; }
procd_set_param() { :; }
procd_append_param() {
	if [ "$2" = -C ]; then printf '%s\n' "$3"; fi
}

check() {
	setting="$1"
	: >"$tmp/log"
	actual="$(start_main)"
	if [ "$actual" != "$2" ]; then
		echo "bind_cpu=$1 expected '$2', got '$actual'" >&2
		exit 1
	fi
	if [ -n "${3-}" ]; then
		grep -Fq "$3" "$tmp/log"
	else
		[ ! -s "$tmp/log" ]
	fi
}

echo ' 20:  1 2 GIC 123 Level nnp-rx' >"$tmp/proc/interrupts"
aff="$tmp/proc/irq/20/smp_affinity_list"
echo 0 >"$aff"
echo 0-1 >"$tmp/online"
check 0 ''
check cpu0 0
check 1 1
check cpu1 1
check cpu01 1
check '' 1
check auto 1
for bad in cpu cpu1a -1 '1 0' cpu+1; do check "$bad" '' 'invalid bind_cpu'; done
for bad in 2 cpu3 4294967296 cpu9999999999999999999999; do check "$bad" '' 'not online'; done
echo 1 >"$aff"
check auto 0
echo 0-1 >"$aff"
check auto 1
echo 0-3 >"$tmp/online"
check auto 2
check cpu3 3
echo 0,2-3 >"$tmp/online"
check 1 '' 'not online'
check auto 2
echo 0,2 >"$aff"
check auto 3
: >"$tmp/proc/interrupts"
check auto 2
echo 0 >"$tmp/online"
check auto '' 'No second online CPU'
check cpu0 0
for bad in '' 0-3,err 3-1 0-2,2 0-99999999; do
	echo "$bad" >"$tmp/online"
	check cpu0 '' 'Cannot determine online CPUs'
	check auto '' 'Cannot determine online CPUs'
done
rm "$tmp/online"
check 0 ''
check 1 '' 'Cannot determine online CPUs'
check auto '' 'Cannot determine online CPUs'
echo 'PASS MSD procd CPU selection'

"${CC:-cc}" -std=c11 -o "$tmp/affinity" cpu_affinity.c
"$tmp/affinity"

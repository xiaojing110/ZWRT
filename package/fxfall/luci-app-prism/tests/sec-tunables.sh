#!/bin/sh
# SPDX-License-Identifier: MIT
# Run with sh. Exercise the controller against ordinary files, without OpenWrt.
set -eu

ctl="$(dirname "$0")/../root/usr/libexec/prism/prism-ctl"
tmp="$(mktemp -d)"
trap 'rm -f "$tmp"/sec/* "$tmp"/net/* "$tmp"/tunables.saved* "$tmp/helpers"; rmdir "$tmp/sec" "$tmp/net" "$tmp"' EXIT
mkdir "$tmp/sec" "$tmp/net"
sed -n '/^set_tunable() {/,/^}/p; /^restore_tunables() {/,/^}/p; /^sync_sec_tunables() {/,/^}/p' "$ctl" > "$tmp/helpers"
. "$tmp/helpers"
cd "$tmp"
TUNABLES_FILE=tunables.saved

check() {
	[ "$(cat "$1")" = "$2" ] || { echo "unexpected value for $1, expected $2" >&2; exit 1; }
}

echo N > sec/cached_arena
echo 15 > sec/spin_us
echo 4 > sec/coal_pkts
echo 1 > sec/coal_ticks
echo 1024 > net/rmem_max

CFG_NPU=0
CFG_SEC=1
sync_sec_tunables sec
[ ! -e "$TUNABLES_FILE" ]
check sec/spin_us 15

set_tunable net/rmem_max 2048
CFG_NPU=1
CFG_SEC=0
sync_sec_tunables sec
check sec/spin_us 15
CFG_SEC=1
sync_sec_tunables missing
sync_sec_tunables sec
sync_sec_tunables sec
check sec/cached_arena 1
check sec/spin_us 150
check sec/coal_pkts 1
check sec/coal_ticks 1

# A live disable must leave unrelated tunables and later user changes alone.
echo 25 > sec/spin_us
echo 9 > sec/coal_ticks
sync_sec_tunables sec
check sec/spin_us 25
check sec/coal_ticks 9
CFG_SEC=0
sync_sec_tunables sec
check sec/cached_arena N
check sec/spin_us 25
check sec/coal_pkts 4
check sec/coal_ticks 9
check net/rmem_max 2048
check "$TUNABLES_FILE" 'net/rmem_max 1024 2048'

# Re-enabling takes a fresh snapshot for the final service shutdown.
CFG_SEC=1
sync_sec_tunables sec
check sec/spin_us 150
restore_tunables
check sec/spin_us 25
check sec/coal_ticks 9
check net/rmem_max 1024
[ ! -e "$TUNABLES_FILE" ]

# A failed snapshot must not leave an untracked kernel setting behind.
TUNABLES_FILE=missing/tunables.saved
set_tunable sec/spin_us 150 2>/dev/null || :
check sec/spin_us 25

# A temporarily unreadable parameter can still be restored on the next stop.
TUNABLES_FILE=tunables.saved
set_tunable sec/spin_us 150
mv sec/spin_us sec/value
mkdir sec/spin_us
restore_tunables
rmdir sec/spin_us
mv sec/value sec/spin_us
check "$TUNABLES_FILE" 'sec/spin_us 25 150'
restore_tunables
check sec/spin_us 25
[ ! -e "$TUNABLES_FILE" ]
echo "Prism SEC tunables: PASS"

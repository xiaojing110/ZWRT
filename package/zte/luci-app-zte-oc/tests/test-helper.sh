#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# From this package directory run sh tests/test-helper.sh.
set -eu
tmp="$(mktemp -d /tmp/zte-oc-test.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT
mock="$tmp/helper"
meta="$tmp/run/zte-oc-rollback.meta"
mkdir "$tmp/run"
{
	cat <<'MOCK'
date() { echo 1000; }
logger() { :; }
rm() {
	# The timeout worker consumed the file just before the request could.
	if [ "${LOSE_RACE:-0}" = 1 ] && [ "$1" = "$META" ]; then
		command rm -f "$META"
	fi
	command rm "$@"
}
MOCK
	sed -e "s|/sys/bus/platform/devices/10e10000.clock-controller|$tmp|g" \
	    -e "s|/tmp/run|$tmp/run|g" \
	    -e "s|/usr/sbin/zte-oc-apply|sh $mock|g" root/usr/sbin/zte-oc-apply
} > "$mock"
if grep -Eq '/sys/|/tmp/run|/usr/sbin/' "$mock"; then
	echo 'unexpected real device path' >&2
	exit 1
fi
echo soc=zx279133 > "$tmp/oc_status"

expect() {
	[ "$(cat "$tmp/npu_freq_mhz")" = "$1" ]
	[ "$(cat "$tmp/cci_mode")" = "$2" ]
	[ "$(cat "$tmp/nppt_freq_mhz")" = "$3" ]
}
snapshot() {
	printf 'expires=%s\nprev_npu=%s\nprev_cci=%s\nprev_nppt=%s\n' "$@" > "$meta"
}
expired() {
	rc=0
	sh "$mock" "$@" || rc=$?
	[ "$rc" -eq 62 ]
	expect 800 auto 500
}

sh "$mock" apply 800 auto 500
# A writable PID file alone cannot arm a rollback without the snapshot.
mkdir "$meta"
if sh "$mock" arm-rollback 1 688 500 416 2>/dev/null; then
	echo 'trial armed without its snapshot' >&2
	exit 1
fi
rmdir "$meta"
expect 800 auto 500
echo 'PASS refusing a trial when the snapshot cannot be written'
expired rollback
for exp in broken 999 1000; do
	snapshot "$exp" 688 500 416
	expired rollback
	[ -f "$meta" ]
done
printf 'expires=1001\nprev_cci=auto\n' > "$meta"
expired rollback
snapshot 1001 900 sync 500
expired rollback
snapshot 1001 688 500 416
echo prev_npu=750 >> "$meta"
expired rollback
snapshot 1001 688 500 416
export LOSE_RACE=1
expired rollback
unset LOSE_RACE
[ ! -e "$meta" ]
snapshot 1001 688 500 416
sh "$mock" cancel-rollback
expired rollback
snapshot 1001 750 500 416
sh "$mock" rollback
expect 750 500 416
[ ! -e "$meta" ]
sh "$mock" rollback stock
expect 688 auto 416
echo 'PASS absent, expired, incomplete, invalid, contested, cancelled, active and stock rollback'

# Run the actual background worker, including its stock fallback.
for prev in 800 801; do
	if [ "$prev" = 800 ]; then
		set -- 800 auto 500
	else
		set -- 688 auto 416
	fi
	sh "$mock" apply 750 500 416
	sh "$mock" arm-rollback 1 "$prev" auto 500
	for i in 1 2 3 4 5; do
		sleep 1
		[ "$(cat "$tmp/npu_freq_mhz")" = "$1" ] && [ "$(cat "$tmp/cci_mode")" = "$2" ] &&
			[ "$(cat "$tmp/nppt_freq_mhz")" = "$3" ] && break
	done
	[ ! -e "$meta" ]
	expect "$@"
	if [ "$prev" = 800 ]; then
		expired rollback
	fi
done
echo 'PASS timer restoration, late manual rollback and automatic fallback'

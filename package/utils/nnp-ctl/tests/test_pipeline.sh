#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Host test: NNP_CTL_BIN=/path/to/nnp-ctl sh tests/test_pipeline.sh
set -eu

bin=${NNP_CTL_BIN:?set NNP_CTL_BIN to the native nnp-ctl binary}
tmp=$(mktemp -d)
trap 'rm -f "$tmp/text" "$tmp/out" "$tmp/err"; rmdir "$tmp"' EXIT

fail() {
	echo "test_pipeline: $* (status $rc)" >&2
	cat "$tmp/err" >&2
	exit 1
}

run_cli() {
	rc=0
	"$bin" "$@" >"$tmp/out" 2>"$tmp/err" || rc=$?
}

reject() {
	run_cli "$@"
	[ "$rc" -eq 2 ] && [ ! -s "$tmp/out" ] || fail "expected usage error for $*"
}

# Reaching the device query is sufficient on a build host without /dev/nnp.
valid_key() {
	run_cli trace --json "$@"
	if [ "$rc" -eq 0 ]; then
		grep -q '"stages": \[' "$tmp/out" || fail "expected stages for $*"
	elif [ "$rc" -eq 1 ] && [ ! -s "$tmp/out" ]; then
		case "$(cat "$tmp/err")" in
			'nnp-ctl trace: cannot open /dev/nnp'|'nnp-ctl trace requires Linux /dev/nnp') ;;
			*) fail "unexpected query failure for $*" ;;
		esac
	else
		fail "rejected valid key $*"
	fi
}

printf '%s\n' 'chip=0x9133 abi=2.4' >"$tmp/text"
run_cli pipeline --file "$tmp/text"
[ "$rc" -eq 0 ] && cmp "$tmp/text" "$tmp/out" || fail "text output changed"
reject pipeline --json --file "$tmp/text"
reject pipeline --file "$tmp/text" --json
if [ ! -e /dev/nnp ]; then
	run_cli pipeline --json
	[ "$rc" -eq 1 ] && [ ! -s "$tmp/out" ] || fail "no device for --json"
	grep -q -- '--json requires' "$tmp/err" || fail "missing JSON diagnostic"
fi

v4=192.0.2.1
v6=2001:db8::1
reject trace --sip "$v4" --dip "$v6"
reject trace --sip "$v6" --dip "$v4"
reject trace --ipv6 --sip "$v4" --dip 203.0.113.2
reject trace --dip 203.0.113.2 --sip "$v4" --ipv6
reject trace --sip "$v6" --sip "$v4" --dip 203.0.113.2
reject trace --sip "$v6" --dip "$v4" --dip 2001:db8::2
reject trace --sip "$v4" --sip "$v4" --dip 203.0.113.2
reject trace --sip "$v4"
reject trace --sip 256.0.0.1 --dip "$v4"
reject trace --sip 4294967297.0.2.1 --dip "$v4"
reject trace --sip 192.0.+2.1 --dip "$v4"
reject trace --sip 192.0.2. --dip "$v4"
reject trace --sip "$v6" --dip 2001:db8::1:
reject trace --sip "$v6" --dip 1:2:3:4:5:6:7::8
reject trace --sip ::1:2:3:4:5:6:7:8 --dip "$v6"
reject trace --sip 1:2:3:4:5:6:7:8: --dip "$v6"
valid_key --sip 255.255.255.255 --dip 192.0.2.0
valid_key --sip 1:2:3:4:5:6:7:: --dip 1:2:3:4:5:6:7:8

for flag in --sport --dport --vid --dscp --in-port --proto; do
	reject trace --sip "$v4" --dip 203.0.113.2 "$flag" 56x
	reject trace --sip "$v4" --dip 203.0.113.2 "$flag" -1
	reject trace --sip "$v4" --dip 203.0.113.2 "$flag" ""
done
reject trace --sip "$v4" --dip 203.0.113.2 --in-port 312
reject trace --sip "$v4" --dip 203.0.113.2 --in-port 64
reject trace --sip "$v4" --dip 203.0.113.2 --sport 65536
reject trace --sip "$v4" --dip 203.0.113.2 --dport 65536
reject trace --sip "$v4" --dip 203.0.113.2 --vid 4096
reject trace --sip "$v4" --dip 203.0.113.2 --dscp 64
reject trace --sip "$v4" --dip 203.0.113.2 --proto 256
reject trace --sip "$v4" --dip 203.0.113.2 --dport 4294967296

valid_key --sip "$v4" --dip 203.0.113.2 --in-port 0x38 --proto 6
valid_key --sip "$v4" --dip 203.0.113.2 --in-port 63 --proto 255 --sport 65535 --dport 65535 --vid 4095 --dscp 63
valid_key --sip "$v4" --dip 203.0.113.2 --proto tcp --sport 1234 --dport 443
valid_key --sip 0.0.0.0 --dip "$v4" --proto 0 --sport 0 --dport 0 --vid 0 --in-port 0 --dscp 0
valid_key --dip 2001:db8::2 --sip "$v6" --proto udp
valid_key --sip :: --dip "$v6" --ipv6

echo 'test_pipeline: OK'

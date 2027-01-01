#!/bin/sh
# SPDX-License-Identifier: MIT
# Exercise the diagnostic read path without querying or changing live rules.
set -eu

ctl="${1:-$(dirname "$0")/../root/usr/libexec/prism/prism-ctl}"
tmp="$(mktemp -d)"
trap 'rm -f "$tmp/helpers" "$tmp/out"; rmdir "$tmp"' EXIT
sed -n '/^diag_region_bypass() {/,/^}/p' "$ctl" > "$tmp/helpers"
. "$tmp/helpers"
sed -n '/^cmd_diag() {/,/^}/p' "$ctl" | grep -qx '[[:space:]]*diag_region_bypass' || {
	echo 'missing regional return summary in diag' >&2
	exit 1
}

CFG_BYPASS_CN=1 CFG_IPV6=1 CFG_NPU=0 CFG_DL_DIRECT=1
nft() {
	[ "$*" = '-t list chain inet prism prerouting' ] || return 2
	echo 'private error' >&2
	case "$mode" in
		unreadable) return 1 ;;
		other)
			printf 'table inet prism {\n\tchain output {\n'
			printf '\t\tip daddr @cn_v4 return\n\t\tip6 daddr @cn_v6 return\n\t}\n}\n'
			return 0 ;;
		empty) return 0 ;;
	esac
	printf 'table inet prism {\n\tchain prerouting {\n'
	printf '\t\ttype filter hook prerouting priority mangle; policy accept;\n'
	printf '\t\tip saddr @cn_v4 return\n\t\tip6 daddr @cn_v6_extra return\n'
	printf '\t\tip daddr @cn_v4 accept\n\t\tcounter comment "ip6 daddr @cn_v6 return"\n'
	case "$mode" in
		long) i=0; while [ "$i" -lt 70 ]; do echo '  counter'; i=$((i + 1)); done ;;
	esac
	case "$mode" in
		long|v4|partial|failed) printf '\t\tip daddr @cn_v4 return\n' ;;
	esac
	case "$mode" in
		long|v6|failed) printf '  ip6  daddr  @cn_v6  return  \n' ;;
	esac
	[ "$mode" != partial ] || return 0
	printf '\t}\n'
	if [ "$mode" = adjacent ]; then
		printf '\tchain output {\n\t\tip daddr @cn_v4 return\n\t\tip6 daddr @cn_v6 return\n\t}\n'
	fi
	printf '}\n'
	[ "$mode" != failed ]
}

check() {
	mode="$1"
	diag_region_bypass > "$tmp/out" 2>&1
	[ "$(cat "$tmp/out")" = "UCI bypass_cn=$4 ipv6=1 npu_offload=0 dl_direct=1
prerouting return rules (presence only) cn_v4=$2 cn_v6=$3" ] || {
		echo "unexpected $mode summary" >&2
		exit 1
	}
}

check long yes yes 1
check v4 yes no 1
check v6 no yes 1
check absent no no 1
check adjacent no no 1
for m in other empty unreadable partial failed; do
	check "$m" unknown unknown 1
done
# Configuration may differ from the current table. Print only known values.
CFG_BYPASS_CN=0
check long yes yes 0
CFG_BYPASS_CN=invalid
check absent no no unknown
echo 'PASS Prism prerouting return diagnostics'

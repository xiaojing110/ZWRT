#!/bin/sh
# SPDX-License-Identifier: MIT
# Run with sh. Use temporary files for both UCI and the init script.
set -eu

rpc="$(dirname "$0")/../root/usr/libexec/rpcd/luci.prism"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
sed -n '/^set_service_enabled() {/,/^}/p; /^service_action() {/,/^}/p' "$rpc" |
	sed 's|/etc/init.d/prism |init_service |g; s|/tmp/prism-uci\.|./prism-uci.|g' > "$tmp/functions"
cd "$tmp"
. ./functions

init_service() {
	echo "$1" >> calls
	[ "$fail" != init ]
}

uci() {
	[ "$1" = -q ] && shift
	case "$1" in
		changes)
			if [ "$fail" = pending ]; then echo "prism.config.mode='global'"; fi
			return 0 ;;
		get) cat enabled; return ;;
		-t) dir="$2"; shift 2 ;;
		*) return 1 ;;
	esac
	[ "$1" != "$fail" ] || return 1
	case "$1" in
		set) echo "${2#prism.config.enabled=}" > "$dir/prism" ;;
		commit) cp "$dir/prism" enabled ;;
		*) return 1 ;;
	esac
}

for act in start restart reload stop; do
	before=0; after=1
	if [ "$act" = stop ]; then before=1; after=0; fi
	for fail in none pending set commit init; do
		echo "$before" > enabled
		: > calls
		result="$(service_action "$act")"
		ok=false; expected="$before"; called=""
		case "$fail" in
			none) ok=true; expected="$after"; called="$act" ;;
			init) expected="$after"; called="$act" ;;
			*) if [ "$act" = stop ]; then called=stop; fi ;;
		esac
		case "$result" in
			*'"ok":'"$ok"',"action":"'"$act"'"'*) ;;
			*) echo "Unexpected $act result for $fail: $result" >&2; exit 1 ;;
		esac
		[ "$(cat enabled)" = "$expected" ]
		[ "$(cat calls)" = "$called" ]
		for dir in ./prism-uci.*; do [ ! -d "$dir" ]; done
	done
done
echo 'Prism service action persistence: PASS'

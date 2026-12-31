#!/bin/sh
# SPDX-License-Identifier: MIT
# Exercise the Mihomo DNS section with a simulated /etc/config/dhcp.
set -eu

ctl="${1:-$(dirname "$0")/../root/usr/libexec/prism/prism-ctl}"
tmp="$(mktemp -d)"
trap 'rm -f "$tmp/helpers" "$tmp/dns" "$tmp/config.yaml"; rmdir "$tmp"' EXIT
sed -n '/^escape_yaml_dq() {/,/^}/p; /^append_yaml_list_item() {/,/^}/p;
	/^append_yaml_fakeip_filter_item() {/,/^}/p; /^collect_mihomo_local_dns_names() {/,/^}/p;
	/^append_yaml_direct_policy_item() {/,/^}/p' "$ctl" > "$tmp/helpers"
sed -n '/^[[:space:]]*local local_dns_names=/,/^[[:space:]]*YAML_CRULES_FILE=/ {
	/YAML_CRULES_FILE=/!p
}' "$ctl" > "$tmp/dns"
. "$tmp/helpers"

config_load() { [ "$1" = dhcp ]; }
config_foreach() {
	case "$2" in
		dnsmasq)
			"$1" dm
			if [ "$multiple" = 1 ]; then "$1" second; fi ;;
		domain) "$1" host ;;
	esac
}
config_get() {
	local value="${4:-}"
	case "$2:$3" in
		dm:local) value="$suffix" ;;
		dm:server) value="$forward" ;;
		dm:server_LENGTH) if [ -n "$forward2" ]; then value=2; fi ;;
		dm:port) value="$port" ;;
		host:name) value="$record" ;;
		host:ip) value="192.0.2.3" ;;
	esac
	eval "$1=\$value"
}
config_get_bool() { config_get "$@"; }
config_list_foreach() {
	case "$2" in
		server) "$3" "$forward"; "$3" "$forward2" ;;
		cn_dns) "$3" "192.0.2.53" "$4" ;;
		proxy_dns) "$3" "tls://192.0.2.54" "$4" ;;
	esac
}

out="$tmp/config.yaml"
CFG_DNS_HIJACK=1 CFG_LOCAL_DNS_HIJACK=0 CFG_DNS_PORT=1053
CFG_MODE=rule CFG_BYPASS_CN=1 ACL_EFF_WAN_MODE=blacklist cn_dns_matcher=""
suffix=/lan/ record="" forward="" forward2="" multiple=0 port=53

generate() {
	: > "$out"
	. "$tmp/dns"
}
check() {
	local expected="$1" line="$2" n
	n=$(grep -Fxc "$line" "$out" || :)
	[ "$n" = "$expected" ] || {
		echo "expected $expected copies of '$line', got $n" >&2
		exit 1
	}
}

follow='  direct-nameserver-follow-policy: true'
loop='      - "127.0.0.1#DIRECT"'
generate
check 1 "$follow"
check 1 "$loop"
check 1 '    - "+.lan"'
check 1 '    "+.lan":'
check 1 '    "+.cn,+.china":'
check 1 '    - "tls://192.0.2.54"'
grep -A1 '^  direct-nameserver:$' "$out" | grep -Fxq '    - "192.0.2.53"'

suffix=""
generate
check 0 "$follow"
check 0 "$loop"
record=nas.home.arpa
generate
check 1 "$follow"
check 1 '    "nas.home.arpa":'

# A more specific upstream can forward a name under the local suffix back
# to Prism. Retain the existing suffix in the main resolver only.
suffix=/home.arpa/
forward="/sub.home.arpa/127.0.0.1#1053"
generate
check 0 "$follow"
check 1 '    "+.home.arpa":'
[ "$(collect_mihomo_local_dns_names)" = "+.home.arpa" ]
forward="/other.example/192.0.2.2#53"
generate
check 1 "$follow"
check 1 "$loop"
check 0 '    "nas.home.arpa":'

# A dnsmasq server may be a UCI list. Match the destination port only,
# including for conditional forwards and explicit source addresses.
suffix=/lan/
for forward2 in '127.0.0.2#1053' '/sub.lan/192.0.2.1#1053@br-lan' '/sub.lan/2001:db8::1#1053@br-lan'; do
	generate
	check 0 "$follow"
	check 1 '    "+.lan":'
	check 1 '    "nas.home.arpa":'
	[ "$(collect_mihomo_local_dns_names)" = "+.lan
nas.home.arpa" ]
done
forward2="/sub.lan/192.0.2.1#5353@192.0.2.3#1053"
generate
check 1 "$follow"
check 2 "$loop"

for setting in CFG_DNS_HIJACK=0 CFG_LOCAL_DNS_HIJACK=1 CFG_DNS_PORT=53 port=5353 multiple=1; do
	(
		export "$setting"
		generate
		check 0 "$follow"
		check 0 "$loop"
	)
done
echo 'PASS Mihomo local DIRECT DNS policy'

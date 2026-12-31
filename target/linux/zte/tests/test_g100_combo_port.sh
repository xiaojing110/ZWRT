#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# UCODE=/path/to/ucode sh target/linux/zte/tests/test_g100_combo_port.sh
# Uses a host ucode with the uci module. No devices or system config are used.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
script="$here/../base-files/etc/uci-defaults/06_g100-combo-port"
export UCODE="${UCODE:-ucode}"
G100_TMP="$(mktemp -d)"
export G100_TMP
trap 'rm -rf "$G100_TMP"' EXIT
cd "$G100_TMP"
mkdir config changes override net net/eth0 dt
printf 'eth0\0' >dt/label
export BOARD=zte,g100

sed -e 's|^\. /lib/functions\.sh$|board_name() { echo "$BOARD"; }|' \
    -e 's|^nppt=.*|nppt=dt|' -e 's|/sys/class/net|net|g' \
    -e 's|^ucode - |"$UCODE" - |' \
    -e 's|\.cursor()|.cursor(getenv("G100_TMP") + "/config", getenv("G100_TMP") + "/changes", getenv("G100_TMP") + "/override")|' \
    "$script" >port
grep -q 'cursor(getenv("G100_TMP")' port
if grep -qE 'cursor\(\)|/lib/functions.sh|/sys/class/net|/proc/device-tree' port; then
	echo "fixture paths did not match" >&2
	exit 1
fi

cat >network <<'EOF'

config device
	option name 'br-lan'
	option type 'bridge'
	list ports 'lan1'

config interface 'wan'
	option device 'lan5'
	option proto 'dhcp'
	option metric '19'

config interface 'wan6'
	option device 'lan5'
	option proto 'dhcpv6'

EOF
cat >system <<'EOF'

config led 'led_sfp'
	option sysfs 'green:sfp'
	option trigger 'netdev'
	option dev 'lan5'
	option mode 'link tx rx'

EOF

# Compare the entire configuration twice, including all unrelated options.
check() {
	cp config/network expected-network
	cp config/system expected-system
	case "$2" in
	both|network) sed "s/device 'lan5'/device 'eth0'/" config/network >expected-network ;;
	esac
	case "$2" in
	both|led) sed "s/dev 'lan5'/dev 'eth0'/" config/system >expected-system ;;
	esac
	for pass in 1 2; do
		sh port
		cmp expected-network config/network
		cmp expected-system config/system
	done
	echo "PASS $1"
}

# Failed second set and a pre-existing UCI delta must never commit half a pair.
retry() {
	if sh "$2"; then
		echo "expected $1 to leave the defaults script for retry" >&2
		exit 1
	fi
	cmp network config/network
	cmp system config/system
	echo "PASS $1"
}
cp network config/network
cp system config/system
sed "s/'wan6', 'device'/'missing', 'device'/" port >fail
retry second-set fail
[ ! -s changes/network ]
printf "network.wan.metric='42'\n" >pending
cp pending changes/network
retry pending port
cmp pending changes/network
rm changes/network
rmdir net/eth0
retry no-eth0 port
mkdir net/eth0
check kept both
cp system config/system
check led-retry led

cp network config/network
cp system config/system
BOARD=zte,g100s-17n3
check other-board skip
BOARD=zte,g100
printf 'lan5\0' >dt/label
check old-dt skip
printf 'eth0\0' >dt/label
touch dt/zte,default-wan
check dt-wan skip
rm dt/zte,default-wan
mkdir net/lan5
check old-device skip
rmdir net/lan5

sed '/config interface/,$d' network >config/network
printf "\tlist ports 'eth0'\n" >>config/network
check fresh skip
for port in eth0 eth0.20 lan5:t 'lan2 eth0'; do
	sed "s/ports 'lan1'/ports '$port'/" network >config/network
	check "conflict-$port" skip
done
sed "/'wan6'/,\$s/'lan5'/'@wan'/" network >config/network
check custom-wan6 skip
sed "/'wan6'/,\$d" network >config/network
check single-wan skip
sed "/'wan'/a\\	option ifname 'uplink'" network >config/network
check custom-ifname skip
sed "s/'dhcp'/'pppoe'/;s/ports 'lan1'/ports 'eth01'/" network >config/network
sed "s/'netdev'/'timer'/" system >config/system
check keep-options network
cp network config/network
sed 's/led_sfp/led_g100_sfp/;s/green:sfp/g100:sfp/' system >config/system
check defer-obsolete-led network

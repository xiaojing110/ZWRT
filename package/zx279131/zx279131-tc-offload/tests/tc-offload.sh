#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Run with sh tests/tc-offload.sh. Add --netns for a Linux tc/dummy smoke test.
set -eu
helper=$(cd "$(dirname "$0")/.." && pwd)/files/usr/sbin/zx279131-tc-offload
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
export ETHTOOL="$tmp/ethtool" DEBUG_STATUS="$tmp/no-debugfs"
printf '%s\n' '#!/bin/sh' 'echo "hw-tc-offload: on"' > ethtool
chmod +x ethtool

if [ "${1:-}" = --netns ]; then
	# Only ethtool is stubbed. The dummy device rejects skip_sw.
	TC=$(which tc) # Some BusyBox test shells also provide a minimal tc applet.
	export TC LC_ALL=C
	unshare -Urnm -- sh -eu -s -- "$helper" <<'NS'
mount --make-rprivate /
mount -t sysfs sysfs /sys
ip link add tc-in type dummy
ip link add tc-out type dummy
"$TC" qdisc add dev tc-in clsact
for n in 1 2; do
	"$TC" filter add dev tc-in ingress protocol ip pref 100 flower skip_hw \
		src_ip "192.0.2.$n" action pass
done
"$TC" filter show dev tc-in ingress > before
[ "$(grep -c 'src_ip ' before)" -eq 2 ]
for pref in 100 101; do
	if sh "$1" add tc-in tc-out tcp 192.0.2.3 192.0.2.4 80 443 pref "$pref" \
		src-mac 02:00:00:00:00:01 dst-mac 02:00:00:00:00:02 > out 2>&1; then
		exit 1
	fi
	case "$pref" in
	100) grep -q 'in use' out ;;
	101) grep -q 'Operation not supported' out ;;
	esac
	"$TC" filter show dev tc-in ingress > after
	cmp before after
done
NS
	echo "PASS real tc in a private network namespace"
	exit 0
fi

export TC="$tmp/tc" mode=ok
cat > tc <<'MOCK'
#!/bin/sh
echo "$*" >> calls
case "$1 $2" in
"qdisc show") [ "$mode" = no_clsact ] || echo 'qdisc clsact ffff:' ;;
"filter show")
	if [ "$mode" = busy ] || [ -f added ]; then
		printf 'filter protocol ip flower chain 0 handle 0x2\n  in_hw\n'
	elif [ "$mode" = unreadable ]; then
		exit 2
	fi ;;
"filter add") [ "$mode" != rejected ] || exit 2; touch added ;;
"filter get")
	[ -f added ] || exit 2
	case "$mode" in
	get_failed) exit 2 ;;
	empty) ;;
	action) printf '  not_in_hw\n\taction order 1: mirred\n\t  in_hw\n' ;;
	ok) printf '  in_hw in_hw_count 1\n' ;;
	*) printf '  %s\n' "$mode" ;;
	esac ;;
"filter del") ;;
*) exit 2 ;;
esac
MOCK
chmod +x tc

run() { : > calls; rm -f added; sh "$helper" "$@" > out 2>&1; }
add() {
	run add lo lo tcp 192.0.2.1 192.0.2.2 80 443 \
		src-mac 02:00:00:00:00:01 dst-mac 02:00:00:00:00:02 "$@"
}
reject() {
	if "$@" || grep -Eq '^installed ' out || grep -Eq '^(filter del|qdisc replace)' calls; then
		cat calls out >&2
		exit 1
	fi
}

run --help
grep -q 'del lan1 100' out
add
grep -q '^installed pref 100 ' out
grep -q '^filter add dev lo ingress protocol ip pref 100 handle 1 flower skip_sw ' calls
grep -qx 'filter get dev lo ingress protocol ip pref 100 handle 1 flower' calls
for mode in busy unreadable no_clsact; do reject add; [ ! -f added ]; done
mode=rejected
reject add
grep -q '^filter add ' calls
for mode in get_failed empty not_in_hw in_hw_count action; do
	reject add
	grep -qx 'filter get dev lo ingress protocol ip pref 100 handle 1 flower' calls
done
mode=in_hw
for pref in 1 65535; do add pref "$pref"; grep -q "^installed pref $pref " out; done
for pref in '' 0 65536 -1 12x; do
	reject add pref "$pref"; [ ! -s calls ]
	reject run del lo "$pref"; [ ! -s calls ]
done
for dev in '' . .. lo/; do reject run del "$dev" 100; [ ! -s calls ]; done
run del lo 0100
grep -qx 'filter del dev lo ingress pref 100' calls
echo "PASS tc-offload CLI"

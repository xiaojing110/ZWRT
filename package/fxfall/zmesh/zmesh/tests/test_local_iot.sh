#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Feed the real compiler, store and local-plan writer to both UCI appliers.
# UCODE=/path/to/ucode [UCODE_LIB=/path/to/lib] sh tests/test_local_iot.sh
set -eu
cd "$(dirname "$0")/.."
S="$PWD/files"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
gc=-Wl,--gc-sections
[ "$(uname -s)" != Darwin ] || gc=-Wl,-dead_strip
cat > "$T/plan.c" <<'EOF'
#include "zmesh_reconcile.h"
#include "zmeshd_internal.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv)
{
	struct zmeshd_state *st = calloc(1, sizeof(*st));
	char path[192];
	struct zmesh_node_plan plan;
	assert(st && argc == 2);
	st->mgmt = zmesh_mgmt_create();
	assert(zmesh_mgmt_reload_file(st->mgmt, "desired.json") == ZMESH_OK);
	strcpy(st->run_dir, ".");
	st->bh_policy = !strcmp(argv[1], "wireless") ? ZMESH_BH_MODE_WIRELESS :
			!strcmp(argv[1], "auto") ? ZMESH_BH_MODE_AUTO : ZMESH_BH_MODE_WIRED;
	assert(zmesh_reconcile_write_local_plan(st, path, sizeof(path)));
	/* Policy-only reloads need a new local apply, also for unchanged SSIDs. */
	zmesh_reconcile_build_node_plan(st, NULL, 0xffffffffU, &plan);
	const uint32_t hash = plan.hashes[ZMESH_DOM_VAP_PLAN];
	assert(hash != 0);
	st->bh_policy = st->bh_policy ? ZMESH_BH_MODE_WIRED : ZMESH_BH_MODE_AUTO;
	zmesh_reconcile_build_node_plan(st, NULL, 0xffffffffU, &plan);
	assert(plan.hashes[ZMESH_DOM_VAP_PLAN] != hash);
	zmesh_mgmt_destroy(st->mgmt);
	free(st);
	return 0;
}
EOF
"${CC:-cc}" -std=gnu11 -ffunction-sections -fdata-sections "$gc" -Iinclude -Isrc/daemon \
	"$T/plan.c" src/common/zmesh_common.c src/common/zmesh_json.c src/common/zmesh_crypto.c \
	src/daemon/zmesh_mgmt_store.c src/daemon/zmesh_reconcile.c -o "$T/plan"
cd "$T"
export ZMESH_UCI_CONFDIR="$PWD" ZMESH_DRY_RUN=1 ZMESH_QOS_HOOK="$PWD/none"
export ZMESH_SCHED_JSON="$PWD/none" ZMESH_LOCAL_MAC=02:00:00:00:00:01 ZMESH_WIFI_WAIT_FILE="$PWD/wait"
export ZMESH_FT_RUNTIME_JSON="$PWD/none" ZMESH_CLUSTER_STATE_JSON="$PWD/none"
uc() {
	script="$1"; shift
	LD_LIBRARY_PATH="${UCODE_LIB:-}" "${UCODE:-ucode}" "$S/$script.uc" "$@"
}
sync_wifi() { uc sync-local-wifi --no-reload; }
apply() { uc apply-local-ac --plan local_effective_plan.json; }
compile() {
	uc zmesh-compile-cfg --out desired.json
	./plan "$policy"
}
config() {
	policy="$1"
	cat > zmesh <<EOF
config zmesh 'global'
	option enabled '1'
	option role 'controller'
	option onboard_state 'configured'
	option roam_11r '0'
	option ssid 'Main'
	option encryption 'psk2'
	option passphrase 'test-main-1234'
	option smart_connect '0'
	option ssid_5g 'Main_5G'
	option encryption_5g 'psk2'
	option passphrase_5g 'test-main-5g'
	option backhaul_policy '$policy'
	option iot_enabled '$2'
	option iot_ssid 'Main_IoT'
	option iot_key 'test-iot-1234'
EOF
}
ap() {
	printf "\nconfig wifi-iface '%s'\n\toption device '%s'\n\toption network 'lan'\n\toption mode 'ap'\n\toption ssid '%s'\n\toption encryption 'psk2'\n\toption key 'untouched-key'\n" "$1" "$2" "$3" >> wireless
}
opt() {
	awk -v sec="'$1'" -v key="$2" '
		$1 == "config" { here = ($3 == sec) }
		here && $1 == "option" && $2 == key { gsub(/\047/, "", $3); print $3 }
	' wireless
}
check() { [ "$2" = "$3" ] || { echo "FAIL $1: got '$2', expected '$3'"; exit 1; }; }
count() { check "$1" "$(grep -c "option ssid '$1'" wireless || true)" "$2"; }

# Split-band profiles in the compiler must also survive the daemon store.
(
	mkdir split
	cp plan split/
	cd split
	export ZMESH_UCI_CONFDIR="$PWD"
	policy=wired
	cat > zmesh <<'EOF'
config zmesh 'global'
	option ssid '1234567890123456789012345678家'
	option encryption 'psk2'
	option passphrase 'example-main'
	option smart_connect '0'
EOF
	compile
	show_split() {
		LD_LIBRARY_PATH="${UCODE_LIB:-}" "${UCODE:-ucode}" -e '
			const cfg = json(require("fs").readfile("desired.json"));
			const five = cfg.profiles[1] || {};
			const high = cfg.profiles[2] || {};
			print(join(" ", cfg.groups[0].profiles), "|", five.ssid, "|", five.bands);
			if (high.id)
				print("|", high.ssid, "|", high.bands, "|", high.encryption, "|", length(high.passphrase));
		'
	}
	check "derived 5G name" "$(show_split)" "corp_main corp_5g|1234567890123456789012345678-5G|5g 5gh 6g"
	cp zmesh main-only
	cat >> zmesh <<'EOF'
	option encryption_5g 'none'
	option ssid_5gh 'High'
	option encryption_5gh 'psk2'
EOF
	check_inherited() {
		compile
		EXPECTED_HIGH="$1" LD_LIBRARY_PATH="${UCODE_LIB:-}" "${UCODE:-ucode}" -e '
			const p = json(require("fs").readfile("desired.json")).profiles;
			assert(p[1].encryption == "none" && !length(p[1].passphrase));
			assert(p[2].encryption == "psk2" && p[2].passphrase == getenv("EXPECTED_HIGH"));
		'
	}
	check_inherited 'example-main'
	echo " option passphrase_5g 'legacy-five'" >> zmesh
	check_inherited 'legacy-five'
	sed -e "s/option passphrase 'example-main'/option passphrase ''/" main-only > zmesh
	echo " option key 'legacy-main'" >> zmesh
	compile
	LD_LIBRARY_PATH="${UCODE_LIB:-}" "${UCODE:-ucode}" -e '
		const p = json(require("fs").readfile("desired.json")).profiles;
		assert(p[0].passphrase == "legacy-main" && p[1].passphrase == "legacy-main");
	'
	echo " option encryption 'none'" >> zmesh
	compile
	LD_LIBRARY_PATH="${UCODE_LIB:-}" "${UCODE:-ucode}" -e '
		const p = json(require("fs").readfile("desired.json")).profiles;
		assert(!length(p[0].passphrase) && !length(p[1].passphrase));
	'
	cp main-only zmesh
	cat >> zmesh <<'EOF'
	option ssid_5g 'Five'
	option ssid_5gh 'High'
	option key_5gh 'example-high'
	option encryption_5gh 'psk2'
EOF
	compile
	check "high band" "$(show_split)" "corp_main corp_5g corp_5gh|Five|5g|High|5gh 6g|psk2|12"
	sed -i "s/encryption_5gh 'psk2'/encryption_5gh 'none'/" zmesh
	compile
	check "open high band" "$(show_split)" "corp_main corp_5g corp_5gh|Five|5g|High|5gh 6g|none|0"
	# The old 5g ID covered both upper bands, including in explicit groups.
	# A normal compile must never edit UCI. Migration runs at upgrade only.
	cp zmesh tri
	cat >> zmesh <<'EOF'
config ap_group 'default'
	list profiles 'corp_main'
	list profiles 'corp_5g'
config ap_group 'low'
	list profiles 'corp_main'
config ap_group 'upper'
	option profiles 'unavailable corp_5g'
config ap_group 'empty'
EOF
	cp zmesh unmigrated
	compile
	cmp unmigrated zmesh
	check "separate upper band present" "$(uc zmesh-compile-cfg --migrate-flat-groups)" split
	compile
	check "legacy default binding" "$(show_split)" "corp_main corp_5g corp_5gh|Five|5g|High|5gh 6g|none|0"
	LD_LIBRARY_PATH="${UCODE_LIB:-}" "${UCODE:-ucode}" -e '
		const c = require("uci").cursor(getenv("ZMESH_UCI_CONFDIR"));
		assert(join(" ", c.get("zmesh", "low", "profiles")) == "corp_main");
		assert(join(" ", c.get("zmesh", "upper", "profiles")) == "unavailable corp_5g corp_5gh");
		assert(c.get("zmesh", "empty", "profiles") == null);
	'
	cp zmesh migrated
	uc zmesh-compile-cfg --migrate-flat-groups >/dev/null
	cmp migrated zmesh
	cp unmigrated zmesh
	printf "config ap_group 'manual'\n list profiles 'corp_5gh'\n" >>zmesh
	uc zmesh-compile-cfg --migrate-flat-groups >/dev/null
	LD_LIBRARY_PATH="${UCODE_LIB:-}" "${UCODE:-ucode}" -e '
		const c = require("uci").cursor(getenv("ZMESH_UCI_CONFDIR"));
		assert(join(" ", c.get("zmesh", "default", "profiles")) == "corp_main corp_5g");
		assert(c.delete("zmesh", "manual") && c.commit("zmesh"));
	'
	cp zmesh single
	uc zmesh-compile-cfg --migrate-flat-groups >/dev/null
	cmp single zmesh
	cp unmigrated zmesh
	printf "config wlan_profile 'disabled'\n option enabled '0'\n" >>zmesh
	cp zmesh real
	check "never migrate explicit profiles" "$(uc zmesh-compile-cfg --migrate-flat-groups)" ""
	cmp real zmesh
	cp tri zmesh
	cat >> zmesh <<'EOF'
	option guest_enabled '1'
	option guest_ssid 'Visitor'
	option iot_enabled '1'
	option iot_ssid 'IoT'
EOF
	for n in 1 2 3 4; do
		printf "config bss 'bss_%s'\n option ssid 'Extra%s'\n option encryption 'none'\n" "$n" "$n" >> zmesh
	done
	compile
	check "legacy full profile set" "$(show_split)" "corp_main corp_5g guest_net iot_net bss_1 bss_2 bss_3 bss_4|Five|5g 5gh 6g|Visitor|2g 5g|none|0"
	printf "config ap_group 'default'\n list profiles 'corp_5g'\n" >>zmesh
	cp zmesh full
	check "no phantom binding on overflow" "$(uc zmesh-compile-cfg --migrate-flat-groups)" ""
	cmp full zmesh

	# The upgrade uses the same synthesized profiles as the normal compiler.
	# Creating the first real profile must not discard any of the others.
	materialize() {
		uc zmesh-compile-cfg --materialize-flat >/dev/null
		cp zmesh once
		uc zmesh-compile-cfg --materialize-flat >/dev/null
		cmp once zmesh
		compile
		LD_LIBRARY_PATH="${UCODE_LIB:-}" "${UCODE:-ucode}" -e '
			const cfg = json(require("fs").readfile("desired.json"));
			assert(cfg.flat === false);
			const c = require("uci").cursor(getenv("ZMESH_UCI_CONFDIR"));
			assert(c.get("zmesh", "corp_main") == "wlan_profile");
		'
	}
	# Guest/IoT may be enabled before the user has completed Quick Setup.
	# A real, disabled corp_main would reserve the name and block that setup.
	for kind in guest iot; do
		cat > zmesh <<EOF
config zmesh 'global'
	option ssid 'ZMesh'
	option encryption 'sae-mixed'
	option passphrase ''
	option ${kind}_enabled '1'
	option ${kind}_ssid 'Separate'
	option ${kind}_key 'separate-key'
EOF
		cp zmesh initial
		uc zmesh-compile-cfg --materialize-flat >/dev/null
		cmp initial zmesh
		uc zmesh-compile-cfg --out desired.json
		KIND="$kind" LD_LIBRARY_PATH="${UCODE_LIB:-}" "${UCODE:-ucode}" -e '
			const cfg = json(require("fs").readfile("desired.json"));
			const aux = cfg.profiles[1];
			assert(cfg.flat && !cfg.profiles[0].enabled && aux.kind == getenv("KIND"));
			assert(aux.enabled && aux.ssid == "Separate" && aux.passphrase == "separate-key");
		'
	done
	# An intentionally open primary with the stock name is configured.
	sed "s/encryption 'sae-mixed'/encryption 'none'/" initial > zmesh
	materialize
	LD_LIBRARY_PATH="${UCODE_LIB:-}" "${UCODE:-ucode}" -e '
		const cfg = json(require("fs").readfile("desired.json"));
		assert(cfg.profiles[0].enabled && cfg.profiles[0].encryption == "none");
	'
	cat >> zmesh <<'EOF'
config wlan_profile 'disabled_staff'
	option enabled '0'
	option ssid 'Staff'
EOF
	cp zmesh with-disabled
	uc zmesh-compile-cfg --materialize-flat >/dev/null
	cmp with-disabled zmesh

	# The simple settings and sync-local-wifi prefer key, even when an
	# older passphrase option exists. Check the plan on both sides of migration.
	check_keys() {
		uc zmesh-compile-cfg --out desired.json
		PREFERRED="$preferred" LD_LIBRARY_PATH="${UCODE_LIB:-}" "${UCODE:-ucode}" -e '
			const p = {};
			for (let row in json(require("fs").readfile("desired.json")).profiles)
				p[row.id] = row;
			for (let id in [ "guest_net", "iot_net", "bss_1", "bss_2", "bss_3" ])
				assert(p[id].encryption == "psk2");
			assert(p.guest_net.passphrase == (getenv("PREFERRED") || "guest-alias"));
			assert(p.iot_net.passphrase == (getenv("PREFERRED") || "iot-alias"));
			assert(p.bss_1.passphrase == "valid-test-key");
			assert(p.bss_2.passphrase == "bss-preferred");
			assert(p.bss_3.passphrase == "bss-alias");
		'
	}
	for preferred in '' preferred-key; do
		cp main-only zmesh
		cat >> zmesh <<EOF
	option guest_enabled '1'
	option guest_ssid 'Guest'
	option guest_key '$preferred'
	option guest_passphrase 'guest-alias'
	option iot_enabled '1'
	option iot_ssid 'IoT'
	option iot_key '$preferred'
	option iot_passphrase 'iot-alias'
config bss 'bss_1'
	option ssid 'Extra'
	option encryption 'psk2'
	option passphrase ''
	option key 'valid-test-key'
config bss 'bss_2'
	option ssid 'Extra2'
	option encryption 'psk2'
	option passphrase 'obsolete-key'
	option key 'bss-preferred'
config bss 'bss_3'
	option ssid 'Extra3'
	option encryption 'psk2'
	option passphrase 'bss-alias'
	option key ''
EOF
		check_keys
		materialize
		check_keys
	done

	cp full zmesh
	materialize
	LD_LIBRARY_PATH="${UCODE_LIB:-}" "${UCODE:-ucode}" -e '
		const cfg = json(require("fs").readfile("desired.json"));
		const c = require("uci").cursor(getenv("ZMESH_UCI_CONFDIR"));
		assert(length(cfg.profiles) == 8 && c.get("zmesh", "bss_4") == "wlan_profile");
		assert(c.get("zmesh", "corp_5g", "bands") == "5g 5gh 6g");
		assert(join(" ", cfg.groups[0].profiles) == "corp_5g");
	'
	cp tri zmesh
	materialize
	check "created default" "$(show_split)" "corp_main corp_5g corp_5gh|Five|5g|High|5gh 6g|none|0"
	cp unmigrated zmesh
	materialize
	check "expanded legacy default" "$(show_split)" "corp_main corp_5g corp_5gh|Five|5g|High|5gh 6g|none|0"
	LD_LIBRARY_PATH="${UCODE_LIB:-}" "${UCODE:-ucode}" -e '
		const c = require("uci").cursor(getenv("ZMESH_UCI_CONFDIR"));
		assert(join(" ", c.get("zmesh", "low", "profiles")) == "corp_main");
		assert(join(" ", c.get("zmesh", "upper", "profiles")) == "unavailable corp_5g corp_5gh");
		assert(c.get("zmesh", "empty", "profiles") == null);
		assert(c.get("zmesh", "corp_5gh", "passphrase") == null);
	'
	cp single zmesh
	materialize
	check "deliberate single band" "$(show_split)" "corp_main corp_5g|Five|5g|High|5gh 6g|none|0"
	cp main-only zmesh
	materialize
	check "shared upper bands" "$(show_split)" "corp_main corp_5g|1234567890123456789012345678-5G|5g 5gh 6g"
	cp main-only zmesh
	cat >> zmesh <<'EOF'
	option default_group 'east'
	option encryption_5g 'none'
	option passphrase_5g 'legacy-five'
	option ssid_5gh 'High'
	option encryption_5gh 'psk2'
config ap_group 'east'
	list profiles 'corp_5g'
EOF
	materialize
	check_inherited 'legacy-five'
	check "custom default" "$(show_split)" "corp_5g corp_5gh|1234567890123456789012345678-5G|5g|High|5gh 6g|psk2|11"
	cp real zmesh
	uc zmesh-compile-cfg --materialize-flat >/dev/null
	cmp real zmesh
	cp tri zmesh
	printf "\nconfig ap_group 'corp_5gh'\n list profiles 'corp_5g'\n" >> zmesh
	cp zmesh conflict
	if uc zmesh-compile-cfg --materialize-flat >/dev/null 2>&1; then
		echo 'FAIL occupied section ID'; exit 1
	fi
	cmp conflict zmesh
)

# The split corp_5g profile must not also claim the second 5 GHz radio. Test the
# real appliers as well as the masks and group bindings in desired.json.
(
	mkdir radios
	cp plan radios/
	cd radios
	export ZMESH_UCI_CONFDIR="$PWD"
	tri_setup() {
		config wired 0
		cat > wireless <<'EOF'
config wifi-device 'radio0'
	option band '2g'
config wifi-device 'radio1'
	option band '5g'
config wifi-device 'radio2'
	option band '5g'
config wifi-device 'radio3'
	option band '6g'
EOF
		ap default_radio0 radio0 User
		ap default_radio1 radio1 LowUser
		ap default_radio2 radio2 HighUser
		ap default_radio3 radio3 SixUser
	}
	check_bands() {
		check "2g" "$(opt default_radio0 ssid)" Main
		check "first 5g" "$(opt default_radio1 ssid)" Main_5G
		check "second 5g" "$(opt default_radio2 ssid)" "$1"
		check "6g" "$(opt default_radio3 ssid)" "$2"
		check "no duplicate AP" "$(grep -c '^config wifi-iface ' wireless)" 4
	}
	for mode in flat ac; do
		tri_setup
		printf "\toption ssid_5gh 'High'\n" >> zmesh
		if [ "$mode" = ac ]; then
			uc zmesh-compile-cfg --materialize-flat
		fi
		compile; sync_wifi; apply
		check_bands High High
		apply; sync_wifi
		check_bands High High
	done
	# Disable just the higher-band profile, then bring it back.
	for enabled in 0 1; do
		ENABLED="$enabled" LD_LIBRARY_PATH="${UCODE_LIB:-}" "${UCODE:-ucode}" -e '
			const c = require("uci").cursor(getenv("ZMESH_UCI_CONFDIR"));
			assert(c.set("zmesh", "corp_5gh", "enabled", getenv("ENABLED")));
			assert(c.commit("zmesh"));
		'
		compile; sync_wifi; apply
		if [ "$enabled" = 0 ]; then
			check_bands HighUser SixUser
		else
			check_bands High High
		fi
	done
	# An explicit group can also leave the upper-band profile unassigned.
	LD_LIBRARY_PATH="${UCODE_LIB:-}" "${UCODE:-ucode}" -e '
		const c = require("uci").cursor(getenv("ZMESH_UCI_CONFDIR"));
		assert(c.set("zmesh", "default", "profiles", [ "corp_main", "corp_5g" ]));
		assert(c.commit("zmesh"));
	'
	compile; apply; sync_wifi
	check_bands HighUser SixUser
	# Without a dedicated high profile, the compiler covers all upper bands.
	tri_setup
	uc zmesh-compile-cfg --materialize-flat
	compile; sync_wifi; apply
	check_bands Main_5G Main_5G
	# A tagged legacy BSS selecting 5 GHz has always used both radios.
	check_tagged() {
		compile; sync_wifi; apply
		WANT="$1" LD_LIBRARY_PATH="${UCODE_LIB:-}" "${UCODE:-ucode}" -e '
			const c = require("uci").cursor(getenv("ZMESH_UCI_CONFDIR"));
			const devices = [];
			c.foreach("wireless", "wifi-iface", (s) => {
				if (s.ssid != "Equipment")
					return;
				assert(s.network == "zmesh_vlan_20" && s.key == "equipment-pw");
				assert(s.isolate == "1");
				push(devices, s.device);
			});
			assert(join(" ", sort(devices)) == getenv("WANT"));
		'
	}
	for band in 5g both 2g; do
		tri_setup
		printf "\nconfig bss 'equipment'\n\toption ssid 'Equipment'\n\toption encryption 'psk2'\n\toption key 'equipment-pw'\n\toption band '%s'\n\toption vlan_id '20'\n\toption isolate '1'\n" "$band" >>zmesh
		case "$band" in
			5g) want="radio1 radio2" ;;
			both) want="radio0 radio1 radio2" ;;
			2g) want="radio0" ;;
		esac
		check_tagged "$want"
		# The AC path must keep its active credential when both aliases exist.
		sed -i "s/option key 'equipment-pw'/option key 'legacy-pw'/" zmesh
		printf "\toption passphrase 'equipment-pw'\n" >>zmesh
		check_tagged "$want"
		uc zmesh-compile-cfg --materialize-flat
		check_tagged "$want"
	done
	# Preserve separate, manually defined AC networks that also use 5g.
	tri_setup
	cat >>zmesh <<'EOF'
config wlan_profile 'office'
	option ssid 'Office'
	option encryption 'psk2'
	option passphrase 'office-test-5g'
	option bands '5g'
EOF
	compile; apply; sync_wifi
	count Office 2
	check "office low" "$(opt default_radio1 ssid)" Office
	check "office high" "$(opt default_radio2 ssid)" Office
	# Sharing the reserved name alone must not narrow a different profile.
	for kind in primary extra; do
		tri_setup
		vid=0
		[ "$kind" != primary ] || vid=20
		cat >>zmesh <<EOF
config wlan_profile 'corp_5g'
	option kind '$kind'
	option vlan_id '$vid'
	option ssid 'Custom'
	option passphrase 'custom-test-5g'
	option encryption 'psk2'
	option bands '5g'
EOF
		compile; apply; sync_wifi
		count Custom 2
	done
)

# A borrowed AP's FT key-holder lists and ACL belong to the user on release.
# Start directly in AC mode, without an earlier simple sync saving the lists.
(
	mkdir borrowed
	cp plan borrowed/
	cd borrowed
	export ZMESH_UCI_CONFDIR="$PWD"
	values() {
		awk -v k="$1" '
			$1 == "config" { here = ($3 == "\047default_radio0\047") }
			here && ($1 == "option" || $1 == "list") && $2 == k {
				gsub(/\047/, "", $3); print $1, $3
			}
		'
	}
	for path in disabled agent fttr flat absent equal edit reapply; do
		printf "config wifi-device 'radio0'\n\toption band '2g'\n" > wireless
		ap default_radio0 radio0 User
		if [ "$path" != absent ]; then
			cat >> wireless <<'EOF'
	option ieee80211r '1'
	list r0kh 'original-0a'
	list r0kh 'original-0b'
	list r1kh 'original-1'
	option macfilter 'allow'
	list maclist '02:00:00:00:00:11'
	list maclist '02:00:00:00:00:12'
EOF
		fi
		acl=deny
		[ "$path" != equal ] || acl=allow
		config wired 0
		cat >> zmesh <<EOF
	option acl_mode '$acl'
	list acl_mac '02:00:00:00:00:11'
	list acl_mac '02:00:00:00:00:12'

config wlan_profile 'office'
	option ssid 'Office'
	option passphrase 'test-office-key'
	option encryption 'sae'
	option roam_11r '1'
	option bands '2g'
EOF
		[ "$path" = equal ] || sed -i "s/00:12'/00:13'/" zmesh
		expected_acl="option $acl"
		if [ "$path" = disabled ]; then
			sed -i '/option acl_mode /d; /list acl_mac /d' zmesh
			expected_acl=''
		fi
		cp wireless before
		compile; sync_wifi; apply; apply
		check "$path AC" "$(opt default_radio0 ssid)" Office
		check "$path ACL" "$(values macfilter < wireless)" "$expected_acl"
		case "$(values r0kh < wireless)" in 'list ff:'*) ;; *) echo "FAIL $path FT-SAE"; exit 1 ;; esac
		case "$path" in
		disabled)
			printf "\toption enabled '0'\n" >> zmesh
			compile; sync_wifi; apply ;;
		agent)
			sed -i "s/role 'controller'/role 'agent'/" zmesh
			sync_wifi ;;
		fttr)
			sed -i "/config zmesh 'global'/a\\
	option fttr_slave '1'" zmesh
			sync_wifi ;;
		flat)
			config wired 0; compile; sync_wifi; apply
			check "simple AP" "$(opt default_radio0 ssid)" Main
			uc sync-local-wifi --restore --no-reload ;;
		*)
			if [ "$path" = edit ] || [ "$path" = reapply ]; then
				# Delete one list, edit another and remove just one ACL entry.
				sed -i "/list r0kh /d; s/list r1kh .*/list r1kh 'edited'/; /list maclist .*00:1[23]'/d" wireless before
				[ "$path" != reapply ] || apply
			fi
			uc sync-local-wifi --restore --no-reload ;;
		esac
		for field in r0kh r1kh macfilter maclist; do
			[ "$(values "$field" < wireless)" = "$(values "$field" < before)" ] ||
				{ echo "FAIL $path: did not restore $field"; exit 1; }
			[ -z "$(values "zmesh_orig_$field" < wireless)$(values "zmesh_set_$field" < wireless)" ] ||
				{ echo "FAIL $path: stale marks on $field"; exit 1; }
		done
	done
)

for r in 0:2g 1:5g; do
	printf "config wifi-device 'radio%s'\n\toption band '%s'\n\n" "${r%:*}" "${r#*:}" >> wireless
done
ap custom radio0 Other
ap default_radio0 radio0 User
ap default_radio1 radio1 User5
ap zmesh_ac_2_radio0 radio0 Main_IoT
for policy in wired auto wireless wired; do
	config "$policy" 1
	printf "\nconfig wlan_profile 'draft'\n\toption ssid '   '\n" >> zmesh
	compile
	for round in 1 2; do
		sync_wifi; apply
		count Main 1; count Main_5G 1; count Main_IoT 1
		check owner "$(opt zmesh_iot_radio0 ssid)" Main_IoT
		check custom "$(opt custom key)" untouched-key
		wds=1; [ "$policy" != wired ] || wds=''
		check "$policy" "$(opt default_radio0 wds)" "$wds"
		check "$policy" "$(opt default_radio1 wds)" "$wds"
		check "IoT WDS" "$(opt zmesh_iot_radio0 wds)" ''
	done
done
# A migrated or user-defined iot_net must keep its own VLAN and credentials.
for policy in wireless wired; do
	config "$policy" 1
	cat >> zmesh <<'EOF'

config wlan_profile 'corp'
	option ssid 'Office'
	option passphrase 'test-office-key'
	option bands '2g 5g'

config wlan_profile 'iot_net'
	option kind 'iot'
	option ssid 'Main_IoT'
	option passphrase 'different-key'
	option vlan_id '20'
	option bands '2g'
EOF
	compile; apply; sync_wifi
	count Office 2; count Main_IoT 1
	check vlan "$(opt zmesh_ac_1_radio0 network)" zmesh_vlan_20
	check key "$(opt zmesh_ac_1_radio0 key)" different-key
	check tagged "$(opt zmesh_ac_1_radio0 wds)" 0
	wds=1; [ "$policy" != wired ] || wds=0
	check "AC $policy" "$(opt default_radio0 wds)" "$wds"
	if [ "$policy" = wireless ]; then
		config wired 1; compile; sync_wifi; apply
		count Main 1; count Main_5G 1
		check "AC handoff" "$(opt default_radio0 wds)" ''
	fi
done
# A standalone, untagged IoT must not overwrite the user's primary AP.
config wireless 1
cat >> zmesh <<'EOF'

config wlan_profile 'iot_net'
	option kind 'iot'
	option ssid 'Main_IoT'
	option passphrase 'different-key'
	option bands '2g'
EOF
compile; apply; sync_wifi
count Main_IoT 1
check "untagged IoT" "$(opt zmesh_ac_0_radio0 ssid)" Main_IoT
check "untagged WDS" "$(opt zmesh_ac_0_radio0 wds)" 0
# A disabled AC profile still owns the SSID. No fallback to global.iot_enabled.
sed "s/^config wlan_profile .*/&\\
	option enabled '0'/" zmesh > disabled
mv disabled zmesh
compile; apply; sync_wifi
count Main_IoT 0
config wired 1; compile; sync_wifi; apply
count Main 1; count Main_5G 1; count Main_IoT 1
ap same_name radio0 Main_IoT
config wired 0; compile; sync_wifi; apply
count Main_IoT 1
check "custom SSID" "$(opt same_name key)" untouched-key
# Additional networks only get a LAN BSS when no VLAN was requested.
config wireless 1
cat >> zmesh <<'EOF'

config bss 'printer'
	option ssid 'Printer'
	option encryption 'psk2'
	option key 'printer-pw'
	option band '2g'

config bss 'equipment'
	option ssid 'Equipment'
	option encryption 'psk2'
	option key 'equipment-pw'
	option band '2g'
	option vlan_id '20'
EOF
compile; sync_wifi; apply
count Printer 1; count Equipment 1
check "printer owner" "$(opt zmesh_bss_1_radio0 ssid)" Printer
check "tagged extra" "$(grep -c "option network 'zmesh_vlan_20'" wireless)" 1
check "wireless multi-AP" "$(opt default_radio0 multi_ap)" 3

# Migrate a guest profile. A guest must never be attached to LAN.
config wired 1
cat >> zmesh <<'EOF'
	option guest_enabled '1'
	option guest_ssid 'Visitors'
	option guest_key 'visitor-pw'
EOF
cat > network <<'EOF'
config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '192.168.1.1'
	option netmask '255.255.255.0'

config interface 'wan'
	option device 'eth1'
	option proto 'dhcp'
EOF
cat > firewall <<'EOF'
config zone
	option name 'lan'
	list network 'lan'

config zone
	option name 'wan'
	list network 'wan'
	option masq '1'

config forwarding
	option src 'lan'
	option dest 'wan'
EOF
compile; sync_wifi; apply
count Visitors 2
check guest "$(opt zmesh_guest_radio0 network)" zmesh_guest
cat >> zmesh <<'EOF'

config wlan_profile 'office'
	option ssid 'Office'
	option passphrase 'office-pw'
	option bands '2g 5g'

config wlan_profile 'guest_net'
	option kind 'guest'
	option ssid 'Visitors'
	option passphrase 'updated-pw'
	option bands '2g 5g'
	option vlan_id '0'
EOF
compile; apply; sync_wifi
count Visitors 2
check "guest network" "$(opt zmesh_ac_1_radio0 network)" zmesh_guest
check "guest key" "$(opt zmesh_ac_1_radio0 key)" updated-pw
check "guest isolated" "$(opt zmesh_ac_1_radio0 isolate)" 1
check "guest WDS" "$(opt zmesh_ac_1_radio0 wds)" 0
check "AC multi-AP" "$(opt default_radio0 multi_ap)" ''
check "AC WPS" "$(opt default_radio0 wps_pushbutton)" ''
export ZMESH_SCHED_JSON="$PWD/sched"
echo '{"guest":true}' > sched
sync_wifi; apply
check schedule "$(opt zmesh_ac_1_radio0 disabled)" 1
echo '{"guest":false}' > sched
sync_wifi
check schedule "$(opt zmesh_ac_1_radio0 disabled)" 0
sed -i "s/option proto 'dhcp'/option proto 'none'/" network
sync_wifi; apply
count Visitors 0
sed -i "s/option vlan_id '0'/option vlan_id '20'/" zmesh
compile; sync_wifi; apply
count Visitors 2
check "guest VLAN" "$(opt zmesh_ac_1_radio0 network)" zmesh_vlan_20
sed -i "s/^config wlan_profile .*/&\\
	option enabled '0'/" zmesh
compile; sync_wifi; apply
count Visitors 0; count Office 0
check "original SSID" "$(opt default_radio0 ssid)" User
check "original key" "$(opt default_radio0 key)" untouched-key
# Older configurations use zmesh_ap_<radio> alongside manually added APs.
sed -i "s/'default_radio/'zmesh_ap_radio/g" wireless
config wireless 1; compile; sync_wifi; apply
check "legacy primary" "$(opt zmesh_ap_radio0 ssid)" Main
check "legacy WDS" "$(opt zmesh_ap_radio0 wds)" 1
check "legacy secondary" "$(opt custom ssid)" Other
uc sync-local-wifi --restore --no-reload
check "legacy restored" "$(opt zmesh_ap_radio0 ssid)" User
check "legacy WDS restored" "$(opt zmesh_ap_radio0 wds)" ''
echo "test_local_iot: OK"

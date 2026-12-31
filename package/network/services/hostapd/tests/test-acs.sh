#!/bin/sh
# Run against a fully patched OpenWrt hostapd source directory.
# Set UCODE_INCLUDE to the parent directory of ucode/lib.h if needed.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
src=${1:?pass the hostapd package build directory}/src
tmp=$(mktemp -d)
trap 'rm -f "$tmp/test-acs" "$tmp/results.tsv"; rmdir "$tmp"' EXIT
set -- -I"$src" -I"$src/utils" -I"$src/ap"
if grep -q "static int acs_study_options" "$src/ap/acs.c"; then
    set -- "$@" -DLEGACY_ACS_OPTIONS
fi
if [ -n "${UCODE_INCLUDE:-}" ]; then
    set -- "$@" -idirafter "$UCODE_INCLUDE"
fi
"${HOSTCC:-cc}" "$@" -DCONFIG_MSG_MIN_PRIORITY=0 -DCONFIG_ACS -DNEED_AP_MLME \
    -DCONFIG_NO_STDOUT_DEBUG -DCONFIG_IEEE80211AC -DCONFIG_IEEE80211AX \
    -DCONFIG_IEEE80211BE -Os -ffunction-sections -fdata-sections \
    -Wl,--gc-sections "$here/test-acs.c" "$src/common/hw_features_common.c" \
    "$src/common/ieee802_11_common.c" "$src/ap/hw_features.c" \
    "$src/utils/common.c" -lm -o "$tmp/test-acs"
"$tmp/test-acs" > "$tmp/results.tsv"
python3 "$here/check-acs.py" "$tmp/results.tsv"

#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Host test: NNP_CTL_BIN=/path/to/nnp-ctl sh tests/test_selftest.sh
set -eu

pkg=$(cd "$(dirname "$0")/.." && pwd)
script="$pkg/files/nnp-selftest.sh"
export NNP_FW_ROOT="${NNP_FW_ROOT:-$pkg/../../firmware/zte/files/nnp}"
tables=$(awk '$2 == "NNP_CANONICAL_TABLE_COUNT" { print $3 + 0 }' \
	"$pkg/../../kernel/nnp/src/nnp_abi.h")
[ "$tables" -gt 0 ]
out=$(sh "$script" --dry-run)
case "$out" in
	*"[PASS] nnp-ctl --selftest (NNV2 $tables-table ABI "*) ;;
	*) echo "Unexpected table count in $out" >&2; exit 1 ;;
esac
sh "$script" --verify-fw all

# Isolate checker discovery from the CLI, which already ran above.
tmp=$(mktemp -d)
trap 'rm -f "$tmp/sha256sum" "$tmp/shasum"; rmdir "$tmp"' EXIT
isolated_verify() {
	PATH="$tmp" NNP_CTL_BIN=true /bin/sh "$script" --verify-fw "$1"
}
for chip in all zx279133 zx279132; do
	if out=$(isolated_verify "$chip" 2>&1); then
		echo "Unexpected success without a checksum tool for $chip" >&2
		exit 1
	fi
	case "$out" in
		*"[OK]"*) echo "$out" >&2; exit 1 ;;
		*"sha256sum or shasum"*) ;;
		*) echo "Unexpected error for $chip: $out" >&2; exit 1 ;;
	esac
done

# Check the fallback arguments, then ensure a failed primary check is final.
printf '%s\n' '#!/bin/sh' '[ "$*" = "-a 256 -c SHA256SUMS" ]' >"$tmp/shasum"
chmod +x "$tmp/shasum"
isolated_verify all >/dev/null
printf '%s\n' '#!/bin/sh' 'exit 1' >"$tmp/sha256sum"
chmod +x "$tmp/sha256sum"
for chip in all zx279133 zx279132; do
	if isolated_verify "$chip" >/dev/null; then
		echo "Ignored a failed checksum for $chip" >&2
		exit 1
	fi
done
echo "test_selftest: OK"

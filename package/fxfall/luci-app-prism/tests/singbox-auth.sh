#!/bin/sh
# Run with ucode and jsonfilter. All fixtures use synthetic credentials.
set -eu
umask 077
gen=${1:-"$(dirname "$0")/../root/usr/libexec/prism/prism-json.uc"}
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
export PRISM_SRC_PROFILE="$d/in.json" PRISM_DST_JSON="$d/out.json"
export PRISM_RUNTIME_DIR="$d" PRISM_STORAGE_DIR="$d"
generate() {
	printf '%s\n' "$2" > "$PRISM_SRC_PROFILE"
	rm -f "$PRISM_DST_JSON"
	PRISM_OVERRIDE="$1" ucode "$gen"
}
reject() {
	if generate "$@" 2>"$d/error"; then echo 'Unexpected success' >&2; exit 1; fi
	test ! -f "$PRISM_DST_JSON"
}
users() {
	jsonfilter -i "$PRISM_DST_JSON" -e '@.inbounds[@.type="mixed"].users[*].username'
}
legacy='"socks_auth":{"username":"old","password":"old-test"}'
pair='[{"username":"alice","password":"test-a"},{"username":"bob","password":"test-b"}]'
for kind in mixed socks; do
	ib="{\"type\":\"$kind\",\"users\":$pair}"
	generate 1 "{\"inbounds\":[$ib],$legacy}"
	test "$(users)" = "$(printf 'alice\nbob')"
	test "$(jsonfilter -i "$PRISM_DST_JSON" -e '@.inbounds[@.type="mixed"].users[*].password')" = "$(printf 'test-a\ntest-b')"
	generate 0 "{\"inbounds\":[$ib]}"
	test "$(jsonfilter -i "$PRISM_DST_JSON" -e '@.inbounds[0].type')" = "$kind"
done
generate 1 "{$legacy}"
test "$(users)" = old
generate 0 "{\"inbounds\":[{\"type\":\"mixed\"}],$legacy}"
test "$(users)" = old
! grep -q socks_auth "$PRISM_DST_JSON" || exit 1
generate 1 '{"inbounds":[{"type":"mixed","users":[]}]}'
test -z "$(users)"
reject 0 "{$legacy}"
reject 1 '{"socks_auth":{"username":"missing"}}'
reject 1 '{"inbounds":[{"type":"mixed","users":{}}]}'
reject 1 '{"inbounds":[{"type":"socks","users":[{"username":"a","password":""}]}]}'
reject 1 "{\"inbounds\":[$ib,{\"type\":\"mixed\",\"users\":[{\"username\":\"c\",\"password\":\"test\"}]}]}"
echo 'PASS sing-box inbound authentication'

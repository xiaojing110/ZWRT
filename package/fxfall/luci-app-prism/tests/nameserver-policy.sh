#!/bin/sh
set -eu

REPO_ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
PRISM_CTL="$REPO_ROOT/root/usr/libexec/prism/prism-ctl"

# Extract only the pure YAML helper functions from prism-ctl so this test can
# run without OpenWrt /lib/functions.sh.
eval "$(awk '
	/^escape_yaml_dq\(\)/ { p=1 }
	p { print }
	/^append_yaml_nameserver_policy_item\(\)/ { in_ns=1 }
	in_ns && /^}$/ { exit }
' "$PRISM_CTL")"

out="$(mktemp)"
trap 'rm -f "$out"' EXIT

YAML_OUT_TARGET="$out"
YAML_NSPOLICY_SEEN="
"

append_yaml_nameserver_policy_item 'rule-set:anti-pcdn=rcode://name_error' "$out"
append_yaml_nameserver_policy_item 'RULE-SET:ANTI-PCDN=223.5.5.5' "$out"
append_yaml_nameserver_policy_item ' +.example.com = https://dns.example.com/dns-query?k=v ' "$out"
append_yaml_nameserver_policy_item '+.corp.internal=10.0.0.53, 10.0.0.54' "$out"
append_yaml_nameserver_policy_item '' "$out"
append_yaml_nameserver_policy_item '  # comment=ignored' "$out"
append_yaml_nameserver_policy_item 'no-equals-sign' "$out"
append_yaml_nameserver_policy_item '=missing-key' "$out"
append_yaml_nameserver_policy_item 'missing-val=' "$out"

expected="$(mktemp)"
trap 'rm -f "$out" "$expected"' EXIT
cat <<'EOF' > "$expected"
    "rule-set:anti-pcdn": "rcode://name_error"
    "+.example.com": "https://dns.example.com/dns-query?k=v"
    "+.corp.internal":
      - "10.0.0.53"
      - "10.0.0.54"
EOF

diff -u "$expected" "$out"
echo "nameserver-policy.sh: PASS"

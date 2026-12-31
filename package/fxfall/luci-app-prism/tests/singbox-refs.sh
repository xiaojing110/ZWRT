#!/bin/sh
# Run with ucode. No generated config may name a DNS server, outbound or rule-set
# it does not contain, or sing-box exits at start. This tests references across
# core versions, including newer fields such as derp_dialer.
set -eu
umask 077
gen=${1:-"$(dirname "$0")/../root/usr/libexec/prism/prism-json.uc"}
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
export PRISM_SRC_PROFILE="$d/in.json" PRISM_DST_JSON="$d/out.json"
export PRISM_RUNTIME_DIR="$d" PRISM_STORAGE_DIR="$d"

cat > "$PRISM_SRC_PROFILE" <<'EOF'
{
  "dns": { "servers": [
    { "type": "local", "tag": "local" },
    { "type": "https", "tag": "google", "server": "8.8.8.8", "detour": "PROXY" },
    { "type": "udp", "tag": "cn", "server": "223.6.6.6", "detour": "direct" },
    { "address": "tls://1.1.1.1", "tag": "old-default" },
    { "address": "local", "tag": "old-local" }
  ], "rules": [ { "rule_set": "gone-set", "server": "local" } ], "final": "google" },
  "ntp": { "enabled": true, "server": "ntp.example", "domain_resolver": "local", "detour": "dns-out" },
  "certificate_providers": [ { "type": "acme", "tag": "c",
    "http_client": { "detour": "missing", "domain_resolver": { "server": "local" } } } ],
  "services": [ { "type": "derp", "tag": "d",
    "verify_client_url": [ { "url": "https://a.example", "domain_resolver": "cn", "detour": "PROXY" } ] } ],
  "endpoints": [ { "type": "tailscale", "tag": "ts", "domain_resolver": "local",
    "derp_dialer": { "detour": "dns-out", "domain_resolver": "local" } } ],
  "http_clients": [ { "tag": "h", "domain_resolver": "google" } ],
  "outbounds": [
    { "type": "selector", "tag": "PROXY", "outbounds": [ "node", "dns-out", "missing" ], "default": "missing" },
    { "type": "socks", "tag": "node", "server": "node.example", "server_port": 1080, "domain_resolver": "local" },
    { "type": "direct", "tag": "direct", "domain_resolver": { "server": "local", "strategy": "ipv4_only" } },
    { "type": "dns", "tag": "dns-out" }
  ],
  "route": {
    "rule_set": [
      { "type": "inline", "tag": "have-set", "rules": [ { "domain": "b.example" } ] },
      { "type": "inline", "tag": "subnets", "rules": [ { "ip_cidr": "192.0.2.0/24" } ] }
    ],
    "rules": [
      { "port": 1, "action": "resolve", "server": "google" },
      { "port": 2, "action": "resolve", "server": "cn" },
      { "port": 3, "action": "resolve", "server": "old-default" },
      { "port": 4, "action": "resolve", "server": "old-local" },
      { "port": 5, "action": "resolve", "server": "nowhere", "strategy": "ipv4_only" },
      { "port": 6, "action": "resolve", "server": "dns-remote" },
      { "action": "resolve" },
      { "action": "resolve", "strategy": "prefer_ipv4" },
      { "rule_set": "gone-set", "action": "resolve", "server": "local" },
      { "rule_set": "gone-set", "rule_set_ip_cidr_match_source": true, "action": "resolve", "server": "local" },
      { "rule_set": "gone-set", "rule_set_ipcidr_match_source": true, "action": "resolve", "server": "local" },
      { "rule_set": "gone-set", "port": 7, "action": "resolve", "server": "google" },
      { "rule_set": "subnets", "rule_set_ip_cidr_match_source": true, "action": "resolve", "server": "local" },
      { "rule_set_ipcidr_match_source": true, "rule_set": "subnets", "action": "resolve", "server": "google" },
      { "inbound": "old-in", "action": "resolve", "server": "google" },
      { "inbound": "tun-in", "action": "resolve", "server": "local" },
      { "inbound": [ "mixed-in", "old-in", "tun-in" ], "action": "resolve", "server": "google" },
      { "inbound": [ "mixed-in", "old-in" ], "invert": true, "action": "resolve", "server": "google" },
      { "inbound": "tproxy-in", "action": "resolve", "server": "local" },
      { "geosite": "gone", "action": "resolve", "rewrite_ttl": 300 },
      { "action": "resolve", "server": "local" },
      { "type": "logical", "mode": "and", "action": "resolve", "rules": [
        { "port": 8 }, { "rule_set": "gone-set" } ] },
      { "type": "logical", "mode": "or", "invert": true, "action": "resolve", "rules": [
        { "port": 9 }, { "rule_set": "gone-set" } ] },
      { "type": "logical", "mode": "or", "action": "resolve", "server": "local", "rules": [
        { "rule_set": [ "gone-set", "have-set" ] },
        { "domain": "a.example", "inbound": "mixed-in", "action": "resolve", "server": "local", "strategy": "ipv4_only" },
        { "action": "resolve", "server": "local" },
        { "type": "logical", "mode": "and", "rules": [
          { "domain": "c.example", "action": "resolve", "server": "local", "strategy": "ipv4_only" },
          { "rule_set": "gone-set" } ] } ] },
      { "ip_cidr": "203.0.113.0/24", "outbound": "direct" },
      { "rule_set": "gone-set", "outbound": "PROXY" },
      { "domain": "d.example", "outbound": "missing" }
    ], "final": "dns-out" }
}
EOF

cat > "$d/check.uc" <<'EOF'
import { readfile } from 'fs';
let cfg = json(readfile(getenv('PRISM_DST_JSON')));
let dns = {}, out = {}, sets = {}, bad = [];
for (let s in cfg.dns.servers) dns[s.tag] = true;
for (let o in [ ...cfg.outbounds, ...(cfg.endpoints || []) ]) out[o.tag] = true;
for (let s in cfg.route.rule_set || []) sets[s.tag] = true;
function need(have, v, where) {
	for (let t in (type(v) == 'array') ? v : [ v ])
		if (t != null && !have[t]) push(bad, where + ' -> ' + t);
}
function dialers(n, where) {
	if (type(n) == 'object') {
		need(out, n.detour, where + '.detour');
		need(dns, type(n.domain_resolver) == 'object' ? n.domain_resolver.server : n.domain_resolver, where + '.domain_resolver');
	}
	if (type(n) == 'object' || type(n) == 'array')
		for (let k, v in n) dialers(v, where + '.' + k);
}
function rules(list, where, sub) {
	for (let i, r in list) {
		let w = where + '[' + i + ']';
		need(sets, r.rule_set, w + '.rule_set');
		need(dns, r.server, w + '.server');
		need(out, r.outbound, w + '.outbound');
		if (sub && (r.action || r.server || r.strategy)) push(bad, w + ' has an action');
		if (r.rules) rules(r.rules, w, true);
	}
}
dialers(cfg, 'cfg');
rules(cfg.route.rules, 'route', false);
rules(cfg.dns.rules, 'dns', false);
need(out, cfg.route.final, 'route.final');
need(dns, cfg.dns.final, 'dns.final');
need(dns, cfg.route.default_domain_resolver, 'default_domain_resolver');
for (let o in cfg.outbounds)
	if (o.type == 'selector') need(out, [ ...o.outbounds, o['default'] ], o.tag);
let resolve = [];
for (let i, r in cfg.route.rules) {
	if (r.action == 'resolve') {
		if (r.rule_set && (r.rule_set_ip_cidr_match_source !== true || exists(r, 'rule_set_ipcidr_match_source')))
			push(bad, 'source rule-set flag not preserved');
		if (r.type == 'logical' && (r.mode != 'or' || length(r.rules) != 2 ||
		    r.rules[0].rule_set?.[0] != 'have-set' || r.rules[1].domain != 'a.example' ||
		    r.rules[1].inbound?.[0] != 'mixed-in'))
			push(bad, 'a filtered condition changed the logical rule');
		let key = r.port ?? r.type ?? r.strategy ?? r.rule_set?.[0] ?? 'all';
		if (r.inbound) key = join('+', r.inbound);
		push(resolve, key + '=' + (r.server ?? 'default'));
	}
	if (r.ip_cidr) push(resolve, 'ip');
}
if (length(bad)) { print(join('\n', bad), '\n'); exit(1); }
print(join(' ', resolve), '\n');
EOF

for plane in tun hybrid; do
	# Keep unconditional resolve steps before the IP rule. Never turn a
	# missing rule-set or a removed inbound into an unconditional resolve.
	want='1=dns-remote 2=dns-direct 3=dns-remote 4=dns-direct 5=dns-direct 6=dns-remote all=default prefer_ipv4=default'
	want="$want subnets=dns-direct subnets=dns-remote tun-in=dns-direct mixed-in+tun-in=dns-remote"
	if [ "$plane" = hybrid ]; then want="$want tproxy-in=dns-direct"; fi
	want="$want all=dns-direct logical=dns-direct ip"
	for mode in rule global direct; do
		PRISM_MODE=$mode PRISM_DATAPLANE_MODE=$plane ucode "$gen"
		got=$(ucode "$d/check.uc") || { echo "FAIL $plane/$mode: $got"; exit 1; }
		[ "$got" = "$want" ] || { echo "FAIL $plane/$mode: $got"; exit 1; }
	done
done
echo 'PASS sing-box references'

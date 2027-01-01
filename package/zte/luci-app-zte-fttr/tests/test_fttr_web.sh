#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Host test: web address of each slave + ZX279132 FPGA sysfs telemetry &
# activate_fpga_firmware security gates in luci.zte_fttr.
#
#   UCODE=/path/to/ucode [UCODE_LIB=/path/to/lib] sh tests/test_fttr_web.sh
#
# Uses native uci.so when available, or a self-contained read-only UCI file
# parser on macOS hostpkg where only fs.so is built.

set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
RPC="${RPC:-$HERE/../root/usr/share/rpcd/ucode/luci.zte_fttr}"
UCODE="${UCODE:-ucode}"
UCODE_LIB="${UCODE_LIB:-}"
FX="$HERE/fttr_web"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

mkdir -p "$T/sysfs" "$T/bin" "$T/ulib"
cat > "$T/bin/zte-fttr-fw-extract" <<EOF
#!/bin/sh
set -eu
SYS="$T/sysfs"
printf 'ready\n' > "\$SYS/fpga_state"
printf 'pango\n' > "\$SYS/fpga_vendor"
printf '0x20230703\n' > "\$SYS/fpga_version"
printf 'a1b2c3d4e5f60718293a4b5c\n' > "\$SYS/fpga_uid"
printf '48500\n' > "\$SYS/fpga_temp_mc"
printf 'staged=fpga_firmware_zg.bin:65536 state=ready vendor=pango version=0x20230703 uid=a1b2c3d4e5f60718293a4b5c\n'
EOF
chmod 0755 "$T/bin/zte-fttr-fw-extract"

set --
if [ -n "$UCODE_LIB" ]; then
	if [ -d "$UCODE_LIB/ucode" ]; then
		set -- "$@" -L "$UCODE_LIB/ucode/*.so" -L "$UCODE_LIB/ucode/*.uc"
	else
		set -- "$@" -L "$UCODE_LIB/*.so" -L "$UCODE_LIB/*.uc"
	fi
fi

if [ -z "$UCODE_LIB" ] || { [ ! -f "$UCODE_LIB/uci.so" ] && [ ! -f "$UCODE_LIB/ucode/uci.so" ]; }; then
	cat > "$T/ulib/uci.uc" <<'EOF'
'use strict';
import { readfile } from 'fs';

function unq(s) {
	const t = trim('' + (s ?? ''));
	if (length(t) >= 2 && ((substr(t, 0, 1) == "'" && substr(t, -1) == "'") ||
	                       (substr(t, 0, 1) == '"' && substr(t, -1) == '"')))
		return substr(t, 1, length(t) - 2);
	return t;
}

export function cursor(confdir) {
	const dir = confdir || '/etc/config';
	const pkgs = {};
	function parse_pkg(name) {
		const txt = readfile(`${dir}/${name}`);
		if (txt == null)
			return false;
		const secs = [];
		let cur = null;
		let anon = 0;
		for (let raw in split(txt, '\n')) {
			const line = trim(raw);
			if (!length(line) || substr(line, 0, 1) == '#')
				continue;
			let m = match(line, /^config[ \t]+([^ \t]+)([ \t]+(.+))?$/);
			if (m) {
				const stype = unq(m[1]);
				const sname = m[3] ? unq(m[3]) : `@${stype}[${anon++}]`;
				cur = { '.type': stype, '.name': sname };
				push(secs, cur);
				continue;
			}
			if (!cur)
				continue;
			m = match(line, /^option[ \t]+([^ \t]+)[ \t]+(.+)$/);
			if (m) {
				cur[unq(m[1])] = unq(m[2]);
				continue;
			}
			m = match(line, /^list[ \t]+([^ \t]+)[ \t]+(.+)$/);
			if (m) {
				const k = unq(m[1]);
				if (type(cur[k]) != 'array')
					cur[k] = [];
				push(cur[k], unq(m[2]));
			}
		}
		pkgs[name] = secs;
		return true;
	}
	return {
		load: function(pkg) { return (pkgs[pkg] != null) ? true : parse_pkg(pkg); },
		get_all: function(pkg, sec) {
			if (!pkgs[pkg]) parse_pkg(pkg);
			for (let s in (pkgs[pkg] || []))
				if (s['.name'] == sec) return { ...s };
			return null;
		},
		get: function(pkg, sec, opt) {
			if (!pkgs[pkg]) parse_pkg(pkg);
			for (let s in (pkgs[pkg] || []))
				if (s['.name'] == sec)
					return (opt == null) ? s['.type'] : s[opt];
			return null;
		},
		foreach: function(pkg, stype, cb) {
			if (!pkgs[pkg]) parse_pkg(pkg);
			for (let s in (pkgs[pkg] || []))
				if (!stype || s['.type'] == stype)
					cb(s);
		},
		set: function() {},
		delete: function() {},
		commit: function() {}
	};
};
EOF
	set -- -L "$T/ulib/*.uc" "$@"
fi

sed -e "s|^import { connect } from 'ubus';|const connect = function() { return null; };|" \
    -e "s|cursor()|cursor(global.__confdir)|g" \
    -e "s|'/tmp/dhcp.leases'|'$FX/dhcp.leases'|g" \
    -e "s|'/proc/net/arp'|'$FX/arp'|g" \
    -e "s|^const FTTR_FDB_PATH = .*|const FTTR_FDB_PATH = '$FX/fdb';|" \
    -e "s|^const PERIPH_SYSFS_DIR = .*|const PERIPH_SYSFS_DIR = '$T/sysfs';|" \
    -e "s|^const FPGA_STAGE_PATH = .*|const FPGA_STAGE_PATH = '$T/stage_fpga.bin';|" \
    -e "s|^const FPGA_EXTRACT_BIN = .*|const FPGA_EXTRACT_BIN = '$T/bin/zte-fttr-fw-extract';|" \
    -e "s|^function bus_call(obj, method, args) {|function bus_call(obj, method, args) {\n\tif (global.__fake_bus) return global.__fake_bus(obj, method, args);|" \
    -e "s|^return { 'luci.zte_fttr': methods };|global.__t = { parse_fttr_fdb, mac_la_add, zwrt_lan_lookup, slaves_of, mgmt_config, query_fpga_sysfs, methods };\n&|" \
    "$RPC" > "$T/luci.zte_fttr"

grep -q "global.__t" "$T/luci.zte_fttr" || { echo "FAIL stub: export not inserted"; exit 1; }
grep -q "__fake_bus" "$T/luci.zte_fttr" || { echo "FAIL stub: bus_call not stubbed"; exit 1; }

cd "$T"
mkdir "$T/config"
cp "$FX/config/zte_fttr" "$T/config/"
DYLD_LIBRARY_PATH="$UCODE_LIB" LD_LIBRARY_PATH="$UCODE_LIB" "$UCODE" "$@" "$HERE/test_fttr_web.uc" "$T/luci.zte_fttr" "$FX" "$T/config" "$T"

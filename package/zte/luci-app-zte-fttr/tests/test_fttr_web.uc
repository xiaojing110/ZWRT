'use strict';
/*
 * Host harness for the slave web address and ZX279132 FPGA RPCs in luci.zte_fttr.
 * Run by tests/test_fttr_web.sh (stub with fixture paths, fake bus_call and
 * the helpers exported in global.__t).
 *
 *   ucode tests/test_fttr_web.uc <stub luci.zte_fttr> <fixture dir> <writable config dir> <tmp dir>
 */
import { cursor } from 'uci';
import { readfile, writefile, symlink, lstat, unlink } from 'fs';

const dir = ARGV[1];
const tmpdir = ARGV[3];
const sysdir = `${tmpdir}/sysfs`;
const stage_path = `${tmpdir}/stage_fpga.bin`;
const fttr = json(readfile(`${dir}/fttr_status.json`));
let daemon_active = true;

global.__confdir = `${dir}/config`;
global.__fake_bus = function(obj, method) {
	return (daemon_active && obj == 'zte.fttr' && method == 'status') ? fttr : null;
};
global.system = function() { return 0; };

loadfile(ARGV[0])();
const t = global.__t;
let fails = 0;
function check(name, got, want) {
	if (got == want)
		print(`ok   ${name}\n`);
	else {
		print(`FAIL ${name}: got ${got} want ${want}\n`);
		fails++;
	}
}

check('la_add', t.mac_la_add('00:00:5e:00:53:10', 8), '02:00:5e:00:53:18');
check('la_add carry', t.mac_la_add('00:00:5e:ff:ff:fc', 8), '02:00:5e:00:00:04');

const slot = 'slot[ 20] mac=02:00:5E:00:53:18 vid=4000 gem=0x0101 onu=1 hw=1 dirty=0 age_ms=';
const fdb = t.parse_fttr_fdb(join('\n', [
	'comp_port=1 up_hw_req=1 up_hw_active=1 active=3 hw_installed=3',
	slot + '12999', slot + '43200000', slot + '43200001', slot + 'invalid'
]));
check('NNP slot age cutoff', length(fdb), 2);
check('NNP slot MAC', fdb[0]?.mac, '02:00:5e:00:53:18');
check('NNP slot VLAN', fdb[0]?.vid, 4000);
check('NNP slot GEM', fdb[0]?.gem, 257);
check('NNP slot ONU', fdb[0]?.onu, 1);
check('NNP slot age in seconds', fdb[0]?.age, 12);
check('NNP slot age at limit', fdb[1]?.age, 43200);

const bare = '00:00:5e:00:53:40 vid=0 gem=0x0103 onu=3';
const mixed = t.parse_fttr_fdb(join('\n', [
	bare + ' age=12 hw=1', slot + '301000', bare, bare + ' age=43201',
	'slot[  3] mac=' + bare + ' hw=1 dirty=0'
]));
check('mixed FDB rows', length(mixed), 3);
check('legacy seconds', mixed[0]?.age, 12);
check('NNP entry beyond fresh window kept', mixed[1]?.age, 301);
check('legacy missing age', mixed[2]?.age, 0);
check('unreadable FDB', t.parse_fttr_fdb(null) === null, true);

const uci = cursor(global.__confdir);
uci.load('zte_fttr');
let mgmt = t.mgmt_config(uci);
let so = t.slaves_of(uci, mgmt, fttr.onus);
const s = {};
for (let x in so.slaves)
	s[x.sn] = x;

check('arp-only lan', s.TSTA00000001?.lan_address, '192.0.2.47');
check('arp-only web', s.TSTA00000001?.web?.ip, '192.0.2.47');
check('arp-only path', s.TSTA00000001?.web?.path, '/cgi-bin/luci/');
check('arp-only mgmt kept', s.TSTA00000001?.mgmt_state, 'provisioned');
check('duid lan', s.TSTA00000002?.lan_address, '192.0.2.66');
check('duid source', s.TSTA00000002?.web?.source, 'lan-duid');
check('duid mgmt address', s.TSTA00000002?.address, '198.51.100.20');
check('mgmt web', s.TSTA00000003?.web?.ip, '198.51.100.30');
check('mgmt source', s.TSTA00000003?.web?.source, 'mgmt');
check('stock web', s.TSTB00000004?.web?.ip, '192.0.2.34');
check('stock LAN age from NNP slot', s.TSTB00000004?.lan?.age, 300);
check('stock path', s.TSTB00000004?.web?.path, '/');
check('hostile web', s.TSTA00000005?.web?.ip, '');
check('no-fdb web', s.TSTA00000006?.web?.ip, '192.0.2.78');

/* LAN access to the management VLAN off: no management link */
mgmt = { ...mgmt, lan_access: false };
so = t.slaves_of(uci, mgmt, fttr.onus);
for (let x in so.slaves)
	if (x.sn == 'TSTA00000003')
		check('mgmt unreachable', x.web.ip, '');

/* get_dashboard on 133 baseline: olt_chip == ZX279201, every live ONU row carries web */
const d = t.methods.get_dashboard.call({ args: {} });
check('133 default olt_chip', d.olt.olt_chip, 'ZX279201');
check('133 default is_fpga132', d.olt.is_fpga132, false);
const o = {};
for (let x in d.onus)
	o[x.sn] = x;
check('dash arp-only', o.TSTA00000001?.web?.ip, '192.0.2.47');
check('dash stock', o.TSTB00000004?.web?.ip, '192.0.2.34');
check('dash stock path', o.TSTB00000004?.web?.path, '/');
check('dash mgmt', o.TSTA00000003?.web?.ip, '198.51.100.30');

/* Why a slave is offline: only what zte-fttrd can report */
check('dash offline reason', o.TSTA00000007?.offline_reason, 'no_signal');
check('dash unknown reason', o.TSTA00000008?.offline_reason, '');
check('dash online reason', o.TSTA00000001?.offline_reason, '');

/* Upstream path: what zte-fttrd reports; a config without the option is on */
check('up config default', d.config.hw_upstream, true);
check('up active', d.olt.hw_upstream_active, false);
check('up error', d.olt.hw_upstream_error, 'held');

/* Non-132 platform must reject activate_fpga_firmware and clean stage file */
writefile(stage_path, 'dummy');
const non132 = t.methods.activate_fpga_firmware.call({ args: { payload: { target: 'auto' } } });
check('non-132 activate rejected', non132.ok, false);
check('non-132 stage unlinked', lstat(stage_path), null);

/* ZX279132 FPGA sysfs standby fallback even when daemon is stopped */
daemon_active = false;
writefile(`${sysdir}/olt_type`, 'zx279132-fpga\n');
writefile(`${sysdir}/fpga_state`, 'missing_bitstream\n');
writefile(`${sysdir}/fpga_vendor`, 'none\n');
writefile(`${sysdir}/fpga_version`, '0x00000000\n');
writefile(`${sysdir}/fpga_uid`, '000000000000000000000000\n');

const d132_standby = t.methods.get_dashboard.call({ args: {} });
check('132 standby is_fpga132', d132_standby.olt.is_fpga132, true);
check('132 standby olt_chip', d132_standby.olt.olt_chip, 'ZX279132-FPGA');
check('132 standby fpga_state', d132_standby.olt.fpga_state, 'missing_bitstream');
check('132 standby temp_valid', d132_standby.olt.fpga_temp_valid, false);

/* Security gate 1: invalid target parameter */
writefile(stage_path, 'x');
const bad_tgt = t.methods.activate_fpga_firmware.call({ args: { payload: { target: '../evil.bin' } } });
check('132 bad target rejected', bad_tgt.ok, false);
check('132 bad target unlinked', lstat(stage_path), null);

/* Security gate 2: symlink at stage_path rejected */
writefile(`${tmpdir}/real.bin`, sprintf('%065536d', 0));
symlink(`${tmpdir}/real.bin`, stage_path);
const sym_res = t.methods.activate_fpga_firmware.call({ args: { payload: { target: 'auto' } } });
check('132 symlink rejected', sym_res.ok, false);
check('132 symlink unlinked', lstat(stage_path), null);
unlink(`${tmpdir}/real.bin`);

/* Security gate 3: undersized (< 64 KiB) file rejected */
writefile(stage_path, 'too-short');
const small_res = t.methods.activate_fpga_firmware.call({ args: { payload: { target: 'auto' } } });
check('132 undersized rejected', small_res.ok, false);
check('132 undersized unlinked', lstat(stage_path), null);

/* Valid >= 64 KiB bitstream activation -> updates sysfs & cleans stage_path */
let chunk64 = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
for (let i = 0; i < 10; i++)
	chunk64 = chunk64 + chunk64; /* 64 KiB */
writefile(stage_path, chunk64);
const ok_res = t.methods.activate_fpga_firmware.call({ args: { payload: { target: 'fpga_firmware_zg.bin' } } });
check('132 valid activate ok', ok_res.ok, true);
check('132 valid activate state', ok_res.fpga_state, 'ready');
check('132 valid activate vendor', ok_res.fpga_vendor, 'pango');
check('132 valid activate version', ok_res.fpga_version, '0x20230703');
check('132 valid activate temp_valid', ok_res.fpga_temp_valid, true);
check('132 valid activate temp_c', ok_res.fpga_temp_c, 48.5);
check('132 valid stage unlinked', lstat(stage_path), null);

/* get_mgmt_leases still lists the management leases */
daemon_active = true;
const ml = t.methods.get_mgmt_leases.call({ args: {} });
check('mgmt leases', join(',', map(ml.leases, (l) => l.ip)), '198.51.100.20,198.51.100.30');
check('mgmt slaves', length(ml.slaves), 8);

print(fails ? `FAILED ${fails}\n` : 'ALL OK\n');
exit(fails ? 1 : 0);

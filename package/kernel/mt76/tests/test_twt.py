"""Run under Linux. Exercise the actual mt76 agreement functions with a mock MCU."""
from pathlib import Path
import argparse, re, subprocess, tempfile

root = Path(__file__).resolve().parent

def extract(path, chip, fixed):
    folder = path/chip
    mac, main, header, dbg = ((folder / f).read_text() for f in
                              ('mac.c', 'main.c', chip+'.h', 'debugfs.c'))
    limits = '\n'.join(line for line in header.splitlines()
                       if re.match(r'^#define MT79\d\d_(MAX_(STA_)?TWT_AGRT|MIN_TWT_DUR)\s+', line))
    assert len(limits.splitlines()) == 3
    a = header.index('struct '+chip+'_twt_flow {')
    flowtype = header[a:header.index('\n};', a)+3]
    a = mac.index('static int\n'+chip+'_mac_twt_duration_align(')
    b = mac.index('\n}', mac.index('void '+chip+'_mac_twt_teardown_flow(', a))
    operations = mac[a:b+2]
    a = main.index('/* the firmware can still hold an agreement')
    clear_mask = ('msta->twt.flowid_mask = 0;' if chip == 'mt7915'
                  else 'WRITE_ONCE(msta_link->twt.flowid_mask, 0);')
    b = main.index(clear_mask, a)
    removed = main[a:b+len(clear_mask)]
    a = mac.index(chip+'_mac_full_reset(')
    body = mac[a:mac.index('\n}', a)]
    # Keep the real restart loop and peer cleanup, omitting unrelated hardware I/O.
    a = body.index('for (i = 0; i < 10; i++)')
    b = body.index('\n\tif (dev->rdd2_phy)', a)
    c = body.index('list_for_each_entry_safe(flow, tmp, &dev->twt_list, list)', b)
    d = body.index('\n\tmt7915_global_wcid_init' if chip == 'mt7915'
                   else '\n\tmemset(dev->epcs_slot', c)
    assert body.index('mutex_lock(&dev->mt76.mutex)') < a < b < body.index('mt76_reset_device(')
    assert body.index('mt76_reset_device(') < c < d < body.index('mutex_unlock(&dev->mt76.mutex)')
    assert 'INIT_LIST_HEAD(&dev->twt_list)' not in body
    decl = re.search(r'struct mt\d+_twt_flow \*flow, \*tmp;', body).group()
    reset = decl + '\n' + body[a:b] + '\n' + body[c:d]
    assert reset.count('dev->twt.table_mask = 0;') == body.count('dev->twt.table_mask = 0;') == 1
    assert reset.count('dev->twt.n_agrt = 0;') == body.count('dev->twt.n_agrt = 0;') == 1
    a = dbg.index(chip+'_twt_stats(')
    stats = "static int\n" + dbg[a:dbg.index('\n}',a)+2]
    assert stats.index('mutex_lock(&dev->mt76.mutex)') < stats.index('list_for_each_entry(') < stats.index('mutex_unlock(&dev->mt76.mutex)')
    partial = mac[mac.index('void '+chip+'_mac_reset_work('):]
    partial = partial[:partial.index('\n}')]
    assert partial.count(chip+'_mac_full_reset(dev)') == 1
    assert partial.index('if (dev->recovery.restart)') < partial.index(chip+'_mac_full_reset(dev)') < partial.index('MT_MCU_CMD_STOP_DMA')
    assert 'twt.' not in partial and 'twt_list' not in partial
    return (root/'twt_fixture.c.in').read_text().replace('@chip@',chip).replace('@CHIP@',chip.upper()).replace(
        '@new@',str(int(fixed))).replace('@7996@',str(int(chip=='mt7996'))).replace('@limits@',limits).replace(
        '@flow@',flowtype).replace('@reset@',reset).replace('@remove@',removed).replace(
        '@operations@',operations).replace('@stats@',stats)

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path, help="mt76 before patch 438")
    parser.add_argument("modified", type=Path, help="mt76 with all patches")
    args = parser.parse_args()
    original = args.original.resolve()
    modified = args.modified.resolve()
    with tempfile.TemporaryDirectory() as temp:
        for chip in ['mt7915','mt7996']:
            for fixed, base in [(False,original), (True,modified)]:
                target = Path(temp) / ('test_'+chip+('_new' if fixed else '_old'))
                source = target.with_suffix('.c')
                source.write_text(extract(base, chip, fixed))
                obj = target.with_suffix('.o')
                subprocess.run(['clang','-std=gnu11','-O2','-Wall','-Werror','-pthread',
                                '-fno-strict-aliasing', '-fno-delete-null-pointer-checks',
                                '-fsanitize=undefined','-fno-sanitize-recover=all','-c',
                                str(source),'-o',str(obj)], check=True)
                subprocess.run(['gcc','-fsanitize=undefined','-pthread',str(obj),'-o',str(target)],check=True)
                subprocess.run([str(target)],check=True,timeout=20)

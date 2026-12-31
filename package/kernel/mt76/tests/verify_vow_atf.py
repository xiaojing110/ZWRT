"""Compare debugfs VOW setters before and after the local mt7915 fix, without hardware."""
import argparse
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

def function(text, chip, operation):
    pat = rf"static int {chip}_vow_atf_{operation}\(.*?\n\}}"
    match = re.search(pat, text, re.S)
    if not match:
        raise ValueError(f"{chip} {operation} handler not found")
    return match.group()

def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("before", type=Path, help="mt76 source prepared before patch 437")
    args.add_argument("patch", type=Path, help="path to patch 437")
    args.add_argument("--cc", default=os.environ.get("CC", "cc"))
    opt = args.parse_args()
    template = Path(__file__).with_name('vow_mock.c.in').read_text(encoding='utf8')
    with tempfile.TemporaryDirectory() as d:
        applied = Path(d)
        for chip in ('mt7915', 'mt7996'):
            (applied / chip).mkdir()
            shutil.copyfile(opt.before / chip / 'debugfs.c', applied / chip / 'debugfs.c')
        cmd = ['git','-c','core.autocrlf=false','apply','--whitespace=error']
        subprocess.run(cmd + ['--check',str(opt.patch.resolve())], cwd=d, check=True)
        subprocess.run(cmd + [str(opt.patch.resolve())], cwd=d, check=True)
        old = (opt.before / 'mt7915/debugfs.c').read_text(encoding='utf8')
        new = (applied / 'mt7915/debugfs.c').read_text(encoding='utf8')
        untouched = (applied / 'mt7996/debugfs.c').read_text(encoding='utf8')
        if untouched != (opt.before / 'mt7996/debugfs.c').read_text(encoding='utf8'):
            raise ValueError('unexpected mt7996 change')
        old_set = function(old, 'mt7915', 'set')
        new_set = function(new, 'mt7915', 'set')
        if old.replace(old_set, new_set) != new or old == new:
            raise ValueError('unexpected mt7915 patch scope')
        functions = [old_set.replace("mt7915_vow_atf_set","old_set"), new_set,
                     function(new, 'mt7915', 'get'),
                     function(untouched, 'mt7996', 'set'), function(untouched, 'mt7996', 'get')]
        (applied / 'test.c').write_text(template.replace('/* READ_HANDLERS */', '\n\n'.join(functions)),encoding='utf8')
        subprocess.run([opt.cc, '-Wall','-Wextra','-Werror','-O2','-std=gnu11','test.c','-o','test'],cwd=d,check=True)
        subprocess.run([str(applied / 'test')],cwd=d,check=True)

if __name__ == '__main__':
    main()

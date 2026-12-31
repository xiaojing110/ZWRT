#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check Kbuild configuration dependencies from in-tree and module directories.

Run with a patched kernel source tree as the sole argument. Only the host
fixdep program is built. All generated files stay in a temporary directory.
"""

import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile


def stamp(path, when):
    path.touch()
    os.utime(path, (when, when))


def check(fixdep, work, tree):
    config = tree / "include/config"
    config.mkdir(parents=True, exist_ok=True)
    objtree = "." if work == tree else str(tree)
    (work / "net.h").write_text("#if IS_ENABLED(CONFIG_MACSEC)\n#endif\n")
    (work / "probe.d").write_text("probe.o: probe.c net.h\n")
    stamp(work / "net.h", 1000)
    stamp(work / "probe.c", 1000)
    stamp(work / "probe.o", 2000)
    # Model the files touched by syncconfig without depending on wall time.
    stamp(config / "MACSEC", 1000)
    stamp(config / "UNRELATED", 3000)
    with (work / "Makefile").open("w") as out:
        out.write("objtree := " + objtree + "\n")
        out.flush()
        subprocess.run([fixdep, "probe.d", "probe.o", "cc -c probe.c"],
                       cwd=work, stdout=out, check=True)
        out.write("probe.o:\n\t@:\n")

    def expect(status):
        result = subprocess.run(["make", "-q", "probe.o"], cwd=work)
        if result.returncode != status:
            raise RuntimeError(f"{work.name}: make -q returned "
                               f"{result.returncode}, expected {status}")

    expect(0)
    stamp(config / "MACSEC", 3000)
    expect(1)
    stamp(work / "probe.o", 4000)
    expect(0)


def main():
    scripts = Path(sys.argv[1]).resolve() / "scripts"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        fixdep = root / "fixdep"
        subprocess.run([*shlex.split(os.environ.get("HOSTCC", "cc")),
                        "-I", scripts / "include", scripts / "basic/fixdep.c",
                        "-o", fixdep], check=True)
        tree, mod = root / "kernel", root / "external"
        tree.mkdir()
        mod.mkdir()
        check(fixdep, tree, tree)
        check(fixdep, mod, tree)
        print("PASS: in-tree and external Kconfig dependencies")


if __name__ == "__main__":
    main()

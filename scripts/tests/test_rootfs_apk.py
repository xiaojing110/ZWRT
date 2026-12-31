#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise prepare_rootfs with GNU tar from STAGING_DIR_HOST/bin or PATH."""

import gzip
import io
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

TOP = Path(__file__).resolve().parents[2]
MAKEFILE = """\
CONFIG_USE_APK := y
STAGING_DIR_HOST := $(CURDIR)/host
XARGS := xargs
include rootfs.mk
all:
\t$(call prepare_rootfs,$(CURDIR)/root)
"""


def fixture(path, fail=False, hooks_override=None):
    installs, retained = [], []
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        # Match the Lite archive's short final GNU tar record: 826 members,
        # 101 extra payload blocks and two end blocks, 1,755 blocks in all.
        count = 2 if (fail or hooks_override is not None) else 274
        for i in range(count):
            if hooks_override is not None:
                hooks = list(hooks_override)
            else:
                hooks = ["post-install", "pre-deinstall", "post-upgrade"]
                if i < 4:
                    hooks.append("post-deinstall")
            for hook in hooks:
                name = f"pkg{i:03d}-1-r1.X1{i:040x}.{hook}"
                body = f'#!/bin/sh\necho {name} >> "$IPKG_INSTROOT/ran"\n'.encode()
                if len(archive.members) < 101:
                    body += b"#" * 511 + b"\n"
                entry = tarfile.TarInfo(name)
                entry.mode = 0o755 if i % 2 else 0o644
                if hook == "post-install":
                    installs.append(name)
                    if fail and i == 0:
                        body += b"exit 42\n"
                else:
                    retained.append((name, entry.mode, body))
                entry.size = len(body)
                archive.addfile(entry, io.BytesIO(body))
        end = archive.offset + 2 * tarfile.BLOCKSIZE
    # tarfile pads output to 10 KiB. apk only writes two zero blocks.
    path.write_bytes(gzip.compress(data.getvalue()[:end], mtime=0))
    return installs, retained


class RootfsAPK(unittest.TestCase):
    def prepare(self, fail=False, corrupt=False, ib=False, hooks_override=None):
        tmp = tempfile.TemporaryDirectory(prefix="rootfs-apk-", dir="/tmp")
        self.addCleanup(tmp.cleanup)
        work = Path(tmp.name)
        (work / "rootfs.mk").symlink_to(TOP / "include/rootfs.mk")
        (work / "Makefile").write_text(MAKEFILE)
        tools = work / "host/bin"
        tools.mkdir(parents=True)
        stage = os.environ.get("STAGING_DIR_HOST")
        for tool in ("tar", "gzip"):
            src = Path(stage) / "bin" / tool if stage else shutil.which(tool)
            self.assertTrue(src and Path(src).is_file(), f"missing {tool}")
            (tools / tool).symlink_to(Path(src).absolute())
        root = work / "root"
        (root / "etc/init.d").mkdir(parents=True)
        (root / "etc/init.d/unused").touch()
        path = root / "lib/apk/db/scripts.tar.gz"
        path.parent.mkdir(parents=True)
        installs, retained = fixture(path, fail, hooks_override)
        if corrupt:
            path.write_bytes(path.read_bytes()[:-8])
        original = path.read_bytes()
        cmd = ["make", "-s"] + (["IB=1"] if ib else [])
        result = subprocess.run(cmd, cwd=work, capture_output=True,
                                env={"PATH": os.environ["PATH"], "LC_ALL": "C"},
                                text=True, timeout=90)
        self.assertEqual(result.returncode == 0, not (fail or corrupt), result.stderr)
        if corrupt or not installs:
            self.assertFalse((root / "ran").exists())
        else:
            self.assertEqual((root / "ran").read_text().splitlines(), installs[:1] if fail else installs)
        if fail or corrupt or not installs:
            self.assertEqual(path.read_bytes(), original)
        self.assertEqual(list(path.parent.iterdir()), [path])
        return path, retained

    def test_preserve_other_hooks(self):
        path, expected = self.prepare()
        with tarfile.open(path, "r:gz") as archive:
            members = archive.getmembers()
            self.assertEqual(len(members), len(expected))
            self.assertEqual(len(set(archive.getnames())), len(members))
            for member, (name, mode, body) in zip(members, expected):
                self.assertEqual((member.name, member.mode), (name, mode))
                self.assertEqual(archive.extractfile(member).read(), body, name)

    def test_post_install_failure_stops_processing(self):
        self.prepare(fail=True)

    def test_truncated_archive_stops_processing(self):
        self.prepare(corrupt=True)

    def test_imagebuilder_flag(self):
        self.prepare(ib=True)

    def test_no_post_install_hooks(self):
        self.prepare(hooks_override=["pre-deinstall", "post-upgrade"])

    def test_substring_post_install_not_matched(self):
        self.prepare(hooks_override=["post-install.bak", "pre-deinstall"])


if __name__ == "__main__":
    unittest.main()

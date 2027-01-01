#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the app-limit command offline with mock NNP and a private UCI fixture."""

import os
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path

src = Path(__file__).resolve().parents[1] / "src"
packages = src.parents[2]
core = packages / "zte/zte-core/src"

runner = r"""
#include "sqm_ctl_internal.h"
#include <assert.h>
#define ZTE_CORE_UNIT_TEST
#undef SQM_UCI_PATH
#define SQM_UCI_PATH "sqm-npu"
#define access(path, mode) access("uci", mode)
#define resolve_mac_or_ip(arg, mac, ip) ((void)(ip), parse_mac_str(arg, mac))
#include "sqm_ctl_policy.c"

static int mock_ioctl(unsigned long req, void *arg)
{
	if (req == NNP_IOC_GET_QOS_STATUS)
		return 0;
	assert(req == NNP_IOC_SQM_CMD);
	const struct zte_npu_sqm_cmd_req *cmd = arg;
	fwrite((const void *)(uintptr_t)cmd->buf_ptr, 1, cmd->len, stdout);
	return getenv("FAIL_NNP") ? -EIO : 0;
}

int main(int argc, char **argv)
{
	zc_set_npu_ioctl_mock(mock_ioctl);
	zc_set_root_prefix(getenv("MOCK_ROOT"));
	return cmd_app_limit(argc, argv);
}
"""

uci = """#!/bin/sh
case "$*" in
    '-q changes sqm-npu')
        [ -z "$FAIL_CHANGES" ] || exit 1
        if [ -n "$LATE_PENDING" ] && [ ! -s checks ]; then
            echo 1 > checks
            exit 0
        fi
        [ -z "$PENDING$LATE_PENDING" ] || echo "sqm-npu.wan.enabled=1" ;;
    '-q batch')
        /bin/cat >> batch
        [ -z "$FAIL_UCI" ] || exit 1
        /bin/cat after > sqm-npu ;;
    *) exit 2 ;;
esac
"""

base = "config sqm 'wan'\n"
rule = "config app_limit 'al_all_c4'\n"
saved = base + rule + """option enabled '1'
option app_id '0'
option cat_id '4'
option up_kbps '1024'
option down_kbps '2048'
"""
clear = "clear"
delete = "del cat:4"
set_limit = "set cat:4 any 1024 2048"

with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    (work / "zte").mkdir()
    shutil.copyfile(packages / "kernel/nnp/src/nnp_uapi.h", work / "zte/nnp_uapi.h")
    (work / "linux").mkdir()
    (work / "linux/zte_flow_audit.h").touch()
    (work / "runner.c").write_text(runner)
    (work / "uci").write_text(uci)
    (work / "uci").chmod(0o700)
    cc = shlex.split(os.environ.get("CC", "cc"))
    subprocess.run(cc + [
        "-std=gnu11", "-Wall", "-Wextra", "-ffunction-sections", "-fdata-sections",
        "-I.", "-I", src, "-I", core, "runner.c", core / "zte_core_common.c",
        src / "sqm_ctl_common.c", src / "oaf_db.c", "-Wl,--gc-sections", "-lm", "-o", "test",
    ], cwd=work, check=True)

    def run(command, rc, before=saved, after=base, **flags):
        (work / "sqm-npu").write_text(before)
        (work / "after").write_text(after)
        (work / "checks").write_text("")
        batch = work / "batch"
        batch.write_text("")
        result = subprocess.run(
            ["./test", "app-limit", *command.split()], cwd=work, env={"PATH": tmp, **flags},
            capture_output=True, text=True,
        )
        assert result.returncode == rc, (command, result)
        actions = [line for line in batch.read_text().splitlines() if line]
        if rc and (actions or flags.get("LATE_PENDING")):
            assert "runtime updated" in result.stderr, result
        return result.stdout, actions

    for command in (clear, delete, set_limit):
        runtime, actions = run(command, 1, FAIL_NNP="1")
        assert runtime and not actions
        assert run(command, 1, FAIL_UCI="1")[1]
        assert run(command, 1, PENDING="1") == ("", [])
        assert run(command, 1, FAIL_CHANGES="1") == ("", [])
        runtime, actions = run(command, 1, LATE_PENDING="1")
        assert runtime and not actions
        runtime, actions = run(command, 0, PENDING="1", MOCK_ROOT="/mock")
        assert runtime and not actions

    names = [f"al_all_a{i}" for i in range(1, 130)]
    many = base + "".join(
        f"config app_limit '{name}'\noption app_id '{i}'\noption up_kbps '512'\n"
        for i, name in enumerate(names, 1)
    )
    runtime, actions = run(clear, 0, before=many)
    assert runtime == "flow-cap clear-l7\n"
    assert actions == [f"delete sqm-npu.{name}" for name in names] + ["commit sqm-npu"]
    assert run(clear, 1, before=many, after=base + rule)[1]
    anonymous = saved.replace(" 'al_all_c4'", "")
    duplicate = saved + "config host_limit 'al_all_c4'\n"
    for before in (anonymous, duplicate, saved + saved[len(base):]):
        for command in (clear, delete, set_limit):
            assert run(command, 1, before=before) == ("", [])
    assert not run(clear, 0, before=base)[1]
    for command in (delete, "set cat:4 any 0 0"):
        runtime, actions = run(command, 0, before=many + saved[len(base):], after=many)
        assert runtime == "flow-cap set group any any any any any 0 0 0 cat:4\n"
        assert actions == ["delete sqm-npu.al_all_c4", "commit sqm-npu"]
        assert not run(command, 0, before=many)[1]
        assert run(command, 1, after=saved)[1]
    assert run(set_limit, 1, after=saved.replace("2048", "2049"))[1]
    runtime, actions = run(set_limit, 0, before=base, after=saved)
    assert runtime == "flow-cap set group any any any any any 1024 2048 0 cat:4\n"
    assert "set sqm-npu.al_all_c4.down_kbps='2048'" in actions
    assert actions[-1] == "commit sqm-npu"

    custom = saved.replace("al_all_c4", "video")
    mac = "02:00:00:00:00:42"
    device = saved[len(base):].replace("al_all_c4", "phone") + f"option mac '{mac}'\n"
    app = saved[len(base):].replace("al_all_c4", "music").replace("app_id '0'", "app_id '7'")
    mixed = custom + device + app
    for command, name, after in (
        (delete, "video", base + device + app),
        (f"{delete} {mac}", "phone", custom + app),
        ("del app:7", "music", custom + device),
    ):
        assert run(command, 0, before=mixed, after=after)[1] == [
            f"delete sqm-npu.{name}", "commit sqm-npu",
        ]
    disabled = custom.replace("enabled '1'", "enabled '0'") + "option mac 'ANY'\n"
    assert run(set_limit, 0, before=disabled, after=custom)[1][0] == "set sqm-npu.video=app_limit"
    for before in (base + "config host_limit 'al_all_c4'\n", saved.replace("cat_id '4'", "cat_id '3'"),
                   saved + custom[len(base):], saved.replace("al_all_c4", "x" * 40)):
        for command in (delete, set_limit):
            assert run(command, 1, before=before) == ("", [])
    print("app-limit mutation tests passed")

"""Exercise the actual DFS block of hostapd's ubus.c with a mock clock and blob sink.

Run python3 test_cac.py /path/to/ubus.c with a host C compiler and UBSan.
The optional --before /path/to/original.c reproduces the pre-fix display.
"""
from pathlib import Path
import argparse
import os
import re
import subprocess
import tempfile

prefix = r"""
#include <assert.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
struct os_reltime { long sec, usec; };
struct iface {
    unsigned int dfs_cac_ms;
    unsigned int cac_started:1;
    struct os_reltime dfs_cac_start;
};
struct hostapd_data { struct iface *iface; };
struct blob { uint32_t total, left; uint8_t active; };
static struct os_reltime age;
static void os_reltime_age(const struct os_reltime *start, struct os_reltime *out) {
    (void)start;
    *out = age;
}
static void *blobmsg_open_table(struct blob *out, const char *field) {
    assert(!strcmp(field, "dfs"));
    return out;
}
static void blobmsg_close_table(struct blob *out, void *table) { assert(out == table); }
static void blobmsg_add_u32(struct blob *out, const char *field, uint32_t v) {
    if (!strcmp(field, "cac_seconds")) out->total = v;
    else { assert(!strcmp(field, "cac_seconds_left")); out->left = v; }
}
static void blobmsg_add_u8(struct blob *out, const char *field, uint8_t v) {
    assert(!strcmp(field, "cac_active")); out->active = v;
}
static struct blob status(unsigned int ms, bool active, long sec, long usec) {
    struct iface iface = { .dfs_cac_ms = ms, .cac_started = active };
    struct hostapd_data data = { &iface }, *hapd = &data;
    struct blob b = {UINT32_MAX, UINT32_MAX, UINT8_MAX};
    void *dfs_table;
    age = (struct os_reltime){sec, usec};
"""
suffix = r"""
    return b;
}
int main(void) {
    const unsigned int ms[] = { 0, 1, 999, 1000, 1001, 59999, 60000, 60500, 65000, 600000, 605000, UINT_MAX };
    const long age_us[] = {0, 1, 999999};
    unsigned int count = 0;
    for (size_t i = 0; i < sizeof(ms) / sizeof(ms[0]); ++i) {
        const long total = ms[i] / 1000;
        const long ages[] = { LONG_MIN, -2, -1, 0, 1, 59, 60, 61, total - 1, total, total + 1, LONG_MAX };
        for (int on = 0; on <= 1; ++on)
            for (size_t j = 0; j < sizeof(ages) / sizeof(ages[0]); ++j)
                for (size_t k = 0; k < sizeof(age_us) / sizeof(age_us[0]); ++k) {
                    const long elapsed = ages[j] < 0 ? 0 : ages[j] > total ? total : ages[j];
                    struct blob s = status(ms[i], on, ages[j], age_us[k]);
                    assert(s.total == (uint32_t)total);
                    assert(s.active == on);
                    assert(s.left == (uint32_t)(on ? total - elapsed : 0));
                    assert(s.left <= s.total);
                    ++count;
                }
    }
    printf("after: ms=60000 elapsed=61 left=%u; %u cases passed\n", status(60000, true, 61, 0).left, count);
}
"""
before = r"""
    return b;
}
int main(void) {
    struct blob s = status(60000, true, 61, 0);
    printf("before: ms=60000 elapsed=61 left=%u\n", s.left);
    assert(s.left == UINT32_MAX);
}
"""

def run(source, old):
    text = source.read_text(encoding="utf-8")
    body = text.split("hostapd_bss_get_status(", 1)[1].split("\n}", 1)[0]
    decls = re.findall(r"^\s*(?:struct os_reltime now|long cac_seconds);", body, re.M)
    region = body[body.index("/* DFS */"):body.index("blobmsg_close_table(&b, dfs_table);") + len("blobmsg_close_table(&b, dfs_table);")]
    with tempfile.TemporaryDirectory() as td:
        p = Path(td)
        (p / "case.c").write_text(prefix + "\n".join(decls) + "\n" + region + (before if old else suffix),
                                  encoding="utf-8")
        compiler = os.environ.get("HOSTCC", "cc")
        subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                        "-fsanitize=undefined", "-fno-sanitize-recover=all",
                        "case.c", "-o", "case"], check=True, cwd=p)
        subprocess.run(["./case"], check=True, cwd=p)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("ubus", type=Path)
    parser.add_argument("--before", type=Path)
    args = parser.parse_args()
    if args.before:
        run(args.before, True)
    run(args.ubus, False)

#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-only
# Pass the prepared fstools block.c. No mounts, devices or helpers are used.
set -eu
src=${1:?usage: test-mount-charset.sh /path/to/patched/block.c}
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
# Use the actual parser, flags, mount loop and helper fallback from block.c.
sed -n '/^struct mount_flag {/,/^};/p; /^static const struct mount_flag mount_flags\[\]/,/^};/p; /^static void parse_mount_options(/,/^}/p; /^static const char \* const ntfs_fs\[\]/,/^static int blockd_notify(/{ /^static int blockd_notify(/!p; }' "$src" > "$temp/logic.inc"
cat > "$temp/check.c" <<'EOF'
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
struct mount { uint32_t flags; char *options; };
static const char *expected_fs, *expected_opts;
static int failure, attempts, helpers, cases;
static unsigned long expected_flags;

static int fake_mount(const char *src, const char *dst, const char *fs,
                      unsigned long flags, const void *opts)
{
	const char *fallback[] = { "ntfs3", "ntfs-3g", "antfs", "ntfs" };
	assert(!strcmp(src, "source") && !strcmp(dst, "target"));
	assert(flags == expected_flags);
	if (!attempts) {
		assert(!strcmp(fs, expected_fs));
		if (strcmp(opts, expected_opts)) {
			fprintf(stderr, "%s got '%s', expected '%s'\n", fs, (const char *)opts, expected_opts);
			exit(1);
		}
	} else {
		assert(failure == ENODEV && attempts < 4);
		assert(!strcmp(fs, fallback[attempts]) && !strcmp(opts, "uid=5"));
	}
	attempts++;
	errno = failure;
	return failure ? -1 : 0;
}

static int exec_mount(const char *src, const char *dst, const char *fs, const char *opts)
{
	assert(!strcmp(src, "source") && !strcmp(dst, "target"));
	assert(attempts == 4 && !strcmp(fs, "ntfs3"));
	assert(opts && !strcmp(opts, "uid=5,ro"));
	helpers++;
	return 0;
}

#define mount(...) fake_mount(__VA_ARGS__)
#include "logic.inc"

static void check(const char *type, const char *opts, const char *want, int error)
{
	struct mount m;
	int rc;
	parse_mount_options(&m, opts && *opts ? strdup(opts) : NULL);
	expected_fs = !strcmp(type, "ntfs") ? "ntfs3" : type;
	expected_opts = want;
	expected_flags = opts && !strncmp(opts, "ro,", 3) ? MS_RDONLY : 0;
	failure = error;
	attempts = helpers = 0;
	rc = handle_mount("source", "target", type, opts ? &m : NULL);
	if (error == ENODEV)
		assert(!rc && attempts == 4 && helpers == 1);
	else if (error == E2BIG)
		assert(rc == -1 && errno == error && !attempts && !helpers);
	else {
		assert((error ? rc == -1 && errno == error : rc == 0));
		assert(attempts == 1 && helpers == 0);
	}
	free(m.options);
	cases++;
}

int main(void)
{
	char *large = malloc(getpagesize());
	assert(large);
	memset(large, 'a', getpagesize() - 1);
	large[getpagesize() - 1] = 0;

	check("ntfs", NULL, "iocharset=utf8", 0);
	check("ntfs3", "", "iocharset=utf8", 0);
	check("vfat", NULL, "utf8", 0);
	check("vfat", "rw", "utf8", 0);
	check("vfat", "ro,codepage=936", "codepage=936,utf8", 0);
	check("ntfs", "ro,uid=5", "uid=5,iocharset=utf8", ENODEV);
	check("ntfs", "ro,uid=5", "uid=5,iocharset=utf8", EINVAL);
	check("ntfs3", "iocharset=cp936,uid=5", "iocharset=cp936,uid=5", 0);
	check("vfat", "uid=5,iocharset=iso8859-1", "uid=5,iocharset=iso8859-1", 0);
	check("vfat", "utf8", "utf8", 0);
	check("vfat", "utf8=0", "utf8=0", 0);
	check("vfat", "uid=1,utf8=1,gid=2", "uid=1,utf8=1,gid=2", 0);
	check("vfat", "uni_xlate", "uni_xlate", 0);
	check("vfat", "uni_xlate=0", "uni_xlate=0", 0);
	check("vfat", "xutf8,utf8x", "xutf8,utf8x,utf8", 0);
	check("ntfs", "label=iocharset", "label=iocharset,iocharset=utf8", 0);
	check("exfat", NULL, "", 0);
	check("ext4", "ro,discard", "discard", 0);
	check("ntfs-3g", "uid=5", "uid=5", 0);
	check("vfat", large, "", E2BIG);
	free(large);
	printf("%d mount charset cases passed\n", cases);
	return 0;
}
EOF
# CFLAGS and RUNNER can select sanitizers or a cross-compiler and emulator.
# shellcheck disable=SC2086
${CC:-cc} ${CFLAGS:--O2 -Wall -Werror -Wformat=2} "$temp/check.c" -o "$temp/check"
${RUNNER:-} "$temp/check"

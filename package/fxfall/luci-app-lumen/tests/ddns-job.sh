#!/bin/sh
# SPDX-License-Identifier: MIT
# Run with sh from any directory. Exercises the Lumen async DDNS worker and
# job-status JSON contract with a mock lumend, without OpenWrt.
set -eu

here="$(cd "$(dirname "$0")" && pwd)"
src="$here/../root/usr/libexec/lumen/lumen-ctl"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/run" "$tmp/etc"

cat > "$tmp/mock_lumend.sh" <<'MOCK'
#!/bin/sh
if [ "$1" = "ddns-sync" ]; then
	printf '%s\n' "$*" >> "$MOCK_ARGS_LOG"
	sleep 2
	printf '{"ok":false,"updated":1,"skipped":2,"failed":1,"errors":[{"id":"v4","domains":"a.example.com","message":"Dynv6 list network error: HTTP read timed out","ipv4_ok":false,"ipv6_ok":true}],"error":"A a.example.com: Dynv6 list network error: HTTP read timed out"}\n'
	exit 1
fi
exit 0
MOCK
chmod +x "$tmp/mock_lumend.sh"
export MOCK_ARGS_LOG="$tmp/args.log"

ctl="$tmp/lumen-ctl"
sed \
	-e "s#^LUMEND=.*#LUMEND=\"$tmp/mock_lumend.sh\"#" \
	-e "s#^RUNTIME_DIR=.*#RUNTIME_DIR=\"$tmp/run\"#" \
	-e "s#^ETC_DIR=.*#ETC_DIR=\"$tmp/etc\"#" \
	-e "s#^PID_FILE=.*#PID_FILE=\"$tmp/run/lumend.pid\"#" \
	-e "s#^LOG_FILE=.*#LOG_FILE=\"$tmp/run/lumen.log\"#" \
	-e "s#^ACME_JOB_FILE=.*#ACME_JOB_FILE=\"$tmp/run/acme_job.json\"#" \
	-e "s#^DDNS_JOB_FILE=.*#DDNS_JOB_FILE=\"$tmp/run/ddns_job.json\"#" \
	-e "s#^DDNS_LOCK_FILE=.*#DDNS_LOCK_FILE=\"$tmp/run/ddns.lock\"#" \
	-e "s#^ACME_LOCK_FILE=.*#ACME_LOCK_FILE=\"$tmp/run/acme.lock\"#" \
	-e "s#mv -f #$tmp/mock_mv.sh -f #g" \
	-e "s#/usr/libexec/lumen/lumen-ctl#$tmp/lumen-ctl#g" \
	"$src" > "$ctl"
chmod +x "$ctl"

fail() { echo "FAIL: $*" >&2; exit 1; }

# Invalid id is rejected without starting a worker.
out="$(sh "$ctl" ddns-sync-start 'bad;id' 1)"
case "$out" in *'"ok":false'*'invalid ddns id'*) ;; *) fail "invalid id accepted: $out" ;; esac

# Pause the first caller just after it publishes the running job, before
# it can spawn the worker. A second caller must not claim this slot.
cat > "$tmp/mock_mv.sh" <<'MOCK'
#!/bin/sh
mv "$@" || exit 1
if [ -n "${MOCK_GATE:-}" ] && [ ! -f "$MOCK_GATE/ready" ]; then
	: > "$MOCK_GATE/ready"
	i=0
	while [ ! -f "$MOCK_GATE/resume" ]; do
		i=$((i + 1))
		[ "$i" -lt 100 ] || exit 1
		sleep 0.05
	done
fi
MOCK
chmod +x "$tmp/mock_mv.sh"
(
	out="$(MOCK_GATE="$tmp" sh "$ctl" ddns-sync-start v4 1)"
	printf '%s\n' "$out" > "$tmp/start.json"
) &
starter=$!
i=0
while [ ! -f "$tmp/ready" ]; do
	i=$((i + 1))
	[ "$i" -lt 100 ] || fail "first caller did not publish the job"
	sleep 0.05
done
touch -d '10 seconds ago' "$tmp/run/ddns_job.json" 2>/dev/null || true
pending="$(sh "$ctl" ddns-job-status)"
other="$(sh "$ctl" ddns-sync-start v6 1)"
: > "$tmp/resume"
wait "$starter"
case "$other" in *'"already_running":true'*) ;; *) fail "second start accepted before worker: $other" ;; esac

case "$pending" in *'"id":"v4"'*'"running":true'*) ;; *) fail "reserved job lost: $pending" ;; esac

# The accepted request must return before the mock worker completes.
out="$(cat "$tmp/start.json")"
case "$out" in *'"ok":true'*'"started":true'*) ;; *) fail "start failed: $out" ;; esac
sleep 0.2

# Concurrent start is rejected while the worker holds the lock.
out="$(sh "$ctl" ddns-sync-start v4 1)"
case "$out" in *'"already_running":true'*) ;; *) fail "concurrent start not rejected: $out" ;; esac

# Worker result must keep the structured errors array and mark done.
i=0
while [ "$i" -lt 50 ]; do
	out="$(sh "$ctl" ddns-job-status)"
	case "$out" in *'"running":true'*) ;; *) break ;; esac
	i=$((i + 1))
	sleep 0.2
done
case "$out" in
	*'"ok":false'*'"updated":1'*'"skipped":2'*'"failed":1'*'"errors":['*'"message":"Dynv6 list network error'*'"running":false'*'"done":true'*)
		;;
	*) fail "unexpected final job status: $out" ;;
esac
case "$(cat "$MOCK_ARGS_LOG")" in
	"ddns-sync v4 --force") ;;
	*) fail "worker arguments not passed through" ;;
esac

# Stale running job (lock free, old mtime) is marked failed by status.
printf '{"id":"v4","kind":"ddns","running":true,"done":false,"ok":false,"stage":"x","updated_at":1}\n' > "$tmp/run/ddns_job.json"
touch -d '10 seconds ago' "$tmp/run/ddns_job.json" 2>/dev/null || sleep 5
out="$(sh "$ctl" ddns-job-status)"
case "$out" in *'"done":true'*'DDNS worker exited unexpectedly'*) ;; *) fail "stale job not detected: $out" ;; esac

echo "ddns-job tests passed"

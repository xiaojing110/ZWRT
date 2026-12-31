#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Exercise start_service without reading host UCI, recovering files or starting a daemon.
set -eu
. "$(dirname "$0")/../files/zmesh-agent.init"
PROG=/bin/sh
recover_pending_net_adopt() { :; }
procd_open_instance() { opened=1; }
procd_set_param() { :; }
procd_append_param() { :; }
procd_close_instance() { :; }

uci() {
	case "$3" in
		zmesh.global.agent_disabled) echo "$agent_flag" ;;
		zmesh.global.user_disabled) echo "$user_flag" ;;
		zte_mesh.global.agent_disabled) echo "$old_agent" ;;
		zte_mesh.global.user_disabled) echo "$old_user" ;;
		zmesh.global.auto_adopt_fttr) echo "$adopt" ;;
		*) echo '' ;;
	esac
}

check_start() {
	opened=0
	agent_flag=$2 user_flag=$3 old_agent=$4 old_user=$5 adopt=$6
	start_service
	if [ "$opened" != "$1" ]; then
		echo "unexpected procd start=$opened for $*" >&2
		exit 1
	fi
}

# The init gate must work even with the FTTR runtime checks turned off.
check_start 1 '' '' '' '' 1
for flag in 1 true YeS ON Enabled; do
	check_start 0 "$flag" '' '' '' 0
	check_start 0 '' "$flag" '' '' 0
	check_start 0 '' '' "$flag" '' 1
	check_start 0 '' '' '' "$flag" 1
done
# A current false value wins over the same legacy option, independently.
check_start 1 off 0 1 1 1
check_start 0 0 '' 1 yes 1
check_start 0 '' no on 1 1
# An explicit rejoin clears the flags.
check_start 1 '' '' '' '' 0
echo '[PASS] init respects disabled flags and per-option legacy fallback'

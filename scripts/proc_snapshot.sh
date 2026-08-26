#!/usr/bin/env bash
# Run every /proc/<pid> read from the before/during uprobe captures and save the
# raw output to a file. Counters that only mean something over time are read
# several times, labelled 1st/2nd/3rd sample.
#
# Usage:
#   sudo scripts/proc_snapshot.sh [-n SAMPLES] [-i INTERVAL] <pid> <outfile>
#
# Example:
#   sudo scripts/proc_snapshot.sh 8445 before.txt
#   sudo scripts/proc_snapshot.sh 8445 during.txt
#   sudo scripts/proc_snapshot.sh 8445 after.txt

set -uo pipefail

SAMPLES=5
INTERVAL=2

ARGS=("$@")
while (($#)); do
    case $1 in
        -n) SAMPLES=$2; shift 2 ;;
        -i) INTERVAL=$2; shift 2 ;;
        *)  break ;;
    esac
done

PID=${1:-}
OUT=${2:-}
[[ -n $PID && -n $OUT ]] || { sed -n '2,13p' "$0" | cut -c3-; exit 1; }
[[ -d /proc/$PID ]] || { echo "no such process: $PID" >&2; exit 1; }

if ((EUID != 0)); then
    exec sudo -- "$(readlink -f "$0")" "${ARGS[@]}"
fi

# Read once — these do not change while the process runs.
ONESHOT=(cmdline comm maps smaps smaps_rollup statm wchan stack syscall
         limits personality patch_state oom_adj oom_score
         ksm_merging_pages ksm_stat latency sessionid loginuid
         uid_map gid_map projid_map timens_offsets timers timerslack_ns
         environ mounts mountinfo mountstats)

# Read repeatedly — cumulative counters, only useful as a delta.
SAMPLED=(stat status sched schedstat io)

ordinal() {
    case $1 in
        1) echo 1st ;; 2) echo 2nd ;; 3) echo 3rd ;; *) echo "${1}th" ;;
    esac
}

run() {
    echo
    echo "=============================================================="
    echo "\$ $*"
    echo "=============================================================="
    # environ/cmdline are NUL-separated; left raw they make the whole output
    # file count as binary, so grep and diff refuse to touch it.
    case ${2:-} in
        */environ | */cmdline) "$@" 2>&1 | tr '\0' '\n' ;;
        *)                     "$@" 2>&1 ;;
    esac
}

{
    echo "pid $PID    $(date -Is)    $(uname -sr)"
    echo "starttime: $(awk '{sub(/^.*\) /,""); print $20}' "/proc/$PID/stat")"

    for f in "${ONESHOT[@]}"; do run cat "/proc/$PID/$f"; done
    run ls -l "/proc/$PID/ns"
    run ls "/proc/$PID/task"

    for ((n = 1; n <= SAMPLES; n++)); do
        echo
        echo "##### $(ordinal "$n") sample #####"
        for f in "${SAMPLED[@]}"; do run cat "/proc/$PID/$f"; done
        ((n < SAMPLES)) && sleep "$INTERVAL"
    done
} >"$OUT"

[[ -n ${SUDO_UID:-} ]] && chown "$SUDO_UID:${SUDO_GID:-}" "$OUT"
echo "wrote $OUT" >&2

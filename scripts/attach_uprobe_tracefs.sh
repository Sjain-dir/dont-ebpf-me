#!/usr/bin/env bash
# Attach a uprobe via the tracefs uprobe_events interface — same kernel
# mechanism a BPF uprobe uses, no BPF toolchain required.
#
# Usage:
#   sudo scripts/attach_uprobe_tracefs.sh attach  <binary> <symbol> [offset_hex]
#   sudo scripts/attach_uprobe_tracefs.sh detach  <symbol>
#   sudo scripts/attach_uprobe_tracefs.sh watch   <symbol>   # tail hit events
#   sudo scripts/attach_uprobe_tracefs.sh status
#
# Example:
#   sudo scripts/attach_uprobe_tracefs.sh attach target/release/dont-ebpf-me process_trade_batch
#   sudo scripts/attach_uprobe_tracefs.sh watch process_trade_batch
#   sudo scripts/attach_uprobe_tracefs.sh detach process_trade_batch

set -euo pipefail

TRACEFS=/sys/kernel/debug/tracing
GROUP=dontebpfme
EVENTS_FILE="$TRACEFS/uprobe_events"

die() { echo "error: $*" >&2; exit 1; }

require_root() {
    [[ $EUID -eq 0 ]] || die "must run as root (writes to $TRACEFS); try: sudo $0 $*"
}

require_tracefs() {
    [[ -d "$TRACEFS" ]] || die "$TRACEFS not mounted (is debugfs/tracefs available?)"
    [[ -w "$EVENTS_FILE" ]] || die "$EVENTS_FILE not writable — need root"
}

# Resolve a symbol to a file offset via readelf's full symtab (nm -D is
# empty for a plain PIE executable; readelf -sW reads .symtab instead).
resolve_offset() {
    local binary=$1 symbol=$2
    local line
    line=$(readelf -sW "$binary" 2>/dev/null | awk -v sym="$symbol" '$8 == sym { print; exit }')
    [[ -n "$line" ]] || die "symbol '$symbol' not found in $binary (stripped? mangled? check readelf -sW $binary)"
    # readelf -sW columns: Num Value Size Type Bind Vis Ndx Name
    awk '{ print $2 }' <<<"$line"
}

cmd_attach() {
    local binary=$1 symbol=$2 offset_hex=${3:-}
    require_root attach "$binary" "$symbol"
    require_tracefs
    [[ -f "$binary" ]] || die "binary not found: $binary"
    binary=$(readlink -f "$binary")

    if [[ -z "$offset_hex" ]]; then
        offset_hex=$(resolve_offset "$binary" "$symbol")
        echo "resolved $symbol -> file offset 0x$offset_hex in $binary"
    fi

    local event="${symbol}"
    echo "p:${GROUP}/${event} ${binary}:0x${offset_hex}" > "$EVENTS_FILE" \
        || die "failed to register uprobe (already attached? try detach first)"
    echo 1 > "$TRACEFS/events/${GROUP}/${event}/enable"

    echo "attached: p:${GROUP}/${event} @ ${binary}:0x${offset_hex}"
    echo "this is the same kernel patch a BPF uprobe performs — the *virtual*"
    echo "address in a running process is (load_bias + 0x${offset_hex}); for a"
    echo "non-PIE binary or to sanity-check the raw file bytes:"
    echo "  od -An -tx1 -j 0x${offset_hex} -N 4 ${binary}"
}

cmd_detach() {
    local symbol=$1
    require_root detach "$symbol"
    require_tracefs
    if [[ -f "$TRACEFS/events/${GROUP}/${symbol}/enable" ]]; then
        echo 0 > "$TRACEFS/events/${GROUP}/${symbol}/enable" || true
    fi
    echo "-:${GROUP}/${symbol}" > "$EVENTS_FILE" \
        || die "failed to remove uprobe (not attached?)"
    echo "detached: ${GROUP}/${symbol}"
}

cmd_watch() {
    local symbol=$1
    require_root watch "$symbol"
    require_tracefs
    [[ -f "$TRACEFS/events/${GROUP}/${symbol}/enable" ]] || die "no such probe: ${GROUP}/${symbol} (attach first)"
    echo "watching ${GROUP}/${symbol} hits (Ctrl-C to stop)..."
    cat "$TRACEFS/trace_pipe"
}

cmd_status() {
    require_root status
    require_tracefs
    echo "--- registered uprobe_events ---"
    grep -E "^[pr]:${GROUP}/" "$EVENTS_FILE" 2>/dev/null || echo "(none)"
    echo "--- enabled state ---"
    for d in "$TRACEFS/events/${GROUP}"/*/; do
        [[ -d "$d" ]] || continue
        printf '%-40s %s\n' "$(basename "$d")" "$(cat "$d/enable" 2>/dev/null)"
    done
}

case "${1:-}" in
    attach) shift; [[ $# -ge 2 ]] || die "usage: $0 attach <binary> <symbol> [offset_hex]"; cmd_attach "$@" ;;
    detach) shift; [[ $# -ge 1 ]] || die "usage: $0 detach <symbol>"; cmd_detach "$@" ;;
    watch)  shift; [[ $# -ge 1 ]] || die "usage: $0 watch <symbol>"; cmd_watch "$@" ;;
    status) cmd_status ;;
    *) die "usage: $0 {attach|detach|watch|status} ..." ;;
esac

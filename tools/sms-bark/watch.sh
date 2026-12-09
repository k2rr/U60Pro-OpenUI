#!/bin/sh
set -u
umask 077
base=/data/u60pro/sms-bark
export GOMAXPROCS=1 GOMEMLIMIT=12MiB
sample=0
period=60
case "${1:-}" in
    '') [ -f "$base/enabled" ] || exit 0 ;;
    --measure-idle) sample=1; period=8 ;;
    *) exit 2 ;;
esac
tmp=$(mktemp -d /tmp/u60-sms-listen.XXXXXX) || exit 1
listener=''
worker=''
cleanup() {
    trap - EXIT HUP INT TERM
    for pid in "$worker" "$listener"; do
        if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi
    done
    rm -f "$tmp/events"
    rmdir "$tmp"
}
trap cleanup EXIT
trap 'exit 0' HUP INT TERM
mkfifo "$tmp/events" || exit 1
reconcile() {
    # The short measurement mode never runs a worker or reads the inbox.
    [ "$sample" -eq 0 ] || return 0
    "$base/worker" sync &
    worker=$!
    wait "$worker" || :
    worker=''
}
while [ "$sample" -eq 1 ] || [ -f "$base/enabled" ]; do
    /bin/ubus -S -t "$period" listen zwrt_wms_status_event > "$tmp/events" &
    listener=$!
    exec 3< "$tmp/events"
    reconcile
    while IFS= read -r event <&3; do
        case "$event" in
            *'"new_sms_received"'*)
                # Allow WMS to finish storing the indicated SMS.
                sleep 1
                reconcile
                ;;
        esac
    done
    exec 3<&-
    wait "$listener" || :
    listener=''
    [ "$sample" -eq 0 ] || exit 0
    sleep 1
done

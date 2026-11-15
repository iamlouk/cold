#!/bin/sh
# Drive a guest that waits for signals from outside the process.
#
# The guest prints its pid (cold's, since `getpid` is the host's) and then waits,
# so both signals are sent only after the handlers are installed. Its stdin is a
# FIFO held open and never written, so the second round blocks in `read` and the
# signal is certain to arrive while cold is emulating that syscall rather than
# while the guest is running its own code.
#
# The guest's output goes through a FIFO too, so the driver *blocks* on the line
# it is waiting for instead of polling for it. A poll loop needs a sleep, and a
# sleep is both slower than the thing it waits for and a source of flakiness on
# a loaded machine.
#
# Usage: signal-external.sh <cold> <sysroot> <guest> <out> <fifo>
set -e
cold=$1
sysroot=$2
guest=$3
out=$4
fifo=$5
pipe=$out.pipe

rm -f "$fifo" "$pipe" "$out"
mkfifo "$fifo" "$pipe"
# Read-write, so opening it never blocks; the write end is then held open and
# never written, which is what makes the guest's `read` block.
exec 9<>"$fifo"

"$cold" load --arch aarch64 --sysroot "$sysroot" --run --verbose 1 "$guest" \
    < "$fifo" > "$pipe" 2>&1 &
pid=$!
# Opening the read end is what lets the guest's redirect above complete.
exec 8< "$pipe"

# A watchdog, so a guest that hangs fails this test instead of the whole suite.
# It costs nothing when the guest behaves: the script exits first, and the trap
# kills the watchdog before its sleep is up. Its own stdio and the two FIFOs are
# closed, or it would hold the driver's output pipe open for the whole sleep and
# lit would wait for it.
WATCHDOG_SECONDS=10
( exec 8<&- 9<&-; sleep "$WATCHDOG_SECONDS"; kill -9 "$pid" 2>/dev/null ) \
    >/dev/null 2>&1 &
watchdog=$!
trap 'kill -9 $pid $watchdog 2>/dev/null || true' EXIT

# Copy the guest's output into `$out` until a line starts with `$1`. Blocks, so
# there is no interval to tune and nothing to sleep on.
wait_for() {
    while IFS= read -r line <&8; do
        printf '%s\n' "$line" >> "$out"
        case $line in
        "$1"*) return 0 ;;
        esac
    done
    echo "guest never printed $1" >&2
    exit 1
}

wait_for 'pid='
kill -USR1 "$(sed -n 's/^pid=//p' "$out" | head -1)"
wait_for 'first hits='
kill -USR2 "$(sed -n 's/^pid=//p' "$out" | head -1)"

# Drain the rest, so `$out` holds the whole transcript for FileCheck. The loop
# ends when the guest closes its stdout, which is when it exits.
while IFS= read -r line <&8; do
    printf '%s\n' "$line" >> "$out"
done
# The guest's exit status is cold's now, and this script only cares that it ran.
wait "$pid" || true

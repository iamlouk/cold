#!/bin/sh
# Drive a guest that waits for signals from outside the process.
#
# The guest prints its pid (cold's, since `getpid` is the host's) and then waits,
# so both signals are sent only after the handlers are installed. Its stdin is a
# FIFO held open and never written, so the second round blocks in `read` and the
# signal is certain to arrive while cold is emulating that syscall rather than
# while the guest is running its own code.
#
# Usage: signal-external.sh <cold> <sysroot> <guest> <out> <fifo>
set -e
cold=$1
sysroot=$2
guest=$3
out=$4
fifo=$5

rm -f "$fifo"
mkfifo "$fifo"
# Read-write, so opening it never blocks; the write end is then held open and
# never written, which is what makes the guest's `read` block.
exec 9<>"$fifo"

"$cold" load --arch aarch64 --sysroot "$sysroot" --run "$guest" < "$fifo" > "$out" 2>&1 &
pid=$!
# `|| true`: by the time this runs the guest has usually exited, and a failing
# `kill` would otherwise become the script's exit status.
trap 'kill -9 $pid 2>/dev/null || true' EXIT

# Wait for a line to appear in the guest's output, giving up rather than hanging
# the suite if it never does.
wait_for() {
    i=0
    while ! grep -q "$1" "$out" 2>/dev/null; do
        i=$((i + 1))
        if [ "$i" -gt 200 ]; then
            echo "guest never printed $1" >&2
            exit 1
        fi
        sleep 0.05
    done
}

wait_for '^pid='
kill -USR1 "$(sed -n 's/^pid=//p' "$out" | head -1)"
wait_for '^first hits='
kill -USR2 "$(sed -n 's/^pid=//p' "$out" | head -1)"

# Bounded, like `wait_for`: a signal that never arrives leaves the guest blocked
# in `read` forever, and an unbounded `wait` would hang the whole suite instead
# of failing this one test.
i=0
while kill -0 "$pid" 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -gt 200 ]; then
        echo "guest did not exit after the second signal" >&2
        exit 1
    fi
    sleep 0.05
done
wait "$pid"

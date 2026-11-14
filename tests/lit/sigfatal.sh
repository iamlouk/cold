#!/bin/sh
# Run a guest that dies from a signal it raised itself, and report the exit
# status the shell sees.
#
# cold dies with the guest here rather than reporting a code, because the guest
# never installed a handler: the signal takes its default action, which is to
# terminate. So the only way to observe the convention is the shell's status.
#
# Usage: sigfatal.sh <cold> <guest>
set -e
cold=$1
guest=$2

status=0
"$cold" load --arch aarch64 --run "$guest" > /dev/null 2>&1 || status=$?
echo "exit=$status"

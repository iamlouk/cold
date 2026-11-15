#!/bin/sh
# Run a guest whose worker thread faults, and report the exit status the shell
# sees.
#
# The crash is fatal to the whole process, so there is no report to check: the
# only observable is the status, which is 128 + SIGSEGV. The guest's own output
# is echoed so the test can also assert that the "survived" line never appears.
#
# Usage: crashthread.sh <cold> <guest>
set -e
cold=$1
guest=$2

status=0
out=$("$cold" load --arch aarch64 --run "$guest" 2>&1) || status=$?
echo "exit=$status"
printf '%s\n' "$out"

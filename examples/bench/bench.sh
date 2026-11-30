#!/bin/sh
# cold's performance bench harness (measurement only; adds no repo code).
#
# Builds the fixtures in examples/bench/ into tests/build/ (gitignored, bench_*
# names so lit never sees them), runs every bench RUNS times and prints the
# median of each `BENCH <tag> <name> <value>` line as `RESULT <tag> <name> <median>`.
# Values are ns/op for sysbench and dlbench, total ns for iobench (turned into
# MiB/s below) and wall-clock ns for the loader/rv64 benches.
#
#   examples/bench/bench.sh [results-file]     # RUNS=7 by default, RUNS=N to override
#
# Needs a signed target/debug/cold (re-signed here) and, for the rv64 glibc
# hello, the LLVM build (COLD_LLVM_BIN). A real-Linux reference for sysbench
# is added when podman can run an arm64 alpine container.
set -eu

REPO=$(cd "$(dirname "$0")/../.." && pwd)
cd "$REPO"
COLD=${COLD_BIN:-$REPO/target/debug/cold}
BUILD=tests/build
BENCH=examples/bench
RUNS=${RUNS:-7}
LLVM_BIN=${COLD_LLVM_BIN:-/Users/lou/dev/llvm-project/build/rel+deb/bin}
LDLLD=${COLD_LDLLD:-/opt/homebrew/bin/ld.lld}
CLANG=${CLANG:-clang}
TARGET="--target=aarch64-linux-gnu"
DEBIAN=/Users/lou/dev/sysroots/debian-aarch64
OUT=${1:-} # optional results file

# --- build -------------------------------------------------------------------
if [ ! -x "$COLD" ]; then
    cargo build
fi
codesign -s - -f --entitlements "$(find "$(dirname "$COLD")/build" -name hv.entitlements -print -quit)" "$COLD" >/dev/null 2>&1 || true
make -C tests build/shims.o build/hello_glibc.elf >/dev/null
mkdir -p "$BUILD"

FREE="-nostdlib -ffreestanding -fno-stack-protector -fno-asynchronous-unwind-tables -O1 -I examples/guest"
for f in iobench tiny; do
    $CLANG $TARGET $FREE -c "$BENCH/$f.c" -o "$BUILD/bench_$f.o"
    $CLANG $TARGET -fuse-ld=lld -nostdlib -pie -o "$BUILD/bench_$f.elf" "$BUILD/bench_$f.o" "$BUILD/shims.o"
done
# sysbench is built -static-pie so the *same* binary also runs on real Linux
# arm64 (podman reference below); cold runs static-PIE guests fine.
$CLANG $TARGET $FREE -c "$BENCH/sysbench.c" -o "$BUILD/bench_sysbench.o"
$CLANG $TARGET -fuse-ld=lld -nostdlib -static-pie -o "$BUILD/bench_sysbench.elf" "$BUILD/bench_sysbench.o" "$BUILD/shims.o"
$CLANG -O1 -o "$BUILD/bench_hostio" "$BENCH/hostio.c"

SYSROOT=examples/sysroot
$CLANG $TARGET -O1 -fuse-ld=lld -pie -nostartfiles -nodefaultlibs \
    -isystem "$SYSROOT/usr/include" -isystem "$SYSROOT/usr/include/aarch64-linux-gnu" \
    -o "$BUILD/bench_dlbench.elf" "$BENCH/dlbench.c" examples/asm/glibcstart_aarch64.s \
    -L"$SYSROOT/lib" -lc
$CLANG $TARGET -O1 -fPIC -fuse-ld=lld -shared -nostdlib -o "$BUILD/libbenchplug.so" "$BENCH/plug.c"
m=0
while [ "$m" -lt 8 ]; do
    cp "$BUILD/libbenchplug.so" "$BUILD/libbenchplug$m.so"
    m=$((m + 1))
done

rustc --target riscv64gc-unknown-none-elf --crate-type bin --emit=obj -O "$BENCH/fib_riscv64.rs" -o "$BUILD/bench_fib.o"
"$COLD" link --arch riscv64 -o "$BUILD/bench_fib.elf" "$BUILD/bench_fib.o"
rustc --target riscv64gc-unknown-none-elf --crate-type bin --emit=obj -O examples/asm/sum_riscv64.rs -o "$BUILD/bench_sum.o"
"$COLD" link --arch riscv64 -o "$BUILD/bench_sum.elf" "$BUILD/bench_sum.o"

# The rv64 glibc hello, via the llc detour tests/lit/rv64-run.test uses.
$CLANG --target=aarch64-linux-gnu -D__riscv_xlen=64 -fPIC -O1 -emit-llvm -S \
    -isystem examples/sysroot-riscv64/usr/include \
    -isystem examples/sysroot-riscv64/usr/include/riscv64-linux-gnu \
    examples/hello_glibc.c -o "$BUILD/bench_hello.ll"
"$LLVM_BIN/llc" -mtriple=riscv64-unknown-linux-gnu -target-abi lp64d -relocation-model=pic \
    -filetype=obj -O1 "$BUILD/bench_hello.ll" -o "$BUILD/bench_hello_rv64.o"
"$LLVM_BIN/llvm-mc" -triple=riscv64-unknown-linux-gnu -mattr=+d -filetype=obj \
    examples/asm/glibcstart_riscv64.s -o "$BUILD/bench_start_rv64.o"
"$LDLLD" -pie -o "$BUILD/bench_hello_rv64.elf" "$BUILD/bench_hello_rv64.o" \
    "$BUILD/bench_start_rv64.o" -Lexamples/sysroot-riscv64/lib -lc

# 64 MiB of data for the read bench.
if [ ! -f "$BUILD/bench_io.dat" ]; then
    dd if=/dev/zero of="$BUILD/bench_io.dat" bs=1048576 count=64 2>/dev/null
fi

# --- run ---------------------------------------------------------------------
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
: >"$TMP/raw"

# run_guest: RUNS invocations, guest BENCH lines appended verbatim.
run_guest() {
    i=0
    while [ "$i" -lt "$RUNS" ]; do
        "$@" >>"$TMP/raw" 2>/dev/null || true
        i=$((i + 1))
    done
}

# collect: RUNS invocations timed by the shell clock, one BENCH line each.
collect() {
    tag=$1
    name=$2
    shift 2
    i=0
    while [ "$i" -lt "$RUNS" ]; do
        t0=$(date +%s%N)
        "$@" >/dev/null 2>&1 || true
        t1=$(date +%s%N)
        echo "BENCH $tag $name $((t1 - t0))" >>"$TMP/raw"
        i=$((i + 1))
    done
}

# Per-syscall overhead, both backends, plus the same binary on real Linux
# arm64 (best effort: needs podman with an arm64 VM).
run_guest "$COLD" run --backend native "$BUILD/bench_sysbench.elf" native
run_guest "$COLD" run --backend hvf "$BUILD/bench_sysbench.elf" hvf
if command -v podman >/dev/null 2>&1; then
    if timeout 300 podman run --platform linux/arm64 --rm -v "$REPO/$BUILD":/b \
        docker.io/library/alpine:latest /b/bench_sysbench.elf linux >"$TMP/podman.out" 2>/dev/null \
        && grep -q '^BENCH' "$TMP/podman.out"; then
        cat "$TMP/podman.out" >>"$TMP/raw"
        i=1
        while [ "$i" -lt "$RUNS" ]; do
            timeout 60 podman run --platform linux/arm64 --rm -v "$REPO/$BUILD":/b \
                docker.io/library/alpine:latest /b/bench_sysbench.elf linux >"$TMP/podman.out" 2>/dev/null || true
            grep '^BENCH' "$TMP/podman.out" >>"$TMP/raw" || true
            i=$((i + 1))
        done
    else
        echo "WARN: podman linux/arm64 reference unavailable, skipped" >&2
    fi
fi

# Guest vs host read/write throughput.
run_guest "$COLD" run --backend native "$BUILD/bench_iobench.elf" native "$BUILD/bench_io.dat"
run_guest "$COLD" run --backend hvf "$BUILD/bench_iobench.elf" hvf "$BUILD/bench_io.dat"
run_guest "$BUILD/bench_hostio" host "$BUILD/bench_io.dat"

# dlopen/dlsym cost, both backends (the guest echoes the backend as its tag).
run_guest "$COLD" run --backend native -L "$BUILD" "$BUILD/bench_dlbench.elf" native
run_guest "$COLD" run --backend hvf -L "$BUILD" "$BUILD/bench_dlbench.elf" hvf

# Loader end-to-end and phase split, both backends (rv64 has one backend):
# inspect = process+parse floor, load = full load without running, run = load +
# guest execution, so (load - inspect) is loader work and (run - load) is run.
# `glibc_dynamic` is the lit hello_glibc.elf (dynamic glibc: 3 images, ~1500 tp
# patches); real debian-aarch64 coreutils binaries currently fail to load
# ("dynsym index out of range"), recorded as a WARN below.
GUESTS="tiny:$BUILD/bench_tiny.elf musl_static:examples/hello_musl.elf busybox:examples/busybox glibc_dynamic:$BUILD/hello_glibc.elf"
for be in native hvf; do
    collect "phase_$be" inspect_floor "$COLD" inspect "$BUILD/bench_tiny.elf"
    for spec in $GUESTS; do
        name=${spec%%:*}
        path=${spec#*:}
        collect "loader_$be" "$name" "$COLD" run --backend "$be" "$path"
        collect "phase_$be" "load_$name" "$COLD" load --backend "$be" "$path"
    done
done
collect loader_rv64 rv64_glibc_hello "$COLD" run "$BUILD/bench_hello_rv64.elf"
collect phase_rv64 load_rv64_glibc_hello "$COLD" load "$BUILD/bench_hello_rv64.elf"
if ! "$COLD" run "$DEBIAN/usr/bin/true" >/dev/null 2>&1; then
    echo "WARN: debian-aarch64 coreutils (usr/bin/true) does not load: $("$COLD" run "$DEBIAN/usr/bin/true" 2>&1 | tail -1)"
fi

# rv64 interpreter throughput: fib wall time minus the loader-only sum run.
collect rv64 fib_wall "$COLD" run "$BUILD/bench_fib.elf"
collect rv64 sum_wall "$COLD" run "$BUILD/bench_sum.elf"

# --- medians + report --------------------------------------------------------
# Load reports, one per guest, for the reloc/patch counts.
: >"$TMP/info"
for spec in $GUESTS "rv64_glibc_hello:$BUILD/bench_hello_rv64.elf"; do
    name=${spec%%:*}
    path=${spec#*:}
    "$COLD" run --verbose 1 --clear-env "$path" >"$TMP/v_$name" 2>&1 || true
    echo "INFO load_$name $(grep -E 'images|relocs|patched|arch:' "$TMP/v_$name" | tr -s ' ' | tr '\n' ';')" >>"$TMP/info"
done

sort -k2,2 -k3,3 -k4,4n "$TMP/raw" | awk '
    $1 == "BENCH" && NF == 4 {
        key = $2 " " $3; c[key]++; v[key, c[key]] = $4
    }
    END {
        for (key in c) {
            n = c[key]; m = int((n + 1) / 2)
            printf "RESULT %s %d\n", key, v[key, m]
        }
    }' | sort >"$TMP/med"

{
    echo "COLD-BENCH $(date -u +%FT%TZ) $(uname -smr) branch=$(git rev-parse --abbrev-ref HEAD) commit=$(git rev-parse --short HEAD) runs=$RUNS cold=$COLD"
    cat "$TMP/info"
    cat "$TMP/med"
    # Derived rates: every io bench moves 64 MiB total, fib runs 1e8 instructions.
    awk '
        /^RESULT/ {
            v[$2 " " $3] = $4
            if ($3 ~ /^io_.*_ns$/) {
                mibps = 64.0 * 1e9 / $4
                printf "DERIVED %s %s_mibps %.1f\n", $2, substr($3, 1, length($3) - 3), mibps
            }
        }
        END {
            if (("rv64 fib_wall" in v) && ("rv64 sum_wall" in v) && v["rv64 fib_wall"] > v["rv64 sum_wall"]) {
                printf "DERIVED rv64 instr_per_sec %.0f\n", 1e8 / (v["rv64 fib_wall"] - v["rv64 sum_wall"]) * 1e9
            }
        }' "$TMP/med"
} | tee ${OUT:+"$OUT"}

#!/bin/sh
# Rebuild the out-of-tree sysroots the lit suite links its guests against.
#
# `examples/sysroot` and `examples/sysroot-riscv64` are symlinks into
# ~/dev/sysroots, so a fresh checkout has no libc to link against and every
# `libc` fixture fails to build. This rebuilds them from a container image: the
# image's libc, its headers and its crt files are everything `tests/Makefile`
# and the loader need.
#
# Usage: fetch-sysroots.sh [--force] [aarch64|riscv64|all]
#
# The aarch64 tree comes from Debian, whose `libc6-dev` ships `crt1.o`/`crti.o`/
# `crtn.o`. The riscv64 tree comes from Ubuntu 22.04, the last release that
# publishes a riscv64 rootfs; it needs qemu in the podman machine, so it only
# works where the image will run.
set -e

here=$(cd "$(dirname "$0")" && pwd)
root=${COLD_SYSROOTS:-$HOME/dev/sysroots}
engine=${COLD_CONTAINER_ENGINE:-podman}

# The podman machine shares only $HOME, so a sysroot outside it cannot be
# mounted into the container that builds it.
case $root in
"$HOME"/*) ;;
*)
    echo "fetch-sysroots: $root is outside \$HOME, which the container cannot see" >&2
    exit 1
    ;;
esac

# `libc6-dev` is what carries the headers and the crt objects; the base image
# has neither. Only the files the loader and the linker reach for are copied:
# the whole of `/usr/lib` is hundreds of megabytes of things no guest here uses.
fetch() {
    name=$1 image=$2 arch=$3 libdir=$4
    out=$root/$name
    if [ -d "$out/lib" ] && [ -z "$force" ]; then
        echo "fetch-sysroots: $out is already there"
        return
    fi
    echo "fetch-sysroots: building $out from $image"
    rm -rf "$out"
    mkdir -p "$out/lib" "$out/usr/include"
    if ! "$engine" run --rm --arch "$arch" -v "$out:/out" "$image" sh -c "
        set -e
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends libc6-dev >/dev/null
        cd /usr/lib/$libdir
        cp -a crt1.o crti.o crtn.o libc_nonshared.a libc.a libc.so.6 /out/lib/
        cp -a ld-linux-*.so.1 /out/lib/
        ln -sf libc.so.6 /out/lib/libc.so
        tar -C /usr/include -cf - . | tar -C /out/usr/include -xf -
    "; then
        rm -rf "$out"
        echo "fetch-sysroots: $image will not run on this machine." >&2
        echo "fetch-sysroots: a foreign arch needs qemu registered in the engine" >&2
        echo "fetch-sysroots: (podman run --rm --privileged multiarch/qemu-user-static --reset -p yes)" >&2
        exit 1
    fi
    echo "fetch-sysroots: $out is ready"
}

force=
if [ "${1:-}" = --force ]; then
    force=1
    shift
fi

case ${1:-all} in
aarch64) fetch glibc-aarch64 docker.io/arm64v8/debian:bookworm arm64 aarch64-linux-gnu ;;
riscv64) fetch glibc-riscv64 docker.io/riscv64/ubuntu:22.04 riscv64 riscv64-linux-gnu ;;
all)
    fetch glibc-aarch64 docker.io/arm64v8/debian:bookworm arm64 aarch64-linux-gnu
    fetch glibc-riscv64 docker.io/riscv64/ubuntu:22.04 riscv64 riscv64-linux-gnu
    ;;
*)
    echo "usage: fetch-sysroots.sh [--force] [aarch64|riscv64|all]" >&2
    exit 2
    ;;
esac

# The symlinks are committed, so this only has to check they resolve.
for pair in sysroot:glibc-aarch64 sysroot-riscv64:glibc-riscv64; do
    link=${pair%%:*} target=${pair##*:}
    if [ ! -d "$here/../examples/$link/lib" ]; then
        echo "fetch-sysroots: examples/$link does not resolve to $target" >&2
        exit 1
    fi
done

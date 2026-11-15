#!/bin/sh
# Rebuild the out-of-tree sysroots the lit suite links its guests against.
#
# `examples/sysroot*` are symlinks into ~/dev/sysroots, so a fresh checkout has
# no libc to link against and every `libc` fixture fails to build. This rebuilds
# them from a container image: the image's libc, its headers and its crt files
# are everything `tests/Makefile` and the loader need.
#
# Usage: fetch-sysroots.sh [--force] [aarch64|riscv64|musl|all]
#
# The glibc trees come from Debian (aarch64) and Ubuntu 22.04 (riscv64, the last
# release that publishes a riscv64 rootfs; it needs qemu in the podman machine).
# The musl tree comes from Alpine.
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

# `fetch <name> <image> <arch> <script>`. The script runs inside the container
# and fills /out; only the files the loader and the linker reach for are copied,
# because the whole of /usr/lib is hundreds of megabytes no guest here uses.
fetch() {
    name=$1 image=$2 arch=$3 script=$4
    out=$root/$name
    if [ -d "$out/lib" ] && [ -z "$force" ]; then
        echo "fetch-sysroots: $out is already there"
        return
    fi
    echo "fetch-sysroots: building $out from $image"
    rm -rf "$out"
    mkdir -p "$out/lib" "$out/usr/include"
    if ! "$engine" run --rm --arch "$arch" -v "$out:/out" "$image" sh -c "$script"; then
        rm -rf "$out"
        echo "fetch-sysroots: $image will not run on this machine." >&2
        echo "fetch-sysroots: a foreign arch needs qemu registered in the engine" >&2
        echo "fetch-sysroots: (podman run --rm --privileged multiarch/qemu-user-static --reset -p yes)" >&2
        exit 1
    fi
    echo "fetch-sysroots: $out is ready"
}

# `libc6-dev` carries the headers and the crt objects; the base image has
# neither. `libc.so` is a linker script naming libc.so.6 and libc_nonshared.a.
glibc_script() {
    cat <<EOF
set -e
apt-get update -qq
apt-get install -y -qq --no-install-recommends libc6-dev >/dev/null
cd /usr/lib/$1
cp -a crt1.o crti.o crtn.o libc_nonshared.a libc.a libc.so.6 /out/lib/
cp -a ld-linux-*.so.1 /out/lib/
ln -sf libc.so.6 /out/lib/libc.so
tar -C /usr/include -cf - . | tar -C /out/usr/include -xf -
EOF
}

# musl's `libc.so` *is* the dynamic linker, so `-lc` and the `DT_NEEDED` name
# both have to resolve to `ld-musl-aarch64.so.1`. `libgcc.a` is not optional:
# musl's `vfprintf` calls the 128-bit float helpers, which only gcc ships.
musl_script() {
    cat <<'EOF'
set -e
apk add --no-cache musl-dev gcc >/dev/null
cp -a /lib/ld-musl-aarch64.so.1 /out/lib/
cp -a /usr/lib/crt1.o /usr/lib/Scrt1.o /usr/lib/rcrt1.o /usr/lib/crti.o /usr/lib/crtn.o /out/lib/
cp -a /usr/lib/libc.a /out/lib/
cp -a /usr/lib/gcc/aarch64-alpine-linux-musl/*/libgcc.a /out/lib/
cp -a /usr/lib/gcc/aarch64-alpine-linux-musl/*/libgcc_eh.a /out/lib/
ln -sf ld-musl-aarch64.so.1 /out/lib/libc.so
ln -sf ld-musl-aarch64.so.1 /out/lib/libc.musl-aarch64.so.1
tar -C /usr/include -cf - . | tar -C /out/usr/include -xf -
EOF
}

force=
if [ "${1:-}" = --force ]; then
    force=1
    shift
fi

fetch_glibc_aarch64() {
    fetch glibc-aarch64 docker.io/arm64v8/debian:bookworm arm64 "$(glibc_script aarch64-linux-gnu)"
}
fetch_glibc_riscv64() {
    fetch glibc-riscv64 docker.io/riscv64/ubuntu:22.04 riscv64 "$(glibc_script riscv64-linux-gnu)"
}
fetch_musl_aarch64() {
    fetch alpine-aarch64 docker.io/library/alpine:latest arm64 "$(musl_script)"
}

case ${1:-all} in
aarch64) fetch_glibc_aarch64 ;;
riscv64) fetch_glibc_riscv64 ;;
musl) fetch_musl_aarch64 ;;
all)
    fetch_glibc_aarch64
    fetch_glibc_riscv64
    fetch_musl_aarch64
    ;;
*)
    echo "usage: fetch-sysroots.sh [--force] [aarch64|riscv64|musl|all]" >&2
    exit 2
    ;;
esac

# The symlinks are committed, so this only has to check they resolve.
for pair in sysroot:glibc-aarch64 sysroot-riscv64:glibc-riscv64 sysroot-alpine:alpine-aarch64; do
    link=${pair%%:*} target=${pair##*:}
    if [ ! -d "$here/../examples/$link/lib" ]; then
        echo "fetch-sysroots: examples/$link does not resolve to $target" >&2
        exit 1
    fi
done

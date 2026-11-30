#!/bin/sh
# Fetch a Debian arm64 *binary* sysroot: real Linux executables plus the shared
# libraries they need, to probe what cold can run (tests/lit/sysroot-bins.test
# pins the results; the review report lives under ~/dev/memories/cold-reviews/).
# fetch-sysroots.sh ships crt/libc for *linking* guests; this one ships ready
# binaries for *running* them.
#
# Usage: fetch-real-binaries.sh [--force] [debian|all]
#
# Creates $COLD_SYSROOTS/debian-aarch64 (default ~/dev/sysroots/debian-aarch64):
#   bin -> usr/bin   Debian's usrmerge layout, so /bin/cat and /usr/bin/cat both work
#   usr/bin          the binaries of coreutils vim-tiny grep sed mawk findutils
#                    diffutils tar gzip, plus applet symlinks (awk, vi, ex, view, vim)
#   lib              every DT_NEEDED soname of those binaries, flattened by name
#                    (cp -L, so a soname symlink becomes a real file), plus the
#                    dynamic loader /lib/ld-linux-aarch64.so.1
#   lib/terminfo     ncurses' database (168K), so vim finds TERM=dumb/xterm/...
#   usr/share/vim    vim-tiny's runtime (16K)
#
# `examples/sysroot-debian` is a committed symlink to this tree. The podman
# machine shares only $HOME, so the target must live under it.
set -e

here=$(cd "$(dirname "$0")" && pwd)
root=${COLD_SYSROOTS:-$HOME/dev/sysroots}
engine=${COLD_CONTAINER_ENGINE:-}
if [ -z "$engine" ]; then
    if command -v podman >/dev/null 2>&1; then
        engine=podman
    else
        engine=docker
    fi
fi

case $root in
"$HOME"/*) ;;
*)
    echo "fetch-real-binaries: $root is outside \$HOME, which the container cannot see" >&2
    exit 1
    ;;
esac

# The packages whose binaries make up the sysroot. mawk is Debian's `awk`.
# binutils is container-only: `readelf -d` lists DT_NEEDED, which is how the
# library set is computed (ldd re-executes the loader per binary and can drop
# one under load, which would silently shrink the sysroot).
packages="coreutils vim-tiny grep sed mawk findutils diffutils tar gzip"

# Runs inside docker.io/arm64v8/debian:bookworm and fills /out.
container_script() {
    cat <<EOF
set -e
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \\
    binutils $packages >/dev/null
mkdir -p /out/usr/bin /out/lib
# Every regular file the packages install into a bin dir, from dpkg's own list.
# Symlinks (the /usr/bin/awk -> /etc/alternatives/awk style) are skipped; the
# applet names are recreated as direct symlinks below so the sysroot needs no
# /etc/alternatives. readelf scans the container-local original, not the copy
# on the mounted /out: reading a file just written through the mount is racy.
for p in $packages; do dpkg -L "\$p"; done \\
    | grep -E '^/(usr/)?bin/[^/]+$' | sort -u > /tmp/bins
: > /tmp/needed
while read -r f; do
    if [ -f "\$f" ] && [ ! -L "\$f" ]; then
        cp -a "\$f" /out/usr/bin/
        readelf -d "\$f" 2>/dev/null \\
            | sed -n 's/.*(NEEDED).*\[\([^]]*\)\].*/\1/p' >> /tmp/needed
    fi
done < /tmp/bins
cd /out/usr/bin
ln -sf mawk awk
ln -sf vim.tiny vi
ln -sf vim.tiny view
ln -sf vim.tiny ex
ln -sf vim.tiny vim
cd /
ln -sf usr/bin /out/bin
# Only the libraries those binaries' DT_NEEDED entries name, flattened by
# soname (cp -L, so a soname symlink becomes a real file under that name).
sort -u /tmp/needed | while read -r soname; do
    for d in /lib/aarch64-linux-gnu /usr/lib/aarch64-linux-gnu /lib /usr/lib; do
        if [ -e "\$d/\$soname" ]; then cp -aL "\$d/\$soname" /out/lib/; break; fi
    done
done
# The dynamic loader itself, for the PT_INTERP path /lib/ld-linux-aarch64.so.1.
cp -aL /lib/ld-linux-aarch64.so.1 /out/lib/ld-linux-aarch64.so.1
# Data, not code: vim's runtime and the terminfo database (TERM lookups).
mkdir -p /out/lib/terminfo
cp -a /lib/terminfo/. /out/lib/terminfo/
mkdir -p /out/usr/share
cp -a /usr/share/vim /out/usr/share/
EOF
}

fetch_debian() {
    out=$root/debian-aarch64
    if [ -d "$out/lib" ] && [ -z "$force" ]; then
        echo "fetch-real-binaries: $out is already there"
        return
    fi
    echo "fetch-real-binaries: building $out from docker.io/arm64v8/debian:bookworm"
    rm -rf "$out"
    mkdir -p "$out"
    if ! "$engine" run --rm --arch arm64 -v "$out:/out" \
        docker.io/arm64v8/debian:bookworm sh -c "$(container_script)"; then
        rm -rf "$out"
        echo "fetch-real-binaries: the arm64 image will not run on this machine." >&2
        echo "fetch-real-binaries: start the podman machine, or for a foreign arch register" >&2
        echo "fetch-real-binaries: qemu (podman run --rm --privileged multiarch/qemu-user-static --reset -p yes)" >&2
        exit 1
    fi
    echo "fetch-real-binaries: $out is ready"
}

force=
if [ "${1:-}" = --force ]; then
    force=1
    shift
fi

case ${1:-all} in
debian) fetch_debian ;;
all) fetch_debian ;;
*)
    echo "usage: fetch-real-binaries.sh [--force] [debian|all]" >&2
    exit 2
    ;;
esac

# The symlink is committed, so this only has to check it resolves.
if [ ! -d "$here/../examples/sysroot-debian/lib" ]; then
    echo "fetch-real-binaries: examples/sysroot-debian does not resolve to $root/debian-aarch64" >&2
    exit 1
fi

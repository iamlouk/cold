#!/bin/sh
# Build the guest example objects (aarch64 via clang, rv64 via rustc).
set -e
cd "$(dirname "$0")"
clang --target=aarch64-linux-gnu -c asm/sum_aarch64.s -o sum_aarch64.o
rustc --target riscv64gc-unknown-none-elf --crate-type bin --emit=obj -O asm/sum_riscv64.rs -o sum_riscv64.o
echo "built examples/sum_aarch64.o examples/sum_riscv64.o"

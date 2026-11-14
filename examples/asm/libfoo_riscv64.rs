// The shared library half of the rv64 dynamic test. `foo` returns 42.
//   rustc --target riscv64gc-unknown-none-elf --crate-type lib --emit=obj -O \
//         libfoo_riscv64.rs -o libfoo_riscv64.o
//   ld.lld -shared -soname libfoo.so -o libfoo.so libfoo_riscv64.o
#![no_std]

use core::arch::global_asm;

global_asm!(
    ".globl foo",
    ".text",
    "foo:",
    "li a0, 42",
    "ret",
);

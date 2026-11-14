// The strong definition of `pick`, returning 2.
//   rustc --target riscv64gc-unknown-none-elf --crate-type lib --emit=obj -O \
//         weaklib_riscv64.rs -o weaklib_riscv64.o
#![no_std]

use core::arch::global_asm;

global_asm!(
    ".globl pick",
    ".text",
    "pick:",
    "li a0, 2",
    "ret",
);

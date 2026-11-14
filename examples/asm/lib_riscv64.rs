// The other half of the multi-object test. A `lib` crate needs no panic
// handler, which is what keeps two rv64 objects linkable: a `bin` crate would
// emit its own `rust_begin_unwind` and the two would collide.
//   rustc --target riscv64gc-unknown-none-elf --crate-type lib --emit=obj -O \
//         lib_riscv64.rs -o lib_riscv64.o
#![no_std]

use core::arch::global_asm;

global_asm!(
    ".globl answer",
    ".text",
    "answer:",
    "li a0, 42",
    "ret",
);

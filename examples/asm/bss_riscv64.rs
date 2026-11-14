// .bss occupies memory but no file bytes, and both .data and .bss must be
// writable at run time. Stores 5 into .data and 7 into .bss, reads both back,
// exits 12.
//   rustc --target riscv64gc-unknown-none-elf --crate-type bin --emit=obj -O \
//         bss_riscv64.rs -o bss_riscv64.o
#![no_std]
#![no_main]

use core::arch::global_asm;

global_asm!(
    ".globl _start",
    ".text",
    "_start:",
    "lla t0, dvar",
    "li t1, 5",
    "sw t1, 0(t0)",
    "lla t0, bvar",
    "li t1, 7",
    "sw t1, 0(t0)",
    "lla t0, dvar",
    "lw t2, 0(t0)",
    "lla t0, bvar",
    "lw t3, 0(t0)",
    "add a0, t2, t3",
    "li a7, 94",            // SYS_exit_group
    "ecall",
    ".data",
    "dvar: .word 0",
    ".bss",
    ".balign 4",
    "bvar: .space 4",
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

// Calls into tlslib_riscv64.rs and exits with the value it read out of the
// library's TLS block. 5 means the R_RISCV_TLS_TPREL64 relocation was applied;
// 7 means it was not (the read fell through to the variable at TP+0).
//   rustc --target riscv64gc-unknown-none-elf --crate-type bin --emit=obj -O \
//         tlsuser_riscv64.rs -o tlsuser_riscv64.o
//   ld.lld -pie -o tlsuser_riscv64.elf tlsuser_riscv64.o -L. -ltls
#![no_std]
#![no_main]

use core::arch::global_asm;

global_asm!(
    ".globl _start",
    ".text",
    "_start:",
    "call get_second",
    "li a7, 94",            // SYS_exit_group
    "ecall",
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

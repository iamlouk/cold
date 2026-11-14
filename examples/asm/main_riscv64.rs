// Cross-object symbol resolution: _start (main) calls answer (lib).
//   rustc --target riscv64gc-unknown-none-elf --crate-type bin --emit=obj -O \
//         main_riscv64.rs -o main_riscv64.o
#![no_std]
#![no_main]

use core::arch::global_asm;

global_asm!(
    ".globl _start",
    ".text",
    "_start:",
    "call answer",          // R_RISCV_CALL, resolved against lib_riscv64.o
    "li a7, 94",            // SYS_exit_group
    "ecall",
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

// An unknown Linux syscall number must exit the loader with an error, not be
// silently ignored.
//   rustc --target riscv64gc-unknown-none-elf --crate-type bin --emit=obj -O \
//         badsys_riscv64.rs -o badsys_riscv64.o
#![no_std]
#![no_main]

use core::arch::global_asm;

global_asm!(
    ".globl _start",
    ".text",
    "_start:",
    "li a7, 9999",
    "ecall",
    "li a7, 94",            // SYS_exit_group
    "li a0, 0",
    "ecall",
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

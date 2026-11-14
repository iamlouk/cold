// A guest `ebreak` must be reported as a trap at its own address, the way the
// native path reports a `brk #0` that is not one of our patched syscall sites.
// rv64 has no syscall patching, so every `ebreak` is a trap.
//   rustc --target riscv64gc-unknown-none-elf --crate-type bin --emit=obj -O \
//         trap_riscv64.rs -o trap_riscv64.o
#![no_std]
#![no_main]

use core::arch::global_asm;

global_asm!(
    ".globl _start",
    ".text",
    "_start:",
    "ebreak",
    "li a7, 94",            // SYS_exit_group, only reached if the trap is missed
    "li a0, 0",
    "ecall",
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

// A dynamically linked rv64 executable: `call foo` goes through the PLT, so the
// loader has to map libfoo.so, resolve `foo` into the global scope and patch
// the JUMP_SLOT before the guest runs.
//   rustc --target riscv64gc-unknown-none-elf --crate-type bin --emit=obj -O \
//         dynmain_riscv64.rs -o dynmain_riscv64.o
//   ld.lld -pie -o dynmain.elf dynmain_riscv64.o -L. -lfoo
#![no_std]
#![no_main]

use core::arch::global_asm;

global_asm!(
    ".globl _start",
    ".text",
    "_start:",
    "call foo",
    "li a7, 94",            // SYS_exit_group
    "ecall",
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

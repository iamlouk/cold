// An rv64 ifunc: `foo`'s address is the resolver's return value, so R_RISCV_IRELATIVE
// cannot be applied during the relocation walk; the flat path cannot call guest code
// from the loader, so cold refuses loudly instead of leaving the resolver's own address
// in the GOT slot. `foo` is the resolver, `impl` what it returns.
//   rustc --target riscv64gc-unknown-none-elf --crate-type bin --emit=obj -O \
//         ifunc_riscv64.rs -o ifunc_riscv64.o
//   ld.lld -pie -o ifunc_riscv64.elf ifunc_riscv64.o
#![no_std]
#![no_main]

use core::arch::global_asm;

global_asm!(
    ".globl _start",
    ".text",
    "_start:",
    "call foo",             // R_RISCV_CALL_PLT, so the call goes through the IPLT
    "li a7, 94",            // SYS_exit_group
    "ecall",
    ".globl foo",
    ".type foo, @gnu_indirect_function",
    "foo:",
    "lla a0, impl",
    "ret",
    ".globl impl",
    ".type impl, @function",
    "impl:",
    "li a0, 0",
    "ret",
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

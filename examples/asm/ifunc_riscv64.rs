// An ifunc on rv64: `foo`'s address is the return value of a resolver, so the
// R_RISCV_IRELATIVE relocation cannot be applied while the relocation tables
// are walked. The flat path cannot call guest code from the loader, so cold
// refuses it loudly rather than leaving the resolver's own address in the GOT
// slot — the guest would then call the resolver as if it were the
// implementation.
//
// `foo` is the resolver (that is what STT_GNU_IFUNC means: the symbol's address
// *is* the resolver), and `impl` is what it returns.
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

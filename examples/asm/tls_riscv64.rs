// Thread-local storage on rv64: the local-exec model, where the linker bakes
// TP-relative offsets into the guest's instructions. rv64 has no TCB gap, so
// the block starts at TP itself.
//
// `cold link` refuses TLS sections (it has no TLS model), so this fixture is
// linked by lld. That is the point: a guest linked by lld and loaded by cold
// must agree with a guest linked and loaded by glibc.
//   rustc --target riscv64gc-unknown-none-elf --crate-type bin --emit=obj -O \
//         tls_riscv64.rs -o tls_riscv64.o
//   ld.lld -static -o tls_riscv64.elf tls_riscv64.o
#![no_std]
#![no_main]

use core::arch::global_asm;

global_asm!(
    ".globl _start",
    ".text",
    "_start:",
    "lui a0, %tprel_hi(tvar)",
    "add a0, a0, tp",
    "addi a0, a0, %tprel_lo(tvar)",
    "lw a0, 0(a0)",
    "lui a1, %tprel_hi(tzero)",
    "add a1, a1, tp",
    "addi a1, a1, %tprel_lo(tzero)",
    "lw a1, 0(a1)",
    "add a0, a0, a1",       // 5 + 0
    "li a7, 94",            // SYS_exit_group
    "ecall",
    ".section .tdata,\"awT\",@progbits",
    ".balign 4",
    "tvar: .word 5",
    ".section .tbss,\"awT\",@nobits",
    ".balign 4",
    "tzero: .space 4",
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

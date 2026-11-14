// The shared-library half of the rv64 TLS test. A shared library cannot use the
// local-exec model — its offset from the thread pointer is unknown at link time
// — so it reaches its block through a GOT slot that an R_RISCV_TLS_TPREL64
// dynamic relocation fills in.
//
// Two variables, and the guest reads the second one: rv64 has no thread control
// block, so the first variable sits at TP+0 and a loader that never applied the
// TPREL relocation would still read it correctly. Reading the variable at TP+4
// is what makes the relocation observable.
//   rustc --target riscv64gc-unknown-none-elf --crate-type lib --emit=obj -O \
//         tlslib_riscv64.rs -o tlslib_riscv64.o
//   ld.lld -shared -soname libtls.so -o libtls.so tlslib_riscv64.o
#![no_std]

use core::arch::global_asm;

global_asm!(
    ".globl get_second",
    ".text",
    "get_second:",
    ".Lhi:",
    "auipc a0, %tls_ie_pcrel_hi(tls_second)",   // R_RISCV_TLS_GOT_HI20
    "ld a0, %pcrel_lo(.Lhi)(a0)",
    "add a0, a0, tp",                           // the GOT slot holds TP-relative offset
    "lw a0, 0(a0)",
    "ret",
    ".section .tdata,\"awT\",@progbits",
    ".balign 4",
    ".globl tls_first",
    "tls_first: .word 7",
    ".globl tls_second",
    "tls_second: .word 5",
);

// The shared-library half of the rv64 TLS test: a shared library reaches its TLS block
// through a GOT slot filled by R_RISCV_TLS_TPREL64 (no local-exec at link time). The
// guest reads the variable at TP+4, which a loader that skipped the relocation would
// read wrong (rv64 has no TCB gap, so the first variable sits at TP+0).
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

// rv64 interpreter throughput bench. The loop body is exactly five
// instructions, so N iterations execute exactly 5*N instructions and the bench
// needs no counter inside the interpreter:
//
//   rustc --target riscv64gc-unknown-none-elf --crate-type bin --emit=obj -O \
//         fib_riscv64.rs -o fib.o && cold link --arch riscv64 -o fib.elf fib.o
//   cold run fib.elf        # wall time; bench.sh subtracts a loader-only run
//
// bench.sh builds this and examples/asm/sum_riscv64.rs the same way.
#![no_std]
#![no_main]

use core::arch::global_asm;

// 20,000,000 iterations x 5 instructions = 100,000,000 instructions.
global_asm!(
    ".globl _start",
    ".text",
    "_start:",
    "li s0, 0",
    "li s1, 20000000",
    "1:",
    "addi s0, s0, 1",
    "addi s0, s0, 2",
    "addi s0, s0, 3",
    "addi s1, s1, -1",
    "bnez s1, 1b",
    "li a7, 64",         // SYS_write
    "li a0, 1",
    "lla a1, msg",
    "li a2, 5",
    "ecall",
    "li a7, 94",         // SYS_exit_group
    "li a0, 0",
    "ecall",
    ".data",
    "msg: .ascii \"done\\n\"",
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

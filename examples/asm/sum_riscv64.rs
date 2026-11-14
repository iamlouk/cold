// Linux rv64 guest program, built as a relocatable object via:
//   rustc --target riscv64gc-unknown-none-elf --emit=obj -O sum_riscv64.rs -o sum_riscv64.o
// (Apple clang cannot emit riscv64, so rustc + global_asm! is the assembler here.)
// Same shape as sum_aarch64.s: sum(1..=100) + helper() + *ptr, write "ok\n", exit_group(42).
#![no_std]
#![no_main]

use core::arch::global_asm;

global_asm!(
    ".globl _start",
    ".text",
    "_start:",
    "li s0, 0",
    "li s1, 1",
    "1:",
    "li t2, 100",
    "bgt s1, t2, 2f",
    "add s0, s0, s1",
    "addi s1, s1, 1",
    "j 1b",
    "2:",
    "call helper",       // R_RISCV_CALL (auipc+jalr)
    "lla t3, ptr",       // R_RISCV_PCREL_HI20 + PCREL_LO12_I
    "ld t4, 0(t3)",
    "add s0, s0, t4",
    "li a7, 64",         // SYS_write
    "li a0, 1",
    "lla a1, msg",
    "li a2, 3",
    "ecall",
    "li a7, 94",         // SYS_exit_group
    "li a0, 42",
    "ecall",
    ".data",
    "ptr: .quad value",  // R_RISCV_ABS64 -> RELATIVE at load time
    "value: .quad 1234",
    "msg: .ascii \"ok\\n\"",
    ".text",
    "helper:",
    "li t5, 100",
    "add s0, s0, t5",
    "ret",
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

//! cold — educational multi-arch (aarch64/rv64) ELF linker and loader.
//! Flat moos-style layout: lib.rs (this crate) + cli.rs (the `cold` binary).

pub mod arch;
pub mod arch_aarch64;
pub mod arch_riscv64;
pub mod elf;
pub mod link;
pub mod load;
pub mod sys;

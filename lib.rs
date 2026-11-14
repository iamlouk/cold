//! cold — educational multi-arch (aarch64/rv64) ELF linker and loader.
//! Flat moos-style layout: lib.rs (this crate) + cli.rs (the `cold` binary).

pub mod arch;
pub mod aarch64;
pub mod riscv64;
pub mod elf;
pub mod link;
pub mod load;
pub mod mem;
pub mod runtime;
pub mod sys;

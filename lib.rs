//! cold — multi-arch (aarch64/rv64) ELF linker and loader. Flat root (no `src/`); the one
//! subdirectory is `runtime/`, which holds what runs the guest.

pub mod aarch64;
pub mod arch;
pub mod elf;
/// The Hypervisor.framework backend. macOS/aarch64 only: the framework does not exist
/// elsewhere, and `build.rs` emits an empty bindings file there.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub mod hvf;
pub mod layer;
pub mod link;
pub mod load;
pub mod mem;
pub mod p9;
pub mod p9client;
pub mod p9server;
pub mod procfs;
pub mod riscv64;
pub mod rtld;
pub mod runtime;
pub mod sys;

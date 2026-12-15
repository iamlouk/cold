//! cold — educational multi-arch (aarch64/rv64) ELF linker and loader.
//! Layout: lib.rs (this crate) + cli.rs (the `cold` binary) + cold-9p.rs (the 9P
//! server binary) at the root, no `src/`. The one subdirectory is `runtime/`,
//! which holds the code that runs the guest; everything the loader and linker
//! do stays flat.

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

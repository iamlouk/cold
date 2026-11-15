//! Native symbols: guest-callable functions cold implements itself.
//!
//! The guest reaches one through a stub that tail-calls a Rust shim, so a call
//! costs no trap at all — just the runtime lock.

use super::*;

/// One entry of the native-symbol table.
pub(crate) struct Native {
    pub(crate) name: &'static str,
    /// The trapless entry point the stub tail-calls. `extern "C" fn() -> u64`
    /// takes no arguments, so a native symbol must take none either: the shim
    /// clobbers x0..x7.
    pub(crate) shim: extern "C" fn() -> u64,
}

/// One table entry plus the shim that reaches it.
macro_rules! native {
    ($name:literal => $call:path) => {{
        extern "C" fn shim() -> u64 {
            let value = with_thread(|thread| {
                let mut rt = runtime();
                $call(&mut rt, thread, &mut HostMem)
            });
            if sys::verbose() >= 2 {
                trace_native($name, value);
            }
            value
        }
        Native { name: $name, shim }
    }};
}

/// The symbols cold answers for, in stub order.
///
/// `relocate` prefers these over another image's definition, so a guest that
/// calls `pthread_self` reaches cold's implementation instead of libc's.
///
/// Only across images: a definition in the referring image is the guest's own
/// and is left alone. glibc's *internal* calls are not reachable this way at
/// all — inside libc, `pthread_self()` compiles to the `THREAD_SELF` macro, a
/// bare `mrs`, with no symbol and no relocation.
pub(crate) const NATIVE_SYMBOLS: &[Native] = &[
    native!("pthread_self" => native_pthread_self),
    native!("getpid" => native_getpid),
    native!("gettid" => native_gettid),
];

/// glibc's `RSEQ_SIG` on aarch64, as the `brk` immediate it encodes:
/// `0xd428bc00` is `brk #0x45E0`. A guest's rseq abort handler is that
/// instruction, so it must stay outside every range cold claims — otherwise a
/// sequence abort would be read as a TLS load instead of reported as a trap.
pub(crate) const RSEQ_SIG_BRK_IMM: u16 = 0x45E0;

// The `brk` immediates cold claims have to be disjoint: the trap handler decodes
// one immediate into exactly one meaning, so an overlap would silently turn one
// trap into another. Each range must end below the next one's base.
const _: () = assert!(aarch64::BRK_SYSCALL < aarch64::BRK_LOADER);
const _: () = assert!(crate::rtld::dlfcn::ENTRIES <= (aarch64::BRK_THREAD_START - aarch64::BRK_LOADER) as usize);
// Every stub has to fit in the one page `install_native_stubs` allocates, at
// the smallest host page size there is.
const _: () = assert!(
    NATIVE_SYMBOLS.len() * aarch64::NATIVE_STUB_WORDS * aarch64::INSN_SIZE <= 4096
);
const _: () = assert!(aarch64::BRK_THREAD_START < aarch64::BRK_TPIDR);
const _: () = assert!(aarch64::BRK_TPIDR < aarch64::BRK_TPIDR_SET);
// `BRK_TPIDR_SET + rt` for `rt` in 0..31, and a `brk` immediate is 16 bits.
const _: () = assert!(aarch64::BRK_TPIDR_SET as u32 + 31 <= u16::MAX as u32);
const _: () = assert!(aarch64::BRK_TPIDR_SET as u32 + 31 < RSEQ_SIG_BRK_IMM as u32);

/// This thread's thread pointer. The main thread stores `None` and means "the
/// process's", because its `Thread` is a `const` thread-local that cannot read
/// the runtime.
///
/// TODO(perf): this takes the runtime lock on every rewritten `mrs tpidr_el0`,
/// which is the hottest trap in the guest — glibc reaches `errno` through it.
/// Seeding the main thread's `Thread::tp` from `set_tp` would make the whole
/// lookup lock-free and leave `Process::tp` as the loader's record only.
pub(crate) fn thread_tp(rt: &Process, thread: &Thread) -> u64 {
    thread.tp.unwrap_or(rt.tp)
}

/// `pthread_self()`: the thread descriptor, which in glibc is the thread
/// pointer. Identical to what libc's own `mrs x0, tpidr_el0` returns once
/// `patch_thread_pointer` has rewritten it, so this is a pure speedup.
pub(crate) fn native_pthread_self(rt: &mut Process, thread: &mut Thread, _mem: &mut dyn Mem) -> u64 {
    thread_tp(rt, thread)
}

pub(crate) fn native_getpid(_rt: &mut Process, _thread: &mut Thread, _mem: &mut dyn Mem) -> u64 {
    sys::pid()
}

pub(crate) fn native_gettid(_rt: &mut Process, thread: &mut Thread, _mem: &mut dyn Mem) -> u64 {
    thread.tid()
}

/// The destination register a `brk #(BRK_TPIDR + rt)` names, if it names one.
/// `rt == 31` is `xzr` and never traps, so it is not a register here.
pub(crate) fn tpidr_reg(imm: u16) -> Option<u32> {
    let rt = imm.checked_sub(aarch64::BRK_TPIDR)? as u32;
    (rt < 31).then_some(rt)
}

/// The source register a `brk #(BRK_TPIDR_SET + rt)` names, if it names one.
/// As [`tpidr_reg`], `rt == 31` is `xzr` and never traps.
pub(crate) fn tpidr_set_reg(imm: u16) -> Option<u32> {
    let rt = imm.checked_sub(aarch64::BRK_TPIDR_SET)? as u32;
    (rt < 31).then_some(rt)
}

/// The address of cold's stub for `name`, or `None` if cold does not implement
/// it. `base` is the stub page, or 0 when none was allocated.
pub(crate) fn native_stub_addr(base: u64, name: &str) -> Option<u64> {
    if base == 0 {
        return None;
    }
    let i = NATIVE_SYMBOLS.iter().position(|n| n.name == name)?;
    Some(base + (i * aarch64::NATIVE_STUB_WORDS * aarch64::INSN_SIZE) as u64)
}

/// Allocate the page of native-symbol stubs and return its base.
///
/// One page holds every stub, sealed RX: they are code, and nothing about them
/// changes once the guest starts.
pub(crate) fn install_native_stubs(mem: &mut dyn Mem) -> Result<u64, String> {
    let mut code = Vec::with_capacity(
        NATIVE_SYMBOLS.len() * aarch64::NATIVE_STUB_WORDS * aarch64::INSN_SIZE,
    );
    for n in NATIVE_SYMBOLS {
        for w in aarch64::native_stub(n.shim as usize as u64) {
            code.extend_from_slice(&w.to_le_bytes());
        }
    }
    emit_code(mem, &code)
}

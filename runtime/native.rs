//! Native symbols: guest-callable functions cold implements itself. The guest reaches one through a
//! stub that tail-calls a Rust shim: no trap, just the lock.

use super::*;

/// One entry of the native-symbol table.
pub(crate) struct Native {
    pub(crate) name: &'static str,
    /// The trapless entry point the stub tail-calls; the shim clobbers x0..x7.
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

/// The symbols cold answers for, in stub order. `relocate` prefers these over another image's
/// definition, but only across images.
pub(crate) const NATIVE_SYMBOLS: &[Native] = &[
    native!("pthread_self" => native_pthread_self),
    native!("getpid" => native_getpid),
    native!("gettid" => native_gettid),
];

/// glibc's `RSEQ_SIG` on aarch64: `0xd428bc00` is `brk #0x45E0`. It must stay outside every range
/// cold claims, or a sequence abort reads as a TLS load.
pub(crate) const RSEQ_SIG_BRK_IMM: u16 = 0x45E0;

/// The bytes one stub occupies: `brk`, `ldr` from the literal pool, `br`, and the literal.
const STUB_SIZE: usize = aarch64::NATIVE_STUB_WORDS * aarch64::INSN_SIZE;
/// The smallest host page, which is what `emit_code` allocates for the whole table.
const STUB_PAGE: usize = 4096;

// The `brk` immediates cold claims must be disjoint: one immediate, one meaning.
const _: () = assert!(aarch64::BRK_SYSCALL < aarch64::BRK_LOADER);
const _: () = assert!(
    crate::rtld::dlfcn::ENTRIES <= (aarch64::BRK_THREAD_START - aarch64::BRK_LOADER) as usize
);
// Every stub must fit the one page `install_native_stubs` allocates.
const _: () = assert!(NATIVE_SYMBOLS.len() * STUB_SIZE <= STUB_PAGE);
const _: () = assert!(aarch64::BRK_THREAD_START < aarch64::BRK_TPIDR);
const _: () = assert!(aarch64::BRK_TPIDR < aarch64::BRK_TPIDR_SET);
// `BRK_TPIDR_SET + rt` for `rt` in 0..31, and a `brk` immediate is 16 bits.
const _: () = assert!(aarch64::BRK_TPIDR_SET as u32 + 31 <= u16::MAX as u32);
const _: () = assert!(aarch64::BRK_TPIDR_SET as u32 + 31 < RSEQ_SIG_BRK_IMM as u32);

/// This thread's thread pointer. The main thread stores `None`, meaning "the process's": its
/// `Thread` cannot read the runtime. The hot `mrs tpidr_el0` trap uses [`current_tp`] instead,
/// which reads the mirrored slot without the lock.
pub(crate) fn thread_tp(rt: &Process, thread: &Thread) -> u64 {
    thread.tp.unwrap_or(rt.tp)
}

/// `pthread_self()`: the thread descriptor, which in glibc is the thread pointer.
pub(crate) fn native_pthread_self(
    rt: &mut Process,
    thread: &mut Thread,
    _mem: &mut dyn Mem,
) -> u64 {
    thread_tp(rt, thread)
}

/// `getpid()`: the host's, so the guest agrees with the filesystem it reads.
pub(crate) fn native_getpid(_rt: &mut Process, _thread: &mut Thread, _mem: &mut dyn Mem) -> u64 {
    sys::pid()
}

/// `gettid()`: this thread's guest tid, which is the pid for the main thread.
pub(crate) fn native_gettid(_rt: &mut Process, thread: &mut Thread, _mem: &mut dyn Mem) -> u64 {
    thread.tid()
}

/// The destination register a `brk #(BRK_TPIDR + rt)` names. `rt == 31` never traps.
pub(crate) fn tpidr_reg(imm: u16) -> Option<u32> {
    let rt = imm.checked_sub(aarch64::BRK_TPIDR)? as u32;
    (rt < 31).then_some(rt)
}

/// The source register a `brk #(BRK_TPIDR_SET + rt)` names. `rt == 31` never traps.
pub(crate) fn tpidr_set_reg(imm: u16) -> Option<u32> {
    let rt = imm.checked_sub(aarch64::BRK_TPIDR_SET)? as u32;
    (rt < 31).then_some(rt)
}

/// The address of cold's stub for `name`, or `None`. `base` is the stub page, or 0.
pub(crate) fn native_stub_addr(base: u64, name: &str) -> Option<u64> {
    if base == 0 {
        return None;
    }
    let i = NATIVE_SYMBOLS.iter().position(|n| n.name == name)?;
    Some(base + (i * STUB_SIZE) as u64)
}

/// Allocate the page of native-symbol stubs and return its base. One page holds every stub, sealed
/// RX: they are code and never change.
pub(crate) fn install_native_stubs(mem: &mut dyn Mem) -> Result<u64, String> {
    let mut code = Vec::with_capacity(NATIVE_SYMBOLS.len() * STUB_SIZE);
    for n in NATIVE_SYMBOLS {
        for w in aarch64::native_stub(n.shim as usize as u64) {
            code.extend_from_slice(&w.to_le_bytes());
        }
    }
    emit_code(mem, &code)
}

//! Hand-rolled Darwin FFI — three functions, zero dependencies.

use std::ffi::c_void;

// Darwin VM protection/flags (XNU <sys/mman.h>).
pub const PROT_READ: i32 = 0x1;
pub const PROT_WRITE: i32 = 0x2;
pub const PROT_EXEC: i32 = 0x4;
pub const MAP_PRIVATE: i32 = 0x02;
pub const MAP_ANON: i32 = 0x1000;
/// Required on arm64 macOS to obtain executable memory at all.
pub const MAP_JIT: i32 = 0x0800;
pub const MAP_FIXED: i32 = 0x10;
pub const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        off: i64,
    ) -> *mut c_void;
    fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
    fn pthread_jit_write_protect_np(enabled: i32);
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
}

/// Run `f` in a forked child; returns the child's exit code (or 128+sig).
const WIFEXITED_MASK: i32 = 0x7f;
const WEXITSTATUS_SHIFT: i32 = 8;
const SIGNAL_BASE: i32 = 128;

pub fn run_in_child(f: extern "C" fn()) -> Result<i32, String> {
    let pid = unsafe { fork() };
    if pid < 0 {
        return Err("fork failed".into());
    }
    if pid == 0 {
        f();
        unsafe { _exit(127) }
    }
    let mut status = 0i32;
    unsafe { waitpid(pid, &mut status, 0) };
    Ok(if status & WIFEXITED_MASK == 0 {
        (status >> WEXITSTATUS_SHIFT) & 0xff
    } else {
        SIGNAL_BASE + (status & WIFEXITED_MASK)
    })
}

/// Allocate `len` bytes of writable JIT memory. Returns the base address.
/// On arm64 macOS, MAP_JIT pages start RW (not executable); call
/// `mprotect_exec` after writing to flip them to RX.
pub fn mmap_rw_jit_at(addr: Option<usize>, len: usize) -> Result<usize, String> {
    // Same recipe as moos/wasm jit.rs: disable the thread's JIT write-protect
    // before mapping so the pages start writable.
    unsafe { pthread_jit_write_protect_np(0) };
    let (hint, flags) = match addr {
        Some(a) => (a as *mut c_void, MAP_PRIVATE | MAP_ANON | MAP_JIT | MAP_FIXED),
        None => (std::ptr::null_mut(), MAP_PRIVATE | MAP_ANON | MAP_JIT),
    };
    let p = unsafe { mmap(hint, len, PROT_READ | PROT_WRITE, flags, -1, 0) };
    if p == MAP_FAILED {
        return Err("mmap(MAP_JIT) failed".into());
    }
    Ok(p as usize)
}

/// Plain anonymous RW mapping (for the guest stack; no JIT needed).
pub fn mmap_rw(len: usize) -> Result<usize, String> {
    let p = unsafe {
        mmap(
            std::ptr::null_mut(),
            len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANON,
            -1,
            0,
        )
    };
    if p == MAP_FAILED {
        return Err("mmap(RW) failed".into());
    }
    Ok(p as usize)
}

/// Flip JIT memory from writable to executable (W^X on arm64).
pub fn mprotect_exec(addr: usize, len: usize) -> Result<(), String> {
    if unsafe { mprotect(addr as *mut c_void, len, PROT_READ | PROT_EXEC) } != 0 {
        return Err("mprotect(RX) on JIT memory failed".into());
    }
    Ok(())
}

/// Copy `src` into the mapping at `dst`.
pub fn copy_to(dst: usize, src: &[u8]) {
    unsafe {
        std::ptr::copy_nonoverlapping(src.as_ptr(), dst as *mut u8, src.len());
    }
}

pub fn write_u64(addr: usize, v: u64) {
    unsafe {
        (addr as *mut u64).write_unaligned(v);
    }
}

pub fn read_u64(addr: usize) -> u64 {
    unsafe { (addr as *const u64).read_unaligned() }
}

pub fn read_u32(addr: usize) -> u32 {
    unsafe { (addr as *const u32).read_unaligned() }
}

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
}

/// Allocate `len` bytes of writable JIT memory. Returns the base address.
/// On arm64 macOS, MAP_JIT pages start RW (not executable); call
/// `mprotect_exec` after writing to flip them to RX.
pub fn mmap_rw_jit(len: usize) -> Result<usize, String> {
    // Same recipe as moos/wasm jit.rs: disable the thread's JIT write-protect
    // before mapping so the pages start writable.
    unsafe { pthread_jit_write_protect_np(0) };
    let p = unsafe {
        mmap(
            std::ptr::null_mut(),
            len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANON | MAP_JIT,
            -1,
            0,
        )
    };
    if p == MAP_FAILED {
        return Err("mmap(MAP_JIT) failed".into());
    }
    Ok(p as usize)
}

/// Flip JIT memory from writable to executable (W^X on arm64).
pub fn mprotect_exec(addr: usize, len: usize) -> Result<(), String> {
    unsafe { pthread_jit_write_protect_np(1) };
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

pub fn read_u32(addr: usize) -> u32 {
    unsafe { (addr as *const u32).read_unaligned() }
}

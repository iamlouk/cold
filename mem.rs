//! The address space the loader writes into.
//!
//! The loader is the same on both architectures; what differs is *where* the
//! guest's memory lives. On aarch64 the guest runs natively, so its address
//! space is the process's own: segments come from `mmap` and are sealed with
//! `mprotect`. On rv64 there is no native execution, so the guest's address
//! space is the interpreter's flat byte array and "mapping" is a bump
//! allocation inside it.
//!
//! Everything the loader does to guest memory goes through [`Mem`], so the
//! relocation, TLS and stack code is written once.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

#[cfg(feature = "rv64")]
use simrv64i::{Memory, MEMORY_BASE};

#[cfg(feature = "rv64")]
use crate::elf::PAGE_SIZE;
use crate::sys;

/// One address space the loader can place things in.
///
/// Reads and writes are fallible because a flat address space is
/// bounds-checked: a relocation target outside the image is a bug in the
/// guest, and the loader should say so rather than fault.
pub trait Mem {
    /// Reserve `len` zeroed bytes and return their address.
    fn alloc(&mut self, len: usize) -> Result<u64, String>;
    /// Like [`Mem::alloc`], but the result will be sealed executable later.
    fn alloc_code(&mut self, len: usize) -> Result<u64, String>;
    /// Place `len` bytes at exactly `addr`.
    ///
    /// Only the flat address space can do this. A native `ET_EXEC` would need
    /// `MAP_FIXED`, which XNU rejects for JIT memory, so the native path
    /// refuses `ET_EXEC` before it gets here.
    fn reserve(&mut self, addr: u64, len: usize) -> Result<u64, String>;
    fn read_u32(&self, addr: u64) -> Result<u32, String>;
    fn read_u64(&self, addr: u64) -> Result<u64, String>;
    fn write_u64(&mut self, addr: u64, v: u64) -> Result<(), String>;
    fn write_u32(&mut self, addr: u64, v: u32) -> Result<(), String>;
    fn write_u16(&mut self, addr: u64, v: u16) -> Result<(), String>;
    fn write_u8(&mut self, addr: u64, v: u8) -> Result<(), String>;
    fn copy_to(&mut self, addr: u64, src: &[u8]) -> Result<(), String>;
    fn bytes(&self, addr: u64, len: usize) -> Result<&[u8], String>;
    fn bytes_mut(&mut self, addr: u64, len: usize) -> Result<&mut [u8], String>;
    /// Is `addr..addr+len` entirely inside something we handed out? Syscall
    /// emulation uses this to answer a bad guest pointer with `EFAULT` instead
    /// of faulting.
    fn contains(&self, addr: u64, len: u64) -> bool;
    /// Make `addr..addr+len` executable and no longer writable.
    ///
    /// An address space with no protection to enforce may implement this as a
    /// no-op; nothing above the seam may rely on a write to sealed memory
    /// failing.
    fn seal_exec(&mut self, addr: u64, len: u64) -> Result<(), String>;
}

// ---------------------------------------------------------------------------
// The process's own address space.
// ---------------------------------------------------------------------------

/// Guest memory that *is* the process's memory: what a natively executed guest
/// sees. Every allocation is an `mmap`, so the guest's pointers are real
/// pointers and the loader can hand them to the CPU directly.
pub struct HostMem;

/// Guest mappings, so syscall emulation can reject a bad pointer with EFAULT
/// instead of faulting inside the signal handler. Append-only: it is written
/// from the SIGTRAP handler when the guest calls mmap/brk.
///
/// Two slots per mapping, and the table is never reclaimed — `munmap` is a
/// no-op — so this is a hard cap on how many times a guest can allocate. The
/// loader's own allocations (image, TLS region, stack, entry stub, `dlfcn` hook
/// page, guest heap, `dlerror` buffer, one per `dlopen`ed image) come out of the
/// same budget, which is why it is not small.
///
/// TODO: give the guest's `mmap` a bump arena like `GUEST_HEAP` so the registry
/// only tracks loader allocations and the cap stops mattering.
const MAX_MAPPINGS: usize = 256;
static MAPPINGS: [AtomicU64; MAX_MAPPINGS] = [const { AtomicU64::new(0) }; MAX_MAPPINGS];
static MAPPING_SLOTS: AtomicUsize = AtomicUsize::new(0);

/// Record a mapping so `contains` can answer for it. Returns false when the
/// table is full: the caller must then fail the allocation rather than hand the
/// guest memory that `contains` will deny.
///
/// Single writer: only the guest's own thread ever registers a mapping, because
/// the loader runs on that thread too. `Release`/`Acquire` on the counter is
/// what makes a reader that sees the new count also see both slots.
fn register_mapping(start: usize, len: usize) -> bool {
    let n = MAPPING_SLOTS.load(Ordering::Relaxed);
    if n + 2 > MAX_MAPPINGS {
        return false;
    }
    MAPPINGS[n].store(start as u64, Ordering::Relaxed);
    MAPPINGS[n + 1].store(start as u64 + len as u64, Ordering::Relaxed);
    MAPPING_SLOTS.store(n + 2, Ordering::Release);
    true
}

fn mapped_range_ok(addr: u64, len: u64) -> bool {
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    let n = MAPPING_SLOTS.load(Ordering::Acquire);
    (0..n).step_by(2).any(|i| {
        let start = MAPPINGS[i].load(Ordering::Relaxed);
        let stop = MAPPINGS[i + 1].load(Ordering::Relaxed);
        addr >= start && end <= stop
    })
}

impl Mem for HostMem {
    fn alloc(&mut self, len: usize) -> Result<u64, String> {
        let base = sys::mmap_rw(len)?;
        if !register_mapping(base, len) {
            return Err(format!("out of mapping slots, cannot record {len:#x} bytes"));
        }
        Ok(base as u64)
    }

    fn alloc_code(&mut self, len: usize) -> Result<u64, String> {
        let base = sys::mmap_rw_jit(len)?;
        if !register_mapping(base, len) {
            return Err(format!("out of mapping slots, cannot record {len:#x} bytes"));
        }
        Ok(base as u64)
    }

    fn reserve(&mut self, addr: u64, _len: usize) -> Result<u64, String> {
        Err(format!(
            "cannot place an ET_EXEC image at {addr:#x}: the kernel chooses the base \
             address for a natively executed guest"
        ))
    }

    fn read_u32(&self, addr: u64) -> Result<u32, String> {
        self.bytes(addr, 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }

    fn read_u64(&self, addr: u64) -> Result<u64, String> {
        self.bytes(addr, 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }

    fn write_u64(&mut self, addr: u64, v: u64) -> Result<(), String> {
        self.bytes_mut(addr, 8)?.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    fn write_u32(&mut self, addr: u64, v: u32) -> Result<(), String> {
        self.bytes_mut(addr, 4)?.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    fn write_u16(&mut self, addr: u64, v: u16) -> Result<(), String> {
        self.bytes_mut(addr, 2)?.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    fn write_u8(&mut self, addr: u64, v: u8) -> Result<(), String> {
        self.bytes_mut(addr, 1)?.copy_from_slice(&[v]);
        Ok(())
    }

    fn copy_to(&mut self, addr: u64, src: &[u8]) -> Result<(), String> {
        self.bytes_mut(addr, src.len())?.copy_from_slice(src);
        Ok(())
    }

    fn bytes(&self, addr: u64, len: usize) -> Result<&[u8], String> {
        if !self.contains(addr, len as u64) {
            return Err(format!("{addr:#x}..+{len:#x} is not guest memory"));
        }
        // SAFETY: `contains` just proved the range is inside a mapping we made,
        // and the loader owns the guest address space for the whole run.
        Ok(unsafe { std::slice::from_raw_parts(addr as *const u8, len) })
    }

    fn bytes_mut(&mut self, addr: u64, len: usize) -> Result<&mut [u8], String> {
        // The flat address space bounds-checks every access, so this one has to
        // as well: a safe method must not be able to build a slice over memory
        // we never mapped.
        if !self.contains(addr, len as u64) {
            return Err(format!("{addr:#x}..+{len:#x} is not guest memory"));
        }
        // SAFETY: as `bytes`, plus the loader is the only writer.
        Ok(unsafe { std::slice::from_raw_parts_mut(addr as *mut u8, len) })
    }

    fn contains(&self, addr: u64, len: u64) -> bool {
        mapped_range_ok(addr, len)
    }

    fn seal_exec(&mut self, addr: u64, len: u64) -> Result<(), String> {
        sys::mprotect_exec_page(addr as usize, len)
    }
}

// ---------------------------------------------------------------------------
// The interpreter's flat address space.
// ---------------------------------------------------------------------------

/// Guest memory that is a plain byte array: what an interpreted guest sees.
///
/// There is no protection to enforce, so `seal_exec` is a no-op — the
/// interpreter never writes to memory except where the guest told it to.
#[cfg(feature = "rv64")]
impl Mem for Memory {
    fn alloc(&mut self, len: usize) -> Result<u64, String> {
        Memory::alloc(self, len, PAGE_SIZE).ok_or_else(|| {
            format!("guest memory exhausted: no room for {len:#x} more bytes")
        })
    }

    fn alloc_code(&mut self, len: usize) -> Result<u64, String> {
        Mem::alloc(self, len)
    }

    fn reserve(&mut self, addr: u64, len: usize) -> Result<u64, String> {
        Memory::reserve(self, addr, len).ok_or_else(|| {
            format!("cannot place {len:#x} bytes at {addr:#x}: outside guest memory or already used")
        })
    }

    fn read_u32(&self, addr: u64) -> Result<u32, String> {
        Memory::read_u32(self, addr).map_err(|e| format!("{e:?}"))
    }

    fn read_u64(&self, addr: u64) -> Result<u64, String> {
        Memory::read_u64(self, addr).map_err(|e| format!("{e:?}"))
    }

    fn write_u64(&mut self, addr: u64, v: u64) -> Result<(), String> {
        Memory::write_u64(self, addr, v).map_err(|e| format!("{e:?}"))
    }

    fn write_u32(&mut self, addr: u64, v: u32) -> Result<(), String> {
        Memory::write_u32(self, addr, v).map_err(|e| format!("{e:?}"))
    }

    fn write_u16(&mut self, addr: u64, v: u16) -> Result<(), String> {
        Memory::write_u16(self, addr, v).map_err(|e| format!("{e:?}"))
    }

    fn write_u8(&mut self, addr: u64, v: u8) -> Result<(), String> {
        Memory::write_u8(self, addr, v).map_err(|e| format!("{e:?}"))
    }

    fn copy_to(&mut self, addr: u64, src: &[u8]) -> Result<(), String> {
        Memory::write_bytes(self, addr, src).map_err(|e| format!("{e:?}"))
    }

    fn bytes(&self, addr: u64, len: usize) -> Result<&[u8], String> {
        Memory::read_bytes(self, addr, len).map_err(|e| format!("{e:?}"))
    }

    fn bytes_mut(&mut self, addr: u64, len: usize) -> Result<&mut [u8], String> {
        Memory::bytes_mut(self, addr, len).map_err(|e| format!("{e:?}"))
    }

    fn contains(&self, addr: u64, len: u64) -> bool {
        // Nothing below MEMORY_BASE is guest memory: a guest NULL dereference
        // must be an EFAULT, not a read of the interpreter's own low bytes.
        // Above it, the whole array counts: the flat space has no per-mapping
        // registry, so a pointer into a region the loader never handed out is
        // accepted here and only rejected by the bounds check on the access.
        addr >= MEMORY_BASE
            && addr.checked_add(len).is_some_and(|end| end <= self.size() as u64)
    }

    fn seal_exec(&mut self, _addr: u64, _len: u64) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One test, not three: the registry is process-global and append-only, so
    /// the cases have to run in order on one thread — the last one fills the
    /// table and would starve the others if they ran in parallel.
    #[test]
    fn the_registry_answers_for_exactly_what_it_recorded() {
        let base = 0x1000_0000u64;
        assert!(register_mapping(base as usize, 0x1000));
        assert!(mapped_range_ok(base, 0x1000), "the whole mapping");
        assert!(mapped_range_ok(base + 0x800, 0x800), "the tail");
        assert!(mapped_range_ok(base, 0), "an empty range at the start");
        assert!(!mapped_range_ok(base - 1, 1), "one byte before");
        assert!(!mapped_range_ok(base + 0x1000, 1), "one byte after");
        assert!(!mapped_range_ok(base + 0x800, 0x801), "straddling the end");
        assert!(!mapped_range_ok(u64::MAX, 2), "an overflowing range");

        // A range spanning two adjacent mappings is inside neither of them, so
        // `contains` must say no rather than adding the two together.
        let seam = 0x2000_0000u64;
        assert!(register_mapping(seam as usize, 0x1000));
        assert!(register_mapping((seam + 0x1000) as usize, 0x1000));
        assert!(!mapped_range_ok(seam + 0x800, 0x1000), "spans the seam");

        // Filling the table must fail the registration, not overwrite a slot:
        // the caller then fails the allocation instead of handing out memory
        // that `contains` will deny.
        let mut n = 0;
        while register_mapping(0x3000_0000 + n * 0x1000, 0x1000) {
            n += 1;
            assert!(n <= MAX_MAPPINGS, "the table never filled");
        }
        assert_eq!(n, MAX_MAPPINGS / 2 - 3, "two slots per mapping, three used");
        assert!(mapped_range_ok(base, 0x1000), "nothing was overwritten");
    }
}

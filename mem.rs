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

use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

#[cfg(feature = "rv64")]
use simrv64i::{Memory, MEMORY_BASE};

#[cfg(feature = "rv64")]
use crate::elf::PAGE_SIZE;
use crate::sys;

// The guest's `PROT_*` and `MAP_*` bits (Linux aarch64, and the same on
// riscv64). They live here because this is the module that has to honour them:
// `translate` passes them straight through.
pub const PROT_NONE: u64 = 0;
pub const PROT_READ: u64 = 0x1;
pub const PROT_WRITE: u64 = 0x2;
pub const PROT_EXEC: u64 = 0x4;
pub const MAP_SHARED: u64 = 0x01;
pub const MAP_PRIVATE: u64 = 0x02;
pub const MAP_FIXED: u64 = 0x10;
pub const MAP_ANONYMOUS: u64 = 0x20;
pub const MAP_NORESERVE: u64 = 0x4000;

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
    /// The guest's `mmap`: map `len` bytes at `addr` (0 for "anywhere") with the
    /// guest's `PROT_*` and `MAP_*` bits.
    ///
    /// Always anonymous. A file-backed mapping is mapped here and then filled by
    /// the caller, because a flat address space has no way to map a file.
    fn map_guest(&mut self, addr: u64, len: usize, prot: u64, flags: u64) -> Result<u64, String>;
    /// The guest's `munmap`. Unmapping a range that was never mapped is not an
    /// error, which is what Linux does.
    fn unmap_guest(&mut self, addr: u64, len: usize) -> Result<(), String>;
    /// The guest's `mprotect`.
    fn protect_guest(&mut self, addr: u64, len: usize, prot: u64) -> Result<(), String>;
}

// ---------------------------------------------------------------------------
// The process's own address space.
// ---------------------------------------------------------------------------

/// Guest memory that *is* the process's memory: what a natively executed guest
/// sees. Every allocation is an `mmap`, so the guest's pointers are real
/// pointers and the loader can hand them to the CPU directly.
pub struct HostMem;

/// One guest mapping: what `contains` answers for, and what `munmap` takes back
/// out.
struct Mapping {
    start: u64,
    end: u64,
}

/// The guest's mappings, so syscall emulation can reject a bad pointer with
/// `EFAULT` instead of faulting inside the signal handler.
///
/// A `Vec` rather than a fixed array: `munmap` has to be able to take an entry
/// back out, and the loader's own allocations (image, TLS region, stack, entry
/// stub, `dlfcn` hook page, guest heap, `dlerror` buffer, one per `dlopen`ed
/// image) plus the guest's own `mmap` calls would otherwise share a hard cap.
///
/// The lock is never held across guest code and never nested inside another
/// lock: `translate` copies the host descriptor out of the fd table before it
/// touches guest memory, precisely so the two locks cannot interleave.
///
/// An `RwLock` rather than a `Mutex` because every guest memory access reads it
/// and only `mmap`/`munmap` write it. With one thread that distinction is
/// invisible; with several it is the difference between the registry being a
/// serialisation point on the hottest path in the loader and not.
static MAPPINGS: RwLock<Vec<Mapping>> = RwLock::new(Vec::new());

/// The registry for reading, or an empty one if a previous holder panicked. The
/// loader returns errors rather than panicking, but recovering beats aborting
/// inside a signal handler.
fn mappings() -> RwLockReadGuard<'static, Vec<Mapping>> {
    MAPPINGS.read().unwrap_or_else(|e| e.into_inner())
}

/// The registry for writing. Exclusive, so a reader never sees a half-built
/// list: `replace_range` rebuilds the whole `Vec`.
fn mappings_mut() -> RwLockWriteGuard<'static, Vec<Mapping>> {
    MAPPINGS.write().unwrap_or_else(|e| e.into_inner())
}

/// Punch `start..end` out of the registry, keeping the parts of any mapping that
/// stick out on either side, then record `replacement` if there is one.
///
/// `MAP_FIXED` and `munmap` both replace what is already there. Dropping a whole
/// entry on a partial overlap would make `contains` deny memory that is still
/// mapped, which turns a working guest pointer into a spurious `EFAULT`.
fn replace_range(start: u64, end: u64, replacement: Option<(u64, u64)>) {
    let mut maps = mappings_mut();
    let old = std::mem::take(&mut *maps);
    let mut kept = Vec::with_capacity(old.len() + 2);
    for m in old {
        if m.end <= start || m.start >= end {
            kept.push(m);
            continue;
        }
        if m.start < start {
            kept.push(Mapping { start: m.start, end: start });
        }
        if m.end > end {
            kept.push(Mapping { start: end, end: m.end });
        }
    }
    if let Some((s, e)) = replacement {
        kept.push(Mapping { start: s, end: e });
    }
    // Sorted and disjoint, which is what lets `mapped_range_ok` walk a run of
    // adjacent entries instead of searching the whole list for each one.
    kept.sort_unstable_by_key(|m| m.start);
    *maps = kept;
}

/// Record a mapping so `contains` can answer for it.
fn register_mapping(start: u64, len: u64) -> Result<(), String> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| format!("a mapping at {start:#x} of {len:#x} bytes wraps"))?;
    replace_range(start, end, Some((start, end)));
    Ok(())
}

/// Whether any part of `start..end` is in the registry.
fn any_mapped(start: u64, end: u64) -> bool {
    mappings().iter().any(|m| m.start < end && m.end > start)
}

/// `MAP_FIXED` at the guest's page size, on a host whose page is larger.
///
/// A guest page is 4 KiB and a host page is 16 KiB, so a request that does not
/// cover whole host pages cannot be honoured as asked: the host would replace
/// the neighbours the guest did not name. Only host pages the request fully
/// covers are remapped. A partially covered one that is already mapped is left
/// alone — contents and protection intact — and the guest is told, because the
/// protection it asked for is then not in force.
fn map_fixed(addr: u64, len: u64, prot: u64, host_flags: i32) -> Result<u64, String> {
    let page = sys::host_page_size() as u64;
    let end = addr
        .checked_add(len)
        .ok_or_else(|| format!("mmap({addr:#x}, {len:#x}) wraps"))?;
    let (first, last) = sys::seal_range(addr, len);
    let mut skipped = false;
    let mut p = first;
    while p < last {
        let covered = p.max(addr)..(p + page).min(end);
        if covered.start >= covered.end {
            // The request does not reach this host page at all.
            p += page;
            continue;
        }
        // Only the parts of this host page the request does not name matter:
        // if one of them is mapped, remapping the page would take it away.
        let whole = p >= addr && p + page <= end;
        if !whole && (any_mapped(p, covered.start) || any_mapped(covered.end, p + page)) {
            skipped = true;
            p += page;
            continue;
        }
        sys::mmap_at(p, page as usize, host_prot(prot), host_flags | sys::MAP_FIXED)
            .map_err(|e| format!("mmap({p:#x}, {page:#x}, prot {prot:#x}) failed: errno {e}"))?;
        register_mapping(covered.start, covered.end - covered.start)?;
        p += page;
    }
    if skipped {
        warn_partial_fixed(addr, len);
    }
    Ok(addr)
}

fn mapped_range_ok(addr: u64, len: u64) -> bool {
    // An empty range is inside anything, and Linux does not validate the
    // pointer for a zero-length access: `read(fd, NULL, 0)` is 0, not `EFAULT`,
    // and a zero-length `writev` iovec is skipped without being dereferenced.
    // Without this, musl's `__stdio_write` — which always passes a second iovec
    // of `{NULL, 0}` when nothing is pending — gets `EFAULT` on every flush.
    if len == 0 {
        return true;
    }
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    // A run of adjacent entries covers the range just as well as one entry
    // does, and adjacent entries are normal: unmapping the middle of a mapping
    // leaves a head and a tail, and a later `mmap` can fill the hole back in.
    // The guest's memory is contiguous either way, so `contains` has to say so.
    let mut covered = addr;
    for m in mappings().iter().filter(|m| m.end > addr) {
        if m.start > covered {
            return false;
        }
        covered = covered.max(m.end);
        if covered >= end {
            return true;
        }
    }
    covered >= end
}

/// The guest's `PROT_*` bits are the host's, so this is a cast with a name.
fn host_prot(prot: u64) -> i32 {
    let mut out = 0;
    if prot & PROT_READ != 0 {
        out |= sys::PROT_READ;
    }
    if prot & PROT_WRITE != 0 {
        out |= sys::PROT_WRITE;
    }
    if prot & PROT_EXEC != 0 {
        out |= sys::PROT_EXEC;
    }
    out
}

impl Mem for HostMem {
    fn alloc(&mut self, len: usize) -> Result<u64, String> {
        let base = sys::mmap_rw(len)?;
        register_mapping(base as u64, len as u64)?;
        Ok(base as u64)
    }

    fn alloc_code(&mut self, len: usize) -> Result<u64, String> {
        let base = sys::mmap_rw_jit(len)?;
        register_mapping(base as u64, len as u64)?;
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
        // A zero-length slice over a null pointer is UB, and `addr` may be 0.
        if len == 0 {
            return Ok(&[]);
        }
        if !self.contains(addr, len as u64) {
            return Err(format!("{addr:#x}..+{len:#x} is not guest memory"));
        }
        // SAFETY: `contains` just proved the range is inside a mapping we made,
        // and the loader owns the guest address space for the whole run.
        Ok(unsafe { std::slice::from_raw_parts(addr as *const u8, len) })
    }

    fn bytes_mut(&mut self, addr: u64, len: usize) -> Result<&mut [u8], String> {
        // As `bytes`: an empty range needs no mapping and no pointer.
        if len == 0 {
            return Ok(&mut []);
        }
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

    fn map_guest(&mut self, addr: u64, len: usize, prot: u64, flags: u64) -> Result<u64, String> {
        let mut host_flags = sys::MAP_ANON;
        if flags & MAP_PRIVATE != 0 {
            host_flags |= sys::MAP_PRIVATE;
        }
        if flags & MAP_SHARED != 0 {
            host_flags |= sys::MAP_SHARED;
        }
        if flags & MAP_NORESERVE != 0 {
            host_flags |= sys::MAP_NORESERVE;
        }
        if flags & MAP_FIXED != 0 {
            return map_fixed(addr, len as u64, prot, host_flags);
        }
        let base = sys::mmap_at(addr, len, host_prot(prot), host_flags).map_err(|e| {
            format!("mmap({addr:#x}, {len:#x}, prot {prot:#x}, flags {flags:#x}) failed: errno {e}")
        })?;
        register_mapping(base, len as u64)?;
        Ok(base)
    }

    fn unmap_guest(&mut self, addr: u64, len: usize) -> Result<(), String> {
        // Checked: both come from the guest, and `addr + len` wrapping would
        // panic here rather than fail the call.
        let end = addr
            .checked_add(len as u64)
            .ok_or_else(|| format!("munmap({addr:#x}, {len:#x}) wraps"))?;
        // A range that was never mapped is not an error, so the registry is
        // updated even when the host refuses: `munmap` of a hole is a no-op on
        // Linux, and the guest must not see a failure for it.
        let _ = sys::munmap_range(addr, len);
        replace_range(addr, end, None);
        Ok(())
    }

    fn protect_guest(&mut self, addr: u64, len: usize, prot: u64) -> Result<(), String> {
        // The guest's page is 4 KiB and the host's is 16 KiB, and Darwin's
        // `mprotect` refuses a range that is not a whole number of host pages
        // (`ENOMEM`) or a start that is not host-page-aligned (`EINVAL`). Round
        // out, exactly as the loader's own seal does.
        let (start, end) = sys::seal_range(addr, len as u64);
        // Rounding out is the only option, but it is a real difference from
        // Linux: the host page is the smallest unit the kernel will protect, so
        // guest pages the guest did not name take this protection too. Measured:
        // Darwin's `mmap` is host-page-aligned, so the extra range can only be
        // the guest's *own* mapping or a hole (and `mprotect` over a hole
        // returns 0), never a different mapping. Say so rather than silently
        // protecting more than was asked for.
        if start < addr || end > addr.saturating_add(len as u64) {
            warn_round_out(addr, len as u64, start, end);
        }
        sys::mprotect_range(start, (end - start) as usize, host_prot(prot))
            .map_err(|e| format!("mprotect({addr:#x}, {len:#x}, {prot:#x}) failed: errno {e}"))
    }
}

/// Say that a `MAP_FIXED` request was not honoured for part of its range.
///
/// Async-signal-safe, like [`warn_round_out`].
fn warn_partial_fixed(addr: u64, len: u64) {
    sys::write_str(2, "warning: guest mmap(");
    sys::write_hex(2, addr);
    sys::write_str(2, ", ");
    sys::write_hex(2, len);
    sys::write_str(2, ", MAP_FIXED) does not cover whole host pages: the pages it shares with an existing mapping keep that mapping\n");
}

/// Say that `mprotect` had to be widened past the range the guest named.
///
/// Async-signal-safe: this runs inside the SIGTRAP handler, so no `format!` and
/// no allocation.
fn warn_round_out(addr: u64, len: u64, start: u64, end: u64) {
    sys::write_str(2, "warning: guest mprotect(");
    sys::write_hex(2, addr);
    sys::write_str(2, ", ");
    sys::write_hex(2, len);
    sys::write_str(2, ") widened to the host page [");
    sys::write_hex(2, start);
    sys::write_str(2, ", ");
    sys::write_hex(2, end);
    sys::write_str(2, "): guest pages in that range take this protection too\n");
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
        // As `HostMem`: a zero-length access does not validate the pointer.
        if len == 0 {
            return Ok(&[]);
        }
        Memory::read_bytes(self, addr, len).map_err(|e| format!("{e:?}"))
    }

    fn bytes_mut(&mut self, addr: u64, len: usize) -> Result<&mut [u8], String> {
        if len == 0 {
            return Ok(&mut []);
        }
        Memory::bytes_mut(self, addr, len).map_err(|e| format!("{e:?}"))
    }

    fn contains(&self, addr: u64, len: u64) -> bool {
        // Nothing below MEMORY_BASE is guest memory: a guest NULL dereference
        // must be an EFAULT, not a read of the interpreter's own low bytes.
        // Above it, the whole array counts: the flat space has no per-mapping
        // registry, so a pointer into a region the loader never handed out is
        // accepted here and only rejected by the bounds check on the access.
        len == 0
            || (addr >= MEMORY_BASE
                && addr.checked_add(len).is_some_and(|end| end <= self.size() as u64))
    }

    fn seal_exec(&mut self, _addr: u64, _len: u64) -> Result<(), String> {
        Ok(())
    }

    fn map_guest(&mut self, _addr: u64, len: usize, _prot: u64, _flags: u64) -> Result<u64, String> {
        // The flat space is a bump allocator: there is no address to honour and
        // no protection to apply, so a guest `mmap` is an allocation.
        Mem::alloc(self, len)
    }

    fn unmap_guest(&mut self, _addr: u64, _len: usize) -> Result<(), String> {
        // Nothing to give back: the bump pointer only moves forward, and the
        // flat space has no per-mapping registry to update.
        Ok(())
    }

    fn protect_guest(&mut self, _addr: u64, _len: usize, _prot: u64) -> Result<(), String> {
        // The interpreter never writes to memory except where the guest told it
        // to, so there is no protection to enforce.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The registry is process-global, so every case uses its own address range
    /// and asserts only about that range: the tests run in parallel.
    #[test]
    fn the_registry_answers_for_exactly_what_it_recorded() {
        let base = 0x1000_0000u64;
        register_mapping(base, 0x1000).unwrap();
        assert!(mapped_range_ok(base, 0x1000), "the whole mapping");
        assert!(mapped_range_ok(base + 0x800, 0x800), "the tail");
        assert!(mapped_range_ok(base, 0), "an empty range at the start");
        assert!(!mapped_range_ok(base - 1, 1), "one byte before");
        assert!(!mapped_range_ok(base + 0x1000, 1), "one byte after");
        assert!(!mapped_range_ok(base + 0x800, 0x801), "straddling the end");
        assert!(!mapped_range_ok(u64::MAX, 2), "an overflowing range");

        // Two adjacent mappings are contiguous memory, so a range spanning the
        // seam between them is mapped: `contains` must walk the run rather than
        // require one entry to hold the whole range.
        let seam = 0x2000_0000u64;
        register_mapping(seam, 0x1000).unwrap();
        register_mapping(seam + 0x1000, 0x1000).unwrap();
        assert!(mapped_range_ok(seam + 0x800, 0x1000), "spans the seam");
        assert!(!mapped_range_ok(seam + 0x800, 0x1801), "runs past the seam");
    }

    /// `munmap` and `MAP_FIXED` both punch a hole in what is already there. The
    /// parts outside the hole are still mapped, and `contains` has to keep
    /// answering for them — otherwise a guest pointer that was fine before the
    /// call becomes a spurious `EFAULT` after it.
    #[test]
    fn a_hole_keeps_the_parts_of_a_mapping_that_stick_out() {
        let base = 0x4000_0000u64;
        register_mapping(base, 0x3000).unwrap();

        // Unmap the middle page: the head and the tail survive.
        replace_range(base + 0x1000, base + 0x2000, None);
        assert!(mapped_range_ok(base, 0x1000), "the head");
        assert!(!mapped_range_ok(base + 0x1000, 0x1000), "the hole");
        assert!(mapped_range_ok(base + 0x2000, 0x1000), "the tail");
        assert!(!mapped_range_ok(base, 0x3000), "the whole range is not one mapping");

        // A MAP_FIXED mapping over the hole fills it back in without touching
        // the neighbours.
        replace_range(base + 0x1000, base + 0x2000, Some((base + 0x1000, base + 0x2000)));
        assert!(mapped_range_ok(base, 0x3000), "the range is whole again");

        // Unmapping everything leaves nothing behind.
        replace_range(base, base + 0x3000, None);
        assert!(!mapped_range_ok(base, 1), "the head is gone");
        assert!(!mapped_range_ok(base + 0x2000, 1), "the tail is gone");
    }

    /// A zero-length access does not validate the pointer.
    ///
    /// Linux returns 0 for `read(fd, NULL, 0)` and skips a zero-length `writev`
    /// iovec without dereferencing it. musl's `__stdio_write` depends on this:
    /// it always passes a second iovec of `{NULL, 0}` when nothing is pending,
    /// so treating that as `EFAULT` breaks every flush.
    #[test]
    fn a_zero_length_access_needs_no_mapping() {
        // Registered first so the registry is definitely non-empty: with an
        // empty one `mapped_range_ok` answers true for everything, and the test
        // would pass without the rule it is meant to pin.
        register_mapping(0x4000_0000, 0x1000).unwrap();
        let mem = HostMem;
        assert!(mapped_range_ok(0, 0), "an empty range is inside anything");
        assert!(mem.contains(0, 0));
        assert!(mem.bytes(0, 0).is_ok_and(|s| s.is_empty()));
        // One byte at NULL is still a fault: the rule is about the length, not
        // about NULL being special.
        assert!(!mem.contains(0, 1));
        assert!(mem.bytes(0, 1).is_err());
    }
}

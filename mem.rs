//! The address space the loader writes into: the process's own on aarch64 (`mmap`/`mprotect`), the
//! interpreter's flat array on rv64. All loader guest-memory access goes through [`Mem`].

use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

#[cfg(feature = "rv64")]
use simrv64i::{Memory, MEMORY_BASE};

use crate::elf::{checked_align_up, PAGE_SIZE};
use crate::sys;

/// How much [`MemAccess::copy_within`] moves per step: one guest page.
const COPY_WITHIN_CHUNK: usize = PAGE_SIZE as usize;

// The guest's `PROT_*` and `MAP_*` bits; `translate` passes them straight through.
pub const PROT_NONE: u64 = 0;
pub const PROT_READ: u64 = 0x1;
pub const PROT_WRITE: u64 = 0x2;
pub const PROT_EXEC: u64 = 0x4;
pub const MAP_SHARED: u64 = 0x01;
pub const MAP_PRIVATE: u64 = 0x02;
pub const MAP_FIXED: u64 = 0x10;
pub const MAP_ANONYMOUS: u64 = 0x20;
pub const MAP_NORESERVE: u64 = 0x4000;

/// Reading and writing guest memory.
///
/// Reads and writes are fallible because a flat address space is bounds-checked.
pub trait MemAccess {
    fn read_u32(&self, addr: u64) -> Result<u32, String>;
    fn read_u64(&self, addr: u64) -> Result<u64, String>;
    fn write_u64(&mut self, addr: u64, v: u64) -> Result<(), String>;
    fn write_u32(&mut self, addr: u64, v: u32) -> Result<(), String>;
    fn write_u16(&mut self, addr: u64, v: u16) -> Result<(), String>;
    fn write_u8(&mut self, addr: u64, v: u8) -> Result<(), String>;
    fn copy_to(&mut self, addr: u64, src: &[u8]) -> Result<(), String>;
    /// Copy `len` bytes from `src` to `dst` inside guest memory, memmove-style (overlapping
    /// ranges are fine). `bytes` borrows the memory immutably and `copy_to` mutably, so a
    /// direct copy cannot go through both; this goes through a stack buffer, not a heap one.
    fn copy_within(&mut self, src: u64, dst: u64, len: usize) -> Result<(), String> {
        // Validate both ends up front, as `bytes` then `copy_to` would, so a bad range
        // fails before anything is written (a hole in the middle of dst is only possible
        // on the host backend, but the check is free).
        self.bytes(src, len)?;
        self.bytes(dst, len)?;
        if len == 0 || src == dst {
            return Ok(());
        }
        let mut buf = [0u8; COPY_WITHIN_CHUNK];
        if dst > src {
            // Backwards, so a dst inside src is read before it is overwritten.
            let mut done = len;
            while done > 0 {
                let n = done.min(buf.len());
                done -= n;
                buf[..n].copy_from_slice(self.bytes(src + done as u64, n)?);
                self.copy_to(dst + done as u64, &buf[..n])?;
            }
        } else {
            let mut done = 0;
            while done < len {
                let n = (len - done).min(buf.len());
                buf[..n].copy_from_slice(self.bytes(src + done as u64, n)?);
                self.copy_to(dst + done as u64, &buf[..n])?;
                done += n;
            }
        }
        Ok(())
    }
    fn bytes(&self, addr: u64, len: usize) -> Result<&[u8], String>;
    fn bytes_mut(&mut self, addr: u64, len: usize) -> Result<&mut [u8], String>;
    /// Is `addr..addr+len` entirely inside something we handed out? A bad guest pointer becomes
    /// `EFAULT` rather than a fault.
    fn contains(&self, addr: u64, len: u64) -> bool;
}

/// Placing/protecting guest memory, split from [`MemAccess`] (contents): nothing may assume a page size or an enforced protection.
pub trait MemMap {
    /// The granularity the *guest* sees: mapping, unmapping and protecting are managed at
    /// 4 KiB ([`elf::PAGE_SIZE`]) under every backend, HVF included. All guest-visible logic —
    /// validation, mapping registries, [`Mem::page_range`] — uses this.
    fn guest_page_size(&self) -> u64 {
        PAGE_SIZE
    }

    /// The granularity the *backing* maps in: the host's own page (16 KiB on Apple Silicon)
    /// where guest pages are host pages, the guest's 4 KiB for the flat interpreter memory.
    /// Only the physical ops (host `mmap`/`mprotect`/`munmap`, `hv_vm_map`/`hv_vm_allocate`)
    /// round to this — see [`Mem::backing_page_range`].
    fn backing_page_size(&self) -> u64;
    /// Reserve `len` zeroed bytes and return their address.
    fn alloc(&mut self, len: usize) -> Result<u64, String>;
    /// Like [`MemMap::alloc`], but the result will be sealed executable later.
    fn alloc_code(&mut self, len: usize) -> Result<u64, String>;
    /// Place `len` bytes at exactly `addr`. Only the flat address space can: a native `ET_EXEC`
    /// would need `MAP_FIXED`, which XNU rejects for JIT memory.
    fn reserve(&mut self, addr: u64, len: usize) -> Result<u64, String>;
    /// Make `addr..addr+len` executable and no longer writable. May be a no-op; nothing above the
    /// seam may rely on a write to sealed memory failing.
    fn seal_exec(&mut self, addr: u64, len: u64) -> Result<(), String>;
    /// Is any of `addr..addr+len` cold-managed code memory — a range cold has filled and patched
    /// (or could), so it may be (re-)sealed executable at runtime? Backend-independent even
    /// where no JIT dance is involved (hvf sets stage-2 permissions itself). The default says no.
    fn is_code(&self, _addr: u64, _len: u64) -> bool {
        false
    }
    /// The guest's `mmap`: map `len` bytes at `addr` (0 for "anywhere"). Always anonymous — a
    /// file-backed mapping is filled in by the caller.
    fn map_guest(&mut self, addr: u64, len: usize, prot: u64, flags: u64) -> Result<u64, String>;
    /// The guest's file-backed `mmap` with `MAP_SHARED`: map `len` bytes of host fd `fd` at
    /// offset `off` so writes reach the file. The default refuses; the caller falls back to
    /// the anonymous copy-in path.
    fn map_guest_shared_file(
        &mut self,
        _addr: u64,
        _len: usize,
        _prot: u64,
        _flags: u64,
        _fd: i32,
        _off: u64,
    ) -> Result<u64, String> {
        Err("file-backed MAP_SHARED not supported by this backend".to_string())
    }
    /// The guest's `munmap`. Unmapping a range that was never mapped is not an error, as on Linux.
    fn unmap_guest(&mut self, addr: u64, len: usize) -> Result<(), String>;
    /// The guest's `mprotect`.
    fn protect_guest(&mut self, addr: u64, len: usize, prot: u64) -> Result<(), String>;
}

/// One address space the loader can place things in.
pub trait Mem: MemAccess + MemMap {
    /// Round `addr..addr+len` out to whole guest pages ([`MemMap::guest_page_size`], 4 KiB
    /// everywhere): the range guest-visible operations — validation, mapping registries —
    /// treat as touched. Saturating, because `len` can come from the guest.
    fn page_range(&self, addr: u64, len: u64) -> (u64, u64) {
        round_to_pages(addr, len, self.guest_page_size())
    }

    /// Round `addr..addr+len` out to whole *backing* pages ([`MemMap::backing_page_size`]):
    /// the range a physical op (host `mmap`/`mprotect`/`munmap`, `hv_vm_map`) actually touches.
    /// Saturating, because `len` can come from the guest.
    fn backing_page_range(&self, addr: u64, len: u64) -> (u64, u64) {
        round_to_pages(addr, len, self.backing_page_size())
    }

    /// The guest's `madvise`: act on `addr..addr+len` in *this* address space. The default
    /// passes the address to the host, which is right when the guest's pages are the host's;
    /// backends with their own address space translate first.
    fn madvise(&self, addr: u64, len: usize, advice: i32) -> Result<(), i32> {
        sys::madvise_range(addr, len, advice)
    }

    /// Whether this backend's guest memory *is* host memory. When true, a host `read`/`write`
    /// can target the guest's buffer directly (pinned by [`Mem::pin`]); the interpreter's flat
    /// array is a separate allocation, so it keeps the bounce path.
    fn host_mapped(&self) -> bool {
        false
    }

    /// Pin `addr..addr+len` as a host slice for a direct host call; the pin keeps the pages mapped
    /// against a concurrent `munmap`/`mmap`. The caller holds the region-table lock but must drop it across the host call.
    fn pin(&self, addr: u64, len: usize) -> Option<Pinned> {
        let _ = (addr, len);
        None
    }

    /// [`Mem::pin`], for a host `read` straight into the guest's buffer.
    fn pin_mut(&self, addr: u64, len: usize) -> Option<Pinned> {
        self.pin(addr, len)
    }
}

/// Round `addr..addr+len` out to whole `page` pages. Saturating, because `len` can come from
/// the guest: a range that runs off the end rounds to the last page instead of wrapping.
fn round_to_pages(addr: u64, len: u64, page: u64) -> (u64, u64) {
    let end = checked_align_up(addr.saturating_add(len), page).unwrap_or(!(page - 1));
    (addr & !(page - 1), end)
}

/// How a guest request `addr..req_end` meets one backing page `p..p+page`: the sub-range of the
/// page the request covers (possibly empty), and whether the uncovered remainder belongs to an
/// existing mapping, per `mapped(a, b)`. When the remainder is shared, a physical op must leave
/// the whole page alone — zeroing, de-permissioning or unmapping it would take away bytes the
/// request does not name. This is the one place the partial-backing-page rule lives; every
/// backend's physical op calls it.
pub(crate) fn backing_page_cover(
    p: u64,
    page: u64,
    addr: u64,
    req_end: u64,
    mapped: impl Fn(u64, u64) -> bool,
) -> ((u64, u64), bool) {
    let covered = (p.max(addr), (p + page).min(req_end));
    let whole = p >= addr && p + page <= req_end;
    let shared = !whole && (mapped(p, covered.0) || mapped(covered.1, p + page));
    (covered, shared)
}

/// A guest range pinned as a host slice: the guard keeps the pages mapped (and unreused) for
/// as long as this value lives, so a host `read`/`write` can target the guest's buffer
/// directly without a bounce copy. Only host-mapped backends produce one.
pub struct Pinned {
    ptr: *mut u8,
    len: usize,
    _guard: PinGuard,
}

/// What keeps a [`Pinned`] range's pages alive. The guards are held for their side effect
/// (the lock stays taken until drop), never read.
#[allow(dead_code)]
pub(crate) enum PinGuard {
    /// The native backend's mapping-registry read guard.
    Registry(RwLockReadGuard<'static, Vec<Mapping>>),
    /// A process-global pin lock's read guard (the HVF backend's): its guest `mmap`/`munmap`
    /// take the write guard before freeing or reusing host pages.
    Global(RwLockReadGuard<'static, ()>),
    /// A zero-length pin: nothing to guard.
    None,
}

impl Pinned {
    /// A zero-length pin: needs no mapping and must not build a null slice.
    pub(crate) fn empty() -> Pinned {
        Pinned {
            ptr: std::ptr::NonNull::<u8>::dangling().as_ptr(),
            len: 0,
            _guard: PinGuard::None,
        }
    }

    /// A pinned range at `ptr..ptr+len`.
    /// # Safety
    /// `guard` must keep the pages at `ptr..ptr+len` mapped for the value's lifetime.
    pub(crate) unsafe fn new(ptr: *mut u8, len: usize, guard: PinGuard) -> Pinned {
        Pinned {
            ptr,
            len,
            _guard: guard,
        }
    }

    /// The pinned range as a host slice.
    pub(crate) fn as_slice(&self) -> &[u8] {
        // SAFETY: the pin keeps the pages mapped; a zero-length range uses a dangling pointer.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    /// The pinned range as a mutable host slice, for a host `read` into the guest's buffer.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as `as_slice`; the loader is the only writer while the guest is in a syscall.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

// ---------------------------------------------------------------------------
// The process's own address space.
// ---------------------------------------------------------------------------

/// Guest memory that *is* the process's memory: every allocation is an `mmap`, so the guest's
/// pointers are real pointers.
pub struct HostMem;

/// One guest mapping: what `contains` answers for, and what `munmap` takes back out.
pub(crate) struct Mapping {
    start: u64,
    end: u64,
}

/// The guest's mappings, so a bad pointer is `EFAULT` instead of a fault in the signal handler.
/// A sorted, disjoint `Vec` (see [`replace_range`]) under an `RwLock` that is never held across
/// guest code or nested inside another lock — binary-searched on every access.
static MAPPINGS: RwLock<Vec<Mapping>> = RwLock::new(Vec::new());

/// The registry for reading, recovering from a poisoned lock: aborting inside a signal handler is
/// worse.
fn mappings() -> RwLockReadGuard<'static, Vec<Mapping>> {
    MAPPINGS.read().unwrap_or_else(|e| e.into_inner())
}

/// The registry for writing. Exclusive, so a reader never sees a half-built list.
fn mappings_mut() -> RwLockWriteGuard<'static, Vec<Mapping>> {
    MAPPINGS.write().unwrap_or_else(|e| e.into_inner())
}

/// Punch `start..end` out of `maps`, keeping overhanging parts — dropping a partial-overlap entry would make `contains` deny still-mapped memory (spurious `EFAULT`).
fn replace_range_in(
    maps: &mut Vec<Mapping>,
    start: u64,
    end: u64,
    replacement: Option<(u64, u64)>,
) {
    let old = std::mem::take(maps);
    let mut kept = Vec::with_capacity(old.len() + 2);
    for m in old {
        if m.end <= start || m.start >= end {
            kept.push(m);
            continue;
        }
        if m.start < start {
            kept.push(Mapping {
                start: m.start,
                end: start,
            });
        }
        if m.end > end {
            kept.push(Mapping {
                start: end,
                end: m.end,
            });
        }
    }
    if let Some((s, e)) = replacement {
        kept.push(Mapping { start: s, end: e });
    }
    // Sorted and disjoint, which is what lets `mapped_range_ok` walk a run of adjacent entries
    // instead of searching the whole list for each one.
    kept.sort_unstable_by_key(|m| m.start);
    *maps = kept;
}

fn replace_range(start: u64, end: u64, replacement: Option<(u64, u64)>) {
    replace_range_in(&mut mappings_mut(), start, end, replacement);
}

/// Whether any part of `start..end` is in `maps`. Sorted and disjoint, so the first
/// entry that can overlap is the first with `end > start`.
fn any_in(maps: &[Mapping], start: u64, end: u64) -> bool {
    // Entries before the first with `end > start` all end at or before `start`, so only
    // that one can overlap `start..end`.
    maps.get(maps.partition_point(|m| m.end <= start))
        .is_some_and(|m| m.start < end)
}

fn any_mapped(start: u64, end: u64) -> bool {
    any_in(&mappings(), start, end)
}

/// Record a mapping so `contains` can answer for it.
fn register_mapping(start: u64, len: u64) -> Result<(), String> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| format!("a mapping at {start:#x} of {len:#x} bytes wraps"))?;
    replace_range(start, end, Some((start, end)));
    Ok(())
}

/// JIT code ranges (`alloc_code` / runtime `PROT_EXEC`): macOS only lets a JIT page gain W/X while the thread's write-protect is off (`sys::mprotect_jit`). Same locking as `MAPPINGS`.
static CODE_MAPPINGS: RwLock<Vec<Mapping>> = RwLock::new(Vec::new());

fn code_mappings() -> RwLockReadGuard<'static, Vec<Mapping>> {
    CODE_MAPPINGS.read().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn register_code(start: u64, len: u64) -> Result<(), String> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| format!("code mapping at {start:#x} of {len:#x} bytes wraps"))?;
    let mut maps = CODE_MAPPINGS.write().unwrap_or_else(|e| e.into_inner());
    replace_range_in(&mut maps, start, end, Some((start, end)));
    Ok(())
}

/// Take `start..end` back out of the code registry, as `munmap` does.
pub(crate) fn unregister_code(start: u64, end: u64) {
    let mut maps = CODE_MAPPINGS.write().unwrap_or_else(|e| e.into_inner());
    replace_range_in(&mut maps, start, end, None);
}

pub(crate) fn any_code(start: u64, end: u64) -> bool {
    any_in(&code_mappings(), start, end)
}

/// `MAP_FIXED` at guest 4 KiB pages on a 16 KiB host: only fully covered host pages are remapped — a partial one may hold a neighbour the guest did not name.
fn map_fixed(addr: u64, len: u64, prot: u64, host_flags: i32, page: u64) -> Result<u64, String> {
    let end = addr
        .checked_add(len)
        .ok_or_else(|| format!("mmap({addr:#x}, {len:#x}) wraps"))?;
    let (first, last) = HostMem.backing_page_range(addr, len);
    let mut p = first;
    while p < last {
        let (covered, shared) = backing_page_cover(p, page, addr, end, any_mapped);
        // Remapping a shared page would take away the parts the request does not name.
        if covered.0 < covered.1 && !shared {
            sys::mmap_at(
                p,
                page as usize,
                host_prot(prot),
                host_flags | sys::MAP_FIXED,
            )
            .map_err(|e| format!("mmap({p:#x}, {page:#x}, prot {prot:#x}) failed: errno {e}"))?;
            register_mapping(covered.0, covered.1 - covered.0)?;
        }
        p += page;
    }
    Ok(addr)
}

/// [`mapped_range_ok`], against a registry borrow the caller already holds, so a pinned
/// access can validate without re-taking the lock.
fn mapped_range_ok_in(maps: &[Mapping], addr: u64, len: u64) -> bool {
    // Linux does not validate the pointer for a zero-length access, and musl's `__stdio_write`
    // passes a `{NULL, 0}` iovec on every flush.
    if len == 0 {
        return true;
    }
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    // A run of adjacent entries covers the range too: unmapping the middle of a mapping leaves a
    // head and a tail, and a later `mmap` can fill the hole. The list is sorted and disjoint, so
    // the run starts at the first entry with `end > addr`, not at the head of the list.
    let start_at = maps.partition_point(|m| m.end <= addr);
    let mut covered = addr;
    for m in &maps[start_at..] {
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

fn mapped_range_ok(addr: u64, len: u64) -> bool {
    mapped_range_ok_in(&mappings(), addr, len)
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

impl MemMap for HostMem {
    fn backing_page_size(&self) -> u64 {
        sys::host_page_size() as u64
    }

    fn alloc(&mut self, len: usize) -> Result<u64, String> {
        let base = sys::mmap_rw(len)?;
        register_mapping(base as u64, len as u64)?;
        Ok(base as u64)
    }

    fn alloc_code(&mut self, len: usize) -> Result<u64, String> {
        let base = sys::mmap_rw_jit(len)?;
        register_mapping(base as u64, len as u64)?;
        register_code(base as u64, len as u64)?;
        Ok(base as u64)
    }

    fn is_code(&self, addr: u64, len: u64) -> bool {
        addr.checked_add(len).is_some_and(|end| any_code(addr, end))
    }

    fn reserve(&mut self, addr: u64, _len: usize) -> Result<u64, String> {
        Err(format!(
            "cannot place an ET_EXEC image at {addr:#x}: the kernel chooses the base \
             address for a natively executed guest"
        ))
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
            return map_fixed(addr, len as u64, prot, host_flags, self.backing_page_size());
        }
        let base = sys::mmap_at(addr, len, host_prot(prot), host_flags).map_err(|e| {
            format!("mmap({addr:#x}, {len:#x}, prot {prot:#x}, flags {flags:#x}) failed: errno {e}")
        })?;
        register_mapping(base, len as u64)?;
        Ok(base)
    }

    fn map_guest_shared_file(
        &mut self,
        addr: u64,
        len: usize,
        prot: u64,
        flags: u64,
        fd: i32,
        off: u64,
    ) -> Result<u64, String> {
        let mut host_flags = sys::MAP_SHARED;
        if flags & MAP_NORESERVE != 0 {
            host_flags |= sys::MAP_NORESERVE;
        }
        if flags & MAP_FIXED != 0 || addr != 0 {
            host_flags |= sys::MAP_FIXED;
        }
        let base =
            sys::mmap_file_at(addr, len, host_prot(prot), host_flags, fd, off).map_err(|e| {
                format!("file mmap({addr:#x}, {len:#x}, fd {fd}, off {off:#x}) failed: errno {e}")
            })?;
        register_mapping(base, len as u64)?;
        Ok(base)
    }

    fn unmap_guest(&mut self, addr: u64, len: usize) -> Result<(), String> {
        // Checked: both come from the guest, and a wrap would panic rather than fail.
        let Some(req_end) = addr.checked_add(len as u64) else {
            return Err(format!("munmap({addr:#x}, {len:#x}) wraps"));
        };
        // Only fully covered backing pages are unmapped: a partial one may hold a neighbour (`map_fixed` creates those at 4 KiB); the guest's range is unregistered either way, so `contains` answers as Linux does.
        let (start, end) = self.backing_page_range(addr, len as u64);
        let page = self.backing_page_size();
        let mut p = start;
        while p < end {
            let (_, shared) = backing_page_cover(p, page, addr, req_end, any_mapped);
            if !shared {
                // `munmap` of a hole is a no-op on Linux, so a host failure is not an error.
                let _ = sys::munmap_range(p, page as usize);
            }
            p += page;
        }
        replace_range(addr, req_end, None);
        unregister_code(addr, req_end);
        Ok(())
    }

    fn protect_guest(&mut self, addr: u64, len: usize, prot: u64) -> Result<(), String> {
        // Checked: both come from the guest, and a wrap would panic rather than fail.
        let Some(req_end) = addr.checked_add(len as u64) else {
            return Err(format!("mprotect({addr:#x}, {len:#x}) wraps"));
        };
        // Darwin's `mprotect` is whole-host-page only: a partially covered page is left alone when it would strip all W/X from a shared mapping (granting may always widen).
        let (start, end) = self.backing_page_range(addr, len as u64);
        let page = self.backing_page_size();
        let deperms = prot & (PROT_WRITE | PROT_EXEC) == 0;
        let mut p = start;
        while p < end {
            let (_, shared) = backing_page_cover(p, page, addr, req_end, any_mapped);
            if shared && deperms {
                p += page;
                continue;
            }
            // This host accepts `mprotect(RWX)` on JIT memory but does not honour the X bit, so a
            // guest asking for write+exec on code would get an unexecutable page: drop the W.
            let prot = if any_code(p, p + page)
                && prot & (PROT_WRITE | PROT_EXEC) == (PROT_WRITE | PROT_EXEC)
            {
                prot & !PROT_WRITE
            } else {
                prot
            };
            // A JIT page only gains write or exec through the write-protect dance; a plain
            // `mprotect` would fail with `EPERM` for the dynamic loader's re-protections.
            let host_prot = host_prot(prot);
            let res = if any_code(p, p + page) && prot & (PROT_WRITE | PROT_EXEC) != 0 {
                sys::mprotect_jit(p as usize, page as usize, host_prot)
            } else {
                sys::mprotect_range(p, page as usize, host_prot).map_err(|e| format!("errno {e}"))
            };
            res.map_err(|e| format!("mprotect({addr:#x}, {len:#x}, {prot:#x}) failed: {e}"))?;
            p += page;
        }
        Ok(())
    }
}

impl MemAccess for HostMem {
    fn read_u32(&self, addr: u64) -> Result<u32, String> {
        self.bytes(addr, 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }

    fn read_u64(&self, addr: u64) -> Result<u64, String> {
        self.bytes(addr, 8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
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
        // SAFETY: `contains` proved the range is inside a mapping we made.
        Ok(unsafe { std::slice::from_raw_parts(addr as *const u8, len) })
    }

    fn bytes_mut(&mut self, addr: u64, len: usize) -> Result<&mut [u8], String> {
        // As `bytes`: an empty range needs no mapping and no pointer.
        if len == 0 {
            return Ok(&mut []);
        }
        // A safe method must not build a slice over memory we never mapped.
        if !self.contains(addr, len as u64) {
            return Err(format!("{addr:#x}..+{len:#x} is not guest memory"));
        }
        // SAFETY: as `bytes`, plus the loader is the only writer.
        Ok(unsafe { std::slice::from_raw_parts_mut(addr as *mut u8, len) })
    }

    fn contains(&self, addr: u64, len: u64) -> bool {
        mapped_range_ok(addr, len)
    }
}

impl HostMem {
    /// The pin for `addr..addr+len`: the registry's read guard, held for the pin's lifetime,
    /// so a guest `munmap`/`mmap` (which take the write guard) cannot take or reuse the pages
    /// mid-call. `None` when the range is not guest memory.
    fn pin_impl(
        &self,
        addr: u64,
        len: usize,
        maps: RwLockReadGuard<'static, Vec<Mapping>>,
    ) -> Option<Pinned> {
        // As `bytes`: a zero-length access needs no mapping and must not build a null slice.
        if len == 0 {
            return Some(Pinned::empty());
        }
        if !mapped_range_ok_in(&maps, addr, len as u64) {
            return None;
        }
        // SAFETY: the guard pins the mapping the range was found in, so the pages stay
        // mapped for as long as the pin lives.
        Some(unsafe { Pinned::new(addr as *mut u8, len, PinGuard::Registry(maps)) })
    }

    /// `pin_impl` from signal-handler context via `try_read`: a trap interrupting a write-guard holder must not self-deadlock; `None` = fall back to the trampoline.
    pub(crate) fn try_pin_mut(&self, addr: u64, len: usize) -> Option<Pinned> {
        let maps = MAPPINGS.try_read().ok()?;
        self.pin_impl(addr, len, maps)
    }
}

impl Mem for HostMem {
    fn host_mapped(&self) -> bool {
        true
    }

    fn pin(&self, addr: u64, len: usize) -> Option<Pinned> {
        self.pin_impl(addr, len, mappings())
    }

    fn pin_mut(&self, addr: u64, len: usize) -> Option<Pinned> {
        // The loader is the only writer while the guest is stopped in a syscall, so the same
        // pin serves a host `read` into the guest's buffer.
        self.pin(addr, len)
    }
}

// ---------------------------------------------------------------------------
// The interpreter's flat address space.
// ---------------------------------------------------------------------------

/// Guest memory that is a plain byte array: what an interpreted guest sees. There is no protection
/// to enforce, so `seal_exec` is a no-op.
#[cfg(feature = "rv64")]
impl MemMap for Memory {
    fn backing_page_size(&self) -> u64 {
        PAGE_SIZE
    }

    fn alloc(&mut self, len: usize) -> Result<u64, String> {
        Memory::alloc(self, len, PAGE_SIZE)
            .ok_or_else(|| format!("guest memory exhausted: no room for {len:#x} more bytes"))
    }

    fn alloc_code(&mut self, len: usize) -> Result<u64, String> {
        MemMap::alloc(self, len)
    }

    fn reserve(&mut self, addr: u64, len: usize) -> Result<u64, String> {
        Memory::reserve(self, addr, len).ok_or_else(|| {
            format!(
                "cannot place {len:#x} bytes at {addr:#x}: outside guest memory or already used"
            )
        })
    }

    fn seal_exec(&mut self, _addr: u64, _len: u64) -> Result<(), String> {
        Ok(())
    }

    fn map_guest(
        &mut self,
        _addr: u64,
        len: usize,
        _prot: u64,
        _flags: u64,
    ) -> Result<u64, String> {
        // The flat space is a bump allocator: a guest `mmap` is just an allocation.
        MemMap::alloc(self, len)
    }

    fn unmap_guest(&mut self, _addr: u64, _len: usize) -> Result<(), String> {
        // Nothing to give back: the bump pointer only moves forward.
        Ok(())
    }

    fn protect_guest(&mut self, _addr: u64, _len: usize, _prot: u64) -> Result<(), String> {
        // No protection to enforce: the interpreter only writes where the guest told it to.
        Ok(())
    }
}

#[cfg(feature = "rv64")]
impl MemAccess for Memory {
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
        // Nothing below MEMORY_BASE is guest memory, so a guest NULL dereference is an EFAULT.
        // Above it the whole array counts: there is no per-mapping registry, so the bounds check on
        // the access is what rejects a bad pointer.
        len == 0
            || (addr >= MEMORY_BASE
                && addr
                    .checked_add(len)
                    .is_some_and(|end| end <= self.size() as u64))
    }
}

#[cfg(feature = "rv64")]
impl Mem for Memory {}

#[cfg(test)]
mod tests {
    use super::*;

    /// The registry is process-global, so every case uses its own address range.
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

        // Two adjacent mappings are contiguous, so `contains` must walk the run.
        let seam = 0x2000_0000u64;
        register_mapping(seam, 0x1000).unwrap();
        register_mapping(seam + 0x1000, 0x1000).unwrap();
        assert!(mapped_range_ok(seam + 0x800, 0x1000), "spans the seam");
        assert!(!mapped_range_ok(seam + 0x800, 0x1801), "runs past the seam");
    }

    /// `munmap` and `MAP_FIXED` both punch a hole; the parts outside it stay mapped, or a pointer
    /// that was fine becomes a spurious `EFAULT`.
    #[test]
    fn a_hole_keeps_the_parts_of_a_mapping_that_stick_out() {
        let base = 0x4000_0000u64;
        register_mapping(base, 0x3000).unwrap();

        // Unmap the middle page: the head and the tail survive.
        replace_range(base + 0x1000, base + 0x2000, None);
        assert!(mapped_range_ok(base, 0x1000), "the head");
        assert!(!mapped_range_ok(base + 0x1000, 0x1000), "the hole");
        assert!(mapped_range_ok(base + 0x2000, 0x1000), "the tail");
        assert!(
            !mapped_range_ok(base, 0x3000),
            "the whole range is not one mapping"
        );

        // A MAP_FIXED mapping over the hole fills it back in.
        replace_range(
            base + 0x1000,
            base + 0x2000,
            Some((base + 0x1000, base + 0x2000)),
        );
        assert!(mapped_range_ok(base, 0x3000), "the range is whole again");

        // Unmapping everything leaves nothing behind.
        replace_range(base, base + 0x3000, None);
        assert!(!mapped_range_ok(base, 1), "the head is gone");
        assert!(!mapped_range_ok(base + 0x2000, 1), "the tail is gone");
    }

    /// The two granularities are split: the guest always sees 4 KiB, the backing is the host's
    /// own page (16 KiB on this Apple Silicon host), and each rounding uses its own.
    #[test]
    fn guest_pages_are_4k_and_backing_pages_are_the_hosts() {
        let host = HostMem;
        assert_eq!(host.guest_page_size(), 4096);
        assert_eq!(host.guest_page_size(), PAGE_SIZE);
        assert_eq!(host.backing_page_size(), sys::host_page_size() as u64);
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        assert_eq!(host.backing_page_size(), 16384, "this host's page size");

        // `page_range` rounds at the guest's 4 KiB...
        assert_eq!(host.page_range(0x1001, 1), (0x1000, 0x2000));
        assert_eq!(host.page_range(0x1000, 0x1000), (0x1000, 0x2000));
        // A zero-length range still names the page it starts in.
        assert_eq!(host.page_range(0x1000, 0), (0x1000, 0x1000));
        // ...while `backing_page_range` rounds at the host's own page.
        let page = host.backing_page_size();
        assert!(page.is_power_of_two(), "a page size must be a power of two");
        // A range inside one page rounds out to that whole page.
        assert_eq!(host.backing_page_range(page + 1, 1), (page, 2 * page));
        // An aligned range is left alone.
        assert_eq!(host.backing_page_range(page, page), (page, 2 * page));
        assert_eq!(host.backing_page_range(page, 0), (page, page));
        // A range that runs off the end saturates on the last page instead of wrapping to zero.
        let last = !(page - 1);
        assert_eq!(host.backing_page_range(u64::MAX - 1, 8), (last, last));
        let last_guest = !(PAGE_SIZE - 1);
        assert_eq!(host.page_range(u64::MAX - 1, 8), (last_guest, last_guest));
    }

    /// The flat address space has no host pages behind it, so both granularities are the
    /// guest's own 4 KiB and both roundings agree.
    #[cfg(feature = "rv64")]
    #[test]
    fn the_flat_address_space_rounds_in_guest_pages() {
        let flat = simrv64i::Memory::with_size(1 << 18);
        assert_eq!(flat.guest_page_size(), PAGE_SIZE);
        assert_eq!(flat.backing_page_size(), PAGE_SIZE);
        assert_eq!(flat.page_range(0x1001, 1), (0x1000, 0x2000));
        assert_eq!(flat.page_range(0x1000, 0x1000), (0x1000, 0x2000));
        assert_eq!(flat.backing_page_range(0x1001, 1), (0x1000, 0x2000));
    }

    /// The one partial-backing-page rule: the covered sub-range and whether the rest of the
    /// page belongs to another mapping (0x8000..0xC000 mapped here).
    #[test]
    fn backing_page_cover_names_the_covered_part_and_a_shared_rest() {
        let mapped = |a: u64, b: u64| a < 0xC000 && b > 0x8000;
        // Fully covered: the whole page is the request's, nothing is shared.
        assert_eq!(
            backing_page_cover(0x4000, 0x4000, 0x4000, 0x8000, mapped),
            ((0x4000, 0x8000), false)
        );
        // Partially covered, uncovered rest unmapped: not shared, the page may be remapped.
        assert_eq!(
            backing_page_cover(0x4000, 0x4000, 0x5000, 0x9000, mapped),
            ((0x5000, 0x8000), false)
        );
        // Partially covered, uncovered rest mapped: shared, the page must be left alone.
        assert_eq!(
            backing_page_cover(0x8000, 0x4000, 0x6000, 0xA000, mapped),
            ((0x8000, 0xA000), true)
        );
        // Not reached at all: an empty cover.
        assert_eq!(
            backing_page_cover(0x4000, 0x4000, 0x8000, 0xC000, mapped),
            ((0x8000, 0x8000), false)
        );
    }

    /// `copy_within` moves bytes inside the address space, memmove-style for overlapping
    /// ranges (the copy is larger than one chunk, so a chunked copy has to pick a direction),
    /// and refuses a range that is not guest memory before writing anything.
    #[cfg(feature = "rv64")]
    #[test]
    fn copy_within_moves_bytes_and_refuses_a_bad_range() {
        let mut mem = simrv64i::Memory::with_size(1 << 20);
        let base = MemMap::alloc(&mut mem, 0x4000).unwrap();
        // Longer than COPY_WITHIN_CHUNK, and with a non-repeating tail so a wrong
        // chunk lands somewhere detectable.
        let n = 0x2000;
        let pattern: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        mem.copy_to(base, &pattern).unwrap();
        // Disjoint ranges, across more than one chunk.
        mem.copy_within(base, base + 0x3000, n).unwrap();
        assert_eq!(mem.bytes(base + 0x3000, n).unwrap(), &pattern[..]);
        // Overlap with dst > src by less than a chunk: must copy backwards.
        mem.copy_within(base, base + 4, n).unwrap();
        assert_eq!(
            mem.bytes(base + 4, n).unwrap(),
            &pattern[..],
            "dst > src overlap"
        );
        // Overlap with dst < src.
        mem.copy_within(base + 0x3000, base + 0x3000 - 4, n)
            .unwrap();
        assert_eq!(
            mem.bytes(base + 0x3000 - 4, n).unwrap(),
            &pattern[..],
            "dst < src overlap"
        );
        // A range past the end of the address space fails, and fails before writing.
        let past_end = mem.size() as u64;
        let mut before = [0u8; 8];
        before.copy_from_slice(mem.bytes(base + 0x400, 8).unwrap());
        assert!(
            mem.copy_within(base + 0x400, past_end, 8).is_err(),
            "dst is out of range"
        );
        assert!(
            mem.copy_within(past_end, base + 0x400, 8).is_err(),
            "src is out of range"
        );
        assert_eq!(
            mem.bytes(base + 0x400, 8).unwrap(),
            &before,
            "a refused copy wrote"
        );
        // A long copy whose dst runs off the end halfway must not write the first half either.
        let dst_tail = past_end - COPY_WITHIN_CHUNK as u64;
        let mut before_tail = [0u8; 8];
        before_tail.copy_from_slice(mem.bytes(dst_tail, 8).unwrap());
        assert!(
            mem.copy_within(base, dst_tail, n).is_err(),
            "dst runs off the end halfway"
        );
        assert_eq!(
            mem.bytes(dst_tail, 8).unwrap(),
            &before_tail,
            "a half-valid dst was written"
        );
    }

    /// A zero-length access does not validate the pointer: musl's `__stdio_write` passes a `{NULL,
    /// 0}` iovec on every flush and would get `EFAULT`.
    #[test]
    fn a_zero_length_access_needs_no_mapping() {
        // Registered first: with an empty registry `mapped_range_ok` answers true for everything.
        // Its own range, because the registry is process-global and the tests run in parallel.
        register_mapping(0x8000_0000, 0x1000).unwrap();
        let mem = HostMem;
        assert!(mapped_range_ok(0, 0), "an empty range is inside anything");
        assert!(mem.contains(0, 0));
        assert!(mem.bytes(0, 0).is_ok_and(|s| s.is_empty()));
        // One byte at NULL is still a fault: the rule is about the length.
        assert!(!mem.contains(0, 1));
        assert!(mem.bytes(0, 1).is_err());
    }
}

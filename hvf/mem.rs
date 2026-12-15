//! The guest address space under HVF: host pages published at guest IPAs.
//!
//! `host == ipa` is not available (XNU refuses `mmap(MAP_FIXED)` at the addresses cold
//! wants), so every access translates through the region table. The host pages are
//! allocated once and only *published* to the VM, which is what lets a `fork` rebuild the
//! VM from the inherited pages without copying them.

use super::api::*;
use crate::elf::PAGE_SIZE;
use crate::mem::{Mem, MemAccess, MemMap, MAP_FIXED, PROT_EXEC, PROT_READ, PROT_WRITE};
use crate::runtime::LINUX_ENOMEM;
use crate::sys;

/// Where the first `alloc` lands. Above the loader's own mappings and well inside the
/// 48-bit guest physical range.
pub const IPA_BASE: u64 = 0x1_0000_0000;
/// How much of the guest address space the stage-1 identity map covers.
pub const IDENTITY_WINDOW: u64 = 16 << 30;

/// One published range: guest IPAs `ipa..ipa+len` are the host bytes at `host`.
struct Region {
    ipa: u64,
    host: *mut u8,
    len: u64,
    prot: u64,
    /// True when `host` is a host `mmap` of a file (MAP_SHARED), not `hv_vm_allocate`
    /// memory: freeing it is `munmap`, not `hv_vm_deallocate`.
    file_backed: bool,
}

/// Guest memory backed by `hv_vm_allocate` pages, published at guest IPAs.
pub struct HvfMem {
    regions: Vec<Region>,
    next_ipa: u64,
    /// Guest-granular (4 KiB, unrounded) record of what the guest has mapped, like the native
    /// backend's mapping registry. A MAP_FIXED request over a partially covered host page must
    /// consult this, not the host-page regions: a hole inside a host page counts as unmapped.
    maps: Vec<(u64, u64)>,
    /// Whether a VM exists, so a new region has to be mapped as it is created.
    live: bool,
}

impl Default for HvfMem {
    fn default() -> Self {
        Self::new()
    }
}

impl HvfMem {
    pub fn new() -> Self {
        Self {
            regions: Vec::new(),
            next_ipa: IPA_BASE,
            maps: Vec::new(),
            live: false,
        }
    }

    /// Record a guest-granular mapped range, merging neighbours.
    fn register_guest_range(&mut self, start: u64, end: u64) {
        self.unregister_guest_range(start, end);
        self.maps.push((start, end));
        self.maps.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.maps.len());
        for &(s, e) in &self.maps {
            if let Some(last) = merged.last_mut() {
                if s <= last.1 {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        self.maps = merged;
    }

    /// Remove a guest-granular range from the record.
    fn unregister_guest_range(&mut self, start: u64, end: u64) {
        let mut kept = Vec::with_capacity(self.maps.len() + 2);
        for &(s, e) in &self.maps {
            if e <= start || s >= end {
                kept.push((s, e));
                continue;
            }
            if s < start {
                kept.push((s, start));
            }
            if e > end {
                kept.push((end, e));
            }
        }
        self.maps = kept;
    }

    /// The host page size, which is also the granularity `hv_vm_map` accepts.
    fn page(&self) -> u64 {
        sys::host_page_size() as u64
    }

    /// Advance the bump pointer by `len` host pages and return the old `next_ipa`,
    /// refusing a wrap or a range past the stage-1 identity map.
    fn bump(&mut self, len: u64) -> Result<u64, String> {
        let ipa = self.next_ipa;
        let Some(end) = ipa.checked_add(len) else {
            return Err(format!("guest memory at {ipa:#x}+{len:#x} wraps"));
        };
        if end > IPA_BASE + IDENTITY_WINDOW {
            return Err(format!(
                "guest memory at {ipa:#x}..{end:#x} is past the stage-1 identity map"
            ));
        }
        self.next_ipa = end;
        Ok(ipa)
    }

    /// Allocate `len` host pages and record them at `ipa`. Does not publish.
    fn carve(&mut self, ipa: u64, len: u64, prot: u64) -> Result<(), String> {
        if !len.is_multiple_of(self.page()) {
            return Err(format!("a region must be whole host pages ({len:#x})"));
        }
        let Some(end) = ipa.checked_add(len) else {
            return Err(format!("region {ipa:#x}+{len:#x} wraps"));
        };
        if let Some(r) = self
            .regions
            .iter()
            .find(|r| r.ipa < end && r.ipa + r.len > ipa)
        {
            return Err(format!(
                "region {ipa:#x}..{end:#x} overlaps {:#x}..{:#x}",
                r.ipa,
                r.ipa + r.len
            ));
        }
        let host = vm_allocate(len as usize)
            .map_err(|e| format!("hv_vm_allocate({len:#x}) failed: {e}"))?;
        self.regions.push(Region {
            ipa,
            host,
            len,
            prot,
            file_backed: false,
        });
        self.regions.sort_unstable_by_key(|r| r.ipa);
        // A fixed-address carve (brk heap, loaded image) must not be handed out again
        // by the next anonymous `map_guest`.
        if end > self.next_ipa {
            self.next_ipa = end;
        }
        if self.live {
            self.publish(ipa, len, prot)?;
        }
        Ok(())
    }

    /// Record a file-backed host range at `ipa` and publish it. The range is a host
    /// `mmap(MAP_SHARED)` of the file, so guest writes reach the file — which is what
    /// `MAP_SHARED` means. `hv_vm_map` accepts such pages (probed), not just
    /// `hv_vm_allocate` memory.
    fn carve_file(&mut self, ipa: u64, host: *mut u8, len: u64, prot: u64) -> Result<(), String> {
        let Some(end) = ipa.checked_add(len) else {
            return Err(format!("file region {ipa:#x}+{len:#x} wraps"));
        };
        if let Some(r) = self
            .regions
            .iter()
            .find(|r| r.ipa < end && r.ipa + r.len > ipa)
        {
            return Err(format!(
                "region {ipa:#x}..{end:#x} overlaps {:#x}..{:#x}",
                r.ipa,
                r.ipa + r.len
            ));
        }
        self.regions.push(Region {
            ipa,
            host,
            len,
            prot,
            file_backed: true,
        });
        self.regions.sort_unstable_by_key(|r| r.ipa);
        if end > self.next_ipa {
            self.next_ipa = end;
        }
        if self.live {
            // SAFETY: `host` is this range's own host mmap.
            unsafe { vm_map(host, ipa, len as usize, memory_flags(prot)) }
                .map_err(|e| format!("hv_vm_map({ipa:#x}, {len:#x}) failed: {e}"))?;
        }
        Ok(())
    }

    /// The guest-granular mapping record (debug dumps).
    pub fn guest_maps(&self) -> &[(u64, u64)] {
        &self.maps
    }

    /// The host-page regions (debug dumps).
    pub fn region_list(&self) -> Vec<String> {
        self.regions
            .iter()
            .map(|r| format!("{:#x}..{:#x} prot={:#x}", r.ipa, r.ipa + r.len, r.prot))
            .collect()
    }

    /// Whether a VM exists (debug dumps).
    pub fn is_live(&self) -> bool {
        self.live
    }

    /// Whether the guest's mapping record covers any of `start..end`. An empty range is
    /// never covered, even at a point inside a larger recorded mapping.
    fn any_mapped(&self, start: u64, end: u64) -> bool {
        if start >= end {
            return false;
        }
        self.maps.iter().any(|&(s, e)| s < end && e > start)
    }

    /// Map one range into the VM.
    fn publish(&self, ipa: u64, len: u64, prot: u64) -> Result<(), String> {
        let region = self
            .regions
            .iter()
            .find(|r| r.ipa == ipa)
            .expect("publishing a region that was never carved");
        // SAFETY: `region.host` is the `hv_vm_allocate` allocation this region owns, and
        // the IPA was unmapped before the carve (or the VM was just created).
        unsafe { vm_map(region.host, ipa, len as usize, memory_flags(prot)) }
            .map_err(|e| format!("hv_vm_map({ipa:#x}, {len:#x}) failed: {e}"))
    }

    /// Publish every region. Called after `hv_vm_create`, including after a `fork` rebuild.
    pub fn publish_all(&mut self) -> Result<(), String> {
        self.live = true;
        for r in &self.regions {
            // SAFETY: each region owns its allocation; the VM was just created, so no
            // IPA is mapped yet.
            unsafe { vm_map(r.host, r.ipa, r.len as usize, memory_flags(r.prot)) }
                .map_err(|e| format!("hv_vm_map({:#x}, {:#x}) failed: {e}", r.ipa, r.len))?;
        }
        Ok(())
    }

    /// The VM is gone; the host pages are still ours.
    pub fn unpublish(&mut self) {
        self.live = false;
    }

    /// The region holding `addr..addr+len`, and the host offset into it.
    fn locate(&self, addr: u64, len: u64) -> Option<(*mut u8, u64)> {
        let end = addr.checked_add(len)?;
        self.regions
            .iter()
            .find(|r| addr >= r.ipa && end <= r.ipa + r.len)
            .map(|r| (r.host, addr - r.ipa))
    }

    /// Drop `start..end` from the table, keeping the parts of any region that stick out.
    fn punch(&mut self, start: u64, end: u64) {
        let mut kept = Vec::with_capacity(self.regions.len() + 2);
        for r in std::mem::take(&mut self.regions) {
            if r.ipa + r.len <= start || r.ipa >= end {
                kept.push(r);
                continue;
            }
            let drop_start = r.ipa.max(start);
            let drop_end = (r.ipa + r.len).min(end);
            if drop_start < drop_end {
                // SAFETY: the dropped span is inside this region's allocation and
                // host-page-aligned, so it can be freed on its own — `munmap` for a
                // file-backed region, `hv_vm_deallocate` for an allocated one.
                let host = unsafe { r.host.add((drop_start - r.ipa) as usize) };
                if r.file_backed {
                    let _ = sys::munmap_range(host as u64, (drop_end - drop_start) as usize);
                } else {
                    let _ = vm_deallocate(host, (drop_end - drop_start) as usize);
                }
            }
            if r.ipa < start {
                kept.push(Region {
                    ipa: r.ipa,
                    host: r.host,
                    len: start - r.ipa,
                    prot: r.prot,
                    file_backed: r.file_backed,
                });
            }
            if r.ipa + r.len > end {
                kept.push(Region {
                    ipa: end,
                    // SAFETY: the tail starts inside the allocation this region owns.
                    host: unsafe { r.host.add((end - r.ipa) as usize) },
                    len: r.ipa + r.len - end,
                    prot: r.prot,
                    file_backed: r.file_backed,
                });
            }
        }
        kept.sort_unstable_by_key(|r| r.ipa);
        self.regions = kept;
    }
}

/// The guest's `PROT_*` bits as stage-2 permissions.
fn memory_flags(prot: u64) -> hv_memory_flags_t {
    let mut out: hv_memory_flags_t = 0;
    if prot & PROT_READ != 0 {
        out |= HV_MEMORY_READ as hv_memory_flags_t;
    }
    if prot & PROT_WRITE != 0 {
        out |= HV_MEMORY_WRITE as hv_memory_flags_t;
    }
    if prot & PROT_EXEC != 0 {
        out |= HV_MEMORY_EXEC as hv_memory_flags_t;
    }
    out
}

impl MemAccess for HvfMem {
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
        if len == 0 {
            return Ok(&[]);
        }
        let (host, off) = self
            .locate(addr, len as u64)
            .ok_or_else(|| format!("{addr:#x}..+{len:#x} is not guest memory"))?;
        // SAFETY: `locate` proved the range is inside a region we allocated.
        Ok(unsafe { std::slice::from_raw_parts(host.add(off as usize), len) })
    }

    fn bytes_mut(&mut self, addr: u64, len: usize) -> Result<&mut [u8], String> {
        if len == 0 {
            return Ok(&mut []);
        }
        let (host, off) = self
            .locate(addr, len as u64)
            .ok_or_else(|| format!("{addr:#x}..+{len:#x} is not guest memory"))?;
        // SAFETY: as `bytes`, plus the loader is the only writer.
        Ok(unsafe { std::slice::from_raw_parts_mut(host.add(off as usize), len) })
    }

    fn contains(&self, addr: u64, len: u64) -> bool {
        len == 0 || self.locate(addr, len).is_some()
    }
}

impl MemMap for HvfMem {
    fn page_size(&self) -> u64 {
        self.page()
    }

    fn alloc(&mut self, len: usize) -> Result<u64, String> {
        let raw_len = len as u64;
        let len = round_up(raw_len, self.page());
        let ipa = self.bump(len)?;
        self.carve(ipa, len, PROT_READ | PROT_WRITE)?;
        // Recorded at guest granularity, like the native registry, and only once the
        // carve succeeded so a failed alloc leaves no phantom mapping behind.
        self.register_guest_range(ipa, ipa + raw_len);
        Ok(ipa)
    }

    fn alloc_code(&mut self, len: usize) -> Result<u64, String> {
        // No W^X dance: stage-2 permissions are cold's to set, so code is just memory —
        // but it still counts as cold-managed code memory for `is_code`, which is what
        // lets a guest re-map/mprotect a segment of it executable later.
        let ipa = self.alloc(len)?;
        crate::mem::register_code(ipa, len as u64)?;
        Ok(ipa)
    }

    fn is_code(&self, addr: u64, len: u64) -> bool {
        addr.checked_add(len)
            .is_some_and(|end| crate::mem::any_code(addr, end))
    }

    fn reserve(&mut self, addr: u64, len: usize) -> Result<u64, String> {
        let Some(end) = addr.checked_add(len as u64) else {
            return Err(format!("reserve({addr:#x}, {len:#x}) wraps"));
        };
        if !addr.is_multiple_of(self.page()) {
            return Err(format!("reserve({addr:#x}) is not page-aligned"));
        }
        let len = round_up(len as u64, self.page());
        self.carve(addr, len, PROT_READ | PROT_WRITE)?;
        self.register_guest_range(addr, end);
        Ok(addr)
    }

    fn seal_exec(&mut self, addr: u64, len: u64) -> Result<(), String> {
        self.protect_guest(addr, len as usize, PROT_READ | PROT_EXEC)
    }

    fn map_guest(&mut self, addr: u64, len: usize, prot: u64, flags: u64) -> Result<u64, String> {
        // The request end before rounding: a MAP_FIXED request that covers only part of a
        // host page must leave that page alone, like the native `map_fixed` does.
        // Checked: both come from the guest, and a wrap must be an error, not a panic.
        let Some(req_end) = addr.checked_add(len as u64) else {
            return Err(format!("mmap({addr:#x}, {len:#x}) wraps"));
        };
        let raw_len = len as u64;
        let len = round_up(len as u64, self.page());
        let ipa = if flags & MAP_FIXED != 0 {
            // Linux aligns MAP_FIXED at the guest's 4 KiB page, not the host's 16 KiB
            // one: the loop below remaps per host page and skips partial ones.
            if !addr.is_multiple_of(PAGE_SIZE) {
                return Err(format!("MAP_FIXED at {addr:#x} is not page-aligned"));
            }
            let (first, last) = self.page_range(addr, len);
            let page = self.page();
            let mut p = first;
            while p < last {
                let covered_end = (p + page).min(req_end);
                if covered_end > p.max(addr) {
                    // Like the native `map_fixed`: remapping a partially covered host page
                    // would take away the parts the request does not name, so skip it only
                    // when those parts belong to an existing mapping.
                    let whole = p >= addr && p + page <= req_end;
                    let shared = !whole
                        && (self.any_mapped(p, p.max(addr))
                            || self.any_mapped(covered_end, p + page));
                    if !shared {
                        if self.live {
                            vm_unmap(p, page as usize).map_err(|e| {
                                format!("hv_vm_unmap({p:#x}, {page:#x}) failed: {e}")
                            })?;
                        }
                        self.punch(p, p + page);
                        self.carve(p, page, prot)?;
                        self.register_guest_range(p.max(addr), covered_end);
                    }
                }
                p += page;
            }
            return Ok(addr);
        } else {
            self.bump(len)?
        };
        // `MAP_SHARED` and `MAP_PRIVATE` differ only for file-backed mappings, and cold
        // fills those in itself, so both are anonymous here.
        self.carve(ipa, len, prot)?;
        self.register_guest_range(ipa, ipa + raw_len);
        Ok(ipa)
    }

    fn unmap_guest(&mut self, addr: u64, len: usize) -> Result<(), String> {
        let Some(end) = addr.checked_add(len as u64) else {
            return Err(format!("munmap({addr:#x}, {len:#x}) wraps"));
        };
        self.unregister_guest_range(addr, end);
        crate::mem::unregister_code(addr, end);
        // Only host pages the request fully covers are taken back, as on the native
        // backend: a partially covered one may hold a neighbouring guest mapping, and
        // punching the whole host page would destroy it (and make `locate` deny it).
        let page = self.page();
        let (start, stop) = self.page_range(addr, len as u64);
        let mut p = start;
        while p < stop {
            let whole = p >= addr && p + page <= end;
            let shared = !whole
                && (self.any_mapped(p, addr.max(p))
                    || self.any_mapped(end.min(p + page), p + page));
            if !shared {
                if self.live {
                    // Like the native `munmap` of a hole: not an error, so the host
                    // failure is ignored; the region table is updated either way.
                    let _ = vm_unmap(p, page as usize);
                }
                self.punch(p, p + page);
            }
            p += page;
        }
        Ok(())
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
        // A real host MAP_SHARED of the file, published into the VM at the guest's IPA.
        // The host mmap picks the address; the guest's `addr` only matters when it is
        // MAP_FIXED, and then the IPA is the requested one.
        let raw_len = len as u64;
        let len = round_up(raw_len, self.page());
        let mut host_prot_bits = 0;
        if prot & PROT_READ != 0 {
            host_prot_bits |= sys::PROT_READ;
        }
        if prot & PROT_WRITE != 0 {
            host_prot_bits |= sys::PROT_WRITE;
        }
        if prot & PROT_EXEC != 0 {
            host_prot_bits |= sys::PROT_EXEC;
        }
        let host = sys::mmap_file_at(0, len as usize, host_prot_bits, sys::MAP_SHARED, fd, off)
            .map_err(|e| format!("file mmap({len:#x}, fd {fd}, off {off:#x}) failed: errno {e}"))?;
        let ipa = if flags & MAP_FIXED != 0 || addr != 0 {
            if !addr.is_multiple_of(self.page()) {
                let _ = sys::munmap_range(host, len as usize);
                return Err(format!(
                    "MAP_FIXED file mmap at {addr:#x} is not host-page-aligned"
                ));
            }
            if self.live {
                let _ = vm_unmap(addr, len as usize);
            }
            self.punch(addr, addr + len);
            addr
        } else {
            self.bump(len)?
        };
        // SAFETY: the host range is a whole number of host pages, mmap'd above.
        let host_ptr = host as *mut u8;
        if let Err(e) = self.carve_file(ipa, host_ptr, len, prot) {
            let _ = sys::munmap_range(host, len as usize);
            return Err(e);
        }
        self.register_guest_range(ipa, ipa + raw_len);
        Ok(ipa)
    }

    fn protect_guest(&mut self, addr: u64, len: usize, prot: u64) -> Result<(), String> {
        let Some(req_end) = addr.checked_add(len as u64) else {
            return Err(format!("mprotect({addr:#x}, {len:#x}) wraps"));
        };
        // Host page by host page, with the same rule as the native backend and `map_guest`:
        // a partially covered page is left alone when the uncovered part belongs to a mapping
        // and the request would strip all write/exec from the page (granting is always safe).
        let (start, end) = self.page_range(addr, len as u64);
        let page = self.page();
        let deperms = prot & (PROT_WRITE | PROT_EXEC) == 0;
        let mut p = start;
        while p < end {
            let whole = p >= addr && p + page <= req_end;
            if !whole
                && deperms
                && (self.any_mapped(p, addr.max(p))
                    || self.any_mapped(req_end.min(p + page), p + page))
            {
                p += page;
                continue;
            }
            if self.live {
                vm_protect(p, page as usize, memory_flags(prot))
                    .map_err(|e| format!("hv_vm_protect({p:#x}, {page:#x}) failed: {e}"))?;
            }
            // Split every overlapped region so only this page changes prot: an image is
            // one region spanning all its segments, and sealing the text segment must not
            // make the data segment read-only at stage 2.
            let mut kept = Vec::with_capacity(self.regions.len() + 2);
            for r in std::mem::take(&mut self.regions) {
                if r.ipa + r.len <= p || r.ipa >= p + page {
                    kept.push(r);
                    continue;
                }
                let mid_start = r.ipa.max(p);
                let mid_end = (r.ipa + r.len).min(p + page);
                if r.ipa < mid_start {
                    kept.push(Region {
                        ipa: r.ipa,
                        host: r.host,
                        len: mid_start - r.ipa,
                        prot: r.prot,
                        file_backed: r.file_backed,
                    });
                }
                kept.push(Region {
                    ipa: mid_start,
                    // SAFETY: `mid_start` is inside the allocation this region owns.
                    host: unsafe { r.host.add((mid_start - r.ipa) as usize) },
                    len: mid_end - mid_start,
                    prot,
                    file_backed: r.file_backed,
                });
                if r.ipa + r.len > mid_end {
                    kept.push(Region {
                        ipa: mid_end,
                        // SAFETY: as above.
                        host: unsafe { r.host.add((mid_end - r.ipa) as usize) },
                        len: r.ipa + r.len - mid_end,
                        prot: r.prot,
                        file_backed: r.file_backed,
                    });
                }
            }
            kept.sort_unstable_by_key(|r| r.ipa);
            self.regions = kept;
            p += page;
        }
        Ok(())
    }
}

/// The host page pointers are owned allocations; sharing the table across the guest's
/// host threads is safe because every access goes through the global `HVF_MEM` mutex.
unsafe impl Send for HvfMem {}

/// A locked borrow of the global guest memory, so the `Engine::mem` seam (which returns
/// `&mut dyn Mem`) can hand out guest memory while it lives behind a mutex.
pub struct HvfMemGuard<'a>(pub std::sync::MutexGuard<'a, Option<HvfMem>>);

impl std::ops::Deref for HvfMemGuard<'_> {
    type Target = HvfMem;
    fn deref(&self) -> &HvfMem {
        self.0
            .as_ref()
            .expect("HVF_MEM is installed while the backend runs")
    }
}

impl std::ops::DerefMut for HvfMemGuard<'_> {
    fn deref_mut(&mut self) -> &mut HvfMem {
        self.0
            .as_mut()
            .expect("HVF_MEM is installed while the backend runs")
    }
}

impl MemAccess for HvfMemGuard<'_> {
    fn read_u32(&self, addr: u64) -> Result<u32, String> {
        (**self).read_u32(addr)
    }
    fn read_u64(&self, addr: u64) -> Result<u64, String> {
        (**self).read_u64(addr)
    }
    fn write_u64(&mut self, addr: u64, v: u64) -> Result<(), String> {
        (**self).write_u64(addr, v)
    }
    fn write_u32(&mut self, addr: u64, v: u32) -> Result<(), String> {
        (**self).write_u32(addr, v)
    }
    fn write_u16(&mut self, addr: u64, v: u16) -> Result<(), String> {
        (**self).write_u16(addr, v)
    }
    fn write_u8(&mut self, addr: u64, v: u8) -> Result<(), String> {
        (**self).write_u8(addr, v)
    }
    fn copy_to(&mut self, addr: u64, src: &[u8]) -> Result<(), String> {
        (**self).copy_to(addr, src)
    }
    fn bytes(&self, addr: u64, len: usize) -> Result<&[u8], String> {
        (**self).bytes(addr, len)
    }
    fn bytes_mut(&mut self, addr: u64, len: usize) -> Result<&mut [u8], String> {
        (**self).bytes_mut(addr, len)
    }
    fn contains(&self, addr: u64, len: u64) -> bool {
        (**self).contains(addr, len)
    }
}

impl MemMap for HvfMemGuard<'_> {
    fn page_size(&self) -> u64 {
        (**self).page_size()
    }
    fn alloc(&mut self, len: usize) -> Result<u64, String> {
        (**self).alloc(len)
    }
    fn alloc_code(&mut self, len: usize) -> Result<u64, String> {
        (**self).alloc_code(len)
    }
    fn reserve(&mut self, addr: u64, len: usize) -> Result<u64, String> {
        (**self).reserve(addr, len)
    }
    fn seal_exec(&mut self, addr: u64, len: u64) -> Result<(), String> {
        (**self).seal_exec(addr, len)
    }
    fn is_code(&self, addr: u64, len: u64) -> bool {
        (**self).is_code(addr, len)
    }
    fn map_guest(&mut self, addr: u64, len: usize, prot: u64, flags: u64) -> Result<u64, String> {
        (**self).map_guest(addr, len, prot, flags)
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
        (**self).map_guest_shared_file(addr, len, prot, flags, fd, off)
    }
    fn unmap_guest(&mut self, addr: u64, len: usize) -> Result<(), String> {
        (**self).unmap_guest(addr, len)
    }
    fn protect_guest(&mut self, addr: u64, len: usize, prot: u64) -> Result<(), String> {
        (**self).protect_guest(addr, len, prot)
    }
}

impl Mem for HvfMemGuard<'_> {
    fn madvise(&self, addr: u64, len: usize, advice: i32) -> Result<(), i32> {
        (**self).madvise(addr, len, advice)
    }
}

impl Mem for HvfMem {
    fn madvise(&self, addr: u64, len: usize, advice: i32) -> Result<(), i32> {
        // The IPA is not a host address: translate through the region table and advise
        // the host pages the guest mapping is made of.
        let (host, off) = self.locate(addr, len as u64).ok_or(LINUX_ENOMEM as i32)?;
        sys::madvise_range(host as u64 + off, len, advice)
    }
}

fn round_up(v: u64, page: u64) -> u64 {
    crate::elf::checked_align_up(v, page).unwrap_or(!(page - 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_range_record_merges_and_splits() {
        let mut m = HvfMem::new();
        m.register_guest_range(0x1000, 0x2000);
        m.register_guest_range(0x2000, 0x3000);
        m.register_guest_range(0x5000, 0x6000);
        assert_eq!(m.maps, vec![(0x1000, 0x3000), (0x5000, 0x6000)]);
        m.unregister_guest_range(0x1800, 0x5800);
        assert_eq!(m.maps, vec![(0x1000, 0x1800), (0x5800, 0x6000)]);
    }

    #[test]
    fn any_mapped_treats_an_empty_range_as_unmapped() {
        let mut m = HvfMem::new();
        m.register_guest_range(0x1000, 0x5000);
        // A point strictly inside a recorded mapping must not count for an empty range:
        // the MAP_FIXED partial-page check relies on this.
        assert!(!m.any_mapped(0x2000, 0x2000));
        assert!(m.any_mapped(0x2000, 0x3000));
        assert!(m.any_mapped(0x4000, 0x6000));
        assert!(!m.any_mapped(0x5000, 0x6000));
    }

    #[test]
    fn round_up_saturates() {
        assert_eq!(round_up(0, 0x4000), 0);
        assert_eq!(round_up(1, 0x4000), 0x4000);
        assert_eq!(round_up(0x4000, 0x4000), 0x4000);
        // Saturating: no panic, and the result stays page-aligned.
        assert_eq!(round_up(u64::MAX - 1, 0x4000) % 0x4000, 0);
    }
}

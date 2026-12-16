//! The guest address space under HVF: host pages published at guest IPAs.
//!
//! `host == ipa` is not available (XNU refuses `mmap(MAP_FIXED)` at the addresses cold
//! wants), so every access translates through the region table. The host pages are
//! allocated once and only *published* to the VM, which is what lets a `fork` rebuild the
//! VM from the inherited pages without copying them.

use super::api::*;
use crate::elf::PAGE_SIZE;
use crate::mem::{Mem, MemAccess, MemMap, Pinned, MAP_FIXED, PROT_EXEC, PROT_READ, PROT_WRITE};
use crate::runtime::LINUX_ENOMEM;
use crate::sys;
use std::sync::RwLock;

/// Where the first `alloc` lands. Above the loader's own mappings and well inside the
/// 48-bit guest physical range.
pub const IPA_BASE: u64 = 0x1_0000_0000;
/// How much of the guest address space the stage-1 identity map covers.
pub const IDENTITY_WINDOW: u64 = 16 << 30;

/// The pin lock for zero-copy host IO: a pinned guest range (see [`Mem::pin`]) holds the read
/// guard, and every guest `mmap`/`munmap`/file-map that can free or reuse host pages takes the
/// write guard first, so the pages stay alive for the pin's lifetime. Process-global because
/// the VM (and so the region table) is. Lock order: `HVF_MEM` -> `HVF_PIN`, never the reverse —
/// pins are resolved under `HVF_MEM` and the host IO runs after it is dropped.
pub(crate) static HVF_PIN: RwLock<()> = RwLock::new(());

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
        // Linux hands out zeroed pages for anonymous mappings and `.bss` tails, and the
        // native backend gets that from the kernel's `mmap` for free — but
        // `hv_vm_allocate` does not guarantee zeroed memory (its pages can be recycled
        // host memory holding e.g. a freed phdr table), so zero explicitly. A guest
        // reading an unzeroed `.bss` word gets a wild pointer, not a crash it can survive.
        // SAFETY: `host` is the `len`-byte allocation `vm_allocate` just returned.
        unsafe { std::slice::from_raw_parts_mut(host, len as usize) }.fill(0);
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

    /// The region holding `addr..addr+len`, and the host offset into it. Regions split
    /// from one allocation (a `MAP_FIXED` re-map or an `mprotect` over part of a mapping)
    /// stay contiguous in both IPA and host space, so they merge into one host slice; a
    /// punched hole or a freshly carved page ends the span, and a range reaching past it
    /// is not guest memory.
    fn locate(&self, addr: u64, len: u64) -> Option<(*mut u8, u64)> {
        let end = addr.checked_add(len)?;
        let mut i = self
            .regions
            .iter()
            .position(|r| addr >= r.ipa && addr < r.ipa + r.len)?;
        let first = &self.regions[i];
        let (first_host, first_ipa) = (first.host, first.ipa);
        let mut ipa_end = first_ipa + first.len;
        let mut host_end = (first_host as usize).wrapping_add(first.len as usize);
        while ipa_end < end {
            let next = self.regions.get(i + 1)?;
            if next.ipa != ipa_end || (next.host as usize) != host_end {
                return None;
            }
            ipa_end = next.ipa + next.len;
            host_end = (next.host as usize).wrapping_add(next.len as usize);
            i += 1;
        }
        Some((first_host, addr - first_ipa))
    }

    /// The region fully containing host page `p..p+len`, if any. Regions are always
    /// host-page aligned, so a page is either wholly inside one region or wholly outside.
    fn region_at(&self, p: u64, len: u64) -> Option<usize> {
        self.regions
            .iter()
            .position(|r| p >= r.ipa && p + len <= r.ipa + r.len)
    }

    /// Split any region crossing `boundary` into two, keeping both halves' host pointers
    /// inside the same allocation, so `locate` can still span them.
    fn split_region_at(&mut self, boundary: u64) {
        let mut out = Vec::with_capacity(self.regions.len() + 1);
        for r in std::mem::take(&mut self.regions) {
            if r.ipa < boundary && boundary < r.ipa + r.len {
                out.push(Region {
                    ipa: r.ipa,
                    host: r.host,
                    len: boundary - r.ipa,
                    prot: r.prot,
                    file_backed: r.file_backed,
                });
                out.push(Region {
                    ipa: boundary,
                    // SAFETY: `boundary` is inside the allocation this region owns.
                    host: unsafe { r.host.add((boundary - r.ipa) as usize) },
                    len: r.ipa + r.len - boundary,
                    prot: r.prot,
                    file_backed: r.file_backed,
                });
            } else {
                out.push(r);
            }
        }
        out.sort_unstable_by_key(|r| r.ipa);
        self.regions = out;
    }

    /// Give host page `p..p+len` a new prot in the table, splitting the region it lies in
    /// at the page boundaries. The host pages stay mapped and keep their contents.
    fn set_page_prot(&mut self, p: u64, len: u64, prot: u64) {
        self.split_region_at(p);
        self.split_region_at(p + len);
        if let Some(r) = self.regions.iter_mut().find(|r| r.ipa == p && r.len == len) {
            r.prot = prot;
        }
    }

    /// Zero host page `p` of the region at `p`: a re-mapped page must not leak the previous
    /// mapping's contents, since Linux hands out zeroed pages.
    fn zero_page(&mut self, p: u64) {
        let Some((host, len)) = self
            .regions
            .iter()
            .find(|r| r.ipa == p)
            .map(|r| (r.host, r.len))
        else {
            return;
        };
        // SAFETY: the region owns its allocation and `p` is its start.
        unsafe { std::slice::from_raw_parts_mut(host, len as usize) }.fill(0);
    }

    /// Pin `addr..addr+len` as a host slice: the pin's read guard on [`HVF_PIN`] plus the host
    /// pointer `locate` found. The caller must hold `HVF_MEM` (every call site goes through
    /// `Engine::with_mem`), which is what makes reading the region table here safe; the host IO
    /// then runs after that lock is dropped, with only the pin held. `None` when the range is
    /// not guest memory.
    fn pin_impl(&self, addr: u64, len: usize) -> Option<Pinned> {
        // As `bytes`: a zero-length access needs no region and must not build a null slice.
        if len == 0 {
            return Some(Pinned::empty());
        }
        let guard = HVF_PIN.read().unwrap_or_else(|e| e.into_inner());
        let (host, off) = self.locate(addr, len as u64)?;
        // SAFETY: the pin's read guard stops any `munmap`/re-map (which take the write guard)
        // from freeing or reusing these host pages for as long as the pin lives, and `locate`
        // proved the range is inside a region we allocated.
        Some(unsafe {
            Pinned::new(
                host.add(off as usize),
                len,
                crate::mem::PinGuard::Global(guard),
            )
        })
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
        // May punch (and so free) host pages: exclude pinned zero-copy IO for the duration.
        let _pin = HVF_PIN.write().unwrap_or_else(|e| e.into_inner());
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
                    if shared {
                        // The page stays as the old mapping's, but the part this request
                        // covers belongs to the NEW mapping now: an anonymous mapping's
                        // pages are zeroed (Linux semantics), so the covered sub-range must
                        // not keep the old content — e.g. musl's anonymous `MAP_FIXED` over
                        // a `.bss` tail page that a file re-map filled with file bytes past
                        // `p_filesz`. File-backed requests refill the range themselves.
                        if flags & crate::mem::MAP_ANONYMOUS != 0 {
                            if let Some(ri) = self.region_at(p, page) {
                                let r = &self.regions[ri];
                                // Offsets are into the region's allocation, not the page.
                                let start = p.max(addr) - r.ipa;
                                let end = covered_end - r.ipa;
                                // SAFETY: the region owns the allocation and the range
                                // is inside the page it covers.
                                unsafe {
                                    std::slice::from_raw_parts_mut(
                                        r.host.add(start as usize),
                                        (end - start) as usize,
                                    )
                                }
                                .fill(0);
                            }
                        }
                    } else {
                        if self.region_at(p, page).is_some() {
                            // The page is already published in a region: keep its host
                            // pages and only change the protection. Punching and
                            // re-carving would fragment the region into one-page
                            // allocations, and a bulk access spanning the fragments
                            // (the file fill or code patch right after this re-map)
                            // would no longer find one region for the whole range.
                            if self.live {
                                vm_protect(p, page as usize, memory_flags(prot)).map_err(|e| {
                                    format!("hv_vm_protect({p:#x}, {page:#x}) failed: {e}")
                                })?;
                            }
                            self.set_page_prot(p, page, prot);
                            self.zero_page(p);
                        } else {
                            if self.live {
                                vm_unmap(p, page as usize).map_err(|e| {
                                    format!("hv_vm_unmap({p:#x}, {page:#x}) failed: {e}")
                                })?;
                            }
                            self.punch(p, p + page);
                            self.carve(p, page, prot)?;
                        }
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
        // Punches (and so frees) host pages: exclude pinned zero-copy IO for the duration.
        let _pin = HVF_PIN.write().unwrap_or_else(|e| e.into_inner());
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
        // MAP_FIXED punches (and so frees) host pages: exclude pinned zero-copy IO.
        let _pin = HVF_PIN.write().unwrap_or_else(|e| e.into_inner());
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
            // Split the overlapped region so only this page changes prot: an image is one
            // region spanning all its segments, and sealing the text segment must not make
            // the data segment read-only at stage 2.
            self.set_page_prot(p, page, prot);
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
    fn host_mapped(&self) -> bool {
        true
    }
    fn pin(&self, addr: u64, len: usize) -> Option<Pinned> {
        (**self).pin_impl(addr, len)
    }
    fn pin_mut(&self, addr: u64, len: usize) -> Option<Pinned> {
        (**self).pin_impl(addr, len)
    }
}

impl Mem for HvfMem {
    fn madvise(&self, addr: u64, len: usize, advice: i32) -> Result<(), i32> {
        // The IPA is not a host address: translate through the region table and advise
        // the host pages the guest mapping is made of.
        let (host, off) = self.locate(addr, len as u64).ok_or(LINUX_ENOMEM as i32)?;
        sys::madvise_range(host as u64 + off, len, advice)
    }
    // HVF guest memory *is* host memory (the region table publishes host pages at the IPAs),
    // so host IO can target it directly, pinned by `pin_impl`.
    fn host_mapped(&self) -> bool {
        true
    }
    fn pin(&self, addr: u64, len: usize) -> Option<Pinned> {
        self.pin_impl(addr, len)
    }
    fn pin_mut(&self, addr: u64, len: usize) -> Option<Pinned> {
        self.pin_impl(addr, len)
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

    /// One region over a leaked buffer, as `carve` would make it.
    fn region_with_buffer(ipa: u64, len: u64) -> (*mut u8, HvfMem) {
        let buf = vec![0xAAu8; len as usize].into_boxed_slice();
        let host = Box::into_raw(buf) as *mut u8;
        let mut m = HvfMem::new();
        m.regions.push(Region {
            ipa,
            host,
            len,
            prot: PROT_READ | PROT_WRITE,
            file_backed: false,
        });
        (host, m)
    }

    #[test]
    fn locate_spans_host_contiguous_region_splits() {
        let (host, mut m) = region_with_buffer(0x100000, 0x10000);
        m.split_region_at(0x104000);
        m.split_region_at(0x108000);
        // The three pieces share one allocation, so a range spanning them is one
        // host slice — this is what a bulk fill/patch over a re-mapped segment needs.
        assert_eq!(m.locate(0x103000, 0x5000), Some((host, 0x3000)));
        // A hole (a punched gap) ends the span.
        m.punch(0x104000, 0x108000);
        assert_eq!(m.locate(0x103000, 0x5000), None);
        assert_eq!(m.locate(0x103000, 0x1000), Some((host, 0x3000)));
    }

    #[test]
    fn map_fixed_reuses_region_pages_and_zeroes_them() {
        let (host, mut m) = region_with_buffer(0x100000, 0x10000);
        m.register_guest_range(0x100000, 0x110000);
        // A 4 KiB-aligned interior re-map, like musl's data-segment re-map: the
        // pages it fully covers must keep the region's host pages (only the prot
        // changes and the pages are zeroed), not become one-page allocations.
        let page = m.page();
        let addr = 0x100000 + page / 4; // 4 KiB-aligned, interior to a host page
        let len = (page * 2) as usize;
        let got = m
            .map_guest(addr, len, PROT_READ | PROT_WRITE, MAP_FIXED)
            .expect("map_guest");
        assert_eq!(got, addr);
        // The region table still spans the whole original allocation in big,
        // host-contiguous pieces, so a bulk access across the re-mapped span works.
        assert!(m.locate(addr, len as u64).is_some());
        // The fully covered host page was zeroed, not left with the old contents;
        // the partial first/last host pages keep them, like the native backend.
        // SAFETY: the buffer is the region's own allocation and outlives the test.
        let buf = unsafe { std::slice::from_raw_parts(host, 0x10000) };
        assert!(buf[0x4000..0x8000].iter().all(|&b| b == 0));
        assert!(buf[..0x4000].iter().all(|&b| b == 0xAA));
        assert!(buf[0x8000..].iter().all(|&b| b == 0xAA));
    }

    #[test]
    fn map_fixed_anonymous_over_shared_page_zeroes_only_the_covered_part() {
        let (host, mut m) = region_with_buffer(0x100000, 0x10000);
        m.register_guest_range(0x100000, 0x110000);
        // musl's `.bss` tail: an anonymous MAP_FIXED over the last 4 KiB of a host
        // page that still belongs to the file mapping. The covered sub-range must
        // become zeros (Linux hands out zeroed anonymous pages); the rest of the
        // shared host page keeps the old mapping's contents and protection.
        let addr = 0x100000 + 0x4000;
        m.map_guest(
            addr,
            0x1000,
            PROT_READ | PROT_WRITE,
            MAP_FIXED | crate::mem::MAP_ANONYMOUS,
        )
        .expect("map_guest");
        // SAFETY: the buffer is the region's own allocation and outlives the test.
        let buf = unsafe { std::slice::from_raw_parts(host, 0x10000) };
        assert!(buf[0x4000..0x5000].iter().all(|&b| b == 0));
        assert!(buf[..0x4000].iter().all(|&b| b == 0xAA));
        assert!(buf[0x5000..].iter().all(|&b| b == 0xAA));
    }
}

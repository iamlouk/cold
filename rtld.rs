//!
//! glibc's internal layout, in one place.
//!
//! cold plays ld.so: it never runs `_dl_start` or `dl_main`, so everything those
//! would have written into ld.so's own data is cold's job — hardcoded offsets into
//! `_rtld_global`, `_rtld_global_ro`, `struct link_map`, the DTV slotinfo table and
//! the `dlfcn_hook` table. All glibc 2.36 aarch64, read off the code that reads them.
//!
//! They live here because they are the part of the loader with an expiry date: a
//! glibc bump moves them, and finding them should be one file's work.

use crate::arch::Arch;
use crate::elf::*;
use crate::load::{tls_region_end, Image, Scope};
use crate::mem::Mem;
use crate::runtime;
use crate::sys;

/// `struct dlfcn_hook`: the table libc's `dlopen`/`dlsym`/`dlclose`/`dlerror`
/// call through. ld.so's `_dl_start` fills the field in, and cold replaces that
/// startup, so it fills it in itself.
///
/// The offsets are libc's, read off the code that indexes the table: `dlopen`
/// `[hook]`, `dlclose` `[hook+8]`, `dlsym` `[hook+0x10]`, `dlvsym` `[hook+0x18]`,
/// `dlerror` `[hook+0x20]`, `dladdr` `[hook+0x28]`, `dladdr1` `[hook+0x30]`,
/// `dlinfo` `[hook+0x38]`, `dlmopen` `[hook+0x40]`.
pub(crate) mod dlfcn {
    /// `_rtld_global_ro._dlfcn_hook`, glibc 2.36 aarch64.
    pub const HOOK_IN_RTLD_GLOBAL_RO: u64 = 0x288;
    /// One pointer per entry.
    pub const ENTRIES: usize = 9;
}

/// `sizeof(struct rtld_global_ro)` on glibc 2.36 aarch64. The last field cold writes is
/// [`dlfcn::HOOK_IN_RTLD_GLOBAL_RO`], so this bounds every offset in the file.
pub(crate) const RTLD_GLOBAL_RO_SIZE: u64 = 0x2a0;

// Every field cold writes has to be inside the span `rtld_global_ro` validates.
const _: () = assert!(tls_glibc::RTLD_GLOBAL_RO_TLS_STATIC_ALIGN + 8 <= RTLD_GLOBAL_RO_SIZE);
const _: () = assert!(dlfcn::HOOK_IN_RTLD_GLOBAL_RO + 8 <= RTLD_GLOBAL_RO_SIZE);

/// The `struct link_map` fields the loader has to fill in.
///
/// glibc's `__libc_start_main` reaches the main image through
/// `_rtld_global._dl_ns[0]._ns_loaded`, which ld.so's `_dl_start` builds; cold
/// builds one itself. Only the fields glibc's startup path touches are filled in.
/// glibc 2.36 aarch64: `l_info[DT_INIT]` is at `+0xa0`, and `DT_INIT` is 12, so
/// `l_info` starts at `0x40`.
pub(crate) mod linkmap {
    pub const L_ADDR: u64 = 0x00;
    pub const L_NAME: u64 = 0x08;
    pub const L_LD: u64 = 0x10;
    /// `l_next` / `l_prev`: the namespace's doubly-linked list of maps.
    pub const L_NEXT: u64 = 0x18;
    pub const L_PREV: u64 = 0x20;
    pub const L_REAL: u64 = 0x28;
    pub const L_NS: u64 = 0x30;
    /// `l_info[]`: one `ElfW(Dyn) *` per `DT_*` tag, indexed by tag. The count is
    /// `DT_NUM + DT_THISPROCNUM + DT_VERSIONTAGNUM + DT_EXTRANUM + DT_VALNUM +
    /// DT_ADDRNUM` = 35 + 0 + 16 + 3 + 12 + 11.
    ///
    /// TODO: glibc remaps the high tags through `DT_VERSIONTAGIDX` and friends, so
    /// `DT_VERSYM` lands at 77-16, not at its raw value. cold only fills the low
    /// tags, which is enough for `__libc_start_main`.
    pub const L_INFO: u64 = 0x40;
    pub const L_INFO_COUNT: i64 = 77;
    pub const L_PHDR: u64 = 0x2a8;
    pub const L_ENTRY: u64 = 0x2b0;
    pub const L_PHNUM: u64 = 0x2b8;
    /// `l_tls_initimage` .. `l_tls_modid`: what `_dl_allocate_tls_init` copies
    /// from, and where. `l_tls_offset` is TP-relative, the same number cold calls
    /// `tp_offset` — but glibc reads 0 there as `NO_TLS_OFFSET`, so only rv64,
    /// which has no TCB, can place a block at `TP + 0`.
    pub const L_TLS_INITIMAGE: u64 = 0x478;
    pub const L_TLS_INITIMAGE_SIZE: u64 = 0x480;
    pub const L_TLS_BLOCKSIZE: u64 = 0x488;
    pub const L_TLS_ALIGN: u64 = 0x490;
    pub const L_TLS_FIRSTBYTE_OFFSET: u64 = 0x498;
    pub const L_TLS_OFFSET: u64 = 0x4a0;
    pub const L_TLS_MODID: u64 = 0x4a8;
    /// The name string, placed after the struct; the real one ends at 0x4b0.
    pub const NAME: u64 = 0x500;
    pub const SIZE: usize = 0x600;
    /// How many bytes the name field holds, NUL included.
    pub const NAME_MAX: usize = SIZE - NAME as usize;
}

/// `struct dtv_slotinfo_list` / `struct dtv_slotinfo`: the modid table
/// `_dl_allocate_tls_init` walks to find each module's TLS block. `slotinfo[0]` is
/// modid 0, which no module owns, and must stay NULL.
pub(crate) mod dtv_slotinfo {
    pub const LEN: u64 = 0x00;
    pub const NEXT: u64 = 0x08;
    pub const SLOTINFO: u64 = 0x10;
    pub const ENTRY_SIZE: u64 = 0x10;
    pub const GEN: u64 = 0x00;
    pub const MAP: u64 = 0x08;
}

/// `_rtld_global`'s first namespace, `_dl_ns[0]` — the only one cold fills in.
pub(crate) mod global {
    /// `_dl_ns[0]._ns_loaded`: the main image's `struct link_map`.
    pub const NS0_LOADED: u64 = 0x00;
    /// `_dl_ns[0]._ns_nloaded`: how many objects that namespace holds.
    pub const NS0_NLOADED: u64 = 0x08;
    /// `_dl_stack_used`, `_dl_stack_user`, `_dl_stack_cache`: the three `list_t`s
    /// `pthread_create` walks to find a reusable stack. Each is circular and empty
    /// when it points at itself; left zeroed, `pthread_create` follows a NULL
    /// `next` and faults.
    pub const STACK_LISTS: [u64; 3] = [0x1160, 0x1170, 0x1180];
    /// `GL(dl_tls_max_dtv_idx)`: the highest modid in use; `allocate_dtv` sizes the
    /// dtv from it.
    pub const TLS_MAX_DTV_IDX: u64 = 0x1120;
    /// `GL(dl_tls_dtv_slotinfo_list)`: the head of the modid table; NULL faults.
    pub const TLS_DTV_SLOTINFO_LIST: u64 = 0x1128;
    /// `GL(dl_tls_generation)`: bumped whenever a module with TLS is added.
    pub const TLS_GENERATION: u64 = 0x1150;
}

/// The `_rtld_global_ro` fields cold fills: the page size and static-TLS geometry
/// `__libc_early_init` and `allocate_stack` read, plus `dl_auxv` and `dl_minsigstacksize`.
///
/// The TLS fields left zero make `allocate_stack` compute `ALIGN_UP(size, 0)` and trip its
/// own `assert (size != 0)`. `dl_auxv` left zero makes `getauxval` dereference NULL,
/// and `dl_minsigstacksize` left zero trips `sysconf_sigstksz`'s own assert.
pub(crate) mod tls_glibc {
    /// `GLRO(dl_pagesize)`; `__libc_early_init` reads it directly.
    pub const RTLD_GLOBAL_RO_PAGESIZE: u64 = 0x18;
    /// `GLRO(dl_auxv)`: `getauxval` walks this as the auxv array. Measured from
    /// `__getauxval` in the Debian arm64 libc 2.36.
    pub const DL_AUXV: u64 = 0x68;
    /// `GLRO(dl_minsigstacksize)`: glibc 2.36's `sysconf_sigstksz` asserts this is
    /// non-zero; ld.so's `_dl_aux_init` fills it from `AT_MINSIGSTKSZ`. Measured from
    /// `_dl_start` in the Debian arm64 ld.so 2.36 (stored right after `dl_pagesize`).
    pub const DL_MINSIGSTKSZ: u64 = 0x20;
    pub const RTLD_GLOBAL_RO_TLS_STATIC_SIZE: u64 = 0x1d0;
    pub const RTLD_GLOBAL_RO_TLS_STATIC_ALIGN: u64 = 0x1d8;
    /// A floor for the block's alignment. glibc's own is `TLS_TCB_ALIGN`;
    /// over-aligning wastes a few bytes, under-aligning breaks every TP offset.
    pub const MIN_ALIGN: u64 = 32;
}

/// Tell ld.so how big the static TLS block is and how it is aligned.
pub(crate) fn install_tls_geometry(
    images: &[Image],
    scope: &Scope,
    a: &dyn Arch,
    mem: &mut dyn Mem,
) -> Result<(), String> {
    let Some(ro) = rtld_global_ro(images, scope)? else {
        // No ld.so: a static guest's own libc sets up its TLS.
        return Ok(());
    };
    let align = images
        .iter()
        .filter_map(|i| i.tls.as_ref())
        .map(|t| t.align)
        .fold(tls_glibc::MIN_ALIGN, u64::max);
    let end = tls_region_end(images, a);
    mem.write_u64(ro + tls_glibc::RTLD_GLOBAL_RO_PAGESIZE, PAGE_SIZE)?;
    mem.write_u64(
        ro + tls_glibc::RTLD_GLOBAL_RO_TLS_STATIC_SIZE,
        align_up(end, align),
    )?;
    mem.write_u64(ro + tls_glibc::RTLD_GLOBAL_RO_TLS_STATIC_ALIGN, align)?;
    Ok(())
}

/// The two tables of function pointers ld.so fills in at startup, and that cold
/// fills in instead. Both live in `.data.rel.ro` just before `_rtld_global_ro`.
pub(crate) mod rtld_hooks {
    /// `struct rtld_malloc`. ld.so starts on `__minimal_malloc` and
    /// `__rtld_malloc_init_real` swaps in libc's; nothing performs the swap under
    /// cold, and `allocate_dtv` then calls a NULL `calloc`.
    pub const MALLOC_FROM_RTLD_GLOBAL_RO: u64 = 0x68;
    pub const CALLOC: u64 = 0x00;
    pub const FREE: u64 = 0x08;
    pub const MALLOC: u64 = 0x10;
    pub const REALLOC: u64 = 0x18;

    /// `__rtld_lock_lock_recursive` / `__rtld_lock_unlock_recursive`.
    /// `_dl_allocate_tls_init` takes `dl_load_lock` through them, so a NULL here is
    /// a jump to address 0.
    pub const MUTEX_FROM_RTLD_GLOBAL_RO: u64 = 0x48;
    pub const LOCK: u64 = 0x00;
    pub const UNLOCK: u64 = 0x08;
}

/// Fill in ld.so's function-pointer tables from libc, which is what
/// `__rtld_malloc_init_real` and `__rtld_mutex_init` do. A missing name is an error,
/// not a skip: the slot would stay NULL and the guest would jump to 0 later.
pub(crate) fn install_rtld_hooks(
    images: &[Image],
    scope: &Scope,
    mem: &mut dyn Mem,
) -> Result<usize, String> {
    let Some(ro) = rtld_global_ro(images, scope)? else {
        // No ld.so: a static guest's own libc sets up its own TLS and locks.
        return Ok(0);
    };
    let mut n = 0;
    for (from_ro, off, name) in [
        (
            rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO,
            rtld_hooks::CALLOC,
            "calloc",
        ),
        (
            rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO,
            rtld_hooks::FREE,
            "free",
        ),
        (
            rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO,
            rtld_hooks::MALLOC,
            "malloc",
        ),
        (
            rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO,
            rtld_hooks::REALLOC,
            "realloc",
        ),
        (
            rtld_hooks::MUTEX_FROM_RTLD_GLOBAL_RO,
            rtld_hooks::LOCK,
            "pthread_mutex_lock",
        ),
        (
            rtld_hooks::MUTEX_FROM_RTLD_GLOBAL_RO,
            rtld_hooks::UNLOCK,
            "pthread_mutex_unlock",
        ),
    ] {
        let f = sym_addr(images, scope, name).ok_or_else(|| {
            format!("{name}: no image defines it, so ld.so's hook table would stay NULL")
        })?;
        mem.write_u64(ro - from_ro + off, f)?;
        n += 1;
    }
    Ok(n)
}

/// `_rtld_global_ro`, or `None` for a guest with no ld.so.
///
/// Every field cold writes is checked against the image that holds it, so a glibc bump
/// fails loudly instead of writing into whatever follows the struct.
pub(crate) fn rtld_global_ro(images: &[Image], scope: &Scope) -> Result<Option<u64>, String> {
    let Some(ro) = sym_addr(images, scope, "_rtld_global_ro") else {
        return Ok(None);
    };
    // The two hook tables sit before it and the `dlfcn` hook after it.
    let (Some(start), Some(end)) = (
        ro.checked_sub(rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO),
        ro.checked_add(dlfcn::HOOK_IN_RTLD_GLOBAL_RO + 8),
    ) else {
        return Err(format!(
            "_rtld_global_ro at {ro:#x}: the fields cold fills wrap the address space"
        ));
    };
    if !images.iter().any(|i| i.covers(start, end - start)) {
        return Err(format!(
            "_rtld_global_ro at {ro:#x}: the fields cold fills ({start:#x}..{end:#x}) are not \
             inside any image, so these offsets do not match this ld.so"
        ));
    }
    Ok(Some(ro))
}

/// Call libc's `__libc_early_init`, which ld.so calls from `_dl_start`.
///
/// It is the only thing that fills in `__default_pthread_attr`, the default stack size
/// and guard size `pthread_create` reads; without it `allocate_stack` computes a
/// zero-sized stack and trips its own `assert (size != 0)`.
///
/// It reads `GLRO(dl_pagesize)` and the two TLS fields, so it has to run after
/// [`install_tls_geometry`], and it is guest code, so the trap handler must be live.
pub(crate) fn call_libc_early_init(images: &[Image], scope: &Scope) -> Result<bool, String> {
    let Some(f) = sym_addr(images, scope, "__libc_early_init") else {
        return Ok(false);
    };
    sys::install_trap_handler(runtime::trap_handler)?;
    sys::install_crash_handlers()?;
    // `bool initial`: ld.so passes true, and so does cold.
    let init: extern "C" fn(i32) = unsafe { std::mem::transmute(f as usize) };
    init(1);
    Ok(true)
}

/// Call ld.so's `_dl_allocate_tls(tp)` for the main thread. It runs `allocate_dtv` +
/// `_dl_allocate_tls_init`, which builds a real dtv at `TP[0]` — cold's own `TP[0] = TP`
/// is a self-pointer, not a dtv, and a general-dynamic TLS access from the main thread
/// would index it and fault. Needs the slotinfo table and rtld hooks, so it runs after
/// `setup_rtld_global` and `install_rtld_hooks`. Guest code: native engine only.
pub(crate) fn call_dl_allocate_tls(
    images: &[Image],
    scope: &Scope,
    tp: u64,
) -> Result<bool, String> {
    let Some(f) = sym_addr(images, scope, "_dl_allocate_tls") else {
        return Ok(false);
    };
    let alloc: extern "C" fn(u64) -> u64 = unsafe { std::mem::transmute(f as usize) };
    alloc(tp);
    Ok(true)
}

/// A symbol's runtime address, if the scope defines it.
pub(crate) fn sym_addr(images: &[Image], scope: &Scope, name: &str) -> Option<u64> {
    scope
        .lookup(images, None, name, None)
        .map(|(owner, si)| images[owner].bias + images[owner].dynsyms()[si].value)
}

/// Build one image's `struct link_map` and return its address, plus how many `l_info`
/// slots were filled.
///
/// glibc reaches an image's dynamic section through its map: `l_info[tag]` points at
/// the `Elf64_Dyn` entry carrying that tag.
pub(crate) fn build_link_map(img: &Image, mem: &mut dyn Mem) -> Result<(u64, usize), String> {
    let Some(dynamic) = img.phdrs.iter().find(|p| p.p_type == PT_DYNAMIC) else {
        return Ok((0, 0));
    };
    // The name is a guest string, so it can be longer than the field that holds it.
    if img.name.len() >= linkmap::NAME_MAX {
        return Err(format!(
            "{}: the name is {} bytes, more than a `struct link_map` holds ({})",
            img.name,
            img.name.len(),
            linkmap::NAME_MAX - 1
        ));
    }
    let map = mem.alloc(linkmap::SIZE)?;

    mem.write_u64(map + linkmap::L_ADDR, img.bias)?;
    mem.write_u64(map + linkmap::L_LD, img.bias + dynamic.vaddr)?;
    mem.write_u64(map + linkmap::L_REAL, map)?;
    mem.write_u64(map + linkmap::L_NS, 0)?;
    mem.write_u64(map + linkmap::L_ENTRY, img.entry())?;
    if let Some(phdr) = img.phdrs.iter().find(|p| p.p_type == PT_PHDR) {
        mem.write_u64(map + linkmap::L_PHDR, img.bias + phdr.vaddr)?;
    }
    mem.write_u16(map + linkmap::L_PHNUM, img.phdrs.len() as u16)?;

    let name_at = map + linkmap::NAME;
    mem.copy_to(name_at, img.name.as_bytes())?;
    mem.write_u8(name_at + img.name.len() as u64, 0)?;
    mem.write_u64(map + linkmap::L_NAME, name_at)?;

    let dyn_at = img.bias + dynamic.vaddr;
    let mut slots = 0;
    for i in 0..(dynamic.filesz / DYN_SIZE as u64) {
        let entry = dyn_at + i * DYN_SIZE as u64;
        let tag = mem.read_u64(entry)? as i64;
        if tag == DT_NULL {
            break;
        }
        if (0..linkmap::L_INFO_COUNT).contains(&tag) {
            mem.write_u64(map + linkmap::L_INFO + tag as u64 * 8, entry)?;
            slots += 1;
        }
    }
    Ok((map, slots))
}

/// What `setup_rtld_global` built: the address, the maps, and the slot count.
pub(crate) struct RtldGlobal {
    /// `_rtld_global`'s address, or 0 for a guest with no ld.so.
    pub(crate) addr: u64,
    /// One `struct link_map` per image, indexed like the image list, 0 where the
    /// image has none: `dlopen` hands a map back as the handle for a library that
    /// is already loaded. Always one entry per image, zeros included, so the caller
    /// can `zip`.
    pub(crate) maps: Vec<u64>,
    /// How many dynamic entries were indexed into an `l_info` slot, summed over the
    /// images. A repeated tag counts once per entry — `DT_NEEDED` does.
    pub(crate) slots: usize,
}

/// Build every image's `struct link_map` and install the namespace in ld.so's
/// `_rtld_global`, so glibc's `__libc_start_main` can find the main image and
/// `_dl_allocate_tls_init` can find every module's TLS block. The maps come back with
/// it because the flat rv64 path only has `&[Image]`.
pub(crate) fn setup_rtld_global(
    images: &[Image],
    scope: &Scope,
    stack_top: u64,
    auxv: u64,
    mem: &mut dyn Mem,
) -> Result<RtldGlobal, String> {
    let none = RtldGlobal {
        addr: 0,
        maps: vec![0; images.len()],
        slots: 0,
    };
    let Some(rtld_global) = sym_addr(images, scope, "_rtld_global") else {
        return Ok(none);
    };
    // One map per image, chained the way `_dl_map_object` would chain them: the
    // namespace's list is what `dlsym(RTLD_DEFAULT)` and `_dl_fini` walk.
    let mut maps = Vec::with_capacity(images.len());
    let mut slots = 0;
    for img in images {
        let (map, n) = build_link_map(img, mem)?;
        slots += n;
        maps.push(map);
    }
    let live: Vec<u64> = maps.iter().copied().filter(|&m| m != 0).collect();
    // `_ns_loaded` is the *main* image's map, not the first one that exists.
    let Some(main_map) = maps.first().copied().filter(|&m| m != 0) else {
        // No namespace, so no maps: a handle only means something for a listed image.
        return Ok(none);
    };
    for (i, &map) in live.iter().enumerate() {
        mem.write_u64(map + linkmap::L_NEXT, live.get(i + 1).copied().unwrap_or(0))?;
        mem.write_u64(map + linkmap::L_PREV, if i == 0 { 0 } else { live[i - 1] })?;
    }

    // `_dl_ns[0]`: the base namespace. `_dl_nns` stays zero, so `_dl_fini` walks nothing.
    mem.write_u64(rtld_global + global::NS0_LOADED, main_map)?;
    mem.write_u32(rtld_global + global::NS0_NLOADED, live.len() as u32)?;

    // The modid table. `_dl_allocate_tls_init` walks it to find each module's
    // block, so a module with a `PT_TLS` and no entry here gets a zeroed block.
    let mut tls_maps = Vec::new();
    for (i, img) in images.iter().enumerate() {
        let (Some(tls), map) = (&img.tls, maps[i]) else {
            continue;
        };
        if map == 0 {
            continue;
        }
        let modid = tls_maps.len() as u64 + 1;
        mem.write_u64(map + linkmap::L_TLS_INITIMAGE, img.bias + tls.vaddr)?;
        mem.write_u64(map + linkmap::L_TLS_INITIMAGE_SIZE, tls.filesz)?;
        mem.write_u64(map + linkmap::L_TLS_BLOCKSIZE, tls.memsz)?;
        mem.write_u64(map + linkmap::L_TLS_ALIGN, tls.align)?;
        mem.write_u64(map + linkmap::L_TLS_FIRSTBYTE_OFFSET, tls.gap)?;
        mem.write_u64(map + linkmap::L_TLS_OFFSET, tls.tp_offset)?;
        mem.write_u64(map + linkmap::L_TLS_MODID, modid)?;
        tls_maps.push((modid, map));
    }
    // The table exists even when no module has a `PT_TLS`: `_dl_allocate_tls_init`
    // dereferences the head unconditionally, so a NULL there faults.
    let max_modid = tls_maps.last().map_or(0, |&(m, _)| m);
    let len = max_modid + 1;
    let size = (dtv_slotinfo::SLOTINFO + len * dtv_slotinfo::ENTRY_SIZE) as usize;
    let node = mem.alloc(size)?;
    mem.write_u64(node + dtv_slotinfo::LEN, len)?;
    mem.write_u64(node + dtv_slotinfo::NEXT, 0)?;
    for (modid, map) in tls_maps {
        let at = node + dtv_slotinfo::SLOTINFO + modid * dtv_slotinfo::ENTRY_SIZE;
        mem.write_u64(at + dtv_slotinfo::GEN, 1)?;
        mem.write_u64(at + dtv_slotinfo::MAP, map)?;
    }
    mem.write_u64(rtld_global + global::TLS_MAX_DTV_IDX, max_modid)?;
    mem.write_u64(rtld_global + global::TLS_DTV_SLOTINFO_LIST, node)?;
    mem.write_u64(rtld_global + global::TLS_GENERATION, 1)?;

    // The thread-stack lists, empty. `pthread_create` scans `_dl_stack_cache` for a
    // stack it can reuse; a zeroed head is a NULL `next`, not an empty list.
    for at in global::STACK_LISTS {
        mem.write_u64(rtld_global + at, rtld_global + at)?;
        mem.write_u64(rtld_global + at + 8, rtld_global + at)?;
    }

    // The rest of what libc imports from ld.so. `__libc_enable_secure` is 0 because
    // nothing here is setuid; the two guards stay 0, a valid (if dull) canary.
    if let Some(p) = sym_addr(images, scope, "__libc_stack_end") {
        mem.write_u64(p, stack_top)?;
    }
    if let Some(p) = sym_addr(images, scope, "_dl_argv") {
        mem.write_u64(p, stack_top + 8)?;
    }
    // `getauxval` walks `GLRO(dl_auxv)`, and `sysconf_sigstksz` reads
    // `GLRO(dl_minsigstacksize)`; ld.so's `_dl_aux_init` normally fills both from the
    // stack's auxv, and cold plays ld.so, so it fills them itself.
    if let Some(ro) = rtld_global_ro(images, scope)? {
        mem.write_u64(ro + tls_glibc::DL_AUXV, auxv)?;
        mem.write_u64(
            ro + tls_glibc::DL_MINSIGSTKSZ,
            crate::load::ARM64_MINSIGSTKSZ,
        )?;
    }
    if let Some(p) = sym_addr(images, scope, "__libc_enable_secure") {
        mem.write_u32(p, 0)?;
    }
    Ok(RtldGlobal {
        addr: rtld_global,
        maps,
        slots,
    })
}

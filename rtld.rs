//!
//! glibc's internal layout, in one place.
//!
//! cold plays ld.so: it never runs `_dl_start`, `dl_main` or
//! `__pthread_initialize_minimal_internal`, so everything those would have
//! written into ld.so's own data is cold's job. That means hardcoded offsets
//! into `_rtld_global`, `_rtld_global_ro`, `struct link_map`, the DTV slotinfo
//! table and the `dlfcn_hook` table — all of them glibc 2.36 aarch64, all of
//! them read off the code that dereferences them rather than guessed.
//!
//! They live here, and nowhere else, because they are the part of the loader
//! with an expiry date: a glibc bump moves them, and finding them should be one
//! file's work rather than a grep across the loader. Every offset below names
//! the function that reads it, so it can be re-derived for another glibc.
//!
//! Nothing here is architecture-specific in principle, but the numbers are
//! aarch64's: rv64's glibc 2.35 has a different `_rtld_global_ro` size and a
//! different `dlfcn_hook` offset, which is why the rv64 path installs no hook.

use crate::arch::Arch;
use crate::elf::*;
use crate::load::{tls_region_end, Image, Scope};
use crate::mem::Mem;
use crate::runtime;
use crate::sys;

/// `struct dlfcn_hook`: the table libc's `dlopen`/`dlsym`/`dlclose`/`dlerror`
/// call through.
///
/// libc's versions are thin wrappers. Each loads `_rtld_global_ro._dlfcn_hook`
/// and tail-calls one entry of it, and falls back to "dynamic loading not
/// supported" when the field is NULL. ld.so's `_dl_start` fills the field in;
/// cold replaces ld.so's startup, so it fills it in itself.
///
/// The offsets are libc's, read off the code that indexes the table: `dlopen`
/// loads `[hook]`, `dlclose` `[hook+8]`, `dlsym` `[hook+0x10]`, `dlvsym`
/// `[hook+0x18]`, `dlerror` `[hook+0x20]`, `dladdr` `[hook+0x28]`, `dladdr1`
/// `[hook+0x30]`, `dlinfo` `[hook+0x38]`, `dlmopen` `[hook+0x40]`.
pub(crate) mod dlfcn {
    /// `_rtld_global_ro._dlfcn_hook`, glibc 2.36 aarch64. The struct is 0x2a0
    /// bytes and this is one of its last pointers.
    pub const HOOK_IN_RTLD_GLOBAL_RO: u64 = 0x288;
    /// One pointer per entry.
    pub const ENTRIES: usize = 9;
}

/// The `struct link_map` fields the loader has to fill in.
///
/// glibc's `__libc_start_main` reaches the main image through
/// `_rtld_global._dl_ns[0]._ns_loaded`, a `struct link_map` that ld.so's own
/// `_dl_start` builds. cold never runs `_dl_start`, so it builds one itself.
/// Only the fields glibc's startup path touches are filled in; everything else
/// stays zero, which reads as "no such entry" for the `l_info` slots and
/// "nothing loaded" for the lists.
///
/// The offsets are glibc 2.36 aarch64, confirmed against the code that reads
/// them rather than guessed: `__libc_start_main` loads `l_info[DT_INIT]` from
/// `+0xa0`, and `DT_INIT` is 12, so `l_info` starts at `0x40`.
pub(crate) mod linkmap {
    pub const L_ADDR: u64 = 0x00;
    pub const L_NAME: u64 = 0x08;
    pub const L_LD: u64 = 0x10;
    /// `l_next` / `l_prev`: the namespace's doubly-linked list of maps. `dlopen`
    /// appends to it, so `_dl_ns[0]` describes what is actually loaded.
    pub const L_NEXT: u64 = 0x18;
    pub const L_PREV: u64 = 0x20;
    pub const L_REAL: u64 = 0x28;
    pub const L_NS: u64 = 0x30;
    /// `l_info[]`: one `ElfW(Dyn) *` per `DT_*` tag, indexed by tag. The count is
    /// `DT_NUM + DT_THISPROCNUM + DT_VERSIONTAGNUM + DT_EXTRANUM + DT_VALNUM +
    /// DT_ADDRNUM` = 35 + 0 + 16 + 3 + 12 + 11.
    ///
    /// TODO: glibc does not index the high tags by their raw value — it remaps
    /// them through `DT_VERSIONTAGIDX`/`DT_EXTRATAGIDX`/`DT_VALTAGIDX`/
    /// `DT_ADDRTAGIDX`, so `DT_VERSYM` (0x6ffffff0) lands at index 77-16, not at
    /// 1879048176. cold only fills the low tags, which is enough for
    /// `__libc_start_main`; the remapped ones are read by
    /// `_dl_check_map_versions`, which cold never reaches. Filling them needs
    /// the remap, and a consumer — cold reads the version tables itself (see
    /// [`Versions`]), so the only thing left that would want them is glibc's own
    /// version check, which is exactly the code cold replaces.
    pub const L_INFO: u64 = 0x40;
    pub const L_INFO_COUNT: i64 = 77;
    pub const L_PHDR: u64 = 0x2a8;
    pub const L_ENTRY: u64 = 0x2b0;
    pub const L_PHNUM: u64 = 0x2b8;
    /// `l_tls_initimage` .. `l_tls_modid`: what `_dl_allocate_tls_init` copies
    /// from, and where it copies to. `l_tls_offset` is TP-relative, which is the
    /// same number cold calls `tp_offset`, so the two layouts agree by
    /// construction — but glibc reads 0 there as `NO_TLS_OFFSET`, "not
    /// allocated", so a block at `TP + 0` would be skipped. Only rv64, which has
    /// no TCB, can place one there.
    pub const L_TLS_INITIMAGE: u64 = 0x478;
    pub const L_TLS_INITIMAGE_SIZE: u64 = 0x480;
    pub const L_TLS_BLOCKSIZE: u64 = 0x488;
    pub const L_TLS_ALIGN: u64 = 0x490;
    pub const L_TLS_FIRSTBYTE_OFFSET: u64 = 0x498;
    pub const L_TLS_OFFSET: u64 = 0x4a0;
    pub const L_TLS_MODID: u64 = 0x4a8;
    /// The name string, placed after the struct so it cannot collide with a
    /// field cold does not fill. The real `struct link_map` ends at 0x4b0.
    pub const NAME: u64 = 0x500;
    pub const SIZE: usize = 0x600;
}

/// `struct dtv_slotinfo_list` / `struct dtv_slotinfo`: the modid table
/// `_dl_allocate_tls_init` walks to find each module's TLS block.
///
/// `slotinfo[0]` is modid 0, which no module owns, and must stay NULL. cold
/// assigns modids 1, 2, ... in load order, so the table is one node with no
/// successor and `slotinfo[modid]` names the module that owns that modid.
pub(crate) mod dtv_slotinfo {
    pub const LEN: u64 = 0x00;
    pub const NEXT: u64 = 0x08;
    pub const SLOTINFO: u64 = 0x10;
    pub const ENTRY_SIZE: u64 = 0x10;
    pub const GEN: u64 = 0x00;
    pub const MAP: u64 = 0x08;
}

/// `_rtld_global`'s first namespace, `_dl_ns[0]` — the only one cold fills in.
/// Same provenance as [`linkmap`]: glibc 2.36 aarch64, read off the code that
/// dereferences it.
pub(crate) mod global {
    /// `_dl_ns[0]._ns_loaded`: the main image's `struct link_map`.
    pub const NS0_LOADED: u64 = 0x00;
    /// `_dl_ns[0]._ns_nloaded`: how many objects that namespace holds.
    pub const NS0_NLOADED: u64 = 0x08;
    /// `_dl_stack_used`, `_dl_stack_user`, `_dl_stack_cache`: the three
    /// `list_t`s `pthread_create` walks to find a reusable stack. Each is
    /// circular and empty when it points at itself, which is what
    /// `INIT_LIST_HEAD` does — and what `__pthread_initialize_minimal_internal`
    /// would have done had cold run it. Left zeroed, `pthread_create` follows a
    /// NULL `next` and faults.
    pub const STACK_LISTS: [u64; 3] = [0x1160, 0x1170, 0x1180];
    /// `GL(dl_tls_max_dtv_idx)`: the highest modid in use. `allocate_dtv` sizes
    /// the dtv from it, and `_dl_allocate_tls_init` grows the dtv when the
    /// thread's copy is shorter.
    pub const TLS_MAX_DTV_IDX: u64 = 0x1120;
    /// `GL(dl_tls_dtv_slotinfo_list)`: the head of the modid table. Left NULL,
    /// `_dl_allocate_tls_init` dereferences it and faults at address 0.
    pub const TLS_DTV_SLOTINFO_LIST: u64 = 0x1128;
    /// `GL(dl_tls_generation)`: bumped whenever a module with TLS is added.
    /// `_dl_allocate_tls_init` refuses a slotinfo entry newer than this.
    pub const TLS_GENERATION: u64 = 0x1150;
}

/// The two `_rtld_global_ro` fields that describe the static TLS block.
///
/// `_dl_determine_tlsoffset` fills them in while relocating, and `allocate_stack`
/// reads them to size a new thread's stack. cold relocates itself, so they stay
/// zero — and `allocate_stack` then computes `ALIGN_UP(size, 0)`, which is 0, and
/// trips its own `assert (size != 0)`.
///
/// Offsets are glibc 2.36 aarch64, read off `_dl_get_tls_static_info`, which is
/// nothing but `*sizep = GLRO(dl_tls_static_size); *alignp = GLRO(dl_tls_static_align)`.
pub(crate) mod tls_glibc {
    /// `GLRO(dl_pagesize)`. `getpagesize` reads it and falls back to a syscall
    /// when it is zero, but `__libc_early_init` reads it directly.
    pub const RTLD_GLOBAL_RO_PAGESIZE: u64 = 0x18;
    pub const RTLD_GLOBAL_RO_TLS_STATIC_SIZE: u64 = 0x1d0;
    pub const RTLD_GLOBAL_RO_TLS_STATIC_ALIGN: u64 = 0x1d8;
    /// A floor for the block's alignment. glibc's own is `TLS_TCB_ALIGN`
    /// (`__alignof__ (struct pthread)`); over-aligning wastes a few bytes,
    /// under-aligning breaks every TP-relative offset, so this is generous.
    pub const MIN_ALIGN: u64 = 32;
}

/// Tell ld.so how big the static TLS block is and how it is aligned.
///
/// cold owns the layout — `setup_tls_region` places every module's block — so
/// this is the loader reporting its own decision, not a value it has to guess.
/// `tp_offset` is already the number glibc calls `l_tls_offset`, and it starts at
/// the 16-byte `tcbhead_t` for the same reason glibc's does.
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
    mem.write_u64(ro + tls_glibc::RTLD_GLOBAL_RO_TLS_STATIC_SIZE, align_up(end, align))?;
    mem.write_u64(ro + tls_glibc::RTLD_GLOBAL_RO_TLS_STATIC_ALIGN, align)?;
    Ok(())
}

/// The two tables of function pointers ld.so fills in at startup, and that cold
/// has to fill in instead because it plays ld.so and never runs `_dl_start`.
///
/// Both live in `.data.rel.ro` just before `_rtld_global_ro`, which is the only
/// anchor available: ld.so is stripped. Offsets are glibc 2.36 aarch64.
pub(crate) mod rtld_hooks {
    /// `struct rtld_malloc`. ld.so cannot call libc's `malloc` before libc is
    /// relocated, so it starts on `__minimal_malloc` and
    /// `__rtld_malloc_init_real` swaps in the real ones once the main map is
    /// ready. Nothing performs the swap under cold, and `allocate_dtv` then
    /// calls a NULL `calloc`.
    pub const MALLOC_FROM_RTLD_GLOBAL_RO: u64 = 0x68;
    pub const CALLOC: u64 = 0x00;
    pub const FREE: u64 = 0x08;
    pub const MALLOC: u64 = 0x10;
    pub const REALLOC: u64 = 0x18;

    /// `__rtld_lock_lock_recursive` / `__rtld_lock_unlock_recursive`. ld.so
    /// starts them on a no-op stub and `__rtld_mutex_init` swaps in libc's
    /// `pthread_mutex_lock`/`unlock`. `_dl_allocate_tls_init` takes
    /// `dl_load_lock` through them, so a NULL here is a jump to address 0.
    pub const MUTEX_FROM_RTLD_GLOBAL_RO: u64 = 0x48;
    pub const LOCK: u64 = 0x00;
    pub const UNLOCK: u64 = 0x08;
}

/// Fill in ld.so's function-pointer tables from libc, which is what
/// `__rtld_malloc_init_real` and `__rtld_mutex_init` do.
///
/// ld.so exports none of these names, so the scope lookup finds libc's. A name
/// that is missing is an error rather than a skip: the slot would stay NULL and
/// the guest would jump to address 0 later, far from the cause.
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
        (rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO, rtld_hooks::CALLOC, "calloc"),
        (rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO, rtld_hooks::FREE, "free"),
        (rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO, rtld_hooks::MALLOC, "malloc"),
        (rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO, rtld_hooks::REALLOC, "realloc"),
        (rtld_hooks::MUTEX_FROM_RTLD_GLOBAL_RO, rtld_hooks::LOCK, "pthread_mutex_lock"),
        (rtld_hooks::MUTEX_FROM_RTLD_GLOBAL_RO, rtld_hooks::UNLOCK, "pthread_mutex_unlock"),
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
/// The fields cold fills sit at fixed offsets from it, and two of the tables are
/// *before* it in `.data.rel.ro`. Those offsets are read off glibc 2.36 aarch64,
/// so a wrong one would write into whatever it landed on: check the whole span
/// against the image that holds it.
fn rtld_global_ro(images: &[Image], scope: &Scope) -> Result<Option<u64>, String> {
    let Some(ro) = sym_addr(images, scope, "_rtld_global_ro") else {
        return Ok(None);
    };
    let start = ro - rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO;
    let end = ro + tls_glibc::RTLD_GLOBAL_RO_TLS_STATIC_ALIGN + 8;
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
/// It is the only thing that fills in `__default_pthread_attr` — the default
/// stack size and guard size `pthread_create` reads. A shared libc has no
/// `__pthread_initialize_minimal` at all, so nothing else does it, and
/// `allocate_stack` then computes a zero-sized stack and trips its own
/// `assert (size != 0)`.
///
/// It reads `GLRO(dl_pagesize)` and the two TLS fields, so it has to run after
/// [`install_tls_geometry`]. It is guest code, so the trap handler has to be
/// live: it calls `getrlimit64`. The crash handlers go in too, so that under
/// `COLD_DEBUG=1` a fault here is reported instead of taking the loader down
/// silently — the same reason `apply_irelative` installs them.
pub(crate) fn call_libc_early_init(images: &[Image], scope: &Scope) -> Result<bool, String> {
    let Some(f) = sym_addr(images, scope, "__libc_early_init") else {
        return Ok(false);
    };
    sys::install_trap_handler(runtime::trap_handler)?;
    sys::install_crash_handlers()?;
    // `bool initial`: ld.so passes true, and so does cold — this is the first
    // and only call.
    let init: extern "C" fn(i32) = unsafe { std::mem::transmute(f as usize) };
    init(1);
    Ok(true)
}

/// A symbol's runtime address, if the scope defines it.
pub(crate) fn sym_addr(images: &[Image], scope: &Scope, name: &str) -> Option<u64> {
    scope
        .lookup(images, None, name, None)
        .map(|(owner, si)| images[owner].bias + images[owner].dynsyms()[si].value)
}

/// Build one image's `struct link_map` and return its address, plus how many
/// `l_info` slots were filled.
///
/// glibc reaches an image's dynamic section through its map: `l_info[tag]`
/// points at the `Elf64_Dyn` entry carrying that tag, which is how
/// `__libc_start_main` finds `DT_INIT` without re-reading the file. Only the
/// fields glibc's startup path and `dlopen` touch are filled in; everything else
/// stays zero, which reads as "no such entry" for the `l_info` slots and
/// "nothing loaded" for the lists.
pub(crate) fn build_link_map(img: &Image, mem: &mut dyn Mem) -> Result<(u64, usize), String> {
    let Some(dynamic) = img.phdrs.iter().find(|p| p.p_type == PT_DYNAMIC) else {
        return Ok((0, 0));
    };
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

/// What `setup_rtld_global` built: the address `run_guest` publishes, the maps
/// it has to record on the images, and the slot count the report prints.
pub(crate) struct RtldGlobal {
    /// `_rtld_global`'s address, or 0 for a guest with no ld.so.
    pub(crate) addr: u64,
    /// One `struct link_map` per image, indexed like the image list, 0 where
    /// the image has none. Every image needs its own: `dlopen` hands a map back
    /// as the handle for a library that is already loaded, so a map left at 0
    /// makes an image that is plainly there look like a failed load.
    ///
    /// Always one entry per image, zeros included, so the caller can assign
    /// them with a `zip` that cannot silently stop short.
    pub(crate) maps: Vec<u64>,
    /// How many dynamic entries were indexed into an `l_info` slot, summed over
    /// the images. A tag that repeats counts once per entry — `DT_NEEDED` does
    /// — because glibc's own `elf_get_dynamic_info` overwrites the slot too.
    pub(crate) slots: usize,
}

/// Build every image's `struct link_map` and install the namespace in ld.so's
/// `_rtld_global`, so glibc's `__libc_start_main` can find the main image and
/// `_dl_allocate_tls_init` can find every module's TLS block.
///
/// The maps come back with it rather than being written into the images because
/// the flat rv64 path only has `&[Image]`; the caller records them.
///
/// `stack_top` is the initial `sp`: glibc reads it back through
/// `__libc_stack_end`, and derives `_dl_argv` from it.
pub(crate) fn setup_rtld_global(
    images: &[Image],
    scope: &Scope,
    stack_top: u64,
    mem: &mut dyn Mem,
) -> Result<RtldGlobal, String> {
    let none = RtldGlobal { addr: 0, maps: vec![0; images.len()], slots: 0 };
    let Some(rtld_global) = sym_addr(images, scope, "_rtld_global") else {
        return Ok(none);
    };
    // One map per image, chained the way `_dl_map_object` would chain them: the
    // namespace's list is what `dlsym(RTLD_DEFAULT)` and `_dl_fini` walk, and
    // `dlopen` appends to it.
    let mut maps = Vec::with_capacity(images.len());
    let mut slots = 0;
    for img in images {
        let (map, n) = build_link_map(img, mem)?;
        slots += n;
        maps.push(map);
    }
    let live: Vec<u64> = maps.iter().copied().filter(|&m| m != 0).collect();
    // `_ns_loaded` is the *main* image's map, not the first one that happens to
    // exist: the namespace's list starts there.
    let Some(main_map) = maps.first().copied().filter(|&m| m != 0) else {
        // No namespace, so no maps: a handle is only meaningful for an image
        // the namespace lists.
        return Ok(none);
    };
    for (i, &map) in live.iter().enumerate() {
        mem.write_u64(map + linkmap::L_NEXT, live.get(i + 1).copied().unwrap_or(0))?;
        mem.write_u64(map + linkmap::L_PREV, if i == 0 { 0 } else { live[i - 1] })?;
    }

    // `_dl_ns[0]`: the base namespace. `_dl_nns` stays zero, so `_dl_fini` walks
    // nothing — cold runs the initialisers itself and registers no finaliser.
    mem.write_u64(rtld_global + global::NS0_LOADED, main_map)?;
    mem.write_u32(rtld_global + global::NS0_NLOADED, live.len() as u32)?;

    // The modid table. `_dl_allocate_tls_init` walks it to find each module's
    // block, so a module with a `PT_TLS` and no entry here gets a zeroed block
    // instead of its `.tdata` — which is what a `__thread` variable reads.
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
    // dereferences the head unconditionally, so a NULL there is a fault at
    // address 0 rather than "no TLS".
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

    // The thread-stack lists, empty. `pthread_create` scans `_dl_stack_cache`
    // for a stack it can reuse and links the new thread into `_dl_stack_used`;
    // a zeroed head is a NULL `next`, not an empty list.
    for at in global::STACK_LISTS {
        mem.write_u64(rtld_global + at, rtld_global + at)?;
        mem.write_u64(rtld_global + at + 8, rtld_global + at)?;
    }

    // The rest of what libc imports from ld.so. `__libc_enable_secure` is 0
    // because nothing here is setuid; the two guards stay 0, which is a valid
    // (if uninteresting) canary.
    if let Some(p) = sym_addr(images, scope, "__libc_stack_end") {
        mem.write_u64(p, stack_top)?;
    }
    if let Some(p) = sym_addr(images, scope, "_dl_argv") {
        mem.write_u64(p, stack_top + 8)?;
    }
    if let Some(p) = sym_addr(images, scope, "__libc_enable_secure") {
        mem.write_u32(p, 0)?;
    }
    Ok(RtldGlobal { addr: rtld_global, maps, slots })
}

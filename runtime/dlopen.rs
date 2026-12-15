//! `dlopen` and friends: the `struct dlfcn_hook` cold installs in ld.so's
//! `_rtld_global_ro`, the stubs the guest calls through, and the lock boundary.

use std::ops::Range;

use super::*;
use crate::arch::Arch;
use crate::elf::{align_up, PAGE_SIZE, STT_GNU_IFUNC};
use crate::load::{call_ifunc_resolver, pack_tls_offset, tls_region_end, TLS_SURPLUS};
use crate::rtld::{dlfcn, rtld_global_ro};

/// One entry of `struct dlfcn_hook`, in libc's order. The stub for entry `i` is `brk #(BRK_LOADER +
/// i)`, so the immediate *is* the index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub(crate) enum DlCall {
    Open = 0,
    Close,
    Sym,
    VSym,
    Error,
    Addr,
    Addr1,
    Info,
    MOpen,
}

impl DlCall {
    pub(crate) const ALL: [DlCall; dlfcn::ENTRIES] = [
        DlCall::Open,
        DlCall::Close,
        DlCall::Sym,
        DlCall::VSym,
        DlCall::Error,
        DlCall::Addr,
        DlCall::Addr1,
        DlCall::Info,
        DlCall::MOpen,
    ];

    pub(crate) fn imm(self) -> u16 {
        aarch64::BRK_LOADER + self as u16
    }

    pub(crate) fn from_imm(imm: u16) -> Option<DlCall> {
        DlCall::ALL
            .get(imm.checked_sub(aarch64::BRK_LOADER)? as usize)
            .copied()
    }
}

/// `dlsym`'s two pseudo-handles: the global scope, and everything after the caller.
pub(crate) const RTLD_DEFAULT: u64 = 0;
pub(crate) const RTLD_NEXT: u64 = u64::MAX;
/// `RTLD_GLOBAL` and `RTLD_NOLOAD`, the two mode bits cold refuses.
pub(crate) const RTLD_GLOBAL: i32 = 0x100;
pub(crate) const RTLD_NOLOAD: i32 = 0x4;

/// A guest string is bounded: a missing terminator is an error, not a walk off the mapping.
pub(crate) const MAX_GUEST_STRING: u64 = 4096;
/// The one buffer `dlerror` copies into. A capacity choice: a longer message is truncated.
pub(crate) const DLERROR_BUF_LEN: u64 = 4096;

// ---------------------------------------------------------------------------
// The `dlfcn` hook: the guest's `dlopen` and friends, and the lock boundary.
// ---------------------------------------------------------------------------

/// Install cold's `struct dlfcn_hook` in ld.so's `_rtld_global_ro`. The entries are stubs, not
/// functions: each traps back into the loader, which does the work. Returns how many entries were
/// installed, or 0 for a guest with no ld.so.
pub(crate) fn install_dlfcn_hook(
    images: &[Image],
    scope: &Scope,
    mem: &mut dyn Mem,
) -> Result<usize, String> {
    // The same offset check every other `_rtld_global_ro` write gets: this is the
    // furthest field cold touches, so a glibc bump has to fail here too.
    let Some(ro) = rtld_global_ro(images, scope)? else {
        return Ok(0);
    };
    let stub_size = (aarch64::LOADER_STUB_WORDS * 4) as u64;
    let table_at = DlCall::ALL.len() as u64 * stub_size;
    let page = sys::host_page_size() as u64;
    if table_at + DlCall::ALL.len() as u64 * 8 > page {
        return Err(format!(
            "the dlfcn hook does not fit in one host page ({page:#x})"
        ));
    }
    let base = mem.alloc_code(page as usize)?;
    for (i, call) in DlCall::ALL.iter().enumerate() {
        let at = base + i as u64 * stub_size;
        let mut bytes = Vec::with_capacity(stub_size as usize);
        for w in aarch64::loader_stub(call.imm()) {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        mem.copy_to(at, &bytes)?;
        mem.write_u64(base + table_at + i as u64 * 8, at)?;
    }
    mem.seal_exec(base, page)?;
    mem.write_u64(ro + dlfcn::HOOK_IN_RTLD_GLOBAL_RO, base + table_at)?;
    Ok(DlCall::ALL.len())
}

/// A NUL-terminated string in guest memory.
pub(crate) fn guest_str(mem: &dyn Mem, addr: u64) -> Result<String, String> {
    let mut out = Vec::new();
    for i in 0..MAX_GUEST_STRING {
        // Checked: `addr` is the guest's, and a string near the top of the space would wrap.
        let at = addr
            .checked_add(i)
            .ok_or_else(|| format!("the string at {addr:#x} wraps the address space"))?;
        let b = mem.bytes(at, 1)?[0];
        if b == 0 {
            // Strict, like `guest_string`: two different guest strings must never compare
            // equal because both were mangled lossily. `from_utf8` takes the buffer, so the
            // string does not copy it a second time.
            return match String::from_utf8(out) {
                Ok(s) => Ok(s),
                Err(_) => Err(format!("the string at {addr:#x} is not UTF-8")),
            };
        }
        out.push(b);
    }
    Err(format!(
        "the string at {addr:#x} is longer than {MAX_GUEST_STRING} bytes"
    ))
}

/// Record a `dlerror` message and return the value the call fails with.
pub(crate) fn fail(msg: String, value: u64) -> u64 {
    runtime().error = Some(msg);
    value
}

/// Run one `dlfcn` hook call and return what the guest sees in x0. This is the lock boundary: each
/// arm takes the runtime itself, because `dl_open` releases it.
pub(crate) fn dispatch(call: DlCall, args: &[u64; 6], mem: &mut dyn Mem) -> u64 {
    match call {
        DlCall::Open => dl_open(args[0], args[1] as i32, mem),
        DlCall::Sym => dl_sym(args[0], args[1], args[2], mem),
        DlCall::Close => dl_close(args[0]),
        DlCall::Error => dl_error(mem),
        // The rest are honest refusals rather than a NULL hook entry: a NULL entry sends libc down
        // its "dynamic loading not supported" path.
        DlCall::VSym => fail("dlvsym is not implemented".into(), 0),
        // "No object contains this address" is a real answer, not a failure.
        DlCall::Addr | DlCall::Addr1 => 0,
        DlCall::Info => fail("dlinfo is not implemented".into(), (-1i64) as u64),
        DlCall::MOpen => fail("dlmopen is not implemented".into(), 0),
    }
}

// ---------------------------------------------------------------------------
// The HVF backend. The `dlfcn` hook still traps on a `brk`, but its guest code
// cannot run on the host, so `dlopen` hands the vCPU the deferred resolvers and
// initialisers to run before the trapping `brk` resumes.
// ---------------------------------------------------------------------------

/// One piece of guest code a hook call deferred under HVF.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(Clone, Copy, Debug)]
pub(crate) enum PendingStep {
    /// Store the resolver's x0 (+ `addend`) into `target`, a GOT slot.
    Resolve {
        target: u64,
        resolver: u64,
        addend: i64,
    },
    /// The resolver's x0 is the `dlsym` result, not a stored address.
    Sym { resolver: u64 },
    /// An initialiser, called with `(argc, argv, envp)`.
    Init {
        addr: u64,
        argc: i32,
        argv: u64,
        envp: u64,
    },
}

/// Like [`dispatch`], but for the HVF backend. `dlopen` and an ifunc `dlsym` return
/// their pending steps for the vCPU instead of running them on the host. Returns the
/// value for the guest's x0 (a placeholder for an ifunc `dlsym`, whose resolver result
/// the vCPU writes into the saved frame) and the steps in order.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn dispatch_hvf(
    call: DlCall,
    args: &[u64; 6],
    mem: &mut dyn Mem,
) -> (u64, Vec<PendingStep>) {
    match call {
        DlCall::Open => dl_open_hvf(args[0], args[1] as i32, mem),
        DlCall::Sym => dl_sym_hvf(args[0], args[1], args[2], mem),
        other => (dispatch(other, args, mem), Vec::new()),
    }
}

/// `dlopen(NULL, ..)` names no library: a handle on everything loaded, or the `dlerror`
/// value when no guest is running. Shared by both backends' `dlopen`.
fn dlopen_null_handle() -> Result<u64, u64> {
    // Bound first: the guard is a temporary of its own statement, and `fail` takes the
    // lock again — a guard held across the `match` would deadlock on it.
    let handle = runtime().images.first().map_or(0, |i| i.map);
    match handle {
        0 => Err(fail("dlopen(NULL): no guest is running".into(), 0)),
        handle => Ok(handle),
    }
}

/// Read a guest string argument, mapping a bad address to the `dlerror` return value.
/// `guest_str` holds no runtime lock, so `fail` is safe inside the closure.
fn guest_str_arg(mem: &mut dyn Mem, addr: u64) -> Result<String, u64> {
    guest_str(mem, addr).map_err(|e| fail(e, 0))
}

/// Load `name` through the runtime, mapping an error to the `dlerror` return value. The
/// guard is a temporary of its own statement, so the lock is released before `fail`
/// (which re-locks) and before anything guest-shaped runs (a resolver or an initialiser
/// may itself call `dlopen`).
fn open_mapped(name: &str, mode: i32, mem: &mut dyn Mem) -> Result<Opened, u64> {
    let loaded = runtime().open(name, mode, mem);
    loaded.map_err(|e| fail(e, 0))
}

/// Resolve `name` in `handle`'s scope, mapping an error to the `dlerror` return value.
/// Same lock discipline as `open_mapped`.
fn sym_mapped(handle: u64, name: &str, caller: u64) -> Result<(u64, u8), u64> {
    let found = runtime().sym(handle, name, caller);
    found.map_err(|e| fail(e, 0))
}

/// `dlopen` under HVF: load host-side, defer the guest code to the vCPU.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn dl_open_hvf(file: u64, mode: i32, mem: &mut dyn Mem) -> (u64, Vec<PendingStep>) {
    if file == 0 {
        return match dlopen_null_handle() {
            Ok(h) => (h, Vec::new()),
            Err(v) => (v, Vec::new()),
        };
    }
    let name = match guest_str_arg(mem, file) {
        Ok(n) => n,
        Err(v) => return (v, Vec::new()),
    };
    let opened = match open_mapped(&name, mode, mem) {
        Ok(v) => v,
        Err(v) => return (v, Vec::new()),
    };
    let mut steps = Vec::new();
    for p in &opened.pending.ifuncs {
        steps.push(PendingStep::Resolve {
            target: p.target,
            resolver: p.resolver,
            addend: p.addend,
        });
    }
    if !opened.pending.inits.is_empty() {
        let stack_top = runtime().stack_top;
        match initial_stack_args(stack_top, mem) {
            Ok((argc, argv, envp)) => {
                for f in &opened.pending.inits {
                    steps.push(PendingStep::Init {
                        addr: *f,
                        argc,
                        argv: argv as u64,
                        envp: envp as u64,
                    });
                }
            }
            Err(e) => {
                runtime().abandon(opened.group, mem);
                return (fail(e, 0), Vec::new());
            }
        }
    }
    (opened.handle, steps)
}

/// `dlsym` under HVF: an ifunc's resolver is guest code, so defer it and take the
/// result as the return value.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn dl_sym_hvf(handle: u64, name: u64, caller: u64, mem: &mut dyn Mem) -> (u64, Vec<PendingStep>) {
    let name = match guest_str_arg(mem, name) {
        Ok(n) => n,
        Err(v) => return (v, Vec::new()),
    };
    let (addr, stype) = match sym_mapped(handle, &name, caller) {
        Ok(v) => v,
        Err(v) => return (v, Vec::new()),
    };
    if stype != STT_GNU_IFUNC {
        return (addr, Vec::new());
    }
    (0, vec![PendingStep::Sym { resolver: addr }])
}

/// `dlopen(file, mode, caller)`: load `file` and return its handle.
pub(crate) fn dl_open(file: u64, mode: i32, mem: &mut dyn Mem) -> u64 {
    // `dlopen(NULL, ...)` names no library: it asks for a handle on everything loaded.
    if file == 0 {
        return match dlopen_null_handle() {
            Ok(h) => h,
            Err(v) => v,
        };
    }
    let name = match guest_str_arg(mem, file) {
        Ok(n) => n,
        Err(v) => return v,
    };
    // `open_mapped`'s guard is a temporary of its own statement, so the lock is released
    // before the guest code below: a resolver or an initialiser may itself call `dlopen`.
    let opened = match open_mapped(&name, mode, mem) {
        Ok(v) => v,
        Err(v) => return v,
    };
    if let Err(e) = run_pending(&opened.pending, mem) {
        // The initialisers never ran, so mark them as not loaded: a second `dlopen` reports it.
        runtime().abandon(opened.group, mem);
        return fail(e, 0);
    }
    opened.handle
}

/// `dlsym(handle, name, caller)`: the address of `name` in `handle`'s scope.
pub(crate) fn dl_sym(handle: u64, name: u64, caller: u64, mem: &mut dyn Mem) -> u64 {
    let name = match guest_str_arg(mem, name) {
        Ok(n) => n,
        Err(v) => return v,
    };
    let (addr, stype) = match sym_mapped(handle, &name, caller) {
        Ok(v) => v,
        Err(v) => return v,
    };
    if stype != STT_GNU_IFUNC {
        return addr;
    }
    match call_ifunc_resolver(addr) {
        Ok(v) => v,
        Err(e) => fail(e, 0),
    }
}

/// `dlclose(handle)`: the guest's `dlclose`. See [`Process::close`] for why nothing is unloaded.
pub(crate) fn dl_close(handle: u64) -> u64 {
    let closed = runtime().close(handle);
    match closed {
        Ok(()) => 0,
        Err(e) => fail(e, (-1i64) as u64),
    }
}

/// `dlerror()`: the last message, once.
pub(crate) fn dl_error(mem: &mut dyn Mem) -> u64 {
    runtime().take_error(mem)
}

/// Run the guest code a `dlopen` deferred: ifunc resolvers first (an initialiser may call the
/// resolved function), then the initialisers.
pub(crate) fn run_pending(pending: &Pending, mem: &mut dyn Mem) -> Result<(), String> {
    apply_ifuncs(&pending.ifuncs, mem)?;
    if pending.inits.is_empty() {
        return Ok(());
    }
    let stack_top = runtime().stack_top;
    let (argc, argv, envp) = initial_stack_args(stack_top, mem)?;
    for f in &pending.inits {
        let init: extern "C" fn(i32, *const *const u8, *const *const u8) =
            unsafe { std::mem::transmute(*f as usize) };
        init(argc, argv, envp);
    }
    Ok(())
}

/// `(argc, argv, envp)` as the initial stack holds them, which is what an initialiser gets.
pub(crate) fn initial_stack_args(
    stack_top: u64,
    mem: &dyn Mem,
) -> Result<(i32, *const *const u8, *const *const u8), String> {
    let argc = mem.read_u64(stack_top)? as i32;
    let argv = stack_top + 8;
    let envp = argv + 8 * (argc as u64 + 1);
    Ok((argc, argv as *const *const u8, envp as *const *const u8))
}

/// The images `idx` depends on, breadth-first and including itself: the order ld.so searches a
/// `dlopen`ed object's own scope in.
pub(crate) fn dependency_closure(images: &[Image], idx: usize) -> Vec<usize> {
    let mut out = vec![idx];
    let mut i = 0;
    while i < out.len() {
        if let Some(d) = &images[out[i]].dyninfo {
            for name in &d.needed {
                if let Some(dep) = find_image(images, name) {
                    if !out.contains(&dep) {
                        out.push(dep);
                    }
                }
            }
        }
        i += 1;
    }
    out
}

/// What a `dlopen` produced: the handle the guest gets, the guest code still to run, and the images
/// it added. The group is what [`Process::abandon`] needs.
pub(crate) struct Opened {
    pub(crate) handle: u64,
    pub(crate) pending: Pending,
    pub(crate) group: Range<usize>,
}

impl Process {
    /// `dlopen`: load `name` and return what the guest still has to run, plus the images.
    pub(crate) fn open(
        &mut self,
        name: &str,
        mode: i32,
        mem: &mut dyn Mem,
    ) -> Result<Opened, String> {
        let arch = self.arch().ok_or("dlopen: no guest is running")?;
        let mark = self.images.len();
        if mode & RTLD_GLOBAL != 0 {
            return Err(format!(
                "dlopen({name}): RTLD_GLOBAL is not supported, only RTLD_LOCAL"
            ));
        }
        if mode & RTLD_NOLOAD != 0 {
            return Err(format!("dlopen({name}): RTLD_NOLOAD is not supported"));
        }
        // Already loaded: `dlopen` is idempotent and cold never unloads, so hand back the handle.
        if let Some(idx) = find_image(&self.images, name) {
            // A handle of 0 means the image is in the list but was never finished: `run_pending`
            // failed and `abandon` cleared its map.
            if self.images[idx].map == 0 {
                return Err(format!(
                    "dlopen({name}): a previous load of this library failed"
                ));
            }
            return Ok(Opened {
                handle: self.images[idx].map,
                pending: Pending::default(),
                group: mark..mark,
            });
        }
        let path = find_library(&self.dirs, &self.root, name)?;
        let file = read_leaked(&path)?;
        // The image keeps its name for the rest of the process, so it has to outlive this call.
        // Leaked only here: the idempotent path must not leak.
        let name: &'static str = leak_str(name);
        let loaded = self.load_group(name, file, arch, mem);
        if loaded.is_err() {
            // The memory stays mapped — `Mem` has no unmap — but a half-loaded group must not stay
            // in the list, or a later `dlopen` finds them.
            self.images.truncate(mark);
        } else {
            // The image list grew, so cached `dlsym` scopes (handle and RTLD_NEXT ranges) are stale.
            self.handle_scopes.clear();
            self.next_scopes.clear();
        }
        loaded
    }

    /// Mark a `dlopen`ed group as not loaded, so a second `dlopen` of it reports the failure
    /// instead of handing back a handle. The images stay in the list: dropping them would make the
    /// next `dlopen` map a second, half-initialised copy. The group's maps are unlinked from
    /// `_dl_ns[0]`, so the namespace never describes a load that failed.
    pub(crate) fn abandon(&mut self, group: Range<usize>, mem: &mut dyn Mem) {
        let _ = self.unlink_from_namespace(&group, mem);
        for img in &mut self.images[group] {
            img.map = 0;
        }
    }

    /// Unlink a failed group's maps from `_dl_ns[0]`'s list and decrement `_ns_nloaded`.
    fn unlink_from_namespace(&self, group: &Range<usize>, mem: &mut dyn Mem) -> Result<(), String> {
        if self.rtld_global == 0 {
            return Ok(());
        }
        let head = mem.read_u64(self.rtld_global + global::NS0_LOADED)?;
        if head == 0 {
            return Ok(());
        }
        let maps: Vec<u64> = self.images[group.start..group.end]
            .iter()
            .map(|i| i.map)
            .filter(|&m| m != 0)
            .collect();
        if maps.is_empty() {
            return Ok(());
        }
        // Walk with a "previous" field pointer so a matched entry can be unlinked in place.
        let mut prev = self.rtld_global + global::NS0_LOADED;
        let mut cur = head;
        while cur != 0 {
            let next = mem.read_u64(cur + linkmap::L_NEXT)?;
            if maps.contains(&cur) {
                mem.write_u64(prev, next)?;
                let n = mem.read_u32(self.rtld_global + global::NS0_NLOADED)?;
                mem.write_u32(self.rtld_global + global::NS0_NLOADED, n.saturating_sub(1))?;
            } else {
                prev = cur + linkmap::L_NEXT;
            }
            cur = next;
        }
        Ok(())
    }

    /// The body of `open`, split out so a failure can roll the image list back.
    pub(crate) fn load_group(
        &mut self,
        name: &'static str,
        file: &'static [u8],
        arch: ArchKind,
        mem: &mut dyn Mem,
    ) -> Result<Opened, String> {
        let start = self.images.len();
        self.images.push(Image::load(name, file, arch, mem)?);
        load_needed(
            &mut self.images,
            start..start + 1,
            &self.dirs,
            &self.root,
            arch,
            mem,
        )?;
        let end = self.images.len();
        let group = start..end;
        let a = arch.make();
        // `Image::load` leaves `tls` empty; only `describe_tls` fills it. Without this the placement
        // below never runs, and a `TPREL64` resolves against 0.
        for img in &mut self.images[start..end] {
            img.describe_tls(&*a)?;
        }
        // Place the group's TLS blocks in the surplus reserved above the initial modules
        // (`setup_tls_region`): cold resolves `TPREL64` itself, so a block at `TP + offset`
        // works for every thread, whose layout is the same. The general-dynamic model still
        // cannot work — it reaches the block through `__tls_get_addr` and a DTV cold does not
        // build — so a library whose relocs contain `DTPMOD64`/`DTPREL64` is refused cleanly.
        if self.images[start..end].iter().any(|i| i.tls.is_some()) {
            if self.group_has_general_dynamic_tls(start..end, &*a)? {
                return Err(format!(
                    "{name}: general-dynamic TLS in a dlopen'd library needs a DTV, which cold does not build"
                ));
            }
            let mut cursor = tls_region_end(&self.images, &*a);
            let bound = align_up(
                tls_region_end(&self.images[..self.global_len], &*a),
                PAGE_SIZE,
            ) + TLS_SURPLUS;
            for img in &mut self.images[start..end] {
                let Some(tls) = &mut img.tls else { continue };
                tls.tp_offset = pack_tls_offset(cursor, tls.gap, tls.align);
                cursor = tls.tp_offset + tls.memsz;
                if cursor > bound {
                    return Err(format!(
                        "{name}: dlopen'd TLS block does not fit in the reserved surplus",
                    ));
                }
                let src = &img.file[tls.offset as usize..(tls.offset + tls.filesz) as usize];
                mem.copy_to(self.tp + tls.tp_offset, src)?;
            }
        }
        let scope = self.group_scope(start);
        let mut skipped = Vec::new();
        let ctx = RelocCtx {
            images: &self.images,
            scope: &scope,
            a: &*a,
            native_base: self.native_base,
            tp: self.tp,
        };
        let (_, ifuncs) = relocate(&ctx, start..end, mem, &mut skipped)?;
        if !skipped.is_empty() {
            return Err(format!(
                "{name}: unsupported relocation type(s) {skipped:?}"
            ));
        }
        // The dlopen hook is the in-process engine's, so its images get the trap patches.
        // Under HVF there is no host trap handler: the vCPU takes `svc` and `mrs
        // tpidr_el0` natively, so the images keep their original instructions.
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        let patch = !crate::hvf::active();
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        let patch = true;
        patch_and_seal(&self.images, start..end, arch, mem, patch)?;
        let inits = init_functions(&self.images, start..end, mem)?.run;
        // Every image in the group gets its map, not just the one the guest named: a map left at 0
        // makes a later `dlopen` report a previous load failure.
        let mut maps = Vec::with_capacity(group.len());
        for i in start..end {
            let (map, _) = build_link_map(&self.images[i], mem)?;
            self.images[i].map = map;
            maps.push(map);
        }
        self.link_into_namespace(&maps, mem)?;
        Ok(Opened {
            handle: self.images[start].map,
            pending: Pending { ifuncs, inits },
            group,
        })
    }

    /// The scope a `dlopen`ed image is relocated and searched in: its own dependency closure first,
    /// then the images the guest started with.
    ///
    /// `RTLD_LOCAL` is what makes this a *new* scope: the library's symbols are visible to itself
    /// and its dependencies, and to nobody else.
    /// Whether any image in `group` uses general-dynamic TLS (see
    /// [`crate::load::image_has_general_dynamic_tls`]).
    fn group_has_general_dynamic_tls(
        &self,
        group: Range<usize>,
        a: &dyn Arch,
    ) -> Result<bool, String> {
        for idx in group {
            if crate::load::image_has_general_dynamic_tls(&self.images[idx], a)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn group_scope(&self, start: usize) -> Scope {
        let group = dependency_closure(&self.images, start);
        Scope::build_over(&self.images, group.into_iter().chain(0..self.global_len))
    }

    /// Append `maps` to `_dl_ns[0]`'s list, in order, so the namespace describes what is loaded.
    /// `_dl_nns` stays 0, so `_dl_fini` still walks nothing.
    pub(crate) fn link_into_namespace(
        &self,
        maps: &[u64],
        mem: &mut dyn Mem,
    ) -> Result<(), String> {
        if self.rtld_global == 0 {
            return Ok(());
        }
        let head = mem.read_u64(self.rtld_global + global::NS0_LOADED)?;
        if head == 0 {
            return Ok(());
        }
        let mut tail = head;
        loop {
            let next = mem.read_u64(tail + linkmap::L_NEXT)?;
            if next == 0 {
                break;
            }
            tail = next;
        }
        let mut n = mem.read_u32(self.rtld_global + global::NS0_NLOADED)?;
        for &map in maps.iter().filter(|&&m| m != 0) {
            mem.write_u64(tail + linkmap::L_NEXT, map)?;
            mem.write_u64(map + linkmap::L_PREV, tail)?;
            tail = map;
            n += 1;
        }
        mem.write_u32(self.rtld_global + global::NS0_NLOADED, n)?;
        Ok(())
    }

    /// The address `name` resolves to, as seen through `handle`, and its symbol type: an
    /// `STT_GNU_IFUNC` answer is the resolver, which the caller must call.
    ///
    /// The two non-`RTLD_DEFAULT` arms would rebuild a `Scope` from every dynsym of every
    /// image in it (~3700 hash inserts per `dlsym` against glibc), so each is cached —
    /// per handle, per `RTLD_NEXT` caller — and the caches are cleared by `dlopen`.
    pub(crate) fn sym(
        &mut self,
        handle: u64,
        name: &str,
        caller: u64,
    ) -> Result<(u64, u8), String> {
        let found = match handle {
            RTLD_DEFAULT => self.global.lookup(&self.images, None, name, None),
            RTLD_NEXT => {
                let from = self.image_containing(caller).ok_or_else(|| {
                    format!("dlsym(RTLD_NEXT, {name}): the caller {caller:#x} is in no image")
                })?;
                // Everything loaded after the caller, in load order.
                if !self.next_scopes.contains_key(&from) {
                    let scope = Scope::build_over(&self.images, from + 1..self.images.len());
                    self.next_scopes.insert(from, scope);
                }
                self.next_scopes[&from].lookup(&self.images, None, name, None)
            }
            _ => {
                let idx = self.image_of_handle(handle)?;
                if !self.handle_scopes.contains_key(&handle) {
                    let scope = self.group_scope(idx);
                    self.handle_scopes.insert(handle, scope);
                }
                self.handle_scopes[&handle].lookup(&self.images, None, name, None)
            }
        };
        found
            .map(|(owner, si)| {
                let img = &self.images[owner];
                let s = &img.dynsyms()[si];
                (img.bias + s.value, s.stype)
            })
            .ok_or_else(|| format!("dlsym: symbol '{name}' not found"))
    }

    pub(crate) fn image_of_handle(&self, handle: u64) -> Result<usize, String> {
        self.images
            .iter()
            .position(|i| i.map != 0 && i.map == handle)
            .ok_or_else(|| format!("{handle:#x} is not a handle cold handed out"))
    }

    /// The image whose segments contain `addr`, which is how `RTLD_NEXT` finds the caller.
    pub(crate) fn image_containing(&self, addr: u64) -> Option<usize> {
        self.images.iter().position(|i| {
            let start = i.bias + i.min_vaddr();
            addr >= start && addr < start + i.span()
        })
    }

    /// `dlclose(handle)`: cold never unloads, so this only checks the handle. Unloading means
    /// removing symbols other libraries may have bound to, so cold takes the `RTLD_NODELETE` answer
    /// for every library.
    pub(crate) fn close(&mut self, handle: u64) -> Result<(), String> {
        self.image_of_handle(handle).map(|_| ())
    }

    /// `dlerror()`: the last message, once.
    pub(crate) fn take_error(&mut self, mem: &mut dyn Mem) -> u64 {
        if self.error.is_none() {
            return 0;
        }
        if self.error_buf == 0 {
            match mem.alloc(DLERROR_BUF_LEN as usize) {
                Ok(at) => self.error_buf = at,
                // The message stays for the next call: losing it leaves a failure unexplained.
                Err(_) => return 0,
            }
        }
        let Some(msg) = self.error.take() else {
            return 0;
        };
        let bytes = &msg.as_bytes()[..msg.len().min(DLERROR_BUF_LEN as usize - 1)];
        if mem.copy_to(self.error_buf, bytes).is_err()
            || mem
                .write_u8(self.error_buf + bytes.len() as u64, 0)
                .is_err()
        {
            return 0;
        }
        self.error_buf
    }
}

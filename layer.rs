//! The layer-based filesystem core: the [`Layer`] trait, [`LayerStack`], the disk layer with
//! overlay tombstones, the `--layer SPEC` parser, and the stack's guest-path resolution.
//!
//! Layers speak Linux errno ([`LErr`]) and take absolute, normalized guest paths as byte
//! slices. The one non-obvious contract: the runtime never calls a layer method from inside
//! the SIGTRAP handler — every call goes through a `BlockingOp`'s `perform` with the runtime
//! lock dropped, so even a 9p layer is safe. Tombstones live in one `.cold.meta.json` at the
//! RW layer's root, written atomically on every mutating change.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::p9client::P9ClientLayer;
use crate::procfs::ProcLayer;
use crate::runtime::{
    canonical, host_open_flags, linux_errno, next_component, strip_nul, walk, GUEST_PATH_MAX,
    LINUX_EBADF, LINUX_EEXIST, LINUX_EINVAL, LINUX_EIO, LINUX_EISDIR, LINUX_ELOOP,
    LINUX_ENAMETOOLONG, LINUX_ENOENT, LINUX_ENOTDIR, LINUX_ENOTSUP, LINUX_EROFS, LINUX_EXDEV,
    LINUX_O_ACCMODE, LINUX_O_CREAT, LINUX_O_DIRECTORY, LINUX_O_NOFOLLOW, LINUX_O_RDONLY,
    LINUX_O_TRUNC, LINUX_O_WRONLY, READ_CHUNK, SEEK_CUR, SEEK_END, SEEK_SET,
};
use crate::sys;

/// A Linux errno, the same channel the syscall layer already uses.
pub type LErr = u64;

/// Linux-shaped stat: the common currency between layers and `write_stat`. Fields mirror the
/// Linux `struct stat` subset cold fills today.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayerStat {
    /// Includes the S_IFMT bits (S_IFDIR etc.).
    pub mode: u32,
    pub size: u64,
    pub ino: u64,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    pub rdev: u64,
}

/// One directory entry: a single component, no NUL, no '/'.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEnt {
    pub name: Vec<u8>,
    /// Linux `d_type` (DT_DIR / DT_REG / DT_LNK …).
    pub kind: u8,
    pub ino: u64,
}

/// Which attributes `set_attr` may change; mirrors 9P2000.L setattr `valid` bits.
#[derive(Clone, Debug, Default)]
pub struct SetAttr {
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: Option<u64>,
    pub mtime: Option<i64>,
    pub atime: Option<i64>,
}

/// An open file on some layer. `Box`ed because a layer may be remote (9p) or synthetic (proc)
/// and needs its own state.
pub trait FileHandle: Send + Sync {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, LErr>;
    fn write(&mut self, buf: &[u8]) -> Result<usize, LErr>;
    fn lseek(&mut self, off: i64, whence: i32) -> Result<u64, LErr>;
    fn stat(&self) -> Result<LayerStat, LErr>;
    // close = drop
}

/// One filesystem layer. Paths are absolute, guest-style, '/'-separated, NUL-free byte slices,
/// already normalized by the stack (no `.`/`..`); each layer resolves them against its own root
/// and must keep them confined (the disk layer re-roots under its base dir exactly like
/// `FsRoot::walk` does today). All methods are sync. The runtime calls every method from a
/// `BlockingOp`'s `perform`, with no lock held (see the module doc), so a layer may allocate
/// and block — a 9p layer does both on every call.
pub trait Layer: Send + Sync {
    fn name(&self) -> &'static str;
    /// Whether this layer accepts mutations at all (per-layer RO/RW config).
    fn writable(&self) -> bool;

    // ---- metadata ----
    fn stat(&self, path: &[u8], follow_last: bool) -> Result<LayerStat, LErr>;
    fn readlink(&self, path: &[u8], out: &mut [u8]) -> Result<usize, LErr>;

    // ---- directory listing ----
    fn read_dir(&self, path: &[u8]) -> Result<Vec<DirEnt>, LErr>;

    // ---- open/create ----
    /// `flags` are Linux `O_*` bits (the disk layer maps them via the shared `host_open_flags`).
    fn open(&self, path: &[u8], flags: u32, mode: u32) -> Result<Box<dyn FileHandle>, LErr>;

    /// Whether `path` is deleted in this layer (an overlay tombstone). The stack answers ENOENT
    /// for a tombstoned path before any lower layer can hit. Layers without tombstones (proc,
    /// a plain RO disk layer) take the default.
    fn tombstoned(&self, path: &[u8]) -> bool {
        let _ = path;
        false
    }

    // ---- mutations: default impl returns EROFS, so a RO layer needs no code ----
    fn mkdir(&self, path: &[u8], mode: u32) -> Result<(), LErr> {
        let _ = (path, mode);
        Err(LINUX_EROFS)
    }
    fn unlink(&self, path: &[u8], dir: bool) -> Result<(), LErr> {
        let _ = (path, dir);
        Err(LINUX_EROFS)
    }
    fn rename(&self, old: &[u8], new: &[u8]) -> Result<(), LErr> {
        let _ = (old, new);
        Err(LINUX_EROFS)
    }
    fn symlink(&self, target: &[u8], path: &[u8]) -> Result<(), LErr> {
        let _ = (target, path);
        Err(LINUX_EROFS)
    }
    fn link(&self, old: &[u8], new: &[u8]) -> Result<(), LErr> {
        let _ = (old, new);
        Err(LINUX_EROFS)
    }
    fn set_attr(&self, path: &[u8], attr: &SetAttr) -> Result<(), LErr> {
        let _ = (path, attr);
        Err(LINUX_EROFS)
    }
    fn mknod(&self, path: &[u8], mode: u32, dev: u64) -> Result<(), LErr> {
        let _ = (path, mode, dev);
        Err(LINUX_EROFS)
    }
    // ---- xattr: reads answer ENOTSUP, mutations EROFS, until a layer implements them ----
    fn getxattr(&self, path: &[u8], name: &[u8], out: &mut [u8]) -> Result<usize, LErr> {
        let _ = (path, name, out);
        Err(LINUX_ENOTSUP)
    }
    fn listxattr(&self, path: &[u8], out: &mut [u8]) -> Result<usize, LErr> {
        let _ = (path, out);
        Err(LINUX_ENOTSUP)
    }
    /// `options` are Darwin's xattr options, translated by the caller.
    fn setxattr(&self, path: &[u8], name: &[u8], value: &[u8], options: i32) -> Result<(), LErr> {
        let _ = (path, name, value, options);
        Err(LINUX_EROFS)
    }
    fn removexattr(&self, path: &[u8], name: &[u8]) -> Result<(), LErr> {
        let _ = (path, name);
        Err(LINUX_EROFS)
    }
}

/// `flags` bits that make an `open` a mutation: a non-`O_RDONLY` access mode (O_RDONLY is 0)
/// plus `O_CREAT`/`O_TRUNC`. Shared with the non-disk layers (proc), which refuse them.
pub(crate) const MUTATING_OPEN_MASK: u64 = LINUX_O_ACCMODE | LINUX_O_CREAT | LINUX_O_TRUNC;

/// Linux `O_PATH` (aarch64 `0o10000000`): a path-only descriptor. It lives here rather than
/// with the other `O_*` constants in `runtime` because only the layer stack interprets it —
/// the legacy view passes flags to the host, which has no `O_PATH`.
pub(crate) const LINUX_O_PATH: u32 = 0o1000_0000;

/// The handle an `O_PATH` open returns: the entry's stat and a cursor, nothing else. Linux
/// answers EBADF for read/write on a path-only descriptor, and no file is opened behind it.
pub(crate) struct PathHandle {
    st: LayerStat,
    pos: u64,
}

impl PathHandle {
    pub(crate) fn new(st: LayerStat) -> PathHandle {
        PathHandle { st, pos: 0 }
    }
}

impl FileHandle for PathHandle {
    fn read(&mut self, _buf: &mut [u8]) -> Result<usize, LErr> {
        Err(LINUX_EBADF)
    }
    fn write(&mut self, _buf: &[u8]) -> Result<usize, LErr> {
        Err(LINUX_EBADF)
    }
    fn lseek(&mut self, off: i64, whence: i32) -> Result<u64, LErr> {
        let len = self.st.size as i64;
        let new = match whence {
            SEEK_SET => off,
            SEEK_CUR => self.pos as i64 + off,
            SEEK_END => len + off,
            _ => return Err(LINUX_EINVAL),
        };
        if new < 0 {
            return Err(LINUX_EINVAL);
        }
        self.pos = new as u64;
        Ok(self.pos)
    }
    fn stat(&self) -> Result<LayerStat, LErr> {
        Ok(self.st.clone())
    }
}

/// `dir` + "/" + `name`, with the root collapsing to a single slash.
fn child_path(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut p = dir.to_vec();
    if p != b"/" {
        p.push(b'/');
    }
    p.extend_from_slice(name);
    p
}

/// A stack of layers, index 0 = top: the first layer whose `stat` succeeds provides the entry,
/// and every mutation is routed to the first layer with `writable() == true`.
pub struct LayerStack {
    layers: Vec<Box<dyn Layer>>,
    /// The guest's working directory as a normalized absolute guest path (`/` at the root).
    /// Only the syscall layer's view uses it — a `cold-9p` server never sets it — but the
    /// walk needs a cwd for relative paths, so it lives here.
    cwd: Vec<u8>,
}

/// The guest's cwd a fresh stack starts with.
const ROOT_CWD: &[u8] = b"/";

impl LayerStack {
    pub fn new(layers: Vec<Box<dyn Layer>>) -> LayerStack {
        LayerStack {
            layers,
            cwd: ROOT_CWD.to_vec(),
        }
    }

    /// Build a stack from parsed `--layer` specs, in stack order (first spec = topmost).
    pub fn from_specs(specs: &[LayerSpec]) -> Result<LayerStack, String> {
        let mut layers: Vec<Box<dyn Layer>> = Vec::with_capacity(specs.len());
        for spec in specs {
            match spec {
                LayerSpec::Proc => {
                    layers.push(Box::new(ProcLayer::new()));
                }
                LayerSpec::NinePUnix { socket, writable } => {
                    let sock = String::from_utf8_lossy(socket).into_owned();
                    let layer = P9ClientLayer::connect_unix(&sock)
                        .map_err(|e| format!("9p:unix:{sock}: {e}"))?
                        .with_writable(*writable);
                    layers.push(Box::new(layer));
                }
                LayerSpec::NinePTcp {
                    host,
                    port,
                    writable,
                } => {
                    let host = String::from_utf8_lossy(host).into_owned();
                    let layer = P9ClientLayer::connect_tcp(&host, *port)
                        .map_err(|e| format!("9p:tcp:{host}:{port}: {e}"))?
                        .with_writable(*writable);
                    layers.push(Box::new(layer));
                }
                LayerSpec::Dir { path, writable } => {
                    layers.push(Box::new(DiskLayer::new(path, *writable)?));
                }
                LayerSpec::Overlay { base, rw } => {
                    // The RW upper goes on top of the read-only base.
                    layers.push(Box::new(DiskLayer::new(rw, true)?));
                    layers.push(Box::new(DiskLayer::new(base, false)?));
                }
            }
        }
        Ok(LayerStack {
            layers,
            cwd: ROOT_CWD.to_vec(),
        })
    }

    pub fn layers(&self) -> &[Box<dyn Layer>] {
        &self.layers
    }

    /// The guest's working directory as a normalized absolute guest path.
    pub fn guest_cwd(&self) -> &[u8] {
        &self.cwd
    }

    /// Record the guest's working directory; `path` is already normalized and absolute.
    pub fn set_guest_cwd(&mut self, path: &[u8]) {
        self.cwd = path.to_vec();
    }

    /// Normalize a raw guest path into `out` as an absolute, symlink-resolved, NUL-terminated
    /// guest path (returning the NUL index); `..` is clamped at the guest root, and symlink
    /// probes go to [`LayerStack::readlink`] so a link can never escape the stack. The walk
    /// allocates nothing but may hit a remote layer, so only call it from a `BlockingOp`.
    pub fn resolve(
        &self,
        path: &[u8],
        base: Option<&[u8]>,
        follow_last: bool,
        out: &mut [u8],
    ) -> Result<usize, LErr> {
        let path = strip_nul(path);
        let follow_last = follow_last || path.last() == Some(&b'/');
        let cwd = base.unwrap_or(&self.cwd);
        walk(path, b"/", cwd, 1, follow_last, out, &mut |p, target| {
            // The walk NUL-terminates the path it probes; the layers take NUL-free paths.
            let n = p.len() - 1;
            self.readlink(&p[..n], target)
        })
    }

    /// Top-down first hit, with a tombstone in any layer above the hit answering ENOENT first.
    pub fn stat(&self, path: &[u8], follow_last: bool) -> Result<LayerStat, LErr> {
        for layer in &self.layers {
            if layer.tombstoned(path) {
                return Err(LINUX_ENOENT);
            }
            if let Ok(st) = layer.stat(path, follow_last) {
                return Ok(st);
            }
        }
        Err(LINUX_ENOENT)
    }

    /// Same first-hit rule as [`LayerStack::stat`].
    pub fn readlink(&self, path: &[u8], out: &mut [u8]) -> Result<usize, LErr> {
        for layer in &self.layers {
            if layer.tombstoned(path) {
                return Err(LINUX_ENOENT);
            }
            if let Ok(n) = layer.readlink(path, out) {
                return Ok(n);
            }
        }
        Err(LINUX_ENOENT)
    }

    /// The merged view of a directory: the union of every layer's entries, a tombstoned name
    /// hidden, and the topmost layer winning per name (overlay semantics). The directory
    /// itself must exist in some layer and not be tombstoned above the first layer that has
    /// it; a layer that has a non-directory at `path` shadows lower ones (ENOTDIR). The
    /// result is sorted by name, so listings are deterministic. Used by both getdents64 and the
    /// 9p server's `Treaddir`.
    pub fn read_dir(&self, path: &[u8]) -> Result<Vec<DirEnt>, LErr> {
        let mut merged = BTreeMap::new();
        let mut found = false;
        for (i, layer) in self.layers.iter().enumerate() {
            if layer.tombstoned(path) {
                // A tombstone deletes the directory from every layer below it; above the
                // first layer that has it, it is inert (the hit shadows it).
                if !found {
                    return Err(LINUX_ENOENT);
                }
                break;
            }
            match layer.read_dir(path) {
                Ok(ents) => {
                    found = true;
                    for e in ents {
                        // Hidden when a layer above the provider tombstoned the child.
                        if self.layers[..i]
                            .iter()
                            .any(|l| l.tombstoned(&child_path(path, &e.name)))
                        {
                            continue;
                        }
                        merged.entry(e.name.clone()).or_insert(e); // topmost layer wins
                    }
                }
                Err(LINUX_ENOENT) => continue,
                Err(e) => return Err(e),
            }
        }
        if !found {
            return Err(LINUX_ENOENT);
        }
        Ok(merged.into_values().collect())
    }

    /// An `O_PATH` open is a path-only descriptor: the stack stats the resolved path
    /// (first-hit, tombstone-aware) and returns a handle with no file behind it. Linux
    /// ignores every other flag when `O_PATH` is set — `O_CREAT` included — so this branch
    /// comes before the mutating-open routing, and no copy-up can happen.
    /// A read-only open follows the first-hit rule; a mutating open (write access, `O_CREAT`,
    /// `O_TRUNC`) goes to the first writable layer, never to a lower one — with copy-up when
    /// the entry exists only below (see [`LayerStack::open_mutating`]).
    pub fn open(&self, path: &[u8], flags: u32, mode: u32) -> Result<Box<dyn FileHandle>, LErr> {
        if flags & LINUX_O_PATH != 0 {
            let st = self.stat(path, flags & LINUX_O_NOFOLLOW as u32 == 0)?;
            if flags & LINUX_O_DIRECTORY as u32 != 0
                && st.mode & sys::S_IFMT as u32 != sys::S_IFDIR as u32
            {
                return Err(LINUX_ENOTDIR);
            }
            return Ok(Box::new(PathHandle::new(st)));
        }
        if u64::from(flags) & MUTATING_OPEN_MASK != 0 {
            let w = self.first_writable().ok_or(LINUX_EROFS)?;
            return self.open_mutating(path, flags, mode, w);
        }
        for layer in &self.layers {
            if layer.tombstoned(path) {
                return Err(LINUX_ENOENT);
            }
            if let Ok(h) = layer.open(path, flags, mode) {
                return Ok(h);
            }
        }
        Err(LINUX_ENOENT)
    }

    // ---- mutations: all routed to the first writable layer ----
    pub fn mkdir(&self, path: &[u8], mode: u32) -> Result<(), LErr> {
        self.first_writable().ok_or(LINUX_EROFS)?.mkdir(path, mode)
    }
    pub fn unlink(&self, path: &[u8], dir: bool) -> Result<(), LErr> {
        self.first_writable().ok_or(LINUX_EROFS)?.unlink(path, dir)
    }
    pub fn rename(&self, old: &[u8], new: &[u8]) -> Result<(), LErr> {
        let w = self.first_writable().ok_or(LINUX_EROFS)?;
        match w.rename(old, new) {
            Ok(()) => Ok(()),
            // The source may live only in a lower layer: copy it up as `new`, then delete
            // (tombstone) `old`. Copy first, so a failure cannot lose the data.
            Err(LINUX_ENOENT) => {
                let st = self.stat(old, false)?;
                self.copy_entry(old, new, &st, w)?;
                w.unlink(old, false)
            }
            Err(e) => Err(e),
        }
    }
    pub fn symlink(&self, target: &[u8], path: &[u8]) -> Result<(), LErr> {
        self.first_writable()
            .ok_or(LINUX_EROFS)?
            .symlink(target, path)
    }
    pub fn link(&self, old: &[u8], new: &[u8]) -> Result<(), LErr> {
        let w = self.first_writable().ok_or(LINUX_EROFS)?;
        match w.link(old, new) {
            Ok(()) => Ok(()),
            // A hard link across layers is a copy (the two files then diverge, as a
            // cross-device link would not — noted in the design's edge cases).
            Err(LINUX_ENOENT) => {
                let st = self.stat(old, false)?;
                self.copy_entry(old, new, &st, w)
            }
            Err(e) => Err(e),
        }
    }
    pub fn set_attr(&self, path: &[u8], attr: &SetAttr) -> Result<(), LErr> {
        self.first_writable()
            .ok_or(LINUX_EROFS)?
            .set_attr(path, attr)
    }

    /// `mknod` creates the node in the first writable layer, like `mkdir`.
    pub fn mknod(&self, path: &[u8], mode: u32, dev: u64) -> Result<(), LErr> {
        self.first_writable()
            .ok_or(LINUX_EROFS)?
            .mknod(path, mode, dev)
    }

    /// xattr reads use the same first-hit rule as [`LayerStack::stat`].
    pub fn getxattr(&self, path: &[u8], name: &[u8], out: &mut [u8]) -> Result<usize, LErr> {
        for layer in &self.layers {
            if layer.tombstoned(path) {
                return Err(LINUX_ENOENT);
            }
            if layer.stat(path, false).is_ok() {
                return layer.getxattr(path, name, out);
            }
        }
        Err(LINUX_ENOENT)
    }

    /// As `getxattr`.
    pub fn listxattr(&self, path: &[u8], out: &mut [u8]) -> Result<usize, LErr> {
        for layer in &self.layers {
            if layer.tombstoned(path) {
                return Err(LINUX_ENOENT);
            }
            if layer.stat(path, false).is_ok() {
                return layer.listxattr(path, out);
            }
        }
        Err(LINUX_ENOENT)
    }

    /// xattr mutations land in the first writable layer, copying the file up first when it
    /// exists only in a lower layer (as overlayfs does).
    pub fn setxattr(
        &self,
        path: &[u8],
        name: &[u8],
        value: &[u8],
        options: i32,
    ) -> Result<(), LErr> {
        let w = self.first_writable().ok_or(LINUX_EROFS)?;
        match w.setxattr(path, name, value, options) {
            Ok(()) => Ok(()),
            Err(LINUX_ENOENT) => {
                let st = self.stat(path, false)?;
                self.copy_entry(path, path, &st, w)?;
                w.setxattr(path, name, value, options)
            }
            Err(e) => Err(e),
        }
    }

    /// As `setxattr`.
    pub fn removexattr(&self, path: &[u8], name: &[u8]) -> Result<(), LErr> {
        let w = self.first_writable().ok_or(LINUX_EROFS)?;
        match w.removexattr(path, name) {
            Ok(()) => Ok(()),
            Err(LINUX_ENOENT) => {
                let st = self.stat(path, false)?;
                self.copy_entry(path, path, &st, w)?;
                w.removexattr(path, name)
            }
            Err(e) => Err(e),
        }
    }

    fn first_writable(&self) -> Option<&dyn Layer> {
        self.layers.iter().find(|l| l.writable()).map(|l| &**l)
    }

    /// A mutating `open` in the first writable layer `w`, with copy-up: when `w` has no entry
    /// at `path` but a lower layer does, the file is copied up (mode preserved) *before* the
    /// open — with `O_CREAT` the upper would otherwise create an empty file shadowing the
    /// lower one. With `O_CREAT`, a parent directory that exists only below is created in `w`
    /// first, so creating a file in a base-only directory works. A path that exists nowhere
    /// is left to `w.open`, which answers ENOENT.
    fn open_mutating(
        &self,
        path: &[u8],
        flags: u32,
        mode: u32,
        w: &dyn Layer,
    ) -> Result<Box<dyn FileHandle>, LErr> {
        if w.stat(path, false).is_err() {
            match self.stat(path, false) {
                Ok(st) => {
                    let kind = st.mode & sys::S_IFMT as u32;
                    if kind == sys::S_IFDIR as u32 {
                        return Err(LINUX_EISDIR);
                    }
                    if kind != sys::S_IFREG as u32 {
                        // `O_NOFOLLOW` write on a symlink is ELOOP, as on Linux.
                        return Err(LINUX_ELOOP);
                    }
                    self.copy_entry(path, path, &st, w)?;
                }
                Err(LINUX_ENOENT) => {
                    if flags & LINUX_O_CREAT as u32 != 0 {
                        // The parent may exist only below; copy the directory up.
                        let _ = self.ensure_parents(w, path);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        w.open(path, flags, mode)
    }

    /// Copy one entry (a regular file, or a symlink recreated as a link) from wherever the
    /// stack finds it (`src`) to `dst` in the writable layer `w`. A directory tree is not a
    /// cheap copy: `EXDEV`, the honest cross-device answer.
    fn copy_entry(
        &self,
        src: &[u8],
        dst: &[u8],
        st: &LayerStat,
        w: &dyn Layer,
    ) -> Result<(), LErr> {
        let kind = st.mode & sys::S_IFMT as u32;
        if kind == sys::S_IFLNK as u32 {
            let mut buf = [0u8; GUEST_PATH_MAX];
            let n = self.readlink(src, &mut buf)?;
            return w.symlink(&buf[..n], dst);
        }
        if kind != sys::S_IFREG as u32 {
            return Err(LINUX_EXDEV);
        }
        self.copy_file(src, dst, st, w)
    }

    /// Copy the regular file `src` to `dst` in the writable layer `w`, preserving `st`'s
    /// permission bits (the create mode is umask-masked on the host, so `set_attr` applies
    /// the real one after the copy).
    fn copy_file(&self, src: &[u8], dst: &[u8], st: &LayerStat, w: &dyn Layer) -> Result<(), LErr> {
        self.ensure_parents(w, dst)?;
        let mut src_h = self.open(src, LINUX_O_RDONLY as u32, 0)?;
        let mut data = Vec::new();
        let mut chunk = [0u8; READ_CHUNK];
        loop {
            match src_h.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => data.extend_from_slice(&chunk[..n]),
                Err(e) => return Err(e),
            }
        }
        drop(src_h);
        let perms = st.mode & MODE_PERMS;
        {
            let mut dst_h = w.open(
                dst,
                (LINUX_O_CREAT | LINUX_O_WRONLY | LINUX_O_TRUNC) as u32,
                perms,
            )?;
            let mut at = 0;
            while at < data.len() {
                at += dst_h.write(&data[at..])?;
            }
        }
        w.set_attr(
            dst,
            &SetAttr {
                mode: Some(perms),
                ..SetAttr::default()
            },
        )
    }

    /// Create `path`'s parent directories in the writable layer `w`, when the parent exists
    /// somewhere below (overlay semantics: a base-only directory is copied up on the first
    /// write into it). `Err(LINUX_ENOENT)` when the parent exists nowhere.
    fn ensure_parents(&self, w: &dyn Layer, path: &[u8]) -> Result<(), LErr> {
        let Some(slash) = path.iter().rposition(|&b| b == b'/') else {
            return Ok(());
        };
        if slash == 0 {
            return Ok(()); // the parent is the root, which always exists
        }
        let parent = &path[..slash];
        if self.stat(parent, true).is_err() {
            return Err(LINUX_ENOENT);
        }
        // `mkdir` each ancestor in the upper, ignoring EEXIST; a tombstoned ancestor means the
        // stack view considers the whole subtree deleted, so stop there.
        let mut at = 1usize;
        let mut end = 1usize;
        while let Some(comp) = next_component(parent, &mut at) {
            end += comp.len();
            if w.tombstoned(&parent[..end]) {
                return Err(LINUX_ENOENT);
            }
            match w.mkdir(&parent[..end], DIR_MODE) {
                Ok(()) | Err(LINUX_EEXIST) => {}
                Err(e) => return Err(e),
            }
            end += 1; // the '/' before the next component
        }
        Ok(())
    }
}

/// Permission bits of a mode word: everything but the `S_IFMT` type bits.
pub(crate) const MODE_PERMS: u32 = 0o7777;
/// Mode used for directories created by copy-up (`ensure_parents`).
const DIR_MODE: u32 = 0o755;

/// A stack is itself a layer, so `cold-9p` can serve a whole stack (overlay included) through
/// the same [`Layer`] interface: every method is the stack's inherent first-hit/routing rule.
impl Layer for LayerStack {
    fn name(&self) -> &'static str {
        "stack"
    }

    fn writable(&self) -> bool {
        self.layers.iter().any(|l| l.writable())
    }

    fn stat(&self, path: &[u8], follow_last: bool) -> Result<LayerStat, LErr> {
        LayerStack::stat(self, path, follow_last)
    }

    fn readlink(&self, path: &[u8], out: &mut [u8]) -> Result<usize, LErr> {
        LayerStack::readlink(self, path, out)
    }

    fn read_dir(&self, path: &[u8]) -> Result<Vec<DirEnt>, LErr> {
        LayerStack::read_dir(self, path)
    }

    fn open(&self, path: &[u8], flags: u32, mode: u32) -> Result<Box<dyn FileHandle>, LErr> {
        LayerStack::open(self, path, flags, mode)
    }

    fn mkdir(&self, path: &[u8], mode: u32) -> Result<(), LErr> {
        LayerStack::mkdir(self, path, mode)
    }

    fn unlink(&self, path: &[u8], dir: bool) -> Result<(), LErr> {
        LayerStack::unlink(self, path, dir)
    }

    fn rename(&self, old: &[u8], new: &[u8]) -> Result<(), LErr> {
        LayerStack::rename(self, old, new)
    }

    fn symlink(&self, target: &[u8], path: &[u8]) -> Result<(), LErr> {
        LayerStack::symlink(self, target, path)
    }

    fn link(&self, old: &[u8], new: &[u8]) -> Result<(), LErr> {
        LayerStack::link(self, old, new)
    }

    fn set_attr(&self, path: &[u8], attr: &SetAttr) -> Result<(), LErr> {
        LayerStack::set_attr(self, path, attr)
    }

    fn mknod(&self, path: &[u8], mode: u32, dev: u64) -> Result<(), LErr> {
        LayerStack::mknod(self, path, mode, dev)
    }

    fn getxattr(&self, path: &[u8], name: &[u8], out: &mut [u8]) -> Result<usize, LErr> {
        LayerStack::getxattr(self, path, name, out)
    }

    fn listxattr(&self, path: &[u8], out: &mut [u8]) -> Result<usize, LErr> {
        LayerStack::listxattr(self, path, out)
    }

    fn setxattr(&self, path: &[u8], name: &[u8], value: &[u8], options: i32) -> Result<(), LErr> {
        LayerStack::setxattr(self, path, name, value, options)
    }

    fn removexattr(&self, path: &[u8], name: &[u8]) -> Result<(), LErr> {
        LayerStack::removexattr(self, path, name)
    }
}

/// A host directory served as a layer, re-rooted under `base`. When `writable`, it is an
/// overlay upper: mutations land here and deletions become tombstones in `.cold.meta.json`.
pub struct DiskLayer {
    /// Canonical host base, no trailing slash (except `/` itself).
    base: Vec<u8>,
    writable: bool,
    /// Tombstoned guest paths, sorted; the source of truth, persisted on every change.
    tombstones: Mutex<BTreeSet<Vec<u8>>>,
}

/// Buffer for a re-rooted host path: the canonical base plus a guest path (at most
/// `GUEST_PATH_MAX`), plus a slash and the NUL.
const HOST_PATH_BUF: usize = 2 * GUEST_PATH_MAX + 2;

/// uid/gid value that leaves that id unchanged in `fchownat` (POSIX `-1`).
const ID_UNCHANGED: u32 = u32::MAX;

impl DiskLayer {
    /// Open the host directory `base` as a layer. A missing or non-directory root, or a corrupt
    /// `.cold.meta.json` on a writable layer, is a loud error.
    pub fn new(base: &[u8], writable: bool) -> Result<DiskLayer, String> {
        let base = canonical(base);
        if !PathBuf::from(OsStr::from_bytes(&base)).is_dir() {
            return Err(format!(
                "layer root {} is not a directory",
                String::from_utf8_lossy(&base)
            ));
        }
        let tombstones = if writable {
            load_tombstones(&base)?
        } else {
            BTreeSet::new()
        };
        Ok(DiskLayer {
            base,
            writable,
            tombstones: Mutex::new(tombstones),
        })
    }

    fn require_writable(&self) -> Result<(), LErr> {
        if self.writable {
            Ok(())
        } else {
            Err(LINUX_EROFS)
        }
    }

    /// Re-root a normalized guest path under the base, one component at a time, with `..`
    /// clamped at the base — the same confinement `FsRoot::walk` applies. Writes the
    /// NUL-terminated host path into `out` and returns the index of the NUL.
    fn host_path(&self, guest: &[u8], out: &mut [u8]) -> Result<usize, LErr> {
        let base_len = self.base.len();
        if base_len + 1 > out.len() {
            return Err(LINUX_ENAMETOOLONG);
        }
        out[..base_len].copy_from_slice(&self.base);
        let mut done = base_len;
        out[done] = 0;
        let mut at = 0usize;
        while let Some(comp) = next_component(guest, &mut at) {
            if comp == b"." {
                continue;
            }
            if comp == b".." {
                while done > base_len && out[done - 1] != b'/' {
                    done -= 1;
                }
                if done > base_len {
                    done -= 1;
                }
                continue;
            }
            if done + 1 + comp.len() + 1 > out.len() {
                return Err(LINUX_ENAMETOOLONG);
            }
            if done > 0 && out[done - 1] != b'/' {
                out[done] = b'/';
                done += 1;
            }
            out[done..done + comp.len()].copy_from_slice(comp);
            done += comp.len();
            out[done] = 0;
        }
        Ok(done)
    }

    fn add_tombstone(&self, path: &[u8]) -> Result<(), LErr> {
        let mut set = self.tombstones.lock().unwrap_or_else(|e| e.into_inner());
        if set.insert(path.to_vec()) {
            save_tombstones(&self.base, &set).map_err(|_| LINUX_EIO)?;
        }
        Ok(())
    }

    fn clear_tombstone(&self, path: &[u8]) -> Result<(), LErr> {
        let mut set = self.tombstones.lock().unwrap_or_else(|e| e.into_inner());
        if set.remove(path) {
            save_tombstones(&self.base, &set).map_err(|_| LINUX_EIO)?;
        }
        Ok(())
    }
}

impl Layer for DiskLayer {
    fn name(&self) -> &'static str {
        "dir"
    }

    fn writable(&self) -> bool {
        self.writable
    }

    fn stat(&self, path: &[u8], follow_last: bool) -> Result<LayerStat, LErr> {
        let mut buf = [0u8; HOST_PATH_BUF];
        let n = self.host_path(path, &mut buf)?;
        let flags = if follow_last {
            0
        } else {
            sys::AT_SYMLINK_NOFOLLOW
        };
        let st = sys::fstatat_path_flags(sys::AT_FDCWD, &buf[..=n], flags).map_err(linux_errno)?;
        Ok(layer_stat(&st))
    }

    fn readlink(&self, path: &[u8], out: &mut [u8]) -> Result<usize, LErr> {
        let mut buf = [0u8; HOST_PATH_BUF];
        let n = self.host_path(path, &mut buf)?;
        sys::readlink_at(sys::AT_FDCWD, &buf[..=n], out).map_err(linux_errno)
    }

    fn read_dir(&self, path: &[u8]) -> Result<Vec<DirEnt>, LErr> {
        let mut buf = [0u8; HOST_PATH_BUF];
        let n = self.host_path(path, &mut buf)?;
        let fd = sys::open_at(
            sys::AT_FDCWD,
            &buf[..=n],
            sys::O_RDONLY | sys::O_DIRECTORY,
            0,
        )
        .map_err(linux_errno)?;
        let recs = sys::read_dir(fd).map_err(linux_errno);
        let _ = sys::close_fd(fd);
        let recs = recs?;
        // `sys::read_dir` serializes Linux `linux_dirent64` records; unpack them back.
        let mut out = Vec::new();
        let mut at = 0usize;
        while at + sys::LINUX_DIRENT_HDR <= recs.len() {
            let reclen = u16::from_le_bytes([recs[at + 16], recs[at + 17]]) as usize;
            if reclen < sys::LINUX_DIRENT_HDR + 1 || at + reclen > recs.len() {
                return Err(LINUX_EIO);
            }
            let ino = u64::from_le_bytes(recs[at..at + 8].try_into().unwrap());
            let kind = recs[at + 18];
            let name_start = at + sys::LINUX_DIRENT_HDR;
            let name_end = recs[name_start..at + reclen]
                .iter()
                .position(|&b| b == 0)
                .map(|p| name_start + p)
                .unwrap_or(at + reclen);
            let name = recs[name_start..name_end].to_vec();
            // The layer's own metadata file is not part of the guest's view.
            if !(self.writable && name == META_FILE) {
                out.push(DirEnt { name, kind, ino });
            }
            at += reclen;
        }
        Ok(out)
    }

    fn open(&self, path: &[u8], flags: u32, mode: u32) -> Result<Box<dyn FileHandle>, LErr> {
        if flags & LINUX_O_PATH != 0 {
            // A bare-served disk layer (the 9p server's tests) sees O_PATH directly.
            let st = self.stat(path, flags & LINUX_O_NOFOLLOW as u32 == 0)?;
            if flags & LINUX_O_DIRECTORY as u32 != 0
                && st.mode & sys::S_IFMT as u32 != sys::S_IFDIR as u32
            {
                return Err(LINUX_ENOTDIR);
            }
            return Ok(Box::new(PathHandle::new(st)));
        }
        if u64::from(flags) & MUTATING_OPEN_MASK != 0 {
            self.require_writable()?;
        }
        let mut buf = [0u8; HOST_PATH_BUF];
        let n = self.host_path(path, &mut buf)?;
        let fd = sys::open_at(
            sys::AT_FDCWD,
            &buf[..=n],
            host_open_flags(u64::from(flags)),
            mode as i32,
        )
        .map_err(linux_errno)?;
        if flags & LINUX_O_CREAT as u32 != 0 {
            // Recreating a path removes its tombstone.
            self.clear_tombstone(path)?;
        }
        Ok(Box::new(DiskHandle { fd }))
    }

    fn tombstoned(&self, path: &[u8]) -> bool {
        if !self.writable {
            return false;
        }
        self.tombstones
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(path)
    }

    fn mkdir(&self, path: &[u8], mode: u32) -> Result<(), LErr> {
        self.require_writable()?;
        let mut buf = [0u8; HOST_PATH_BUF];
        let n = self.host_path(path, &mut buf)?;
        sys::mkdir_at(sys::AT_FDCWD, &buf[..=n], mode as u16).map_err(linux_errno)?;
        self.clear_tombstone(path)
    }

    fn unlink(&self, path: &[u8], dir: bool) -> Result<(), LErr> {
        self.require_writable()?;
        let mut buf = [0u8; HOST_PATH_BUF];
        let n = self.host_path(path, &mut buf)?;
        let flag = if dir { sys::AT_REMOVEDIR } else { 0 };
        match sys::unlink_at(sys::AT_FDCWD, &buf[..=n], flag) {
            Ok(()) => {}
            // ENOENT means the entry lives only in a lower layer: the tombstone is the deletion.
            Err(e) if linux_errno(e) == LINUX_ENOENT => {}
            Err(e) => return Err(linux_errno(e)),
        }
        self.add_tombstone(path)
    }

    fn rename(&self, old: &[u8], new: &[u8]) -> Result<(), LErr> {
        self.require_writable()?;
        let mut buf = [0u8; HOST_PATH_BUF];
        let n_old = self.host_path(old, &mut buf)?;
        let old_host = buf[..=n_old].to_vec();
        let n_new = self.host_path(new, &mut buf)?;
        sys::rename_at(sys::AT_FDCWD, &old_host, sys::AT_FDCWD, &buf[..=n_new])
            .map_err(linux_errno)?;
        self.add_tombstone(old)?;
        self.clear_tombstone(new)
    }

    fn symlink(&self, target: &[u8], path: &[u8]) -> Result<(), LErr> {
        self.require_writable()?;
        if target.len() > GUEST_PATH_MAX {
            return Err(LINUX_ENAMETOOLONG);
        }
        let mut tbuf = [0u8; GUEST_PATH_MAX + 1];
        tbuf[..target.len()].copy_from_slice(target);
        let mut buf = [0u8; HOST_PATH_BUF];
        let n = self.host_path(path, &mut buf)?;
        sys::symlink_at(&tbuf[..=target.len()], sys::AT_FDCWD, &buf[..=n]).map_err(linux_errno)?;
        self.clear_tombstone(path)
    }

    fn link(&self, old: &[u8], new: &[u8]) -> Result<(), LErr> {
        self.require_writable()?;
        let mut buf = [0u8; HOST_PATH_BUF];
        let n_old = self.host_path(old, &mut buf)?;
        let old_host = buf[..=n_old].to_vec();
        let n_new = self.host_path(new, &mut buf)?;
        sys::link_at(sys::AT_FDCWD, &old_host, sys::AT_FDCWD, &buf[..=n_new], 0)
            .map_err(linux_errno)?;
        self.clear_tombstone(new)
    }

    fn set_attr(&self, path: &[u8], attr: &SetAttr) -> Result<(), LErr> {
        self.require_writable()?;
        let mut buf = [0u8; HOST_PATH_BUF];
        let n = self.host_path(path, &mut buf)?;
        let host = &buf[..=n];
        if let Some(mode) = attr.mode {
            sys::fchmodat_path(sys::AT_FDCWD, host, mode as u16, 0).map_err(linux_errno)?;
        }
        if attr.uid.is_some() || attr.gid.is_some() {
            let uid = attr.uid.unwrap_or(ID_UNCHANGED);
            let gid = attr.gid.unwrap_or(ID_UNCHANGED);
            sys::fchownat_path(sys::AT_FDCWD, host, uid, gid, 0).map_err(linux_errno)?;
        }
        if let Some(size) = attr.size {
            let fd = sys::open_at(sys::AT_FDCWD, host, sys::O_WRONLY, 0).map_err(linux_errno)?;
            let r = sys::ftruncate_fd(fd, size as i64).map_err(linux_errno);
            let _ = sys::close_fd(fd);
            r?;
        }
        if attr.atime.is_some() || attr.mtime.is_some() {
            let cur = sys::fstatat_path(sys::AT_FDCWD, host).map_err(linux_errno)?;
            let times = [
                sys::Timespec {
                    tv_sec: attr.atime.unwrap_or(cur.st_atimespec.tv_sec),
                    tv_nsec: 0,
                },
                sys::Timespec {
                    tv_sec: attr.mtime.unwrap_or(cur.st_mtimespec.tv_sec),
                    tv_nsec: 0,
                },
            ];
            sys::utimensat_path(sys::AT_FDCWD, host, &times, 0).map_err(linux_errno)?;
        }
        Ok(())
    }

    fn mknod(&self, path: &[u8], mode: u32, dev: u64) -> Result<(), LErr> {
        self.require_writable()?;
        let mut buf = [0u8; HOST_PATH_BUF];
        let n = self.host_path(path, &mut buf)?;
        crate::runtime::mknod_host(sys::AT_FDCWD, &buf[..=n], mode as u64, dev)
            .map_err(|e| e as LErr)
            .and_then(|()| self.clear_tombstone(path))
    }

    fn getxattr(&self, path: &[u8], name: &[u8], out: &mut [u8]) -> Result<usize, LErr> {
        let mut buf = [0u8; HOST_PATH_BUF];
        let n = self.host_path(path, &mut buf)?;
        sys::getxattr_path(&buf[..=n], name, out, 0).map_err(linux_errno)
    }

    fn listxattr(&self, path: &[u8], out: &mut [u8]) -> Result<usize, LErr> {
        let mut buf = [0u8; HOST_PATH_BUF];
        let n = self.host_path(path, &mut buf)?;
        sys::listxattr_path(&buf[..=n], out, 0).map_err(linux_errno)
    }

    fn setxattr(&self, path: &[u8], name: &[u8], value: &[u8], options: i32) -> Result<(), LErr> {
        self.require_writable()?;
        let mut buf = [0u8; HOST_PATH_BUF];
        let n = self.host_path(path, &mut buf)?;
        sys::setxattr_path(&buf[..=n], name, value, options).map_err(linux_errno)
    }

    fn removexattr(&self, path: &[u8], name: &[u8]) -> Result<(), LErr> {
        self.require_writable()?;
        let mut buf = [0u8; HOST_PATH_BUF];
        let n = self.host_path(path, &mut buf)?;
        sys::removexattr_path(&buf[..=n], name, 0).map_err(linux_errno)
    }
}

/// An open file on a disk layer: a host fd behind the [`FileHandle`] trait.
struct DiskHandle {
    fd: i32,
}

impl FileHandle for DiskHandle {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, LErr> {
        sys::read_fd(self.fd, buf).map_err(linux_errno)
    }
    fn write(&mut self, buf: &[u8]) -> Result<usize, LErr> {
        sys::write_fd(self.fd, buf).map_err(linux_errno)
    }
    fn lseek(&mut self, off: i64, whence: i32) -> Result<u64, LErr> {
        // Linux and Darwin number SEEK_SET/CUR/END the same (0/1/2).
        sys::lseek_fd(self.fd, off, whence)
            .map(|p| p as u64)
            .map_err(linux_errno)
    }
    fn stat(&self) -> Result<LayerStat, LErr> {
        sys::fstat_fd(self.fd)
            .map(|st| layer_stat(&st))
            .map_err(linux_errno)
    }
}

impl Drop for DiskHandle {
    fn drop(&mut self) {
        let _ = sys::close_fd(self.fd);
    }
}

/// Darwin's `struct stat` to the layer's Linux-shaped one. The S_IFMT/S_IF* values are the same
/// on both systems, so `st_mode` passes through with its type bits.
fn layer_stat(st: &sys::DarwinStat) -> LayerStat {
    LayerStat {
        mode: u32::from(st.st_mode),
        size: st.st_size.max(0) as u64,
        ino: st.st_ino,
        nlink: u32::from(st.st_nlink),
        uid: st.st_uid,
        gid: st.st_gid,
        atime: st.st_atimespec.tv_sec,
        mtime: st.st_mtimespec.tv_sec,
        ctime: st.st_ctimespec.tv_sec,
        rdev: st.st_rdev as u64,
    }
}

// ---------------------------------------------------------------------------
// Overlay tombstones: `.cold.meta.json` at the RW layer's root.
// ---------------------------------------------------------------------------

/// The tombstone file at an RW layer's root, and its atomic-write temp name.
const META_FILE: &[u8] = b".cold.meta.json";
const META_TMP_FILE: &[u8] = b".cold.meta.json.tmp";
/// The JSON object's keys and the only format version this parser accepts. Future formats add
/// fields under a new `version`; refusing them loudly is what makes the field meaningful.
const META_KEY_VERSION: &[u8] = b"version";
const META_KEY_TOMBSTONES: &[u8] = b"tombstones";
const META_VERSION: u64 = 1;

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

fn meta_path(base: &[u8], name: &[u8]) -> PathBuf {
    PathBuf::from(OsStr::from_bytes(base)).join(OsStr::from_bytes(name))
}

/// Load the tombstone set of the RW layer rooted at `base`. Missing file = empty set; a corrupt
/// file is a loud error, never silently ignored.
fn load_tombstones(base: &[u8]) -> Result<BTreeSet<Vec<u8>>, String> {
    let path = meta_path(base, META_FILE);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    meta_from_json(&bytes).map_err(|e| format!("corrupt {}: {e}", path.display()))
}

/// Persist the set atomically: write the temp file, then rename over the real one.
fn save_tombstones(base: &[u8], set: &BTreeSet<Vec<u8>>) -> Result<(), String> {
    let tmp = meta_path(base, META_TMP_FILE);
    let dst = meta_path(base, META_FILE);
    std::fs::write(&tmp, meta_to_json(set))
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &dst)
        .map_err(|e| format!("cannot rename {} to {}: {e}", tmp.display(), dst.display()))?;
    Ok(())
}

/// Serialize the set as `{"version":1,"tombstones":["/a/b",...]}`, sorted (the set's order).
fn meta_to_json(set: &BTreeSet<Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"{\"");
    out.extend_from_slice(META_KEY_VERSION);
    out.extend_from_slice(b"\":");
    out.extend_from_slice(META_VERSION.to_string().as_bytes());
    out.extend_from_slice(b",\"");
    out.extend_from_slice(META_KEY_TOMBSTONES);
    out.extend_from_slice(b"\":[");
    let mut first = true;
    for path in set {
        if !first {
            out.push(b',');
        }
        first = false;
        json_escape(&mut out, path);
    }
    out.extend_from_slice(b"]}");
    out
}

/// Append `s` as a JSON string. Bytes >= 0x20 pass through raw (UTF-8 is valid in JSON strings);
/// `"`, `\` and the C0 controls are escaped.
fn json_escape(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'"');
    for &b in s {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            b if b < 0x20 => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX_DIGITS[(b >> 4) as usize]);
                out.push(HEX_DIGITS[(b & 0xf) as usize]);
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

/// Parse exactly the shape `meta_to_json` writes. Anything else — wrong version, unknown field,
/// trailing bytes, bad escape — is an error.
fn meta_from_json(bytes: &[u8]) -> Result<BTreeSet<Vec<u8>>, String> {
    let mut r = JsonReader::new(bytes);
    r.skip_ws();
    r.expect(b'{')?;
    let mut version = None;
    let mut tombstones = None;
    r.skip_ws();
    if r.peek() == Some(b'}') {
        r.at += 1;
    } else {
        loop {
            r.skip_ws();
            let key = r.parse_string()?;
            r.skip_ws();
            r.expect(b':')?;
            r.skip_ws();
            if key == META_KEY_VERSION {
                version = Some(r.parse_u64()?);
            } else if key == META_KEY_TOMBSTONES {
                tombstones = Some(r.parse_string_array()?);
            } else {
                return Err(format!(
                    "unsupported field \"{}\"",
                    String::from_utf8_lossy(&key)
                ));
            }
            r.skip_ws();
            match r.next() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err(format!("expected ',' or '}}' at byte {}", r.at)),
            }
        }
    }
    r.skip_ws();
    if r.at != bytes.len() {
        return Err(format!("trailing bytes at byte {}", r.at));
    }
    match (version, tombstones) {
        (Some(META_VERSION), Some(paths)) => Ok(paths.into_iter().collect()),
        (Some(v), _) => Err(format!("unsupported tombstone file version {v}")),
        (None, _) => Err("missing \"version\" field".into()),
    }
}

/// A minimal cursor over the JSON bytes: just enough for the tombstone file's shape.
struct JsonReader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> JsonReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        JsonReader { bytes, at: 0 }
    }

    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek();
        if b.is_some() {
            self.at += 1;
        }
        b
    }

    fn expect(&mut self, b: u8) -> Result<(), String> {
        match self.next() {
            Some(c) if c == b => Ok(()),
            _ => Err(format!("expected {:?} at byte {}", b as char, self.at)),
        }
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.at;
        let mut v: u64 = 0;
        while let Some(d) = self.peek().filter(|b| b.is_ascii_digit()) {
            v = v
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(d - b'0')))
                .ok_or_else(|| format!("number overflow at byte {}", self.at))?;
            self.at += 1;
        }
        if self.at == start {
            Err(format!("expected a number at byte {}", self.at))
        } else {
            Ok(v)
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut v: u16 = 0;
        for _ in 0..4 {
            let d = self
                .next()
                .ok_or_else(|| format!("truncated \\u at byte {}", self.at))?;
            let d = (d as char)
                .to_digit(16)
                .ok_or_else(|| format!("bad hex digit at byte {}", self.at))?;
            v = v * 16 + d as u16;
        }
        Ok(v)
    }

    fn parse_string(&mut self) -> Result<Vec<u8>, String> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            match self.next() {
                None => return Err(format!("unterminated string at byte {}", self.at)),
                Some(b'"') => return Ok(out),
                Some(b'\\') => match self.next() {
                    Some(b'"') => out.push(b'"'),
                    Some(b'\\') => out.push(b'\\'),
                    Some(b'/') => out.push(b'/'),
                    Some(b'b') => out.push(0x08),
                    Some(b'f') => out.push(0x0c),
                    Some(b'n') => out.push(b'\n'),
                    Some(b'r') => out.push(b'\r'),
                    Some(b't') => out.push(b'\t'),
                    Some(b'u') => {
                        let hi = self.parse_hex4()?;
                        let cp = if (0xd800..0xdc00).contains(&hi) {
                            self.expect(b'\\')?;
                            self.expect(b'u')?;
                            let lo = self.parse_hex4()?;
                            if !(0xdc00..0xe000).contains(&lo) {
                                return Err(format!("bad surrogate pair at byte {}", self.at));
                            }
                            0x1_0000 + ((u32::from(hi) - 0xd800) << 10) + (u32::from(lo) - 0xdc00)
                        } else if (0xdc00..0xe000).contains(&hi) {
                            return Err(format!("lone surrogate at byte {}", self.at));
                        } else {
                            u32::from(hi)
                        };
                        let c = char::from_u32(cp)
                            .ok_or_else(|| format!("bad code point at byte {}", self.at))?;
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                    }
                    _ => return Err(format!("bad escape at byte {}", self.at)),
                },
                Some(b) if b < 0x20 => {
                    return Err(format!("raw control byte {b:#x} at byte {}", self.at))
                }
                Some(b) => out.push(b),
            }
        }
    }

    fn parse_string_array(&mut self) -> Result<Vec<Vec<u8>>, String> {
        self.expect(b'[')?;
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(out);
        }
        loop {
            self.skip_ws();
            out.push(self.parse_string()?);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b']') => return Ok(out),
                _ => return Err(format!("expected ',' or ']' at byte {}", self.at)),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The `--layer SPEC` parser.
// ---------------------------------------------------------------------------

/// One `--layer SPEC`, parsed by [`parse_layer_spec`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LayerSpec {
    /// `proc`: the synthetic /proc layer (procfs.rs).
    Proc,
    /// `dir:PATH[:ro|:rw]` (default ro): a host directory layer.
    Dir { path: Vec<u8>, writable: bool },
    /// `overlay:BASE:RW`: a read-only base with an RW upper carrying the tombstones.
    Overlay { base: Vec<u8>, rw: Vec<u8> },
    /// `9p:unix:SOCK[:ro|:rw]` (default rw): a 9P2000.L client layer over a unix socket.
    NinePUnix { socket: Vec<u8>, writable: bool },
    /// `9p:tcp:HOST:PORT[:ro|:rw]` (default rw): the same over TCP.
    NinePTcp {
        host: Vec<u8>,
        port: u16,
        writable: bool,
    },
}

const SCHEME_PROC: &str = "proc";
const SCHEME_DIR: &str = "dir:";
const SCHEME_OVERLAY: &str = "overlay:";
const SCHEME_9P_UNIX: &str = "9p:unix:";
const SCHEME_9P_TCP: &str = "9p:tcp:";
const SUFFIX_RO: &str = ":ro";
const SUFFIX_RW: &str = ":rw";
const SPEC_USAGE: &str = "expected `proc` | `dir:PATH[:ro|:rw]` | `overlay:BASE:RW` | \
    `9p:unix:SOCK[:ro|:rw]` | `9p:tcp:HOST:PORT[:ro|:rw]`";

/// Parse one `--layer` spec. A path may contain `:`; only a *trailing* `:ro`/`:rw` is an access
/// suffix.
pub fn parse_layer_spec(spec: &str) -> Result<LayerSpec, String> {
    if spec == SCHEME_PROC {
        return Ok(LayerSpec::Proc);
    }
    if let Some(rest) = spec.strip_prefix(SCHEME_DIR) {
        let (path, writable) = split_access_suffix(rest, false);
        if path.is_empty() {
            return Err(format!("dir layer needs a path: {spec:?} ({SPEC_USAGE})"));
        }
        return Ok(LayerSpec::Dir {
            path: path.as_bytes().to_vec(),
            writable,
        });
    }
    if let Some(rest) = spec.strip_prefix(SCHEME_OVERLAY) {
        // The first ':' separates BASE from RW, so BASE may not contain one; RW may.
        let mut parts = rest.splitn(2, ':');
        let (Some(base), Some(rw)) = (parts.next(), parts.next()) else {
            return Err(format!("overlay needs BASE:RW: {spec:?} ({SPEC_USAGE})"));
        };
        if base.is_empty() || rw.is_empty() {
            return Err(format!(
                "overlay needs non-empty BASE and RW: {spec:?} ({SPEC_USAGE})"
            ));
        }
        return Ok(LayerSpec::Overlay {
            base: base.as_bytes().to_vec(),
            rw: rw.as_bytes().to_vec(),
        });
    }
    if let Some(rest) = spec.strip_prefix(SCHEME_9P_UNIX) {
        let (socket, writable) = split_access_suffix(rest, true);
        if socket.is_empty() {
            return Err(format!(
                "9p:unix needs a socket path: {spec:?} ({SPEC_USAGE})"
            ));
        }
        return Ok(LayerSpec::NinePUnix {
            socket: socket.as_bytes().to_vec(),
            writable,
        });
    }
    if let Some(rest) = spec.strip_prefix(SCHEME_9P_TCP) {
        let (host_port, writable) = split_access_suffix(rest, true);
        let mut parts = host_port.rsplitn(2, ':');
        let (Some(port), Some(host)) = (parts.next(), parts.next()) else {
            return Err(format!("9p:tcp needs HOST:PORT: {spec:?} ({SPEC_USAGE})"));
        };
        let port: u16 = port
            .parse()
            .map_err(|_| format!("9p:tcp port is not a u16: {spec:?}"))?;
        if host.is_empty() {
            return Err(format!("9p:tcp needs a host: {spec:?} ({SPEC_USAGE})"));
        }
        return Ok(LayerSpec::NinePTcp {
            host: host.as_bytes().to_vec(),
            port,
            writable,
        });
    }
    Err(format!("unknown layer spec {spec:?} ({SPEC_USAGE})"))
}

/// Split a trailing `:ro`/`:rw` off `s`; `default_writable` applies when there is none.
fn split_access_suffix(s: &str, default_writable: bool) -> (&str, bool) {
    if let Some(p) = s.strip_suffix(SUFFIX_RO) {
        (p, false)
    } else if let Some(p) = s.strip_suffix(SUFFIX_RW) {
        (p, true)
    } else {
        (s, default_writable)
    }
}

// ---------------------------------------------------------------------------
// The shared helpers (`host_open_flags`, `linux_errno`, `canonical`, `next_component`,
// `strip_nul`, `walk`) come from `runtime`.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{LINUX_O_RDWR, LINUX_O_WRONLY};

    /// Linux `d_type` for a regular file.
    const DT_REG: u8 = 8;

    /// A unique temp dir per test: pid + tag, removed first so reruns are deterministic.
    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cold-layer-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn spec(s: &str) -> LayerSpec {
        parse_layer_spec(s).expect("spec parses")
    }

    /// An overlay stack over fresh temp dirs, with `base/etc/motd` in the RO base.
    struct Overlay {
        root: PathBuf,
        base: PathBuf,
        rw: PathBuf,
        stack: LayerStack,
    }

    impl Overlay {
        fn new(tag: &str) -> Overlay {
            let root = temp_root(tag);
            let base = root.join("base");
            let rw = root.join("rw");
            std::fs::create_dir_all(base.join("etc")).expect("base/etc");
            // The RW upper needs the same parent dirs: O_CREAT/mkdir do not create them.
            std::fs::create_dir_all(rw.join("etc")).expect("rw/etc");
            std::fs::write(base.join("etc/motd"), b"base\n").expect("motd");
            std::fs::write(base.join("note"), b"note\n").expect("note");
            let s = format!("overlay:{}:{}", base.display(), rw.display());
            let stack = LayerStack::from_specs(&[spec(&s)]).expect("overlay stack");
            Overlay {
                root,
                base,
                rw,
                stack,
            }
        }
    }

    impl Drop for Overlay {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    // ---- tombstone JSON ----

    #[test]
    fn tombstone_json_pins_the_documented_shape() {
        let mut set = BTreeSet::new();
        set.insert(b"/a/b".to_vec());
        assert_eq!(
            meta_to_json(&set),
            br#"{"version":1,"tombstones":["/a/b"]}"#.to_vec()
        );
        assert_eq!(
            meta_from_json(br#"{"version":1,"tombstones":["/a/b"]}"#).unwrap(),
            set
        );
        assert!(meta_from_json(br#"{"version":1,"tombstones":[]}"#)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn tombstone_json_round_trips_weird_paths() {
        let paths: Vec<Vec<u8>> = vec![
            b"/a b".to_vec(),
            b"/quo\"te".to_vec(),
            b"/back\\slash".to_vec(),
            b"/slash/inside".to_vec(),
            "/üñí/😀".as_bytes().to_vec(),
            b"/ctrl\x01\x1f\x7f".to_vec(),
            b"/".to_vec(),
            b"/deep/nested/path".to_vec(),
        ];
        let set: BTreeSet<Vec<u8>> = paths.into_iter().collect();
        let json = meta_to_json(&set);
        let text = String::from_utf8_lossy(&json);
        assert!(text.contains("\\\""), "{text}");
        assert!(text.contains("\\\\"), "{text}");
        assert!(text.contains("\\u0001"), "{text}");
        assert_eq!(meta_from_json(&json).unwrap(), set);
    }

    #[test]
    fn tombstone_json_fails_loudly_on_garbage() {
        let bads: [&[u8]; 13] = [
            b"",
            b"{",
            b"{\"version\":2,\"tombstones\":[]}",
            b"{\"tombstones\":[]}",
            b"{\"version\":1}",
            b"{\"version\":1,\"tombstones\":[]}x",
            b"{\"version\":1,\"tombstones\":[\"/a\"],\"extra\":1}",
            b"{\"version\":1,\"tombstones\":[\"\\q\"]}",
            b"{\"version\":1,\"tombstones\":[\"/a]",
            b"{\"version\":1,\"tombstones\":[\"\\ud800\"]}",
            b"{\"version\":1,\"tombstones\":[1]}",
            b"{\"version\":\"1\",\"tombstones\":[]}",
            b"{\"version\":1,\"tombstones\":[\"raw\x01\"]}",
        ];
        for bad in bads {
            assert!(
                meta_from_json(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    // ---- the spec parser ----

    #[test]
    fn spec_parser_accepts_every_scheme() {
        assert_eq!(spec("proc"), LayerSpec::Proc);
        assert_eq!(
            spec("dir:/x"),
            LayerSpec::Dir {
                path: b"/x".to_vec(),
                writable: false
            }
        );
        assert_eq!(
            spec("dir:/x:ro"),
            LayerSpec::Dir {
                path: b"/x".to_vec(),
                writable: false
            }
        );
        assert_eq!(
            spec("dir:/x:rw"),
            LayerSpec::Dir {
                path: b"/x".to_vec(),
                writable: true
            }
        );
        // A ':' inside the path is not a suffix; only a trailing :ro/:rw is.
        assert_eq!(
            spec("dir:/a:b:rw"),
            LayerSpec::Dir {
                path: b"/a:b".to_vec(),
                writable: true
            }
        );
        assert_eq!(
            spec("dir:/a:b"),
            LayerSpec::Dir {
                path: b"/a:b".to_vec(),
                writable: false
            }
        );
        assert_eq!(
            spec("overlay:/base:/rw"),
            LayerSpec::Overlay {
                base: b"/base".to_vec(),
                rw: b"/rw".to_vec()
            }
        );
        assert_eq!(
            spec("9p:unix:/sock"),
            LayerSpec::NinePUnix {
                socket: b"/sock".to_vec(),
                writable: true
            }
        );
        assert_eq!(
            spec("9p:unix:/sock:ro"),
            LayerSpec::NinePUnix {
                socket: b"/sock".to_vec(),
                writable: false
            }
        );
        assert_eq!(
            spec("9p:tcp:example.com:564"),
            LayerSpec::NinePTcp {
                host: b"example.com".to_vec(),
                port: 564,
                writable: true
            }
        );
        assert_eq!(
            spec("9p:tcp:example.com:564:rw"),
            LayerSpec::NinePTcp {
                host: b"example.com".to_vec(),
                port: 564,
                writable: true
            }
        );
    }

    #[test]
    fn spec_parser_rejects_garbage() {
        for bad in [
            "",
            "foo",
            "proc:x",
            "dir:",
            "overlay:",
            "overlay:/a",
            "overlay::/rw",
            "9p:unix:",
            "9p:tcp:",
            "9p:tcp:h",
            "9p:tcp:h:zz",
            "9p:foo:/x",
        ] {
            assert!(parse_layer_spec(bad).is_err(), "{bad:?}");
        }
        assert!(parse_layer_spec("foo").unwrap_err().contains("proc"));
    }

    #[test]
    fn from_specs_builds_disk_and_proc_stacks_and_connects_9p() {
        let root = temp_root("from-specs");
        let d = root.join("d");
        std::fs::create_dir_all(&d).expect("d");
        let stack =
            LayerStack::from_specs(&[spec(&format!("dir:{}:rw", d.display()))]).expect("dir stack");
        assert_eq!(stack.layers().len(), 1);
        assert!(stack.layers()[0].writable());

        let base = root.join("b");
        let rw = root.join("r");
        std::fs::create_dir_all(&base).expect("b");
        std::fs::create_dir_all(&rw).expect("r");
        let stack = LayerStack::from_specs(&[spec(&format!(
            "overlay:{}:{}",
            base.display(),
            rw.display()
        ))])
        .expect("overlay stack");
        assert_eq!(stack.layers().len(), 2);
        assert!(stack.layers()[0].writable(), "the RW upper is on top");
        assert!(!stack.layers()[1].writable());

        // proc is wired: the stack gets a read-only ProcLayer.
        let stack = LayerStack::from_specs(&[LayerSpec::Proc]).expect("proc stack");
        assert_eq!(stack.layers().len(), 1);
        assert_eq!(stack.layers()[0].name(), "proc");
        assert!(!stack.layers()[0].writable());
        assert!(stack.stat(b"/proc/version", true).is_ok());
        // 9p specs are wired: a dead socket fails at connect time with the spec in the error.
        let e = LayerStack::from_specs(&[spec("9p:unix:/nope")])
            .err()
            .expect("9p must fail");
        assert!(
            e.contains("9p:unix:/nope") && e.contains("cannot connect"),
            "{e}"
        );
        let e = LayerStack::from_specs(&[spec("9p:tcp:127.0.0.1:1")])
            .err()
            .expect("must fail");
        assert!(e.contains("9p:tcp:127.0.0.1:1"), "{e}");
        let _ = std::fs::remove_dir_all(&root);
    }

    // ---- overlay behavior ----

    #[test]
    fn overlay_base_hit_write_routing_and_tombstones() {
        let ov = Overlay::new("lookup");
        // A base hit comes through the stack.
        let st = ov.stack.stat(b"/etc/motd", true).expect("base hit");
        assert_eq!(st.size, 5);
        assert_eq!(st.mode & u32::from(sys::S_IFMT), u32::from(sys::S_IFREG));

        // A mutating open lands in the RW layer only.
        {
            let mut h = ov
                .stack
                .open(b"/etc/new", (LINUX_O_CREAT | LINUX_O_WRONLY) as u32, 0o644)
                .unwrap();
            h.write(b"hello").expect("write");
        }
        assert!(ov.rw.join("etc/new").exists());
        assert!(!ov.base.join("etc/new").exists());
        assert_eq!(ov.stack.stat(b"/etc/new", true).unwrap().size, 5);

        // Unlinking a base-only file records a tombstone and never touches the base.
        ov.stack.unlink(b"/etc/motd", false).expect("unlink");
        assert_eq!(ov.stack.stat(b"/etc/motd", true), Err(LINUX_ENOENT));
        assert!(ov.base.join("etc/motd").exists(), "the base file survives");
        let meta = std::fs::read(ov.rw.join(OsStr::from_bytes(META_FILE))).expect("meta file");
        assert!(meta_from_json(&meta)
            .expect("meta parses")
            .contains(&b"/etc/motd"[..]));

        // The tombstone survives a reopen and hides the path from readlink too.
        let reopened = DiskLayer::new(ov.rw.as_os_str().as_bytes(), true).expect("reopen");
        assert!(reopened.tombstoned(b"/etc/motd"));
        let mut buf = [0u8; 256];
        assert_eq!(ov.stack.readlink(b"/etc/motd", &mut buf), Err(LINUX_ENOENT));

        // Recreating the path removes the tombstone.
        {
            let mut h = ov
                .stack
                .open(b"/etc/motd", (LINUX_O_CREAT | LINUX_O_WRONLY) as u32, 0o644)
                .unwrap();
            h.write(b"new\n").unwrap();
        }
        assert_eq!(ov.stack.stat(b"/etc/motd", true).unwrap().size, 4);
        let meta = std::fs::read(ov.rw.join(OsStr::from_bytes(META_FILE))).unwrap();
        assert!(meta_from_json(&meta).unwrap().is_empty());

        // Rename tombstones the source and moves within the RW layer.
        ov.stack
            .rename(b"/etc/new", b"/etc/renamed")
            .expect("rename");
        assert!(ov.rw.join("etc/renamed").exists());
        assert!(!ov.rw.join("etc/new").exists());
        assert_eq!(ov.stack.stat(b"/etc/new", true), Err(LINUX_ENOENT));
        assert_eq!(ov.stack.stat(b"/etc/renamed", true).unwrap().size, 5);
    }

    #[test]
    fn overlay_mutations_route_to_the_rw_layer() {
        let ov = Overlay::new("route");
        ov.stack.mkdir(b"/var", 0o755).expect("mkdir /var");
        ov.stack.mkdir(b"/var/log", 0o755).expect("mkdir /var/log");
        assert!(ov.rw.join("var/log").is_dir());
        assert!(!ov.base.join("var/log").exists());

        let mut h = ov
            .stack
            .open(b"/var/log/x", (LINUX_O_CREAT | LINUX_O_RDWR) as u32, 0o644)
            .unwrap();
        h.write(b"xy").unwrap();
        h.lseek(0, 0).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(h.read(&mut buf).unwrap(), 2);
        assert_eq!(&buf[..2], b"xy");
        assert_eq!(h.stat().unwrap().size, 2);
    }

    #[test]
    fn copy_up_on_mutating_open_of_a_base_only_file() {
        use std::os::unix::fs::PermissionsExt;
        let ov = Overlay::new("copyup");
        std::fs::set_permissions(
            ov.base.join("etc/motd"),
            std::fs::Permissions::from_mode(0o640),
        )
        .expect("chmod");
        // O_RDWR (no O_CREAT/O_TRUNC) on a base-only file: the file is copied up, the base is
        // untouched, and the copy keeps the base's mode.
        {
            let mut h = ov
                .stack
                .open(b"/etc/motd", LINUX_O_RDWR as u32, 0)
                .expect("copy-up open");
            assert_eq!(h.write(b"X").unwrap(), 1);
        }
        assert!(
            ov.rw.join("etc/motd").exists(),
            "the copy landed in the upper"
        );
        assert_eq!(
            std::fs::read(ov.base.join("etc/motd")).unwrap(),
            b"base\n",
            "base untouched"
        );
        assert_eq!(std::fs::read(ov.rw.join("etc/motd")).unwrap(), b"Xase\n");
        let st = ov.stack.stat(b"/etc/motd", true).expect("stat");
        assert_eq!(
            st.mode & MODE_PERMS,
            0o640,
            "mode preserved through the copy-up"
        );
        // A read-only open still hits the base (no copy): the upper shadows only after the
        // copy-up, which is exactly overlay semantics.
    }

    #[test]
    fn o_creat_on_a_base_only_file_copies_up_instead_of_shadowing_empty() {
        let ov = Overlay::new("creat-copyup");
        // O_CREAT on a base-only file must copy the content up, not create an empty upper
        // file that shadows the base.
        let mut h = ov
            .stack
            .open(b"/note", (LINUX_O_CREAT | LINUX_O_RDWR) as u32, 0o644)
            .expect("open");
        let mut buf = [0u8; 8];
        assert_eq!(h.read(&mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"note\n");
        assert_eq!(
            std::fs::read(ov.base.join("note")).unwrap(),
            b"note\n",
            "base untouched"
        );
    }

    #[test]
    fn o_creat_works_in_a_base_only_directory() {
        let ov = Overlay::new("creat");
        // /etc exists only in the base; creating /etc/new must copy the directory up.
        {
            let mut h = ov
                .stack
                .open(
                    b"/etc/new",
                    (LINUX_O_CREAT | LINUX_O_WRONLY | LINUX_O_TRUNC) as u32,
                    0o644,
                )
                .expect("create in a base-only dir");
            h.write(b"hi\n").unwrap();
        }
        assert_eq!(std::fs::read(ov.rw.join("etc/new")).unwrap(), b"hi\n");
        assert!(!ov.base.join("etc/new").exists());
        // And a path whose parent exists nowhere is still ENOENT.
        assert_eq!(
            ov.stack
                .open(b"/nope/x", (LINUX_O_CREAT | LINUX_O_WRONLY) as u32, 0o644)
                .err(),
            Some(LINUX_ENOENT)
        );
    }

    #[test]
    fn cross_layer_rename_and_link_of_base_only_files() {
        let ov = Overlay::new("xrename");
        std::fs::write(ov.base.join("etc/orig"), b"orig\n").expect("orig");
        // Rename of a base-only file: copy to the new path in the upper, tombstone the old.
        ov.stack
            .rename(b"/etc/motd", b"/etc/motd2")
            .expect("rename");
        assert_eq!(std::fs::read(ov.rw.join("etc/motd2")).unwrap(), b"base\n");
        assert!(!ov.rw.join("etc/motd").exists());
        assert_eq!(
            ov.stack.stat(b"/etc/motd", true),
            Err(LINUX_ENOENT),
            "old is tombstoned"
        );
        assert_eq!(
            std::fs::read(ov.base.join("etc/motd")).unwrap(),
            b"base\n",
            "base untouched"
        );
        // Link of a base-only file is a copy; the source stays visible.
        ov.stack.link(b"/etc/orig", b"/etc/hard").expect("link");
        assert_eq!(std::fs::read(ov.rw.join("etc/hard")).unwrap(), b"orig\n");
        assert!(
            ov.stack.stat(b"/etc/orig", true).is_ok(),
            "the link source survives"
        );
        // Renaming a path that exists nowhere is still ENOENT, and a base-only directory is
        // not a cheap copy (EXDEV), not a propagated host error.
        std::fs::create_dir_all(ov.base.join("only")).expect("base/only");
        assert_eq!(ov.stack.rename(b"/etc/nope", b"/etc/x"), Err(LINUX_ENOENT));
        assert_eq!(ov.stack.rename(b"/only", b"/only2"), Err(LINUX_EXDEV));
        assert_eq!(ov.stack.link(b"/only", b"/only2"), Err(LINUX_EXDEV));
        assert!(ov.base.join("only").is_dir(), "the base dir is untouched");
    }

    #[test]
    fn ro_layers_refuse_mutations_with_erofs() {
        let ov = Overlay::new("ro");
        let ro = DiskLayer::new(ov.base.as_os_str().as_bytes(), false).unwrap();
        assert!(!ro.writable());
        assert!(!ro.tombstoned(b"/anything"));
        assert_eq!(ro.mkdir(b"/x", 0o755), Err(LINUX_EROFS));
        assert_eq!(ro.unlink(b"/etc/motd", false), Err(LINUX_EROFS));
        assert_eq!(ro.rename(b"/a", b"/b"), Err(LINUX_EROFS));
        assert_eq!(ro.symlink(b"/t", b"/l"), Err(LINUX_EROFS));
        assert_eq!(ro.link(b"/a", b"/b"), Err(LINUX_EROFS));
        assert_eq!(
            ro.set_attr(b"/etc/motd", &SetAttr::default()),
            Err(LINUX_EROFS)
        );
        assert_eq!(
            ro.open(b"/etc/new", (LINUX_O_CREAT | LINUX_O_WRONLY) as u32, 0o644)
                .err(),
            Some(LINUX_EROFS)
        );

        // A stack with no writable layer refuses mutations too, but reads still work.
        let stack = LayerStack::new(vec![Box::new(
            DiskLayer::new(ov.base.as_os_str().as_bytes(), false).unwrap(),
        )]);
        assert_eq!(stack.mkdir(b"/x", 0o755), Err(LINUX_EROFS));
        assert_eq!(stack.unlink(b"/etc/motd", false), Err(LINUX_EROFS));
        assert_eq!(
            stack
                .open(b"/n", (LINUX_O_CREAT | LINUX_O_WRONLY) as u32, 0o644)
                .err(),
            Some(LINUX_EROFS)
        );
        assert!(stack.stat(b"/etc/motd", true).is_ok());
    }

    #[test]
    fn read_dir_filters_the_meta_file_and_readlink_follows_the_stack() {
        let ov = Overlay::new("dir");
        std::os::unix::fs::symlink("etc/motd", ov.base.join("link")).expect("symlink");
        let st = ov.stack.stat(b"/link", false).unwrap();
        assert_eq!(st.mode & u32::from(sys::S_IFMT), u32::from(sys::S_IFLNK));
        let mut buf = [0u8; 256];
        let n = ov.stack.readlink(b"/link", &mut buf).expect("readlink");
        assert_eq!(&buf[..n], b"etc/motd");

        // read_dir of /etc is the merged view: the upper's entries plus the base's, sorted
        // by name, the upper winning per name. The base's motd shows through the empty upper.
        std::fs::write(ov.base.join("etc/zzbase"), b"").expect("zzbase");
        let ents = ov.stack.read_dir(b"/etc").unwrap();
        let names: Vec<&[u8]> = ents.iter().map(|e| &e.name[..]).collect();
        assert_eq!(
            names,
            [&b"."[..], &b".."[..], &b"motd"[..], &b"zzbase"[..]],
            "merged, sorted (the host's . and .. included, as in getdents64): {ents:?}"
        );
        // A base-only directory still lists through the upper's absence.
        std::fs::create_dir_all(ov.base.join("usr/bin")).expect("base/usr/bin");
        std::fs::write(ov.base.join("usr/bin/ls"), b"").expect("ls");
        let ents = ov.stack.read_dir(b"/usr/bin").unwrap();
        let ls = ents.iter().find(|e| e.name == b"ls").expect("ls listed");
        assert_eq!(ls.kind, DT_REG);

        // After a deletion the RW root holds only .cold.meta.json, filtered from the listing.
        ov.stack.unlink(b"/etc/motd", false).unwrap();
        assert!(ov.rw.join(OsStr::from_bytes(META_FILE)).exists());
        let ents = ov.stack.read_dir(b"/").unwrap();
        assert!(
            !ents.iter().any(|e| e.name == META_FILE),
            "meta filtered: {ents:?}"
        );
        // The tombstoned name is hidden from the merged view, the rest still lists.
        let ents = ov.stack.read_dir(b"/etc").unwrap();
        assert!(
            !ents.iter().any(|e| e.name == b"motd"),
            "tombstone hides: {ents:?}"
        );
        assert!(ents.iter().any(|e| e.name == b"zzbase"), "{ents:?}");

        // A tombstoned directory is ENOENT even though the base has it.
        ov.stack.unlink(b"/etc", true).unwrap();
        assert_eq!(ov.stack.read_dir(b"/etc"), Err(LINUX_ENOENT));
        assert_eq!(ov.stack.stat(b"/etc", true), Err(LINUX_ENOENT));
    }

    #[test]
    fn read_dir_merges_layers_with_the_upper_shadowing_per_name() {
        let ov = Overlay::new("merge");
        // Both layers have /etc/motd with different content: the upper's stat wins.
        std::fs::write(ov.rw.join("etc/motd"), b"upper\n").expect("upper motd");
        std::fs::write(ov.base.join("etc/onlybase"), b"").expect("onlybase");
        std::fs::write(ov.rw.join("etc/onlyupper"), b"").expect("onlyupper");
        let ents = ov.stack.read_dir(b"/etc").unwrap();
        let names: Vec<&[u8]> = ents.iter().map(|e| &e.name[..]).collect();
        assert_eq!(
            names,
            [
                &b"."[..],
                &b".."[..],
                &b"motd"[..],
                &b"onlybase"[..],
                &b"onlyupper"[..]
            ]
        );
        let st = ov.stack.stat(b"/etc/motd", true).unwrap();
        assert_eq!(st.size, 6, "the upper's motd shadows the base's");
        // A directory that exists only in the base merges nothing from a layer that
        // lacks it — and one that exists nowhere is ENOENT.
        std::fs::create_dir_all(ov.base.join("baseonly")).unwrap();
        let ents = ov.stack.read_dir(b"/baseonly").unwrap();
        assert!(
            ents.iter().all(|e| e.name == b"." || e.name == b".."),
            "{ents:?}"
        );
        assert_eq!(ov.stack.read_dir(b"/nope"), Err(LINUX_ENOENT));
        // A file where a directory would be shadows lower layers with ENOTDIR.
        std::fs::write(ov.base.join("adir_file"), b"").unwrap();
        std::fs::create_dir_all(ov.base.join("adir_dir")).unwrap();
        std::fs::write(ov.rw.join("adir_file"), b"").unwrap(); // upper file shadows base dir
        std::fs::create_dir_all(ov.rw.join("adir_dir")).unwrap();
        assert_eq!(ov.stack.read_dir(b"/adir_file"), Err(LINUX_ENOTDIR));
        assert!(ov.stack.read_dir(b"/adir_dir").is_ok());
    }

    #[test]
    fn o_path_opens_a_path_only_descriptor() {
        let ov = Overlay::new("opath");
        // stat/lseek work, read/write are EBADF, and no copy-up happens: the base file is
        // untouched and nothing lands in the upper.
        let mut h = ov
            .stack
            .open(b"/etc/motd", LINUX_O_PATH, 0)
            .expect("O_PATH open");
        let st = h.stat().unwrap();
        assert_eq!(st.size, 5);
        assert_eq!(h.lseek(0, SEEK_END), Ok(5));
        assert_eq!(h.lseek(-1, SEEK_CUR), Ok(4));
        let mut buf = [0u8; 8];
        assert_eq!(h.read(&mut buf), Err(LINUX_EBADF));
        assert_eq!(h.write(b"x"), Err(LINUX_EBADF));
        drop(h);
        assert!(!ov.rw.join("etc/motd").exists(), "no copy-up on O_PATH");
        assert_eq!(std::fs::read(ov.base.join("etc/motd")).unwrap(), b"base\n");

        // O_CREAT is ignored under O_PATH: nothing is created.
        let h = ov
            .stack
            .open(b"/etc/brandnew", LINUX_O_PATH | LINUX_O_CREAT as u32, 0o644);
        assert_eq!(
            h.err().map(|_| ()),
            Some(()),
            "O_PATH on a missing path is ENOENT"
        );
        let h = ov
            .stack
            .open(
                b"/etc/motd",
                LINUX_O_PATH | LINUX_O_CREAT as u32 | LINUX_O_TRUNC as u32,
                0o644,
            )
            .expect("O_CREAT|O_TRUNC ignored under O_PATH");
        assert_eq!(h.stat().unwrap().size, 5);
        assert!(!ov.rw.join("etc/motd").exists());

        // O_DIRECTORY on a non-directory is ENOTDIR; a tombstoned path is ENOENT.
        assert_eq!(
            ov.stack
                .open(b"/etc/motd", LINUX_O_PATH | LINUX_O_DIRECTORY as u32, 0)
                .err(),
            Some(LINUX_ENOTDIR)
        );
        ov.stack.unlink(b"/etc/motd", false).unwrap();
        assert_eq!(
            ov.stack.open(b"/etc/motd", LINUX_O_PATH, 0).err(),
            Some(LINUX_ENOENT)
        );
        // O_PATH|O_DIRECTORY on a real directory works.
        ov.stack
            .open(b"/etc", LINUX_O_PATH | LINUX_O_DIRECTORY as u32, 0)
            .unwrap();
    }

    #[test]
    fn a_corrupt_meta_file_fails_layer_open_loudly() {
        let root = temp_root("corrupt");
        let rw = root.join("rw");
        std::fs::create_dir_all(&rw).expect("rw");
        std::fs::write(rw.join(OsStr::from_bytes(META_FILE)), b"not json").expect("write garbage");
        let e = DiskLayer::new(rw.as_os_str().as_bytes(), true)
            .err()
            .expect("corrupt must fail");
        assert!(e.contains(".cold.meta.json"), "{e}");

        // A missing meta file is an empty set, and a missing root is an error.
        let rw2 = root.join("rw2");
        std::fs::create_dir_all(&rw2).expect("rw2");
        let layer = DiskLayer::new(rw2.as_os_str().as_bytes(), true).unwrap();
        assert!(!layer.tombstoned(b"/anything"));
        let e = DiskLayer::new(b"/definitely/not/here-cold", true)
            .err()
            .expect("missing root fails");
        assert!(e.contains("not a directory"), "{e}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

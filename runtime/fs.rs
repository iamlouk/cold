//! The guest's view of the filesystem.
//!
//! Two views: the legacy one, chosen with `--fs-mode` (`passthrough` hands paths to the
//! host unchanged, `chroot` re-roots every path under `--fs-root`, `deny` refuses anything
//! outside it), and a [`LayerStack`] built from `--layer` specs. Both isolated views resolve
//! the path themselves, one component at a time, because a symlink is where a re-rooted path
//! would escape. The legacy `resolve` allocates nothing and runs inside the SIGTRAP handler;
//! a stack resolve may allocate or block on a 9p layer, so the runtime runs it from a
//! `BlockingOp`'s `perform`, never inline in the handler (see `layer.rs`'s module doc).

use crate::layer::LayerStack;
use crate::runtime::{
    linux_errno, GUEST_PATH_MAX, LINUX_EACCES, LINUX_ELOOP, LINUX_ENAMETOOLONG, LINUX_O_RDONLY,
    PATH_BUF,
};
use crate::sys;

/// How the guest's paths relate to the host's, in the legacy view.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum FsMode {
    /// The guest sees the host's filesystem as it is.
    #[default]
    Passthrough,
    /// Every path is resolved inside the root, as `chroot` would.
    Chroot,
    /// Paths that resolve outside the root are refused with `EACCES`.
    Deny,
}

/// Linux's `MAXSYMLINKS`.
const MAX_SYMLINKS: usize = 40;

/// Linux's `NAME_MAX`: the longest single path component.
pub(crate) const NAME_MAX: usize = 255;

/// Read chunk for `FsView::read_file`'s stack arm and stack-mode `execve`.
pub(crate) const READ_CHUNK: usize = 64 * 1024;

/// The guest's filesystem view: the legacy mode/root/cwd triple, or a layer stack. With no
/// `--layer` flag the runtime holds `Legacy`, built from `--fs-mode`/`--fs-root` exactly as
/// before; `--layer` specs build `Stack`.
pub enum FsView {
    /// Today's passthrough/chroot/deny, untouched.
    Legacy(FsRoot),
    /// A layer stack; the guest's cwd is tracked inside it as a normalized guest path.
    Stack(LayerStack),
}

impl FsView {
    /// The view's mode. A stack is confined and tracks its own cwd, so it reports `Chroot`:
    /// that is what the exec passthrough (`--guest-cwd`) and `fchdir` checks key on.
    pub fn mode(&self) -> FsMode {
        match self {
            FsView::Legacy(fs) => fs.mode(),
            FsView::Stack(_) => FsMode::Chroot,
        }
    }

    /// The guest's working directory, as the guest sees it.
    pub fn cwd(&self) -> &[u8] {
        match self {
            FsView::Legacy(fs) => fs.cwd(),
            FsView::Stack(stack) => stack.guest_cwd(),
        }
    }

    /// Read the whole file `path` names, through the view: resolved to a host path and read
    /// from the host in `Legacy`, opened and read through the stack in `Stack`. Used where
    /// host bytes are needed regardless of the view — the `PT_INTERP` handoff and a guest
    /// `execve`'s image. `path` may carry a NUL terminator.
    pub fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, u64> {
        use std::os::unix::ffi::OsStrExt;
        let path = strip_nul(path);
        match self {
            FsView::Legacy(fs) => {
                let mut buf = [0u8; PATH_BUF];
                let resolved = fs.resolve(path, true, &mut buf)?;
                let host = std::path::Path::new(std::ffi::OsStr::from_bytes(resolved.as_path()));
                std::fs::read(host).map_err(|e| linux_errno(e.raw_os_error().unwrap_or(0)))
            }
            FsView::Stack(stack) => {
                let mut buf = [0u8; GUEST_PATH_MAX];
                let n = stack.resolve(path, None, true, &mut buf)?;
                let mut h = stack.open(&buf[..n], LINUX_O_RDONLY as u32, 0)?;
                let mut out = Vec::new();
                let mut chunk = [0u8; READ_CHUNK];
                loop {
                    match h.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(m) => out.extend_from_slice(&chunk[..m]),
                        Err(e) => return Err(e),
                    }
                }
                Ok(out)
            }
        }
    }
}

/// The guest's filesystem view: the mode, the root, and the guest's working directory.
pub struct FsRoot {
    mode: FsMode,
    /// Canonical, no trailing slash. Empty in passthrough.
    root: Vec<u8>,
    /// The guest's working directory as an absolute *host* path, when isolated.
    cwd: Vec<u8>,
}

impl FsRoot {
    /// `root` is the directory the guest is confined to. Canonicalised here because the walk
    /// resolves symlinks: on a host where `/tmp` links to `/private/tmp`, a root given as `/tmp/x`
    /// would never match.
    pub fn new(mode: FsMode, root: &[u8]) -> FsRoot {
        let root = canonical(root);
        let cwd = match mode {
            FsMode::Passthrough => Vec::new(),
            FsMode::Chroot => root.clone(),
            FsMode::Deny => {
                let mut buf = [0u8; GUEST_PATH_MAX];
                match sys::getcwd_host(&mut buf) {
                    Ok(n) => buf[..n].to_vec(),
                    Err(_) => b"/".to_vec(),
                }
            }
        };
        FsRoot { mode, root, cwd }
    }

    pub fn mode(&self) -> FsMode {
        self.mode
    }

    /// The guest's working directory, as the guest should see it. In chroot mode that is the path
    /// relative to the root; in deny mode it is the host path.
    pub fn cwd(&self) -> &[u8] {
        match self.mode {
            FsMode::Chroot => {
                if self.cwd.len() <= self.root.len() {
                    b"/"
                } else {
                    &self.cwd[self.root.len()..]
                }
            }
            _ => &self.cwd,
        }
    }

    /// Record a new working directory. `host` is the resolved host path.
    pub fn set_cwd(&mut self, host: &[u8]) {
        self.cwd = host.to_vec();
    }

    /// Record the guest's working directory, given as the guest sees it. Joined onto the canonical
    /// root, so `cwd` can strip it back off; `..` stops at the root. Built in `cwd` in place: the
    /// root prefix is copied, not cloned, because `cwd` is its own buffer.
    pub fn set_guest_cwd(&mut self, guest: &[u8]) {
        self.cwd.clear();
        self.cwd.extend_from_slice(&self.root);
        let root_len = self.root.len();
        for part in guest.split(|&b| b == b'/') {
            match part {
                b"" | b"." => {}
                b".." => {
                    if self.cwd.len() > root_len {
                        let cut = self.cwd.iter().rposition(|&b| b == b'/').unwrap_or(0);
                        self.cwd.truncate(cut.max(root_len));
                    }
                }
                _ => {
                    if self.cwd.last() != Some(&b'/') {
                        self.cwd.push(b'/');
                    }
                    self.cwd.extend_from_slice(part);
                }
            }
        }
    }

    /// Rewrite a NUL-terminated guest path into the NUL-terminated host path in `out`, returned
    /// as a `ResolvedPath` borrowing `out`. `follow_last` is whether the syscall follows a
    /// symlink in the final component: `stat` does, `lstat` not.
    pub fn resolve<'a>(
        &self,
        path: &[u8],
        follow_last: bool,
        out: &'a mut [u8],
    ) -> Result<ResolvedPath<'a>, u64> {
        let path = strip_nul(path);
        let follow_last = follow_last || path.last() == Some(&b'/');
        match self.mode {
            FsMode::Passthrough => {
                if path.len() + 1 > out.len() {
                    return Err(LINUX_ENAMETOOLONG);
                }
                out[..path.len()].copy_from_slice(path);
                out[path.len()] = 0;
                Ok(ResolvedPath {
                    bytes: &out[..=path.len()],
                })
            }
            FsMode::Chroot => {
                let n = self.walk(
                    path,
                    &self.root,
                    &self.cwd,
                    self.root.len(),
                    follow_last,
                    out,
                )?;
                Ok(ResolvedPath { bytes: &out[..=n] })
            }
            FsMode::Deny => {
                let n = self.walk(path, b"/", &self.cwd, 1, follow_last, out)?;
                if !under(&out[..n], &self.root) {
                    return Err(LINUX_EACCES);
                }
                Ok(ResolvedPath { bytes: &out[..=n] })
            }
        }
    }

    /// Resolve `path` against `base` (where absolute paths start) and `cwd` (where relative ones
    /// do), following symlinks, and write the host path to `out`. `floor` is the length of the
    /// prefix `..` cannot climb past.
    fn walk(
        &self,
        path: &[u8],
        base: &[u8],
        cwd: &[u8],
        floor: usize,
        follow_last: bool,
        out: &mut [u8],
    ) -> Result<usize, u64> {
        walk(
            path,
            base,
            cwd,
            floor,
            follow_last,
            out,
            &mut |p, target| sys::readlink_at(sys::AT_FDCWD, p, target).map_err(linux_errno),
        )
    }
}

/// The symlink probe [`walk`] calls per component: read the target at a NUL-terminated path
/// into the given buffer, returning its length; any error means "not a symlink".
pub(crate) type SymlinkProbe<'a> = &'a mut dyn FnMut(&[u8], &mut [u8]) -> Result<usize, u64>;

/// The component-wise path walk shared by [`FsRoot`] and [`LayerStack::resolve`]: `base` is
/// where absolute paths start, `cwd` where relative ones do, and `floor` the length of the
/// prefix `..` cannot climb past. `probe` reads the symlink target at a NUL-terminated path
/// into the given buffer and returns its length. The walk itself allocates nothing (fixed
/// buffers); whether it may run inside the SIGTRAP handler depends on `probe` — the legacy
/// probe may, a layer probe may not.
pub(crate) fn walk(
    path: &[u8],
    base: &[u8],
    cwd: &[u8],
    floor: usize,
    follow_last: bool,
    out: &mut [u8],
    probe: SymlinkProbe<'_>,
) -> Result<usize, u64> {
    let start = if path.first() == Some(&b'/') {
        base
    } else {
        cwd
    };
    if start.len() + 1 > out.len() || path.len() > GUEST_PATH_MAX {
        return Err(LINUX_ENAMETOOLONG);
    }
    out[..start.len()].copy_from_slice(start);
    let mut done = start.len();
    // The components still to walk: a symlink splices its target in front, so this is a queue.
    let mut todo = [0u8; GUEST_PATH_MAX];
    todo[..path.len()].copy_from_slice(path);
    let mut todo_len = path.len();
    let mut at = 0usize;
    let mut links = 0usize;
    // Copied out of `todo` so the symlink splice below can rewrite it.
    let mut name = [0u8; NAME_MAX];
    let mut target = [0u8; GUEST_PATH_MAX];
    while let Some(comp) = next_component(&todo[..todo_len], &mut at) {
        if comp.len() > name.len() {
            return Err(LINUX_ENAMETOOLONG);
        }
        let n = comp.len();
        name[..n].copy_from_slice(comp);
        let comp = &name[..n];
        if comp == b"." {
            continue;
        }
        if comp == b".." {
            // Clamped: `..` at the root stays at the root, which keeps the guest inside.
            while done > floor && out[done - 1] != b'/' {
                done -= 1;
            }
            if done > floor {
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
        // The last component is left alone when the syscall does not follow it.
        let last = !follow_last && todo[at..todo_len].iter().all(|&b| b == b'/');
        if last {
            continue;
        }
        let Ok(n) = probe(&out[..=done], &mut target) else {
            continue;
        };
        links += 1;
        if links > MAX_SYMLINKS {
            return Err(LINUX_ELOOP);
        }
        let rest = todo_len - at;
        if n + 1 + rest > GUEST_PATH_MAX {
            return Err(LINUX_ENAMETOOLONG);
        }
        // The target goes in front of what is left, so the rest moves up by `n + 1`.
        todo.copy_within(at..todo_len, n + 1);
        todo[..n].copy_from_slice(&target[..n]);
        todo[n] = b'/';
        todo_len = n + 1 + rest;
        at = 0;
        if target[0] == b'/' {
            // An absolute target is re-rooted like any absolute path.
            out[..base.len()].copy_from_slice(base);
            done = base.len();
        } else {
            // A relative one replaces the component just appended and its slash, not the
            // floor's.
            done -= comp.len();
            if done > floor && out[done - 1] == b'/' {
                done -= 1;
            }
        }
    }
    if done == 0 {
        out[0] = b'/';
        done = 1;
    }
    debug_assert!(done < out.len(), "the append check reserves the terminator");
    out[done] = 0;
    Ok(done)
}

/// A resolved host path: the NUL-terminated bytes written into the caller's buffer, so a
/// caller never re-slices with a returned length.
#[derive(Debug)]
pub struct ResolvedPath<'a> {
    bytes: &'a [u8],
}

impl<'a> ResolvedPath<'a> {
    /// The resolved path including its NUL terminator, as the host syscalls want it.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The resolved path without the NUL terminator.
    pub fn as_path(&self) -> &'a [u8] {
        &self.bytes[..self.bytes.len() - 1]
    }
}

/// The next `/`-separated component of `path` from `*at`, or `None` at the end.
pub(crate) fn next_component<'a>(path: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
    while *at < path.len() && path[*at] == b'/' {
        *at += 1;
    }
    if *at >= path.len() {
        return None;
    }
    let start = *at;
    while *at < path.len() && path[*at] != b'/' {
        *at += 1;
    }
    Some(&path[start..*at])
}

/// The root with every symlink resolved, or as given if it cannot be. A relative root is
/// joined onto the host's cwd first, so the result is always absolute — the rest of the
/// type assumes that, and a relative root that does not exist would stay relative.
pub(crate) fn canonical(root: &[u8]) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    let given = trim_slashes(root);
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(given));
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("/"))
            .join(path)
    };
    match std::fs::canonicalize(&path) {
        Ok(p) => trim_slashes(p.as_os_str().as_bytes()).to_vec(),
        Err(_) => trim_slashes(path.as_os_str().as_bytes()).to_vec(),
    }
}

pub(crate) fn strip_nul(path: &[u8]) -> &[u8] {
    match path.iter().position(|&b| b == 0) {
        Some(n) => &path[..n],
        None => path,
    }
}

fn trim_slashes(path: &[u8]) -> &[u8] {
    let mut end = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    &path[..end]
}

/// Whether `path` is `root` or inside it. Both are absolute and slash-trimmed.
fn under(path: &[u8], root: &[u8]) -> bool {
    if root == b"/" {
        return true;
    }
    path.len() >= root.len()
        && &path[..root.len()] == root
        && (path.len() == root.len() || path[root.len()] == b'/')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve(mode: FsMode, root: &str, cwd: &str, path: &str) -> Result<String, u64> {
        let mut fs = FsRoot::new(mode, root.as_bytes());
        fs.set_cwd(cwd.as_bytes());
        let mut out = [0u8; GUEST_PATH_MAX];
        let mut input = [0u8; GUEST_PATH_MAX];
        input[..path.len()].copy_from_slice(path.as_bytes());
        input[path.len()] = 0;
        let p = fs.resolve(&input[..path.len() + 1], true, &mut out)?;
        Ok(String::from_utf8_lossy(p.as_path()).into_owned())
    }

    #[test]
    fn passthrough_leaves_the_path_alone() {
        assert_eq!(
            resolve(FsMode::Passthrough, "/r", "/r", "/etc/hosts").unwrap(),
            "/etc/hosts"
        );
        assert_eq!(
            resolve(FsMode::Passthrough, "/r", "/r", "rel").unwrap(),
            "rel"
        );
    }

    #[test]
    fn chroot_re_roots_absolute_paths() {
        assert_eq!(
            resolve(FsMode::Chroot, "/r", "/r", "/etc/hosts").unwrap(),
            "/r/etc/hosts"
        );
        assert_eq!(resolve(FsMode::Chroot, "/r", "/r", "/").unwrap(), "/r");
        // An empty path resolves to the root itself, so `AT_EMPTY_PATH` ("the
        // descriptor itself") must be tested on the *raw* guest path, before resolve.
        assert_eq!(resolve(FsMode::Chroot, "/r", "/r", "").unwrap(), "/r");
        assert_eq!(resolve(FsMode::Passthrough, "/r", "/r", "").unwrap(), "");
    }

    #[test]
    fn chroot_resolves_relative_paths_against_the_guest_cwd() {
        assert_eq!(
            resolve(FsMode::Chroot, "/r", "/r/a/b", "c").unwrap(),
            "/r/a/b/c"
        );
        assert_eq!(
            resolve(FsMode::Chroot, "/r", "/r/a/b", "../c").unwrap(),
            "/r/a/c"
        );
    }

    #[test]
    fn chroot_clamps_dotdot_at_the_root() {
        assert_eq!(
            resolve(FsMode::Chroot, "/r", "/r", "../../../etc/hosts").unwrap(),
            "/r/etc/hosts"
        );
        assert_eq!(
            resolve(FsMode::Chroot, "/r", "/r/a", "../../..").unwrap(),
            "/r"
        );
    }

    #[test]
    fn chroot_collapses_repeated_and_trailing_slashes() {
        assert_eq!(
            resolve(FsMode::Chroot, "/r", "/r", "//a///b/").unwrap(),
            "/r/a/b"
        );
        assert_eq!(
            resolve(FsMode::Chroot, "/r", "/r", "/./a/./b").unwrap(),
            "/r/a/b"
        );
    }

    #[test]
    fn deny_refuses_a_path_outside_the_root() {
        assert_eq!(resolve(FsMode::Deny, "/r", "/r", "/r/a").unwrap(), "/r/a");
        assert_eq!(
            resolve(FsMode::Deny, "/r", "/r", "/etc/hosts"),
            Err(LINUX_EACCES)
        );
        // A sibling whose name merely starts with the root's is not inside it.
        assert_eq!(
            resolve(FsMode::Deny, "/r", "/r", "/rx/a"),
            Err(LINUX_EACCES)
        );
        assert_eq!(
            resolve(FsMode::Deny, "/r", "/r", "/r/../etc/hosts"),
            Err(LINUX_EACCES)
        );
    }

    #[test]
    fn deny_keeps_relative_paths_inside_the_root() {
        assert_eq!(resolve(FsMode::Deny, "/r", "/r/a", "b").unwrap(), "/r/a/b");
        assert_eq!(resolve(FsMode::Deny, "/r", "/r/a", "../b").unwrap(), "/r/b");
        // `..` stops at the host's root, not the guest's, so this lands outside.
        assert_eq!(
            resolve(FsMode::Deny, "/r", "/r/a", "../../etc"),
            Err(LINUX_EACCES)
        );
    }

    #[test]
    fn a_path_that_does_not_fit_is_named_too_long() {
        let fs = FsRoot::new(FsMode::Chroot, b"/r");
        let mut out = [0u8; 8];
        let mut input = [0u8; 32];
        input[..21].copy_from_slice(b"/aaaaaaaaaaaaaaaaaaaa");
        input[21] = 0;
        assert_eq!(
            fs.resolve(&input[..22], true, &mut out).unwrap_err(),
            LINUX_ENAMETOOLONG
        );
    }

    #[test]
    fn the_guest_cwd_is_reported_relative_to_the_root() {
        let mut fs = FsRoot::new(FsMode::Chroot, b"/r");
        assert_eq!(fs.cwd(), b"/");
        fs.set_cwd(b"/r/a/b");
        assert_eq!(fs.cwd(), b"/a/b");
    }

    /// A relative symlink target replaces the component it was found in and its slash, and the
    /// components after it follow the target rather than the link.
    #[test]
    fn a_relative_symlink_target_replaces_its_component() {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!("cold-fs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::os::unix::fs::symlink("sub/target", dir.join("link")).expect("symlink");

        let fs = FsRoot::new(FsMode::Chroot, dir.as_os_str().as_bytes());
        let mut out = [0u8; GUEST_PATH_MAX];
        let p = fs.resolve(b"/link/x\0", true, &mut out).expect("resolve");
        let got = String::from_utf8_lossy(p.as_path()).into_owned();
        let want = format!("{}/sub/target/x", String::from_utf8_lossy(&fs.root));
        assert_eq!(got, want);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The same, one level up: a relative target must not take the floor's slash with it, or the
    /// path stops being absolute and escapes. Only a root of `/` puts a component at the floor,
    /// and `/tmp` is the one relative symlink every macOS host has.
    #[test]
    fn a_relative_symlink_at_the_root_keeps_the_path_absolute() {
        let Ok(target) = std::fs::read_link("/tmp") else {
            return; // not a symlink on this host
        };
        if target.is_absolute() {
            return;
        }
        let fs = FsRoot::new(FsMode::Chroot, b"/");
        let mut out = [0u8; GUEST_PATH_MAX];
        let p = fs.resolve(b"/tmp/x\0", true, &mut out).unwrap();
        let got = String::from_utf8_lossy(p.as_path()).into_owned();
        assert!(got.starts_with('/'), "{got}");
        assert!(got.ends_with("/x"), "{got}");
        assert!(!got.starts_with("/tmp/"), "{got}");
    }

    /// A relative `--fs-root` is resolved against the host cwd, so `root` is always absolute
    /// even when the path does not exist (canonicalize would fail and leave it relative).
    #[test]
    fn a_relative_root_is_made_absolute() {
        let fs = FsRoot::new(FsMode::Chroot, b"definitely-not-here-cold-test");
        assert!(
            fs.root.starts_with(b"/"),
            "{}",
            String::from_utf8_lossy(&fs.root)
        );
    }

    #[test]
    fn under_is_a_component_wise_prefix() {
        assert!(under(b"/r", b"/r"));
        assert!(under(b"/r/a", b"/r"));
        assert!(!under(b"/rx", b"/r"));
        assert!(!under(b"/", b"/r"));
        assert!(under(b"/anything", b"/"));
    }
}

//! The guest's view of the filesystem.
//!
//! Three modes, chosen with `--fs-mode`. `passthrough` hands the guest's paths
//! to the host unchanged. `chroot` re-roots every path under `--fs-root`, so the
//! guest sees that directory as `/`. `deny` leaves paths alone but refuses
//! anything that resolves outside `--fs-root`.
//!
//! Both isolated modes resolve the path themselves, one component at a time,
//! because a symlink is where a re-rooted path would otherwise escape: the host
//! would follow an absolute target to the host's own `/`. Resolving here means
//! an absolute target is re-rooted like any other absolute path, and `..` stops
//! at the root instead of climbing out of it.
//!
//! Nothing here allocates: it runs inside the SIGTRAP handler.

use crate::runtime::{GUEST_PATH_MAX, LINUX_EACCES, LINUX_ELOOP, LINUX_ENAMETOOLONG};
use crate::sys;

/// How the guest's paths relate to the host's.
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

/// The guest's filesystem view: the mode, the root, and the guest's working
/// directory.
pub struct FsRoot {
    mode: FsMode,
    /// Canonical, no trailing slash. Empty in passthrough.
    root: Vec<u8>,
    /// The guest's working directory as an absolute *host* path. Only tracked
    /// when the guest is isolated; in passthrough the host's own cwd is the
    /// guest's, and `chdir`/`getcwd` go straight through.
    cwd: Vec<u8>,
}

impl FsRoot {
    /// `root` is the directory the guest is confined to.
    ///
    /// It is canonicalised here because the walk below resolves symlinks: on a
    /// host where `/tmp` is a link to `/private/tmp`, a root given as `/tmp/x`
    /// would never match a path the walk produced.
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

    /// The guest's working directory, as the guest should see it.
    ///
    /// In chroot mode that is the path relative to the root; in deny mode it is
    /// the host path, because that is what the guest's paths are.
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

    /// Rewrite a NUL-terminated guest path into the NUL-terminated host path,
    /// and return its length without the terminator.
    ///
    /// `follow_last` is whether the syscall follows a symlink in the final
    /// component: `stat` does, `lstat` and `readlink` and `unlink` do not. A
    /// trailing slash forces it, as POSIX says.
    pub fn resolve(&self, path: &[u8], follow_last: bool, out: &mut [u8]) -> Result<usize, u64> {
        let path = strip_nul(path);
        let follow_last = follow_last || path.last() == Some(&b'/');
        match self.mode {
            FsMode::Passthrough => {
                if path.len() + 1 > out.len() {
                    return Err(LINUX_ENAMETOOLONG);
                }
                out[..path.len()].copy_from_slice(path);
                out[path.len()] = 0;
                Ok(path.len())
            }
            FsMode::Chroot => {
                self.walk(path, &self.root, &self.cwd, self.root.len(), follow_last, out)
            }
            FsMode::Deny => {
                let n = self.walk(path, b"/", &self.cwd, 1, follow_last, out)?;
                if !under(&out[..n], &self.root) {
                    return Err(LINUX_EACCES);
                }
                Ok(n)
            }
        }
    }

    /// Resolve `path` against `base` (where absolute paths start) and `cwd`
    /// (where relative ones do), following symlinks, and write the host path to
    /// `out`. `floor` is the length of the prefix `..` cannot climb past.
    fn walk(
        &self,
        path: &[u8],
        base: &[u8],
        cwd: &[u8],
        floor: usize,
        follow_last: bool,
        out: &mut [u8],
    ) -> Result<usize, u64> {
        let start = if path.first() == Some(&b'/') { base } else { cwd };
        if start.len() + 1 > out.len() || path.len() > GUEST_PATH_MAX {
            return Err(LINUX_ENAMETOOLONG);
        }
        out[..start.len()].copy_from_slice(start);
        let mut done = start.len();
        // The components still to walk. A symlink splices its target in front of
        // whatever is left, so this is a queue rather than the original path.
        let mut todo = [0u8; GUEST_PATH_MAX];
        todo[..path.len()].copy_from_slice(path);
        let mut todo_len = path.len();
        let mut at = 0usize;
        let mut links = 0usize;
        // Copied out of `todo` so the symlink splice below can rewrite it.
        let mut name = [0u8; 256];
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
                // Clamped: `..` at the root stays at the root, which is what a
                // chroot does and what keeps the guest inside it.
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
            // The last component is left alone when the syscall does not follow
            // it: `lstat` has to see the link, not what it points at.
            let last = !follow_last && todo[at..todo_len].iter().all(|&b| b == b'/');
            if last {
                continue;
            }
            let mut target = [0u8; GUEST_PATH_MAX];
            let Ok(n) = sys::readlink_at(sys::AT_FDCWD, &out[..=done], &mut target) else {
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
            let mut spliced = [0u8; GUEST_PATH_MAX];
            spliced[..n].copy_from_slice(&target[..n]);
            spliced[n] = b'/';
            spliced[n + 1..n + 1 + rest].copy_from_slice(&todo[at..todo_len]);
            todo[..n + 1 + rest].copy_from_slice(&spliced[..n + 1 + rest]);
            todo_len = n + 1 + rest;
            at = 0;
            if target[0] == b'/' {
                // An absolute target is re-rooted like any absolute path.
                out[..base.len()].copy_from_slice(base);
                done = base.len();
            } else {
                // A relative one replaces the component just appended, and the
                // slash in front of it — but not the floor's own slash.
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
        out[done] = 0;
        Ok(done)
    }
}

/// The next `/`-separated component of `path` from `*at`, or `None` at the end.
fn next_component<'a>(path: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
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

/// The root with every symlink resolved, or as given if it cannot be.
fn canonical(root: &[u8]) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    let given = trim_slashes(root);
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(given));
    match std::fs::canonicalize(path) {
        Ok(p) => trim_slashes(p.as_os_str().as_bytes()).to_vec(),
        Err(_) => given.to_vec(),
    }
}

fn strip_nul(path: &[u8]) -> &[u8] {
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
    path.len() >= root.len() && &path[..root.len()] == root
        && (path.len() == root.len() || path[root.len()] == b'/')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve(mode: FsMode, root: &str, cwd: &str, path: &str) -> Result<String, u64> {
        let mut fs = FsRoot::new(mode, root.as_bytes());
        fs.set_cwd(cwd.as_bytes());
        let mut out = [0u8; GUEST_PATH_MAX];
        let mut input = path.as_bytes().to_vec();
        input.push(0);
        let n = fs.resolve(&input, true, &mut out)?;
        Ok(String::from_utf8(out[..n].to_vec()).unwrap())
    }

    #[test]
    fn passthrough_leaves_the_path_alone() {
        assert_eq!(resolve(FsMode::Passthrough, "/r", "/r", "/etc/hosts").unwrap(), "/etc/hosts");
        assert_eq!(resolve(FsMode::Passthrough, "/r", "/r", "rel").unwrap(), "rel");
    }

    #[test]
    fn chroot_re_roots_absolute_paths() {
        assert_eq!(resolve(FsMode::Chroot, "/r", "/r", "/etc/hosts").unwrap(), "/r/etc/hosts");
        assert_eq!(resolve(FsMode::Chroot, "/r", "/r", "/").unwrap(), "/r");
    }

    #[test]
    fn chroot_resolves_relative_paths_against_the_guest_cwd() {
        assert_eq!(resolve(FsMode::Chroot, "/r", "/r/a/b", "c").unwrap(), "/r/a/b/c");
        assert_eq!(resolve(FsMode::Chroot, "/r", "/r/a/b", "../c").unwrap(), "/r/a/c");
    }

    #[test]
    fn chroot_clamps_dotdot_at_the_root() {
        assert_eq!(resolve(FsMode::Chroot, "/r", "/r", "../../../etc/hosts").unwrap(), "/r/etc/hosts");
        assert_eq!(resolve(FsMode::Chroot, "/r", "/r/a", "../../..").unwrap(), "/r");
    }

    #[test]
    fn chroot_collapses_repeated_and_trailing_slashes() {
        assert_eq!(resolve(FsMode::Chroot, "/r", "/r", "//a///b/").unwrap(), "/r/a/b");
        assert_eq!(resolve(FsMode::Chroot, "/r", "/r", "/./a/./b").unwrap(), "/r/a/b");
    }

    #[test]
    fn deny_refuses_a_path_outside_the_root() {
        assert_eq!(resolve(FsMode::Deny, "/r", "/r", "/r/a").unwrap(), "/r/a");
        assert_eq!(resolve(FsMode::Deny, "/r", "/r", "/etc/hosts"), Err(LINUX_EACCES));
        // A sibling whose name merely starts with the root's is not inside it.
        assert_eq!(resolve(FsMode::Deny, "/r", "/r", "/rx/a"), Err(LINUX_EACCES));
        assert_eq!(resolve(FsMode::Deny, "/r", "/r", "/r/../etc/hosts"), Err(LINUX_EACCES));
    }

    #[test]
    fn deny_keeps_relative_paths_inside_the_root() {
        assert_eq!(resolve(FsMode::Deny, "/r", "/r/a", "b").unwrap(), "/r/a/b");
        assert_eq!(resolve(FsMode::Deny, "/r", "/r/a", "../b").unwrap(), "/r/b");
        // `..` stops at the host's root, not at the guest's, so this lands
        // outside and is refused.
        assert_eq!(resolve(FsMode::Deny, "/r", "/r/a", "../../etc"), Err(LINUX_EACCES));
    }

    #[test]
    fn a_path_that_does_not_fit_is_named_too_long() {
        let mut fs = FsRoot::new(FsMode::Chroot, b"/r");
        let mut out = [0u8; 8];
        let mut input = b"/aaaaaaaaaaaaaaaaaaaa".to_vec();
        input.push(0);
        assert_eq!(fs.resolve(&input, true, &mut out), Err(LINUX_ENAMETOOLONG));
        fs.set_cwd(b"/r");
    }

    #[test]
    fn the_guest_cwd_is_reported_relative_to_the_root() {
        let mut fs = FsRoot::new(FsMode::Chroot, b"/r");
        assert_eq!(fs.cwd(), b"/");
        fs.set_cwd(b"/r/a/b");
        assert_eq!(fs.cwd(), b"/a/b");
    }

    /// A relative symlink target replaces the component it was found in, and
    /// the slash in front of it — but not the floor's own slash. `/tmp` is a
    /// relative link to `private/tmp` on macOS, which is the case that matters:
    /// dropping the floor's slash leaves the path relative and it escapes.
    #[test]
    fn a_relative_symlink_target_keeps_the_path_absolute() {
        let Ok(target) = std::fs::read_link("/tmp") else {
            return; // not a symlink on this host
        };
        if target.is_absolute() {
            return;
        }
        let fs = FsRoot::new(FsMode::Chroot, b"/");
        let mut out = [0u8; GUEST_PATH_MAX];
        let n = fs.resolve(b"/tmp/x\0", true, &mut out).unwrap();
        let got = String::from_utf8(out[..n].to_vec()).unwrap();
        assert!(got.starts_with('/'), "{got}");
        assert!(got.ends_with("/x"), "{got}");
        assert!(!got.starts_with("/tmp/"), "{got}");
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

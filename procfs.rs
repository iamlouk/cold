//! The synthetic /proc layer (design §3): the first non-disk [`Layer`]. A static table of
//! entries under `/proc` is served entirely from memory — `stat`/`readlink`/`read_dir`
//! answer from the table, `open` returns a [`Cursor`] over bytes generated at open time
//! (so `/proc/uptime` and `/proc/self/cmdline` are current), and every mutation is
//! `EROFS` (`writable() = false`, the trait's default impls). No tombstones, no disk.
//!
//! Content is host-derived where a `sys.rs` wrapper makes it cheap (`uptime`, `meminfo`,
//! the pid in `status`) and plausible static text otherwise, each marked synthetic. Like
//! real procfs, files report `size = 0`.

use std::io::{Cursor, Read};

use crate::layer::{
    DirEnt, FileHandle, LErr, Layer, LayerStat, PathHandle, LINUX_O_PATH, MUTATING_OPEN_MASK,
};
use crate::runtime::{
    LINUX_EINVAL, LINUX_EIO, LINUX_EISDIR, LINUX_ENAMETOOLONG, LINUX_ENOENT, LINUX_ENOTDIR,
    LINUX_EROFS, LINUX_O_DIRECTORY, LINUX_O_NOFOLLOW, SEEK_CUR, SEEK_END, SEEK_SET,
};
use crate::sys;

// ---- synthetic modes: procfs entries are world-readable, never writable ----

/// Directory entries: `S_IFDIR | 0555`.
const PROC_DIR_MODE: u32 = sys::S_IFDIR as u32 | 0o555;
/// Regular files: `S_IFREG | 0444`.
const PROC_FILE_MODE: u32 = sys::S_IFREG as u32 | 0o444;
/// Symlinks: `S_IFLNK | 0777`.
const PROC_LINK_MODE: u32 = sys::S_IFLNK as u32 | 0o777;

// ---- Linux d_type values for read_dir (the same numbers the disk layer passes through) ----

const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;

/// Inodes are synthetic; they only need to be stable and distinct per entry.
const PROC_INO_BASE: u64 = 1;

/// `/proc/version`: fixed synthetic text, kept under one read buffer of the fixtures.
const PROC_VERSION: &str = "Linux version 6.1.0-cold (synthetic procfs) #1 SMP\n";
/// `/proc/cpuinfo`: plausible static content; cold does no CPU feature detection.
const PROC_CPUINFO: &str = "processor\t: 0\nmodel name\t: cold synthetic CPU\nBogoMIPS\t: 100.00\n";

/// Bytes per KiB, for the meminfo lines.
const KIB: u64 = 1024;
/// Nanoseconds per hundredth of a second, for the uptime decimals.
const NSEC_PER_CENTISEC: i64 = 10_000_000;

/// The file's content is generated on each `open`.
#[derive(Clone, Copy)]
enum ProcFile {
    Version,
    Uptime,
    Meminfo,
    Cpuinfo,
    Status,
    Cmdline,
}

/// What a table entry is.
#[derive(Clone, Copy)]
enum ProcKind {
    Dir,
    File(ProcFile),
    Symlink,
}

impl ProcKind {
    fn d_type(self) -> u8 {
        match self {
            ProcKind::Dir => DT_DIR,
            ProcKind::File(_) => DT_REG,
            ProcKind::Symlink => DT_LNK,
        }
    }

    fn mode(self) -> u32 {
        match self {
            ProcKind::Dir => PROC_DIR_MODE,
            ProcKind::File(_) => PROC_FILE_MODE,
            ProcKind::Symlink => PROC_LINK_MODE,
        }
    }
}

/// One row of the /proc table.
struct ProcEntry {
    path: &'static [u8],
    kind: ProcKind,
    ino: u64,
}

impl ProcEntry {
    /// The Linux-shaped stat of this entry. Files report size 0, as real procfs does.
    fn stat(&self) -> LayerStat {
        LayerStat {
            mode: self.kind.mode(),
            size: 0,
            ino: self.ino,
            nlink: if matches!(self.kind, ProcKind::Dir) {
                2
            } else {
                1
            },
            uid: 0,
            gid: 0,
            atime: 0,
            mtime: 0,
            ctime: 0,
            rdev: 0,
        }
    }
}

/// The whole table. Order is the order `read_dir` lists a directory in.
static PROC_ENTRIES: &[ProcEntry] = &[
    ProcEntry {
        path: b"/proc",
        kind: ProcKind::Dir,
        ino: PROC_INO_BASE + 1,
    },
    ProcEntry {
        path: b"/proc/self",
        kind: ProcKind::Dir,
        ino: PROC_INO_BASE + 2,
    },
    ProcEntry {
        path: b"/proc/self/cmdline",
        kind: ProcKind::File(ProcFile::Cmdline),
        ino: PROC_INO_BASE + 3,
    },
    ProcEntry {
        path: b"/proc/self/exe",
        kind: ProcKind::Symlink,
        ino: PROC_INO_BASE + 4,
    },
    ProcEntry {
        path: b"/proc/self/status",
        kind: ProcKind::File(ProcFile::Status),
        ino: PROC_INO_BASE + 5,
    },
    ProcEntry {
        path: b"/proc/cpuinfo",
        kind: ProcKind::File(ProcFile::Cpuinfo),
        ino: PROC_INO_BASE + 6,
    },
    ProcEntry {
        path: b"/proc/meminfo",
        kind: ProcKind::File(ProcFile::Meminfo),
        ino: PROC_INO_BASE + 7,
    },
    ProcEntry {
        path: b"/proc/uptime",
        kind: ProcKind::File(ProcFile::Uptime),
        ino: PROC_INO_BASE + 8,
    },
    ProcEntry {
        path: b"/proc/version",
        kind: ProcKind::File(ProcFile::Version),
        ino: PROC_INO_BASE + 9,
    },
];

/// The table row for an already-normalized absolute guest path.
fn lookup(path: &[u8]) -> Option<&'static ProcEntry> {
    PROC_ENTRIES.iter().find(|e| e.path == path)
}

/// The parent path of `path`: `/a/b` → `/a`, `/a` → `` (the guest root's parent is itself).
fn parent(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/') {
        Some(0) | None => &[],
        Some(i) => &path[..i],
    }
}

/// The last component of `path`.
fn last_component(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// The synthetic /proc layer. See the module doc.
pub struct ProcLayer {
    /// The guest's argv, NUL-separated, for `/proc/self/cmdline`.
    cmdline: Vec<u8>,
    /// The readlink target of `/proc/self/exe`.
    exe: Vec<u8>,
}

/// Suffix that marks the guest ELF on cold's own command line.
const ELF_SUFFIX: &str = ".elf";
/// `/proc/self/exe` target when the ELF path cannot be recovered from the command line.
const SELF_EXE_FALLBACK: &[u8] = b"/cold/guest.elf";

impl ProcLayer {
    pub fn new() -> ProcLayer {
        let argv = guest_argv_from_env();
        let exe = guest_exe_from_env().unwrap_or_else(|| SELF_EXE_FALLBACK.to_vec());
        ProcLayer { cmdline: argv, exe }
    }

    /// A layer with an explicit guest argv and exe path (unit tests, embedders).
    pub fn with_identity(cmdline: Vec<u8>, exe: Vec<u8>) -> ProcLayer {
        ProcLayer { cmdline, exe }
    }

    /// Generate one file's bytes. Runs at `open` time, off the resolve path, so it may allocate.
    fn content(&self, file: ProcFile) -> Vec<u8> {
        match file {
            ProcFile::Version => PROC_VERSION.as_bytes().to_vec(),
            ProcFile::Cpuinfo => PROC_CPUINFO.as_bytes().to_vec(),
            ProcFile::Cmdline => self.cmdline.clone(),
            ProcFile::Uptime => {
                // Seconds since boot from the host; the idle column is synthetic (equal to
                // uptime, as on a one-CPU view), and the decimals come from the same clock.
                let secs = sys::uptime_secs().unwrap_or(0);
                let mut ts = sys::Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                };
                unsafe { sys::clock_gettime(sys::CLOCK_REALTIME, &mut ts) };
                let centi = (ts.tv_nsec / NSEC_PER_CENTISEC) as u64;
                format!("{secs}.{centi:02} {secs}.{centi:02}\n").into_bytes()
            }
            ProcFile::Meminfo => {
                // MemTotal is the host's; MemFree is a synthetic half of it.
                let total = sys::total_memory().unwrap_or(0);
                format!(
                    "MemTotal:       {} kB\nMemFree:        {} kB\n",
                    total / KIB,
                    total / 2 / KIB
                )
                .into_bytes()
            }
            ProcFile::Status => format!(
                "Name:\tguest\nState:\tR (running)\nPid:\t{}\nPPid:\t0\n",
                std::process::id()
            )
            .into_bytes(),
        }
    }
}

impl Default for ProcLayer {
    fn default() -> Self {
        Self::new()
    }
}

/// The guest ELF's path on cold's own command line: the first argument ending in `.elf`.
fn guest_exe_from_env() -> Option<Vec<u8>> {
    std::env::args_os()
        .find(|a| a.to_str().is_some_and(|s| s.ends_with(ELF_SUFFIX)))
        .map(|a| {
            use std::os::unix::ffi::OsStrExt;
            a.as_os_str().as_bytes().to_vec()
        })
}

/// The guest's argv, NUL-separated, recovered from cold's own command line: the guest argv
/// is the ELF path plus everything after it, minus a `--` separator (which is exactly how
/// `cli.rs` builds it). HACK: the guest argv is known in `cli.rs`/`load.rs` and should travel
/// down through `FsSpec` into the stack; reading it back out of `env::args` matches every
/// invocation shape the CLI accepts today, but a `--argv0` override would not be reflected.
fn guest_argv_from_env() -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    let args: Vec<_> = std::env::args_os().collect();
    let Some(start) = args
        .iter()
        .position(|a| a.to_str().is_some_and(|s| s.ends_with(ELF_SUFFIX)))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (n, a) in args[start..].iter().enumerate() {
        if n == 1 && a.as_os_str() == "--" {
            continue;
        }
        out.extend_from_slice(a.as_os_str().as_bytes());
        out.push(0);
    }
    out
}

impl Layer for ProcLayer {
    fn name(&self) -> &'static str {
        "proc"
    }

    fn writable(&self) -> bool {
        false
    }

    fn stat(&self, path: &[u8], follow_last: bool) -> Result<LayerStat, LErr> {
        let Some(e) = lookup(path) else {
            return Err(LINUX_ENOENT);
        };
        if follow_last && matches!(e.kind, ProcKind::Symlink) {
            // The target lives outside the table; the stack's walk splices it into the path
            // before the final stat, so a direct follow here is a miss.
            return Err(LINUX_ENOENT);
        }
        Ok(e.stat())
    }

    fn readlink(&self, path: &[u8], out: &mut [u8]) -> Result<usize, LErr> {
        let Some(e) = lookup(path) else {
            return Err(LINUX_ENOENT);
        };
        match e.kind {
            ProcKind::Symlink => {
                if out.len() < self.exe.len() {
                    return Err(LINUX_ENAMETOOLONG);
                }
                out[..self.exe.len()].copy_from_slice(&self.exe);
                Ok(self.exe.len())
            }
            _ => Err(LINUX_EINVAL),
        }
    }

    fn read_dir(&self, path: &[u8]) -> Result<Vec<DirEnt>, LErr> {
        match lookup(path) {
            Some(e) if matches!(e.kind, ProcKind::Dir) => {}
            Some(_) => return Err(LINUX_ENOTDIR),
            None => return Err(LINUX_ENOENT),
        }
        Ok(PROC_ENTRIES
            .iter()
            .filter(|e| parent(e.path) == path)
            .map(|e| DirEnt {
                name: last_component(e.path).to_vec(),
                kind: e.kind.d_type(),
                ino: e.ino,
            })
            .collect())
    }

    fn open(&self, path: &[u8], flags: u32, _mode: u32) -> Result<Box<dyn FileHandle>, LErr> {
        if flags & LINUX_O_PATH != 0 {
            // A path-only descriptor: the entry's stat, no content behind it.
            let st = self.stat(path, flags & LINUX_O_NOFOLLOW as u32 == 0)?;
            if flags & LINUX_O_DIRECTORY as u32 != 0
                && st.mode & u32::from(sys::S_IFMT) != u32::from(sys::S_IFDIR)
            {
                return Err(LINUX_ENOTDIR);
            }
            return Ok(Box::new(PathHandle::new(st)));
        }
        if u64::from(flags) & MUTATING_OPEN_MASK != 0 {
            return Err(LINUX_EROFS);
        }
        let Some(e) = lookup(path) else {
            return Err(LINUX_ENOENT);
        };
        match e.kind {
            // resolve() splices a symlink's target into the path before open, and the target
            // is not in this layer — so an open that still names the link misses.
            ProcKind::Symlink => Err(LINUX_ENOENT),
            ProcKind::Dir => Ok(Box::new(ProcHandle {
                data: Cursor::new(Vec::new()),
                st: e.stat(),
                is_dir: true,
            })),
            ProcKind::File(f) => Ok(Box::new(ProcHandle {
                data: Cursor::new(self.content(f)),
                st: e.stat(),
                is_dir: false,
            })),
        }
    }
}

/// An open /proc file: generated bytes behind a cursor. Reads of a directory are `EISDIR`,
/// writes are `EROFS`.
struct ProcHandle {
    data: Cursor<Vec<u8>>,
    st: LayerStat,
    is_dir: bool,
}

impl FileHandle for ProcHandle {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, LErr> {
        if self.is_dir {
            return Err(LINUX_EISDIR);
        }
        self.data.read(buf).map_err(|_| LINUX_EIO)
    }

    fn write(&mut self, _buf: &[u8]) -> Result<usize, LErr> {
        Err(LINUX_EROFS)
    }

    fn lseek(&mut self, off: i64, whence: i32) -> Result<u64, LErr> {
        let cur = self.data.position() as i64;
        let len = self.data.get_ref().len() as i64;
        let new = match whence {
            SEEK_SET => off,
            SEEK_CUR => cur + off,
            SEEK_END => len + off,
            _ => return Err(LINUX_EINVAL),
        };
        if new < 0 {
            return Err(LINUX_EINVAL);
        }
        self.data.set_position(new as u64);
        Ok(new as u64)
    }

    fn stat(&self) -> Result<LayerStat, LErr> {
        Ok(self.st.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{GUEST_PATH_MAX, LINUX_EBADF, LINUX_O_CREAT, LINUX_O_WRONLY};

    fn layer() -> ProcLayer {
        ProcLayer::with_identity(b"guest\0arg1\0".to_vec(), b"/guest.elf".to_vec())
    }

    fn read_all(h: &mut dyn FileHandle) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 16];
        loop {
            match h.read(&mut buf) {
                Ok(0) => return out,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) => panic!("read failed: {e}"),
            }
        }
    }

    #[test]
    fn stat_answers_from_the_table() {
        let l = layer();
        assert_eq!(l.stat(b"/proc", true).unwrap().mode, PROC_DIR_MODE);
        let st = l.stat(b"/proc/self", true).unwrap();
        assert_eq!(st.mode, PROC_DIR_MODE);
        assert_eq!(st.size, 0, "procfs files and dirs report size 0");
        assert_eq!(l.stat(b"/proc/version", true).unwrap().mode, PROC_FILE_MODE);
        assert_eq!(
            l.stat(b"/proc/self/exe", false).unwrap().mode,
            PROC_LINK_MODE
        );
        // Following the link leaves the table: the stack's walk splices the target instead.
        assert_eq!(l.stat(b"/proc/self/exe", true), Err(LINUX_ENOENT));
        assert_eq!(l.stat(b"/proc/nope", true), Err(LINUX_ENOENT));
        assert_eq!(l.stat(b"/etc/passwd", true), Err(LINUX_ENOENT));
        // The inodes are stable and distinct.
        let a = l.stat(b"/proc/version", true).unwrap().ino;
        let b = l.stat(b"/proc/uptime", true).unwrap().ino;
        assert_ne!(a, b);
    }

    #[test]
    fn readlink_and_read_dir_come_from_the_table() {
        let l = layer();
        let mut buf = [0u8; 64];
        let n = l.readlink(b"/proc/self/exe", &mut buf).unwrap();
        assert_eq!(&buf[..n], b"/guest.elf");
        let mut tiny = [0u8; 4];
        assert_eq!(
            l.readlink(b"/proc/self/exe", &mut tiny),
            Err(LINUX_ENAMETOOLONG)
        );
        assert_eq!(l.readlink(b"/proc/version", &mut buf), Err(LINUX_EINVAL));
        assert_eq!(l.readlink(b"/proc/nope", &mut buf), Err(LINUX_ENOENT));

        let ents = l.read_dir(b"/proc").unwrap();
        let names: Vec<(&[u8], u8)> = ents.iter().map(|e| (&e.name[..], e.kind)).collect();
        assert_eq!(
            names,
            [
                (&b"self"[..], DT_DIR),
                (&b"cpuinfo"[..], DT_REG),
                (&b"meminfo"[..], DT_REG),
                (&b"uptime"[..], DT_REG),
                (&b"version"[..], DT_REG),
            ]
        );
        let ents = l.read_dir(b"/proc/self").unwrap();
        let names: Vec<&[u8]> = ents.iter().map(|e| &e.name[..]).collect();
        assert_eq!(names, [&b"cmdline"[..], &b"exe"[..], &b"status"[..]]);
        assert_eq!(l.read_dir(b"/proc/version"), Err(LINUX_ENOTDIR));
        assert_eq!(l.read_dir(b"/nope"), Err(LINUX_ENOENT));
        // DirEnt is what read_dir returns; the stack packs these into getdents64 records.
        assert!(ents.iter().all(|e: &DirEnt| e.ino >= PROC_INO_BASE));
    }

    #[test]
    fn open_generates_content_and_the_handle_reads_seeks_and_stats() {
        let l = layer();
        let mut h = l.open(b"/proc/self/cmdline", 0, 0).unwrap();
        assert_eq!(read_all(&mut *h), b"guest\0arg1\0");
        assert_eq!(h.stat().unwrap().mode, PROC_FILE_MODE);

        let mut h = l.open(b"/proc/version", 0, 0).unwrap();
        assert_eq!(read_all(&mut *h), PROC_VERSION.as_bytes());

        // lseek rewinds and the reread agrees.
        let mut h = l.open(b"/proc/version", 0, 0).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(h.read(&mut buf).unwrap(), 8);
        assert_eq!(h.lseek(0, SEEK_SET).unwrap(), 0);
        let mut again = [0u8; 8];
        assert_eq!(h.read(&mut again).unwrap(), 8);
        assert_eq!(buf, again);
        assert_eq!(h.lseek(0, SEEK_END).unwrap(), PROC_VERSION.len() as u64);
        assert_eq!(h.lseek(-1, SEEK_SET), Err(LINUX_EINVAL));

        // uptime is generated per open and has the two-column shape.
        let mut h = l.open(b"/proc/uptime", 0, 0).unwrap();
        let up = read_all(&mut *h);
        assert!(up.ends_with(b"\n"));
        let line = &up[..up.len() - 1];
        let mut parts = line.split(|&b| b == b' ');
        let (Some(a), Some(b), None) = (parts.next(), parts.next(), parts.next()) else {
            panic!("uptime shape: {:?}", String::from_utf8_lossy(&up))
        };
        assert!(
            a.contains(&b'.') && b.contains(&b'.'),
            "{:?}",
            String::from_utf8_lossy(&up)
        );
    }

    #[test]
    fn a_very_long_cmdline_is_served_whole() {
        // The cmdline bytes are generated and sized at open time, never copied into a
        // fixed buffer: an argv[0] longer than Linux PATH_MAX must round-trip exactly.
        const LONG_PATH: usize = 4 * GUEST_PATH_MAX + 100; // > 4096 (Linux PATH_MAX)
        let mut argv0 = vec![b'a'; LONG_PATH];
        argv0.extend_from_slice(b".elf");
        let mut cmdline = argv0.clone();
        cmdline.push(0);
        cmdline.extend_from_slice(b"arg1\0arg2\0");
        let l = ProcLayer::with_identity(cmdline.clone(), argv0.clone());

        let mut h = l.open(b"/proc/self/cmdline", 0, 0).unwrap();
        assert_eq!(h.lseek(0, SEEK_END).unwrap(), cmdline.len() as u64);
        assert_eq!(h.lseek(0, SEEK_SET).unwrap(), 0);
        assert_eq!(read_all(&mut *h), cmdline);

        // /proc/self/exe likewise serves the full target when the caller's buffer fits.
        let mut out = vec![0u8; argv0.len() + 1];
        let n = l.readlink(b"/proc/self/exe", &mut out).unwrap();
        assert_eq!(&out[..n], &argv0[..]);
        let mut tiny = [0u8; 8];
        assert_eq!(
            l.readlink(b"/proc/self/exe", &mut tiny),
            Err(LINUX_ENAMETOOLONG)
        );
    }

    #[test]
    fn o_path_opens_a_path_only_handle() {
        let l = layer();
        let mut h = l
            .open(b"/proc/version", LINUX_O_PATH, 0)
            .expect("O_PATH open");
        assert_eq!(h.stat().unwrap().mode, PROC_FILE_MODE);
        assert_eq!(h.lseek(0, SEEK_END), Ok(0), "procfs files report size 0");
        let mut buf = [0u8; 8];
        assert_eq!(h.read(&mut buf), Err(LINUX_EBADF));
        assert_eq!(h.write(b"x"), Err(LINUX_EBADF));
        // O_PATH|O_DIRECTORY on a file is ENOTDIR; on a directory it works.
        assert_eq!(
            l.open(b"/proc/version", LINUX_O_PATH | LINUX_O_DIRECTORY as u32, 0)
                .err(),
            Some(LINUX_ENOTDIR)
        );
        l.open(b"/proc", LINUX_O_PATH | LINUX_O_DIRECTORY as u32, 0)
            .unwrap();
        assert_eq!(
            l.open(b"/proc/nope", LINUX_O_PATH, 0).err(),
            Some(LINUX_ENOENT)
        );
        // Without O_NOFOLLOW the /proc/self/exe link follows out of the table: ENOENT.
        assert_eq!(
            l.open(b"/proc/self/exe", LINUX_O_PATH, 0).err(),
            Some(LINUX_ENOENT)
        );
        l.open(b"/proc/self/exe", LINUX_O_PATH | LINUX_O_NOFOLLOW as u32, 0)
            .unwrap();
    }

    #[test]
    fn the_layer_is_read_only_everywhere() {
        let l = layer();
        assert!(!l.writable());
        // A mutating open is EROFS before any table lookup.
        assert_eq!(
            l.open(b"/proc/version", LINUX_O_WRONLY as u32, 0).err(),
            Some(LINUX_EROFS)
        );
        assert_eq!(
            l.open(b"/proc/new", (LINUX_O_CREAT | LINUX_O_WRONLY) as u32, 0o644)
                .err(),
            Some(LINUX_EROFS)
        );
        // So is a write on an open handle, and every trait-default mutation.
        let mut h = l.open(b"/proc/version", 0, 0).unwrap();
        assert_eq!(h.write(b"x"), Err(LINUX_EROFS));
        assert_eq!(l.mkdir(b"/proc/x", 0o755), Err(LINUX_EROFS));
        assert_eq!(l.unlink(b"/proc/version", false), Err(LINUX_EROFS));
        assert_eq!(l.rename(b"/proc/a", b"/proc/b"), Err(LINUX_EROFS));
        assert_eq!(l.symlink(b"/t", b"/proc/l"), Err(LINUX_EROFS));
        // A directory opens read-only but does not read.
        let mut h = l.open(b"/proc", 0, 0).unwrap();
        assert_eq!(h.stat().unwrap().mode, PROC_DIR_MODE);
        let mut buf = [0u8; 8];
        assert_eq!(h.read(&mut buf), Err(LINUX_EISDIR));
        // Unknown paths and symlink opens miss.
        assert_eq!(l.open(b"/proc/nope", 0, 0).err(), Some(LINUX_ENOENT));
        assert_eq!(l.open(b"/proc/self/exe", 0, 0).err(), Some(LINUX_ENOENT));
    }
}

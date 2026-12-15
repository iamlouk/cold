//! The 9P2000.L **client** layer: a [`Layer`] backed by a 9p server over a unix socket or
//! TCP. Sync core, std-only (clap is the only dependency), matching the ninep.md locks.
//!
//! Shape: [`Transport`] is the framed byte stream (`send`/`recv_exact`); [`Conn`] does
//! request/response over it with one outstanding request at a time, serialized by a
//! `Mutex` — 9p tags are per-connection, so one lock is simple and correct
//! (TODO(perf): pipelining). [`P9ClientLayer`] speaks `Tversion` (9P2000.L) + `Tattach`
//! (fid 0 = root, afid `NOFID`) on connect, then implements [`Layer`] with whole-path
//! `Twalk`s from the root fid; every helper allocates a fresh fid and `Tclunk`s it when
//! done, and open handles clunk on drop. `Rerror.ecode` is already a Linux errno in
//! 9P2000.L, so it passes straight through as the layer's `LErr`.
//!
//! `readlink` is a real `Treadlink` (any 9P2000.L server answers it; a non-link is EINVAL,
//! which is what the resolve walk's symlink probe expects); `open` with `O_CREAT` is a
//! `Tlcreate` in the parent directory, and the fid it takes becomes the new file's handle.
//! `O_PATH` passes through `Tlopen` flags — the server's layer answers EBADF on
//! read/write of the path-only fid. `read_dir` is a `Treaddir` loop over dirent records.
//! `lseek` is emulated client-side: 9P2000.L has no `Tlseek`, so the handle tracks the offset
//! and issues `Tread`/`Twrite` at it. Every call allocates and blocks on the socket (the reply
//! is heap-decoded), which is why the runtime reaches this layer only from a `BlockingOp`'s
//! `perform`, never inline in the SIGTRAP handler (see `layer.rs`'s module doc).

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::layer::{FileHandle, LErr, Layer, LayerStat, SetAttr, LINUX_O_PATH, MODE_PERMS};
use crate::p9::{self, Msg, Stat};
use crate::runtime::{
    LINUX_EINVAL, LINUX_EIO, LINUX_ENAMETOOLONG, LINUX_ENOENT, LINUX_EROFS, LINUX_O_ACCMODE,
    LINUX_O_APPEND, LINUX_O_CREAT, LINUX_O_DIRECTORY, LINUX_O_EXCL, LINUX_O_TRUNC, SEEK_CUR,
    SEEK_END, SEEK_SET,
};
use crate::sys;

/// The fid `Tattach` gives us: the server's root.
const ROOT_FID: u32 = 0;
/// First fid the client allocates (0 is the root).
const FIRST_FID: u32 = 1;
/// `Tattach` uname/aname: stable strings, the aname is the server's root.
const UNAME: &[u8] = b"cold";
const ANAME: &[u8] = b"";
/// How long `connect_tcp` waits for the SYN handshake.
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// `Tmkdir`/`Tsymlink` gid field: -1, "the server's choice".
const NEW_ENTRY_GID: u32 = u32::MAX;
/// The `count:4` field of `Tread`/`Rread`/`Twrite`.
const COUNT_LEN: usize = 4;
/// The `O_*` bits 9P2000.L `Tlopen` understands; the numeric space is Linux's (design §5.2).
/// `O_CREAT` is deliberately absent — creation is `Tlcreate`'s job — and `O_PATH` passes
/// through so the server answers a path-only open.
const OPEN_FLAGS_9P: u32 = (LINUX_O_ACCMODE
    | LINUX_O_TRUNC
    | LINUX_O_APPEND
    | LINUX_O_EXCL
    | LINUX_O_DIRECTORY
    | LINUX_O_PATH as u64) as u32;
/// 9P2000.L `Rerror.ecode` is a Linux errno; anything outside the Linux range is garbage.
const MAX_LINUX_ERRNO: u32 = 4095;
/// 9P2000.L stat carries no nlink/rdev/ctime — the fixed values the layer reports.
const WIRE_NLINK: u32 = 1;
const WIRE_RDEV: u64 = 0;

/// A framed 9P byte stream: whole messages out, exact byte counts in.
pub trait Transport: Send {
    fn send(&mut self, bytes: &[u8]) -> io::Result<()>;
    fn recv_exact(&mut self, buf: &mut [u8]) -> io::Result<()>;
}

struct UnixTransport(UnixStream);
struct TcpTransport(TcpStream);

impl Transport for UnixTransport {
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.write_all(bytes)
    }
    fn recv_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        self.0.read_exact(buf)
    }
}

impl Transport for TcpTransport {
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.write_all(bytes)
    }
    fn recv_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        self.0.read_exact(buf)
    }
}

/// 9P2000.L `Rerror.ecode` is already a Linux errno, so the layer's `LErr` is it unchanged;
/// only out-of-range garbage is clamped to EIO.
fn ecode_to_lerr(ecode: u32) -> LErr {
    if ecode == 0 || ecode > MAX_LINUX_ERRNO {
        LINUX_EIO
    } else {
        u64::from(ecode)
    }
}

/// The largest `Tread` count that fits one `Rread` inside the negotiated msize.
fn max_read_count(msize: u32) -> usize {
    (msize as usize).saturating_sub(p9::HEADER_LEN + COUNT_LEN)
}

/// The connection: transport + negotiated msize + tag/fid allocators. All access is through
/// the `Mutex` in [`Shared`], so there is exactly one outstanding request.
struct Conn {
    transport: Box<dyn Transport>,
    msize: u32,
    next_tag: u16,
    next_fid: u32,
}

impl Conn {
    fn tag(&mut self) -> u16 {
        let t = self.next_tag;
        self.next_tag = self.next_tag.wrapping_add(1);
        t
    }

    fn alloc_fid(&mut self) -> u32 {
        let f = self.next_fid;
        self.next_fid = self.next_fid.wrapping_add(1);
        if self.next_fid == p9::NOFID {
            self.next_fid = FIRST_FID;
        }
        f
    }

    /// Encode, send, read one framed reply, decode it. `Rerror` becomes its errno; transport
    /// and framing failures become EIO.
    fn transact(&mut self, msg: Msg) -> Result<Msg, LErr> {
        let bytes = msg.encode();
        self.transport.send(&bytes).map_err(|_| LINUX_EIO)?;
        let mut hdr = [0u8; p9::HEADER_LEN];
        self.transport.recv_exact(&mut hdr).map_err(|_| LINUX_EIO)?;
        let size = u32::from_le_bytes(
            hdr[p9::OFF_SIZE..p9::OFF_SIZE + p9::SIZE_LEN]
                .try_into()
                .unwrap(),
        );
        p9::check_msg_size(size).map_err(|_| LINUX_EIO)?;
        let mut frame = hdr.to_vec();
        frame.resize(size as usize, 0);
        self.transport
            .recv_exact(&mut frame[p9::HEADER_LEN..])
            .map_err(|_| LINUX_EIO)?;
        match Msg::decode(&frame) {
            Ok((reply, used)) if used == frame.len() => match reply {
                Msg::Rerror { ecode, .. } => Err(ecode_to_lerr(ecode)),
                other => Ok(other),
            },
            _ => Err(LINUX_EIO),
        }
    }

    /// `transact` plus the reply-shape check: type `want`, same tag as the request.
    fn call(&mut self, msg: Msg, want: u8) -> Result<Msg, LErr> {
        let tag = msg.tag();
        let reply = self.transact(msg)?;
        if reply.type_byte() == want && reply.tag() == tag {
            Ok(reply)
        } else {
            Err(LINUX_EIO)
        }
    }
}

/// Split a normalized absolute guest path into its components (no empty ones).
fn components(path: &[u8]) -> Vec<&[u8]> {
    path.split(|&b| b == b'/')
        .filter(|c| !c.is_empty())
        .collect()
}

/// Split a path into its parent's components and its final component.
fn split_parent(path: &[u8]) -> (Vec<&[u8]>, &[u8]) {
    let comps = components(path);
    match comps.split_last() {
        Some((name, parent)) => (parent.to_vec(), name),
        None => (Vec::new(), b""),
    }
}

/// Walk from the root fid to `comps`, returning an owned fid for the target (the caller
/// clunks it). A zero-component walk clones the root fid, so the result is always owned.
fn walk_comps(c: &mut Conn, comps: &[&[u8]]) -> Result<u32, LErr> {
    let mut chunks: Vec<Vec<&[u8]>> = comps.chunks(p9::MAX_WELEM).map(|ch| ch.to_vec()).collect();
    if chunks.is_empty() {
        chunks.push(Vec::new());
    }
    let mut cur = ROOT_FID;
    for chunk in &chunks {
        let next = c.alloc_fid();
        let names: Vec<Vec<u8>> = chunk.iter().map(|n| n.to_vec()).collect();
        let tag = c.tag();
        let walked = c.call(
            Msg::Twalk {
                tag,
                fid: cur,
                newfid: next,
                names,
            },
            p9::R_WALK,
        );
        let full = matches!(&walked, Ok(Msg::Rwalk { qids, .. }) if qids.len() == chunk.len());
        if !full {
            if cur != ROOT_FID {
                let t = c.tag();
                c.call(Msg::Tclunk { tag: t, fid: cur }, p9::R_CLUNK)?;
            }
            let t = c.tag();
            let _ = c.call(Msg::Tclunk { tag: t, fid: next }, p9::R_CLUNK);
            // A partial walk means the path does not exist; an Rerror carries the real cause.
            return Err(walked.err().unwrap_or(LINUX_ENOENT));
        }
        if cur != ROOT_FID {
            let t = c.tag();
            c.call(Msg::Tclunk { tag: t, fid: cur }, p9::R_CLUNK)?;
        }
        cur = next;
    }
    Ok(cur)
}

fn walk_path(c: &mut Conn, path: &[u8]) -> Result<u32, LErr> {
    let comps = components(path);
    walk_comps(c, &comps)
}

fn clunk(c: &mut Conn, fid: u32) -> Result<(), LErr> {
    let tag = c.tag();
    c.call(Msg::Tclunk { tag, fid }, p9::R_CLUNK).map(|_| ())
}

/// p9 stat → the layer's Linux-shaped stat. uid/gid travel as decimal strings on the wire.
fn layer_stat(s: &Stat) -> LayerStat {
    let id = |s: &[u8]| {
        std::str::from_utf8(s)
            .ok()
            .and_then(|t| t.parse().ok())
            .unwrap_or(0)
    };
    LayerStat {
        mode: s.mode,
        size: s.length,
        ino: s.qid.path,
        nlink: WIRE_NLINK,
        uid: id(&s.uid),
        gid: id(&s.gid),
        atime: i64::from(s.atime),
        mtime: i64::from(s.mtime),
        ctime: i64::from(s.mtime),
        rdev: WIRE_RDEV,
    }
}

/// Shared connection behind the layer and every open handle.
struct Shared {
    conn: Mutex<Conn>,
}

/// A 9P2000.L server as a [`Layer`]. Build with [`P9ClientLayer::connect_unix`] or
/// [`P9ClientLayer::connect_tcp`] (both default to writable; [`P9ClientLayer::with_writable`]
/// applies the `:ro` suffix).
pub struct P9ClientLayer {
    shared: Arc<Shared>,
    writable: bool,
}

impl P9ClientLayer {
    /// Connect over a unix socket and run the `Tversion`/`Tattach` handshake.
    pub fn connect_unix(path: &str) -> Result<P9ClientLayer, String> {
        let stream = UnixStream::connect(path)
            .map_err(|e| format!("9p: cannot connect to unix socket {path:?}: {e}"))?;
        Self::connect(Box::new(UnixTransport(stream)), true)
    }

    /// Connect over TCP with a bounded connect timeout, then the same handshake.
    pub fn connect_tcp(host: &str, port: u16) -> Result<P9ClientLayer, String> {
        let addr = (host, port)
            .to_socket_addrs()
            .map_err(|e| format!("9p: cannot resolve {host}:{port}: {e}"))?
            .next()
            .ok_or_else(|| format!("9p: {host}:{port} resolved to no address"))?;
        let stream = TcpStream::connect_timeout(&addr, TCP_CONNECT_TIMEOUT)
            .map_err(|e| format!("9p: cannot connect to {host}:{port}: {e}"))?;
        Self::connect(Box::new(TcpTransport(stream)), true)
    }

    /// Apply the `:ro`/`:rw` suffix of the layer spec (the `connect_*` constructors are RW).
    pub fn with_writable(mut self, writable: bool) -> Self {
        self.writable = writable;
        self
    }

    fn connect(transport: Box<dyn Transport>, writable: bool) -> Result<P9ClientLayer, String> {
        let mut conn = Conn {
            transport,
            msize: p9::DEFAULT_MSIZE,
            next_tag: 0,
            next_fid: FIRST_FID,
        };
        let r = conn
            .transact(Msg::Tversion {
                tag: p9::NOTAG,
                msize: p9::DEFAULT_MSIZE,
                version: p9::VERSION_9P2000L.as_bytes().to_vec(),
            })
            .map_err(|e| format!("9p: Tversion failed (errno {e})"))?;
        let Msg::Rversion { msize, version, .. } = r else {
            return Err(format!(
                "9p: Tversion got a {} reply",
                p9::type_name(r.type_byte()).unwrap_or("unknown")
            ));
        };
        if version != p9::VERSION_9P2000L.as_bytes() {
            return Err(format!(
                "9p: server speaks {:?}, not 9P2000.L",
                String::from_utf8_lossy(&version)
            ));
        }
        if (msize as usize) < p9::HEADER_LEN + COUNT_LEN {
            return Err(format!("9p: server negotiated an unusable msize {msize}"));
        }
        conn.msize = msize;
        let tag = conn.tag();
        let r = conn
            .transact(Msg::Tattach {
                tag,
                fid: ROOT_FID,
                afid: p9::NOFID,
                uname: UNAME.to_vec(),
                aname: ANAME.to_vec(),
            })
            .map_err(|e| format!("9p: Tattach failed (errno {e})"))?;
        if !matches!(r, Msg::Rattach { .. }) {
            return Err(format!(
                "9p: Tattach got a {} reply",
                p9::type_name(r.type_byte()).unwrap_or("unknown")
            ));
        }
        Ok(P9ClientLayer {
            shared: Arc::new(Shared {
                conn: Mutex::new(conn),
            }),
            writable,
        })
    }

    fn require_writable(&self) -> Result<(), LErr> {
        if self.writable {
            Ok(())
        } else {
            Err(LINUX_EROFS)
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Conn> {
        self.shared.conn.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Layer for P9ClientLayer {
    fn name(&self) -> &'static str {
        "9p"
    }

    fn writable(&self) -> bool {
        self.writable
    }

    fn stat(&self, path: &[u8], _follow_last: bool) -> Result<LayerStat, LErr> {
        // The wire walk follows the last component server-side; a true nofollow lstat is not
        // expressible in this codec (there is no Treadlink/lstat-nofollow message in use).
        let mut c = self.lock();
        let fid = walk_path(&mut c, path)?;
        let tag = c.tag();
        let r = c.call(Msg::Tlstat { tag, fid }, p9::R_LSTAT);
        clunk(&mut c, fid)?;
        match r? {
            Msg::Rlstat { stat, .. } => Ok(layer_stat(&stat)),
            _ => Err(LINUX_EIO),
        }
    }

    fn readlink(&self, path: &[u8], out: &mut [u8]) -> Result<usize, LErr> {
        // A real Treadlink: any 9P2000.L server answers it, and a non-symlink gets EINVAL —
        // which is exactly what the resolve walk's per-component probe expects.
        let mut c = self.lock();
        let fid = walk_path(&mut c, path)?;
        let tag = c.tag();
        let target = match c.call(Msg::Treadlink { tag, fid }, p9::R_READLINK) {
            Ok(Msg::Rreadlink { target, .. }) => target,
            Ok(_) => {
                let _ = clunk(&mut c, fid);
                return Err(LINUX_EIO);
            }
            Err(e) => {
                let _ = clunk(&mut c, fid);
                return Err(e);
            }
        };
        clunk(&mut c, fid)?;
        if target.len() > out.len() {
            return Err(LINUX_ENAMETOOLONG);
        }
        out[..target.len()].copy_from_slice(&target);
        Ok(target.len())
    }

    fn read_dir(&self, path: &[u8]) -> Result<Vec<crate::layer::DirEnt>, LErr> {
        // Treaddir loop: each reply carries dirent records up to `count`, the record's
        // own offset is the cookie for the next call, and an empty reply ends the listing.
        let mut c = self.lock();
        let fid = walk_path(&mut c, path)?;
        let mut ents = Vec::new();
        let mut offset = 0u64;
        let mut result = Ok(());
        loop {
            let count = max_read_count(c.msize) as u32;
            let tag = c.tag();
            let data = match c.call(
                Msg::Treaddir {
                    tag,
                    fid,
                    offset,
                    count,
                },
                p9::R_READDIR,
            ) {
                Ok(Msg::Rreaddir { data, .. }) => data,
                Ok(_) => {
                    result = Err(LINUX_EIO);
                    break;
                }
                Err(e) => {
                    result = Err(e);
                    break;
                }
            };
            if data.is_empty() {
                break;
            }
            let mut at = 0usize;
            while at < data.len() {
                let mut r = p9::Reader::at(&data, at);
                let parsed: Result<(p9::Qid, u64, u8, Vec<u8>), p9::P9Error> =
                    (|| Ok((r.qid()?, r.u64()?, r.u8()?, r.string()?.to_vec())))();
                match parsed {
                    Ok((qid, next, kind, name)) if next > offset => {
                        offset = next;
                        at = r.pos();
                        ents.push(crate::layer::DirEnt {
                            name,
                            kind,
                            ino: qid.path,
                        });
                    }
                    _ => {
                        result = Err(LINUX_EIO);
                        break;
                    }
                }
            }
            if result.is_err() {
                break;
            }
        }
        let _ = clunk(&mut c, fid);
        result.map(|_| ents)
    }

    fn open(&self, path: &[u8], flags: u32, mode: u32) -> Result<Box<dyn FileHandle>, LErr> {
        if flags & LINUX_O_CREAT as u32 != 0 && flags & LINUX_O_PATH == 0 {
            // O_CREAT is a Tlcreate in the parent directory; the fid it takes becomes the
            // new file's handle. (Under O_PATH Linux ignores O_CREAT, so that combination
            // falls through to the path-only Tlopen below.)
            self.require_writable()?;
            let (parent, name) = split_parent(path);
            if name.is_empty() {
                return Err(LINUX_EINVAL);
            }
            let mut c = self.lock();
            let dfid = walk_comps(&mut c, &parent)?;
            let tag = c.tag();
            let r = c.call(
                Msg::Tlcreate {
                    tag,
                    fid: dfid,
                    name: name.to_vec(),
                    flags: flags & OPEN_FLAGS_9P,
                    mode,
                    gid: NEW_ENTRY_GID,
                },
                p9::R_LCREATE,
            );
            return match r {
                Ok(Msg::Rlcreate { .. }) => Ok(Box::new(P9Handle {
                    shared: self.shared.clone(),
                    fid: dfid,
                    offset: 0,
                })),
                Ok(_) => {
                    let _ = clunk(&mut c, dfid);
                    Err(LINUX_EIO)
                }
                Err(e) => {
                    let _ = clunk(&mut c, dfid);
                    Err(e)
                }
            };
        }
        let mut c = self.lock();
        let fid = walk_path(&mut c, path)?;
        let tag = c.tag();
        let r = c.call(
            Msg::Tlopen {
                tag,
                fid,
                flags: flags & OPEN_FLAGS_9P,
            },
            p9::R_LOPEN,
        );
        match r {
            Ok(_) => Ok(Box::new(P9Handle {
                shared: self.shared.clone(),
                fid,
                offset: 0,
            })),
            Err(e) => {
                let _ = clunk(&mut c, fid);
                Err(e)
            }
        }
    }

    fn mkdir(&self, path: &[u8], mode: u32) -> Result<(), LErr> {
        self.require_writable()?;
        let (parent, name) = split_parent(path);
        if name.is_empty() {
            return Err(LINUX_EINVAL);
        }
        let mut c = self.lock();
        let dfid = walk_comps(&mut c, &parent)?;
        let tag = c.tag();
        let r = c.call(
            Msg::Tmkdir {
                tag,
                dfid,
                name: name.to_vec(),
                mode,
                gid: NEW_ENTRY_GID,
            },
            p9::R_MKDIR,
        );
        clunk(&mut c, dfid)?;
        r.map(|_| ())
    }

    fn unlink(&self, path: &[u8], _dir: bool) -> Result<(), LErr> {
        self.require_writable()?;
        // Tremove removes the file or an empty directory and clunks the fid.
        let mut c = self.lock();
        let fid = walk_path(&mut c, path)?;
        let tag = c.tag();
        c.call(Msg::Tremove { tag, fid }, p9::R_REMOVE).map(|_| ())
    }

    fn rename(&self, old: &[u8], new: &[u8]) -> Result<(), LErr> {
        self.require_writable()?;
        let (new_parent, new_name) = split_parent(new);
        if new_name.is_empty() {
            return Err(LINUX_EINVAL);
        }
        let mut c = self.lock();
        let fid = walk_path(&mut c, old)?;
        let dfid = walk_comps(&mut c, &new_parent)?;
        let tag = c.tag();
        let r = c.call(
            Msg::Trename {
                tag,
                fid,
                dfid,
                name: new_name.to_vec(),
            },
            p9::R_RENAME,
        );
        clunk(&mut c, dfid)?;
        r.map(|_| ())
    }

    fn symlink(&self, target: &[u8], path: &[u8]) -> Result<(), LErr> {
        self.require_writable()?;
        let (parent, name) = split_parent(path);
        if name.is_empty() {
            return Err(LINUX_EINVAL);
        }
        let mut c = self.lock();
        let dfid = walk_comps(&mut c, &parent)?;
        let tag = c.tag();
        let r = c.call(
            Msg::Tsymlink {
                tag,
                dfid,
                name: name.to_vec(),
                symtgt: target.to_vec(),
                gid: NEW_ENTRY_GID,
            },
            p9::R_SYMLINK,
        );
        clunk(&mut c, dfid)?;
        r.map(|_| ())
    }

    fn link(&self, old: &[u8], new: &[u8]) -> Result<(), LErr> {
        self.require_writable()?;
        let (new_parent, new_name) = split_parent(new);
        if new_name.is_empty() {
            return Err(LINUX_EINVAL);
        }
        let mut c = self.lock();
        let dfid = walk_comps(&mut c, &new_parent)?;
        let fid = walk_path(&mut c, old)?;
        let tag = c.tag();
        let r = c.call(
            Msg::Tlink {
                tag,
                dfid,
                fid,
                name: new_name.to_vec(),
            },
            p9::R_LINK,
        );
        clunk(&mut c, dfid)?;
        clunk(&mut c, fid)?;
        r.map(|_| ())
    }

    fn set_attr(&self, path: &[u8], attr: &SetAttr) -> Result<(), LErr> {
        self.require_writable()?;
        let mut c = self.lock();
        let fid = walk_path(&mut c, path)?;
        let tag = c.tag();
        let r = c.call(Msg::Tlstat { tag, fid }, p9::R_LSTAT);
        let Msg::Rlstat { mut stat, .. } = r? else {
            let _ = clunk(&mut c, fid);
            return Err(LINUX_EIO);
        };
        let secs = |t: i64| t.clamp(0, i64::from(u32::MAX)) as u32;
        if let Some(mode) = attr.mode {
            stat.mode = (stat.mode & u32::from(sys::S_IFMT)) | (mode & MODE_PERMS);
        }
        if let Some(uid) = attr.uid {
            stat.uid = uid.to_string().into_bytes();
        }
        if let Some(gid) = attr.gid {
            stat.gid = gid.to_string().into_bytes();
        }
        if let Some(size) = attr.size {
            stat.length = size;
        }
        if let Some(t) = attr.mtime {
            stat.mtime = secs(t);
        }
        if let Some(t) = attr.atime {
            stat.atime = secs(t);
        }
        let tag = c.tag();
        let r = c.call(Msg::Twstat { tag, fid, stat }, p9::R_WSTAT);
        clunk(&mut c, fid)?;
        r.map(|_| ())
    }
}

/// An open file on the 9p server: a fid plus the client-side offset (9P2000.L has no lseek).
struct P9Handle {
    shared: Arc<Shared>,
    fid: u32,
    offset: u64,
}

impl P9Handle {
    fn lock(&self) -> std::sync::MutexGuard<'_, Conn> {
        self.shared.conn.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl FileHandle for P9Handle {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, LErr> {
        let offset = self.offset;
        let n = {
            let mut c = self.lock();
            let count = max_read_count(c.msize).min(buf.len()) as u32;
            if count == 0 {
                return Ok(0);
            }
            let tag = c.tag();
            let r = c.call(
                Msg::Tread {
                    tag,
                    fid: self.fid,
                    offset,
                    count,
                },
                p9::R_READ,
            )?;
            let Msg::Rread { data, .. } = r else {
                return Err(LINUX_EIO);
            };
            let n = data.len();
            buf[..n].copy_from_slice(&data);
            n
        };
        self.offset = offset + n as u64;
        Ok(n)
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize, LErr> {
        let offset = self.offset;
        let count = {
            let mut c = self.lock();
            let tag = c.tag();
            let r = c.call(
                Msg::Twrite {
                    tag,
                    fid: self.fid,
                    offset,
                    data: buf.to_vec(),
                },
                p9::R_WRITE,
            )?;
            let Msg::Rwrite { count, .. } = r else {
                return Err(LINUX_EIO);
            };
            count
        };
        self.offset = offset + u64::from(count);
        Ok(count as usize)
    }

    fn lseek(&mut self, off: i64, whence: i32) -> Result<u64, LErr> {
        // Emulated: the offset lives in the handle, Tread/Twrite take it explicitly.
        let base: i64 = match whence {
            SEEK_SET => 0,
            SEEK_CUR => i64::try_from(self.offset).unwrap_or(i64::MAX),
            SEEK_END => {
                let mut c = self.lock();
                let tag = c.tag();
                let r = c.call(Msg::Tlstat { tag, fid: self.fid }, p9::R_LSTAT)?;
                match r {
                    Msg::Rlstat { stat, .. } => stat.length as i64,
                    _ => return Err(LINUX_EIO),
                }
            }
            _ => return Err(LINUX_EINVAL),
        };
        let new = base.checked_add(off).ok_or(LINUX_EINVAL)?;
        if new < 0 {
            return Err(LINUX_EINVAL);
        }
        self.offset = new as u64;
        Ok(self.offset)
    }

    fn stat(&self) -> Result<LayerStat, LErr> {
        let mut c = self.lock();
        let tag = c.tag();
        match c.call(Msg::Tlstat { tag, fid: self.fid }, p9::R_LSTAT)? {
            Msg::Rlstat { stat, .. } => Ok(layer_stat(&stat)),
            _ => Err(LINUX_EIO),
        }
    }
}

impl Drop for P9Handle {
    fn drop(&mut self) {
        if let Ok(mut c) = self.shared.conn.lock() {
            let tag = c.tag();
            let _ = c.call(Msg::Tclunk { tag, fid: self.fid }, p9::R_CLUNK);
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests: a scripted in-memory transport, plus unix/TCP smoke tests.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p9::{Qid, QTDIR, QTFILE};
    use crate::runtime::{
        LINUX_ENOENT, LINUX_ENOSYS, LINUX_EROFS, LINUX_O_CREAT, LINUX_O_RDWR, LINUX_O_WRONLY,
    };
    use std::collections::VecDeque;
    use std::net::TcpListener;
    use std::os::unix::net::UnixListener;

    /// In-memory duplex transport: requests append to `sent`, replies are drained from the
    /// front of `replies`. Fully synchronous — the whole exchange is scripted up front, so the
    /// tests are deterministic.
    struct MockTransport {
        sent: Vec<u8>,
        replies: VecDeque<u8>,
    }

    #[derive(Clone)]
    struct MockHandle(Arc<Mutex<MockTransport>>);

    impl Transport for MockHandle {
        fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sent
                .extend_from_slice(bytes);
            Ok(())
        }
        fn recv_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
            let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if m.replies.len() < buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "mock script exhausted",
                ));
            }
            let cont = m.replies.make_contiguous();
            buf.copy_from_slice(&cont[..buf.len()]);
            m.replies.drain(..buf.len());
            Ok(())
        }
    }

    fn qid() -> Qid {
        Qid {
            ty: QTFILE,
            version: 1,
            path: 42,
        }
    }

    fn file_stat(name: &[u8], mode: u32, len: u64) -> Stat {
        Stat {
            ty: 0,
            qid: qid(),
            mode,
            atime: 111,
            mtime: 222,
            length: len,
            name: name.to_vec(),
            dev: b"dev".to_vec(),
            uid: b"1000".to_vec(),
            gid: b"1001".to_vec(),
            muid: b"1000".to_vec(),
        }
    }

    /// The handshake replies: Rversion (NOTAG) then Rattach (tag 0, the first allocated tag).
    fn handshake() -> Vec<Msg> {
        vec![
            Msg::Rversion {
                tag: p9::NOTAG,
                msize: p9::DEFAULT_MSIZE,
                version: p9::VERSION_9P2000L.as_bytes().to_vec(),
            },
            Msg::Rattach {
                tag: 0,
                qid: Qid {
                    ty: QTDIR,
                    version: 0,
                    path: 1,
                },
            },
        ]
    }

    /// A client over a mock preloaded with `script` replies; the first two must be the
    /// handshake.
    fn scripted(script: &[Msg], writable: bool) -> (P9ClientLayer, MockHandle) {
        let replies: VecDeque<u8> = script.iter().flat_map(|m| m.encode()).collect();
        let mock = MockHandle(Arc::new(Mutex::new(MockTransport {
            sent: Vec::new(),
            replies,
        })));
        let layer = P9ClientLayer::connect(Box::new(mock.clone()), writable).expect("handshake");
        (layer, mock)
    }

    /// Decode the request stream the client sent, one frame at a time.
    fn sent_msgs(mock: &MockHandle) -> Vec<Msg> {
        let log = mock
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sent
            .clone();
        let mut out = Vec::new();
        let mut at = 0;
        while at < log.len() {
            let (m, used) = Msg::decode(&log[at..]).expect("valid request frame");
            out.push(m);
            at += used;
        }
        out
    }

    #[test]
    fn version_then_attach_are_the_first_two_messages() {
        let (layer, mock) = scripted(&handshake(), true);
        assert!(layer.writable());
        assert_eq!(layer.name(), "9p");
        assert_eq!(
            sent_msgs(&mock),
            vec![
                Msg::Tversion {
                    tag: p9::NOTAG,
                    msize: p9::DEFAULT_MSIZE,
                    version: p9::VERSION_9P2000L.as_bytes().to_vec(),
                },
                Msg::Tattach {
                    tag: 0,
                    fid: ROOT_FID,
                    afid: p9::NOFID,
                    uname: UNAME.to_vec(),
                    aname: ANAME.to_vec(),
                },
            ]
        );
    }

    #[test]
    fn a_bad_handshake_fails_connect_loudly() {
        // Server speaks another dialect.
        let script = [Msg::Rversion {
            tag: p9::NOTAG,
            msize: p9::DEFAULT_MSIZE,
            version: b"9P2000.u".to_vec(),
        }];
        let mock = MockHandle(Arc::new(Mutex::new(MockTransport {
            sent: Vec::new(),
            replies: script.iter().flat_map(|m| m.encode()).collect(),
        })));
        let e = P9ClientLayer::connect(Box::new(mock), true)
            .err()
            .expect("must fail");
        assert!(e.contains("9P2000.u"), "{e}");

        // Server answers Rerror to Tattach.
        let mut script = handshake();
        script[1] = Msg::Rerror {
            tag: 0,
            ecode: LINUX_EINVAL as u32,
        };
        let mock = MockHandle(Arc::new(Mutex::new(MockTransport {
            sent: Vec::new(),
            replies: script.iter().flat_map(|m| m.encode()).collect(),
        })));
        let e = P9ClientLayer::connect(Box::new(mock), true)
            .err()
            .expect("must fail");
        assert!(e.contains("errno 22"), "{e}");
    }

    #[test]
    fn stat_walks_lstats_translates_and_clunks() {
        let mut script = handshake();
        script.extend([
            Msg::Rwalk {
                tag: 1,
                qids: vec![qid(), qid()],
            },
            Msg::Rlstat {
                tag: 2,
                stat: file_stat(b"hosts", 0o100644, 12),
            },
            Msg::Rclunk { tag: 3 },
            // The root path: a zero-name walk, then lstat of the cloned fid.
            Msg::Rwalk {
                tag: 4,
                qids: vec![],
            },
            Msg::Rlstat {
                tag: 5,
                stat: file_stat(b"", 0o40755, 4096),
            },
            Msg::Rclunk { tag: 6 },
        ]);
        let (layer, mock) = scripted(&script, false);

        let st = layer.stat(b"/etc/hosts", true).expect("stat");
        assert_eq!(
            st,
            LayerStat {
                mode: 0o100644,
                size: 12,
                ino: 42,
                nlink: WIRE_NLINK,
                uid: 1000,
                gid: 1001,
                atime: 111,
                mtime: 222,
                ctime: 222,
                rdev: WIRE_RDEV,
            }
        );
        let root = layer.stat(b"/", true).expect("root stat");
        assert_eq!(root.mode, 0o40755);
        assert_eq!(root.size, 4096);

        let sent = sent_msgs(&mock);
        assert_eq!(
            &sent[2..],
            &[
                Msg::Twalk {
                    tag: 1,
                    fid: ROOT_FID,
                    newfid: 1,
                    names: vec![b"etc".to_vec(), b"hosts".to_vec()],
                },
                Msg::Tlstat { tag: 2, fid: 1 },
                Msg::Tclunk { tag: 3, fid: 1 },
                Msg::Twalk {
                    tag: 4,
                    fid: ROOT_FID,
                    newfid: 2,
                    names: vec![]
                },
                Msg::Tlstat { tag: 5, fid: 2 },
                Msg::Tclunk { tag: 6, fid: 2 },
            ]
        );
    }

    #[test]
    fn rerror_maps_to_linux_errno_and_partial_walk_is_enoent() {
        // One scripted client per case: a failed walk still sends a Tclunk for the fid it
        // allocated, so each case's script is [walk reply, Rclunk{tag:2}].
        let cases: [(Msg, &[u8], LErr); 5] = [
            (
                Msg::Rerror {
                    tag: 1,
                    ecode: LINUX_ENOENT as u32,
                },
                b"/x",
                LINUX_ENOENT,
            ),
            (
                Msg::Rerror {
                    tag: 1,
                    ecode: LINUX_EROFS as u32,
                },
                b"/x",
                LINUX_EROFS,
            ),
            // A walk that resolves only one of two names.
            (
                Msg::Rwalk {
                    tag: 1,
                    qids: vec![qid()],
                },
                b"/a/b",
                LINUX_ENOENT,
            ),
            // Garbage ecodes clamp to EIO.
            (Msg::Rerror { tag: 1, ecode: 0 }, b"/x", LINUX_EIO),
            (
                Msg::Rerror {
                    tag: 1,
                    ecode: MAX_LINUX_ERRNO + 1,
                },
                b"/x",
                LINUX_EIO,
            ),
        ];
        for (walk_reply, path, want) in cases {
            let mut script = handshake();
            script.push(walk_reply);
            script.push(Msg::Rclunk { tag: 2 });
            let (layer, mock) = scripted(&script, false);
            assert_eq!(layer.stat(path, true), Err(want));
            let names = components(path)
                .iter()
                .map(|c| c.to_vec())
                .collect::<Vec<_>>();
            let sent = sent_msgs(&mock);
            assert_eq!(
                &sent[2..],
                &[
                    Msg::Twalk {
                        tag: 1,
                        fid: ROOT_FID,
                        newfid: 1,
                        names
                    },
                    Msg::Tclunk { tag: 2, fid: 1 },
                ][..],
                "a failed walk clunks its fid before answering"
            );
        }
    }

    #[test]
    fn open_read_lseek_write_flow_tracks_offset_client_side() {
        let mut script = handshake();
        script.extend([
            Msg::Rwalk {
                tag: 1,
                qids: vec![qid()],
            },
            Msg::Rlopen {
                tag: 2,
                qid: qid(),
                iounit: 8192,
            },
            Msg::Rread {
                tag: 3,
                data: b"hello".to_vec(),
            },
            Msg::Rread {
                tag: 4,
                data: b" world".to_vec(),
            },
            Msg::Rread {
                tag: 5,
                data: b"hello".to_vec(),
            },
            Msg::Rwrite { tag: 6, count: 2 },
            Msg::Rread {
                tag: 7,
                data: b"llo".to_vec(),
            },
            Msg::Rlstat {
                tag: 8,
                stat: file_stat(b"f", 0o100644, 11),
            },
            // SEEK_END needs the size: one more Tlstat, then the drop clunks.
            Msg::Rlstat {
                tag: 9,
                stat: file_stat(b"f", 0o100644, 11),
            },
            Msg::Rclunk { tag: 10 },
        ]);
        let (layer, mock) = scripted(&script, true);

        let mut h = layer.open(b"/f", LINUX_O_RDWR as u32, 0).expect("open");
        let mut buf = [0u8; 16];
        assert_eq!(h.read(&mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"hello");
        assert_eq!(h.read(&mut buf).unwrap(), 6, "the offset advanced to 5");
        assert_eq!(&buf[..6], b" world");
        // lseek(0, SEEK_SET) is pure client-side: no request is sent.
        let before = sent_msgs(&mock).len();
        assert_eq!(h.lseek(0, SEEK_SET), Ok(0));
        assert_eq!(h.lseek(-1, SEEK_CUR), Err(LINUX_EINVAL));
        assert_eq!(h.lseek(0, 99), Err(LINUX_EINVAL));
        assert_eq!(sent_msgs(&mock).len(), before, "bad lseeks send nothing");
        assert_eq!(h.read(&mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"hello");
        assert_eq!(h.write(b"XY").unwrap(), 2, "the write went in at offset 5");
        assert_eq!(h.read(&mut buf).unwrap(), 3, "the offset is now 7");
        assert_eq!(&buf[..3], b"llo");
        assert_eq!(h.stat().unwrap().size, 11);
        assert_eq!(h.lseek(2, SEEK_END), Ok(13));
        drop(h);

        let sent = sent_msgs(&mock);
        assert_eq!(
            &sent[2..],
            &[
                Msg::Twalk {
                    tag: 1,
                    fid: ROOT_FID,
                    newfid: 1,
                    names: vec![b"f".to_vec()]
                },
                Msg::Tlopen {
                    tag: 2,
                    fid: 1,
                    flags: LINUX_O_RDWR as u32
                },
                Msg::Tread {
                    tag: 3,
                    fid: 1,
                    offset: 0,
                    count: 16
                },
                Msg::Tread {
                    tag: 4,
                    fid: 1,
                    offset: 5,
                    count: 16
                },
                Msg::Tread {
                    tag: 5,
                    fid: 1,
                    offset: 0,
                    count: 16
                },
                Msg::Twrite {
                    tag: 6,
                    fid: 1,
                    offset: 5,
                    data: b"XY".to_vec()
                },
                Msg::Tread {
                    tag: 7,
                    fid: 1,
                    offset: 7,
                    count: 16
                },
                Msg::Tlstat { tag: 8, fid: 1 },
                Msg::Tlstat { tag: 9, fid: 1 },
                Msg::Tclunk { tag: 10, fid: 1 },
            ]
        );
    }

    #[test]
    fn fids_are_allocated_fresh_and_clunked_on_drop() {
        let mut script = handshake();
        let mut tag = 1u16;
        for _ in 0..3 {
            script.push(Msg::Rwalk {
                tag,
                qids: vec![qid()],
            });
            tag += 1;
            script.push(Msg::Rlopen {
                tag,
                qid: qid(),
                iounit: 0,
            });
            tag += 1;
        }
        for _ in 0..3 {
            script.push(Msg::Rclunk { tag });
            tag += 1;
        }
        let (layer, mock) = scripted(&script, true);
        // All three opens first (tags 1..6), then the drops clunk fids 1, 2, 3 in order.
        let h1 = layer.open(b"/f", 0, 0).unwrap();
        let h2 = layer.open(b"/g", 0, 0).unwrap();
        let h3 = layer.open(b"/h", 0, 0).unwrap();
        drop(h1);
        drop(h2);
        drop(h3);

        let sent = sent_msgs(&mock);
        let opens: Vec<u32> = sent
            .iter()
            .filter_map(|m| match m {
                Msg::Tlopen { fid, .. } => Some(*fid),
                _ => None,
            })
            .collect();
        assert_eq!(opens, vec![1, 2, 3], "fresh fid per open, no reuse");
        let clunks: Vec<u32> = sent
            .iter()
            .filter_map(|m| match m {
                Msg::Tclunk { fid, .. } => Some(*fid),
                _ => None,
            })
            .collect();
        assert_eq!(clunks, vec![1, 2, 3], "every handle clunks its fid on drop");
    }

    #[test]
    fn ro_layer_refuses_mutations_before_any_io() {
        let (ro, mock) = scripted(&handshake(), false);
        assert!(!ro.writable());
        let attr = SetAttr {
            mode: Some(0o600),
            ..SetAttr::default()
        };
        assert_eq!(ro.mkdir(b"/a", 0o755), Err(LINUX_EROFS));
        assert_eq!(ro.unlink(b"/a", false), Err(LINUX_EROFS));
        assert_eq!(ro.rename(b"/a", b"/b"), Err(LINUX_EROFS));
        assert_eq!(ro.symlink(b"/t", b"/l"), Err(LINUX_EROFS));
        assert_eq!(ro.link(b"/a", b"/b"), Err(LINUX_EROFS));
        assert_eq!(ro.set_attr(b"/a", &attr), Err(LINUX_EROFS));
        // O_CREAT is a mutation too: EROFS before any I/O on a :ro layer.
        assert_eq!(
            ro.open(b"/n", (LINUX_O_CREAT | LINUX_O_WRONLY) as u32, 0o644)
                .err(),
            Some(LINUX_EROFS)
        );
        assert_eq!(
            sent_msgs(&mock).len(),
            2,
            "RO refusals send nothing beyond the handshake"
        );
    }

    #[test]
    fn o_creat_uses_tlcreate_and_the_dir_fid_becomes_the_handle() {
        // open /d/f with O_CREAT|O_WRONLY: walk the parent /d, Tlcreate f in it, and the
        // handle's drop clunks that same fid.
        let mut script = handshake();
        script.extend([
            Msg::Rwalk {
                tag: 1,
                qids: vec![qid()],
            },
            Msg::Rlcreate {
                tag: 2,
                qid: qid(),
                iounit: 0,
            },
            Msg::Rclunk { tag: 3 },
        ]);
        let (layer, mock) = scripted(&script, true);
        let h = layer
            .open(b"/d/f", (LINUX_O_CREAT | LINUX_O_WRONLY) as u32, 0o644)
            .expect("Tlcreate open");
        drop(h);
        let sent = sent_msgs(&mock);
        assert_eq!(
            &sent[2..],
            &[
                Msg::Twalk {
                    tag: 1,
                    fid: ROOT_FID,
                    newfid: 1,
                    names: vec![b"d".to_vec()]
                },
                Msg::Tlcreate {
                    tag: 2,
                    fid: 1,
                    name: b"f".to_vec(),
                    flags: LINUX_O_WRONLY as u32,
                    mode: 0o644,
                    gid: NEW_ENTRY_GID,
                },
                Msg::Tclunk { tag: 3, fid: 1 },
            ]
        );

        // A failed Tlcreate (EEXIST) clunks the dir fid and answers the errno.
        let mut script = handshake();
        script.extend([
            Msg::Rwalk {
                tag: 1,
                qids: vec![qid()],
            },
            Msg::Rerror { tag: 2, ecode: 17 }, // EEXIST
            Msg::Rclunk { tag: 3 },
        ]);
        let (layer, _) = scripted(&script, true);
        assert_eq!(
            layer
                .open(b"/d/f", (LINUX_O_CREAT | LINUX_O_EXCL) as u32, 0o644)
                .err(),
            Some(17)
        );

        // O_PATH|O_CREAT ignores the create (Linux semantics): a plain O_PATH Tlopen.
        let mut script = handshake();
        script.extend([
            Msg::Rwalk {
                tag: 1,
                qids: vec![qid()],
            },
            Msg::Rlopen {
                tag: 2,
                qid: qid(),
                iounit: 0,
            },
            Msg::Rclunk { tag: 3 },
        ]);
        let (layer, mock) = scripted(&script, true);
        let h = layer
            .open(b"/f", LINUX_O_PATH | LINUX_O_CREAT as u32, 0o644)
            .expect("O_PATH open");
        drop(h);
        let sent = sent_msgs(&mock);
        assert_eq!(
            &sent[2..],
            &[
                Msg::Twalk {
                    tag: 1,
                    fid: ROOT_FID,
                    newfid: 1,
                    names: vec![b"f".to_vec()]
                },
                Msg::Tlopen {
                    tag: 2,
                    fid: 1,
                    flags: LINUX_O_PATH
                },
                Msg::Tclunk { tag: 3, fid: 1 },
            ]
        );
    }

    #[test]
    fn read_dir_loops_treaddir_until_an_empty_reply() {
        let rec = |offset: u64, ty: u8, name: &[u8]| {
            let mut w = p9::Writer::new();
            w.qid(&qid());
            w.u64(offset);
            w.u8(ty);
            w.string(name);
            w.into_vec()
        };
        let mut first = rec(1, p9::QTDIR, b"sub");
        first.extend_from_slice(&rec(2, p9::QTFILE, b"f"));
        let mut script = handshake();
        script.extend([
            Msg::Rwalk {
                tag: 1,
                qids: vec![qid()],
            },
            Msg::Rreaddir {
                tag: 2,
                data: first,
            },
            // A non-empty reply whose last cookie asks for more: one more call, then done.
            Msg::Rreaddir {
                tag: 3,
                data: rec(3, p9::QTFILE, b"g"),
            },
            Msg::Rreaddir {
                tag: 4,
                data: Vec::new(),
            },
            Msg::Rclunk { tag: 5 },
        ]);
        let (layer, mock) = scripted(&script, false);
        let ents = layer.read_dir(b"/d").expect("read_dir");
        assert_eq!(
            ents,
            vec![
                crate::layer::DirEnt {
                    name: b"sub".to_vec(),
                    kind: p9::QTDIR,
                    ino: 42
                },
                crate::layer::DirEnt {
                    name: b"f".to_vec(),
                    kind: p9::QTFILE,
                    ino: 42
                },
                crate::layer::DirEnt {
                    name: b"g".to_vec(),
                    kind: p9::QTFILE,
                    ino: 42
                },
            ]
        );
        let sent = sent_msgs(&mock);
        let count = max_read_count(p9::DEFAULT_MSIZE) as u32;
        assert_eq!(
            &sent[2..],
            &[
                Msg::Twalk {
                    tag: 1,
                    fid: ROOT_FID,
                    newfid: 1,
                    names: vec![b"d".to_vec()]
                },
                Msg::Treaddir {
                    tag: 2,
                    fid: 1,
                    offset: 0,
                    count
                },
                Msg::Treaddir {
                    tag: 3,
                    fid: 1,
                    offset: 2,
                    count
                },
                Msg::Treaddir {
                    tag: 4,
                    fid: 1,
                    offset: 3,
                    count
                },
                Msg::Tclunk { tag: 5, fid: 1 },
            ]
        );
    }

    #[test]
    fn read_dir_rejects_a_malformed_record_and_a_stuck_cookie() {
        // A record truncated inside its qid.
        let mut script = handshake();
        script.extend([
            Msg::Rwalk {
                tag: 1,
                qids: vec![qid()],
            },
            Msg::Rreaddir {
                tag: 2,
                data: vec![0xAA; p9::QID_LEN - 1],
            },
            Msg::Rclunk { tag: 3 },
        ]);
        let (layer, _) = scripted(&script, false);
        assert_eq!(layer.read_dir(b"/d"), Err(LINUX_EIO));

        // A record whose cookie does not advance would loop forever.
        let mut stuck = p9::Writer::new();
        stuck.qid(&qid());
        stuck.u64(0);
        stuck.u8(p9::QTFILE);
        stuck.string(b"x");
        let mut script = handshake();
        script.extend([
            Msg::Rwalk {
                tag: 1,
                qids: vec![qid()],
            },
            Msg::Rreaddir {
                tag: 2,
                data: stuck.into_vec(),
            },
            Msg::Rclunk { tag: 3 },
        ]);
        let (layer, _) = scripted(&script, false);
        assert_eq!(layer.read_dir(b"/d"), Err(LINUX_EIO));
    }

    #[test]
    fn mutations_use_the_matching_t_messages() {
        let q = qid();
        let mut script = handshake();
        script.extend([
            // mkdir /a/b
            Msg::Rwalk {
                tag: 1,
                qids: vec![q],
            },
            Msg::Rmkdir { tag: 2, qid: q },
            Msg::Rclunk { tag: 3 },
            // unlink /a/b
            Msg::Rwalk {
                tag: 4,
                qids: vec![q, q],
            },
            Msg::Rremove { tag: 5 },
            // symlink(target=/a/c, path=/a/b)
            Msg::Rwalk {
                tag: 6,
                qids: vec![q],
            },
            Msg::Rsymlink { tag: 7, qid: q },
            Msg::Rclunk { tag: 8 },
            // rename /a/b -> /a/d
            Msg::Rwalk {
                tag: 9,
                qids: vec![q, q],
            },
            Msg::Rwalk {
                tag: 10,
                qids: vec![q],
            },
            Msg::Rrename { tag: 11 },
            Msg::Rclunk { tag: 12 },
            // link /a/b -> /a/e
            Msg::Rwalk {
                tag: 13,
                qids: vec![q],
            },
            Msg::Rwalk {
                tag: 14,
                qids: vec![q, q],
            },
            Msg::Rlink { tag: 15 },
            Msg::Rclunk { tag: 16 },
            Msg::Rclunk { tag: 17 },
            // set_attr /a/b (mode 0o600, size 5)
            Msg::Rwalk {
                tag: 18,
                qids: vec![q, q],
            },
            Msg::Rlstat {
                tag: 19,
                stat: file_stat(b"b", 0o100644, 100),
            },
            Msg::Rwstat { tag: 20 },
            Msg::Rclunk { tag: 21 },
        ]);
        let (layer, mock) = scripted(&script, true);

        layer.mkdir(b"/a/b", 0o755).expect("mkdir");
        layer.unlink(b"/a/b", false).expect("unlink");
        layer.symlink(b"/a/c", b"/a/b").expect("symlink");
        layer.rename(b"/a/b", b"/a/d").expect("rename");
        layer.link(b"/a/b", b"/a/e").expect("link");
        layer
            .set_attr(
                b"/a/b",
                &SetAttr {
                    mode: Some(0o600),
                    size: Some(5),
                    ..SetAttr::default()
                },
            )
            .expect("set_attr");

        let sent = sent_msgs(&mock);
        let want: Vec<Msg> = vec![
            Msg::Twalk {
                tag: 1,
                fid: 0,
                newfid: 1,
                names: vec![b"a".to_vec()],
            },
            Msg::Tmkdir {
                tag: 2,
                dfid: 1,
                name: b"b".to_vec(),
                mode: 0o755,
                gid: NEW_ENTRY_GID,
            },
            Msg::Tclunk { tag: 3, fid: 1 },
            Msg::Twalk {
                tag: 4,
                fid: 0,
                newfid: 2,
                names: vec![b"a".to_vec(), b"b".to_vec()],
            },
            Msg::Tremove { tag: 5, fid: 2 },
            Msg::Twalk {
                tag: 6,
                fid: 0,
                newfid: 3,
                names: vec![b"a".to_vec()],
            },
            Msg::Tsymlink {
                tag: 7,
                dfid: 3,
                name: b"b".to_vec(),
                symtgt: b"/a/c".to_vec(),
                gid: NEW_ENTRY_GID,
            },
            Msg::Tclunk { tag: 8, fid: 3 },
            Msg::Twalk {
                tag: 9,
                fid: 0,
                newfid: 4,
                names: vec![b"a".to_vec(), b"b".to_vec()],
            },
            Msg::Twalk {
                tag: 10,
                fid: 0,
                newfid: 5,
                names: vec![b"a".to_vec()],
            },
            Msg::Trename {
                tag: 11,
                fid: 4,
                dfid: 5,
                name: b"d".to_vec(),
            },
            Msg::Tclunk { tag: 12, fid: 5 },
            Msg::Twalk {
                tag: 13,
                fid: 0,
                newfid: 6,
                names: vec![b"a".to_vec()],
            },
            Msg::Twalk {
                tag: 14,
                fid: 0,
                newfid: 7,
                names: vec![b"a".to_vec(), b"b".to_vec()],
            },
            Msg::Tlink {
                tag: 15,
                dfid: 6,
                fid: 7,
                name: b"e".to_vec(),
            },
            Msg::Tclunk { tag: 16, fid: 6 },
            Msg::Tclunk { tag: 17, fid: 7 },
            Msg::Twalk {
                tag: 18,
                fid: 0,
                newfid: 8,
                names: vec![b"a".to_vec(), b"b".to_vec()],
            },
            Msg::Tlstat { tag: 19, fid: 8 },
            Msg::Twstat {
                tag: 20,
                fid: 8,
                stat: file_stat(b"b", 0o100600, 5),
            },
            Msg::Tclunk { tag: 21, fid: 8 },
        ];
        assert_eq!(&sent[2..], &want[..]);
    }

    #[test]
    fn readlink_uses_treadlink_and_clunks() {
        let mut script = handshake();
        script.extend([
            Msg::Rwalk {
                tag: 1,
                qids: vec![qid()],
            },
            Msg::Rreadlink {
                tag: 2,
                target: b"etc/hosts".to_vec(),
            },
            Msg::Rclunk { tag: 3 },
        ]);
        let (layer, mock) = scripted(&script, false);
        let mut buf = [0u8; 64];
        let n = layer.readlink(b"/l", &mut buf).expect("readlink");
        assert_eq!(n, 9);
        assert_eq!(&buf[..n], b"etc/hosts");
        // A target longer than the caller's buffer is ENAMETOOLONG.
        let mut tiny = [0u8; 4];
        let mut script = handshake();
        script.extend([
            Msg::Rwalk {
                tag: 1,
                qids: vec![qid()],
            },
            Msg::Rreadlink {
                tag: 2,
                target: b"etc/hosts".to_vec(),
            },
            Msg::Rclunk { tag: 3 },
        ]);
        let (layer, _) = scripted(&script, false);
        assert_eq!(layer.readlink(b"/l", &mut tiny), Err(LINUX_ENAMETOOLONG));
        let sent = sent_msgs(&mock);
        assert_eq!(
            &sent[2..],
            &[
                Msg::Twalk {
                    tag: 1,
                    fid: 0,
                    newfid: 1,
                    names: vec![b"l".to_vec()]
                },
                Msg::Treadlink { tag: 2, fid: 1 },
                Msg::Tclunk { tag: 3, fid: 1 },
            ]
        );
    }

    #[test]
    fn readlink_on_a_non_symlink_is_einval_so_the_walk_probe_continues() {
        // The resolve walk probes readlink on every component; a regular file answers
        // EINVAL (and clunks its fid), not file content read back as a "target".
        let mut script = handshake();
        script.extend([
            Msg::Rwalk {
                tag: 1,
                qids: vec![qid()],
            },
            Msg::Rerror {
                tag: 2,
                ecode: LINUX_EINVAL as u32,
            },
            Msg::Rclunk { tag: 3 },
        ]);
        let (layer, mock) = scripted(&script, false);
        let mut buf = [0u8; 64];
        assert_eq!(layer.readlink(b"/f", &mut buf), Err(LINUX_EINVAL));
        let sent = sent_msgs(&mock);
        assert_eq!(
            &sent[2..],
            &[
                Msg::Twalk {
                    tag: 1,
                    fid: 0,
                    newfid: 1,
                    names: vec![b"f".to_vec()]
                },
                Msg::Treadlink { tag: 2, fid: 1 },
                Msg::Tclunk { tag: 3, fid: 1 },
            ]
        );
    }

    // ---- real-socket smoke tests: a scripted mini server on a thread ----

    /// Answer the fixed mini-script: version/attach/walk/lstat/clunk, Rerror(ENOSYS) else.
    fn mini_server<S: Read + Write>(mut s: S) {
        loop {
            let mut hdr = [0u8; p9::HEADER_LEN];
            if s.read_exact(&mut hdr).is_err() {
                return;
            }
            let size = u32::from_le_bytes(
                hdr[p9::OFF_SIZE..p9::OFF_SIZE + p9::SIZE_LEN]
                    .try_into()
                    .unwrap(),
            );
            assert!(p9::check_msg_size(size).is_ok());
            let mut frame = hdr.to_vec();
            frame.resize(size as usize, 0);
            if s.read_exact(&mut frame[p9::HEADER_LEN..]).is_err() {
                return;
            }
            let (msg, _) = Msg::decode(&frame).expect("valid frame");
            let q = qid();
            let reply = match msg {
                Msg::Tversion { tag, .. } => Msg::Rversion {
                    tag,
                    msize: p9::DEFAULT_MSIZE,
                    version: p9::VERSION_9P2000L.as_bytes().to_vec(),
                },
                Msg::Tattach { tag, .. } => Msg::Rattach {
                    tag,
                    qid: Qid {
                        ty: QTDIR,
                        version: 0,
                        path: 1,
                    },
                },
                Msg::Twalk { tag, names, .. } => Msg::Rwalk {
                    tag,
                    qids: vec![q; names.len()],
                },
                Msg::Tlstat { tag, .. } => Msg::Rlstat {
                    tag,
                    stat: file_stat(b"x", 0o100644, 3),
                },
                Msg::Tclunk { tag, .. } => Msg::Rclunk { tag },
                other => Msg::Rerror {
                    tag: other.tag(),
                    ecode: LINUX_ENOSYS as u32,
                },
            };
            if s.write_all(&reply.encode()).is_err() {
                return;
            }
        }
    }

    #[test]
    fn unix_socket_smoke() {
        let path =
            std::env::temp_dir().join(format!("cold-p9client-{}-smoke.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind");
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            mini_server(stream);
        });
        let layer = P9ClientLayer::connect_unix(path.to_str().unwrap()).expect("connect_unix");
        let st = layer.stat(b"/x", true).expect("stat over the unix socket");
        assert_eq!(st.size, 3);
        assert_eq!(st.ino, 42);
        drop(layer);
        let _ = server.join();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tcp_smoke_on_an_ephemeral_port() {
        // 127.0.0.1 with the kernel-assigned port — never a fixed one.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("local_addr").port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            mini_server(stream);
        });
        let layer = P9ClientLayer::connect_tcp("127.0.0.1", port).expect("connect_tcp");
        let st = layer.stat(b"/x", true).expect("stat over TCP");
        assert_eq!(st.size, 3);
        drop(layer);
        let _ = server.join();
    }
}

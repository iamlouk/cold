//! The 9P2000.L server core: sync, std-only (clap is cold's only dependency), generic over
//! [`Layer`]; unix socket or TCP, one thread per connection. [`P9Server::handle_conn`] is one
//! connection's loop: frame, decode, dispatch, reply. Mutating messages get `Rerror(EROFS)`
//! unless the served layer is writable; `Rerror.ecode` is a Linux errno, as [`Layer`] returns.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::thread;

use crate::layer::{FileHandle, LErr, Layer, LayerStat, SetAttr, LINUX_O_PATH, MODE_PERMS};
use crate::p9::{self, Msg, Qid, Stat};
use crate::runtime::{
    GUEST_PATH_MAX, LINUX_EBADF, LINUX_EINVAL, LINUX_ENOSYS, LINUX_EPERM, LINUX_EPROTO,
    LINUX_EROFS, LINUX_O_ACCMODE, LINUX_O_CREAT, LINUX_O_NOFOLLOW, LINUX_O_TRUNC,
};
use crate::sys;

/// Linux `d_type` values, as the layer's `DirEnt.kind` carries them.
const DT_DIR: u8 = 4;
const DT_LNK: u8 = 10;

/// The qid type byte for a directory record's `d_type`.
fn qid_ty_of_kind(kind: u8) -> u8 {
    if kind == DT_DIR {
        p9::QTDIR
    } else if kind == DT_LNK {
        p9::QTSYMLINK
    } else {
        p9::QTFILE
    }
}

/// The guest path of the root fid that `Tattach` assigns.
const ROOT_PATH: &[u8] = b"/";
/// `qid.version` the server stamps on every qid.
const QID_VERSION: u32 = 0;
/// `Rlopen.iounit`: 0 = the server picks, and the client reads in msize chunks anyway.
const IOUNIT: u32 = 0;
/// The `Rversion` version string for a client that did not offer 9P2000.L, with `msize`
/// `u32::MAX` ("not negotiated"), per the 9P2000 spec.
const UNKNOWN_VERSION: &[u8] = b"unknown";
/// The `dev`/`muid` stat strings: 9P2000.L carries them as strings; the client only parses
/// uid/gid, so these are fixed labels.
const WIRE_DEV: &[u8] = b"0";
const WIRE_MUID: &[u8] = b"cold";
/// The `count:4` field of Rread/Rreaddir.
const COUNT_LEN: usize = 4;

/// One fid: the served-layer path it points at, plus an open handle when `Tlopen` was used.
struct Fid {
    path: Vec<u8>,
    handle: Option<Box<dyn FileHandle>>,
    /// A symlink opened for reading its target (Tread serves the target bytes).
    symlink: bool,
}

/// Per-connection state: the fid table and the negotiated version/msize.
struct Session {
    fids: HashMap<u32, Fid>,
    msize: u32,
    versioned: bool,
}

impl Session {
    fn new() -> Session {
        Session {
            fids: HashMap::new(),
            msize: p9::DEFAULT_MSIZE,
            versioned: false,
        }
    }

    fn fid(&self, fid: u32) -> Result<&Fid, LErr> {
        self.fids.get(&fid).ok_or(LINUX_EBADF)
    }

    fn fid_mut(&mut self, fid: u32) -> Result<&mut Fid, LErr> {
        self.fids.get_mut(&fid).ok_or(LINUX_EBADF)
    }
}

/// `Rerror` with a Linux errno (the layer's error channel, passed straight through).
fn rerr(tag: u16, e: LErr) -> Msg {
    Msg::Rerror {
        tag,
        ecode: e as u32,
    }
}

/// Resolve `fid` to its path for a handler, or produce the `Rerror` answer so the
/// call site is one `match` instead of a repeated block.
fn fid_path(s: &Session, fid: u32) -> Result<Vec<u8>, LErr> {
    s.fid(fid).map(|f| f.path.clone())
}

/// The qid of a layer stat: the type byte from the S_IFMT bits, the path = the inode.
fn qid_of(st: &LayerStat) -> Qid {
    let ty = match st.mode & u32::from(sys::S_IFMT) {
        x if x == u32::from(sys::S_IFDIR) => p9::QTDIR,
        x if x == u32::from(sys::S_IFLNK) => p9::QTSYMLINK,
        _ => p9::QTFILE,
    };
    Qid {
        ty,
        version: QID_VERSION,
        path: st.ino,
    }
}

/// The last path component (the stat's `name`); empty for the root.
fn last_component(path: &[u8]) -> &[u8] {
    path.rsplit(|&b| b == b'/')
        .find(|c| !c.is_empty())
        .unwrap_or(b"")
}

/// A layer stat → the wire stat. uid/gid travel as decimal strings (the client parses them).
fn stat_of(path: &[u8], st: &LayerStat) -> Stat {
    let secs = |t: i64| t.clamp(0, i64::from(u32::MAX)) as u32;
    Stat {
        ty: 0,
        qid: qid_of(st),
        mode: st.mode,
        atime: secs(st.atime),
        mtime: secs(st.mtime),
        length: st.size,
        name: last_component(path).to_vec(),
        dev: WIRE_DEV.to_vec(),
        uid: st.uid.to_string().into_bytes(),
        gid: st.gid.to_string().into_bytes(),
        muid: WIRE_MUID.to_vec(),
    }
}

/// `parent` + "/" + `name`, with the root collapsing to a single slash.
fn join_path(parent: &[u8], name: &[u8]) -> Vec<u8> {
    if parent == ROOT_PATH {
        let mut p = parent.to_vec();
        p.extend_from_slice(name);
        p
    } else {
        let mut p = parent.to_vec();
        p.push(b'/');
        p.extend_from_slice(name);
        p
    }
}

/// A walk name must be a single sane component — the client's resolver never sends `.`/`..`,
/// so the server refuses them rather than growing the fid path past the root.
fn valid_name(name: &[u8]) -> bool {
    !name.is_empty() && !name.contains(&b'/') && name != b"." && name != b".."
}

/// The largest `Tread`/`Treaddir` count that fits one reply inside the negotiated msize.
fn max_reply_data(msize: u32) -> usize {
    (msize as usize).saturating_sub(p9::HEADER_LEN + COUNT_LEN)
}

/// A sync 9P2000.L server over a [`Layer`]. Cheap to build; share it across the accept threads
/// as an `Arc` (see [`P9Server::serve_unix`]/[`P9Server::serve_tcp`]).
pub struct P9Server<L: Layer> {
    layer: L,
}

impl<L: Layer + 'static> P9Server<L> {
    pub fn new(layer: L) -> Self {
        P9Server { layer }
    }

    /// Accept loop on a unix listener, one thread per connection. Blocks until the listener
    /// errors (e.g. is closed).
    pub fn serve_unix(self: &Arc<Self>, listener: UnixListener) -> io::Result<()> {
        loop {
            match listener.accept() {
                Ok((stream, _)) => self.spawn(stream),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// The TCP twin of [`P9Server::serve_unix`].
    pub fn serve_tcp(self: &Arc<Self>, listener: TcpListener) -> io::Result<()> {
        loop {
            match listener.accept() {
                Ok((stream, _)) => self.spawn(stream),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn spawn<S: Read + Write + Send + 'static>(self: &Arc<Self>, stream: S) {
        let server = Arc::clone(self);
        thread::spawn(move || server.handle_conn(stream));
    }

    /// One connection: frame → decode → dispatch → reply, until EOF or a framing error.
    pub fn handle_conn<S: Read + Write>(&self, mut stream: S) {
        let mut session = Session::new();
        loop {
            let frame = match read_frame(&mut stream) {
                Ok(Some(frame)) => frame,
                Ok(None) => return, // clean EOF
                Err(_) => {
                    // A bad size desyncs the stream: one last Rerror, then close.
                    let _ = stream.write_all(&rerr(p9::NOTAG, LINUX_EPROTO).encode());
                    return;
                }
            };
            let tag = u16::from_le_bytes(
                frame[p9::OFF_TAG..p9::OFF_TAG + p9::TAG_LEN]
                    .try_into()
                    .unwrap(),
            );
            match Msg::decode(&frame) {
                Ok((msg, _)) => {
                    let reply = self.dispatch(&mut session, msg);
                    if stream.write_all(&reply.encode()).is_err() {
                        return;
                    }
                }
                // A decodable-size frame with a bad body: Rerror, connection survives.
                Err(_) => {
                    if stream.write_all(&rerr(tag, LINUX_EPROTO).encode()).is_err() {
                        return;
                    }
                }
            }
        }
    }

    fn dispatch(&self, s: &mut Session, msg: Msg) -> Msg {
        match msg {
            Msg::Tversion {
                tag,
                msize,
                version,
            } => {
                if s.versioned {
                    return rerr(tag, LINUX_EPROTO);
                }
                s.versioned = true;
                if version != p9::VERSION_9P2000L.as_bytes() {
                    return Msg::Rversion {
                        tag,
                        msize: u32::MAX,
                        version: UNKNOWN_VERSION.to_vec(),
                    };
                }
                s.msize = msize.min(p9::MAX_MSG);
                Msg::Rversion {
                    tag,
                    msize: s.msize,
                    version: p9::VERSION_9P2000L.as_bytes().to_vec(),
                }
            }
            Msg::Tattach { tag, fid, afid, .. } => {
                if !s.versioned || afid != p9::NOFID {
                    return rerr(tag, LINUX_EPROTO);
                }
                match self.layer.stat(ROOT_PATH, true) {
                    Ok(st) => {
                        s.fids.insert(
                            fid,
                            Fid {
                                path: ROOT_PATH.to_vec(),
                                handle: None,
                                symlink: false,
                            },
                        );
                        Msg::Rattach {
                            tag,
                            qid: qid_of(&st),
                        }
                    }
                    Err(e) => rerr(tag, e),
                }
            }
            Msg::Twalk {
                tag,
                fid,
                newfid,
                names,
            } => self.walk(s, tag, fid, newfid, names),
            Msg::Tlstat { tag, fid } => {
                let path = match fid_path(s, fid) {
                    Ok(p) => p,
                    Err(e) => return rerr(tag, e),
                };
                match self.layer.stat(&path, false) {
                    Ok(st) => Msg::Rlstat {
                        tag,
                        stat: stat_of(&path, &st),
                    },
                    Err(e) => rerr(tag, e),
                }
            }
            Msg::Tlopen { tag, fid, flags } => self.lopen(s, tag, fid, flags),
            Msg::Tlcreate {
                tag,
                fid,
                name,
                flags,
                mode,
                ..
            } => self.tlcreate(s, tag, fid, name, flags, mode),
            Msg::Treadlink { tag, fid } => {
                let path = match fid_path(s, fid) {
                    Ok(p) => p,
                    Err(e) => return rerr(tag, e),
                };
                let mut buf = vec![0u8; GUEST_PATH_MAX];
                match self.layer.readlink(&path, &mut buf) {
                    Ok(n) => Msg::Rreadlink {
                        tag,
                        target: buf[..n].to_vec(),
                    },
                    Err(e) => rerr(tag, e),
                }
            }
            Msg::Tread {
                tag,
                fid,
                offset,
                count,
            } => self.tread(s, tag, fid, offset, count),
            Msg::Twrite {
                tag,
                fid,
                offset,
                data,
            } => {
                if let Err(e) = self.require_rw() {
                    return rerr(tag, e);
                }
                match s.fid_mut(fid) {
                    Ok(entry) if entry.symlink => rerr(tag, LINUX_EPERM),
                    Ok(entry) => match entry.handle.as_mut() {
                        Some(h) => {
                            // 9P carries the offset per request; seek the handle there first.
                            if let Err(e) = h.lseek(offset as i64, 0) {
                                return rerr(tag, e);
                            }
                            match h.write(&data) {
                                Ok(n) => Msg::Rwrite {
                                    tag,
                                    count: n as u32,
                                },
                                Err(e) => rerr(tag, e),
                            }
                        }
                        None => rerr(tag, LINUX_EBADF),
                    },
                    Err(e) => rerr(tag, e),
                }
            }
            Msg::Tclunk { tag, fid } => {
                if s.fids.remove(&fid).is_some() {
                    Msg::Rclunk { tag }
                } else {
                    rerr(tag, LINUX_EBADF)
                }
            }
            // One request is outstanding at a time in this sync loop, so there is nothing
            // pending to abort.
            Msg::Tflush { tag, .. } => Msg::Rflush { tag },
            Msg::Tremove { tag, fid } => {
                if let Err(e) = self.require_rw() {
                    return rerr(tag, e);
                }
                let path = match fid_path(s, fid) {
                    Ok(p) => p,
                    Err(e) => return rerr(tag, e),
                };
                let dir = self
                    .layer
                    .stat(&path, false)
                    .map(|st| st.mode & u32::from(sys::S_IFMT) == u32::from(sys::S_IFDIR))
                    .unwrap_or(false);
                match self.layer.unlink(&path, dir) {
                    Ok(()) => {
                        s.fids.remove(&fid);
                        Msg::Rremove { tag }
                    }
                    Err(e) => rerr(tag, e),
                }
            }
            Msg::Twstat { tag, fid, stat } => {
                if let Err(e) = self.require_rw() {
                    return rerr(tag, e);
                }
                let path = match fid_path(s, fid) {
                    Ok(p) => p,
                    Err(e) => return rerr(tag, e),
                };
                let id = |s: &[u8]| std::str::from_utf8(s).ok().and_then(|t| t.parse().ok());
                let secs = |t: u32| i64::from(t);
                // A truncate opens the path O_WRONLY, which a directory refuses — and the
                // client echoes the current length anyway, so dirs simply skip the size.
                let is_dir = self
                    .layer
                    .stat(&path, false)
                    .map(|st| st.mode & u32::from(sys::S_IFMT) == u32::from(sys::S_IFDIR))
                    .unwrap_or(false);
                let attr = SetAttr {
                    mode: Some(stat.mode & MODE_PERMS),
                    uid: id(&stat.uid),
                    gid: id(&stat.gid),
                    size: if is_dir { None } else { Some(stat.length) },
                    mtime: Some(secs(stat.mtime)),
                    atime: Some(secs(stat.atime)),
                };
                match self.layer.set_attr(&path, &attr) {
                    Ok(()) => Msg::Rwstat { tag },
                    Err(e) => rerr(tag, e),
                }
            }
            Msg::Tsetattr {
                tag,
                fid,
                valid,
                mode,
                uid,
                gid,
                size,
                atime_sec,
                atime_nsec: _,
                mtime_sec,
                mtime_nsec: _,
            } => {
                if let Err(e) = self.require_rw() {
                    return rerr(tag, e);
                }
                let path = match fid_path(s, fid) {
                    Ok(p) => p,
                    Err(e) => return rerr(tag, e),
                };
                // The layer's times are whole seconds, so the nsec fields are dropped.
                let secs = |t: u64| i64::try_from(t).unwrap_or(i64::MAX);
                let now_secs = || {
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
                        .unwrap_or(0)
                };
                // A truncate opens the path O_WRONLY, which a directory refuses — the same
                // guard the Twstat handler has.
                let is_dir = self
                    .layer
                    .stat(&path, false)
                    .map(|st| st.mode & u32::from(sys::S_IFMT) == u32::from(sys::S_IFDIR))
                    .unwrap_or(false);
                let attr = SetAttr {
                    mode: (valid & p9::ATTR_MODE != 0).then_some(mode & MODE_PERMS),
                    uid: (valid & p9::ATTR_UID != 0).then_some(uid),
                    gid: (valid & p9::ATTR_GID != 0).then_some(gid),
                    size: if valid & p9::ATTR_SIZE != 0 && !is_dir {
                        Some(size)
                    } else {
                        None
                    },
                    atime: if valid & p9::ATTR_ATIME != 0 {
                        Some(secs(atime_sec))
                    } else if valid & p9::ATTR_ATIME_SET != 0 {
                        Some(now_secs())
                    } else {
                        None
                    },
                    mtime: if valid & p9::ATTR_MTIME != 0 {
                        Some(secs(mtime_sec))
                    } else if valid & p9::ATTR_MTIME_SET != 0 {
                        Some(now_secs())
                    } else {
                        None
                    },
                };
                match self.layer.set_attr(&path, &attr) {
                    Ok(()) => Msg::Rsetattr { tag },
                    Err(e) => rerr(tag, e),
                }
            }
            Msg::Tmkdir {
                tag,
                dfid,
                name,
                mode,
                ..
            } => {
                if let Err(e) = self.require_rw() {
                    return rerr(tag, e);
                }
                if !valid_name(&name) {
                    return rerr(tag, LINUX_EINVAL);
                }
                let dir = match s.fid(dfid) {
                    Ok(f) => f.path.clone(),
                    Err(e) => return rerr(tag, e),
                };
                let path = join_path(&dir, &name);
                match self.layer.mkdir(&path, mode & MODE_PERMS) {
                    Ok(()) => match self.layer.stat(&path, true) {
                        Ok(st) => Msg::Rmkdir {
                            tag,
                            qid: qid_of(&st),
                        },
                        Err(e) => rerr(tag, e),
                    },
                    Err(e) => rerr(tag, e),
                }
            }
            Msg::Tsymlink {
                tag,
                dfid,
                name,
                symtgt,
                ..
            } => {
                if let Err(e) = self.require_rw() {
                    return rerr(tag, e);
                }
                if !valid_name(&name) {
                    return rerr(tag, LINUX_EINVAL);
                }
                let dir = match s.fid(dfid) {
                    Ok(f) => f.path.clone(),
                    Err(e) => return rerr(tag, e),
                };
                let path = join_path(&dir, &name);
                match self.layer.symlink(&symtgt, &path) {
                    Ok(()) => match self.layer.stat(&path, false) {
                        Ok(st) => Msg::Rsymlink {
                            tag,
                            qid: qid_of(&st),
                        },
                        Err(e) => rerr(tag, e),
                    },
                    Err(e) => rerr(tag, e),
                }
            }
            Msg::Tlink {
                tag,
                dfid,
                fid,
                name,
            } => {
                if let Err(e) = self.require_rw() {
                    return rerr(tag, e);
                }
                if !valid_name(&name) {
                    return rerr(tag, LINUX_EINVAL);
                }
                let paths = match (s.fid(dfid), s.fid(fid)) {
                    (Ok(d), Ok(f)) => (d.path.clone(), f.path.clone()),
                    (Err(e), _) | (_, Err(e)) => return rerr(tag, e),
                };
                match self.layer.link(&paths.1, &join_path(&paths.0, &name)) {
                    Ok(()) => Msg::Rlink { tag },
                    Err(e) => rerr(tag, e),
                }
            }
            Msg::Trename {
                tag,
                fid,
                dfid,
                name,
            } => {
                if let Err(e) = self.require_rw() {
                    return rerr(tag, e);
                }
                if !valid_name(&name) {
                    return rerr(tag, LINUX_EINVAL);
                }
                let paths = match (s.fid(fid), s.fid(dfid)) {
                    (Ok(f), Ok(d)) => (f.path.clone(), d.path.clone()),
                    (Err(e), _) | (_, Err(e)) => return rerr(tag, e),
                };
                match self.layer.rename(&paths.0, &join_path(&paths.1, &name)) {
                    Ok(()) => Msg::Rrename { tag },
                    Err(e) => rerr(tag, e),
                }
            }
            Msg::Treaddir {
                tag,
                fid,
                offset,
                count,
            } => self.treaddir(s, tag, fid, offset, count),
            // R* messages are not requests; anything else the codec can produce is a bug.
            other => rerr(other.tag(), LINUX_ENOSYS as LErr),
        }
    }

    /// Mutating messages against a read-only served layer are refused at the protocol
    /// boundary, before any layer call (design §3).
    fn require_rw(&self) -> Result<(), LErr> {
        if self.layer.writable() {
            Ok(())
        } else {
            Err(LINUX_EROFS)
        }
    }

    fn walk(&self, s: &mut Session, tag: u16, fid: u32, newfid: u32, names: Vec<Vec<u8>>) -> Msg {
        if names.iter().any(|n| !valid_name(n)) {
            return rerr(tag, LINUX_EINVAL);
        }
        let src = match fid_path(s, fid) {
            Ok(p) => p,
            Err(e) => return rerr(tag, e),
        };
        let mut path = src;
        let mut qids = Vec::with_capacity(names.len());
        for (i, name) in names.iter().enumerate() {
            let next = join_path(&path, name);
            // 9P2000.L: the walk follows intermediate components but leaves a final symlink
            // unfollowed (its qid carries QTSYMLINK) — that is what makes Tlstat/Treadlink on
            // a link fid, and a dangling link, reachable at all.
            match self.layer.stat(&next, i + 1 < names.len()) {
                Ok(st) => {
                    qids.push(qid_of(&st));
                    path = next;
                }
                // A partial walk reports the qids resolved so far; newfid is left clunked.
                Err(_) => return Msg::Rwalk { tag, qids },
            }
        }
        // newfid == fid moves the fid (dropping any open handle, as a re-walk does); otherwise
        // newfid is a fresh clone of the walked-to path.
        s.fids.insert(
            newfid,
            Fid {
                path,
                handle: None,
                symlink: false,
            },
        );
        Msg::Rwalk { tag, qids }
    }

    /// `Tlcreate`: create `name` in the directory `fid` and turn `fid` into the new file,
    /// opened with `flags`. `O_CREAT` is implicit here, so the open is mutating; on a served
    /// stack that routes through the stack's copy-up. `O_CREAT` in a plain `Tlopen` is a
    /// protocol error (EINVAL) — creation is this message's job.
    fn tlcreate(
        &self,
        s: &mut Session,
        tag: u16,
        fid: u32,
        name: Vec<u8>,
        flags: u32,
        mode: u32,
    ) -> Msg {
        if let Err(e) = self.require_rw() {
            return rerr(tag, e);
        }
        if !valid_name(&name) {
            return rerr(tag, LINUX_EINVAL);
        }
        let dir = match fid_path(s, fid) {
            Ok(p) => p,
            Err(e) => return rerr(tag, e),
        };
        let path = join_path(&dir, &name);
        match self
            .layer
            .open(&path, flags | LINUX_O_CREAT as u32, mode & MODE_PERMS)
        {
            Ok(handle) => {
                let st = match self.layer.stat(&path, false) {
                    Ok(st) => st,
                    Err(e) => return rerr(tag, e),
                };
                s.fids.insert(
                    fid,
                    Fid {
                        path,
                        handle: Some(handle),
                        symlink: false,
                    },
                );
                Msg::Rlcreate {
                    tag,
                    qid: qid_of(&st),
                    iounit: IOUNIT,
                }
            }
            Err(e) => rerr(tag, e),
        }
    }

    fn lopen(&self, s: &mut Session, tag: u16, fid: u32, flags: u32) -> Msg {
        // O_PATH is a path-only open: not a mutation, and the layer returns a handle whose
        // read/write answer EBADF (Linux semantics for a path-only descriptor).
        if flags & LINUX_O_PATH != 0 {
            let path = match fid_path(s, fid) {
                Ok(p) => p,
                Err(e) => return rerr(tag, e),
            };
            return match self.layer.open(&path, flags, 0) {
                Ok(handle) => {
                    let st = match self.layer.stat(&path, flags & LINUX_O_NOFOLLOW as u32 == 0) {
                        Ok(st) => st,
                        Err(e) => return rerr(tag, e),
                    };
                    if let Ok(e) = s.fid_mut(fid) {
                        e.handle = Some(handle);
                        e.symlink = false;
                    }
                    Msg::Rlopen {
                        tag,
                        qid: qid_of(&st),
                        iounit: IOUNIT,
                    }
                }
                Err(e) => rerr(tag, e),
            };
        }
        // A mutating open (write access, O_CREAT/O_TRUNC) against a RO layer is EROFS at the
        // boundary; O_CREAT itself belongs to Tlcreate, so here it is EINVAL.
        let mutating = flags & LINUX_O_ACCMODE as u32 != 0
            || flags & (LINUX_O_CREAT | LINUX_O_TRUNC) as u32 != 0;
        if mutating {
            if let Err(e) = self.require_rw() {
                return rerr(tag, e);
            }
        }
        if flags & LINUX_O_CREAT as u32 != 0 {
            return rerr(tag, LINUX_EINVAL);
        }
        let path = match fid_path(s, fid) {
            Ok(p) => p,
            Err(e) => return rerr(tag, e),
        };
        let st = match self.layer.stat(&path, false) {
            Ok(st) => st,
            Err(e) => return rerr(tag, e),
        };
        let entry = match s.fid_mut(fid) {
            Ok(e) => e,
            Err(e) => return rerr(tag, e),
        };
        if st.mode & u32::from(sys::S_IFMT) == u32::from(sys::S_IFLNK) {
            // The §5.2 convention: an opened symlink reads back its target.
            entry.handle = None;
            entry.symlink = true;
            return Msg::Rlopen {
                tag,
                qid: qid_of(&st),
                iounit: IOUNIT,
            };
        }
        match self.layer.open(&path, flags, 0) {
            Ok(handle) => {
                entry.handle = Some(handle);
                entry.symlink = false;
                let st = self.layer.stat(&path, true).unwrap_or(st);
                Msg::Rlopen {
                    tag,
                    qid: qid_of(&st),
                    iounit: IOUNIT,
                }
            }
            Err(e) => rerr(tag, e),
        }
    }

    fn tread(&self, s: &mut Session, tag: u16, fid: u32, offset: u64, count: u32) -> Msg {
        let count = (count as usize).min(max_reply_data(s.msize));
        let entry = match s.fid_mut(fid) {
            Ok(e) => e,
            Err(e) => return rerr(tag, e),
        };
        if entry.symlink {
            // The link's target, sliced at the requested offset.
            let mut tgt = vec![0u8; GUEST_PATH_MAX];
            return match self.layer.readlink(&entry.path, &mut tgt) {
                Ok(n) => {
                    let from = (offset as usize).min(n);
                    let to = (offset as usize + count).min(n);
                    Msg::Rread {
                        tag,
                        data: tgt[from..to].to_vec(),
                    }
                }
                Err(e) => rerr(tag, e),
            };
        }
        match entry.handle.as_mut() {
            Some(h) => {
                let mut buf = vec![0u8; count];
                // The handle tracks its own offset; 9P carries it per request, so seek there.
                if let Err(e) = h.lseek(offset as i64, 0) {
                    return rerr(tag, e);
                }
                match h.read(&mut buf) {
                    Ok(n) => Msg::Rread {
                        tag,
                        data: buf[..n].to_vec(),
                    },
                    Err(e) => rerr(tag, e),
                }
            }
            None => rerr(tag, LINUX_EBADF),
        }
    }

    fn treaddir(&self, s: &mut Session, tag: u16, fid: u32, offset: u64, count: u32) -> Msg {
        let path = match fid_path(s, fid) {
            Ok(p) => p,
            Err(e) => return rerr(tag, e),
        };
        let ents = match self.layer.read_dir(&path) {
            Ok(ents) => ents,
            Err(e) => return rerr(tag, e),
        };
        // Cookies are 1-based record indices; offset is the last cookie the client saw.
        let start = offset as usize;
        let budget = (count as usize).min(max_reply_data(s.msize));
        let mut data = Vec::new();
        for (i, ent) in ents.iter().enumerate().skip(start) {
            let mut rec = p9::Writer::new();
            rec.qid(&Qid {
                ty: qid_ty_of_kind(ent.kind),
                version: QID_VERSION,
                path: ent.ino,
            });
            rec.u64(i as u64 + 1);
            rec.u8(ent.kind);
            rec.string(&ent.name);
            let rec = rec.into_vec();
            if data.len() + rec.len() > budget {
                break;
            }
            data.extend_from_slice(&rec);
        }
        Msg::Rreaddir { tag, data }
    }
}

/// Read one framed message: the 4-byte size prefix, then the rest of the frame.
/// `Ok(None)` is a clean EOF between messages.
fn read_frame<S: Read>(s: &mut S) -> io::Result<Option<Vec<u8>>> {
    let mut first = [0u8; 1];
    match s.read(&mut first) {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(e) => return Err(e),
    }
    let mut rest = [0u8; p9::HEADER_LEN - 1];
    s.read_exact(&mut rest)?;
    let mut frame = Vec::with_capacity(p9::HEADER_LEN);
    frame.push(first[0]);
    frame.extend_from_slice(&rest);
    let size = u32::from_le_bytes(
        frame[p9::OFF_SIZE..p9::OFF_SIZE + p9::SIZE_LEN]
            .try_into()
            .unwrap(),
    );
    p9::check_msg_size(size)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad 9p size field"))?;
    frame.resize(size as usize, 0);
    s.read_exact(&mut frame[p9::HEADER_LEN..])?;
    Ok(Some(frame))
}

// ---------------------------------------------------------------------------
// Unit tests: a real DiskLayer served over a loopback unix socket pair.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layer::{DiskLayer, LayerStack};
    use crate::p9::{QTDIR, QTFILE};
    use crate::runtime::{
        LINUX_EEXIST, LINUX_O_EXCL, LINUX_O_RDONLY, LINUX_O_RDWR, LINUX_O_WRONLY,
    };
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;

    /// Linux `DT_REG`, the d_type the readdir test asserts on.
    const DT_REG: u8 = 8;

    /// A unique temp dir per test: pid + tag, removed first so reruns are deterministic.
    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cold-p9server-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// One request/reply over the loopback stream.
    fn rpc(stream: &mut UnixStream, msg: Msg) -> Msg {
        stream.write_all(&msg.encode()).expect("send");
        let frame = read_frame(stream).expect("frame").expect("not eof");
        let (reply, used) = Msg::decode(&frame).expect("valid reply");
        assert_eq!(used, frame.len());
        reply
    }

    /// A server on a DiskLayer rooted at a fresh temp dir, plus the client end of the pair.
    fn loopback(tag: &str, writable: bool) -> (Arc<P9Server<DiskLayer>>, UnixStream, PathBuf) {
        let root = temp_root(tag);
        let layer = DiskLayer::new(root.as_os_str().as_bytes(), writable).expect("layer");
        let server = Arc::new(P9Server::new(layer));
        let (client, server_end) = UnixStream::pair().expect("pair");
        let srv = Arc::clone(&server);
        let _join = thread::spawn(move || srv.handle_conn(server_end));
        (server, client, root)
    }

    fn handshake(c: &mut UnixStream) {
        let r = rpc(
            c,
            Msg::Tversion {
                tag: p9::NOTAG,
                msize: p9::DEFAULT_MSIZE,
                version: p9::VERSION_9P2000L.as_bytes().to_vec(),
            },
        );
        assert!(matches!(
            r,
            Msg::Rversion {
                msize: p9::DEFAULT_MSIZE,
                ..
            }
        ));
        let r = rpc(
            c,
            Msg::Tattach {
                tag: 1,
                fid: 0,
                afid: p9::NOFID,
                uname: b"cold".to_vec(),
                aname: Vec::new(),
            },
        );
        let Msg::Rattach { qid, .. } = r else {
            panic!("want Rattach, got {r:?}")
        };
        assert_eq!(qid.ty, QTDIR);
    }

    #[test]
    fn version_attach_walk_lstat_lopen_read_write_clunk_round_trip() {
        let (_srv, mut c, root) = loopback("rw", true);
        std::fs::write(root.join("hello.txt"), b"via ninep\n").expect("seed");
        handshake(&mut c);

        // Walk to /hello.txt as fid 1.
        let r = rpc(
            &mut c,
            Msg::Twalk {
                tag: 2,
                fid: 0,
                newfid: 1,
                names: vec![b"hello.txt".to_vec()],
            },
        );
        let Msg::Rwalk { qids, .. } = r else {
            panic!("want Rwalk, got {r:?}")
        };
        assert_eq!(qids.len(), 1);
        assert_eq!(qids[0].ty, QTFILE);

        // Tlstat: a regular file, the served size, the name.
        let r = rpc(&mut c, Msg::Tlstat { tag: 3, fid: 1 });
        let Msg::Rlstat { stat, .. } = r else {
            panic!("want Rlstat, got {r:?}")
        };
        assert_eq!(stat.mode, 0o100644);
        assert_eq!(stat.length, 10);
        assert_eq!(stat.name, b"hello.txt");

        // Open RDWR, read at an offset, write, read back through the handle.
        let r = rpc(
            &mut c,
            Msg::Tlopen {
                tag: 4,
                fid: 1,
                flags: LINUX_O_RDWR as u32,
            },
        );
        assert!(matches!(r, Msg::Rlopen { iounit: IOUNIT, .. }));
        let r = rpc(
            &mut c,
            Msg::Tread {
                tag: 5,
                fid: 1,
                offset: 4,
                count: 5,
            },
        );
        let Msg::Rread { data, .. } = r else {
            panic!("want Rread, got {r:?}")
        };
        assert_eq!(data, b"ninep");
        let r = rpc(
            &mut c,
            Msg::Twrite {
                tag: 6,
                fid: 1,
                offset: 0,
                data: b"NINEP".to_vec(),
            },
        );
        assert_eq!(r, Msg::Rwrite { tag: 6, count: 5 });
        let r = rpc(
            &mut c,
            Msg::Tread {
                tag: 7,
                fid: 1,
                offset: 0,
                count: 5,
            },
        );
        let Msg::Rread { data, .. } = r else {
            panic!("want Rread")
        };
        assert_eq!(data, b"NINEP");
        assert_eq!(
            std::fs::read(root.join("hello.txt")).unwrap(),
            b"NINEPinep\n"
        );

        // Clunk and the fid is gone.
        assert!(matches!(
            rpc(&mut c, Msg::Tclunk { tag: 8, fid: 1 }),
            Msg::Rclunk { .. }
        ));
        assert!(matches!(
            rpc(&mut c, Msg::Tlstat { tag: 9, fid: 1 }),
            Msg::Rerror { ecode, .. } if ecode == LINUX_EBADF as u32
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn readdir_lists_the_served_dir_with_cookies() {
        let (_srv, mut c, root) = loopback("readdir", true);
        std::fs::write(root.join("a"), b"").unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        handshake(&mut c);
        let r = rpc(
            &mut c,
            Msg::Treaddir {
                tag: 2,
                fid: 0,
                offset: 0,
                count: 4096,
            },
        );
        let Msg::Rreaddir { data, .. } = r else {
            panic!("want Rreaddir, got {r:?}")
        };
        let mut names = Vec::new();
        let mut at = 0usize;
        let mut last_cookie = 0u64;
        while at < data.len() {
            let mut rd = p9::Reader::at(&data, at);
            let q = rd.qid().unwrap();
            let cookie = rd.u64().unwrap();
            let ty = rd.u8().unwrap();
            let name = rd.string().unwrap().to_vec();
            // The record's qid type and d_type byte are two encodings of the same kind.
            assert_eq!(q.ty, qid_ty_of_kind(ty));
            assert!(cookie > last_cookie);
            last_cookie = cookie;
            names.push((name, ty));
            at = rd.pos();
        }
        // Darwin's readdir yields "." and ".." too, and Linux's getdents64 does as well.
        assert_eq!(names.len(), 4);
        assert!(names.contains(&(b"a".to_vec(), DT_REG)));
        assert!(names.contains(&(b"sub".to_vec(), DT_DIR)));
        // Past the last cookie: an empty reply.
        let r = rpc(
            &mut c,
            Msg::Treaddir {
                tag: 3,
                fid: 0,
                offset: last_cookie,
                count: 4096,
            },
        );
        let Msg::Rreaddir { data, .. } = r else {
            panic!("want Rreaddir")
        };
        assert!(data.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn mutations_through_the_protocol_land_in_the_served_tree() {
        let (_srv, mut c, root) = loopback("mut", true);
        handshake(&mut c);
        // mkdir /sub
        let r = rpc(
            &mut c,
            Msg::Tmkdir {
                tag: 2,
                dfid: 0,
                name: b"sub".to_vec(),
                mode: 0o755,
                gid: u32::MAX,
            },
        );
        assert!(matches!(r, Msg::Rmkdir { qid, .. } if qid.ty == QTDIR));
        assert!(root.join("sub").is_dir());
        // symlink /l -> /orig
        let r = rpc(
            &mut c,
            Msg::Tsymlink {
                tag: 3,
                dfid: 0,
                name: b"l".to_vec(),
                symtgt: b"/orig".to_vec(),
                gid: u32::MAX,
            },
        );
        assert!(matches!(r, Msg::Rsymlink { .. }));
        assert!(root.join("l").symlink_metadata().is_ok());
        // walk to /orig as fid 1, link it as /hard (dfid 0)
        std::fs::write(root.join("orig"), b"x").unwrap();
        rpc(
            &mut c,
            Msg::Twalk {
                tag: 4,
                fid: 0,
                newfid: 1,
                names: vec![b"orig".to_vec()],
            },
        );
        let r = rpc(
            &mut c,
            Msg::Tlink {
                tag: 5,
                dfid: 0,
                fid: 1,
                name: b"hard".to_vec(),
            },
        );
        assert!(matches!(r, Msg::Rlink { .. }));
        assert!(root.join("hard").is_file());
        // rename /hard -> /moved (dfid 0)
        rpc(
            &mut c,
            Msg::Twalk {
                tag: 6,
                fid: 0,
                newfid: 2,
                names: vec![b"hard".to_vec()],
            },
        );
        let r = rpc(
            &mut c,
            Msg::Trename {
                tag: 7,
                fid: 2,
                dfid: 0,
                name: b"moved".to_vec(),
            },
        );
        assert!(matches!(r, Msg::Rrename { .. }));
        assert!(root.join("moved").is_file() && !root.join("hard").exists());
        // Tremove /moved via a fresh fid (fid 2 still points at the pre-rename path)
        rpc(
            &mut c,
            Msg::Twalk {
                tag: 8,
                fid: 0,
                newfid: 3,
                names: vec![b"moved".to_vec()],
            },
        );
        let r = rpc(&mut c, Msg::Tremove { tag: 9, fid: 3 });
        assert!(matches!(r, Msg::Rremove { .. }));
        assert!(!root.join("moved").exists());
        // Twstat: chmod /sub to 0o700
        rpc(
            &mut c,
            Msg::Twalk {
                tag: 10,
                fid: 0,
                newfid: 4,
                names: vec![b"sub".to_vec()],
            },
        );
        let Msg::Rlstat { stat, .. } = rpc(&mut c, Msg::Tlstat { tag: 11, fid: 4 }) else {
            panic!("want Rlstat")
        };
        let mut wstat = stat;
        wstat.mode = (wstat.mode & u32::from(sys::S_IFMT)) | 0o700;
        let r = rpc(
            &mut c,
            Msg::Twstat {
                tag: 12,
                fid: 4,
                stat: wstat,
            },
        );
        assert!(matches!(r, Msg::Rwstat { .. }));
        let mode = std::fs::metadata(root.join("sub")).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(mode.mode() & 0o7777, 0o700);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn symlink_fid_reads_back_its_target() {
        let (_srv, mut c, root) = loopback("link", true);
        std::fs::write(root.join("target.txt"), b"t").unwrap();
        std::os::unix::fs::symlink("target.txt", root.join("lnk")).expect("symlink");
        handshake(&mut c);
        // The walk follows the link to the existing target, so the fid lands on /lnk.
        rpc(
            &mut c,
            Msg::Twalk {
                tag: 2,
                fid: 0,
                newfid: 1,
                names: vec![b"lnk".to_vec()],
            },
        );
        let r = rpc(
            &mut c,
            Msg::Tlopen {
                tag: 3,
                fid: 1,
                flags: LINUX_O_RDONLY as u32,
            },
        );
        let Msg::Rlopen { qid, .. } = r else {
            panic!("want Rlopen, got {r:?}")
        };
        assert_eq!(qid.ty, p9::QTSYMLINK);
        let r = rpc(
            &mut c,
            Msg::Tread {
                tag: 4,
                fid: 1,
                offset: 0,
                count: 64,
            },
        );
        let Msg::Rread { data, .. } = r else {
            panic!("want Rread")
        };
        assert_eq!(data, b"target.txt");
        // A write to the opened symlink is refused.
        let r = rpc(
            &mut c,
            Msg::Twrite {
                tag: 5,
                fid: 1,
                offset: 0,
                data: b"x".to_vec(),
            },
        );
        assert!(matches!(r, Msg::Rerror { ecode, .. } if ecode == LINUX_EPERM as u32));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tlcreate_creates_through_the_layer_and_the_fid_becomes_the_file() {
        let (_srv, mut c, root) = loopback("lcreate", true);
        handshake(&mut c);
        // Clone the root fid first: Tlcreate below consumes fid 0.
        rpc(
            &mut c,
            Msg::Twalk {
                tag: 1,
                fid: 0,
                newfid: 1,
                names: vec![],
            },
        );
        // Tlcreate "new.txt" in the root fid (0): the fid becomes the new file.
        let r = rpc(
            &mut c,
            Msg::Tlcreate {
                tag: 2,
                fid: 0,
                name: b"new.txt".to_vec(),
                flags: LINUX_O_RDWR as u32,
                mode: 0o644,
                gid: u32::MAX,
            },
        );
        let Msg::Rlcreate { qid, iounit, .. } = r else {
            panic!("want Rlcreate, got {r:?}")
        };
        assert_eq!(qid.ty, QTFILE);
        assert_eq!(iounit, IOUNIT);
        assert!(
            root.join("new.txt").is_file(),
            "the file landed in the served tree"
        );
        // The same fid now writes the new file.
        let r = rpc(
            &mut c,
            Msg::Twrite {
                tag: 3,
                fid: 0,
                offset: 0,
                data: b"made over 9p".to_vec(),
            },
        );
        assert_eq!(r, Msg::Rwrite { tag: 3, count: 12 });
        assert_eq!(
            std::fs::read(root.join("new.txt")).unwrap(),
            b"made over 9p"
        );
        // Tlcreate with O_EXCL on the existing name is EEXIST (dfid 1 is the cloned root).
        let r = rpc(
            &mut c,
            Msg::Tlcreate {
                tag: 5,
                fid: 1,
                name: b"new.txt".to_vec(),
                flags: (LINUX_O_WRONLY | LINUX_O_CREAT | LINUX_O_EXCL) as u32,
                mode: 0o644,
                gid: u32::MAX,
            },
        );
        assert!(
            matches!(r, Msg::Rerror { ecode, .. } if ecode == LINUX_EEXIST as u32),
            "O_EXCL on an existing name: {r:?}"
        );
        // A bad name is EINVAL.
        let r = rpc(
            &mut c,
            Msg::Tlcreate {
                tag: 6,
                fid: 1,
                name: b"..".to_vec(),
                flags: 0,
                mode: 0o644,
                gid: u32::MAX,
            },
        );
        assert!(matches!(r, Msg::Rerror { ecode, .. } if ecode == LINUX_EINVAL as u32));
        // O_CREAT in a plain Tlopen is now EINVAL (creation is Tlcreate's job).
        rpc(
            &mut c,
            Msg::Twalk {
                tag: 7,
                fid: 1,
                newfid: 2,
                names: vec![],
            },
        );
        let r = rpc(
            &mut c,
            Msg::Tlopen {
                tag: 8,
                fid: 2,
                flags: LINUX_O_CREAT as u32,
            },
        );
        assert!(matches!(r, Msg::Rerror { ecode, .. } if ecode == LINUX_EINVAL as u32));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn treadlink_answers_the_target_and_einval_for_a_non_link() {
        let (_srv, mut c, root) = loopback("readlink", true);
        std::os::unix::fs::symlink("target.txt", root.join("lnk")).expect("symlink");
        std::fs::write(root.join("target.txt"), b"t").unwrap();
        std::fs::write(root.join("plain"), b"p").unwrap();
        handshake(&mut c);
        rpc(
            &mut c,
            Msg::Twalk {
                tag: 2,
                fid: 0,
                newfid: 1,
                names: vec![b"lnk".to_vec()],
            },
        );
        let r = rpc(&mut c, Msg::Treadlink { tag: 3, fid: 1 });
        assert_eq!(
            r,
            Msg::Rreadlink {
                tag: 3,
                target: b"target.txt".to_vec()
            }
        );
        rpc(
            &mut c,
            Msg::Twalk {
                tag: 4,
                fid: 0,
                newfid: 2,
                names: vec![b"plain".to_vec()],
            },
        );
        let r = rpc(&mut c, Msg::Treadlink { tag: 5, fid: 2 });
        assert!(matches!(r, Msg::Rerror { ecode, .. } if ecode == LINUX_EINVAL as u32));
        let r = rpc(&mut c, Msg::Treadlink { tag: 6, fid: 99 });
        assert!(matches!(r, Msg::Rerror { ecode, .. } if ecode == LINUX_EBADF as u32));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn walk_leaves_a_final_symlink_unfollowed_and_a_dangling_link_is_reachable() {
        let (_srv, mut c, root) = loopback("walknofl", true);
        std::fs::write(root.join("target.txt"), b"t").unwrap();
        std::os::unix::fs::symlink("target.txt", root.join("lnk")).expect("symlink");
        std::os::unix::fs::symlink("/nope", root.join("dang")).expect("symlink");
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/f"), b"f").unwrap();
        std::os::unix::fs::symlink("sub", root.join("dlink")).expect("symlink");
        handshake(&mut c);
        // Walk [lnk]: a full walk whose last qid is the link itself (QTSYMLINK).
        let r = rpc(
            &mut c,
            Msg::Twalk {
                tag: 2,
                fid: 0,
                newfid: 1,
                names: vec![b"lnk".to_vec()],
            },
        );
        let Msg::Rwalk { qids, .. } = r else {
            panic!("want Rwalk, got {r:?}")
        };
        assert_eq!(qids.len(), 1);
        assert_eq!(qids[0].ty, p9::QTSYMLINK);
        // Tlstat on that fid is the link's own stat; Treadlink answers the target.
        let Msg::Rlstat { stat, .. } = rpc(&mut c, Msg::Tlstat { tag: 3, fid: 1 }) else {
            panic!("want Rlstat")
        };
        assert_eq!(stat.mode & u32::from(sys::S_IFMT), u32::from(sys::S_IFLNK));
        assert_eq!(
            rpc(&mut c, Msg::Treadlink { tag: 4, fid: 1 }),
            Msg::Rreadlink {
                tag: 4,
                target: b"target.txt".to_vec()
            }
        );
        // A dangling final link is not followed, so the walk succeeds and readlink answers.
        let r = rpc(
            &mut c,
            Msg::Twalk {
                tag: 5,
                fid: 0,
                newfid: 2,
                names: vec![b"dang".to_vec()],
            },
        );
        let Msg::Rwalk { qids, .. } = r else {
            panic!("want Rwalk, got {r:?}")
        };
        assert_eq!(qids.len(), 1);
        assert_eq!(qids[0].ty, p9::QTSYMLINK);
        assert_eq!(
            rpc(&mut c, Msg::Treadlink { tag: 6, fid: 2 }),
            Msg::Rreadlink {
                tag: 6,
                target: b"/nope".to_vec()
            }
        );
        // Tremove on the dangling link's fid removes the link itself.
        assert!(matches!(
            rpc(&mut c, Msg::Tremove { tag: 7, fid: 2 }),
            Msg::Rremove { .. }
        ));
        assert!(root.join("dang").symlink_metadata().is_err());
        // An intermediate symlink IS followed: walk [dlink, f] resolves through dlink -> sub.
        let r = rpc(
            &mut c,
            Msg::Twalk {
                tag: 8,
                fid: 0,
                newfid: 3,
                names: vec![b"dlink".to_vec(), b"f".to_vec()],
            },
        );
        let Msg::Rwalk { qids, .. } = r else {
            panic!("want Rwalk, got {r:?}")
        };
        assert_eq!(qids.len(), 2);
        assert_eq!(qids[0].ty, p9::QTDIR, "the intermediate link was followed");
        assert_eq!(qids[1].ty, QTFILE);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tsetattr_changes_only_the_valid_fields() {
        let (_srv, mut c, root) = loopback("setattr", true);
        std::fs::write(root.join("f"), b"hello").unwrap();
        handshake(&mut c);
        rpc(
            &mut c,
            Msg::Twalk {
                tag: 2,
                fid: 0,
                newfid: 1,
                names: vec![b"f".to_vec()],
            },
        );
        // chmod 0o600 + truncate to 3 + mtime 0x0102030405; atime is not in `valid`.
        let r = rpc(
            &mut c,
            Msg::Tsetattr {
                tag: 3,
                fid: 1,
                valid: p9::ATTR_MODE | p9::ATTR_SIZE | p9::ATTR_MTIME,
                mode: 0o100600,
                uid: 0,
                gid: 0,
                size: 3,
                atime_sec: 0,
                atime_nsec: 0,
                mtime_sec: 0x0102_0304,
                mtime_nsec: 0,
            },
        );
        assert!(matches!(r, Msg::Rsetattr { tag: 3 }), "{r:?}");
        use std::os::unix::fs::PermissionsExt;
        let md = std::fs::metadata(root.join("f")).unwrap();
        assert_eq!(md.permissions().mode() & 0o7777, 0o600);
        assert_eq!(md.len(), 3);
        assert_eq!(
            md.modified()
                .unwrap()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            0x0102_0304
        );
        // Tlstat reports the new mode and length.
        let Msg::Rlstat { stat, .. } = rpc(&mut c, Msg::Tlstat { tag: 4, fid: 1 }) else {
            panic!("want Rlstat")
        };
        assert_eq!(stat.mode & 0o7777, 0o600);
        assert_eq!(stat.length, 3);
        // An unknown fid is EBADF.
        assert!(matches!(
            rpc(
                &mut c,
                Msg::Tsetattr {
                    tag: 5,
                    fid: 99,
                    valid: 0,
                    mode: 0,
                    uid: 0,
                    gid: 0,
                    size: 0,
                    atime_sec: 0,
                    atime_nsec: 0,
                    mtime_sec: 0,
                    mtime_nsec: 0,
                }
            ),
            Msg::Rerror { ecode, .. } if ecode == LINUX_EBADF as u32
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn o_path_lopen_stats_but_reads_are_ebadf() {
        let (_srv, mut c, root) = loopback("opath", true);
        std::fs::write(root.join("f"), b"data").unwrap();
        handshake(&mut c);
        rpc(
            &mut c,
            Msg::Twalk {
                tag: 2,
                fid: 0,
                newfid: 1,
                names: vec![b"f".to_vec()],
            },
        );
        let r = rpc(
            &mut c,
            Msg::Tlopen {
                tag: 3,
                fid: 1,
                flags: LINUX_O_PATH,
            },
        );
        assert!(matches!(r, Msg::Rlopen { .. }), "{r:?}");
        // stat through the path-only fid works.
        let r = rpc(&mut c, Msg::Tlstat { tag: 4, fid: 1 });
        let Msg::Rlstat { stat, .. } = r else {
            panic!("want Rlstat")
        };
        assert_eq!(stat.length, 4);
        // read and write are EBADF, as on Linux for a path-only descriptor.
        let r = rpc(
            &mut c,
            Msg::Tread {
                tag: 5,
                fid: 1,
                offset: 0,
                count: 4,
            },
        );
        assert!(matches!(r, Msg::Rerror { ecode, .. } if ecode == LINUX_EBADF as u32));
        let r = rpc(
            &mut c,
            Msg::Twrite {
                tag: 6,
                fid: 1,
                offset: 0,
                data: b"x".to_vec(),
            },
        );
        assert!(matches!(r, Msg::Rerror { ecode, .. } if ecode == LINUX_EBADF as u32));
        assert_eq!(std::fs::read(root.join("f")).unwrap(), b"data", "untouched");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ro_layer_refuses_mutations_at_the_protocol_boundary() {
        let (_srv, mut c, root) = loopback("ro", false);
        std::fs::write(root.join("f"), b"x").unwrap();
        handshake(&mut c);
        // Reads still work.
        let r = rpc(
            &mut c,
            Msg::Twalk {
                tag: 2,
                fid: 0,
                newfid: 1,
                names: vec![b"f".to_vec()],
            },
        );
        assert!(matches!(r, Msg::Rwalk { qids, .. } if qids.len() == 1));
        assert!(matches!(
            rpc(
                &mut c,
                Msg::Tlopen {
                    tag: 3,
                    fid: 1,
                    flags: LINUX_O_RDONLY as u32
                }
            ),
            Msg::Rlopen { .. }
        ));
        // Every mutating message is EROFS.
        for (tag, msg) in [
            (
                4,
                Msg::Tmkdir {
                    tag: 4,
                    dfid: 0,
                    name: b"d".to_vec(),
                    mode: 0o755,
                    gid: 0,
                },
            ),
            (5, Msg::Tremove { tag: 5, fid: 1 }),
            (
                6,
                Msg::Trename {
                    tag: 6,
                    fid: 1,
                    dfid: 0,
                    name: b"g".to_vec(),
                },
            ),
            (
                7,
                Msg::Tlink {
                    tag: 7,
                    dfid: 0,
                    fid: 1,
                    name: b"h".to_vec(),
                },
            ),
            (
                8,
                Msg::Tsymlink {
                    tag: 8,
                    dfid: 0,
                    name: b"s".to_vec(),
                    symtgt: b"t".to_vec(),
                    gid: 0,
                },
            ),
            (
                9,
                Msg::Twrite {
                    tag: 9,
                    fid: 1,
                    offset: 0,
                    data: b"z".to_vec(),
                },
            ),
            (
                10,
                Msg::Twstat {
                    tag: 10,
                    fid: 1,
                    stat: Stat {
                        ty: 0,
                        qid: Qid {
                            ty: QTFILE,
                            version: 0,
                            path: 1,
                        },
                        mode: 0o100600,
                        atime: 0,
                        mtime: 0,
                        length: 1,
                        name: b"f".to_vec(),
                        dev: WIRE_DEV.to_vec(),
                        uid: b"0".to_vec(),
                        gid: b"0".to_vec(),
                        muid: WIRE_MUID.to_vec(),
                    },
                },
            ),
            (
                14,
                Msg::Tsetattr {
                    tag: 14,
                    fid: 1,
                    valid: p9::ATTR_MODE,
                    mode: 0o600,
                    uid: 0,
                    gid: 0,
                    size: 0,
                    atime_sec: 0,
                    atime_nsec: 0,
                    mtime_sec: 0,
                    mtime_nsec: 0,
                },
            ),
        ] {
            assert!(
                matches!(rpc(&mut c, msg), Msg::Rerror { ecode, .. } if ecode == LINUX_EROFS as u32),
                "tag {tag} must be EROFS"
            );
        }
        // A mutating Tlopen is EROFS too (O_CREAT included — creation is Tlcreate, and on a
        // RO layer Tlcreate is EROFS before any layer call).
        assert!(matches!(
            rpc(&mut c, Msg::Tlopen { tag: 11, fid: 1, flags: LINUX_O_WRONLY as u32 }),
            Msg::Rerror { ecode, .. } if ecode == LINUX_EROFS as u32
        ));
        assert!(matches!(
            rpc(&mut c, Msg::Tlopen {
                tag: 12, fid: 1, flags: (LINUX_O_WRONLY | LINUX_O_CREAT) as u32,
            }),
            Msg::Rerror { ecode, .. } if ecode == LINUX_EROFS as u32
        ));
        assert!(matches!(
            rpc(&mut c, Msg::Tlcreate {
                tag: 13, fid: 0, name: b"x".to_vec(), flags: 0, mode: 0o644, gid: 0,
            }),
            Msg::Rerror { ecode, .. } if ecode == LINUX_EROFS as u32
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn protocol_faults_answer_rerror_and_the_connection_survives() {
        let (_srv, mut c, root) = loopback("faults", true);
        // Attach before version.
        let r = rpc(
            &mut c,
            Msg::Tattach {
                tag: 0,
                fid: 0,
                afid: p9::NOFID,
                uname: b"c".to_vec(),
                aname: Vec::new(),
            },
        );
        assert!(matches!(r, Msg::Rerror { ecode, .. } if ecode == LINUX_EPROTO as u32));
        handshake(&mut c);
        // A second Tversion is refused.
        let r = rpc(
            &mut c,
            Msg::Tversion {
                tag: p9::NOTAG,
                msize: p9::DEFAULT_MSIZE,
                version: p9::VERSION_9P2000L.as_bytes().to_vec(),
            },
        );
        assert!(matches!(r, Msg::Rerror { ecode, .. } if ecode == LINUX_EPROTO as u32));
        // A walk with a bad component name, and a walk from an unknown fid.
        assert!(matches!(
            rpc(&mut c, Msg::Twalk { tag: 2, fid: 0, newfid: 1, names: vec![b"..".to_vec()] }),
            Msg::Rerror { ecode, .. } if ecode == LINUX_EINVAL as u32
        ));
        assert!(matches!(
            rpc(&mut c, Msg::Twalk { tag: 3, fid: 99, newfid: 1, names: vec![] }),
            Msg::Rerror { ecode, .. } if ecode == LINUX_EBADF as u32
        ));
        // A partial walk answers Rwalk with fewer qids, not an error.
        let r = rpc(
            &mut c,
            Msg::Twalk {
                tag: 4,
                fid: 0,
                newfid: 1,
                names: vec![b"nope".to_vec(), b"x".to_vec()],
            },
        );
        assert!(matches!(r, Msg::Rwalk { qids, .. } if qids.is_empty()));
        // A wrong dialect gets the "unknown" version answer.
        let (_srv2, mut c2, root2) = loopback("dialect", true);
        let r = rpc(
            &mut c2,
            Msg::Tversion {
                tag: p9::NOTAG,
                msize: 8192,
                version: b"9P2000.u".to_vec(),
            },
        );
        assert!(matches!(r, Msg::Rversion { version, .. } if version == UNKNOWN_VERSION));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&root2);
    }

    #[test]
    fn a_stack_is_served_as_one_layer() {
        // cold-9p serves LayerStacks: build an overlay and serve it over the loopback.
        let root = temp_root("stack");
        let base = root.join("base");
        let rw = root.join("rw");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&rw).unwrap();
        std::fs::write(base.join("motd"), b"base\n").unwrap();
        let stack = LayerStack::from_specs(&[
            crate::layer::parse_layer_spec(&format!("dir:{}:rw", rw.display())).unwrap(),
            crate::layer::parse_layer_spec(&format!("dir:{}:ro", base.display())).unwrap(),
        ])
        .expect("stack");
        let server = Arc::new(P9Server::new(stack));
        let (mut c, server_end) = UnixStream::pair().expect("pair");
        let srv = Arc::clone(&server);
        let _join = thread::spawn(move || srv.handle_conn(server_end));
        handshake(&mut c);
        // The base file reads through the served stack.
        rpc(
            &mut c,
            Msg::Twalk {
                tag: 2,
                fid: 0,
                newfid: 1,
                names: vec![b"motd".to_vec()],
            },
        );
        rpc(
            &mut c,
            Msg::Tlopen {
                tag: 3,
                fid: 1,
                flags: LINUX_O_RDONLY as u32,
            },
        );
        let r = rpc(
            &mut c,
            Msg::Tread {
                tag: 4,
                fid: 1,
                offset: 0,
                count: 64,
            },
        );
        let Msg::Rread { data, .. } = r else {
            panic!("want Rread")
        };
        assert_eq!(data, b"base\n");
        // A mutation through the served stack lands in the RW upper, not the base.
        let r = rpc(
            &mut c,
            Msg::Tmkdir {
                tag: 7,
                dfid: 0,
                name: b"up".to_vec(),
                mode: 0o755,
                gid: u32::MAX,
            },
        );
        assert!(matches!(r, Msg::Rmkdir { .. }));
        assert!(rw.join("up").is_dir());
        assert!(!base.join("up").exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}

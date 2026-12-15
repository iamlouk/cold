//! The pure 9P2000.L wire codec: encode/decode only. Frames are `[size:4][type:1][tag:2][payload]`
//! little-endian, `size` counting the whole message; inside `Rlstat`/`Twstat` the embedded stat's
//! own `size:2` counts the bytes after it. `Rerror.ecode` is a bare Linux errno.

/// The tag for messages outside a request/response pair (`Tversion`).
pub const NOTAG: u16 = 0xFFFF;
/// The afid meaning "no authentication": the server rejects `Tauth`, so attach uses this.
pub const NOFID: u32 = 0xFFFF_FFFF;
/// `Twalk` nwname limit, per the 9P2000.L spec.
pub const MAX_WELEM: usize = 16;
/// Hard cap on one message, so a corrupt size cannot make a transport allocate hugely.
pub const MAX_MSG: u32 = 1 << 20;
/// The msize a client proposes before `Tversion` negotiates it down.
pub const DEFAULT_MSIZE: u32 = 8192;
/// The only version string this codec speaks.
pub const VERSION_9P2000L: &str = "9P2000.L";

// ---- wire header: [size:4][type:1][tag:2][payload] ----
pub const SIZE_LEN: usize = 4;
pub const TYPE_LEN: usize = 1;
pub const TAG_LEN: usize = 2;
pub const HEADER_LEN: usize = SIZE_LEN + TYPE_LEN + TAG_LEN;
pub const OFF_SIZE: usize = 0;
pub const OFF_TYPE: usize = SIZE_LEN;
pub const OFF_TAG: usize = OFF_TYPE + TYPE_LEN;
pub const OFF_BODY: usize = HEADER_LEN;

// ---- qid: {type:1, version:4, path:8} ----
pub const QID_TYPE_LEN: usize = 1;
pub const QID_VERSION_LEN: usize = 4;
pub const QID_PATH_LEN: usize = 8;
pub const QID_LEN: usize = QID_TYPE_LEN + QID_VERSION_LEN + QID_PATH_LEN;
pub const QID_OFF_TYPE: usize = 0;
pub const QID_OFF_VERSION: usize = QID_TYPE_LEN;
pub const QID_OFF_PATH: usize = QID_OFF_VERSION + QID_VERSION_LEN;

/// The `qid.type` bits (9P2000.L `QTDIR` and friends).
pub const QTFILE: u8 = 0x00;
pub const QTSYMLINK: u8 = 0x02;
pub const QTTMP: u8 = 0x04;
pub const QTAUTH: u8 = 0x08;
pub const QTMOUNT: u8 = 0x10;
pub const QTEXCL: u8 = 0x20;
pub const QTAPPEND: u8 = 0x40;
pub const QTDIR: u8 = 0x80;

// ---- string: [len:2][bytes] ----
pub const STR_LEN_LEN: usize = 2;

// ---- dirent record inside Rreaddir data: qid[13] offset[8] type[1] name[s] ----
pub const DIRENT_OFFSET_LEN: usize = 8;
pub const DIRENT_TYPE_LEN: usize = 1;
pub const DIRENT_OFF_QID: usize = 0;
pub const DIRENT_OFF_OFFSET: usize = DIRENT_OFF_QID + QID_LEN;
pub const DIRENT_OFF_TYPE: usize = DIRENT_OFF_OFFSET + DIRENT_OFFSET_LEN;
pub const DIRENT_OFF_NAME: usize = DIRENT_OFF_TYPE + DIRENT_TYPE_LEN;
/// Everything before the name string.
pub const DIRENT_FIXED_LEN: usize = DIRENT_OFF_NAME;

// ---- stat, as carried by Rlstat/Twstat ----
// size:2 type:1 qid:13 mode:4 atime:4 mtime:4 length:8 name:s dev:s uid:s gid:s muid:s
// The leading size field counts the bytes after it, not the whole stat.
pub const STAT_SIZE_LEN: usize = 2;
pub const STAT_TYPE_LEN: usize = 1;
pub const STAT_MODE_LEN: usize = 4;
pub const STAT_TIME_LEN: usize = 4;
pub const STAT_LENGTH_LEN: usize = 8;
/// Everything except the five trailing strings, size field included.
pub const STAT_FIXED_LEN: usize =
    STAT_SIZE_LEN + STAT_TYPE_LEN + QID_LEN + STAT_MODE_LEN + 2 * STAT_TIME_LEN + STAT_LENGTH_LEN;

// ---- message type bytes (9P2000.L) ----
pub const R_ERROR: u8 = 1;
pub const T_LSTAT: u8 = 6;
pub const R_LSTAT: u8 = 7;
pub const T_LOPEN: u8 = 12;
pub const R_LOPEN: u8 = 13;
pub const T_LCREATE: u8 = 14;
pub const R_LCREATE: u8 = 15;
pub const T_SYMLINK: u8 = 16;
pub const R_SYMLINK: u8 = 17;
pub const T_RENAME: u8 = 20;
pub const R_RENAME: u8 = 21;
pub const T_READLINK: u8 = 22;
pub const R_READLINK: u8 = 23;
pub const T_SETATTR: u8 = 26;
pub const R_SETATTR: u8 = 27;

// ---- Tsetattr `valid` bits: which of the always-present fields the request changes ----
pub const ATTR_MODE: u32 = 1 << 0;
pub const ATTR_UID: u32 = 1 << 1;
pub const ATTR_GID: u32 = 1 << 2;
pub const ATTR_SIZE: u32 = 1 << 3;
pub const ATTR_ATIME: u32 = 1 << 4;
pub const ATTR_MTIME: u32 = 1 << 5;
/// With ATTR_ATIME/ATTR_MTIME: set the time to the server's current time, not the field.
pub const ATTR_ATIME_SET: u32 = 1 << 6;
pub const ATTR_MTIME_SET: u32 = 1 << 7;
pub const T_LINK: u8 = 70;
pub const R_LINK: u8 = 71;
pub const T_MKDIR: u8 = 72;
pub const R_MKDIR: u8 = 73;
pub const T_READDIR: u8 = 40;
pub const R_READDIR: u8 = 41;
pub const T_VERSION: u8 = 100;
pub const R_VERSION: u8 = 101;
pub const T_ATTACH: u8 = 104;
pub const R_ATTACH: u8 = 105;
pub const T_FLUSH: u8 = 108;
pub const R_FLUSH: u8 = 109;
pub const T_WALK: u8 = 110;
pub const R_WALK: u8 = 111;
pub const T_READ: u8 = 116;
pub const R_READ: u8 = 117;
pub const T_WRITE: u8 = 118;
pub const R_WRITE: u8 = 119;
pub const T_CLUNK: u8 = 120;
pub const R_CLUNK: u8 = 121;
pub const T_REMOVE: u8 = 122;
pub const R_REMOVE: u8 = 123;
// 9P2000.L replaced Twstat with Tsetattr (26/27); the classic numbers are kept so the name
// table covers them and a peer that still speaks them is recognisable (the server answers
// both, the client sends Tsetattr).
pub const T_WSTAT: u8 = 126;
pub const R_WSTAT: u8 = 127;

/// A protocol-level decode error. Deliberately free of errno values: `Rerror.ecode` mapping
/// is the caller's business, and a malformed frame is not an errno.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum P9Error {
    /// The buffer ends before the header or before the declared message size.
    Truncated,
    /// The size field is below [`HEADER_LEN`] or above [`MAX_MSG`].
    BadSize,
    /// The type byte is not in the 9P2000.L set this codec speaks.
    UnknownType(u8),
    /// A length-prefixed field runs past the end of the message.
    Overrun,
    /// Body bytes are left after the message's last field.
    Trailing,
    /// The stat's embedded size field disagrees with its contents.
    BadStat,
    /// A walk carries more names/qids than [`MAX_WELEM`].
    TooManyElems,
}

/// The size-field guard shared by [`Msg::decode`] and the transport framing in
/// `p9client.rs`/`p9server.rs`.
pub fn check_msg_size(size: u32) -> Result<(), P9Error> {
    if size < HEADER_LEN as u32 || size > MAX_MSG {
        Err(P9Error::BadSize)
    } else {
        Ok(())
    }
}

/// A qid: `{type:1, version:4, path:8}`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Qid {
    pub ty: u8,
    pub version: u32,
    pub path: u64,
}

/// The 9P2000 stat carried by `Rlstat`/`Twstat`. `mode` carries the unix `S_IFMT` bits
/// (S_IFDIR etc.), not Plan 9's DMDIR — that is the locked ninep.md decision.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Stat {
    pub ty: u8,
    pub qid: Qid,
    pub mode: u32,
    pub atime: u32,
    pub mtime: u32,
    pub length: u64,
    pub name: Vec<u8>,
    pub dev: Vec<u8>,
    pub uid: Vec<u8>,
    pub gid: Vec<u8>,
    pub muid: Vec<u8>,
}

/// The bytes of `s` after the size field, i.e. the value the size field carries.
fn stat_body_len(s: &Stat) -> usize {
    let strings = [&s.name, &s.dev, &s.uid, &s.gid, &s.muid]
        .iter()
        .map(|f| STR_LEN_LEN + f.len())
        .sum::<usize>();
    STAT_FIXED_LEN - STAT_SIZE_LEN + strings
}

/// One 9P2000.L message. `Rread`/`Twrite` store only the data: the wire count is
/// `data.len()`, so the two can never disagree after a decode.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Msg {
    Tversion {
        tag: u16,
        msize: u32,
        version: Vec<u8>,
    },
    Rversion {
        tag: u16,
        msize: u32,
        version: Vec<u8>,
    },
    Tattach {
        tag: u16,
        fid: u32,
        afid: u32,
        uname: Vec<u8>,
        aname: Vec<u8>,
    },
    Rattach {
        tag: u16,
        qid: Qid,
    },
    Twalk {
        tag: u16,
        fid: u32,
        newfid: u32,
        names: Vec<Vec<u8>>,
    },
    Rwalk {
        tag: u16,
        qids: Vec<Qid>,
    },
    Tlstat {
        tag: u16,
        fid: u32,
    },
    Rlstat {
        tag: u16,
        stat: Stat,
    },
    Tlopen {
        tag: u16,
        fid: u32,
        flags: u32,
    },
    Rlopen {
        tag: u16,
        qid: Qid,
        iounit: u32,
    },
    /// Create `name` in the directory `fid` and turn `fid` into the new file, opened with
    /// `flags`/`mode`. `flags` are the `Tlopen` flags; the `O_CREAT` bit itself is implicit.
    Tlcreate {
        tag: u16,
        fid: u32,
        name: Vec<u8>,
        flags: u32,
        mode: u32,
        gid: u32,
    },
    Rlcreate {
        tag: u16,
        qid: Qid,
        iounit: u32,
    },
    Tread {
        tag: u16,
        fid: u32,
        offset: u64,
        count: u32,
    },
    Rread {
        tag: u16,
        data: Vec<u8>,
    },
    Twrite {
        tag: u16,
        fid: u32,
        offset: u64,
        data: Vec<u8>,
    },
    Rwrite {
        tag: u16,
        count: u32,
    },
    Tclunk {
        tag: u16,
        fid: u32,
    },
    Rclunk {
        tag: u16,
    },
    Tflush {
        tag: u16,
        oldtag: u16,
    },
    Rflush {
        tag: u16,
    },
    Tremove {
        tag: u16,
        fid: u32,
    },
    Rremove {
        tag: u16,
    },
    Twstat {
        tag: u16,
        fid: u32,
        stat: Stat,
    },
    Rwstat {
        tag: u16,
    },
    /// 9P2000.L `Tsetattr`: change only the fields whose `valid` bit is set. All fields are
    /// on the wire regardless; `valid` says which are meaningful.
    Tsetattr {
        tag: u16,
        fid: u32,
        valid: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
        atime_sec: u64,
        atime_nsec: u64,
        mtime_sec: u64,
        mtime_nsec: u64,
    },
    Rsetattr {
        tag: u16,
    },
    Tmkdir {
        tag: u16,
        dfid: u32,
        name: Vec<u8>,
        mode: u32,
        gid: u32,
    },
    Rmkdir {
        tag: u16,
        qid: Qid,
    },
    Tsymlink {
        tag: u16,
        dfid: u32,
        name: Vec<u8>,
        symtgt: Vec<u8>,
        gid: u32,
    },
    Rsymlink {
        tag: u16,
        qid: Qid,
    },
    Tlink {
        tag: u16,
        dfid: u32,
        fid: u32,
        name: Vec<u8>,
    },
    Rlink {
        tag: u16,
    },
    Trename {
        tag: u16,
        fid: u32,
        dfid: u32,
        name: Vec<u8>,
    },
    Rrename {
        tag: u16,
    },
    Treadlink {
        tag: u16,
        fid: u32,
    },
    Rreadlink {
        tag: u16,
        target: Vec<u8>,
    },
    Treaddir {
        tag: u16,
        fid: u32,
        offset: u64,
        count: u32,
    },
    /// The data is a sequence of dirent records (`qid` `offset` `type` `name`); the codec
    /// stores them as raw bytes, exactly as on the wire.
    Rreaddir {
        tag: u16,
        data: Vec<u8>,
    },
    Rerror {
        tag: u16,
        ecode: u32,
    },
}

impl Msg {
    pub fn type_byte(&self) -> u8 {
        match self {
            Msg::Tversion { .. } => T_VERSION,
            Msg::Rversion { .. } => R_VERSION,
            Msg::Tattach { .. } => T_ATTACH,
            Msg::Rattach { .. } => R_ATTACH,
            Msg::Twalk { .. } => T_WALK,
            Msg::Rwalk { .. } => R_WALK,
            Msg::Tlstat { .. } => T_LSTAT,
            Msg::Rlstat { .. } => R_LSTAT,
            Msg::Tlopen { .. } => T_LOPEN,
            Msg::Rlopen { .. } => R_LOPEN,
            Msg::Tlcreate { .. } => T_LCREATE,
            Msg::Rlcreate { .. } => R_LCREATE,
            Msg::Tread { .. } => T_READ,
            Msg::Rread { .. } => R_READ,
            Msg::Twrite { .. } => T_WRITE,
            Msg::Rwrite { .. } => R_WRITE,
            Msg::Tclunk { .. } => T_CLUNK,
            Msg::Rclunk { .. } => R_CLUNK,
            Msg::Tflush { .. } => T_FLUSH,
            Msg::Rflush { .. } => R_FLUSH,
            Msg::Tremove { .. } => T_REMOVE,
            Msg::Rremove { .. } => R_REMOVE,
            Msg::Twstat { .. } => T_WSTAT,
            Msg::Rwstat { .. } => R_WSTAT,
            Msg::Tsetattr { .. } => T_SETATTR,
            Msg::Rsetattr { .. } => R_SETATTR,
            Msg::Tmkdir { .. } => T_MKDIR,
            Msg::Rmkdir { .. } => R_MKDIR,
            Msg::Tsymlink { .. } => T_SYMLINK,
            Msg::Rsymlink { .. } => R_SYMLINK,
            Msg::Tlink { .. } => T_LINK,
            Msg::Rlink { .. } => R_LINK,
            Msg::Trename { .. } => T_RENAME,
            Msg::Rrename { .. } => R_RENAME,
            Msg::Treadlink { .. } => T_READLINK,
            Msg::Rreadlink { .. } => R_READLINK,
            Msg::Treaddir { .. } => T_READDIR,
            Msg::Rreaddir { .. } => R_READDIR,
            Msg::Rerror { .. } => R_ERROR,
        }
    }

    pub fn tag(&self) -> u16 {
        match self {
            Msg::Tversion { tag, .. }
            | Msg::Rversion { tag, .. }
            | Msg::Tattach { tag, .. }
            | Msg::Rattach { tag, .. }
            | Msg::Twalk { tag, .. }
            | Msg::Rwalk { tag, .. }
            | Msg::Tlstat { tag, .. }
            | Msg::Rlstat { tag, .. }
            | Msg::Tlopen { tag, .. }
            | Msg::Rlopen { tag, .. }
            | Msg::Tlcreate { tag, .. }
            | Msg::Rlcreate { tag, .. }
            | Msg::Tread { tag, .. }
            | Msg::Rread { tag, .. }
            | Msg::Twrite { tag, .. }
            | Msg::Rwrite { tag, .. }
            | Msg::Tclunk { tag, .. }
            | Msg::Rclunk { tag }
            | Msg::Tflush { tag, .. }
            | Msg::Rflush { tag }
            | Msg::Tremove { tag, .. }
            | Msg::Rremove { tag }
            | Msg::Twstat { tag, .. }
            | Msg::Rwstat { tag }
            | Msg::Tsetattr { tag, .. }
            | Msg::Rsetattr { tag }
            | Msg::Tmkdir { tag, .. }
            | Msg::Rmkdir { tag, .. }
            | Msg::Tsymlink { tag, .. }
            | Msg::Rsymlink { tag, .. }
            | Msg::Tlink { tag, .. }
            | Msg::Rlink { tag }
            | Msg::Trename { tag, .. }
            | Msg::Rrename { tag }
            | Msg::Treadlink { tag, .. }
            | Msg::Rreadlink { tag, .. }
            | Msg::Treaddir { tag, .. }
            | Msg::Rreaddir { tag, .. }
            | Msg::Rerror { tag, .. } => *tag,
        }
    }

    fn body_len(&self) -> usize {
        match self {
            Msg::Tversion { version, .. } | Msg::Rversion { version, .. } => {
                4 + STR_LEN_LEN + version.len()
            }
            Msg::Tattach { uname, aname, .. } => {
                4 + 4 + STR_LEN_LEN + uname.len() + STR_LEN_LEN + aname.len()
            }
            Msg::Rattach { .. } | Msg::Rmkdir { .. } | Msg::Rsymlink { .. } => QID_LEN,
            Msg::Twalk { names, .. } => {
                4 + 4 + 2 + names.iter().map(|n| STR_LEN_LEN + n.len()).sum::<usize>()
            }
            Msg::Rwalk { qids, .. } => 2 + qids.len() * QID_LEN,
            Msg::Tlstat { .. } | Msg::Tclunk { .. } | Msg::Tremove { .. } => 4,
            Msg::Rlstat { stat, .. } => STAT_SIZE_LEN + stat_body_len(stat),
            Msg::Tlopen { .. } => 4 + 4,
            Msg::Rlopen { .. } => QID_LEN + 4,
            Msg::Tlcreate { name, .. } => 4 + STR_LEN_LEN + name.len() + 4 + 4 + 4,
            Msg::Rlcreate { .. } => QID_LEN + 4,
            Msg::Tread { .. } => 4 + 8 + 4,
            Msg::Rread { data, .. } => 4 + data.len(),
            Msg::Twrite { data, .. } => 4 + 8 + 4 + data.len(),
            Msg::Rwrite { .. } => 4,
            Msg::Rclunk { .. }
            | Msg::Rflush { .. }
            | Msg::Rremove { .. }
            | Msg::Rwstat { .. }
            | Msg::Rsetattr { .. }
            | Msg::Rlink { .. }
            | Msg::Rrename { .. } => 0,
            // fid + valid + mode/uid/gid + size + 2*(atime sec/nsec) + 2*(mtime sec/nsec).
            Msg::Tsetattr { .. } => 4 + 4 + 3 * 4 + 5 * 8,
            Msg::Tflush { .. } => 2,
            Msg::Twstat { stat, .. } => 4 + STAT_SIZE_LEN + stat_body_len(stat),
            Msg::Tmkdir { name, .. } => 4 + STR_LEN_LEN + name.len() + 4 + 4,
            Msg::Tsymlink { name, symtgt, .. } => {
                4 + STR_LEN_LEN + name.len() + STR_LEN_LEN + symtgt.len() + 4
            }
            Msg::Tlink { name, .. } => 4 + 4 + STR_LEN_LEN + name.len(),
            Msg::Trename { name, .. } => 4 + 4 + STR_LEN_LEN + name.len(),
            Msg::Treadlink { .. } => 4,
            Msg::Rreadlink { target, .. } => STR_LEN_LEN + target.len(),
            Msg::Treaddir { .. } => 4 + 8 + 4,
            Msg::Rreaddir { data, .. } => 4 + data.len(),
            Msg::Rerror { .. } => 4,
        }
    }

    /// Encode as one wire message, in a single allocation: the body length is computed
    /// first so the `Vec` never reallocates.
    pub fn encode(&self) -> Vec<u8> {
        let body = self.body_len();
        let mut w = Writer::with_capacity(HEADER_LEN + body);
        w.u32((HEADER_LEN + body) as u32);
        w.u8(self.type_byte());
        w.u16(self.tag());
        self.write_body(&mut w);
        w.into_vec()
    }

    fn write_body(&self, w: &mut Writer) {
        match self {
            Msg::Tversion { msize, version, .. } | Msg::Rversion { msize, version, .. } => {
                w.u32(*msize);
                w.string(version);
            }
            Msg::Tattach {
                fid,
                afid,
                uname,
                aname,
                ..
            } => {
                w.u32(*fid);
                w.u32(*afid);
                w.string(uname);
                w.string(aname);
            }
            Msg::Rattach { qid, .. } => w.qid(qid),
            Msg::Twalk {
                fid, newfid, names, ..
            } => {
                w.u32(*fid);
                w.u32(*newfid);
                w.u16(names.len() as u16);
                for n in names {
                    w.string(n);
                }
            }
            Msg::Rwalk { qids, .. } => {
                w.u16(qids.len() as u16);
                for q in qids {
                    w.qid(q);
                }
            }
            Msg::Tlstat { fid, .. } | Msg::Tclunk { fid, .. } | Msg::Tremove { fid, .. } => {
                w.u32(*fid)
            }
            Msg::Rlstat { stat, .. } => w.stat(stat),
            Msg::Tlopen { fid, flags, .. } => {
                w.u32(*fid);
                w.u32(*flags);
            }
            Msg::Rlopen { qid, iounit, .. } => {
                w.qid(qid);
                w.u32(*iounit);
            }
            Msg::Tlcreate {
                fid,
                name,
                flags,
                mode,
                gid,
                ..
            } => {
                w.u32(*fid);
                w.string(name);
                w.u32(*flags);
                w.u32(*mode);
                w.u32(*gid);
            }
            Msg::Rlcreate { qid, iounit, .. } => {
                w.qid(qid);
                w.u32(*iounit);
            }
            Msg::Tread {
                fid, offset, count, ..
            } => {
                w.u32(*fid);
                w.u64(*offset);
                w.u32(*count);
            }
            Msg::Rread { data, .. } => {
                w.u32(data.len() as u32);
                w.bytes(data);
            }
            Msg::Twrite {
                fid, offset, data, ..
            } => {
                w.u32(*fid);
                w.u64(*offset);
                w.u32(data.len() as u32);
                w.bytes(data);
            }
            Msg::Rwrite { count, .. } => w.u32(*count),
            Msg::Rclunk { .. }
            | Msg::Rflush { .. }
            | Msg::Rremove { .. }
            | Msg::Rwstat { .. }
            | Msg::Rsetattr { .. }
            | Msg::Rlink { .. }
            | Msg::Rrename { .. } => {}
            Msg::Tflush { oldtag, .. } => w.u16(*oldtag),
            Msg::Twstat { fid, stat, .. } => {
                w.u32(*fid);
                w.stat(stat);
            }
            Msg::Tsetattr {
                fid,
                valid,
                mode,
                uid,
                gid,
                size,
                atime_sec,
                atime_nsec,
                mtime_sec,
                mtime_nsec,
                ..
            } => {
                w.u32(*fid);
                w.u32(*valid);
                w.u32(*mode);
                w.u32(*uid);
                w.u32(*gid);
                w.u64(*size);
                w.u64(*atime_sec);
                w.u64(*atime_nsec);
                w.u64(*mtime_sec);
                w.u64(*mtime_nsec);
            }
            Msg::Tmkdir {
                dfid,
                name,
                mode,
                gid,
                ..
            } => {
                w.u32(*dfid);
                w.string(name);
                w.u32(*mode);
                w.u32(*gid);
            }
            Msg::Rmkdir { qid, .. } | Msg::Rsymlink { qid, .. } => w.qid(qid),
            Msg::Tsymlink {
                dfid,
                name,
                symtgt,
                gid,
                ..
            } => {
                w.u32(*dfid);
                w.string(name);
                w.string(symtgt);
                w.u32(*gid);
            }
            Msg::Tlink {
                dfid, fid, name, ..
            } => {
                w.u32(*dfid);
                w.u32(*fid);
                w.string(name);
            }
            Msg::Trename {
                fid, dfid, name, ..
            } => {
                w.u32(*fid);
                w.u32(*dfid);
                w.string(name);
            }
            Msg::Treadlink { fid, .. } => w.u32(*fid),
            Msg::Rreadlink { target, .. } => w.string(target),
            Msg::Treaddir {
                fid, offset, count, ..
            } => {
                w.u32(*fid);
                w.u64(*offset);
                w.u32(*count);
            }
            Msg::Rreaddir { data, .. } => {
                w.u32(data.len() as u32);
                w.bytes(data);
            }
            Msg::Rerror { ecode, .. } => w.u32(*ecode),
        }
    }

    /// Decode one message from the front of `buf`, returning it and the consumed length
    /// (the wire `size`), so a transport can frame a stream. Extra bytes after the message
    /// are left for the next call.
    pub fn decode(buf: &[u8]) -> Result<(Msg, usize), P9Error> {
        if buf.len() < HEADER_LEN {
            return Err(P9Error::Truncated);
        }
        let size = u32::from_le_bytes(buf[OFF_SIZE..OFF_SIZE + SIZE_LEN].try_into().unwrap());
        check_msg_size(size)?;
        let size = size as usize;
        if buf.len() < size {
            return Err(P9Error::Truncated);
        }
        let ty = buf[OFF_TYPE];
        let tag = u16::from_le_bytes(buf[OFF_TAG..OFF_TAG + TAG_LEN].try_into().unwrap());
        let mut r = Reader::at(&buf[..size], OFF_BODY);
        let msg = match ty {
            T_VERSION => Msg::Tversion {
                tag,
                msize: r.u32()?,
                version: r.string()?.to_vec(),
            },
            R_VERSION => Msg::Rversion {
                tag,
                msize: r.u32()?,
                version: r.string()?.to_vec(),
            },
            T_ATTACH => Msg::Tattach {
                tag,
                fid: r.u32()?,
                afid: r.u32()?,
                uname: r.string()?.to_vec(),
                aname: r.string()?.to_vec(),
            },
            R_ATTACH => Msg::Rattach { tag, qid: r.qid()? },
            T_WALK => {
                let fid = r.u32()?;
                let newfid = r.u32()?;
                let nwname = r.u16()? as usize;
                if nwname > MAX_WELEM {
                    return Err(P9Error::TooManyElems);
                }
                let mut names = Vec::with_capacity(nwname);
                for _ in 0..nwname {
                    names.push(r.string()?.to_vec());
                }
                Msg::Twalk {
                    tag,
                    fid,
                    newfid,
                    names,
                }
            }
            R_WALK => {
                let nwqid = r.u16()? as usize;
                if nwqid > MAX_WELEM {
                    return Err(P9Error::TooManyElems);
                }
                let mut qids = Vec::with_capacity(nwqid);
                for _ in 0..nwqid {
                    qids.push(r.qid()?);
                }
                Msg::Rwalk { tag, qids }
            }
            T_LSTAT => Msg::Tlstat { tag, fid: r.u32()? },
            R_LSTAT => Msg::Rlstat {
                tag,
                stat: r.stat()?,
            },
            T_LOPEN => Msg::Tlopen {
                tag,
                fid: r.u32()?,
                flags: r.u32()?,
            },
            R_LOPEN => Msg::Rlopen {
                tag,
                qid: r.qid()?,
                iounit: r.u32()?,
            },
            T_LCREATE => Msg::Tlcreate {
                tag,
                fid: r.u32()?,
                name: r.string()?.to_vec(),
                flags: r.u32()?,
                mode: r.u32()?,
                gid: r.u32()?,
            },
            R_LCREATE => Msg::Rlcreate {
                tag,
                qid: r.qid()?,
                iounit: r.u32()?,
            },
            T_READ => Msg::Tread {
                tag,
                fid: r.u32()?,
                offset: r.u64()?,
                count: r.u32()?,
            },
            R_READ => {
                let count = r.u32()? as usize;
                Msg::Rread {
                    tag,
                    data: r.bytes(count)?.to_vec(),
                }
            }
            T_WRITE => {
                let fid = r.u32()?;
                let offset = r.u64()?;
                let count = r.u32()? as usize;
                Msg::Twrite {
                    tag,
                    fid,
                    offset,
                    data: r.bytes(count)?.to_vec(),
                }
            }
            R_WRITE => Msg::Rwrite {
                tag,
                count: r.u32()?,
            },
            T_CLUNK => Msg::Tclunk { tag, fid: r.u32()? },
            R_CLUNK => Msg::Rclunk { tag },
            T_FLUSH => Msg::Tflush {
                tag,
                oldtag: r.u16()?,
            },
            R_FLUSH => Msg::Rflush { tag },
            T_REMOVE => Msg::Tremove { tag, fid: r.u32()? },
            R_REMOVE => Msg::Rremove { tag },
            T_WSTAT => Msg::Twstat {
                tag,
                fid: r.u32()?,
                stat: r.stat()?,
            },
            R_WSTAT => Msg::Rwstat { tag },
            T_SETATTR => Msg::Tsetattr {
                tag,
                fid: r.u32()?,
                valid: r.u32()?,
                mode: r.u32()?,
                uid: r.u32()?,
                gid: r.u32()?,
                size: r.u64()?,
                atime_sec: r.u64()?,
                atime_nsec: r.u64()?,
                mtime_sec: r.u64()?,
                mtime_nsec: r.u64()?,
            },
            R_SETATTR => Msg::Rsetattr { tag },
            T_MKDIR => Msg::Tmkdir {
                tag,
                dfid: r.u32()?,
                name: r.string()?.to_vec(),
                mode: r.u32()?,
                gid: r.u32()?,
            },
            R_MKDIR => Msg::Rmkdir { tag, qid: r.qid()? },
            T_SYMLINK => Msg::Tsymlink {
                tag,
                dfid: r.u32()?,
                name: r.string()?.to_vec(),
                symtgt: r.string()?.to_vec(),
                gid: r.u32()?,
            },
            R_SYMLINK => Msg::Rsymlink { tag, qid: r.qid()? },
            T_LINK => Msg::Tlink {
                tag,
                dfid: r.u32()?,
                fid: r.u32()?,
                name: r.string()?.to_vec(),
            },
            R_LINK => Msg::Rlink { tag },
            T_RENAME => Msg::Trename {
                tag,
                fid: r.u32()?,
                dfid: r.u32()?,
                name: r.string()?.to_vec(),
            },
            R_RENAME => Msg::Rrename { tag },
            T_READLINK => Msg::Treadlink { tag, fid: r.u32()? },
            R_READLINK => Msg::Rreadlink {
                tag,
                target: r.string()?.to_vec(),
            },
            T_READDIR => Msg::Treaddir {
                tag,
                fid: r.u32()?,
                offset: r.u64()?,
                count: r.u32()?,
            },
            R_READDIR => {
                let count = r.u32()? as usize;
                Msg::Rreaddir {
                    tag,
                    data: r.bytes(count)?.to_vec(),
                }
            }
            R_ERROR => Msg::Rerror {
                tag,
                ecode: r.u32()?,
            },
            other => return Err(P9Error::UnknownType(other)),
        };
        if r.pos() != size {
            return Err(P9Error::Trailing);
        }
        Ok((msg, size))
    }
}

/// The name of a type byte, for diagnostics; `None` for one outside the dialect.
pub fn type_name(ty: u8) -> Option<&'static str> {
    Some(match ty {
        R_ERROR => "Rerror",
        T_LSTAT => "Tlstat",
        R_LSTAT => "Rlstat",
        T_LOPEN => "Tlopen",
        R_LOPEN => "Rlopen",
        T_LCREATE => "Tlcreate",
        R_LCREATE => "Rlcreate",
        T_SYMLINK => "Tsymlink",
        R_SYMLINK => "Rsymlink",
        T_RENAME => "Trename",
        R_RENAME => "Rrename",
        T_READLINK => "Treadlink",
        R_READLINK => "Rreadlink",
        T_LINK => "Tlink",
        R_LINK => "Rlink",
        T_MKDIR => "Tmkdir",
        R_MKDIR => "Rmkdir",
        T_VERSION => "Tversion",
        R_VERSION => "Rversion",
        T_ATTACH => "Tattach",
        R_ATTACH => "Rattach",
        T_FLUSH => "Tflush",
        R_FLUSH => "Rflush",
        T_WALK => "Twalk",
        R_WALK => "Rwalk",
        T_READ => "Tread",
        R_READ => "Rread",
        T_WRITE => "Twrite",
        R_WRITE => "Rwrite",
        T_CLUNK => "Tclunk",
        R_CLUNK => "Rclunk",
        T_REMOVE => "Tremove",
        R_REMOVE => "Rremove",
        T_WSTAT => "Twstat",
        R_WSTAT => "Rwstat",
        T_SETATTR => "Tsetattr",
        R_SETATTR => "Rsetattr",
        T_READDIR => "Treaddir",
        R_READDIR => "Rreaddir",
        _ => return None,
    })
}

/// Append-only wire writer over a `Vec` (same shape as `elf.rs::Writer`). Every method is
/// infallible because the buffer grows.
pub struct Writer {
    buf: Vec<u8>,
}

impl Default for Writer {
    fn default() -> Self {
        Self::new()
    }
}

impl Writer {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }
    pub fn with_capacity(n: usize) -> Self {
        Self {
            buf: Vec::with_capacity(n),
        }
    }
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn bytes(&mut self, v: &[u8]) {
        self.buf.extend_from_slice(v);
    }
    /// A string: `[len:2][bytes]`. The 16-bit length caps a string at 64 KiB, which the
    /// message cap already implies; a longer one is a caller bug, not a wire case.
    pub fn string(&mut self, v: &[u8]) {
        debug_assert!(v.len() <= u16::MAX as usize, "string too long for len:2");
        self.u16(v.len() as u16);
        self.bytes(v);
    }
    pub fn qid(&mut self, q: &Qid) {
        self.u8(q.ty);
        self.u32(q.version);
        self.u64(q.path);
    }
    pub fn stat(&mut self, s: &Stat) {
        let body = stat_body_len(s);
        debug_assert!(body <= u16::MAX as usize, "stat too long for size:2");
        self.u16(body as u16);
        self.u8(s.ty);
        self.qid(&s.qid);
        self.u32(s.mode);
        self.u32(s.atime);
        self.u32(s.mtime);
        self.u64(s.length);
        for f in [&s.name, &s.dev, &s.uid, &s.gid, &s.muid] {
            self.string(f);
        }
    }
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

/// A cursor over a wire buffer (same shape as `elf.rs::Reader`), bounded by the caller to
/// one message so a frame can never read into the next one.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn at(buf: &'a [u8], pos: usize) -> Self {
        Self { buf, pos }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], P9Error> {
        if self.pos.checked_add(n).is_none_or(|e| e > self.buf.len()) {
            return Err(P9Error::Overrun);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8, P9Error> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, P9Error> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub fn u32(&mut self) -> Result<u32, P9Error> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Result<u64, P9Error> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], P9Error> {
        self.take(n)
    }
    /// A string: `[len:2][bytes]`.
    pub fn string(&mut self) -> Result<&'a [u8], P9Error> {
        let n = self.u16()? as usize;
        self.bytes(n)
    }
    pub fn qid(&mut self) -> Result<Qid, P9Error> {
        let raw = self.take(QID_LEN)?;
        Ok(Qid {
            ty: raw[QID_OFF_TYPE],
            version: u32::from_le_bytes(
                raw[QID_OFF_VERSION..QID_OFF_VERSION + QID_VERSION_LEN]
                    .try_into()
                    .unwrap(),
            ),
            path: u64::from_le_bytes(
                raw[QID_OFF_PATH..QID_OFF_PATH + QID_PATH_LEN]
                    .try_into()
                    .unwrap(),
            ),
        })
    }
    /// A stat: `size:2` then that many bytes, which must be consumed exactly.
    pub fn stat(&mut self) -> Result<Stat, P9Error> {
        let size = self.u16()? as usize;
        if size < STAT_FIXED_LEN - STAT_SIZE_LEN {
            return Err(P9Error::BadStat);
        }
        let body = self.bytes(size)?;
        let mut r = Reader::at(body, 0);
        let stat = Stat {
            ty: r.u8()?,
            qid: r.qid()?,
            mode: r.u32()?,
            atime: r.u32()?,
            mtime: r.u32()?,
            length: r.u64()?,
            name: r.string()?.to_vec(),
            dev: r.string()?.to_vec(),
            uid: r.string()?.to_vec(),
            gid: r.string()?.to_vec(),
            muid: r.string()?.to_vec(),
        };
        if r.pos() != body.len() {
            return Err(P9Error::BadStat);
        }
        Ok(stat)
    }
    pub fn pos(&self) -> usize {
        self.pos
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn qid() -> Qid {
        Qid {
            ty: QTDIR,
            version: 1,
            path: 0x1122_3344_5566_7788,
        }
    }

    fn stat() -> Stat {
        Stat {
            ty: 0,
            qid: qid(),
            mode: 0o40755,
            atime: 0x0102_0304,
            mtime: 0x0506_0708,
            length: 4096,
            name: b"etc".to_vec(),
            dev: b"sda".to_vec(),
            uid: b"root".to_vec(),
            gid: b"sys".to_vec(),
            muid: b"root".to_vec(),
        }
    }

    fn sample_messages() -> Vec<Msg> {
        let f = Qid {
            ty: QTFILE,
            version: 2,
            path: 42,
        };
        vec![
            Msg::Tversion {
                tag: NOTAG,
                msize: DEFAULT_MSIZE,
                version: VERSION_9P2000L.as_bytes().to_vec(),
            },
            Msg::Rversion {
                tag: NOTAG,
                msize: 4096,
                version: VERSION_9P2000L.as_bytes().to_vec(),
            },
            Msg::Tattach {
                tag: 1,
                fid: 0,
                afid: NOFID,
                uname: b"cold".to_vec(),
                aname: Vec::new(),
            },
            Msg::Rattach { tag: 1, qid: qid() },
            Msg::Twalk {
                tag: 2,
                fid: 0,
                newfid: 1,
                names: vec![b"etc".to_vec(), b"hosts".to_vec()],
            },
            Msg::Rwalk {
                tag: 2,
                qids: vec![qid(), f],
            },
            Msg::Tlstat { tag: 3, fid: 1 },
            Msg::Rlstat {
                tag: 3,
                stat: stat(),
            },
            Msg::Tlopen {
                tag: 4,
                fid: 1,
                flags: 0,
            },
            Msg::Rlopen {
                tag: 4,
                qid: f,
                iounit: 8192,
            },
            Msg::Tlcreate {
                tag: 17,
                fid: 0,
                name: b"new.txt".to_vec(),
                flags: 0o101, // O_WRONLY|O_CREAT
                mode: 0o644,
                gid: u32::MAX,
            },
            Msg::Rlcreate {
                tag: 17,
                qid: f,
                iounit: 8192,
            },
            Msg::Treadlink { tag: 18, fid: 1 },
            Msg::Rreadlink {
                tag: 18,
                target: b"etc/hosts".to_vec(),
            },
            Msg::Tread {
                tag: 5,
                fid: 1,
                offset: 16,
                count: 100,
            },
            Msg::Rread {
                tag: 5,
                data: b"hello".to_vec(),
            },
            Msg::Twrite {
                tag: 6,
                fid: 1,
                offset: 0,
                data: b"data".to_vec(),
            },
            Msg::Rwrite { tag: 6, count: 4 },
            Msg::Tclunk { tag: 7, fid: 1 },
            Msg::Rclunk { tag: 7 },
            Msg::Tflush { tag: 8, oldtag: 5 },
            Msg::Rflush { tag: 8 },
            Msg::Tremove { tag: 9, fid: 1 },
            Msg::Rremove { tag: 9 },
            Msg::Twstat {
                tag: 10,
                fid: 1,
                stat: stat(),
            },
            Msg::Rwstat { tag: 10 },
            Msg::Tsetattr {
                tag: 19,
                fid: 1,
                valid: ATTR_MODE | ATTR_SIZE | ATTR_MTIME,
                mode: 0o100600,
                uid: 1000,
                gid: 1001,
                size: 4096,
                atime_sec: 0,
                atime_nsec: 0,
                mtime_sec: 0x0102_0304,
                mtime_nsec: 0,
            },
            Msg::Rsetattr { tag: 19 },
            Msg::Tmkdir {
                tag: 11,
                dfid: 0,
                name: b"newdir".to_vec(),
                mode: 0o755,
                gid: 0,
            },
            Msg::Rmkdir {
                tag: 11,
                qid: qid(),
            },
            Msg::Tsymlink {
                tag: 12,
                dfid: 0,
                name: b"link".to_vec(),
                symtgt: b"etc/hosts".to_vec(),
                gid: 0,
            },
            Msg::Rsymlink {
                tag: 12,
                qid: Qid {
                    ty: QTSYMLINK,
                    ..qid()
                },
            },
            Msg::Tlink {
                tag: 13,
                dfid: 0,
                fid: 1,
                name: b"hard".to_vec(),
            },
            Msg::Rlink { tag: 13 },
            Msg::Trename {
                tag: 14,
                fid: 1,
                dfid: 0,
                name: b"renamed".to_vec(),
            },
            Msg::Rrename { tag: 14 },
            Msg::Treaddir {
                tag: 15,
                fid: 1,
                offset: 0,
                count: 8192,
            },
            Msg::Rreaddir {
                tag: 15,
                data: dirent_record(&qid(), 1, QTDIR, b"etc"),
            },
            Msg::Rerror { tag: 16, ecode: 2 },
        ]
    }

    /// One dirent record as it appears in `Rreaddir` data: qid, offset, type, name.
    fn dirent_record(q: &Qid, offset: u64, ty: u8, name: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.qid(q);
        w.u64(offset);
        w.u8(ty);
        w.string(name);
        w.into_vec()
    }

    /// Build a raw frame with a chosen size field, for malformed-input tests.
    fn frame_with_size(size: u32, ty: u8, tag: u16, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&size.to_le_bytes());
        v.push(ty);
        v.extend_from_slice(&tag.to_le_bytes());
        v.extend_from_slice(body);
        v
    }

    fn frame(ty: u8, tag: u16, body: &[u8]) -> Vec<u8> {
        frame_with_size((HEADER_LEN + body.len()) as u32, ty, tag, body)
    }

    #[test]
    fn type_bytes_match_the_9p2000l_spec() {
        assert_eq!(R_ERROR, 1);
        assert_eq!((T_LSTAT, R_LSTAT), (6, 7));
        assert_eq!((T_LOPEN, R_LOPEN), (12, 13));
        assert_eq!((T_LCREATE, R_LCREATE), (14, 15));
        assert_eq!((T_READLINK, R_READLINK), (22, 23));
        assert_eq!((T_SETATTR, R_SETATTR), (26, 27));
        assert_eq!((T_SYMLINK, R_SYMLINK), (16, 17));
        assert_eq!((T_RENAME, R_RENAME), (20, 21));
        assert_eq!((T_LINK, R_LINK), (70, 71));
        assert_eq!((T_MKDIR, R_MKDIR), (72, 73));
        assert_eq!((T_VERSION, R_VERSION), (100, 101));
        assert_eq!((T_ATTACH, R_ATTACH), (104, 105));
        assert_eq!((T_FLUSH, R_FLUSH), (108, 109));
        assert_eq!((T_WALK, R_WALK), (110, 111));
        assert_eq!((T_READ, R_READ), (116, 117));
        assert_eq!((T_WRITE, R_WRITE), (118, 119));
        assert_eq!((T_CLUNK, R_CLUNK), (120, 121));
        assert_eq!((T_REMOVE, R_REMOVE), (122, 123));
        assert_eq!((T_WSTAT, R_WSTAT), (126, 127));
        assert_eq!((T_READDIR, R_READDIR), (40, 41));
    }

    #[test]
    fn tversion_golden_vector() {
        let msg = Msg::Tversion {
            tag: NOTAG,
            msize: DEFAULT_MSIZE,
            version: VERSION_9P2000L.as_bytes().to_vec(),
        };
        let enc = msg.encode();
        // size = 21 = 4 size + 1 type + 2 tag + 4 msize + 2 strlen + 8 "9P2000.L"
        #[rustfmt::skip]
        let want: &[u8] = &[
            0x15, 0x00, 0x00, 0x00,                         // size = 21
            0x64,                                           // type = T_VERSION = 100
            0xFF, 0xFF,                                     // tag = NOTAG
            0x00, 0x20, 0x00, 0x00,                         // msize = 8192
            0x08, 0x00,                                     // strlen = 8
            b'9', b'P', b'2', b'0', b'0', b'0', b'.', b'L', // "9P2000.L"
        ];
        assert_eq!(enc, want);
        let (dec, used) = Msg::decode(&enc).unwrap();
        assert_eq!(used, enc.len());
        assert_eq!(dec, msg);
    }

    #[test]
    fn rlstat_golden_vector() {
        let msg = Msg::Rlstat {
            tag: 1,
            stat: stat(),
        };
        let enc = msg.encode();
        // stat: size = 61 = 34 fixed-after-size + 5 strings (3+3+4+3+4 + 5*2);
        // msg size = 70 = 7 header + 63 stat (61 + the size field itself).
        #[rustfmt::skip]
        let want: &[u8] = &[
            0x46, 0x00, 0x00, 0x00,                                     // size = 70
            0x07,                                                       // type = R_LSTAT = 7
            0x01, 0x00,                                                 // tag = 1
            0x3D, 0x00,                                                 // stat size = 61
            0x00,                                                       // stat type
            0x80,                                                       // qid.type = QTDIR
            0x01, 0x00, 0x00, 0x00,                                     // qid.version = 1
            0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,             // qid.path
            0xED, 0x41, 0x00, 0x00,                                     // mode = 0o40755
            0x04, 0x03, 0x02, 0x01,                                     // atime
            0x08, 0x07, 0x06, 0x05,                                     // mtime
            0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,             // length = 4096
            0x03, 0x00, b'e', b't', b'c',                                // name
            0x03, 0x00, b's', b'd', b'a',                                // dev
            0x04, 0x00, b'r', b'o', b'o', b't',                          // uid
            0x03, 0x00, b's', b'y', b's',                                // gid
            0x04, 0x00, b'r', b'o', b'o', b't',                          // muid
        ];
        assert_eq!(enc, want);
        let (dec, used) = Msg::decode(&enc).unwrap();
        assert_eq!(used, enc.len());
        assert_eq!(dec, msg);
    }

    #[test]
    fn tlcreate_golden_vector() {
        let msg = Msg::Tlcreate {
            tag: 7,
            fid: 3,
            name: b"new.txt".to_vec(),
            flags: 0o101, // O_WRONLY|O_CREAT
            mode: 0o644,
            gid: u32::MAX,
        };
        let enc = msg.encode();
        // size = 7 header + 4 fid + 2+7 name + 4 flags + 4 mode + 4 gid = 32
        #[rustfmt::skip]
        let want: &[u8] = &[
            0x20, 0x00, 0x00, 0x00,                                     // size = 32
            0x0E,                                                       // type = T_LCREATE = 14
            0x07, 0x00,                                                 // tag = 7
            0x03, 0x00, 0x00, 0x00,                                     // fid = 3
            0x07, 0x00, b'n', b'e', b'w', b'.', b't', b'x', b't',       // name
            0x41, 0x00, 0x00, 0x00,                                     // flags = 0o101
            0xA4, 0x01, 0x00, 0x00,                                     // mode = 0o644
            0xFF, 0xFF, 0xFF, 0xFF,                                     // gid = -1
        ];
        assert_eq!(enc, want);
        let (dec, used) = Msg::decode(&enc).unwrap();
        assert_eq!(used, enc.len());
        assert_eq!(dec, msg);
    }

    #[test]
    fn tsetattr_golden_vector() {
        let msg = Msg::Tsetattr {
            tag: 5,
            fid: 1,
            valid: ATTR_MODE | ATTR_SIZE | ATTR_MTIME, // 0x29
            mode: 0o100600,
            uid: 1000,
            gid: 1001,
            size: 4096,
            atime_sec: 0,
            atime_nsec: 0,
            mtime_sec: 0x0102_0304,
            mtime_nsec: 0,
        };
        let enc = msg.encode();
        // size = 7 header + 60 body (fid+valid+mode+uid+gid = 20, size+4 times = 40)
        #[rustfmt::skip]
        let want: &[u8] = &[
            0x43, 0x00, 0x00, 0x00,                                     // size = 67
            0x1A,                                                       // type = T_SETATTR = 26
            0x05, 0x00,                                                 // tag = 5
            0x01, 0x00, 0x00, 0x00,                                     // fid = 1
            0x29, 0x00, 0x00, 0x00,                                     // valid = 0x29
            0x80, 0x81, 0x00, 0x00,                                     // mode = 0o100600
            0xE8, 0x03, 0x00, 0x00,                                     // uid = 1000
            0xE9, 0x03, 0x00, 0x00,                                     // gid = 1001
            0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,             // size = 4096
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,             // atime_sec = 0
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,             // atime_nsec = 0
            0x04, 0x03, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00,             // mtime_sec
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,             // mtime_nsec = 0
        ];
        assert_eq!(enc, want);
        let (dec, used) = Msg::decode(&enc).unwrap();
        assert_eq!(used, enc.len());
        assert_eq!(dec, msg);
    }

    #[test]
    fn rreadlink_golden_vector() {
        let msg = Msg::Rreadlink {
            tag: 9,
            target: b"a/b".to_vec(),
        };
        let enc = msg.encode();
        #[rustfmt::skip]
        let want: &[u8] = &[
            0x0C, 0x00, 0x00, 0x00,                         // size = 12
            0x17,                                           // type = R_READLINK = 23
            0x09, 0x00,                                     // tag = 9
            0x03, 0x00, b'a', b'/', b'b',                   // target string
        ];
        assert_eq!(enc, want);
        let (dec, used) = Msg::decode(&enc).unwrap();
        assert_eq!(used, enc.len());
        assert_eq!(dec, msg);
    }

    #[test]
    fn every_variant_round_trips() {
        for msg in sample_messages() {
            let enc = msg.encode();
            assert_eq!(
                u32::from_le_bytes(enc[OFF_SIZE..OFF_SIZE + SIZE_LEN].try_into().unwrap()) as usize,
                enc.len(),
                "size field must equal the whole message: {msg:?}"
            );
            assert_eq!(enc[OFF_TYPE], msg.type_byte());
            assert_eq!(
                u16::from_le_bytes(enc[OFF_TAG..OFF_TAG + TAG_LEN].try_into().unwrap()),
                msg.tag()
            );
            let (dec, used) = Msg::decode(&enc).unwrap();
            assert_eq!(
                used,
                enc.len(),
                "consumed must be the whole message: {msg:?}"
            );
            assert_eq!(dec, msg, "round trip: {msg:?}");
        }
    }

    #[test]
    fn decode_frames_a_stream_by_consumed_length() {
        let a_msg = Msg::Tversion {
            tag: NOTAG,
            msize: DEFAULT_MSIZE,
            version: VERSION_9P2000L.as_bytes().to_vec(),
        };
        let b_msg = Msg::Rerror { tag: 3, ecode: 2 };
        let a = a_msg.encode();
        let b = b_msg.encode();
        let mut stream = a.clone();
        stream.extend_from_slice(&b);
        stream.push(0xAA); // one byte of the next, unfinished message
        let (m1, used1) = Msg::decode(&stream).unwrap();
        assert_eq!((m1, used1), (a_msg, a.len()));
        let (m2, used2) = Msg::decode(&stream[used1..]).unwrap();
        assert_eq!((m2, used2), (b_msg, b.len()));
        assert_eq!(
            Msg::decode(&stream[used1 + used2..]),
            Err(P9Error::Truncated)
        );
    }

    #[test]
    fn malformed_inputs_error_not_panic() {
        // Empty and short-of-header buffers.
        assert_eq!(Msg::decode(&[]), Err(P9Error::Truncated));
        assert_eq!(Msg::decode(&[0; HEADER_LEN - 1]), Err(P9Error::Truncated));
        // Size below the header, and above the cap.
        assert_eq!(
            Msg::decode(&frame_with_size(HEADER_LEN as u32 - 1, R_CLUNK, 0, &[])),
            Err(P9Error::BadSize)
        );
        assert_eq!(
            Msg::decode(&frame_with_size(MAX_MSG + 1, R_CLUNK, 0, &[])),
            Err(P9Error::BadSize)
        );
        // Declares more than the buffer holds.
        assert_eq!(
            Msg::decode(&frame_with_size(HEADER_LEN as u32 + 1, R_CLUNK, 0, &[])),
            Err(P9Error::Truncated)
        );
        // Unknown type byte.
        assert_eq!(
            Msg::decode(&frame(200, 0, &[])),
            Err(P9Error::UnknownType(200))
        );
        // Body longer than the fields (Rclunk takes none).
        assert_eq!(
            Msg::decode(&frame(R_CLUNK, 0, &[0xAA])),
            Err(P9Error::Trailing)
        );
        // A string whose length overruns the message.
        let mut body = Vec::new();
        body.extend_from_slice(&8192u32.to_le_bytes());
        body.extend_from_slice(&10u16.to_le_bytes());
        body.extend_from_slice(b"ab");
        assert_eq!(
            Msg::decode(&frame(T_VERSION, NOTAG, &body)),
            Err(P9Error::Overrun)
        );
        // A walk with more names than MAX_WELEM.
        let mut body = Vec::new();
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&((MAX_WELEM + 1) as u16).to_le_bytes());
        assert_eq!(
            Msg::decode(&frame(T_WALK, 0, &body)),
            Err(P9Error::TooManyElems)
        );
        // Rread whose count overruns the body.
        let mut body = Vec::new();
        body.extend_from_slice(&100u32.to_le_bytes());
        assert_eq!(Msg::decode(&frame(R_READ, 0, &body)), Err(P9Error::Overrun));
        // Rreadlink whose target string overruns the body.
        let mut body = Vec::new();
        body.extend_from_slice(&10u16.to_le_bytes());
        body.extend_from_slice(b"ab");
        assert_eq!(
            Msg::decode(&frame(R_READLINK, 0, &body)),
            Err(P9Error::Overrun)
        );
        // Tsetattr truncated inside its fixed fields.
        assert_eq!(
            Msg::decode(&frame(T_SETATTR, 0, &[0xAA; 10])),
            Err(P9Error::Overrun)
        );
        // A stat whose embedded size is smaller than its fixed part.
        let mut body = Vec::new();
        body.extend_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            Msg::decode(&frame(R_LSTAT, 0, &body)),
            Err(P9Error::BadStat)
        );
        // A stat whose embedded size leaves a byte unconsumed after its five strings.
        let mut body = Vec::new();
        let fixed = STAT_FIXED_LEN - STAT_SIZE_LEN;
        let claimed = (fixed + 5 * STR_LEN_LEN + 1) as u16;
        body.extend_from_slice(&claimed.to_le_bytes());
        let mut w = Writer::new();
        w.u8(0); // type
        w.qid(&qid());
        w.u32(0); // mode
        w.u32(0); // atime
        w.u32(0); // mtime
        w.u64(0); // length
        for _ in 0..5 {
            w.string(b"");
        }
        body.extend_from_slice(&w.into_vec());
        body.push(0xAA); // one byte past what the strings consume
        assert_eq!(
            Msg::decode(&frame(R_LSTAT, 0, &body)),
            Err(P9Error::BadStat)
        );
    }

    #[test]
    fn check_msg_size_bounds() {
        assert_eq!(check_msg_size(HEADER_LEN as u32 - 1), Err(P9Error::BadSize));
        assert_eq!(check_msg_size(HEADER_LEN as u32), Ok(()));
        assert_eq!(check_msg_size(MAX_MSG), Ok(()));
        assert_eq!(check_msg_size(MAX_MSG + 1), Err(P9Error::BadSize));
    }

    #[test]
    fn qid_golden_and_round_trip() {
        let mut w = Writer::new();
        w.qid(&qid());
        #[rustfmt::skip]
        let want: &[u8] = &[
            0x80,                                           // type = QTDIR
            0x01, 0x00, 0x00, 0x00,                         // version = 1
            0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // path
        ];
        assert_eq!(w.into_vec(), want);
        assert_eq!(want.len(), QID_LEN);
        let mut r = Reader::at(want, 0);
        assert_eq!(r.qid().unwrap(), qid());
        assert_eq!(r.pos(), QID_LEN);
    }

    #[test]
    fn primitives_round_trip() {
        let mut w = Writer::new();
        w.u8(0xAB);
        w.u16(0xBEEF);
        w.u32(0xDEAD_BEEF);
        w.u64(0x0102_0304_0506_0708);
        w.string(b"hello");
        w.bytes(&[1, 2, 3]);
        let buf = w.into_vec();
        let mut r = Reader::at(&buf, 0);
        assert_eq!(r.u8().unwrap(), 0xAB);
        assert_eq!(r.u16().unwrap(), 0xBEEF);
        assert_eq!(r.u32().unwrap(), 0xDEAD_BEEF);
        assert_eq!(r.u64().unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(r.string().unwrap(), b"hello");
        assert_eq!(r.bytes(3).unwrap(), &[1, 2, 3]);
        assert_eq!(r.pos(), buf.len());
        // Reading past the end is Overrun, not a panic.
        assert_eq!(r.u8(), Err(P9Error::Overrun));
        let short = [0x05, 0x00, b'a']; // declares 5 bytes, holds 1
        assert_eq!(Reader::at(&short, 0).string(), Err(P9Error::Overrun));
    }

    #[test]
    fn stat_round_trips_through_the_writer() {
        let mut w = Writer::new();
        w.stat(&stat());
        let buf = w.into_vec();
        assert_eq!(buf.len(), STAT_SIZE_LEN + stat_body_len(&stat()));
        // The embedded size field counts the bytes after it.
        assert_eq!(
            u16::from_le_bytes(buf[..STAT_SIZE_LEN].try_into().unwrap()) as usize,
            stat_body_len(&stat())
        );
        let mut r = Reader::at(&buf, 0);
        assert_eq!(r.stat().unwrap(), stat());
        assert_eq!(r.pos(), buf.len());
    }

    #[test]
    fn rreaddir_dirent_records_round_trip_through_the_reader() {
        // Two records concatenated, as one Rreaddir data blob.
        let mut data = dirent_record(&qid(), 1, QTDIR, b"etc");
        data.extend_from_slice(&dirent_record(
            &Qid {
                ty: QTFILE,
                ..qid()
            },
            2,
            QTFILE,
            b"hosts",
        ));
        let enc = Msg::Rreaddir {
            tag: 7,
            data: data.clone(),
        }
        .encode();
        let (dec, used) = Msg::decode(&enc).unwrap();
        assert_eq!(used, enc.len());
        let Msg::Rreaddir { data: back, .. } = dec else {
            panic!("want Rreaddir")
        };
        assert_eq!(back, data);
        // Unpack the records the way a consumer does.
        let mut r = Reader::at(&back, 0);
        let mut names = Vec::new();
        while r.pos() < back.len() {
            let q = r.qid().unwrap();
            let off = r.u64().unwrap();
            let ty = r.u8().unwrap();
            let name = r.string().unwrap();
            assert_eq!(off as usize, names.len() + 1);
            assert_eq!(q.ty, ty);
            names.push(name.to_vec());
        }
        assert_eq!(names, vec![b"etc".to_vec(), b"hosts".to_vec()]);
        assert_eq!(r.pos(), back.len());
        // A record truncated mid-qid is Overrun, not a panic.
        assert_eq!(
            Reader::at(&back[..QID_LEN - 1], 0).qid(),
            Err(P9Error::Overrun)
        );
    }

    #[test]
    fn type_name_covers_the_dialect() {
        for msg in sample_messages() {
            let name = type_name(msg.type_byte()).expect("every Msg variant has a name");
            assert!(!name.is_empty());
        }
        assert_eq!(type_name(R_ERROR), Some("Rerror"));
        assert_eq!(type_name(200), None);
    }
}

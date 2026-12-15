//! cold — educational multi-arch (aarch64/rv64) ELF linker + loader.
//!
//! Usage:
//!   cold link    --arch ARCH -o OUT.elf [--entry SYM] OBJ...
//!   cold load    [--arch ARCH] [--run] [--sysroot DIR] [-L DIR]... [--clear-env] [--env K=V]... FILE.elf [ARGS...]
//!   cold run     [--sysroot DIR] [-L DIR]... [--clear-env] [--env K=V]... FILE.elf [ARGS...]
//!   cold inspect FILE.elf

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use cold::arch::ArchKind;
use cold::elf::*;
use cold::link::Input;
use cold::load::{Backend, EnvSpec, ExecSpec, FsSpec, LoadConfig, SearchPath};
use cold::runtime::FsMode;

/// `--fs-mode`, as clap sees it.
#[derive(Clone, Copy, Debug, Default, clap::ValueEnum)]
enum FsModeArg {
    /// the guest sees the host's filesystem as it is
    #[default]
    Passthrough,
    /// every path is resolved inside --fs-root, as chroot would
    Chroot,
    /// paths that resolve outside --fs-root are refused
    Deny,
}

impl From<FsModeArg> for FsMode {
    fn from(m: FsModeArg) -> FsMode {
        match m {
            FsModeArg::Passthrough => FsMode::Passthrough,
            FsModeArg::Chroot => FsMode::Chroot,
            FsModeArg::Deny => FsMode::Deny,
        }
    }
}

impl FsModeArg {
    /// The `--fs-mode` spelling, for re-execing cold.
    fn name(self) -> &'static str {
        match self {
            Self::Passthrough => "passthrough",
            Self::Chroot => "chroot",
            Self::Deny => "deny",
        }
    }
}

/// Educational multi-arch (aarch64/rv64) ELF linker and loader
#[derive(Parser)]
#[command(name = "cold", version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

/// `--backend`, as clap sees it.
#[derive(Clone, Copy, Debug, Default, clap::ValueEnum)]
enum BackendArg {
    /// run the guest in this process, trapping `svc` with SIGTRAP
    #[default]
    Native,
    /// run the guest at EL0 inside a cold-managed VM (macOS aarch64 only)
    Hvf,
}

impl From<BackendArg> for Backend {
    fn from(b: BackendArg) -> Backend {
        match b {
            BackendArg::Native => Backend::Native,
            BackendArg::Hvf => Backend::Hvf,
        }
    }
}

impl BackendArg {
    /// The `--backend` spelling, for re-execing cold.
    fn name(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Hvf => "hvf",
        }
    }
}

/// Everything about a guest except its ISA: the flags `load` and `run` share.
#[derive(clap::Args)]
struct GuestArgs {
    /// where to look for DT_NEEDED libraries; default: the sysroot under examples/
    #[arg(long)]
    sysroot: Option<PathBuf>,
    /// extra directory to search for libraries, before the sysroot (repeatable)
    #[arg(short = 'L', long = "library-path", value_name = "DIR")]
    library_path: Vec<PathBuf>,
    /// how the guest's paths map onto the host's (default: passthrough); cannot be combined
    /// with --layer — the layer stack replaces the legacy view
    #[arg(long, value_enum, conflicts_with = "layer")]
    fs_mode: Option<FsModeArg>,
    /// the directory the guest is confined to; default: the sysroot; cannot be combined
    /// with --layer
    #[arg(long, value_name = "DIR", conflicts_with = "layer")]
    fs_root: Option<PathBuf>,
    /// a filesystem layer, repeatable, in stack order (first = topmost): `dir:PATH[:ro|:rw]`,
    /// `overlay:BASE:RW`, `proc`, `9p:unix:SOCK[:ro|:rw]`, `9p:tcp:HOST:PORT[:ro|:rw]`; when
    /// no dir:/overlay: base is given, the sysroot is appended at the bottom as dir:SYSROOT:ro
    #[arg(long = "layer", value_name = "SPEC")]
    layer: Vec<String>,
    /// drop all host environment variables before applying --env
    #[arg(long)]
    clear_env: bool,
    /// set/override one guest env var (KEY=VAL, repeatable)
    #[arg(long = "env", value_name = "KEY=VAL")]
    env: Vec<String>,
    /// the guest's argv[0]; default: the ELF path
    #[arg(long, value_name = "ARG")]
    argv0: Option<String>,
    /// seed the guest's descriptor table from these host descriptors (GUEST=HOST)
    #[arg(long = "inherit-fd", value_name = "GUEST=HOST")]
    inherit_fd: Vec<String>,
    /// the guest's working directory; only meaningful with a confined view
    /// (--fs-mode chroot or --layer)
    #[arg(long, value_name = "DIR")]
    guest_cwd: Option<PathBuf>,
    /// how much to say: 0 nothing, 1 the load report, 2 a line per syscall
    #[arg(long, value_name = "N")]
    verbose: Option<u8>,
    /// which engine runs the guest
    #[arg(long, value_enum, default_value = "native")]
    backend: BackendArg,
    /// ELF file (also becomes the guest's argv[0])
    file: PathBuf,
    /// extra guest command-line arguments
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    args: Vec<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Link relocatable objects into one static-PIE ELF
    Link {
        /// ISA of the input objects; every object must match it
        #[arg(long, value_enum)]
        arch: ArchKind,
        /// output file
        #[arg(short, long)]
        output: PathBuf,
        /// entry symbol; the image's e_entry is its address
        #[arg(long, default_value = cold::link::ENTRY_DEFAULT)]
        entry: String,
        /// input object files
        objects: Vec<PathBuf>,
    },
    /// Load an ELF image; with --run, execute it (Linux-ABI syscalls intercepted)
    Load {
        /// ISA of the guest; default: read it from the ELF header
        #[arg(long, value_enum)]
        arch: Option<ArchKind>,
        /// run the guest and exit with its status
        #[arg(long)]
        run: bool,
        #[command(flatten)]
        guest: GuestArgs,
    },
    /// Load and run an ELF image, taking its ISA from the header
    Run {
        #[command(flatten)]
        guest: GuestArgs,
    },
    /// Dump headers, program headers, sections, dynamic tags, symbols, relocations
    Inspect {
        /// ELF file
        file: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The process's exit status: the guest's, when one ran.
fn run(cli: &Cli) -> Result<u8, String> {
    match &cli.cmd {
        Cmd::Link {
            arch,
            output,
            entry,
            objects,
        } => cmd_link(*arch, output, entry, objects),
        Cmd::Load { arch, run, guest } => cmd_load(&LoadOpts::new(*arch, *run, guest)),
        Cmd::Run { guest } => cmd_load(&LoadOpts::new(None, true, guest)),
        Cmd::Inspect { file } => cmd_inspect(file),
    }
}

fn cmd_link(arch: ArchKind, output: &Path, entry: &str, objects: &[PathBuf]) -> Result<u8, String> {
    // Read every object up front: the linker borrows from these buffers.
    let files: Vec<(String, Vec<u8>)> = objects
        .iter()
        .map(|p| {
            let data = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
            Ok((p.display().to_string(), data))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let inputs: Vec<Input<'_>> = files
        .iter()
        .map(|(name, data)| Input { name, data })
        .collect();
    let linked = cold::link::link(arch, &inputs, entry)?;
    std::fs::write(output, &linked.image).map_err(|e| format!("{}: {e}", output.display()))?;
    println!(
        "linked {} object(s) -> {} ({} bytes, {} entry {:#x})",
        inputs.len(),
        output.display(),
        linked.image.len(),
        entry,
        linked.entry
    );
    Ok(0)
}

/// Everything `load` needs that is not the guest's own command line.
struct LoadOpts<'a> {
    arch: Option<ArchKind>,
    run: bool,
    guest: &'a GuestArgs,
    search: SearchPath,
    fs: FsSpec,
    backend: Backend,
}

impl<'a> LoadOpts<'a> {
    fn new(arch: Option<ArchKind>, run: bool, guest: &'a GuestArgs) -> Self {
        let search = SearchPath::new(guest.sysroot.clone(), guest.library_path.clone());
        let fs = FsSpec {
            mode: guest.fs_mode.map(FsMode::from).unwrap_or_default(),
            root: guest.fs_root.clone(),
            guest_cwd: guest.guest_cwd.clone(),
            layers: guest.layer.clone(),
        };
        Self {
            arch,
            run,
            guest,
            search,
            fs,
            backend: guest.backend.into(),
        }
    }
}

fn cmd_load(opts: &LoadOpts<'_>) -> Result<u8, String> {
    let g = opts.guest;
    let mut vars = Vec::with_capacity(g.env.len());
    for kv in &g.env {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| format!("--env {kv}: want KEY=VAL"))?;
        vars.push((k.to_string(), v.to_string()));
    }
    // The ELF path is the guest's argv[0] unless `--argv0` says otherwise.
    let mut guest_args = Vec::with_capacity(1 + g.args.len());
    guest_args.push(
        g.argv0
            .clone()
            .unwrap_or_else(|| g.file.to_string_lossy().into_owned()),
    );
    guest_args.extend(g.args.iter().cloned());
    // The report is the whole output of a load that does not run, so it is on by default.
    let verbose = g.verbose.unwrap_or(if opts.run { 0 } else { 1 });
    let env_spec = EnvSpec {
        clear: g.clear_env,
        vars,
    };
    let inherit = parse_inherit_fds(&g.inherit_fd)?;
    let exec = exec_spec(opts);
    let cfg = LoadConfig {
        arch: opts.arch,
        run: opts.run,
        search: &opts.search,
        env: &env_spec,
        fs: &opts.fs,
        exec: exec.as_ref(),
        inherit_fds: &inherit,
        verbose,
        backend: opts.backend,
    };
    let report = cold::load::load(&g.file, &guest_args, &cfg)?;
    if verbose >= 1 {
        print!("{report}");
    }
    // The guest's status is cold's: a guest that exits 42 is not a loader failure.
    Ok(report.guest_exit.unwrap_or(0) as u8)
}

/// `--inherit-fd GUEST=HOST`, parsed.
fn parse_inherit_fds(specs: &[String]) -> Result<Vec<(u64, i32)>, String> {
    specs
        .iter()
        .map(|s| {
            let (guest, host) = s
                .split_once('=')
                .ok_or_else(|| format!("--inherit-fd {s}: want GUEST=HOST"))?;
            let guest: u64 = guest
                .parse()
                .map_err(|_| format!("--inherit-fd {s}: guest fd is not a number"))?;
            let host: i32 = host
                .parse()
                .map_err(|_| format!("--inherit-fd {s}: host fd is not a number"))?;
            Ok((guest, host))
        })
        .collect()
}

/// How to re-exec cold, for a guest `execve`; the flags are rebuilt from this invocation.
fn exec_spec(opts: &LoadOpts<'_>) -> Option<ExecSpec> {
    let g = opts.guest;
    let exe = std::env::current_exe().ok()?;
    let mut flags = Vec::new();
    if let Some(arch) = opts.arch {
        flags.push("--arch".to_string());
        flags.push(arch.name().to_string());
    }
    if let Some(root) = &opts.search.root {
        flags.push("--sysroot".to_string());
        flags.push(root.display().to_string());
    }
    for dir in &opts.search.dirs {
        flags.push("-L".to_string());
        flags.push(dir.display().to_string());
    }
    flags.push("--backend".to_string());
    flags.push(g.backend.name().to_string());
    if g.layer.is_empty() {
        // The legacy view's flags; with --layer they conflict, so the stack travels instead.
        flags.push("--fs-mode".to_string());
        flags.push(g.fs_mode.unwrap_or_default().name().to_string());
        if let Some(root) = &opts.fs.root {
            flags.push("--fs-root".to_string());
            flags.push(root.display().to_string());
        }
    } else {
        // A guest execve re-execs cold with the same layer stack.
        for spec in &g.layer {
            flags.push("--layer".to_string());
            flags.push(spec.clone());
        }
    }
    if let Some(cwd) = &g.guest_cwd {
        flags.push("--guest-cwd".to_string());
        flags.push(cwd.display().to_string());
    }
    if let Some(verbose) = g.verbose {
        flags.push("--verbose".to_string());
        flags.push(verbose.to_string());
    }
    Some(ExecSpec { exe, flags })
}

fn phdr_name(t: u32) -> &'static str {
    match t {
        PT_LOAD => "LOAD",
        PT_DYNAMIC => "DYNAMIC",
        PT_INTERP => "INTERP",
        PT_NOTE => "NOTE",
        PT_PHDR => "PHDR",
        PT_TLS => "TLS",
        PT_GNU_EH_FRAME => "GNU_EH_FRAME",
        PT_GNU_STACK => "GNU_STACK",
        PT_GNU_RELRO => "GNU_RELRO",
        _ => "?",
    }
}

fn sh_type_name(t: u32) -> &'static str {
    match t {
        SHT_NULL => "NULL",
        SHT_PROGBITS => "PROGBITS",
        SHT_SYMTAB => "SYMTAB",
        SHT_STRTAB => "STRTAB",
        SHT_RELA => "RELA",
        SHT_DYNAMIC => "DYNAMIC",
        SHT_NOBITS => "NOBITS",
        SHT_NOTE => "NOTE",
        SHT_DYNSYM => "DYNSYM",
        SHT_INIT_ARRAY => "INIT_ARRAY",
        SHT_FINI_ARRAY => "FINI_ARRAY",
        SHT_RELR => "RELR",
        SHT_GNU_HASH => "GNU_HASH",
        _ => "?",
    }
}

fn dyn_tag_name(t: i64) -> Cow<'static, str> {
    match t {
        DT_NEEDED => Cow::Borrowed("DT_NEEDED"),
        DT_PLTRELSZ => Cow::Borrowed("DT_PLTRELSZ"),
        DT_PLTGOT => Cow::Borrowed("DT_PLTGOT"),
        DT_HASH => Cow::Borrowed("DT_HASH"),
        DT_STRTAB => Cow::Borrowed("DT_STRTAB"),
        DT_SYMTAB => Cow::Borrowed("DT_SYMTAB"),
        DT_RELA => Cow::Borrowed("DT_RELA"),
        DT_RELASZ => Cow::Borrowed("DT_RELASZ"),
        DT_RELAENT => Cow::Borrowed("DT_RELAENT"),
        DT_STRSZ => Cow::Borrowed("DT_STRSZ"),
        DT_SYMENT => Cow::Borrowed("DT_SYMENT"),
        DT_INIT => Cow::Borrowed("DT_INIT"),
        DT_FINI => Cow::Borrowed("DT_FINI"),
        DT_SONAME => Cow::Borrowed("DT_SONAME"),
        DT_RPATH => Cow::Borrowed("DT_RPATH"),
        DT_REL => Cow::Borrowed("DT_REL"),
        DT_RELSZ => Cow::Borrowed("DT_RELSZ"),
        DT_RELENT => Cow::Borrowed("DT_RELENT"),
        DT_PLTREL => Cow::Borrowed("DT_PLTREL"),
        DT_TEXTREL => Cow::Borrowed("DT_TEXTREL"),
        DT_JMPREL => Cow::Borrowed("DT_JMPREL"),
        DT_BIND_NOW => Cow::Borrowed("DT_BIND_NOW"),
        DT_INIT_ARRAY => Cow::Borrowed("DT_INIT_ARRAY"),
        DT_FINI_ARRAY => Cow::Borrowed("DT_FINI_ARRAY"),
        DT_INIT_ARRAYSZ => Cow::Borrowed("DT_INIT_ARRAYSZ"),
        DT_FINI_ARRAYSZ => Cow::Borrowed("DT_FINI_ARRAYSZ"),
        DT_RUNPATH => Cow::Borrowed("DT_RUNPATH"),
        DT_FLAGS => Cow::Borrowed("DT_FLAGS"),
        DT_PREINIT_ARRAY => Cow::Borrowed("DT_PREINIT_ARRAY"),
        DT_PREINIT_ARRAYSZ => Cow::Borrowed("DT_PREINIT_ARRAYSZ"),
        DT_RELRSZ => Cow::Borrowed("DT_RELRSZ"),
        DT_RELR => Cow::Borrowed("DT_RELR"),
        DT_RELRENT => Cow::Borrowed("DT_RELRENT"),
        DT_FLAGS_1 => Cow::Borrowed("DT_FLAGS_1"),
        DT_VERSYM => Cow::Borrowed("DT_VERSYM"),
        DT_GNU_HASH => Cow::Borrowed("DT_GNU_HASH"),
        DT_VERDEF => Cow::Borrowed("DT_VERDEF"),
        DT_VERDEFNUM => Cow::Borrowed("DT_VERDEFNUM"),
        DT_VERNEED => Cow::Borrowed("DT_VERNEED"),
        DT_VERNEEDNUM => Cow::Borrowed("DT_VERNEEDNUM"),
        other => Cow::Owned(format!("DT_{other}")),
    }
}

fn bind_name(b: u8) -> &'static str {
    match b {
        STB_LOCAL => "LOCAL",
        STB_GLOBAL => "GLOBAL",
        STB_WEAK => "WEAK",
        _ => "?",
    }
}

/// `off..off+len` as a slice of the file, or `None` if it overflows or runs past the end.
fn file_range(buf: &[u8], off: u64, len: u64) -> Option<&[u8]> {
    let end = off.checked_add(len)?;
    buf.get(usize::try_from(off).ok()?..usize::try_from(end).ok()?)
}

/// The file offset of a link-time vaddr, through the `PT_LOAD` that holds it.
/// `DT_STRTAB` and section addresses are vaddrs, not offsets; they only look like
/// offsets because every fixture has its first `PT_LOAD` at `vaddr == offset == 0`.
fn vaddr_to_offset(phdrs: &[Phdr], vaddr: u64) -> Option<u64> {
    phdrs
        .iter()
        .find(|p| {
            p.p_type == PT_LOAD
                && vaddr >= p.vaddr
                && p.vaddr.checked_add(p.filesz).is_some_and(|end| vaddr < end)
        })
        .and_then(|p| p.offset.checked_add(vaddr - p.vaddr))
}

fn cmd_inspect(file: &Path) -> Result<u8, String> {
    let buf = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let ehdr = parse_ehdr(&buf)?;
    let type_name = match ehdr.e_type {
        ET_REL => "REL (object)",
        ET_EXEC => "EXEC",
        ET_DYN => "DYN (pie/shared)",
        _ => "?",
    };
    println!("file:          {}", file.display());
    if ehdr.e_type == ET_REL {
        println!("type:          {type_name}  e_machine: {}", ehdr.machine);
    } else {
        println!(
            "type:          {type_name}  e_machine: {}  entry: {:#x}",
            ehdr.machine, ehdr.entry
        );
    }

    let phdrs = parse_phdrs(&buf, ehdr.phoff, ehdr.phnum)?;
    if !phdrs.is_empty() {
        println!("program headers:");
        for p in &phdrs {
            println!(
                "  phdr {:<9} off {:#08x} vaddr {:#08x} filesz {:#x} memsz {:#x} flags {:#x} align {:#x}",
                phdr_name(p.p_type), p.offset, p.vaddr, p.filesz, p.memsz, p.flags, p.align
            );
            if p.p_type == PT_INTERP {
                let raw = file_range(&buf, p.offset, p.filesz).unwrap_or(&[]);
                let name = raw.split(|&b| b == 0).next().unwrap_or(&[]);
                println!("    interpreter: {}", String::from_utf8_lossy(name));
            }
        }
    }

    let shdrs = if ehdr.shnum > 0 {
        parse_shdrs(&buf, ehdr.shoff, ehdr.shnum)?
    } else {
        Vec::new()
    };
    if !shdrs.is_empty() {
        let shstr = shdrs
            .get(ehdr.shstrndx as usize)
            .and_then(|s| file_range(&buf, s.offset, s.size))
            .ok_or_else(|| format!("shstrtab: section {} is outside the file", ehdr.shstrndx))?;
        println!("sections:");
        for sh in &shdrs {
            let name = str_at(shstr, sh.name_off).unwrap_or_default();
            // Which PT_LOAD would a loader put this section in?
            let seg: Cow<'_, str> = phdrs
                .iter()
                .position(|p| {
                    p.p_type == PT_LOAD
                        && sh.flags & SHF_ALLOC != 0
                        && sh.addr >= p.vaddr
                        && sh
                            .addr
                            .checked_add(sh.size)
                            .is_some_and(|end| end <= p.vaddr.saturating_add(p.memsz))
                })
                .map(|i| Cow::Owned(format!("load {i}")))
                .unwrap_or(Cow::Borrowed("-"));
            println!(
                "  {:<12} {:<9} addr {:#08x} off {:#08x} size {:#06x} flags {:#x} {seg}",
                name,
                sh_type_name(sh.sh_type),
                sh.addr,
                sh.offset,
                sh.size,
                sh.flags
            );
        }
    }

    if let Some(d) = phdrs.iter().find(|p| p.p_type == PT_DYNAMIC) {
        let mut tags = Vec::new();
        let mut r = Reader::at(&buf, d.offset as usize);
        loop {
            let tag = r.i64()?;
            let val = r.u64()?;
            if tag == DT_NULL {
                break;
            }
            tags.push((tag, val));
        }
        let strtab = tags
            .iter()
            .find(|(t, _)| *t == DT_STRTAB)
            .map(|(_, v)| *v)
            .and_then(|v| vaddr_to_offset(&phdrs, v))
            .and_then(|off| buf.get(usize::try_from(off).ok()?..));
        println!("dynamic:");
        for (tag, val) in tags {
            if tag == DT_NEEDED {
                let name = strtab
                    .and_then(|st| str_at(st, val as u32).ok())
                    .unwrap_or_default();
                println!("  {:<12} {val:#x}  {name}", dyn_tag_name(tag));
            } else {
                println!("  {:<12} {val:#x}", dyn_tag_name(tag));
            }
        }
    }

    let symbols = parse_symtab(&buf, &shdrs)?;
    if !symbols.is_empty() {
        println!("symbols:");
        for s in &symbols {
            if s.name.is_empty() {
                continue;
            }
            println!(
                "    {:<6} {:<24} shndx {} value {:#x}",
                bind_name(s.bind),
                s.name,
                s.shndx,
                s.value
            );
        }
    }

    let relas = parse_relas(&buf, &shdrs)?;
    if !relas.is_empty() {
        println!("relocations:");
        for (target, rs) in &relas {
            for r in rs {
                println!(
                    "    rela sec {target} off {:#x} type {} sym {} addend {:#x}",
                    r.offset, r.rtype, r.sym, r.addend
                );
            }
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    //! Drives the LLVM lit + FileCheck suite in tests/lit under `cargo test`.
    use std::process::Command;

    /// The owner's LLVM build; override with COLD_LLVM_BIN.
    const DEFAULT_LLVM_BIN: &str = "/Users/lou/dev/llvm-project/build/rel+deb/bin";

    fn llvm_lit() -> String {
        match std::env::var("COLD_LLVM_BIN") {
            Ok(dir) => format!("{dir}/llvm-lit"),
            Err(_) => format!("{DEFAULT_LLVM_BIN}/llvm-lit"),
        }
    }

    #[test]
    fn lit_suite() {
        let manifest = env!("CARGO_MANIFEST_DIR");
        // The binary under test. `CARGO_BIN_EXE_<name>` is only set for integration
        // tests, so derive it from this test executable's path. An explicit COLD_BIN
        // wins; lit.cfg.py reads the same variable.
        let cold = std::env::var_os("COLD_BIN").unwrap_or_else(|| {
            let mut path = std::env::current_exe().expect("test executable path");
            path.pop(); // the test binary
            path.pop(); // deps/
            path.push("cold");
            path.into_os_string()
        });
        // arm64 macOS only executes MAP_JIT memory in signed processes. The
        // `com.apple.security.hypervisor` entitlement (written to OUT_DIR by build.rs
        // and embedded as the __entitlements section at link time) is passed here too,
        // because a plain ad-hoc signature would drop it and `--backend hvf` needs it.
        let ent = concat!(env!("OUT_DIR"), "/hv.entitlements");
        let _ = Command::new("codesign")
            .args(["-s", "-", "-f", "--entitlements", ent])
            .arg(&cold)
            .status();
        // The guest fixtures: `tests/Makefile` builds them into `tests/build/` for lit.
        let make = Command::new("make")
            .args(["-s", "-C", "tests"])
            .current_dir(manifest)
            .status()
            .unwrap_or_else(|e| panic!("failed to run make for the fixtures: {e}"));
        assert!(make.success(), "tests/Makefile failed");
        let lit = llvm_lit();
        let status = Command::new("python3")
            .arg(&lit)
            .arg("-v")
            .arg("tests/lit")
            .current_dir(manifest)
            .env("COLD_BIN", cold)
            .status()
            .unwrap_or_else(|e| panic!("failed to run {lit}: {e}"));
        assert!(status.success(), "lit suite failed");
    }

    /// The aarch64-only build: no `rv64` feature, no submodule, no interpreter.
    ///
    /// This is the configuration an embedder uses, and nothing else builds it. It
    /// cannot live in lit: it needs a second cargo build, which would clobber
    /// `COLD_BIN` or fight the cargo lock.
    #[test]
    fn aarch64_only_build() {
        let manifest = env!("CARGO_MANIFEST_DIR");
        let tag = manifest.trim_start_matches('/').replace('/', "-");
        let target = std::env::temp_dir().join(format!("cold-aarch64-only-{tag}"));
        let status = Command::new(env!("CARGO"))
            .args(["build", "--no-default-features"])
            .current_dir(manifest)
            .env("CARGO_TARGET_DIR", &target)
            .status()
            .expect("cargo build --no-default-features");
        assert!(status.success(), "the aarch64-only build must compile");

        let cold = target.join("debug").join("cold");
        let _ = Command::new("codesign")
            .args(["-s", "-"])
            .arg(&cold)
            .status();

        // It still runs an aarch64 guest.
        let out = Command::new(&cold)
            .args(["run", "examples/hello_musl.elf"])
            .current_dir(manifest)
            .output()
            .expect("run an aarch64 guest");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}");
        assert!(stdout.contains("hello from musl printf"), "{stdout}");

        // And it refuses an rv64 one by name, rather than failing obscurely.
        let out = Command::new(&cold)
            .args(["run", "examples/hello_musl_rv64.elf"])
            .current_dir(manifest)
            .output()
            .expect("run an rv64 guest");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "an rv64 guest must not run: {stderr}"
        );
        assert!(
            stderr.contains("built without the rv64 feature"),
            "{stderr}"
        );
    }
}

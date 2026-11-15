//! cold — educational multi-arch (aarch64/rv64) ELF linker + loader.
//!
//! Usage:
//!   cold link    --arch ARCH -o OUT.elf [--entry SYM] OBJ...
//!   cold load    [--arch ARCH] [--run] [--sysroot DIR] [-L DIR]... [--clear-env] [--env K=V]... FILE.elf [ARGS...]
//!   cold run     [--sysroot DIR] [-L DIR]... [--clear-env] [--env K=V]... FILE.elf [ARGS...]
//!   cold inspect FILE.elf
//!
//! `cold <cmd> --help` explains each flag.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use cold::arch::ArchKind;
use cold::elf::*;
use cold::link::Input;
use cold::load::{EnvSpec, ExecSpec, FsSpec, LoadConfig, SearchPath};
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

/// Educational multi-arch (aarch64/rv64) ELF linker and loader
#[derive(Parser)]
#[command(name = "cold", version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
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
        /// run the guest and exit with its status: aarch64 runs natively, rv64
        /// runs on the interpreter
        #[arg(long)]
        run: bool,
        /// where to look for DT_NEEDED libraries; default: the sysroot for the
        /// guest's arch under examples/
        #[arg(long)]
        sysroot: Option<PathBuf>,
        /// extra directory to search for libraries, before the sysroot
        /// (repeatable)
        #[arg(short = 'L', long = "library-path", value_name = "DIR")]
        library_path: Vec<PathBuf>,
        /// how the guest's paths map onto the host's
        #[arg(long, value_enum, default_value = "passthrough")]
        fs_mode: FsModeArg,
        /// the directory the guest is confined to; default: the sysroot
        #[arg(long, value_name = "DIR")]
        fs_root: Option<PathBuf>,
        /// drop all host environment variables before applying --env
        #[arg(long)]
        clear_env: bool,
        /// set/override one guest env var (KEY=VAL, repeatable)
        #[arg(long = "env", value_name = "KEY=VAL")]
        env: Vec<String>,
        /// the guest's argv[0]; default: the ELF path
        #[arg(long, value_name = "ARG")]
        argv0: Option<String>,
        /// seed the guest's descriptor table from these host descriptors
        /// instead of duping 0/1/2 (GUEST=HOST, repeatable); used by execve
        #[arg(long = "inherit-fd", value_name = "GUEST=HOST")]
        inherit_fd: Vec<String>,
        /// the guest's working directory, as the guest sees it; only meaningful
        /// with --fs-mode chroot, where cold tracks it
        #[arg(long, value_name = "DIR")]
        guest_cwd: Option<PathBuf>,
        /// how much to say: 0 nothing, 1 the load report, 2 a line per syscall;
        /// default: 1 for a load that does not run, 0 for one that does
        #[arg(long, value_name = "N")]
        verbose: Option<u8>,
        /// ELF file (also becomes the guest's argv[0])
        file: PathBuf,
        /// extra guest command-line arguments
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Load and run an ELF image, taking its ISA from the header
    Run {
        /// where to look for DT_NEEDED libraries; default: the sysroot for the
        /// guest's arch under examples/
        #[arg(long)]
        sysroot: Option<PathBuf>,
        /// extra directory to search for libraries, before the sysroot
        /// (repeatable)
        #[arg(short = 'L', long = "library-path", value_name = "DIR")]
        library_path: Vec<PathBuf>,
        /// how the guest's paths map onto the host's
        #[arg(long, value_enum, default_value = "passthrough")]
        fs_mode: FsModeArg,
        /// the directory the guest is confined to; default: the sysroot
        #[arg(long, value_name = "DIR")]
        fs_root: Option<PathBuf>,
        /// drop all host environment variables before applying --env
        #[arg(long)]
        clear_env: bool,
        /// set/override one guest env var (KEY=VAL, repeatable)
        #[arg(long = "env", value_name = "KEY=VAL")]
        env: Vec<String>,
        /// the guest's argv[0]; default: the ELF path
        #[arg(long, value_name = "ARG")]
        argv0: Option<String>,
        /// seed the guest's descriptor table from these host descriptors
        /// instead of duping 0/1/2 (GUEST=HOST, repeatable); used by execve
        #[arg(long = "inherit-fd", value_name = "GUEST=HOST")]
        inherit_fd: Vec<String>,
        /// the guest's working directory, as the guest sees it; only meaningful
        /// with --fs-mode chroot, where cold tracks it
        #[arg(long, value_name = "DIR")]
        guest_cwd: Option<PathBuf>,
        /// how much to say: 0 nothing, 1 the load report, 2 a line per syscall;
        /// default: 1 for a load that does not run, 0 for one that does
        #[arg(long, value_name = "N")]
        verbose: Option<u8>,
        /// ELF file (also becomes the guest's argv[0])
        file: PathBuf,
        /// guest command-line arguments
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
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
        Cmd::Link { arch, output, entry, objects } => cmd_link(*arch, output, entry, objects),
        Cmd::Load {
            arch,
            run,
            sysroot,
            library_path,
            fs_mode,
            fs_root,
            clear_env,
            env,
            argv0,
            inherit_fd,
            guest_cwd,
            verbose,
            file,
            args,
        } => {
            let search = SearchPath::new(sysroot.clone(), library_path.clone());
            let fs = FsSpec { mode: (*fs_mode).into(), root: fs_root.clone(), guest_cwd: guest_cwd.clone() };
            let opts = LoadOpts {
                arch: *arch,
                run: *run,
                search: &search,
                fs: &fs,
                clear_env: *clear_env,
                env,
                argv0: argv0.as_deref(),
                inherit_fd,
                guest_cwd: guest_cwd.as_deref(),
                verbose: *verbose,
            };
            cmd_load(&opts, file, args)
        }
        Cmd::Run {
            sysroot,
            library_path,
            fs_mode,
            fs_root,
            clear_env,
            env,
            argv0,
            inherit_fd,
            guest_cwd,
            verbose,
            file,
            args,
        } => {
            let search = SearchPath::new(sysroot.clone(), library_path.clone());
            let fs = FsSpec { mode: (*fs_mode).into(), root: fs_root.clone(), guest_cwd: guest_cwd.clone() };
            let opts = LoadOpts {
                arch: None,
                run: true,
                search: &search,
                fs: &fs,
                clear_env: *clear_env,
                env,
                argv0: argv0.as_deref(),
                inherit_fd,
                guest_cwd: guest_cwd.as_deref(),
                verbose: *verbose,
            };
            cmd_load(&opts, file, args)
        }
        Cmd::Inspect { file } => cmd_inspect(file),
    }
}

fn cmd_link(
    arch: ArchKind,
    output: &Path,
    entry: &str,
    objects: &[PathBuf],
) -> Result<u8, String> {
    if objects.is_empty() {
        return Err("no input objects".into());
    }
    // Read every object up front: the linker borrows its names and section
    // bodies from these buffers, so they have to outlive the call.
    let files: Vec<Vec<u8>> = objects
        .iter()
        .map(|p| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display())))
        .collect::<Result<_, _>>()?;
    let names: Vec<String> = objects.iter().map(|p| p.display().to_string()).collect();
    let inputs: Vec<Input<'_>> = names
        .iter()
        .zip(&files)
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
    search: &'a SearchPath,
    fs: &'a FsSpec,
    clear_env: bool,
    env: &'a [String],
    argv0: Option<&'a str>,
    inherit_fd: &'a [String],
    guest_cwd: Option<&'a Path>,
    verbose: Option<u8>,
}

fn cmd_load(opts: &LoadOpts, file: &Path, args: &[String]) -> Result<u8, String> {
    let mut vars = Vec::new();
    for kv in opts.env {
        let (k, v) = kv.split_once('=').ok_or_else(|| format!("--env {kv}: want KEY=VAL"))?;
        vars.push((k.to_string(), v.to_string()));
    }
    // The ELF path is the guest's argv[0] unless `--argv0` says otherwise; an
    // exec'd image keeps the argv[0] its caller passed.
    let mut guest_args = vec![opts
        .argv0
        .map(str::to_owned)
        .unwrap_or_else(|| file.to_string_lossy().into_owned())];
    guest_args.extend(args.iter().cloned());
    // The report is the whole output of a load that does not run, so it is on
    // unless the caller asked for silence; running a guest is silent by default.
    let verbose = opts.verbose.unwrap_or(if opts.run { 0 } else { 1 });
    let env_spec = EnvSpec { clear: opts.clear_env, vars };
    let inherit = parse_inherit_fds(opts.inherit_fd)?;
    let exec = exec_spec(opts);
    let cfg = LoadConfig {
        arch: opts.arch,
        run: opts.run,
        search: opts.search,
        env: &env_spec,
        fs: opts.fs,
        exec: exec.as_ref(),
        inherit_fds: &inherit,
        verbose,
    };
    let report = cold::load::load(file, &guest_args, &cfg)?;
    if verbose >= 1 {
        print!("{report}");
    }
    // Silent by default, and the guest's status is cold's: a guest that exits 42
    // is not a loader failure, and a shell running cold wants the 42.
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

/// How to re-exec cold, for a guest `execve`.
///
/// The flags are rebuilt from what this invocation was given, so the exec'd
/// image is loaded exactly as this one was. `None` when cold cannot name its own
/// binary, which makes `execve` answer `ENOSYS` rather than guess.
fn exec_spec(opts: &LoadOpts) -> Option<ExecSpec> {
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
    flags.push("--fs-mode".to_string());
    flags.push(
        match opts.fs.mode {
            FsMode::Passthrough => "passthrough",
            FsMode::Chroot => "chroot",
            FsMode::Deny => "deny",
        }
        .to_string(),
    );
    if let Some(root) = &opts.fs.root {
        flags.push("--fs-root".to_string());
        flags.push(root.display().to_string());
    }
    if let Some(cwd) = opts.guest_cwd {
        flags.push("--guest-cwd".to_string());
        flags.push(cwd.display().to_string());
    }
    if let Some(verbose) = opts.verbose {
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

fn dyn_tag_name(t: i64) -> String {
    match t {
        DT_NEEDED => "DT_NEEDED".into(),
        DT_PLTRELSZ => "DT_PLTRELSZ".into(),
        DT_PLTGOT => "DT_PLTGOT".into(),
        DT_HASH => "DT_HASH".into(),
        DT_STRTAB => "DT_STRTAB".into(),
        DT_SYMTAB => "DT_SYMTAB".into(),
        DT_RELA => "DT_RELA".into(),
        DT_RELASZ => "DT_RELASZ".into(),
        DT_RELAENT => "DT_RELAENT".into(),
        DT_STRSZ => "DT_STRSZ".into(),
        DT_SYMENT => "DT_SYMENT".into(),
        DT_INIT => "DT_INIT".into(),
        DT_FINI => "DT_FINI".into(),
        DT_SONAME => "DT_SONAME".into(),
        DT_RPATH => "DT_RPATH".into(),
        DT_REL => "DT_REL".into(),
        DT_RELSZ => "DT_RELSZ".into(),
        DT_RELENT => "DT_RELENT".into(),
        DT_PLTREL => "DT_PLTREL".into(),
        DT_TEXTREL => "DT_TEXTREL".into(),
        DT_JMPREL => "DT_JMPREL".into(),
        DT_BIND_NOW => "DT_BIND_NOW".into(),
        DT_INIT_ARRAY => "DT_INIT_ARRAY".into(),
        DT_FINI_ARRAY => "DT_FINI_ARRAY".into(),
        DT_INIT_ARRAYSZ => "DT_INIT_ARRAYSZ".into(),
        DT_FINI_ARRAYSZ => "DT_FINI_ARRAYSZ".into(),
        DT_RUNPATH => "DT_RUNPATH".into(),
        DT_FLAGS => "DT_FLAGS".into(),
        DT_PREINIT_ARRAY => "DT_PREINIT_ARRAY".into(),
        DT_PREINIT_ARRAYSZ => "DT_PREINIT_ARRAYSZ".into(),
        DT_RELRSZ => "DT_RELRSZ".into(),
        DT_RELR => "DT_RELR".into(),
        DT_RELRENT => "DT_RELRENT".into(),
        DT_FLAGS_1 => "DT_FLAGS_1".into(),
        DT_VERSYM => "DT_VERSYM".into(),
        DT_GNU_HASH => "DT_GNU_HASH".into(),
        DT_VERDEF => "DT_VERDEF".into(),
        DT_VERDEFNUM => "DT_VERDEFNUM".into(),
        DT_VERNEED => "DT_VERNEED".into(),
        DT_VERNEEDNUM => "DT_VERNEEDNUM".into(),
        other => format!("DT_{other}"),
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

/// `off..off+len` as a slice of the file, or `None` if it overflows or runs past
/// the end. Every offset here comes from the file, so `off + len` has to be
/// checked: `cold inspect` is what you point at a file you do not trust.
fn file_range(buf: &[u8], off: u64, len: u64) -> Option<&[u8]> {
    let end = off.checked_add(len)?;
    buf.get(usize::try_from(off).ok()?..usize::try_from(end).ok()?)
}

/// The file offset of a link-time vaddr, through the `PT_LOAD` that holds it.
/// `DT_STRTAB` and section addresses are vaddrs, not offsets; they only look
/// like offsets because every fixture in the tree has its first `PT_LOAD` at
/// `vaddr == offset == 0`.
///
/// Both sums are checked: `p_vaddr`, `p_filesz` and `p_offset` all come from the
/// file, and `cold inspect` is what you point at a file you do not trust.
fn vaddr_to_offset(phdrs: &[Phdr], vaddr: u64) -> Option<u64> {
    phdrs
        .iter()
        .find(|p| {
            p.p_type == PT_LOAD
                && vaddr >= p.vaddr
                && p.vaddr
                    .checked_add(p.filesz)
                    .is_some_and(|end| vaddr < end)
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
            let seg = phdrs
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
                .map(|i| format!("load {i}"))
                .unwrap_or_else(|| "-".into());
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
        let dir = std::env::var("COLD_LLVM_BIN").unwrap_or_else(|_| DEFAULT_LLVM_BIN.to_string());
        format!("{dir}/llvm-lit")
    }

    #[test]
    fn lit_suite() {
        let manifest = env!("CARGO_MANIFEST_DIR");
        // The binary under test. `CARGO_BIN_EXE_<name>` is only set for
        // integration tests, so derive it from this test executable's own path
        // (`<target>/debug/deps/cold-<hash>`), which follows CARGO_TARGET_DIR.
        // An explicit COLD_BIN wins, so a caller can point the suite at another
        // build — lit.cfg.py reads the same variable.
        let cold = std::env::var("COLD_BIN").unwrap_or_else(|_| {
            let mut path = std::env::current_exe().expect("test executable path");
            path.pop(); // the test binary
            path.pop(); // deps/
            path.push("cold");
            path.to_string_lossy().into_owned()
        });
        // arm64 macOS only executes MAP_JIT memory in signed processes.
        let _ = Command::new("codesign").args(["-s", "-", &cold]).status();
        // The guest fixtures. `tests/Makefile` builds them into `tests/build/`,
        // which lit reaches as `%fixtures`; building them here keeps `cargo test`
        // the single entry point. `make` is incremental, so a second run is a
        // no-op.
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
    /// This is the configuration an embedder uses, and it was broken for a whole
    /// commit without anyone noticing, because nothing built it — the lit suite
    /// only ever exercises the default build. It cannot live in lit either: it
    /// needs a second cargo build, which would clobber `COLD_BIN` or fight the
    /// cargo lock. So it lives here, with its own target dir — named after the
    /// checkout, so two trees on one machine do not share a build.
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
        let _ = Command::new("codesign").args(["-s", "-"]).arg(&cold).status();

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
        assert!(!out.status.success(), "an rv64 guest must not run: {stderr}");
        assert!(stderr.contains("built without the rv64 feature"), "{stderr}");
    }
}

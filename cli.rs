//! cold — educational multi-arch (aarch64/rv64) ELF linker + loader.
//!
//! Usage:
//!   cold link   --arch ARCH -o OUT.elf [--entry SYM] OBJ...
//!   cold load   --arch ARCH [--run] [--clear-env] [--env K=V]... FILE.elf [ARGS...]
//!   cold inspect FILE.elf

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use cold::arch::ArchKind;
use cold::elf::*;
use cold::load::EnvSpec;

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
        #[arg(long, value_enum)]
        arch: ArchKind,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value = cold::link::ENTRY_DEFAULT)]
        entry: String,
        /// input object files
        objects: Vec<PathBuf>,
    },
    /// Load an ELF image; with --run, execute it (Linux-ABI syscalls intercepted)
    Load {
        #[arg(long, value_enum)]
        arch: ArchKind,
        /// run the guest in a forked child and report its exit code
        #[arg(long)]
        run: bool,
        #[arg(long, default_value = "examples/sysroot/lib")]
        sysroot: PathBuf,
        /// drop all host environment variables before applying --env
        #[arg(long)]
        clear_env: bool,
        /// set/override one guest env var (KEY=VAL, repeatable)
        #[arg(long = "env", value_name = "KEY=VAL")]
        env: Vec<String>,
        /// ELF file (also becomes the guest's argv[0])
        file: PathBuf,
        /// extra guest command-line arguments
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
    /// Dump ELF headers, sections, symbols, relocations
    Inspect {
        /// ELF file
        file: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli) -> Result<(), String> {
    match &cli.cmd {
        Cmd::Link { arch, output, entry, objects } => cmd_link(*arch, output, entry, objects),
        Cmd::Load { arch, run, sysroot, clear_env, env, file, args } => {
            cmd_load(*arch, *run, sysroot, *clear_env, env, file, args)
        }
        Cmd::Inspect { file } => cmd_inspect(file),
    }
}

fn cmd_link(arch: ArchKind, output: &Path, entry: &str, objects: &[PathBuf]) -> Result<(), String> {
    if objects.is_empty() {
        return Err("no input objects".into());
    }
    let refs: Vec<&Path> = objects.iter().map(|p| p.as_path()).collect();
    let out = cold::link::link(arch, &refs, entry)?;
    std::fs::write(output, &out).map_err(|e| format!("{}: {e}", output.display()))?;
    println!(
        "linked {} object(s) -> {} ({} bytes, {} entry {:#x})",
        refs.len(),
        output.display(),
        out.len(),
        entry,
        parse_ehdr(&out)?.entry
    );
    Ok(())
}

fn cmd_load(
    arch: ArchKind,
    run: bool,
    sysroot: &Path,
    clear_env: bool,
    env: &[String],
    file: &Path,
    args: &[String],
) -> Result<(), String> {
    let mut vars = Vec::new();
    for kv in env {
        let (k, v) = kv.split_once('=').ok_or_else(|| format!("--env {kv}: want KEY=VAL"))?;
        vars.push((k.to_string(), v.to_string()));
    }
    // The ELF path is the guest's argv[0]; anything after it is extra argv.
    let mut guest_args = vec![file.to_string_lossy().into_owned()];
    guest_args.extend(args.iter().cloned());
    let env_spec = EnvSpec { clear: clear_env, vars };
    let report = cold::load::load(file, arch, run, &guest_args, sysroot, &env_spec)?;
    print!("{report}");
    Ok(())
}

fn cmd_inspect(file: &Path) -> Result<(), String> {
    let buf = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let ehdr = parse_ehdr(&buf)?;
    let type_name = match ehdr.e_type {
        ET_REL => "REL (object)",
        ET_EXEC => "EXEC",
        ET_DYN => "DYN (pie/shared)",
        _ => "?",
    };
    println!("file:          {}", file.display());
    println!("type:          {type_name}  e_machine: {}  entry: {:#x}", ehdr.machine, ehdr.entry);
    let phdrs = parse_phdrs(&buf, ehdr.phoff, ehdr.phnum)?;
    for p in &phdrs {
        let name = match p.p_type {
            PT_LOAD => "LOAD",
            PT_DYNAMIC => "DYNAMIC",
            _ => "?",
        };
        println!(
            "  phdr {name:<8} off {:#08x} vaddr {:#08x} filesz {:#x} memsz {:#x} flags {:#x} align {:#x}",
            p.offset, p.vaddr, p.filesz, p.memsz, p.flags, p.align
        );
    }
    if ehdr.shnum > 0 {
        let shdrs = parse_shdrs(&buf, ehdr.shoff, ehdr.shnum)?;
        let shstr = shdrs
            .get(ehdr.shstrndx as usize)
            .and_then(|s| buf.get(s.offset as usize..(s.offset + s.size) as usize))
            .ok_or("bad shstrtab")?;
        println!("  sections:");
        for sh in &shdrs {
            let name = str_at(shstr, sh.name_off).unwrap_or_default();
            println!(
                "    {:<12} type {:#x} flags {:#x} addr {:#x} off {:#x} size {:#x}",
                name, sh.sh_type, sh.flags, sh.addr, sh.offset, sh.size
            );
        }
        if let Some(obj) = parse_object(&buf).ok() {
            println!("  symbols:");
            for s in &obj.symbols {
                if !s.name.is_empty() {
                    let bind = match s.bind {
                        STB_LOCAL => "LOCAL",
                        STB_GLOBAL => "GLOBAL",
                        STB_WEAK => "WEAK",
                        _ => "?",
                    };
                    println!("    {bind:<6} {:<24} shndx {} value {:#x}", s.name, s.shndx, s.value);
                }
            }
            for (target, relas) in &obj.relas {
                for r in relas {
                    println!("    rela sec {target} off {:#x} type {} sym {} addend {:#x}", r.offset, r.rtype, r.sym, r.addend);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Drives the LLVM lit + FileCheck suite in tests/lit under `cargo test`.
    use std::process::Command;

    fn llvm_lit() -> String {
    std::env::var("COLD_LLVM_BIN")
        .map(|d| format!("{d}/llvm-lit"))
        .unwrap_or_else(|_| "/Users/lou/dev/llvm-project/build/rel+deb/bin/llvm-lit".to_string())
}

    #[test]
    fn lit_suite() {
        let manifest = env!("CARGO_MANIFEST_DIR");
        let cold = option_env!("CARGO_BIN_EXE_cold")
            .map(|p| p.to_string())
            .unwrap_or_else(|| format!("{manifest}/build/cargo/debug/cold"));
        // arm64 macOS only executes MAP_JIT memory in signed processes.
        let _ = Command::new("codesign").args(["-s", "-", &cold]).status();
        let status = Command::new("python3")
            .arg(llvm_lit())
            .arg("-v")
            .arg("tests/lit")
            .current_dir(manifest)
            .env("COLD_BIN", cold)
            .status()
            .expect("failed to run llvm-lit");
        assert!(status.success(), "lit suite failed");
    }
}

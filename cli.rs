//! cold — educational multi-arch (aarch64/rv64) ELF linker + loader.
//!
//! Usage:
//!   cold link   --arch ARCH -o OUT.elf [--entry SYM] OBJ...
//!   cold load   --arch ARCH [--run] FILE.elf
//!   cold inspect FILE.elf

use std::path::PathBuf;
use std::process::ExitCode;

use cold::arch::ArchKind;
use cold::elf::*;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("link") => cmd_link(&args[1..]),
        Some("load") => cmd_load(&args[1..]),
        Some("inspect") => cmd_inspect(&args[1..]),
        Some(other) => Err(format!("unknown command '{other}' (want link|load|inspect)")),
        None => Err("usage: cold <link|load|inspect> ...".into()),
    }
}

struct Opts {
    arch: ArchKind,
    output: PathBuf,
    entry: String,
    run: bool,
    positional: Vec<PathBuf>,
}

fn parse_opts(args: &[String], need_output: bool) -> Result<Opts, String> {
    let mut arch = None;
    let mut output = None;
    let mut entry = cold::link::ENTRY_DEFAULT.to_string();
    let mut run = false;
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let take = |i: &mut usize| -> Result<String, String> {
            *i += 1;
            args.get(*i).cloned().ok_or_else(|| format!("flag {flag} needs a value"))
        };
        match flag {
            "--arch" => arch = Some(ArchKind::from_str(&take(&mut i)?)?),
            "-o" | "--output" => output = Some(PathBuf::from(take(&mut i)?)),
            "--entry" => entry = take(&mut i)?,
            "--run" => run = true,
            other if other.starts_with('-') => return Err(format!("unknown flag {other}")),
            other => positional.push(PathBuf::from(other)),
        }
        i += 1;
    }
    let arch = arch.ok_or("missing --arch")?;
    if need_output && output.is_none() {
        return Err("missing -o OUT".into());
    }
    Ok(Opts {
        arch,
        output: output.unwrap_or_default(),
        entry,
        run,
        positional,
    })
}

fn cmd_link(args: &[String]) -> Result<(), String> {
    let o = parse_opts(args, true)?;
    if o.positional.is_empty() {
        return Err("no input objects".into());
    }
    let refs: Vec<&std::path::Path> = o.positional.iter().map(|p| p.as_path()).collect();
    let out = cold::link::link(o.arch, &refs, &o.entry)?;
    std::fs::write(&o.output, &out).map_err(|e| format!("{}: {e}", o.output.display()))?;
    println!(
        "linked {} object(s) -> {} ({} bytes, {} entry {:#x})",
        refs.len(),
        o.output.display(),
        out.len(),
        o.entry,
        parse_ehdr(&out)?.entry
    );
    Ok(())
}

fn cmd_load(args: &[String]) -> Result<(), String> {
    let o = parse_opts(args, false)?;
    let file = o.positional.first().ok_or("missing FILE.elf")?;
    let guest_args: Vec<String> = o
        .positional
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let report = cold::load::load(file, o.arch, o.run, &guest_args)?;
    print!("{report}");
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let file = args.first().ok_or("missing FILE")?;
    let buf = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let ehdr = parse_ehdr(&buf)?;
    let type_name = match ehdr.e_type {
        ET_REL => "REL (object)",
        ET_EXEC => "EXEC",
        ET_DYN => "DYN (pie/shared)",
        _ => "?",
    };
    println!("file:          {file}");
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

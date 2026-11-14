# cold — a tiny educational ELF linker + loader (aarch64 / rv64)

`cold` links relocatable ELF objects (`.o`) into a static-PIE executable
(ET_DYN, linked at base 0) and loads/runs it — in-process, on this macOS arm64
host. No x86 anywhere. The only dependency is `clap` (CLI parsing).

It exists to answer one question: **who actually does what when a program
starts?** The answer is spread across four layers, and `cold` implements the
last one for real:

| step | kernel | ld.so | libc | cold |
|---|---|---|---|---|
| read the ELF, map `PT_LOAD`s | ✓ | | | ✓ `Image::load` |
| choose the load bias | ✓ | | | ✓ (kernel picks, we add it) |
| apply `R_*_RELATIVE` | | ✓ | | ✓ `relocate` |
| resolve `DT_NEEDED` libraries | | ✓ | | ✓ `load_needed` |
| resolve GOT/PLT symbols | | ✓ | | ✓ `Scope` |
| run `DT_INIT` / ifuncs | | ✓ | | ✓ (IRELATIVE only) |
| build the stack: argc/argv/envp/auxv | ✓ | | | ✓ `build_initial_stack` |
| jump to `e_entry` | ✓ | | | ✓ `run_guest` |
| `printf`, `malloc`, `_start` | | | ✓ | (the guest's own libc) |
| `svc #0` → the host | ✓ | | | ✓ `trap_handler` |

## The 60-second tour

**Linker** (`link.rs`): parse each `.o` (sections, symtab, rela) → sort every
allocatable section into one of four buckets (`.text`/`.rodata`/`.data`/`.bss`)
→ give each bucket one contiguous range in a single image where
`vaddr == file offset` and the base is 0 → resolve symbols across objects
(strong beats weak, undefined-weak → 0) → apply each relocation with the
per-arch policy (`aarch64.rs`/`riscv64.rs`) → emit ehdr + two `PT_LOAD`s +
`PT_DYNAMIC` (with `R_*_RELATIVE` entries for absolute pointers) + section
table. The module doc in `link.rs` has the memory-layout diagram.

**Loader** (`load.rs`): parse phdrs → mmap `MAP_JIT` RW at a kernel-chosen base
→ copy `PT_LOAD` file bytes (BSS is already zero) → apply `R_*_RELATIVE` = add
the load bias → seal only the executable segment to RX → jump to `e_entry`
through a small stub that installs the guest stack. On Linux the kernel does
exactly this; for dynamic binaries `e_entry` is `ld.so`, which is the part we
replace with our own mini ld.so (`load_needed` + `Scope` + `relocate`).

**Syscalls**: guests are real Linux aarch64 code. The loader rewrites every
`svc #0` to `brk #0` and installs a SIGTRAP handler; the handler reads the
number from `x8` and args from `x0`-`x5` out of the interrupted `ucontext`,
translates Linux→Darwin (`write`→stdout, `brk`/`mmap`→a guest heap,
`exit_group`→`_exit`, ...), writes the result back into `x0`, skips the 4-byte
`brk`, and returns. No register convention is involved, so guest code is free
to use `x16`/`x17` (musl does, for its own tail calls — a `blr x16` trampoline
cannot work). The handler first checks the trap pc against the table of sites
we actually patched, so a guest's own `brk` (musl's `a_crash()` is literally
`brk #0`) is reported as a guest trap instead of being misread as a syscall.
The guest runs in a forked child so its exit status is reported like `waitpid`.

## Why ET_DYN and not ET_EXEC

XNU rejects `MAP_JIT|MAP_FIXED` with `EINVAL`, so executable memory is always
kernel-placed. A non-PIC `ET_EXEC` guest demands a specific address, so it can
be linked and inspected here but never run. Everything that executes must be
position-independent, which is also why the linker emits `R_*_RELATIVE` entries
and the loader has to add the bias.

## The 16 KiB page trap

Apple Silicon's VM page size is 16 KiB, not the 4 KiB the ELF format assumes,
and `mprotect` rounds every range up to it. So sealing the R-X segment to RX
also seals the first 16 KiB after it — if `.data` started only one 4 KiB ELF
page later, the guest's first store would fault with SIGBUS. The linker
therefore leaves a full `SEGMENT_ALIGN` (16 KiB) between the two `PT_LOAD`s, and
the loader refuses an image whose writable segment falls inside an RX seal
(`check_seal_ranges`) rather than failing mysteriously later.

**arm64 macOS JIT note**: `pthread_jit_write_protect_np(0)` before
`mmap(RW|MAP_JIT)`, write, then `mprotect(RX)` — same recipe as
`moos/wasm/jit.rs`. The entry stub gets its own JIT page because XNU allows only
one non-contiguous RX seal per JIT mapping.

## Use

```sh
./test.sh                     # cargo test: unit tests + lit/FileCheck suite
sh examples/build.sh          # build the example .o files
cold link  --arch aarch64 -o sum.elf examples/sum_aarch64.o
cold load  --arch aarch64 --run sum.elf     # prints "ok", reports exit 42
cold load  --arch riscv64 sum_rv.elf        # structural verify (no rv64 exec here)
cold inspect sum.elf                        # headers, phdrs, sections, dynamic,
                                            # symbols, relocations

# a real musl libc hello world (static-PIE, built in an alpine container):
cold load --arch aarch64 --run examples/hello_musl.elf
# guest argv + a filtered environment (--clear-env drops the host env):
cold load --arch aarch64 --run --clear-env --env FOO=bar examples/hello_musl.elf one two
```

## Files

```
lib.rs        crate root (moos-style: lib.rs + cli.rs)
cli.rs        the `cold` binary + the #[test] that drives the lit suite
arch.rs       Arch trait + ArchKind (the per-arch seam)
aarch64.rs    R_AARCH64_* relocations, svc/brk encodings, the entry stub
riscv64.rs    R_RISCV_* relocations
elf.rs        ELF64 types, parsing, serialization
link.rs       the linker
load.rs       the loader (incl. Linux syscall interception)
sys.rs        Darwin FFI: mmap/MAP_JIT/mprotect/signals/fork
tests/lit/    lit + FileCheck suite (run via `cargo test`)
examples/asm/ guest programs: sum_aarch64.s, sum_riscv64.rs, args/brk/badsys
examples/hello_musl.c + .elf  real static-PIE musl libc hello world
examples/sysroot/             Debian aarch64 glibc sysroot (for the .so work)
```

## Tests

`cargo test` runs the relocation-encoding unit tests and drives the
lit/FileCheck suite in `tests/lit/` using the LLVM build at
`~/dev/llvm-project/build/rel+deb/bin` (`llvm-lit`, `FileCheck`; override with
`COLD_LLVM_BIN`/`COLD_BIN`). One test links with the real `ld.lld -pie` and
runs that output through our loader as a cross-check; another runs the real
static-PIE musl hello world (`examples/hello_musl.elf`) and checks its
argc/argv/env output.

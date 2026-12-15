# cold — a tiny educational ELF linker + loader (aarch64 / rv64)

`cold` links relocatable ELF objects (`.o`) into a static-PIE executable (ET_DYN,
base 0) and loads/runs it on this macOS arm64 host. aarch64 guests run in-process (or
in a Hypervisor.framework VM); rv64 guests run on the in-tree `riscv64-sim` interpreter.
Linux-ABI syscalls are translated to Darwin; dynamic linking, threads, signals, futexes
and TLS are cold's own. Only external dependency: `clap`.

> ## Warning: in-process aarch64 execution is unsound on macOS
>
> Darwin reserves `x18` as its platform register and zeroes it on every return to
> user space — syscall, signal, *and preemption*. Linux aarch64 treats `x18` as an
> ordinary register and real binaries use it, so a value kept live in `x18` across a
> preemption is silently lost (a rare, random crash) — no save/restore around traps
> fixes it. The `com.apple.private.custom-x18-abi` entitlement that would permit it
> needs an Apple-issued provisioning profile.
>
> **Only use the in-process aarch64 path (`--backend native`, the default) if you can
> sign `cold` with that entitlement — otherwise treat it as a development tool.** The
> sound fix is `--backend hvf`; the rv64 interpreter is unaffected.

## Build and test

```sh
cargo build    # target/debug/cold (+ target/debug/cold-9p)
cargo test     # unit tests + the lit/FileCheck suite in tests/lit/
```

`cargo test` does not rebuild the binary — lit executes `target/debug/cold` — so build
first (for a private build set `CARGO_TARGET_DIR`/`COLD_BIN`). arm64 macOS only executes
`MAP_JIT` memory in a signed process (the lit driver signs itself), so to run a guest
by hand:

```sh
codesign -s - -f target/debug/cold                                  # plain
# --backend hvf also needs the hypervisor entitlement per build:
codesign -s - -f --entitlements "$(find target/debug/build -name hv.entitlements -print -quit)" target/debug/cold
```

The rv64 interpreter is behind the default-on `rv64` cargo feature; with
`--no-default-features` cold still links and inspects rv64 ELFs but cannot run them
and needs no submodule — don't test from a target dir built that way.

## Usage

```
cold link    --arch ARCH -o OUT.elf [--entry SYM] OBJ...
cold load    [--arch ARCH] [--run] [GUEST FLAGS] FILE.elf [ARGS...]
cold run     [GUEST FLAGS] FILE.elf [ARGS...]
cold inspect FILE.elf
cold-9p      [--root DIR | --layer SPEC...] [--unix PATH] [--tcp HOST:PORT] [--ready-file PATH]
```

`cold run` is `cold load --run` with the ISA from `e_machine` (an explicit `--arch` on
`load` is still checked against the header). Guest flags shared by `load` and `run`:

- `--sysroot DIR` — DT_NEEDED lookup, default follows the arch (`examples/sysroot`
  aarch64, `examples/sysroot-riscv64` rv64); `-L DIR` — extra library dir first.
- `--fs-mode passthrough|chroot|deny` + `--fs-root DIR` — legacy fs view (root defaults
  to the sysroot); `--layer SPEC` — layer stack, first = topmost; the two conflict.
- `--clear-env` + `--env K=V`, `--argv0 ARG`, `--inherit-fd GUEST=HOST`, `--guest-cwd DIR`;
  `--verbose N` (0 silent, 1 load report, 2 per-syscall; default 0 with `--run`, 1
  without); `--backend native|hvf` (in-process default, or Hypervisor VM).

`COLD_DEBUG=1` traces the loader and adds a register dump to the crash handler.
A running guest's exit status is cold's; a guest crash is `128 + signal` (Darwin's).

### Examples

```sh
cold link --arch aarch64 -o sum.elf tests/build/sum.o tests/build/shims.o
cold run sum.elf                          # prints "ok", exits 42
cold inspect sum.elf                      # headers, phdrs, sections, dynamic, symbols

# rv64 fixture (Rust source, needs an object first):
rustc --target riscv64gc-unknown-none-elf --crate-type bin --emit=obj -O \
      examples/asm/sum_riscv64.rs -o sum_rv.o
cold link --arch riscv64 -o sum_rv.elf sum_rv.o && cold run sum_rv.elf   # exits 42

# a real static-PIE musl hello world (aarch64), and its rv64 ET_EXEC twin:
cold run examples/hello_musl.elf
cold run --clear-env --env FOO=bar examples/hello_musl.elf one two
cold run examples/hello_musl_rv64.elf one two
```

### Layer filesystem and 9P

`--layer SPEC`, in stack order (first = topmost); with no `dir:`/`overlay:` base the
sysroot is appended at the bottom:

```
dir:PATH[:ro|:rw]          disk directory
overlay:BASE:RW            copy-on-write overlay (writes to RW, tombstones in .cold.meta.json)
proc                       synthetic /proc
9p:unix:SOCK[:ro|:rw]      9P2000.L over a unix socket
9p:tcp:HOST:PORT[:ro|:rw]  9P2000.L over TCP
```

```sh
cold run --layer overlay:/path/to/sysroot:/tmp/rw sum.elf   # writes land in /tmp/rw
cold run --layer proc --layer 9p:unix:/tmp/sock:rw sum.elf
cold run --fs-mode chroot --fs-root /path/to/root examples/hello_musl.elf
cold-9p --unix /tmp/sock --layer dir:/srv:ro                # serve /srv read-only
cold-9p --root /srv --tcp 127.0.0.1:0 --ready-file /tmp/r
```

`cold-9p` serves the same layer stack the guest side consumes.

## What is implemented

- **Arches**: aarch64 native in-process (SIGTRAP on rewritten `svc`/`brk`) or
  `--backend hvf`; rv64 interpreted; all above the `Mem` trait is shared.
- **Syscalls**: 88 Linux numbers in `runtime/syscall.rs`, translated Linux→Darwin (fd
  table, errno, `struct stat`, termios, ...).
- **Dynamic linking**: `PT_INTERP` replaced by cold's mini ld.so — `DT_NEEDED` chains,
  ifunc resolvers, versioning, glibc internals (`rtld.rs`); `dlopen` via `dlfcn_hook`
  (`RTLD_GLOBAL`/`NOLOAD`/unload refused).
- **Threads**: `clone`/`clone3` (thread-only), per-thread TLS via the `tpidr_el0`
  rewrite, clear-on-exit tid. rv64: none.
- **Signals & futexes**: `rt_sigaction`/`rt_sigprocmask`/`sigaltstack`/`kill`/`tgkill`
  (handlers run as guest code); futex wait/wake/requeue/bitset.
- **Memory**: guest `mmap`/`munmap`/`mprotect`; 4 KiB guest pages rounded to the host's
  16 KiB (the linker aligns the RW segment to 16 KiB so the RX seal can't reach it).
- **Identity/filesystem**: `getpid`/`getuid`/... and auxv ids report the host's; fd table
  over host fds or layer handles (`--fs-mode` or `--layer`).

A natively executed guest must be ET_DYN (XNU rejects `MAP_JIT|MAP_FIXED`); the
interpreter places the image itself, so an ET_EXEC rv64 guest runs at its link-time
addresses.

## Layout

Flat repo root, no `src/`: `lib.rs` (crate root), `cli.rs` (`cold`), `cold-9p.rs` (9P
server), `arch.rs` (per-ISA seam), `elf.rs`, `link.rs` (linker — module doc has the
layout diagram), `load.rs` (loader), `rtld.rs` (glibc offsets), `layer.rs`,
`procfs.rs`, `p9.rs`/`p9client.rs`/`p9server.rs`, `hvf/`, `runtime/` (trap handler +
syscall/signal/thread/dlopen + unit tests), `mem.rs`, `sys.rs` (Darwin FFI), `aarch64.rs`/
`riscv64.rs`, `tests/`, `examples/`, `riscv64-sim/`.

## Tests

`cargo test` runs the unit tests and drives `tests/lit/` with LLVM `llvm-lit` +
`FileCheck` (default `~/dev/llvm-project/build/rel+deb/bin`, overrides `COLD_LLVM_BIN` /
`COLD_BIN`). `make -C tests` builds fixtures into `tests/build/` (`%fixtures/<name>.elf`
in lit). The libc sysroots and busybox are not in the tree — `examples/` symlinks into
`~/dev/sysroots`; tests needing an optional one say `REQUIRES:` and skip. Lit files:

| files | covers |
|---|---|
| `link`, `link-negative`, `inspect`, `rv64-link` | linker (vs `ld.lld`, DT_RELR, weak, `.bss`), refusals, `inspect`, rv64 |
| `run`, `verbose`, `args` | `run`/`load --run`, ISA from header, sysroot default, auxv |
| `syscalls`, `fs`, `mmap`, `pipe-sigchld` | syscall translation, fd/path syscalls, mmap, poll/ioctl |
| `overlay`, `proc`, `p9` | layer stacks (copy-up, tombstones, EROFS), /proc, 9P |
| `signals`, `threads`, `futex`, `tls`, `pthreads` | handlers, clone, futex, TLS models, real pthreads |
| `glibc`, `dynamic`, `musl-*`, `init`, `dlopen` | glibc startup, `.so`, DT_NEEDED, versioning, initialisers, dlopen |
| `fork-exec`, `ash-host-exec`, `sysroot-bins`, `busybox-*` | execve, Debian arm64 coreutils/vim, busybox + `sh` |
| `rv64-run`, `hvf*` | rv64 interpreter (bss, dynamic, errno, ifunc, TLS, libc); `--backend hvf` (run, ifunc, signals, pthreads, fork/pipe, dlopen) |

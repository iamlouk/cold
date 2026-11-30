# r10 perf lane — measurement + report (no repo code changed)

Branch `r10-perf` @ `8bb30c3`, worktree `~/dev/review-20261130/perf`.
Host: macOS 27.2.0 arm64 (Apple Silicon). All numbers are **medians of 7 runs**
(`RUNS=7`), per-run spread was < 2 % on every syscall/io line (min/max captured
for sysbench and dl, see below). Reproduce with:

    RUNS=7 examples/bench/bench.sh examples/bench/results-<date>.txt

New files only (committed on the branch): `examples/bench/{sysbench.c,iobench.c,
hostio.c,dlbench.c,plug.c,tiny.c,fib_riscv64.rs,bench.sh,results-20261130.txt}`.
Bench artifacts build into the gitignored `tests/build/` as `bench_*`. Raw
results: `examples/bench/results-20261130.txt`. `cargo build && cargo test`
green (144 unit + 33 lit), clippy clean — no existing file was touched.

Method notes:

- sysbench is built `-static-pie`, so the *same binary* runs under cold
  (native + hvf) and natively on real Linux arm64 (podman `linux/arm64` alpine
  container) — the `linux` rows are a true Linux reference, not an estimate.
- Per-syscall numbers are measured inside the guest (clock_gettime around a
  fixed 100 000-iteration loop); loader numbers are wall-clock around `cold`
  itself, split as `inspect` (process+parse floor) / `load` (full load, no
  run) / `run` (load + guest execution).
- rv64 instructions/sec: the fib fixture's loop is exactly 5 instructions per
  iteration (hand-written asm), 20 M iterations = 1e8 instructions; wall time
  minus the loader-only `sum.elf` run.
- dlopen/dlsym bench is a glibc guest (`dlbench.c`) dlopening a freestanding
  plugin; 8 distinct plugin copies measure the fresh-load path.

## Raw medians (ns unless noted)

| bench | native | hvf | linux (podman) | host (macOS) |
|---|---|---|---|---|
| spin (empty loop) | 0 | 0 | 0 | — |
| `mrs tpidr_el0` | 1597–1613 | 0 | 0 | — |
| getpid | 3235 (3235–3279) | 971 (966–985) | 192 | — |
| gettid | 3263 | 963 | 172 | — |
| clock_gettime | 3269–3284 | 973 | 201 | — |
| write 64 B → /dev/null | 3941–3967 (3953–4012) | 1610–1630 | 189 | — |
| read 64 B ← /dev/null | 3537–3563 | 1241–1247 | 184 | — |
| futex WAKE | 3249–3261 | 956 | 198 | — |
| nanosleep(0) | 3710–3724 | 1406–1413 | 237 | — |
| io write 1 MiB ×64 (total ns) | 1 127 000 | 1 001 000 | — | 38 000 |
| io write 4 KiB ×16384 | 65 165 000 | 27 250 000 | — | 9 302 000 |
| io read 1 MiB ×64 | 4 412 000 | 4 215 000 | — | 2 197 000 |
| io read 4 KiB ×16384 | 64 184 000 | 26 328 000 | — | 6 721 000 |

Derived throughput (64 MiB moved per io bench): write 1 MiB — host 1.68e6 MiB/s
(/dev/null discard, i.e. pure syscall cost 0.59 µs/call), hvf 63 936, native
56 788 MiB/s (17.6 µs per 1 MiB write); read 1 MiB — host 29 131, hvf 15 184,
native 14 506 MiB/s; write 4 KiB — host 6 880, hvf 2 349, native 982 MiB/s;
read 4 KiB — host 9 522, hvf 2 431, native 997 MiB/s.

| loader (wall, ms) | inspect floor | load | run native | run hvf |
|---|---|---|---|---|
| tiny (static, 6 svc patched) | 4.45 | 4.36–4.51 | 4.46 | 4.85 |
| musl_static hello_musl.elf (18 svc, 6 tp) | 4.45 | 4.33–4.49 | 4.36 | 4.94 |
| busybox (247 svc, 28 tp) | 4.45 | 5.13 (native) / 4.62 (hvf) | 7.50 | 6.22 |
| glibc_dynamic hello_glibc.elf (3 images, 1351 relocs, 559 svc, 1507 tp) | 4.45 | 5.49 (native) / 5.19 (hvf) | 5.70 | 6.25 |
| rv64 glibc hello (3 images, 1462 relocs) | — | 5.10 | 5.18 (run) | — |

rv64 interpreter: fib 376.2 ms wall − sum 4.71 ms = **269 M instructions/sec**
(1e8 instructions). dlopen/dlsym (median, min–max): dlopen first 234 µs
(229–275) native / 241 µs hvf; dlopen fresh plugin 204 µs (191–299, n=56) /
207 µs; dlsym first-on-handle 167 µs (162–190) / 161 µs; dlsym handle loop
1 774 ns (1760–1867) / 1 049 ns; dlsym RTLD_DEFAULT 1 692 ns / 1 021 ns.

## Ranked overhead table

| # | overhead | measured (median of 7) | responsible code | estimated win | difficulty |
|---|---|---|---|---|---|
| 1 | **Per-syscall cost, native backend: ~3.2–4.0 µs vs 0.17–0.24 µs on real Linux (16–21x)**; ~1.6 µs of it is the extra sigreturn trampoline round trip (mrs trap handled inline costs 1.6 µs, full syscalls 3.2 µs) | getpid 3235 ns native vs 971 hvf vs 192 linux | `runtime/mod.rs:1802` trap_handler → `sys.rs:402` tramp_enter (copies the whole ucontext, rewrites pc/sp so the kernel sigreturns into the trampoline) → `runtime/mod.rs:1869` syscall_trampoline → `runtime/engine.rs:37` drive → `runtime/syscall.rs:1197` translate (runtime `Mutex`) → `runtime/mod.rs:1047` perform | answering pure-`Value` syscalls inline in the handler (like the mrs/DlCall arms already do) would roughly halve it: 3.2 → ~1.6 µs; 4 KiB guest write throughput 982 → ~1 900 MiB/s | medium (lock-in-signal-handler discipline already exists for dlfcn; blocking ops must stay on the trampoline) |
| 2 | **HVF per-syscall cost ~0.96–1.6 µs vs 0.19 µs Linux (5–8.5x)** — the default backend's syscall floor; dominates all small-IO guest workloads | getpid 971 ns, write64 1610 ns, hvf 4 KiB write 2 349 MiB/s vs host 6 880 | `hvf/mod.rs:491` run_vcpu loop → `hvf/mod.rs:404` handle_syscall_exit (reads ELR/ESR/frame through `lock_mem()` per exit) → engine.rs:37 drive → syscall.rs:1197 translate under the runtime lock | closing to ~0.3–0.5 µs would take 4 KiB guest IO from 2.4 to ~5–7 GB/s; absolute per-call win ~0.5–1 µs | high (VM exit itself is a fixed cost; the reducible part is per-exit memory reads + lock) |
| 3 | **Double copy through bounce buffers on read/write**: 1 MiB guest write costs 17.6 µs/call (vs 0.59 µs host) and read runs at ~half host throughput (14.5–15.2 vs 29.1 GB/s) | io rows above | write: `runtime/syscall.rs:1213-1224` `mem.bytes(...).to_vec()` under the lock → `mod.rs:1062` perform → `mod.rs:1289` commit; read: validate `syscall.rs:1266-1276`, bounce `vec![0; len]` `mod.rs:1052-1060`, copy back `mod.rs:1290-1296`; each `Mem::bytes` takes the MAPPINGS `RwLock` + binary search: `mem.rs:409/421` → `mem.rs:228` mapped_range_ok (`mem.rs:129`) | skipping the bounce on backends where guest memory is host-mapped (native HostMem, HVF identity window) could give ~1.5–2x on read (14.5 → ~29 GB/s) and ~17 µs → ~1 µs per 1 MiB write | medium-high (another guest thread can munmap mid-call — needs pinning/refcount; rv64 `Memory` must keep the copy) |
| 4 | **rv64 interpreter: 269 M instr/s, and `Inst::exec` clones the instruction enum on every execution** | fib 1e8 instr in 371 ms; hot loop: `riscv64-sim/rust/src/cpu.rs:184` step → `cpu.rs:402` exec_block → `insts.rs:946` `exec` → `execute_instruction(cpu, self.clone(), ...)` (`insts.rs:736`, giant match); decode is amortized (blocks cached, `cpu.rs:249` translate, `tbs.rs` HashMap) | removing the per-instruction clone + a tighter dispatch could plausibly give 1.3–2x (needs a `perf` run to size) | medium; **submodule is another lane's — report only** |
| 5 | **dlsym per-call cost is trap-bound, ~1.0 µs (hvf) / 1.7 µs (native), and `guest_str` re-locks MAPPINGS once per byte** | dlsym_handle 1049/1774 ns, dlsym_default 1021/1692 ns; first dlsym on a handle 161–167 µs (Scope rebuild, now cached per handle since `81f013a`) | `runtime/dlopen.rs:278` dl_sym → `dlopen.rs:96` guest_str (one `mem.bytes(at,1)` per byte → `mem.rs:228` under `mem.rs:129` RwLock) → `dlopen.rs:564` sym (cached `handle_scopes`/`next_scopes`, `Scope::build_over` `load.rs:1075` ~3700 hash inserts on first call) → `dlopen.rs:126` dispatch | reading the name with one range-validated `bytes()` call instead of per-byte: maybe 0.2–0.4 µs of the 1.0; scope caching already landed on this branch, so the old "~3700 inserts per dlsym" TODO(perf) is mostly resolved | low-medium |
| 6 | **Two-pass patch scans at load**: every exec segment is walked twice (svc then tpidr); native-vs-hvf `load` delta (only the native path patches) is ~0.5 ms on busybox (247 svc+28 tp patched, ~0.8 MB text), ~0.2–0.4 ms on the glibc trio (559+1507 patched) | phase table above (load native vs hvf, same floor) | `load.rs:1604-1631` patch_and_seal calls `aarch64.rs:287` patch_syscalls and `aarch64.rs:215` patch_thread_pointer, each scanning every 4-byte word of every exec load | merging into one walk (two match arms) halves the scan: ~0.1–0.25 ms per glibc-sized load | low |
| 7 | **Loader end-to-end is dominated by the ~4.4 ms host-process floor, not by cold's loader** (inspect of a tiny ELF alone costs 4.45 ms); cold's own loader work is ~0.1 ms (tiny/musl) to ~1.0 ms (glibc dynamic: 3 images, 1351 relocs, 2066 patch sites) | phase table | process startup + dyld (outside the repo) + `cli.rs`/`load.rs` load; per-image work in `load.rs:772` load_group | little to win in-repo at this scale; the patch-scan merge (#6) is the only loader-side item worth doing | — |
| 8 | **`mrs tpidr_el0` trap on native: 1.6 µs per TLS access** (1509 such sites in a glibc guest); free under HVF (register read in the VM, 0 ns) | mrs_tpidr 1597–1613 ns native, 0 hvf | `runtime/mod.rs:1818-1826` tpidr arm of trap_handler (lock-free `current_tp()` `mod.rs:1457` since `81f013a` — down from ~3.2 µs), sites rewritten by `aarch64.rs:215` patch_thread_pointer | native-only; the trapless native-symbol table (`runtime/native.rs:32`) already covers cross-image `pthread_self` (13 ns); extending it cannot cover libc-internal bare `mrs` sites (T1/T2/T3 were rejected) | high, previously decided against |

## Findings worth the parent's attention

- **HVF beats native on every syscall** (0.96 vs 3.24 µs getpid, 3.3x; write64
  1.61 vs 3.94 µs). The native SIGTRAP+trampoline path pays for a second kernel
  round trip (`sys.rs:402` tramp_enter) that HVF's EL1 vector does not. If
  native is kept only as the reference backend this matters less, but the
  dlfcn/mrs inline arms show the pattern already works in-handler.
- **dlsym scope rebuild is already cached on this branch** (`81f013a`,
  `runtime/dlopen.rs:561-587` `handle_scopes`/`next_scopes`): steady-state dlsym
  is ~1 µs (trap + lock + hash lookup), first-call-per-handle is ~165 µs. The
  memory file's "~3700 dynsyms per dlsym" TODO(perf) is stale for main+this
  branch.
- **Real debian-aarch64 coreutils do not load**: `cold run
  sysroots/debian-aarch64/usr/bin/true` fails with `error: <main>: dynsym index
  10 is out of range` (`load.rs:1405`, count from the DT_GNU_HASH walk in
  `load.rs:228-266`). Correctness bug, not perf — the "coreutils" loader row
  above uses the lit `hello_glibc.elf` (dynamic glibc, 3 images) instead.
- **Merged r10-loader lane broke `tests/Makefile`**: the `ELF += ...$(MUSL_DYN)`
  line was dropped, so `hello_musl_dyn.elf` is not built and `musl-dynamic.test`
  fails on a clean `cargo test`. I did not touch the Makefile (another lane owns
  it); building the artifact manually (`make -C tests build/hello_musl_dyn.elf`)
  makes the suite green in this worktree.

## Proposals for the parent (multiple choice)

1. **Inline fast-path syscalls in `trap_handler`** (answer `SysResult::Value`
   syscalls — getpid/gettid/clock_gettime/futex-WAKE — directly in the handler,
   like the existing mrs/DlCall arms; blocking ops keep the trampoline). Win:
   native syscall 3.2 → ~1.6 µs. Difficulty medium.
2. **Zero-copy read/write where guest memory is host-mapped** (native + HVF):
   validate the range once, then read/write directly into the guest buffer;
   keep the bounce only for the rv64 `Memory`. Needs munmap-during-IO protection
   (pin/refcount the mapping). Win: read ~2x, 1 MiB write 17.6 → ~1 µs.
   Difficulty medium-high.
3. **Merge the two patch scans into one pass** over each exec segment
   (`load.rs:1623-1624`). Win ~0.1–0.25 ms per glibc-sized load. Difficulty low.
4. **rv64 interpreter**: drop the per-instruction `Inst` clone
   (`insts.rs:946`) and profile with `perf` before any bigger dispatch rework.
   Report-only for this lane (submodule owned elsewhere). Difficulty medium.
5. **dlsym micro-fix**: read the symbol name with one validated `bytes()` call
   in `guest_str` (`dlopen.rs:96-115`) instead of one lock acquisition per byte.
   Win ~0.2–0.4 µs of the ~1 µs call. Difficulty low.
6. Do nothing on the loader floor: ~4.4 ms of every `cold run` is the host
   process itself (dyld + Rust startup), not cold's code — not actionable in
   this repo.

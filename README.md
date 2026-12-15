# cold — a tiny educational ELF linker + loader (aarch64 / rv64)

> ## Warning: in-process aarch64 execution is unsound on macOS
>
> Darwin reserves `x18` as its platform register and **zeroes it on every return
> to user space** — syscall, signal, *and preemption*. Linux aarch64 treats `x18`
> as an ordinary general-purpose register, and real binaries use it (busybox 102
> references, glibc 115, musl's `ld.so` 71). A guest that keeps a value live in
> `x18` across a preemption silently loses it, which surfaces as a rare, random
> crash. There is no fix available to a locally-signed binary: the
> `com.apple.private.custom-x18-abi` entitlement that would permit it is gated
> behind an Apple-issued provisioning profile, and AMFI kills any ad-hoc or
> self-signed binary that carries it.
>
> **Only use the in-process aarch64 path if you can sign `cold` with that
> entitlement.** The rv64 interpreter is unaffected. See "The x18 problem" below.

`cold` links relocatable ELF objects (`.o`) into a static-PIE executable
(ET_DYN, linked at base 0) and loads/runs it — in-process, on this macOS arm64
host. No x86 anywhere. The only external dependency is `clap` (CLI parsing);
the rv64 execution engine is the in-tree `riscv64-sim` submodule, built with
`default-features = false` so that cold supplies the ELF parser, the syscalls
and the CLI.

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
| run `DT_INIT` / ifuncs | | ✓ | | ✓ (native path; only when nothing else will) |
| build the stack: argc/argv/envp/auxv | ✓ | | | ✓ `build_initial_stack` |
| jump to `e_entry` | ✓ | | | ✓ `run_guest` |
| `printf`, `malloc`, `_start` | | | ✓ | (the guest's own libc) |
| `svc #0` → the host | ✓ | | | ✓ `trap_handler` |
| `open`/`read`/`write`/`fstat` on real files | ✓ | | | ✓ `Process`'s fd table |
| `dlopen` after start | | ✓ | | ✓ `install_dlfcn_hook` |

## Where to start reading

The files are roughly in dependency order, so each one mostly leans on the ones
above it. The exception is `load.rs` and `runtime/`, which import each other:
the loader builds the runtime, and the runtime's `dlopen` calls back into the
loader.

1. `elf.rs` — the data structures. Everything else is a walk over these; skim
   the types and come back when a field name puzzles you.
2. `arch.rs` — the seam. Read this early: it says what is per-ISA and, just as
   importantly, what is not.
3. `link.rs` — `.o` in, static-PIE out. Start at the module doc, which has the
   memory-layout diagram.
4. `load.rs` — the same image, mapped and run. Read `load()` top to bottom, then
   each function it calls in turn.
5. `rtld.rs` — the one part of the loader with an expiry date: glibc's internal
   layout. cold plays ld.so, so it has to fill in `_rtld_global`,
   `_rtld_global_ro`, `struct link_map`, the DTV slotinfo table and the
   `dlfcn_hook` table itself, at offsets read off glibc 2.36 aarch64. They live
   in one file so a glibc bump is one file's work.
6. `runtime/` — what happens once the guest is running. `mod.rs` is the hub: the
   two halves of the state, the trap handler, and the two ways to start a guest.
   It is split the way Linux splits it: `Process` holds what every thread shares
   (the `dlopen` state, the file descriptors, the heap, the signal actions, the
   futex table, the guest thread table) and `Thread` holds what each thread owns
   (the signal mask, the pending set, the alternate stack, the handler frame, the
   tid, the clear-on-exit word, the thread pointer, the register file it starts
   with). The rest is one file per concern: `syscall.rs` is the translation
   table, `signal.rs` the delivery path, `thread.rs` `clone` and the handover
   that lets `pthread_create` run outside a signal handler, `dlopen.rs` the
   `dlfcn` hook and its lock boundary, `native.rs` the guest-callable functions
   cold implements itself.
7. `aarch64.rs` / `riscv64.rs` — the per-arch bits, now that you know who calls
   them.
8. `mem.rs` — the one trait that separates "runs on the CPU" from "interpreted".
9. `sys.rs` — the Darwin FFI, for when you want to know what `mmap` really did.

**Ownership: the input side is borrowed, the output side is owned.** An `Object`
borrows its section names, symbol names and section bodies from the file it was
parsed out of, so `link` takes `&[Input]` — a name and a byte slice per object —
and allocates nothing but the image it emits. The loader cannot do that: its
state lives in a `static OnceLock<Mutex<Process>>`, so `Image`'s borrows have to be
`'static`, and `read_leaked` hands it the file bytes for the rest of the process.
That is not a workaround — the loader never unmaps anything either, so those
bytes were going to stay resident anyway.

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

**Two engines** (`mem.rs`): the loader never touches memory directly. It writes
through a `Mem` trait with two implementations, and that is the whole difference
between running a guest natively and interpreting it. `HostMem` is the process's
own address space: `alloc` is `mmap`, `seal_exec` is `mprotect`, and the loader
keeps a registry of the mappings it made so it can find the image again.
`impl Mem for Memory` is the rv64 interpreter's flat array, where `alloc` is a
bump pointer and `seal_exec` is a no-op because nothing is ever executed by the
CPU. Everything above the trait — phdr walking, relocation, TLS, the initialiser
list, the syscall table — is shared, so the two paths cannot drift apart. The one
thing that does not abstract is the syscall *mechanism*: a native guest traps
into a signal handler, an interpreted guest calls a Rust function. Both end up
in the same `translate` with the same Linux numbers.

**Initialisers** (`init_functions`): before `e_entry`, the loader calls each
image's `DT_INIT` and then its `DT_INIT_ARRAY` entries in ascending order, with
dependencies first — the order ld.so uses. They run from the entry stub rather
than from the loader because they are guest code: they may execute `svc`, so the
`svc` -> `brk` rewrite and the SIGTRAP handler must already be in place, and the
guest must already have a stack.

Only when nothing else will, though (`loader_runs_initialisers`). ld.so runs them
for a dynamic guest, and cold plays ld.so whenever there is a `PT_INTERP` to
stand in for; a static guest's own libc runs them from `__libc_start_main`. Only
a guest with neither — a freestanding image, like the ones cold's own linker
produces — depends on the loader. Running them for anyone else would run them
twice, so the rest are counted and left alone.

The rv64 interpreter runs them too: between `step()`s its register file is fully
reachable, so `call_interp_fn` points pc at the initialiser with a sentinel return
address (one past the flat memory, never fetched) and steps until the callee's
`ret` lands on it. The report says `initialisers: N` on both paths.

**Thread-local storage** (`setup_tls_region`): every module's `PT_TLS` segment
is copied into one region, and the main thread's pointer is set to its base. The
region is allocated even when no module has a `PT_TLS`: a Linux process always
has a thread pointer, and libc reaches `errno` through it at a *negative* offset
(musl's `__errno_location` is `TP - 0xa4`). With `TP = 0` a guest that never
touches TLS still faults on its first failed syscall — which is how that bug hid
behind a passing hello world and surfaced as a rare `SIGSEGV` at exit. The two
ways a guest reaches its TLS constrain placement differently. The main executable
uses the local-exec model, so the linker baked `st_value + gap` straight into its
instructions and its block must sit at exactly `gap`. A shared library cannot
use local-exec (its offset is unknown at link time), so it reaches its block
through an `R_*_TLS_TPREL64` dynamic relocation that the loader fills in, and
any offset congruent to its gap modulo its alignment works. The gap itself is
`2 * 8 + ((p_vaddr - 16) & (p_align - 1))` on aarch64 — the same formula lld
uses, so a guest linked by lld and loaded by cold agrees with one linked and
loaded by glibc.

That region is the *main* thread's. A `clone` child gets its own pointer from
`CLONE_SETTLS`, or inherits the parent's when the flag is absent, and a libc that
builds its own thread control block installs it with `msr tpidr_el0`, which cold
records rather than drops. So the pointer is per thread, and the guest reads it
through a trap rather than a register.

**Why the thread pointer is rewritten** (`aarch64::patch_thread_pointer`):
macOS reserves `TPIDR_EL0`. EL0 can write it, but the kernel restores its own
value on every context switch — preemption included, not just blocking syscalls.
A guest that reads it after being descheduled gets a small integer, which is why
the glibc crashes were nondeterministic and landed at different pcs across runs.
So cold patches the guest's code instead of trusting the register: every
`mrs x<rt>, tpidr_el0` becomes `brk #(0x500 + rt)` and every
`msr tpidr_el0, x<rt>` becomes `brk #(0x600 + rt)`. The trap names the register
in its immediate, and the handler moves the pointer between that register and the
calling thread's state — which is the only way to answer with a *per-thread*
value, since an immediate baked into the instruction would be the same for every
thread. `rt == 31` is `xzr`, which has no slot to write and no value to read, so
both forms become a `nop`.

The `msr` trap is what makes a static libc work. musl's `__init_tp` builds its
`struct pthread` in the image's own `PT_TLS` block and installs it with
`msr tpidr_el0`; dropping that write would leave the guest reading cold's block
while libc had filled in the image's, and the two would disagree about where
`pthread_self()` points.

Because the guest reads its thread pointer from a trap, it never needs the
register, and the entry stub deliberately leaves `TPIDR_EL0` alone. Writing it
would hand the guest's TLS block to any host code that runs while the guest is
stopped — and the SIGTRAP handler does run host code: `dlopen` allocates, and the
allocator's thread-locals would come from the guest. That bug was nondeterministic
and landed inside `_xzm_xzone_malloc_tiny`, because whether the guest's TLS block
happened to hold a plausible pointer depended on the layout.

The price is that every `mrs` is a signal-handler round trip that takes the
runtime lock, and glibc's `pthread_self` is one instruction. So `pthread_self`,
`getpid` and `gettid` are also offered as *native symbols* (`runtime/native.rs`):
`relocate` prefers cold's own implementation over another image's definition, and
the guest reaches it through a stub that **does not trap** — it loads the address
of a Rust shim from its own literal pool and tail-calls it, so the shim's `ret`
returns straight to the guest. `br`, not `blr`: `blr` would set x30 to the
instruction after it and the shim restores x30 on return, so a following `ret`
would jump to itself.

Only across images — glibc's internal calls compile to a bare `mrs` with no
symbol and no relocation, so they still take the trap. Measured with
`examples/guest/nativebench.c`: **13 ns per `pthread_self()` against 3200 ns per
`mrs tpidr_el0`**, a factor of 250. The 13 ns includes the PLT, the stub, the
tail call and the runtime mutex.

**Syscalls**: guests are real Linux aarch64 code. The loader rewrites every
`svc #0` to `brk #0x100` and installs a SIGTRAP handler; the handler reads the
number from `x8` and args from `x0`-`x5` out of the interrupted `ucontext`,
translates Linux→Darwin (`write`→the host descriptor behind the guest's,
`brk`→a guest heap, `mmap`→a real host mapping, `exit_group`→a `siglongjmp`
back to the loader, ...), writes the result back into `x0`, skips the 4-byte
`brk`, and returns. No register convention is involved, so guest code is free
to use `x16`/`x17` (musl does, for its own tail calls), which is why the syscall
is emulated from a SIGTRAP handler rather than a register-based trampoline. The
trap *immediate* says what the trap is, so the handler needs no table of patched
sites: `brk #0x100` is a syscall, `brk #0x200 + i` is entry `i` of the `dlfcn`
hook, `brk #0x300 + i` is cold's own implementation `i` of a guest symbol,
`brk #0x400` is a new thread's first instruction, `brk #0x500 + rt` and
`brk #0x600 + rt` are the thread-pointer read and write, and any other `brk` —
musl's `a_crash()` is literally `brk #0` — is reported as a guest trap instead of
being misread as a syscall. Encoding it in the instruction is what lets `dlopen`
patch more code after the guest has started.

**The guest's exit**: a signal handler cannot return to the loader — returning
resumes the interrupted instruction, which is guest code, and the guest is
running on the loader's own stack. So `exit_group` becomes `SysResult::Exit`, and
the handler `siglongjmp`s back to the frame that started the guest, which then
reports the code. A guest crash takes the same route with `128 + signal`, the
code a shell would report — and the signal number is *Darwin's*, not Linux's,
because cold is a host process reporting to a host shell: a guest that dies from
`SIGUSR1` exits 158 (`128 + 30`), not 138 (`128 + 10`). `sigsetjmp`/`siglongjmp`
rather than
`setjmp`/`longjmp` because the mask has to be restored: SIGTRAP is blocked while
its own handler runs, and a jump that left it blocked would stop the guest's next
`brk` from ever trapping. The exit code travels through a static, because
`siglongjmp`'s argument cannot be 0 and 0 is the most common guest exit code.

**File descriptors**: a guest fd is not a host fd. The runtime's fd table maps
the guest's numbers onto host descriptors or, in a `--layer` stack, open layer
handles, and 0/1/2 start as `dup`s of the host's own —
so a guest that closes 1 and reopens it as a file cannot take the loader's
diagnostics with it, and `close(1)` is harmless. The table is seeded once, by
`Process::seeded`, which is the only constructor the global ever uses — so there
is no "seeded yet" flag to check, and no accessor has to seed before it looks.
`openat`, `read`, `write`,
`writev`, `lseek`, `dup`, `dup3`, `close`, `fstat` and `newfstatat` all go
through it. Two things need translating rather than forwarding: `O_*` bits
(Darwin's share no value with Linux's) and `struct stat` (144 bytes on Darwin
with `st_birthtimespec` in the middle, 128 on Linux with `st_dev` and `st_ino`
first), so `write_stat` rebuilds it field by field. `errno` numbers differ too,
but only for a handful of the ones a file syscall can return, and `guest_errno`
names those.

**Identity**: `getpid`, `getuid`, `geteuid`, `getgid`, `getegid` and the auxv's
`AT_UID`/`AT_EUID`/`AT_GID`/`AT_EGID` report the host process's own. A made-up
number would make the guest disagree with the filesystem it is reading: `ls -l`
prints a file's real owner, so a guest that compares it against its own `getuid`
would see a mismatch that is not there.

**`ioctl`**: only the requests whose argument means the same thing on both
systems are forwarded — `TIOCGWINSZ` (a `struct winsize`, four `unsigned short`s
either way), `FIONREAD` and `FIONBIO` (a plain `int`), and `FIOCLEX`/`FIONCLEX`
(no argument at all). For those the request number is the only thing that needs
translating. `TCGETS`/`TCGETS2` are forwarded read-only: `struct termios` is 60
bytes on Linux and 72 on Darwin, the flag bits disagree (`ONLCR` 0x4 vs 0x2,
`IXON` 0x400 vs 0x200, `CS8` 0x30 vs 0x300), the baud rates are indices on one
side and rates on the other, and `c_cc`'s indices are in a different order, so
cold translates field by field into the guest's layout — which is what makes
`isatty()` work on a real tty. `TCSETS`/`TCSETSW`/`TCSETSF` stay refused: a
translated *write* could silently change the host terminal, and a half-translated
termios is worse than a refusal. Everything else is `ENOTTY`, which is what
Linux returns for a request the device does not support: a real answer, not a
placeholder.

**Guest mappings**: `mmap` honours `PROT_*`, `MAP_FIXED` and `MAP_ANONYMOUS`, and
`munmap`/`mprotect` are real. The registry in `mem.rs` follows them, so `contains`
keeps answering for exactly what is mapped — including across a `munmap` that
leaves a head and a tail, and a later `mmap` that fills the hole back in. A
file-backed mapping is mapped anonymous and filled from the descriptor, because a
flat address space has no way to map a file; `MAP_SHARED` is therefore treated as
`MAP_PRIVATE`, and a write to the mapping never reaches the file. `mprotect` is
where the two page sizes meet: the guest's page is 4 KiB and the host's is 16 KiB,
and Darwin refuses a range that is not a whole number of host pages, so cold
rounds out and says so — guest pages the guest did not name take the protection
too.

**Signals**: `rt_sigaction`, `rt_sigprocmask`, `sigaltstack`, `kill` and `tgkill`
are real. `tgkill`'s tgid is ignored — cold has one process, so the tid alone
addresses the target, and a guest that passes a tgid it made up still reaches the
thread it named. The loader does not call the guest's handler: it rewrites the
interrupted `ucontext` so the guest resumes *at* the handler, on the guest's own
stack, as ordinary guest code. That is what lets the handler return through
`rt_sigreturn` as a plain syscall — `lr` points at an eight-byte stub, `movz x8,
#139; brk #0x100`, and the trap restores the machine from the frame cold built.
The frame is cold's own layout, not Linux's `rt_sigframe`, and the `ucontext_t`
in it is a zeroed placeholder: a handler that dereferences it gets zeroes rather
than a fault.

Two paths reach `deliver`, and they are separate on purpose. A signal the guest
raises for *itself* arrives through `tgkill` with the target already in hand, so
the trap handler delivers it inline, before the guest resumes. One that arrives
from outside interrupts whatever the process was doing, and the host handler's
`ucontext` describes that — which is the guest only if the guest was running. If
it was inside a syscall, the context describes cold's own code on the alternate
stack, where there is no guest stack to build a frame on; the signal is parked in
a thread-local and delivered once the trap returns. It cannot wait for the runtime
lock instead: the lock is not reentrant, and the trap that was interrupted may
still hold it, so waiting would deadlock against the very thread the signal
interrupted.

The consequence of parking is that a signal aimed at a thread which is *not* in
guest code waits for that thread's next trap. A thread blocked in a host `read`
therefore takes the signal when the read returns, not while it is blocked — which
is what a real kernel would not do, and is the price of not being able to build a
frame from cold's own stack.

The lock is *not* held across a host call that can block. `read`, `write`,
`writev`, `openat`, `close`, `futex` and a cross-thread `tgkill` return a
`BlockingOp` from `translate` instead of performing the call, and the trap handler
drops the guard, performs it, and commits the result. That is what lets a second
guest thread make a syscall while the first is blocked. `tgkill` is there for a
different reason: the target's `guest_signal_handler` needs the lock to build the
frame, so signalling it while holding the lock would only park the signal until
that thread's next trap.

`SIGTRAP`, `SIGSEGV` and `SIGBUS` are refused with `EINVAL` rather than accepted
and never delivered — cold owns all three — and so are `SIGKILL` and `SIGSTOP`,
which no process can catch. `SIGTRAP` is never blockable, or the guest's next
`brk` would hang. `sigaltstack` is recorded but not used: cold's own handlers
already own the process's alternate stack.

The frame carries the interrupted `cpsr` as well as the registers, so a handler
returns to code whose condition flags are what they were. `SIG_IGN` and `SIG_DFL`
are not handlers: cold installs a discard for the first and the host's default
action for the second, so `raise` of an ignored signal does nothing and `raise`
of a defaulted one terminates, stops or is ignored exactly as the host would do
it. `SA_RESETHAND` resets the host handler too, or the next delivery would reach
cold's shim with no action to run.

The rv64 interpreter has none of this — it installs no host handler, so
`rt_sigaction` with a real handler is `ENOSYS` there rather than accepted and
silently never delivered.

## Guest threads

A guest thread is a host thread. `clone` and `clone3` are the only way to make
one, and only the thread case is supported: anything without `CLONE_VM`,
`CLONE_THREAD` and `CLONE_SIGHAND` is a process, which would need a second address
space, so it is `ENOSYS` rather than half-implemented. Everything outside the
flags cold implements is refused for the same reason — a guest asking for a
namespace or a tracer must not get a thread that pretends to be one. `CLONE_VFORK`
is refused because it means "block the parent until the child execs or exits", and
a child that is a thread in the parent's address space can never exec, so the
parent would block forever. `CLONE_DETACHED` is the one flag accepted and ignored:
Linux has treated it as a no-op since 2.6.16 and musl passes it on every
`pthread_create`, so refusing it would make musl report `EAGAIN` for a thread cold
could have created.

The rv64 interpreter has no threads at all: it has no signal handler to leave and
no way to run two harts, so `clone` is `ENOSYS` there.

The awkward part is that `clone` is emulated inside the SIGTRAP handler, and
`pthread_create` is not async-signal-safe. So the handler does not create the
thread: it `sigsetjmp`s its own frame, `siglongjmp`s back to `run_guest_body`,
which calls `pthread_create` in ordinary context, and then `siglongjmp`s forward
into the handler again, which returns and resumes the guest. That is why there are
two jump buffers per thread — `JUMP` targets the frame that called the guest, and
`JUMP_BACK` targets the handler. The guest stack is untouched throughout because
the handler runs on the alternate stack.

The child enters guest code through a two-instruction stub that traps, and the
trap handler installs the register file the parent had at `clone`. That is what
Linux gives a child: a copy of the parent's registers, with `x0` zeroed and `sp`
replaced by the stack the parent asked for. glibc's `clone` wrapper depends on it
— it passes the thread's start routine in `x0` and its argument in `x1` across the
`svc` and reads them back in the child. A stub cannot do the copy itself, because
restoring 31 registers needs a scratch register to branch through and every
register is one the guest owns; trapping hands the whole file to cold, which
writes it into the child's `ucontext` before the guest resumes.

`exit` ends one thread and `exit_group` ends the process. Only the main thread has
a frame that leads back to the report, so `exit_group` from a worker calls the
host's `_exit` instead — the report is lost, which is what the kernel would do
anyway. A guest whose main thread calls `exit` keeps running until its last thread
exits, so `run_guest` joins the rest before returning.

The main thread's tid is the process id, which is what Linux guarantees and what
makes `tgkill(getpid(), getpid(), sig)` the way a guest signals itself. `clone`
numbers the rest from 2. `gettid` therefore agrees with `getpid` for the main
thread and differs for a worker — a deviation from the "report the host's" rule
the identity syscalls otherwise follow, because `tgkill` has to be able to address
the number.

`CLONE_CHILD_CLEARTID` and `set_tid_address` are the same mechanism: the word is
cleared when the thread exits, which is what `pthread_join` waits on. The clear
and the `FUTEX_WAKE` are one step under the runtime lock, because a joiner that
saw the zero and then slept would never be woken.

**Thread-local storage is per thread.** `CLONE_SETTLS`'s argument becomes the
child's thread pointer, and a bare `clone` inherits the parent's; a libc that
installs its own with `msr tpidr_el0` is recorded rather than ignored. The guest
reads the pointer through the `mrs` trap, so each thread sees its own block. That
is what makes `pthread_create` work at all: glibc allocates a `struct pthread`,
builds the child's TLS block and passes it as `CLONE_SETTLS`, while musl maps the
stack and the TCB in one `mmap` and puts the TCB at the top. Both end at the same
`clone`, and nothing between `pthread_create` and that syscall is shared.

## How cold calls ifunc resolvers

`R_*_IRELATIVE` relocations (ifuncs) name a *resolver function* that must be
called to learn the real implementation's address. `apply_irelative` does
exactly that, in the same place ld.so does: after every other relocation (a
resolver may read relocated data) and before the initialisers (an initialiser
may call the resolved function). It is one of four places the loader runs guest
code outside the guest's own entry path — the others are `__libc_early_init`, the
initialisers and a signal handler — and it is unavoidable: an ifunc's address
*is* the return value of a function.

glibc's resolvers read `_rtld_global_ro.dl_hwcap` out of ld.so's data to pick a
CPU-specific implementation. That struct is zero here, which reads as "no
optional CPU features", so the resolvers return their generic implementations —
the correct answer for a loader that does no feature detection. A resolver that
returns 0 is a bug in the guest, and cold says so rather than storing a null
function pointer.

`__libc_early_init` is the other thing ld.so calls from `_dl_start`, and cold
calls it too (`call_libc_early_init`), for the same reason: it is the only thing
that fills in `__default_pthread_attr`, and a shared libc has no
`__pthread_initialize_minimal` to do it. Without it `pthread_create` computes a
zero-sized stack and trips glibc's own `assert (size != 0)`.

Resolvers only run under `--run`: `cold load` without it must not execute
anything.

## How cold implements dlopen

A guest's `dlopen` is not a syscall, so there is nothing to translate. libc's
`dlopen` is a thin wrapper: it loads `_rtld_global_ro._dlfcn_hook` and tail-calls
one entry of that table, falling back to "dynamic loading not supported" when the
field is NULL. ld.so's `_dl_start` fills the field in, and cold replaces
`_dl_start`, so cold fills it in itself (`install_dlfcn_hook`). The table is nine
pointers — `dlopen`, `dlclose`, `dlsym`, `dlvsym`, `dlerror`, `dladdr`,
`dladdr1`, `dlinfo`, `dlmopen` — and each points at a two-word stub, `brk #0x200
+ i` then `ret`. The stub is guest code the loader writes, so it reaches the
loader the same way a syscall does: by trapping. The trap immediate *is* the
table index, which is why the hook needs no separate dispatch table.

The work itself is the loader's, and it is the same work a `DT_NEEDED` library
gets: `Image::load`, `load_needed` for its own dependencies, `relocate` against a
scope, `patch_and_seal` for its `svc` sites, `init_functions`, `build_link_map`.
Two things differ. The scope is new rather than the global one — `RTLD_LOCAL`
means the library's symbols are visible to itself and its dependencies and to
nobody else, so no already-resolved binding can change — and the parts that run
guest code (ifunc resolvers, initialisers) are deferred until after the loader's
lock is released, because that code may itself call `dlopen`.

The loader's state therefore cannot stay a local in `load()`: it lives in a
`static OnceLock<Mutex<Process>>` that the trap handler reaches. The lock is never
held while guest code runs, and never across a host call that can block.

That deferred guest code runs *from inside* the SIGTRAP handler, which only works
because the handler is installed with `SA_NODEFER`. Without it the signal stays
blocked for the duration of its own handler, so the nested `brk` a `dlopen`ed
initialiser executes is never delivered and the thread spins on the faulting
instruction forever — no crash, no output, just a hang. The crash handlers
deliberately do not set it: a fault inside a fault handler should not re-enter.

What cold does not do, and says so rather than pretending:

- `RTLD_GLOBAL` and `RTLD_NOLOAD` are refused. The first would change the global
  scope under already-relocated images; the second needs a load-in-progress
  notion cold has no use for.
- `dlclose` never unloads. Unloading means removing symbols other libraries may
  have bound to, which is why real ld.so has `NODELETE` and per-object scope
  lists. cold takes the `NODELETE` answer for every library: the handle stays
  valid, the library stays mapped, and the guest sees success.
- `dlvsym`, `dlinfo` and `dlmopen` refuse with a `dlerror` message. `dladdr` and
  `dladdr1` return 0, which is the honest answer for "no object contains this
  address".
- A `dlopen`ed library with a `PT_TLS` is refused: its block would have to be
  placed relative to a thread pointer that is already fixed, and a
  general-dynamic library reaches it through a DTV cold does not build.
- A failed `dlopen` leaks the memory it mapped. The image list is rolled back, so
  a later `dlopen` cannot find a half-loaded group.

The rv64 interpreter has no `dlopen`: it installs no hook, so a guest's `dlopen`
takes libc's "not supported" path.

## Why a natively executed guest must be ET_DYN

XNU rejects `MAP_JIT|MAP_FIXED` with `EINVAL`, so executable memory is always
kernel-placed. A non-PIC `ET_EXEC` guest demands a specific address, so it can
be linked and inspected here but never run natively. Everything that executes on
the CPU must be position-independent, which is also why the linker emits
`R_*_RELATIVE` entries and the loader has to add the bias.

The interpreter has no such constraint: it places the image itself, so an
`ET_EXEC` rv64 guest runs at its link-time addresses, the way a kernel maps one.
That is why `examples/hello_musl_rv64.elf` is `ET_EXEC` and the aarch64 fixture
is `ET_DYN`.

## The x18 problem

Darwin and Linux disagree about `x18`. On Linux aarch64 it is an ordinary
general-purpose register; on Darwin it is the *platform register*, owned by the
kernel, which zeroes it on every return to user space. Measured on this host:

| what | result |
|---|---|
| `mov x18, 0x1234…` then `raise(SIGUSR1)` | live `x18` in the handler = 0 |
| the same value read from `uc->uc_mcontext->__ss.__x[18]` | correct |
| `x18` after the handler returns | 0 |
| `x18` after a plain `write(1, "", 0)` | 0 |
| `x18` after a syscall-free spin, 200 K / 2 M / 20 M iterations | 4 / 59 / 220 of 300 lost |

The last row is the one that matters: the loss rate is linear in runtime with no
syscall and no signal in the loop, which is preemption. So no save/restore around
traps can fix this — the corruption does not happen at the trap.

`x18` is the *only* register affected. A probe that set every GPR, all 32 FP
registers and NZCV to distinct values found that everything else survives
preemption and signals, and that the syscall-row changes (`x0`, `x1`, `x16`,
NZCV) are ordinary ABI scratch that cold overwrites when it restores the guest's
register file. `tpidr_el0` is also lost on preemption, but cold already
intercepts both `mrs` and `msr` for it.

Why it cannot be worked around in-process:

- **No free register to move `x18` into.** Real binaries use all 31, and swapping
  `x18` with any other register just moves the corruption there, because the
  kernel preserves all the others.
- **The value must live in memory**, since only memory survives preemption — and
  addressing memory needs a register that survives preemption, which is the same
  problem one level down.
- **The entitlement is unreachable.** `com.apple.private.custom-x18-abi` is what
  Rosetta and CrossOver use. Ad-hoc signing with it gets the process SIGKILLed at
  exec (AMFI `-424`, "adhoc signed but contains restricted entitlements"); a
  self-signed certificate gets `-413`, "No matching profile found". It needs an
  Apple-issued provisioning profile.

How rare is it in practice? A preemption must land inside a live window of 1-3
instructions out of a ~10 ms slice, so roughly 1e-5 per second of guest runtime.
That is why the test suite and busybox pass. It is latent, not absent, and a
long-running guest will eventually hit it.

The fix that exists is the Hypervisor.framework backend (`--backend hvf`, `hvf/`),
which runs the guest at EL0 in a cold-managed VM where `x18` is an ordinary
register again; it needs the hypervisor entitlement (see "Build and test"). The
in-process path is still the default, and without the x18 entitlement it is
unsound — treat it as a development tool.

## The 16 KiB page trap

Apple Silicon's VM page size is 16 KiB, not the 4 KiB the ELF format assumes,
and `mprotect` rounds every range up to it. So sealing the R-X segment to RX
also seals the first 16 KiB after it — if `.data` started only one 4 KiB ELF
page later, the guest's first store would fault with SIGBUS. The linker
therefore starts the RW segment on a `SEGMENT_ALIGN` (16 KiB) boundary, so the
seal can never reach into it, and the loader refuses an image whose writable
segment falls inside an RX seal (`check_seal_ranges`) rather than failing
mysteriously later.

**arm64 macOS JIT note**: `pthread_jit_write_protect_np(0)` before
`mmap(RW|MAP_JIT)`, write, then `mprotect(RX)`. The entry stub gets its own JIT
page because XNU allows only one non-contiguous RX seal per JIT mapping.

## Build and test

```sh
cargo build                   # target/debug/cold
cargo test                    # unit tests + the lit/FileCheck suite
```

`cargo test` does **not** rebuild the binary, and the lit suite executes
`target/debug/cold` rather than a fresh copy — so always `cargo build` first, or
you are testing the last build. To keep a private build (useful when several
people share the checkout), set both knobs:

```sh
export CARGO_TARGET_DIR=/tmp/cold
export COLD_BIN=/tmp/cold/debug/cold
cargo build && cargo test
```

The rv64 interpreter is behind the default-on `rv64` cargo feature. Built with
`--no-default-features`, cold still links and inspects rv64 ELFs but cannot run
them, and the `riscv64-sim` submodule is not needed. Do not build that way into
a target dir you also test from: it overwrites the binary and every rv64 test
then fails with "built without the rv64 feature".

Running a guest by hand needs the binary signed, because arm64 macOS only
executes `MAP_JIT` memory in a signed process (the lit driver signs it itself):

```sh
codesign -s - -f target/debug/cold
```

`--backend hvf` additionally needs the `com.apple.security.hypervisor`
entitlement or `hv_vm_create` returns `HV_DENIED`. build.rs embeds it as the
`__TEXT,__entitlements` section and writes the plist to `OUT_DIR`, but the
ad-hoc signature must still name it once per build (the lit driver does):

```sh
codesign -s - -f --entitlements "$(find target/debug/build -name hv.entitlements -print -quit)" target/debug/cold
```

`--verbose N` says how much cold reports: 0 nothing, 1 the load report, 2 a line
per syscall naming it and saying whether it was trapped or answered by one of
cold's own symbols. Running a guest is silent by default and exits with the
guest's status; a load that does not run defaults to 1, because the report is its
whole output. `COLD_DEBUG=1` traces the loader and adds a register dump to the
`SIGSEGV`/`SIGBUS` handler. The handlers themselves are always installed, because
a guest crash has to report `128 + signal` either way.

## Use

```sh
./test.sh                     # same as `cargo test`
make -C tests                 # builds every guest fixture into tests/build/
cold link  --arch aarch64 -o sum.elf tests/build/sum.o tests/build/shims.o
cold load  --arch aarch64 --run sum.elf     # prints "ok", exits 42
cold inspect sum.elf                        # headers, phdrs, sections, dynamic,
                                            # symbols, relocations

# the rv64 fixture is Rust source, so it needs an object first:
rustc --target riscv64gc-unknown-none-elf --crate-type bin --emit=obj -O \
      examples/asm/sum_riscv64.rs -o sum_rv.o
cold link  --arch riscv64 -o sum_rv.elf sum_rv.o
cold load  --arch riscv64 --run sum_rv.elf  # interpreted, exits 42

# a real musl libc hello world (static-PIE, built in an alpine container):
cold load --arch aarch64 --run examples/hello_musl.elf
# guest argv + a filtered environment (--clear-env drops the host env):
cold load --arch aarch64 --run --clear-env --env FOO=bar examples/hello_musl.elf one two

# the same C source, for rv64, on the interpreter:
cold load --arch riscv64 --run examples/hello_musl_rv64.elf one two
```

`cold run` is `cold load --run` with the ISA taken from `e_machine`, so the
arch never has to be repeated — the header already says it. The sysroot default
follows the arch too, so a dynamic guest needs no flags either:

```sh
cold run examples/hello_musl_rv64.elf one two   # riscv64, from the header
cold run sum.elf                                # aarch64, from the header
```

`--arch` still exists on `load` and is still checked: an explicit arch that
disagrees with the header is an error rather than a silent override.

The guest's filesystem is either the legacy view — `--fs-mode
passthrough|chroot|deny` with `--fs-root DIR` (default passthrough) — or a
`--layer` stack (repeatable, first = topmost; the two conflict). `cold-9p`
serves a stack over 9P2000.L:

```sh
cold run --fs-mode chroot --fs-root /path/to/root examples/hello_musl.elf
cold run --layer overlay:/path/to/sysroot:/tmp/rw sum.elf   # writes land in /tmp/rw
cold run --layer proc --layer 9p:unix:/tmp/sock:rw sum.elf
cold-9p --unix /tmp/sock --layer dir:/srv:ro                # serve /srv read-only
```

## Files

```
lib.rs        crate root (lib.rs + cli.rs, no src/)
cli.rs        the `cold` binary + the two #[test]s that drive the lit suite and
              the aarch64-only build
arch.rs       Arch trait + ArchKind (the per-arch seam)
aarch64.rs    R_AARCH64_* relocations, svc/brk encodings, the thread-pointer
              rewrite, the entry and thread stubs
riscv64.rs    R_RISCV_* relocations
elf.rs        ELF64 types, parsing (borrowing), serialization
link.rs       the linker
load.rs       the loader: ELF in, image mapped and relocated
rtld.rs       glibc's internal layout: _rtld_global(_ro), link_map, slotinfo,
              dlfcn_hook — every hardcoded offset in one file
layer.rs      the layer-based filesystem: the Layer trait, LayerStack, disk
              layers, .cold.meta.json tombstones, the --layer spec parser
procfs.rs     the synthetic /proc layer (`--layer proc`)
p9.rs         the pure 9P2000.L wire codec (encode/decode, no I/O)
p9client.rs   the 9P2000.L client as a Layer (unix socket / TCP), wired to the
              `9p:unix:`/`9p:tcp:` --layer specs
p9server.rs   the sync 9P2000.L server core, generic over Layer (a LayerStack
              can be served), unix + TCP accept loops
cold-9p.rs    the `cold-9p` binary: serve a layer stack over 9P2000.L
hvf/          the Hypervisor.framework backend: VM, vCPU, guest memory, regs
runtime/      what runs after: the trap handler and the two halves of the state
              (mod.rs), the syscall table (syscall.rs) and its engine seam
              (engine.rs), the guest's register file (regs.rs), signal delivery
              (signal.rs), clone and the thread handover (thread.rs), dlopen
              (dlopen.rs), cold's own guest-callable symbols (native.rs), the
              fs view (fs.rs: FsView = legacy --fs-mode/--fs-root or a --layer
              stack), the syscall name table (sysnames.rs), and the unit tests
              (tests.rs)
mem.rs        the Mem trait: the process's address space vs the interpreter's
sys.rs        Darwin FFI: mmap/MAP_JIT/mprotect/signals/sigsetjmp/fd I/O
tests/lit/    lit + FileCheck suite (run via `cargo test`)
tests/Makefile builds every guest fixture into tests/build/; lit reaches them
              as %fixtures/<name>.elf
examples/guest/ freestanding C guest programs (sum, args, brk, badsys, badptr,
              bss, align, tp, threads, threads3, threadsig, tgkill, settid,
              clonerefuse, clonenested, clonesettls, clonedetached, wx, sigfatal,
              init, dtinit, main, lib, weak, weaklib, libfoo, initlib, initmain,
              dynmain, nativemain, libnative, futexwait, futexeagain,
              futextimeout, futexjoin, futexrequeue, futexbitset, poll, statx,
              fsops, syscalls) plus guest.h, the syscall/constant header they share
examples/guest/shims_aarch64.s
              the two things C cannot express: `_start` (a C prologue moves sp
              before argc/argv can be read) and `clone` (the child resumes in
              the caller's frame on a different stack)
examples/asm/ the fixtures that must stay assembly: cloneregs (observes
              inherited registers across a svc), weakabs (a weak absolute
              symbol), glibcstart (libc's entry shim); rv64 in .rs (sum, bss,
              weak, weaklib, lib, libfoo, main, dynmain, trap, tls, tlslib,
              tlsuser, errno, ifunc, badsys)
examples/tls.c + tlslib.c + tlsuser.c   thread-local storage, both models
examples/tlsclobber.c + tlsspin.c       the TPIDR_EL0 rewrite, two ways
examples/tlshidden.c + tlshiddenuser.c  a hidden __thread var (TPREL64, sym 0)
examples/tlsifunc.c + tlsifunclib.c + tlsifuncuser.c
                                        an ifunc whose resolver reads TLS
examples/ifunc.c + ifuncuser.c          an ifunc the linker cannot fold
examples/ifuncnull.c                    a resolver that returns 0 (refused)
examples/relr.c                         DT_RELR bitmap relocations
examples/identity.c                     getpid/getuid/getgid report the host's
examples/ioctl.c                        the forwarded requests, ENOTTY for the rest
examples/crash.c                        a faulting guest, reported as 128 + signal
examples/signal.c                       a guest installing its own handlers
examples/signal-external.c              a signal from outside the process
examples/sigaltstack.c                  sigaltstack round-trips
examples/fileio.c                       open/read/write/lseek/fstat/dup/close
examples/guestmmap.c                    mmap/mprotect/MAP_FIXED/munmap, and a
                                        file-backed mapping
examples/chainfoo.c + chainbar.c + chainmain.c
                                        a DT_NEEDED chain, two libraries deep
examples/verlib.c + verold.c + vermain.c
                                        symbol versioning (DT_VERSYM/DT_VERNEED)
examples/dlopenmain.c + dlopenplug.c    dlopen/dlsym/dlclose/dlerror at runtime
examples/dlopenchain.c + dlopenchainlib.c
                                        a dlopen'd library with its own DT_NEEDED
examples/dlopenplugtls.c                a dlopen'd library with PT_TLS (refused)
examples/dlopenrefuse.c                 every dlopen mode cold refuses
examples/hello_musl.c + .elf  real static-PIE musl libc hello world (aarch64)
examples/hello_glibc.c        the same through glibc's __libc_start_main
examples/hello_musl_rv64.elf  the same source, static ET_EXEC, for the interpreter
examples/pthreads.c           pthread_create/pthread_join through glibc
examples/pthreads_musl.c + .elf  the same through musl, prebuilt
examples/sysroot              symlink into ~/dev/sysroots/glibc-aarch64 (see Tests)
examples/sysroot-riscv64      symlink into ~/dev/sysroots/glibc-riscv64
examples/sysroot-alpine       symlink into ~/dev/sysroots/alpine-aarch64 (musl)
examples/busybox              symlink into ~/dev/sysroots/busybox
riscv64-sim/                  submodule: the rv64 interpreter, embedded
```

## Tests

`cargo test` runs the unit tests and drives the lit/FileCheck suite in
`tests/lit/` using the LLVM build at `~/dev/llvm-project/build/rel+deb/bin`
(`llvm-lit`, `FileCheck`; override with `COLD_LLVM_BIN`/`COLD_BIN`).

The libc sysroots and the busybox binary are **not** in the tree: they are
megabytes of someone else's build output, and `examples/` holds a relative
symlink into `~/dev/sysroots` for each. `tests/fetch-sysroots.sh` rebuilds the
libc trees from a container image (Debian for aarch64, Ubuntu 22.04 for
riscv64, which needs qemu in the engine, Alpine for the musl one); busybox comes
from any static build. A checkout without the two glibc trees fails at lit
configuration rather than one test at a time. A test that needs an optional one
says `REQUIRES: <name>` and lit skips it when the link does not resolve; busybox
and `sysroot-alpine` are the optional ones. busybox is a static musl PIE from
Alpine (`apk add busybox-static`, then copy `/bin/busybox.static`).

The Alpine tree is what `tests/Makefile` links the musl fixtures against, so
they are rebuilt from source instead of frozen as binaries. It carries musl's
`rcrt1.o` (static-PIE crt) and `libgcc.a`, which is not optional: musl's
`vfprintf` calls the 128-bit float helpers.

One file per mechanism, not one per assertion: a failure names the mechanism,
and the `; ---- name ----` markers inside say which case broke. Each block keeps
its own FileCheck prefix, so its RUN lines stay independent.

| File | What it covers |
| --- | --- |
| `link` | `cold link` itself: one object, several, a cross-check against `ld.lld`, `DT_RELR` bitmaps, weak and absolute symbols, `.bss`, alignment |
| `link-negative` | the inputs the linker must refuse, and the malformed ELFs `cold inspect` must survive |
| `inspect` | `cold inspect` on an object and on a linked image |
| `run` | `cold run` and `cold load --run`, the ISA from the header, the sysroot default |
| `verbose` | silent by default, the guest's status as cold's, and the two trace levels |
| `args` | the initial stack: `argc`/`argv`/`envp`/auxv, a huge environment refused, and the host's pid and ids reported to the guest |
| `syscalls` | `rseq` and `madvise` (what glibc's startup needs), the `mprotect` widening, the clock ids, `poll`, `ioctl` (forwarded requests, `ENOTTY` for the rest), an unknown number, a bad pointer, and a guest `brk` reported as a trap |
| `fs` | the descriptor table on real files: `openat`/`read`/`write`/`lseek`/`fstat`/`dup`/`close`, the path syscalls, `statx`/`AT_NO_AUTOMOUNT`, and read-only `TCGETS` off a tty and under a pty |
| `overlay` | the `--layer` stack: `overlay:BASE:RW` mutations routed to the upper (copy-up of base-only files), tombstones in `.cold.meta.json`, cross-layer rename, first-hit `getdents64`, confinement, EROFS on a read-only stack, the CLI conflicts |
| `proc` | `--layer proc`: the synthetic /proc layer over a disk layer — generated `/proc/version`/`uptime`/`self/cmdline`, table-driven `stat`/`getdents64`, EROFS on a read-only stack, no `/proc` at all without the layer |
| `p9` | 9P2000.L end to end: `cold-9p` serving a tree (or an overlay) over unix and TCP, guest reads/writes/mutations through the `9p:unix:`/`9p:tcp:` layers, RO refused on both the client and the server side |
| `sysroot-bins` | the real Debian arm64 binaries chrooted into a copy of the sysroot: the PIEs load past the dynsym gap, the coreutils run to completion natively (statx/TCGETS trace), the binutils as→nm→ld→objdump/readelf pipeline, and wc/cat/ls/grep/sed/sort/tar/vim.tiny under hvf too |
| `mmap` | `mmap`/`mprotect`/`MAP_FIXED`/`munmap`, and `PROT_EXEC` refused with `EPERM` and a warning |
| `signals` | a handler runs and the guest carries on; `oldact`; `kill(getpid())`; `SA_RESETHAND`; the action's own `sa_mask`; `SA_SIGINFO`; `SIG_IGN`/`SIG_DFL`; block and unblock; the signals cold refuses; a signal from outside the process, both in guest code and mid-syscall; `sigaltstack`; a signal with no handler taking its default action (`128 + the Darwin number`); a faulting guest |
| `threads` | `clone` and `clone3`, the child's `x0 == 0` and inherited registers, `CLONE_CHILD_CLEARTID`, `CLONE_CHILD_SETTID`, `CLONE_DETACHED`, `CLONE_SETTLS`, `set_tid_address`, `tgkill`, a thread cloning a thread, every shape cold refuses, and a fault on a worker killing the process |
| `futex` | `FUTEX_WAIT`/`WAKE`, a word that is not the expected value, a relative and a zero timeout, `pthread_join`'s wait, `FUTEX_CMP_REQUEUE`, `WAIT_BITSET`/`WAKE_BITSET`, and `WAKE_OP` |
| `tls` | local-exec, a library's `TPREL64`, a hidden variable, the thread pointer, the `TPIDR_EL0` rewrite, preemption, and TLS in a library with an ifunc resolver that reads it |
| `pthreads` | a real glibc `pthread_create`/`pthread_join` with a `__thread` variable each thread sees its own copy of; the same through musl; cold's own `pthread_self`/`getpid`/`gettid` winning over another image's definitions; and the trampoline's register discipline |
| `glibc` | `hello_glibc` through `__libc_start_main`, an ifunc the linker cannot fold, and a static-PIE musl hello world |
| `dynamic` | a freestanding `.so` and its PLT, `DT_NEEDED` two deep, `DT_VERSYM`/`DT_VERNEED`, `-L` before the sysroot, and the `mprotect` round-out warning |
| `init` | `.init_array`, `DT_INIT`, and the order across images |
| `dlopen` | load, `dlsym`, call, `dlerror`, `dlclose`, a missing library, a library with its own `DT_NEEDED`, the `RTLD_LOCAL` scope, a handle for a library already loaded, and every mode cold refuses |
| `fork-exec` | `fork`/`vfork`/`clone3`-as-process, `execve` re-execing cold, a pipe across the exec, and a failed exec |
| `rv64-link` | the same linker cases on the interpreter's ISA, plus `link-load-rv64` |
| `rv64-run` | the interpreter: `.bss`, dynamic linking with its initialisers run, errno, a guest trap, ifunc, TLS, the thread pointer, an unknown syscall, and the two libc hello worlds |
| `hvf-ifunc` | ifunc resolvers under `--backend hvf`: IRELATIVE in the executable and an STT_GNU_IFUNC reached through JUMP_SLOT/GLOB_DAT in a library |
| `busybox-fs` | busybox under `--fs-mode chroot` and `deny`: `cat`, `ls`, `pwd`, symlinks, `..` escapes, `find`, `cd` |
| `busybox-tools` | the applets over the syscall layer: `cp`, `mv`, `ln -s`, `find`, `tar`, `gzip`, `chmod`, `touch` |
| `busybox-sh` | `sh` itself: the grammar, expansion, redirection, the exit status, and running another program through `fork` + `execve` |

Unit tests cover the pure functions the loader and linker depend on: relocation
encoding per arch, the `svc` -> `brk` rewrite, the `mrs`/`msr` thread-pointer
rewrite and the `brk` immediate slices it shares with the other trap kinds, the
entry and thread stubs' instruction and literal encoding, the aarch64 TLS gap
formula (checked against what lld emits), the linker's section bucketing and
symbol resolution, the `struct link_map` offsets glibc reads, the `clone` flag
and `CLONE_SETTLS` rules, and the signal machinery — the kernel `struct
sigaction` layout, the handler frame `deliver` builds and `sigreturn` reads back,
the pending/blocked mask arithmetic, and the overflow guards on the values that
come out of a file.

One test is not a unit test and not a lit test: `aarch64_only_build` builds cold
with `--no-default-features` in its own target dir and checks the result still
runs an aarch64 guest and refuses an rv64 one by name. That configuration — no
submodule, no interpreter — is what an embedder uses, and it was broken for a
whole commit because nothing built it.

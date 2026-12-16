# Builds every guest fixture the lit suite needs, into tests/build/.
#
# `cargo test` runs this first (see the `lit_suite` test in cli.rs), so it stays
# the single entry point; `make -C tests` is for iterating on one fixture. Lit
# reaches the output as `%fixtures/<name>.elf`.
#
# Three kinds of fixture:
#
#   freestanding  no libc, no start files. `examples/guest/*.c` plus the shared
#                 `shims_aarch64.s` (the entry point and `clone`, the two things
#                 C cannot express). This is the default for a new fixture.
#   asm           the few that must be assembly: `cloneregs` observes *inherited*
#                 registers across a `svc`, `weakabs` needs a weak absolute
#                 symbol, `glibcstart` is libc's entry shim.
#   libc          linked against the Debian aarch64 sysroot, with `glibcstart` as
#                 the entry point so cold plays ld.so.
#
# rv64 fixtures are built by their lit tests: they need the llc/rustc pipeline
# and the rv64 sysroot, and lit already carries those substitutions.
#
# The rules are static pattern rules over explicit name lists rather than plain
# pattern rules. `sum`, `args` and `bss` have both a `.c` guest fixture and a `.s`
# linker-input fixture, and a plain `%.elf` rule would silently pick whichever
# prerequisite happened to exist.

BUILD := build
EXAMPLES := ../examples
GUEST := $(EXAMPLES)/guest
ASM := $(EXAMPLES)/asm
SYSROOT := $(EXAMPLES)/sysroot

CLANG := clang
TARGET := --target=aarch64-linux-gnu
LINK := $(CLANG) $(TARGET) -fuse-ld=lld

# Freestanding: no libc, no start files, no builtins (a `-ffreestanding` compile
# must not turn a byte loop into a `memcpy` call).
FREE := -nostdlib -ffreestanding -fno-stack-protector -fno-asynchronous-unwind-tables -O1 -I $(GUEST)
SHIMS := $(GUEST)/shims_aarch64.s

# A freestanding shared library: PIC, no libc, no start files.
SO_FLAGS := -O1 -fPIC -fuse-ld=lld -shared -nostdlib

# libc: the sysroot's headers and libc, with `glibcstart` as `_start`.
SYSINC := -isystem $(SYSROOT)/usr/include -isystem $(SYSROOT)/usr/include/aarch64-linux-gnu
LIBC := -O1 -fuse-ld=lld -pie -nostartfiles -nodefaultlibs $(SYSINC) -L$(SYSROOT)/lib -lc
GLIBCSTART := $(ASM)/glibcstart_aarch64.s

# musl: the Alpine sysroot, static-PIE. `rcrt1.o` is musl's static-PIE crt, and
# `libgcc.a` is not optional — musl's `vfprintf` calls the 128-bit float
# helpers. This sysroot is optional, so without it these fixtures are not built
# and the tests that need them are skipped by `REQUIRES: sysroot-alpine`.
MUSLROOT := $(EXAMPLES)/sysroot-alpine
MUSL := -O1 -fuse-ld=lld -static-pie -nostdlib -isystem $(MUSLROOT)/usr/include -L$(MUSLROOT)/lib
MUSL_CRT := $(MUSLROOT)/lib/rcrt1.o $(MUSLROOT)/lib/crti.o
MUSL_CRT_END := $(MUSLROOT)/lib/crtn.o
ifneq ($(wildcard $(MUSLROOT)/lib/libc.a),)
MUSL_C := hello_musl pthreads_musl
MUSL_DYN := hello_musl_dyn
endif

# Freestanding C fixtures that are complete programs: linked with the shims.
FREE_EXE := sum args brk badsys badptr bss align tp \
            threads threads3 threadsig tgkill settid \
            clonerefuse clonenested clonesettls clonedetached clonesettid \
            crashthread wx sigfatal init dtinit partialfix pageshare exitrace \
            futexwait futexeagain futextimeout futexjoin futexrequeue \
            futexbitset futexwakeop futexpi syscalls clocks sysinfo robustlist \
            fsops timesys poll nosys statx fork exec execchild execwriter execpipe execfail
# `exmap` maps its own .elf file; cold's loader needs a full host page (16 KiB)
# between the RX and RW segments, so link it with that max-page-size (the
# default 64 KiB puts segments past the file's end).
PAGE4K_EXE := exmap remapfill iov
# Freestanding C fixtures that are only ever linked into something else, so they
# are built as objects and the test does the linking.
FREE_OBJ := main lib weak weaklib
# Executables that link against one of the shared libraries below.
LIB_EXE := nativemain dynmain initmain ifuncmain
# Built but never run by the suite: it prints timings, which are not assertable.
BENCH := nativebench
# Freestanding fixtures that are still assembly.
FREE_ASM := cloneregs tramprefs weakabs
# Freestanding shared libraries.
FREE_SO := libnative libfoo libinit libifunc
# libc fixtures.
LIBC_C := hello_glibc identity fileio guestmmap signal signal-external \
          sigaltstack ioctl termios xattr mknod crash dlopenmain dlopenlibc dlopenrefuse dlopenietlsmain pthreads

OBJ := $(addprefix $(BUILD)/,$(addsuffix .o,$(FREE_EXE) $(PAGE4K_EXE) $(FREE_OBJ) $(LIB_EXE) $(BENCH)))
ELF := $(addprefix $(BUILD)/,$(addsuffix .elf,$(FREE_EXE) $(FREE_ASM) $(PAGE4K_EXE)))
ELF += $(addprefix $(BUILD)/,$(addsuffix .elf,$(LIB_EXE)))
ELF += $(addprefix $(BUILD)/,$(addsuffix .elf,$(LIBC_C)))
ELF += $(addprefix $(BUILD)/,$(addsuffix .elf,$(MUSL_C)))
# `MUSL_DYN` is empty without the Alpine sysroot, and `addprefix` of nothing is
# nothing, so this line is a no-op there like the one above.
ELF += $(addprefix $(BUILD)/,$(addsuffix .elf,$(MUSL_DYN)))
SO := $(addprefix $(BUILD)/,$(addsuffix .so,$(FREE_SO)))

.PHONY: all clean
all: $(ELF) $(SO) $(OBJ) $(BUILD)/shims.o

# --- freestanding C ---------------------------------------------------------
$(BUILD)/shims.o: $(SHIMS)
	@mkdir -p $(BUILD)
	$(CLANG) $(TARGET) -c $< -o $@

$(OBJ): $(BUILD)/%.o: $(GUEST)/%.c $(GUEST)/guest.h
	@mkdir -p $(BUILD)
	$(CLANG) $(TARGET) $(FREE) -c $< -o $@

$(addprefix $(BUILD)/,$(addsuffix .elf,$(FREE_EXE))): $(BUILD)/%.elf: $(BUILD)/%.o $(BUILD)/shims.o
	$(LINK) -nostdlib -pie -o $@ $^

$(addprefix $(BUILD)/,$(addsuffix .elf,$(PAGE4K_EXE))): $(BUILD)/%.elf: $(BUILD)/%.o $(BUILD)/shims.o
	$(LINK) -nostdlib -pie -Wl,-z,max-page-size=0x4000 -o $@ $^

# --- freestanding assembly --------------------------------------------------
$(addprefix $(BUILD)/,$(addsuffix .elf,$(FREE_ASM))): $(BUILD)/%.elf: $(ASM)/%_aarch64.s
	@mkdir -p $(BUILD)
	$(LINK) -nostdlib -pie -o $@ $<

# --- freestanding shared libraries ------------------------------------------
# The prerequisites are listed one per line because `libinit.so` comes from
# `initlib.c`: the library name is not always the source name, so the recipe
# cannot derive one from the other.
$(BUILD)/libnative.so: $(GUEST)/libnative.c
$(BUILD)/libfoo.so: $(GUEST)/libfoo.c
$(BUILD)/libinit.so: $(GUEST)/initlib.c
$(BUILD)/libifunc.so: $(GUEST)/libifunc.c
$(SO): $(BUILD)/%.so:
	@mkdir -p $(BUILD)
	$(CLANG) $(TARGET) $(SO_FLAGS) -o $@ $<

# --- executables that use a shared library ----------------------------------
# `$(call link_against,<exe>,<lib>)`: the exe's own object, the shims, and one
# library. The two names differ (`dynmain` links `libfoo`), so both are given.
link_against = $(LINK) -nostdlib -pie -o $@ $(BUILD)/$(1).o $(BUILD)/shims.o -L$(BUILD) -l$(2)

$(BUILD)/nativemain.elf: $(BUILD)/nativemain.o $(BUILD)/shims.o $(BUILD)/libnative.so
	$(call link_against,nativemain,native)

$(BUILD)/dynmain.elf: $(BUILD)/dynmain.o $(BUILD)/shims.o $(BUILD)/libfoo.so
	$(call link_against,dynmain,foo)

$(BUILD)/initmain.elf: $(BUILD)/initmain.o $(BUILD)/shims.o $(BUILD)/libinit.so
	$(call link_against,initmain,init)

$(BUILD)/ifuncmain.elf: $(BUILD)/ifuncmain.o $(BUILD)/shims.o $(BUILD)/libifunc.so
	$(call link_against,ifuncmain,ifunc)

$(BUILD)/nativebench.elf: $(BUILD)/nativebench.o $(BUILD)/shims.o $(BUILD)/libnative.so
	$(call link_against,nativebench,native)

# --- libc -------------------------------------------------------------------
$(addprefix $(BUILD)/,$(addsuffix .elf,$(LIBC_C))): $(BUILD)/%.elf: $(EXAMPLES)/%.c $(GLIBCSTART)
	@mkdir -p $(BUILD)
	$(CLANG) $(TARGET) $(LIBC) -o $@ $< $(GLIBCSTART)

# --- musl -------------------------------------------------------------------
$(addprefix $(BUILD)/,$(addsuffix .elf,$(MUSL_C))): $(BUILD)/%.elf: $(EXAMPLES)/%.c
	@mkdir -p $(BUILD)
	$(CLANG) $(TARGET) $(MUSL) -o $@ $< $(MUSL_CRT) -lc -lgcc $(MUSL_CRT_END)

# Dynamic musl: a PIE whose PT_INTERP is musl's own ld.so, so cold hands the
# guest over to it instead of playing loader. `crt1.o` (not `rcrt1.o`) is the
# dynamic crt; the sysroot ships no `crtn`-less variant, `crtn.o` closes it.
$(addprefix $(BUILD)/,$(addsuffix .elf,$(MUSL_DYN))): $(BUILD)/%.elf: $(EXAMPLES)/%.c
	@mkdir -p $(BUILD)
	$(CLANG) $(TARGET) -O1 -fuse-ld=lld -nostdlib -isystem $(MUSLROOT)/usr/include -pie \
	  -Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1 -o $@ $< \
	  $(MUSLROOT)/lib/crt1.o $(MUSLROOT)/lib/crti.o -L$(MUSLROOT)/lib -lc -lgcc $(MUSLROOT)/lib/crtn.o

clean:
	rm -rf $(BUILD)

# lit configuration for the cold linker/loader test suite.
# Uses the LLVM build in ~/dev/llvm-project/build/rel+deb (override with
# COLD_LLVM_BIN / COLD_BIN env vars). `cargo test` runs this suite from the
# #[test] in cli.rs, which sets COLD_BIN to the freshly built binary.
import os
import shutil
import sys
import lit.formats

config.name = "cold"
config.test_source_root = os.path.dirname(__file__)
config.test_format = lit.formats.ShTest(force_execute_external=True)
config.suffixes = [".test"]
# A guest that deadlocks would otherwise hang the whole run with no output. The
# fixtures are written not to spin or sleep, so anything near this is a bug; the
# number is generous only because a cold `cargo build` can be running alongside.
config.test_timeout = 60

repo = os.path.abspath(os.path.join(config.test_source_root, "..", ".."))
llvm_bin = os.environ.get("COLD_LLVM_BIN", "/Users/lou/dev/llvm-project/build/rel+deb/bin")
cold = os.environ.get("COLD_BIN", os.path.join(repo, "target", "debug", "cold"))

# Real-world guests are too big to commit, so they live in ~/dev/sysroots and
# `examples/` holds a symlink to each. A test that needs one says
# `REQUIRES: <name>` and is skipped when the symlink does not resolve.
import platform
if platform.system() == "Darwin" and platform.machine() == "arm64":
    config.available_features.add("macos-aarch64")

for feature in ("busybox", "sysroot-alpine", "sysroot-debian"):
    if os.path.exists(os.path.join(repo, "examples", feature)):
        config.available_features.add(feature)

# The libc sysroots are out of tree too, but almost every test needs one, so a
# checkout without them is a setup error rather than a skip.
for name in ("sysroot", "sysroot-riscv64"):
    if not os.path.isdir(os.path.join(repo, "examples", name, "lib")):
        lit_config.fatal(
            f"examples/{name} does not resolve; run tests/fetch-sysroots.sh"
        )

config.substitutions += [
    # A guest's exit status is cold's, so a RUN line that pipes cold into
    # FileCheck would fail on a guest that exits non-zero. `%coldok` swallows
    # cold's status and leaves FileCheck's alone. Before `%cold`, which is a
    # prefix of it.
    ("%coldok", "sh -c '\"$@\" || true' -- " + cold),
    ("%cold", cold),
    ("%FileCheck", os.path.join(llvm_bin, "FileCheck")),
    ("%objdump", os.path.join(llvm_bin, "llvm-objdump")),
    ("%not", os.path.join(llvm_bin, "not")),
    ("%clang", shutil.which("clang") or "/usr/bin/clang"),
    ("%rustc", shutil.which("rustc") or "rustc"),
    ("%ldlld", os.environ.get("COLD_LDLLD", "/opt/homebrew/bin/ld.lld")),
    ("%llc", os.path.join(llvm_bin, "llc")),
    ("%llvmmc", os.path.join(llvm_bin, "llvm-mc")),
    ("%examples", os.path.join(repo, "examples")),
    # The pre-built guest fixtures. `tests/Makefile` puts them here, and
    # `cargo test` runs it before lit, so a test only names the artifact.
    ("%fixtures", os.path.join(repo, "tests", "build")),
    ("%python", sys.executable),
    # A busybox applet, chrooted into the test's own rootfs. The applet tests
    # care about the syscalls, not about the flags, so they share one spelling.
    (
        "%bb",
        "sh -c '\"$@\" || true' -- "
        + cold
        + " load --arch aarch64 --sysroot %t.root --fs-mode chroot"
        " --fs-root %t.root --run --verbose 1 %t.root/bin/busybox --",
    ),
]

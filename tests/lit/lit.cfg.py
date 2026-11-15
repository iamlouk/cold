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

config.substitutions += [
    ("%cold", os.environ.get("COLD_BIN", os.path.join(repo, "target", "debug", "cold"))),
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
]

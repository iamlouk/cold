#!/bin/sh
# Run everything: unit tests + the lit/FileCheck suite (driven from the
# #[test] in cli.rs, which also ad-hoc signs the binary for MAP_JIT exec).
set -e
cd "$(dirname "$0")"
cargo test

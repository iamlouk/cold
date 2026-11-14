#!/bin/sh
# Build and run everything: cargo unit tests + the lit/FileCheck suite
# (tests/lit.rs drives lit under `cargo build
codesign -s - build/cargo/debug/cold 2>/dev/null || true
cargo test`).
set -e
cd "$(dirname "$0")"
cargo build
codesign -s - build/cargo/debug/cold 2>/dev/null || true
cargo test

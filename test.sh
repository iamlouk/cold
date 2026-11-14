#!/bin/sh
# Build and run everything: cargo unit tests + the lit/FileCheck suite
# (tests/lit.rs drives lit under `cargo test`).
set -e
cd "$(dirname "$0")"
cargo test

#!/usr/bin/env bash
# Tests the Linux VMM, then builds the program. Called inside hanzoai/ci's pinned toolchain.
set -euo pipefail
unset RUSTC_WRAPPER CARGO_BUILD_RUSTC_WRAPPER
cargo test --locked -p vm-linux
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct); export SOURCE_DATE_EPOCH
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$GITHUB_WORKSPACE=/src"
cargo build --release --locked -p hanzo-vm

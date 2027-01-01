#!/usr/bin/env bash
# Tests, then builds the Linux program. Called inside hanzoai/ci's pinned toolchain.
set -euo pipefail
unset RUSTC_WRAPPER CARGO_BUILD_RUSTC_WRAPPER
cargo test --locked --workspace --exclude vm-ch --exclude vm-darwin
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct); export SOURCE_DATE_EPOCH
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$GITHUB_WORKSPACE=/src"
cargo build --release --locked -p hanzo-vm

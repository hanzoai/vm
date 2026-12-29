#!/usr/bin/env bash
# Called once inside hanzoai/ci's pinned, job-local toolchain.
set -euo pipefail
unset RUSTC_WRAPPER CARGO_BUILD_RUSTC_WRAPPER
cargo clippy --locked --workspace --exclude vm-darwin --all-targets -- -D warnings
cargo test --locked --workspace --exclude vm-darwin
if [[ ${CHECK_WINDOWS:-false} == true ]]; then
  : "${CI_RUST_TARGET:?Windows target missing}"
  cargo check --locked -p vm-measure --target "$CI_RUST_TARGET"
  cargo check --locked -p vm-windows --target "$CI_RUST_TARGET"
fi
if [[ ${BUILD_CLI:-false} == true ]]; then
  SOURCE_DATE_EPOCH=$(git log -1 --format=%ct); export SOURCE_DATE_EPOCH
  export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$GITHUB_WORKSPACE=/src"
  cargo build --release --locked -p hanzo-vm
fi

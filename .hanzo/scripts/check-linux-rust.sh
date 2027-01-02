#!/usr/bin/env bash
# Called once inside hanzoai/ci's pinned, job-local toolchain.
set -euo pipefail
unset RUSTC_WRAPPER CARGO_BUILD_RUSTC_WRAPPER
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${GITHUB_WORKSPACE:-$PWD}/target}"

cargo_run=(cargo)
case "$(uname -m)" in
  aarch64|arm64)
    if command -v nice >/dev/null 2>&1; then
      cargo_run=(nice -n 19 cargo)
    fi
    ;;
esac

"${cargo_run[@]}" clippy --locked --workspace --exclude vm-darwin --all-targets -- -D warnings
"${cargo_run[@]}" test --locked --workspace --exclude vm-darwin
if [[ ${CHECK_WINDOWS:-false} == true ]]; then
  : "${CI_RUST_TARGET:?Windows target missing}"
  "${cargo_run[@]}" check --locked -p vm-measure --target "$CI_RUST_TARGET"
  "${cargo_run[@]}" check --locked -p vm-windows --target "$CI_RUST_TARGET"
fi
if [[ ${BUILD_CLI:-false} == true ]]; then
  SOURCE_DATE_EPOCH=$(git log -1 --format=%ct); export SOURCE_DATE_EPOCH
  export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$GITHUB_WORKSPACE=/src"
  "${cargo_run[@]}" build --release --locked -p hanzo-vm
fi

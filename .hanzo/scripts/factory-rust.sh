#!/usr/bin/env bash
# Fetch one pinned program via the existing read-only Factory checkout. No
# second action checkout, shared toolchain, extra credentials or mirror fallback.
set -euo pipefail
umask 077
pin=70160a6990b52342b3e3675d8b3f3286f386c204
digest=3efcd26cc5ad1d219c5348039ecf89df200790835d8854605b1fd198fd823d00
tool=$(mktemp "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/factory-rust.XXXXXXXX")
trap 'rm -f -- "$tool"' EXIT
GIT_TERMINAL_PROMPT=0 git -c http.followRedirects=false -c http.lowSpeedLimit=1 -c http.lowSpeedTime=60 \
  fetch --no-tags --no-write-fetch-head --no-recurse-submodules --depth=1 \
  https://git.hanzo.ai/hanzoai/ci.git "$pin"
git cat-file blob "$pin:bin/rust-toolchain" > "$tool"
[[ $(sha256sum < "$tool") == "$digest  -" ]] || { echo "::error::Factory Rust gate checksum mismatch" >&2; exit 1; }
unset CI_RUST_TARGET
if [[ ${CHECK_WINDOWS:-false} == true ]]; then
  export CI_RUST_TARGET=x86_64-pc-windows-gnu
fi
bash "$tool" 1.100.1 -- bash .hanzo/scripts/check-linux-rust.sh

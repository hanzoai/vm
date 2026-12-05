#!/usr/bin/env bash
set -e

echo "Building hanzo-vm in release mode..."
cargo build --release

BIN="./target/release/hanzo-vm"
if [ ! -f "$BIN" ]; then
    echo "Error: Binary not found at $BIN"
    exit 1
fi

echo "========================================="
echo "1. Cold-Boot Latency & RSS Memory Footprint"
echo "========================================="
/usr/bin/time -l $BIN run -- /bin/echo "Cold boot test complete"

echo "========================================="
echo "2. Checkpoint Creation"
echo "========================================="
$BIN checkpoint create bench_cp -- /bin/echo "init" || true

echo "========================================="
echo "3. Checkpoint-Restore Latency & RSS Memory Footprint"
echo "========================================="
/usr/bin/time -l $BIN run --from bench_cp -- /bin/echo "Restore test complete"

echo "========================================="
echo "4. Cleanup"
echo "========================================="
$BIN checkpoint delete bench_cp || true
echo "Benchmark complete."

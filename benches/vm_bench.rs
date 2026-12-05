use std::process::Command;
use std::time::Instant;

fn main() {
    // Benchmark Cold Boot
    let start_cold = Instant::now();
    let _ = Command::new("./target/debug/hanzo-vm")
        .args(["run", "--", "true"])
        .status()
        .expect("Failed to execute cold boot");
    println!("Cold-boot latency: {:?}", start_cold.elapsed());

    // Benchmark Checkpoint-Restore
    // Assuming 'bench-env' is pre-created
    let start_restore = Instant::now();
    let _ = Command::new("./target/debug/hanzo-vm")
        .args(["run", "--from", "bench-env", "--", "true"])
        .status()
        .expect("Failed to execute restore");
    println!("Checkpoint-restore latency: {:?}", start_restore.elapsed());
}
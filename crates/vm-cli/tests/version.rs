#[test]
fn sdk_matches_the_vm_release() {
    let manifest = std::fs::read_to_string("../../packages/sdk/package.json").unwrap();
    let sdk: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    assert_eq!(sdk["version"], env!("CARGO_PKG_VERSION"));
}

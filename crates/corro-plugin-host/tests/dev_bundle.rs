//! The bundle that `cargo xtask build-plugins --dev-key` writes verifies with the registry.
//!
//! Ignored by default because it needs that bundle; CI runs it in the `plugins` job.

use std::path::PathBuf;

use corro_plugin_host::registry::PluginRegistry;
use corro_plugin_host::trust::TrustedKeys;

fn target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"))
}

#[test]
#[ignore = "needs `cargo xtask build-plugins --dev-key` first"]
fn the_dev_bundle_from_xtask_verifies() {
    let target = target_dir();
    let document = std::fs::read(target.join("dev-keys/trusted-keys.json"))
        .expect("run `cargo xtask build-plugins --dev-key` first");
    let trusted = TrustedKeys::from_chain(&document, None).expect("dev trusted-key list");
    let registry =
        PluginRegistry::load(&target.join("plugins"), &trusted).expect("bundle verifies");
    let plugin = registry
        .get("corro-engine-sca")
        .expect("the analyzer bundle");
    assert_eq!(plugin.contract, "corroborant:sca@0.1.0");
    assert_eq!(plugin.tool_family, "sca");
    // A WebAssembly component: magic, then the component-model layer.
    assert_eq!(plugin.component.get(..4), Some(&b"\0asm"[..]));
}

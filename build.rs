//! Generates the Hypervisor.framework bindings into `OUT_DIR`.
//!
//! The generated file is not committed, so building cold needs libclang. Off macOS/aarch64
//! the framework does not exist and an empty file is emitted instead.

use std::path::PathBuf;
use std::process::Command;

/// The arm64 headers. `hv.h` is `#ifdef __x86_64__` in its entirety, so it is not included.
const HEADERS: &[&str] = &[
    "hv_vm.h",
    "hv_vm_allocate.h",
    "hv_vcpu.h",
    "hv_vcpu_config.h",
];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=SDKROOT");

    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR")).join("hvf_bindings.rs");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if target_os != "macos" || target_arch != "aarch64" {
        std::fs::write(out, "// Hypervisor.framework is macOS/aarch64 only.\n")
            .expect("cannot write the placeholder bindings");
        return;
    }

    let sdk = sdk_path();
    let framework = sdk.join("System/Library/Frameworks");
    let includes: String = HEADERS
        .iter()
        .map(|h| format!("#include <Hypervisor/{h}>\n"))
        .collect();
    let bindings = bindgen::Builder::default()
        .header_contents("hvf.h", &includes)
        .clang_arg(format!("-F{}", framework.display()))
        .clang_arg(format!("-I{}/usr/include", sdk.display()))
        .clang_arg("-target")
        .clang_arg("arm64-apple-macos11")
        .allowlist_function("hv_.*")
        .allowlist_type("hv_.*")
        .allowlist_var("HV_.*")
        .layout_tests(true)
        .generate()
        .expect("bindgen failed on the Hypervisor headers");
    bindings
        .write_to_file(&out)
        .expect("cannot write the Hypervisor bindings");
    println!("cargo:rustc-link-lib=framework=Hypervisor");

    // Embed the hypervisor entitlement in the binary at link time, as the
    // `__TEXT,__entitlements` section, so the plain ad-hoc `codesign -s -` the test
    // driver already runs is enough — no separate `--entitlements` pass. `hv_vm_create`
    // returns HV_DENIED without it.
    let ent = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR")).join("hv.entitlements");
    std::fs::write(&ent, ENTITLEMENTS).expect("cannot write hv.entitlements");
    println!("cargo:rustc-link-arg=-Wl,-sectcreate,__TEXT,__entitlements,{}", ent.display());
}

/// `com.apple.security.hypervisor`, accepted under ad-hoc signing (unlike the
/// `com.apple.private.*` ones).
const ENTITLEMENTS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.hypervisor</key>
    <true/>
</dict>
</plist>
"#;

/// The macOS SDK, from `SDKROOT` if set, else from `xcrun`.
fn sdk_path() -> PathBuf {
    if let Ok(root) = std::env::var("SDKROOT") {
        return PathBuf::from(root);
    }
    let out = Command::new("xcrun")
        .arg("--show-sdk-path")
        .output()
        .expect("xcrun is needed to find the macOS SDK");
    assert!(out.status.success(), "xcrun --show-sdk-path failed");
    PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
}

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

    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR");
    let out = PathBuf::from(&out_dir).join("hvf_bindings.rs");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if target_os != "macos" || target_arch != "aarch64" {
        std::fs::write(out, "// Hypervisor.framework is macOS/aarch64 only.\n")
            .expect("cannot write the placeholder bindings");
        return;
    }

    let sdk = sdk_path();
    let framework = sdk.join("System/Library/Frameworks");
    let mut includes = String::new();
    for h in HEADERS {
        includes.push_str("#include <Hypervisor/");
        includes.push_str(h);
        includes.push_str(">\n");
    }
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

    // Embed the hypervisor entitlement at link time as the `__TEXT,__entitlements`
    // section AND write it to OUT_DIR: a plain ad-hoc `codesign -s -` drops the embedded
    // section (measured: HV_DENIED despite it), so signing must still pass
    // `--entitlements $OUT_DIR/hv.entitlements` once per build.
    let ent = PathBuf::from(&out_dir).join("hv.entitlements");
    std::fs::write(&ent, ENTITLEMENTS).expect("cannot write hv.entitlements");
    println!(
        "cargo:rustc-link-arg=-Wl,-sectcreate,__TEXT,__entitlements,{}",
        ent.display()
    );
}

/// `com.apple.security.hypervisor`, accepted under ad-hoc signing (unlike the
/// `com.apple.private.*` ones). Single source of truth: `tests/lit/hvf.test` signs with
/// the same file.
const ENTITLEMENTS: &str = include_str!("tests/hv.entitlements");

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

//! Build script for `aether-relay`.
//!
//! When built WITHOUT the `xdp` Cargo feature (default for Windows, macOS, and standard
//! Linux musl builds), this script is a complete no-op and requires neither nightly Rust
//! nor `bpf-linker`.
//!
//! When built WITH `--features xdp` on Linux:
//! - If `AETHER_EBPF_OBJ` is set, copies the prebuilt eBPF ELF binary into `$OUT_DIR/aether-ebpf`.
//! - Otherwise, compiles `../aether-ebpf` with `cargo +nightly --target bpfel-unknown-none -Z build-std=core --release`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../Cargo.toml");
    println!("cargo:rerun-if-env-changed=AETHER_EBPF_OBJ");
    println!("cargo:rerun-if-changed=../aether-ebpf/src/main.rs");
    println!("cargo:rerun-if-changed=../aether-ebpf/Cargo.toml");
    println!("cargo:rerun-if-changed=../aether-ebpf-common/src/lib.rs");

    if env::var_os("CARGO_FEATURE_XDP").is_none() {
        return;
    }

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "linux" {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let dst = out_dir.join("aether-ebpf");

    if let Some(prebuilt) = env::var_os("AETHER_EBPF_OBJ") {
        let src = PathBuf::from(prebuilt);
        fs::copy(&src, &dst).unwrap_or_else(|e| {
            panic!(
                "failed to copy prebuilt eBPF object from {} to {}: {e}",
                src.display(),
                dst.display()
            )
        });
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let ebpf_dir = manifest_dir.join("../aether-ebpf");
    let ebpf_manifest = ebpf_dir.join("Cargo.toml");
    let ebpf_target_dir = out_dir.join("ebpf-target");

    let status = Command::new("cargo")
        .args([
            "+nightly",
            "build",
            "--manifest-path",
            ebpf_manifest.to_str().expect("valid utf-8 manifest path"),
            "--target",
            "bpfel-unknown-none",
            "-Z",
            "build-std=core",
            "--release",
            "--target-dir",
            ebpf_target_dir.to_str().expect("valid utf-8 target dir"),
        ])
        // Clear host rustflags (e.g. -C target-cpu=native) so bpfel compilation stays clean.
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .status()
        .expect("failed to invoke `cargo +nightly` to build aether-ebpf (install nightly + rust-src + bpf-linker)");

    if !status.success() {
        panic!("building aether-ebpf failed with status {status}");
    }

    let built = ebpf_target_dir.join("bpfel-unknown-none/release/aether-ebpf");
    assert!(
        Path::new(&built).exists(),
        "expected compiled eBPF object at {}",
        built.display()
    );
    fs::copy(&built, &dst).unwrap_or_else(|e| {
        panic!(
            "failed to copy compiled eBPF object from {} to {}: {e}",
            built.display(),
            dst.display()
        )
    });
}

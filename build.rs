//! The opt-in macOS package statically links the Swift host object into the
//! Rust CLI. Only the OS-loaded system extension is a separate executable.
use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var_os("CARGO_FEATURE_MACOS_CAPTURE").is_none()
        || env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos")
    {
        return;
    }
    assert_eq!(env::var("TARGET").unwrap(), "aarch64-apple-darwin");
    println!("cargo:rerun-if-env-changed=DEVELOPER_DIR");
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let host = out.join("AtomHopCapture.o");
    let swift = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "macosx", "--find", "swiftc"])
        .output()
        .expect("Xcode command line tools required");
    assert!(swift.status.success(), "Swift compiler unavailable");
    let swift = PathBuf::from(String::from_utf8(swift.stdout).unwrap().trim());
    let runtime = swift
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("lib/swift/macosx");
    let mut command = Command::new("/usr/bin/xcrun");
    command
        .args([
            "--sdk",
            "macosx",
            "swiftc",
            "-parse-as-library",
            "-swift-version",
            "5",
            "-target",
            "arm64-apple-macosx15.0",
            "-warnings-as-errors",
            "-O",
            "-whole-module-optimization",
            "-module-name",
            "AtomHopCapture",
            "-emit-object",
            "-module-cache-path",
        ])
        .arg(out.join("swift-modules"))
        .arg("-file-prefix-map")
        .arg(format!(
            "{}=/src/atomhop",
            env::current_dir().unwrap().display()
        ));
    for name in ["Policy", "Identity", "Guard", "Host"] {
        let file = format!("platform/macos/{name}.swift");
        println!("cargo:rerun-if-changed={file}");
        command.arg(file);
    }
    assert!(
        command.arg("-o").arg(&host).status().unwrap().success(),
        "build Swift capture host"
    );
    println!("cargo:rustc-link-arg={}", host.display());
    println!("cargo:rustc-link-search=native={}", runtime.display());
    println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/lib/swift");
}

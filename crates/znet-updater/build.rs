use std::process::Command;
pub type Result<T> = std::result::Result<T, String>;
#[path = "src/version.rs"]
mod version;
fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}
fn main() {
    for name in ["ZNET_VERSION", "ZNET_UPDATER_PUBLIC_KEY"] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-changed=../../.git/refs");
    println!("cargo:rerun-if-changed=../../.git/packed-refs");
    let version = if let Ok(explicit) = std::env::var("ZNET_VERSION") {
        explicit
            .parse::<version::Version>()
            .expect("ZNET_VERSION must be SemVer 2.0");
        explicit
    } else {
        git(&["describe", "--tags", "--exact-match"])
            .or_else(|| git(&["describe", "--tags", "--always"]))
            .filter(|v| v.parse::<version::Version>().is_ok())
            .unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").unwrap())
    };
    println!(
        "cargo:rustc-env=ZNET_BUILD_VERSION={}",
        version.trim_start_matches('v')
    );
    println!(
        "cargo:rustc-env=ZNET_BUILD_GIT_SHA={}",
        git(&["rev-parse", "HEAD"]).unwrap_or_default()
    );
    println!(
        "cargo:rustc-env=ZNET_BUILD_TARGET={}",
        std::env::var("TARGET").unwrap()
    );
    println!(
        "cargo:rustc-env=ZNET_UPDATER_PUBLIC_KEY={}",
        std::env::var("ZNET_UPDATER_PUBLIC_KEY").unwrap_or_default()
    );
}

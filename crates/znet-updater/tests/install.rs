//! Real gzip/ustar extraction and transactional install against an isolated bin directory.
#![cfg(unix)]
use std::{fs, path::Path, process::Command};
use znet_updater::linux_apply;
fn archive(source: &Path, path: &Path) {
    assert!(Command::new("tar")
        .args(["--format=ustar", "-czf"])
        .arg(path)
        .arg("-C")
        .arg(source)
        .arg("z-net-linux-x86_64")
        .status()
        .unwrap()
        .success());
}
#[test]
fn unpack_replace_and_restart_failure_restores_both_binaries() {
    let root = znet_updater::manager::default_staging();
    let source = root.join("source/z-net-linux-x86_64");
    fs::create_dir_all(&source).unwrap();
    let bin = root.join("bin");
    fs::create_dir(&bin).unwrap();
    for name in ["znetd", "znet-cli"] {
        fs::write(source.join(name), format!("new-{name}")).unwrap();
        fs::write(bin.join(name), format!("old-{name}")).unwrap();
    }
    let package = root.join("release.tar.gz");
    archive(source.parent().unwrap(), &package);
    let extracted = root.join("extracted");
    linux_apply::unpack(&package, &extracted).unwrap();
    let calls = std::cell::Cell::new(0);
    let result = linux_apply::replace(
        &extracted,
        &bin,
        || {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                Err("systemd restart failed".into())
            } else {
                Ok(())
            }
        },
        || panic!("health must not run after restart failure"),
    );
    assert!(result.unwrap_err().contains("restored"));
    assert_eq!(calls.get(), 2);
    for name in ["znetd", "znet-cli"] {
        assert_eq!(
            fs::read_to_string(bin.join(name)).unwrap(),
            format!("old-{name}")
        );
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/passwd", source.join("evil")).unwrap();
        let bad = root.join("unsafe.tar.gz");
        archive(source.parent().unwrap(), &bad);
        assert!(linux_apply::unpack(&bad, &root.join("rejected"))
            .unwrap_err()
            .contains("forbidden"));
    }
    fs::remove_dir_all(root).unwrap();
}

//! Small local records. Never deserialize a command, executable or destination path.
use serde::{de::DeserializeOwned, Serialize};
use std::{io::ErrorKind, path::Path};
use znet_core::{NetError, NetResult};

pub fn new_id() -> NetResult<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| NetError::Other(e.to_string()))?;
    Ok(hex::encode(bytes))
}

pub fn read<T: DeserializeOwned>(path: &Path) -> NetResult<Option<T>> {
    use std::io::Read;
    #[cfg(windows)]
    let opened = znet_platform::windows::open_private_file(path);
    #[cfg(unix)]
    let opened = {
        use nix::fcntl::OFlag;
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits())
            .open(path)
    };
    let file = match opened {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let m = file.metadata()?;
    let unsafe_path = !m.is_file() || m.len() > 32 * 1024 * 1024;
    #[cfg(unix)]
    let unsafe_path = {
        use std::os::unix::fs::MetadataExt;
        unsafe_path
            || m.uid() != nix::unistd::geteuid().as_raw()
            || m.mode() & 0o077 != 0
            || m.nlink() != 1
    };
    if unsafe_path {
        return Err(NetError::Config("untrusted local state file".into()));
    }
    let mut raw = String::new();
    file.take(32 * 1024 * 1024 + 1).read_to_string(&mut raw)?;
    if raw.len() as u64 != m.len() {
        return Err(NetError::Config("local state changed during read".into()));
    }
    serde_json::from_str(raw.trim_start_matches('\u{feff}'))
        .map(Some)
        .map_err(|_| NetError::Config("local state is damaged or incompatible".into()))
}

pub fn save(path: &Path, value: &impl Serialize) -> NetResult<()> {
    let text = serde_json::to_string(value).map_err(|e| NetError::Config(e.to_string()))?;
    if text.len() > 32 * 1024 * 1024 - 3 {
        return Err(NetError::Config("local state exceeds size limit".into()));
    }
    crate::config::write_private_state(path, &text)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn local_records_reject_symlinks_aliases_and_unexpected_access() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = std::env::temp_dir().join(new_id().unwrap());
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("journal");
        let alias = dir.join("alias");
        save(&path, &5).unwrap();
        assert_eq!(read::<u32>(&path).unwrap(), Some(5));
        symlink(&path, &alias).unwrap();
        assert!(read::<u32>(&alias).is_err());
        std::fs::remove_file(&alias).unwrap();
        std::fs::hard_link(&path, &alias).unwrap();
        assert!(read::<u32>(&path).is_err());
        std::fs::remove_file(&alias).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read::<u32>(&path).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}

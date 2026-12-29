//! Only data describing the resource and its previous value survives a crash.
//! A step is pending from before the OS call until read-back confirms restoration.
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::path::{Path, PathBuf};
use znet_daemon::private_state;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal<E> {
    version: u8,
    pub session: String,
    pub entries: Vec<E>,
}

pub fn path() -> Result<PathBuf, String> {
    #[cfg(target_os = "macos")]
    return Ok(PathBuf::from("/var/db/com.znet.takeover-v1"));
    #[cfg(windows)]
    {
        // The service and elevated portable instance must find the same record.
        let dir = std::env::var_os("SystemRoot").ok_or("missing Windows root")?;
        Ok(PathBuf::from(dir).join("znet.takeover-v1"))
    }
}

impl<E: Serialize + DeserializeOwned> Journal<E> {
    pub fn begin(path: &Path) -> Result<Self, String> {
        if Self::load(path)?.is_some() {
            return Err("previous network restoration is incomplete".into());
        }
        let session = private_state::new_id().map_err(|e| e.to_string())?;
        Ok(Self {
            version: 1,
            session,
            entries: Vec::new(),
        })
    }

    pub fn load(path: &Path) -> Result<Option<Self>, String> {
        let Some(record) = private_state::read::<Self>(path).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        if record.version != 1
            || record.session.len() != 32
            || !record.session.bytes().all(|b| b.is_ascii_hexdigit())
            || record.entries.len() > 4096
        {
            return Err("unknown network recovery record".into());
        }
        Ok(Some(record))
    }

    pub fn before(&mut self, path: &Path, entry: E) -> Result<(), String> {
        if self.entries.len() >= 4096 {
            return Err("too many recovery entries".into());
        }
        self.entries.push(entry);
        private_state::save(path, self).map_err(|e| e.to_string())
    }

    pub fn restore(
        path: &Path,
        mut undo: impl FnMut(&mut E, &str) -> Result<(), String>,
    ) -> Result<(), String> {
        let Some(mut journal) = Self::load(path)? else {
            return Ok(());
        };
        let mut failed = Vec::new();
        for i in (0..journal.entries.len()).rev() {
            match undo(&mut journal.entries[i], &journal.session) {
                Ok(()) => {
                    journal.entries.remove(i);
                }
                Err(e) => failed.push(e),
            }
        }
        if failed.is_empty() {
            std::fs::remove_file(path).map_err(|e| e.to_string())?;
            Ok(())
        } else {
            private_state::save(path, &journal).map_err(|e| e.to_string())?;
            Err(failed.join(", "))
        }
    }
}

pub fn recover() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    return super::macos_mode::restore_desktop(false);
    #[cfg(windows)]
    return super::windows_mode::restore_desktop();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_restarts_from_intent_and_retains_only_failures() {
        let path = std::env::temp_dir().join(private_state::new_id().unwrap());
        let mut j = Journal::begin(&path).unwrap();
        for n in 0..3 {
            j.before(&path, n).unwrap();
        }
        drop(j);
        let mut seen = vec![];
        assert!(Journal::<i32>::restore(&path, |n, _| {
            seen.push(*n);
            if *n == 1 {
                *n = 11; // Persist progress within a composite system operation.
                Err("external conflict".into())
            } else {
                Ok(())
            }
        })
        .is_err());
        assert_eq!(seen, [2, 1, 0]);
        assert_eq!(Journal::<i32>::load(&path).unwrap().unwrap().entries, [11]);
        assert!(Journal::<i32>::begin(&path).is_err());
        Journal::<i32>::restore(&path, |n, _| {
            assert_eq!(*n, 11);
            Ok(())
        })
        .unwrap();
        Journal::<i32>::restore(&path, |_, _| panic!()).unwrap();
        std::fs::write(&path, b"corrupt").unwrap();
        assert!(Journal::<i32>::begin(&path).is_err());
        assert!(path.exists());
        std::fs::remove_file(path).unwrap();
    }
}

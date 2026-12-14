use crate::{Result, Version};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Asset {
    pub url: String,
    pub sha256: String,
    pub size: u64,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub schema_version: u32,
    pub version: String,
    pub tag: String,
    pub channel: String,
    pub pub_date: String,
    pub notes: String,
    pub platforms: BTreeMap<String, Asset>,
}
impl Manifest {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let manifest: Self = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        manifest.version.parse::<Version>()?;
        if manifest.schema_version != 1
            || !["stable", "beta"].contains(&manifest.channel.as_str())
            || (manifest.channel == "stable"
                && manifest
                    .version
                    .split('+')
                    .next()
                    .unwrap_or("")
                    .contains('-'))
        {
            return Err("unsupported manifest schema/channel".into());
        }
        if manifest.platforms.is_empty() {
            return Err("manifest contains no assets".into());
        }
        for asset in manifest.platforms.values() {
            if asset.size == 0
                || asset.size > 2 * 1024 * 1024 * 1024
                || asset.sha256.len() != 64
                || !asset
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err("invalid asset size/SHA-256".into());
            }
        }
        Ok(manifest)
    }
}
pub fn platform(os: &str, arch: &str, installer: bool) -> Result<&'static str> {
    match (os, arch, installer) {
        ("macos", "aarch64", _) => Ok("macos-arm64"),
        ("windows", "x86_64", true) => Ok("windows-x64-installer"),
        ("windows", "x86_64", false) => Ok("windows-x64-portable"),
        ("linux", "x86_64", _) => Ok("linux-x86_64"),
        _ => Err("unsupported update platform".into()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn platforms_and_manifest_validation() {
        for (os, arch, installer, key) in [
            ("macos", "aarch64", false, "macos-arm64"),
            ("windows", "x86_64", true, "windows-x64-installer"),
            ("windows", "x86_64", false, "windows-x64-portable"),
            ("linux", "x86_64", false, "linux-x86_64"),
        ] {
            assert_eq!(platform(os, arch, installer).unwrap(), key);
        }
        assert!(platform("linux", "aarch64", false).is_err());
        let mut value = serde_json::json!({"schema_version":1,"version":"1.0.0","tag":"v1.0.0","channel":"stable","pub_date":"2026-12-14T00:00:00Z","notes":"notes","platforms":{"macos-arm64":{"url":"https://github.com/a","size":1,"sha256":"a".repeat(64)}}});
        assert!(Manifest::parse(&serde_json::to_vec(&value).unwrap()).is_ok());
        value["schema_version"] = 2.into();
        assert!(Manifest::parse(&serde_json::to_vec(&value).unwrap()).is_err());
        value["schema_version"] = 1.into();
        value["platforms"]["macos-arm64"]["sha256"] = "ABC".into();
        assert!(Manifest::parse(&serde_json::to_vec(&value).unwrap()).is_err());
    }
}

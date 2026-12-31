use crate::{Result, Version};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceFile {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Asset {
    pub url: String,
    pub sha256: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_files: Option<Vec<ServiceFile>>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub schema_version: u32,
    pub version: String,
    pub tag: String,
    pub channel: String,
    pub pub_date: String,
    pub notes: String,
    #[serde(deserialize_with = "unique_platforms")]
    pub platforms: BTreeMap<String, Asset>,
}
// A map deserializer normally lets a later duplicate silently shadow the
// same platform. A signed update must have a single unambiguous selection.
fn unique_platforms<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<BTreeMap<String, Asset>, D::Error> {
    struct Platforms;
    impl<'de> serde::de::Visitor<'de> for Platforms {
        type Value = BTreeMap<String, Asset>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("unique update platforms")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut input: M,
        ) -> std::result::Result<Self::Value, M::Error> {
            let mut map = BTreeMap::new();
            while let Some((key, asset)) = input.next_entry()? {
                if map.insert(key, asset).is_some() {
                    return Err(serde::de::Error::custom("duplicate update platform"));
                }
            }
            Ok(map)
        }
    }
    d.deserialize_map(Platforms)
}

pub fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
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
                || !valid_digest(&asset.sha256)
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
    fn duplicate_platform_is_ambiguous() {
        let asset = format!(
            r#"{{"url":"https://github.com/a","size":1,"sha256":"{}"}}"#,
            "a".repeat(64)
        );
        let raw = format!(
            r#"{{"schema_version":1,"version":"1.0.0","tag":"v1.0.0","channel":"stable","pub_date":"","notes":"","platforms":{{"macos-arm64":{asset},"macos-arm64":{asset}}}}}"#
        );
        assert!(Manifest::parse(raw.as_bytes())
            .unwrap_err()
            .contains("duplicate update platform"));
    }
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

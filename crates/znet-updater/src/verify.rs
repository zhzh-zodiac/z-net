use crate::{
    manifest::{self, Manifest, ServiceFile},
    Result, Version,
};
use base64::Engine;
use sha2::{Digest, Sha256};
use std::{io::Read, path::Path};
use url::Url;
fn decode(s: &str) -> Result<Vec<u8>> {
    hex::decode(s.trim())
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(s.trim()))
        .map_err(|e| e.to_string())
}
pub(crate) fn require_key(key: &str) -> Result<()> {
    if key.trim().is_empty() {
        return Err("updater public key is not configured".into());
    }
    Ok(())
}

pub fn signature(bytes: &[u8], sig: Option<&str>, key: &str) -> Result<()> {
    require_key(key)?;
    let key = decode(key)?;
    let sig = decode(sig.ok_or("missing required manifest signature")?)?;
    if key.len() != 32 || sig.len() != 64 {
        return Err("invalid Ed25519 key/signature length".into());
    }
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
        .verify(bytes, &sig)
        .map_err(|_| "manifest signature verification failed".to_owned())
}
/// The maintenance process never accepts a caller-supplied feed or public key.
/// Caller must still compare the target against its own protected version and
/// hash every received file in protected staging before executing anything.
pub fn service_files(
    raw: &[u8],
    signature_text: &str,
    platform: &str,
    version: &str,
) -> Result<Vec<ServiceFile>> {
    if raw.len() > 1024 * 1024 || signature_text.len() > 4096 {
        return Err("service manifest or signature too large".into());
    }
    if manifest::platform(
        std::env::consts::OS,
        std::env::consts::ARCH,
        platform.ends_with("-installer"),
    )? != platform
    {
        return Err("service platform mismatch".into());
    }
    signed_service_files(raw, signature_text, platform, version, crate::PUBLIC_KEY)
}

fn signed_service_files(
    raw: &[u8],
    sig: &str,
    platform: &str,
    version: &str,
    key: &str,
) -> Result<Vec<ServiceFile>> {
    signature(raw, Some(sig), key)?;
    let manifest = Manifest::parse(raw)?;
    if manifest.version != version {
        return Err("service version does not match client".into());
    }
    service_metadata(&manifest, platform)
}

// Only use on a signature-verified manifest.
pub(crate) fn service_metadata(manifest: &Manifest, platform: &str) -> Result<Vec<ServiceFile>> {
    let (suffix, names): (&str, &[&str]) = match platform {
        "macos-arm64" => (
            "macos-arm64.tar.gz",
            &["easytier-cli", "easytier-core", "znet-cli", "znetd"],
        ),
        "windows-x64-installer" | "windows-x64-portable" => (
            if platform.ends_with("-installer") {
                "windows-x64-setup.exe"
            } else {
                "windows-x64.zip"
            },
            &[
                "Packet.dll",
                "easytier-cli.exe",
                "easytier-core.exe",
                "wintun.dll",
                "znet-cli.exe",
                "znetd.exe",
            ],
        ),
        _ => return Err("unsupported service platform".into()),
    };
    if manifest.channel != "stable"
        || manifest.version.starts_with('v')
        || manifest.tag != format!("v{}", manifest.version)
    {
        return Err("expected official stable release tag".into());
    }
    let asset = manifest
        .platforms
        .get(platform)
        .ok_or("missing service platform")?;
    let tag = manifest.tag.replace('+', "%2B");
    if asset.url
        != format!(
            "https://github.com/zhzh-zodiac/z-net/releases/download/{tag}/z-net-{tag}-{suffix}"
        )
    {
        return Err("unexpected service release URL".into());
    }
    let mut files = asset
        .service_files
        .clone()
        .ok_or("release lacks service file information")?;
    files.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    if files.len() != names.len()
        || files.iter().zip(names).any(|(file, name)| {
            file.name != *name
                || !(1..=256 * 1024 * 1024).contains(&file.size)
                || !manifest::valid_digest(&file.sha256)
        })
    {
        return Err("invalid service file set, size or SHA-256".into());
    }
    Ok(files)
}

pub fn newer(remote: &str, current: &str) -> Result<bool> {
    Ok(remote.parse::<Version>()? > current.parse::<Version>()?)
}
/// GitHub 是多租户站点，配置只允许官方发布清单，不接受其他仓库或重定向端点。
pub fn feed_url(raw: &str) -> Result<Url> {
    if !matches!(raw, crate::DEFAULT_FEED | crate::BETA_FEED) {
        return Err("update feed must be an official stable or beta URL".into());
    }
    Url::parse(raw).map_err(|e| e.to_string())
}

/// 下载和重定向只信任已选定的源及 GitHub 发布资产主机。
pub fn url(raw: &str, feed: &Url) -> Result<Url> {
    let url = Url::parse(raw).map_err(|e| e.to_string())?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err("update URL requires HTTPS without credentials/fragment".into());
    }
    let github = [
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    ]
    .contains(&url.host_str().unwrap_or(""))
        && url.port_or_known_default() == Some(443);
    if !github && url.origin() != feed.origin() {
        return Err("update URL outside trusted origin".into());
    }
    Ok(url)
}
pub fn file(path: &Path, expected: &str, size: u64) -> Result<()> {
    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hash = Sha256::new();
    let mut total = 0;
    let mut buf = [0; 65536];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hash.update(&buf[..n]);
    }
    if total != size || hex::encode(hash.finalize()) != expected.to_ascii_lowercase() {
        return Err("asset size or SHA-256 mismatch".into());
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::KeyPair;
    #[test]
    fn signatures() {
        let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let pk = hex::encode(key.public_key().as_ref());
        let sig = hex::encode(key.sign(b"test").as_ref());
        signature(b"test", Some(&sig), &pk).unwrap();
        assert_eq!(
            signature(b"test", Some(&sig), "").unwrap_err(),
            "updater public key is not configured"
        );
        assert!(signature(b"bad", Some(&sig), &pk).is_err());
        assert!(signature(b"test", None, &pk).is_err());
    }
    #[test]
    fn signed_service_file_policy() {
        let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let pk = hex::encode(key.public_key().as_ref());
        for (platform, suffix, names) in [
            (
                "macos-arm64",
                "macos-arm64.tar.gz",
                vec!["znetd", "easytier-cli", "znet-cli", "easytier-core"],
            ),
            (
                "windows-x64-portable",
                "windows-x64.zip",
                vec![
                    "znetd.exe",
                    "Packet.dll",
                    "wintun.dll",
                    "easytier-cli.exe",
                    "znet-cli.exe",
                    "easytier-core.exe",
                ],
            ),
            (
                "windows-x64-installer",
                "windows-x64-setup.exe",
                vec![
                    "znetd.exe",
                    "Packet.dll",
                    "wintun.dll",
                    "easytier-cli.exe",
                    "znet-cli.exe",
                    "easytier-core.exe",
                ],
            ),
        ] {
            let files = names
                .iter()
                .map(|name| serde_json::json!({"name":name,"size":7,"sha256":"b".repeat(64)}))
                .collect::<Vec<_>>();
            let value = serde_json::json!({
                "schema_version":1,"channel":"stable","version":"1.0.0","tag":"v1.0.0","pub_date":"","notes":"",
                "platforms":{(platform):{"url": format!("https://github.com/zhzh-zodiac/z-net/releases/download/v1.0.0/z-net-v1.0.0-{suffix}"),"sha256":"a".repeat(64),"size":99,"service_files":files}}
            });
            let sign = |bytes: &[u8]| hex::encode(key.sign(bytes).as_ref());
            let verify = |value: &serde_json::Value| {
                let raw = serde_json::to_vec_pretty(value).unwrap();
                signed_service_files(&raw, &sign(&raw), platform, "1.0.0", &pk)
            };
            let verified = verify(&value).unwrap();
            assert_eq!(verified.len(), names.len());
            assert!(verified.windows(2).all(|pair| pair[0].name < pair[1].name));
            let raw = serde_json::to_vec(&value).unwrap();
            let sig = sign(&raw);
            assert!(signed_service_files(&raw, &sig, platform, "1.0.1", &pk).is_err());
            assert!(signed_service_files(&raw, &sig, "linux-x86_64", "1.0.0", &pk).is_err());
            assert!(signed_service_files(
                &serde_json::to_vec_pretty(&value).unwrap(),
                &sig,
                platform,
                "1.0.0",
                &pk
            )
            .is_err());

            // A previous schema-1 client ignores new per-asset metadata.
            #[derive(serde::Deserialize)]
            struct LegacyAsset {
                url: String,
                size: u64,
                sha256: String,
            }
            let old: LegacyAsset =
                serde_json::from_value(value["platforms"][platform].clone()).unwrap();
            assert!(old.url.ends_with(suffix) && old.size == 99 && old.sha256 == "a".repeat(64));

            for bad in 0..12 {
                let mut modified = value.clone();
                let asset = &mut modified["platforms"][platform];
                match bad {
                    0 => modified["channel"] = "beta".into(),
                    1 => modified["tag"] = "v1.2.0".into(),
                    2 => asset["url"] = "https://github.com/other/other".into(),
                    3 => {
                        asset.as_object_mut().unwrap().remove("service_files");
                    }
                    4 => {
                        asset["service_files"].as_array_mut().unwrap().pop();
                    }
                    5 => asset["service_files"][0]["name"] = names[1].into(),
                    6 => asset["service_files"][0]["name"] = "../znetd".into(),
                    7 => asset["service_files"][0]["size"] = 0.into(),
                    8 => asset["service_files"][0]["sha256"] = "A".repeat(64).into(),
                    9 => asset["service_files"][0]["size"] = (256 * 1024 * 1024 + 1).into(),
                    10 => asset["service_files"][0]["name"] = "znet-maintainer".into(),
                    _ => asset["service_files"]
                        .as_array_mut()
                        .unwrap()
                        .push(files[0].clone()),
                }
                assert!(verify(&modified).is_err(), "case {bad}");
            }
        }
    }

    #[test]
    fn origins() {
        let feed = feed_url(crate::DEFAULT_FEED).unwrap();
        assert!(feed_url(crate::BETA_FEED).is_ok());
        assert!(feed_url("https://github.com/other/repo/latest.json").is_err());
        assert!(feed_url("https://release-assets.githubusercontent.com/a").is_err());
        for s in [
            "http://github.com/a",
            "https://github.com.evil/a",
            "https://evil.test/a",
            "https://github.com:444/a",
            "https://user@github.com/a",
        ] {
            assert!(feed_url(s).is_err());
            assert!(url(s, &feed).is_err());
        }
        assert!(url("https://release-assets.githubusercontent.com/a", &feed).is_ok());
        assert!(!newer("1.0.0", "2.0.0").unwrap());
    }
}

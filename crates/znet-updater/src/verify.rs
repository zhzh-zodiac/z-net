use crate::{Result, Version};
use base64::Engine;
use sha2::{Digest, Sha256};
use std::{io::Read, path::Path};
use url::Url;
fn decode(s: &str) -> Result<Vec<u8>> {
    hex::decode(s.trim())
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(s.trim()))
        .map_err(|e| e.to_string())
}
pub fn signature(bytes: &[u8], sig: Option<&str>, key: &str) -> Result<bool> {
    if key.is_empty() {
        return Ok(false);
    }
    let key = decode(key)?;
    let sig = decode(sig.ok_or("missing required manifest signature")?)?;
    if key.len() != 32 || sig.len() != 64 {
        return Err("invalid Ed25519 key/signature length".into());
    }
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
        .verify(bytes, &sig)
        .map_err(|_| "manifest signature verification failed".to_owned())?;
    Ok(true)
}
pub fn newer(remote: &str, current: &str) -> Result<bool> {
    Ok(remote.parse::<Version>()? > current.parse::<Version>()?)
}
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
        assert!(signature(b"test", Some(&sig), &pk).unwrap());
        assert!(signature(b"bad", Some(&sig), &pk).is_err());
        assert!(signature(b"test", None, &pk).is_err());
    }
    #[test]
    fn origins() {
        let feed = Url::parse(crate::DEFAULT_FEED).unwrap();
        for s in [
            "http://github.com/a",
            "https://github.com.evil/a",
            "https://evil.test/a",
            "https://github.com:444/a",
            "https://user@github.com/a",
        ] {
            assert!(url(s, &feed).is_err());
        }
        assert!(url("https://release-assets.githubusercontent.com/a", &feed).is_ok());
        assert!(!newer("1.0.0", "2.0.0").unwrap());
    }
}

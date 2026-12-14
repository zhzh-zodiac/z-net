use crate::Result;
use std::{cmp::Ordering, str::FromStr};
/// SemVer 2.0 precedence. Build metadata does not affect equality or ordering.
#[derive(Debug, Clone)]
pub struct Version {
    core: [String; 3],
    pre: Vec<String>,
}
fn numeric(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}
fn number_cmp(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}
impl FromStr for Version {
    type Err = String;
    fn from_str(raw: &str) -> Result<Self> {
        let raw = raw.strip_prefix('v').unwrap_or(raw);
        let (raw, build) = raw
            .split_once('+')
            .map_or((raw, None), |(a, b)| (a, Some(b)));
        let (core, pre) = raw
            .split_once('-')
            .map_or((raw, None), |(a, b)| (a, Some(b)));
        let parts: Vec<_> = core.split('.').collect();
        if parts.len() != 3
            || parts
                .iter()
                .any(|s| !numeric(s) || (s.len() > 1 && s.starts_with('0')))
        {
            return Err("invalid SemVer core".into());
        }
        for (value, prerelease) in [(pre, true), (build, false)] {
            if let Some(value) = value {
                for id in value.split('.') {
                    if id.is_empty()
                        || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        || (prerelease && numeric(id) && id.len() > 1 && id.starts_with('0'))
                    {
                        return Err("invalid SemVer identifier".into());
                    }
                }
            }
        }
        Ok(Self {
            core: [parts[0].into(), parts[1].into(), parts[2].into()],
            pre: pre
                .map(|p| p.split('.').map(String::from).collect())
                .unwrap_or_default(),
        })
    }
}
impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        for (a, b) in self.core.iter().zip(&other.core) {
            let c = number_cmp(a, b);
            if c != Ordering::Equal {
                return c;
            }
        }
        match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, false) => return Ordering::Greater,
            (false, true) => return Ordering::Less,
            _ => {}
        }
        for (a, b) in self.pre.iter().zip(&other.pre) {
            let c = match (numeric(a), numeric(b)) {
                (true, true) => number_cmp(a, b),
                (true, false) => Ordering::Less,
                (false, true) => Ordering::Greater,
                _ => a.cmp(b),
            };
            if c != Ordering::Equal {
                return c;
            }
        }
        self.pre.len().cmp(&other.pre.len())
    }
}
impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for Version {}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn semver() {
        let seq = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        ];
        for w in seq.windows(2) {
            assert!(w[0].parse::<Version>().unwrap() < w[1].parse().unwrap());
        }
        assert_eq!("v1.2.3+abc".parse::<Version>(), "1.2.3+def".parse());
        for s in [
            "1.2",
            "01.2.3",
            "1.2.3-01",
            "1.2.3+",
            "1.2.3-",
            "1.2.3+a+b",
            "1.2.3-💣",
        ] {
            assert!(s.parse::<Version>().is_err(), "{s}");
        }
    }
}

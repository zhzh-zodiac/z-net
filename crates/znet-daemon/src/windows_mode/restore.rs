//! Persist values, never the PowerShell source. Replay re-identifies adapters by GUID.
use super::*;
use crate::recovery::{path, Journal};
use base64::Engine;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    index: u32,
    prefix: String,
    via: Ipv4Addr,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Saved {
    index: u32,
    guid: String,
    dhcp: bool,
    dns: Vec<IpAddr>,
    ip: Option<Ipv4Addr>,
    prefix: Option<u8>,
    mtu: u32,
    target_mtu: u32,
    use_dns: bool,
    physical: u32,
    physical_guid: String,
    routes: Vec<Route>,
    /// Absent until a partially successful restore. Never replay a completed
    /// resource on retry, even if the same route has been recreated since.
    #[serde(default)]
    pending: Option<Vec<String>>,
}

impl Saved {
    fn valid_parts(&self, keys: &[String]) -> bool {
        !keys.is_empty()
            && keys.iter().all(|key| match key.as_str() {
                "dns" | "nrpt" => self.use_dns,
                "mtu" | "address" => true,
                _ => key
                    .strip_prefix("route-")
                    .and_then(|s| s.parse::<usize>().ok())
                    .is_some_and(|i| i < self.routes.len() && *key == format!("route-{i}")),
            })
    }
}

fn invoke(plan: &Saved, session: &str, op: &str) -> Result<String, String> {
    invoke_with_stop(plan, session, op, &AtomicBool::new(false))
}

fn invoke_with_stop(
    plan: &Saved,
    session: &str,
    op: &str,
    stop: &AtomicBool,
) -> Result<String, String> {
    let data = serde_json::to_vec(plan).map_err(|e| e.to_string())?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(data);
    if encoded.len() > 18000 {
        return Err("Windows network plan too large".into());
    }
    let script=format!("$ErrorActionPreference='Stop'\n$op='{op}'\n$marker='z-net-managed-{session}'\n$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}')) | ConvertFrom-Json\n{}",include_str!("restore.ps1"));
    health_powershell(&script, stop).map_err(|e| e.to_string())
}

pub(super) fn prepare(
    journal: &mut Journal<Saved>,
    index: u32,
    physical: u32,
    mtu: u32,
    dns: bool,
    pairs: &[CommandPair],
) -> Result<(), String> {
    let mut plan = Saved {
        index,
        guid: String::new(),
        dhcp: false,
        dns: vec![],
        ip: None,
        prefix: None,
        mtu: 0,
        target_mtu: mtu,
        use_dns: dns,
        physical,
        physical_guid: String::new(),
        routes: vec![],
        pending: None,
    };
    for pair in pairs {
        let args = &pair.apply.args;
        if pair.apply.program != "netsh" || args.get(3).map(String::as_str) != Some("route") {
            continue;
        }
        let value = |key: &str| {
            args.iter()
                .find_map(|a| a.strip_prefix(key))
                .ok_or("missing route field")
        };
        plan.routes.push(Route {
            index: value("interface=")?
                .parse()
                .map_err(|_| "invalid interface")?,
            prefix: value("prefix=")?.to_owned(),
            via: value("nexthop=")?.parse().map_err(|_| "invalid gateway")?,
        });
    }
    let result = invoke(&plan, &journal.session, "capture")?;
    let saved = serde_json::from_str::<Saved>(result.trim())
        .map_err(|e| format!("cannot read Windows baseline: {e}"))?;
    journal.before(&path()?, saved)
}

pub(super) fn verify(journal: &Journal<Saved>) -> Result<(), String> {
    invoke(&journal.entries[0], &journal.session, "verify").map(|_| ())
}

pub(crate) fn restore_desktop() -> Result<(), String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Receipt {
        pending: Vec<String>,
        errors: Vec<String>,
    }
    let result = Journal::<Saved>::restore(&path()?, |p, id| {
        if p.pending
            .as_deref()
            .is_some_and(|parts| !p.valid_parts(parts))
        {
            return Err("unknown Windows restoration steps".into());
        }
        let raw = invoke(p, id, "restore")?;
        let receipt: Receipt =
            serde_json::from_str(raw.trim()).map_err(|_| "missing Windows restoration receipt")?;
        if receipt.pending.len() != receipt.errors.len() {
            return Err("inconsistent Windows restoration receipt".into());
        }
        if receipt.errors.is_empty() {
            return Ok(());
        }
        if !p.valid_parts(&receipt.pending)
            || p.pending
                .as_ref()
                .is_some_and(|keys| receipt.pending.iter().any(|k| !keys.contains(k)))
        {
            return Err("unexpected Windows restoration steps".into());
        }
        p.pending = Some(receipt.pending);
        Err(receipt.errors.join(", "))
    });
    // The original marker is recognized only for an exact legacy rule.
    let legacy = SystemRunner
        .run(&cleanup_managed_nrpt())
        .map_err(|e| e.to_string());
    result.and(legacy)
}

/// Read only. Only the specific routes missing from a known plan may be repaired.
pub(super) fn inspect(index: u32, stop: &AtomicBool) -> Result<Vec<(u32, ipnet::Ipv4Net)>, String> {
    if stop.load(Ordering::Acquire) {
        return Err("cancelled".into());
    }
    let journal = Journal::<Saved>::load(&path()?)?.ok_or("no recovery journal")?;
    let p = journal
        .entries
        .first()
        .filter(|p| p.index == index)
        .ok_or("unknown adapter")?;
    let result = invoke_with_stop(p, &journal.session, "inspect", stop)?;
    if result.trim() == "healthy" {
        return Ok(vec![]);
    }
    if result.trim().is_empty() {
        return Err("missing Windows health result".into());
    }
    result
        .lines()
        .map(|line| {
            let (n, prefix) = line
                .trim()
                .split_once('|')
                .ok_or("invalid Windows route probe")?;
            Ok((
                n.parse().map_err(|_| "invalid route index")?,
                prefix.parse().map_err(|_| "invalid IPv4 route")?,
            ))
        })
        .collect()
}

use super::*;
use crate::recovery::{path, Journal};
use serde::{Deserialize, Serialize};
use znet_platform::macos::route::run_network_command as run;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Resource {
    Address {
        tun: String,
    },
    Tunnel {
        tun: String,
        prefix: String,
    },
    Gateway {
        device: String,
        prefix: String,
        via: Ipv4Addr,
        scoped: bool,
    },
    Dns {
        service: String,
        device: String,
    },
}

fn device_of(service: &str) -> Result<String, String> {
    let list = run("networksetup", &["-listnetworkserviceorder"]).map_err(|e| e.to_string())?;
    let mut found = list
        .lines()
        .filter_map(|l| {
            l.split_once("Device:")
                .map(|(_, v)| v.trim().trim_end_matches(')').trim())
        })
        .filter(|dev| {
            znet_platform::parse_network_service_for_device(&list, dev).as_deref() == Some(service)
        });
    match (found.next(), found.next()) {
        (Some(v), None) if !v.is_empty() => Ok(v.to_string()),
        _ => Err(format!("cannot confirm DNS service {service}")),
    }
}

fn table() -> Result<String, String> {
    let output = run("netstat", &["-rn", "-f", "inet"]).map_err(|e| e.to_string())?;
    if !output.contains("Destination") {
        return Err("cannot verify IPv4 routes".into());
    }
    Ok(output)
}

#[derive(PartialEq, Eq, Debug)]
enum Ownership {
    Missing,
    Ours,
    Other,
}
fn route_state(
    table: &str,
    prefix: &str,
    device: &str,
    via: Option<Ipv4Addr>,
    scoped: bool,
) -> Result<Ownership, String> {
    let target = prefix
        .parse::<ipnet::Ipv4Net>()
        .map_err(|e| e.to_string())?;
    let mut status = Ownership::Missing;
    for line in table.lines() {
        let mut parts = line.split_whitespace();
        let (Some(dst), Some(hop), Some(flags), Some(dev)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if flags.contains('W') || flags.contains('I') != scoped || (scoped && dev != device) {
            continue;
        }
        let exact = if scoped {
            dst == "default" && target.prefix_len() == 0
        } else {
            parse_netstat_ipv4_prefixes(line).contains(&target)
        };
        if !exact {
            continue;
        }
        let ours = dev == device
            && via.map_or_else(
                || {
                    !flags.contains('G') && hop.parse::<Ipv4Addr>().is_err()
                        || hop == PROXY_TUN_IPV4.to_string()
                },
                |ip| hop.parse::<Ipv4Addr>() == Ok(ip),
            );
        if status != Ownership::Missing {
            return Err(format!("ambiguous route for {prefix}"));
        }
        status = if ours {
            Ownership::Ours
        } else {
            Ownership::Other
        };
    }
    Ok(status)
}

impl Resource {
    fn check(&self) -> Result<Ownership, String> {
        match self {
            Self::Gateway {
                device,
                prefix,
                via,
                scoped,
            } => route_state(&table()?, prefix, device, Some(*via), *scoped),
            Self::Tunnel { tun, prefix } => route_state(&table()?, prefix, tun, None, false),
            Self::Dns { service, device } => {
                if device_of(service)? != *device {
                    return Err(format!("DNS service identity changed: {service}"));
                }
                let x = snapshot_service_dns(service).map_err(|e| e.to_string())?;
                if x == [IpAddr::V4(FAKE_DNS_IP)] {
                    Ok(Ownership::Ours)
                } else if x.contains(&IpAddr::V4(FAKE_DNS_IP)) {
                    Err("mixed takeover and external DNS".into())
                } else {
                    Ok(Ownership::Other)
                }
            }
            Self::Address { tun } => {
                let text = run("ifconfig", &[tun]).map_err(|e| e.to_string())?;
                let exists = text.lines().any(|l| {
                    let mut w = l.split_whitespace();
                    w.next() == Some("inet")
                        && w.next().and_then(|v| v.parse().ok()) == Some(PROXY_TUN_IPV4)
                });
                Ok(if exists {
                    Ownership::Ours
                } else {
                    Ownership::Missing
                })
            }
        }
    }

    fn undo(&self, live: bool) -> Result<(), String> {
        // utun is lifetime-bound to our file descriptor. Never touch a reused
        // interface number when replaying after process death.
        if !live && matches!(self, Self::Address { .. } | Self::Tunnel { .. }) {
            return Ok(());
        }
        if let Self::Dns { service, .. } = self {
            self.check()?;
            recover_dns(Some(service))?;
        } else {
            if self.check()? != Ownership::Ours {
                return Ok(());
            }
            let pair = match self {
                Self::Address { tun } => {
                    utun_address_pair(tun, PROXY_TUN_IPV4, Ipv4Addr::UNSPECIFIED, 0)
                }
                Self::Tunnel { tun, prefix } => RouteSpec::new(
                    prefix.parse().map_err(|_| "invalid prefix")?,
                    znet_platform::macos::RouteKind::Virtual,
                    tun,
                )
                .pair(),
                Self::Gateway {
                    device,
                    prefix,
                    via,
                    scoped,
                } => {
                    if *scoped {
                        macos_ifscope_default_pair(*via, device)
                    } else {
                        macos_gateway_bypass_pair(
                            prefix.parse().map_err(|_| "invalid prefix")?,
                            *via,
                        )
                    }
                }
                Self::Dns { .. } => unreachable!(),
            };
            SystemRunner
                .run(&pair.restore.unwrap())
                .map_err(|e| e.to_string())?;
        }
        if self.check()? == Ownership::Ours {
            return Err("macOS resource still active after restoration".into());
        }
        Ok(())
    }
}

pub(super) fn apply(
    pairs: &[CommandPair],
    physical: Option<&str>,
    dns: Option<&DnsPlan>,
    state: &DaemonState,
) -> Result<(), String> {
    let file = path()?;
    let mut journal = Journal::begin(&file)?;
    for pair in pairs {
        if !state.takeover_requested() || state.phase() == znet_daemon::Phase::Stopping {
            return Err("takeover cancelled".into());
        }
        let cmd = &pair.apply;
        let args = &cmd.args;
        let entry = match cmd.program.as_str() {
            "ifconfig" => Resource::Address {
                tun: args[0].clone(),
            },
            "route" => {
                let prefix = match args[3].as_str() {
                    "default" => "0.0.0.0/0".into(),
                    ip if args[2] == "-host" => format!("{ip}/32"),
                    net => net.to_string(),
                };
                if args[4] == "-interface" {
                    Resource::Tunnel {
                        tun: args[5].clone(),
                        prefix,
                    }
                } else {
                    Resource::Gateway {
                        device: physical.ok_or("no active physical device")?.to_string(),
                        prefix,
                        via: args[4].parse().map_err(|_| "invalid gateway")?,
                        scoped: args.len() > 5,
                    }
                }
            }
            "networksetup" => {
                let service = dns.ok_or("missing DNS plan")?.service().to_owned();
                Resource::Dns {
                    device: device_of(&service)?,
                    service,
                }
            }
            _ if pair.restore.is_none() => {
                SystemRunner.run(cmd).map_err(|e| e.to_string())?;
                continue;
            }
            _ => return Err("unrecognized macOS network resource".into()),
        };
        if let Resource::Dns { service, .. } = &entry {
            let plan = dns.unwrap();
            if snapshot_service_dns(service).map_err(|e| e.to_string())? != plan.previous() {
                return Err("DNS changed during takeover".into());
            }
            plan.persist_snapshot().map_err(|e| e.to_string())?;
        } else {
            match entry.check()? {
                Ownership::Ours => continue, // existing value was never ours to remove
                Ownership::Missing => {}
                Ownership::Other => return Err("conflicting macOS network resource".into()),
            }
        }
        journal.before(&file, entry)?;
        SystemRunner.run(cmd).map_err(|e| e.to_string())?;
        if journal.entries.last().unwrap().check()? != Ownership::Ours {
            return Err(format!("could not verify {}", cmd.program));
        }
    }
    Ok(())
}

pub(crate) fn restore_desktop(live: bool) -> Result<(), String> {
    let file = path()?;
    let result = Journal::<Resource>::restore(&file, |entry, _| entry.undo(live));
    result?;
    // Also recover the legacy snapshot, including interruption before the first DNS write.
    recover_dns(None)
}

pub(super) fn scoped_default_health(device: &str, via: Ipv4Addr) -> Result<HealthCheck, String> {
    check_scoped_default(&table()?, device, via, || {
        let journal = Journal::<Resource>::load(&path()?)?.ok_or("no active takeover journal")?;
        Ok(journal.entries.iter().any(|entry| {
            matches!(
                entry,
                Resource::Gateway { device: dev, prefix, via: gw, scoped: true }
                    if dev == device && *gw == via && prefix == "0.0.0.0/0"
            )
        }))
    })
}

fn check_scoped_default(
    routes: &str,
    device: &str,
    via: Ipv4Addr,
    owned: impl FnOnce() -> Result<bool, String>,
) -> Result<HealthCheck, String> {
    match route_state(routes, "0.0.0.0/0", device, Some(via), true)? {
        Ownership::Ours => Ok(HealthCheck::Healthy),
        Ownership::Other => Ok(HealthCheck::Mismatch(format!(
            "conflicting scoped default on {device}, expected gateway {via}"
        ))),
        Ownership::Missing if owned()? => Ok(HealthCheck::RepairNeeded),
        // A pre-existing route was never ours. Start a new transaction so
        // the replacement is journaled before it is added.
        Ownership::Missing => Ok(HealthCheck::NeedReapply {
            reason: format!("pre-existing scoped default disappeared on {device} via {via}"),
            next_physical: None,
        }),
    }
}

pub(super) fn repair_missing(valid: &dyn Fn() -> bool) -> Result<usize, String> {
    let j = Journal::<Resource>::load(&path()?)?.ok_or("no active takeover journal")?;
    let mut n = 0;
    for e in &j.entries {
        let cmd = match e {
            Resource::Tunnel { tun, prefix } => RouteSpec::new(
                prefix.parse().map_err(|_| "invalid prefix")?,
                znet_platform::macos::RouteKind::Virtual,
                tun,
            )
            .add_command(),
            Resource::Gateway {
                device,
                via,
                scoped: true,
                ..
            } => macos_ifscope_default_pair(*via, device).apply,
            _ => continue,
        };
        if e.check()? == Ownership::Missing && valid() {
            SystemRunner.run(&cmd).map_err(|e| e.to_string())?;
            if e.check()? != Ownership::Ours {
                return Err("route repair could not be verified".into());
            }
            n += 1;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scoped_default_ignores_host_cache_and_recovers_only_owned_routes_in_place() {
        let routes = "default 172.20.54.1 UGScg en8\ndefault 172.20.54.1 UGScIg en0\n1.1.1.1 172.20.54.1 UGHWIi en8\n";
        let via = Ipv4Addr::new(172, 20, 54, 1);
        assert_eq!(
            check_scoped_default(routes, "en8", via, || Ok(true)).unwrap(),
            HealthCheck::RepairNeeded
        );
        assert!(matches!(
            check_scoped_default(routes, "en8", via, || Ok(false)).unwrap(),
            HealthCheck::NeedReapply { .. }
        ));
        assert_eq!(
            check_scoped_default(routes, "en0", via, || unreachable!()).unwrap(),
            HealthCheck::Healthy
        );
        assert!(matches!(
            check_scoped_default(routes, "en0", Ipv4Addr::LOCALHOST, || unreachable!()).unwrap(),
            HealthCheck::Mismatch(_)
        ));
    }

    #[test]
    fn route_ownership_checks_device_scope_and_gateway() {
        let table="default 192.168.0.1 UGSc en0\ndefault 192.168.0.2 UGScI en1\n0/1 link#30 UCS utun3\n10 192.168.0.1 UGSc en0\n";
        assert_eq!(
            route_state(table, "0.0.0.0/1", "utun3", None, false).unwrap(),
            Ownership::Ours
        );
        assert_eq!(
            route_state(table, "0.0.0.0/1", "utun1", None, false).unwrap(),
            Ownership::Other
        );
        assert_eq!(
            route_state(
                table,
                "0.0.0.0/0",
                "en0",
                Some([192, 168, 0, 1].into()),
                true
            )
            .unwrap(),
            Ownership::Missing
        );
        assert_eq!(
            route_state(
                table,
                "10.0.0.0/8",
                "en0",
                Some([192, 168, 0, 2].into()),
                false
            )
            .unwrap(),
            Ownership::Other
        );
        assert_eq!(
            route_state(
                table,
                "10.0.0.0/8",
                "en0",
                Some([192, 168, 0, 1].into()),
                false
            )
            .unwrap(),
            Ownership::Ours
        );
    }
}

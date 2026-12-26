use ipnet::IpNet;
pub const DEFAULT_MAX_V4: usize = 128;
pub const DEFAULT_MAX_V6: usize = 128;

pub fn normalize_excluded_cidrs(
    cidrs: &[IpNet],
    max_v4: usize,
    max_v6: usize,
) -> Result<Vec<IpNet>, String> {
    let nets = IpNet::aggregate(&cidrs.iter().map(IpNet::trunc).collect());
    let v4 = nets.iter().filter(|n| n.addr().is_ipv4()).count();
    for (family, count, limit) in [("IPv4", v4, max_v4), ("IPv6", nets.len() - v4, max_v6)] {
        if count > limit {
            return Err(format!(
                "{family} excluded routes after aggregation: {count} exceeds {limit}"
            ));
        }
    }
    Ok(nets)
}

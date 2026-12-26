import Network
import NetworkExtension
import ZNetAppleControlKit

struct NetworkSettings {
  let tx: ConfigTransaction
  var protected: [String] {
    guard let gateway = tx.gateway else { return [] }
    return ["home_cidrs", "easytier_cidrs", "wireguard_cidrs", "allowed_cidrs"].flatMap {
      gateway[$0] as? [String] ?? []
    }.filter { !$0.hasSuffix("/0") }
  }
  var engine: Object {
    var c: Object = [
      "internal_dns_suffixes": tx.profile["internal_dns_suffixes"] ?? [],
      "mode": tx.mode, "protected_cidrs": protected,
      "route_default_via_gateway": tx.profile["route_default_via_gateway"] as? Bool ?? false,
    ]
    c["gateway_dns_addr"] = tx.gateway?["dns_addr"]
    if tx.mode != "gateway-only" { c["local_dns_addr"] = "198.18.0.2" }
    return c
  }
  func build(_ path: Network.NWPath?) throws -> NEPacketTunnelNetworkSettings {
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
    let gateway = tx.mode == "proxy-only" ? nil : tx.gateway
    let v4 = NEIPv4Settings(
      addresses: [gateway?["client_ipv4"] as? String ?? "198.18.0.1"],
      subnetMasks: ["255.255.255.255"])
    let v6 = NEIPv6Settings(
      addresses: [gateway?["client_ipv6"] as? String ?? "fd00:7a6e:6574::1"],
      networkPrefixLengths: [128])
    func routes(_ ranges: [String]) throws -> ([NEIPv4Route], [NEIPv6Route]) {
      var a = [NEIPv4Route]()
      var b = [NEIPv6Route]()
      for cidr in Set(ranges) {
        let parts = cidr.components(separatedBy: "/")
        guard parts.count == 2, let bits = Int(parts[1]) else { throw BridgeError.invalid }
        if IPv4Address(parts[0]) != nil, (0...32).contains(bits) {
          let mask = UInt32.max << (32 - bits)
          let dotted = [24, 16, 8, 0].map { String((mask >> $0) & 255) }.joined(separator: ".")
          a.append(NEIPv4Route(destinationAddress: parts[0], subnetMask: dotted))
        } else if IPv6Address(parts[0]) != nil, (0...128).contains(bits) {
          b.append(
            NEIPv6Route(destinationAddress: parts[0], networkPrefixLength: NSNumber(value: bits)))
        } else {
          throw BridgeError.invalid
        }
      }
      return (a, b)
    }
    let split = tx.mode == "gateway-only" && engine["route_default_via_gateway"] as? Bool != true
    var included = split ? protected : ["0.0.0.0/0", "::/0"]
    var dns = "198.18.0.2"
    if tx.mode != "proxy-only" {
      guard let server = tx.gateway?["dns_addr"] as? String else { throw BridgeError.invalid }
      dns = server
      included.append(server + (server.contains(":") ? "/128" : "/32"))
    }
    (v4.includedRoutes, v6.includedRoutes) = try routes(included)
    let excluded = try routes(tx.profile["excluded_cidrs"] as? [String] ?? [])
    guard excluded.0.count <= 128, excluded.1.count <= 128 else { throw BridgeError.invalid }
    (v4.excludedRoutes, v6.excludedRoutes) = excluded
    settings.ipv4Settings = v4
    settings.ipv6Settings = v6
    let resolver = NEDNSSettings(servers: [dns])
    resolver.matchDomains = split ? tx.profile["internal_dns_suffixes"] as? [String] : [""]
    settings.dnsSettings = resolver
    let mtu = path?.usesInterfaceType(.cellular) == true ? 1400 : 1500
    let overhead = tx.mode == "proxy-only" ? 0 : (path?.supportsIPv6 == false ? 60 : 80)
    settings.mtu = NSNumber(value: max(1280, mtu - overhead))
    return settings
  }
}

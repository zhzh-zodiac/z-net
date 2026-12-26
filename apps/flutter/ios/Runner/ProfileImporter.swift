import Foundation
import ZNetAppleControlKit
import ZNetHostFFI

actor ProfileImporter {
  private var busy = false
  private let fm = FileManager.default
  private func parse(_ bytes: Data, verify: Bool = false) throws -> Object {
    var text: UnsafeMutablePointer<CChar>?
    defer { if let text { znet_host_string_free(text) } }
    let rc = bytes.withUnsafeBytes { raw in
      let p = raw.bindMemory(to: UInt8.self).baseAddress
      return verify
        ? znet_host_verify_generation(p, raw.count, &text)
        : znet_host_parse_subscription(p, raw.count, &text)
    }
    guard rc == 0, let text else { throw BridgeError.invalid }
    return try object(Data(String(cString: text).utf8))
  }
  private func compile(_ p: Object) throws -> Data {
    var output = ZnetHostBuffer()
    var message: UnsafeMutablePointer<CChar>?
    defer {
      if let message { znet_host_string_free(message) }
      if output.data != nil { znet_host_buffer_free(&output) }
    }
    let rc = try json(p).withUnsafeBytes {
      znet_host_compile_profile(
        $0.bindMemory(to: UInt8.self).baseAddress, $0.count, &output, &message)
    }
    guard rc == 0, let ptr = output.data else { throw BridgeError.invalid }
    let data = Data(bytes: ptr, count: output.len)
    _ = try parse(data, verify: true)
    return data
  }
  private func fetch(_ sub: Object) async throws -> Object {
    guard let raw = sub["url"] as? String, let url = URL(string: raw), url.scheme == "https",
      url.host != nil
    else { throw BridgeError.invalid }
    let session = URLSession(configuration: .ephemeral)
    defer { session.invalidateAndCancel() }
    var request = URLRequest(url: url, timeoutInterval: 22)
    request.setValue(sub["user_agent"] as? String ?? "ZNet", forHTTPHeaderField: "User-Agent")
    let (stream, response) = try await session.bytes(for: request)
    guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode),
      http.url?.scheme == "https"
    else { throw BridgeError.invalid }
    var data = Data()
    for try await byte in stream {
      guard data.count < 4_194_304 else { throw BridgeError.invalid }
      data.append(byte)
    }
    return try parse(data)
  }
  private func catalog(_ n: Int) throws -> URL {
    try fm.url(
      for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true
    ).appendingPathComponent("subscriptions-\(n).json")
  }
  private func entries(_ n: Int) throws -> [Object] {
    let url = try catalog(n)
    guard fm.fileExists(atPath: url.path) else { return [] }
    return try object(Data(contentsOf: url))["items"] as? [Object] ?? []
  }
  func summaries(_ n: Int) throws -> [Object] {
    try entries(n).map { item in
      var result = item.filter { ["id", "name", "enabled", "import_rules"].contains($0.key) }
      result["node_count"] = (item["refs"] as? [String])?.count ?? 0
      return result
    }
  }
  func save(_ args: Object) async throws {
    guard !busy else { throw BridgeError.busy }
    busy = true
    defer { busy = false }
    var sub = args["subscription"] as? Object ?? args
    guard let id = sub["id"] as? String, !id.isEmpty else { throw BridgeError.invalid }
    var cache = sub.removeValue(forKey: "cache") as? Object
    if cache == nil && args["refresh"] as? Bool != false { cache = try await fetch(sub) }
    let l = try AppGroupLayout()
    let old = (try? l.pointer(l.desired)) ?? (try? l.pointer(l.active)) ?? [:]
    let previous = old["generation"] as? Int ?? 0
    var items = try entries(previous)
    let replaced = items.first { $0["id"] as? String == id }
    items.removeAll { $0["id"] as? String == id }
    var p: Object = [
      "compiler_version": "0.1.0", "schema_version": 1, "mode": "proxy-only", "scenes": [],
      "internal_dns_suffixes": ["et.net"], "excluded_cidrs": [], "route_default_via_gateway": false,
    ]
    if previous > 0 { p = try ConfigTransaction(l, old).profile }
    var out = p["outbounds"] as? [Object] ?? []
    let n = max(previous + 1, Int(Date().timeIntervalSince1970 * 1_000_000))
    p["generation"] = n
    let store = try SharedKeychainStore()
    var fresh = [String]()
    var saved = false
    defer { if !saved { for ref in fresh { try? store.revoke(ref) } } }
    var refs = replaced?["refs"] as? [String] ?? []
    if let cache {
      guard let nodes = cache["nodes"] as? [Object] else { throw BridgeError.invalid }
      out.removeAll { refs.contains($0["credential_ref"] as? String ?? "") }
      refs = []
      for node in nodes {
        guard let outbound = node["outbound"] as? Object,
          let name = node["outbound_name"] as? String, let type = outbound["type"] as? String,
          let server = outbound["server"] as? Object
        else { throw BridgeError.invalid }
        let endpoint: String
        if let addr = server["addr"] as? String {
          endpoint = addr
        } else if let addr = server["addr"] as? Object, let host = addr["host"] as? String,
          let port = addr["port"] as? Int
        {
          endpoint = "\(host):\(port)"
        } else {
          throw BridgeError.invalid
        }
        let ref = "keychain:proxy/" + UUID().uuidString
        try store.save(ref, json(outbound))
        fresh.append(ref)
        refs.append(ref)
        out.append(["name": name, "protocol": type, "endpoint": endpoint, "credential_ref": ref])
      }
      sub["rules"] = cache["rules"]
    } else {
      sub["rules"] = replaced?["rules"]
    }
    sub["refs"] = refs
    items.append(sub)
    p["outbounds"] = out
    let bytes = try compile(p)
    try json(["items": items]).write(to: catalog(n), options: [.atomic, .completeFileProtection])
    try bytes.write(
      to: l.generation(n), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    var pointer: Object = ["generation": n]
    pointer["mode"] = old["mode"]
    // A lost provider response can race a successful commit. Preserve published references.
    saved = true
    _ = try await TunnelCoordinator.shared.invoke("applyConfig", pointer)
  }
}

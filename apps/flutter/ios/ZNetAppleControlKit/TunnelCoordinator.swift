import NetworkExtension

@MainActor public final class TunnelCoordinator {
  public static let shared = TunnelCoordinator()
  nonisolated public static let changed = Notification.Name("ZNetTunnelChanged")
  private var manager: NETunnelProviderManager?
  private var loading: Task<NETunnelProviderManager, Error>?
  private var changing = false
  private var observer: NSObjectProtocol?
  private init() {
    observer = NotificationCenter.default.addObserver(
      forName: .NEVPNStatusDidChange, object: nil, queue: .main
    ) { _ in
      NotificationCenter.default.post(name: Self.changed, object: nil)
    }
  }
  private func preferences() async throws -> NETunnelProviderManager {
    if let manager { return manager }
    if let loading { return try await loading.value }
    let task = Task { () throws -> NETunnelProviderManager in
      guard let bundle = Bundle.main.bundleIdentifier else { throw BridgeError.invalid }
      let id =
        Bundle.main.infoDictionary?["ZNetProviderBundleID"] as? String ?? bundle + ".PacketTunnel"
      if let saved = try await NETunnelProviderManager.loadAllFromPreferences().first(where: {
        ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == id
      }) {
        return saved
      }
      let m = NETunnelProviderManager()
      let p = NETunnelProviderProtocol()
      p.providerBundleIdentifier = id
      p.serverAddress = "ZNet"
      m.protocolConfiguration = p
      m.localizedDescription = "ZNet"
      return m
    }
    loading = task
    defer { loading = nil }
    let result = try await task.value
    manager = result
    return result
  }
  public func setOnDemand(_ enabled: Bool) async throws {
    guard !changing else { throw BridgeError.busy }
    changing = true
    defer { changing = false }
    let m = try await preferences()
    let rule = NEOnDemandRuleConnect()
    rule.interfaceTypeMatch = .any
    m.onDemandRules = enabled ? [rule] : []
    m.isOnDemandEnabled = enabled
    m.isEnabled = true
    try await m.saveToPreferences()
    try await m.loadFromPreferences()
  }
  public func invoke(_ method: String, _ args: Object = [:]) async throws -> Any? {
    let query = method.hasPrefix("get")
    if !query && changing { throw BridgeError.busy }
    if !query { changing = true }
    defer { if !query { changing = false } }
    let m = try await preferences()
    let online = [NEVPNStatus.connected, .reasserting].contains(m.connection.status)
    switch method {
    case "startTunnel":
      if !m.isEnabled || m.connection.status == .invalid {
        m.isEnabled = true
        try await m.saveToPreferences()
        try await m.loadFromPreferences()
      }
      try m.connection.startVPNTunnel()
    case "stopTunnel":
      if m.isOnDemandEnabled {
        m.isOnDemandEnabled = false
        try await m.saveToPreferences()
        try await m.loadFromPreferences()
      }
      m.connection.stopVPNTunnel()
    default:
      let names = [
        "getStatus": "get_status", "getTraffic": "get_traffic", "getConnections": "get_connections",
        "applyConfig": "apply_config", "flushDns": "flush_dns", "selectOutbound": "select_outbound",
        "setMode": "set_mode",
      ]
      guard let op = names[method] else { throw BridgeError.invalid }
      if !online {
        switch method {
        case "getStatus": return ["phase": "paused"]
        case "getConnections": return [Object]()
        case "getTraffic": return ["proxy_total": Object(), "series_proxy": [Object]()] as Object
        case "applyConfig", "setMode":
          guard [.invalid, .disconnected].contains(m.connection.status) else {
            throw BridgeError.busy
          }
          let l = try AppGroupLayout()
          var p =
            method == "applyConfig"
            ? args.filter { ["generation", "mode", "outbound"].contains($0.key) }
            : try l.pointer(l.desired)
          if method == "setMode" {
            guard let mode = args["mode"] as? String else { throw BridgeError.invalid }
            p["mode"] = mode
          }
          let tx = try ConfigTransaction(l, p)
          _ = try tx.keys()
          try json(p).write(to: l.desired, options: .atomic)
        default: throw BridgeError.unavailable
        }
      } else {
        guard let session = m.connection as? NETunnelProviderSession else {
          throw BridgeError.unavailable
        }
        var request = args
        request["op"] = op
        let data = try json(request)
        let reply: Object
        do {
          reply = try await withCheckedThrowingContinuation { continuation in
            do {
              let pending = ProviderReply(continuation)
              DispatchQueue.main.asyncAfter(deadline: .now() + 7) {
                pending.finish(.failure(BridgeError.timeout))
              }
              do {
                try session.sendProviderMessage(data) { bytes in
                  guard let bytes, let value = try? object(bytes) else {
                    pending.finish(.failure(BridgeError.unavailable))
                    return
                  }
                  pending.finish(.success(value))
                }
              } catch { pending.finish(.failure(error)) }
            }
          }
        } catch {
          if method == "getStatus" { return try SharedStatusReader.read() }
          throw error
        }
        if let code = reply["error"] as? String { throw BridgeError(rawValue: code) ?? .engine }
        if query { return reply["result"] }
      }
    }
    NotificationCenter.default.post(name: Self.changed, object: nil)
    return nil
  }
}

// A provider can disappear while processing a message. Race a bounded timeout against the reply.
private final class ProviderReply: @unchecked Sendable {
  private let lock = NSLock()
  private var continuation: CheckedContinuation<Object, Error>?
  init(_ continuation: CheckedContinuation<Object, Error>) { self.continuation = continuation }
  func finish(_ value: Result<Object, Error>) {
    lock.lock()
    let current = continuation
    continuation = nil
    lock.unlock()
    current?.resume(with: value)
  }
}

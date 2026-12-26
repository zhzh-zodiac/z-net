import Foundation

public typealias Object = [String: Any]
public enum BridgeError: String, Error {
  case unavailable, invalid, revoked, busy, engine, unsupported, settings, timeout
}
public func json(_ value: Any) throws -> Data { try JSONSerialization.data(withJSONObject: value) }
public func object(_ data: Data) throws -> Object {
  guard let v = try JSONSerialization.jsonObject(with: data) as? Object else {
    throw BridgeError.invalid
  }
  return v
}
public struct AppGroupLayout {
  let root: URL
  public init() throws {
    let fm = FileManager.default
    let id = Bundle.main.infoDictionary?["ZNetAppGroupID"] as? String ?? "group.com.znet.shared"
    guard let url = fm.containerURL(forSecurityApplicationGroupIdentifier: id) else {
      throw BridgeError.unavailable
    }
    root = url
    for dir in ["profiles", "runtime", "diagnostics", "database"] {
      try fm.createDirectory(at: url.appendingPathComponent(dir), withIntermediateDirectories: true)
    }
  }
  public func generation(_ n: Int) -> URL {
    root.appendingPathComponent("profiles/generation-\(n).bin")
  }
  public var desired: URL { root.appendingPathComponent("profiles/desired.json") }
  public var active: URL { root.appendingPathComponent("profiles/active.json") }
  public var lastGood: URL { root.appendingPathComponent("profiles/last-good.json") }
  public var status: URL { root.appendingPathComponent("runtime/status.bin") }
  public var traffic: URL { root.appendingPathComponent("runtime/traffic_deltas.ring") }
  public var events: URL { root.appendingPathComponent("diagnostics/events.ring") }
  public var metrics: URL { root.appendingPathComponent("database/metrics.sqlite") }
  public func pointer(_ url: URL) throws -> Object { try object(Data(contentsOf: url)) }
}
public enum SharedStatusReader {
  public static func read() throws -> Object {
    let l = try AppGroupLayout()
    return try l.pointer(l.status)
  }
}

import CryptoKit
import Foundation

public final class ConfigTransaction {
  public enum Stage { case desired, prepared, applied, committed }
  public private(set) var stage = Stage.desired
  public let layout: AppGroupLayout
  public let profile: Object
  public let generation: Int
  public let mode: String
  public let pointer: Object
  public var gateway: Object? { profile["gateway"] as? Object }
  public var outbounds: [Object] { profile["outbounds"] as? [Object] ?? [] }
  public init(_ layout: AppGroupLayout, _ pointer: Object) throws {
    guard let n = pointer["generation"] as? Int, n > 0 else { throw BridgeError.invalid }
    let bytes = try Data(contentsOf: layout.generation(n))
    let body = bytes.dropFirst(32)
    guard bytes.prefix(32).elementsEqual(SHA256.hash(data: body)) else { throw BridgeError.invalid }
    let p = try object(body)
    guard p["generation"] as? Int == n, p["schema_version"] as? Int == 1,
      let mode = (pointer["mode"] ?? p["mode"]) as? String,
      ["gateway-only", "proxy-only", "hybrid"].contains(mode),
      mode == "proxy-only" || p["gateway"] is Object
    else { throw BridgeError.invalid }
    self.layout = layout
    self.pointer = pointer
    generation = n
    profile = p
    self.mode = mode
  }
  public func keys() throws -> [String: Data] {
    let store = try SharedKeychainStore()
    var result = [String: Data]()
    for item in outbounds + [gateway ?? [:]] {
      for (key, value) in item where key.hasSuffix("_ref") {
        if let ref = value as? String { result[ref] = try store.read(ref) }
      }
    }
    return result
  }
  public func prepared() { stage = .prepared }
  public func applied() throws {
    guard stage == .prepared else { throw BridgeError.invalid }
    stage = .applied
  }
  // The provider is the only active pointer writer. Retain the previous engine until publication.
  public func commit() throws {
    guard stage == .applied else { throw BridgeError.invalid }
    _ = try keys()
    if let old = try? layout.pointer(layout.active),
      let previous = try? ConfigTransaction(layout, old), (try? previous.keys()) != nil,
      !(old as NSDictionary).isEqual(to: pointer)
    {
      try json(old).write(to: layout.lastGood, options: .atomic)
    }
    try json(pointer).write(to: layout.active, options: .atomic)
    stage = .committed
  }
}

import Foundation
import Security

private struct Store {
  let service: String
  let group: String
  func query(_ id: String) -> Object {
    [
      kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
      kSecAttrAccount as String: id, kSecAttrAccessGroup as String: group,
    ]
  }
  func read(_ id: String) throws -> Data? {
    var q = query(id)
    q[kSecReturnData as String] = true
    var result: CFTypeRef?
    let code = SecItemCopyMatching(q as CFDictionary, &result)
    if code == errSecItemNotFound { return nil }
    guard code == errSecSuccess, let data = result as? Data else { throw BridgeError.unavailable }
    return data
  }
  func save(_ id: String, _ data: Data, shared: Bool = false) throws {
    let q = query(id)
    var add = q
    add[kSecValueData as String] = data
    add[kSecAttrAccessible as String] =
      shared
      ? kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
      : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    let code = SecItemAdd(add as CFDictionary, nil)
    if code == errSecSuccess { return }
    guard !shared, code == errSecDuplicateItem,
      SecItemUpdate(q as CFDictionary, [kSecValueData: data] as CFDictionary) == errSecSuccess
    else { throw BridgeError.unavailable }
  }
  func clear(_ id: String) throws {
    let code = SecItemDelete(query(id) as CFDictionary)
    guard code == errSecSuccess || code == errSecItemNotFound else { throw BridgeError.unavailable }
  }
}
public struct SharedKeychainStore {
  private let keys: Store
  private let revoked: Store
  public init() throws {
    guard let group = Bundle.main.infoDictionary?["ZNetSharedKeychain"] as? String, !group.isEmpty
    else { throw BridgeError.unavailable }
    keys = Store(service: "com.znet.tunnel", group: group)
    revoked = Store(service: "com.znet.revoked", group: group)
  }
  public func read(_ ref: String) throws -> Data {
    guard ref.hasPrefix("keychain:"), try revoked.read(ref) == nil, let data = try keys.read(ref),
      !data.isEmpty
    else { throw BridgeError.revoked }
    return data
  }
  public func save(_ ref: String, _ data: Data) throws {
    guard ref.hasPrefix("keychain:"), try revoked.read(ref) == nil else {
      throw BridgeError.revoked
    }
    try keys.save(ref, data, shared: true)
  }
  public func revoke(_ ref: String) throws {
    try revoked.save(ref, Data([1]))
    try keys.clear(ref)
  }
}
public struct HostKeychainStore {
  private let store: Store
  public init() throws {
    // Explicit private application identifier also scopes reads and deletes.
    guard let id = Bundle.main.infoDictionary?["ZNetPrivateKeychain"] as? String,
      id != Bundle.main.infoDictionary?["ZNetSharedKeychain"] as? String
    else { throw BridgeError.unavailable }
    store = Store(service: "com.znet.credentials", group: id)
  }
  public func read(_ id: String) throws -> String? {
    try store.read(id).flatMap { String(data: $0, encoding: .utf8) }
  }
  public func save(_ id: String, _ token: String) throws { try store.save(id, Data(token.utf8)) }
  public func clear(_ id: String) throws { try store.clear(id) }
}

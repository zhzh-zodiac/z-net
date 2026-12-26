import AppIntents

public struct ZNetIntents: AppIntentsPackage { public init() {} }
public enum ZNetMode: String, AppEnum {
  case gateway = "gateway-only"
  case proxy = "proxy-only"
  case hybrid
  public static var typeDisplayRepresentation: TypeDisplayRepresentation = "ZNet Mode"
  public static var caseDisplayRepresentations: [ZNetMode: DisplayRepresentation] = [
    .gateway: "Gateway", .proxy: "Proxy", .hybrid: "Hybrid",
  ]
}
public struct ConnectZNetIntent: AppIntent {
  public init() {}
  public static var title: LocalizedStringResource = "ConnectZNet"
  @MainActor public func perform() async throws -> some IntentResult {
    _ = try await TunnelCoordinator.shared.invoke("startTunnel")
    return .result()
  }
}
public struct DisconnectZNetIntent: AppIntent {
  public init() {}
  public static var title: LocalizedStringResource = "DisconnectZNet"
  @MainActor public func perform() async throws -> some IntentResult {
    _ = try await TunnelCoordinator.shared.invoke("stopTunnel")
    return .result()
  }
}
public struct SwitchZNetModeIntent: AppIntent {
  public init() {}
  public static var title: LocalizedStringResource = "SwitchZNetMode"
  @Parameter(title: "Mode") public var mode: ZNetMode
  @MainActor public func perform() async throws -> some IntentResult {
    _ = try await TunnelCoordinator.shared.invoke("setMode", ["mode": mode.rawValue])
    return .result()
  }
}

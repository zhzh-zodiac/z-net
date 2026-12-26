import AppIntents
import Flutter
import ZNetAppleControlKit

struct RunnerIntents: AppIntentsPackage {
  static var includedPackages: [any AppIntentsPackage.Type] { [ZNetIntents.self] }
}

final class MobileBridgePlugin: NSObject, FlutterStreamHandler {
  private let profiles = ProfileImporter()
  private var observer: NSObjectProtocol?
  func register(_ messenger: FlutterBinaryMessenger) {
    for name in ["tunnel", "credentials", "profiles"] {
      let channel = FlutterMethodChannel(name: "com.znet/" + name, binaryMessenger: messenger)
      channel.setMethodCallHandler { [self] call, result in
        let args = call.arguments as? Object ?? [:]
        Task { @MainActor in
          do {
            switch name {
            case "credentials":
              guard let id = args["id"] as? String, !id.isEmpty else { throw BridgeError.invalid }
              let store = try HostKeychainStore()
              switch call.method {
              case "save":
                guard let token = args["token"] as? String else { throw BridgeError.invalid }
                try store.save(id, token)
                result(nil)
              case "read": result(try store.read(id))
              case "clear":
                try store.clear(id)
                result(nil)
              default: result(FlutterMethodNotImplemented)
              }
            case "profiles":
              guard call.method == "importSubscription" else {
                result(FlutterMethodNotImplemented)
                return
              }
              try await profiles.save(args)
              result(nil)
            default:
              let value = try await TunnelCoordinator.shared.invoke(call.method, args)
              if call.method == "getStatus", var status = value as? Object {
                let l = try AppGroupLayout()
                let pointer = (try? l.pointer(l.desired)) ?? (try? l.pointer(l.active)) ?? [:]
                let n = status["generation"] as? Int ?? pointer["generation"] as? Int ?? 0
                status["generation"] = n
                if n > 0, status["mode"] == nil {
                  status["mode"] = try ConfigTransaction(l, pointer).mode
                }
                status["subscriptions"] = try await profiles.summaries(n)
                result(status)
              } else {
                result(value)
              }
            }
          } catch {
            result(
              FlutterError(
                code: (error as? BridgeError)?.rawValue ?? "unavailable",
                message: "ZNet operation failed", details: nil))
          }
        }
      }
    }
    FlutterEventChannel(name: "com.znet/tunnel_events", binaryMessenger: messenger)
      .setStreamHandler(self)
  }
  func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink)
    -> FlutterError?
  {
    if let observer { NotificationCenter.default.removeObserver(observer) }
    observer = NotificationCenter.default.addObserver(
      forName: TunnelCoordinator.changed, object: nil, queue: .main
    ) { _ in events(true) }
    return nil
  }
  func onCancel(withArguments arguments: Any?) -> FlutterError? {
    if let observer { NotificationCenter.default.removeObserver(observer) }
    observer = nil
    return nil
  }
}

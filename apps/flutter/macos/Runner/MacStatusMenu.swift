import Cocoa
import FlutterMacOS

final class MacStatusMenu: NSObject, NSMenuDelegate {
  private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
  private let channel: FlutterMethodChannel
  private let open: () -> Void
  private var state: [String: Any] = [:]
  private var cancelledSelection = false
  private var quitting = false
  private var approved = false

  init(channel: FlutterMethodChannel, open: @escaping () -> Void) {
    self.channel = channel
    self.open = open
    super.init()
    let menu = NSMenu(title: "z-net")
    menu.autoenablesItems = false
    menu.delegate = self
    item.menu = menu
    item.button?.image = Self.logo()
    item.button?.setAccessibilityLabel("z-net")
    item.button?.toolTip = "z-net"
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else { return result(nil) }
      switch call.method {
      case "state":
        self.state = call.arguments as? [String: Any] ?? [:]
        self.item.button?.toolTip = "z-net · " + self.status
        result(nil)
      case "confirmExit":
        guard let args = call.arguments as? [String: String],
              let title = args["title"], let message = args["message"] else {
          return result(false)
        }
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: "取消")
        alert.addButton(withTitle: "确认切换")
        NSApp.activate(ignoringOtherApps: true)
        self.cancelledSelection = alert.runModal() != .alertSecondButtonReturn
        result(!self.cancelledSelection)
      case "exitFailed":
        let alert = NSAlert()
        alert.messageText = "无法确认后台已安全停止"
        alert.informativeText = (call.arguments as? String ?? "") +
          "\n仅退出客户端可能会保留代理或组网连接。"
        alert.addButton(withTitle: "返回检查")
        alert.addButton(withTitle: "仅退出客户端")
        NSApp.activate(ignoringOtherApps: true)
        let leave = alert.runModal() == .alertSecondButtonReturn
        if !leave { self.open() }
        result(leave)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  private var status: String { state["status"] as? String ?? "正在连接后台…" }

  // Build from one snapshot when tracking starts. A background poll must not
  // move the item under the pointer or redirect a click to a different line.
  func menuNeedsUpdate(_ menu: NSMenu) {
    menu.removeAllItems()
    func add(_ title: String, _ action: Selector? = nil, key: String = "") -> NSMenuItem {
      let entry = menu.addItem(withTitle: title, action: action, keyEquivalent: key)
      entry.target = self
      entry.isEnabled = action != nil
      return entry
    }
    _ = add("z-net · " + status)
    if let detail = state["detail"] as? String { _ = add(detail) }
    menu.addItem(.separator())
    if let label = state["toggle"] as? String, let enabled = state["enabled"] as? Bool {
      let toggle = add(label, #selector(toggleProxy(_:)))
      toggle.representedObject = !enabled
      toggle.isEnabled = state["canToggle"] as? Bool == true
    }
    if let routes = state["routes"] as? [[String: String]], !routes.isEmpty {
      let parent = add("默认出口 · " + (state["current"] as? String ?? "未选择"))
      let choices = NSMenu()
      choices.autoenablesItems = false
      for route in routes {
        guard let id = route["id"], let label = route["label"] else { continue }
        let entry = choices.addItem(
          withTitle: label, action: #selector(selectRoute(_:)), keyEquivalent: "")
        entry.target = self
        entry.representedObject = id
        entry.state = id == state["exit"] as? String ? .on : .off
      }
      parent.submenu = choices
      parent.isEnabled = state["canSelect"] as? Bool == true
    }
    menu.addItem(.separator())
    _ = add("打开主窗口", #selector(showWindow))
    menu.addItem(.separator())
    _ = add("退出 z-net", #selector(quit), key: "q")
    if state["canQuitAll"] as? Bool == true {
      _ = add("完全退出并停止后台服务…", #selector(quitAll))
    }
  }

  @objc private func showWindow() { open() }
  @objc private func quit() { NSApp.terminate(nil) }

  @objc private func quitAll() {
    let alert = NSAlert()
    alert.messageText = "完全退出 z-net？"
    alert.informativeText = "停止代理和 z-net 管理的组网连接，其他设备也将无法使用本机共享的出口。开机自启设置会保留，未登记维护程序时系统可能要求授权。"
    alert.addButton(withTitle: "取消")
    alert.addButton(withTitle: "完全退出")
    NSApp.activate(ignoringOtherApps: true)
    guard alert.runModal() == .alertSecondButtonReturn else { return }
    _ = requestQuit(stopService: true)
  }

  // Flutter's default handler permits a second terminate: while the first
  // asynchronous reply is pending. Keep the gate closed through DNS restore.
  func requestQuit(stopService: Bool) -> NSApplication.TerminateReply {
    if approved { return .terminateNow }
    if quitting { return .terminateCancel }
    quitting = true
    channel.invokeMethod(stopService ? "quitAll" : "quit", arguments: nil) { [weak self] result in
      guard let self = self else { return }
      self.quitting = false
      if result as? Bool == true {
        self.approved = true
        NSApp.terminate(nil)
      } else if !stopService {
        self.open()
      }
    }
    return .terminateCancel
  }

  @objc private func toggleProxy(_ sender: NSMenuItem) {
    guard let enable = sender.representedObject as? Bool else { return }
    if !enable {
      let alert = NSAlert()
      alert.messageText = sender.title + "？"
      alert.informativeText = "断开代理并还原系统路由和 DNS。组网连接不受影响。"
      alert.addButton(withTitle: "取消")
      alert.addButton(withTitle: "确认暂停")
      NSApp.activate(ignoringOtherApps: true)
      guard alert.runModal() == .alertSecondButtonReturn else { return }
    }
    performChange("takeover", enable)
  }

  @objc private func selectRoute(_ sender: NSMenuItem) {
    guard let route = sender.representedObject as? String else { return }
    cancelledSelection = false
    performChange("select", route)
  }

  private func performChange(_ method: String, _ value: Any) {
    channel.invokeMethod(method, arguments: value) { [weak self] result in
      if result as? Bool != true && (method != "select" || self?.cancelledSelection != true) { self?.open() }
    }
  }

  // Template variant of the two-terminal Z logo, rendered by AppKit in
  // the current menu bar color, including on selected and dark backgrounds.
  private static func logo() -> NSImage {
    let image = NSImage(size: NSSize(width: 18, height: 18), flipped: false) { _ in
      NSColor.black.set()
      let path = NSBezierPath()
      path.lineWidth = 2
      path.lineCapStyle = .round
      path.move(to: NSPoint(x: 3, y: 14))
      path.line(to: NSPoint(x: 10, y: 14))
      path.move(to: NSPoint(x: 8, y: 4))
      path.line(to: NSPoint(x: 15, y: 4))
      path.move(to: NSPoint(x: 6, y: 6))
      path.line(to: NSPoint(x: 12, y: 12))
      path.stroke()
      for origin in [NSPoint(x: 2, y: 2), NSPoint(x: 12, y: 12)] {
        let node = NSBezierPath(ovalIn: NSRect(origin: origin, size: NSSize(width: 4, height: 4)))
        node.lineWidth = 1.75
        node.stroke()
      }
      return true
    }
    image.isTemplate = true
    return image
  }
}

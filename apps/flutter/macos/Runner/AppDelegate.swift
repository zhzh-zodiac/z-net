import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate, NSWindowDelegate {
  private(set) var statusMenu: MacStatusMenu?

  override func applicationWillFinishLaunching(_ notification: Notification) {
    super.applicationWillFinishLaunching(notification)
    guard let window = mainFlutterWindow,
          let view = window.contentViewController as? FlutterViewController else { return }
    window.delegate = self
    let channel = FlutterMethodChannel(
      name: "znet/macos_menu", binaryMessenger: view.engine.binaryMessenger)
    statusMenu = MacStatusMenu(channel: channel, open: { [weak self] in self?.showMainWindow() })
  }

  func windowShouldClose(_ sender: NSWindow) -> Bool {
    // Keep the Flutter engine, including any open editor, alive.
    sender.orderOut(nil)
    return false
  }

  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return false
  }

  override func applicationShouldHandleReopen(
    _ sender: NSApplication, hasVisibleWindows flag: Bool
  ) -> Bool {
    showMainWindow()
    return false
  }

  func showMainWindow() {
    guard let window = mainFlutterWindow else { return }
    NSApp.unhide(nil)
    NSApp.activate(ignoringOtherApps: true)
    if window.isMiniaturized { window.deminiaturize(nil) }
    window.makeKeyAndOrderFront(nil)
  }

  static func endingSession(_ reason: OSType?) -> Bool {
    guard let reason = reason else { return false }
    return [kAEShutDown, kAERestart, kAEReallyLogOut, kAELogOut].contains(reason)
  }

  override func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    let reason = NSAppleEventManager.shared().currentAppleEvent?
      .paramDescriptor(forKeyword: AEKeyword(kAEQuitReason))?.enumCodeValue
    // Never interrupt logout with an authorization dialog or change the
    // system service's settings. launchd and the owner's pipe handle teardown.
    if Self.endingSession(reason) { return .terminateNow }
    guard let menu = statusMenu else { return super.applicationShouldTerminate(sender) }
    return menu.requestQuit(stopService: false)
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }
}
